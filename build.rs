//! The source's fingerprint (`KIRE_SOURCE`): what kept decompiled code is
//! stamped with, so the same source built on Windows and on Linux (WSL)
//! makes code the other counts as current, and any change to it doesn't.
//! Line endings left out (a Windows checkout's CRLF).

use std::path::{Path, PathBuf};

// The instruction sets described in `isa/` (MIPS): their decoders and
// printers written from the descriptions.
#[path = "isa/gen.rs"]
mod isagen;

fn files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            files(&p, out);
        } else {
            out.push(p);
        }
    }
}

/// The commit the source is from and its time (the build machine's
/// clock), `72c565f, 2026-11-11 08:20`, with `, changed` where the source
/// differs from it; `no commit` without git. What `--version` and the MCP server
/// say after the version.
fn build(root: &Path) -> String {
    let git = |args: &[&str]| {
        std::process::Command::new("git")
            .arg("-C")
            .arg(root)
            .args(args)
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
    };
    // (Built again when the commit changes.)
    if let Some(dir) = git(&["rev-parse", "--git-dir"]) {
        let dir = root.join(dir);
        // (Only files there: one that isn't would run this every time.)
        let mut watch = vec![dir.join("HEAD"), dir.join("packed-refs"), dir.join("index")];
        if let Some(r) = git(&["symbolic-ref", "-q", "HEAD"]) {
            watch.push(dir.join(r));
        }
        for p in watch.iter().filter(|p| p.exists()) {
            println!("cargo:rerun-if-changed={}", p.display());
        }
    }
    let Some(line) = git(&[
        "log",
        "-1",
        "--date=format-local:%Y-%m-%d %H:%M",
        "--format=%h, %cd",
    ])
    .filter(|l| !l.is_empty()) else {
        return "no commit".into();
    };
    // The source's own files only (not settings kept beside it).
    let changed = git(&[
        "status",
        "--porcelain",
        "--",
        "src",
        "isa",
        "Cargo.toml",
        "Cargo.lock",
        "build.rs",
    ])
    .is_some_and(|s| !s.is_empty());
    if changed {
        format!("{line}, changed")
    } else {
        line
    }
}

/// The version as shown: Cargo.toml's date (`2026.1.5`, as Cargo wants
/// it, without leading zeros) as `2026.01.05`, and a second release the
/// same day (`2026.1.5+2`) as `2026.01.05.2`. Set by tools/publish.
fn shown_version() -> String {
    let v = std::env::var("CARGO_PKG_VERSION").unwrap_or_default();
    let (date, n) = match v.split_once('+') {
        Some((d, n)) => (d.to_string(), Some(n.to_string())),
        None => (v.clone(), None),
    };
    let parts: Vec<&str> = date.split('.').collect();
    let mut out = match parts.as_slice() {
        [y, m, d] if m.len() <= 2 && d.len() <= 2 => format!("{y}.{m:0>2}.{d:0>2}"),
        _ => date.clone(),
    };
    if let Some(n) = n {
        out.push('.');
        out.push_str(&n);
    }
    out
}

fn main() {
    let root = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| ".".into()));
    let mut all = Vec::new();
    files(&root.join("src"), &mut all);
    files(&root.join("isa"), &mut all);
    all.push(root.join("Cargo.toml"));
    all.push(root.join("Cargo.lock"));
    let mut named: Vec<(String, PathBuf)> = all
        .into_iter()
        .map(|p| {
            let rel = p
                .strip_prefix(&root)
                .unwrap_or(&p)
                .to_string_lossy()
                .replace('\\', "/");
            (rel, p)
        })
        .collect();
    named.sort();
    // FNV-1a, 64 bits, twice (two seeds): enough to tell sources apart.
    let mut h = [0xcbf29ce484222325u64, 0x84222325cbf29ce4u64];
    let mut eat = |b: u8| {
        for x in h.iter_mut() {
            *x ^= b as u64;
            *x = x.wrapping_mul(0x100000001b3);
        }
    };
    for (rel, p) in &named {
        for b in rel.bytes() {
            eat(b);
        }
        eat(0);
        if let Ok(data) = std::fs::read(p) {
            for &b in &data {
                if b != b'\r' {
                    eat(b);
                }
            }
        }
        eat(0);
    }
    println!("cargo:rustc-env=KIRE_SOURCE={:016x}{:016x}", h[0], h[1]);
    println!("cargo:rustc-env=KIRE_BUILD={}", build(&root));
    println!("cargo:rustc-env=KIRE_VERSION={}", shown_version());
    println!("cargo:rerun-if-changed=src");
    println!("cargo:rerun-if-changed=isa");
    let out = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    // (One description so far; more architectures add their names.)
    {
        let name = "mips";
        let path = root.join("isa").join(format!("{name}.isa"));
        let src = std::fs::read_to_string(&path).expect("isa description");
        match isagen::generate(&src) {
            Ok(code) => std::fs::write(out.join(format!("{name}_isa.rs")), code).expect("write"),
            Err(e) => panic!("isa/{name}.isa: {e}"),
        }
    }
    println!("cargo:rerun-if-changed=Cargo.toml");
    println!("cargo:rerun-if-changed=Cargo.lock");
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg=/STACK:8388608");
    }
}
