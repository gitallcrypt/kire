//! Header files for a project: a directory of them, preprocessed as a
//! compiler would (its target's predefined macros, `-D`, `-U`, `-I`) and
//! their declarations read. The decompiler uses the prototypes and types
//! (`fchown(int fd, uid_t owner, gid_t group)` at a call to it), and each
//! declaration is kept as written, with where it is, to look up.

pub mod cpp;

use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use crate::decompile::ctypes::{self, Abi, TypeEnv};

/// How a directory of headers is read.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Config {
    pub dir: PathBuf,
    /// Headers in its subdirectories too (else those at its top, which
    /// include the rest).
    pub recursive: bool,
    /// Only these headers (relative to `dir`); empty: all.
    pub files: Vec<String>,
    /// The compiler and target whose predefined macros are used (see
    /// `PRESETS`).
    pub preset: String,
    pub defines: Vec<String>,
    pub undefines: Vec<String>,
    /// More `-I` directories (after `dir`).
    pub include_dirs: Vec<PathBuf>,
}

impl Config {
    pub fn to_json(&self) -> Value {
        json!({
            "dir": self.dir.display().to_string(),
            "recursive": self.recursive,
            "files": self.files,
            "preset": self.preset,
            "defines": self.defines,
            "undefines": self.undefines,
            "include_dirs": self.include_dirs.iter().map(|d| d.display().to_string()).collect::<Vec<_>>(),
        })
    }

    pub fn from_json(v: &Value) -> Option<Config> {
        let strs = |k: &str| -> Vec<String> {
            v.get(k)
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default()
        };
        Some(Config {
            dir: PathBuf::from(v.get("dir")?.as_str()?),
            recursive: v.get("recursive").and_then(Value::as_bool).unwrap_or(false),
            files: strs("files"),
            preset: v
                .get("preset")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            defines: strs("defines"),
            undefines: strs("undefines"),
            include_dirs: strs("include_dirs")
                .into_iter()
                .map(PathBuf::from)
                .collect(),
        })
    }

    /// As a compiler's command line would say it.
    pub fn command_line(&self) -> String {
        let mut s = format!("--preset {}", self.preset);
        for d in &self.defines {
            s.push_str(&format!(" -D{d}"));
        }
        for u in &self.undefines {
            s.push_str(&format!(" -U{u}"));
        }
        s.push_str(&format!(" -I{}", self.dir.display()));
        for i in &self.include_dirs {
            s.push_str(&format!(" -I{}", i.display()));
        }
        if self.recursive {
            s.push_str(" --recursive");
        }
        s
    }
}

/// Compilers and targets: name, what, predefined macros.
pub const PRESETS: &[(&str, &str)] = &[
    ("gcc-x86_64-linux", "GCC for Linux on x86-64"),
    ("gcc-i386-linux", "GCC for Linux on 32-bit x86"),
    ("gcc-aarch64-linux", "GCC for Linux on AArch64"),
    ("clang-x86_64-macos", "Clang for macOS on x86-64"),
    ("clang-arm64-macos", "Clang for macOS on Apple silicon"),
    ("msvc-x64", "Visual C++ for 64-bit Windows"),
    ("msvc-x86", "Visual C++ for 32-bit Windows"),
    ("msvc-arm64", "Visual C++ for Windows on ARM64"),
    ("none", "No predefined macros"),
];

/// The predefined macros of a preset.
pub fn preset_defines(name: &str) -> Option<Vec<String>> {
    let gcc_common = [
        "__GNUC__=13",
        "__GNUC_MINOR__=2",
        "__GNUC_PATCHLEVEL__=0",
        "__STDC__=1",
        "__STDC_VERSION__=201710L",
        "__STDC_HOSTED__=1",
        "__CHAR_BIT__=8",
        "__SCHAR_MAX__=0x7f",
        "__SHRT_MAX__=0x7fff",
        "__INT_MAX__=0x7fffffff",
        "__LONG_LONG_MAX__=0x7fffffffffffffffLL",
        "__SIZEOF_INT__=4",
        "__SIZEOF_SHORT__=2",
        "__SIZEOF_LONG_LONG__=8",
        "__SIZEOF_FLOAT__=4",
        "__SIZEOF_DOUBLE__=8",
        "__ORDER_LITTLE_ENDIAN__=1234",
        "__ORDER_BIG_ENDIAN__=4321",
        "__ORDER_PDP_ENDIAN__=3412",
        "__BYTE_ORDER__=__ORDER_LITTLE_ENDIAN__",
        "__OPTIMIZE__=1",
        "__ELF__=1",
        "__USER_LABEL_PREFIX__=",
        "__INT8_TYPE__=signed char",
        "__INT16_TYPE__=short int",
        "__INT32_TYPE__=int",
        "__UINT8_TYPE__=unsigned char",
        "__UINT16_TYPE__=short unsigned int",
        "__UINT32_TYPE__=unsigned int",
        "__CHAR16_TYPE__=short unsigned int",
        "__CHAR32_TYPE__=unsigned int",
        "__WINT_TYPE__=unsigned int",
    ];
    let lp64 = [
        "__LP64__=1",
        "_LP64=1",
        "__SIZEOF_LONG__=8",
        "__SIZEOF_POINTER__=8",
        "__SIZEOF_SIZE_T__=8",
        "__SIZEOF_PTRDIFF_T__=8",
        "__SIZEOF_WCHAR_T__=4",
        "__SIZEOF_WINT_T__=4",
        "__SIZEOF_LONG_DOUBLE__=16",
        "__LONG_MAX__=0x7fffffffffffffffL",
        "__SIZE_MAX__=0xffffffffffffffffUL",
        "__PTRDIFF_MAX__=0x7fffffffffffffffL",
        "__INTMAX_MAX__=0x7fffffffffffffffL",
        "__UINTMAX_MAX__=0xffffffffffffffffUL",
        "__INTPTR_MAX__=0x7fffffffffffffffL",
        "__UINTPTR_MAX__=0xffffffffffffffffUL",
        "__WCHAR_MAX__=0x7fffffff",
        "__WCHAR_MIN__=(-__WCHAR_MAX__ - 1)",
        "__SIZE_TYPE__=long unsigned int",
        "__PTRDIFF_TYPE__=long int",
        "__WCHAR_TYPE__=int",
        "__INTMAX_TYPE__=long int",
        "__UINTMAX_TYPE__=long unsigned int",
        "__INTPTR_TYPE__=long int",
        "__UINTPTR_TYPE__=long unsigned int",
        "__INT64_TYPE__=long int",
        "__UINT64_TYPE__=long unsigned int",
    ];
    let ilp32 = [
        "__ILP32__=1",
        "__SIZEOF_LONG__=4",
        "__SIZEOF_POINTER__=4",
        "__SIZEOF_SIZE_T__=4",
        "__SIZEOF_PTRDIFF_T__=4",
        "__SIZEOF_WCHAR_T__=4",
        "__SIZEOF_WINT_T__=4",
        "__SIZEOF_LONG_DOUBLE__=12",
        "__LONG_MAX__=0x7fffffffL",
        "__SIZE_MAX__=0xffffffffU",
        "__PTRDIFF_MAX__=0x7fffffff",
        "__INTMAX_MAX__=0x7fffffffffffffffLL",
        "__UINTMAX_MAX__=0xffffffffffffffffULL",
        "__INTPTR_MAX__=0x7fffffff",
        "__UINTPTR_MAX__=0xffffffffU",
        "__WCHAR_MAX__=0x7fffffffL",
        "__WCHAR_MIN__=(-__WCHAR_MAX__ - 1)",
        "__SIZE_TYPE__=unsigned int",
        "__PTRDIFF_TYPE__=int",
        "__WCHAR_TYPE__=long int",
        "__INTMAX_TYPE__=long long int",
        "__UINTMAX_TYPE__=long long unsigned int",
        "__INTPTR_TYPE__=int",
        "__UINTPTR_TYPE__=unsigned int",
        "__INT64_TYPE__=long long int",
        "__UINT64_TYPE__=long long unsigned int",
    ];
    let msvc_common = [
        "_MSC_VER=1938",
        "_MSC_FULL_VER=193833130",
        "_MSC_BUILD=0",
        "_MSC_EXTENSIONS=1",
        "_INTEGRAL_MAX_BITS=64",
        "_WIN32=1",
        "_MT=1",
        "_CHAR_UNSIGNED_DEFAULT=0",
        "__STDC_HOSTED__=1",
        "_WCHAR_T_DEFINED=1",
        "_NATIVE_WCHAR_T_DEFINED=1",
    ];
    let mut out: Vec<&str> = Vec::new();
    match name {
        "gcc-x86_64-linux" => {
            out.extend(gcc_common);
            out.extend(lp64);
            out.extend([
                "__x86_64__=1",
                "__x86_64=1",
                "__amd64__=1",
                "__amd64=1",
                "__linux__=1",
                "__linux=1",
                "__gnu_linux__=1",
                "__unix__=1",
                "__unix=1",
                "__MMX__=1",
                "__SSE__=1",
                "__SSE2__=1",
                "__SSE_MATH__=1",
                "__SSE2_MATH__=1",
            ]);
        }
        "gcc-i386-linux" => {
            out.extend(gcc_common);
            out.extend(ilp32);
            out.extend([
                "__i386__=1",
                "__i386=1",
                "__linux__=1",
                "__linux=1",
                "__gnu_linux__=1",
                "__unix__=1",
                "__unix=1",
            ]);
        }
        "gcc-aarch64-linux" => {
            out.extend(gcc_common);
            out.extend(lp64);
            out.extend([
                "__aarch64__=1",
                "__ARM_64BIT_STATE=1",
                "__ARM_ARCH=8",
                "__ARM_ARCH_8A=1",
                "__CHAR_UNSIGNED__=1",
                "__linux__=1",
                "__linux=1",
                "__gnu_linux__=1",
                "__unix__=1",
                "__unix=1",
            ]);
        }
        "clang-x86_64-macos" | "clang-arm64-macos" => {
            out.extend(gcc_common.iter().filter(|d| !d.starts_with("__ELF__")));
            out.extend(lp64);
            out.extend([
                "__clang__=1",
                "__clang_major__=15",
                "__clang_minor__=0",
                "__APPLE__=1",
                "__MACH__=1",
                "__APPLE_CC__=6000",
                "__ENVIRONMENT_MAC_OS_X_VERSION_MIN_REQUIRED__=130000",
            ]);
            out.push(if name == "clang-arm64-macos" {
                "__arm64__=1"
            } else {
                "__x86_64__=1"
            });
            if name == "clang-arm64-macos" {
                out.push("__aarch64__=1");
            }
        }
        "msvc-x64" => {
            out.extend(msvc_common);
            out.extend(["_WIN64=1", "_M_X64=100", "_M_AMD64=100"]);
        }
        "msvc-x86" => {
            out.extend(msvc_common);
            out.extend(["_M_IX86=600", "_M_IX86_FP=2"]);
        }
        "msvc-arm64" => {
            out.extend(msvc_common);
            out.extend(["_WIN64=1", "_M_ARM64=1"]);
        }
        "none" | "" => {}
        _ => return None,
    }
    Some(out.into_iter().map(str::to_string).collect())
}

/// The preset for a binary: its format, architecture and size.
pub fn preset_for(format: &str, arch: &str, bits: u32) -> &'static str {
    let pe = format.starts_with("pe");
    let macho = format.starts_with("mach-o");
    match (pe, macho, arch, bits) {
        (true, _, a, _) if a.contains("aarch64") || a.contains("arm64") => "msvc-arm64",
        (true, _, _, 64) => "msvc-x64",
        (true, ..) => "msvc-x86",
        (_, true, a, _) if a.contains("aarch64") || a.contains("arm64") => "clang-arm64-macos",
        (_, true, ..) => "clang-x86_64-macos",
        (_, _, a, _) if a.contains("aarch64") => "gcc-aarch64-linux",
        (_, _, _, 32) => "gcc-i386-linux",
        _ => "gcc-x86_64-linux",
    }
}

/// The data model a preset's target has.
pub fn preset_abi(name: &str) -> Abi {
    match name {
        "gcc-i386-linux" => Abi::new(4, false),
        "msvc-x86" => Abi::new(4, true),
        n if n.starts_with("msvc") => Abi::new(8, true),
        _ => Abi::new(8, false),
    }
}

/// A declaration found: what kind, its name, as the decompiler read it,
/// as the header writes it, and where.
#[derive(Clone, Debug, PartialEq)]
pub struct Decl {
    /// `function`, `struct`, `union`, `enum`, `typedef`, `macro`.
    pub kind: &'static str,
    pub name: String,
    pub decl: String,
    pub source: String,
    pub file: String,
    pub line: u32,
}

/// What reading a directory of headers gave.
pub struct Parsed {
    /// The preprocessed text (what the decompiler reads, for each data
    /// model).
    pub text: String,
    pub decls: Vec<Decl>,
    /// How it went: files read, problems, counts.
    pub report: Value,
}

/// The header files to read in a directory.
pub fn headers_in(cfg: &Config) -> Vec<PathBuf> {
    if !cfg.files.is_empty() {
        return cfg.files.iter().map(|f| cfg.dir.join(f)).collect();
    }
    let mut out = Vec::new();
    let mut dirs = vec![cfg.dir.clone()];
    while let Some(d) = dirs.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                if cfg.recursive {
                    dirs.push(p);
                }
            } else if p.extension().and_then(|x| x.to_str()).is_some_and(|x| {
                matches!(x.to_ascii_lowercase().as_str(), "h" | "hh" | "hpp" | "hxx")
            }) {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

/// Read a directory of headers.
pub fn parse(cfg: &Config) -> Result<Parsed, String> {
    let t0 = std::time::Instant::now();
    if !cfg.dir.is_dir() {
        return Err(format!("{}: not a directory", cfg.dir.display()));
    }
    let mut defines = preset_defines(&cfg.preset)
        .ok_or_else(|| format!("no preset {} (see --help)", cfg.preset))?;
    defines.extend(cfg.defines.iter().cloned());
    let mut dirs = vec![cfg.dir.clone()];
    dirs.extend(cfg.include_dirs.iter().cloned());
    let headers = headers_in(cfg);
    if headers.is_empty() {
        return Err(format!("no header files in {}", cfg.dir.display()));
    }
    let mut pp = cpp::Preprocessor::new(cpp::Options {
        defines,
        undefines: cfg.undefines.clone(),
        include_dirs: dirs,
    });
    for h in &headers {
        pp.header(h);
    }
    let out = pp.finish();
    let abi = preset_abi(&cfg.preset);
    let (env, errors, spans) = ctypes::parse_header_with(&out.text, abi, &TypeEnv::default(), true);
    // Where an output line came from: file and line.
    let place =
        |line: usize| -> Option<(u32, u32)> { out.origins.get(line.checked_sub(1)?).copied() };
    let path_of = |f: u32| {
        out.files
            .get(f as usize)
            .map(|x| x.path.display().to_string())
            .unwrap_or_default()
    };
    // The files' lines, to show declarations as written.
    let mut texts: std::collections::HashMap<u32, Vec<String>> = std::collections::HashMap::new();
    let mut source = |first: (u32, u32), last: (u32, u32)| -> String {
        let lines = texts.entry(first.0).or_insert_with(|| {
            out.files
                .get(first.0 as usize)
                .and_then(|f| std::fs::read(&f.path).ok())
                .map(|d| {
                    String::from_utf8_lossy(&d)
                        .lines()
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default()
        });
        let end = if last.0 == first.0 {
            last.1.max(first.1)
        } else {
            first.1
        };
        let end = end.min(first.1 + 40);
        lines
            .get(first.1.saturating_sub(1) as usize..(end as usize).min(lines.len()))
            .map(|l| l.join("\n"))
            .unwrap_or_default()
    };
    let mut decls: Vec<Decl> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for (name, kind, first, last) in &spans {
        let (Some(a), Some(b)) = (place(*first), place(*last)) else {
            continue;
        };
        let (kind, decl) = match *kind {
            "function" => match env.funcs.get(name) {
                Some(p) => ("function", format!("{};", p.declaration(name))),
                None => continue,
            },
            "typedef" => match env.typedefs.get(name) {
                Some(t) => ("typedef", format!("typedef {};", t.declare(name))),
                None => continue,
            },
            "record" => match env.records.get(name) {
                Some(r) if !r.incomplete => {
                    let mut s = format!("{} {{ /* {} bytes */\n", r.name, r.size);
                    for f in &r.fields {
                        s += &format!("    /* {:#x} */ {};\n", f.offset, f.ty.declare(&f.name));
                    }
                    s += "};";
                    (if r.union { "union" } else { "struct" }, s)
                }
                _ => continue,
            },
            "enum" => ("enum", format!("{name};")),
            _ => continue,
        };
        let short = name
            .strip_prefix("struct ")
            .or_else(|| name.strip_prefix("union "))
            .or_else(|| name.strip_prefix("enum "))
            .unwrap_or(name)
            .to_string();
        if !seen.insert((kind, short.clone())) {
            continue;
        }
        decls.push(Decl {
            kind,
            name: short,
            decl,
            source: source(a, b),
            file: path_of(a.0),
            line: a.1,
        });
    }
    for m in &out.macros {
        decls.push(Decl {
            kind: "macro",
            name: m.name.clone(),
            decl: m.text.clone(),
            source: m.text.clone(),
            file: path_of(m.file),
            line: m.line,
        });
    }
    let mut problems: Vec<Value> = out
        .problems
        .iter()
        .map(|p| json!({ "file": p.file.map(path_of), "line": p.line, "message": p.message }))
        .collect();
    for e in errors.iter().take(2000) {
        let at = place(e.line);
        problems.push(json!({
            "file": at.map(|a| path_of(a.0)),
            "line": at.map_or(0, |a| a.1),
            "message": format!("{} (left out)", e.message),
        }));
    }
    let count = |k: &str| decls.iter().filter(|d| d.kind == k).count();
    let report = json!({
        "command_line": cfg.command_line(),
        "predefined": preset_defines(&cfg.preset).unwrap_or_default(),
        "headers": headers.len(),
        "files": out.files.iter().map(|f| json!({ "path": f.path.display().to_string(), "sha256": f.sha256, "lines": f.lines })).collect::<Vec<_>>(),
        "functions": count("function"),
        "structs": count("struct") + count("union"),
        "typedefs": count("typedef"),
        "enums": count("enum"),
        "macros": count("macro"),
        "problems": problems,
        "problem_count": out.problems.len() + errors.len(),
        "text_bytes": out.text.len(),
        "seconds": (t0.elapsed().as_secs_f64() * 100.0).round() / 100.0,
        "parser": format!("kire {}", env!("CARGO_PKG_VERSION")),
    });
    Ok(Parsed {
        text: out.text,
        decls,
        report,
    })
}

/// The types and prototypes of preprocessed header text, for a data model.
pub fn env_of(text: &str, abi: Abi) -> TypeEnv {
    ctypes::parse_header_with(text, abi, &TypeEnv::default(), true).0
}

/// A path as given (`~` for the home directory).
pub fn expand_home(p: &str) -> PathBuf {
    if let Some(rest) = p.strip_prefix("~/").or_else(|| p.strip_prefix("~\\"))
        && let Some(h) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))
    {
        return Path::new(&h).join(rest);
    }
    PathBuf::from(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_directory_of_headers() {
        let dir = std::env::temp_dir().join(format!("rso-headers-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sys")).unwrap();
        std::fs::write(
            dir.join("unistd.h"),
            "#ifndef UNISTD_H\n#define UNISTD_H\n#include <sys/types.h>\n#ifdef __GNUC__\n# define __THROW __attribute__ ((__nothrow__))\n#endif\n\
             /* Change the owner of the file FD is open on. */\nextern int fchown (int __fd, __uid_t __owner,\n\t\t   __gid_t __group) __THROW;\n\
             static inline int twice (int x) { return x * 2; }\nextern int old (void) __asm__ (\"\" \"old64\");\n#define STDIN_FILENO 0\n#endif\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("sys/types.h"),
            "#pragma once\ntypedef unsigned int __uid_t;\ntypedef unsigned int __gid_t;\nstruct timespec { long tv_sec; long tv_nsec; };\n",
        )
        .unwrap();
        let cfg = Config {
            dir: dir.clone(),
            preset: "gcc-x86_64-linux".into(),
            ..Default::default()
        };
        let p = parse(&cfg).unwrap();
        let f = p.decls.iter().find(|d| d.name == "fchown").expect("fchown");
        assert_eq!(f.kind, "function");
        assert_eq!(
            f.decl,
            "int fchown(int __fd, __uid_t __owner, __gid_t __group);"
        );
        assert_eq!(
            f.source,
            "extern int fchown (int __fd, __uid_t __owner,\n\t\t   __gid_t __group) __THROW;"
        );
        assert!(f.file.ends_with("unistd.h"), "{}", f.file);
        assert_eq!(f.line, 8);
        assert!(p.decls.iter().any(|d| d.name == "twice"));
        assert!(p.decls.iter().any(|d| d.name == "old"));
        let ts = p
            .decls
            .iter()
            .find(|d| d.name == "timespec")
            .expect("timespec");
        assert!(ts.decl.contains("/* 0x8 */ long tv_nsec;"), "{}", ts.decl);
        assert!(ts.file.ends_with("types.h"));
        let m = p
            .decls
            .iter()
            .find(|d| d.name == "STDIN_FILENO")
            .expect("macro");
        assert_eq!(m.decl, "#define STDIN_FILENO 0");
        assert_eq!(p.report["problem_count"], 0, "{}", p.report);
        let env = env_of(&p.text, Abi::new(8, false));
        assert!(env.funcs.contains_key("fchown"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
