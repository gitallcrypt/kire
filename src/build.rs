//! How a binary was built: the compiler and its version, the options it
//! was given, the linker and what it was asked to do (ASLR, RELRO, CFG,
//! ...), the C runtime and the debug information. Each fact says whether
//! the binary records it (certain: a compiler's identification string, the
//! command line in the debug information, a header flag) or whether it is
//! inferred from what the code looks like (probable), and where it came
//! from.

use std::path::Path;

use object::Object;
use pdb2::FallibleIterator;

use crate::model::Obj;

/// One thing known about how the binary was built.
#[derive(Clone, Debug, PartialEq)]
pub struct Fact {
    /// compiler, language, options, optimization, linker, linker options,
    /// C runtime, hardening, debug information, target, build settings,
    /// symbols.
    pub what: &'static str,
    pub value: String,
    /// Recorded in the binary (or its debug information); otherwise
    /// inferred.
    pub certain: bool,
    /// Where it came from (`.comment`, `DWARF producer`, `Rich header`,
    /// `function prologues`, ...).
    pub source: String,
}

fn fact(
    what: &'static str,
    value: impl Into<String>,
    certain: bool,
    source: impl Into<String>,
) -> Fact {
    Fact {
        what,
        value: value.into(),
        certain,
        source: source.into(),
    }
}

/// What can be told about how `obj` was built. `debug`: its separate debug
/// file (a PDB, or DWARF in another file). `functions`: start addresses of
/// its functions, for guessing the optimization level (none: no guess).
pub fn detect(obj: &Obj, debug: Option<(&Path, bool)>, functions: &[u64]) -> Vec<Fact> {
    let mut out = Vec::new();
    if let Some(dex) = obj.dex() {
        out.push(fact(
            "compiler",
            format!("Android Dalvik DEX v{}", dex.version),
            true,
            ".dex header",
        ));
        out.push(fact("language", "Java / Kotlin (Dalvik)", true, ".dex header"));
        out.push(fact(
            "build settings",
            format!(
                "{} classes, {} methods, {} strings",
                dex.classes.len(),
                dex.total_code_methods(),
                dex.strings.len()
            ),
            true,
            ".dex header",
        ));
        return out;
    }
    if let Some(pyc) = obj.pyc() {
        out.push(fact(
            "compiler",
            format!("CPython {} (magic {})", pyc.version, pyc.magic),
            true,
            ".pyc header",
        ));
        out.push(fact("language", "Python", true, ".pyc header"));
        if !pyc.root.filename.is_empty() {
            out.push(fact(
                "debug information",
                format!("source file {}", pyc.root.filename),
                true,
                "co_filename",
            ));
        }
        if let Some(h) = pyc.source_hash {
            out.push(fact(
                "build settings",
                format!(
                    "PEP 552 hash-based (hash 0x{h:016x}, check_source={})",
                    pyc.check_source()
                ),
                true,
                ".pyc header",
            ));
        } else {
            let ts = if pyc.timestamp != 0 {
                crate::util::ctime_utc(pyc.timestamp as i64)
            } else {
                "0".into()
            };
            out.push(fact(
                "build settings",
                format!(
                    "PEP 552 timestamp-based (mtime {}, source {} bytes)",
                    ts, pyc.source_size
                ),
                true,
                ".pyc header",
            ));
        }
        out.push(fact(
            "symbols",
            format!("{} code objects", pyc.funcs.len()),
            true,
            "marshal",
        ));
        return out;
    }
    let Some(file) = obj.file.as_ref() else {
        return out;
    };
    // What the compilers wrote down.
    comment(obj, &mut out);
    let mut dwarf_seen = dwarf(file, "DWARF", &mut out);
    if let Some((p, is_pdb)) = debug {
        if is_pdb {
            pdb(p, &mut out);
        } else if !dwarf_seen
            && let Ok(bytes) = std::fs::read(p)
            && let Ok(f) = object::File::parse(&*bytes)
        {
            dwarf_seen = dwarf(&f, "DWARF in the debug file", &mut out);
        }
    }
    let _ = dwarf_seen;
    match file {
        // (An OS/2 LX module rebuilt as PE: its own facts, not the PE's.)
        object::File::Pe32(_) if obj.format_name.starts_with("lx") => lx(obj, &mut out),
        object::File::Pe32(_) | object::File::Pe64(_) => pe(obj, &mut out),
        object::File::MachO32(_) | object::File::MachO64(_) => macho(obj, &mut out),
        _ if obj.is_elf() => elf(obj, &mut out),
        _ => {}
    }
    go(obj, &mut out);
    // Packed: who by, or the signs of it; a payload after the image.
    crate::packing::facts(obj, &mut out);
    // Inferred, where nothing recorded it (and for C-like code: Go's and
    // Rust's compilers set frames up their own way).
    let other_language = out.iter().any(|f| {
        f.what == "compiler" && (f.value.starts_with("Go ") || f.value.starts_with("rustc"))
    });
    if !other_language && !out.iter().any(|f| f.what == "optimization" && f.certain) {
        optimization(obj, functions, &mut out);
    }
    if !out.iter().any(|f| f.what == "compiler") {
        compiler_guess(obj, &mut out);
    }
    // ELF's .comment names every compiler whose code was linked in, the C
    // runtime's start-up files too: where the debug information names the
    // program's compiler, the other ones are those files'.
    let own: Vec<String> = out
        .iter()
        .filter(|f| f.what == "compiler" && f.source.contains("producer"))
        .filter_map(|f| f.value.split_whitespace().next().map(str::to_string))
        .collect();
    // Without it: GCC beside another compiler in `.comment` is the start-up
    // files' (a system's C runtime is built with GCC; a program built with
    // GCC names only it).
    let own = if own.is_empty() {
        let listed: Vec<&str> = out
            .iter()
            .filter(|f| f.what == "compiler" && f.source == ".comment")
            .map(|f| f.value.as_str())
            .collect();
        let others: Vec<String> = listed
            .iter()
            .filter(|v| !v.starts_with("GCC "))
            .filter_map(|v| v.split_whitespace().next().map(str::to_string))
            .collect();
        if others.len() < listed.len() && !others.is_empty() {
            others
        } else {
            own
        }
    } else {
        own
    };
    if !own.is_empty() {
        for f in out.iter_mut() {
            if f.what == "compiler"
                && f.source == ".comment"
                && !own.iter().any(|o| f.value.starts_with(o.as_str()))
            {
                f.what = "C runtime";
                f.value = format!("start-up files built with {}", f.value);
            }
        }
    }
    // A guess where the same thing is recorded.
    let recorded: Vec<&'static str> = out.iter().filter(|f| f.certain).map(|f| f.what).collect();
    out.retain(|f| {
        f.certain || !(matches!(f.what, "C runtime" | "optimization") && recorded.contains(&f.what))
    });
    // A guessed compiler family where one is recorded (the Visual Studio
    // release a recorded version came with stays).
    let compiler_known = out.iter().any(|f| f.what == "compiler" && f.certain);
    out.retain(|f| {
        f.certain || f.what != "compiler" || !compiler_known || f.value.starts_with("Visual Studio")
    });
    // The same fact from two places: keep the first.
    let mut seen: Vec<(&'static str, String)> = Vec::new();
    out.retain(|f| {
        let k = (f.what, f.value.clone());
        if seen.contains(&k) {
            false
        } else {
            seen.push(k);
            true
        }
    });
    out
}

/// `kire --build`.
pub fn dump(obj: &Obj, debug: Option<(&Path, bool)>, functions: &[u64], out: &mut String) {
    use std::fmt::Write as _;
    let facts = detect(obj, debug, functions);
    let _ = writeln!(out);
    if facts.is_empty() {
        let _ = writeln!(out, "Build: nothing recorded, and nothing to go by");
        return;
    }
    let w = facts.iter().map(|f| f.what.len()).max().unwrap_or(0);
    for (certain, title) in [
        (
            true,
            "Build (recorded in the binary or its debug information):",
        ),
        (
            false,
            "Build (probable: inferred from the code and what it uses):",
        ),
    ] {
        let these: Vec<&Fact> = facts.iter().filter(|f| f.certain == certain).collect();
        if these.is_empty() {
            continue;
        }
        let _ = writeln!(out, "{title}");
        for f in these {
            let _ = writeln!(out, "  {:w$}  {}  [{}]", f.what, f.value, f.source);
        }
    }
}

// ---------------------------------------------------------------------------
// ELF
// ---------------------------------------------------------------------------

/// ELF `.comment`: `GCC: (Ubuntu 13.2.0-23ubuntu4) 13.2.0`, `clang version
/// 18.1.3`, `Linker: LLD 18.1.3`, `rustc version 1.79.0`.
fn comment(obj: &Obj, out: &mut Vec<Fact>) {
    let Some(s) = obj.sections.iter().find(|s| s.name == ".comment") else {
        return;
    };
    for part in s.data.split(|&b| b == 0) {
        let t = String::from_utf8_lossy(part).trim().to_string();
        if t.is_empty() {
            continue;
        }
        if let Some(l) = t.strip_prefix("Linker: ") {
            out.push(fact("linker", l, true, ".comment"));
        } else if let Some(c) = compiler_name(&t) {
            out.push(fact("compiler", c, true, ".comment"));
        }
    }
}

/// A compiler identification string, tidied: `GCC 13.2.0 (Ubuntu
/// 13.2.0-23ubuntu4)`, `Clang 18.1.3`, `rustc 1.79.0`.
fn compiler_name(t: &str) -> Option<String> {
    if let Some(rest) = t.strip_prefix("GCC: ") {
        // `(Ubuntu 13.2.0-23ubuntu4) 13.2.0`
        if let Some((who, ver)) = rest.rsplit_once(") ") {
            return Some(format!("GCC {} {})", ver.trim(), who.trim()));
        }
        return Some(format!("GCC {}", rest.trim()));
    }
    if let Some(i) = t.find("clang version ") {
        let ver = t[i + 14..].split_whitespace().next().unwrap_or("");
        let vendor = t[..i].trim();
        return Some(if vendor.is_empty() {
            format!("Clang {ver}")
        } else {
            format!("Clang {ver} ({vendor})")
        });
    }
    if let Some(rest) = t.strip_prefix("rustc version ") {
        return Some(format!("rustc {}", rest.trim()));
    }
    if t.starts_with("Go ")
        || t.contains("Intel(R)")
        || t.contains("icx")
        || t.contains("Tiny C")
        || t.contains("tcc")
        || t.contains("Watcom")
        || t.contains("Borland")
        || t.contains("Embarcadero")
        || t.contains("Swift")
    {
        return Some(t.to_string());
    }
    None
}

fn elf(obj: &Obj, out: &mut Vec<Fact>) {
    use object::read::elf::{FileHeader, ProgramHeader};
    let (phdrs, endian, e_type): (Vec<(u32, u32)>, object::Endianness, u16) =
        match obj.file.as_ref() {
            Some(object::File::Elf64(f)) => {
                let e = f.endian();
                (
                    f.elf_program_headers()
                        .iter()
                        .map(|p| (p.p_type(e).0, p.p_flags(e).0))
                        .collect(),
                    e,
                    f.elf_header().e_type(e).0,
                )
            }
            Some(object::File::Elf32(f)) => {
                let e = f.endian();
                (
                    f.elf_program_headers()
                        .iter()
                        .map(|p| (p.p_type(e).0, p.p_flags(e).0))
                        .collect(),
                    e,
                    f.elf_header().e_type(e).0,
                )
            }
            _ => return,
        };
    let has = |t: u32| phdrs.iter().any(|p| p.0 == t);
    // What PT_INTERP names, from the file.
    let pt_interp: Option<String> = {
        let span = match obj.file.as_ref() {
            Some(object::File::Elf64(f)) => f
                .elf_program_headers()
                .iter()
                .find(|p| p.p_type(endian) == object::elf::PT_INTERP)
                .map(|p| (p.p_offset(endian), p.p_filesz(endian))),
            Some(object::File::Elf32(f)) => f
                .elf_program_headers()
                .iter()
                .find(|p| p.p_type(endian) == object::elf::PT_INTERP)
                .map(|p| (p.p_offset(endian) as u64, p.p_filesz(endian) as u64)),
            _ => None,
        };
        span.and_then(|(o, n)| obj.data.get(o as usize..(o + n) as usize))
            .map(|b| String::from_utf8_lossy(b).trim_end_matches('\0').to_string())
            .filter(|t| !t.is_empty())
    };
    // (Its section, or the program header where the section headers
    // don't say: a packer's or protector's file.)
    let interp = obj
        .sections
        .iter()
        .find(|s| s.name == ".interp")
        .map(|s| {
            String::from_utf8_lossy(&s.data)
                .trim_end_matches('\0')
                .to_string()
        })
        .or_else(|| pt_interp.clone());
    let dynamic = dynamic_entries(obj, endian);
    let flags_1 = dynamic
        .iter()
        .find(|d| d.0 == 0x6fff_fffb)
        .map_or(0, |d| d.1);
    let flags = dynamic.iter().find(|d| d.0 == 30).map_or(0, |d| d.1);
    let src = "program headers";
    let osabi = obj.data.get(7).copied().unwrap_or(0);
    if let Some((os, certain, source)) = elf_os(obj, osabi, interp.as_deref(), endian) {
        out.push(fact("target", os, certain, source));
    }
    // An AROS program is an ELF relocatable file its loader places and
    // relocates (kire lays it out as the loader does, which makes it
    // an executable in the project): not a static, fixed-address one.
    if osabi == 15 {
        out.push(fact(
            "linker options",
            "relocatable (-r): AROS's loader places it anywhere and relocates it; libraries are called through their bases",
            true,
            "ELF OS/ABI 15, type REL",
        ));
    } else if e_type == object::elf::ET_EXEC.0 {
        out.push(fact(
            "linker options",
            "not position-independent (-no-pie)",
            true,
            "ELF type EXEC",
        ));
    } else if e_type == object::elf::ET_DYN.0 && (interp.is_some() || flags_1 & 0x0800_0000 != 0) {
        out.push(fact(
            "linker options",
            "position-independent executable (-pie)",
            true,
            "ELF type DYN with an interpreter",
        ));
    }
    if interp.is_none()
        && !has(object::elf::PT_DYNAMIC.0)
        && e_type == object::elf::ET_EXEC.0
        && osabi != 15
    {
        out.push(fact(
            "linker options",
            "statically linked (-static)",
            true,
            "no interpreter, no dynamic section",
        ));
    }
    if has(object::elf::PT_DYNAMIC.0)
        && interp.is_none()
        && e_type == object::elf::ET_DYN.0
        && flags_1 & 0x0800_0000 != 0
    {
        out.push(fact(
            "linker options",
            "static PIE (-static-pie)",
            true,
            "DF_1_PIE without an interpreter",
        ));
    }
    let now = flags & 0x8 != 0 || flags_1 & 0x1 != 0;
    if has(object::elf::PT_GNU_RELRO.0) {
        out.push(fact(
            "hardening",
            if now {
                "full RELRO (-z relro -z now)"
            } else {
                "partial RELRO (-z relro)"
            },
            true,
            "PT_GNU_RELRO, DT_FLAGS",
        ));
    } else if has(object::elf::PT_DYNAMIC.0) {
        out.push(fact("hardening", "no RELRO (-z norelro)", true, src));
    }
    if let Some(&(_, f)) = phdrs.iter().find(|p| p.0 == object::elf::PT_GNU_STACK.0) {
        out.push(fact(
            "hardening",
            if f & object::elf::PF_X.0 != 0 {
                "executable stack (-z execstack)"
            } else {
                "non-executable stack"
            },
            true,
            "PT_GNU_STACK",
        ));
    }
    if let Some(i) = &interp {
        let rt = if i.contains("ld-musl") {
            "musl"
        } else if i.contains("ld-linux") || i.contains("ld64.so") || i.contains("ld.so") {
            "glibc"
        } else {
            ""
        };
        if !rt.is_empty() {
            out.push(fact("C runtime", format!("{rt} ({i})"), true, ".interp"));
        }
    }
    // .note.gnu.property: CET (x86) and BTI/PAC (AArch64).
    for s in obj
        .sections
        .iter()
        .filter(|s| s.name == ".note.gnu.property")
    {
        for (name, ty, desc) in notes(&s.data, endian) {
            if name != b"GNU" || ty != 5 {
                continue;
            }
            for (pt, val) in properties(&desc, endian, obj.bits64) {
                match (pt, obj.arch) {
                    (0xc000_0002, crate::model::Arch::X86 | crate::model::Arch::X86_64) => {
                        let mut f = Vec::new();
                        if val & 1 != 0 {
                            f.push("IBT");
                        }
                        if val & 2 != 0 {
                            f.push("shadow stack");
                        }
                        if !f.is_empty() {
                            out.push(fact(
                                "hardening",
                                format!("CET: {} (-fcf-protection)", f.join(", ")),
                                true,
                                ".note.gnu.property",
                            ));
                        }
                    }
                    (0xc000_0000, crate::model::Arch::Aarch64) => {
                        let mut f = Vec::new();
                        if val & 1 != 0 {
                            f.push("BTI");
                        }
                        if val & 2 != 0 {
                            f.push("PAC");
                        }
                        if !f.is_empty() {
                            out.push(fact(
                                "hardening",
                                format!("{} (-mbranch-protection)", f.join(", ")),
                                true,
                                ".note.gnu.property",
                            ));
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    // .note.ABI-tag: the oldest kernel it runs on.
    for s in obj.sections.iter().filter(|s| s.name == ".note.ABI-tag") {
        for (name, ty, desc) in notes(&s.data, endian) {
            if name == b"GNU" && ty == 1 && desc.len() >= 16 {
                let w = |i: usize| u32_at(&desc[i..], endian);
                if w(0) == 0 {
                    out.push(fact(
                        "target",
                        format!("Linux {}.{}.{} or later", w(4), w(8), w(12)),
                        true,
                        ".note.ABI-tag",
                    ));
                }
            }
        }
    }
    // Calls the compiler adds.
    let imported = imported_names(obj);
    if imported
        .iter()
        .any(|n| n == "__stack_chk_fail" || n == "__stack_chk_fail_local")
    {
        out.push(fact(
            "hardening",
            "stack protector (-fstack-protector or stronger)",
            true,
            "calls __stack_chk_fail",
        ));
    }
    let chk: Vec<&String> = imported
        .iter()
        .filter(|n| n.starts_with("__") && n.ends_with("_chk") && !n.contains("stack_chk"))
        .collect();
    if !chk.is_empty() {
        out.push(fact(
            "hardening",
            format!(
                "_FORTIFY_SOURCE ({} checked functions, e.g. {})",
                chk.len(),
                chk[0]
            ),
            true,
            "calls the _chk functions",
        ));
    }
    // (`obj.sections` leaves the symbol table out, as objdump -h does.)
    let symtab = obj
        .file
        .as_ref()
        .is_some_and(|f| object::Object::symbol_table(f).is_some());
    out.push(fact(
        "symbols",
        if symtab {
            "not stripped"
        } else {
            "stripped (-s): no symbol table"
        },
        true,
        ".symtab",
    ));
    if obj.sections.iter().any(|s| s.name == ".gnu_debuglink") {
        out.push(fact(
            "debug information",
            "in a separate file (.gnu_debuglink)",
            true,
            ".gnu_debuglink",
        ));
    }
    elf_modinfo(obj, out);
    elf_annobin(obj, endian, out);
}

/// Parse Linux kernel module `.modinfo` section (NUL-separated `key=value` entries).
fn elf_modinfo(obj: &Obj, out: &mut Vec<Fact>) {
    let Some(sec) = obj.sections.iter().find(|s| s.name == ".modinfo" && !s.data.is_empty()) else {
        return;
    };
    parse_modinfo_bytes(&sec.data, out);
}

fn parse_modinfo_bytes(data: &[u8], out: &mut Vec<Fact>) {
    for raw in data.split(|&b| b == 0) {
        if raw.is_empty() {
            continue;
        }
        let entry = String::from_utf8_lossy(raw);
        let Some((k, v)) = entry.split_once('=') else {
            continue;
        };
        let v = v.trim();
        if v.is_empty() {
            continue;
        }
        match k {
            "name" => out.push(fact("module", format!("name: {v}"), true, ".modinfo")),
            "vermagic" => out.push(fact("target", format!("vermagic: {v}"), true, ".modinfo")),
            "license" => out.push(fact("module", format!("license: {v}"), true, ".modinfo")),
            "description" => out.push(fact("module", format!("description: {v}"), true, ".modinfo")),
            "author" => out.push(fact("module", format!("author: {v}"), true, ".modinfo")),
            "depends" => out.push(fact("module", format!("depends: {v}"), true, ".modinfo")),
            "retpoline" if v == "Y" => {
                out.push(fact("hardening", "retpoline (-mindirect-branch=thunk-extern)", true, ".modinfo"));
            }
            "intree" if v == "Y" => {
                out.push(fact("module", "in-tree kernel module", true, ".modinfo"));
            }
            _ => {}
        }
    }
}

/// Parse GCC / Clang annobin notes in `.gnu.build.attributes*` sections
/// (Fedora / RHEL / CentOS / Rocky Linux builds).
fn elf_annobin(obj: &Obj, endian: object::Endianness, out: &mut Vec<Fact>) {
    let mut annobin_notes = Vec::new();
    for s in obj
        .sections
        .iter()
        .filter(|s| s.name.starts_with(".gnu.build.attributes") && !s.data.is_empty())
    {
        for (name, ty, _desc) in notes(&s.data, endian) {
            if ty == 0x100 || ty == 0x101 {
                annobin_notes.push(name);
            }
        }
    }
    if annobin_notes.is_empty() {
        return;
    }
    let parsed = parse_annobin_notes(&annobin_notes);
    for (what, val) in parsed {
        out.push(fact(what, val, true, ".gnu.build.attributes"));
    }
}

fn parse_annobin_notes(names: &[Vec<u8>]) -> Vec<(&'static str, String)> {
    let mut out: Vec<(&'static str, String)> = Vec::new();
    let mut push_unique = |what: &'static str, val: String| {
        if !out.iter().any(|(w, v)| *w == what && v == &val) {
            out.push((what, val));
        }
    };
    for raw in names {
        // Annobin note names start with `GA` followed by type char (`*` numeric, `$` string, `+` bool, `!` bool-false).
        if raw.len() < 4 || &raw[..2] != b"GA" {
            continue;
        }
        let kind = raw[2];
        let body = &raw[3..];
        let body_str = String::from_utf8_lossy(body);
        if kind == b'$' {
            // Version/tool note, e.g. `3p1gcc 13.2.1 20231011` or `3p1clang 17.0.6`.
            if let Some(rest) = body_str
                .strip_prefix("3p1")
                .or_else(|| body_str.strip_prefix("3a1"))
                .or_else(|| body_str.strip_prefix("3c1"))
            {
                let rest = rest.trim_matches('\0').trim();
                if !rest.is_empty() && (rest.starts_with("gcc") || rest.starts_with("clang") || rest.starts_with("llvm")) {
                    push_unique("compiler", format!("{rest} (annobin)"));
                }
            }
        } else if kind == b'+' {
            let attr = body_str.trim_matches('\0');
            if attr.starts_with("stack_clash") {
                push_unique("hardening", "-fstack-clash-protection".into());
            } else if attr.starts_with("glibcxx_assertions") {
                push_unique("hardening", "-D_GLIBCXX_ASSERTIONS".into());
            }
        } else if kind == b'*' {
            // Numeric attributes: `GOW\0<le-u32>`, `FORTIFY\0<byte>`, `stack_prot\0<byte>`, `cf_protection\0<byte>`, `PIC\0<byte>`
            if let Some(nul) = body.iter().position(|&b| b == 0) {
                let key = &body[..nul];
                let val_bytes = &body[nul + 1..];
                let val: u32 = match val_bytes.len() {
                    1 => val_bytes[0] as u32,
                    2 => u16::from_le_bytes([val_bytes[0], val_bytes[1]]) as u32,
                    4.. => u32::from_le_bytes([
                        val_bytes[0],
                        val_bytes[1],
                        val_bytes[2],
                        val_bytes[3],
                    ]),
                    _ => continue,
                };
                match key {
                    b"GOW" => {
                        let opt = (val >> 9) & 0x7;
                        let flag = match opt {
                            0 => "-O0",
                            1 => "-O1",
                            2 => "-O2",
                            3 => "-O3",
                            4 => "-Os",
                            5 => "-Ofast",
                            6 => "-Og",
                            _ => "",
                        };
                        if !flag.is_empty() {
                            push_unique("optimization", flag.into());
                        }
                    }
                    b"stack_prot" if val > 0 => {
                        let mode = match val {
                            1 => "-fstack-protector",
                            2 => "-fstack-protector-all",
                            3 => "-fstack-protector-strong",
                            4 => "-fstack-protector-explicit",
                            _ => "-fstack-protector",
                        };
                        push_unique("hardening", mode.into());
                    }
                    b"FORTIFY" if val > 0 => {
                        push_unique("hardening", format!("-D_FORTIFY_SOURCE={val}"));
                    }
                    b"cf_protection" if val > 0 => {
                        let mode = match val {
                            1 => "-fcf-protection=none",
                            4 => "-fcf-protection=branch",
                            5 => "-fcf-protection=return",
                            8 => "-fcf-protection=full",
                            _ => "-fcf-protection",
                        };
                        push_unique("hardening", mode.into());
                    }
                    b"PIC" if val > 0 => {
                        let mode = match val {
                            1 | 2 => "-fPIC",
                            3 | 4 => "-fPIE",
                            _ => "-fPIC",
                        };
                        push_unique("options", mode.into());
                    }
                    _ => {}
                }
            }
        }
    }
    out
}

/// The operating system an ELF file is for: (name, certain, where from):
/// its OS/ABI byte, its notes (GNU's ABI tag, Android's, the BSDs'), or
/// its interpreter's path; Linux's kernel modules by their `.modinfo`.
fn elf_os(
    obj: &Obj,
    osabi: u8,
    interp: Option<&str>,
    e: object::Endianness,
) -> Option<(String, bool, &'static str)> {
    let by_abi = match osabi {
        1 => Some("HP-UX"),
        2 => Some("NetBSD"),
        3 => Some("Linux"),
        4 => Some("GNU Hurd"),
        6 => Some("Solaris"),
        7 => Some("AIX"),
        8 => Some("IRIX"),
        9 => Some("FreeBSD"),
        12 => Some("OpenBSD"),
        13 => Some("OpenVMS"),
        14 => Some("HP NonStop Kernel"),
        15 => Some("AROS"),
        16 => Some("FenixOS"),
        17 => Some("CloudABI"),
        255 => Some("standalone (no operating system)"),
        _ => None,
    };
    if let Some(os) = by_abi {
        return Some((os.to_string(), true, "ELF OS/ABI"));
    }
    if obj.sections.iter().any(|s| s.name == ".modinfo")
        && obj
            .sections
            .iter()
            .any(|s| s.name == ".gnu.linkonce.this_module")
    {
        return Some(("Linux (kernel module)".into(), true, ".modinfo"));
    }
    for s in obj.sections.iter().filter(|s| s.name.starts_with(".note")) {
        for (name, ty, desc) in notes(&s.data, e) {
            let os = match (name.as_slice(), ty) {
                (b"GNU", 1) if desc.len() >= 16 => {
                    let v = |i: usize| u32_at(&desc[i * 4..], e);
                    let os = match v(0) {
                        0 => "Linux",
                        1 => "GNU Hurd",
                        2 => "Solaris",
                        3 => "FreeBSD",
                        _ => continue,
                    };
                    format!("{os} {}.{}.{} or later", v(1), v(2), v(3))
                }
                (b"Android", 1) if desc.len() >= 4 => {
                    format!("Android (API level {})", u32_at(&desc, e))
                }
                (b"FreeBSD", 1) => "FreeBSD".into(),
                (b"NetBSD", 1) => "NetBSD".into(),
                (b"OpenBSD", 1) => "OpenBSD".into(),
                _ => continue,
            };
            return Some((os, true, "ELF note"));
        }
    }
    let i = interp?;
    let os = if i.contains("ld-linux") || i.contains("ld-musl") || i.starts_with("/lib/ld64.so") {
        "Linux"
    } else if i.contains("/system/bin/linker") {
        "Android"
    } else if i.contains("ld-elf.so") {
        "FreeBSD"
    } else {
        return None;
    };
    Some((os.into(), false, "its interpreter"))
}

fn u32_at(b: &[u8], e: object::Endianness) -> u32 {
    let a: [u8; 4] = b[..4].try_into().unwrap_or_default();
    match e {
        object::Endianness::Little => u32::from_le_bytes(a),
        object::Endianness::Big => u32::from_be_bytes(a),
    }
}

fn u64_at(b: &[u8], e: object::Endianness) -> u64 {
    let a: [u8; 8] = b[..8].try_into().unwrap_or_default();
    match e {
        object::Endianness::Little => u64::from_le_bytes(a),
        object::Endianness::Big => u64::from_be_bytes(a),
    }
}

/// The notes in a note section: (name, type, description).
fn notes(d: &[u8], e: object::Endianness) -> Vec<(Vec<u8>, u32, Vec<u8>)> {
    let mut out = Vec::new();
    let mut i = 0;
    let pad = |n: usize| (n + 3) & !3;
    while i + 12 <= d.len() {
        let nsz = u32_at(&d[i..], e) as usize;
        let dsz = u32_at(&d[i + 4..], e) as usize;
        let ty = u32_at(&d[i + 8..], e);
        let n0 = i + 12;
        let d0 = n0 + pad(nsz);
        if d0 + dsz > d.len() {
            break;
        }
        let name = d[n0..n0 + nsz]
            .iter()
            .copied()
            .take_while(|&b| b != 0)
            .collect();
        out.push((name, ty, d[d0..d0 + dsz].to_vec()));
        i = d0 + pad(dsz).max(dsz);
        // 64-bit property notes are 8-aligned.
        i = (i + 3) & !3;
    }
    out
}

/// GNU properties: (type, 32-bit value).
fn properties(d: &[u8], e: object::Endianness, bits64: bool) -> Vec<(u32, u32)> {
    let mut out = Vec::new();
    let align = if bits64 { 8 } else { 4 };
    let mut i = 0;
    while i + 8 <= d.len() {
        let t = u32_at(&d[i..], e);
        let sz = u32_at(&d[i + 4..], e) as usize;
        if i + 8 + sz > d.len() {
            break;
        }
        if sz >= 4 {
            out.push((t, u32_at(&d[i + 8..], e)));
        }
        i += 8 + sz.div_ceil(align) * align;
    }
    out
}

/// The dynamic section's (tag, value) entries.
fn dynamic_entries(obj: &Obj, e: object::Endianness) -> Vec<(u64, u64)> {
    let Some(s) = obj.sections.iter().find(|s| s.name == ".dynamic") else {
        return Vec::new();
    };
    let w = if obj.bits64 { 8 } else { 4 };
    s.data
        .chunks_exact(2 * w)
        .map(|c| {
            if w == 8 {
                (u64_at(c, e), u64_at(&c[8..], e))
            } else {
                (u32_at(c, e) as u64, u32_at(&c[4..], e) as u64)
            }
        })
        .take_while(|d| d.0 != 0)
        .collect()
}

/// Names of the functions it imports.
pub(crate) fn imported_names(obj: &Obj) -> Vec<String> {
    let Some(file) = obj.file.as_ref() else {
        return Vec::new();
    };
    let mut v: Vec<String> = file
        .imports()
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|i| match i.name() {
            object::NameOrOrdinal::Name(n) => Some(String::from_utf8_lossy(n).into_owned()),
            _ => None,
        })
        .collect();
    // Static binaries: the functions themselves.
    use object::ObjectSymbol;
    v.extend(
        file.symbols()
            .take(200_000)
            .filter(|s| s.is_definition() && s.kind() == object::SymbolKind::Text)
            .filter_map(|s| s.name().ok())
            .filter(|n| n.contains("_chk"))
            .map(str::to_string),
    );
    v.sort();
    v.dedup();
    v
}

// ---------------------------------------------------------------------------
// DWARF
// ---------------------------------------------------------------------------

/// The compile units' producers (`GNU C17 13.2.0 -mtune=generic -O2 -g`)
/// and languages. Returns whether there was DWARF.
fn dwarf(file: &object::File, source: &str, out: &mut Vec<Fact>) -> bool {
    let Some(d) = crate::lines::load_dwarf_sections(file) else {
        return false;
    };
    // producer -> (units, language, DWARF version, units of the program
    // rather than of the runtime's start-up files and libraries)
    let mut seen: Vec<(String, usize, Option<gimli::DwLang>, u16, usize)> = Vec::new();
    let mut units = d.units();
    let mut n = 0;
    while let Ok(Some(h)) = units.next() {
        n += 1;
        if n > 20_000 {
            break;
        }
        let version = h.version();
        let Ok(u) = d.unit(h) else { continue };
        let mut cur = u.entries();
        let Ok(Some(root)) = cur.next_dfs() else {
            continue;
        };
        let producer = root
            .attr_value(gimli::DW_AT_producer)
            .and_then(|v| d.attr_string(&u, v).ok())
            .and_then(|r| {
                gimli::Reader::to_string_lossy(&r)
                    .ok()
                    .map(|s| s.into_owned())
            });
        let lang = match root.attr_value(gimli::DW_AT_language) {
            Some(gimli::AttributeValue::Language(l)) => Some(l),
            _ => None,
        };
        let name = root
            .attr_value(gimli::DW_AT_name)
            .and_then(|v| d.attr_string(&u, v).ok())
            .and_then(|r| {
                gimli::Reader::to_string_lossy(&r)
                    .ok()
                    .map(|s| s.into_owned())
            })
            .unwrap_or_default();
        let mine = usize::from(!is_runtime_source(&name));
        let Some(p) = producer else { continue };
        match seen.iter_mut().find(|s| s.0 == p) {
            Some(s) => {
                s.1 += 1;
                s.4 += mine;
            }
            None => seen.push((p, 1, lang, version, mine)),
        }
    }
    if n == 0 {
        return false;
    }
    let version = seen.first().map_or(0, |s| s.3);
    if version > 0 {
        out.push(fact(
            "debug information",
            format!("DWARF {version}"),
            true,
            source,
        ));
    }
    // The assembler's units (crt files) say little.
    seen.retain(|s| !s.0.starts_with("GNU AS") && !s.0.contains("assembler"));
    // The program's own units first.
    seen.sort_by(|a, b| b.4.cmp(&a.4).then(b.1.cmp(&a.1)));
    let total: usize = seen.iter().map(|s| s.1).sum();
    let mine_total: usize = seen.iter().map(|s| s.4).sum();
    for (p, count, lang, _, mine) in seen.iter().take(4) {
        let src = if total > 1 {
            format!("{source} producer, {count} of {total} units")
        } else {
            format!("{source} producer")
        };
        let (compiler, language, options) = split_producer(p);
        // Units of the C runtime and libraries linked in: said briefly.
        if *mine == 0 && mine_total > 0 {
            if let Some(c) = compiler {
                let o = options
                    .iter()
                    .rev()
                    .find(|o| o.starts_with("-O"))
                    .cloned()
                    .unwrap_or_default();
                out.push(fact(
                    "C runtime",
                    format!("start-up files and libraries built with {c} {o}")
                        .trim_end()
                        .to_string(),
                    true,
                    src,
                ));
            }
            continue;
        }
        if let Some(c) = compiler {
            out.push(fact("compiler", c, true, src.clone()));
        }
        if let Some(l) = language.or_else(|| lang.map(lang_name)) {
            out.push(fact("language", l, true, src.clone()));
        }
        if !options.is_empty() {
            if let Some(o) = options.iter().rev().find(|o| o.starts_with("-O")) {
                out.push(fact("optimization", o.clone(), true, src.clone()));
            } else if options.iter().any(|o| o == "-g" || o.starts_with("-g")) {
                out.push(fact("optimization", "-O0 (no -O given)", true, src.clone()));
            }
            out.push(fact("options", options.join(" "), true, src));
        }
    }
    true
}

/// A compile unit of the C runtime's or a toolchain library's rather than
/// the program's, by its source path.
fn is_runtime_source(name: &str) -> bool {
    let n = name.replace('\\', "/");
    [
        "mingw-w64-crt",
        "/crt/",
        "libgcc",
        "libiberty",
        "libstdc++",
        "winpthreads",
        "glibc",
        "csu/",
        "sysdeps/",
        "/rustc/",
        "compiler-rt",
        "vctools/crt",
        "crtstuff",
    ]
    .iter()
    .any(|p| n.contains(p))
}

/// `GNU C17 13.2.0 -mtune=generic -O2` -> (`GCC 13.2.0`, `C17`, options);
/// `clang version 18.1.3 (...)` -> (`Clang 18.1.3`, none, options if the
/// command line was recorded).
fn split_producer(p: &str) -> (Option<String>, Option<String>, Vec<String>) {
    let words: Vec<&str> = p.split_whitespace().collect();
    let options: Vec<String> = words
        .iter()
        .skip_while(|w| !w.starts_with('-'))
        .filter(|w| w.starts_with('-'))
        .map(|w| w.to_string())
        .collect();
    if words.first() == Some(&"GNU") && words.len() >= 3 {
        // GNU C17 13.2.0 / GNU C++17 13.2.0 / GNU Fortran2008 ...
        let lang = words[1].to_string();
        let ver = words[2];
        return (Some(format!("GCC {ver}")), Some(lang), options);
    }
    if let Some(c) = compiler_name(p) {
        return (Some(c), None, options);
    }
    if p.contains("rustc") {
        return (
            Some(p.split(" (").next().unwrap_or(p).to_string()),
            Some("Rust".into()),
            Vec::new(),
        );
    }
    if p.starts_with("Go ") || p.starts_with("go") {
        return (Some(p.to_string()), Some("Go".into()), Vec::new());
    }
    (Some(p.to_string()), None, Vec::new())
}

fn lang_name(l: gimli::DwLang) -> String {
    let s = l.static_string().unwrap_or("DW_LANG_?");
    s.trim_start_matches("DW_LANG_")
        .replace("C_plus_plus", "C++")
        .replace('_', "")
}

// ---------------------------------------------------------------------------
// PDB
// ---------------------------------------------------------------------------

/// The compiler records of the program's own object files (not the C
/// runtime's from libraries): versions, languages, the command lines.
fn pdb(path: &Path, out: &mut Vec<Fact>) {
    let Ok(f) = std::fs::File::open(path) else {
        return;
    };
    let Ok(mut pdb) = pdb2::PDB::open(f) else {
        return;
    };
    out.push(fact(
        "debug information",
        format!(
            "PDB ({})",
            path.file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default()
        ),
        true,
        "debug file",
    ));
    let ids = pdb.id_information().ok();
    let mut id_finder = ids.as_ref().map(|i| i.finder());
    if let (Some(ids), Some(f)) = (&ids, id_finder.as_mut()) {
        let mut it = ids.iter();
        while let Ok(Some(_)) = it.next() {
            f.update(&it);
        }
    }
    // A string, with the substrings long ones are split into before it.
    let id_string = |idx: pdb2::IdIndex| -> Option<String> {
        let f = id_finder.as_ref()?;
        let one = |i: pdb2::IdIndex| -> Option<(String, Option<pdb2::IdIndex>)> {
            match f.find(i).ok()?.parse().ok()? {
                pdb2::IdData::String(s) => Some((s.name.to_string().into_owned(), s.substrings)),
                _ => None,
            }
        };
        let (last, subs) = one(idx)?;
        let mut whole = String::new();
        if let Some(l) = subs
            && let Ok(item) = f.find(l)
            && let Ok(pdb2::IdData::StringList(list)) = item.parse()
        {
            for t in list.substrings {
                if let Some((part, _)) = one(pdb2::IdIndex(t.0)) {
                    whole.push_str(&part);
                }
            }
        }
        whole.push_str(&last);
        Some(whole)
    };
    let Ok(dbi) = pdb.debug_information() else {
        return;
    };
    let Ok(mut modules) = dbi.modules() else {
        return;
    };
    // (compiler, language, flags) -> object files; command line -> count.
    let mut compilers: Vec<(String, String, usize)> = Vec::new();
    let mut flags: Vec<(&'static str, usize)> = Vec::new();
    let mut lines: Vec<(String, usize)> = Vec::new();
    let mut own = 0;
    let x64 = matches!(
        dbi.machine_type(),
        Ok(pdb2::MachineType::Amd64 | pdb2::MachineType::Arm64)
    );
    while let Ok(Some(m)) = modules.next() {
        let lib = m.object_file_name().to_string().to_ascii_lowercase();
        if lib.ends_with(".lib")
            || lib.contains("* linker *")
            || lib.is_empty() && m.module_name().to_string().contains("Linker")
        {
            continue;
        }
        let Ok(Some(info)) = pdb.module_info(&m) else {
            continue;
        };
        let Ok(mut syms) = info.symbols() else {
            continue;
        };
        own += 1;
        let mut n = 0;
        while let Ok(Some(s)) = syms.next() {
            n += 1;
            if n > 64 {
                break;
            }
            match s.parse() {
                Ok(pdb2::SymbolData::CompileFlags(c)) => {
                    let v = c.backend_version;
                    let name = c.version_string.to_string().into_owned();
                    let ver = format!(
                        "{}.{}.{}{}",
                        v.major,
                        v.minor,
                        v.build,
                        v.qfe.map(|q| format!(".{q}")).unwrap_or_default()
                    );
                    let compiler = if name.contains("Microsoft") {
                        format!("MSVC {ver} ({name})")
                    } else {
                        compiler_name(&name).unwrap_or_else(|| format!("{name} ({ver})"))
                    };
                    let lang = format!("{:?}", c.language).replace("Cpp", "C++");
                    match compilers
                        .iter_mut()
                        .find(|x| x.0 == compiler && x.1 == lang)
                    {
                        Some(x) => x.2 += 1,
                        None => compilers.push((compiler, lang, 1)),
                    }
                    for (on, f) in [
                        (c.flags.security_checks, "/GS (buffer security checks)"),
                        (c.flags.sdl, "/sdl (additional security checks)"),
                        (
                            c.flags.link_time_codegen,
                            "/GL (whole program optimization, LTCG)",
                        ),
                        (c.flags.pgo, "profile-guided optimization (/LTCG:PGO)"),
                        // Always set for x64 code.
                        (c.flags.hot_patch && !x64, "/hotpatch"),
                        (c.flags.edit_and_continue, "/ZI (edit and continue)"),
                    ] {
                        if on {
                            match flags.iter_mut().find(|x| x.0 == f) {
                                Some(x) => x.1 += 1,
                                None => flags.push((f, 1)),
                            }
                        }
                    }
                }
                Ok(pdb2::SymbolData::BuildInfo(b)) => {
                    // LF_BUILDINFO: cwd, tool, source, pdb, command line.
                    if let Some(f) = id_finder.as_ref()
                        && let Ok(item) = f.find(b.id)
                        && let Ok(pdb2::IdData::BuildInfo(bi)) = item.parse()
                        && let Some(&arg) = bi.arguments.get(4)
                        && let Some(cmd) = id_string(arg)
                    {
                        let cmd = tidy_command_line(&cmd);
                        if !cmd.is_empty() {
                            match lines.iter_mut().find(|x| x.0 == cmd) {
                                Some(x) => x.1 += 1,
                                None => lines.push((cmd, 1)),
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
    let of = |n: usize| {
        if own > 1 {
            format!("PDB compile records, {n} of {own} object files")
        } else {
            "PDB compile records".to_string()
        }
    };
    compilers.sort_by_key(|c| std::cmp::Reverse(c.2));
    for (c, l, n) in compilers.iter().take(3) {
        out.push(fact("compiler", c.clone(), true, of(*n)));
        if let Some(minor) = c
            .strip_prefix("MSVC 19.")
            .and_then(|r| r.split('.').next())
            .and_then(|m| m.parse::<u32>().ok())
        {
            out.push(fact("compiler", vs_of_cl(minor), false, "MSVC version"));
        }
        out.push(fact("language", l.clone(), true, of(*n)));
    }
    for (f, n) in flags {
        out.push(fact("options", f, true, of(n)));
    }
    lines.sort_by_key(|l| std::cmp::Reverse(l.1));
    for (l, n) in lines.iter().take(2) {
        if let Some(o) = l.split_whitespace().rfind(|w| {
            let w = w.trim_start_matches(['-', '/']);
            w.starts_with('O') && w.len() <= 3
        }) {
            out.push(fact(
                "optimization",
                o,
                true,
                format!(
                    "PDB command line, {n} object file{}",
                    if *n == 1 { "" } else { "s" }
                ),
            ));
        }
        out.push(fact(
            "options",
            l.clone(),
            true,
            format!(
                "PDB command line, {n} object file{}",
                if *n == 1 { "" } else { "s" }
            ),
        ));
        let crt = l
            .split_whitespace()
            .find_map(|w| match w.trim_start_matches(['-', '/']) {
                "MT" => Some("static CRT (/MT)"),
                "MTd" => Some("static debug CRT (/MTd)"),
                "MD" => Some("CRT as DLLs (/MD)"),
                "MDd" => Some("debug CRT as DLLs (/MDd)"),
                _ => None,
            });
        if let Some(c) = crt {
            out.push(fact("C runtime", c, true, "PDB command line"));
        }
    }
}

/// A compiler command line without what only names files and directories
/// (`-I`, `-Fo`, `-Fd`, the source).
fn tidy_command_line(cmd: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    let mut skip = false;
    for w in cmd.split_whitespace() {
        if skip {
            skip = false;
            continue;
        }
        let bare = w.trim_start_matches(['-', '/']);
        if w == "-I" || w == "/I" || w == "-external:I" {
            skip = true;
            continue;
        }
        let path_like =
            |s: &str| s.contains(':') && s.contains('\\') || s.contains('/') && !w.starts_with('/');
        if ["I", "Fo", "Fd", "Fp", "external:I", "FS", "Fa", "Fe"]
            .iter()
            .any(|p| bare.starts_with(p) && bare.len() > p.len() && path_like(&bare[p.len()..]))
            || bare.starts_with("I") && bare.len() > 1 && path_like(&bare[1..])
        {
            continue;
        }
        if !(w.starts_with('-') || w.starts_with('/')) {
            continue;
        }
        out.push(w);
    }
    out.join(" ")
}

/// The Visual Studio release a cl.exe 19.`minor` came with.
fn vs_of_cl(minor: u32) -> String {
    match minor {
        0 => "Visual Studio 2015".into(),
        10..=16 => "Visual Studio 2017".into(),
        20..=29 => "Visual Studio 2019".into(),
        30..=49 => format!("Visual Studio 2022 17.{}", minor - 30),
        50..=59 => "Visual Studio 2026".into(),
        _ => "a Visual Studio later than 2026".into(),
    }
}

/// The Visual Studio release an MSVC build number (the Rich header's)
/// came with. Approximate: releases share some builds.
fn visual_studio(build: u32) -> Option<&'static str> {
    Some(match build {
        23026..=24999 => "Visual Studio 2015",
        25000..=25599 => "Visual Studio 2017 15.0–15.3",
        25600..=26999 => "Visual Studio 2017 15.5–15.8",
        27000..=27499 => "Visual Studio 2017 15.9",
        27500..=27999 => "Visual Studio 2019 16.0–16.2",
        28000..=28999 => "Visual Studio 2019 16.3–16.6",
        29000..=29999 => "Visual Studio 2019 16.7–16.9",
        30000..=30199 => "Visual Studio 2019 16.10–16.11",
        30200..=30999 => "Visual Studio 2022 17.0",
        31000..=31299 => "Visual Studio 2022 17.1",
        31300..=31599 => "Visual Studio 2022 17.2",
        31600..=31899 => "Visual Studio 2022 17.3",
        31900..=32199 => "Visual Studio 2022 17.4",
        32200..=32499 => "Visual Studio 2022 17.5",
        32500..=32799 => "Visual Studio 2022 17.6",
        32800..=33099 => "Visual Studio 2022 17.7",
        33100..=33499 => "Visual Studio 2022 17.8",
        33500..=33799 => "Visual Studio 2022 17.9",
        33800..=34099 => "Visual Studio 2022 17.10",
        34100..=34399 => "Visual Studio 2022 17.11",
        34400..=34799 => "Visual Studio 2022 17.12",
        34800..=35199 => "Visual Studio 2022 17.13",
        35200..=35499 => "Visual Studio 2022 17.14",
        35500..=39999 => "Visual Studio 2026",
        _ => return None,
    })
}

// ---------------------------------------------------------------------------
// PE
// ---------------------------------------------------------------------------

/// An OS/2 LX module: what the note its rebuilt image carries says (the
/// module, its objects, what could not be carried over).
fn lx(obj: &Obj, out: &mut Vec<Fact>) {
    out.push(fact("target", "OS/2 (32-bit, LX)", true, "LX header"));
    if let Some(s) = obj.sections.iter().find(|s| s.name == ".rsolx") {
        let note = String::from_utf8_lossy(&s.data);
        if let Some(rest) = note.strip_prefix("kire LX: ") {
            out.push(fact(
                "module",
                rest.to_string(),
                true,
                "LX header and tables",
            ));
        }
    }
}

fn pe(obj: &Obj, out: &mut Vec<Fact>) {
    use object::LittleEndian as LE;
    use object::pe;
    use object::read::pe::ImageOptionalHeader;
    let (linker, dllch, chars, subsystem, base, dirs) = match obj.file.as_ref() {
        Some(object::File::Pe32(f)) => {
            let h = f.nt_headers();
            let o = &h.optional_header;
            (
                (o.major_linker_version(), o.minor_linker_version()),
                o.dll_characteristics(),
                h.file_header.characteristics.get(LE),
                o.subsystem(),
                o.image_base(),
                f.data_directories(),
            )
        }
        Some(object::File::Pe64(f)) => {
            let h = f.nt_headers();
            let o = &h.optional_header;
            (
                (o.major_linker_version(), o.minor_linker_version()),
                o.dll_characteristics(),
                h.file_header.characteristics.get(LE),
                o.subsystem(),
                o.image_base(),
                f.data_directories(),
            )
        }
        _ => return,
    };
    let read = |rva: u32, len: usize| -> Option<Vec<u8>> {
        let a = base + rva as u64;
        let s = obj
            .sections
            .iter()
            .find(|s| s.contents && a >= s.vma && a.checked_add(len as u64).is_some_and(|e| e <= s.vma + s.data.len() as u64))?;
        let o = (a - s.vma) as usize;
        Some(s.data[o..o + len].to_vec())
    };
    let rich = rich_header(obj.data);
    let msvc = !rich.is_empty();
    // The linker's version field: MSVC's link (14.x), GNU ld (2.x), lld-link.
    let (lmaj, lmin) = linker;
    let lsrc = "PE optional header";
    if lmaj >= 6 {
        out.push(fact(
            "linker",
            format!("linker version {lmaj}.{lmin:02}"),
            true,
            lsrc,
        ));
        if msvc && lmaj == 14 {
            out.push(fact(
                "linker",
                format!("Microsoft link.exe 14.{lmin} ({})", vs_of_minor(lmin)),
                false,
                lsrc,
            ));
        } else if !msvc && lmaj == 14 && lmin == 0 {
            // Microsoft's linker always writes a Rich header.
            out.push(fact(
                "linker",
                "LLVM lld-link (version 14.0 and no Rich header)",
                false,
                lsrc,
            ));
            out.push(fact(
                "compiler",
                "Clang or another LLVM compiler targeting MSVC (lld-link)",
                false,
                "linker",
            ));
        }
    } else if lmaj == 2 {
        out.push(fact(
            "linker",
            format!("linker version {lmaj}.{lmin}"),
            true,
            lsrc,
        ));
        out.push(fact(
            "linker",
            format!("GNU ld 2.{lmin} (binutils; MinGW)"),
            false,
            lsrc,
        ));
    }
    // One line per tool: its builds, and how many object files each made.
    let mut tools: Vec<(String, Vec<(u16, u32)>)> = Vec::new();
    for (prod, build, count) in &rich {
        if let Some(t) = rich_tool(*prod) {
            match tools.iter_mut().find(|x| x.0 == t) {
                Some(x) => x.1.push((*build, *count)),
                None => tools.push((t, vec![(*build, *count)])),
            }
        }
    }
    for (t, mut builds) in tools {
        builds.sort_by_key(|b| std::cmp::Reverse(b.0));
        let list: Vec<String> = builds
            .iter()
            .map(|(b, n)| {
                format!(
                    "build {b} ({n} object file{})",
                    if *n == 1 { "" } else { "s" }
                )
            })
            .collect();
        out.push(fact(
            "toolchain",
            format!("{t}: {}", list.join(", ")),
            true,
            "Rich header",
        ));
    }
    if msvc
        && !out
            .iter()
            .any(|f| f.what == "compiler" && f.value.starts_with("MSVC"))
        && let Some(b) = rich
            .iter()
            .filter(|r| matches!(r.0, 0x104 | 0x105))
            .map(|r| r.1)
            .max()
        && let Some(vs) = visual_studio(b as u32)
    {
        out.push(fact(
            "compiler",
            format!("Microsoft Visual C++ ({vs})"),
            false,
            "Rich header build numbers",
        ));
    }
    // What the linker was asked for.
    let lo = "linker options";
    let hdr = "PE header";
    let dc = |f: pe::DllFlags| dllch.0 & f.0 != 0;
    if dc(pe::IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE) {
        out.push(fact(lo, "ASLR (/DYNAMICBASE)", true, hdr));
    } else {
        out.push(fact(lo, "no ASLR (/DYNAMICBASE:NO)", true, hdr));
    }
    if dc(pe::IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA) {
        out.push(fact(lo, "high-entropy ASLR (/HIGHENTROPYVA)", true, hdr));
    }
    if dc(pe::IMAGE_DLLCHARACTERISTICS_NX_COMPAT) {
        out.push(fact(lo, "DEP (/NXCOMPAT)", true, hdr));
    }
    if dc(pe::IMAGE_DLLCHARACTERISTICS_GUARD_CF) {
        out.push(fact(lo, "Control Flow Guard (/guard:cf)", true, hdr));
    }
    if dc(pe::IMAGE_DLLCHARACTERISTICS_NO_SEH) {
        out.push(fact(lo, "no SEH handlers", true, hdr));
    }
    if chars.0 & pe::IMAGE_FILE_LARGE_ADDRESS_AWARE.0 != 0 && !obj.bits64 {
        out.push(fact(lo, "/LARGEADDRESSAWARE", true, hdr));
    }
    let target = match subsystem {
        pe::IMAGE_SUBSYSTEM_NATIVE => Some("Windows (kernel mode)"),
        pe::IMAGE_SUBSYSTEM_WINDOWS_GUI | pe::IMAGE_SUBSYSTEM_WINDOWS_CUI => Some("Windows"),
        pe::IMAGE_SUBSYSTEM_WINDOWS_CE_GUI => Some("Windows CE"),
        pe::IMAGE_SUBSYSTEM_EFI_APPLICATION
        | pe::IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER
        | pe::IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER
        | pe::IMAGE_SUBSYSTEM_EFI_ROM => Some("UEFI"),
        pe::IMAGE_SUBSYSTEM_XBOX => Some("Xbox"),
        _ => None,
    };
    if let Some(t) = target {
        out.push(fact("target", t, true, "PE subsystem"));
    }
    match subsystem {
        pe::IMAGE_SUBSYSTEM_WINDOWS_GUI => out.push(fact(lo, "/SUBSYSTEM:WINDOWS", true, hdr)),
        pe::IMAGE_SUBSYSTEM_WINDOWS_CUI => out.push(fact(lo, "/SUBSYSTEM:CONSOLE", true, hdr)),
        pe::IMAGE_SUBSYSTEM_NATIVE => out.push(fact(lo, "/SUBSYSTEM:NATIVE (a driver)", true, hdr)),
        pe::IMAGE_SUBSYSTEM_EFI_APPLICATION => {
            out.push(fact(lo, "/SUBSYSTEM:EFI_APPLICATION", true, hdr))
        }
        _ => {}
    }
    // The load configuration: the /GS cookie, CFG, SafeSEH.
    if let Some(d) = dirs.get(pe::IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG)
        && d.virtual_address.get(LE) != 0
        && let Some(lc) = read(
            d.virtual_address.get(LE),
            (d.size.get(LE) as usize).clamp(4, 0x140),
        )
    {
        let size = u32::from_le_bytes(lc[..4].try_into().unwrap_or_default()) as usize;
        let at = |o: usize, w: usize| -> Option<u64> {
            if o + w > size.min(lc.len()) {
                return None;
            }
            Some(if w == 8 {
                u64::from_le_bytes(lc[o..o + 8].try_into().ok()?)
            } else {
                u32::from_le_bytes(lc[o..o + 4].try_into().ok()?) as u64
            })
        };
        let (cookie, guard, seh) = if obj.bits64 {
            (at(0x58, 8), at(0x90, 4), None)
        } else {
            (at(0x3c, 4), at(0x58, 4), at(0x44, 4))
        };
        if cookie.is_some_and(|c| c != 0) {
            out.push(fact(
                "hardening",
                "/GS security cookie",
                true,
                "load configuration",
            ));
        }
        if let Some(g) = guard {
            if g & 0x100 != 0 {
                out.push(fact(
                    "hardening",
                    "code instrumented for Control Flow Guard (/guard:cf)",
                    true,
                    "load configuration",
                ));
            }
            if g & 0x0040_0000 != 0 {
                out.push(fact(
                    "hardening",
                    "EH continuation metadata (/guard:ehcont)",
                    true,
                    "load configuration",
                ));
            }
        }
        if seh.is_some_and(|n| n > 0) {
            out.push(fact(lo, "/SAFESEH", true, "load configuration"));
        }
    }
    // The debug directory: PDB path, LTCG/PGO, reproducible build, CET.
    if let Some(d) = dirs.get(pe::IMAGE_DIRECTORY_ENTRY_DEBUG)
        && d.virtual_address.get(LE) != 0
        && let Some(dd) = read(d.virtual_address.get(LE), d.size.get(LE) as usize)
    {
        for e in dd.as_chunks::<28>().0.iter() {
            let w = |o: usize| u32::from_le_bytes(e[o..o + 4].try_into().unwrap_or_default());
            let (ty, size, rva) = (w(12), w(16) as usize, w(20));
            let data = read(rva, size.min(4096));
            match ty {
                2 => {
                    if let Some(b) = data
                        && b.len() > 24
                        && &b[..4] == b"RSDS"
                    {
                        let p: Vec<u8> = b[24..].iter().copied().take_while(|&c| c != 0).collect();
                        out.push(fact(
                            "debug information",
                            format!("PDB at build time: {}", String::from_utf8_lossy(&p)),
                            true,
                            "debug directory (CodeView)",
                        ));
                    }
                }
                12 => {
                    if let Some(b) = data
                        && b.len() >= 20
                    {
                        let n = |i: usize| {
                            u32::from_le_bytes(b[i * 4..i * 4 + 4].try_into().unwrap_or_default())
                        };
                        out.push(fact(
                            "options",
                            format!("object files: {} C/C++, {} with /GS, {} with /sdl, {} with /guard:cf", n(1), n(2), n(3), n(4)),
                            true,
                            "debug directory (VC_FEATURE)",
                        ));
                    }
                }
                13 => {
                    if let Some(b) = data
                        && b.len() >= 4
                    {
                        let sig = u32::from_le_bytes(b[..4].try_into().unwrap_or_default());
                        let what = match sig {
                            0x4C54_4347 => "whole program optimization (/GL, /LTCG)",
                            0x5047_5500 | 0x5047_4F00 => {
                                "profile-guided optimization (/LTCG:PGOptimize)"
                            }
                            0x5047_4900 => "profile-guided instrumentation (/LTCG:PGInstrument)",
                            _ => "",
                        };
                        if !what.is_empty() {
                            out.push(fact("optimization", what, true, "debug directory (POGO)"));
                        }
                    }
                }
                16 => out.push(fact(
                    lo,
                    "reproducible build (/Brepro)",
                    true,
                    "debug directory (REPRO)",
                )),
                20 => {
                    if let Some(b) = data
                        && b.len() >= 4
                        && b[0] & 1 != 0
                    {
                        out.push(fact(
                            lo,
                            "CET shadow stack compatible (/CETCOMPAT)",
                            true,
                            "debug directory",
                        ));
                    }
                }
                _ => {}
            }
        }
    }
    // The C runtime, from the DLLs it imports.
    let libs: Vec<String> = obj
        .file
        .as_ref()
        .map(|f| {
            let mut v: Vec<String> = f
                .imports()
                .into_iter()
                .flatten()
                .flatten()
                .map(|i| String::from_utf8_lossy(i.library()).to_ascii_lowercase())
                .collect();
            v.sort();
            v.dedup();
            v
        })
        .unwrap_or_default();
    let has = |p: &str| libs.iter().any(|l| l.starts_with(p));
    let rt = "C runtime";
    if has("ucrtbased") || has("vcruntime140d") || has("msvcp140d") {
        out.push(fact(
            rt,
            "debug CRT, as a DLL (/MDd)",
            true,
            "imports ucrtbased/vcruntime140d",
        ));
    } else if has("vcruntime") || has("api-ms-win-crt") || has("ucrtbase") {
        out.push(fact(
            rt,
            "Universal CRT and vcruntime as DLLs (/MD)",
            true,
            "imports vcruntime/ucrt",
        ));
    } else if has("msvcrt.dll") {
        out.push(fact(
            rt,
            "msvcrt.dll (Windows system C runtime: inbox Windows, MinGW, or old Visual C++)",
            true,
            "imports msvcrt.dll",
        ));
    } else if has("msvcr") {
        let l = libs
            .iter()
            .find(|l| l.starts_with("msvcr"))
            .cloned()
            .unwrap_or_default();
        out.push(fact(
            rt,
            format!("Visual C++ runtime DLL ({l}, /MD)"),
            true,
            "imports",
        ));
    } else if msvc && !libs.is_empty() {
        out.push(fact(
            rt,
            "static CRT (/MT): no CRT DLL imported",
            false,
            "Rich header, imports",
        ));
    }
    if has("msvcp") {
        out.push(fact(
            "language",
            "C++ (Microsoft C++ standard library DLL)",
            true,
            "imports msvcp",
        ));
    }
    if has("libstdc++") || has("libgcc_s") || has("libwinpthread") {
        out.push(fact(
            "compiler",
            "MinGW GCC (imports its runtime DLLs)",
            false,
            "imports libgcc/libstdc++/libwinpthread",
        ));
    }
    // GCC's identification strings, which MinGW keeps in .rdata.
    let mut idents: Vec<String> = Vec::new();
    for s in obj.sections.iter().filter(|s| s.contents && !s.code) {
        let mut i = 0;
        while let Some(p) = find(&s.data[i..], b"GCC: (") {
            let start = i + p;
            let end = s.data[start..]
                .iter()
                .position(|&b| b == 0)
                .map_or(s.data.len(), |e| start + e);
            let t = String::from_utf8_lossy(&s.data[start..end]).to_string();
            if !idents.contains(&t) && idents.len() < 4 {
                idents.push(t);
            }
            i = end.max(start + 1);
        }
    }
    for t in idents {
        if let Some(c) = compiler_name(&t) {
            out.push(fact("compiler", c, true, "GCC identification string"));
        }
    }
    // PE VS_VERSIONINFO version resource fields.
    const WANT_VER: &[&str] = &[
        "ProductName",
        "ProductVersion",
        "FileDescription",
        "FileVersion",
        "CompanyName",
        "OriginalFilename",
        "InternalName",
        "LegalCopyright",
    ];
    for (k, v) in crate::strings::pe_version_info(obj) {
        if WANT_VER.iter().any(|w| w.eq_ignore_ascii_case(&k)) {
            out.push(fact(
                "version",
                format!("{k}: {v}"),
                true,
                "PE version resource",
            ));
        }
    }
}

fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    h.windows(n.len()).position(|w| w == n)
}

/// The Visual Studio release a link.exe 14.x minor version came with.
fn vs_of_minor(m: u8) -> String {
    match m {
        0 => "Visual Studio 2015".into(),
        10..=16 => "Visual Studio 2017".into(),
        20..=29 => "Visual Studio 2019".into(),
        30..=49 => format!("Visual Studio 2022 17.{}", m - 30),
        50..=59 => "Visual Studio 2026".into(),
        60.. => "a Visual Studio later than 2026".into(),
        _ => "Visual Studio".into(),
    }
}

/// The Rich header MSVC's linker writes: the tools that made the object
/// files and libraries linked in, as (product id, build, count).
pub fn rich_header(data: &[u8]) -> Vec<(u16, u16, u32)> {
    let mut out = Vec::new();
    if data.len() < 0x40 || &data[..2] != b"MZ" {
        return out;
    }
    let lfanew = u32::from_le_bytes(data[0x3c..0x40].try_into().unwrap_or_default()) as usize;
    let end = lfanew.min(data.len()).min(0x1000);
    let Some(rich) = (0x40..end.saturating_sub(4))
        .step_by(4)
        .find(|&i| &data[i..i + 4] == b"Rich")
    else {
        return out;
    };
    if rich + 8 > data.len() {
        return out;
    }
    let key = u32::from_le_bytes(data[rich + 4..rich + 8].try_into().unwrap_or_default());
    let dword = |i: usize| u32::from_le_bytes(data[i..i + 4].try_into().unwrap_or_default());
    let Some(dans) = (0x40..rich)
        .step_by(4)
        .rev()
        .find(|&i| dword(i) ^ key == 0x536e_6144)
    else {
        return out;
    };
    let mut i = dans + 16;
    while i + 8 <= rich {
        let id = dword(i) ^ key;
        let count = dword(i + 4) ^ key;
        out.push(((id >> 16) as u16, id as u16, count));
        i += 8;
    }
    out
}

/// The tool a Rich header product id stands for (Visual Studio 2015 and
/// later; older ones by number).
fn rich_tool(prod: u16) -> Option<String> {
    Some(
        match prod {
            0 | 1 => return None,
            0xff => "resource compiler (cvtres)",
            0x100 => "export file",
            0x101 => "import library",
            0x102 => "Microsoft linker",
            0x103 => "MASM assembler",
            0x104 => "MSVC C compiler",
            0x105 => "MSVC C++ compiler",
            0x106 | 0x107 => "MSVC compiler (C++/CLI)",
            0x108 => "MSVC C compiler, link-time code generation",
            0x109 => "MSVC C++ compiler, link-time code generation",
            0x10a => "MSVC compiler (MSIL, LTCG)",
            0x10b | 0x10c => "MSVC compiler, PGO instrumentation",
            0x10d | 0x10e => "MSVC compiler, PGO optimized",
            p if p < 0xff => return Some(format!("tool {p:#x} (Visual Studio 2013 or older)")),
            p => return Some(format!("tool {p:#x}")),
        }
        .to_string(),
    )
}

// ---------------------------------------------------------------------------
// Mach-O
// ---------------------------------------------------------------------------

fn macho(obj: &Obj, out: &mut Vec<Fact>) {
    let cmds: Vec<(u32, Vec<u8>)> = match obj.file.as_ref() {
        Some(object::File::MachO64(f)) => f
            .macho_load_commands()
            .ok()
            .map(|mut it| {
                let mut v = Vec::new();
                while let Ok(Some(c)) = it.next() {
                    v.push((c.cmd().0, c.raw_data().to_vec()));
                }
                v
            })
            .unwrap_or_default(),
        Some(object::File::MachO32(f)) => f
            .macho_load_commands()
            .ok()
            .map(|mut it| {
                let mut v = Vec::new();
                while let Ok(Some(c)) = it.next() {
                    v.push((c.cmd().0, c.raw_data().to_vec()));
                }
                v
            })
            .unwrap_or_default(),
        _ => return,
    };
    let w = |b: &[u8], o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap_or_default());
    let ver = |v: u32| format!("{}.{}.{}", v >> 16, (v >> 8) & 0xff, v & 0xff);
    for (cmd, b) in cmds {
        match cmd {
            // LC_BUILD_VERSION
            0x32 if b.len() >= 24 => {
                let platform = match w(&b, 8) {
                    1 => "macOS",
                    2 => "iOS",
                    3 => "tvOS",
                    4 => "watchOS",
                    6 => "Mac Catalyst",
                    7 => "iOS simulator",
                    11 => "visionOS",
                    _ => "Apple platform",
                };
                out.push(fact(
                    "target",
                    format!(
                        "{platform} {} or later, SDK {}",
                        ver(w(&b, 12)),
                        ver(w(&b, 16))
                    ),
                    true,
                    "LC_BUILD_VERSION",
                ));
                let n = w(&b, 20) as usize;
                for i in 0..n {
                    let o = 24 + i * 8;
                    if o + 8 > b.len() {
                        break;
                    }
                    let tool = match w(&b, o) {
                        1 => ("compiler", "clang"),
                        2 => ("compiler", "swiftc"),
                        3 => ("linker", "ld"),
                        4 => ("linker", "lld"),
                        _ => continue,
                    };
                    let v = w(&b, o + 4);
                    out.push(fact(
                        tool.0,
                        format!("{} {}", tool.1, ver(v)),
                        true,
                        "LC_BUILD_VERSION",
                    ));
                }
            }
            // LC_VERSION_MIN_MACOSX / IPHONEOS
            0x24 | 0x25 if b.len() >= 16 => {
                let p = if cmd == 0x24 { "macOS" } else { "iOS" };
                out.push(fact(
                    "target",
                    format!("{p} {} or later, SDK {}", ver(w(&b, 8)), ver(w(&b, 12))),
                    true,
                    "LC_VERSION_MIN",
                ));
            }
            _ => {}
        }
    }
}

// ---------------------------------------------------------------------------
// Go
// ---------------------------------------------------------------------------

fn go(obj: &Obj, out: &mut Vec<Fact>) {
    let Some(b) = crate::langmeta::go::build_info(obj) else {
        return;
    };
    out.push(fact(
        "compiler",
        format!("Go {}", b.version.trim_start_matches("go")),
        true,
        "Go build information",
    ));
    for (k, v) in &b.settings {
        if k.starts_with("vcs.") || k == "-compiler" {
            if k == "vcs.revision" || k == "vcs.time" || k == "vcs.modified" {
                out.push(fact(
                    "build settings",
                    format!("{k}={v}"),
                    true,
                    "Go build information",
                ));
            }
            continue;
        }
        out.push(fact(
            "build settings",
            format!("{k}={v}"),
            true,
            "Go build information",
        ));
    }
}

// ---------------------------------------------------------------------------
// Inferred
// ---------------------------------------------------------------------------

/// The optimization level, from the functions' prologues: unoptimized code
/// sets up a frame pointer and stores its arguments in the frame first
/// (`push rbp; mov rbp, rsp; mov [rbp-0x14], edi`), MSVC's /Od spills its
/// register arguments to their home slots (`mov [rsp+8], rcx`).
fn optimization(obj: &Obj, functions: &[u64], out: &mut Vec<Fact>) {
    use crate::model::Arch;
    if functions.len() < 4 || !matches!(obj.arch, Arch::X86 | Arch::X86_64) {
        return;
    }
    let msvc = matches!(
        obj.file.as_ref(),
        Some(object::File::Pe32(_) | object::File::Pe64(_))
    ) && !rich_header(obj.data).is_empty();
    let code = |a: u64| -> Option<&[u8]> {
        let s = obj
            .sections
            .iter()
            .find(|s| s.code && a >= s.vma && a < s.vma + s.data.len() as u64)?;
        let o = (a - s.vma) as usize;
        Some(&s.data[o..(o + 48).min(s.data.len())])
    };
    let (mut total, mut frame, mut spill) = (0usize, 0usize, 0usize);
    for &a in functions.iter().take(20_000) {
        let Some(b) = code(a) else { continue };
        let b = b.strip_prefix(&[0xf3, 0x0f, 0x1e, 0xfa][..]).unwrap_or(b);
        let b = b.strip_prefix(&[0xf3, 0x0f, 0x1e, 0xfb][..]).unwrap_or(b);
        total += 1;
        let fp = b.starts_with(&[0x55, 0x48, 0x89, 0xe5])
            || b.starts_with(&[0x55, 0x89, 0xe5])
            || b.starts_with(&[0x55, 0x8b, 0xec])
            || b.starts_with(&[0x55, 0x48, 0x8b, 0xec]);
        if fp {
            frame += 1;
        }
        // An argument register stored right away: to [rbp-x] (gcc/clang
        // -O0), or to its home slot [rsp+8..0x20] (MSVC /Od).
        let window = &b[..b.len().min(24)];
        let to_frame = window
            .windows(3)
            .any(|w| matches!(w, [0x89, 0x7d | 0x75 | 0x55 | 0x4d, _]) && w[2] >= 0x80);
        let home = window.windows(5).any(|w| {
            matches!(
                w,
                [0x48, 0x89, 0x4c | 0x54, 0x24, 0x08 | 0x10]
                    | [0x89, 0x4c | 0x54, 0x24, 0x08 | 0x10, _]
            ) || matches!(w, [0x4c, 0x89, 0x44 | 0x4c, 0x24, 0x18 | 0x20])
        });
        if (fp && to_frame) || home {
            spill += 1;
        }
    }
    if total < 4 {
        return;
    }
    let pct = |n: usize| n * 100 / total;
    let src = format!("function prologues ({total} functions)");
    if pct(spill) >= 40 {
        let o = if msvc { "/Od" } else { "-O0" };
        out.push(fact(
            "optimization",
            format!(
                "unoptimized ({o}): {}% of functions store their arguments in the frame first",
                pct(spill)
            ),
            false,
            src,
        ));
    } else {
        let o = if msvc { "/O1 or /O2" } else { "-O1 or higher" };
        out.push(fact(
            "optimization",
            format!("optimized ({o}): {}% of functions store their arguments in the frame first, {}% set up a frame pointer", pct(spill), pct(frame)),
            false,
            src,
        ));
    }
}

/// The compiler family when nothing names it: from the runtime it uses and
/// the traces its startup code leaves.
fn compiler_guess(obj: &Obj, out: &mut Vec<Fact>) {
    let names = imported_names(obj);
    let has = |n: &str| names.iter().any(|x| x == n);
    let pe = matches!(
        obj.file.as_ref(),
        Some(object::File::Pe32(_) | object::File::Pe64(_))
    );
    let rdata_has = |needle: &[u8]| {
        obj.sections
            .iter()
            .any(|s| s.contents && !s.code && find(&s.data, needle).is_some())
    };
    if pe {
        if rdata_has(b"Mingw-w64 runtime failure") || rdata_has(b"Mingw runtime failure") {
            out.push(fact(
                "compiler",
                "MinGW-w64 GCC",
                false,
                "MinGW runtime messages",
            ));
        } else if !rich_header(obj.data).is_empty() {
            out.push(fact(
                "compiler",
                "Microsoft Visual C++",
                false,
                "Rich header",
            ));
        } else if rdata_has(b"Go build ID") || rdata_has(b"runtime.main") {
            out.push(fact("compiler", "Go", false, "Go runtime strings"));
        } else if rdata_has(b"Borland") || rdata_has(b"Embarcadero") || rdata_has(b"System.TObject") {
            out.push(fact(
                "compiler",
                "Delphi / Borland C++Builder",
                false,
                "Borland/Delphi runtime strings",
            ));
        } else if rdata_has(b"WATCOM") || rdata_has(b"Open Watcom") {
            out.push(fact("compiler", "Open Watcom", false, "Watcom runtime strings"));
        } else if rdata_has(b"__intel_security_cookie") || rdata_has(b"__intel_new_feature_proc_init") {
            out.push(fact("compiler", "Intel C/C++ (icc/icx)", false, "Intel runtime symbols"));
        }
        return;
    }
    if has("__libc_start_main") || has("__libc_start_main@GLIBC_2.34") {
        out.push(fact(
            "compiler",
            "GCC or Clang (glibc startup code)",
            false,
            "imports __libc_start_main",
        ));
    }
    if rdata_has(b"rust_panic") || rdata_has(b"/rustc/") {
        out.push(fact("compiler", "rustc", false, "Rust runtime strings"));
    }
    if has("swift_allocObject")
        || obj.sections.iter().any(|s| s.name.starts_with("__swift5_") || s.name.starts_with("swift5_"))
    {
        out.push(fact("compiler", "Swift", false, "Swift runtime/metadata"));
    }
    if rdata_has(b"__intel_security_cookie") || rdata_has(b"__intel_new_feature_proc_init") {
        out.push(fact("compiler", "Intel C/C++ (icc/icx)", false, "Intel runtime symbols"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn producers() {
        let (c, l, o) = split_producer(
            "GNU C17 13.2.0 -mtune=generic -march=x86-64 -g -O2 -fstack-protector-strong",
        );
        assert_eq!(c.as_deref(), Some("GCC 13.2.0"));
        assert_eq!(l.as_deref(), Some("C17"));
        assert_eq!(
            o,
            [
                "-mtune=generic",
                "-march=x86-64",
                "-g",
                "-O2",
                "-fstack-protector-strong"
            ]
        );
        let (c, _, o) = split_producer("Ubuntu clang version 18.1.3 (1ubuntu1)");
        assert_eq!(c.as_deref(), Some("Clang 18.1.3 (Ubuntu)"));
        assert!(o.is_empty());
        assert_eq!(
            compiler_name("GCC: (Ubuntu 13.2.0-23ubuntu4) 13.2.0").as_deref(),
            Some("GCC 13.2.0 (Ubuntu 13.2.0-23ubuntu4)")
        );
    }

    #[test]
    fn command_lines() {
        assert_eq!(
            tidy_command_line(
                "-c -ID:\\src\\inc -Zi -nologo -W3 -O2 -MD -FoD:\\out\\x.obj -FdD:\\out\\vc.pdb -I C:\\x -DNDEBUG x.cpp"
            ),
            "-c -Zi -nologo -W3 -O2 -MD -DNDEBUG"
        );
        assert_eq!(visual_studio(33523), Some("Visual Studio 2022 17.9"));
    }

    #[test]
    fn annobin_notes_parsed() {
        let gow_o2: u32 = 2 << 9;
        let mut gow = b"GA*GOW\0".to_vec();
        gow.extend_from_slice(&gow_o2.to_le_bytes());
        let names = vec![
            b"GA$3p1gcc 13.2.1 20231011\0".to_vec(),
            gow,
            b"GA*stack_prot\0\x03".to_vec(),
            b"GA*FORTIFY\0\x02".to_vec(),
            b"GA+stack_clash\0".to_vec(),
        ];
        let parsed = parse_annobin_notes(&names);
        assert!(parsed.contains(&("compiler", "gcc 13.2.1 20231011 (annobin)".into())));
        assert!(parsed.contains(&("optimization", "-O2".into())));
        assert!(parsed.contains(&("hardening", "-fstack-protector-strong".into())));
        assert!(parsed.contains(&("hardening", "-D_FORTIFY_SOURCE=2".into())));
        assert!(parsed.contains(&("hardening", "-fstack-clash-protection".into())));
    }

    #[test]
    fn modinfo_parsed() {
        let data = b"name=dm_zero\0license=GPL\0description=dummy target\0author=Jana Saout\0depends=dm-mod\0retpoline=Y\0intree=Y\0vermagic=6.18.0 SMP\0";
        let mut out = Vec::new();
        parse_modinfo_bytes(data, &mut out);
        let texts: Vec<&str> = out.iter().map(|f| f.value.as_str()).collect();
        assert!(texts.contains(&"name: dm_zero"));
        assert!(texts.contains(&"license: GPL"));
        assert!(texts.contains(&"description: dummy target"));
        assert!(texts.contains(&"author: Jana Saout"));
        assert!(texts.contains(&"depends: dm-mod"));
        assert!(texts.contains(&"retpoline (-mindirect-branch=thunk-extern)"));
        assert!(texts.contains(&"in-tree kernel module"));
        assert!(texts.contains(&"vermagic: 6.18.0 SMP"));
    }
}
