//! What languages and libraries a binary was built from, from the metadata
//! their compilers and runtimes leave in it, stripped or not:
//!
//! - Go: every function's name, size and source position (`pclntab`), and
//!   the Go version, main module and dependencies (`.go.buildinfo`);
//! - Rust: the crates it was built with and their versions, and the
//!   compiler's commit, from the source paths panic messages carry;
//! - Objective-C: the classes and their methods (`-[Class method]`), with
//!   the code of each method;
//! - .NET: whether the code is managed (its methods are not machine code).

pub mod go;
pub mod objc;
pub mod rust;

use crate::model::Obj;

/// What was found about a binary's language and libraries.
#[derive(Clone, Debug, Default)]
pub struct LangInfo {
    /// "Go", "Rust", "Objective-C", ".NET".
    pub languages: Vec<String>,
    /// Facts to show: ("Go version", "go1.22.1"), ...
    pub facts: Vec<(String, String)>,
    /// Libraries (modules, crates) it was built with: (name, version).
    pub deps: Vec<(String, String)>,
}

impl LangInfo {
    pub fn is_empty(&self) -> bool {
        self.languages.is_empty()
    }

    /// One line: `Go go1.22.1, module github.com/cli/cli/v2, 75 modules`.
    pub fn summary(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        for (k, v) in &self.facts {
            parts.push(format!("{k} {v}"));
        }
        if !self.deps.is_empty() {
            parts.push(format!("built with {} libraries", self.deps.len()));
        }
        format!("{}: {}", self.languages.join(", "), parts.join(", "))
    }
}

/// `kire --lang`: languages, versions, libraries.
pub fn dump(obj: &Obj, out: &mut String) {
    use std::fmt::Write as _;
    let info = detect(obj);
    let _ = writeln!(out);
    if info.is_empty() {
        let _ = writeln!(
            out,
            "Languages: not recognized (Go, Rust, Objective-C, .NET and C++ leave traces, and ELF files name their compiler)"
        );
        return;
    }
    let _ = writeln!(out, "Languages: {}", info.languages.join(", "));
    for (k, v) in &info.facts {
        let _ = writeln!(out, "  {k}: {v}");
    }
    let named = functions(obj).len();
    if named > 0 {
        let _ = writeln!(out, "  functions named by the metadata: {named}");
    }
    if !info.deps.is_empty() {
        let _ = writeln!(out, "Built with ({}):", info.deps.len());
        let w = info.deps.iter().map(|d| d.0.len()).max().unwrap_or(0);
        for (n, v) in &info.deps {
            let _ = writeln!(out, "  {n:w$}  {v}");
        }
    }
}

/// A function named by language metadata.
#[derive(Clone, Debug)]
pub struct MetaFunc {
    pub address: u64,
    /// 0 when unknown.
    pub size: u64,
    pub name: String,
    pub file: Option<String>,
    pub line: Option<u32>,
}

/// Functions named by language metadata (Go's function table,
/// Objective-C method lists).
pub fn functions(obj: &Obj) -> Vec<MetaFunc> {
    let mut out: Vec<MetaFunc> = go::functions(obj)
        .into_iter()
        .map(|f| MetaFunc {
            address: f.address,
            size: f.size,
            name: f.name,
            file: f.file,
            line: f.line,
        })
        .collect();
    out.extend(objc::methods(obj).into_iter().map(|m| MetaFunc {
        address: m.address,
        size: 0,
        name: m.name,
        file: None,
        line: None,
    }));
    if let Some(asm) = obj.dotnet() {
        for m in &asm.methods {
            if m.rva == 0 {
                continue;
            }
            let size = crate::dotnet::cil::parse_method_body(obj, asm, m)
                .map(|b| (b.code_va - b.header_va) + b.code_size as u64)
                .unwrap_or(0);
            out.push(MetaFunc {
                address: asm.image_base + m.rva as u64,
                size,
                name: asm.method_qualified_name(m),
                file: None,
                line: None,
            });
        }
    }
    out
}

/// Languages, versions and libraries.
pub fn detect(obj: &Obj) -> LangInfo {
    let mut info = LangInfo::default();
    if obj.file.is_none() {
        return info;
    }
    let go_info = go::build_info(obj);
    let go_funcs = if go_info.is_none() {
        go::functions(obj).len()
    } else {
        0
    };
    if let Some(b) = go_info {
        info.languages.push("Go".into());
        info.facts.push(("Go version".into(), b.version.clone()));
        if let Some((m, v)) = &b.module {
            info.facts.push((
                "module".into(),
                if v.is_empty() || v == "(devel)" {
                    m.clone()
                } else {
                    format!("{m} {v}")
                },
            ));
        } else if let Some(p) = &b.path {
            info.facts.push(("package".into(), p.clone()));
        }
        for (k, v) in &b.settings {
            if matches!(
                k.as_str(),
                "GOOS" | "GOARCH" | "vcs.revision" | "vcs.time" | "CGO_ENABLED"
            ) {
                info.facts.push((k.clone(), v.clone()));
            }
        }
        info.deps.extend(b.deps.iter().cloned());
    } else if go_funcs > 0 {
        info.languages.push("Go".into());
    }
    let r = rust::detect(obj);
    if r.is_rust {
        info.languages.push("Rust".into());
        if let Some(c) = &r.rustc_commit {
            info.facts.push(("rustc commit".into(), c.clone()));
        }
        info.deps.extend(r.crates);
    }
    let classes = objc::class_count(obj);
    if classes > 0 {
        info.languages.push("Objective-C".into());
        info.facts.push(("classes".into(), classes.to_string()));
    }
    // C++: its runtime library, or mangled names.
    if info.languages.is_empty() && uses_cpp(obj) {
        info.languages.push("C++".into());
    }
    // The compilers that built it (ELF .comment).
    let cs = compilers(obj);
    if info.languages.is_empty() && !cs.is_empty() {
        info.languages.push("C".into());
    }
    for c in cs {
        info.facts.push(("compiler".into(), c));
    }
    if let Some(cf) = obj.jvm() {
        info.languages.push("Java".into());
        info.facts
            .push(("class".into(), cf.this_class.replace('/', ".")));
        info.facts.push((
            "bytecode".into(),
            format!("{} (classfile v{}.{})", cf.java_version(), cf.major_version, cf.minor_version),
        ));
        info.facts
            .push(("fields".into(), cf.fields.len().to_string()));
        info.facts
            .push(("methods".into(), cf.methods.len().to_string()));
        if let Some(sf) = &cf.source_file {
            info.facts.push(("source".into(), sf.clone()));
        }
        if let Some(jar) = crate::jvm::jar::jar_name_from_path(&obj.path) {
            info.facts.push(("jar".into(), jar));
        }
    }
    if let Some(asm) = obj.dotnet() {
        info.languages.push(".NET".into());
        if let Some(a) = &asm.assembly {
            let (maj, min, bld, rev) = a.version;
            info.facts
                .push(("assembly".into(), format!("{} {maj}.{min}.{bld}.{rev}", a.name)));
        }
        if !asm.runtime_version.is_empty() {
            info.facts
                .push(("CLR runtime".into(), asm.runtime_version.clone()));
        }
        info.facts.push((
            "code".into(),
            if asm.is_il_only() {
                "managed (CIL)".into()
            } else {
                "mixed-mode (CIL + native)".into()
            },
        ));
        info.facts
            .push(("types".into(), asm.type_defs.len().to_string()));
        info.facts
            .push(("methods".into(), asm.methods.len().to_string()));
        if !asm.pinvokes.is_empty() {
            info.facts
                .push(("P/Invoke".into(), asm.pinvokes.len().to_string()));
        }
        let obfs = crate::dotnet::deobf::detect_obfuscators(asm);
        if !obfs.is_empty() {
            info.facts.push(("obfuscation".into(), obfs.join(", ")));
        }
        for ar in &asm.assembly_refs {
            let (maj, min, bld, rev) = ar.version;
            info.deps
                .push((ar.name.clone(), format!("{maj}.{min}.{bld}.{rev}")));
        }
    } else if is_dotnet(obj) {
        info.languages.push(".NET".into());
        info.facts.push((
            "code".into(),
            "managed (CIL); its methods are not machine code".into(),
        ));
    } else if let Some(b) = crate::dotnet::bundle::parse_bundle(obj.data) {
        info.languages.push(".NET".into());
        info.facts.push((
            "packaging".into(),
            format!(
                "single-file apphost bundle v{}.{} ({} embedded files)",
                b.major_version,
                b.minor_version,
                b.entries.len()
            ),
        ));
    } else if is_dotnet_singlefile_bundle(obj.data) {
        info.languages.push(".NET".into());
        info.facts.push((
            "packaging".into(),
            "single-file apphost bundle (embedded .NET assemblies)".into(),
        ));
    }
    detect_embedded_libraries(obj, &mut info.deps);
    info
}

/// Detect well-known statically linked C/C++ libraries from version banners,
/// source paths, or RTTI namespaces in read-only data sections.
fn detect_embedded_libraries(obj: &Obj, deps: &mut Vec<(String, String)>) {
    let mut add = |name: &str, ver: String| {
        if let Some(existing) = deps.iter_mut().find(|(n, _)| n == name) {
            if existing.1.is_empty() && !ver.is_empty() {
                existing.1 = ver;
            }
        } else {
            deps.push((name.to_string(), ver));
        }
    };
    let extract_ver = |slice: &[u8]| -> String {
        let mut end = 0;
        while end < slice.len() && end < 24 {
            let b = slice[end];
            if b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_' {
                end += 1;
            } else {
                break;
            }
        }
        let s = String::from_utf8_lossy(&slice[..end]).trim_end_matches(['.', '-', '_']).to_string();
        if s.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            s
        } else {
            String::new()
        }
    };
    let mut found_openssl = false;
    let mut found_zlib = false;
    let mut found_curl = false;
    let mut found_opentracing = false;
    for sec in &obj.sections {
        if !sec.contents || sec.code || sec.data.len() < 16 {
            continue;
        }
        let data: &[u8] = &sec.data;
        if !found_openssl {
            if let Some(pos) = find_bytes(data, b"openssl-") {
                let v = extract_ver(&data[pos + 8..]);
                if !v.is_empty() {
                    add("OpenSSL", v);
                    found_openssl = true;
                }
            }
            if !found_openssl
                && let Some(pos) = find_bytes(data, b"OpenSSL ")
            {
                let v = extract_ver(&data[pos + 8..]);
                if !v.is_empty() {
                    add("OpenSSL", v);
                    found_openssl = true;
                }
            }
            if !found_openssl && find_bytes(data, b"OPENSSL_init_crypto").is_some() {
                add("OpenSSL", String::new());
                found_openssl = true;
            }
        }
        if !found_zlib
            && let Some(pos) = find_bytes(data, b"inflate ")
            && data[pos..data.len().min(pos + 64)].windows(14).any(|w| w == b"Copyright 1995")
        {
            let v = extract_ver(&data[pos + 8..]);
            add("zlib", v);
            found_zlib = true;
        }
        if !found_curl
            && let Some(pos) = find_bytes(data, b"libcurl/")
        {
            let v = extract_ver(&data[pos + 8..]);
            if !v.is_empty() {
                add("libcurl", v);
                found_curl = true;
            }
        }
        if !found_opentracing
            && (find_bytes(data, b"opentracing@@").is_some()
                || find_bytes(data, b"opentracing::").is_some())
        {
            let ver = if find_bytes(data, b"v2@opentracing@@").is_some()
                || find_bytes(data, b"opentracing::v2::").is_some()
            {
                "v2".to_string()
            } else if find_bytes(data, b"v3@opentracing@@").is_some()
                || find_bytes(data, b"opentracing::v3::").is_some()
            {
                "v3".to_string()
            } else {
                String::new()
            };
            add("OpenTracing", ver);
            found_opentracing = true;
        }
    }
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Detect a `.NET` Single-File apphost bundle by its 32-byte bundle signature
/// (`Microsoft.NET.HostModel.Bundle`).
fn is_dotnet_singlefile_bundle(data: &[u8]) -> bool {
    const SIG: [u8; 32] = [
        0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38, 0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0,
        0x32, 0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18, 0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3,
        0x6a, 0xae,
    ];
    data.len() > 64 && data.windows(SIG.len()).any(|w| w == SIG)
}

/// A PE file with a CLR header.
fn is_dotnet(obj: &Obj) -> bool {
    use object::LittleEndian as LE;
    use object::pe;
    match obj.file.as_ref() {
        Some(object::File::Pe32(p)) => p
            .data_directory(pe::IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR)
            .is_some_and(|d| d.virtual_address.get(LE) != 0),
        Some(object::File::Pe64(p)) => p
            .data_directory(pe::IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR)
            .is_some_and(|d| d.virtual_address.get(LE) != 0),
        _ => false,
    }
}

/// The compiler identification strings in `.comment` (ELF).
fn compilers(obj: &Obj) -> Vec<String> {
    let Some(s) = obj.sections.iter().find(|s| s.name == ".comment") else {
        return Vec::new();
    };
    let mut out: Vec<String> = Vec::new();
    for part in s.data.split(|&b| b == 0) {
        let t = String::from_utf8_lossy(part).trim().to_string();
        if !t.is_empty() && !out.contains(&t) {
            out.push(t);
        }
    }
    out.truncate(8);
    out
}

/// Linked with a C++ runtime, or has C++ (mangled) symbols.
fn uses_cpp(obj: &Obj) -> bool {
    use object::{Object, ObjectSymbol};
    let Some(file) = obj.file.as_ref() else {
        return false;
    };
    let runtime =
        |l: &str| l.starts_with("libstdc++") || l.starts_with("libc++") || l.starts_with("msvcp");
    // ELF: the libraries it needs are in .dynstr.
    if let Some(d) = obj.sections.iter().find(|s| s.name == ".dynstr")
        && d.data
            .split(|&b| b == 0)
            .any(|n| runtime(&String::from_utf8_lossy(n)))
    {
        return true;
    }
    if file.imports().into_iter().flatten().flatten().any(|i| {
        let l = String::from_utf8_lossy(i.library()).to_ascii_lowercase();
        l.starts_with("libstdc++") || l.starts_with("libc++") || l.starts_with("msvcp")
    }) {
        return true;
    }
    if file
        .symbols()
        .chain(file.dynamic_symbols())
        .take(20_000)
        .filter_map(|s| s.name().ok())
        .any(|n| {
            n.starts_with("_ZN") || n.starts_with("__ZN") || n.starts_with("?") && n.contains("@@")
        })
    {
        return true;
    }
    has_cpp_rdata_markers(obj)
}

/// Detect statically-linked, stripped, `/GR-` (no-RTTI) C++ binaries from
/// unambiguous C++ runtime / STL strings in read-only data sections.
pub fn has_cpp_rdata_markers(obj: &Obj) -> bool {
    let mut ro_sections: Vec<&[u8]> = Vec::new();
    for s in &obj.sections {
        if !s.alloc || s.code || s.data.is_empty() {
            continue;
        }
        let ro = s.flags.iter().any(|f| f == "READONLY")
            || s.name == ".rdata"
            || s.name == ".rodata"
            || s.name == "__cstring"
            || s.name.starts_with(".rodata.");
        if ro {
            ro_sections.push(&s.data);
        }
    }
    if ro_sections.is_empty() {
        return false;
    }
    has_cpp_markers_in(&ro_sections)
}

fn has_cpp_markers_in(ro_sections: &[&[u8]]) -> bool {
    const STRONG: &[&[u8]] = &[
        b"pure virtual function call\0",
        b"pure virtual method called\0",
        b"terminate called after throwing an instance of '",
        b"terminating with uncaught exception of type ",
        b"std::bad_alloc\0",
        b"std::bad_array_new_length\0",
        b"std::bad_cast\0",
        b"std::bad_typeid\0",
        b"std::bad_function_call\0",
        b"std::exception",
        b"std::basic_string<",
        b".?AVtype_info@@\0",
        b".?AVexception@std@@\0",
        b"basic_string::_M_create\0",
        b"vector::_M_realloc_insert\0",
    ];
    const STL: &[&[u8]] = &[
        b"bad allocation\0",
        b"bad array new length\0",
        b"bad exception\0",
        b"bad function call\0",
        b"string too long\0",
        b"vector too long\0",
        b"list too long\0",
        b"map/set too long\0",
        b"deque too long\0",
        b"invalid string position\0",
        b"Bad optional access\0",
        b"Unknown exception\0",
    ];
    for &needle in STRONG {
        if ro_sections.iter().any(|d| contains_bytes(d, needle)) {
            return true;
        }
    }
    let mut hits = 0usize;
    for &needle in STL {
        if ro_sections.iter().any(|d| contains_bytes(d, needle)) {
            hits += 1;
            if hits >= 2 {
                return true;
            }
        }
    }
    false
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    let first = needle[0];
    let mut i = 0;
    let limit = haystack.len() - needle.len();
    while i <= limit {
        let Some(pos) = haystack[i..=limit].iter().position(|&b| b == first) else {
            return false;
        };
        let at = i + pos;
        if haystack[at..at + needle.len()] == *needle {
            return true;
        }
        i = at + 1;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpp_rdata_markers_detect_static_cpp_without_c_false_positives() {
        assert!(has_cpp_markers_in(&[b"\0pure virtual function call\0"]));
        assert!(has_cpp_markers_in(&[
            b"\0bad allocation\0...\0vector too long\0"
        ]));
        // A single generic-looking message in a plain C binary must not trigger.
        assert!(!has_cpp_markers_in(&[b"\0string too long\0"]));
        assert!(!has_cpp_markers_in(&[b"\0hello world\0"]));
    }
}
