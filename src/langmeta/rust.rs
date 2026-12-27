//! Rust: panic messages carry the source path of the code that panics, so
//! release builds keep paths like
//! `/root/.cargo/registry/src/index.crates.io-6f17d22bba15001f/serde-1.0.190/src/de/mod.rs`
//! (the crate and its version) and `/rustc/<commit>/library/core/src/...`
//! (the compiler).

use std::collections::BTreeSet;

use crate::model::Obj;

#[derive(Default, Debug)]
pub struct RustInfo {
    pub is_rust: bool,
    pub rustc_commit: Option<String>,
    /// (crate, version), sorted.
    pub crates: Vec<(String, String)>,
}

pub fn detect(obj: &Obj) -> RustInfo {
    let mut info = RustInfo::default();
    let mut crates: BTreeSet<(String, String)> = BTreeSet::new();
    for s in obj.sections.iter().filter(|s| {
        s.contents && !s.code && !s.data.is_empty() && !crate::model::is_debug_name(&s.name)
    }) {
        let d: &[u8] = &s.data;
        // The compiler: /rustc/<40 hex digits>/
        if info.rustc_commit.is_none() {
            for i in find_all(d, b"/rustc/").chain(find_all(d, b"\\rustc\\")) {
                let h = &d[i + 7..d.len().min(i + 47)];
                if h.len() == 40 && h.iter().all(u8::is_ascii_hexdigit) {
                    info.rustc_commit = Some(String::from_utf8_lossy(h).into_owned());
                    info.is_rust = true;
                    break;
                }
            }
        }
        // Crates from crates.io: registry/src/<index>/<crate>-<version>/
        for pat in [&b"registry/src/"[..], b"registry\\src\\"] {
            for i in find_all(d, pat) {
                let rest = &d[i + pat.len()..d.len().min(i + pat.len() + 200)];
                let Some(sep) = rest.iter().position(|&c| c == b'/' || c == b'\\') else {
                    continue;
                };
                let rest = &rest[sep + 1..];
                let end = rest
                    .iter()
                    .position(|&c| c == b'/' || c == b'\\' || c == 0 || !c.is_ascii_graphic())
                    .unwrap_or(rest.len());
                if let Some(c) = split_crate(&rest[..end]) {
                    crates.insert(c);
                }
            }
        }
        if !info.is_rust
            && (find_all(d, b"rust_panic").next().is_some()
                || find_all(d, b"RUST_BACKTRACE").next().is_some())
        {
            info.is_rust = true;
        }
    }
    if !crates.is_empty() {
        info.is_rust = true;
    }
    // Dynamically-linked Rust binaries (e.g. `rustc.exe`) may have no `/rustc/`
    // strings in their own `.rdata`, only Rust v0 symbols/imports or `std-*.dll`.
    if !info.is_rust
        && let Some(file) = obj.file.as_ref()
    {
        use object::{Object, ObjectSymbol};
        let is_rust_sym = |n: &str| {
            n.starts_with("_RNv")
                || n.starts_with("_RINv")
                || n.starts_with("_RNC")
                || n == "rust_eh_personality"
                || n == "rust_begin_unwind"
        };
        if file.imports().into_iter().flatten().flatten().any(|i| {
            let sym_match = matches!(
                i.name(),
                object::NameOrOrdinal::Name(b) if is_rust_sym(&String::from_utf8_lossy(b))
            );
            let lib = String::from_utf8_lossy(i.library()).to_ascii_lowercase();
            sym_match
                || (lib.starts_with("std-") && lib.ends_with(".dll"))
                || (lib.starts_with("rustc_driver-") && lib.ends_with(".dll"))
        }) || file
            .symbols()
            .chain(file.dynamic_symbols())
            .take(20_000)
            .filter_map(|s| s.name().ok())
            .any(is_rust_sym)
        {
            info.is_rust = true;
        }
    }
    info.crates = crates.into_iter().collect();
    info
}

/// `serde_json-1.0.108` -> (serde_json, 1.0.108).
fn split_crate(dir: &[u8]) -> Option<(String, String)> {
    let s = std::str::from_utf8(dir).ok()?;
    // The version starts after the last '-' followed by a digit.
    let i = s
        .char_indices()
        .filter(|&(i, c)| c == '-' && s[i + 1..].starts_with(|d: char| d.is_ascii_digit()))
        .map(|(i, _)| i)
        .next_back()?;
    let (name, version) = (&s[..i], &s[i + 1..]);
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        || !version.contains('.')
    {
        return None;
    }
    Some((name.to_string(), version.to_string()))
}

fn find_all<'a>(hay: &'a [u8], needle: &'a [u8]) -> impl Iterator<Item = usize> + 'a {
    let first = needle[0];
    let mut i = 0;
    std::iter::from_fn(move || {
        while i + needle.len() <= hay.len() {
            let at = i + hay[i..hay.len() - needle.len() + 1]
                .iter()
                .position(|&b| b == first)?;
            i = at + 1;
            if &hay[at..at + needle.len()] == needle {
                return Some(at);
            }
        }
        None
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crate_dirs() {
        assert_eq!(
            split_crate(b"serde_json-1.0.108"),
            Some(("serde_json".into(), "1.0.108".into()))
        );
        assert_eq!(
            split_crate(b"windows-sys-0.52.0"),
            Some(("windows-sys".into(), "0.52.0".into()))
        );
        assert_eq!(
            split_crate(b"ring-0.17.8-rc.1"),
            Some(("ring".into(), "0.17.8-rc.1".into()))
        );
        assert_eq!(split_crate(b"nothing"), None);
        let v: Vec<usize> = find_all(b"abcabcab", b"ab").collect();
        assert_eq!(v, vec![0, 3, 6]);
    }
}
