//! Separate debug files: PDB files for Windows binaries, and DWARF kept
//! apart from ELF (`.debug` files found by build ID or `.gnu_debuglink`)
//! and Mach-O (`.dSYM` bundles) binaries.
//!
//! A debug file is only used when it belongs to the binary: the PDB's
//! GUID and age, the ELF build ID or debuglink CRC, or the Mach-O UUID
//! must match. What a debug file gives:
//!
//! - functions with names and sizes, including static ones that the
//!   binary doesn't name (PDB procedures and publics; the symbol table of
//!   a DWARF debug file);
//! - line information, for `-l` / `-S` and for the source position of
//!   each function.

use std::path::{Path, PathBuf};

use object::{Object, ObjectSymbol, SymbolKind};

use crate::lines::LineInfo;
use crate::model::Obj;

/// Where to look for debug files.
#[derive(Clone, Debug, Default)]
pub struct Search {
    /// Don't look at all.
    pub disabled: bool,
    /// Use this file (it must still match).
    pub file: Option<PathBuf>,
    /// Extra directories: searched directly, as symbol stores
    /// (`name.pdb/GUIDAGE/name.pdb`), and as debug roots
    /// (`.build-id/xx/yyyy.debug`).
    pub dirs: Vec<PathBuf>,
    /// Root for system debug directories (`/usr/lib/debug`).
    pub sysroot: Option<PathBuf>,
    /// Symbol path in `_NT_SYMBOL_PATH` syntax, used instead of that
    /// variable (see `symsrv`).
    pub symbol_path: Option<String>,
    /// Don't download from symbol servers (their caches are still used).
    pub offline: bool,
}

impl Search {
    /// The symbol path: the one given, or `_NT_SYMBOL_PATH`.
    fn symbol_path(&self) -> Vec<crate::symsrv::Element> {
        let text = match &self.symbol_path {
            Some(p) => p.clone(),
            None => std::env::var("_NT_SYMBOL_PATH").unwrap_or_default(),
        };
        crate::symsrv::parse(&text)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Pdb,
    Dwarf,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::Pdb => "pdb",
            Kind::Dwarf => "dwarf",
        }
    }
}

/// The result of looking for a binary's debug file.
#[derive(Clone, Debug, Default)]
pub struct Lookup {
    /// What the binary asks for, e.g. `shapes.pdb (GUID...AGE)`; None when
    /// it doesn't refer to any debug file and has no build ID.
    pub wanted: Option<String>,
    /// The matching file, how it was found, and its kind.
    pub found: Option<(PathBuf, &'static str, Kind)>,
    /// Files that were considered and rejected, with the reason.
    pub rejected: Vec<(PathBuf, String)>,
}

impl Lookup {
    /// One line for reports: where the debug file is, or why there is none.
    pub fn describe(&self) -> String {
        match (&self.found, &self.wanted) {
            (Some((p, how, _)), _) => format!("{} ({how})", p.display()),
            (None, Some(w)) => {
                let mut s = format!("not found: {w}");
                if let Some((p, why)) = self.rejected.first() {
                    s.push_str(&format!("; {} {why}", p.display()));
                }
                s
            }
            (None, None) => "none".into(),
        }
    }
}

/// A function named by the debug file.
#[derive(Clone, Debug)]
pub struct DebugFunction {
    pub address: u64,
    /// 0 when unknown.
    pub size: u64,
    /// The linker name when there is one (decorated for MSVC C++),
    /// otherwise the name from the debug information.
    pub name: String,
}

pub struct DebugInfo {
    /// The debug file (for reading its types).
    pub path: PathBuf,
    pub kind: Kind,
    pub functions: Vec<DebugFunction>,
    pub lines: Option<LineInfo>,
    /// Data it names (PDB: globals, statics, vtables): (address, size,
    /// name). Symbol tables give these for other formats.
    pub data: Vec<(u64, u64, String)>,
}

/// Does the binary itself carry DWARF line information?
fn has_own_dwarf(obj: &Obj) -> bool {
    obj.sections
        .iter()
        .any(|s| (s.name == ".debug_line" || s.name == ".debug_info") && !s.data.is_empty())
}

/// Look for the debug file of `obj`, read from `path`.
pub fn locate(obj: &Obj, path: &Path, search: &Search) -> Lookup {
    let mut l = Lookup::default();
    let Some(file) = obj.file.as_ref() else {
        return l;
    };
    if search.disabled {
        return l;
    }
    match file.format() {
        object::BinaryFormat::Pe => locate_pdb(obj, path, search, &mut l),
        object::BinaryFormat::Elf if !obj.relocatable && !has_own_dwarf(obj) => {
            locate_elf(obj, path, search, &mut l)
        }
        object::BinaryFormat::MachO if !obj.relocatable => locate_dsym(obj, path, search, &mut l),
        _ => {}
    }
    l
}

fn dir_of(path: &Path) -> PathBuf {
    path.parent()
        .map(Path::to_path_buf)
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Try candidates in order; `check` says why a file doesn't match.
/// A file given with `--debug-file` is the only candidate.
fn try_candidates(
    l: &mut Lookup,
    kind: Kind,
    mut candidates: Vec<(PathBuf, &'static str)>,
    check: &dyn Fn(&Path) -> Result<(), String>,
) {
    if candidates.first().is_some_and(|c| c.1 == "given") {
        candidates.truncate(1);
        if !candidates[0].0.is_file() {
            l.rejected
                .push((candidates[0].0.clone(), "doesn't exist".into()));
        }
    }
    let mut seen = std::collections::HashSet::new();
    for (p, how) in candidates {
        if !p.is_file() || !seen.insert(std::fs::canonicalize(&p).unwrap_or(p.clone())) {
            continue;
        }
        match check(&p) {
            Ok(()) => {
                l.found = Some((p, how, kind));
                return;
            }
            Err(why) => l.rejected.push((p, why)),
        }
    }
}

// ---------------------------------------------------------------------------
// PDB
// ---------------------------------------------------------------------------

/// The PDB a PE binary refers to: (file name as recorded, GUID, age).
fn pe_pdb_ref(obj: &Obj) -> Option<(String, [u8; 16], u32)> {
    let file = obj.file.as_ref()?;
    let cv = file.pdb_info().ok()??;
    Some((
        String::from_utf8_lossy(cv.path()).into_owned(),
        cv.guid(),
        cv.age(),
    ))
}

/// GUID in the canonical (symbol server) order, upper case.
fn guid_string(g: &[u8; 16]) -> String {
    format!(
        "{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{}",
        g[3],
        g[2],
        g[1],
        g[0],
        g[5],
        g[4],
        g[7],
        g[6],
        g[8..]
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<String>()
    )
}

fn base_name(p: &str) -> &str {
    p.rsplit(['/', '\\']).next().unwrap_or(p)
}

fn locate_pdb(obj: &Obj, path: &Path, search: &Search, l: &mut Lookup) {
    let Some((recorded, guid, age)) = pe_pdb_ref(obj) else {
        return;
    };
    let name = base_name(&recorded).to_string();
    let key = format!("{}{:X}", guid_string(&guid), age);
    l.wanted = Some(format!("{name} ({key})"));
    let mut c: Vec<(PathBuf, &'static str)> = Vec::new();
    if let Some(f) = &search.file {
        c.push((f.clone(), "given"));
    }
    let dir = dir_of(path);
    c.push((dir.join(&name), "next to the binary"));
    // The path recorded by the linker, as such and as seen from the other
    // side of WSL; a relative one is relative to the binary.
    let rec = PathBuf::from(&recorded);
    if rec.is_absolute() || recorded.contains(':') {
        c.push((rec, "path recorded in the binary"));
        if let Some(o) = crate::util::other_system_path(&recorded) {
            c.push((PathBuf::from(o), "path recorded in the binary"));
        }
    } else if recorded.contains(['/', '\\']) {
        c.push((
            dir.join(recorded.replace('\\', "/")),
            "path recorded in the binary",
        ));
    }
    let symbol_path = search.symbol_path();
    let mut dirs = search.dirs.clone();
    dirs.extend(crate::symsrv::local_dirs(&symbol_path));
    for d in &dirs {
        c.push((d.join(&name), "search directory"));
        c.push((d.join(&name).join(&key).join(&name), "symbol store"));
        c.push((
            d.join(name.to_ascii_lowercase())
                .join(&key)
                .join(name.to_ascii_lowercase()),
            "symbol store",
        ));
    }
    let check = |p: &Path| check_pdb(p, &guid, age);
    try_candidates(l, Kind::Pdb, c, &check);
    if l.found.is_some() || search.offline || search.file.is_some() {
        return;
    }
    // Symbol servers, in order: downloaded into their cache.
    for e in &symbol_path {
        let crate::symsrv::Element::Server { cache, url, .. } = e else {
            continue;
        };
        match crate::symsrv::fetch(url, cache, &name, &key, &check) {
            Ok(Some(p)) => {
                l.found = Some((p, "symbol server", Kind::Pdb));
                return;
            }
            Ok(None) => {}
            Err(why) => l.rejected.push((PathBuf::from(url), why)),
        }
    }
}

fn check_pdb(p: &Path, guid: &[u8; 16], age: u32) -> Result<(), String> {
    let f = std::fs::File::open(p).map_err(|e| e.to_string())?;
    let mut pdb = pdb2::PDB::open(f).map_err(|_| "is not a PDB file".to_string())?;
    let info = pdb
        .pdb_information()
        .map_err(|e| format!("can't be read ({e})"))?;
    let (d1, d2, d3, d4) = info.guid.as_fields();
    let mut g = [0u8; 16];
    g[0..4].copy_from_slice(&d1.to_le_bytes());
    g[4..6].copy_from_slice(&d2.to_le_bytes());
    g[6..8].copy_from_slice(&d3.to_le_bytes());
    g[8..].copy_from_slice(d4);
    if &g != guid {
        return Err(format!("is for another build (GUID {})", guid_string(&g)));
    }
    let dbi_age = pdb.debug_information().ok().and_then(|d| d.age());
    if dbi_age != Some(age) && info.age < age {
        return Err(format!("is older than the binary (age {})", info.age));
    }
    Ok(())
}

fn load_pdb(obj: &Obj, p: &Path) -> Result<DebugInfo, String> {
    use pdb2::FallibleIterator;
    let err = |e: pdb2::Error| format!("{}: {e}", p.display());
    let base = match obj.file.as_ref() {
        Some(object::File::Pe32(f)) => {
            use object::read::pe::ImageOptionalHeader;
            f.nt_headers().optional_header.image_base()
        }
        Some(object::File::Pe64(f)) => {
            use object::read::pe::ImageOptionalHeader;
            f.nt_headers().optional_header.image_base()
        }
        _ => 0,
    };
    let file = std::fs::File::open(p).map_err(|e| format!("{}: {e}", p.display()))?;
    let mut pdb = pdb2::PDB::open(file).map_err(err)?;
    let map = pdb.address_map().map_err(err)?;
    let strings = pdb.string_table().ok();

    // Publics: the linker names (decorated for C++).
    let mut publics: std::collections::HashMap<u32, String> = std::collections::HashMap::new();
    if let Ok(globals) = pdb.global_symbols() {
        let mut it = globals.iter();
        while let Ok(Some(sym)) = it.next() {
            if let Ok(pdb2::SymbolData::Public(ps)) = sym.parse()
                && (ps.function || ps.code)
                && let Some(rva) = ps.offset.to_rva(&map)
            {
                publics
                    .entry(rva.0)
                    .or_insert_with(|| ps.name.to_string().into_owned());
            }
        }
    }

    // Procedures (with sizes) and line programs, module by module.
    let mut funcs: Vec<DebugFunction> = Vec::new();
    let mut ranges: Vec<(u64, u64, String)> = Vec::new();
    let mut rows: Vec<(u64, u64, String, u32)> = Vec::new();
    let dbi = pdb.debug_information().map_err(err)?;
    let mut modules = dbi.modules().map_err(err)?;
    let mut seen = std::collections::HashSet::new();
    while let Ok(Some(module)) = modules.next() {
        let Ok(Some(info)) = pdb.module_info(&module) else {
            continue;
        };
        if let Ok(mut syms) = info.symbols() {
            while let Ok(Some(sym)) = syms.next() {
                let Ok(pdb2::SymbolData::Procedure(proc)) = sym.parse() else {
                    continue;
                };
                let Some(rva) = proc.offset.to_rva(&map) else {
                    continue;
                };
                if !seen.insert(rva.0) {
                    continue;
                }
                let plain = proc.name.to_string().into_owned();
                let addr = base + rva.0 as u64;
                ranges.push((addr, addr + proc.len as u64, plain.clone()));
                funcs.push(DebugFunction {
                    address: addr,
                    size: proc.len as u64,
                    name: publics.remove(&rva.0).unwrap_or(plain),
                });
            }
        }
        let (Ok(program), Some(strings)) = (info.line_program(), strings.as_ref()) else {
            continue;
        };
        let mut lines = program.lines();
        while let Ok(Ok(Some(line))) = catch_unwind_quiet(|| lines.next()) {
            let Some(rva) = line.offset.to_rva(&map) else {
                continue;
            };
            let Ok(fi) = program.get_file_info(line.file_index) else {
                continue;
            };
            let name = fi
                .name
                .to_string_lossy(strings)
                .map(|s| s.into_owned())
                .unwrap_or_default();
            let start = base + rva.0 as u64;
            let end = start + line.length.unwrap_or(0) as u64;
            rows.push((start, end, name, line.line_start));
        }
    }
    // Publics without a procedure record (assembly, or modules without
    // symbols): names only.
    for (rva, name) in publics {
        funcs.push(DebugFunction {
            address: base + rva as u64,
            size: 0,
            name,
        });
    }
    funcs.sort_by_key(|f| f.address);
    let lines = (!rows.is_empty()).then(|| LineInfo::from_rows(rows, ranges));
    Ok(DebugInfo {
        path: p.to_path_buf(),
        kind: Kind::Pdb,
        functions: funcs,
        lines,
        data: crate::types::pdb::data(p, base, if obj.bits64 { 8 } else { 4 }),
    })
}

// ---------------------------------------------------------------------------
// ELF: build ID and .gnu_debuglink
// ---------------------------------------------------------------------------

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// CRC-32 (IEEE), as used by `.gnu_debuglink`.
fn crc32(data: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for (i, t) in table.iter_mut().enumerate() {
        let mut c = i as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 {
                0xedb8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
        *t = c;
    }
    let mut crc = !0u32;
    for &b in data {
        crc = table[((crc ^ b as u32) & 0xff) as usize] ^ (crc >> 8);
    }
    !crc
}

fn locate_elf(obj: &Obj, path: &Path, search: &Search, l: &mut Lookup) {
    let file = obj.file.as_ref().unwrap();
    let build_id = file.build_id().ok().flatten().map(|b| b.to_vec());
    let link = file
        .gnu_debuglink()
        .ok()
        .flatten()
        .map(|(n, crc)| (String::from_utf8_lossy(n).into_owned(), crc));
    if build_id.is_none() && link.is_none() {
        return;
    }
    l.wanted = Some(match (&link, &build_id) {
        (Some((n, _)), _) => n.clone(),
        (None, Some(id)) => format!("build ID {}", hex(id)),
        (None, None) => unreachable!(),
    });
    let mut roots: Vec<PathBuf> = search.dirs.clone();
    let sys = Path::new("/usr/lib/debug");
    match &search.sysroot {
        Some(r) => roots.push(r.join("usr/lib/debug")),
        None => roots.push(sys.to_path_buf()),
    }
    let mut c: Vec<(PathBuf, &'static str)> = Vec::new();
    if let Some(f) = &search.file {
        c.push((f.clone(), "given"));
    }
    if let Some(id) = &build_id
        && id.len() > 1
    {
        let rel = format!(".build-id/{}/{}.debug", hex(&id[..1]), hex(&id[1..]));
        for r in &roots {
            c.push((r.join(&rel), "build ID"));
        }
    }
    if let Some((name, _)) = &link {
        let dir = dir_of(path);
        c.push((dir.join(name), "debuglink"));
        c.push((dir.join(".debug").join(name), "debuglink"));
        for d in &search.dirs {
            c.push((d.join(name), "debuglink"));
        }
        let abs = std::path::absolute(&dir).unwrap_or(dir);
        for r in &roots {
            let rel = abs.strip_prefix("/").unwrap_or(&abs);
            c.push((r.join(rel).join(name), "debuglink"));
        }
    }
    // The debuginfod client cache (shared with gdb).
    let id_hex = build_id.as_ref().map(|id| hex(id));
    if let Some(id) = &id_hex
        && search.file.is_none()
    {
        c.push((
            crate::symsrv::debuginfod_cache().join(id).join("debuginfo"),
            "debuginfod cache",
        ));
    }
    let own = std::fs::canonicalize(path).ok();
    let check = |p: &Path| -> Result<(), String> {
        if own.is_some() && std::fs::canonicalize(p).ok() == own {
            return Err("is the binary itself".into());
        }
        let data = std::fs::read(p).map_err(|e| e.to_string())?;
        let f = object::File::parse(&*data).map_err(|_| "is not an object file".to_string())?;
        if let Some(id) = &build_id {
            match f.build_id().ok().flatten() {
                Some(other) if other == id.as_slice() => return Ok(()),
                Some(other) => {
                    return Err(format!("is for another build (build ID {})", hex(other)));
                }
                None => {}
            }
        }
        if let Some((_, crc)) = &link
            && crc32(&data) != *crc
        {
            return Err("doesn't match the debuglink checksum".into());
        }
        Ok(())
    };
    try_candidates(l, Kind::Dwarf, c, &check);
    if l.found.is_some() || search.offline || search.file.is_some() {
        return;
    }
    // debuginfod servers, by build ID.
    let Some(id) = id_hex else { return };
    let cache = crate::symsrv::debuginfod_cache();
    for url in crate::symsrv::debuginfod_urls() {
        match crate::symsrv::fetch_debuginfod(&url, &cache, &id, &check) {
            Ok(Some(p)) => {
                l.found = Some((p, "debuginfod", Kind::Dwarf));
                return;
            }
            Ok(None) => {}
            Err(why) => l.rejected.push((PathBuf::from(&url), why)),
        }
    }
}

// ---------------------------------------------------------------------------
// Mach-O: .dSYM bundles
// ---------------------------------------------------------------------------

fn locate_dsym(obj: &Obj, path: &Path, search: &Search, l: &mut Lookup) {
    let Some(uuid) = obj.file.as_ref().and_then(|f| f.mach_uuid().ok().flatten()) else {
        return;
    };
    // `path` may name a slice of a universal binary: "file[arch]".
    let p = path.to_string_lossy();
    let real = match p
        .strip_suffix(']')
        .and_then(|s| s.rfind('[').map(|i| &s[..i]))
    {
        Some(r) if !path.is_file() => PathBuf::from(r),
        _ => path.to_path_buf(),
    };
    let name = real
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    l.wanted = Some(format!("{name}.dSYM (UUID {})", hex(&uuid)));
    let inner = |bundle: PathBuf| bundle.join("Contents/Resources/DWARF").join(&name);
    let mut c: Vec<(PathBuf, &'static str)> = Vec::new();
    if let Some(f) = &search.file {
        let f = if f.is_dir() {
            inner(f.clone())
        } else {
            f.clone()
        };
        c.push((f, "given"));
    }
    c.push((
        inner(dir_of(&real).join(format!("{name}.dSYM"))),
        "dSYM next to the binary",
    ));
    for d in &search.dirs {
        c.push((inner(d.join(format!("{name}.dSYM"))), "search directory"));
    }
    let check = |p: &Path| -> Result<(), String> {
        let data = std::fs::read(p).map_err(|e| e.to_string())?;
        if dsym_slice(&data, &uuid).is_some() {
            Ok(())
        } else {
            Err("is for another build (UUID differs)".into())
        }
    };
    try_candidates(l, Kind::Dwarf, c, &check);
}

/// The part of a (possibly universal) dSYM file whose UUID is `uuid`.
pub fn dsym_slice<'d>(data: &'d [u8], uuid: &[u8; 16]) -> Option<&'d [u8]> {
    use object::read::macho::{FatArch, MachOFatFile32, MachOFatFile64};
    let matches = |d: &[u8]| {
        object::File::parse(d)
            .ok()
            .and_then(|f| f.mach_uuid().ok().flatten())
            == Some(*uuid)
    };
    if matches(data) {
        return Some(data);
    }
    if let Ok(f) = MachOFatFile32::parse(data) {
        return f
            .arches()
            .iter()
            .filter_map(|a| a.data(data).ok())
            .find(|d| matches(d));
    }
    if let Ok(f) = MachOFatFile64::parse(data) {
        return f
            .arches()
            .iter()
            .filter_map(|a| a.data(data).ok())
            .find(|d| matches(d));
    }
    None
}

// ---------------------------------------------------------------------------
// Loading
// ---------------------------------------------------------------------------

/// Read the debug file found by `locate`.
pub fn load(obj: &Obj, lookup: &Lookup) -> Option<Result<DebugInfo, String>> {
    let (p, _, kind) = lookup.found.as_ref()?;
    Some(match kind {
        Kind::Pdb => load_pdb(obj, p),
        Kind::Dwarf => load_dwarf(obj, p),
    })
}

/// Find and read the debug file of `obj` in one step.
pub fn find(obj: &Obj, path: &Path, search: &Search) -> (Lookup, Option<DebugInfo>) {
    let lookup = locate(obj, path, search);
    let info = load(obj, &lookup).and_then(Result::ok);
    (lookup, info)
}

fn load_dwarf(obj: &Obj, p: &Path) -> Result<DebugInfo, String> {
    let bytes = std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))?;
    let data: &[u8] = &bytes;
    let data = match obj.file.as_ref().and_then(|f| f.mach_uuid().ok().flatten()) {
        Some(uuid) => dsym_slice(data, &uuid).unwrap_or(data),
        None => data,
    };
    let file = object::File::parse(data).map_err(|e| format!("{}: {e}", p.display()))?;
    let mut funcs = Vec::new();
    for s in file.symbols() {
        if s.kind() != SymbolKind::Text || s.is_undefined() {
            continue;
        }
        let Ok(name) = s.name() else { continue };
        if name.is_empty() || name == "__mh_execute_header" {
            continue;
        }
        funcs.push(DebugFunction {
            address: s.address(),
            size: s.size(),
            name: name.to_string(),
        });
    }
    funcs.sort_by_key(|f| f.address);
    let lines = LineInfo::load(&file);
    Ok(DebugInfo {
        path: p.to_path_buf(),
        kind: Kind::Dwarf,
        functions: funcs,
        lines,
        data: Vec::new(),
    })
}

/// Run `f` inside `catch_unwind` while suppressing the default panic hook's
/// stderr message on the current thread only. Used around `pdb2`'s C13 line
/// table iterator, which panics (`self.offset <= end_offset`) on some modern
/// `rustc` PDBs.
fn catch_unwind_quiet<R>(f: impl FnOnce() -> R) -> std::thread::Result<R> {
    use std::cell::Cell;
    use std::sync::Once;

    thread_local! {
        static QUIET_PANIC: Cell<bool> = const { Cell::new(false) };
    }
    static HOOK: Once = Once::new();
    HOOK.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if !QUIET_PANIC.with(Cell::get) {
                prev(info);
            }
        }));
    });
    struct Guard(bool);
    impl Drop for Guard {
        fn drop(&mut self) {
            QUIET_PANIC.with(|c| c.set(self.0));
        }
    }
    let prev = QUIET_PANIC.with(|c| c.replace(true));
    let _g = Guard(prev);
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksums_and_names() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        assert_eq!(base_name(r"C:\build\out\app.pdb"), "app.pdb");
        assert_eq!(base_name("/b/app.pdb"), "app.pdb");
        let g = [
            0x0b, 0x9c, 0x9f, 0xda, 0x89, 0xfa, 0x86, 0xed, 0x4c, 0x4c, 0x44, 0x20, 0x50, 0x44,
            0x42, 0x2e,
        ];
        assert_eq!(guid_string(&g), "DA9F9C0BFA89ED864C4C44205044422E");
    }
}
