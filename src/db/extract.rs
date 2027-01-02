//! Facts about one binary, in a format-independent shape ready to store:
//! identity, metadata, the libraries it needs, the symbols it defines and
//! exports, the symbols it imports, its strings, and its functions.

use crate::hmap::HashSet;

use object::read::elf::{Dyn, ElfFile, FileHeader, ProgramHeader};
use object::read::pe::{ImageNtHeaders, PeFile};
use object::{
    BinaryFormat, Endianness, LittleEndian as LE, Object, ObjectKind, ObjectSection, ObjectSymbol,
    SymbolFlags, SymbolKind, SymbolSection, elf, macho,
};
use sha2::{Digest, Sha256};

use crate::model::Obj;

pub struct SectionRow {
    pub idx: usize,
    pub name: String,
    pub vma: u64,
    pub size: u64,
    pub file_offset: u64,
    pub flags: String,
}

pub struct DepRow {
    pub library: String,
    /// needed, interpreter, delay-load, weak, reexport, lazy, upward,
    /// run-time (loaded by name: `LoadLibrary("x.dll")`)
    pub kind: &'static str,
}

pub struct SymRow {
    pub name: String,
    pub version: Option<String>,
    pub address: u64,
    pub size: u64,
    pub kind: &'static str,
    pub binding: &'static str,
    pub section: Option<String>,
    pub exported: bool,
    pub ordinal: Option<u32>,
    pub forwarder: Option<String>,
}

pub struct ImportRow {
    /// The library the import is bound to, when the format says (PE,
    /// Mach-O two-level namespace, ELF symbol versions).
    pub library: Option<String>,
    pub name: String,
    pub ordinal: Option<u32>,
    pub version: Option<String>,
    pub weak: bool,
    pub delay: bool,
}

pub struct StringRow {
    pub address: Option<u64>,
    pub file_offset: Option<u64>,
    pub encoding: &'static str,
    pub origin: String,
    pub section: String,
    pub text: String,
    pub xrefs: String,
}

pub struct Facts {
    pub name: String,
    pub path: String,
    pub sha256: String,
    pub size: u64,
    pub format: String,
    pub arch: String,
    pub kind: &'static str,
    pub bits: u32,
    pub endian: &'static str,
    pub entry: u64,
    pub image_base: Option<u64>,
    pub soname: Option<String>,
    pub interpreter: Option<String>,
    pub rpath: Vec<String>,
    pub runpath: Vec<String>,
    pub build_id: Option<String>,
    pub pdb_path: Option<String>,
    pub sections: Vec<SectionRow>,
    pub deps: Vec<DepRow>,
    pub symbols: Vec<SymRow>,
    pub imports: Vec<ImportRow>,
    pub strings: Vec<StringRow>,
    /// The functions and calls, when they were looked for.
    pub functions: Option<crate::functions::Functions>,
    /// Source position of each function (same order), from debug info.
    pub function_lines: Vec<Option<(String, u32)>>,
    /// The separate debug file, and what was looked for.
    pub debug: crate::debuginfo::Lookup,
    /// Classes, structs, ... (looked for with the functions).
    pub types: Option<crate::types::Types>,
    /// Languages and libraries, from their metadata.
    pub lang: crate::langmeta::LangInfo,
    /// How it was built (compiler, options, linker, ...).
    pub build: Vec<crate::build::Fact>,
    /// What the whole-program analysis found about each function.
    pub analysis: crate::decompile::analysis::Analysis,
    /// How long the whole-program analysis took (None: it didn't run).
    pub analysis_seconds: Option<f64>,
    /// Prototypes of the functions, from debug information.
    pub protos: crate::hmap::HashMap<u64, crate::decompile::proto::Proto>,
    /// The functions that use known constants (AES's tables, SHA-2's
    /// numbers, CRC tables), by index in the functions' list.
    pub consts: Vec<crate::consts::Hit>,
}

/// A DOS program's entry point: `CS:IP`'s offset in its load module.
fn dos_entry(obj: &Obj) -> u64 {
    let w = |o: usize| {
        obj.data
            .get(o..o + 2)
            .map_or(0, |b| u16::from_le_bytes([b[0], b[1]]) as u64)
    };
    w(0x16) * 16 + w(0x14)
}

pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn lossy(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// Gather the facts for one parsed object. `strings` controls whether the
/// (comparatively expensive) string scan runs (`scan_strings`) and how the
/// strings the code builds are looked for (with the functions).
/// Strings found by scanning executable sections are nearly all instruction
/// bytes that happen to be printable; unless `code_strings` is set, only
/// those that something refers to are kept. With `functions`, the
/// functions and the calls between them are found too, and those using
/// the known constants of `consts` (none given: the built-in set).
pub struct ExtractOpts<'a> {
    pub strings: Option<&'a crate::strings::Options>,
    pub scan_strings: bool,
    pub code_strings: bool,
    pub functions: bool,
    pub types: bool,
    pub analysis: Option<&'a str>,
    pub debug: &'a crate::debuginfo::Lookup,
    pub hints: &'a crate::functions::CodeHints,
    pub consts: &'a [crate::consts::Set],
}

pub fn extract(obj: &Obj, path: &str, name: &str, opts: &ExtractOpts) -> Facts {
    let ExtractOpts {
        strings,
        scan_strings,
        code_strings,
        functions,
        types,
        analysis,
        debug,
        hints,
        consts,
    } = *opts;
    // (None: a DOS program, read as a file without code.)
    let file = obj.file.as_ref();
    let mut f = Facts {
        name: name.to_string(),
        path: path.to_string(),
        sha256: sha256_hex(obj.data),
        size: obj.data.len() as u64,
        format: obj.format_name.clone(),
        arch: obj.arch_name.clone(),
        kind: "unknown",
        bits: if obj.bits64 { 64 } else { 32 },
        endian: if file.is_none_or(|f| f.is_little_endian()) {
            "little"
        } else {
            "big"
        },
        entry: file.map_or_else(|| dos_entry(obj), |f| f.entry()),
        image_base: None,
        soname: None,
        interpreter: None,
        rpath: Vec::new(),
        runpath: Vec::new(),
        build_id: file.and_then(|f| f.build_id().ok().flatten()).map(hex),
        pdb_path: None,
        sections: obj
            .sections
            .iter()
            .enumerate()
            .map(|(i, s)| SectionRow {
                idx: i,
                name: s.name.clone(),
                vma: s.vma,
                size: s.size,
                file_offset: s.file_off,
                flags: s.flags.join(", "),
            })
            .collect(),
        deps: Vec::new(),
        symbols: Vec::new(),
        imports: Vec::new(),
        strings: Vec::new(),
        functions: None,
        function_lines: Vec::new(),
        debug: debug.clone(),
        types: None,
        lang: crate::langmeta::detect(obj),
        build: Vec::new(),
        analysis: Default::default(),
        analysis_seconds: None,
        protos: Default::default(),
        consts: Vec::new(),
    };
    // For ELF shared libraries exporting `JNI_OnLoad`, scan `.data.rel.ro`/`.data`
    // for `JNINativeMethod` tables (`RegisterNatives`) before function discovery so
    // hidden/static JNI target functions are discovered and analyzed cleanly.
    // If static scanning finds nothing (e.g. stack-built or runtime-decrypted tables),
    // run `JNI_OnLoad(vm, NULL)` under Kire's synthetic `JavaVM`/`JNIEnv` emulator.
    let mut dynamic_jni: Vec<(Option<String>, crate::dex::DynamicJniBinding)> = Vec::new();
    let mut local_hints;
    let effective_hints = if functions
        && let Some(file) = file
        && obj.is_elf()
        && let Some(onload_sym) = file
            .dynamic_symbols()
            .chain(file.symbols())
            .find(|s| s.name() == Ok("JNI_OnLoad") && s.address() != 0)
    {
        for b in crate::dex::scan_elf_register_natives(obj) {
            dynamic_jni.push((None, b));
        }
        if dynamic_jni.is_empty() {
            let ctx = crate::decompile::context_with(obj, Box::new(|_| None), Vec::new());
            if let Ok(mut m) = crate::decompile::emulate::Machine::with_libraries(obj, &ctx, Vec::new()) {
                m.max_steps = 100_000;
                m.unset_flags_clear = true;
                if m.link(&Default::default()).is_ok() {
                    m.map_segments();
                    if let Ok((vm_ptr, _)) = m.setup_jni() {
                        let _ = m.call(
                            onload_sym.address(),
                            &[
                                crate::decompile::emulate::Arg::Int(vm_ptr as i64),
                                crate::decompile::emulate::Arg::Int(0),
                            ],
                        );
                        for rn in m.jni_registered_natives() {
                            let cls_opt = (!rn.class_name.is_empty()
                                && !rn.class_name.starts_with("jclass_0x"))
                            .then(|| rn.class_name.clone());
                            dynamic_jni.push((
                                cls_opt,
                                crate::dex::DynamicJniBinding {
                                    name: rn.name.clone(),
                                    signature: rn.signature.clone(),
                                    fn_va: rn.fn_va,
                                },
                            ));
                        }
                    }
                }
            }
        }
        if !dynamic_jni.is_empty() {
            local_hints = hints.clone();
            for (_, b) in &dynamic_jni {
                let clean = if obj.arch == crate::model::Arch::Arm {
                    b.fn_va & !1
                } else {
                    b.fn_va
                };
                if !local_hints.functions.contains(&clean) {
                    local_hints.functions.push(clean);
                }
            }
            &local_hints
        } else {
            hints
        }
    } else {
        hints
    };

    if functions && let Some(file) = file {
        // Names and source positions from the debug file, or from the
        // binary's own DWARF.
        let info = match crate::debuginfo::load(obj, debug) {
            Some(Ok(i)) => Some(i),
            Some(Err(err)) => {
                f.debug.rejected.push((std::path::PathBuf::new(), err));
                None
            }
            None => None,
        };
        let fx = {
            let _s = crate::progress::step(format!("{name}: functions found"));
            crate::functions::find_with(obj, true, info.as_ref(), effective_hints)
        };
        crate::progress::say(&format!("{name}: {} functions", fx.list.len()));
        if types {
            let _s = crate::progress::step(format!("{name}: types"));
            f.types = Some(crate::types::find(obj, info.as_ref()));
        }
        let lines_step = crate::progress::step(format!("{name}: source lines"));
        let own_lines = if info.as_ref().and_then(|i| i.lines.as_ref()).is_none()
            && obj
                .sections
                .iter()
                .any(|s| s.name == ".debug_line" && !s.data.is_empty())
        {
            crate::lines::LineInfo::load(file)
        } else {
            None
        };
        if let Some(lines) = info
            .as_ref()
            .and_then(|i| i.lines.as_ref())
            .or(own_lines.as_ref())
        {
            f.function_lines = fx
                .list
                .iter()
                .map(|func| {
                    lines
                        .find(func.address, None)
                        .filter(|l| l.line > 0 && !l.file.is_empty())
                        .map(|l| (l.file, l.line))
                })
                .collect();
        } else {
            // Go keeps each function's source position in its function table.
            let meta: crate::hmap::HashMap<u64, (String, u32)> = crate::langmeta::functions(obj)
                .into_iter()
                .filter_map(|m| Some((m.address, (m.file?, m.line?))))
                .collect();
            if !meta.is_empty() {
                f.function_lines = fx
                    .list
                    .iter()
                    .map(|func| meta.get(&func.address).cloned())
                    .collect();
            }
        }
        drop(lines_step);
        if let Some(declarations) = analysis
            && !obj.dotnet().is_some_and(|a| a.is_il_only())
        {
            let _s = crate::progress::step(format!("{name}: whole-program analysis"));
            f.protos = crate::decompile::debug_protos(obj, info.as_ref());
            // With the types debug information describes (unless --no-types).
            let t0 = std::time::Instant::now();
            f.analysis = crate::decompile::analyze_binary(
                obj,
                &fx,
                &mut f.protos,
                f.types.as_ref(),
                declarations,
            );
            f.analysis_seconds = Some(t0.elapsed().as_secs_f64());
        }
        let spans: Vec<(u64, u64)> = fx
            .list
            .iter()
            .map(|x| {
                if x.import.is_some() {
                    (x.address, 0)
                } else {
                    (x.address, x.size)
                }
            })
            .collect();
        f.consts = {
            let _s = crate::progress::step(format!("{name}: known constants"));
            if consts.is_empty() {
                crate::consts::find(obj, &spans)
            } else {
                crate::consts::find_with(obj, &spans, &consts.iter().collect::<Vec<_>>())
            }
        };
        f.functions = Some(fx);
    } else if functions && let Some(cf) = obj.jvm() {
        let _s = crate::progress::step(format!("{name}: JVM methods found"));
        let fx = crate::functions::find_with(obj, true, None, hints);
        crate::progress::say(&format!("{name}: {} methods", fx.list.len()));
        if types {
            let _s = crate::progress::step(format!("{name}: types"));
            f.types = Some(crate::types::find(obj, None));
        }
        // Export each method as a symbol so cross-class calls in the same JAR/project link cleanly.
        let (_, simple) = cf.package_and_simple_name();
        for m in &cf.methods {
            let Some(code) = &m.code else { continue };
            f.symbols.push(SymRow {
                name: format!("{simple}.{}", m.name),
                version: None,
                address: code.code_offset,
                size: code.code.len() as u64,
                kind: "func",
                binding: "global",
                section: Some(".class".into()),
                exported: true,
                ordinal: None,
                forwarder: None,
            });
        }
        // Record cross-class calls as imports + dependencies for `db link`.
        let mut seen_deps: std::collections::HashSet<String> = Default::default();
        let mut seen_imps: std::collections::HashSet<(Option<String>, String)> = Default::default();
        for c in &fx.calls {
            let Some(imp) = &c.import else { continue };
            if let Some(lib) = &imp.library
                && seen_deps.insert(lib.clone())
            {
                f.deps.push(DepRow {
                    library: lib.clone(),
                    kind: "needed",
                });
            }
            if seen_imps.insert((imp.library.clone(), imp.name.clone())) {
                f.imports.push(ImportRow {
                    library: imp.library.clone(),
                    name: imp.name.clone(),
                    ordinal: None,
                    version: None,
                    weak: true,
                    delay: false,
                });
            }
        }
        // Extract JVM string literals (`CONSTANT_String`) from the constant pool
        // (including `StringConcatFactory` recipes), with method xrefs.
        let mut str_xrefs: std::collections::HashMap<u16, Vec<u64>> = Default::default();
        for m in &cf.methods {
            let Some(code) = &m.code else { continue };
            for insn in crate::jvm::bytecode::decode(&code.code) {
                if let crate::jvm::bytecode::Operand::Cp(idx) = insn.operand
                    && matches!(insn.opcode, 0x12..=0x14)
                {
                    str_xrefs
                        .entry(idx)
                        .or_default()
                        .push(code.code_offset + insn.pc as u64);
                }
            }
        }
        for (cp_idx, entry) in cf.constant_pool.iter().enumerate() {
            if let crate::jvm::CpEntry::String(utf_idx) = entry
                && let Some(text) = crate::jvm::cp_utf8(&cf.constant_pool, *utf_idx)
                && !text.is_empty()
            {
                let xrefs = str_xrefs
                    .get(&(cp_idx as u16))
                    .map(|xs| {
                        xs.iter()
                            .map(|a| format!("{a:#x}"))
                            .collect::<Vec<_>>()
                            .join(",")
                    })
                    .unwrap_or_default();
                f.strings.push(StringRow {
                    address: Some(cp_idx as u64),
                    file_offset: None,
                    encoding: "utf8",
                    origin: "jvm-const".into(),
                    section: ".class".into(),
                    text: text.to_string(),
                    xrefs,
                });
            }
        }
        f.functions = Some(fx);
    } else if functions && let Some(chunk) = obj.lua() {
        let _s = crate::progress::step(format!("{name}: Lua functions found"));
        let fx = crate::functions::find_with(obj, true, None, hints);
        crate::progress::say(&format!("{name}: {} Lua functions", fx.list.len()));
        for (va, text) in crate::lua::decompile::collect_strings(chunk) {
            f.strings.push(StringRow {
                address: Some(va),
                file_offset: None,
                encoding: "utf8",
                origin: "lua-const".into(),
                section: ".luac".into(),
                text,
                xrefs: String::new(),
            });
        }
        f.functions = Some(fx);
    } else if functions && let Some(wm) = obj.wasm() {
        let _s = crate::progress::step(format!("{name}: WebAssembly functions found"));
        let fx = crate::functions::find_with(obj, true, None, hints);
        crate::progress::say(&format!("{name}: {} WebAssembly functions", fx.list.len()));
        for (va, text) in crate::wasm::decompile::collect_strings(wm) {
            f.strings.push(StringRow {
                address: Some(va),
                file_offset: None,
                encoding: "utf8",
                origin: "wasm-data".into(),
                section: ".wasm".into(),
                text,
                xrefs: String::new(),
            });
        }
        f.functions = Some(fx);
    } else if functions && let Some(pyc) = obj.pyc() {
        let _s = crate::progress::step(format!("{name}: Python bytecode functions found"));
        let fx = crate::functions::find_with(obj, true, None, hints);
        crate::progress::say(&format!("{name}: {} Python code objects", fx.list.len()));
        for pf in &pyc.funcs {
            if pf.index == 0 {
                continue;
            }
            f.symbols.push(SymRow {
                name: pf.display_name.clone(),
                version: None,
                address: pf.vma,
                size: pf.code.code.len().max(1) as u64,
                kind: "func",
                binding: if pf.code.name.starts_with('_') {
                    "local"
                } else {
                    "global"
                },
                section: Some(".pyc".into()),
                exported: !pf.code.name.starts_with('_'),
                ordinal: None,
                forwarder: None,
            });
        }
        for (va, text) in crate::pyc::decompile::collect_strings(pyc) {
            f.strings.push(StringRow {
                address: Some(va),
                file_offset: None,
                encoding: "utf8",
                origin: "pyc-const".into(),
                section: ".pyc".into(),
                text,
                xrefs: String::new(),
            });
        }
        f.functions = Some(fx);
    } else if functions && let Some(dex) = obj.dex() {
        let _s = crate::progress::step(format!("{name}: Dalvik DEX methods found"));
        let fx = crate::functions::find_with(obj, true, None, hints);
        crate::progress::say(&format!(
            "{name}: {} classes, {} methods",
            dex.classes.len(),
            fx.list.len()
        ));
        if types {
            let _s = crate::progress::step(format!("{name}: types"));
            f.types = Some(crate::types::find(obj, None));
        }
        for cls in &dex.classes {
            let (_, simple) = cls.package_and_simple_name();
            let fqn = cls.full_java_name();
            for m in cls.all_methods() {
                let Some(code) = &m.code else { continue };
                let mname = dex
                    .method_id(m)
                    .map(|mid| mid.name.as_str())
                    .unwrap_or("unknown");
                f.symbols.push(SymRow {
                    name: format!("{simple}.{mname}"),
                    version: Some(fqn.clone()),
                    address: code.code_offset,
                    size: (code.insns.len() * 2).max(2) as u64,
                    kind: "func",
                    binding: "global",
                    section: Some(".dex".into()),
                    exported: (m.access_flags & crate::dex::ACC_PRIVATE) == 0,
                    ordinal: None,
                    forwarder: None,
                });
            }
        }
        let mut seen_deps: std::collections::HashSet<String> = Default::default();
        let mut seen_imps: std::collections::HashSet<(Option<String>, String)> = Default::default();
        // Record `System.loadLibrary("foo")` -> `libfoo.so` dependencies for JNI cross-linking.
        for lib_so in crate::dex::collect_load_library_names(dex) {
            if seen_deps.insert(lib_so.clone()) {
                f.deps.push(DepRow {
                    library: lib_so,
                    kind: "needed",
                });
            }
        }
        // Record `Java_pkg_Class_method` JNI imports for every `native` method declared in DEX,
        // storing `<name><signature>` in `version` so `db link` can also match dynamic
        // `JNI_OnLoad` / `RegisterNatives` bindings when no static `Java_*` export exists.
        for (_label, jni_sym, sig_key) in crate::dex::native_method_jni_imports_with_sigs(dex) {
            if seen_imps.insert((None, jni_sym.clone())) {
                f.imports.push(ImportRow {
                    library: None,
                    name: jni_sym,
                    ordinal: None,
                    version: sig_key,
                    weak: true,
                    delay: false,
                });
            }
        }
        for c in &fx.calls {
            let Some(imp) = &c.import else { continue };
            if seen_imps.insert((imp.library.clone(), imp.name.clone())) {
                f.imports.push(ImportRow {
                    library: imp.library.clone(),
                    name: imp.name.clone(),
                    ordinal: None,
                    version: None,
                    weak: true,
                    delay: false,
                });
            }
        }
        for (idx, text, xrefs) in crate::dex::collect_referenced_strings(dex) {
            let xref_s = xrefs
                .iter()
                .map(|a| format!("{a:#x}"))
                .collect::<Vec<_>>()
                .join(",");
            f.strings.push(StringRow {
                address: Some(idx as u64),
                file_offset: None,
                encoding: "utf8",
                origin: "dex-const".into(),
                section: ".dex".into(),
                text,
                xrefs: xref_s,
            });
        }
        // Index decoded APK XML resources (`AndroidManifest.xml` and `res/**/*.xml` layouts)
        // under `.rsrc` on the primary `classes.dex` so they appear in Kire's Resources tab.
        if name.eq_ignore_ascii_case("classes.dex")
            && let Some(dir) = std::path::Path::new(path).parent()
        {
            if let Ok(manifest_xml) = std::fs::read_to_string(dir.join("AndroidManifest.xml"))
                && !manifest_xml.trim().is_empty()
            {
                f.strings.push(StringRow {
                    address: None,
                    file_offset: Some(0),
                    encoding: "utf8",
                    origin: "AndroidManifest.xml".into(),
                    section: ".rsrc".into(),
                    text: manifest_xml,
                    xrefs: String::new(),
                });
            }
            if let Ok(index_txt) = std::fs::read_to_string(dir.join("res_xml_index.txt")) {
                for (i, line) in index_txt.lines().enumerate() {
                    let (rel, rname) = line.split_once('\t').unwrap_or((line, ""));
                    if rel.is_empty() || rel.starts_with('/') || rel.contains("..") {
                        continue;
                    }
                    if let Ok(xml) = std::fs::read_to_string(dir.join(rel))
                        && !xml.trim().is_empty()
                    {
                        let origin = if rname.is_empty() {
                            rel.to_string()
                        } else {
                            format!("{rname} ({rel})")
                        };
                        f.strings.push(StringRow {
                            address: None,
                            file_offset: Some((i + 1) as u64),
                            encoding: "utf8",
                            origin,
                            section: ".rsrc".into(),
                            text: xml,
                            xrefs: String::new(),
                        });
                    }
                }
            }
        }
        // Record polymorphic DEX virtual/interface dispatch edges in `vcalls`.
        let resolver = crate::dex::bytecode::DexCallResolver::new(dex);
        for vc in resolver.collect_all_vcalls() {
            f.analysis
                .structs
                .resolved_calls
                .push(crate::decompile::structs::ResolvedCall {
                    caller: vc.caller,
                    site: vc.site,
                    callee: vc.callee,
                    tail: false,
                    via_class: Some(vc.via),
                    slot: None,
                });
        }
        f.functions = Some(fx);
    } else if functions && obj.is_16bit() {
        let _s = crate::progress::step(format!("{name}: 16-bit functions found"));
        let fx = crate::functions::find_with(obj, true, None, hints);
        crate::progress::say(&format!("{name}: {} functions", fx.list.len()));
        f.functions = Some(fx);
    }
    // How it was built: with its debug file and its functions' prologues.
    let funcs: Vec<u64> = f
        .functions
        .as_ref()
        .map(|fx| {
            fx.list
                .iter()
                .filter(|x| x.import.is_none())
                .map(|x| x.address)
                .collect()
        })
        .unwrap_or_default();
    let dbg = f
        .debug
        .found
        .as_ref()
        .map(|(p, _, k)| (p.as_path(), *k == crate::debuginfo::Kind::Pdb));
    f.build = {
        let _s = crate::progress::step(format!("{name}: how it was built"));
        crate::build::detect(obj, dbg, &funcs)
    };

    f.kind = match file.map(|f| f.kind()) {
        None if obj.dex().is_some() => "dex",
        None if obj.format_name == "msdos" => "executable",
        None if obj.format_name == "ne-i8086" => {
            if crate::ne::parse(obj.data).is_some_and(|n| n.is_dll) {
                "shared-library"
            } else {
                "executable"
            }
        }
        Some(ObjectKind::Relocatable) => "object",
        Some(ObjectKind::Executable) if obj.file.as_ref().is_some_and(crate::objlink::is_laid_out) => "object",
        Some(ObjectKind::Executable) => "executable",
        Some(ObjectKind::Dynamic) => "shared-library",
        Some(ObjectKind::Core) => "core",
        _ => "unknown",
    };

    if file.is_none() && obj.format_name == "ne-i8086"
        && let Some(n) = crate::ne::parse(obj.data)
    {
        if let Some(e) = n.entry_vma {
            f.entry = e;
        }
        if !n.module_name.is_empty() {
            f.soname = Some(n.module_name.clone());
        }
        for m in n.imported_modules {
            f.deps.push(DepRow {
                library: m,
                kind: "needed",
            });
        }
        for e in n.exports {
            let sec_name = obj
                .sections
                .iter()
                .find(|s| s.contains(e.vma))
                .map(|s| s.name.clone());
            f.symbols.push(SymRow {
                name: e.name,
                version: None,
                address: e.vma,
                size: 0,
                kind: "text",
                binding: "global",
                section: sec_name,
                exported: true,
                ordinal: Some(e.ordinal as u32),
                forwarder: None,
            });
        }
    } else if file.is_none() && obj.format_name == "msdos"
        && let Some(m) = crate::mz::parse(obj.data)
    {
        let entry = (m.cs as u64).wrapping_mul(16).wrapping_add(m.ip as u64);
        if obj.sections.iter().any(|s| s.contains(entry)) {
            f.entry = entry;
        }
    }

    if let Some(file) = file {
        match file {
            object::File::Elf32(e) => elf_facts(obj, e, &mut f),
            object::File::Elf64(e) => elf_facts(obj, e, &mut f),
            // (And the COFF symbol table MinGW leaves in: its data's names,
            // `luaT_typenames_`, which the functions' don't give.)
            object::File::Pe32(p) => {
                pe_facts(p, &mut f);
                coff_data_symbols(file, &mut f);
            }
            object::File::Pe64(p) => {
                pe_facts(p, &mut f);
                coff_data_symbols(file, &mut f);
            }
            object::File::MachO32(_) | object::File::MachO64(_) => macho_facts(file, &mut f),
            _ => generic_symbols(file, &mut f, false),
        }
        // Surface dynamically registered `JNI_OnLoad` / `RegisterNatives` targets as
        // exported symbols (and name stripped functions) so DEX `native` methods link cleanly.
        if !dynamic_jni.is_empty() && f.kind == "shared-library" {
            for (cls_hint, b) in &dynamic_jni {
                let clean = if obj.arch == crate::model::Arch::Arm {
                    b.fn_va & !1
                } else {
                    b.fn_va
                };
                let sec_name = obj
                    .sections
                    .iter()
                    .find(|s| s.code && s.contains(clean))
                    .map(|s| s.name.clone());
                let mut sym_names = vec![format!("JNI_RegisterNatives::{}{}", b.name, b.signature)];
                if let Some(cls) = cls_hint {
                    let desc = format!("L{cls};");
                    sym_names.push(crate::dex::jni_export_name(&desc, &b.name, None));
                }
                for sym_name in sym_names {
                    if !f
                        .symbols
                        .iter()
                        .any(|s| s.name == sym_name && s.address == b.fn_va)
                    {
                        f.symbols.push(SymRow {
                            name: sym_name,
                            version: None,
                            address: b.fn_va,
                            size: 0,
                            kind: "func",
                            binding: "global",
                            section: sec_name.clone(),
                            exported: true,
                            ordinal: None,
                            forwarder: None,
                        });
                    }
                }
                if let Some(fx) = f.functions.as_mut()
                    && let Some(func) = fx.list.iter_mut().find(|x| x.address == clean)
                    && func.name.is_none()
                {
                    func.name = Some(format!("jni_{}", b.name));
                }
            }
        }
        // Linux kernel module (`.ko`) metadata: wire `.modinfo` `depends=` into
        // project dependencies, mark `__ksymtab_strings` symbols as exported,
        // and surface `.kire.stubs` external symbols in `f.imports`.
        if let Some(modinfo) = obj
            .sections
            .iter()
            .find(|s| s.name == ".modinfo" && !s.data.is_empty())
        {
            for raw in modinfo.data.split(|&b| b == 0) {
                if let Some(rest) = raw.strip_prefix(b"depends=") {
                    for dep in String::from_utf8_lossy(rest)
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        let lib = format!("{dep}.ko");
                        if !f.deps.iter().any(|d| d.library == lib) {
                            f.deps.push(DepRow {
                                library: lib,
                                kind: "needed",
                            });
                        }
                    }
                }
            }
            if let Some(ksym_sec) = obj
                .sections
                .iter()
                .find(|s| s.name == "__ksymtab_strings" && !s.data.is_empty())
            {
                let exported_names: std::collections::HashSet<String> = ksym_sec
                    .data
                    .split(|&b| b == 0)
                    .filter(|b| !b.is_empty())
                    .map(|b| String::from_utf8_lossy(b).into_owned())
                    .collect();
                for sym in &mut f.symbols {
                    if exported_names.contains(&sym.name) {
                        sym.exported = true;
                    }
                }
            }
            let mut seen_imp: std::collections::HashSet<String> =
                f.imports.iter().map(|i| i.name.clone()).collect();
            for sym in &f.symbols {
                if sym.section.as_deref() == Some(".kire.stubs")
                    && !sym.name.is_empty()
                    && seen_imp.insert(sym.name.clone())
                {
                    f.imports.push(ImportRow {
                        library: None,
                        name: sym.name.clone(),
                        ordinal: None,
                        version: None,
                        weak: false,
                        delay: false,
                    });
                }
            }
        }
    }

    if let Some(opts) = strings {
        let _s = crate::progress::step(format!("{name}: strings"));
        let syms = crate::build_symmap(obj, false);
        let code: HashSet<&str> = obj
            .sections
            .iter()
            .filter(|s| s.code && obj.format_name != "msdos")
            .map(|s| s.name.as_str())
            .collect();
        // Without `scan_strings` (the file is in the project already), only
        // those the code builds, found with the functions.
        let mut all = if scan_strings {
            crate::strings::collect(obj, obj.data, opts, &syms)
        } else {
            Vec::new()
        };
        // Strings the code builds with stores.
        // (Those the whole-program analysis found, and the rest from
        // the functions it didn't look at.)
        if let Some(fx) = &f.functions {
            let (done, mut built) = f.analysis.built.take().unwrap_or_default();
            built.extend(crate::decompile::built_strings_but(obj, fx, opts.scan.min_len, &done));
            built.sort_by_key(|s| s.addrs.first().copied());
            built.dedup_by_key(|s| s.addrs.first().copied());
            crate::strings::add_built(obj, opts, &syms, &built, &mut all);
        }
        // Short names a table kept in a code section points to (MSACCESS's
        // switch table: `USER`, `RO`, `CMD`), found by the pointers.
        if scan_strings && let Some(fx) = &f.functions {
            island_strings(obj, fx, &mut all);
        }
        // (A function's first bytes read as text: what a callback's
        // address taken points to, not a string. Since change 700.)
        let starts: HashSet<u64> = if crate::switches::on("KIRE_STRINGS_AT_FUNCTIONS") {
            HashSet::default()
        } else {
            f.functions
                .as_ref()
                .map(|fx| fx.list.iter().filter(|x| x.import.is_none()).map(|x| x.address).collect())
                .unwrap_or_default()
        };
        for s in all {
            if !code_strings
                && s.origin == s.region
                && code.contains(s.region.as_str())
                && (s.xrefs.is_empty() || s.vma.is_some_and(|v| starts.contains(&v)))
            {
                continue;
            }
            let xrefs: Vec<String> = s
                .xrefs
                .iter()
                .map(|(a, l, k, _)| {
                    let mut x = format!("{a:x}");
                    if !l.is_empty() {
                        x.push(' ');
                        x.push_str(l);
                    }
                    if *k != "code" {
                        x.push_str(&format!(" ({k})"));
                    }
                    x
                })
                .collect();
            f.strings.push(StringRow {
                address: s.vma,
                file_offset: s.file_off,
                encoding: s.enc.name(),
                origin: s.origin,
                section: s.region,
                text: s.text,
                xrefs: xrefs.join(", "),
            });
        }
    }
    if let Some(asm) = obj.dotnet() {
        // P/Invoke declarations become imports and "pinvoke" dependencies so
        // Kire links managed calls directly to native DLLs in the project.
        let mut seen_mods: HashSet<String> = f.deps.iter().map(|d| d.library.to_ascii_lowercase()).collect();
        for pi in &asm.pinvokes {
            if !pi.module_name.is_empty() && seen_mods.insert(pi.module_name.to_ascii_lowercase()) {
                f.deps.push(DepRow {
                    library: pi.module_name.clone(),
                    kind: "pinvoke",
                });
            }
            f.imports.push(ImportRow {
                library: (!pi.module_name.is_empty()).then(|| pi.module_name.clone()),
                name: pi.import_name.clone(),
                ordinal: None,
                version: None,
                weak: false,
                delay: false,
            });
        }
        // `#US` user string literals from managed metadata.
        for (tok, text) in asm.all_user_strings() {
            f.strings.push(StringRow {
                address: Some(tok as u64),
                file_offset: None,
                encoding: "utf16",
                origin: "dotnet-us".into(),
                section: "#US".into(),
                text,
                xrefs: String::new(),
            });
        }
    }
    run_time_deps(&mut f);
    f
}

/// Strings in data kept in a code section (`pointers::code_islands`)
/// that a pointer there points to, as references of kind `data` from the
/// pointer (also those shorter than strings are scanned for).
fn island_strings(
    obj: &crate::model::Obj,
    fx: &crate::functions::Functions,
    all: &mut Vec<crate::strings::Found>,
) {
    if !obj.sections.iter().any(|s| s.code && s.contents) {
        return;
    }
    let mut funcs: Vec<(u64, u64)> = fx
        .list
        .iter()
        .filter(|f| f.import.is_none())
        .map(|f| (f.address, f.size))
        .collect();
    funcs.sort_unstable();
    let mut targets: Vec<u64> = crate::strings::xrefs::collect(obj)
        .into_iter()
        .filter(|r| r.kind == crate::strings::xrefs::RefKind::Code)
        .map(|r| r.target)
        .filter(|&t| crate::pointers::is_code(obj, t))
        .collect();
    targets.sort_unstable();
    targets.dedup();
    let islands = crate::pointers::code_islands(obj, &funcs, &targets);
    if islands.is_empty() {
        return;
    }
    let mut at: crate::hmap::HashMap<u64, usize> = Default::default();
    for (i, s) in all.iter().enumerate() {
        if let Some(v) = s.vma {
            at.insert(v, i);
        }
    }
    let syms = crate::build_symmap(obj, false);
    for p in crate::pointers::island_pointers(obj, &islands) {
        let Some(text) = crate::pointers::island_text(obj, &islands, p.value) else {
            continue;
        };
        let label = syms.lookup(obj, p.at, None).unwrap_or_default();
        let x = (p.at, label, "data", 0);
        if let Some(&i) = at.get(&p.value) {
            if !all[i].xrefs.iter().any(|r| r.0 == p.at) {
                all[i].xrefs.push(x);
            }
            continue;
        }
        let Some(sec) = obj.sections.iter().find(|s| s.code && s.contains(p.value)) else {
            continue;
        };
        at.insert(p.value, all.len());
        all.push(crate::strings::Found {
            file_off: Some(sec.file_off + (p.value - sec.vma)),
            vma: Some(p.value),
            section: sec.index,
            region: sec.name.clone(),
            byte_len: text.len(),
            enc: crate::strings::Enc::Ascii,
            origin: sec.name.clone(),
            text,
            xrefs: vec![x],
        });
    }
}

/// Libraries the binary loads by name at run time: a string the code
/// refers to that names a library file, when the binary imports the
/// loader's call (`LoadLibrary*`, `dlopen`). Kept as dependencies of kind
/// `run-time`, followed at `add` like the others (`--no-run-time-libraries`
/// not), so the resource DLL a program loads (Access 97's MSAIN800.DLL)
/// is in the project.
fn run_time_deps(f: &mut Facts) {
    let loads = |n: &str| {
        let n = n.trim_start_matches('_');
        n.starts_with("LoadLibrary") || n.starts_with("LoadPackagedLibrary") || n == "dlopen"
    };
    if !f.imports.iter().any(|i| loads(&i.name)) {
        return;
    }
    let pe = f.format.starts_with("pe");
    let is_library = |t: &str| -> bool {
        let ok = |c: char| c.is_ascii_alphanumeric() || "_-+.".contains(c);
        if t.is_empty() || t.len() > 64 || t.starts_with('.') || !t.chars().all(ok) {
            return false;
        }
        let l = t.to_ascii_lowercase();
        if pe {
            [".dll", ".ocx", ".drv", ".cpl"]
                .iter()
                .any(|x| l.ends_with(x))
                && l.len() > 4
        } else {
            l.ends_with(".dylib")
                || (l.starts_with("lib") && (l.ends_with(".so") || l.contains(".so.")))
        }
    };
    let mut have: std::collections::HashSet<String> = f
        .deps
        .iter()
        .map(|d| d.library.to_ascii_lowercase())
        .collect();
    have.insert(f.name.to_ascii_lowercase());
    let mut found: Vec<String> = Vec::new();
    for s in &f.strings {
        // (Referred to by code: not the import table's own names.)
        if s.xrefs.is_empty() {
            continue;
        }
        let t = s.text.trim();
        let t = t.rsplit(['\\', '/']).next().unwrap_or(t);
        if is_library(t) && have.insert(t.to_ascii_lowercase()) {
            found.push(t.to_string());
        }
    }
    for library in found {
        f.deps.push(DepRow {
            library,
            kind: "run-time",
        });
    }
}

fn sym_kind(k: SymbolKind) -> &'static str {
    match k {
        SymbolKind::Text => "function",
        SymbolKind::Data => "object",
        SymbolKind::Section => "section",
        SymbolKind::File => "file",
        SymbolKind::Label => "label",
        SymbolKind::Tls => "tls",
        _ => "unknown",
    }
}

fn section_name(file: &object::File, s: SymbolSection) -> Option<String> {
    match s {
        SymbolSection::Section(i) => file
            .section_by_index(i)
            .ok()
            .and_then(|s| s.name().ok().map(str::to_string)),
        SymbolSection::Absolute => Some("*ABS*".into()),
        SymbolSection::Common => Some("*COM*".into()),
        _ => None,
    }
}

/// A PE's COFF symbols, but the names GCC makes for static locals and its
/// own pointers (`lenfix.1`, `.refptr.x`): COFF gives them no size, so
/// C that compiles would name `lenfix.1` where the debug information
/// declares `lenfix`.
fn coff_data_symbols(file: &object::File, f: &mut Facts) {
    let before = f.symbols.len();
    generic_symbols(file, f, true);
    let mut k = before;
    while k < f.symbols.len() {
        let s = &f.symbols[k];
        if s.kind == "object" && s.binding == "local" && s.name.contains('.') {
            f.symbols.remove(k);
        } else {
            // GCC's pointer to a variable another module has (`.refptr.x`,
            // global): a pointer's size, so that C that compiles declares
            // it under a name C can spell (MinGW zlib's `__p__fmode`).
            if s.size == 0 && s.name.starts_with(".refptr.") {
                f.symbols[k].size = if file.is_64() { 8 } else { 4 };
            }
            k += 1;
        }
    }
}

/// Symbols from the regular symbol table. For relocatable objects, defined
/// globals are what the object offers to the linker and undefined symbols
/// are what it needs.
fn generic_symbols(file: &object::File, f: &mut Facts, skip_names: bool) {
    // (An object file laid out as a program is one still: what it uses
    // from elsewhere in the places made for it.)
    let laid_out = crate::objlink::is_laid_out(file);
    let sizes = crate::cofflink::sizes(file);
    let relocatable = laid_out || file.kind() == ObjectKind::Relocatable;
    let elsewhere = |s: &object::Symbol| {
        s.is_undefined()
            || laid_out && matches!(section_name(file, s.section()).as_deref(), Some(".kire.stubs" | ".kire.extern"))
    };
    let seen: HashSet<(String, u64)> = if skip_names {
        f.symbols
            .iter()
            .map(|s| (s.name.clone(), s.address))
            .collect()
    } else {
        HashSet::default()
    };
    for s in file.symbols() {
        let name = match s.name() {
            Ok(n) if !n.is_empty() => n.to_string(),
            _ => continue,
        };
        if matches!(s.kind(), SymbolKind::Section | SymbolKind::File) {
            continue;
        }
        // (RISC-V's local labels, kept for the linker: change 1110.)
        if name.starts_with(".L")
            && matches!(file.architecture(), object::Architecture::Riscv32 | object::Architecture::Riscv64)
            && !crate::switches::on("KIRE_RISCV_LOCAL_LABELS")
        {
            continue;
        }
        if elsewhere(&s) {
            if relocatable {
                f.imports.push(ImportRow {
                    library: None,
                    name,
                    ordinal: None,
                    version: None,
                    weak: s.is_weak(),
                    delay: false,
                });
            }
            continue;
        }
        if seen.contains(&(name.clone(), s.address())) {
            continue;
        }
        let binding = if s.is_weak() {
            "weak"
        } else if s.is_global() {
            "global"
        } else {
            "local"
        };
        f.symbols.push(SymRow {
            name,
            version: None,
            address: s.address(),
            size: sizes.get(&s.address()).copied().unwrap_or(s.size()),
            kind: sym_kind(s.kind()),
            binding,
            section: section_name(file, s.section()),
            exported: relocatable && s.is_global(),
            ordinal: None,
            forwarder: None,
        });
    }
}

// ---------------------------------------------------------------------------
// ELF
// ---------------------------------------------------------------------------

fn elf_facts<Elf: FileHeader<Endian = Endianness>>(obj: &Obj, e: &ElfFile<'_, Elf>, f: &mut Facts) {
    let endian = e.endian();
    let data = e.data();

    // Interpreter (PT_INTERP) and PIE detection.
    for ph in e.elf_program_headers() {
        if ph.p_type(endian) == elf::PT_INTERP
            && let Ok(bytes) = ph.data(endian, data)
        {
            let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
            f.interpreter = Some(lossy(&bytes[..end]));
        }
    }
    let mut flags_1 = 0u64;
    let mut got_dynamic = false;
    if let Ok(dynamic) = e.elf_dynamic_table() {
        got_dynamic = true;
        for d in dynamic.dynamics() {
            let tag = d.d_tag(endian);
            if tag == elf::DT_NULL {
                break;
            }
            let val: u64 = d.d_val(endian).into();
            let s = || dynamic.strings().get(val as u32).map(lossy).ok();
            match tag {
                elf::DT_NEEDED => {
                    if let Some(lib) = s() {
                        f.deps.push(DepRow {
                            library: lib,
                            kind: "needed",
                        });
                    }
                }
                elf::DT_SONAME => f.soname = s(),
                elf::DT_RPATH => f.rpath.extend(
                    s().into_iter()
                        .flat_map(|p| p.split(':').map(str::to_string).collect::<Vec<_>>()),
                ),
                elf::DT_RUNPATH => f.runpath.extend(
                    s().into_iter()
                        .flat_map(|p| p.split(':').map(str::to_string).collect::<Vec<_>>()),
                ),
                elf::DT_FLAGS_1 => flags_1 = val,
                _ => {}
            }
        }
    }
    let dyn_fallback = (!got_dynamic || f.deps.is_empty() && f.soname.is_none())
        .then(|| crate::model::elf_dynamic_info(data))
        .flatten();
    if let Some(di) = &dyn_fallback {
        if f.deps.is_empty() {
            for lib in &di.needed {
                f.deps.push(DepRow {
                    library: lib.clone(),
                    kind: "needed",
                });
            }
        }
        if f.soname.is_none() {
            f.soname = di.soname.clone();
        }
        if f.rpath.is_empty() {
            f.rpath = di.rpath.clone();
        }
        if f.runpath.is_empty() {
            f.runpath = di.runpath.clone();
        }
        if flags_1 == 0 {
            flags_1 = di.flags_1;
        }
    }
    // A position-independent executable is ET_DYN too: DF_1_PIE says so,
    // or an interpreter without a soname (libc.so.6 has both an interpreter
    // and a soname: it is a library that can also be run).
    if f.kind == "shared-library"
        && (flags_1 & 0x0800_0000 != 0 || (f.interpreter.is_some() && f.soname.is_none()))
    {
        f.kind = "executable";
    }
    if let Some(interp) = &f.interpreter {
        f.deps.push(DepRow {
            library: interp.clone(),
            kind: "interpreter",
        });
    }

    // Dynamic symbols: exports (defined) and imports (undefined), with
    // versions. A version needed from another file names the library.
    let table = e.elf_section_table();
    let versions = table.versions(endian, data).ok().flatten();
    let Some(file) = obj.file.as_ref() else {
        return;
    };
    let mut had_dyn_syms = false;
    for s in file.dynamic_symbols() {
        had_dyn_syms = true;
        let name = match s.name() {
            Ok(n) if !n.is_empty() => n.to_string(),
            _ => continue,
        };
        let (mut version, mut ver_file) = (None, None);
        if let Some(vt) = &versions {
            let vi = vt.version_index(endian, s.index());
            if let Ok(Some(v)) = vt.version(vi.index()) {
                version = Some(lossy(v.name()));
                ver_file = v.file().map(lossy);
            }
        }
        let SymbolFlags::Elf { st_info, st_other } = s.flags() else {
            continue;
        };
        let bind = st_info.0 >> 4;
        if s.is_undefined() {
            f.imports.push(ImportRow {
                library: ver_file,
                name,
                ordinal: None,
                version,
                weak: bind == elf::STB_WEAK.0,
                delay: false,
            });
            continue;
        }
        let visible = matches!(st_other.0 & 3, 0 | 3);
        let binding = match bind {
            1 => "global",
            2 => "weak",
            10 => "unique",
            _ => "local",
        };
        f.symbols.push(SymRow {
            name,
            version,
            address: s.address(),
            size: s.size(),
            kind: sym_kind(s.kind()),
            binding,
            section: section_name(file, s.section()),
            exported: binding != "local" && visible,
            ordinal: None,
            forwarder: None,
        });
    }
    // Segment-only (`sstrip`) ELF fallback: extract imports & exports from PT_DYNAMIC.
    if !had_dyn_syms
        && let Some(di) = dyn_fallback.or_else(|| crate::model::elf_dynamic_info(data))
    {
        for s in di.symbols.iter().skip(1) {
            if s.name.is_empty() {
                continue;
            }
            let bind = s.st_info >> 4;
            let st_type = s.st_info & 0xf;
            if s.shndx == 0 {
                f.imports.push(ImportRow {
                    library: None,
                    name: s.name.clone(),
                    ordinal: None,
                    version: None,
                    weak: bind == elf::STB_WEAK.0,
                    delay: false,
                });
                continue;
            }
            let visible = matches!(s.st_other & 3, 0 | 3);
            let binding = match bind {
                1 => "global",
                2 => "weak",
                10 => "unique",
                _ => "local",
            };
            let kind = match st_type {
                2 | 10 => "func",
                1 | 6 => "data",
                _ => "other",
            };
            f.symbols.push(SymRow {
                name: s.name.clone(),
                version: None,
                address: s.addr,
                size: s.size,
                kind,
                binding,
                section: None,
                exported: binding != "local" && visible,
                ordinal: None,
                forwarder: None,
            });
        }
    }
    // The static symbol table adds non-exported definitions.
    generic_symbols(file, f, true);
}

// ---------------------------------------------------------------------------
// PE
// ---------------------------------------------------------------------------

fn pe_facts<Pe: ImageNtHeaders>(p: &PeFile<'_, Pe>, f: &mut Facts) {
    use object::read::pe::{ImageOptionalHeader, ImageThunkData};
    let oh = p.nt_headers().optional_header();
    f.image_base = Some(oh.image_base());
    let characteristics = p.nt_headers().file_header().characteristics.get(LE).0;
    f.kind = if characteristics & object::pe::IMAGE_FILE_DLL.0 != 0 {
        "shared-library"
    } else if p.section_by_name(".kire.stubs").is_some() {
        "object"
    } else {
        "executable"
    };
    if let Ok(Some(cv)) = p.pdb_info() {
        f.pdb_path = Some(lossy(cv.path()));
        let g = cv.guid();
        // GUID in canonical order, then the age: the key symbol servers use.
        let guid = format!(
            "{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{}",
            g[3],
            g[2],
            g[1],
            g[0],
            g[5],
            g[4],
            g[7],
            g[6],
            hex(&g[8..]).to_uppercase()
        );
        f.build_id = Some(format!("{guid}{:X}", cv.age()));
    }

    // Imports.
    if let Ok(Some(table)) = p.import_table()
        && let Ok(mut descs) = table.descriptors()
    {
        while let Ok(Some(d)) = descs.next() {
            let Ok(dll) = table.name(d.name.get(LE)) else {
                continue;
            };
            let dll = lossy(dll);
            f.deps.push(DepRow {
                library: dll.clone(),
                kind: "needed",
            });
            let oft = d.original_first_thunk.get(LE);
            let list = if oft != 0 { oft } else { d.first_thunk.get(LE) };
            if let Ok(mut thunks) = table.thunks(list) {
                while let Ok(Some(t)) = thunks.next::<Pe>() {
                    let (name, ordinal) = if t.is_ordinal() {
                        (format!("#{}", t.ordinal()), Some(t.ordinal() as u32))
                    } else {
                        match table.hint_name(t.address()) {
                            Ok((_, n)) => (lossy(n), None),
                            Err(_) => continue,
                        }
                    };
                    f.imports.push(ImportRow {
                        library: Some(dll.clone()),
                        name,
                        ordinal,
                        version: None,
                        weak: false,
                        delay: false,
                    });
                }
            }
        }
    }
    if let Ok(Some(table)) = p.delay_load_import_table()
        && let Ok(mut descs) = table.descriptors()
    {
        while let Ok(Some(d)) = descs.next() {
            let Ok(dll) = table.name(d.dll_name_rva.get(LE)) else {
                continue;
            };
            let dll = lossy(dll);
            f.deps.push(DepRow {
                library: dll.clone(),
                kind: "delay-load",
            });
            if let Ok(mut thunks) = table.thunks(d.import_name_table_rva.get(LE)) {
                while let Ok(Some(t)) = thunks.next::<Pe>() {
                    let (name, ordinal) = if t.is_ordinal() {
                        (format!("#{}", t.ordinal()), Some(t.ordinal() as u32))
                    } else {
                        match table.hint_name(t.address()) {
                            Ok((_, n)) => (lossy(n), None),
                            Err(_) => continue,
                        }
                    };
                    f.imports.push(ImportRow {
                        library: Some(dll.clone()),
                        name,
                        ordinal,
                        version: None,
                        weak: false,
                        delay: true,
                    });
                }
            }
        }
    }

    // Exports, including ordinal-only ones and forwarders.
    if let Ok(Some(table)) = p.export_table() {
        let dir = table.directory();
        if let Ok(n) = table.name_from_pointer(dir.name.get(LE)) {
            f.soname = Some(lossy(n));
        }
        let base = table.ordinal_base() as u32;
        let mut names: Vec<Option<String>> = vec![None; table.addresses().len()];
        for (ptr, idx) in table.name_iter() {
            if let (Ok(n), Some(slot)) =
                (table.name_from_pointer(ptr), names.get_mut(idx.0 as usize))
            {
                *slot = Some(lossy(n));
            }
        }
        for (i, a) in table.addresses().iter().enumerate() {
            let rva = a.get(LE);
            if rva == 0 {
                continue;
            }
            let ordinal = base + i as u32;
            let forwarder = table.forward_string(rva).ok().flatten().map(lossy);
            f.symbols.push(SymRow {
                name: names[i].clone().unwrap_or_else(|| format!("#{ordinal}")),
                version: None,
                address: if forwarder.is_some() {
                    0
                } else {
                    oh.image_base() + rva as u64
                },
                size: 0,
                kind: if forwarder.is_some() {
                    "forwarder"
                } else {
                    "export"
                },
                binding: "global",
                section: None,
                exported: true,
                ordinal: Some(ordinal),
                forwarder,
            });
        }
    }
    if f.soname.is_none() && f.kind == "shared-library" {
        f.soname = Some(f.name.clone());
    }
}

// ---------------------------------------------------------------------------
// Mach-O
// ---------------------------------------------------------------------------

fn macho_facts(file: &object::File, f: &mut Facts) {
    let cmds = match file {
        object::File::MachO64(m) => m.macho_load_commands().map(|c| (c, m.endian())),
        object::File::MachO32(m) => m.macho_load_commands().map(|c| (c, m.endian())),
        _ => return,
    };
    if let Ok((mut cmds, endian)) = cmds {
        while let Ok(Some(cmd)) = cmds.next() {
            let kind = match cmd.cmd() {
                macho::LC_LOAD_DYLIB => Some("needed"),
                macho::LC_LOAD_WEAK_DYLIB => Some("weak"),
                macho::LC_REEXPORT_DYLIB => Some("reexport"),
                macho::LC_LAZY_LOAD_DYLIB => Some("lazy"),
                macho::LC_LOAD_UPWARD_DYLIB => Some("upward"),
                _ => None,
            };
            if let (Some(kind), Ok(Some(d))) = (kind, cmd.dylib()) {
                if let Ok(name) = cmd.string(endian, d.dylib.name) {
                    f.deps.push(DepRow {
                        library: lossy(name),
                        kind,
                    });
                }
            } else if cmd.cmd() == macho::LC_ID_DYLIB {
                if let Ok(d) = cmd.data::<macho::DylibCommand<Endianness>>()
                    && let Ok(name) = cmd.string(endian, d.dylib.name)
                {
                    f.soname = Some(lossy(name));
                }
            } else if cmd.cmd() == macho::LC_RPATH
                && let Ok(rp) = cmd.data::<macho::RpathCommand<Endianness>>()
                && let Ok(p) = cmd.string(endian, rp.path)
            {
                f.rpath.push(lossy(p));
            }
        }
    }
    if let Ok(Some(uuid)) = file.mach_uuid() {
        f.build_id = Some(hex(&uuid));
    }
    if file.format() == BinaryFormat::MachO && f.kind == "shared-library" && f.soname.is_none() {
        f.soname = Some(f.name.clone());
    }
    // Imports with their two-level-namespace library, and the export trie.
    if let Ok(imports) = file.imports() {
        for imp in imports.flatten() {
            let object::NameOrOrdinal::Name(n) = imp.name() else {
                continue;
            };
            let lib = imp.library();
            f.imports.push(ImportRow {
                library: (!lib.is_empty()).then(|| lossy(lib)),
                name: lossy(n),
                ordinal: None,
                version: None,
                weak: imp.is_weak(),
                delay: false,
            });
        }
    }
    let mut exported = HashSet::default();
    if let Ok(exports) = file.exports() {
        for e in exports.flatten() {
            let object::NameOrOrdinal::Name(n) = e.name() else {
                continue;
            };
            let name = lossy(n);
            let address = match e.target() {
                object::ExportTarget::Address { address } => address,
                _ => 0,
            };
            exported.insert(name.clone());
            f.symbols.push(SymRow {
                name,
                version: None,
                address,
                size: 0,
                kind: "export",
                binding: if e.is_weak() { "weak" } else { "global" },
                section: None,
                exported: true,
                ordinal: None,
                forwarder: None,
            });
        }
    }
    let before = f.symbols.len();
    generic_symbols(file, f, true);
    for s in &mut f.symbols[before..] {
        if exported.contains(&s.name) {
            s.exported = true;
        }
    }
}

/// Lower-case display of demangled names, used when storing symbols.
pub fn demangled(name: &str) -> Option<String> {
    let d = crate::symbols::demangle_any(name);
    (d != name).then_some(d)
}
