//! Finding the functions in a binary, and the calls between them.
//!
//! Functions are gathered from every source the file offers, so that
//! stripped binaries still give a useful list:
//!
//! - the symbol tables (ELF, Mach-O, COFF): function symbols, with sizes;
//! - a separate debug file, when there is one: a PDB, an ELF `.debug`
//!   file or a `.dSYM` (see `debuginfo`);
//! - exports (PE export table, Mach-O export trie, ELF dynamic symbols);
//! - the entry point;
//! - unwind information: `.pdata` (PE x64 and ARM64) and `.eh_frame`
//!   (ELF, Mach-O), which describe every non-leaf function, with its size;
//! - Mach-O `LC_FUNCTION_STARTS`;
//! - import stubs: ELF PLT entries, Mach-O `__stubs`, and PE thunks that
//!   jump through the import address table;
//! - the entries of C++ virtual function tables (found through RTTI);
//! - language metadata: Go's function table (names, sizes) and
//!   Objective-C method lists (see `langmeta`);
//! - the targets of direct calls (x86, x86-64, AArch64), followed until no
//!   new function turns up;
//! - functions only reached through a pointer: addresses taken in code
//!   (`lea rdi, [rip+compare]` before `qsort`) and pointers stored in data
//!   (tables of functions, `.init_array`), from the relocations that put
//!   them there or, without relocations, from the data itself (see
//!   `pointers`).
//!
//! While looking for call targets, every call instruction is recorded, so
//! the result also has the call graph: who calls whom, including calls to
//! imported functions (through a stub, or through an import slot).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use object::read::macho::{MachHeader, MachOFile, Section as MachSection};
use object::read::pe::{ImageNtHeaders, PeFile};
use object::{
    Architecture, LittleEndian as LE, Object, ObjectSection, ObjectSegment, ObjectSymbol, ReadRef,
    RelocationKind, RelocationTarget, SectionIndex, SymbolFlags, SymbolKind, SymbolSection, elf,
    macho, pe,
};

use crate::model::{Arch, Obj, Section};

/// Where a function was found (bit flags; one function can have several).
pub const FROM_SYMBOL: u16 = 1;
pub const FROM_EXPORT: u16 = 2;
pub const FROM_ENTRY: u16 = 4;
pub const FROM_UNWIND: u16 = 8;
pub const FROM_STARTS: u16 = 16;
pub const FROM_CALL: u16 = 32;
pub const FROM_STUB: u16 = 64;
pub const FROM_DEBUG: u16 = 128;
pub const FROM_VTABLE: u16 = 256;
/// Language metadata: Go's function table, Objective-C method lists.
pub const FROM_META: u16 = 512;
/// Its address is stored in data (a table of functions, a constructor).
pub const FROM_POINTER: u16 = 1024;
/// Its address is taken in code (a callback passed on, a pointer stored).
pub const FROM_REF: u16 = 2048;
/// Code between known functions that nothing calls or points to (a leaf
/// function a stripped PE's `.pdata` leaves out).
pub const FROM_GAP: u16 = 4096;
/// A start the project's user gave (`db define`, MCP `define_code`).
pub const FROM_USER: u16 = 8192;

const SOURCE_NAMES: [(u16, &str); 14] = [
    (FROM_USER, "user"),
    (FROM_SYMBOL, "symbol"),
    (FROM_DEBUG, "debug"),
    (FROM_EXPORT, "export"),
    (FROM_ENTRY, "entry"),
    (FROM_UNWIND, "unwind"),
    (FROM_STARTS, "function-starts"),
    (FROM_CALL, "call"),
    (FROM_STUB, "stub"),
    (FROM_VTABLE, "vtable"),
    (FROM_META, "metadata"),
    (FROM_POINTER, "pointer"),
    (FROM_REF, "reference"),
    (FROM_GAP, "gap"),
];

/// "symbol,unwind,call" for a set of `FROM_*` flags.
pub fn source_names(bits: u16) -> String {
    SOURCE_NAMES
        .iter()
        .filter(|(b, _)| bits & b != 0)
        .map(|(_, n)| *n)
        .collect::<Vec<_>>()
        .join(",")
}

/// An imported symbol: the library (when the format says) and the name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Import {
    pub library: Option<String>,
    pub name: String,
}

#[derive(Clone, Debug)]
pub struct Function {
    /// The code section the function lies in.
    pub section: Option<SectionIndex>,
    pub section_name: String,
    /// Start address (section-relative in relocatable objects).
    pub address: u64,
    pub size: u64,
    /// The size comes from the file (symbol, unwind data or stub size);
    /// otherwise it runs to the next function, without trailing padding.
    pub size_known: bool,
    /// The file doesn't give the size, but following the code from the
    /// start (every branch) showed where it ends.
    pub size_measured: bool,
    /// Raw (mangled) name; `None` for functions only known by address.
    pub name: Option<String>,
    name_rank: u8,
    /// `FROM_*` flags.
    pub sources: u16,
    pub exported: bool,
    /// For an import stub or thunk: the symbol it jumps to.
    pub import: Option<Import>,
    /// Signature of its code (see `sigs`); `None` for small functions.
    pub sig: Option<u64>,
    /// 32-bit ARM: Thumb code (its address had the low bit set, or a
    /// Thumb call or `blx` reaches it).
    pub thumb: bool,
}

impl Function {
    pub fn end(&self) -> u64 {
        self.address.wrapping_add(self.size)
    }

    pub fn is_stub(&self) -> bool {
        self.import.is_some()
    }

    /// The name to show: the symbol, "entry", or `sub_ADDRESS`.
    pub fn label(&self) -> String {
        match &self.name {
            Some(n) => n.clone(),
            None if self.sources & FROM_ENTRY != 0 => "entry".into(),
            None => format!("sub_{:x}", self.address),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Call {
    /// Index of the calling function in `Functions::list`.
    pub caller: usize,
    /// Address of the call instruction.
    pub site: u64,
    /// The called function, when it is one of ours.
    pub callee: Option<usize>,
    /// The target address, when known (a direct call).
    pub target: Option<u64>,
    /// The imported symbol called (through a stub or an import slot).
    pub import: Option<Import>,
    /// A jump that leaves the function (a tail call), not a call.
    pub tail: bool,
}

/// A function's address taken (not a call): in code (`lea rdi, [rip+f]`)
/// or stored in data (a table of functions).
#[derive(Clone, Debug)]
pub struct Ref {
    /// The function whose code takes it (None: stored in data).
    pub from: Option<usize>,
    /// The instruction, or where in data it is stored.
    pub site: u64,
    /// The function (index in `Functions::list`).
    pub to: usize,
}

#[derive(Default)]
pub struct Functions {
    /// Sorted by section, then address.
    pub list: Vec<Function>,
    /// Sorted by caller, then call site.
    pub calls: Vec<Call>,
    /// Sorted by site.
    pub refs: Vec<Ref>,
    /// Data the debug file names (address, size, name): PDB globals and
    /// vtables, which a PE binary's own symbols don't have.
    pub data: Vec<(u64, u64, String)>,
}

impl Functions {
    /// Number of calls made by each function, and number of call sites
    /// that call it (both within this binary).
    pub fn call_counts(&self) -> (Vec<usize>, Vec<usize>) {
        let mut out = vec![0; self.list.len()];
        let mut inc = vec![0; self.list.len()];
        for c in &self.calls {
            out[c.caller] += 1;
            if let Some(t) = c.callee {
                inc[t] += 1;
            }
        }
        (out, inc)
    }
}

/// Find the functions of `obj`. With `calls`, also disassemble them to
/// find more functions (call targets) and record the call graph. `debug`
/// is the binary's separate debug file, if it has one.
/// What the project's user said about a binary's code: functions that start
/// at these addresses, and ranges (start, end) that are data, where no
/// function starts and none runs into.
#[derive(Debug, Clone, Default)]
pub struct CodeHints {
    pub functions: Vec<u64>,
    pub data: Vec<(u64, u64)>,
}

impl CodeHints {
    /// Whether an address lies in a range said to be data.
    pub fn in_data(&self, a: u64) -> bool {
        self.data.iter().any(|&(s, e)| a >= s && a < e)
    }
}

pub fn find(obj: &Obj, calls: bool, debug: Option<&crate::debuginfo::DebugInfo>) -> Functions {
    find_with(obj, calls, debug, &CodeHints::default())
}

/// `find`, with what the user said about the code (`hints`): their
/// function starts are functions (and followed for the calls in them);
/// their data ranges hold no function, and the functions before them end
/// where the data starts.
pub fn find_with(
    obj: &Obj,
    calls: bool,
    debug: Option<&crate::debuginfo::DebugInfo>,
    hints: &CodeHints,
) -> Functions {
    if let Some(cf) = obj.jvm() {
        return jvm_functions(cf);
    }
    if let Some(chunk) = obj.lua() {
        return lua_functions(chunk);
    }
    if let Some(wm) = obj.wasm() {
        return wasm_functions(wm);
    }
    if let Some(pyc) = obj.pyc() {
        return pyc_functions(pyc);
    }
    if let Some(dex) = obj.dex() {
        return dex_functions(dex);
    }
    let Some(file) = obj.file.as_ref() else {
        if obj.is_16bit() {
            return find_16bit(obj, hints);
        }
        return Functions::default();
    };
    let mut f = Finder::new(obj);
    // IL-only .NET assemblies have CIL bytecode in `.text`, not native machine
    // code: build their function list and call graph directly from ECMA-335
    // MethodDef metadata and CIL call instructions.
    if let Some(asm) = obj.dotnet()
        && asm.is_il_only()
    {
        return dotnet_functions(obj, asm);
    }
    f.hints = hints.clone();
    f.symbols(file);
    if let Some(d) = debug {
        for df in &d.functions {
            f.add(
                None,
                df.address,
                df.size,
                Some((&df.name, 1)),
                FROM_DEBUG,
                false,
                None,
            );
        }
    }
    // Functions the language runtime lists (Go, Objective-C).
    if !obj.relocatable {
        for m in crate::langmeta::functions(obj) {
            f.add(
                None,
                m.address,
                m.size,
                Some((&m.name, 3)),
                FROM_META,
                false,
                None,
            );
        }
    }
    // Virtual functions, found through C++ RTTI and vtables.
    for a in crate::types::vtable_functions(obj) {
        f.add(None, a, 0, None, FROM_VTABLE, false, None);
    }
    match file {
        object::File::Pe32(p) => f.pe(p),
        object::File::Pe64(p) => f.pe(p),
        object::File::MachO32(m) => f.macho(m),
        object::File::MachO64(m) => f.macho(m),
        _ => {}
    }
    if obj.is_elf() && !obj.relocatable {
        f.elf_plt();
    }
    if obj.is_elf() && !obj.relocatable && !crate::switches::on("KIRE_ELF_INIT_FINI_OFF") {
        f.init_fini();
    }
    if !obj.relocatable {
        f.entry(file);
        f.eh_frame(file);
    }
    // The starts the user gave.
    for a in hints.functions.clone() {
        f.add(None, a, 0, None, FROM_USER, false, None);
    }
    let can_decode = matches!(
        obj.arch,
        Arch::X86 | Arch::X86_64 | Arch::Aarch64 | Arch::Arm | Arch::Mips | Arch::RiscV32 | Arch::RiscV64
    );
    let mut sites = BTreeMap::new();
    if calls && can_decode {
        sites = f.follow_calls();
    }
    if can_decode && !obj.relocatable {
        f.name_thunks();
    }
    let mut out = f.finish(sites);
    if obj.is_elf() && !obj.relocatable {
        name_crt(obj, &mut out);
    }
    if let Some(d) = debug {
        // (The debug file's data, and the /GS cookie found by its check
        // where the debug file doesn't name it.)
        let mut data = d.data.clone();
        for x in out.data.drain(..) {
            if !data.iter().any(|(a, _, _)| *a == x.0) {
                data.push(x);
            }
        }
        out.data = data;
    }
    // Mixed-mode (.NET C++/CLI) assemblies: merge CIL managed call edges
    // alongside native x86/x64 calls.
    if let Some(asm) = obj.dotnet()
        && !asm.is_il_only()
    {
        let idx_by_va: std::collections::HashMap<u64, usize> = out
            .list
            .iter()
            .enumerate()
            .map(|(i, f)| (f.address, i))
            .collect();
        // Name ReadyToRun (R2R) native compiled methods from READYTORUN_HEADER.
        for &(rva, mtok) in &asm.r2r_entry_points {
            let va = asm.image_base + rva as u64;
            if let Some(&idx) = idx_by_va.get(&va)
                && out.list[idx].name.is_none()
                && let Some(m) = asm.method_by_tok(mtok)
            {
                out.list[idx].name = Some(format!("{} [R2R]", asm.method_qualified_name(m)));
                out.list[idx].name_rank = 3;
            }
        }
        for m in &asm.methods {
            if m.rva == 0 {
                continue;
            }
            let va = asm.image_base + m.rva as u64;
            let Some(&caller) = idx_by_va.get(&va) else {
                continue;
            };
            for c in crate::dotnet::cil::method_calls(obj, asm, m) {
                let callee = c.target.and_then(|t| idx_by_va.get(&t).copied());
                let import = c.import_name.map(|name| Import {
                    library: c.import_lib,
                    name,
                });
                out.calls.push(Call {
                    caller,
                    site: c.site,
                    callee,
                    target: c.target,
                    import,
                    tail: false,
                });
            }
        }
    }
    out
}

/// Build Kire's `Functions` list and call graph for a Python `.pyc` file.
fn pyc_functions(pyc: &crate::pyc::PycFile) -> Functions {
    let mut list: Vec<Function> = Vec::new();
    let mut idx_by_vma: std::collections::HashMap<u64, usize> = std::collections::HashMap::new();
    let mut idx_by_name: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for f in &pyc.funcs {
        let idx = list.len();
        idx_by_vma.insert(f.vma, idx);
        idx_by_name.entry(f.code.name.clone()).or_insert(idx);
        idx_by_name.entry(f.display_name.clone()).or_insert(idx);
        let mut sources = FROM_META;
        if f.index == 0 {
            sources |= FROM_ENTRY;
        }
        list.push(Function {
            section: Some(object::SectionIndex(0)),
            section_name: ".pyc".into(),
            address: f.vma,
            size: f.code.code.len().max(1) as u64,
            size_known: true,
            size_measured: false,
            name: Some(f.display_name.clone()),
            name_rank: 3,
            sources,
            exported: f.index == 0 || !f.code.name.starts_with('_'),
            import: None,
            sig: None,
            thumb: false,
        });
    }
    let mut calls: Vec<Call> = Vec::new();
    for f in &pyc.funcs {
        let Some(&caller) = idx_by_vma.get(&f.vma) else {
            continue;
        };
        for callee_name in crate::pyc::bytecode::func_calls(pyc, &f.code) {
            let callee = idx_by_name.get(&callee_name).copied();
            let target = callee.map(|ci| list[ci].address);
            let import = if callee.is_none() {
                Some(Import {
                    library: Some("python".into()),
                    name: callee_name,
                })
            } else {
                None
            };
            calls.push(Call {
                caller,
                site: f.vma,
                callee,
                target,
                import,
                tail: false,
            });
        }
    }
    Functions {
        list,
        calls,
        refs: Vec::new(),
        data: Vec::new(),
    }
}

/// Build Kire's `Functions` list and call graph for a WebAssembly `.wasm` module.
fn wasm_functions(m: &crate::wasm::WasmModule) -> Functions {
    let mut list: Vec<Function> = Vec::new();
    let mut idx_by_off: std::collections::HashMap<u64, usize> = std::collections::HashMap::new();
    for f in &m.funcs {
        let va = f.code_offset;
        if idx_by_off.contains_key(&va) {
            continue;
        }
        let idx = list.len();
        idx_by_off.insert(va, idx);
        let mut sources = FROM_META;
        if m.start_func == Some(f.func_idx)
            || f.name == "_start"
            || f.name == "main"
        {
            sources |= FROM_ENTRY;
        }
        list.push(Function {
            section: Some(object::SectionIndex(0)),
            section_name: ".wasm".into(),
            address: va,
            size: f.body.len().max(1) as u64,
            size_known: true,
            size_measured: false,
            name: Some(f.name.clone()),
            name_rank: 3,
            sources,
            exported: f.exported,
            import: None,
            sig: None,
            thumb: false,
        });
    }
    let mut calls: Vec<Call> = Vec::new();
    for f in &m.funcs {
        let Some(&caller) = idx_by_off.get(&f.code_offset) else {
            continue;
        };
        for c in crate::wasm::bytecode::func_calls(m, f) {
            let callee = c.target.and_then(|t| idx_by_off.get(&t).copied());
            let import = c.import_name.map(|name| Import {
                library: c.import_lib,
                name,
            });
            calls.push(Call {
                caller,
                site: c.site,
                callee,
                target: c.target,
                import,
                tail: false,
            });
        }
    }
    Functions {
        list,
        calls,
        data: Vec::new(),
        refs: Vec::new(),
    }
}

/// Build Kire's `Functions` list and call graph for a Lua 5.1–5.4 `.luac` chunk.
fn lua_functions(chunk: &crate::lua::LuaChunk) -> Functions {
    let protos = chunk.all_protos();
    let mut list: Vec<Function> = Vec::new();
    let mut idx_by_off: std::collections::HashMap<u64, usize> = std::collections::HashMap::new();
    for p in &protos {
        let va = p.code_offset;
        if idx_by_off.contains_key(&va) {
            continue;
        }
        let idx = list.len();
        idx_by_off.insert(va, idx);
        let mut sources = FROM_META;
        if p.name == "<main>" {
            sources |= FROM_ENTRY;
        }
        list.push(Function {
            section: Some(object::SectionIndex(0)),
            section_name: ".luac".into(),
            address: va,
            size: ((p.code.len() * 4).max(1)) as u64,
            size_known: true,
            size_measured: false,
            name: Some(p.name.clone()),
            name_rank: 3,
            sources,
            exported: true,
            import: None,
            sig: None,
            thumb: false,
        });
    }
    let mut calls: Vec<Call> = Vec::new();
    for p in &protos {
        let Some(&caller) = idx_by_off.get(&p.code_offset) else {
            continue;
        };
        for c in crate::lua::bytecode::proto_calls(p, chunk.version) {
            let callee = c.target.and_then(|t| idx_by_off.get(&t).copied());
            let import = c.import_name.map(|name| Import {
                library: None,
                name,
            });
            calls.push(Call {
                caller,
                site: c.site,
                callee,
                target: c.target,
                import,
                tail: false,
            });
        }
    }
    Functions {
        list,
        calls,
        data: Vec::new(),
        refs: Vec::new(),
    }
}

/// Build Kire's `Functions` list and call graph for an Android Dalvik `.dex` file.
fn dex_functions(dex: &crate::dex::DexFile) -> Functions {
    let mut list: Vec<Function> = Vec::new();
    let mut idx_by_off: std::collections::HashMap<u64, usize> = std::collections::HashMap::new();
    for cls in &dex.classes {
        let (_, simple) = cls.package_and_simple_name();
        for m in cls.all_methods() {
            let Some(code) = &m.code else { continue };
            let va = code.code_offset;
            if idx_by_off.contains_key(&va) {
                continue;
            }
            let idx = list.len();
            idx_by_off.insert(va, idx);
            let mname = dex
                .method_id(m)
                .map(|mid| mid.name.as_str())
                .unwrap_or("unknown");
            let mut sources = FROM_META;
            if matches!(mname, "main" | "onCreate") {
                sources |= FROM_ENTRY;
            }
            list.push(Function {
                section: Some(object::SectionIndex(0)),
                section_name: ".dex".into(),
                address: va,
                size: (code.insns.len() * 2).max(2) as u64,
                size_known: true,
                size_measured: false,
                name: Some(format!("{simple}.{mname}")),
                name_rank: 3,
                sources,
                exported: (m.access_flags & crate::dex::ACC_PUBLIC) != 0,
                import: None,
                sig: None,
                thumb: false,
            });
        }
    }
    let resolver = crate::dex::bytecode::DexCallResolver::new(dex);
    let mut calls: Vec<Call> = Vec::new();
    for cls in &dex.classes {
        for m in cls.all_methods() {
            let Some(code) = &m.code else { continue };
            let Some(&caller) = idx_by_off.get(&code.code_offset) else {
                continue;
            };
            let (direct, _) = resolver.resolve_method_calls(cls, m);
            for c in direct {
                let callee = c.target.and_then(|t| idx_by_off.get(&t).copied());
                let import = c.import_name.map(|name| Import {
                    library: c.import_lib,
                    name,
                });
                calls.push(Call {
                    caller,
                    site: c.site,
                    callee,
                    target: c.target,
                    import,
                    tail: false,
                });
            }
        }
    }
    Functions {
        list,
        calls,
        refs: Vec::new(),
        data: Vec::new(),
    }
}

/// Build Kire's `Functions` list and call graph for an IL-only `.NET` assembly
/// directly from ECMA-335 `MethodDef` metadata and CIL call instructions.
fn jvm_functions(cf: &crate::jvm::ClassFile) -> Functions {
    let mut list: Vec<Function> = Vec::new();
    let mut idx_by_off: std::collections::HashMap<u64, usize> = std::collections::HashMap::new();
    let (_, simple) = cf.package_and_simple_name();
    for m in &cf.methods {
        let Some(code) = &m.code else { continue };
        let va = code.code_offset;
        if idx_by_off.contains_key(&va) {
            continue;
        }
        let idx = list.len();
        idx_by_off.insert(va, idx);
        let mut sources = FROM_META;
        if m.name == "main" && m.descriptor == "([Ljava/lang/String;)V" {
            sources |= FROM_ENTRY;
        }
        list.push(Function {
            section: Some(object::SectionIndex(0)),
            section_name: ".class".into(),
            address: va,
            size: code.code.len().max(1) as u64,
            size_known: true,
            size_measured: false,
            name: Some(format!("{simple}.{}", m.name)),
            name_rank: 3,
            sources,
            exported: (m.access_flags & crate::jvm::ACC_PUBLIC) != 0,
            import: None,
            sig: None,
            thumb: false,
        });
    }
    let mut calls: Vec<Call> = Vec::new();
    for m in &cf.methods {
        let Some(code) = &m.code else { continue };
        let Some(&caller) = idx_by_off.get(&code.code_offset) else {
            continue;
        };
        for c in crate::jvm::bytecode::method_calls(cf, m) {
            let callee = c.target.and_then(|t| idx_by_off.get(&t).copied());
            let import = c.import_name.map(|name| Import {
                library: c.import_lib,
                name,
            });
            calls.push(Call {
                caller,
                site: c.site,
                callee,
                target: c.target,
                import,
                tail: false,
            });
        }
    }
    Functions {
        list,
        calls,
        refs: Vec::new(),
        data: Vec::new(),
    }
}

fn dotnet_functions(obj: &Obj, asm: &crate::dotnet::Assembly) -> Functions {
    let mut list: Vec<Function> = Vec::new();
    let mut idx_by_va: std::collections::HashMap<u64, usize> = std::collections::HashMap::new();
    for m in &asm.methods {
        if m.rva == 0 {
            continue;
        }
        let va = asm.image_base + m.rva as u64;
        if idx_by_va.contains_key(&va) {
            continue;
        }
        let sec = obj
            .sections
            .iter()
            .find(|s| s.contents && va >= s.vma && va < s.vma + s.size);
        let size = crate::dotnet::cil::parse_method_body(obj, asm, m)
            .map(|b| (b.code_va - b.header_va) + b.code_size as u64)
            .unwrap_or(1);
        let mut sources = FROM_META;
        if m.token == asm.entry_point_token {
            sources |= FROM_ENTRY;
        }
        let idx = list.len();
        idx_by_va.insert(va, idx);
        list.push(Function {
            section: sec.and_then(|s| s.index),
            section_name: sec.map(|s| s.name.clone()).unwrap_or_else(|| ".text".into()),
            address: va,
            size,
            size_known: true,
            size_measured: false,
            name: Some(asm.method_qualified_name(m)),
            name_rank: 3,
            sources,
            exported: false,
            import: None,
            sig: None,
            thumb: false,
        });
    }

    let mut calls: Vec<Call> = Vec::new();
    for m in &asm.methods {
        if m.rva == 0 {
            continue;
        }
        let va = asm.image_base + m.rva as u64;
        let Some(&caller) = idx_by_va.get(&va) else {
            continue;
        };
        for c in crate::dotnet::cil::method_calls(obj, asm, m) {
            let callee = c.target.and_then(|t| idx_by_va.get(&t).copied());
            let import = c.import_name.map(|name| Import {
                library: c.import_lib,
                name,
            });
            calls.push(Call {
                caller,
                site: c.site,
                callee,
                target: c.target,
                import,
                tail: false,
            });
        }
    }

    Functions {
        list,
        calls,
        refs: Vec::new(),
        data: Vec::new(),
    }
}

/// Discover functions and call edges in 16-bit x86 (`i8086`) binaries:
/// - **16-bit NE** (Windows 3.x / OS/2 1.x): seeds from `entry_vma` and the
///   Entry Table / Resident & Non-Resident Name Tables.
/// - **DOS MZ**: seeds from `CS:IP` (`cs * 16 + ip`).
///
/// Follows 16-bit near (`call rel16`) and far (`call seg:off`) calls using
/// `iced_x86::Decoder::with_ip(16, ...)`, stopping each function at `ret`/`retf`/`iret`.
fn find_16bit(obj: &Obj, hints: &CodeHints) -> Functions {
    use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, OpKind};

    let code_sec = |va: u64| {
        obj.sections
            .iter()
            .find(|s| s.code && s.contents && va >= s.vma && va < s.vma + s.data.len() as u64)
    };

    // va -> (name, sources, exported)
    let mut seeds: BTreeMap<u64, (Option<String>, u16, bool)> = BTreeMap::new();
    if obj.format_name == "ne-i8086"
        && let Some(n) = crate::ne::parse(obj.data)
    {
        if let Some(e) = n.entry_vma
            && code_sec(e).is_some()
        {
            seeds.insert(e, (None, FROM_ENTRY, false));
        }
        for ex in n.exports {
            if code_sec(ex.vma).is_some() {
                let e = seeds.entry(ex.vma).or_insert((None, 0, false));
                e.0 = Some(ex.name);
                e.1 |= FROM_SYMBOL;
                e.2 = true;
            }
        }
    } else if obj.format_name == "msdos"
        && let Some(m) = crate::mz::parse(obj.data)
    {
        let entry = (m.cs as u64).wrapping_mul(16).wrapping_add(m.ip as u64);
        if code_sec(entry).is_some() {
            seeds.insert(entry, (None, FROM_ENTRY, false));
        }
    }
    for &a in &hints.functions {
        if code_sec(a).is_some() {
            let e = seeds.entry(a).or_insert((None, 0, false));
            e.1 |= FROM_USER;
        }
    }

    let mut work: Vec<u64> = seeds.keys().copied().collect();
    let mut visited: HashSet<u64> = HashSet::new();
    let mut fn_ends: HashMap<u64, u64> = HashMap::new();
    let mut raw_calls: Vec<(u64, u64, u64)> = Vec::new(); // (caller_va, site, target_va)

    while let Some(start) = work.pop() {
        if !visited.insert(start) {
            continue;
        }
        let Some(sec) = code_sec(start) else {
            continue;
        };
        // Follow basic blocks within the same segment (up to 512 instructions)
        let mut bb_work = vec![start];
        let mut bb_seen: HashSet<u64> = HashSet::new();
        let mut max_end = start + 1;
        let mut steps = 0usize;
        while let Some(bb) = bb_work.pop() {
            if !bb_seen.insert(bb) || bb < sec.vma || bb >= sec.vma + sec.data.len() as u64 {
                continue;
            }
            let off = (bb - sec.vma) as usize;
            let mut dec = Decoder::with_ip(16, &sec.data[off..], bb, DecoderOptions::NONE);
            let mut ins = Instruction::default();
            while dec.can_decode() && steps < 512 {
                dec.decode_out(&mut ins);
                steps += 1;
                if ins.is_invalid() {
                    break;
                }
                let next_ip = ins.next_ip();
                max_end = max_end.max(next_ip);
                match ins.flow_control() {
                    FlowControl::Return | FlowControl::Exception => break,
                    FlowControl::UnconditionalBranch => {
                        if ins.op0_kind() == OpKind::NearBranch16 {
                            let seg_base = sec.vma & !0xffff;
                            let target = seg_base | ins.near_branch16() as u64;
                            if target >= start && target < sec.vma + sec.data.len() as u64 {
                                bb_work.push(target);
                            }
                        }
                        break;
                    }
                    FlowControl::ConditionalBranch => {
                        if ins.op0_kind() == OpKind::NearBranch16 {
                            let seg_base = sec.vma & !0xffff;
                            let target = seg_base | ins.near_branch16() as u64;
                            if target >= start && target < sec.vma + sec.data.len() as u64 {
                                bb_work.push(target);
                            }
                        }
                    }
                    FlowControl::Call => {
                        let target = match ins.op0_kind() {
                            OpKind::NearBranch16 => {
                                Some((sec.vma & !0xffff) | ins.near_branch16() as u64)
                            }
                            OpKind::FarBranch16 => Some(
                                ((ins.far_branch_selector() as u64) << 16)
                                    | (ins.far_branch16() as u64),
                            ),
                            _ => None,
                        };
                        if let Some(t) = target
                            && code_sec(t).is_some()
                        {
                            raw_calls.push((start, ins.ip(), t));
                            if let std::collections::btree_map::Entry::Vacant(e) = seeds.entry(t) {
                                e.insert((None, FROM_CALL, false));
                                work.push(t);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        fn_ends.insert(start, max_end);
    }

    let mut list: Vec<Function> = Vec::new();
    let mut idx_by_va: HashMap<u64, usize> = HashMap::new();
    for (va, (name, sources, exported)) in &seeds {
        let Some(sec) = code_sec(*va) else { continue };
        let end = fn_ends.get(va).copied().unwrap_or(va + 1).max(va + 1);
        idx_by_va.insert(*va, list.len());
        list.push(Function {
            section: sec.index,
            section_name: sec.name.clone(),
            address: *va,
            size: end - *va,
            size_known: false,
            size_measured: true,
            name: name.clone(),
            name_rank: if name.is_some() { 3 } else { 0 },
            sources: *sources,
            exported: *exported,
            import: None,
            sig: None,
            thumb: false,
        });
    }

    let mut calls = Vec::new();
    for (caller_va, site, target_va) in raw_calls {
        if let Some(&caller) = idx_by_va.get(&caller_va) {
            calls.push(Call {
                caller,
                site,
                callee: idx_by_va.get(&target_va).copied(),
                target: Some(target_va),
                import: None,
                tail: false,
            });
        }
    }

    Functions {
        list,
        calls,
        refs: Vec::new(),
        data: Vec::new(),
    }
}

/// The C runtime's start-up functions in a stripped ELF program, by where
/// crtstuff puts them: `frame_dummy` first in `.init_array`,
/// `__do_global_dtors_aux` first in `.fini_array`, and right before the
/// latter `register_tm_clones` and before that `deregister_tm_clones`, the
/// four one after the other (gcc and clang alike). Named, they are known
/// for the C runtime's (not the program's code; difftest leaves them out:
/// it ran `__do_global_dtors_aux` side by side).
fn name_crt(obj: &Obj, out: &mut Functions) {
    let first = |name: &str| -> Option<u64> {
        let s = obj.sections.iter().find(|s| s.name == name && s.contents)?;
        let n = if obj.bits64 { 8 } else { 4 };
        let b = s.data.get(..n)?;
        // (Big-endian MIPS's in its order; change 515.)
        let big = !crate::switches::on("KIRE_GNU_LAYOUT_OFF")
            && obj.file.as_ref().is_some_and(|f| !object::Object::is_little_endian(f));
        let a = match (n == 8, big) {
            (true, false) => u64::from_le_bytes(b.try_into().ok()?),
            (true, true) => u64::from_be_bytes(b.try_into().ok()?),
            (false, false) => u32::from_le_bytes(b.try_into().ok()?) as u64,
            (false, true) => u32::from_be_bytes(b.try_into().ok()?) as u64,
        };
        // (32-bit ARM's Thumb functions: the low bit set; change 515.)
        Some(if obj.arch == crate::model::Arch::Arm && !crate::switches::on("KIRE_GNU_LAYOUT_OFF") { a & !1 } else { a })
    };
    let (Some(init), Some(fini)) = (first(".init_array"), first(".fini_array")) else {
        return;
    };
    let index = |a: u64| {
        out.list
            .iter()
            .position(|f| f.address == a && f.import.is_none())
    };
    let (Some(fd), Some(dt)) = (index(init), index(fini)) else {
        return;
    };
    // (In order, unnamed: as crtstuff lays them out.)
    if dt < 2 || fd != dt + 1 || out.list[dt].name.is_some() || out.list[fd].name.is_some() {
        return;
    }
    let (reg, dereg) = (dt - 1, dt - 2);
    if out.list[reg].name.is_some() || out.list[dereg].name.is_some() {
        return;
    }
    for (i, n) in [
        (dereg, "deregister_tm_clones"),
        (reg, "register_tm_clones"),
        (dt, "__do_global_dtors_aux"),
        (fd, "frame_dummy"),
    ] {
        out.list[i].name = Some(n.to_string());
    }
}

// ---------------------------------------------------------------------------

/// A pointer slot that calls go through: an import (IAT entry, GOT entry,
/// Mach-O symbol pointer) or a local function's address.
#[derive(Clone)]
enum Slot {
    Import(Import),
    Local(u64),
}

/// What a call instruction calls.
#[derive(Clone, Copy, Debug)]
enum CallKind {
    Direct(u64),
    /// Through a pointer in memory at this address.
    Slot(u64),
    /// Through a register, or a memory operand we can't compute.
    Other,
    /// Not a call: an unconditional jump. When it leaves the function, it
    /// is a tail call, and its target is a function too.
    Jump(u64),
    /// A jump through a pointer in memory (a tail call to an import).
    JumpSlot(u64),
    /// Not a call: an address in code taken (`lea rdi, [rip+f]`, `push
    /// offset f`, `adrp`+`add`), and whether it is relative to the
    /// instruction (an address for sure, not a number that looks like one).
    Ref(u64, bool),
    /// Not a call: a jump through a table of addresses at this address (a
    /// `switch`; its entries aren't functions).
    Table(u64),
}

struct Site {
    /// Section key (see `Finder::key`).
    key: usize,
    /// End of the call instruction (for matching relocations).
    next: u64,
    kind: CallKind,
    /// For relocatable objects: what the relocation at the call says.
    reloc: Option<RelocTarget>,
}

#[derive(Clone)]
enum RelocTarget {
    Local(usize, u64),
    External(String),
}

struct Finder<'o, 'a> {
    obj: &'o Obj<'a>,
    /// Addresses of code taken in code: (section key, instruction, address,
    /// relative to the instruction).
    taken: Vec<(usize, u64, u64, bool)>,
    /// Pointers stored in data.
    stored: Vec<crate::pointers::Stored>,
    /// (section key, address) -> function. The key is the section index in
    /// relocatable objects (whose sections all start at 0) and 0 otherwise.
    map: BTreeMap<(usize, u64), Function>,
    slots: HashMap<u64, Slot>,
    /// ELF PLT stubs that jump to a symbol defined in this same binary
    /// (`-fPIC` interposition thunks): `plt_addr -> local_func_addr`.
    local_plt: HashMap<u64, u64>,
    /// What the user said about the code.
    hints: CodeHints,
    /// 32-bit ARM: data in code sections (literal pools), from the mapping
    /// symbols (`$d` to the next one).
    arm_data: Vec<(u64, u64)>,
    /// The functions added since `follow_calls` last looked (those it
    /// hasn't read the calls of): its rounds had each looked through all
    /// of `map` for them (libcef.dll: 672 rounds over 780,000). Since
    /// change 447.
    added: Vec<(usize, u64)>,
    /// `sweep_gaps`'s measured ends: by function, (where the next one
    /// starts, the length measured up to it).
    measured: HashMap<(usize, u64), (u64, Option<usize>)>,
}

impl<'o, 'a> Finder<'o, 'a> {
    fn new(obj: &'o Obj<'a>) -> Self {
        Finder {
            obj,
            taken: Vec::new(),
            stored: Vec::new(),
            map: BTreeMap::new(),
            slots: HashMap::new(),
            local_plt: HashMap::new(),
            hints: CodeHints::default(),
            arm_data: if obj.arch == Arch::Arm { arm_data_ranges(obj) } else { Vec::new() },
            added: Vec::new(),
            measured: HashMap::new(),
        }
    }

    fn key(&self, sec: &Section) -> usize {
        if self.obj.relocatable {
            sec.index.map(|i| i.0).unwrap_or(0)
        } else {
            0
        }
    }

    /// The code section holding `addr` (in section `idx`, for relocatable
    /// objects).
    fn code_section(&self, idx: Option<SectionIndex>, addr: u64) -> Option<&'o Section<'a>> {
        let obj = self.obj;
        if obj.relocatable {
            let s = obj.section_by_index(idx?)?;
            return (s.code && s.contents && addr < s.vma + s.data.len() as u64 && addr >= s.vma)
                .then_some(s);
        }
        obj.sections
            .iter()
            .find(|s| s.code && s.contents && addr >= s.vma && addr < s.vma + s.data.len() as u64)
    }

    /// Record a function. Returns false when `addr` is not in a code section.
    #[allow(clippy::too_many_arguments)]
    fn add(
        &mut self,
        idx: Option<SectionIndex>,
        addr: u64,
        size: u64,
        name: Option<(&str, u8)>,
        source: u16,
        exported: bool,
        import: Option<Import>,
    ) -> bool {
        // (The user said it is data: no function starts there, whatever
        // else says so, unless they also said one does.)
        // (32-bit ARM: the low bit says Thumb; the code starts below it.)
        let thumb = self.obj.arch == Arch::Arm && addr & 1 == 1;
        let addr = if self.obj.arch == Arch::Arm { addr & !1 } else { addr };
        if source != FROM_USER && self.hints.in_data(addr) {
            return false;
        }
        let Some(sec) = self.code_section(idx, addr) else {
            return false;
        };
        let key = self.key(sec);
        let max = sec.vma + sec.data.len() as u64 - addr;
        let size = size.min(max);
        if !self.map.contains_key(&(key, addr)) {
            self.added.push((key, addr));
        }
        let f = self.map.entry((key, addr)).or_insert_with(|| Function {
            section: sec.index,
            section_name: sec.name.clone(),
            address: addr,
            size: 0,
            size_known: false,
            size_measured: false,
            name: None,
            name_rank: u8::MAX,
            sources: 0,
            exported: false,
            import: None,
            sig: None,
            thumb,
        });
        f.thumb |= thumb;
        f.sources |= source;
        f.exported |= exported;
        if size > 0 && !f.size_known {
            f.size = size;
            f.size_known = true;
        }
        if let Some((n, rank)) = name
            && !n.is_empty()
            && rank < f.name_rank
        {
            f.name = Some(n.to_string());
            f.name_rank = rank;
        }
        if import.is_some() && f.import.is_none() {
            f.import = import;
        }
        true
    }

    // ---- Symbols and exports ----------------------------------------------

    fn symbols(&mut self, file: &object::File) {
        let relocatable = self.obj.relocatable;
        let aarch = self.obj.arch_name.starts_with('a');
        // Exported ELF dynamic symbols (others are found in .symtab too).
        for s in file.dynamic_symbols() {
            if s.is_undefined() || s.kind() != SymbolKind::Text {
                continue;
            }
            let SymbolFlags::Elf { st_info, st_other } = s.flags() else {
                continue;
            };
            let bind = st_info.0 >> 4;
            let visible = matches!(st_other.0 & 3, 0 | 3);
            let exported = bind != elf::STB_LOCAL.0 && visible;
            let Ok(name) = s.name() else { continue };
            self.add(
                s.section_index(),
                s.address(),
                s.size(),
                Some((name, if exported { 0 } else { 2 })),
                FROM_SYMBOL | if exported { FROM_EXPORT } else { 0 },
                exported,
                None,
            );
        }
        // Segment-only ELF files (section headers stripped by `sstrip`/packers):
        // read exported dynamic function symbols directly from PT_DYNAMIC.
        if file.format() == object::BinaryFormat::Elf
            && file.dynamic_symbols().next().is_none()
            && let Some(di) = crate::model::elf_dynamic_info(self.obj.data)
        {
            for s in di.symbols.iter().skip(1) {
                if s.shndx == 0
                    || s.addr == 0
                    || (s.st_info & 0xf) != elf::STT_FUNC.0
                    || s.name.is_empty()
                {
                    continue;
                }
                let exported = (s.st_info >> 4) != elf::STB_LOCAL.0 && matches!(s.st_other & 3, 0 | 3);
                self.add(
                    None,
                    s.addr,
                    s.size,
                    Some((&s.name, if exported { 0 } else { 2 })),
                    FROM_SYMBOL | if exported { FROM_EXPORT } else { 0 },
                    exported,
                    None,
                );
            }
        }
        let is_kmod = self.obj.sections.iter().any(|s| s.name == ".modinfo");
        for s in file.symbols() {
            if s.is_undefined() || matches!(s.kind(), SymbolKind::Section | SymbolKind::File) {
                continue;
            }
            let Ok(name) = s.name() else { continue };
            if name.is_empty()
                || name.starts_with(".L")
                || (aarch && name.starts_with('$'))
                || name.starts_with("ltmp")
                || (is_kmod && name.starts_with("__pfx_") && s.size() == 16)
            {
                continue;
            }
            let global = s.is_global() || s.is_weak();
            // (COFF: a symbol without the function type in a code section,
            // MinGW's assembly routines: `___chkstk_ms`.)
            let in_code = || {
                matches!(s.section(), SymbolSection::Section(i)
                    if file.section_by_index(i).is_ok_and(|x| x.kind() == object::SectionKind::Text))
            };
            let ok = match s.kind() {
                SymbolKind::Text => true,
                // Assembly labels without a type, when visible outside.
                SymbolKind::Unknown | SymbolKind::Label => global,
                SymbolKind::Data => {
                    global
                        && matches!(
                            file.format(),
                            object::BinaryFormat::Coff | object::BinaryFormat::Pe
                        )
                        && in_code()
                }
                _ => false,
            };
            if !ok {
                continue;
            }
            let SymbolSection::Section(idx) = s.section() else {
                continue;
            };
            let is_kire_stub = file
                .section_by_index(idx)
                .ok()
                .and_then(|x| x.name().ok())
                == Some(".kire.stubs");
            let rank = if s.is_global() {
                1
            } else if s.is_weak() {
                2
            } else {
                3
            };
            let mut sources = FROM_SYMBOL;
            let mut import = None;
            if is_kire_stub {
                sources |= FROM_STUB;
                import = Some(Import {
                    library: None,
                    name: name.to_string(),
                });
            } else if is_kmod && matches!(name, "init_module" | "cleanup_module") {
                sources |= FROM_ENTRY;
            }
            self.add(
                Some(idx),
                s.address(),
                s.size(),
                Some((name, rank)),
                sources,
                relocatable && global,
                import,
            );
        }
    }

    /// The functions the loader calls before and after the program's, by
    /// the dynamic table's `DT_INIT` and `DT_FINI`: nothing in the file
    /// calls them, so in a stripped one they were in no list. Named
    /// `_init` and `_fini` where they are the C runtime's (crti.o's), at
    /// the start of `.init` and `.fini`.
    fn init_fini(&mut self) {
        let mut found = Vec::new();
        if let Some(dynamic) = self.obj.sections.iter().find(|s| s.name == ".dynamic" && s.contents) {
            let big = self.obj.file.as_ref().is_some_and(|f| !object::Object::is_little_endian(f));
            let word = if self.obj.bits64 { 8 } else { 4 };
            let num = |b: &[u8]| -> u64 {
                b.iter().enumerate().fold(0, |v, (i, &x)| {
                    v | (x as u64) << (8 * if big { b.len() - 1 - i } else { i })
                })
            };
            for e in dynamic.data.chunks_exact(2 * word) {
                match (num(&e[..word]), num(&e[word..])) {
                    (0, _) => break,
                    (12, a) if a != 0 => found.push((a, ".init", "_init")),
                    (13, a) if a != 0 => found.push((a, ".fini", "_fini")),
                    _ => {}
                }
            }
        } else if let Some(di) = crate::model::elf_dynamic_info(self.obj.data) {
            if let Some(a) = di.init {
                found.push((a, ".init", "_init"));
            }
            if let Some(a) = di.fini {
                found.push((a, ".fini", "_fini"));
            }
        }
        for (a, section, name) in found {
            let crt = self.obj.sections.iter().any(|s| s.name == section && s.vma == a);
            self.add(None, a, 0, crt.then_some((name, u8::MAX - 1)), FROM_POINTER, false, None);
        }
    }

    fn entry(&mut self, file: &object::File) {
        // Linux kernel modules (`.ko`) are relocatable objects whose entry
        // points are `init_module` / `cleanup_module` (marked in `symbols`);
        // `objlink` synthesises `e_entry` at the start of `.text`, which on
        // Linux 6.x is a 16-byte `__pfx_*` NOP padding block.
        if self.obj.sections.iter().any(|s| s.name == ".modinfo") {
            return;
        }
        let mut entry = file.entry();
        if file.format() == object::BinaryFormat::MachO {
            // LC_MAIN gives a file offset: map it through the segments.
            entry = file
                .segments()
                .find_map(|seg| {
                    let (off, size) = seg.file_range();
                    (entry >= off && entry < off + size && size > 0)
                        .then(|| seg.address() + (entry - off))
                })
                .unwrap_or(0);
        }
        if entry != 0 {
            self.add(None, entry, 0, None, FROM_ENTRY, false, None);
        }
    }

    // ---- PE -----------------------------------------------------------------

    fn pe<Pe: ImageNtHeaders, R: ReadRef<'a>>(&mut self, p: &PeFile<'a, Pe, R>) {
        use object::read::pe::{ImageOptionalHeader, ImageThunkData};
        let base = p.nt_headers().optional_header().image_base();
        let ptr = if self.obj.bits64 { 8 } else { 4 };

        // Exports.
        if let Ok(Some(table)) = p.export_table() {
            let mut names: Vec<Option<String>> = vec![None; table.addresses().len()];
            for (nptr, idx) in table.name_iter() {
                if let (Ok(n), Some(slot)) =
                    (table.name_from_pointer(nptr), names.get_mut(idx.0 as usize))
                {
                    *slot = Some(String::from_utf8_lossy(n).into_owned());
                }
            }
            let ord_base = table.ordinal_base();
            for (i, a) in table.addresses().iter().enumerate() {
                let rva = a.get(LE);
                if rva == 0 || table.forward_string(rva).ok().flatten().is_some() {
                    continue;
                }
                let name = names[i]
                    .clone()
                    .unwrap_or_else(|| format!("#{}", ord_base as u32 + i as u32));
                self.add(
                    None,
                    base + rva as u64,
                    0,
                    Some((&name, 0)),
                    FROM_EXPORT,
                    true,
                    None,
                );
            }
        }

        // Import address table slots, for calls through them and thunks.
        let slot = |this: &mut Self, rva: u64, dll: &str, name: String| {
            this.slots.insert(
                base + rva,
                Slot::Import(Import {
                    library: Some(dll.to_string()),
                    name,
                }),
            );
        };
        if let Ok(Some(table)) = p.import_table()
            && let Ok(mut descs) = table.descriptors()
        {
            while let Ok(Some(d)) = descs.next() {
                let Ok(dll) = table.name(d.name.get(LE)) else {
                    continue;
                };
                let dll = String::from_utf8_lossy(dll).into_owned();
                let iat = d.first_thunk.get(LE) as u64;
                let oft = d.original_first_thunk.get(LE);
                let list = if oft != 0 { oft } else { d.first_thunk.get(LE) };
                if let Ok(mut thunks) = table.thunks(list) {
                    let mut i = 0u64;
                    while let Ok(Some(t)) = thunks.next::<Pe>() {
                        let name = if t.is_ordinal() {
                            format!("#{}", t.ordinal())
                        } else {
                            match table.hint_name(t.address()) {
                                Ok((_, n)) => String::from_utf8_lossy(n).into_owned(),
                                Err(_) => {
                                    i += 1;
                                    continue;
                                }
                            }
                        };
                        slot(self, iat + i * ptr, &dll, name);
                        i += 1;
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
                let dll = String::from_utf8_lossy(dll).into_owned();
                let iat = d.import_address_table_rva.get(LE) as u64;
                if let Ok(mut thunks) = table.thunks(d.import_name_table_rva.get(LE)) {
                    let mut i = 0u64;
                    while let Ok(Some(t)) = thunks.next::<Pe>() {
                        let name = if t.is_ordinal() {
                            format!("#{}", t.ordinal())
                        } else {
                            match table.hint_name(t.address()) {
                                Ok((_, n)) => String::from_utf8_lossy(n).into_owned(),
                                Err(_) => {
                                    i += 1;
                                    continue;
                                }
                            }
                        };
                        slot(self, iat + i * ptr, &dll, name);
                        i += 1;
                    }
                }
            }
        }

        // Unwind data: one RUNTIME_FUNCTION per function (x64: begin, end,
        // unwind info; ARM64: begin, unwind info or packed data).
        let Some(dir) = p.data_directory(pe::IMAGE_DIRECTORY_ENTRY_EXCEPTION) else {
            return;
        };
        let (rva, size) = (dir.virtual_address.get(LE) as u64, dir.size.get(LE) as u64);
        let Some(pdata) = self.bytes_at(base + rva, size) else {
            return;
        };
        let mut handlers = std::collections::BTreeSet::new();
        match self.obj.arch {
            Arch::X86_64 => {
                // (begin, end, a part of the function before it)
                let mut entries: Vec<(u64, u64, bool)> = Vec::new();
                for e in pdata.as_chunks::<12>().0.iter() {
                    let w = |i: usize| u32::from_le_bytes(e[i..i + 4].try_into().unwrap()) as u64;
                    let (begin, end, unwind) = (w(0), w(4), w(8));
                    if begin == 0 || end <= begin {
                        continue;
                    }
                    // Chained entries describe a part of another function.
                    if unwind & 1 != 0 {
                        entries.push((base + begin, base + end, true));
                        continue;
                    }
                    let (flags, codes) = self
                        .bytes_at(base + unwind, 4)
                        .map(|b| (b[0] >> 3, b[2] as u64))
                        .unwrap_or((0, 0));
                    if flags & 4 != 0 {
                        entries.push((base + begin, base + end, true));
                        continue;
                    }
                    // The exception handler is a function too (often an
                    // import thunk nothing calls).
                    if flags & 3 != 0
                        && let Some(h) =
                            self.bytes_at(base + unwind + 4 + 2 * ((codes + 1) & !1), 4)
                    {
                        let h = u32::from_le_bytes(h.try_into().unwrap()) as u64;
                        handlers.insert(base + h);
                    }
                    entries.push((base + begin, base + end, false));
                }
                // A part right after a function (MSVC splits big ones) is
                // more of it: a jump there isn't a tail call.
                entries.sort();
                let mut funcs: Vec<(u64, u64)> = Vec::new();
                for (begin, end, part) in entries {
                    if part {
                        if let Some(last) = funcs.last_mut()
                            && begin == last.1
                        {
                            last.1 = end;
                        }
                        continue;
                    }
                    funcs.push((begin, end));
                }
                for (begin, end) in funcs {
                    self.add(None, begin, end - begin, None, FROM_UNWIND, false, None);
                }
            }
            Arch::Aarch64 => {
                // (begin, length, a fragment of the function before it)
                let mut entries: Vec<(u64, u64, bool)> = Vec::new();
                for e in pdata.as_chunks::<8>().0.iter() {
                    let begin = u32::from_le_bytes(e[0..4].try_into().unwrap()) as u64;
                    let data = u32::from_le_bytes(e[4..8].try_into().unwrap());
                    if begin == 0 {
                        continue;
                    }
                    let (len, fragment) = match data & 3 {
                        // Packed: function length in 4-byte units.
                        1 => (((data >> 2) & 0x7ff) as u64 * 4, false),
                        // Packed fragment (no prolog): part of another
                        // function.
                        2 | 3 => (((data >> 2) & 0x7ff) as u64 * 4, true),
                        // .xdata record: the first word holds the length.
                        _ => {
                            let x = base + data as u64;
                            if let Some(h) = self.arm64_handler(base, x) {
                                handlers.insert(h);
                            }
                            let len = self
                                .bytes_at(x, 4)
                                .map(|b| {
                                    (u32::from_le_bytes(b.try_into().unwrap()) & 0x3ffff) as u64 * 4
                                })
                                .unwrap_or(0);
                            (len, self.arm64_fragment(x))
                        }
                    };
                    entries.push((base + begin, len, fragment));
                }
                // A fragment (MSVC splits big functions, and moves cold
                // parts away) is more of the function it follows.
                entries.sort();
                let mut funcs: Vec<(u64, u64)> = Vec::new();
                for (begin, len, fragment) in entries {
                    if fragment {
                        // Right after it (not after a function with no
                        // unwind data of its own, whose body it may be).
                        if let Some(last) = funcs.last_mut()
                            && begin == last.0 + last.1
                        {
                            last.1 += len;
                        }
                        continue;
                    }
                    funcs.push((begin, len));
                }
                for (begin, len) in funcs {
                    self.add(None, begin, len, None, FROM_UNWIND, false, None);
                }
            }
            _ => {}
        }
        for h in handlers {
            self.add(None, h, 0, None, FROM_UNWIND, false, None);
        }
        // The clean-up pieces the exception tables name (`dtor$2`): one that
        // only jumps on to the destructor (`lea rcx, [rdx+0xb8]; jmp`) needs
        // no unwind data of its own, and nothing else refers to it. Change
        // 1054, `KIRE_CLEANUPS_NOT_FOUND`.
        if self.obj.arch == Arch::X86_64 && !crate::switches::on("KIRE_CLEANUPS_NOT_FOUND") {
            let targets: BTreeSet<u64> = crate::eh::find(self.obj, &|_| None)
                .iter()
                .flat_map(|f| &f.regions)
                .flat_map(|r| &r.actions)
                .filter(|a| matches!(a, crate::eh::Action::Cleanup { .. }))
                .map(crate::eh::Action::target)
                .collect();
            for t in targets {
                if !self.map.contains_key(&(0, t)) && !self.inside_known(0, t) && self.starts_function(t, false) {
                    self.add(None, t, 0, None, FROM_UNWIND, false, None);
                }
            }
        }
    }

    /// `len` bytes at virtual address `addr`, from the section holding them.
    /// Does the ARM64 `.xdata` record at `x` describe a fragment of a
    /// function (its prolog's unwind codes end in `end_c`: the prolog is
    /// another fragment's), not a function?
    fn arm64_fragment(&self, x: u64) -> bool {
        let w = |a: u64| {
            self.bytes_at(a, 4)
                .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
        };
        let Some(h) = w(x) else { return false };
        let (mut epilogs, mut words, mut at) = ((h >> 22) & 0x1f, (h >> 27) & 0x1f, x + 4);
        if epilogs == 0 && words == 0 {
            let Some(ext) = w(x + 4) else { return false };
            epilogs = ext & 0xffff;
            words = (ext >> 16) & 0xff;
            at += 4;
        }
        if h >> 21 & 1 == 0 {
            at += epilogs as u64 * 4;
        }
        let Some(codes) = self.bytes_at(at, words as u64 * 4) else {
            return false;
        };
        let mut i = 0;
        while i < codes.len() {
            let c = codes[i];
            match c {
                0xe4 => return false,
                0xe5 => return true,
                _ => {}
            }
            // How long each unwind code is.
            i += match c {
                0x00..=0xbf => 1,
                0xc0..=0xdf => 2,
                0xe0 => 4,
                0xe2 => 2,
                0xe7 => 3,
                _ => 1,
            };
        }
        false
    }

    /// The exception handler an ARM64 `.xdata` record names, if any.
    fn arm64_handler(&self, base: u64, x: u64) -> Option<u64> {
        let w = |a: u64| {
            self.bytes_at(a, 4)
                .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
        };
        let h = w(x)?;
        if h >> 20 & 1 == 0 {
            return None;
        }
        let (mut epilogs, mut words, mut at) = ((h >> 22) & 0x1f, (h >> 27) & 0x1f, x + 4);
        if epilogs == 0 && words == 0 {
            let ext = w(x + 4)?;
            epilogs = ext & 0xffff;
            words = (ext >> 16) & 0xff;
            at += 4;
        }
        if h >> 21 & 1 == 0 {
            at += epilogs as u64 * 4;
        }
        at += words as u64 * 4;
        w(at).map(|r| base + r as u64)
    }

    fn bytes_at(&self, addr: u64, len: u64) -> Option<&'o [u8]> {
        let s = self
            .obj
            .sections
            .iter()
            .find(|s| s.contents && addr >= s.vma && addr < s.vma + s.data.len() as u64)?;
        let off = (addr - s.vma) as usize;
        let data: &'o [u8] = &s.data;
        data.get(off..off.checked_add(len as usize)?)
    }

    // ---- Mach-O -------------------------------------------------------------

    fn macho<Mach: MachHeader<Endian = object::Endianness>, R: ReadRef<'a>>(
        &mut self,
        m: &MachOFile<'a, Mach, R>,
    ) {
        let endian = m.endian();
        let data = m.data();
        let file = self.obj.file.as_ref().unwrap();

        // Exports.
        if let Ok(exports) = file.exports() {
            for e in exports.flatten() {
                let object::NameOrOrdinal::Name(n) = e.name() else {
                    continue;
                };
                if let object::ExportTarget::Address { address } = e.target() {
                    let n = String::from_utf8_lossy(n);
                    self.add(None, address, 0, Some((&n, 0)), FROM_EXPORT, true, None);
                }
            }
        }

        // Which library each undefined symbol comes from.
        let mut libs: HashMap<String, String> = HashMap::new();
        if let Ok(imports) = file.imports() {
            for i in imports.flatten() {
                if let object::NameOrOrdinal::Name(n) = i.name()
                    && !i.library().is_empty()
                {
                    libs.insert(
                        String::from_utf8_lossy(n).into_owned(),
                        String::from_utf8_lossy(i.library()).into_owned(),
                    );
                }
            }
        }

        let text = file
            .segments()
            .find(|s| s.name().ok().flatten() == Some("__TEXT"))
            .map(|s| s.address())
            .unwrap_or(0);
        let mut indirect: &[object::U32<object::Endianness, macho::IndirectSymbol>] = &[];
        if let Ok(mut cmds) = m.macho_load_commands() {
            while let Ok(Some(cmd)) = cmds.next() {
                if cmd.cmd() == macho::LC_FUNCTION_STARTS
                    && let Ok(c) = cmd.data::<macho::LinkeditDataCommand<object::Endianness>>()
                    && let Ok(starts) = c.function_starts(endian, data, text)
                {
                    for a in starts.flatten() {
                        self.add(None, a, 0, None, FROM_STARTS, false, None);
                    }
                } else if cmd.cmd() == macho::LC_DYSYMTAB
                    && let Ok(c) = cmd.data::<macho::DysymtabCommand<object::Endianness>>()
                    && let Ok(table) = c.indirect_symbols(endian, data)
                {
                    indirect = table;
                }
            }
        }
        if self.obj.relocatable || indirect.is_empty() {
            return;
        }

        // Stubs and symbol pointers, named through the indirect symbol table.
        let ptr = if self.obj.bits64 { 8 } else { 4 };
        for sec in m.sections() {
            let h = sec.macho_section();
            let typ = h.section_type(endian);
            let stride = match typ {
                macho::S_SYMBOL_STUBS => h.reserved2(endian) as u64,
                macho::S_NON_LAZY_SYMBOL_POINTERS
                | macho::S_LAZY_SYMBOL_POINTERS
                | macho::S_LAZY_DYLIB_SYMBOL_POINTERS => ptr,
                _ => continue,
            };
            if stride == 0 {
                continue;
            }
            let addr: u64 = h.addr(endian).into();
            let size: u64 = h.size(endian).into();
            let first = h.reserved1(endian) as usize;
            for i in 0..(size / stride) as usize {
                let Some(ix) = indirect.get(first + i).map(|v| v.get(endian)) else {
                    break;
                };
                let Some(ix) = ix.index() else {
                    continue;
                };
                let Ok(sym) = file.symbol_by_index(object::SymbolIndex(ix as usize)) else {
                    continue;
                };
                let Ok(name) = sym.name() else { continue };
                let at = addr + i as u64 * stride;
                let target = if sym.is_undefined() {
                    Slot::Import(Import {
                        library: libs.get(name).cloned(),
                        name: name.to_string(),
                    })
                } else {
                    Slot::Local(sym.address())
                };
                if typ == macho::S_SYMBOL_STUBS {
                    let import = match &target {
                        Slot::Import(i) => Some(i.clone()),
                        Slot::Local(_) => None,
                    };
                    self.add(None, at, stride, Some((name, 1)), FROM_STUB, false, import);
                } else {
                    self.slots.insert(at, target);
                }
            }
        }
    }

    // ---- ELF ----------------------------------------------------------------

    /// PLT entries (`name@plt`) and GOT slots.
    fn elf_plt(&mut self) {
        let obj = self.obj;
        let got = crate::symbols::got_info(obj);
        let mut local_by_name: HashMap<String, u64> = HashMap::new();
        for (addr, g) in &got.slots {
            let raw = got
                .plt_names
                .get(addr)
                .cloned()
                .unwrap_or_else(|| g.name.clone());
            let slot = if g.undefined {
                Slot::Import(Import {
                    library: None,
                    name: raw,
                })
            } else {
                let target = if obj.arch == Arch::Arm {
                    g.value & !1
                } else {
                    g.value
                };
                if target != 0 {
                    local_by_name.insert(g.name.clone(), target);
                    if let Some(base) = raw.strip_suffix("@plt") {
                        local_by_name.insert(base.to_string(), target);
                    } else {
                        local_by_name.insert(raw, target);
                    }
                }
                Slot::Local(target)
            };
            self.slots.insert(*addr, slot);
        }
        // The PLT's header (and the lazy-binding entries after it): code
        // the linker made, named as objdump does.
        if matches!(obj.arch, Arch::X86 | Arch::X86_64)
            && let Some(sec) = obj.sections.iter().find(|s| s.name == ".plt")
            && let Some((at, size)) = crate::disasm::x86::plt_header(obj, sec.vma)
        {
            self.add(
                sec.index,
                at,
                size,
                Some((".plt", 1)),
                FROM_STUB,
                false,
                None,
            );
        }
        let plt = match obj.arch {
            Arch::X86 | Arch::X86_64 => crate::disasm::x86::plt_symbols(obj, &got.plt_names),
            Arch::Aarch64 => crate::disasm::arm64::plt_symbols(obj, &got.plt_names),
            Arch::Arm => crate::disasm::arm32::plt_symbols(obj, &got.plt_names),
            Arch::RiscV32 | Arch::RiscV64 => crate::disasm::riscv::plt_symbols(obj, &got.plt_names),
            Arch::Mips | Arch::Other => Vec::new(),
        };
        let own_plt = !crate::switches::on("KIRE_OWN_IMPORTS_OFF");
        for s in plt {
            let import = s.name.strip_suffix("@plt").and_then(|n| {
                if n.starts_with("*ABS*") {
                    return None;
                }
                if own_plt && let Some(&local_va) = local_by_name.get(n) {
                    self.local_plt.insert(s.addr, local_va);
                }
                Some(Import {
                    library: None,
                    name: n.to_string(),
                })
            });
            // x86 PLT entries are 16 bytes; AArch64 ones too.
            self.add(
                s.section,
                s.addr,
                16,
                Some((&s.name, 1)),
                FROM_STUB,
                false,
                import,
            );
        }
    }

    /// FDEs in `.eh_frame`: each covers one function (or a part of one).
    fn eh_frame(&mut self, file: &object::File) {
        use gimli::UnwindSection;
        let obj = self.obj;
        let Some(sec) = obj
            .sections
            .iter()
            .find(|s| s.name == ".eh_frame" || s.name == "__TEXT.__eh_frame")
        else {
            return;
        };
        if sec.data.is_empty() {
            return;
        }
        let endian = if file.is_little_endian() {
            gimli::RunTimeEndian::Little
        } else {
            gimli::RunTimeEndian::Big
        };
        let mut eh = gimli::EhFrame::new(&sec.data, endian);
        eh.set_address_size(if obj.bits64 { 8 } else { 4 });
        let find = |n: &str| obj.sections.iter().find(|s| s.name == n).map(|s| s.vma);
        let mut bases = gimli::BaseAddresses::default().set_eh_frame(sec.vma);
        if let Some(t) = find(".text") {
            bases = bases.set_text(t);
        }
        if let Some(g) = find(".got") {
            bases = bases.set_got(g);
        }
        let mut found = Vec::new();
        let mut entries = eh.entries(&bases);
        while let Ok(Some(e)) = entries.next() {
            if let gimli::CieOrFde::Fde(partial) = e
                && let Ok(fde) = partial.parse(|s, b, o| s.cie_from_offset(b, o))
                && fde.len() > 0
            {
                found.push((fde.initial_address(), fde.len()));
            }
        }
        for (addr, len) in found {
            self.add(None, addr, len, None, FROM_UNWIND, false, None);
        }
    }

    // ---- Calls ----------------------------------------------------------------

    /// End of the code to decode for the function at `k`: its size when
    /// known, otherwise the next function or the end of its section.
    fn range_end(&self, k: (usize, u64)) -> u64 {
        let f = &self.map[&k];
        if f.size_known && f.size > 0 {
            return f.end();
        }
        let sec_end = self
            .code_section(f.section, f.address)
            .map(|s| s.vma + s.data.len() as u64)
            .unwrap_or(f.address);
        let next = self
            .map
            .range((k.0, k.1 + 1)..(k.0, u64::MAX))
            .next()
            .map(|(&(_, a), _)| a)
            .unwrap_or(sec_end);
        // (A range the user said is data ends the function before it.)
        let data = self
            .hints
            .data
            .iter()
            .filter(|&&(s, _)| s > f.address)
            .map(|&(s, _)| s)
            .min()
            .unwrap_or(u64::MAX);
        next.min(sec_end).min(data)
    }

    /// Whether `addr` lies strictly inside a function of known size.
    fn inside_known(&self, key: usize, addr: u64) -> bool {
        self.map
            .range((key, 0)..(key, addr))
            .next_back()
            .is_some_and(|(_, f)| f.size_known && addr < f.end())
    }

    /// Disassemble every function, add the targets of direct calls as new
    /// functions, and repeat until nothing new is found. Returns the call
    /// sites by (section key, address).
    fn follow_calls(&mut self) -> BTreeMap<(usize, u64), Site> {
        let mut sites: BTreeMap<(usize, u64), Site> = BTreeMap::new();
        let mut scanned: HashSet<(usize, u64)> = HashSet::new();
        let relocs = if self.obj.relocatable {
            self.relocations()
        } else {
            HashMap::new()
        };
        // Pointers to code stored in data, addresses of code taken, and the
        // jump tables of switches (whose entries aren't functions).
        let stored = (!self.obj.relocatable).then(|| crate::pointers::stored(self.obj));
        // 32-bit ARM: a computed goto's labels (`label_tables`), by
        // address (whether Thumb): their code is read for calls as the
        // function's they are in, from each (the code before them ends
        // with the jump through the table).
        let labels: BTreeSet<u64> = match &stored {
            Some((st, _)) => {
                let at: HashSet<u64> = self.label_tables(st);
                st.iter()
                    .filter(|s| at.contains(&s.at))
                    .map(|s| s.value & !1)
                    .collect()
            }
            None => BTreeSet::new(),
        };
        // (Read once the calls have been followed: the function they are
        // in known by then, and where it ends; then the functions they
        // are in read again.)
        let mut labels_now = false;

        // (What instructions refer to as data in code sections: looked for
        // once, when needed.)
        let mut data_targets: Option<Vec<u64>> = None;
        let mut taken: Vec<(usize, u64, u64, bool)> = Vec::new();
        let mut tables: BTreeSet<u64> = BTreeSet::new();
        // The import slots of functions taking a callback (`CreateThread`'s
        // start, `SetWindowsHookEx`'s hook, `RegisterClass`'s window
        // procedure in its struct): the code addresses pushed for a call
        // of one are functions for sure.
        let ptr = if self.obj.bits64 { 8 } else { 4 };
        let callbacks: HashSet<u64> = if crate::switches::on("KIRE_API_CALLBACKS_OFF") {
            HashSet::new()
        } else {
            self.slots
                .iter()
                .filter_map(|(a, s)| match s {
                    Slot::Import(i) if takes_callback(&i.name, ptr) => Some(*a),
                    _ => None,
                })
                .collect()
        };
        // (The functions not read yet: those added since the last round,
        // in the map's order. `KIRE_FIND_ROUNDS_OFF`: all of the map
        // looked through each round, as before change 447.)
        let log = !crate::switches::on("KIRE_FIND_ROUNDS_OFF");
        self.added = self.map.keys().copied().collect();
        let mut stored_pointed_done = false;
        let mut taken_pointed_from = 0usize;
        loop {
            let todo: Vec<(usize, u64)> = if log {
                let mut v = std::mem::take(&mut self.added);
                v.sort_unstable();
                v.dedup();
                v.retain(|k| !scanned.contains(k));
                v
            } else {
                self.map.keys().filter(|k| !scanned.contains(k)).copied().collect()
            };
            crate::progress::tick("functions found so far (their calls read)", scanned.len(), self.map.len());
            if todo.is_empty() {
                // Then functions only reached through a pointer (and what
                // they call).
                let Some((stored, found)) = &stored else {
                    break;
                };
                if self.add_pointed(
                    stored,
                    *found,
                    &tables,
                    &taken,
                    &mut stored_pointed_done,
                    &mut taken_pointed_from,
                ) == 0
                    && self.sweep_gaps() == 0
                    && self.add_from_islands(stored, *found, &mut data_targets) == 0
                {
                    // Last, the functions a computed goto's labels' code
                    // calls (`bl`): each label read in the state of the
                    // function it is in (the one that starts last before
                    // it), up to the next label or function. (Not its jumps:
                    // to other places in the function.)
                    if labels_now || labels.is_empty() || crate::switches::on("KIRE_ARM_LABEL_CALLS_OFF") {
                        break;
                    }
                    labels_now = true;
                    let mut starts: Vec<(u64, bool)> = self.map.iter().map(|(k, f)| (k.1, f.thumb)).collect();
                    starts.sort_unstable();
                    starts.dedup_by_key(|x| x.0);
                    let mut found: Vec<u64> = Vec::new();
                    for &l in &labels {
                        let Some(sec) = self.code_section(None, l) else {
                            continue;
                        };
                        let i = starts.partition_point(|s| s.0 <= l);
                        let Some(&(_, th)) = i.checked_sub(1).and_then(|i| starts.get(i)) else {
                            continue;
                        };
                        let next_label = labels.range(l + 1..).next().copied().unwrap_or(u64::MAX);
                        let next_fn = starts.get(i).map_or(u64::MAX, |s| s.0);
                        let end = next_label.min(next_fn).min(sec.vma + sec.data.len() as u64);
                        for (_, _, kind) in decode_calls(self.obj, sec, l, end, &callbacks, th, &self.arm_data) {
                            if let CallKind::Direct(t) = kind {
                                found.push(t);
                            }
                        }
                    }
                    for t in found {
                        let a = t & !1;
                        let Some(sec) = self.code_section(None, a) else {
                            continue;
                        };
                        let key = self.key(sec);
                        if self.map.contains_key(&(key, a)) || self.inside_known(key, a) {
                            continue;
                        }
                        self.add(sec.index, t, 0, None, FROM_CALL, false, None);
                    }
                }
                continue;
            }
            let mut new = Vec::new();
            for k in todo {
                scanned.insert(k);
                if self.map[&k].is_stub() {
                    continue;
                }
                let end = self.range_end(k);
                let Some(sec) = self.code_section(self.map[&k].section, k.1) else {
                    continue;
                };
                let thumb = self.map[&k].thumb;
                let calls = decode_calls(self.obj, sec, k.1, end, &callbacks, thumb, &self.arm_data);

                for (site, next, kind) in calls {
                    // (32-bit ARM: a Thumb target's low bit set, for `add`.)
                    let (kind, thumb_target) = match kind {
                        CallKind::Direct(t) if t & 1 == 1 && self.obj.arch == Arch::Arm => {
                            (CallKind::Direct(t & !1), Some(t))
                        }
                        CallKind::Jump(t) if t & 1 == 1 && self.obj.arch == Arch::Arm => {
                            (CallKind::Jump(t & !1), Some(t))
                        }
                        k => (k, None),
                    };
                    match kind {
                        CallKind::Ref(t, rel) => {
                            taken.push((k.0, site, t, rel));
                            continue;
                        }
                        CallKind::Table(t) => {
                            tables.insert(t);
                            continue;
                        }
                        _ => {}
                    }
                    if let CallKind::Jump(t) = kind {
                        // (32-bit MSVC: a jump forward to after `int3`
                        // padding, at 16 bytes, is to another function, a
                        // tail call (`jmp __dtoul3`, the CRT's helper not
                        // called from anywhere else): MSVC pads between
                        // functions with `int3`, inside them with `nop`s.
                        // `KIRE_X86_PADDED_TAIL_OFF`: a jump within, as
                        // before change 451.)
                        let padded = self.obj.arch == Arch::X86
                            && matches!(self.obj.file, Some(object::File::Pe32(_)))
                            && t > site
                            && t.is_multiple_of(16)
                            && t > sec.vma
                            && sec.data.get((t - 1 - sec.vma) as usize) == Some(&0xcc)
                            // (Not a jump over the padding alone: hand-written
                            // code aligning a label, `jmp $+5` over three
                            // `int3`s, the C library's `memcpy`. But a
                            // function that is that jump alone, from its
                            // start, jumps on to the next: SDL3 x86's
                            // `SDL_SYS_QuitAsyncIO_Generic`, `jmp
                            // ShutdownThreadpool` over 11 `int3`s, had
                            // taken it in. Change 896,
                            // `KIRE_X86_PADDED_THUNK_OFF`.)
                            && !(t >= next
                                && (site != k.1 || crate::switches::on("KIRE_X86_PADDED_THUNK_OFF"))
                                && sec
                                    .data
                                    .get((next - sec.vma) as usize..(t - sec.vma) as usize)
                                    .is_some_and(|b| b.iter().all(|&x| matches!(x, 0xcc | 0x90))))
                            && !crate::switches::on("KIRE_X86_PADDED_TAIL_OFF");
                        // (MSVC: a jump forward by a few bytes in its long
                        // form, `e9 04 00 00 00`, was the linker's to fill
                        // in: to another function, which happens to be the
                        // next. In a function it is `eb 04`. 7-Zip's
                        // `new CCrcHasher`, a jump on to the constructor
                        // right after it. Change 1054,
                        // `KIRE_LONG_JUMP_NEAR_OFF`.)
                        let near = matches!(self.obj.arch, Arch::X86 | Arch::X86_64)
                            && matches!(self.obj.file, Some(object::File::Pe32(_) | object::File::Pe64(_)))
                            && next - site == 5
                            && (next..next + 100).contains(&t)
                            && sec.data.get((site - sec.vma) as usize) == Some(&0xe9)
                            && (t == next && !sec.data[(t - sec.vma) as usize..].starts_with(&[0xcc])
                                || self.starts_function(t, true))
                            && !crate::switches::on("KIRE_LONG_JUMP_NEAR_OFF");
                        if t >= k.1 && t < end && !padded && !near {
                            continue; // a jump within the function
                        }
                        // (Thumb: a jump to a stub that only jumps on, `b.w`
                        // back into this function (a linker's branch island
                        // after libgcc: Thumb SQLite's
                        // `sqlite3ExprCodeTarget` reaches its own +0x49e
                        // through one at 0x8b7a0): a jump within. Change
                        // 625, `KIRE_ARM_END_AT_RETURN_OFF`.)
                        if thumb_target.is_some()
                            && !crate::switches::on("KIRE_ARM_END_AT_RETURN_OFF")
                            && let Some(t2) = thumb_b_w_at(sec, t)
                            && t2 >= k.1
                            && t2 < end
                        {
                            continue;
                        }
                        if !self.obj.relocatable {
                            new.push((sec.index, thumb_target.unwrap_or(t)));
                        }
                    }
                    if sites.contains_key(&(k.0, site)) {
                        continue;
                    }
                    let reloc = relocs
                        .get(&k.0)
                        .and_then(|r| r.range(site..next).next().map(|(_, t)| t.clone()));
                    if let (CallKind::Direct(t), None) = (kind, &reloc)
                        && t != next
                        && !self.obj.relocatable
                    {
                        new.push((sec.index, thumb_target.unwrap_or(t)));
                    }
                    sites.insert(
                        (k.0, site),
                        Site {
                            key: k.0,
                            next,
                            kind,
                            reloc,
                        },
                    );
                }
            }
            for (idx, t) in new {
                let Some(sec) = self.code_section(idx, t) else {
                    continue;
                };
                let key = self.key(sec);
                // (32-bit ARM: a Thumb target's low bit set.)
                let thumb = self.obj.arch == Arch::Arm && t & 1 == 1;
                let t = if self.obj.arch == Arch::Arm { t & !1 } else { t };
                if let Some(f) = self.map.get_mut(&(key, t)) {
                    f.thumb |= thumb;
                    continue;
                }
                if self.inside_known(key, t) {
                    continue;
                }
                // (32-bit x86: code that reads the frame through `ebp`
                // before setting it is no function but a part of its
                // caller run in the caller's frame, MSVC's `__finally`
                // blocks (`push [ebp+0x10]; call unlock; ret` in
                // `common_fgets`): a false start inside it. Change 619,
                // `KIRE_X86_FRAME_PARTS_OFF`.)
                // (Only when every call to it comes from just before it, as
                // the parent's do: a helper elsewhere that runs in its
                // callers' frames (`__EH_epilog3`) stays a function.)
                // Or when a call to it right after leaving the `__try`
                // (`mov dword [ebp-4], -2`, SEH4's try level none) says so
                // (`push 0xb; call unlock; ret`).
                if self.obj.arch == Arch::X86
                    && !crate::switches::on("KIRE_X86_FRAME_PARTS_OFF")
                    && self.obj.format_name.starts_with("pe")
                    && {
                        // (Reached by calls only: a chunk jumped to is
                        // joined later, as BBT's are.)
                        let jumped = sites.iter().any(|(&(k, _), v)| {
                            k == key && matches!(v.kind, CallKind::Jump(x) if x == t)
                        });
                        let callers: Vec<u64> = sites
                            .iter()
                            .filter(|&(&(k, _), v)| {
                                k == key && matches!(v.kind, CallKind::Direct(x) if x == t)
                            })
                            .map(|(&(_, s), _)| s)
                            .collect();
                        !jumped
                            && !callers.is_empty()
                            && callers.iter().all(|&s| s < t && t - s < 0x1000)
                            && (uses_callers_frame(sec, t)
                                || callers.iter().any(|&s| {
                                    s.checked_sub(sec.vma + 7)
                                        .and_then(|o| sec.data.get(o as usize..o as usize + 7))
                                        == Some(&[0xc7, 0x45, 0xfc, 0xfe, 0xff, 0xff, 0xff][..])
                                }))
                    }
                {
                    continue;
                }
                let t = t | thumb as u64;
                // Relocatable objects: only symbols start functions.
                if self.obj.relocatable {
                    continue;
                }
                self.add(idx, t, 0, None, FROM_CALL, false, None);
            }
        }
        self.taken = taken;
        self.stored = stored.map(|s| s.0).unwrap_or_default();
        sites
    }

    /// Add the functions only reached through a pointer: stored in data
    /// (outside the jump tables of switches) or taken in code. Returns how
    /// many are new.
    ///
    /// `stored` is invariant across rounds, so on rounds after the first
    /// (`*stored_done == true`) we only inspect newly taken code references
    /// (`taken[*taken_from..]`), avoiding re-scanning millions of stored
    /// pointers on every round of large binaries like `libcef.dll`.
    fn add_pointed(
        &mut self,
        stored: &[crate::pointers::Stored],
        found: crate::pointers::Found,
        tables: &BTreeSet<u64>,
        taken: &[(usize, u64, u64, bool)],
        stored_done: &mut bool,
        taken_from: &mut usize,
    ) -> usize {
        use crate::pointers::{Found, is_code, read_word};
        let obj = self.obj;
        let ptr = if obj.bits64 { 8 } else { 4 };
        if *stored_done {
            let new_taken = taken.get(*taken_from..).unwrap_or(&[]);
            *taken_from = taken.len();
            if new_taken.is_empty() {
                return 0;
            }
            let mut cands: Vec<(u64, u16, bool)> = new_taken
                .iter()
                .map(|&(_, _, t, rel)| (t, FROM_REF, !rel))
                .collect();
            cands.sort_by_key(|c| (c.0, c.2));
            cands.dedup_by_key(|c| c.0);
            let mut n = 0;
            for (t, from, unsure) in cands {
                let at = if self.obj.arch == Arch::Arm { t & !1 } else { t };
                if self.map.contains_key(&(0, at)) || self.inside_known(0, at) {
                    continue;
                }
                if !self.starts_function(t, unsure) {
                    continue;
                }
                if self.add(None, t, 0, None, from, false, None) {
                    n += 1;
                }
            }
            return n;
        }
        *stored_done = true;
        *taken_from = taken.len();
        // The entries of jump tables: from each table's start, while the
        // words are pointers into code.
        let at: HashSet<u64> = stored.iter().map(|s| s.at).collect();
        let mut table_entries = HashSet::new();
        for &t in tables {
            let mut a = t;
            for _ in 0..4096 {
                let entry = match found {
                    Found::Relocations => at.contains(&a),
                    Found::Scan => read_word(obj, a).is_some_and(|v| is_code(obj, v)),
                };
                if !entry {
                    break;
                }
                table_entries.insert(a);
                a += ptr;
            }
        }
        // (address, how it was found, whether it may be a number rather
        // than an address).
        // 32-bit x86 keeps addresses inside functions in data too (the
        // `__except` blocks in SEH scope tables), and its functions' sizes
        // aren't known: there, what comes before must end a function too.
        let x86 = obj.arch == Arch::X86;
        let mut cands: Vec<(u64, u16, bool)> = Vec::new();
        // Tables of functions kept in the code section (Office 97's
        // initialisers: 69 pointers, some entries 0) are no switch's: runs
        // of at least four pointers to code, a word apart or with zeros
        // between, outside the jump tables. With relocations only (a scan
        // would take instructions' bytes for pointers).
        let mut in_code: Vec<&crate::pointers::Stored> = stored
            .iter()
            .filter(|s| is_code(obj, s.at) && !table_entries.contains(&s.at))
            .collect();
        let mut code_tables: HashSet<u64> = HashSet::new();
        if found == Found::Relocations && !crate::switches::on("KIRE_CODE_TABLES_OFF") {
            in_code.sort_by_key(|s| s.at);
            let zeros_between = |a: u64, b: u64| -> bool {
                let mut x = a + ptr;
                while x < b {
                    if read_word(obj, x) != Some(0) {
                        return false;
                    }
                    x += ptr;
                }
                true
            };
            let mut i = 0;
            while i < in_code.len() {
                let mut j = i;
                while j + 1 < in_code.len()
                    && in_code[j + 1].at > in_code[j].at
                    && in_code[j + 1].at - in_code[j].at <= 8 * ptr
                    && (in_code[j + 1].at - in_code[j].at).is_multiple_of(ptr)
                    && zeros_between(in_code[j].at, in_code[j + 1].at)
                {
                    j += 1;
                }
                // (Most entries starting as functions do, as below.)
                if j + 1 - i >= 4 {
                    let run = &in_code[i..=j];
                    let strong = run
                        .iter()
                        .filter(|s| {
                            self.map.contains_key(&(0, s.value))
                                || self.starts_function(s.value, true)
                        })
                        .count();
                    if strong * 4 >= run.len() * 3 {
                        for s in run {
                            code_tables.insert(s.at);
                        }
                    }
                }
                i = j + 1;
            }
        }
        // Without relocations, the code section read for such tables: runs
        // of words each 0 or an address in code, at least six of them
        // addresses (instructions' bytes rarely make that), not a switch's.
        let mut scanned_tables: Vec<Vec<u64>> = Vec::new();
        if found == Found::Scan
            && !obj.relocatable
            && !crate::switches::on("KIRE_CODE_TABLES_OFF")
            && matches!(
                obj.file,
                Some(object::File::Pe32(_) | object::File::Pe64(_))
            )
        {
            for sec in obj.sections.iter().filter(|s| s.code && s.contents) {
                let n = sec.data.len() / ptr as usize;
                let word = |i: usize| -> u64 {
                    let o = i * ptr as usize;
                    if ptr == 8 {
                        u64::from_le_bytes(sec.data[o..o + 8].try_into().unwrap())
                    } else {
                        u32::from_le_bytes(sec.data[o..o + 4].try_into().unwrap()) as u64
                    }
                };
                let base = sec.vma.next_multiple_of(ptr);
                let skip = ((base - sec.vma) / ptr) as usize;
                let mut i = skip;
                while i < n {
                    let w = word(i);
                    if w == 0 || !is_code(obj, w) {
                        i += 1;
                        continue;
                    }
                    // A run from here: code addresses, and zeros (at most 7 in
                    // a row) between them.
                    let mut j = i;
                    let mut last = i;
                    let mut found_ptrs = vec![i];
                    let mut zeros = 0;
                    while j + 1 < n {
                        let v = word(j + 1);
                        if v == 0 {
                            zeros += 1;
                            if zeros > 7 {
                                break;
                            }
                        } else if is_code(obj, v)
                            && !table_entries.contains(&(sec.vma + (j as u64 + 1) * ptr))
                        {
                            zeros = 0;
                            last = j + 1;
                            found_ptrs.push(j + 1);
                        } else {
                            break;
                        }
                        j += 1;
                    }
                    if found_ptrs.len() >= 6 {
                        scanned_tables.push(found_ptrs.iter().map(|&k| word(k)).collect());
                    }
                    i = last + 1;
                }
            }
        }
        // A table of functions where most entries start as functions do
        // (known already, a frame set up, after a return or padding): the
        // others too. Tables of other things kept in code (Office's
        // interface ids) don't.
        for run in scanned_tables {
            let strong = run
                .iter()
                .filter(|&&t| self.map.contains_key(&(0, t)) || self.starts_function(t, true))
                .count();
            if strong * 4 >= run.len() * 3 {
                for v in run {
                    cands.push((v, FROM_POINTER, false));
                }
            }
        }
        // (MIPS without relocations: pointers in `.data` sections, where
        // a switch's table isn't kept (that is `.rodata`), may point where
        // a function starts after another's last jump and its delay slot:
        // SQLite's `pcache1Pagecount`, after the one before's tail call. Since
        // change 424, `KIRE_MIPS_TABLE_AFTER_JUMP_OFF`: not.)
        let mips_tables: HashSet<u64> = if obj.arch == Arch::Mips
            && found == Found::Scan
            && !crate::switches::on("KIRE_MIPS_TABLE_AFTER_JUMP_OFF")
        {
            stored
                .iter()
                .filter(|s| {
                    obj.sections
                        .iter()
                        .any(|x| x.contains(s.at) && x.name.starts_with(".data"))
                })
                .map(|s| s.value)
                .collect()
        } else {
            HashSet::new()
        };
        let mut labels = self.label_tables(stored);
        labels.extend(self.computed_goto_tables(stored));
        let methods = self.method_tables(stored, found);
        // (32-bit Windows: `catch` blocks and the like, which are in their
        // functions, most after a jump.)
        let handlers: HashSet<u64> = if x86
            && found == Found::Relocations
            && matches!(self.obj.file, Some(object::File::Pe32(_)))
            && !crate::switches::on("KIRE_METHOD_TABLES_OFF")
        {
            crate::eh::find(self.obj, &|_| None)
                .iter()
                .flat_map(|f| &f.regions)
                .flat_map(|r| &r.actions)
                .flat_map(|a| [Some(a.target()), a.filter_code()])
                .flatten()
                .collect()
        } else {
            HashSet::new()
        };
        for s in stored {
            if labels.contains(&s.at) {
                continue;
            }
            if methods.contains(&s.at) && !table_entries.contains(&s.at) {
                cands.push((s.value, FROM_POINTER, false));
                continue;
            }
            // Pointers in code are jump tables (32-bit MSVC) or operands of
            // instructions (found when the code is read), but for the
            // tables of functions above.
            if code_tables.contains(&s.at) {
                cands.push((s.value, FROM_POINTER, false));
                continue;
            }
            if table_entries.contains(&s.at) || is_code(obj, s.at) {
                continue;
            }
            cands.push((s.value, FROM_POINTER, found == Found::Scan || x86 && (handlers.contains(&s.value) || !self.after_jump(s.value))));
        }
        for &(_, _, t, rel) in taken {
            // rel: a sure address (a rip-relative lea, or a pointer confirmed
            // by being passed to an API that calls it); !rel is already true
            // for the weak x86 absolute refs, so x86 need not weaken it more.
            cands.push((t, FROM_REF, !rel));
        }
        // The surest way each address was found first.
        cands.sort_by_key(|c| (c.0, c.2));
        cands.dedup_by_key(|c| c.0);
        // (MIPS: the cases of absolute switch tables, no functions: MIPS
        // Lua's `luaB_collectgarbage`, its cases found as 5 functions
        // through the table. Change 623, `KIRE_MIPS_TABLES_IN_MEASURE_OFF`.)
        let mips_cases = if self.obj.arch == Arch::Mips && !crate::switches::on("KIRE_MIPS_TABLES_IN_MEASURE_OFF") {
            mips_case_targets(self.obj)
        } else {
            HashSet::new()
        };
        let mut n = 0;
        for (t, from, unsure) in cands {
            if from == FROM_POINTER && mips_cases.contains(&t) {
                continue;
            }
            // (32-bit ARM: a Thumb address's low bit isn't part of it.)
            let at = if self.obj.arch == Arch::Arm { t & !1 } else { t };
            if self.map.contains_key(&(0, at)) || self.inside_known(0, at) {
                continue;
            }
            let unsure = unsure && !(mips_tables.contains(&t) && self.mips_after_jump(t));
            if !self.starts_function(t, unsure) {
                continue;
            }
            if self.add(None, t, 0, None, from, false, None) {
                n += 1;
            }
        }
        n
    }

    /// `label_tables` for x86 and 64-bit ARM: at least 8 pointers in a row
    /// to code with no known function among them, fewer than a quarter
    /// where registers are saved or the stack is moved, half going on through
    /// a register or to another of them and few to a return: the labels of a
    /// computed goto
    /// (`goto *disptab[op]`, Lua's `luaV_execute` by gcc). With unwind
    /// data the function's size says so; in a stripped program built
    /// without it, `-fno-asynchronous-unwind-tables`, each had been a
    /// function. Change 1054, `KIRE_LABEL_TABLES_OFF`.
    fn computed_goto_tables(&self, stored: &[crate::pointers::Stored]) -> HashSet<u64> {
        let mut out = HashSet::new();
        let (x86, a64) = (
            matches!(self.obj.arch, Arch::X86 | Arch::X86_64),
            self.obj.arch == Arch::Aarch64,
        );
        if !(x86 || a64) || crate::switches::on("KIRE_LABEL_TABLES_OFF") {
            return out;
        }
        let ptr = if self.obj.bits64 { 8 } else { 4 };
        let mut v: Vec<&crate::pointers::Stored> = stored
            .iter()
            .filter(|s| crate::pointers::is_code(self.obj, s.value) && !crate::pointers::is_code(self.obj, s.at))
            .collect();
        v.sort_by_key(|s| s.at);
        let saves = |t: u64| -> bool {
            let Some(sec) = self.code_section(None, t) else {
                return false;
            };
            let b = &sec.data[(t - sec.vma) as usize..];
            if a64 {
                let Some(w) = b.first_chunk::<4>() else { return false };
                let w = u32::from_le_bytes(*w);
                // `paciasp`, `stp .., [sp, #-n]!`, `sub sp, sp, #n`.
                return w == 0xd503_233f
                    || w & 0xffc0_03e0 == 0xa980_03e0
                    || w & 0xff00_03ff == 0xd100_03ff;
            }
            // (`endbr64` is at a label too, where the compiler marks what
            // jumps may go to.)
            let b = match b {
                [0xf3, 0x0f, 0x1e, 0xfa | 0xfb, rest @ ..] => rest,
                b => b,
            };
            matches!(
                b,
                [0x50..=0x57, ..]
                    | [0x41, 0x50..=0x57, ..]
                    | [0x48, 0x83 | 0x81, 0xec, ..]
                    | [0x83 | 0x81, 0xec, ..]
            )
        };
        // How the straight run of code at `t` ends: (a jump through a
        // register?, where a jump goes); none for a return.
        let ends = |t: u64| -> Option<(bool, u64)> {
            let sec = self.code_section(None, t)?;
            let b = &sec.data[(t - sec.vma) as usize..];
            if a64 {
                for (k, w) in b.as_chunks::<4>().0.iter().take(100).enumerate() {
                    let w = u32::from_le_bytes(*w);
                    if w & 0xffff_fc1f == 0xd61f_0000 {
                        return Some((true, 0));
                    }
                    if w & 0xfc00_0000 == 0x1400_0000 {
                        let d = (((w << 6) as i32) >> 4) as i64;
                        return Some((false, (t + 4 * k as u64).wrapping_add(d as u64)));
                    }
                    if w == 0xd65f_03c0 {
                        return None;
                    }
                }
                return Some((false, 0));
            }
            use iced_x86::{FlowControl, OpKind, Register};
            let bits = if self.obj.bits64 { 64 } else { 32 };
            for i in iced_x86::Decoder::with_ip(bits, b, t, iced_x86::DecoderOptions::NONE).iter().take(100) {
                match i.flow_control() {
                    FlowControl::IndirectBranch
                        if i.op0_kind() == OpKind::Register || i.memory_index() != Register::None =>
                    {
                        return Some((true, 0));
                    }
                    FlowControl::UnconditionalBranch => return Some((false, i.near_branch_target())),
                    FlowControl::Return => return None,
                    FlowControl::IndirectBranch | FlowControl::Exception => break,
                    _ => {}
                }
            }
            Some((false, 0))
        };
        for run in v.chunk_by(|a, b| b.at == a.at + ptr) {
            if run.len() < 8 {
                continue;
            }
            // (Another table may stand right before or after it, one of
            // functions: from the first that goes on to the last.)
            let last: Vec<Option<(bool, u64)>> = run.iter().map(|s| ends(s.value)).collect();
            let bounds = |r: &[&crate::pointers::Stored]| {
                (r.iter().map(|s| s.value).min().unwrap_or(0), r.iter().map(|s| s.value).max().unwrap_or(0))
            };
            let (all_lo, all_hi) = bounds(run);
            let goes_on = |k: usize| match last[k] {
                Some((true, _)) => true,
                Some((false, t)) => (all_lo..=all_hi).contains(&t),
                None => false,
            };
            let (Some(from), Some(to)) = ((0..run.len()).find(|&k| goes_on(k)), (0..run.len()).rfind(|&k| goes_on(k)))
            else {
                continue;
            };
            let part = &run[from..=to];
            let (lo, hi) = bounds(part);
            let (on, returns) = (
                (from..=to).filter(|&k| goes_on(k)).count(),
                (from..=to).filter(|&k| last[k].is_none()).count(),
            );
            if part.len() >= 8
                && self.map.range((0, lo)..=(0, hi)).next().is_none()
                && hi - lo <= 0x1_0000
                && part.iter().filter(|s| saves(s.value)).count() * 4 < part.len()
                && on * 2 >= part.len()
                && returns * 8 < part.len()
            {
                // (And the ones beside those that return, `case OP_END:
                // return`, between the same known functions.)
                let next = self.map.range((0, hi)..).next().map_or(u64::MAX, |(k, _)| k.1);
                let first = self.map.range((0, 0)..(0, lo)).next_back().map_or(0, |(k, _)| k.1);
                let within = |s: &&&crate::pointers::Stored| s.value > first && s.value < next && !saves(s.value);
                out.extend(part.iter().map(|s| s.at));
                out.extend(run[to + 1..].iter().take_while(within).map(|s| s.at));
                out.extend(run[..from].iter().rev().take_while(within).map(|s| s.at));
            }
        }
        out
    }

    /// 32-bit x86, a PE file with relocations: tables of functions in the
    /// data, vtables above all: at least three addresses in code in a row,
    /// half of them known functions, or where a function plainly starts,
    /// or `this` moved and a jump (`sub dword [esp+4], 8; jmp AddRef`, what
    /// a second base's table holds). The others are functions too, with
    /// no return or padding before them: MSVC puts functions one after
    /// another without padding when it builds for size, and one that ends in
    /// a call that never returns, or in a jump, had hidden the next. (An
    /// exception table's functions stand beside numbers, or two in a row.)
    /// Their places. Change 1054, `KIRE_METHOD_TABLES_OFF`.
    fn method_tables(&self, stored: &[crate::pointers::Stored], found: crate::pointers::Found) -> HashSet<u64> {
        let mut out = HashSet::new();
        if self.obj.arch != Arch::X86
            || found != crate::pointers::Found::Relocations
            || !matches!(self.obj.file, Some(object::File::Pe32(_)))
            || crate::switches::on("KIRE_METHOD_TABLES_OFF")
        {
            return out;
        }
        let v: Vec<&crate::pointers::Stored> = stored
            .iter()
            .filter(|s| crate::pointers::is_code(self.obj, s.value) && !crate::pointers::is_code(self.obj, s.at))
            .collect();
        for run in v.chunk_by(|a, b| b.at == a.at + 4) {
            let sure = |t: u64| self.map.contains_key(&(0, t)) || self.moves_this(t) || self.starts_function(t, true);
            if run.len() >= 3 && run.iter().filter(|s| sure(s.value)).count() * 2 >= run.len() {
                out.extend(run.iter().map(|s| s.at));
            }
        }
        out
    }

    /// 32-bit Windows, an address the file's relocations say is one: does
    /// the code before it end in a jump on to elsewhere (a thunk, a tail
    /// call: `sub dword [esp+4], 8; jmp Release`), or is it a jump through
    /// an import's slot (one after another: SQLite's table of system
    /// calls)?
    fn after_jump(&self, t: u64) -> bool {
        if !matches!(self.obj.file, Some(object::File::Pe32(_))) || crate::switches::on("KIRE_METHOD_TABLES_OFF") {
            return false;
        }
        let Some(sec) = self.code_section(None, t) else {
            return false;
        };
        let (before, body) = sec.data.split_at((t - sec.vma) as usize);
        let elsewhere = |a: u64| crate::pointers::is_code(self.obj, a & 0xffff_ffff);
        match (before, body) {
            ([.., 0xe9, a, b, c, d], _) => elsewhere(t.wrapping_add(i32::from_le_bytes([*a, *b, *c, *d]) as i64 as u64)),
            (_, [0xff, 0x25, a, b, c, d, ..]) => {
                let slot = u64::from(u32::from_le_bytes([*a, *b, *c, *d]));
                !elsewhere(slot) && self.obj.sections.iter().any(|x| x.contains(slot))
            }
            _ => false,
        }
    }

    /// Is the code at `t` a thunk that moves `this` and jumps on to a
    /// function's code: `sub dword [esp+4], n` (COM's methods, `this` on
    /// the stack) or `sub ecx, n`, then `jmp`?
    fn moves_this(&self, t: u64) -> bool {
        let Some(sec) = self.code_section(None, t) else {
            return false;
        };
        let b = &sec.data[(t - sec.vma) as usize..];
        let n = match b {
            [0x83, 0x6c | 0x44, 0x24, 0x04, _, ..] => 5,
            [0x81, 0x6c | 0x44, 0x24, 0x04, ..] => 8,
            [0x83, 0xe9 | 0xc1, _, ..] => 3,
            [0x81, 0xe9 | 0xc1, ..] => 6,
            _ => return false,
        };
        match b.get(n..n + 5) {
            Some(&[0xe9, a, b, c, d]) => {
                let to = (t + n as u64 + 5).wrapping_add(i32::from_le_bytes([a, b, c, d]) as i64 as u64) & 0xffff_ffff;
                crate::pointers::is_code(self.obj, to)
            }
            _ => false,
        }
    }

    /// 32-bit ARM: tables of a computed goto's labels kept in data (GCC's
    /// `goto *table[op]`, Lua's `luaV_execute` with its `disptab` in
    /// `.data.rel.ro`): a run of at least 8 pointers in a row to code,
    /// none to a function known already, fewer than a quarter of them
    /// where a function's code saves registers (`push {..., lr}`), all
    /// within 64 KiB. Their places, so their targets aren't taken for
    /// functions (43 in a stripped Lua, its interpreter loop cut in pieces
    /// that hid its calls). Since change 432; `KIRE_ARM_LABEL_TABLES_OFF`.
    fn label_tables(&self, stored: &[crate::pointers::Stored]) -> HashSet<u64> {
        let mut out = HashSet::new();
        if self.obj.arch != Arch::Arm || crate::switches::on("KIRE_ARM_LABEL_TABLES_OFF") {
            return out;
        }
        let mut v: Vec<&crate::pointers::Stored> = stored
            .iter()
            .filter(|s| crate::pointers::is_code(self.obj, s.value) && !crate::pointers::is_code(self.obj, s.at))
            .collect();
        v.sort_by_key(|s| s.at);
        let saves = |t: u64| -> bool {
            let a = t & !1;
            let Some(sec) = self.code_section(None, a) else {
                return false;
            };
            let o = (a - sec.vma) as usize;
            let Some(b) = sec.data.get(o..o + 4) else {
                return false;
            };
            if t & 1 == 1 {
                // Thumb: `push {..}` (0xb4xx/0xb5xx), `stmdb sp!, {..}`
                // (0xe92d), `sub sp, #n` (0xb08x).
                let h = u16::from_le_bytes([b[0], b[1]]);
                h & 0xfe00 == 0xb400 || h == 0xe92d || h & 0xff80 == 0xb080
            } else {
                // ARM: `push`/`stmdb sp!` (0xe92dxxxx), `str lr, [sp, #-4]!`.
                let w = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                w & 0x0fff_0000 == 0x092d_0000 || w & 0x0fff_ffff == 0x052d_e004
            }
        };
        let mut i = 0;
        while i < v.len() {
            let mut j = i;
            // (In one section: `.init_array` and `.fini_array` sit just
            // before `.data.rel.ro`'s table.)
            let section = |a: u64| self.obj.sections.iter().position(|x| x.contains(a));
            while j + 1 < v.len() && v[j + 1].at == v[j].at + 4 && section(v[j + 1].at) == section(v[i].at) {
                j += 1;
            }
            let run = &v[i..=j];
            if run.len() >= 8 {
                let lo = run.iter().map(|s| s.value & !1).min().unwrap_or(0);
                let hi = run.iter().map(|s| s.value & !1).max().unwrap_or(0);
                let known = run.iter().any(|s| self.map.contains_key(&(0, s.value & !1)));
                let saving = run.iter().filter(|s| saves(s.value)).count();
                if !known && saving * 4 < run.len() && hi - lo <= 0x1_0000 {
                    out.extend(run.iter().map(|s| s.at));
                }
            }
            i = j + 1;
        }
        out
    }

    /// MIPS: the two words before `t` are an unconditional jump (`j`, `jr
    /// ra`, `jr t9`) and its delay slot, and `t`'s first words decode: where a
    /// function may start after the one before ends.
    fn mips_after_jump(&self, t: u64) -> bool {
        let Some(sec) = self.code_section(None, t) else {
            return false;
        };
        let big = self.obj.file.as_ref().is_some_and(|f| !object::Object::is_little_endian(f));
        let word = |a: u64| -> Option<u32> {
            let o = a.checked_sub(sec.vma)? as usize;
            let b: [u8; 4] = sec.data.get(o..o + 4)?.try_into().ok()?;
            Some(if big { u32::from_be_bytes(b) } else { u32::from_le_bytes(b) })
        };
        let level = crate::decompile::mips::info(self.obj).map_or(3, |i| i.level);
        let Some(j) = t.checked_sub(8).and_then(word) else {
            return false;
        };
        // (Not `b`: a computed goto's cases end so, Lua's `luaV_execute`
        // keeps a table of them in `.data.rel.ro`, 70 false functions.)
        let jump = j >> 26 == 2 || j == 0x03e0_0008 || j == 0x0320_0008;
        jump && (0..4).all(|k| word(t + 4 * k).is_some_and(|w| w != 0 && crate::disasm::mips::decodes(w, level)))
    }

    /// Functions a table kept in a code section points to (Access 97's
    /// switch table: 12-byte records of a name's address, a kind and a
    /// handler's address), where only a run of plain function pointers
    /// was read as a table: the words that are addresses in the parts of
    /// code sections no function covers and the code refers to as data
    /// (`pointers::code_islands`), each pointing where a function starts
    /// as one does. Returns how many were added.
    fn add_from_islands(
        &mut self,
        stored: &[crate::pointers::Stored],
        found: crate::pointers::Found,
        targets: &mut Option<Vec<u64>>,
    ) -> usize {
        use crate::pointers::{Found, is_code};
        let obj = self.obj;
        if obj.relocatable
            || !matches!(obj.arch, Arch::X86 | Arch::X86_64)
            || !matches!(
                obj.file,
                Some(object::File::Pe32(_) | object::File::Pe64(_))
            )
            || crate::switches::on("KIRE_CODE_DATA_OFF")
        {
            return 0;
        }
        let targets = targets.get_or_insert_with(|| {
            let mut t: Vec<u64> = crate::strings::xrefs::collect(obj)
                .into_iter()
                .filter(|r| r.kind == crate::strings::xrefs::RefKind::Code)
                .map(|r| r.target)
                .filter(|&t| is_code(obj, t))
                .collect();
            t.sort_unstable();
            t.dedup();
            t
        });
        if targets.is_empty() {
            return 0;
        }
        // Each function's extent: its size, or where following its code
        // ends (else up to the next one).
        let keys: Vec<(usize, u64)> = self.map.keys().copied().collect();
        let mut funcs: Vec<(u64, u64)> = Vec::new();
        for (i, &k) in keys.iter().enumerate() {
            let f = &self.map[&k];
            let Some(sec) = self.code_section(f.section, k.1) else {
                continue;
            };
            let sec_end = sec.vma + sec.data.len() as u64;
            let next = keys
                .get(i + 1)
                .filter(|n| n.0 == k.0)
                .map_or(sec_end, |n| n.1)
                .min(sec_end);
            if next <= k.1 {
                continue;
            }
            let end = if f.size_known && f.size > 0 {
                f.end()
            } else if f.is_stub() {
                next
            } else {
                let off = (k.1 - sec.vma) as usize;
                let lim = (next - sec.vma) as usize;
                measure_obj(obj, &sec.data[off..lim], k.1).map_or(next, |n| k.1 + n as u64)
            };
            funcs.push((k.1, end.max(k.1 + 1) - k.1));
        }
        funcs.sort_unstable();
        let islands = crate::pointers::code_islands(obj, &funcs, targets);
        // (With relocations, those they say are pointers.)
        let sure: HashSet<u64> = if found == Found::Relocations {
            stored.iter().map(|s| s.at).collect()
        } else {
            HashSet::new()
        };
        let mut cands: Vec<u64> = crate::pointers::island_pointers(obj, &islands)
            .into_iter()
            .filter(|p| found == Found::Scan || sure.contains(&p.at))
            .map(|p| p.value)
            .filter(|&v| is_code(obj, v))
            // (Not the names and other data of the island itself.)
            .filter(|&v| {
                let k = islands.partition_point(|x| x.1 <= v);
                islands.get(k).is_none_or(|x| x.0 > v)
            })
            .collect();
        cands.sort_unstable();
        cands.dedup();
        let mut n = 0;
        for t in cands {
            // (32-bit ARM: a Thumb address's low bit isn't part of it.)
            let at = if self.obj.arch == Arch::Arm { t & !1 } else { t };
            if self.map.contains_key(&(0, at)) || self.inside_known(0, at) {
                continue;
            }
            if !self.starts_function(t, true) {
                continue;
            }
            if self.add(None, t, 0, None, FROM_POINTER, false, None) {
                n += 1;
            }
        }
        n
    }

    /// Functions nothing calls or points to that `.pdata` leaves out (the
    /// leaf functions of a stripped 64-bit PE, reached through a pointer
    /// the code works out, or never): code in a gap between the known
    /// functions, after the padding, at a 16-byte boundary as MSVC aligns
    /// functions, that runs to an end (`ret`, `jmp`) before the next known
    /// function without anything code doesn't have (`add [rax], al`, a
    /// table of addresses). Returns how many were added.
    fn sweep_gaps(&mut self) -> usize {
        let mips = self.obj.arch == Arch::Mips && !crate::switches::on("KIRE_MIPS_GAPS_OFF");
        let arm = self.obj.arch == Arch::Arm && !crate::switches::on("KIRE_ARM_GAPS_OFF");
        if arm && !self.obj.relocatable && !crate::switches::on("KIRE_NO_GAP_SWEEP") {
            return self.sweep_gaps_arm();
        }
        // (32-bit PE too: MSVC x86's functions only a table points to,
        // after a function ending in a tail call. Change 546,
        // `KIRE_X86_GAPS_OFF`.)
        let pe32 = self.obj.arch == Arch::X86
            && matches!(self.obj.file, Some(object::File::Pe32(_)))
            && !crate::switches::on("KIRE_X86_GAPS_OFF");
        if (!mips
            && !pe32
            && (self.obj.arch != Arch::X86_64
                || !matches!(self.obj.file, Some(object::File::Pe64(_)))))
            || self.obj.relocatable
            || crate::switches::on("KIRE_NO_GAP_SWEEP")
        {
            return 0;
        }
        // (32-bit PE: only where a word in the data points, a table of
        // functions, as SQLite's `memdb_vfs` methods; code nothing points to
        // is dead more often than not.)
        // (Or an instruction's operand, `mov [esp+8], offset f`, SQLite's
        // `whereIsCoveringIndexWalkCallback`: at any byte in the code.)
        let pointed: crate::hmap::HashSet<u64> = if pe32 {
            let word = |w: &[u8]| u32::from_le_bytes([w[0], w[1], w[2], w[3]]) as u64;
            let mut set: crate::hmap::HashSet<u64> = Default::default();
            for s in self.obj.sections.iter().filter(|s| s.contents) {
                if s.code {
                    set.extend(s.data.windows(4).map(word));
                } else {
                    set.extend(s.data.as_chunks::<4>().0.iter().map(|w| u32::from_le_bytes(*w) as u64));
                }
            }
            set
        } else {
            Default::default()
        };
        // (MIPS: what words in `.rodata` point to, a switch's cases.)
        let cased: crate::hmap::HashSet<u64> = if mips {
            let big = self
                .obj
                .file
                .as_ref()
                .is_some_and(|f| !object::Object::is_little_endian(f));
            self.obj
                .sections
                .iter()
                .filter(|s| s.contents && !s.code && s.name.starts_with(".rodata"))
                .flat_map(|s| s.data.as_chunks::<4>().0.iter())
                .map(|w| if big { u32::from_be_bytes(*w) } else { u32::from_le_bytes(*w) } as u64)
                .collect()
        } else {
            Default::default()
        };
        let keys: Vec<(usize, u64)> = self.map.keys().copied().collect();
        let mut cands: Vec<(Option<SectionIndex>, u64)> = Vec::new();
        for (i, &k) in keys.iter().enumerate() {
            let f = &self.map[&k];
            if f.is_stub() {
                continue;
            }
            let Some(sec) = self.code_section(f.section, k.1) else {
                continue;
            };
            let sec_end = sec.vma + sec.data.len() as u64;
            let next = keys
                .get(i + 1)
                .filter(|n| n.0 == k.0)
                .map_or(sec_end, |n| n.1)
                .min(sec_end);
            if next <= k.1 {
                continue;
            }
            let end = if f.size_known && f.size > 0 {
                f.end()
            } else {
                let off = (k.1 - sec.vma) as usize;
                let lim = (next - sec.vma) as usize;
                // (Measured again only when the next function changed:
                // each round had measured all of them.)
                let n = match self.measured.get(&k) {
                    Some(&(at, n)) if at == next && !crate::switches::on("KIRE_FIND_ROUNDS_OFF") => n,
                    _ => {
                        let n = measure_obj(self.obj, &sec.data[off..lim], k.1);
                        self.measured.insert(k, (next, n));
                        n
                    }
                };
                match n {
                    Some(n) => k.1 + n as u64,
                    None => continue,
                }
            };
            let mut a = end;
            if mips {
                // (MIPS: after zero words, padding `nop`s, at a word.)
                while a + 4 <= next && sec.data[(a - sec.vma) as usize..][..4] == [0, 0, 0, 0] {
                    a += 4;
                }
                if a + 4 <= next && self.gap_code_mips(a, next, &cased) {
                    cands.push((sec.index, a));
                    continue;
                }
                // (After a block of the function's own that nothing goes
                // to, a lone `b` back into it and its slot: what follows,
                // zlib's `deflateBound` after `deflateBound_z`'s. Change
                // 565.)
                let big = self
                    .obj
                    .file
                    .as_ref()
                    .is_some_and(|f| !object::Object::is_little_endian(f));
                let at = (a - sec.vma) as usize;
                if a + 12 <= next && !crate::switches::on("KIRE_MIPS_GAP_AFTER_JUMP_OFF") {
                    let b: [u8; 4] = sec.data[at..at + 4].try_into().unwrap();
                    let w = if big { u32::from_be_bytes(b) } else { u32::from_le_bytes(b) };
                    let t = (a as i64 + 4 + ((w & 0xffff) as i16 as i64) * 4) as u64;
                    if w >> 16 == 0x1000
                        && (k.1..a).contains(&t)
                        && !cased.contains(&a)
                        && self.gap_code_mips(a + 8, next, &cased)
                    {
                        cands.push((sec.index, a + 8));
                    }
                }
                continue;
            }
            while a < next && matches!(sec.data[(a - sec.vma) as usize], 0xcc | 0x90) {
                a += 1;
            }
            // (MSVC x64's clean-up pieces the tables don't name, as they
            // give the destructor and the object's place themselves: left
            // one after another without padding, `lea rcx, [rdx+0xb8]; jmp
            // ~UString`. Change 1054.)
            if !pe32 && !crate::switches::on("KIRE_CLEANUPS_NOT_FOUND") {
                while a < next
                    && let Some(n) = self.cleanup_piece(&sec.data[(a - sec.vma) as usize..(next - sec.vma) as usize], a)
                {
                    cands.push((sec.index, a));
                    a += n;
                }
            }
            if a < next && a.is_multiple_of(16) && (!pe32 || pointed.contains(&a)) && self.gap_code(a, next) {
                cands.push((sec.index, a));
            }
        }
        let mut n = 0;
        for (idx, a) in cands {
            if self.add(idx, a, 0, None, FROM_GAP, false, None) {
                n += 1;
            }
        }
        n
    }

    /// The length of an MSVC x64 clean-up piece at `at`: a local of the
    /// function around it (its frame in rdx) handed on to a known function.
    fn cleanup_piece(&self, b: &[u8], at: u64) -> Option<u64> {
        let [0x48, 0x8d | 0x8b, 0x8a, _, _, _, _, rest @ ..] = b else { return None };
        let (n, rest) = match rest {
            [0x48, 0x83, 0xc1, _, rest @ ..] => (11, rest),
            [0x48, 0x81, 0xc1, _, _, _, _, rest @ ..] => (14, rest),
            rest => (7, rest),
        };
        let &[0xe9, a, b, c, d, ..] = rest else { return None };
        let end = at + n + 5;
        let to = end.wrapping_add(i32::from_le_bytes([a, b, c, d]) as i64 as u64);
        self.map.contains_key(&(0, to)).then_some(n + 5)
    }

    /// `sweep_gaps` for 32-bit ARM (a stripped program's functions nothing
    /// calls, the C library's or the program's own exported ones linked in
    /// whole: zlib's `compressBound` in minigzip; IDA finds them so): after
    /// each known function's end (its last return or jump with nothing
    /// branched to past it, then its literal pool and padding), code in the
    /// same state that runs to an end of its own before the next known
    /// function. Returns how many were added.
    fn sweep_gaps_arm(&mut self) -> usize {
        let keys: Vec<(usize, u64)> = self.map.keys().copied().collect();
        let mut cands: Vec<(Option<SectionIndex>, u64)> = Vec::new();
        // (A program all in one state, ARM-mode code built with `-marm`:
        // the state check below has nothing to tell apart, and its guess,
        // three words in four unconditional, turned away short branchy
        // functions, SQLite's `sqlite3_strnicmp` after `analysisLoader`:
        // 87.6% found against Thumb's 97.5%. Change 563,
        // `KIRE_ARM_GAPS_STATE_CHECK`.)
        // (Mixed: each state holds a twentieth of the functions at least;
        // the C library's start-up code in Thumb beside ARM-mode code
        // doesn't make a program mixed.)
        let (t, a) = self
            .map
            .values()
            .filter(|f| !f.is_stub())
            .fold((0usize, 0usize), |(t, a), f| if f.thumb { (t + 1, a) } else { (t, a + 1) });
        // (And 20 functions in each at least: the C library's start-up in
        // Thumb, 9 functions, is a tenth of a small ARM-mode program, zlib's
        // minigzip, whose branchy functions the state check then turned
        // away. Change 578, `KIRE_ARM_MIXED_ANY_COUNT`.)
        let enough = (t >= 20 && a >= 20) || crate::switches::on("KIRE_ARM_MIXED_ANY_COUNT");
        let mixed = (t * 20 >= t + a && a * 20 >= t + a && enough) || crate::switches::on("KIRE_ARM_GAPS_STATE_CHECK");
        // (Starts something else than this sweep found: a case jumping
        // back to its loop's head, once taken for a start, would make the
        // other cases' jumps there tail calls too, round after round; gcc's
        // Thumb `main` in minigzip.)
        let starts: crate::hmap::HashSet<u64> = self
            .map
            .iter()
            .filter(|(_, f)| f.sources & !FROM_GAP != 0)
            .map(|(k, _)| k.1 & !1)
            .collect();
        // (Every start, the gaps' too: a `b.w` to one is a tail call, not
        // an island; zlib's `gzseek` is `b.w gzseek64`, itself found in a
        // gap. Change 626, `KIRE_ARM_ISLAND_ANY_START_OFF`.)
        let any_start: crate::hmap::HashSet<u64> = if crate::switches::on("KIRE_ARM_ISLAND_ANY_START_OFF") {
            starts.clone()
        } else {
            self.map.keys().map(|k| k.1 & !1).collect()
        };
        if crate::switches::on("KIRE_ARM_GAPS_DEBUG") {
            eprintln!("arm gaps: {t} Thumb functions, {a} ARM ones: mixed {mixed}");
        }
        for (i, &k) in keys.iter().enumerate() {
            let f = &self.map[&k];
            if f.is_stub() {
                continue;
            }
            let thumb = f.thumb;
            let Some(sec) = self.code_section(f.section, k.1) else {
                continue;
            };
            let sec_end = sec.vma + sec.data.len() as u64;
            let next = keys
                .get(i + 1)
                .filter(|n| n.0 == k.0)
                .map_or(sec_end, |n| n.1)
                .min(sec_end);
            if next <= k.1 + 4 {
                continue;
            }
            let body = &sec.data[(k.1 - sec.vma) as usize..(next - sec.vma) as usize];
            let dbg = crate::switches::on("KIRE_ARM_GAPS_DEBUG");
            let Some((_, end, _)) = arm_end_by(body, k.1, thumb) else {
                if dbg {
                    eprintln!("arm gap: {:x} (thumb {thumb}): no end before {next:x}", k.1);
                }
                continue;
            };
            if dbg {
                eprintln!("arm gap: {:x} (thumb {thumb}): ends {end:x}, next {next:x}", k.1);
            }
            let mut a = end;
            // Padding: zeros, `nop` (Thumb's `bf00`, `46c0`; ARM's
            // `e320f000`, `e1a00000`).
            loop {
                let o = (a - sec.vma) as usize;
                let rest = &sec.data[o..(next - sec.vma) as usize];
                if thumb && rest.len() >= 2 && matches!(u16::from_le_bytes([rest[0], rest[1]]), 0 | 0xbf00 | 0x46c0) {
                    a += 2;
                } else if !thumb
                    && rest.len() >= 4
                    && matches!(u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]), 0 | 0xe320_f000 | 0xe1a0_0000)
                {
                    a += 4;
                } else {
                    break;
                }
            }
            if a + 4 > next || (!thumb && !a.is_multiple_of(4)) {
                continue;
            }
            let rest = &sec.data[(a - sec.vma) as usize..(next - sec.vma) as usize];
            // (In the same state: ARM code looks like ARM, Thumb doesn't.)
            if mixed && arm_like(rest) == thumb {
                if dbg {
                    eprintln!("arm gap:   {a:x}: in the other state");
                }
                continue;
            }
            let r = arm_end_by(rest, a, thumb).map(|(c, e, j)| {
                // (Ending with a jump back a little, not to the start of the
                // function before (a tail call, zlib's `compress` to
                // `compress2`): a `switch`'s case going back to the code
                // after it, a piece of a function cut where a jump goes
                // back into it (SQLite's `sqlite3ExprCodeTarget`), not one
                // of its own.)
                // (Nor, in ARM mode, to another function's start: a tail
                // call, SQLite's `sqlite3_close_v2` to `sqlite3Close`.
                // Change 577, `KIRE_ARM_GAP_TAIL_TO_START_OFF`. Not in Thumb:
                // gcc's Thumb `main` in minigzip, measured too short, had
                // its switch's cases taken for functions, 41 -> 65 extras.)
                let back = j.is_some_and(|t| {
                    t < a
                        && a - t < 0x1000
                        && t & !1 != k.1
                        && (thumb || !starts.contains(&(t & !1)) || crate::switches::on("KIRE_ARM_GAP_TAIL_TO_START_OFF"))
                });
                (c, if back { u64::MAX } else { e })
            });
            if dbg {
                eprintln!("arm gap:   candidate {a:x}: {r:x?}");
            }
            // (Zeros in it (`movs r0, r0`, `andeq r0, r0, r0`): data, a
            // literal pool's words, not code.)
            let zeros = |e: u64| {
                let b = &rest[..((e - a) as usize).min(rest.len())];
                if thumb {
                    // (At an instruction: a 32-bit one's second halfword
                    // may be 0, `ldr.w r0, [r3]`.)
                    let mut o = 0;
                    while o + 2 <= b.len() {
                        let h = u16::from_le_bytes([b[o], b[o + 1]]);
                        if h == 0 {
                            return true;
                        }
                        o += if matches!(h >> 11, 0b11101..=0b11111) { 4 } else { 2 };
                    }
                    false
                } else {
                    b.as_chunks::<4>().0.contains(&[0, 0, 0, 0])
                }
            };
            // (Only a call, then padding: the end of the function before,
            // its call that doesn't return (`bl __stack_chk_fail`) branched
            // to from inside it, not a function.)
            let lone_call = |c: u64| {
                let w = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]);
                c == a + 4
                    && if thumb {
                        w & 0xf800 == 0xf000 && (w >> 16) & 0xc000 == 0xc000
                    } else {
                        w >> 24 & 15 == 0b1011 || w >> 25 == 0b111_1101
                    }
            };
            // (Only a `b.w` to no function's start: a linker's branch
            // island, a jump of a far function back into itself (Thumb
            // SQLite's 0x8b7a0 into `sqlite3ExprCodeTarget`+0x49e), not a
            // function; its target, inside one, none either. Change 625,
            // `KIRE_ARM_END_AT_RETURN_OFF`.)
            let island = |c: u64| {
                thumb
                    && c == a + 4
                    && !crate::switches::on("KIRE_ARM_END_AT_RETURN_OFF")
                    && thumb_b_w_at(sec, a).is_some_and(|t| {
                        let t = t & !1;
                        !any_start.contains(&t)
                            && (crate::switches::on("KIRE_ARM_ISLAND_ANY_START_OFF")
                                || !cands.iter().any(|c: &(Option<SectionIndex>, u64)| c.1 & !1 == t))
                    })
            };
            match r {
                Some((c, e)) if c > a + 2 && e <= next && !zeros(c) && !lone_call(c) && !island(c) => {
                    cands.push((sec.index, a | thumb as u64));
                }
                _ => {}
            }
        }
        let mut n = 0;
        for (idx, a) in cands {
            if self.add(idx, a, 0, None, FROM_GAP, false, None) {
                n += 1;
            }
        }
        n
    }

    /// MIPS: code at `a` where a function could start (`starts_function`
    /// for a pointer: after `jr ra` or padding, or a prologue) that
    /// decodes and runs to its end before `next`.
    /// MIPS: is `a` a case of a switch in the function before it (a `jr`
    /// through a register, not `ra`, within 4 KB before `a`)? A word in
    /// `.rodata` pointing at `a` and such a jump before it.
    fn case_of_table_before(&self, a: u64) -> bool {
        let Some(sec) = self.code_section(None, a) else {
            return false;
        };
        let big = self
            .obj
            .file
            .as_ref()
            .is_some_and(|f| !object::Object::is_little_endian(f));
        let off = (a - sec.vma) as usize;
        let lo = off.saturating_sub(4096) & !3;
        sec.data[lo..off].as_chunks::<4>().0.iter().any(|b| {
            let w = if big { u32::from_be_bytes(*b) } else { u32::from_le_bytes(*b) };
            // `jr rs` (rs not ra): SPECIAL, funct 8, rt rd 0.
            w & 0xfc1f_ffff == 0x0000_0008 && (w >> 21) & 31 != 31
        })
    }

    fn gap_code_mips(&self, a: u64, next: u64, cased: &crate::hmap::HashSet<u64>) -> bool {
        let Some(sec) = self.code_section(None, a) else {
            return false;
        };
        let off = (a - sec.vma) as usize;
        let lim = ((next - sec.vma) as usize).min(sec.data.len());
        let body = &sec.data[off..lim];
        let big = self
            .obj
            .file
            .as_ref()
            .is_some_and(|f| !object::Object::is_little_endian(f));
        // (Or where the function before ended in a jump back, `b` or `j`
        // to an address before its delay slot, then the slot: a switch's
        // case jumps forward, to the code after the switch, and isn't
        // where a word in `.rodata` points (gz_open's cases, in a loop,
        // jump back). zlib's
        // `deflatePending` after `deflateSetHeader`'s `b`, `deflate` after
        // `deflateBound`'s `j deflateBound_z`, in a stripped minigzip.
        // Change 565, `KIRE_MIPS_GAP_AFTER_JUMP_OFF`.)
        let back_jump = || {
            let Some(p) = off.checked_sub(8) else {
                return false;
            };
            let b: [u8; 4] = sec.data[p..p + 4].try_into().unwrap();
            let w = if big { u32::from_be_bytes(b) } else { u32::from_le_bytes(b) };
            let pc = a - 8;
            let t = match w >> 26 {
                // `b` (`beq zero, zero`).
                4 if w >> 16 == 0x1000 => (pc as i64 + 4 + ((w & 0xffff) as i16 as i64) * 4) as u64,
                2 => ((pc + 4) & !0x0fff_ffff) | ((w & 0x03ff_ffff) as u64) << 2,
                _ => return false,
            };
            t < pc && !crate::switches::on("KIRE_MIPS_GAP_AFTER_JUMP_OFF")
        };
        // (Or after the stack-protector failure block that follows such a
        // jump or a return, `lw t9, x(gp); jalr t9; nop`: zlib's
        // `inflateSyncPoint`, `uncompress2`. Change 566,
        // `KIRE_MIPS_FAIL_AFTER_B_OFF`.)
        let after_fail = || {
            let Some(p) = off.checked_sub(20) else {
                return false;
            };
            let w = |k: usize| {
                let b: [u8; 4] = sec.data[p + 4 * k..p + 4 * k + 4].try_into().unwrap();
                if big { u32::from_be_bytes(b) } else { u32::from_le_bytes(b) }
            };
            (w(0) == 0x03e0_0008 || (w(0) >> 16 == 0x1000 && w(0) & 0x8000 != 0))
                && w(2) >> 16 == 0x8f99
                && w(3) == 0x0320_f809
                && w(4) == 0
                && !crate::switches::on("KIRE_MIPS_FAIL_AFTER_B_OFF")
        };
        // (Not where a word in `.rodata` points that a switch's table
        // goes to: a case the function's measure left out (an absolute
        // table, `lui; addiu; addu; lw; jr v0`), MIPS Lua's `intarith`
        // cases at +0x4c, +0x64, ... found as 4 functions. Change 622,
        // `KIRE_MIPS_CASES_AS_STARTS`.)
        if cased.contains(&a)
            && !crate::switches::on("KIRE_MIPS_CASES_AS_STARTS")
            && self.case_of_table_before(a)
        {
            return false;
        }
        let after_jump = if self.starts_function(a, true) {
            false
        } else if (back_jump() || after_fail()) && !cased.contains(&a) && self.starts_function(a, false) {
            true
        } else {
            return false;
        };
        let level = crate::decompile::mips::info(self.obj).map_or(3, |i| i.level);
        let Some(n) = measure_mips(body, a, big) else {
            return false;
        };
        // (Found only so, it isn't a block of another function, out of
        // line, that function's branches go to (a wrong start before it
        // left them out: deflateBound_z's): no branch
        // within 8 KB on either side (but up to the next start: its own
        // blocks nothing goes to) lands in it (the forms gcc writes:
        // not branch-likely, nor a test of `zero` but `b`; data decodes
        // as those).)
        if after_jump && n > 0 {
            // (Measured as far as it goes: the next start found may be
            // one of its blocks.)
            let n = measure_mips(&sec.data[off..sec.data.len().min(off + 0x10000)], a, big).unwrap_or(n);
            let word = |o: usize| -> u32 {
                let b: [u8; 4] = sec.data[o..o + 4].try_into().unwrap();
                if big { u32::from_be_bytes(b) } else { u32::from_le_bytes(b) }
            };
            let lo = off.saturating_sub(0x2000) & !3;
            let hi = (off + n + 0x2000).min(sec.data.len() & !3);
            let range = a..a + n as u64;
            let into = (lo..hi).step_by(4).filter(|&o| !(off..(off + n).max(lim)).contains(&o)).any(|o| {
                let w = word(o);
                let op = w >> 26;
                let rs = (w >> 21) & 0x1f;
                let rt = (w >> 16) & 0x1f;
                let branch = match op {
                    4 => true,
                    5 => rs != 0 || rt != 0,
                    6 | 7 => rs != 0 && rt == 0,
                    1 => rs != 0 && matches!(rt, 0 | 1),
                    _ => false,
                };
                let pc = sec.vma + o as u64;
                branch && range.contains(&((pc as i64 + 4 + ((w & 0xffff) as i16 as i64) * 4) as u64))
            });
            if into {
                return false;
            }
        }
        // (Nor, found either way, a lone jump to inside another function:
        // a block left after it, deflateBound_z's `b` back, inflateBack's
        // after its stack-protector failure call.)
        if n >= 4 && !crate::switches::on("KIRE_MIPS_GAP_AFTER_JUMP_OFF") {
            let b: [u8; 4] = body[..4].try_into().unwrap();
            let w = if big { u32::from_be_bytes(b) } else { u32::from_le_bytes(b) };
            let t = match w >> 26 {
                4 if w >> 16 == 0x1000 => Some((a as i64 + 4 + ((w & 0xffff) as i16 as i64) * 4) as u64),
                2 => Some(((a + 4) & !0x0fff_ffff) | ((w & 0x03ff_ffff) as u64) << 2),
                _ => None,
            };
            if t.is_some_and(|t| !self.map.contains_key(&(0, t))) {
                return false;
            }
        }
        n > 0
            && n <= body.len()
            && body[..n].as_chunks::<4>().0.iter().all(|c| {
                let w = if big {
                    u32::from_be_bytes(*c)
                } else {
                    u32::from_le_bytes(*c)
                };
                crate::disasm::mips::decodes(w, level)
            })
    }

    /// Code at `a` that runs to an end before `next`, as `sweep_gaps`
    /// wants it.
    fn gap_code(&self, a: u64, next: u64) -> bool {
        use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic};
        let Some(sec) = self.code_section(None, a) else {
            return false;
        };
        let off = (a - sec.vma) as usize;
        let lim = ((next - sec.vma) as usize).min(sec.data.len());
        let body = &sec.data[off..lim];
        // A table of 32-bit addresses (MSVC's jump tables can sit among
        // the code): words below 16 MB.
        if body.len() >= 8 && body[3] == 0 && body[7] == 0 {
            return false;
        }
        if !self.starts_function(a, false) {
            return false;
        }
        let bits = if self.obj.arch == Arch::X86 { 32 } else { 64 };
        let mut dec = Decoder::with_ip(bits, body, a, DecoderOptions::NONE);
        let mut ins = Instruction::default();
        for _ in 0..4096 {
            if !dec.can_decode() {
                return false;
            }
            let at = (dec.ip() - a) as usize;
            dec.decode_out(&mut ins);
            if ins.is_invalid() || body.get(at..at + 2) == Some(&[0, 0][..]) {
                return false;
            }
            if matches!(
                ins.mnemonic(),
                Mnemonic::In
                    | Mnemonic::Out
                    | Mnemonic::Insb
                    | Mnemonic::Insd
                    | Mnemonic::Outsb
                    | Mnemonic::Outsd
                    | Mnemonic::Hlt
                    | Mnemonic::Iretd
                    | Mnemonic::Iretq
                    | Mnemonic::Cli
                    | Mnemonic::Sti
            ) {
                return false;
            }
            match ins.flow_control() {
                FlowControl::Return | FlowControl::UnconditionalBranch => return true,
                FlowControl::IndirectBranch => return true,
                FlowControl::Interrupt if ins.mnemonic() == Mnemonic::Int3 => return true,
                FlowControl::Interrupt | FlowControl::Exception => return false,
                _ => {}
            }
        }
        false
    }

    /// Whether `body` starts with two pointer-sized words that are both
    /// addresses in the image.
    fn starts_with_addresses(&self, body: &[u8]) -> bool {
        if self.obj.relocatable || crate::switches::on("KIRE_ADDRESSES_NOT_CODE_OFF") {
            return false;
        }
        let ptr = if self.obj.bits64 { 8 } else { 4 };
        body.len() >= 2 * ptr
            && body[..2 * ptr].chunks(ptr).all(|w| {
                let mut b = [0u8; 8];
                b[..ptr].copy_from_slice(w);
                let a = u64::from_le_bytes(b);
                a != 0 && crate::pointers::read_word(self.obj, a).is_some()
            })
    }

    /// Does the code at `t` look like the start of a function? Any valid
    /// code will do for an address known to be one; for a number that may
    /// only look like one (`unsure`), the code before it must end there
    /// too (a return, padding), unless it starts with `endbr64`.
    fn starts_function(&self, t: u64, unsure: bool) -> bool {
        let Some(sec) = self.code_section(None, t) else {
            return false;
        };
        let off = (t - sec.vma) as usize;
        let body = &sec.data[off..sec.data.len().min(off + 64)];
        let prev = off.checked_sub(1).map(|o| sec.data[o]);
        match self.obj.arch {
            Arch::X86 | Arch::X86_64 => {
                use iced_x86::{
                    Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory,
                    Mnemonic, OpAccess, OpKind, Register,
                };
                if body.len() < 2 || body[..2] == [0, 0] {
                    return false;
                }
                // Linux 6.x FineIBT / call-padding `__pfx_*` prefix blocks:
                // 16 consecutive `nop` bytes right before a function.
                if body.len() >= 16 && body[..16].iter().all(|&b| b == 0x90) {
                    return false;
                }
                // Text kept in the code section (Office 97 keeps its strings
                // there): a run of at least four printable characters ended
                // by a NUL, in ASCII or UTF-16, isn't where a function starts
                // ("Microsoft Access" decodes as `dec ebp; imul ...`).
                if looks_like_text(body) && !crate::switches::on("KIRE_TEXT_NOT_CODE_OFF") {
                    return false;
                }
                // A record kept there whose first two words are addresses in
                // the image (Access 97's: two function pointers, then bit
                // masks and names, a dialog's among them), not code either.
                if self.starts_with_addresses(body) {
                    return false;
                }
                // The frame set up as functions start (`push ebp; mov ebp,
                // esp`, after `mov edi, edi` for hot patching): a function,
                // whatever comes before (a jump of another function's chunk:
                // basic-block reordered code has no `ret` or padding there).
                let prologue = !crate::switches::on("KIRE_PROLOGUE_START_OFF")
                    && (body.starts_with(&[0x55, 0x8b, 0xec])
                        || body.starts_with(&[0x55, 0x89, 0xe5])
                        || body.starts_with(&[0x8b, 0xff, 0x55, 0x8b, 0xec])
                        || body.starts_with(&[0x55, 0x48, 0x89, 0xe5])
                        || body.starts_with(&[0x55, 0x48, 0x8b, 0xec]));
                let bitness = if self.obj.arch == Arch::X86_64 {
                    64
                } else {
                    32
                };
                // What data decodes as and code doesn't do, in the first
                // instructions (through conditional branches: their
                // fall-through is code too): `add [eax], al` (two zeros),
                // a branch to the next instruction, segment registers
                // pushed and popped, BCD arithmetic, ports (Access 97's
                // records kept with its code: `inc edi; add [eax], eax;
                // add al, bh; push ds`, `xor al, 0; jno $+2; mov al, 0xd5;
                // daa`).
                if !crate::switches::on("KIRE_DATA_OPS_OFF") {
                    let mut dec = Decoder::with_ip(bitness, body, t, DecoderOptions::NONE);
                    let mut ins = Instruction::default();
                    for _ in 0..6 {
                        if !dec.can_decode() {
                            break;
                        }
                        let at = (dec.ip() - t) as usize;
                        dec.decode_out(&mut ins);
                        if ins.is_invalid()
                            || body.get(at..at + 2) == Some(&[0, 0][..])
                            || data_like(ins.mnemonic(), &ins)
                            || (ins.flow_control() == FlowControl::ConditionalBranch
                                && ins.near_branch_target() == ins.next_ip())
                        {
                            return false;
                        }
                        if !matches!(
                            ins.flow_control(),
                            FlowControl::Next
                                | FlowControl::ConditionalBranch
                                | FlowControl::Call
                                | FlowControl::IndirectCall
                        ) {
                            break;
                        }
                    }
                }
                let mut dec = Decoder::with_ip(bitness, body, t, DecoderOptions::NONE);
                let mut ins = Instruction::default();
                let mut info = InstructionInfoFactory::new();
                let eh_prolog = !crate::switches::on("KIRE_EH_PROLOG_START_OFF");
                let mut frame_set = false;
                let mut handler: Option<u64> = None;
                for i in 0..6 {
                    if !dec.can_decode() {
                        break;
                    }
                    dec.decode_out(&mut ins);
                    if ins.is_invalid() {
                        return false;
                    }
                    if i == 0 && matches!(ins.mnemonic(), Mnemonic::Endbr64 | Mnemonic::Endbr32) {
                        return true;
                    }
                    // Code that works on another function's frame (an
                    // `__except` filter, a `__finally` block) reads through
                    // the frame pointer before setting it.
                    // (Not after a helper that sets it: MSVC's `mov eax,
                    // offset handler; call __EH_prolog`, 32-bit x86 built for
                    // size, or one after `push ebp`. Change 1054,
                    // `KIRE_EH_PROLOG_START_OFF`.)
                    if matches!(ins.memory_base(), Register::EBP | Register::RBP) {
                        if frame_set {
                            break;
                        }
                        return false;
                    }
                    frame_set |= eh_prolog
                        && bitness == 32
                        && match ins.mnemonic() {
                            Mnemonic::Push => ins.op0_kind() == OpKind::Register && ins.op0_register() == Register::EBP,
                            Mnemonic::Call => {
                                handler.is_some_and(|h| crate::pointers::is_code(self.obj, h))
                            }
                            _ => false,
                        };
                    handler = (ins.mnemonic() == Mnemonic::Mov
                        && ins.op0_kind() == OpKind::Register
                        && ins.op0_register() == Register::EAX
                        && ins.op1_kind() == OpKind::Immediate32)
                        .then(|| u64::from(ins.immediate32()));
                    if info.info(&ins).used_registers().iter().any(|u| {
                        matches!(u.register(), Register::EBP | Register::RBP)
                            && matches!(u.access(), OpAccess::Write | OpAccess::ReadWrite)
                    }) {
                        break;
                    }
                    if !matches!(
                        ins.flow_control(),
                        FlowControl::Next | FlowControl::Call | FlowControl::IndirectCall
                    ) {
                        break;
                    }
                }
                // After a return (`ret`, `ret n`), or padding, or where the
                // section starts.
                let ret_n = off >= 3 && sec.data[off - 3] == 0xc2 && sec.data[off - 1] == 0;
                !unsure
                    || prologue
                    || ret_n
                    || (prev.is_none() && !crate::switches::on("KIRE_SECTION_START_OFF"))
                    || matches!(prev, Some(0xc3 | 0xcc))
                    || (t.is_multiple_of(16) && matches!(prev, Some(0x90 | 0x00)))
            }
            Arch::Aarch64 => {
                if !t.is_multiple_of(4) || body.len() < 4 {
                    return false;
                }
                let w = u32::from_le_bytes(body[..4].try_into().unwrap());
                // UDF (and zeros) aren't code, nor are words that don't
                // decode (constants kept in the code section).
                if w >> 16 == 0 {
                    return false;
                }
                {
                    use yaxpeax_arch::{Decoder, U8Reader};
                    let dec = yaxpeax_arm::armv8::a64::InstDecoder::default();
                    for c in body.as_chunks::<4>().0.iter().take(4) {
                        let x = u32::from_le_bytes(*c);
                        let ok = dec
                            .decode(&mut U8Reader::new(c))
                            .is_ok_and(|i| i.opcode != yaxpeax_arm::armv8::a64::Opcode::Invalid);
                        if x >> 16 == 0 || !ok {
                            return false;
                        }
                        // RET or B: the function may end here.
                        if x == 0xd65f_03c0 || x & 0xfc00_0000 == 0x1400_0000 {
                            break;
                        }
                    }
                }
                if !unsure {
                    return true;
                }
                let Some(p) = off.checked_sub(4) else {
                    return true;
                };
                let p = u32::from_le_bytes(sec.data[p..p + 4].try_into().unwrap());
                // BTI c, PACIASP, or after RET, B, BR or a NOP.
                matches!(w, 0xd503_245f | 0xd503_233f)
                    || p == 0xd65f_03c0
                    || p == 0xd503_201f
                    || p & 0xfc00_0000 == 0x1400_0000
                    || p & 0xffff_fc1f == 0xd61f_0000
            }
            // (32-bit ARM: a Thumb address (its low bit set) or a known
            // start; a number that only looks like an ARM address isn't
            // taken.)
            Arch::Arm => t & 1 == 1 || (!unsure && t.is_multiple_of(4)),
            // (MIPS: a known start, word-aligned; a pointer to code only
            // where a function could start: after `jr ra` and its delay
            // slot, or a jump, or zeros, with instructions that decode,
            // or at a prologue.)
            Arch::Mips => {
                if !t.is_multiple_of(4) || body.len() < 4 {
                    return false;
                }
                if !unsure {
                    return true;
                }
                let big = self
                    .obj
                    .file
                    .as_ref()
                    .is_some_and(|f| !object::Object::is_little_endian(f));
                let word = |b: &[u8]| -> u32 {
                    let b: [u8; 4] = b[..4].try_into().unwrap_or_default();
                    if big {
                        u32::from_be_bytes(b)
                    } else {
                        u32::from_le_bytes(b)
                    }
                };
                let level = crate::decompile::mips::info(self.obj).map_or(3, |i| i.level);
                let decodes = body
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .take(4)
                    .all(|c| crate::disasm::mips::decodes(word(c), level));
                let w = word(body);
                let prologue = w >> 16 == 0x27bd && w & 0x8000 != 0 || w >> 16 == 0x3c1c;
                let before = |k: usize| off.checked_sub(4 * k).map(|p| word(&sec.data[p..p + 4]));
                // (Not after a jump: a jump table's cases follow each
                // other that way.)
                let ended =
                    matches!(before(2), Some(0x03e0_0008)) || matches!(before(1), Some(0) | None);
                decodes && w != 0 && (prologue || ended)
            }
            Arch::RiscV32 | Arch::RiscV64 => {
                if !off.is_multiple_of(2) || body.len() < 4 {
                    return false;
                }
                let bits64 = self.obj.arch == Arch::RiscV64;
                let exts = self.obj.riscv_exts();
                // Check up to 4 instructions decode cleanly and aren't all zeros.
                let mut pos = 0usize;
                let mut count = 0usize;
                while pos + 2 <= body.len() && count < 4 {
                    let Some(len) = crate::disasm::riscv::decodes_with(&body[pos..], bits64, exts)
                    else {
                        return false;
                    };
                    pos += len;
                    count += 1;
                }
                let lo16 = u16::from_le_bytes([body[0], body[1]]);
                if count == 0 || lo16 == 0 {
                    return false;
                }
                if !unsure {
                    return true;
                }
                if lo16 & 3 != 3 {
                    // c.addi16sp sp, -N (011 1 00010 ... 01), c.addi sp, -N (000 1 00010 ... 01),
                    // or Zcmp `cm.push` (1011 1000 rlist[4..15] spimm 10)
                    (lo16 & 0xff83 == 0x7101)
                        || (lo16 & 0xff83 == 0x1101)
                        || (lo16 & 0xff03 == 0xb802 && ((lo16 >> 4) & 0xf) >= 4)
                } else {
                    let w = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
                    // addi sp, sp, -N (imm < 0, rs1=2, funct3=0, rd=2, op=0x13)
                    // or `-msave-restore` millicode call `jal t0, __riscv_save_N` (rd=5, op=0x6f)
                    (w & 0x800f_ffff == 0x8001_0113) || (w & 0x0000_0fff == 0x0000_02ef)
                }
            }
            Arch::Other => false,
        }
    }

    /// Relocations in code sections (relocatable objects), by section key
    /// and offset: what each refers to.
    fn relocations(&self) -> HashMap<usize, BTreeMap<u64, RelocTarget>> {
        let mut out: HashMap<usize, BTreeMap<u64, RelocTarget>> = HashMap::new();
        let file = self.obj.file.as_ref().unwrap();
        let x86 = matches!(
            file.architecture(),
            Architecture::X86_64 | Architecture::I386 | Architecture::X86_64_X32
        );
        for sec in self.obj.sections.iter().filter(|s| s.code && s.contents) {
            let Some(idx) = sec.index else { continue };
            let Ok(osec) = file.section_by_index(idx) else {
                continue;
            };
            let map = out.entry(idx.0).or_default();
            for (offset, r) in osec.relocations() {
                let target = match r.target() {
                    RelocationTarget::Symbol(si) => match file.symbol_by_index(si) {
                        Ok(s) if s.is_undefined() => match s.name() {
                            Ok(n) if !n.is_empty() => RelocTarget::External(n.to_string()),
                            _ => continue,
                        },
                        Ok(s) => match s.section_index() {
                            Some(ts) => RelocTarget::Local(ts.0, s.address()),
                            None => continue,
                        },
                        Err(_) => continue,
                    },
                    RelocationTarget::Section(ts) => RelocTarget::Local(ts.0, 0),
                    _ => continue,
                };
                let target = match target {
                    RelocTarget::Local(ts, base) => {
                        let mut addend = r.addend();
                        if r.has_implicit_addend() {
                            let o = offset as usize;
                            addend = match ((r.size() / 8) as usize, sec.data.get(o..o + 4)) {
                                (4, Some(b)) => i32::from_le_bytes(b.try_into().unwrap()) as i64,
                                _ => 0,
                            };
                        }
                        if x86 && r.kind() == RelocationKind::Relative && !r.has_implicit_addend() {
                            addend += (r.size() / 8) as i64;
                        }
                        RelocTarget::Local(ts, (base as i64).wrapping_add(addend) as u64)
                    }
                    t => t,
                };
                map.insert(sec.vma + offset, target);
            }
        }
        out
    }

    /// Name unnamed functions that only jump through an import slot
    /// (PE import thunks, and stubs in files without stub sections).
    fn name_thunks(&mut self) {
        let keys: Vec<(usize, u64)> = self
            .map
            .iter()
            .filter(|(_, f)| f.name.is_none() && f.import.is_none())
            .map(|(k, _)| *k)
            .collect();
        for k in keys {
            let f = &self.map[&k];
            let Some(sec) = self.code_section(f.section, f.address) else {
                continue;
            };
            let off = (f.address - sec.vma) as usize;
            let bytes = &sec.data[off..sec.data.len().min(off + 16)];
            let Some((slot, len)) = jump_through_slot(self.obj, bytes, f.address) else {
                continue;
            };
            let Some(Slot::Import(imp)) = self.slots.get(&slot).cloned() else {
                continue;
            };
            let f = self.map.get_mut(&k).unwrap();
            f.name = Some(imp.name.clone());
            f.name_rank = 4;
            f.import = Some(imp);
            f.sources |= FROM_STUB;
            if !f.size_known {
                f.size = len;
                f.size_known = true;
            }
        }
    }

    /// Settle the sizes of functions whose size is not known, and attach
    /// the call sites to the functions that contain them.
    fn finish(mut self, sites: BTreeMap<(usize, u64), Site>) -> Functions {
        let keys: Vec<(usize, u64)> = self.map.keys().copied().collect();
        for k in &keys {
            if self.map[k].size_known {
                continue;
            }
            let end = self.range_end(*k);
            let f = &self.map[k];
            let mut size = end.saturating_sub(f.address);
            let mut measured = false;
            if let Some(sec) = self.code_section(f.section, f.address) {
                let off = (f.address - sec.vma) as usize;
                let body = &sec.data[off..off + size as usize];
                // Relocatable objects have unrelocated branches; leave them.
                match (!self.obj.relocatable)
                    .then(|| measure_obj(self.obj, body, f.address))
                    .flatten()
                {
                    Some(n) => {
                        size = n as u64;
                        measured = true;
                    }
                    None => size = trim_padding(body, f.address, self.obj.arch) as u64,
                }
                // (Thumb: the `nop`s, `bf00` or `46c0`, before the next
                // function on its 4-byte boundary: the symbol's size
                // leaves them out. 356 of the 367 functions of a stripped
                // Thumb SQLite longer than the symbol says were by a
                // `bf00`. Change 890, `KIRE_THUMB_PAD_OFF`.)
                if !measured
                    && f.thumb
                    && self.obj.arch == Arch::Arm
                    && !crate::switches::on("KIRE_THUMB_PAD_OFF")
                {
                    // (Not after a call (`bl`, `blx`): the code runs on
                    // into them where the callee returns, as far as
                    // anything knows, and the decompiler says where it
                    // falls through to.)
                    let body = &sec.data[off..off + size as usize];
                    let hw = |i: usize| u16::from_le_bytes([body[i], body[i + 1]]);
                    let mut n = body.len();
                    while n >= 4 && matches!(hw(n - 2), 0xbf00 | 0x46c0) {
                        n -= 2;
                    }
                    let call = n >= 4 && hw(n - 4) & 0xf800 == 0xf000 && hw(n - 2) & 0xc000 == 0xc000;
                    if !call {
                        size = n as u64;
                    }
                }
            }
            let f = self.map.get_mut(k).unwrap();
            f.size = size;
            f.size_measured = measured;
        }
        // Signatures of the code. Which constants are addresses: in object
        // files those with relocations; in linked files those pointing into
        // the image (when it isn't loaded near 0, where numbers are).
        let mut relocated: HashMap<usize, HashSet<u64>> = HashMap::new();
        if self.obj.relocatable
            && let Some(file) = self.obj.file.as_ref()
        {
            for sec in file.sections() {
                let set: HashSet<u64> = sec.relocations().map(|(off, _)| off).collect();
                if !set.is_empty() {
                    relocated.insert(sec.index().0, set);
                }
            }
        }
        let (lo, hi) = self
            .obj
            .sections
            .iter()
            .filter(|s| s.alloc)
            .fold((u64::MAX, 0u64), |(l, h), s| {
                (l.min(s.vma), h.max(s.vma.saturating_add(s.size)))
            });
        for k in &keys {
            let f = &self.map[k];
            if f.import.is_some() {
                continue;
            }
            let sig = self.code_section(f.section, f.address).and_then(|sec| {
                let off = (f.address - sec.vma) as usize;
                let body = sec.data.get(off..off + f.size as usize)?;
                let relocs = sec.index.and_then(|i| relocated.get(&i.0));
                let is_addr = |field: u64, value: u64| -> bool {
                    if self.obj.relocatable {
                        relocs.is_some_and(|r| r.contains(&(field - sec.vma)))
                    } else {
                        lo >= 0x10000 && value >= lo && value < hi
                    }
                };
                if self.obj.arch == Arch::Arm {
                    return crate::sigs::signature_arm(body, f.address, f.thumb);
                }
                crate::sigs::signature(
                    body,
                    f.address,
                    self.obj.arch,
                    if self.obj.bits64 { 64 } else { 32 },
                    &is_addr,
                )
            });
            self.map.get_mut(k).unwrap().sig = sig;
        }
        let list: Vec<Function> = self.map.into_values().collect();
        let index: HashMap<(usize, u64), usize> = list
            .iter()
            .enumerate()
            .map(|(i, f)| {
                let key = if self.obj.relocatable {
                    f.section.map(|s| s.0).unwrap_or(0)
                } else {
                    0
                };
                ((key, f.address), i)
            })
            .collect();
        // Functions by section key, for finding the one holding a site.
        let mut by_key: HashMap<usize, Vec<usize>> = HashMap::new();
        for (&(key, _), &i) in &index {
            by_key.entry(key).or_default().push(i);
        }
        for v in by_key.values_mut() {
            v.sort_by_key(|&i| list[i].address);
        }
        // The function holding an address: the closest start before it, if
        // it is inside; with overlapping sizes, an earlier function may
        // hold it.
        let holder = |key: usize, site: u64| -> Option<usize> {
            let fs = by_key.get(&key)?;
            let pos = fs.partition_point(|&i| list[i].address <= site);
            fs[..pos]
                .iter()
                .rev()
                .take(4)
                .copied()
                .find(|&i| site < list[i].address + list[i].size.max(1))
        };
        let mut refs = Vec::new();
        for (key, site, t, _) in std::mem::take(&mut self.taken) {
            if let (Some(from), Some(&to)) = (holder(key, site), index.get(&(key, t))) {
                refs.push(Ref {
                    from: Some(from),
                    site,
                    to,
                });
            }
        }
        let stored = std::mem::take(&mut self.stored);
        for p in &stored {
            if let Some(&to) = index.get(&(0, p.value))
                && !crate::pointers::is_code(self.obj, p.at)
            {
                refs.push(Ref {
                    from: None,
                    site: p.at,
                    to,
                });
            }
        }
        refs.sort_by_key(|r| (r.site, r.to));
        refs.dedup_by_key(|r| (r.site, r.to));
        let mut calls = Vec::new();
        for ((key, site), s) in sites {
            let Some(caller) = holder(key, site) else {
                continue;
            };
            if list[caller].is_stub() {
                continue; // the jump inside an import stub
            }
            let tail = matches!(s.kind, CallKind::Jump(_) | CallKind::JumpSlot(_));
            let mut call = Call {
                caller,
                site,
                callee: None,
                target: None,
                import: None,
                tail,
            };
            match (&s.reloc, s.kind) {
                (Some(RelocTarget::External(n)), _) => {
                    call.import = Some(Import {
                        library: None,
                        name: n.clone(),
                    })
                }
                (Some(RelocTarget::Local(k, t)), _) => {
                    call.target = Some(*t);
                    call.callee = index.get(&(*k, *t)).copied();
                }
                (None, CallKind::Direct(t)) => {
                    let resolved = self.local_plt.get(&t).copied().unwrap_or(t);
                    call.target = Some(resolved);
                    call.callee = index.get(&(s.key, resolved)).copied();
                }
                (None, CallKind::Jump(t)) => {
                    // Only jumps to the start of another function are tail calls.
                    let resolved = self.local_plt.get(&t).copied().unwrap_or(t);
                    match index.get(&(s.key, resolved)) {
                        Some(&c) if c != caller => {
                            call.target = Some(resolved);
                            call.callee = Some(c);
                        }
                        _ => continue,
                    }
                }
                (None, CallKind::Slot(a) | CallKind::JumpSlot(a)) => match self.slots.get(&a) {
                    Some(Slot::Import(i)) => call.import = Some(i.clone()),
                    Some(Slot::Local(t)) => {
                        call.target = Some(*t);
                        call.callee = index.get(&(0, *t)).copied();
                    }
                    None => continue,
                },
                (None, CallKind::Other | CallKind::Ref(..) | CallKind::Table(_)) => continue,
            }
            if call.import.is_none()
                && let Some(c) = call.callee
            {
                call.import = list[c].import.clone();
            }
            let _ = s.next;
            calls.push(call);
        }
        calls.sort_by_key(|c| (c.caller, c.site));
        let mut list = list;
        let cookie = name_msvc_helpers(self.obj, &mut list);
        name_main(self.obj, &mut list, &calls, &stored);
        if self.obj.arch == Arch::Arm
            && let Ok(mut code) = self.obj.arm_code.lock()
        {
            *code = Some(
                list.iter()
                    .filter(|f| f.import.is_none() && f.size > 0)
                    .map(|f| (f.address, f.address + f.size, f.thumb))
                    .collect(),
            );
        }
        Functions {
            list,
            calls,
            refs,
            data: cookie
                .map(|(a, n)| vec![(a, n, "__security_cookie".to_string())])
                .unwrap_or_default(),
        }
    }
}

/// MSVC's helpers the compiler calls, by their code, in a PE binary
/// without its PDB: the stack probe (`__chkstk`, 32-bit `_chkstk`) and the
/// /GS cookie's check (`__security_check_cookie`, 32-bit
/// `@__security_check_cookie@4`; ARM64's `__security_push_cookie` and
/// `__security_pop_cookie`). Named, the decompiler leaves them out as the
/// compiler adds them, and the side-by-side run treats them as what they
/// are, as with the PDB (a PDB-less ARM64 program's every function with a
/// big frame called `sub_140001000()`, its `__chkstk`). Since change 427,
/// `KIRE_MSVC_HELPERS_OFF`: not named.
fn name_msvc_helpers(obj: &Obj, list: &mut [Function]) -> Option<(u64, u64)> {
    // (And the /GS cookie the check compares with: its address and size,
    // to name it `__security_cookie` (you, 2026-12-05: t64.exe's
    // `g_1400143c8`). Change 646, `KIRE_COOKIE_NAME_OFF`.)
    let mut cookie: Option<(u64, u64)> = None;
    if crate::switches::on("KIRE_MSVC_HELPERS_OFF")
        || obj.file.as_ref().is_none_or(|f| f.format() != object::BinaryFormat::Pe)
    {
        return None;
    }
    // (Bytes, `None` for any byte: an address, a branch's offset.)
    fn matches(code: &[u8], pat: &[Option<u8>]) -> bool {
        code.len() >= pat.len() && pat.iter().zip(code).all(|(p, b)| p.is_none_or(|p| p == *b))
    }
    fn pat(hex: &str) -> Vec<Option<u8>> {
        hex.split_whitespace()
            .map(|b| if b == "??" { None } else { u8::from_str_radix(b, 16).ok() })
            .collect()
    }
    let arm64_words = |code: &[u8], words: &[u32]| -> bool {
        code.len() >= words.len() * 4
            && words
                .iter()
                .enumerate()
                .all(|(i, w)| u32::from_le_bytes([code[4 * i], code[4 * i + 1], code[4 * i + 2], code[4 * i + 3]]) == *w)
    };
    let x64 = [
        // __chkstk: sub rsp, 16; mov [rsp], r10; mov [rsp+8], r11; xor
        // r11, r11; lea r10, [rsp+0x18]; sub r10, rax; cmovb r10, r11
        ("__chkstk", pat("48 83 ec 10 4c 89 14 24 4c 89 5c 24 08 4d 33 db 4c 8d 54 24 18 4c 2b d0 4d 0f 42 d3")),
        // __security_check_cookie: cmp rcx, [__security_cookie]; jne;
        // rol rcx, 16; test cx, 0xffff; jne; ret (and with `bnd`)
        ("__security_check_cookie", pat("48 3b 0d ?? ?? ?? ?? 75 ?? 48 c1 c1 10 66 f7 c1 ff ff 75 ?? c3")),
        ("__security_check_cookie", pat("48 3b 0d ?? ?? ?? ?? f2 75 ?? 48 c1 c1 10 66 f7 c1 ff ff f2 75 ?? f2 c3")),
        // (Older toolsets' `repz ret`: distlib's t64.exe, change 649.)
        ("__security_check_cookie", pat("48 3b 0d ?? ?? ?? ?? 75 ?? 48 c1 c1 10 66 f7 c1 ff ff 75 ?? f3 c3")),
    ];
    let x86 = [
        // _chkstk (`_alloca_probe`): push ecx; lea ecx, [esp+4]; sub ecx,
        // eax; sbb eax, eax; not eax; and ecx, eax
        ("__chkstk", pat("51 8d 4c 24 04 2b c8 1b c0 f7 d0 23 c8")),
        // @__security_check_cookie@4: cmp ecx, [cookie]; jne +1; ret
        // (and with `bnd`)
        ("@__security_check_cookie@4", pat("3b 0d ?? ?? ?? ?? 75 01 c3")),
        ("@__security_check_cookie@4", pat("3b 0d ?? ?? ?? ?? f2 75 02 f2 c3")),
        // The C library's 64-bit arithmetic (llmul.asm, ulldiv.asm, ...;
        // the same bytes for decades): their first 32 bytes. Named, their
        // calls are C's operators on 64-bit numbers (381). Since change
        // 439.
        ("__allmul", pat("8b 44 24 08 8b 4c 24 10 0b c8 8b 4c 24 0c 75 09 8b 44 24 04 f7 e1 c2 10 00 53 f7 e1 8b d8 8b 44")),
        ("__aullrem", pat("53 8b 44 24 14 0b c0 75 18 8b 4c 24 10 8b 44 24 0c 33 d2 f7 f1 8b 44 24 08 f7 f1 8b c2 33 d2 eb")),
        ("__alldvrm", pat("57 56 55 33 ff 33 ed 8b 44 24 14 0b c0 7d 15 47 45 8b 54 24 10 f7 d8 f7 da 83 d8 00 89 44 24 14")),
        ("__allrem", pat("53 57 33 ff 8b 44 24 10 0b c0 7d 14 47 8b 54 24 0c f7 d8 f7 da 83 d8 00 89 44 24 10 89 54 24 0c")),
        ("__allshl", pat("80 f9 40 73 15 80 f9 20 73 06 0f a5 c2 d3 e0 c3 8b d0 33 c0 80 e1 1f d3 e2 c3 33 c0 33 d2 c3")),
        ("__allshr", pat("80 f9 40 73 16 80 f9 20 73 06 0f ad d0 d3 fa c3 8b c2 c1 fa 1f 80 e1 1f d3 f8 c3 c1 fa 1f 8b c2 c3")),
        ("__aulldiv", pat("53 56 8b 44 24 18 0b c0 75 18 8b 4c 24 14 8b 44 24 10 33 d2 f7 f1 8b d8 8b 44 24 0c f7 f1 8b d3")),
        ("__aullshr", pat("80 f9 40 73 15 80 f9 20 73 06 0f ad d0 d3 ea c3 8b c2 33 d2 80 e1 1f d3 e8 c3 33 c0 33 d2 c3")),
        ("__alldiv", pat("57 56 53 33 ff 8b 44 24 14 0b c0 7d 14 47 8b 54 24 10 f7 d8 f7 da 83 d8 00 89 44 24 14 89 54 24")),
        ("__aulldvrm", pat("56 8b 44 24 14 0b c0 75 28 8b 4c 24 10 8b 44 24 0c 33 d2 f7 f1 8b d8 8b 44 24 08 f7 f1 8b f0 8b")),
        // Its conversions between 64-bit integers and doubles (SSE2:
        // edx:ecx in, xmm0 out; xmm0 in, edx:eax out), AVX-512's
        // instruction first where the CPU has it (`test byte
        // [__isa_available], 0x20`). Named, their calls are the
        // conversions. Since change 451.
        ("__ltod3", pat("f6 05 ?? ?? ?? ?? 20 75 11 c5 f9 6e c1 c4 e3 79 22 c2 01 62 f1 fe 08 e6 c0 c3")),
        ("__ultod3", pat("f6 05 ?? ?? ?? ?? 20 75 11 c5 f9 6e c1 c4 e3 79 22 c2 01 62 f1 fe 08 7a c0 c3")),
        ("__dtol3", pat("f6 05 ?? ?? ?? ?? 20 75 15 c5 fa 7e c0 62 f1 fd 08 7a c0 c5 f9 7e c0 c4 e3 79 16 c2 01 c3")),
        ("__dtoul3", pat("83 c4 f8 f2 0f 11 04 24 8b 54 24 04 83 c4 08 81 fa 00 00 e0 41 73 07 f2 0f 2c c0 33 d2 c3 81 fa 00 00 f0 43")),
    ];
    let guard = crate::types::guard_pointers(obj);
    for f in list.iter_mut() {
        if f.name.is_some() || f.import.is_some() {
            continue;
        }
        let Some(sec) = obj.sections.iter().find(|s| s.code && s.contents && f.address >= s.vma && f.address < s.vma + s.data.len() as u64) else {
            continue;
        };
        let code = &sec.data[(f.address - sec.vma) as usize..];
        let code = &code[..code.len().min(64)];
        let name = match obj.arch {
            Arch::X86_64 => x64.iter().find(|(_, p)| matches(code, p)).map(|(n, _)| *n).or_else(|| {
                // (`jmp [__guard_dispatch_icall_fptr]`, the load
                // configuration's dispatch pointer: `_guard_dispatch_icall`,
                // named without a PDB as with one, so the C runtime's
                // calls to it read as the calls through rax they are, in
                // stripped copies as with the PDB. Change 959,
                // `KIRE_GUARD_THUNK_OFF`.)
                let (_, dispatch) = guard?;
                (dispatch != 0
                    && code.len() >= 6
                    && code[0] == 0xff
                    && code[1] == 0x25
                    && (f.address as i64 + 6 + i32::from_le_bytes([code[2], code[3], code[4], code[5]]) as i64) as u64 == dispatch
                    && !crate::switches::on("KIRE_GUARD_THUNK_OFF"))
                .then_some("_guard_dispatch_icall")
            }),
            Arch::X86 => x86.iter().find(|(_, p)| matches(code, p)).map(|(n, _)| *n),
            Arch::Aarch64 => {
                // __chkstk: ldr x17, [x18, #16]; subs x16, sp, x15, lsl #4;
                // csel x16, xzr, x16, lo; cmp x16, x17
                if arm64_words(code, &[0xf940_0a51, 0xeb2f_73f0, 0x9a90_33f0, 0xeb11_021f]) {
                    Some("__chkstk")
                } else if arm64_words(code, &[0xd100_43ff]) && code.len() >= 16 && arm64_words(&code[12..], &[0xcb31_63f1]) {
                    // sub sp, sp, #16; adrp x17; ldr x17; sub x17, sp, x17
                    Some("__security_push_cookie")
                } else if code.len() >= 16 && arm64_words(&code[4..], &[0xf940_07f0]) && arm64_words(&code[12..], &[0xcb30_63f0]) {
                    // adrp x17; ldr x16, [sp, #8]; ldr x17; sub x16, sp, x16
                    Some("__security_pop_cookie")
                } else {
                    None
                }
            }
            _ => None,
        };
        if let Some(n) = name {
            f.name = Some(n.into());
            f.name_rank = 9;
            if n.contains("__security_check_cookie")
                && cookie.is_none()
                && !crate::switches::on("KIRE_COOKIE_NAME_OFF")
            {
                // x64 `cmp rcx, [rip+d]` (7 bytes), x86 `cmp ecx, [a]`.
                cookie = match obj.arch {
                    Arch::X86_64 if code.len() >= 7 => {
                        let d = i32::from_le_bytes([code[3], code[4], code[5], code[6]]) as i64;
                        Some(((f.address as i64 + 7 + d) as u64, 8))
                    }
                    Arch::X86 if code.len() >= 6 => {
                        Some((u32::from_le_bytes([code[2], code[3], code[4], code[5]]) as u64, 4))
                    }
                    _ => None,
                };
            }
        }
    }
    // 32-bit MSVC's SSE2 math functions (`msvc_sse2_math`).
    if obj.arch == Arch::X86 && !crate::switches::on("KIRE_SSE2_MATH_OFF") {
        let read = |a: u64, n: usize| -> Option<Vec<u8>> {
            let s = obj.sections.iter().find(|s| s.contents && a >= s.vma && a < s.vma + s.data.len() as u64)?;
            let rest = s.data.get((a - s.vma) as usize..)?;
            Some(rest[..rest.len().min(n)].to_vec())
        };
        for f in list.iter_mut() {
            if f.name.is_some() || f.import.is_some() {
                continue;
            }
            if let Some((n, _)) = msvc_sse2_math(&read, f.address) {
                f.name = Some(format!("__libm_sse2_{n}_precise"));
                f.name_rank = 9;
            }
        }
    }
    cookie
}

/// The C math functions 32-bit MSVC has SSE2 versions of, and how many
/// arguments each takes.
pub(crate) const SSE2_MATH: [(&str, u8); 12] = [
    ("sin", 1),
    ("cos", 1),
    ("tan", 1),
    ("asin", 1),
    ("acos", 1),
    ("atan", 1),
    ("exp", 1),
    ("log", 1),
    ("log10", 1),
    ("sqrt", 1),
    ("pow", 2),
    ("atan2", 2),
];

/// 32-bit MSVC's SSE2 math functions (`__libm_sse2_sin_precise`, ...: the
/// argument in xmm0, a second in xmm1, the result in xmm0; what `sin(x)`
/// compiles to with SSE2) by their code, which has no name in it: the C
/// function they are, and how many arguments. Each starts the same way
/// (`sub esp, 8; stmxcsr [esp+4]; ...; cmp eax, 0x1f80; jne FALLBACK`,
/// sometimes with a second `jne` after `lea esp, [esp+8]`), and its
/// fallback, for an MXCSR or x87 control word not the default, gives the
/// argument to the x87 version (`movq [esp], xmm0; [movq [esp+8],
/// xmm1;] call F`), which names it: by a table (`mov edx, T; jmp
/// _ctrandisp1`, T "\x03exp"), or by the name it reports errors with
/// (`lea ecx, "sin"`, in F or where it jumps to first). Since change 457;
/// `KIRE_SSE2_MATH_OFF`.
pub(crate) fn msvc_sse2_math(read: &dyn Fn(u64, usize) -> Option<Vec<u8>>, t: u64) -> Option<(&'static str, u8)> {
    if crate::switches::on("KIRE_SSE2_MATH_OFF") {
        return None;
    }
    // (A branch's target: its offset of `w` bytes at `i`.)
    let target = |at: u64, c: &[u8], i: usize, w: usize| -> Option<u64> {
        let off = match w {
            1 => *c.get(i)? as i8 as i64,
            _ => i32::from_le_bytes(c.get(i..i + 4)?.try_into().ok()?) as i64,
        };
        Some(at.wrapping_add((i + w) as u64).wrapping_add(off as u64) & 0xffff_ffff)
    };
    const HEAD: [u8; 19] = [
        0x0f, 0xae, 0x5c, 0x24, 0x04, 0x8b, 0x44, 0x24, 0x04, 0x25, 0x80, 0x7f, 0x00, 0x00, 0x3d, 0x80, 0x1f, 0x00, 0x00,
    ];
    let c = read(t, 32)?;
    if c.get(..2)? != [0x83, 0xec] || !matches!(c[2], 8 | 16) || c.get(3..3 + HEAD.len())? != HEAD {
        return None;
    }
    let i = 3 + HEAD.len();
    let mut f = match c.get(i..i + 2)? {
        [0x0f, 0x85] => target(t, &c, i + 2, 4)?,
        [0x75, _] => target(t, &c, i + 1, 1)?,
        _ => return None,
    };
    // (The second test's `jne`, after the stack is given back.)
    let c = read(f, 16)?;
    if c.get(..4)? == [0x8d, 0x64, 0x24, 0x08] {
        f = match c.get(4..6)? {
            [0x0f, 0x85] => target(f, &c, 6, 4)?,
            [0x75, _] => target(f, &c, 5, 1)?,
            _ => return None,
        };
    }
    let c = read(f, 24)?;
    let mut i = if c.get(..3)? == [0x83, 0xec, 0x08] { 3 } else { 0 };
    if c.get(i..i + 5)? != [0x66, 0x0f, 0xd6, 0x04, 0x24] {
        return None;
    }
    i += 5;
    let mut args = 1;
    if c.get(i..i + 6)? == [0x66, 0x0f, 0xd6, 0x4c, 0x24, 0x08] {
        i += 6;
        args = 2;
    }
    if *c.get(i)? != 0xe8 {
        return None;
    }
    let x87 = target(f, &c, i + 1, 4)?;
    let by = |n: &[u8]| SSE2_MATH.iter().find(|m| m.0.as_bytes() == n).copied();
    let c = read(x87, 0x80)?;
    let name = if c.len() >= 10 && c[0] == 0xba && c[5] == 0xe9 {
        let table = u32::from_le_bytes(c[1..5].try_into().ok()?) as u64;
        let head = read(table, 9)?;
        let n = *head.first()? as usize;
        by(head.get(1..1 + n)?)
    } else {
        // (`lea edx, [esp+4]; call _fload; jmp _sqrt_common`: where it
        // jumps to too.)
        let mut codes = vec![c.clone()];
        if c.get(9) == Some(&0xe9)
            && let Some(j) = target(x87, &c, 10, 4)
            && let Some(more) = read(j, 0x80)
        {
            codes.push(more);
        }
        codes.iter().find_map(|c| {
            c.windows(6).find_map(|w| {
                if w[..2] != [0x8d, 0x0d] {
                    return None;
                }
                let s = read(u32::from_le_bytes(w[2..6].try_into().ok()?) as u64, 8)?;
                let end = s.iter().position(|&b| b == 0)?;
                by(&s[..end])
            })
        })
    }?;
    (name.1 == args).then_some(name)
}

/// The function the entry point passes to `__libc_start_main` as `main`,
/// named `main` when it has no name.
fn name_main(obj: &Obj, list: &mut [Function], calls: &[Call], stored: &[crate::pointers::Stored]) {
    // (An LX module's thunks to 16-bit functions: `Vio16GetAnsi`.)
    for (a, n, _) in &obj.thunks16 {
        if let Some(f) = list.iter_mut().find(|f| f.address == *a)
            && f.name.is_none()
        {
            f.name = Some(n.clone());
            f.name_rank = 9;
        }
    }
    if let Some((m, name)) = msvc_winmain(obj, list, calls)
        .or_else(|| msvc_console_or_dllmain(obj, list, calls))
    {
        if let Some(f) = list.iter_mut().find(|f| f.address == m)
            && f.name.is_none()
        {
            f.name = Some(name.into());
            f.name_rank = 9;
        }
        return;
    }
    if let Some(m) = borland_main(obj, list) {
        if let Some(f) = list.iter_mut().find(|f| f.address == m)
            && f.name.is_none()
        {
            f.name = Some("main".into());
            f.name_rank = 9;
        }
        return;
    }
    // (FreeBSD 14's `__libc_start1(argc, argv, env, cleanup, main)`:
    // `main` its fifth argument. Change 867.)
    let Some(call) = calls.iter().find(|c| {
        c.import
            .as_ref()
            .is_some_and(|i| i.name == "__libc_start_main" || i.name == "__libc_start1")
            && list[c.caller].sources & FROM_ENTRY != 0
    }) else {
        return;
    };
    let fifth = call.import.as_ref().is_some_and(|i| i.name == "__libc_start1");
    let caller = &list[call.caller];
    let Some(sec) = obj.sections.iter().find(|s| {
        s.code && s.contents && caller.address >= s.vma && call.site < s.vma + s.data.len() as u64
    }) else {
        return;
    };
    let code = &sec.data[(caller.address - sec.vma) as usize..(call.site - sec.vma) as usize];
    let mut main = None;
    match obj.arch {
        Arch::X86 | Arch::X86_64 => {
            use iced_x86::{Decoder, DecoderOptions, Mnemonic, OpKind, Register};
            let bits = if obj.arch == Arch::X86_64 { 64 } else { 32 };
            let mut d = Decoder::with_ip(bits, code, caller.address, DecoderOptions::NONE);
            while d.can_decode() {
                let ins = d.decode();
                let first = if fifth {
                    matches!(ins.op0_register(), Register::R8 | Register::R8D)
                } else {
                    matches!(ins.op0_register(), Register::RDI | Register::EDI)
                };
                match ins.mnemonic() {
                    // x86-64: the first argument in rdi.
                    Mnemonic::Lea if first && ins.is_ip_rel_memory_operand() => {
                        main = Some(ins.ip_rel_memory_address());
                    }
                    Mnemonic::Mov
                        if first
                            && matches!(
                                ins.op1_kind(),
                                OpKind::Immediate32 | OpKind::Immediate32to64 | OpKind::Immediate64
                            ) =>
                    {
                        main = Some(ins.immediate(1));
                    }
                    Mnemonic::Mov if first && ins.is_ip_rel_memory_operand() => {
                        // Through the GOT.
                        let slot = ins.ip_rel_memory_address();
                        main = stored.iter().find(|p| p.at == slot).map(|p| p.value);
                    }
                    // x86: pushed last.
                    Mnemonic::Push if bits == 32 && !fifth && ins.op0_kind() == OpKind::Immediate32 => {
                        main = Some(ins.immediate(0));
                    }
                    _ => {}
                }
            }
        }
        Arch::Aarch64 if !fifth => {
            // adrp x0, page; add x0, x0, #off (or ldr x0, [x0, #off] from the GOT).
            let mut pc = caller.address;
            let mut x0: Option<u64> = None;
            for w in code.as_chunks::<4>().0.iter() {
                let w = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
                if w & 0x9f00_001f == 0x9000_0000 {
                    // ADRP x0
                    let immlo = ((w >> 29) & 3) as i64;
                    let immhi = ((w >> 5) & 0x7ffff) as i64;
                    let mut imm = (immhi << 2) | immlo;
                    if imm & (1 << 20) != 0 {
                        imm -= 1 << 21;
                    }
                    x0 = Some(((pc & !0xfff) as i64).wrapping_add(imm << 12) as u64);
                } else if w & 0xffc0_03ff == 0x9100_0000 {
                    // ADD x0, x0, #imm12
                    x0 = x0.map(|p| p + ((w >> 10) & 0xfff) as u64);
                    main = x0;
                } else if w & 0xffc0_03ff == 0xf940_0000 {
                    // LDR x0, [x0, #imm12*8]
                    let slot = x0.map(|p| p + ((w >> 10) & 0xfff) as u64 * 8);
                    main = slot.and_then(|s| stored.iter().find(|p| p.at == s).map(|p| p.value));
                }
                pc += 4;
            }
        }
        Arch::Aarch64 | Arch::Arm | Arch::Mips | Arch::RiscV32 | Arch::RiscV64 | Arch::Other => {}
    }
    if let Some(m) = main
        && let Some(f) = list.iter_mut().find(|f| f.address == m)
        && f.name.is_none()
    {
        f.name = Some("main".into());
        f.name_rank = 9;
    }
}

/// An MSVC program's `WinMain`: what its C library's start-up, a few calls
/// from the entry point, calls with the program's base address as the
/// first argument (`push 0x400000; call WinMain`; x86-64: `lea rcx,
/// [__ImageBase]`). `wWinMain` when the start-up asks for the command
/// line as UTF-16 (`GetCommandLineW`). DPBJ.exe's, unpacked: the entry's
/// `__tmainCRTStartup` piece calls `wWinMain(0x400000, 0, cmdline,
/// show)`.
fn msvc_winmain(obj: &Obj, list: &[Function], calls: &[Call]) -> Option<(u64, &'static str)> {
    use iced_x86::{Decoder, DecoderOptions, FlowControl, Mnemonic, OpKind, Register};
    if !matches!(obj.arch, Arch::X86 | Arch::X86_64) || crate::switches::on("KIRE_WINMAIN_OFF") {
        return None;
    }
    let file = obj.file.as_ref()?;
    use object::Object;
    if file.format() != object::BinaryFormat::Pe {
        return None;
    }
    let base = file.relative_address_base();
    let bits = if obj.arch == Arch::X86_64 { 64 } else { 32 };
    // (The functions a few calls from the entry point, nearest first.)
    let mut reached: Vec<usize> = (0..list.len()).filter(|&i| list[i].sources & FROM_ENTRY != 0).collect();
    let mut from = 0;
    for _ in 0..4 {
        let to = reached.len();
        for k in from..to {
            let f = reached[k];
            for c in calls.iter().filter(|c| c.caller == f) {
                if let Some(t) = c.callee
                    && list[t].import.is_none()
                    && !reached.contains(&t)
                {
                    reached.push(t);
                }
            }
        }
        from = to;
    }
    let wide = calls
        .iter()
        .any(|c| reached.contains(&c.caller) && c.import.as_ref().is_some_and(|i| i.name == "GetCommandLineW"));
    for &f in &reached {
        let func = &list[f];
        let Some(sec) = obj.sections.iter().find(|s| {
            s.code && s.contents && func.address >= s.vma && func.end() <= s.vma + s.data.len() as u64
        }) else {
            continue;
        };
        let code = &sec.data[(func.address - sec.vma) as usize..(func.end() - sec.vma) as usize];
        let mut d = Decoder::with_ip(bits, code, func.address, DecoderOptions::NONE);
        // (The base address the last argument set: pushed just before,
        // or put in rcx.)
        let mut pushed = false;
        let mut rcx = false;
        while d.can_decode() {
            let ins = d.decode();
            if ins.flow_control() == FlowControl::Call
                && ins.op0_kind() == OpKind::NearBranch32
                || ins.flow_control() == FlowControl::Call && ins.op0_kind() == OpKind::NearBranch64
            {
                if (bits == 32 && pushed) || (bits == 64 && rcx) {
                    let t = ins.near_branch_target();
                    if list.iter().any(|g| g.address == t && g.import.is_none()) {
                        return Some((t, if wide { "wWinMain" } else { "WinMain" }));
                    }
                }
                pushed = false;
                rcx = false;
                continue;
            }
            pushed = ins.mnemonic() == Mnemonic::Push
                && matches!(ins.op0_kind(), OpKind::Immediate32 | OpKind::Immediate8to32)
                && ins.immediate(0) == base;
            if bits == 64 && matches!(ins.op0_register().full_register(), Register::RCX) && ins.op0_kind() == OpKind::Register {
                rcx = match ins.mnemonic() {
                    Mnemonic::Lea => ins.is_ip_rel_memory_operand() && ins.ip_rel_memory_address() == base,
                    Mnemonic::Mov => {
                        matches!(ins.op1_kind(), OpKind::Immediate32 | OpKind::Immediate32to64 | OpKind::Immediate64)
                            && ins.immediate(1) == base
                    }
                    _ => false,
                };
            }
        }
    }
    None
}

/// An MSVC console program's `main` / `wmain` or a DLL's `DllMain` from the
/// C runtime's start-up (`__scrt_common_main_seh` / `dllmain_dispatch`).
fn msvc_console_or_dllmain(
    obj: &Obj,
    list: &[Function],
    calls: &[Call],
) -> Option<(u64, &'static str)> {
    use object::Object;
    if !matches!(obj.arch, Arch::X86 | Arch::X86_64) || crate::switches::on("KIRE_WINMAIN_OFF") {
        return None;
    }
    let file = obj.file.as_ref()?;
    if file.format() != object::BinaryFormat::Pe {
        return None;
    }
    // Already named by symbols/PDB.
    if list
        .iter()
        .any(|f| matches!(f.name.as_deref(), Some("main" | "wmain" | "DllMain" | "_DllMain@12")))
    {
        return None;
    }
    let is_dll = matches!(
        file.flags(),
        object::FileFlags::Coff { characteristics }
            if characteristics.0 & object::pe::IMAGE_FILE_DLL.0 != 0
    );

    // Gather functions within 3 hops of `entry`.
    let mut reached: Vec<usize> = (0..list.len())
        .filter(|&i| list[i].sources & FROM_ENTRY != 0)
        .collect();
    let mut from = 0;
    for _ in 0..3 {
        let to = reached.len();
        for k in from..to {
            let f = reached[k];
            for c in calls.iter().filter(|c| c.caller == f) {
                if let Some(t) = c.callee
                    && list[t].import.is_none()
                    && !reached.contains(&t)
                {
                    reached.push(t);
                }
            }
        }
        from = to;
    }

    if is_dll {
        // In MSVC `dllmain_dispatch` (1 hop from `_DllMainCRTStartup`),
        // `DllMain(hinst, reason, reserved)` is the non-import, non-entry
        // callee with the most call sites inside `dllmain_dispatch` (called
        // on both attach and detach, or directly once from a small dispatch).
        for &fi in reached.iter().skip(1) {
            let mut by_callee: Vec<usize> = calls
                .iter()
                .filter(|c| c.caller == fi)
                .filter_map(|c| c.callee)
                .filter(|&t| {
                    list[t].import.is_none()
                        && list[t].sources & FROM_ENTRY == 0
                        && list[t].name.is_none()
                })
                .collect();
            by_callee.sort_unstable();
            // Look for a callee invoked >= 2 times in dllmain_dispatch (attach + detach)
            let mut best: Option<(usize, usize)> = None;
            let mut i = 0;
            while i < by_callee.len() {
                let mut j = i + 1;
                while j < by_callee.len() && by_callee[j] == by_callee[i] {
                    j += 1;
                }
                let cnt = j - i;
                if cnt >= 2 && best.is_none_or(|(bc, _)| cnt > bc) {
                    best = Some((cnt, by_callee[i]));
                }
                i = j;
            }
            if let Some((_, target)) = best {
                return Some((list[target].address, "DllMain"));
            }
        }
        return None;
    }

    // Console EXE: look for the startup function that calls `__getmainargs`,
    // `__wgetmainargs`, `__p___argv`, `__p___wargv`, or
    // `_get_initial_narrow_environment` / `_get_initial_wide_environment`,
    // and pick the next non-import call before `exit` / `_cexit` / `ExitProcess`.
    for &fi in &reached {
        let mut fcalls: Vec<&Call> = calls.iter().filter(|c| c.caller == fi).collect();
        fcalls.sort_by_key(|c| c.site);
        let mut saw_args: Option<bool> = None; // Some(wide)
        for c in fcalls {
            if let Some(imp) = &c.import {
                match imp.name.as_str() {
                    "__getmainargs" | "__p___argv" | "_get_initial_narrow_environment" => {
                        saw_args = Some(false);
                    }
                    "__wgetmainargs" | "__p___wargv" | "_get_initial_wide_environment" => {
                        saw_args = Some(true);
                    }
                    "exit" | "_cexit" | "_exit" | "ExitProcess" if saw_args.is_some() => {
                        break;
                    }
                    _ => {}
                }
            } else if let Some(wide) = saw_args
                && let Some(t) = c.callee
                && list[t].import.is_none()
                && list[t].name.is_none()
            {
                return Some((list[t].address, if wide { "wmain" } else { "main" }));
            }
        }
    }
    None
}

/// Borland's 32-bit startup (OS/2's, Win32's `c0x32`): the entry point
/// pushes its module table and calls the library's start-up, and the
/// table holds the initialisers' and finalisers' bounds (two pairs of
/// addresses in the data), two more words, then `main`'s address:
/// `rar250p.exe` pushes `0x30034`, which reads `0x30918 0x3092a 0x3092a
/// 0x3092a 0 0 0x116da`.
fn borland_main(obj: &Obj, list: &[Function]) -> Option<u64> {
    use iced_x86::{Decoder, DecoderOptions, Mnemonic, OpKind};
    if obj.arch != Arch::X86 || crate::switches::on("KIRE_BORLAND_MAIN_OFF") {
        return None;
    }
    let entry = list.iter().find(|f| f.sources & FROM_ENTRY != 0)?;
    let code = crate::dataview::bytes_at(obj, entry.address, 0x30)?;
    let mut d = Decoder::with_ip(32, code, entry.address, DecoderOptions::NONE);
    let mut pushed = Vec::new();
    while d.can_decode() {
        let ins = d.decode();
        match ins.mnemonic() {
            Mnemonic::Push if ins.op0_kind() == OpKind::Immediate32 => {
                pushed.push(ins.immediate(0))
            }
            Mnemonic::Call => break,
            Mnemonic::Ret | Mnemonic::Jmp | Mnemonic::INVALID => return None,
            _ => {}
        }
    }
    let word = |a: u64| {
        crate::dataview::bytes_at(obj, a, 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64)
    };
    let data = |a: u64| {
        obj.sections
            .iter()
            .any(|s| !s.code && a >= s.vma && a <= s.vma + s.size)
    };
    pushed.into_iter().find_map(|t| {
        if !data(t) {
            return None;
        }
        let w: Vec<u64> = (0..4).map(|k| word(t + 4 * k)).collect::<Option<_>>()?;
        let m = word(t + 0x18)?;
        (w.iter().all(|&a| data(a))
            && w[0] <= w[1]
            && w[2] <= w[3]
            && w[1] - w[0] < 0x1000
            && w[3] - w[2] < 0x1000
            && list.iter().any(|f| f.address == m))
        .then_some(m)
    })
}

/// An instruction functions don't start with but data often decodes as
/// (32-bit x86: these are invalid in 64-bit code).
fn data_like(m: iced_x86::Mnemonic, ins: &iced_x86::Instruction) -> bool {
    use iced_x86::{Mnemonic, OpKind, Register};
    let segment = |r: Register| r.is_segment_register();
    match m {
        Mnemonic::Push | Mnemonic::Pop => {
            ins.op0_kind() == OpKind::Register && segment(ins.op0_register())
        }
        Mnemonic::Daa
        | Mnemonic::Das
        | Mnemonic::Aaa
        | Mnemonic::Aas
        | Mnemonic::Aam
        | Mnemonic::Aad
        | Mnemonic::Arpl
        | Mnemonic::Bound
        | Mnemonic::Into
        | Mnemonic::Les
        | Mnemonic::Lds
        | Mnemonic::In
        | Mnemonic::Out
        | Mnemonic::Insb
        | Mnemonic::Insw
        | Mnemonic::Insd
        | Mnemonic::Outsb
        | Mnemonic::Outsw
        | Mnemonic::Outsd
        | Mnemonic::Hlt
        | Mnemonic::Cli
        | Mnemonic::Sti
        | Mnemonic::Salc => true,
        _ => false,
    }
}

/// Decode `[start, end)` of `sec` and return the call instructions:
/// (address, end of instruction, what is called).
/// Bytes that start with text: at least four printable characters (ASCII,
/// or UTF-16 with zero high bytes), a letter among them, ended by a NUL;
/// or a shorter string of two or three with more text after it (a table of
/// names, Access 97's `"PCR\0PCR\0Go Speed Racer Go"`).
pub(crate) fn looks_like_text(b: &[u8]) -> bool {
    looks_like_text_at(b, 0)
}

fn looks_like_text_at(b: &[u8], depth: u8) -> bool {
    let printable = |c: u8| (0x20..0x7f).contains(&c) || c == b'\t';
    if depth < 3
        && let Some(n) = b.iter().position(|&c| c == 0)
        && (2..4).contains(&n)
        && b[..n].iter().all(|&c| printable(c))
        && b[..n]
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || c == b'_')
        && b[..n].iter().any(|c| c.is_ascii_alphabetic())
    {
        let rest = &b[n..];
        let skip = rest.iter().take_while(|&&c| c == 0).count();
        if skip < 4 && looks_like_text_at(&rest[skip..], depth + 1) {
            return true;
        }
    }
    let ascii = b.iter().position(|&c| c == 0).is_some_and(|n| {
        n >= 4
            && b[..n].iter().all(|&c| printable(c))
            && b[..n].iter().any(|c| c.is_ascii_alphabetic())
    });
    if ascii {
        return true;
    }
    // UTF-16: pairs of (printable, 0) up to a (0, 0).
    let pairs: Vec<(u8, u8)> = b.as_chunks::<2>().0.iter().map(|c| (c[0], c[1])).collect();
    pairs.iter().position(|&p| p == (0, 0)).is_some_and(|n| {
        n >= 4
            && pairs[..n].iter().all(|&(lo, hi)| hi == 0 && printable(lo))
            && pairs[..n].iter().any(|(lo, _)| lo.is_ascii_alphabetic())
    })
}

/// A library function one of whose parameters is a function the library
/// calls back (a function pointer, or a struct holding one: `WNDCLASS`).
pub(crate) fn takes_callback(name: &str, ptr: u32) -> bool {
    // (A window procedure set by subclassing: the value is a number to
    // the prototype.)
    let base = name.strip_prefix("__imp_").unwrap_or(name);
    let base = base.trim_start_matches('_');
    let base = base.split('@').next().unwrap_or(base);
    if matches!(
        base,
        "SetWindowLongA"
            | "SetWindowLongW"
            | "SetWindowLongPtrA"
            | "SetWindowLongPtrW"
            | "SetClassLongA"
            | "SetClassLongW"
            | "SetClassLongPtrA"
            | "SetClassLongPtrW"
    ) {
        return true;
    }
    crate::decompile::proto::library(name, ptr).is_some_and(|p| {
        p.params
            .iter()
            .any(|q| q.ty.text.contains("(*") || q.ty.text.contains("WNDCLASS"))
    })
}

/// Is `t` right after a `ret` or a `ret n`?
fn after_ret(sec: &Section, t: u64) -> bool {
    let at = t.wrapping_sub(sec.vma) as usize;
    sec.data.get(..at).is_some_and(|b| b.ends_with(&[0xc3]) || matches!(b, [.., 0xc2, _, 0]))
}

/// At `t` in `sec`: a frame set up (`push ebp; mov ebp, esp`) right after
/// a `ret` or padding (`int3`, `nop`), as a function placed after another
/// starts.
fn frame_after_end(sec: &Section, t: u64) -> bool {
    let Some(off) = t.checked_sub(sec.vma).map(|o| o as usize) else {
        return false;
    };
    if off == 0 || off >= sec.data.len() {
        return false;
    }
    let body = &sec.data[off..sec.data.len().min(off + 5)];
    let frame = body.starts_with(&[0x55, 0x8b, 0xec])
        || body.starts_with(&[0x55, 0x89, 0xe5])
        || body.starts_with(&[0x8b, 0xff, 0x55, 0x8b, 0xec]);
    frame && matches!(sec.data[off - 1], 0xc3 | 0xcc | 0x90)
}

/// x86-64: `t` on a 16-byte boundary right after a `ret` and padding
/// (`nop`s of any length, `int3`): a function of its own, whatever its
/// first instruction (a leaf callback with no frame: BusyBox's `act` and
/// `bb_alphasort`, whose addresses its `run_parts_main` passes on, in a
/// stripped clang build). Change 580, `KIRE_INNER_REF_PADDED_OFF`.
fn padded_after_ret(sec: &Section, t: u64) -> bool {
    use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic};
    if !t.is_multiple_of(16) || crate::switches::on("KIRE_INNER_REF_PADDED_OFF") {
        return false;
    }
    let Some(off) = t.checked_sub(sec.vma).map(|o| o as usize) else {
        return false;
    };
    if off == 0 || off > sec.data.len() {
        return false;
    }
    // A `ret`, a `jmp`, a call that doesn't come back (`call
    // bb_error_msg_and_die` before BusyBox's `cmpfunc`, then padding) or
    // `ud2` in the 21 bytes before, then only padding up to `t` (some
    // after a call or jump).
    (1..=21.min(off)).any(|k| {
        let r = off - k;
        let mut dec = Decoder::with_ip(64, &sec.data[r..off], t - k as u64, DecoderOptions::NONE);
        let mut ins = Instruction::default();
        dec.decode_out(&mut ins);
        let end = match ins.mnemonic() {
            Mnemonic::Ret | Mnemonic::Ud2 => true,
            Mnemonic::Call | Mnemonic::Jmp => ins.len() < k && ins.op0_kind() != iced_x86::OpKind::Memory,
            _ => false,
        };
        if ins.is_invalid() || !end {
            return false;
        }
        while dec.can_decode() {
            dec.decode_out(&mut ins);
            if ins.is_invalid() || !matches!(ins.mnemonic(), Mnemonic::Nop | Mnemonic::Int3) {
                return false;
            }
        }
        true
    })
}

/// 32-bit x86: does the code at `t` read memory through `ebp` before
/// anything sets `ebp` (in its first few instructions, before a call,
/// jump or return)? Then it runs in its caller's frame (change 619).
fn uses_callers_frame(sec: &Section, t: u64) -> bool {
    use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, OpKind, Register};
    let Some(lo) = t.checked_sub(sec.vma).map(|o| o as usize) else {
        return false;
    };
    let Some(bytes) = sec.data.get(lo..(lo + 48).min(sec.data.len())) else {
        return false;
    };
    let mut dec = Decoder::with_ip(32, bytes, t, DecoderOptions::NONE);
    let mut ins = Instruction::default();
    let mut info = iced_x86::InstructionInfoFactory::new();
    for _ in 0..8 {
        if !dec.can_decode() {
            return false;
        }
        dec.decode_out(&mut ins);
        if ins.is_invalid() {
            return false;
        }
        let reads_frame = (0..ins.op_count()).any(|i| ins.op_kind(i) == OpKind::Memory)
            && ins.memory_base() == Register::EBP;
        if reads_frame {
            return true;
        }
        let i = info.info(&ins);
        if i.used_registers().iter().any(|u| {
            u.register() == Register::EBP
                && matches!(
                    u.access(),
                    iced_x86::OpAccess::Write | iced_x86::OpAccess::ReadWrite | iced_x86::OpAccess::CondWrite
                )
        }) {
            return false;
        }
        // (A call may set `ebp`: `__SEH_prolog4` does.)
        if ins.flow_control() != FlowControl::Next {
            return false;
        }
    }
    false
}

fn decode_calls(
    obj: &Obj,
    sec: &Section,
    start: u64,
    end: u64,
    callbacks: &HashSet<u64>,
    thumb: bool,
    arm_data: &[(u64, u64)],
) -> Vec<(u64, u64, CallKind)> {
    let mut out = Vec::new();
    let lo = (start - sec.vma) as usize;
    let hi = ((end - sec.vma) as usize).min(sec.data.len());
    if lo >= hi {
        return out;
    }
    let bytes = &sec.data[lo..hi];
    match obj.arch {
        Arch::X86 | Arch::X86_64 => {
            use iced_x86::{
                Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register,
            };
            let bitness = if obj.arch == Arch::X86_64 { 64 } else { 32 };
            // (A 64-bit ELF file loaded anywhere holds no address in 32 bits
            // of its code: `mov esi, 0x8008`, a flag, had made a function of
            // the padding there, in Dear ImGui by clang. Change 1050,
            // `KIRE_PIE_IMMEDIATES`.)
            // (Nor a 32-bit one, but one whose code is relocated as it is
            // loaded, `DT_TEXTREL`. Change 1053.)
            let numbers_only = (bitness == 64 || !text_relocated(obj))
                && obj.file.as_ref().is_some_and(|f| {
                    use object::Object;
                    matches!(f.format(), object::BinaryFormat::Elf) && f.kind() == object::ObjectKind::Dynamic
                })
                && !crate::switches::on("KIRE_PIE_IMMEDIATES");
            let mut dec = Decoder::with_ip(bitness, bytes, start, DecoderOptions::NONE);
            let mut ins = Instruction::default();
            // Registers loaded from a fixed address (`mov esi,
            // [__imp__CloseHandle@4]`), for the calls through them later
            // (`call esi`), until something else writes them. In address
            // order, not along paths: a call through a register is only
            // taken for an import's when that address is an import slot.
            let mut held: Vec<(Register, u64)> = Vec::new();
            // Code addresses loaded or pushed since the last call (even
            // within this function's assumed range, which the size of a
            // first-found function overreaches): made sure functions when
            // that call is of an API that calls them back. Kept over a few
            // library calls between (a `WNDCLASS` filled, `LoadCursor`,
            // `LoadIcon`, then `RegisterClass`), not over the program's own.
            let mut pending: Vec<(u64, u64, u64)> = Vec::new();
            let mut library_calls_since = 0usize;
            let mut info = iced_x86::InstructionInfoFactory::new();
            let reg_slots = !crate::switches::on("KIRE_IMPORT_REG_OFF");
            while dec.can_decode() {
                dec.decode_out(&mut ins);
                if ins.is_invalid() {
                    continue;
                }
                let via_reg = (reg_slots
                    && ins.flow_control() == FlowControl::IndirectCall
                    && ins.op0_kind() == OpKind::Register)
                    .then(|| {
                        let r = ins.op0_register().full_register();
                        held.iter().find(|(h, _)| *h == r).map(|(_, a)| *a)
                    })
                    .flatten();
                // (An epilogue's pops of the saved registers and `leave` end
                // their path; the code after them is reached from before,
                // with the registers as they were.)
                let restore = matches!(ins.mnemonic(), Mnemonic::Leave)
                    || ins.mnemonic() == Mnemonic::Pop
                        && ins.op0_kind() == OpKind::Register
                        && matches!(
                            ins.op0_register().full_register(),
                            Register::RBX
                                | Register::RBP
                                | Register::RSI
                                | Register::RDI
                                | Register::R12
                                | Register::R13
                                | Register::R14
                                | Register::R15
                        );
                if reg_slots && !held.is_empty() && !restore {
                    let written: Vec<Register> = info
                        .info(&ins)
                        .used_registers()
                        .iter()
                        .filter(|u| {
                            !matches!(
                                u.access(),
                                iced_x86::OpAccess::Read
                                    | iced_x86::OpAccess::CondRead
                                    | iced_x86::OpAccess::None
                                    | iced_x86::OpAccess::NoMemAccess
                            )
                        })
                        .map(|u| u.register().full_register())
                        .collect();
                    held.retain(|(h, _)| !written.contains(h));
                    if ins.flow_control() == FlowControl::Call
                        || ins.flow_control() == FlowControl::IndirectCall
                    {
                        // (What the call changes: the scratch registers.)
                        held.retain(|(h, _)| {
                            !matches!(h, Register::RAX | Register::RCX | Register::RDX)
                                && !(bitness == 64
                                    && matches!(
                                        h,
                                        Register::R8 | Register::R9 | Register::R10 | Register::R11
                                    ))
                        });
                    }
                }
                if reg_slots
                    && ins.mnemonic() == Mnemonic::Mov
                    && ins.op0_kind() == OpKind::Register
                    && ins.op1_kind() == OpKind::Memory
                    && ins.op0_register().size() == bitness as usize / 8
                {
                    let a = if ins.is_ip_rel_memory_operand() {
                        Some(ins.ip_rel_memory_address())
                    } else if ins.memory_base() == Register::None
                        && ins.memory_index() == Register::None
                    {
                        Some(ins.memory_displacement64())
                    } else {
                        None
                    };
                    let r = ins.op0_register().full_register();
                    held.retain(|(h, _)| *h != r);
                    if let Some(a) = a {
                        held.push((r, a));
                    }
                }
                if matches!(
                    ins.flow_control(),
                    FlowControl::Call | FlowControl::IndirectCall
                ) {
                    let slot = via_reg.or_else(|| {
                        (ins.op0_kind() == OpKind::Memory).then(|| {
                            if ins.is_ip_rel_memory_operand() {
                                ins.ip_rel_memory_address()
                            } else {
                                ins.memory_displacement64()
                            }
                        })
                    });
                    if slot.is_some_and(|a| callbacks.contains(&a)) {
                        for &(ip, next, t) in &pending {
                            out.push((ip, next, CallKind::Ref(t, true)));
                        }
                        pending.clear();
                    } else if slot.is_some() && library_calls_since < 8 {
                        library_calls_since += 1;
                    } else {
                        pending.clear();
                    }
                    if pending.is_empty() {
                        library_calls_since = 0;
                    }
                }
                if let Some(a) = via_reg {
                    out.push((ins.ip(), ins.next_ip(), CallKind::Slot(a)));
                    continue;
                }
                // Addresses of code taken: `lea rdi, [rip+f]`, `mov edi,
                // offset f`, `push offset f`.
                let taken = match ins.mnemonic() {
                    Mnemonic::Lea if ins.is_ip_rel_memory_operand() => {
                        Some((ins.ip_rel_memory_address(), true))
                    }
                    Mnemonic::Lea
                        if ins.memory_base() == Register::None
                            && ins.memory_index() == Register::None =>
                    {
                        Some((ins.memory_displacement64(), false))
                    }
                    Mnemonic::Mov | Mnemonic::Push => (0..ins.op_count()).find_map(|i| {
                        matches!(
                            ins.op_kind(i),
                            OpKind::Immediate32 | OpKind::Immediate32to64 | OpKind::Immediate64
                        )
                        .then(|| (ins.immediate(i), false))
                        .filter(|_| !numbers_only || ins.op_kind(i) == OpKind::Immediate64)
                    }),
                    _ => None,
                };
                if let Some((t, _)) = taken
                    && crate::pointers::is_code(obj, t)
                {
                    // A callback passed to an API may sit within this
                    // function's overreaching range; keep it as a pending
                    // target either way.
                    pending.push((ins.ip(), ins.next_ip(), t));
                }
                if let Some((t, rel)) = taken
                    && !(start..end).contains(&t)
                    && crate::pointers::is_code(obj, t)
                {
                    out.push((ins.ip(), ins.next_ip(), CallKind::Ref(t, rel)));
                    continue;
                }
                // An address within this function's range as far as it is
                // known (to the next function found: the whole rest of the
                // section for the last one) where a frame is set up after a
                // return or padding: a function of its own placed after it
                // (a window procedure moved into edx by the code before
                // it), not a label of this one.
                if let Some((t, rel)) = taken
                    && t > ins.ip()
                    && (start..end).contains(&t)
                    && !crate::switches::on("KIRE_INNER_REF_OFF")
                    && (frame_after_end(sec, t)
                        || (bitness == 64 && padded_after_ret(sec, t))
                        // (64-bit: `lea rdi, [rip+laction]` right after a
                        // return, without padding, built for size.)
                        || (rel && after_ret(sec, t) && !crate::switches::on("KIRE_REF_AFTER_RET_OFF"))
                        // (32-bit Windows: right after a return, with no
                        // padding, `push offset FreqThreadFunction`. Not
                        // where a catch block says the function goes on,
                        // `mov eax, offset L; ret; L:`. Change 1054,
                        // `KIRE_REF_AFTER_RET_OFF`.)
                        || (bitness == 32
                            && matches!(obj.file, Some(object::File::Pe32(_)))
                            && after_ret(sec, t)
                            && !(ins.mnemonic() == Mnemonic::Mov
                                && ins.op0_kind() == OpKind::Register
                                && sec.data.get((ins.next_ip() - sec.vma) as usize) == Some(&0xc3))
                            && !crate::switches::on("KIRE_REF_AFTER_RET_OFF")))
                {
                    out.push((ins.ip(), ins.next_ip(), CallKind::Ref(t, false)));
                    continue;
                }
                let kind = match ins.flow_control() {
                    FlowControl::Call => match ins.op0_kind() {
                        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
                            CallKind::Direct(ins.near_branch_target())
                        }
                        _ => CallKind::Other,
                    },
                    FlowControl::IndirectCall if ins.op0_kind() == OpKind::Memory => {
                        if ins.is_ip_rel_memory_operand() {
                            CallKind::Slot(ins.ip_rel_memory_address())
                        } else if ins.memory_base() == Register::None
                            && ins.memory_index() == Register::None
                        {
                            CallKind::Slot(ins.memory_displacement64())
                        } else {
                            CallKind::Other
                        }
                    }
                    FlowControl::IndirectCall => CallKind::Other,
                    FlowControl::IndirectBranch
                        if ins.op0_kind() == OpKind::Memory
                            && ins.memory_index() != Register::None
                            && ins.memory_base() == Register::None =>
                    {
                        // `jmp [table + rax*8]`: a switch.
                        CallKind::Table(ins.memory_displacement64())
                    }
                    FlowControl::IndirectBranch if ins.op0_kind() == OpKind::Memory => {
                        if ins.is_ip_rel_memory_operand() {
                            CallKind::JumpSlot(ins.ip_rel_memory_address())
                        } else if ins.memory_base() == Register::None
                            && ins.memory_index() == Register::None
                        {
                            CallKind::JumpSlot(ins.memory_displacement64())
                        } else {
                            continue;
                        }
                    }
                    FlowControl::UnconditionalBranch
                        if matches!(
                            ins.op0_kind(),
                            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
                        ) =>
                    {
                        CallKind::Jump(ins.near_branch_target())
                    }
                    _ => continue,
                };
                out.push((ins.ip(), ins.next_ip(), kind));
            }
        }
        Arch::Aarch64 => {
            // `adrp xN, page; ldr xN, [xN, #off]; ...; blr xN` calls through
            // a pointer (an import): remember recent ADRP pages and loads.
            const WINDOW: usize = 8;
            let mut page: [Option<(u64, usize)>; 32] = [None; 32];
            let mut ptr: [Option<(u64, usize)>; 32] = [None; 32];
            for (i, w) in bytes.as_chunks::<4>().0.iter().enumerate() {
                let w = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
                let pc = start + 4 * i as u64;
                let rd = (w & 0x1f) as usize;
                let rn = ((w >> 5) & 0x1f) as usize;
                if w & 0x9f00_0000 == 0x9000_0000 {
                    // ADRP
                    let immlo = ((w >> 29) & 3) as i64;
                    let immhi = ((w >> 5) & 0x7ffff) as i64;
                    let mut imm = (immhi << 2) | immlo;
                    if imm & (1 << 20) != 0 {
                        imm -= 1 << 21;
                    }
                    page[rd] = Some((((pc & !0xfff) as i64).wrapping_add(imm << 12) as u64, i));
                    ptr[rd] = None;
                    continue;
                }
                // An address of code taken: ADRP + ADD, or ADR.
                let taken = if w & 0xff80_0000 == 0x9100_0000 {
                    // ADD Xd, Xn, #imm12
                    page[rn]
                        .filter(|p| i - p.1 <= WINDOW)
                        .map(|p| p.0 + ((w >> 10) & 0xfff) as u64)
                } else if w & 0x9f00_0000 == 0x1000_0000 {
                    // ADR
                    let immlo = ((w >> 29) & 3) as i64;
                    let immhi = ((w >> 5) & 0x7ffff) as i64;
                    let mut imm = (immhi << 2) | immlo;
                    if imm & (1 << 20) != 0 {
                        imm -= 1 << 21;
                    }
                    Some((pc as i64).wrapping_add(imm) as u64)
                } else {
                    None
                };
                if let Some(t) = taken
                    && !(start..end).contains(&t)
                    && crate::pointers::is_code(obj, t)
                {
                    out.push((pc, pc + 4, CallKind::Ref(t, true)));
                }
                if w & 0xffc0_0000 == 0xf940_0000 {
                    // LDR Xt, [Xn, #imm12*8]
                    ptr[rd] = page[rn]
                        .filter(|p| i - p.1 <= WINDOW)
                        .map(|p| (p.0 + ((w >> 10) & 0xfff) as u64 * 8, i));
                    page[rd] = None;
                    continue;
                }
                if w & 0xffff_fc1f == 0xd61f_0000 {
                    // BR Xn: a tail call through a loaded pointer
                    if let Some((slot, _)) = ptr[rn].filter(|p| i - p.1 <= WINDOW) {
                        out.push((pc, pc + 4, CallKind::JumpSlot(slot)));
                    }
                    continue;
                }
                if w & 0xffff_fc1f == 0xd63f_0000 {
                    // BLR Xn
                    let kind = match ptr[rn].filter(|p| i - p.1 <= WINDOW) {
                        Some((slot, _)) => CallKind::Slot(slot),
                        None => CallKind::Other,
                    };
                    out.push((pc, pc + 4, kind));
                    continue;
                }
                if w & 0xfc00_0000 == 0x9400_0000 {
                    // BL imm26
                    let mut imm = (w & 0x03ff_ffff) as i64;
                    if imm & (1 << 25) != 0 {
                        imm -= 1 << 26;
                    }
                    out.push((pc, pc + 4, CallKind::Direct((pc as i64 + imm * 4) as u64)));
                } else if w & 0xfc00_0000 == 0x1400_0000 {
                    // B imm26
                    let mut imm = (w & 0x03ff_ffff) as i64;
                    if imm & (1 << 25) != 0 {
                        imm -= 1 << 26;
                    }
                    out.push((pc, pc + 4, CallKind::Jump((pc as i64 + imm * 4) as u64)));
                }
            }
        }
        Arch::Arm => arm_calls(bytes, start, thumb, arm_data, &mut out),
        Arch::Mips => mips_calls(obj, bytes, start, &mut out),
        Arch::RiscV32 | Arch::RiscV64 => {
            riscv_calls(bytes, start, obj.arch == Arch::RiscV64, &mut out);
        }
        Arch::Other => {}
    }
    out
}

/// RISC-V (RV32 / RV64 + RVC): `jal`, `c.jal`, `j`/`c.j`, and `auipc` +
/// `jalr` long-range call/tail-call pairs, plus `auipc` + `addi` references.
fn riscv_calls(bytes: &[u8], start: u64, bits64: bool, out: &mut Vec<(u64, u64, CallKind)>) {
    let mask = |a: u64| if bits64 { a } else { a & 0xffff_ffff };
    let mut hi_reg: [Option<u64>; 32] = [None; 32];
    let mut off = 0usize;
    while off + 2 <= bytes.len() {
        let pc = start + off as u64;
        let lo16 = u16::from_le_bytes([bytes[off], bytes[off + 1]]);
        if lo16 & 3 != 3 {
            // 16-bit RVC instruction
            let op = lo16 & 3;
            let f3 = (lo16 >> 13) & 7;
            if op == 1 && (f3 == 5 || (!bits64 && f3 == 1)) {
                // c.j (f3=5) or RV32 c.jal (f3=1): offset[11|4|9:8|10|6|7|3:1|5]
                let j = ((((lo16 >> 12) & 1) as u32) << 11)
                    | ((((lo16 >> 11) & 1) as u32) << 4)
                    | ((((lo16 >> 9) & 3) as u32) << 8)
                    | ((((lo16 >> 8) & 1) as u32) << 10)
                    | ((((lo16 >> 7) & 1) as u32) << 6)
                    | ((((lo16 >> 6) & 1) as u32) << 7)
                    | ((((lo16 >> 3) & 7) as u32) << 1)
                    | ((((lo16 >> 2) & 1) as u32) << 5);
                let disp = (((j << 20) as i32) >> 20) as i64;
                let t = mask(pc.wrapping_add(disp as u64));
                let kind = if f3 == 1 {
                    CallKind::Direct(t)
                } else {
                    CallKind::Jump(t)
                };
                out.push((pc, pc + 2, kind));
                hi_reg = [None; 32];
            } else if op == 2 && f3 == 4 {
                // c.jr / c.jalr
                hi_reg = [None; 32];
            } else if op == 1 && (f3 == 6 || f3 == 7) {
                hi_reg = [None; 32];
            }
            off += 2;
            continue;
        }
        if off + 4 > bytes.len() {
            break;
        }
        let w = u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]);
        let op = w & 0x7f;
        let rd = ((w >> 7) & 0x1f) as usize;
        let rs1 = ((w >> 15) & 0x1f) as usize;
        let funct3 = (w >> 12) & 7;
        match op {
            0x17 => {
                // auipc rd, hi20
                if rd != 0 {
                    let hi = ((w & 0xffff_f000) as i32) as i64;
                    hi_reg[rd] = Some(mask(pc.wrapping_add(hi as u64)));
                }
            }
            0x6f => {
                // jal rd, joff[20|10:1|11|19:12]
                let j = (((w >> 31) & 1) << 20)
                    | (((w >> 21) & 0x3ff) << 1)
                    | (((w >> 20) & 1) << 11)
                    | (((w >> 12) & 0xff) << 12);
                let disp = (((j << 11) as i32) >> 11) as i64;
                let t = mask(pc.wrapping_add(disp as u64));
                if rd == 0 {
                    out.push((pc, pc + 4, CallKind::Jump(t)));
                } else {
                    out.push((pc, pc + 4, CallKind::Direct(t)));
                }
                hi_reg = [None; 32];
            }
            0x67 if funct3 == 0 => {
                // jalr rd, simm(rs1)
                if let Some(base) = hi_reg[rs1] {
                    let lo = ((w as i32) >> 20) as i64;
                    let t = mask(base.wrapping_add(lo as u64));
                    if rd == 0 {
                        out.push((pc, pc + 4, CallKind::Jump(t)));
                    } else {
                        out.push((pc, pc + 4, CallKind::Direct(t)));
                    }
                }
                hi_reg = [None; 32];
            }
            0x13 if funct3 == 0 => {
                // addi rd, rs1, simm (e.g. `la` function pointer materialization)
                if let Some(base) = hi_reg[rs1] {
                    let lo = ((w as i32) >> 20) as i64;
                    let t = mask(base.wrapping_add(lo as u64));
                    out.push((pc, pc + 4, CallKind::Ref(t, false)));
                }
                if rd != 0 {
                    hi_reg[rd] = None;
                }
            }
            0x63 => {
                hi_reg = [None; 32];
            }
            _ => {
                if rd != 0 && op != 0x23 {
                    hi_reg[rd] = None;
                }
            }
        }
        off += 4;
    }
}

/// 32-bit MIPS: `jal` and `bal` calls, `j` jumps, and `jalr t9` with t9
/// made just before from `lui`/`addiu` or a local GOT entry plus `%lo`
/// (position-independent code's call of a function of its own);
/// addresses made that way and not called are references.
fn mips_calls(obj: &Obj, bytes: &[u8], start: u64, out: &mut Vec<(u64, u64, CallKind)>) {
    let Some(info) = crate::decompile::mips::info(obj) else {
        return;
    };
    let word = |b: &[u8]| -> u32 {
        let b: [u8; 4] = b.try_into().unwrap_or_default();
        if info.big {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        }
    };
    let got_word = |a: u64| -> Option<u64> {
        let s = obj
            .sections
            .iter()
            .find(|s| s.contents && a >= s.vma && a.checked_add(4).is_some_and(|e| e <= s.vma + s.data.len() as u64))?;
        let o = (a - s.vma) as usize;
        Some(word(&s.data[o..o + 4]) as u64)
    };
    // What each register holds, where known (reset at branches).
    let mut held: [Option<u64>; 32] = [None; 32];
    // The last address in data made (`lui`/`addiu`): a jump table's,
    // when a `jr` through a register follows soon.
    let mut data_addr: Option<(u64, u64)> = None;
    let in_code = |v: u64| {
        obj.sections
            .iter()
            .any(|s| s.code && v >= s.vma && v < s.vma + s.size)
    };
    let in_data = |v: u64| {
        obj.sections
            .iter()
            .any(|s| s.alloc && !s.code && v >= s.vma && v < s.vma + s.size)
    };
    let mut off = 0usize;
    while off + 4 <= bytes.len() {
        let pc = start + off as u64;
        let w = word(&bytes[off..off + 4]);
        off += 4;
        let op = w >> 26;
        let (rs, rt, rd) = (
            (w >> 21 & 31) as usize,
            (w >> 16 & 31) as usize,
            (w >> 11 & 31) as usize,
        );
        let simm = (w & 0xffff) as i16 as i64;
        let next = pc + 8;
        match op {
            3 => {
                let t = ((pc + 4) & !0x0fff_ffff) | ((w & 0x03ff_ffff) as u64) << 2;
                out.push((pc, next, CallKind::Direct(t)));
            }
            2 => {
                let t = ((pc + 4) & !0x0fff_ffff) | ((w & 0x03ff_ffff) as u64) << 2;
                out.push((pc, next, CallKind::Jump(t)));
                held = [None; 32];
            }
            1 if w & 0xffff_0000 == 0x0411_0000 => {
                let t = (pc as i64 + 4 + simm * 4) as u64 & 0xffff_ffff;
                out.push((pc, next, CallKind::Direct(t)));
            }
            // lui
            15 => held[rt] = Some(((w & 0xffff) as u64) << 16),
            // addiu (a register known, plus a number)
            9 => {
                held[rt] = held[rs].map(|v| (v as i64 + simm) as u64 & 0xffff_ffff);
                if let Some(v) = held[rt]
                    && rt != 29
                    && v != 0
                {
                    if in_code(v) {
                        out.push((pc, pc + 4, CallKind::Ref(v, false)));
                    } else if in_data(v) {
                        data_addr = Some((v, pc));
                    }
                }
            }
            // lw from $gp: a local GOT entry's address
            35 if rs == 28 => {
                held[rt] = info.gp.and_then(|gp| {
                    let a = (gp as i64 + simm) as u64 & 0xffff_ffff;
                    (info.local_got.0..info.local_got.1)
                        .contains(&a)
                        .then(|| got_word(a))
                        .flatten()
                });
            }
            // jr through a register (not ra, not t9): a jump table's.
            0 if w & 0x001f_ffff == 0x0000_0008 && rs != 31 && rs != 25 => {
                if let Some((v, at)) = data_addr
                    && pc - at <= 64
                {
                    out.push((pc, next, CallKind::Table(v)));
                }
                held = [None; 32];
            }
            0 if w & 0x001f_003f == 0x0000_0009 => {
                // jalr (ra or another link register)
                let kind = match held[rs] {
                    Some(t)
                        if obj
                            .sections
                            .iter()
                            .any(|s| s.code && t >= s.vma && t < s.vma + s.size) =>
                    {
                        CallKind::Direct(t)
                    }
                    _ => CallKind::Other,
                };
                out.push((pc, next, kind));
                let _ = rd;
                held = [None; 32];
            }
            _ => {
                // Anything else writing rt or rd: no longer known.
                if matches!(op, 8..=14 | 32..=38 | 48) {
                    held[rt] = None;
                } else if op == 0 || op == 28 || op == 31 {
                    held[rd] = None;
                    held[rt] = held[rt].filter(|_| op == 0);
                }
                // (Branches: what is known goes no further.)
                if matches!(op, 1 | 4..=7 | 20..=23) {
                    held = [None; 32];
                }
            }
        }
    }
}

/// 32-bit ARM: the data in code sections, from the mapping symbols (`$d`
/// up to the next `$a` or `$t`).
pub(crate) fn arm_data_ranges(obj: &Obj) -> Vec<(u64, u64)> {
    use crate::disasm::arm32::{Mode, mapping_kind};
    use object::{Object, ObjectSymbol};
    let Some(file) = obj.file.as_ref() else {
        return Vec::new();
    };
    let mut marks: Vec<(u64, usize, Mode)> = file
        .symbols()
        .filter_map(|s| {
            let k = mapping_kind(s.name().ok()?)?;
            Some((s.address(), s.section_index()?.0, k))
        })
        .collect();
    marks.sort_by_key(|m| (m.1, m.0));
    let mut out = Vec::new();
    for (i, m) in marks.iter().enumerate() {
        if m.2 != Mode::Data {
            continue;
        }
        let end = match marks.get(i + 1) {
            Some(n) if n.1 == m.1 => n.0,
            _ => obj
                .sections
                .iter()
                .find(|s| s.index.map(|x| x.0) == Some(m.1))
                .map(|s| s.vma + s.data.len() as u64)
                .unwrap_or(m.0),
        };
        out.push((m.0, end));
    }
    out.sort();
    out
}

/// 32-bit ARM: the calls and jumps of the code from `start` (Thumb or
/// ARM), skipping the data the mapping symbols mark. A Thumb target is
/// given with its low bit set: `bl` keeps the state, `blx` changes it.
fn arm_calls(
    bytes: &[u8],
    start: u64,
    thumb: bool,
    data: &[(u64, u64)],
    out: &mut Vec<(u64, u64, CallKind)>,
) {
    let in_data = |a: u64| {
        let i = data.partition_point(|d| d.1 <= a);
        data.get(i).is_some_and(|d| d.0 <= a)
    };
    let sext = |v: u32, bits: u32| -> i64 { ((v as i64) << (64 - bits)) >> (64 - bits) };
    // The literal pool words the code loads (`ldr rN, [pc, #k]`): data.
    // Reached by running on (not jumped over by the branch before them),
    // they end the function: what follows may be another function in the
    // other state (a stripped program's ARM code after Thumb `_start`'s
    // pool), which decoded in this one is garbage.
    let pools = !crate::switches::on("KIRE_ARM_POOL_END_OFF");
    let end_at_return = !crate::switches::on("KIRE_ARM_END_AT_RETURN_OFF");
    let mut literals: BTreeSet<u64> = BTreeSet::new();
    let mut last_jump: Option<u64> = None;
    // The furthest place a branch inside the function goes, and whether a
    // jump table makes that unknown: an unconditional branch or a return
    // with nothing branched to after it ends the function (a stripped
    // program's Thumb `frame_dummy` runs straight on into ARM code).
    let mut furthest = start;
    // The places inside branches go to, ahead (where the code goes on past
    // a pool: see below).
    let mut ahead: BTreeSet<u64> = BTreeSet::new();
    let mut table = false;
    let pool_end = |a: u64, literals: &BTreeSet<u64>| -> u64 {
        let mut e = a;
        while literals.contains(&e) {
            e += 4;
        }
        e
    };
    // Position-independent code's addresses: a register loaded from the
    // literal pool (`ldr r1, [pc, #N]`, the place where it was loaded and
    // the word), then the pc added (`add r1, pc`): the word plus the pc,
    // an address taken (`pPage->xCellSize = cellSizePtr`). (Since change
    // 424, `KIRE_ARM_PC_ADD_REF_OFF`: not followed.)
    let pc_adds = !crate::switches::on("KIRE_ARM_PC_ADD_REF_OFF");
    let word_at = |a: u64| -> Option<u32> {
        let o = a.checked_sub(start)? as usize;
        bytes.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    let mut loaded: [Option<(u64, u32)>; 16] = [None; 16];
    let mut off = 0usize;
    if !thumb {
        while off + 4 <= bytes.len() {
            let pc = start + off as u64;
            if pools && literals.contains(&pc) {
                let e = pool_end(pc, &literals);
                // (Past the pool: on if the code there is in this state, a
                // function after this one or this one's rest.)
                let rest = bytes.get((e - start) as usize..).unwrap_or(&[]);
                if last_jump != Some(e) && !arm_like(rest) {
                    // (A branch before it goes past it, over words later
                    // code loads: the function goes on at the first such
                    // place, `sqlite3Select`'s pools in its middle. Since
                    // change 424, `KIRE_ARM_POOL_JUMP_OFF`: not.)
                    if let Some(&j) = ahead.range(e..).next()
                        && !crate::switches::on("KIRE_ARM_POOL_JUMP_OFF")
                    {
                        off = (j - start) as usize;
                        continue;
                    }
                    break;
                }
                off = (e - start) as usize;
                continue;
            }
            off += 4;
            if in_data(pc) {
                continue;
            }
            let w = u32::from_le_bytes([bytes[off - 4], bytes[off - 3], bytes[off - 2], bytes[off - 1]]);
            let cond = w >> 28;
            let imm = sext(w & 0x00ff_ffff, 24) * 4;
            let t = (pc as i64 + 8 + imm) as u64;
            last_jump = None;
            // (A branch inside, conditional or not, goes on past here.)
            if cond != 15 && w >> 24 & 15 == 0b1010 && t > pc && t < start + bytes.len() as u64 {
                furthest = furthest.max(t);
                ahead.insert(t);
            }
            // A write to pc from a table (`ldrls pc, [pc, rN, lsl #2]`,
            // `addls pc, pc, rN, lsl #2`): the extent isn't known.
            if cond != 15 && w >> 12 & 15 == 15 && (w & 0x0e5f_0000 == 0x061f_0000 || w & 0x0fff_0000 == 0x008f_0000) {
                table = true;
            }
            // (`bx rN` but lr, `mov pc, rN`, `ldr pc, [rN, ...]`: a computed
            // goto.)
            if cond != 15
                && ((w & 0x0fff_fff0 == 0x012f_ff10 && w & 15 != 14)
                    || (w & 0x0fff_fff0 == 0x01a0_f000 && w & 15 != 14)
                    || (w & 0x0c50_f000 == 0x0410_f000 && w >> 16 & 15 != 13))
            {
                table = true;
            }
            let ends = cond == 14
                && (w & 0x0fff_ffff == 0x012f_ff1e
                    || w & 0x0fff_8000 == 0x08bd_8000
                    || w & 0x0fff_ffff == 0x049d_f004
                    || w & 0x0fff_ffff == 0x01a0_f00e
                    || w >> 24 & 15 == 0b1010);
            // add rD, pc, rM / add rD, rM, pc (a register, no shift): the
            // word loaded into rM, plus the pc (+ 8).
            if pc_adds && cond == 14 && w & 0x0fe0_0ff0 == 0x0080_0000 {
                let (rn, rd, rm) = ((w >> 16 & 15) as usize, (w >> 12 & 15) as usize, (w & 15) as usize);
                let other = if rn == 15 { Some(rm) } else if rm == 15 { Some(rn) } else { None };
                if let Some(r) = other
                    && let Some((at, v)) = loaded[r]
                    && pc - at <= 32
                    && rd != 15
                {
                    out.push((pc, pc + 4, CallKind::Ref((v as u64 + pc + 8) & 0xffff_ffff, true)));
                }
            }
            if w >> 12 & 15 != 15 {
                loaded[(w >> 12 & 15) as usize] = None;
            }
            // ldr rN, [pc, #+-imm12]; vldr dN/sN, [pc, #+-imm8*4].
            if cond != 15 && w & 0x0f7f_0000 == 0x051f_0000 {
                let k = (w & 0xfff) as i64;
                let a = pc as i64 + 8 + if w >> 23 & 1 == 1 { k } else { -k };
                literals.insert(a as u64);
                if cond == 14
                    && let Some(v) = word_at(a as u64)
                {
                    loaded[(w >> 12 & 15) as usize] = Some((pc, v));
                }
            } else if cond != 15 && w & 0x0f3f_0e00 == 0x0d1f_0a00 {
                let k = ((w & 0xff) * 4) as i64;
                let a = (pc as i64 + 8 + if w >> 23 & 1 == 1 { k } else { -k }) as u64;
                literals.insert(a);
                if w >> 8 & 1 == 1 {
                    literals.insert(a + 4);
                }
            }
            if cond == 15 && w >> 25 & 7 == 0b101 {
                // blx imm: to Thumb (H: one halfword more).
                let t = t + ((w >> 24 & 1) * 2) as u64;
                out.push((pc, pc + 4, CallKind::Direct(t | 1)));
            } else if cond != 15 && w >> 24 & 15 == 0b1011 {
                out.push((pc, pc + 4, CallKind::Direct(t)));
            } else if cond == 14 && w >> 24 & 15 == 0b1010 {
                out.push((pc, pc + 4, CallKind::Jump(t)));
                last_jump = Some(t);
            } else if w & 0x0fff_fff0 == 0x012f_ff30 {
                // blx register
                out.push((pc, pc + 4, CallKind::Other));
            }
            // (What follows reads better as Thumb: another function, in the
            // other state.)
            if pools
                && ends
                && !table
                && furthest < pc + 4
                && last_jump.is_none_or(|j| j != pc + 4)
                && !literals.contains(&(pc + 4))
                && !arm_like(&bytes[off..])
            {
                break;
            }
        }
        return;
    }
    while off + 2 <= bytes.len() {
        let pc = start + off as u64;
        if pools && literals.contains(&pc) {
            let e = pool_end(pc, &literals);
            let rest = bytes.get((e - start) as usize..).unwrap_or(&[]);
            if last_jump != Some(e) && (rest.is_empty() || arm_like(rest)) {
                // (A branch before it goes past it: as ARM's above.)
                if let Some(&j) = ahead.range(e..).next()
                    && !crate::switches::on("KIRE_ARM_POOL_JUMP_OFF")
                {
                    off = (j - start) as usize;
                    continue;
                }
                break;
            }
            off = (e - start) as usize;
            continue;
        }
        let h1 = u16::from_le_bytes([bytes[off], bytes[off + 1]]) as u32;
        let wide = matches!(h1 >> 11, 0b11101..=0b11111);
        let len = if wide { 4 } else { 2 };
        if in_data(pc) {
            off += 2;
            continue;
        }
        if wide && off + 4 > bytes.len() {
            break;
        }
        off += len;
        let next = pc + len as u64;
        last_jump = None;
        let end = start + bytes.len() as u64;
        let inside = |t: u64| t > pc && t < end;
        let mut ends = false;
        if !wide {
            if h1 >> 12 == 0b1101 && h1 >> 8 & 15 < 14 {
                // b<cond>.n
                let t = (pc as i64 + 4 + sext(h1 & 0xff, 8) * 2) as u64;
                if inside(t) {
                    furthest = furthest.max(t);
                    ahead.insert(t);
                }
            } else if h1 & 0xf500 == 0xb100 {
                // cbz/cbnz
                let t = pc + 4 + (((h1 >> 9 & 1) << 6 | (h1 >> 3 & 0x1f) << 1) as u64);
                if inside(t) {
                    furthest = furthest.max(t);
                    ahead.insert(t);
                }
            }
            ends = h1 == 0x4770 || h1 & 0xff00 == 0xbd00 || h1 >> 11 == 0b11100;
            // (`mov pc, rN`, `add pc, rN`, `bx rN` but lr: a table, a
            // computed goto, or a return by register.)
            if h1 & 0xff87 == 0x4687 || h1 & 0xff87 == 0x4487 || (h1 & 0xff87 == 0x4700 && h1 != 0x4770) {
                table = true;
            }
        }
        // (Thumb's pc in a literal address: the instruction's + 4, word
        // aligned.)
        let lit_base = (pc + 4) & !3;
        if !wide && h1 & 0xff78 == 0x4478 {
            // add rDN, pc: the word loaded into rDN, plus the pc (+ 4).
            let rd = ((h1 & 7) | (h1 >> 4 & 8)) as usize;
            if pc_adds
                && let Some((at, v)) = loaded[rd]
                && pc - at <= 16
            {
                out.push((pc, next, CallKind::Ref((v as u64 + pc + 4) & 0xffff_ffff, true)));
            }
            loaded[rd] = None;
        } else if !wide && h1 >> 11 == 0b01001 {
            // ldr rN, [pc, #imm8*4]
            let a = lit_base + (h1 & 0xff) as u64 * 4;
            literals.insert(a);
            loaded[(h1 >> 8 & 7) as usize] = word_at(a).map(|v| (pc, v));
        } else if !wide {
            // (Another write to the register the load set: the registers
            // the instruction writes. Before change 432 the one in bits
            // 0-2, whatever the instruction: `push {r4, lr}` and `movs
            // r1, #0` between `ldr r0, [pc, #N]` and `add r0, pc` lost
            // Lua's `l_alloc`.)
            if crate::switches::on("KIRE_THUMB_WRITES_OFF") {
                loaded[(h1 & 7) as usize] = None;
            } else {
                let m = thumb16_writes(h1);
                for (r, l) in loaded.iter_mut().enumerate() {
                    if m >> r & 1 == 1 {
                        *l = None;
                    }
                }
            }
        }
        if wide {
            let h2 = u16::from_le_bytes([bytes[off - 2], bytes[off - 1]]) as u32;
            // tbb/tbh: a table after it, its cases inside; on after it
            // (`KIRE_THUMB_TABLES_OFF`: the table decoded as code, its
            // extent not known, as before change 543).
            if h1 & 0xfff0 == 0xe8d0 && h2 & 0xffe0 == 0xf000 {
                if h1 & 15 == 15
                    && !crate::switches::on("KIRE_THUMB_TABLES_OFF")
                    && let Some((ts, first)) = thumb_table(bytes, start, pc, h2 & 0x10 != 0)
                {
                    for t in ts {
                        if inside(t) {
                            furthest = furthest.max(t);
                            ahead.insert(t);
                        }
                    }
                    off = (first - start) as usize;
                    continue;
                }
                table = true;
            }
            // pop.w {.., pc}; ldr pc, [sp], #4
            if (h1 == 0xe8bd && h2 & 0x8000 != 0) || (h1 == 0xf85d && h2 == 0xfb04) {
                ends = true;
            }
            // b<cond>.w (T3): inside, on past here.
            if h1 >> 11 == 0b11110 && h2 & 0xd000 == 0x8000 && h1 >> 6 & 15 < 14 {
                let sb = h1 >> 10 & 1;
                let imm = sext(sb << 20 | (h2 >> 11 & 1) << 19 | (h2 >> 13 & 1) << 18 | (h1 & 0x3f) << 12 | (h2 & 0x7ff) << 1, 21);
                let t = (pc as i64 + 4 + imm) as u64;
                if inside(t) {
                    furthest = furthest.max(t);
                    ahead.insert(t);
                }
            }
            if h1 >> 11 == 0b11110 && h2 & 0xd000 == 0x9000 {
                ends = true;
            }
            if h1 & 0xff7f == 0xf85f {
                // ldr.w rN, [pc, #+-imm12]
                let k = (h2 & 0xfff) as i64;
                let a = lit_base as i64 + if h1 >> 7 & 1 == 1 { k } else { -k };
                literals.insert(a as u64);
                loaded[(h2 >> 12 & 15) as usize] = word_at(a as u64).map(|v| (pc, v));
            } else if h1 & 0xff3f == 0xed1f && h2 & 0x0e00 == 0x0a00 {
                // vldr dN/sN, [pc, #+-imm8*4]
                let k = ((h2 & 0xff) * 4) as i64;
                let a = (lit_base as i64 + if h1 >> 7 & 1 == 1 { k } else { -k }) as u64;
                literals.insert(a);
                if h2 >> 8 & 1 == 1 {
                    literals.insert(a + 4);
                }
            }
            if h1 >> 11 != 0b11110 || h2 & 0x8000 == 0 {
                continue;
            }
            let sb = h1 >> 10 & 1;
            let j1 = h2 >> 13 & 1;
            let j2 = h2 >> 11 & 1;
            let i1 = !(j1 ^ sb) & 1;
            let i2 = !(j2 ^ sb) & 1;
            let imm = sext(sb << 24 | i1 << 23 | i2 << 22 | (h1 & 0x3ff) << 12 | (h2 & 0x7ff) << 1, 25);
            let t = (pc as i64 + 4 + imm) as u64;
            match h2 >> 12 & 5 {
                // bl: Thumb.
                0b101 => out.push((pc, next, CallKind::Direct(t | 1))),
                // blx: ARM, word-aligned.
                0b100 => out.push((pc, next, CallKind::Direct(t & !3))),
                // b.w (T4).
                0b001 => {
                    out.push((pc, next, CallKind::Jump(t | 1)));
                    last_jump = Some(t);
                    if inside(t) {
                        furthest = furthest.max(t);
                        ahead.insert(t);
                    }
                }
                _ => {}
            }
        } else if h1 & 0xff87 == 0x4780 {
            // blx register
            out.push((pc, next, CallKind::Other));
        } else if h1 >> 11 == 0b11100 {
            // b.n
            let t = (pc as i64 + 4 + sext(h1 & 0x7ff, 11) * 2) as u64;
            out.push((pc, next, CallKind::Jump(t | 1)));
            last_jump = Some(t);
            if inside(t) {
                furthest = furthest.max(t);
                ahead.insert(t);
            }
        }
        // (What follows reads better as ARM code: another function, in
        // the other state. Unless a literal pool follows that a branch
        // jumps over, after padding to a word.)
        let p = (next + 3) & !3;
        // (Or whatever follows: the function ends at a return or jump with
        // nothing branched to past it, as the measure of other machines'
        // does; what follows is another function, found as one, not
        // decoded as this one's: a stripped Thumb SQLite's
        // `compileoptionusedFunc` decoded on into libgcc's ARM code, whose
        // bytes as Thumb made a `b.w` into `sqlite3ExprCodeTarget`, cut
        // in 37 pieces. Change 625, `KIRE_ARM_END_AT_RETURN_OFF`.)
        let other_state = arm_like(bytes.get((p - start) as usize..).unwrap_or(&[]))
            || (end_at_return && thumb_end_follows(bytes, start, p));
        // (Or a jump to the very next instruction where a function plainly
        // starts, `push {.., lr}`: a tail call to the function after,
        // `__aeabi_ldivmod`'s to `__aeabi_ldiv0` in libgcc. Change 626,
        // `KIRE_ARM_TAIL_TO_NEXT_OFF`.)
        let tail_to_next = end_at_return
            && furthest == next
            && !ahead.contains(&next)
            && !crate::switches::on("KIRE_ARM_TAIL_TO_NEXT_OFF")
            && bytes.get((next - start) as usize..).is_some_and(|r| {
                r.len() >= 4 && {
                    let a = u16::from_le_bytes([r[0], r[1]]);
                    let b = u16::from_le_bytes([r[2], r[3]]);
                    a & 0xff00 == 0xb500 || (a == 0xe92d && b & 0x4000 != 0)
                }
            });
        if pools
            && ends
            && !table
            && (furthest < next || tail_to_next)
            && (last_jump.is_none_or(|j| j != next) || tail_to_next)
            && !literals.contains(&next)
            && !literals.contains(&p)
            && other_state
        {
            break;
        }
    }
}

/// Thumb: where the `b.w` (T4) at `a` goes, if that is what is there.
fn thumb_b_w_at(sec: &Section, a: u64) -> Option<u64> {
    let o = a.checked_sub(sec.vma)? as usize;
    let b = sec.data.get(o..o + 4)?;
    let h1 = u16::from_le_bytes([b[0], b[1]]) as u32;
    let h2 = u16::from_le_bytes([b[2], b[3]]) as u32;
    if h1 >> 11 != 0b11110 || h2 & 0xd000 != 0x9000 {
        return None;
    }
    let sext = |v: u32, bits: u32| -> i64 { ((v as i64) << (64 - bits)) >> (64 - bits) };
    let sb = h1 >> 10 & 1;
    let i1 = !((h2 >> 13 & 1) ^ sb) & 1;
    let i2 = !((h2 >> 11 & 1) ^ sb) & 1;
    let imm = sext(sb << 24 | i1 << 23 | i2 << 22 | (h1 & 0x3ff) << 12 | (h2 & 0x7ff) << 1, 25);
    Some((a as i64 + 4 + imm) as u64)
}

/// Thumb: after a function's end at `p`, does another function plainly
/// follow? Padding (`nop`s, zeros) then a push of `lr` or a function's
/// usual first instructions are not needed: anything that isn't a
/// literal pool word the function loads counts, since the caller only
/// asks when nothing branches past the end. (Change 625.)
fn thumb_end_follows(bytes: &[u8], start: u64, p: u64) -> bool {
    let Some(rest) = p.checked_sub(start).and_then(|o| bytes.get(o as usize..)) else {
        return false;
    };
    !rest.is_empty()
}

/// Is an ELF file's code itself relocated as it is loaded (`DT_TEXTREL`, or
/// `DF_TEXTREL` in `DT_FLAGS`): addresses as numbers in its instructions?
pub(crate) fn text_relocated(obj: &Obj) -> bool {
    let Some(d) = obj.sections.iter().find(|s| s.name == ".dynamic") else { return false };
    d.data.as_chunks::<8>().0.iter().any(|&[a, b, c, d, v, ..]| match u32::from_le_bytes([a, b, c, d]) {
        22 => true,
        30 => v & 4 != 0,
        _ => false,
    })
}

/// 32-bit ARM: where the function at `start` ends (its code, and with
/// the literal pool after it): its first return (`bx lr`, `pop {.., pc}`) or
/// unconditional branch with no branch inside it going further, then the
/// words its code loads that follow. None where it can't be told (a jump
/// table, a computed goto, an instruction that isn't one, no end before
/// the bytes run out). (`sweep_gaps_arm`.)
#[cfg(test)]
fn arm_end(bytes: &[u8], start: u64, thumb: bool) -> Option<(u64, u64)> {
    arm_end_by(bytes, start, thumb).map(|(c, e, _)| (c, e))
}

/// `arm_end`, and where the jump it ends with goes (none: a return, or a
/// call that doesn't return).
fn arm_end_by(bytes: &[u8], start: u64, thumb: bool) -> Option<(u64, u64, Option<u64>)> {
    let sext = |v: u32, bits: u32| -> i64 { ((v as i64) << (64 - bits)) >> (64 - bits) };
    let end = start + bytes.len() as u64;
    let mut literals: BTreeSet<u64> = BTreeSet::new();
    let mut furthest = start;
    // (Where conditional branches go: not a tail call's target.)
    let mut conds: BTreeSet<u64> = BTreeSet::new();
    let mut off = 0usize;
    // (The last instruction a call, perhaps one that doesn't return, then
    // `nop`s: padding or a pool may come next, the function ended.)
    let mut after_call = false;
    let mut it_left = 0u32;
    let mut jump_to: Option<u64> = None;
    // (After the end: padding, `nop`s and zeros, and the literal pool, in
    // any order.)
    let half = |a: u64| -> Option<u32> {
        let o = a.checked_sub(start)? as usize;
        bytes.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as u32)
    };
    let finish = |e: u64, literals: &BTreeSet<u64>| -> u64 {
        let mut e = e;
        loop {
            let w = (e + 3) & !3;
            if literals.contains(&w) && w + 4 <= end {
                e = w + 4;
            } else if matches!(half(e), Some(0 | 0xbf00 | 0x46c0)) && (thumb || half(e + 2) == Some(0)) {
                e += 2;
            } else if (half(e) == Some(0xf3af) && half(e + 2) == Some(0x8000))
                || (!thumb && half(e) == Some(0xf000) && half(e + 2) == Some(0xe320))
            {
                e += 4;
            } else {
                break;
            }
        }
        e
    };
    if !thumb {
        while off + 4 <= bytes.len() {
            let pc = start + off as u64;
            // A pool in the middle, a branch going past it: on after it.
            if literals.contains(&pc) {
                // (Run into, nothing branching past: the function ended
                // before it, after a call that doesn't return.)
                if furthest <= pc {
                    return (after_call && pc > start).then(|| (pc, finish(pc, &literals), None));
                }
                while literals.contains(&(start + off as u64)) && off + 4 <= bytes.len() {
                    off += 4;
                }
                continue;
            }
            let w = u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]);
            off += 4;
            let cond = w >> 28;
            if (w == 0 || w == 0xe320_f000 || w == 0xe1a0_0000) && furthest <= pc && pc > start && after_call {
                return Some((pc, finish(pc, &literals), None));
            }
            after_call = cond != 15 && w >> 24 & 15 == 0b1011 || cond == 15 && w >> 25 & 7 == 0b101;
            if w == 0 || cond == 15 && w >> 25 & 7 != 0b101 {
                return None;
            }
            let t = (pc as i64 + 8 + sext(w & 0x00ff_ffff, 24) * 4) as u64;
            if w >> 24 & 15 == 0b1010 && cond != 14 && t > pc && t < end {
                furthest = furthest.max(t);
            }
            // (gcc's switch in ARM mode: `cmp rX, #N; addls pc, pc, rX, lsl
            // #2`, then `b default` and N + 1 `b case`: the cases are where
            // the table's branches go; on after the table. SQLite's
            // `sqlite3_bind_value`, which took in the twenty functions
            // after it in a stripped ARM-mode build. Change 576,
            // `KIRE_ARM_ADD_PC_TABLES_OFF`.)
            if w & 0x0fff_fff0 == 0x008f_f100
                && cond == 9
                && off >= 8
                && !crate::switches::on("KIRE_ARM_ADD_PC_TABLES_OFF")
            {
                let p = off - 8;
                let c = u32::from_le_bytes([bytes[p], bytes[p + 1], bytes[p + 2], bytes[p + 3]]);
                let reg = w & 15;
                // `cmp rX, #imm` (no rotation).
                if c & 0xfff0_ff00 == 0xe350_0000 && (c >> 16) & 15 == reg {
                    let n = (c & 0xff) as usize + 2;
                    let words: Vec<u32> = (0..n)
                        .map_while(|i| {
                            let o = off + 4 * i;
                            bytes.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
                        })
                        .collect();
                    if words.len() == n && words.iter().all(|x| x >> 24 == 0xea) {
                        for (i, x) in words.iter().enumerate() {
                            let at = start + (off + 4 * i) as u64;
                            let t = (at as i64 + 8 + sext(x & 0x00ff_ffff, 24) * 4) as u64;
                            if t > at && t < end {
                                furthest = furthest.max(t);
                            }
                        }
                        off += 4 * n;
                        continue;
                    }
                }
            }
            // Tables and computed gotos: the extent isn't known.
            if w >> 12 & 15 == 15 && (w & 0x0e5f_0000 == 0x061f_0000 || w & 0x0fff_0000 == 0x008f_0000)
                || (w & 0x0fff_fff0 == 0x012f_ff10 && w & 15 != 14)
                || (w & 0x0fff_fff0 == 0x01a0_f000 && w & 15 != 14)
            {
                return None;
            }
            if w & 0x0f7f_0000 == 0x051f_0000 {
                let k = (w & 0xfff) as i64;
                literals.insert((pc as i64 + 8 + if w >> 23 & 1 == 1 { k } else { -k }) as u64);
            } else if w & 0x0f3f_0e00 == 0x0d1f_0a00 {
                // vldr dN/sN, [pc, #+-imm8*4]: a double's two words.
                let k = ((w & 0xff) * 4) as i64;
                let a = (pc as i64 + 8 + if w >> 23 & 1 == 1 { k } else { -k }) as u64;
                literals.insert(a);
                if w >> 8 & 1 == 1 {
                    literals.insert(a + 4);
                }
            }
            let jump = cond == 14 && w >> 24 & 15 == 0b1010;
            if jump && t > pc && t < end {
                furthest = furthest.max(t);
            }
            let ends = cond == 14
                && (w & 0x0fff_ffff == 0x012f_ff1e
                    || w & 0x0fff_8000 == 0x08bd_8000
                    || w & 0x0fff_ffff == 0x049d_f004
                    || w & 0x0fff_ffff == 0x01a0_f00e
                    || jump);
            if ends && furthest < pc + 4 {
                return Some((pc + 4, finish(pc + 4, &literals), jump.then_some(t)));
            }
        }
        return None;
    }
    while off + 2 <= bytes.len() {
        let pc = start + off as u64;
        let pool = if literals.contains(&pc) {
            Some(pc)
        } else if pc % 4 == 2 && literals.contains(&(pc + 2)) && matches!(half(pc), Some(0 | 0xbf00)) {
            Some(pc + 2)
        } else {
            None
        };
        if let Some(p) = pool {
            if furthest <= pc {
                return (after_call && pc > start).then(|| (pc, finish(pc, &literals), None));
            }
            let mut e = p;
            while literals.contains(&e) && e + 4 <= end {
                e += 4;
            }
            off = (e - start) as usize;
            continue;
        }
        let h1 = u16::from_le_bytes([bytes[off], bytes[off + 1]]) as u32;
        let wide = matches!(h1 >> 11, 0b11101..=0b11111);
        // Padding where nothing branches past it: the end (after a call
        // that doesn't return, `bl __stack_chk_fail`).
        let nop = (h1 == 0xf3af && half(pc + 2) == Some(0x8000)) || h1 == 0xbf00;
        if (h1 == 0 || nop) && furthest <= pc && pc > start && after_call {
            return Some((pc, finish(pc, &literals), None));
        }
        // (bl, blx: a call; a `nop` keeps what came before.)
        if !nop {
            after_call = wide && h1 >> 11 == 0b11110 && half(pc + 2).is_some_and(|h2| h2 & 0xc000 == 0xc000);
        }
        if h1 == 0 || h1 == 0xffff || (wide && off + 4 > bytes.len()) {
            return None;
        }
        off += if wide { 4 } else { 2 };
        let next = start + off as u64;
        let mut ends = false;
        // Inside an `it` block: conditional, no end (`itt eq; moveq r1, #0;
        // bxeq lr`, libgcc's `__aeabi_ui2d`).
        let in_it = it_left > 0;
        it_left = it_left.saturating_sub(1);
        if !wide && h1 & 0xff00 == 0xbf00 && h1 & 15 != 0 {
            it_left = 4 - (h1 & 15).trailing_zeros();
        }
        let mut to = |t: u64| {
            if t > pc && t < end {
                furthest = furthest.max(t);
            }
        };
        if !wide {
            if h1 >> 12 == 0b1101 && h1 >> 8 & 15 < 14 {
                let t = (pc as i64 + 4 + sext(h1 & 0xff, 8) * 2) as u64;
                conds.insert(t);
                to(t);
            } else if h1 & 0xf500 == 0xb100 {
                let t = pc + 4 + (((h1 >> 9 & 1) << 6 | (h1 >> 3 & 0x1f) << 1) as u64);
                conds.insert(t);
                to(t);
            } else if h1 >> 11 == 0b11100 {
                let t = (pc as i64 + 4 + sext(h1 & 0x7ff, 11) * 2) as u64;
                to(t);
                jump_to = Some(t);
                ends = true;
            } else if h1 >> 11 == 0b01001 {
                literals.insert(((pc + 4) & !3) + (h1 & 0xff) as u64 * 4);
            }
            if h1 & 0xff87 == 0x4687 || h1 & 0xff87 == 0x4487 || (h1 & 0xff87 == 0x4700 && h1 != 0x4770) {
                return None;
            }
            if h1 == 0x4770 || h1 & 0xff00 == 0xbd00 {
                ends = true;
                jump_to = None;
            }
        } else {
            let h2 = u16::from_le_bytes([bytes[off - 2], bytes[off - 1]]) as u32;
            if h1 & 0xfff0 == 0xe8d0 && h2 & 0xffe0 == 0xf000 {
                // (Read, when it can be: its cases inside, on after it.)
                let (ts, first) = (h1 & 15 == 15 && !crate::switches::on("KIRE_THUMB_TABLES_OFF"))
                    .then(|| thumb_table(bytes, start, pc, h2 & 0x10 != 0))
                    .flatten()?;
                for t in ts {
                    if t > pc && t < end {
                        furthest = furthest.max(t);
                    }
                }
                off = (first - start) as usize;
                continue;
            }
            if (h1 == 0xe8bd && h2 & 0x8000 != 0) || (h1 == 0xf85d && h2 == 0xfb04) {
                ends = true;
                jump_to = None;
            }
            if h1 >> 11 == 0b11110 && h2 & 0xd000 == 0x8000 && h1 >> 6 & 15 < 14 {
                let sb = h1 >> 10 & 1;
                let imm = sext(sb << 20 | (h2 >> 11 & 1) << 19 | (h2 >> 13 & 1) << 18 | (h1 & 0x3f) << 12 | (h2 & 0x7ff) << 1, 21);
                let t = (pc as i64 + 4 + imm) as u64;
                conds.insert(t);
                to(t);
            }
            if h1 >> 11 == 0b11110 && h2 & 0xd000 == 0x9000 {
                let sb = h1 >> 10 & 1;
                let i1 = !((h2 >> 13 & 1) ^ sb) & 1;
                let i2 = !((h2 >> 11 & 1) ^ sb) & 1;
                let imm = sext(sb << 24 | i1 << 23 | i2 << 22 | (h1 & 0x3ff) << 12 | (h2 & 0x7ff) << 1, 25);
                let t = (pc as i64 + 4 + imm) as u64;
                to(t);
                jump_to = Some(t);
                ends = true;
            }
            if h1 & 0xff7f == 0xf85f {
                let k = (h2 & 0xfff) as i64;
                literals.insert((((pc + 4) & !3) as i64 + if h1 >> 7 & 1 == 1 { k } else { -k }) as u64);
            } else if h1 & 0xff3f == 0xed1f && h2 & 0x0e00 == 0x0a00 {
                // vldr dN/sN, [pc, #+-imm8*4]
                let k = ((h2 & 0xff) * 4) as i64;
                let a = (((pc + 4) & !3) as i64 + if h1 >> 7 & 1 == 1 { k } else { -k }) as u64;
                literals.insert(a);
                if h2 >> 8 & 1 == 1 {
                    literals.insert(a + 4);
                }
            }
        }
        // (Or only a jump to the very next instruction, where a function
        // plainly starts with `push {.., lr}`: a tail call to it,
        // `__aeabi_ldivmod`'s `b.w __aeabi_ldiv0`. Change 626,
        // `KIRE_ARM_TAIL_TO_NEXT_OFF`.)
        let tail_to_next = furthest == next
            && !conds.contains(&next)
            && !crate::switches::on("KIRE_ARM_TAIL_TO_NEXT_OFF")
            && half(next).is_some_and(|a| {
                a & 0xff00 == 0xb500 || (a == 0xe92d && half(next + 2).is_some_and(|b| b & 0x4000 != 0))
            });
        if ends && !in_it && (furthest < next || tail_to_next) {
            return Some((next, finish(next, &literals), jump_to));
        }
    }
    None
}

/// Thumb `tbb`/`tbh` at `pc`: its table's targets and where the table
/// ends (the first target: the cases follow the table), from the bytes of
/// the function starting at `start`. None where it can't be read. (Before
/// change 543 the table was decoded as instructions, and the cases'
/// jumps back to the code after the `switch` taken as calls to other
/// functions: SQLite's `sqlite3ExprCodeTarget` in thirty pieces.)
fn thumb_table(bytes: &[u8], start: u64, pc: u64, half: bool) -> Option<(Vec<u64>, u64)> {
    let base = pc + 4;
    let size = if half { 2 } else { 1 };
    let mut first = u64::MAX;
    let mut out = Vec::new();
    let mut i = 0u64;
    while base + i * size < first && i < 4096 {
        let o = (base + i * size).checked_sub(start)? as usize;
        let e = if half {
            u16::from_le_bytes([*bytes.get(o)?, *bytes.get(o + 1)?]) as u64
        } else {
            *bytes.get(o)? as u64
        };
        let t = base + 2 * e;
        if t <= base + i * size {
            return None;
        }
        first = first.min(t);
        out.push(t);
        i += 1;
    }
    (!out.is_empty() && first.checked_sub(start)? as usize <= bytes.len()).then_some((out, first))
}

/// Code that looks like ARM state's: most of its first words have the
/// condition "always" (0xe) in their top four bits, as compiled ARM code's
/// do (Thumb's halfwords seldom line up so).
/// The registers a 16-bit Thumb instruction writes (a mask, bit n rN),
/// for the common encodings; the others (branches, stores, compares,
/// `it`, hints) none. An encoding not told apart: the register in bits
/// 0-2.
pub(crate) fn thumb16_writes(h: u32) -> u32 {
    let lo = 1u32 << (h & 7);
    let r8 = 1u32 << (h >> 8 & 7);
    match h >> 11 {
        // Shifts by an immediate, add/sub of a register or imm3.
        0b00000..=0b00011 => lo,
        // movs/adds/subs rd, #imm8 (not cmp).
        0b00100 | 0b00110 | 0b00111 => r8,
        0b00101 => 0,
        // Data processing: tst (0x42), cmp, cmn (0x428/0x42c) write none.
        0b01000 if h >> 10 & 1 == 0 => match h >> 6 & 15 {
            8 | 10 | 11 => 0,
            _ => lo,
        },
        // add/mov with high registers (cmp, bx, blx write none but lr).
        0b01000 => match h >> 8 & 3 {
            0 | 2 => 1 << ((h & 7) | (h >> 4 & 8)),
            3 if h >> 7 & 1 == 1 => 1 << 14,
            _ => 0,
        },
        // ldr literal: set apart, as the load it is.
        0b01001 => r8,
        // Load/store with a register offset: loads write rt.
        0b01010 | 0b01011 => {
            if h >> 9 & 7 >= 3 {
                lo
            } else {
                0
            }
        }
        // Load/store with an immediate offset: bit 11 a load.
        0b01100..=0b10001 => {
            if h >> 11 & 1 == 1 {
                lo
            } else {
                0
            }
        }
        // sp-relative: ldr rt, [sp, #imm] (bit 11).
        0b10010 => 0,
        0b10011 => r8,
        // adr, add rd, sp, #imm.
        0b10100 | 0b10101 => r8,
        // Miscellaneous: pop writes its list (and pc), extends and rev
        // write rd; push, sub sp, cbz, it, hints none.
        0b10110 | 0b10111 => {
            if h & 0xfe00 == 0xbc00 {
                h & 0xff | (h >> 8 & 1) << 15
            } else if h & 0xff00 == 0xb200 || h & 0xff00 == 0xba00 {
                lo
            } else {
                0
            }
        }
        // ldm writes its list; stm none.
        0b11000 => 0,
        0b11001 => h & 0xff,
        // Conditional branches, svc, b.
        0b11010..=0b11100 => 0,
        _ => lo,
    }
}

fn arm_like(code: &[u8]) -> bool {
    let words: Vec<u32> = code.as_chunks::<4>().0.iter().take(8).map(|c| u32::from_le_bytes(*c)).collect();
    !words.is_empty() && words.iter().filter(|w| *w >> 28 == 0xe).count() * 4 >= words.len() * 3
}

/// If the code at `addr` is a jump through a pointer in memory, the
/// pointer's address and the length of the thunk.
fn jump_through_slot(obj: &Obj, bytes: &[u8], addr: u64) -> Option<(u64, u64)> {
    match obj.arch {
        Arch::X86 | Arch::X86_64 => {
            use iced_x86::{
                Code, Decoder, DecoderOptions, FlowControl, Instruction, OpKind, Register,
            };
            let bitness = if obj.arch == Arch::X86_64 { 64 } else { 32 };
            let mut dec = Decoder::with_ip(bitness, bytes, addr, DecoderOptions::NONE);
            let mut ins = Instruction::default();
            dec.decode_out(&mut ins);
            if matches!(ins.code(), Code::Endbr64 | Code::Endbr32) {
                dec.decode_out(&mut ins);
            }
            if ins.flow_control() != FlowControl::IndirectBranch || ins.op0_kind() != OpKind::Memory
            {
                return None;
            }
            let slot = if ins.is_ip_rel_memory_operand() {
                ins.ip_rel_memory_address()
            } else if ins.memory_base() == Register::None && ins.memory_index() == Register::None {
                ins.memory_displacement64()
            } else {
                return None;
            };
            Some((slot, ins.next_ip() - addr))
        }
        Arch::Aarch64 => {
            // adrp x16, page; ldr x16, [x16, #off]; br x16
            if bytes.len() < 12 {
                return None;
            }
            let w = |i: usize| u32::from_le_bytes(bytes[i * 4..i * 4 + 4].try_into().unwrap());
            let (w0, w1, w2) = (w(0), w(1), w(2));
            if w0 & 0x9f00_0000 != 0x9000_0000 || w1 & 0xffc0_0000 != 0xf940_0000 {
                return None;
            }
            let rd = w0 & 0x1f;
            if (w1 >> 5) & 0x1f != rd
                || w2 & 0xffff_fc1f != 0xd61f_0000
                || (w2 >> 5) & 0x1f != (w1 & 0x1f)
            {
                return None;
            }
            let immlo = ((w0 >> 29) & 3) as i64;
            let immhi = ((w0 >> 5) & 0x7ffff) as i64;
            let mut imm = (immhi << 2) | immlo;
            if imm & (1 << 20) != 0 {
                imm -= 1 << 21;
            }
            let page = ((addr & !0xfff) as i64).wrapping_add(imm << 12) as u64;
            Some((page + ((w1 >> 10) & 0xfff) as u64 * 8, 12))
        }
        Arch::RiscV32 | Arch::RiscV64 => {
            if bytes.len() < 12 {
                return None;
            }
            let w0 = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            let w1 = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
            let w2 = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
            if w0 & 0x7f != 0x17 || w1 & 0x7f != 0x03 || w2 & 0x7f != 0x67 {
                return None;
            }
            let rd = (w0 >> 7) & 0x1f;
            let funct3 = (w1 >> 12) & 7;
            if (funct3 != 2 && funct3 != 3)
                || ((w1 >> 15) & 0x1f) != rd
                || ((w2 >> 15) & 0x1f) != ((w1 >> 7) & 0x1f)
            {
                return None;
            }
            let hi = ((w0 & 0xffff_f000) as i32) as i64;
            let lo = ((w1 as i32) >> 20) as i64;
            let slot = addr.wrapping_add(hi as u64).wrapping_add(lo as u64);
            let slot = if obj.bits64 { slot } else { slot & 0xffff_ffff };
            Some((slot, 16))
        }
        Arch::Arm | Arch::Mips | Arch::Other => None,
    }
}

/// Where a function whose size the file doesn't give ends, by following
/// its code from the start: every branch inside `body` (which runs to the
/// next known function) is taken, and the function ends after the last
/// instruction reached. Gives up (`None`) when the code can't be followed
/// for sure: an indirect jump that may be a jump table, an undecodable
/// instruction, or code that runs on past the end. x86 and x86-64 only.
fn measure(body: &[u8], start: u64, arch: Arch) -> Option<usize> {
    use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register};
    let bitness = match arch {
        Arch::X86_64 => 64,
        Arch::X86 => 32,
        Arch::Aarch64 => return measure_arm64(body, start),
        _ => return None,
    };
    if body.is_empty() {
        return None;
    }
    let end = start + body.len() as u64;
    let mut seen = vec![false; body.len()];
    let mut work = vec![start];
    let mut last = start;
    let mut count = 0usize;
    let mut ins = Instruction::default();
    while let Some(mut ip) = work.pop() {
        let mut after_call = false;
        let mut prev: Option<Instruction> = None;
        loop {
            if ip >= end {
                // Running into the next function: after a call that doesn't
                // return, or code shared with it. Either way this one ends.
                if ip == end {
                    break;
                }
                return None;
            }
            let off = (ip - start) as usize;
            if seen[off] {
                break;
            }
            seen[off] = true;
            count += 1;
            if count > 500_000 {
                return None;
            }
            let mut dec = Decoder::with_ip(bitness, &body[off..], ip, DecoderOptions::NONE);
            dec.decode_out(&mut ins);
            if ins.is_invalid() {
                return None;
            }
            // After a call that doesn't return comes padding, and then
            // often a function nothing calls directly (only through a
            // pointer), which starts with endbr64.
            if after_call && ins.mnemonic() == Mnemonic::Nop {
                let mut next = Instruction::default();
                let mut d = Decoder::with_ip(bitness, &body[off..], ip, DecoderOptions::NONE);
                while d.can_decode() {
                    d.decode_out(&mut next);
                    if next.mnemonic() != Mnemonic::Nop {
                        break;
                    }
                }
                if matches!(next.mnemonic(), Mnemonic::Endbr64 | Mnemonic::Endbr32) {
                    break;
                }
            }
            after_call = matches!(
                ins.flow_control(),
                FlowControl::Call | FlowControl::IndirectCall
            );
            last = last.max(ins.next_ip());
            let inside = |t: u64| (start..end).contains(&t);
            match ins.flow_control() {
                FlowControl::Return | FlowControl::Exception => break,
                FlowControl::Interrupt if ins.mnemonic() == Mnemonic::Int3 => break,
                _ if ins.mnemonic() == Mnemonic::Hlt || ins.mnemonic() == Mnemonic::Ud2 => break,
                FlowControl::UnconditionalBranch => {
                    if ins.op0_kind() == OpKind::NearBranch64
                        || ins.op0_kind() == OpKind::NearBranch32
                        || ins.op0_kind() == OpKind::NearBranch16
                    {
                        let t = ins.near_branch_target();
                        if inside(t) {
                            work.push(t);
                        }
                    }
                    // Otherwise a tail call: this path ends.
                    break;
                }
                FlowControl::IndirectBranch => {
                    // `jmp [rip+slot]` and `jmp [abs]` are tail calls
                    // through a pointer; `jmp rax` or `jmp [rax*8+table]`
                    // may be a jump table to code further on.
                    let through_slot = ins.op0_kind() == OpKind::Memory
                        && (ins.memory_base() == Register::RIP
                            || (ins.memory_base() == Register::None
                                && ins.memory_index() == Register::None));
                    if through_slot {
                        break;
                    }
                    // (Or through a member: `mov eax, [eax+0x28]; jmp eax`,
                    // `jmp [eax+0x28]`, a method called last, SQLite's
                    // `memdbDlOpen` (MSVC x86): no index, so no table.
                    // Change 546, `KIRE_MEMBER_TAIL_CALLS_OFF`.)
                    let member = |i: &Instruction| {
                        i.memory_index() == Register::None
                            && i.memory_base() != Register::None
                            && i.memory_base() != Register::RIP
                    };
                    let via_member = if ins.op0_kind() == OpKind::Memory {
                        member(&ins)
                    } else {
                        ins.op0_kind() == OpKind::Register
                            && prev.as_ref().is_some_and(|p: &Instruction| {
                                p.mnemonic() == Mnemonic::Mov
                                    && p.op0_kind() == OpKind::Register
                                    && p.op0_register().full_register() == ins.op0_register().full_register()
                                    && p.op1_kind() == OpKind::Memory
                                    && member(p)
                            })
                    };
                    if via_member && !crate::switches::on("KIRE_MEMBER_TAIL_CALLS_OFF") {
                        break;
                    }
                    return None;
                }
                FlowControl::ConditionalBranch => {
                    let t = ins.near_branch_target();
                    if inside(t) {
                        work.push(t);
                    }
                }
                // (32-bit x86: a call into the function's own body, to no
                // function, is to a part of it run in its frame: MSVC's
                // `__finally` blocks after its `ret` (change 619), in its
                // size as in the PDB's. `KIRE_X86_FRAME_PARTS_OFF`.)
                FlowControl::Call
                    if bitness == 32
                        && ins.op0_kind() == OpKind::NearBranch32
                        && inside(ins.near_branch_target())
                        && ins.near_branch_target() > start
                        && !crate::switches::on("KIRE_X86_FRAME_PARTS_OFF") =>
                {
                    work.push(ins.near_branch_target());
                }
                _ => {}
            }
            prev = Some(ins);
            ip = ins.next_ip();
        }
    }
    // A call that doesn't return is followed by padding, which the walk
    // went on through.
    Some(trim_padding(&body[..(last - start) as usize], start, arch))
}

/// `measure` for AArch64: B, B.cond, CBZ/CBNZ and TBZ/TBNZ are followed,
/// RET and UDF end a path, and BR (perhaps a jump table) gives up.
/// `measure`, MIPS by its byte order.
fn measure_obj(obj: &Obj, body: &[u8], start: u64) -> Option<usize> {
    if obj.arch == Arch::Mips {
        let big = obj
            .file
            .as_ref()
            .is_some_and(|f| !object::Object::is_little_endian(f));
        if crate::switches::on("KIRE_MIPS_TABLES_IN_MEASURE_OFF") {
            return measure_mips(body, start, big);
        }
        let read = |a: u64| -> Option<u32> {
            let s = obj.sections.iter().find(|s| s.contents && a >= s.vma && a + 4 <= s.vma + s.data.len() as u64)?;
            let o = (a - s.vma) as usize;
            let b: [u8; 4] = s.data[o..o + 4].try_into().ok()?;
            Some(if big { u32::from_be_bytes(b) } else { u32::from_le_bytes(b) })
        };
        return measure_mips_with(body, start, big, Some(&read), Some(mips_got_calls(obj)));
    }
    measure(body, start, obj.arch)
}

/// 32-bit MIPS: the GOT's global entries by their offset from gp, each
/// with whether its function never returns, read once (change 895).
fn mips_got_calls<'a>(obj: &'a Obj) -> &'a HashMap<i64, bool> {
    obj.mips_got_calls.get_or_init(|| {
        if crate::switches::on("KIRE_MIPS_GOT_NAMES_IN_MEASURE_OFF") {
            return HashMap::new();
        }
        let Some(gp) = crate::decompile::mips::info(obj).and_then(|i| i.gp) else {
            return HashMap::new();
        };
        crate::decompile::mips::got_globals(obj)
            .into_iter()
            .map(|(a, n, _)| (a as i64 - gp as i64, crate::decompile::is_noreturn(&n)))
            .collect()
    })
}

/// 32-bit MIPS: the bytes a function takes from `start`, following its
/// branches (each with its delay slot) to its last `jr` or jump.
fn measure_mips(body: &[u8], start: u64, big: bool) -> Option<usize> {
    measure_mips_with(body, start, big, None, None)
}

/// A switch's absolute table before `jr rs` at word `i` (`lui rX, hi;
/// addiu rX, rX, lo; ...; addu; lw rs, 0(..); jr rs`, as non-PIC gcc
/// writes it): the table's address and its entries' bound (from a
/// `sltiu rC, rI, N` before, when there is one). Change 623.
/// MIPS: every case of the absolute switch tables in the code (see
/// `mips_abs_table`): the entries, as many as the bound says, or while
/// they point into code.
fn mips_case_targets(obj: &Obj) -> HashSet<u64> {
    let big = obj.file.as_ref().is_some_and(|f| !object::Object::is_little_endian(f));
    let read = |a: u64| -> Option<u32> {
        let s = obj.sections.iter().find(|s| s.contents && a >= s.vma && a + 4 <= s.vma + s.data.len() as u64)?;
        let o = (a - s.vma) as usize;
        let b: [u8; 4] = s.data[o..o + 4].try_into().ok()?;
        Some(if big { u32::from_be_bytes(b) } else { u32::from_le_bytes(b) })
    };
    let mut out = HashSet::new();
    for sec in obj.sections.iter().filter(|s| s.code && s.contents) {
        let words: Vec<u32> = sec
            .data
            .as_chunks::<4>()
            .0
            .iter()
            .map(|w| if big { u32::from_be_bytes(*w) } else { u32::from_le_bytes(*w) })
            .collect();
        let code = |t: u64| t >= sec.vma && t < sec.vma + sec.data.len() as u64 && t.is_multiple_of(4);
        for i in 0..words.len() {
            let w = words[i];
            if w & 0xfc1f_ffff != 0x0000_0008 || (w >> 21) & 31 == 31 {
                continue;
            }
            let Some((table, bound)) = mips_abs_table(&words, i) else {
                continue;
            };
            let jr = sec.vma + 4 * i as u64;
            let near = |t: u64| bound.is_some() || t.abs_diff(jr) < 0x10000;
            for k in 0..bound.unwrap_or(512).min(1024) as u64 {
                match read(table + 4 * k) {
                    Some(t) if code(t as u64) && near(t as u64) => {
                        out.insert(t as u64);
                    }
                    _ if bound.is_none() => break,
                    _ => {}
                }
            }
        }
    }
    out
}

fn mips_abs_table(words: &[u32], i: usize) -> Option<(u64, Option<u32>)> {
    let rs = (words[i] >> 21) & 31;
    let lo = i.saturating_sub(10);
    // `lw rs, 0(rb)`.
    let lw = (lo..i).rev().find(|&k| words[k] >> 26 == 0x23 && (words[k] >> 16) & 31 == rs)?;
    if words[lw] & 0xffff != 0 {
        return None;
    }
    // `addiu rX, rY, lo` and `lui rY, hi` before it.
    let mut table = None;
    for k in (lo..lw).rev() {
        let w = words[k];
        if w >> 26 == 0x09 {
            let ry = (w >> 21) & 31;
            let imm = (w & 0xffff) as i16 as i64;
            if let Some(h) = (lo.saturating_sub(4)..k).rev().find(|&j| words[j] >> 26 == 0x0f && (words[j] >> 16) & 31 == ry) {
                let hi = ((words[h] & 0xffff) as i64) << 16;
                table = Some((hi + imm) as u32 as u64);
                break;
            }
        }
    }
    // (Or the table's address in a register set further back, at the
    // function's start: `addu v0, s2, v0; lw v0, 0(v0); jr v0`, s2 made by
    // `lui; addiu` before the loop (MIPS Lua's `luaV_execute`). Change
    // 625.)
    let table = match table {
        Some(t) => t,
        None if !crate::switches::on("KIRE_MIPS_FAR_TABLE_BASE_OFF") => {
            let rb = (words[lw] >> 21) & 31;
            let addu = (lo..lw).rev().find(|&k| words[k] >> 26 == 0 && words[k] & 0x7ff == 0x21 && (words[k] >> 11) & 31 == rb)?;
            let (p, q) = ((words[addu] >> 21) & 31, (words[addu] >> 16) & 31);
            let far = i.saturating_sub(2048);
            let mut found = None;
            'regs: for r in [p, q] {
                // The last write of r before: `addiu r, rY, lo` after `lui rY, hi`.
                for k in (far..addu).rev() {
                    let w = words[k];
                    let writes_r = match w >> 26 {
                        0 => (w >> 11) & 31 == r && w & 0x3f != 0x08,
                        0x08..=0x0f | 0x20..=0x26 => (w >> 16) & 31 == r,
                        _ => false,
                    };
                    if !writes_r {
                        continue;
                    }
                    if w >> 26 == 0x09 {
                        let ry = (w >> 21) & 31;
                        let imm = (w & 0xffff) as i16 as i64;
                        if let Some(h) = (k.saturating_sub(8)..k).rev().find(|&j| words[j] >> 26 == 0x0f && (words[j] >> 16) & 31 == ry) {
                            found = Some(((((words[h] & 0xffff) as i64) << 16) as u64).wrapping_add(imm as u64));
                            break 'regs;
                        }
                    }
                    continue 'regs;
                }
            }
            found.map(|t| t & 0xffff_ffff)?
        }
        None => return None,
    };
    // The bound: `sltiu rC, rI, N` within 24 words before.
    let bound = (i.saturating_sub(24)..lw).rev().find(|&k| words[k] >> 26 == 0x0b).map(|k| words[k] & 0xffff);
    Some((table, bound))
}

fn measure_mips_with(
    body: &[u8],
    start: u64,
    big: bool,
    read: Option<&dyn Fn(u64) -> Option<u32>>,
    got: Option<&HashMap<i64, bool>>,
) -> Option<usize> {
    let words: Vec<u32> = body
        .as_chunks::<4>()
        .0
        .iter()
        .map(|w| {
            if big {
                u32::from_be_bytes(*w)
            } else {
                u32::from_le_bytes(*w)
            }
        })
        .collect();
    if words.is_empty() || !start.is_multiple_of(4) {
        return None;
    }
    let end = start + 4 * words.len() as u64;
    let mut seen = vec![false; words.len()];
    let mut work = vec![start];
    let mut last = start;
    while let Some(mut pc) = work.pop() {
        loop {
            if pc >= end {
                break;
            }
            let i = ((pc - start) / 4) as usize;
            if seen[i] {
                break;
            }
            seen[i] = true;
            last = last.max(pc + 4);
            let w = words[i];
            let op = w >> 26;
            let off = (w & 0xffff) as i16 as i64;
            let branch_t = (pc as i64 + 4 + off * 4) as u64;
            let jump_t = ((pc + 4) & !0x0fff_ffff) | ((w & 0x03ff_ffff) as u64) << 2;
            let inside = |t: u64| (start..end).contains(&t);
            // (The delay slot after a branch or jump belongs to it.)
            let with_slot = |last: &mut u64, seen: &mut Vec<bool>| {
                if i + 1 < seen.len() {
                    seen[i + 1] = true;
                    *last = (*last).max(pc + 8);
                }
            };
            let unconditional = op == 2
                || w & 0xffff_0000 == 0x1000_0000
                || w & 0xffff_0000 == 0x0401_0000
                || (op == 0 && w & 0x3f == 8);
            if unconditional {
                if op == 2 && inside(jump_t) {
                    work.push(jump_t);
                } else if op != 2 && op != 0 && inside(branch_t) {
                    work.push(branch_t);
                }
                // (`jr rs`, not `ra`: a switch through an absolute table,
                // its cases followed: MIPS Lua's `intarith` was 0x4c long,
                // its cases taken for 4 functions. Change 623,
                // `KIRE_MIPS_TABLES_IN_MEASURE_OFF`.)
                if op == 0
                    && (w >> 21) & 31 != 31
                    && let Some(read) = read
                    && let Some((table, bound)) = mips_abs_table(&words, i)
                {
                    let n = bound.unwrap_or(512).min(1024);
                    for k in 0..n as u64 {
                        match read(table + 4 * k) {
                            Some(t) if inside(t as u64) && t.is_multiple_of(4) => work.push(t as u64),
                            _ if bound.is_none() => break,
                            _ => {}
                        }
                    }
                }
                with_slot(&mut last, &mut seen);
                break;
            }
            let conditional =
                (op == 1 && !matches!(w >> 16 & 31, 8..=15 | 31) && w >> 16 & 31 != 17)
                    || matches!(op, 4..=7 | 20..=23)
                    || (op == 17 && w >> 21 & 31 == 8)
                    || (op == 18 && w >> 21 & 31 == 8);
            if conditional && inside(branch_t) {
                work.push(branch_t);
            }
            // `break`: nothing to run after.
            if op == 0 && w & 0x3f == 0x0d {
                break;
            }
            // (gcc's stack-protector failure, the block after the return:
            // `jr ra; <slot>; lw t9, x(gp); jalr t9; nop`, a call that
            // doesn't come back; what follows is the next function, zlib's
            // `compressBound_z` after `compress` in a stripped minigzip.
            // Change 564, `KIRE_MIPS_FAIL_CALL_GOES_ON`.)
            // (The GOT entry it calls through named, by gp: a call to a
            // function that never returns ends it, one that does goes on,
            // whatever the code around says. MIPS Lua's `luaB_next`,
            // `lua_next` after its first return, with no gp loaded back
            // (`li v0, 1; lw ra, ...` and its own return after it), had
            // still ended there. Change 895,
            // `KIRE_MIPS_GOT_NAMES_IN_MEASURE_OFF`.)
            let named = (w == 0x0320_f809 && i >= 1 && words[i - 1] >> 16 == 0x8f99)
                .then(|| got.and_then(|g| g.get(&((words[i - 1] & 0xffff) as i16 as i64)).copied()))
                .flatten();
            if named == Some(true) {
                with_slot(&mut last, &mut seen);
                break;
            }
            if named.is_none()
                && w == 0x0320_f809
                && i >= 3
                && (words[i - 3] == 0x03e0_0008
                    || (words[i - 3] >> 16 == 0x1000
                        && words[i - 3] & 0x8000 != 0
                        && !crate::switches::on("KIRE_MIPS_FAIL_AFTER_B_OFF")))
                && words[i - 1] >> 16 == 0x8f99
                && !crate::switches::on("KIRE_MIPS_FAIL_CALL_GOES_ON")
                // (Unless gp is loaded back from the stack right after
                // it, as after a call that comes back: MIPS Lua's `getF`,
                // `if (lf->n > 0) { ...; return; } if (feof(lf->f))`,
                // the `feof` call taken for the failure's, the function
                // 0x64 bytes of 0xb0. Change 893,
                // `KIRE_MIPS_GP_RELOAD_GOES_ON_OFF`.)
                && (crate::switches::on("KIRE_MIPS_GP_RELOAD_GOES_ON_OFF")
                    || !words.get(i + 2..(i + 4).min(words.len())).is_some_and(|w| w.iter().any(|w| w >> 16 == 0x8fbc)))
                // (Nor when ra is loaded back for a return in the three
                // words after it: `lua_next` called through a local GOT
                // entry in `luaB_next`, then `li v0, 1; lw ra, 28(sp)`;
                // no function starts so. Change 895,
                // `KIRE_MIPS_EPILOGUE_GOES_ON_OFF`.)
                && (crate::switches::on("KIRE_MIPS_EPILOGUE_GOES_ON_OFF")
                    || !words.get(i + 2..(i + 5).min(words.len())).is_some_and(|w| w.iter().any(|w| w >> 16 == 0x8fbf)))
            {
                with_slot(&mut last, &mut seen);
                break;
            }
            pc += 4;
        }
    }
    Some((last - start) as usize)
}

fn measure_arm64(body: &[u8], start: u64) -> Option<usize> {
    const NOP: u32 = 0xd503_201f;
    let words: Vec<u32> = body
        .as_chunks::<4>()
        .0
        .iter()
        .map(|w| u32::from_le_bytes([w[0], w[1], w[2], w[3]]))
        .collect();
    if words.is_empty() || !start.is_multiple_of(4) {
        return None;
    }
    let end = start + 4 * words.len() as u64;
    let sext = |v: u32, bits: u32| ((v << (32 - bits)) as i32 >> (32 - bits)) as i64;
    let mut seen = vec![false; words.len()];
    let mut work = vec![start];
    let mut last = start;
    while let Some(mut pc) = work.pop() {
        let mut after_call = false;
        loop {
            if pc >= end {
                break;
            }
            let i = ((pc - start) / 4) as usize;
            if seen[i] {
                break;
            }
            let w = words[i];
            // A call that doesn't return, padding, then a function that
            // starts with BTI or PACIASP.
            if after_call && w == NOP {
                let next = words[i..].iter().find(|&&x| x != NOP);
                if next.is_some_and(|&x| x & 0xffff_ff3f == 0xd503_241f || x == 0xd503_233f) {
                    break;
                }
            }
            seen[i] = true;
            last = last.max(pc + 4);
            let target = |off: i64| (pc as i64).wrapping_add(off * 4) as u64;
            let inside = |t: u64| (start..end).contains(&t);
            after_call = false;
            if w & 0xfc00_0000 == 0x1400_0000 {
                // B: a jump inside, or a tail call.
                let t = target(sext(w & 0x03ff_ffff, 26));
                if inside(t) {
                    work.push(t);
                }
                break;
            } else if w & 0xfc00_0000 == 0x9400_0000 || w & 0xffff_fc1f == 0xd63f_0000 {
                after_call = true; // BL, BLR
            } else if w & 0xff00_0010 == 0x5400_0000 || w & 0x7e00_0000 == 0x3400_0000 {
                // B.cond, CBZ, CBNZ
                let t = target(sext((w >> 5) & 0x7ffff, 19));
                if inside(t) {
                    work.push(t);
                }
            } else if w & 0x7e00_0000 == 0x3600_0000 {
                // TBZ, TBNZ
                let t = target(sext((w >> 5) & 0x3fff, 14));
                if inside(t) {
                    work.push(t);
                }
            } else if w & 0xffff_fc1f == 0xd65f_0000 || w == 0xd65f_0bff || w == 0xd65f_0fff {
                break; // RET, RETAA, RETAB
            } else if w & 0xffff_0000 == 0 {
                // UDF. (BRK isn't an end: Windows' __debugbreak continues.)
                break;
            } else if w & 0xffff_fc1f == 0xd61f_0000 {
                return None; // BR
            }
            pc += 4;
        }
    }
    Some(trim_padding(
        &body[..(last - start) as usize],
        start,
        Arch::Aarch64,
    ))
}

/// Length of `body` without trailing padding: int3, NOPs and zero bytes
/// (x86), NOP and zero words (AArch64).
fn trim_padding(body: &[u8], start: u64, arch: Arch) -> usize {
    let mut n = 0;
    match arch {
        Arch::X86 | Arch::X86_64 => {
            use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic};
            let bitness = if arch == Arch::X86_64 { 64 } else { 32 };
            let mut dec = Decoder::with_ip(bitness, body, start, DecoderOptions::NONE);
            let mut ins = Instruction::default();
            while dec.can_decode() {
                dec.decode_out(&mut ins);
                let off = (ins.ip() - start) as usize;
                let bytes = &body[off..off + ins.len()];
                // (Bytes that don't decode are padding only when each is:
                // the last of a switch's byte index table, `05`, before
                // `cc cc` read as a cut-off `add eax, imm32`, was trimmed
                // (MSVC Lua x86's `propagateall` a byte short). Change 619,
                // `KIRE_X86_INVALID_TAIL_PADDING`.)
                // (Its zeros too, when it runs to the end: a table's last
                // pointer, `ac ba 40 00`, cut off by the next function.)
                if ins.is_invalid() && !crate::switches::on("KIRE_X86_INVALID_TAIL_PADDING") {
                    if let Some(i) = bytes.iter().rposition(|&b| !matches!(b, 0xcc | 0x90 | 0)) {
                        let to_end = off + bytes.len() == body.len();
                        n = if to_end {
                            off + bytes.iter().rposition(|&b| !matches!(b, 0xcc | 0x90)).unwrap_or(i) + 1
                        } else {
                            off + i + 1
                        };
                    }
                    continue;
                }
                let padding = ins.is_invalid()
                    || matches!(ins.mnemonic(), Mnemonic::Nop | Mnemonic::Int3)
                    || bytes.iter().all(|&b| b == 0);
                if !padding {
                    n = off + ins.len();
                    // (A switch's table at the end read as an instruction
                    // running into the `int3`s after it, `00 cc` an `add
                    // ah, cl`: the table ends before them. MSVC x86 Lua's
                    // `lua_gc` a byte longer than its symbol, 45 like it.
                    // Not a jump's or call's own bytes. Change 891,
                    // `KIRE_X86_TABLE_TAIL_OFF`.)
                    if ins.flow_control() == iced_x86::FlowControl::Next
                        && off + ins.len() < body.len()
                        && body[off + ins.len()] == 0xcc
                        && bytes.len() > 1
                        && bytes[bytes.len() - 1] == 0xcc
                        && !crate::switches::on("KIRE_X86_TABLE_TAIL_OFF")
                    {
                        let cc = bytes.iter().rev().take_while(|&&b| b == 0xcc).count();
                        if cc < bytes.len() {
                            n = off + bytes.len() - cc;
                        }
                    }
                }
            }
        }
        Arch::RiscV32 | Arch::RiscV64 => {
            let mut off = 0usize;
            while off + 2 <= body.len() {
                let lo = u16::from_le_bytes([body[off], body[off + 1]]);
                if lo & 3 != 3 {
                    if lo != 0 && lo != 0x0001 {
                        n = off + 2;
                    }
                    off += 2;
                } else if off + 4 <= body.len() {
                    let w = u32::from_le_bytes([
                        body[off],
                        body[off + 1],
                        body[off + 2],
                        body[off + 3],
                    ]);
                    if w != 0x0000_0013 {
                        n = off + 4;
                    }
                    off += 4;
                } else {
                    break;
                }
            }
        }
        _ => {
            for (i, w) in body.as_chunks::<4>().0.iter().enumerate() {
                if *w != [0, 0, 0, 0] && *w != [0x1f, 0x20, 0x03, 0xd5] {
                    n = (i + 1) * 4;
                }
            }
        }
    }
    if n == 0 { body.len() } else { n }
}

/// Import slots (PE import address table, Mach-O symbol pointers, ELF GOT
/// entries of imports): address and imported name.
pub fn import_slots(obj: &Obj) -> Vec<(u64, Import)> {
    let Some(file) = obj.file.as_ref() else {
        return Vec::new();
    };
    let mut f = Finder::new(obj);
    match file {
        object::File::Pe32(p) => f.pe(p),
        object::File::Pe64(p) => f.pe(p),
        object::File::MachO32(m) => f.macho(m),
        object::File::MachO64(m) => f.macho(m),
        _ => {}
    }
    f.slots
        .into_iter()
        .filter_map(|(a, s)| match s {
            Slot::Import(i) => Some((a, i)),
            Slot::Local(_) => None,
        })
        .collect()
}

// ---------------------------------------------------------------------------
// `--functions`
// ---------------------------------------------------------------------------

/// Print the functions of `obj` as a table (`kire --functions`).
#[allow(clippy::too_many_arguments)]
pub fn dump(
    obj: &Obj,
    only: &[String],
    start: Option<u64>,
    stop: Option<u64>,
    demangle: bool,
    debug: Option<&(
        crate::debuginfo::Lookup,
        Option<crate::debuginfo::DebugInfo>,
    )>,
    matches: &HashMap<u64, Option<String>>,
    out: &mut String,
) {
    use std::fmt::Write as _;
    // (Lua chunks, WebAssembly modules, Python .pyc files, and Java classes have no `file`:
    // `find` lists their functions from their own formats.)
    if obj.file.is_none()
        && obj.lua().is_none()
        && obj.wasm().is_none()
        && obj.pyc().is_none()
        && obj.jvm().is_none()
        && obj.dex().is_none()
    {
        crate::util::warn(
            out,
            &if obj.format_name == "msdos" {
                format!(
                    "{}: no functions: a DOS program's 16-bit code isn't read",
                    obj.path
                )
            } else {
                format!("{}: no functions in raw binary input", obj.path)
            },
        );
        return;
    }
    if let Some((lookup, _)) = debug
        && lookup.wanted.is_some()
    {
        let _ = writeln!(out, "Debug file: {}", lookup.describe());
    }
    let lang = crate::langmeta::detect(obj);
    if !lang.is_empty() {
        let _ = writeln!(out, "Language: {}", lang.summary());
    }
    let found = find(obj, true, debug.and_then(|d| d.1.as_ref()));
    let (calls_out, calls_in) = found.call_counts();
    let shown: Vec<usize> = (0..found.list.len())
        .filter(|&i| {
            let f = &found.list[i];
            (only.is_empty() || only.contains(&f.section_name))
                && start.is_none_or(|s| f.address >= s)
                && stop.is_none_or(|s| f.address < s)
        })
        .collect();
    let named = shown
        .iter()
        .filter(|&&i| found.list[i].name.is_some())
        .count();
    // Names from --match files, for functions without one, then from the
    // signature sets that come with Kire (library code).
    let (arch, os) = crate::sigs::target_of(obj);
    let shipped = crate::sigs::shipped(arch, os);
    let matched_name = |f: &Function| -> Option<&String> {
        if f.name.is_some() || f.import.is_some() {
            return None;
        }
        match matches.get(&f.sig?) {
            Some(n) => n.as_ref(),
            None => shipped.get(&f.sig?)?.as_ref(),
        }
    };
    let from_library = |f: &Function| f.sig.is_some_and(|s| !matches.contains_key(&s));
    let matched = shown
        .iter()
        .filter(|&&i| matched_name(&found.list[i]).is_some())
        .count();
    let _ = writeln!(
        out,
        "Functions: {} ({} named{}, {} import stubs), {} calls",
        shown.len(),
        named,
        if matched == 0 {
            String::new()
        } else {
            format!(", {matched} more by matching code")
        },
        shown.iter().filter(|&&i| found.list[i].is_stub()).count(),
        shown.iter().map(|&i| calls_out[i]).sum::<usize>()
    );
    if shown.is_empty() {
        return;
    }
    let w = obj.addr_digits();
    let sw = shown
        .iter()
        .map(|&i| found.list[i].section_name.len())
        .max()
        .unwrap_or(0)
        .max(7);
    let fw = shown
        .iter()
        .map(|&i| source_names(found.list[i].sources).len())
        .max()
        .unwrap_or(0)
        .max(8);
    let _ = writeln!(
        out,
        "{:<w$} {:>8} {:<sw$} {:<fw$} {:>5} {:>7}  NAME",
        "ADDRESS", "SIZE", "SECTION", "FOUND BY", "CALLS", "CALLERS"
    );
    for i in shown {
        let f = &found.list[i];
        let size = if f.size_known || f.size_measured {
            format!("{:x}", f.size)
        } else {
            format!("~{:x}", f.size)
        };
        let label = matched_name(f).cloned().unwrap_or_else(|| f.label());
        let mut name = if demangle {
            crate::symbols::demangle_any(&label)
        } else {
            label
        };
        if matched_name(f).is_some() {
            name.push_str(if from_library(f) {
                "  [library code]"
            } else {
                "  [same code]"
            });
        }
        if let Some(imp) = &f.import {
            match &imp.library {
                Some(l) => {
                    let _ = write!(name, "  -> {l}!{}", imp.name);
                }
                None => {
                    let _ = write!(name, "  -> {}", imp.name);
                }
            }
        }
        if f.exported {
            name.push_str("  [exported]");
        }
        let _ = writeln!(
            out,
            "{} {:>8} {:<sw$} {:<fw$} {:>5} {:>7}  {}",
            obj.fmt_vma(f.address),
            size,
            f.section_name,
            source_names(f.sources),
            calls_out[i],
            calls_in[i],
            name
        );
    }
}

#[cfg(test)]
mod arm_gap_tests {
    use super::arm_end;

    #[test]
    fn thumb_ends_pools_and_it_blocks() {
        // zlib's compress2 (Thumb, gcc -O2): its return, then `bl
        // __stack_chk_fail` branched to, a `nop`, and its literal pool;
        // compress_z after it.
        let code: [u8; 0x70] = [
            0x30, 0xb5, 0xdf, 0xf8, 0x4c, 0xe0, 0x85, 0xb0, 0xdf, 0xf8, 0x48, 0xc0, 0xfe, 0x44, 0x08, 0x9c, 0x00, 0x94,
            0x0c, 0x46, 0x02, 0xa9, 0x5e, 0xf8, 0x0c, 0xc0, 0x25, 0x68, 0xdc, 0xf8, 0x00, 0xc0, 0xcd, 0xf8, 0x0c, 0xc0,
            0x4f, 0xf0, 0x00, 0x0c, 0x02, 0x95, 0xff, 0xf7, 0x65, 0xff, 0x02, 0x9b, 0x09, 0x4a, 0x23, 0x60, 0x07, 0x4b,
            0x7a, 0x44, 0xd3, 0x58, 0x1a, 0x68, 0x03, 0x9b, 0x5a, 0x40, 0x4f, 0xf0, 0x00, 0x03, 0x01, 0xd1, 0x05, 0xb0,
            0x30, 0xbd, 0xff, 0xf7, 0xde, 0xe8, 0x00, 0xbf, 0xec, 0xe6, 0x00, 0x00, 0xa4, 0x00, 0x00, 0x00, 0xc2, 0xe6,
            0x00, 0x00, 0x10, 0xb5, 0x4f, 0xf0, 0xff, 0x34, 0x82, 0xb0, 0x00, 0x94, 0xff, 0xf7, 0x47, 0xff, 0x02, 0xb0,
            0x10, 0xbd, 0x00, 0xbf,
        ];
        assert_eq!(arm_end(&code, 0x1830, true), Some((0x187e, 0x188c)));
        assert_eq!(arm_end(&code[0x5c..], 0x188c, true), Some((0x189e, 0x18a0)));
        // libgcc's __aeabi_ui2d: `itt eq; moveq r1, #0; bxeq lr` is no
        // end; its jump back into __adddf3 is.
        let ui2d = [
            0x90, 0xf0, 0x00, 0x0f, 0x04, 0xbf, 0x00, 0x21, 0x70, 0x47, 0x30, 0xb5, 0x4f, 0xf4, 0x80, 0x64, 0x50, 0xe7,
            0x00, 0xbf,
        ];
        assert_eq!(arm_end(&ui2d, 0x8ebcc, true), Some((0x8ebcc + 18, 0x8ebcc + 20)));
        // Data, a pool's words, doesn't end as a function's code does.
        assert_eq!(arm_end(&[0, 0, 0, 0, 0xa4, 0, 0, 0], 0x1000, true), None);
    }
}

#[cfg(test)]
mod mips_measure_tests {
    #[test]
    fn a_call_after_a_return_with_ra_loaded_back_after_it_comes_back() {
        // MIPS Lua's `luaB_next` (big-endian, gcc -O2): its first return,
        // then `lw t9, x(gp); jalr t9` (`lua_next`, a local GOT entry, not
        // named), then `li v0, 1; lw ra, 28(sp)` and its own return: 0x90
        // bytes, not 0x7c (change 895).
        let words: [u32; 36] = [
            0x3c1c0047, 0x27bdffe0, 0x279c8020, 0x24060005, 0x24050001, 0xafbf001c, 0xafb00018, 0xafbc0010,
            0x8f99815c, 0x0411f520, 0x00808025, 0x24050002, 0x8fbc0010, 0x8f998040, 0x0320f809, 0x02002025,
            0x24050001, 0x8fbc0010, 0x8f9980d4, 0x0320f809, 0x02002025, 0x10400006, 0x8fbc0010, 0x8fbf001c,
            0x24020002, 0x8fb00018, 0x03e00008, 0x27bd0020, 0x8f9980d0, 0x0320f809, 0x02002025, 0x24020001,
            0x8fbf001c, 0x8fb00018, 0x03e00008, 0x27bd0020,
        ];
        let body: Vec<u8> = words.iter().flat_map(|w| w.to_be_bytes()).collect();
        assert_eq!(super::measure_mips(&body, 0x42ab54, true), Some(0x90));
    }
}
