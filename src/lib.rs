//! `kire`: a Rust library and toolkit for reverse engineering — binary parsing
//! (ELF, PE, Mach-O, NE, MZ, LX, JVM `.class`/`.jar`, .NET, Lua `.luac`, WebAssembly `.wasm`),
//! disassembly, decompilation, project databases, and static/dynamic analysis.

/// The analysis version (`db::analysis::ANALYSIS_VERSION`, what it means
/// is there): a macro, so that `VERSION` can name it.
#[macro_export]
macro_rules! analysis_version {
    () => {
        "223"
    };
}

/// The version (the date of the release, `2026.12.16`, `.2` for a second
/// one that day), the commit built, and the analysis version (a project
/// analysed under another is analysed again).
pub const VERSION: &str = concat!(
    env!("KIRE_VERSION"),
    " (",
    env!("KIRE_BUILD"),
    "), analysis ",
    analysis_version!()
);

pub mod asm;
pub mod build;
pub mod cheaders;
pub mod codesign;
pub mod consts;
pub mod dataview;
pub mod db;
pub mod debuginfo;
pub mod decompile;
pub mod dex;
pub mod disasm;
pub mod dotnet;
pub mod dumps;
pub mod eh;
pub mod firmware;
pub mod functions;
pub mod hashdb;
pub mod headers;
pub mod hmap;
pub mod isa_asm;
pub mod jvm;
pub mod langmeta;
pub mod lines;
pub mod link;
pub mod lua;
pub mod lx;
pub mod lx_ordinals;
pub mod model;
pub mod mz;
pub mod ne;
pub mod cofflink;
pub mod objlink;
pub mod packing;
pub mod pointers;
pub mod progress;
pub mod private;
pub mod rar;
pub mod relocs;
pub mod pyc;
pub mod runcode;
pub mod sfx;
pub mod sigs;
pub mod strings;
pub mod switches;
pub mod symbols;
pub mod symsrv;
pub mod types;
pub mod unpack;
pub mod util;
pub mod wasm;

/// Build a `SymMap` for `obj`, including synthetic PLT symbols.
pub fn build_symmap(obj: &model::Obj<'_>, demangle: bool) -> symbols::SymMap {
    build_symmap_with(obj, demangle, None)
}

/// `build_symmap`, plus the functions named by a PDB.
pub fn build_symmap_with(
    obj: &model::Obj<'_>,
    demangle: bool,
    debug: Option<&debuginfo::DebugInfo>,
) -> symbols::SymMap {
    let got = symbols::got_info(obj);
    let mut extra = match obj.arch {
        model::Arch::X86 | model::Arch::X86_64 => disasm::x86::plt_symbols(obj, &got.plt_names),
        model::Arch::Aarch64 => disasm::arm64::plt_symbols(obj, &got.plt_names),
        model::Arch::Arm => disasm::arm32::plt_symbols(obj, &got.plt_names),
        model::Arch::RiscV32 | model::Arch::RiscV64 => {
            disasm::riscv::plt_symbols(obj, &got.plt_names)
        }
        model::Arch::Mips | model::Arch::Other => Vec::new(),
    };
    if let Some(d) = debug.filter(|d| d.kind == debuginfo::Kind::Pdb) {
        for f in &d.functions {
            let Some(sec) = obj
                .sections
                .iter()
                .find(|s| s.code && s.contains(f.address))
            else {
                continue;
            };
            extra.push(symbols::DSym {
                addr: f.address,
                name: f.name.clone(),
                key: f.name.clone(),
                index: usize::MAX,
                section: sec.index,
                func: true,
                object: false,
                local: false,
                global: true,
                synthetic: false,
                inside: true,
                size: 0,
            });
        }
    }
    symbols::SymMap::build(obj, extra, got.slots, demangle)
}

/// Parse any supported binary, bytecode, or firmware image from bytes.
pub fn open_bytes<'a>(path: &str, data: &'a [u8]) -> Result<model::Obj<'a>, String> {
    model::Obj::parse(path, data)
}

/// Discover functions and call graph in a parsed `Obj`.
pub fn list_functions(obj: &model::Obj<'_>) -> functions::Functions {
    functions::find(obj, true, None)
}

/// Disassemble any supported binary or bytecode file from bytes.
pub fn disassemble_bytes(path: &str, data: &[u8]) -> Result<String, String> {
    let obj = model::Obj::parse(path, data)?;
    let syms = build_symmap(&obj, false);
    let opts = disasm::DisasmOpts {
        all: false,
        intel: true,
        show_raw: true,
        zeros: false,
        start: None,
        stop: None,
        relocs: false,
        dyn_relocs: false,
        only: &[],
        symbol: None,
        demangle: true,
        wide: false,
    };
    let mut out = String::new();
    disasm::disassemble(&obj, &syms, &opts, None, &mut out);
    Ok(out)
}

/// Decompile any supported binary or bytecode file from bytes.
pub fn decompile_bytes(path: &str, data: &[u8]) -> Result<String, String> {
    let obj = model::Obj::parse(path, data)?;
    if let Some(cf) = obj.jvm() {
        return Ok(jvm::decompile::decompile_class(cf));
    }
    if let Some(chunk) = obj.lua() {
        return Ok(lua::decompile::decompile_chunk(chunk));
    }
    if let Some(wm) = obj.wasm() {
        return Ok(wasm::decompile::decompile_module(wm));
    }
    if let Some(pyc) = obj.pyc() {
        return Ok(pyc::decompile::decompile_file(pyc));
    }
    if let Some(dex) = obj.dex() {
        return Ok(dex::decompile::decompile_dex(dex));
    }
    if let Some(asm) = obj.dotnet() {
        return Ok(dotnet::decompile::decompile_assembly(&obj, asm));
    }
    let mut out = String::new();
    decompile::dump(
        &obj,
        "",
        &[],
        None,
        None,
        false,
        None,
        None,
        false,
        &mut out,
    );
    Ok(out)
}
