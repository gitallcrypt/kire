//! Relocation records: `-r`, `-R`, and inline relocations in disassembly.

use std::fmt::Write as _;

use object::read::elf::FileHeader;
use object::{
    Architecture, Object, ObjectSection, ObjectSymbol, ObjectSymbolTable, Relocation,
    RelocationFlags, RelocationTarget, SectionIndex, SymbolKind, elf, macho, pe,
};

use crate::model::{Obj, Section};
use crate::symbols::{VerInfo, display_name, dyn_versions, versioned_name};

#[derive(Clone, Debug)]
pub struct Reloc {
    /// Offset as stored in the file (section-relative for objects).
    pub offset: u64,
    /// Virtual address of the relocated location.
    pub addr: u64,
    pub type_name: String,
    pub symbol: String,
    pub addend: i64,
}

fn elf_machine(file: &object::File) -> Option<elf::Machine> {
    match file {
        object::File::Elf32(f) => Some(f.elf_header().e_machine(f.endian())),
        object::File::Elf64(f) => Some(f.elf_header().e_machine(f.endian())),
        _ => None,
    }
}

/// BFD's names for the ARM relocations `object` names otherwise (older
/// or other names for the same numbers), and those it doesn't name.
fn arm_bfd_name(r: u32) -> Option<&'static str> {
    Some(match r {
        4 => "R_ARM_LDR_PC_G0",
        10 => "R_ARM_THM_CALL",
        12 => "R_ARM_BREL_ADJ",
        13 => "R_ARM_TLS_DESC",
        14 => "R_ARM_SWI8",
        24 => "R_ARM_GOTOFF32",
        39 => "R_ARM_ROSEGREL32",
        102 => "R_ARM_THM_JUMP11",
        103 => "R_ARM_THM_JUMP8",
        132 => "R_ARM_THM_ALU_ABS_G0_NC",
        133 => "R_ARM_THM_ALU_ABS_G1_NC",
        134 => "R_ARM_THM_ALU_ABS_G2_NC",
        135 => "R_ARM_THM_ALU_ABS_G3_NC",
        136 => "R_ARM_THM_BF16",
        137 => "R_ARM_THM_BF12",
        138 => "R_ARM_THM_BF18",
        161 => "R_ARM_GOTFUNCDESC",
        162 => "R_ARM_GOTOFFFUNCDESC",
        163 => "R_ARM_FUNCDESC",
        164 => "R_ARM_FUNCDESC_VALUE",
        165 => "R_ARM_TLS_GD32_FDPIC",
        166 => "R_ARM_TLS_LDM32_FDPIC",
        167 => "R_ARM_TLS_IE32_FDPIC",
        253 => "R_ARM_RABS32",
        _ => return None,
    })
}

pub fn reloc_type_name(file: &object::File, flags: RelocationFlags) -> String {
    match flags {
        RelocationFlags::Elf { r_type } => {
            let machine = elf_machine(file).unwrap_or(elf::EM_NONE);
            if machine == elf::EM_ARM
                && let Some(n) = arm_bfd_name(r_type.0)
            {
                return n.to_string();
            }
            elf::machine_names(machine)
                .r
                .name(r_type)
                .map(|s| s.to_string())
                .unwrap_or_else(|| format!("*unknown* ({})", r_type.0))
        }
        RelocationFlags::Coff { typ } if file.architecture() == Architecture::I386 => {
            // BFD's names for i386 COFF relocations.
            match typ.0 {
                0x0006 => "dir32".into(),
                0x0007 => "rva32".into(),
                0x000a => "secidx".into(),
                0x000b => "secrel32".into(),
                0x0014 => "DISP32".into(),
                0x0000 => "ABSOLUTE".into(),
                n => format!("0x{n:x}"),
            }
        }
        RelocationFlags::Coff { typ } => {
            let machine = match file.architecture() {
                Architecture::X86_64 => pe::IMAGE_FILE_MACHINE_AMD64,
                Architecture::I386 => pe::IMAGE_FILE_MACHINE_I386,
                Architecture::Aarch64 => pe::IMAGE_FILE_MACHINE_ARM64,
                Architecture::Arm => pe::IMAGE_FILE_MACHINE_ARM,
                _ => pe::IMAGE_FILE_MACHINE_UNKNOWN,
            };
            pe::machine_names(machine)
                .rel
                .name(typ)
                .map(|(_, s)| s.to_string())
                .unwrap_or_else(|| format!("0x{:x}", typ.0))
        }
        RelocationFlags::MachO { r_type, .. } => {
            let cpu = match file.architecture() {
                Architecture::X86_64 => macho::CPU_TYPE_X86_64,
                Architecture::I386 => macho::CPU_TYPE_X86,
                Architecture::Aarch64 => macho::CPU_TYPE_ARM64,
                Architecture::Arm => macho::CPU_TYPE_ARM,
                _ => macho::CPU_TYPE_ANY,
            };
            macho::machine_names(cpu)
                .reloc
                .name(r_type)
                .map(|s| s.to_string())
                .unwrap_or_else(|| format!("{}", r_type.0))
        }
        RelocationFlags::Generic { kind, size, .. } => format!("{kind:?}{size}"),
        other => format!("{other:?}"),
    }
}

fn section_name(obj: &Obj, idx: SectionIndex) -> String {
    if let Some(s) = obj.section_by_index(idx) {
        return s.name.clone();
    }
    obj.file
        .as_ref()
        .and_then(|f| f.section_by_index(idx).ok())
        .and_then(|s| s.name().ok().map(|n| n.to_string()))
        .unwrap_or_else(|| "*UND*".into())
}

struct RelocCtx<'a> {
    obj: &'a Obj<'a>,
    file: &'a object::File<'a>,
    dynamic: bool,
    demangle: bool,
    versions: Option<&'a [VerInfo]>,
}

fn target_name(ctx: &RelocCtx<'_>, r: &Relocation) -> String {
    match r.target() {
        RelocationTarget::Symbol(idx) => {
            let sym = if ctx.dynamic {
                ctx.file
                    .dynamic_symbol_table()
                    .and_then(|t| t.symbol_by_index(idx).ok())
            } else {
                ctx.file.symbol_by_index(idx).ok()
            };
            let Some(sym) = sym else {
                return "*ABS*".into();
            };
            if idx.0 == 0 && ctx.obj.is_elf() {
                return "*ABS*".into();
            }
            if sym.kind() == SymbolKind::Section
                && let Some(si) = sym.section_index()
            {
                return section_name(ctx.obj, si);
            }
            let name = sym.name().unwrap_or("");
            if name.is_empty() {
                return match sym.section_index() {
                    Some(si) => section_name(ctx.obj, si),
                    None => "*ABS*".into(),
                };
            }
            let name = display_name(name, ctx.demangle);
            if ctx.dynamic {
                versioned_name(
                    &name,
                    ctx.versions.and_then(|v| v.get(idx.0)),
                    sym.is_undefined(),
                )
            } else {
                name
            }
        }
        RelocationTarget::Section(idx) => section_name(ctx.obj, idx),
        RelocationTarget::Absolute => "*ABS*".into(),
        _ => "*unknown*".into(),
    }
}

fn make_reloc(ctx: &RelocCtx<'_>, offset: u64, base: u64, r: &Relocation) -> Reloc {
    let addend = if r.has_implicit_addend() {
        0
    } else {
        r.addend()
    };
    Reloc {
        offset,
        addr: base + offset,
        type_name: reloc_type_name(ctx.file, r.flags()),
        symbol: target_name(ctx, r),
        addend,
    }
}

/// Static relocations applying to one section.
pub fn section_relocs(obj: &Obj, sec: &Section, demangle: bool) -> Vec<Reloc> {
    let Some(file) = obj.file.as_ref() else {
        return vec![];
    };
    let Some(idx) = sec.index else { return vec![] };
    let Ok(osec) = file.section_by_index(idx) else {
        return vec![];
    };
    let base = if obj.relocatable { sec.vma } else { 0 };
    let ctx = RelocCtx {
        obj,
        file,
        dynamic: false,
        demangle,
        versions: None,
    };
    osec.relocations()
        .map(|(off, r)| make_reloc(&ctx, off, base, &r))
        .collect()
}

/// Dynamic relocations (ELF .rela.dyn / .rela.plt).
pub fn dynamic_relocs(obj: &Obj, demangle: bool) -> Option<Vec<Reloc>> {
    let file = obj.file.as_ref()?;
    let iter = file.dynamic_relocations()?;
    let versions = dyn_versions(obj);
    let ctx = RelocCtx {
        obj,
        file,
        dynamic: true,
        demangle,
        versions: versions.as_deref(),
    };
    Some(iter.map(|(off, r)| make_reloc(&ctx, off, 0, &r)).collect())
}

fn addend_long(obj: &Obj, a: i64) -> String {
    let w = obj.addr_digits();
    if a > 0 {
        format!("+0x{:0w$x}", a as u64, w = w)
    } else if a < 0 {
        format!("-0x{:0w$x}", (a as u64).wrapping_neg(), w = w)
    } else {
        String::new()
    }
}

pub fn addend_short(a: i64) -> String {
    if a > 0 {
        format!("+0x{:x}", a)
    } else if a < 0 {
        format!("-0x{:x}", (a as u64).wrapping_neg())
    } else {
        String::new()
    }
}

fn reloc_header(obj: &Obj, out: &mut String) {
    let _ = writeln!(
        out,
        "{:<w$} {:<17} VALUE",
        "OFFSET",
        "TYPE",
        w = obj.addr_digits()
    );
}

fn reloc_line(obj: &Obj, r: &Reloc, out: &mut String) {
    let _ = writeln!(
        out,
        "{} {:<16}  {}{}",
        obj.fmt_vma(r.offset),
        r.type_name,
        r.symbol,
        addend_long(obj, r.addend)
    );
}

/// `-r`
pub fn dump_relocs(obj: &Obj, only: &[String], demangle: bool, out: &mut String) {
    if obj.file.is_none() {
        return;
    }
    for sec in &obj.sections {
        if !only.is_empty() && !only.contains(&sec.name) {
            continue;
        }
        let relocs = section_relocs(obj, sec, demangle);
        if relocs.is_empty() {
            continue;
        }
        let _ = writeln!(out, "RELOCATION RECORDS FOR [{}]:", sec.name);
        reloc_header(obj, out);
        for r in &relocs {
            reloc_line(obj, r, out);
        }
        out.push_str("\n\n");
    }
}

/// `-R`
pub fn dump_dynamic_relocs(obj: &Obj, demangle: bool, out: &mut String) {
    let is_dynamic = obj
        .file
        .as_ref()
        .map(|f| f.dynamic_symbol_table().is_some())
        .unwrap_or(false);
    let relocs = match dynamic_relocs(obj, demangle).filter(|_| is_dynamic) {
        Some(r) => r,
        None => {
            crate::util::warn(out, &format!("{}: not a dynamic object", obj.path));
            out.push_str("DYNAMIC RELOCATION RECORDS\n");
            crate::util::warn(out, &format!("failed to read relocs in: {}", obj.path));
            crate::util::warn(out, "error message was: invalid operation");
            return;
        }
    };
    // (None: said on the same line, as GNU does.)
    if relocs.is_empty() {
        out.push_str("DYNAMIC RELOCATION RECORDS (none)\n\n");
        return;
    }
    out.push_str("DYNAMIC RELOCATION RECORDS\n");
    reloc_header(obj, out);
    for r in &relocs {
        reloc_line(obj, r, out);
    }
    out.push_str("\n\n");
}
