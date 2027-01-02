//! `-d` / `-D`: disassembly driver, laid out like GNU objdump.

pub mod arm32;
pub mod arm64;
pub mod mips;
pub mod riscv;
pub mod x86;

use std::fmt::Write as _;

use crate::lines::{LineInfo, LineState};
use crate::model::{Arch, Obj, Section};
use crate::relocs::{Reloc, addend_short, dynamic_relocs, section_relocs};
use crate::symbols::SymMap;

/// One decoded instruction.
pub struct Insn {
    pub len: usize,
    pub text: String,
}

/// Resolves an address to `<sym+off>`.
pub type Resolver<'r> = dyn Fn(u64) -> Option<String> + 'r;

pub trait InsnDecoder {
    /// `no_syms`: the file has no symbols at all; objdump then prints
    /// addresses as `0x...` without `<sym>`.
    fn decode(&mut self, bytes: &[u8], addr: u64, no_syms: bool, resolve: &Resolver) -> Insn;
    /// Bytes shown per line of raw instruction bytes.
    fn bytes_per_line(&self) -> usize;
    /// Bytes per displayed chunk (1 = individual bytes, 4 = 32-bit words).
    fn bytes_per_chunk(&self) -> usize;
    /// A section starts (ARM: its mapping symbols say what is code).
    fn section(&mut self, _obj: &Obj, _sec: &Section) {}
    /// The address of the next instruction decoded (before a relocation
    /// on it has it decoded as if at 0).
    fn at(&mut self, _addr: u64) {}
    /// Words shown most significant byte first (big-endian MIPS).
    fn big_endian(&self) -> bool {
        false
    }
    /// The instruction just decoded has a delay slot (MIPS's branches):
    /// GNU then decodes the next one even if it is zeros.
    fn delay_slot(&self) -> bool {
        false
    }
}

pub struct DisasmOpts<'o> {
    pub all: bool,
    pub intel: bool,
    pub show_raw: bool,
    pub zeros: bool,
    pub start: Option<u64>,
    pub stop: Option<u64>,
    pub relocs: bool,
    pub dyn_relocs: bool,
    pub only: &'o [String],
    pub symbol: Option<String>,
    pub demangle: bool,
    pub wide: bool,
}

pub fn make_decoder(arch: Arch, intel: bool) -> Option<Box<dyn InsnDecoder>> {
    match arch {
        Arch::X86_64 => Some(Box::new(x86::X86Decoder::new(64, intel))),
        Arch::X86 => Some(Box::new(x86::X86Decoder::new(32, intel))),
        Arch::Aarch64 => Some(Box::new(arm64::Arm64Decoder::new())),
        Arch::Arm => Some(Box::new(arm32::Arm32Decoder::new())),
        Arch::RiscV32 => Some(Box::new(riscv::RiscvDecoder::new(false))),
        Arch::RiscV64 => Some(Box::new(riscv::RiscvDecoder::new(true))),
        Arch::Mips | Arch::Other => None,
    }
}

/// A decoder for code given by itself (a function's bytes): 32-bit ARM in
/// the state given, MIPS (MIPS32r2) in the byte order given.
pub fn code_decoder(arch: Arch, big: bool, thumb: bool) -> Option<Box<dyn InsnDecoder>> {
    match arch {
        Arch::Arm => Some(Box::new(arm32::Arm32Decoder::with_state(thumb))),
        Arch::Mips => Some(Box::new(mips::MipsDecoder::new(big, 3))),
        _ => make_decoder(arch, true),
    }
}

/// The decoder for `obj`'s code: as `make_decoder`, MIPS by its byte
/// order and ISA level.
fn decoder_for(obj: &Obj, intel: bool) -> Option<Box<dyn InsnDecoder>> {
    if obj.is_16bit() {
        return Some(Box::new(x86::X86Decoder::new(16, intel)));
    }
    if obj.arch == Arch::Mips {
        if let Some(object::File::Elf32(f)) = &obj.file {
            let level = mips::level(object::read::elf::FileHeader::e_flags(f.elf_header(), f.endian()).0)?;
            let big = !object::Object::is_little_endian(f);
            return Some(Box::new(mips::MipsDecoder::new(big, level)));
        }
        if obj.file.is_none() {
            let big = obj.format_name.contains("big");
            return Some(Box::new(mips::MipsDecoder::new(big, 3)));
        }
    }
    if matches!(obj.arch, Arch::RiscV32 | Arch::RiscV64) {
        return Some(Box::new(riscv::RiscvDecoder::with_exts(
            obj.arch == Arch::RiscV64,
            obj.riscv_exts(),
        )));
    }
    make_decoder(obj.arch, intel)
}

/// Number of leading address characters to drop: leading zeros of the
/// section end address in chunks of 4, always keeping one zero.
fn skip_addr_chars(obj: &Obj, end: u64) -> usize {
    let buf = obj.fmt_vma(end);
    let zeros = buf.chars().take_while(|&c| c == '0').count();
    if zeros == 0 { 0 } else { (zeros - 1) & !3 }
}

fn addr_str(obj: &Obj, addr: u64, skip: usize) -> String {
    let full = obj.fmt_vma(addr);
    let mut chars: Vec<char> = full[skip..].chars().collect();
    let n = chars.len();
    for (i, c) in chars.iter_mut().enumerate() {
        if *c == '0' && i + 1 < n {
            *c = ' ';
        } else {
            break;
        }
    }
    chars.into_iter().collect()
}

struct SectionCtx<'s, 'a> {
    obj: &'s Obj<'a>,
    sec: &'s Section<'a>,
    syms: &'s SymMap,
    skip: usize,
    relocs: Vec<Reloc>,
    next_reloc: usize,
    /// AArch64 objects: relocations the disassembler applies to operands.
    insn_relocs: Vec<InsnReloc>,
    demangle: bool,
}

/// A relocation on an instruction, as GNU's AArch64 disassembler sees it:
/// the operand is then the addend, PC-relative from 0, and the address is
/// named after the relocation's symbol.
struct InsnReloc {
    addr: u64,
    /// Name of an undefined symbol (named directly), else `None`.
    undefined: Option<String>,
    /// Value of a defined symbol (added to the operand).
    value: u64,
}

fn insn_relocs(obj: &Obj, sec: &Section) -> Vec<InsnReloc> {
    use object::{Object, ObjectSection, ObjectSymbol, RelocationTarget};
    if !matches!(obj.arch, Arch::Aarch64 | Arch::Arm) || !obj.relocatable {
        return vec![];
    }
    let (Some(file), Some(idx)) = (obj.file.as_ref(), sec.index) else {
        return vec![];
    };
    let Ok(osec) = file.section_by_index(idx) else {
        return vec![];
    };
    let mut out: Vec<InsnReloc> = osec
        .relocations()
        .filter_map(|(off, r)| {
            let (undefined, value) = match r.target() {
                RelocationTarget::Symbol(i) => {
                    let sym = file.symbol_by_index(i).ok()?;
                    if sym.is_undefined() {
                        (Some(sym.name().ok()?.to_string()), 0)
                    } else if obj.arch == Arch::Arm && sym.kind() == object::SymbolKind::Text {
                        // (A Thumb function's low bit isn't its address.)
                        (None, sym.address() & !1)
                    } else {
                        (None, sym.address())
                    }
                }
                RelocationTarget::Section(_) => (None, 0),
                _ => return None,
            };
            Some(InsnReloc {
                addr: sec.vma + off,
                undefined,
                value,
            })
        })
        .collect();
    out.sort_by_key(|r| r.addr);
    out
}

pub fn disassemble(
    obj: &Obj,
    syms: &SymMap,
    opts: &DisasmOpts,
    mut lines: Option<(&LineInfo, &mut LineState)>,
    out: &mut String,
) {
    // JVM `.class` file: disassemble Java bytecode (`javap -c` style).
    if let Some(cf) = obj.jvm() {
        out.push_str(&crate::jvm::bytecode::format_class_disasm(cf));
        return;
    }
    // Lua `.luac` chunk: disassemble Lua VM bytecode (`luac -l` style).
    if let Some(chunk) = obj.lua() {
        out.push_str(&crate::lua::bytecode::disassemble_chunk(chunk));
        return;
    }
    // WebAssembly `.wasm` module: disassemble to WAT.
    if let Some(wm) = obj.wasm() {
        out.push_str(&crate::wasm::bytecode::disassemble_module(wm));
        return;
    }
    // Python `.pyc` bytecode: disassemble CPython instructions (`dis` style).
    if let Some(pyc) = obj.pyc() {
        out.push_str(&crate::pyc::bytecode::disassemble_file(pyc));
        return;
    }
    // Android Dalvik `.dex` file: disassemble Dalvik bytecode (`dexdump`/`baksmali` style).
    if let Some(dex) = obj.dex() {
        out.push_str(&crate::dex::bytecode::format_dex_disasm(dex));
        return;
    }
    // IL-only .NET assembly: disassemble managed CIL methods (`ildasm`-style).
    if let Some(asm) = obj.dotnet()
        && asm.is_il_only()
    {
        for m in &asm.methods {
            if m.rva == 0 {
                continue;
            }
            let va = asm.image_base + m.rva as u64;
            if let Some(start) = opts.start
                && va < start
            {
                continue;
            }
            if let Some(stop) = opts.stop
                && va >= stop
            {
                continue;
            }
            if let Some(ref sym) = opts.symbol {
                let q = asm.method_qualified_name(m);
                if !q.contains(sym.as_str()) && m.name != *sym {
                    continue;
                }
            }
            out.push_str(&crate::dotnet::cil::format_il_listing(obj, asm, m));
            out.push('\n');
        }
        return;
    }
    let Some(mut dec) = decoder_for(obj, opts.intel) else {
        let name = obj
            .machine
            .as_ref()
            .map(|m| m.0.as_str())
            .unwrap_or(&obj.arch_name);
        if obj.format_name == "msdos" {
            crate::util::warn(
                out,
                "a DOS program's 16-bit code isn't disassembled (its bytes: -s; what follows it: db file)",
            );
        } else {
            crate::util::warn(out, &format!("can't disassemble for architecture {name}"));
        }
        return;
    };
    let dyn_relocs = if opts.dyn_relocs {
        dynamic_relocs(obj, opts.demangle).unwrap_or_default()
    } else {
        vec![]
    };

    for sec in &obj.sections {
        if !opts.only.is_empty() && !opts.only.contains(&sec.name) {
            continue;
        }
        if !sec.contents || sec.data.is_empty() {
            continue;
        }
        if opts.only.is_empty() && !opts.all && !sec.code {
            continue;
        }
        let mut lo = sec.vma;
        let mut hi = sec.vma + sec.data.len() as u64;
        if let Some(s) = opts.start {
            lo = lo.max(s);
        }
        if let Some(s) = opts.stop {
            hi = hi.min(s);
        }
        if lo >= hi {
            continue;
        }
        let labels = sec.index.map(|i| syms.labels_in(i)).unwrap_or_default();

        if let Some(want) = &opts.symbol {
            let Some(pos) = labels
                .iter()
                .position(|(_, n, raw)| n == want || raw == want)
            else {
                continue;
            };
            lo = labels[pos].0;
            hi = labels
                .get(pos + 1)
                .map(|l| l.0)
                .unwrap_or(sec.end())
                .min(hi);
            if lo >= hi {
                continue;
            }
        }

        let mut relocs = Vec::new();
        if opts.relocs {
            relocs.extend(section_relocs(obj, sec, opts.demangle));
        }
        relocs.extend(dyn_relocs.iter().filter(|r| sec.contains(r.addr)).cloned());
        relocs.sort_by_key(|r| r.addr);

        let _ = writeln!(out, "\nDisassembly of section {}:", sec.name);
        let mut ctx = SectionCtx {
            obj,
            sec,
            syms,
            skip: skip_addr_chars(obj, sec.end()),
            relocs,
            next_reloc: 0,
            insn_relocs: insn_relocs(obj, sec),
            demangle: opts.demangle,
        };
        ctx.next_reloc = ctx.relocs.partition_point(|r| r.addr < lo);
        dec.section(obj, sec);

        let mut addr = lo;
        let mut li = labels.partition_point(|l| l.0 <= addr);
        while addr < hi {
            let region_end = labels
                .get(li)
                .map(|l| l.0)
                .filter(|&a| a < hi)
                .unwrap_or(hi);
            let (label, func) = match labels.binary_search_by_key(&addr, |l| l.0) {
                Ok(i) => (
                    format!("<{}>", labels[i].1),
                    // BFD falls back to symbol names for ELF only.
                    Some(labels[i].2.clone()).filter(|s| !s.is_empty() && obj.is_elf()),
                ),
                Err(_) => (syms.label_for(addr, sec), None),
            };
            let _ = writeln!(out, "\n{} {}:", obj.fmt_vma(addr), label);
            disassemble_range(
                &mut ctx,
                dec.as_mut(),
                addr,
                region_end,
                opts,
                &mut lines,
                func.as_deref(),
                out,
            );
            addr = region_end;
            while li < labels.len() && labels[li].0 <= addr {
                li += 1;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn disassemble_range(
    ctx: &mut SectionCtx,
    dec: &mut dyn InsnDecoder,
    start: u64,
    end: u64,
    opts: &DisasmOpts,
    lines: &mut Option<(&LineInfo, &mut LineState)>,
    func: Option<&str>,
    out: &mut String,
) {
    let sec = ctx.sec;
    let obj = ctx.obj;
    let syms = ctx.syms;
    let no_syms = syms.is_empty();
    let resolver = move |t: u64| syms.lookup(obj, t, Some(sec));
    let end_off = (end - sec.vma) as usize;
    let mut a = start;
    while a < end {
        let off = (a - sec.vma) as usize;
        let bytes = &sec.data[off..end_off];

        if !opts.zeros && !dec.delay_slot() {
            let z = bytes.iter().take_while(|&&b| b == 0).count();
            let at_end = z == bytes.len();
            let z = if at_end { z } else { z & !3 };
            if z > 0 && (z >= 8 || (at_end && z < 3)) {
                out.push_str("\t...\n");
                a += z as u64;
                // (The relocations in the zeros skipped, after them.)
                print_relocs(ctx, a, out);
                continue;
            }
        }

        if let Some((info, state)) = lines.as_mut() {
            state.show(info, a, func, out);
        }
        dec.at(a);
        let rel = ctx
            .insn_relocs
            .get(ctx.insn_relocs.partition_point(|r| r.addr < a))
            // (ARM / RISC-V: the relocation's own instruction, not the one
            // after a 16-bit Thumb or RVC one.)
            .filter(|r| {
                r.addr < a + 4
                    && (!matches!(obj.arch, Arch::Arm | Arch::RiscV32 | Arch::RiscV64)
                        || r.addr == a)
            });
        let insn = match rel {
            Some(r) => {
                let (undefined, value, demangle) = (r.undefined.clone(), r.value, ctx.demangle);
                let asked = std::cell::Cell::new(None);
                let reloc_resolver = |t: u64| {
                    asked.set(Some(t));
                    match &undefined {
                        Some(name) => {
                            let name = if demangle {
                                crate::symbols::demangle(name)
                            } else {
                                name.clone()
                            };
                            Some(match t {
                                0 => format!("<{name}>"),
                                _ => format!("<{name}+0x{t:x}>"),
                            })
                        }
                        None => syms.lookup(obj, t.wrapping_add(value), Some(sec)),
                    }
                };
                // GNU computes the target from PC 0 (the operand is the
                // addend), then adds the symbol's value.
                let mut insn = dec.decode(bytes, 0, no_syms, &reloc_resolver);
                if let Some(t) = asked.get().filter(|_| value != 0) {
                    let from = format!("{t:x} <");
                    let to = format!("{:x} <", t.wrapping_add(value));
                    insn.text = insn.text.replacen(&from, &to, 1);
                }
                insn
            }
            None => dec.decode(bytes, a, no_syms, &resolver),
        };
        let len = insn.len.clamp(1, bytes.len());
        let ibytes = &bytes[..len];
        let per_line = if opts.wide {
            dec.bytes_per_line().max(len)
        } else {
            dec.bytes_per_line()
        };
        let pad_to = dec.bytes_per_line();
        let chunk = dec.bytes_per_chunk();

        let _ = write!(out, "{}:\t", addr_str(obj, a, ctx.skip));
        if opts.show_raw {
            let first = &ibytes[..len.min(per_line)];
            write_bytes(out, first, chunk, dec.big_endian());
            // Pad to the full width.
            let shown = first.len();
            let mut pad = shown;
            while pad < pad_to {
                for _ in 0..chunk {
                    out.push_str("  ");
                }
                out.push(' ');
                pad += chunk;
            }
            out.push('\t');
        }
        out.push_str(&insn.text);
        out.push('\n');
        if opts.show_raw && len > per_line {
            let mut pos = per_line;
            while pos < len {
                let n = (len - pos).min(per_line);
                let _ = write!(out, "{}:\t", addr_str(obj, a + pos as u64, ctx.skip));
                write_bytes(out, &ibytes[pos..pos + n], chunk, dec.big_endian());
                out.push('\n');
                pos += n;
            }
        }

        let next = a + len as u64;
        print_relocs(ctx, next, out);
        a = next;
    }
}

/// The relocations below `next` not printed yet.
fn print_relocs(ctx: &mut SectionCtx, next: u64, out: &mut String) {
    while ctx.next_reloc < ctx.relocs.len() && ctx.relocs[ctx.next_reloc].addr < next {
        let r = &ctx.relocs[ctx.next_reloc];
        let _ = writeln!(
            out,
            "\t\t\t{:x}: {}\t{}{}",
            r.addr,
            r.type_name,
            r.symbol,
            addend_short(r.addend)
        );
        ctx.next_reloc += 1;
    }
}

fn write_bytes(out: &mut String, bytes: &[u8], chunk: usize, big: bool) {
    if chunk <= 1 {
        for b in bytes {
            let _ = write!(out, "{b:02x} ");
        }
    } else {
        for c in bytes.chunks(chunk) {
            // A word in the file's byte order, printed as a number.
            let mut v: u64 = 0;
            for (i, b) in c.iter().enumerate() {
                if big {
                    v = v << 8 | *b as u64;
                } else {
                    v |= (*b as u64) << (8 * i);
                }
            }
            let _ = write!(out, "{:0w$x} ", v, w = c.len() * 2);
        }
    }
}
