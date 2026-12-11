//! Laying out an ELF relocatable file as the program it is: AROS runs its
//! programs as relocatable ELF files (`ET_REL`, OS/ABI 15), whose loader
//! places each section and applies the relocations. Read as an object
//! file, every section starts at 0 and every call points at itself plus
//! the relocation's addend, so calls aren't resolved, nor the data they
//! read. `linked` gives the file's bytes with its sections placed at
//! addresses of their own one after another, the relocations applied, the
//! symbols at their addresses and the type made `ET_EXEC`: an executable
//! the rest of Kire reads as any other.
//!
//! Done for the projects (`db add` and what reads a project's binaries),
//! not for objdump's own views of an object file, which show it as it is.

use std::borrow::Cow;

/// Where the first section goes (a page in, so 0 stays null).
const BASE: u32 = 0x1000;
const SHF_ALLOC: u32 = 2;
const SHT_SYMTAB: u32 = 2;
const SHT_REL: u32 = 9;
const SHT_RELA: u32 = 4;
const SHT_NOBITS: u32 = 8;
const SHN_LORESERVE: u16 = 0xff00;
const ET_REL: u16 = 1;
const ET_EXEC: u16 = 2;
const EM_386: u16 = 3;
const ELFOSABI_AROS: u8 = 15;

fn rd16(d: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(d.get(o..o + 2)?.try_into().ok()?))
}
fn rd32(d: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(o..o + 4)?.try_into().ok()?))
}
fn wr16(d: &mut [u8], o: usize, v: u16) -> Option<()> {
    d.get_mut(o..o + 2)?.copy_from_slice(&v.to_le_bytes());
    Some(())
}
fn wr32(d: &mut [u8], o: usize, v: u32) -> Option<()> {
    d.get_mut(o..o + 4)?.copy_from_slice(&v.to_le_bytes());
    Some(())
}

/// Should the file be laid out (an AROS program: 32-bit x86, relocatable,
/// OS/ABI AROS)?
pub fn wanted(data: &[u8]) -> bool {
    data.len() > 52
        && data[..4] == *b"\x7fELF"
        && data[4] == 1
        && data[5] == 1
        && data[7] == ELFOSABI_AROS
        && rd16(data, 16) == Some(ET_REL)
        && rd16(data, 18) == Some(EM_386)
        && !crate::switches::on("KIRE_LINK_OFF")
}

/// The file's bytes as the program the loader makes of them (see the
/// module's comment); as they are when it isn't one or can't be read.
pub fn linked(data: &[u8]) -> Cow<'_, [u8]> {
    if !wanted(data) {
        return Cow::Borrowed(data);
    }
    match link32(data) {
        Some(v) => {
            // (For looking at: the laid-out file written where asked.)
            if let Some(p) = crate::switches::var_os("KIRE_LINK_DUMP") {
                let _ = std::fs::write(p, &v);
            }
            Cow::Owned(v)
        }
        None => Cow::Borrowed(data),
    }
}

struct Sh {
    off: usize,
    typ: u32,
    flags: u32,
    file_off: usize,
    size: usize,
    link: u32,
    info: u32,
    align: u32,
    entsize: usize,
}

fn link32(data: &[u8]) -> Option<Vec<u8>> {
    let mut out = data.to_vec();
    let shoff = rd32(data, 32)? as usize;
    let shentsize = rd16(data, 46)? as usize;
    let mut shnum = rd16(data, 48)? as usize;
    if shentsize < 40 || shoff == 0 {
        return None;
    }
    if shnum == 0 {
        // (More than 0xff00 sections: the count is in section 0's size.)
        shnum = rd32(data, shoff + 20)? as usize;
    }
    let mut shs = Vec::with_capacity(shnum);
    for i in 0..shnum {
        let off = shoff + i * shentsize;
        shs.push(Sh {
            off,
            typ: rd32(data, off + 4)?,
            flags: rd32(data, off + 8)?,
            file_off: rd32(data, off + 16)? as usize,
            size: rd32(data, off + 20)? as usize,
            link: rd32(data, off + 24)?,
            info: rd32(data, off + 28)?,
            align: rd32(data, off + 32)?,
            entsize: rd32(data, off + 36)? as usize,
        });
    }
    // Place the sections the program loads, in the file's order.
    let mut vma = vec![0u32; shnum];
    let mut at = BASE;
    for (i, s) in shs.iter().enumerate() {
        if s.flags & SHF_ALLOC == 0 || s.size == 0 {
            continue;
        }
        let a = s.align.max(1);
        at = at.checked_add(a - 1)? / a * a;
        vma[i] = at;
        at = at.checked_add(s.size as u32)?;
    }
    // The symbols' addresses (the symbol table's, by index).
    let (symtab_i, symtab) = shs.iter().enumerate().find(|(_, s)| s.typ == SHT_SYMTAB)?;
    let nsyms = symtab.size / symtab.entsize.max(16);
    let mut sym_addr = vec![0u32; nsyms];
    for (k, a) in sym_addr.iter_mut().enumerate() {
        let o = symtab.file_off + k * 16;
        let value = rd32(data, o + 4)?;
        let shndx = rd16(data, o + 14)?;
        *a = if shndx != 0 && shndx < SHN_LORESERVE {
            value.wrapping_add(*vma.get(shndx as usize)?)
        } else {
            value
        };
    }
    // Apply the relocations, to what is in the file (a section the loader
    // fills with zeros has nothing to apply them to).
    for s in &shs {
        if s.typ != SHT_REL && s.typ != SHT_RELA {
            continue;
        }
        if s.link as usize != symtab_i {
            continue;
        }
        let Some(target) = shs.get(s.info as usize) else {
            continue;
        };
        if target.typ == SHT_NOBITS {
            continue;
        }
        let rela = s.typ == SHT_RELA;
        let ent = if rela { 12 } else { 8 };
        for k in 0..s.size / ent {
            let o = s.file_off + k * ent;
            let r_off = rd32(data, o)? as usize;
            let r_info = rd32(data, o + 4)?;
            let (sym, typ) = ((r_info >> 8) as usize, r_info & 0xff);
            if r_off + 4 > target.size {
                continue;
            }
            let at_file = target.file_off + r_off;
            let addend = if rela {
                rd32(data, o + 8)?
            } else {
                rd32(data, at_file)?
            };
            let s_val = *sym_addr.get(sym)?;
            let p = vma[s.info as usize].wrapping_add(r_off as u32);
            let v = match typ {
                // R_386_32: S + A.
                1 => s_val.wrapping_add(addend),
                // R_386_PC32, R_386_PLT32: S + A - P.
                2 | 4 => s_val.wrapping_add(addend).wrapping_sub(p),
                _ => continue,
            };
            wr32(&mut out, at_file, v)?;
        }
    }
    // The sections at their places; the relocations done (left as
    // sections nothing reads); the symbols at their addresses.
    for (i, s) in shs.iter().enumerate() {
        wr32(&mut out, s.off + 12, vma[i])?;
        if s.typ == SHT_REL || s.typ == SHT_RELA {
            // SHT_PROGBITS, not loaded: still there, read by nothing.
            wr32(&mut out, s.off + 4, 1)?;
        }
    }
    for (k, a) in sym_addr.iter().enumerate() {
        wr32(&mut out, symtab.file_off + k * 16 + 4, *a)?;
    }
    // An executable, entered at the start of `.text` (AROS's loader starts
    // a program at its first code section's start).
    let shstr = shs.get(rd16(data, 50)? as usize)?;
    let name_of = |s: &Sh| -> Option<&[u8]> {
        let n = shstr.file_off + rd32(data, s.off)? as usize;
        let end = data.get(n..)?.iter().position(|&b| b == 0)?;
        data.get(n..n + end)
    };
    let entry = shs
        .iter()
        .enumerate()
        .find(|(i, s)| vma[*i] != 0 && name_of(s) == Some(b".text"))
        .or_else(|| {
            shs.iter()
                .enumerate()
                .find(|(i, s)| vma[*i] != 0 && s.flags & 4 != 0)
        })
        .map(|(i, _)| vma[i])
        .unwrap_or(0);
    wr16(&mut out, 16, ET_EXEC)?;
    wr32(&mut out, 24, entry)?;
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal AROS-style object: .text calling a function in itself
    /// through an R_386_PC32 relocation, and reading a word of .data
    /// through an R_386_32 one.
    fn tiny() -> Vec<u8> {
        // Layout: header (52) | .text (16) | .data (4) | .symtab (3*16)
        // | .strtab | .rel.text (2*8) | .shstrtab | section headers.
        let text: [u8; 16] = [
            0xe8, 0xfc, 0xff, 0xff, 0xff, // call f (PC32, A = -4)
            0xa1, 0x00, 0x00, 0x00, 0x00, // mov eax, [data] (32, A = 0)
            0xc3, // ret
            0x90, 0x90, 0x90, 0x90, // pad
            0xc3, // f: ret (at 15)
        ];
        let data_sec: [u8; 4] = [1, 2, 3, 4];
        let strtab = b"\0f\0";
        let shstrtab = b"\0.text\0.data\0.symtab\0.strtab\0.rel.text\0.shstrtab\0";
        let mut v = vec![0u8; 52];
        let text_off = v.len();
        v.extend_from_slice(&text);
        let data_off = v.len();
        v.extend_from_slice(&data_sec);
        let sym_off = v.len();
        let mut syms = vec![0u8; 48];
        // 1: f, in .text (section 1) at 15, global function.
        syms[16..20].copy_from_slice(&1u32.to_le_bytes());
        syms[20..24].copy_from_slice(&15u32.to_le_bytes());
        syms[28] = 0x12;
        syms[30..32].copy_from_slice(&1u16.to_le_bytes());
        // 2: .data's section symbol.
        syms[44] = 3;
        syms[46..48].copy_from_slice(&2u16.to_le_bytes());
        v.extend_from_slice(&syms);
        let str_off = v.len();
        v.extend_from_slice(strtab);
        let rel_off = v.len();
        let mut rel = Vec::new();
        rel.extend_from_slice(&1u32.to_le_bytes());
        rel.extend_from_slice(&((1u32 << 8) | 2).to_le_bytes());
        rel.extend_from_slice(&6u32.to_le_bytes());
        rel.extend_from_slice(&((2u32 << 8) | 1).to_le_bytes());
        v.extend_from_slice(&rel);
        let shstr_off = v.len();
        v.extend_from_slice(shstrtab);
        while !v.len().is_multiple_of(4) {
            v.push(0);
        }
        let shoff = v.len();
        let sh = |name: u32,
                  typ: u32,
                  flags: u32,
                  off: usize,
                  size: usize,
                  link: u32,
                  info: u32,
                  align: u32,
                  es: u32| {
            let mut h = Vec::new();
            for x in [
                name,
                typ,
                flags,
                0,
                off as u32,
                size as u32,
                link,
                info,
                align,
                es,
            ] {
                h.extend_from_slice(&x.to_le_bytes());
            }
            h
        };
        v.extend(sh(0, 0, 0, 0, 0, 0, 0, 0, 0));
        v.extend(sh(1, 1, 6, text_off, 16, 0, 0, 16, 0));
        v.extend(sh(7, 1, 3, data_off, 4, 0, 0, 4, 0));
        v.extend(sh(13, 2, 0, sym_off, 48, 4, 2, 4, 16));
        v.extend(sh(21, 3, 0, str_off, strtab.len(), 0, 0, 1, 0));
        v.extend(sh(29, 9, 0, rel_off, 16, 3, 1, 4, 8));
        v.extend(sh(39, 3, 0, shstr_off, shstrtab.len(), 0, 0, 1, 0));
        v[..4].copy_from_slice(b"\x7fELF");
        v[4] = 1;
        v[5] = 1;
        v[6] = 1;
        v[7] = ELFOSABI_AROS;
        v[16..18].copy_from_slice(&ET_REL.to_le_bytes());
        v[18..20].copy_from_slice(&EM_386.to_le_bytes());
        v[20..24].copy_from_slice(&1u32.to_le_bytes());
        v[32..36].copy_from_slice(&(shoff as u32).to_le_bytes());
        v[40..42].copy_from_slice(&52u16.to_le_bytes());
        v[46..48].copy_from_slice(&40u16.to_le_bytes());
        v[48..50].copy_from_slice(&7u16.to_le_bytes());
        v[50..52].copy_from_slice(&6u16.to_le_bytes());
        v
    }

    #[test]
    fn calls_and_data_resolved() {
        let f = tiny();
        assert!(wanted(&f));
        let out = linked(&f);
        // .text at 0x1000, .data at 0x1010.
        assert_eq!(rd16(&out, 16), Some(ET_EXEC));
        assert_eq!(rd32(&out, 24), Some(0x1000));
        // call f: f at 0x100f, the call's end at 0x1005.
        assert_eq!(rd32(&out, 52 + 1), Some(0x100f - 0x1005));
        // mov eax, [0x1010].
        assert_eq!(rd32(&out, 52 + 6), Some(0x1010));
        let obj = crate::model::Obj::parse("tiny", &out).unwrap();
        assert!(!obj.relocatable);
        let text = obj.sections.iter().find(|s| s.name == ".text").unwrap();
        assert_eq!(text.vma, 0x1000);
    }

    #[test]
    fn other_files_as_they_are() {
        let mut f = tiny();
        f[7] = 0;
        assert!(matches!(linked(&f), Cow::Borrowed(_)));
    }
}
