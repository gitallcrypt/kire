//! Laying out an ELF object file (`ET_REL`, what a compiler's `-c` makes)
//! as a program, so its functions can run (`--run`, `db run --object`):
//! each section the program loads placed at an address of its own, the
//! relocations applied, the symbols at their addresses and the file made
//! `ET_EXEC`. A symbol the file only uses (`malloc`, `printf`) gets a stub
//! of its own in a `.kire.stubs` section, a trap, named by that symbol,
//! so a call to it reaches the emulator's stand-in of that name; one read
//! through the GOT gets an entry in `.kire.got`. For x86-64, 32-bit x86,
//! AArch64 and 32-bit ARM (ARM and Thumb), with the relocations compilers
//! make for code and data (not TLS).
//!
//! (`link.rs` does AROS's relocatable programs, which its loader runs as
//! they are; this is for objects compiled to compare with a binary.)

const ET_REL: u16 = 1;
const ET_EXEC: u16 = 2;
const SHF_ALLOC: u64 = 2;
const SHF_EXECINSTR: u64 = 4;
const SHF_COMPRESSED: u64 = 0x800;
const SHT_PROGBITS: u32 = 1;
const SHT_SYMTAB: u32 = 2;
const SHT_STRTAB: u32 = 3;
const SHT_RELA: u32 = 4;
const SHT_NOBITS: u32 = 8;
const SHT_REL: u32 = 9;
const SHN_UNDEF: u16 = 0;
const SHN_LORESERVE: u16 = 0xff00;
const SHN_ABS: u16 = 0xfff1;
const SHN_COMMON: u16 = 0xfff2;
const EM_386: u16 = 3;
const EM_ARM: u16 = 40;
const EM_X86_64: u16 = 62;
const EM_AARCH64: u16 = 183;
/// Where the first section goes.
const BASE: u64 = 0x10000;

/// Is this an ELF object file of a machine this lays out?
pub fn wanted(data: &[u8]) -> bool {
    data.len() > 52
        && data[..4] == *b"\x7fELF"
        && data[5] == 1
        && rd(data, 16, 2) == Some(ET_REL as u64)
        && matches!(
            rd(data, 18, 2).map(|m| m as u16),
            Some(EM_386 | EM_ARM | EM_X86_64 | EM_AARCH64)
        )
}

/// Does this ELF object file have multiple non-empty executable sections
/// (e.g. C++ COMDAT `.text.*` or `-ffunction-sections`) whose functions
/// would all collide at section-relative address `0`?
pub fn has_multiple_code_sections(data: &[u8]) -> bool {
    if !wanted(data) {
        return false;
    }
    let b64 = data[4] == 2;
    let (shoff, shentsize, shnum) = if b64 {
        (rd(data, 40, 8), rd(data, 58, 2), rd(data, 60, 2))
    } else {
        (rd(data, 32, 4), rd(data, 46, 2), rd(data, 48, 2))
    };
    let (Some(shoff), Some(shentsize), Some(shnum)) = (shoff, shentsize, shnum) else {
        return false;
    };
    let (shoff, shentsize, shnum) = (shoff as usize, shentsize as usize, shnum as usize);
    let mut code_secs = 0usize;
    for i in 0..shnum {
        let o = shoff.saturating_add(i.saturating_mul(shentsize));
        let (flags, size) = if b64 {
            (rd(data, o + 8, 8), rd(data, o + 32, 8))
        } else {
            (rd(data, o + 8, 4), rd(data, o + 20, 4))
        };
        if let (Some(f), Some(sz)) = (flags, size)
            && (f & SHF_ALLOC != 0)
            && (f & SHF_EXECINSTR != 0)
            && sz > 0
        {
            code_secs += 1;
            if code_secs >= 2 {
                return true;
            }
        }
    }
    false
}

/// An ELF object file (`gcc -c`, a kernel module) laid out as a program to
/// be decompiled and analysed: its sections at addresses of their own (all
/// are at 0 in the file), its relocations applied, what it uses from
/// elsewhere named: a function called gets a stub, as in a program's PLT,
/// a variable a place in `.kire.extern`. Any other data unchanged. Change
/// 1055, `KIRE_OBJECTS_AS_THEY_ARE` (but for one with several sections of
/// code, whose functions would all be at 0).
pub fn laid_out(data: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    let wanted = wanted(data) && (!crate::switches::on("KIRE_OBJECTS_AS_THEY_ARE") || has_multiple_code_sections(data));
    if wanted && let Ok(d) = place(data, BASE, &|_| None, true) {
        return std::borrow::Cow::Owned(d);
    }
    // (A Windows one: `cofflink`, change 1099.)
    if crate::cofflink::wanted(data)
        && !crate::switches::on("KIRE_OBJECTS_AS_THEY_ARE")
        && let Ok(d) = crate::cofflink::laid_out(data)
    {
        return std::borrow::Cow::Owned(d);
    }
    std::borrow::Cow::Borrowed(data)
}

/// Is this an object file `laid_out` (or `link`) made a program of?
pub fn is_laid_out(file: &object::File) -> bool {
    use object::Object;
    matches!(file.format(), object::BinaryFormat::Elf | object::BinaryFormat::Pe) && file.section_by_name(".kire.stubs").is_some()
}

pub(crate) fn rd(d: &[u8], o: usize, n: usize) -> Option<u64> {
    let b = d.get(o..o + n)?;
    let mut v = 0u64;
    for (i, x) in b.iter().enumerate() {
        v |= (*x as u64) << (8 * i);
    }
    Some(v)
}

pub(crate) fn wr(d: &mut [u8], o: usize, n: usize, v: u64) -> Option<()> {
    let b = d.get_mut(o..o + n)?;
    for (i, x) in b.iter_mut().enumerate() {
        *x = (v >> (8 * i)) as u8;
    }
    Some(())
}

struct Sh {
    name: u32,
    typ: u32,
    flags: u64,
    off: usize,
    size: usize,
    link: u32,
    info: u32,
    align: u64,
    entsize: usize,
}

/// The object's bytes laid out as a program (see the module's comment),
/// or why it can't be.
pub fn link(data: &[u8]) -> Result<Vec<u8>, String> {
    link_with(data, BASE, &|_| None)
}

/// `link`, placed at `base`, a symbol it only uses given the address
/// `resolve` has for it (another binary's function or global, where the
/// object is run beside it) before it is given a stub.
pub fn link_with(
    data: &[u8],
    base: u64,
    resolve: &dyn Fn(&str) -> Option<u64>,
) -> Result<Vec<u8>, String> {
    place(data, base, resolve, false)
}

/// `link_with`; `view`: to be read, not run (`laid_out`).
fn place(data: &[u8], base: u64, resolve: &dyn Fn(&str) -> Option<u64>, view: bool) -> Result<Vec<u8>, String> {
    if !wanted(data) {
        return Err("not an ELF object file of x86, x86-64, AArch64 or 32-bit ARM".into());
    }
    let b64 = data[4] == 2;
    let machine = rd(data, 18, 2).unwrap_or(0) as u16;
    let bad = || "a damaged object file".to_string();
    let (shoff, shentsize, shnum, shstrndx) = if b64 {
        (rd(data, 40, 8), rd(data, 58, 2), rd(data, 60, 2), rd(data, 62, 2))
    } else {
        (rd(data, 32, 4), rd(data, 46, 2), rd(data, 48, 2), rd(data, 50, 2))
    };
    let (shoff, shentsize, shnum, shstrndx) = (
        shoff.ok_or_else(bad)? as usize,
        shentsize.ok_or_else(bad)? as usize,
        shnum.ok_or_else(bad)? as usize,
        shstrndx.ok_or_else(bad)? as usize,
    );
    let mut shs = Vec::new();
    for i in 0..shnum {
        let o = shoff + i * shentsize;
        let s = if b64 {
            Sh {
                name: rd(data, o, 4).ok_or_else(bad)? as u32,
                typ: rd(data, o + 4, 4).ok_or_else(bad)? as u32,
                flags: rd(data, o + 8, 8).ok_or_else(bad)?,
                off: rd(data, o + 24, 8).ok_or_else(bad)? as usize,
                size: rd(data, o + 32, 8).ok_or_else(bad)? as usize,
                link: rd(data, o + 40, 4).ok_or_else(bad)? as u32,
                info: rd(data, o + 44, 4).ok_or_else(bad)? as u32,
                align: rd(data, o + 48, 8).ok_or_else(bad)?,
                entsize: rd(data, o + 56, 8).ok_or_else(bad)? as usize,
            }
        } else {
            Sh {
                name: rd(data, o, 4).ok_or_else(bad)? as u32,
                typ: rd(data, o + 4, 4).ok_or_else(bad)? as u32,
                flags: rd(data, o + 8, 4).ok_or_else(bad)?,
                off: rd(data, o + 16, 4).ok_or_else(bad)? as usize,
                size: rd(data, o + 20, 4).ok_or_else(bad)? as usize,
                link: rd(data, o + 24, 4).ok_or_else(bad)? as u32,
                info: rd(data, o + 28, 4).ok_or_else(bad)? as u32,
                align: rd(data, o + 32, 4).ok_or_else(bad)?,
                entsize: rd(data, o + 36, 4).ok_or_else(bad)? as usize,
            }
        };
        shs.push(s);
    }
    let (symtab_i, symtab) = shs
        .iter()
        .enumerate()
        .find(|(_, s)| s.typ == SHT_SYMTAB)
        .ok_or("the object has no symbol table")?;
    let strtab = shs.get(symtab.link as usize).ok_or_else(bad)?;
    let sym_size = if b64 { 24 } else { 16 };
    let nsyms = symtab.size / symtab.entsize.max(sym_size);
    // Each symbol: (name offset, value, shndx, type, file offset).
    let mut syms = Vec::with_capacity(nsyms);
    for k in 0..nsyms {
        let o = symtab.off + k * sym_size;
        let (name, value, info, shndx, size) = if b64 {
            (
                rd(data, o, 4).ok_or_else(bad)? as u32,
                rd(data, o + 8, 8).ok_or_else(bad)?,
                data[o + 4],
                rd(data, o + 6, 2).ok_or_else(bad)? as u16,
                rd(data, o + 16, 8).ok_or_else(bad)?,
            )
        } else {
            (
                rd(data, o, 4).ok_or_else(bad)? as u32,
                rd(data, o + 4, 4).ok_or_else(bad)?,
                data[o + 12],
                rd(data, o + 14, 2).ok_or_else(bad)? as u16,
                rd(data, o + 8, 4).ok_or_else(bad)?,
            )
        };
        syms.push((name, value, shndx, info, size, o));
    }
    let cstr = |base: usize, off: u32| -> String {
        let s = base + off as usize;
        let end = data.get(s..).and_then(|d| d.iter().position(|&b| b == 0)).unwrap_or(0);
        String::from_utf8_lossy(data.get(s..s + end).unwrap_or(&[])).into_owned()
    };
    // Place the sections the program loads, code first, in the file's
    // order; then the common symbols (zeros), the stubs and the GOT.
    let mut vma = vec![0u64; shnum];
    let mut at = base;
    for pass in [true, false] {
        for (i, s) in shs.iter().enumerate() {
            if s.flags & SHF_ALLOC == 0 || s.size == 0 || (s.flags & SHF_EXECINSTR != 0) != pass {
                continue;
            }
            let a = s.align.max(1);
            at = at.div_ceil(a) * a;
            vma[i] = at;
            at += s.size as u64;
        }
    }
    let ptr = if b64 { 8u64 } else { 4 };
    // Common symbols: zeros of their size, after the sections.
    let mut common: Vec<(usize, u64)> = Vec::new();
    for (k, s) in syms.iter().enumerate() {
        if s.2 == SHN_COMMON {
            let a = s.1.max(1);
            at = at.div_ceil(a) * a;
            common.push((k, at));
            at += s.4.max(1);
        }
    }
    let commons_end = at;
    // Stubs: one per symbol used but not defined (16 bytes, a trap).
    at = at.div_ceil(16) * 16;
    let stubs_at = at;
    let mut sym_addr = vec![0u64; nsyms];
    let mut stubs: Vec<(usize, String)> = Vec::new();
    // To be read: a symbol only used is a function where something calls
    // it, else a variable, with room for the members and elements the code
    // may use of it.
    const ROOM: u64 = 0x1000;
    let called = if view { called_symbols(data, b64, machine, &shs, symtab_i) } else { Default::default() };
    let mut externs: Vec<usize> = Vec::new();
    // (Those given an address by `resolve`: absolute symbols after.)
    let mut resolved: Vec<usize> = Vec::new();
    for (k, s) in syms.iter().enumerate() {
        let typ = s.3 & 0xf;
        sym_addr[k] = match s.2 {
            SHN_UNDEF if k > 0 && s.0 != 0 && let Some(a) = resolve(&cstr(strtab.off, s.0)) => {
                resolved.push(k);
                a
            }
            SHN_UNDEF if view && k > 0 && s.0 != 0 && !called.contains(&k) => {
                externs.push(k);
                0
            }
            SHN_UNDEF if k > 0 && s.0 != 0 => {
                let a = stubs_at + 16 * stubs.len() as u64;
                stubs.push((k, cstr(strtab.off, s.0)));
                a
            }
            SHN_UNDEF | SHN_ABS => s.1,
            SHN_COMMON => common.iter().find(|c| c.0 == k).map(|c| c.1).unwrap_or(0),
            x if x < SHN_LORESERVE => {
                // (A section symbol is its section's start.)
                let base = vma.get(x as usize).copied().unwrap_or(0);
                if typ == 3 { base } else { base.wrapping_add(s.1) }
            }
            _ => s.1,
        };
    }
    // A global variable the object defines that `resolve` knows too (the
    // binary's of the same name, where the object runs beside it): the
    // binary's, so a function put in its place shares its data. Kept as
    // (start here, size, the binary's address), for references through
    // the section and an offset (AArch64's `.bss+4`).
    let mut moved: Vec<(u64, u64, u64)> = Vec::new();
    if !crate::switches::on("KIRE_OBJLINK_SHARED_DATA_OFF") {
        for (k, s) in syms.iter().enumerate() {
            let (bind, typ) = (s.3 >> 4, s.3 & 0xf);
            let defined = s.2 != SHN_UNDEF && s.2 != SHN_ABS;
            if bind == 0 || !(typ == 1 || s.2 == SHN_COMMON) || !defined || s.0 == 0 {
                continue;
            }
            if let Some(b) = resolve(&cstr(strtab.off, s.0)) {
                moved.push((sym_addr[k], s.4.max(1), b));
                sym_addr[k] = b;
                resolved.push(k);
            }
        }
    }
    let stubs_size = 16 * stubs.len() as u64;
    at = stubs_at + stubs_size;
    let externs_at = at.div_ceil(ROOM) * ROOM;
    if !externs.is_empty() {
        for (n, &k) in externs.iter().enumerate() {
            sym_addr[k] = externs_at + ROOM * n as u64;
        }
        at = externs_at + ROOM * externs.len() as u64;
    }
    let externs_size = at.saturating_sub(externs_at) * u64::from(!externs.is_empty());
    // The GOT: an entry per symbol read through it, found from the
    // relocations first.
    let got_reloc = |t: u32| match machine {
        EM_X86_64 => matches!(t, 9 | 41 | 42),
        EM_386 => matches!(t, 3 | 43),
        EM_AARCH64 => matches!(t, 311 | 312),
        EM_ARM => matches!(t, 26 | 96),
        _ => false,
    };
    let rel_ent = |s: &Sh| -> usize {
        match (b64, s.typ == SHT_RELA) {
            (true, true) => 24,
            (true, false) => 16,
            (false, true) => 12,
            (false, false) => 8,
        }
    };
    let reloc = |s: &Sh, k: usize| -> Option<(u64, usize, u32, Option<i64>)> {
        let o = s.off + k * rel_ent(s);
        let r_off = rd(data, o, ptr as usize)?;
        let info = rd(data, o + ptr as usize, ptr as usize)?;
        let (sym, typ) = if b64 {
            ((info >> 32) as usize, (info & 0xffff_ffff) as u32)
        } else {
            ((info >> 8) as usize, (info & 0xff) as u32)
        };
        let addend = (s.typ == SHT_RELA).then(|| {
            let a = rd(data, o + 2 * ptr as usize, ptr as usize).unwrap_or(0);
            if b64 { a as i64 } else { a as u32 as i32 as i64 }
        });
        Some((r_off, sym, typ, addend))
    };
    let mut got_of: std::collections::BTreeMap<usize, u64> = Default::default();
    for s in &shs {
        if (s.typ != SHT_REL && s.typ != SHT_RELA) || s.link as usize != symtab_i {
            continue;
        }
        for k in 0..s.size / rel_ent(s) {
            if let Some((_, sym, typ, _)) = reloc(s, k)
                && got_reloc(typ)
                && !got_of.contains_key(&sym)
            {
                let n = got_of.len() as u64;
                got_of.insert(sym, n);
            }
        }
    }
    at = at.div_ceil(16) * 16;
    let got_at = at;
    let got_size = ptr * got_of.len() as u64;
    // The GOT's contents: each symbol's address.
    let mut got = vec![0u8; got_size as usize];
    for (sym, n) in &got_of {
        wr(&mut got, (n * ptr) as usize, ptr as usize, sym_addr[*sym]);
    }
    let got_entry = |sym: usize| got_of.get(&sym).map(|n| got_at + n * ptr);
    // Apply the relocations.
    let mut out = data.to_vec();
    let mut unknown: std::collections::BTreeSet<u32> = Default::default();
    for s in &shs {
        if (s.typ != SHT_REL && s.typ != SHT_RELA) || s.link as usize != symtab_i {
            continue;
        }
        let Some(target) = shs.get(s.info as usize) else { continue };
        // (To be read, the debug information too, whose addresses are as
        // the symbols': an object built with `-g` had lost its prototypes
        // and types since 1055. Not a compressed one's, whose relocations
        // are of what it holds. Change 1101, `KIRE_OBJECT_DEBUG_AS_IT_IS`.)
        let debug = view
            && target.flags & (SHF_ALLOC | SHF_COMPRESSED) == 0
            && shs.get(shstrndx).is_some_and(|n| cstr(n.off, target.name).starts_with(".debug_"))
            && !crate::switches::on("KIRE_OBJECT_DEBUG_AS_IT_IS");
        if target.typ == SHT_NOBITS || target.flags & SHF_ALLOC == 0 && !debug {
            continue;
        }
        for k in 0..s.size / rel_ent(s) {
            let Some((r_off, sym, typ, addend)) = reloc(s, k) else { continue };
            let r_off = r_off as usize;
            let at_file = target.off + r_off;
            let p = vma[s.info as usize].wrapping_add(r_off as u64);
            let mut sv = sym_addr.get(sym).copied().unwrap_or(0);
            // (Through a section symbol into a variable moved above.)
            if let (Some(a), Some(st)) = (addend, syms.get(sym))
                && st.3 & 0xf == 3
            {
                let t = sv.wrapping_add(a as u64);
                if let Some((from, _, to)) = moved.iter().find(|(f, n, _)| t >= *f && t < f + n) {
                    sv = to.wrapping_add(t - from).wrapping_sub(a as u64);
                }
            }
            if view && !debug && relax(&mut out, machine, typ, at_file, p, sv, got_at, addend) {
                continue;
            }
            let g = got_entry(sym).unwrap_or(0);
            if !apply(&mut out, machine, typ, at_file, p, sv, g, got_at, addend) {
                unknown.insert(typ);
            }
        }
    }
    if !unknown.is_empty() && !view {
        return Err(format!(
            "relocations of a kind this doesn't apply (machine {machine}, types {})",
            unknown.iter().map(|t| t.to_string()).collect::<Vec<_>>().join(", ")
        ));
    }
    // The symbols at their addresses: a symbol used but not defined is
    // now a function in the stubs (its section the stubs' index, given
    // below).
    let stubs_index = shnum as u64;
    let commons_index = shnum as u64 + 2;
    let externs_index = shnum as u64 + 4;
    for (k, s) in syms.iter().enumerate() {
        let o = s.5;
        let is_stub = stubs.iter().any(|x| x.0 == k);
        if b64 {
            wr(&mut out, o + 8, 8, sym_addr[k]);
        } else {
            wr(&mut out, o + 4, 4, sym_addr[k]);
        }
        let (shndx_off, info_off, size_off, size_n) =
            if b64 { (o + 6, o + 4, o + 16, 8) } else { (o + 14, o + 12, o + 8, 4) };
        if is_stub {
            wr(&mut out, shndx_off, 2, stubs_index);
            // Global, a function, 16 bytes.
            out[info_off] = 0x12;
            wr(&mut out, size_off, size_n, 16);
        } else if externs.contains(&k) {
            wr(&mut out, shndx_off, 2, externs_index);
            // (A variable, of no size known.)
            out[info_off] = (s.3 & 0xf0) | 1;
        } else if s.2 == SHN_COMMON {
            wr(&mut out, shndx_off, 2, commons_index);
            out[info_off] = (s.3 & 0xf0) | 1;
        } else if resolved.contains(&k) {
            wr(&mut out, shndx_off, 2, SHN_ABS as u64);
        }
    }
    // The new sections' data: stubs (a trap each), the GOT, and the new
    // section names, at the file's end; then the section headers again
    // with three more.
    let trap: &[u8] = match machine {
        EM_X86_64 | EM_386 => &[0xcc; 16],
        EM_AARCH64 => &[0x00, 0x00, 0x20, 0xd4, 0x00, 0x00, 0x20, 0xd4, 0x00, 0x00, 0x20, 0xd4, 0x00, 0x00, 0x20, 0xd4],
        _ => &[0xf0, 0x00, 0xf0, 0xe7, 0xf0, 0x00, 0xf0, 0xe7, 0xf0, 0x00, 0xf0, 0xe7, 0xf0, 0x00, 0xf0, 0xe7],
    };
    let align = |v: &mut Vec<u8>, a: usize| {
        while !v.len().is_multiple_of(a) {
            v.push(0);
        }
    };
    align(&mut out, 16);
    let stubs_off = out.len();
    for _ in &stubs {
        out.extend_from_slice(trap);
    }
    align(&mut out, 16);
    let got_off = out.len();
    out.extend_from_slice(&got);
    // Section names: the old table's, then the new ones.
    let shstr = shs.get(shstrndx).ok_or_else(bad)?;
    let mut names = data.get(shstr.off..shstr.off + shstr.size).ok_or_else(bad)?.to_vec();
    let mut add_name = |n: &str| -> u32 {
        let o = names.len() as u32;
        names.extend_from_slice(n.as_bytes());
        names.push(0);
        o
    };
    let n_stubs = add_name(".kire.stubs");
    let n_got = add_name(".kire.got");
    let n_common = add_name(".kire.common");
    let n_shstr = add_name(".kire.shstrtab");
    let n_externs = add_name(".kire.extern");
    let names_off = out.len();
    out.extend_from_slice(&names);
    align(&mut out, 8);
    let new_shoff = out.len();
    let header = |out: &mut Vec<u8>, name: u32, typ: u32, flags: u64, addr: u64, off: usize, size: u64, link: u32, info: u32, align: u64, es: u64| {
        if b64 {
            for (v, n) in [
                (name as u64, 4),
                (typ as u64, 4),
                (flags, 8),
                (addr, 8),
                (off as u64, 8),
                (size, 8),
                (link as u64, 4),
                (info as u64, 4),
                (align, 8),
                (es, 8),
            ] {
                let mut b = vec![0u8; n];
                wr(&mut b, 0, n, v);
                out.extend_from_slice(&b);
            }
        } else {
            for v in [name as u64, typ as u64, flags, addr, off as u64, size, link as u64, info as u64, align, es] {
                out.extend_from_slice(&(v as u32).to_le_bytes());
            }
        }
    };
    for (i, s) in shs.iter().enumerate() {
        // The relocations done: left as sections nothing loads or reads.
        let typ = if s.typ == SHT_REL || s.typ == SHT_RELA { SHT_PROGBITS } else { s.typ };
        let flags = if s.typ == SHT_REL || s.typ == SHT_RELA { 0 } else { s.flags };
        header(&mut out, s.name, typ, flags, vma[i], s.off, s.size as u64, s.link, s.info, s.align, s.entsize as u64);
    }
    header(&mut out, n_stubs, SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, stubs_at, stubs_off, stubs_size, 0, 0, 16, 0);
    header(&mut out, n_got, SHT_PROGBITS, SHF_ALLOC | 1, got_at, got_off, got_size, 0, 0, 16, 0);
    let common_start = common.iter().map(|c| c.1).min().unwrap_or(commons_end);
    header(&mut out, n_common, SHT_NOBITS, SHF_ALLOC | 1, common_start, got_off, commons_end - common_start, 0, 0, 16, 0);
    header(&mut out, n_shstr, SHT_STRTAB, 0, 0, names_off, names.len() as u64, 0, 0, 1, 0);
    if !externs.is_empty() {
        header(&mut out, n_externs, SHT_NOBITS, SHF_ALLOC | 1, externs_at, got_off, externs_size, 0, 0, 16, 0);
    }
    let new_shnum = shnum as u64 + 4 + u64::from(!externs.is_empty());
    // An executable, entered at `.text` (or the first code).
    let entry = shs
        .iter()
        .enumerate()
        .find(|(i, s)| vma[*i] != 0 && cstr(shstr.off, s.name) == ".text")
        .or_else(|| shs.iter().enumerate().find(|(i, s)| vma[*i] != 0 && s.flags & SHF_EXECINSTR != 0))
        .map(|(i, _)| vma[i])
        .unwrap_or(0);
    wr(&mut out, 16, 2, ET_EXEC as u64);
    if b64 {
        wr(&mut out, 24, 8, entry);
        wr(&mut out, 40, 8, new_shoff as u64);
        wr(&mut out, 60, 2, new_shnum);
        wr(&mut out, 62, 2, shnum as u64 + 3);
    } else {
        wr(&mut out, 24, 4, entry);
        wr(&mut out, 32, 4, new_shoff as u64);
        wr(&mut out, 48, 2, new_shnum);
        wr(&mut out, 50, 2, shnum as u64 + 3);
    }
    // (For looking at: the laid-out file written where asked.)
    if let Some(p) = crate::switches::var_os("KIRE_OBJLINK_DUMP") {
        let _ = std::fs::write(p, &out);
    }
    Ok(out)
}

/// An address read from the GOT made the address itself, as a linker does
/// for a symbol of the program (`mov rax, [rip+x@GOTPCREL]` is `lea rax,
/// [rip+x]`, `ldr x0, [x0, :got_lo12:x]` an `add`), so the code reads as in
/// one. False: not such a relocation or instruction.
#[allow(clippy::too_many_arguments)]
pub(crate) fn relax(out: &mut [u8], machine: u16, typ: u32, o: usize, p: u64, s: u64, got: u64, addend: Option<i64>) -> bool {
    let (s, p, got) = (s as i64, p as i64, got as i64);
    let op = |out: &[u8], n: usize| o.checked_sub(n).and_then(|k| out.get(k)).copied().unwrap_or(0);
    match (machine, typ) {
        (EM_X86_64, 9 | 41 | 42) => {
            let v = s + addend.unwrap_or(0) - p;
            match (op(out, 2), op(out, 1)) {
                // `mov reg, [rip+d]`: `lea`.
                (0x8b, m) if m & 0xc7 == 0x05 => {
                    out[o - 2] = 0x8d;
                    wr(out, o, 4, v as u64).is_some()
                }
                // `call [rip+d]`: `call`, a prefix filling the byte left.
                (0xff, 0x15) => {
                    out[o - 2] = 0x67;
                    out[o - 1] = 0xe8;
                    wr(out, o, 4, v as u64).is_some()
                }
                // `jmp [rip+d]`: `jmp`, and a `nop`.
                (0xff, 0x25) => {
                    out[o - 2] = 0xe9;
                    wr(out, o - 1, 4, (v + 1) as u64).is_some() && wr(out, o + 3, 1, 0x90).is_some()
                }
                _ => false,
            }
        }
        // `mov reg, [ebx+x@GOT]`: `lea reg, [ebx+x@GOTOFF]`.
        (EM_386, 3 | 43) if op(out, 2) == 0x8b && op(out, 1) & 0xc0 == 0x80 => {
            let a = addend.unwrap_or_else(|| rd(out, o, 4).unwrap_or(0) as u32 as i32 as i64);
            out[o - 2] = 0x8d;
            wr(out, o, 4, (s + a - got) as u64).is_some()
        }
        (EM_AARCH64, 311) => apply(out, machine, 275, o, p as u64, s as u64, 0, 0, addend),
        // `ldr xt, [xn, #lo]`: `add xt, xn, #lo`.
        (EM_AARCH64, 312) => {
            let ins = rd(out, o, 4).unwrap_or(0) as u32;
            if ins & 0xffc0_0000 != 0xf940_0000 {
                return false;
            }
            let v = (s + addend.unwrap_or(0)) as u32 & 0xfff;
            wr(out, o, 4, u64::from(0x9100_0000 | v << 10 | ins & 0x3ff)).is_some()
        }
        _ => false,
    }
}

/// The symbols something calls or jumps to, by the relocations of the
/// code's calls (and the instruction, where a kind serves both).
fn called_symbols(data: &[u8], b64: bool, machine: u16, shs: &[Sh], symtab: usize) -> std::collections::BTreeSet<usize> {
    let ptr = if b64 { 8 } else { 4 };
    let mut out = std::collections::BTreeSet::new();
    for s in shs.iter().filter(|s| matches!(s.typ, SHT_REL | SHT_RELA) && s.link as usize == symtab) {
        let Some(target) = shs.get(s.info as usize) else { continue };
        let ent = ptr * if s.typ == SHT_RELA { 3 } else { 2 };
        for k in 0..s.size / ent {
            let o = s.off + k * ent;
            let (Some(at), Some(info)) = (rd(data, o, ptr), rd(data, o + ptr, ptr)) else { continue };
            let (sym, typ) = if b64 { ((info >> 32) as usize, info as u32) } else { ((info >> 8) as usize, (info & 0xff) as u32) };
            let before = |n: usize| data.get((target.off + at as usize).wrapping_sub(n)).copied().unwrap_or(0);
            let near = matches!(before(1), 0xe8 | 0xe9) || before(2) == 0x0f && before(1) & 0xf0 == 0x80;
            let through = before(2) == 0xff && matches!(before(1), 0x15 | 0x25 | 0x90..=0x97 | 0xa0..=0xa7);
            let calls = target.flags & SHF_EXECINSTR != 0
                && match machine {
                    EM_X86_64 => typ == 4 || typ == 2 && near || matches!(typ, 9 | 41 | 42) && through,
                    EM_386 => typ == 4 || typ == 2 && near || matches!(typ, 3 | 43) && through,
                    EM_AARCH64 => matches!(typ, 279 | 280 | 282 | 283),
                    _ => matches!(typ, 1 | 10 | 27..=30 | 51),
                };
            if calls {
                out.insert(sym);
            }
        }
    }
    out
}

/// One relocation applied at `o` (file offset; `p` its address): `s` the
/// symbol's address, `g` its GOT entry's, `got` the GOT's start, `addend`
/// RELA's (None: REL, the addend in the bytes). False: a kind not done.
#[allow(clippy::too_many_arguments)]
fn apply(out: &mut [u8], machine: u16, typ: u32, o: usize, p: u64, s: u64, g: u64, got: u64, addend: Option<i64>) -> bool {
    let a32 = |out: &[u8]| addend.unwrap_or_else(|| rd(out, o, 4).unwrap_or(0) as u32 as i32 as i64);
    let w32 = |out: &mut [u8], v: i64| wr(out, o, 4, v as u64).is_some();
    let w64 = |out: &mut [u8], v: i64| wr(out, o, 8, v as u64).is_some();
    let (s, g, p, got) = (s as i64, g as i64, p as i64, got as i64);
    match machine {
        EM_X86_64 => {
            let a = addend.unwrap_or(0);
            match typ {
                0 => true,
                1 => w64(out, s + a),
                2 | 4 => w32(out, s + a - p),
                9 | 41 | 42 => w32(out, g + a - p),
                10 | 11 => w32(out, s + a),
                24 => w64(out, s + a - p),
                _ => false,
            }
        }
        EM_386 => {
            let a = a32(out);
            match typ {
                0 => true,
                1 => w32(out, s + a),
                2 | 4 => w32(out, s + a - p),
                // GOT32/GOT32X: the entry's offset in the GOT; GOTOFF:
                // from the GOT; GOTPC: the GOT from here.
                3 | 43 => w32(out, g + a - got),
                9 => w32(out, s + a - got),
                10 => w32(out, got + a - p),
                _ => false,
            }
        }
        EM_AARCH64 => {
            let a = addend.unwrap_or(0);
            let ins = rd(out, o, 4).unwrap_or(0) as u32;
            let page = |x: i64| x & !0xfff;
            let put = |out: &mut [u8], v: u32| wr(out, o, 4, v as u64).is_some();
            let imm12 = |out: &mut [u8], v: i64, shift: u32| {
                let v = ((v & 0xfff) >> shift) as u32;
                put(out, (ins & !(0xfff << 10)) | (v << 10))
            };
            let adr = |out: &mut [u8], v: i64| {
                let v = v as u32;
                put(out, (ins & !((3 << 29) | (0x7ffff << 5))) | ((v & 3) << 29) | (((v >> 2) & 0x7ffff) << 5))
            };
            match typ {
                0 | 256 => true,
                257 => w64(out, s + a),
                258 => w32(out, s + a),
                260 => w64(out, s + a - p),
                261 => w32(out, s + a - p),
                274 => adr(out, s + a - p),
                275 | 276 => adr(out, (page(s + a) - page(p)) >> 12),
                277 | 278 => imm12(out, s + a, 0),
                284 => imm12(out, s + a, 1),
                285 => imm12(out, s + a, 2),
                286 => imm12(out, s + a, 3),
                299 => imm12(out, s + a, 4),
                279 => put(out, (ins & !(0x3fff << 5)) | ((((s + a - p) >> 2) as u32 & 0x3fff) << 5)),
                280 => put(out, (ins & !(0x7ffff << 5)) | ((((s + a - p) >> 2) as u32 & 0x7ffff) << 5)),
                282 | 283 => put(out, (ins & !0x3ff_ffff) | (((s + a - p) >> 2) as u32 & 0x3ff_ffff)),
                // MOVW_UABS_G0..G3 (and _NC): 16 bits at a time.
                263..=270 => {
                    let n = (typ - 263) / 2;
                    let v = (((s + a) as u64) >> (16 * n)) as u32 & 0xffff;
                    put(out, (ins & !(0xffff << 5)) | (v << 5))
                }
                311 => adr(out, (page(g + a) - page(p)) >> 12),
                312 => imm12(out, g + a, 3),
                _ => false,
            }
        }
        EM_ARM => {
            let ins = rd(out, o, 4).unwrap_or(0) as u32;
            let put = |out: &mut [u8], v: u32| wr(out, o, 4, v as u64).is_some();
            // A Thumb pair: the two halfwords as one value, first in the
            // high half.
            let thumb = |out: &[u8]| -> u32 {
                let h1 = rd(out, o, 2).unwrap_or(0) as u32;
                let h2 = rd(out, o + 2, 2).unwrap_or(0) as u32;
                (h1 << 16) | h2
            };
            let put_thumb = |out: &mut [u8], v: u32| {
                wr(out, o, 2, (v >> 16) as u64).is_some() && wr(out, o + 2, 2, (v & 0xffff) as u64).is_some()
            };
            match typ {
                0 => true,
                2 => w32(out, s + a32(out)),
                3 => w32(out, s + a32(out) - p),
                // GOTOFF32: from the GOT; BASE_PREL: the GOT from here;
                // GOT_BREL: the entry from the GOT; GOT_PREL: from here.
                24 => w32(out, s + a32(out) - got),
                25 => w32(out, got + a32(out) - p),
                26 => w32(out, g + a32(out) - got),
                // PREL31 (the unwinding tables'): the top bit kept.
                42 => {
                    let a = addend.unwrap_or((((ins & 0x7fff_ffff) << 1) as i32 >> 1) as i64);
                    put(out, (ins & 0x8000_0000) | (((s + a - p) as u32) & 0x7fff_ffff))
                }
                96 => w32(out, g + a32(out) - p),
                // CALL, JUMP24, PC24: imm24 words.
                1 | 28 | 29 => {
                    let a = addend.unwrap_or(((((ins & 0xff_ffff) << 8) as i32) >> 6) as i64);
                    let v = ((s & !1) + a - p) >> 2;
                    put(out, (ins & 0xff00_0000) | (v as u32 & 0xff_ffff))
                }
                // MOVW_ABS_NC, MOVT_ABS: imm4:imm12.
                43 | 44 => {
                    let a = addend.unwrap_or((((ins >> 4) & 0xf000) | (ins & 0xfff)) as i16 as i64);
                    let v = (s + a) as u32;
                    let v = if typ == 44 { v >> 16 } else { v & 0xffff };
                    put(out, (ins & 0xfff0_f000) | ((v & 0xf000) << 4) | (v & 0xfff))
                }
                // THM_CALL, THM_JUMP24: BL/B.W's S:J1:J2:imm10:imm11.
                10 | 30 => {
                    let t = thumb(out);
                    let a = addend.unwrap_or_else(|| {
                        let s_ = (t >> 26) & 1;
                        let (j1, j2) = ((t >> 13) & 1, (t >> 11) & 1);
                        let (i1, i2) = (!(j1 ^ s_) & 1, !(j2 ^ s_) & 1);
                        let imm = (s_ << 24) | (i1 << 23) | (i2 << 22) | (((t >> 16) & 0x3ff) << 12) | ((t & 0x7ff) << 1);
                        ((imm << 7) as i32 >> 7) as i64
                    });
                    let v = ((s & !1) + a - p) as u32;
                    let s_ = (v >> 24) & 1;
                    let (i1, i2) = ((v >> 23) & 1, (v >> 22) & 1);
                    let (j1, j2) = ((!(i1 ^ s_)) & 1, (!(i2 ^ s_)) & 1);
                    let hi = (t >> 16) & 0xf800 | (s_ << 10) | ((v >> 12) & 0x3ff);
                    let lo = (t & 0xd000) | (j1 << 13) | (j2 << 11) | ((v >> 1) & 0x7ff);
                    put_thumb(out, (hi << 16) | lo)
                }
                // THM_MOVW_ABS_NC, THM_MOVT_ABS: i:imm4 and imm3:imm8.
                47 | 48 => {
                    let t = thumb(out);
                    let a = addend.unwrap_or_else(|| {
                        let imm = (((t >> 16) & 0xf) << 12) | (((t >> 26) & 1) << 11) | (((t >> 12) & 7) << 8) | (t & 0xff);
                        imm as i16 as i64
                    });
                    let v = (s + a) as u32;
                    let v = if typ == 48 { v >> 16 } else { v & 0xffff };
                    let t = (t & 0xfbf0_8f00) | (((v >> 12) & 0xf) << 16) | (((v >> 11) & 1) << 26) | (((v >> 8) & 7) << 12) | (v & 0xff);
                    put_thumb(out, t)
                }
                // V4BX: nothing to do.
                40 => true,
                _ => false,
            }
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal ELF64 x86-64 `ET_REL` object with two COMDAT code sections
    /// (`.text._Z3foov` and `.text._Z3barv`), both at section-relative offset 0,
    /// where `foo` has an `R_X86_64_PLT32` call relocation to `bar`.
    fn make_two_comdat_elf64() -> Vec<u8> {
        let mut buf = Vec::new();
        // ELF64 header (64 bytes), shoff patched at the end.
        buf.extend_from_slice(&[
            0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ]);
        buf.extend_from_slice(&ET_REL.to_le_bytes()); // e_type
        buf.extend_from_slice(&EM_X86_64.to_le_bytes()); // e_machine
        buf.extend_from_slice(&1u32.to_le_bytes()); // e_version
        buf.extend_from_slice(&0u64.to_le_bytes()); // e_entry
        buf.extend_from_slice(&0u64.to_le_bytes()); // e_phoff
        buf.extend_from_slice(&0u64.to_le_bytes()); // e_shoff (patched)
        buf.extend_from_slice(&0u32.to_le_bytes()); // e_flags
        buf.extend_from_slice(&64u16.to_le_bytes()); // e_ehsize
        buf.extend_from_slice(&0u16.to_le_bytes()); // e_phentsize
        buf.extend_from_slice(&0u16.to_le_bytes()); // e_phnum
        buf.extend_from_slice(&64u16.to_le_bytes()); // e_shentsize
        buf.extend_from_slice(&7u16.to_le_bytes()); // e_shnum (null + 2 text + rela + symtab + strtab + shstrtab)
        buf.extend_from_slice(&6u16.to_le_bytes()); // e_shstrndx

        // Section 1: .text._Z3foov: `call rel32; ret`
        let foo_off = buf.len() as u64;
        buf.extend_from_slice(&[0xe8, 0, 0, 0, 0, 0xc3]);
        let foo_sz = 6u64;

        // Section 2: .text._Z3barv: `mov eax, 42; ret`
        let bar_off = buf.len() as u64;
        buf.extend_from_slice(&[0xb8, 42, 0, 0, 0, 0xc3]);
        let bar_sz = 6u64;

        // Section 3: .rela.text._Z3foov (1 entry: r_offset=1, sym=2 (`_Z3barv`), type=4 (R_X86_64_PLT32), addend=-4)
        while !buf.len().is_multiple_of(8) {
            buf.push(0);
        }
        let rela_off = buf.len() as u64;
        buf.extend_from_slice(&1u64.to_le_bytes()); // r_offset
        buf.extend_from_slice(&((2u64 << 32) | 4u64).to_le_bytes()); // r_info
        buf.extend_from_slice(&(-4i64).to_le_bytes()); // r_addend
        let rela_sz = 24u64;

        // Section 4: .symtab (3 symbols: null, _Z3foov in sec 1, _Z3barv in sec 2)
        let sym_off = buf.len() as u64;
        let push_sym = |b: &mut Vec<u8>, name: u32, info: u8, shndx: u16, val: u64, sz: u64| {
            b.extend_from_slice(&name.to_le_bytes());
            b.push(info);
            b.push(0);
            b.extend_from_slice(&shndx.to_le_bytes());
            b.extend_from_slice(&val.to_le_bytes());
            b.extend_from_slice(&sz.to_le_bytes());
        };
        push_sym(&mut buf, 0, 0, 0, 0, 0);
        push_sym(&mut buf, 1, (1 << 4) | 2, 1, 0, foo_sz); // STB_GLOBAL | STT_FUNC
        push_sym(&mut buf, 9, (1 << 4) | 2, 2, 0, bar_sz);
        let sym_sz = 3 * 24u64;

        // Section 5: .strtab
        let str_off = buf.len() as u64;
        let strtab = b"\0_Z3foov\0_Z3barv\0";
        buf.extend_from_slice(strtab);
        let str_sz = strtab.len() as u64;

        // Section 6: .shstrtab
        let shstr_off = buf.len() as u64;
        let shstrtab = b"\0.text._Z3foov\0.text._Z3barv\0.rela.text._Z3foov\0.symtab\0.strtab\0.shstrtab\0";
        buf.extend_from_slice(shstrtab);
        let shstr_sz = shstrtab.len() as u64;

        while !buf.len().is_multiple_of(8) {
            buf.push(0);
        }
        let shoff = buf.len() as u64;
        wr(&mut buf, 40, 8, shoff).unwrap();

        let push_sh = |b: &mut Vec<u8>, name: u32, typ: u32, flags: u64, off: u64, sz: u64, link: u32, info: u32, align: u64, entsz: u64| {
            b.extend_from_slice(&name.to_le_bytes());
            b.extend_from_slice(&typ.to_le_bytes());
            b.extend_from_slice(&flags.to_le_bytes());
            b.extend_from_slice(&0u64.to_le_bytes()); // sh_addr
            b.extend_from_slice(&off.to_le_bytes());
            b.extend_from_slice(&sz.to_le_bytes());
            b.extend_from_slice(&link.to_le_bytes());
            b.extend_from_slice(&info.to_le_bytes());
            b.extend_from_slice(&align.to_le_bytes());
            b.extend_from_slice(&entsz.to_le_bytes());
        };
        push_sh(&mut buf, 0, 0, 0, 0, 0, 0, 0, 0, 0);
        push_sh(&mut buf, 1, SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, foo_off, foo_sz, 0, 0, 16, 0);
        push_sh(&mut buf, 15, SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, bar_off, bar_sz, 0, 0, 16, 0);
        push_sh(&mut buf, 29, SHT_RELA, 0, rela_off, rela_sz, 4, 1, 8, 24);
        push_sh(&mut buf, 48, SHT_SYMTAB, 0, sym_off, sym_sz, 5, 1, 8, 24);
        push_sh(&mut buf, 56, SHT_STRTAB, 0, str_off, str_sz, 0, 0, 1, 0);
        push_sh(&mut buf, 64, SHT_STRTAB, 0, shstr_off, shstr_sz, 0, 0, 1, 0);
        buf
    }

    #[test]
    fn comdat_object_sections_get_distinct_addresses_and_resolved_calls() {
        let raw = make_two_comdat_elf64();
        assert!(has_multiple_code_sections(&raw));
        let laid = laid_out(&raw);
        let obj = crate::model::Obj::parse("comdat.o", &laid).expect("parse laid-out COMDAT object");
        assert!(!obj.relocatable);
        let fx = crate::functions::find(&obj, true, None);
        let foo = fx.list.iter().find(|f| f.name.as_deref() == Some("_Z3foov")).expect("foo");
        let bar = fx.list.iter().find(|f| f.name.as_deref() == Some("_Z3barv")).expect("bar");
        assert_ne!(foo.address, bar.address, "COMDAT functions must not collide at 0");
        assert!(foo.address >= BASE && bar.address >= BASE);
        assert!(
            fx.calls.iter().any(|c| c.target == Some(bar.address)),
            "relocated call from foo to bar should resolve to bar's VMA"
        );
    }
}
