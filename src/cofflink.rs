//! Laying out a Windows object file (`cl /c`, clang's and MinGW's) as a
//! program, to be read: what `objlink` does for ELF. Its sections are
//! joined as a linker does (`.text$mn`, `.text$x`), each at an address of
//! its own, the relocations applied, the unwind table sorted, and the file
//! made a PE image, whose calling conventions and tables are Windows'.
//! What it uses from elsewhere: a function gets a stub in `.kire.stubs`,
//! a variable a place in `.kire.extern`, both by name; what it reaches
//! through `__imp_` is called by itself. x64, x86 and ARM64; `/bigobj` too.
//! Change 1099, `KIRE_OBJECTS_AS_THEY_ARE`.

use std::collections::{BTreeMap, BTreeSet};

use crate::objlink::{rd, relax, wr};

const X64: u16 = 0x8664;
const X86: u16 = 0x14c;
const ARM64: u16 = 0xaa64;
/// The image's first section, from where it is put (`base_of`).
const PAGE: u64 = 0x1000;
/// Room for the members and elements the code may use of a variable that
/// is elsewhere.
const ROOM: u64 = 0x1000;

const CODE: u32 = 0x20;
const DATA: u32 = 0x40;
const ZEROS: u32 = 0x80;
const INFO: u32 = 0x200;
const REMOVE: u32 = 0x800;
const DISCARD: u32 = 0x200_0000;
const EXEC: u32 = 0x2000_0000;
const READ: u32 = 0x4000_0000;
const WRITE: u32 = 0x8000_0000;

/// Where a linker puts a program of the machine's.
fn base_of(machine: u16) -> u64 {
    if machine == X86 { 0x40_0000 } else { 0x1_4000_0000 }
}

/// The variables' sizes, which the file's symbols say by where the next is
/// and an image's don't: (address, size), kept in a section of its own,
/// `.kire.sizes`.
pub fn sizes(file: &object::File) -> crate::hmap::HashMap<u64, u64> {
    use object::{Object, ObjectSection};
    let Some(s) = file.section_by_name(".kire.sizes") else { return Default::default() };
    let n = |c: &[u8], k: usize| rd(c, k, 4).unwrap_or(0);
    s.data().unwrap_or(&[]).as_chunks::<8>().0.iter().map(|c| (s.address() - n(c, 0), n(c, 4))).collect()
}

struct Header {
    machine: u16,
    sections: usize,
    /// The section headers' start.
    at: usize,
    symbols: usize,
    count: usize,
    /// A symbol's size: 18, 20 in `/bigobj`.
    each: usize,
}

fn header(d: &[u8]) -> Option<Header> {
    let n = |o, w| rd(d, o, w);
    let h = if n(0, 2)? == 0 && n(2, 2)? == 0xffff && n(4, 2)? >= 2 {
        Header {
            machine: n(6, 2)? as u16,
            sections: n(44, 4)? as usize,
            at: 56,
            symbols: n(48, 4)? as usize,
            count: n(52, 4)? as usize,
            each: 20,
        }
    } else {
        // (No optional header, not an executable image.)
        if n(16, 2)? != 0 || n(18, 2)? & 2 != 0 {
            return None;
        }
        Header {
            machine: n(0, 2)? as u16,
            sections: n(2, 2)? as usize,
            at: 20,
            symbols: n(8, 4)? as usize,
            count: n(12, 4)? as usize,
            each: 18,
        }
    };
    let fits = h.sections > 0
        && h.at + h.sections * 40 <= d.len()
        && h.symbols > 0
        && h.symbols.checked_add(h.count.checked_mul(h.each)?)? <= d.len();
    (matches!(h.machine, X64 | X86 | ARM64) && fits).then_some(h)
}

/// Is this a Windows object file of a machine this lays out?
pub fn wanted(data: &[u8]) -> bool {
    header(data).is_some()
}

struct Section {
    name: String,
    flags: u32,
    align: u64,
    off: usize,
    size: usize,
    /// (offset, symbol, kind)
    relocs: Vec<(usize, usize, u16)>,
}

struct Symbol {
    name: String,
    value: u64,
    section: i32,
    typ: u16,
    class: u8,
    /// A weak one's symbol to use when nothing defines it.
    default: Option<usize>,
    /// A section's own symbol, a file's name, or what an extra record is.
    hidden: bool,
}

/// A section of the image: the object's that make it, and where.
struct Out {
    name: String,
    flags: u32,
    rva: u64,
    bytes: Vec<u8>,
    /// Its size in memory, where more than the bytes.
    size: u64,
}

/// A linker's own names for constants, pieces of unwind data and labels:
/// not what a program's symbols have, and the value says more.
fn made_up(n: &str) -> bool {
    n.starts_with('$') || n.starts_with("??_C@") || ["__real@", "__xmm@", "__ymm@", "__mask@", ".L", "L_MergedGlobals"].iter().any(|p| n.starts_with(p))
        // (32-bit C++'s tables.)
        || ["__ehfuncinfo$", "__unwindtable$", "__tryblocktable$", "__catchsym$"].iter().any(|p| n.starts_with(p))
}

/// A piece of a function the compiler made a function of: the function,
/// and which, `Scan_dtor_2` of `?dtor$2@?0??Scan@@YAXXZ@4HA`, `Scan_unwind_0`
/// of 32 bits' `__unwindfunclet$?Scan@@YAXXZ$0`.
fn piece(n: &str) -> Option<String> {
    let (what, of, k) = if let Some(r) = n.strip_prefix('?')
        && let Some((head, rest)) = r.split_once("@?0?")
        && let Some((what, k)) = head.split_once('$')
        && matches!(what, "catch" | "dtor" | "fin" | "filt")
    {
        (what, rest.strip_suffix("@4HA").unwrap_or(rest), k)
    } else if let Some(r) = n.strip_prefix("__unwindfunclet$") {
        let (of, k) = r.rsplit_once('$')?;
        ("unwind", of, k)
    } else if let Some(r) = n.strip_prefix("__catch$") {
        let (of, k) = r.rsplit_once('$')?;
        ("catch", of, k)
    } else {
        ("ehhandler", n.trim_start_matches('_').strip_prefix("ehhandler$")?, "")
    };
    let d = crate::symbols::demangle_any(of);
    let of = crate::decompile::qualified_name(&d);
    Some(if k.is_empty() { format!("{of}_{what}") } else { format!("{of}_{what}_{k}") })
}

/// A variable's name as C++ has it: `total` of `?total@@3HA`,
/// `_OptionsStorage` of a function's own, `YAML::TokenNames`; and a C
/// function's of 32 bits, `Sleep` of `_Sleep@4`, with the bytes it takes
/// off the stack.
fn plain(n: &str, x86: bool) -> (String, Option<u32>) {
    if let Some(p) = piece(n) {
        return (p, None);
    }
    // (Whether a function's own variable is made yet: `?$TSS0@?1??f...`.)
    if let Some(r) = n.strip_prefix("?$TSS") {
        return (format!("TSS{}", r.split('@').next().unwrap_or("")), None);
    }
    if let Some(r) = n.strip_prefix('?').filter(|r| !r.starts_with(['?', '$'])) {
        // (What follows the scopes: a letter for a function, 0 to 4 for a
        // variable, 4 for a function's own.)
        let own = r.contains("@?") && r.contains("@4");
        let data = own
            || r.split("@@").skip(1).any(|t| t.starts_with(['0', '1', '2', '3'])) && !crate::symbols::demangle_any(n).contains('(');
        if data && let Ok(d) = msvc_demangler::demangle(n, msvc_demangler::DemangleFlags::NAME_ONLY) {
            let d = d.rsplit("'::").next().unwrap_or(&d);
            let d = if own { d.split('`').next().unwrap_or(d) } else { d };
            if !d.is_empty() && !d.contains(['`', '\'', ' ']) {
                return (d.to_string(), None);
            }
        }
        return (n.to_string(), None);
    }
    if !x86 || n.starts_with('?') {
        return (n.to_string(), None);
    }
    let Some(r) = n.strip_prefix('_').filter(|r| !r.is_empty()) else { return (n.to_string(), None) };
    match r.rsplit_once('@') {
        Some((b, k)) if !b.is_empty() && !b.contains('@') && k.parse::<u32>().is_ok() => (b.to_string(), k.parse().ok()),
        _ => (r.to_string(), None),
    }
}

/// The object as a program to be read, or why it can't be.
pub fn laid_out(d: &[u8]) -> Result<Vec<u8>, String> {
    let bad = || "a damaged object file".to_string();
    let h = header(d).ok_or("not a Windows object file of x64, x86 or ARM64")?;
    let (x64, arm) = (h.machine == X64, h.machine == ARM64);
    let base = base_of(h.machine);
    let ptr = if h.machine == X86 { 4u64 } else { 8 };
    let strings = h.symbols + h.count * h.each;
    let string = |o: usize| -> String {
        let s = d.get(strings + o..).unwrap_or(&[]);
        String::from_utf8_lossy(&s[..s.iter().position(|&b| b == 0).unwrap_or(0)]).into_owned()
    };
    let short = |o: usize| -> String {
        let s = d.get(o..o + 8).unwrap_or(&[]);
        String::from_utf8_lossy(&s[..s.iter().position(|&b| b == 0).unwrap_or(s.len())]).into_owned()
    };
    let n = |o: usize, w: usize| rd(d, o, w).ok_or_else(bad);

    let mut secs: Vec<Section> = Vec::new();
    for i in 0..h.sections {
        let o = h.at + 40 * i;
        let name = short(o);
        let name = match name.strip_prefix('/').and_then(|x| x.parse().ok()) {
            Some(k) => string(k),
            None => name,
        };
        let flags = n(o + 36, 4)? as u32;
        let (size, off, rel) = (n(o + 16, 4)? as usize, n(o + 20, 4)? as usize, n(o + 24, 4)? as usize);
        let mut count = n(o + 32, 2)? as usize;
        let mut first = 0;
        // (More than 65,535: the first one's address says how many.)
        if flags & 0x0100_0000 != 0 && count == 0xffff {
            count = n(rel, 4)? as usize;
            first = 1;
        }
        let mut relocs = Vec::new();
        for k in first..count {
            let r = rel + 10 * k;
            relocs.push((n(r, 4)? as usize, n(r + 4, 4)? as usize, n(r + 8, 2)? as u16));
        }
        if flags & ZEROS == 0 && d.get(off..off.saturating_add(size)).is_none() {
            return Err(bad());
        }
        let align = match flags >> 20 & 15 {
            0 => 16,
            k => 1 << (k - 1),
        };
        secs.push(Section { name, flags, align, off, size, relocs });
    }

    let mut syms: Vec<Symbol> = Vec::new();
    let mut k = 0;
    while k < h.count {
        let o = h.symbols + k * h.each;
        let name = if n(o, 4)? == 0 { string(n(o + 4, 4)? as usize) } else { short(o) };
        let (section, t) = if h.each == 20 { (n(o + 12, 4)? as i32, o + 16) } else { (n(o + 12, 2)? as i16 as i32, o + 14) };
        let (typ, class, more) = (n(t, 2)? as u16, n(t + 2, 1)? as u8, n(t + 3, 1)? as usize);
        let value = n(o + 8, 4)?;
        let own = class == 3 && value == 0 && more > 0 && typ == 0;
        let default = if class == 105 && more > 0 { Some(n(o + h.each, 4)? as usize) } else { None };
        syms.push(Symbol { name, value, section, typ, class, default, hidden: own || class == 103 });
        for _ in 0..more {
            syms.push(Symbol { name: String::new(), value: 0, section: 0, typ: 0, class: 0, default: None, hidden: true });
        }
        k += 1 + more;
    }

    // The sections of one name up to its `$` are one, in the order of what
    // follows it; code first.
    let kept = |s: &Section| {
        s.flags & (INFO | REMOVE) == 0
            && s.size > 0
            && ![".debug$", ".sxdata", ".chks64", ".voltbl", ".llvm", ".gfids", ".giats", ".drectve"].iter().any(|p| s.name.starts_with(p))
    };
    let mut groups: Vec<(String, Vec<usize>)> = Vec::new();
    for pass in [true, false] {
        for (i, s) in secs.iter().enumerate() {
            if !kept(s) || (s.flags & (CODE | EXEC) != 0) != pass {
                continue;
            }
            let name = s.name.split('$').next().unwrap_or("").to_string();
            match groups.iter_mut().find(|g| g.0 == name) {
                Some(g) => g.1.push(i),
                None => groups.push((name, vec![i])),
            }
        }
    }
    let mut outs: Vec<Out> = Vec::new();
    // Each section's place: which of the image's, and how far into it.
    let mut place: Vec<Option<(usize, u64)>> = vec![None; secs.len()];
    let mut rva = PAGE;
    for (name, mut list) in groups {
        list.sort_by(|a, b| secs[*a].name.cmp(&secs[*b].name));
        let code = secs[list[0]].flags & (CODE | EXEC) != 0;
        let zeros = list.iter().all(|&i| secs[i].flags & ZEROS != 0);
        let (mut bytes, mut size, mut flags) = (Vec::new(), 0u64, 0);
        for &i in &list {
            let s = &secs[i];
            size = size.div_ceil(s.align) * s.align;
            place[i] = Some((outs.len(), size));
            size += s.size as u64;
            flags |= s.flags;
            if !zeros {
                let start = (size - s.size as u64) as usize;
                bytes.resize(start, if code && !arm { 0xcc } else { 0 });
                match s.flags & ZEROS {
                    0 => bytes.extend_from_slice(&d[s.off..s.off + s.size]),
                    _ => bytes.resize(size as usize, 0),
                }
            }
        }
        outs.push(Out { name, flags: flags & (CODE | DATA | ZEROS | DISCARD | EXEC | READ | WRITE), rva, bytes, size });
        rva = (rva + size.max(1)).div_ceil(PAGE) * PAGE;
    }

    // Which symbols something calls or jumps to.
    let bytes_at = |i: usize, o: usize, w: usize| -> Option<u64> { rd(d, secs[i].off.checked_add(o)?, w) };
    let mut called: BTreeSet<usize> = BTreeSet::new();
    let mut last: BTreeSet<usize> = BTreeSet::new();
    for (i, s) in secs.iter().enumerate().filter(|x| x.1.flags & (CODE | EXEC) != 0 && x.1.flags & ZEROS == 0) {
        for &(o, sym, kind) in &s.relocs {
            let hit = match h.machine {
                ARM64 => matches!(kind, 3 | 15 | 16),
                _ => {
                    let rel = if x64 { kind == 4 } else { kind == 0x14 };
                    rel && o >= 1
                        && (matches!(bytes_at(i, o - 1, 1), Some(0xe8 | 0xe9))
                            || o >= 2 && bytes_at(i, o - 2, 1) == Some(0x0f) && matches!(bytes_at(i, o - 1, 1), Some(0x80..=0x8f)))
                }
            };
            if hit {
                called.insert(sym);
                // (A call with nothing after it but a trap, the section's
                // end or a jump table: one that doesn't return, `exit`,
                // `luaG_ordererror`.)
                let table = |a: usize| syms.iter().any(|x| x.section == i as i32 + 1 && x.value == a as u64 && x.name.starts_with("__swt"));
                let after = match h.machine {
                    ARM64 => {
                        kind == 3
                            && bytes_at(i, o, 4).is_some_and(|x| x >> 31 == 1)
                            && (bytes_at(i, o + 4, 4) == Some(0xd43e_0000) || o + 4 == s.size || table(o + 4))
                    }
                    _ => {
                        let pad = s.relocs.iter().find(|r| h.machine == X86 && r.2 == 6 && (o + 4..o + 8).contains(&r.0)).is_some_and(|r| {
                            matches!(d.get(s.off + o + 4..s.off + r.0), Some([] | [0x90] | [0x66, 0x90] | [0x8b, 0xff] | [0x8d, 0x49, 0] | [0x0f, 0x1f, 0]))
                        });
                        bytes_at(i, o - 1, 1) == Some(0xe8) && (bytes_at(i, o + 4, 1) == Some(0xcc) || o + 4 == s.size || pad)
                    }
                };
                if after {
                    last.insert(sym);
                }
            }
        }
    }

    // Where each symbol is: here, a common one (zeros of its size), one of
    // elsewhere.
    let mut addr: Vec<Option<u64>> = vec![None; syms.len()];
    for (k, s) in syms.iter().enumerate() {
        if s.section > 0
            && let Some(Some((o, at))) = place.get(s.section as usize - 1)
        {
            addr[k] = Some(base + outs[*o].rva + at + s.value);
        } else if s.section == -1 {
            addr[k] = Some(s.value);
        } else if h.machine == X86 && s.section == 0 && s.name == "__tls_array" {
            // (The C runtime's: where the thread's block has its variables.)
            addr[k] = Some(0x2c);
        }
    }
    let by_name: BTreeMap<&str, usize> =
        syms.iter().enumerate().filter(|(k, s)| addr[*k].is_some() && !s.hidden && s.class == 2).map(|(k, s)| (s.name.as_str(), k)).collect();
    for (k, s) in syms.iter().enumerate() {
        if addr[k].is_none() && s.section == 0 {
            addr[k] = by_name.get(s.name.as_str()).and_then(|&x| addr[x]).or_else(|| s.default.and_then(|x| addr.get(x).copied().flatten()));
        }
    }
    let mut common = Vec::new();
    let mut commons = 0u64;
    let (mut stubs, mut externs): (Vec<String>, Vec<String>) = Default::default();
    // `__imp_` symbols: what each is the pointer to.
    let imp = |s: &str| -> Option<String> {
        let n = s.strip_prefix("__imp_")?;
        Some(n.to_string())
    };
    let used: BTreeSet<usize> = secs.iter().filter(|s| kept(s)).flat_map(|s| s.relocs.iter().map(|r| r.1)).collect();
    enum Where {
        Common(u64),
        Stub(usize),
        Extern(usize),
        /// A pointer to another: the index of its slot.
        Slot(usize),
    }
    let mut slots: Vec<Result<u64, usize>> = Vec::new();
    let mut others: BTreeMap<usize, Where> = BTreeMap::new();
    let index = |v: &mut Vec<String>, n: &str| -> usize {
        v.iter().position(|x| x == n).unwrap_or_else(|| {
            v.push(n.to_string());
            v.len() - 1
        })
    };
    for (k, s) in syms.iter().enumerate() {
        if addr[k].is_some() || s.hidden || s.section != 0 {
            continue;
        }
        let w = if s.value > 0 && s.class == 2 {
            let a = s.value.next_power_of_two().min(16);
            commons = commons.div_ceil(a) * a;
            common.push((s.name.clone(), commons, s.value));
            commons += s.value;
            Where::Common(commons - s.value)
        } else if !used.contains(&k) {
            continue;
        } else if let Some(n) = imp(&s.name) {
            slots.push(match by_name.get(n.as_str()).and_then(|&x| addr[x]) {
                Some(a) => Ok(a),
                None => Err(index(&mut stubs, &n)),
            });
            Where::Slot(slots.len() - 1)
        } else if called.contains(&k) || s.typ >> 4 == 2 {
            Where::Stub(index(&mut stubs, &s.name))
        } else {
            Where::Extern(index(&mut externs, &s.name))
        };
        others.insert(k, w);
    }
    let mut more = |name: &str, flags: u32, size: u64| -> u64 {
        if size == 0 {
            return 0;
        }
        outs.push(Out { name: name.into(), flags, rva, bytes: Vec::new(), size });
        let at = base + rva;
        rva = (rva + size).div_ceil(PAGE) * PAGE;
        at
    };
    // (The stubs always: they say what the file is, `objlink::is_laid_out`.)
    let common_at = more(".kire.common", ZEROS | READ | WRITE, commons);
    let stubs_at = more(".kire.stubs", CODE | EXEC | READ, 16 * stubs.len().max(1) as u64);
    let got_at = more(".kire.got", DATA | READ, ptr * slots.len() as u64);
    let externs_at = more(".kire.extern", ZEROS | READ | WRITE, ROOM * externs.len() as u64);
    let stub = |i: usize| stubs_at + 16 * i as u64;
    // (Of a slot, what it points to.)
    let mut through: BTreeMap<usize, u64> = BTreeMap::new();
    for (&k, w) in &others {
        addr[k] = Some(match *w {
            Where::Common(o) => common_at + o,
            Where::Stub(i) => stub(i),
            Where::Extern(i) => externs_at + ROOM * i as u64,
            Where::Slot(i) => {
                through.insert(k, slots[i].unwrap_or_else(stub));
                got_at + ptr * i as u64
            }
        });
    }
    for o in &mut outs {
        if o.name == ".kire.stubs" {
            let trap: [u8; 4] = if arm { [0, 0, 0x20, 0xd4] } else { [0xcc; 4] };
            o.bytes = trap.repeat(o.size as usize / 4);
            // (One that doesn't return: a loop, which
            // `Ctx::known_noreturn` reads so.)
            for (k, w) in &others {
                if let Where::Stub(i) = w
                    && last.contains(k)
                {
                    let code: &[u8] = if arm { &[0, 0, 0, 0x14] } else { &[0xeb, 0xfe] };
                    o.bytes[16 * i..16 * i + code.len()].copy_from_slice(code);
                }
            }
            // (32-bit: one that takes its arguments off the stack does.)
            for (i, n) in stubs.iter().enumerate() {
                if let (_, Some(k)) = plain(n, h.machine == X86)
                    && k > 0
                    && o.bytes[16 * i] == 0xcc
                {
                    o.bytes[16 * i] = 0xc2;
                    wr(&mut o.bytes, 16 * i + 1, 2, k as u64);
                }
            }
        } else if o.name == ".kire.got" {
            o.bytes = slots.iter().flat_map(|s| s.unwrap_or_else(stub).to_le_bytes()[..ptr as usize].to_vec()).collect();
        }
    }

    // The relocations.
    for (i, s) in secs.iter().enumerate() {
        let Some((o, at)) = place[i].filter(|_| s.flags & ZEROS == 0) else { continue };
        for &(r, sym, kind) in &s.relocs {
            let Some(Some(a)) = addr.get(sym).copied() else { continue };
            let out_rva = outs[o].rva;
            let p = base + out_rva + at + r as u64;
            let (b, x) = (&mut outs[o].bytes, at as usize + r);
            if let Some(&to) = through.get(&sym)
                && itself(b, h.machine, kind, x, p, to)
            {
                continue;
            }
            // (From its section's start: thread-locals, debug information.)
            let of = syms[sym].section;
            let of = place.get((of - 1) as usize).copied().flatten().filter(|_| of > 0);
            let start = of.map_or(a, |(o, _)| base + outs[o].rva);
            apply(&mut outs[o].bytes, h.machine, kind, x, p, a, (start, of.map_or(0, |x| x.0 as u64 + 1)));
        }
    }
    // The unwind table in the order of its functions, as a linker leaves it.
    let each = if arm { 8 } else { 12 };
    if h.machine != X86
        && let Some(t) = outs.iter_mut().find(|o| o.name == ".pdata")
    {
        let mut list: Vec<Vec<u8>> = t.bytes.chunks_exact(each).filter(|c| c.iter().any(|&b| b != 0)).map(<[u8]>::to_vec).collect();
        list.sort_by_key(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]));
        t.bytes = list.concat();
        t.size = t.bytes.len() as u64;
    }

    // A variable's size: up to the next symbol of its section, or the end.
    let mut starts: BTreeMap<i32, BTreeSet<u64>> = BTreeMap::new();
    for s in syms.iter().filter(|s| s.section > 0) {
        starts.entry(s.section).or_default().insert(s.value);
    }
    let size_of = |s: &Symbol| -> u64 {
        let end = secs.get(s.section as usize - 1).map_or(0, |x| x.size as u64);
        let next = starts.get(&s.section).and_then(|x| x.range(s.value + 1..).next().copied());
        next.unwrap_or(end).min(end).saturating_sub(s.value)
    };

    // The symbols, without a linker's own.
    let mut names = vec![0u8; 4];
    let mut table: Vec<u8> = Vec::new();
    let mut said: Vec<(u64, u64)> = Vec::new();
    let mut put = |names: &mut Vec<u8>, name: &str, at: u64, size: u64, typ: u16, class: u8| {
        // (The last section that starts at or before it.)
        let Some((i, o)) = outs.iter().enumerate().rev().find(|(_, o)| base + o.rva <= at) else { return };
        let name = plain(name, h.machine == X86).0;
        table.extend_from_slice(&[0; 4]);
        table.extend_from_slice(&(names.len() as u32).to_le_bytes());
        names.extend_from_slice(name.as_bytes());
        names.push(0);
        if size > 0 {
            said.push((at, size));
        }
        table.extend_from_slice(&((at - base - o.rva) as u32).to_le_bytes());
        table.extend_from_slice(&(i as u16 + 1).to_le_bytes());
        table.extend_from_slice(&typ.to_le_bytes());
        table.extend_from_slice(&[class, 0]);
    };
    for (k, s) in syms.iter().enumerate() {
        if s.section > 0 && !s.hidden && matches!(s.class, 2 | 3) && !made_up(&s.name)
            && let Some(a) = addr[k]
        {
            put(&mut names, &s.name, a, if s.typ >> 4 == 2 { 0 } else { size_of(s) }, s.typ, s.class);
        }
    }
    for (n, o, size) in &common {
        put(&mut names, n, common_at + o, *size, 0, 2);
    }
    for (i, n) in stubs.iter().enumerate() {
        put(&mut names, n, stub(i), 0, 0x20, 2);
    }
    for (i, n) in externs.iter().enumerate() {
        put(&mut names, n, externs_at + ROOM * i as u64, 0, 0, 2);
    }

    // (As distances back from there.)
    let sizes: Vec<u8> = said.iter().flat_map(|&(a, size)| [(base + rva - a) as u32, size as u32].map(u32::to_le_bytes).concat()).collect();
    if !sizes.is_empty() {
        let size = sizes.len() as u64;
        outs.push(Out { name: ".kire.sizes".into(), flags: INFO | DATA | DISCARD | READ, rva, bytes: sizes, size });
        rva = (rva + size).div_ceil(PAGE) * PAGE;
    }

    // The image.
    let opt = if ptr == 8 { 240 } else { 224 };
    let mut out = vec![0u8; 64 + 24 + opt + 40 * outs.len()];
    let mut set = |o: usize, w: usize, v: u64| {
        wr(&mut out, o, w, v);
    };
    set(0, 2, 0x5a4d);
    set(60, 4, 64);
    set(64, 4, 0x4550);
    set(68, 2, h.machine as u64);
    set(70, 2, outs.len() as u64);
    set(80, 4, table.len() as u64 / 18);
    set(84, 2, opt as u64);
    set(86, 2, if ptr == 8 { 0x22 } else { 0x102 });
    let oh = 88;
    set(oh, 2, if ptr == 8 { 0x20b } else { 0x10b });
    set(oh + 20, 4, PAGE);
    if ptr == 8 {
        set(oh + 24, 8, base);
    } else {
        set(oh + 28, 4, base);
    }
    set(oh + 32, 4, PAGE);
    set(oh + 36, 4, 0x200);
    set(oh + 40, 2, 6);
    set(oh + 48, 2, 6);
    set(oh + 56, 4, rva);
    set(oh + 60, 4, 0x200);
    // (A console program's: no window's start-up is looked for.)
    set(oh + 68, 2, 3);
    let dirs = oh + if ptr == 8 { 112 } else { 96 };
    set(dirs - 4, 4, 16);
    if h.machine != X86
        && let Some(t) = outs.iter().find(|o| o.name == ".pdata")
    {
        set(dirs + 24, 4, t.rva);
        set(dirs + 28, 4, t.size);
    }
    let mut at = (64 + 24 + opt + 40 * outs.len()).div_ceil(0x200) * 0x200;
    let mut offs = Vec::new();
    for (i, o) in outs.iter().enumerate() {
        let sh = oh + opt + 40 * i;
        let raw = o.bytes.len().div_ceil(0x200) * 0x200;
        set(sh + 8, 4, o.size);
        set(sh + 12, 4, o.rva);
        set(sh + 16, 4, raw as u64);
        set(sh + 20, 4, if raw > 0 { at as u64 } else { 0 });
        set(sh + 36, 4, o.flags as u64);
        offs.push(at);
        at += raw;
    }
    set(76, 4, at as u64);
    for (i, o) in outs.iter().enumerate() {
        let sh = oh + opt + 40 * i;
        let field = if o.name.len() <= 8 {
            o.name.clone()
        } else {
            let f = format!("/{}", names.len());
            names.extend_from_slice(o.name.as_bytes());
            names.push(0);
            f
        };
        out[sh..sh + field.len().min(8)].copy_from_slice(&field.as_bytes()[..field.len().min(8)]);
    }
    for (o, off) in outs.iter().zip(offs) {
        out.resize(off.max(out.len()), 0);
        out.extend_from_slice(&o.bytes);
    }
    out.resize(at, 0);
    let len = names.len() as u32;
    names[..4].copy_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&table);
    out.extend_from_slice(&names);
    if let Some(p) = crate::switches::var_os("KIRE_OBJLINK_DUMP") {
        let _ = std::fs::write(p, &out);
    }
    Ok(out)
}

/// What is reached through a pointer the loader fills (`call
/// [__imp_Sleep]`) reached by itself, as `objlink::relax` does for a GOT.
fn itself(out: &mut [u8], machine: u16, kind: u16, o: usize, p: u64, to: u64) -> bool {
    const EM_AARCH64: u16 = 183;
    match (machine, kind) {
        (X64, 4) if o >= 2 => {
            let rel = |out: &mut [u8], o: usize, p: u64| wr(out, o, 4, to.wrapping_sub(p + 4) as u32 as u64);
            match (out[o - 2], out[o - 1]) {
                // `call [rip+x]`, `jmp [rip+x]`: the same length, a `nop`.
                (0xff, 0x15) => {
                    // (A `rex.W` before it, `48 ff 15`, stays as it is.)
                    out[o - 2] = 0xe8;
                    wr(out, o - 1, 4, to.wrapping_sub(p + 3) as u32 as u64);
                    out[o + 3] = 0x90;
                    true
                }
                (0xff, 0x25) => {
                    out[o - 2] = 0xe9;
                    wr(out, o - 1, 4, to.wrapping_sub(p + 3) as u32 as u64);
                    out[o + 3] = 0xcc;
                    true
                }
                (0x8b, m) if m & 0xc7 == 5 => {
                    out[o - 2] = 0x8d;
                    rel(out, o, p);
                    true
                }
                _ => false,
            }
        }
        (X86, 6) if o >= 1 => match (if o >= 2 { out[o - 2] } else { 0 }, out[o - 1]) {
            (0xff, 0x15) => {
                out[o - 2] = 0xe8;
                wr(out, o - 1, 4, to.wrapping_sub(p + 3) as u32 as u64);
                out[o + 3] = 0x90;
                true
            }
            (0xff, 0x25) => {
                out[o - 2] = 0xe9;
                wr(out, o - 1, 4, to.wrapping_sub(p + 3) as u32 as u64);
                out[o + 3] = 0xcc;
                true
            }
            // `mov esi, [x]`, `mov eax, [x]`: `mov esi, x`.
            (0x8b, m) if m & 0xc7 == 5 => {
                out[o - 2] = 0xc7;
                out[o - 1] = 0xc0 | m >> 3 & 7;
                wr(out, o, 4, to);
                true
            }
            (_, 0xa1) => {
                out[o - 1] = 0xb8;
                wr(out, o, 4, to);
                true
            }
            _ => false,
        },
        (ARM64, 4) => {
            apply(out, machine, 4, o, p, to, (0, 0));
            true
        }
        (ARM64, 7) => relax(out, EM_AARCH64, 312, o, p, to, 0, Some(0)),
        _ => false,
    }
}

/// One relocation: `o` its place in the bytes and `p` its address, `s` the
/// symbol's, `of` that one's section: its address and number.
fn apply(out: &mut [u8], machine: u16, kind: u16, o: usize, p: u64, s: u64, of: (u64, u64)) -> Option<()> {
    let n4 = |out: &[u8]| rd(out, o, 4).map(|v| v as u32 as i32 as i64 as u64);
    let add4 = |out: &mut [u8], v: u64| {
        let a = n4(out)?;
        wr(out, o, 4, a.wrapping_add(v) as u32 as u64)
    };
    let section = |out: &mut [u8]| wr(out, o, 2, of.1);
    match (machine, kind) {
        (X64, 1) | (ARM64, 14) => {
            let a = rd(out, o, 8)?;
            wr(out, o, 8, a.wrapping_add(s))
        }
        (X64, 2) | (X86, 6) | (ARM64, 1) => add4(out, s),
        (X64, 3) | (X86, 7) | (ARM64, 2) => add4(out, s.wrapping_sub(base_of(machine))),
        // (`REL32_1` to `_5`: so many bytes of the instruction after it.)
        (X64, 4..=9) => add4(out, s.wrapping_sub(p + kind as u64)),
        (X86, 0x14) | (ARM64, 17) => add4(out, s.wrapping_sub(p + 4)),
        (X64 | X86, 10) | (ARM64, 13) => section(out),
        (X64 | X86, 11) | (ARM64, 8) => add4(out, s.wrapping_sub(of.0)),
        (ARM64, _) => {
            let i = rd(out, o, 4)? as u32;
            let field = |i: u32, at: u32, bits: u32, v: u64| i & !(((1u32 << bits) - 1) << at) | ((v as u32) & ((1 << bits) - 1)) << at;
            let signed = |i: u32, at: u32, bits: u32| ((i as i32) << (32 - at - bits) >> (32 - bits)) as i64 as u64;
            let low = |v: u64, scaled: bool| {
                let sh = if !scaled { 0 } else if i & 0x0480_0000 == 0x0480_0000 { 4 } else { i >> 30 };
                let a = ((i >> 10 & 0xfff) as u64) << sh;
                field(i, 10, 12, (v.wrapping_add(a) & 0xfff) >> sh)
            };
            let new = match kind {
                3 => field(i, 0, 26, s.wrapping_sub(p).wrapping_add(signed(i, 0, 26) << 2) >> 2),
                15 => field(i, 5, 19, s.wrapping_sub(p).wrapping_add(signed(i, 5, 19) << 2) >> 2),
                16 => field(i, 5, 14, s.wrapping_sub(p).wrapping_add(signed(i, 5, 14) << 2) >> 2),
                4 | 5 => {
                    let a = signed(i, 5, 19) << 2 | (i >> 29 & 3) as u64;
                    let t = s.wrapping_add(a);
                    let v = if kind == 4 { (t & !0xfff).wrapping_sub(p & !0xfff) >> 12 } else { t.wrapping_sub(p) };
                    field(field(i, 29, 2, v), 5, 19, v >> 2)
                }
                6 => low(s, false),
                7 => low(s, true),
                9 => low(s.wrapping_sub(of.0), false),
                10 => low(s.wrapping_sub(of.0) >> 12, false),
                11 => low(s.wrapping_sub(of.0), true),
                _ => return None,
            };
            wr(out, o, 4, new as u64)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::plain;

    #[test]
    fn names_as_the_source_has_them() {
        for (raw, want) in [
            ("?total@@3HA", "total"),
            ("?TokenNames@YAML@@3QBV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@B", "YAML::TokenNames"),
            ("?_errorNames@XMLDocument@tinyxml2@@0PAPEBDA", "tinyxml2::XMLDocument::_errorNames"),
            ("?_OptionsStorage@?1??__local_stdio_printf_options@@9@4_KA", "_OptionsStorage"),
            ("?$TSS0@?1??Comment@Exp@YAML@@YA?BVRegEx@3@XZ@4HA", "TSS0"),
            ("?e@?1??Key@Exp@YAML@@YAAEBVRegEx@3@XZ@4V43@B", "e"),
            ("?dtor$2@?0??Scan@Scanner@YAML@@QEAAXXZ@4HA", "YAML::Scanner::Scan_dtor_2"),
            ("?fin$0@?0?main@4HA", "main_fin_0"),
            ("?ask@@YAHAEBUShape@@@Z", "?ask@@YAHAEBUShape@@@Z"),
            ("??_7Box@@6B@", "??_7Box@@6B@"),
        ] {
            assert_eq!(plain(raw, false).0, want, "{raw}");
        }
        assert_eq!(plain("_Sleep@4", true), ("Sleep".to_string(), Some(4)));
        assert_eq!(plain("_main", true).0, "main");
        assert_eq!(plain("__unwindfunclet$?Scan@@YAXXZ$6", true).0, "Scan_unwind_6");
        assert_eq!(plain("___ehhandler$?Scan@@YAXXZ", true).0, "Scan_ehhandler");
    }
}
