//! Known constants: the tables and numbers algorithms are built from (AES's
//! S-box and T-tables, SHA-2's round constants and initial values, MD5's
//! sines, CRC tables, the base64 alphabet, deflate's length and distance
//! bases), found in a binary's data and in its code's immediates, and the
//! functions that use them: what a stripped binary's `sub_4a2f0` does when
//! it reads `Te0` (AES) or adds `0xd76aa478` (MD5).
//!
//! A table counts where its first entries are in the data, in a row (the
//! function is the one whose code takes an address within the table); a
//! set of numbers where a function's code holds several of them as
//! immediates (one alone could be anything).
//!
//! The constants are text (`consts.txt`, built in; its first lines say the
//! form; change 698), so more can be read at run time without a new
//! build: a project keeps files of them (`db PROJECT consts add FILE`,
//! `src/db/consts.rs`; change 699).

use crate::model::Obj;
use std::sync::OnceLock;

/// What a constant stands for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Algo {
    /// The tag of the functions that use it (`aes`, `sha256`, `crc32`).
    pub id: String,
    /// The kind of behaviour (`crypto`, `checksum`, `encoding`,
    /// `compression`): the behaviour tag it adds to.
    pub kind: String,
    /// What a function using it is likely named (any of these, ignoring
    /// case, in its name: how a finding is checked against symbols).
    pub names: Vec<String>,
    /// What a nameless function using it is guessed to be called (`guess=`;
    /// the id where not given): `guess_sha256_block`.
    pub guess: String,
}

/// A table in data: its first entries (enough to tell it), each `width`
/// bytes, and how long the whole table is, in bytes (what a function's
/// address into it may point at).
#[derive(Clone, Debug)]
struct Table {
    name: String,
    algo: Algo,
    start: Vec<u64>,
    width: u8,
    len: u64,
}

impl Table {
    /// Its first entries as bytes in a byte order.
    fn bytes(&self, big: bool) -> Vec<u8> {
        let w = self.width as usize;
        self.start
            .iter()
            .flat_map(|v| {
                let b = v.to_le_bytes();
                let mut x = b[..w].to_vec();
                if big {
                    x.reverse();
                }
                x
            })
            .collect()
    }
}

/// Numbers a function's code holds as immediates: `min` of them at least
/// (distinct) for it to count.
#[derive(Clone, Debug)]
struct Imms {
    name: String,
    algo: Algo,
    /// The numbers, each with its width (4, or 8 for `movabs`).
    words: Vec<(u64, u8)>,
    min: usize,
    /// Sets that, found in the same function, say it is another
    /// algorithm (RIPEMD-160 uses SHA-1's numbers too; SHA-512's hold
    /// SHA-256's in their high halves).
    unless: Vec<String>,
}

/// A set of known constants: what one file holds.
#[derive(Clone, Debug, Default)]
pub struct Set {
    algos: Vec<(String, Algo)>,
    tables: Vec<Table>,
    imms: Vec<Imms>,
}

impl Set {
    /// How many tables and sets of numbers it has.
    pub fn counts(&self) -> (usize, usize) {
        (self.tables.len(), self.imms.len())
    }

    /// How many algorithms it names.
    pub fn algos(&self) -> usize {
        self.algos.len()
    }

    /// An algorithm by its id (the tag findings carry).
    pub fn algo_by_id(&self, id: &str) -> Option<&Algo> {
        self.algos.iter().map(|a| &a.1).find(|a| a.id == id)
    }

    /// Several sets as one (what a file read after them may refer to).
    pub fn merged(sets: &[&Set]) -> Set {
        let mut out = Set::default();
        for s in sets {
            for a in &s.algos {
                out.algos.retain(|x| x.0 != a.0);
                out.algos.push(a.clone());
            }
            out.tables.extend(s.tables.iter().cloned());
            out.imms.extend(s.imms.iter().cloned());
        }
        out
    }
}

/// The constants built in (`consts.txt`).
pub fn builtin() -> &'static Set {
    static S: OnceLock<Set> = OnceLock::new();
    S.get_or_init(|| parse(include_str!("consts.txt"), "consts.txt", &Set::default()).expect("consts.txt"))
}

/// One entry being read: its line, its kind, its header and its values.
type Entry = (usize, String, String, Vec<String>);

/// A table or a set of numbers, read into `set` (or an error in `errs`).
fn finish(set: &mut Set, errs: &mut Vec<String>, known: &Set, file: &str, e: Entry) {
    let (line, kind, head, vals) = e;
    let err = |m: String| format!("{file}:{line}: {m}");
    let Some((name, rest)) = head.split_once('|') else {
        errs.push(err(format!("`{kind} NAME | key=value ...` expected")));
        return;
    };
    let name = name.trim().to_string();
    if name.is_empty() {
        errs.push(err("a name expected before `|`".into()));
        return;
    }
    // (`unless=` last: its names may hold spaces.)
    let (keys, unless) = match rest.split_once("unless=") {
        Some((k, u)) => (k, Some(u)),
        None => (rest, None),
    };
    let mut kv: Vec<(&str, &str)> = Vec::new();
    for w in keys.split_whitespace() {
        match w.split_once('=') {
            Some(x) => kv.push(x),
            None => {
                errs.push(err(format!("`key=value` expected, not `{w}`")));
                return;
            }
        }
    }
    let get = |k: &str| kv.iter().find(|x| x.0 == k).map(|x| x.1);
    let algo = match get("algo") {
        Some(l) => match set.algos.iter().chain(known.algos.iter()).find(|x| x.0 == l) {
            Some(a) => a.1.clone(),
            None => {
                errs.push(err(format!("no algorithm `{l}` (an `algo {l} ...` line before it)")));
                return;
            }
        },
        None => {
            errs.push(err("`algo=LABEL` expected".into()));
            return;
        }
    };
    let joined = vals.join(" ");
    if kind == "table" {
        let width: u8 = match get("width").and_then(|w| w.parse().ok()) {
            Some(w @ (1 | 2 | 4 | 8)) => w,
            _ => {
                errs.push(err("`width=` 1, 2, 4 or 8 expected".into()));
                return;
            }
        };
        let Some(len) = get("length").and_then(|w| w.parse::<u64>().ok()) else {
            errs.push(err("`length=BYTES` expected".into()));
            return;
        };
        let start: Vec<u64> = if let Some(t) = joined.trim().strip_prefix('"').and_then(|t| t.strip_suffix('"')) {
            if width != 1 {
                errs.push(err("text needs width=1".into()));
                return;
            }
            t.bytes().map(u64::from).collect()
        } else {
            let mut out = Vec::new();
            for v in joined.split_whitespace() {
                match u64::from_str_radix(v, 16) {
                    Ok(x) if width == 8 || x < 1u64 << (8 * width as u32) => out.push(x),
                    _ => {
                        errs.push(err(format!("`{v}` is not a hexadecimal number of {width} bytes")));
                        return;
                    }
                }
            }
            out
        };
        // (Fewer bytes match anywhere.)
        if start.len() * (width as usize) < 4 {
            errs.push(err("at least 4 bytes of entries expected".into()));
            return;
        }
        set.tables.push(Table {
            name,
            algo,
            start,
            width,
            len,
        });
    } else {
        let Some(min) = get("min").and_then(|w| w.parse::<usize>().ok()) else {
            errs.push(err("`min=N` expected".into()));
            return;
        };
        let unless: Vec<String> = unless
            .map(|u| u.split(';').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect())
            .unwrap_or_default();
        let mut words = Vec::new();
        for v in joined.split_whitespace() {
            match u64::from_str_radix(v, 16) {
                Ok(x) => words.push((x, if v.len() > 8 { 8 } else { 4 })),
                Err(_) => {
                    errs.push(err(format!("`{v}` is not a hexadecimal number")));
                    return;
                }
            }
        }
        if min < 2 || min > words.len() {
            errs.push(err(format!("`min=` from 2 to the {} numbers given expected", words.len())));
            return;
        }
        set.imms.push(Imms {
            name,
            algo,
            words,
            min,
            unless,
        });
    }
}

/// A file of constants read (`text`, called `file` in errors), its
/// algorithms' labels looked up in it and then in `known` (the built-in
/// set: `algo=aes` in a file of one's own). Errors: `file:line: what`,
/// all of them; nothing of a file with one.
pub fn parse(text: &str, file: &str, known: &Set) -> Result<Set, Vec<String>> {
    let mut set = Set::default();
    let mut errs: Vec<String> = Vec::new();
    let mut cur: Option<Entry> = None;
    for (i, raw) in text.lines().enumerate() {
        let line = i + 1;
        let l = raw.trim_end();
        if l.trim_start().starts_with('#') || l.trim().is_empty() {
            continue;
        }
        // (An entry's values: indented lines after it.)
        if l.starts_with(char::is_whitespace) {
            match cur.as_mut() {
                Some(c) => c.3.push(l.trim().to_string()),
                None => errs.push(format!("{file}:{line}: values with no `table` or `numbers` line before them")),
            }
            continue;
        }
        if let Some(e) = cur.take() {
            finish(&mut set, &mut errs, known, file, e);
        }
        let (word, rest) = l.split_once(' ').unwrap_or((l, ""));
        match word {
            "algo" => {
                let mut it = rest.split_whitespace();
                let Some(label) = it.next() else {
                    errs.push(format!("{file}:{line}: `algo LABEL id=ID kind=KIND names=...` expected"));
                    continue;
                };
                let mut a = Algo {
                    id: String::new(),
                    kind: String::new(),
                    names: Vec::new(),
                    guess: String::new(),
                };
                for w in it {
                    match w.split_once('=') {
                        Some(("id", v)) => a.id = v.to_string(),
                        Some(("kind", v)) => a.kind = v.to_string(),
                        Some(("names", v)) => {
                            a.names = v.split(',').filter(|x| !x.is_empty()).map(|x| x.to_ascii_lowercase()).collect()
                        }
                        Some(("guess", v)) if v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') => {
                            a.guess = v.to_string()
                        }
                        _ => errs.push(format!("{file}:{line}: `id=`, `kind=`, `names=` or `guess=` expected, not `{w}`")),
                    }
                }
                if a.guess.is_empty() {
                    a.guess = a.id.replace('-', "_");
                }
                if a.id.is_empty() || a.kind.is_empty() {
                    errs.push(format!("{file}:{line}: an algorithm needs `id=` and `kind=`"));
                    continue;
                }
                set.algos.retain(|x| x.0 != label);
                set.algos.push((label.to_string(), a));
            }
            "table" | "numbers" => cur = Some((line, word.to_string(), rest.to_string(), Vec::new())),
            _ => errs.push(format!("{file}:{line}: `algo`, `table` or `numbers` expected, not `{word}`")),
        }
    }
    if let Some(e) = cur.take() {
        finish(&mut set, &mut errs, known, file, e);
    }
    if errs.is_empty() { Ok(set) } else { Err(errs) }
}

/// A function that uses a known constant.
#[derive(Clone, Debug, PartialEq)]
pub struct Hit {
    /// Index in the functions' list.
    pub func: usize,
    pub algo: Algo,
    /// Which constant (`AES Te0`).
    pub what: String,
    /// Where the table is, or the function for immediates.
    pub address: u64,
}

/// The functions of `funcs` (`(start, size)`, in the order of the list)
/// that use the built-in constants.
pub fn find(obj: &Obj, funcs: &[(u64, u64)]) -> Vec<Hit> {
    find_with(obj, funcs, &[builtin()])
}

/// The same with these sets of constants.
pub fn find_with(obj: &Obj, funcs: &[(u64, u64)], sets: &[&Set]) -> Vec<Hit> {
    if obj.relocatable || obj.file.is_none() {
        return Vec::new();
    }
    // (In the binary's byte order: a big-endian MIPS binary's tables.)
    let big = crate::pointers::big_endian(obj) && !crate::switches::on("KIRE_CONSTS_LITTLE_ONLY");
    let mut order: Vec<usize> = (0..funcs.len()).filter(|&i| funcs[i].1 > 0).collect();
    order.sort_by_key(|&i| funcs[i].0);
    let func_at = |a: u64| -> Option<usize> {
        let k = order.partition_point(|&i| funcs[i].0 <= a);
        let i = *order.get(k.checked_sub(1)?)?;
        (a < funcs[i].0 + funcs[i].1).then_some(i)
    };
    let all_tables: Vec<&Table> = sets.iter().flat_map(|s| s.tables.iter()).collect();
    let all_imms: Vec<&Imms> = sets.iter().flat_map(|s| s.imms.iter()).collect();
    let mut hits: Vec<Hit> = Vec::new();
    // Tables in data (and read-only data kept with the code).
    let mut tables: Vec<(u64, u64, &Table)> = Vec::new();
    for &t in &all_tables {
        let pat = t.bytes(big);
        for s in obj
            .sections
            .iter()
            .filter(|s| s.contents && !s.data.is_empty())
        {
            let d: &[u8] = &s.data;
            let mut at = 0;
            while let Some(k) = find_bytes(&d[at..], &pat) {
                let a = s.vma + (at + k) as u64;
                // (Not inside a function's code: an instruction's bytes.)
                if !(s.code && func_at(a).is_some()) {
                    tables.push((a, t.len, t));
                }
                at += k + 1;
            }
        }
    }
    if !tables.is_empty() {
        tables.sort_by_key(|x| x.0);
        let bounds = matches!(obj.arch, crate::model::Arch::X86 | crate::model::Arch::X86_64)
            && !crate::switches::on("KIRE_CONSTS_END_POINTERS");
        let refs: Vec<(usize, u64)> = crate::strings::xrefs::collect(obj)
            .into_iter()
            .filter(|r| r.kind == crate::strings::xrefs::RefKind::Code)
            // (Not an array's end the loop before stops at, which is where
            // the next table starts: BusyBox's `enslave`.)
            .filter(|r| !(bounds && tables.iter().any(|t| t.0 == r.target) && x86_bound(obj, r.from)))
            // (Nor a number that happens to be an address in a program laid
            // out from 0: `and eax, 0xfffc` in OpenSSL's
            // `DES_set_key_unchecked` landed in AES's Te0.)
            .filter(|r| !bounds || x86_address_like(obj, r.from, r.target))
            .filter_map(|r| Some((func_at(r.from)?, r.target)))
            .collect();
        for &(f, target) in &refs {
            let k = tables.partition_point(|x| x.0 <= target);
            // (The tables that may hold the target: those starting before
            // it, within their length.)
            for &(a, len, t) in tables[..k].iter().rev().take(4) {
                if target >= a + len {
                    continue;
                }
                let h = Hit {
                    func: f,
                    algo: t.algo.clone(),
                    what: t.name.clone(),
                    address: a,
                };
                if !hits.contains(&h) {
                    hits.push(h);
                }
            }
        }
    }
    // Immediates in code (in the binary's byte order too; 32-bit MIPS
    // makes them from two halves, a 64-bit number from four).
    let mips = obj.arch == crate::model::Arch::Mips
        && !obj.bits64
        && !crate::switches::on("KIRE_MIPS_CODE_REFS_OFF");
    // (32-bit ARM's from `movw` and `movt`: which functions are Thumb.)
    let arm_thumb: Option<std::collections::HashMap<u64, bool>> = (obj.arch == crate::model::Arch::Arm
        && !big
        && !crate::switches::on("KIRE_ARM_CODE_REFS_OFF"))
    .then(|| {
        obj.arm_code
            .lock()
            .ok()
            .and_then(|c| c.as_ref().map(|v| v.iter().map(|f| (f.0, f.2)).collect()))
            .unwrap_or_default()
    });
    for s in obj.sections.iter().filter(|s| s.code && s.contents) {
        let d: &[u8] = &s.data;
        for &i in &order {
            let (a, n) = funcs[i];
            if a < s.vma || a + n > s.end() {
                continue;
            }
            let code = &d[(a - s.vma) as usize..(a - s.vma + n) as usize];
            let made = if mips {
                mips_made(code, big)
            } else if let Some(t) = arm_thumb.as_ref().and_then(|m| m.get(&a)) {
                arm_made(code, *t)
            } else {
                Vec::new()
            };
            let holds = |set: &Imms| {
                set.words
                    .iter()
                    .filter(|&&(w, width)| {
                        let b = match (width, big) {
                            (8, false) => w.to_le_bytes().to_vec(),
                            (8, true) => w.to_be_bytes().to_vec(),
                            (_, false) => (w as u32).to_le_bytes().to_vec(),
                            (_, true) => (w as u32).to_be_bytes().to_vec(),
                        };
                        let made_has = |v: u32| made.binary_search(&v).is_ok();
                        find_bytes(code, &b).is_some()
                            || match width {
                                // (A 64-bit number by its two halves.)
                                8 => !made.is_empty() && made_has((w >> 32) as u32) && made_has(w as u32),
                                _ => made_has(w as u32),
                            }
                    })
                    .count()
                    >= set.min
            };
            for &set in &all_imms {
                if holds(set)
                    && !set
                        .unless
                        .iter()
                        .any(|u| all_imms.iter().any(|o| o.name == *u && holds(o)))
                {
                    let h = Hit {
                        func: i,
                        algo: set.algo.clone(),
                        what: set.name.clone(),
                        address: a,
                    };
                    if !hits.iter().any(|x| x.func == i && x.what == set.name) {
                        hits.push(h);
                    }
                }
            }
        }
    }
    hits.sort_by(|x, y| (x.func, &x.what).cmp(&(y.func, &y.what)));
    hits
}

/// Whether the x86 instruction at `from` makes an address only to compare
/// a pointer with it: `lea rax, [rip+end]` (or `mov eax, end`) whose next
/// read is `cmp r15, rax`, the bound of a loop walking the array before
/// it (BusyBox's `enslave` walks `ifra` up to where AES's inverse S-box
/// starts).
fn x86_bound(obj: &Obj, from: u64) -> bool {
    use iced_x86::{Decoder, DecoderOptions, FlowControl, InstructionInfoFactory, Mnemonic, OpAccess, OpKind};
    let Some(sec) = obj.sections.iter().find(|s| s.code && s.contains(from)) else {
        return false;
    };
    let Some(bytes) = sec.data.get((from - sec.vma) as usize..) else {
        return false;
    };
    let bits = if obj.arch == crate::model::Arch::X86_64 { 64 } else { 32 };
    let mut dec = Decoder::with_ip(bits, bytes, from, DecoderOptions::NONE);
    let first = dec.decode();
    let makes = first.mnemonic() == Mnemonic::Lea
        || (first.mnemonic() == Mnemonic::Mov && first.op_count() == 2 && first.op0_kind() == OpKind::Register
            && first.op1_kind() != OpKind::Register && first.op1_kind() != OpKind::Memory);
    if first.is_invalid() || !makes || first.op0_kind() != OpKind::Register {
        return false;
    }
    let reg = first.op0_register().full_register();
    let mut info = InstructionInfoFactory::new();
    for _ in 0..8 {
        if !dec.can_decode() {
            return false;
        }
        let ins = dec.decode();
        if ins.is_invalid() {
            return false;
        }
        let i = info.info(&ins);
        let touch = |read: bool| {
            i.used_registers().iter().any(|u| {
                u.register().full_register() == reg
                    && if read {
                        matches!(u.access(), OpAccess::Read | OpAccess::CondRead | OpAccess::ReadWrite | OpAccess::ReadCondWrite)
                    } else {
                        matches!(u.access(), OpAccess::Write | OpAccess::CondWrite)
                    }
            })
        };
        if touch(true) {
            return ins.mnemonic() == Mnemonic::Cmp
                && ins.op0_kind() == OpKind::Register
                && ins.op1_kind() == OpKind::Register
                && i.used_memory().is_empty();
        }
        if touch(false) || ins.flow_control() != FlowControl::Next {
            return false;
        }
    }
    false
}

/// Whether the x86 instruction at `from` takes `target` as an address: a
/// memory operand's (or `lea`'s), or a `mov` or `push` of it as a number
/// (a program not position-independent); not an arithmetic or logic
/// instruction's number (a mask, a count) that only looks like one.
fn x86_address_like(obj: &Obj, from: u64, target: u64) -> bool {
    use iced_x86::{Decoder, DecoderOptions, Mnemonic, OpKind};
    let Some(sec) = obj.sections.iter().find(|s| s.code && s.contains(from)) else {
        return true;
    };
    let Some(bytes) = sec.data.get((from - sec.vma) as usize..) else {
        return true;
    };
    let bits = if obj.arch == crate::model::Arch::X86_64 { 64 } else { 32 };
    let ins = Decoder::with_ip(bits, bytes, from, DecoderOptions::NONE).decode();
    if ins.is_invalid() {
        return true;
    }
    let mut immediate = false;
    for i in 0..ins.op_count() {
        match ins.op_kind(i) {
            OpKind::Memory => {
                let disp = if ins.is_ip_rel_memory_operand() {
                    ins.ip_rel_memory_address()
                } else {
                    ins.memory_displacement64()
                };
                if disp == target {
                    return true;
                }
            }
            OpKind::Immediate32 | OpKind::Immediate32to64 | OpKind::Immediate64 => immediate = true,
            _ => {}
        }
    }
    !immediate || matches!(ins.mnemonic(), Mnemonic::Mov | Mnemonic::Push | Mnemonic::Lea)
}

/// The 32-bit numbers MIPS code makes from halves: `lui` and then `ori`
/// or `addiu` on the same register (sorted).
fn mips_made(code: &[u8], big: bool) -> Vec<u32> {
    let mut hi: [Option<u32>; 32] = [None; 32];
    let mut out = Vec::new();
    for &w in code.as_chunks::<4>().0 {
        let w = if big { u32::from_be_bytes(w) } else { u32::from_le_bytes(w) };
        let (op, rs, rt) = (w >> 26, (w >> 21 & 31) as usize, (w >> 16 & 31) as usize);
        match op {
            15 => hi[rt] = Some(w << 16),
            13 | 9 => {
                if let Some(h) = hi[rs] {
                    out.push(if op == 13 {
                        h | (w & 0xffff)
                    } else {
                        h.wrapping_add((w & 0xffff) as i16 as i32 as u32)
                    });
                }
                hi[rt] = None;
            }
            _ => {}
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// The 32-bit numbers 32-bit ARM code makes from halves: `movw` and then
/// `movt` on the same register (sorted). Thumb or ARM.
fn arm_made(code: &[u8], thumb: bool) -> Vec<u32> {
    let mut lo: [Option<u32>; 16] = [None; 16];
    let mut out = Vec::new();
    let mut i = 0;
    while i + 4 <= code.len() {
        if thumb {
            let h1 = u16::from_le_bytes([code[i], code[i + 1]]) as u32;
            if !matches!(h1 >> 11, 0b11101..=0b11111) {
                i += 2;
                continue;
            }
            let h2 = u16::from_le_bytes([code[i + 2], code[i + 3]]) as u32;
            let imm = ((h1 & 0xf) << 12) | ((h1 >> 10 & 1) << 11) | ((h2 >> 12 & 7) << 8) | (h2 & 0xff);
            let rd = (h2 >> 8 & 15) as usize;
            if h2 & 0x8000 == 0 && h1 & 0xfbf0 == 0xf240 {
                lo[rd] = Some(imm);
            } else if h2 & 0x8000 == 0
                && h1 & 0xfbf0 == 0xf2c0
                && let Some(l) = lo[rd].take()
            {
                out.push(imm << 16 | l);
            }
            i += 4;
        } else {
            let w = u32::from_le_bytes([code[i], code[i + 1], code[i + 2], code[i + 3]]);
            let imm = (w >> 4 & 0xf000) | (w & 0xfff);
            let rd = (w >> 12 & 15) as usize;
            if w >> 28 != 15 && w & 0x0ff0_0000 == 0x0300_0000 {
                lo[rd] = Some(imm);
            } else if w >> 28 != 15
                && w & 0x0ff0_0000 == 0x0340_0000
                && let Some(l) = lo[rd].take()
            {
                out.push(imm << 16 | l);
            }
            i += 4;
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

fn find_bytes(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    let first = needle[0];
    let mut i = 0;
    while i + needle.len() <= hay.len() {
        let k = hay[i..=hay.len() - needle.len()]
            .iter()
            .position(|&b| b == first)?;
        i += k;
        if &hay[i..i + needle.len()] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Is `name` (a function's symbol) what a function using `algo` is likely
/// called? (The corpus checks its findings the same way:
/// `tools/corpus/corpus.py`'s `CONST_NAMES`.)
#[cfg(test)]
fn name_fits(algo: &Algo, name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    algo.names.iter().any(|k| n.contains(k.as_str()))
}

/// The algorithm a tag stands for.
#[cfg(test)]
fn algo(id: &str) -> Option<Algo> {
    let s = builtin();
    s.tables
        .iter()
        .map(|t| t.algo.clone())
        .chain(s.imms.iter().map(|x| x.algo.clone()))
        .find(|a| a.id == id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tables_tell_their_algorithms() {
        assert_eq!(find_bytes(b"xxabcabd", b"abd"), Some(5));
        assert_eq!(find_bytes(b"ab", b"abc"), None);
        let s = builtin();
        let te0 = s.tables.iter().find(|t| t.name == "AES Te0").unwrap();
        assert_eq!(te0.bytes(false)[..4], [0xa5, 0x63, 0x63, 0xc6]);
        assert_eq!(te0.bytes(true)[..4], [0xc6, 0x63, 0x63, 0xa5]);
        assert!(name_fits(&algo("aes").unwrap(), "AES_encrypt"));
        assert!(name_fits(&algo("crc32").unwrap(), "crc32_z"));
        assert!(!name_fits(&algo("md5").unwrap(), "SHA1_Update"));
        assert_eq!(algo("sha256").map(|a| a.kind), Some("crypto".to_string()));
    }

    #[test]
    fn the_built_in_file_holds_what_the_code_did() {
        // (Change 698: the tables and numbers moved from Rust to
        // `consts.txt` one for one, 30 and 11; change 701 added 14 and 11.)
        let s = builtin();
        assert_eq!(s.counts(), (44, 22));
        // (A 64-bit number by its 16 digits, a 32-bit one by 8.)
        let keccak = s.imms.iter().find(|x| x.name == "Keccak round constants").unwrap();
        assert!(keccak.words.iter().all(|w| w.1 == 8));
        let adler = s.imms.iter().find(|x| x.name == "Adler-32").unwrap();
        assert_eq!(adler.words[0], (0xfff1, 4));
        let b64 = s.tables.iter().find(|t| t.name == "base64 alphabet").unwrap();
        assert_eq!(b64.bytes(false)[..4], *b"ABCD");
        assert_eq!((b64.len, b64.width), (64, 1));
        let sha1 = s.imms.iter().find(|x| x.name == "SHA-1 round constants").unwrap();
        assert_eq!(sha1.min, 3);
        assert_eq!(sha1.unless, vec!["RIPEMD-160 round constants".to_string()]);
        let sha384 = s.imms.iter().find(|x| x.name == "SHA-384 initial values").unwrap();
        assert!(sha384.words.iter().all(|w| w.1 == 8));
    }

    #[test]
    fn files_of_ones_own_and_their_errors() {
        let text = "\
algo sm4 id=sm4 kind=crypto names=sm4
table SM4 S-box | algo=sm4 width=1 length=256
    d6 90 e9 fe cc e1 3d b7
numbers My AES | algo=aes min=2
    11111111 22222222 3333333333333333
";
        let s = parse(text, "mine.txt", builtin()).unwrap();
        assert_eq!(s.counts(), (1, 1));
        assert_eq!(s.imms[0].algo.id, "aes");
        assert_eq!(s.imms[0].words[2], (0x3333333333333333, 8));
        let bad = "\
table T | algo=nope width=1 length=4
    01 02 03 04
numbers N | algo=aes min=9
    01 02
frobnicate
";
        let e = parse(bad, "bad.txt", builtin()).unwrap_err();
        assert_eq!(
            e,
            vec![
                "bad.txt:1: no algorithm `nope` (an `algo nope ...` line before it)".to_string(),
                "bad.txt:3: `min=` from 2 to the 2 numbers given expected".to_string(),
                "bad.txt:5: `algo`, `table` or `numbers` expected, not `frobnicate`".to_string(),
            ]
        );
    }
}
