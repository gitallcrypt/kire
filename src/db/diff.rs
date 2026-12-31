//! Two binaries compared function by function (`db diff A B`): which
//! functions are the same in both, which changed and how much, and which
//! are only in one. Like BinDiff, in stages, each matching only what the
//! ones before left:
//!
//! 1. the same name (functions with symbols in both; not with
//!    `--ignore-names`);
//! 2. the same code, addresses aside (one function in each with it);
//! 3. the same fingerprint: the strings, library calls and constants it
//!    uses and the shape of its control flow (one in each with it);
//! 4. from the pairs found, outwards through the call graph: among the
//!    callees (and callers) of a matched pair, the two most alike, when
//!    each is the other's best;
//! 5. what is left with something to go on (a string, a constant, a
//!    library call shared), most alike first, then 4 again.
//!
//! How alike two functions are (0 to 1): their instructions (counts of
//! each kind), their control flow (blocks, edges, loops), the strings,
//! constants and library functions they use, and their callees and
//! callers already matched to each other. Identical: the same code with
//! addresses masked.
//!
//! What a match carries over (`--carry`): the first binary's names (its
//! symbols, or names given in the project) and function comments, to
//! functions of the second that have none.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;

use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register};
use rusqlite::{Connection, params};
use serde_json::{Value, json};

/// One function of a binary, as compared.
#[derive(Debug, Default, Clone)]
pub struct Func {
    pub id: i64,
    pub address: u64,
    pub size: u64,
    /// Its name (symbols, a name given in the project, a signature match);
    /// None: known by its address only.
    pub name: Option<String>,
    /// The code with addresses masked (None: not read).
    pub shape: Option<u64>,
    pub insns: u32,
    pub blocks: u32,
    pub edges: u32,
    pub loops: u32,
    /// How many of each instruction (by mnemonic).
    pub mnems: Vec<(u16, u32)>,
    pub consts: BTreeSet<u64>,
    /// Offsets from a pointer it reads or writes at (struct members:
    /// `[rdi+0xb0]`), not the stack's.
    pub offsets: BTreeSet<i64>,
    pub strings: BTreeSet<String>,
    /// Library functions it calls (sorted, with repeats).
    pub imports: Vec<String>,
    /// The binary's own functions it calls, and that call it (indexes).
    pub callees: Vec<usize>,
    pub callers: Vec<usize>,
    /// Its calls in the order of the code: the binary's own functions
    /// (indexes) and library functions.
    pub seq: Vec<Call>,
    /// What it computes: the canonical forms of what it stores, tests,
    /// returns and calls, hashed (`decompile::fingerprint::fingerprint`), a
    /// sorted multiset. Change 627, `KIRE_DIFF_EGRAPH_OFF`.
    pub fp: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Call {
    Own(usize),
    Lib(String),
}

impl Func {
    fn label(&self) -> String {
        self.name
            .clone()
            .unwrap_or_else(|| format!("sub_{:x}", self.address))
    }
}

/// A binary's functions (import stubs and the PLT's header, code the
/// linker made, left out).
pub struct Side {
    pub binary_id: i64,
    pub name: String,
    pub sha256: String,
    pub funcs: Vec<Func>,
    /// Tables of functions in data (where in data, which function), and
    /// each function's places in them (table, offset in it).
    pub tables: Vec<Vec<(u64, usize)>>,
    pub slots: Vec<Vec<(usize, u64)>>,
}

/// Read binary `binary_id`'s functions and what they use.
pub fn load(conn: &Connection, binary_id: i64) -> Result<Side, String> {
    let e = |e: rusqlite::Error| e.to_string();
    let (name, path, sha256): (String, String, String) = conn
        .query_row(
            "SELECT name, path, sha256 FROM binaries WHERE id = ?1",
            [binary_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .map_err(e)?;
    let sql = format!(
        "SELECT f.id, f.address, f.size, COALESCE({u}, f.name, f.matched_name), f.section
         FROM functions f WHERE f.binary_id = ?1 AND f.import_name IS NULL
           AND COALESCE(f.name, '') <> '.plt' ORDER BY f.address",
        u = super::notes::user_name_sql("f")
    );
    let mut st = conn.prepare(&sql).map_err(e)?;
    let rows: Vec<(i64, i64, i64, Option<String>, String)> = st
        .query_map([binary_id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })
        .map_err(e)?
        .collect::<Result<_, _>>()
        .map_err(e)?;
    let mut funcs: Vec<Func> = Vec::new();
    let mut sections: Vec<String> = Vec::new();
    let mut by_id: HashMap<i64, usize> = HashMap::new();
    for (id, address, size, fname, section) in rows {
        by_id.insert(id, funcs.len());
        funcs.push(Func {
            id,
            address: address as u64,
            size: size.max(0) as u64,
            name: fname,
            ..Default::default()
        });
        sections.push(section);
    }
    // Calls: to the binary's own functions, and to libraries.
    let mut st = conn
        .prepare(
            "SELECT c.caller_id, c.callee_id, COALESCE(c.import_name, f.import_name)
             FROM calls c LEFT JOIN functions f ON f.id = c.callee_id WHERE c.binary_id = ?1
             ORDER BY c.site",
        )
        .map_err(e)?;
    let calls: Vec<(i64, Option<i64>, Option<String>)> = st
        .query_map([binary_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .map_err(e)?
        .collect::<Result<_, _>>()
        .map_err(e)?;
    for (caller, callee, import) in calls {
        let Some(&a) = by_id.get(&caller) else {
            continue;
        };
        if let Some(name) = import {
            funcs[a].seq.push(Call::Lib(name.clone()));
            funcs[a].imports.push(name);
        } else if let Some(&b) = callee.as_ref().and_then(|c| by_id.get(c))
            && a != b
        {
            funcs[a].seq.push(Call::Own(b));
            if !funcs[a].callees.contains(&b) {
                funcs[a].callees.push(b);
            }
            if !funcs[b].callers.contains(&a) {
                funcs[b].callers.push(a);
            }
        }
    }
    for f in &mut funcs {
        f.imports.sort();
    }
    // Addresses taken: in code (`lea rdi, [cb]` before a call that keeps
    // it) like a call; in data, entries of tables (a struct of callbacks,
    // an array of handlers), by where they are.
    let mut st = conn
        .prepare("SELECT function_id, from_id, site FROM refs WHERE binary_id = ?1 ORDER BY site")
        .map_err(e)?;
    let refs: Vec<(i64, Option<i64>, i64)> = st
        .query_map([binary_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .map_err(e)?
        .collect::<Result<_, _>>()
        .map_err(e)?;
    let mut tables: Vec<Vec<(u64, usize)>> = Vec::new();
    for (to, from, site) in refs {
        let Some(&t) = by_id.get(&to) else { continue };
        match from {
            Some(from) => {
                if let Some(&a) = by_id.get(&from)
                    && a != t
                {
                    if !funcs[a].callees.contains(&t) {
                        funcs[a].callees.push(t);
                    }
                    if !funcs[t].callers.contains(&a) {
                        funcs[t].callers.push(a);
                    }
                }
            }
            None => {
                let site = site as u64;
                // (A gap of more than 64 bytes: another table.)
                match tables.last_mut() {
                    Some(tb) if tb.last().is_some_and(|l| site - l.0 <= 64) => tb.push((site, t)),
                    _ => tables.push(vec![(site, t)]),
                }
            }
        }
    }
    let mut slots: Vec<Vec<(usize, u64)>> = vec![Vec::new(); funcs.len()];
    let tables: Vec<Vec<(u64, usize)>> = tables.into_iter().filter(|t| t.len() > 1).collect();
    for (k, tb) in tables.iter().enumerate() {
        let start = tb[0].0;
        for &(site, f) in tb {
            slots[f].push((k, site - start));
        }
    }
    // The code: what each function's instructions use.
    // The imports' stubs, by address (calls named so in the fingerprints).
    let mut imports: crate::hmap::HashMap<u64, String> = Default::default();
    {
        let mut st = conn
            .prepare("SELECT address, import_name FROM functions WHERE binary_id = ?1 AND import_name IS NOT NULL")
            .map_err(e)?;
        let rows = st
            .query_map([binary_id], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))
            .map_err(e)?;
        for row in rows.flatten() {
            imports.insert(row.0 as u64, row.1);
        }
    }
    let _ = super::funcs::with_binary(&path, &sha256, |obj, _, _| {
        scan_code(obj, &mut funcs, &sections);
        if !crate::switches::on("KIRE_DIFF_EGRAPH_OFF") {
            // (No names: what is matched by name is matched apart.)
            let ctx = crate::decompile::context_with(obj, Box::new(|_| None), Vec::new());
            for f in funcs.iter_mut() {
                if f.size > 0 {
                    f.fp = crate::decompile::fingerprint::fingerprint(obj, &ctx, f.address, f.size, &imports);
                }
            }
        }
        Ok(())
    });
    Ok(Side {
        binary_id,
        name,
        sha256,
        funcs,
        tables,
        slots,
    })
}

struct Fnv(u64);

impl Fnv {
    fn new() -> Self {
        Fnv(0xcbf2_9ce4_8422_2325)
    }
    fn u64(&mut self, v: u64) {
        for b in v.to_le_bytes() {
            self.0 ^= b as u64;
            self.0 = self.0.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
}

/// Fill in each function's instruction features from the binary's code
/// (x86 and x86-64; elsewhere only what the database has).
fn scan_code(obj: &crate::model::Obj, funcs: &mut [Func], sections: &[String]) {
    use crate::model::Arch;
    if !matches!(obj.arch, Arch::X86 | Arch::X86_64) {
        return;
    }
    let bits = if obj.arch == Arch::X86 { 32 } else { 64 };
    let (lo, hi) = obj
        .sections
        .iter()
        .filter(|s| s.alloc)
        .fold((u64::MAX, 0u64), |(l, h), s| {
            (l.min(s.vma), h.max(s.vma + s.size))
        });
    let is_addr = |v: u64| lo >= 0x10000 && v >= lo && v < hi;
    for (f, section) in funcs.iter_mut().zip(sections) {
        let Some(sec) = obj
            .sections
            .iter()
            .find(|s| &s.name == section && s.vma <= f.address && f.address < s.vma + s.size)
        else {
            continue;
        };
        let off = (f.address - sec.vma) as usize;
        let len = (f.size as usize).min(0x10000);
        let Some(code) = sec.data.get(off..(off + len).min(sec.data.len())) else {
            continue;
        };
        let mut d = Decoder::with_ip(bits, code, f.address, DecoderOptions::NONE);
        let mut insns: Vec<Instruction> = Vec::new();
        while d.can_decode() {
            let ins = d.decode();
            if ins.is_invalid() {
                break;
            }
            insns.push(ins);
        }
        while insns
            .last()
            .is_some_and(|i| matches!(i.mnemonic(), Mnemonic::Int3 | Mnemonic::Nop))
        {
            insns.pop();
        }
        if insns.is_empty() {
            continue;
        }
        let end = f.address + f.size;
        let inside = |t: u64| t >= f.address && t < end;
        let mut h = Fnv::new();
        let mut mnems: BTreeMap<u16, u32> = BTreeMap::new();
        let mut leaders: BTreeSet<u64> = BTreeSet::new();
        leaders.insert(f.address);
        let mut edges = 0u32;
        let mut loops = 0u32;
        for ins in &insns {
            *mnems.entry(ins.mnemonic() as u16).or_default() += 1;
            h.u64(ins.mnemonic() as u64);
            let fc = ins.flow_control();
            let target = matches!(
                ins.op0_kind(),
                OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
            )
            .then(|| ins.near_branch_target());
            match fc {
                FlowControl::ConditionalBranch => {
                    edges += 2;
                    leaders.insert(ins.next_ip());
                    if let Some(t) = target.filter(|t| inside(*t)) {
                        leaders.insert(t);
                        if t <= ins.ip() {
                            loops += 1;
                        }
                    }
                }
                FlowControl::UnconditionalBranch => {
                    leaders.insert(ins.next_ip());
                    if let Some(t) = target.filter(|t| inside(*t)) {
                        edges += 1;
                        leaders.insert(t);
                        if t <= ins.ip() {
                            loops += 1;
                        }
                    }
                }
                FlowControl::IndirectBranch | FlowControl::Return => {
                    leaders.insert(ins.next_ip());
                }
                _ => {}
            }
            for i in 0..ins.op_count() {
                let k = ins.op_kind(i);
                h.u64(k as u64);
                match k {
                    OpKind::Register => h.u64(ins.op_register(i) as u64),
                    OpKind::Memory => {
                        h.u64(ins.memory_base() as u64);
                        h.u64(ins.memory_index() as u64);
                        h.u64(ins.memory_index_scale() as u64);
                        let disp = ins.memory_displacement64();
                        let rip = ins.is_ip_rel_memory_operand();
                        let addr = if rip {
                            Some(ins.ip_rel_memory_address())
                        } else if ins.memory_base() == Register::None
                            && ins.memory_index() == Register::None
                            && is_addr(disp)
                        {
                            Some(disp)
                        } else {
                            None
                        };
                        match addr {
                            Some(a) => {
                                if let Some(s) = string_at(obj, a) {
                                    f.strings.insert(s);
                                } else if let Some(v) = constant_at(obj, a) {
                                    // A constant kept in memory (a
                                    // `double`, a mask): its value.
                                    f.consts.insert(v);
                                }
                            }
                            None => {
                                h.u64(disp);
                                let base = ins.memory_base();
                                if !matches!(
                                    base,
                                    Register::None
                                        | Register::RSP
                                        | Register::RBP
                                        | Register::ESP
                                        | Register::EBP
                                ) && ins.memory_index() == Register::None
                                {
                                    f.offsets.insert(disp as i64);
                                }
                            }
                        }
                    }
                    OpKind::Immediate8
                    | OpKind::Immediate16
                    | OpKind::Immediate32
                    | OpKind::Immediate64
                    | OpKind::Immediate8to16
                    | OpKind::Immediate8to32
                    | OpKind::Immediate8to64
                    | OpKind::Immediate32to64 => {
                        let v = ins.immediate(i);
                        if is_addr(v) {
                            if let Some(s) = string_at(obj, v) {
                                f.strings.insert(s);
                            }
                        } else {
                            h.u64(v);
                            // A constant worth comparing: not a small count
                            // or offset (nor -1).
                            let s = v as i64;
                            if !(-256..=256).contains(&s) {
                                f.consts.insert(v);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        // Blocks: the leaders inside the code; a block not ending in a
        // jump falls through to the next.
        let starts: BTreeSet<u64> = leaders.into_iter().filter(|a| inside(*a)).collect();
        let mut fall = 0u32;
        for ins in &insns {
            if starts.contains(&ins.next_ip())
                && !matches!(
                    ins.flow_control(),
                    FlowControl::UnconditionalBranch
                        | FlowControl::ConditionalBranch
                        | FlowControl::IndirectBranch
                        | FlowControl::Return
                )
            {
                fall += 1;
            }
        }
        f.shape = Some(h.0);
        f.insns = insns.len() as u32;
        f.blocks = starts.len() as u32;
        f.edges = edges + fall;
        f.loops = loops;
        f.mnems = mnems.into_iter().collect();
    }
}

/// The text at address `a` in a section that isn't code: printable, at
/// least 4 characters (a string the code uses).
fn string_at(obj: &crate::model::Obj, a: u64) -> Option<String> {
    let sec = obj
        .sections
        .iter()
        .find(|s| !s.code && s.contents && s.vma <= a && a < s.vma + s.size)?;
    let bytes = sec.data.get((a - sec.vma) as usize..)?;
    let n = bytes.iter().take(256).position(|&b| b == 0)?;
    let s = &bytes[..n];
    (n >= 4
        && s.iter()
            .all(|&b| b.is_ascii_graphic() || b == b' ' || b == b'\t' || b == b'\n'))
    .then(|| String::from_utf8_lossy(s).into_owned())
}

/// The 8 bytes at address `a` in read-only data (not code): a constant
/// the code loads (`movsd xmm0, [rip+x]`), unless it is 0 or an address.
fn constant_at(obj: &crate::model::Obj, a: u64) -> Option<u64> {
    let sec = obj.sections.iter().find(|s| {
        !s.code
            && s.contents
            && s.vma <= a
            && a + 8 <= s.vma + s.size
            && s.flags.iter().any(|f| f == "READONLY")
    })?;
    let off = (a - sec.vma) as usize;
    let v = u64::from_le_bytes(sec.data.get(off..off + 8)?.try_into().ok()?);
    let in_image = obj
        .sections
        .iter()
        .any(|s| s.alloc && v >= s.vma && v < s.vma + s.size);
    (v != 0 && !in_image).then_some(v)
}

fn jaccard<T: Ord>(a: &BTreeSet<T>, b: &BTreeSet<T>) -> Option<f64> {
    if a.is_empty() && b.is_empty() {
        return None;
    }
    let both = a.intersection(b).count() as f64;
    Some(both / (a.len() + b.len()) as f64 * 2.0)
}

/// Of two sorted lists with repeats: how much they share.
fn multiset(a: &[String], b: &[String]) -> Option<f64> {
    if a.is_empty() && b.is_empty() {
        return None;
    }
    let (mut i, mut j, mut both) = (0, 0, 0);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Equal => {
                both += 1;
                i += 1;
                j += 1;
            }
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
        }
    }
    Some(2.0 * both as f64 / (a.len() + b.len()) as f64)
}

fn cosine(a: &[(u16, u32)], b: &[(u16, u32)]) -> Option<f64> {
    if a.is_empty() || b.is_empty() {
        return None;
    }
    let (mut i, mut j, mut dot) = (0, 0, 0f64);
    while i < a.len() && j < b.len() {
        match a[i].0.cmp(&b[j].0) {
            std::cmp::Ordering::Equal => {
                dot += a[i].1 as f64 * b[j].1 as f64;
                i += 1;
                j += 1;
            }
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
        }
    }
    let na: f64 = a.iter().map(|x| (x.1 as f64).powi(2)).sum::<f64>().sqrt();
    let nb: f64 = b.iter().map(|x| (x.1 as f64).powi(2)).sum::<f64>().sqrt();
    Some(dot / (na * nb))
}

fn ratio(a: u32, b: u32) -> f64 {
    if a == 0 && b == 0 {
        1.0
    } else {
        a.min(b) as f64 / a.max(b) as f64
    }
}

/// The two binaries and what is matched so far.
struct State<'a> {
    a: &'a [Func],
    b: &'a [Func],
    sa: &'a Side,
    sb: &'a Side,
    ab: Vec<Option<usize>>,
    ba: Vec<Option<usize>>,
    how: Vec<(usize, usize, &'static str)>,
    /// For each pair: by how much it beat the next best candidate of
    /// either function (1: it had none).
    margins: Vec<f64>,
}

impl State<'_> {
    fn pair(&mut self, i: usize, j: usize, stage: &'static str, margin: f64) {
        self.ab[i] = Some(j);
        self.ba[j] = Some(i);
        self.how.push((i, j, stage));
        self.margins.push(margin);
    }

    /// How alike `a[i]` and `b[j]` are, 0 to 1.
    fn similarity(&self, i: usize, j: usize) -> f64 {
        let (x, y) = (&self.a[i], &self.b[j]);
        if x.shape.is_some() && x.shape == y.shape && x.insns == y.insns {
            return 1.0;
        }
        // (weight, value) of what can be compared.
        let mut parts: Vec<(f64, f64)> = Vec::new();
        if let Some(c) = cosine(&x.mnems, &y.mnems) {
            parts.push((2.0, c));
            parts.push((1.0, ratio(x.insns, y.insns)));
            parts.push((1.0, ratio(x.blocks, y.blocks)));
            parts.push((0.5, ratio(x.edges, y.edges)));
            parts.push((0.5, if x.loops == y.loops { 1.0 } else { 0.0 }));
        } else {
            parts.push((1.0, ratio(x.size as u32, y.size as u32)));
        }
        if let Some(s) = jaccard(&x.strings, &y.strings) {
            parts.push((3.0, s));
        }
        if let Some(s) = multiset(&x.imports, &y.imports) {
            parts.push((2.0, s));
        }
        if let Some(s) = jaccard(&x.consts, &y.consts) {
            parts.push((2.0, s));
        }
        if let Some(s) = jaccard(&x.offsets, &y.offsets) {
            parts.push((1.5, s));
        }
        // (What it computes, however compiled: change 627.)
        // (Weighed by how much the smaller computes: a few facts, the
        // same state check, say little; zlib's `inflateGetHeader`,
        // `inflateValidate` and `inflatePrime` had been taken for one
        // another. And only when they agree, half or more: across
        // compiler families most facts differ, and the term, averaged in,
        // took pairs below the line: zlib by gcc against cl 75.9% -> 48.3%
        // of the functions matched. Change 630,
        // `KIRE_DIFF_EGRAPH_ANY_OFF`.)
        if let Some(s) = multiset(&x.fp, &y.fp) {
            let n = x.fp.len().min(y.fp.len());
            let agree = s >= 0.5 || crate::switches::on("KIRE_DIFF_EGRAPH_ANY_OFF");
            if n >= 8 && agree {
                parts.push((3.0 * (n as f64 / 16.0).min(1.0), s));
            }
        }
        // Callees and callers matched to each other.
        let near = |xs: &[usize], ys: &[usize], map: &[Option<usize>]| -> Option<f64> {
            let known: Vec<usize> = xs.iter().filter_map(|k| map[*k]).collect();
            if known.is_empty() && ys.is_empty() {
                return None;
            }
            let both = known.iter().filter(|k| ys.contains(k)).count() as f64;
            Some(2.0 * both / (xs.len() + ys.len()).max(1) as f64)
        };
        if let Some(s) = near(&x.callees, &y.callees, &self.ab) {
            parts.push((2.0, s));
        }
        if let Some(s) = near(&x.callers, &y.callers, &self.ab) {
            parts.push((1.0, s));
        }
        let w: f64 = parts.iter().map(|p| p.0).sum();
        let v = parts.iter().map(|p| p.0 * p.1).sum::<f64>() / w;
        // (Not quite identical.)
        v.min(0.99)
    }

    /// The unmatched callees at the same place in the calls of `a[i]` and
    /// `b[j]` (a longest common subsequence of the two, the library
    /// functions and matched callees as themselves, any two unmatched
    /// ones alike).
    fn aligned_calls(&self, i: usize, j: usize) -> Vec<(usize, usize)> {
        #[derive(PartialEq)]
        enum T<'s> {
            Known(usize),
            Lib(&'s str),
            Unknown(usize),
        }
        let xs: Vec<T> = self.a[i]
            .seq
            .iter()
            .take(400)
            .map(|c| match c {
                Call::Own(k) => match self.ab[*k] {
                    Some(m) => T::Known(m),
                    None => T::Unknown(*k),
                },
                Call::Lib(n) => T::Lib(n.as_str()),
            })
            .collect();
        let ys: Vec<T> = self.b[j]
            .seq
            .iter()
            .take(400)
            .map(|c| match c {
                Call::Own(k) => match self.ba[*k] {
                    Some(_) => T::Known(*k),
                    None => T::Unknown(*k),
                },
                Call::Lib(n) => T::Lib(n.as_str()),
            })
            .collect();
        if !xs.iter().any(|t| matches!(t, T::Unknown(_)))
            || !ys.iter().any(|t| matches!(t, T::Unknown(_)))
        {
            return Vec::new();
        }
        let same = |p: &T, q: &T| match (p, q) {
            (T::Unknown(_), T::Unknown(_)) => true,
            (p, q) => p == q,
        };
        let (n, m) = (xs.len(), ys.len());
        let mut dp = vec![0u16; (n + 1) * (m + 1)];
        for a in (0..n).rev() {
            for b in (0..m).rev() {
                dp[a * (m + 1) + b] = if same(&xs[a], &ys[b]) {
                    dp[(a + 1) * (m + 1) + b + 1] + 1
                } else {
                    dp[(a + 1) * (m + 1) + b].max(dp[a * (m + 1) + b + 1])
                };
            }
        }
        let mut out = Vec::new();
        let (mut a, mut b) = (0, 0);
        while a < n && b < m {
            if same(&xs[a], &ys[b]) && dp[a * (m + 1) + b] == dp[(a + 1) * (m + 1) + b + 1] + 1 {
                if let (T::Unknown(x), T::Unknown(y)) = (&xs[a], &ys[b]) {
                    out.push((*x, *y));
                }
                a += 1;
                b += 1;
            } else if dp[(a + 1) * (m + 1) + b] >= dp[a * (m + 1) + b + 1] {
                a += 1;
            } else {
                b += 1;
            }
        }
        out
    }

    /// Outwards from the matched pairs, through calls, until nothing new:
    /// in rounds, each taking the pairs of neighbours (callees of
    /// matched callers, callers of matched callees) that are each other's
    /// best by a margin; what a round matches makes the next one's
    /// similarities sharper.
    fn spread(&mut self) {
        let align_min = 0.4;
        let bonus = 0.1;
        let near_min = 0.5;
        let strict: f64 = 0.02;
        let mut margin = strict;
        // Each table's entries by offset from its start.
        let index = |side: &Side| -> Vec<HashMap<u64, usize>> {
            side.tables
                .iter()
                .map(|t| t.iter().map(|&(site, f)| (site - t[0].0, f)).collect())
                .collect()
        };
        let (ia, ib) = (index(self.sa), index(self.sb));
        // Candidates found so far: (a, b) -> (bonus, threshold).
        let mut cands: HashMap<(usize, usize), (f64, f64)> = HashMap::new();
        // The matched pairs to look around: all at first, then the new
        // ones and those whose neighbours were matched.
        let mut frontier: Vec<(usize, usize)> = self.how.iter().map(|p| (p.0, p.1)).collect();
        loop {
            for &(i, j) in &frontier {
                // Calls at the same place in the two call sequences: the
                // likeliest pairs, a bonus to how alike they are.
                for (x, y) in self.aligned_calls(i, j) {
                    let e = cands.entry((x, y)).or_insert((bonus, align_min));
                    *e = (bonus, align_min);
                }
                // Entries of tables the two are in, at the same offset
                // from them (the same member of the same struct).
                for &(t, o) in &self.sa.slots[i] {
                    for &(u, p) in &self.sb.slots[j] {
                        for (&off, &f) in &ia[t] {
                            let Some(d) = (off as i64).checked_sub(o as i64) else {
                                continue;
                            };
                            if d == 0 {
                                continue;
                            }
                            let Some(at) = (p as i64).checked_add(d).filter(|v| *v >= 0) else {
                                continue;
                            };
                            if let Some(&g) = ib[u].get(&(at as u64)) {
                                cands.entry((f, g)).or_insert((0.0, 0.4));
                            }
                        }
                    }
                }
                for (xs, ys) in [
                    (&self.a[i].callees, &self.b[j].callees),
                    (&self.a[i].callers, &self.b[j].callers),
                ] {
                    let xs: Vec<usize> = xs
                        .iter()
                        .copied()
                        .filter(|x| self.ab[*x].is_none())
                        .collect();
                    let ys: Vec<usize> = ys
                        .iter()
                        .copied()
                        .filter(|y| self.ba[*y].is_none())
                        .collect();
                    // (Not every pair among hundreds: the call sequences
                    // and the other pairs' neighbours find those.)
                    if xs.len() * ys.len() > 400 {
                        continue;
                    }
                    for &x in &xs {
                        for &y in &ys {
                            cands.entry((x, y)).or_insert((0.0, near_min));
                        }
                    }
                }
            }
            cands.retain(|&(x, y), _| self.ab[x].is_none() && self.ba[y].is_none());
            let mut scored: Vec<(f64, usize, usize)> = cands
                .iter()
                .filter_map(|(&(x, y), &(b, min))| {
                    let s = self.similarity(x, y);
                    (s >= min).then_some(((s + b).min(0.99), x, y))
                })
                .collect();
            // The best and second best of each function among them.
            let mut best_a: HashMap<usize, (f64, f64)> = HashMap::new();
            let mut best_b: HashMap<usize, (f64, f64)> = HashMap::new();
            for &(s, i, j) in &scored {
                for (m, k) in [(&mut best_a, i), (&mut best_b, j)] {
                    let e = m.entry(k).or_insert((0.0, 0.0));
                    if s > e.0 {
                        *e = (s, e.0);
                    } else if s > e.1 {
                        e.1 = s;
                    }
                }
            }
            scored.sort_by(|p, q| q.0.total_cmp(&p.0).then(p.1.cmp(&q.1)).then(p.2.cmp(&q.2)));
            let before = self.how.len();
            for (s, i, j) in scored {
                let (ba, bb) = (best_a[&i], best_b[&j]);
                if s >= ba.0
                    && s >= bb.0
                    && ba.1 < s - margin.max(1e-9)
                    && bb.1 < s - margin.max(1e-9)
                    && self.ab[i].is_none()
                    && self.ba[j].is_none()
                {
                    self.pair(i, j, "calls", (s - ba.1).min(s - bb.1));
                }
            }
            if self.how.len() == before {
                if margin == 0.0 {
                    break;
                }
                // Stalled: once without the margin (the best of each
                // other, a tie aside), then strict again.
                margin = 0.0;
                frontier.clear();
                continue;
            }
            margin = strict;
            // Next: the new pairs, and the matched callers and callees of
            // what they matched (their call sequences read differently now).
            let mut next: BTreeSet<(usize, usize)> = BTreeSet::new();
            for k in before..self.how.len() {
                let (x, y, _) = self.how[k];
                next.insert((x, y));
                for &n in self.a[x].callers.iter().chain(&self.a[x].callees) {
                    if let Some(m) = self.ab[n] {
                        next.insert((n, m));
                    }
                }
            }
            frontier = next.into_iter().collect();
        }
    }
}

/// Pairs matched by a key that is unique on both sides.
fn unique_keys<K: std::hash::Hash + Eq + Clone>(
    st: &mut State,
    key: impl Fn(&Func) -> Option<K>,
    stage: &'static str,
) {
    let mut ka: HashMap<K, Vec<usize>> = HashMap::new();
    for (i, f) in st.a.iter().enumerate() {
        if st.ab[i].is_none()
            && let Some(k) = key(f)
        {
            ka.entry(k).or_default().push(i);
        }
    }
    let mut kb: HashMap<K, Vec<usize>> = HashMap::new();
    for (j, f) in st.b.iter().enumerate() {
        if st.ba[j].is_none()
            && let Some(k) = key(f)
        {
            kb.entry(k).or_default().push(j);
        }
    }
    let mut pairs: Vec<(usize, usize)> = ka
        .iter()
        .filter_map(
            |(k, is)| match (is.as_slice(), kb.get(k).map(|v| v.as_slice())) {
                ([i], Some([j])) => Some((*i, *j)),
                _ => None,
            },
        )
        .collect();
    pairs.sort();
    for (i, j) in pairs {
        st.pair(i, j, stage, 1.0);
    }
}

/// One pair of the result.
pub struct Matched {
    pub a: usize,
    pub b: usize,
    pub stage: &'static str,
    pub similarity: f64,
    /// By how much it beat the next best candidate.
    pub margin: f64,
    /// Matched callers and callees that are callers and callees of the
    /// other too, and that aren't.
    pub agree: usize,
    pub disagree: usize,
    /// A sure match (see `sure`); otherwise a possible one.
    pub sure: bool,
}

/// Whether a pair is sure: identical code or the same name; or alike
/// enough, of similar size, its matched callers and callees mostly
/// matched to the other's, and (found through calls or by likeness) well
/// ahead of the next candidate. Wrong pairs are worse than missed ones
/// (a wrong name carried over misleads, and its callers are named after
/// it): on gcc against clang builds, where the answer is known, about 99%
/// of the sure pairs are right (half the functions); of the possible
/// ones, about 80%.
fn sure(m: &Matched, x: &Func, y: &Func) -> bool {
    if matches!(m.stage, "name" | "code") || m.similarity >= 1.0 {
        return true;
    }
    if m.agree + m.disagree > 0 && (m.agree as f64) < 0.8 * (m.agree + m.disagree) as f64 {
        return false;
    }
    let (lo, hi) = (x.size.min(y.size), x.size.max(y.size));
    if (lo as f64) < 0.5 * hi as f64 {
        return false;
    }
    match m.stage {
        "strings" => true,
        "fingerprint" => m.similarity >= 0.7,
        "calls" => {
            m.similarity >= 0.75 && m.margin >= 0.05 && (m.agree + m.disagree == 0 || m.agree >= 1)
        }
        _ => m.similarity >= 0.8 && m.margin >= 0.05,
    }
}

pub struct Diff {
    pub a: Side,
    pub b: Side,
    pub pairs: Vec<Matched>,
    pub only_a: Vec<usize>,
    pub only_b: Vec<usize>,
}

/// Match the functions of `a` and `b`.
pub fn compare(a: Side, b: Side, ignore_names: bool) -> Diff {
    let mut st = State {
        a: &a.funcs,
        b: &b.funcs,
        sa: &a,
        sb: &b,
        ab: vec![None; a.funcs.len()],
        ba: vec![None; b.funcs.len()],
        how: Vec::new(),
        margins: Vec::new(),
    };
    // 1. Names (not addresses: `sub_401000` names nothing).
    if !ignore_names {
        unique_keys(&mut st, |f| f.name.clone(), "name");
    }
    // 2. The same code (with enough of it to tell functions apart).
    unique_keys(
        &mut st,
        |f| f.shape.filter(|_| f.insns >= 5).map(|s| (s, f.insns)),
        "code",
    );
    // 3. The same strings (what compilers keep as written), then the same
    // fingerprint: what it uses and its shape.
    unique_keys(
        &mut st,
        |f| (f.strings.iter().map(|s| s.len()).sum::<usize>() >= 8).then(|| f.strings.clone()),
        "strings",
    );
    unique_keys(
        &mut st,
        |f| {
            (!f.strings.is_empty() || !f.imports.is_empty() || !f.consts.is_empty()).then(|| {
                (
                    f.strings.clone(),
                    f.imports.clone(),
                    f.consts.clone(),
                    f.blocks,
                    f.loops,
                )
            })
        },
        "fingerprint",
    );
    // (The same computations, enough of them to tell functions apart:
    // change 627.)
    unique_keys(
        &mut st,
        |f| (f.fp.len() >= 6).then(|| f.fp.clone()),
        "computes",
    );
    // 4. Through calls.
    st.spread();
    // 5. The rest that shares something: candidates by what they use (a
    // string, constant or library function few functions use).
    let mut index: HashMap<String, (Vec<usize>, Vec<usize>)> = HashMap::new();
    let tokens = |f: &Func| -> Vec<String> {
        let mut t: Vec<String> = f.strings.iter().map(|s| format!("s:{s}")).collect();
        t.extend(f.consts.iter().map(|c| format!("c:{c:x}")));
        let mut im = f.imports.clone();
        im.dedup();
        t.extend(im.iter().map(|i| format!("i:{i}")));
        let mut fp = f.fp.clone();
        fp.dedup();
        t.extend(fp.iter().map(|h| format!("f:{h}")));
        t
    };
    for (i, f) in a.funcs.iter().enumerate() {
        if st.ab[i].is_none() {
            for t in tokens(f) {
                index.entry(t).or_default().0.push(i);
            }
        }
    }
    for (j, f) in b.funcs.iter().enumerate() {
        if st.ba[j].is_none() {
            for t in tokens(f) {
                index.entry(t).or_default().1.push(j);
            }
        }
    }
    let mut cand: BTreeSet<(usize, usize)> = BTreeSet::new();
    for (xs, ys) in index.values() {
        if xs.len() * ys.len() > 64 {
            continue;
        }
        for &i in xs {
            for &j in ys {
                cand.insert((i, j));
            }
        }
    }
    let mut sims: Vec<(f64, usize, usize)> = cand
        .into_iter()
        .map(|(i, j)| (st.similarity(i, j), i, j))
        .filter(|p| p.0 >= 0.6)
        .collect();
    sims.sort_by(|p, q| q.0.total_cmp(&p.0).then(p.1.cmp(&q.1)).then(p.2.cmp(&q.2)));
    // (The margin: over the next best of either among these.)
    let mut second: HashMap<(bool, usize), Vec<f64>> = HashMap::new();
    for &(s, i, j) in &sims {
        second.entry((false, i)).or_default().push(s);
        second.entry((true, j)).or_default().push(s);
    }
    let next = |k: (bool, usize)| {
        second
            .get(&k)
            .and_then(|v| v.get(1))
            .copied()
            .unwrap_or(0.0)
    };
    for (s, i, j) in sims.clone() {
        if st.ab[i].is_none() && st.ba[j].is_none() {
            let m = (s - next((false, i))).min(s - next((true, j)));
            st.pair(i, j, "alike", m);
        }
    }
    st.spread();
    let how = std::mem::take(&mut st.how);
    let margins = std::mem::take(&mut st.margins);
    let mut pairs: Vec<Matched> = how
        .into_iter()
        .zip(margins)
        .map(|((i, j, stage), margin)| {
            // The matched neighbours that agree: callers and callees of
            // a[i] matched to callers and callees of b[j].
            let (x, y) = (&a.funcs[i], &b.funcs[j]);
            let near_b: Vec<usize> = y.callers.iter().chain(&y.callees).copied().collect();
            let (mut agree, mut disagree) = (0, 0);
            for n in x.callers.iter().chain(&x.callees) {
                if let Some(m) = st.ab[*n] {
                    if near_b.contains(&m) {
                        agree += 1;
                    } else {
                        disagree += 1;
                    }
                }
            }
            let similarity = st.similarity(i, j);
            Matched {
                a: i,
                b: j,
                stage,
                similarity,
                margin,
                agree,
                disagree,
                sure: false,
            }
        })
        .collect();
    for p in &mut pairs {
        p.sure = sure(p, &a.funcs[p.a], &b.funcs[p.b]);
    }
    pairs.sort_by_key(|p| a.funcs[p.a].address);
    let only_a = (0..a.funcs.len()).filter(|i| st.ab[*i].is_none()).collect();
    let only_b = (0..b.funcs.len()).filter(|j| st.ba[*j].is_none()).collect();
    Diff {
        a,
        b,
        pairs,
        only_a,
        only_b,
    }
}

impl Diff {
    pub fn identical(&self) -> usize {
        self.pairs.iter().filter(|p| p.similarity >= 1.0).count()
    }

    pub fn to_json(&self, all: bool) -> Value {
        let f = |x: &Func| json!({ "id": x.id, "address": x.address, "name": x.label(), "size": x.size });
        let pairs: Vec<Value> = self
            .pairs
            .iter()
            .filter(|p| all || p.similarity < 1.0)
            .map(|p| {
                json!({
                    "a": f(&self.a.funcs[p.a]),
                    "b": f(&self.b.funcs[p.b]),
                    "how": p.stage,
                    "similarity": (p.similarity * 1000.0).round() / 1000.0,
                    "identical": p.similarity >= 1.0,
                    "margin": (p.margin * 1000.0).round() / 1000.0,
                    "agree": p.agree,
                    "disagree": p.disagree,
                    "sure": p.sure,
                })
            })
            .collect();
        json!({
            "a": { "id": self.a.binary_id, "name": self.a.name, "functions": self.a.funcs.len() },
            "b": { "id": self.b.binary_id, "name": self.b.name, "functions": self.b.funcs.len() },
            "matched": self.pairs.len(),
            "sure": self.pairs.iter().filter(|p| p.sure).count(),
            "possible": self.pairs.iter().filter(|p| !p.sure).count(),
            "identical": self.identical(),
            "changed": self.pairs.len() - self.identical(),
            "by_stage": self.by_stage(),
            "pairs": pairs,
            "only_a": self.only_a.iter().map(|i| f(&self.a.funcs[*i])).collect::<Vec<_>>(),
            "only_b": self.only_b.iter().map(|j| f(&self.b.funcs[*j])).collect::<Vec<_>>(),
        })
    }

    fn by_stage(&self) -> BTreeMap<&'static str, usize> {
        let mut m = BTreeMap::new();
        for p in &self.pairs {
            *m.entry(p.stage).or_default() += 1;
        }
        m
    }

    pub fn text(&self, all: bool) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "{} ({} functions) and {} ({} functions): {} matched ({} sure, {} possible), {} identical, {} changed; {} only in {}, {} only in {}",
            self.a.name,
            self.a.funcs.len(),
            self.b.name,
            self.b.funcs.len(),
            self.pairs.len(),
            self.pairs.iter().filter(|p| p.sure).count(),
            self.pairs.iter().filter(|p| !p.sure).count(),
            self.identical(),
            self.pairs.len() - self.identical(),
            self.only_a.len(),
            self.a.name,
            self.only_b.len(),
            self.b.name
        );
        let stages: Vec<String> = self
            .by_stage()
            .iter()
            .map(|(k, v)| format!("{k} {v}"))
            .collect();
        let _ = writeln!(out, "matched by: {}", stages.join(", "));
        let line = |out: &mut String, p: &Matched| {
            let (x, y) = (&self.a.funcs[p.a], &self.b.funcs[p.b]);
            let _ = writeln!(
                out,
                "  {:5.1}%  {:>10x} {:<32} {:>10x} {:<32} ({})",
                p.similarity * 100.0,
                x.address,
                x.label(),
                y.address,
                y.label(),
                p.stage
            );
        };
        for (sure, head) in [
            (
                true,
                if all {
                    "matched"
                } else {
                    "changed (least alike first)"
                },
            ),
            (
                false,
                "possible: not sure enough to carry names over (least alike first)",
            ),
        ] {
            let mut list: Vec<&Matched> = self
                .pairs
                .iter()
                .filter(|p| p.sure == sure && (all || p.similarity < 1.0))
                .collect();
            list.sort_by(|p, q| p.similarity.total_cmp(&q.similarity));
            if list.is_empty() {
                continue;
            }
            let _ = writeln!(out, "\n{head}:");
            for p in list {
                line(&mut out, p);
            }
        }
        for (list, side) in [(&self.only_a, &self.a), (&self.only_b, &self.b)] {
            if list.is_empty() {
                continue;
            }
            let _ = writeln!(out, "\nonly in {}:", side.name);
            for &i in list {
                let x = &side.funcs[i];
                let _ = writeln!(out, "  {:>10x} {} ({} bytes)", x.address, x.label(), x.size);
            }
        }
        out
    }

    /// Give `b`'s functions without a name the name of the function they
    /// matched in `a`, and its comment where they have none. Returns
    /// (names, comments) carried.
    ///
    /// Only the sure pairs, unless `possible`: then the possible ones too,
    /// with a comment that says so (where there is none).
    pub fn carry(&self, conn: &Connection, possible: bool) -> Result<(usize, usize), String> {
        let mut names = 0;
        let mut comments = 0;
        let comment_of = |sha: &str, addr: u64| -> Option<String> {
            conn.query_row(
                "SELECT text FROM comments WHERE binary_sha256 = ?1 AND address = ?2 AND scope = 'function'",
                params![sha, addr as i64],
                |r| r.get(0),
            )
            .ok()
        };
        for p in self.pairs.iter().filter(|p| p.sure || possible) {
            let (x, y) = (&self.a.funcs[p.a], &self.b.funcs[p.b]);
            if y.name.is_none()
                && let Some(n) = &x.name
            {
                super::notes::set_name(conn, self.b.binary_id, y.address, n)?;
                names += 1;
                if !p.sure && comment_of(&self.b.sha256, y.address).is_none() {
                    let note = format!(
                        "Possibly {n} of {}: named by `db diff` ({:.0}% alike, not sure).",
                        self.a.name,
                        p.similarity * 100.0
                    );
                    super::notes::set_comment(
                        conn,
                        self.b.binary_id,
                        y.address,
                        super::notes::Scope::Function,
                        &note,
                    )?;
                    comments += 1;
                    continue;
                }
            }
            if let Some(c) = comment_of(&self.a.sha256, x.address)
                && comment_of(&self.b.sha256, y.address).is_none()
            {
                super::notes::set_comment(
                    conn,
                    self.b.binary_id,
                    y.address,
                    super::notes::Scope::Function,
                    &c,
                )?;
                comments += 1;
            }
        }
        Ok((names, comments))
    }
}

/// `kire db P facts BINARY`: each function's facts with their addresses
/// (`decompile::fingerprint::facts`).
pub fn facts_cli(conn: &Connection, binary: &str, generic: bool, out: &mut String) -> Result<(), String> {
    let b = super::query::one(conn, binary)?;
    let side = load(conn, b.id)?;
    let e = |e: rusqlite::Error| e.to_string();
    let (path, sha256): (String, String) = conn
        .query_row("SELECT path, sha256 FROM binaries WHERE id = ?1", [b.id], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .map_err(e)?;
    let mut imports: crate::hmap::HashMap<u64, String> = Default::default();
    {
        let mut st = conn
            .prepare("SELECT address, import_name FROM functions WHERE binary_id = ?1 AND import_name IS NOT NULL")
            .map_err(e)?;
        let rows = st
            .query_map([b.id], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))
            .map_err(e)?;
        for row in rows.flatten() {
            imports.insert(row.0 as u64, row.1);
        }
    }
    let mut text = String::new();
    super::funcs::with_binary(&path, &sha256, |obj, _, _| {
        let ctx = crate::decompile::context_with(obj, Box::new(|_| None), Vec::new());
        for f in &side.funcs {
            if f.size == 0 {
                continue;
            }
            for (at, fact) in crate::decompile::fingerprint::facts(obj, &ctx, f.address, f.size, &imports, generic) {
                let _ = writeln!(text, "{:x}\t{at:x}\t{fact}", f.address);
            }
        }
        Ok(())
    })?;
    out.push_str(&text);
    Ok(())
}

pub struct CliOpts {
    pub ignore_names: bool,
    pub all: bool,
    pub carry: bool,
    pub carry_possible: bool,
    pub as_json: bool,
}

/// `db diff A B`.
pub fn cli(conn: &Connection, a: &str, b: &str, opts: &CliOpts) -> Result<String, String> {
    let CliOpts {
        ignore_names,
        all,
        carry,
        carry_possible,
        as_json,
    } = *opts;
    let ba = super::query::one(conn, a)?;
    let bb = super::query::one(conn, b)?;
    let d = compare(load(conn, ba.id)?, load(conn, bb.id)?, ignore_names);
    let mut out = if as_json {
        serde_json::to_string_pretty(&d.to_json(all)).unwrap() + "\n"
    } else {
        d.text(all)
    };
    if carry || carry_possible {
        let (n, c) = d.carry(conn, carry_possible)?;
        if !as_json {
            let _ = writeln!(out, "\ncarried to {}: {n} names, {c} comments", d.b.name);
        }
    }
    Ok(out)
}

/// `/api/diff/A/B`: the comparison as JSON.
pub fn api(
    conn: &Connection,
    a: i64,
    b: i64,
    ignore_names: bool,
    all: bool,
) -> Result<Value, String> {
    for id in [a, b] {
        super::notes::sha_of(conn, id)?;
    }
    let d = compare(load(conn, a)?, load(conn, b)?, ignore_names);
    Ok(d.to_json(all))
}

/// `POST /api/diff/A/B/carry`: names and comments carried from A to B.
pub fn carry_api(
    conn: &Connection,
    a: i64,
    b: i64,
    possible: bool,
) -> Result<(usize, usize), String> {
    for id in [a, b] {
        super::notes::sha_of(conn, id)?;
    }
    compare(load(conn, a)?, load(conn, b)?, false).carry(conn, possible)
}

/// One row of two functions' code side by side: a line of each (or of
/// one), and whether they are the same (addresses aside), changed, or only
/// in one.
#[derive(Clone, Debug, PartialEq)]
pub struct SideRow {
    pub a: Option<String>,
    pub b: Option<String>,
    pub kind: &'static str,
}

/// A line with what depends on where things were linked masked out: the
/// names made of addresses (`sub_4012a0`, `data_6020`, `var_18` stays), and
/// numbers that look like addresses.
fn masked(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let b = line.as_bytes();
    let mut i = 0;
    while i < b.len() {
        // `sub_`, `data_`, `loc_`, `off_`, `unk_` + hexadecimal.
        let word_start = i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_');
        if word_start {
            if let Some(p) = [
                "sub_", "data_", "loc_", "off_", "unk_", "dword_", "qword_", "byte_",
            ]
            .iter()
            .find(|p| line[i..].starts_with(*p))
            {
                let mut j = i + p.len();
                while j < b.len() && b[j].is_ascii_hexdigit() {
                    j += 1;
                }
                if j > i + p.len()
                    && (j == b.len() || !(b[j].is_ascii_alphanumeric() || b[j] == b'_'))
                {
                    out.push_str(p);
                    i = j;
                    continue;
                }
            }
            if line[i..].starts_with("0x") {
                let mut j = i + 2;
                while j < b.len() && b[j].is_ascii_hexdigit() {
                    j += 1;
                }
                if j - i - 2 >= 4 {
                    out.push_str("0x_");
                    i = j;
                    continue;
                }
            }
        }
        out.push(b[i] as char);
        i += 1;
    }
    out.trim().to_string()
}

/// Two functions' code (decompiled C, or disassembly) side by side: the
/// lines both have in the same order aligned (a longest common
/// subsequence of the lines, addresses aside), the lines between them
/// paired as changed while both sides have some, the rest only in one.
/// With `disasm`, lines of a disassembly: compared by their instruction
/// (after the address and the bytes), branch targets and other addresses
/// masked.
pub fn side_by_side(a: &str, b: &str, disasm: bool) -> Vec<SideRow> {
    let key = |l: &str| {
        if disasm {
            let ins = l.rsplit('\t').next().unwrap_or(l);
            // (Bare hexadecimal numbers of four digits or more: addresses.)
            ins.split(' ')
                .map(|w| {
                    let h = w.trim_end_matches(',');
                    if h.len() >= 4 && h.bytes().all(|c| c.is_ascii_hexdigit()) {
                        "_".to_string()
                    } else if w.starts_with('<') {
                        "<_>".to_string()
                    } else {
                        masked(w)
                    }
                })
                .collect::<Vec<_>>()
                .join(" ")
        } else {
            masked(l)
        }
    };
    let la: Vec<&str> = a.lines().collect();
    let lb: Vec<&str> = b.lines().collect();
    let ma: Vec<String> = la.iter().map(|l| key(l)).collect();
    let mb: Vec<String> = lb.iter().map(|l| key(l)).collect();
    let (n, m) = (la.len(), lb.len());
    // (Too long to align line by line: one after the other.)
    let pairs: Vec<(usize, usize)> = if n.saturating_mul(m) > 25_000_000 {
        Vec::new()
    } else {
        let mut t = vec![0u32; (n + 1) * (m + 1)];
        let at = |i: usize, j: usize| i * (m + 1) + j;
        for i in (0..n).rev() {
            for j in (0..m).rev() {
                t[at(i, j)] = if ma[i] == mb[j] {
                    t[at(i + 1, j + 1)] + 1
                } else {
                    t[at(i + 1, j)].max(t[at(i, j + 1)])
                };
            }
        }
        let (mut i, mut j) = (0, 0);
        let mut out = Vec::new();
        while i < n && j < m {
            if ma[i] == mb[j] {
                out.push((i, j));
                i += 1;
                j += 1;
            } else if t[at(i + 1, j)] >= t[at(i, j + 1)] {
                i += 1;
            } else {
                j += 1;
            }
        }
        out
    };
    let mut rows = Vec::new();
    let (mut i, mut j) = (0, 0);
    let gap = |i0: usize, i1: usize, j0: usize, j1: usize, rows: &mut Vec<SideRow>| {
        let (k, l) = (i1 - i0, j1 - j0);
        for x in 0..k.max(l) {
            let a = (x < k).then(|| la[i0 + x].to_string());
            let b = (x < l).then(|| lb[j0 + x].to_string());
            let kind = match (&a, &b) {
                (Some(_), Some(_)) => "changed",
                (Some(_), None) => "only-a",
                _ => "only-b",
            };
            rows.push(SideRow { a, b, kind });
        }
    };
    for (pi, pj) in pairs {
        gap(i, pi, j, pj, &mut rows);
        rows.push(SideRow {
            a: Some(la[pi].to_string()),
            b: Some(lb[pj].to_string()),
            kind: "same",
        });
        i = pi + 1;
        j = pj + 1;
    }
    gap(i, n, j, m, &mut rows);
    rows
}

/// `GET /api/function/A/versus/B`: two functions' decompiled code side by
/// side (`code=disasm`: their disassembly), with the rows' counts.
pub fn versus_api(a_text: &str, b_text: &str, disasm: bool) -> Value {
    let rows = side_by_side(a_text, b_text, disasm);
    let count = |k: &str| rows.iter().filter(|r| r.kind == k).count();
    let (same, changed, only_a, only_b) = (
        count("same"),
        count("changed"),
        count("only-a"),
        count("only-b"),
    );
    json!({
        "same": same, "changed": changed, "only_a": only_a, "only_b": only_b,
        "rows": rows.iter().map(|r| json!({ "a": r.a, "b": r.b, "kind": r.kind })).collect::<Vec<_>>(),
    })
}

#[cfg(test)]
mod side_tests {
    use super::*;

    #[test]
    fn two_versions_side_by_side() {
        let a = "int f(int x)\n{\n    g(x);\n    return sub_4012a0(x) + 1;\n}\n";
        let b = "int f(int x)\n{\n    if (x < 0)\n        return 0;\n    return sub_4013b0(x) + 2;\n}\n";
        let rows = side_by_side(a, b, false);
        let kinds: Vec<&str> = rows.iter().map(|r| r.kind).collect();
        assert_eq!(
            kinds,
            ["same", "same", "changed", "changed", "only-b", "same"],
            "{rows:?}"
        );
        assert_eq!(
            masked("return sub_4012a0(0x601040) + data_6020;"),
            "return sub_(0x_) + data_;"
        );
        assert_eq!(masked("x = 0x10;"), "x = 0x10;");
        let a =
            "  401000:\t55\tpush   rbp\n  401001:\te8 10 00 00 00\tcall   401016 <sub_401016>\n";
        let b = "  402000:\t55\tpush   rbp\n  402001:\te8 20 00 00 00\tcall   402026 <helper>\n";
        let rows = side_by_side(a, b, true);
        assert!(rows.iter().all(|r| r.kind == "same"), "{rows:?}");
    }
}
