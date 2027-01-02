//! Strings built by code: constant stores to consecutive bytes of one
//! buffer (`mov qword [rdi], 0x6f77206f6c6c6568` ..., or 16 bytes copied
//! from read-only data) that together hold text. Compilers inline
//! `strcpy(p, "hello")`, `char s[] = "..."` and `memcpy` of a literal this
//! way; malware builds strings on the stack to hide them. Found in one
//! block at a time; the decompiler shows them as the call they stand for,
//! the strings list lists them.

use crate::hmap::HashMap;

use super::Ctx;
use super::ir::*;

/// Where a store writes: the buffer and the offset in it.
#[derive(Clone, Debug, PartialEq)]
enum Base {
    Stack,
    Global,
    Expr(Expr),
}

/// A string some stores build.
#[derive(Clone, Debug)]
pub struct Built {
    /// The statements (block, index), in order.
    pub stmts: Vec<(usize, usize)>,
    /// The instructions that write it.
    pub addrs: Vec<u64>,
    /// Where it is written.
    pub dest: Expr,
    /// All the bytes written (the text, its NUL, anything after).
    pub bytes: Vec<u8>,
    pub text: String,
    /// Bytes a character: 1, or 2 (UTF-16) or 4 (UTF-32) for wide text.
    pub unit: u8,
    /// Characters of zeros after the text: 1 for its NUL alone, more
    /// for an array padded with them, 0 for text without its NUL.
    pub zeros: usize,
}

impl Built {
    /// The C calls it stands for: `strcpy(dest, "text")` (`wcscpy` for
    /// `wchar_t` text); with zeros after it, `memcpy(dest, "...", n)`, or
    /// (`split`: two statements to put them in) the copy and a `memset`
    /// of the zeros. `pe`: Windows, where `wchar_t` is 2 bytes (elsewhere
    /// 4).
    pub fn calls(&self, full: u8, pe: bool, split: bool) -> Vec<(String, Vec<Expr>)> {
        let wchar = if pe { 2 } else { 4 };
        let prefix = match self.unit {
            1 => "",
            u if u == wchar => "L",
            2 => "u",
            _ => "U",
        };
        let text = escape(&self.text);
        let copy = (self.unit == 1 || self.unit == wchar).then(|| {
            let f = if self.unit == 1 { "strcpy" } else { "wcscpy" };
            let lit = format!("{prefix}\"{text}\"");
            (f.to_string(), vec![self.dest.clone(), Expr::Literal(lit)])
        });
        // The string, then zeros to the end of the array (`char
        // buf[64] = "hi"`): the copy and a `memset` when there are many.
        let pad = (self.zeros.saturating_sub(1)) * self.unit as usize;
        if self.zeros == 1
            && let Some(c) = copy
        {
            return vec![c];
        }
        if split
            && pad >= 8
            && let Some(c) = copy
        {
            let at = self.bytes.len() - pad;
            return vec![
                c,
                (
                    "memset".into(),
                    vec![
                        offset(&self.dest, at as i64),
                        Expr::Const(0, 4),
                        Expr::Const(pad as u64, full),
                    ],
                ),
            ];
        }
        // Every byte: the zeros after the text spelled out, but for the
        // literal's own NUL.
        let zeros = "\\0".repeat(self.zeros.saturating_sub(1));
        let lit = format!("{prefix}\"{text}{zeros}\"");
        vec![(
            "memcpy".into(),
            vec![
                self.dest.clone(),
                Expr::Literal(lit),
                Expr::Const(self.bytes.len() as u64, full),
            ],
        )]
    }
}

pub(super) fn escape(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

/// `dest + k`.
fn offset(dest: &Expr, k: i64) -> Expr {
    match dest {
        Expr::StackAddr(o) => Expr::StackAddr(o + k),
        Expr::Global(g) => Expr::Global(g.wrapping_add(k as u64)),
        x => {
            let w = x.width().max(4);
            super::simplify::simplify(Expr::bin(
                BinOp::Add,
                x.clone(),
                Expr::Const(k as u64, w),
                w,
            ))
        }
    }
}

fn split_addr(a: &Expr) -> (Base, i64) {
    match a {
        Expr::StackAddr(o) => (Base::Stack, *o),
        Expr::Global(g) => (Base::Global, *g as i64),
        Expr::Bin(BinOp::Add, x, k, _) if let Expr::Const(k, kw) = **k => {
            let (b, o) = split_addr(x);
            let k = sign_extend(k, kw);
            match b {
                Base::Expr(_) => (Base::Expr((**x).clone()), k),
                b => (b, o + k),
            }
        }
        x => (Base::Expr(x.clone()), 0),
    }
}

fn sign_extend(v: u64, w: u8) -> i64 {
    match w {
        1 => v as u8 as i8 as i64,
        2 => v as u16 as i16 as i64,
        4 => v as u32 as i32 as i64,
        _ => v as i64,
    }
}

/// The bytes a value written with width `w` holds, when constant.
fn bytes_of(e: &Expr, w: u8, regs: &HashMap<Loc, Expr>, ctx: &Ctx, depth: u32) -> Option<Vec<u8>> {
    if depth > 4 {
        return None;
    }
    match e {
        Expr::Const(c, _) if w <= 8 => Some(c.to_le_bytes()[..w as usize].to_vec()),
        Expr::Const(..) => None,
        Expr::Bits(x, ..) => bytes_of(x, w, regs, ctx, depth + 1),
        // The low bytes of a wider value (`mov eax, 0x74; mov [p+8], ax`).
        Expr::Trunc(x, _) => {
            let full = match &**x {
                Expr::Loc(l) => regs.get(l).map(|v| v.width()).unwrap_or(8),
                x => x.width(),
            };
            let mut b = bytes_of(x, full.max(w), regs, ctx, depth + 1)?;
            b.truncate(w as usize);
            Some(b)
        }
        Expr::Zext(x, from, _) if *from < w => {
            let mut b = bytes_of(x, *from, regs, ctx, depth + 1)?;
            b.resize(w as usize, 0);
            Some(b)
        }
        Expr::Load(a, lw, _) if *lw == w => match **a {
            Expr::Global(g) => (ctx.rodata)(g, w as usize),
            _ => None,
        },
        Expr::Loc(l) => bytes_of(regs.get(l)?, w, regs, ctx, depth + 1),
        // An address in the program (32-bit x86: `0x406241` is "Ab@" as
        // much as a pointer); `finish` only takes it among other stores.
        Expr::Global(g) if w <= 8 => Some(g.to_le_bytes()[..w as usize].to_vec()),
        _ => None,
    }
}

/// A store's destination and value, for stores to memory and to stack
/// slots.
fn store_of(k: &StmtKind) -> Option<(Expr, &Expr, u8)> {
    match k {
        StmtKind::Store(a, v, w) => Some((a.clone(), v, *w)),
        StmtKind::Assign(Loc::Stack(o, w), v) => Some((Expr::StackAddr(*o), v, *w)),
        _ => None,
    }
}

fn mentions(e: &Expr, l: &Loc) -> bool {
    match e {
        Expr::Loc(x) => x == l,
        e => e.children().into_iter().any(|c| mentions(c, l)),
    }
}

/// Reads memory other than read-only constants.
fn reads_memory(e: &Expr) -> bool {
    match e {
        Expr::Load(a, ..) if matches!(**a, Expr::Global(_)) => false,
        Expr::Load(..) => true,
        e => e.children().into_iter().any(reads_memory),
    }
}

struct Piece {
    off: i64,
    bytes: Vec<u8>,
    at: (usize, usize),
    /// The value is an address in the program as well.
    addr: bool,
}

/// Is the stored value (through the registers) an address in the program?
fn is_addr(e: &Expr, regs: &HashMap<Loc, Expr>) -> bool {
    match e {
        Expr::Global(_) => true,
        Expr::Loc(l) => regs.get(l).is_some_and(|v| matches!(v, Expr::Global(_))),
        Expr::Trunc(x, _) | Expr::Bits(x, ..) => is_addr(x, regs),
        _ => false,
    }
}

/// Could stores to `a` and to `b` write the same bytes? Different stack
/// slots, or different globals, are told apart by their offsets; any
/// pointer may point anywhere but the stack.
fn may_alias(a: &Base, b: &Base) -> bool {
    match (a, b) {
        (Base::Stack, Base::Stack) | (Base::Global, Base::Global) => true,
        (Base::Stack, _) | (_, Base::Stack) => false,
        _ => true,
    }
}

/// The strings the blocks build. `min_len`: the fewest characters.
pub fn find(blocks: &[Block], ctx: &Ctx, min_len: usize) -> Vec<Built> {
    let mut out = Vec::new();
    for (bi, b) in blocks.iter().enumerate() {
        let mut regs: HashMap<Loc, Expr> = HashMap::default();
        let mut open: Vec<(Base, Vec<Piece>)> = Vec::new();
        let finish_if = |open: &mut Vec<(Base, Vec<Piece>)>,
                         done: &dyn Fn(&Base, &[Piece]) -> bool,
                         out: &mut Vec<Built>| {
            let mut i = 0;
            while i < open.len() {
                if done(&open[i].0, &open[i].1) {
                    let (base, pieces) = open.remove(i);
                    finish(&base, pieces, blocks, min_len, out);
                } else {
                    i += 1;
                }
            }
        };
        for (i, s) in b.stmts.iter().enumerate() {
            if let Some((a, v, w)) = store_of(&s.kind) {
                let (base, off) = split_addr(&a);
                let constant = (!reads_memory(&a))
                    .then(|| bytes_of(v, w, &regs, ctx, 0))
                    .flatten();
                // What this store may write over: a buffer through another
                // pointer, or (non-constant) the bytes of one being built.
                let end = off + w as i64;
                finish_if(
                    &mut open,
                    &|g: &Base, pieces: &[Piece]| {
                        if g == &base {
                            constant.is_none()
                                && (base != Base::Stack && base != Base::Global
                                    || pieces
                                        .iter()
                                        .any(|p| p.off < end && off < p.off + p.bytes.len() as i64))
                        } else {
                            may_alias(g, &base)
                                && !matches!((g, &base), (Base::Global, Base::Global))
                        }
                    },
                    &mut out,
                );
                if let Some(bytes) = constant {
                    let piece = Piece {
                        off,
                        bytes,
                        at: (bi, i),
                        addr: is_addr(v, &regs),
                    };
                    match open.iter_mut().find(|g| g.0 == base) {
                        Some(g) => g.1.push(piece),
                        None => open.push((base, vec![piece])),
                    }
                }
                if let StmtKind::Assign(l, _) = &s.kind {
                    regs.retain(|k, v| k != l && !mentions(v, l));
                }
                continue;
            }
            match &s.kind {
                StmtKind::Assign(l, e) => {
                    // A read could see a buffer half built; a change to a
                    // register moves the buffer it points to.
                    let reads = reads_memory(e);
                    finish_if(
                        &mut open,
                        &|g: &Base, _: &[Piece]| {
                            reads || matches!(g, Base::Expr(x) if mentions(x, l))
                        },
                        &mut out,
                    );
                    // The value with the constants known so far in it (a
                    // constant built in steps: `mov`, then `movk`s).
                    let known = super::simplify::simplify(e.clone().map(&mut |x| match x {
                        Expr::Loc(k) => match regs.get(&k) {
                            Some(v @ Expr::Const(..)) => v.clone(),
                            _ => Expr::Loc(k),
                        },
                        x => x,
                    }));
                    regs.retain(|k, v| k != l && !mentions(v, l));
                    if matches!(l, Loc::Reg(_)) && !mentions(&known, l) {
                        regs.insert(*l, known);
                    }
                }
                StmtKind::Nop | StmtKind::Jump(_) => {}
                _ => {
                    finish_if(&mut open, &|_: &Base, _: &[Piece]| true, &mut out);
                    regs.clear();
                }
            }
        }
        finish_if(&mut open, &|_: &Base, _: &[Piece]| true, &mut out);
    }
    out.sort_by_key(|b| b.stmts.first().copied());
    out
}

/// The strings in one buffer's stores: each run of touching stores whose
/// bytes are text.
fn finish(base: &Base, pieces: Vec<Piece>, blocks: &[Block], min_len: usize, out: &mut Vec<Built>) {
    // Runs: pieces that touch or overlap, by offset.
    let mut order: Vec<usize> = (0..pieces.len()).collect();
    order.sort_by_key(|&i| (pieces[i].off, pieces[i].at));
    let mut runs: Vec<Vec<usize>> = Vec::new();
    let mut end = i64::MIN;
    for i in order {
        let p = &pieces[i];
        let p_end = p.off + p.bytes.len() as i64;
        match runs.last_mut() {
            Some(r) if p.off <= end => {
                r.push(i);
                end = end.max(p_end);
            }
            _ => {
                runs.push(vec![i]);
                end = p_end;
            }
        }
    }
    for mut run in runs {
        // Later stores win where they overlap.
        run.sort_by_key(|&i| pieces[i].at);
        let Some(start) = run.iter().map(|&i| pieces[i].off).min() else { continue };
        let compose = |run: &[usize]| -> Vec<u8> {
            let stop = run
                .iter()
                .map(|&i| pieces[i].off + pieces[i].bytes.len() as i64)
                .max()
                .unwrap_or(start);
            let mut bytes = vec![0u8; (stop - start) as usize];
            for &i in run {
                let p = &pieces[i];
                let o = (p.off - start) as usize;
                bytes[o..o + p.bytes.len()].copy_from_slice(&p.bytes);
            }
            bytes
        };
        // The text, or text the run starts with that ends where a store
        // ends (`{"name", 1, 2}`: the name, then the numbers).
        let mut cuts: Vec<i64> = run
            .iter()
            .map(|&i| pieces[i].off + pieces[i].bytes.len() as i64)
            .filter(|&c| {
                !run.iter().any(|&j| {
                    let p = &pieces[j];
                    p.off < c && c < p.off + p.bytes.len() as i64
                })
            })
            .collect();
        cuts.sort_unstable_by(|a, b| b.cmp(a));
        cuts.dedup();
        let Some((run, bytes, (text, unit, zeros))) = cuts.into_iter().find_map(|c| {
            let part: Vec<usize> = run
                .iter()
                .copied()
                .filter(|&i| pieces[i].off + pieces[i].bytes.len() as i64 <= c)
                .collect();
            // A lone address is a pointer.
            if part.len() == 1 && pieces[part[0]].addr {
                return None;
            }
            let bytes = compose(&part);
            let t = text_of(&bytes, min_len)?;
            Some((part, bytes, t))
        }) else {
            continue;
        };
        let dest = match base {
            Base::Stack => Expr::StackAddr(start),
            Base::Global => Expr::Global(start as u64),
            Base::Expr(x) if start == 0 => x.clone(),
            Base::Expr(x) => offset(x, start),
        };
        let stmts: Vec<(usize, usize)> = run.iter().map(|&i| pieces[i].at).collect();
        let addrs = stmts
            .iter()
            .flat_map(|&(b, i)| blocks[b].stmts[i].addrs.iter().copied())
            .collect();
        out.push(Built {
            stmts,
            addrs,
            dest,
            bytes,
            text,
            unit,
            zeros,
        });
    }
}

/// Text the bytes hold: (text, bytes a character, characters of zeros
/// after it). Plain text, at least `min_len` characters, enough of it
/// letters that a number doesn't pass (`0x00202020` is 2105376 as much as
/// "   "), and nothing but zeros after it; without its NUL, only a long run
/// (8 characters) counts.
fn text_of(b: &[u8], min_len: usize) -> Option<(String, u8, usize)> {
    let printable = |c: char| !c.is_control() || matches!(c, '\n' | '\r' | '\t');
    let plausible = |t: &str| {
        let n = t.chars().count();
        let letters = t.chars().filter(|c| c.is_alphabetic()).count();
        n >= min_len.max(3) && t.chars().all(printable) && (letters >= 2 || n >= 6)
    };
    // Wide text: the first characters ASCII, with zero high bytes.
    for unit in [4usize, 2] {
        if b.len() < 3 * unit
            || !b.len().is_multiple_of(unit)
            || b[0] == 0
            || b[1..unit].iter().any(|&c| c != 0)
            || b[unit] == 0
            || b[unit + 1..2 * unit].iter().any(|&c| c != 0)
        {
            continue;
        }
        let units: Vec<u32> = b
            .chunks_exact(unit)
            .map(|c| c.iter().rev().fold(0u32, |v, &x| v << 8 | x as u32))
            .collect();
        let n = units.iter().position(|&u| u == 0).unwrap_or(units.len());
        let t: Option<String> = if unit == 2 {
            let u16s: Vec<u16> = units[..n].iter().map(|&u| u as u16).collect();
            String::from_utf16(&u16s).ok()
        } else {
            units[..n].iter().map(|&u| char::from_u32(u)).collect()
        };
        let Some(t) = t else { continue };
        if plausible(&t) && units[n..].iter().all(|&u| u == 0) && (n < units.len() || n >= 8) {
            return Some((t, unit as u8, units.len() - n));
        }
    }
    let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    let t = std::str::from_utf8(&b[..n]).ok()?;
    if !plausible(t) || !b[n..].iter().all(|&c| c == 0) || (n == b.len() && n < 8) {
        return None;
    }
    Some((t.to_string(), 1, b.len() - n))
}

/// The decompiler's view: each string built by stores as the one call it
/// stands for, where the first store was; the other stores go.
pub fn rewrite(
    blocks: &mut [Block],
    ctx: &Ctx,
    full: u8,
    typed_other: &dyn Fn(&Expr) -> bool,
) -> Vec<Built> {
    let mut found = find(blocks, ctx, 3);
    // Not where a type says other things are (`int* p`, whatever its
    // bytes spell).
    found.retain(|s| !typed_other(&s.dest));
    for s in &found {
        let calls = s.calls(full, ctx.pe, s.stmts.len() >= 2);
        for (k, &(b, i)) in s.stmts.iter().enumerate() {
            let st = &mut blocks[b].stmts[i];
            match calls.get(k) {
                Some((f, args)) => {
                    st.kind = StmtKind::Call {
                        ret: None,
                        ret2: None,
                        callee: Callee::Named(f.clone()),
                        args: args.clone(),
                        clobbers: Vec::new(),
                        arg_regs: Vec::new(),
                        tail: false,
                        hints: Default::default(),
                    };
                    st.addrs = if k == 0 { s.addrs.clone() } else { Vec::new() };
                }
                None => {
                    st.kind = StmtKind::Nop;
                    st.addrs.clear();
                }
            }
        }
    }
    found
}

/// The type of the buffer a string is built in, as far as the stores
/// show: `char[n]` (`wchar_t` or `char16_t` for wide text).
pub fn buffer_type(s: &Built, pe: bool) -> super::proto::CType {
    use super::proto::{CType, TKind};
    let wchar = if pe { 2 } else { 4 };
    let elem = match s.unit {
        1 => "char",
        u if u == wchar => "wchar_t",
        2 => "char16_t",
        _ => "char32_t",
    };
    let size = s.unit as u32;
    let n = s.bytes.len() as u32 / size;
    let e = CType {
        text: elem.into(),
        size,
        kind: TKind::Int,
        pointee: None,
    };
    CType {
        text: format!("{elem}[{n}]"),
        size: n * size,
        kind: TKind::Aggregate,
        pointee: Some(Box::new(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text() {
        assert_eq!(
            text_of(b"hello world, this is\0", 4),
            Some(("hello world, this is".into(), 1, 1))
        );
        assert_eq!(text_of(b"Ab@\0", 3), Some(("Ab@".into(), 1, 1)));
        // A number, not text.
        assert_eq!(text_of(b"   \0", 3), None);
        assert_eq!(text_of(b"\x05\0\0\0", 3), None);
        // Padding after the NUL: written too.
        assert_eq!(
            text_of(b"hi there\0\0\0\0", 4),
            Some(("hi there".into(), 1, 4))
        );
        // Something else after it.
        assert_eq!(text_of(b"hi there\0\x07\0\0", 4), None);
        // Without its NUL: a long run only.
        assert_eq!(text_of(b"abcd", 4), None);
        assert_eq!(text_of(b"abcdefgh", 4), Some(("abcdefgh".into(), 1, 0)));
        assert_eq!(
            text_of(b"h\0e\0l\0l\0o\0\0\0", 4),
            Some(("hello".into(), 2, 1))
        );
        assert_eq!(
            text_of(b"h\0\0\0e\0\0\0l\0\0\0l\0\0\0\0\0\0\0", 4),
            Some(("hell".into(), 4, 1))
        );
    }
}
