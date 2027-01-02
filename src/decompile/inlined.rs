//! Code of the C++ standard library (libstdc++) that the compiler put
//! inline, as what the source has: the readable view only, C that compiles
//! says what the machine does. Change 1019, `KIRE_INLINED_LIBRARY_KEPT`.
//!
//! - `if (s._M_p != s._M_local_buf) delete(s._M_p, s._M_allocated_capacity
//!   + 1);`: `std::string::~string(&s);`
//! - `s._M_p = s._M_local_buf; _M_construct(&s, "Name", "Name" + 4);`, or
//!   the length and the characters stored: `std::string::string(&s,
//!   "Name");`
//!   Emptied, `s._M_string_length = 0; *s._M_p = 0;`: `std::string::
//!   clear(&s);`
//! - `__ostream_insert(os, "found ", 6)`: `std::operator<<(os, "found ")`,
//!   and `os << '\n'`, which looks up the stream's width and calls one of
//!   two functions.
//!
//! By the layout alone (`std::__cxx11::string`: the pointer, the length,
//! and at 16 the characters or the capacity), so without types too.

use super::ir::{BinOp, Callee, CmpOp, Expr, Loc, Stmt, StmtKind, sign_extend};
use super::{Conv, Ctx, passes::Func};

pub(super) const DROP: &str = "std::string::~string";
pub(super) const MAKE: &str = "std::string::string";
pub(super) const CLEAR: &str = "std::string::clear";
pub(super) const PUT: &str = "std::operator<<";

/// `std::string` for the class template it is, where a type is named by
/// itself: `std::string* arg`, a cast to it. Not in the names of functions
/// and of other classes, which are looked up by them.
pub(crate) fn named_strings(text: String) -> String {
    const LONG: [&str; 3] = [
        "std::__cxx11::basic_string<char, std::char_traits<char>, std::allocator<char> >",
        // (MSVC's, as its PDBs' types and its functions' names have it.)
        "std::basic_string<char,std::char_traits<char>,std::allocator<char> >",
        "std::basic_string<char, struct std::char_traits<char>, class std::allocator<char> >",
    ];
    if crate::switches::on("KIRE_INLINED_LIBRARY_KEPT") {
        return text;
    }
    if !LONG.iter().any(|long| text.contains(long)) {
        return text;
    }
    let t = LONG.iter().fold(text, |t, long| if t.contains(long) { named_string(&t, long) } else { t });
    // (A variable's place beside the others', past the shorter type.)
    let mut out = String::with_capacity(t.len());
    for l in t.split_inclusive('\n') {
        match l.split_once("; // [sp") {
            Some((d, place)) if d.starts_with("    std::string ") && d.len() < 35 => {
                out.push_str(&format!("{:<35} // [sp{place}", format!("{d};")));
            }
            _ => out.push_str(l),
        }
    }
    out
}

fn named_string(text: &str, long: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut from = 0;
    for (i, _) in text.match_indices(long) {
        let before = &text[from..i];
        let end = i + long.len();
        let bare = before.strip_suffix("class ").or_else(|| before.strip_suffix("struct "));
        // (Nor an argument of another's name, `class std::allocator<class
        // std::basic_string<...> >`.)
        let by_itself = text[end..].starts_with([' ', '*', '&', ')'])
            && !text[end..].starts_with(" >")
            && (bare.is_some() || before.ends_with(['(', '\n']) || before.ends_with("    ") || before.ends_with("(const "));
        if by_itself {
            out.push_str(bare.unwrap_or(before));
            out.push_str("std::string");
        } else {
            out.push_str(&text[from..end]);
        }
        from = end;
    }
    out.push_str(&text[from..]);
    out
}

/// `e` without a widening of a constant.
fn whole(e: &Expr) -> Expr {
    match e {
        Expr::Zext(x, ..) | Expr::Sext(x, ..) if matches!(**x, Expr::Const(..)) => match (&**x, e) {
            (Expr::Const(k, w), Expr::Sext(..)) => Expr::c(sign_extend(*k, *w) as u64, 8),
            (x, _) => x.clone(),
        },
        e => e.clone(),
    }
}

/// An address: a base (None: the frame) and an offset.
type At = (Option<Expr>, i64);

fn at(e: &Expr) -> At {
    match e {
        Expr::StackAddr(o) => (None, *o),
        Expr::Bin(BinOp::Add, a, k, _) if let Expr::Const(k, w) = **k => {
            let (b, o) = at(a);
            (b, o + sign_extend(k, w))
        }
        e => (Some(e.clone()), 0),
    }
}

fn addr((b, o): &At) -> Expr {
    match b {
        None => Expr::StackAddr(*o),
        Some(b) if *o == 0 => b.clone(),
        Some(b) => Expr::bin(BinOp::Add, b.clone(), Expr::c(*o as u64, 8), 8),
    }
}

/// The eight bytes read, where they are.
fn read(e: &Expr) -> Option<At> {
    match e {
        Expr::Loc(Loc::Stack(o, 8)) => Some((None, *o)),
        Expr::Load(a, 8, false) => Some(at(a)),
        _ => None,
    }
}

/// What a statement stores, and where.
fn stored(s: &StmtKind) -> Option<(At, &Expr, u8)> {
    match s {
        StmtKind::Assign(Loc::Stack(o, w), v) => Some(((None, *o), v, *w)),
        StmtKind::Store(a, v, w) => Some((at(a), v, *w)),
        _ => None,
    }
}

struct Names<'a, 'b>(&'a Ctx<'b>);

impl Names<'_, '_> {
    fn is(&self, c: &Callee, f: impl Fn(&str) -> bool) -> bool {
        match c {
            Callee::Named(n) => f(n),
            Callee::Addr(a) => (self.0.name_at)(*a).is_some_and(|n| f(&n)),
            Callee::Ptr(_) => self.0.via(c).and_then(|a| (self.0.name_at)(a)).is_some_and(|n| f(&n)),
        }
    }
    fn delete(&self, c: &Callee) -> bool {
        self.is(c, |n| n == "delete" || n.starts_with("_ZdlPv") || n.starts_with("operator delete") && !n.contains("[]"))
    }
    /// `std::string::_M_create`, its characters' place.
    fn create(&self, c: &Callee) -> bool {
        self.is(c, |n| {
            n.starts_with("_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE9_M_create")
                || n.starts_with("std::__cxx11::basic_string<char, ") && n.contains("::_M_create")
        })
    }
    /// `std::string::_M_dispose`, all its destructor does.
    fn dispose(&self, c: &Callee) -> bool {
        self.is(c, |n| {
            n.starts_with("_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE10_M_dispose")
                || n.starts_with("std::__cxx11::basic_string<char, ") && n.contains("::_M_dispose")
        })
    }
    /// `std::string::_M_construct` from two pointers to characters.
    fn construct(&self, c: &Callee) -> bool {
        self.is(c, |n| {
            n.starts_with("_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE12_M_constructI") && n.contains("Pc")
                || n.starts_with("_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE12_M_constructI") && n.contains("PKc")
                || n.starts_with("std::__cxx11::basic_string<char, ") && n.contains("::_M_construct<char")
        })
    }
    fn insert(&self, c: &Callee) -> bool {
        self.is(c, |n| n.starts_with("_ZSt16__ostream_insertIc") || n.starts_with("std::__ostream_insert<char,"))
    }
    /// `std::ostream::_M_insert`, a number written.
    fn number(&self, c: &Callee) -> bool {
        self.is(c, |n| n.starts_with("_ZNSo9_M_insertI") || n.starts_with("std::ostream::_M_insert<"))
    }
    fn put(&self, c: &Callee) -> bool {
        self.is(c, |n| n.starts_with("_ZNSo3putEc") || n.starts_with("std::ostream::put"))
    }
}

/// Rewrites `f`; whether anything changed.
pub(crate) fn as_source(f: &mut Func, ctx: &Ctx) -> bool {
    if f.full != 8
        || !matches!(f.conv, Conv::SysV | Conv::Aapcs64)
        || ctx.is_big_endian()
        || crate::switches::on("KIRE_INLINED_LIBRARY_KEPT")
    {
        return false;
    }
    let n = Names(ctx);
    let calls = |s: &Stmt| matches!(&s.kind, StmtKind::Call { callee, .. } if n.delete(callee) || n.dispose(callee) || n.create(callee) || n.construct(callee) || n.insert(callee) || n.number(callee));
    let calls = f.blocks.iter().flat_map(|b| &b.stmts).any(calls);
    // (An empty string made calls nothing.)
    if !calls && !ctx.lib_functions.keys().any(|n| n.contains("St7__cxx11")) {
        return false;
    }
    let mut changed = made_empty(f);
    if !calls {
        return changed;
    }
    changed |= dropped(f, &n);
    for s in f.blocks.iter_mut().flat_map(|b| &mut b.stmts) {
        if let StmtKind::Call { callee, args, ret: None, .. } = &s.kind
            && args.len() == 1
            && n.dispose(callee)
        {
            let with = args.clone();
            set_call(s, DROP, with);
            changed = true;
        }
    }
    changed |= copied(f, &n, ctx);
    changed |= made(f, &n, ctx);
    changed |= written(f, &n, ctx);
    if changed {
        given_back(f, &n);
    }
    changed
}

fn set_call(s: &mut Stmt, to: &str, with: Vec<Expr>) {
    if let StmtKind::Call { callee, args, .. } = &mut s.kind {
        *callee = Callee::Named(to.into());
        *args = with;
    }
}

/// Where `l` was last read from memory before the end of `b`, going back
/// through the blocks each entered from one other.
fn read_from(f: &Func, l: Loc, mut b: usize) -> Option<At> {
    for _ in 0..64 {
        for s in f.blocks[b].stmts.iter().rev() {
            if let StmtKind::Assign(d, v) = &s.kind
                && *d == l
            {
                return read(v);
            }
            if s.defs().contains(&l) {
                return None;
            }
        }
        let [p] = f.blocks[b].preds[..] else { return None };
        b = p;
    }
    None
}

/// `if (s._M_p != s._M_local_buf) delete(...)`: the destructor.
fn dropped(f: &mut Func, n: &Names) -> bool {
    let mut changed = false;
    for b in 0..f.blocks.len() {
        let Some(StmtKind::Branch(c, _, _)) = f.blocks[b].stmts.last().map(|s| &s.kind) else { continue };
        let Expr::Cmp(op @ (CmpOp::Ne | CmpOp::Eq), x, y, 8) = c else { continue };
        let [t, e] = f.blocks[b].succs[..] else { continue };
        let (free, join) = if *op == CmpOp::Ne { (t, e) } else { (e, t) };
        // The block that frees does nothing else.
        let fb = &f.blocks[free];
        // (Or as the function's end, by jumping to `delete`.)
        let ends = fb.succs.is_empty()
            && f.blocks[join]
                .stmts
                .iter()
                .all(|s| matches!(s.kind, StmtKind::Nop | StmtKind::Return(None)));
        if free == join || fb.preds != [b] || fb.succs != [join] && !ends {
            continue;
        }
        let mut only = fb.stmts.iter().filter(|s| !matches!(s.kind, StmtKind::Nop | StmtKind::Jump(_)));
        let (Some(call), None) = (only.next(), only.next()) else { continue };
        let StmtKind::Call { callee, args, ret: None, .. } = &call.kind else { continue };
        if !n.delete(callee) {
            continue;
        }
        let Some(p) = args.first() else { continue };
        let local = if p == &**x {
            y
        } else if p == &**y {
            x
        } else {
            continue;
        };
        let from = match p {
            Expr::Loc(l) if read(p).is_none() => read_from(f, *l, b),
            p => read(p),
        };
        let Some((base, o)) = from else { continue };
        if at(local) != (base.clone(), o + 16) {
            continue;
        }
        // (The size, where `delete` is given one: the capacity and the NUL.)
        if let Some(size) = args.get(1) {
            let (Some(b1), 1) = at(size) else { continue };
            if read(&b1) != Some((base.clone(), o + 16)) {
                continue;
            }
        }
        let mut call = call.clone();
        set_call(&mut call, DROP, vec![addr(&(base, o))]);
        if let StmtKind::Call { tail, .. } = &mut call.kind {
            *tail = false;
        }
        // (In place of the test, and on to where both ways met.)
        let to = f.blocks[join].start;
        let last = f.blocks[b].stmts.len() - 1;
        f.blocks[b].stmts[last].kind = StmtKind::Jump(to);
        f.blocks[b].stmts.insert(last, call);
        f.blocks[b].succs = vec![join];
        f.blocks[free].preds.clear();
        f.blocks[free].succs.clear();
        for s in &mut f.blocks[free].stmts {
            s.kind = StmtKind::Nop;
        }
        f.blocks[join].preds.retain(|&p| p != free);
        changed = true;
    }
    changed
}

/// A string made: its pointer set to its own characters, then these.
fn made(f: &mut Func, n: &Names, ctx: &Ctx) -> bool {
    let mut changed = false;
    for b in &mut f.blocks {
        let mut i = 0;
        while i < b.stmts.len() {
            let Some((s, v, 8)) = stored(&b.stmts[i].kind) else {
                i += 1;
                continue;
            };
            // (`s._M_string_length = 0; *s._M_p = 0;`: emptied.)
            if matches!(whole(v), Expr::Const(0, _))
                && let Some(j) = emptied(&b.stmts, i, &(s.0.clone(), s.1 - 8))
            {
                b.stmts[i.max(j)].kind = call(CLEAR, vec![addr(&(s.0, s.1 - 8))]);
                b.stmts[i.min(j)].kind = StmtKind::Nop;
                changed = true;
                i += 1;
                continue;
            }
            if at(v) != (s.0.clone(), s.1 + 16) {
                i += 1;
                continue;
            }
            if let Some(j) = constructed(&b.stmts, i, &s, n) {
                let StmtKind::Call { args, .. } = &b.stmts[j].kind else { unreachable!() };
                let mut with = vec![addr(&s)];
                with.extend(characters(&args[1], &args[2], ctx));
                set_call(&mut b.stmts[j], MAKE, with);
                b.stmts[i].kind = StmtKind::Nop;
                changed = true;
            } else if let Some((last, text)) = filled(&b.stmts, i, &s) {
                let mut with = vec![addr(&s)];
                if !text.is_empty() {
                    with.push(Expr::Literal(format!("\"{}\"", super::built::escape(&text))));
                }
                for st in &mut b.stmts[i..last] {
                    if stored(&st.kind).is_some_and(|(d, _, w)| within(&d, w, &s)) {
                        st.kind = StmtKind::Nop;
                    }
                }
                b.stmts[last].kind = call(MAKE, with);
                changed = true;
            }
            i += 1;
        }
    }
    changed
}

/// `s._M_p = s._M_local_buf; s._M_string_length = 0; s._M_local_buf[0] =
/// 0;`, in any order: `std::string::string(&s)`. A pointer to what is 16
/// bytes after it, a length of eight bytes and a character of one: no other
/// structure of a C++ program looks so.
fn made_empty(f: &mut Func) -> bool {
    let mut changed = false;
    for b in &mut f.blocks {
        for i in 0..b.stmts.len() {
            let to = |j: usize| stored(&b.stmts[j].kind).map(|(d, v, w)| (at(&known(&b.stmts, j, &addr(&d), 0)), v, w));
            let Some((s, v, 8)) = to(i) else { continue };
            if at(&known(&b.stmts, i, v, 0)) != (s.0.clone(), s.1 + 16) {
                continue;
            }
            let zero = |j: usize, o: i64, w: u8| {
                to(j).is_some_and(|(d, v, x)| x == w && d == (s.0.clone(), s.1 + o) && matches!(whole(v), Expr::Const(0, _)))
            };
            // What is between may not be the string's business, nor a call.
            let mine = |j: usize| j == i || zero(j, 8, 8) || zero(j, 16, 1);
            let plain = |j: usize| {
                mine(j)
                    || match &b.stmts[j].kind {
                        StmtKind::Nop => true,
                        // (Another one made.)
                        StmtKind::Call { callee: Callee::Named(n), args, .. } if n == MAKE => at(&args[0]) != s,
                        StmtKind::Assign(Loc::Reg(_), e) => !matches!(e, Expr::Call(..)) && !touches(&b.stmts[j], &s),
                        StmtKind::Store(..) | StmtKind::Assign(Loc::Stack(..), _) => {
                            !touches(&b.stmts[j], &s) && !to(j).is_none_or(|(d, _, w)| within(&d, w, &s))
                        }
                        _ => false,
                    }
            };
            let from = (i.saturating_sub(16)..i).rev().take_while(|&j| plain(j)).last().unwrap_or(i);
            let end = (i + 1..b.stmts.len().min(i + 17)).take_while(|&j| plain(j)).last().unwrap_or(i);
            let find = |o, w| (from..=end).filter(|&j| zero(j, o, w)).collect::<Vec<_>>();
            let ([n], [c]) = (&find(8, 8)[..], &find(16, 1)[..]) else { continue };
            let (n, c) = (*n, *c);
            let last = i.max(n).max(c);
            let base = addr(&s);
            // (Where it is, said the same way where the call goes.)
            let mut moved = false;
            base.walk(&mut |e| {
                if let Expr::Loc(l) = e {
                    moved |= b.stmts[i.min(n).min(c)..last].iter().any(|s| s.defs().contains(l));
                }
            });
            if moved {
                continue;
            }
            for j in [i, n, c] {
                b.stmts[j].kind = StmtKind::Nop;
            }
            b.stmts[last].kind = call(MAKE, vec![base]);
            changed = true;
        }
    }
    changed
}

/// The store of a NUL where the string `s` starts, beside statement `i`
/// that sets its length to 0, nothing between them its business.
fn emptied(stmts: &[Stmt], i: usize, s: &At) -> Option<usize> {
    let is = |j: usize| {
        matches!(&stmts[j].kind, StmtKind::Store(p, z, 1)
            if matches!(whole(z), Expr::Const(0, _)) && read(&known(stmts, j, p, 0)) == Some(s.clone()))
    };
    let plain = |j: usize| match &stmts[j].kind {
        StmtKind::Nop => true,
        StmtKind::Assign(l, e) => {
            !matches!(e, Expr::Call(..)) && s.0.as_ref().is_none_or(|b| b.count_loc(*l) == 0) && !touches(&stmts[j], s)
        }
        StmtKind::Store(..) => !touches(&stmts[j], s),
        _ => false,
    };
    let after = (i + 1..stmts.len().min(i + 9)).take_while(|&j| is(j) || plain(j)).find(|&j| is(j));
    after.or_else(|| (i.saturating_sub(8)..i).rev().take_while(|&j| is(j) || plain(j)).find(|&j| is(j)))
}

/// Does the statement store to the string at `s`, or read its length or
/// characters? (Its pointer may be read.)
fn touches(st: &Stmt, s: &At) -> bool {
    let rest = |d: &At, w: u8| d.0 == s.0 && d.1 < s.1 + 32 && s.1 + 8 < d.1 + i64::from(w);
    let mut hit = stored(&st.kind).is_some_and(|(d, _, w)| within(&d, w, s));
    for e in st.exprs() {
        e.walk(&mut |e| {
            hit |= match e {
                Expr::Loc(Loc::Stack(o, w)) => rest(&(None, *o), *w),
                Expr::Load(a, w, _) => rest(&at(a), *w),
                _ => false,
            };
        });
    }
    hit
}

/// A string made from characters whose number isn't known, its
/// constructor inline: `if (n > 15) { p = _M_create(&s, &n, 0); ... }
/// else if (n == 1) ... else memcpy(...); s._M_string_length = n; p[n] =
/// 0;`: `std::string::string(&s, from)`, or of a pointer and a length.
fn copied(f: &mut Func, n: &Names, ctx: &Ctx) -> bool {
    let mut changed = false;
    for c in 0..f.blocks.len() {
        if let Some(g) = copied_whole(f, c, n, ctx) {
            *f = g;
            changed = true;
        } else if let Some(g) = copied_at(f, c, n, ctx) {
            *f = g;
            changed = true;
        }
    }
    changed
}

/// A text longer than the string itself holds, all in one block: `k = 39;
/// p = _M_create(&s, &k, 0); s._M_p = p; s._M_allocated_capacity = k;
/// memcpy(p, "...", 39); s._M_string_length = k; p[k] = 0;`.
fn copied_whole(f: &Func, c: usize, n: &Names, ctx: &Ctx) -> Option<Func> {
    let stmts = &f.blocks[c].stmts;
    let (i, s, slot) = stmts.iter().enumerate().find_map(|(i, s)| match &s.kind {
        StmtKind::Call { callee, args, .. } if n.create(callee) => match &args[..] {
            [s, Expr::StackAddr(o), ..] => Some((i, at(&known(stmts, i, s, 0)), *o)),
            _ => None,
        },
        _ => None,
    })?;
    // How long, stored before.
    let is_slot = |(d, _, w): &(At, &Expr, u8)| *w == 8 && *d == (None, slot);
    let set = (0..i).rev().find(|&j| stored(&stmts[j].kind).as_ref().is_some_and(is_slot))?;
    let Expr::Const(k, _) = whole(&known(stmts, set, stored(&stmts[set].kind)?.1, 0)) else { return None };
    if !(16..=0xffff).contains(&k) {
        return None;
    }
    let mut regs: Vec<Loc> = stmts[i].defs();
    // (An address by the characters' own pointer.)
    let StmtKind::Call { ret: Some(place), .. } = &stmts[i].kind else { return None };
    let in_it = |d: &At| {
        let mut hit = false;
        if let Some(b) = &d.0 {
            b.walk(&mut |e| hit |= matches!(e, Expr::Loc(l) if l == place) || read(e).as_ref() == Some(&s));
        }
        hit
    };
    let mut gone = vec![i];
    let (mut from, mut len, mut nul) = (None, false, false);
    // (Its characters stored in pieces: which of them, from where.)
    let mut pieces: Vec<(i64, Expr, u8)> = Vec::new();
    let kept = |e: &Expr| matches!(e, Expr::Const(..)) || read(e) == Some((None, slot));
    let mut last = i;
    for (j, st) in stmts.iter().enumerate().skip(i + 1).take(24) {
        match &st.kind {
            StmtKind::Nop => continue,
            StmtKind::Assign(l @ Loc::Reg(_), e) if !matches!(e, Expr::Call(..)) => {
                if !kept(e) {
                    regs.push(*l);
                }
                continue;
            }
            StmtKind::Call { callee, args, .. } if from.is_none() && n.is(callee, |n| n == "memcpy" || n.starts_with("memcpy@")) => {
                let [_, p, z] = &args[..] else { return None };
                if whole(&known(stmts, j, z, 0)) != Expr::c(k, 8) {
                    return None;
                }
                from = Some(text(&known(stmts, j, p, 0), &Expr::c(k, 8), ctx)?);
                regs.extend(st.defs());
            }
            kind => {
                let (d, v, w) = stored(kind)?;
                let d = at(&known(stmts, j, &addr(&d), 0));
                if d == (s.0.clone(), s.1 + 8) && w == 8 {
                    len = true;
                } else if w == 1 && matches!(whole(v), Expr::Const(0, _)) && (from.is_some() || !pieces.is_empty()) && in_it(&d) && d.0 != Some(Expr::Loc(*place)) {
                    nul = true;
                } else if d.0 == Some(Expr::Loc(*place)) && d.1 >= 0 && d.1 as u64 + u64::from(w) <= k && from.is_none() {
                    pieces.push((d.1, whole(&known(stmts, j, v, 0)), w));
                } else if !within(&d, w, &s) {
                    return None;
                }
            }
        }
        gone.push(j);
        last = j;
        if len && nul {
            break;
        }
    }
    if !(len && nul) {
        return None;
    }
    let from = match from {
        Some(t) => t,
        None => pieced(&pieces, k as usize, ctx)?,
    };
    let mut g = f.clone();
    for st in &mut g.blocks[c].stmts[i + 1..last] {
        if let StmtKind::Assign(Loc::Reg(_), e) = &mut st.kind
            && read(e) == Some((None, slot))
        {
            *e = Expr::c(k, 8);
        }
    }
    for j in gone {
        g.blocks[c].stmts[j].kind = StmtKind::Nop;
    }
    g.blocks[c].stmts[last].kind = call(MAKE, vec![addr(&s), from]);
    // Its pointer to its own characters, set before.
    for j in 0..i {
        if stored(&stmts[j].kind).is_some_and(|(d, v, w)| {
            w == 8 && at(&known(stmts, j, &addr(&d), 0)) == s && at(&known(stmts, j, v, 0)) == (s.0.clone(), s.1 + 16)
        }) {
            g.blocks[c].stmts[j].kind = StmtKind::Nop;
        }
    }
    // Nothing after reads what the statements gone set.
    let live = super::passes::liveness(&g).0;
    for l in regs {
        let after = g.blocks[c].stmts[last + 1..].iter().find_map(|st| {
            let mut read = false;
            for e in st.exprs() {
                e.walk(&mut |e| read |= matches!(e, Expr::Loc(q) if *q == l));
            }
            if read { Some(true) } else { st.defs().contains(&l).then_some(false) }
        });
        if after.unwrap_or_else(|| g.blocks[c].succs.iter().any(|t| live[*t].contains(&l))) {
            return None;
        }
    }
    unused_slot(&mut g, slot, 8);
    Some(g)
}

/// The text of `n` characters stored in pieces: constants, and what is read
/// from the program's constant data (gcc keeps its own copy of each
/// sixteen, out of order).
fn pieced(pieces: &[(i64, Expr, u8)], n: usize, ctx: &Ctx) -> Option<Expr> {
    let mut bytes: Vec<Option<u8>> = vec![None; n];
    for (o, v, w) in pieces {
        let mut v = v;
        while let Expr::Bits(x, ..) = v {
            v = x;
        }
        let w = usize::from(*w);
        let these = match v {
            Expr::Const(k, _) if w <= 8 => k.to_le_bytes()[..w].to_vec(),
            Expr::Load(a, r, _) if usize::from(*r) == w => match **a {
                Expr::Global(a) | Expr::Const(a, _) => (ctx.rodata)(a, w)?,
                _ => return None,
            },
            _ => return None,
        };
        for (to, b) in bytes[*o as usize..].iter_mut().zip(these) {
            *to = Some(b);
        }
    }
    let said = String::from_utf8(bytes.into_iter().collect::<Option<Vec<u8>>>()?).ok()?;
    said.chars()
        .all(|c| !c.is_control() || matches!(c, '\n' | '\t' | '\r'))
        .then(|| Expr::Literal(format!("\"{}\"", super::built::escape(&said))))
}

fn copied_at(f: &Func, c: usize, n: &Names, ctx: &Ctx) -> Option<Func> {
    // The call that allocates, and the test before it.
    let (s, slot) = f.blocks[c].stmts.iter().enumerate().find_map(|(i, s)| match &s.kind {
        StmtKind::Call { callee, args, .. } if n.create(callee) => match &args[..] {
            [s, Expr::StackAddr(o), ..] => Some((at(&known(&f.blocks[c].stmts, i, s, 0)), *o)),
            _ => None,
        },
        _ => None,
    })?;
    let mut b = c;
    let count = loop {
        let [p] = f.blocks[b].preds[..] else { return None };
        b = p;
        if b == c {
            return None;
        }
        match f.blocks[b].stmts.last().map(|s| &s.kind) {
            Some(StmtKind::Branch(Expr::Cmp(_, x, y, 8), _, _)) => match (&**x, &**y) {
                (x, Expr::Const(15 | 16, _)) => break x.clone(),
                (Expr::Const(15 | 16, _), y) => break y.clone(),
                _ => return None,
            },
            Some(StmtKind::Jump(_)) => {}
            _ => return None,
        }
    };
    // What it does up to where the length is set.
    let sets_len = |b: usize| {
        f.blocks[b]
            .stmts
            .iter()
            .position(|st| stored(&st.kind).is_some_and(|(d, _, w)| w == 8 && d == (s.0.clone(), s.1 + 8)))
    };
    let mut inside: Vec<usize> = Vec::new();
    let mut join = None;
    let mut work = f.blocks[b].succs.clone();
    let mut from: Option<Expr> = None;
    while let Some(t) = work.pop() {
        if sets_len(t).is_some() {
            if join.is_some_and(|j| j != t) {
                return None;
            }
            join = Some(t);
            continue;
        }
        if inside.contains(&t) {
            continue;
        }
        if inside.len() == 12 || t == b {
            return None;
        }
        for (j, st) in f.blocks[t].stmts.iter().enumerate() {
            match &st.kind {
                // (One character, `*p = *from;`; its capacity.)
                StmtKind::Store(Expr::Loc(Loc::Reg(_)), Expr::Load(p, 1, _), 1) if from.as_ref().is_none_or(|q| *q == **p) => {
                    from = Some((**p).clone());
                }
                StmtKind::Store(Expr::Loc(Loc::Reg(_)), v, 8) if read(v) == Some((None, slot)) => {}
                StmtKind::Nop | StmtKind::Jump(_) | StmtKind::Branch(..) | StmtKind::Assign(Loc::Reg(_) | Loc::Flags, _) => {}
                StmtKind::Call { callee, args, .. } if n.is(callee, |n| n == "memcpy" || n.starts_with("memcpy@")) => {
                    let [_, p, ..] = &args[..] else { return None };
                    if from.as_ref().is_some_and(|q| q != p) {
                        return None;
                    }
                    from = Some(p.clone());
                }
                StmtKind::Call { callee, .. } if n.create(callee) => {}
                k => {
                    let (d, _, w) = stored(k)?;
                    let d = at(&known(&f.blocks[t].stmts, j, &addr(&d), 0));
                    if !within(&d, w, &s) && d != (None, slot) {
                        return None;
                    }
                }
            }
        }
        inside.push(t);
        work.extend(&f.blocks[t].succs);
    }
    let (join, from) = (join?, from?);
    let mine = |p: &usize| *p == b || inside.contains(p);
    if !f.blocks[join].preds.iter().all(mine) || !inside.iter().all(|t| f.blocks[*t].preds.iter().all(mine)) {
        return None;
    }
    // The pointer copied from: as it was before. (The length is what the
    // test read.)
    let set: Vec<Loc> = inside.iter().flat_map(|t| &f.blocks[*t].stmts).flat_map(|s| s.defs()).collect();
    let mut stale = false;
    from.walk(&mut |e| stale |= matches!(e, Expr::Loc(l) if set.contains(l)));
    if stale {
        return None;
    }
    // The end: its length, the NUL after it.
    let len = sets_len(join)?;
    let nul = f.blocks[join].stmts.iter().position(|s| {
        matches!(&s.kind, StmtKind::Store(a, z, 1) if matches!(whole(z), Expr::Const(0, _)) && matches!(a, Expr::Bin(BinOp::Add, ..)))
    })?;
    if nul > len + 4 || len > nul + 4 {
        return None;
    }
    let mut g = f.clone();
    g.blocks[join].stmts[len].kind = StmtKind::Nop;
    g.blocks[join].stmts[nul].kind = StmtKind::Nop;
    // (How long, where it is read back.)
    for st in &mut g.blocks[join].stmts[..len] {
        if let StmtKind::Assign(Loc::Reg(_), e) = &mut st.kind
            && read(e) == Some((None, slot))
        {
            *e = Expr::Load(Box::new(addr(&(s.0.clone(), s.1 + 8))), 8, false);
        }
    }
    // (What the blocks before say, for a string copied whole.)
    let mut before: Vec<Stmt> = g.blocks[b].stmts.clone();
    let mut from_block = vec![b; before.len()];
    let mut own = vec![b];
    while let [p] = g.blocks[*own.last()?].preds[..]
        && own.len() < 5
        && !own.contains(&p)
    {
        let mut v = g.blocks[p].stmts.clone();
        from_block.splice(0..0, std::iter::repeat_n(p, v.len()));
        v.append(&mut before);
        before = v;
        own.push(p);
    }
    let end = before.len() - 1;
    let (p, k) = (known(&before, end, &from, 0), known(&before, end, &count, 0));
    let mut with = vec![addr(&s)];
    match read(&p) {
        Some((base, o)) if read(&k) == Some((base.clone(), o + 8)) => with.push(addr(&(base, o))),
        _ => match text(&p, &k, ctx) {
            Some(t) => with.push(t),
            None => with.extend([from, count]),
        },
    }
    // Its pointer to its own characters, set before.
    let whole_s = at(&known(&before, end, &addr(&s), 0));
    for (k, p) in from_block.iter().enumerate() {
        let to_own = |(d, v, w): (At, &Expr, u8)| {
            w == 8 && at(&known(&before, k, &addr(&d), 0)) == whole_s && at(&known(&before, k, v, 0)) == (whole_s.0.clone(), whole_s.1 + 16)
        };
        if stored(&before[k].kind).is_some_and(to_own) {
            let first = from_block.iter().position(|q| q == p).unwrap_or(k);
            g.blocks[*p].stmts[k - first].kind = StmtKind::Nop;
        }
    }
    let last = g.blocks[b].stmts.len() - 1;
    let to = g.blocks[join].start;
    let mut made = g.blocks[b].stmts[last].clone();
    made.kind = call(MAKE, with);
    g.blocks[b].stmts[last].kind = StmtKind::Jump(to);
    g.blocks[b].stmts.insert(last, made);
    g.blocks[b].succs = vec![join];
    g.blocks[join].preds = vec![b];
    for &t in &inside {
        g.blocks[t].preds.clear();
        g.blocks[t].succs.clear();
        for s in &mut g.blocks[t].stmts {
            s.kind = StmtKind::Nop;
        }
    }
    // Nothing after reads what only the blocks gone set.
    let live = super::passes::liveness(&g).0;
    if live[join].iter().any(|l| set.contains(l) && !matches!(l, Loc::Stack(..))) {
        return None;
    }
    unused_slot(&mut g, slot, 8);
    Some(g)
}

/// The stores to a stack slot of `w` bytes nothing reads or points at any
/// more.
fn unused_slot(f: &mut Func, o: i64, w: u8) {
    let mut used = false;
    for s in f.blocks.iter().flat_map(|b| &b.stmts) {
        let stores = matches!(&s.kind, StmtKind::Store(Expr::StackAddr(p), _, v) if *p == o && *v == w);
        for e in s.exprs() {
            e.walk(&mut |e| {
                used |= match e {
                    Expr::StackAddr(p) => *p == o && !stores,
                    Expr::Loc(Loc::Stack(p, v)) => *p < o + i64::from(w) && o < p + i64::from(*v),
                    _ => false,
                };
            });
        }
    }
    if used {
        return;
    }
    for s in f.blocks.iter_mut().flat_map(|b| &mut b.stmts) {
        let to = match &s.kind {
            StmtKind::Store(Expr::StackAddr(p), v, x) => Some((*p, v, *x)),
            StmtKind::Assign(Loc::Stack(p, x), v) => Some((*p, v, *x)),
            _ => None,
        };
        if to.is_some_and(|(p, v, x)| (p, x) == (o, w) && !matches!(v, Expr::Call(..))) {
            s.kind = StmtKind::Nop;
        }
    }
}

/// What the functions `as_source` puts in take: a stream or a string first,
/// so that is what the variable given is, without debug information too.
pub(crate) fn said_proto(name: &str) -> Option<super::proto::Proto> {
    use super::proto::{Proto, ProtoParam, base_type, pointer_to};
    let first = match name {
        PUT | "std::ostream::operator<<" => "std::ostream",
        MAKE | DROP | CLEAR => "std::string",
        _ => return None,
    };
    if crate::switches::on("KIRE_OPERATORS_AS_CALLS") {
        return None;
    }
    Some(Proto {
        ret: pointer_to(base_type("std::ostream", 8), 8),
        params: vec![ProtoParam { ty: pointer_to(base_type(first, 8), 8), ..Default::default() }],
        variadic: true,
        source: "library",
        ..Default::default()
    })
}

/// Is `n` a function written `a << b` or `a >> b`: `std::ostream::
/// operator<<`, `Catch::operator<<_3f2b0`, mangled or not?
pub(super) fn shift_name(n: &str) -> Option<&'static str> {
    let shown;
    let n = if n.starts_with("_Z") {
        shown = crate::symbols::demangle_any(n.split('@').next().unwrap_or(n));
        &shown
    } else {
        n
    };
    for (what, op) in [("operator<<", "<<"), ("operator>>", ">>")] {
        let Some(i) = n.find(what) else { continue };
        let after = n[i + what.len()..].trim_start();
        // (Two of one name: the address after it.)
        let numbered = after.strip_prefix('_').is_some_and(|h| !h.is_empty() && h.chars().all(|c| c.is_ascii_hexdigit()));
        if (i == 0 || n[..i].ends_with([':', ' '])) && (after.is_empty() || after.starts_with(['<', '(']) || numbered) {
            return Some(op);
        }
    }
    None
}

/// What the library's `<<` gives back is the stream it wrote to: said by
/// that one's name after (`o << a; o << b;`, not `x = o << a; x << b;`).
fn given_back(f: &mut Func, n: &Names) {
    let op = |c: &Callee, args: usize| {
        args == 2 && n.is(c, |n| n == PUT || n == "std::ostream::operator<<" || n.starts_with("_ZNSols") || n.starts_with("_ZStls"))
    };
    for run in runs(f) {
        for (k, &(b, i)) in run.iter().enumerate() {
            let StmtKind::Call { callee, args, ret: Some(r), .. } = &f.blocks[b].stmts[i].kind else { continue };
            if !op(callee, args.len()) {
                continue;
            }
            let (r, mut os) = (*r, args[0].clone());
            let os = first_of(&mut os, &op).clone();
            // (Not in a register the call itself changes.)
            if !matches!(os, Expr::Loc(Loc::Reg(_)) | Expr::Param(..) | Expr::Global(_) | Expr::StackAddr(_))
                || f.blocks[b].stmts[i].defs().iter().any(|d| Expr::Loc(*d) == os)
            {
                continue;
            }
            let mut same = vec![r];
            for &(b, i) in &run[k + 1..] {
                let s = &mut f.blocks[b].stmts[i];
                s.map_exprs(&mut |e| e.map(&mut |e| if matches!(&e, Expr::Loc(l) if same.contains(l)) { os.clone() } else { e }));
                let defs = s.defs();
                if defs.iter().any(|d| Expr::Loc(*d) == os) {
                    break;
                }
                same.retain(|l| !defs.contains(l));
                if let StmtKind::Assign(d @ Loc::Reg(_), e) = &s.kind
                    && *e == os
                {
                    same.push(*d);
                }
                if same.is_empty() {
                    break;
                }
            }
        }
    }
}

/// What is written to one stream in a row as one statement, and strings
/// only made to be passed on where they are passed (`os << "a" << name()
/// << '\n'`). Whether anything changed. Change 1020,
/// `KIRE_OPERATORS_AS_CALLS`.
pub(crate) fn joined(f: &mut Func, ctx: &Ctx) -> bool {
    if f.full != 8 || !matches!(f.conv, Conv::SysV | Conv::Aapcs64) || crate::switches::on("KIRE_OPERATORS_AS_CALLS") {
        return false;
    }
    let mut changed = chained(f, ctx);
    if passed_on(f, ctx) {
        changed = true;
        chained(f, ctx);
    }
    changed
}

/// The stream a chain of `<<` starts with.
fn first_of<'e>(e: &'e mut Expr, op: &dyn Fn(&Callee, usize) -> bool) -> &'e mut Expr {
    if !matches!(e, Expr::Call(c, args) if op(c, args.len())) {
        return e;
    }
    let Expr::Call(_, args) = e else { unreachable!() };
    first_of(&mut args[0], op)
}

fn chained(f: &mut Func, ctx: &Ctx) -> bool {
    let n = Names(ctx);
    let op = |c: &Callee, args: usize| args == 2 && n.is(c, |n| shift_name(n) == Some("<<"));
    let flush = |c: &Callee| n.is(c, |n| n.starts_with("_ZNSo5flushEv") || n == "std::ostream::flush");
    // How long it is written, about.
    fn long(e: &Expr, ctx: &Ctx) -> usize {
        match e {
            Expr::Literal(t) => t.len(),
            Expr::Global(a) => (ctx.string_at)(*a).map_or(12, |t| t.0.len() + 2),
            Expr::Call(_, args) => 4 + args.iter().map(|a| long(a, ctx)).sum::<usize>(),
            Expr::Load(a, ..) | Expr::Bin(_, a, ..) => 8 + long(a, ctx),
            _ => 8,
        }
    }
    // (`try` blocks with a handler of the program's keep what is in them.)
    let caught: Vec<(u64, u64)> = f
        .try_regions
        .iter()
        .filter(|r| r.clauses.iter().any(|c| c.0 != "cleanup"))
        .map(|r| (r.begin, r.end))
        .collect();
    let within = |s: &Stmt| -> Vec<bool> { caught.iter().map(|(b, e)| s.addrs.iter().any(|a| a >= b && a < e)).collect() };
    let manipulator = |e: &Expr| match e {
        Expr::Literal(t) => t.starts_with("std::") && t != "std::flush",
        Expr::Call(c, _) => matches!(&**c, Callee::Named(n) if n.starts_with("std::set")),
        _ => false,
    };
    let live = super::passes::liveness(f).0;
    let mut changed = false;
    for run in runs(f) {
        for w in run.windows(2) {
            let ((bi, i), (bj, j)) = (w[0], w[1]);
            let (si, sj) = (&f.blocks[bi].stmts[i], &f.blocks[bj].stmts[j]);
            let StmtKind::Call { callee: c1, args: a1, ret, ret2: None, hints, tail: false, .. } = &si.kind else { continue };
            let StmtKind::Call { callee, args, hints: h2, .. } = &sj.kind else { continue };
            if hints.into.is_some() || h2.into.is_some() || args.is_empty() || !op(c1, a1.len()) || within(si) != within(sj) {
                continue;
            }
            // What it gives is the stream: read by the next one alone, or
            // by nothing.
            let read = ret.map(|r| {
                let mut n = 0;
                for e in sj.exprs() {
                    e.walk(&mut |e| n += usize::from(matches!(e, Expr::Loc(l) if *l == r)));
                }
                let mut after = f.blocks[bj].stmts[j + 1..].iter().find_map(|s| {
                    let mut hit = false;
                    for e in s.exprs() {
                        e.walk(&mut |e| hit |= matches!(e, Expr::Loc(l) if *l == r));
                    }
                    if hit { Some(true) } else { s.defs().contains(&r).then_some(false) }
                });
                if sj.defs().contains(&r) {
                    after = Some(false);
                }
                (n, after.unwrap_or_else(|| f.blocks[bj].succs.iter().any(|t| live[*t].contains(&r))))
            });
            let mut start = a1[0].clone();
            let start = first_of(&mut start, &op).clone();
            let mut next = args[0].clone();
            let next = first_of(&mut next, &op).clone();
            let same = next == start
                && matches!(start, Expr::Loc(Loc::Reg(_) | Loc::Web(..)) | Expr::Param(..) | Expr::StackAddr(_) | Expr::Global(_));
            match read {
                None | Some((0, false)) if same => {}
                Some((1, false)) if matches!((&next, ret), (Expr::Loc(l), Some(r)) if l == r) => {}
                _ => continue,
            }
            let more: Vec<Expr> = if op(callee, args.len()) {
                // (A line of its own from a manipulator on, or when long.)
                let first = {
                    let mut e = &args[0];
                    let mut first = &args[1];
                    while let Expr::Call(c, a) = e
                        && op(c, a.len())
                    {
                        first = &a[1];
                        e = &a[0];
                    }
                    first
                };
                let size = |a: &[Expr]| a.iter().map(|a| long(a, ctx)).sum::<usize>();
                if read.is_none_or(|r| r.0 == 0) && (manipulator(first) && !manipulator(&a1[1]) || size(a1) + size(args) > 100) {
                    continue;
                }
                args.clone()
            } else if flush(callee) && args.len() == 1 {
                vec![args[0].clone(), Expr::Literal("std::flush".into())]
            } else {
                continue;
            };
            let before = Expr::Call(Box::new(c1.clone()), a1.clone());
            let mut addrs = si.addrs.clone();
            f.blocks[bi].stmts[i].kind = StmtKind::Nop;
            f.blocks[bi].stmts[i].addrs.clear();
            let sj = &mut f.blocks[bj].stmts[j];
            addrs.append(&mut sj.addrs);
            sj.addrs = addrs;
            if let StmtKind::Call { callee, args, .. } = &mut sj.kind {
                if more.len() != args.len() {
                    *callee = Callee::Named(PUT.into());
                }
                *args = more;
                *first_of(&mut args[0], &op) = before;
            }
            changed = true;
        }
    }
    changed
}

/// The statements that follow one another, block after block where one
/// only goes on to the next: which block, which statement.
fn runs(f: &Func) -> Vec<Vec<(usize, usize)>> {
    let next = |b: usize| match f.blocks[b].succs[..] {
        [t] if t != b && f.blocks[t].preds == [b] && !matches!(f.blocks[b].stmts.last().map(|s| &s.kind), Some(StmtKind::Branch(..))) => Some(t),
        _ => None,
    };
    let mut follows = vec![false; f.blocks.len()];
    for b in 0..f.blocks.len() {
        if let Some(t) = next(b) {
            follows[t] = true;
        }
    }
    (0..f.blocks.len())
        .filter(|b| !follows[*b])
        .map(|b| {
            let mut run = Vec::new();
            let mut at = Some(b);
            while let Some(b) = at {
                run.extend(
                    f.blocks[b]
                        .stmts
                        .iter()
                        .enumerate()
                        .filter(|(_, s)| !matches!(s.kind, StmtKind::Nop | StmtKind::Jump(_)))
                        .map(|(i, _)| (b, i)),
                );
                at = next(b);
            }
            run
        })
        .collect()
}

/// A `std::string` on the stack that the debug information doesn't name,
/// made, passed to the next call and freed after it: made where it is
/// passed, as the source does.
fn passed_on(f: &mut Func, ctx: &Ctx) -> bool {
    let named: Vec<i64> = f.proto.iter().flat_map(|p| &p.locals).filter_map(|l| super::local_place(f, l)).collect();
    let is = |s: &Stmt, to: &str| match &s.kind {
        StmtKind::Call { callee: Callee::Named(n), args, .. } if n == to => match args[0] {
            Expr::StackAddr(o) => Some(o),
            _ => None,
        },
        _ => None,
    };
    let mut slots: Vec<i64> = f.blocks.iter().flat_map(|b| &b.stmts).filter_map(|s| is(s, DROP)).collect();
    slots.sort_unstable();
    slots.dedup();
    slots.retain(|o| !named.contains(o));
    let mut changed = false;
    // (One made inside another's making: once more.)
    for _ in 0..4 {
        let mut again = false;
        for &o in &slots {
            // How often a statement says where it is, or what is in it.
            let said = |s: &Stmt| {
                let hit = |p: i64, w: i64| p < o + 32 && o < p + w;
                let mut k = 0;
                for e in s.exprs() {
                    e.walk(&mut |e| {
                        k += usize::from(match e {
                            Expr::StackAddr(p) => hit(*p, 1),
                            Expr::Loc(Loc::Stack(p, w)) => hit(*p, i64::from(*w)),
                            _ => false,
                        });
                    });
                }
                k + s.defs().iter().filter(|d| matches!(d, Loc::Stack(p, w) if hit(*p, i64::from(*w)))).count()
            };
            type Place = (usize, usize);
            let mut found: Vec<(Place, Place, Expr)> = Vec::new();
            let mut plain = true;
            'blocks: for at in runs(f) {
                let st = |(b, i): Place| &f.blocks[b].stmts[i];
                let mut k = 0;
                while k < at.len() {
                    let s = st(at[k]);
                    if said(s) == 0 {
                        k += 1;
                        continue;
                    }
                    if is(s, DROP) == Some(o) && said(s) == 1 {
                        // (One a landing pad frees.)
                        k += 1;
                        continue;
                    }
                    let value = match &s.kind {
                        StmtKind::Call { args, .. } if is(s, MAKE) == Some(o) => match &args[1..] {
                            [] => Some(Expr::Literal("\"\"".into())),
                            [t @ (Expr::Literal(_) | Expr::Global(_))] => Some(t.clone()),
                            [_] => None,
                            more => Some(Expr::Call(Box::new(Callee::Named("std::string".into())), more.to_vec())),
                        },
                        StmtKind::Call { callee, args, ret: None, ret2: None, hints, tail: false, .. }
                            if hints.into.as_deref() == Some(&Expr::StackAddr(o)) =>
                        {
                            Some(Expr::Call(Box::new(callee.clone()), args.clone()))
                        }
                        // (No prototype says so, its name does.)
                        StmtKind::Call { callee, args, ret: None, ret2: None, hints, tail: false, .. }
                            if hints.into.is_none()
                                && args.first() == Some(&Expr::StackAddr(o))
                                && ctx.callee_proto(callee).is_none()
                                && ctx.ret_mem_of(callee, f.conv).is_some() =>
                        {
                            Some(Expr::Call(Box::new(callee.clone()), args[1..].to_vec()))
                        }
                        _ => None,
                    };
                    let next = at.get(k + 1).zip(at.get(k + 2)).filter(|(u, d)| {
                        let u = st(**u);
                        let whole = {
                            let mut n = 0;
                            for e in u.exprs() {
                                e.walk(&mut |e| n += usize::from(*e == Expr::StackAddr(o)));
                            }
                            n == 1
                        };
                        let into = matches!(&u.kind, StmtKind::Call { hints, .. } if hints.into.as_deref() == Some(&Expr::StackAddr(o)));
                        said(s) == 1
                            && said(u) == 1
                            && whole
                            && !into
                            && matches!(u.kind, StmtKind::Call { .. } | StmtKind::Assign(..))
                            && is(st(**d), DROP) == Some(o)
                    });
                    let (Some(value), Some((u, _))) = (value, next) else {
                        plain = false;
                        break 'blocks;
                    };
                    found.push((at[k], *u, value));
                    k += 3;
                }
            }
            if !plain || found.is_empty() {
                continue;
            }
            for ((b, i), (bu, u), value) in found {
                let mut addrs = std::mem::take(&mut f.blocks[b].stmts[i].addrs);
                f.blocks[b].stmts[i].kind = StmtKind::Nop;
                let st = &mut f.blocks[bu].stmts;
                st[u].map_exprs(&mut |e| e.map(&mut |e| if e == Expr::StackAddr(o) { value.clone() } else { e }));
                addrs.append(&mut st[u].addrs);
                st[u].addrs = addrs;
            }
            for s in f.blocks.iter_mut().flat_map(|b| &mut b.stmts) {
                if is(s, DROP) == Some(o) {
                    s.kind = StmtKind::Nop;
                }
            }
            again = true;
        }
        changed |= again;
        if !again {
            break;
        }
    }
    changed
}

/// A call of the library that gives nothing.
pub(super) fn call(to: &str, args: Vec<Expr>) -> StmtKind {
    StmtKind::Call {
        ret: None,
        ret2: None,
        callee: Callee::Named(to.into()),
        args,
        clobbers: Vec::new(),
        arg_regs: Vec::new(),
        tail: false,
        hints: Default::default(),
    }
}

/// Is what is stored at `d`, `w` bytes, in the string at `s`?
fn within(d: &At, w: u8, s: &At) -> bool {
    d.0 == s.0 && d.1 < s.1 + 32 && s.1 < d.1 + i64::from(w)
}

/// A string whose pointer statement `i` sets, its characters and length
/// stored next (up to 15: in its own place), before anything reads it:
/// the last of these stores, and the text.
fn filled(stmts: &[Stmt], i: usize, s: &At) -> Option<(usize, String)> {
    let mut bytes: [Option<u8>; 16] = [None; 16];
    let mut len = None;
    for (j, st) in stmts.iter().enumerate().skip(i + 1).take(24) {
        // (Nothing that reads it, or that says where it is anew.)
        let mut reads = false;
        for e in st.exprs() {
            e.walk(&mut |e| {
                let from = match e {
                    Expr::Loc(Loc::Stack(o, w)) => Some(((None, *o), *w)),
                    Expr::Load(a, w, _) => Some((at(a), *w)),
                    _ => None,
                };
                reads |= from.is_some_and(|(d, w)| within(&d, w, s) || (d.0.is_none() != s.0.is_none()) && w > 8);
            });
        }
        if reads {
            return None;
        }
        match &st.kind {
            StmtKind::Nop | StmtKind::Store(..) | StmtKind::Assign(Loc::Stack(..), _) => {}
            StmtKind::Assign(l, _) if s.0.as_ref().is_none_or(|b| b.count_loc(*l) == 0) => {}
            _ => return None,
        }
        let Some((d, v, w)) = stored(&st.kind).filter(|(d, _, w)| within(d, *w, s)) else { continue };
        let Expr::Const(k, _) = whole(v) else { return None };
        let o = d.1 - s.1;
        if (o, w) == (8, 8) {
            len = Some(k);
        } else if o >= 16 && o + i64::from(w) <= 32 && w <= 8 {
            for n in 0..w {
                bytes[(o - 16) as usize + usize::from(n)] = Some((k >> (8 * u32::from(n))) as u8);
            }
        } else {
            return None;
        }
        if let Some(n) = len.filter(|n| *n < 16)
            && bytes[n as usize] == Some(0)
            && let Some(t) = bytes[..n as usize].iter().copied().collect::<Option<Vec<u8>>>()
        {
            let t = String::from_utf8(t).ok()?;
            return t.chars().all(|c| !c.is_control() || matches!(c, '\n' | '\t' | '\r')).then_some((j, t));
        }
    }
    None
}

/// The call that fills the string whose pointer statement `i` sets, before
/// anything else can use it.
fn constructed(stmts: &[Stmt], i: usize, s: &At, n: &Names) -> Option<usize> {
    for (j, st) in stmts.iter().enumerate().skip(i + 1) {
        match &st.kind {
            StmtKind::Call { callee, args, ret: None, .. } if n.construct(callee) => {
                return (args.len() >= 3 && at(&args[0]) == *s).then_some(j);
            }
            StmtKind::Assign(l, _) => {
                // (What the string's place is said by stays as it is.)
                if s.0.as_ref().is_some_and(|b| b.count_loc(*l) > 0) {
                    return None;
                }
            }
            StmtKind::Store(..) | StmtKind::Nop => {}
            _ => return None,
        }
        if let Some((d, _, w)) = stored(&st.kind)
            && d.0 == s.0
            && d.1 < s.1 + 32
            && s.1 < d.1 + i64::from(w)
        {
            return None;
        }
    }
    None
}

/// The characters from `a` up to `z`, as a source gives them: another
/// string whole, or the two pointers.
fn characters(a: &Expr, z: &Expr, ctx: &Ctx) -> Vec<Expr> {
    // (A text up to its NUL.)
    if let (Expr::Const(s, _) | Expr::Global(s), Expr::Const(e, _) | Expr::Global(e)) = (a, z)
        && let Some((t, false)) = (ctx.string_at)(*s)
        && s + t.len() as u64 == *e
    {
        return vec![a.clone()];
    }
    if let Some((b, o)) = read(a)
        && let Expr::Bin(BinOp::Add, x, y, 8) = z
        && [(x, y), (y, x)]
            .iter()
            .any(|(p, l)| ***p == *a && read(l) == Some((b.clone(), o + 8)))
    {
        return vec![addr(&(b, o))];
    }
    vec![a.clone(), z.clone()]
}

/// The text of `n` characters at `p`, whole up to its NUL, or a string.
fn text(p: &Expr, n: &Expr, ctx: &Ctx) -> Option<Expr> {
    let n = &whole(n);
    if let (Expr::Const(a, _) | Expr::Global(a), Expr::Const(k, _)) = (p, n) {
        let (t, wide) = (ctx.string_at)(*a)?;
        return (!wide && t.len() as u64 == *k).then(|| p.clone());
    }
    let (b, o) = read(p)?;
    (read(n)? == (b.clone(), o + 8)).then(|| addr(&(b, o)))
}

/// `os << std::setw(16)`, `std::setprecision(3)`, `std::left`: the
/// stream's `ios_base`, whose place its vtable gives (`*(*os - 24) +
/// (char*)os`), set there.
fn manipulated(f: &mut Func) -> bool {
    let mut changed = false;
    for b in &mut f.blocks {
        for i in 0..b.stmts.len() {
            let StmtKind::Store(to, v, w) = &b.stmts[i].kind else { continue };
            let (Some(base), o) = at(to) else { continue };
            if !matches!((o, w), (8 | 16, 8) | (24, 4)) {
                continue;
            }
            let whole_base = known(&b.stmts, i, &base, 0);
            let Some(os) = stream(&whole_base) else { continue };
            let said = if o == 24 {
                let v = known(&b.stmts, i, v, 0);
                let at_flags = Expr::bin(BinOp::Add, whole_base.clone(), Expr::c(24, 8), 8);
                flag_said(&v, &at_flags).map(|n| Expr::Literal(n.into()))
            } else {
                let to = if o == 16 { "std::setw" } else { "std::setprecision" };
                Some(Expr::Call(Box::new(Callee::Named(to.into())), vec![whole(v)]))
            };
            let Some(said) = said else { continue };
            b.stmts[i].kind = call(PUT, vec![os, said]);
            changed = true;
        }
    }
    changed
}

/// `e` before statement `i`, its registers as what they were set to in the
/// block, where what that reads hasn't changed since.
fn known(stmts: &[Stmt], i: usize, e: &Expr, depth: u32) -> Expr {
    if depth > 6 {
        return e.clone();
    }
    e.clone().map(&mut |x| {
        let Expr::Loc(l @ Loc::Reg(_)) = x else { return x };
        let Some(j) = stmts[..i].iter().rposition(|s| s.defs().contains(&l)) else { return x };
        let StmtKind::Assign(d, v) = &stmts[j].kind else { return x };
        if *d != l {
            return x;
        }
        // (A register it reads that another holds too, `rbx = rax; rax =
        // *rax; ...`: as that one, the same for every way it is said.)
        let v = known(stmts, j, v, depth + 1).map(&mut |y| {
            let Expr::Loc(r) = y else { return y };
            let sets = |r: Loc, from: usize, to: usize| stmts[from..to].iter().any(|s| s.defs().contains(&r));
            (0..i)
                .find_map(|k| match &stmts[k].kind {
                    StmtKind::Assign(c @ Loc::Reg(_), Expr::Loc(q))
                        if *q == r && !sets(r, k + 1, j.max(k + 1)) && k < j.max(k + 1) && !sets(*c, k + 1, i) && (k <= j || !sets(r, j, k)) =>
                    {
                        Some(Expr::Loc(*c))
                    }
                    _ => None,
                })
                .unwrap_or(y)
        });
        // (Set from itself, `x3 = *x3;`: what it was is gone.)
        let mut stale = v.count_loc(l) > 0;
        v.walk(&mut |y| {
            if let Expr::Loc(r) = y {
                stale |= stmts[j + 1..i].iter().any(|s| s.defs().contains(r));
            }
        });
        if stale { x } else { v }
    })
}

/// The stream whose `ios_base` is at `base`.
fn stream(base: &Expr) -> Option<Expr> {
    let Expr::Bin(BinOp::Add, x, y, 8) = base else { return None };
    [(x, y), (y, x)].into_iter().find_map(|(off, os)| {
        let Expr::Load(a, 8, false) = &**off else { return None };
        let (Some(vt), -24) = at(a) else { return None };
        (vt == Expr::Load(os.clone(), 8, false)).then(|| (**os).clone())
    })
}

/// What setting the flags to `v`, made from those at `from`, is called.
fn flag_said(v: &Expr, from: &Expr) -> Option<&'static str> {
    let with = |k: u64| -> Option<u64> {
        let e = v.clone().map(&mut |x| match &x {
            Expr::Load(a, w, false) if *w <= 4 && at(a) == at(from) => Expr::c(k & (u64::MAX >> (64 - 8 * u32::from(*w))), *w),
            _ => x,
        });
        match super::simplify::simplify(e) {
            Expr::Const(k, _) => Some(k & 0xffff_ffff),
            _ => None,
        }
    };
    let (set, all) = (with(0)?, with(0xffff_ffff)?);
    if with(0x5a5a_1234)? != 0x5a5a_1234 & all | set {
        return None;
    }
    Some(match (set, !all & 0xffff_ffff) {
        (0x20, 0x90) => "std::left",
        (0x80, 0x30) => "std::right",
        (0x10, 0xa0) => "std::internal",
        (8, 0x42) => "std::hex",
        (2, 0x48) => "std::dec",
        (0x40, 0x0a) => "std::oct",
        (4, 0x100) => "std::fixed",
        (0x100, 4) => "std::scientific",
        (1, 0) => "std::boolalpha",
        (0, 1) => "std::noboolalpha",
        (0x200, 0) => "std::showbase",
        (0x4000, 0) => "std::uppercase",
        _ => return None,
    })
}

/// Where statement `i` of block `b`, a call, leaves its result.
fn result(f: &Func, b: usize, i: usize) -> Option<Loc> {
    match &f.blocks[b].stmts[i].kind {
        StmtKind::Call { ret, .. } => *ret,
        _ => None,
    }
}

/// `os << "text"`, `os << s`, `os << c`.
fn written(f: &mut Func, n: &Names, ctx: &Ctx) -> bool {
    let mut changed = false;
    let mut slots: Vec<i64> = Vec::new();
    // One character: the stream has a width set, or not.
    for b in 0..f.blocks.len() {
        let [t, e] = f.blocks[b].succs[..] else { continue };
        if !matches!(f.blocks[b].stmts.last().map(|s| &s.kind), Some(StmtKind::Branch(..)))
            || f.blocks[t].preds != [b]
            || f.blocks[e].preds != [b]
        {
            continue;
        }
        // (clang keeps the stream over the call: `r15 = rdi;` first.)
        let call = |b: usize| {
            let i = f.blocks[b].stmts.iter().position(|s| !matches!(s.kind, StmtKind::Nop | StmtKind::Assign(Loc::Reg(_), Expr::Loc(_))))?;
            match &f.blocks[b].stmts[i].kind {
                StmtKind::Call { callee, args, .. } => Some((i, callee.clone(), args.clone())),
                _ => None,
            }
        };
        let (Some(x), Some(y)) = (call(t), call(e)) else { continue };
        let ((wide, x), (_, y)) = if n.insert(&x.1) && n.put(&y.1) {
            ((t, x), (e, y))
        } else if n.insert(&y.1) && n.put(&x.1) {
            ((e, y), (t, x))
        } else {
            continue;
        };
        let (Some(os), Some(c)) = (y.2.first(), y.2.get(1)) else { continue };
        let [os2, Expr::StackAddr(at_c), one, ..] = &x.2[..] else { continue };
        if !matches!(whole(one), Expr::Const(1, _)) {
            continue;
        }
        if os != os2 {
            continue;
        }
        // The character stored for the one is the one the other is given.
        let same = f.blocks[b].stmts.iter().rev().find_map(|s| match &s.kind {
            StmtKind::Assign(Loc::Stack(o, 1), v) if o == at_c => Some(v.clone()),
            StmtKind::Store(Expr::StackAddr(o), v, 1) if o == at_c => Some(v.clone()),
            _ => None,
        });
        let low = |e: &Expr| match &whole(e) {
            Expr::Const(k, _) => Expr::c(k & 0xff, 1),
            Expr::Trunc(x, 1) | Expr::Zext(x, ..) | Expr::Sext(x, ..) => (**x).clone(),
            e => e.clone(),
        };
        if same.map(|s| low(&s)) != Some(low(c)) {
            continue;
        }
        let other = if wide == t { e } else { t };
        // What holds the stream over one call only: said nowhere after.
        let live = std::cell::OnceCell::new();
        let holding = |b: usize, i: usize| -> Option<Vec<Loc>> {
            let mut v = Vec::new();
            for s in &f.blocks[b].stmts[..i] {
                match &s.kind {
                    StmtKind::Assign(d, e) if e == os => v.push(*d),
                    StmtKind::Nop => {}
                    _ => return None,
                }
            }
            if !v.is_empty() {
                let live = live.get_or_init(|| super::passes::liveness(f).0);
                if f.blocks[b].succs.iter().any(|t| v.iter().any(|l| live[*t].contains(l))) {
                    return None;
                }
            }
            Some(v)
        };
        let (Some(h1), Some(h2)) = (holding(wide, x.0), holding(other, y.0)) else { continue };
        let held = |b: usize, l: &Loc| if b == wide { h1.contains(l) } else { h2.contains(l) };
        // Both then go on alike; each call gives the stream back.
        let (r1, r2) = (result(f, wide, x.0), result(f, other, y.0));
        let given = |l: Loc| {
            Expr::Loc(l) == *os
                || f.blocks[b].stmts.iter().rev().find_map(|s| match &s.kind {
                    StmtKind::Assign(d, v) if *d == l => Some(v == os),
                    _ => s.defs().contains(&l).then_some(false),
                }) == Some(true)
        };
        let on = |b: usize, i: usize, r: Option<Loc>, through: bool| {
            let mut on: Vec<String> = Vec::new();
            let mut at = (b, i + 1);
            loop {
                for s in &f.blocks[at.0].stmts[at.1..] {
                    match &s.kind {
                        StmtKind::Nop | StmtKind::Jump(_) => {}
                        // (Kept where the stream already is.)
                        StmtKind::Assign(d, Expr::Loc(l)) if (Some(*l) == r || held(b, l)) && given(*d) => {}
                        k => {
                            let mut k = k.clone();
                            if let (StmtKind::Assign(_, e), Some(r)) = (&mut k, r) {
                                *e = std::mem::replace(e, Expr::StackAddr(0))
                                    .map(&mut |x| if x == Expr::Loc(r) { os.clone() } else { x });
                            }
                            if let StmtKind::Assign(_, e) = &mut k {
                                *e = std::mem::replace(e, Expr::StackAddr(0))
                                    .map(&mut |x| if matches!(&x, Expr::Loc(l) if held(b, l)) { os.clone() } else { x });
                            }
                            on.push(format!("{k:?}"));
                        }
                    }
                }
                // (A jump to the function called last: it returns.)
                if at.0 == b && f.blocks[b].succs.is_empty() && matches!(&f.blocks[b].stmts[i].kind, StmtKind::Call { tail: true, .. }) && on.is_empty() {
                    on.push(format!("{:?}", StmtKind::Return(None)));
                }
                match f.blocks[at.0].succs[..] {
                    [t] if through && at.0 == b => at = (t, 0),
                    _ => return (on, f.blocks[at.0].succs.clone()),
                }
            }
        };
        let (w, o) = (on(wide, x.0, r1, false), on(other, y.0, r2, false));
        // (clang: what the one call gives is the stream, where the other
        // is put after it: `rdi = os;`.)
        let put_there = r1.filter(|_| r2.is_none()).and_then(|r| {
            let j = f.blocks[other].stmts.iter().position(|s| matches!(&s.kind, StmtKind::Assign(d, v) if *d == r && v == os))?;
            let said = format!("{:?}", f.blocks[other].stmts[j].kind);
            let rest = |o: &(Vec<String>, Vec<usize>)| {
                let mut o = o.clone();
                if let Some(k) = o.0.iter().position(|x| *x == said) {
                    o.0.remove(k);
                }
                o == w
            };
            (rest(&o) || rest(&on(other, y.0, r2, true))).then_some((r, j))
        });
        let alike = w == o || w == on(other, y.0, r2, true);
        if !(alike || put_there.is_some()) || r1 != r2 && r2.is_some() {
            continue;
        }
        if let Some((_, j)) = put_there {
            f.blocks[other].stmts[j].kind = StmtKind::Nop;
        }
        let keep = put_there.map(|p| p.0).or(r2).or(r1.filter(|r| o.0.iter().chain(&w.0).any(|s| s.contains(&format!("{r:?}")))));
        // (`'\\n'`, `','`, `'\\0'`.)
        let c = match low(c) {
            Expr::Const(k @ (9 | 10 | 13 | 32..=126), 1) => {
                let c = char::from(k as u8);
                Expr::Literal(if c == '"' { "'\"'".into() } else { format!("'{}'", c.escape_default()) })
            }
            c => c,
        };
        let os = os.clone();
        slots.push(*at_c);
        let k = y.0;
        if let StmtKind::Call { ret, .. } = &mut f.blocks[other].stmts[k].kind {
            *ret = keep;
        }
        // (The stream kept over the call and put back: it stays where it
        // was.)
        if !h2.is_empty() {
            for s in &mut f.blocks[other].stmts {
                match &mut s.kind {
                    StmtKind::Assign(d, e) if h2.contains(d) && *e == os => s.kind = StmtKind::Nop,
                    StmtKind::Assign(d, Expr::Loc(l)) if h2.contains(l) && Expr::Loc(*d) == os => s.kind = StmtKind::Nop,
                    StmtKind::Call { clobbers, .. } => clobbers.retain(|c| Expr::Loc(*c) != os),
                    _ => {}
                }
                s.map_exprs(&mut |e| e.map(&mut |e| if matches!(&e, Expr::Loc(l) if h2.contains(l)) { os.clone() } else { e }));
            }
        }
        set_call(&mut f.blocks[other].stmts[k], PUT, vec![os, c]);
        let to = f.blocks[other].start;
        if let Some(s) = f.blocks[b].stmts.last_mut() {
            s.kind = StmtKind::Jump(to);
        }
        f.blocks[b].succs = vec![other];
        for t in std::mem::take(&mut f.blocks[wide].succs) {
            f.blocks[t].preds.retain(|&p| p != wide);
        }
        f.blocks[wide].preds.clear();
        for s in &mut f.blocks[wide].stmts {
            s.kind = StmtKind::Nop;
        }
        changed = true;
    }
    changed |= manipulated(f);
    // The characters stored for calls that are gone.
    slots.sort_unstable();
    slots.dedup();
    for o in slots {
        unused_slot(f, o, 1);
    }
    // (clang's `push rax` to make room for them, and a register it keeps
    // for its caller beside them.)
    if changed {
        let kept = |r: u8| f.preserved.contains(&r);
        let room: Vec<i64> = f
            .blocks
            .iter()
            .enumerate()
            .flat_map(|(b, block)| block.stmts.iter().take(12).enumerate().map(move |(i, s)| (b, i, s)))
            .filter_map(|(b, i, s)| match &s.kind {
                StmtKind::Store(Expr::StackAddr(o), Expr::Loc(l @ Loc::Reg(r)), 8)
                    if (b == 0 || kept(*r)) && !f.blocks[b].stmts[..i].iter().any(|s| s.defs().contains(l)) =>
                {
                    Some(*o)
                }
                _ => None,
            })
            .collect();
        for o in room {
            unused_slot(f, o, 8);
        }
    }
    for s in f.blocks.iter_mut().flat_map(|b| &mut b.stmts) {
        let StmtKind::Call { callee, args, .. } = &s.kind else { continue };
        // (`os << 12`, all it is inline.)
        if n.number(callee) && args.len() == 2 {
            let with = args.clone();
            set_call(s, "std::ostream::operator<<", with);
            changed = true;
            continue;
        }
        if n.insert(callee)
            && let [os, p, k, ..] = &args[..]
            && let Some(t) = text(p, k, ctx)
        {
            let with = vec![os.clone(), t];
            set_call(s, PUT, with);
            changed = true;
        }
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strings_named_where_a_type_stands_alone() {
        let long = "std::__cxx11::basic_string<char, std::char_traits<char>, std::allocator<char> >";
        let of = |t: &str| named_strings(t.replace('@', long));
        assert_eq!(of("void f(class @* a, class @& b)\n{\n    @* p;\n"), "void f(std::string* a, std::string& b)\n{\n    std::string* p;\n");
        assert_eq!(of("    p = (@*)q;"), "    p = (std::string*)q;");
        // Functions and other classes keep the name they are found by.
        assert_eq!(of("    @::_M_create(&s, 1);"), "    @::_M_create(&s, 1);".replace('@', long));
        assert_eq!(of("    std::vector<@, int>* v;"), "    std::vector<@, int>* v;".replace('@', long));
    }

    #[test]
    fn flags_by_what_they_change() {
        let at = Expr::StackAddr(-8);
        let old = || Expr::Load(Box::new(at.clone()), 4, false);
        let set = |clear: u64, set: u64| {
            let kept = Expr::bin(BinOp::And, old(), Expr::c(!clear & 0xffff_ffff, 4), 4);
            Expr::bin(BinOp::Or, kept, Expr::c(set, 4), 4)
        };
        assert_eq!(flag_said(&set(0xb0, 0x20), &at), Some("std::left"));
        assert_eq!(flag_said(&set(0x4a, 8), &at), Some("std::hex"));
        assert_eq!(flag_said(&set(0x4a, 9), &at), None);
    }
}
