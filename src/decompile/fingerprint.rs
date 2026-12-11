//! What a function computes, as a fingerprint for `db diff` (change 627).
//!
//! Each thing a function stores, tests, returns and calls is printed as a
//! canonical text over named leaves and hashed; the multiset of hashes is
//! the fingerprint. The canonical text is the expression as the lifter and
//! simplifier leave it, with `a - b` as `a + -b` and the operands of
//! `+ * & | ^` flattened and sorted (every order and grouping one text).
//!
//! Changes 627 and 629 rewrote the expressions in an e-graph first (our
//! own, then the `egg` crate's): `x << 3` and `x * 8` one form, constants
//! gathered. Change 631 took the e-graph out: on the 13 `db diff` pairs
//! the fingerprint scored the same without the rewriting (Kire's
//! simplifier already brings these expressions to one form), and as a
//! step before the SMT solver in `db same` it had nothing to do (the
//! solver's unknowns were timeouts on memory and paths, not arithmetic
//! written two ways).

use crate::hmap::HashMap;

/// How a leaf of the IR is named: `None` makes the whole expression have
/// no canonical form (a float, a call: left out).
pub type LeafName<'a> = dyn Fn(&super::ir::Expr) -> Option<String> + 'a;

/// The value `v` cut to `w` bytes.
fn mask(v: u64, w: u8) -> u64 {
    if w >= 8 { v } else { v & ((1u64 << (8 * w as u32)) - 1) }
}

/// The canonical text of an expression (None: it has a part with no form).
#[cfg(test)]
pub fn canonical(e: &super::ir::Expr, leaf: &LeafName) -> Option<String> {
    canonical_in(e, leaf, false)
}

/// `canonical`; `fold`: the constants of a sum added into one
/// (`x + 4 + -4` is `x`), for `facts --generic` (change 696).
pub fn canonical_in(e: &super::ir::Expr, leaf: &LeafName, fold: bool) -> Option<String> {
    use super::ir::{BinOp, Expr};
    // The operands of a run of one commutative, associative operator at one
    // width, flattened.
    fn gather(op: BinOp, w: u8, e: &Expr, leaf: &LeafName, fold: bool, out: &mut Vec<String>) -> Option<()> {
        match e {
            Expr::Bin(o, a, b, x) if *o == op && *x == w => {
                gather(op, w, a, leaf, fold, out)?;
                gather(op, w, b, leaf, fold, out)
            }
            // (a - b inside a sum: a + -b.)
            Expr::Bin(BinOp::Sub, a, b, x) if op == BinOp::Add && *x == w => {
                gather(op, w, a, leaf, fold, out)?;
                out.push(format!("(neg {w} {})", canonical_in(b, leaf, fold)?));
                Some(())
            }
            _ => {
                out.push(canonical_in(e, leaf, fold)?);
                Some(())
            }
        }
    }
    Some(match e {
        // (A constant the caller names, an address: a leaf.)
        Expr::Const(v, w) => match leaf(e) {
            Some(name) => format!("{name}:{w}"),
            None => format!("{:#x}:{w}", mask(*v, *w)),
        },
        Expr::Bin(op @ (BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::And | BinOp::Or | BinOp::Xor), _, _, w) => {
            let op = if *op == BinOp::Sub { BinOp::Add } else { *op };
            let mut parts = Vec::new();
            gather(op, *w, e, leaf, fold, &mut parts)?;
            if fold && op == BinOp::Add {
                // (Constants are printed `0x..:w`: added into one, none if 0.)
                let mut sum: u64 = 0;
                let mut n = 0;
                parts.retain(|p| {
                    if let Some(h) = p.strip_prefix("0x").and_then(|p| p.strip_suffix(&format!(":{w}")))
                        && let Ok(v) = u64::from_str_radix(h, 16)
                    {
                        sum = sum.wrapping_add(v);
                        n += 1;
                        return false;
                    }
                    true
                });
                if n > 0 && mask(sum, *w) != 0 {
                    parts.push(format!("{:#x}:{w}", mask(sum, *w)));
                }
                if parts.len() == 1 {
                    return parts.pop();
                }
            }
            parts.sort();
            let name = match op {
                BinOp::Add => "add",
                BinOp::Mul => "mul",
                BinOp::And => "and",
                BinOp::Or => "or",
                _ => "xor",
            };
            format!("({name} {w} {})", parts.join(" "))
        }
        Expr::Bin(op, a, b, w) => {
            let name = match op {
                BinOp::Shl => "shl",
                BinOp::Shr => "shr",
                BinOp::Sar => "sar",
                BinOp::UDiv => "udiv",
                BinOp::SDiv => "sdiv",
                BinOp::URem => "urem",
                BinOp::SRem => "srem",
                BinOp::Rol => "rol",
                BinOp::Ror => "ror",
                _ => return None,
            };
            format!("({name} {w} {} {})", canonical_in(a, leaf, fold)?, canonical_in(b, leaf, fold)?)
        }
        Expr::Neg(a, w) => format!("(neg {w} {})", canonical_in(a, leaf, fold)?),
        Expr::Not(a, w) => format!("(not {w} {})", canonical_in(a, leaf, fold)?),
        Expr::Zext(a, f, t) => format!("(zext {f} {t} {})", canonical_in(a, leaf, fold)?),
        Expr::Sext(a, f, t) => format!("(sext {f} {t} {})", canonical_in(a, leaf, fold)?),
        Expr::Trunc(a, w) => format!("(trunc {w} {})", canonical_in(a, leaf, fold)?),
        Expr::Load(a, w, false) => match leaf(e) {
            Some(name) => format!("{name}:{w}"),
            None => format!("(load {w} {})", canonical_in(a, leaf, fold)?),
        },
        Expr::Cmp(op, a, b, w) => format!("(cmp {} {w} {} {})", *op as u64, canonical_in(a, leaf, fold)?, canonical_in(b, leaf, fold)?),
        Expr::Select(c, a, b) => {
            format!("(select {} {} {} {})", e.width(), canonical_in(c, leaf, fold)?, canonical_in(a, leaf, fold)?, canonical_in(b, leaf, fold)?)
        }
        Expr::LNot(a) => format!("(lnot {})", canonical_in(a, leaf, fold)?),
        // (A condition on flags set by a compare or an operation, as
        // `facts --generic` puts them in.)
        Expr::Cond(cc, a) if matches!(**a, Expr::Flags(..)) => format!("(cond {cc:?} {})", canonical_in(a, leaf, fold)?),
        Expr::Flags(op, a, b, w) => format!("(flags {op:?} {w} {} {})", canonical_in(a, leaf, fold)?, canonical_in(b, leaf, fold)?),
        Expr::LAnd(a, b) | Expr::LOr(a, b) => {
            let mut p = [canonical_in(a, leaf, fold)?, canonical_in(b, leaf, fold)?];
            p.sort();
            format!("({} {} {})", if matches!(e, Expr::LAnd(..)) { "land" } else { "lor" }, p[0], p[1])
        }
        _ => format!("{}:{}", leaf(e)?, e.width()),
    })
}

/// A function's fingerprint: the canonical forms of what it stores,
/// tests, returns and calls, hashed, sorted (a multiset). Registers'
/// values are put in within each block; a register live into a block is
/// a leaf named by its place among the convention's argument registers
/// (`a0`...) or `r` for any other; stack slots, globals and addresses in
/// the image are leaves by kind (`s`, `g`), strings by their text; calls
/// by the import's name (`imports`, from the stub's address) or `fn`.
/// Nothing for code that doesn't lift.
pub fn fingerprint(
    obj: &crate::model::Obj<'_>,
    ctx: &super::Ctx,
    start: u64,
    size: u64,
    imports: &HashMap<u64, String>,
) -> Vec<String> {
    let mut out: Vec<String> = facts(obj, ctx, start, size, imports, false)
        .iter()
        .map(|(_, t)| {
            let mut h: u64 = 0xcbf2_9ce4_8422_2325;
            for b in t.bytes() {
                h ^= b as u64;
                h = h.wrapping_mul(0x0000_0100_0000_01b3);
            }
            format!("{h:016x}")
        })
        .collect();
    out.sort();
    out
}

/// What a function computes, fact by fact (a store, a test, a return, a
/// call) with the address of the instruction it comes from, as canonical
/// texts: the fingerprint before hashing. `generic`: every register,
/// parameter and local named `x` (not by its place among the arguments),
/// for matching code inlined into another function, whose values come
/// from anywhere (change 696, `kire db P facts`).
pub fn facts(
    obj: &crate::model::Obj<'_>,
    ctx: &super::Ctx,
    start: u64,
    size: u64,
    imports: &HashMap<u64, String>,
    generic: bool,
) -> Vec<(u64, String)> {
    use super::ir::{Callee, Expr, Loc, StmtKind};
    let Some((f, _)) = super::lifted(obj, ctx, start, size) else {
        return Vec::new();
    };
    let args: Vec<u8> = f.arg_regs.clone();
    let callee_name = |c: &Callee| -> String {
        match c {
            Callee::Named(n) => n.clone(),
            Callee::Addr(a) => imports.get(a).cloned().unwrap_or_else(|| "fn".into()),
            Callee::Ptr(_) => "ptr".into(),
        }
    };
    let leaf = |e: &Expr| -> Option<String> {
        Some(match e {
            Expr::Loc(Loc::Reg(_)) | Expr::Loc(Loc::Stack(..)) | Expr::Loc(_) | Expr::Param(..) if generic => {
                "x".into()
            }
            Expr::StackAddr(_) if generic => "s".into(),
            Expr::Loc(Loc::Reg(r)) => match args.iter().position(|a| a == r) {
                Some(k) => format!("a{k}"),
                None => "r".into(),
            },
            Expr::Loc(Loc::Stack(..)) | Expr::StackAddr(_) => "s".into(),
            Expr::Loc(_) => "l".into(),
            Expr::Param(i, _) => format!("a{i}"),
            Expr::Global(g) => match (ctx.string_at)(*g) {
                Some((s, _)) => format!("{s:?}"),
                None => "g".into(),
            },
            Expr::Call(c, _) => format!("call:{}", callee_name(c)),
            // (A constant that is an address in the image: a global.)
            Expr::Const(v, w) if *w as u32 == ctx.ptr && (ctx.in_image)(*v) => match (ctx.string_at)(*v) {
                Some((s, _)) => format!("{s:?}"),
                None => "g".into(),
            },
            _ => return None,
        })
    };
    let canon = |e: &Expr| canonical_in(e, &leaf, generic);
    let mut facts: Vec<(u64, String)> = Vec::new();
    let small = |e: &Expr| {
        let mut n = 0;
        e.walk(&mut |_| n += 1);
        n <= 40
    };
    for b in &f.blocks {
        let mut known: HashMap<Loc, Expr> = HashMap::default();
        let put = |e: &Expr, known: &HashMap<Loc, Expr>| -> Expr {
            let mut v = e.clone();
            let mut read = Vec::new();
            e.reads(&mut read);
            for l in read {
                if let Some(x) = known.get(&l) {
                    v = v.subst(l, x);
                }
            }
            v
        };
        for s in &b.stmts {
            let at = s.addrs.first().copied().unwrap_or(0);
            match &s.kind {
                // (The flags a branch tests, as what set them: generic only,
                // so `db diff`'s fingerprints stay as they were.)
                StmtKind::Assign(l @ Loc::Flags, e) if generic => {
                    let v = put(e, &known);
                    if small(&v) {
                        known.insert(*l, v);
                    } else {
                        known.remove(l);
                    }
                    continue;
                }
                StmtKind::Assign(l @ Loc::Reg(_), e) => {
                    let v = put(e, &known);
                    if small(&v) {
                        known.insert(*l, v);
                    } else {
                        known.remove(l);
                    }
                    continue;
                }
                StmtKind::Store(a, v, w) => {
                    if let (Some(x), Some(y)) = (canon(&put(a, &known)), canon(&put(v, &known))) {
                        facts.push((at, format!("st{w} {x} {y}")));
                    }
                }
                StmtKind::Branch(c, ..) => {
                    if let Some(x) = canon(&put(c, &known)) {
                        facts.push((at, format!("br {x}")));
                    }
                }
                StmtKind::Call { callee, .. } => facts.push((at, format!("call {}", callee_name(callee)))),
                StmtKind::Return(_) => {
                    if let Some(v) = known.get(&Loc::Reg(f.ret_regs.0))
                        && let Some(x) = canon(v)
                    {
                        facts.push((at, format!("ret {x}")));
                    }
                }
                _ => {}
            }
            for d in s.defs() {
                known.remove(&d);
            }
        }
    }
    facts
}

#[cfg(test)]
mod tests {
    use super::super::ir::{BinOp, Expr, Loc};
    use super::*;

    fn leaf(e: &Expr) -> Option<String> {
        match e {
            Expr::Loc(Loc::Reg(r)) => Some(format!("r{r}")),
            _ => None,
        }
    }

    fn canon(e: &Expr) -> String {
        canonical(e, &leaf).unwrap()
    }

    #[test]
    fn order_and_grouping_dont_matter() {
        let (a, b, c) = (Expr::reg(1), Expr::reg(2), Expr::reg(3));
        let l = Expr::bin(BinOp::Add, Expr::bin(BinOp::Add, a.clone(), b.clone(), 8), c.clone(), 8);
        let r = Expr::bin(BinOp::Add, c.clone(), Expr::bin(BinOp::Add, b.clone(), a.clone(), 8), 8);
        assert_eq!(canon(&l), canon(&r));
        let x = Expr::bin(BinOp::Xor, a.clone(), b.clone(), 4);
        let y = Expr::bin(BinOp::Xor, b.clone(), a.clone(), 4);
        assert_eq!(canon(&x), canon(&y));
    }

    #[test]
    fn subtraction_is_adding_the_negation() {
        let (a, b) = (Expr::reg(1), Expr::reg(2));
        let s = Expr::bin(BinOp::Sub, a.clone(), b.clone(), 4);
        let n = Expr::bin(BinOp::Add, Expr::Neg(Box::new(b.clone()), 4), a.clone(), 4);
        assert_eq!(canon(&s), canon(&n));
    }

    #[test]
    fn different_computations_stay_apart() {
        let (a, b) = (Expr::reg(1), Expr::reg(2));
        let s = Expr::bin(BinOp::Sub, a.clone(), b.clone(), 8);
        let t = Expr::bin(BinOp::Sub, b.clone(), a.clone(), 8);
        assert_ne!(canon(&s), canon(&t));
        // Widths matter: the same sum at 4 and 8 bytes.
        let s4 = Expr::bin(BinOp::Add, a.clone(), b.clone(), 4);
        let s8 = Expr::bin(BinOp::Add, a.clone(), b.clone(), 8);
        assert_ne!(canon(&s4), canon(&s8));
        // A shift's operands keep their order.
        let p = Expr::bin(BinOp::Shl, a.clone(), b.clone(), 8);
        let q = Expr::bin(BinOp::Shl, b.clone(), a.clone(), 8);
        assert_ne!(canon(&p), canon(&q));
    }

    #[test]
    fn generic_facts_add_constants_and_keep_conditions() {
        // (Change 696: `facts --generic` folds a sum's constants and
        // prints a condition on flags as what set them.)
        use super::super::ir::{Cc, FlagOp};
        let x = Expr::reg(1);
        let leaf = |e: &Expr| match e {
            Expr::Loc(_) => Some("x".to_string()),
            _ => None,
        };
        let s = Expr::bin(BinOp::Add, Expr::bin(BinOp::Add, x.clone(), Expr::Const(4, 8), 8), Expr::Const(-4i64 as u64, 8), 8);
        assert_eq!(canonical_in(&s, &leaf, true).unwrap(), "x:8");
        assert_eq!(canonical_in(&s, &leaf, false).unwrap(), "(add 8 0x4:8 0xfffffffffffffffc:8 x:8)");
        let c = Expr::Cond(Cc::E, Box::new(Expr::Flags(FlagOp::Sub, Box::new(x.clone()), Box::new(Expr::Const(0, 8)), 8)));
        assert_eq!(canonical_in(&c, &leaf, true).unwrap(), "(cond E (flags Sub 8 x:8 0x0:8))");
    }

    #[test]
    fn floats_have_no_form() {
        let (a, b) = (Expr::reg(1), Expr::reg(2));
        assert!(canonical(&Expr::bin(BinOp::FAdd, a, b, 8), &leaf).is_none());
    }
}
