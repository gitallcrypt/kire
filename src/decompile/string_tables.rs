//! Tables of strings by distance: clang keeps `static const char *const
//! kinds[] = {"file", "link"}`, and a `switch` that only picks a string, in
//! position-independent code as each string's distance from the table, four
//! bytes each: `(char*)&reltable.show + reltable.show[k]`. In the readable
//! view such a sum is an element of a table of strings, `show_strings[k]`
//! (`strings_2058[k]` with no symbol), and what it holds is said once above
//! the function. Change 1056, `KIRE_STRING_DISTANCES_KEPT`.

use super::Ctx;
use super::ir::{BinOp, Expr, StmtKind};
use super::passes::Func;

/// The most strings said above a function.
const SAID: usize = 12;

/// A table read: where it is, and the index into it.
pub fn element(ctx: &Ctx, e: &Expr) -> Option<(u64, Expr)> {
    if ctx.compilable.get()
        || crate::switches::on("KIRE_STRING_DISTANCES_KEPT")
        || crate::switches::on("KIRE_RECOMPILE_READABLE")
    {
        return None;
    }
    let Expr::Bin(BinOp::Add, a, b, 8) = e else { return None };
    let (base, read) = match (&**a, &**b) {
        (Expr::Global(g) | Expr::Const(g, 8), r) | (r, Expr::Global(g) | Expr::Const(g, 8)) => (*g, r),
        _ => return None,
    };
    let Expr::Sext(l, 4, 8) = read else { return None };
    let Expr::Load(at, 4, false) = &**l else { return None };
    let Expr::Bin(BinOp::Add, x, y, 8) = &**at else { return None };
    let index = match (&**x, &**y) {
        (Expr::Global(g) | Expr::Const(g, 8), i) | (i, Expr::Global(g) | Expr::Const(g, 8)) if *g == base => i,
        _ => return None,
    };
    let index = match index {
        Expr::Bin(BinOp::Mul, i, s, _) if matches!(**s, Expr::Const(4, _)) => (**i).clone(),
        Expr::Bin(BinOp::Shl, i, s, _) if matches!(**s, Expr::Const(2, _)) => (**i).clone(),
        _ => return None,
    };
    (strings(ctx, base).len() >= 2).then_some((base, index))
}

/// The strings of the table at `base`, up to the first entry that isn't a
/// string's distance or where other data has a name.
fn strings(ctx: &Ctx, base: u64) -> Vec<String> {
    let mut out = Vec::new();
    for k in 0..512u64 {
        let at = base + 4 * k;
        if k > 0 && (ctx.name_at)(at).is_some() {
            break;
        }
        let Some(b) = (ctx.rodata)(at, 4).and_then(|b| b.first_chunk::<4>().copied()) else { break };
        let to = base.wrapping_add(i64::from(i32::from_le_bytes(b)) as u64);
        // (Not only where one starts: "call" is the end of "tail call".)
        if to == base {
            break;
        }
        let Some((s, false)) = (ctx.string_at)(to) else { break };
        out.push(s);
    }
    out
}

/// The table's name: by its symbol, `reltable.show`, or where it is.
pub fn name(ctx: &Ctx, base: u64) -> String {
    (ctx.name_at)(base)
        .and_then(|n| {
            let n = n.strip_prefix("reltable.")?;
            let n: String = n.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect();
            Some(format!("{n}_strings"))
        })
        .unwrap_or_else(|| format!("strings_{base:x}"))
}

/// Says what the tables a function reads hold, in its notes.
pub fn say(f: &mut Func, ctx: &Ctx) {
    let mut found: Vec<u64> = Vec::new();
    for s in f.blocks.iter().flat_map(|b| &b.stmts) {
        if matches!(s.kind, StmtKind::Nop) {
            continue;
        }
        for e in s.exprs() {
            e.walk(&mut |x| {
                if let Some((base, _)) = element(ctx, x)
                    && !found.contains(&base)
                {
                    found.push(base);
                }
            });
        }
    }
    for base in found {
        let all = strings(ctx, base);
        let mut text: Vec<String> = all.iter().take(SAID).map(|s| format!("\"{}\"", super::built::escape(s))).collect();
        if all.len() > SAID {
            text.push(format!("... ({} in all)", all.len()));
        }
        f.notes.push(format!("{}: {}", name(ctx, base), text.join(", ")));
    }
}
