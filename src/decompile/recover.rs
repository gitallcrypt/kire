//! Structs from how pointers are used: a variable that is a pointer read
//! and written at fixed offsets (`*(int32_t*)(a1 + 8)`, `*(double*)(a1 +
//! 16)`) gets a struct declared with a field at each (`struct
//! sub_1234_a1 { int64_t f_0; int32_t f_8; double f_10; }`), to name and
//! give the variable as its type.

use std::collections::BTreeMap;

use super::ir::*;
use super::passes::Func;
use super::typing::Var;

/// A field seen: width and whether it is floating point.
#[derive(Clone, Copy, PartialEq)]
struct Seen {
    w: u8,
    fl: bool,
}

/// The variables a pointer is in, and the parameter it is (by index).
pub struct Pointer {
    pub vars: Vec<Var>,
    pub param: Option<u32>,
}

impl Pointer {
    /// Is `e` the pointer?
    fn is(&self, e: &Expr, full: u8) -> bool {
        match e {
            Expr::Param(i, _) => Some(*i) == self.param,
            Expr::Loc(l) => Var::of_loc(l, full).is_some_and(|v| self.vars.contains(&v)),
            Expr::Load(a, w, false) if *w == full => {
                matches!(**a, Expr::StackAddr(o) if self.vars.contains(&Var::Stack(o)))
            }
            _ => false,
        }
    }

    /// The offset an address is from the pointer, if it is `p + k`.
    fn offset(&self, a: &Expr, full: u8) -> Option<i64> {
        if self.is(a, full) {
            return Some(0);
        }
        match a {
            Expr::Bin(BinOp::Add, x, k, _) if self.is(x, full) => match **k {
                Expr::Const(k, w) => Some(sign_extend(k, w)),
                _ => None,
            },
            Expr::Bin(BinOp::Sub, x, k, _) if self.is(x, full) => match **k {
                Expr::Const(k, w) => Some(-sign_extend(k, w)),
                _ => None,
            },
            _ => None,
        }
    }
}

/// The places parameter `i` is kept in (`rdi = a1`, a home slot).
pub fn param_places(f: &Func, i: u32) -> Vec<Var> {
    let mut out = Vec::new();
    for b in &f.blocks {
        for s in &b.stmts {
            if let StmtKind::Assign(l, Expr::Param(p, _)) = &s.kind
                && *p == i
                && let Some(v) = Var::of_loc(l, f.full)
            {
                out.push(v);
            }
        }
    }
    out
}

/// How a pointer is used: the fields read and written through it (by
/// offset), and those that hold a pointer to the same kind of thing.
#[derive(Default)]
pub struct Usage {
    seen: BTreeMap<i64, Seen>,
    same: std::collections::BTreeSet<i64>,
}

impl Usage {
    /// Another function's use of the same pointer, added.
    pub fn merge(&mut self, o: Usage) {
        for (k, s) in o.seen {
            let e = self.seen.entry(k).or_insert(s);
            if s.w > e.w {
                *e = s;
            }
        }
        self.same.extend(o.same);
    }

    /// The struct declaration, merging with an existing `Record` when the
    /// pointer already has a struct type (preserving existing field names and
    /// types, and adding any missing fields seen at uncovered offsets).
    pub fn declare_merging(
        &self,
        name: &str,
        full: u8,
        existing: Option<&super::ctypes::Record>,
    ) -> Result<String, String> {
        let Some(rec) = existing else {
            return self.declare(name, full);
        };
        if self.seen.is_empty() {
            return Err("it isn't read or written through at fixed offsets here".into());
        }
        // Build unified sorted map of (offset -> (size, declaration_line, is_new)).
        let mut fields: BTreeMap<i64, (i64, String, bool)> = BTreeMap::new();
        for f in &rec.fields {
            if f.ty.size == 0 {
                continue;
            }
            let off = f.offset as i64;
            let sz = f.ty.size as i64;
            let ty_str = f.ty.text.trim();
            let line = format!("    {ty_str} {};\n", f.name);
            fields.insert(off, (sz, line, false));
        }
        let overlaps = |fields: &BTreeMap<i64, (i64, String, bool)>, k: i64, w: i64| -> bool {
            fields
                .iter()
                .any(|(&off, (sz, _, _))| k < off + *sz && k + w > off)
        };
        let mut added = 0usize;
        for (&k, s) in &self.seen {
            if overlaps(&fields, k, s.w as i64) {
                continue;
            }
            let ty = match (s.w, s.fl) {
                (4, true) => "float".to_string(),
                (8, true) => "double".to_string(),
                (16, _) => "unsigned char".to_string(),
                (w, _) => format!("int{}_t", w as u32 * 8),
            };
            let line = if s.w == 16 {
                format!("    {ty} f_{k:x}[16]; /* added from usage */\n")
            } else if s.w == full && self.same.contains(&k) {
                format!("    struct {name} *f_{k:x}; /* added from usage */\n")
            } else {
                format!("    {ty} f_{k:x}; /* added from usage */\n")
            };
            fields.insert(k, (s.w as i64, line, true));
            added += 1;
        }
        if added == 0 {
            return Err(format!(
                "struct {name} already covers all {} offset(s) accessed here",
                self.seen.len()
            ));
        }
        let mut out = format!("struct {name} {{\n");
        let mut at = 0i64;
        for (k, (sz, line, _)) in fields {
            if k < at {
                continue;
            }
            if k > at {
                out.push_str(&format!("    unsigned char _{at:x}[{}];\n", k - at));
            }
            out.push_str(&line);
            at = k + sz;
        }
        out.push_str("};\n");
        Ok(out)
    }

    /// The struct declaration, or why there is none. `name` is the struct's
    /// name, `full` the pointer size.
    pub fn declare(&self, name: &str, full: u8) -> Result<String, String> {
        if self.seen.is_empty() {
            return Err("it isn't read or written through at fixed offsets here".into());
        }
        let mut out = format!("struct {name} {{\n");
        let mut at = 0i64;
        for (&k, s) in &self.seen {
            if k < at {
                // Overlaps the field before (a narrower view of it).
                continue;
            }
            if k > at {
                out.push_str(&format!("    unsigned char _{at:x}[{}];\n", k - at));
            }
            let ty = match (s.w, s.fl) {
                (4, true) => "float".to_string(),
                (8, true) => "double".to_string(),
                (16, _) => "unsigned char".to_string(),
                (w, _) => format!("int{}_t", w as u32 * 8),
            };
            if s.w == 16 {
                out.push_str(&format!("    {ty} f_{k:x}[16];\n"));
            } else if s.w == full && self.same.contains(&k) {
                out.push_str(&format!("    struct {name} *f_{k:x};\n"));
            } else {
                out.push_str(&format!("    {ty} f_{k:x};\n"));
            }
            at = k + s.w as i64;
        }
        out.push_str("};\n");
        Ok(out)
    }
}

/// How function `f` uses the pointer `p`.
pub fn usage(f: &Func, p: &Pointer) -> Usage {
    let full = f.full;
    let mut u = Usage::default();
    let mut note = |a: &Expr, w: u8, fl: bool| {
        if let Some(k) = p.offset(a, full)
            && (0..0x10000).contains(&k)
        {
            let e = u.seen.entry(k).or_insert(Seen { w, fl });
            // The widest access says most.
            if w > e.w {
                *e = Seen { w, fl };
            }
        }
    };
    for b in &f.blocks {
        for s in &b.stmts {
            if let StmtKind::Store(a, v, w) = &s.kind {
                note(a, *w, v.is_float());
            }
            for e in s.exprs() {
                e.walk(&mut |x| {
                    if let Expr::Load(a, w, fl) = x {
                        note(a, *w, *fl);
                    }
                });
            }
        }
    }
    // Fields that hold a pointer to the same kind of thing: the pointer
    // is given what it points at (`p = p->next`).
    for b in &f.blocks {
        for s in &b.stmts {
            if let StmtKind::Assign(l, Expr::Load(a, w, false)) = &s.kind
                && *w == full
                && Var::of_loc(l, full).is_some_and(|v| p.vars.contains(&v))
                && let Some(k) = p.offset(a, full)
            {
                u.same.insert(k);
            }
        }
    }
    u
}

/// The functions of the binary `f` passes the pointer itself to: (address,
/// argument index).
pub fn passed_to(f: &Func, p: &Pointer) -> Vec<(u64, u32)> {
    let mut out = Vec::new();
    let mut look = |c: &Callee, args: &[Expr]| {
        if let Callee::Addr(t) = c {
            for (k, a) in args.iter().enumerate() {
                if p.is(a, f.full) && !out.contains(&(*t, k as u32)) {
                    out.push((*t, k as u32));
                }
            }
        }
    };
    for b in &f.blocks {
        for s in &b.stmts {
            if let StmtKind::Call { callee, args, .. } = &s.kind {
                look(callee, args);
            }
            for e in s.exprs() {
                e.walk(&mut |x| {
                    if let Expr::Call(c, args) = x {
                        look(c, args);
                    }
                });
            }
        }
    }
    out
}
