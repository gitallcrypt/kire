//! Values of an enumeration's type, by their enumerators: what a call
//! returns, what one is given, and a variable given nothing else
//! (`mbedtls_ecp_get_type(key) == MBEDTLS_ECP_TYPE_MONTGOMERY`, not `== 2`).
//! The readable view only. Change 1084, `KIRE_ENUM_VALUES_OFF`.

use super::*;

/// `e` without widenings and cuts that leave an enumeration's four bytes.
fn bare(e: &Expr) -> &Expr {
    match e {
        Expr::Zext(x, 1 | 2 | 4, _) | Expr::Sext(x, 1 | 2 | 4, _) | Expr::Trunc(x, 4) => bare(x),
        e => e,
    }
}

impl Printer<'_> {
    fn enums_said(&self) -> bool {
        !self.ctx.compilable.get()
            && !self.rust_mode()
            && !self.go_mode()
            && !self.env.enumerators.is_empty()
            && !crate::switches::on("KIRE_ENUM_VALUES_OFF")
    }

    /// The enumeration `e` is a value of.
    pub(super) fn enum_of(&self, e: &Expr) -> Option<String> {
        if !self.enums_said() {
            return None;
        }
        let e = bare(e);
        if let Expr::Loc(l) = e
            && let Some(t) = self.enum_vars().get(l)
        {
            return Some(t.clone());
        }
        self.enum_typed(e)
    }

    /// ... as its own type says.
    fn enum_typed(&self, e: &Expr) -> Option<String> {
        let t = crate::decompile::typing::expr_type(self, e)?.text;
        let t = t.trim().trim_start_matches("const ").trim();
        self.env.enumerators.contains_key(t).then(|| t.to_string())
    }

    /// The register variables only ever given values of one enumeration.
    fn enum_vars(&self) -> std::rc::Rc<HashMap<Loc, String>> {
        if let Some(m) = self.enum_vars.borrow().as_ref() {
            return m.clone();
        }
        // (While they are found, none is.)
        *self.enum_vars.borrow_mut() = Some(Default::default());
        let var = |l: &Loc| match l {
            Loc::Reg(r) => !self.param_regs.contains_key(r) && !self.vector(*r),
            Loc::Web(r, _) => !self.vector(*r),
            Loc::Stack(..) | Loc::Flags | Loc::Temp(_) => false,
        };
        let mut given: HashMap<Loc, Vec<Option<Expr>>> = HashMap::default();
        for s in self.f.blocks.iter().flat_map(|b| &b.stmts) {
            match &s.kind {
                StmtKind::Assign(l, e) if var(l) => given.entry(*l).or_default().push(Some(e.clone())),
                StmtKind::Call { callee, args, ret, ret2, .. } => {
                    if let Some(l) = ret.as_ref().filter(|l| var(l)) {
                        let call = Expr::Call(Box::new(callee.clone()), args.clone());
                        given.entry(*l).or_default().push(Some(call));
                    }
                    if let Some(l) = ret2.as_ref().filter(|l| var(l)) {
                        given.entry(*l).or_default().push(None);
                    }
                }
                _ => {
                    for l in s.defs().into_iter().filter(|l| var(l)) {
                        given.entry(l).or_default().push(None);
                    }
                }
            }
        }
        // A value's enumeration, `None` if it is of none; a constant may be
        // of any that has it.
        enum Of {
            Type(String),
            Number(u64),
            No,
        }
        fn values<'e>(e: &'e Expr, out: &mut Vec<&'e Expr>) {
            match bare(e) {
                Expr::Select(_, a, b) => {
                    values(a, out);
                    values(b, out);
                }
                e => out.push(e),
            }
        }
        let mut found: HashMap<Loc, String> = HashMap::default();
        for _ in 0..4 {
            let before = found.len();
            for (l, es) in &given {
                if found.contains_key(l) || es.iter().any(Option::is_none) {
                    continue;
                }
                let mut all = Vec::new();
                for e in es.iter().flatten() {
                    values(e, &mut all);
                }
                let of = |e: &Expr| match e {
                    Expr::Const(v, _) => Of::Number(*v),
                    Expr::Loc(x) if x == l => Of::Number(u64::MAX),
                    Expr::Loc(x) if let Some(t) = found.get(x) => Of::Type(t.clone()),
                    e => self.enum_typed(e).map_or(Of::No, Of::Type),
                };
                let of: Vec<Of> = all.into_iter().map(of).collect();
                let Some(t) = of.iter().find_map(|x| if let Of::Type(t) = x { Some(t.clone()) } else { None }) else {
                    continue;
                };
                let Some(members) = self.env.enumerators.get(&t) else { continue };
                let fits = of.iter().all(|x| match x {
                    Of::Type(u) => *u == t,
                    Of::Number(u64::MAX) => true,
                    Of::Number(v) => members.iter().any(|(_, m)| *m as u32 == *v as u32),
                    Of::No => false,
                });
                if fits {
                    found.insert(*l, t);
                }
            }
            if found.len() == before {
                break;
            }
        }
        let m = std::rc::Rc::new(found);
        *self.enum_vars.borrow_mut() = Some(m.clone());
        m
    }

    /// A register variable's enumeration, for its declaration.
    pub(super) fn enum_var(&self, l: &Loc) -> Option<String> {
        self.enums_said().then(|| self.enum_vars().get(l).cloned()).flatten()
    }

    /// The enumerator of `t` that `v` is.
    pub(super) fn enumerator_in(&self, t: &str, v: u64, w: u8) -> Option<String> {
        let members = self.env.enumerators.get(t)?;
        let b = 8 * w.clamp(1, 8) as u32;
        let sv = if b >= 64 { v as i64 } else { ((v << (64 - b)) as i64) >> (64 - b) };
        members
            .iter()
            .find(|(_, x)| *x == sv || (b < 64 && (*x as u64) & ((1u64 << b) - 1) == v))
            .map(|(n, _)| n.clone())
    }

    /// Argument `i` of a call of `c`, a number where the callee takes a
    /// value of an enumeration: its enumerator.
    pub(super) fn enum_arg(&self, c: &Callee, i: usize, v: u64, w: u8) -> Option<String> {
        if !self.enums_said() {
            return None;
        }
        let p = self.ctx.callee_proto(c)?;
        let t = p.params.get(i)?.ty.text.trim().trim_start_matches("const ").trim().to_string();
        self.enumerator_in(&t, v, w)
    }

    /// A number returned by a function of an enumeration's type: its
    /// enumerator.
    pub(super) fn enum_returned(&self, e: &Expr) -> Option<String> {
        let Expr::Const(v, w) = bare(e) else { return None };
        if !self.enums_said() {
            return None;
        }
        let t = self.f.proto.as_ref()?.ret.text.trim();
        self.enumerator_in(t, *v, *w)
    }
}
