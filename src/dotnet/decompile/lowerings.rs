//! C# compiler lowering recovery passes:
//! - `using` statements
//! - `lock` statements
//! - `foreach` loops
//! - `switch` on `string` (linear chains and Roslyn `ComputeStringHash` switches)
//! - `string.Concat` -> `+`
//! - Lambda / closure delegate inlining (`<...>b__*`)
//! - `async`/`await` state machines (`[AsyncStateMachine]`)
//! - Iterator (`yield return` / `yield break`) state machines (`[IteratorStateMachine]`)

use crate::model::Obj;

use super::super::cil::{self, Operand};
use super::super::{Assembly, MethodDef, TBL_TYPE_DEF, TypeDef};
use super::{
    BinOp, DecompiledCs, Expr, InterpPart, Stmt, UnOp, format_method_signature, lift_and_structure,
    render_method,
};

/// Run all statement/expression lowering recovery passes on a method's AST.
pub(crate) fn apply_all(
    obj: &Obj,
    asm: &Assembly,
    _method: &MethodDef,
    stmts: &mut Vec<Stmt>,
    local_names: &[String],
    local_types: &[String],
) {
    recover_in_block(obj, asm, stmts, local_names, local_types, 0);
}

fn recover_in_block(
    obj: &Obj,
    asm: &Assembly,
    stmts: &mut Vec<Stmt>,
    local_names: &[String],
    local_types: &[String],
    lambda_depth: usize,
) {
    // Recurse into child blocks first (bottom-up).
    for s in stmts.iter_mut() {
        match s {
            Stmt::If {
                then_body,
                else_body,
                ..
            } => {
                recover_in_block(obj, asm, then_body, local_names, local_types, lambda_depth);
                recover_in_block(obj, asm, else_body, local_names, local_types, lambda_depth);
            }
            Stmt::While { body, .. }
            | Stmt::DoWhile { body, .. }
            | Stmt::For { body, .. }
            | Stmt::ForEach { body, .. }
            | Stmt::Using { body, .. }
            | Stmt::Lock { body, .. } => {
                recover_in_block(obj, asm, body, local_names, local_types, lambda_depth);
            }
            Stmt::Switch { cases, default, .. } => {
                for (_, b) in cases {
                    recover_in_block(obj, asm, b, local_names, local_types, lambda_depth);
                }
                recover_in_block(obj, asm, default, local_names, local_types, lambda_depth);
            }
            Stmt::Try {
                body,
                catches,
                finally_body,
                fault_body,
                ..
            } => {
                recover_in_block(obj, asm, body, local_names, local_types, lambda_depth);
                for (_, _, _, b) in catches {
                    recover_in_block(obj, asm, b, local_names, local_types, lambda_depth);
                }
                recover_in_block(
                    obj,
                    asm,
                    finally_body,
                    local_names,
                    local_types,
                    lambda_depth,
                );
                recover_in_block(obj, asm, fault_body, local_names, local_types, lambda_depth);
            }
            _ => {}
        }
        // Rewrite expressions inside each statement (string.Concat, string.Format, null ops, lambdas).
        rewrite_stmt_exprs(obj, asm, s, lambda_depth);
    }

    recover_lock(stmts);
    recover_foreach(stmts, local_names, local_types);
    recover_using(stmts, local_names, local_types);
    recover_array_initializers(obj, asm, stmts);
    recover_object_and_collection_initializers(stmts);
    recover_interpolated_string_handler(stmts);
    recover_null_ops_and_is_pattern(stmts);
    recover_string_switch(stmts);
}

// ---------------------------------------------------------------------------
// `lock (obj) { ... }`
// ---------------------------------------------------------------------------

fn recover_lock(stmts: &mut Vec<Stmt>) {
    // Pattern 1 (modern C#):
    //   [obj_tmp = expr;]
    //   taken = false;
    //   try { Monitor.Enter(obj, ref taken); <body...> }
    //   finally { if (taken) Monitor.Exit(obj); }
    let mut i = 0;
    while i + 1 < stmts.len() {
        let taken_var = match &stmts[i] {
            Stmt::Assign {
                lhs: Expr::Local(_, name),
                rhs: Expr::Bool(false) | Expr::Int(0),
                ..
            } => Some(name.clone()),
            _ => None,
        };
        if let Some(ref taken) = taken_var
            && let Stmt::Try {
                body,
                catches,
                finally_body,
                offset,
                ..
            } = &stmts[i + 1]
            && catches.is_empty()
            && is_monitor_exit_finally(finally_body, taken)
            && let Some((enter_idx, lock_obj)) = find_monitor_enter(body, taken)
        {
            let mut inner_body = body[enter_idx + 1..].to_vec();
            // Resolve temp copies inside `body[..enter_idx]` back to original lock object expression.
            let mut final_obj = lock_obj;
            for pre in body[..enter_idx].iter().rev() {
                if let Stmt::Assign { lhs, rhs, .. } = pre
                    && *lhs == final_obj
                {
                    final_obj = rhs.clone();
                }
            }
            let mut remove_prev = false;
            if i > 0
                && let Stmt::Assign { lhs, rhs, .. } = &stmts[i - 1]
                && *lhs == final_obj
            {
                final_obj = rhs.clone();
                remove_prev = true;
            }
            let off = *offset;
            stmts.remove(i + 1);
            stmts[i] = Stmt::Lock {
                obj: final_obj,
                body: std::mem::take(&mut inner_body),
                offset: off,
            };
            if remove_prev {
                stmts.remove(i - 1);
                continue;
            }
        }
        i += 1;
    }
}

fn find_monitor_enter(body: &[Stmt], taken: &str) -> Option<(usize, Expr)> {
    for (idx, stmt) in body.iter().take(4).enumerate() {
        if let Stmt::Expr {
            expr:
                Expr::Call {
                    owner, name, args, ..
                },
            ..
        } = stmt
            && (owner == "Monitor" || owner.ends_with(".Monitor"))
            && name == "Enter"
            && args.len() == 2
            && matches!(&args[1], Expr::Ref(inner) if matches!(inner.as_ref(), Expr::Local(_, n) if n == taken))
        {
            return Some((idx, args[0].clone()));
        }
    }
    None
}

fn is_monitor_exit_finally(finally_body: &[Stmt], taken: &str) -> bool {
    if finally_body.len() != 1 {
        return false;
    }
    if let Stmt::If {
        cond: Expr::Local(_, n),
        then_body,
        else_body,
        ..
    } = &finally_body[0]
        && n == taken
        && else_body.is_empty()
        && then_body.len() == 1
        && let Stmt::Expr {
            expr: Expr::Call { owner, name, .. },
            ..
        } = &then_body[0]
    {
        return (owner == "Monitor" || owner.ends_with(".Monitor")) && name == "Exit";
    }
    false
}

// ---------------------------------------------------------------------------
// `foreach (var x in coll) { ... }`
// ---------------------------------------------------------------------------

fn recover_foreach(stmts: &mut Vec<Stmt>, local_names: &[String], local_types: &[String]) {
    let mut i = 0;
    while i + 1 < stmts.len() {
        // Match `e = coll.GetEnumerator();`
        let enum_match = match &stmts[i] {
            Stmt::Assign {
                lhs: Expr::Local(_, ename),
                rhs:
                    Expr::Call {
                        target: Some(coll),
                        name,
                        args,
                        ..
                    },
                offset,
            } if name == "GetEnumerator" && args.is_empty() => {
                Some((ename.clone(), (**coll).clone(), *offset))
            }
            _ => None,
        };
        if let Some((ename, coll, off)) = enum_match {
            // Case A: `try { while (e.MoveNext()) { var item = e.Current; ... } } finally { ... Dispose(); }`
            let try_match = match &stmts[i + 1] {
                Stmt::Try {
                    body,
                    catches,
                    finally_body,
                    ..
                } if catches.is_empty()
                    && body.len() == 1
                    && is_dispose_finally(finally_body, &ename) =>
                {
                    extract_movenext_loop(&body[0], &ename, local_names, local_types)
                }
                _ => None,
            };
            if let Some((var_ty, var_name, loop_body)) = try_match {
                stmts.remove(i + 1);
                stmts[i] = Stmt::ForEach {
                    var_ty,
                    var_name,
                    iterable: coll,
                    body: loop_body,
                    offset: off,
                };
                continue;
            }
            // Case B: `while (e.MoveNext()) { var item = e.Current; ... }` (no try/finally)
            if let Some((var_ty, var_name, loop_body)) =
                extract_movenext_loop(&stmts[i + 1], &ename, local_names, local_types)
            {
                stmts.remove(i + 1);
                stmts[i] = Stmt::ForEach {
                    var_ty,
                    var_name,
                    iterable: coll,
                    body: loop_body,
                    offset: off,
                };
                continue;
            }
        }
        i += 1;
    }
}

fn extract_movenext_loop(
    stmt: &Stmt,
    ename: &str,
    local_names: &[String],
    local_types: &[String],
) -> Option<(String, String, Vec<Stmt>)> {
    let Stmt::While { cond, body, .. } = stmt else {
        return None;
    };
    let is_movenext = matches!(
        cond,
        Expr::Call { target: Some(t), name, args, .. }
            if name == "MoveNext" && args.is_empty()
                && matches!(t.as_ref(), Expr::Local(_, n) if n == ename)
    );
    if !is_movenext {
        return None;
    }
    if let Some(Stmt::Assign {
        lhs: Expr::Local(_, vname),
        rhs: Expr::Field(obj, fname),
        ..
    }) = body.first()
        && fname == "Current"
        && matches!(obj.as_ref(), Expr::Local(_, n) if n == ename)
    {
        let ty = local_names
            .iter()
            .position(|n| n == vname)
            .and_then(|idx| local_types.get(idx))
            .cloned()
            .unwrap_or_else(|| "var".into());
        return Some((ty, vname.clone(), body[1..].to_vec()));
    }
    Some(("var".into(), "item".into(), body.clone()))
}

// ---------------------------------------------------------------------------
// `using (var r = expr) { ... }`
// ---------------------------------------------------------------------------

fn recover_using(stmts: &mut Vec<Stmt>, local_names: &[String], local_types: &[String]) {
    let mut i = 0;
    while i + 1 < stmts.len() {
        if let Stmt::Assign {
            lhs: Expr::Local(_, rname),
            rhs,
            offset,
        } = &stmts[i]
            && let Stmt::Try {
                body,
                catches,
                finally_body,
                ..
            } = &stmts[i + 1]
            && catches.is_empty()
            && is_dispose_finally(finally_body, rname)
        {
            let rname = rname.clone();
            let resource = rhs.clone();
            let off = *offset;
            let inner = body.clone();
            let ty = local_names
                .iter()
                .position(|n| n == &rname)
                .and_then(|idx| local_types.get(idx))
                .cloned()
                .unwrap_or_else(|| "var".into());
            stmts.remove(i + 1);
            stmts[i] = Stmt::Using {
                var_decl: Some((ty, rname)),
                resource,
                body: inner,
                offset: off,
            };
            continue;
        }
        i += 1;
    }
}

fn is_dispose_finally(finally_body: &[Stmt], var_name: &str) -> bool {
    if finally_body.is_empty() || finally_body.len() > 2 {
        return false;
    }
    let check_call = |s: &Stmt| -> bool {
        matches!(
            s,
            Stmt::Expr {
                expr: Expr::Call { target: Some(t), name, args, .. }
                    | Expr::NullCondCall { target: t, name, args, .. },
                ..
            } if name == "Dispose" && args.is_empty() && expr_mentions_local(t, var_name)
        )
    };
    if finally_body.len() == 1 {
        if check_call(&finally_body[0]) {
            return true;
        }
        if let Stmt::If {
            then_body,
            else_body,
            ..
        } = &finally_body[0]
            && else_body.is_empty()
            && then_body.len() == 1
            && check_call(&then_body[0])
        {
            return true;
        }
    }
    // `var d = r as IDisposable; if (d != null) d.Dispose();`
    if finally_body.len() == 2
        && let Stmt::Assign {
            lhs: Expr::Local(_, dname),
            rhs: Expr::As(inner, ty),
            ..
        } = &finally_body[0]
        && ty.ends_with("IDisposable")
        && expr_mentions_local(inner, var_name)
    {
        return is_dispose_finally(&finally_body[1..], dname);
    }
    false
}

fn expr_mentions_local(e: &Expr, name: &str) -> bool {
    match e {
        Expr::Local(_, n) => n == name,
        Expr::Cast(_, inner) | Expr::As(inner, _) | Expr::Ref(inner) => {
            expr_mentions_local(inner, name)
        }
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// `switch` on `string` (linear `if/else if` chain & Roslyn `ComputeStringHash`)
// ---------------------------------------------------------------------------

fn recover_string_switch(stmts: &mut Vec<Stmt>) {
    // 1. Roslyn `ComputeStringHash` pattern:
    //    h = ComputeStringHash(s); switch (h) { case ...: if (s == "foo") { ... } ... }
    let mut i = 0;
    while i + 1 < stmts.len() {
        let hash_match = match &stmts[i] {
            Stmt::Assign {
                lhs: Expr::Local(_, hname),
                rhs: Expr::Call { name, args, .. },
                ..
            } if name == "ComputeStringHash" && args.len() == 1 => {
                Some((hname.clone(), args[0].clone()))
            }
            _ => None,
        };
        if let Some((hname, str_expr)) = hash_match
            && let Stmt::Switch {
                expr: Expr::Local(_, sw_var),
                cases,
                default,
                offset,
            } = &stmts[i + 1]
            && sw_var == &hname
        {
            let mut str_cases: Vec<(Vec<String>, Vec<Stmt>)> = Vec::new();
            let mut ok = !cases.is_empty();
            for (_, cbody) in cases {
                if !collect_string_if_cases(cbody, &str_expr, &mut str_cases) {
                    ok = false;
                    break;
                }
            }
            if ok && !str_cases.is_empty() {
                let def = default.clone();
                let off = *offset;
                stmts.remove(i + 1);
                stmts[i] = Stmt::Switch {
                    expr: str_expr,
                    cases: str_cases,
                    default: def,
                    offset: off,
                };
                continue;
            }
        }
        i += 1;
    }

    // 2. Linear `if (s == "a") ... else if (s == "b") ... else if (s == "c") ...` (3+ arms)
    for s in stmts.iter_mut() {
        if let Some(sw) = try_linear_string_switch(s) {
            *s = sw;
        }
    }
}

fn collect_string_if_cases(
    body: &[Stmt],
    target: &Expr,
    out: &mut Vec<(Vec<String>, Vec<Stmt>)>,
) -> bool {
    if body.len() == 1
        && let Stmt::If {
            cond: Expr::Binary(BinOp::Eq, a, b),
            then_body,
            else_body,
            ..
        } = &body[0]
    {
        let lit = if a.as_ref() == target {
            if let Expr::Str(s) = b.as_ref() {
                Some(s.clone())
            } else {
                None
            }
        } else if b.as_ref() == target {
            if let Expr::Str(s) = a.as_ref() {
                Some(s.clone())
            } else {
                None
            }
        } else {
            None
        };
        if let Some(s) = lit {
            out.push((vec![format!("{s:?}")], then_body.clone()));
            if !else_body.is_empty() {
                return collect_string_if_cases(else_body, target, out);
            }
            return true;
        }
    }
    false
}

fn try_linear_string_switch(stmt: &Stmt) -> Option<Stmt> {
    let Stmt::If {
        cond: Expr::Binary(BinOp::Eq, a, b),
        offset,
        ..
    } = stmt
    else {
        return None;
    };
    let target = if matches!(b.as_ref(), Expr::Str(_)) {
        a.as_ref().clone()
    } else if matches!(a.as_ref(), Expr::Str(_)) {
        b.as_ref().clone()
    } else {
        return None;
    };

    let mut cases = Vec::new();
    let mut default = Vec::new();
    let mut cur = Some(stmt);
    while let Some(Stmt::If {
        cond: Expr::Binary(BinOp::Eq, la, lb),
        then_body,
        else_body,
        ..
    }) = cur
    {
        let lit = if la.as_ref() == &target {
            if let Expr::Str(s) = lb.as_ref() {
                Some(s.clone())
            } else {
                None
            }
        } else if lb.as_ref() == &target {
            if let Expr::Str(s) = la.as_ref() {
                Some(s.clone())
            } else {
                None
            }
        } else {
            None
        };
        let s = lit?;
        cases.push((vec![format!("{s:?}")], then_body.clone()));
        if else_body.len() == 1 && matches!(else_body[0], Stmt::If { .. }) {
            cur = Some(&else_body[0]);
        } else {
            default = else_body.clone();
            cur = None;
        }
    }
    if cases.len() >= 3 {
        Some(Stmt::Switch {
            expr: target,
            cases,
            default,
            offset: *offset,
        })
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Expression rewrites: `string.Concat`, lambda delegate inlining
// ---------------------------------------------------------------------------

fn rewrite_stmt_exprs(obj: &Obj, asm: &Assembly, s: &mut Stmt, depth: usize) {
    match s {
        Stmt::Assign { lhs, rhs, .. } => {
            rewrite_expr(obj, asm, lhs, depth);
            rewrite_expr(obj, asm, rhs, depth);
        }
        Stmt::Expr { expr, .. } | Stmt::YieldReturn { val: expr, .. } => {
            rewrite_expr(obj, asm, expr, depth);
        }
        Stmt::Return { val: Some(e), .. } | Stmt::Throw { val: Some(e), .. } => {
            rewrite_expr(obj, asm, e, depth);
        }
        Stmt::If { cond, .. } | Stmt::While { cond, .. } | Stmt::DoWhile { cond, .. } => {
            rewrite_expr(obj, asm, cond, depth);
        }
        Stmt::For {
            init, cond, step, ..
        } => {
            if let Some(i) = init {
                rewrite_stmt_exprs(obj, asm, i, depth);
            }
            rewrite_expr(obj, asm, cond, depth);
            if let Some(st) = step {
                rewrite_stmt_exprs(obj, asm, st, depth);
            }
        }
        Stmt::ForEach { iterable, .. } => rewrite_expr(obj, asm, iterable, depth),
        Stmt::Using { resource, .. } => rewrite_expr(obj, asm, resource, depth),
        Stmt::Lock { obj: lo, .. } => rewrite_expr(obj, asm, lo, depth),
        Stmt::Switch { expr, .. } => rewrite_expr(obj, asm, expr, depth),
        _ => {}
    }
}

fn rewrite_expr(obj: &Obj, asm: &Assembly, e: &mut Expr, depth: usize) {
    // Recurse into sub-expressions first.
    match e {
        Expr::Ref(x) | Expr::Deref(x) | Expr::Field(x, _) | Expr::ArrayLen(x)
        | Expr::Unary(_, x) | Expr::Cast(_, x) | Expr::As(x, _) | Expr::Is(x, _)
        | Expr::NewArr { len: x, .. } | Expr::Await(x) => rewrite_expr(obj, asm, x, depth),
        Expr::Index(a, b) | Expr::Binary(_, a, b) => {
            rewrite_expr(obj, asm, a, depth);
            rewrite_expr(obj, asm, b, depth);
        }
        Expr::Ternary(c, a, b) => {
            rewrite_expr(obj, asm, c, depth);
            rewrite_expr(obj, asm, a, depth);
            rewrite_expr(obj, asm, b, depth);
        }
        Expr::Call { target, args, .. } => {
            if let Some(t) = target {
                rewrite_expr(obj, asm, t, depth);
            }
            for a in args {
                rewrite_expr(obj, asm, a, depth);
            }
        }
        Expr::NewObj { args, .. } => {
            for a in args {
                rewrite_expr(obj, asm, a, depth);
            }
        }
        _ => {}
    }

    // 1. `string.Concat(a, b, c)` -> `a + b + c`
    if let Expr::Call {
        owner,
        name,
        args,
        is_static: true,
        ..
    } = e
        && (owner == "string" || owner == "String")
        && name == "Concat"
        && args.len() >= 2
    {
        let mut iter = args.drain(..);
        let mut acc = iter.next().unwrap();
        for next in iter {
            acc = Expr::Binary(BinOp::Add, Box::new(acc), Box::new(next));
        }
        *e = acc;
        return;
    }

    // 1b. `string.Format("a={0}, b={1}", x, y)` -> `$"a={x}, b={y}"`
    if let Expr::Call {
        owner,
        name,
        args,
        is_static: true,
        ..
    } = e
        && (owner == "string" || owner == "String")
        && name == "Format"
        && args.len() >= 2
        && let Expr::Str(fmt) = &args[0]
        && let Some(parts) = parse_format_to_interp(fmt, &args[1..])
    {
        *e = Expr::Interpolated(parts);
        return;
    }

    // 1c. `a != null ? a : b` -> `a ?? b`, `a == null ? b : a` -> `a ?? b`,
    //     `a != null ? a.Prop : null` -> `a?.Prop`
    if let Expr::Ternary(cond, t_expr, f_expr) = e {
        if let Expr::Binary(BinOp::Ne, a, b) = cond.as_ref()
            && matches!(b.as_ref(), Expr::Null)
        {
            if t_expr == a {
                *e = Expr::Binary(BinOp::Coalesce, a.clone(), f_expr.clone());
                return;
            }
            if matches!(f_expr.as_ref(), Expr::Null)
                && let Expr::Field(obj, prop) = t_expr.as_ref()
                && obj == a
            {
                *e = Expr::NullCond(a.clone(), prop.clone());
                return;
            }
        }
        if let Expr::Binary(BinOp::Eq, a, b) = cond.as_ref()
            && matches!(b.as_ref(), Expr::Null)
            && f_expr == a
        {
            *e = Expr::Binary(BinOp::Coalesce, a.clone(), t_expr.clone());
            return;
        }
    }

    // 2. Inline compiler-generated lambda delegate (`<Method>b__*`)
    if depth < 2
        && let Expr::Delegate {
            method_tok,
            method_name,
            ..
        } = e
        && method_name.contains(">b__")
        && let Some(lm) = asm.method_by_tok(*method_tok)
        && let Some(lbody) = cil::parse_method_body(obj, asm, lm)
    {
        let owner_gen = asm.generic_param_names(lm.owner_type);
        let method_gen = asm.generic_param_names(lm.token);
        let (mut lstmts, lnames, ltypes) =
            lift_and_structure(obj, asm, lm, &lbody, &owner_gen, &method_gen);
        recover_in_block(obj, asm, &mut lstmts, &lnames, &ltypes, depth + 1);
        // Strip `this.` prefix from display-class captured field accesses inside lambda
        strip_display_this(&mut lstmts);

        let pnames = asm.method_param_names(lm);
        let params: Vec<String> = (0..lm.signature.params.len())
            .map(|i| {
                pnames
                    .get(&(i as u16 + 1))
                    .cloned()
                    .unwrap_or_else(|| format!("x{i}"))
            })
            .collect();
        let single_expr = if lstmts.len() == 1 {
            match &lstmts[0] {
                Stmt::Return { val: Some(v), .. } => Some(Box::new(v.clone())),
                Stmt::Expr { expr, .. } => Some(Box::new(expr.clone())),
                _ => None,
            }
        } else {
            None
        };
        *e = Expr::Lambda {
            params,
            body: lstmts,
            expr: single_expr,
        };
    }
}

fn strip_display_this(stmts: &mut [Stmt]) {
    for s in stmts.iter_mut() {
        match s {
            Stmt::Assign { lhs, rhs, .. } => {
                strip_display_this_expr(lhs);
                strip_display_this_expr(rhs);
            }
            Stmt::Expr { expr, .. } | Stmt::YieldReturn { val: expr, .. } => {
                strip_display_this_expr(expr);
            }
            Stmt::Return { val: Some(e), .. } | Stmt::Throw { val: Some(e), .. } => {
                strip_display_this_expr(e);
            }
            _ => {}
        }
    }
}

fn strip_display_this_expr(e: &mut Expr) {
    if let Expr::Field(obj, fname) = e
        && matches!(obj.as_ref(), Expr::This)
    {
        if fname == "<>4__this" {
            *e = Expr::This;
        } else {
            *e = Expr::Temp(clean_compiler_field_name(fname));
        }
        return;
    }
    match e {
        Expr::Ref(x) | Expr::Deref(x) | Expr::Field(x, _) | Expr::ArrayLen(x)
        | Expr::Unary(_, x) | Expr::Cast(_, x) | Expr::As(x, _) | Expr::Is(x, _)
        | Expr::NewArr { len: x, .. } | Expr::Await(x) => strip_display_this_expr(x),
        Expr::Index(a, b) | Expr::Binary(_, a, b) => {
            strip_display_this_expr(a);
            strip_display_this_expr(b);
        }
        Expr::Ternary(c, a, b) => {
            strip_display_this_expr(c);
            strip_display_this_expr(a);
            strip_display_this_expr(b);
        }
        Expr::Call { target, args, .. } => {
            if let Some(t) = target {
                strip_display_this_expr(t);
            }
            for a in args {
                strip_display_this_expr(a);
            }
        }
        Expr::NewObj { args, .. } => {
            for a in args {
                strip_display_this_expr(a);
            }
        }
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// `async`/`await` & Iterator (`yield return`) state machine recovery
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum SmKind {
    Async,
    Iterator,
}

pub(crate) fn try_decompile_state_machine(
    obj: &Obj,
    asm: &Assembly,
    method: &MethodDef,
    qualify_name: bool,
) -> Option<DecompiledCs> {
    let mut sm_kind: Option<SmKind> = None;
    for (attr_name, _) in asm.custom_attr_names(method.token) {
        if attr_name.ends_with("AsyncStateMachineAttribute") {
            sm_kind = Some(SmKind::Async);
            break;
        }
        if attr_name.ends_with("IteratorStateMachineAttribute") {
            sm_kind = Some(SmKind::Iterator);
            break;
        }
    }
    let sm_td = find_state_machine_type(obj, asm, method)?;
    // C# 5 `csc.exe` omits `[IteratorStateMachineAttribute]`, so infer Iterator
    // when the nested `<Name>d__*` state machine has a `<>2__current` field.
    let kind = match sm_kind {
        Some(k) => k,
        None => {
            let fs = sm_td.field_start.saturating_sub(1) as usize;
            let fe = sm_td.field_end.saturating_sub(1).min(asm.fields.len() as u32) as usize;
            let has_current = asm
                .fields
                .get(fs..fe)
                .into_iter()
                .flatten()
                .any(|f| f.name == "<>2__current");
            if has_current {
                SmKind::Iterator
            } else {
                return None;
            }
        }
    };
    let move_next = find_move_next(asm, sm_td)?;
    let body = cil::parse_method_body(obj, asm, move_next)?;

    let owner_gen = asm.generic_param_names(method.owner_type);
    let method_gen = asm.generic_param_names(method.token);
    let (mut stmts, local_names, local_types) =
        lift_and_structure(obj, asm, move_next, &body, &owner_gen, &method_gen);
    apply_all(obj, asm, move_next, &mut stmts, &local_names, &local_types);

    // Clean up compiler-generated state-machine fields (`<>4__this` -> `this`, `<x>5__2` -> `x`).
    rewrite_sm_fields(&mut stmts);

    match kind {
        SmKind::Async => {
            transform_async_stmts(&mut stmts);
            let sig_header =
                format_method_signature(asm, method, &owner_gen, &method_gen, true, qualify_name);
            Some(render_method(
                &sig_header,
                &stmts,
                &local_names,
                &local_types,
                body.code_va,
            ))
        }
        SmKind::Iterator => {
            transform_iterator_stmts(&mut stmts);
            let sig_header =
                format_method_signature(asm, method, &owner_gen, &method_gen, false, qualify_name);
            Some(render_method(
                &sig_header,
                &stmts,
                &local_names,
                &local_types,
                body.code_va,
            ))
        }
    }
}

fn find_state_machine_type<'a>(
    obj: &Obj,
    asm: &'a Assembly,
    method: &MethodDef,
) -> Option<&'a TypeDef> {
    // 1. Look for `newobj`/`initobj` of a nested TypeDef in the stub body.
    if let Some(stub) = cil::parse_method_body(obj, asm, method) {
        for ins in &stub.instrs {
            if let Operand::Token(tok) = ins.operand {
                let td_tok = match tok.table() {
                    TBL_TYPE_DEF => Some(tok),
                    super::super::TBL_METHOD_DEF => asm.method_by_tok(tok).map(|m| m.owner_type),
                    _ => None,
                };
                if let Some(t) = td_tok
                    && let Some(td) = asm.type_def(t)
                    && td.name.contains(">d__")
                {
                    return Some(td);
                }
            }
        }
    }
    // 2. Fallback: search nested types of `method.owner_type` named `<method.name>d__*`.
    let prefix = format!("<{}>d__", method.name);
    asm.type_defs.iter().find(|td| {
        asm.nested_enclosing.get(&td.token) == Some(&method.owner_type)
            && td.name.starts_with(&prefix)
    })
}

fn find_move_next<'a>(asm: &'a Assembly, sm_td: &TypeDef) -> Option<&'a MethodDef> {
    let ms = sm_td.method_start.saturating_sub(1) as usize;
    let me = sm_td.method_end.saturating_sub(1).min(asm.methods.len() as u32) as usize;
    asm.methods
        .get(ms..me)?
        .iter()
        .find(|m| m.name == "MoveNext" || m.name.ends_with(".MoveNext"))
}

fn clean_compiler_field_name(name: &str) -> String {
    if name == "<>4__this" {
        return "this".into();
    }
    // `<foo>5__2` or `<foo>k__BackingField` -> `foo`
    if let Some(rest) = name.strip_prefix('<')
        && let Some(end) = rest.find('>')
        && end > 0
    {
        return rest[..end].to_string();
    }
    name.to_string()
}

fn rewrite_sm_fields(stmts: &mut [Stmt]) {
    for s in stmts.iter_mut() {
        match s {
            Stmt::Assign { lhs, rhs, .. } => {
                rewrite_sm_expr(lhs);
                rewrite_sm_expr(rhs);
            }
            Stmt::Expr { expr, .. } | Stmt::YieldReturn { val: expr, .. } => {
                rewrite_sm_expr(expr);
            }
            Stmt::Return { val: Some(e), .. } | Stmt::Throw { val: Some(e), .. } => {
                rewrite_sm_expr(e);
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                rewrite_sm_expr(cond);
                rewrite_sm_fields(then_body);
                rewrite_sm_fields(else_body);
            }
            Stmt::While { cond, body, .. } | Stmt::DoWhile { body, cond, .. } => {
                rewrite_sm_expr(cond);
                rewrite_sm_fields(body);
            }
            Stmt::For {
                init,
                cond,
                step,
                body,
                ..
            } => {
                if let Some(i) = init {
                    rewrite_sm_fields(std::slice::from_mut(i.as_mut()));
                }
                rewrite_sm_expr(cond);
                if let Some(st) = step {
                    rewrite_sm_fields(std::slice::from_mut(st.as_mut()));
                }
                rewrite_sm_fields(body);
            }
            Stmt::ForEach { iterable, body, .. } => {
                rewrite_sm_expr(iterable);
                rewrite_sm_fields(body);
            }
            Stmt::Using { resource, body, .. } => {
                rewrite_sm_expr(resource);
                rewrite_sm_fields(body);
            }
            Stmt::Lock { obj, body, .. } => {
                rewrite_sm_expr(obj);
                rewrite_sm_fields(body);
            }
            Stmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                rewrite_sm_expr(expr);
                for (_, b) in cases {
                    rewrite_sm_fields(b);
                }
                rewrite_sm_fields(default);
            }
            Stmt::Try {
                body,
                catches,
                finally_body,
                fault_body,
                ..
            } => {
                rewrite_sm_fields(body);
                for (_, _, _, b) in catches {
                    rewrite_sm_fields(b);
                }
                rewrite_sm_fields(finally_body);
                rewrite_sm_fields(fault_body);
            }
            _ => {}
        }
    }
}

fn rewrite_sm_expr(e: &mut Expr) {
    if let Expr::Field(obj, fname) = e
        && matches!(obj.as_ref(), Expr::This)
        && !fname.starts_with("<>1__")
        && !fname.starts_with("<>2__")
        && !fname.starts_with("<>t__")
        && !fname.starts_with("<>u__")
    {
        if fname == "<>4__this" {
            *e = Expr::This;
        } else {
            *e = Expr::Temp(clean_compiler_field_name(fname));
        }
        return;
    }
    match e {
        Expr::Ref(x) | Expr::Deref(x) | Expr::Field(x, _) | Expr::ArrayLen(x)
        | Expr::Unary(_, x) | Expr::Cast(_, x) | Expr::As(x, _) | Expr::Is(x, _)
        | Expr::NewArr { len: x, .. } | Expr::Await(x) => rewrite_sm_expr(x),
        Expr::Index(a, b) | Expr::Binary(_, a, b) => {
            rewrite_sm_expr(a);
            rewrite_sm_expr(b);
        }
        Expr::Ternary(c, a, b) => {
            rewrite_sm_expr(c);
            rewrite_sm_expr(a);
            rewrite_sm_expr(b);
        }
        Expr::Call { target, args, .. } => {
            if let Some(t) = target {
                rewrite_sm_expr(t);
            }
            for a in args {
                rewrite_sm_expr(a);
            }
        }
        Expr::NewObj { args, .. } => {
            for a in args {
                rewrite_sm_expr(a);
            }
        }
        _ => {}
    }
}

fn transform_async_stmts(stmts: &mut Vec<Stmt>) {
    // 1. Unwrap outer `try { ... } catch (Exception ex) { <>1__state = -2; <>t__builder.SetException(ex); return; }`
    let mut unwrapped = None;
    for s in stmts.iter() {
        if let Stmt::Try {
            body, catches, ..
        } = s
            && catches.len() == 1
            && catches[0].3.iter().any(|cs| {
                matches!(
                    cs,
                    Stmt::Expr {
                        expr: Expr::Call { name, .. },
                        ..
                    } if name == "SetException"
                )
            })
        {
            unwrapped = Some(body.clone());
            break;
        }
    }
    if let Some(mut inner) = unwrapped {
        // Also keep trailing `SetResult(val)` -> `return val;` if it followed the `try`.
        for s in stmts.iter() {
            if let Stmt::Expr {
                expr: Expr::Call { name, args, .. },
                offset,
            } = s
                && name == "SetResult"
            {
                inner.push(Stmt::Return {
                    val: args.first().cloned(),
                    offset: *offset,
                });
            }
        }
        *stmts = inner;
    }

    // 2. Flatten state-dispatch `if (v3 == 0) { ... <>u__... } else { <start_body> }`
    //    AND `switch (state) { case 0: ... case 1: ... default: <start_body> }`
    let mut flattened = Vec::new();
    for s in stmts.drain(..) {
        if let Stmt::If {
            then_body,
            else_body,
            ..
        } = &s
            && !else_body.is_empty()
            && then_body.iter().any(|ts| {
                matches!(
                    ts,
                    Stmt::Assign {
                        lhs: Expr::Field(_, f),
                        ..
                    } if f.starts_with("<>1__") || f.starts_with("<>u__")
                )
            })
        {
            flattened.extend(else_body.clone());
        } else if let Stmt::Switch {
            cases, default, ..
        } = &s
            && cases.iter().any(|(_, cb)| {
                cb.iter().any(|cs| {
                    matches!(
                        cs,
                        Stmt::Assign {
                            lhs: Expr::Field(_, f),
                            ..
                        } if f.starts_with("<>1__") || f.starts_with("<>u__")
                    )
                })
            })
        {
            // Keep default (initial entry) plus any user statements after state-resume blocks.
            flattened.extend(default.clone());
            for (_, cb) in cases {
                for cs in cb {
                    if !matches!(
                        cs,
                        Stmt::Assign {
                            lhs: Expr::Field(_, f),
                            ..
                        } if f.starts_with("<>1__") || f.starts_with("<>u__")
                    ) && !matches!(cs, Stmt::Break { .. })
                    {
                        flattened.push(cs.clone());
                    }
                }
            }
        } else {
            flattened.push(s);
        }
    }

    // 3. Replace `awaiter = expr.GetAwaiter(); ... awaiter.GetResult()` with `await expr`
    //    and drop state-machine bookkeeping (`<>1__state = ...`, `AwaitUnsafeOnCompleted`, `<>u__1 = default`).
    let mut awaiter_expr: std::collections::HashMap<String, Expr> =
        std::collections::HashMap::new();
    let mut out = Vec::new();
    for mut s in flattened {
        match &s {
            // `awaiter = expr.GetAwaiter();`
            Stmt::Assign {
                lhs: Expr::Local(_, aname),
                rhs:
                    Expr::Call {
                        target: Some(awaited),
                        name,
                        args,
                        ..
                    },
                ..
            } if name == "GetAwaiter" && args.is_empty() => {
                awaiter_expr.insert(aname.clone(), (**awaited).clone());
                continue;
            }
            // Drop `v = this.<>1__state;`, `v0 = true;`, `awaiter = default(TaskAwaiter);`
            Stmt::Assign {
                rhs: Expr::Field(_, fname),
                ..
            } if fname == "<>1__state" => continue,
            Stmt::Assign {
                lhs: Expr::Local(_, aname),
                rhs: Expr::Default(_),
                ..
            } if awaiter_expr.contains_key(aname) => continue,
            Stmt::Assign {
                rhs: Expr::Bool(true),
                ..
            } if out.is_empty() => continue,
            // Drop `<>1__state = ...`, `<>u__* = ...`
            Stmt::Assign {
                lhs: Expr::Field(_, fname),
                ..
            } if fname.starts_with("<>1__") || fname.starts_with("<>u__") => continue,
            // Drop `if (!awaiter.IsCompleted) { ... AwaitUnsafeOnCompleted ... }`
            Stmt::If { cond, .. } if expr_mentions_call(cond, "IsCompleted") => continue,
            // `builder.SetResult(val)` -> `return val;`
            Stmt::Expr {
                expr: Expr::Call { name, args, .. },
                offset,
            } if name == "SetResult" => {
                out.push(Stmt::Return {
                    val: args.first().cloned(),
                    offset: *offset,
                });
                continue;
            }
            _ => {}
        }
        replace_get_result(&mut s, &awaiter_expr);
        out.push(s);
    }
    *stmts = out;
}

// ---------------------------------------------------------------------------
// Array initializers (`RuntimeHelpers.InitializeArray` + `arr[i] = val` runs)
// ---------------------------------------------------------------------------

fn recover_array_initializers(obj: &Obj, asm: &Assembly, stmts: &mut Vec<Stmt>) {
    let mut i = 0;
    while i < stmts.len() {
        // Case A: `arr = new T[N]; RuntimeHelpers.InitializeArray(arr, fieldof(tok));`
        if i + 1 < stmts.len()
            && let Stmt::Assign {
                lhs: arr_lhs,
                rhs: Expr::NewArr { elem_ty, len },
                offset,
            } = &stmts[i]
            && let Expr::Int(count) = len.as_ref()
            && *count > 0
            && *count <= 256
            && let Stmt::Expr {
                expr: Expr::Call { name, args, .. },
                ..
            } = &stmts[i + 1]
            && name == "InitializeArray"
            && args.len() == 2
            && &args[0] == arr_lhs
            && let Expr::FieldToken(ftok) = args[1]
            && let Some(&rva) = asm.field_rvas.get(&ftok)
            && let Some(bytes) = asm.rva_slice(obj, rva)
            && let Some(elems) = decode_static_array_elems(elem_ty, *count as usize, bytes)
        {
            let lhs = arr_lhs.clone();
            let elem_ty = elem_ty.clone();
            let off = *offset;
            stmts.remove(i + 1);
            stmts[i] = Stmt::Assign {
                lhs,
                rhs: Expr::ArrayInit { elem_ty, elems },
                offset: off,
            };
            i += 1;
            continue;
        }

        // Case B: `arr = new T[N]; arr[0] = e0; arr[1] = e1; ... arr[N-1] = e_{N-1};`
        if let Stmt::Assign {
            lhs: arr_lhs,
            rhs: Expr::NewArr { elem_ty, len },
            offset,
        } = &stmts[i]
            && let Expr::Int(count) = len.as_ref()
            && *count >= 2
            && *count <= 64
            && i + (*count as usize) < stmts.len()
        {
            let n = *count as usize;
            let mut elems = Vec::with_capacity(n);
            let mut ok = true;
            for k in 0..n {
                if let Stmt::Assign {
                    lhs: Expr::Index(a, idx),
                    rhs,
                    ..
                } = &stmts[i + 1 + k]
                    && a.as_ref() == arr_lhs
                    && matches!(idx.as_ref(), Expr::Int(v) if *v as usize == k)
                {
                    elems.push(rhs.clone());
                } else {
                    ok = false;
                    break;
                }
            }
            if ok {
                let lhs = arr_lhs.clone();
                let elem_ty = elem_ty.clone();
                let off = *offset;
                stmts.drain(i + 1..i + 1 + n);
                stmts[i] = Stmt::Assign {
                    lhs,
                    rhs: Expr::ArrayInit { elem_ty, elems },
                    offset: off,
                };
            }
        }
        i += 1;
    }
}

fn decode_static_array_elems(elem_ty: &str, count: usize, bytes: &[u8]) -> Option<Vec<Expr>> {
    let mut out = Vec::with_capacity(count);
    match elem_ty {
        "int" => {
            if bytes.len() < count * 4 {
                return None;
            }
            for k in 0..count {
                let v = i32::from_le_bytes(bytes[k * 4..k * 4 + 4].try_into().ok()?);
                out.push(Expr::Int(v as i64));
            }
        }
        "uint" => {
            if bytes.len() < count * 4 {
                return None;
            }
            for k in 0..count {
                let v = u32::from_le_bytes(bytes[k * 4..k * 4 + 4].try_into().ok()?);
                out.push(Expr::Int(v as i64));
            }
        }
        "short" => {
            if bytes.len() < count * 2 {
                return None;
            }
            for k in 0..count {
                let v = i16::from_le_bytes(bytes[k * 2..k * 2 + 2].try_into().ok()?);
                out.push(Expr::Int(v as i64));
            }
        }
        "ushort" => {
            if bytes.len() < count * 2 {
                return None;
            }
            for k in 0..count {
                let v = u16::from_le_bytes(bytes[k * 2..k * 2 + 2].try_into().ok()?);
                out.push(Expr::Int(v as i64));
            }
        }
        "byte" => {
            if bytes.len() < count {
                return None;
            }
            for &b in &bytes[..count] {
                out.push(Expr::Int(b as i64));
            }
        }
        "sbyte" => {
            if bytes.len() < count {
                return None;
            }
            for &b in &bytes[..count] {
                out.push(Expr::Int((b as i8) as i64));
            }
        }
        "bool" => {
            if bytes.len() < count {
                return None;
            }
            for &b in &bytes[..count] {
                out.push(Expr::Bool(b != 0));
            }
        }
        "char" => {
            if bytes.len() < count * 2 {
                return None;
            }
            for k in 0..count {
                let v = u16::from_le_bytes(bytes[k * 2..k * 2 + 2].try_into().ok()?);
                out.push(Expr::Char(char::from_u32(v as u32).unwrap_or('?')));
            }
        }
        "long" => {
            if bytes.len() < count * 8 {
                return None;
            }
            for k in 0..count {
                let v = i64::from_le_bytes(bytes[k * 8..k * 8 + 8].try_into().ok()?);
                out.push(Expr::Int(v));
            }
        }
        "float" => {
            if bytes.len() < count * 4 {
                return None;
            }
            for k in 0..count {
                let v = f32::from_le_bytes(bytes[k * 4..k * 4 + 4].try_into().ok()?);
                out.push(Expr::Float(v as f64));
            }
        }
        "double" => {
            if bytes.len() < count * 8 {
                return None;
            }
            for k in 0..count {
                let v = f64::from_le_bytes(bytes[k * 8..k * 8 + 8].try_into().ok()?);
                out.push(Expr::Float(v));
            }
        }
        _ => return None,
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// Object & Collection Initializers
// ---------------------------------------------------------------------------

fn recover_object_and_collection_initializers(stmts: &mut Vec<Stmt>) {
    let mut i = 0;
    while i < stmts.len() {
        let Some((lhs, ty, args, off)) = (match &stmts[i] {
            Stmt::Assign {
                lhs,
                rhs: Expr::NewObj { ty, args },
                offset,
            } if matches!(lhs, Expr::Local(_, _) | Expr::Temp(_)) => {
                Some((lhs.clone(), ty.clone(), args.clone(), *offset))
            }
            _ => None,
        }) else {
            i += 1;
            continue;
        };

        // Try object initializer: consecutive `lhs.Prop = val;`
        let mut inits = Vec::new();
        let mut k = i + 1;
        while k < stmts.len() {
            if let Stmt::Assign {
                lhs: Expr::Field(obj, prop),
                rhs,
                ..
            } = &stmts[k]
                && obj.as_ref() == &lhs
            {
                inits.push((prop.clone(), rhs.clone()));
                k += 1;
            } else {
                break;
            }
        }
        if !inits.is_empty() {
            stmts.drain(i + 1..k);
            stmts[i] = Stmt::Assign {
                lhs,
                rhs: Expr::ObjInit { ty, args, inits },
                offset: off,
            };
            i += 1;
            continue;
        }

        // Try collection initializer: consecutive `lhs.Add(elem);`
        let mut elems = Vec::new();
        let mut k = i + 1;
        while k < stmts.len() {
            if let Stmt::Expr {
                expr:
                    Expr::Call {
                        target: Some(obj),
                        name,
                        args: cargs,
                        ..
                    },
                ..
            } = &stmts[k]
                && obj.as_ref() == &lhs
                && name == "Add"
                && cargs.len() == 1
            {
                elems.push(cargs[0].clone());
                k += 1;
            } else {
                break;
            }
        }
        if elems.len() >= 2 {
            stmts.drain(i + 1..k);
            stmts[i] = Stmt::Assign {
                lhs,
                rhs: Expr::CollInit { ty, args, elems },
                offset: off,
            };
        }
        i += 1;
    }
}

// ---------------------------------------------------------------------------
// String Interpolation (`DefaultInterpolatedStringHandler` & `string.Format`)
// ---------------------------------------------------------------------------

fn recover_interpolated_string_handler(stmts: &mut Vec<Stmt>) {
    let mut i = 0;
    while i < stmts.len() {
        let Some(hname) = (match &stmts[i] {
            Stmt::Assign {
                lhs: Expr::Local(_, n),
                rhs: Expr::NewObj { ty, .. },
                ..
            } if ty.contains("InterpolatedStringHandler") => Some(n.clone()),
            _ => None,
        }) else {
            i += 1;
            continue;
        };

        let mut parts = Vec::new();
        let mut k = i + 1;
        while k < stmts.len() {
            match &stmts[k] {
                Stmt::Expr {
                    expr:
                        Expr::Call {
                            target: Some(t),
                            name,
                            args,
                            ..
                        },
                    ..
                } if matches!(t.as_ref(), Expr::Local(_, n) if n == &hname)
                    && name == "AppendLiteral"
                    && args.len() == 1
                    && let Expr::Str(s) = &args[0] =>
                {
                    parts.push(InterpPart::Literal(s.clone()));
                    k += 1;
                }
                Stmt::Expr {
                    expr:
                        Expr::Call {
                            target: Some(t),
                            name,
                            args,
                            ..
                        },
                    ..
                } if matches!(t.as_ref(), Expr::Local(_, n) if n == &hname)
                    && name == "AppendFormatted"
                    && !args.is_empty() =>
                {
                    parts.push(InterpPart::Expr(args[0].clone()));
                    k += 1;
                }
                _ => break,
            }
        }
        if !parts.is_empty() && k < stmts.len() {
            let replaced = replace_handler_tostring(&mut stmts[k], &hname, &parts);
            if replaced {
                stmts.drain(i..k);
                continue;
            }
        }
        i += 1;
    }
}

fn replace_handler_tostring(stmt: &mut Stmt, hname: &str, parts: &[InterpPart]) -> bool {
    let mut hit = false;
    let mut rw = |e: &mut Expr| {
        if let Expr::Call {
            target: Some(t),
            name,
            args,
            ..
        } = e
            && matches!(t.as_ref(), Expr::Local(_, n) if n == hname)
            && name == "ToStringAndClear"
            && args.is_empty()
        {
            *e = Expr::Interpolated(parts.to_vec());
            hit = true;
        }
    };
    match stmt {
        Stmt::Assign { rhs, .. } => rw(rhs),
        Stmt::Return { val: Some(v), .. } => rw(v),
        Stmt::Expr { expr, .. } => {
            rw(expr);
            if let Expr::Call { args, .. } = expr {
                for a in args {
                    rw(a);
                }
            }
        }
        _ => {}
    }
    hit
}

fn parse_format_to_interp(fmt: &str, args: &[Expr]) -> Option<Vec<InterpPart>> {
    let mut parts = Vec::new();
    let mut lit = String::new();
    let bytes = fmt.as_bytes();
    let mut i = 0;
    let mut used_any = false;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            if bytes.get(i + 1) == Some(&b'{') {
                lit.push('{');
                i += 2;
                continue;
            }
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            if end > start && bytes.get(end) == Some(&b'}') {
                let idx: usize = fmt[start..end].parse().ok()?;
                let arg = args.get(idx)?.clone();
                if !lit.is_empty() {
                    parts.push(InterpPart::Literal(std::mem::take(&mut lit)));
                }
                parts.push(InterpPart::Expr(arg));
                used_any = true;
                i = end + 1;
                continue;
            }
            return None;
        }
        let ch = fmt[i..].chars().next()?;
        lit.push(ch);
        i += ch.len_utf8();
    }
    if !lit.is_empty() {
        parts.push(InterpPart::Literal(lit));
    }
    used_any.then_some(parts)
}

// ---------------------------------------------------------------------------
// Null-coalescing (`??`), Null-conditional (`?.`), and `is Type x` patterns
// ---------------------------------------------------------------------------

fn recover_null_ops_and_is_pattern(stmts: &mut Vec<Stmt>) {
    let mut i = 0;
    while i < stmts.len() {
        // 1. `v = expr as T; if (v != null) { A } else { B }` -> `if (expr is T v) { A } else { B }`
        //    and inverted `v = expr as T; if (v == null) { B } else { A }` -> `if (expr is T v) { A } else { B }`
        if i + 1 < stmts.len()
            && let Stmt::Assign {
                lhs: Expr::Local(_, vname),
                rhs: Expr::As(inner, ty),
                ..
            } = &stmts[i]
            && let Stmt::If {
                cond,
                then_body,
                else_body,
                offset,
            } = &stmts[i + 1]
        {
            let matched = if is_non_null_check(cond, vname) {
                Some((then_body.clone(), else_body.clone()))
            } else if is_null_check(cond, vname) && !else_body.is_empty() {
                Some((else_body.clone(), then_body.clone()))
            } else {
                None
            };
            if let Some((tb, eb)) = matched {
                let pat = Expr::IsPattern(inner.clone(), ty.clone(), vname.clone());
                let off = *offset;
                stmts.remove(i + 1);
                stmts[i] = Stmt::If {
                    cond: pat,
                    then_body: tb,
                    else_body: eb,
                    offset: off,
                };
                i += 1;
                continue;
            }
        }

        // 2. `v = a; if (v == null || a == null) { v = b; }` -> `v = a ?? b;`
        if i + 1 < stmts.len()
            && let Stmt::Assign {
                lhs: v_lhs,
                rhs: a_expr,
                offset,
            } = &stmts[i]
            && matches!(v_lhs, Expr::Local(_, _) | Expr::Temp(_))
            && let Stmt::If {
                cond,
                then_body,
                else_body,
                ..
            } = &stmts[i + 1]
            && else_body.is_empty()
            && then_body.len() == 1
            && (is_null_check_expr(cond, v_lhs) || is_null_check_expr(cond, a_expr))
            && let Stmt::Assign {
                lhs: v2,
                rhs: b_expr,
                ..
            } = &then_body[0]
            && v2 == v_lhs
        {
            let lhs = v_lhs.clone();
            let rhs = Expr::Binary(
                BinOp::Coalesce,
                Box::new(a_expr.clone()),
                Box::new(b_expr.clone()),
            );
            let off = *offset;
            stmts.remove(i + 1);
            stmts[i] = Stmt::Assign {
                lhs,
                rhs,
                offset: off,
            };
            i += 1;
            continue;
        }

        // 3. `if (x != null) { x.Foo(args); }` -> `x?.Foo(args);`
        if let Stmt::If {
            cond,
            then_body,
            else_body,
            offset,
        } = &stmts[i]
            && else_body.is_empty()
            && then_body.len() == 1
            && let Stmt::Expr {
                expr:
                    Expr::Call {
                        target: Some(t),
                        name,
                        generic_args,
                        args,
                        is_static: false,
                        ..
                    },
                ..
            } = &then_body[0]
            && is_non_null_check_expr(cond, t)
        {
            let nc = Expr::NullCondCall {
                target: t.clone(),
                name: name.clone(),
                generic_args: generic_args.clone(),
                args: args.clone(),
            };
            let off = *offset;
            stmts[i] = Stmt::Expr {
                expr: nc,
                offset: off,
            };
        }

        i += 1;
    }
}

fn is_non_null_check(cond: &Expr, vname: &str) -> bool {
    match cond {
        Expr::Local(_, n) if n == vname => true,
        Expr::Binary(BinOp::Ne, a, b) => {
            (matches!(a.as_ref(), Expr::Local(_, n) if n == vname) && matches!(b.as_ref(), Expr::Null))
                || (matches!(b.as_ref(), Expr::Local(_, n) if n == vname)
                    && matches!(a.as_ref(), Expr::Null))
        }
        _ => false,
    }
}

fn is_null_check(cond: &Expr, vname: &str) -> bool {
    match cond {
        Expr::Unary(UnOp::LogNot, inner) => matches!(inner.as_ref(), Expr::Local(_, n) if n == vname),
        Expr::Binary(BinOp::Eq, a, b) => {
            (matches!(a.as_ref(), Expr::Local(_, n) if n == vname) && matches!(b.as_ref(), Expr::Null))
                || (matches!(b.as_ref(), Expr::Local(_, n) if n == vname)
                    && matches!(a.as_ref(), Expr::Null))
        }
        _ => false,
    }
}

fn is_null_check_expr(cond: &Expr, target: &Expr) -> bool {
    match cond {
        Expr::Unary(UnOp::LogNot, inner) => inner.as_ref() == target,
        Expr::Binary(BinOp::Eq, a, b) => {
            (a.as_ref() == target && matches!(b.as_ref(), Expr::Null))
                || (b.as_ref() == target && matches!(a.as_ref(), Expr::Null))
        }
        _ => false,
    }
}

fn is_non_null_check_expr(cond: &Expr, target: &Expr) -> bool {
    match cond {
        Expr::Binary(BinOp::Ne, a, b) => {
            (a.as_ref() == target && matches!(b.as_ref(), Expr::Null))
                || (b.as_ref() == target && matches!(a.as_ref(), Expr::Null))
        }
        other => other == target,
    }
}

fn expr_mentions_call(e: &Expr, method: &str) -> bool {
    match e {
        Expr::Call { name, .. } if name == method => true,
        Expr::Field(_, name) if name == method => true,
        Expr::Unary(_, x) | Expr::Cast(_, x) => expr_mentions_call(x, method),
        Expr::Binary(_, a, b) => expr_mentions_call(a, method) || expr_mentions_call(b, method),
        _ => false,
    }
}

fn replace_get_result(s: &mut Stmt, awaiters: &std::collections::HashMap<String, Expr>) {
    match s {
        Stmt::Assign { rhs, .. } => replace_get_result_expr(rhs, awaiters),
        Stmt::Expr { expr, .. } => replace_get_result_expr(expr, awaiters),
        Stmt::Return { val: Some(e), .. } => replace_get_result_expr(e, awaiters),
        _ => {}
    }
}

fn replace_get_result_expr(e: &mut Expr, awaiters: &std::collections::HashMap<String, Expr>) {
    if let Expr::Call {
        target: Some(t),
        name,
        args,
        ..
    } = e
        && name == "GetResult"
        && args.is_empty()
        && let Expr::Local(_, aname) = t.as_ref()
        && let Some(awaited) = awaiters.get(aname)
    {
        *e = Expr::Await(Box::new(awaited.clone()));
        return;
    }
    match e {
        Expr::Binary(_, a, b) => {
            replace_get_result_expr(a, awaiters);
            replace_get_result_expr(b, awaiters);
        }
        Expr::Call { target, args, .. } => {
            if let Some(t) = target {
                replace_get_result_expr(t, awaiters);
            }
            for a in args {
                replace_get_result_expr(a, awaiters);
            }
        }
        _ => {}
    }
}

fn transform_iterator_stmts(stmts: &mut Vec<Stmt>) {
    let mut out = Vec::new();
    let mut i = 0;
    while i < stmts.len() {
        // `this.<>2__current = val; [this.<>1__state = K; return true;]` -> `yield return val;`
        if let Stmt::Assign {
            lhs: Expr::Field(_, fname),
            rhs,
            offset,
        } = &stmts[i]
            && fname == "<>2__current"
        {
            out.push(Stmt::YieldReturn {
                val: rhs.clone(),
                offset: *offset,
            });
            i += 1;
            // Skip following `<>1__state = K;` and `return true;`
            while i < stmts.len() {
                match &stmts[i] {
                    Stmt::Assign {
                        lhs: Expr::Field(_, f),
                        ..
                    } if f == "<>1__state" => i += 1,
                    Stmt::Return {
                        val: Some(Expr::Bool(true) | Expr::Int(1)),
                        ..
                    } => {
                        i += 1;
                        break;
                    }
                    _ => break,
                }
            }
            continue;
        }
        if let Stmt::Return {
            val: Some(Expr::Bool(false) | Expr::Int(0)),
            offset,
        } = &stmts[i]
        {
            out.push(Stmt::YieldBreak { offset: *offset });
            i += 1;
            continue;
        }
        let mut s = stmts[i].clone();
        match &mut s {
            Stmt::If {
                then_body,
                else_body,
                ..
            } => {
                transform_iterator_stmts(then_body);
                transform_iterator_stmts(else_body);
            }
            Stmt::While { body, .. }
            | Stmt::For { body, .. }
            | Stmt::ForEach { body, .. }
            | Stmt::Using { body, .. } => transform_iterator_stmts(body),
            Stmt::Switch { cases, default, .. } => {
                for (_, b) in cases {
                    transform_iterator_stmts(b);
                }
                transform_iterator_stmts(default);
            }
            _ => {}
        }
        // Drop standalone `<>1__state = ...`
        if let Stmt::Assign {
            lhs: Expr::Field(_, f),
            ..
        } = &s
            && f == "<>1__state"
        {
            i += 1;
            continue;
        }
        out.push(s);
        i += 1;
    }
    *stmts = out;
}
