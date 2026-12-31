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
    for s in stmts.iter_mut() {
        rewrite_stmt_exprs(obj, asm, s, lambda_depth);
    }
    recover_object_and_collection_initializers(stmts);
    recover_cached_delegates_and_closures(stmts);
    recover_interpolated_string_handler(stmts);
    recover_null_ops_and_is_pattern(stmts);
    recover_spilled_temp_diamonds(stmts, local_names, local_types);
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
        rhs,
        ..
    }) = body.first()
        && let Some((obj, fname)) = match rhs {
            Expr::Field(obj, fname) => Some((obj.as_ref(), fname.as_str())),
            Expr::Cast(_, inner) => match inner.as_ref() {
                Expr::Field(obj, fname) => Some((obj.as_ref(), fname.as_str())),
                _ => None,
            },
            _ => None,
        }
        && fname == "Current"
        && matches!(obj, Expr::Local(_, n) if n == ename)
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
            cond,
            then_body,
            else_body,
            ..
        } = &finally_body[0]
            && else_body.is_empty()
            && then_body.len() == 1
        {
            if check_call(&then_body[0]) {
                return true;
            }
            // `if (r is IDisposable d) { d.Dispose(); }`
            if let Expr::IsPattern(inner, ty, dname) = cond
                && ty.ends_with("IDisposable")
                && expr_mentions_local(inner, var_name)
                && is_dispose_finally(then_body, dname)
            {
                return true;
            }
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
        Expr::Cast(_, inner) | Expr::As(inner, _) | Expr::Ref(inner) | Expr::Out(inner) => {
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

    // 2. Legacy csc.exe Dictionary<string, int> string switch:
    //    if (s != null) {
    //        if (dict == null) { var d = new Dictionary<string, int>(N); d.Add("a", 0); ...; dict = d; }
    //        if (dict.TryGetValue(s, out idx)) { switch (idx) { case 0: ... } }
    //    }
    for s in stmts.iter_mut() {
        if let Some(sw) = try_dict_string_switch(s).or_else(|| try_length_char_string_switch(s)) {
            *s = sw;
        }
    }

    // 3. Linear `if (s == "a") ... else if (s == "b") ... else if (s == "c") ...` (3+ arms)
    for s in stmts.iter_mut() {
        if let Some(sw) = try_linear_string_switch(s) {
            *s = sw;
        }
    }
}

fn try_dict_string_switch(stmt: &Stmt) -> Option<Stmt> {
    let Stmt::If {
        cond: Expr::Binary(BinOp::Ne, str_lhs, null_rhs),
        then_body,
        else_body,
        offset,
    } = stmt
    else {
        return None;
    };
    if !matches!(null_rhs.as_ref(), Expr::Null) || !else_body.is_empty() || then_body.len() != 2 {
        return None;
    }
    // First stmt: `if (dictField == null) { var d = new Dictionary<string, int>(N); d.Add("k", i); ...; dictField = d; }`
    let Stmt::If {
        cond: Expr::Binary(BinOp::Eq, dict_lhs, dnull),
        then_body: init_body,
        else_body: init_else,
        ..
    } = &then_body[0]
    else {
        return None;
    };
    if !matches!(dnull.as_ref(), Expr::Null) || !init_else.is_empty() {
        return None;
    }
    let mut map: crate::hmap::HashMap<String, String> = Default::default();
    for st in init_body {
        if let Stmt::Expr {
            expr:
                Expr::Call {
                    name,
                    args,
                    ..
                },
            ..
        } = st
            && name == "Add"
            && args.len() == 2
            && let (Expr::Str(k), Expr::Int(idx)) = (&args[0], &args[1])
        {
            map.insert(idx.to_string(), format!("{k:?}"));
        }
    }
    if map.is_empty() {
        return None;
    }
    // Second stmt: `if (dictField.TryGetValue(s, out idx)) { switch (idx) { ... } }`
    let Stmt::If {
        cond:
            Expr::Call {
                target: Some(dict_call_obj),
                name,
                args,
                ..
            },
        then_body: sw_body,
        else_body: sw_else,
        ..
    } = &then_body[1]
    else {
        return None;
    };
    if name != "TryGetValue"
        || args.len() != 2
        || dict_call_obj.as_ref() != dict_lhs.as_ref()
        || !sw_else.is_empty()
        || sw_body.len() != 1
    {
        return None;
    }
    let Stmt::Switch {
        cases,
        default,
        ..
    } = &sw_body[0]
    else {
        return None;
    };
    let mut new_cases = Vec::with_capacity(cases.len());
    for (labels, body) in cases {
        let mut new_labels = Vec::with_capacity(labels.len());
        for l in labels {
            new_labels.push(map.get(l)?.clone());
        }
        new_cases.push((new_labels, body.clone()));
    }
    Some(Stmt::Switch {
        expr: (**str_lhs).clone(),
        cases: new_cases,
        default: default.clone(),
        offset: *offset,
    })
}

/// Roslyn length + first-char string switch:
/// `if (s != null) { v0 = s.Length; switch (v0) { case N: ... if (s == "alpha") { ... } ... } }`
fn try_length_char_string_switch(stmt: &Stmt) -> Option<Stmt> {
    let Stmt::If {
        cond: Expr::Binary(BinOp::Ne, str_lhs, null_rhs),
        then_body,
        else_body,
        offset,
    } = stmt
    else {
        return None;
    };
    if !matches!(null_rhs.as_ref(), Expr::Null) || !else_body.is_empty() || then_body.len() != 2 {
        return None;
    }
    let Stmt::Assign {
        lhs: Expr::Local(_, len_var),
        rhs: Expr::Field(len_obj, len_field),
        ..
    } = &then_body[0]
    else {
        return None;
    };
    if len_field != "Length" || len_obj.as_ref() != str_lhs.as_ref() {
        return None;
    }
    let Stmt::Switch {
        expr: Expr::Local(_, sw_var),
        cases,
        default,
        ..
    } = &then_body[1]
    else {
        return None;
    };
    if sw_var != len_var || !default.is_empty() || cases.is_empty() {
        return None;
    }

    fn collect_arms(
        stmts: &[Stmt],
        str_expr: &Expr,
        out: &mut Vec<(Vec<String>, Vec<Stmt>)>,
    ) -> bool {
        let mut i = 0;
        while i < stmts.len() {
            match &stmts[i] {
                Stmt::Break { .. } => {
                    i += 1;
                }
                // `v1 = s[0];` — first-char dispatch local
                Stmt::Assign {
                    lhs: Expr::Local(_, _),
                    rhs: Expr::Index(obj, idx),
                    ..
                } if obj.as_ref() == str_expr && matches!(idx.as_ref(), Expr::Int(0)) => {
                    i += 1;
                }
                // `if (s == "lit") { body } [else { break; }]`
                Stmt::If {
                    cond: Expr::Binary(BinOp::Eq, a, b),
                    then_body,
                    else_body,
                    ..
                } if a.as_ref() == str_expr && matches!(b.as_ref(), Expr::Str(_)) => {
                    let Expr::Str(lit) = b.as_ref() else {
                        unreachable!()
                    };
                    if !else_body.is_empty()
                        && !else_body.iter().all(|e| matches!(e, Stmt::Break { .. }))
                    {
                        return false;
                    }
                    out.push((vec![format!("{lit:?}")], then_body.clone()));
                    i += 1;
                }
                // `if (v1 == 'a') { ... } else if (v1 == 'd') { ... }`
                Stmt::If {
                    cond: Expr::Binary(BinOp::Eq, a, b),
                    then_body,
                    else_body,
                    ..
                } if matches!(a.as_ref(), Expr::Local(_, _))
                    && matches!(b.as_ref(), Expr::Char(_) | Expr::Int(_)) =>
                {
                    if !collect_arms(then_body, str_expr, out) {
                        return false;
                    }
                    if !else_body.is_empty() && !collect_arms(else_body, str_expr, out) {
                        return false;
                    }
                    i += 1;
                }
                _ => return false,
            }
        }
        true
    }

    let mut str_cases = Vec::new();
    for (_, cbody) in cases {
        if !collect_arms(cbody, str_lhs, &mut str_cases) {
            return false.then_some(()).and(None);
        }
    }
    if str_cases.len() < 2 {
        return None;
    }
    Some(Stmt::Switch {
        expr: (**str_lhs).clone(),
        cases: str_cases,
        default: Vec::new(),
        offset: *offset,
    })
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
        Expr::Ref(x) | Expr::Out(x) | Expr::Deref(x) | Expr::Field(x, _) | Expr::ArrayLen(x)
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

    // 0. Strip explicit `string.op_Implicit(x)` and `new ReadOnlySpan<char>(ref c)` emitted by
    //    .NET 8 `string.Concat(ReadOnlySpan<char>, ReadOnlySpan<char>)` for `str + char`.
    if let Expr::Call {
        owner,
        name,
        args,
        is_static: true,
        ..
    } = e
        && (owner == "string" || owner == "String")
        && name == "op_Implicit"
        && args.len() == 1
    {
        *e = args.remove(0);
        return;
    }

    // 1. `string.Concat(a, b, c)` OR `string.Concat(new string[] { a, b, c })` -> `a + b + c`
    if let Expr::Call {
        owner,
        name,
        args,
        is_static: true,
        ..
    } = e
        && (owner == "string" || owner == "String")
        && name == "Concat"
    {
        let parts: Option<Vec<Expr>> = if args.len() >= 2 {
            Some(std::mem::take(args))
        } else if args.len() == 1
            && let Expr::ArrayInit { elems, .. } = &mut args[0]
            && elems.len() >= 2
        {
            Some(std::mem::take(elems))
        } else {
            None
        };
        if let Some(parts) = parts {
            let mut iter = parts.into_iter().map(|p| match p {
                Expr::NewObj { ty, mut args }
                    if ty == "ReadOnlySpan<char>" && args.len() == 1 =>
                {
                    match args.remove(0) {
                        Expr::Ref(inner) => *inner,
                        other => other,
                    }
                }
                other => other,
            });
            if let Some(mut acc) = iter.next() {
                for next in iter {
                    acc = Expr::Binary(BinOp::Add, Box::new(acc), Box::new(next));
                }
                *e = acc;
                return;
            }
        }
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
        Expr::Ref(x) | Expr::Out(x) | Expr::Deref(x) | Expr::Field(x, _) | Expr::ArrayLen(x)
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
    // `<>s__3` / `<>u__1` -> `cs_s__3` (valid C# identifier)
    if let Some(rest) = name.strip_prefix("<>") {
        return format!("cs_{rest}");
    }
    name.replace(['<', '>'], "_")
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
        Expr::Ref(x) | Expr::Out(x) | Expr::Deref(x) | Expr::Field(x, _) | Expr::ArrayLen(x)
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

    // 2. Flatten nested state-dispatch `if (v == 0) { ... <>u__... } else { <start_body> }`,
    //    `if (v == 1) { goto IL_...; } else { <start_body> }`,
    //    AND `switch (state) { case 0: ... case 1: ... default: <start_body> }`
    let mut flattened: Vec<Stmt> = std::mem::take(stmts);
    for _ in 0..16 {
        let mut next = Vec::new();
        let mut changed = false;
        for s in flattened {
            if let Stmt::If {
                then_body,
                else_body,
                ..
            } = &s
                && !else_body.is_empty()
                && (then_body.iter().any(|ts| {
                    matches!(
                        ts,
                        Stmt::Assign {
                            lhs: Expr::Field(_, f),
                            ..
                        } if f.starts_with("<>1__") || f.starts_with("<>u__")
                    )
                }) || (then_body.len() == 1 && matches!(then_body[0], Stmt::Goto { .. })))
            {
                next.extend(else_body.clone());
                changed = true;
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
                next.extend(default.clone());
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
                            next.push(cs.clone());
                        }
                    }
                }
                changed = true;
            } else {
                next.push(s);
            }
        }
        flattened = next;
        if !changed {
            break;
        }
    }

    // 2b. Drop dead state-machine resume blocks that became unreachable once Step 2
    //     stripped the state-dispatch `if`/`switch`, and drop `goto`s to the post-`try`
    //     `SetResult` label (which Step 1 already appended as `return val;`).
    {
        let mut defined_labels = std::collections::HashSet::new();
        let mut used_gotos = std::collections::HashSet::new();
        for s in &flattened {
            match s {
                Stmt::Label(l) => {
                    defined_labels.insert(*l);
                }
                Stmt::Goto { target, .. } => {
                    used_gotos.insert(*target);
                }
                _ => {}
            }
        }
        let mut cleaned = Vec::with_capacity(flattened.len());
        let mut skipping_dead = false;
        let mut prev_terminated = false;
        for s in flattened {
            if skipping_dead {
                match &s {
                    Stmt::Label(l) if used_gotos.contains(l) => {
                        skipping_dead = false;
                        prev_terminated = false;
                        cleaned.push(s);
                    }
                    Stmt::Return { .. } => {
                        // Trailing `return` appended from post-`try` `SetResult`.
                        skipping_dead = false;
                        prev_terminated = true;
                        cleaned.push(s);
                    }
                    Stmt::Goto { .. } | Stmt::Throw { .. } => {
                        // End of the dead resume block; resume normal emission after it.
                        skipping_dead = false;
                        prev_terminated = true;
                    }
                    _ => {}
                }
                continue;
            }
            if let Stmt::Label(l) = &s
                && prev_terminated
                && !used_gotos.contains(l)
            {
                skipping_dead = true;
                continue;
            }
            if let Stmt::Goto { target, .. } = &s
                && !defined_labels.contains(target)
            {
                prev_terminated = true;
                continue;
            }
            prev_terminated = matches!(
                s,
                Stmt::Return { .. } | Stmt::Throw { .. } | Stmt::Goto { .. }
            );
            cleaned.push(s);
        }
        flattened = cleaned;
    }

    // 3. Replace `awaiter = expr.GetAwaiter(); ... awaiter.GetResult()` with `await expr`
    //    and drop state-machine bookkeeping (`<>1__state = ...`, `AwaitUnsafeOnCompleted`, `<>u__1 = default`).
    let mut awaiter_expr: std::collections::HashMap<String, Expr> =
        std::collections::HashMap::new();
    let mut out = Vec::new();
    let mut idx = 0;
    while idx < flattened.len() {
        let mut s = flattened[idx].clone();
        idx += 1;
        match &s {
            // `awaitable = expr; awaiter = awaitable.GetAwaiter();` (value-type awaitable like `Task.Yield()`)
            Stmt::Assign {
                lhs: Expr::Local(_, aw_name),
                rhs: aw_expr,
                ..
            } if idx < flattened.len()
                && matches!(
                    &flattened[idx],
                    Stmt::Assign {
                        lhs: Expr::Local(_, _),
                        rhs: Expr::Call { target: Some(t), name, args, .. },
                        ..
                    } if name == "GetAwaiter" && args.is_empty()
                        && matches!(t.as_ref(), Expr::Local(_, n) if n == aw_name)
                ) =>
            {
                if let Stmt::Assign {
                    lhs: Expr::Local(_, aname),
                    ..
                } = &flattened[idx]
                {
                    awaiter_expr.insert(aname.clone(), aw_expr.clone());
                }
                idx += 1;
                continue;
            }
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
            // Drop `if (!awaiter.IsCompleted) { ... AwaitUnsafeOnCompleted ... }` (keeping `else_body`)
            // OR `if (awaiter.IsCompleted) { <continuation> } else { ... AwaitUnsafeOnCompleted ... }` (keeping `then_body`).
            Stmt::If {
                cond,
                then_body,
                else_body,
                ..
            } if expr_mentions_call(cond, "IsCompleted") => {
                let keep = if matches!(cond, Expr::Unary(UnOp::LogNot, _)) {
                    else_body
                } else {
                    then_body
                };
                for es in keep.iter().rev() {
                    flattened.insert(idx, es.clone());
                }
                continue;
            }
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
                && !expr_contains(rhs, &lhs)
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

fn expr_contains(haystack: &Expr, needle: &Expr) -> bool {
    if haystack == needle {
        return true;
    }
    match haystack {
        Expr::Ref(x)
        | Expr::Out(x)
        | Expr::Deref(x)
        | Expr::Field(x, _)
        | Expr::ArrayLen(x)
        | Expr::Unary(_, x)
        | Expr::Cast(_, x)
        | Expr::As(x, _)
        | Expr::Is(x, _)
        | Expr::NewArr { len: x, .. }
        | Expr::Await(x)
        | Expr::IsPattern(x, _, _) => expr_contains(x, needle),
        Expr::Index(a, b) | Expr::Binary(_, a, b) => {
            expr_contains(a, needle) || expr_contains(b, needle)
        }
        Expr::Ternary(c, a, b) => {
            expr_contains(c, needle) || expr_contains(a, needle) || expr_contains(b, needle)
        }
        Expr::Call { target, args, .. } => {
            target.as_deref().is_some_and(|t| expr_contains(t, needle))
                || args.iter().any(|a| expr_contains(a, needle))
        }
        Expr::NullCondCall { target, args, .. } => {
            expr_contains(target, needle) || args.iter().any(|a| expr_contains(a, needle))
        }
        Expr::NewObj { args, .. } | Expr::ArrayInit { elems: args, .. } => {
            args.iter().any(|a| expr_contains(a, needle))
        }
        Expr::ObjInit { args, inits, .. } => {
            args.iter().any(|a| expr_contains(a, needle))
                || inits.iter().any(|(_, v)| expr_contains(v, needle))
        }
        Expr::CollInit { args, elems, .. } => {
            args.iter().any(|a| expr_contains(a, needle))
                || elems.iter().any(|e| expr_contains(e, needle))
        }
        _ => false,
    }
}

/// Collapse compiler-generated cached delegate fields (`CS$<>9__CachedAnonymousMethodDelegate*`
/// and Roslyn `<>9__*`) and dead `<>c__DisplayClass*` closure allocations.
fn recover_cached_delegates_and_closures(stmts: &mut Vec<Stmt>) {
    // 1. `if (CacheField == null) { CacheField = lambda; }` -> replace reads of CacheField with lambda.
    let mut i = 0;
    while i < stmts.len() {
        let cached = if let Stmt::If {
            cond: Expr::Binary(BinOp::Eq, field_lhs, null_rhs),
            then_body,
            else_body,
            ..
        } = &stmts[i]
            && matches!(null_rhs.as_ref(), Expr::Null)
            && else_body.is_empty()
            && matches!(
                field_lhs.as_ref(),
                Expr::StaticField(_, fname)
                    if fname.starts_with("CS$<>9__") || fname.contains("<>9__")
            )
            && then_body.len() == 1
            && let Stmt::Assign {
                lhs,
                rhs: lambda @ Expr::Lambda { .. },
                ..
            } = &then_body[0]
            && lhs == field_lhs.as_ref()
        {
            Some((field_lhs.as_ref().clone(), lambda.clone()))
        } else {
            None
        };
        if let Some((field_expr, lambda_expr)) = cached {
            stmts.remove(i);
            for st in stmts.iter_mut().skip(i) {
                replace_expr_in_stmt(st, &field_expr, &lambda_expr);
            }
            continue;
        }
        // 1b. Roslyn `<>c.<>9__*` cached lambda pattern:
        //     `dup0 = Owner.<>c.<>9__X; ... s = dup0; if (!dup0) { dup1 = <lambda>; Owner.<>c.<>9__X = dup1; s = dup1; }`
        if let Stmt::Assign {
            lhs: Expr::Temp(dup_name),
            rhs: Expr::StaticField(_, fname),
            ..
        } = &stmts[i]
            && fname.contains("<>9__")
        {
            // Look ahead for `if (!dup_name) { dup1 = lambda; cacheField = dup1; target = dup1; }`
            let mut found_if: Option<(usize, Expr, Expr)> = None;
            let end = stmts.len().min(i + 6);
            for (k, st) in stmts.iter().enumerate().take(end).skip(i + 1) {
                if let Stmt::If {
                    cond: Expr::Unary(UnOp::LogNot, inner),
                    then_body,
                    else_body,
                    ..
                } = st
                    && matches!(inner.as_ref(), Expr::Temp(n) if n == dup_name)
                    && else_body.is_empty()
                    && then_body.len() == 3
                    && let Stmt::Assign {
                        lhs: Expr::Temp(d1),
                        rhs: lambda @ Expr::Lambda { .. },
                        ..
                    } = &then_body[0]
                    && let Stmt::Assign {
                        lhs: Expr::StaticField(_, cf),
                        rhs: Expr::Temp(d2),
                        ..
                    } = &then_body[1]
                    && cf == fname
                    && d2 == d1
                    && let Stmt::Assign {
                        lhs: target_var,
                        rhs: Expr::Temp(d3),
                        ..
                    } = &then_body[2]
                    && d3 == d1
                {
                    found_if = Some((k, target_var.clone(), lambda.clone()));
                    break;
                }
            }
            if let Some((if_idx, target_var, lambda_expr)) = found_if {
                let dup_expr = Expr::Temp(dup_name.clone());
                // Remove the `if (!dup0) { ... }`
                stmts.remove(if_idx);
                // Remove any `target_var = dup0;` between `i` and `if_idx`
                let mut m = if_idx;
                while m > i + 1 {
                    m -= 1;
                    if matches!(&stmts[m], Stmt::Assign { lhs, rhs, .. } if lhs == &target_var && rhs == &dup_expr) {
                        stmts.remove(m);
                    }
                }
                // Remove `dup0 = Owner.<>c.<>9__X;`
                stmts.remove(i);
                // Replace `target_var` with `lambda_expr` in subsequent statements
                for st in stmts.iter_mut().skip(i) {
                    replace_expr_in_stmt(st, &target_var, &lambda_expr);
                }
                continue;
            }
        }
        i += 1;
    }

    // 2. `<>c__DisplayClass*` closure allocations:
    //    Unwrap `v.field` accesses in subsequent statements to plain local `Expr::Temp(field)`,
    //    then remove the `v = new ...<>c__DisplayClass...` allocation once `v` is no longer referenced.
    let mut j = 0;
    while j < stmts.len() {
        let closure = match &stmts[j] {
            Stmt::Assign {
                lhs: lhs @ Expr::Local(_, _),
                rhs: Expr::ObjInit { ty, inits, .. },
                offset,
            } if ty.contains("<>c__DisplayClass") => Some((lhs.clone(), inits.clone(), *offset)),
            Stmt::Assign {
                lhs: lhs @ Expr::Local(_, _),
                rhs: Expr::NewObj { ty, .. },
                offset,
            } if ty.contains("<>c__DisplayClass") => Some((lhs.clone(), Vec::new(), *offset)),
            _ => None,
        };
        if let Some((lhs, inits, off)) = closure {
            // Rewrite `lhs.field` -> `Expr::Temp(field)` across subsequent statements so mutated
            // captured variables (like `v0.factor = 10; ... v0.factor = 100;`) unwrap cleanly.
            for st in &mut stmts[j + 1..] {
                unwrap_display_fields_stmt(st, &lhs);
            }
            if !stmts[j + 1..].iter().any(|st| stmt_contains_expr(st, &lhs)) {
                let mut hoisted = Vec::new();
                for (fname, val) in inits {
                    if matches!(&val, Expr::Arg(_, pname) if pname == &fname) {
                        continue;
                    }
                    hoisted.push(Stmt::Assign {
                        lhs: Expr::Temp(fname),
                        rhs: val,
                        offset: off,
                    });
                }
                let n = hoisted.len();
                stmts.splice(j..=j, hoisted);
                j += n;
                continue;
            }
        }
        j += 1;
    }
}

fn unwrap_display_fields_stmt(s: &mut Stmt, disp: &Expr) {
    match s {
        Stmt::Assign { lhs, rhs, .. } => {
            unwrap_display_fields_expr(lhs, disp);
            unwrap_display_fields_expr(rhs, disp);
        }
        Stmt::Expr { expr, .. } | Stmt::YieldReturn { val: expr, .. } => {
            unwrap_display_fields_expr(expr, disp);
        }
        Stmt::Return { val: Some(e), .. } | Stmt::Throw { val: Some(e), .. } => {
            unwrap_display_fields_expr(e, disp);
        }
        Stmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            unwrap_display_fields_expr(cond, disp);
            for x in then_body {
                unwrap_display_fields_stmt(x, disp);
            }
            for x in else_body {
                unwrap_display_fields_stmt(x, disp);
            }
        }
        Stmt::While { cond, body, .. } | Stmt::DoWhile { cond, body, .. } => {
            unwrap_display_fields_expr(cond, disp);
            for x in body {
                unwrap_display_fields_stmt(x, disp);
            }
        }
        Stmt::For {
            init,
            cond,
            step,
            body,
            ..
        } => {
            if let Some(x) = init {
                unwrap_display_fields_stmt(x, disp);
            }
            unwrap_display_fields_expr(cond, disp);
            if let Some(x) = step {
                unwrap_display_fields_stmt(x, disp);
            }
            for x in body {
                unwrap_display_fields_stmt(x, disp);
            }
        }
        Stmt::ForEach { iterable, body, .. } => {
            unwrap_display_fields_expr(iterable, disp);
            for x in body {
                unwrap_display_fields_stmt(x, disp);
            }
        }
        Stmt::Using { resource, body, .. } => {
            unwrap_display_fields_expr(resource, disp);
            for x in body {
                unwrap_display_fields_stmt(x, disp);
            }
        }
        Stmt::Lock { obj, body, .. } => {
            unwrap_display_fields_expr(obj, disp);
            for x in body {
                unwrap_display_fields_stmt(x, disp);
            }
        }
        Stmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            unwrap_display_fields_expr(expr, disp);
            for (_, b) in cases {
                for x in b {
                    unwrap_display_fields_stmt(x, disp);
                }
            }
            for x in default {
                unwrap_display_fields_stmt(x, disp);
            }
        }
        Stmt::Try {
            body,
            catches,
            finally_body,
            fault_body,
            ..
        } => {
            for x in body {
                unwrap_display_fields_stmt(x, disp);
            }
            for (_, _, _, cb) in catches {
                for x in cb {
                    unwrap_display_fields_stmt(x, disp);
                }
            }
            for x in finally_body {
                unwrap_display_fields_stmt(x, disp);
            }
            for x in fault_body {
                unwrap_display_fields_stmt(x, disp);
            }
        }
        _ => {}
    }
}

fn unwrap_display_fields_expr(e: &mut Expr, disp: &Expr) {
    if let Expr::Field(obj, fname) = e
        && obj.as_ref() == disp
    {
        *e = Expr::Temp(fname.clone());
        return;
    }
    match e {
        Expr::Ref(x)
        | Expr::Out(x)
        | Expr::Deref(x)
        | Expr::Field(x, _)
        | Expr::ArrayLen(x)
        | Expr::Unary(_, x)
        | Expr::Cast(_, x)
        | Expr::As(x, _)
        | Expr::Is(x, _)
        | Expr::NewArr { len: x, .. }
        | Expr::Await(x)
        | Expr::IsPattern(x, _, _) => unwrap_display_fields_expr(x, disp),
        Expr::Index(a, b) | Expr::Binary(_, a, b) => {
            unwrap_display_fields_expr(a, disp);
            unwrap_display_fields_expr(b, disp);
        }
        Expr::Ternary(c, a, b) => {
            unwrap_display_fields_expr(c, disp);
            unwrap_display_fields_expr(a, disp);
            unwrap_display_fields_expr(b, disp);
        }
        Expr::Call { target: t, args, .. } => {
            if let Some(recv) = t {
                unwrap_display_fields_expr(recv, disp);
            }
            for a in args {
                unwrap_display_fields_expr(a, disp);
            }
        }
        Expr::NullCondCall { target: t, args, .. } => {
            unwrap_display_fields_expr(t, disp);
            for a in args {
                unwrap_display_fields_expr(a, disp);
            }
        }
        Expr::NewObj { args, .. } | Expr::ArrayInit { elems: args, .. } => {
            for a in args {
                unwrap_display_fields_expr(a, disp);
            }
        }
        Expr::ObjInit { args, inits, .. } => {
            for a in args {
                unwrap_display_fields_expr(a, disp);
            }
            for (_, v) in inits {
                unwrap_display_fields_expr(v, disp);
            }
        }
        Expr::CollInit { args, elems, .. } => {
            for a in args {
                unwrap_display_fields_expr(a, disp);
            }
            for el in elems {
                unwrap_display_fields_expr(el, disp);
            }
        }
        _ => {}
    }
}

/// Sink spilled stack-temp diamonds (`if (c) { s_X = e1; } else { ...; s_X = e2; } dst = s_X;`)
/// directly into `dst = e1` / `dst = e2` (coercing `0`/`1` to `false`/`true` when `dst` is `bool`).
fn recover_spilled_temp_diamonds(
    stmts: &mut Vec<Stmt>,
    local_names: &[String],
    local_types: &[String],
) {
    let mut i = 0;
    while i + 1 < stmts.len() {
        let sink = if let Stmt::Assign {
            lhs: dst_lhs,
            rhs: Expr::Temp(tname),
            ..
        } = &stmts[i + 1]
            && let Stmt::If {
                then_body,
                else_body,
                ..
            } = &stmts[i]
            && let Some(Stmt::Assign {
                lhs: Expr::Temp(tn1),
                ..
            }) = then_body.last()
            && let Some(Stmt::Assign {
                lhs: Expr::Temp(tn2),
                ..
            }) = else_body.last()
            && tn1 == tname
            && tn2 == tname
        {
            let is_bool_dst = match dst_lhs {
                Expr::Local(idx, _) => local_types.get(*idx as usize).is_some_and(|t| t == "bool"),
                Expr::Temp(n) => local_names
                    .iter()
                    .position(|ln| ln == n)
                    .and_then(|idx| local_types.get(idx))
                    .is_some_and(|t| t == "bool"),
                _ => false,
            };
            Some((dst_lhs.clone(), is_bool_dst))
        } else {
            None
        };
        if let Some((dst_lhs, is_bool_dst)) = sink {
            if let Stmt::If {
                then_body,
                else_body,
                ..
            } = &mut stmts[i]
            {
                for body in [then_body, else_body] {
                    if let Some(Stmt::Assign { lhs, rhs, .. }) = body.last_mut() {
                        *lhs = dst_lhs.clone();
                        if is_bool_dst {
                            match rhs {
                                Expr::Int(0) => *rhs = Expr::Bool(false),
                                Expr::Int(1) => *rhs = Expr::Bool(true),
                                _ => {}
                            }
                        }
                    }
                }
            }
            stmts.remove(i + 1);
            continue;
        }
        i += 1;
    }
}

fn stmt_contains_expr(s: &Stmt, needle: &Expr) -> bool {
    match s {
        Stmt::Assign { lhs, rhs, .. } => expr_contains(lhs, needle) || expr_contains(rhs, needle),
        Stmt::Expr { expr, .. } | Stmt::YieldReturn { val: expr, .. } => expr_contains(expr, needle),
        Stmt::Return { val: Some(e), .. } | Stmt::Throw { val: Some(e), .. } => {
            expr_contains(e, needle)
        }
        Stmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            expr_contains(cond, needle)
                || then_body.iter().any(|x| stmt_contains_expr(x, needle))
                || else_body.iter().any(|x| stmt_contains_expr(x, needle))
        }
        Stmt::While { cond, body, .. } | Stmt::DoWhile { cond, body, .. } => {
            expr_contains(cond, needle) || body.iter().any(|x| stmt_contains_expr(x, needle))
        }
        Stmt::For {
            init,
            cond,
            step,
            body,
            ..
        } => {
            init.as_deref().is_some_and(|x| stmt_contains_expr(x, needle))
                || expr_contains(cond, needle)
                || step.as_deref().is_some_and(|x| stmt_contains_expr(x, needle))
                || body.iter().any(|x| stmt_contains_expr(x, needle))
        }
        Stmt::ForEach { iterable, body, .. } => {
            expr_contains(iterable, needle) || body.iter().any(|x| stmt_contains_expr(x, needle))
        }
        Stmt::Using { resource, body, .. } => {
            expr_contains(resource, needle) || body.iter().any(|x| stmt_contains_expr(x, needle))
        }
        Stmt::Lock { obj, body, .. } => {
            expr_contains(obj, needle) || body.iter().any(|x| stmt_contains_expr(x, needle))
        }
        Stmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            expr_contains(expr, needle)
                || cases
                    .iter()
                    .any(|(_, b)| b.iter().any(|x| stmt_contains_expr(x, needle)))
                || default.iter().any(|x| stmt_contains_expr(x, needle))
        }
        Stmt::Try {
            body,
            catches,
            finally_body,
            fault_body,
            ..
        } => {
            body.iter().any(|x| stmt_contains_expr(x, needle))
                || catches
                    .iter()
                    .any(|(_, _, _, cb)| cb.iter().any(|x| stmt_contains_expr(x, needle)))
                || finally_body.iter().any(|x| stmt_contains_expr(x, needle))
                || fault_body.iter().any(|x| stmt_contains_expr(x, needle))
        }
        _ => false,
    }
}

fn replace_expr_in_stmt(s: &mut Stmt, target: &Expr, repl: &Expr) {
    match s {
        Stmt::Assign { lhs, rhs, .. } => {
            replace_expr_in_expr(lhs, target, repl);
            replace_expr_in_expr(rhs, target, repl);
        }
        Stmt::Expr { expr, .. } | Stmt::YieldReturn { val: expr, .. } => {
            replace_expr_in_expr(expr, target, repl);
        }
        Stmt::Return { val: Some(e), .. } | Stmt::Throw { val: Some(e), .. } => {
            replace_expr_in_expr(e, target, repl);
        }
        Stmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            replace_expr_in_expr(cond, target, repl);
            for x in then_body {
                replace_expr_in_stmt(x, target, repl);
            }
            for x in else_body {
                replace_expr_in_stmt(x, target, repl);
            }
        }
        Stmt::While { cond, body, .. } | Stmt::DoWhile { cond, body, .. } => {
            replace_expr_in_expr(cond, target, repl);
            for x in body {
                replace_expr_in_stmt(x, target, repl);
            }
        }
        Stmt::For {
            init,
            cond,
            step,
            body,
            ..
        } => {
            if let Some(x) = init {
                replace_expr_in_stmt(x, target, repl);
            }
            replace_expr_in_expr(cond, target, repl);
            if let Some(x) = step {
                replace_expr_in_stmt(x, target, repl);
            }
            for x in body {
                replace_expr_in_stmt(x, target, repl);
            }
        }
        Stmt::ForEach { iterable, body, .. } => {
            replace_expr_in_expr(iterable, target, repl);
            for x in body {
                replace_expr_in_stmt(x, target, repl);
            }
        }
        Stmt::Using { resource, body, .. } => {
            replace_expr_in_expr(resource, target, repl);
            for x in body {
                replace_expr_in_stmt(x, target, repl);
            }
        }
        Stmt::Lock { obj, body, .. } => {
            replace_expr_in_expr(obj, target, repl);
            for x in body {
                replace_expr_in_stmt(x, target, repl);
            }
        }
        Stmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            replace_expr_in_expr(expr, target, repl);
            for (_, b) in cases {
                for x in b {
                    replace_expr_in_stmt(x, target, repl);
                }
            }
            for x in default {
                replace_expr_in_stmt(x, target, repl);
            }
        }
        Stmt::Try {
            body,
            catches,
            finally_body,
            fault_body,
            ..
        } => {
            for x in body {
                replace_expr_in_stmt(x, target, repl);
            }
            for (_, _, _, cb) in catches {
                for x in cb {
                    replace_expr_in_stmt(x, target, repl);
                }
            }
            for x in finally_body {
                replace_expr_in_stmt(x, target, repl);
            }
            for x in fault_body {
                replace_expr_in_stmt(x, target, repl);
            }
        }
        _ => {}
    }
}

fn replace_expr_in_expr(e: &mut Expr, target: &Expr, repl: &Expr) {
    if e == target {
        *e = repl.clone();
        return;
    }
    match e {
        Expr::Ref(x)
        | Expr::Out(x)
        | Expr::Deref(x)
        | Expr::Field(x, _)
        | Expr::ArrayLen(x)
        | Expr::Unary(_, x)
        | Expr::Cast(_, x)
        | Expr::As(x, _)
        | Expr::Is(x, _)
        | Expr::NewArr { len: x, .. }
        | Expr::Await(x)
        | Expr::IsPattern(x, _, _) => replace_expr_in_expr(x, target, repl),
        Expr::Index(a, b) | Expr::Binary(_, a, b) => {
            replace_expr_in_expr(a, target, repl);
            replace_expr_in_expr(b, target, repl);
        }
        Expr::Ternary(c, a, b) => {
            replace_expr_in_expr(c, target, repl);
            replace_expr_in_expr(a, target, repl);
            replace_expr_in_expr(b, target, repl);
        }
        Expr::Call { target: t, args, .. } => {
            if let Some(recv) = t {
                replace_expr_in_expr(recv, target, repl);
            }
            for a in args {
                replace_expr_in_expr(a, target, repl);
            }
        }
        Expr::NullCondCall { target: t, args, .. } => {
            replace_expr_in_expr(t, target, repl);
            for a in args {
                replace_expr_in_expr(a, target, repl);
            }
        }
        Expr::NewObj { args, .. } | Expr::ArrayInit { elems: args, .. } => {
            for a in args {
                replace_expr_in_expr(a, target, repl);
            }
        }
        Expr::ObjInit { args, inits, .. } => {
            for a in args {
                replace_expr_in_expr(a, target, repl);
            }
            for (_, v) in inits {
                replace_expr_in_expr(v, target, repl);
            }
        }
        Expr::CollInit { args, elems, .. } => {
            for a in args {
                replace_expr_in_expr(a, target, repl);
            }
            for el in elems {
                replace_expr_in_expr(el, target, repl);
            }
        }
        _ => {}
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
                    if let Some(Expr::Str(fmt)) = args.get(1)
                        && !fmt.is_empty()
                    {
                        parts.push(InterpPart::Formatted(args[0].clone(), fmt.clone()));
                    } else {
                        parts.push(InterpPart::Expr(args[0].clone()));
                    }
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
    // 0. Unwrap outer `try { ... } fault { this.System.IDisposable.Dispose(); }` wrapper
    //    emitted by Roslyn for iterators with `using`/`try-finally` blocks.
    let mut unwrapped_fault = None;
    for s in stmts.iter() {
        if let Stmt::Try {
            body,
            catches,
            finally_body,
            fault_body,
            ..
        } = s
            && catches.is_empty()
            && finally_body.is_empty()
            && fault_body.iter().any(|fs| {
                matches!(
                    fs,
                    Stmt::Expr {
                        expr: Expr::Call { name, .. },
                        ..
                    } if name == "Dispose" || name.ends_with(".Dispose")
                )
            })
        {
            unwrapped_fault = Some(body.clone());
            break;
        }
    }
    if let Some(inner) = unwrapped_fault {
        *stmts = inner;
    }

    // Unwrap top-level state-machine dispatch:
    //   `int v = this.<>1__state; switch (v) { case 0: <init>; ... }`
    let mut state_var: Option<String> = None;
    let mut unwrapped = Vec::new();
    for s in stmts.drain(..) {
        match &s {
            Stmt::Assign {
                lhs: Expr::Local(_, vname),
                rhs: Expr::Field(_, fname),
                ..
            } if fname == "<>1__state" => {
                state_var = Some(vname.clone());
                continue;
            }
            Stmt::Assign {
                lhs: Expr::Field(_, fname),
                ..
            } if fname == "<>1__state" => continue,
            Stmt::Expr {
                expr: Expr::Call { name, .. },
                ..
            } if name.starts_with("<>m__Finally") => continue,
            Stmt::Switch {
                expr: Expr::Local(_, sw_var),
                cases,
                ..
            } if state_var.as_deref() == Some(sw_var.as_str()) => {
                if let Some((_, init_body)) =
                    cases.iter().find(|(lbls, _)| lbls.iter().any(|l| l == "0"))
                {
                    for st in init_body {
                        if !matches!(st, Stmt::Break { .. })
                            && !matches!(
                                st,
                                Stmt::Assign {
                                    lhs: Expr::Field(_, f),
                                    ..
                                } if f == "<>1__state"
                            )
                        {
                            unwrapped.push(st.clone());
                        }
                    }
                }
                continue;
            }
            // Roslyn 2-state iterator dispatch:
            //   `if (v0 == 0) { <init> } else if (v0 == 1) { IL_step: <step> } else { return false; }`
            Stmt::If {
                cond: Expr::Binary(BinOp::Eq, lhs, rhs),
                then_body,
                else_body,
                ..
            } if state_var.is_some()
                && matches!(lhs.as_ref(), Expr::Local(_, n) if state_var.as_deref() == Some(n.as_str()))
                && matches!(rhs.as_ref(), Expr::Int(0)) =>
            {
                for st in then_body {
                    if !matches!(
                        st,
                        Stmt::Assign {
                            lhs: Expr::Field(_, f),
                            ..
                        } if f == "<>1__state"
                    ) {
                        unwrapped.push(st.clone());
                    }
                }
                // Preserve any labeled resume-step block from `else if (v0 == 1)` so we
                // can fold `if (cond) { body; goto L; }` into `while (cond) { body; step; }` below.
                if let Some(Stmt::If {
                    then_body: resume_body,
                    ..
                }) = else_body.first()
                    && resume_body.iter().any(|st| matches!(st, Stmt::Label(_)))
                {
                    for st in resume_body {
                        if !matches!(
                            st,
                            Stmt::Assign {
                                lhs: Expr::Field(_, f),
                                ..
                            } if f == "<>1__state"
                        ) {
                            unwrapped.push(st.clone());
                        }
                    }
                }
                continue;
            }
            _ => unwrapped.push(s),
        }
    }
    // Fold `[init...], Label(L), step..., If { cond, then_body: [..., Goto(L)], else_body: [] }`
    // into `[init...], While { cond, body: [..., step...] }`.
    let mut folded = Vec::new();
    let mut u = 0;
    while u < unwrapped.len() {
        if let Stmt::Label(lbl) = unwrapped[u] {
            // Find following `If { cond, then_body: [..., Goto(lbl)], else_body: [] }`
            let mut if_pos = None;
            let end = unwrapped.len().min(u + 6);
            for (p, st) in unwrapped.iter().enumerate().take(end).skip(u + 1) {
                if let Stmt::If {
                    then_body,
                    else_body,
                    ..
                } = st
                    && else_body.is_empty()
                    && matches!(then_body.last(), Some(Stmt::Goto { target, .. }) if *target == lbl)
                {
                    if_pos = Some(p);
                    break;
                }
            }
            if let Some(p) = if_pos {
                let mut step_stmts = unwrapped[u + 1..p].to_vec();
                if let Stmt::If {
                    mut cond,
                    mut then_body,
                    offset,
                    ..
                } = unwrapped[p].clone()
                {
                    // If `step_stmts` ends with `v = expr;` that computes the loop condition `v`
                    // (emitted in Debug builds), inline `expr` into `while (expr)` so the first
                    // iteration tests the real condition instead of `default(bool)`.
                    if let Some(Stmt::Assign {
                        lhs: Expr::Local(_, cname),
                        rhs,
                        ..
                    }) = step_stmts.last()
                    {
                        if matches!(&cond, Expr::Local(_, ln) if ln == cname) {
                            cond = rhs.clone();
                            step_stmts.pop();
                        } else if let Expr::Unary(UnOp::LogNot, inner) = &cond
                            && matches!(inner.as_ref(), Expr::Local(_, ln) if ln == cname)
                        {
                            cond = rhs.clone().negate();
                            step_stmts.pop();
                        }
                    }
                    then_body.pop(); // remove `goto L;`
                    then_body.extend(step_stmts);
                    folded.push(Stmt::While {
                        cond,
                        body: then_body,
                        offset,
                    });
                    u = p + 1;
                    continue;
                }
            }
        }
        folded.push(unwrapped[u].clone());
        u += 1;
    }
    *stmts = folded;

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
                    }
                    | Stmt::Assign {
                        lhs: Expr::Local(_, _),
                        rhs: Expr::Bool(true) | Expr::Int(1),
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
            Stmt::While {
                cond,
                body,
                offset,
            } => {
                transform_iterator_stmts(body);
                if body.len() == 1 && matches!(body[0], Stmt::YieldReturn { .. }) {
                    s = Stmt::If {
                        cond: cond.clone(),
                        then_body: body.clone(),
                        else_body: Vec::new(),
                        offset: *offset,
                    };
                }
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovers_using_and_lock_statements_from_try_finally() {
        // `res = Open(); try { Work(res); } finally { if (res != null) res.Dispose(); }`
        let res = Expr::Local(0, "res".into());
        let mut stmts = vec![
            Stmt::Assign {
                lhs: res.clone(),
                rhs: Expr::Call {
                    owner: "App".into(),
                    name: "Open".into(),
                    target: None,
                    args: Vec::new(),
                    is_static: true,
                    generic_args: Vec::new(),
                },
                offset: 0,
            },
            Stmt::Try {
                body: vec![Stmt::Expr {
                    expr: Expr::Call {
                        owner: "App".into(),
                        name: "Work".into(),
                        target: None,
                        args: vec![res.clone()],
                        is_static: true,
                        generic_args: Vec::new(),
                    },
                    offset: 4,
                }],
                catches: Vec::new(),
                finally_body: vec![Stmt::If {
                    cond: Expr::Binary(BinOp::Ne, Box::new(res.clone()), Box::new(Expr::Null)),
                    then_body: vec![Stmt::Expr {
                        expr: Expr::Call {
                            owner: "IDisposable".into(),
                            name: "Dispose".into(),
                            target: Some(Box::new(res)),
                            args: Vec::new(),
                            is_static: false,
                            generic_args: Vec::new(),
                        },
                        offset: 12,
                    }],
                    else_body: Vec::new(),
                    offset: 10,
                }],
                fault_body: Vec::new(),
                offset: 2,
            },
        ];
        recover_using(&mut stmts, &["res".into()], &["Stream".into()]);
        assert_eq!(stmts.len(), 1);
        assert!(
            matches!(
                &stmts[0],
                Stmt::Using {
                    var_decl: Some((ty, name)),
                    body,
                    ..
                } if ty == "Stream" && name == "res" && body.len() == 1
            ),
            "got: {:?}",
            stmts[0]
        );

        // `taken = false; try { Monitor.Enter(gate, ref taken); Work(); } finally { if (taken) Monitor.Exit(gate); }`
        let taken = Expr::Local(1, "taken".into());
        let gate = Expr::Local(0, "gate".into());
        let mut lock_stmts = vec![
            Stmt::Assign {
                lhs: taken.clone(),
                rhs: Expr::Bool(false),
                offset: 0,
            },
            Stmt::Try {
                body: vec![
                    Stmt::Expr {
                        expr: Expr::Call {
                            owner: "Monitor".into(),
                            name: "Enter".into(),
                            target: None,
                            args: vec![gate.clone(), Expr::Ref(Box::new(taken.clone()))],
                            is_static: true,
                            generic_args: Vec::new(),
                        },
                        offset: 4,
                    },
                    Stmt::Expr {
                        expr: Expr::Call {
                            owner: "App".into(),
                            name: "Work".into(),
                            target: None,
                            args: Vec::new(),
                            is_static: true,
                            generic_args: Vec::new(),
                        },
                        offset: 8,
                    },
                ],
                catches: Vec::new(),
                finally_body: vec![Stmt::If {
                    cond: taken,
                    then_body: vec![Stmt::Expr {
                        expr: Expr::Call {
                            owner: "Monitor".into(),
                            name: "Exit".into(),
                            target: None,
                            args: vec![gate.clone()],
                            is_static: true,
                            generic_args: Vec::new(),
                        },
                        offset: 16,
                    }],
                    else_body: Vec::new(),
                    offset: 14,
                }],
                fault_body: Vec::new(),
                offset: 2,
            },
        ];
        recover_lock(&mut lock_stmts);
        assert_eq!(lock_stmts.len(), 1);
        assert!(
            matches!(&lock_stmts[0], Stmt::Lock { obj, body, .. } if obj == &gate && body.len() == 1),
            "got: {:?}",
            lock_stmts[0]
        );
    }

    #[test]
    fn recovers_linear_string_switch_from_if_else_chain() {
        let key = Expr::Local(0, "cmd".into());
        let branch = |lit: &str, ret: i64, off: u32, else_body: Vec<Stmt>| Stmt::If {
            cond: Expr::Binary(BinOp::Eq, Box::new(key.clone()), Box::new(Expr::Str(lit.into()))),
            then_body: vec![Stmt::Return {
                val: Some(Expr::Int(ret)),
                offset: off + 2,
            }],
            else_body,
            offset: off,
        };
        let chain = branch(
            "start",
            1,
            0,
            vec![branch(
                "stop",
                2,
                10,
                vec![branch(
                    "status",
                    3,
                    20,
                    vec![Stmt::Return {
                        val: Some(Expr::Int(0)),
                        offset: 30,
                    }],
                )],
            )],
        );
        let mut stmts = vec![chain];
        recover_string_switch(&mut stmts);
        assert_eq!(stmts.len(), 1);
        assert!(
            matches!(
                &stmts[0],
                Stmt::Switch { cases, default, .. } if cases.len() == 3 && default.len() == 1
            ),
            "got: {:?}",
            stmts[0]
        );
    }
}
