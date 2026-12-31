//! Line-level post-pass control-flow and expression polishing for decompiled Lua.

use std::collections::HashSet;

use super::super::is_lua_ident;
use super::emit::reads_name;
use super::unop;

// ---------------------------------------------------------------------------
// Post-pass control-flow polish (empty `then`, `while` back-jump `if/else`,
// and `repeat ... until` recovery)
// ---------------------------------------------------------------------------

fn lua_leading_spaces(s: &str) -> &str {
    let n = s.bytes().take_while(|&b| b == b' ').count();
    &s[..n]
}

fn lua_count_goto(lines: &[String], label: &str) -> usize {
    let needle = format!("goto {label}");
    lines
        .iter()
        .filter(|l| {
            let mut s = l.as_str();
            while let Some(pos) = s.find(&needle) {
                let after = &s[pos + needle.len()..];
                if !after.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
                    return true;
                }
                s = after;
            }
            false
        })
        .count()
}

/// True if any `::L_N::` label inside `lines[lo..hi]` is targeted by a `goto L_N`
/// outside `lines[lo..hi]`. Used to prevent polish passes from wrapping a slice
/// in a new `if`/`else`/`repeat` block that would make an outer `goto` illegal.
pub(super) fn lua_slice_has_external_label(lines: &[String], lo: usize, hi: usize) -> bool {
    for l in &lines[lo..hi] {
        if let Some(lbl) = l
            .trim()
            .strip_prefix("::")
            .and_then(|s| s.strip_suffix("::"))
            .filter(|s| s.starts_with("L_") && s[2..].bytes().all(|b| b.is_ascii_digit()))
            && (lua_count_goto(&lines[..lo], lbl) > 0 || lua_count_goto(&lines[hi..], lbl) > 0)
        {
            return true;
        }
    }
    false
}

pub(super) fn lua_block_delta(trimmed: &str) -> i32 {
    if trimmed.contains('\n') {
        return trimmed.lines().map(|l| lua_block_delta(l.trim())).sum();
    }
    let mut d = 0i32;
    if (trimmed.starts_with("if ") && trimmed.ends_with(" then"))
        || (trimmed.starts_with("while ") && trimmed.ends_with(" do"))
        || (trimmed.starts_with("for ") && trimmed.ends_with(" do"))
        || trimmed == "do"
        || trimmed == "repeat"
        || (trimmed.starts_with("function ") && !trimmed.ends_with(" end"))
        || (trimmed.starts_with("local function ") && !trimmed.ends_with(" end"))
        || (trimmed.contains("= function(") && !trimmed.ends_with(" end"))
        || (trimmed.ends_with("function()")
            || trimmed.contains("function(")
                && !trimmed.ends_with(" end")
                && !trimmed.ends_with(" end)")
                && !trimmed.contains(" end,")
                && !trimmed.contains(" end)"))
    {
        // Note: inline `if c then ... end` on one line has delta 0.
        if !(trimmed.starts_with("if ") && trimmed.ends_with(" end"))
            && !(trimmed.starts_with("do ") && trimmed.ends_with(" end"))
        {
            d += 1;
        }
    }
    if trimmed == "end"
        || trimmed.starts_with("end)")
        || trimmed.starts_with("end,")
        || trimmed.starts_with("end ")
        || trimmed.starts_with("end}")
        || trimmed.starts_with("until ")
    {
        d -= 1;
    }
    d
}

fn has_top_level_and_or(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut depth = 0i32;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            b'"' | b'\'' => {
                let q = bytes[i];
                i += 1;
                while i < bytes.len() && bytes[i] != q {
                    if bytes[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
            }
            _ if depth == 0 && (bytes[i..].starts_with(b" and ") || bytes[i..].starts_with(b" or ")) => {
                return true;
            }
            _ => {}
        }
        i += 1;
    }
    false
}

pub(super) fn negate_lua_cond(cond: &str) -> String {
    let c = cond.trim();
    if let Some(rest) = c.strip_prefix("not ") {
        let rest = rest.trim();
        if rest.starts_with('(') && rest.ends_with(')') {
            let mut depth = 0i32;
            let mut wraps = true;
            for (i, b) in rest.bytes().enumerate() {
                match b {
                    b'(' => depth += 1,
                    b')' => {
                        depth -= 1;
                        if depth == 0 && i + 1 < rest.len() {
                            wraps = false;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if wraps {
                return rest[1..rest.len() - 1].to_string();
            }
        }
        if !has_top_level_and_or(rest) {
            return rest.to_string();
        }
    }
    // Single top-level comparison (no top-level `and` / `or`).
    let bytes = c.as_bytes();
    let mut depth = 0i32;
    let mut cmp: Option<(usize, usize, &'static str)> = None;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            _ if depth == 0 => {
                if bytes[i..].starts_with(b" and ") || bytes[i..].starts_with(b" or ") {
                    cmp = None;
                    break;
                }
                let m = if bytes[i..].starts_with(b" == ") {
                    Some((i, 4, " ~= "))
                } else if bytes[i..].starts_with(b" ~= ") {
                    Some((i, 4, " == "))
                } else {
                    None
                };
                if let Some(hit) = m {
                    if cmp.is_some() {
                        cmp = None;
                        break;
                    }
                    cmp = Some(hit);
                    i += hit.1;
                    continue;
                }
            }
            _ => {}
        }
        i += 1;
    }
    if let Some((pos, len, inv)) = cmp {
        return format!("{}{}{}", &c[..pos], inv, &c[pos + len..]);
    }
    unop("not ", c)
}

/// Fold `::L_X:: do ... end goto L_X` into `while true do ... end`, and
/// `::L_X:: do ... if <cond> then goto L_X end end` into `repeat ... until <not cond>`.
/// Especially important for Lua 5.1 (which has no `goto` / `::label::`), and
/// cleans up `do`-wrapped loops in all Lua versions.
fn polish_do_loop_gotos(lines: &mut Vec<String>) -> bool {
    let mut i = 0;
    while i + 2 < lines.len() {
        let ind = lua_leading_spaces(&lines[i]).to_string();
        let Some(lbl) = lines[i][ind.len()..]
            .strip_prefix("::")
            .and_then(|s| s.strip_suffix("::"))
            .filter(|s| s.starts_with("L_"))
            .map(str::to_string)
        else {
            i += 1;
            continue;
        };
        // Allow prefix statements (including balanced nested blocks, even earlier
        // unrelated `do ... end` blocks) between `::L_X::` and the `{ind}do ... {ind}end`
        // that actually ends with `goto L_X`.
        let back_goto = format!("goto {lbl}");
        let mut do_idx = None;
        let mut pre_depth = 0i32;
        let mut pre_stack: Vec<bool> = Vec::new();
        for (k, l) in lines.iter().enumerate().skip(i + 1) {
            let lind = lua_leading_spaces(l).len();
            if lind < ind.len() {
                break;
            }
            let t = l.trim();
            if pre_depth == 0 {
                if l == &format!("{ind}do") {
                    // Check whether this `do ... end` (or the line right after it)
                    // carries `goto L_X`; if not, skip over it as part of the prefix.
                    let mut dd = 1i32;
                    let mut de = None;
                    for (m, ml) in lines.iter().enumerate().skip(k + 1) {
                        dd += lua_block_delta(ml.trim());
                        if dd == 0 && ml == &format!("{ind}end") {
                            de = Some(m);
                            break;
                        }
                    }
                    if let Some(m) = de {
                        let has_back = lines.get(m + 1).is_some_and(|nl| nl == &format!("{ind}{back_goto}"))
                            || (m > k + 1 && lines[m - 1].ends_with(&format!(" then {back_goto} end")));
                        if has_back {
                            do_idx = Some(k);
                            break;
                        }
                    }
                }
                if t.starts_with("::") || t == "else" || t.starts_with("elseif ") || t == "end" || t.starts_with("until ") {
                    break;
                }
            }
            if !pre_stack.iter().any(|&b| b)
                && (t == "break" || t == "do break end" || t.ends_with(" then break end") || t.contains("; break end"))
            {
                break;
            }
            pre_depth += lua_block_delta(t);
            if pre_depth < 0 {
                break;
            }
            update_loop_stack(&mut pre_stack, t);
        }
        let Some(di) = do_idx else {
            i += 1;
            continue;
        };
        // Find matching `{ind}end` for `{ind}do` at `di`.
        let mut depth = 1i32;
        let mut end_idx = None;
        for (k, l) in lines.iter().enumerate().skip(di + 1) {
            let t = l.trim();
            depth += lua_block_delta(t);
            if depth == 0 && l == &format!("{ind}end") {
                end_idx = Some(k);
                break;
            }
        }
        let Some(e) = end_idx else {
            i += 1;
            continue;
        };
        let back_goto = format!("goto {lbl}");
        // Case 1: `::L_X:: [prefix...] do ... if <cond> then goto L_X end end` -> `repeat ... until <not cond>`
        let inner_ind = format!("{ind}    ");
        if e > di + 1
            && let Some(cond) = lines[e - 1]
                .strip_prefix(&format!("{inner_ind}if "))
                .and_then(|s| s.strip_suffix(&format!(" then {back_goto} end")))
                .map(str::to_string)
            && lua_count_goto(lines, &lbl) == 1
            && !lua_slice_has_external_label(lines, i + 1, di)
        {
            let exit_lbl = lines.get(e + 1).and_then(|l| {
                l.strip_prefix(&format!("{ind}::"))
                    .and_then(|s| s.strip_suffix("::"))
                    .filter(|s| s.starts_with("L_") && s[2..].bytes().all(|b| b.is_ascii_digit()))
                    .map(str::to_string)
            });
            let until_cond = negate_lua_cond(&cond);
            let mut rep = Vec::with_capacity(e - i + 1);
            rep.push(format!("{ind}repeat"));
            for l in &lines[i + 1..di] {
                rep.push(format!("    {l}"));
            }
            let mut inner_loop = 0i32;
            for l in &lines[di + 1..e - 1] {
                let mut line = l.clone();
                if let Some(ref elbl) = exit_lbl {
                    let exit_goto = format!("goto {elbl}");
                    let t = line.trim().to_string();
                    if (t.starts_with("while ") && t.ends_with(" do"))
                        || (t.starts_with("for ") && t.ends_with(" do"))
                        || t == "repeat"
                    {
                        inner_loop += 1;
                    }
                    if inner_loop == 0 {
                        if t == exit_goto {
                            let li = lua_leading_spaces(&line).to_string();
                            line = format!("{li}break");
                        } else if line.contains(&format!(" then {exit_goto} end")) {
                            line = line.replace(&format!(" then {exit_goto} end"), " then break end");
                        }
                    }
                    if inner_loop > 0 && (t == "end" || t.starts_with("until ")) {
                        inner_loop -= 1;
                    }
                }
                rep.push(line);
            }
            rep.push(format!("{ind}until {until_cond}"));
            lines.splice(i..=e, rep);
            if let Some(elbl) = exit_lbl
                && lua_count_goto(lines, &elbl) == 0
                && let Some(pos) = lines.iter().position(|l| l == &format!("{ind}::{elbl}::"))
            {
                lines.remove(pos);
            }
            return true;
        }
        // Case 2: `::L_X:: do ... end goto L_X [::L_Y::]` -> `while true do ... end`
        if di == i + 1
            && e + 1 < lines.len()
            && lines[e + 1] == format!("{ind}{back_goto}")
            && lua_count_goto(lines, &lbl) == 1
            && !lua_slice_has_external_label(lines, i + 1, di)
        {
            // If an exit label `::L_Y::` immediately follows `goto L_X`, turn
            // any `goto L_Y` directly inside this loop (at depth 0 relative to
            // the loop body) into `break`.
            let exit_lbl = lines.get(e + 2).and_then(|l| {
                l.strip_prefix(&format!("{ind}::"))
                    .and_then(|s| s.strip_suffix("::"))
                    .filter(|s| s.starts_with("L_"))
                    .map(str::to_string)
            });
            lines[i + 1] = format!("{ind}while true do");
            if let Some(ref elbl) = exit_lbl {
                let exit_goto = format!("goto {elbl}");
                let mut inner_loop = 0i32;
                for l in lines.iter_mut().take(e).skip(i + 2) {
                    let t = l.trim().to_string();
                    if (t.starts_with("while ") && t.ends_with(" do"))
                        || (t.starts_with("for ") && t.ends_with(" do"))
                        || t == "repeat"
                    {
                        inner_loop += 1;
                    }
                    if inner_loop == 0 {
                        if t == exit_goto {
                            let li = lua_leading_spaces(l).to_string();
                            *l = format!("{li}break");
                        } else if l.contains(&format!(" then {exit_goto} end")) {
                            *l = l.replace(&format!(" then {exit_goto} end"), " then break end");
                        }
                    }
                    if inner_loop > 0 && (t == "end" || t.starts_with("until ")) {
                        inner_loop -= 1;
                    }
                }
            }
            lines.remove(e + 1);
            lines.remove(i);
            // If the exit label is now unreferenced, remove it too.
            if let Some(elbl) = exit_lbl
                && lua_count_goto(lines, &elbl) == 0
                && let Some(pos) = lines.iter().position(|l| l == &format!("{ind}::{elbl}::"))
            {
                lines.remove(pos);
            }
            return true;
        }
        i += 1;
    }
    false
}

/// Update a block-nesting stack (`true` = loop block, `false` = non-loop block)
/// for a single trimmed Lua statement line.
fn update_loop_stack(stack: &mut Vec<bool>, t: &str) {
    let delta = lua_block_delta(t);
    if delta > 0 {
        let is_loop = (t.starts_with("while ") && t.ends_with(" do"))
            || (t.starts_with("for ") && t.ends_with(" do"))
            || t == "repeat";
        for _ in 0..delta {
            stack.push(is_loop);
        }
    } else if delta < 0 {
        for _ in 0..(-delta) {
            stack.pop();
        }
    }
}

/// Returns true if the `end` at `end_pos` closes an `if` or `do` block
/// (so falling through past `end` reaches `end_pos + 1`), and false for
/// `while`/`for`/`function` blocks.
fn lua_end_falls_through(lines: &[String], end_pos: usize) -> bool {
    let mut d = 1i32;
    let mut k = end_pos;
    while k > 0 {
        k -= 1;
        let t = lines[k].trim();
        d -= lua_block_delta(t);
        if d == 0 {
            return t == "do" || (t.starts_with("if ") && t.ends_with(" then"));
        }
    }
    false
}

/// Starting at `pos` (just after a block or branch body), walk past any closing
/// `end` lines (of `if`/`do` blocks), `until true` lines, or remaining
/// `else`/`elseif` branches of enclosing `if` chains.
/// If the first statement reached is a `::L_N::` label, return its name.
pub(super) fn lua_tail_label_after(lines: &[String], mut pos: usize) -> Option<String> {
    while pos < lines.len() {
        let l = &lines[pos];
        let t = l.trim();
        if t.is_empty() {
            pos += 1;
            continue;
        }
        if t == "end" {
            if !lua_end_falls_through(lines, pos) {
                return None;
            }
            pos += 1;
            continue;
        }
        if t == "until true" {
            pos += 1;
            continue;
        }
        if t == "else" || t.starts_with("elseif ") {
            let mut d = 1i32;
            let mut k = pos + 1;
            let mut found_end = None;
            while k < lines.len() {
                let kt = lines[k].trim();
                if !(d == 1 && (kt == "else" || kt.starts_with("elseif "))) {
                    d += lua_block_delta(kt);
                    if d == 0 && kt == "end" {
                        found_end = Some(k);
                        break;
                    }
                    if d < 0 {
                        return None;
                    }
                }
                k += 1;
            }
            if let Some(e) = found_end {
                pos = e + 1;
                continue;
            }
            return None;
        }
        return t
            .strip_prefix("::")
            .and_then(|s| s.strip_suffix("::"))
            .filter(|s| s.starts_with("L_") && s[2..].bytes().all(|b| b.is_ascii_digit()))
            .map(str::to_string);
    }
    None
}

/// Rewrite `goto L_exit` inside a `repeat ... until`, `while ... do ... end`, or
/// `for ... do ... end` loop into `break` when `::L_exit::` immediately follows
/// the loop (or the closing `else`/`end` lines of enclosing `if` blocks).
fn polish_loop_exit_gotos(lines: &mut Vec<String>) -> bool {
    let mut changed = false;
    let mut i = 0;
    while i < lines.len() {
        let ind = lua_leading_spaces(&lines[i]).to_string();
        let t = lines[i][ind.len()..].trim();
        let is_repeat = t == "repeat";
        let is_do_loop = (t.starts_with("while ") || t.starts_with("for ")) && t.ends_with(" do");
        if !is_repeat && !is_do_loop {
            i += 1;
            continue;
        }
        // Find matching `until ...` or `end` at `ind`.
        let mut depth = 1i32;
        let mut loop_end = None;
        for (k, l) in lines.iter().enumerate().skip(i + 1) {
            depth += lua_block_delta(l.trim());
            if depth == 0 && lua_leading_spaces(l).len() == ind.len() {
                loop_end = Some(k);
                break;
            }
        }
        let Some(le) = loop_end else {
            i += 1;
            continue;
        };
        let Some(elbl) = lua_tail_label_after(lines, le + 1) else {
            i += 1;
            continue;
        };
        let exit_goto = format!("goto {elbl}");
        let mut stack: Vec<bool> = Vec::new();
        let mut did = false;
        for line in &mut lines[i + 1..le] {
            let lt = line.trim().to_string();
            let in_inner_loop = stack.iter().any(|&b| b);
            if !in_inner_loop {
                if lt == exit_goto {
                    let li = lua_leading_spaces(line).to_string();
                    *line = format!("{li}break");
                    did = true;
                } else if line.contains(&format!(" then {exit_goto} end")) {
                    *line = line.replace(&format!(" then {exit_goto} end"), " then break end");
                    did = true;
                } else if line.contains(&format!("; {exit_goto} end")) {
                    *line = line.replace(&format!("; {exit_goto} end"), "; break end");
                    did = true;
                }
            }
            update_loop_stack(&mut stack, &lt);
        }
        if did {
            changed = true;
            if lua_count_goto(lines, &elbl) == 0
                && let Some(pos) = lines.iter().position(|l| l.trim() == format!("::{elbl}::"))
            {
                lines.remove(pos);
            }
        }
        i += 1;
    }
    changed
}

/// Rewrite `::L_X::; <body...>; if C1 then <pre1>; if C2 then ... if Ck then goto L_X end ... end end`
/// (a `repeat ... until` with short-circuiting `or` conditions that contain calls or
/// temporaries) into a flat `while true do <body>; if not C1 then break end; <pre1>; ... end`.
pub(super) fn polish_nested_if_back_goto_to_while(lines: &mut Vec<String>) -> bool {
    let mut i = 0;
    while i + 3 < lines.len() {
        let ind = lua_leading_spaces(&lines[i]).to_string();
        let Some(lbl) = lines[i][ind.len()..]
            .strip_prefix("::")
            .and_then(|s| s.strip_suffix("::"))
            .filter(|s| s.starts_with("L_") && s[2..].bytes().all(|b| b.is_ascii_digit()))
            .map(str::to_string)
        else {
            i += 1;
            continue;
        };
        let total_gotos = lua_count_goto(lines, &lbl);
        if total_gotos == 0 {
            i += 1;
            continue;
        }
        let target_suffix = format!(" then goto {lbl} end");
        // Find the LAST `if Ck then goto L_X end` after `i` within this block.
        let mut goto_line = None;
        for (k, l) in lines.iter().enumerate().skip(i + 1) {
            let kind = lua_leading_spaces(l).len();
            if kind < ind.len() {
                break;
            }
            if l.ends_with(&target_suffix) && l[kind..].starts_with("if ") {
                goto_line = Some(k);
            }
        }
        let Some(g) = goto_line else {
            i += 1;
            continue;
        };
        let leaf_ind_len = lua_leading_spaces(&lines[g]).len();
        if leaf_ind_len <= ind.len() || !(leaf_ind_len - ind.len()).is_multiple_of(4) {
            i += 1;
            continue;
        }
        let nesting = (leaf_ind_len - ind.len()) / 4;
        if g + nesting >= lines.len() {
            i += 1;
            continue;
        }
        // Verify lines[g+1..=g+nesting] are purely closing `end` lines stepping out to `ind`.
        let mut ends_ok = true;
        for step in 1..=nesting {
            let expected_ind = leaf_ind_len - step * 4;
            if lines[g + step] != format!("{}end", " ".repeat(expected_ind)) {
                ends_ok = false;
                break;
            }
        }
        if !ends_ok {
            i += 1;
            continue;
        }
        let e = g + nesting;

        // Walk backwards from `g` tracking block depth to find the exact `nesting`
        // enclosing `if <cond> then` headers (skipping any closed sibling blocks).
        let mut if_headers: Vec<(usize, String)> = Vec::with_capacity(nesting);
        let mut target_ind = leaf_ind_len - 4;
        let mut cur = g;
        let mut bdepth = 0i32;
        let mut headers_ok = true;
        while cur > i + 1 {
            cur -= 1;
            let l = &lines[cur];
            let lind = lua_leading_spaces(l).len();
            let t = l[lind..].trim();
            if lind < target_ind {
                headers_ok = false;
                break;
            }
            if bdepth == 0 && lind == target_ind {
                if t == "else" || t.starts_with("elseif ") {
                    headers_ok = false;
                    break;
                }
                if let Some(cond) = t.strip_prefix("if ").and_then(|s| s.strip_suffix(" then")) {
                    if_headers.push((cur, cond.to_string()));
                    if if_headers.len() == nesting {
                        break;
                    }
                    target_ind -= 4;
                    continue;
                }
                headers_ok = false;
                break;
            }
            // Going backwards: `end`/`until` increases depth, openers decrease depth.
            bdepth -= lua_block_delta(t);
            if bdepth < 0 {
                headers_ok = false;
                break;
            }
        }
        if !headers_ok || if_headers.len() != nesting {
            i += 1;
            continue;
        }
        if_headers.reverse();
        let if_start = if_headers[0].0;
        // All `goto L_X` in the function must lie inside `i+1..=g`.
        if lua_count_goto(&lines[i + 1..=g], &lbl) != total_gotos {
            i += 1;
            continue;
        }

        // Ensure no `break` at loop depth 0 inside `i+1..=e`, and no external labels.
        let mut stack: Vec<bool> = Vec::new();
        let mut has_outer_break = false;
        for l in &lines[i + 1..=e] {
            let t = l.trim();
            let in_inner_loop = stack.iter().any(|&b| b);
            if !in_inner_loop
                && (t == "break" || t == "do break end" || t.ends_with(" then break end") || t.contains("; break end"))
            {
                has_outer_break = true;
                break;
            }
            update_loop_stack(&mut stack, t);
        }
        if has_outer_break || lua_slice_has_external_label(lines, i + 1, e + 1) {
            i += 1;
            continue;
        }

        // Hoist any top-level `local` declared in `i+1..if_start` that is read
        // after `e` (before being overwritten) to right above `while true do`.
        // Reject only if a `local function` or `<close>` variable leaks.
        let mut local_leaks_unhoistable = false;
        let mut scope_end = lines.len();
        for (k, after) in lines.iter().enumerate().skip(e + 1) {
            let aind = lua_leading_spaces(after).len();
            let at = after.trim();
            if aind < ind.len()
                || (aind == ind.len()
                    && (at == "end" || at == "else" || at.starts_with("elseif ") || at.starts_with("until ")))
            {
                scope_end = k;
                break;
            }
        }
        let mut loop_locals: HashSet<String> = HashSet::new();
        for l in &lines[i + 1..if_start] {
            if lua_leading_spaces(l).len() == ind.len()
                && let Some(rest) = l[ind.len()..].strip_prefix("local ")
                && !rest.starts_with("function ")
                && !rest.contains(" <close>")
            {
                let lhs = rest.split_once(" = ").map_or(rest, |(l, _)| l);
                for v in lhs.split(',').map(str::trim) {
                    if is_lua_ident(v) {
                        loop_locals.insert(v.to_string());
                    }
                }
            }
        }
        let mut leaking_vars: HashSet<String> = HashSet::new();
        let mut redeclare_after_lines: Vec<usize> = Vec::new();
        for l in &lines[i + 1..if_start] {
            if lua_leading_spaces(l).len() == ind.len()
                && let Some(rest) = l[ind.len()..].strip_prefix("local ")
            {
                let is_unhoistable = rest.starts_with("function ") || rest.contains(" <close>");
                let lhs = rest
                    .strip_prefix("function ")
                    .and_then(|s| s.split('(').next())
                    .or_else(|| rest.split('=').next())
                    .unwrap_or("");
                for var in lhs.split(',') {
                    let vn = var.trim();
                    if is_lua_ident(vn) {
                        for (off, after) in lines[e + 1..scope_end].iter().enumerate() {
                            let at = after.trim();
                            if lua_leading_spaces(after).len() == ind.len() {
                                if let Some(lrest) = at.strip_prefix("local ")
                                    && !lrest.starts_with("function ")
                                {
                                    let (alhs, arhs) = lrest.split_once(" = ").unwrap_or((lrest, ""));
                                    if alhs.split(',').any(|av| av.trim() == vn) && !reads_name(arhs, vn) {
                                        break;
                                    }
                                }
                                // If `vn` is purely overwritten on the LHS of an assignment at `{ind}`
                                // whose LHS vars are all loop-locals (not read on RHS), re-declare
                                // that assignment with `local ` instead of hoisting `vn` out of the
                                // loop (which would break per-iteration upvalue capture and/or leak
                                // into outer-scope variables of the same name).
                                if !at.starts_with("local ")
                                    && let Some((alhs, arhs)) = at.split_once(" = ")
                                    && alhs.split(',').all(|av| {
                                        let t = av.trim();
                                        is_lua_ident(t) && loop_locals.contains(t) && !reads_name(arhs, t)
                                    })
                                    && alhs.split(',').any(|av| av.trim() == vn)
                                {
                                    let line_idx = e + 1 + off;
                                    if !redeclare_after_lines.contains(&line_idx) {
                                        redeclare_after_lines.push(line_idx);
                                    }
                                    break;
                                }
                            }
                            if reads_name(after, vn) {
                                if is_unhoistable {
                                    local_leaks_unhoistable = true;
                                } else {
                                    leaking_vars.insert(vn.to_string());
                                }
                                break;
                            }
                        }
                    }
                }
            }
        }
        if local_leaks_unhoistable {
            i += 1;
            continue;
        }
        // Apply `local ` prefix to pure post-loop overwrite lines (whose LHS are all loop-locals).
        for &ridx in &redeclare_after_lines {
            if !lines[ridx].starts_with(&format!("{ind}local ")) {
                let body = &lines[ridx][ind.len()..];
                lines[ridx] = format!("{ind}local {body}");
            }
        }
        let mut already_decl: HashSet<String> = HashSet::new();
        if !leaking_vars.is_empty() {
            let mut m = i;
            while m > 0 {
                m -= 1;
                let ml = &lines[m];
                let mind = lua_leading_spaces(ml);
                if mind.len() < ind.len() {
                    // Also include enclosing `for` loop variables and `function(...)`
                    // parameters so hoisting never shadows them inside the block.
                    let mt = ml.trim();
                    if let Some(rest) = mt.strip_prefix("for ")
                        && let Some(vars) = rest.split_once(" = ").or_else(|| rest.split_once(" in ")).map(|(v, _)| v)
                    {
                        for v in vars.split(',').map(str::trim) {
                            if is_lua_ident(v) {
                                already_decl.insert(v.to_string());
                            }
                        }
                    } else if let Some(pstart) = mt.find("function")
                        && let Some(open) = mt[pstart..].find('(')
                        && let Some(close) = mt[pstart + open + 1..].find(')')
                    {
                        let params = &mt[pstart + open + 1..pstart + open + 1 + close];
                        for v in params.split(',').map(str::trim) {
                            if is_lua_ident(v) {
                                already_decl.insert(v.to_string());
                            }
                        }
                    }
                    break;
                }
                if mind.len() == ind.len()
                    && let Some(rest) = ml.strip_prefix(&format!("{ind}local "))
                    && !rest.starts_with("function ")
                {
                    let lhs = rest.split_once(" = ").map_or(rest, |(l, _)| l);
                    for v in lhs.split(',').map(str::trim) {
                        if is_lua_ident(v) {
                            already_decl.insert(v.to_string());
                        }
                    }
                }
            }
        }

        let Some(leaf_cond) = lines[g][leaf_ind_len..]
            .strip_prefix("if ")
            .and_then(|s| s.strip_suffix(&target_suffix))
            .map(str::to_string)
        else {
            i += 1;
            continue;
        };
        let exit_lbl = lua_tail_label_after(lines, e + 1);

        let rewrite_exit = |mut line: String, stack: &mut Vec<bool>| -> String {
            let t = line.trim().to_string();
            if let Some(ref elbl) = exit_lbl {
                let exit_goto = format!("goto {elbl}");
                let in_inner_loop = stack.iter().any(|&b| b);
                if !in_inner_loop {
                    if t == exit_goto {
                        let li = lua_leading_spaces(&line).to_string();
                        line = format!("{li}break");
                    } else if line.contains(&format!(" then {exit_goto} end")) {
                        line = line.replace(&format!(" then {exit_goto} end"), " then break end");
                    } else if line.contains(&format!("; {exit_goto} end")) {
                        line = line.replace(&format!("; {exit_goto} end"), "; break end");
                    }
                }
            }
            update_loop_stack(stack, &t);
            line
        };

        let mut hoisted: Vec<String> = Vec::new();
        let mut pre_body: Vec<String> = Vec::with_capacity(if_start - (i + 1));
        for l in &lines[i + 1..if_start] {
            if !leaking_vars.is_empty()
                && lua_leading_spaces(l).len() == ind.len()
                && let Some(rest) = l.strip_prefix(&format!("{ind}local "))
                && !rest.starts_with("function ")
                && !rest.contains(" <close>")
            {
                if let Some((lhs, rhs)) = rest.split_once(" = ") {
                    let lhs_trim = lhs.trim();
                    if lhs_trim.split(',').all(|v| is_lua_ident(v.trim()))
                        && lhs_trim.split(',').any(|v| leaking_vars.contains(v.trim()))
                    {
                        let to_hoist: Vec<&str> = lhs_trim
                            .split(',')
                            .map(str::trim)
                            .filter(|v| already_decl.insert((*v).to_string()))
                            .collect();
                        if !to_hoist.is_empty() {
                            hoisted.push(format!("{ind}local {}", to_hoist.join(", ")));
                        }
                        pre_body.push(format!("{ind}{lhs_trim} = {rhs}"));
                        continue;
                    }
                } else {
                    let lhs_trim = rest.trim();
                    if !lhs_trim.is_empty()
                        && lhs_trim.split(',').all(|v| is_lua_ident(v.trim()))
                        && lhs_trim.split(',').any(|v| leaking_vars.contains(v.trim()))
                    {
                        let to_hoist: Vec<&str> = lhs_trim
                            .split(',')
                            .map(str::trim)
                            .filter(|v| already_decl.insert((*v).to_string()))
                            .collect();
                        if !to_hoist.is_empty() {
                            hoisted.push(format!("{ind}local {}", to_hoist.join(", ")));
                        }
                        continue;
                    }
                }
            }
            pre_body.push(l.clone());
        }

        let mut rep = Vec::with_capacity(hoisted.len() + e - i + 3);
        rep.extend(hoisted);
        if total_gotos > 1 {
            // Keep `::L_X::` right before `while true do` so `polish_while_gotos`
            // can eliminate the remaining `if C then goto L_X end` continue jumps.
            rep.push(format!("{ind}::{lbl}::"));
        }
        rep.push(format!("{ind}while true do"));
        let mut rstack: Vec<bool> = Vec::new();
        for l in pre_body {
            rep.push(rewrite_exit(format!("    {l}"), &mut rstack));
        }
        for (idx, (hdr_line, cond)) in if_headers.iter().enumerate() {
            let neg = negate_lua_cond(cond);
            rep.push(format!("{ind}    if {neg} then break end"));
            let seg_end = if idx + 1 < if_headers.len() {
                if_headers[idx + 1].0
            } else {
                g
            };
            let strip_spaces = idx * 4;
            for l in &lines[*hdr_line + 1..seg_end] {
                let reindented = if l.len() >= strip_spaces && l.as_bytes()[..strip_spaces].iter().all(|&b| b == b' ') {
                    l[strip_spaces..].to_string()
                } else {
                    l.clone()
                };
                rep.push(rewrite_exit(reindented, &mut rstack));
            }
        }
        let neg_leaf = negate_lua_cond(&leaf_cond);
        rep.push(format!("{ind}    if {neg_leaf} then break end"));
        rep.push(format!("{ind}end"));

        lines.splice(i..=e, rep);
        if let Some(elbl) = exit_lbl
            && lua_count_goto(lines, &elbl) == 0
            && let Some(pos) = lines.iter().position(|l| l.trim() == format!("::{elbl}::"))
        {
            lines.remove(pos);
        }
        return true;
    }
    false
}

/// Lua 5.1 does not support `goto` / `::label::`. For any remaining forward
/// `goto L_X ... ::L_X::` where all jumps to `L_X` are at loop-nesting depth 0
/// inside the same enclosing block (and no outer `break` would be captured),
/// wrap the span in `repeat ... until true` and replace `goto L_X` with `break`.
pub(super) fn polish_lua51_forward_gotos(lines: &mut Vec<String>) {
    for _ in 0..64 {
        let mut changed = polish_lua51_one_forward_goto(lines);
        if !changed && polish_lua51_top_if_goto(lines) {
            changed = true;
        }
        if !changed && polish_lua51_lift_loop_goto(lines) {
            changed = true;
        }
        if !changed && polish_lua51_lift_if_goto(lines) {
            changed = true;
        }
        if !changed && polish_lua51_back_goto_to_while(lines) {
            changed = true;
        }
        if !changed && polish_lua51_repeat_back_goto_to_while(lines) {
            changed = true;
        }
        if polish_while_gotos(lines) {
            changed = true;
        }
        if polish_do_loop_gotos(lines) {
            changed = true;
        }
        if polish_if_goto_to_while(lines) {
            changed = true;
        }
        if polish_goto_while_loop(lines) {
            changed = true;
        }
        if polish_repeat_until(lines) {
            changed = true;
        }
        if polish_nested_if_back_goto_to_while(lines) {
            changed = true;
        }
        if polish_loop_exit_gotos(lines) {
            changed = true;
        }
        if polish_if_tail_goto_to_else(lines) {
            changed = true;
        }
        if polish_if_goto_skip(lines) {
            changed = true;
        }
        if polish_merge_consecutive_if_gotos(lines) {
            changed = true;
        }
        let before_dead = lines.len();
        polish_dead_after_goto(lines);
        if lines.len() != before_dead {
            changed = true;
        }
        if !changed {
            break;
        }
    }
    polish_dead_after_goto(lines);
    polish_nonfinal_break(lines);
    polish_unused_labels(lines);
}

/// Lua 5.1 helper: lower a direct `{ind}if C then goto L_X end` followed by a
/// balanced span ending at `{ind}::L_X::` (even if the span contains outer `break`
/// statements or additional `goto L_X`s, which block `repeat ... until true`) into:
/// ```lua
/// <hoisted locals if read after ::L_X::>
/// if not (C) then
///     <span...>
/// end
/// ```
pub(super) fn polish_lua51_top_if_goto(lines: &mut Vec<String>) -> bool {
    let mut i = 0;
    while i + 1 < lines.len() {
        let ind = lua_leading_spaces(&lines[i]).to_string();
        let rest_line = &lines[i][ind.len()..];
        // Drop a bare `goto L_X` immediately before `::L_X::`.
        if let Some(lbl) = rest_line
            .strip_prefix("goto ")
            .filter(|s| s.starts_with("L_") && s[2..].bytes().all(|b| b.is_ascii_digit()))
            && lines[i + 1] == format!("{ind}::{lbl}::")
        {
            lines.remove(i);
            return true;
        }
        let Some(rest) = rest_line.strip_prefix("if ") else {
            i += 1;
            continue;
        };
        let Some((cond, lbl)) = rest
            .split_once(" then goto ")
            .and_then(|(c, r)| r.strip_suffix(" end").map(|l| (c.to_string(), l.to_string())))
        else {
            i += 1;
            continue;
        };
        if !lbl.starts_with("L_") || !lbl[2..].bytes().all(|b| b.is_ascii_digit()) {
            i += 1;
            continue;
        }
        let lbl_line = format!("{ind}::{lbl}::");
        // Scan forward at block depth 0 for `{ind}::{lbl}::` within the same enclosing block.
        let mut depth = 0i32;
        let mut target = None;
        for (k, l) in lines.iter().enumerate().skip(i + 1) {
            let kind = lua_leading_spaces(l).len();
            let t = l.trim();
            if depth == 0 {
                if l == &lbl_line {
                    target = Some(k);
                    break;
                }
                if kind < ind.len() {
                    break;
                }
                if kind == ind.len()
                    && (t == "end" || t == "else" || t.starts_with("elseif ") || t.starts_with("until "))
                {
                    break;
                }
            }
            depth += lua_block_delta(t);
            if depth < 0 {
                break;
            }
        }
        let Some(end_k) = target else {
            i += 1;
            continue;
        };
        if end_k == i + 1 {
            lines[i] = format!("{ind}if {cond} then end");
            if lua_count_goto(lines, &lbl) == 0 {
                lines.remove(end_k);
            }
            return true;
        }
        if lua_slice_has_external_label(lines, i + 1, end_k) {
            i += 1;
            continue;
        }
        // Check which top-level `local` declarations at `{ind}` in `i+1..end_k`
        // are read after `end_k` (within the enclosing scope) so we only hoist what leaks.
        let mut scope_end = lines.len();
        for (k, after) in lines.iter().enumerate().skip(end_k + 1) {
            let aind = lua_leading_spaces(after).len();
            let at = after.trim();
            if aind < ind.len()
                || (aind == ind.len()
                    && (at == "end" || at == "else" || at.starts_with("elseif ") || at.starts_with("until ")))
            {
                scope_end = k;
                break;
            }
        }
        let mut unhoistable_leak = false;
        let mut leaking_vars: HashSet<String> = HashSet::new();
        for l in &lines[i + 1..end_k] {
            if let Some(lrest) = l.strip_prefix(&format!("{ind}local ")) {
                let is_unhoistable = lrest.starts_with("function ") || lrest.contains(" <close>");
                let lhs = lrest
                    .strip_prefix("function ")
                    .and_then(|s| s.split('(').next())
                    .or_else(|| lrest.split('=').next())
                    .unwrap_or("");
                for v in lhs.split(',') {
                    let vn = v.trim();
                    if is_lua_ident(vn) {
                        for after in &lines[end_k + 1..scope_end] {
                            let at = after.trim();
                            if lua_leading_spaces(after).len() == ind.len()
                                && let Some(alrest) = at.strip_prefix("local ")
                                && !alrest.starts_with("function ")
                            {
                                let (alhs, arhs) = alrest.split_once(" = ").unwrap_or((alrest, ""));
                                if alhs.split(',').any(|av| av.trim() == vn) && !reads_name(arhs, vn) {
                                    break;
                                }
                            }
                            if reads_name(after, vn) {
                                if is_unhoistable {
                                    unhoistable_leak = true;
                                } else {
                                    leaking_vars.insert(vn.to_string());
                                }
                                break;
                            }
                        }
                    }
                }
            }
        }
        if unhoistable_leak {
            i += 1;
            continue;
        }
        let mut already_decl: HashSet<String> = HashSet::new();
        if !leaking_vars.is_empty() {
            let mut m = i;
            while m > 0 {
                m -= 1;
                let ml = &lines[m];
                let mind = lua_leading_spaces(ml);
                if mind.len() < ind.len() {
                    break;
                }
                if mind.len() == ind.len()
                    && let Some(lrest) = ml.strip_prefix(&format!("{ind}local "))
                    && !lrest.starts_with("function ")
                {
                    let lhs = lrest.split_once(" = ").map_or(lrest, |(l, _)| l);
                    for v in lhs.split(',').map(str::trim) {
                        if is_lua_ident(v) {
                            already_decl.insert(v.to_string());
                        }
                    }
                }
            }
        }
        let mut hoisted: Vec<String> = Vec::new();
        let mut body: Vec<String> = Vec::with_capacity(end_k - (i + 1));
        for l in &lines[i + 1..end_k] {
            if !leaking_vars.is_empty()
                && lua_leading_spaces(l).len() == ind.len()
                && let Some(lrest) = l.strip_prefix(&format!("{ind}local "))
                && !lrest.starts_with("function ")
                && !lrest.contains(" <close>")
            {
                if let Some((lhs, rhs)) = lrest.split_once(" = ") {
                    let lhs_trim = lhs.trim();
                    if lhs_trim.split(',').all(|v| is_lua_ident(v.trim()))
                        && lhs_trim.split(',').any(|v| leaking_vars.contains(v.trim()))
                    {
                        let to_hoist: Vec<&str> = lhs_trim
                            .split(',')
                            .map(str::trim)
                            .filter(|v| already_decl.insert((*v).to_string()))
                            .collect();
                        if !to_hoist.is_empty() {
                            hoisted.push(format!("{ind}local {}", to_hoist.join(", ")));
                        }
                        body.push(format!("{ind}{lhs_trim} = {rhs}"));
                        continue;
                    }
                } else {
                    let lhs_trim = lrest.trim();
                    if !lhs_trim.is_empty()
                        && lhs_trim.split(',').all(|v| is_lua_ident(v.trim()))
                        && lhs_trim.split(',').any(|v| leaking_vars.contains(v.trim()))
                    {
                        let to_hoist: Vec<&str> = lhs_trim
                            .split(',')
                            .map(str::trim)
                            .filter(|v| already_decl.insert((*v).to_string()))
                            .collect();
                        if !to_hoist.is_empty() {
                            hoisted.push(format!("{ind}local {}", to_hoist.join(", ")));
                        }
                        continue;
                    }
                }
            }
            body.push(l.clone());
        }
        let neg = negate_lua_cond(&cond);
        let mut rep = Vec::with_capacity(hoisted.len() + body.len() + 2);
        rep.extend(hoisted);
        rep.push(format!("{ind}if {neg} then"));
        for l in body {
            if l.contains('\n') {
                rep.push(format!("    {}", l.replace('\n', "\n    ")));
            } else {
                rep.push(format!("    {l}"));
            }
        }
        rep.push(format!("{ind}end"));
        lines.splice(i..end_k, rep);
        if lua_count_goto(lines, &lbl) == 0
            && let Some(pos) = lines.iter().position(|l| l == &lbl_line)
        {
            lines.remove(pos);
        }
        return true;
    }
    false
}

/// Lua 5.1 helper: lift a forward `goto L_X` that sits inside a loop
/// (`for`/`while`/`repeat ... until <cond>`) one loop level outward when
/// `::L_X::` lies strictly after the loop's end:
/// ```lua
/// local _b = false
/// <loop with `goto L_X` -> `_b = true; break`>
/// if _b then goto L_X end
/// ```
/// Subsequent fixpoint passes then turn `if _b then goto L_X end` into `break`
/// (if exiting an outer loop) or `if not _b then <rest> end` (if exiting an `if`).
fn polish_lua51_lift_loop_goto(lines: &mut Vec<String>) -> bool {
    let mut i = 0;
    while i < lines.len() {
        let ind = lua_leading_spaces(&lines[i]).to_string();
        let t = lines[i][ind.len()..].trim();
        let is_loop = (t.starts_with("while ") && t.ends_with(" do"))
            || (t.starts_with("for ") && t.ends_with(" do"))
            || t == "repeat";
        if !is_loop {
            i += 1;
            continue;
        }
        // Find matching `end` / `until ...` at `ind`.
        let mut depth = 1i32;
        let mut loop_end = None;
        for (k, l) in lines.iter().enumerate().skip(i + 1) {
            depth += lua_block_delta(l.trim());
            if depth == 0 && lua_leading_spaces(l).len() == ind.len() {
                loop_end = Some(k);
                break;
            }
        }
        let Some(le) = loop_end else {
            i += 1;
            continue;
        };
        // Find a `goto L_X` at loop depth 0 inside `i+1..le` whose `::L_X::` is after `le`.
        let mut stack: Vec<bool> = Vec::new();
        let mut found_lbl: Option<String> = None;
        for l in &lines[i + 1..le] {
            let lt = l.trim();
            if !stack.iter().any(|&b| b)
                && let Some(pos) = l.find("goto L_")
            {
                let rest = &l[pos + 5..];
                let lbl: String = rest.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
                if lbl.starts_with("L_")
                    && lbl[2..].bytes().all(|b| b.is_ascii_digit())
                    && !(i > 0 && lines[i - 1].trim() == format!("::{lbl}::"))
                    && lines[..i]
                        .iter()
                        .chain(&lines[le + 1..])
                        .any(|al| al.trim() == format!("::{lbl}::"))
                {
                    found_lbl = Some(lbl);
                    break;
                }
            }
            update_loop_stack(&mut stack, lt);
        }
        let Some(lbl) = found_lbl else {
            i += 1;
            continue;
        };
        let needle = format!("goto {lbl}");
        let mut flag = "_b".to_string();
        let mut n = 1usize;
        while lines.iter().any(|l| reads_name(l, &flag)) {
            flag = format!("_b{n}");
            n += 1;
        }
        let mut stack2: Vec<bool> = Vec::new();
        let mut rep: Vec<String> = Vec::with_capacity(le - i + 4);
        rep.push(format!("{ind}local {flag} = false"));
        rep.push(lines[i].clone());
        let mut did = false;
        for l in &lines[i + 1..le] {
            let lt = l.trim();
            if !stack2.iter().any(|&b| b) {
                if lt == needle {
                    let li = lua_leading_spaces(l);
                    rep.push(format!("{li}{flag} = true"));
                    rep.push(format!("{li}break"));
                    did = true;
                    update_loop_stack(&mut stack2, lt);
                    continue;
                } else if l.contains(&format!(" then {needle} end")) {
                    rep.push(l.replace(&format!(" then {needle} end"), &format!(" then {flag} = true; break end")));
                    did = true;
                    update_loop_stack(&mut stack2, lt);
                    continue;
                } else if l.contains(&format!("; {needle} end")) {
                    rep.push(l.replace(&format!("; {needle} end"), &format!("; {flag} = true; break end")));
                    did = true;
                    update_loop_stack(&mut stack2, lt);
                    continue;
                }
            }
            rep.push(l.clone());
            update_loop_stack(&mut stack2, lt);
        }
        if !did {
            i += 1;
            continue;
        }
        rep.push(lines[le].clone());
        rep.push(format!("{ind}if {flag} then {needle} end"));
        lines.splice(i..=le, rep);
        return true;
    }
    false
}

/// Merge consecutive `{ind}if C1 then goto L_X end` and
/// `{ind}if C2 then goto L_X end` targeting the same label into
/// `{ind}if C1 or C2 then goto L_X end`.
fn polish_merge_consecutive_if_gotos(lines: &mut Vec<String>) -> bool {
    let mut i = 0;
    while i + 1 < lines.len() {
        let ind = lua_leading_spaces(&lines[i]);
        if lua_leading_spaces(&lines[i + 1]).len() == ind.len()
            && let Some(r1) = lines[i][ind.len()..].strip_prefix("if ")
            && let Some((c1, l1)) = r1
                .split_once(" then goto ")
                .and_then(|(c, r)| r.strip_suffix(" end").map(|l| (c, l)))
            && let Some(r2) = lines[i + 1][ind.len()..].strip_prefix("if ")
            && let Some((c2, l2)) = r2
                .split_once(" then goto ")
                .and_then(|(c, r)| r.strip_suffix(" end").map(|l| (c, l)))
            && l1 == l2
            && l1.starts_with("L_")
            && l1[2..].bytes().all(|b| b.is_ascii_digit())
        {
            let combined = format!("{ind}if {} or {} then goto {l1} end", c1, c2);
            lines[i] = combined;
            lines.remove(i + 1);
            return true;
        }
        i += 1;
    }
    false
}

/// Lua 5.1 helper: turn a balanced `{ind}::L_X:: ... {ind}goto L_X` (when `L_X`
/// has no other jumps) into `while true do ... end`. If the body contains any
/// loop-depth-0 `break` (targeting an enclosing loop), preserve it via a boolean
/// flag (`local _b = false; while true do ... _b = true; break ... end; if _b then break end`).
pub(super) fn polish_lua51_back_goto_to_while(lines: &mut Vec<String>) -> bool {
    let mut i = 0;
    while i + 1 < lines.len() {
        let ind = lua_leading_spaces(&lines[i]).to_string();
        let Some(lbl) = lines[i][ind.len()..]
            .strip_prefix("::")
            .and_then(|s| s.strip_suffix("::"))
            .filter(|s| s.starts_with("L_") && s[2..].bytes().all(|b| b.is_ascii_digit()))
            .map(str::to_string)
        else {
            i += 1;
            continue;
        };
        if lua_count_goto(lines, &lbl) != 1 {
            i += 1;
            continue;
        }
        let back_line = format!("{ind}goto {lbl}");
        let mut depth = 0i32;
        let mut end_idx = None;
        for (k, l) in lines.iter().enumerate().skip(i + 1) {
            let t = l.trim();
            if depth == 0 {
                if l == &back_line {
                    end_idx = Some(k);
                    break;
                }
                if lua_leading_spaces(l).len() < ind.len() {
                    break;
                }
                if lua_leading_spaces(l).len() == ind.len()
                    && (t == "end" || t == "else" || t.starts_with("elseif ") || t.starts_with("until "))
                {
                    break;
                }
            }
            depth += lua_block_delta(t);
            if depth < 0 {
                break;
            }
        }
        let Some(j) = end_idx else {
            i += 1;
            continue;
        };
        if lua_slice_has_external_label(lines, i + 1, j) {
            i += 1;
            continue;
        }
        let mut stack: Vec<bool> = Vec::new();
        let mut has_outer_break = false;
        for l in &lines[i + 1..j] {
            let t = l.trim();
            if !stack.iter().any(|&b| b)
                && (t == "break" || t == "do break end" || t.ends_with(" then break end") || t.contains("; break end"))
            {
                has_outer_break = true;
                break;
            }
            update_loop_stack(&mut stack, t);
        }
        // Hoist any top-level `local` in `i+1..j` that is read after `j`.
        let mut scope_end = lines.len();
        for (k, after) in lines.iter().enumerate().skip(j + 1) {
            let aind = lua_leading_spaces(after).len();
            let at = after.trim();
            if aind < ind.len()
                || (aind == ind.len()
                    && (at == "end" || at == "else" || at.starts_with("elseif ") || at.starts_with("until ")))
            {
                scope_end = k;
                break;
            }
        }
        let mut unhoistable = false;
        let mut leaking: HashSet<String> = HashSet::new();
        for l in &lines[i + 1..j] {
            if let Some(lrest) = l.strip_prefix(&format!("{ind}local ")) {
                let bad = lrest.starts_with("function ") || lrest.contains(" <close>");
                let lhs = lrest
                    .strip_prefix("function ")
                    .and_then(|s| s.split('(').next())
                    .or_else(|| lrest.split('=').next())
                    .unwrap_or("");
                for v in lhs.split(',').map(str::trim) {
                    if is_lua_ident(v) && lines[j + 1..scope_end].iter().any(|a| reads_name(a, v)) {
                        if bad {
                            unhoistable = true;
                        } else {
                            leaking.insert(v.to_string());
                        }
                    }
                }
            }
        }
        if unhoistable {
            i += 1;
            continue;
        }
        let mut hoisted: Vec<String> = Vec::new();
        let mut body_src: Vec<String> = Vec::with_capacity(j - (i + 1));
        for l in &lines[i + 1..j] {
            if !leaking.is_empty()
                && lua_leading_spaces(l).len() == ind.len()
                && let Some(lrest) = l.strip_prefix(&format!("{ind}local "))
                && !lrest.starts_with("function ")
                && !lrest.contains(" <close>")
                && let Some((lhs, rhs)) = lrest.split_once(" = ")
            {
                let lt = lhs.trim();
                if lt.split(',').all(|v| is_lua_ident(v.trim())) && lt.split(',').any(|v| leaking.contains(v.trim())) {
                    hoisted.push(format!("{ind}local {lt}"));
                    body_src.push(format!("{ind}{lt} = {rhs}"));
                    continue;
                }
            }
            body_src.push(l.clone());
        }
        let mut rep = Vec::with_capacity(hoisted.len() + body_src.len() + 4);
        rep.extend(hoisted);
        let flag = if has_outer_break {
            let mut f = "_b".to_string();
            let mut n = 1usize;
            while lines.iter().any(|l| reads_name(l, &f)) {
                f = format!("_b{n}");
                n += 1;
            }
            rep.push(format!("{ind}local {f} = false"));
            Some(f)
        } else {
            None
        };
        rep.push(format!("{ind}while true do"));
        let mut stack2: Vec<bool> = Vec::new();
        for l in body_src {
            let t = l.trim().to_string();
            if let Some(ref f) = flag
                && !stack2.iter().any(|&b| b)
            {
                if t == "break" || t == "do break end" {
                    let li = lua_leading_spaces(&l);
                    rep.push(format!("    {li}{f} = true"));
                    rep.push(format!("    {li}break"));
                    update_loop_stack(&mut stack2, &t);
                    continue;
                } else if l.contains(" then break end") {
                    rep.push(format!("    {}", l.replace(" then break end", &format!(" then {f} = true; break end"))));
                    update_loop_stack(&mut stack2, &t);
                    continue;
                } else if l.contains("; break end") {
                    rep.push(format!("    {}", l.replace("; break end", &format!("; {f} = true; break end"))));
                    update_loop_stack(&mut stack2, &t);
                    continue;
                }
            }
            if l.contains('\n') {
                rep.push(format!("    {}", l.replace('\n', "\n    ")));
            } else {
                rep.push(format!("    {l}"));
            }
            update_loop_stack(&mut stack2, &t);
        }
        rep.push(format!("{ind}end"));
        if let Some(f) = flag {
            rep.push(format!("{ind}if {f} then break end"));
        }
        lines.splice(i..=j, rep);
        return true;
    }
    false
}

/// Lua 5.1 helper: turn `{ind}::L_X::; {ind}repeat <body...>; {ind}    goto L_X; {ind}until true`
/// into `{ind}[::L_X::;] {ind}while true do <body...> {ind}end`. Because `break`
/// exits both `repeat ... until true` and `while true do ... end` to the exact same
/// target, this is semantically identical and lets `polish_while_gotos` eliminate
/// any remaining `goto L_X` inside the loop.
pub(super) fn polish_lua51_repeat_back_goto_to_while(lines: &mut Vec<String>) -> bool {
    let mut i = 0;
    while i + 3 < lines.len() {
        let ind = lua_leading_spaces(&lines[i]).to_string();
        let Some(lbl) = lines[i][ind.len()..]
            .strip_prefix("::")
            .and_then(|s| s.strip_suffix("::"))
            .filter(|s| s.starts_with("L_") && s[2..].bytes().all(|b| b.is_ascii_digit()))
            .map(str::to_string)
        else {
            i += 1;
            continue;
        };
        if lines[i + 1] != format!("{ind}repeat") {
            i += 1;
            continue;
        }
        let mut depth = 1i32;
        let mut rep_end = None;
        for (k, l) in lines.iter().enumerate().skip(i + 2) {
            depth += lua_block_delta(l.trim());
            if depth == 0 && l == &format!("{ind}until true") {
                rep_end = Some(k);
                break;
            }
            if depth < 0 {
                break;
            }
        }
        let Some(re) = rep_end else {
            i += 1;
            continue;
        };
        if re > i + 2 && lines[re - 1] == format!("{ind}    goto {lbl}") {
            lines[i + 1] = format!("{ind}while true do");
            lines[re] = format!("{ind}end");
            lines.remove(re - 1);
            if lua_count_goto(lines, &lbl) == 0 {
                lines.remove(i);
            }
            return true;
        }
        i += 1;
    }
    false
}

/// Lua 5.1 helper: lift a forward `goto L_X` inside an `if ... then ... end`
/// block (when that block couldn't be wrapped in `repeat ... until true`, e.g.
/// because it contains an outer `break`) one `if`-level outward:
/// ```lua
/// local _b = false
/// if ... then
///     ...
///     if C then
///         _b = true
///     else
///         <rest of branch>
///     end
/// end
/// if _b then goto L_X end
/// ```
pub(super) fn polish_lua51_lift_if_goto(lines: &mut Vec<String>) -> bool {
    let mut i = 0;
    while i < lines.len() {
        let ind = lua_leading_spaces(&lines[i]).to_string();
        let t = lines[i][ind.len()..].trim();
        if !(t == "do" || (t.starts_with("if ") && t.ends_with(" then"))) {
            i += 1;
            continue;
        }
        // Find matching `end` at `ind`.
        let mut depth = 1i32;
        let mut if_end = None;
        for (k, l) in lines.iter().enumerate().skip(i + 1) {
            depth += lua_block_delta(l.trim());
            if depth == 0 && l == &format!("{ind}end") {
                if_end = Some(k);
                break;
            }
        }
        let Some(ie) = if_end else {
            i += 1;
            continue;
        };
        let branch_ind = format!("{ind}    ");
        // Find a direct child line at `branch_ind` inside `i+1..ie` that is
        // `if C then [assign; ]goto L_X end` (or bare `goto L_X`) whose `::L_X::` is outside `i..=ie`.
        struct LiftHit {
            line: usize,
            lbl: String,
            cond: Option<(String, Option<String>)>,
        }
        let mut hit: Option<LiftHit> = None;
        for (k, l) in lines.iter().enumerate().take(ie).skip(i + 1) {
            if lua_leading_spaces(l).len() != branch_ind.len() {
                continue;
            }
            let lt = &l[branch_ind.len()..];
            if let Some(rest) = lt.strip_prefix("if ")
                && let Some((cond, lbl)) = rest
                    .split_once(" then goto ")
                    .and_then(|(c, r)| r.strip_suffix(" end").map(|l| (c.to_string(), l.to_string())))
                && lbl.starts_with("L_")
                && lbl[2..].bytes().all(|b| b.is_ascii_digit())
                && lines[..i]
                    .iter()
                    .chain(&lines[ie + 1..])
                    .any(|al| al.trim() == format!("::{lbl}::"))
            {
                hit = Some(LiftHit { line: k, lbl, cond: Some((cond, None)) });
                break;
            }
            if let Some(rest) = lt.strip_prefix("if ")
                && let Some((head, lbl)) = rest
                    .rsplit_once("; goto ")
                    .and_then(|(h, r)| r.strip_suffix(" end").map(|l| (h, l.to_string())))
                && let Some((cond, assign)) = head.split_once(" then ")
                && lbl.starts_with("L_")
                && lbl[2..].bytes().all(|b| b.is_ascii_digit())
                && lines[..i]
                    .iter()
                    .chain(&lines[ie + 1..])
                    .any(|al| al.trim() == format!("::{lbl}::"))
            {
                hit = Some(LiftHit {
                    line: k,
                    lbl,
                    cond: Some((cond.to_string(), Some(assign.to_string()))),
                });
                break;
            }
            if let Some(lbl) = lt
                .strip_prefix("goto ")
                .filter(|s| s.starts_with("L_") && s[2..].bytes().all(|b| b.is_ascii_digit()))
                .map(str::to_string)
                && lines[..i]
                    .iter()
                    .chain(&lines[ie + 1..])
                    .any(|al| al.trim() == format!("::{lbl}::"))
            {
                hit = Some(LiftHit { line: k, lbl, cond: None });
                break;
            }
        }
        let Some(LiftHit { line: g, lbl, cond: cond_opt }) = hit else {
            i += 1;
            continue;
        };
        // Find where the branch containing `g` ends (next line at `ind` that is `else`/`elseif`/`end`).
        let mut branch_end = ie;
        for (k, l) in lines.iter().enumerate().take(ie + 1).skip(g + 1) {
            if lua_leading_spaces(l).len() == ind.len() {
                let lt = l.trim();
                if lt == "end" || lt == "else" || lt.starts_with("elseif ") {
                    branch_end = k;
                    break;
                }
            }
        }
        if lua_slice_has_external_label(lines, g + 1, branch_end) {
            i += 1;
            continue;
        }
        let mut flag = "_b".to_string();
        let mut n = 1usize;
        while lines.iter().any(|l| reads_name(l, &flag)) {
            flag = format!("_b{n}");
            n += 1;
        }
        let mut rep: Vec<String> = Vec::with_capacity(ie - i + 6);
        rep.push(format!("{ind}local {flag} = false"));
        rep.extend_from_slice(&lines[i..g]);
        if let Some((cond, assign_opt)) = cond_opt {
            if g + 1 == branch_end {
                if let Some(assign) = assign_opt {
                    rep.push(format!("{branch_ind}if {cond} then {assign}; {flag} = true end"));
                } else {
                    rep.push(format!("{branch_ind}if {cond} then {flag} = true end"));
                }
            } else {
                rep.push(format!("{branch_ind}if {cond} then"));
                if let Some(assign) = assign_opt {
                    rep.push(format!("{branch_ind}    {assign}"));
                }
                rep.push(format!("{branch_ind}    {flag} = true"));
                rep.push(format!("{branch_ind}else"));
                for l in &lines[g + 1..branch_end] {
                    rep.push(format!("    {l}"));
                }
                rep.push(format!("{branch_ind}end"));
            }
        } else {
            rep.push(format!("{branch_ind}{flag} = true"));
        }
        rep.extend_from_slice(&lines[branch_end..=ie]);
        rep.push(format!("{ind}if {flag} then goto {lbl} end"));
        lines.splice(i..=ie, rep);
        return true;
    }
    false
}

fn polish_lua51_one_forward_goto(lines: &mut Vec<String>) -> bool {
    for cur_j in 0..lines.len() {
        let j = cur_j;
        let ind = lua_leading_spaces(&lines[j]).to_string();
        let Some(lbl) = lines[j][ind.len()..]
            .strip_prefix("::")
            .and_then(|s| s.strip_suffix("::"))
            .filter(|s| s.starts_with("L_") && s[2..].bytes().all(|b| b.is_ascii_digit()))
            .map(str::to_string)
        else {
            continue;
        };
        let needle = format!("goto {lbl}");
        let mut goto_indices = Vec::new();
        for (k, l) in lines.iter().enumerate() {
            let mut s = l.as_str();
            while let Some(pos) = s.find(&needle) {
                let after = &s[pos + needle.len()..];
                if !after.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
                    goto_indices.push(k);
                    break;
                }
                s = after;
            }
        }
        if goto_indices.is_empty() {
            lines.remove(j);
            return true;
        }
        // Only handle strictly forward jumps to `::L_X::`.
        if goto_indices.iter().any(|&k| k >= j) {
            continue;
        }
        let earliest = goto_indices[0];
        // If every `goto L_X` lives inside an `if`/`elseif`/`else` branch whose
        // closing `end`/`else`/`elseif` reaches `::L_X::` directly via
        // `lua_tail_label_after`, lower inside that inner branch (`eff_ind`,
        // `eff_end`) instead of walking out to `::L_X::`'s outer indent!
        let mut eff_ind = ind.clone();
        let mut eff_end = j;
        let mut drop_label_at_end = true;
        {
            let mut try_ind_len = lua_leading_spaces(&lines[earliest]).len();
            while try_ind_len > ind.len() {
                let try_ind = " ".repeat(try_ind_len);
                // Walk back from `earliest` to the start of the enclosing statement at `try_ind`.
                let mut s = earliest;
                while s > 0 {
                    let hl = &lines[s];
                    let hind = lua_leading_spaces(hl);
                    if hind.len() > try_ind_len {
                        s -= 1;
                        continue;
                    }
                    if hind.len() == try_ind_len && (hl.trim() == "else" || hl.trim().starts_with("elseif ")) {
                        s -= 1;
                        continue;
                    }
                    break;
                }
                if lua_leading_spaces(&lines[s]).len() == try_ind_len {
                    // Find where the branch containing `s` (at indent `try_ind_len`) ends.
                    let mut be = None;
                    for (k, l) in lines.iter().enumerate().take(j + 1).skip(s) {
                        let kl = lua_leading_spaces(l).len();
                        if kl < try_ind_len {
                            be = Some(k);
                            break;
                        }
                    }
                    if let Some(b_end) = be
                        && goto_indices.iter().all(|&gk| gk >= s && gk < b_end)
                        && lua_tail_label_after(lines, b_end).as_deref() == Some(lbl.as_str())
                    {
                        eff_ind = try_ind;
                        eff_end = b_end;
                        drop_label_at_end = false;
                        break;
                    }
                }
                if try_ind_len < 4 {
                    break;
                }
                try_ind_len -= 4;
            }
        }
        // All lines between `earliest` and `eff_end` must stay inside the same enclosing block.
        if lines[earliest..eff_end].iter().any(|l| lua_leading_spaces(l).len() < eff_ind.len()) {
            continue;
        }
        // Walk `start_stmt` back to the enclosing statement at `{eff_ind}`.
        let mut start_stmt = earliest;
        while start_stmt > 0 {
            let hl = &lines[start_stmt];
            let hind = lua_leading_spaces(hl);
            if hind.len() > eff_ind.len() {
                start_stmt -= 1;
                continue;
            }
            if hind.len() == eff_ind.len() {
                let ht = hl.trim();
                if ht == "else" || ht.starts_with("elseif ") {
                    start_stmt -= 1;
                    continue;
                }
            }
            break;
        }
        if lua_leading_spaces(&lines[start_stmt]).len() != eff_ind.len() {
            continue;
        }
        if lua_slice_has_external_label(lines, start_stmt, eff_end) {
            continue;
        }
        // Verify `lines[start_stmt..eff_end]` is block-balanced so wrapping it in
        // `repeat ... until true` (or splitting at `guard_end`) never crosses an
        // unclosed `if`/`for`/`while`/`do` block.
        {
            let mut bd = 0i32;
            let mut balanced_span = true;
            for l in &lines[start_stmt..eff_end] {
                let lt = l.trim();
                if bd == 0 && (lt == "else" || lt.starts_with("elseif ")) {
                    balanced_span = false;
                    break;
                }
                bd += lua_block_delta(lt);
                if bd < 0 {
                    balanced_span = false;
                    break;
                }
            }
            if !balanced_span || bd != 0 {
                continue;
            }
        }
        let ind = eff_ind;
        let j = eff_end;
        // Check that every `goto L_X` in `start_stmt..j` is at loop depth 0
        // and no `break` at loop depth 0 would be captured by `repeat ... until true`.
        let mut stack: Vec<bool> = Vec::new();
        let mut safe = true;
        for (k, l) in lines.iter().enumerate().take(j).skip(start_stmt) {
            let t = l.trim();
            let in_inner_loop = stack.iter().any(|&b| b);
            if goto_indices.contains(&k) && in_inner_loop {
                safe = false;
                break;
            }
            if !in_inner_loop
                && (t == "break" || t == "do break end" || t.ends_with(" then break end") || t.contains("; break end"))
            {
                safe = false;
                break;
            }
            update_loop_stack(&mut stack, t);
        }
        // If `repeat ... until true` was blocked ONLY by an outer `break` in the
        // tail `guard_end+1..j` (not by `goto L_X` inside an inner loop or a `break`
        // inside `start_stmt..=guard_end`), split at `guard_end` (the end of the
        // top-level statement containing the last `goto L_X`):
        //   local _j = false
        //   repeat <start_stmt..=guard_end with `goto L_X` -> `_j = true; break`> until true
        //   if not _j then <guard_end+1..j> end
        // When there is a single tail `if C then goto L_X end`, skip the `repeat` wrapper.
        if !safe
            && let Some(&last_g) = goto_indices.last()
        {
            // Walk forward from `start_stmt` over top-level statements until we pass `last_g`.
            let mut guard_end = start_stmt;
            let mut gd = lua_block_delta(lines[start_stmt].trim());
            while (gd > 0 || guard_end < last_g) && guard_end + 1 < j {
                guard_end += 1;
                gd += lua_block_delta(lines[guard_end].trim());
            }
            if gd == 0 && guard_end >= last_g && guard_end + 1 < j && !lua_slice_has_external_label(lines, guard_end + 1, j) {
                let mut gstack: Vec<bool> = Vec::new();
                let mut guard_ok = true;
                for (k, l) in lines.iter().enumerate().take(guard_end + 1).skip(start_stmt) {
                    let t = l.trim();
                    let in_loop = gstack.iter().any(|&b| b);
                    if goto_indices.contains(&k) && in_loop {
                        guard_ok = false;
                        break;
                    }
                    if !in_loop
                        && (t == "break" || t == "do break end" || t.ends_with(" then break end") || t.contains("; break end"))
                    {
                        guard_ok = false;
                        break;
                    }
                    update_loop_stack(&mut gstack, t);
                }
                if guard_ok && !lua_slice_has_external_label(lines, start_stmt, guard_end + 1) {
                    let single_tail = goto_indices.len() == 1
                        && lines[last_g + 1..=guard_end].iter().all(|l| l.trim() == "end")
                        && lines[last_g].trim().starts_with("if ")
                        && lines[last_g].ends_with(&format!(" then {needle} end"));
                    let mut already_decl: HashSet<String> = HashSet::new();
                    let mut m = start_stmt;
                    while m > 0 {
                        m -= 1;
                        let ml = &lines[m];
                        let mind = lua_leading_spaces(ml);
                        if mind.len() < ind.len() {
                            break;
                        }
                        if mind.len() == ind.len()
                            && let Some(rest) = ml.strip_prefix(&format!("{ind}local "))
                            && !rest.starts_with("function ")
                        {
                            let lhs = rest.split_once(" = ").map_or(rest, |(l, _)| l);
                            for v in lhs.split(',').map(str::trim) {
                                if is_lua_ident(v) {
                                    already_decl.insert(v.to_string());
                                }
                            }
                        }
                    }
                    let hoist_locals_from = |slice: &[String], already: &mut HashSet<String>, hoisted: &mut Vec<String>| -> Vec<String> {
                        let mut out_body = Vec::with_capacity(slice.len());
                        for l in slice {
                            if lua_leading_spaces(l).len() == ind.len()
                                && let Some(rest) = l.strip_prefix(&format!("{ind}local "))
                                && !rest.starts_with("function ")
                                && !rest.contains(" <close>")
                            {
                                if let Some((lhs, rhs)) = rest.split_once(" = ") {
                                    let lhs_trim = lhs.trim();
                                    if lhs_trim.split(',').all(|v| is_lua_ident(v.trim())) {
                                        let to_hoist: Vec<&str> = lhs_trim
                                            .split(',')
                                            .map(str::trim)
                                            .filter(|v| already.insert((*v).to_string()))
                                            .collect();
                                        if !to_hoist.is_empty() {
                                            hoisted.push(format!("{ind}local {}", to_hoist.join(", ")));
                                        }
                                        out_body.push(format!("{ind}{lhs_trim} = {rhs}"));
                                        continue;
                                    }
                                } else {
                                    let lhs_trim = rest.trim();
                                    if !lhs_trim.is_empty() && lhs_trim.split(',').all(|v| is_lua_ident(v.trim())) {
                                        let to_hoist: Vec<&str> = lhs_trim
                                            .split(',')
                                            .map(str::trim)
                                            .filter(|v| already.insert((*v).to_string()))
                                            .collect();
                                        if !to_hoist.is_empty() {
                                            hoisted.push(format!("{ind}local {}", to_hoist.join(", ")));
                                        }
                                        continue;
                                    }
                                }
                            }
                            out_body.push(l.clone());
                        }
                        out_body
                    };
                    let mut hoisted: Vec<String> = Vec::new();
                    let guard_body = if single_tail {
                        lines[start_stmt..=guard_end].to_vec()
                    } else {
                        hoist_locals_from(&lines[start_stmt..=guard_end], &mut already_decl, &mut hoisted)
                    };
                    let tail_body = hoist_locals_from(&lines[guard_end + 1..j], &mut already_decl, &mut hoisted);
                    let mut flag = "_j".to_string();
                    let mut n = 1usize;
                    while lines.iter().any(|l| reads_name(l, &flag)) {
                        flag = format!("_j{n}");
                        n += 1;
                    }
                    let mut rep = Vec::with_capacity(hoisted.len() + j - start_stmt + 6);
                    rep.extend(hoisted);
                    rep.push(format!("{ind}local {flag} = false"));
                    if single_tail {
                        for (off, l) in guard_body.into_iter().enumerate() {
                            if start_stmt + off == last_g {
                                rep.push(l.replace(&format!(" then {needle} end"), &format!(" then {flag} = true end")));
                            } else {
                                rep.push(l);
                            }
                        }
                    } else {
                        rep.push(format!("{ind}repeat"));
                        for l in guard_body {
                            let t = l.trim();
                            if t == needle {
                                let li = lua_leading_spaces(&l);
                                rep.push(format!("    {li}{flag} = true"));
                                rep.push(format!("    {li}break"));
                            } else if l.contains(&format!(" then {needle} end")) {
                                rep.push(format!("    {}", l.replace(&format!(" then {needle} end"), &format!(" then {flag} = true; break end"))));
                            } else if l.contains(&format!("; {needle} end")) {
                                rep.push(format!("    {}", l.replace(&format!("; {needle} end"), &format!("; {flag} = true; break end"))));
                            } else {
                                rep.push(format!("    {l}"));
                            }
                        }
                        rep.push(format!("{ind}until true"));
                    }
                    rep.push(format!("{ind}if not {flag} then"));
                    for l in tail_body {
                        rep.push(format!("    {l}"));
                    }
                    rep.push(format!("{ind}end"));
                    if drop_label_at_end {
                        lines.splice(start_stmt..=j, rep);
                    } else {
                        lines.splice(start_stmt..j, rep);
                        if lua_count_goto(lines, &lbl) == 0
                            && let Some(pos) = lines.iter().position(|l| l.trim() == format!("::{lbl}::"))
                        {
                            lines.remove(pos);
                        }
                    }
                    return true;
                }
            }
            // General flag-break out of a single-shot `repeat ... until true` block:
            // when all `goto L_X` sit inside a `{ind}repeat ... {ind}until true` at
            // `start_stmt..=rep_end` (not inside any deeper loop inside that `repeat`),
            // rewrite each `goto L_X` to `_j = true; break` and guard `rep_end+1..j`
            // with `if not _j then ... end`.
            if lines[start_stmt] == format!("{ind}repeat") {
                let mut rd = 1i32;
                let mut rep_end = None;
                for (k, l) in lines.iter().enumerate().take(j).skip(start_stmt + 1) {
                    rd += lua_block_delta(l.trim());
                    if rd == 0 && l == &format!("{ind}until true") {
                        rep_end = Some(k);
                        break;
                    }
                }
                if let Some(re) = rep_end
                    && re + 1 < j
                    && goto_indices.iter().all(|&gk| gk > start_stmt && gk < re)
                    && !lua_slice_has_external_label(lines, re + 1, j)
                {
                    let mut rstack: Vec<bool> = Vec::new();
                    let mut all_top_of_rep = true;
                    for (k, l) in lines.iter().enumerate().take(re).skip(start_stmt + 1) {
                        if goto_indices.contains(&k) && rstack.iter().any(|&b| b) {
                            all_top_of_rep = false;
                            break;
                        }
                        update_loop_stack(&mut rstack, l.trim());
                    }
                    if all_top_of_rep {
                        let mut already_decl: HashSet<String> = HashSet::new();
                        let mut m = start_stmt;
                        while m > 0 {
                            m -= 1;
                            let ml = &lines[m];
                            let mind = lua_leading_spaces(ml);
                            if mind.len() < ind.len() {
                                break;
                            }
                            if mind.len() == ind.len()
                                && let Some(rest) = ml.strip_prefix(&format!("{ind}local "))
                                && !rest.starts_with("function ")
                            {
                                let lhs = rest.split_once(" = ").map_or(rest, |(l, _)| l);
                                for v in lhs.split(',').map(str::trim) {
                                    if is_lua_ident(v) {
                                        already_decl.insert(v.to_string());
                                    }
                                }
                            }
                        }
                        let mut hoisted: Vec<String> = Vec::new();
                        let mut tail_body: Vec<String> = Vec::with_capacity(j - (re + 1));
                        for l in &lines[re + 1..j] {
                            if lua_leading_spaces(l).len() == ind.len()
                                && let Some(rest) = l.strip_prefix(&format!("{ind}local "))
                                && !rest.starts_with("function ")
                                && !rest.contains(" <close>")
                            {
                                if let Some((lhs, rhs)) = rest.split_once(" = ") {
                                    let lhs_trim = lhs.trim();
                                    if lhs_trim.split(',').all(|v| is_lua_ident(v.trim())) {
                                        let to_hoist: Vec<&str> = lhs_trim
                                            .split(',')
                                            .map(str::trim)
                                            .filter(|v| already_decl.insert((*v).to_string()))
                                            .collect();
                                        if !to_hoist.is_empty() {
                                            hoisted.push(format!("{ind}local {}", to_hoist.join(", ")));
                                        }
                                        tail_body.push(format!("{ind}{lhs_trim} = {rhs}"));
                                        continue;
                                    }
                                } else {
                                    let lhs_trim = rest.trim();
                                    if !lhs_trim.is_empty() && lhs_trim.split(',').all(|v| is_lua_ident(v.trim())) {
                                        let to_hoist: Vec<&str> = lhs_trim
                                            .split(',')
                                            .map(str::trim)
                                            .filter(|v| already_decl.insert((*v).to_string()))
                                            .collect();
                                        if !to_hoist.is_empty() {
                                            hoisted.push(format!("{ind}local {}", to_hoist.join(", ")));
                                        }
                                        continue;
                                    }
                                }
                            }
                            tail_body.push(l.clone());
                        }
                        let mut flag = "_j".to_string();
                        let mut n = 1usize;
                        while lines.iter().any(|l| reads_name(l, &flag)) {
                            flag = format!("_j{n}");
                            n += 1;
                        }
                        let mut rep = Vec::with_capacity(hoisted.len() + j - start_stmt + 4);
                        rep.extend(hoisted);
                        rep.push(format!("{ind}local {flag} = false"));
                        for (idx, l) in lines.iter().enumerate().take(re + 1).skip(start_stmt) {
                            if goto_indices.contains(&idx) {
                                let t = l.trim();
                                if t == needle {
                                    let li = lua_leading_spaces(l);
                                    rep.push(format!("{li}{flag} = true"));
                                    rep.push(format!("{li}break"));
                                } else if l.contains(&format!(" then {needle} end")) {
                                    rep.push(l.replace(&format!(" then {needle} end"), &format!(" then {flag} = true; break end")));
                                } else if l.contains(&format!("; {needle} end")) {
                                    rep.push(l.replace(&format!("; {needle} end"), &format!("; {flag} = true; break end")));
                                } else {
                                    rep.push(l.clone());
                                }
                            } else {
                                rep.push(l.clone());
                            }
                        }
                        rep.push(format!("{ind}if not {flag} then"));
                        for l in tail_body {
                            rep.push(format!("    {l}"));
                        }
                        rep.push(format!("{ind}end"));
                        if drop_label_at_end {
                            lines.splice(start_stmt..=j, rep);
                        } else {
                            lines.splice(start_stmt..j, rep);
                            if lua_count_goto(lines, &lbl) == 0
                                && let Some(pos) = lines.iter().position(|l| l.trim() == format!("::{lbl}::"))
                            {
                                lines.remove(pos);
                            }
                        }
                        return true;
                    }
                }
            }
            continue;
        }

        // Collect already-declared locals at `{ind}` before `start_stmt` in this block.
        let mut already_decl: HashSet<String> = HashSet::new();
        {
            let mut m = start_stmt;
            while m > 0 {
                m -= 1;
                let ml = &lines[m];
                let mind = lua_leading_spaces(ml);
                if mind.len() < ind.len() {
                    // Also include enclosing `for` loop variables and `function(...)`
                    // parameters so hoisting never shadows them inside the block.
                    let mt = ml.trim();
                    if let Some(rest) = mt.strip_prefix("for ")
                        && let Some(vars) = rest.split_once(" = ").or_else(|| rest.split_once(" in ")).map(|(v, _)| v)
                    {
                        for v in vars.split(',').map(str::trim) {
                            if is_lua_ident(v) {
                                already_decl.insert(v.to_string());
                            }
                        }
                    } else if let Some(pstart) = mt.find("function")
                        && let Some(open) = mt[pstart..].find('(')
                        && let Some(close) = mt[pstart + open + 1..].find(')')
                    {
                        let params = &mt[pstart + open + 1..pstart + open + 1 + close];
                        for v in params.split(',').map(str::trim) {
                            if is_lua_ident(v) {
                                already_decl.insert(v.to_string());
                            }
                        }
                    }
                    break;
                }
                if mind.len() == ind.len()
                    && let Some(rest) = ml.strip_prefix(&format!("{ind}local "))
                    && !rest.starts_with("function ")
                {
                    let lhs = rest.split_once(" = ").map_or(rest, |(l, _)| l);
                    for v in lhs.split(',') {
                        let vt = v.trim();
                        if is_lua_ident(vt) {
                            already_decl.insert(vt.to_string());
                        }
                    }
                }
            }
        }

        // Hoist top-level `local` declarations inside `start_stmt..j` above `repeat`
        // so they remain visible after `until true`.
        let mut hoisted: Vec<String> = Vec::new();
        let mut body_lines: Vec<String> = Vec::with_capacity(j - start_stmt);
        for l in &lines[start_stmt..j] {
            if lua_leading_spaces(l).len() == ind.len()
                && let Some(rest) = l.strip_prefix(&format!("{ind}local "))
                && !rest.starts_with("function ")
                && !rest.contains(" <close>")
            {
                if let Some((lhs, rhs)) = rest.split_once(" = ") {
                    let lhs_trim = lhs.trim();
                    if lhs_trim.split(',').all(|v| is_lua_ident(v.trim())) {
                        let to_hoist: Vec<&str> = lhs_trim
                            .split(',')
                            .map(str::trim)
                            .filter(|v| already_decl.insert((*v).to_string()))
                            .collect();
                        if !to_hoist.is_empty() {
                            hoisted.push(format!("{ind}local {}", to_hoist.join(", ")));
                        }
                        body_lines.push(format!("{ind}{lhs_trim} = {rhs}"));
                        continue;
                    }
                } else {
                    let lhs_trim = rest.trim();
                    if !lhs_trim.is_empty() && lhs_trim.split(',').all(|v| is_lua_ident(v.trim())) {
                        let to_hoist: Vec<&str> = lhs_trim
                            .split(',')
                            .map(str::trim)
                            .filter(|v| already_decl.insert((*v).to_string()))
                            .collect();
                        if !to_hoist.is_empty() {
                            hoisted.push(format!("{ind}local {}", to_hoist.join(", ")));
                        }
                        continue;
                    }
                }
            }
            body_lines.push(l.clone());
        }

        let mut rep = Vec::with_capacity(hoisted.len() + body_lines.len() + 2);
        rep.extend(hoisted);
        rep.push(format!("{ind}repeat"));
        for mut line in body_lines {
            let t = line.trim();
            if t == needle {
                let li = lua_leading_spaces(&line).to_string();
                line = format!("{li}break");
            } else if line.contains(&format!(" then {needle} end")) {
                line = line.replace(&format!(" then {needle} end"), " then break end");
            } else if line.contains(&format!("; {needle} end")) {
                line = line.replace(&format!("; {needle} end"), "; break end");
            }
            rep.push(format!("    {line}"));
        }
        rep.push(format!("{ind}until true"));
        if drop_label_at_end {
            lines.splice(start_stmt..=j, rep);
        } else {
            lines.splice(start_stmt..j, rep);
            if lua_count_goto(lines, &lbl) == 0
                && let Some(pos) = lines.iter().position(|l| l.trim() == format!("::{lbl}::"))
            {
                lines.remove(pos);
            }
        }
        return true;
    }
    false
}

/// Rewrite `::L_X::; if C1 then <pre1>; [if C2 then ...;] <body>; goto L_X; end ... end`
/// (1 or more nested plain `if`s with no `else`/`elseif` and no outer `break` at loop
/// depth 0) into `while C1 do <pre1>; [if not C2 then break end; ...] <body> end`.
fn polish_if_goto_to_while(lines: &mut Vec<String>) -> bool {
    let mut i = 0;
    while i + 3 < lines.len() {
        let ind = lua_leading_spaces(&lines[i]).to_string();
        let Some(lbl) = lines[i][ind.len()..]
            .strip_prefix("::")
            .and_then(|s| s.strip_suffix("::"))
            .filter(|s| s.starts_with("L_") && s[2..].bytes().all(|b| b.is_ascii_digit()))
            .map(str::to_string)
        else {
            i += 1;
            continue;
        };
        if !lines[i + 1].starts_with(&format!("{ind}if ")) || !lines[i + 1].ends_with(" then") {
            i += 1;
            continue;
        }
        // Find matching `{ind}end` for `{ind}if C1 then`.
        let mut depth = 1i32;
        let mut if_end = None;
        let mut has_else = false;
        for (k, l) in lines.iter().enumerate().skip(i + 2) {
            if depth == 1 && (l == &format!("{ind}else") || l.starts_with(&format!("{ind}elseif "))) {
                has_else = true;
            }
            depth += lua_block_delta(l.trim());
            if depth == 0 && l == &format!("{ind}end") {
                if_end = Some(k);
                break;
            }
        }
        let Some(ie) = if_end else {
            i += 1;
            continue;
        };
        if has_else || ie <= i + 2 {
            i += 1;
            continue;
        }
        // Walk backwards from `ie` over closing `end` lines to find the leaf `goto L_X`.
        let mut g = ie - 1;
        while g > i + 1 && lines[g].trim() == "end" {
            g -= 1;
        }
        let leaf_ind_len = lua_leading_spaces(&lines[g]).len();
        if lines[g].trim() != format!("goto {lbl}")
            || leaf_ind_len <= ind.len()
            || !(leaf_ind_len - ind.len()).is_multiple_of(4)
        {
            i += 1;
            continue;
        }
        let nesting = (leaf_ind_len - ind.len()) / 4;
        if g + nesting != ie {
            i += 1;
            continue;
        }
        // Verify lines[g+1..=ie] are purely closing `end` lines stepping out to `ind`.
        let mut ends_ok = true;
        for step in 1..=nesting {
            let expected_ind = leaf_ind_len - step * 4;
            if lines[g + step] != format!("{}end", " ".repeat(expected_ind)) {
                ends_ok = false;
                break;
            }
        }
        if !ends_ok {
            i += 1;
            continue;
        }
        // Walk backwards from `g` tracking block depth to find the exact `nesting`
        // enclosing `if <cond> then` headers (all plain `if`, no `else`/`elseif`).
        let mut if_headers: Vec<(usize, String)> = Vec::with_capacity(nesting);
        let mut target_ind = leaf_ind_len - 4;
        let mut cur = g;
        let mut bdepth = 0i32;
        let mut headers_ok = true;
        while cur > i {
            cur -= 1;
            let l = &lines[cur];
            let lind = lua_leading_spaces(l).len();
            let t = l[lind..].trim();
            if lind < target_ind {
                headers_ok = false;
                break;
            }
            if bdepth == 0 && lind == target_ind {
                if t == "else" || t.starts_with("elseif ") {
                    headers_ok = false;
                    break;
                }
                if let Some(cond) = t.strip_prefix("if ").and_then(|s| s.strip_suffix(" then")) {
                    if_headers.push((cur, cond.to_string()));
                    if if_headers.len() == nesting {
                        break;
                    }
                    target_ind -= 4;
                    continue;
                }
                headers_ok = false;
                break;
            }
            bdepth -= lua_block_delta(t);
            if bdepth < 0 {
                headers_ok = false;
                break;
            }
        }
        if !headers_ok
            || if_headers.len() != nesting
            || if_headers.last().is_none_or(|h| h.0 != i + 1)
        {
            i += 1;
            continue;
        }
        if_headers.reverse();

        // Ensure no outer `break` at loop depth 0 inside `i+2..g`.
        let mut stack: Vec<bool> = Vec::new();
        let mut has_outer_break = false;
        for l in &lines[i + 2..g] {
            let t = l.trim();
            if !stack.iter().any(|&b| b)
                && (t == "break" || t == "do break end" || t.ends_with(" then break end") || t.contains("; break end"))
            {
                has_outer_break = true;
                break;
            }
            update_loop_stack(&mut stack, t);
        }
        if has_outer_break || lua_slice_has_external_label(lines, i + 2, ie) {
            i += 1;
            continue;
        }

        let total_gotos = lua_count_goto(lines, &lbl);
        let mut rep: Vec<String> = Vec::with_capacity(ie - i + 2);
        if total_gotos > 1 {
            rep.push(format!("{ind}::{lbl}::"));
        }
        rep.push(format!("{ind}while {} do", if_headers[0].1));
        for (idx, (hdr_line, _)) in if_headers.iter().enumerate() {
            if idx > 0 {
                let neg = negate_lua_cond(&if_headers[idx].1);
                rep.push(format!("{ind}    if {neg} then break end"));
            }
            let seg_end = if idx + 1 < if_headers.len() {
                if_headers[idx + 1].0
            } else {
                g
            };
            let strip_spaces = idx * 4;
            for l in &lines[*hdr_line + 1..seg_end] {
                if l.len() >= strip_spaces && l.as_bytes()[..strip_spaces].iter().all(|&b| b == b' ') {
                    rep.push(l[strip_spaces..].to_string());
                } else {
                    rep.push(l.clone());
                }
            }
        }
        rep.push(format!("{ind}end"));
        lines.splice(i..=ie, rep);
        return true;
    }
    false
}

/// Rewrite `::L_X::; if C then (break | goto L_OUT) end; <body...>; goto L_X`
/// into `while not C do <body...> end; (break | goto L_OUT)` when no outer
/// `break` or leaking local sits in `<body>`.
fn polish_goto_while_loop(lines: &mut Vec<String>) -> bool {
    let mut i = 0;
    while i + 3 < lines.len() {
        let ind = lua_leading_spaces(&lines[i]).to_string();
        let Some(lbl) = lines[i][ind.len()..]
            .strip_prefix("::")
            .and_then(|s| s.strip_suffix("::"))
            .filter(|s| s.starts_with("L_") && s[2..].bytes().all(|b| b.is_ascii_digit()))
            .map(str::to_string)
        else {
            i += 1;
            continue;
        };
        let Some(rest) = lines[i + 1].strip_prefix(&format!("{ind}if ")) else {
            i += 1;
            continue;
        };
        let exit_action = if let Some(c) = rest.strip_suffix(" then break end") {
            Some((c.to_string(), "break".to_string()))
        } else if let Some((c, out_lbl)) = rest
            .split_once(" then goto ")
            .and_then(|(c, r)| r.strip_suffix(" end").map(|l| (c.to_string(), l.to_string())))
            && out_lbl.starts_with("L_")
            && out_lbl[2..].bytes().all(|b| b.is_ascii_digit())
            && out_lbl != lbl
        {
            Some((c, format!("goto {out_lbl}")))
        } else {
            None
        };
        let Some((cond, exit_stmt)) = exit_action else {
            i += 1;
            continue;
        };
        // Find matching `{ind}goto L_X` at the same block depth after `i + 1`.
        let mut depth = 0i32;
        let mut back_idx = None;
        for (k, l) in lines.iter().enumerate().skip(i + 2) {
            if depth == 0 && l == &format!("{ind}goto {lbl}") {
                back_idx = Some(k);
                break;
            }
            if lua_leading_spaces(l).len() < ind.len() {
                break;
            }
            depth += lua_block_delta(l.trim());
            if depth < 0 {
                break;
            }
        }
        let Some(bi) = back_idx else {
            i += 1;
            continue;
        };
        if bi <= i + 2 || lua_slice_has_external_label(lines, i + 2, bi) {
            i += 1;
            continue;
        }
        // Ensure no outer `break` at loop depth 0 in `i+2..bi`, and no leaking local.
        let mut stack: Vec<bool> = Vec::new();
        let mut ok = true;
        for l in &lines[i + 2..bi] {
            let t = l.trim();
            if !stack.iter().any(|&b| b)
                && (t == "break" || t == "do break end" || t.ends_with(" then break end") || t.contains("; break end"))
            {
                ok = false;
                break;
            }
            update_loop_stack(&mut stack, t);
        }
        if !ok {
            i += 1;
            continue;
        }
        let mut leaks = false;
        for l in &lines[i + 2..bi] {
            if lua_leading_spaces(l).len() == ind.len()
                && let Some(lrest) = l[ind.len()..].strip_prefix("local ")
            {
                let lhs = lrest
                    .strip_prefix("function ")
                    .and_then(|s| s.split('(').next())
                    .or_else(|| lrest.split('=').next())
                    .unwrap_or("");
                for v in lhs.split(',').map(str::trim) {
                    if is_lua_ident(v) && lines[bi + 1..].iter().any(|al| reads_name(al, v)) {
                        leaks = true;
                        break;
                    }
                }
            }
            if leaks {
                break;
            }
        }
        if leaks {
            i += 1;
            continue;
        }
        let total_gotos = lua_count_goto(lines, &lbl);
        let neg = negate_lua_cond(&cond);
        let mut rep = Vec::with_capacity(bi - i + 2);
        if total_gotos > 1 {
            rep.push(format!("{ind}::{lbl}::"));
        }
        rep.push(format!("{ind}while {neg} do"));
        for l in &lines[i + 2..bi] {
            rep.push(format!("    {l}"));
        }
        rep.push(format!("{ind}end"));
        rep.push(format!("{ind}{exit_stmt}"));
        lines.splice(i..=bi, rep);
        return true;
    }
    false
}

pub(super) fn polish_lua_lines(lines: &mut Vec<String>) {
    polish_empty_then(lines);
    polish_dead_after_goto(lines);
    for _ in 0..16 {
        let mut changed = false;
        if polish_while_gotos(lines) {
            changed = true;
        }
        if polish_if_goto_to_while(lines) {
            changed = true;
        }
        if polish_goto_while_loop(lines) {
            changed = true;
        }
        if polish_repeat_until(lines) {
            changed = true;
        }
        if polish_nested_if_back_goto_to_while(lines) {
            changed = true;
        }
        if polish_do_loop_gotos(lines) {
            changed = true;
        }
        if polish_repeat_until(lines) {
            changed = true;
        }
        if polish_nested_if_back_goto_to_while(lines) {
            changed = true;
        }
        if polish_if_goto_to_while(lines) {
            changed = true;
        }
        if polish_goto_while_loop(lines) {
            changed = true;
        }
        if polish_repeat_until(lines) {
            changed = true;
        }
        if polish_nested_if_back_goto_to_while(lines) {
            changed = true;
        }
        if polish_loop_exit_gotos(lines) {
            changed = true;
        }
        if polish_else_if(lines) {
            changed = true;
        }
        if polish_if_goto_skip(lines) {
            changed = true;
        }
        if polish_merge_consecutive_if_gotos(lines) {
            changed = true;
        }
        if polish_if_tail_goto_to_else(lines) {
            changed = true;
        }
        if polish_or_guard_goto(lines) {
            changed = true;
        }
        if polish_or_cond_flag(lines) {
            changed = true;
        }
        if polish_continue_break_goto(lines) {
            changed = true;
        }
        if !changed {
            break;
        }
    }
    polish_empty_then(lines);
    polish_dead_after_goto(lines);
    polish_do_return(lines);
    polish_unused_labels(lines);
    for _ in 0..6 {
        if !polish_goto_over_local(lines) {
            break;
        }
    }
    polish_nonfinal_break(lines);
    fold_lua_string_char(lines);
    fold_lua_const_concat(lines);
}

/// Lua 5.1 and LuaJIT require `break` to be the last statement of its block.
/// When another statement follows `break` in the same block, wrap it as
/// `do break end` (valid in Lua 5.1 through 5.4 and LuaJIT).
pub(super) fn polish_nonfinal_break(lines: &mut [String]) {
    for i in 0..lines.len() {
        let ind = lua_leading_spaces(&lines[i]);
        if &lines[i][ind.len()..] != "break" {
            continue;
        }
        let next = lines[i + 1..].iter().find(|l| !l.trim().is_empty());
        let is_end = next.is_none_or(|nl| {
            let nind = lua_leading_spaces(nl);
            let nt = nl.trim();
            nind.len() < ind.len()
                && (nt == "end"
                    || nt == "else"
                    || nt.starts_with("elseif ")
                    || nt.starts_with("until "))
        });
        if !is_end {
            lines[i] = format!("{ind}do break end");
        }
    }
}

/// Rewrite `if <cond> then goto L_X end; <rest of branch>` into
/// `if <not cond> then <rest of branch> end` when `::L_X::` is immediately
/// after the enclosing `if/elseif/else ... end` chain.
pub(super) fn polish_if_goto_skip(lines: &mut Vec<String>) -> bool {
    let mut i = 0;
    while i + 2 < lines.len() {
        let ind = lua_leading_spaces(&lines[i]).to_string();
        if ind.len() < 4 {
            i += 1;
            continue;
        }
        // Also handle bare `{ind}goto L_X` at the very end of an `if`/`elseif`/`else`
        // branch when `::L_X::` is reached immediately after the enclosing `if` chain(s).
        if let Some(lbl) = lines[i][ind.len()..]
            .strip_prefix("goto ")
            .filter(|s| s.starts_with("L_") && s[2..].bytes().all(|b| b.is_ascii_digit()))
            .map(str::to_string)
        {
            let outer_ind = &ind[..ind.len() - 4];
            if let Some(next) = lines.get(i + 1)
                && lua_leading_spaces(next).len() == outer_ind.len()
                && (next.trim() == "end"
                    || next.trim() == "else"
                    || next.trim().starts_with("elseif ")
                    || next.trim() == "until true")
                && lua_tail_label_after(lines, i + 1).as_deref() == Some(lbl.as_str())
            {
                lines.remove(i);
                return true;
            }
            i += 1;
            continue;
        }
        // Handle `{ind}if <cond> then <assign>; goto L_X end` at the very end of an
        // `if`/`elseif`/`else` branch when `::L_X::` is reached immediately after.
        if let Some(rest) = lines[i].strip_prefix(&format!("{ind}if "))
            && let Some((head, lbl)) = rest
                .rsplit_once("; goto ")
                .and_then(|(h, l)| l.strip_suffix(" end").map(|l| (h.to_string(), l.to_string())))
            && lbl.starts_with("L_")
            && lbl[2..].bytes().all(|b| b.is_ascii_digit())
        {
            let outer_ind = &ind[..ind.len() - 4];
            if let Some(next) = lines.get(i + 1)
                && lua_leading_spaces(next).len() == outer_ind.len()
                && (next.trim() == "end"
                    || next.trim() == "else"
                    || next.trim().starts_with("elseif ")
                    || next.trim() == "until true")
                && lua_tail_label_after(lines, i + 1).as_deref() == Some(lbl.as_str())
            {
                lines[i] = format!("{ind}if {head} end");
                return true;
            }
        }
        let Some(rest) = lines[i].strip_prefix(&format!("{ind}if ")) else {
            i += 1;
            continue;
        };
        let Some((cond, after_then)) = rest.split_once(" then goto ") else {
            i += 1;
            continue;
        };
        let Some(lbl) = after_then.strip_suffix(" end") else {
            i += 1;
            continue;
        };
        if !lbl.starts_with("L_") || !lbl[2..].bytes().all(|b| b.is_ascii_digit()) {
            i += 1;
            continue;
        }
        let cond = cond.to_string();
        let lbl = lbl.to_string();
        let outer_ind = &ind[..ind.len() - 4];
        // Find where this branch ends (first line at `outer_ind` that closes the
        // enclosing block: `elseif`/`else`/`end`/`until true`, stopping on any other `until`).
        let mut branch_end = None;
        let mut depth = 0i32;
        for (k, l) in lines.iter().enumerate().skip(i + 1) {
            let kind = lua_leading_spaces(l).len();
            let t = l.trim();
            if depth == 0 && kind < outer_ind.len() {
                break;
            }
            if depth == 0 && kind == outer_ind.len() {
                if t == "end" || t == "else" || t.starts_with("elseif ") || t == "until true" {
                    branch_end = Some(k);
                    break;
                }
                if t.starts_with("until ") {
                    break;
                }
            }
            depth += lua_block_delta(t);
            if depth < 0 {
                break;
            }
        }
        let Some(be) = branch_end else {
            i += 1;
            continue;
        };
        // Check if `::L_X::` is reached directly after the enclosing `if/elseif/else` chain(s).
        if lua_tail_label_after(lines, be).as_deref() == Some(lbl.as_str()) {
            if be == i + 1 {
                // Tail `if C then goto L_X end` jumping right past the enclosing `end`
                // is a no-op; keep `if C then end` to preserve any side effects in `C`.
                lines[i] = format!("{ind}if {cond} then end");
                return true;
            }
            if !lua_slice_has_external_label(lines, i + 1, be) {
                let neg = negate_lua_cond(&cond);
                let mut replacement = Vec::with_capacity(be - i + 2);
                replacement.push(format!("{ind}if {neg} then"));
                for l in &lines[i + 1..be] {
                    replacement.push(format!("    {l}"));
                }
                replacement.push(format!("{ind}end"));
                lines.splice(i..be, replacement);
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Rewrite `if C then <body...>; goto L_X end; <tail...>; ::L_X::` (where `::L_X::`
/// is reached right after `<tail...>` and any closing `else`/`end` lines) into
/// `if C then <body...> else <tail...> end`.
fn polish_if_tail_goto_to_else(lines: &mut Vec<String>) -> bool {
    let mut i = 0;
    while i + 3 < lines.len() {
        let ind = lua_leading_spaces(&lines[i]).to_string();
        let Some(rest) = lines[i][ind.len()..].strip_prefix("if ") else {
            i += 1;
            continue;
        };
        if !rest.ends_with(" then") {
            i += 1;
            continue;
        }
        let mut depth = 1i32;
        let mut if_end = None;
        let mut has_else = false;
        for (k, l) in lines.iter().enumerate().skip(i + 1) {
            if depth == 1 && (l == &format!("{ind}else") || l.starts_with(&format!("{ind}elseif "))) {
                has_else = true;
            }
            depth += lua_block_delta(l.trim());
            if depth == 0 && l == &format!("{ind}end") {
                if_end = Some(k);
                break;
            }
        }
        let Some(ie) = if_end else {
            i += 1;
            continue;
        };
        if has_else || ie < i + 2 {
            i += 1;
            continue;
        }
        let Some(lbl) = lines[ie - 1]
            .strip_prefix(&format!("{ind}    goto "))
            .filter(|s| s.starts_with("L_") && s[2..].bytes().all(|b| b.is_ascii_digit()))
            .map(str::to_string)
        else {
            i += 1;
            continue;
        };
        // Find the end of the block containing `i` at indent `ind` (or `::L_X::` at `ind`).
        let mut blk_end = None;
        let mut d = 0i32;
        for (k, l) in lines.iter().enumerate().skip(ie + 1) {
            let kind = lua_leading_spaces(l).len();
            let t = l.trim();
            if d == 0 && kind < ind.len() {
                blk_end = Some(k);
                break;
            }
            if d == 0
                && kind == ind.len()
                && (t == format!("::{lbl}::")
                    || t == "end"
                    || t == "else"
                    || t.starts_with("elseif ")
                    || t.starts_with("until "))
            {
                blk_end = Some(k);
                break;
            }
            d += lua_block_delta(t);
            if d < 0 {
                blk_end = Some(k);
                break;
            }
        }
        let Some(be) = blk_end else {
            i += 1;
            continue;
        };
        if be <= ie + 1 {
            i += 1;
            continue;
        }
        if lua_tail_label_after(lines, be).as_deref() == Some(lbl.as_str())
            && !lua_slice_has_external_label(lines, ie + 1, be)
        {
            // Also make sure no `local` declared at `{ind}` in `ie+1..be` is read after `be`.
            let mut leaks = false;
            for l in &lines[ie + 1..be] {
                if lua_leading_spaces(l).len() == ind.len()
                    && let Some(lrest) = l[ind.len()..].strip_prefix("local ")
                {
                    let lhs = lrest
                        .strip_prefix("function ")
                        .and_then(|s| s.split('(').next())
                        .or_else(|| lrest.split('=').next())
                        .unwrap_or("");
                    for v in lhs.split(',').map(str::trim) {
                        if is_lua_ident(v) && lines[be..].iter().any(|al| reads_name(al, v)) {
                            leaks = true;
                            break;
                        }
                    }
                }
                if leaks {
                    break;
                }
            }
            if !leaks {
                let tail: Vec<String> = lines[ie + 1..be].iter().map(|s| format!("    {s}")).collect();
                let mut rep = Vec::with_capacity(tail.len() + 2);
                rep.push(format!("{ind}else"));
                rep.extend(tail);
                rep.push(format!("{ind}end"));
                lines.splice(ie - 1..be, rep);
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Rewrite short-circuit `or` condition diamonds with calls/setup:
/// ```lua
/// if C1 then
///     <setup>
///     if C2 then goto L_T end
/// end
/// [<more-setup...>]
/// if C3 then goto L_E end
/// ::L_T::
/// <then-body>
/// [goto L_END]
/// ::L_E::
/// [<else-body>
/// ::L_END::]
/// ```
/// into clean `if _c [or not C3] then <then-body> [else <else-body>] end` with zero `goto`s.
pub(super) fn polish_or_cond_flag(lines: &mut Vec<String>) -> bool {
    let mut i = 0;
    while i + 4 < lines.len() {
        let ind = lua_leading_spaces(&lines[i]).to_string();
        let Some(rest) = lines[i][ind.len()..].strip_prefix("if ") else {
            i += 1;
            continue;
        };
        if !rest.ends_with(" then") {
            i += 1;
            continue;
        }
        let inner = format!("{ind}    ");
        // Find matching `{ind}end` for `{ind}if C1 then`.
        let mut depth = 1i32;
        let mut end_idx = None;
        let mut has_else = false;
        for (k, l) in lines.iter().enumerate().skip(i + 1) {
            if depth == 1 && (l == &format!("{ind}else") || l.starts_with(&format!("{ind}elseif "))) {
                has_else = true;
            }
            depth += lua_block_delta(l.trim());
            if depth == 0 && l == &format!("{ind}end") {
                end_idx = Some(k);
                break;
            }
        }
        let Some(e) = end_idx else {
            i += 1;
            continue;
        };
        if has_else || e <= i + 2 {
            i += 1;
            continue;
        }
        // Check that `lines[e - 1]` is `{inner}if C2 then goto L_T end`.
        let Some((c2, lbl_t)) = lines[e - 1]
            .strip_prefix(&format!("{inner}if "))
            .and_then(|s| s.split_once(" then goto "))
            .and_then(|(c, l)| l.strip_suffix(" end").map(|l| (c.to_string(), l.to_string())))
            .filter(|(_, l)| l.starts_with("L_") && l[2..].bytes().all(|b| b.is_ascii_digit()))
        else {
            i += 1;
            continue;
        };
        if lua_count_goto(lines, &lbl_t) != 1 {
            i += 1;
            continue;
        }
        // Find `{ind}::{lbl_t}::` shortly after `e` at the same block depth.
        let mut lt = None;
        let mut d = 0i32;
        for (k, l) in lines.iter().enumerate().skip(e + 1) {
            if d == 0 && l == &format!("{ind}::{lbl_t}::") {
                lt = Some(k);
                break;
            }
            d += lua_block_delta(l.trim());
            if d < 0 || lua_leading_spaces(l).len() < ind.len() {
                break;
            }
        }
        let Some(lt) = lt else {
            i += 1;
            continue;
        };
        if lt <= e + 1 {
            i += 1;
            continue;
        }
        // `lines[lt - 1]` must be `{ind}if C3 then goto L_E end`.
        let Some((c3, lbl_e)) = lines[lt - 1]
            .strip_prefix(&format!("{ind}if "))
            .and_then(|s| s.split_once(" then goto "))
            .and_then(|(c, l)| l.strip_suffix(" end").map(|l| (c.to_string(), l.to_string())))
            .filter(|(_, l)| l.starts_with("L_") && l[2..].bytes().all(|b| b.is_ascii_digit()))
        else {
            i += 1;
            continue;
        };
        // All `goto L_E` in the function must be inside `e+1..lt` (and at `{ind}` as
        // `if ... then goto L_E end` with no labels inside `e+1..lt`).
        if lua_slice_has_external_label(lines, e + 1, lt) {
            i += 1;
            continue;
        }
        let mut mid_gotos = 0usize;
        let mut mid_ok = true;
        for l in &lines[e + 1..lt] {
            if l.contains(&format!("goto {lbl_e}")) {
                if l.starts_with(&format!("{ind}if ")) && l.ends_with(&format!(" then goto {lbl_e} end")) {
                    mid_gotos += 1;
                } else {
                    mid_ok = false;
                    break;
                }
            } else if l.contains("goto ") || l.trim().starts_with("::") {
                mid_ok = false;
                break;
            }
        }
        if !mid_ok || mid_gotos == 0 || mid_gotos != lua_count_goto(lines, &lbl_e) {
            i += 1;
            continue;
        }
        // Find `{ind}::{lbl_e}::` after `lt` at the same block depth.
        let mut le = None;
        let mut d2 = 0i32;
        for (k, l) in lines.iter().enumerate().skip(lt + 1) {
            if d2 == 0 && l == &format!("{ind}::{lbl_e}::") {
                le = Some(k);
                break;
            }
            d2 += lua_block_delta(l.trim());
            if d2 < 0 || lua_leading_spaces(l).len() < ind.len() {
                break;
            }
        }
        let Some(le) = le else {
            i += 1;
            continue;
        };
        // Check for optional `else` block (`{ind}goto L_END` at `le - 1` and `{ind}::L_END::` later).
        let mut else_end: Option<usize> = None;
        if le > lt + 1
            && let Some(elbl) = lines[le - 1]
                .strip_prefix(&format!("{ind}goto "))
                .filter(|s| s.starts_with("L_") && s[2..].bytes().all(|b| b.is_ascii_digit()))
                .map(str::to_string)
            && lua_count_goto(lines, &elbl) == 1
        {
            let mut ed = 0i32;
            for (k, l) in lines.iter().enumerate().skip(le + 1) {
                if ed == 0 && l == &format!("{ind}::{elbl}::") {
                    if !lua_slice_has_external_label(lines, le + 1, k) {
                        else_end = Some(k);
                    }
                    break;
                }
                ed += lua_block_delta(l.trim());
                if ed < 0 || lua_leading_spaces(l).len() < ind.len() {
                    break;
                }
            }
        }
        let then_end = if else_end.is_some() { le - 1 } else { le };
        if lua_slice_has_external_label(lines, lt + 1, then_end) {
            i += 1;
            continue;
        }
        let after_all = else_end.map_or(le + 1, |ee| ee + 1);
        // Ensure no top-level `local` inside `e+1..lt`, `lt+1..then_end`, or `else` leaks past `after_all`.
        let mut leaks = false;
        let check_leaks = |slice: &[String], after: &[String]| -> bool {
            for l in slice {
                if lua_leading_spaces(l).len() == ind.len()
                    && let Some(lrest) = l[ind.len()..].strip_prefix("local ")
                {
                    let lhs = lrest
                        .strip_prefix("function ")
                        .and_then(|s| s.split('(').next())
                        .or_else(|| lrest.split('=').next())
                        .unwrap_or("");
                    for v in lhs.split(',').map(str::trim) {
                        if is_lua_ident(v) && after.iter().any(|al| reads_name(al, v)) {
                            return true;
                        }
                    }
                }
            }
            false
        };
        if check_leaks(&lines[e + 1..lt], &lines[lt + 1..])
            || check_leaks(&lines[lt + 1..then_end], &lines[after_all..])
            || else_end.is_some_and(|ee| check_leaks(&lines[le + 1..ee], &lines[after_all..]))
        {
            leaks = true;
        }
        if leaks {
            i += 1;
            continue;
        }

        // Pick a fresh boolean flag name.
        let mut flag = "_c".to_string();
        let mut n = 1usize;
        while lines.iter().any(|l| reads_name(l, &flag)) {
            flag = format!("_c{n}");
            n += 1;
        }

        let mut rep = Vec::with_capacity(after_all - i + 4);
        rep.push(format!("{ind}local {flag} = false"));
        rep.push(lines[i].clone());
        rep.extend_from_slice(&lines[i + 1..e - 1]);
        rep.push(format!("{inner}if {c2} then {flag} = true end"));
        rep.push(format!("{ind}end"));

        if lt == e + 2 {
            // Simple case: single `if C3 then goto L_E end` between `end` and `::L_T::`.
            let neg_c3 = negate_lua_cond(&c3);
            let rhs = if has_top_level_and_or(&neg_c3) {
                format!("({neg_c3})")
            } else {
                neg_c3
            };
            rep.push(format!("{ind}if {flag} or {rhs} then"));
        } else {
            // Multi-statement fallback between `end` and `::L_T::`: wrap in `if not _c then ... end`.
            // Convert each `if Cm then goto L_E end` into nested `if not Cm then ... end` setting `_c = true` at the leaf.
            rep.push(format!("{ind}if not {flag} then"));
            let mut open_ifs = 0usize;
            for l in &lines[e + 1..lt] {
                let pad = "    ".repeat(open_ifs + 1);
                if let Some(cm) = l
                    .strip_prefix(&format!("{ind}if "))
                    .and_then(|s| s.strip_suffix(&format!(" then goto {lbl_e} end")))
                {
                    let neg_cm = negate_lua_cond(cm);
                    rep.push(format!("{ind}{pad}if {neg_cm} then"));
                    open_ifs += 1;
                } else {
                    rep.push(format!("{pad}{l}"));
                }
            }
            let leaf_pad = "    ".repeat(open_ifs + 1);
            rep.push(format!("{ind}{leaf_pad}{flag} = true"));
            for d_close in (1..=open_ifs).rev() {
                let pad = "    ".repeat(d_close);
                rep.push(format!("{ind}{pad}end"));
            }
            rep.push(format!("{ind}end"));
            rep.push(format!("{ind}if {flag} then"));
        }

        for l in &lines[lt + 1..then_end] {
            rep.push(format!("    {l}"));
        }
        if let Some(ee) = else_end {
            rep.push(format!("{ind}else"));
            for l in &lines[le + 1..ee] {
                rep.push(format!("    {l}"));
            }
            rep.push(format!("{ind}end"));
            lines.splice(i..=ee, rep);
        } else {
            rep.push(format!("{ind}end"));
            lines.splice(i..=le, rep);
        }
        return true;
    }
    false
}

/// Rewrite `if <C> then <setup>; if <C> then goto L_X end end; <body...>; ::L_X::`
/// (e.g. `if os.setlocale("a") or os.setlocale("b") then <body> end` in stripped
/// bytecode) into `if <C> then <setup> end; if <not C> then <body...> end` when
/// `L_X` has only that single goto reference and no local in `<body>` leaks past `::L_X::`.
fn polish_or_guard_goto(lines: &mut Vec<String>) -> bool {
    let mut i = 0;
    while i + 4 < lines.len() {
        let ind = lua_leading_spaces(&lines[i]).to_string();
        let Some(cond) = lines[i]
            .strip_prefix(&format!("{ind}if "))
            .and_then(|s| s.strip_suffix(" then"))
            .map(str::to_string)
        else {
            i += 1;
            continue;
        };
        let inner = format!("{ind}    ");
        // Find matching `{ind}end` for `{ind}if <cond> then`.
        let mut depth = 1i32;
        let mut end_idx = None;
        for (k, l) in lines.iter().enumerate().skip(i + 1) {
            depth += lua_block_delta(l.trim());
            if depth == 0 && l == &format!("{ind}end") {
                end_idx = Some(k);
                break;
            }
        }
        let Some(e) = end_idx else {
            i += 1;
            continue;
        };
        if e <= i + 2 {
            i += 1;
            continue;
        }
        // Check that `lines[e - 1]` is `{inner}if <cond> then goto L_X end`.
        let Some(lbl) = lines[e - 1]
            .strip_prefix(&format!("{inner}if {cond} then goto "))
            .and_then(|s| s.strip_suffix(" end"))
            .filter(|s| s.starts_with("L_") && s[2..].bytes().all(|b| b.is_ascii_digit()))
            .map(str::to_string)
        else {
            i += 1;
            continue;
        };
        if lua_count_goto(lines, &lbl) != 1 {
            i += 1;
            continue;
        }
        // Find `{ind}::{lbl}::` at the same block depth after `e`.
        let mut bdepth = 0i32;
        let mut lbl_idx = None;
        for (k, l) in lines.iter().enumerate().skip(e + 1) {
            if bdepth == 0 && l == &format!("{ind}::{lbl}::") {
                lbl_idx = Some(k);
                break;
            }
            bdepth += lua_block_delta(l.trim());
            if bdepth < 0 {
                break;
            }
        }
        let Some(li) = lbl_idx else {
            i += 1;
            continue;
        };
        if li == e + 1 {
            i += 1;
            continue;
        }
        // Don't wrap `e+1..li` if a `local` declared there is read after `li`.
        let mut leaks = false;
        for l in &lines[e + 1..li] {
            if let Some(rest) = l.strip_prefix(&format!("{ind}local ")) {
                let lhs = rest.split('=').next().unwrap_or("");
                for v in lhs.split(',') {
                    let vn = v.trim();
                    if is_lua_ident(vn) && lines[li + 1..].iter().any(|after| reads_name(after, vn)) {
                        leaks = true;
                        break;
                    }
                }
            }
            if leaks {
                break;
            }
        }
        if leaks {
            i += 1;
            continue;
        }
        // Check for optional `else` block: `lines[li - 1]` is `{ind}goto L_Y` and
        // `{ind}::L_Y::` appears later at the same block depth.
        let mut else_end: Option<(usize, String)> = None;
        if li > e + 1
            && let Some(elbl) = lines[li - 1]
                .strip_prefix(&format!("{ind}goto "))
                .filter(|s| s.starts_with("L_") && s[2..].bytes().all(|b| b.is_ascii_digit()))
                .map(str::to_string)
            && lua_count_goto(lines, &elbl) == 1
        {
            let mut edepth = 0i32;
            for (k, l) in lines.iter().enumerate().skip(li + 1) {
                if edepth == 0 && l == &format!("{ind}::{elbl}::") {
                    if !lua_slice_has_external_label(lines, li + 1, k) {
                        else_end = Some((k, elbl));
                    }
                    break;
                }
                edepth += lua_block_delta(l.trim());
                if edepth < 0 {
                    break;
                }
            }
        }
        let neg = negate_lua_cond(&cond);
        let body_end = if else_end.is_some() { li - 1 } else { li };
        if lua_slice_has_external_label(lines, e + 1, body_end) {
            i += 1;
            continue;
        }
        let mut replacement = Vec::with_capacity(li - i + 4);
        replacement.push(lines[i].clone());
        replacement.extend_from_slice(&lines[i + 1..e - 1]);
        replacement.push(format!("{ind}end"));
        replacement.push(format!("{ind}if {neg} then"));
        for l in &lines[e + 1..body_end] {
            replacement.push(format!("    {l}"));
        }
        if let Some((ee, _)) = else_end {
            replacement.push(format!("{ind}else"));
            for l in &lines[li + 1..ee] {
                replacement.push(format!("    {l}"));
            }
            replacement.push(format!("{ind}end"));
            lines.splice(i..=ee, replacement);
        } else {
            replacement.push(format!("{ind}end"));
            lines.splice(i..=li, replacement);
        }
        return true;
    }
    false
}

/// Rewrite `if C1 then <pre>; if C2 then goto L_X end end; [end;] break; ::L_X::`
/// (a `repeat ... until` continue-guard inside a `while true do` loop) into
/// `if C1 then <pre>; if not C2 then break end else break end` and drop `break; ::L_X::`.
fn polish_continue_break_goto(lines: &mut Vec<String>) -> bool {
    let mut i = 0;
    while i + 4 < lines.len() {
        let ind = lua_leading_spaces(&lines[i]).to_string();
        if !lines[i].starts_with(&format!("{ind}if ")) || !lines[i].ends_with(" then") {
            i += 1;
            continue;
        }
        let inner = format!("{ind}    ");
        let mut depth = 1i32;
        let mut end_idx = None;
        for (k, l) in lines.iter().enumerate().skip(i + 1) {
            if depth == 1 && (l == &format!("{ind}else") || l.starts_with(&format!("{ind}elseif "))) {
                break;
            }
            depth += lua_block_delta(l.trim());
            if depth == 0 && l == &format!("{ind}end") {
                end_idx = Some(k);
                break;
            }
        }
        let Some(e) = end_idx else {
            i += 1;
            continue;
        };
        if e <= i + 1 {
            i += 1;
            continue;
        }
        let Some(rest) = lines[e - 1].strip_prefix(&format!("{inner}if ")) else {
            i += 1;
            continue;
        };
        let Some((c2, after)) = rest.split_once(" then goto ") else {
            i += 1;
            continue;
        };
        let Some(lbl) = after
            .strip_suffix(" end")
            .filter(|s| s.starts_with("L_") && s[2..].bytes().all(|b| b.is_ascii_digit()))
            .map(str::to_string)
        else {
            i += 1;
            continue;
        };
        if lua_count_goto(lines, &lbl) != 1 {
            i += 1;
            continue;
        }
        let c2 = c2.to_string();
        // Check either `{ind}break; {ind}::{lbl}::` at `e + 1, e + 2` OR
        // `{outer}end; {outer}break; {outer}::{lbl}::` at `e + 1, e + 2, e + 3`.
        if e + 2 < lines.len()
            && lines[e + 1] == format!("{ind}break")
            && lines[e + 2] == format!("{ind}::{lbl}::")
        {
            let neg_c2 = negate_lua_cond(&c2);
            lines.remove(e + 2);
            lines.remove(e + 1);
            lines[e - 1] = format!("{inner}if {neg_c2} then break end");
            lines.splice(e..e, [format!("{ind}else"), format!("{inner}break")]);
            return true;
        } else if ind.len() >= 4
            && e + 3 < lines.len()
            && lines[e + 1] == format!("{}end", &ind[..ind.len() - 4])
            && lines[e + 2] == format!("{}break", &ind[..ind.len() - 4])
            && lines[e + 3] == format!("{}::{lbl}::", &ind[..ind.len() - 4])
        {
            // Verify the outer block ending at `e + 1` is a plain `if ... then`
            // without `else`/`elseif` so we can preserve the outer `break` as `else break`.
            let outer_ind = &ind[..ind.len() - 4];
            let mut od = 0i32;
            let mut outer_is_plain_if = false;
            let mut k = i;
            while k > 0 {
                k -= 1;
                let kl = &lines[k];
                let kind = lua_leading_spaces(kl).len();
                let kt = kl.trim();
                if od == 0 && kind == outer_ind.len() {
                    if kt == "else" || kt.starts_with("elseif ") {
                        break;
                    }
                    if kt.starts_with("if ") && kt.ends_with(" then") {
                        outer_is_plain_if = true;
                    }
                    break;
                }
                od -= lua_block_delta(kt);
                if od < 0 {
                    break;
                }
            }
            if outer_is_plain_if {
                let neg_c2 = negate_lua_cond(&c2);
                let outer_else = format!("{outer_ind}else");
                let outer_brk = format!("{ind}break");
                lines.remove(e + 3);
                lines.remove(e + 2);
                lines.splice(e + 1..e + 1, [outer_else, outer_brk]);
                lines[e - 1] = format!("{inner}if {neg_c2} then break end");
                lines.splice(e..e, [format!("{ind}else"), format!("{inner}break")]);
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Remove no-op `goto L_X` immediately followed by `::L_X::` at the same indent,
/// trailing `goto L_X` at the end of an `if`/`elseif`/`else` branch jumping to
/// `::L_X::` right after that chain's `end`, and any unreferenced `::L_X::` labels.
fn polish_unused_labels(lines: &mut Vec<String>) {
    let mut i = 0;
    while i + 1 < lines.len() {
        let ind = lua_leading_spaces(&lines[i]);
        if let Some(lbl) = lines[i][ind.len()..]
            .strip_prefix("goto ")
            .filter(|s| s.starts_with("L_") && s[2..].bytes().all(|b| b.is_ascii_digit()))
            .map(str::to_string)
        {
            if lines[i + 1] == format!("{ind}::{lbl}::") {
                lines.remove(i);
                continue;
            }
            // Trailing `goto L_X` right before `elseif`/`else`/`end` of an enclosing
            // `if/elseif/else` chain whose `end` is immediately followed by `::L_X::`.
            if ind.len() >= 4 {
                let outer_ind = &ind[..ind.len() - 4];
                let next_t = lines[i + 1].trim();
                if lua_leading_spaces(&lines[i + 1]).len() == outer_ind.len()
                    && (next_t == "end" || next_t == "else" || next_t.starts_with("elseif "))
                {
                    let mut chain_end = i + 1;
                    while chain_end < lines.len() {
                        if lua_leading_spaces(&lines[chain_end]).len() == outer_ind.len()
                            && lines[chain_end].trim() == "end"
                        {
                            break;
                        }
                        chain_end += 1;
                    }
                    if lines.get(chain_end + 1).is_some_and(|l| l == &format!("{outer_ind}::{lbl}::")) {
                        lines.remove(i);
                        continue;
                    }
                }
            }
        }
        i += 1;
    }
    let mut k = 0;
    while k < lines.len() {
        let t = lines[k].trim();
        if let Some(lbl) = t
            .strip_prefix("::")
            .and_then(|s| s.strip_suffix("::"))
            .filter(|s| s.starts_with("L_") && s[2..].bytes().all(|b| b.is_ascii_digit()))
            .map(str::to_string)
            && lua_count_goto(lines, &lbl) == 0
        {
            lines.remove(k);
            continue;
        }
        k += 1;
    }
}

/// Post-process LuaJIT decompiled lines: wrap non-terminal `return` statements
/// in `do return ... end`, drop dead jumps after `goto`, and hoist `local`
/// declarations above forward `goto` targets so LuaJIT parses cleanly.
pub(in crate::lua) fn polish_luajit_lines(lines: &mut Vec<String>) {
    for i in 0..lines.len().saturating_sub(1) {
        let ind = lua_leading_spaces(&lines[i]).len();
        let t = lines[i][ind..].trim();
        if t == "return" || t.starts_with("return ") {
            let next = &lines[i + 1];
            let nt = next.trim();
            let ends_block = nt == "end"
                || nt == "else"
                || nt.starts_with("elseif ")
                || nt.starts_with("until ")
                || nt.starts_with("end)")
                || nt.starts_with("end,")
                || nt.starts_with("end ");
            if lua_leading_spaces(next).len() == ind && !ends_block {
                lines[i] = format!("{}do {t} end", &lines[i][..ind]);
            }
        }
    }
    polish_dead_after_goto(lines);
    for _ in 0..8 {
        if !polish_goto_over_local(lines) {
            break;
        }
    }
}

/// Remove unreachable single-line `goto L_...` or `break` statements after an
/// unconditional `goto L_...` at the same indent (including across unreachable
/// straight-line statements like `error(...)`, stopping at labels or block
/// boundaries). Dead jumps emitted by Lua around `goto`/block exits can
/// otherwise trigger "jumps into the scope of local" or "no visible label".
pub(super) fn polish_dead_after_goto(lines: &mut Vec<String>) {
    let is_uncond_goto = |s: &str| {
        s.strip_prefix("goto L_")
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
    };
    let mut i = 0;
    while i + 1 < lines.len() {
        let ind_len = lua_leading_spaces(&lines[i]).len();
        let trimmed = lines[i][ind_len..].trim();
        let is_terminator = is_uncond_goto(trimmed)
            || trimmed == "return"
            || trimmed.starts_with("return ")
            || (trimmed.starts_with("do return") && trimmed.ends_with(" end"))
            || trimmed == "break"
            || trimmed == "do break end";
        if is_terminator {
            // If `lines[i]` is an unconditional `goto L_N` and the entire remainder
            // of this block up to its closing `end`/`else`/`elseif`/`until` contains
            // no `::L_::` labels and is block-balanced, all those trailing statements
            // are unreachable dead code (and their locals cannot escape past the closer).
            if is_uncond_goto(trimmed) {
                let mut d = 0i32;
                let mut has_lbl = false;
                let mut blk_end = None;
                for (k, l) in lines.iter().enumerate().skip(i + 1) {
                    let kind = lua_leading_spaces(l).len();
                    let kt = l.trim();
                    if kt.starts_with("::") {
                        has_lbl = true;
                        break;
                    }
                    if d == 0
                        && (kind < ind_len
                            || (kind == ind_len
                                && (kt == "end" || kt == "else" || kt.starts_with("elseif ") || kt.starts_with("until "))))
                    {
                        blk_end = Some(k);
                        break;
                    }
                    d += lua_block_delta(kt);
                    if d < 0 {
                        break;
                    }
                }
                if !has_lbl && d == 0 && let Some(be) = blk_end && be > i + 1 {
                    lines.drain(i + 1..be);
                    i += 1;
                    continue;
                }
            }
            let mut j = i + 1;
            while j < lines.len() {
                let nind_len = lua_leading_spaces(&lines[j]).len();
                if nind_len != ind_len {
                    break;
                }
                let nt = lines[j][nind_len..].trim();
                if nt.starts_with("::")
                    || nt == "end"
                    || nt == "else"
                    || nt.starts_with("elseif ")
                    || nt.starts_with("until ")
                {
                    break;
                }
                if nt == "break"
                    || nt == "do break end"
                    || is_uncond_goto(nt)
                    || (nt.starts_with("if ") && nt.ends_with(" end"))
                {
                    lines.remove(j);
                    continue;
                }
                // Drop unreachable balanced nested blocks (`if`/`do`/`for`/`while`/`repeat`)
                // after an unconditional terminator if they contain no `::L_N::` labels.
                let is_stmt_block = nt == "do"
                    || nt == "repeat"
                    || (nt.starts_with("if ") && nt.ends_with(" then"))
                    || ((nt.starts_with("while ") || nt.starts_with("for ")) && nt.ends_with(" do"));
                if is_stmt_block {
                    let mut d = 1i32;
                    let mut k = j + 1;
                    let mut has_label = false;
                    while k < lines.len() && d > 0 {
                        let kt = lines[k].trim();
                        if kt.starts_with("::") {
                            has_label = true;
                            break;
                        }
                        d += lua_block_delta(kt);
                        k += 1;
                    }
                    if !has_label
                        && d == 0
                        && k > j + 1
                        && lua_leading_spaces(&lines[k - 1]).len() == ind_len
                        && (lines[k - 1].trim() == "end" || lines[k - 1].trim().starts_with("until "))
                    {
                        lines.drain(j..k);
                        continue;
                    }
                    break;
                }
                if nt.starts_with("if ")
                    || nt.starts_with("for ")
                    || nt.starts_with("while ")
                    || nt == "do"
                    || nt == "repeat"
                    || nt.starts_with("function ")
                    || nt.starts_with("local function ")
                {
                    break;
                }
                j += 1;
            }
        }
        i += 1;
    }
}

/// Lua rejects any `goto L_X` (whether at the same block level or inside a
/// nested `if`/`while`/`for` block) that jumps forward over a `local v = ...`
/// whose scope continues past `::L_X::`. For every `::L_X::`, find the earliest
/// forward `goto L_X` in the same enclosing block and hoist any `local`
/// declarations between them above that statement.
pub(super) fn polish_goto_over_local(lines: &mut Vec<String>) -> bool {
    let mut changed = false;
    let mut j = 0;
    while j < lines.len() {
        let ind = lua_leading_spaces(&lines[j]).to_string();
        let Some(lbl) = lines[j][ind.len()..]
            .strip_prefix("::")
            .and_then(|s| s.strip_suffix("::"))
            .filter(|s| s.starts_with("L_"))
            .map(str::to_string)
        else {
            j += 1;
            continue;
        };
        let needle = format!("goto {lbl}");
        // Walk backwards within the enclosing block (indent >= ind.len()) to find
        // the earliest line containing `goto L_X`.
        let mut earliest_goto: Option<usize> = None;
        let mut k = j;
        while k > 0 {
            k -= 1;
            let l = &lines[k];
            let lind = lua_leading_spaces(l);
            if lind.len() < ind.len() {
                break;
            }
            if let Some(pos) = l.find(&needle) {
                let after = &l[pos + needle.len()..];
                if !after.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
                    earliest_goto = Some(k);
                }
            }
        }
        let Some(mut hoist_at) = earliest_goto else {
            j += 1;
            continue;
        };
        // If `earliest_goto` is inside a nested block, walk back to the top-level
        // statement at `{ind}` that starts that block (never stopping on `else`/`elseif`).
        while hoist_at > 0 {
            let hl = &lines[hoist_at];
            let hind = lua_leading_spaces(hl);
            if hind.len() > ind.len() {
                hoist_at -= 1;
                continue;
            }
            if hind.len() == ind.len() {
                let ht = hl.trim();
                if ht == "else" || ht.starts_with("elseif ") {
                    hoist_at -= 1;
                    continue;
                }
            }
            break;
        }
        if lua_leading_spaces(&lines[hoist_at]).len() != ind.len() {
            j += 1;
            continue;
        }
        // Collect local names already declared at `{ind}` earlier in this block
        // so hoisting a `local a, b = ...` never shadows an existing local.
        let mut already_decl: HashSet<String> = HashSet::new();
        {
            let mut m = hoist_at;
            while m > 0 {
                m -= 1;
                let ml = &lines[m];
                let mind = lua_leading_spaces(ml);
                if mind.len() < ind.len() {
                    // Also include enclosing `for` loop variables and `function(...)`
                    // parameters so hoisting never shadows them inside the block.
                    let mt = ml.trim();
                    if let Some(rest) = mt.strip_prefix("for ")
                        && let Some(vars) = rest.split_once(" = ").or_else(|| rest.split_once(" in ")).map(|(v, _)| v)
                    {
                        for v in vars.split(',').map(str::trim) {
                            if is_lua_ident(v) {
                                already_decl.insert(v.to_string());
                            }
                        }
                    } else if let Some(pstart) = mt.find("function")
                        && let Some(open) = mt[pstart..].find('(')
                        && let Some(close) = mt[pstart + open + 1..].find(')')
                    {
                        let params = &mt[pstart + open + 1..pstart + open + 1 + close];
                        for v in params.split(',').map(str::trim) {
                            if is_lua_ident(v) {
                                already_decl.insert(v.to_string());
                            }
                        }
                    }
                    break;
                }
                if mind.len() == ind.len()
                    && let Some(rest) = ml.strip_prefix(&format!("{ind}local "))
                    && !rest.starts_with("function ")
                {
                    let lhs = rest.split_once(" = ").map_or(rest, |(l, _)| l);
                    for v in lhs.split(',') {
                        let vt = v.trim();
                        if is_lua_ident(vt) {
                            already_decl.insert(vt.to_string());
                        }
                    }
                }
            }
        }
        // Scan top-level lines at `{ind}` strictly between `hoist_at` and `j`.
        let mut hoisted: Vec<String> = Vec::new();
        let mut remove_idxs: Vec<usize> = Vec::new();
        let mut any_rewritten = false;
        for (idx, l) in lines.iter_mut().enumerate().take(j).skip(hoist_at + 1) {
            if lua_leading_spaces(l).len() == ind.len()
                && let Some(rest) = l.strip_prefix(&format!("{ind}local "))
                && !rest.starts_with("function ")
                && !rest.contains(" <close>")
            {
                if let Some((lhs, rhs)) = rest.split_once(" = ") {
                    let lhs_trim = lhs.trim();
                    if lhs_trim.split(',').all(|v| is_lua_ident(v.trim())) {
                        let to_hoist: Vec<&str> = lhs_trim
                            .split(',')
                            .map(str::trim)
                            .filter(|v| already_decl.insert((*v).to_string()))
                            .collect();
                        if !to_hoist.is_empty() {
                            hoisted.push(format!("{ind}local {}", to_hoist.join(", ")));
                        }
                        *l = format!("{ind}{lhs_trim} = {rhs}");
                        any_rewritten = true;
                    }
                } else {
                    let lhs_trim = rest.trim();
                    if !lhs_trim.is_empty() && lhs_trim.split(',').all(|v| is_lua_ident(v.trim())) {
                        let to_hoist: Vec<&str> = lhs_trim
                            .split(',')
                            .map(str::trim)
                            .filter(|v| already_decl.insert((*v).to_string()))
                            .collect();
                        if !to_hoist.is_empty() {
                            hoisted.push(format!("{ind}local {}", to_hoist.join(", ")));
                        }
                        remove_idxs.push(idx);
                        any_rewritten = true;
                    }
                }
            }
        }
        if any_rewritten {
            for idx in remove_idxs.into_iter().rev() {
                lines.remove(idx);
                j -= 1;
            }
            let n = hoisted.len();
            if n > 0 {
                lines.splice(hoist_at..hoist_at, hoisted);
            }
            j += n + 1;
            changed = true;
            continue;
        }
        j += 1;
    }
    changed
}


/// Simplify `do return ... end` to `return ...` when it is the last statement
/// in its enclosing block (immediately followed by `end`, `else`, or `elseif`).
fn polish_do_return(lines: &mut [String]) {
    for i in 0..lines.len() {
        let ind = lua_leading_spaces(&lines[i]).to_string();
        let t = &lines[i][ind.len()..];
        if let Some(inner) = t.strip_prefix("do ").and_then(|s| s.strip_suffix(" end"))
            && (inner == "return" || inner.starts_with("return "))
        {
            let at_block_end = match lines.get(i + 1) {
                None => true,
                Some(next) => {
                    let nind = lua_leading_spaces(next);
                    let nt = next.trim();
                    nind.len() < ind.len()
                        && (nt == "end" || nt == "else" || nt.starts_with("elseif ") || nt.starts_with("until "))
                }
            };
            if at_block_end {
                lines[i] = format!("{ind}{inner}");
            }
        }
    }
}

/// Fold adjacent plain printable-ASCII string literal concatenations (`"Sec" .. "ret"` -> `"Secret"`),
/// leaving escaped byte strings like `"a\001" .. "2"` intact.
fn fold_lua_const_concat(lines: &mut [String]) {
    for line in lines.iter_mut() {
        loop {
            let mut replaced = false;
            let bytes = line.as_bytes();
            let mut i = 0;
            while i < bytes.len() {
                if bytes[i] == b'"' {
                    let mut j = i + 1;
                    let mut clean1 = true;
                    while j < bytes.len() && bytes[j] != b'"' {
                        if bytes[j] == b'\\' {
                            clean1 = false;
                            j += 2;
                        } else {
                            j += 1;
                        }
                    }
                    if j < bytes.len()
                        && clean1
                        && line[j + 1..].starts_with(" .. \"")
                    {
                        let s2_start = j + 1 + " .. \"".len();
                        let mut k = s2_start;
                        let mut clean2 = true;
                        while k < bytes.len() && bytes[k] != b'"' {
                            if bytes[k] == b'\\' {
                                clean2 = false;
                                k += 2;
                            } else {
                                k += 1;
                            }
                        }
                        if k < bytes.len() && clean2 {
                            let merged = format!("\"{}{}\"", &line[i + 1..j], &line[s2_start..k]);
                            line.replace_range(i..=k, &merged);
                            replaced = true;
                            break;
                        }
                    }
                    i = j + 1;
                } else {
                    i += 1;
                }
            }
            if !replaced {
                break;
            }
        }
    }
}

/// Collapse `else\n    if COND then ... end\nend` into `elseif COND then ... end`.
fn polish_else_if(lines: &mut Vec<String>) -> bool {
    let mut i = 0;
    while i + 3 < lines.len() {
        let ind = lua_leading_spaces(&lines[i]).to_string();
        if lines[i] != format!("{ind}else") {
            i += 1;
            continue;
        }
        let inner_ind = format!("{ind}    ");
        if !lines[i + 1].starts_with(&format!("{inner_ind}if "))
            || !lines[i + 1].ends_with(" then")
        {
            i += 1;
            continue;
        }
        // Find matching `{inner_ind}end` for the inner `if`.
        let mut d = 1i32;
        let mut inner_end = None;
        for (j, l) in lines.iter().enumerate().skip(i + 2) {
            d += lua_block_delta(l.trim());
            if d == 0 && l == &format!("{inner_ind}end") {
                inner_end = Some(j);
                break;
            }
        }
        if let Some(ie) = inner_end
            && lines.get(ie + 1).is_some_and(|l| l == &format!("{ind}end"))
            && let Some(rest) = lines[i + 1]
                .strip_prefix(&format!("{inner_ind}if "))
                .map(str::to_string)
        {
            let mut rep = Vec::with_capacity(ie - i);
            rep.push(format!("{ind}elseif {rest}"));
            for l in &lines[i + 2..ie] {
                rep.push(l.strip_prefix("    ").unwrap_or(l).to_string());
            }
            lines.splice(i..=ie, rep);
            return true;
        }
        i += 1;
    }
    false
}

/// Fold `string.char(b1, b2, ...)` calls with all-printable ASCII byte literals
/// into a single Lua string literal (common in obfuscated Lua scripts).
fn fold_lua_string_char(lines: &mut [String]) {
    for line in lines.iter_mut() {
        while let Some(pos) = line.find("string.char(") {
            let args_start = pos + "string.char(".len();
            let Some(rel_end) = line[args_start..].find(')') else {
                break;
            };
            let args_str = &line[args_start..args_start + rel_end];
            if args_str.is_empty() {
                break;
            }
            let mut bytes = Vec::new();
            let mut ok = true;
            for part in args_str.split(',') {
                let p = part.trim();
                if let Ok(b) = p.parse::<u8>()
                    && (0x20..=0x7e).contains(&b)
                {
                    bytes.push(b);
                } else {
                    ok = false;
                    break;
                }
            }
            if !ok || bytes.len() < 2 {
                break;
            }
            let Ok(s) = String::from_utf8(bytes) else {
                break;
            };
            let lit = super::super::format_lua_string(&s);
            line.replace_range(pos..=args_start + rel_end, &lit);
        }
    }
}

fn polish_empty_then(lines: &mut Vec<String>) {
    let mut i = 0;
    while i + 2 < lines.len() {
        let ind = lua_leading_spaces(&lines[i]).to_string();
        let t = &lines[i][ind.len()..];
        if let Some(rest) = t.strip_prefix("if ")
            && let Some(cond) = rest.strip_suffix(" then")
            && lines[i + 1] == format!("{ind}else")
        {
            let neg = negate_lua_cond(cond);
            lines[i] = format!("{ind}if {neg} then");
            lines.remove(i + 1);
            continue;
        }
        i += 1;
    }
}

fn polish_while_gotos(lines: &mut Vec<String>) -> bool {
    let mut changed = false;
    let mut i = 0;
    while i + 1 < lines.len() {
        let ind = lua_leading_spaces(&lines[i]).to_string();
        let Some(lbl) = lines[i][ind.len()..]
            .strip_prefix("::")
            .and_then(|s| s.strip_suffix("::"))
            .filter(|s| s.starts_with("L_"))
            .map(str::to_string)
        else {
            i += 1;
            continue;
        };
        let next_t = lines[i + 1].strip_prefix(&ind).unwrap_or("");
        if !(next_t.starts_with("while ") && next_t.ends_with(" do")) {
            i += 1;
            continue;
        }
        // Find matching `{ind}end` for this `while`.
        let mut depth = 1i32;
        let mut end_idx = None;
        for (j, l) in lines.iter().enumerate().skip(i + 2) {
            depth += lua_block_delta(l.trim());
            if depth == 0 && l == &format!("{ind}end") {
                end_idx = Some(j);
                break;
            }
        }
        let Some(mut w_end) = end_idx else {
            i += 1;
            continue;
        };
        let body_ind = format!("{ind}    ");
        let goto_stmt = format!("goto {lbl}");

        // 1. Remove dead `goto L_H` right after `return` / `do return ... end` / `break`.
        let mut k = i + 2;
        while k < w_end {
            if lines[k].trim() == goto_stmt && k > i + 2 {
                let prev = lines[k - 1].trim();
                if prev == "return"
                    || prev.starts_with("return ")
                    || prev.starts_with("do return")
                    || prev == "break"
                {
                    lines.remove(k);
                    w_end -= 1;
                    changed = true;
                    continue;
                }
            }
            k += 1;
        }

        // 1b. If a `repeat ... until true` block sits in tail position of `while ... end`,
        // any `goto L_H` at loop depth 0 inside it can become `break` (exiting `repeat`
        // immediately reaches `while`'s `end` and loops back to `L_H`).
        if w_end > i + 2 && lines[w_end - 1] == format!("{body_ind}until true") {
            let mut d = 1i32;
            let mut rep_start = None;
            let mut r = w_end - 1;
            while r > i + 1 {
                r -= 1;
                let t = lines[r].trim();
                d -= lua_block_delta(t);
                if d == 0 && lines[r] == format!("{body_ind}repeat") {
                    rep_start = Some(r);
                    break;
                }
            }
            if let Some(rs) = rep_start {
                let mut stack: Vec<bool> = Vec::new();
                let mut did = false;
                for line in &mut lines[rs + 1..w_end - 1] {
                    let lt = line.trim().to_string();
                    if !stack.iter().any(|&b| b) {
                        if lt == goto_stmt {
                            let li = lua_leading_spaces(line).to_string();
                            *line = format!("{li}break");
                            did = true;
                        } else if line.contains(&format!(" then {goto_stmt} end")) {
                            *line = line.replace(&format!(" then {goto_stmt} end"), " then break end");
                            did = true;
                        } else if line.contains(&format!("; {goto_stmt} end")) {
                            *line = line.replace(&format!("; {goto_stmt} end"), "; break end");
                            did = true;
                        }
                    }
                    update_loop_stack(&mut stack, &lt);
                }
                if did {
                    changed = true;
                }
            }
        }

        // 2. Rewrite `if C then goto L_H end` or `if C then ... goto L_H end`
        // in any tail-positioned block inside the while body (top-level or nested `else`,
        // never inside a nested inner loop).
        let mut wstack: Vec<bool> = Vec::new();
        let mut k = i + 2;
        while k < w_end {
            let line = &lines[k];
            let k_ind = lua_leading_spaces(line).to_string();
            let in_inner_loop = wstack.iter().any(|&b| b);
            update_loop_stack(&mut wstack, line.trim());
            if in_inner_loop || k_ind.len() < body_ind.len() {
                k += 1;
                continue;
            }
            // Find the end of the block enclosing `k` at indent `k_ind`.
            let mut blk_end = w_end;
            if k_ind.len() > body_ind.len() {
                let mut d = 0i32;
                let mut found = None;
                for (m, l) in lines.iter().enumerate().skip(k) {
                    if m >= w_end {
                        break;
                    }
                    let lt = l.trim();
                    if d == 0 && (lt == "end" || lt == "else" || lt.starts_with("elseif ")) && lua_leading_spaces(l).len() < k_ind.len() {
                        found = Some(m);
                        break;
                    }
                    d += lua_block_delta(lt);
                }
                let Some(fe) = found else {
                    k += 1;
                    continue;
                };
                // Only valid if `fe..w_end` is purely closing `end` lines (tail position of `while`).
                if !lines[fe..w_end].iter().all(|l| l.trim() == "end") {
                    k += 1;
                    continue;
                }
                blk_end = fe;
            }
            // Tail `goto L_H` or `if C then goto L_H end` at the very end of the
            // `while` body is a no-op (falling off the end already loops back to `L_H`).
            if k + 1 == blk_end {
                if line == &format!("{k_ind}{goto_stmt}") {
                    lines.remove(k);
                    changed = true;
                    break;
                }
                if let Some(rest) = line.strip_prefix(&format!("{k_ind}if "))
                    && let Some(cond) = rest.strip_suffix(&format!(" then {goto_stmt} end"))
                {
                    lines[k] = format!("{k_ind}if {cond} then end");
                    changed = true;
                    break;
                }
            }
            // Single-line `if C then goto L_H end`
            if let Some(rest) = line.strip_prefix(&format!("{k_ind}if "))
                && let Some(cond) = rest.strip_suffix(&format!(" then {goto_stmt} end"))
                && k + 1 < blk_end
                && !lua_slice_has_external_label(lines, k + 1, blk_end)
            {
                let neg = negate_lua_cond(cond);
                let tail: Vec<String> = lines[k + 1..blk_end].iter().map(|s| format!("    {s}")).collect();
                let mut rep = Vec::with_capacity(tail.len() + 2);
                rep.push(format!("{k_ind}if {neg} then"));
                rep.extend(tail);
                rep.push(format!("{k_ind}end"));
                lines.splice(k..blk_end, rep);
                changed = true;
                break;
            }
            // Multi-line `if C then\n...\n    goto L_H\nend`
            if let Some(rest) = line.strip_prefix(&format!("{k_ind}if "))
                && rest.ends_with(" then")
            {
                let mut d = 1i32;
                let mut if_end = None;
                let mut has_else = false;
                for (m, l) in lines.iter().enumerate().skip(k + 1) {
                    if m >= blk_end {
                        break;
                    }
                    if d == 1 && (l == &format!("{k_ind}else") || l.starts_with(&format!("{k_ind}elseif "))) {
                        has_else = true;
                    }
                    d += lua_block_delta(l.trim());
                    if d == 0 && l == &format!("{k_ind}end") {
                        if_end = Some(m);
                        break;
                    }
                }
                if !has_else
                    && let Some(ie) = if_end
                    && ie >= k + 2
                    && lines[ie - 1] == format!("{k_ind}    {goto_stmt}")
                    && ie + 1 < blk_end
                    && !lua_slice_has_external_label(lines, ie + 1, blk_end)
                {
                    // Remove trailing `goto L_H`, turn `end` into `else`, indent tail, add `end`.
                    let tail: Vec<String> = lines[ie + 1..blk_end].iter().map(|s| format!("    {s}")).collect();
                    let mut rep = Vec::with_capacity(tail.len() + 2);
                    rep.push(format!("{k_ind}else"));
                    rep.extend(tail);
                    rep.push(format!("{k_ind}end"));
                    lines.splice(ie - 1..blk_end, rep);
                    changed = true;
                    break;
                }
            }
            k += 1;
        }

        // 3. Drop `::L_H::` if no `goto L_H` remains anywhere.
        if lua_count_goto(lines, &lbl) == 0 {
            lines.remove(i);
            changed = true;
            continue;
        }
        i += 1;
    }
    changed
}

pub(super) fn polish_repeat_until(lines: &mut Vec<String>) -> bool {
    let mut i = 0;
    while i + 1 < lines.len() {
        let ind = lua_leading_spaces(&lines[i]).to_string();
        let Some(lbl) = lines[i][ind.len()..]
            .strip_prefix("::")
            .and_then(|s| s.strip_suffix("::"))
            .filter(|s| s.starts_with("L_"))
            .map(str::to_string)
        else {
            i += 1;
            continue;
        };
        if lua_count_goto(lines, &lbl) != 1 {
            i += 1;
            continue;
        }
        let target_suffix = format!(" then goto {lbl} end");
        // Find `{ind}if COND then goto L_N end` at same block depth.
        let mut depth = 0i32;
        let mut end_idx = None;
        for (j, l) in lines.iter().enumerate().skip(i + 1) {
            if depth == 0
                && let Some(rest) = l.strip_prefix(&format!("{ind}if "))
                && rest.ends_with(&target_suffix)
            {
                end_idx = Some(j);
                break;
            }
            depth += lua_block_delta(l.trim());
            if depth < 0 {
                break;
            }
        }
        let Some(j) = end_idx else {
            i += 1;
            continue;
        };
        if j < i + 1 {
            i += 1;
            continue;
        }
        // Safety: hoist any top-level `local X` declared at `{ind}` inside `i+1..j`
        // that is read after `j` (before being overwritten) to right above `repeat`.
        // Reject only if a `local function` or `<close>` variable leaks.
        let mut unhoistable_leak = false;
        let mut leaking_vars: HashSet<String> = HashSet::new();
        let mut scope_end = lines.len();
        for (k, after) in lines.iter().enumerate().skip(j + 1) {
            let aind = lua_leading_spaces(after).len();
            let at = after.trim();
            if aind < ind.len()
                || (aind == ind.len() && (at == "end" || at == "else" || at.starts_with("elseif ") || at.starts_with("until ")))
            {
                scope_end = k;
                break;
            }
        }
        for l in &lines[i + 1..j] {
            if let Some(rest) = l.strip_prefix(&format!("{ind}local ")) {
                let is_unhoistable = rest.starts_with("function ") || rest.contains(" <close>");
                let lhs = rest
                    .strip_prefix("function ")
                    .and_then(|s| s.split('(').next())
                    .or_else(|| rest.split('=').next())
                    .unwrap_or("");
                for v in lhs.split(',') {
                    let vn = v.trim();
                    if is_lua_ident(vn) {
                        for after in &lines[j + 1..scope_end] {
                            let at = after.trim();
                            // If `vn` is cleanly redeclared or reassigned at `{ind}` before being read, it doesn't leak.
                            if lua_leading_spaces(after).len() == ind.len()
                                && let Some(lrest) = at.strip_prefix("local ")
                                && !lrest.starts_with("function ")
                            {
                                let (alhs, arhs) = lrest.split_once(" = ").unwrap_or((lrest, ""));
                                if alhs.split(',').any(|av| av.trim() == vn) && !reads_name(arhs, vn) {
                                    break;
                                }
                            }
                            if reads_name(after, vn) {
                                if is_unhoistable {
                                    unhoistable_leak = true;
                                } else {
                                    leaking_vars.insert(vn.to_string());
                                }
                                break;
                            }
                        }
                    }
                }
            }
        }
        if unhoistable_leak || lua_slice_has_external_label(lines, i + 1, j) {
            i += 1;
            continue;
        }
        let mut already_decl: HashSet<String> = HashSet::new();
        if !leaking_vars.is_empty() {
            let mut m = i;
            while m > 0 {
                m -= 1;
                let ml = &lines[m];
                let mind = lua_leading_spaces(ml);
                if mind.len() < ind.len() {
                    break;
                }
                if mind.len() == ind.len()
                    && let Some(rest) = ml.strip_prefix(&format!("{ind}local "))
                    && !rest.starts_with("function ")
                {
                    let lhs = rest.split_once(" = ").map_or(rest, |(l, _)| l);
                    for v in lhs.split(',').map(str::trim) {
                        if is_lua_ident(v) {
                            already_decl.insert(v.to_string());
                        }
                    }
                }
            }
        }
        let Some(cond) = lines[j]
            .strip_prefix(&format!("{ind}if "))
            .and_then(|s| s.strip_suffix(&target_suffix))
            .map(str::to_string)
        else {
            i += 1;
            continue;
        };
        let until_cond = negate_lua_cond(&cond);
        // If `::L_exit::` immediately follows `j` at `{ind}`, rewrite any
        // `goto L_exit` inside this `repeat` body (outside nested loops) to `break`.
        let exit_lbl = lines.get(j + 1).and_then(|l| {
            l.strip_prefix(&format!("{ind}::"))
                .and_then(|s| s.strip_suffix("::"))
                .filter(|s| s.starts_with("L_") && s[2..].bytes().all(|b| b.is_ascii_digit()))
                .map(str::to_string)
        });
        let mut hoisted: Vec<String> = Vec::new();
        let mut body_src: Vec<String> = Vec::with_capacity(j - (i + 1));
        for l in &lines[i + 1..j] {
            if !leaking_vars.is_empty()
                && lua_leading_spaces(l).len() == ind.len()
                && let Some(rest) = l.strip_prefix(&format!("{ind}local "))
                && !rest.starts_with("function ")
                && !rest.contains(" <close>")
            {
                if let Some((lhs, rhs)) = rest.split_once(" = ") {
                    let lhs_trim = lhs.trim();
                    if lhs_trim.split(',').all(|v| is_lua_ident(v.trim()))
                        && lhs_trim.split(',').any(|v| leaking_vars.contains(v.trim()))
                    {
                        let to_hoist: Vec<&str> = lhs_trim
                            .split(',')
                            .map(str::trim)
                            .filter(|v| already_decl.insert((*v).to_string()))
                            .collect();
                        if !to_hoist.is_empty() {
                            hoisted.push(format!("{ind}local {}", to_hoist.join(", ")));
                        }
                        body_src.push(format!("{ind}{lhs_trim} = {rhs}"));
                        continue;
                    }
                } else {
                    let lhs_trim = rest.trim();
                    if !lhs_trim.is_empty()
                        && lhs_trim.split(',').all(|v| is_lua_ident(v.trim()))
                        && lhs_trim.split(',').any(|v| leaking_vars.contains(v.trim()))
                    {
                        let to_hoist: Vec<&str> = lhs_trim
                            .split(',')
                            .map(str::trim)
                            .filter(|v| already_decl.insert((*v).to_string()))
                            .collect();
                        if !to_hoist.is_empty() {
                            hoisted.push(format!("{ind}local {}", to_hoist.join(", ")));
                        }
                        continue;
                    }
                }
            }
            body_src.push(l.clone());
        }
        let mut rep = Vec::with_capacity(hoisted.len() + body_src.len() + 2);
        rep.extend(hoisted);
        rep.push(format!("{ind}repeat"));
        let mut inner_loop = 0i32;
        for l in &body_src {
            let mut line = format!("    {l}");
            if let Some(ref elbl) = exit_lbl {
                let exit_goto = format!("goto {elbl}");
                let t = line.trim().to_string();
                if (t.starts_with("while ") && t.ends_with(" do"))
                    || (t.starts_with("for ") && t.ends_with(" do"))
                    || t == "repeat"
                {
                    inner_loop += 1;
                }
                if inner_loop == 0 {
                    if t == exit_goto {
                        let li = lua_leading_spaces(&line).to_string();
                        line = format!("{li}break");
                    } else if line.contains(&format!(" then {exit_goto} end")) {
                        line = line.replace(&format!(" then {exit_goto} end"), " then break end");
                    }
                }
                if inner_loop > 0 && (t == "end" || t.starts_with("until ")) {
                    inner_loop -= 1;
                }
            }
            rep.push(line);
        }
        rep.push(format!("{ind}until {until_cond}"));
        lines.splice(i..=j, rep);
        if let Some(elbl) = exit_lbl
            && lua_count_goto(lines, &elbl) == 0
            && let Some(pos) = lines.iter().position(|l| l == &format!("{ind}::{elbl}::"))
        {
            lines.remove(pos);
        }
        return true;
    }
    false
}

