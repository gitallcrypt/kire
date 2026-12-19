//! Advanced program-understanding & agent-oriented inspection backends:
//! - IR / pass inspector (`function_ir`)
//! - Forward/backward data-flow slicing (`dataflow_slice`)
//! - Vulnerability sink/source audit (`vuln_audit`)
//! - Structured JSON AST/CFG export (`decompile_graph`)
//! - Inline xref decompilation snippets (`xref_snippets`)
//! - Interactive Version Tracking carry-over preview & apply (`diff_carry_preview` / `diff_carry_apply`)

use std::collections::{BTreeMap, HashSet};

use rusqlite::{Connection, params};
use serde_json::{Value, json};

use super::funcs;

/// Dangerous sink definitions: (callee_substring, category, base_severity, reason).
const SINKS: &[(&str, &str, &str, &str)] = &[
    ("gets", "buffer-overflow", "high", "unbounded read into buffer"),
    ("strcpy", "buffer-overflow", "high", "unbounded string copy"),
    ("strcat", "buffer-overflow", "high", "unbounded string concatenation"),
    ("sprintf", "buffer-overflow", "high", "unbounded formatted write"),
    ("vsprintf", "buffer-overflow", "high", "unbounded variadic formatted write"),
    ("scanf", "buffer-overflow", "medium", "potentially unbounded formatted input"),
    ("memcpy", "memory-copy", "medium", "raw memory copy (check length bounds)"),
    ("memmove", "memory-copy", "medium", "raw memory move (check length bounds)"),
    ("system", "command-exec", "high", "shell command execution"),
    ("popen", "command-exec", "high", "shell pipeline execution"),
    ("execve", "command-exec", "high", "process execution"),
    ("execl", "command-exec", "high", "process execution"),
    ("WinExec", "command-exec", "high", "Windows command execution"),
    ("ShellExecute", "command-exec", "high", "Windows shell execution"),
    ("CreateProcess", "command-exec", "medium", "Windows process creation"),
    ("alloca", "stack-alloc", "medium", "dynamic stack allocation (check size)"),
];

/// Untrusted input sources that elevate sink findings when data flows from them.
const SOURCES: &[&str] = &[
    "recv",
    "recvfrom",
    "read",
    "fread",
    "fgets",
    "getenv",
    "getchar",
    "InternetReadFile",
    "WinHttpReadData",
    "WSARecv",
    "argv",
];

/// Format-string sinks where a non-literal format argument is a high-severity finding.
const FMT_SINKS: &[(&str, usize)] = &[
    ("printf", 0),
    ("fprintf", 1),
    ("snprintf", 2),
    ("syslog", 1),
];

/// Extract identifier tokens from a C/Java/C# statement.
fn idents_in(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_str = false;
    let mut esc = false;
    for ch in s.chars() {
        if in_str {
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        if ch == '"' {
            if !cur.is_empty() {
                if !cur.as_bytes()[0].is_ascii_digit() {
                    out.push(std::mem::take(&mut cur));
                } else {
                    cur.clear();
                }
            }
            in_str = true;
            continue;
        }
        if ch.is_ascii_alphanumeric() || ch == '_' {
            cur.push(ch);
        } else if !cur.is_empty() {
            if !cur.as_bytes()[0].is_ascii_digit() {
                out.push(std::mem::take(&mut cur));
            } else {
                cur.clear();
            }
        }
    }
    if !cur.is_empty() && !cur.as_bytes()[0].is_ascii_digit() {
        out.push(cur);
    }
    out
}

/// Split a statement into `(lhs_var, rhs_expr)` if it is an assignment.
fn split_assign(line: &str) -> Option<(String, &str)> {
    let t = line.trim();
    if t.starts_with("if ") || t.starts_with("while ") || t.starts_with("for ") || t.starts_with("//") {
        return None;
    }
    // Find first `=` that isn't `==`, `!=`, `<=`, `>=`
    let bytes = t.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b'='
            && bytes.get(i.wrapping_sub(1)).is_none_or(|&p| !matches!(p, b'=' | b'!' | b'<' | b'>'))
            && bytes.get(i + 1) != Some(&b'=')
        {
            let lhs = t[..i].trim_end_matches(|c: char| "+-*/&|^<>% ".contains(c));
            let rhs = t[i + 1..].trim();
            let lhs_var = idents_in(lhs).into_iter().last()?;
            return Some((lhs_var, rhs));
        }
    }
    None
}

/// Compute a backward or forward data-flow slice of `var` over decompiled text.
pub fn slice_code(code: &str, var: &str, direction: &str) -> Value {
    let lines: Vec<&str> = code.lines().collect();
    let backward = direction != "forward";
    let mut tracked: HashSet<String> = HashSet::new();
    tracked.insert(var.to_string());
    let mut hit_lines: BTreeMap<usize, &str> = BTreeMap::new();

    if backward {
        for (idx, &line) in lines.iter().enumerate().rev() {
            if let Some((lhs, rhs)) = split_assign(line) {
                if tracked.contains(&lhs) {
                    hit_lines.insert(idx + 1, line);
                    for id in idents_in(rhs) {
                        tracked.insert(id);
                    }
                }
            } else if idents_in(line).iter().any(|id| tracked.contains(id)) {
                hit_lines.insert(idx + 1, line);
            }
        }
    } else {
        for (idx, &line) in lines.iter().enumerate() {
            if let Some((lhs, rhs)) = split_assign(line) {
                if idents_in(rhs).iter().any(|id| tracked.contains(id)) {
                    tracked.insert(lhs);
                    hit_lines.insert(idx + 1, line);
                } else if tracked.contains(&lhs) {
                    hit_lines.insert(idx + 1, line);
                }
            } else if idents_in(line).iter().any(|id| tracked.contains(id)) {
                hit_lines.insert(idx + 1, line);
            }
        }
    }

    let mut vars: Vec<String> = tracked.into_iter().collect();
    vars.sort();
    let slice_lines: Vec<Value> = hit_lines
        .into_iter()
        .map(|(ln, text)| json!({ "line": ln, "text": text }))
        .collect();
    json!({
        "variable": var,
        "direction": if backward { "backward" } else { "forward" },
        "dependent_vars": vars,
        "lines": slice_lines,
    })
}

/// Extract decompiled source text from `code_cache.body` (JSON `{"text": ...}` or raw).
fn extract_cached_text(body: &str) -> String {
    if let Ok(v) = serde_json::from_str::<Value>(body)
        && let Some(t) = v["text"].as_str()
    {
        return t.to_string();
    }
    body.to_string()
}

/// Data-flow slice API handler for a function in the project DB.
pub fn dataflow_slice(
    conn: &Connection,
    fn_id: i64,
    var: &str,
    direction: &str,
) -> Result<Value, (u16, String)> {
    if var.trim().is_empty() {
        return Err((400, "missing 'var' query parameter".into()));
    }
    let (_, addr, name, _) = lookup_function_by_id(conn, fn_id)?;
    let code = load_decompiled_text_by_id(conn, fn_id)?;
    let mut out = slice_code(&code, var.trim(), direction);
    out["function_id"] = json!(fn_id);
    out["name"] = json!(name);
    out["address"] = json!(format!("{addr:#x}"));
    Ok(out)
}

/// Vulnerability sink/source audit over all cached decompiled functions in a binary.
pub fn vuln_audit(conn: &Connection, bin_id: i64) -> Result<Value, (u16, String)> {
    let mut stmt = conn
        .prepare(
            "SELECT f.id, f.address, COALESCE(f.name, ''), c.body
             FROM functions f
             JOIN code_cache c ON c.function_id = f.id AND c.kind = 'decompile'
             WHERE f.binary_id = ?1
             ORDER BY f.address",
        )
        .map_err(|e| (500, e.to_string()))?;
    let rows = stmt
        .query_map(params![bin_id], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)? as u64,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        })
        .map_err(|e| (500, e.to_string()))?;

    let mut findings: Vec<Value> = Vec::new();
    let mut high = 0usize;
    let mut medium = 0usize;
    let mut info = 0usize;

    for row in rows.flatten() {
        let (fid, addr, fname, body) = row;
        let code = extract_cached_text(&body);
        // (The parameters by the names the code gives them too, `s` for
        // `a1`: change 933.)
        let param_names: Vec<String> = serde_json::from_str::<Value>(&body)
            .ok()
            .and_then(|v| v["vars"].as_array().cloned())
            .into_iter()
            .flatten()
            .filter(|v| v["kind"] == "param")
            .flat_map(|v| {
                v["names"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|n| n.as_str().map(str::to_string))
                    .collect::<Vec<_>>()
            })
            .collect();
        let func_name = if fname.is_empty() {
            format!("sub_{addr:x}")
        } else {
            fname
        };
        let has_source = SOURCES.iter().any(|src| code.contains(src));
        let lines: Vec<&str> = code.lines().collect();
        for (li, &line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with("//") || trimmed.starts_with("/*") {
                continue;
            }
            for &(sink, category, base_sev, reason) in SINKS {
                let needle = format!("{sink}(");
                if let Some(pos) = trimmed.find(&needle) {
                    let prev_ok = pos == 0
                        || !trimmed.as_bytes()[pos - 1].is_ascii_alphanumeric()
                            && trimmed.as_bytes()[pos - 1] != b'_';
                    if !prev_ok {
                        continue;
                    }
                    let args_str = trimmed[pos + needle.len()..]
                        .split(')')
                        .next()
                        .unwrap_or("");
                    let arg_ids = idents_in(args_str);
                    let tainted_param = arg_ids
                        .iter()
                        .any(|id| {
                            (id.starts_with('a') && id[1..].chars().all(|c| c.is_ascii_digit()))
                                || param_names.iter().any(|n| n == id)
                        });
                    let sev = if base_sev == "high" || (base_sev == "medium" && has_source) {
                        high += 1;
                        "high"
                    } else if base_sev == "medium" {
                        medium += 1;
                        "medium"
                    } else {
                        info += 1;
                        "info"
                    };
                    findings.push(json!({
                        "function_id": fid,
                        "function": func_name,
                        "address": format!("{addr:#x}"),
                        "line": li + 1,
                        "sink": sink,
                        "category": category,
                        "severity": sev,
                        "reason": reason,
                        "tainted_from_source": has_source,
                        "uses_param": tainted_param,
                        "code": trimmed,
                    }));
                }
            }
            for &(fsink, fmt_arg_idx) in FMT_SINKS {
                let needle = format!("{fsink}(");
                if let Some(pos) = trimmed.find(&needle) {
                    let prev_ok = pos == 0
                        || !trimmed.as_bytes()[pos - 1].is_ascii_alphanumeric()
                            && trimmed.as_bytes()[pos - 1] != b'_';
                    if !prev_ok {
                        continue;
                    }
                    let args_part = trimmed[pos + needle.len()..].split(')').next().unwrap_or("");
                    let args: Vec<&str> = args_part.split(',').map(str::trim).collect();
                    if let Some(&fmt_arg) = args.get(fmt_arg_idx)
                        && !fmt_arg.is_empty()
                        && !fmt_arg.starts_with('"')
                        && !fmt_arg.starts_with("L\"")
                    {
                        high += 1;
                        findings.push(json!({
                            "function_id": fid,
                            "function": func_name,
                            "address": format!("{addr:#x}"),
                            "line": li + 1,
                            "sink": fsink,
                            "category": "format-string",
                            "severity": "high",
                            "reason": "non-literal format string argument",
                            "tainted_from_source": has_source,
                            "uses_param": true,
                            "code": trimmed,
                        }));
                    }
                }
            }
        }
    }

    findings.sort_by_key(|f| match f["severity"].as_str() {
        Some("high") => 0,
        Some("medium") => 1,
        _ => 2,
    });

    Ok(json!({
        "binary_id": bin_id,
        "counts": { "high": high, "medium": medium, "info": info, "total": findings.len() },
        "findings": findings,
    }))
}

/// Lifted IR / pass inspector for a function in the project DB.
pub fn function_ir(conn: &Connection, fn_id: i64) -> Result<Value, (u16, String)> {
    let (bin_id, addr, name, size) = lookup_function_by_id(conn, fn_id)?;
    let (path, sha): (String, String) = conn
        .query_row(
            "SELECT path, sha256 FROM binaries WHERE id = ?1",
            [bin_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|_| (404, "no such binary".into()))?;
    let ir = funcs::with_binary(&path, &sha, |obj, _, _| {
        let ctx = crate::decompile::context_with(obj, Box::new(|_| None), Vec::new());
        crate::decompile::dump_ir(obj, &ctx, addr, size)
    })
    .map_err(|m| (500, m))?;
    Ok(json!({
        "function_id": fn_id,
        "binary_id": bin_id,
        "address": format!("{addr:#x}"),
        "name": name,
        "ir": ir,
    }))
}

/// Structured JSON AST/CFG export (`decompile-graph`) with `mode=fast|thorough`.
pub fn decompile_graph(conn: &Connection, fn_id: i64, mode: &str) -> Result<Value, (u16, String)> {
    let (bin_id, addr, name, size) = lookup_function_by_id(conn, fn_id)?;
    let code = load_decompiled_text_by_id(conn, fn_id)?;
    let mode_norm = if mode == "fast" { "fast" } else { "thorough" };

    let mut signature = String::new();
    let mut locals: Vec<String> = Vec::new();
    let mut calls: Vec<Value> = Vec::new();
    let mut lines_json: Vec<Value> = Vec::new();

    for (i, line) in code.lines().enumerate() {
        let t = line.trim();
        if signature.is_empty() && !t.is_empty() && !t.starts_with("//") && !t.starts_with("/*") {
            signature = t.trim_end_matches('{').trim().to_string();
        }
        if t.ends_with(';')
            && !t.contains('(')
            && !t.starts_with("return")
            && !t.starts_with("break")
            && !t.starts_with("continue")
            && !t.starts_with("goto")
            && let Some((lhs, _)) = split_assign(t)
            && !locals.contains(&lhs)
        {
            locals.push(lhs);
        }
        let mut rest = t;
        while let Some(p) = rest.find('(') {
            let before = &rest[..p];
            if let Some(callee) = idents_in(before).into_iter().last()
                && !matches!(
                    callee.as_str(),
                    "if" | "while" | "for" | "switch" | "sizeof" | "return" | "catch" | "synchronized"
                )
            {
                calls.push(json!({ "line": i + 1, "callee": callee }));
            }
            rest = &rest[p + 1..];
        }
        lines_json.push(json!({ "line": i + 1, "text": line }));
    }

    let mut blocks_json: Vec<Value> = Vec::new();
    if mode_norm == "thorough"
        && let Ok((path, sha)) = conn.query_row::<(String, String), _, _>(
            "SELECT path, sha256 FROM binaries WHERE id = ?1",
            [bin_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        && let Ok(blocks) = funcs::with_binary(&path, &sha, |obj, _, _| {
            let ctx = crate::decompile::context_with(obj, Box::new(|_| None), Vec::new());
            crate::decompile::graph(obj, &ctx, addr, size)
        })
    {
        for (bi, b) in blocks.iter().enumerate() {
            let succs: Vec<Value> = b
                .succs
                .iter()
                .map(|(t, k)| json!({ "target": format!("{t:#x}"), "kind": k }))
                .collect();
            blocks_json.push(json!({
                "id": bi,
                "start": format!("{:#x}", b.start),
                "end_kind": b.end,
                "reached": b.reached,
                "insn_count": b.addrs.len(),
                "succs": succs,
            }));
        }
    }

    Ok(json!({
        "function_id": fn_id,
        "binary_id": bin_id,
        "address": format!("{addr:#x}"),
        "name": name,
        "size": size,
        "mode": mode_norm,
        "signature": signature,
        "locals": locals,
        "calls": calls,
        "blocks": blocks_json,
        "lines": lines_json,
    }))
}

/// Show all xref decompilations inline (IDA 9 style): returns surrounding
/// decompiled call-site snippets from every caller referencing `fn_id`.
pub fn xref_snippets(conn: &Connection, fn_id: i64) -> Result<Value, (u16, String)> {
    let (bin_id, addr, target_display, _) = lookup_function_by_id(conn, fn_id)?;
    let short_target = target_display
        .rsplit("::")
        .next()
        .unwrap_or(&target_display)
        .rsplit('.')
        .next()
        .unwrap_or(&target_display);

    let callers = funcs::callers(conn, fn_id, 100).map_err(|e| (500, e.to_string()))?;
    let mut snippets: Vec<Value> = Vec::new();
    for caller in callers {
        let cid = caller.function.id;
        let Ok(code) = load_decompiled_text_by_id(conn, cid) else {
            continue;
        };
        let cname = caller.function.label.clone();
        let caller_addr = caller.function.address;
        let lines: Vec<&str> = code.lines().collect();
        let mut matched_any = false;
        for (li, &line) in lines.iter().enumerate() {
            if line.contains(&target_display)
                || line.contains(short_target)
                || line.contains(&format!("{addr:#x}"))
            {
                let start = li.saturating_sub(2);
                let end = (li + 3).min(lines.len());
                let excerpt = lines[start..end].join("\n");
                snippets.push(json!({
                    "caller_id": cid,
                    "caller": cname,
                    "caller_address": format!("{caller_addr:#x}"),
                    "line": li + 1,
                    "match_line": line.trim(),
                    "snippet": excerpt,
                }));
                matched_any = true;
                if snippets.len() >= 120 {
                    break;
                }
            }
        }
        if !matched_any {
            let preview = lines.iter().take(5).copied().collect::<Vec<_>>().join("\n");
            snippets.push(json!({
                "caller_id": cid,
                "caller": cname,
                "caller_address": format!("{caller_addr:#x}"),
                "line": 1,
                "match_line": "(indirect or inlined call)",
                "snippet": preview,
            }));
        }
    }

    Ok(json!({
        "function_id": fn_id,
        "binary_id": bin_id,
        "target": target_display,
        "address": format!("{addr:#x}"),
        "count": snippets.len(),
        "snippets": snippets,
    }))
}

type CarryFnRow = (i64, u64, String, u64);

/// Interactive Version Tracking carry-over preview: compares two binaries in
/// the project and returns candidate name/comment carry-overs with confidence scores.
pub fn diff_carry_preview(conn: &Connection, bin_a: i64, bin_b: i64) -> Result<Value, (u16, String)> {
    let load = |bid: i64| -> Result<Vec<CarryFnRow>, (u16, String)> {
        let mut s = conn
            .prepare(
                "SELECT f.id, f.address, COALESCE(f.name, ''), COALESCE(f.size, 0)
                 FROM functions f WHERE f.binary_id = ?1 ORDER BY f.address",
            )
            .map_err(|e| (500, e.to_string()))?;
        let r = s
            .query_map([bid], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)? as u64,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)? as u64,
                ))
            })
            .map_err(|e| (500, e.to_string()))?;
        Ok(r.flatten().collect())
    };
    let fa = load(bin_a)?;
    let fb = load(bin_b)?;

    let mut b_by_size: BTreeMap<u64, Vec<&(i64, u64, String, u64)>> = BTreeMap::new();
    for f in &fb {
        if f.3 >= 16 {
            b_by_size.entry(f.3).or_default().push(f);
        }
    }

    let mut items: Vec<Value> = Vec::new();
    let mut used_b: HashSet<i64> = HashSet::new();
    for &(_id_a, addr_a, ref name_a, size_a) in &fa {
        if name_a.is_empty() || name_a.starts_with("sub_") {
            continue;
        }
        if fb.iter().any(|x| &x.2 == name_a) {
            continue;
        }
        if let Some(cands) = b_by_size.get(&size_a)
            && cands.len() == 1
        {
            let &(id_b, addr_b, ref name_b, _) = cands[0];
            if (name_b.is_empty() || name_b.starts_with("sub_")) && used_b.insert(id_b) {
                items.push(json!({
                    "source_address": format!("{addr_a:#x}"),
                    "target_function_id": id_b,
                    "target_address": format!("{addr_b:#x}"),
                    "source_name": name_a,
                    "target_name": if name_b.is_empty() { format!("sub_{addr_b:x}") } else { name_b.clone() },
                    "confidence": 0.85,
                    "reason": "unique-size-match",
                }));
            }
        }
    }

    Ok(json!({
        "source_binary_id": bin_a,
        "target_binary_id": bin_b,
        "count": items.len(),
        "items": items,
    }))
}

/// Apply accepted carry-over renames to `target_binary_id`.
pub fn diff_carry_apply(conn: &Connection, body: &Value) -> Result<Value, (u16, String)> {
    let bin_b = body["target_binary_id"]
        .as_i64()
        .ok_or((400, "missing target_binary_id".into()))?;
    let items = body["items"]
        .as_array()
        .ok_or((400, "missing items array".into()))?;
    let mut applied = 0usize;
    for it in items {
        let Some(new_name) = it["source_name"].as_str() else {
            continue;
        };
        if new_name.is_empty() {
            continue;
        }
        if let Some(fid) = it["target_function_id"].as_i64() {
            let _ = conn.execute(
                "UPDATE functions SET name = ?1 WHERE id = ?2 AND binary_id = ?3",
                params![new_name, fid, bin_b],
            );
            applied += 1;
        } else if let Some(addr_s) = it["target_address"].as_str()
            && let Ok(addr) = u64::from_str_radix(addr_s.trim_start_matches("0x"), 16)
        {
            let _ = conn.execute(
                "UPDATE functions SET name = ?1 WHERE binary_id = ?2 AND address = ?3",
                params![new_name, bin_b, addr as i64],
            );
            applied += 1;
        }
    }
    Ok(json!({ "applied": applied, "target_binary_id": bin_b }))
}

fn lookup_function_by_id(conn: &Connection, fn_id: i64) -> Result<(i64, u64, String, u64), (u16, String)> {
    conn.query_row(
        "SELECT binary_id, address, COALESCE(name, ''), COALESCE(size, 0) FROM functions WHERE id = ?1",
        params![fn_id],
        |r| {
            let bid: i64 = r.get(0)?;
            let addr: i64 = r.get(1)?;
            let n: String = r.get(2)?;
            let sz: i64 = r.get(3)?;
            let ua = addr as u64;
            Ok((
                bid,
                ua,
                if n.is_empty() { format!("sub_{ua:x}") } else { n },
                sz.max(1) as u64,
            ))
        },
    )
    .map_err(|_| (404, format!("no function with id {fn_id}")))
}

fn load_decompiled_text_by_id(conn: &Connection, fn_id: i64) -> Result<String, (u16, String)> {
    let body: String = conn
        .query_row(
            "SELECT body FROM code_cache WHERE function_id = ?1 AND kind = 'decompile'",
            params![fn_id],
            |r| r.get(0),
        )
        .map_err(|_| (404, format!("no decompiled code cached for function {fn_id}")))?;
    Ok(extract_cached_text(&body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backward_and_forward_slice_tracks_dependencies() {
        let code = "\
void f(char *a1) {
    char *p = a1;
    int len = strlen(p);
    int unrelated = 42;
    char buf[64];
    memcpy(buf, p, len);
    return;
}";
        let back = slice_code(code, "len", "backward");
        let vars: Vec<&str> = back["dependent_vars"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(vars.contains(&"len") && vars.contains(&"p") && vars.contains(&"a1"), "{back}");
        assert!(!vars.contains(&"unrelated"), "{back}");

        let fwd = slice_code(code, "a1", "forward");
        let fvars: Vec<&str> = fwd["dependent_vars"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(fvars.contains(&"p") && fvars.contains(&"len"), "{fwd}");
    }
}
