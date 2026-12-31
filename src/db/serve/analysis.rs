//! Exception tables, symbol cross-references, SQL console, and argument dataflow endpoints.

use std::time::Instant;

use rusqlite::Connection;
use serde_json::{Value, json};

use super::browse::function_qualified_name;
use super::decompile::{Job, binary_names, decompile, kept_code, session};
use super::{ApiResult, Params, SQL_MAX_ROWS, SQL_TIME_LIMIT, db_err, like_pattern, one, rows, value};

pub(super) fn binary_exceptions(conn: &Connection, binary_id: i64) -> ApiResult {
    let (path, sha): (String, String) = conn
        .query_row(
            "SELECT path, sha256 FROM binaries WHERE id = ?1",
            [binary_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|_| (404, "no such binary".to_string()))?;
    let (names, _) = binary_names(conn, binary_id)?;
    let ids = function_ids(conn, binary_id)?;
    let list = crate::db::funcs::with_binary(&path, &sha, |obj, _, _| {
        let n = |a: u64| names.get(&a).cloned();
        Ok(crate::eh::find(obj, &n))
    })
    .map_err(|msg| (409, msg))?;
    let name_lookup = |a: u64| names.get(&a).cloned();
    let mut entries = Vec::new();
    let mut outline = String::new();
    for e in list.iter().filter(|e| !e.regions.is_empty()).take(500) {
        let fname = names
            .get(&e.start)
            .cloned()
            .unwrap_or_else(|| format!("sub_{:x}", e.start));
        let fid = ids.get(&e.start).copied();
        let scheme = e.scheme.describe();
        let mut regs = Vec::new();
        outline.push_str(&format!("{fname} (0x{:x}, {scheme}):\n", e.start));
        for r in &e.regions {
            outline.push_str(&format!("  try [0x{:x}..0x{:x}]\n", r.begin, r.end));
            let mut acts = Vec::new();
            for a in &r.actions {
                let text = a.describe(&name_lookup);
                let target = a.target();
                let target_name = names
                    .get(&target)
                    .cloned()
                    .unwrap_or_else(|| format!("0x{target:x}"));
                outline.push_str(&format!("    {text} -> {target_name}\n"));
                acts.push(json!({
                    "text": text,
                    "target": format!("{target:x}"),
                    "target_name": target_name,
                    "target_id": ids.get(&target).copied(),
                }));
            }
            regs.push(json!({
                "begin": format!("{:x}", r.begin),
                "end": format!("{:x}", r.end),
                "actions": acts,
            }));
        }
        entries.push(json!({
            "function_id": fid,
            "name": fname,
            "start": format!("{:x}", e.start),
            "scheme": scheme,
            "regions": regs,
        }));
    }
    Ok(json!({
        "total": list.iter().filter(|e| !e.regions.is_empty()).count(),
        "entries": entries,
        "outline": outline,
    }))
}

pub(super) fn exceptions(conn: &Connection, id: i64) -> ApiResult {
    let (path, sha, address, size, binary_id): (String, String, i64, i64, i64) = conn
        .query_row(
            "SELECT b.path, b.sha256, f.address, f.size, f.binary_id
             FROM functions f JOIN binaries b ON b.id = f.binary_id WHERE f.id = ?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .map_err(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => (404, "no such function".to_string()),
            e => db_err(e),
        })?;
    let (start, end) = (address as u64, (address + size.max(1)) as u64);
    // (By the binary's kept decompiler, `session`, where there is one: the
    // binary's entries, names and functions read once, not for each
    // function shown. Since change 463.)
    if let Some(s) = session(conn, binary_id) {
        let (tx, rx) = std::sync::mpsc::channel();
        if s.send(Job::Exceptions { start, end, reply: tx }).is_ok()
            && let Ok(r) = rx.recv()
        {
            return r;
        }
    }
    let (names, _) = binary_names(conn, binary_id)?;
    let ids = function_ids(conn, binary_id)?;
    let list = crate::db::funcs::with_binary(&path, &sha, |obj, _, _| {
        let n = |a: u64| names.get(&a).cloned();
        Ok(crate::eh::find(obj, &n))
    })
    .map_err(|msg| (409, msg))?;
    Ok(exceptions_json(&list, &names, &ids, start, end))
}

/// The binary's functions' ids by address (the last of any at one).
pub(super) fn function_ids(conn: &Connection, binary_id: i64) -> Result<std::collections::HashMap<u64, i64>, (u16, String)> {
    let mut st = conn
        .prepare_cached("SELECT address, id FROM functions WHERE binary_id = ?1")
        .map_err(db_err)?;
    st.query_map([binary_id], |r| Ok((r.get::<_, i64>(0)? as u64, r.get(1)?)))
        .map_err(db_err)?
        .collect::<Result<_, _>>()
        .map_err(db_err)
}

/// The entries of a function from `start` to `end` among `list` (the
/// binary's), as `exceptions` answers.
pub(super) fn exceptions_json(
    list: &[crate::eh::FuncEh],
    names: &std::collections::HashMap<u64, String>,
    ids: &std::collections::HashMap<u64, i64>,
    start: u64,
    end: u64,
) -> Value {
    let name = |a: u64| names.get(&a).cloned();
    let addr = |a: u64| -> Value {
        json!({ "address": format!("{a:x}"), "id": ids.get(&a), "name": names.get(&a) })
    };
    let entry = |e: &crate::eh::FuncEh| -> Value {
        let regions: Vec<Value> = e
            .regions
            .iter()
            .map(|r| {
                let actions: Vec<Value> = r
                    .actions
                    .iter()
                    .map(|a| {
                        json!({
                            "text": a.describe(&name),
                            "target": addr(a.target()),
                            "filter": a.filter_code().map(addr),
                        })
                    })
                    .collect();
                json!({ "begin": format!("{:x}", r.begin), "end": format!("{:x}", r.end), "actions": actions })
            })
            .collect();
        json!({
            "start": addr(e.start),
            "end": format!("{:x}", e.end),
            "handler": e.handler.map(addr),
            "handler_name": e.handler_name,
            "scheme": e.scheme.describe(),
            "data": e.data.map(|d| format!("{d:x}")),
            "data_kind": if e.scheme == crate::eh::Scheme::Itanium { "LSDA" } else { "handler data" },
            "parent": e.parent.map(addr),
            "role": e.role,
            "notes": e.notes,
            "regions": regions,
        })
    };
    // This function's own entries (one, or its parts), and its funclets.
    let own: Vec<Value> = list
        .iter()
        .filter(|e| e.start >= start && e.start < end && e.parent.is_none_or(|p| p != start))
        .map(entry)
        .collect();
    let funclets: Vec<Value> = list
        .iter()
        .filter(|e| e.parent == Some(start))
        .map(entry)
        .collect();
    let markers: Vec<Value> = crate::eh::markers(list, start, end, &name)
        .into_iter()
        .map(|(a, k, t)| json!([format!("{a:x}"), k, t]))
        .collect();
    json!({ "functions": own, "funclets": funclets, "markers": markers })
}

pub(super) fn symbols(conn: &Connection, p: &Params) -> ApiResult {
    let q = p.text("q");
    if q.is_empty() {
        return Ok(json!({ "defined": [], "imported": [] }));
    }
    let pat = like_pattern(&q);
    let defined = rows(
        conn,
        "SELECT s.id, s.binary_id, b.name AS binary, s.name, s.demangled, s.version, printf('%x', s.address) AS address,
                s.kind, s.binding, s.exported, s.ordinal, s.forwarder,
                (SELECT COUNT(*) FROM imports i WHERE i.resolved_symbol_id = s.id) AS users,
                (SELECT f.id FROM functions f WHERE f.binary_id = s.binary_id AND f.address = s.address
                   AND (s.section IS NULL OR f.section = s.section) LIMIT 1) AS function_id
         FROM symbols s JOIN binaries b ON b.id = s.binary_id
         WHERE s.name LIKE ?1 ESCAPE '\\' OR s.demangled LIKE ?1 ESCAPE '\\'
         ORDER BY s.name = ?2 DESC, s.exported DESC, length(s.name), s.name LIMIT 300",
        &[&pat, &q],
    )?;
    let imported = rows(
        conn,
        "SELECT i.binary_id, b.name AS binary, i.library, i.name, i.version, i.weak,
                i.resolved_binary_id AS provider_id, p.name AS provider,
                CASE WHEN s.id IS NULL THEN NULL ELSE printf('%x', s.address) END AS address
         FROM imports i JOIN binaries b ON b.id = i.binary_id
         LEFT JOIN binaries p ON p.id = i.resolved_binary_id LEFT JOIN symbols s ON s.id = i.resolved_symbol_id
         WHERE i.name LIKE ?1 ESCAPE '\\'
         ORDER BY i.name = ?2 DESC, length(i.name), i.name, b.name LIMIT 300",
        &[&pat, &q],
    )?;
    Ok(json!({ "defined": defined, "imported": imported }))
}

pub(super) fn users(conn: &Connection, symbol_id: i64) -> ApiResult {
    let symbol = one(
        conn,
        "SELECT s.id, s.name, s.version, s.binary_id, b.name AS binary, printf('%x', s.address) AS address
         FROM symbols s JOIN binaries b ON b.id = s.binary_id WHERE s.id = ?1",
        &[&symbol_id],
    )?;
    let users = rows(
        conn,
        "SELECT i.binary_id, b.name AS binary, i.library, i.name, i.version, i.weak, i.delay
         FROM imports i JOIN binaries b ON b.id = i.binary_id
         WHERE i.resolved_symbol_id = ?1 ORDER BY b.name COLLATE NOCASE",
        &[&symbol_id],
    )?;
    Ok(json!({ "symbol": symbol, "users": users }))
}

pub(super) fn unresolved(conn: &Connection) -> ApiResult {
    let libraries = rows(
        conn,
        "SELECT b.id AS binary_id, b.name AS binary, d.library, d.kind, d.lookup
         FROM dependencies d JOIN binaries b ON b.id = d.binary_id
         WHERE d.resolved_id IS NULL AND d.lookup <> 'api-set'
         ORDER BY d.library COLLATE NOCASE, b.name COLLATE NOCASE",
        &[],
    )?;
    let imports = rows(
        conn,
        "SELECT i.binary_id, b.name AS binary, i.library, i.name, i.version,
                EXISTS (SELECT 1 FROM dependencies d WHERE d.binary_id = i.binary_id
                        AND d.library = i.library COLLATE NOCASE AND d.resolved_id IS NULL) AS library_missing
         FROM imports i JOIN binaries b ON b.id = i.binary_id
         WHERE i.resolved_symbol_id IS NULL AND i.weak = 0
           AND NOT (b.format LIKE 'pe%' AND (lower(i.library) LIKE 'api-ms-%' OR lower(i.library) LIKE 'ext-ms-%'))
         ORDER BY b.name COLLATE NOCASE, i.library COLLATE NOCASE, i.name LIMIT 5000",
        &[],
    )?;
    let skipped = one(
        conn,
        "SELECT (SELECT COUNT(*) FROM imports WHERE resolved_symbol_id IS NULL AND weak = 1) AS weak,
                (SELECT COUNT(*) FROM imports i JOIN binaries b ON b.id = i.binary_id
                 WHERE i.resolved_symbol_id IS NULL AND b.format LIKE 'pe%'
                   AND (lower(i.library) LIKE 'api-ms-%' OR lower(i.library) LIKE 'ext-ms-%')) AS api_set",
        &[],
    )?;
    Ok(json!({ "libraries": libraries, "imports": imports, "skipped": skipped }))
}

/// One read-only statement, with a row and time limit.
pub(super) fn sql(conn: &Connection, q: &str) -> ApiResult {
    if q.is_empty() {
        return Err((400, "no query".into()));
    }
    let start = Instant::now();
    let deadline = start + SQL_TIME_LIMIT;
    conn.progress_handler(10_000, Some(move || Instant::now() > deadline))
        .map_err(db_err)?;
    let result = (|| {
        let mut st = conn.prepare(q).map_err(|e| (400, e.to_string()))?;
        let columns: Vec<String> = st.column_names().iter().map(|s| s.to_string()).collect();
        let mut out: Vec<Value> = Vec::new();
        let mut truncated = false;
        let mut rs = st.query([]).map_err(|e| (400, e.to_string()))?;
        while let Some(r) = rs.next().map_err(|e| (400, e.to_string()))? {
            if out.len() == SQL_MAX_ROWS {
                truncated = true;
                break;
            }
            let row: Vec<Value> = (0..columns.len())
                .map(|i| r.get_ref(i).map(value).unwrap_or(Value::Null))
                .collect();
            out.push(Value::Array(row));
        }
        Ok(
            json!({ "columns": columns, "rows": out, "truncated": truncated, "ms": start.elapsed().as_millis() as u64 }),
        )
    })();
    conn.progress_handler(0, None::<fn() -> bool>)
        .map_err(db_err)?;
    result.map_err(|(code, msg): (u16, String)| {
        if msg.contains("interrupted") {
            (
                400,
                format!(
                    "the query took longer than {} seconds and was stopped",
                    SQL_TIME_LIMIT.as_secs()
                ),
            )
        } else {
            (code, msg)
        }
    })
}

// ---------------------------------------------------------------------------
// Where a call's argument comes from
// ---------------------------------------------------------------------------

/// The arguments of the call to `callee` in a line of decompiled code, as
/// written (top-level commas), if the line calls it.
fn call_args(line: &str, callee: &str) -> Option<Vec<String>> {
    let mut from = 0;
    while let Some(i) = line[from..].find(callee) {
        let at = from + i;
        from = at + callee.len();
        // (A whole name: not the end of a longer one.)
        let before = line[..at].chars().last();
        if before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':') {
            continue;
        }
        let rest = &line[at + callee.len()..];
        let Some(rest) = rest.strip_prefix('(') else {
            continue;
        };
        let mut depth = 0i32;
        let mut cur = String::new();
        let mut args = Vec::new();
        for c in rest.chars() {
            match c {
                '(' | '[' | '{' => {
                    depth += 1;
                    cur.push(c);
                }
                ')' | ']' | '}' if depth == 0 => {
                    if !cur.trim().is_empty() || !args.is_empty() {
                        args.push(cur.trim().to_string());
                    }
                    return Some(args);
                }
                ')' | ']' | '}' => {
                    depth -= 1;
                    cur.push(c);
                }
                ',' if depth == 0 => {
                    args.push(cur.trim().to_string());
                    cur.clear();
                }
                _ => cur.push(c),
            }
        }
    }
    None
}

/// The C identifiers an expression reads (not the names it calls, not
/// types in casts, not member names after `.` or `->`).
fn idents_read(expr: &str) -> Vec<String> {
    const SKIP: &[&str] = &[
        "struct", "union", "enum", "const", "unsigned", "signed", "char", "short", "int", "long",
        "float", "double", "void", "int8_t", "int16_t", "int32_t", "int64_t", "uint8_t",
        "uint16_t", "uint32_t", "uint64_t", "size_t", "bool", "sizeof", "true", "false",
    ];
    let b = expr.as_bytes();
    let mut out: Vec<String> = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i] as char;
        if c.is_ascii_alphabetic() || c == '_' {
            let s = i;
            while i < b.len()
                && ((b[i] as char).is_ascii_alphanumeric()
                    || b[i] == b'_'
                    || (b[i] == b':' && b.get(i + 1) == Some(&b':'))
                    || (b[i] == b':' && i > 0 && b[i - 1] == b':'))
            {
                i += 1;
            }
            let w = &expr[s..i];
            let member =
                expr[..s].trim_end().ends_with('.') || expr[..s].trim_end().ends_with("->");
            let called = expr[i..].trim_start().starts_with('(');
            let in_cast = expr[..s].trim_end().ends_with('(')
                && expr[i..].trim_start().starts_with(['*', ')']);
            if !member
                && !called
                && !in_cast
                && !SKIP.contains(&w)
                && !w.contains("::")
                && !out.iter().any(|x| x == w)
            {
                out.push(w.to_string());
            }
        } else if c.is_ascii_digit() {
            while i < b.len() && ((b[i] as char).is_ascii_alphanumeric()) {
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    out
}

/// The lines of decompiled code that set a variable: assigned (`v = `,
/// `v += `, `v++`), its address passed on (`f(&v)`), or declared with a
/// value; (line number, text).
fn sets_of(text: &str, var: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let t = line.trim();
        if t.starts_with("//") {
            continue;
        }
        let mut hit = false;
        let mut from = 0;
        while let Some(i) = t[from..].find(var) {
            let at = from + i;
            from = at + var.len();
            let before = t[..at].chars().last();
            let after = t[at + var.len()..].chars().next();
            if before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
                || after.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
                || t[..at].ends_with("->")
            {
                continue;
            }
            let rest = t[at + var.len()..].trim_start();
            let assigned = (rest.starts_with('=') && !rest.starts_with("=="))
                || [
                    "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>=", "++", "--",
                ]
                .iter()
                .any(|op| rest.starts_with(op))
                || t[..at].trim_end().ends_with("++")
                || t[..at].trim_end().ends_with("--");
            let address = t[..at].ends_with('&') && !t[..at].ends_with("&&");
            if assigned || address {
                hit = true;
                break;
            }
        }
        if hit {
            out.push((n + 1, t.to_string()));
        }
    }
    out
}

/// Where the arguments of a call come from: the call at `site` (or the
/// first call to `callee`) in a function, its `arg`-th argument (all
/// without): the expression, the lines of the function that set each
/// variable in it, and for a parameter of the function, what each of
/// its callers passes there (one level up). From the decompiled code.
/// `/api/function/ID/arg_source?site=HEX|callee=NAME[&arg=N]`, MCP's
/// `argument_source`.
pub(super) fn arg_source(conn: &Connection, id: i64, p: &Params, writable: bool) -> ApiResult {
    let code = |f: i64| -> Result<Value, (u16, String)> {
        kept_code(conn, f, "decompile", writable, || decompile(conn, f))
    };
    let v = code(id)?;
    let text = v["text"].as_str().unwrap_or("").to_string();
    let lines: Vec<&str> = text.lines().collect();
    // The call: by its address, or the callee's name.
    let site = p.text("site");
    let callee_q = p.text("callee");
    // (site, callee, its name as the code writes it: the name given, or
    // the qualified demangled one, or the symbol.)
    let calls: Vec<(i64, Option<i64>, String)> = {
        let mut st = conn
            .prepare(&format!(
                "SELECT c.site, c.callee_id, COALESCE(c.import_name, {}, ''), CASE WHEN {} IS NULL THEN f.demangled END
                 FROM calls c LEFT JOIN functions f ON f.id = c.callee_id
                 WHERE c.caller_id = ?1 ORDER BY c.site",
                crate::db::funcs::label("f"),
                crate::db::notes::user_name_sql("f")
            ))
            .map_err(db_err)?;
        st.query_map([id], |r| {
            let label: String = r.get(2)?;
            let dem: Option<String> = r.get(3)?;
            Ok((
                r.get(0)?,
                r.get(1)?,
                dem.map(|d| function_qualified_name(&d).to_string())
                    .unwrap_or(label),
            ))
        })
        .map_err(db_err)?
        .collect::<Result<_, _>>()
        .map_err(db_err)?
    };
    let chosen = if !site.trim().is_empty() {
        let a = i64::from_str_radix(site.trim().trim_start_matches("0x"), 16)
            .map_err(|_| (400, format!("site: '{site}' is not hexadecimal")))?;
        calls.iter().find(|c| c.0 == a).cloned()
    } else if !callee_q.trim().is_empty() {
        let q = callee_q.trim();
        calls
            .iter()
            .find(|c| c.2 == q)
            .or_else(|| calls.iter().find(|c| c.2.ends_with(&format!("::{q}"))))
            .or_else(|| calls.iter().find(|c| c.2.contains(q)))
            .cloned()
    } else {
        return Err((400, "give site (the call's address) or callee".into()));
    };
    let Some((call_site, _, callee_name)) = chosen else {
        return Err((
            404,
            "no such call in the function (function_info lists its calls)".into(),
        ));
    };
    // Its line: by the map of addresses to lines (the nearest before).
    let map: Vec<(u64, usize)> = v["map"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|x| {
            Some((
                u64::from_str_radix(x[0].as_str()?, 16).ok()?,
                x[1].as_u64()? as usize,
            ))
        })
        .collect();
    let line_no = map
        .iter()
        .filter(|(a, _)| *a <= call_site as u64)
        .max_by_key(|(a, _)| *a)
        .map(|x| x.1)
        .unwrap_or(0);
    // The name the code calls it by: the line's call with that name's end.
    let short = |n: &str| -> String {
        let n = n.split('(').next().unwrap_or(n);
        n.rsplit("::").next().unwrap_or(n).to_string()
    };
    let near: Vec<usize> = (line_no.saturating_sub(3)..(line_no + 4).min(lines.len() + 1))
        .filter(|&n| n >= 1)
        .collect();
    let mut found: Option<(usize, String, Vec<String>)> = None;
    for &n in std::iter::once(&line_no).chain(near.iter()) {
        let Some(l) = lines.get(n.wrapping_sub(1)) else {
            continue;
        };
        // (By the name, then by the last part of a qualified one.)
        for name in [callee_name.clone(), short(&callee_name)] {
            if let Some(i) = l
                .find(&format!("{name}("))
                .or_else(|| l.find(&format!("::{name}(")).map(|i| i + 2))
            {
                let start = l[..i]
                    .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == ':'))
                    .map_or(0, |j| j + 1);
                let full = &l[start..i + name.len()];
                if let Some(args) = call_args(l, full) {
                    found = Some((n, full.to_string(), args));
                    break;
                }
            }
        }
        if found.is_some() {
            break;
        }
    }
    let Some((at_line, shown, args)) = found else {
        return Err((
            404,
            format!(
                "the call to {callee_name} at {call_site:x} isn't on a line of its own in the decompiled code (line {line_no})"
            ),
        ));
    };
    let want: Option<usize> = p.text("arg").trim().parse().ok();
    // How many levels of callers: 1 (its callers), up to 3.
    let depth: usize = p.text("depth").trim().parse().unwrap_or(1).clamp(1, 3);
    let params = params_of(&text);
    let mut out_args = Vec::new();
    for (i, a) in args.iter().enumerate() {
        if want.is_some_and(|w| w != i + 1) {
            continue;
        }
        // The variables it reads, then those the lines setting them read
        // (`eax_2 = a2->f_0`: a2), a few steps, a dozen at most.
        let mut queue: std::collections::VecDeque<(String, Option<String>, usize)> =
            idents_read(a).into_iter().map(|v| (v, None, 0)).collect();
        let mut seen: Vec<String> = Vec::new();
        let mut sources = Vec::new();
        while let Some((var, via, step)) = queue.pop_front() {
            if seen.contains(&var) || seen.len() >= 12 {
                continue;
            }
            seen.push(var.clone());
            let param = params.iter().position(|p| *p == var);
            let set_lines: Vec<(usize, String)> = sets_of(&text, &var)
                .into_iter()
                .filter(|(n, _)| *n != at_line || !a.contains(&format!("&{var}")))
                .collect();
            if step < 3 && param.is_none() {
                for (_, t) in &set_lines {
                    if let Some(rhs) = assigned_from(t, &var) {
                        for w in idents_read(&rhs) {
                            if w != var {
                                queue.push_back((w, Some(var.clone()), step + 1));
                            }
                        }
                    }
                }
            }
            let sets: Vec<Value> = set_lines
                .into_iter()
                .map(|(n, t)| json!({ "line": n, "text": t }))
                .collect();
            let mut s = json!({ "name": var, "sets": sets });
            if let Some(v) = via {
                s["via"] = json!(v);
            }
            if let Some(k) = param {
                s["parameter"] = json!(k + 1);
                s["callers"] = json!(callers_pass(conn, id, k, depth, 20, writable));
            }
            sources.push(s);
        }
        out_args.push(json!({ "arg": i + 1, "expr": a, "sources": sources }));
    }
    Ok(json!({
        "function_id": id, "site": format!("{call_site:x}"), "callee": shown, "line": at_line,
        "text": lines.get(at_line.wrapping_sub(1)).map(|l| l.trim()), "args": out_args,
    }))
}

/// A function's parameters, by name, from its decompiled code's first line
/// with `(`.
fn params_of(text: &str) -> Vec<String> {
    let sig = text
        .lines()
        .find(|l| !l.starts_with("//") && l.contains('('))
        .unwrap_or("");
    sig.split_once('(')
        .map(|(_, r)| r.trim_end().trim_end_matches(')').to_string())
        .unwrap_or_default()
        .split(',')
        .map(|p| {
            p.trim()
                .rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .next()
                .unwrap_or("")
                .to_string()
        })
        .collect()
}

/// What a line that sets `var` assigns it (`var = a2->f_0;`, `T var =
/// x + 1;`, `var += n;`): the expression; None for `var++` and an address
/// passed on.
fn assigned_from(line: &str, var: &str) -> Option<String> {
    let mut from = 0;
    while let Some(i) = line[from..].find(var) {
        let at = from + i;
        from = at + var.len();
        let before = line[..at].chars().last();
        let after = line[at + var.len()..].chars().next();
        if before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '>')
            || after.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            continue;
        }
        let rest = line[at + var.len()..].trim_start();
        for op in [
            "<<=", ">>=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "=",
        ] {
            if let Some(r) = rest.strip_prefix(op)
                && !(op == "=" && r.starts_with('='))
            {
                return Some(r.trim().trim_end_matches(';').trim().to_string());
            }
        }
    }
    None
}

/// What each caller of function `id` passes for its parameter `k`: the
/// call, its line and the argument; with `depth` above 1, where the
/// argument is a parameter of that caller, what its callers pass there
/// in turn (`up`). At most `limit` callers (fewer further up).
fn callers_pass(
    conn: &Connection,
    id: i64,
    k: usize,
    depth: usize,
    limit: usize,
    writable: bool,
) -> Vec<Value> {
    let code = |f: i64| -> Result<Value, (u16, String)> {
        kept_code(conn, f, "decompile", writable, || decompile(conn, f))
    };
    let short = |n: &str| -> String {
        let n = n.split('(').next().unwrap_or(n);
        n.rsplit("::").next().unwrap_or(n).to_string()
    };
    let rows: Vec<(i64, i64, String)> = conn
        .prepare(&format!(
            "SELECT c.caller_id, c.site, {} FROM calls c JOIN functions f ON f.id = c.caller_id WHERE c.callee_id = ?1 ORDER BY c.site LIMIT {limit}",
            crate::db::funcs::label("f")
        ))
        .and_then(|mut st| {
            st.query_map([id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<Result<Vec<_>, _>>()
        })
        .unwrap_or_default();
    let me: String = conn
        .query_row(
            &format!(
                "SELECT {}, CASE WHEN {} IS NULL THEN f.demangled END FROM functions f WHERE f.id = ?1",
                crate::db::funcs::label("f"),
                crate::db::notes::user_name_sql("f")
            ),
            [id],
            |r| {
                let l: String = r.get(0)?;
                let d: Option<String> = r.get(1)?;
                Ok(d.map(|d| function_qualified_name(&d).to_string()).unwrap_or(l))
            },
        )
        .unwrap_or_default();
    let mut out = Vec::new();
    for (caller, csite, cname) in rows {
        let Ok(cv) = code(caller) else { continue };
        let ctext = cv["text"].as_str().unwrap_or("");
        let cmap: Vec<(u64, usize)> = cv["map"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|x| {
                Some((
                    u64::from_str_radix(x[0].as_str()?, 16).ok()?,
                    x[1].as_u64()? as usize,
                ))
            })
            .collect();
        let ln = cmap
            .iter()
            .filter(|(a, _)| *a <= csite as u64)
            .max_by_key(|(a, _)| *a)
            .map(|x| x.1)
            .unwrap_or(0);
        let clines: Vec<&str> = ctext.lines().collect();
        let mut got = None;
        for n in [ln, ln + 1, ln.saturating_sub(1), ln + 2] {
            let Some(l) = clines.get(n.wrapping_sub(1)) else {
                continue;
            };
            for name in [me.clone(), short(&me)] {
                if let Some(i) = l.find(&format!("{name}(")) {
                    let start = l[..i]
                        .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == ':'))
                        .map_or(0, |j| j + 1);
                    if let Some(a) = call_args(l, &l[start..i + name.len()]) {
                        got = Some((
                            n,
                            a.get(k).cloned().unwrap_or_default(),
                            l.trim().to_string(),
                        ));
                        break;
                    }
                }
            }
            if got.is_some() {
                break;
            }
        }
        let mut entry = json!({ "function_id": caller, "function": cname, "site": format!("{csite:x}"),
                                "line": got.as_ref().map(|g| g.0), "passes": got.as_ref().map(|g| g.1.clone()),
                                "text": got.as_ref().map(|g| g.2.clone()) });
        // Further up: the caller's own parameters it passes.
        if depth > 1
            && caller != id
            && let Some((_, passes, _)) = &got
        {
            let cparams = params_of(ctext);
            let up: Vec<Value> = idents_read(passes)
                .into_iter()
                .filter_map(|v| {
                    let j = cparams.iter().position(|p| *p == v)?;
                    Some(json!({ "name": v, "parameter": j + 1,
                                 "callers": callers_pass(conn, caller, j, depth - 1, 5, writable) }))
                })
                .collect();
            if !up.is_empty() {
                entry["up"] = json!(up);
            }
        }
        out.push(entry);
    }
    out
}

/// Callers and what they pass, indented by `indent`, and further up.
fn callers_text(out: &mut String, callers: &Value, indent: usize) {
    for c in callers.as_array().into_iter().flatten() {
        out.push_str(&format!(
            "{:indent$}{} (id {}, call at {}) passes {}\n",
            "",
            c["function"].as_str().unwrap_or(""),
            c["function_id"],
            c["site"].as_str().unwrap_or(""),
            c["passes"].as_str().unwrap_or("?")
        ));
        for u in c["up"].as_array().into_iter().flatten() {
            out.push_str(&format!(
                "{:w$}{}: its parameter {}\n",
                "",
                u["name"].as_str().unwrap_or(""),
                u["parameter"],
                w = indent + 2
            ));
            callers_text(out, &u["callers"], indent + 4);
        }
    }
}

/// `arg_source` as text.
pub(crate) fn arg_source_text(v: &Value) -> String {
    let mut out = format!("line {}: {}\n", v["line"], v["text"].as_str().unwrap_or(""));
    for a in v["args"].as_array().into_iter().flatten() {
        out.push_str(&format!(
            "\nargument {} of {}: {}\n",
            a["arg"],
            v["callee"].as_str().unwrap_or(""),
            a["expr"].as_str().unwrap_or("")
        ));
        let srcs = a["sources"].as_array().cloned().unwrap_or_default();
        if srcs.is_empty() {
            out.push_str("  (a constant)\n");
        }
        for s in srcs {
            let name = s["name"].as_str().unwrap_or("");
            let via = s["via"]
                .as_str()
                .map(|v| format!(" (read setting {v})"))
                .unwrap_or_default();
            match s["parameter"].as_u64() {
                Some(k) => out.push_str(&format!("  {name}{via}: parameter {k} of the function\n")),
                None if s["sets"].as_array().is_none_or(Vec::is_empty) => out.push_str(&format!(
                    "  {name}: not set in the function (a global, or set before)\n"
                )),
                None => out.push_str(&format!("  {name}{via}:\n")),
            }
            for l in s["sets"].as_array().into_iter().flatten() {
                out.push_str(&format!(
                    "    line {}: {}\n",
                    l["line"],
                    l["text"].as_str().unwrap_or("")
                ));
            }
            callers_text(&mut out, &s["callers"], 4);
        }
    }
    out
}

