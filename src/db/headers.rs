//! Header files in a project (see `cheaders`): each directory added with
//! how it is preprocessed (the compiler preset, `-D`, `-U`, `-I`), what
//! reading it gave (files and their hashes, problems), the preprocessed
//! text the decompiler reads, and every declaration, to look up.
//!
//! A project's binaries share their headers: the prototypes and types are
//! the project's, below each binary's debug information and above the
//! library table.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};

use crate::cheaders::{self, Config};
use crate::decompile::ctypes::{Abi, TypeEnv};
use crate::decompile::proto::Proto;

fn e(err: rusqlite::Error) -> String {
    super::e(err)
}

/// Read a directory of headers and keep it in the project. Returns its id
/// and how it went.
pub fn add(conn: &mut Connection, cfg: &Config) -> Result<(i64, Value), String> {
    let parsed = cheaders::parse(cfg)?;
    let tx = conn.transaction().map_err(e)?;
    tx.execute(
        "INSERT INTO header_sets(dir, config, report, text, parsed) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            cfg.dir.display().to_string(),
            cfg.to_json().to_string(),
            parsed.report.to_string(),
            parsed.text,
            super::now()
        ],
    )
    .map_err(e)?;
    let id = tx.last_insert_rowid();
    store_decls(&tx, id, &parsed.decls)?;
    tx.commit().map_err(e)?;
    Ok((id, parsed.report))
}

fn store_decls(
    tx: &rusqlite::Transaction,
    id: i64,
    decls: &[cheaders::Decl],
) -> Result<(), String> {
    tx.execute("DELETE FROM header_decls WHERE set_id = ?1", [id])
        .map_err(e)?;
    let mut st = tx
        .prepare(
            "INSERT INTO header_decls(set_id, kind, name, decl, source, file, line) VALUES (?1,?2,?3,?4,?5,?6,?7)",
        )
        .map_err(e)?;
    for d in decls {
        st.execute(params![
            id, d.kind, d.name, d.decl, d.source, d.file, d.line
        ])
        .map_err(e)?;
    }
    Ok(())
}

/// Read a directory again, as it was configured (its files changed).
pub fn reparse(conn: &mut Connection, id: i64) -> Result<Value, String> {
    let cfg = config(conn, id)?;
    let parsed = cheaders::parse(&cfg)?;
    let tx = conn.transaction().map_err(e)?;
    tx.execute(
        "UPDATE header_sets SET report = ?2, text = ?3, parsed = ?4 WHERE id = ?1",
        params![id, parsed.report.to_string(), parsed.text, super::now()],
    )
    .map_err(e)?;
    store_decls(&tx, id, &parsed.decls)?;
    tx.commit().map_err(e)?;
    Ok(parsed.report)
}

pub fn remove(conn: &Connection, id: i64) -> Result<(), String> {
    conn.execute("DELETE FROM header_decls WHERE set_id = ?1", [id])
        .map_err(e)?;
    let n = conn
        .execute("DELETE FROM header_sets WHERE id = ?1", [id])
        .map_err(e)?;
    if n == 0 {
        return Err(format!("no headers {id} in the project"));
    }
    Ok(())
}

pub fn config(conn: &Connection, id: i64) -> Result<Config, String> {
    let c: String = conn
        .query_row("SELECT config FROM header_sets WHERE id = ?1", [id], |r| {
            r.get(0)
        })
        .optional()
        .map_err(e)?
        .ok_or_else(|| format!("no headers {id} in the project"))?;
    serde_json::from_str::<Value>(&c)
        .ok()
        .and_then(|v| Config::from_json(&v))
        .ok_or_else(|| "a bad header configuration".to_string())
}

/// The header directories: each with how it is read and a summary.
pub fn list(conn: &Connection) -> Result<Value, String> {
    let mut st = conn
        .prepare("SELECT id, config, report, parsed FROM header_sets ORDER BY id")
        .map_err(e)?;
    let rows = st
        .query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, Option<String>>(3)?,
            ))
        })
        .map_err(e)?;
    let mut out = Vec::new();
    for row in rows {
        let (id, cfg, report, parsed) = row.map_err(e)?;
        let cfg: Value = serde_json::from_str(&cfg).unwrap_or(Value::Null);
        let mut rep: Value = report
            .and_then(|r| serde_json::from_str(&r).ok())
            .unwrap_or(Value::Null);
        // The summary: the problems and files are in `report`.
        let problems = rep
            .get("problems")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        let files = rep
            .get("files")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        if let Some(o) = rep.as_object_mut() {
            o.remove("problems");
            o.remove("files");
            o.remove("predefined");
        }
        out.push(json!({
            "id": id, "config": cfg, "summary": rep, "problems_listed": problems,
            "files_read": files, "parsed": parsed,
        }));
    }
    let presets: Vec<Value> = cheaders::PRESETS
        .iter()
        .map(|(n, w)| json!({ "name": n, "what": w }))
        .collect();
    Ok(json!({ "sets": out, "presets": presets }))
}

/// How reading one directory went: the files, their hashes, every problem.
pub fn report(conn: &Connection, id: i64) -> Result<Value, String> {
    let (cfg, report, parsed): (String, Option<String>, Option<String>) = conn
        .query_row(
            "SELECT config, report, parsed FROM header_sets WHERE id = ?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(e)?
        .ok_or_else(|| format!("no headers {id} in the project"))?;
    Ok(json!({
        "id": id,
        "config": serde_json::from_str::<Value>(&cfg).unwrap_or(Value::Null),
        "report": report.and_then(|r| serde_json::from_str::<Value>(&r).ok()).unwrap_or(Value::Null),
        "parsed": parsed,
    }))
}

/// Declarations by name: those named exactly first, then those that start
/// so, then those that contain it (case aside). `kind`: only of this kind.
pub fn lookup(conn: &Connection, q: &str, kind: &str, limit: i64) -> Result<Value, String> {
    let q = q.trim();
    let like = q
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_");
    let mut st = conn
        .prepare(
            "SELECT d.set_id, d.kind, d.name, d.decl, d.source, d.file, d.line FROM header_decls d
             WHERE (?2 = '' OR d.kind = ?2) AND (?1 = '' OR d.name LIKE ?3 ESCAPE '\\')
             ORDER BY d.name = ?1 DESC, d.name LIKE ?4 ESCAPE '\\' DESC, length(d.name), d.name, d.set_id
             LIMIT ?5",
        )
        .map_err(e)?;
    let rows = st
        .query_map(
            params![q, kind, format!("%{like}%"), format!("{like}%"), limit],
            |r| {
                Ok(json!({
                    "set": r.get::<_, i64>(0)?, "kind": r.get::<_, String>(1)?, "name": r.get::<_, String>(2)?,
                    "decl": r.get::<_, String>(3)?, "source": r.get::<_, Option<String>>(4)?,
                    "file": r.get::<_, Option<String>>(5)?, "line": r.get::<_, Option<i64>>(6)?,
                }))
            },
        )
        .map_err(e)?;
    let rows: Vec<Value> = rows.collect::<Result<_, _>>().map_err(e)?;
    let total: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM header_decls d WHERE (?2 = '' OR d.kind = ?2) AND (?1 = '' OR d.name LIKE ?3 ESCAPE '\\')",
            params![q, kind, format!("%{like}%")],
            |r| r.get(0),
        )
        .map_err(e)?;
    Ok(json!({ "rows": rows, "total": total }))
}

/// A function's declaration as a header writes it: (declaration, as
/// written, file, line).
pub fn function_decl(conn: &Connection, name: &str) -> Option<(String, String, String, i64)> {
    conn.query_row(
        "SELECT decl, COALESCE(source, ''), COALESCE(file, ''), COALESCE(line, 0) FROM header_decls
         WHERE kind = 'function' AND name = ?1 ORDER BY set_id LIMIT 1",
        [name],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )
    .ok()
}

type Cache = Mutex<HashMap<(String, u32, u32, u32, u32), Arc<TypeEnv>>>;

/// The types and prototypes of the project's headers, laid out for a data
/// model (none: an empty one). Kept for the next request.
pub fn env(conn: &Connection, abi: Abi) -> Result<Arc<TypeEnv>, String> {
    static CACHE: std::sync::OnceLock<Cache> = std::sync::OnceLock::new();
    let key: String = conn
        .query_row(
            "SELECT COALESCE(group_concat(id || '@' || parsed, ','), '') FROM (SELECT id, parsed FROM header_sets ORDER BY id)",
            [],
            |r| r.get(0),
        )
        .map_err(e)?;
    if key.is_empty() {
        return Ok(Arc::new(TypeEnv::default()));
    }
    let cache = CACHE.get_or_init(Default::default);
    let k = (key, abi.ptr, abi.long, abi.max_align, abi.wchar);
    if let Some(env) = cache.lock().ok().and_then(|c| c.get(&k).cloned()) {
        return Ok(env);
    }
    let mut st = conn
        .prepare("SELECT text FROM header_sets ORDER BY id")
        .map_err(e)?;
    let texts: Vec<Option<String>> = st
        .query_map([], |r| r.get(0))
        .map_err(e)?
        .collect::<Result<_, _>>()
        .map_err(e)?;
    let mut env = TypeEnv::default();
    for t in texts.into_iter().flatten() {
        let mut one = cheaders::env_of(&t, abi);
        for p in one.funcs.values_mut() {
            p.source = "header";
        }
        // The first directory's win.
        one.extend(&env);
        env = one;
    }
    let env = Arc::new(env);
    if let Ok(mut c) = cache.lock() {
        if c.len() > 8 {
            c.clear();
        }
        c.insert(k, env.clone());
    }
    Ok(env)
}

/// Prototypes the headers give the binary's own functions, by name (a
/// static library's `fchown` linked in).
pub fn binary_protos(
    conn: &Connection,
    binary_id: i64,
    env: &TypeEnv,
) -> Result<HashMap<u64, Proto>, String> {
    let mut out = HashMap::new();
    if env.funcs.is_empty() {
        return Ok(out);
    }
    let mut st = conn
        .prepare("SELECT address, name FROM functions WHERE binary_id = ?1 AND import_name IS NULL AND name IS NOT NULL")
        .map_err(e)?;
    let rows = st
        .query_map([binary_id], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
        })
        .map_err(e)?;
    for row in rows {
        let (a, n) = row.map_err(e)?;
        if let Some(p) = env.funcs.get(&n) {
            out.insert(a as u64, p.clone());
        }
    }
    Ok(out)
}

/// After headers are added, read again or removed: the binaries' analysis
/// again (what they call takes other arguments now). What happened, as
/// text.
pub fn reanalyze_all(conn: &mut Connection, out: &mut String) -> Result<(), String> {
    let ids: Vec<(i64, String)> = {
        let mut st = conn
            .prepare("SELECT id, name FROM binaries WHERE functions_scanned = 1 ORDER BY id")
            .map_err(e)?;
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(e)?
            .collect::<Result<_, _>>()
            .map_err(e)?
    };
    for (id, name) in ids {
        match super::analysis::analyze_stored(conn, id, None, "headers changed") {
            Ok(o) => out.push_str(&format!(
                "{name}: analysis updated ({} functions, {} structs, {:.2}s)\n",
                o.functions, o.structs, o.seconds
            )),
            Err(m) => out.push_str(&format!("{name}: {m}\n")),
        }
    }
    Ok(())
}

/// A report as text.
pub fn report_text(v: &Value) -> String {
    let r = &v["report"];
    let mut out = String::new();
    out.push_str(&format!(
        "{}: {} headers, {} files read; {} functions, {} structs, {} typedefs, {} enums, {} macros; {} problems ({}s)\n",
        v["config"]["dir"].as_str().or(v["dir"].as_str()).unwrap_or(""),
        r["headers"],
        r["files"].as_array().map_or(0, Vec::len),
        r["functions"],
        r["structs"],
        r["typedefs"],
        r["enums"],
        r["macros"],
        r["problem_count"],
        r["seconds"],
    ));
    out.push_str(&format!(
        "read as: {}\n",
        r["command_line"].as_str().unwrap_or("")
    ));
    for p in r["problems"].as_array().into_iter().flatten().take(40) {
        out.push_str(&format!(
            "  {}:{}: {}\n",
            p["file"].as_str().unwrap_or("(predefined)"),
            p["line"],
            p["message"].as_str().unwrap_or("")
        ));
    }
    let n = r["problems"].as_array().map_or(0, Vec::len);
    if n > 40 {
        out.push_str(&format!("  ... and {} more\n", n - 40));
    }
    out
}

/// Lookup results as text.
pub fn lookup_text(v: &Value) -> String {
    let mut out = String::new();
    for r in v["rows"].as_array().into_iter().flatten() {
        out.push_str(&format!(
            "{} {}  ({}:{})\n{}\n",
            r["kind"].as_str().unwrap_or(""),
            r["name"].as_str().unwrap_or(""),
            r["file"].as_str().unwrap_or(""),
            r["line"],
            r["source"]
                .as_str()
                .filter(|s| !s.is_empty())
                .or(r["decl"].as_str())
                .unwrap_or("")
        ));
        match r["kind"].as_str() {
            Some("function") if r["source"].as_str() != r["decl"].as_str() => {
                out.push_str(&format!(
                    "  read as: {}\n",
                    r["decl"].as_str().unwrap_or("")
                ));
            }
            Some("struct" | "union") => {
                out.push_str(&format!(
                    "laid out:\n{}\n",
                    r["decl"].as_str().unwrap_or("")
                ));
            }
            _ => {}
        }
        out.push('\n');
    }
    let shown = v["rows"].as_array().map_or(0, Vec::len) as i64;
    let total = v["total"].as_i64().unwrap_or(0);
    if total == 0 {
        out.push_str("Nothing declared by that name in the project's headers.\n");
    } else if total > shown {
        out.push_str(&format!("({shown} of {total})\n"));
    }
    out
}
