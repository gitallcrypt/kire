//! Kept code dropped where a change touches it, not all of it: the
//! functions that mention a name whose declaration changed, those whose
//! recovered struct changed, and their callers. (Changes that touch one
//! function or a few are triggers in the schema: `cc_*`.)
//!
//! The declarations, the recovered structs and the structs' names changed
//! through the program run under `targeted`; changed some other way (the
//! `sql` tool), all kept code is out of date (the schema's `gen_any_*`
//! triggers), since what changed isn't known there.

use std::collections::{BTreeMap, HashMap, HashSet};

use rusqlite::{Connection, params};

use crate::decompile::ctypes::{self, Abi, TypeEnv};
use crate::decompile::structs::Recovered;

fn e(err: rusqlite::Error) -> String {
    err.to_string()
}

/// `f` with the project's all-out-of-date triggers held back: the changes
/// it makes drop the kept code they touch themselves. In a savepoint, so
/// the mark never outlives it (and nothing of `f` stays when it fails).
pub(crate) fn targeted<T>(
    conn: &Connection,
    f: impl FnOnce(&Connection) -> Result<T, String>,
) -> Result<T, String> {
    conn.execute_batch(
        "SAVEPOINT targeted; INSERT OR REPLACE INTO meta(key, value) VALUES ('targeted', '1');",
    )
    .map_err(e)?;
    match f(conn) {
        Ok(v) => {
            conn.execute_batch("DELETE FROM meta WHERE key = 'targeted'; RELEASE targeted;")
                .map_err(e)?;
            Ok(v)
        }
        Err(m) => {
            let _ = conn.execute_batch("ROLLBACK TO targeted; RELEASE targeted;");
            Err(m)
        }
    }
}

/// The identifiers in a text (a kept body is JSON: `\n` and the like are
/// escapes, not letters).
fn identifiers(text: &str, mut each: impl FnMut(&str) -> bool) {
    let b = text.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c == b'\\' {
            i += 2;
            continue;
        }
        if c.is_ascii_alphabetic() || c == b'_' {
            let s = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            if each(&text[s..i]) {
                return;
            }
            continue;
        }
        i += 1;
    }
}

fn mentions(text: &str, names: &HashSet<String>) -> bool {
    let mut found = false;
    identifiers(text, |w| {
        found = names.contains(w);
        found
    });
    found
}

/// Kept code that mentions one of `names` (whole identifiers) dropped: of
/// the binaries given, or of all. How many listings.
pub(crate) fn drop_mentioning(
    conn: &Connection,
    binaries: Option<&[i64]>,
    names: &HashSet<String>,
) -> Result<usize, String> {
    if names.is_empty() {
        return Ok(0);
    }
    let mut gone: Vec<(i64, String)> = Vec::new();
    {
        let sql = match binaries {
            Some(ids) => format!(
                "SELECT c.function_id, c.kind, c.body FROM code_cache c JOIN functions f ON f.id = c.function_id
                 WHERE f.binary_id IN ({})",
                ids.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(",")
            ),
            None => "SELECT function_id, kind, body FROM code_cache".to_string(),
        };
        let mut st = conn.prepare(&sql).map_err(e)?;
        let mut rows = st.query([]).map_err(e)?;
        while let Some(r) = rows.next().map_err(e)? {
            let body: String = r.get(2).map_err(e)?;
            if mentions(&body, names) {
                gone.push((r.get(0).map_err(e)?, r.get(1).map_err(e)?));
            }
        }
    }
    let mut st = conn
        .prepare_cached("DELETE FROM code_cache WHERE function_id = ?1 AND kind = ?2")
        .map_err(e)?;
    for (f, k) in &gone {
        st.execute(params![f, k]).map_err(e)?;
    }
    Ok(gone.len())
}

/// The kept code of a binary's functions at `addrs` dropped, and that of
/// the functions that call them or take their address.
pub(crate) fn drop_functions(
    conn: &Connection,
    binary_id: i64,
    addrs: &HashSet<u64>,
) -> Result<(), String> {
    let mut st = conn
        .prepare_cached(
            "DELETE FROM code_cache WHERE function_id IN (
                SELECT f.id FROM functions f WHERE f.binary_id = ?1 AND f.address = ?2
                UNION SELECT c.caller_id FROM calls c JOIN functions f ON f.id = c.callee_id WHERE f.binary_id = ?1 AND f.address = ?2
                UNION SELECT r.from_id FROM refs r JOIN functions f ON f.id = r.function_id WHERE f.binary_id = ?1 AND f.address = ?2)",
        )
        .map_err(e)?;
    for &a in addrs {
        st.execute(params![binary_id, a as i64]).map_err(e)?;
    }
    Ok(())
}

/// All of a binary's kept code dropped.
pub(crate) fn drop_binary(conn: &Connection, binary_id: i64) -> Result<(), String> {
    conn.execute(
        "DELETE FROM code_cache WHERE function_id IN (SELECT id FROM functions WHERE binary_id = ?1)",
        [binary_id],
    )
    .map_err(e)?;
    Ok(())
}

/// The names whose declaration differs between two texts of C
/// declarations, and those of the declarations that use them (a
/// prototype taking a typedef that changed), as the code would write
/// them (`struct node` -> `node`).
pub(crate) fn changed_declarations(old: &str, new: &str) -> HashSet<String> {
    let abi = Abi::new(8, false);
    let (a, _) = ctypes::parse_header(old, abi, &TypeEnv::default());
    let (b, _) = ctypes::parse_header(new, abi, &TypeEnv::default());
    // Each declaration as text, by name.
    let entries = |env: &TypeEnv| -> BTreeMap<String, String> {
        let mut m = BTreeMap::new();
        for (k, v) in &env.records {
            m.insert(bare(k), format!("record {v:?}"));
        }
        for (k, v) in &env.typedefs {
            m.insert(bare(k), format!("typedef {v:?}"));
        }
        for (k, v) in &env.enums {
            m.insert(bare(k), format!("enum {v}"));
        }
        for (k, v) in &env.constants {
            m.insert(k.clone(), format!("constant {v}"));
        }
        for (k, v) in &env.funcs {
            m.insert(k.clone(), format!("function {v:?}"));
        }
        for (k, v) in &env.virtuals {
            m.insert(bare(k), format!("virtuals {v:?}"));
        }
        m
    };
    let (ea, eb) = (entries(&a), entries(&b));
    let mut changed: HashSet<String> = HashSet::new();
    for k in ea.keys().chain(eb.keys()) {
        if ea.get(k) != eb.get(k) {
            changed.insert(k.clone());
        }
    }
    // An enumeration constant doesn't say its enum: they all may print
    // differently.
    if changed
        .iter()
        .any(|k| a.constants.contains_key(k) || b.constants.contains_key(k))
    {
        changed.extend(a.enums.keys().chain(b.enums.keys()).map(|k| bare(k)));
    }
    // Those that use a changed one, until there are no more.
    loop {
        let before = changed.len();
        for (k, v) in ea.iter().chain(eb.iter()) {
            if !changed.contains(k) && mentions(v, &changed) {
                changed.insert(k.clone());
            }
        }
        if changed.len() == before {
            break;
        }
    }
    changed
}

/// `struct node` -> `node`.
fn bare(k: &str) -> String {
    k.trim_start_matches("struct ")
        .trim_start_matches("union ")
        .trim_start_matches("enum ")
        .trim_start_matches("class ")
        .to_string()
}

/// The project's declarations changed from `old` to `new`: the kept code
/// that mentions what changed dropped. How many listings.
pub(crate) fn declarations_changed(
    conn: &Connection,
    old: &str,
    new: &str,
) -> Result<usize, String> {
    let names = changed_declarations(old, new);
    drop_mentioning(conn, None, &names)
}

/// What touches kept code between a binary's recovered structs as they
/// were and as they are now (both with the names people gave them): the
/// struct names whose code changes, the functions whose parameters or
/// results changed, and whether a global's struct changed (its users
/// aren't known: all of the binary's code).
pub(crate) struct StructChange {
    pub names: HashSet<String>,
    pub functions: HashSet<u64>,
    pub whole: bool,
}

pub(crate) fn structs_changed(old: &Recovered, new: &Recovered) -> StructChange {
    let mut names = changed_declarations(&old.decls, &new.decls);
    let diff_map =
        |a: &BTreeMap<String, String>, b: &BTreeMap<String, String>, out: &mut HashSet<String>| {
            for k in a.keys().chain(b.keys()) {
                if a.get(k) != b.get(k) {
                    out.insert(k.clone());
                    out.extend(a.get(k).cloned());
                    out.extend(b.get(k).cloned());
                }
            }
        };
    diff_map(&old.anchors, &new.anchors, &mut names);
    diff_map(&old.classes, &new.classes, &mut names);
    diff_map(&old.bases, &new.bases, &mut names);
    // (Anchors are no names: `p401000.0`; left in, they match nothing.)
    for (a, c) in old.vtables.iter().chain(new.vtables.iter()) {
        if old.vtables.get(a) != new.vtables.get(a) {
            names.insert(c.clone());
        }
    }
    let mut functions: HashSet<u64> = HashSet::new();
    let pa: HashMap<_, _> = old.params.iter().collect();
    let pb: HashMap<_, _> = new.params.iter().collect();
    for k in pa.keys().chain(pb.keys()) {
        if pa.get(k) != pb.get(k) {
            functions.insert(k.0);
        }
    }
    for k in old.rets.keys().chain(new.rets.keys()) {
        if old.rets.get(k) != new.rets.get(k) {
            functions.insert(*k);
        }
    }
    let va: HashSet<_> = old.void_callbacks.iter().collect();
    let vb: HashSet<_> = new.void_callbacks.iter().collect();
    functions.extend(va.symmetric_difference(&vb).map(|&&a| a));
    // Where the structs that changed are anchored: a function's parameter,
    // result or local (its code and its callers'), or a global.
    let mut whole = false;
    for n in &names {
        for anchor in [old.anchors.get(n), new.anchors.get(n)]
            .into_iter()
            .flatten()
        {
            let base = anchor.split('/').next().unwrap_or("");
            let (kind, rest) = base.split_at(base.len().min(1));
            let addr = rest.split('.').next().unwrap_or("");
            match (kind, u64::from_str_radix(addr, 16)) {
                ("g", _) => whole = true,
                ("p" | "r" | "l", Ok(a)) => {
                    functions.insert(a);
                }
                _ => {}
            }
        }
    }
    StructChange {
        names,
        functions,
        whole,
    }
}

/// A binary's recovered structs written (`old`: the JSON stored before, if
/// any): the kept code they touch dropped.
pub(crate) fn recovered_changed(
    conn: &Connection,
    binary_id: i64,
    old: Option<&str>,
    new: &str,
) -> Result<(), String> {
    let parse = |t: &str| {
        serde_json::from_str::<serde_json::Value>(t)
            .ok()
            .and_then(|v| Recovered::from_json(&v))
    };
    let (Some(a), Some(b)) = (old.and_then(parse), parse(new)) else {
        return drop_binary(conn, binary_id);
    };
    let sha = super::notes::sha_of(conn, binary_id)?;
    let given = struct_names(conn, &sha)?;
    let ch = structs_changed(&a.renamed(&given), &b.renamed(&given));
    if ch.whole {
        return drop_binary(conn, binary_id);
    }
    drop_mentioning(conn, Some(&[binary_id]), &ch.names)?;
    drop_functions(conn, binary_id, &ch.functions)
}

fn struct_names(
    conn: &Connection,
    sha: &str,
) -> Result<crate::hmap::HashMap<String, String>, String> {
    let mut st = conn
        .prepare("SELECT anchor, name FROM struct_names WHERE binary_sha256 = ?1")
        .map_err(e)?;
    let names = st
        .query_map([sha], |r| Ok((r.get(0)?, r.get(1)?)))
        .map_err(e)?
        .collect::<Result<_, _>>()
        .map_err(e)?;
    Ok(names)
}

/// A recovered struct of the binaries with this SHA-256 named (or its name
/// taken back): their kept code that mentions the name it had or has.
pub(crate) fn struct_renamed(conn: &Connection, sha: &str, names: &[&str]) -> Result<(), String> {
    let ids: Vec<i64> = {
        let mut st = conn
            .prepare("SELECT id FROM binaries WHERE sha256 = ?1")
            .map_err(e)?;
        st.query_map([sha], |r| r.get(0))
            .map_err(e)?
            .collect::<Result<_, _>>()
            .map_err(e)?
    };
    if ids.is_empty() {
        return Ok(());
    }
    let set: HashSet<String> = names
        .iter()
        .filter(|n| !n.is_empty())
        .map(|n| n.to_string())
        .collect();
    drop_mentioning(conn, Some(&ids), &set).map(|_| ())
}

/// `decompile_status` (the API's `status`): of each binary's functions, how
/// many have their decompiled code kept and current, kept but out of
/// date, and not made; the calls under way and those finished lately
/// (`me`: the asking one, left out); with `job`, that call's answer.
pub(crate) fn status(
    conn: &Connection,
    binary: Option<i64>,
    job: Option<i64>,
    me: Option<i64>,
) -> Result<serde_json::Value, String> {
    use serde_json::json;
    let full = super::store::stamp(conn).unwrap_or_default();
    let stamp = super::store::current_param(&full);
    let current = super::store::current_sql("c.stamp", "?1");
    // A write under way (an add) can hold the project for minutes: the
    // calls are still told, with the counts left out.
    let counts = || -> Result<Vec<serde_json::Value>, String> {
        let mut st = conn
        .prepare(
            &format!("SELECT b.id, b.name, COUNT(f.id), COALESCE(SUM({current}), 0), COALESCE(SUM(NOT {current}), 0), COALESCE(SUM(c.stamp = ?3), 0)
             FROM binaries b JOIN functions f ON f.binary_id = b.id AND f.import_name IS NULL AND f.size > 0
             LEFT JOIN code_cache c ON c.function_id = f.id AND c.kind = 'decompile'
             WHERE ?2 IS NULL OR b.id = ?2
             GROUP BY b.id ORDER BY b.name COLLATE NOCASE"),
        )
        .map_err(e)?;
        let binaries: Vec<serde_json::Value> = st
        .query_map(params![stamp, binary, full], |r| {
            let (n, cur, old, here): (i64, i64, i64, i64) = (r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?);
            // (`older_build`: current, made by an older build: `db cache
            // --refresh` makes them again. Since change 461.)
            Ok(json!({ "id": r.get::<_, i64>(0)?, "name": r.get::<_, String>(1)?,
                       "functions": n, "current": cur, "out_of_date": old, "missing": n - cur - old,
                       "older_build": (cur - here).max(0) }))
        })
        .map_err(e)?
        .collect::<Result<_, _>>()
        .map_err(e)?;
        Ok(binaries)
    };
    let (binaries, busy) = match counts() {
        Ok(b) => (b, None),
        Err(err) if err.contains("locked") || err.contains("busy") => (Vec::new(), Some(err)),
        Err(err) => return Err(err),
    };
    let now = std::time::Instant::now();
    let view = |j: &super::jobs::Job, with_result: bool| {
        let mut v = json!({
            "job": j.id, "tool": j.tool, "arguments": j.args,
            "seconds": j.ended.unwrap_or(now).duration_since(j.started).as_secs(),
            "client_gave_up": j.given_up,
        });
        if let Some(l) = &j.said {
            v["said"] = json!(l);
        }
        if j.total > 0 {
            v["done"] = json!(j.done);
            v["of"] = json!(j.total);
            v["counting"] = json!(j.what);
        }
        if let Some(t) = j.ended {
            v["ended_seconds_ago"] = json!(now.duration_since(t).as_secs());
            if with_result {
                v["result"] = json!(j.result);
            }
        }
        v
    };
    let jobs = super::jobs::list(me.map(|m| m as u64));
    let mut out = json!({
        "binaries": binaries,
        "running": jobs.iter().filter(|j| j.ended.is_none()).map(|j| view(j, false)).collect::<Vec<_>>(),
        "ended": jobs.iter().filter(|j| j.ended.is_some()).map(|j| view(j, false)).collect::<Vec<_>>(),
    });
    if let Some(err) = busy {
        out["busy"] = json!(err);
    }
    if let Some(id) = job {
        out["job"] = match jobs.iter().find(|j| j.id == id as u64) {
            Some(j) => view(j, true),
            None => json!(null),
        };
        out["asked"] = json!(id);
    }
    Ok(out)
}

/// `decompile_status` as text.
pub(crate) fn status_text(v: &serde_json::Value) -> String {
    let mut out = String::new();
    let n = |x: &serde_json::Value| x.as_i64().unwrap_or(0);
    let call = |j: &serde_json::Value| {
        let mut t = format!(
            "#{} {} {}: {} s",
            j["job"],
            j["tool"].as_str().unwrap_or(""),
            j["arguments"].as_str().unwrap_or(""),
            j["seconds"]
        );
        if j.get("of").is_some() {
            t.push_str(&format!(
                ", {} of {} {}",
                j["done"],
                j["of"],
                j["counting"].as_str().unwrap_or("")
            ));
        }
        if let Some(l) = j.get("said").and_then(|l| l.as_str()) {
            t.push_str(&format!(" (last said: {l})"));
        }
        if let Some(a) = j.get("ended_seconds_ago") {
            t.push_str(&format!(", ended {a} s ago"));
        }
        if j["client_gave_up"] == true {
            t.push_str(" (the client stopped waiting: its answer is kept here)");
        }
        t
    };
    if v.get("asked").is_some() {
        match v.get("job").filter(|j| !j.is_null()) {
            None => out.push_str(&format!(
                "No call #{} (the server keeps the {} finished last; those before are gone, as are those of a server started since).\n",
                v["asked"],
                20
            )),
            Some(j) => {
                out.push_str(&call(j));
                out.push('\n');
                match j.get("result").and_then(|r| r.as_str()) {
                    Some(r) => {
                        out.push('\n');
                        out.push_str(r);
                        if !r.ends_with('\n') {
                            out.push('\n');
                        }
                    }
                    None => out.push_str("Still running: ask again later.\n"),
                }
            }
        }
        return out;
    }
    if let Some(err) = v.get("busy").and_then(|b| b.as_str()) {
        out.push_str(&format!(
            "The project is busy (a write is under way, such as an add: {err}): how much code is kept can't be counted now; ask again when it has ended.\n"
        ));
    } else {
        out.push_str("Decompiled code kept (current, out of date: made again when next asked for, not made yet; of the functions):\n");
    }
    for b in v["binaries"].as_array().into_iter().flatten() {
        out.push_str(&format!(
            "  {} (id {}): {} current, {} out of date, {} not made, of {}\n",
            b["name"].as_str().unwrap_or(""),
            b["id"],
            n(&b["current"]),
            n(&b["out_of_date"]),
            n(&b["missing"]),
            n(&b["functions"])
        ));
    }
    let running = v["running"].as_array().cloned().unwrap_or_default();
    if running.is_empty() {
        out.push_str("No other call is under way.\n");
    } else {
        out.push_str("Calls under way:\n");
        for j in &running {
            out.push_str(&format!("  {}\n", call(j)));
        }
    }
    let ended = v["ended"].as_array().cloned().unwrap_or_default();
    if !ended.is_empty() {
        out.push_str("Calls finished lately (their answers: decompile_status with job):\n");
        for j in &ended {
            out.push_str(&format!("  {}\n", call(j)));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declarations_that_changed_and_their_users() {
        let old = "typedef int T;\nstruct node { int a; };\nint f(T x);\nint g(int y);\nenum E { A = 1 };\n";
        let new = "typedef long T;\nstruct node { int a; };\nint f(T x);\nint g(int y);\nenum E { A = 2 };\nint h(void);\n";
        let c = changed_declarations(old, new);
        for n in ["T", "f", "h", "A", "E"] {
            assert!(c.contains(n), "{n} in {c:?}");
        }
        for n in ["node", "g"] {
            assert!(!c.contains(n), "{n} in {c:?}");
        }
    }

    #[test]
    fn identifiers_skip_escapes() {
        let names: HashSet<String> = ["foo".to_string()].into();
        assert!(mentions(r#"{"text":"x = foo(1);\n"}"#, &names));
        assert!(!mentions(r#"{"text":"x = 1;\nfoo2"}"#, &names));
        assert!(!mentions(r#"{"text":"\nfoo_bar"}"#, &names));
        // `\nfoo` is a newline then foo.
        assert!(mentions(r#"{"text":"\nfoo"}"#, &names));
    }

    #[test]
    fn status_while_a_write_holds_the_project() {
        let dir = std::env::temp_dir().join(format!("rso-busy-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("p.db");
        let _ = std::fs::remove_file(&path);
        let w = Connection::open(&path).unwrap();
        w.execute_batch(
            "CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT);
             CREATE TABLE binaries(id INTEGER PRIMARY KEY, name TEXT);
             CREATE TABLE functions(id INTEGER PRIMARY KEY, binary_id INT, import_name TEXT, size INT);
             CREATE TABLE code_cache(function_id INT, kind TEXT, stamp TEXT);
             INSERT INTO binaries VALUES (1, 'a.exe');
             INSERT INTO functions VALUES (1, 1, NULL, 10);",
        )
        .unwrap();
        let r = Connection::open(&path).unwrap();
        r.busy_timeout(std::time::Duration::from_millis(50))
            .unwrap();
        let v = status(&r, None, None, None).unwrap();
        assert_eq!(v["binaries"][0]["missing"], 1);
        assert!(v.get("busy").is_none());
        // A writer that has the file to itself (an add's commit).
        w.execute_batch("BEGIN EXCLUSIVE; INSERT INTO binaries VALUES (2, 'b.dll');")
            .unwrap();
        let v = status(&r, None, None, None).unwrap();
        assert!(v["busy"].as_str().unwrap().contains("locked"), "{v}");
        assert!(status_text(&v).contains("The project is busy"));
        w.execute_batch("COMMIT").unwrap();
        drop((w, r));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
