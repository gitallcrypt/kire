//! Files of known constants a project keeps (`db PROJECT consts add FILE`,
//! the MCP tool `add_consts`): their text is stored, so the project opens
//! with them on another computer. Each is read after the built-in set and
//! the files added before it (an `algo=` label may name an algorithm of
//! any of them); a file with errors is not added, and the errors say the
//! file and line. Adding or removing one finds the functions using known
//! constants again in every binary, and the behaviour tags they give.

use rusqlite::{Connection, params};
use serde_json::{Value, json};

use crate::consts::Set;

fn e(err: rusqlite::Error) -> String {
    super::e(err)
}

/// The project's files, in the order they were added: id, path, the set
/// (or why it can no longer be read: a label of a file removed since).
type Loaded = Vec<(i64, String, Result<Set, Vec<String>>)>;

fn load(conn: &Connection) -> Result<Loaded, String> {
    let rows: Vec<(i64, String, String)> = {
        let mut st = conn
            .prepare("SELECT id, path, text FROM const_sets ORDER BY id")
            .map_err(e)?;
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .map_err(e)?
            .collect::<Result<_, _>>()
            .map_err(e)?
    };
    let mut out: Loaded = Vec::new();
    for (id, path, text) in rows {
        let known = {
            let mut all: Vec<&Set> = vec![crate::consts::builtin()];
            all.extend(out.iter().filter_map(|x| x.2.as_ref().ok()));
            Set::merged(&all)
        };
        let name = file_name(&path);
        let set = crate::consts::parse(&text, &name, &known);
        out.push((id, path, set));
    }
    Ok(out)
}

fn file_name(path: &str) -> String {
    std::path::Path::new(path)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.to_string())
}

/// The sets to look for: the built-in one first, then the project's that
/// can be read.
pub fn sets(conn: &Connection) -> Result<Vec<Set>, String> {
    let mut out = vec![crate::consts::builtin().clone()];
    // (No table: a project an older Kire made, opened read-only.)
    let has: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'const_sets')",
            [],
            |r| r.get(0),
        )
        .map_err(e)?;
    if has {
        out.extend(load(conn)?.into_iter().filter_map(|x| x.2.ok()));
    }
    Ok(out)
}

fn summary(s: &Set) -> String {
    let (t, n) = s.counts();
    format!("{} algorithms, {t} tables, {n} sets of numbers", s.algos())
}

/// Read a file of constants and keep it. Returns its id and what it holds.
pub fn add(conn: &Connection, file: &std::path::Path) -> Result<(i64, String), String> {
    let text = std::fs::read_to_string(file).map_err(|err| format!("{}: {err}", file.display()))?;
    add_text(conn, &file.display().to_string(), &text)
}

/// The same with the file's text given (`path`: what it is called).
pub fn add_text(conn: &Connection, path: &str, text: &str) -> Result<(i64, String), String> {
    let known = {
        let mut all: Vec<&Set> = vec![crate::consts::builtin()];
        let loaded = load(conn)?;
        let mine: Vec<Set> = loaded.into_iter().filter_map(|x| x.2.ok()).collect();
        all.extend(mine.iter());
        Set::merged(&all)
    };
    let set = crate::consts::parse(text, &file_name(path), &known)
        .map_err(|errs| format!("{} not added:\n{}", path, errs.join("\n")))?;
    if set.counts() == (0, 0) && set.algos() == 0 {
        return Err(format!("{path} not added: no algorithms, tables or numbers in it"));
    }
    conn.execute(
        "INSERT INTO const_sets(path, text, added) VALUES (?1, ?2, ?3)",
        params![path, text, super::now()],
    )
    .map_err(e)?;
    Ok((conn.last_insert_rowid(), summary(&set)))
}

pub fn remove(conn: &Connection, id: i64) -> Result<(), String> {
    let n = conn
        .execute("DELETE FROM const_sets WHERE id = ?1", [id])
        .map_err(e)?;
    if n == 0 {
        return Err(format!("no constants {id} in the project"));
    }
    Ok(())
}

/// The project's files of constants.
pub fn list(conn: &Connection) -> Result<Value, String> {
    let added: std::collections::HashMap<i64, String> = {
        let mut st = conn.prepare("SELECT id, added FROM const_sets").map_err(e)?;
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(e)?
            .collect::<Result<_, _>>()
            .map_err(e)?
    };
    let sets: Vec<Value> = load(conn)?
        .into_iter()
        .map(|(id, path, set)| match set {
            Ok(s) => json!({ "id": id, "path": path, "added": added.get(&id), "holds": summary(&s) }),
            Err(errs) => json!({ "id": id, "path": path, "added": added.get(&id), "errors": errs }),
        })
        .collect();
    Ok(json!({ "sets": sets }))
}

pub fn list_text(v: &Value) -> String {
    let mut out = String::new();
    for s in v["sets"].as_array().into_iter().flatten() {
        out.push_str(&format!(
            "{}  {}  (added {})\n",
            s["id"],
            s["path"].as_str().unwrap_or(""),
            s["added"].as_str().unwrap_or("")
        ));
        match s["holds"].as_str() {
            Some(h) => out.push_str(&format!("    {h}\n")),
            None => {
                out.push_str("    not used now:\n");
                for m in s["errors"].as_array().into_iter().flatten() {
                    out.push_str(&format!("    {}\n", m.as_str().unwrap_or("")));
                }
            }
        }
    }
    if out.is_empty() {
        out.push_str(
            "No files of constants in the project (the built-in ones are used; add one with `db PROJECT consts add FILE`).\n",
        );
    }
    out
}

/// Find the functions using known constants again in every binary (the
/// built-in set and the project's), and the behaviour tags.
pub fn refind_all(conn: &mut Connection, out: &mut String) -> Result<(), String> {
    let sets = sets(conn)?;
    let refs: Vec<&Set> = sets.iter().collect();
    let bins: Vec<(i64, String, String, String)> = {
        let mut st = conn
            .prepare("SELECT id, name, path, sha256 FROM binaries WHERE functions_scanned = 1 ORDER BY id")
            .map_err(e)?;
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .map_err(e)?
            .collect::<Result<_, _>>()
            .map_err(e)?
    };
    let mut found: Vec<(i64, Vec<(i64, crate::consts::Hit)>)> = Vec::new();
    for (bin, name, path, sha) in bins {
        let funcs: Vec<(i64, u64, u64)> = {
            let mut st = conn
                .prepare("SELECT id, address, size, import_name IS NOT NULL FROM functions WHERE binary_id = ?1 ORDER BY id")
                .map_err(e)?;
            st.query_map([bin], |r| {
                let import: bool = r.get(3)?;
                let size: i64 = r.get(2)?;
                Ok((r.get(0)?, r.get::<_, i64>(1)? as u64, if import { 0 } else { size as u64 }))
            })
            .map_err(e)?
            .collect::<Result<_, _>>()
            .map_err(e)?
        };
        let spans: Vec<(u64, u64)> = funcs.iter().map(|f| (f.1, f.2)).collect();
        let result = super::funcs::with_binary(&path, &sha, |obj, _, _| {
            // (32-bit ARM: which code is Thumb, for the addresses the code
            // makes, comes with finding the functions.)
            if obj.arch == crate::model::Arch::Arm {
                let _ = crate::functions::find(obj, true, None);
            }
            Ok(crate::consts::find_with(obj, &spans, &refs))
        });
        match result {
            Ok(hits) => {
                let mut fs: Vec<i64> = hits.iter().map(|h| funcs[h.func].0).collect();
                fs.dedup();
                out.push_str(&format!("{name}: {} functions use known constants\n", fs.len()));
                found.push((bin, hits.into_iter().map(|h| (funcs[h.func].0, h)).collect()));
            }
            // (The file is not here: what was found stays.)
            Err(m) => out.push_str(&format!("{name}: {m} (its constants not looked for again)\n")),
        }
    }
    let tx = conn.transaction().map_err(e)?;
    for (bin, hits) in &found {
        tx.execute(
            "DELETE FROM function_consts WHERE function_id IN (SELECT id FROM functions WHERE binary_id = ?1)",
            [bin],
        )
        .map_err(e)?;
        let mut st = tx
            .prepare("INSERT INTO function_consts(function_id, algo, kind, what, address) VALUES (?1,?2,?3,?4,?5)")
            .map_err(e)?;
        for (f, h) in hits {
            st.execute(params![f, &h.algo.id, &h.algo.kind, &h.what, h.address as i64])
                .map_err(e)?;
        }
    }
    super::analysis::compute_tags(&tx).map_err(e)?;
    tx.commit().map_err(e)?;
    Ok(())
}
