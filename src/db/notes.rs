//! What people add to a project: names for functions, comments, bookmarks.
//!
//! They are keyed by the binary's SHA-256 and an address, so they survive
//! removing and adding a binary again and apply to every copy of it. The
//! web server and the MCP server change them; everything that shows a
//! function's name shows the name given here first.

use rusqlite::{Connection, OptionalExtension, params};

use super::e;

/// SQL for the name given to the function row `alias` (NULL if none).
///
/// A guessed name (`guess_...`, `db guess-names`) ranks below every other
/// name: it is left out when the function has a symbol or a function with
/// the same code has one.
pub fn user_name_sql(alias: &str) -> String {
    format!(
        "(SELECT un.name FROM user_names un WHERE un.address = {a}.address
           AND un.binary_sha256 = (SELECT sha256 FROM binaries WHERE id = {a}.binary_id)
           AND (un.name NOT LIKE 'guess\\_%' ESCAPE '\\'
                OR ({a}.name IS NULL AND {a}.matched_name IS NULL)))",
        a = alias
    )
}

/// The SHA-256 of a binary in the project.
pub fn sha_of(conn: &Connection, binary_id: i64) -> Result<String, String> {
    conn.query_row(
        "SELECT sha256 FROM binaries WHERE id = ?1",
        [binary_id],
        |r| r.get(0),
    )
    .optional()
    .map_err(e)?
    .ok_or_else(|| format!("no binary {binary_id} in the project"))
}

/// The binary and address of a function.
pub fn function_place(conn: &Connection, function_id: i64) -> Result<(i64, u64), String> {
    conn.query_row(
        "SELECT binary_id, address FROM functions WHERE id = ?1",
        [function_id],
        |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)? as u64)),
    )
    .optional()
    .map_err(e)?
    .ok_or_else(|| format!("no function {function_id} in the project"))
}

fn check_text(what: &str, text: &str, max: usize) -> Result<(), String> {
    if text.len() > max {
        return Err(format!("the {what} is too long (at most {max} bytes)"));
    }
    Ok(())
}

/// Name the function at `address` (an empty name removes the name given).
pub fn set_name(conn: &Connection, binary_id: i64, address: u64, name: &str) -> Result<(), String> {
    let name = name.trim();
    check_text("name", name, 512)?;
    if name.chars().any(|c| c.is_control()) {
        return Err("a name can't contain control characters".into());
    }
    let sha = sha_of(conn, binary_id)?;
    if name.is_empty() {
        conn.execute(
            "DELETE FROM user_names WHERE binary_sha256 = ?1 AND address = ?2",
            params![sha, address as i64],
        )
        .map_err(e)?;
    } else {
        conn.execute(
            "INSERT INTO user_names(binary_sha256, address, name, updated) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(binary_sha256, address) DO UPDATE SET name = excluded.name, updated = excluded.updated",
            params![sha, address as i64, name, super::now()],
        )
        .map_err(e)?;
    }
    Ok(())
}

/// Name a library's import (`msjet35.dll`, `#101`) for every binary that
/// imports it, whether or not the library is in the project; an empty
/// name takes it back. The import must be one the project's binaries
/// have. Returns how many calls of it there are.
pub fn set_import_name(
    conn: &Connection,
    library: &str,
    import: &str,
    name: &str,
) -> Result<i64, String> {
    let (library, import, name) = (library.trim(), import.trim(), name.trim());
    check_text("name", name, 512)?;
    if name.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("a name can't contain spaces or control characters".into());
    }
    let known: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM imports WHERE library = ?1 COLLATE NOCASE AND name = ?2",
            params![library, import],
            |r| r.get(0),
        )
        .map_err(e)?;
    if known == 0 {
        return Err(format!(
            "no binary of the project imports {import} from {library}"
        ));
    }
    if name.is_empty() {
        conn.execute(
            "DELETE FROM user_import_names WHERE library = ?1 AND import = ?2",
            params![library, import],
        )
        .map_err(e)?;
    } else {
        conn.execute(
            "INSERT INTO user_import_names(library, import, name, updated) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(library, import) DO UPDATE SET name = excluded.name, updated = excluded.updated",
            params![library.to_ascii_lowercase(), import, name, super::now()],
        )
        .map_err(e)?;
    }
    conn.query_row(
        "SELECT COUNT(*) FROM calls WHERE import_library = ?1 COLLATE NOCASE AND import_name = ?2",
        params![library, import],
        |r| r.get(0),
    )
    .map_err(e)
}

/// `LIBRARY!IMPORT` or `LIBRARY#ORDINAL` (`msjet35.dll#101`,
/// `SHLWAPI.dll!#215`): the library and the import as the imports table
/// writes it, when the project's binaries import it.
pub fn import_selector(conn: &Connection, sel: &str) -> Option<(String, String)> {
    let sel = sel.trim();
    let (lib, imp) = match sel.split_once('!') {
        Some((l, i)) => (l, i.to_string()),
        None => {
            let (l, o) = sel.rsplit_once('#')?;
            (l, format!("#{o}"))
        }
    };
    let (lib, imp) = (lib.trim(), imp.trim().to_string());
    if lib.is_empty() || imp.is_empty() {
        return None;
    }
    conn.query_row(
        "SELECT library FROM imports WHERE library = ?1 COLLATE NOCASE AND name = ?2 LIMIT 1",
        params![lib, imp],
        |r| r.get::<_, String>(0),
    )
    .ok()
    .map(|l| (l, imp))
}

/// What a comment is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// The function starting at the address.
    Function,
    /// The instruction at the address.
    Line,
}

impl Scope {
    pub fn as_str(self) -> &'static str {
        match self {
            Scope::Function => "function",
            Scope::Line => "line",
        }
    }
}

/// Set the comment at `address` (empty text removes it).
pub fn set_comment(
    conn: &Connection,
    binary_id: i64,
    address: u64,
    scope: Scope,
    text: &str,
) -> Result<(), String> {
    let text = text.trim_end();
    check_text("comment", text, 64 * 1024)?;
    let sha = sha_of(conn, binary_id)?;
    if text.trim().is_empty() {
        conn.execute(
            "DELETE FROM comments WHERE binary_sha256 = ?1 AND address = ?2 AND scope = ?3",
            params![sha, address as i64, scope.as_str()],
        )
        .map_err(e)?;
    } else {
        conn.execute(
            "INSERT INTO comments(binary_sha256, address, scope, text, updated) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(binary_sha256, address, scope) DO UPDATE SET text = excluded.text, updated = excluded.updated",
            params![sha, address as i64, scope.as_str(), text, super::now()],
        )
        .map_err(e)?;
    }
    Ok(())
}

/// The comments in `start..end` of a binary: (address, scope, text).
pub fn comments_in(
    conn: &Connection,
    binary_id: i64,
    start: u64,
    end: u64,
) -> Result<Vec<(u64, String, String)>, String> {
    let sha = sha_of(conn, binary_id)?;
    let mut st = conn
        .prepare_cached(
            "SELECT address, scope, text FROM comments
             WHERE binary_sha256 = ?1 AND address >= ?2 AND address < ?3 ORDER BY address, scope",
        )
        .map_err(e)?;
    let rows = st
        .query_map(params![sha, start as i64, end as i64], |r| {
            Ok((r.get::<_, i64>(0)? as u64, r.get(1)?, r.get(2)?))
        })
        .map_err(e)?;
    rows.collect::<Result<_, _>>().map_err(e)
}

/// Bookmark a place (a binary, or an address in it); returns its id. The
/// same place again updates the note.
pub fn add_bookmark(
    conn: &Connection,
    binary_id: i64,
    address: Option<u64>,
    note: &str,
) -> Result<i64, String> {
    check_text("note", note, 4096)?;
    let sha = sha_of(conn, binary_id)?;
    let addr = address.map(|a| a as i64);
    let existing: Option<i64> = conn
        .query_row(
            "SELECT id FROM bookmarks WHERE binary_sha256 = ?1 AND address IS ?2",
            params![sha, addr],
            |r| r.get(0),
        )
        .optional()
        .map_err(e)?;
    if let Some(id) = existing {
        conn.execute(
            "UPDATE bookmarks SET note = ?1 WHERE id = ?2",
            params![note.trim(), id],
        )
        .map_err(e)?;
        return Ok(id);
    }
    conn.execute(
        "INSERT INTO bookmarks(binary_sha256, address, note, created) VALUES (?1, ?2, ?3, ?4)",
        params![sha, addr, note.trim(), super::now()],
    )
    .map_err(e)?;
    Ok(conn.last_insert_rowid())
}

pub fn update_bookmark(conn: &Connection, id: i64, note: &str) -> Result<(), String> {
    check_text("note", note, 4096)?;
    let n = conn
        .execute(
            "UPDATE bookmarks SET note = ?1 WHERE id = ?2",
            params![note.trim(), id],
        )
        .map_err(e)?;
    if n == 0 {
        return Err(format!("no bookmark {id}"));
    }
    Ok(())
}

pub fn remove_bookmark(conn: &Connection, id: i64) -> Result<(), String> {
    let n = conn
        .execute("DELETE FROM bookmarks WHERE id = ?1", [id])
        .map_err(e)?;
    if n == 0 {
        return Err(format!("no bookmark {id}"));
    }
    Ok(())
}

/// The bookmark of a place, if there is one: (id, note).
pub fn bookmark_at(
    conn: &Connection,
    binary_id: i64,
    address: Option<u64>,
) -> Result<Option<(i64, String)>, String> {
    let sha = sha_of(conn, binary_id)?;
    conn.query_row(
        "SELECT id, note FROM bookmarks WHERE binary_sha256 = ?1 AND address IS ?2",
        params![sha, address.map(|a| a as i64)],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .optional()
    .map_err(e)
}

/// SQL listing the bookmarks with the binary (one with that content, the
/// first added) and function they point at.
pub const BOOKMARKS_SQL: &str = "
    SELECT bm.id, bm.note, bm.created, printf('%x', bm.address) AS address,
           b.id AS binary_id, b.name AS binary,
           f.id AS function_id,
           COALESCE((SELECT un.name FROM user_names un WHERE un.binary_sha256 = bm.binary_sha256 AND un.address = f.address),
                    f.demangled, f.name, 'sub_' || printf('%x', f.address)) AS function
    FROM bookmarks bm
    LEFT JOIN binaries b ON b.id = (SELECT MIN(id) FROM binaries WHERE sha256 = bm.binary_sha256)
    LEFT JOIN functions f ON f.id = (SELECT g.id FROM functions g WHERE g.binary_id = b.id
                                     AND g.address <= bm.address ORDER BY g.address DESC LIMIT 1)
    ORDER BY bm.created DESC, bm.id DESC";

/// Everything people (and assistants) told the project, in one view: for
/// each binary (or the one given), each function with a name given, a
/// comment (on it or its instructions), a bookmark, a prototype, variables
/// named or typed, or a jump table's size given; and the structs renamed,
/// the bookmarks not on a function, and the declarations and headers.
/// `/api/annotations[?binary=ID]`, MCP's `annotations`.
pub fn annotations(conn: &Connection, binary: Option<i64>) -> Result<serde_json::Value, String> {
    use serde_json::json;
    let e = |x: rusqlite::Error| x.to_string();
    let bins: Vec<(i64, String, String)> = {
        let mut st = conn
            .prepare(
                "SELECT id, name, sha256 FROM binaries WHERE ?1 IS NULL OR id = ?1 ORDER BY id",
            )
            .map_err(e)?;
        st.query_map([binary], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .map_err(e)?
            .collect::<Result<_, _>>()
            .map_err(e)?
    };
    if binary.is_some() && bins.is_empty() {
        return Err("no such binary".into());
    }
    // (address, what, value, when) of one binary's annotations.
    let rows = |sha: &str, sql: &str| -> Result<Vec<(i64, String, String)>, String> {
        let mut st = conn.prepare(sql).map_err(e)?;
        st.query_map([sha], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .map_err(e)?
            .collect::<Result<_, _>>()
            .map_err(e)
    };
    let mut out = Vec::new();
    let mut seen_sha = std::collections::HashSet::new();
    for (id, name, sha) in &bins {
        // (Copies of one file share its annotations: once.)
        if !seen_sha.insert(sha.clone()) {
            continue;
        }
        let mut items: Vec<(i64, String, String)> = Vec::new();
        items.extend(rows(
            sha,
            "SELECT address, 'name', name FROM user_names WHERE binary_sha256 = ?1",
        )?);
        items.extend(rows(
            sha,
            "SELECT address, 'comment ' || scope, text FROM comments WHERE binary_sha256 = ?1",
        )?);
        items.extend(rows(sha, "SELECT COALESCE(address, -1), 'bookmark', note FROM bookmarks WHERE binary_sha256 = ?1")?);
        items.extend(rows(
            sha,
            "SELECT address, 'prototype', decl FROM user_prototypes WHERE binary_sha256 = ?1",
        )?);
        items.extend(rows(
            sha,
            "SELECT address, 'variable', var || ': ' || TRIM(COALESCE(name, '') || CASE WHEN type IS NOT NULL THEN ' (' || type || ')' ELSE '' END)
             FROM user_variables WHERE binary_sha256 = ?1",
        )?);
        items.extend(rows(
            sha,
            "SELECT address, 'jump table', COALESCE(count || ' entries', '') || COALESCE(' ' || targets, '') FROM user_jump_tables WHERE binary_sha256 = ?1",
        )?);
        // By function: the one each address is in.
        let mut funcs: std::collections::BTreeMap<i64, serde_json::Value> =
            std::collections::BTreeMap::new();
        let mut loose = Vec::new();
        for (a, what, value) in items {
            let f: Option<(i64, i64, String, Option<String>)> = if a < 0 {
                None
            } else {
                conn.query_row(
                    "SELECT id, address, name, demangled FROM functions WHERE binary_id = ?1 AND address <= ?2
                     ORDER BY address DESC LIMIT 1",
                    rusqlite::params![id, a],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .ok()
            };
            let Some((fid, fa, sym, dem)) = f else {
                loose.push(json!({ "address": (a >= 0).then(|| format!("{a:x}")), "what": what, "value": value }));
                continue;
            };
            let entry = funcs.entry(fa).or_insert_with(|| {
                json!({ "function_id": fid, "address": format!("{fa:x}"), "symbol": sym,
                        "demangled": dem, "notes": [] })
            });
            let mut n = json!({ "what": what, "value": value });
            if what == "comment line" {
                n["at"] = json!(format!("{a:x}"));
            }
            entry["notes"].as_array_mut().unwrap().push(n);
        }
        let structs: Vec<serde_json::Value> = {
            let mut st = conn
                .prepare(
                    "SELECT anchor, name FROM struct_names WHERE binary_sha256 = ?1 ORDER BY name",
                )
                .map_err(e)?;
            st.query_map([sha], |r| {
                Ok(json!({ "anchor": r.get::<_, String>(0)?, "name": r.get::<_, String>(1)? }))
            })
            .map_err(e)?
            .collect::<Result<_, _>>()
            .map_err(e)?
        };
        // Where code and data are, as the user said (`db define`).
        let code: Vec<serde_json::Value> = {
            let mut st = conn
                .prepare(
                    "SELECT address, kind, end_address FROM user_code WHERE binary_sha256 = ?1 ORDER BY address",
                )
                .map_err(e)?;
            st.query_map([sha], |r| {
                let a: i64 = r.get(0)?;
                let kind: String = r.get(1)?;
                let end: Option<i64> = r.get(2)?;
                Ok(match end {
                    Some(end) if kind == "data" => json!({
                        "address": format!("{a:x}"), "kind": "data", "end": format!("{end:x}") }),
                    _ => json!({ "address": format!("{a:x}"), "kind": "function" }),
                })
            })
            .map_err(e)?
            .collect::<Result<_, _>>()
            .map_err(e)?
        };
        out.push(json!({ "binary_id": id, "binary": name, "functions": funcs.into_values().collect::<Vec<_>>(),
                         "other": loose, "structs": structs, "code": code }));
    }
    let declarations: Option<String> = conn
        .query_row("SELECT text FROM user_declarations WHERE id = 1", [], |r| {
            r.get(0)
        })
        .ok();
    let headers: i64 = conn
        .query_row("SELECT COUNT(*) FROM header_sets", [], |r| r.get(0))
        .unwrap_or(0);
    // Names given to libraries' imports (whatever binary imports them).
    let import_names: Vec<serde_json::Value> = conn
        .prepare("SELECT library, import, name FROM user_import_names ORDER BY library, import")
        .and_then(|mut st| {
            st.query_map([], |r| {
                Ok(
                    json!({ "library": r.get::<_, String>(0)?, "import": r.get::<_, String>(1)?,
                           "name": r.get::<_, String>(2)? }),
                )
            })?
            .collect()
        })
        .unwrap_or_default();
    Ok(json!({
        "binaries": out,
        "import_names": import_names,
        "declaration_lines": declarations.as_deref().map_or(0, |d| d.lines().filter(|l| !l.trim().is_empty()).count()),
        "header_sets": headers,
    }))
}

/// `annotations` as text: by binary, by function.
pub fn annotations_text(v: &serde_json::Value) -> String {
    let mut out = String::new();
    let mut any = false;
    for b in v["binaries"].as_array().into_iter().flatten() {
        let fs = b["functions"].as_array().cloned().unwrap_or_default();
        let other = b["other"].as_array().cloned().unwrap_or_default();
        let structs = b["structs"].as_array().cloned().unwrap_or_default();
        let code = b["code"].as_array().cloned().unwrap_or_default();
        if fs.is_empty() && other.is_empty() && structs.is_empty() && code.is_empty() {
            continue;
        }
        any = true;
        out.push_str(&format!(
            "{} (binary {}): {} function{}\n",
            b["binary"].as_str().unwrap_or(""),
            b["binary_id"],
            fs.len(),
            if fs.len() == 1 { "" } else { "s" }
        ));
        for f in &fs {
            let sym = f["symbol"].as_str().unwrap_or("");
            let shown = f["demangled"].as_str().unwrap_or(sym);
            out.push_str(&format!(
                "\n  {} at {} (id {})\n",
                if shown.is_empty() { "?" } else { shown },
                f["address"].as_str().unwrap_or(""),
                f["function_id"]
            ));
            for n in f["notes"].as_array().into_iter().flatten() {
                let what = n["what"].as_str().unwrap_or("");
                let label = match what {
                    "comment function" => "comment".to_string(),
                    "comment line" => format!("comment at {}", n["at"].as_str().unwrap_or("")),
                    w => w.to_string(),
                };
                out.push_str(&format!(
                    "    {label}: {}\n",
                    n["value"].as_str().unwrap_or("").replace('\n', "\n      ")
                ));
            }
        }
        for o in &other {
            out.push_str(&format!(
                "\n  {}{}: {}\n",
                o["what"].as_str().unwrap_or(""),
                o["address"]
                    .as_str()
                    .map(|a| format!(" at {a}"))
                    .unwrap_or_else(|| " (the binary)".into()),
                o["value"].as_str().unwrap_or("")
            ));
        }
        if !code.is_empty() {
            out.push_str("\n  code and data, as said:\n");
            for c in &code {
                let a = c["address"].as_str().unwrap_or("");
                match c["kind"].as_str() {
                    Some("data") => out.push_str(&format!(
                        "    {a}..{}: data\n",
                        c["end"].as_str().unwrap_or("")
                    )),
                    _ => out.push_str(&format!("    {a}: a function starts here\n")),
                }
            }
        }
        if !structs.is_empty() {
            out.push_str("\n  structs named:\n");
            for s in &structs {
                out.push_str(&format!(
                    "    {} ({})\n",
                    s["name"].as_str().unwrap_or(""),
                    s["anchor"].as_str().unwrap_or("")
                ));
            }
        }
        out.push('\n');
    }
    let imports = v["import_names"].as_array().cloned().unwrap_or_default();
    if !imports.is_empty() {
        any = true;
        out.push_str("Imports named (in every binary importing them):\n");
        for i in &imports {
            out.push_str(&format!(
                "  {}!{}: {}\n",
                i["library"].as_str().unwrap_or(""),
                i["import"].as_str().unwrap_or(""),
                i["name"].as_str().unwrap_or("")
            ));
        }
        out.push('\n');
    }
    if !any {
        out.push_str("Nothing annotated yet.\n");
    }
    let d = v["declaration_lines"].as_u64().unwrap_or(0);
    let h = v["header_sets"].as_u64().unwrap_or(0);
    if d > 0 || h > 0 {
        out.push_str(&format!(
            "Declarations: {d} line{} (get_declarations); header directories: {h} (list_headers)\n",
            if d == 1 { "" } else { "s" }
        ));
    }
    out
}
