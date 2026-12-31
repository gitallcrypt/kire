//! What the user says about a binary's code: a function starts here, these
//! bytes are data (`db define`, MCP `define_code`, the API's
//! `binary/ID/code`). Kept by the binary's bytes (`user_code`), so adding
//! it again keeps it; the binary's functions are looked for again with it
//! (`functions::find_with`).

use std::collections::HashMap;
use std::path::Path;

use rusqlite::{Connection, OptionalExtension, params};

use crate::functions::CodeHints;

fn e(err: impl std::fmt::Display) -> String {
    err.to_string()
}

/// One thing the user said: a function start, or a range of data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mark {
    Function,
    Data { end: u64 },
}

/// Everything the users said about the project's binaries, by sha256.
pub(crate) fn code_hints(conn: &Connection) -> Result<HashMap<String, CodeHints>, String> {
    let mut out: HashMap<String, CodeHints> = HashMap::new();
    let mut st = conn
        .prepare("SELECT binary_sha256, address, kind, end_address FROM user_code ORDER BY address")
        .map_err(e)?;
    let rows = st
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)? as u64,
                r.get::<_, String>(2)?,
                r.get::<_, Option<i64>>(3)?.map(|x| x as u64),
            ))
        })
        .map_err(e)?;
    for (sha, a, kind, end) in rows.flatten() {
        let h = out.entry(sha).or_default();
        match (kind.as_str(), end) {
            ("data", Some(end)) => h.data.push((a, end)),
            _ => h.functions.push(a),
        }
    }
    Ok(out)
}

/// What was said about one binary (by its sha256).
fn hints_for(conn: &Connection, sha: &str) -> Result<CodeHints, String> {
    Ok(code_hints(conn)?.remove(sha).unwrap_or_default())
}

/// The ranges said to be data in one binary (by its sha256): shown as
/// data in its disassembly.
pub(crate) fn data_ranges(conn: &Connection, sha: &str) -> Result<Vec<(u64, u64)>, String> {
    Ok(hints_for(conn, sha)?.data)
}

/// The marks of a binary (or of all binaries): (binary id, binary name,
/// address, mark).
pub(crate) fn marks(
    conn: &Connection,
    binary: Option<i64>,
) -> Result<Vec<(i64, String, u64, Mark)>, String> {
    let mut st = conn
        .prepare(
            "SELECT b.id, b.name, u.address, u.kind, u.end_address
             FROM user_code u JOIN binaries b ON b.sha256 = u.binary_sha256
             WHERE ?1 IS NULL OR b.id = ?1
             ORDER BY b.name COLLATE NOCASE, u.address",
        )
        .map_err(e)?;
    let rows = st
        .query_map(params![binary], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)? as u64,
                r.get::<_, String>(3)?,
                r.get::<_, Option<i64>>(4)?.map(|x| x as u64),
            ))
        })
        .map_err(e)?;
    Ok(rows
        .flatten()
        .map(|(id, name, a, kind, end)| {
            let m = match (kind.as_str(), end) {
                ("data", Some(end)) => Mark::Data { end },
                _ => Mark::Function,
            };
            (id, name, a, m)
        })
        .collect())
}

/// Say (or, with `remove`, take back) that a function starts at `address`
/// or that `address..end` is data, then look for the binary's functions
/// again. What changed, as text.
pub(crate) fn define(
    conn: &mut Connection,
    binary_id: i64,
    address: u64,
    mark: Option<Mark>,
    out: &mut String,
) -> Result<(), String> {
    let (path, sha, name): (String, String, String) = conn
        .query_row(
            "SELECT path, sha256, name FROM binaries WHERE id = ?1",
            [binary_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(e)?
        .ok_or_else(|| format!("no binary {binary_id} in the project"))?;
    // The address checked against the binary's sections: code for a
    // function, inside one section for data.
    if let Some(m) = &mark {
        super::funcs::with_binary(&path, &sha, |obj, _, _| {
            let sec = obj
                .sections
                .iter()
                .find(|s| s.alloc && address >= s.vma && address < s.vma + s.size);
            match (m, sec) {
                (_, None) => Err(format!("{address:x} isn't in a section of {name}")),
                (Mark::Function, Some(s)) if !s.code => Err(format!(
                    "{address:x} is in {}, which isn't code: a function can't start there",
                    s.name
                )),
                (Mark::Data { end }, Some(s)) if *end <= address || *end > s.vma + s.size => {
                    Err(format!(
                        "the data must end after {address:x} and within {} ({:x}..{:x})",
                        s.name,
                        s.vma,
                        s.vma + s.size
                    ))
                }
                _ => Ok(()),
            }
        })?;
    }
    let before = functions_in(conn, binary_id, address, mark_end(&mark, address))?;
    match &mark {
        None => {
            let n = conn
                .execute(
                    "DELETE FROM user_code WHERE binary_sha256 = ?1 AND address = ?2",
                    params![sha, address as i64],
                )
                .map_err(e)?;
            if n == 0 {
                return Err(format!(
                    "nothing was said about {address:x} in {name} (`db define {name}` lists what was)"
                ));
            }
        }
        Some(m) => {
            let (kind, end) = match m {
                Mark::Function => ("function", None),
                Mark::Data { end } => ("data", Some(*end as i64)),
            };
            conn.execute(
                "INSERT INTO user_code(binary_sha256, address, kind, end_address, updated)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(binary_sha256, address) DO UPDATE SET kind = ?3, end_address = ?4, updated = ?5",
                params![sha, address as i64, kind, end, super::now()],
            )
            .map_err(e)?;
        }
    }
    let total = refresh(conn, binary_id)?;
    let after = functions_in(conn, binary_id, address, mark_end(&mark, address))?;
    match &mark {
        Some(Mark::Function) => {
            let had = before.iter().any(|&(a, _)| a == address);
            out.push_str(&format!(
                "{name}: a function starts at {address:x}{}; its functions looked for again ({total} now)\n",
                if had { " (it was one already: kept as given)" } else { "" }
            ));
        }
        Some(Mark::Data { end }) => {
            out.push_str(&format!(
                "{name}: {address:x}..{end:x} is data; its functions looked for again ({total} now)\n"
            ));
            let gone: Vec<String> = before
                .iter()
                .filter(|b| !after.contains(b))
                .map(|(a, _)| format!("{a:x}"))
                .collect();
            if !gone.is_empty() {
                out.push_str(&format!(
                    "no longer functions there: {}\n",
                    gone.join(", ")
                ));
            }
        }
        None => out.push_str(&format!(
            "{name}: what was said about {address:x} taken back; its functions looked for again ({total} now)\n"
        )),
    }
    super::pending::after_change(conn, out)
}

fn mark_end(mark: &Option<Mark>, address: u64) -> u64 {
    match mark {
        Some(Mark::Data { end }) => *end,
        _ => address + 1,
    }
}

/// The functions that start in `a..end` (address, id).
fn functions_in(
    conn: &Connection,
    binary_id: i64,
    a: u64,
    end: u64,
) -> Result<Vec<(u64, i64)>, String> {
    let mut st = conn
        .prepare(
            "SELECT address, id FROM functions WHERE binary_id = ?1 AND address >= ?2 AND address < ?3 ORDER BY address",
        )
        .map_err(e)?;
    let rows = st
        .query_map(params![binary_id, a as i64, end as i64], |r| {
            Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)?))
        })
        .map_err(e)?;
    Ok(rows.flatten().collect())
}

/// Look for a binary's functions again, with what the user said about its
/// code (from its file, or the copy the project keeps). How many it has.
fn refresh(conn: &mut Connection, binary_id: i64) -> Result<usize, String> {
    let (path, sha, name): (String, String, String) = conn
        .query_row(
            "SELECT path, sha256, name FROM binaries WHERE id = ?1",
            [binary_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .map_err(e)?;
    let hints = hints_for(conn, &sha)?;
    let declarations = super::decls::declarations(conn)
        .map(|d| d.0)
        .unwrap_or_default();
    // (No downloads: a debug file found before is where it was.)
    let search = crate::debuginfo::Search {
        disabled: false,
        file: None,
        dirs: Vec::new(),
        sysroot: None,
        symbol_path: None,
        offline: true,
    };
    let const_sets = super::consts::sets(conn)?;
    let facts = super::funcs::with_binary(&path, &sha, |obj, _, _| {
        let lookup = crate::debuginfo::locate(obj, Path::new(&path), &search);
        Ok(super::extract::extract(
            obj,
            &path,
            &name,
            &super::extract::ExtractOpts {
                strings: None,
                scan_strings: false,
                code_strings: false,
                functions: true,
                types: true,
                analysis: Some(&declarations),
                debug: &lookup,
                hints: &hints,
                consts: &const_sets,
            },
        ))
    })?;
    let n = facts.functions.as_ref().map_or(0, |f| f.list.len());
    let tx = conn.transaction().map_err(e)?;
    // The kept code of the functions found again as they were (the same
    // start, size and analysis) stays: kept by address, put back under
    // their new ids; that of the functions calling one that is new,
    // changed or gone is dropped, and that of the functions using a
    // recovered struct that changed.
    let saved = kept_by_address(&tx, binary_id)?;
    let before = shapes(&tx, binary_id)?;
    let old_structs: Option<String> = tx
        .query_row(
            "SELECT data FROM recovered_structs WHERE binary_id = ?1",
            [binary_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(e)?;
    super::replace_functions(&tx, binary_id, &facts)?;
    let after = shapes(&tx, binary_id)?;
    let now: std::collections::HashMap<&(u64, u64, Option<String>), i64> =
        after.iter().map(|(id, k)| (k, *id)).collect();
    let before: std::collections::HashSet<(u64, u64, Option<String>)> =
        before.into_iter().map(|(_, k)| k).collect();
    {
        let mut st = tx
            .prepare_cached(
                "INSERT OR REPLACE INTO code_cache(function_id, kind, stamp, body) VALUES (?1, ?2, ?3, ?4)",
            )
            .map_err(e)?;
        for (key, kind, stamp, body) in &saved {
            if let Some(id) = now.get(key) {
                st.execute(params![id, kind, stamp, body]).map_err(e)?;
            }
        }
    }
    // Starts that are new, changed or gone: what calls them shows them
    // otherwise.
    let mut moved: std::collections::HashSet<u64> = before
        .iter()
        .filter(|k| !now.contains_key(k))
        .map(|k| k.0)
        .collect();
    moved.extend(
        after
            .iter()
            .filter(|(_, k)| !before.contains(k))
            .map(|(_, k)| k.0),
    );
    {
        let mut st = tx
            .prepare_cached(
                "DELETE FROM code_cache WHERE function_id IN (
                    SELECT caller_id FROM calls WHERE binary_id = ?1 AND target = ?2
                    UNION SELECT r.from_id FROM refs r JOIN functions f ON f.id = r.function_id
                          WHERE f.binary_id = ?1 AND f.address = ?2)",
            )
            .map_err(e)?;
        for a in moved {
            st.execute(params![binary_id, a as i64]).map_err(e)?;
        }
    }
    let new_structs: Option<String> = tx
        .query_row(
            "SELECT data FROM recovered_structs WHERE binary_id = ?1",
            [binary_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(e)?;
    if let Some(new) = new_structs.filter(|n| Some(n) != old_structs.as_ref()) {
        super::kept::recovered_changed(&tx, binary_id, old_structs.as_deref(), &new)?;
    }
    tx.commit().map_err(e)?;
    Ok(n)
}

/// A function's start, size and analysis: what its kept code is kept by
/// when the binary's functions are looked for again.
type Shape = (u64, u64, Option<String>);

/// A binary's functions: (id, shape).
fn shapes(conn: &Connection, binary_id: i64) -> Result<Vec<(i64, Shape)>, String> {
    let mut st = conn
        .prepare("SELECT id, address, size, analysis FROM functions WHERE binary_id = ?1")
        .map_err(e)?;
    st.query_map([binary_id], |r| {
        Ok((
            r.get(0)?,
            (
                r.get::<_, i64>(1)? as u64,
                r.get::<_, i64>(2)? as u64,
                r.get(3)?,
            ),
        ))
    })
    .map_err(e)?
    .collect::<Result<_, _>>()
    .map_err(e)
}

type KeptCodeRow = (Shape, String, String, String);

/// A binary's kept code by its functions' shape: (shape, kind, stamp,
/// body).
fn kept_by_address(conn: &Connection, binary_id: i64) -> Result<Vec<KeptCodeRow>, String> {
    let mut st = conn
        .prepare(
            "SELECT f.address, f.size, f.analysis, c.kind, c.stamp, c.body FROM code_cache c
             JOIN functions f ON f.id = c.function_id WHERE f.binary_id = ?1",
        )
        .map_err(e)?;
    st.query_map([binary_id], |r| {
        Ok((
            (
                r.get::<_, i64>(0)? as u64,
                r.get::<_, i64>(1)? as u64,
                r.get(2)?,
            ),
            r.get(3)?,
            r.get(4)?,
            r.get(5)?,
        ))
    })
    .map_err(e)?
    .collect::<Result<_, _>>()
    .map_err(e)
}

/// `db PROJECT define BINARY [ADDRESS] [--data END | --remove]`: without an
/// address, what was said about the binary's code.
pub fn cli(
    conn: &mut Connection,
    binary: &str,
    address: Option<&str>,
    data_end: Option<&str>,
    remove: bool,
    out: &mut String,
) -> Result<(), String> {
    let b = super::query::one(conn, binary)?;
    let Some(address) = address else {
        let m = marks(conn, Some(b.id))?;
        if m.is_empty() {
            out.push_str(&format!(
                "Nothing is said about the code of {} in the project.\n",
                b.name
            ));
        }
        for (_, _, a, mark) in m {
            match mark {
                Mark::Function => out.push_str(&format!("{a:x}: a function starts here\n")),
                Mark::Data { end } => out.push_str(&format!("{a:x}..{end:x}: data\n")),
            }
        }
        return Ok(());
    };
    let address = parse_hex(address)?;
    let mark = if remove {
        None
    } else if let Some(end) = data_end {
        Some(Mark::Data {
            end: parse_hex(end)?,
        })
    } else {
        Some(Mark::Function)
    };
    define(conn, b.id, address, mark, out)
}

pub(crate) fn parse_hex(s: &str) -> Result<u64, String> {
    let t = s.trim();
    let t = t
        .strip_prefix("0x")
        .or_else(|| t.strip_prefix("0X"))
        .unwrap_or(t);
    u64::from_str_radix(t, 16).map_err(|_| format!("'{s}' isn't a hexadecimal address"))
}
