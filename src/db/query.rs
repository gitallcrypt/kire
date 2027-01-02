//! Reports on a project: listing, dependency trees, symbol lookups,
//! strings, functions and calls, removal and raw SQL.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt::Write as _;

use rusqlite::types::ValueRef;
use rusqlite::{Connection, OptionalExtension, Transaction, params};

use super::e;

/// An analysis run as `db info` shows it: at, kind, why, full because,
/// functions, changed, seconds, rsobjdump.
type LastRun = (
    String,
    String,
    String,
    Option<String>,
    i64,
    Option<i64>,
    f64,
    String,
);

pub struct BinRow {
    pub id: i64,
    pub name: String,
    pub path: String,
}

fn bin_row(r: &rusqlite::Row) -> rusqlite::Result<BinRow> {
    Ok(BinRow {
        id: r.get(0)?,
        name: r.get(1)?,
        path: r.get(2)?,
    })
}

/// Binaries matching a selector: an id, a file name (case-insensitive), a
/// full path, or the end of a path.
fn select(conn: &Connection, sel: &str) -> Result<Vec<BinRow>, String> {
    let q = |sql: &str, p: &dyn rusqlite::ToSql| -> Result<Vec<BinRow>, String> {
        let mut st = conn.prepare(sql).map_err(e)?;
        st.query_map([p], bin_row)
            .map_err(e)?
            .collect::<Result<_, _>>()
            .map_err(e)
    };
    if let Ok(id) = sel.parse::<i64>() {
        let v = q("SELECT id, name, path FROM binaries WHERE id = ?1", &id)?;
        if !v.is_empty() {
            return Ok(v);
        }
    }
    let v = q("SELECT id, name, path FROM binaries WHERE path = ?1", &sel)?;
    if !v.is_empty() {
        return Ok(v);
    }
    let v = q(
        "SELECT id, name, path FROM binaries WHERE name = ?1 COLLATE NOCASE ORDER BY id",
        &sel,
    )?;
    if !v.is_empty() {
        return Ok(v);
    }
    let norm = sel.replace('\\', "/");
    let all = q(
        "SELECT id, name, path FROM binaries WHERE ?1 = ?1 ORDER BY id",
        &1,
    )?;
    Ok(all
        .into_iter()
        .filter(|b| {
            let p = b.path.replace('\\', "/");
            p.ends_with(&format!("/{norm}")) || p.ends_with(&norm) && norm.contains('/')
        })
        .collect())
}

/// The binaries for some selectors (all of them for none).
pub(super) fn select_many(conn: &Connection, sels: &[String]) -> Result<Vec<BinRow>, String> {
    if sels.is_empty() {
        let mut st = conn
            .prepare("SELECT id, name, path FROM binaries ORDER BY id")
            .map_err(e)?;
        return st
            .query_map([], bin_row)
            .map_err(e)?
            .collect::<Result<_, _>>()
            .map_err(e);
    }
    let mut v = Vec::new();
    for s in sels {
        v.push(one(conn, s)?);
    }
    Ok(v)
}

/// Exactly one binary for a selector.
pub(super) fn one(conn: &Connection, sel: &str) -> Result<BinRow, String> {
    let mut v = select(conn, sel)?;
    match v.len() {
        0 => Err(format!(
            "no binary matching '{sel}' in the project (see `list`)"
        )),
        1 => Ok(v.remove(0)),
        _ => {
            let mut msg =
                format!("'{sel}' matches several binaries; use the id or more of the path:");
            for b in &v {
                let _ = write!(msg, "\n  {:>4}  {}", b.id, b.path);
            }
            Err(msg)
        }
    }
}

fn is_pattern(s: &str) -> bool {
    s.contains(['*', '?'])
}

/// A glob (`*`, `?`) as a LIKE pattern (with `\` as the escape character).
fn like(glob: &str) -> String {
    let mut out = String::new();
    for c in glob.chars() {
        match c {
            '*' => out.push('%'),
            '?' => out.push('_'),
            '%' | '_' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            c => out.push(c),
        }
    }
    out
}

fn hex(v: i64) -> String {
    format!("{:x}", v as u64)
}

/// Print rows as aligned columns (the last column is not padded).
fn table(out: &mut String, header: &[&str], rows: &[Vec<String>], right: &[usize]) {
    let n = header.len();
    let mut w: Vec<usize> = header.iter().map(|h| h.chars().count()).collect();
    for r in rows {
        for (i, c) in r.iter().enumerate().take(n) {
            w[i] = w[i].max(c.chars().count());
        }
    }
    let line = |out: &mut String, cells: &mut dyn Iterator<Item = &str>| {
        let mut s = String::new();
        for (i, c) in cells.enumerate() {
            if i > 0 {
                s.push_str("  ");
            }
            let pad = w[i].saturating_sub(c.chars().count());
            if i + 1 == n {
                s.push_str(c);
            } else if right.contains(&i) {
                s.push_str(&" ".repeat(pad));
                s.push_str(c);
            } else {
                s.push_str(c);
                s.push_str(&" ".repeat(pad));
            }
        }
        out.push_str(s.trim_end());
        out.push('\n');
    };
    line(out, &mut header.iter().copied());
    for r in rows {
        line(out, &mut r.iter().map(String::as_str));
    }
}

pub fn list(conn: &Connection, out: &mut String) -> Result<(), String> {
    let mut st = conn
        .prepare(
            "SELECT b.id, b.name, b.path, b.kind, b.format, b.arch, b.explicit,
               (SELECT COUNT(*) FROM dependencies d WHERE d.binary_id = b.id AND d.lookup <> 'api-set'),
               (SELECT COUNT(*) FROM dependencies d WHERE d.binary_id = b.id AND d.resolved_id IS NOT NULL),
               (SELECT COUNT(*) FROM imports i WHERE i.binary_id = b.id),
               (SELECT COUNT(*) FROM imports i WHERE i.binary_id = b.id AND i.resolved_symbol_id IS NOT NULL),
               (SELECT COUNT(*) FROM symbols s WHERE s.binary_id = b.id AND s.exported = 1),
               (SELECT COUNT(*) FROM strings s WHERE s.binary_id = b.id)
             FROM binaries b ORDER BY b.explicit DESC, b.id",
        )
        .map_err(e)?;
    let rows: Vec<Vec<String>> = st
        .query_map([], |r| {
            let explicit: i64 = r.get(6)?;
            Ok(vec![
                r.get::<_, i64>(0)?.to_string(),
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                format!("{}/{}", r.get::<_, i64>(8)?, r.get::<_, i64>(7)?),
                format!("{}/{}", r.get::<_, i64>(10)?, r.get::<_, i64>(9)?),
                r.get::<_, i64>(11)?.to_string(),
                r.get::<_, i64>(12)?.to_string(),
                format!(
                    "{}{}",
                    r.get::<_, String>(2)?,
                    if explicit == 0 { "  (dependency)" } else { "" }
                ),
            ])
        })
        .map_err(e)?
        .collect::<Result<_, _>>()
        .map_err(e)?;
    if rows.is_empty() {
        out.push_str("The project is empty.\n");
        return Ok(());
    }
    table(
        out,
        &[
            "ID", "KIND", "FORMAT", "ARCH", "DEPS", "IMPORTS", "EXPORTS", "STRINGS", "PATH",
        ],
        &rows,
        &[0, 4, 5, 6, 7],
    );
    Ok(())
}

pub fn info(conn: &Connection, sel: &str, out: &mut String) -> Result<(), String> {
    let b = one(conn, sel)?;
    type Row = (
        String,
        String,
        String,
        String,
        i64,
        String,
        i64,
        Option<i64>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        i64,
        String,
        String,
    );
    let r: Row = conn
        .query_row(
            "SELECT format, arch, kind, sha256, size, endian, entry, image_base, soname, interpreter, rpath, runpath,
                    build_id, pdb_path, explicit, added_at, name FROM binaries WHERE id = ?1",
            params![b.id],
            |r| {
                Ok((
                    r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?,
                    r.get(9)?, r.get(10)?, r.get(11)?, r.get(12)?, r.get(13)?, r.get(14)?, r.get(15)?, r.get(16)?,
                ))
            },
        )
        .map_err(e)?;
    let mut kv = |k: &str, v: String| {
        let _ = writeln!(out, "{:<12} {v}", format!("{k}:"));
    };
    kv("id", b.id.to_string());
    kv("name", r.16.clone());
    kv("path", b.path.clone());
    kv("kind", r.2.clone());
    kv("format", format!("{} ({}, {}-endian)", r.0, r.1, r.5));
    kv("size", r.4.to_string());
    kv("sha256", r.3.clone());
    kv("entry", format!("0x{}", hex(r.6)));
    if let Some(base) = r.7 {
        kv("image base", format!("0x{}", hex(base)));
    }
    for (k, v) in [
        ("soname", &r.8),
        ("interpreter", &r.9),
        ("rpath", &r.10),
        ("runpath", &r.11),
        ("build id", &r.12),
        ("pdb", &r.13),
    ] {
        if let Some(v) = v {
            kv(k, v.clone());
        }
    }
    let (debug_file, debug_note): (Option<String>, Option<String>) = conn
        .query_row(
            "SELECT debug_file, debug_note FROM binaries WHERE id = ?1",
            params![b.id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(e)?;
    if let Some(v) = debug_note.or(debug_file) {
        kv("debug file", v);
    }
    kv(
        "added",
        format!(
            "{} ({})",
            r.15,
            if r.14 != 0 {
                "by the user"
            } else {
                "as a dependency"
            }
        ),
    );

    // The whole-program analysis's last run.
    let last: Option<LastRun> = conn
        .query_row(
            "SELECT at, kind, why, full_because, functions, changed, seconds, rsobjdump
             FROM analysis_runs WHERE binary_id = ?1 ORDER BY id DESC LIMIT 1",
            params![b.id],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                ))
            },
        )
        .ok();
    if let Some((at, kind, why, full_because, functions, changed, seconds, by)) = last {
        let what = match changed {
            Some(n) => format!("an update of {n} of {functions} functions"),
            None => format!("{kind}, {functions} functions"),
        };
        let because = full_because
            .map(|f| format!("; full because {f}"))
            .unwrap_or_default();
        kv(
            "analysis",
            format!("{at}: {what} in {seconds:.2}s ({why}{because}; kire {by})"),
        );
    }
    let count = |sql: &str| -> Result<i64, String> {
        conn.query_row(sql, params![b.id], |r| r.get(0)).map_err(e)
    };
    let sections = count("SELECT COUNT(*) FROM sections WHERE binary_id = ?1")?;
    let symbols = count("SELECT COUNT(*) FROM symbols WHERE binary_id = ?1")?;
    let exports = count("SELECT COUNT(*) FROM symbols WHERE binary_id = ?1 AND exported = 1")?;
    let imports = count("SELECT COUNT(*) FROM imports WHERE binary_id = ?1")?;
    let resolved = count(
        "SELECT COUNT(*) FROM imports WHERE binary_id = ?1 AND resolved_symbol_id IS NOT NULL",
    )?;
    let strings = count("SELECT COUNT(*) FROM strings WHERE binary_id = ?1")?;
    let users = count("SELECT COUNT(DISTINCT binary_id) FROM dependencies WHERE resolved_id = ?1")?;
    out.push_str(&format!(
        "counts:      {sections} sections, {symbols} symbols ({exports} exported), {imports} imports ({resolved} resolved), {strings} strings\n"
    ));
    out.push_str(&format!("used by:     {users} binaries in the project\n"));
    let scanned = count("SELECT functions_scanned FROM binaries WHERE id = ?1")?;
    if scanned == 1 {
        let functions = count("SELECT COUNT(*) FROM functions WHERE binary_id = ?1")?;
        let calls = count("SELECT COUNT(*) FROM calls WHERE binary_id = ?1")?;
        out.push_str(&format!("functions:   {functions} ({calls} calls)\n"));
    } else {
        out.push_str("functions:   not analysed (add the file again to find them)\n");
    }

    // How it was built.
    let build = super::build_facts(conn, b.id)?;
    if !build.is_empty() {
        out.push_str("\nBuild (* = probable, inferred):\n");
        let w = build
            .iter()
            .filter_map(|f| f["what"].as_str())
            .map(str::len)
            .max()
            .unwrap_or(0);
        for f in &build {
            let _ = writeln!(
                out,
                "  {}{:w$}  {}  [{}]",
                if f["certain"].as_bool() == Some(true) {
                    " "
                } else {
                    "*"
                },
                f["what"].as_str().unwrap_or(""),
                f["value"].as_str().unwrap_or(""),
                f["source"].as_str().unwrap_or(""),
            );
        }
    }

    out.push_str("\nDependencies:\n");
    let deps = direct_deps(conn, b.id)?;
    if deps.is_empty() {
        out.push_str("  (none)\n");
    }
    for d in &deps {
        let _ = writeln!(out, "  {}", dep_label(d));
    }
    Ok(())
}

struct DepInfo {
    library: String,
    kind: String,
    lookup: String,
    resolved_id: Option<i64>,
    resolved: Option<String>,
}

fn direct_deps(conn: &Connection, id: i64) -> Result<Vec<DepInfo>, String> {
    let mut st = conn
        .prepare_cached(
            "SELECT d.library, d.kind, d.lookup, d.resolved_id, COALESCE(r.path, d.resolved_path)
             FROM dependencies d LEFT JOIN binaries r ON r.id = d.resolved_id
             WHERE d.binary_id = ?1 ORDER BY d.id",
        )
        .map_err(e)?;
    st.query_map(params![id], |r| {
        Ok(DepInfo {
            library: r.get(0)?,
            kind: r.get(1)?,
            lookup: r.get(2)?,
            resolved_id: r.get(3)?,
            resolved: r.get(4)?,
        })
    })
    .map_err(e)?
    .collect::<Result<_, _>>()
    .map_err(e)
}

fn dep_label(d: &DepInfo) -> String {
    let mut s = d.library.clone();
    match d.kind.as_str() {
        "needed" => {}
        "run-time" => s.push_str(" [loaded by name at run time]"),
        k => s.push_str(&format!(" [{k}]")),
    }
    match (&d.resolved_id, &d.resolved, d.lookup.as_str()) {
        (Some(_), Some(p), _) => s.push_str(&format!(" => {p}")),
        (None, Some(p), _) => s.push_str(&format!(" => {p} (not in project)")),
        (_, _, "api-set") => s.push_str(" (API set)"),
        (_, _, "not-searched") => s.push_str(" (not searched)"),
        _ => s.push_str(" => not found"),
    }
    s
}

pub fn deps(conn: &Connection, sel: &str, flat: bool, out: &mut String) -> Result<(), String> {
    let b = one(conn, sel)?;
    if flat {
        // Breadth-first: the order the loader would search them.
        let mut seen_bins = HashSet::from([b.id]);
        let mut seen_libs: HashSet<String> = HashSet::new();
        let mut queue = VecDeque::from([b.id]);
        while let Some(id) = queue.pop_front() {
            for d in direct_deps(conn, id)? {
                if let Some(t) = d.resolved_id {
                    if seen_bins.insert(t) {
                        queue.push_back(t);
                        let _ = writeln!(out, "{}", dep_label(&d));
                    }
                } else if seen_libs.insert(d.library.to_ascii_lowercase()) {
                    let _ = writeln!(out, "{}", dep_label(&d));
                }
            }
        }
        return Ok(());
    }
    let _ = writeln!(out, "{} ({})", b.name, b.path);
    let mut expanded = HashSet::from([b.id]);
    tree(conn, b.id, "", &mut expanded, out)
}

fn tree(
    conn: &Connection,
    id: i64,
    prefix: &str,
    expanded: &mut HashSet<i64>,
    out: &mut String,
) -> Result<(), String> {
    let deps = direct_deps(conn, id)?;
    for (i, d) in deps.iter().enumerate() {
        let last = i + 1 == deps.len();
        let mut label = dep_label(d);
        let recurse = match d.resolved_id {
            Some(t) if !expanded.insert(t) => {
                label.push_str(" (see above)");
                None
            }
            t => t,
        };
        let _ = writeln!(
            out,
            "{prefix}{}{label}",
            if last { "\\-- " } else { "+-- " }
        );
        if let Some(t) = recurse {
            let child = format!("{prefix}{}", if last { "    " } else { "|   " });
            tree(conn, t, &child, expanded, out)?;
        }
    }
    Ok(())
}

pub fn rdeps(conn: &Connection, lib: &str, out: &mut String) -> Result<(), String> {
    let targets = select(conn, lib)?;
    // Dependents by library name, for libraries that are not in the project.
    let mut st = conn
        .prepare(
            "SELECT DISTINCT b.id, b.name, b.path, d.library FROM dependencies d JOIN binaries b ON b.id = d.binary_id
             WHERE d.resolved_id IS NULL AND (d.library = ?1 COLLATE NOCASE OR d.library LIKE ?2 ESCAPE '\\')",
        )
        .map_err(e)?;
    let by_name: Vec<(BinRow, String)> = st
        .query_map(params![lib, format!("%/{}", like(lib))], |r| {
            Ok((bin_row(r)?, r.get(3)?))
        })
        .map_err(e)?
        .collect::<Result<_, _>>()
        .map_err(e)?;
    if targets.is_empty() && by_name.is_empty() {
        return Err(format!("nothing in the project is or needs '{lib}'"));
    }
    let mut users = conn.prepare("SELECT DISTINCT b.id, b.name, b.path FROM dependencies d JOIN binaries b ON b.id = d.binary_id WHERE d.resolved_id = ?1 ORDER BY b.id").map_err(e)?;
    for t in &targets {
        let _ = writeln!(out, "{} ({}) is needed by:", t.name, t.path);
        // Breadth-first up the dependency graph.
        let mut seen = HashSet::from([t.id]);
        let mut queue = VecDeque::from([(t.id, None::<String>)]);
        let mut any = false;
        while let Some((id, via)) = queue.pop_front() {
            let list: Vec<BinRow> = users
                .query_map(params![id], bin_row)
                .map_err(e)?
                .collect::<Result<_, _>>()
                .map_err(e)?;
            let via_name = conn
                .query_row(
                    "SELECT name FROM binaries WHERE id = ?1",
                    params![id],
                    |r| r.get::<_, String>(0),
                )
                .map_err(e)?;
            for u in list {
                if seen.insert(u.id) {
                    any = true;
                    match &via {
                        None => {
                            let _ = writeln!(out, "  {}  (direct)  {}", u.name, u.path);
                        }
                        Some(_) => {
                            let _ = writeln!(out, "  {}  (via {via_name})  {}", u.name, u.path);
                        }
                    }
                    queue.push_back((u.id, Some(via_name.clone())));
                }
            }
        }
        if !any {
            out.push_str("  (nothing in the project)\n");
        }
    }
    if !by_name.is_empty() {
        let _ = writeln!(out, "Needed (not linked to a binary in the project) by:");
        for (b, l) in by_name {
            let _ = writeln!(out, "  {}  needs {l}  {}", b.name, b.path);
        }
    }
    Ok(())
}

pub fn symbol(conn: &Connection, name: &str, out: &mut String) -> Result<(), String> {
    let (cond, arg) = if is_pattern(name) {
        (
            "(s.name LIKE ?1 ESCAPE '\\' OR s.demangled LIKE ?1 ESCAPE '\\')",
            like(name),
        )
    } else {
        ("(s.name = ?1 OR s.demangled = ?1)", name.to_string())
    };
    let mut st = conn
        .prepare(&format!(
            "SELECT b.name, s.name, s.demangled, s.version, s.address, s.kind, s.binding, s.exported, s.ordinal, s.forwarder,
                    (SELECT COUNT(*) FROM imports i WHERE i.resolved_symbol_id = s.id)
             FROM symbols s JOIN binaries b ON b.id = s.binary_id WHERE {cond}
             ORDER BY s.exported DESC, s.name, b.id LIMIT 5000"
        ))
        .map_err(e)?;
    let defs: Vec<Vec<String>> = st
        .query_map(params![arg], |r| {
            let mut sym: String = r.get(1)?;
            if let Some(v) = r.get::<_, Option<String>>(3)? {
                sym.push('@');
                sym.push_str(&v);
            }
            if let Some(d) = r.get::<_, Option<String>>(2)? {
                sym.push_str(&format!("  [{d}]"));
            }
            if let Some(f) = r.get::<_, Option<String>>(9)? {
                sym.push_str(&format!(" -> {f}"));
            }
            let mut kind: String = r.get(5)?;
            if let Some(o) = r.get::<_, Option<i64>>(8)? {
                kind.push_str(&format!(" #{o}"));
            }
            Ok(vec![
                r.get::<_, String>(0)?,
                hex(r.get(4)?),
                kind,
                r.get::<_, String>(6)?,
                if r.get::<_, i64>(7)? != 0 {
                    "yes".into()
                } else {
                    "no".into()
                },
                r.get::<_, i64>(10)?.to_string(),
                sym,
            ])
        })
        .map_err(e)?
        .collect::<Result<_, _>>()
        .map_err(e)?;

    let icond = if is_pattern(name) {
        "i.name LIKE ?1 ESCAPE '\\'"
    } else {
        "i.name = ?1"
    };
    let mut st = conn
        .prepare(&format!(
            "SELECT b.name, i.name, i.version, i.library, p.name, s.address
             FROM imports i JOIN binaries b ON b.id = i.binary_id
             LEFT JOIN binaries p ON p.id = i.resolved_binary_id LEFT JOIN symbols s ON s.id = i.resolved_symbol_id
             WHERE {icond} ORDER BY i.name, b.id LIMIT 5000"
        ))
        .map_err(e)?;
    let uses: Vec<Vec<String>> = st
        .query_map(params![arg], |r| {
            let mut sym: String = r.get(1)?;
            if let Some(v) = r.get::<_, Option<String>>(2)? {
                sym.push('@');
                sym.push_str(&v);
            }
            let provider = match r.get::<_, Option<String>>(4)? {
                Some(p) => format!("{p} @ {}", hex(r.get::<_, Option<i64>>(5)?.unwrap_or(0))),
                None => "UNRESOLVED".into(),
            };
            Ok(vec![
                r.get::<_, String>(0)?,
                r.get::<_, Option<String>>(3)?.unwrap_or_else(|| "-".into()),
                provider,
                sym,
            ])
        })
        .map_err(e)?
        .collect::<Result<_, _>>()
        .map_err(e)?;

    if defs.is_empty() && uses.is_empty() {
        return Err(format!("no symbol '{name}' in the project"));
    }
    if !defs.is_empty() {
        out.push_str("Defined in:\n");
        table(
            out,
            &[
                "BINARY", "ADDRESS", "KIND", "BINDING", "EXPORTED", "USERS", "SYMBOL",
            ],
            &defs,
            &[1, 5],
        );
    }
    if !uses.is_empty() {
        if !defs.is_empty() {
            out.push('\n');
        }
        out.push_str("Imported by:\n");
        table(
            out,
            &["BINARY", "FROM", "RESOLVED TO", "SYMBOL"],
            &uses,
            &[],
        );
    }
    Ok(())
}

pub fn imports(
    conn: &Connection,
    sel: &str,
    unresolved: bool,
    out: &mut String,
) -> Result<(), String> {
    let b = one(conn, sel)?;
    let filter = if unresolved {
        "AND i.resolved_symbol_id IS NULL"
    } else {
        ""
    };
    let mut st = conn
        .prepare(&format!(
            "SELECT i.library, i.name, i.version, i.weak, i.delay, p.name, s.name, s.address, s.forwarder
             FROM imports i LEFT JOIN binaries p ON p.id = i.resolved_binary_id LEFT JOIN symbols s ON s.id = i.resolved_symbol_id
             WHERE i.binary_id = ?1 {filter} ORDER BY i.id"
        ))
        .map_err(e)?;
    let rows: Vec<Vec<String>> = st
        .query_map(params![b.id], |r| {
            let mut sym: String = r.get(1)?;
            if let Some(v) = r.get::<_, Option<String>>(2)? {
                sym.push('@');
                sym.push_str(&v);
            }
            let mut flags = Vec::new();
            if r.get::<_, i64>(3)? != 0 {
                flags.push("weak");
            }
            if r.get::<_, i64>(4)? != 0 {
                flags.push("delay");
            }
            let provider = match r.get::<_, Option<String>>(5)? {
                Some(p) => {
                    let pname: String = r.get(6)?;
                    let mut s = format!("{p}!{pname}");
                    match r.get::<_, Option<String>>(8)? {
                        Some(f) => s.push_str(&format!(" (forwarded to {f})")),
                        None => s.push_str(&format!(" @ {}", hex(r.get(7)?))),
                    }
                    s
                }
                None => "UNRESOLVED".into(),
            };
            Ok(vec![
                r.get::<_, Option<String>>(0)?.unwrap_or_else(|| "-".into()),
                sym,
                flags.join(","),
                provider,
            ])
        })
        .map_err(e)?
        .collect::<Result<_, _>>()
        .map_err(e)?;
    let _ = writeln!(out, "{} ({}): {} imports", b.name, b.path, rows.len());
    if !rows.is_empty() {
        table(
            out,
            &["LIBRARY", "SYMBOL", "FLAGS", "PROVIDED BY"],
            &rows,
            &[],
        );
    }
    Ok(())
}

pub fn exports(conn: &Connection, sel: &str, out: &mut String) -> Result<(), String> {
    let b = one(conn, sel)?;
    let mut st = conn
        .prepare(
            "SELECT s.address, s.ordinal, s.kind, s.binding, s.name, s.version, s.demangled, s.forwarder,
                    (SELECT COUNT(*) FROM imports i WHERE i.resolved_symbol_id = s.id)
             FROM symbols s WHERE s.binary_id = ?1 AND s.exported = 1 ORDER BY s.address, s.name",
        )
        .map_err(e)?;
    let rows: Vec<Vec<String>> = st
        .query_map(params![b.id], |r| {
            let mut sym: String = r.get(4)?;
            if let Some(v) = r.get::<_, Option<String>>(5)? {
                sym.push('@');
                sym.push_str(&v);
            }
            if let Some(d) = r.get::<_, Option<String>>(6)? {
                sym.push_str(&format!("  [{d}]"));
            }
            if let Some(f) = r.get::<_, Option<String>>(7)? {
                sym.push_str(&format!(" -> {f}"));
            }
            Ok(vec![
                hex(r.get(0)?),
                r.get::<_, Option<i64>>(1)?
                    .map(|o| o.to_string())
                    .unwrap_or_default(),
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, i64>(8)?.to_string(),
                sym,
            ])
        })
        .map_err(e)?
        .collect::<Result<_, _>>()
        .map_err(e)?;
    let _ = writeln!(out, "{} ({}): {} exports", b.name, b.path, rows.len());
    if !rows.is_empty() {
        table(
            out,
            &["ADDRESS", "ORDINAL", "KIND", "BINDING", "USERS", "SYMBOL"],
            &rows,
            &[0, 1, 4],
        );
    }
    Ok(())
}

pub fn unresolved(conn: &Connection, sel: Option<&str>, out: &mut String) -> Result<(), String> {
    let ids: Vec<i64> = match sel {
        Some(s) => vec![one(conn, s)?.id],
        None => {
            let mut st = conn
                .prepare("SELECT id FROM binaries ORDER BY id")
                .map_err(e)?;
            st.query_map([], |r| r.get(0))
                .map_err(e)?
                .collect::<Result<_, _>>()
                .map_err(e)?
        }
    };
    let mut missing_libs = 0;
    let mut missing_syms = 0;
    let mut api_set_imports = 0;
    let mut weak_total = 0;
    for id in ids {
        let (name, path, format): (String, String, String) = conn
            .query_row(
                "SELECT name, path, format FROM binaries WHERE id = ?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .map_err(e)?;
        let deps: Vec<DepInfo> = direct_deps(conn, id)?
            .into_iter()
            .filter(|d| d.resolved_id.is_none() && d.lookup != "api-set")
            .collect();
        let mut st = conn
            .prepare_cached(
                "SELECT i.library, i.name, i.version, i.weak FROM imports i
                 WHERE i.binary_id = ?1 AND i.resolved_symbol_id IS NULL ORDER BY i.library, i.name",
            )
            .map_err(e)?;
        let mut imps: Vec<(Option<String>, String, Option<String>, bool)> = st
            .query_map(params![id], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get::<_, i64>(3)? != 0))
            })
            .map_err(e)?
            .collect::<Result<_, _>>()
            .map_err(e)?;
        // Imports from API sets can't be resolved to a file; count them only.
        if format.starts_with("pe") {
            let before = imps.len();
            imps.retain(|i| !i.0.as_deref().is_some_and(super::resolve::is_api_set));
            api_set_imports += before - imps.len();
        }
        // Weak undefined symbols nobody defines are normal (e.g.
        // __gmon_start__); only list them for a single binary.
        if sel.is_none() {
            weak_total += imps.iter().filter(|i| i.3).count();
            imps.retain(|i| !i.3);
        }
        if deps.is_empty() && imps.is_empty() {
            continue;
        }
        let _ = writeln!(out, "{name} ({path}):");
        for d in &deps {
            missing_libs += 1;
            let _ = writeln!(out, "  library  {}", dep_label(d));
        }
        // Group imports from libraries that aren't linked under one line.
        let unlinked: HashSet<String> = deps
            .iter()
            .map(|d| d.library.to_ascii_lowercase())
            .collect();
        let mut grouped: HashMap<String, usize> = HashMap::new();
        for (lib, sym, ver, weak) in &imps {
            missing_syms += 1;
            if let Some(l) = lib
                .as_deref()
                .filter(|l| unlinked.contains(&l.to_ascii_lowercase()))
            {
                *grouped.entry(l.to_string()).or_default() += 1;
                continue;
            }
            let mut s = sym.clone();
            if let Some(v) = ver {
                s.push('@');
                s.push_str(v);
            }
            if let Some(l) = lib {
                s.push_str(&format!("  (from {l})"));
            }
            if *weak {
                s.push_str("  [weak]");
            }
            let _ = writeln!(out, "  symbol   {s}");
        }
        let mut g: Vec<_> = grouped.into_iter().collect();
        g.sort();
        for (lib, n) in g {
            let _ = writeln!(out, "  symbols  {n} from {lib} (library not in project)");
        }
    }
    if missing_libs == 0 && missing_syms == 0 {
        out.push_str("Everything is resolved.\n");
        if weak_total > 0 {
            let _ = writeln!(
                out,
                "({weak_total} weak imports have no definition; that is allowed)"
            );
        }
    } else {
        let mut s =
            format!("\n{missing_libs} missing libraries, {missing_syms} unresolved imports");
        if weak_total > 0 {
            s.push_str(&format!(
                " (and {weak_total} undefined weak imports, not listed)"
            ));
        }
        let _ = writeln!(out, "{s}");
    }
    if api_set_imports > 0 {
        let _ = writeln!(
            out,
            "(not listed: {api_set_imports} imports from API sets, which Windows resolves at load time)"
        );
    }
    Ok(())
}

pub fn strings(
    conn: &Connection,
    pattern: &str,
    sel: Option<&str>,
    out: &mut String,
) -> Result<(), String> {
    let pat = if is_pattern(pattern) {
        like(pattern)
    } else {
        format!("%{}%", like(pattern))
    };
    let bin = sel.map(|s| one(conn, s)).transpose()?;
    let mut st = conn
        .prepare(
            "SELECT b.name, s.address, s.file_offset, s.encoding, s.origin, s.text, s.xrefs
             FROM strings s JOIN binaries b ON b.id = s.binary_id
             WHERE s.text LIKE ?1 ESCAPE '\\' AND (?2 IS NULL OR s.binary_id = ?2)
             ORDER BY b.id, s.file_offset, s.address",
        )
        .map_err(e)?;
    let mut n = 0;
    let rows = st
        .query_map(params![pat, bin.as_ref().map(|b| b.id)], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Option<i64>>(1)?,
                r.get::<_, Option<i64>>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
            ))
        })
        .map_err(e)?;
    for row in rows {
        let (name, addr, off, enc, origin, text, xrefs) = row.map_err(e)?;
        n += 1;
        let addr = addr.map(hex).unwrap_or_else(|| "-".into());
        let off = off.map(hex).unwrap_or_else(|| "-".into());
        let _ = writeln!(
            out,
            "{name}  {addr:>16} {off:>8}  {enc:<7} {origin:<24} {}",
            crate::strings::quote(&text)
        );
        if !xrefs.is_empty() {
            let what = if origin == "built by code" {
                "written by"
            } else {
                "used by"
            };
            let _ = writeln!(out, "    {what}: {xrefs}");
        }
    }
    let _ = writeln!(out, "{n} strings");
    // (A binary's name given as the text: what was meant, likely.)
    if n == 0 && sel.is_none() && one(conn, pattern).is_ok() {
        let _ = writeln!(
            out,
            "(the text looked for is `{pattern}`; for that binary's strings: `strings --binary {pattern} '*'`)"
        );
    }
    Ok(())
}

fn functions_scanned(conn: &Connection, b: &BinRow, out: &mut String) -> Result<bool, String> {
    let scanned: i64 = conn
        .query_row(
            "SELECT functions_scanned FROM binaries WHERE id = ?1",
            params![b.id],
            |r| r.get(0),
        )
        .map_err(e)?;
    let format: String = conn
        .query_row(
            "SELECT format FROM binaries WHERE id = ?1",
            params![b.id],
            |r| r.get(0),
        )
        .unwrap_or_default();
    if scanned == 0 && format == "msdos" {
        let _ = writeln!(
            out,
            "{} ({}): a DOS program, kept as a file without code: its 16-bit code isn't read (`file` shows its parts, `unpack` takes out an archive after it).",
            b.name, b.path
        );
    } else if scanned == 0 {
        let _ = writeln!(
            out,
            "{} ({}): its functions are not in the project. Add the file again (`add {}`) to find them.",
            b.name, b.path, b.path
        );
    }
    Ok(scanned == 1)
}

pub fn functions(
    conn: &Connection,
    sel: &str,
    pattern: Option<&str>,
    out: &mut String,
) -> Result<(), String> {
    let b = one(conn, sel)?;
    if !functions_scanned(conn, &b, out)? {
        return Ok(());
    }
    let pat = match pattern {
        None | Some("") => "%".to_string(),
        Some(p) if is_pattern(p) => like(p),
        Some(p) => format!("%{}%", like(p)),
    };
    let label = super::funcs::label("f");
    let mut st = conn
        .prepare(&format!(
            "SELECT f.address, f.size, f.size_known, f.section, f.sources, f.calls, f.callers,
                    {label}, f.demangled, f.import_library, f.import_name, f.exported,
                    f.source_file, f.source_line,
                    (SELECT {wl} FROM functions w WHERE w.id = f.piece_of)
             FROM functions f WHERE f.binary_id = ?1
               AND ({label} LIKE ?2 ESCAPE '\\' OR f.demangled LIKE ?2 ESCAPE '\\'
                    OR printf('%x', f.address) LIKE ?2 ESCAPE '\\')
             ORDER BY f.section, f.address",
            wl = super::funcs::label("w")
        ))
        .map_err(e)?;
    let rows: Vec<Vec<String>> = st
        .query_map(params![b.id, pat], |r| {
            let size: i64 = r.get(1)?;
            let mut name: String = r.get(7)?;
            if let Some(d) = r.get::<_, Option<String>>(8)? {
                name.push_str(&format!("  [{d}]"));
            }
            if let Some(i) = r.get::<_, Option<String>>(10)? {
                match r.get::<_, Option<String>>(9)? {
                    Some(l) => name.push_str(&format!(" -> {l}!{i}")),
                    None => name.push_str(&format!(" -> {i}")),
                }
            }
            if r.get::<_, i64>(11)? == 1 {
                name.push_str("  (exported)");
            }
            if let Some(w) = r.get::<_, Option<String>>(14)? {
                name.push_str(&format!("  (piece of {w})"));
            }
            if let (Some(file), Some(line)) = (
                r.get::<_, Option<String>>(12)?,
                r.get::<_, Option<i64>>(13)?,
            ) {
                let file = file.rsplit(['/', '\\']).next().unwrap_or(&file).to_string();
                name.push_str(&format!("  at {file}:{line}"));
            }
            Ok(vec![
                hex(r.get(0)?),
                if r.get::<_, i64>(2)? != 0 {
                    hex(size)
                } else {
                    format!("~{}", hex(size))
                },
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, i64>(5)?.to_string(),
                r.get::<_, i64>(6)?.to_string(),
                name,
            ])
        })
        .map_err(e)?
        .collect::<Result<_, _>>()
        .map_err(e)?;
    let _ = writeln!(out, "{} ({}): {} functions", b.name, b.path, rows.len());
    if !rows.is_empty() {
        table(
            out,
            &[
                "ADDRESS", "SIZE", "SECTION", "FOUND BY", "CALLS", "CALLERS", "FUNCTION",
            ],
            &rows,
            &[0, 1, 4, 5],
        );
        out.push_str("(~: estimated size, up to the next function)\n");
    }
    Ok(())
}

pub fn calls(
    conn: &Connection,
    sel: &str,
    func: &str,
    depth: Option<i32>,
    out: &mut String,
) -> Result<(), String> {
    use super::funcs;
    let b = one(conn, sel)?;
    if !functions_scanned(conn, &b, out)? {
        return Ok(());
    }
    let found = funcs::find(conn, b.id, func).map_err(e)?;
    let f = match found.len() {
        0 => {
            return Err(format!(
                "no function '{func}' in {} (see `functions {}`)",
                b.name, b.name
            ));
        }
        1 => &found[0],
        _ => {
            let mut msg = format!("'{func}' matches several functions; use the address:");
            for f in &found {
                let _ = write!(msg, "\n  {}  {}", hex(f.address), f.label);
            }
            return Err(msg);
        }
    };
    if let Some(d) = depth {
        let lim = super::callgraph::Limits {
            up: d.max(0),
            down: d.max(0),
            max_nodes: 1000,
        };
        let g = super::callgraph::call_graph(conn, f.id, &lim)?;
        out.push_str(&super::callgraph::as_text(&g));
        return Ok(());
    }
    let _ = writeln!(out, "{} in {} at {}", f.label, b.name, hex(f.address));
    let callees = funcs::callees(conn, f.id, i64::MAX).map_err(e)?;
    let _ = writeln!(out, "\nCalls ({}):", callees.len());
    if callees.is_empty() {
        out.push_str("  (none)\n");
    }
    for c in &callees {
        let mut what = match (&c.local, &c.import, c.target) {
            (Some(l), _, _) => l.label.clone(),
            (None, Some(i), _) => i.clone(),
            (None, None, Some(t)) => format!("{} (not a known function)", hex(t)),
            (None, None, None) => "?".into(),
        };
        if let Some(i) = &c.import {
            if c.local.is_some() {
                let _ = write!(what, " -> {i}");
            }
            match (&c.remote, &c.provider) {
                (Some(r), _) => {
                    let _ = write!(what, " => {}!{} @ {}", r.binary, r.label, hex(r.address));
                }
                (None, Some((_, p))) => {
                    let _ = write!(what, " => {p}");
                }
                (None, None) => what.push_str(" => not resolved"),
            }
        }
        if c.tail {
            what.push_str("  (tail call)");
        }
        let _ = writeln!(out, "  {:>16}  {what}", hex(c.site));
    }
    let callers = funcs::callers(conn, f.id, i64::MAX).map_err(e)?;
    let _ = writeln!(out, "\nCalled by ({}):", callers.len());
    if callers.is_empty() {
        out.push_str("  (no calls found)\n");
    }
    for c in &callers {
        let mut who = format!("{} @ {}", c.function.label, hex(c.function.address));
        if c.function.binary_id != b.id {
            who = format!("{}!{who}", c.function.binary);
        }
        if let Some(v) = &c.via {
            let _ = write!(who, "  (imports {v})");
        }
        if c.tail {
            who.push_str("  (tail call)");
        }
        let _ = writeln!(out, "  {:>16}  {who}", hex(c.site));
    }
    let vcalls = funcs::vcallees(conn, f.id, i64::MAX).map_err(e)?;
    if !vcalls.is_empty() {
        let _ = writeln!(out, "\nVirtual / interface calls ({}):", vcalls.len());
        for v in &vcalls {
            let via = v
                .via_label()
                .map(|l| format!("  (via {l})"))
                .unwrap_or_default();
            let _ = writeln!(
                out,
                "  {:>16}  {} @ {}{via}",
                hex(v.site),
                v.function.label,
                hex(v.function.address)
            );
        }
    }
    let vcallers = funcs::vcallers(conn, f.id, i64::MAX).map_err(e)?;
    if !vcallers.is_empty() {
        let _ = writeln!(out, "\nCalled virtually by ({}):", vcallers.len());
        for v in &vcallers {
            let via = v
                .via_label()
                .map(|l| format!("  (via {l})"))
                .unwrap_or_default();
            let _ = writeln!(
                out,
                "  {:>16}  {} @ {}{via}",
                hex(v.site),
                v.function.label,
                hex(v.function.address)
            );
        }
    }
    // Addresses taken: callbacks passed on, tables of functions.
    let taken = funcs::refs_from(conn, f.id, i64::MAX).map_err(e)?;
    if !taken.is_empty() {
        let _ = writeln!(out, "\nTakes the address of ({}):", taken.len());
        for (g, site) in &taken {
            let _ = writeln!(
                out,
                "  {:>16}  {} @ {}",
                hex(*site),
                g.label,
                hex(g.address)
            );
        }
    }
    let refs = funcs::refs_to(conn, f.id, i64::MAX).map_err(e)?;
    if !refs.is_empty() {
        let _ = writeln!(out, "\nIts address is taken by ({}):", refs.len());
        for (from, site) in &refs {
            let who = match from {
                Some(g) => format!("{} @ {}", g.label, hex(g.address)),
                None => "stored in data".to_string(),
            };
            let _ = writeln!(out, "  {:>16}  {who}", hex(*site));
        }
    }
    Ok(())
}

/// Remove a binary, then any binary that was only pulled in as a dependency
/// and is no longer needed by anything.
pub fn remove(tx: &Transaction, sel: &str, out: &mut String) -> Result<(), String> {
    let b = one(tx, sel)?;
    tx.execute("DELETE FROM binaries WHERE id = ?1", params![b.id])
        .map_err(e)?;
    let _ = writeln!(out, "- {}", b.path);
    loop {
        let orphan: Option<BinRow> = tx
            .query_row(
                "SELECT id, name, path FROM binaries b WHERE explicit = 0
                 AND NOT EXISTS (SELECT 1 FROM dependencies d WHERE d.resolved_id = b.id AND d.binary_id <> b.id)
                 AND NOT EXISTS (SELECT 1 FROM dependencies d WHERE d.resolved_path = b.path AND d.binary_id <> b.id)
                 LIMIT 1",
                [],
                bin_row,
            )
            .optional()
            .map_err(e)?;
        let Some(o) = orphan else { break };
        tx.execute("DELETE FROM binaries WHERE id = ?1", params![o.id])
            .map_err(e)?;
        let _ = writeln!(out, "- {}  (no longer needed)", o.path);
    }
    Ok(())
}

/// Run one read-only SQL statement; print a header and tab-separated rows.
pub fn sql(conn: &Connection, query: &str, out: &mut String) -> Result<(), String> {
    let mut st = conn.prepare(query).map_err(e)?;
    let cols: Vec<String> = st.column_names().iter().map(|s| s.to_string()).collect();
    if !cols.is_empty() {
        out.push_str(&cols.join("\t"));
        out.push('\n');
    }
    let mut rows = st.query([]).map_err(e)?;
    while let Some(r) = rows.next().map_err(e)? {
        let mut cells = Vec::with_capacity(cols.len());
        for i in 0..cols.len() {
            cells.push(match r.get_ref(i).map_err(e)? {
                ValueRef::Null => "NULL".to_string(),
                ValueRef::Integer(v) => v.to_string(),
                ValueRef::Real(v) => v.to_string(),
                ValueRef::Text(t) => String::from_utf8_lossy(t).replace(['\t', '\n'], " "),
                ValueRef::Blob(b) => b.iter().map(|x| format!("{x:02x}")).collect(),
            });
        }
        out.push_str(&cells.join("\t"));
        out.push('\n');
    }
    Ok(())
}

fn types_scanned(conn: &Connection, b: &BinRow, out: &mut String) -> Result<bool, String> {
    let scanned: i64 = conn
        .query_row(
            "SELECT types_scanned FROM binaries WHERE id = ?1",
            params![b.id],
            |r| r.get(0),
        )
        .map_err(e)?;
    if scanned == 0 {
        let _ = writeln!(
            out,
            "{} ({}): its types are not in the project. Add the file again (`add {}`) to find them.",
            b.name, b.path, b.path
        );
    }
    Ok(scanned == 1)
}

pub fn types(
    conn: &Connection,
    sel: &str,
    pattern: Option<&str>,
    all: bool,
    out: &mut String,
) -> Result<(), String> {
    let b = one(conn, sel)?;
    if !types_scanned(conn, &b, out)? {
        return Ok(());
    }
    let pat = match pattern {
        None | Some("") => "%".to_string(),
        Some(p) if is_pattern(p) => like(p),
        Some(p) => format!("%{}%", like(p)),
    };
    let mut st = conn
        .prepare(
            "SELECT kind, name, size, sources, members, vtables, source_file, source_line, header
             FROM types WHERE binary_id = ?1 AND name LIKE ?2 ESCAPE '\\'
               AND (?3 OR system = 0 OR ?2 <> '%')
             ORDER BY name, kind",
        )
        .map_err(e)?;
    let rows: Vec<Vec<String>> = st
        .query_map(params![b.id, pat, all], |r| {
            let file: Option<String> = r.get(6)?;
            let line: Option<i64> = r.get(7)?;
            Ok(vec![
                r.get::<_, String>(0)?,
                r.get::<_, Option<i64>>(2)?
                    .map(|s| s.to_string())
                    .unwrap_or_default(),
                r.get::<_, i64>(4)?.to_string(),
                r.get::<_, i64>(5)?.to_string(),
                r.get::<_, String>(3)?,
                match (file, line) {
                    (Some(f), Some(l)) => {
                        format!("{}:{l}", f.rsplit(['/', '\\']).next().unwrap_or(&f))
                    }
                    _ => String::new(),
                },
                r.get::<_, String>(8)?
                    .split_once(' ')
                    .map(|x| x.1.to_string())
                    .unwrap_or_default(),
            ])
        })
        .map_err(e)?
        .collect::<Result<_, _>>()
        .map_err(e)?;
    let _ = writeln!(out, "{} ({}): {} types", b.name, b.path, rows.len());
    if !rows.is_empty() {
        table(
            out,
            &[
                "KIND", "SIZE", "MEMBERS", "VTABLES", "FOUND BY", "SOURCE", "TYPE",
            ],
            &rows,
            &[1, 2, 3],
        );
    }
    if !all && pattern.is_none_or(str::is_empty) {
        let hidden: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM types WHERE binary_id = ?1 AND system = 1",
                params![b.id],
                |r| r.get(0),
            )
            .map_err(e)?;
        if hidden > 0 {
            let _ = writeln!(
                out,
                "({hidden} types of the standard library and runtime not shown; --all shows them)"
            );
        }
    }
    Ok(())
}

/// A stored type, back as a `TypeDef`.
pub fn load_type(conn: &Connection, id: i64) -> Result<crate::types::TypeDef, String> {
    use crate::types::{Kind, Member, MemberKind, TypeDef, VTable, parse_flags};
    let (kind, name, size, file, line, underlying): (
        String,
        String,
        Option<i64>,
        Option<String>,
        Option<i64>,
        Option<String>,
    ) = conn
        .query_row(
            "SELECT kind, name, size, source_file, source_line, underlying FROM types WHERE id = ?1",
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )
        .map_err(e)?;
    let sources: String = conn
        .query_row(
            "SELECT sources FROM types WHERE id = ?1",
            params![id],
            |r| r.get(0),
        )
        .map_err(e)?;
    let mut t = TypeDef::new(Kind::from_name(&kind), name, 0);
    for s in sources.split(',') {
        t.sources |= match s {
            "dwarf" => crate::types::FROM_DWARF,
            "pdb" => crate::types::FROM_PDB,
            "rtti" => crate::types::FROM_RTTI,
            _ => 0,
        };
    }
    t.size = size.map(|s| s as u64);
    t.file = file;
    t.line = line.map(|l| l as u32);
    t.underlying = underlying;
    let mut st = conn
        .prepare(
            "SELECT kind, name, type, offset, size, bit_offset, bit_size, value, flags, slot
             FROM type_members WHERE type_id = ?1 ORDER BY idx",
        )
        .map_err(e)?;
    let members = st
        .query_map(params![id], |r| {
            let mut m = Member::new(
                MemberKind::from_name(&r.get::<_, String>(0)?),
                r.get(1)?,
                r.get(2)?,
            );
            m.offset = r.get::<_, Option<i64>>(3)?.map(|v| v as u64);
            m.size = r.get::<_, Option<i64>>(4)?.map(|v| v as u64);
            if let (Some(o), Some(n)) = (r.get::<_, Option<i64>>(5)?, r.get::<_, Option<i64>>(6)?) {
                m.bits = Some((o as u32, n as u32));
            }
            m.value = r.get(7)?;
            m.flags = parse_flags(&r.get::<_, String>(8)?);
            m.slot = r.get::<_, Option<i64>>(9)?.map(|v| v as u32);
            Ok(m)
        })
        .map_err(e)?;
    for m in members {
        t.members.push(m.map_err(e)?);
    }
    let mut st = conn
        .prepare("SELECT id, address, object_offset FROM vtables WHERE type_id = ?1 ORDER BY object_offset, address")
        .map_err(e)?;
    let vts: Vec<(i64, i64, i64)> = st
        .query_map(params![id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .map_err(e)?
        .collect::<Result<_, _>>()
        .map_err(e)?;
    for (vid, addr, off) in vts {
        let mut st = conn
            .prepare("SELECT address FROM vtable_slots WHERE vtable_id = ?1 ORDER BY slot")
            .map_err(e)?;
        let slots: Vec<u64> = st
            .query_map(params![vid], |r| r.get::<_, i64>(0).map(|v| v as u64))
            .map_err(e)?
            .collect::<Result<_, _>>()
            .map_err(e)?;
        t.vtables.push(VTable {
            address: addr as u64,
            object_offset: off,
            slots,
        });
    }
    Ok(t)
}

/// Is there a type called `name` in the binary?
pub fn type_exists(conn: &Connection, binary: i64, name: &str) -> bool {
    conn.query_row(
        "SELECT 1 FROM types WHERE binary_id = ?1 AND name = ?2 LIMIT 1",
        params![binary, name],
        |_| Ok(()),
    )
    .is_ok()
}

pub fn type_detail(
    conn: &Connection,
    sel: &str,
    name: &str,
    cpp: bool,
    out: &mut String,
) -> Result<(), String> {
    let b = one(conn, sel)?;
    if !types_scanned(conn, &b, out)? {
        return Ok(());
    }
    let mut st = conn
        .prepare(
            "SELECT id FROM types WHERE binary_id = ?1 AND (name = ?2 OR name = ?2 COLLATE NOCASE)
             ORDER BY name = ?2 DESC, members DESC",
        )
        .map_err(e)?;
    let ids: Vec<i64> = st
        .query_map(params![b.id, name], |r| r.get(0))
        .map_err(e)?
        .collect::<Result<_, _>>()
        .map_err(e)?;
    let Some(&id) = ids.first() else {
        return Err(format!(
            "no type '{name}' in {} (see `types {}`)",
            b.name, b.name
        ));
    };
    let t = load_type(conn, id)?;
    let label = super::funcs::label("f");
    let mut st = conn
        .prepare(&format!(
            "SELECT COALESCE(f.demangled, {label}) FROM functions f WHERE f.binary_id = ?1 AND f.address = ?2 LIMIT 1"
        ))
        .map_err(e)?;
    let mut name_of =
        |a: u64| -> Option<String> { st.query_row(params![b.id, a as i64], |r| r.get(0)).ok() };
    let mut names = std::collections::HashMap::new();
    for vt in &t.vtables {
        for &a in &vt.slots {
            if let Some(n) = name_of(a) {
                names.insert(a, n);
            }
        }
    }
    let _ = writeln!(out, "{} ({})", b.name, b.path);
    out.push('\n');
    if cpp {
        let is_type = |n: &str| type_exists(conn, b.id, n);
        crate::types::cpp::render(&t, &is_type, &|a| names.get(&a).cloned(), out);
    } else {
        crate::types::render(&t, &|a| format!("{a:x}"), &|a| names.get(&a).cloned(), out);
    }
    // Classes deriving from it, in all binaries.
    let mut st = conn
        .prepare(
            "SELECT DISTINCT b.name, t.name FROM type_members m JOIN types t ON t.id = m.type_id
             JOIN binaries b ON b.id = t.binary_id
             WHERE m.name = ?1 AND m.kind IN ('base', 'virtual base') ORDER BY t.name, b.name",
        )
        .map_err(e)?;
    let derived: Vec<(String, String)> = st
        .query_map(params![t.name], |r| Ok((r.get(0)?, r.get(1)?)))
        .map_err(e)?
        .collect::<Result<_, _>>()
        .map_err(e)?;
    if !derived.is_empty() {
        out.push_str("\nDerived:\n");
        for (bin, n) in derived {
            let _ = writeln!(out, "  {n}  ({bin})");
        }
    }
    if !crate::switches::on("KIRE_TYPE_USERS_OFF")
        && let Ok(v) = super::decls::type_users(conn, b.id, id)
    {
        out.push_str(&super::decls::type_users_text(&v));
    }
    Ok(())
}

/// What a binary does (behaviour tags), and what it was built with.
pub fn capabilities(conn: &Connection, sel: &str, out: &mut String) -> Result<(), String> {
    use std::fmt::Write as _;
    let b = one(conn, sel)?;
    let _ = writeln!(out, "{} ({})", b.name, b.path);
    let lang: Option<String> = conn
        .query_row("SELECT lang FROM binaries WHERE id = ?1", [b.id], |r| {
            r.get(0)
        })
        .map_err(e)?;
    if let Some(v) = lang.and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok()) {
        let langs: Vec<&str> = v["languages"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|x| x.as_str())
            .collect();
        let facts: Vec<String> = v["facts"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|f| {
                format!(
                    "{} {}",
                    f[0].as_str().unwrap_or(""),
                    f[1].as_str().unwrap_or("")
                )
            })
            .collect();
        let _ = writeln!(
            out,
            "Built with: {}{}",
            langs.join(", "),
            if facts.is_empty() {
                String::new()
            } else {
                format!(" ({})", facts.join(", "))
            }
        );
    }
    let deps: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM built_with WHERE binary_id = ?1",
            [b.id],
            |r| r.get(0),
        )
        .map_err(e)?;
    if deps > 0 {
        let _ = writeln!(
            out,
            "Libraries built in: {deps} (see `sql \"SELECT * FROM built_with WHERE binary_id = {}\"`)",
            b.id
        );
    }
    let mut st = conn
        .prepare(
            "SELECT t.tag, SUM(t.direct = 1), SUM(t.direct = 2), COUNT(*),
                    group_concat(CASE WHEN t.direct >= 1 THEN t.apis END, ',')
             FROM function_tags t JOIN functions f ON f.id = t.function_id
             WHERE f.binary_id = ?1 GROUP BY t.tag ORDER BY SUM(t.direct = 1) DESC, COUNT(*) DESC",
        )
        .map_err(e)?;
    let rows: Vec<(String, i64, i64, i64, Option<String>)> = st
        .query_map([b.id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })
        .map_err(e)?
        .collect::<Result<_, _>>()
        .map_err(e)?;
    if rows.is_empty() {
        let _ = writeln!(out, "No behaviour found from the APIs it calls.");
        return Ok(());
    }
    let _ = writeln!(
        out,
        "{:<18} {:>8} {:>8} {:>8}  APIS",
        "DOES", "CALLERS", "APIS", "REACH"
    );
    for (tag, calls, apis_here, all, apis) in rows {
        let mut list: Vec<&str> = Vec::new();
        for a in apis.as_deref().unwrap_or("").split(',') {
            if !a.is_empty() && !list.contains(&a) && list.len() < 8 {
                list.push(a);
            }
        }
        let _ = writeln!(
            out,
            "{tag:<18} {calls:>8} {apis_here:>8} {all:>8}  {}",
            list.join(", ")
        );
    }
    let _ = writeln!(
        out,
        "(CALLERS: functions calling such APIs; APIS: functions that are such an API; REACH: all functions reaching one)"
    );
    Ok(())
}
