//! Running the analysis again after changes to what the decompiler is told
//! (prototypes, variables, declarations).
//!
//! Each change is recorded in `analysis_pending`. Unless the analysis is
//! held (for a batch of changes: `meta.analysis_hold`), the recorded
//! changes are then worked through: for each binary, only the functions a
//! change concerns and what they lead to are worked out again
//! (`decompile::analysis::reanalyze`); the whole analysis runs when that
//! isn't possible. The viewer does it in the background; the command line
//! and the MCP server at once.

use crate::hmap::{HashMap, HashSet};
use std::collections::BTreeSet;
use std::sync::Mutex;

use rusqlite::{Connection, OptionalExtension, params};

use crate::decompile::ctypes::{self, TypeEnv};

fn e(err: rusqlite::Error) -> String {
    err.to_string()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A function's prototype given or changed: it and its callers.
    Prototype,
    /// A variable named or typed: the function.
    Variable,
    /// The declarations changed: the functions their changes concern.
    Declarations,
}

impl Kind {
    fn as_str(self) -> &'static str {
        match self {
            Kind::Prototype => "prototype",
            Kind::Variable => "variable",
            Kind::Declarations => "declarations",
        }
    }
}

/// Record a change (`binary` None: every binary).
pub fn record(
    conn: &Connection,
    binary: Option<i64>,
    address: Option<u64>,
    kind: Kind,
    old: Option<&str>,
) -> Result<(), String> {
    // A batch of declarations changes: what matters is the text before the
    // first.
    if kind == Kind::Declarations {
        let have: Option<i64> = conn
            .query_row(
                "SELECT id FROM analysis_pending WHERE kind = 'declarations' LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(e)?;
        if have.is_some() {
            return Ok(());
        }
    }
    conn.execute(
        "INSERT INTO analysis_pending(binary_id, address, kind, old, added) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![binary, address.map(|a| a as i64), kind.as_str(), old, super::now()],
    )
    .map_err(e)?;
    Ok(())
}

/// Record a change to a function of every binary with this SHA-256 (what
/// people give the decompiler is keyed by it).
pub fn record_sha(conn: &Connection, sha: &str, address: u64, kind: Kind) -> Result<(), String> {
    let ids: Vec<i64> = {
        let mut st = conn
            .prepare("SELECT id FROM binaries WHERE sha256 = ?1")
            .map_err(e)?;
        let rows = st.query_map([sha], |r| r.get(0)).map_err(e)?;
        rows.collect::<rusqlite::Result<_>>().map_err(e)?
    };
    for id in ids {
        record(conn, Some(id), Some(address), kind, None)?;
    }
    Ok(())
}

/// Is the analysis held (changes wait until it is resumed)?
pub fn held(conn: &Connection) -> bool {
    conn.query_row(
        "SELECT value FROM meta WHERE key = 'analysis_hold'",
        [],
        |r| r.get::<_, String>(0),
    )
    .optional()
    .ok()
    .flatten()
    .is_some_and(|v| v == "1")
}

/// Hold the analysis, or not.
pub fn set_held(conn: &Connection, hold: bool) -> Result<(), String> {
    if hold {
        conn.execute(
            "INSERT INTO meta(key, value) VALUES ('analysis_hold', '1') ON CONFLICT(key) DO UPDATE SET value = '1'",
            [],
        )
        .map_err(e)?;
    } else {
        conn.execute("DELETE FROM meta WHERE key = 'analysis_hold'", [])
            .map_err(e)?;
    }
    Ok(())
}

/// The changes waiting: (count, binaries they concern; None: all).
pub fn waiting(conn: &Connection) -> Result<(usize, Option<BTreeSet<i64>>), String> {
    let mut st = conn
        .prepare("SELECT binary_id FROM analysis_pending")
        .map_err(e)?;
    let rows = st
        .query_map([], |r| r.get::<_, Option<i64>>(0))
        .map_err(e)?;
    let mut n = 0;
    let mut ids = Some(BTreeSet::new());
    for r in rows {
        n += 1;
        match r.map_err(e)? {
            Some(id) => {
                if let Some(s) = ids.as_mut() {
                    s.insert(id);
                }
            }
            None => ids = None,
        }
    }
    Ok((n, ids))
}

/// What a run did for one binary.
pub struct Ran {
    pub binary: String,
    pub outcome: super::analysis::Outcome,
}

/// A recorded change: id, binary, address, kind, old declarations.
type Row = (i64, Option<i64>, Option<i64>, String, Option<String>);

/// Work through the recorded changes now. Returns what ran.
pub fn run(conn: &mut Connection, mut progress: impl FnMut(i64)) -> Result<Vec<Ran>, String> {
    let rows: Vec<Row> = {
        let mut st = conn
            .prepare("SELECT id, binary_id, address, kind, old FROM analysis_pending ORDER BY id")
            .map_err(e)?;
        let rows = st
            .query_map([], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })
            .map_err(e)?;
        rows.collect::<rusqlite::Result<_>>().map_err(e)?
    };
    let Some(last) = rows.iter().map(|r| r.0).max() else {
        return Ok(Vec::new());
    };
    // Per binary: the functions to start from (None: everything).
    let mut todo: HashMap<i64, Option<BTreeSet<u64>>> = HashMap::default();
    let all = super::decls::analysed_binaries(conn)?;
    let mut old_declarations: Option<String> = None;
    // (Per binary, the kinds of change and how many: the run's reason.)
    let mut kinds: HashMap<i64, std::collections::BTreeMap<&str, usize>> = HashMap::default();
    for (_, binary, address, kind, old) in &rows {
        let ids: Vec<i64> = match binary {
            Some(b) => vec![*b],
            None => all.clone(),
        };
        for id in ids {
            *kinds
                .entry(id)
                .or_default()
                .entry(kind.as_str())
                .or_default() += 1;
            let entry = todo.entry(id).or_insert_with(|| Some(BTreeSet::new()));
            match kind.as_str() {
                "full" => *entry = None,
                "declarations" => {
                    if old_declarations.is_none() {
                        old_declarations = Some(old.clone().unwrap_or_default());
                    }
                }
                "prototype" => {
                    if let (Some(set), Some(a)) = (entry.as_mut(), address) {
                        set.insert(*a as u64);
                        // Its callers: their calls to it are different.
                        set.extend(callers(conn, id, *a as u64)?);
                    }
                }
                _ => {
                    if let (Some(set), Some(a)) = (entry.as_mut(), address) {
                        set.insert(*a as u64);
                    }
                }
            }
        }
    }
    // Declarations changed: the functions their changes concern.
    if let Some(old) = &old_declarations {
        for &id in &all {
            if let Some(Some(set)) = todo.get_mut(&id) {
                match declaration_changes(conn, id, old)? {
                    Some(fs) => set.extend(fs),
                    None => {
                        todo.insert(id, None);
                    }
                }
            }
        }
    }
    let mut ran = Vec::new();
    let mut ids: Vec<i64> = todo.keys().copied().collect();
    ids.sort_unstable();
    for id in ids {
        let start = todo.remove(&id).flatten();
        if start.as_ref().is_some_and(|s| s.is_empty()) {
            continue;
        }
        let name: Option<String> = conn
            .query_row(
                "SELECT name FROM binaries WHERE id = ?1 AND functions_scanned = 1",
                [id],
                |r| r.get(0),
            )
            .optional()
            .map_err(e)?;
        let Some(name) = name else { continue };
        progress(id);
        let list: Option<Vec<u64>> = start.map(|s| s.into_iter().collect());
        let why = match kinds.get(&id) {
            Some(k) if !k.is_empty() => format!(
                "changes: {}",
                k.iter()
                    .map(|(kind, n)| format!("{n} {kind}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            _ => "changes".to_string(),
        };
        match super::analysis::analyze_stored(conn, id, list.as_deref(), &why) {
            Ok(outcome) => ran.push(Ran {
                binary: name,
                outcome,
            }),
            // A binary no longer on disk keeps its analysis.
            Err(err) => ran.push(Ran {
                binary: name,
                outcome: super::analysis::Outcome {
                    full_because: Some(format!("not run: {err}")),
                    ..Default::default()
                },
            }),
        }
    }
    conn.execute("DELETE FROM analysis_pending WHERE id <= ?1", [last])
        .map_err(e)?;
    Ok(ran)
}

/// The functions that call a function (in its binary).
fn callers(conn: &Connection, binary: i64, address: u64) -> Result<Vec<u64>, String> {
    let mut st = conn
        .prepare(
            "SELECT DISTINCT cf.address FROM calls c
             JOIN functions f ON f.id = c.callee_id
             JOIN functions cf ON cf.id = c.caller_id
             WHERE f.binary_id = ?1 AND f.address = ?2",
        )
        .map_err(e)?;
    let rows = st
        .query_map(params![binary, address as i64], |r| r.get::<_, i64>(0))
        .map_err(e)?;
    rows.map(|r| r.map(|a| a as u64))
        .collect::<rusqlite::Result<_>>()
        .map_err(e)
}

/// The names declarations `old` and the current ones declare differently.
fn changed_names(old: &TypeEnv, new: &TypeEnv) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    fn diff<V: PartialEq>(
        a: &HashMap<String, V>,
        b: &HashMap<String, V>,
        out: &mut BTreeSet<String>,
    ) {
        for (k, v) in a {
            if b.get(k) != Some(v) {
                out.insert(k.clone());
            }
        }
        for k in b.keys() {
            if !a.contains_key(k) {
                out.insert(k.clone());
            }
        }
    }
    diff(&old.records, &new.records, &mut out);
    diff(&old.typedefs, &new.typedefs, &mut out);
    diff(&old.funcs, &new.funcs, &mut out);
    diff(&old.enums, &new.enums, &mut out);
    // `struct node`: functions mention `node`.
    out.into_iter()
        .map(|n| {
            n.strip_prefix("struct ")
                .or_else(|| n.strip_prefix("union "))
                .or_else(|| n.strip_prefix("enum "))
                .unwrap_or(&n)
                .to_string()
        })
        .filter(|n| !n.contains("<anonymous"))
        .collect()
}

/// The functions of a binary that a change of declarations (from `old`
/// to the current ones) concerns: those whose stored analysis, prototype
/// or variables mention a name declared differently, those with a
/// prototype by such a name, and their callers. None: too many to be worth
/// it (the whole analysis runs).
fn declaration_changes(
    conn: &Connection,
    binary: i64,
    old: &str,
) -> Result<Option<Vec<u64>>, String> {
    let abi = super::decls::abi_of(conn, binary)?;
    let base = super::decls::debug_env(conn, binary)?;
    let (now, _) = super::decls::declarations(conn)?;
    let (old_env, _) = ctypes::parse_header(old, abi, &base);
    let (new_env, _) = ctypes::parse_header(&now, abi, &base);
    let names = changed_names(&old_env, &new_env);
    if names.is_empty() {
        return Ok(Some(Vec::new()));
    }
    let word = |text: &str| -> bool {
        names.iter().any(|n| {
            text.match_indices(n.as_str()).any(|(i, _)| {
                let before = text[..i].chars().next_back();
                let after = text[i + n.len()..].chars().next();
                let ident =
                    |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
                !ident(before) && !ident(after)
            })
        })
    };
    let mut out: HashSet<u64> = HashSet::default();
    let mut total = 0usize;
    {
        let mut st = conn
            .prepare(&format!(
                "SELECT f.address, f.analysis, {} FROM functions f WHERE f.binary_id = ?1",
                super::funcs::label("f")
            ))
            .map_err(e)?;
        let rows = st
            .query_map([binary], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })
            .map_err(e)?;
        for row in rows {
            let (a, analysis, label) = row.map_err(e)?;
            total += 1;
            let named =
                names.contains(&label) || names.contains(crate::decompile::qualified_name(&label));
            if named || analysis.as_deref().is_some_and(word) {
                out.insert(a as u64);
                if named {
                    out.extend(callers(conn, binary, a as u64)?);
                }
            }
        }
    }
    // Callers of imports declared differently.
    {
        let mut st = conn
            .prepare("SELECT DISTINCT cf.address, c.import_name FROM calls c JOIN functions cf ON cf.id = c.caller_id WHERE c.binary_id = ?1 AND c.import_name IS NOT NULL")
            .map_err(e)?;
        let rows = st
            .query_map([binary], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
            })
            .map_err(e)?;
        for row in rows {
            let (a, imp) = row.map_err(e)?;
            if names.contains(&imp) {
                out.insert(a as u64);
            }
        }
    }
    // Prototypes and variables given in terms of them.
    let sha = super::notes::sha_of(conn, binary)?;
    for sql in [
        "SELECT address, decl FROM user_prototypes WHERE binary_sha256 = ?1",
        "SELECT address, COALESCE(type, '') FROM user_variables WHERE binary_sha256 = ?1",
    ] {
        let mut st = conn.prepare(sql).map_err(e)?;
        let rows = st
            .query_map([&sha], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
            })
            .map_err(e)?;
        for row in rows {
            let (a, text) = row.map_err(e)?;
            if word(&text) {
                out.insert(a as u64);
            }
        }
    }
    if out.len() > total / 4 + 50 {
        return Ok(None);
    }
    Ok(Some(out.into_iter().collect()))
}

/// What a run did, as text.
pub fn report(ran: &[Ran], out: &mut String) {
    for r in ran {
        let o = &r.outcome;
        match (o.incremental, &o.full_because) {
            (Some(n), _) => out.push_str(&format!(
                "{}: analysis updated ({n} of {} functions worked out again, {:.2}s)\n",
                r.binary, o.functions, o.seconds
            )),
            (None, Some(why)) if why.starts_with("not run") => {
                out.push_str(&format!("{}: analysis {why}\n", r.binary))
            }
            (None, why) => out.push_str(&format!(
                "{}: analysis run again ({} functions, {:.2}s{})\n",
                r.binary,
                o.functions,
                o.seconds,
                why.as_ref()
                    .map(|w| format!("; all of it: {w}"))
                    .unwrap_or_default()
            )),
        }
    }
}

/// After a change (command line, MCP): run the analysis again now, unless
/// it is held.
pub fn after_change(conn: &mut Connection, out: &mut String) -> Result<(), String> {
    if held(conn) {
        let (n, _) = waiting(conn)?;
        out.push_str(&format!(
            "The analysis is held: {n} change{} waiting (`db analyze --resume` runs them).\n",
            if n == 1 { "" } else { "s" }
        ));
        return Ok(());
    }
    let ran = run(conn, |_| {})?;
    report(&ran, out);
    Ok(())
}

// ---------------------------------------------------------------------------
// In the background (the viewer)
// ---------------------------------------------------------------------------

/// The binary being analysed in the background, if any; and whether a run
/// is going on.
static STATE: Mutex<(Option<i64>, bool)> = Mutex::new((None, false));

/// Work through the recorded changes in the background, unless the
/// analysis is held or a run is going on already (which then goes on with
/// them).
pub fn run_later(project: std::path::PathBuf) {
    {
        let Ok(mut s) = STATE.lock() else { return };
        if s.1 {
            return;
        }
        s.1 = true;
    }
    crate::util::spawn(move || {
        if let Ok(mut conn) = super::open(&project, false) {
            let more =
                |conn: &Connection| !held(conn) && waiting(conn).map(|w| w.0).unwrap_or(0) > 0;
            loop {
                while more(&conn) {
                    let r = run(&mut conn, |id| {
                        if let Ok(mut s) = STATE.lock() {
                            s.0 = Some(id);
                        }
                    });
                    if r.is_err() {
                        break;
                    }
                }
                if let Ok(mut s) = STATE.lock() {
                    s.0 = None;
                }
                // A change recorded just as the last run ended.
                std::thread::sleep(std::time::Duration::from_millis(300));
                if !more(&conn) {
                    break;
                }
            }
        }
        if let Ok(mut s) = STATE.lock() {
            *s = (None, false);
        }
    });
}

/// The binary the background run is analysing now.
pub fn running() -> Option<i64> {
    STATE.lock().ok().and_then(|s| s.0)
}

/// Is the analysis of a binary going to change (running, or changes
/// waiting and not held)?
pub fn reanalyzing(conn: &Connection, binary: i64) -> bool {
    if running() == Some(binary) {
        return true;
    }
    if held(conn) {
        return false;
    }
    match waiting(conn) {
        Ok((0, _)) => false,
        Ok((_, None)) => true,
        Ok((_, Some(ids))) => ids.contains(&binary),
        Err(_) => false,
    }
}
