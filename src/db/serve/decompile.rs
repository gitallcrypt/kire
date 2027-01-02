//! Decompilation sessions, compilable unit generation, call graphs, and comparison endpoints.

use std::path::Path;

use rusqlite::Connection;
use serde_json::{Map, Value, json};

use super::analysis::{exceptions_json, function_ids};
use super::browse::{disasm, function, function_qualified_name, protos_with, section_names};
use super::{ApiResult, Params, SOURCE_DIRS, db_err, one, open};

/// `binary_names` for C that compiles (change 503): a function only a
/// signature set that comes with Kire names (`_invalid_parameter_noinfo`,
/// `strlen`, `_InterlockedAdd`) by its address there, `sub_...`, so a unit
/// that defines it doesn't define a function the compiler's headers
/// declare otherwise or an intrinsic (cl: "redefinition; different basic
/// types", "intrinsic function, cannot be defined"). Its name stays
/// everywhere else. `KIRE_LIBRARY_NAMES_IN_C` keeps them.
pub(crate) fn compilable_names(
    conn: &Connection,
    binary_id: i64,
    names: &std::collections::HashMap<u64, String>,
) -> std::collections::HashMap<u64, String> {
    let mut out = names.clone();
    if crate::switches::on("KIRE_LIBRARY_NAMES_IN_C") {
        return out;
    }
    let sql = format!(
        "SELECT f.address FROM functions f WHERE f.binary_id = ?1 AND f.name IS NULL AND f.matched_name IS NOT NULL
           AND f.matched_from IS NULL AND {} IS NULL",
        crate::db::notes::user_name_sql("f")
    );
    if let Ok(mut st) = conn.prepare(&sql)
        && let Ok(rows) = st.query_map([binary_id], |r| r.get::<_, i64>(0))
    {
        for a in rows.flatten() {
            let a = a as u64;
            if out.contains_key(&a) {
                out.insert(a, format!("sub_{a:x}"));
            }
        }
    }
    out
}


/// For `compilable_names`' renamed functions: what their own names give a
/// context that knows them only by address (`Ctx::keep_base_abi_proto`).
pub(crate) fn renamed_protos(
    ctx: &crate::decompile::Ctx,
    names: &std::collections::HashMap<u64, String>,
    cnames: &std::collections::HashMap<u64, String>,
) {
    for (a, n) in names {
        if cnames.get(a).is_some_and(|c| c != n) {
            ctx.keep_base_abi_proto(*a, n);
        }
    }
}

/// The sized names (functions and data with their sizes, for an address
/// inside one: `(char*)&f + 16`) for C that compiles: without the
/// functions `compilable_names` renames (change 512: library code a set
/// names had come back by this way, `&FindHandler<struct __FrameHandler3>
/// + 1304`, `@_EH4_GlobalUnwind2@8`: c504's 52 C library functions not
/// compiling); such an address is written from the image's start, or the
/// constant read there, instead. `KIRE_INSIDE_NAMES_AS_GIVEN`.
pub(crate) fn compilable_sized(
    names: &std::collections::HashMap<u64, String>,
    sized: &[(u64, u64, String)],
) -> Vec<(u64, u64, String)> {
    if crate::switches::on("KIRE_INSIDE_NAMES_AS_GIVEN") {
        return sized.to_vec();
    }
    // (One `compilable_names` renamed is as a function without a name,
    // `sub_ADDR`, there too: `(char*)&sub_8aca8 + 56`, its own code by its
    // own name, as the run links it (the binary's), where from the image's
    // start the 32-bit ARM `__udivsi3` a signature set named (change 716)
    // jumped into its middle in the wrong state: stripped ARM SQLite's
    // and Lua's ran into a trap. Change 718; before it, from the image's
    // start: `KIRE_RENAMED_INSIDE_FROM_IMAGE`.)
    if !crate::switches::on("KIRE_RENAMED_INSIDE_FROM_IMAGE") {
        return sized
            .iter()
            .map(|(a, s, n)| match names.get(a) {
                Some(c) if c != n => (*a, *s, c.clone()),
                _ => (*a, *s, n.clone()),
            })
            .collect();
    }
    sized
        .iter()
        .filter(|(a, _, n)| names.get(a).is_none_or(|c| c == n))
        .cloned()
        .collect()
}

/// The function as pseudo-C, with the line each instruction ended up on.
/// Names of a binary's functions and data, as C would write them
/// (`zoo::Dog::sound` rather than the whole demangled signature), and its
/// data objects with their sizes.
pub(crate) type BinaryNames = (
    std::collections::HashMap<u64, String>,
    Vec<(u64, u64, String)>,
);

pub(crate) fn binary_names(
    conn: &Connection,
    binary_id: i64,
) -> Result<BinaryNames, (u16, String)> {
    let mut names: std::collections::HashMap<u64, String> = std::collections::HashMap::new();
    let mut sized: Vec<(u64, u64, String)> = Vec::new();
    let mut func_addrs: std::collections::HashSet<u64> = std::collections::HashSet::new();
    let mut raw: Vec<(String, u64)> = Vec::new();
    {
        let mut st = conn
            // (Not an absolute symbol at 0: an ELF version's name,
            // `GLIBC_2.17`, change 595.)
            .prepare_cached(if crate::switches::on("KIRE_ABS_ZERO_NAMES") {
                "SELECT address, name, demangled, size, kind FROM symbols WHERE binary_id = ?1 AND address IS NOT NULL"
            } else {
                "SELECT address, name, demangled, size, kind FROM symbols WHERE binary_id = ?1 AND address IS NOT NULL
                 AND NOT (address = 0 AND section = '*ABS*')"
            })
            .map_err(db_err)?;
        let rows = st
            .query_map([binary_id], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, Option<i64>>(3)?,
                    r.get::<_, Option<String>>(4)?,
                ))
            })
            .map_err(db_err)?;
        for r in rows.flatten() {
            // (ARM's and AArch64's mapping symbols, `$d` at `__dso_handle`'s
            // address: names of nothing.)
            if crate::disasm::arm32::mapping_kind(&r.1).is_some()
                || r.1 == "$x"
                || r.1.starts_with("$x.")
            {
                continue;
            }
            // Functions by their qualified name; data (`vtable for X`) by
            // its symbol, which is a C identifier.
            // (A function's static variable by the function's and its own.)
            raw.push((r.1.clone(), r.0 as u64));
            let cold = crate::decompile::cold_of(&r.1).is_some();
            let own = r.2.as_deref().and_then(crate::decompile::static_local);
            let object = own.clone().unwrap_or_else(|| r.1.clone());
            let n = own.unwrap_or_else(|| {
                r.2.as_deref()
                    // (Not data in an unnamed namespace, whose parentheses
                    // are the namespace's, nor a class's vtable, whose are
                    // its template's or a function's it is local to: change
                    // 1042.)
                    .filter(|d| {
                        !(r.4.as_deref() == Some("object")
                            && (r.1.starts_with("_ZT") || !d.replace("(anonymous namespace)", "").contains('('))
                            && !crate::switches::on("KIRE_ANONYMOUS_DATA_CUT"))
                    })
                    .filter(|d| d.contains('(') && !cold)
                    // (Nor what has them only in a template's arguments,
                    // `string_literal<char, (char)44>::value`. Change 1104.)
                    .map(|d| (d, function_qualified_name(d)))
                    .filter(|(d, q)| {
                        r.4.as_deref() != Some("object")
                            || d != q
                            || crate::switches::on("KIRE_TEMPLATE_CONSTANTS_CUT")
                    })
                    .map(|(_, q)| q.to_string())
                    .unwrap_or_else(|| r.1.clone())
            });
            if r.4.as_deref() == Some("object") && r.3.unwrap_or(0) > 0 {
                sized.push((r.0 as u64, r.3.unwrap_or(0) as u64, object));
            }
            names.entry(r.0 as u64).or_insert(n);
        }
        let mut st = conn
            .prepare_cached(&format!(
                "SELECT f.address, {}, CASE WHEN {} IS NULL THEN f.demangled END, f.import_name, f.size FROM functions f WHERE f.binary_id = ?1",
                crate::db::funcs::label("f"),
                crate::db::notes::user_name_sql("f")
            ))
            .map_err(db_err)?;
        let rows = st
            .query_map([binary_id], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, i64>(4)?,
                ))
            })
            .map_err(db_err)?;
        for r in rows.flatten() {
            let n =
                r.3.or_else(|| {
                    r.2.as_deref()
                        .filter(|_| crate::decompile::cold_of(&r.1).is_none())
                        .map(function_qualified_name)
                        .map(str::to_string)
                })
                .unwrap_or(r.1);
            // Functions too, for addresses inside them.
            if r.4 > 0 {
                sized.push((r.0 as u64, r.4 as u64, n.clone()));
            }
            func_addrs.insert(r.0 as u64);
            names.insert(r.0 as u64, n);
        }
    }
    // Two things of one name (static functions or data in different
    // files: BusyBox's two `reset_term`): the first by it, the others
    // with their address after it, so the code says which it calls (and
    // C that compiles links each to its own).
    let mut by_name: std::collections::HashMap<&str, Vec<u64>> = std::collections::HashMap::new();
    for (a, n) in &names {
        by_name.entry(n.as_str()).or_default().push(*a);
    }
    let mut renamed: Vec<(u64, String)> = Vec::new();
    for (n, mut addrs) in by_name {
        // (32-bit ARM: a Thumb function's symbol, its address with the low
        // bit set, beside the function: one thing, both by its name; a
        // pointer to it, `lstop | 1`, is the function's, not another
        // global `lstop_27a1` the code would read. Only beside a function:
        // two one-byte globals of one name side by side, SDL3's static
        // `checked` flags at 0x1802436b2 and 0x1802436b3 on AArch64, are
        // two things; the second had kept the name the binary-wide one
        // has, which C that compiles linked to that other one, change 475,
        // `KIRE_THUMB_TWINS_ANY`.)
        if !crate::switches::on("KIRE_ARM32_THUMB_TWINS_OFF") {
            let any = crate::switches::on("KIRE_THUMB_TWINS_ANY");
            addrs.retain(|a| {
                a & 1 == 0
                    || !names.contains_key(&(a - 1))
                    || names[&(a - 1)] != n
                    || !(any || func_addrs.contains(&(a - 1)))
            });
        }
        if addrs.len() < 2 {
            continue;
        }
        addrs.sort_unstable();
        for a in &addrs[1..] {
            renamed.push((*a, format!("{n}_{a:x}")));
        }
    }
    for (a, n) in renamed {
        for s in sized.iter_mut().filter(|s| s.0 == a) {
            s.2 = n.clone();
        }
        names.insert(a, n);
    }
    for (a, n) in crate::decompile::name_cold_parts(raw.iter().map(|(n, a)| (n.as_str(), *a)), &names) {
        for s in sized.iter_mut().filter(|s| s.0 == a) {
            s.2 = n.clone();
        }
        names.insert(a, n);
    }
    Ok((names, sized))
}

/// A struct declaration for pointer `var` of function `id`, from how the
/// function uses it (see `decompile::struct_from_usage`).
pub(crate) fn struct_from_usage(
    conn: &Connection,
    id: i64,
    var: &str,
    name: &str,
) -> Result<String, String> {
    let (path, sha, address, size, binary_id): (String, String, i64, i64, i64) = conn
        .query_row(
            "SELECT b.path, b.sha256, f.address, f.size, f.binary_id
             FROM functions f JOIN binaries b ON b.id = f.binary_id WHERE f.id = ?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .map_err(|e| e.to_string())?;
    let (names, sized) = binary_names(conn, binary_id).map_err(|e| e.1)?;
    let known = crate::db::funcs::known_summaries(conn, binary_id);
    let user = crate::db::decls::load(conn, binary_id)?;
    crate::db::funcs::with_binary(&path, &sha, |obj, _, _| {
        let names = names.clone();
        let mut ctx = crate::decompile::context_with(
            obj,
            Box::new(move |a| names.get(&a).cloned()),
            sized.clone(),
        );
        crate::db::funcs::name_ordinals(conn, binary_id, obj, &mut ctx);
        crate::db::funcs::apply_known(&ctx, known.clone());
        crate::db::decls::apply(&ctx, &user);
        crate::decompile::struct_from_usage(obj, &ctx, address as u64, size as u64, var, name)
    })
}

/// `GET /api/function/A/versus/B`: two functions (two versions of one, in
/// two builds) side by side: their decompiled code (`code=disasm`: their
/// disassembly) aligned line by line, the differences marked.
pub(super) fn versus(conn: &Connection, a: i64, b: i64, p: &Params) -> ApiResult {
    let disasm_mode = p.text("code") == "disasm";
    let text = |id: i64| -> Result<String, (u16, String)> {
        let v = if disasm_mode {
            disasm(conn, id, p)?
        } else {
            decompile(conn, id)?
        };
        Ok(v["text"].as_str().unwrap_or("").to_string())
    };
    let (ta, tb) = (text(a)?, text(b)?);
    let side = |id: i64| -> Result<Value, (u16, String)> {
        let v = function(conn, id)?;
        Ok(json!({ "function": v["function"] }))
    };
    let mut out = crate::db::diff::versus_api(&ta, &tb, disasm_mode);
    out["a"] = side(a)?["function"].clone();
    out["b"] = side(b)?["function"].clone();
    out["code"] = json!(if disasm_mode { "disasm" } else { "decompiled" });
    Ok(out)
}

/// `GET /api/binary/ID/signature`: the binary's code signature: whether
/// its bytes are the ones signed, whether the signer's signature holds,
/// who signed it (see `codesign`), and the same as text.
pub(crate) fn code_signature(conn: &Connection, id: i64) -> ApiResult {
    let (path, sha): (String, String) = conn
        .query_row(
            "SELECT path, sha256 FROM binaries WHERE id = ?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => (404, "no such binary".to_string()),
            e => db_err(e),
        })?;
    let b = crate::db::funcs::load_binary(&path, &sha).map_err(|m| (409, m))?;
    let r = crate::codesign::report(&b.data);
    let mut v = r.to_json();
    v["text"] = json!(r.text());
    Ok(v)
}

/// A function's disassembly or decompiled code: as the project keeps it,
/// if current (`code_cache`); else worked out, and kept.
pub(super) fn kept_code(
    conn: &Connection,
    id: i64,
    kind: &str,
    writable: bool,
    make: impl FnOnce() -> ApiResult,
) -> ApiResult {
    if let Some(body) = crate::db::store::cached(conn, id, kind)
        && let Ok(v) = serde_json::from_str::<Value>(&body)
    {
        return Ok(v);
    }
    let v = make()?;
    // (Not while the analysis runs again: what it shows then is passing.)
    let pending = conn
        .query_row("SELECT binary_id FROM functions WHERE id = ?1", [id], |r| {
            r.get::<_, i64>(0)
        })
        .map(|b| crate::db::pending::reanalyzing(conn, b))
        .unwrap_or(true);
    // (Nor when the project is served read-only.)
    if writable
        && !pending
        && let Some(path) = conn.path().filter(|p| !p.is_empty())
    {
        crate::db::store::keep(Path::new(path), id, kind, &v.to_string());
    }
    Ok(v)
}

/// The JSON `kept_code` keeps for `kind`, worked out (to fill the store).
pub(crate) fn code_json(conn: &Connection, id: i64, kind: &str) -> Result<String, String> {
    let v = match kind {
        "decompile" => decompile(conn, id),
        "disasm-att" => disasm(
            conn,
            id,
            &Params(&[("syntax".to_string(), "att".to_string())]),
        ),
        _ => disasm(conn, id, &Params(&[])),
    }
    .map_err(|(_, m)| m)?;
    Ok(v.to_string())
}

/// `code_json`'s decompiled code for several functions of one binary at
/// once (what the decompiler needs read once): each to `each`.
pub(crate) fn decompiled_jsons(
    conn: &Connection,
    binary_id: i64,
    ids: &[i64],
    mut each: impl FnMut(i64, Result<String, String>),
) -> Result<(), String> {
    let mut items = Vec::new();
    for &id in ids {
        let (a, n): (i64, i64) = conn
            .query_row(
                "SELECT address, size FROM functions WHERE id = ?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|e| e.to_string())?;
        items.push((id, a as u64, n as u64));
    }
    decompile_each(conn, binary_id, &items, None, |id, r| {
        each(id, r.map(|v| v.to_string()).map_err(|(_, m)| m))
    })
    .map(|_| ())
    .map_err(|(_, m)| m)
}

pub(super) fn decompile(conn: &Connection, id: i64) -> ApiResult {
    let (address, size, binary_id): (i64, i64, i64) = conn
        .query_row(
            "SELECT f.address, f.size, f.binary_id FROM functions f WHERE f.id = ?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .map_err(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => (404, "no such function".to_string()),
            e => db_err(e),
        })?;
    let mut result = None;
    decompile_each(
        conn,
        binary_id,
        &[(id, address as u64, size as u64)],
        None,
        |_, v| result = Some(v),
    )?;
    result.unwrap_or_else(|| Err((500, "not decompiled".into())))
}

/// The addresses of a binary's functions that a direct `call` targets (not
/// a tail jump), and of its exported functions. A function's chunks (a
/// basic-block-reordered function, jumped to and never called) are told
/// from the functions it tail-calls by not being in this set.
pub(crate) fn called_set(
    conn: &Connection,
    binary_id: i64,
) -> Result<crate::hmap::HashSet<u64>, (u16, String)> {
    let mut set: crate::hmap::HashSet<u64> = Default::default();
    let mut st = conn
        .prepare_cached(
            "SELECT DISTINCT target FROM calls WHERE binary_id = ?1 AND tail = 0 AND target IS NOT NULL
             UNION SELECT address FROM functions WHERE binary_id = ?1 AND exported = 1",
        )
        .map_err(db_err)?;
    let rows = st
        .query_map([binary_id], |r| r.get::<_, i64>(0))
        .map_err(db_err)?;
    for a in rows.flatten() {
        set.insert(a as u64);
    }
    Ok(set)
}

/// Functions of one binary decompiled one after the other (id, address,
/// size), what the decompiler needs read once: each result to `each`.
/// With `deadline`, stops when it has passed (after one at least). How
/// many were done.
pub(super) fn decompile_each(
    conn: &Connection,
    binary_id: i64,
    items: &[(i64, u64, u64)],
    deadline: Option<std::time::Instant>,
    mut each: impl FnMut(i64, ApiResult),
) -> Result<usize, (u16, String)> {
    if let Some(s) = session(conn, binary_id) {
        let (tx, rx) = std::sync::mpsc::channel();
        if s.send(Job::Code { items: items.to_vec(), deadline, reply: tx }).is_ok() {
            let mut done = 0;
            for (id, r) in rx {
                match id {
                    Some(id) => {
                        each(id, r);
                        done += 1;
                    }
                    // (The set-up failed.)
                    None => return r.map(|_| done),
                }
            }
            return Ok(done);
        }
    }
    let mut it = items.iter().copied();
    decompile_each_from(conn, binary_id, &mut || it.next(), items.len(), deadline, each)
}

/// What a binary's kept decompiler (`session`) is asked to do.
pub(super) enum Job {
    /// Decompile these functions (id, address, size) until `deadline`:
    /// each result to `reply` with its id; `None` for the set-up failing.
    Code {
        items: Vec<(i64, u64, u64)>,
        deadline: Option<std::time::Instant>,
        reply: std::sync::mpsc::Sender<(Option<i64>, ApiResult)>,
    },
    /// Disassembly (`disasm_at`): what the section's needs of the whole
    /// binary kept, by section and debug file (`funcs::DisasmPrep`).
    Disasm {
        section: String,
        address: u64,
        size: u64,
        intel: bool,
        debug_file: Option<String>,
        data: Vec<(u64, u64)>,
        reply: std::sync::mpsc::Sender<Result<crate::db::funcs::Listing, String>>,
    },
    /// C that compiles (`compilable_unit`) of these functions (address,
    /// size): the unit and the names of those decompiled, with the
    /// decompiler set up as `compilable_unit` sets it up, kept too.
    Compilable {
        only: Option<(u64, u64)>,
        reply: std::sync::mpsc::Sender<UnitResult>,
    },
    /// A function's exception entries (`exceptions`): the binary's read
    /// once, with its names and functions.
    Exceptions {
        start: u64,
        end: u64,
        reply: std::sync::mpsc::Sender<ApiResult>,
    },
    /// Prototypes of functions by name (`protos`), from the declarations
    /// read once.
    Protos {
        names: String,
        reply: std::sync::mpsc::Sender<ApiResult>,
    },
    /// A page of the recovered structs (`decls::recovered_page`), read
    /// once.
    Structs {
        q: String,
        offset: usize,
        limit: usize,
        reply: std::sync::mpsc::Sender<ApiResult>,
    },
    /// Names given since it was set up (`inputs_key`'s `names`): read
    /// again, the rest kept.
    Renamed,
    /// Pre-warm `prep` + `ctx_for` in the background when a project opens.
    Warm,
    /// Look up C++ methods belonging to a class/type using an in-memory
    /// per-binary `owner -> Vec<function_id>` index (avoids scanning 780k+
    /// `functions` rows on every type click).
    TypeMethods {
        name: String,
        reply: std::sync::mpsc::Sender<Result<Vec<Value>, (u16, String)>>,
    },
    /// A function's basic blocks (`function_graph`).
    Graph {
        address: u64,
        size: u64,
        reply: std::sync::mpsc::Sender<Result<Vec<crate::decompile::GraphBlock>, String>>,
    },
}

/// The binaries whose decompiler is kept set up (by project and binary),
/// with what it was set up from (`inputs_key`) and the names then
/// (`names_key`).
type Sessions =
    std::collections::HashMap<(String, i64), (String, Option<String>, std::sync::mpsc::Sender<Job>)>;

fn sessions() -> &'static std::sync::Mutex<Sessions> {
    static SESSIONS: std::sync::OnceLock<std::sync::Mutex<Sessions>> = std::sync::OnceLock::new();
    SESSIONS.get_or_init(Default::default)
}

/// Drop cached decompiler sessions for projects other than `keep` so
/// switching projects frees their memory immediately.
pub(crate) fn drop_sessions_except(keep: &Path) {
    let keep = keep.to_string_lossy();
    if let Ok(mut all) = sessions().lock() {
        all.retain(|(proj, _), _| proj == keep.as_ref());
    }
}

/// Warm the primary native binary's decompiler session in the background
/// so the first function click on a freshly opened project is fast.
pub(crate) fn warm_project(project: &Path) {
    if crate::switches::on("KIRE_SETUP_EACH_REQUEST") {
        return;
    }
    let path = project.to_path_buf();
    let _ = std::thread::Builder::new()
        .name("kire warm".into())
        .spawn(move || {
            let Ok(conn) = open(&path) else { return };
            let bid: Option<i64> = conn
                .query_row(
                    "SELECT id FROM binaries
                     WHERE format NOT IN ('jvm-class', 'pyc', 'wasm', 'lua')
                       AND format NOT LIKE 'dalvik-dex%'
                     ORDER BY explicit DESC, size DESC LIMIT 1",
                    [],
                    |r| r.get(0),
                )
                .ok();
            if let Some(bid) = bid
                && let Some(tx) = session(&conn, bid)
            {
                let _ = tx.send(Job::Warm);
            }
        });
}

/// Called when the server switches to another project: drop sessions for
/// the previous project and start warming the new one in the background.
pub(crate) fn on_project_switched(project: &Path) {
    drop_sessions_except(project);
    warm_project(project);
}

/// The count of names given (`names`, kept by triggers on `user_names`:
/// schema.sql; since change 464): a kept decompiler reads its names again
/// when it moves on, and keeps the rest. None for a project without it.
fn names_key(conn: &Connection) -> Option<String> {
    conn.query_row("SELECT value FROM meta WHERE key = 'names'", [], |r| r.get::<_, String>(0))
        .ok()
}

/// The project's generation and the count of changes to what a binary's
/// decompiler is set up from (`inputs`, kept by triggers: schema.sql);
/// none for a project without that count (older, opened read-only).
fn inputs_key(conn: &Connection) -> Option<String> {
    conn.query_row(
        "SELECT (SELECT value FROM meta WHERE key = 'generation') || '/' || value FROM meta WHERE key = 'inputs'",
        [],
        |r| r.get::<_, String>(0),
    )
    .ok()
}

/// A binary's decompiler kept set up between requests: a thread that
/// reads what it needs, parses the binary and sets the decompiler up once
/// (`prep`, `ctx_for`), then does what it is asked (`Job`) until what it
/// was set up from changes (`inputs_key`: then another), or it has had
/// nothing to do for ten minutes. Each function shown or graphed had set
/// all of it up again (Spotify's libcef.dll, 782,679 functions and
/// 576,000 structs: a minute or more each; libQt5WebKit 10 s). Not for a
/// connection in a transaction (the thread's own connection wouldn't see
/// what it has written), nor an in-memory project. Since change 460;
/// `KIRE_SETUP_EACH_REQUEST`: set up for each, as before.
pub(super) fn session(conn: &Connection, binary_id: i64) -> Option<std::sync::mpsc::Sender<Job>> {
    if crate::switches::on("KIRE_SETUP_EACH_REQUEST") || !conn.is_autocommit() {
        return None;
    }
    let project = conn.path().filter(|p| !p.is_empty())?.to_string();
    let key = inputs_key(conn)?;
    let names = names_key(conn);
    let mut all = sessions().lock().ok()?;
    if let Some((k, n, tx)) = all.get_mut(&(project.clone(), binary_id))
        && *k == key
    {
        // (Names given since: read again by it first. With
        // KIRE_RENAME_SETS_UP_AGAIN, set up again as for any change.)
        if *n != names {
            if !crate::switches::on("KIRE_RENAME_SETS_UP_AGAIN") && tx.send(Job::Renamed).is_ok() {
                n.clone_from(&names);
                return Some(tx.clone());
            }
        } else {
            return Some(tx.clone());
        }
    }
    let (tx, rx) = std::sync::mpsc::channel::<Job>();
    let path = std::path::PathBuf::from(&project);
    std::thread::Builder::new()
        .name(format!("decompiler {binary_id}"))
        .spawn(move || session_thread(&path, binary_id, rx))
        .ok()?;
    // (The one before, if any, ends when its sender goes.)
    all.insert((project, binary_id), (key, names, tx.clone()));
    Some(tx)
}

/// `session`'s thread: set up, then each job as it comes (kept alive until
/// inputs change, the project switches, or the server stops).
fn session_thread(project: &Path, binary_id: i64, rx: std::sync::mpsc::Receiver<Job>) {
    // (A job that came before the binary could be read: told so.)
    let fail = |rx: &std::sync::mpsc::Receiver<Job>, msg: (u16, String)| {
        while let Ok(job) = rx.recv_timeout(std::time::Duration::from_millis(1)) {
            job_failed(job, &msg);
        }
    };
    let conn = match open(project) {
        Ok(c) => c,
        Err(m) => return fail(&rx, (500, m)),
    };
    let found: Result<(String, String), _> = conn.query_row(
        "SELECT path, sha256 FROM binaries WHERE id = ?1",
        [binary_id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    );
    let Ok((path, sha)) = found else {
        return fail(&rx, (404, "no such binary".into()));
    };
    // What each job needs, worked out when one first does (the
    // disassembly needs none of the decompiler's set-up: a function's
    // first disassembly had waited for all of it, a minute and more for
    // Spotify's libcef.dll).
    let r = crate::db::funcs::with_binary(&path, &sha, |obj, full, file| {
        let mut p: Option<Prep> = None;
        let mut ctx: Option<crate::decompile::Ctx> = None;
        let mut jvm_siblings: Option<Vec<crate::jvm::ClassFile>> = None;
        let mut dex_resources: Option<Option<crate::dex::arsc::ResourceTable>> = None;
        let mut disasm: std::collections::HashMap<(String, Option<String>), crate::db::funcs::DisasmPrep> =
            Default::default();
        // (The graph's own: names and the analysis's facts only, as
        // `function_graph` sets it up; C that compiles its own, as
        // `compilable_unit` does, with the binary's functions.)
        let mut graph_ctx: Option<crate::decompile::Ctx> = None;
        type UnitCtxEntry<'a> = (
            crate::decompile::Ctx<'a>,
            UnitFuncs,
            crate::decompile::UnitTypes,
            std::collections::HashMap<u64, String>,
        );
        type EhEntry = (
            Vec<crate::eh::FuncEh>,
            std::collections::HashMap<u64, String>,
            std::collections::HashMap<u64, i64>,
        );
        let mut unit_ctx: Option<UnitCtxEntry<'_>> = None;
        // (The exception entries, with the names and functions they need.)
        let mut eh: Option<EhEntry> = None;
        // (The declarations, for prototypes by name, when the decompiler's
        // facts aren't read.)
        let mut decls: Option<crate::db::decls::UserTypes> = None;
        // (The types with the recovered structs, for each context set up
        // here: the same declarations and structs while this thread runs.)
        let memo: crate::decompile::TypesMemo = Default::default();
        // Lazy per-binary `owner_class -> Vec<function_id>` index for fast
        // `type_detail` method lookups on huge binaries (e.g. libcef).
        let mut class_methods: Option<std::collections::HashMap<String, Vec<i64>>> = None;
        while let Ok(job) = rx.recv() {
            // Names given since: those read again, and what was set up
            // with them made again when next needed (the facts, the
            // declarations and the parsed structs kept). Since change 464.
            if let Job::Renamed = job {
                let read = p.is_some().then(|| {
                    binary_names(&conn, binary_id).and_then(|(names, sized)| {
                        let links = links_of(&conn, binary_id, &names)?;
                        Ok((names, sized, links))
                    })
                });
                match read {
                    Some(Ok((names, sized, links))) => {
                        if let Some(p) = p.as_mut() {
                            p.names = names;
                            p.sized = sized;
                            p.links = links;
                            if let Some(c) = ctx.as_mut() {
                                let n2 = p.names.clone();
                                c.update_names(Box::new(move |a| n2.get(&a).cloned()), p.sized.clone());
                            }
                            if let Some(g) = graph_ctx.as_mut() {
                                let n2 = p.names.clone();
                                g.update_names(Box::new(move |a| n2.get(&a).cloned()), p.sized.clone());
                            }
                        }
                    }
                    // (Read in full when next needed.)
                    Some(Err(_)) => {
                        p = None;
                        ctx = None;
                        graph_ctx = None;
                    }
                    None => {
                        ctx = None;
                        graph_ctx = None;
                    }
                }
                jvm_siblings = None;
                unit_ctx = None;
                disasm.clear();
                eh = None;
                continue;
            }
            // (The decompiler's facts, for all but the disassembly and the
            // exception entries.)
            if !matches!(
                job,
                Job::Disasm { .. }
                    | Job::Exceptions { .. }
                    | Job::Protos { .. }
                    | Job::Structs { .. }
                    | Job::TypeMethods { .. }
            ) && p.is_none()
            {
                match prep(&conn, binary_id) {
                    Ok(x) => p = Some(x),
                    Err(m) => {
                        job_failed(job, &m);
                        continue;
                    }
                }
            }
            match job {
                Job::Code { items, deadline, reply } => {
                    let p = p.as_ref().expect("read above");
                    let ctx = ctx.get_or_insert_with(|| ctx_for(&conn, binary_id, obj, p, Some(&memo)));
                    let siblings = jvm_siblings.get_or_insert_with(|| load_jvm_pool(&conn, &p.path, obj));
                    let dex_res = dex_resources
                        .get_or_insert_with(|| load_dex_resources(obj, full, &p.path))
                        .as_ref();
                    for (k, &(id, address, size)) in items.iter().enumerate() {
                        if k > 0 && deadline.is_some_and(|d| std::time::Instant::now() > d) {
                            break;
                        }
                        let name = p
                            .names
                            .get(&address)
                            .cloned()
                            .unwrap_or_else(|| format!("sub_{address:x}"));
                        let r = while_busy(|| match decompile_with_jvm_pool(
                            obj,
                            ctx,
                            address,
                            size,
                            &name,
                            siblings,
                            crate::dex::decompile::DecompileOpts {
                                resources: dex_res,
                                user_names: Some(&p.names),
                            },
                        ) {
                            Ok(out) => decompiled_json(&conn, binary_id, id, address, size, p, out),
                            Err(msg) => Err((409, msg)),
                        });
                        if reply.send((Some(id), r)).is_err() {
                            break;
                        }
                    }
                }
                Job::Disasm { section, address, size, intel, debug_file, data, reply } => {
                    let key = (section.clone(), debug_file.clone());
                    if !disasm.contains_key(&key) {
                        match section_names(&conn, binary_id, &section) {
                            Ok(names) => {
                                let prep = crate::db::funcs::DisasmPrep::new(
                                    obj,
                                    full,
                                    file,
                                    &names,
                                    debug_file.as_deref(),
                                    SOURCE_DIRS.get().map(Vec::as_slice).unwrap_or(&[]),
                                );
                                disasm.insert(key.clone(), prep);
                            }
                            Err((_, m)) => {
                                let _ = reply.send(Err(m));
                                continue;
                            }
                        }
                    }
                    let l = crate::db::funcs::disassemble_with(obj, &disasm[&key], &section, address, size, intel, &data);
                    let _ = reply.send(l);
                }
                Job::Compilable { only, reply } => {
                    let p = p.as_ref().expect("read above");
                    if unit_ctx.is_none() {
                        match unit_inputs(&conn, binary_id) {
                            Ok(funcs) => {
                                let cnames = compilable_names(&conn, binary_id, &p.names);
                                let names = cnames.clone();
                                let csized = compilable_sized(&cnames, &p.sized);
                                let mut c = crate::decompile::context_with(
                                    obj,
                                    Box::new(move |a| names.get(&a).cloned()),
                                    csized,
                                );
                                crate::db::funcs::name_ordinals(&conn, binary_id, obj, &mut c);
                                chunk_facts(&conn, binary_id, &p.sized, &mut c);
                                crate::db::funcs::apply_known(&c, p.known.clone());
                                c.types_memo = Some(memo.clone());
                                crate::db::decls::apply(&c, &p.user);
                                renamed_protos(&c, &p.names, &cnames);
                                c.compilable.set(true);
                                // (Its types for C, kept too: change 465.)
                                let (named, data) = unit_names(&funcs, &cnames, &p.sized);
                                let types = crate::decompile::UnitTypes::new(&c, &named, &data);
                                unit_ctx = Some((c, funcs, types, cnames));
                            }
                            Err(m) => {
                                let _ = reply.send(Err(m));
                                continue;
                            }
                        }
                    }
                    let (c, funcs, types, cnames) = unit_ctx.as_ref().expect("set up above");
                    let env = UnitEnv { obj, ctx: c, funcs, names: cnames, types };
                    let _ = reply.send(unit_with(&env, only, None, &Default::default()));
                }
                Job::Exceptions { start, end, reply } => {
                    if eh.is_none() {
                        let read = binary_names(&conn, binary_id)
                            .and_then(|(names, _)| Ok((names, function_ids(&conn, binary_id)?)));
                        match read {
                            Ok((names, ids)) => {
                                let n = |a: u64| names.get(&a).cloned();
                                let list = crate::eh::find(obj, &n);
                                eh = Some((list, names, ids));
                            }
                            Err(m) => {
                                let _ = reply.send(Err(m));
                                continue;
                            }
                        }
                    }
                    let (list, names, ids) = eh.as_ref().expect("read above");
                    let _ = reply.send(Ok(exceptions_json(list, names, ids, start, end)));
                }
                Job::Protos { names, reply } => {
                    let user = match &p {
                        Some(p) => &p.user,
                        None => {
                            if decls.is_none() {
                                match crate::db::decls::load(&conn, binary_id) {
                                    Ok(u) => decls = Some(u),
                                    Err(m) => {
                                        let _ = reply.send(Err((500, m)));
                                        continue;
                                    }
                                }
                            }
                            decls.as_ref().expect("read above")
                        }
                    };
                    let _ = reply.send(protos_with(&conn, binary_id, user, &names));
                }
                Job::Structs { q, offset, limit, reply } => {
                    let user = match &p {
                        Some(p) => &p.user,
                        None => {
                            if decls.is_none() {
                                match crate::db::decls::load(&conn, binary_id) {
                                    Ok(u) => decls = Some(u),
                                    Err(m) => {
                                        let _ = reply.send(Err((500, m)));
                                        continue;
                                    }
                                }
                            }
                            decls.as_ref().expect("read above")
                        }
                    };
                    let page =
                        crate::db::decls::recovered_page_with(&conn, binary_id, &user.recovered, &q, offset, Some(limit));
                    let _ = reply.send(page.map_err(|m| (500, m)));
                }
                // (Handled above.)
                Job::Renamed => {}
                Job::Warm => {
                    let p = p.as_ref().expect("read above");
                    let _ = ctx.get_or_insert_with(|| ctx_for(&conn, binary_id, obj, p, Some(&memo)));
                }
                Job::TypeMethods { name, reply } => {
                    let index = class_methods.get_or_insert_with(|| {
                        let mut map: std::collections::HashMap<String, Vec<i64>> = Default::default();
                        if let Ok(mut st) = conn.prepare(
                            "SELECT id, COALESCE(demangled, name) FROM functions
                             WHERE binary_id = ?1 AND instr(COALESCE(demangled, name), '::') > 0
                             ORDER BY address",
                        ) && let Ok(iter) = st.query_map([binary_id], |r| {
                            Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
                        }) {
                            for (fid, raw) in iter.flatten() {
                                let q = function_qualified_name(&raw);
                                if let Some((owner, _)) = q.rsplit_once("::") {
                                    map.entry(owner.to_string()).or_default().push(fid);
                                }
                            }
                        }
                        map
                    });
                    let mut out = Vec::new();
                    if let Some(fids) = index.get(&name) {
                        let label = crate::db::funcs::label("f");
                        let sql = format!(
                            "SELECT f.id, printf('%x', f.address) AS address, f.size, {label} AS label, f.demangled
                             FROM functions f WHERE f.id = ?1"
                        );
                        for &fid in fids.iter().take(600) {
                            if let Ok(row) = one(&conn, &sql, &[&fid]) {
                                out.push(row);
                            }
                        }
                    }
                    let _ = reply.send(Ok(out));
                }
                Job::Graph { address, size, reply } => {
                    let p = p.as_ref().expect("read above");
                    let g = graph_ctx.get_or_insert_with(|| {
                        let names = p.names.clone();
                        let g = crate::decompile::context_with(
                            obj,
                            Box::new(move |a| names.get(&a).cloned()),
                            p.sized.clone(),
                        );
                        crate::db::funcs::apply_known(&g, p.known.clone());
                        g
                    });
                    let _ = reply.send(crate::decompile::graph(obj, g, address, size));
                }
            }
        }
        Ok(())
    });
    if let Err(m) = r {
        fail(&rx, (409, m));
    }
}

/// A job told that what it needed couldn't be read.
fn job_failed(job: Job, msg: &(u16, String)) {
    match job {
        Job::Code { reply, .. } => {
            let _ = reply.send((None, Err(msg.clone())));
        }
        Job::Graph { reply, .. } => {
            let _ = reply.send(Err(msg.1.clone()));
        }
        Job::Disasm { reply, .. } => {
            let _ = reply.send(Err(msg.1.clone()));
        }
        Job::Compilable { reply, .. } => {
            let _ = reply.send(Err(msg.clone()));
        }
        Job::Exceptions { reply, .. } | Job::Protos { reply, .. } | Job::Structs { reply, .. } => {
            let _ = reply.send(Err(msg.clone()));
        }
        Job::TypeMethods { reply, .. } => {
            let _ = reply.send(Err(msg.clone()));
        }
        Job::Renamed | Job::Warm => {}
    }
}

/// What the decompiler needs of a binary, read from the project once.
struct Prep {
    path: String,
    sha: String,
    names: std::collections::HashMap<u64, String>,
    sized: Vec<(u64, u64, String)>,
    known: crate::db::funcs::Known,
    user: crate::db::decls::UserTypes,
    called: crate::hmap::HashSet<u64>,
    pieces: crate::hmap::HashMap<u64, u64>,
    lib_resources: crate::hmap::HashMap<(crate::strings::ResKind, u64), String>,
    links: Links,
}

/// The binary's functions by the name the decompiler gives them: their
/// ids, by address (`decompile_links`).
type Links = std::collections::HashMap<String, Vec<i64>>;

/// `Links` for the binary: read once for all the functions decompiled,
/// not again for each (Spotify's libcef.dll: each function's links had
/// read its 782,679 functions, the code step 15 a second on 32 threads).
/// Since change 459; with `KIRE_LINKS_EACH`, each function's read them.
fn links_of(conn: &Connection, binary_id: i64, names: &std::collections::HashMap<u64, String>) -> Result<Links, (u16, String)> {
    let mut links = Links::new();
    if crate::switches::on("KIRE_LINKS_EACH") {
        return Ok(links);
    }
    let _s = crate::progress::step("decompiler set-up: the functions by name");
    let mut st = conn
        .prepare("SELECT address, id FROM functions WHERE binary_id = ?1 ORDER BY address, id")
        .map_err(db_err)?;
    let rows = st
        .query_map([binary_id], |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)?)))
        .map_err(db_err)?;
    for (a, fid) in rows.flatten() {
        if let Some(n) = names.get(&a) {
            links.entry(n.clone()).or_default().push(fid);
        }
    }
    Ok(links)
}

fn prep(conn: &Connection, binary_id: i64) -> Result<Prep, (u16, String)> {
    let (path, sha): (String, String) = conn
        .query_row(
            "SELECT path, sha256 FROM binaries WHERE id = ?1",
            [binary_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => (404, "no such binary".to_string()),
            e => db_err(e),
        })?;
    let (names, sized) = {
        let _s = crate::progress::step("decompiler set-up: names");
        binary_names(conn, binary_id)?
    };
    let known = {
        let _s = crate::progress::step("decompiler set-up: the analysis's facts read");
        crate::db::funcs::known_summaries(conn, binary_id)
    };
    let user = {
        let _s = crate::progress::step("decompiler set-up: declarations");
        crate::db::decls::load(conn, binary_id).map_err(|m| (500, m))?
    };
    let called = called_set(conn, binary_id)?;
    // Its pieces of functions laid out in pieces (piece → entry).
    let pieces: crate::hmap::HashMap<u64, u64> = conn
        .prepare(
            "SELECT f.address, w.address FROM functions f JOIN functions w ON w.id = f.piece_of
             WHERE f.binary_id = ?1",
        )
        .and_then(|mut st| {
            st.query_map([binary_id], |r| {
                Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64))
            })?
            .collect()
        })
        .unwrap_or_default();
    // The resources of the libraries it needs or loads by name (a program
    // keeping its UI in a resource DLL: Access 97's MSAIN800.DLL).
    let lib_resources = dependency_resources(conn, binary_id);
    let links = links_of(conn, binary_id, &names)?;
    Ok(Prep {
        path,
        sha,
        names,
        sized,
        known,
        user,
        called,
        pieces,
        lib_resources,
        links,
    })
}

/// The decompiler's context for the binary, from what `prep` read.
fn ctx_for<'a>(
    conn: &Connection,
    binary_id: i64,
    obj: &'a crate::model::Obj<'a>,
    p: &Prep,
    memo: Option<&crate::decompile::TypesMemo>,
) -> crate::decompile::Ctx<'a> {
    let names2 = p.names.clone();
    let mut ctx = crate::decompile::context_with(
        obj,
        Box::new(move |a| names2.get(&a).cloned()),
        p.sized.clone(),
    );
    let called = p.called.clone();
    ctx.called = Some(std::sync::Arc::new(move |a| called.contains(&a)));
    let mut starts: Vec<u64> = p.sized.iter().map(|s| s.0).collect();
    starts.sort_unstable();
    starts.dedup();
    ctx.starts = std::sync::Arc::new(starts);
    ctx.reroot = true;
    ctx.pieces = std::sync::Arc::new(p.pieces.clone());
    {
        let _s = crate::progress::step("decompiler set-up: imports by ordinal");
        crate::db::funcs::name_ordinals(conn, binary_id, obj, &mut ctx);
    }
    if !p.lib_resources.is_empty() {
        // (Its own first.)
        let mut all = p.lib_resources.clone();
        all.extend(ctx.resources.iter().map(|(k, v)| (*k, v.clone())));
        ctx.resources = std::sync::Arc::new(all);
    }
    {
        let _s = crate::progress::step("decompiler set-up: the facts applied");
        crate::db::funcs::apply_known(&ctx, p.known.clone());
    }
    {
        let _s = crate::progress::step("decompiler set-up: declarations and recovered structs applied");
        ctx.types_memo = memo.cloned();
        crate::db::decls::apply(&ctx, &p.user);
    }
    ctx
}

/// `decompile_each`, the functions taken from `next` as it goes; `total`
/// for the progress lines.
pub(crate) fn decompile_each_from(
    conn: &Connection,
    binary_id: i64,
    next: &mut dyn FnMut() -> Option<(i64, u64, u64)>,
    total: usize,
    deadline: Option<std::time::Instant>,
    mut each: impl FnMut(i64, ApiResult),
) -> Result<usize, (u16, String)> {
    let p = prep(conn, binary_id)?;
    crate::db::funcs::with_binary(&p.path, &p.sha, |obj, full, _| {
        let ctx = ctx_for(conn, binary_id, obj, &p, None);
        let siblings = load_jvm_pool(conn, &p.path, obj);
        let dex_res = load_dex_resources(obj, full, &p.path);
        let mut done = 0;
        loop {
            if done > 0 && deadline.is_some_and(|d| std::time::Instant::now() > d) {
                break;
            }
            let Some((id, address, size)) = next() else { break };
            crate::db::jobs::progress(done, total, "functions decompiled");
            let name = p
                .names
                .get(&address)
                .cloned()
                .unwrap_or_else(|| format!("sub_{address:x}"));
            let r = match decompile_with_jvm_pool(
                obj,
                &ctx,
                address,
                size,
                &name,
                &siblings,
                crate::dex::decompile::DecompileOpts {
                    resources: dex_res.as_ref(),
                    user_names: Some(&p.names),
                },
            ) {
                Ok(out) => decompiled_json(conn, binary_id, id, address, size, &p, out),
                Err(msg) => Err((409, msg)),
            };
            each(id, r);
            done += 1;
        }
        Ok(done)
    })
    .map_err(|msg| (409, msg))
}

/// The functions `items` decompiled by `threads` threads, each taking the
/// next when free: the project read, the binary parsed and the decompiler
/// set up once, shared (each thread with caches of its own and a
/// connection of its own); each result to `send`. For `db add` keeping
/// the code (`store::fill_decompiled`): each of its threads had read every
/// function's facts again and set up its own (Spotify's libcef.dll: 8
/// times 780,000 records, 30 GB, half an hour before the first function).
/// Since change 452.
pub(crate) fn decompile_shared(
    project: &Path,
    conn: &Connection,
    binary_id: i64,
    items: &[(i64, u64, u64)],
    threads: usize,
    send: &(dyn Fn(i64, Result<String, String>) + Sync),
) -> Result<(), String> {
    let p = prep(conn, binary_id).map_err(|(_, m)| m)?;
    crate::db::funcs::with_binary(&p.path, &p.sha, |obj, full, _| {
        let ctx = ctx_for(conn, binary_id, obj, &p, None);
        let siblings = load_jvm_pool(conn, &p.path, obj);
        let dex_res = load_dex_resources(obj, full, &p.path);
        let next = std::sync::atomic::AtomicUsize::new(0);
        let (next, p, siblings, dex_res) = (&next, &p, &siblings, &dex_res);
        let t0 = std::time::Instant::now();
        std::thread::scope(|sc| {
            let forks = crate::progress::step(format!("decompiler set-up: {} threads started", threads.max(1)));
            for w in 0..threads.max(1) {
                let ctx = ctx.fork();
                crate::util::spawn_scoped(sc, move || {
                    let Ok(c) = open(project) else {
                        return;
                    };
                    let mut first = true;
                    while let Some(&(id, address, size)) =
                        items.get(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
                    {
                        if first {
                            crate::progress::say(&format!(
                                "code step: thread {w} at its first function, {address:#x}, {:.1}s after the set-up",
                                t0.elapsed().as_secs_f64()
                            ));
                        }
                        let name = p
                            .names
                            .get(&address)
                            .cloned()
                            .unwrap_or_else(|| format!("sub_{address:x}"));
                        let r = while_busy(|| match decompile_with_jvm_pool(
                            obj,
                            &ctx,
                            address,
                            size,
                            &name,
                            siblings,
                            crate::dex::decompile::DecompileOpts {
                                resources: dex_res.as_ref(),
                                user_names: Some(&p.names),
                            },
                        ) {
                            Ok(out) => decompiled_json(&c, binary_id, id, address, size, p, out),
                            Err(msg) => Err((409, msg)),
                        });
                        send(id, r.map(|v| v.to_string()).map_err(|(_, m)| m));
                        if first {
                            crate::progress::say(&format!(
                                "code step: thread {w} done with its first function, {:.1}s after the set-up",
                                t0.elapsed().as_secs_f64()
                            ));
                            first = false;
                        }
                    }
                });
            }
            drop(forks);
        });
        Ok(())
    })
}

/// Load only the sibling JVM `.class` files from the same JAR (or standalone project
/// set) that `obj` directly references in its constant pool (plus one hop from any
/// loaded inner/anonymous classes). Used so single-method DB decompilation can resolve
/// cross-class string decoders, inline anonymous classes, and fold enum `$SwitchMap$`
/// switches without parsing every class in the database.
pub(super) fn load_jvm_pool(
    conn: &Connection,
    binary_path: &str,
    obj: &crate::model::Obj,
) -> Vec<crate::jvm::ClassFile> {
    let Some(cf) = obj.jvm() else {
        return Vec::new();
    };
    let mut want_classes: std::collections::HashSet<String> =
        crate::jvm::decompile::referenced_class_names(cf)
            .into_iter()
            .collect();
    if want_classes.is_empty() {
        return Vec::new();
    }
    let my_jar = crate::jvm::jar::jar_name_from_path(binary_path);
    let Ok(mut st) = conn.prepare(
        "SELECT path, sha256, name FROM binaries WHERE format = 'jvm-class'",
    ) else {
        return Vec::new();
    };
    let rows: Vec<(String, String, String)> = st
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .ok()
        .map(|it| it.flatten().collect())
        .unwrap_or_default();

    let load_matching = |want: &std::collections::HashSet<String>,
                         loaded: &mut std::collections::HashSet<String>,
                         out: &mut Vec<crate::jvm::ClassFile>| {
        let want_files: std::collections::HashSet<String> = want
            .iter()
            .map(|c| format!("{}.class", c.rsplit('/').next().unwrap_or(c)))
            .collect();
        for (path, sha, name) in &rows {
            if !want_files.contains(name) {
                continue;
            }
            let same_scope = match (&my_jar, crate::jvm::jar::jar_name_from_path(path)) {
                (Some(a), Some(b)) => a.eq_ignore_ascii_case(&b),
                (None, None) => true,
                _ => false,
            };
            if !same_scope {
                continue;
            }
            let Ok(bin) = crate::db::funcs::load_binary(path, sha) else {
                continue;
            };
            let Some(sib) = crate::jvm::parse(&bin.data) else {
                continue;
            };
            if want.contains(&sib.this_class) && loaded.insert(sib.this_class.clone()) {
                out.push(sib);
            }
        }
    };

    let mut loaded: std::collections::HashSet<String> = Default::default();
    loaded.insert(cf.this_class.clone());
    let mut out = Vec::new();
    load_matching(&want_classes, &mut loaded, &mut out);

    // One extra hop for anonymous/inner classes so inlined anonymous methods can also
    // resolve cross-class string decoders or nested enum switch maps.
    let mut hop: std::collections::HashSet<String> = Default::default();
    for sib in &out {
        if sib.this_class.contains('$') {
            for r in crate::jvm::decompile::referenced_class_names(sib) {
                if !loaded.contains(&r) {
                    hop.insert(r);
                }
            }
        }
    }
    if !hop.is_empty() {
        want_classes.extend(hop.iter().cloned());
        load_matching(&hop, &mut loaded, &mut out);
    }
    out
}

fn load_dex_resources(
    obj: &crate::model::Obj,
    full_path: &str,
    db_path: &str,
) -> Option<crate::dex::arsc::ResourceTable> {
    obj.dex()?;
    crate::dex::arsc::ResourceTable::load_sibling_for_dex(full_path)
        .or_else(|| crate::dex::arsc::ResourceTable::load_sibling_for_dex(db_path))
}

fn decompile_with_jvm_pool(
    obj: &crate::model::Obj,
    ctx: &crate::decompile::Ctx,
    address: u64,
    size: u64,
    name: &str,
    jvm_siblings: &[crate::jvm::ClassFile],
    dex_opts: crate::dex::decompile::DecompileOpts<'_>,
) -> Result<crate::decompile::Output, String> {
    if !jvm_siblings.is_empty()
        && let Some(cf) = obj.jvm()
        && let Some(method) = cf
            .methods
            .iter()
            .find(|m| m.code.as_ref().is_some_and(|c| c.code_offset == address))
    {
        let pool: std::collections::HashMap<String, &crate::jvm::ClassFile> = jvm_siblings
            .iter()
            .map(|c| (c.this_class.clone(), c))
            .collect();
        return Ok(crate::decompile::Output {
            text: crate::jvm::decompile::decompile_method_with_pool(cf, method, Some(&pool)),
            map: Vec::new(),
            vars: Vec::new(),
            data: Vec::new(),
            tables: Vec::new(),
            cfg_loops: 0,
            low_sp: None,
            dispatch: Vec::new(),
            decoded: Vec::new(),
        });
    }
    if let Some(dex) = obj.dex()
        && let Some((cls, method)) = dex.method_by_va(address)
    {
        return Ok(crate::decompile::Output {
            text: crate::dex::decompile::decompile_method_with_opts(dex, cls, method, dex_opts),
            map: Vec::new(),
            vars: Vec::new(),
            data: Vec::new(),
            tables: Vec::new(),
            cfg_loops: 0,
            low_sp: None,
            dispatch: Vec::new(),
            decoded: Vec::new(),
        });
    }
    crate::decompile::decompile(obj, ctx, address, size, name)
}

/// What the resources of a binary's libraries say by id (those it needs
/// and those it loads by name, in the project), the first library's
/// first; each library's read once a process.
pub(super) fn dependency_resources(
    conn: &Connection,
    binary_id: i64,
) -> crate::hmap::HashMap<(crate::strings::ResKind, u64), String> {
    type Cache = std::sync::Mutex<
        std::collections::HashMap<
            String,
            std::sync::Arc<crate::hmap::HashMap<(crate::strings::ResKind, u64), String>>,
        >,
    >;
    static CACHE: std::sync::OnceLock<Cache> = std::sync::OnceLock::new();
    let mut out = crate::hmap::HashMap::default();
    let libs: Vec<(String, String, String)> = conn
        .prepare(
            "SELECT DISTINCT b.path, b.sha256, b.format FROM dependencies d JOIN binaries b ON b.id = d.resolved_id
             WHERE d.binary_id = ?1 AND b.id <> ?1 ORDER BY d.id",
        )
        .and_then(|mut st| {
            st.query_map([binary_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<Result<Vec<_>, _>>()
        })
        .unwrap_or_default();
    for (path, sha, format) in libs {
        if !format.starts_with("pe") {
            continue;
        }
        let cache = CACHE.get_or_init(Default::default);
        let hit = cache.lock().ok().and_then(|c| c.get(&sha).cloned());
        let res = match hit {
            Some(r) => r,
            None => {
                let r = std::sync::Arc::new(
                    crate::db::funcs::with_binary(&path, &sha, |obj, _, _| {
                        Ok(crate::strings::resource_texts(obj))
                    })
                    .unwrap_or_default(),
                );
                if let Ok(mut c) = cache.lock() {
                    c.insert(sha.clone(), r.clone());
                }
                r
            }
        };
        for (k, v) in res.iter() {
            out.entry(*k).or_insert_with(|| v.clone());
        }
    }
    out
}

/// `f` again while it fails with the project busy ("database is locked":
/// a read waiting behind another connection's write longer than its
/// busy wait, under load), a few times with a growing pause. A function
/// had been left out of a search's code, now and then, on your computer
/// (the flaky `mcp_calls_not_queued_behind_a_long_one`; change 470).
fn while_busy(mut f: impl FnMut() -> ApiResult) -> ApiResult {
    let mut r = f();
    for k in 1..=6u64 {
        match &r {
            Err((_, m)) if m.contains("database is locked") || m.contains("database is busy") => {
                std::thread::sleep(std::time::Duration::from_millis(100 * k));
                r = f();
            }
            _ => break,
        }
    }
    r
}

/// The JSON for one function's decompiled code.
fn decompiled_json(
    conn: &Connection,
    binary_id: i64,
    id: i64,
    address: u64,
    size: u64,
    p: &Prep,
    out: crate::decompile::Output,
) -> ApiResult {
    let vars: Vec<Value> = out
        .vars
        .iter()
        .map(|v| json!({ "key": v.key, "names": v.names, "type": v.ty, "kind": v.kind, "given": v.given }))
        .collect();
    // The data it names, by how the text writes it: links to the data view.
    let data: Map<String, Value> = out
        .data
        .iter()
        .map(|(t, a)| (t.clone(), json!(format!("{a:x}"))))
        .collect();
    let tables = out.tables.clone();
    // A window or dialog procedure's code for each message and command.
    let dispatch: Vec<Value> = out
        .dispatch
        .iter()
        .map(|h| {
            json!({ "msg": h.msg, "cmd": h.cmd, "calls": h.calls,
                    "addrs": h.addrs.iter().map(|a| format!("{a:x}")).collect::<Vec<_>>() })
        })
        .collect();
    // What its calls decode, run (kept with the code, and put in the
    // strings list when kept).
    let decoded: Vec<Value> = out
        .decoded
        .iter()
        .map(|d| {
            json!({ "at": format!("{:x}", d.at), "by": format!("{:x}", d.by),
                    "data": format!("{:x}", d.data), "text": d.text })
        })
        .collect();
    let (text, map) = with_comments(conn, binary_id, address, size, out)?;
    let map: Vec<Value> = map
        .iter()
        .map(|(a, l)| json!([format!("{a:x}"), l]))
        .collect();
    let links = decompile_links(conn, binary_id, id, &p.names, &p.links, &text)?;
    // Its jump tables: where, how their size was found, how many entries.
    let tables: Vec<Value> = tables
        .iter()
        .map(|(a, how, n)| {
            let how = match how {
                crate::decompile::TableSize::Bound => "bound",
                crate::decompile::TableSize::Given => "given",
                crate::decompile::TableSize::Guessed => "guessed",
            };
            json!({ "jump": format!("{a:x}"), "size": how, "entries": n })
        })
        .collect();
    Ok(json!({
        "text": text, "map": map, "links": links, "vars": vars,
        "data": data, "binary_id": binary_id, "tables": tables, "dispatch": dispatch,
        "decoded": decoded,
        "reanalyzing": crate::db::pending::reanalyzing(conn, binary_id),
    }))
}

/// A function decompiled as C that compiles alone (for Compiler
/// Explorer): with the types, globals and prototypes it uses declared.
/// `GET /api/function/ID/recompile[?server=NAME]`: its decompiled code
/// compiled as the binary was, and the machine code compared (see
/// `recompile`).
pub(super) fn recompile_api(conn: &Connection, id: i64, server: &str) -> ApiResult {
    let (address, binary_id): (i64, i64) = conn
        .query_row(
            "SELECT address, binary_id FROM functions WHERE id = ?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => (404, "no such function".to_string()),
            e => db_err(e),
        })?;
    let server = Some(server).filter(|s| !s.is_empty());
    crate::db::recompile::recompile(
        conn,
        binary_id,
        &crate::db::recompile::RecompileOpts {
            only: Some(address as u64),
            via: server,
            object: None,
            want_source: true,
            keep: None,
            external: None,
        },
    )
}

pub(super) fn compilable(conn: &Connection, id: i64) -> ApiResult {
    let (address, size, binary_id): (i64, i64, i64) = conn
        .query_row(
            "SELECT address, size, binary_id FROM functions WHERE id = ?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .map_err(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => (404, "no such function".to_string()),
            e => db_err(e),
        })?;
    let (text, names) = compilable_unit(conn, binary_id, Some((address as u64, size as u64)))?;
    Ok(json!({ "text": text, "function": names.first() }))
}

/// Functions of a binary (`only` one, or all but import stubs) decompiled
/// as one C file that compiles: the text, and the functions' names.
/// The context's facts for joining a function's pieces (direct call
/// targets, function starts, the pieces the analysis found), as `ctx_for`
/// gives the readable view: C that compiles had been made without them,
/// so a stripped program's chunks and cold parts (Ubuntu's python3: 4,614
/// of 11,325 functions jumped to `(char*)sub_48f1d3 + 0xe` as a call)
/// came out as calls into the middle of another function. Change 598,
/// `KIRE_COMPILABLE_CHUNKS_OFF`.
fn chunk_facts(conn: &Connection, binary_id: i64, sized: &[(u64, u64, String)], ctx: &mut crate::decompile::Ctx) {
    if crate::switches::on("KIRE_COMPILABLE_CHUNKS_OFF") {
        return;
    }
    let Ok(called) = called_set(conn, binary_id) else { return };
    let pieces: crate::hmap::HashMap<u64, u64> = conn
        .prepare(
            "SELECT f.address, w.address FROM functions f JOIN functions w ON w.id = f.piece_of
             WHERE f.binary_id = ?1",
        )
        .and_then(|mut st| {
            st.query_map([binary_id], |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64)))?
                .collect()
        })
        .unwrap_or_default();
    ctx.called = Some(std::sync::Arc::new(move |a| called.contains(&a)));
    let mut starts: Vec<u64> = sized.iter().map(|s| s.0).collect();
    starts.sort_unstable();
    starts.dedup();
    ctx.starts = std::sync::Arc::new(starts);
    // (Not `reroot`: a piece asked for is compiled as itself, not as the
    // function it belongs to, which then ran from the piece's address:
    // gcc Lua's cold parts lost.)
    ctx.pieces = std::sync::Arc::new(pieces);
    ctx.chunks_come_back = true;
}

pub(crate) fn compilable_unit(
    conn: &Connection,
    binary_id: i64,
    only: Option<(u64, u64)>,
) -> Result<(String, Vec<String>), (u16, String)> {
    compilable_unit_asm(conn, binary_id, only, None, false)
}

/// `compilable_unit`, with the functions that would hold an instruction
/// left as asm written to `asm` instead, as assembly (`asmfile`), where
/// they can be; `program_only`: the whole program without the library code
/// linked in and the code the compiler made (`decompile::origins`; change
/// 504), which a comment at the top lists.
pub(crate) fn compilable_unit_asm(
    conn: &Connection,
    binary_id: i64,
    only: Option<(u64, u64)>,
    asm: Option<&std::cell::RefCell<String>>,
    program_only: bool,
) -> Result<(String, Vec<String>), (u16, String)> {
    // (By the binary's kept decompiler, `session`, where there is one: set
    // up for this once, kept. Since change 462.)
    if asm.is_none()
        && !program_only
        && let Some(s) = session(conn, binary_id)
    {
        let (tx, rx) = std::sync::mpsc::channel();
        if s.send(Job::Compilable { only, reply: tx }).is_ok()
            && let Ok(r) = rx.recv()
        {
            return r;
        }
    }
    let (path, sha): (String, String) = conn
        .query_row(
            "SELECT path, sha256 FROM binaries WHERE id = ?1",
            [binary_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => (404, "no such binary".to_string()),
            e => db_err(e),
        })?;
    let funcs = unit_inputs(conn, binary_id)?;
    // (What is library code and what the compiler made, to leave out.)
    let left: crate::hmap::HashMap<u64, (crate::decompile::Origin, String)> = if program_only && only.is_none() {
        binary_origins(conn, binary_id)?
            .into_iter()
            .filter(|(_, o, _)| *o != crate::decompile::Origin::Program)
            .map(|(a, o, w)| (a, (o, w)))
            .collect()
    } else {
        Default::default()
    };
    let (given, sized) = binary_names(conn, binary_id)?;
    let mut names = compilable_names(conn, binary_id, &given);
    if !left.is_empty() {
        library_c_names(conn, binary_id, &left, &mut names);
    }
    let csized = compilable_sized(&names, &sized);
    let known = crate::db::funcs::known_summaries(conn, binary_id);
    let user = crate::db::decls::load(conn, binary_id).map_err(|m| (500, m))?;
    crate::db::funcs::with_binary(&path, &sha, |obj, _, _| {
        let names2 = names.clone();
        let mut ctx = crate::decompile::context_with(
            obj,
            Box::new(move |a| names2.get(&a).cloned()),
            csized.clone(),
        );
        crate::db::funcs::name_ordinals(conn, binary_id, obj, &mut ctx);
        chunk_facts(conn, binary_id, &sized, &mut ctx);
        crate::db::funcs::apply_known(&ctx, known.clone());
        crate::db::decls::apply(&ctx, &user);
        renamed_protos(&ctx, &given, &names);
        ctx.compilable.set(true);
        let (named, data) = unit_names(&funcs, &names, &sized);
        let types = crate::decompile::UnitTypes::new(&ctx, &named, &data);
        let env = UnitEnv { obj, ctx: &ctx, funcs: &funcs, names: &names, types: &types };
        unit_with(&env, only, asm, &left).map_err(|(_, m)| m)
    })
    .map_err(|msg| (409, msg))
}

/// The assembly file's start for a binary (`asmfile::header`).
pub(crate) fn asm_header(conn: &Connection, binary_id: i64) -> Option<String> {
    let (path, sha): (String, String) = conn
        .query_row("SELECT path, sha256 FROM binaries WHERE id = ?1", [binary_id], |r| Ok((r.get(0)?, r.get(1)?)))
        .ok()?;
    crate::db::funcs::with_binary(&path, &sha, |obj, _, _| Ok(crate::db::asmfile::header(obj))).ok()
}

/// `compilable_unit`'s answer: the unit and the names of the functions in
/// it, or why not.
type UnitResult = Result<(String, Vec<String>), (u16, String)>;

/// In the program's own code as one C file (`export-c` without `--all`),
/// the library functions left out called by their C names (`strncmp`, not
/// `sub_41e2e0`; change 511): the new build's C library supplies them, and
/// they get the library's prototypes. Only names that are C identifiers
/// (32-bit x86's leading `_` taken off; not C++'s or `stdcall`'s decorated
/// names), each once, none a name the program's functions have.
/// `KIRE_LIBRARY_CALLS_BY_ADDRESS`.
fn library_c_names(
    conn: &Connection,
    binary_id: i64,
    left: &crate::hmap::HashMap<u64, (crate::decompile::Origin, String)>,
    names: &mut std::collections::HashMap<u64, String>,
) {
    if crate::switches::on("KIRE_LIBRARY_CALLS_BY_ADDRESS") {
        return;
    }
    let x86 = conn
        .query_row("SELECT arch FROM binaries WHERE id = ?1", [binary_id], |r| r.get::<_, String>(0))
        .is_ok_and(|a| a == "i386");
    let mut matched: Vec<(u64, String)> = Vec::new();
    if let Ok(mut st) = conn.prepare(
        "SELECT address, matched_name FROM functions WHERE binary_id = ?1 AND matched_name IS NOT NULL AND matched_from IS NULL",
    ) && let Ok(rows) = st.query_map([binary_id], |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, String>(1)?)))
    {
        matched = rows.flatten().collect();
    }
    let c_name = |n: &str| -> Option<String> {
        let n = if x86 { n.strip_prefix('_')? } else { n };
        let ok = n.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        ok.then(|| n.to_string())
    };
    let taken: std::collections::HashSet<String> =
        names.iter().filter(|(a, _)| !left.contains_key(a)).map(|(_, n)| n.clone()).collect();
    let mut count: std::collections::HashMap<String, usize> = Default::default();
    let wanted: Vec<(u64, String)> = matched
        .into_iter()
        .filter(|(a, _)| matches!(left.get(a), Some((crate::decompile::Origin::Library, _))))
        .filter_map(|(a, n)| c_name(&n).map(|c| (a, c)))
        .filter(|(_, c)| !taken.contains(c))
        .collect();
    for (_, c) in &wanted {
        *count.entry(c.clone()).or_default() += 1;
    }
    for (a, c) in wanted {
        if count[&c] == 1 && names.contains_key(&a) {
            names.insert(a, c);
        }
    }
}

/// Each function's address, origin and why (`binary_origins`).
pub(crate) type Origins = Vec<(u64, crate::decompile::Origin, String)>;

/// Where each function of a binary comes from (`decompile::origins`):
/// the program's own code, library code linked in, or code the compiler
/// made, with why; by address (change 510).
pub(crate) fn binary_origins(
    conn: &Connection,
    binary_id: i64,
) -> Result<Origins, (u16, String)> {
    let (path, sha): (String, String) = conn
        .query_row("SELECT path, sha256 FROM binaries WHERE id = ?1", [binary_id], |r| Ok((r.get(0)?, r.get(1)?)))
        .map_err(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => (404, "no such binary".to_string()),
            e => db_err(e),
        })?;
    let funcs = unit_inputs(conn, binary_id)?;
    let sigs: std::collections::HashMap<u64, u64> = {
        let mut st = conn
            .prepare("SELECT address, sig FROM functions WHERE binary_id = ?1 AND sig IS NOT NULL")
            .map_err(db_err)?;
        st.query_map([binary_id], |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64)))
            .map_err(db_err)?
            .filter_map(Result::ok)
            .collect()
    };
    let callees = call_edges(conn, binary_id)?;
    let (names, sized) = binary_names(conn, binary_id)?;
    crate::db::funcs::with_binary(&path, &sha, |obj, _, _| {
        let ctx = crate::decompile::context_with(obj, Box::new(move |a| names.get(&a).cloned()), sized.clone());
        let with_sigs: Vec<(u64, Option<u64>)> =
            funcs.iter().filter(|f| !f.2).map(|f| (f.0, sigs.get(&f.0).copied())).collect();
        let mut of = crate::decompile::origins(obj, &ctx, &with_sigs, &callees);
        Ok(with_sigs
            .iter()
            .map(|(a, _)| match of.remove(a) {
                Some((o, w)) => (*a, o, w),
                None => (*a, crate::decompile::Origin::Program, String::new()),
            })
            .collect())
    })
    .map_err(|msg| (409, msg))
}

/// `/api/binary/ID/origins`: `binary_origins` as JSON.
pub(super) fn origins_json(conn: &Connection, binary_id: i64) -> Result<Value, (u16, String)> {
    let all = binary_origins(conn, binary_id)?;
    let mut count = std::collections::BTreeMap::new();
    for (_, o, _) in &all {
        *count.entry(o.word()).or_insert(0usize) += 1;
    }
    Ok(json!({
        "counts": count,
        "functions": all.iter().map(|(a, o, w)| json!({ "address": format!("{a:#x}"), "origin": o.word(), "why": w })).collect::<Vec<_>>(),
    }))
}

/// The functions each function of a binary calls or jumps to (direct
/// calls to its own functions), by address.
fn call_edges(conn: &Connection, binary_id: i64) -> Result<crate::hmap::HashMap<u64, Vec<u64>>, (u16, String)> {
    let mut st = conn
        .prepare(
            "SELECT f.address, g.address FROM calls c JOIN functions f ON f.id = c.caller_id \
             JOIN functions g ON g.id = c.callee_id WHERE c.binary_id = ?1 AND g.import_name IS NULL",
        )
        .map_err(db_err)?;
    let mut out: crate::hmap::HashMap<u64, Vec<u64>> = Default::default();
    for r in st
        .query_map([binary_id], |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64)))
        .map_err(db_err)?
        .flatten()
    {
        out.entry(r.0).or_default().push(r.1);
    }
    Ok(out)
}

/// The binary's functions for `compilable_unit`: address, size, whether an
/// import stub; by address.
type UnitFuncs = Vec<(u64, u64, bool)>;

/// `UnitFuncs` read from the project.
fn unit_inputs(conn: &Connection, binary_id: i64) -> Result<UnitFuncs, (u16, String)> {
    let mut st = conn
        .prepare("SELECT address, size, import_name IS NOT NULL FROM functions WHERE binary_id = ?1 ORDER BY address")
        .map_err(db_err)?;
    st.query_map([binary_id], |r| {
        Ok((
            r.get::<_, i64>(0)? as u64,
            r.get::<_, i64>(1)? as u64,
            r.get::<_, bool>(2)?,
        ))
    })
    .map_err(db_err)?
    .collect::<Result<_, _>>()
    .map_err(db_err)
}

/// The functions by name and the data, for `compilable_unit`'s types
/// (`decompile::UnitTypes`).
type NamedAndData = (Vec<(String, u64)>, Vec<(u64, u64, String)>);

fn unit_names(
    funcs: &UnitFuncs,
    names: &std::collections::HashMap<u64, String>,
    sized: &[(u64, u64, String)],
) -> NamedAndData {
    let starts: std::collections::HashSet<u64> = funcs.iter().map(|f| f.0).collect();
    let data: Vec<(u64, u64, String)> = sized
        .iter()
        .filter(|d| !starts.contains(&d.0))
        .cloned()
        .collect();
    let named: Vec<(String, u64)> = funcs
        .iter()
        .map(|f| (names.get(&f.0).cloned().unwrap_or_else(|| format!("sub_{:x}", f.0)), f.0))
        .collect();
    (named, data)
}

struct UnitEnv<'a, 'b> {
    obj: &'a crate::model::Obj<'b>,
    ctx: &'a crate::decompile::Ctx<'b>,
    funcs: &'a UnitFuncs,
    names: &'a std::collections::HashMap<u64, String>,
    types: &'a crate::decompile::UnitTypes,
}

/// `compilable_unit` with the decompiler set up: the functions (`only`, or
/// all but import stubs) decompiled, and the unit.
fn unit_with(
    env: &UnitEnv<'_, '_>,
    only: Option<(u64, u64)>,
    asm: Option<&std::cell::RefCell<String>>,
    // Functions left out (library code, the compiler's), with why.
    left: &crate::hmap::HashMap<u64, (crate::decompile::Origin, String)>,
) -> Result<(String, Vec<String>), (u16, String)> {
    let UnitEnv { obj, ctx, funcs, names, types } = *env;
    let name_of = |a: u64| {
        names
            .get(&a)
            .cloned()
            .unwrap_or_else(|| format!("sub_{a:x}"))
    };
    let todo: Vec<(u64, u64)> = match only {
        Some(f) => vec![f],
        None => funcs
            .iter()
            .filter(|f| !f.2 && f.1 > 0 && !left.contains_key(&f.0))
            .map(|f| (f.0, f.1))
            .collect(),
    };
    let mut texts = Vec::new();
    let addrs: Vec<u64> = todo.iter().map(|f| f.0).collect();
    let mut done = Vec::new();
    let list: Vec<(u64, u64, String)> = todo
        .iter()
        .map(|&(a, size)| (a, size, name_of(a)))
        .collect();
    let t0 = std::time::Instant::now();
    let results = crate::decompile::decompile_many(obj, ctx, &list);
    if crate::switches::on("KIRE_EXPORT_TIME") {
        eprintln!(
            "decompiled {} in {:.1}s",
            list.len(),
            t0.elapsed().as_secs_f64()
        );
    }
    let image = crate::db::asmfile::Image::of(obj);
    let starts: std::collections::HashSet<u64> = funcs.iter().map(|f| f.0).collect();
    let symbol = |a: u64| -> Option<String> {
        if !starts.contains(&a) {
            return None;
        }
        Some(crate::db::asmfile::decorated(obj, ctx, a, &name_of(a)))
    };
    for ((a, size, name), r) in list.iter().zip(results) {
        match r {
            // Kept as assembly: a function whose C would hold an
            // instruction left as asm (change 492).
            Ok(text)
                if let Some(out) = asm
                    && (text.lines().any(|l| l.trim_start().starts_with("__asm(\""))
                        || crate::decompile::kept_as_asm_note(&text)) =>
            {
                match crate::db::asmfile::function(obj, *a, *size, &symbol(*a).unwrap_or(name.clone()), &symbol, &image) {
                    Ok(s) => {
                        let mut o = out.borrow_mut();
                        o.push_str(&format!("\n/* {name} at {a:#x} */\n"));
                        o.push_str(&s);
                        texts.push(format!("// {name} at {a:#x}: kept as assembly, in the assembly file\n"));
                        done.push(name.clone());
                    }
                    Err(why) => {
                        out.borrow_mut().push_str(&format!("\n/* {name} at {a:#x}: left in C with its asm: {} */\n", why.replace("*/", "* /")));
                        texts.push(text);
                        done.push(name.clone());
                    }
                }
            }
            Ok(text) => {
                texts.push(text);
                done.push(name.clone());
            }
            // One function alone: its error. Of the whole program: a
            // comment says it is left out.
            Err(e) if only.is_some() => return Err((409, e)),
            Err(e) => texts.push(format!("// {name} at {a:#x}: not decompiled: {e}\n")),
        }
    }
    let t0 = std::time::Instant::now();
    // (One function: with its file's types, which `decompile_many` gave it
    // in a context of its own; the whole program: in one unit, with the
    // types as set. Change 744.)
    match only {
        Some((a, _)) => ctx.enter_fn(a),
        None => ctx.enter_base(),
    }
    let unit = if only.is_some() {
        crate::decompile::compilable_with(ctx, types, &texts)
    } else {
        crate::decompile::compilable_program(ctx, types, &addrs, &texts)
    };
    if crate::switches::on("KIRE_EXPORT_TIME") {
        eprintln!("unit in {:.1}s", t0.elapsed().as_secs_f64());
    }
    // What was left out, said first: the program's calls to it stay, as
    // calls to functions declared, not defined (change 504).
    let unit = if left.is_empty() {
        unit
    } else {
        let mut l: Vec<(&u64, &(crate::decompile::Origin, String))> = left.iter().collect();
        l.sort_by_key(|x| *x.0);
        let n_lib = l.iter().filter(|x| x.1.0 == crate::decompile::Origin::Library).count();
        let mut head = format!(
            "/* Left out: {} functions of library code linked in (its C library and runtime, by their code)\n   and {} the compiler made (exception handling funclets and stubs); `export-c --all` keeps them.\n",
            n_lib,
            l.len() - n_lib
        );
        for (a, (_, why)) in l {
            head.push_str(&format!("   {} at {a:#x}: {}\n", name_of(*a), why.replace("*/", "* /")));
        }
        head.push_str("*/\n\n");
        head + &unit
    };
    Ok((unit, done))
}

/// A function alone as C that compiles: (address, name, the unit or why
/// it couldn't be decompiled).
pub(crate) type Unit = (u64, String, Result<String, String>);

/// Each function of a binary (but import stubs) alone as C that compiles
/// (or why it couldn't be decompiled): (address, name, the unit).
pub(crate) fn compilable_each(
    conn: &Connection,
    binary_id: i64,
) -> Result<Vec<Unit>, (u16, String)> {
    let only: Option<(u64, u64)> = None;
    let (path, sha): (String, String) = conn
        .query_row(
            "SELECT path, sha256 FROM binaries WHERE id = ?1",
            [binary_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => (404, "no such binary".to_string()),
            e => db_err(e),
        })?;
    // The functions (address, size, an import stub), and the data.
    let funcs: Vec<(u64, u64, bool)> = {
        let mut st = conn
            .prepare("SELECT address, size, import_name IS NOT NULL FROM functions WHERE binary_id = ?1 ORDER BY address")
            .map_err(db_err)?;
        st.query_map([binary_id], |r| {
            Ok((
                r.get::<_, i64>(0)? as u64,
                r.get::<_, i64>(1)? as u64,
                r.get::<_, bool>(2)?,
            ))
        })
        .map_err(db_err)?
        .collect::<Result<_, _>>()
        .map_err(db_err)?
    };
    let (given, sized) = binary_names(conn, binary_id)?;
    let names = compilable_names(conn, binary_id, &given);
    let csized = compilable_sized(&names, &sized);
    let starts: std::collections::HashSet<u64> = funcs.iter().map(|f| f.0).collect();
    let data: Vec<(u64, u64, String)> = sized
        .iter()
        .filter(|d| !starts.contains(&d.0))
        .cloned()
        .collect();
    let name_of = |a: u64| {
        names
            .get(&a)
            .cloned()
            .unwrap_or_else(|| format!("sub_{a:x}"))
    };
    let named: Vec<(String, u64)> = funcs.iter().map(|f| (name_of(f.0), f.0)).collect();
    let todo: Vec<(u64, u64)> = match only {
        Some(f) => vec![f],
        None => funcs
            .iter()
            .filter(|f| !f.2 && f.1 > 0)
            .map(|f| (f.0, f.1))
            .collect(),
    };
    let known = crate::db::funcs::known_summaries(conn, binary_id);
    let user = crate::db::decls::load(conn, binary_id).map_err(|m| (500, m))?;
    crate::db::funcs::with_binary(&path, &sha, |obj, _, _| {
        let cnames = names.clone();
        let mut ctx = crate::decompile::context_with(
            obj,
            Box::new(move |a| cnames.get(&a).cloned()),
            csized.clone(),
        );
        crate::db::funcs::name_ordinals(conn, binary_id, obj, &mut ctx);
        chunk_facts(conn, binary_id, &sized, &mut ctx);
        crate::db::funcs::apply_known(&ctx, known.clone());
        crate::db::decls::apply(&ctx, &user);
        renamed_protos(&ctx, &given, &names);
        // (`KIRE_RECOMPILE_READABLE`: each function as the readable view
        // prints it, in the same units, to compile and run beside the
        // binary's: where it compiles, whether what people read does what
        // the binary does. Change 537.)
        ctx.compilable.set(!crate::switches::on("KIRE_RECOMPILE_READABLE"));
        ctx.alone.set(true);
        // (A piece of another function that branches back into it, a
        // cold part the analysis found as a function of its own: not a
        // function to compile and run alone, it runs in its function's
        // frame and is compiled as part of it. Python's `sub_42405b`
        // jumping back into `sub_63bd80`. Change 600,
        // `KIRE_COMPILE_COLD_PIECES`.)
        let sizes: crate::hmap::HashMap<u64, u64> = funcs.iter().map(|f| (f.0, f.1)).collect();
        let x64 = obj.arch == crate::model::Arch::X86_64;
        let x86 = x64 || obj.arch == crate::model::Arch::X86;
        let cold_piece = |a: u64, size: u64| -> bool {
            if !x86 || crate::switches::on("KIRE_COMPILE_COLD_PIECES") {
                return false;
            }
            let Some(&w) = ctx.pieces.get(&a) else { return false };
            let Some(&wsize) = sizes.get(&w) else { return false };
            (ctx.code_from)(a, size as usize).is_some_and(|b| crate::decompile::comes_back(&b, a, x64, w, wsize))
        };
        let list: Vec<(u64, u64, String)> = todo
            .iter()
            .filter(|&&(a, size)| !cold_piece(a, size))
            .map(|&(a, size)| (a, size, name_of(a)))
            .collect();
        let t0 = std::time::Instant::now();
        let results = crate::decompile::decompile_many(obj, &ctx, &list);
        if crate::switches::on("KIRE_EXPORT_TIME") {
            eprintln!(
                "decompiled {} in {:.1}s",
                list.len(),
                t0.elapsed().as_secs_f64()
            );
        }
        let texts: Vec<String> = results
            .iter()
            .filter_map(|r| r.as_ref().ok().cloned())
            .collect();
        let addrs: Vec<u64> = list
            .iter()
            .zip(&results)
            .filter(|(_, r)| r.is_ok())
            .map(|(f, _)| f.0)
            .collect();
        let mut units = crate::decompile::compilable_many_at(&ctx, &texts, &addrs, &named, &data).into_iter();
        let mut out = Vec::new();
        for ((a, _, name), r) in list.iter().zip(results) {
            let unit = match r {
                Ok(_) => Ok(units.next().unwrap_or_default()),
                Err(e) => Err(e),
            };
            out.push((*a, name.clone(), unit));
        }
        Ok(out)
    })
    .map_err(|msg| (409, msg))
}

/// A binary's loaded sections that aren't code: (address, size).
pub(super) fn data_sections(conn: &Connection, binary_id: i64) -> Result<Vec<(u64, u64)>, (u16, String)> {
    let mut st = conn
        .prepare_cached("SELECT vma, size, flags FROM sections WHERE binary_id = ?1")
        .map_err(db_err)?;
    let rows: Vec<(i64, i64, String)> = st
        .query_map([binary_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .map_err(db_err)?
        .collect::<Result<_, _>>()
        .map_err(db_err)?;
    Ok(rows
        .into_iter()
        .filter(|(_, _, f)| f.contains("ALLOC") && !f.contains("CODE"))
        .map(|(v, n, _)| (v as u64, n as u64))
        .collect())
}

/// The functions the decompiled text names, by the name it uses: the
/// binary's functions, and the functions in other binaries its imports
/// reach.
fn decompile_links(
    conn: &Connection,
    binary_id: i64,
    id: i64,
    names: &std::collections::HashMap<u64, String>,
    by_name: &Links,
    text: &str,
) -> Result<Map<String, Value>, (u16, String)> {
    let mut links = Map::new();
    // Identifiers in the text (with `::`).
    let mut words: std::collections::HashSet<&str> = std::collections::HashSet::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        if c.is_ascii_alphabetic() || c == b'_' || c == b'~' {
            let st = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric()
                    || matches!(bytes[i], b'_' | b'~' | b'.' | b'$' | b'@')
                    || (bytes[i] == b':' && bytes.get(i + 1) == Some(&b':')))
            {
                i += if bytes[i] == b':' { 2 } else { 1 };
            }
            words.insert(&text[st..i]);
        } else {
            i += 1;
        }
    }
    // The binary's functions, by the name the decompiler gave them: each
    // word looked up (`by_name`, the first by address but this one), or
    // with KIRE_LINKS_EACH every function read and its name looked for.
    if !crate::switches::on("KIRE_LINKS_EACH") {
        let mut found: Vec<(&str, i64)> = words
            .iter()
            .filter_map(|w| Some((*w, *by_name.get(*w)?.iter().find(|&&f| f != id)?)))
            .collect();
        found.sort_unstable();
        for (n, fid) in found {
            links.insert(n.to_string(), json!(fid));
        }
    } else {
        let mut st = conn
            .prepare_cached("SELECT address, id FROM functions WHERE binary_id = ?1")
            .map_err(db_err)?;
        let fns = st
            .query_map([binary_id], |r| {
                Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)?))
            })
            .map_err(db_err)?;
        for (a, fid) in fns.flatten() {
            if fid != id
                && let Some(n) = names.get(&a)
                && words.contains(n.as_str())
            {
                links.entry(n.clone()).or_insert(json!(fid));
            }
        }
    }
    // Imports: the function in the library that provides them.
    let callees_list = crate::db::funcs::callees(conn, id, 5000).map_err(db_err)?;
    for c in &callees_list {
        let Some(r) = c.remote.as_ref() else { continue };
        let mut ns: Vec<String> = Vec::new();
        if let Some(imp) = &c.import {
            if let Some((lib, sym)) = imp.split_once('!') {
                ns.push(sym.to_string());
                if let Some(ord) = sym.strip_prefix('#').and_then(|s| s.parse::<u64>().ok())
                    && let Some(ord_name) = crate::decompile::looked_up::ordinal_name(lib, ord)
                {
                    ns.push(ord_name);
                }
            } else {
                ns.push(imp.clone());
                // Dalvik JNI import `Java_pkg_Class_method`: also link the unmangled
                // short Java method name (e.g. `nTransformMasterKey`, `this.nUpdate`)
                // so clicking the call inside decompiled Java jumps straight to the `.so`.
                if let Some(rest) = imp.strip_prefix("Java_") {
                    let base = rest.split("__").next().unwrap_or(rest);
                    let unescaped = base.replace("_1", "\x01");
                    let segs: Vec<&str> = unescaped.split('_').collect();
                    if let Some(m) = segs.last().filter(|s| !s.is_empty()) {
                        let mname = m.replace('\x01', "_");
                        ns.push(mname.clone());
                        ns.push(format!("this.{mname}"));
                        if segs.len() >= 2 {
                            let cls = segs[segs.len() - 2].replace('\x01', "_");
                            ns.push(format!("{cls}.{mname}"));
                        }
                    }
                }
            }
        }
        if !r.label.is_empty() && !r.label.starts_with('#') {
            ns.push(r.label.clone());
        }
        if let Some(t) = c.target
            && let Some(n) = names.get(&(t as u64))
        {
            ns.push(n.clone());
        }
        for n in ns {
            if words.contains(n.as_str()) {
                links.insert(n, json!(r.id));
            }
        }
    }
    // Methods called as the object's (`this->m_pState->SetAlias()`): by the
    // method's own name, `->SetAlias`, with its whole name, where one
    // function called here has it. Change 1086.
    let mut methods: std::collections::HashMap<String, Option<(i64, String)>> = std::collections::HashMap::new();
    for c in &callees_list {
        let Some(n) = c.target.and_then(|t| names.get(&(t as u64))) else { continue };
        let (Some(f), Some((_, last))) = (c.remote.as_ref().or(c.local.as_ref()), crate::decompile::last_scope(n)) else {
            continue;
        };
        if f.id == id || !words.iter().any(|w| w.rsplit('.').next() == Some(last.split('<').next().unwrap_or(last))) {
            continue;
        }
        let last = last.split('<').next().unwrap_or(last);
        methods
            .entry(format!("->{last}"))
            .and_modify(|m| {
                if m.as_ref().is_some_and(|m| m.0 != f.id) {
                    *m = None;
                }
            })
            .or_insert_with(|| Some((f.id, n.clone())));
    }
    for (k, m) in methods {
        if let Some((f, n)) = m {
            links.insert(k, json!([f, n]));
        }
    }
    // JVM `.class` binaries:
    // - Same-class methods: match bare `method`, `this.method`, or `ThisClass.method`
    //   (never arbitrary `otherVar.method`).
    // - Resolved cross-class callees of this function: match `Cls.method` and, when
    //   unambiguous among this function's callees, `<var>.method` (excluding `this.method`).
    // - Other JVM classes in the project: only match when the word explicitly qualifies
    //   the class name (`Cls`, `pkg.Cls`, `Cls.method`, `pkg.Cls.method`).
    let is_jvm: bool = conn
        .query_row(
            "SELECT format = 'jvm-class' FROM binaries WHERE id = ?1",
            [binary_id],
            |r| r.get(0),
        )
        .unwrap_or(false);
    if is_jvm {
        for (full, fids) in by_name {
            let Some((cls, method)) = full.rsplit_once('.') else {
                continue;
            };
            let Some(&fid) = fids.iter().find(|&&f| f != id) else {
                continue;
            };
            if method == "<init>" || method == "<clinit>" {
                continue;
            }
            let this_m = format!("this.{method}");
            let cls_m = format!("{cls}.{method}");
            let dot_cls_m = format!(".{cls}.{method}");
            for &w in &words {
                if w == method || w == this_m || w == cls_m || w.ends_with(&dot_cls_m) {
                    links.entry(w.to_string()).or_insert(json!(fid));
                }
            }
        }
        // Resolved callees of this function (e.g. `it.totalCents` -> `Item.totalCents`).
        let mut callee_by_method: std::collections::HashMap<&str, Option<i64>> = Default::default();
        for c in &callees_list {
            let Some(r) = c.remote.as_ref() else { continue };
            let Some((cls, method)) = r.label.rsplit_once('.') else {
                continue;
            };
            if method == "<init>" || method == "<clinit>" {
                continue;
            }
            let cls_m = format!("{cls}.{method}");
            let dot_cls_m = format!(".{cls}.{method}");
            for &w in &words {
                if w == cls_m || w.ends_with(&dot_cls_m) {
                    links.entry(w.to_string()).or_insert(json!(r.id));
                }
            }
            callee_by_method
                .entry(method)
                .and_modify(|slot| {
                    if *slot != Some(r.id) {
                        *slot = None;
                    }
                })
                .or_insert(Some(r.id));
        }
        for (method, unique_fid) in callee_by_method {
            let Some(fid) = unique_fid else { continue };
            let dot_method = format!(".{method}");
            let this_m = format!("this.{method}");
            for &w in &words {
                if w != this_m && w.ends_with(&dot_method) {
                    links.entry(w.to_string()).or_insert(json!(fid));
                }
            }
        }
        // Explicitly qualified cross-class constructors and static calls.
        if let Ok(mut st) = conn.prepare_cached(
            "SELECT f.name, f.id FROM functions f
             JOIN binaries b ON b.id = f.binary_id
             WHERE b.format = 'jvm-class' AND f.binary_id != ?1 AND f.name IS NOT NULL",
        ) && let Ok(rows) = st.query_map([binary_id], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
        }) {
            for (other_name, other_fid) in rows.flatten() {
                let Some((cls, method)) = other_name.rsplit_once('.') else {
                    continue;
                };
                if method == "<init>" {
                    let dot_cls = format!(".{cls}");
                    for &w in &words {
                        if w == cls || w.ends_with(&dot_cls) {
                            links.entry(w.to_string()).or_insert(json!(other_fid));
                        }
                    }
                } else if method != "<clinit>" {
                    let cls_m = format!("{cls}.{method}");
                    let dot_cls_m = format!(".{cls}.{method}");
                    for &w in &words {
                        if w == cls_m || w.ends_with(&dot_cls_m) {
                            links.entry(w.to_string()).or_insert(json!(other_fid));
                        }
                    }
                }
            }
        }
    }
    // Python `.pyc` binaries: link method calls (`c.inc`, `self.describe`, `def inc`)
    // to their qualified `Class.method` code objects, and cross-`.pyc` functions/classes
    // across modules in the same project.
    let is_pyc: bool = conn
        .query_row(
            "SELECT format LIKE 'python-%-pyc' FROM binaries WHERE id = ?1",
            [binary_id],
            |r| r.get(0),
        )
        .unwrap_or(false);
    if is_pyc {
        for (full, fids) in by_name {
            let Some((_, method)) = full.rsplit_once('.') else {
                continue;
            };
            let Some(&fid) = fids.iter().find(|&&f| f != id) else {
                continue;
            };
            let dot_method = format!(".{method}");
            for &w in &words {
                if w == method || w.ends_with(&dot_method) {
                    links.entry(w.to_string()).or_insert(json!(fid));
                }
            }
        }
        if let Ok(mut st) = conn.prepare_cached(
            "SELECT f.name, f.id FROM functions f
             JOIN binaries b ON b.id = f.binary_id
             WHERE b.format LIKE 'python-%-pyc' AND f.binary_id != ?1
               AND f.name IS NOT NULL AND f.name != '<module>'",
        ) && let Ok(rows) = st.query_map([binary_id], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
        }) {
            for (other_name, other_fid) in rows.flatten() {
                let short = other_name
                    .rsplit_once('.')
                    .map(|(_, m)| m)
                    .unwrap_or(other_name.as_str());
                let dot_short = format!(".{short}");
                for &w in &words {
                    if w == other_name || w == short || w.ends_with(&dot_short) {
                        links.entry(w.to_string()).or_insert(json!(other_fid));
                    }
                }
            }
        }
    }
    Ok(links)
}

/// The function's basic blocks and how they connect, for its graph and
/// for marking them in the disassembly.
pub(super) fn function_graph(conn: &Connection, id: i64) -> ApiResult {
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
    // (By the binary's kept decompiler, `session`, where there is one.)
    let kept = session(conn, binary_id).and_then(|s| {
        let (tx, rx) = std::sync::mpsc::channel();
        s.send(Job::Graph { address: address as u64, size: size as u64, reply: tx }).ok()?;
        rx.recv().ok()
    });
    let blocks = if let Some(b) = kept {
        b.map_err(|msg| (409, msg))?
    } else {
        graph_alone(conn, binary_id, &path, &sha, address, size)?
    };
    let blocks: Vec<Value> = blocks
        .iter()
        .map(|b| {
            json!({
                "start": format!("{:x}", b.start),
                "addrs": b.addrs.iter().map(|a| format!("{a:x}")).collect::<Vec<_>>(),
                "succs": b.succs.iter().map(|(t, k)| json!([format!("{t:x}"), k])).collect::<Vec<_>>(),
                "end": b.end,
                "reached": b.reached,
            })
        })
        .collect();
    Ok(json!({ "blocks": blocks }))
}

/// `function_graph`'s blocks with a decompiler set up for it alone.
fn graph_alone(
    conn: &Connection,
    binary_id: i64,
    path: &str,
    sha: &str,
    address: i64,
    size: i64,
) -> Result<Vec<crate::decompile::GraphBlock>, (u16, String)> {
    let (names, sized) = binary_names(conn, binary_id)?;
    let known = crate::db::funcs::known_summaries(conn, binary_id);
    crate::db::funcs::with_binary(path, sha, |obj, _, _| {
        let ctx =
            crate::decompile::context_with(obj, Box::new(move |a| names.get(&a).cloned()), sized);
        crate::db::funcs::apply_known(&ctx, known);
        crate::decompile::graph(obj, &ctx, address as u64, size as u64)
    })
    .map_err(|msg| (409, msg))
}

/// How close the decompiled code is to the function's source.
pub(super) fn compare(conn: &Connection, id: i64) -> ApiResult {
    let binary_id: i64 = conn
        .query_row("SELECT binary_id FROM functions WHERE id = ?1", [id], |r| {
            r.get(0)
        })
        .map_err(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => (404, "no such function".to_string()),
            e => db_err(e),
        })?;
    let list = crate::db::check::score_binary(
        conn,
        binary_id,
        Some(&[id]),
        SOURCE_DIRS.get().map(Vec::as_slice).unwrap_or(&[]),
        false,
    )
    .map_err(|msg| (409, msg))?;
    Ok(match list.into_iter().next() {
        None => json!({ "available": false }),
        Some(s) => match s.result {
            Ok(sc) => json!({ "available": true, "file": s.file, "scores": sc.to_json() }),
            Err(msg) => json!({ "available": true, "file": s.file, "error": msg }),
        },
    })
}

type CommentedCode = (String, Vec<(u64, u32)>);

/// The decompiled text with the comments people added: the function's
/// after the header comments, each instruction's before the line it is
/// on.
fn with_comments(
    conn: &Connection,
    binary_id: i64,
    address: u64,
    size: u64,
    out: crate::decompile::Output,
) -> Result<CommentedCode, (u16, String)> {
    let comments = crate::db::notes::comments_in(
        conn,
        binary_id,
        address,
        address.saturating_add(size.max(1)),
    )
    .map_err(|m| (500, m))?;
    if comments.is_empty() {
        return Ok((out.text, out.map));
    }
    let lines: Vec<&str> = out.text.lines().collect();
    // Line (1-based) -> comment lines to put before it.
    let mut before: std::collections::BTreeMap<u32, Vec<String>> = Default::default();
    let header = lines.iter().take_while(|l| l.starts_with("//")).count() as u32;
    for (a, scope, text) in &comments {
        let (line, indent) = if scope == "function" {
            (header + 1, String::new())
        } else {
            let Some(&(_, l)) = out.map.iter().find(|m| m.0 == *a) else {
                continue;
            };
            let ind: String = lines
                .get(l as usize - 1)
                .map(|t| t.chars().take_while(|c| *c == ' ').collect())
                .unwrap_or_default();
            (l, ind)
        };
        before
            .entry(line)
            .or_default()
            .extend(text.lines().map(|t| format!("{indent}// {t}")));
    }
    let mut text = String::new();
    let mut new_no: Vec<u32> = Vec::with_capacity(lines.len() + 1);
    let mut n = 0u32;
    for (i, l) in lines.iter().enumerate() {
        if let Some(extra) = before.get(&(i as u32 + 1)) {
            for e in extra {
                text.push_str(e);
                text.push('\n');
                n += 1;
            }
        }
        text.push_str(l);
        text.push('\n');
        n += 1;
        new_no.push(n);
    }
    let map = out
        .map
        .iter()
        .map(|&(a, l)| (a, new_no.get(l as usize - 1).copied().unwrap_or(l)))
        .collect();
    Ok((text, map))
}
