//! What people tell the decompiler about types, kept in the project:
//!
//! - **declarations:** C declarations for the whole project (structs,
//!   unions, enums, typedefs, and prototypes of functions by name, for
//!   imports and named functions of any binary);
//! - **prototypes:** of one function of a binary (by its address), which
//!   also name it;
//! - **variables:** names and types for a function's stack variables and
//!   registers.
//!
//! Like names and comments, prototypes and variables are keyed by the
//! binary's SHA-256, so they survive adding the binary again.

use crate::hmap::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use rusqlite::{Connection, OptionalExtension, params};

use crate::decompile::ctypes::{self, Abi, TypeEnv};
use crate::decompile::proto::Proto;

fn e(err: rusqlite::Error) -> String {
    err.to_string()
}

/// The project's declarations (empty if none).
pub fn declarations(conn: &Connection) -> Result<(String, Option<String>), String> {
    Ok(conn
        .query_row(
            "SELECT text, updated FROM user_declarations WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, Some(r.get(1)?))),
        )
        .optional()
        .map_err(e)?
        .unwrap_or_default())
}

/// Replace the project's declarations; the problems found in them (the
/// declarations with problems are left out until they are fixed).
pub fn set_declarations(conn: &Connection, text: &str) -> Result<Vec<ctypes::DeclError>, String> {
    if text.len() > 1 << 20 {
        return Err("the declarations are too long (at most 1 MB)".into());
    }
    let (old, _) = declarations(conn)?;
    if old == text {
        let (_, errors) = ctypes::parse_header(text, Abi::new(8, false), &TypeEnv::default());
        return Ok(errors);
    }
    super::pending::record(
        conn,
        None,
        None,
        super::pending::Kind::Declarations,
        Some(&old),
    )?;
    // The kept code that mentions what changed dropped, the rest kept.
    super::kept::targeted(conn, |conn| {
        if text.trim().is_empty() {
            conn.execute("DELETE FROM user_declarations", [])
                .map_err(e)?;
        } else {
            conn.execute(
                "INSERT INTO user_declarations(id, text, updated) VALUES (1, ?1, ?2)
                 ON CONFLICT(id) DO UPDATE SET text = excluded.text, updated = excluded.updated",
                params![text, super::now()],
            )
            .map_err(e)?;
        }
        super::kept::declarations_changed(conn, &old, text)
    })?;
    if text.trim().is_empty() {
        return Ok(Vec::new());
    }
    // Checked against no debug information (64-bit).
    let (_, errors) = ctypes::parse_header(text, Abi::new(8, false), &TypeEnv::default());
    Ok(errors)
}

/// The declarations as understood for a binary (its data model, its debug
/// information's types): what they declare, and the problems.
pub fn check_declarations(
    conn: &Connection,
    binary_id: Option<i64>,
) -> Result<(Vec<String>, Vec<ctypes::DeclError>), String> {
    let (text, _) = declarations(conn)?;
    let (abi, base) = match binary_id {
        Some(b) => (abi_of(conn, b)?, debug_env(conn, b)?),
        None => (Abi::new(8, false), Arc::new(TypeEnv::default())),
    };
    let (mine, errors) = ctypes::parse_header(&text, abi, &base);
    Ok((mine.describe(), errors))
}

/// The data model of a binary.
pub fn abi_of(conn: &Connection, binary_id: i64) -> Result<Abi, String> {
    let (bits, format): (i64, String) = conn
        .query_row(
            "SELECT bits, format FROM binaries WHERE id = ?1",
            [binary_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(e)?;
    Ok(Abi::new(
        if bits == 64 { 8 } else { 4 },
        format.starts_with("pe"),
    ))
}

type EnvCache = Mutex<HashMap<(i64, String), Arc<TypeEnv>>>;

/// The types a binary's debug information describes, and those of the
/// project's other binaries of the same data model that it doesn't (a
/// stripped copy uses the types of the build with debug information:
/// `DateTime*` in a prototype is SQLite's `DateTime`). Kept for the next
/// request.
pub fn debug_env(conn: &Connection, binary_id: i64) -> Result<Arc<TypeEnv>, String> {
    static MERGED: std::sync::OnceLock<EnvCache> = std::sync::OnceLock::new();
    let own = own_debug_env(conn, binary_id)?;
    let abi = abi_of(conn, binary_id)?;
    let others: Vec<(i64, String)> = {
        let mut st = conn
            .prepare(
                "SELECT b.id, b.sha256 FROM binaries b WHERE b.id != ?1
                 AND EXISTS (SELECT 1 FROM types t WHERE t.binary_id = b.id) ORDER BY b.id",
            )
            .map_err(e)?;
        let rows = st
            .query_map([binary_id], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(e)?;
        rows.collect::<Result<_, _>>().map_err(e)?
    };
    if others.is_empty() {
        return Ok(own);
    }
    let sha: String = conn
        .query_row(
            "SELECT sha256 FROM binaries WHERE id = ?1",
            [binary_id],
            |r| r.get(0),
        )
        .map_err(e)?;
    let key = format!(
        "{sha} {}",
        others
            .iter()
            .map(|o| o.1.as_str())
            .collect::<Vec<_>>()
            .join(" ")
    );
    let cache = MERGED.get_or_init(Default::default);
    if let Some(env) = cache
        .lock()
        .ok()
        .and_then(|c| c.get(&(binary_id, key.clone())).cloned())
    {
        return Ok(env);
    }
    let mut env = (*own).clone();
    let own_langs = languages_of(conn, binary_id);
    for (o, _) in others {
        // (Not another language's: ripgrep's Rust types, `&str`'s
        // `length` a `usize`, in the C of the corpus's Lua, BusyBox and curl
        // made about 100 functions not compile; since change 412, with
        // `KIRE_TYPES_OTHER_LANGUAGES` as before.)
        if !crate::switches::on("KIRE_TYPES_OTHER_LANGUAGES") {
            let theirs = languages_of(conn, o);
            if !own_langs.is_empty() && !theirs.is_empty() && own_langs.is_disjoint(&theirs) {
                continue;
            }
        }
        if abi_of(conn, o)? == abi {
            env.fill_from(&*own_debug_env(conn, o)?);
        }
    }
    let env = Arc::new(env);
    if let Ok(mut c) = cache.lock() {
        if c.len() > 32 {
            c.clear();
        }
        c.insert((binary_id, key), env.clone());
    }
    Ok(env)
}

/// The languages a binary was written in, as the project found them
/// (C and C++ one: a C program's stripped copy, or a C++ build of it, can
/// share its types); none when not known.
fn languages_of(conn: &Connection, binary_id: i64) -> HashSet<String> {
    let lang: Option<String> = conn
        .query_row("SELECT lang FROM binaries WHERE id = ?1", [binary_id], |r| r.get(0))
        .ok()
        .flatten();
    let Some(v) = lang.and_then(|l| serde_json::from_str::<serde_json::Value>(&l).ok()) else {
        return HashSet::default();
    };
    v["languages"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str())
                .map(|x| if x == "C++" { "C".to_string() } else { x.to_string() })
                .collect()
        })
        .unwrap_or_default()
}

/// The types a binary's own debug information describes (as stored in the
/// project), laid out for the decompiler. Kept for the next request.
fn own_debug_env(conn: &Connection, binary_id: i64) -> Result<Arc<TypeEnv>, String> {
    static CACHE: std::sync::OnceLock<EnvCache> = std::sync::OnceLock::new();
    let sha: String = conn
        .query_row(
            "SELECT sha256 FROM binaries WHERE id = ?1",
            [binary_id],
            |r| r.get(0),
        )
        .map_err(e)?;
    let cache = CACHE.get_or_init(Default::default);
    if let Some(env) = cache
        .lock()
        .ok()
        .and_then(|c| c.get(&(binary_id, sha.clone())).cloned())
    {
        return Ok(env);
    }
    let abi = abi_of(conn, binary_id)?;
    let mut types: Vec<ctypes::DebugType> = Vec::new();
    let mut index: HashMap<i64, usize> = HashMap::default();
    // Each type's source file (where it is defined).
    let mut files: Vec<Option<String>> = Vec::new();
    {
        let mut st = conn
            .prepare(
                "SELECT id, kind, name, COALESCE(size, 0), underlying, source_file FROM types
                 WHERE binary_id = ?1 AND kind IN ('class', 'struct', 'union', 'enum', 'typedef')",
            )
            .map_err(e)?;
        let rows = st
            .query_map([binary_id], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    ctypes::DebugType {
                        kind: r.get(1)?,
                        name: r.get(2)?,
                        size: r.get::<_, i64>(3)? as u32,
                        underlying: r.get(4)?,
                        members: Vec::new(),
                        virtuals: Vec::new(),
                        vtables: Vec::new(),
                        enumerators: Vec::new(),
                    },
                    r.get::<_, Option<String>>(5)?,
                ))
            })
            .map_err(e)?;
        for row in rows {
            let (id, t, f) = row.map_err(e)?;
            index.insert(id, types.len());
            types.push(t);
            files.push(f);
        }
    }
    {
        let mut st = conn
            .prepare(
                "SELECT m.type_id, m.kind, m.name, m.type, m.offset, m.size, m.bit_offset, m.bit_size
                 FROM type_members m JOIN types t ON t.id = m.type_id
                 WHERE t.binary_id = ?1 AND m.kind IN ('field', 'base', 'virtual base', 'vptr')
                 ORDER BY m.type_id, m.idx",
            )
            .map_err(e)?;
        let rows = st
            .query_map([binary_id], |r| {
                let n = |i: usize| -> rusqlite::Result<Option<u32>> {
                    Ok(r.get::<_, Option<i64>>(i)?.map(|v| v as u32))
                };
                Ok((
                    r.get::<_, i64>(0)?,
                    (r.get(1)?, r.get(2)?, r.get(3)?, n(4)?, n(5)?, n(6)?, n(7)?),
                ))
            })
            .map_err(e)?;
        for row in rows {
            let (id, m) = row.map_err(e)?;
            if let Some(&i) = index.get(&id) {
                types[i].members.push(m);
            }
        }
    }
    // Enums' enumerators, for values of their type printed by name.
    {
        let mut st = conn
            .prepare(
                "SELECT m.type_id, m.name, m.value FROM type_members m JOIN types t ON t.id = m.type_id
                 WHERE t.binary_id = ?1 AND m.kind = 'enumerator' AND m.value IS NOT NULL
                 ORDER BY m.type_id, m.idx",
            )
            .map_err(e)?;
        let rows = st
            .query_map([binary_id], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })
            .map_err(e)?;
        for row in rows {
            let (id, name, value) = row.map_err(e)?;
            if let Some(&i) = index.get(&id) {
                types[i].enumerators.push((name, value));
            }
        }
    }
    // Virtual methods and their vtable slots.
    {
        let mut st = conn
            .prepare(
                "SELECT m.type_id, m.slot, m.name, m.type FROM type_members m JOIN types t ON t.id = m.type_id
                 WHERE t.binary_id = ?1 AND m.kind = 'method' AND m.slot IS NOT NULL",
            )
            .map_err(e)?;
        let rows = st
            .query_map([binary_id], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)? as u32,
                    (
                        r.get::<_, String>(2)?,
                        r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                    ),
                ))
            })
            .map_err(e)?;
        for row in rows {
            let (id, slot, name) = row.map_err(e)?;
            if let Some(&i) = index.get(&id) {
                types[i].virtuals.push((slot, name));
            }
        }
    }
    // Where their vtables are.
    {
        let mut st = conn
            .prepare(
                "SELECT v.type_id, v.address, v.object_offset FROM vtables v JOIN types t ON t.id = v.type_id
                 WHERE t.binary_id = ?1",
            )
            .map_err(e)?;
        let rows = st
            .query_map([binary_id], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)? as u64,
                    r.get::<_, i64>(2)?,
                ))
            })
            .map_err(e)?;
        for row in rows {
            let (id, a, o) = row.map_err(e)?;
            if let Some(&i) = index.get(&id) {
                types[i].vtables.push((a, o));
            }
        }
    }
    let mut env = ctypes::debug_env(&types, abi);
    env.unit_defs = std::sync::Arc::new(unit_defs(&types, &files));
    // Global variables.
    {
        let globals = debug_global_names(conn, binary_id)?;
        env.add_globals(&globals, abi);
    }
    let env = Arc::new(env);
    if let Ok(mut c) = cache.lock() {
        if c.len() > 32 {
            c.clear();
        }
        c.insert((binary_id, sha), env.clone());
    }
    Ok(env)
}

/// Types of one name defined differently in two source files, by the file
/// defining each (BusyBox, one program of many: ash's `struct var` and
/// `union node`, awk's `typedef struct var_s var` and `node`): every
/// definition of such a name, under its file, for a function of that file
/// to take its own (`TypeEnv::unit_overlay`); one type table for the whole
/// binary had given ash's functions awk's (`ash_ptr_to_globals_var->
/// varinit[3].var_text` on a `var_s`: clang BusyBox's 45 first errors "no
/// member named"). A name defined once, or the same in each file (a
/// header's), isn't one. Change 744, `KIRE_UNIT_TYPES_OFF`.
fn unit_defs(types: &[ctypes::DebugType], files: &[Option<String>]) -> HashMap<String, Vec<ctypes::DebugType>> {
    let mut out: HashMap<String, Vec<ctypes::DebugType>> = HashMap::default();
    if crate::switches::on("KIRE_UNIT_TYPES_OFF") {
        return out;
    }
    // (What tells two definitions apart: kind, size, what a typedef names,
    // the members' names and offsets. Declarations alone, size 0 and no
    // members, aren't definitions.)
    let shape = |t: &ctypes::DebugType| -> String {
        let m: Vec<String> = t.members.iter().map(|m| format!("{}@{:?}", m.1, m.3)).collect();
        format!("{}|{}|{:?}|{}", t.kind, t.size, t.underlying, m.join(","))
    };
    let mut by_name: HashMap<&str, Vec<usize>> = HashMap::default();
    for (i, t) in types.iter().enumerate() {
        if t.kind != "typedef" && t.size == 0 && t.members.is_empty() {
            continue;
        }
        by_name.entry(t.name.as_str()).or_default().push(i);
    }
    let mut names: HashSet<String> = HashSet::default();
    let mut taken: HashSet<usize> = HashSet::default();
    for (n, ix) in by_name {
        let shapes: HashSet<String> = ix.iter().map(|&i| shape(&types[i])).collect();
        if shapes.len() < 2 {
            continue;
        }
        names.insert(n.to_string());
        for &i in &ix {
            if let Some(Some(f)) = files.get(i) {
                out.entry(f.clone()).or_default().push(types[i].clone());
                taken.insert(i);
            }
        }
    }
    // (And those of such a file that name one of them, laid out with its
    // file's: ash's `struct globals_var` holding `struct var varinit[14]`,
    // whose members are ash's `var`, not awk's.)
    let word = |text: &str| -> bool {
        text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .any(|w| names.contains(w))
    };
    for (i, t) in types.iter().enumerate() {
        if taken.contains(&i) {
            continue;
        }
        let Some(Some(f)) = files.get(i) else { continue };
        if !out.contains_key(f) {
            continue;
        }
        let refers = t.underlying.as_deref().is_some_and(word) || t.members.iter().any(|m| word(&m.2));
        if refers {
            out.entry(f.clone()).or_default().push(t.clone());
        }
    }
    out
}

/// What the project says about a binary's types, ready for the decompiler.
#[derive(Clone, Default)]
pub struct UserTypes {
    /// Debug information's types and the project's declarations.
    pub env: Arc<TypeEnv>,
    /// Prototypes by function address: given for the function, or declared
    /// by its name.
    pub protos: HashMap<u64, Proto>,
    /// Names and types of variables, by function address.
    pub vars: HashMap<u64, Vec<crate::decompile::UserVar>>,
    /// Structs recovered from the whole program, with the names people
    /// gave them.
    pub recovered: crate::decompile::structs::Recovered,
    /// Prototypes the project's headers give its functions by name (under
    /// debug information's and those given).
    pub header_protos: HashMap<u64, Proto>,
    /// Jump tables as the project says they are, by the jump's address.
    pub tables: HashMap<u64, crate::decompile::TableFix>,
    /// The source file of each function defined in a file with types of
    /// its own (`TypeEnv::unit_defs`), by address. Change 744.
    pub unit_files: HashMap<u64, String>,
}

/// Load what the project says about a binary's types.
pub fn load(conn: &Connection, binary_id: i64) -> Result<UserTypes, String> {
    let abi = abi_of(conn, binary_id)?;
    // The project's headers, under the binary's debug information.
    let headers = super::headers::env(conn, abi)?;
    let debug = debug_env(conn, binary_id)?;
    let base =
        if headers.funcs.is_empty() && headers.records.is_empty() && headers.typedefs.is_empty() {
            debug
        } else {
            let mut env = (*headers).clone();
            env.extend(&debug);
            Arc::new(env)
        };
    let (text, _) = declarations(conn)?;
    let mut out = UserTypes {
        header_protos: super::headers::binary_protos(conn, binary_id, &headers)?
            .into_iter()
            .collect(),
        ..Default::default()
    };
    let mut env = (*base).clone();
    if !text.trim().is_empty() {
        let (mine, _) = ctypes::parse_header(&text, abi, &base);
        env.extend(&mine);
        // Declared prototypes of the binary's functions, by name.
        for name in mine.funcs.keys() {
            for f in super::funcs::find(conn, binary_id, name).map_err(e)? {
                out.protos
                    .insert(f.address as u64, mine.funcs[name].clone());
            }
        }
    }
    let sha = super::notes::sha_of(conn, binary_id)?;
    {
        let mut st = conn
            .prepare("SELECT address, decl FROM user_prototypes WHERE binary_sha256 = ?1")
            .map_err(e)?;
        let rows = st
            .query_map([&sha], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
            })
            .map_err(e)?;
        for row in rows {
            let (a, decl) = row.map_err(e)?;
            if let Ok((_, p)) = ctypes::parse_prototype(&decl, abi, &env) {
                out.protos.insert(a as u64, p);
            }
        }
    }
    {
        let mut st = conn
            .prepare("SELECT address, var, name, type FROM user_variables WHERE binary_sha256 = ?1")
            .map_err(e)?;
        let rows = st
            .query_map([&sha], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    crate::decompile::UserVar {
                        var: r.get(1)?,
                        name: r.get(2)?,
                        ty: r.get(3)?,
                    },
                ))
            })
            .map_err(e)?;
        for row in rows {
            let (a, v) = row.map_err(e)?;
            out.vars.entry(a as u64).or_default().push(v);
        }
    }
    out.tables = jump_tables(conn, binary_id)?.into_iter().collect();
    if !env.unit_defs.is_empty() {
        let mut st = conn
            .prepare("SELECT address, source_file FROM functions WHERE binary_id = ?1 AND source_file IS NOT NULL")
            .map_err(e)?;
        let rows = st
            .query_map([binary_id], |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, String>(1)?)))
            .map_err(e)?;
        // (The same file however each names it: GCC's types under the
        // path it was given, `shell/ash.c`, its functions' under the whole
        // one, `/root/bb/src/shell/ash.c`.)
        let mut known: HashMap<String, Option<String>> = HashMap::default();
        for (a, f) in rows.flatten() {
            let k = known
                .entry(f.clone())
                .or_insert_with(|| {
                    env.unit_defs.keys().find(|k| **k == f || f.ends_with(&format!("/{k}")) || k.ends_with(&format!("/{f}"))).cloned()
                })
                .clone();
            if let Some(k) = k {
                out.unit_files.insert(a, k);
            }
        }
    }
    out.env = Arc::new(env);
    out.recovered = recovered(conn, binary_id)?;
    Ok(out)
}

/// The jump tables people gave sizes or targets of, by the jump's address.
pub fn jump_tables(
    conn: &Connection,
    binary_id: i64,
) -> Result<Vec<(u64, crate::decompile::TableFix)>, String> {
    use crate::decompile::TableFix;
    let sha = super::notes::sha_of(conn, binary_id)?;
    let mut st = conn
        .prepare(
            "SELECT address, count, targets FROM user_jump_tables WHERE binary_sha256 = ?1 ORDER BY address",
        )
        .map_err(e)?;
    let rows = st
        .query_map([&sha], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, Option<i64>>(1)?,
                r.get::<_, Option<String>>(2)?,
            ))
        })
        .map_err(e)?;
    let mut out = Vec::new();
    for row in rows {
        let (a, count, targets) = row.map_err(e)?;
        let fix = match (count, targets) {
            (_, Some(t)) => TableFix::Targets(parse_targets(&t)?),
            (Some(n), None) => TableFix::Count(n as u64),
            (None, None) => continue,
        };
        out.push((a as u64, fix));
    }
    Ok(out)
}

/// Addresses written `0x401000, 401020` (hexadecimal, `0x` or not).
pub fn parse_targets(text: &str) -> Result<Vec<u64>, String> {
    text.split(|c: char| c == ',' || c.is_whitespace())
        .filter(|x| !x.is_empty())
        .map(|x| {
            let h = x
                .strip_prefix("0x")
                .or_else(|| x.strip_prefix("0X"))
                .unwrap_or(x);
            u64::from_str_radix(h, 16).map_err(|_| format!("{x:?} isn't an address (hexadecimal)"))
        })
        .collect()
}

/// Give a jump table its size or targets (`fix` None: remove what was
/// given). `function`: the function the jump is in (analysed again, with
/// its callers).
pub fn set_jump_table(
    conn: &Connection,
    binary_id: i64,
    function: u64,
    jump: u64,
    fix: Option<&crate::decompile::TableFix>,
) -> Result<(), String> {
    use crate::decompile::TableFix;
    let sha = super::notes::sha_of(conn, binary_id)?;
    match fix {
        None => {
            conn.execute(
                "DELETE FROM user_jump_tables WHERE binary_sha256 = ?1 AND address = ?2",
                params![sha, jump as i64],
            )
            .map_err(e)?;
        }
        Some(fix) => {
            let (count, targets) = match fix {
                TableFix::Count(0) => return Err("a table has one entry at least".into()),
                TableFix::Count(n) if *n > 4096 => {
                    return Err(format!("{n} entries: 4096 at most"));
                }
                TableFix::Count(n) => (Some(*n as i64), None),
                TableFix::Targets(t) if t.is_empty() => {
                    return Err("no targets given".into());
                }
                TableFix::Targets(t) => (
                    None,
                    Some(
                        t.iter()
                            .map(|a| format!("{a:#x}"))
                            .collect::<Vec<_>>()
                            .join(","),
                    ),
                ),
            };
            conn.execute(
                "INSERT INTO user_jump_tables(binary_sha256, address, count, targets, updated) VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(binary_sha256, address) DO UPDATE SET count = excluded.count, targets = excluded.targets, updated = excluded.updated",
                params![sha, jump as i64, count, targets, super::now()],
            )
            .map_err(e)?;
        }
    }
    super::pending::record_sha(conn, &sha, function, super::pending::Kind::Prototype)
}

/// Give a decompiler context what the project says (after the stored
/// analysis, whose prototypes these override).
pub fn apply(ctx: &crate::decompile::Ctx, user: &UserTypes) {
    ctx.set_types(user.env.clone());
    ctx.set_unit_files(user.unit_files.clone());
    if !user.protos.is_empty() {
        ctx.add_protos(user.protos.clone());
    }
    ctx.set_user_vars(user.vars.clone());
    if !user.tables.is_empty() {
        ctx.set_table_fixes(user.tables.clone());
    }
    if !user.header_protos.is_empty() {
        ctx.add_weak_protos(user.header_protos.clone());
    }
    ctx.use_structs(&user.recovered);
}

/// The structs recovered for a binary (`db analyze`), with the names
/// people gave them.
pub fn recovered(
    conn: &Connection,
    binary_id: i64,
) -> Result<crate::decompile::structs::Recovered, String> {
    let data: Option<String> = conn
        .query_row(
            "SELECT data FROM recovered_structs WHERE binary_id = ?1",
            [binary_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(e)?;
    let Some(r) = data
        .and_then(|d| serde_json::from_str::<serde_json::Value>(&d).ok())
        .and_then(|v| crate::decompile::structs::Recovered::from_json(&v))
    else {
        return Ok(Default::default());
    };
    let sha = super::notes::sha_of(conn, binary_id)?;
    let mut st = conn
        .prepare("SELECT anchor, name FROM struct_names WHERE binary_sha256 = ?1")
        .map_err(e)?;
    let names: HashMap<String, String> = st
        .query_map([&sha], |r| Ok((r.get(0)?, r.get(1)?)))
        .map_err(e)?
        .collect::<Result<_, _>>()
        .map_err(e)?;
    Ok(r.renamed(&names))
}

/// Name a recovered struct (by its current name); an empty name gives it
/// back the one made up. Returns the anchor it is kept by.
pub fn rename_struct(
    conn: &Connection,
    binary_id: i64,
    current: &str,
    name: &str,
) -> Result<String, String> {
    let r = recovered(conn, binary_id)?;
    let anchor = r
        .anchors
        .get(current)
        .cloned()
        .ok_or_else(|| format!("no recovered struct {current}"))?;
    let name = name.trim();
    let sha = super::notes::sha_of(conn, binary_id)?;
    if name.is_empty() {
        super::kept::targeted(conn, |conn| {
            conn.execute(
                "DELETE FROM struct_names WHERE binary_sha256 = ?1 AND anchor = ?2",
                params![sha, anchor],
            )
            .map_err(e)?;
            super::kept::struct_renamed(conn, &sha, &[current])
        })?;
        return Ok(anchor);
    }
    let ok = name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !name.starts_with(|c: char| c.is_ascii_digit());
    if !ok {
        return Err(format!("{name:?} isn't a C identifier"));
    }
    if r.anchors.contains_key(name) && name != current {
        return Err(format!("another recovered struct is called {name}"));
    }
    super::kept::targeted(conn, |conn| {
        conn.execute(
            "INSERT OR REPLACE INTO struct_names(binary_sha256, anchor, name, updated) VALUES (?1, ?2, ?3, ?4)",
            params![sha, anchor, name, super::now()],
        )
        .map_err(e)?;
        super::kept::struct_renamed(conn, &sha, &[current, name])
    })?;
    Ok(anchor)
}

/// The prototype given to a function (its declaration as written).
pub fn prototype(
    conn: &Connection,
    binary_id: i64,
    address: u64,
) -> Result<Option<String>, String> {
    let sha = super::notes::sha_of(conn, binary_id)?;
    conn.query_row(
        "SELECT decl FROM user_prototypes WHERE binary_sha256 = ?1 AND address = ?2",
        params![sha, address as i64],
        |r| r.get(0),
    )
    .optional()
    .map_err(e)
}

/// Give a function a prototype (`int parse(const char *s, struct cfg *c)`),
/// which also names it; an empty one removes it. Returns the name.
pub fn set_prototype(
    conn: &Connection,
    binary_id: i64,
    address: u64,
    decl: &str,
) -> Result<Option<String>, String> {
    let decl = decl.trim().trim_end_matches(';').trim();
    let sha = super::notes::sha_of(conn, binary_id)?;
    if decl.is_empty() {
        let n = conn
            .execute(
                "DELETE FROM user_prototypes WHERE binary_sha256 = ?1 AND address = ?2",
                params![sha, address as i64],
            )
            .map_err(e)?;
        if n > 0 {
            super::pending::record_sha(conn, &sha, address, super::pending::Kind::Prototype)?;
        }
        return Ok(None);
    }
    if decl.len() > 4096 {
        return Err("the prototype is too long".into());
    }
    let user = load(conn, binary_id)?;
    let abi = abi_of(conn, binary_id)?;
    let (name, _) = ctypes::parse_prototype(decl, abi, &user.env).map_err(|err| {
        format!(
            "{} (write it as C does: int name(const char *s, struct cfg *c))",
            err.message
        )
    })?;
    conn.execute(
        "INSERT INTO user_prototypes(binary_sha256, address, decl, updated) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(binary_sha256, address) DO UPDATE SET decl = excluded.decl, updated = excluded.updated",
        params![sha, address as i64, decl, super::now()],
    )
    .map_err(e)?;
    super::pending::record_sha(conn, &sha, address, super::pending::Kind::Prototype)?;
    // The name in the prototype names the function (unless it is what it
    // is called already).
    let current: Option<String> = conn
        .query_row(
            &format!(
                "SELECT {} FROM functions f WHERE f.binary_id = ?1 AND f.address = ?2",
                super::funcs::label("f")
            ),
            params![binary_id, address as i64],
            |r| r.get(0),
        )
        .optional()
        .map_err(e)?;
    let qualified = current.as_deref().map(crate::decompile::qualified_name);
    if current.as_deref() != Some(name.as_str()) && qualified != Some(name.as_str()) {
        super::notes::set_name(conn, binary_id, address, &name)?;
    }
    Ok(Some(name))
}

/// Name or type a variable of a function (`var_18`, `rbx`); empty name and
/// type remove what was given.
/// What happened besides, if anything (a recovered struct declared).
pub fn set_variable(
    conn: &Connection,
    binary_id: i64,
    address: u64,
    var: &str,
    name: &str,
    ty: &str,
) -> Result<Option<String>, String> {
    let (var, name, ty) = (
        var.trim(),
        name.trim(),
        ty.trim().trim_end_matches(';').trim(),
    );
    let ident = |s: &str| {
        !s.is_empty()
            && s.len() <= 128
            && s.chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    };
    if !ident(var) {
        return Err(format!("no variable {var:?}"));
    }
    if !name.is_empty() && !ident(name) {
        return Err(format!("{name:?} isn't a C name (letters, digits and _)"));
    }
    let sha = super::notes::sha_of(conn, binary_id)?;
    if name.is_empty() && ty.is_empty() {
        let n = conn
            .execute(
                "DELETE FROM user_variables WHERE binary_sha256 = ?1 AND address = ?2 AND var = ?3",
                params![sha, address as i64, var],
            )
            .map_err(e)?;
        if n > 0 {
            super::pending::record_sha(conn, &sha, address, super::pending::Kind::Variable)?;
        }
        return Ok(None);
    }
    let mut note = None;
    if !ty.is_empty() {
        let mut user = load(conn, binary_id)?;
        let abi = abi_of(conn, binary_id)?;
        // A struct recovered from the program, not declared yet: declared
        // from it (and the recovered structs it holds or points to), so
        // that it can be used at once.
        if let Some(name) = struct_named(ty)
            && !user.env.records.contains_key(name)
            && let Some(text) = recovered_decls_for(conn, binary_id, name)?
        {
            let (old, _) = declarations(conn)?;
            let new = format!(
                "{}{}// Recovered from the program (struct {name} and what it holds):\n{text}",
                old,
                if old.is_empty() || old.ends_with('\n') {
                    ""
                } else {
                    "\n"
                }
            );
            set_declarations(conn, &new)?;
            note = Some(format!(
                "struct {name} was a struct recovered from the program: declared from it in the project's declarations (get_declarations; rename its fields there)"
            ));
            user = load(conn, binary_id)?;
        }
        let t = user
            .env
            .parse_type(ty, abi)
            .ok_or_else(|| format!("the type {ty:?} isn't understood (declare structs in the project's declarations first)"))?;
        if t.size == 0 && t.kind != crate::decompile::proto::TKind::Pointer {
            return Err(format!("the size of {ty:?} isn't known: declare it first"));
        }
    }
    conn.execute(
        "INSERT INTO user_variables(binary_sha256, address, var, name, type, updated) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(binary_sha256, address, var) DO UPDATE SET name = excluded.name, type = excluded.type, updated = excluded.updated",
        params![
            sha,
            address as i64,
            var,
            (!name.is_empty()).then_some(name),
            (!ty.is_empty()).then_some(ty),
            super::now()
        ],
    )
    .map_err(e)?;
    super::pending::record_sha(conn, &sha, address, super::pending::Kind::Variable)?;
    Ok(note)
}

/// The struct a C type names (`struct node *`, `const struct cfg`), if it
/// names one.
fn struct_named(ty: &str) -> Option<&str> {
    let t = ty.trim().trim_end_matches(['*', ' ']).trim();
    let t = t.strip_prefix("const ").unwrap_or(t).trim();
    let n = t.strip_prefix("struct ")?.trim();
    (!n.is_empty() && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')).then_some(n)
}

/// The declarations of a struct recovered from a binary's program, and of
/// the recovered structs it holds or points to, those first; None when no
/// recovered struct has that name.
pub fn recovered_decls_for(
    conn: &Connection,
    binary_id: i64,
    name: &str,
) -> Result<Option<String>, String> {
    let r = recovered(conn, binary_id)?;
    let mut decl_of: HashMap<String, String> = HashMap::default();
    let mut cur: Option<(String, String)> = None;
    for line in r.decls.lines() {
        if let Some((n, text)) = &mut cur {
            text.push_str(line);
            text.push('\n');
            if line.starts_with("};") {
                decl_of.insert(n.clone(), std::mem::take(text));
                cur = None;
            }
        } else if let Some(n) = line
            .strip_prefix("struct ")
            .and_then(|l| l.strip_suffix(" {"))
        {
            cur = Some((n.to_string(), format!("{line}\n")));
        }
    }
    if !decl_of.contains_key(name) {
        return Ok(None);
    }
    // Depth first: what a struct mentions before it.
    fn visit(
        n: &str,
        decl_of: &HashMap<String, String>,
        done: &mut Vec<String>,
        seen: &mut std::collections::HashSet<String>,
    ) {
        if !seen.insert(n.to_string()) {
            return;
        }
        let Some(d) = decl_of.get(n) else { return };
        for (i, _) in d.match_indices("struct ").skip(1) {
            let rest = &d[i + 7..];
            let m: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if decl_of.contains_key(&m) {
                visit(&m, decl_of, done, seen);
            }
        }
        done.push(n.to_string());
    }
    let mut order = Vec::new();
    visit(name, &decl_of, &mut order, &mut Default::default());
    // (Each named once, so pointers to one another are fine: forward
    // declarations first.)
    let mut out: String = order.iter().map(|n| format!("struct {n};\n")).collect();
    for n in &order {
        out.push_str(&decl_of[n]);
    }
    Ok(Some(out))
}

/// A variable given a name or type: (variable, name, type).
pub type VarRow = (String, Option<String>, Option<String>);

/// The variables given names or types in a function.
pub fn variables(conn: &Connection, binary_id: i64, address: u64) -> Result<Vec<VarRow>, String> {
    let sha = super::notes::sha_of(conn, binary_id)?;
    let mut st = conn
        .prepare("SELECT var, name, type FROM user_variables WHERE binary_sha256 = ?1 AND address = ?2 ORDER BY var")
        .map_err(e)?;
    let rows = st
        .query_map(params![sha, address as i64], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .map_err(e)?;
    rows.collect::<rusqlite::Result<Vec<_>>>().map_err(e)
}

/// The binaries whose functions the analysis covers.
pub fn analysed_binaries(conn: &Connection) -> Result<Vec<i64>, String> {
    let mut st = conn
        .prepare("SELECT id FROM binaries WHERE functions_scanned = 1 ORDER BY id")
        .map_err(e)?;
    let rows = st.query_map([], |r| r.get(0)).map_err(e)?;
    rows.collect::<rusqlite::Result<Vec<i64>>>().map_err(e)
}

/// The function a command names: a binary, and a name or address.
fn function_of(
    conn: &Connection,
    binary: &str,
    function: &str,
) -> Result<(i64, String, u64, String), String> {
    let b = super::query::one(conn, binary)?;
    let found = super::funcs::find(conn, b.id, function).map_err(e)?;
    match found.as_slice() {
        [f] => Ok((b.id, b.name.clone(), f.address as u64, f.label.clone())),
        [] => Err(format!(
            "no function '{function}' in {} (see `functions {}`)",
            b.name, b.name
        )),
        _ => Err(format!(
            "'{function}' matches several functions; use the address"
        )),
    }
}

/// `db prototype BINARY FUNCTION [DECL]`.
pub fn cli_prototype(
    conn: &mut Connection,
    binary: &str,
    function: &str,
    decl: Option<&str>,
    out: &mut String,
) -> Result<(), String> {
    let (bid, bname, addr, label) = function_of(conn, binary, function)?;
    match decl {
        None => match prototype(conn, bid, addr)? {
            Some(d) => out.push_str(&format!("{d}\n")),
            None => out.push_str(&format!(
                "{label} in {bname} has no prototype given in the project\n"
            )),
        },
        Some(d) => {
            match set_prototype(conn, bid, addr, d)? {
                Some(name) => out.push_str(&format!("{name} at {addr:#x}: prototype set\n")),
                None => out.push_str(&format!("{label}: prototype removed\n")),
            }
            super::pending::after_change(conn, out)?;
        }
    }
    Ok(())
}

/// `db variable BINARY FUNCTION [VAR [--name N] [--type T]]`.
pub fn cli_variable(
    conn: &mut Connection,
    binary: &str,
    function: &str,
    var: Option<&str>,
    name: Option<&str>,
    ty: Option<&str>,
    out: &mut String,
) -> Result<(), String> {
    let (bid, _, addr, label) = function_of(conn, binary, function)?;
    let Some(var) = var else {
        let vars = variables(conn, bid, addr)?;
        if vars.is_empty() {
            out.push_str(&format!(
                "No variables of {label} are named or typed in the project.\n"
            ));
        }
        for (v, n, t) in vars {
            out.push_str(&format!(
                "{v}: {}{}\n",
                n.unwrap_or_default(),
                t.map(|t| format!(" ({t})")).unwrap_or_default()
            ));
        }
        return Ok(());
    };
    // What isn't given stays as it was.
    let old = variables(conn, bid, addr)?.into_iter().find(|x| x.0 == var);
    let name = name
        .map(str::to_string)
        .or_else(|| old.as_ref().and_then(|o| o.1.clone()))
        .unwrap_or_default();
    let ty = ty
        .map(str::to_string)
        .or_else(|| old.as_ref().and_then(|o| o.2.clone()))
        .unwrap_or_default();
    let note = set_variable(conn, bid, addr, var, &name, &ty)?;
    out.push_str(&format!("{label}: {var} set\n"));
    if let Some(n) = note {
        out.push_str(&format!("({n})\n"));
    }
    super::pending::after_change(conn, out)
}

/// A decompiler context for a binary of the project, with its names.
fn switch_ctx<'a>(
    obj: &'a crate::model::Obj<'a>,
    names: &std::collections::HashMap<u64, String>,
    sized: &[(u64, u64, String)],
) -> crate::decompile::Ctx<'a> {
    let names = names.clone();
    crate::decompile::context_with(
        obj,
        Box::new(move |a| names.get(&a).cloned()),
        sized.to_vec(),
    )
}

/// `db switch BINARY [JUMP] [COUNT] [--targets LIST] [--remove]`.
pub fn cli_switch(
    conn: &mut Connection,
    binary: &str,
    jump: Option<&str>,
    count: Option<u64>,
    targets: Option<&str>,
    remove: bool,
    out: &mut String,
) -> Result<(), String> {
    use crate::decompile::{TableFix, TableSize};
    let b = super::query::one(conn, binary)?;
    let given = jump_tables(conn, b.id)?;
    let show = |fix: &TableFix| match fix {
        TableFix::Count(n) => format!("{n} entries"),
        TableFix::Targets(t) => format!(
            "targets {}",
            t.iter()
                .map(|a| format!("{a:x}"))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    };
    let Some(jump) = jump else {
        if given.is_empty() {
            out.push_str(&format!(
                "No jump tables of {} are given in the project.\n",
                b.name
            ));
        }
        for (a, fix) in &given {
            out.push_str(&format!("{a:x}: {}\n", show(fix)));
        }
        return Ok(());
    };
    let jump = *parse_targets(jump)?
        .first()
        .ok_or("no jump address given")?;
    // The function the jump is in.
    let (faddr, fsize, label): (i64, i64, String) = conn
        .query_row(
            &format!(
                "SELECT f.address, f.size, {} FROM functions f WHERE f.binary_id = ?1 AND f.address <= ?2 AND ?2 < f.address + MAX(f.size, 1) ORDER BY f.address DESC LIMIT 1",
                super::funcs::label("f")
            ),
            params![b.id, jump as i64],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(e)?
        .ok_or_else(|| format!("{jump:x} isn't in a function of {}", b.name))?;
    let (path, sha): (String, String) = conn
        .query_row(
            "SELECT path, sha256 FROM binaries WHERE id = ?1",
            [b.id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(e)?;
    let (names, sized) = super::serve::binary_names(conn, b.id).map_err(|x| x.1)?;
    let is_jump = super::funcs::with_binary(&path, &sha, |obj, _, _| {
        Ok(crate::decompile::is_indirect_jump(
            obj,
            &switch_ctx(obj, &names, &sized),
            jump,
        ))
    })?;
    if !is_jump && !remove {
        return Err(format!(
            "{jump:x} in {label} isn't a jump through a register or memory (the jump a table is gone through with)"
        ));
    }
    let fix = if remove {
        None
    } else if let Some(t) = targets {
        Some(TableFix::Targets(parse_targets(t)?))
    } else {
        count.map(TableFix::Count)
    };
    if fix.is_some() || remove {
        set_jump_table(conn, b.id, faddr as u64, jump, fix.as_ref())?;
        out.push_str(&match &fix {
            Some(f) => format!("{label}: the jump table at {jump:x} has {}\n", show(f)),
            None => format!("{label}: the jump table at {jump:x} is the decompiler's again\n"),
        });
        return super::pending::after_change(conn, out);
    }
    // What the decompiler finds there.
    if let Some((_, f)) = given.iter().find(|x| x.0 == jump) {
        out.push_str(&format!("Given in the project: {}\n", show(f)));
    }
    let known = super::funcs::known_summaries(conn, b.id);
    let user = load(conn, b.id)?;
    let tables = super::funcs::with_binary(&path, &sha, |obj, _, _| {
        let ctx = switch_ctx(obj, &names, &sized);
        super::funcs::apply_known(&ctx, known.clone());
        apply(&ctx, &user);
        crate::decompile::decompile(obj, &ctx, faddr as u64, fsize as u64, &label).map(|o| o.tables)
    })?;
    match tables.iter().find(|x| x.0 == jump) {
        Some((_, how, n)) => out.push_str(&format!(
            "{label}: the jump table at {jump:x}: {n} entries, {}\n",
            match how {
                TableSize::Bound => "from the range check before it",
                TableSize::Given => "as the project gives them",
                TableSize::Guessed =>
                    "read until one led outside the function (no range check found)",
            }
        )),
        None => {
            out.push_str(&format!("{label}: no jump table found at {jump:x}"));
            let others: Vec<String> = tables.iter().map(|x| format!("{:x}", x.0)).collect();
            if !others.is_empty() {
                out.push_str(&format!(" (the function's: {})", others.join(", ")));
            }
            out.push('\n');
        }
    }
    Ok(())
}

/// `db declarations [FILE]`: show them, or replace them with a file's
/// (`-`: standard input; an empty file removes them).
pub fn cli_declarations(
    conn: &mut Connection,
    file: Option<&std::path::Path>,
    out: &mut String,
) -> Result<(), String> {
    let Some(file) = file else {
        let (text, _) = declarations(conn)?;
        if text.trim().is_empty() {
            out.push_str("The project has no declarations.\n");
        } else {
            out.push_str(&text);
            if !text.ends_with('\n') {
                out.push('\n');
            }
            let (_, errors) = check_declarations(conn, None)?;
            for err in errors {
                out.push_str(&format!("line {}: {}\n", err.line, err.message));
            }
        }
        return Ok(());
    };
    let text = if file == std::path::Path::new("-") {
        let mut s = String::new();
        use std::io::Read as _;
        std::io::stdin()
            .read_to_string(&mut s)
            .map_err(|err| err.to_string())?;
        s
    } else {
        std::fs::read_to_string(file).map_err(|err| format!("{}: {err}", file.display()))?
    };
    let errors = set_declarations(conn, &text)?;
    for err in &errors {
        out.push_str(&format!("line {}: {} (left out)\n", err.line, err.message));
    }
    let (declared, _) = check_declarations(conn, None)?;
    out.push_str(&format!("{} declarations stored\n", declared.len()));
    super::pending::after_change(conn, out)
}

/// A C name for a struct made from a function and a variable
/// (`sub_1234_a1`).
pub fn struct_name(function: &str, var: &str) -> String {
    let mut n: String = format!("{function}_{var}")
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    if n.starts_with(|c: char| c.is_ascii_digit()) {
        n.insert(0, '_');
    }
    n
}

/// Add a struct declaration made from how a pointer is used to the
/// project's declarations, and give the variable a pointer to it.
pub fn add_struct(
    conn: &Connection,
    binary_id: i64,
    address: u64,
    var: &str,
    name: &str,
    decl: &str,
) -> Result<(), String> {
    let (_, errors) = ctypes::parse_header(decl, Abi::new(8, false), &TypeEnv::default());
    if let Some(err) = errors.first() {
        return Err(format!("the struct isn't valid C: {}", err.message));
    }
    let (old, _) = declarations(conn)?;
    let (have, _) = ctypes::parse_header(&old, Abi::new(8, false), &TypeEnv::default());
    if have.records.contains_key(name) || have.records.contains_key(&format!("struct {name}")) {
        return Err(format!("struct {name} is declared already"));
    }
    let text = if old.trim().is_empty() {
        decl.to_string()
    } else {
        format!("{}\n\n{decl}", old.trim_end())
    };
    set_declarations(conn, &text)?;
    let given = variables(conn, binary_id, address)?
        .into_iter()
        .find(|x| x.0 == var)
        .and_then(|x| x.1)
        .unwrap_or_default();
    set_variable(
        conn,
        binary_id,
        address,
        var,
        &given,
        &format!("struct {name}*"),
    )
    .map(|_| ())
}

/// `db struct BINARY FUNCTION VAR [--name N] [--apply]`.
pub fn cli_struct(
    conn: &mut Connection,
    binary: &str,
    function: &str,
    var: &str,
    name: Option<&str>,
    apply: bool,
    out: &mut String,
) -> Result<(), String> {
    let (bid, _, addr, label) = function_of(conn, binary, function)?;
    let name = name
        .map(str::to_string)
        .unwrap_or_else(|| struct_name(&label, var));
    let fid: i64 = conn
        .query_row(
            "SELECT id FROM functions WHERE binary_id = ?1 AND address = ?2",
            params![bid, addr as i64],
            |r| r.get(0),
        )
        .map_err(e)?;
    let decl = super::serve::struct_from_usage(conn, fid, var, &name)?;
    out.push_str(&decl);
    if apply {
        add_struct(conn, bid, addr, var, &name, &decl)?;
        out.push_str(&format!("{label}: {var} is a struct {name}*\n"));
        super::pending::after_change(conn, out)?;
    }
    Ok(())
}

/// The structs recovered for a binary, each with its declaration and the
/// functions whose parameters (or results) point to one: for the API.
pub fn recovered_list(conn: &Connection, binary_id: i64) -> Result<serde_json::Value, String> {
    recovered_page(conn, binary_id, "", 0, None)
}

/// `recovered_list` a page at a time (the viewer's structs tab): those whose
/// name, or a function pointing to one (of the first 200), holds `q`
/// (case aside), `limit` from `offset` on, with how many match (`total`);
/// without `limit`, all and the declarations (as `recovered_list`). The
/// declarations and the functions are read only for the page's (Spotify's
/// libcef.dll: all 576,333 had been sent, about 220 MB). Since change 462.
pub fn recovered_page(
    conn: &Connection,
    binary_id: i64,
    q: &str,
    offset: usize,
    limit: Option<usize>,
) -> Result<serde_json::Value, String> {
    recovered_page_with(conn, binary_id, &recovered(conn, binary_id)?, q, offset, limit)
}

/// `recovered_page` with the recovered structs read (kept by a binary's
/// kept decompiler, `serve::session`: libcef.dll's 161 MB of them had
/// been read for each page; since change 466).
pub fn recovered_page_with(
    conn: &Connection,
    binary_id: i64,
    r: &crate::decompile::structs::Recovered,
    q: &str,
    offset: usize,
    limit: Option<usize>,
) -> Result<serde_json::Value, String> {
    use serde_json::json;
    let q = q.trim().to_lowercase();
    let name_in = |t: &str| {
        t.strip_prefix("struct ")
            .and_then(|t| t.strip_suffix(" *"))
            .map(str::to_string)
    };
    // The functions pointing to each (the first 200 by address shown).
    let mut users: HashMap<String, Vec<(u64, Option<u32>)>> = HashMap::default();
    for ((f, k), t) in &r.params {
        if let Some(n) = name_in(t) {
            users.entry(n).or_default().push((*f, Some(*k)));
        }
    }
    for (f, t) in &r.rets {
        if let Some(n) = name_in(t) {
            users.entry(n).or_default().push((*f, None));
        }
    }
    for us in users.values_mut() {
        us.sort();
    }
    // Functions' ids and labels: all of them read at once when the
    // functions are looked through for `q` (or for all), else each
    // looked up.
    let all_funcs = !q.is_empty() || limit.is_none();
    let funcs: HashMap<u64, (i64, String)> = if all_funcs {
        let mut st = conn
            .prepare(&format!(
                "SELECT f.address, f.id, {} FROM functions f WHERE f.binary_id = ?1",
                super::funcs::label("f")
            ))
            .map_err(e)?;
        st.query_map([binary_id], |row| {
            Ok((row.get::<_, i64>(0)? as u64, (row.get(1)?, row.get(2)?)))
        })
        .map_err(e)?
        .collect::<Result<_, _>>()
        .map_err(e)?
    } else {
        HashMap::default()
    };
    let mut one = conn
        .prepare(&format!(
            "SELECT f.id, {} FROM functions f WHERE f.binary_id = ?1 AND f.address = ?2",
            super::funcs::label("f")
        ))
        .map_err(e)?;
    let mut func = |f: u64| -> Option<(i64, String)> {
        if all_funcs {
            funcs.get(&f).cloned()
        } else {
            // (The last of any at one address, as the map above keeps.)
            let rows: Vec<(i64, String)> = one
                .query_map(params![binary_id, f as i64], |row| Ok((row.get(0)?, row.get(1)?)))
                .ok()?
                .flatten()
                .collect();
            rows.into_iter().last()
        }
    };
    let label = |func: &mut dyn FnMut(u64) -> Option<(i64, String)>, f: u64| -> (Option<i64>, String) {
        func(f)
            .map(|(i, l)| (Some(i), l))
            .unwrap_or((None, format!("sub_{f:x}")))
    };
    // Those matching, in order of name.
    let mut matching: Vec<(&String, &String)> = Vec::new();
    for (name, anchor) in &r.anchors {
        let hit = q.is_empty()
            || name.to_lowercase().contains(&q)
            || users.get(name).is_some_and(|us| {
                us.iter()
                    .take(200)
                    .any(|(f, _)| label(&mut func, *f).1.to_lowercase().contains(&q))
            });
        if hit {
            matching.push((name, anchor));
        }
    }
    let total = matching.len();
    let page: Vec<(&String, &String)> = match limit {
        Some(l) => matching.into_iter().skip(offset).take(l).collect(),
        None => matching,
    };
    // Each struct's declaration (only the page's kept).
    let wanted: std::collections::HashSet<&str> = page.iter().map(|(n, _)| n.as_str()).collect();
    let mut decl_of: HashMap<String, String> = HashMap::default();
    let mut cur: Option<(String, String)> = None;
    for line in r.decls.lines() {
        if let Some((name, text)) = &mut cur {
            text.push_str(line);
            text.push('\n');
            if line.starts_with("};") {
                decl_of.insert(name.clone(), std::mem::take(text));
                cur = None;
            }
        } else if let Some(n) = line
            .strip_prefix("struct ")
            .and_then(|l| l.strip_suffix(" {"))
            .filter(|n| wanted.contains(n))
        {
            cur = Some((n.to_string(), format!("{line}\n")));
        }
    }
    let structs: Vec<serde_json::Value> = page
        .iter()
        .map(|(name, anchor)| {
            let us = users.get(*name).cloned().unwrap_or_default();
            let total = us.len();
            let used: Vec<serde_json::Value> = us
                .iter()
                .take(200)
                .map(|(f, k)| {
                    let (id, label) = label(&mut func, *f);
                    json!({ "function_id": id, "function": label, "address": format!("{f:x}"),
                            "param": k, "result": k.is_none() })
                })
                .collect();
            json!({
                "name": name,
                "anchor": anchor,
                "decl": decl_of.get(name.as_str()).cloned().unwrap_or_default(),
                "used_by": used,
                "used_by_total": total,
            })
        })
        .collect();
    Ok(match limit {
        None => json!({ "structs": structs, "declarations": r.decls }),
        Some(l) => json!({ "structs": structs, "total": total, "offset": offset, "limit": l }),
    })
}

/// `recovered_list`'s answer as text (one struct, or all).
pub fn recovered_text(v: &serde_json::Value, only: Option<&str>) -> String {
    let mut out = String::new();
    let all = v["structs"].as_array().cloned().unwrap_or_default();
    if all.is_empty() {
        return "No structs recovered (run `db analyze` for projects made before they were).\n"
            .into();
    }
    for s in &all {
        let name = s["name"].as_str().unwrap_or("");
        if only.is_some_and(|o| o != name) {
            continue;
        }
        out.push_str(s["decl"].as_str().unwrap_or(""));
        let users: Vec<String> = s["used_by"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|u| match u["param"].as_u64() {
                Some(k) => format!("{} (a{})", u["function"].as_str().unwrap_or(""), k + 1),
                None => format!("{} (result)", u["function"].as_str().unwrap_or("")),
            })
            .collect();
        let total = s["used_by_total"].as_u64().unwrap_or(0) as usize;
        if !users.is_empty() {
            out.push_str(&format!("// pointed to by: {}", users.join(", ")));
            if total > users.len() {
                out.push_str(&format!(" and {} more", total - users.len()));
            }
            out.push('\n');
        }
        out.push('\n');
    }
    if out.is_empty() {
        out = format!("No recovered struct {}\n", only.unwrap_or(""));
    }
    out
}

/// Where a struct's fields are read and written: for a struct of a
/// binary (recovered from the program, or declared and joined with its
/// pointers), each access the whole-program analysis saw through a
/// pointer of that type (a parameter, a function's result, an argument
/// passed to one, what a call returns), with the function, the offset,
/// the width and whether it reads or writes; with `offset`, that field's
/// only. `/api/binary/ID/field_refs?struct=NAME[&offset=HEX]`, MCP's
/// `field_refs`.
pub fn field_refs(
    conn: &Connection,
    binary_id: i64,
    name: &str,
    offset: Option<i64>,
) -> Result<serde_json::Value, String> {
    use crate::decompile::structs::{Base, READ, WRITE};
    use serde_json::json;
    let name = name.trim().trim_start_matches("struct ").trim();
    let r = recovered(conn, binary_id)?;
    let ty = format!("struct {name} *");
    // Functions by address: id and name.
    let mut st = conn
        .prepare(&format!(
            "SELECT f.address, f.id,
                    CASE WHEN f.demangled IS NOT NULL AND f.demangled <> {l} THEN {l} || ' (' || f.demangled || ')' ELSE {l} END,
                    f.analysis FROM functions f WHERE f.binary_id = ?1 AND f.analysis IS NOT NULL",
            l = super::funcs::label("f")
        ))
        .map_err(e)?;
    let rows: Vec<(i64, i64, String, String)> = st
        .query_map([binary_id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })
        .map_err(e)?
        .collect::<Result<_, _>>()
        .map_err(e)?;
    let ids: HashMap<u64, (i64, String)> = rows
        .iter()
        .map(|(a, i, n, _)| (*a as u64, (*i, n.clone())))
        .collect();
    // The recovered structs' fields: for accesses through a field of
    // another struct (`a1->f_10->f_8`, the field at 0x10 pointing to one
    // of these).
    let abi = abi_of(conn, binary_id)?;
    let (env, _) = ctypes::parse_header(&r.decls, abi, &TypeEnv::default());
    let struct_of = |t: &str| -> Option<String> {
        let t = t.trim().strip_suffix('*')?.trim();
        Some(t.strip_prefix("struct ").unwrap_or(t).trim().to_string())
    };
    // The struct a field at `off` of struct `s` points to.
    let points_to = |s: &str, off: i64| -> Option<String> {
        let rec = env.records.get(&format!("struct {s}"))?;
        let f = rec.fields.iter().find(|f| f.offset as i64 == off)?;
        let p = f.ty.pointee.as_ref()?;
        let t = p.text.trim();
        Some(t.strip_prefix("struct ").unwrap_or(t).trim().to_string())
    };
    // Through the fields `derefs` from a pointer of type `t`: the struct
    // reached, and how (`, field +0x10`).
    let walk = |t: Option<&String>, derefs: &[i64]| -> Option<(String, String)> {
        let mut s = struct_of(t?)?;
        let mut how = String::new();
        for d in derefs {
            how.push_str(&format!(", field +0x{d:x}"));
            s = points_to(&s, *d)?;
        }
        Some((s, how))
    };
    // (Pointers of it: a parameter's or result's, or a field's.)
    let known = r.params.values().any(|t| *t == ty)
        || r.rets.values().any(|t| *t == ty)
        || env.records.values().any(|rec| {
            rec.fields.iter().any(|f| {
                f.ty.pointee.as_ref().is_some_and(|p| {
                    let t = p.text.trim();
                    t.strip_prefix("struct ").unwrap_or(t).trim() == name
                })
            })
        });
    if !known {
        return Err(format!(
            "no pointers of struct {name} known in this binary (recovered_structs lists them)"
        ));
    }
    let is_ty = |t: Option<&String>, derefs: &[i64]| -> Option<String> {
        if derefs.is_empty() {
            return t.is_some_and(|t| *t == ty).then(String::new);
        }
        let (s, how) = walk(t, derefs)?;
        (s == name).then_some(how)
    };
    // offset -> [(function address, how, width, flags)]
    let mut by_off: std::collections::BTreeMap<i64, Vec<(u64, String, u8, u8)>> =
        Default::default();
    for (a, _, _, text) in &rows {
        let f = *a as u64;
        let Some(facts) = crate::decompile::facts_from_json(text) else {
            continue;
        };
        for (p, off, width, flags) in &facts.ptrs.access {
            if offset.is_some_and(|o| o != *off) {
                continue;
            }
            let d = &p.derefs;
            let name_of = |g: &u64| {
                ids.get(g)
                    .map(|x| x.1.clone())
                    .unwrap_or_else(|| format!("sub_{g:x}"))
            };
            let how =
                match &p.base {
                    Base::Param(k) => is_ty(r.params.get(&(f, *k)), d)
                        .map(|via| format!("parameter {}{via}", k + 1)),
                    Base::Ret => is_ty(r.rets.get(&f), d).map(|via| format!("its result{via}")),
                    Base::CallRet(g) => is_ty(r.rets.get(g), d)
                        .map(|via| format!("what {} returns{via}", name_of(g))),
                    Base::CallArg(g, k) => is_ty(r.params.get(&(*g, *k)), d)
                        .map(|via| format!("argument {} to {}{via}", k + 1, name_of(g))),
                    _ => None,
                };
            let Some(how) = how else { continue };
            by_off
                .entry(*off)
                .or_default()
                .push((f, how, *width, *flags));
        }
    }
    let fields: Vec<serde_json::Value> = by_off
        .into_iter()
        .map(|(off, mut v)| {
            let wr = |fl: u8| fl & WRITE != 0;
            v.sort_by_key(|x| (x.0, !wr(x.3)));
            v.dedup();
            json!({
                "offset": format!("{off:x}"),
                "functions": v.iter().map(|x| x.0).collect::<std::collections::BTreeSet<_>>().len(),
                "writes": v.iter().filter(|x| wr(x.3)).count(),
                "refs": v.iter().map(|(f, how, w, fl)| json!({
                    "function_id": ids.get(f).map(|x| x.0),
                    "function": ids.get(f).map(|x| x.1.clone()).unwrap_or_else(|| format!("sub_{f:x}")),
                    "address": format!("{f:x}"),
                    "through": how,
                    "width": w,
                    // (Per field and function: read, written, or both.)
                    "access": match (wr(*fl), fl & READ != 0) {
                        (true, true) => "reads and writes",
                        (true, false) => "writes",
                        _ => "reads",
                    },
                })).collect::<Vec<_>>(),
            })
        })
        .collect();
    Ok(json!({ "struct": name, "fields": fields }))
}

/// `field_refs` as text: by field, the functions that read and write it.
pub fn field_refs_text(v: &serde_json::Value) -> String {
    let fields = v["fields"].as_array().cloned().unwrap_or_default();
    let mut out = format!(
        "struct {}: {} field{} accessed\n",
        v["struct"].as_str().unwrap_or(""),
        fields.len(),
        if fields.len() == 1 { "" } else { "s" }
    );
    for f in &fields {
        out.push_str(&format!(
            "\n+0x{} ({} function{}, {} writing it):\n",
            f["offset"].as_str().unwrap_or(""),
            f["functions"],
            if f["functions"] == 1 { "" } else { "s" },
            f["writes"]
        ));
        for r in f["refs"].as_array().into_iter().flatten() {
            out.push_str(&format!(
                "  {:<16}  {} (id {}, {}), {} bytes, through {}\n",
                r["access"].as_str().unwrap_or(""),
                r["function"].as_str().unwrap_or(""),
                r["function_id"],
                r["address"].as_str().unwrap_or(""),
                r["width"],
                r["through"].as_str().unwrap_or("")
            ));
        }
    }
    out
}

/// Where a type is used in its binary: the types with a member of it (or
/// a pointer to it), the functions taking or returning it (their
/// prototypes from debug information, the project and headers, and the
/// structs recovered for their pointers), the globals of it, and the
/// fields read and written through its pointers, as the whole-program
/// analysis saw them. A typedef and the struct it names count as one.
/// `used_by` of `/api/type/ID` (MCP's `type_info`), and `type`'s "Used
/// by".
pub fn type_users(
    conn: &Connection,
    binary_id: i64,
    type_id: i64,
) -> Result<serde_json::Value, String> {
    use crate::decompile::structs::{Base, READ, WRITE};
    use serde_json::json;
    use std::collections::{BTreeMap, BTreeSet};
    const MAX: usize = 1000;
    let base = super::serve::base_type_name;
    let (name, kind, underlying): (String, String, Option<String>) = conn
        .query_row(
            "SELECT name, kind, underlying FROM types WHERE id = ?1",
            [type_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .map_err(e)?;
    // The names it goes by: a typedef's struct, a struct's typedefs.
    let mut names: BTreeSet<String> = BTreeSet::new();
    names.insert(name.clone());
    if kind == "typedef"
        && let Some(u) = &underlying
        && !u.contains('*')
    {
        names.insert(base(u).to_string());
    }
    {
        let init_names: Vec<String> = names.iter().cloned().collect();
        let cond = (0..init_names.len())
            .map(|i| format!("instr(underlying, ?{}) > 0", 2 + i))
            .collect::<Vec<_>>()
            .join(" OR ");
        let sql = format!(
            "SELECT name, underlying FROM types
             WHERE binary_id = ?1 AND kind = 'typedef' AND underlying IS NOT NULL AND ({cond})"
        );
        let mut st = conn.prepare(&sql).map_err(e)?;
        let mut bind: Vec<&dyn rusqlite::ToSql> = Vec::with_capacity(1 + init_names.len());
        bind.push(&binary_id);
        for n in &init_names {
            bind.push(n);
        }
        let rows = st
            .query_map(bind.as_slice(), |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })
            .map_err(e)?;
        for row in rows {
            let (n, u) = row.map_err(e)?;
            if !u.contains('*') && names.contains(base(&u)) {
                names.insert(n);
            }
        }
    }
    let name_list: Vec<String> = names.iter().cloned().collect();
    let instr_any = |col: &str, start_idx: usize| -> String {
        (0..name_list.len())
            .map(|i| format!("instr({col}, ?{}) > 0", start_idx + i))
            .collect::<Vec<_>>()
            .join(" OR ")
    };
    let is_it = |t: &str| names.contains(base(t));
    // A pointer to it (one level): what field accesses go through.
    let points_to_it = |t: &str| {
        let t = t.trim();
        // (`Dog* const this`.)
        let t = t.strip_suffix(" const").unwrap_or(t).trim_end();
        t.ends_with('*') && !t.trim_end_matches('*').trim_end().ends_with('*') && is_it(t)
    };
    let mut truncated = false;
    // Types with a member of it (pre-filtered in SQL before sorting so huge
    // binaries don't sort millions of unrelated `type_members` rows).
    let mut members = Vec::new();
    {
        let sql = format!(
            "SELECT t.id, t.name, t.kind, m.kind, m.name, m.type, m.offset FROM type_members m
             JOIN types t ON t.id = m.type_id
             WHERE t.binary_id = ?1 AND m.kind IN ('field', 'static') AND ({})
             ORDER BY t.name, m.idx",
            instr_any("m.type", 2)
        );
        let mut st = conn.prepare(&sql).map_err(e)?;
        let mut bind: Vec<&dyn rusqlite::ToSql> = Vec::with_capacity(1 + name_list.len());
        bind.push(&binary_id);
        for n in &name_list {
            bind.push(n);
        }
        let rows = st
            .query_map(bind.as_slice(), |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, Option<i64>>(6)?,
                ))
            })
            .map_err(e)?;
        let mut seen = BTreeSet::new();
        for row in rows {
            let (id, t, k, mk, m, mt, off) = row.map_err(e)?;
            if !is_it(&mt) || !seen.insert((t.clone(), m.clone())) {
                continue;
            }
            if members.len() == MAX {
                truncated = true;
                break;
            }
            members.push(json!({ "type_id": id, "type": t, "kind": k, "member_kind": mk,
                                 "member": m, "member_type": mt, "offset": off }));
        }
    }
    // Globals of it.
    let mut globals = Vec::new();
    let mut global_ptrs: BTreeSet<u64> = BTreeSet::new();
    {
        let sql = format!(
            "SELECT address, name, type FROM debug_globals
             WHERE binary_id = ?1 AND ({}) ORDER BY address",
            instr_any("type", 2)
        );
        let mut st = conn.prepare(&sql).map_err(e)?;
        let mut bind: Vec<&dyn rusqlite::ToSql> = Vec::with_capacity(1 + name_list.len());
        bind.push(&binary_id);
        for n in &name_list {
            bind.push(n);
        }
        let rows = st
            .query_map(bind.as_slice(), |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?))
            })
            .map_err(e)?;
        for row in rows {
            let (a, n, t) = row.map_err(e)?;
            if !is_it(&t) {
                continue;
            }
            if points_to_it(&t) {
                global_ptrs.insert(a as u64);
            }
            if globals.len() == MAX {
                truncated = true;
                continue;
            }
            globals.push(json!({ "address": format!("{a:x}"), "name": n, "type": t }));
        }
    }
    // Functions taking or returning it: their prototypes, and the structs
    // recovered for their pointers.
    // (A name given in the project, else C++'s demangled one.)
    let label = format!(
        "COALESCE({}, f.demangled, {})",
        super::notes::user_name_sql("f"),
        super::funcs::label("f")
    );
    let mut ids: HashMap<u64, (i64, String)> = HashMap::default();
    let mut param_ptrs: crate::hmap::HashSet<(u64, u32)> = Default::default();
    let mut ret_ptrs: crate::hmap::HashSet<u64> = Default::default();
    let mut uses: BTreeMap<u64, Vec<String>> = BTreeMap::new();
    {
        let sql = format!(
            "SELECT f.address, f.id, {label}, f.analysis FROM functions f
             WHERE f.binary_id = ?1 AND f.analysis IS NOT NULL AND ({})
             ORDER BY f.address",
            instr_any("f.analysis", 2)
        );
        let mut st = conn.prepare(&sql).map_err(e)?;
        let mut bind: Vec<&dyn rusqlite::ToSql> = Vec::with_capacity(1 + name_list.len());
        bind.push(&binary_id);
        for n in &name_list {
            bind.push(n);
        }
        let rows = st
            .query_map(bind.as_slice(), |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                ))
            })
            .map_err(e)?;
        for row in rows {
            let (a, fid, fname, text) = row.map_err(e)?;
            let a = a as u64;
            ids.insert(a, (fid, fname));
            let (_, proto) = crate::decompile::analysis_from_json(&text);
            let Some(p) = proto else { continue };
            for (k, q) in p.params.iter().enumerate() {
                if is_it(&q.ty.text) {
                    if points_to_it(&q.ty.text) {
                        param_ptrs.insert((a, k as u32));
                    }
                    let n = q.name.as_ref().map(|n| format!(" {n}")).unwrap_or_default();
                    uses.entry(a).or_default().push(format!("parameter {} ({}{n})", k + 1, q.ty.text.trim()));
                }
            }
            if is_it(&p.ret.text) {
                if points_to_it(&p.ret.text) {
                    ret_ptrs.insert(a);
                }
                uses.entry(a).or_default().push(format!("result ({})", p.ret.text.trim()));
            }
        }
    }
    // Only deserialize `recovered_structs` if its JSON mentions one of the
    // target type names (avoids parsing 576k structs on every PDB/DWARF type click).
    let rec_matches = {
        let sql = format!(
            "SELECT 1 FROM recovered_structs WHERE binary_id = ?1 AND ({}) LIMIT 1",
            instr_any("data", 2)
        );
        let mut bind: Vec<&dyn rusqlite::ToSql> = Vec::with_capacity(1 + name_list.len());
        bind.push(&binary_id);
        for n in &name_list {
            bind.push(n);
        }
        conn.prepare(&sql)
            .and_then(|mut st| st.query_row(bind.as_slice(), |_| Ok(true)))
            .unwrap_or(false)
    };
    let rec = if rec_matches { recovered(conn, binary_id).ok() } else { None };
    if let Some(r) = &rec {
        for ((f, k), t) in &r.params {
            if is_it(t) && param_ptrs.insert((*f, *k)) {
                uses.entry(*f).or_default().push(format!("parameter {} ({}, recovered)", k + 1, t.trim()));
            }
        }
        for (f, t) in &r.rets {
            if is_it(t) && ret_ptrs.insert(*f) {
                uses.entry(*f).or_default().push(format!("result ({}, recovered)", t.trim()));
            }
        }
    }
    // Resolve function `(id, label)` on demand via the indexed `(binary_id, address)` key.
    let lookup_sql = format!(
        "SELECT f.id, {label} FROM functions f WHERE f.binary_id = ?1 AND f.address = ?2 LIMIT 1"
    );
    let mut lookup_st = conn.prepare(&lookup_sql).map_err(e)?;
    let mut ensure_id = |ids: &mut HashMap<u64, (i64, String)>, addr: u64| -> String {
        if !ids.contains_key(&addr)
            && let Ok((fid, fname)) =
                lookup_st.query_row(params![binary_id, addr as i64], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))
        {
            ids.insert(addr, (fid, fname));
        }
        ids.get(&addr)
            .map(|x| x.1.clone())
            .unwrap_or_else(|| format!("sub_{addr:x}"))
    };
    let mut functions = Vec::new();
    for (a, how) in &uses {
        if functions.len() == MAX {
            truncated = true;
            break;
        }
        let fname = ensure_id(&mut ids, *a);
        functions.push(json!({ "function_id": ids.get(a).map(|x| x.0), "function": fname,
                               "address": format!("{a:x}"), "how": how }));
    }
    // Fields read and written through its pointers.
    // (offset, size, name) of its fields: an offset inside one (an
    // embedded struct's) is named as in it (`base_ci +0x8`).
    let layout: Vec<(i64, i64, String)> = super::query::load_type(conn, type_id)
        .map(|t| {
            t.members
                .iter()
                .filter(|m| m.kind == crate::types::MemberKind::Field)
                .filter_map(|m| Some((m.offset? as i64, m.size.unwrap_or(0) as i64, m.name.clone())))
                .collect()
        })
        .unwrap_or_default();
    let field_at = |off: i64| -> Option<String> {
        if let Some((_, _, n)) = layout.iter().find(|(o, _, _)| *o == off) {
            return Some(n.clone());
        }
        let (o, _, n) = layout.iter().find(|(o, s, _)| *o < off && off < o + s)?;
        Some(format!("{n} +0x{:x}", off - o))
    };
    let mut by_off: BTreeMap<i64, Vec<(u64, String, u8, u8)>> = BTreeMap::new();
    if !param_ptrs.is_empty() || !ret_ptrs.is_empty() || !global_ptrs.is_empty() {
        let mut st = conn
            .prepare(
                "SELECT f.address, f.analysis FROM functions f
                 WHERE f.binary_id = ?1 AND f.analysis IS NOT NULL AND instr(f.analysis, '\"facts\"') > 0
                 ORDER BY f.address",
            )
            .map_err(e)?;
        let mut iter = st.query([binary_id]).map_err(e)?;
        while let Some(row) = iter.next().map_err(e)? {
            let f = row.get::<_, i64>(0).map_err(e)? as u64;
            let text: String = row.get(1).map_err(e)?;
            let Some(facts) = crate::decompile::facts_from_json(&text) else { continue };
            for (p, off, width, flags) in &facts.ptrs.access {
                if !p.derefs.is_empty() {
                    continue;
                }
                let how = match &p.base {
                    Base::Param(k) if param_ptrs.contains(&(f, *k)) => format!("parameter {}", k + 1),
                    Base::Ret if ret_ptrs.contains(&f) => "its result".to_string(),
                    Base::CallRet(g) if ret_ptrs.contains(g) => {
                        let gn = ensure_id(&mut ids, *g);
                        format!("what {gn} returns")
                    }
                    Base::CallArg(g, k) if param_ptrs.contains(&(*g, *k)) => {
                        let gn = ensure_id(&mut ids, *g);
                        format!("argument {} to {gn}", k + 1)
                    }
                    Base::Global(g) if global_ptrs.contains(g) => format!("global 0x{g:x}"),
                    _ => continue,
                };
                ensure_id(&mut ids, f);
                by_off.entry(*off).or_default().push((f, how, *width, *flags));
            }
        }
    }
    let name_of = |g: &u64| ids.get(g).map(|x| x.1.clone()).unwrap_or_else(|| format!("sub_{g:x}"));
    let mut refs_total = 0;
    let fields: Vec<serde_json::Value> = by_off
        .into_iter()
        .map(|(off, mut v)| {
            let wr = |fl: u8| fl & WRITE != 0;
            v.sort_by_key(|x| (x.0, !wr(x.3)));
            v.dedup();
            let n = v.len();
            let refs: Vec<serde_json::Value> = v
                .iter()
                .take((2 * MAX).saturating_sub(refs_total))
                .map(|(f, how, w, fl)| {
                    json!({
                        "function_id": ids.get(f).map(|x| x.0),
                        "function": name_of(f),
                        "address": format!("{f:x}"),
                        "through": how,
                        "width": w,
                        "access": match (wr(*fl), fl & READ != 0) {
                            (true, true) => "reads and writes",
                            (true, false) => "writes",
                            _ => "reads",
                        },
                    })
                })
                .collect();
            refs_total += refs.len();
            if refs.len() < n {
                truncated = true;
            }
            json!({
                "offset": format!("{off:x}"),
                "field": field_at(off),
                "functions": v.iter().map(|x| x.0).collect::<BTreeSet<_>>().len(),
                "writes": v.iter().filter(|x| wr(x.3)).count(),
                "refs": refs,
            })
        })
        .collect();
    Ok(json!({
        "names": names,
        "members": members,
        "globals": globals,
        "functions": functions,
        "fields": fields,
        "truncated": truncated,
    }))
}

/// `type_users` as text (`type`'s "Used by").
pub fn type_users_text(v: &serde_json::Value) -> String {
    let mut out = String::new();
    let list = |k: &str| v[k].as_array().cloned().unwrap_or_default();
    let (members, globals, functions, fields) = (list("members"), list("globals"), list("functions"), list("fields"));
    if members.is_empty() && globals.is_empty() && functions.is_empty() && fields.is_empty() {
        return "\nUsed by: nothing the debug information, the analysis or the project shows\n".into();
    }
    out.push_str("\nUsed by:\n");
    let s = |x: &serde_json::Value| x.as_str().unwrap_or("").to_string();
    if !members.is_empty() {
        out.push_str("  Members of:\n");
        for m in &members {
            out.push_str(&format!("    {} {}: {} {}\n", s(&m["kind"]), s(&m["type"]), s(&m["member_type"]), s(&m["member"])));
        }
    }
    if !globals.is_empty() {
        out.push_str("  Globals:\n");
        for g in &globals {
            out.push_str(&format!("    {} {}  (0x{})\n", s(&g["type"]), s(&g["name"]), s(&g["address"])));
        }
    }
    if !functions.is_empty() {
        out.push_str("  Functions:\n");
        for f in &functions {
            let how: Vec<String> = f["how"].as_array().into_iter().flatten().map(s).collect();
            out.push_str(&format!("    {} (0x{}): {}\n", s(&f["function"]), s(&f["address"]), how.join(", ")));
        }
    }
    if !fields.is_empty() {
        out.push_str("  Fields read and written through its pointers:\n");
        for f in &fields {
            let field = f["field"].as_str().map(|n| format!(" {n}")).unwrap_or_default();
            out.push_str(&format!(
                "    +0x{}{field}: {} function{}, {} write{}\n",
                s(&f["offset"]),
                f["functions"],
                if f["functions"] == 1 { "" } else { "s" },
                f["writes"],
                if f["writes"] == 1 { "" } else { "s" }
            ));
            for r in f["refs"].as_array().into_iter().flatten().take(8) {
                out.push_str(&format!("      {} (0x{}) {}, through {}\n", s(&r["function"]), s(&r["address"]), s(&r["access"]), s(&r["through"])));
            }
        }
    }
    if v["truncated"] == true {
        out.push_str("  (more than shown)\n");
    }
    out
}

/// The debug information's global variables, as C that compiles names
/// them: address, name, type.
/// (A function's static, which the debug information names `a` or
/// `nextage`: named as its symbol is, `a.61` (gcc) or `sweepgen.nextage`
/// (clang), as C that compiles declares it and as before the debug
/// information gave its type. Without a symbol of the name (MinGW's): a
/// name two of them have taken apart by the address, `a_14009c3e0`, and
/// added to the names the side-by-side run looks up (`recompile`). Change
/// 963, `KIRE_DWARF_LOCAL_STATICS_OFF`.)
pub(crate) fn debug_global_names(conn: &Connection, binary_id: i64) -> Result<Vec<(u64, String, String)>, String> {
    let mut st = conn
        .prepare("SELECT address, name, type FROM debug_globals WHERE binary_id = ?1")
        .map_err(e)?;
    let rows = st
        .query_map([binary_id], |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, String>(1)?, r.get::<_, String>(2)?)))
        .map_err(e)?;
    let mut globals: Vec<(u64, String, String)> = rows.flatten().collect();
    if crate::switches::on("KIRE_DWARF_LOCAL_STATICS_OFF") {
        return Ok(globals);
    }
    let mut st = conn
        .prepare("SELECT address, name FROM symbols WHERE binary_id = ?1 AND address IS NOT NULL")
        .map_err(e)?;
    let mut at: HashMap<u64, Vec<String>> = HashMap::default();
    for (a, n) in st
        .query_map([binary_id], |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, String>(1)?)))
        .map_err(e)?
        .flatten()
    {
        at.entry(a).or_default().push(n);
    }
    let mut unnamed: Vec<usize> = Vec::new();
    for (i, (a, n, _)) in globals.iter_mut().enumerate() {
        let names = at.get(a).map(|v| v.as_slice()).unwrap_or(&[]);
        if names.iter().any(|s| s == n) {
            continue;
        }
        let local = names.iter().find(|s| {
            s.strip_prefix(n.as_str()).is_some_and(|r| r.starts_with('.') && r[1..].bytes().all(|b| b.is_ascii_digit()))
                || s.strip_suffix(n.as_str()).is_some_and(|r| r.ends_with('.') && r.len() > 1)
        });
        match local {
            Some(s) => *n = s.clone(),
            None => unnamed.push(i),
        }
    }
    let mut count: HashMap<String, usize> = HashMap::default();
    for (_, n, _) in &globals {
        *count.entry(n.clone()).or_default() += 1;
    }
    let symbol_names: HashSet<&str> = at.values().flatten().map(|s| s.as_str()).collect();
    for i in unnamed {
        let (a, n, _) = &mut globals[i];
        if count.get(n.as_str()).is_some_and(|c| *c > 1) || symbol_names.contains(n.as_str()) {
            *n = format!("{n}_{a:x}");
        }
    }
    Ok(globals)
}
