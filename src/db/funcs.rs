//! Functions and calls in a project: shared by the `functions` and `calls`
//! commands and the web viewer.
//!
//! A call to an imported symbol is followed to the binary that provides it
//! (through the import's resolution), so "called by" includes callers in
//! other binaries.

use crate::hmap::HashMap;

use rusqlite::{Connection, params};

/// SQL for the name shown for function `alias`: the name given in the
/// project, its symbol, the name of a function with the same code,
/// "entry", or `sub_ADDRESS`.
pub fn label(alias: &str) -> String {
    format!(
        "COALESCE({u}, {a}.name, {a}.matched_name, CASE WHEN {a}.sources LIKE '%entry%' THEN 'entry' ELSE 'sub_' || printf('%x', {a}.address) END)",
        a = alias,
        u = super::notes::user_name_sql(alias)
    )
}

/// A function somewhere in the project.
#[derive(Debug, Clone)]
pub struct FnRef {
    pub id: i64,
    pub binary_id: i64,
    pub binary: String,
    pub label: String,
    pub address: i64,
}

/// One call instruction in a function, and what it reaches.
#[derive(Debug, Clone)]
pub struct Callee {
    pub site: i64,
    /// Direct calls: the called address.
    pub target: Option<i64>,
    /// The called function, in the same binary (possibly an import stub).
    pub local: Option<FnRef>,
    /// The imported symbol called, as `library!name` or `name`.
    pub import: Option<String>,
    /// Where the import resolves: the providing binary and, when its
    /// functions are known, the function.
    pub provider: Option<(i64, String)>,
    pub remote: Option<FnRef>,
    /// A jump to the function (tail call) rather than a call.
    pub tail: bool,
}

/// A call instruction that reaches a function.
#[derive(Debug, Clone)]
pub struct Caller {
    pub function: FnRef,
    pub site: i64,
    /// For callers in other binaries: the import they call it through.
    pub via: Option<String>,
    pub tail: bool,
}

fn fn_ref(r: &rusqlite::Row) -> rusqlite::Result<FnRef> {
    Ok(FnRef {
        id: r.get(0)?,
        binary_id: r.get(1)?,
        binary: r.get(2)?,
        label: r.get(3)?,
        address: r.get(4)?,
    })
}

fn opt_ref(r: &rusqlite::Row, at: usize) -> rusqlite::Result<Option<FnRef>> {
    let id: Option<i64> = r.get(at)?;
    Ok(match id {
        Some(id) => Some(FnRef {
            id,
            binary_id: r.get(at + 1)?,
            binary: r.get(at + 2)?,
            label: r.get(at + 3)?,
            address: r.get(at + 4)?,
        }),
        None => None,
    })
}

/// The import row a call goes through.
const CALL_IMPORT: &str = "(SELECT i2.id FROM imports i2 WHERE i2.binary_id = c.binary_id AND i2.name = c.import_name
      AND (c.import_library IS NULL OR i2.library IS NULL OR i2.library = c.import_library COLLATE NOCASE)
      ORDER BY i2.resolved_symbol_id IS NULL LIMIT 1)";

/// The calls made by function `id` (at most `limit`).
pub fn callees(conn: &Connection, id: i64, limit: i64) -> rusqlite::Result<Vec<Callee>> {
    let sql = format!(
        "SELECT c.site, c.target, c.import_library, COALESCE(u.name, c.import_name),
                g.id, g.binary_id, gb.name, {lg}, g.address,
                p.id, p.name,
                h.id, h.binary_id, p.name, {lh}, h.address, c.tail
         FROM calls c
         LEFT JOIN user_import_names u ON u.library = c.import_library COLLATE NOCASE AND u.import = c.import_name
         LEFT JOIN functions g ON g.id = c.callee_id
         LEFT JOIN binaries gb ON gb.id = g.binary_id
         LEFT JOIN imports i ON c.import_name IS NOT NULL AND i.id = {CALL_IMPORT}
         LEFT JOIN import_targets it ON it.import_id = i.id
         LEFT JOIN symbols s ON s.id = COALESCE(it.resolved_symbol_id, i.resolved_symbol_id)
         LEFT JOIN binaries p ON p.id = s.binary_id
         LEFT JOIN functions h ON h.id = (SELECT h2.id FROM functions h2
              WHERE h2.binary_id = s.binary_id
                -- (A Thumb function's symbol is odd, one past its start; but
                -- a function there, in x86's code, is that one: 1092.)
                AND h2.address IN (s.address, s.address - (s.address & 1))
                AND (s.section IS NULL OR h2.section = s.section)
              ORDER BY h2.address DESC LIMIT 1)
         WHERE c.caller_id = ?1
           -- (Not a jump to its own piece, of a function laid out in
           -- pieces: that is the function itself. `IS`: most have no `piece_of`,
           -- and with `=` no jump to another function was listed until
           -- change 1086.)
           AND NOT (c.tail = 1 AND g.id IS NOT NULL AND (g.id = c.caller_id OR g.piece_of IS c.caller_id))
         ORDER BY c.site, p.id LIMIT ?2",
        lg = label("g"),
        lh = label("h"),
    );
    let mut st = conn.prepare_cached(&sql)?;
    let rows = st.query_map(params![id, limit], |r| {
        let lib: Option<String> = r.get(2)?;
        let name: Option<String> = r.get(3)?;
        let pid: Option<i64> = r.get(9)?;
        Ok(Callee {
            site: r.get(0)?,
            target: r.get(1)?,
            import: name.map(|n| match lib {
                Some(l) => format!("{l}!{n}"),
                None => n,
            }),
            local: opt_ref(r, 4)?,
            provider: match pid {
                Some(p) => Some((p, r.get(10)?)),
                None => None,
            },
            remote: opt_ref(r, 11)?,
            tail: r.get::<_, i64>(16)? != 0,
        })
    })?;
    rows.collect()
}

/// The calls that reach function `id`, from its binary and from others
/// (at most `limit` of each).
pub fn callers(conn: &Connection, id: i64, limit: i64) -> rusqlite::Result<Vec<Caller>> {
    let mut out = Vec::new();
    let sql = format!(
        "SELECT cf.id, cf.binary_id, b.name, {lc}, cf.address, c.site, c.tail
         FROM calls c JOIN functions cf ON cf.id = c.caller_id JOIN binaries b ON b.id = cf.binary_id
         WHERE c.callee_id = ?1 ORDER BY cf.address, c.site LIMIT ?2",
        lc = label("cf")
    );
    let mut st = conn.prepare_cached(&sql)?;
    for r in st.query_map(params![id, limit], |r| {
        Ok(Caller {
            function: fn_ref(r)?,
            site: r.get(5)?,
            via: None,
            tail: r.get::<_, i64>(6)? != 0,
        })
    })? {
        out.push(r?);
    }
    // Callers in other binaries, through an import resolved to this
    // function's exported symbol (including multi-ABI VM `import_targets`).
    let sql = format!(
        "SELECT DISTINCT cf.id, cf.binary_id, cb.name, {lc}, cf.address, c.site, ri.name, c.tail
         FROM functions f
         JOIN symbols s ON s.binary_id = f.binary_id
              AND s.address IN (f.address, f.address + 1)
              AND (s.address = f.address OR s.address & 1 AND NOT EXISTS
                   (SELECT 1 FROM functions e WHERE e.binary_id = s.binary_id AND e.address = s.address))
              AND s.exported = 1
         JOIN (
             SELECT binary_id, library, name, resolved_symbol_id
             FROM imports WHERE resolved_symbol_id IS NOT NULL
             UNION
             SELECT i.binary_id, i.library, i.name, it.resolved_symbol_id
             FROM import_targets it JOIN imports i ON i.id = it.import_id
         ) ri ON ri.resolved_symbol_id = s.id
         JOIN calls c ON c.binary_id = ri.binary_id AND c.import_name = ri.name
              AND (c.import_library IS NULL OR ri.library IS NULL OR c.import_library = ri.library COLLATE NOCASE)
         JOIN functions cf ON cf.id = c.caller_id
         JOIN binaries cb ON cb.id = c.binary_id
         WHERE f.id = ?1 AND cf.import_name IS NULL
         ORDER BY cb.name COLLATE NOCASE, cf.address, c.site LIMIT ?2",
        lc = label("cf")
    );
    let mut st = conn.prepare_cached(&sql)?;
    for r in st.query_map(params![id, limit], |r| {
        Ok(Caller {
            function: fn_ref(r)?,
            site: r.get(5)?,
            via: r.get(6)?,
            tail: r.get::<_, i64>(7)? != 0,
        })
    })? {
        out.push(r?);
    }
    Ok(out)
}

/// Functions of a binary named `sel`: a hex address (with or without
/// `0x`), or a name (raw, demangled or shown label).
pub fn find(conn: &Connection, binary_id: i64, sel: &str) -> rusqlite::Result<Vec<FnRef>> {
    let sql = format!(
        "SELECT f.id, f.binary_id, b.name, {l}, f.address FROM functions f JOIN binaries b ON b.id = f.binary_id
         WHERE f.binary_id = ?1 AND (f.name = ?2 OR f.demangled = ?2 OR {l} = ?2 OR f.address = ?3)
         ORDER BY f.address",
        l = label("f")
    );
    let addr = u64::from_str_radix(sel.trim_start_matches("0x"), 16)
        .map(|a| a as i64)
        .unwrap_or(-1);
    let mut st = conn.prepare_cached(&sql)?;
    let v: Vec<FnRef> = st
        .query_map(params![binary_id, sel, addr], fn_ref)?
        .collect::<Result<_, _>>()?;
    if !v.is_empty() {
        return Ok(v);
    }
    // Case-insensitive, for names typed by hand.
    let sql = format!(
        "SELECT f.id, f.binary_id, b.name, {l}, f.address FROM functions f JOIN binaries b ON b.id = f.binary_id
         WHERE f.binary_id = ?1 AND (f.name = ?2 COLLATE NOCASE OR f.demangled = ?2 COLLATE NOCASE)
         ORDER BY f.address",
        l = label("f")
    );
    let mut st = conn.prepare_cached(&sql)?;
    let v: Vec<FnRef> = st
        .query_map(params![binary_id, sel], fn_ref)?
        .collect::<Result<_, _>>()?;
    if !v.is_empty() || sel.contains('(') {
        return Ok(v);
    }
    // A C++ name without its parameters (`FormMain::GeneraKey` for
    // `FormMain::GeneraKey(std::string)`): its overloads, if several.
    let sql = format!(
        "SELECT f.id, f.binary_id, b.name, {l}, f.address FROM functions f JOIN binaries b ON b.id = f.binary_id
         WHERE f.binary_id = ?1 AND (f.demangled LIKE ?2 ESCAPE '\\' OR {l} LIKE ?2 ESCAPE '\\')
         ORDER BY f.address",
        l = label("f")
    );
    let pat = format!("{}(%", like_escape(sel));
    let mut st = conn.prepare_cached(&sql)?;
    let v: Vec<FnRef> = st
        .query_map(params![binary_id, pat], fn_ref)?
        .collect::<Result<_, _>>()?;
    if !v.is_empty() || sel.contains("::") {
        return Ok(v);
    }
    // A method by its own name (`GeneraKey` for `FormMain::GeneraKey`).
    let pat = format!("%::{}(%", like_escape(sel));
    st.query_map(params![binary_id, pat], fn_ref)?.collect()
}

fn like_escape(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if matches!(c, '%' | '_' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// The one function `sel` names anywhere in the project, for the API and
/// the MCP tools: its id (digits), its name (the shown one, the symbol,
/// demangled, or a C++ name without its parameters) or its address (hex,
/// `0x` optional), with `BINARY!` before it to say which binary. When it
/// names none or several, the error says which there are (or which names
/// come close).
pub fn resolve(conn: &Connection, sel: &str) -> Result<i64, String> {
    let sel = sel.trim();
    if let Ok(id) = sel.parse::<i64>() {
        return Ok(id);
    }
    let binaries: Vec<(i64, String)> = {
        let mut st = conn
            .prepare_cached("SELECT id, name FROM binaries ORDER BY id")
            .map_err(|e| e.to_string())?;
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(|e| e.to_string())?
            .collect::<Result<_, _>>()
            .map_err(|e| e.to_string())?
    };
    // `BINARY!NAME`, when what is before the `!` is a binary.
    let (scope, name) = match sel.split_once('!') {
        Some((b, n)) if !b.is_empty() && !n.is_empty() => match super::query::one(conn, b) {
            Ok(row) => (vec![(row.id, row.name)], n.trim()),
            Err(_) => (binaries.clone(), sel),
        },
        _ => (binaries.clone(), sel),
    };
    let mut found = Vec::new();
    for (id, _) in &scope {
        found.extend(find(conn, *id, name).map_err(|e| e.to_string())?);
    }
    match found.len() {
        1 => Ok(found[0].id),
        0 => {
            let mut msg = format!("no function '{name}'");
            // An import of a library the project has no functions of (a
            // system library added with its exports only).
            let imported: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM calls WHERE import_name = ?1",
                    [name],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            if imported > 0 {
                msg.push_str(&format!(
                    "; it is an import called from {imported} place{} (import_callers lists them)",
                    if imported == 1 { "" } else { "s" }
                ));
                return Err(msg);
            }
            let close = close_names(conn, &scope, name).map_err(|e| e.to_string())?;
            if close.is_empty() {
                msg.push_str(" (list_functions finds functions by part of their name)");
            } else {
                msg.push_str("; these come close:");
                for f in close {
                    msg.push_str(&listed(conn, &f));
                }
            }
            Err(msg)
        }
        n => {
            let mut msg = format!("'{name}' names {n} functions; give the id:");
            for f in found.iter().take(20) {
                msg.push_str(&listed(conn, f));
            }
            if n > 20 {
                msg.push_str(&format!("\n  … and {} more", n - 20));
            }
            Err(msg)
        }
    }
}

/// One line of a list of functions: id, binary, address, name (and its
/// demangled form when that differs).
fn listed(conn: &Connection, f: &FnRef) -> String {
    let demangled: Option<String> = conn
        .query_row(
            "SELECT demangled FROM functions WHERE id = ?1",
            [f.id],
            |r| r.get(0),
        )
        .ok()
        .flatten();
    match demangled.filter(|d| *d != f.label) {
        Some(d) => format!(
            "\n  {:>6}  {}  {:#x}  {}  ({d})",
            f.id, f.binary, f.address, f.label
        ),
        None => format!(
            "\n  {:>6}  {}  {:#x}  {}",
            f.id, f.binary, f.address, f.label
        ),
    }
}

/// Functions whose name contains `name` (case-insensitively), at most ten.
fn close_names(
    conn: &Connection,
    scope: &[(i64, String)],
    name: &str,
) -> rusqlite::Result<Vec<FnRef>> {
    let sql = format!(
        "SELECT f.id, f.binary_id, b.name, {l}, f.address FROM functions f JOIN binaries b ON b.id = f.binary_id
         WHERE f.binary_id = ?1 AND (f.demangled LIKE ?2 ESCAPE '\\' OR {l} LIKE ?2 ESCAPE '\\')
         ORDER BY length({l}), f.address LIMIT 10",
        l = label("f")
    );
    let pat = format!("%{}%", like_escape(name));
    let mut out = Vec::new();
    let mut st = conn.prepare_cached(&sql)?;
    for (id, _) in scope {
        if out.len() >= 10 {
            break;
        }
        let v: Vec<FnRef> = st
            .query_map(params![id, pat], fn_ref)?
            .collect::<Result<_, _>>()?;
        out.extend(v);
    }
    out.truncate(10);
    Ok(out)
}

// ---------------------------------------------------------------------------
// Disassembly, read from the binary on disk
// ---------------------------------------------------------------------------

/// Disassembly of one function, objdump-style, from the file it was
/// analysed from. Fails when the file is gone or has changed since.
pub struct Listing {
    pub text: String,
    /// The listing was cut short (very large function).
    pub truncated: bool,
    /// Where the code comes from: (address, index in `sources`, line), by
    /// address; each runs to the next.
    pub map: Vec<(u64, usize, u32)>,
    /// The source files of the code, the one with the most code first.
    pub sources: Vec<SourceText>,
}

/// A source file, or the part of it around the function's code.
pub struct SourceText {
    /// As the debug information records it.
    pub file: String,
    /// Where it was found on this computer.
    pub found: Option<String>,
    /// The number of the first line in `lines`.
    pub first: u32,
    pub lines: Vec<String>,
}

/// Source files up to this many lines are shown whole; of longer ones,
/// the part around the code.
const WHOLE_FILE_LINES: usize = 3000;
const CONTEXT_LINES: u32 = 200;

fn source_texts(
    rows: &[(u64, &str, u32)],
    dirs: &[std::path::PathBuf],
) -> (Vec<(u64, usize, u32)>, Vec<SourceText>) {
    // Files by how many rows they have, most first.
    let mut count: Vec<(&str, usize, u32, u32)> = Vec::new();
    for &(_, f, l) in rows {
        match count.iter_mut().find(|c| c.0 == f) {
            Some(c) => {
                c.1 += 1;
                c.2 = c.2.min(l);
                c.3 = c.3.max(l);
            }
            None => count.push((f, 1, l, l)),
        }
    }
    count.sort_by_key(|c| std::cmp::Reverse(c.1));
    let sources: Vec<SourceText> = count
        .iter()
        .map(|&(file, _, lo, hi)| {
            let found = crate::lines::find_source(file, dirs);
            let text = found
                .as_ref()
                .and_then(|p| std::fs::read(p).ok())
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .unwrap_or_default();
            let all: Vec<&str> = text.lines().collect();
            let (first, last) = if all.len() <= WHOLE_FILE_LINES {
                (1, all.len() as u32)
            } else {
                (
                    lo.saturating_sub(CONTEXT_LINES).max(1),
                    (hi + CONTEXT_LINES).min(all.len() as u32),
                )
            };
            SourceText {
                file: file.to_string(),
                found: found.map(|p| p.to_string_lossy().into_owned()),
                first,
                lines: all
                    .get(first.saturating_sub(1) as usize..last as usize)
                    .unwrap_or_default()
                    .iter()
                    .map(|s| s.to_string())
                    .collect(),
            }
        })
        .collect();
    let map = rows
        .iter()
        .map(|&(a, f, l)| (a, count.iter().position(|c| c.0 == f).unwrap_or(0), l))
        .collect();
    (map, sources)
}

/// Longest stretch of code disassembled for one function.
const MAX_BYTES: u64 = 64 * 1024;

/// The address after the last instruction of an objdump-style listing:
/// each line's address plus the bytes it shows (an instruction's bytes
/// that don't fit on its line go on lines of their own, with their
/// address).
pub fn listing_end(text: &str) -> Option<u64> {
    text.lines()
        .filter_map(|l| {
            let (addr, rest) = l.split_once(":\t")?;
            let a = u64::from_str_radix(addr.trim(), 16).ok()?;
            let bytes = rest.split('\t').next()?;
            let n = bytes
                .split_whitespace()
                .take_while(|b| b.len() == 2 && b.bytes().all(|c| c.is_ascii_hexdigit()))
                .count() as u64;
            (n > 0).then_some(a + n)
        })
        .max()
}

pub struct DisasmOpts<'a> {
    pub section: &'a str,
    pub address: u64,
    pub size: u64,
    pub intel: bool,
    pub functions: &'a [(u64, String, String, bool)],
    pub debug_file: Option<&'a str>,
    pub source_dirs: &'a [std::path::PathBuf],
    pub data: &'a [(u64, u64)],
}

/// `functions` (address, name, section) label the code, so calls in a
/// stripped binary show `<sub_401000>` rather than a distant symbol.
pub fn disassemble(path: &str, sha256: &str, opts: &DisasmOpts) -> Result<Listing, String> {
    with_binary(path, sha256, |obj, full, file| {
        disassemble_obj(obj, full, file, opts)
    })
}

/// Apply persisted `-M` RISC-V extension overrides (stored in the opened
/// project DB's `meta` table) to `obj` when it is a RISC-V binary.
pub fn apply_stored_riscv_exts(obj: &crate::model::Obj, sha256: &str) {
    if !matches!(
        obj.arch,
        crate::model::Arch::RiscV32 | crate::model::Arch::RiscV64
    ) {
        return;
    }
    if let Some(opts) = crate::util::project_files()
        .into_iter()
        .rev()
        .find_map(|p| super::store::read_riscv_exts(&p, sha256))
    {
        obj.apply_riscv_ext_options(&opts);
    }
}

/// Open the binary at `path` (an archive member as `lib.a(member)`), check
/// it is the one that was analysed, and run `f` on it (with the path and
/// the file it was found in).
pub fn with_binary<T>(
    path: &str,
    sha256: &str,
    f: impl FnOnce(&crate::model::Obj, &str, &str) -> Result<T, String>,
) -> Result<T, String> {
    let b = load_binary(path, sha256)?;
    // (An AROS program laid out as its loader does: `link`; an object
    // file as a program: `objlink::laid_out`.)
    let bytes = crate::link::linked(&b.data);
    let bytes = crate::objlink::laid_out(&bytes);
    let obj = crate::model::Obj::parse(&b.name, &bytes).map_err(|err| format!("{path}: {err}"))?;
    apply_stored_riscv_exts(&obj, sha256);
    f(&obj, &b.full, &b.file)
}

/// A binary's bytes as analysed (an archive member's), found by
/// `load_binary`.
pub struct Loaded {
    /// The path it was found at (as the project names it: with its
    /// member, `lib.a(member)`), and the file that is.
    pub full: String,
    pub file: String,
    pub name: String,
    pub data: std::sync::Arc<Vec<u8>>,
}

/// Find the binary added from `path` with these bytes: there (or as the
/// other system names it, Windows and WSL); else the same file under the
/// project's folder by the end of that path (the project copied with its
/// binaries beside it); else the copy the project keeps (`db PROJECT
/// embed`).
pub fn load_binary(path: &str, sha256: &str) -> Result<Loaded, String> {
    // The file a path names: itself, or the archive or bundle it is a
    // member of (`lib.a(member)`, `App.apk[classes.dex]`).
    let file_of = |full: &str| -> Option<String> {
        [
            Some(full.to_string()),
            full.strip_suffix(')')
                .and_then(|p| p.rfind('(').map(|i| p[..i].to_string())),
            full.strip_suffix(']')
                .and_then(|p| p.rfind('[').map(|i| p[..i].to_string())),
        ]
        .into_iter()
        .flatten()
        .find(|p| std::path::Path::new(p).is_file())
    };
    let member = |full: &str, file: &str, data: &[u8]| -> Option<(String, Vec<u8>, String)> {
        let items = super::inputs(std::path::Path::new(file), data, None);
        items.iter().find(|i| i.path == full).map(|i| {
            (
                i.name.clone(),
                i.data.to_vec(),
                super::extract::sha256_hex(i.data),
            )
        })
    };
    for full in [Some(path.to_string()), crate::util::other_system_path(path)]
        .into_iter()
        .flatten()
    {
        if let Some(file) = file_of(&full) {
            let data = std::fs::read(&file).map_err(|err| format!("{file}: {err}"))?;
            let (name, bytes, sha) = member(&full, &file, &data)
                .ok_or_else(|| format!("{path}: not found in {file}"))?;
            if sha != sha256 {
                // Changed since: the copy the project keeps, if it does.
                if let Some(l) = stored_binary(path, sha256) {
                    return Ok(l);
                }
                return Err(format!(
                    "{path} has changed since it was analysed; add it again to update the project"
                ));
            }
            return Ok(Loaded {
                full,
                file,
                name,
                data: std::sync::Arc::new(bytes),
            });
        }
    }
    // Not where it was added (the project copied to another computer):
    // the same file under the project's folder, by the path's last parts
    // (`demo\corpus.db` beside `demo\corpus\gcc-O2\lua-gcc`), if its bytes
    // are the ones analysed.
    for full in crate::util::moved_paths(path) {
        let Some(file) = file_of(&full) else { continue };
        let Ok(data) = std::fs::read(&file) else {
            continue;
        };
        if let Some((name, bytes, sha)) = member(&full, &file, &data)
            && sha == sha256
        {
            return Ok(Loaded {
                full,
                file,
                name,
                data: std::sync::Arc::new(bytes),
            });
        }
    }
    if let Some(l) = stored_binary(path, sha256) {
        return Ok(l);
    }
    let roots = crate::util::binary_roots();
    Err(format!(
        "{path} is not on this computer any more{}",
        if roots.is_empty() {
            String::new()
        } else {
            format!(
                " (nor under {} by the end of its path, nor kept in the project: copy the binaries with the project, in the same folders beside it, or keep them in it with `db PROJECT embed`)",
                roots
                    .iter()
                    .map(|r| r.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        }
    ))
}

/// The copy of a binary a project opened keeps (`binary_files`), the
/// last few read kept in memory (a function after another in the viewer).
fn stored_binary(path: &str, sha256: &str) -> Option<Loaded> {
    type Recent = Vec<(String, String, std::sync::Arc<Vec<u8>>)>;
    static RECENT: std::sync::Mutex<Recent> = std::sync::Mutex::new(Vec::new());
    let hit = RECENT.lock().ok().and_then(|v| {
        v.iter()
            .find(|(s, _, _)| s == sha256)
            .map(|(_, n, d)| (n.clone(), d.clone()))
    });
    let (name, data) = match hit {
        Some(x) => x,
        None => {
            let (name, data) = crate::util::project_files()
                .into_iter()
                .find_map(|p| super::store::read_stored(&p, sha256))?;
            let data = std::sync::Arc::new(data);
            if let Ok(mut v) = RECENT.lock() {
                v.insert(0, (sha256.to_string(), name.clone(), data.clone()));
                v.truncate(4);
            }
            (name, data)
        }
    };
    Some(Loaded {
        full: path.to_string(),
        file: path.to_string(),
        name,
        data,
    })
}

/// All of a binary's code sections disassembled (no source lines), for a
/// search of every function's instructions.
pub fn disassemble_code(
    path: &str,
    sha256: &str,
    intel: bool,
    functions: &[(u64, String, String, bool)],
) -> Result<String, String> {
    with_binary(path, sha256, |obj, _, _| {
        let syms = symbol_map(obj, functions);
        let opts = crate::disasm::DisasmOpts {
            all: false,
            intel,
            show_raw: true,
            zeros: false,
            start: None,
            stop: None,
            relocs: obj.relocatable,
            dyn_relocs: false,
            only: &[],
            symbol: None,
            demangle: false,
            wide: false,
        };
        let mut out = String::new();
        crate::disasm::disassemble(obj, &syms, &opts, None, &mut out);
        let mut notes = LineNotes::new(obj, intel);
        Ok(out
            .lines()
            .map(|l| match notes.note(l) {
                Some(v) => format!("{l}  ; {v}\n"),
                None => format!("{l}\n"),
            })
            .collect())
    })
}

fn disassemble_obj(
    obj: &crate::model::Obj,
    full: &str,
    file: &str,
    opts: &DisasmOpts,
) -> Result<Listing, String> {
    let prep = DisasmPrep::new(
        obj,
        full,
        file,
        opts.functions,
        opts.debug_file,
        opts.source_dirs,
    );
    disassemble_with(
        obj,
        &prep,
        opts.section,
        opts.address,
        opts.size,
        opts.intel,
        opts.data,
    )
}

/// What a section's disassembly needs of the whole binary: its symbols with
/// the functions' names, the tables of code addresses among its code, the
/// functions' names by address, the source lines. Worked out for each
/// function shown, or kept with a binary's kept decompiler
/// (`serve::session`: Spotify's libcef.dll's 782,679 functions read and
/// sorted, and all its code looked through for tables, for each). Since
/// change 460.
pub struct DisasmPrep {
    syms: crate::symbols::SymMap,
    tables: std::collections::BTreeMap<u64, u64>,
    names: std::collections::HashMap<u64, String>,
    lines: Lines,
}

impl DisasmPrep {
    pub fn new(
        obj: &crate::model::Obj,
        full: &str,
        file: &str,
        functions: &[(u64, String, String, bool)],
        debug_file: Option<&str>,
        source_dirs: &[std::path::PathBuf],
    ) -> DisasmPrep {
        let mut names = std::collections::HashMap::new();
        for f in functions {
            names.entry(f.0).or_insert_with(|| f.1.clone());
        }
        DisasmPrep {
            syms: symbol_map(obj, functions),
            tables: crate::pointers::code_tables(obj).into_iter().map(|t| (t.at, t.value)).collect(),
            names,
            lines: Lines::load(obj, full, file, debug_file, source_dirs),
        }
    }
}

/// `disassemble_obj` with what it needs of the whole binary worked out.
pub fn disassemble_with(
    obj: &crate::model::Obj,
    prep: &DisasmPrep,
    section: &str,
    address: u64,
    size: u64,
    intel: bool,
    data: &[(u64, u64)],
) -> Result<Listing, String> {
    // JVM `.class` method: emit `javap -c`-style bytecode listing.
    if let Some(cf) = obj.jvm()
        && let Some(method) = cf
            .methods
            .iter()
            .find(|m| m.code.as_ref().is_some_and(|c| c.code_offset == address))
    {
        return Ok(Listing {
            text: crate::jvm::bytecode::format_method_listing(cf, method),
            truncated: false,
            map: Vec::new(),
            sources: Vec::new(),
        });
    }
    // Lua `.luac` prototype: emit `luac -l`-style bytecode listing.
    if let Some(chunk) = obj.lua()
        && let Some(proto) = chunk.proto_by_va(address)
    {
        return Ok(Listing {
            text: crate::lua::bytecode::disassemble_proto(proto, chunk.version),
            truncated: false,
            map: Vec::new(),
            sources: Vec::new(),
        });
    }
    // WebAssembly `.wasm` function: emit WAT listing.
    if let Some(wm) = obj.wasm()
        && let Some(func) = wm.func_by_va(address)
    {
        return Ok(Listing {
            text: crate::wasm::bytecode::disassemble_func(wm, func),
            truncated: false,
            map: Vec::new(),
            sources: Vec::new(),
        });
    }
    // Python `.pyc` code object: emit CPython bytecode listing.
    if let Some(pyc) = obj.pyc()
        && let Some(func) = pyc.func_by_vma(address)
    {
        return Ok(Listing {
            text: crate::pyc::bytecode::disassemble_func(pyc, func),
            truncated: false,
            map: Vec::new(),
            sources: Vec::new(),
        });
    }
    // Android Dalvik `.dex` method: emit Dalvik bytecode listing.
    if let Some(dex) = obj.dex()
        && let Some((cls, method)) = dex.method_by_va(address)
    {
        return Ok(Listing {
            text: crate::dex::bytecode::format_method_listing(dex, cls, method),
            truncated: false,
            map: Vec::new(),
            sources: Vec::new(),
        });
    }
    // .NET managed method: emit `ildasm`-style CIL listing instead of x86 bytes.
    if let Some(asm) = obj.dotnet()
        && let Some(method) = asm.method_at_va(address)
    {
        return Ok(Listing {
            text: crate::dotnet::cil::format_il_listing(obj, asm, method),
            truncated: false,
            map: Vec::new(),
            sources: Vec::new(),
        });
    }
    let syms = &prep.syms;
    let truncated = size > MAX_BYTES;
    let only = [section.to_string()];
    let opts = crate::disasm::DisasmOpts {
        all: false,
        intel,
        show_raw: true,
        zeros: false,
        start: Some(address),
        stop: Some(address.saturating_add(size.clamp(1, MAX_BYTES))),
        relocs: obj.relocatable,
        dyn_relocs: false,
        only: &only,
        symbol: None,
        demangle: false,
        wide: false,
    };
    let lines = &prep.lines;
    let end = address.saturating_add(size.clamp(1, MAX_BYTES));
    let (map, sources) = lines.sources(address, end);
    let mut state = crate::lines::LineState::new(true, true, false);
    state.source_dirs = lines.dirs.clone();
    let mut out = String::new();
    // Tables of code addresses among the code (a switch's jump table, a
    // list of initializers), and ranges said to be data (`db define`):
    // shown as the words and bytes they are, not as the instructions they
    // would decode to (`add BYTE PTR [eax],dl`).
    let tables: std::collections::BTreeMap<u64, u64> =
        prep.tables.range(address..end).map(|(a, v)| (*a, *v)).collect();
    let data: Vec<(u64, u64)> = data
        .iter()
        .filter(|r| r.1 > address && r.0 < end)
        .map(|r| (r.0.max(address), r.1.min(end)))
        .collect();
    let ptr = if obj.bits64 { 8 } else { 4 };
    let in_data = |p: u64| data.iter().any(|r| p >= r.0 && p < r.1);
    let mut p = address;
    while p < end {
        if let Some(&v) = tables.get(&p) {
            let raw = crate::dataview::bytes_at(obj, p, ptr)
                .map(crate::dataview::hex)
                .unwrap_or_default();
            let name = prep.names.get(&v).map(|n| format!(" <{n}>")).unwrap_or_default();
            let dir = if ptr == 8 { ".quad" } else { ".long" };
            out.push_str(&format!("  {p:x}:\t{raw:<21}\t{dir} {v:#x}{name}\n"));
            p += ptr;
        } else if in_data(p) {
            // Up to 7 bytes a line (as objdump fits in its column), to
            // the range's end or a table word.
            let stop = data
                .iter()
                .filter(|r| p >= r.0 && p < r.1)
                .map(|r| r.1)
                .max()
                .unwrap_or(p + 1);
            let next_word = tables.range(p..).next().map_or(u64::MAX, |x| *x.0);
            let n = 7.min(stop - p).min(next_word - p).max(1);
            let b = crate::dataview::bytes_at(obj, p, n).unwrap_or_default();
            let list = b
                .iter()
                .map(|x| format!("{x:#04x}"))
                .collect::<Vec<_>>()
                .join(",");
            out.push_str(&format!(
                "  {p:x}:\t{:<21}\t.byte {list}  ; \"{}\"\n",
                crate::dataview::hex(b),
                crate::dataview::text(b)
            ));
            p += n;
        } else {
            // Code, to the next table word or range of data.
            let next = tables.range(p..).next().map_or(end, |x| *x.0).min(
                data.iter()
                    .filter(|r| r.0 > p)
                    .map(|r| r.0)
                    .min()
                    .unwrap_or(end),
            );
            let opts = crate::disasm::DisasmOpts {
                start: Some(p),
                stop: Some(next),
                symbol: None,
                ..opts
            };
            crate::disasm::disassemble(
                obj,
                syms,
                &opts,
                lines.info().map(|l| (l, &mut state)),
                &mut out,
            );
            p = next;
        }
    }
    // Drop objdump's "Disassembly of section" header and blank lines; the
    // constants instructions load from memory written beside them.
    let mut notes = LineNotes::new(obj, intel);
    let text = out
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with("Disassembly of section"))
        .map(|l| match notes.note(l) {
            Some(v) => format!("{l}  ; {v}"),
            None => l.to_string(),
        })
        .collect::<Vec<_>>()
        .join("\n");
    Ok(Listing {
        text,
        truncated,
        map,
        sources,
    })
}

/// What is written beside a line of disassembly: the constant a
/// floating-point instruction loads (`constant_loaded`), and the import an
/// import slot holds, at `call DWORD PTR ds:0x404004`, at `mov esi, DWORD
/// PTR ds:0x40400c` and at the `call esi` after it (until esi is written
/// again; in the listing's order): `; KERNEL32.dll!CloseHandle`. objdump
/// names neither on 32-bit x86 (x86-64's `rip`-relative operands get its
/// `# address <name>` comment), so searching the disassembly for an API
/// found nothing.
struct LineNotes<'a> {
    obj: &'a crate::model::Obj<'a>,
    intel: bool,
    slots: crate::hmap::HashMap<u64, String>,
    held: Vec<(String, String)>,
}

impl<'a> LineNotes<'a> {
    fn new(obj: &'a crate::model::Obj<'a>, intel: bool) -> LineNotes<'a> {
        let slots = if matches!(
            obj.arch,
            crate::model::Arch::X86 | crate::model::Arch::X86_64
        ) {
            crate::functions::import_slots(obj)
                .into_iter()
                .map(|(a, i)| {
                    let n = match i.library {
                        Some(l) => format!("{l}!{}", i.name),
                        None => i.name,
                    };
                    (a, n)
                })
                .collect()
        } else {
            Default::default()
        };
        LineNotes {
            obj,
            intel,
            slots,
            held: Vec::new(),
        }
    }

    fn note(&mut self, line: &str) -> Option<String> {
        // A function's label: what registers held is forgotten.
        if !line.starts_with(' ') && line.ends_with(">:") {
            self.held.clear();
            return None;
        }
        if let Some(v) = constant_loaded(self.obj, line, self.intel) {
            return Some(v);
        }
        if self.slots.is_empty() {
            return None;
        }
        let (_, rest) = line.split_once(":\t")?;
        let mut parts = rest.splitn(2, '\t');
        parts.next()?;
        let insn = parts.next()?.trim();
        let (mnem, ops) = insn.split_once(char::is_whitespace).unwrap_or((insn, ""));
        let ops = ops.trim();
        let is_reg = |t: &str| !t.is_empty() && t.chars().all(|c| c.is_ascii_alphanumeric());
        // The register an instruction writes (its first operand in Intel
        // syntax, its last in AT&T).
        let dest = if self.intel {
            ops.split(',').next().map(str::trim).filter(|t| is_reg(t))
        } else {
            ops.rsplit(',')
                .next()
                .and_then(|t| t.trim().strip_prefix('%'))
                .filter(|t| is_reg(t))
        };
        // A fixed address among the operands that is an import slot.
        let slot = {
            let hex = |t: &str| {
                u64::from_str_radix(t.split(|c: char| !c.is_ascii_hexdigit()).next()?, 16).ok()
            };
            let a = if let Some((_, c)) = ops.split_once("# ") {
                hex(c)
            } else if self.intel {
                ops.split_once("ds:0x").and_then(|(_, a)| hex(a))
            } else {
                ops.split(',')
                    .map(|t| t.trim().trim_start_matches('*'))
                    .find_map(|t| {
                        t.strip_prefix("0x")
                            .filter(|x| x.chars().all(|c| c.is_ascii_hexdigit()))
                    })
                    .and_then(hex)
            };
            a.and_then(|a| self.slots.get(&a).cloned())
        };
        if mnem.starts_with("call") {
            let reg = if self.intel {
                Some(ops).filter(|t| is_reg(t))
            } else {
                ops.strip_prefix("*%").filter(|t| is_reg(t))
            };
            let held = reg.and_then(|r| {
                self.held
                    .iter()
                    .find(|(h, _)| h == r)
                    .map(|(_, n)| n.clone())
            });
            // (The scratch registers a call changes.)
            self.held.retain(|(h, _)| {
                !matches!(
                    h.as_str(),
                    "eax" | "ecx" | "edx" | "rax" | "rcx" | "rdx" | "r8" | "r9" | "r10" | "r11"
                )
            });
            return slot.or(held);
        }
        // (An epilogue's pops of the saved registers and `leave` end their
        // path; the code after them is reached with the registers as they
        // were.)
        let restore = mnem == "leave"
            || mnem.starts_with("pop")
                && dest.is_some_and(|d| {
                    matches!(
                        d,
                        "ebx"
                            | "ebp"
                            | "esi"
                            | "edi"
                            | "rbx"
                            | "rbp"
                            | "rsi"
                            | "rdi"
                            | "r12"
                            | "r13"
                            | "r14"
                            | "r15"
                    )
                });
        if let Some(d) = dest.filter(|_| !restore) {
            self.held.retain(|(h, _)| h != d);
            if mnem == "mov"
                && let Some(n) = &slot
            {
                self.held.push((d.to_string(), n.clone()));
            }
        }
        slot
    }
}

/// The value an instruction line loads from a fixed address in the
/// binary, for the floating-point loads and arithmetic (x87's, SSE's
/// scalar ones, AArch64's `ldr` of an `s` or `d` register from a literal)
/// whose constant matters to read the code: `fld QWORD PTR ds:0x754e8` is
/// `7e-5`. x87's integer forms (`fild`) as integers.
fn constant_loaded(obj: &crate::model::Obj, line: &str, intel: bool) -> Option<String> {
    let (_, rest) = line.split_once(":\t")?;
    let mut parts = rest.splitn(2, '\t');
    parts.next()?; // the bytes
    let insn = parts.next()?.trim();
    let (mnem, ops) = insn.split_once(char::is_whitespace).unwrap_or((insn, ""));
    let ops = ops.trim();
    if obj.arch == crate::model::Arch::Aarch64 {
        // `ldr d0, 4005f0 <c+0x10>`
        if mnem != "ldr" {
            return None;
        }
        let (reg, addr) = ops.split_once(", ")?;
        let ty = match reg.chars().next()? {
            'd' => "f64",
            's' => "f32",
            _ => return None,
        };
        let a = u64::from_str_radix(addr.split_whitespace().next()?, 16).ok()?;
        let b = crate::dataview::bytes_at(obj, a, if ty == "f64" { 8 } else { 4 })?;
        return crate::dataview::value(obj, ty, b);
    }
    if !matches!(
        obj.arch,
        crate::model::Arch::X86 | crate::model::Arch::X86_64
    ) {
        return None;
    }
    let m = mnem
        .strip_prefix('v')
        .filter(|_| mnem.len() > 4)
        .unwrap_or(mnem);
    // The operand's address: `ds:0x754e8` (Intel), a bare `0x754e8`
    // (AT&T), or what objdump's comment says a `rip`-relative one is.
    let addr = if let Some((_, c)) = ops.split_once("# ") {
        u64::from_str_radix(c.split_whitespace().next()?, 16).ok()?
    } else if intel {
        let (_, a) = ops.split_once("ds:0x")?;
        u64::from_str_radix(a.split(|c: char| !c.is_ascii_hexdigit()).next()?, 16).ok()?
    } else {
        // The memory operand: the one that is a plain number.
        let op = ops
            .split(',')
            .map(str::trim)
            .find(|o| o.starts_with("0x") && !o.contains('('))?;
        u64::from_str_radix(op.trim_start_matches("0x"), 16).ok()?
    };
    // Its size, from Intel's `QWORD PTR` or the mnemonic.
    let ptr = |o: &str| -> Option<u64> {
        [
            ("TBYTE PTR", 10),
            ("QWORD PTR", 8),
            ("DWORD PTR", 4),
            ("WORD PTR", 2),
        ]
        .iter()
        .find(|(k, _)| o.contains(k))
        .map(|&(_, n)| n)
    };
    const X87: &[&str] = &[
        "fld", "fadd", "fsub", "fsubr", "fmul", "fdiv", "fdivr", "fcom", "fcomp",
    ];
    const X87_INT: &[&str] = &[
        "fild", "fiadd", "fisub", "fisubr", "fimul", "fidiv", "fidivr", "ficom", "ficomp",
    ];
    const SSE: &[&str] = &[
        "movs", "adds", "subs", "muls", "divs", "mins", "maxs", "sqrts", "comis", "ucomis",
        "cvtss2", "cvtsd2", "cvttss2", "cvttsd2",
    ];
    let ty = if X87.contains(&m)
        || (!intel
            && X87
                .iter()
                .any(|x| m.len() == x.len() + 1 && m.starts_with(x)))
    {
        // AT&T's suffix: s (float), l (double), t (long double).
        match if intel {
            ptr(ops)?
        } else {
            match m.as_bytes()[m.len() - 1] {
                b's' => 4,
                b'l' => 8,
                b't' => 10,
                _ => return None,
            }
        } {
            4 => "f32",
            8 => "f64",
            10 => "f80",
            _ => return None,
        }
    } else if X87_INT.contains(&m)
        || (!intel
            && X87_INT
                .iter()
                .any(|x| m.starts_with(x) && m.len() > x.len()))
    {
        let n = if intel {
            ptr(ops)?
        } else {
            if m.ends_with("ll") || m.ends_with('q') {
                8
            } else if m.ends_with('l') {
                4
            } else if m.ends_with('s') {
                2
            } else {
                return None;
            }
        };
        match n {
            2 => "i16",
            4 => "i32",
            8 => "i64",
            _ => return None,
        }
    } else {
        let p = SSE.iter().find(|p| m.starts_with(**p))?;
        // The kind of float the memory operand holds: `sd`/`ss` after
        // the operation (`addsd`), or before the `2` (`cvtss2sd`).
        let tail = &m[p.len()..];
        let single = if p.ends_with('2') {
            p.contains("ss")
        } else {
            match tail.chars().next()? {
                's' => true,
                'd' => false,
                _ => return None,
            }
        };
        // (`movsd` with no operands is the string instruction.)
        if ops.is_empty() || (p.ends_with('s') && !matches!(tail, "s" | "d")) {
            return None;
        }
        if single { "f32" } else { "f64" }
    };
    let size = crate::dataview::value_size(obj, ty)?;
    let b = crate::dataview::bytes_at(obj, addr, size)?;
    crate::dataview::value(obj, ty, b)
}

/// A binary's source lines: from the debug file found when it was added,
/// or from its own DWARF; and where to look for the source files.
pub struct Lines {
    debug: Option<crate::debuginfo::DebugInfo>,
    own: Option<crate::lines::LineInfo>,
    /// Sources built elsewhere: under the given directories, or near the
    /// binary (its directory and the ones above).
    pub dirs: Vec<std::path::PathBuf>,
}

impl Lines {
    pub fn load(
        obj: &crate::model::Obj,
        full: &str,
        file: &str,
        debug_file: Option<&str>,
        source_dirs: &[std::path::PathBuf],
    ) -> Lines {
        let debug = debug_file.and_then(|d| {
            let p = [Some(d.to_string()), crate::util::other_system_path(d)]
                .into_iter()
                .flatten()
                .find(|p| std::path::Path::new(p).is_file())?;
            let search = crate::debuginfo::Search {
                file: Some(p.into()),
                ..Default::default()
            };
            crate::debuginfo::find(obj, std::path::Path::new(&full), &search).1
        });
        let own = if debug.as_ref().is_some_and(|d| d.lines.is_some()) {
            None
        } else {
            obj.file.as_ref().and_then(crate::lines::LineInfo::load)
        };
        let mut dirs = source_dirs.to_vec();
        if let Some(parent) = std::path::Path::new(&file).parent() {
            dirs.extend(crate::lines::with_parents(parent));
        }
        Lines { debug, own, dirs }
    }

    pub fn info(&self) -> Option<&crate::lines::LineInfo> {
        self.debug
            .as_ref()
            .and_then(|d| d.lines.as_ref())
            .or(self.own.as_ref())
    }

    /// The source lines of the code from `start` to `end`, and the text of
    /// their files.
    pub fn sources(&self, start: u64, end: u64) -> (Vec<(u64, usize, u32)>, Vec<SourceText>) {
        match self.info() {
            Some(l) => source_texts(&l.rows_in(start, end), &self.dirs),
            None => (Vec::new(), Vec::new()),
        }
    }
}

/// The disassembler's symbols, plus the project's function names.
pub(crate) fn symbol_map(
    obj: &crate::model::Obj,
    functions: &[(u64, String, String, bool)],
) -> crate::symbols::SymMap {
    use crate::model::Arch;
    let got = crate::symbols::got_info(obj);
    let mut extra = match obj.arch {
        Arch::X86 | Arch::X86_64 => crate::disasm::x86::plt_symbols(obj, &got.plt_names),
        Arch::Aarch64 => crate::disasm::arm64::plt_symbols(obj, &got.plt_names),
        Arch::Arm => crate::disasm::arm32::plt_symbols(obj, &got.plt_names),
        Arch::RiscV32 | Arch::RiscV64 => crate::disasm::riscv::plt_symbols(obj, &got.plt_names),
        Arch::Mips | Arch::Other => Vec::new(),
    };
    for (addr, name, section, _) in functions {
        let Some(sec) = obj.sections.iter().find(|s| &s.name == section) else {
            continue;
        };
        extra.push(crate::symbols::DSym {
            addr: *addr,
            name: name.clone(),
            key: name.clone(),
            index: usize::MAX,
            section: sec.index,
            func: true,
            object: false,
            local: false,
            global: true,
            synthetic: true,
            inside: true,
            size: 0,
        });
    }
    // Import slots, so calls through them read `<__imp_CreateFileW>`.
    let pe = obj.format_name.starts_with("pe");
    for (addr, imp) in crate::functions::import_slots(obj) {
        let Some(sec) = obj.sections.iter().find(|s| s.alloc && s.contains(addr)) else {
            continue;
        };
        let name = if pe {
            format!("__imp_{}", imp.name)
        } else {
            format!("{}@ptr", imp.name)
        };
        extra.push(crate::symbols::DSym {
            addr,
            key: name.clone(),
            name,
            index: usize::MAX,
            section: sec.index,
            func: false,
            object: true,
            local: false,
            global: true,
            synthetic: true,
            inside: true,
            size: 0,
        });
    }
    let mut map = crate::symbols::SymMap::build(obj, extra, got.slots, false);
    // Names given in the project win over the symbols.
    for (addr, name, _, given) in functions {
        if *given {
            map.rename(*addr, name);
        }
    }
    map
}

/// Number of calls made by function `id`, and number of calls reaching it
/// (from all binaries).
pub fn call_totals(conn: &Connection, id: i64) -> rusqlite::Result<(i64, i64)> {
    let calls = conn.query_row(
        "SELECT COUNT(*) FROM calls WHERE caller_id = ?1",
        params![id],
        |r| r.get(0),
    )?;
    let local: i64 = conn.query_row(
        "SELECT COUNT(*) FROM calls WHERE callee_id = ?1",
        params![id],
        |r| r.get(0),
    )?;
    let remote: i64 = conn.query_row(
        "SELECT COUNT(*) FROM (SELECT DISTINCT c.rowid
         FROM functions f
         JOIN symbols s ON s.binary_id = f.binary_id
              AND s.address IN (f.address, f.address + 1)
              AND (s.address = f.address OR s.address & 1 AND NOT EXISTS
                   (SELECT 1 FROM functions e WHERE e.binary_id = s.binary_id AND e.address = s.address))
              AND s.exported = 1
         JOIN (
             SELECT binary_id, library, name, resolved_symbol_id
             FROM imports WHERE resolved_symbol_id IS NOT NULL
             UNION
             SELECT i.binary_id, i.library, i.name, it.resolved_symbol_id
             FROM import_targets it JOIN imports i ON i.id = it.import_id
         ) ri ON ri.resolved_symbol_id = s.id
         JOIN calls c ON c.binary_id = ri.binary_id AND c.import_name = ri.name
              AND (c.import_library IS NULL OR ri.library IS NULL OR c.import_library = ri.library COLLATE NOCASE)
         JOIN functions cf ON cf.id = c.caller_id
         WHERE f.id = ?1 AND cf.import_name IS NULL)",
        params![id],
        |r| r.get(0),
    )?;
    Ok((calls, local + remote))
}

/// What the whole-program analysis stored for a binary's functions (see
/// `decompile::analyze`) and their prototypes, for the decompiler.
pub(crate) type Known = (
    HashMap<u64, crate::decompile::passes::Summary>,
    HashMap<u64, crate::decompile::proto::Proto>,
    crate::decompile::analysis::SlotFacts,
    // Globals passed to library functions as pointers to a struct.
    Vec<(u64, String)>,
);

pub(crate) fn known_summaries(conn: &Connection, binary_id: i64) -> Known {
    let mut out: Known = Default::default();
    let Ok(mut st) = conn.prepare(
        "SELECT address, analysis FROM functions WHERE binary_id = ?1 AND analysis IS NOT NULL",
    ) else {
        return out;
    };
    let Ok(rows) = st.query_map([binary_id], |r| {
        Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
    }) else {
        return out;
    };
    for (a, text) in rows.flatten() {
        let (s, p) = crate::decompile::analysis_from_json(&text);
        if let Some(s) = s {
            out.0.insert(a as u64, s);
        }
        if let Some(f) = crate::decompile::facts_from_json(&text) {
            out.3.extend(f.globals);
            out.2.insert(a as u64, (f.stores, f.slot_calls));
        }
        // Prototypes the project gives are read from it as they are now.
        if let Some(p) = p.filter(|p| !matches!(p.source, "user" | "declared" | "header")) {
            out.1.insert(a as u64, p);
        }
    }
    out
}

/// Imports by ordinal only (`MSJET35.DLL!#505`) named where the library
/// in the project says what they are: the name given its function there
/// (a name given once is every importer's), else its export's name. For
/// the decompiler: its import slots named so.
pub(crate) fn name_ordinals(
    conn: &Connection,
    binary_id: i64,
    obj: &crate::model::Obj,
    ctx: &mut crate::decompile::Ctx,
) {
    if crate::switches::on("KIRE_ORDINAL_NAMES_OFF") {
        return;
    }
    // Names given to a library's imports by hand: first.
    let given: HashMap<(String, String), String> = conn
        .prepare_cached(
            "SELECT DISTINCT lower(u.library), u.import, u.name FROM user_import_names u
             JOIN imports i ON i.library = u.library COLLATE NOCASE AND i.name = u.import
             WHERE i.binary_id = ?1",
        )
        .and_then(|mut st| {
            st.query_map([binary_id], |r| Ok(((r.get(0)?, r.get(1)?), r.get(2)?)))?
                .collect()
        })
        .unwrap_or_default();
    let Ok(mut st) = conn.prepare_cached(&format!(
        "SELECT i.library, i.name, COALESCE({un}, CASE WHEN s.name NOT LIKE '#%' THEN s.name END)
         FROM imports i JOIN symbols s ON s.id = i.resolved_symbol_id
         LEFT JOIN functions f ON f.binary_id = s.binary_id AND f.address = s.address
         WHERE i.binary_id = ?1 AND i.name LIKE '#%'",
        un = super::notes::user_name_sql("f")
    )) else {
        return;
    };
    let by_import: HashMap<(String, String), String> = st
        .query_map([binary_id], |r| {
            Ok((
                r.get::<_, Option<String>>(0)?
                    .unwrap_or_default()
                    .to_ascii_lowercase(),
                r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?,
            ))
        })
        .map(|rows| {
            rows.flatten()
                .filter_map(|(l, n, name)| Some(((l, n), name?)))
                .collect()
        })
        .unwrap_or_default();
    if by_import.is_empty() && given.is_empty() {
        return;
    }
    let slots: HashMap<u64, String> = crate::functions::import_slots(obj)
        .into_iter()
        .filter_map(|(a, imp)| {
            let key = (
                imp.library.unwrap_or_default().to_ascii_lowercase(),
                imp.name,
            );
            given
                .get(&key)
                .or_else(|| by_import.get(&key))
                .map(|n| (a, n.clone()))
        })
        .collect();
    if slots.is_empty() {
        return;
    }
    let old = ctx.slot_name.clone();
    ctx.slot_name = std::sync::Arc::new(move |a| slots.get(&a).cloned().or_else(|| old(a)));
}

/// Give a decompiler context what the project knows.
pub(crate) fn apply_known(ctx: &crate::decompile::Ctx, known: Known) {
    ctx.set_protos(known.1);
    ctx.set_known(known.0);
    let t = std::time::Instant::now();
    ctx.set_stand_ins(crate::decompile::analysis::stand_ins(
        ctx,
        ctx.ptr_bytes(),
        &known.2,
    ));
    crate::progress::say(&format!("decompiler set-up: stand-ins in {:.1}s", t.elapsed().as_secs_f64()));
    let t = std::time::Instant::now();
    crate::decompile::type_globals(ctx, &known.3);
    crate::progress::say(&format!("decompiler set-up: globals typed in {:.1}s", t.elapsed().as_secs_f64()));
}

/// Where the address of function `id` is taken: (the function whose code
/// takes it, or None when it is stored in data; the instruction or the
/// data address). At most `limit`.
pub fn refs_to(
    conn: &Connection,
    id: i64,
    limit: i64,
) -> rusqlite::Result<Vec<(Option<FnRef>, i64)>> {
    let sql = format!(
        "SELECT cf.id, cf.binary_id, b.name, {lc}, cf.address, r.site
         FROM refs r LEFT JOIN functions cf ON cf.id = r.from_id
         LEFT JOIN binaries b ON b.id = cf.binary_id
         WHERE r.function_id = ?1 ORDER BY r.from_id IS NULL, cf.address, r.site LIMIT ?2",
        lc = label("cf")
    );
    let mut st = conn.prepare_cached(&sql)?;
    let rows = st.query_map(params![id, limit], |r| Ok((opt_ref(r, 0)?, r.get(5)?)))?;
    rows.collect()
}

/// The functions whose addresses function `id`'s code takes: (function,
/// instruction). At most `limit`.
pub fn refs_from(conn: &Connection, id: i64, limit: i64) -> rusqlite::Result<Vec<(FnRef, i64)>> {
    let sql = format!(
        "SELECT g.id, g.binary_id, b.name, {lg}, g.address, r.site
         FROM refs r JOIN functions g ON g.id = r.function_id
         JOIN binaries b ON b.id = g.binary_id
         WHERE r.from_id = ?1 ORDER BY r.site LIMIT ?2",
        lg = label("g")
    );
    let mut st = conn.prepare_cached(&sql)?;
    let rows = st.query_map(params![id, limit], |r| Ok((fn_ref(r)?, r.get(5)?)))?;
    rows.collect()
}

/// An indirect call resolved through a C++ vtable or struct callback field.
pub struct VCall {
    pub function: FnRef,
    pub site: i64,
    pub tail: bool,
    pub via_class: Option<String>,
    pub slot: Option<i64>,
}

impl VCall {
    /// Human-readable dispatch label: `ClassName[slot]` for C++ virtual calls,
    /// `StructName` for callback fields, or `None`.
    pub fn via_label(&self) -> Option<String> {
        match (&self.via_class, self.slot) {
            (Some(c), Some(s)) => Some(format!("{c}[{s}]")),
            (Some(c), None) => Some(c.clone()),
            (None, Some(s)) => Some(format!("slot {s}")),
            (None, None) => None,
        }
    }
}

/// Virtual / indirect-field callees of function `id`, from `vcalls`.
pub fn vcallees(conn: &Connection, id: i64, limit: i64) -> rusqlite::Result<Vec<VCall>> {
    let sql = format!(
        "SELECT g.id, g.binary_id, b.name, {lg}, g.address, v.site, v.tail, v.via_class, v.slot
         FROM vcalls v JOIN functions g ON g.id = v.callee_id
         JOIN binaries b ON b.id = g.binary_id
         WHERE v.caller_id = ?1 ORDER BY v.site, g.address LIMIT ?2",
        lg = label("g")
    );
    let Ok(mut st) = conn.prepare_cached(&sql) else {
        return Ok(Vec::new());
    };
    let rows = st.query_map(params![id, limit], |r| {
        Ok(VCall {
            function: fn_ref(r)?,
            site: r.get(5)?,
            tail: r.get::<_, i64>(6)? != 0,
            via_class: r.get(7)?,
            slot: r.get(8)?,
        })
    })?;
    rows.collect()
}

/// Virtual / indirect-field callers of function `id`, from `vcalls`.
pub fn vcallers(conn: &Connection, id: i64, limit: i64) -> rusqlite::Result<Vec<VCall>> {
    let sql = format!(
        "SELECT cf.id, cf.binary_id, b.name, {lc}, cf.address, v.site, v.tail, v.via_class, v.slot
         FROM vcalls v JOIN functions cf ON cf.id = v.caller_id
         JOIN binaries b ON b.id = cf.binary_id
         WHERE v.callee_id = ?1 ORDER BY cf.address, v.site LIMIT ?2",
        lc = label("cf")
    );
    let Ok(mut st) = conn.prepare_cached(&sql) else {
        return Ok(Vec::new());
    };
    let rows = st.query_map(params![id, limit], |r| {
        Ok(VCall {
            function: fn_ref(r)?,
            site: r.get(5)?,
            tail: r.get::<_, i64>(6)? != 0,
            via_class: r.get(7)?,
            slot: r.get(8)?,
        })
    })?;
    rows.collect()
}

/// Where the instructions of function `id` start, in order (from its
/// disassembly).
pub fn instruction_starts(conn: &Connection, id: i64) -> Result<Vec<u64>, String> {
    let (path, sha, section, address, size): (String, String, String, i64, i64) = conn
        .query_row(
            "SELECT b.path, b.sha256, f.section, f.address, f.size
             FROM functions f JOIN binaries b ON b.id = f.binary_id WHERE f.id = ?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .map_err(|e| e.to_string())?;
    let l = disassemble(
        &path,
        &sha,
        &DisasmOpts {
            section: &section,
            address: address as u64,
            size: size.max(1) as u64,
            intel: false,
            functions: &[],
            debug_file: None,
            source_dirs: &[],
            data: &[],
        },
    )?;
    let mut out = Vec::new();
    for line in l.text.lines() {
        // `    1150:\t48 89 e5 \tmov ...`: not the bytes of a long one
        // carried over (`    1157:\t00 `).
        let Some((a, rest)) = line.trim_start().split_once(":\t") else {
            continue;
        };
        if !rest.contains('\t') {
            continue;
        }
        // (Not a table's word: `.long 0x401000`.)
        if rest.split('\t').nth(1).is_some_and(|m| m.starts_with('.')) {
            continue;
        }
        if let Ok(a) = u64::from_str_radix(a, 16) {
            out.push(a);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod listing_tests {
    #[test]
    fn end_of_listing() {
        let text = "00019af4 <f>:\n   19af4:\t55                   \tpush   ebp\n   19af5:\tc7 05 00 00 00 00 01 \tmov    DWORD PTR ds:0x0,0x1\n   19afc:\t00 00 00 \n";
        assert_eq!(super::listing_end(text), Some(0x19aff));
        assert_eq!(super::listing_end("nothing here"), None);
    }
}
