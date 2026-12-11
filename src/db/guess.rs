//! Names guessed for a stripped binary's functions, from evidence that was
//! measured right often enough on binaries with symbols
//! (`tools/names/measure.py`):
//!
//! - its message names it: one string it uses starts `identifier(` (an
//!   identifier with `_` or a lower-to-upper case change, not an import
//!   it calls nor another function's name), as `"png_read_info(): ..."`
//!   or `__func__` in a message would;
//! - a wrapper: its one call is to an import, in at most 32 bytes. What
//!   it does is certain, what it is called is not (`_lock_file` wraps
//!   `EnterCriticalSection`), so it is named as a wrapper:
//!   `guess_EnterCriticalSectionWrapper`, `guess_lseek_wrapper`, in the
//!   binary's own style where it has one, else the OS's;
//! - the known constants it uses: the algorithm's name
//!   (`guess_sha256_block`; change 703).
//!
//! A guess never passes for a real name: it starts `guess_`, ranks below
//! every other name (`notes::user_name_sql`), and the function's comment
//! says what it was guessed from. Renamed (`rename_functions`), it is a
//! name like any other.

use std::collections::{HashMap, HashSet};

use rusqlite::{Connection, params};

/// Imports every program's start-up and checks call: no evidence of what
/// a function is for.
const PLUMBING: &[&str] = &[
    "stack_chk",
    "Unwind_",
    "gmon_start",
    "cxa_finalize",
    "cxa_atexit",
    "errno_location",
    "security_check",
    "GSHandlerCheck",
    "chkstk",
    "alloca_probe",
    "guard_",
    "CxxThrow",
    "libc_start",
];

/// The longest a wrapper may be, in bytes.
const WRAPPER_MAX: i64 = 32;

/// An import's name as a name: `__imp_`, leading underscores and a
/// stdcall `@N` dropped.
fn import_base(n: &str) -> String {
    let n = n.strip_prefix("__imp_").unwrap_or(n);
    let n = n.split('@').next().unwrap_or(n);
    n.trim_start_matches('_').to_string()
}

/// `vkCreateSemaphore` → `CreateSemaphore`: a lower-case API prefix of up
/// to three letters dropped, for comparing a message's identifier with
/// the imports called.
fn api_strip(w: &str) -> &str {
    let k = w.bytes().take_while(|b| b.is_ascii_lowercase()).count();
    if (1..=3).contains(&k) && w[k..].starts_with(|c: char| c.is_ascii_uppercase()) {
        &w[k..]
    } else {
        w
    }
}

/// The identifier a string starts with when it is followed by `(...):`:
/// `"SDL_Foo(): bad"` → `SDL_Foo`; `"CFoo::Bar(%d): ..."` → `Bar`.
fn leading_identifier(s: &str) -> Option<&str> {
    let t = s.trim_start();
    let end = t
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == ':'))
        .unwrap_or(t.len());
    let (word, rest) = t.split_at(end);
    // `name(): ` or `name(%d): `: the program's own function name, as
    // `__func__` writes it. `name() failed` or a bare `name()` is a call it
    // makes, so far measured as no evidence of its own name.
    let rest = rest.trim_start().strip_prefix('(')?;
    let close = rest.find(')')?;
    if close > 40 || rest[..close].contains('(') || !rest[close + 1..].trim_start().starts_with(':')
    {
        return None;
    }
    let word = word.rsplit("::").next().unwrap_or(word);
    let first = word.chars().next()?;
    if word.len() < 3 || !(first.is_ascii_alphabetic() || first == '_') {
        return None;
    }
    let b = word.as_bytes();
    let mixed = b
        .windows(2)
        .any(|w| w[0].is_ascii_lowercase() && w[1].is_ascii_uppercase());
    if !(word.contains('_') || mixed) || word.trim_matches('_').is_empty() {
        return None;
    }
    Some(word)
}

/// How a binary writes its names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Style {
    /// `read_config`
    Snake,
    /// `ReadConfig`, `SDL_ReadConfig`
    Pascal,
}

/// The style of one name: lower case with `_` is snake_case; upper and
/// lower case letters, PascalCase (or camelCase); anything else, neither.
fn name_style(n: &str) -> Option<Style> {
    let n = n.trim_start_matches('_');
    if n.contains(['?', '@', '$', '.', ':']) {
        return None;
    }
    let lower = n.bytes().any(|b| b.is_ascii_lowercase());
    let upper = n.bytes().any(|b| b.is_ascii_uppercase());
    if lower && !upper && n.contains('_') {
        Some(Style::Snake)
    } else if lower && upper {
        Some(Style::Pascal)
    } else {
        None
    }
}

/// A function given a name.
pub struct Guessed {
    pub address: u64,
    pub was: String,
    pub name: String,
    pub from: String,
}

/// Guess names for the functions of `binary_id` that have none (no
/// symbol, no name given, no function elsewhere with the same code), and
/// give them: `guess_NAME`, with a comment saying what it came from.
pub fn guess_names(conn: &Connection, binary_id: i64) -> Result<Vec<Guessed>, String> {
    let e = |x: rusqlite::Error| x.to_string();
    let label = super::funcs::label("f");
    // Every name the binary's functions have: a guess must not take one.
    let mut taken: HashSet<String> = HashSet::new();
    // (id, address, size, calls) of the functions without a name.
    let mut bare: Vec<(i64, u64, i64, i64)> = Vec::new();
    // The binary's own style, from the names it has (exports, symbols).
    let (mut snake, mut pascal) = (0usize, 0usize);
    {
        let mut st = conn
            .prepare(&format!(
                "SELECT f.id, f.address, f.size, f.calls, f.name IS NULL AND f.matched_name IS NULL
                        AND f.import_library IS NULL AND f.piece_of IS NULL
                        AND {u} IS NULL, {label}, CASE WHEN f.import_library IS NULL THEN f.name END
                 FROM functions f WHERE f.binary_id = ?1 ORDER BY f.address",
                u = super::notes::user_name_sql("f")
            ))
            .map_err(e)?;
        let rows = st
            .query_map([binary_id], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)? as u64,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, bool>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, Option<String>>(6)?,
                ))
            })
            .map_err(e)?;
        for row in rows {
            let (id, a, size, calls, unnamed, label, name) = row.map_err(e)?;
            taken.insert(label.clone());
            // (An import stub's name is the OS's, not the binary's.)
            if let Some(n) = name {
                match name_style(&n) {
                    Some(Style::Snake) => snake += 1,
                    Some(Style::Pascal) => pascal += 1,
                    None => {}
                }
                taken.insert(n);
            }
            // (Only a `sub_`: the entry point's `entry` says more than a
            // guess would; change 520.)
            if unnamed && size > 0 && label.starts_with("sub_") {
                bare.push((id, a, size, calls));
            }
        }
    }
    if bare.is_empty() {
        return Ok(Vec::new());
    }
    // Its own style where it has one, else the OS's: PascalCase on
    // Windows, snake_case elsewhere.
    let style = if snake > pascal * 2 {
        Style::Snake
    } else if pascal > snake * 2 {
        Style::Pascal
    } else {
        let format: String = conn
            .query_row(
                "SELECT format FROM binaries WHERE id = ?1",
                [binary_id],
                |r| r.get(0),
            )
            .map_err(e)?;
        if format.starts_with("pe") {
            Style::Pascal
        } else {
            Style::Snake
        }
    };
    // The imports each function calls, and its other calls.
    let mut imports: HashMap<i64, Vec<String>> = HashMap::new();
    let mut others: HashMap<i64, usize> = HashMap::new();
    {
        let mut st = conn
            .prepare("SELECT caller_id, import_name FROM calls WHERE binary_id = ?1")
            .map_err(e)?;
        let rows = st
            .query_map([binary_id], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, Option<String>>(1)?))
            })
            .map_err(e)?;
        for row in rows {
            match row.map_err(e)? {
                (c, Some(n)) => imports.entry(c).or_default().push(n),
                (c, None) => *others.entry(c).or_default() += 1,
            }
        }
    }
    // The strings each function uses (by the addresses of the
    // instructions that use them).
    let starts: Vec<u64> = bare.iter().map(|f| f.1).collect();
    let mut strings: HashMap<i64, Vec<String>> = HashMap::new();
    {
        let mut st = conn
            .prepare("SELECT text, xrefs FROM strings WHERE binary_id = ?1 AND xrefs <> ''")
            .map_err(e)?;
        let rows = st
            .query_map([binary_id], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })
            .map_err(e)?;
        for row in rows {
            let (text, xrefs) = row.map_err(e)?;
            if leading_identifier(&text).is_none() {
                continue;
            }
            for x in xrefs.split(',') {
                let Some(a) = x
                    .split_whitespace()
                    .next()
                    .and_then(|h| u64::from_str_radix(h, 16).ok())
                else {
                    continue;
                };
                let i = starts.partition_point(|&s| s <= a);
                if i == 0 {
                    continue;
                }
                let f = bare[i - 1];
                if a < f.1 + f.2 as u64 {
                    let v = strings.entry(f.0).or_default();
                    if !v.contains(&text) {
                        v.push(text.clone());
                    }
                }
            }
        }
    }
    // Functions whose address is taken (in code or data).
    let taken_address: HashSet<i64> = {
        let mut st = conn.prepare("SELECT DISTINCT function_id FROM refs WHERE binary_id = ?1").map_err(e)?;
        st.query_map([binary_id], |r| r.get::<_, i64>(0)).map_err(e)?.filter_map(Result::ok).collect()
    };
    let tables = if crate::switches::on("KIRE_GUESS_TABLES_OFF") {
        HashMap::new()
    } else {
        named_in_tables(conn, binary_id).unwrap_or_default()
    };
    let consts = if crate::switches::on("KIRE_GUESS_CONSTS_OFF") {
        HashMap::new()
    } else {
        consts_names(conn, binary_id, style).unwrap_or_default()
    };
    let mut out = Vec::new();
    for &(id, address, size, calls) in &bare {
        let called = imports.get(&id).map(Vec::as_slice).unwrap_or(&[]);
        let mut guess: Option<(String, String)> = None;
        // Its message names it.
        if let Some(texts) = strings.get(&id) {
            let words: HashSet<&str> = texts.iter().filter_map(|t| leading_identifier(t)).collect();
            if words.len() == 1 {
                let w = *words.iter().next().unwrap_or(&"");
                let calls_it = called
                    .iter()
                    .any(|c| api_strip(&import_base(c)) == api_strip(w.trim_start_matches('_')));
                let text = texts
                    .iter()
                    .find(|t| leading_identifier(t) == Some(w))
                    .cloned()
                    .unwrap_or_default();
                if !calls_it && !taken.contains(w) {
                    let shown: String = text
                        .trim_end()
                        .chars()
                        .map(|c| if c.is_control() { ' ' } else { c })
                        .take(60)
                        .collect();
                    guess = Some((
                        w.trim_start_matches('_').to_string(),
                        format!("its message \"{shown}\" starts with {w}()"),
                    ));
                }
            }
        }
        // Named in a table of names and functions (change 520).
        if guess.is_none()
            && let Some(n) = tables.get(&address)
            && !taken.contains(n)
        {
            guess = Some((n.clone(), format!("a table of names and functions has it as \"{n}\"")));
        }
        // It uses an algorithm's known constants (change 703).
        if guess.is_none()
            && let Some((n, from)) = consts.get(&id)
        {
            guess = Some((n.clone(), from.clone()));
        }
        // A wrapper of one import (not a function whose address is taken:
        // a callback, which what registers it names better,
        // `EnumWindowsProc` had been `IsWindowVisibleWrapper`; change 520).
        if guess.is_none()
            && !taken_address.contains(&id)
            && calls == 1
            && size <= WRAPPER_MAX
            && called.len() == 1
            && !others.contains_key(&id)
            && !PLUMBING.iter().any(|p| called[0].contains(p))
        {
            let base = import_base(&called[0]);
            if !base.is_empty() {
                // What it does is certain, what it is called is not: named
                // as a wrapper, not as the import.
                let suffix = match style {
                    Style::Pascal => "Wrapper",
                    Style::Snake => "_wrapper",
                };
                guess = Some((
                    format!("{base}{suffix}"),
                    format!("its one call is to {}: a wrapper", called[0]),
                ));
            }
        }
        let Some((base, from)) = guess else {
            continue;
        };
        let base = format!("guess_{base}");
        let mut name = base.clone();
        let mut k = 2;
        while taken.contains(&name) {
            name = format!("{base}_{k}");
            k += 1;
        }
        let was = format!("sub_{address:x}");
        super::notes::set_name(conn, binary_id, address, &name)?;
        let note = format!("Name guessed: {from}.");
        let sha = super::notes::sha_of(conn, binary_id)?;
        let old: Option<String> = conn
            .query_row(
                "SELECT text FROM comments WHERE binary_sha256 = ?1 AND address = ?2 AND scope = 'function'",
                params![sha, address as i64],
                |r| r.get(0),
            )
            .ok();
        let text = match old {
            Some(o) if o.contains(&note) => o,
            Some(o) => format!("{o}\n{note}"),
            None => note,
        };
        super::notes::set_comment(
            conn,
            binary_id,
            address,
            super::notes::Scope::Function,
            &text,
        )?;
        taken.insert(name.clone());
        out.push(Guessed {
            address,
            was,
            name,
            from,
        });
    }
    Ok(out)
}

/// Names from the known constants a function uses (change 703), by
/// function id: the algorithm (`sha256`, `aes`), with `_block` where it
/// holds round constants (or MD5's sines) and no initial values, `_init`
/// where it holds only initial values: `sha256_block`, `md5_sha1_init`,
/// `aes`. The algorithm with the most constants in it; in the binary's
/// style (`Sha256Block`).
fn consts_names(conn: &Connection, binary_id: i64, style: Style) -> Result<HashMap<i64, (String, String)>, String> {
    let e = |x: rusqlite::Error| x.to_string();
    let mut st = conn
        .prepare(
            "SELECT c.function_id, c.algo, c.what FROM function_consts c
             JOIN functions f ON f.id = c.function_id WHERE f.binary_id = ?1 ORDER BY c.function_id, c.algo, c.what",
        )
        .map_err(e)?;
    let rows = st
        .query_map([binary_id], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?)))
        .map_err(e)?;
    let sets = super::consts::sets(conn)?;
    let mut by: HashMap<i64, Vec<(String, String)>> = HashMap::new();
    for row in rows {
        let (f, algo, what) = row.map_err(e)?;
        by.entry(f).or_default().push((algo, what));
    }
    let mut out = HashMap::new();
    for (f, hits) in by {
        let mut counts: Vec<(&str, usize)> = Vec::new();
        for (a, _) in &hits {
            match counts.iter_mut().find(|c| c.0 == a) {
                Some(c) => c.1 += 1,
                None => counts.push((a, 1)),
            }
        }
        // (Most constants first; a tie by name, the same each time.)
        counts.sort_by(|x, y| y.1.cmp(&x.1).then(x.0.cmp(y.0)));
        let algo = counts[0].0;
        let whats: Vec<&str> = hits.iter().filter(|h| h.0 == algo).map(|h| h.1.as_str()).collect();
        let iv = whats.iter().filter(|w| w.contains("initial values")).count();
        let rounds = whats.iter().any(|w| w.contains("round constants") || w.contains("sines"));
        let suffix = if iv == whats.len() {
            "init"
        } else if rounds && iv == 0 {
            "block"
        } else {
            ""
        };
        let word = sets
            .iter()
            .find_map(|s| s.algo_by_id(algo))
            .map(|a| a.guess.clone())
            .unwrap_or_else(|| algo.replace('-', "_"));
        let mut parts: Vec<String> = word.split('_').filter(|p| !p.is_empty()).map(str::to_string).collect();
        if !suffix.is_empty() {
            parts.push(suffix.to_string());
        }
        let name = match style {
            Style::Snake => parts.join("_"),
            Style::Pascal => parts
                .iter()
                .map(|p| {
                    let mut c = p.chars();
                    c.next().map(|h| h.to_ascii_uppercase().to_string() + c.as_str()).unwrap_or_default()
                })
                .collect(),
        };
        let shown: Vec<&str> = whats.iter().take(3).copied().collect();
        out.insert(f, (name, format!("it uses known constants of {algo} ({})", shown.join(", "))));
    }
    Ok(out)
}

/// Functions named in a table of names and functions in the binary's data
/// (change 520): records of a pointer to a string that is an identifier
/// and a pointer to the function, one beside the other (Lua's `luaL_Reg`
/// `{"getupvalue", db_getupvalue}`, command and callback tables), at
/// least three in a row with the same layout and the same distance
/// between them. A function named in two tables with two names gets
/// neither. By the function's address.
fn named_in_tables(conn: &Connection, binary_id: i64) -> Result<HashMap<u64, String>, String> {
    let e = |x: rusqlite::Error| x.to_string();
    let (path, sha): (String, String) = conn
        .query_row("SELECT path, sha256 FROM binaries WHERE id = ?1", [binary_id], |r| Ok((r.get(0)?, r.get(1)?)))
        .map_err(e)?;
    // Where function addresses are stored in data.
    let mut sites: Vec<(u64, u64)> = Vec::new();
    {
        let mut st = conn
            .prepare("SELECT r.site, f.address FROM refs r JOIN functions f ON f.id = r.function_id WHERE r.binary_id = ?1 AND r.from_id IS NULL")
            .map_err(e)?;
        for r in st.query_map([binary_id], |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64))).map_err(e)? {
            sites.push(r.map_err(e)?);
        }
    }
    if sites.len() < 3 {
        return Ok(HashMap::new());
    }
    let ident = |t: &str| {
        let ok_len = (2..=64).contains(&t.len());
        ok_len
            && t.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && t.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    };
    super::funcs::with_binary(&path, &sha, |obj, _, _| {
        let n = if obj.bits64 { 8u64 } else { 4 };
        // The identifier a pointer points to, read from the file (a name
        // may be the end of a longer string the linker merged it into, so
        // not one of the project's strings): outside code (x86 prologues
        // read as letters, `AWAVAUATSH`), ending in a zero byte.
        let text_at = |p: u64| -> Option<String> {
            let s = obj.sections.iter().find(|s| !s.code && s.contents && p >= s.vma && p < s.vma + s.data.len() as u64)?;
            let o = (p - s.vma) as usize;
            let bytes = s.data.get(o..)?;
            let end = bytes.iter().take(65).position(|b| *b == 0)?;
            let t = std::str::from_utf8(&bytes[..end]).ok()?;
            ident(t).then(|| t.to_string())
        };
        // (A position-independent program's pointers in data are filled in
        // by the loader: as relocated.)
        let ctx = crate::decompile::context_with(obj, Box::new(|_| None), Vec::new());
        let relocated = ctx.relocated.clone();
        let big = obj.file.as_ref().is_some_and(|f| !object::Object::is_little_endian(f));
        let read = |a: u64| -> Option<u64> {
            if let Some(v) = relocated.get(&a) {
                return Some(*v);
            }
            let s = obj.sections.iter().find(|s| s.contents && a >= s.vma && a + n <= s.vma + s.data.len() as u64)?;
            let o = (a - s.vma) as usize;
            let b = s.data.get(o..o + n as usize)?;
            Some(match (n, big) {
                (8, false) => u64::from_le_bytes(b.try_into().ok()?),
                (8, true) => u64::from_be_bytes(b.try_into().ok()?),
                (_, false) => u32::from_le_bytes(b.try_into().ok()?) as u64,
                (_, true) => u32::from_be_bytes(b.try_into().ok()?) as u64,
            })
        };
        // (Where the name is, from the function's slot: before or after.)
        let mut found: HashMap<i64, Vec<(u64, u64, String)>> = HashMap::new();
        for &(site, f) in &sites {
            for off in [-(n as i64), n as i64] {
                let slot = site.wrapping_add(off as u64);
                if let Some(p) = read(slot)
                    && let Some(t) = text_at(p)
                {
                    found.entry(off).or_default().push((site, f, t));
                }
            }
        }
        // Runs of at least three at one distance apart, each layout's:
        // (length, before the function or not, site, function, name).
        type Run = (usize, bool, Vec<(u64, u64, String)>);
        let mut runs: Vec<Run> = Vec::new();
        for (off, mut v) in found {
            v.sort_by_key(|x| x.0);
            v.dedup_by_key(|x| x.0);
            let mut i = 0;
            while i < v.len() {
                let mut j = i + 1;
                let stride = if j < v.len() { v[j].0 - v[i].0 } else { 0 };
                if (2 * n..=128).contains(&stride) {
                    while j < v.len() && v[j].0 - v[j - 1].0 == stride {
                        j += 1;
                    }
                } else {
                    j = i + 1;
                }
                if j - i >= 3 {
                    runs.push((j - i, off < 0, v[i..j].to_vec()));
                }
                i = j.max(i + 1);
            }
        }
        // A function's slot in runs of both layouts: the name beside it is
        // its own in one, the next record's in the other. The longer run
        // (the table's last record, `{NULL, NULL}` after it, has no next
        // name), else the name before the function (C's `{name, func}`).
        let mut best: HashMap<u64, (usize, bool, String)> = HashMap::new();
        for (len, before, v) in &runs {
            for (site, f, t) in v {
                let _ = f;
                let better = match best.get(site) {
                    None => true,
                    Some((l, b, _)) => len > l || (len == l && *before && !*b),
                };
                if better {
                    best.insert(*site, (*len, *before, t.clone()));
                }
            }
        }
        let mut names: HashMap<u64, Vec<String>> = HashMap::new();
        for &(site, f) in &sites {
            if let Some((_, _, t)) = best.get(&site) {
                let e = names.entry(f).or_default();
                if !e.contains(t) {
                    e.push(t.clone());
                }
            }
        }
        Ok(names.into_iter().filter(|(_, v)| v.len() == 1).map(|(a, mut v)| (a, v.remove(0))).collect())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_leading_messages() {
        assert_eq!(leading_identifier("SDL_Foo(): bad"), Some("SDL_Foo"));
        assert_eq!(
            leading_identifier("  readConfig (%d): no file"),
            Some("readConfig")
        );
        assert_eq!(
            leading_identifier("CFoo::LoadAll(): failed"),
            Some("LoadAll")
        );
        // Calls it reports, words, prompts: nothing.
        assert_eq!(leading_identifier("vkCreateSemaphore()"), None);
        assert_eq!(leading_identifier("XInputSetState() failed"), None);
        assert_eq!(
            leading_identifier("ChangeDisplaySettingsEx() failed: %s"),
            None
        );
        assert_eq!(leading_identifier("usage: foo"), None);
        assert_eq!(leading_identifier("lseek(%d)"), None);
        assert_eq!(leading_identifier("load_config: no file"), None);
        assert_eq!(leading_identifier("___()"), None);
    }

    #[test]
    fn styles_of_names() {
        assert_eq!(name_style("read_config"), Some(Style::Snake));
        assert_eq!(name_style("SDL_CreateWindow"), Some(Style::Pascal));
        assert_eq!(name_style("ReadConfig"), Some(Style::Pascal));
        assert_eq!(name_style("main"), None);
        assert_eq!(name_style("?f@@YAXXZ"), None);
    }

    #[test]
    fn import_names_as_names() {
        assert_eq!(import_base("__imp__CloseHandle@4"), "CloseHandle");
        assert_eq!(import_base("__getmainargs"), "getmainargs");
        assert_eq!(api_strip("vkCreateSemaphore"), "CreateSemaphore");
        assert_eq!(api_strip("CreateFileW"), "CreateFileW");
        assert_eq!(api_strip("load_config"), "load_config");
    }
}
