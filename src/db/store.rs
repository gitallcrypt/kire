//! What a project keeps so it travels: the binaries' own bytes
//! (`binary_files`, `db PROJECT embed`, `db PROJECT extract`), and the
//! disassembly and decompiled code as shown (`code_cache`), stamped so
//! what is out of date is worked out again.

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::path::Path;

use rusqlite::{Connection, OptionalExtension, params};

use super::e;

/// Compress binary bytes for `binary_files`. Large payloads (>= 4 MiB) are
/// split into 2 MiB chunks and compressed in parallel as concatenated RFC 1952
/// gzip members (`MultiGzDecoder` reads them transparently); small payloads use
/// single-threaded zlib as before.
fn compress(data: &[u8]) -> Vec<u8> {
    const PARALLEL_THRESHOLD: usize = 4 * 1024 * 1024;
    const CHUNK_SIZE: usize = 2 * 1024 * 1024;
    let threads = crate::decompile::analysis::cores().min(16);
    if data.len() >= PARALLEL_THRESHOLD && threads > 1 {
        let chunks: Vec<&[u8]> = data.chunks(CHUNK_SIZE).collect();
        let next = std::sync::atomic::AtomicUsize::new(0);
        let results: Vec<std::sync::Mutex<Vec<u8>>> =
            (0..chunks.len()).map(|_| std::sync::Mutex::new(Vec::new())).collect();
        let workers = threads.min(chunks.len());
        std::thread::scope(|scope| {
            for _ in 0..workers {
                let chunks = &chunks;
                let next = &next;
                let results = &results;
                scope.spawn(move || {
                    loop {
                        let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if i >= chunks.len() {
                            break;
                        }
                        let mut gz = flate2::write::GzEncoder::new(
                            Vec::new(),
                            flate2::Compression::default(),
                        );
                        let _ = gz.write_all(chunks[i]);
                        let piece = gz.finish().unwrap_or_default();
                        *results[i].lock().unwrap_or_else(|e| e.into_inner()) = piece;
                    }
                });
            }
        });
        let total: usize = results
            .iter()
            .map(|r| r.lock().unwrap_or_else(|e| e.into_inner()).len())
            .sum();
        let mut out = Vec::with_capacity(total);
        for r in results {
            out.extend_from_slice(&r.into_inner().unwrap_or_else(|e| e.into_inner()));
        }
        return out;
    }
    let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    // (Writing to a Vec doesn't fail.)
    let _ = z.write_all(data);
    z.finish().unwrap_or_default()
}

fn decompress(data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    if data.starts_with(&[0x1f, 0x8b]) {
        flate2::read::MultiGzDecoder::new(data)
            .read_to_end(&mut out)
            .ok()?;
    } else {
        flate2::read::ZlibDecoder::new(data)
            .read_to_end(&mut out)
            .ok()?;
    }
    Some(out)
}

/// Read kept bytes directly from an open project connection, checked
/// against `sha256`.
pub fn read_stored_conn(conn: &Connection, sha256: &str) -> Option<Vec<u8>> {
    let blob: Vec<u8> = conn
        .query_row(
            "SELECT data FROM binary_files WHERE sha256 = ?1",
            [sha256],
            |r| r.get(0),
        )
        .ok()?;
    let data = decompress(&blob)?;
    (super::extract::sha256_hex(&data) == sha256).then_some(data)
}

/// Keep one binary's bytes in the project (`binary_files`), returning
/// `(raw_size, compressed_size, already_kept)`.
pub fn keep_one(conn: &Connection, binary_id: i64) -> Result<(usize, usize, bool), String> {
    let (path, sha): (String, String) = conn
        .query_row(
            "SELECT path, sha256 FROM binaries WHERE id = ?1",
            [binary_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(e)?;
    let have: Option<(i64, i64)> = conn
        .query_row(
            "SELECT size, LENGTH(data) FROM binary_files WHERE sha256 = ?1",
            [&sha],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(e)?;
    if let Some((raw, kept)) = have {
        return Ok((raw.max(0) as usize, kept.max(0) as usize, true));
    }
    let b = super::funcs::load_binary(&path, &sha)?;
    let z = compress(&b.data);
    let kept = z.len();
    conn.execute(
        "INSERT OR REPLACE INTO binary_files(sha256, size, data) VALUES (?1, ?2, ?3)",
        params![sha, b.data.len() as i64, z],
    )
    .map_err(e)?;
    Ok((b.data.len(), kept, false))
}

/// The kept copy of the binary with this SHA-256 in the project at
/// `project` (its name as added, and its bytes), checked against the
/// SHA-256.
pub fn read_stored(project: &Path, sha256: &str) -> Option<(String, Vec<u8>)> {
    let conn =
        Connection::open_with_flags(project, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).ok()?;
    let (name, blob): (String, Vec<u8>) = conn
        .query_row(
            "SELECT (SELECT name FROM binaries WHERE sha256 = f.sha256 LIMIT 1), f.data
             FROM binary_files f WHERE f.sha256 = ?1",
            [sha256],
            |r| {
                Ok((
                    r.get::<_, Option<String>>(0)?.unwrap_or_default(),
                    r.get(1)?,
                ))
            },
        )
        .ok()?;
    let data = decompress(&blob)?;
    (super::extract::sha256_hex(&data) == sha256).then_some((name, data))
}

fn riscv_ext_key(sha256: &str) -> String {
    format!("riscv_ext:{sha256}")
}

/// Persist `-M` RISC-V extension overrides for a binary in the project's
/// `meta` table (no schema migration required).
pub fn write_riscv_exts(conn: &Connection, sha256: &str, opts: &[String]) -> Result<(), String> {
    let key = riscv_ext_key(sha256);
    if opts.is_empty() {
        conn.execute("DELETE FROM meta WHERE key = ?1", [&key])
            .map_err(e)?;
    } else {
        conn.execute(
            "INSERT OR REPLACE INTO meta(key, value) VALUES (?1, ?2)",
            params![key, opts.join(",")],
        )
        .map_err(e)?;
    }
    Ok(())
}

/// Read persisted `-M` RISC-V extension overrides for a binary from an open
/// project connection.
pub fn read_riscv_exts_conn(conn: &Connection, sha256: &str) -> Vec<String> {
    let key = riscv_ext_key(sha256);
    conn.query_row("SELECT value FROM meta WHERE key = ?1", [&key], |r| {
        r.get::<_, String>(0)
    })
    .ok()
    .map(|v| {
        v.split(',')
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect()
    })
    .unwrap_or_default()
}

/// Read persisted `-M` RISC-V extension overrides for a binary from the
/// project database at `project`.
pub fn read_riscv_exts(project: &Path, sha256: &str) -> Option<Vec<String>> {
    let conn =
        Connection::open_with_flags(project, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).ok()?;
    let opts = read_riscv_exts_conn(&conn, sha256);
    (!opts.is_empty()).then_some(opts)
}

/// The binaries a selection names (all of them for none).
fn selected(conn: &Connection, sel: &[String]) -> Result<Vec<(i64, String, String)>, String> {
    if sel.is_empty() {
        let mut st = conn
            .prepare("SELECT id, path, sha256 FROM binaries ORDER BY id")
            .map_err(e)?;
        let rows = st
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .map_err(e)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(e)?;
        return Ok(rows);
    }
    let mut out = Vec::new();
    for s in sel {
        let b = super::query::one(conn, s)?;
        let sha: String = conn
            .query_row("SELECT sha256 FROM binaries WHERE id = ?1", [b.id], |r| {
                r.get(0)
            })
            .map_err(e)?;
        out.push((b.id, b.path, sha));
    }
    Ok(out)
}

/// `db PROJECT embed [BINARY...]`: keep the binaries' bytes in the
/// project (all of them without a selection), or with `remove` stop
/// keeping them.
pub fn embed(
    conn: &Connection,
    sel: &[String],
    remove: bool,
    out: &mut String,
) -> Result<(), String> {
    for (_, path, sha) in selected(conn, sel)? {
        if remove {
            let n = conn
                .execute("DELETE FROM binary_files WHERE sha256 = ?1", [&sha])
                .map_err(e)?;
            let _ = writeln!(out, "{} {path}", if n > 0 { "-" } else { " " });
            continue;
        }
        let have: Option<i64> = conn
            .query_row(
                "SELECT size FROM binary_files WHERE sha256 = ?1",
                [&sha],
                |r| r.get(0),
            )
            .optional()
            .map_err(e)?;
        if have.is_some() {
            let _ = writeln!(out, "  {path}  (kept already)");
            continue;
        }
        match super::funcs::load_binary(&path, &sha) {
            Ok(b) => {
                let z = compress(&b.data);
                conn.execute(
                    "INSERT OR REPLACE INTO binary_files(sha256, size, data) VALUES (?1, ?2, ?3)",
                    params![sha, b.data.len() as i64, z],
                )
                .map_err(e)?;
                let _ = writeln!(out, "+ {path}  ({} bytes, {} kept)", b.data.len(), z.len());
            }
            Err(m) => {
                let _ = writeln!(out, "! {path}: {m}");
            }
        }
    }
    Ok(())
}

/// The bytes of the binaries with these SHA-256s kept in the project
/// (those not kept yet), after an `add`: one line of what was kept.
pub(crate) fn embed_shas(
    conn: &Connection,
    shas: &[String],
    out: &mut String,
) -> Result<(), String> {
    let mut seen = std::collections::HashSet::new();
    let (mut n, mut size, mut kept) = (0usize, 0usize, 0usize);
    let mut failed: Vec<String> = Vec::new();
    for sha in shas {
        if !seen.insert(sha) {
            continue;
        }
        let have: Option<i64> = conn
            .query_row("SELECT 1 FROM binary_files WHERE sha256 = ?1", [sha], |r| {
                r.get(0)
            })
            .optional()
            .map_err(e)?;
        if have.is_some() {
            continue;
        }
        let path: Option<String> = conn
            .query_row(
                "SELECT path FROM binaries WHERE sha256 = ?1 ORDER BY id LIMIT 1",
                [sha],
                |r| r.get(0),
            )
            .optional()
            .map_err(e)?;
        let Some(path) = path else { continue };
        match super::funcs::load_binary(&path, sha) {
            Ok(b) => {
                let z = compress(&b.data);
                conn.execute(
                    "INSERT OR REPLACE INTO binary_files(sha256, size, data) VALUES (?1, ?2, ?3)",
                    params![sha, b.data.len() as i64, z],
                )
                .map_err(e)?;
                n += 1;
                size += b.data.len();
                kept += z.len();
            }
            Err(m) => failed.push(format!("{path}: {m}")),
        }
    }
    if n > 0 {
        let _ = writeln!(
            out,
            "kept the bytes of {n} binar{} in the project ({size} bytes, {kept} compressed: it opens without the files; --no-embed doesn't keep them)",
            if n == 1 { "y" } else { "ies" }
        );
    }
    for f in failed {
        let _ = writeln!(out, "! not kept: {f}");
    }
    Ok(())
}

/// `db PROJECT extract BINARY OUT`: the binary as it was added, byte for
/// byte (from the project's copy, or the file if it is still there).
pub fn extract(conn: &Connection, sel: &str, to: &Path, out: &mut String) -> Result<(), String> {
    let (_, path, sha) = selected(conn, &[sel.to_string()])?
        .into_iter()
        .next()
        .ok_or("no such binary")?;
    let b = super::funcs::load_binary(&path, &sha)?;
    if super::extract::sha256_hex(&b.data) != sha {
        return Err(format!("{path}: the bytes found aren't the ones analysed"));
    }
    std::fs::write(to, &*b.data).map_err(|err| format!("{}: {err}", to.display()))?;
    let _ = writeln!(
        out,
        "{} ({} bytes, sha256 {sha}) -> {}",
        path,
        b.data.len(),
        to.display()
    );
    Ok(())
}

/// What kept code holds and how it is read (the JSON of `serve`'s code
/// views): one more when that changes, and kept code of another format
/// is out of date. Not with each change to the decompiler: code made by
/// an older build stays current (as the analysis does: `ANALYSIS_VERSION`)
/// until `db cache --refresh` makes it again (you: a new architecture
/// alone shouldn't mean decompiling all of Windows's libraries or
/// libcef.dll again). Since change 461.
pub const CODE_FORMAT: u32 = 1;

/// This program: its version and the source it was built from (not the
/// executable: the same source built for Windows and for Linux makes the
/// same code; build.rs).
pub const BUILD: &str = concat!(env!("CARGO_PKG_VERSION"), ":", env!("KIRE_SOURCE"));

/// The stamp kept code is written with: its format, the project's
/// generation, the build that made it (`code1/12/0.1.220:9f3e...`).
/// Current while its format and generation are (`current_sql`); with
/// KIRE_CODE_BUILD_STAMP, only code this build made is (as before change
/// 461, when the stamp was the build and the generation).
pub fn stamp(conn: &Connection) -> Option<String> {
    let generation: String = conn
        .query_row("SELECT value FROM meta WHERE key = 'generation'", [], |r| {
            r.get(0)
        })
        .ok()?;
    Some(format!("code{CODE_FORMAT}/{generation}/{BUILD}"))
}

/// The SQL condition that kept code's stamp (column `col`) is current,
/// against `p`, the parameter holding `stamp` (or `current_param` of it):
/// the same format and generation, made by any build; or a stamp from
/// before change 461 with the generation (`0.1.220:SOURCE/GEN`: the same
/// format, 1). With KIRE_CODE_BUILD_STAMP, the whole stamp.
pub fn current_sql(col: &str, p: &str) -> String {
    if crate::switches::on("KIRE_CODE_BUILD_STAMP") {
        return format!("({col} = {p})");
    }
    // (`p` is the prefix `code1/GEN/`: see `current_param`.)
    let mut sql = format!("(substr({col}, 1, length({p})) = {p}");
    if CODE_FORMAT == 1 {
        sql.push_str(&format!(
            " OR {col} LIKE '{}:%/' || substr({p}, 7, length({p}) - 7)",
            // (The version those stamps were made under: the last before
            // date versions, change 802.)
            "0.1.220"
        ));
    }
    sql.push(')');
    sql
}

/// The parameter `current_sql` compares with: the stamp's format and
/// generation (`code1/12/`), or the whole stamp with
/// KIRE_CODE_BUILD_STAMP.
pub fn current_param(stamp: &str) -> String {
    if crate::switches::on("KIRE_CODE_BUILD_STAMP") {
        return stamp.to_string();
    }
    let mut parts = stamp.splitn(3, '/');
    format!("{}/{}/", parts.next().unwrap_or(""), parts.next().unwrap_or(""))
}

/// Kept code for a function, if current.
pub fn cached(conn: &Connection, function: i64, kind: &str) -> Option<String> {
    let st = current_param(&stamp(conn)?);
    conn.query_row(
        &format!(
            "SELECT body FROM code_cache WHERE function_id = ?1 AND kind = ?2 AND {}",
            current_sql("stamp", "?3")
        ),
        params![function, kind, st],
        |r| r.get(0),
    )
    .ok()
}

/// Kept code for a function that this build made (`db cache --refresh`
/// makes the rest again).
pub fn made_here(conn: &Connection, function: i64, kind: &str) -> bool {
    let Some(st) = stamp(conn) else {
        return false;
    };
    conn.query_row(
        "SELECT 1 FROM code_cache WHERE function_id = ?1 AND kind = ?2 AND stamp = ?3",
        params![function, kind, st],
        |_| Ok(()),
    )
    .is_ok()
}

/// Keep code for a function (through a connection that can write: the
/// server reads through read-only ones). Nothing happens where the
/// project can't be written.
/// Whether it was kept (false: the project couldn't be opened or written,
/// or another connection held it longer than the wait).
pub fn keep(project: &Path, function: i64, kind: &str, body: &str) -> bool {
    let Ok(conn) = Connection::open(project) else {
        return false;
    };
    // (Longer than the 2 s it was: a binary's kept decompiler reads the
    // project from its own thread while the code it made is kept, and a
    // keep that gave up left a function's code not kept; change 466.)
    let _ = conn.busy_timeout(std::time::Duration::from_secs(10));
    let Some(st) = stamp(&conn) else { return false };
    let ok = conn
        .execute(
            "INSERT OR REPLACE INTO code_cache(function_id, kind, stamp, body) VALUES (?1, ?2, ?3, ?4)",
            params![function, kind, st, body],
        )
        .is_ok();
    if ok && kind == "decompile" {
        keep_decoded(&conn, function, body);
    }
    ok
}

/// What a function's calls decode (`decoded` in its decompiled code)
/// put in the strings list, with encoding `decoded` (at the encoded data's
/// address, the call as the reference, the decoder named in the origin):
/// in place of what was there for the function.
pub fn keep_decoded(conn: &Connection, function: i64, body: &str) {
    let label = super::funcs::label("f");
    let Ok((binary, address, size, name)) = conn.query_row(
        &format!("SELECT f.binary_id, f.address, f.size, {label} FROM functions f WHERE f.id = ?1"),
        [function],
        |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)? as u64,
                r.get::<_, i64>(2)? as u64,
                r.get::<_, String>(3)?,
            ))
        },
    ) else {
        return;
    };
    // (Those of this function before: by their call, in its range.)
    let old: Vec<(i64, String)> = conn
        .prepare("SELECT rowid, xrefs FROM strings WHERE binary_id = ?1 AND encoding = 'decoded'")
        .and_then(|mut st| {
            st.query_map([binary], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<Result<Vec<_>, _>>()
        })
        .unwrap_or_default();
    for (rid, x) in old {
        let at = x
            .split(' ')
            .next()
            .and_then(|h| u64::from_str_radix(h, 16).ok());
        if at.is_some_and(|a| a >= address && a < address + size.max(1)) {
            let _ = conn.execute("DELETE FROM strings WHERE rowid = ?1", [rid]);
        }
    }
    if !body.contains("\"decoded\":[{") {
        return;
    }
    let Ok(v) = serde_json::from_str::<serde_json::Value>(body) else {
        return;
    };
    let hex = |d: &serde_json::Value, k: &str| {
        d[k].as_str().and_then(|h| u64::from_str_radix(h, 16).ok())
    };
    for d in v["decoded"].as_array().into_iter().flatten() {
        let (Some(at), Some(by), Some(data), Some(text)) = (
            hex(d, "at"),
            hex(d, "by"),
            hex(d, "data"),
            d["text"].as_str(),
        ) else {
            continue;
        };
        let by_name: String = conn
            .query_row(
                &format!(
                    "SELECT {label} FROM functions f WHERE f.binary_id = ?1 AND f.address = ?2"
                ),
                params![binary, by as i64],
                |r| r.get(0),
            )
            .unwrap_or_else(|_| format!("sub_{by:x}"));
        let section: String = conn
            .query_row(
                "SELECT name FROM sections WHERE binary_id = ?1 AND vma <= ?2 AND ?2 < vma + size ORDER BY size LIMIT 1",
                params![binary, data as i64],
                |r| r.get(0),
            )
            .unwrap_or_default();
        let _ = conn.execute(
            "INSERT INTO strings(binary_id, address, file_offset, encoding, origin, section, text, xrefs) VALUES (?1,?2,NULL,'decoded',?3,?4,?5,?6)",
            params![
                binary,
                data as i64,
                format!("decoded by running {by_name}"),
                section,
                text,
                format!("{at:x} <{name}+0x{:x}>", at - address)
            ],
        );
    }
}

/// `db PROJECT cache`: how much kept code is current; with `fill`, work
/// out what isn't (the binaries selected, all without), with `clear`,
/// drop it all.
pub fn cache(
    project: &Path,
    conn: &mut Connection,
    sel: &[String],
    fill: bool,
    clear: bool,
    refresh: bool,
    out: &mut String,
) -> Result<(), String> {
    if clear {
        let n = conn.execute("DELETE FROM code_cache", []).map_err(e)?;
        let _ = writeln!(out, "{n} kept listings dropped");
        return Ok(());
    }
    // Code an older build made (current still: `CODE_FORMAT`) made again by
    // this one: the decompiled code as `add` keeps it, the disassembly
    // dropped (made again when shown). Since change 461.
    if refresh {
        let ids: Vec<i64> = selected(conn, sel)?.into_iter().map(|b| b.0).collect();
        // First the analysis of those another build analysed (since change
        // 921: it stays current under the same analysis version).
        if !crate::switches::on("KIRE_CACHE_REFRESH_KEEPS_ANALYSIS") {
            for (id, name, by) in super::analysis::analysed_by_other_build(conn)? {
                if !ids.contains(&id) {
                    continue;
                }
                let why = format!(
                    "db cache --refresh: analysed by another build ({})",
                    by.as_deref().unwrap_or("not recorded")
                );
                super::analysis::analyze_stored(conn, id, None, &why)?;
                let _ = writeln!(out, "  {name}: analysed again");
            }
        }
        let conn: &Connection = conn;
        let here = stamp(conn).unwrap_or_default();
        let mut dropped = 0;
        for &b in &ids {
            dropped += conn
                .execute(
                    "DELETE FROM code_cache WHERE kind <> 'decompile' AND stamp <> ?1
                     AND function_id IN (SELECT id FROM functions WHERE binary_id = ?2)",
                    params![here, b],
                )
                .map_err(e)?;
        }
        fill_decompiled_with(project, conn, &ids, true, out)?;
        let _ = writeln!(out, "{dropped} kept disassembly listings of older builds dropped");
    }
    let conn: &Connection = conn;
    let st = stamp(conn).unwrap_or_default();
    if fill {
        let mut done = 0;
        let mut failed = 0;
        for (id, path, _) in selected(conn, sel)? {
            let mut q = conn
                .prepare("SELECT id FROM functions WHERE binary_id = ?1 AND import_name IS NULL AND size > 0 ORDER BY address")
                .map_err(e)?;
            let ids: Vec<i64> = q
                .query_map([id], |r| r.get(0))
                .map_err(e)?
                .collect::<Result<_, _>>()
                .map_err(e)?;
            // The decompiled code of those not kept at once (what the
            // decompiler needs read once for the binary), then the
            // disassembly.
            let todo: Vec<i64> = ids
                .iter()
                .copied()
                .filter(|&f| cached(conn, f, "decompile").is_none())
                .collect();
            if !todo.is_empty() {
                let r = super::serve::decompiled_jsons(conn, id, &todo, |f, r| match r {
                    Ok(body) => {
                        keep(project, f, "decompile", &body);
                        done += 1;
                    }
                    Err(_) => failed += 1,
                });
                if r.is_err() {
                    failed += todo.len();
                }
            }
            for f in ids {
                if cached(conn, f, "disasm-intel").is_some() {
                    continue;
                }
                match super::serve::code_json(conn, f, "disasm-intel") {
                    Ok(body) => {
                        keep(project, f, "disasm-intel", &body);
                        done += 1;
                    }
                    Err(_) => failed += 1,
                }
            }
            let _ = writeln!(out, "  {path}");
        }
        let _ = writeln!(out, "{done} listings kept, {failed} that couldn't be made");
    }
    let (total, current, here): (i64, i64, i64) = conn
        .query_row(
            &format!(
                "SELECT COUNT(*), COALESCE(SUM({}), 0), COALESCE(SUM(stamp = ?2), 0) FROM code_cache",
                current_sql("stamp", "?1")
            ),
            params![current_param(&st), st],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .map_err(e)?;
    let kept: (i64, i64) = conn
        .query_row(
            "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM binary_files",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(e)?;
    let _ = writeln!(
        out,
        "kept code: {current} current of {total} ({} of those made by an older build: --refresh makes them again); binaries kept: {} ({} bytes)",
        current - here.min(current),
        kept.0,
        kept.1
    );
    // Binaries another build analysed (current still: `--refresh`).
    let older = super::analysis::analysed_by_other_build(conn)?;
    if !older.is_empty() {
        let names: Vec<&str> = older.iter().map(|o| o.1.as_str()).collect();
        let _ = writeln!(
            out,
            "analysis: {} binar{} analysed by another build ({}): --refresh analyses {} again",
            older.len(),
            if older.len() == 1 { "y" } else { "ies" },
            names.join(", "),
            if older.len() == 1 { "it" } else { "them" }
        );
    }
    // Each binary's decompiled code (MCP's decompile_status).
    let v = super::kept::status(conn, None, None, None)?;
    for b in v["binaries"].as_array().into_iter().flatten() {
        let n = |k: &str| b[k].as_i64().unwrap_or(0);
        let _ = writeln!(
            out,
            "  {}: decompiled {} current ({} by an older build), {} out of date, {} not made, of {}",
            b["name"].as_str().unwrap_or(""),
            n("current"),
            n("older_build"),
            n("out_of_date"),
            n("missing"),
            n("functions")
        );
    }
    Ok(())
}

/// Of a binary's functions, those whose code of `kind` is kept and
/// current, and among them those whose kept code may hold one of `likes`
/// (SQL LIKE patterns, `\` escaping): a query instead of reading each.
pub fn kept_matching(
    conn: &Connection,
    binary_id: i64,
    kind: &str,
    likes: &[String],
) -> Option<(
    std::collections::HashSet<i64>,
    std::collections::HashSet<i64>,
)> {
    let st = current_param(&stamp(conn)?);
    let ids = |extra: &str,
               args: Vec<Box<dyn rusqlite::ToSql>>|
     -> Option<std::collections::HashSet<i64>> {
        let sql = format!(
            "SELECT c.function_id FROM code_cache c JOIN functions f ON f.id = c.function_id
             WHERE f.binary_id = ?1 AND c.kind = ?2 AND {}{extra}",
            current_sql("c.stamp", "?3")
        );
        let mut q = conn.prepare(&sql).ok()?;
        let p: Vec<&dyn rusqlite::ToSql> = args.iter().map(|b| b.as_ref()).collect();
        q.query_map(p.as_slice(), |r| r.get(0))
            .ok()?
            .collect::<Result<_, _>>()
            .ok()
    };
    let base = || -> Vec<Box<dyn rusqlite::ToSql>> {
        vec![
            Box::new(binary_id),
            Box::new(kind.to_string()),
            Box::new(st.clone()),
        ]
    };
    let kept = ids("", base())?;
    let mut args = base();
    let mut ors = Vec::new();
    for (i, l) in likes.iter().enumerate() {
        ors.push(format!("c.body LIKE ?{} ESCAPE '\\'", i + 4));
        args.push(Box::new(l.clone()));
    }
    let matching = if ors.is_empty() {
        kept.clone()
    } else {
        ids(&format!(" AND ({})", ors.join(" OR ")), args)?
    };
    Some((kept, matching))
}

/// The decompiled code of binaries' functions worked out and kept (those
/// not kept already), several threads at once: what `add` does for the
/// files given, so that their code shows (and is searched) at once later.
pub fn fill_decompiled(
    project: &Path,
    conn: &Connection,
    binary_ids: &[i64],
    out: &mut String,
) -> Result<(), String> {
    fill_decompiled_with(project, conn, binary_ids, false, out)
}

/// `fill_decompiled`; with `refresh`, those whose code this build didn't
/// make too (`made_here`).
fn fill_decompiled_with(
    project: &Path,
    conn: &Connection,
    binary_ids: &[i64],
    refresh: bool,
    out: &mut String,
) -> Result<(), String> {
    const BULK_DECOMPILE_MAX_BYTES: u64 = 128 * 1024;
    let t0 = std::time::Instant::now();
    let mut total = 0usize;
    let mut failed = 0usize;
    let mut deferred = 0usize;
    for &b in binary_ids {
        // (id, address, size) of those not kept yet, largest first (LPT
        // scheduling prevents one big function from straggling at the end),
        // deferring monster functions (>128 KB) to on-demand decompilation.
        let mut items: Vec<(i64, u64, u64)> = {
            let mut q = conn
                .prepare("SELECT id, address, size FROM functions WHERE binary_id = ?1 AND import_name IS NULL AND size > 0 ORDER BY size DESC, address")
                .map_err(e)?;
            q.query_map([b], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)? as u64, r.get::<_, i64>(2)? as u64)))
                .map_err(e)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(e)?
                .into_iter()
                .filter(|&(f, _, _)| {
                    if refresh {
                        !made_here(conn, f, "decompile")
                    } else {
                        cached(conn, f, "decompile").is_none()
                    }
                })
                .collect()
        };
        let before_cap = items.len();
        items.retain(|&(_, _, sz)| sz <= BULK_DECOMPILE_MAX_BYTES);
        deferred += before_cap - items.len();
        if items.is_empty() {
            continue;
        }
        super::jobs::progress(0, items.len(), "functions decompiled");
        let threads = crate::decompile::analysis::cores()
            .clamp(1, 8)
            .min(items.len().div_ceil(50).max(1));
        let in_binary = items.len();
        // Each thread takes the next function when it is free (not a fixed
        // run each: one of big functions had kept one core busy long after
        // the rest), and the code is kept as it comes, a thousand functions
        // a transaction (not all at the end: Spotify's libcef.dll's
        // 780,000 held in memory, nothing in the project for hours). Since
        // change 450; `KIRE_KEEP_CODE_AT_END`: fixed runs, kept at the end,
        // as before.
        let old = crate::switches::on("KIRE_KEEP_CODE_AT_END");
        let next = std::sync::atomic::AtomicUsize::new(0);
        let done = std::sync::atomic::AtomicUsize::new(0);
        let done = &done;
        let shares: Vec<&[(i64, u64, u64)]> = if old {
            items.chunks(in_binary.div_ceil(threads)).collect()
        } else {
            Vec::new()
        };
        // (The decompiler set up once and shared by the threads, not by
        // each: `serve::decompile_shared`. `KIRE_CODE_SETUP_PER_THREAD`:
        // each its own, as change 450 did.)
        let shared = !old && !crate::switches::on("KIRE_CODE_SETUP_PER_THREAD");
        let workers = if old { shares.len() } else if shared { 0 } else { threads };
        let (tx, rx) = std::sync::mpsc::channel::<(i64, Result<String, String>)>();
        let (items, next, shares) = (&items, &next, &shares);
        let mut handled = 0usize;
        std::thread::scope(|sc| {
            for w in 0..workers {
                let tx = tx.clone();
                // (With a worker's stack: printing nested regions is
                // recursive, and a thread's default 2 MB overflowed on
                // yaml-cpp's stripped gcc build, change 693.)
                crate::util::spawn_scoped(sc, move || {
                    let Ok(c) = super::serve::open(project) else {
                        return;
                    };
                    let mut i = 0usize;
                    let mut take = || {
                        if old {
                            let x = shares.get(w).and_then(|p| p.get(i)).copied();
                            i += 1;
                            x
                        } else {
                            items.get(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed)).copied()
                        }
                    };
                    let _ = super::serve::decompile_each_from(&c, b, &mut take, in_binary, None, |f, r| {
                        let n = done.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
                        crate::progress::tick("functions' decompiled code kept", n, in_binary);
                        let _ = tx.send((f, r.map(|v| v.to_string()).map_err(|(_, m)| m)));
                    });
                });
            }
            if shared {
                let tx = tx.clone();
                sc.spawn(move || {
                    let Ok(c) = super::serve::open(project) else {
                        return;
                    };
                    let send = |f: i64, r: Result<String, String>| {
                        let n = done.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
                        crate::progress::tick("functions' decompiled code kept", n, in_binary);
                        let _ = tx.send((f, r));
                    };
                    let _ = super::serve::decompile_shared(project, &c, b, items, threads, &send);
                });
            }
            drop(tx);
            // (Kept through one connection, a batch a transaction.)
            let Ok(w) = Connection::open(project) else {
                return;
            };
            let _ = w.busy_timeout(std::time::Duration::from_secs(10));
            let Some(st) = stamp(&w) else {
                return;
            };
            let mut batch: Vec<(i64, Result<String, String>)> = Vec::new();
            let mut flush = |batch: &mut Vec<(i64, Result<String, String>)>| {
                let _ = w.execute_batch("BEGIN");
                for (f, r) in batch.drain(..) {
                    match r {
                        Ok(body) => {
                            let _ = w.execute(
                                "INSERT OR REPLACE INTO code_cache(function_id, kind, stamp, body) VALUES (?1, 'decompile', ?2, ?3)",
                                params![f, st, body],
                            );
                            keep_decoded(&w, f, &body);
                            total += 1;
                        }
                        Err(_) => failed += 1,
                    }
                }
                // (Readers still at work, a thread reading the facts as it
                // starts: tried again, up to a minute.)
                for _ in 0..120 {
                    if w.execute_batch("COMMIT").is_ok() {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(500));
                }
            };
            for m in rx {
                handled += 1;
                batch.push(m);
                if handled.is_multiple_of(250) || handled == in_binary {
                    super::jobs::progress(handled, in_binary, "functions decompiled");
                }
                if batch.len() >= 1000 && !old {
                    flush(&mut batch);
                }
            }
            flush(&mut batch);
        });
        // (Those no thread could decompile: the project or the binary not
        // opened.)
        failed += in_binary.saturating_sub(handled);
    }
    if total + failed + deferred > 0 {
        let mut extra = Vec::new();
        if failed > 0 {
            extra.push(format!("{failed} couldn't be decompiled"));
        }
        if deferred > 0 {
            extra.push(format!("{deferred} >128 KB deferred to on-demand"));
        }
        let _ = writeln!(
            out,
            "decompiled code kept for {total} functions{} ({:.1}s)",
            if extra.is_empty() {
                String::new()
            } else {
                format!(" ({})", extra.join(", "))
            },
            t0.elapsed().as_secs_f64()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compress_decompress_small_zlib_and_large_parallel_gzip() {
        let small: Vec<u8> = (0..4096u32).map(|i| (i.wrapping_mul(31) & 0xff) as u8).collect();
        let z_small = compress(&small);
        assert!(!z_small.starts_with(&[0x1f, 0x8b]));
        assert_eq!(decompress(&z_small).as_deref(), Some(small.as_slice()));

        let large: Vec<u8> = (0..(5 * 1024 * 1024u32))
            .map(|i| ((i >> 3).wrapping_mul(17) ^ i) as u8)
            .collect();
        let z_large = compress(&large);
        assert_eq!(decompress(&z_large).as_deref(), Some(large.as_slice()));
    }
}
