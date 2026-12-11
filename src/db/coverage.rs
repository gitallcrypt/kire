//! Coverage: what a run executed, from a file another tool wrote (drcov,
//! DynamoRIO's and Lighthouse's format; tiny_tracer's `.tag`; a list of
//! addresses), kept in the project by the binary's content and shown on
//! its functions, their disassembly and their decompiled lines.

use rusqlite::{params, Connection};
use serde_json::{json, Value};

fn e(err: rusqlite::Error) -> String {
    err.to_string()
}

/// Blocks a file says ran: (address in the binary, bytes, times), and
/// what the file was.
pub struct Parsed {
    pub format: &'static str,
    pub blocks: Vec<(u64, u64, u64)>,
    /// Blocks of other modules the file has, left out.
    pub elsewhere: usize,
}

/// Where the binary's addresses start for a coverage file's offsets: a
/// PE's image base, an ELF's lowest loaded page (0 for a
/// position-independent one).
pub fn preferred_base(data: &[u8]) -> u64 {
    use object::{Object, ObjectSegment};
    let Ok(f) = object::File::parse(data) else {
        return 0;
    };
    if matches!(f.format(), object::BinaryFormat::Pe) {
        return f.relative_address_base();
    }
    f.segments()
        .filter(|s| s.size() > 0)
        .map(|s| s.address())
        .min()
        .map_or(0, |a| a & !0xfff)
}

/// A coverage file's blocks in the binary named `name` whose addresses
/// start at `base` (drcov's offsets and `.tag`'s are from there; a list's
/// addresses are the binary's own, or offsets from there when all are
/// below it).
pub fn parse(bytes: &[u8], name: &str, base: u64) -> Result<Parsed, String> {
    if bytes.starts_with(b"DRCOV VERSION") {
        return drcov(bytes, name, base);
    }
    let text = String::from_utf8_lossy(bytes);
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    if lines.is_empty() {
        return Err("no addresses in it".into());
    }
    let hex = |s: &str| u64::from_str_radix(s.trim().trim_start_matches("0x").trim_start_matches("0X"), 16).ok();
    // tiny_tracer: `rva;what` (an offset from the module's base).
    if lines.iter().all(|l| l.split_once(';').is_some_and(|(a, _)| hex(a).is_some())) {
        let blocks = lines
            .iter()
            .filter_map(|l| hex(l.split_once(';')?.0))
            .map(|o| (base + o, 0, 1))
            .collect();
        return Ok(Parsed { format: "tiny_tracer", blocks, elsewhere: 0 });
    }
    // A list: an address a line, optionally its count (`0x401000 3`), or
    // `module+offset` (`prog.exe+0x1a2b`).
    let mut blocks = Vec::new();
    let mut elsewhere = 0;
    for l in &lines {
        let mut words = l.split(|c: char| c.is_whitespace() || c == ',');
        let first = words.next().unwrap_or("");
        let count = words.find(|w| !w.is_empty()).and_then(|w| w.parse::<u64>().ok()).unwrap_or(1);
        let a = match first.rsplit_once('+') {
            Some((m, off)) => {
                let m = m.rsplit(['/', '\\']).next().unwrap_or(m);
                if !m.eq_ignore_ascii_case(name) {
                    elsewhere += 1;
                    continue;
                }
                base + hex(off).ok_or_else(|| format!("not an address: {l}"))?
            }
            None => hex(first).ok_or_else(|| format!("not an address: {l}"))?,
        };
        blocks.push((a, 0, count));
    }
    // (Offsets, every one below where the binary starts.)
    if base > 0 && blocks.iter().all(|b| b.0 < base) {
        for b in &mut blocks {
            b.0 += base;
        }
    }
    Ok(Parsed { format: "addresses", blocks, elsewhere })
}

/// drcov: a header, the modules (a table of columns by name), then the
/// basic blocks, binary (`BB Table: N bbs`, 8 bytes each: start offset,
/// size, module id) or as text (`module[  1]: 0x..., 12`).
fn drcov(bytes: &[u8], name: &str, base: u64) -> Result<Parsed, String> {
    let at = bytes
        .windows(9)
        .position(|w| w == b"BB Table:")
        .ok_or("a drcov file without its BB Table")?;
    let head = String::from_utf8_lossy(&bytes[..at]);
    let mut columns: Vec<String> = Vec::new();
    let mut modules: Vec<(u64, String)> = Vec::new();
    let mut in_table = false;
    for l in head.lines() {
        let l = l.trim();
        if l.starts_with("Module Table") {
            in_table = true;
            // (Version 1: no columns line; id, base, end, entry, path.)
            columns = ["id", "base", "end", "entry", "path"].map(String::from).to_vec();
            continue;
        }
        if let Some(c) = l.strip_prefix("Columns:") {
            columns = c.split(',').map(|x| x.trim().to_string()).collect();
            continue;
        }
        if !in_table || l.is_empty() {
            continue;
        }
        let fields: Vec<&str> = l.splitn(columns.len(), ',').map(str::trim).collect();
        let col = |n: &str| columns.iter().position(|c| c == n).and_then(|i| fields.get(i).copied());
        let Some(id) = col("id").and_then(|x| x.parse::<u64>().ok()) else {
            continue;
        };
        let path = col("path").unwrap_or("").to_string();
        let _ = id;
        modules.push((id, path));
    }
    let base_name = |p: &str| p.rsplit(['/', '\\']).next().unwrap_or(p).to_string();
    let ours: Vec<u64> = modules
        .iter()
        .filter(|(_, p)| base_name(p).eq_ignore_ascii_case(name))
        .map(|(i, _)| *i)
        .collect();
    // (One module and no name that matches: that one.)
    let ours = if ours.is_empty() && modules.len() == 1 { vec![modules[0].0] } else { ours };
    if ours.is_empty() {
        return Err(format!(
            "no module named {name} in it ({})",
            modules.iter().map(|(_, p)| base_name(p)).collect::<Vec<_>>().join(", ")
        ));
    }
    let rest = &bytes[at..];
    let line_end = rest.iter().position(|&c| c == b'\n').unwrap_or(rest.len());
    let header = String::from_utf8_lossy(&rest[..line_end]);
    let n: usize = header
        .split_whitespace()
        .find_map(|w| w.parse().ok())
        .ok_or("a BB Table without its count")?;
    let body = &rest[(line_end + 1).min(rest.len())..];
    let mut blocks = Vec::new();
    let mut elsewhere = 0;
    // Binary: n entries of 8 bytes, if they are there.
    if body.len() >= n * 8 && !body.starts_with(b"module[") {
        for k in 0..n {
            let b = &body[k * 8..k * 8 + 8];
            let start = u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64;
            let size = u16::from_le_bytes([b[4], b[5]]) as u64;
            let module = u16::from_le_bytes([b[6], b[7]]) as u64;
            if ours.contains(&module) {
                blocks.push((base + start, size, 1));
            } else {
                elsewhere += 1;
            }
        }
    } else {
        // Text: `module[  1]: 0x0000000000001234,  12`.
        for l in String::from_utf8_lossy(body).lines() {
            let Some(rest) = l.trim().strip_prefix("module[") else {
                continue;
            };
            let Some((m, rest)) = rest.split_once(']') else {
                continue;
            };
            let m: u64 = m.trim().parse().map_err(|_| format!("drcov: {l}"))?;
            let rest = rest.trim_start_matches(':');
            let mut parts = rest.split(',').map(str::trim);
            let start = parts
                .next()
                .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
                .ok_or_else(|| format!("drcov: {l}"))?;
            let size = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
            if ours.contains(&m) {
                blocks.push((base + start, size, 1));
            } else {
                elsewhere += 1;
            }
        }
    }
    Ok(Parsed { format: "drcov", blocks, elsewhere })
}

/// The binary's sha256, name and file, by id.
fn binary_of(conn: &Connection, binary_id: i64) -> Result<(String, String, String), String> {
    conn.query_row(
        "SELECT sha256, name, path FROM binaries WHERE id = ?1",
        [binary_id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )
    .map_err(|_| format!("no binary {binary_id}"))
}

/// Merges the blocks into one set of ranges, adding up the times a place
/// ran (blocks of 0 bytes, single addresses, stay as they are).
fn merged(mut blocks: Vec<(u64, u64, u64)>) -> Vec<(u64, u64, u64)> {
    blocks.sort();
    let mut out: Vec<(u64, u64, u64)> = Vec::new();
    for (a, n, k) in blocks {
        if let Some(last) = out.last_mut()
            && last.0 == a
            && last.1 == n
        {
            last.2 += k;
            continue;
        }
        out.push((a, n, k));
    }
    out
}

/// Keeps a coverage set (replacing one of the same name).
pub fn save(conn: &Connection, sha: &str, name: &str, format: &str, blocks: Vec<(u64, u64, u64)>) -> Result<usize, String> {
    conn.execute("DELETE FROM coverage WHERE binary_sha256 = ?1 AND name = ?2", params![sha, name])
        .map_err(e)?;
    let blocks = merged(blocks);
    let mut st = conn
        .prepare("INSERT INTO coverage(binary_sha256, name, address, size, hits) VALUES (?1, ?2, ?3, ?4, ?5)")
        .map_err(e)?;
    for (a, n, k) in &blocks {
        st.execute(params![sha, name, *a as i64, *n as i64, *k as i64]).map_err(e)?;
    }
    conn.execute(
        "INSERT OR REPLACE INTO coverage_sets(binary_sha256, name, format, blocks, created) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![sha, name, format, blocks.len() as i64, super::now()],
    )
    .map_err(e)?;
    Ok(blocks.len())
}

/// Imports a coverage file into the project, for binary `binary_id`.
pub fn import(conn: &Connection, binary_id: i64, bytes: &[u8], name: &str) -> Result<Value, String> {
    let (sha, bname, path) = binary_of(conn, binary_id)?;
    let base = match super::funcs::load_binary(&path, &sha) {
        Ok(l) => preferred_base(&l.data),
        Err(_) => 0,
    };
    let p = parse(bytes, &bname, base)?;
    if p.blocks.is_empty() {
        return Err(format!("nothing in it ran in {bname} ({} blocks of other modules)", p.elsewhere));
    }
    let kept = save(conn, &sha, name, p.format, p.blocks)?;
    let mut v = report(conn, binary_id)?;
    v["imported"] = json!({ "name": name, "format": p.format, "blocks": kept, "other_modules": p.elsewhere });
    Ok(v)
}

/// Removes coverage of a binary: one set, or all.
pub fn clear(conn: &Connection, binary_id: i64, name: Option<&str>) -> Result<usize, String> {
    let (sha, _, _) = binary_of(conn, binary_id)?;
    let n = match name {
        Some(n) => {
            conn.execute("DELETE FROM coverage_sets WHERE binary_sha256 = ?1 AND name = ?2", params![sha, n])
                .map_err(e)?;
            conn.execute("DELETE FROM coverage WHERE binary_sha256 = ?1 AND name = ?2", params![sha, n])
                .map_err(e)?
        }
        None => {
            conn.execute("DELETE FROM coverage_sets WHERE binary_sha256 = ?1", [&sha]).map_err(e)?;
            conn.execute("DELETE FROM coverage WHERE binary_sha256 = ?1", [&sha]).map_err(e)?
        }
    };
    Ok(n)
}

/// What ran in [lo, hi): (address, bytes, times), of every set.
pub fn ranges_in(conn: &Connection, sha: &str, lo: u64, hi: u64) -> Result<Vec<(u64, u64, u64)>, String> {
    let mut st = conn
        .prepare(
            "SELECT address, size, SUM(hits) FROM coverage WHERE binary_sha256 = ?1 AND address < ?3 AND address + MAX(size, 1) > ?2 GROUP BY address, size ORDER BY address",
        )
        .map_err(e)?;
    let rows = st
        .query_map(params![sha, lo as i64, hi as i64], |r| {
            Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64, r.get::<_, i64>(2)? as u64))
        })
        .map_err(e)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(e)?;
    Ok(rows)
}

/// The bytes of [lo, hi) the ranges cover (a single address: one).
fn covered_bytes(ranges: &[(u64, u64, u64)], lo: u64, hi: u64) -> u64 {
    let mut iv: Vec<(u64, u64)> = ranges
        .iter()
        .map(|(a, n, _)| ((*a).max(lo), (a + (*n).max(1)).min(hi)))
        .filter(|(a, b)| a < b)
        .collect();
    iv.sort();
    let mut total = 0;
    let mut end = 0;
    for (a, b) in iv {
        let a = a.max(end);
        if b > a {
            total += b - a;
            end = b;
        }
    }
    total
}

/// The binary's coverage: its sets, and each function that ran: the share
/// of its bytes that did, and how many times its first block ran.
pub fn report(conn: &Connection, binary_id: i64) -> Result<Value, String> {
    let (sha, bname, _) = binary_of(conn, binary_id)?;
    let sets: Vec<Value> = conn
        .prepare("SELECT name, format, blocks, created FROM coverage_sets WHERE binary_sha256 = ?1 ORDER BY created")
        .map_err(e)?
        .query_map([&sha], |r| {
            Ok(json!({ "name": r.get::<_, String>(0)?, "format": r.get::<_, String>(1)?,
                       "blocks": r.get::<_, i64>(2)?, "created": r.get::<_, String>(3)? }))
        })
        .map_err(e)?
        .collect::<Result<_, _>>()
        .map_err(e)?;
    let all = ranges_in(conn, &sha, 0, u64::MAX >> 1)?;
    let funcs: Vec<(i64, String, u64, u64)> = conn
        .prepare(&format!(
            "SELECT f.id, {}, f.address, f.size FROM functions f WHERE f.binary_id = ?1 AND f.size > 0 ORDER BY f.address",
            super::funcs::label("f")
        ))
        .map_err(e)?
        .query_map([binary_id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? as u64, r.get::<_, i64>(3)? as u64))
        })
        .map_err(e)?
        .collect::<Result<_, _>>()
        .map_err(e)?;
    let mut out = Vec::new();
    let mut ran = 0;
    for (id, name, a, size) in &funcs {
        let i = all.partition_point(|r| r.0 + r.1.max(1) <= *a);
        let mine: Vec<(u64, u64, u64)> = all[i..].iter().take_while(|r| r.0 < a + size).copied().collect();
        if mine.is_empty() {
            continue;
        }
        ran += 1;
        let bytes = covered_bytes(&mine, *a, a + size);
        let entry = mine.iter().filter(|r| r.0 == *a).map(|r| r.2).max().unwrap_or(0);
        out.push(json!({ "function_id": id, "name": name, "address": format!("{a:x}"), "size": size,
                         "covered": bytes, "share": (bytes as f64 / *size as f64 * 1000.0).round() / 10.0,
                         "entered": entry }));
    }
    Ok(json!({ "binary_id": binary_id, "binary": bname, "sets": sets, "functions": out,
               "functions_ran": ran, "functions_total": funcs.len() }))
}

/// One function's coverage: what ran of it, by range, with the set's
/// times added up.
pub fn function(conn: &Connection, function_id: i64) -> Result<Value, String> {
    let (binary_id, a, size): (i64, i64, i64) = conn
        .query_row("SELECT binary_id, address, size FROM functions WHERE id = ?1", [function_id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .map_err(|_| format!("no function {function_id}"))?;
    let (sha, _, _) = binary_of(conn, binary_id)?;
    let (lo, hi) = (a as u64, (a + size.max(1)) as u64);
    let rs = ranges_in(conn, &sha, lo, hi)?;
    let covered = covered_bytes(&rs, lo, hi);
    Ok(json!({ "function_id": function_id, "address": format!("{lo:x}"), "size": size,
               "covered": covered,
               "ranges": rs.iter().map(|(a, n, k)| json!([format!("{a:x}"), n, k])).collect::<Vec<_>>() }))
}

/// `db coverage`'s text.
pub fn text(v: &Value) -> String {
    let mut out = String::new();
    if let Some(i) = v.get("imported").filter(|x| !x.is_null()) {
        out.push_str(&format!(
            "imported {} ({}): {} blocks{}\n",
            i["name"].as_str().unwrap_or(""),
            i["format"].as_str().unwrap_or(""),
            i["blocks"],
            match i["other_modules"].as_u64() {
                Some(n) if n > 0 => format!(" ({n} of other modules left out)"),
                _ => String::new(),
            }
        ));
    }
    let sets = v["sets"].as_array().cloned().unwrap_or_default();
    if sets.is_empty() {
        out.push_str(&format!("{}: no coverage (db PROJECT coverage BINARY FILE imports a drcov file or a list of addresses)\n",
                              v["binary"].as_str().unwrap_or("")));
        return out;
    }
    out.push_str(&format!(
        "{}: {} of {} functions ran ({}):\n",
        v["binary"].as_str().unwrap_or(""),
        v["functions_ran"],
        v["functions_total"],
        sets.iter().map(|s| format!("{} ({}, {} blocks)", s["name"].as_str().unwrap_or(""),
                                     s["format"].as_str().unwrap_or(""), s["blocks"]))
            .collect::<Vec<_>>().join(", ")
    ));
    for f in v["functions"].as_array().into_iter().flatten() {
        out.push_str(&format!(
            "  {:>8}  {:>5.1}%  {}{}\n",
            f["address"].as_str().unwrap_or(""),
            f["share"].as_f64().unwrap_or(0.0),
            f["name"].as_str().unwrap_or(""),
            match f["entered"].as_u64() {
                Some(n) if n > 1 => format!(" (entered {n} times)"),
                _ => String::new(),
            }
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drcov_binary_and_lists() {
        let mut f = b"DRCOV VERSION: 2\nDRCOV FLAVOR: drcov\nModule Table: version 2, count 2\nColumns: id, base, end, entry, checksum, timestamp, path\n  0, 0x10000000, 0x10010000, 0x0, 0x0, 0x0, /tmp/prog\n  1, 0x20000000, 0x20010000, 0x0, 0x0, 0x0, /lib/libc.so.6\nBB Table: 3 bbs\n".to_vec();
        for (s, n, m) in [(0x1130u32, 12u16, 0u16), (0x1140, 4, 0), (0x500, 9, 1)] {
            f.extend(s.to_le_bytes());
            f.extend(n.to_le_bytes());
            f.extend(m.to_le_bytes());
        }
        let p = parse(&f, "prog", 0).unwrap();
        assert_eq!(p.format, "drcov");
        assert_eq!(p.blocks, vec![(0x1130, 12, 1), (0x1140, 4, 1)]);
        assert_eq!(p.elsewhere, 1);
        // (An ELF linked at 0x400000: its offsets from there.)
        assert_eq!(parse(&f, "prog", 0x400000).unwrap().blocks[0].0, 0x401130);
        let p = parse(b"0x401000 3\n401010\n# comment\n", "prog", 0x400000).unwrap();
        assert_eq!(p.blocks, vec![(0x401000, 0, 3), (0x401010, 0, 1)]);
        let p = parse(b"1000\n1010\n", "prog", 0x400000).unwrap();
        assert_eq!(p.blocks[0].0, 0x401000);
        let p = parse(b"1a2b;kernel32.CreateFileW\n1a40;x\n", "prog.exe", 0x400000).unwrap();
        assert_eq!((p.format, p.blocks[0].0), ("tiny_tracer", 0x401a2b));
        let p = parse(b"prog.exe+0x10\nother.dll+0x20\n", "prog.exe", 0x400000).unwrap();
        assert_eq!((p.blocks.len(), p.elsewhere, p.blocks[0].0), (1, 1, 0x400010));
        assert_eq!(covered_bytes(&[(10, 4, 1), (12, 4, 1), (30, 0, 1)], 0, 100), 7);
    }
}
