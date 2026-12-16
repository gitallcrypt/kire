//! The data view of a binary in the project (see `crate::dataview`): its
//! sections raw and parsed, with names from the project, for the viewer,
//! the API (`/api/binary/ID/data`, `/api/binary/ID/at/ADDR`), MCP and
//! `db PROJECT data`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use rusqlite::Connection;
use serde_json::{Value, json};

use crate::dataview::{self, Index, Known, Row, Target};

type ApiResult = Result<Value, (u16, String)>;

fn db_err(e: rusqlite::Error) -> (u16, String) {
    (500, format!("database error: {e}"))
}

/// The worked-out index of the last few binaries looked at (by SHA-256).
static CACHE: Mutex<Vec<(String, Arc<Index>)>> = Mutex::new(Vec::new());

fn index(sha: &str, obj: &crate::model::Obj) -> Arc<Index> {
    if let Some(ix) = CACHE
        .lock()
        .ok()
        .and_then(|c| c.iter().find(|x| x.0 == sha).map(|x| x.1.clone()))
    {
        return ix;
    }
    let ix = Arc::new(Index::new(obj));
    if let Ok(mut c) = CACHE.lock() {
        c.retain(|x| x.0 != sha);
        c.push((sha.to_string(), ix.clone()));
        if c.len() > 4 {
            c.remove(0);
        }
    }
    ix
}

/// What the project knows about a binary by name, and its functions' ids
/// by address.
fn known(conn: &Connection, id: i64) -> Result<(Known, HashMap<u64, i64>), (u16, String)> {
    let mut k = Known::default();
    let mut ids = HashMap::new();
    let (names, sized) = super::serve::binary_names(conn, id)?;
    let mut st = conn
        .prepare_cached("SELECT id, address, size FROM functions WHERE binary_id = ?1")
        .map_err(db_err)?;
    let funcs: Vec<(i64, i64, i64)> = st
        .query_map([id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .map_err(db_err)?
        .collect::<Result<_, _>>()
        .map_err(db_err)?;
    for (fid, a, size) in funcs {
        let a = a as u64;
        ids.insert(a, fid);
        let n = names
            .get(&a)
            .cloned()
            .unwrap_or_else(|| format!("sub_{a:x}"));
        k.functions.push((a, size as u64, n));
    }
    let fstarts: std::collections::HashSet<u64> = ids.keys().copied().collect();
    let mut st = conn
        .prepare_cached(
            "SELECT address, size, name FROM symbols WHERE binary_id = ?1 AND address IS NOT NULL AND address != 0
             AND kind NOT IN ('function', 'export', 'forwarder', 'section', 'file')",
        )
        .map_err(db_err)?;
    let syms: Vec<(i64, i64, String)> = st
        .query_map([id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .map_err(db_err)?
        .collect::<Result<_, _>>()
        .map_err(db_err)?;
    for (a, size, n) in syms {
        let a = a as u64;
        if fstarts.contains(&a) {
            continue;
        }
        // Demangled now (older projects keep `{vtable(X)}` for `vtable
        // for X`).
        k.data
            .push((a, size as u64, crate::symbols::demangle_any(&n)));
    }
    // Sized data the names know about too (exports of data).
    for (a, size, n) in sized {
        if !fstarts.contains(&a) && !k.data.iter().any(|d| d.0 == a) {
            k.data.push((a, size, n));
        }
    }
    let mut st = conn
        .prepare_cached(
            "SELECT address, text, encoding FROM strings WHERE binary_id = ?1 AND address IS NOT NULL
             AND origin != 'built by code'",
        )
        .map_err(db_err)?;
    let strs: Vec<(i64, String, String)> = st
        .query_map([id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .map_err(db_err)?
        .collect::<Result<_, _>>()
        .map_err(db_err)?;
    for (a, text, enc) in strs {
        let bytes = match enc.as_str() {
            "utf-16le" | "utf-16be" => text.encode_utf16().count() * 2,
            "utf-32le" | "utf-32be" => text.chars().count() * 4,
            _ => text.len(),
        } as u64;
        k.strings.push((a as u64, bytes, text, enc));
    }
    let mut st = conn
        .prepare_cached(
            "SELECT v.address, t.name FROM vtables v JOIN types t ON t.id = v.type_id WHERE t.binary_id = ?1",
        )
        .map_err(db_err)?;
    k.vtables = st
        .query_map([id], |r| Ok((r.get::<_, i64>(0)? as u64, r.get(1)?)))
        .map_err(db_err)?
        .collect::<Result<_, _>>()
        .map_err(db_err)?;
    k.sort();
    k.data.dedup_by_key(|d| d.0);
    Ok((k, ids))
}

pub(crate) fn with_obj<T>(
    conn: &Connection,
    id: i64,
    f: impl FnOnce(&crate::model::Obj, &str) -> Result<T, String>,
) -> Result<T, (u16, String)> {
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
    super::funcs::with_binary(&path, &sha, |obj, _, _| f(obj, &sha)).map_err(|m| (409, m))
}

fn hex(a: u64) -> String {
    format!("{a:x}")
}

fn target_json(t: &Target, ids: &HashMap<u64, i64>) -> Value {
    json!({
        "address": hex(t.address),
        "label": t.label,
        "kind": t.kind,
        "function_id": (t.kind == "function").then(|| ids.get(&t.address)).flatten(),
    })
}

fn row_json(r: &Row, k: &Known, ids: &HashMap<u64, i64>) -> Value {
    json!({
        "address": hex(r.address),
        "size": r.size,
        "kind": r.kind,
        "bytes": r.bytes.as_ref().map(|b| dataview::hex(b)),
        "text": r.bytes.as_ref().map(|b| dataview::text(b)),
        "labels": r.labels,
        "value": r.value,
        "targets": r.targets.iter().map(|t| target_json(t, ids)).collect::<Vec<_>>(),
        "refs": r.refs.iter().map(|(from, label, kind)| json!({
            "from": hex(*from),
            "label": label,
            "kind": kind,
            "function_id": k.function_at(*from).and_then(|(s, _)| ids.get(&s)),
        })).collect::<Vec<_>>(),
        "more_refs": r.more_refs,
    })
}

fn parse_addr(s: &str) -> Result<u64, (u16, String)> {
    u64::from_str_radix(s.trim().trim_start_matches("0x"), 16)
        .map_err(|_| (400, format!("bad address '{s}' (hexadecimal)")))
}

/// `/api/binary/ID/data`: the sections; with `at` (an address) or
/// `section` (a name), the rows from there (`rows`, at most 1000).
pub fn data(conn: &Connection, id: i64, at: &str, section: &str, max: usize) -> ApiResult {
    let max = max.clamp(1, 1000);
    if at.is_empty() && section.is_empty() {
        return with_obj(conn, id, |obj, _| {
            Ok(
                json!({ "sections": dataview::sections(obj).iter().map(|s| json!({
                "name": s.name,
                "address": hex(s.address),
                "size": s.size,
                "contents": s.contents,
                "code": s.code,
                "flags": s.flags,
            })).collect::<Vec<_>>() }),
            )
        });
    }
    let (k, ids) = known(conn, id)?;
    let start = if at.is_empty() {
        None
    } else {
        Some(parse_addr(at)?)
    };
    with_obj(conn, id, |obj, sha| {
        let a = match start {
            Some(a) => a,
            None => {
                obj.sections
                    .iter()
                    .find(|s| s.name == section && s.alloc)
                    .ok_or_else(|| format!("no loaded section {section}"))?
                    .vma
            }
        };
        let sec = obj
            .sections
            .iter()
            .find(|s| s.alloc && s.size > 0 && s.contains(a))
            .ok_or_else(|| format!("0x{a:x} is in no loaded section"))?;
        let ix = index(sha, obj);
        let (rows, next) = dataview::rows(obj, &k, &ix, a, max);
        Ok(json!({
            "section": sec.name,
            "section_address": hex(sec.vma),
            "section_size": sec.size,
            "code": sec.code,
            "rows": rows.iter().map(|r| row_json(r, &k, &ids)).collect::<Vec<_>>(),
            "next": next.map(hex),
        }))
    })
}

/// `/api/binary/ID/data?at=ADDR&type=T[&count=N]`: the bytes from `at`
/// read as N values of type T one after the other (`dataview::VALUE_TYPES`:
/// i8 ... u64, f32, f64, f80 for x87's long double, ptr), each with its
/// address and bytes; a pointer with what it points to, a value with the
/// names that start where it is.
pub fn values(conn: &Connection, id: i64, at: &str, ty: &str, count: usize) -> ApiResult {
    let a = parse_addr(at)?;
    let count = count.clamp(1, 1000);
    let (k, _) = known(conn, id)?;
    with_obj(conn, id, |obj, sha| {
        let size = dataview::value_size(obj, ty).ok_or_else(|| {
            format!(
                "type: one of {}",
                dataview::VALUE_TYPES
                    .iter()
                    .map(|t| t.0)
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        })?;
        let ix = index(sha, obj);
        let mut rows = Vec::new();
        for i in 0..count as u64 {
            let at = a + i * size;
            let Some(b) = dataview::bytes_at(obj, at, size) else {
                if i == 0 {
                    return Err(format!(
                        "0x{at:x} has no bytes in the file (in no loaded section, or one zeroed when loaded)"
                    ));
                }
                break;
            };
            let v = dataview::value(obj, ty, b).unwrap_or_default();
            let points_to = (ty == "ptr")
                .then(|| u64::from_str_radix(v.trim_start_matches("0x"), 16).ok())
                .flatten()
                .and_then(|t| ix.label(&k, t));
            rows.push(json!({
                "address": hex(at),
                "bytes": dataview::hex(b),
                "value": v,
                "points_to": points_to,
                "label": ix.label(&k, at).filter(|_| k.data_at(at).is_some_and(|d| d.0 == at) || k.function_at(at).is_some_and(|f| f.0 == at)),
            }));
        }
        let next = a + rows.len() as u64 * size;
        Ok(json!({ "type": ty, "size": size, "values": rows, "next": hex(next) }))
    })
}

/// `values`' answer as text, a value a line.
pub fn values_text(v: &Value) -> String {
    let mut out = format!(
        "{} ({} bytes each):\n",
        v["type"].as_str().unwrap_or(""),
        v["size"]
    );
    for r in v["values"].as_array().into_iter().flatten() {
        out.push_str(&format!(
            "{:>16}  {:<30}  {}{}{}\n",
            r["address"].as_str().unwrap_or(""),
            r["bytes"].as_str().unwrap_or(""),
            r["value"].as_str().unwrap_or(""),
            r["points_to"]
                .as_str()
                .map(|l| format!(" -> {l}"))
                .unwrap_or_default(),
            r["label"]
                .as_str()
                .map(|l| format!("  ({l})"))
                .unwrap_or_default(),
        ));
    }
    out.push_str(&format!("next: {}\n", v["next"].as_str().unwrap_or("")));
    out
}

/// `/api/binary/ID/at/ADDR`: everything known about one address.
pub fn at(conn: &Connection, id: i64, addr: &str) -> ApiResult {
    let a = parse_addr(addr)?;
    let (k, ids) = known(conn, id)?;
    with_obj(conn, id, |obj, sha| {
        let ix = index(sha, obj);
        let x = dataview::at(obj, &k, &ix, a);
        Ok(json!({
            "address": hex(a),
            "section": x.section,
            "file_offset": x.file_offset.map(hex),
            "function": x.function.as_ref().map(|(s, n)| json!({
                "address": hex(*s), "name": n, "id": ids.get(s), "offset": a - s,
            })),
            "data": x.data.as_ref().map(|(s, n)| json!({ "address": hex(*s), "name": n, "offset": a - s })),
            "row": x.row.as_ref().map(|r| row_json(r, &k, &ids)),
            "refs": x.refs.iter().map(|(from, label, kind)| json!({
                "from": hex(*from),
                "label": label,
                "kind": kind,
                "function_id": k.function_at(*from).and_then(|(s, _)| ids.get(&s)),
            })).collect::<Vec<_>>(),
        }))
    })
}

/// Rows (`data`'s answer) as text: address, bytes, what they are, who
/// refers to them.
pub fn as_text(v: &Value) -> String {
    let mut out = String::new();
    if let Some(secs) = v["sections"].as_array() {
        out.push_str("Address           Size      Section             Flags\n");
        for s in secs {
            out.push_str(&format!(
                "{:>16}  {:>8}  {:<18}  {}{}\n",
                s["address"].as_str().unwrap_or(""),
                s["size"],
                s["name"].as_str().unwrap_or(""),
                s["flags"].as_str().unwrap_or(""),
                if s["contents"].as_bool() == Some(false) {
                    " (not in the file)"
                } else {
                    ""
                }
            ));
        }
        return out;
    }
    out.push_str(&format!(
        "section {}\n",
        v["section"].as_str().unwrap_or("")
    ));
    for r in v["rows"].as_array().into_iter().flatten() {
        out.push_str(&row_text(r));
    }
    if let Some(n) = v["next"].as_str() {
        out.push_str(&format!("(more from {n})\n"));
    }
    out
}

fn row_text(r: &Value) -> String {
    let mut out = String::new();
    for l in r["labels"].as_array().into_iter().flatten() {
        out.push_str(&format!("{}:\n", l.as_str().unwrap_or("")));
    }
    let bytes = r["bytes"].as_str().unwrap_or("");
    let shown = if bytes.len() > 47 {
        format!("{} ...", &bytes[..47])
    } else {
        bytes.to_string()
    };
    let kind = r["kind"].as_str().unwrap_or("");
    let what = match kind {
        "raw" => r["text"].as_str().unwrap_or("").to_string(),
        _ => {
            let mut w = kind.to_string();
            if let Some(v) = r["value"].as_str() {
                w.push(' ');
                w.push_str(v);
            }
            for t in r["targets"].as_array().into_iter().flatten() {
                w.push_str(&format!(" -> {}", t["label"].as_str().unwrap_or("")));
            }
            w
        }
    };
    out.push_str(&format!(
        "  {:>16}  {:<52} {}\n",
        r["address"].as_str().unwrap_or(""),
        shown,
        what
    ));
    let refs: Vec<String> = r["refs"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|x| {
            let mut s = x["from"].as_str().unwrap_or("").to_string();
            if let Some(l) = x["label"].as_str() {
                s.push_str(&format!(" <{l}>"));
            }
            if x["kind"].as_str() != Some("code") {
                s.push_str(&format!(" ({})", x["kind"].as_str().unwrap_or("")));
            }
            s
        })
        .collect();
    if !refs.is_empty() {
        let more = r["more_refs"].as_u64().unwrap_or(0);
        out.push_str(&format!(
            "  {:>16}  used by: {}{}\n",
            "",
            refs.join(", "),
            if more > 0 {
                format!(" and {more} more")
            } else {
                String::new()
            }
        ));
    }
    out
}

/// `at`'s answer as text.
pub fn at_text(v: &Value) -> String {
    let mut out = String::new();
    if let Some(h) = v["how"].as_str().filter(|h| !h.is_empty()) {
        out.push_str(&format!("({h})\n"));
    }
    out.push_str(&format!("0x{}", v["address"].as_str().unwrap_or("")));
    if let Some(s) = v["section"].as_str() {
        out.push_str(&format!(" in {s}"));
    } else {
        out.push_str(" is in no loaded section");
    }
    if let Some(o) = v["file_offset"].as_str() {
        out.push_str(&format!(", file offset 0x{o}"));
    }
    out.push('\n');
    if let Some(f) = v["function"].as_object() {
        out.push_str(&format!(
            "in function {} (+0x{:x})\n",
            f["name"].as_str().unwrap_or(""),
            f["offset"].as_u64().unwrap_or(0)
        ));
        if let Some(i) = v["instruction"].as_str()
            && Some(i) != v["address"].as_str()
        {
            out.push_str(&format!("inside the instruction at 0x{i}\n"));
        }
        if let Some(c) = v["call_before"].as_str() {
            out.push_str(&format!(
                "after the call at 0x{c} (a return address: the call is where the function was)\n"
            ));
        }
    }
    if let Some(d) = v["data"].as_object() {
        out.push_str(&format!(
            "in {} (+0x{:x})\n",
            d["name"].as_str().unwrap_or(""),
            d["offset"].as_u64().unwrap_or(0)
        ));
    }
    if v["row"].is_object() {
        out.push_str(&row_text(&v["row"]));
    }
    let refs: Vec<String> = v["refs"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|x| {
            format!(
                "{}{}",
                x["from"].as_str().unwrap_or(""),
                x["label"]
                    .as_str()
                    .map(|l| format!(" <{l}>"))
                    .unwrap_or_default()
            )
        })
        .collect();
    if !refs.is_empty() {
        out.push_str(&format!("referred to by: {}\n", refs.join(", ")));
    }
    out
}

/// A field's bytes as its type reads them: a number (signed unless the
/// type says unsigned), a float, a pointer (hex), a character array as
/// text; else None (bytes only).
fn field_value(obj: &crate::model::Obj, ty: &str, b: &[u8]) -> Option<String> {
    let t = ty.trim();
    if t.ends_with('*') || t.contains("(*)") {
        let p = dataview::value(obj, "ptr", b)?;
        // A string's pointer: the string too, when the file has it.
        if t.trim_end_matches('*').trim().ends_with("char") {
            let a = u64::from_str_radix(p.trim_start_matches("0x"), 16).ok()?;
            if let Some(s) = (1..=64).rev().find_map(|n| dataview::bytes_at(obj, a, n)) {
                let n = s.iter().position(|&c| c == 0).unwrap_or(s.len());
                if n > 0 && s[..n].iter().all(|&c| c == b'\t' || c == b'\n' || (0x20..0x7f).contains(&c)) {
                    return Some(format!("{p} {}", serde_json::to_string(&String::from_utf8_lossy(&s[..n])).ok()?));
                }
            }
        }
        return Some(p);
    }
    if t.contains("char[") && t.ends_with(']') {
        let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
        return serde_json::to_string(&String::from_utf8_lossy(&b[..n])).ok();
    }
    if t.contains('[') || t.starts_with("struct ") || t.starts_with("union ") || t.starts_with("class ") {
        return None;
    }
    let vt = match (t, b.len()) {
        ("float", 4) => "f32".to_string(),
        ("double", 8) => "f64".to_string(),
        ("long double", 10 | 12 | 16) => "f80".to_string(),
        (_, 1 | 2 | 4 | 8) => {
            let unsigned = t.contains("unsigned") || t.starts_with("uint") || t == "bool" || t == "_Bool" || t == "size_t";
            format!("{}{}", if unsigned { "u" } else { "i" }, 8 * b.len())
        }
        _ => return None,
    };
    dataview::value(obj, &vt, b)
}

/// `/api/binary/ID/global?at=ADDR`: the global variable the debug
/// information says starts there, its struct type laid over its bytes
/// field by field (each one's offset, type and value).
/// `/api/binary/ID/global?at=ADDR[&type=STRUCT][&count=N]`: a global of a
/// struct/union type (from debug info, or a struct type chosen by hand) laid
/// over its bytes, with nested fields, arrays of structs, and little/big-endian
/// bit fields.
pub fn global_overlay(
    conn: &Connection,
    id: i64,
    at: &str,
    type_override: Option<&str>,
    count: usize,
) -> ApiResult {
    use object::Object as _;
    let a = parse_addr(at)?;
    let (name, raw_ty): (String, String) = if let Some(ov) = type_override.map(str::trim).filter(|s| !s.is_empty()) {
        (format!("at_0x{a:x}"), ov.to_string())
    } else {
        conn.query_row(
            "SELECT name, type FROM debug_globals WHERE binary_id = ?1 AND address = ?2",
            rusqlite::params![id, a as i64],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|_| (404, format!("no global with a type at 0x{a:x}")))?
    };
    // Handle array-of-struct syntax (`struct Foo[4]` or `Foo[4]`).
    let (ty, array_len) = if let Some((base, rest)) = raw_ty.split_once('[')
        && let Some(n_str) = rest.strip_suffix(']')
        && let Ok(n) = n_str.trim().parse::<usize>()
        && n > 0
    {
        (base.trim().to_string(), n.min(64))
    } else {
        (raw_ty.clone(), 1usize)
    };
    let elem_count = if count > 1 { count.min(64) } else { array_len };

    let clean_type_name = |s: &str| -> String {
        s.trim()
            .trim_start_matches("const ")
            .trim_start_matches("volatile ")
            .trim_start_matches("struct ")
            .trim_start_matches("union ")
            .trim_start_matches("class ")
            .trim()
            .to_string()
    };
    let find_struct = |name: &str| -> Option<(i64, String, i64)> {
        let mut t = clean_type_name(name);
        for _ in 0..4 {
            let row: Option<(i64, String, i64, Option<String>)> = conn
                .query_row(
                    "SELECT id, kind, COALESCE(size, 0), underlying FROM types WHERE binary_id = ?1 AND name = ?2 ORDER BY (kind = 'typedef'), members DESC LIMIT 1",
                    rusqlite::params![id, t],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .ok();
            match row {
                Some((_, kind, _, Some(u))) if kind == "typedef" => {
                    t = clean_type_name(&u);
                }
                Some((tid, kind, sz, _)) if matches!(kind.as_str(), "struct" | "class" | "union") && sz > 0 => {
                    return Some((tid, kind, sz));
                }
                _ => return None,
            }
        }
        None
    };

    let Some((type_id, kind, size)) = find_struct(&ty) else {
        return Err((404, format!("{name}'s type, {ty}, isn't a struct the binary's types describe")));
    };

    type Field = (String, String, i64, i64, Option<i64>, Option<i64>);
    type StructLookup<'a> = dyn Fn(&str) -> Option<(i64, String, i64)> + 'a;
    let load_fields = |tid: i64| -> Result<Vec<Field>, (u16, String)> {
        conn.prepare("SELECT name, type, COALESCE(offset, 0), COALESCE(size, 0), bit_offset, bit_size FROM type_members WHERE type_id = ?1 AND kind = 'field' ORDER BY offset, COALESCE(bit_offset, 0), idx")
            .map_err(db_err)?
            .query_map([tid], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)))
            .map_err(db_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(db_err)
    };

    // Recursively flatten nested struct/union fields up to depth 4.
    fn collect_fields(
        load: &dyn Fn(i64) -> Result<Vec<Field>, (u16, String)>,
        find: &StructLookup<'_>,
        tid: i64,
        prefix: &str,
        base_off: i64,
        depth: usize,
        out: &mut Vec<Field>,
    ) -> Result<(), (u16, String)> {
        for (n, fty, off, fsize, bit_off, bits) in load(tid)? {
            let full_name = if prefix.is_empty() {
                n.clone()
            } else {
                format!("{prefix}.{n}")
            };
            let abs_off = base_off + off;
            if depth < 4
                && bit_off.is_none()
                && !fty.contains('*')
                && !fty.contains('[')
                && let Some((sub_tid, _, _)) = find(&fty)
                && sub_tid != tid
            {
                collect_fields(load, find, sub_tid, &full_name, abs_off, depth + 1, out)?;
            } else {
                out.push((full_name, fty, abs_off, fsize, bit_off, bits));
            }
        }
        Ok(())
    }

    let mut flat_fields = Vec::new();
    collect_fields(&load_fields, &find_struct, type_id, "", 0, 0, &mut flat_fields)?;

    let total_size = size * elem_count as i64;
    with_obj(conn, id, |obj, _| {
        let is_le = obj.file.as_ref().is_none_or(|f| f.is_little_endian());
        let whole = dataview::bytes_at(obj, a, total_size as u64);
        let mut rows: Vec<Value> = Vec::new();
        for elem in 0..elem_count {
            let elem_off = (elem as i64) * size;
            for (n, fty, off, fsize, bit_off, bits) in &flat_fields {
                let total_off = elem_off + *off;
                let b = whole.and_then(|w| w.get(total_off as usize..(total_off + *fsize) as usize));
                let value = match (bit_off, bits) {
                    (Some(o), Some(k)) if *k > 0 && *k < 64 => b.and_then(|b| {
                        let unit_bits = (8 * b.len()) as i64;
                        let u: u64 = dataview::value(obj, &format!("u{unit_bits}"), b)?.parse().ok()?;
                        let shift = if is_le { *o } else { unit_bits - *o - *k };
                        if !(0..64).contains(&shift) {
                            return None;
                        }
                        Some(((u >> shift) & ((1u64 << k) - 1)).to_string())
                    }),
                    _ => b.and_then(|b| field_value(obj, fty, b)),
                };
                let field_name = if elem_count > 1 {
                    format!("[{elem}].{n}")
                } else {
                    n.clone()
                };
                rows.push(json!({
                    "name": field_name,
                    "type": fty,
                    "offset": total_off,
                    "size": fsize,
                    "bit_offset": bit_off,
                    "bit_size": bits,
                    "address": hex(a + total_off as u64),
                    "bytes": b.map(dataview::hex),
                    "value": value,
                }));
            }
        }
        Ok(json!({
            "name": name,
            "type": raw_ty,
            "type_id": type_id,
            "kind": kind,
            "address": hex(a),
            "size": total_size,
            "element_size": size,
            "count": elem_count,
            "in_file": whole.is_some(),
            "fields": rows,
        }))
    })
}
