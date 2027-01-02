//! Read-only project, binary, function, type, disassembly, and search endpoints.

use std::path::Path;

use rusqlite::{Connection, OptionalExtension, ToSql, params};
use serde_json::{Map, Value, json};

use super::decompile::{Job, data_sections, decompile_each, load_jvm_pool, session};
use super::{ApiResult, Params, SOURCE_DIRS, count, db_err, fn_id, like_pattern, one, parse_id, rows};

pub(super) fn project(conn: &Connection) -> ApiResult {
    let meta: Map<String, Value> = rows(conn, "SELECT key, value FROM meta", &[])?
        .into_iter()
        .filter_map(|r| Some((r["key"].as_str()?.to_string(), r["value"].clone())))
        .chain(
            rows(
                conn,
                "SELECT file FROM pragma_database_list WHERE name = 'main'",
                &[],
            )?
            .into_iter()
            .map(|r| ("file".to_string(), r["file"].clone())),
        )
        .collect();
    let counts = one(
        conn,
        "SELECT
           (SELECT COUNT(*) FROM binaries) AS binaries,
           (SELECT COUNT(*) FROM binaries WHERE explicit = 1) AS added,
           (SELECT COUNT(*) FROM dependencies WHERE lookup <> 'api-set') AS deps,
           (SELECT COUNT(*) FROM dependencies WHERE resolved_id IS NOT NULL) AS deps_linked,
           (SELECT COUNT(*) FROM dependencies WHERE resolved_id IS NULL AND lookup NOT IN ('api-set')) AS deps_missing,
           (SELECT COUNT(*) FROM imports) AS imports,
           (SELECT COUNT(*) FROM imports WHERE resolved_symbol_id IS NOT NULL) AS imports_resolved,
           (SELECT COUNT(*) FROM imports i JOIN binaries b ON b.id = i.binary_id
            WHERE i.resolved_symbol_id IS NULL AND i.weak = 0
              AND NOT (b.format LIKE 'pe%' AND (lower(i.library) LIKE 'api-ms-%' OR lower(i.library) LIKE 'ext-ms-%')))
             AS imports_unresolved_strong,
           (SELECT COUNT(*) FROM symbols WHERE exported = 1) AS exports,
           (SELECT COUNT(*) FROM strings) AS strings,
           (SELECT COUNT(*) FROM functions) AS functions,
           (SELECT COUNT(*) FROM calls) AS calls,
           (SELECT COUNT(*) FROM types WHERE system = 0) AS types,
           (SELECT COUNT(*) FROM binaries WHERE functions_scanned = 0) AS functions_missing",
        &[],
    )?;
    // The analysis runs: the binaries' last ones, their time together, and
    // the last run's.
    let analysis = one(
        conn,
        "WITH last AS (SELECT r.* FROM analysis_runs r
                       WHERE r.id = (SELECT MAX(id) FROM analysis_runs WHERE binary_id = r.binary_id)),
              lastfull AS (SELECT r.* FROM analysis_runs r
                       WHERE r.id = (SELECT MAX(id) FROM analysis_runs WHERE binary_id = r.binary_id AND kind = 'full'))
         SELECT (SELECT COUNT(*) FROM last) AS binaries,
                (SELECT COUNT(*) FROM analysis_runs) AS runs,
                (SELECT MAX(at) FROM analysis_runs) AS last_at,
                (SELECT round(SUM(seconds), 3) FROM lastfull) AS full_seconds,
                (SELECT COUNT(*) FROM last WHERE analysis_version <> ?1) AS from_older_kire,
                (SELECT b.name || ': ' || r.kind || ', ' || r.why || ', ' || r.seconds || 's, by ' || r.rsobjdump
                   FROM analysis_runs r JOIN binaries b ON b.id = r.binary_id ORDER BY r.id DESC LIMIT 1) AS last_run",
        &[&crate::db::analysis::ANALYSIS_VERSION],
    )
    // (A project of an older Kire opened read-only: no runs kept.)
    .unwrap_or(Value::Null);
    // (`kire`: the build answering, beside `meta`'s `created_by` and
    // `analysis_version`.)
    let mut analysis = analysis;
    // Binaries another build analysed: current, `db cache --refresh`
    // analyses them again (since change 921).
    if let Ok(older) = crate::db::analysis::analysed_by_other_build(conn)
        && !older.is_empty()
        && analysis.is_object()
    {
        analysis["analysed_by_another_build"] = json!({
            "binaries": older.iter().map(|o| o.1.clone()).collect::<Vec<_>>(),
            "note": "current (the same analysis version); `db cache --refresh` analyses them again with this build"
        });
    }
    if let Some((done, total, binary)) = crate::db::analysis::refresh_progress() {
        analysis["being_updated"] = json!({
            "binaries_done": done, "binaries": total, "now": binary,
            "note": "the analysis is from an older Kire and is being made again: until then, decompiled code is from the older one"
        });
    } else if let Some(pid) = crate::db::analysis::other_refresher(conn) {
        analysis["being_updated"] = json!({
            "by_process": pid,
            "note": "the analysis is from an older Kire and another Kire process is making it again: until then, decompiled code is from the older one"
        });
    }
    Ok(json!({ "meta": meta, "counts": counts, "analysis": analysis, "rsobjdump": crate::VERSION }))
}

pub(super) fn binaries(conn: &Connection) -> ApiResult {
    Ok(Value::Array(rows(
        conn,
        "SELECT b.id, b.name, b.path, b.kind, b.format, b.arch, b.explicit, b.size, b.soname,
           (SELECT COUNT(*) FROM dependencies d WHERE d.binary_id = b.id AND d.lookup <> 'api-set') AS deps,
           (SELECT COUNT(*) FROM dependencies d WHERE d.binary_id = b.id AND d.resolved_id IS NOT NULL) AS deps_linked,
           (SELECT COUNT(*) FROM imports i WHERE i.binary_id = b.id) AS imports,
           (SELECT COUNT(*) FROM imports i WHERE i.binary_id = b.id AND i.resolved_symbol_id IS NOT NULL) AS imports_resolved,
           (SELECT COUNT(*) FROM symbols s WHERE s.binary_id = b.id AND s.exported = 1) AS exports,
           (SELECT COUNT(DISTINCT d.binary_id) FROM dependencies d
            WHERE d.resolved_id = b.id
               OR EXISTS (SELECT 1 FROM dep_targets dt WHERE dt.dep_id = d.id AND dt.resolved_id = b.id)) AS used_by,
           (SELECT COUNT(*) FROM functions f WHERE f.binary_id = b.id) AS functions,
           (SELECT COUNT(*) FROM types t WHERE t.binary_id = b.id AND t.system = 0) AS types
         FROM binaries b ORDER BY b.explicit DESC, b.name COLLATE NOCASE",
        &[],
    )?))
}

pub(super) fn graph(conn: &Connection) -> ApiResult {
    let nodes = rows(
        conn,
        "SELECT id, name, kind, explicit, format, arch FROM binaries ORDER BY id",
        &[],
    )?;
    let edges = rows(
        conn,
        "SELECT d.binary_id AS source, dt.resolved_id AS target, d.library, d.kind, d.lookup
         FROM dependencies d JOIN dep_targets dt ON dt.dep_id = d.id
         UNION ALL
         SELECT d.binary_id AS source, d.resolved_id AS target, d.library, d.kind, d.lookup
         FROM dependencies d
         WHERE NOT EXISTS (SELECT 1 FROM dep_targets dt WHERE dt.dep_id = d.id)
         ORDER BY source, target",
        &[],
    )?;
    Ok(json!({ "nodes": nodes, "edges": edges }))
}

pub(super) fn binary(conn: &Connection, id: i64) -> ApiResult {
    let meta = one(
        conn,
        "SELECT id, name, path, sha256, size, format, arch, kind, bits, endian, printf('%x', entry) AS entry,
                CASE WHEN image_base IS NULL THEN NULL ELSE printf('%x', image_base) END AS image_base,
                soname, interpreter, rpath, runpath, build_id, pdb_path, explicit, added_at,
                debug_file, debug_kind, debug_note,
                EXISTS(SELECT 1 FROM binary_files f WHERE f.sha256 = binaries.sha256) AS bytes_kept,
                (SELECT LENGTH(f.data) FROM binary_files f WHERE f.sha256 = binaries.sha256) AS bytes_kept_size
         FROM binaries WHERE id = ?1",
        &[&id],
    )?;
    let counts = one(
        conn,
        "SELECT (SELECT COUNT(*) FROM sections WHERE binary_id = ?1) AS sections,
                (SELECT COUNT(*) FROM symbols WHERE binary_id = ?1) AS symbols,
                (SELECT COUNT(*) FROM symbols WHERE binary_id = ?1 AND exported = 1) AS exports,
                (SELECT COUNT(*) FROM imports WHERE binary_id = ?1) AS imports,
                (SELECT COUNT(*) FROM imports WHERE binary_id = ?1 AND resolved_symbol_id IS NOT NULL) AS imports_resolved,
                (SELECT COUNT(*) FROM strings WHERE binary_id = ?1) AS strings,
                (SELECT COUNT(*) FROM functions WHERE binary_id = ?1) AS functions,
                (SELECT functions_scanned FROM binaries WHERE id = ?1) AS functions_scanned,
                (SELECT COUNT(*) FROM types WHERE binary_id = ?1 AND system = 0) AS types,
                (SELECT COUNT(*) FROM types WHERE binary_id = ?1) AS types_all,
                (SELECT types_scanned FROM binaries WHERE id = ?1) AS types_scanned,
                (SELECT COUNT(*) FROM functions WHERE binary_id = ?1 AND matched_name IS NOT NULL) AS functions_matched",
        &[&id],
    )?;
    let deps = rows(
        conn,
        "SELECT d.library, d.kind,
                -- (Not found where the loader looks, but linked to a binary
                -- of the project by its name: said so, not `not-found`.)
                CASE WHEN d.resolved_id IS NOT NULL AND d.lookup = 'not-found' THEN 'linked by name'
                     ELSE d.lookup END AS lookup,
                d.resolved_id, r.name AS resolved_name,
                COALESCE(r.path, d.resolved_path) AS resolved_path
         FROM dependencies d LEFT JOIN binaries r ON r.id = d.resolved_id
         WHERE d.binary_id = ?1 ORDER BY d.id",
        &[&id],
    )?;
    let used_by = rows(
        conn,
        "SELECT DISTINCT b.id, b.name, b.kind, d.library, d.kind AS dep_kind
         FROM dependencies d JOIN binaries b ON b.id = d.binary_id
         WHERE d.resolved_id = ?1
            OR EXISTS (SELECT 1 FROM dep_targets dt WHERE dt.dep_id = d.id AND dt.resolved_id = ?1)
         ORDER BY b.name COLLATE NOCASE",
        &[&id],
    )?;
    let import_sources = rows(
        conn,
        "SELECT p.id, COALESCE(p.name, i.library) AS name, COUNT(*) AS imports,
                SUM(i.resolved_symbol_id IS NOT NULL) AS resolved
         FROM imports i LEFT JOIN binaries p ON p.id = i.resolved_binary_id
         WHERE i.binary_id = ?1 GROUP BY 1, 2 ORDER BY imports DESC",
        &[&id],
    )?;
    // Languages and libraries it was built with.
    let lang: Value = conn
        .query_row("SELECT lang FROM binaries WHERE id = ?1", [id], |r| {
            r.get::<_, Option<String>>(0)
        })
        .map_err(db_err)?
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or(Value::Null);
    let built_with = rows(
        conn,
        "SELECT name, version FROM built_with WHERE binary_id = ?1 ORDER BY name",
        &[&id],
    )?;
    let build = crate::db::build_facts(conn, id).map_err(|e| (500, e))?;
    // The whole-program analysis's last runs, the newest first.
    let analysis_runs = rows(
        conn,
        "SELECT at, kind, why, full_because, functions, changed, structs, seconds, rsobjdump, analysis_version
         FROM analysis_runs WHERE binary_id = ?1 ORDER BY id DESC LIMIT 5",
        &[&id],
    )
    .unwrap_or_default();
    // What is past the image (an installer's payload), when the bytes
    // can be read.
    let overlay = crate::db::filebytes::view(conn, id, None, None, None, false)
        .ok()
        .map(|v| v["overlay"].clone())
        .unwrap_or(Value::Null);
    Ok(
        json!({ "binary": meta, "counts": counts, "deps": deps, "used_by": used_by, "import_sources": import_sources,
                "lang": lang, "built_with": built_with, "build": build, "overlay": overlay, "analysis_runs": analysis_runs,
                "capabilities": capabilities(conn, id)? }),
    )
}

/// What a binary does: per tag, the functions that call such APIs
/// themselves, those that reach them through others, and the APIs.
pub(crate) fn capabilities(conn: &Connection, id: i64) -> Result<Vec<Value>, (u16, String)> {
    let raw = rows(
        conn,
        "SELECT t.tag, SUM(t.direct = 1) AS direct, SUM(t.direct = 2) AS apis_here, COUNT(*) AS functions,
                group_concat(CASE WHEN t.direct = 1 THEN t.apis END, ',') AS apis,
                group_concat(CASE WHEN t.direct = 2 THEN t.apis END, ',') AS own_apis,
                MAX(CASE WHEN t.direct = 0 THEN t.apis END) AS via_apis
         FROM function_tags t JOIN functions f ON f.id = t.function_id
         WHERE f.binary_id = ?1 GROUP BY t.tag ORDER BY SUM(t.direct = 1) DESC, SUM(t.direct = 2) DESC, COUNT(*) DESC",
        &[&id],
    )?;
    Ok(raw
        .into_iter()
        .map(|mut r| {
            let mut apis: Vec<String> = Vec::new();
            let field = |k: &str| r[k].as_str().unwrap_or("").to_string();
            let (a1, a2, a3) = (field("apis"), field("own_apis"), field("via_apis"));
            for a in a1.split(',').chain(a2.split(',')).chain(a3.split(',')) {
                if !a.is_empty() && !apis.iter().any(|x| x == a) && apis.len() < 12 {
                    apis.push(a.to_string());
                }
            }
            r["apis"] = json!(apis);
            if let Some(o) = r.as_object_mut() {
                o.remove("via_apis");
                o.remove("own_apis");
            }
            r
        })
        .collect())
}

pub(super) fn imports(conn: &Connection, id: i64) -> ApiResult {
    Ok(Value::Array(rows(
        conn,
        "SELECT i.id, i.library, i.name, i.ordinal, i.version, i.weak, i.delay,
                i.resolved_binary_id AS provider_id, p.name AS provider, s.id AS symbol_id, s.name AS symbol,
                CASE WHEN s.id IS NULL THEN NULL ELSE printf('%x', s.address) END AS address, s.forwarder, s.demangled,
                (SELECT f.id FROM functions f WHERE f.binary_id = s.binary_id AND f.address = s.address
                   AND (s.section IS NULL OR f.section = s.section) LIMIT 1) AS function_id,
                (SELECT COUNT(*) FROM calls c WHERE c.binary_id = i.binary_id AND c.import_name = i.name
                   AND (c.import_library IS NULL OR i.library IS NULL OR c.import_library = i.library COLLATE NOCASE)) AS uses
         FROM imports i
         LEFT JOIN binaries p ON p.id = i.resolved_binary_id
         LEFT JOIN symbols s ON s.id = i.resolved_symbol_id
         WHERE i.binary_id = ?1 ORDER BY i.library COLLATE NOCASE, i.name",
        &[&id],
    )?))
}

pub(super) fn exports(conn: &Connection, id: i64, p: &Params) -> ApiResult {
    let q = p.text("q");
    let pat = like_pattern(&q);
    let (limit, offset) = p.page();
    let filter = "s.binary_id = ?1 AND s.exported = 1
                  AND (?2 = '' OR s.name LIKE ?3 ESCAPE '\\' OR s.demangled LIKE ?3 ESCAPE '\\')";
    let total = count(
        conn,
        &format!("SELECT COUNT(*) FROM symbols s WHERE {filter}"),
        &[&id, &q, &pat],
    )?;
    let list = rows(
        conn,
        &format!(
            "SELECT s.id, s.name, s.demangled, s.version, printf('%x', s.address) AS address, s.size, s.kind,
                    s.binding, s.section, s.ordinal, s.forwarder,
                    (SELECT COUNT(DISTINCT imp_id) FROM (
                     SELECT i.id AS imp_id FROM imports i WHERE i.resolved_symbol_id = s.id
                     UNION
                     SELECT it.import_id AS imp_id FROM import_targets it WHERE it.resolved_symbol_id = s.id
                 )) AS users,
                    (SELECT f.id FROM functions f WHERE f.binary_id = s.binary_id
                       AND f.address IN (s.address, s.address - (s.address & 1))
                       AND (s.section IS NULL OR f.section = s.section)
                       ORDER BY f.address DESC LIMIT 1) AS function_id
             FROM symbols s WHERE {filter}
             ORDER BY s.address, s.name LIMIT ?4 OFFSET ?5"
        ),
        &[&id, &q, &pat, &limit, &offset],
    )?;
    Ok(json!({ "total": total, "offset": offset, "rows": list }))
}

pub(super) fn resources(conn: &Connection, id: i64, p: &Params) -> ApiResult {
    let q = p.text("q");
    let pat = like_pattern(&q);
    let (limit, offset) = p.page();
    let filter = "s.binary_id = ?1 AND (s.section = '.rsrc' OR s.origin LIKE 'RT_%' OR s.origin = 'resource name')
                  AND (?2 = '' OR s.origin LIKE ?3 ESCAPE '\\' OR s.text LIKE ?3 ESCAPE '\\')";
    let total = count(
        conn,
        &format!("SELECT COUNT(*) FROM strings s WHERE {filter}"),
        &[&id, &q, &pat],
    )?;
    let list = rows(
        conn,
        &format!(
            "SELECT s.origin, s.text, CASE WHEN s.address IS NULL THEN NULL ELSE printf('%x', s.address) END AS address,
                    s.encoding, printf('%x', s.file_offset) AS file_offset
             FROM strings s WHERE {filter}
             ORDER BY s.file_offset, s.address LIMIT ?4 OFFSET ?5"
        ),
        &[&id, &q, &pat, &limit, &offset],
    )?;
    Ok(json!({ "total": total, "offset": offset, "rows": list }))
}

pub(super) fn sections(conn: &Connection, id: i64) -> ApiResult {
    Ok(Value::Array(rows(
        conn,
        "SELECT idx, name, printf('%x', vma) AS vma, size, printf('%x', file_offset) AS file_offset, flags
         FROM sections WHERE binary_id = ?1 ORDER BY idx",
        &[&id],
    )?))
}

pub(super) fn strings(conn: &Connection, id: Option<i64>, p: &Params) -> ApiResult {
    let q = p.text("q");
    let pat = like_pattern(&q);
    let (limit, offset) = p.page();
    // Text a code section's scan found inside a function's code (its bytes
    // read as text: `WVSUAVAWATAUH`, `push rdi; push rsi; ...`, 108,000 in
    // Spotify's libcef.dll) left out unless asked for (`in_code=1`); what
    // the code builds is kept. Since change 463; KIRE_STRINGS_IN_CODE: all
    // of it, as before.
    let in_code = p.text("in_code") == "1" || crate::switches::on("KIRE_STRINGS_IN_CODE");
    // (Inside a function: in the one before it, whose size is known or
    // which starts there; or running into the next one's start, from the
    // padding before it.)
    let code_sections: Vec<String> = if in_code {
        Vec::new()
    } else {
        conn.prepare("SELECT DISTINCT name FROM sections WHERE flags LIKE '%CODE%' AND (?1 IS NULL OR binary_id = ?1)")
            .and_then(|mut st| st.query_map([&id], |r| r.get(0))?.collect())
            .map_err(db_err)?
    };
    let filter = format!(
        "(?1 IS NULL OR s.binary_id = ?1) AND (?2 = '' OR s.text LIKE ?3 ESCAPE '\\'){}",
        if code_sections.is_empty() {
            String::new()
        } else {
            format!(
                " AND NOT (s.section IN ({}) AND s.origin = s.section AND s.address IS NOT NULL
                   AND (EXISTS (SELECT 1 FROM functions f WHERE f.binary_id = s.binary_id
                         AND (f.size_known <> 0 OR f.address = s.address)
                         AND f.address = (SELECT MAX(f2.address) FROM functions f2
                                          WHERE f2.binary_id = s.binary_id AND f2.address <= s.address)
                         AND s.address < f.address + f.size)
                     OR EXISTS (SELECT 1 FROM functions f3 WHERE f3.binary_id = s.binary_id
                         AND f3.address > s.address AND f3.address < s.address + length(CAST(s.text AS BLOB)))))",
                code_sections
                    .iter()
                    .map(|n| format!("'{}'", n.replace('\'', "''")))
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        }
    );
    let total = count(
        conn,
        &format!("SELECT COUNT(*) FROM strings s WHERE {filter}"),
        &[&id, &q, &pat],
    )?;
    let list = rows(
        conn,
        &format!(
            "SELECT s.binary_id, b.name AS binary,
                    CASE WHEN s.address IS NULL THEN NULL ELSE printf('%x', s.address) END AS address,
                    CASE WHEN s.file_offset IS NULL THEN NULL ELSE printf('%x', s.file_offset) END AS file_offset,
                    s.encoding, s.origin, s.section, s.text, s.xrefs
             FROM strings s JOIN binaries b ON b.id = s.binary_id WHERE {filter}
             ORDER BY s.binary_id, s.rowid LIMIT ?4 OFFSET ?5"
        ),
        &[&id, &q, &pat, &limit, &offset],
    )?;
    let list = list
        .into_iter()
        .map(|mut r| {
            let refs = string_refs(conn, &r);
            if let Value::Object(o) = &mut r {
                o.insert("refs".into(), refs);
            }
            r
        })
        .collect::<Vec<_>>();
    Ok(json!({ "total": total, "offset": offset, "rows": list }))
}

/// A string's references (`xrefs`: "addr <sym+off>, ...") with the
/// function each is in: [{address, function, label, offset}], so the page
/// can go there.
fn string_refs(conn: &Connection, row: &Value) -> Value {
    let Some(bid) = row["binary_id"].as_i64() else {
        return json!([]);
    };
    let text = row["xrefs"].as_str().unwrap_or("");
    let mut out = Vec::new();
    for part in text.split(", ").filter(|p| !p.is_empty()) {
        let hex = part.split_whitespace().next().unwrap_or("");
        let Ok(a) = u64::from_str_radix(hex.trim_start_matches("0x"), 16) else {
            continue;
        };
        let data = part.ends_with("(data)");
        let f: Option<(i64, String, i64)> = if data {
            None
        } else {
            conn.query_row(
                &format!(
                    "SELECT f.id, {}, f.address, CASE WHEN {} IS NULL THEN f.demangled END
                     FROM functions f WHERE f.binary_id = ?1 AND f.address <= ?2
                     AND ?2 < f.address + MAX(f.size, 1) ORDER BY f.address DESC LIMIT 1",
                    crate::db::funcs::label("f"),
                    crate::db::notes::user_name_sql("f")
                ),
                rusqlite::params![bid, a as i64],
                |r| {
                    let label: String = r.get(1)?;
                    let dem: Option<String> = r.get(3)?;
                    // `zoo::Dog::sound`, not `_ZNK3zoo3Dog5soundEv`.
                    let label = dem
                        .as_deref()
                        .map(function_qualified_name)
                        .map(str::to_string)
                        .unwrap_or(label);
                    Ok((r.get(0)?, label, r.get(2)?))
                },
            )
            .ok()
        };
        out.push(match f {
            Some((fid, label, fa)) => json!({ "address": format!("{a:x}"), "function": fid,
                                              "label": label, "offset": a as i64 - fa }),
            None => json!({ "address": format!("{a:x}"), "data": data }),
        });
    }
    Value::Array(out)
}

/// Columns of a function row (alias `f`, binary `b`).
fn function_columns() -> String {
    format!(
        "f.id, f.binary_id, b.name AS binary, printf('%x', f.address) AS address, f.size, f.size_known,
         {} AS label, f.name, CASE WHEN {u} IS NULL THEN f.demangled END AS demangled, {u} AS user_name,
         f.matched_name, f.matched_from, (SELECT mb.name FROM binaries mb WHERE mb.id = f.matched_from) AS matched_binary,
         (SELECT group_concat(t.tag, ',') FROM function_tags t WHERE t.function_id = f.id AND t.direct >= 1) AS tags_direct,
         f.demangled AS symbol_demangled, f.section, f.sources, f.exported,
         f.import_library, f.import_name, f.calls, f.callers, f.source_file, f.source_line,
         f.piece_of, (SELECT {w} FROM functions w WHERE w.id = f.piece_of) AS piece_of_name",
        crate::db::funcs::label("f"),
        u = crate::db::notes::user_name_sql("f"),
        w = crate::db::funcs::label("w")
    )
}

/// Functions of one binary, or of the whole project: paged, filtered by
/// name or address, sorted by `sort` (address, name, size, calls, callers).
pub(super) fn functions(conn: &Connection, id: Option<i64>, p: &Params) -> ApiResult {
    let q = p.text("q");
    let (limit, offset) = p.page();
    let label = crate::db::funcs::label("f");
    let order = match p.text("sort").as_str() {
        "name" => format!("{label} COLLATE NOCASE, f.address"),
        "size" => "f.size DESC, f.address".to_string(),
        "callers" => "f.callers DESC, f.address".to_string(),
        "calls" => "f.calls DESC, f.address".to_string(),
        _ => {
            if id.is_some() {
                "f.address".to_string()
            } else {
                "f.binary_id, f.address".to_string()
            }
        }
    };
    let hide_stubs = p.text("stubs") == "0";
    // Build WHERE dynamically so SQLite can use `functions_binary(binary_id, address)`
    // directly without index-busting `(?1 IS NULL OR ...)` / `(?2 = '' OR ...)` predicates.
    let mut where_parts: Vec<String> = Vec::new();
    let mut params: Vec<rusqlite::types::Value> = Vec::new();
    if let Some(bid) = id {
        params.push(bid.into());
        where_parts.push(format!("f.binary_id = ?{}", params.len()));
    }
    if hide_stubs {
        where_parts.push("f.import_name IS NULL".to_string());
    }
    // What they do (a tag), directly or through what they call.
    let tag = p.text("tag");
    if !tag.is_empty() {
        if tag.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            where_parts.push(format!(
                "EXISTS (SELECT 1 FROM function_tags t WHERE t.function_id = f.id AND t.tag = '{tag}'{})",
                if p.text("direct") == "1" {
                    " AND t.direct >= 1"
                } else {
                    ""
                }
            ));
        } else {
            return Err((400, format!("no such tag: {tag}")));
        }
    }
    if !q.is_empty() {
        let pat = like_pattern(&q);
        params.push(pat.into());
        let i = params.len();
        where_parts.push(format!(
            "({label} LIKE ?{i} ESCAPE '\\' OR f.demangled LIKE ?{i} ESCAPE '\\'
              OR printf('%x', f.address) LIKE ?{i} ESCAPE '\\'
              OR ('0x' || printf('%x', f.address)) LIKE ?{i} ESCAPE '\\')"
        ));
    }
    let where_sql = if where_parts.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", where_parts.join(" AND "))
    };
    let count_refs: Vec<&dyn ToSql> = params.iter().map(|v| v as &dyn ToSql).collect();
    let total = count(
        conn,
        &format!("SELECT COUNT(*) FROM functions f {where_sql}"),
        &count_refs,
    )?;
    // Select only the paged IDs first so the correlated subqueries in
    // `function_columns()` run on at most `limit` rows instead of the whole table.
    let mut page_params = params;
    page_params.push(limit.into());
    let limit_idx = page_params.len();
    page_params.push(offset.into());
    let offset_idx = page_params.len();
    let page_refs: Vec<&dyn ToSql> = page_params.iter().map(|v| v as &dyn ToSql).collect();
    let list = rows(
        conn,
        &format!(
            "WITH page AS (
                 SELECT sub.id, ROW_NUMBER() OVER () AS rn
                 FROM (
                     SELECT f.id FROM functions f {where_sql}
                     ORDER BY {order}
                     LIMIT ?{limit_idx} OFFSET ?{offset_idx}
                 ) sub
             )
             SELECT {}
             FROM page
             JOIN functions f ON f.id = page.id
             JOIN binaries b ON b.id = f.binary_id
             ORDER BY page.rn",
            function_columns()
        ),
        &page_refs,
    )?;
    Ok(json!({ "total": total, "offset": offset, "rows": list }))
}

pub(super) fn fn_ref_json(f: &crate::db::funcs::FnRef) -> Value {
    json!({ "id": f.id, "binary_id": f.binary_id, "binary": f.binary, "label": f.label,
            "address": format!("{:x}", f.address as u64) })
}

/// One function: its details, what it calls and what calls it.
/// The function of a binary that starts at an address (or else the one
/// it is in): its id, for links by binary and address.
/// The prototypes of functions by name (`fchown`, `fchown@plt`), as a
/// reminder: from the project's headers (with where), its declarations,
/// the binary's debug information, or the library table.
pub(super) fn protos(conn: &Connection, binary_id: i64, names: &str) -> ApiResult {
    // (By the binary's kept decompiler, `session`, where there is one: the
    // declarations, with the recovered structs, read once, not for each
    // function shown. Since change 463.)
    if let Some(s) = session(conn, binary_id) {
        let (tx, rx) = std::sync::mpsc::channel();
        if s.send(Job::Protos { names: names.to_string(), reply: tx }).is_ok()
            && let Ok(r) = rx.recv()
        {
            return r;
        }
    }
    let user = crate::db::decls::load(conn, binary_id).map_err(|m| (500, m))?;
    protos_with(conn, binary_id, &user, names)
}

/// `protos` with the declarations read.
pub(super) fn protos_with(conn: &Connection, binary_id: i64, user: &crate::db::decls::UserTypes, names: &str) -> ApiResult {
    let ptr = crate::db::decls::abi_of(conn, binary_id)
        .map_err(|m| (500, m))?
        .ptr;
    let mut out = Map::new();
    for raw in names
        .split(',')
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .take(500)
    {
        let mut n = raw.strip_prefix("__imp_").unwrap_or(raw);
        n = n.split('@').next().unwrap_or(n);
        let found = user
            .env
            .funcs
            .get(n)
            .or_else(|| user.env.funcs.get(n.trim_start_matches('_')))
            .cloned()
            .or_else(|| crate::decompile::proto::library(n, ptr));
        let Some(p) = found else { continue };
        let mut v = json!({ "decl": format!("{};", p.declaration(n)), "from": p.source });
        if let Some((_, source, file, line)) = crate::db::headers::function_decl(conn, n) {
            v["source"] = json!(source);
            v["file"] = json!(file);
            v["line"] = json!(line);
        }
        out.insert(raw.to_string(), v);
    }
    Ok(Value::Object(out))
}

pub(super) fn function_at(conn: &Connection, binary_id: i64, addr: &str) -> ApiResult {
    let a = u64::from_str_radix(addr.trim().trim_start_matches("0x"), 16)
        .map_err(|_| (400, format!("bad address '{addr}' (hexadecimal)")))? as i64;
    let id: Option<(i64, i64)> = conn
        .query_row(
            "SELECT id, address FROM functions WHERE binary_id = ?1 AND address <= ?2 AND ?2 < address + MAX(size, 1)
             ORDER BY address = ?2 DESC, address DESC LIMIT 1",
            rusqlite::params![binary_id, a],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(db_err)?;
    match id {
        Some((id, start)) => Ok(json!({ "id": id, "address": format!("{start:x}") })),
        None => Err((404, format!("no function at {addr} in this binary"))),
    }
}

pub(super) fn function(conn: &Connection, id: i64) -> ApiResult {
    let f = one(
        conn,
        &format!(
            "SELECT {}, b.path, b.format, b.kind AS binary_kind FROM functions f
             JOIN binaries b ON b.id = f.binary_id WHERE f.id = ?1",
            function_columns()
        ),
        &[&id],
    )?;
    let exported_as = rows(
        conn,
        "SELECT s.id, s.name, s.version, s.ordinal,
                (SELECT COUNT(DISTINCT imp_id) FROM (
                     SELECT i.id AS imp_id FROM imports i WHERE i.resolved_symbol_id = s.id
                     UNION
                     SELECT it.import_id AS imp_id FROM import_targets it WHERE it.resolved_symbol_id = s.id
                 )) AS users
         FROM functions f JOIN symbols s ON s.binary_id = f.binary_id
              AND s.address IN (f.address, f.address + 1)
              AND (s.address = f.address OR s.address & 1 AND NOT EXISTS
                   (SELECT 1 FROM functions e WHERE e.binary_id = s.binary_id AND e.address = s.address))
              AND s.exported = 1 AND (s.section IS NULL OR s.section = f.section)
         WHERE f.id = ?1 ORDER BY s.name",
        &[&id],
    )?;
    // A function can be called from tens of thousands of places: the page
    // gets the first few thousand, and the totals.
    const MAX_CALLS: i64 = 2000;
    let (calls_total, callers_total) = crate::db::funcs::call_totals(conn, id).map_err(db_err)?;
    let callees: Vec<Value> = crate::db::funcs::callees(conn, id, MAX_CALLS)
        .map_err(db_err)?
        .iter()
        .map(|c| {
            json!({
                "site": format!("{:x}", c.site as u64),
                "target": c.target.map(|t| format!("{:x}", t as u64)),
                "function": c.local.as_ref().map(fn_ref_json),
                "import": c.import,
                "provider": c.provider.as_ref().map(|(id, name)| json!({ "id": id, "name": name })),
                "remote": c.remote.as_ref().map(fn_ref_json),
                "tail": c.tail,
            })
        })
        .collect();
    let callers: Vec<Value> = crate::db::funcs::callers(conn, id, MAX_CALLS)
        .map_err(db_err)?
        .iter()
        .map(|c| {
            json!({
                "site": format!("{:x}", c.site as u64),
                "function": fn_ref_json(&c.function),
                "via": c.via,
                "tail": c.tail,
            })
        })
        .collect();
    // Where its address is taken (a callback, a table of functions), and
    // the addresses it takes.
    let refs_to: Vec<Value> = crate::db::funcs::refs_to(conn, id, MAX_CALLS)
        .map_err(db_err)?
        .iter()
        .map(|(g, site)| {
            json!({ "site": format!("{:x}", *site as u64), "function": g.as_ref().map(fn_ref_json) })
        })
        .collect();
    let refs_from: Vec<Value> = crate::db::funcs::refs_from(conn, id, MAX_CALLS)
        .map_err(db_err)?
        .iter()
        .map(|(g, site)| json!({ "site": format!("{:x}", *site as u64), "function": fn_ref_json(g) }))
        .collect();
    // Resolved virtual / interface / indirect-field calls and callers (`vcalls`).
    let vcalls: Vec<Value> = crate::db::funcs::vcallees(conn, id, MAX_CALLS)
        .map_err(db_err)?
        .iter()
        .map(|v| {
            json!({
                "site": format!("{:x}", v.site as u64),
                "function": fn_ref_json(&v.function),
                "via": v.via_label(),
                "tail": v.tail,
            })
        })
        .collect();
    let vcallers: Vec<Value> = crate::db::funcs::vcallers(conn, id, MAX_CALLS)
        .map_err(db_err)?
        .iter()
        .map(|v| {
            json!({
                "site": format!("{:x}", v.site as u64),
                "function": fn_ref_json(&v.function),
                "via": v.via_label(),
                "tail": v.tail,
            })
        })
        .collect();
    // The vtables it is in: which class, which slot.
    let vtables = rows(
        conn,
        "SELECT t.id AS type_id, t.name AS type, s.slot, v.object_offset
         FROM vtable_slots s JOIN vtables v ON v.id = s.vtable_id JOIN types t ON t.id = v.type_id
         WHERE s.function_id = ?1 ORDER BY t.name, v.object_offset, s.slot",
        &[&id],
    )?;
    // What people added: the function's comment, its bookmark.
    let (binary_id, address) = crate::db::notes::function_place(conn, id).map_err(|m| (404, m))?;
    let comment: Option<String> =
        crate::db::notes::comments_in(conn, binary_id, address, address.saturating_add(1))
            .map_err(|m| (500, m))?
            .into_iter()
            .find(|c| c.1 == "function")
            .map(|c| c.2);
    let bookmark = crate::db::notes::bookmark_at(conn, binary_id, Some(address))
        .map_err(|m| (500, m))?
        .map(|(id, note)| json!({ "id": id, "note": note }));
    // What it does: the APIs it calls, and what it reaches through its
    // callees.
    let tags = rows(
        conn,
        "SELECT tag, direct, apis FROM function_tags WHERE function_id = ?1 ORDER BY direct DESC, tag",
        &[&id],
    )?;
    // The known constants it uses (AES's tables, SHA-2's numbers).
    let consts = rows(
        conn,
        "SELECT algo, kind, what, address FROM function_consts WHERE function_id = ?1 ORDER BY algo, what",
        &[&id],
    )?;
    // What the project tells the decompiler about it.
    let (bin, addr) = crate::db::notes::function_place(conn, id).map_err(|m| (404, m))?;
    let prototype = crate::db::decls::prototype(conn, bin, addr).map_err(|m| (500, m))?;
    let variables: Vec<Value> = crate::db::decls::variables(conn, bin, addr)
        .map_err(|m| (500, m))?
        .into_iter()
        .map(|(v, n, t)| json!({ "var": v, "name": n, "type": t }))
        .collect();
    Ok(
        json!({ "function": f, "exported_as": exported_as, "calls": callees, "callers": callers,
               "calls_total": calls_total, "callers_total": callers_total,
               "vcalls": vcalls, "vcallers": vcallers, "vtables": vtables,
               "refs_to": refs_to, "refs_from": refs_from,
               "comment": comment, "bookmark": bookmark, "tags": tags, "consts": consts,
               "prototype": prototype, "variables": variables,
               "coverage": crate::db::coverage::function(conn, id).ok()
                   .filter(|v| v["ranges"].as_array().is_some_and(|r| !r.is_empty())),
               "reanalyzing": crate::db::pending::reanalyzing(conn, bin) }),
    )
}

/// Whether the analysis is held, what waits, and what runs.
pub(super) fn analysis_status(conn: &Connection) -> ApiResult {
    let (waiting, _) = crate::db::pending::waiting(conn).map_err(|m| (500, m))?;
    let running: Option<String> = match crate::db::pending::running() {
        Some(id) => conn
            .query_row("SELECT name FROM binaries WHERE id = ?1", [id], |r| {
                r.get(0)
            })
            .ok(),
        None => None,
    };
    Ok(json!({ "hold": crate::db::pending::held(conn), "waiting": waiting, "running": running }))
}

/// The project's declarations, and what they declare (laid out for one
/// binary with `binary=ID`).
pub(super) fn declarations(conn: &Connection, p: &Params) -> ApiResult {
    let (text, updated) = crate::db::decls::declarations(conn).map_err(|m| (500, m))?;
    let binary = p.get("binary").and_then(|b| b.parse().ok());
    let (declared, errors) =
        crate::db::decls::check_declarations(conn, binary).map_err(|m| (500, m))?;
    Ok(json!({
        "text": text,
        "updated": updated,
        "declared": declared,
        "errors": errors.iter().map(|e| json!({ "line": e.line, "message": e.message })).collect::<Vec<_>>(),
    }))
}

/// Types of one binary, or of the whole project: paged, filtered by name and
/// kind. Standard library and runtime types are left out unless `all=1` or
/// a search names them.
pub(super) fn types(conn: &Connection, id: Option<i64>, p: &Params) -> ApiResult {
    let q = p.text("q");
    let pat = like_pattern(&q);
    let kind = p.text("kind");
    let all = p.text("all") == "1" || !q.is_empty();
    let (limit, offset) = p.page();
    let order = match p.text("sort").as_str() {
        "size" => "t.size DESC, t.name",
        "members" => "t.members DESC, t.name",
        "derived" => "derived DESC, t.name",
        _ => "t.name COLLATE NOCASE, t.binary_id",
    };
    let filter = "(?1 IS NULL OR t.binary_id = ?1) AND (?2 = '' OR t.name LIKE ?3 ESCAPE '\\')
                  AND (?4 = '' OR t.kind = ?4) AND (?5 OR t.system = 0)";
    let total = count(
        conn,
        &format!("SELECT COUNT(*) FROM types t WHERE {filter}"),
        &[&id, &q, &pat, &kind, &all],
    )?;
    let hidden = count(
        conn,
        "SELECT COUNT(*) FROM types t WHERE (?1 IS NULL OR t.binary_id = ?1) AND t.system = 1",
        &[&id],
    )?;
    let list = rows(
        conn,
        &format!(
            "SELECT t.id, t.binary_id, b.name AS binary, t.kind, t.name, t.size, t.source_file, t.source_line,
                    t.sources, t.header, t.underlying, t.system, t.members, t.vtables,
                    (SELECT COUNT(DISTINCT m.type_id) FROM type_members m JOIN types d ON d.id = m.type_id
                     WHERE m.name = t.name AND m.kind IN ('base', 'virtual base') AND d.binary_id = t.binary_id)
                      AS derived
             FROM types t JOIN binaries b ON b.id = t.binary_id WHERE {filter}
             ORDER BY {order} LIMIT ?6 OFFSET ?7"
        ),
        &[&id, &q, &pat, &kind, &all, &limit, &offset],
    )?;
    Ok(
        json!({ "total": total, "offset": offset, "hidden": if all { 0 } else { hidden }, "rows": list }),
    )
}

/// The type a member's type names, without pointers, references,
/// qualifiers and array bounds: `const zoo::Animal*` is `zoo::Animal`.
pub(crate) fn base_type_name(t: &str) -> &str {
    let mut t = t.trim();
    if let Some(i) = t.find('[') {
        t = t[..i].trim_end();
    }
    loop {
        let before = t;
        for p in [
            "const ",
            "volatile ",
            "struct ",
            "class ",
            "union ",
            "enum ",
        ] {
            t = t.strip_prefix(p).unwrap_or(t);
        }
        t = t.trim_end_matches(['*', '&', ' ']);
        t = t.strip_suffix(" const").unwrap_or(t);
        if t == before {
            return t;
        }
    }
}

pub(crate) fn function_qualified_name(demangled: &str) -> &str {
    crate::decompile::qualified_name(demangled)
}

/// One type: its members in layout order, its vtables with the functions in
/// them, the classes deriving from it and the same type in other binaries.
pub(super) fn type_detail(conn: &Connection, id: i64, include_users: bool) -> ApiResult {
    let t = one(
        conn,
        "SELECT t.id, t.binary_id, b.name AS binary, b.path, t.kind, t.name, t.size, t.source_file,
                t.source_line, t.sources, t.underlying, t.header, t.system
         FROM types t JOIN binaries b ON b.id = t.binary_id WHERE t.id = ?1",
        &[&id],
    )?;
    let binary_id = t["binary_id"].as_i64().unwrap_or(0);
    let name = t["name"].as_str().unwrap_or("").to_string();
    let def = crate::db::query::load_type(conn, id).map_err(|e| (500, e))?;
    let is_jvm = t["sources"].as_str().unwrap_or("").contains("jvm");
    let mut st = conn
        .prepare_cached(
            "SELECT id FROM types WHERE binary_id = ?1 AND name = ?2 ORDER BY members DESC LIMIT 1",
        )
        .map_err(db_err)?;
    let mut st_any = conn
        .prepare_cached("SELECT id FROM types WHERE name = ?1 ORDER BY members DESC LIMIT 1")
        .map_err(db_err)?;
    let mut type_id = |n: &str| -> Option<i64> {
        if n.is_empty() {
            return None;
        }
        st.query_row(params![binary_id, n], |r| r.get(0))
            .ok()
            .or_else(|| {
                is_jvm
                    .then(|| st_any.query_row(params![n], |r| r.get(0)).ok())
                    .flatten()
            })
    };
    let members: Vec<Value> = def
        .members
        .iter()
        .map(|m| {
            use crate::types::MemberKind as K;
            let target = match m.kind {
                K::Base | K::VirtualBase => type_id(&m.name),
                K::Field | K::Static => type_id(base_type_name(&m.type_name)),
                _ => None,
            };
            let decl = (m.kind == K::Method).then(|| crate::types::method_decl(&def.name, m));
            json!({
                "kind": m.kind.name(), "name": m.name, "type": m.type_name, "offset": m.offset,
                "size": m.size, "bit_offset": m.bits.map(|b| b.0), "bit_size": m.bits.map(|b| b.1),
                "value": m.value, "flags": m.flags, "slot": m.slot, "type_id": target, "decl": decl,
            })
        })
        .collect();
    let vtables = rows(
        conn,
        "SELECT id, printf('%x', address) AS address, object_offset, slots FROM vtables
         WHERE type_id = ?1 ORDER BY object_offset, address",
        &[&id],
    )?;
    let label = crate::db::funcs::label("f");
    let mut vts = Vec::new();
    for v in vtables {
        let vid = v["id"].as_i64().unwrap_or(0);
        let slots = rows(
            conn,
            &format!(
                "SELECT s.slot, printf('%x', s.address) AS address, s.function_id,
                        {label} AS label, f.demangled
                 FROM vtable_slots s LEFT JOIN functions f ON f.id = s.function_id
                 WHERE s.vtable_id = ?1 ORDER BY s.slot"
            ),
            &[&vid],
        )?;
        let mut v = v;
        v["entries"] = Value::Array(slots);
        vts.push(v);
    }
    let derived = if is_jvm {
        rows(
            conn,
            "SELECT DISTINCT d.id, d.name, d.kind, m.kind AS how FROM type_members m JOIN types d ON d.id = m.type_id
             WHERE m.name = ?1 AND m.kind IN ('base', 'virtual base')
             ORDER BY d.name",
            &[&name],
        )?
    } else {
        rows(
            conn,
            "SELECT DISTINCT d.id, d.name, d.kind, m.kind AS how FROM type_members m JOIN types d ON d.id = m.type_id
             WHERE m.name = ?1 AND m.kind IN ('base', 'virtual base') AND d.binary_id = ?2
             ORDER BY d.name",
            &[&name, &binary_id],
        )?
    };
    let elsewhere = rows(
        conn,
        "SELECT t.id, t.binary_id, b.name AS binary, b.path, t.size, t.members, t.sources FROM types t
         JOIN binaries b ON b.id = t.binary_id
         WHERE t.name = ?1 AND t.id <> ?2 ORDER BY b.name COLLATE NOCASE",
        &[&name, &id],
    )?;
    // Functions named as its methods: `zoo::Dog::speak`, .NET `DemoApp.Calculator::SumTo`,
    // or JVM `Resource.getBytes` in this class's binary.
    let functions: Vec<Value> = if is_jvm {
        let simple = name.rsplit('.').next().unwrap_or(&name);
        let jprefix = format!("{simple}.");
        rows(
            conn,
            &format!(
                "SELECT f.id, printf('%x', f.address) AS address, f.size, {label} AS label, f.demangled
                 FROM functions f WHERE f.binary_id = ?1 ORDER BY f.address"
            ),
            &[&binary_id],
        )?
        .into_iter()
        .filter_map(|mut f| {
            let raw = f["label"].as_str()?;
            let method = raw.strip_prefix(&jprefix)?.to_string();
            f["method"] = json!(method);
            Some(f)
        })
        .take(500)
        .collect()
    } else {
        let prefix = format!("{name}::");
        let cached = session(conn, binary_id).and_then(|s| {
            let (tx, rx) = std::sync::mpsc::channel();
            s.send(Job::TypeMethods { name: name.clone(), reply: tx }).ok()?;
            rx.recv().ok()
        });
        let raw_rows = match cached {
            Some(Ok(r)) => r,
            _ => rows(
                conn,
                &format!(
                    "SELECT f.id, printf('%x', f.address) AS address, f.size, {label} AS label, f.demangled
                     FROM functions f WHERE f.binary_id = ?1 AND instr(COALESCE(f.demangled, f.name), ?2) > 0
                     ORDER BY f.address"
                ),
                &[&binary_id, &prefix],
            )?,
        };
        raw_rows
            .into_iter()
            .filter_map(|mut f| {
                let raw = f["demangled"].as_str().or_else(|| f["label"].as_str())?;
                let method = function_qualified_name(raw).strip_prefix(&prefix)?;
                // `legs`vtordisp{-4,0}'`, a thunk, is for `legs`.
                let method = match method.find('`') {
                    Some(i) if i > 0 => &method[..i],
                    _ => method,
                }
                .to_string();
                if method.contains("::") {
                    return None;
                }
                f["method"] = json!(method);
                Some(f)
            })
            .take(500)
            .collect()
    };
    // As C++, with the functions in the vtable slots named.
    let slot_names: std::collections::HashMap<u64, String> = vts
        .iter()
        .flat_map(|v| v["entries"].as_array().cloned().unwrap_or_default())
        .filter_map(|e| {
            let a = u64::from_str_radix(e["address"].as_str()?, 16).ok()?;
            let n = e["demangled"].as_str().or(e["label"].as_str())?.to_string();
            Some((a, n))
        })
        .collect();
    // Where it is used (`KIRE_TYPE_USERS_OFF`: not looked for; `?users=0`:
    // deferred to `/api/type/{id}/users` so the type page renders immediately).
    let used_by = if !include_users || crate::switches::on("KIRE_TYPE_USERS_OFF") {
        Value::Null
    } else {
        crate::db::decls::type_users(conn, binary_id, id).unwrap_or(Value::Null)
    };
    let mut text = String::new();
    if is_jvm {
        crate::types::render_java(&def, &mut text);
    } else {
        crate::types::cpp::render(
            &def,
            &|n| crate::db::query::type_exists(conn, binary_id, n),
            &|a| slot_names.get(&a).cloned(),
            &mut text,
        );
    }
    Ok(
        json!({ "type": t, "members": members, "vtables": vts, "derived": derived,
               "elsewhere": elsewhere, "functions": functions, "used_by": used_by, "text": text }),
    )
}

/// Where a type is used (`GET /api/type/{id}/users`): deferred from
/// `GET /api/type/{id}?users=0` so clicking a type on huge databases renders
/// the layout, methods, and vtables immediately.
pub(super) fn type_detail_users(conn: &Connection, id: i64) -> ApiResult {
    let binary_id: i64 = conn
        .query_row("SELECT binary_id FROM types WHERE id = ?1", [id], |r| r.get(0))
        .map_err(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => (404, "no such type".to_string()),
            e => db_err(e),
        })?;
    if crate::switches::on("KIRE_TYPE_USERS_OFF") {
        return Ok(Value::Null);
    }
    crate::db::decls::type_users(conn, binary_id, id).map_err(|m| (500, m))
}

/// Resolve one or more 32-bit API hashes (`?hash=0xec0e4e8e,...`), or scan a
/// binary (`?binary=ID`) or function (`?function=ID`) for hashed imports
/// (ROR13, Metasploit `ror13_add_dll`, ROR7, CRC-32, DJB2, FNV-1a, FNV-1, SDBM).
pub(super) fn hashdb_api(conn: &Connection, p: &Params) -> ApiResult {
    let algo_str = p.text("algo");
    let algo = if algo_str.is_empty() {
        None
    } else {
        Some(crate::hashdb::HashAlgo::parse(&algo_str).ok_or_else(|| {
            (
                400,
                format!(
                    "unknown hash algorithm '{algo_str}' (expected: ror13, ror13_add_dll, ror7, crc32, djb2, djb2_xor, fnv1a_32, fnv1_32, sdbm)"
                ),
            )
        })?)
    };

    let hash_param = p.text("hash");
    if !hash_param.is_empty() {
        let mut results = Vec::new();
        for tok in hash_param.split([',', ' ', '\n']).filter(|s| !s.is_empty()) {
            let val = crate::hashdb::parse_hash(tok)
                .ok_or_else(|| (400, format!("invalid 32-bit hash '{tok}'")))?;
            let matches: Vec<Value> = crate::hashdb::lookup(val, algo)
                .into_iter()
                .map(|m| {
                    json!({
                        "algo": m.algo.name(),
                        "dll": m.dll,
                        "name": m.name,
                        "display": m.display_name(),
                    })
                })
                .collect();
            results.push(json!({
                "hash": format!("{val:#010x}"),
                "matches": matches,
            }));
        }
        return Ok(json!({ "results": results }));
    }

    let fn_param = p.text("function");
    let bin_param = p.text("binary");
    if fn_param.is_empty() && bin_param.is_empty() {
        return Err((400, "give hash, binary, or function".into()));
    }

    let (binary_id, target_fn_id) = if !fn_param.is_empty() {
        let fid = fn_id(conn, &fn_param)?;
        let bid: i64 = conn
            .query_row("SELECT binary_id FROM functions WHERE id = ?1", [fid], |r| {
                r.get(0)
            })
            .map_err(|_| (404, "no such function".into()))?;
        (bid, Some(fid))
    } else {
        (parse_id(&bin_param)?, None)
    };

    let (path, sha): (String, String) = conn
        .query_row(
            "SELECT path, sha256 FROM binaries WHERE id = ?1",
            [binary_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|_| (404, "no such binary".into()))?;

    let mut st = conn
        .prepare("SELECT id, address, size, COALESCE(name, '') FROM functions WHERE binary_id = ?1 ORDER BY address")
        .map_err(db_err)?;
    let frows: Vec<(i64, u64, u64, String)> = st
        .query_map([binary_id], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)? as u64,
                r.get::<_, i64>(2)? as u64,
                r.get::<_, String>(3)?,
            ))
        })
        .map_err(db_err)?
        .collect::<Result<_, _>>()
        .map_err(db_err)?;

    let spans: Vec<(u64, u64)> = frows.iter().map(|&(_, a, s, _)| (a, s)).collect();
    let only_func = target_fn_id.and_then(|fid| frows.iter().position(|r| r.0 == fid));
    let hits = crate::db::funcs::with_binary(&path, &sha, |obj, _, _| {
        Ok(crate::hashdb::scan_binary(obj, &spans, algo, only_func))
    })
    .map_err(|m| (400, m))?;

    let items: Vec<Value> = hits
        .into_iter()
        .map(|h| {
            let (fid, fname) = h
                .func
                .and_then(|i| frows.get(i))
                .map(|r| (Some(r.0), (!r.3.is_empty()).then_some(r.3.as_str())))
                .unwrap_or((None, None));
            json!({
                "address": format!("{:#x}", h.address),
                "hash": format!("{:#010x}", h.hash),
                "algo": h.algo.name(),
                "dll": h.dll,
                "name": h.name,
                "in_code": h.in_code,
                "function_id": fid,
                "function": fname,
            })
        })
        .collect();
    Ok(json!({ "binary_id": binary_id, "hits": items }))
}

/// Decompile a whole `.NET` type (class/struct/interface/enum/record) to C#.
pub(super) fn type_decompile(conn: &Connection, id: i64) -> ApiResult {
    let row = one(
        conn,
        "SELECT t.name, b.path, b.sha256 FROM types t JOIN binaries b ON b.id = t.binary_id WHERE t.id = ?1",
        &[&id],
    )?;
    let name = row["name"].as_str().unwrap_or("");
    let path = row["path"].as_str().unwrap_or("");
    let sha = row["sha256"].as_str().unwrap_or("");
    let text = crate::db::funcs::with_binary(path, sha, |obj, full, _| {
        if let Some(cf) = obj.jvm() {
            let siblings = load_jvm_pool(conn, path, obj);
            let pool: std::collections::HashMap<String, &crate::jvm::ClassFile> = siblings
                .iter()
                .map(|c| (c.this_class.clone(), c))
                .collect();
            let pool_opt = (!pool.is_empty()).then_some(&pool);
            return Ok(crate::jvm::decompile::decompile_class_with_pool(cf, pool_opt));
        }
        if let Some(dex) = obj.dex() {
            let cls = dex
                .class_by_name(name)
                .ok_or_else(|| format!("class {name} not found in DEX metadata"))?;
            let rt = crate::dex::arsc::ResourceTable::load_sibling_for_dex(full)
                .or_else(|| crate::dex::arsc::ResourceTable::load_sibling_for_dex(path));
            let user_names: std::collections::HashMap<u64, String> = conn
                .prepare("SELECT address, name FROM user_names WHERE binary_sha256 = ?1")
                .and_then(|mut st| {
                    st.query_map([sha], |r| {
                        Ok((r.get::<_, i64>(0)? as u64, r.get::<_, String>(1)?))
                    })?
                    .collect::<Result<_, _>>()
                })
                .unwrap_or_default();
            return Ok(crate::dex::decompile::decompile_class_with_opts(
                dex,
                cls,
                crate::dex::decompile::DecompileOpts {
                    resources: rt.as_ref(),
                    user_names: (!user_names.is_empty()).then_some(&user_names),
                },
            ));
        }
        let asm = obj
            .dotnet()
            .ok_or_else(|| "not a .NET assembly, JVM class, or DEX file".to_string())?;
        let td = asm
            .type_defs
            .iter()
            .find(|td| asm.full_type_name(td.token) == name)
            .ok_or_else(|| format!("type {name} not found in .NET metadata"))?;
        Ok(crate::dotnet::decompile::decompile_type(obj, asm, td))
    })
    .map_err(|m| (400, m))?;
    Ok(json!({ "name": name, "text": text }))
}

/// The function's code, disassembled from the binary on disk, with the
/// call targets that are functions of the same binary.
struct DisasmFuncRow {
    path: String,
    sha: String,
    section: String,
    address: i64,
    size: i64,
    binary_id: i64,
    debug_file: Option<String>,
}

struct DisasmSpan<'a> {
    binary_id: i64,
    path: &'a str,
    sha: &'a str,
    debug_file: Option<&'a str>,
    section: &'a str,
    address: u64,
    size: u64,
}

pub(super) fn disasm(conn: &Connection, id: i64, p: &Params) -> ApiResult {
    let row = conn
        .query_row(
            "SELECT b.path, b.sha256, f.section, f.address, f.size, f.binary_id, b.debug_file
             FROM functions f JOIN binaries b ON b.id = f.binary_id WHERE f.id = ?1",
            [id],
            |r| {
                Ok(DisasmFuncRow {
                    path: r.get(0)?,
                    sha: r.get(1)?,
                    section: r.get(2)?,
                    address: r.get(3)?,
                    size: r.get(4)?,
                    binary_id: r.get(5)?,
                    debug_file: r.get(6)?,
                })
            },
        )
        .map_err(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => (404, "no such function".to_string()),
            e => db_err(e),
        })?;
    // A part of it (`start`, `stop`: hexadecimal), or past its first 64 KB.
    let (address, size) = range_in(p, row.address as u64, row.size as u64)?;
    disasm_at(
        conn,
        &DisasmSpan {
            binary_id: row.binary_id,
            path: &row.path,
            sha: &row.sha,
            debug_file: row.debug_file.as_deref(),
            section: &row.section,
            address,
            size,
        },
        p,
    )
}

/// `start` and `stop` (hexadecimal) where given, else `address` and
/// `size`: as (address, size).
fn range_in(p: &Params, address: u64, size: u64) -> Result<(u64, u64), (u16, String)> {
    let hex = |k: &str| -> Result<Option<u64>, (u16, String)> {
        let t = p.text(k);
        let t = t.trim();
        if t.is_empty() {
            return Ok(None);
        }
        u64::from_str_radix(t.trim_start_matches("0x").trim_start_matches("0X"), 16)
            .map(Some)
            .map_err(|_| (400, format!("{k}: '{t}' is not a hexadecimal address")))
    };
    let start = hex("start")?.unwrap_or(address);
    let stop = hex("stop")?.unwrap_or(if start >= address && start < address + size.max(1) {
        address + size.max(1)
    } else {
        start + 0x100
    });
    if stop <= start {
        return Err((400, format!("stop {stop:#x} is not after start {start:#x}")));
    }
    Ok((start, stop - start))
}

/// A binary's disassembly from `start` to `stop` (hexadecimal), in
/// whichever of its code sections holds `start`, across functions.
pub(super) fn disasm_range(conn: &Connection, binary_id: i64, p: &Params) -> ApiResult {
    let (path, sha, debug_file): (String, String, Option<String>) = conn
        .query_row(
            "SELECT path, sha256, debug_file FROM binaries WHERE id = ?1",
            [binary_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .map_err(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => (404, "no such binary".to_string()),
            e => db_err(e),
        })?;
    if p.text("start").trim().is_empty() {
        return Err((400, "give start (hexadecimal)".into()));
    }
    let (start, size) = range_in(p, 0, 0)?;
    let secs: Vec<(String, i64, i64, String)> = {
        let mut st = conn
            .prepare_cached("SELECT name, vma, size, flags FROM sections WHERE binary_id = ?1")
            .map_err(db_err)?;
        st.query_map([binary_id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })
        .map_err(db_err)?
        .collect::<Result<_, _>>()
        .map_err(db_err)?
    };
    let Some((section, vma, len, flags)) = secs
        .iter()
        .find(|s| start >= s.1 as u64 && start < (s.1 + s.2) as u64)
    else {
        return Err((404, format!("{start:#x} is in no section of the binary")));
    };
    if !flags.contains("CODE") {
        return Err((
            400,
            format!("{start:#x} is in {section}, which isn't code (read_data shows it)"),
        ));
    }
    // (Not past the section's end.)
    let size = size.min((*vma + *len) as u64 - start);
    disasm_at(
        conn,
        &DisasmSpan {
            binary_id,
            path: &path,
            sha: &sha,
            debug_file: debug_file.as_deref(),
            section,
            address: start,
            size,
        },
        p,
    )
}

/// The functions in a binary's section: address, label, section, and
/// whether people named it (`funcs::symbol_map`'s).
pub(super) type SectionNames = Vec<(u64, String, String, bool)>;

/// `SectionNames` read from the project.
pub(super) fn section_names(
    conn: &Connection,
    binary_id: i64,
    section: &str,
) -> Result<SectionNames, (u16, String)> {
    let mut st = conn
        .prepare_cached(&format!(
            "SELECT f.address, {}, f.section, {} IS NOT NULL FROM functions f WHERE f.binary_id = ?1 AND f.section = ?2",
            crate::db::funcs::label("f"),
            crate::db::notes::user_name_sql("f")
        ))
        .map_err(db_err)?;
    st.query_map(rusqlite::params![binary_id, section], |r| {
        Ok((r.get::<_, i64>(0)? as u64, r.get(1)?, r.get(2)?, r.get(3)?))
    })
    .map_err(db_err)?
    .collect::<Result<_, _>>()
    .map_err(db_err)
}

/// The disassembly of `size` bytes from `address` in a binary's `section`.
fn disasm_at(conn: &Connection, span: &DisasmSpan, p: &Params) -> ApiResult {
    let DisasmSpan {
        binary_id,
        path,
        sha,
        debug_file,
        section,
        address,
        size,
    } = *span;
    let intel = p.text("syntax") != "att";
    let ranges = crate::db::code::data_ranges(conn, sha).map_err(|m| (500, m))?;
    // (By the binary's kept decompiler, `session`, where there is one: what
    // the section's disassembly needs of the whole binary kept with it.)
    let kept = session(conn, binary_id).and_then(|s| {
        let (tx, rx) = std::sync::mpsc::channel();
        s.send(Job::Disasm {
            section: section.to_string(),
            address,
            size,
            intel,
            debug_file: debug_file.map(String::from),
            data: ranges.clone(),
            reply: tx,
        })
        .ok()?;
        rx.recv().ok()
    });
    let listing = match kept {
        Some(l) => l.map_err(|msg| (409, msg))?,
        None => crate::db::funcs::disassemble(
            path,
            sha,
            &crate::db::funcs::DisasmOpts {
                section,
                address,
                size,
                intel,
                functions: &section_names(conn, binary_id, section)?,
                debug_file,
                source_dirs: SOURCE_DIRS.get().map(Vec::as_slice).unwrap_or(&[]),
                data: &ranges,
            },
        )
        .map_err(|msg| (409, msg))?,
    };
    // Where to go on from when it was cut short: the end of the last
    // instruction shown.
    let next = listing
        .truncated
        .then(|| crate::db::funcs::listing_end(&listing.text))
        .flatten()
        .filter(|&n| n > address && n < address.saturating_add(size));
    // Addresses shown as `ADDR <name>` that are functions of this binary
    // in the section: each looked up (the last of any at one address), not
    // all the section's read (Spotify's libcef.dll: 782,679 for each
    // function shown; since change 460; with KIRE_SETUP_EACH_REQUEST, all
    // read as before).
    let all_by_addr: Option<std::collections::HashMap<u64, i64>> = if crate::switches::on("KIRE_SETUP_EACH_REQUEST") {
        let mut st = conn
            .prepare_cached(
                "SELECT address, id FROM functions WHERE binary_id = ?1 AND section = ?2",
            )
            .map_err(db_err)?;
        Some(
            st.query_map(rusqlite::params![binary_id, section], |r| {
                Ok((r.get::<_, i64>(0)? as u64, r.get(1)?))
            })
            .map_err(db_err)?
            .collect::<Result<_, _>>()
            .map_err(db_err)?,
        )
    } else {
        None
    };
    let mut one = conn
        .prepare_cached(
            "SELECT id FROM functions WHERE binary_id = ?1 AND address = ?2 AND section = ?3 ORDER BY id DESC LIMIT 1",
        )
        .map_err(db_err)?;
    let mut function_at = |a: u64| -> Option<i64> {
        match &all_by_addr {
            Some(m) => m.get(&a).copied(),
            None => one
                .query_row(rusqlite::params![binary_id, a as i64, section], |r| r.get(0))
                .optional()
                .ok()
                .flatten(),
        }
    };
    // And those in the binary's data: links to the data view.
    let data_secs = data_sections(conn, binary_id)?;
    let in_data = |a: u64| data_secs.iter().any(|&(v, n)| a >= v && a < v + n);
    let mut links = Map::new();
    let mut data = Map::new();
    for line in listing.text.lines() {
        for (i, _) in line.match_indices(" <") {
            let start = line[..i]
                .rfind(|c: char| !c.is_ascii_hexdigit())
                .map(|j| j + 1)
                .unwrap_or(0);
            if let Ok(a) = u64::from_str_radix(&line[start..i], 16) {
                if let Some(fid) = function_at(a) {
                    links.insert(format!("{a:x}"), json!(fid));
                } else if in_data(a) {
                    data.insert(format!("{a:x}"), json!(true));
                }
            }
        }
    }
    let map: Vec<Value> = listing
        .map
        .iter()
        .map(|&(a, f, l)| json!([format!("{a:x}"), f, l]))
        .collect();
    let sources: Vec<Value> = listing
        .sources
        .iter()
        .map(|s| json!({ "file": s.file, "found": s.found, "first": s.first, "lines": s.lines }))
        .collect();
    // Comments on its instructions.
    let comments: Vec<Value> = crate::db::notes::comments_in(
        conn,
        binary_id,
        address,
        address.saturating_add(size.max(1)),
    )
    .map_err(|m| (500, m))?
    .into_iter()
    .filter(|c| c.1 == "line")
    .map(|c| json!([format!("{:x}", c.0), c.2]))
    .collect();
    let v = json!({ "text": listing.text, "truncated": listing.truncated, "links": links,
           "data": data, "binary_id": binary_id, "section": section,
           "start": format!("{address:x}"), "stop": format!("{:x}", address.saturating_add(size)),
           "next": next.map(|n| format!("{n:x}")),
           "syntax": if intel { "intel" } else { "att" }, "map": map, "sources": sources,
           "comments": comments });
    Ok(v)
}

/// Every function of a binary searched for a pattern (`q`, as `grep`
/// takes it): in its disassembly (`code=disasm`, the default: the whole
/// binary at once), or its decompiled code (`code=c`: function by
/// function, the code the project keeps where it is current, for at most
/// `seconds`, default 20; `next` goes on from where it stopped). The
/// functions with lines that match, each with them (and `context` lines
/// around, default 0), at most `limit` functions (default 50).
pub(super) fn search_code(conn: &Connection, binary_id: i64, p: &Params, writable: bool) -> ApiResult {
    let q = p.text("q");
    let pat = crate::db::grep::Pattern::new(&q)
        .ok_or_else(|| (400, "give q: what to look for".to_string()))?;
    let context = p.int("context", 0).clamp(0, 20) as usize;
    let limit = p.int("limit", 50).clamp(1, 500) as usize;
    let code = if p.text("code") == "c" { "c" } else { "disasm" };
    // (Functions the decompiler failed on, code it couldn't keep, a stop
    // before the end: said in the answer. Change 470.)
    let mut failed: Vec<(u64, String)> = Vec::new();
    let mut not_kept = 0usize;
    let mut stopped: Option<(usize, usize)> = None;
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
    // The binary's functions by address: (address, size, id, name), the
    // name with its demangled form when that differs.
    let funcs: Vec<(u64, u64, i64, String)> = {
        let mut st = conn
            .prepare_cached(&format!(
                "SELECT f.address, f.size, f.id,
                        CASE WHEN f.demangled IS NOT NULL AND f.demangled <> {l} THEN {l} || ' (' || f.demangled || ')' ELSE {l} END
                 FROM functions f WHERE f.binary_id = ?1 ORDER BY f.address",
                l = crate::db::funcs::label("f")
            ))
            .map_err(db_err)?;
        st.query_map([binary_id], |r| {
            Ok((
                r.get::<_, i64>(0)? as u64,
                r.get::<_, i64>(1)? as u64,
                r.get(2)?,
                r.get(3)?,
            ))
        })
        .map_err(db_err)?
        .collect::<Result<_, _>>()
        .map_err(db_err)?
    };
    let mut found: Vec<Value> = Vec::new();
    let mut hits = 0usize;
    let mut more = 0usize;
    let mut add = |f: &(u64, u64, i64, String), text: String, n: usize| {
        hits += n;
        if found.len() < limit {
            found.push(
                json!({ "function_id": f.2, "name": f.3, "address": format!("{:x}", f.0),
                               "matches": n, "lines": text }),
            );
        } else {
            more += 1;
        }
    };
    let mut next: Option<usize> = None;
    let searched = if code == "disasm" {
        let names: Vec<(u64, String, String, bool)> = {
            let mut st = conn
                .prepare_cached(&format!(
                    "SELECT f.address, {}, f.section, {} IS NOT NULL FROM functions f WHERE f.binary_id = ?1",
                    crate::db::funcs::label("f"),
                    crate::db::notes::user_name_sql("f")
                ))
                .map_err(db_err)?;
            st.query_map([binary_id], |r| {
                Ok((r.get::<_, i64>(0)? as u64, r.get(1)?, r.get(2)?, r.get(3)?))
            })
            .map_err(db_err)?
            .collect::<Result<_, _>>()
            .map_err(db_err)?
        };
        let intel = p.text("syntax") != "att";
        let text =
            crate::db::funcs::disassemble_code(&path, &sha, intel, &names).map_err(|m| (409, m))?;
        // The instruction lines, each with the function it is in.
        let addr_of = |l: &str| -> Option<u64> {
            let (a, _) = l.split_once(":\t")?;
            u64::from_str_radix(a.trim(), 16).ok()
        };
        let in_fn = |a: u64| -> Option<usize> {
            let i = funcs.partition_point(|f| f.0 <= a).checked_sub(1)?;
            (a < funcs[i].0 + funcs[i].1.max(1)).then_some(i)
        };
        let mut cur: Option<usize> = None;
        let mut body = String::new();
        let mut flush = |cur: Option<usize>, body: &mut String| {
            if let Some(i) = cur {
                let (t, n) = crate::db::grep::filter(body, &pat, context, false);
                if n > 0 {
                    add(&funcs[i], t, n);
                }
            }
            body.clear();
        };
        for line in text.lines() {
            let Some(a) = addr_of(line) else { continue };
            let f = in_fn(a);
            if f != cur {
                flush(cur, &mut body);
                cur = f;
            }
            if cur.is_some() {
                body.push_str(line);
                body.push('\n');
            }
        }
        flush(cur, &mut body);
        funcs.len()
    } else {
        let from = p.int("offset", 0).max(0) as usize;
        // To the end, unless a time is given.
        let t0 = std::time::Instant::now();
        let deadline = (!p.text("seconds").is_empty())
            .then(|| t0 + std::time::Duration::from_secs(p.int("seconds", 20).max(1) as u64));
        // The kept code where it is current; the rest decompiled in runs
        // (what the decompiler needs read once a run), and kept.
        let keep = writable
            && !crate::db::pending::reanalyzing(conn, binary_id)
            && conn.path().is_some_and(|p| !p.is_empty());
        // Which are kept, and which of those may match: one query (only
        // their code is read).
        let (kept, maybe) = pat
            .likes()
            .and_then(|l| crate::db::store::kept_matching(conn, binary_id, "decompile", &l))
            .unwrap_or_default();
        // The kept code first (only what may match is read); the rest
        // decompiled in one run (what the decompiler needs read once),
        // kept, then all in order of address.
        let mut texts: Vec<(usize, String, usize)> = Vec::new();
        let mut missing: Vec<usize> = Vec::new();
        for (i, f) in funcs.iter().enumerate().skip(from) {
            if kept.contains(&f.2) && !maybe.contains(&f.2) {
                continue;
            }
            match crate::db::store::cached(conn, f.2, "decompile")
                .and_then(|b| serde_json::from_str::<Value>(&b).ok())
            {
                Some(v) => {
                    let (t, n) =
                        crate::db::grep::filter(v["text"].as_str().unwrap_or(""), &pat, context, true);
                    if n > 0 {
                        texts.push((i, t, n));
                    }
                }
                None => missing.push(i),
            }
        }
        if !missing.is_empty() {
            let items: Vec<(i64, u64, u64)> = missing
                .iter()
                .map(|&i| (funcs[i].2, funcs[i].0, funcs[i].1))
                .collect();
            let index: std::collections::HashMap<i64, usize> =
                missing.iter().map(|&i| (funcs[i].2, i)).collect();
            // Each kept as it is done (a long search's work isn't lost).
            // (One not written, the project held by a reader longer than
            // the wait, while the kept decompiler goes on reading it:
            // written again once the decompiling is done; it had been
            // left not kept, now and then, under load. Change 468.)
            let mut unwritten: Vec<(i64, String)> = Vec::new();
            let done = decompile_each(conn, binary_id, &items, deadline, |id, r| {
                if let Err((_, m)) = &r {
                    // (On the server's log too: a search the client gave
                    // up on answers nobody.)
                    eprintln!("search_code: {:#x} not decompiled: {m}", funcs[index[&id]].0);
                    failed.push((funcs[index[&id]].0, m.clone()));
                }
                if let Ok(v) = r {
                    let (t, n) =
                        crate::db::grep::filter(v["text"].as_str().unwrap_or(""), &pat, context, true);
                    if n > 0 {
                        texts.push((index[&id], t, n));
                    }
                    if keep && let Some(path) = conn.path() {
                        let body = v.to_string();
                        if !crate::db::store::keep(Path::new(path), id, "decompile", &body) {
                            unwritten.push((id, body));
                        }
                    }
                }
            })?;
            if let Some(path) = conn.path() {
                for (id, body) in unwritten {
                    if !crate::db::store::keep(Path::new(path), id, "decompile", &body) {
                        eprintln!("search_code: function {id}'s code not kept (the project busy or not writable)");
                        not_kept += 1;
                    }
                }
            }
            // Stopped for time: on from the first not decompiled (what
            // comes after it is searched again then). (Without a time: the
            // decompiler stopped before the end, said so.)
            if done < missing.len() {
                next = Some(missing[done]);
                if deadline.is_none() {
                    eprintln!("search_code: the decompiler stopped after {done} of {} functions", missing.len());
                    stopped = Some((done, missing.len()));
                }
            }
        }
        let end = next.unwrap_or(funcs.len());
        texts.retain(|x| x.0 < end);
        texts.sort_by_key(|x| x.0);
        for (i, t, n) in texts {
            add(&funcs[i], t, n);
        }
        end - from.min(end)
    };
    Ok(
        json!({ "q": q, "code": code, "functions": funcs.len(), "searched": searched,
               "not_decompiled": failed.iter().take(20).map(|(a, m)| json!({ "address": format!("{a:#x}"), "error": m })).collect::<Vec<_>>(),
               "not_decompiled_count": failed.len(), "not_kept": not_kept,
               "stopped": stopped.map(|(d, n)| json!({ "done": d, "of": n })),
               "next": next, "matches": hits, "found": found, "more_functions": more }),
    )
}

/// With `grep` (a pattern: `fld|fstp`, `call*parse`), only the lines of
/// `text` that match it and `context` lines around each (default 2;
/// `matches`: how many matched). `numbered`: lines start with their
/// number, as for decompiled code, which has no addresses.
pub(super) fn grep_text(v: &mut Value, p: &Params, numbered: bool) -> Result<(), (u16, String)> {
    let pattern = p.text("grep");
    if pattern.trim().is_empty() {
        return Ok(());
    }
    let pat = crate::db::grep::Pattern::new(&pattern)
        .ok_or_else(|| (400, format!("grep: nothing to look for in '{pattern}'")))?;
    let context = p.int("context", 2).clamp(0, 50) as usize;
    let (text, n) = crate::db::grep::filter(v["text"].as_str().unwrap_or(""), &pat, context, numbered);
    v["text"] = json!(text);
    v["matches"] = json!(n);
    v["grep"] = json!(pattern);
    Ok(())
}
