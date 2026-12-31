//! Write/mutation HTTP endpoints and project-editing operations.

use rusqlite::Connection;
use serde_json::{Value, json};
use tiny_http::{Method, Request};

use super::browse::analysis_status;
use super::decompile::{
    binary_names, decompile, dependency_resources, kept_code, struct_from_usage,
};
use super::{ApiResult, Params, State, db_err, fn_id, parse_id, parse_query, url_decode};

// ---------------------------------------------------------------------------
// Changes
// ---------------------------------------------------------------------------

/// JSON request bodies up to this size.
const MAX_JSON: u64 = 1 << 20;
/// Uploaded binaries up to this size.
const MAX_UPLOAD: u64 = 4 << 30;

fn content_type(req: &Request) -> String {
    req.headers()
        .iter()
        .find(|h| h.field.equiv("Content-Type"))
        .map(|h| h.value.as_str().to_ascii_lowercase())
        .unwrap_or_default()
}

/// A JSON request body.
pub(super) fn json_body(req: &mut Request) -> ApiResult {
    if !content_type(req).starts_with("application/json") {
        return Err((415, "send a JSON body (application/json)".into()));
    }
    let mut raw = Vec::new();
    {
        use std::io::Read as _;
        req.as_reader()
            .take(MAX_JSON + 1)
            .read_to_end(&mut raw)
            .map_err(|e| (400, format!("can't read the request: {e}")))?;
    }
    if raw.len() as u64 > MAX_JSON {
        return Err((413, "the request is too large".into()));
    }
    if raw.iter().all(u8::is_ascii_whitespace) {
        return Ok(json!({}));
    }
    serde_json::from_slice(&raw).map_err(|e| (400, format!("bad JSON: {e}")))
}

/// POST, PUT and DELETE under /api/.
pub(super) fn write_request(req: &mut Request, state: &State) -> ApiResult {
    // Compiling changes nothing here: allowed read-only too, on this
    // machine.
    if req.url() == "/api/compile" && *req.method() == Method::Post {
        if state.read_only && !state.loopback {
            return Err((403, "compiling needs a server that isn't read-only".into()));
        }
        let body = json_body(req)?;
        return crate::db::compile::compile(&body);
    }
    if state.read_only {
        return Err((403, "the project is served read-only (--read-only)".into()));
    }
    if req.url() == "/api/compile/servers" && *req.method() == Method::Post {
        let body = json_body(req)?;
        return crate::db::compile::add_server(&body);
    }
    if let Some(name) = req.url().strip_prefix("/api/compile/servers/")
        && *req.method() == Method::Delete
    {
        let name = url_decode(name);
        return crate::db::compile::remove_server(&name);
    }
    if req.url() == "/api/compile/add" && *req.method() == Method::Post {
        let body = json_body(req)?;
        return add_compiled(state, &body);
    }
    let url = req.url().to_string();
    let (path, query) = url.split_once('?').unwrap_or((&url, ""));
    let params = parse_query(query);
    let p = Params(&params);
    let parts: Vec<String> = path[5..]
        .trim_end_matches('/')
        .split('/')
        .map(str::to_string)
        .collect();
    let parts: Vec<&str> = parts.iter().map(String::as_str).collect();
    let method = req.method().clone();
    let ctype = content_type(req);
    // Uploads: the file itself.
    if method == Method::Post && parts == ["upload"] {
        if !ctype.starts_with("application/octet-stream") {
            return Err((415, "send the file as application/octet-stream".into()));
        }
        return upload(req, state, &p);
    }
    // Everything else: JSON. (A form on another site can't send that
    // without the browser asking this server first.)
    if !ctype.starts_with("application/json") {
        return Err((415, "send a JSON body (application/json)".into()));
    }
    let mut raw = Vec::new();
    {
        use std::io::Read as _;
        req.as_reader()
            .take(MAX_JSON + 1)
            .read_to_end(&mut raw)
            .map_err(|e| (400, format!("can't read the request: {e}")))?;
    }
    if raw.len() as u64 > MAX_JSON {
        return Err((413, "the request is too large".into()));
    }
    let body: Value = if raw.iter().all(u8::is_ascii_whitespace) {
        json!({})
    } else {
        serde_json::from_slice(&raw).map_err(|e| (400, format!("bad JSON: {e}")))?
    };
    // (Projects: switched for the whole server, made in the projects
    // folder; binaries added to a new one. Change 624.)
    if method == Method::Post && parts == ["projects", "open"] {
        return crate::db::projects::open(&text_field(&body, "name")).map_err(|m| (400, m));
    }
    if method == Method::Post && parts == ["projects", "new"] {
        return crate::db::projects::create(&text_field(&body, "name")).map_err(|m| (400, m));
    }
    let mut made = None;
    if method == Method::Post && parts == ["binaries"] && !text_field(&body, "new_project").trim().is_empty() {
        made = Some(crate::db::projects::create(&text_field(&body, "new_project")).map_err(|m| (400, m))?);
    }
    let project = state.project();
    if method == Method::Post && (parts == ["decompile_all"] || (parts.len() == 3 && parts[0] == "binary" && parts[2] == "decompile_all")) {
        let conn = crate::db::open(&project, false).map_err(|m| (500, m))?;
        let ids: Vec<i64> = if parts.len() == 3 {
            vec![parse_id(parts[1])?]
        } else {
            crate::db::query::select_many(&conn, &[])
                .map_err(|m| (500, m))?
                .into_iter()
                .map(|r| r.id)
                .collect()
        };
        return start_decompile_all(project, &conn, ids).map_err(|m| (400, m));
    }
    let mut conn = crate::db::open(&project, false).map_err(|m| (500, m))?;
    let mut v = change(&mut conn, &method, &parts, &body)?;
    if let Some(m) = made {
        v["project"] = m;
    }
    // The analysis runs again for what changed, in the background (unless
    // it is held).
    let (waiting, _) = crate::db::pending::waiting(&conn).map_err(|m| (500, m))?;
    if waiting > 0 && !crate::db::pending::held(&conn) {
        crate::db::pending::run_later(project.clone());
        v["reanalyzing"] = json!(true);
    }
    Ok(v)
}

fn text_field(body: &Value, k: &str) -> String {
    body[k].as_str().unwrap_or("").to_string()
}

fn hex_field(body: &Value, k: &str) -> Result<Option<u64>, (u16, String)> {
    match &body[k] {
        Value::Null => Ok(None),
        Value::Number(n) => n
            .as_u64()
            .map(Some)
            .ok_or_else(|| (400, format!("bad {k}"))),
        Value::String(t) => {
            let t = t.trim();
            u64::from_str_radix(t.strip_prefix("0x").unwrap_or(t), 16)
                .map(Some)
                .map_err(|_| (400, format!("bad {k}: {t:?} (hexadecimal)")))
        }
        _ => Err((400, format!("bad {k}"))),
    }
}

/// Start `store::fill_decompiled` in a background thread so the Web UI and MCP
/// stay responsive while live progress updates stream through `jobs::progress`.
pub(crate) fn start_decompile_all(
    project: std::path::PathBuf,
    conn: &Connection,
    ids: Vec<i64>,
) -> Result<Value, String> {
    if ids.is_empty() {
        return Err("no binaries in the project".into());
    }
    if let Some(existing) = crate::db::jobs::running_tool("decompile_all") {
        return Ok(json!({
            "started": false,
            "already_running": true,
            "job": existing,
            "binary_ids": ids,
        }));
    }
    let names: Vec<String> = ids
        .iter()
        .filter_map(|&id| {
            conn.query_row("SELECT name FROM binaries WHERE id = ?1", [id], |r| r.get(0))
                .ok()
        })
        .collect();
    let label = if names.is_empty() {
        format!("binary_ids={ids:?}")
    } else {
        names.join(", ")
    };
    let job_id = crate::db::jobs::next_bg_id();
    crate::db::jobs::start(job_id, "decompile_all", &label);
    let ids_clone = ids.clone();
    std::thread::spawn(move || {
        let result = crate::db::jobs::with(job_id, || {
            let conn = match crate::db::open(&project, false) {
                Ok(c) => c,
                Err(e) => return format!("error: {e}"),
            };
            let mut out = String::new();
            match crate::db::store::fill_decompiled(&project, &conn, &ids_clone, &mut out) {
                Ok(()) => out,
                Err(e) => format!("error: {e}\n{out}"),
            }
        });
        crate::db::jobs::end(job_id, result);
    });
    Ok(json!({
        "started": true,
        "already_running": false,
        "job": job_id,
        "binary_ids": ids,
        "binaries": names,
    }))
}

/// The changes the API can make (also used by the MCP server).
pub(crate) fn change(
    conn: &mut Connection,
    method: &Method,
    parts: &[&str],
    body: &Value,
) -> ApiResult {
    use crate::db::notes;
    let bad = |m: String| (400, m);
    match (method, parts) {
        (Method::Post, ["diff-carry-apply"]) => crate::db::inspect::diff_carry_apply(conn, body),
        (Method::Post, ["binaries"]) => {
            let paths: Vec<std::path::PathBuf> = body["paths"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str())
                        .map(|s| s.trim())
                        .filter(|s| !s.is_empty())
                        .map(std::path::PathBuf::from)
                        .collect()
                })
                .unwrap_or_default();
            if paths.is_empty() {
                return Err(bad("give the paths of the files to add".into()));
            }
            for p in &paths {
                if !p.is_absolute() && !in_project(conn, p) {
                    return Err(bad(format!("{}: give a full path", p.display())));
                }
            }
            let embed = match body["embed"].as_str() {
                Some("no") => crate::db::Embed::No,
                Some("all") => crate::db::Embed::All,
                _ if body["embed"] == false => crate::db::Embed::No,
                _ => crate::db::Embed::Added,
            };
            // Library folders and a sysroot given: kept in the project.
            let lib_paths: Vec<std::path::PathBuf> = body["lib_paths"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(std::path::PathBuf::from)
                        .collect()
                })
                .unwrap_or_default();
            let sysroot = text_field(body, "sysroot");
            let sysroot = sysroot.trim();
            crate::db::libpaths::keep(
                conn,
                &lib_paths,
                (!sysroot.is_empty()).then(|| std::path::Path::new(sysroot)),
            )
            .map_err(bad)?;
            add_files(
                conn,
                &paths,
                &AddFileOpts {
                    deps: body["deps"].as_bool().unwrap_or(true),
                    again: body["again"].as_bool().unwrap_or(false),
                    system_libraries: system_mode(
                        body["system_libraries"].as_bool().unwrap_or(false),
                        body["system_functions"].as_bool().unwrap_or(false),
                    ),
                    embed,
                    run_time_libraries: body["run_time_libraries"].as_bool().unwrap_or(true),
                    unpack: body["unpack"].as_bool().unwrap_or(false),
                    unpack_max_steps: body["unpack_max_steps"].as_u64(),
                    skip_decompile: body["skip_decompile"].as_bool().unwrap_or(false),
                },
            )
        }
        (Method::Put, ["lib_paths"]) => {
            let list = |k: &str| -> Vec<std::path::PathBuf> {
                body[k]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(std::path::PathBuf::from)
                            .collect()
                    })
                    .unwrap_or_default()
            };
            let sysroot = text_field(body, "sysroot");
            let mut out = String::new();
            crate::db::libpaths::cli(
                conn,
                &list("add"),
                &list("remove"),
                (!sysroot.trim().is_empty()).then(|| std::path::Path::new(sysroot.trim())),
                body["no_sysroot"].as_bool().unwrap_or(false),
                &mut out,
            )
            .map_err(bad)?;
            Ok(json!({ "output": out }))
        }
        (Method::Post, ["binary", id, "keep"]) => {
            let (raw, kept, already) =
                crate::db::store::keep_one(conn, parse_id(id)?).map_err(bad)?;
            Ok(json!({ "kept": true, "size": raw, "compressed": kept, "already": already }))
        }
        (Method::Post, ["binary", id, "name_callbacks"]) => {
            let b = parse_id(id)?;
            let v = events_json(conn, b, true)?;
            let done = crate::db::events::name_callbacks(conn, b, &v).map_err(bad)?;
            Ok(
                json!({ "named": done.iter().map(|(a, o, n)| json!({ "address": format!("{a:x}"), "was": o, "name": n })).collect::<Vec<_>>() }),
            )
        }
        (Method::Post, ["binary", id, "guess_names"]) => {
            let done = crate::db::guess::guess_names(conn, parse_id(id)?).map_err(bad)?;
            Ok(
                json!({ "named": done.iter().map(|g| json!({ "address": format!("{:x}", g.address), "was": g.was, "name": g.name, "from": g.from })).collect::<Vec<_>>() }),
            )
        }
        (Method::Post, ["binary", id, "unpack"]) => {
            let before: i64 = conn
                .query_row("SELECT COALESCE(MAX(id), 0) FROM binaries", [], |r| {
                    r.get(0)
                })
                .map_err(db_err)?;
            let max_steps = body["max_steps"].as_u64();
            let (file, out) =
                crate::db::filebytes::unpack(conn, parse_id(id)?, max_steps).map_err(bad)?;
            let added: Vec<i64> = {
                let mut st = conn
                    .prepare("SELECT id FROM binaries WHERE id > ?1 AND explicit = 1 ORDER BY id")
                    .map_err(db_err)?;
                st.query_map([before], |r| r.get(0))
                    .map_err(db_err)?
                    .collect::<Result<_, _>>()
                    .map_err(db_err)?
            };
            Ok(json!({ "file": file.display().to_string(), "output": out, "added": added }))
        }
        (Method::Post, ["binary", id, "carve"]) => {
            let hex = |k: &str| -> Result<Option<u64>, (u16, String)> {
                let t = text_field(body, k);
                if t.trim().is_empty() {
                    return Ok(None);
                }
                crate::db::code::parse_hex(&t).map(Some).map_err(bad)
            };
            let offset = hex("offset")?
                .ok_or_else(|| bad("give offset (hexadecimal, a file offset)".into()))?;
            let how = text_field(body, "inflate");
            let before: i64 = conn
                .query_row("SELECT COALESCE(MAX(id), 0) FROM binaries", [], |r| {
                    r.get(0)
                })
                .map_err(db_err)?;
            let (file, out) = crate::db::filebytes::carve(
                conn,
                parse_id(id)?,
                offset,
                hex("length")?,
                (!how.trim().is_empty()).then_some(how.trim()),
            )
            .map_err(bad)?;
            let added: Vec<i64> = {
                let mut st = conn
                    .prepare("SELECT id FROM binaries WHERE id > ?1 AND explicit = 1 ORDER BY id")
                    .map_err(db_err)?;
                st.query_map([before], |r| r.get(0))
                    .map_err(db_err)?
                    .collect::<Result<_, _>>()
                    .map_err(db_err)?
            };
            Ok(json!({ "file": file.display().to_string(), "output": out, "added": added }))
        }
        (Method::Delete, ["binary", id]) => {
            let id = parse_id(id)?;
            notes::sha_of(conn, id).map_err(|m| (404, m))?;
            let tx = conn.transaction().map_err(db_err)?;
            let mut out = String::new();
            crate::db::query::remove(&tx, &id.to_string(), &mut out).map_err(bad)?;
            crate::db::link::link(&tx).map_err(db_err)?;
            tx.commit().map_err(db_err)?;
            Ok(json!({ "output": out }))
        }
        // A library's import named for every binary importing it:
        // {library, import (`#101` or a name), name}; an empty name takes
        // it back.
        (Method::Put, ["import-name"]) => {
            let calls = notes::set_import_name(
                conn,
                &text_field(body, "library"),
                &text_field(body, "import"),
                &text_field(body, "name"),
            )
            .map_err(bad)?;
            Ok(json!({ "ok": true, "calls": calls }))
        }
        (Method::Put, ["function", id, "name"]) => {
            let (binary, address) =
                notes::function_place(conn, fn_id(conn, id)?).map_err(|m| (404, m))?;
            notes::set_name(conn, binary, address, &text_field(body, "name")).map_err(bad)?;
            Ok(json!({ "ok": true }))
        }
        (Method::Put, ["function", id, "comment"]) => {
            let (binary, address) =
                notes::function_place(conn, fn_id(conn, id)?).map_err(|m| (404, m))?;
            notes::set_comment(
                conn,
                binary,
                address,
                notes::Scope::Function,
                &text_field(body, "text"),
            )
            .map_err(bad)?;
            Ok(json!({ "ok": true }))
        }
        (Method::Put, ["function", id, "prototype"]) => {
            let (binary, address) =
                notes::function_place(conn, fn_id(conn, id)?).map_err(|m| (404, m))?;
            let name =
                crate::db::decls::set_prototype(conn, binary, address, &text_field(body, "decl"))
                    .map_err(bad)?;
            Ok(json!({ "ok": true, "name": name }))
        }
        (Method::Put, ["function", id, "variable"]) => {
            let f = fn_id(conn, id)?;
            let (binary, address) = notes::function_place(conn, f).map_err(|m| (404, m))?;
            // The variable by any name the code shows it by (`buf`, a
            // library parameter's), kept by the decompiler's own
            // (`var_258`); one the code doesn't have isn't kept.
            let var = text_field(body, "var");
            let removing = text_field(body, "name").trim().is_empty()
                && text_field(body, "type").trim().is_empty();
            let key = if removing {
                var.trim().to_string()
            } else {
                variable_key(conn, f, var.trim()).map_err(bad)?
            };
            let note = crate::db::decls::set_variable(
                conn,
                binary,
                address,
                &key,
                &text_field(body, "name"),
                &text_field(body, "type"),
            )
            .map_err(bad)?;
            Ok(json!({ "ok": true, "note": note, "var": key }))
        }
        (Method::Put, ["function", id, "switch"]) => {
            // A jump table's size or targets as given (`remove`: the
            // decompiler's own again).
            let (binary, address) =
                notes::function_place(conn, fn_id(conn, id)?).map_err(|m| (404, m))?;
            let jump = crate::db::decls::parse_targets(&text_field(body, "jump"))
                .ok()
                .and_then(|v| v.first().copied())
                .ok_or_else(|| bad("no jump address (hexadecimal) given".to_string()))?;
            let targets = text_field(body, "targets");
            let count = body["count"]
                .as_u64()
                .or_else(|| text_field(body, "count").trim().parse().ok());
            let fix = if body["remove"].as_bool().unwrap_or(false) {
                None
            } else if !targets.trim().is_empty() {
                Some(crate::decompile::TableFix::Targets(
                    crate::db::decls::parse_targets(&targets).map_err(bad)?,
                ))
            } else if let Some(n) = count {
                Some(crate::decompile::TableFix::Count(n))
            } else {
                return Err(bad("give count, targets, or remove".to_string()));
            };
            crate::db::decls::set_jump_table(conn, binary, address, jump, fix.as_ref()).map_err(bad)?;
            Ok(json!({ "ok": true }))
        }
        (Method::Post, ["function", id, "struct"]) => {
            // A struct from how a pointer is used; with `apply`, declared
            // and given to the variable.
            let id = fn_id(conn, id)?;
            let (binary, address) = notes::function_place(conn, id).map_err(|m| (404, m))?;
            let var = text_field(body, "var");
            let mut name = text_field(body, "name");
            if name.trim().is_empty() {
                let label: String = conn
                    .query_row(
                        &format!(
                            "SELECT {} FROM functions f WHERE f.id = ?1",
                            crate::db::funcs::label("f")
                        ),
                        [id],
                        |r| r.get(0),
                    )
                    .map_err(db_err)?;
                name = crate::db::decls::struct_name(&label, &var);
            }
            let decl = struct_from_usage(conn, id, &var, &name).map_err(bad)?;
            if body["apply"].as_bool().unwrap_or(false) {
                crate::db::decls::add_struct(conn, binary, address, &var, &name, &decl).map_err(bad)?;
            }
            Ok(json!({ "ok": true, "name": name, "decl": decl }))
        }
        (Method::Put, ["binary", id, "struct", name]) => {
            // A recovered struct named (an empty name: the one made up).
            let id = parse_id(id)?;
            crate::db::decls::rename_struct(conn, id, name, &text_field(body, "name")).map_err(bad)?;
            Ok(json!({ "ok": true }))
        }
        (Method::Post, ["headers"]) => {
            let strs = |k: &str| -> Vec<String> {
                body[k]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str())
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect()
                    })
                    .unwrap_or_default()
            };
            let dir = crate::cheaders::expand_home(text_field(body, "dir").trim());
            if !dir.is_absolute() {
                return Err(bad(format!("{}: give a full path", dir.display())));
            }
            let preset = match text_field(body, "preset").trim() {
                "" => crate::db::default_preset(conn).map_err(bad)?,
                p => p.to_string(),
            };
            let cfg = crate::cheaders::Config {
                dir,
                recursive: body["recursive"].as_bool().unwrap_or(false),
                files: strs("files"),
                preset,
                defines: strs("defines"),
                undefines: strs("undefines"),
                include_dirs: strs("include_dirs")
                    .iter()
                    .map(|d| crate::cheaders::expand_home(d))
                    .collect(),
            };
            let (id, report) = crate::db::headers::add(conn, &cfg).map_err(bad)?;
            let mut out = String::new();
            crate::db::headers::reanalyze_all(conn, &mut out).map_err(bad)?;
            Ok(json!({ "ok": true, "id": id, "report": report, "output": out }))
        }
        (Method::Post, ["headers", id, "parse"]) => {
            let report = crate::db::headers::reparse(conn, parse_id(id)?).map_err(bad)?;
            let mut out = String::new();
            crate::db::headers::reanalyze_all(conn, &mut out).map_err(bad)?;
            Ok(json!({ "ok": true, "report": report, "output": out }))
        }
        (Method::Post, ["consts"]) => {
            // A file on this computer, or the text itself.
            let text = text_field(body, "text");
            let (id, holds) = if text.trim().is_empty() {
                let file = crate::cheaders::expand_home(text_field(body, "path").trim());
                if !file.is_absolute() {
                    return Err(bad(format!("{}: give a full path, or the text", file.display())));
                }
                crate::db::consts::add(conn, &file).map_err(bad)?
            } else {
                let name = match text_field(body, "path").trim() {
                    "" => "constants.txt".to_string(),
                    n => n.to_string(),
                };
                crate::db::consts::add_text(conn, &name, &text).map_err(bad)?
            };
            let mut out = String::new();
            crate::db::consts::refind_all(conn, &mut out).map_err(bad)?;
            Ok(json!({ "ok": true, "id": id, "holds": holds, "output": out }))
        }
        (Method::Delete, ["consts", id]) => {
            crate::db::consts::remove(conn, parse_id(id)?).map_err(|m| (404, m))?;
            let mut out = String::new();
            crate::db::consts::refind_all(conn, &mut out).map_err(bad)?;
            Ok(json!({ "ok": true, "output": out }))
        }
        (Method::Delete, ["headers", id]) => {
            crate::db::headers::remove(conn, parse_id(id)?).map_err(|m| (404, m))?;
            let mut out = String::new();
            crate::db::headers::reanalyze_all(conn, &mut out).map_err(bad)?;
            Ok(json!({ "ok": true, "output": out }))
        }
        (Method::Put, ["declarations"]) => {
            let errors =
                crate::db::decls::set_declarations(conn, &text_field(body, "text")).map_err(bad)?;
            Ok(json!({
                "ok": true,
                "errors": errors.iter().map(|e| json!({ "line": e.line, "message": e.message })).collect::<Vec<_>>(),
            }))
        }
        (Method::Put, ["analysis"]) => {
            if let Some(h) = body["hold"].as_bool() {
                crate::db::pending::set_held(conn, h).map_err(|m| (500, m))?;
            }
            analysis_status(conn)
        }
        (Method::Post, ["analysis", "run"]) => {
            // Run what waits now (even when held), here.
            let ran = crate::db::pending::run(conn, |_| {}).map_err(|m| (500, m))?;
            let mut text = String::new();
            crate::db::pending::report(&ran, &mut text);
            let mut v = analysis_status(conn)?;
            v["output"] = json!(text);
            Ok(v)
        }
        (Method::Post, ["diff", a, b, "carry"]) => {
            let (names, comments) = crate::db::diff::carry_api(
                conn,
                parse_id(a)?,
                parse_id(b)?,
                body["possible"].as_bool().unwrap_or(false),
            )
            .map_err(bad)?;
            Ok(json!({ "names": names, "comments": comments }))
        }
        (Method::Put, ["binary", id, "code"]) => {
            // Where code and data are, as the user says (`kind` function or
            // data, with `end` for data; `remove` takes it back): the
            // binary's functions looked for again.
            let id = parse_id(id)?;
            let address =
                hex_field(body, "address")?.ok_or_else(|| bad("give the address".into()))?;
            let mark = if body["remove"].as_bool().unwrap_or(false) {
                None
            } else {
                match text_field(body, "kind").as_str() {
                    "" | "function" => Some(crate::db::code::Mark::Function),
                    "data" => Some(crate::db::code::Mark::Data {
                        end: hex_field(body, "end")?
                            .ok_or_else(|| bad("give the end of the data".into()))?,
                    }),
                    k => return Err(bad(format!("kind: function or data, not {k}"))),
                }
            };
            let mut out = String::new();
            crate::db::code::define(conn, id, address, mark, &mut out).map_err(bad)?;
            Ok(json!({ "ok": true, "text": out }))
        }
        (Method::Put, ["binary", id, "comment"]) => {
            let id = parse_id(id)?;
            let address =
                hex_field(body, "address")?.ok_or_else(|| bad("give the address".into()))?;
            notes::set_comment(
                conn,
                id,
                address,
                notes::Scope::Line,
                &text_field(body, "text"),
            )
            .map_err(bad)?;
            Ok(json!({ "ok": true }))
        }
        // A coverage file's contents (`text`, or `base64` for a binary
        // drcov file) imported for the binary, as set `name`.
        (Method::Post, ["binary", id, "coverage"]) => {
            let b = parse_id(id)?;
            let bytes = match body["base64"].as_str() {
                Some(t) => crate::db::compile::base64_decode(t).ok_or_else(|| bad("bad base64".into()))?,
                None => text_field(body, "text").into_bytes(),
            };
            let name = body["name"].as_str().unwrap_or("coverage").to_string();
            crate::db::coverage::import(conn, b, &bytes, &name).map_err(bad)
        }
        (Method::Delete, ["binary", id, "coverage"]) => {
            let b = parse_id(id)?;
            let n = crate::db::coverage::clear(conn, b, body["name"].as_str()).map_err(bad)?;
            Ok(json!({ "ok": true, "removed": n }))
        }
        (Method::Post, ["bookmarks"]) => {
            let (binary, address) = match body["function_id"].as_i64() {
                Some(f) => {
                    let (b, a) = notes::function_place(conn, f).map_err(|m| (404, m))?;
                    (b, Some(a))
                }
                None => (
                    body["binary_id"]
                        .as_i64()
                        .ok_or_else(|| bad("give function_id or binary_id".into()))?,
                    hex_field(body, "address")?,
                ),
            };
            let id = notes::add_bookmark(conn, binary, address, &text_field(body, "note"))
                .map_err(bad)?;
            Ok(json!({ "id": id }))
        }
        (Method::Put, ["bookmark", id]) => {
            notes::update_bookmark(conn, parse_id(id)?, &text_field(body, "note"))
                .map_err(|m| (404, m))?;
            Ok(json!({ "ok": true }))
        }
        (Method::Delete, ["bookmark", id]) => {
            notes::remove_bookmark(conn, parse_id(id)?).map_err(|m| (404, m))?;
            Ok(json!({ "ok": true }))
        }
        (Method::Post, ["debug", "connect"]) => {
            crate::db::debug::manager().connect(conn, body).map_err(bad)
        }
        (Method::Post, ["debug", "disconnect"]) => {
            crate::db::debug::manager().disconnect().map_err(bad)
        }
        (Method::Post, ["debug", "control"]) => {
            crate::db::debug::manager().control(conn, body).map_err(bad)
        }
        (Method::Post, ["debug", "breakpoint"]) => {
            let remove = body["remove"].as_bool().unwrap_or(false);
            crate::db::debug::manager()
                .breakpoint(conn, body, remove)
                .map_err(bad)
        }
        (Method::Delete, ["debug", "breakpoint"]) => {
            crate::db::debug::manager()
                .breakpoint(conn, body, true)
                .map_err(bad)
        }
        (Method::Post, ["debug", "memory"]) => {
            crate::db::debug::manager().write_memory(body).map_err(bad)
        }
        (Method::Post, ["debug", "register"]) => crate::db::debug::manager()
            .write_register(conn, body)
            .map_err(bad),
        (Method::Post, ["debug", "thread"]) => crate::db::debug::manager()
            .select_thread(conn, body)
            .map_err(bad),
        (Method::Post, ["debug", "command"]) => crate::db::debug::manager().command(body).map_err(bad),
        (Method::Post, ["debug", "facts", "record"]) => {
            let kind = body["kind"].as_str().unwrap_or("all");
            let bid = body["binary_id"].as_i64();
            let parse_hex = |k: &str| {
                body[k]
                    .as_str()
                    .and_then(|s| u64::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok())
                    .or_else(|| body[k].as_u64())
            };
            let addr = parse_hex("address");
            let target = parse_hex("target_address").or_else(|| parse_hex("target"));
            let val = body["value"].as_str();
            let note = body["note"].as_str().unwrap_or("");
            crate::db::debug_facts::capture_from_session(conn, kind, bid, addr, target, val, note)
                .map_err(bad)
        }
        (Method::Delete, ["debug", "facts", id]) => {
            let deleted = crate::db::debug_facts::delete_fact(conn, parse_id(id)?).map_err(bad)?;
            Ok(json!({ "deleted": deleted }))
        }
        (Method::Post, ["annotations", "import"]) => {
            let text = body["text"].as_str().ok_or_else(|| bad("missing text".into()))?;
            let stats = crate::db::sync::import_annotations(conn, text).map_err(bad)?;
            Ok(json!({ "imported": stats.total(), "summary": stats.summary() }))
        }
        (Method::Post, ["emulate", "assemble"]) => crate::db::run::assemble_asm(body).map_err(bad),
        (Method::Post, ["emulate", "asm"]) => crate::db::run::run_asm(body).map_err(bad),
        (Method::Post, ["emulate", "session", "start"]) => {
            crate::db::run::session::start(conn, body).map_err(bad)
        }
        (Method::Post, ["emulate", "session", "step"]) => {
            crate::db::run::session::step(body).map_err(bad)
        }
        (Method::Post, ["emulate", "session", "continue"]) => {
            crate::db::run::session::cont(body).map_err(bad)
        }
        (Method::Post, ["emulate", "session", "back"]) => {
            crate::db::run::session::back(body).map_err(bad)
        }
        (Method::Post, ["emulate", "session", "memory"]) => {
            crate::db::run::session::read_memory(body).map_err(bad)
        }
        (Method::Post, ["emulate", "session", "register"]) => {
            crate::db::run::session::write_register(body).map_err(bad)
        }
        (Method::Post, ["emulate", "session", "stop"]) => Ok(crate::db::run::session::stop()),
        (Method::Post, ["binary", id, "run"]) => {
            crate::db::run::run(conn, Some(parse_id(id)?), body).map_err(bad)
        }
        _ => Err((
            404,
            format!("no such change: {method} /api/{}", parts.join("/")),
        )),
    }
}

/// A function's variable by a name its decompiled code shows (the one
/// given, the decompiler's, a library parameter's): the decompiler's own
/// name for it (`var_258`, `esi`, `a1`), what names are kept by.
fn variable_key(conn: &Connection, f: i64, var: &str) -> Result<String, String> {
    // (Parameters by position need no look.)
    if var
        .strip_prefix('a')
        .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
    {
        return Ok(var.to_string());
    }
    let v = decompile(conn, f).map_err(|(_, m)| m)?;
    let vars = v["vars"].as_array().cloned().unwrap_or_default();
    let key_of = |x: &Value| x["key"].as_str().unwrap_or("").to_string();
    if let Some(x) = vars.iter().find(|x| key_of(x) == var) {
        return Ok(key_of(x));
    }
    let named: Vec<&Value> = vars
        .iter()
        .filter(|x| {
            x["names"]
                .as_array()
                .is_some_and(|n| n.iter().any(|n| n.as_str() == Some(var)))
        })
        .collect();
    match named.as_slice() {
        [x] => Ok(key_of(x)),
        [] => {
            let shown: Vec<String> = vars
                .iter()
                .filter_map(|x| {
                    let names: Vec<&str> = x["names"]
                        .as_array()?
                        .iter()
                        .filter_map(|n| n.as_str())
                        .collect();
                    Some(names.join("/"))
                })
                .filter(|n| !n.is_empty())
                .collect();
            Err(format!(
                "no variable {var} in this function's decompiled code{}",
                if shown.is_empty() {
                    String::new()
                } else {
                    format!(" (its variables: {})", shown.join(", "))
                }
            ))
        }
        more => Err(format!(
            "{var} names {} variables here: give one of {}",
            more.len(),
            more.iter()
                .map(|x| key_of(x))
                .collect::<Vec<_>>()
                .join(", ")
        )),
    }
}

/// A binary's event map (`events`), from its decompiled code (kept, or
/// made and kept when `writable`).
pub(crate) fn events_json(conn: &Connection, b: i64, writable: bool) -> ApiResult {
    let (names, _) = binary_names(conn, b)?;
    let text_of = |f: i64| -> Result<Value, String> {
        kept_code(conn, f, "decompile", writable, || decompile(conn, f)).map_err(|(_, m)| m)
    };
    // The controls of each dialog: the binary's own, then its libraries'
    // (a resource DLL).
    let path_sha: Option<(String, String)> = conn
        .query_row(
            "SELECT path, sha256 FROM binaries WHERE id = ?1",
            [b],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .ok();
    let mut res = path_sha
        .and_then(|(p, s)| {
            crate::db::funcs::with_binary(&p, &s, |obj, _, _| Ok(crate::strings::resource_texts(obj)))
                .ok()
        })
        .unwrap_or_default();
    for (k, v) in dependency_resources(conn, b) {
        res.entry(k).or_insert(v);
    }
    let controls = |dialog: Option<u64>, c: u64| match dialog {
        Some(d) => res.get(&(crate::strings::ResKind::Control(d), c)).cloned(),
        None => res.get(&(crate::strings::ResKind::Command, c)).cloned(),
    };
    crate::db::events::events(conn, b, &names, &text_of, &controls).map_err(|m| (500, m))
}

/// Whether a binary of the project has this path (as stored).
fn in_project(conn: &Connection, p: &std::path::Path) -> bool {
    conn.query_row(
        "SELECT 1 FROM binaries WHERE path = ?1",
        [p.to_string_lossy()],
        |_| Ok(()),
    )
    .is_ok()
}

/// Add files to the project; the ids of the binaries added.
/// `add`'s system libraries by the request's two flags (`system_libraries`
/// over `system_functions`, change 644).
fn system_mode(full: bool, functions: bool) -> crate::db::SystemLibs {
    if full {
        crate::db::SystemLibs::Full
    } else if functions {
        crate::db::SystemLibs::Functions
    } else {
        crate::db::SystemLibs::Exports
    }
}

struct AddFileOpts {
    deps: bool,
    again: bool,
    system_libraries: crate::db::SystemLibs,
    embed: crate::db::Embed,
    run_time_libraries: bool,
    unpack: bool,
    unpack_max_steps: Option<u64>,
    skip_decompile: bool,
}

fn add_files(
    conn: &mut Connection,
    paths: &[std::path::PathBuf],
    opts: &AddFileOpts,
) -> ApiResult {
    let AddFileOpts {
        deps,
        again,
        system_libraries,
        embed,
        run_time_libraries,
        unpack,
        unpack_max_steps,
        skip_decompile,
    } = *opts;
    for p in paths {
        // (A binary of the project is read from where it finds it: added
        // again from its kept copy.)
        if !p.is_file() && !(again && in_project(conn, p)) {
            return Err((
                400,
                format!(
                    "{}: no such file on the server{}",
                    p.display(),
                    if in_project(conn, p) {
                        " (it is in the project: `again` reads it from where the project finds it, its kept copy)"
                    } else {
                        ""
                    }
                ),
            ));
        }
    }
    let before: i64 = conn
        .query_row("SELECT COALESCE(MAX(id), 0) FROM binaries", [], |r| {
            r.get(0)
        })
        .map_err(db_err)?;
    let mut out = crate::db::add_paths_with(
        conn,
        paths,
        &crate::db::AddPathsOpts {
            deps,
            again,
            system_libraries,
            embed,
            run_time_libraries,
            lib_paths: &[],
            sysroot: None,
            skip_decompile,
        },
    )
    .map_err(|m| (400, m))?;
    let added: Vec<i64> = {
        let mut st = conn
            .prepare("SELECT id FROM binaries WHERE id > ?1 AND explicit = 1 ORDER BY id")
            .map_err(db_err)?;
        st.query_map([before], |r| r.get(0))
            .map_err(db_err)?
            .collect::<Result<_, _>>()
            .map_err(db_err)?
    };
    // (`unpack`: each binary added then unpacked in the emulator, as `db
    // add --unpack`; change 646.)
    let mut added = added;
    if unpack {
        // (The files given, added now or before: `again` updates.)
        let given = crate::db::added_ids(conn, paths).map_err(|m| (500, m))?;
        for id in given {
            let name: String = conn
                .query_row("SELECT name FROM binaries WHERE id = ?1", [id], |r| r.get(0))
                .unwrap_or_default();
            match crate::db::filebytes::unpack(conn, id, unpack_max_steps) {
                Ok((file, said)) => {
                    out.push_str(&format!("unpacked {name}: written to {}\n{said}", file.display()));
                    if let Ok(n) = conn.query_row("SELECT MAX(id) FROM binaries", [], |r| r.get::<_, i64>(0))
                        && n > id
                        && !added.contains(&n)
                    {
                        added.push(n);
                    }
                }
                Err(e) => out.push_str(&format!("{name}: nothing unpacked ({e})\n")),
            }
        }
    }
    Ok(json!({ "output": out, "added": added }))
}

/// Add a build's program (and its PDB) to the project: copied next to
/// it, like an upload.
fn add_compiled(state: &State, body: &Value) -> ApiResult {
    let server = body["server"].as_str().unwrap_or("");
    let build = body["build"].as_str().unwrap_or("");
    let files: Vec<String> = body["files"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|f| f.as_str().map(str::to_string))
        .collect();
    if files.is_empty() {
        return Err((400, "give the files to add".into()));
    }
    let project = std::path::absolute(state.project()).unwrap_or_else(|_| state.project());
    let mut dir = project.into_os_string();
    dir.push(".files");
    let dir = std::path::PathBuf::from(dir).join(build.replace(['/', '\\', '.'], "_"));
    std::fs::create_dir_all(&dir).map_err(|e| (500, format!("{}: {e}", dir.display())))?;
    let mut main = None;
    for (i, f) in files.iter().enumerate() {
        let data = crate::db::compile::download(server, build, f)?;
        let name = f.rsplit('/').next().unwrap_or(f);
        let target = dir.join(name);
        std::fs::write(&target, data).map_err(|e| (500, format!("{}: {e}", target.display())))?;
        if i == 0 {
            main = Some(target);
        }
    }
    let Some(main) = main else {
        return Err((400, "give the files to add".into()));
    };
    let mut conn = crate::db::open(&state.project(), false).map_err(|m| (500, m))?;
    add_files(
        &mut conn,
        &[main],
        &AddFileOpts {
            deps: false,
            again: false,
            system_libraries: crate::db::SystemLibs::Exports,
            embed: crate::db::Embed::Added,
            run_time_libraries: true,
            unpack: false,
            unpack_max_steps: None,
            skip_decompile: false,
        },
    )
}

/// An uploaded binary: kept in a folder next to the project
/// (`PROJECT.files/`), then added.
pub(super) fn upload(req: &mut Request, state: &State, p: &Params) -> ApiResult {
    use std::io::{Read as _, Write as _};
    let name = p.text("name");
    let name = std::path::Path::new(&name)
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty() && *n != "." && *n != "..")
        .ok_or((400, "give the file's name (?name=)".to_string()))?
        .to_string();
    // (Into a new project, `?new_project=NAME`, made first. Change 624.)
    let made = match p.text("new_project").trim() {
        "" => None,
        n => Some(crate::db::projects::create(n).map_err(|m| (400, m))?),
    };
    let project = std::path::absolute(state.project()).unwrap_or_else(|_| state.project());
    let mut dir = project.clone().into_os_string();
    dir.push(".files");
    let dir = std::path::PathBuf::from(dir);
    std::fs::create_dir_all(&dir).map_err(|e| (500, format!("{}: {e}", dir.display())))?;
    // Into a temporary file first; then under its name (or, if a different
    // file has that name, name-2, name-3, ...).
    let tmp = dir.join(format!(".upload-{}", std::process::id()));
    let mut data = Vec::new();
    req.as_reader()
        .take(MAX_UPLOAD + 1)
        .read_to_end(&mut data)
        .map_err(|e| (400, format!("can't read the upload: {e}")))?;
    if data.len() as u64 > MAX_UPLOAD {
        return Err((413, "the file is too large".into()));
    }
    if data.is_empty() {
        return Err((400, "the file is empty".into()));
    }
    let mut target = dir.join(&name);
    let mut n = 2;
    while target.exists() {
        if std::fs::read(&target).is_ok_and(|old| old == data) {
            break;
        }
        let (stem, ext) = match name.rsplit_once('.') {
            Some((s, e)) if !s.is_empty() => (s.to_string(), format!(".{e}")),
            _ => (name.clone(), String::new()),
        };
        target = dir.join(format!("{stem}-{n}{ext}"));
        n += 1;
    }
    if !target.exists() {
        let mut f =
            std::fs::File::create(&tmp).map_err(|e| (500, format!("{}: {e}", tmp.display())))?;
        f.write_all(&data)
            .map_err(|e| (500, format!("{}: {e}", tmp.display())))?;
        drop(f);
        std::fs::rename(&tmp, &target).map_err(|e| (500, format!("{}: {e}", target.display())))?;
    }
    let mut conn = crate::db::open(&state.project(), false).map_err(|m| (500, m))?;
    let deps = p.text("deps") != "0";
    let system = system_mode(p.text("system_libraries") == "1", p.text("system_functions") == "1");
    let mut v = add_files(
        &mut conn,
        &[target.clone()],
        &AddFileOpts {
            deps,
            again: false,
            system_libraries: system,
            embed: crate::db::Embed::Added,
            run_time_libraries: true,
            unpack: p.text("unpack") == "1",
            unpack_max_steps: p.text("unpack_max_steps").trim().parse().ok(),
            skip_decompile: p.text("skip_decompile") == "1",
        },
    )?;
    v["path"] = json!(target.display().to_string());
    if let Some(m) = made {
        v["project"] = m;
    }
    Ok(v)
}

