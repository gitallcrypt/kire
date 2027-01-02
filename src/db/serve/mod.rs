//! `kire db PROJECT serve`: a local web server for browsing a project.
//!
//! The page (`web/`) is embedded in the binary. GET requests are answered
//! from read-only SQLite connections (one per worker thread), so reading
//! the API and the SQL console can't change the project. Changes (names,
//! comments, bookmarks, adding and removing binaries) are POST, PUT and
//! DELETE requests with a JSON body (or the file, for uploads), each on a
//! connection of its own; `--read-only` refuses them. Their content type
//! can't be sent by a form on another site without the browser asking
//! first, which this server never allows.
//!
//! When bound to a loopback address (the default), requests must name a
//! loopback host in their `Host` header, which stops other web sites from
//! reading the API through DNS rebinding.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags, ToSql};
use serde_json::{Map, Value, json};
use tiny_http::{Header, Method, Request, Response, Server};

mod analysis;
mod browse;
mod decompile;
mod write;

pub(crate) use analysis::arg_source_text;
pub(crate) use browse::base_type_name;
pub(crate) use decompile::{
    Unit, asm_header, binary_names, binary_origins, called_set, code_json, code_signature,
    compilable_each, compilable_names, compilable_unit, compilable_unit_asm, decompile_each_from,
    decompile_shared, decompiled_jsons, on_project_switched, struct_from_usage, warm_project,
};
pub(crate) use write::{change, events_json, start_decompile_all};

use analysis::{arg_source, binary_exceptions, exceptions, sql, symbols, unresolved, users};
use browse::{
    analysis_status, binaries, binary, declarations, disasm, disasm_range, exports, function,
    function_at, functions, graph, grep_text, hashdb_api, imports, project, protos, resources,
    search_code, sections, strings, type_decompile, type_detail, type_detail_users, types,
};
use decompile::{
    Job, compilable, compare, decompile, function_graph, kept_code, origins_json, recompile_api,
    session, versus,
};
use write::write_request;

const INDEX_HTML: &str = include_str!("../web/index.html");
const APP_JS: &str = include_str!("../web/app.js");
const APP_CSS: &str = include_str!("../web/app.css");
const FAVICON: &str = include_str!("../web/favicon.svg");

/// Rows returned by one page of a paged list, at most.
const MAX_LIMIT: i64 = 2000;
/// Rows returned by the SQL console, at most.
const SQL_MAX_ROWS: usize = 5000;
/// Time an SQL console query may run.
const SQL_TIME_LIMIT: Duration = Duration::from_secs(10);

/// Extra directories to look for source files in (`serve -I DIR`).
static SOURCE_DIRS: std::sync::OnceLock<Vec<std::path::PathBuf>> = std::sync::OnceLock::new();

pub fn serve(
    project: &Path,
    bind: &str,
    port: u16,
    source_dirs: &[std::path::PathBuf],
    read_only: bool,
    mcp: bool,
    projects_dir: Option<&Path>,
) -> Result<(), String> {
    let mut dirs: Vec<std::path::PathBuf> = source_dirs.to_vec();
    // Next to the project, too.
    if let Some(parent) = project.parent() {
        dirs.extend(crate::lines::with_parents(parent));
    }
    let _ = SOURCE_DIRS.set(dirs);
    // Bring the schema up to date (new tables and indexes, upgrades from
    // earlier versions) before serving read-only. A project on read-only
    // storage is served as it is, if it is current.
    if project.exists() && super::open_quick(project, false).is_ok() && !read_only {
        super::analysis::refresh_in_background(project);
    }
    let conn = open(project)?;
    let version: String = conn
        .query_row(
            "SELECT value FROM meta WHERE key = 'schema_version'",
            [],
            |r| r.get(0),
        )
        .map_err(|e| format!("{}: not a Kire project ({e})", project.display()))?;
    if version != super::SCHEMA_VERSION {
        return Err(format!(
            "{}: unsupported project schema version {version}",
            project.display()
        ));
    }
    drop(conn);
    // (Projects switched and made while it runs, from the page and /mcp:
    // those of this folder. Change 624.)
    super::projects::init(project, projects_dir, read_only);

    let server =
        Server::http((bind, port)).map_err(|e| format!("can't listen on {bind}:{port}: {e}"))?;
    let addr = server
        .server_addr()
        .to_ip()
        .map(|a| a.to_string())
        .unwrap_or_else(|| format!("{bind}:{port}"));
    let loopback = server
        .server_addr()
        .to_ip()
        .is_some_and(|a| a.ip().is_loopback());
    let shown = if loopback {
        format!("http://localhost:{}/", port_of(&addr))
    } else {
        format!("http://{addr}/")
    };
    // Whoever started the server may stop reading its output (e.g. a pipe
    // that is closed after the first line): printing must not fail then.
    let mut msg = format!("Serving {} at {shown}\n", project.display());
    if !loopback {
        msg.push_str(&format!(
            "Warning: listening on {addr}, so other machines on the network can read this project.\n"
        ));
    }
    if read_only {
        msg.push_str("Read-only: the page can't change the project.\n");
    }
    // The MCP endpoint's token: KIRE_MCP_TOKEN's, or one made up when
    // other machines can connect (none needed on loopback, where the page
    // itself has no login either).
    let mcp_token = if mcp {
        let given = crate::switches::var("KIRE_MCP_TOKEN").ok().filter(|t| !t.trim().is_empty());
        let token = given.clone().or_else(|| (!loopback).then(made_up_token));
        // (Listening on every address: by this machine's name, which
        // another machine can reach, not 0.0.0.0.)
        let url = match server.server_addr().to_ip() {
            Some(a) if a.ip().is_unspecified() => {
                let host = std::env::var("COMPUTERNAME")
                    .or_else(|_| std::env::var("HOSTNAME"))
                    .ok()
                    .filter(|h| !h.trim().is_empty())
                    .unwrap_or_else(|| "THIS-MACHINE".to_string());
                format!("http://{host}:{}/mcp", a.port())
            }
            _ => format!("{shown}mcp"),
        };
        msg.push_str(&format!("MCP (for AI assistants, over HTTP): {url}\n"));
        match &token {
            Some(tok) => {
                if given.is_none() {
                    msg.push_str(&format!(
                        "  token (set KIRE_MCP_TOKEN to choose one): {tok}\n"
                    ));
                }
                msg.push_str(&format!(
                    "  e.g. claude mcp add --transport http kire {url} --header \"Authorization: Bearer {}\"\n",
                    if given.is_some() { "$KIRE_MCP_TOKEN" } else { tok.as_str() }
                ));
            }
            None => msg.push_str(&format!("  e.g. claude mcp add --transport http kire {url}\n")),
        }
        token
    } else {
        None
    };
    msg.push_str("Press Ctrl+C to stop.\n");
    {
        use std::io::Write as _;
        let mut out = std::io::stdout().lock();
        let _ = out.write_all(msg.as_bytes());
        let _ = out.flush();
    }

    let server = Arc::new(server);
    let threads = crate::decompile::analysis::cores().clamp(2, 8);
    let mut handles = Vec::new();
    let state = Arc::new(State {
        project: project.to_path_buf(),
        read_only,
        loopback,
        mcp,
        mcp_token,
    });
    // Warm the primary binary's decompiler session in the background as soon
    // as the project opens so the first function click doesn't pay cold setup.
    warm_project(project);
    for _ in 0..threads {
        let server = Arc::clone(&server);
        let state = Arc::clone(&state);
        let project = project.to_path_buf();
        handles.push(crate::util::spawn(move || {
            let mut conn = match open(&project) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("kire db serve: {e}");
                    return;
                }
            };
            let mut generation = super::projects::generation();
            while let Ok(req) = server.recv() {
                // (The project switched: this thread's connection opened
                // again, on the new one.)
                let now = super::projects::generation();
                if now != generation {
                    match open(&super::projects::current(&project)) {
                        Ok(c) => {
                            conn = c;
                            generation = now;
                        }
                        Err(e) => eprintln!("kire db serve: {e}"),
                    }
                }
                // (An MCP call on a thread of its own: a long one, a
                // `search_code` over decompiled code, doesn't hold up the
                // page.)
                if state.mcp && (req.url() == "/mcp" || req.url().starts_with("/mcp?")) {
                    let state = Arc::clone(&state);
                    crate::util::spawn(move || handle_mcp(req, &state));
                    continue;
                }
                handle(&conn, req, &state);
            }
        }));
    }
    for h in handles {
        let _ = h.join();
    }
    Ok(())
}

fn port_of(addr: &str) -> &str {
    addr.rsplit(':').next().unwrap_or(addr)
}

pub(crate) fn open(project: &Path) -> Result<Connection, String> {
    crate::util::add_binary_root(project);
    if !project.exists() {
        return Err(format!("{}: no such project", project.display()));
    }
    let conn = Connection::open_with_flags(
        project,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| format!("{}: {e}", project.display()))?;
    conn.busy_timeout(Duration::from_secs(5))
        .map_err(super::e)?;
    super::tune_connection(&conn);
    Ok(conn)
}

fn header(name: &str, value: &str) -> Header {
    Header::from_bytes(name.as_bytes(), value.as_bytes()).expect("valid header")
}

/// Whether the Host header names this machine (for loopback servers).
fn host_allowed(req: &Request) -> bool {
    let Some(h) = req.headers().iter().find(|h| h.field.equiv("Host")) else {
        return false;
    };
    let host = h.value.as_str();
    let name = if let Some(rest) = host.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        host.split(':').next().unwrap_or("")
    };
    matches!(
        name.to_ascii_lowercase().as_str(),
        "localhost" | "127.0.0.1" | "::1"
    ) || name.starts_with("127.")
}

/// What every request handler needs.
struct State {
    /// The project the server started on (`project()`: the one now).
    pub(super) project: std::path::PathBuf,
    pub(super) read_only: bool,
    pub(super) loopback: bool,
    /// `/mcp` served, and the token its requests must carry.
    pub(super) mcp: bool,
    pub(super) mcp_token: Option<String>,
}

/// A token for the MCP endpoint: 128 random bits as hex (the standard
/// library's hash seeds are random per process).
fn made_up_token() -> String {
    use std::hash::{BuildHasher, Hasher};
    let part = || {
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        h.write_u128(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
        );
        h.write_u32(std::process::id());
        h.finish()
    };
    format!("{:016x}{:016x}", part(), part())
}

/// Whether two texts are the same, in time that doesn't depend on where
/// they first differ.
fn same_secret(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

/// `/mcp`: MCP's streamable HTTP transport (a POST of a JSON-RPC message,
/// answered as JSON; 202 for a notification). The page's Host check, then
/// the token (`Authorization: Bearer ...`) when there is one.
impl State {
    /// The project worked on now (switched from the page or /mcp).
    fn project(&self) -> std::path::PathBuf {
        super::projects::current(&self.project)
    }
}

fn handle_mcp(mut req: Request, state: &State) {
    let reply = |req: Request, code: u16, body: String| {
        let resp = Response::from_string(body)
            .with_status_code(code)
            .with_header(header("Content-Type", "application/json"))
            .with_header(header("Cache-Control", "no-store"));
        let _ = req.respond(resp);
    };
    let error = |msg: &str| json!({ "jsonrpc": "2.0", "id": null, "error": { "code": -32600, "message": msg } }).to_string();
    if state.loopback && !host_allowed(&req) {
        return reply(req, 403, error("unexpected Host header"));
    }
    if let Some(tok) = &state.mcp_token {
        let given = req
            .headers()
            .iter()
            .find(|h| h.field.equiv("Authorization"))
            .map(|h| h.value.as_str().trim().to_string())
            .unwrap_or_default();
        let ok = given
            .strip_prefix("Bearer ")
            .is_some_and(|g| same_secret(g.trim(), tok));
        if !ok {
            let resp = Response::from_string(error("a token is needed: Authorization: Bearer TOKEN"))
                .with_status_code(401)
                .with_header(header("Content-Type", "application/json"))
                .with_header(header("WWW-Authenticate", "Bearer"));
            let _ = req.respond(resp);
            return;
        }
    }
    if *req.method() != Method::Post {
        // (No stream of the server's own messages: it only answers.)
        let resp = Response::from_string(error("POST JSON-RPC messages here"))
            .with_status_code(405)
            .with_header(header("Allow", "POST"))
            .with_header(header("Content-Type", "application/json"));
        let _ = req.respond(resp);
        return;
    }
    let mut body = String::new();
    {
        use std::io::Read as _;
        if req.as_reader().take(64 << 20).read_to_string(&mut body).is_err() {
            return reply(req, 400, error("the body isn't text"));
        }
    }
    match super::mcp::http_message(&state.project(), state.read_only, &body) {
        (code, Some(text)) => reply(req, code, text),
        (code, None) => {
            let _ = req.respond(Response::empty(code));
        }
    }
}

fn handle(conn: &Connection, mut req: Request, state: &State) {
    let writes = matches!(req.method(), Method::Post | Method::Put | Method::Delete);
    let (status, ctype, body) = if state.loopback && !host_allowed(&req) {
        (
            403,
            "text/plain; charset=utf-8",
            "Forbidden: unexpected Host header".to_string(),
        )
    } else if writes && req.url().starts_with("/api/") {
        let (code, v) = match write_request(&mut req, state) {
            Ok(v) => (200, v),
            Err((code, msg)) => (code, json!({ "error": msg })),
        };
        (code, "application/json", v.to_string())
    } else if req.url().starts_with("/api/compile/download?") {
        // A build's output, from its compile server (bytes, not JSON).
        let url = req.url().to_string();
        let params = parse_query(url.split_once('?').map(|x| x.1).unwrap_or(""));
        let p = Params(&params);
        let file = p.text("file");
        match super::compile::download(&p.text("server"), &p.text("build"), &file) {
            Ok(data) => {
                let name = file.rsplit('/').next().unwrap_or("output").replace('"', "");
                let resp = Response::from_data(data)
                    .with_header(header("Content-Type", "application/octet-stream"))
                    .with_header(header(
                        "Content-Disposition",
                        &format!("attachment; filename=\"{name}\""),
                    ))
                    .with_header(header("X-Content-Type-Options", "nosniff"))
                    .with_header(header("Cache-Control", "no-store"));
                let _ = req.respond(resp);
                return;
            }
            Err((code, msg)) => (
                code,
                "application/json",
                json!({ "error": msg }).to_string(),
            ),
        }
    } else if let Some(id) = req
        .url()
        .strip_prefix("/api/binary/")
        .and_then(|r| r.strip_suffix("/download"))
        .and_then(|id| id.parse::<i64>().ok())
    {
        // Download the raw binary bytes (from kept bytes in the project or disk).
        let row: Result<(String, String, String), _> = conn.query_row(
            "SELECT name, path, sha256 FROM binaries WHERE id = ?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        );
        match row.map_err(db_err).and_then(|(name, path, sha)| {
            let bytes = super::store::read_stored_conn(conn, &sha)
                .or_else(|| super::funcs::load_binary(&path, &sha).ok().map(|b| (*b.data).clone()))
                .ok_or_else(|| {
                    (
                        404,
                        format!("binary bytes not kept in project and not readable at {path}"),
                    )
                })?;
            Ok((name, bytes))
        }) {
            Ok((name, bytes)) => {
                let file: String = name
                    .chars()
                    .map(|c| {
                        if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                            c
                        } else {
                            '_'
                        }
                    })
                    .collect();
                let resp = Response::from_data(bytes)
                    .with_header(header("Content-Type", "application/octet-stream"))
                    .with_header(header(
                        "Content-Disposition",
                        &format!("attachment; filename=\"{file}\""),
                    ))
                    .with_header(header("X-Content-Type-Options", "nosniff"))
                    .with_header(header("Cache-Control", "no-store"));
                let _ = req.respond(resp);
                return;
            }
            Err((code, msg)) => (
                code,
                "application/json",
                json!({ "error": msg }).to_string(),
            ),
        }
    } else if req.url() == "/api/export-java" || req.url().starts_with("/api/export-java?") {
        // Export all decompiled Java `.class` binaries in the project (or one JAR)
        // as a `.zip` archive with the standard Java package directory structure.
        let url = req.url().to_string();
        let params = parse_query(url.split_once('?').map(|x| x.1).unwrap_or(""));
        let p = Params(&params);
        let jar_opt = p.text("jar");
        let jar_filter = (!jar_opt.is_empty()).then_some(jar_opt.as_str());
        match super::export_java_entries(conn, jar_filter) {
            Ok(entries) if !entries.is_empty() => {
                let zip_bytes = crate::jvm::jar::write_zip(&entries);
                let base = jar_filter
                    .map(|j| {
                        j.strip_suffix(".jar")
                            .or_else(|| j.strip_suffix(".apk"))
                            .or_else(|| j.strip_suffix(".xapk"))
                            .or_else(|| j.strip_suffix(".apks"))
                            .unwrap_or(j)
                    })
                    .unwrap_or("java-src");
                let file: String = format!("{base}-src.zip")
                    .chars()
                    .map(|c| {
                        if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                            c
                        } else {
                            '_'
                        }
                    })
                    .collect();
                let resp = Response::from_data(zip_bytes)
                    .with_header(header("Content-Type", "application/zip"))
                    .with_header(header(
                        "Content-Disposition",
                        &format!("attachment; filename=\"{file}\""),
                    ))
                    .with_header(header("X-Content-Type-Options", "nosniff"))
                    .with_header(header("Cache-Control", "no-store"));
                let _ = req.respond(resp);
                return;
            }
            Ok(_) => (
                404,
                "application/json",
                json!({ "error": "no JVM .class binaries found in the project" }).to_string(),
            ),
            Err(msg) => (
                500,
                "application/json",
                json!({ "error": msg }).to_string(),
            ),
        }
    } else if let Some(id) = req
        .url()
        .strip_prefix("/api/binary/")
        .and_then(|r| r.strip_suffix("/compilable"))
        .and_then(|id| id.parse::<i64>().ok())
    {
        // The whole program as C that compiles: a file to download.
        let named: Result<String, _> =
            conn.query_row("SELECT name FROM binaries WHERE id = ?1", [id], |r| {
                r.get(0)
            });
        match named
            .map_err(db_err)
            .and_then(|n| compilable_unit(conn, id, None).map(|u| (n, u.0)))
        {
            Ok((name, text)) => {
                let file: String = name
                    .chars()
                    .map(|c| {
                        if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                            c
                        } else {
                            '_'
                        }
                    })
                    .collect();
                let resp = Response::from_data(text.into_bytes())
                    .with_header(header("Content-Type", "text/x-c; charset=utf-8"))
                    .with_header(header(
                        "Content-Disposition",
                        &format!("attachment; filename=\"{file}.c\""),
                    ))
                    .with_header(header("X-Content-Type-Options", "nosniff"))
                    .with_header(header("Cache-Control", "no-store"));
                let _ = req.respond(resp);
                return;
            }
            Err((code, msg)) => (
                code,
                "application/json",
                json!({ "error": msg }).to_string(),
            ),
        }
    } else if *req.method() != Method::Get && *req.method() != Method::Head {
        (
            405,
            "text/plain; charset=utf-8",
            "Only GET is supported here".to_string(),
        )
    } else {
        let url = req.url().to_string();
        let (path, query) = url.split_once('?').unwrap_or((&url, ""));
        let params = parse_query(query);
        match path {
            "/" | "/index.html" => (200, "text/html; charset=utf-8", INDEX_HTML.to_string()),
            "/app.js" => (200, "text/javascript; charset=utf-8", APP_JS.to_string()),
            "/app.css" => (200, "text/css; charset=utf-8", APP_CSS.to_string()),
            "/favicon.svg" => (200, "image/svg+xml", FAVICON.to_string()),
            "/api/projects" => match super::projects::list() {
                Ok(v) => (200, "application/json", v.to_string()),
                Err(m) => (500, "application/json", json!({ "error": m }).to_string()),
            },
            p if p.starts_with("/api/") => match api(conn, &p[5..], &params, !state.read_only) {
                Ok(v) => (200, "application/json", v.to_string()),
                Err((code, msg)) => (
                    code,
                    "application/json",
                    json!({ "error": msg }).to_string(),
                ),
            },
            _ => (404, "text/plain; charset=utf-8", "Not found".to_string()),
        }
    };
    let mut resp = Response::from_string(body)
        .with_status_code(status)
        .with_header(header("Content-Type", ctype))
        .with_header(header("X-Content-Type-Options", "nosniff"))
        .with_header(header("Referrer-Policy", "no-referrer"))
        .with_header(header("Cache-Control", "no-store"));
    if ctype.starts_with("text/html") {
        resp = resp
            .with_header(header(
                "Content-Security-Policy",
                "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
            ))
            .with_header(header("X-Frame-Options", "DENY"));
    }
    let _ = req.respond(resp);
}


// ---------------------------------------------------------------------------
// Query strings
// ---------------------------------------------------------------------------

fn parse_query(q: &str) -> Vec<(String, String)> {
    q.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (url_decode(k), url_decode(v))
        })
        .collect()
}

fn url_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                let hex = std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("zz");
                match u8::from_str_radix(hex, 16)
                    .ok()
                    .filter(|_| hex.bytes().all(|c| c.is_ascii_hexdigit()))
                {
                    Some(v) => {
                        out.push(v);
                        i += 2;
                    }
                    None => out.push(b'%'),
                }
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

struct Params<'a>(&'a [(String, String)]);

impl Params<'_> {
    pub(super) fn get(&self, k: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(key, _)| key == k)
            .map(|(_, v)| v.as_str())
    }
    pub(super) fn text(&self, k: &str) -> String {
        self.get(k).unwrap_or("").trim().to_string()
    }
    pub(super) fn int(&self, k: &str, default: i64) -> i64 {
        self.get(k).and_then(|v| v.parse().ok()).unwrap_or(default)
    }
    pub(super) fn page(&self) -> (i64, i64) {
        (
            self.int("limit", 200).clamp(1, MAX_LIMIT),
            self.int("offset", 0).max(0),
        )
    }
}

/// A search box value as a LIKE pattern: `*`/`?` wildcards when present,
/// otherwise a substring match.
fn like_pattern(q: &str) -> String {
    let mut out = String::new();
    let glob = q.contains(['*', '?']);
    if !glob {
        out.push('%');
    }
    for c in q.chars() {
        match c {
            '*' if glob => out.push('%'),
            '?' if glob => out.push('_'),
            '%' | '_' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            c => out.push(c),
        }
    }
    if !glob {
        out.push('%');
    }
    out
}

// ---------------------------------------------------------------------------
// JSON API
// ---------------------------------------------------------------------------

type ApiResult = Result<Value, (u16, String)>;

fn db_err(e: rusqlite::Error) -> (u16, String) {
    (500, format!("database error: {e}"))
}

/// Run a query and return each row as a JSON object keyed by column name.
fn rows(conn: &Connection, sql: &str, params: &[&dyn ToSql]) -> Result<Vec<Value>, (u16, String)> {
    let mut st = conn.prepare_cached(sql).map_err(db_err)?;
    let cols: Vec<String> = st.column_names().iter().map(|s| s.to_string()).collect();
    let mut out = Vec::new();
    let mut rs = st.query(params).map_err(db_err)?;
    while let Some(r) = rs.next().map_err(db_err)? {
        let mut obj = Map::new();
        for (i, c) in cols.iter().enumerate() {
            obj.insert(c.clone(), value(r.get_ref(i).map_err(db_err)?));
        }
        out.push(Value::Object(obj));
    }
    Ok(out)
}

fn one(conn: &Connection, sql: &str, params: &[&dyn ToSql]) -> Result<Value, (u16, String)> {
    rows(conn, sql, params)?
        .into_iter()
        .next()
        .ok_or((404, "not found".to_string()))
}

fn count(conn: &Connection, sql: &str, params: &[&dyn ToSql]) -> Result<i64, (u16, String)> {
    conn.query_row(sql, params, |r| r.get(0)).map_err(db_err)
}

fn value(v: ValueRef) -> Value {
    match v {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(i) => json!(i),
        ValueRef::Real(f) => json!(f),
        ValueRef::Text(t) => Value::String(String::from_utf8_lossy(t).into_owned()),
        ValueRef::Blob(b) => Value::String(b.iter().map(|x| format!("{x:02x}")).collect()),
    }
}

pub(crate) fn api(
    conn: &Connection,
    path: &str,
    params: &[(String, String)],
    writable: bool,
) -> ApiResult {
    let p = Params(params);
    let parts: Vec<&str> = path.trim_end_matches('/').split('/').collect();
    match parts.as_slice() {
        ["project"] => project(conn).map(|mut v| {
            v["writable"] = json!(writable);
            v
        }),
        ["bookmarks"] => Ok(json!({ "rows": rows(conn, super::notes::BOOKMARKS_SQL, &[])? })),
        ["import-names"] => Ok(json!({ "rows": rows(
            conn,
            "SELECT u.library, u.import, u.name, u.updated,
                    (SELECT COUNT(*) FROM calls c WHERE c.import_library = u.library COLLATE NOCASE AND c.import_name = u.import) AS calls
             FROM user_import_names u ORDER BY u.library, u.import",
            &[],
        )
        .unwrap_or_default() })),
        ["annotations"] => {
            let b = p.text("binary");
            let b = if b.trim().is_empty() {
                None
            } else {
                Some(parse_id(&b)?)
            };
            super::notes::annotations(conn, b).map_err(|m| (404, m))
        }
        ["binaries"] => binaries(conn),
        ["graph"] => graph(conn),
        ["binary", id] => binary(conn, parse_id(id)?),
        ["binary", id, "code"] => {
            // What the user said about the binary's code.
            let marks = super::code::marks(conn, Some(parse_id(id)?)).map_err(|m| (500, m))?;
            let v: Vec<Value> = marks
                .into_iter()
                .map(|(_, _, a, m)| match m {
                    super::code::Mark::Function => {
                        json!({ "address": format!("{a:x}"), "kind": "function" })
                    }
                    super::code::Mark::Data { end } => json!({
                        "address": format!("{a:x}"), "kind": "data", "end": format!("{end:x}"),
                    }),
                })
                .collect();
            Ok(json!({ "marks": v }))
        }
        ["binary", id, "events"] => events_json(conn, parse_id(id)?, writable),
        ["binary", id, "origins"] => origins_json(conn, parse_id(id)?),
        ["lib_paths"] => {
            let (dirs, root) = super::libpaths::stored(conn).map_err(|m| (500, m))?;
            Ok(json!({
                "lib_paths": dirs.iter().map(|d| d.display().to_string()).collect::<Vec<_>>(),
                "sysroot": root.map(|r| r.display().to_string()),
            }))
        }
        ["binary", id, "file"] => {
            let hex = |k: &str| -> Result<Option<u64>, (u16, String)> {
                let t = p.text(k);
                if t.is_empty() {
                    return Ok(None);
                }
                super::code::parse_hex(&t).map(Some).map_err(|m| (400, m))
            };
            let how = p.text("inflate");
            super::filebytes::view(
                conn,
                parse_id(id)?,
                hex("offset")?,
                hex("length")?,
                (!how.is_empty()).then_some(how.as_str()),
                p.text("scan") == "1" || p.text("scan") == "true",
            )
            .map_err(|m| (400, m))
        }
        ["binary", id, "imports"] => imports(conn, parse_id(id)?),
        ["binary", id, "exports"] => exports(conn, parse_id(id)?, &p),
        ["binary", id, "resources"] => resources(conn, parse_id(id)?, &p),
        ["binary", id, "sections"] => sections(conn, parse_id(id)?),
        ["binary", id, "signature"] => code_signature(conn, parse_id(id)?),
        ["binary", id, "data"] if !p.text("type").is_empty() => super::data::values(
            conn,
            parse_id(id)?,
            &p.text("at"),
            &p.text("type"),
            p.int("count", 1).max(1) as usize,
        ),
        ["binary", id, "data"] => super::data::data(
            conn,
            parse_id(id)?,
            &p.text("at"),
            &p.text("section"),
            p.int("rows", 200).max(1) as usize,
        ),
        ["binary", id, "at", addr] => super::data::at(conn, parse_id(id)?, addr),
        ["binary", id, "global"] => {
            let ty = p.text("type");
            let count = p.int("count", 1).max(1) as usize;
            super::data::global_overlay(
                conn,
                parse_id(id)?,
                &p.text("at"),
                (!ty.is_empty()).then_some(ty.as_str()),
                count,
            )
        }
        // A type by its binary and name (`#/b/3/t/cfg`): as `type/ID`.
        ["binary", id, "type", name] => {
            let b = parse_id(id)?;
            let name = url_decode(name);
            let tid: i64 = conn
                .query_row(
                    "SELECT id FROM types WHERE binary_id = ?1 AND name = ?2 ORDER BY (kind = 'typedef'), members DESC LIMIT 1",
                    rusqlite::params![b, name],
                    |r| r.get(0),
                )
                .map_err(|_| (404, format!("no type {name} in binary {b}")))?;
            type_detail(conn, tid, true)
        }
        ["goto"] => super::goto::goto_any(conn, None, &p.text("q")),
        ["binary", id, "function", addr] => function_at(conn, parse_id(id)?, addr),
        ["binary", id, "goto"] => super::goto::goto_any(conn, Some(parse_id(id)?), &p.text("q")),
        ["binary", id, "protos"] => protos(conn, parse_id(id)?, &p.text("names")),
        ["headers"] => super::headers::list(conn).map_err(|m| (500, m)),
        ["consts"] => super::consts::list(conn).map_err(|m| (500, m)),
        ["headers", "lookup"] => super::headers::lookup(
            conn,
            &p.text("q"),
            &p.text("kind"),
            p.int("limit", 50).clamp(1, MAX_LIMIT),
        )
        .map_err(|m| (500, m)),
        ["headers", id] => super::headers::report(conn, parse_id(id)?).map_err(|m| (404, m)),
        ["binary", id, "field_refs"] => {
            let off = p.text("offset");
            let off = if off.trim().is_empty() {
                None
            } else {
                Some(
                    i64::from_str_radix(
                        off.trim().trim_start_matches("0x").trim_start_matches('+'),
                        16,
                    )
                    .map_err(|_| (400, format!("offset: '{off}' is not hexadecimal")))?,
                )
            };
            super::decls::field_refs(conn, parse_id(id)?, &p.text("struct"), off)
                .map_err(|m| (404, m))
        }
        ["binary", id, "structs"] => {
            // (A page with `limit`, those holding `q`: the viewer's;
            // without, all, as before change 462.)
            let limit = p.text("limit").parse::<usize>().ok().map(|l| l.clamp(1, 5000));
            let (b, q, offset) = (parse_id(id)?, p.text("q"), p.text("offset").parse().unwrap_or(0));
            // (A page by the binary's kept decompiler, `session`, where
            // there is one: the recovered structs read once. Since change
            // 466.)
            if let Some(l) = limit
                && let Some(s) = session(conn, b)
            {
                let (tx, rx) = std::sync::mpsc::channel();
                if s.send(Job::Structs { q: q.clone(), offset, limit: l, reply: tx }).is_ok()
                    && let Ok(r) = rx.recv()
                {
                    return r;
                }
            }
            super::decls::recovered_page(conn, b, &q, offset, limit).map_err(|m| (500, m))
        }
        ["binary", id, "strings"] => strings(conn, Some(parse_id(id)?), &p),
        ["binary", id, "coverage"] => super::coverage::report(conn, parse_id(id)?).map_err(|m| (404, m)),
        ["function", id, "coverage"] => super::coverage::function(conn, fn_id(conn, id)?).map_err(|m| (404, m)),
        ["binary", id, "functions"] => functions(conn, Some(parse_id(id)?), &p),
        ["functions"] => functions(conn, None, &p),
        ["function", id] => function(conn, fn_id(conn, id)?),
        ["function", id, "disasm"] => {
            let id = fn_id(conn, id)?;
            let kind = if p.text("syntax") == "att" {
                "disasm-att"
            } else {
                "disasm-intel"
            };
            let mut v = if ["start", "stop"]
                .iter()
                .any(|k| !p.text(k).trim().is_empty())
            {
                // (A part of it: not what is kept.)
                disasm(conn, id, &p)?
            } else {
                kept_code(conn, id, kind, writable, || disasm(conn, id, &p))?
            };
            grep_text(&mut v, &p, false)?;
            Ok(v)
        }
        ["binary", id, "search"] => search_code(conn, parse_id(id)?, &p, writable),
        // Functions run on an emulated machine: `spec` the calls (JSON).
        ["binary", id, "run"] => {
            let spec: Value =
                serde_json::from_str(&p.text("spec")).map_err(|e| (400, format!("spec: {e}")))?;
            // (`against` reads a file of the computer the viewer runs on:
            // only where the viewer may change the project.)
            if (!spec["against"].is_null() || !spec["dumps"].is_null()) && !writable {
                return Err((403, "against and dumps (files to read) need a viewer that may change the project".into()));
            }
            super::run::run(conn, Some(parse_id(id)?), &spec).map_err(|m| (400, m))
        }
        ["binary", id, "disasm"] => disasm_range(conn, parse_id(id)?, &p).and_then(|mut v| {
            grep_text(&mut v, &p, false)?;
            Ok(v)
        }),
        ["function", id, "decompile"] => {
            let id = fn_id(conn, id)?;
            kept_code(conn, id, "decompile", writable, || decompile(conn, id))
                .map(|mut v| {
                    // (Whether the analysis is running again: as it is now.)
                    if let Ok(b) =
                        conn.query_row("SELECT binary_id FROM functions WHERE id = ?1", [id], |r| {
                            r.get::<_, i64>(0)
                        })
                    {
                        v["reanalyzing"] = json!(super::pending::reanalyzing(conn, b));
                    }
                    v
                })
                .and_then(|mut v| {
                    grep_text(&mut v, &p, true)?;
                    Ok(v)
                })
        }
        ["function", id, "arg_source"] => arg_source(conn, fn_id(conn, id)?, &p, writable),
        // One function run: `args` and `buffers` as JSON.
        ["function", id, "run"] => {
            let f = fn_id(conn, id)?;
            let json_of = |k: &str, empty: Value| -> Result<Value, (u16, String)> {
                let t = p.text(k);
                if t.trim().is_empty() {
                    return Ok(empty);
                }
                serde_json::from_str(&t).map_err(|e| (400, format!("{k}: {e}")))
            };
            let mut spec = json!({
                "calls": [{ "function": f, "args": json_of("args", json!([]))? }],
                "buffers": json_of("buffers", json!({}))?,
            });
            if let Ok(n) = p.text("max_steps").trim().parse::<u64>() {
                spec["max_steps"] = json!(n);
            }
            super::run::run(conn, None, &spec).map_err(|m| (400, m))
        }
        ["function", id, "compilable"] => compilable(conn, fn_id(conn, id)?).and_then(|mut v| {
            grep_text(&mut v, &p, true)?;
            Ok(v)
        }),
        ["function", id, "recompile"] => recompile_api(conn, fn_id(conn, id)?, &p.text("server")),
        ["function", id, "compare"] => compare(conn, fn_id(conn, id)?),
        ["function", a, "versus", b] => versus(conn, fn_id(conn, a)?, fn_id(conn, b)?, &p),
        ["compile", "servers"] => Ok(super::compile::list_json()),
        ["compile", "toolchains"] => super::compile::toolchains(&p.text("server")),
        ["function", id, "graph"] => function_graph(conn, fn_id(conn, id)?),
        ["binary", id, "callgraph"] => super::callgraph::binary_call_graph(
            conn,
            parse_id(id)?,
            &super::callgraph::Limits {
                up: 0,
                down: p.int("down", 3).clamp(1, 6) as i32,
                max_nodes: p.int("limit", 120).clamp(10, 400) as usize,
            },
        )
        .map_err(|m| (404, m)),
        ["function", id, "callgraph"] => super::callgraph::call_graph(
            conn,
            fn_id(conn, id)?,
            &super::callgraph::Limits {
                up: p.int("up", 2).clamp(0, 8) as i32,
                down: p.int("down", 2).clamp(0, 8) as i32,
                max_nodes: p.int("max", 150).clamp(10, 1000) as usize,
            },
        )
        .map_err(|e| (500, e)),
        ["binary", id, "exceptions"] => binary_exceptions(conn, parse_id(id)?),
        ["binary", id, "audit"] => super::inspect::vuln_audit(conn, parse_id(id)?),
        ["function", id, "exceptions"] => exceptions(conn, fn_id(conn, id)?),
        ["function", id, "ir"] => super::inspect::function_ir(conn, fn_id(conn, id)?),
        ["function", id, "slice"] => super::inspect::dataflow_slice(
            conn,
            fn_id(conn, id)?,
            p.get("var").unwrap_or(""),
            p.get("dir").unwrap_or("backward"),
        ),
        ["function", id, "decompile-graph"] => super::inspect::decompile_graph(
            conn,
            fn_id(conn, id)?,
            p.get("mode").unwrap_or("thorough"),
        ),
        ["function", id, "xref-snippets"] => super::inspect::xref_snippets(conn, fn_id(conn, id)?),
        ["diff-carry-preview"] => super::inspect::diff_carry_preview(
            conn,
            parse_id(p.get("a").unwrap_or(""))?,
            parse_id(p.get("b").unwrap_or(""))?,
        ),
        ["function", id, "yara"] => {
            let max_bytes = p.int("max_bytes", 256).clamp(16, 1024) as usize;
            super::yara::generate_for_function(conn, fn_id(conn, id)?, max_bytes)
                .map_err(|m| (400, m))
        }
        ["hashdb"] => hashdb_api(conn, &p),
        ["annotations", "export"] => {
            let bid = p.get("binary").and_then(|v| v.trim().parse::<i64>().ok());
            let text = super::sync::export_annotations(conn, bid).map_err(|m| (500, m))?;
            Ok(json!({ "text": text }))
        }
        ["binary", id, "types"] => types(conn, Some(parse_id(id)?), &p),
        ["types"] => types(conn, None, &p),
        ["declarations"] => declarations(conn, &p),
        ["analysis"] => analysis_status(conn),
        ["type", id] => type_detail(conn, parse_id(id)?, p.get("users") != Some("0")),
        ["type", id, "users"] => type_detail_users(conn, parse_id(id)?),
        ["type", id, "decompile"] => type_decompile(conn, parse_id(id)?),
        ["strings"] => strings(conn, None, &p),
        ["symbols"] => symbols(conn, &p),
        ["status"] => {
            let int = |k: &str| -> Result<Option<i64>, (u16, String)> {
                let t = p.text(k);
                if t.is_empty() {
                    return Ok(None);
                }
                t.parse::<i64>()
                    .map(Some)
                    .map_err(|_| (400, format!("{k}: a number")))
            };
            super::kept::status(conn, int("binary")?, int("job")?, int("me")?).map_err(|m| (500, m))
        }
        ["import_callers"] => {
            let b = p.text("binary");
            let b = if b.is_empty() {
                None
            } else {
                Some(
                    b.parse::<i64>()
                        .map_err(|_| (400, "binary: an id".to_string()))?,
                )
            };
            super::callgraph::import_callers(conn, &p.text("name"), b).map_err(|m| (400, m))
        }
        ["users", id] => users(conn, parse_id(id)?),
        ["unresolved"] => unresolved(conn),
        ["diff", a, b] => super::diff::api(
            conn,
            parse_id(a)?,
            parse_id(b)?,
            p.text("ignore_names") == "1",
            p.text("all") == "1",
        )
        .map_err(|m| (500, m)),
        ["debug", "status"] => {
            let since = p.get("since").and_then(|v| v.trim().parse::<u64>().ok());
            let wait_ms = p.int("wait_ms", 0).max(0) as u64;
            Ok(super::debug::manager().status(conn, since, wait_ms))
        }
        ["debug", "facts"] => {
            let bid = p.get("binary").and_then(|v| v.trim().parse::<i64>().ok());
            let kind = p.get("kind").map(|s| s.trim()).filter(|s| !s.is_empty());
            let addr = p
                .get("address")
                .and_then(|s| u64::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok());
            let rows = super::debug_facts::list_facts(conn, bid, kind, addr)
                .map_err(|m| (500, m))?;
            Ok(json!({ "facts": rows }))
        }
        ["debug", "memory"] => {
            let addr = p.text("address");
            let size = p.int("size", 256).clamp(1, 65536) as usize;
            let raw = matches!(p.text("raw").as_str(), "1" | "true");
            super::debug::manager()
                .read_memory(&addr, size, raw)
                .map_err(|m| (400, m))
        }
        ["sql"] => sql(conn, &p.text("q")),
        _ => Err((404, format!("no such API endpoint: /api/{path}"))),
    }
}

/// A function in a path: its id, or (URL-encoded) a name or address
/// `funcs::resolve` finds (`function/main/decompile`,
/// `function/prog!Parser%3A%3Aparse/disasm`).
fn fn_id(conn: &Connection, s: &str) -> Result<i64, (u16, String)> {
    if let Ok(id) = s.parse() {
        return Ok(id);
    }
    super::funcs::resolve(conn, &url_decode(&s.replace('+', "%2B"))).map_err(|m| (404, m))
}

fn parse_id(s: &str) -> Result<i64, (u16, String)> {
    s.parse().map_err(|_| (400, format!("bad id '{s}'")))
}


#[cfg(test)]
mod tests {
    #[test]
    fn sized_names_without_the_renamed_functions() {
        // (Change 512: a function C that compiles calls `sub_ADDR` is as
        // one without a name for an address inside it: `sub_ADDR` there
        // too, change 718; from the image's start before it.)
        let mut names = std::collections::HashMap::new();
        names.insert(0x1000u64, "sub_1000".to_string());
        names.insert(0x2000u64, "parse".to_string());
        let sized = vec![
            (0x1000, 0x40, "FindHandler<struct __FrameHandler3>".to_string()),
            (0x2000, 0x40, "parse".to_string()),
            (0x3000, 0x10, "table".to_string()),
        ];
        let got: Vec<(u64, String)> = super::decompile::compilable_sized(&names, &sized).iter().map(|s| (s.0, s.2.clone())).collect();
        assert_eq!(
            got,
            vec![(0x1000, "sub_1000".to_string()), (0x2000, "parse".to_string()), (0x3000, "table".to_string())]
        );
    }

    use super::*;

    #[test]
    fn decode() {
        assert_eq!(url_decode("a%20b+c%2Fd"), "a b c/d");
        assert_eq!(url_decode("100%"), "100%");
        assert_eq!(url_decode("%zz%4"), "%zz%4");
        assert_eq!(url_decode("caf%C3%A9"), "caf\u{e9}");
    }

    #[test]
    fn same_named_globals_side_by_side_each_named() {
        // (Change 475: two one-byte `checked` flags at an even and the
        // next, odd, address are two globals; a Thumb function's symbol
        // beside its function is one thing.)
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(include_str!("../schema.sql")).unwrap();
        conn.execute_batch(
            "INSERT INTO binaries (id, name, path, sha256, size, format, arch, kind, bits, endian, explicit, added_at)
               VALUES (1, 'a.dll', '/a.dll', 'x', 1, 'pei-aarch64-little', 'aarch64', 'shared-library', 64, 'little', 1, '');
             INSERT INTO symbols (binary_id, name, address, size, kind, binding, exported) VALUES
               (1, 'checked', 4096, 1, 'object', 'debug', 0),
               (1, 'checked', 8194, 1, 'object', 'debug', 0),
               (1, 'checked', 8195, 1, 'object', 'debug', 0),
               (1, 'lstop', 12289, 0, 'function', 'global', 0);
             INSERT INTO functions (binary_id, address, size, size_known, name, section, sources, exported, calls, callers)
               VALUES (1, 12288, 8, 1, 'lstop', '.text', 'symbol', 0, 0, 0);",
        )
        .unwrap();
        let (names, _) = binary_names(&conn, 1).unwrap();
        assert_eq!(names[&4096], "checked");
        assert_eq!(names[&8194], "checked_2002");
        assert_eq!(names[&8195], "checked_2003");
        assert_eq!(names[&12288], "lstop");
        assert_eq!(names[&12289], "lstop");
    }

    #[test]
    fn patterns() {
        assert_eq!(like_pattern("abc"), "%abc%");
        assert_eq!(like_pattern("a_b%"), "%a\\_b\\%%");
        assert_eq!(like_pattern("pthread_*"), "pthread\\_%");
        assert_eq!(like_pattern("f?o"), "f_o");
    }

    #[test]
    fn api_docs_cover_every_route() {
        let doc = include_str!("../../../docs/api.md");
        let src = concat!(include_str!("mod.rs"), "\n", include_str!("write.rs"));

        // Collect normalized documented endpoints: (METHOD, "/api/seg1/{*}/...")
        let normalize = |path: &str| -> String {
            path.trim()
                .trim_matches('`')
                .split('/')
                .map(|seg| {
                    if seg.starts_with('{') && seg.ends_with('}') {
                        "{*}"
                    } else {
                        seg
                    }
                })
                .collect::<Vec<_>>()
                .join("/")
        };
        let mut documented = std::collections::HashSet::new();
        for line in doc.lines() {
            let cols: Vec<&str> = line.split('|').map(str::trim).collect();
            if cols.len() >= 4 && cols[2].starts_with("`/api/") {
                let method = cols[1].trim_matches('`').to_string();
                documented.insert((method, normalize(cols[2])));
            }
        }
        assert!(documented.len() >= 80, "expected >=80 documented routes, got {}", documented.len());

        // Helper to turn `["binary", id, "goto"]` into `/api/binary/{*}/goto`.
        let parse_segs = |bracketed: &str| -> Option<String> {
            let inner = bracketed.strip_prefix('[')?.strip_suffix(']')?;
            let mut out = String::from("/api");
            for seg in inner.split(',').map(str::trim) {
                if seg.is_empty() {
                    return None;
                }
                out.push('/');
                if let Some(lit) = seg.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
                    out.push_str(lit);
                } else {
                    out.push_str("{*}");
                }
            }
            Some(out)
        };

        let mut missing = Vec::new();
        for line in src.lines() {
            let t = line.trim();
            // Mutating routes: `(Method::Post, ["binary", id, "keep"]) =>`
            if let Some(rest) = t.strip_prefix("(Method::")
                && let Some((m, after)) = rest.split_once(',')
                && let Some(start) = after.find('[')
                && let Some(end) = after.find(']')
                && let Some(path) = parse_segs(&after[start..=end])
            {
                let method = m.trim().to_ascii_uppercase();
                if !documented.contains(&(method.clone(), path.clone())) {
                    missing.push(format!("{method} {path}"));
                }
            } else if t.starts_with("[\"")
                && let Some(end) = t.find(']')
                && t[end..].contains("=>")
                && let Some(path) = parse_segs(&t[..=end])
                && !documented.contains(&("GET".to_string(), path.clone()))
            {
                missing.push(format!("GET {path}"));
            }
        }
        assert!(
            missing.is_empty(),
            "undocumented /api/ routes in src/db/serve.rs:\n{}",
            missing.join("\n")
        );
    }
}
