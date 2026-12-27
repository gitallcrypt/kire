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
use std::time::{Duration, Instant};

use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags, OptionalExtension, ToSql, params};
use serde_json::{Map, Value, json};
use tiny_http::{Header, Method, Request, Response, Server};

const INDEX_HTML: &str = include_str!("web/index.html");
const APP_JS: &str = include_str!("web/app.js");
const APP_CSS: &str = include_str!("web/app.css");
const FAVICON: &str = include_str!("web/favicon.svg");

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
    project: std::path::PathBuf,
    read_only: bool,
    loopback: bool,
    /// `/mcp` served, and the token its requests must carry.
    mcp: bool,
    mcp_token: Option<String>,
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
                    .and_then(|j| j.strip_suffix(".jar"))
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
fn json_body(req: &mut Request) -> ApiResult {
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
fn write_request(req: &mut Request, state: &State) -> ApiResult {
    // Compiling changes nothing here: allowed read-only too, on this
    // machine.
    if req.url() == "/api/compile" && *req.method() == Method::Post {
        if state.read_only && !state.loopback {
            return Err((403, "compiling needs a server that isn't read-only".into()));
        }
        let body = json_body(req)?;
        return super::compile::compile(&body);
    }
    if state.read_only {
        return Err((403, "the project is served read-only (--read-only)".into()));
    }
    if req.url() == "/api/compile/servers" && *req.method() == Method::Post {
        let body = json_body(req)?;
        return super::compile::add_server(&body);
    }
    if let Some(name) = req.url().strip_prefix("/api/compile/servers/")
        && *req.method() == Method::Delete
    {
        let name = url_decode(name);
        return super::compile::remove_server(&name);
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
        return super::projects::open(&text_field(&body, "name")).map_err(|m| (400, m));
    }
    if method == Method::Post && parts == ["projects", "new"] {
        return super::projects::create(&text_field(&body, "name")).map_err(|m| (400, m));
    }
    let mut made = None;
    if method == Method::Post && parts == ["binaries"] && !text_field(&body, "new_project").trim().is_empty() {
        made = Some(super::projects::create(&text_field(&body, "new_project")).map_err(|m| (400, m))?);
    }
    let project = state.project();
    if method == Method::Post && (parts == ["decompile_all"] || (parts.len() == 3 && parts[0] == "binary" && parts[2] == "decompile_all")) {
        let conn = super::open(&project, false).map_err(|m| (500, m))?;
        let ids: Vec<i64> = if parts.len() == 3 {
            vec![parse_id(parts[1])?]
        } else {
            super::query::select_many(&conn, &[])
                .map_err(|m| (500, m))?
                .into_iter()
                .map(|r| r.id)
                .collect()
        };
        return start_decompile_all(project, &conn, ids).map_err(|m| (400, m));
    }
    let mut conn = super::open(&project, false).map_err(|m| (500, m))?;
    let mut v = change(&mut conn, &method, &parts, &body)?;
    if let Some(m) = made {
        v["project"] = m;
    }
    // The analysis runs again for what changed, in the background (unless
    // it is held).
    let (waiting, _) = super::pending::waiting(&conn).map_err(|m| (500, m))?;
    if waiting > 0 && !super::pending::held(&conn) {
        super::pending::run_later(project.clone());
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
    if let Some(existing) = super::jobs::running_tool("decompile_all") {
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
    let job_id = super::jobs::next_bg_id();
    super::jobs::start(job_id, "decompile_all", &label);
    let ids_clone = ids.clone();
    std::thread::spawn(move || {
        let result = super::jobs::with(job_id, || {
            let conn = match super::open(&project, false) {
                Ok(c) => c,
                Err(e) => return format!("error: {e}"),
            };
            let mut out = String::new();
            match super::store::fill_decompiled(&project, &conn, &ids_clone, &mut out) {
                Ok(()) => out,
                Err(e) => format!("error: {e}\n{out}"),
            }
        });
        super::jobs::end(job_id, result);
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
    use super::notes;
    let bad = |m: String| (400, m);
    match (method, parts) {
        (Method::Post, ["diff-carry-apply"]) => super::inspect::diff_carry_apply(conn, body),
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
                Some("no") => super::Embed::No,
                Some("all") => super::Embed::All,
                _ if body["embed"] == false => super::Embed::No,
                _ => super::Embed::Added,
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
            super::libpaths::keep(
                conn,
                &lib_paths,
                (!sysroot.is_empty()).then(|| std::path::Path::new(sysroot)),
            )
            .map_err(bad)?;
            add_files(
                conn,
                &paths,
                body["deps"].as_bool().unwrap_or(true),
                body["again"].as_bool().unwrap_or(false),
                system_mode(
                    body["system_libraries"].as_bool().unwrap_or(false),
                    body["system_functions"].as_bool().unwrap_or(false),
                ),
                embed,
                body["run_time_libraries"].as_bool().unwrap_or(true),
                body["unpack"].as_bool().unwrap_or(false),
                body["unpack_max_steps"].as_u64(),
                body["skip_decompile"].as_bool().unwrap_or(false),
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
            super::libpaths::cli(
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
                super::store::keep_one(conn, parse_id(id)?).map_err(bad)?;
            Ok(json!({ "kept": true, "size": raw, "compressed": kept, "already": already }))
        }
        (Method::Post, ["binary", id, "name_callbacks"]) => {
            let b = parse_id(id)?;
            let v = events_json(conn, b, true)?;
            let done = super::events::name_callbacks(conn, b, &v).map_err(bad)?;
            Ok(
                json!({ "named": done.iter().map(|(a, o, n)| json!({ "address": format!("{a:x}"), "was": o, "name": n })).collect::<Vec<_>>() }),
            )
        }
        (Method::Post, ["binary", id, "guess_names"]) => {
            let done = super::guess::guess_names(conn, parse_id(id)?).map_err(bad)?;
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
                super::filebytes::unpack(conn, parse_id(id)?, max_steps).map_err(bad)?;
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
                super::code::parse_hex(&t).map(Some).map_err(bad)
            };
            let offset = hex("offset")?
                .ok_or_else(|| bad("give offset (hexadecimal, a file offset)".into()))?;
            let how = text_field(body, "inflate");
            let before: i64 = conn
                .query_row("SELECT COALESCE(MAX(id), 0) FROM binaries", [], |r| {
                    r.get(0)
                })
                .map_err(db_err)?;
            let (file, out) = super::filebytes::carve(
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
            super::query::remove(&tx, &id.to_string(), &mut out).map_err(bad)?;
            super::link::link(&tx).map_err(db_err)?;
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
                super::decls::set_prototype(conn, binary, address, &text_field(body, "decl"))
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
            let note = super::decls::set_variable(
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
            let jump = super::decls::parse_targets(&text_field(body, "jump"))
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
                    super::decls::parse_targets(&targets).map_err(bad)?,
                ))
            } else if let Some(n) = count {
                Some(crate::decompile::TableFix::Count(n))
            } else {
                return Err(bad("give count, targets, or remove".to_string()));
            };
            super::decls::set_jump_table(conn, binary, address, jump, fix.as_ref()).map_err(bad)?;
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
                            super::funcs::label("f")
                        ),
                        [id],
                        |r| r.get(0),
                    )
                    .map_err(db_err)?;
                name = super::decls::struct_name(&label, &var);
            }
            let decl = struct_from_usage(conn, id, &var, &name).map_err(bad)?;
            if body["apply"].as_bool().unwrap_or(false) {
                super::decls::add_struct(conn, binary, address, &var, &name, &decl).map_err(bad)?;
            }
            Ok(json!({ "ok": true, "name": name, "decl": decl }))
        }
        (Method::Put, ["binary", id, "struct", name]) => {
            // A recovered struct named (an empty name: the one made up).
            let id = parse_id(id)?;
            super::decls::rename_struct(conn, id, name, &text_field(body, "name")).map_err(bad)?;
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
                "" => super::default_preset(conn).map_err(bad)?,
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
            let (id, report) = super::headers::add(conn, &cfg).map_err(bad)?;
            let mut out = String::new();
            super::headers::reanalyze_all(conn, &mut out).map_err(bad)?;
            Ok(json!({ "ok": true, "id": id, "report": report, "output": out }))
        }
        (Method::Post, ["headers", id, "parse"]) => {
            let report = super::headers::reparse(conn, parse_id(id)?).map_err(bad)?;
            let mut out = String::new();
            super::headers::reanalyze_all(conn, &mut out).map_err(bad)?;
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
                super::consts::add(conn, &file).map_err(bad)?
            } else {
                let name = match text_field(body, "path").trim() {
                    "" => "constants.txt".to_string(),
                    n => n.to_string(),
                };
                super::consts::add_text(conn, &name, &text).map_err(bad)?
            };
            let mut out = String::new();
            super::consts::refind_all(conn, &mut out).map_err(bad)?;
            Ok(json!({ "ok": true, "id": id, "holds": holds, "output": out }))
        }
        (Method::Delete, ["consts", id]) => {
            super::consts::remove(conn, parse_id(id)?).map_err(|m| (404, m))?;
            let mut out = String::new();
            super::consts::refind_all(conn, &mut out).map_err(bad)?;
            Ok(json!({ "ok": true, "output": out }))
        }
        (Method::Delete, ["headers", id]) => {
            super::headers::remove(conn, parse_id(id)?).map_err(|m| (404, m))?;
            let mut out = String::new();
            super::headers::reanalyze_all(conn, &mut out).map_err(bad)?;
            Ok(json!({ "ok": true, "output": out }))
        }
        (Method::Put, ["declarations"]) => {
            let errors =
                super::decls::set_declarations(conn, &text_field(body, "text")).map_err(bad)?;
            Ok(json!({
                "ok": true,
                "errors": errors.iter().map(|e| json!({ "line": e.line, "message": e.message })).collect::<Vec<_>>(),
            }))
        }
        (Method::Put, ["analysis"]) => {
            if let Some(h) = body["hold"].as_bool() {
                super::pending::set_held(conn, h).map_err(|m| (500, m))?;
            }
            analysis_status(conn)
        }
        (Method::Post, ["analysis", "run"]) => {
            // Run what waits now (even when held), here.
            let ran = super::pending::run(conn, |_| {}).map_err(|m| (500, m))?;
            let mut text = String::new();
            super::pending::report(&ran, &mut text);
            let mut v = analysis_status(conn)?;
            v["output"] = json!(text);
            Ok(v)
        }
        (Method::Post, ["diff", a, b, "carry"]) => {
            let (names, comments) = super::diff::carry_api(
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
                    "" | "function" => Some(super::code::Mark::Function),
                    "data" => Some(super::code::Mark::Data {
                        end: hex_field(body, "end")?
                            .ok_or_else(|| bad("give the end of the data".into()))?,
                    }),
                    k => return Err(bad(format!("kind: function or data, not {k}"))),
                }
            };
            let mut out = String::new();
            super::code::define(conn, id, address, mark, &mut out).map_err(bad)?;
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
                Some(t) => super::compile::base64_decode(t).ok_or_else(|| bad("bad base64".into()))?,
                None => text_field(body, "text").into_bytes(),
            };
            let name = body["name"].as_str().unwrap_or("coverage").to_string();
            super::coverage::import(conn, b, &bytes, &name).map_err(bad)
        }
        (Method::Delete, ["binary", id, "coverage"]) => {
            let b = parse_id(id)?;
            let n = super::coverage::clear(conn, b, body["name"].as_str()).map_err(bad)?;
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
            super::debug::manager().connect(conn, body).map_err(bad)
        }
        (Method::Post, ["debug", "disconnect"]) => {
            super::debug::manager().disconnect().map_err(bad)
        }
        (Method::Post, ["debug", "control"]) => {
            super::debug::manager().control(conn, body).map_err(bad)
        }
        (Method::Post, ["debug", "breakpoint"]) => {
            let remove = body["remove"].as_bool().unwrap_or(false);
            super::debug::manager()
                .breakpoint(conn, body, remove)
                .map_err(bad)
        }
        (Method::Delete, ["debug", "breakpoint"]) => {
            super::debug::manager()
                .breakpoint(conn, body, true)
                .map_err(bad)
        }
        (Method::Post, ["debug", "memory"]) => {
            super::debug::manager().write_memory(body).map_err(bad)
        }
        (Method::Post, ["debug", "register"]) => super::debug::manager()
            .write_register(conn, body)
            .map_err(bad),
        (Method::Post, ["debug", "thread"]) => super::debug::manager()
            .select_thread(conn, body)
            .map_err(bad),
        (Method::Post, ["debug", "command"]) => super::debug::manager().command(body).map_err(bad),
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
            super::debug_facts::capture_from_session(conn, kind, bid, addr, target, val, note)
                .map_err(bad)
        }
        (Method::Delete, ["debug", "facts", id]) => {
            let deleted = super::debug_facts::delete_fact(conn, parse_id(id)?).map_err(bad)?;
            Ok(json!({ "deleted": deleted }))
        }
        (Method::Post, ["annotations", "import"]) => {
            let text = body["text"].as_str().ok_or_else(|| bad("missing text".into()))?;
            let stats = super::sync::import_annotations(conn, text).map_err(bad)?;
            Ok(json!({ "imported": stats.total(), "summary": stats.summary() }))
        }
        (Method::Post, ["emulate", "assemble"]) => super::run::assemble_asm(body).map_err(bad),
        (Method::Post, ["emulate", "asm"]) => super::run::run_asm(body).map_err(bad),
        (Method::Post, ["emulate", "session", "start"]) => {
            super::run::session::start(conn, body).map_err(bad)
        }
        (Method::Post, ["emulate", "session", "step"]) => {
            super::run::session::step(body).map_err(bad)
        }
        (Method::Post, ["emulate", "session", "continue"]) => {
            super::run::session::cont(body).map_err(bad)
        }
        (Method::Post, ["emulate", "session", "back"]) => {
            super::run::session::back(body).map_err(bad)
        }
        (Method::Post, ["emulate", "session", "memory"]) => {
            super::run::session::read_memory(body).map_err(bad)
        }
        (Method::Post, ["emulate", "session", "register"]) => {
            super::run::session::write_register(body).map_err(bad)
        }
        (Method::Post, ["emulate", "session", "stop"]) => Ok(super::run::session::stop()),
        (Method::Post, ["binary", id, "run"]) => {
            super::run::run(conn, Some(parse_id(id)?), body).map_err(bad)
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
            super::funcs::with_binary(&p, &s, |obj, _, _| Ok(crate::strings::resource_texts(obj)))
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
    super::events::events(conn, b, &names, &text_of, &controls).map_err(|m| (500, m))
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
fn system_mode(full: bool, functions: bool) -> super::SystemLibs {
    if full {
        super::SystemLibs::Full
    } else if functions {
        super::SystemLibs::Functions
    } else {
        super::SystemLibs::Exports
    }
}

#[allow(clippy::too_many_arguments)]
fn add_files(
    conn: &mut Connection,
    paths: &[std::path::PathBuf],
    deps: bool,
    again: bool,
    system_libraries: super::SystemLibs,
    embed: super::Embed,
    run_time_libraries: bool,
    unpack: bool,
    unpack_max_steps: Option<u64>,
    skip_decompile: bool,
) -> ApiResult {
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
    let mut out = super::add_paths_with(
        conn,
        paths,
        deps,
        again,
        system_libraries,
        embed,
        run_time_libraries,
        &[],
        None,
        skip_decompile,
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
        let given = super::added_ids(conn, paths).map_err(|m| (500, m))?;
        for id in given {
            let name: String = conn
                .query_row("SELECT name FROM binaries WHERE id = ?1", [id], |r| r.get(0))
                .unwrap_or_default();
            match super::filebytes::unpack(conn, id, unpack_max_steps) {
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
        let data = super::compile::download(server, build, f)?;
        let name = f.rsplit('/').next().unwrap_or(f);
        let target = dir.join(name);
        std::fs::write(&target, data).map_err(|e| (500, format!("{}: {e}", target.display())))?;
        if i == 0 {
            main = Some(target);
        }
    }
    let mut conn = super::open(&state.project(), false).map_err(|m| (500, m))?;
    add_files(
        &mut conn,
        &[main.unwrap()],
        false,
        false,
        super::SystemLibs::Exports,
        super::Embed::Added,
        true,
        false,
        None,
        false,
    )
}

/// An uploaded binary: kept in a folder next to the project
/// (`PROJECT.files/`), then added.
fn upload(req: &mut Request, state: &State, p: &Params) -> ApiResult {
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
        n => Some(super::projects::create(n).map_err(|m| (400, m))?),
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
    let mut conn = super::open(&state.project(), false).map_err(|m| (500, m))?;
    let deps = p.text("deps") != "0";
    let system = system_mode(p.text("system_libraries") == "1", p.text("system_functions") == "1");
    let mut v = add_files(
        &mut conn,
        &[target.clone()],
        deps,
        false,
        system,
        super::Embed::Added,
        true,
        p.text("unpack") == "1",
        p.text("unpack_max_steps").trim().parse().ok(),
        p.text("skip_decompile") == "1",
    )?;
    v["path"] = json!(target.display().to_string());
    if let Some(m) = made {
        v["project"] = m;
    }
    Ok(v)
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
    fn get(&self, k: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(key, _)| key == k)
            .map(|(_, v)| v.as_str())
    }
    fn text(&self, k: &str) -> String {
        self.get(k).unwrap_or("").trim().to_string()
    }
    fn int(&self, k: &str, default: i64) -> i64 {
        self.get(k).and_then(|v| v.parse().ok()).unwrap_or(default)
    }
    fn page(&self) -> (i64, i64) {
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

fn project(conn: &Connection) -> ApiResult {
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
        &[&super::analysis::ANALYSIS_VERSION],
    )
    // (A project of an older Kire opened read-only: no runs kept.)
    .unwrap_or(Value::Null);
    // (`kire`: the build answering, beside `meta`'s `created_by` and
    // `analysis_version`.)
    let mut analysis = analysis;
    // Binaries another build analysed: current, `db cache --refresh`
    // analyses them again (since change 921).
    if let Ok(older) = super::analysis::analysed_by_other_build(conn)
        && !older.is_empty()
        && analysis.is_object()
    {
        analysis["analysed_by_another_build"] = json!({
            "binaries": older.iter().map(|o| o.1.clone()).collect::<Vec<_>>(),
            "note": "current (the same analysis version); `db cache --refresh` analyses them again with this build"
        });
    }
    if let Some((done, total, binary)) = super::analysis::refresh_progress() {
        analysis["being_updated"] = json!({
            "binaries_done": done, "binaries": total, "now": binary,
            "note": "the analysis is from an older Kire and is being made again: until then, decompiled code is from the older one"
        });
    } else if let Some(pid) = super::analysis::other_refresher(conn) {
        analysis["being_updated"] = json!({
            "by_process": pid,
            "note": "the analysis is from an older Kire and another Kire process is making it again: until then, decompiled code is from the older one"
        });
    }
    Ok(json!({ "meta": meta, "counts": counts, "analysis": analysis, "rsobjdump": crate::VERSION }))
}

fn binaries(conn: &Connection) -> ApiResult {
    Ok(Value::Array(rows(
        conn,
        "SELECT b.id, b.name, b.path, b.kind, b.format, b.arch, b.explicit, b.size, b.soname,
           (SELECT COUNT(*) FROM dependencies d WHERE d.binary_id = b.id AND d.lookup <> 'api-set') AS deps,
           (SELECT COUNT(*) FROM dependencies d WHERE d.binary_id = b.id AND d.resolved_id IS NOT NULL) AS deps_linked,
           (SELECT COUNT(*) FROM imports i WHERE i.binary_id = b.id) AS imports,
           (SELECT COUNT(*) FROM imports i WHERE i.binary_id = b.id AND i.resolved_symbol_id IS NOT NULL) AS imports_resolved,
           (SELECT COUNT(*) FROM symbols s WHERE s.binary_id = b.id AND s.exported = 1) AS exports,
           (SELECT COUNT(*) FROM dependencies d WHERE d.resolved_id = b.id) AS used_by,
           (SELECT COUNT(*) FROM functions f WHERE f.binary_id = b.id) AS functions,
           (SELECT COUNT(*) FROM types t WHERE t.binary_id = b.id AND t.system = 0) AS types
         FROM binaries b ORDER BY b.explicit DESC, b.name COLLATE NOCASE",
        &[],
    )?))
}

fn graph(conn: &Connection) -> ApiResult {
    let nodes = rows(
        conn,
        "SELECT id, name, kind, explicit, format, arch FROM binaries ORDER BY id",
        &[],
    )?;
    let edges = rows(
        conn,
        "SELECT binary_id AS source, resolved_id AS target, library, kind, lookup FROM dependencies ORDER BY id",
        &[],
    )?;
    Ok(json!({ "nodes": nodes, "edges": edges }))
}

fn binary(conn: &Connection, id: i64) -> ApiResult {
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
         WHERE d.resolved_id = ?1 ORDER BY b.name COLLATE NOCASE",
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
    let build = super::build_facts(conn, id).map_err(|e| (500, e))?;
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
    let overlay = super::filebytes::view(conn, id, None, None, None, false)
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

fn imports(conn: &Connection, id: i64) -> ApiResult {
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

fn exports(conn: &Connection, id: i64, p: &Params) -> ApiResult {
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
                    (SELECT COUNT(*) FROM imports i WHERE i.resolved_symbol_id = s.id) AS users,
                    (SELECT f.id FROM functions f WHERE f.binary_id = s.binary_id AND f.address = s.address
                       AND (s.section IS NULL OR f.section = s.section) LIMIT 1) AS function_id
             FROM symbols s WHERE {filter}
             ORDER BY s.address, s.name LIMIT ?4 OFFSET ?5"
        ),
        &[&id, &q, &pat, &limit, &offset],
    )?;
    Ok(json!({ "total": total, "offset": offset, "rows": list }))
}

fn resources(conn: &Connection, id: i64, p: &Params) -> ApiResult {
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

fn sections(conn: &Connection, id: i64) -> ApiResult {
    Ok(Value::Array(rows(
        conn,
        "SELECT idx, name, printf('%x', vma) AS vma, size, printf('%x', file_offset) AS file_offset, flags
         FROM sections WHERE binary_id = ?1 ORDER BY idx",
        &[&id],
    )?))
}

fn strings(conn: &Connection, id: Option<i64>, p: &Params) -> ApiResult {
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
                    super::funcs::label("f"),
                    super::notes::user_name_sql("f")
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
        super::funcs::label("f"),
        u = super::notes::user_name_sql("f"),
        w = super::funcs::label("w")
    )
}

/// Functions of one binary, or of the whole project: paged, filtered by
/// name or address, sorted by `sort` (address, name, size, calls, callers).
fn functions(conn: &Connection, id: Option<i64>, p: &Params) -> ApiResult {
    let q = p.text("q");
    let (limit, offset) = p.page();
    let label = super::funcs::label("f");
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

fn fn_ref_json(f: &super::funcs::FnRef) -> Value {
    json!({ "id": f.id, "binary_id": f.binary_id, "binary": f.binary, "label": f.label,
            "address": format!("{:x}", f.address as u64) })
}

/// One function: its details, what it calls and what calls it.
/// The function of a binary that starts at an address (or else the one
/// it is in): its id, for links by binary and address.
/// The prototypes of functions by name (`fchown`, `fchown@plt`), as a
/// reminder: from the project's headers (with where), its declarations,
/// the binary's debug information, or the library table.
fn protos(conn: &Connection, binary_id: i64, names: &str) -> ApiResult {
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
    let user = super::decls::load(conn, binary_id).map_err(|m| (500, m))?;
    protos_with(conn, binary_id, &user, names)
}

/// `protos` with the declarations read.
fn protos_with(conn: &Connection, binary_id: i64, user: &super::decls::UserTypes, names: &str) -> ApiResult {
    let ptr = super::decls::abi_of(conn, binary_id)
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
        if let Some((_, source, file, line)) = super::headers::function_decl(conn, n) {
            v["source"] = json!(source);
            v["file"] = json!(file);
            v["line"] = json!(line);
        }
        out.insert(raw.to_string(), v);
    }
    Ok(Value::Object(out))
}

fn function_at(conn: &Connection, binary_id: i64, addr: &str) -> ApiResult {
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

fn function(conn: &Connection, id: i64) -> ApiResult {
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
                (SELECT COUNT(*) FROM imports i WHERE i.resolved_symbol_id = s.id) AS users
         FROM functions f JOIN symbols s ON s.binary_id = f.binary_id AND s.address = f.address
              AND s.exported = 1 AND (s.section IS NULL OR s.section = f.section)
         WHERE f.id = ?1 ORDER BY s.name",
        &[&id],
    )?;
    // A function can be called from tens of thousands of places: the page
    // gets the first few thousand, and the totals.
    const MAX_CALLS: i64 = 2000;
    let (calls_total, callers_total) = super::funcs::call_totals(conn, id).map_err(db_err)?;
    let callees: Vec<Value> = super::funcs::callees(conn, id, MAX_CALLS)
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
    let callers: Vec<Value> = super::funcs::callers(conn, id, MAX_CALLS)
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
    let refs_to: Vec<Value> = super::funcs::refs_to(conn, id, MAX_CALLS)
        .map_err(db_err)?
        .iter()
        .map(|(g, site)| {
            json!({ "site": format!("{:x}", *site as u64), "function": g.as_ref().map(fn_ref_json) })
        })
        .collect();
    let refs_from: Vec<Value> = super::funcs::refs_from(conn, id, MAX_CALLS)
        .map_err(db_err)?
        .iter()
        .map(|(g, site)| json!({ "site": format!("{:x}", *site as u64), "function": fn_ref_json(g) }))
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
    let (binary_id, address) = super::notes::function_place(conn, id).map_err(|m| (404, m))?;
    let comment: Option<String> =
        super::notes::comments_in(conn, binary_id, address, address.saturating_add(1))
            .map_err(|m| (500, m))?
            .into_iter()
            .find(|c| c.1 == "function")
            .map(|c| c.2);
    let bookmark = super::notes::bookmark_at(conn, binary_id, Some(address))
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
    let (bin, addr) = super::notes::function_place(conn, id).map_err(|m| (404, m))?;
    let prototype = super::decls::prototype(conn, bin, addr).map_err(|m| (500, m))?;
    let variables: Vec<Value> = super::decls::variables(conn, bin, addr)
        .map_err(|m| (500, m))?
        .into_iter()
        .map(|(v, n, t)| json!({ "var": v, "name": n, "type": t }))
        .collect();
    Ok(
        json!({ "function": f, "exported_as": exported_as, "calls": callees, "callers": callers,
               "calls_total": calls_total, "callers_total": callers_total, "vtables": vtables,
               "refs_to": refs_to, "refs_from": refs_from,
               "comment": comment, "bookmark": bookmark, "tags": tags, "consts": consts,
               "prototype": prototype, "variables": variables,
               "coverage": super::coverage::function(conn, id).ok()
                   .filter(|v| v["ranges"].as_array().is_some_and(|r| !r.is_empty())),
               "reanalyzing": super::pending::reanalyzing(conn, bin) }),
    )
}

/// Whether the analysis is held, what waits, and what runs.
fn analysis_status(conn: &Connection) -> ApiResult {
    let (waiting, _) = super::pending::waiting(conn).map_err(|m| (500, m))?;
    let running: Option<String> = match super::pending::running() {
        Some(id) => conn
            .query_row("SELECT name FROM binaries WHERE id = ?1", [id], |r| {
                r.get(0)
            })
            .ok(),
        None => None,
    };
    Ok(json!({ "hold": super::pending::held(conn), "waiting": waiting, "running": running }))
}

/// The project's declarations, and what they declare (laid out for one
/// binary with `binary=ID`).
fn declarations(conn: &Connection, p: &Params) -> ApiResult {
    let (text, updated) = super::decls::declarations(conn).map_err(|m| (500, m))?;
    let binary = p.get("binary").and_then(|b| b.parse().ok());
    let (declared, errors) =
        super::decls::check_declarations(conn, binary).map_err(|m| (500, m))?;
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
fn types(conn: &Connection, id: Option<i64>, p: &Params) -> ApiResult {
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
pub(super) fn base_type_name(t: &str) -> &str {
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
fn type_detail(conn: &Connection, id: i64, include_users: bool) -> ApiResult {
    let t = one(
        conn,
        "SELECT t.id, t.binary_id, b.name AS binary, b.path, t.kind, t.name, t.size, t.source_file,
                t.source_line, t.sources, t.underlying, t.header, t.system
         FROM types t JOIN binaries b ON b.id = t.binary_id WHERE t.id = ?1",
        &[&id],
    )?;
    let binary_id = t["binary_id"].as_i64().unwrap_or(0);
    let name = t["name"].as_str().unwrap_or("").to_string();
    let def = super::query::load_type(conn, id).map_err(|e| (500, e))?;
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
    let label = super::funcs::label("f");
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
        super::decls::type_users(conn, binary_id, id).unwrap_or(Value::Null)
    };
    let mut text = String::new();
    if is_jvm {
        crate::types::render_java(&def, &mut text);
    } else {
        crate::types::cpp::render(
            &def,
            &|n| super::query::type_exists(conn, binary_id, n),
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
fn type_detail_users(conn: &Connection, id: i64) -> ApiResult {
    let binary_id: i64 = conn
        .query_row("SELECT binary_id FROM types WHERE id = ?1", [id], |r| r.get(0))
        .map_err(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => (404, "no such type".to_string()),
            e => db_err(e),
        })?;
    if crate::switches::on("KIRE_TYPE_USERS_OFF") {
        return Ok(Value::Null);
    }
    super::decls::type_users(conn, binary_id, id).map_err(|m| (500, m))
}

/// Resolve one or more 32-bit API hashes (`?hash=0xec0e4e8e,...`), or scan a
/// binary (`?binary=ID`) or function (`?function=ID`) for hashed imports
/// (ROR13, Metasploit `ror13_add_dll`, ROR7, CRC-32, DJB2, FNV-1a, FNV-1, SDBM).
fn hashdb_api(conn: &Connection, p: &Params) -> ApiResult {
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
    let hits = super::funcs::with_binary(&path, &sha, |obj, _, _| {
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
fn type_decompile(conn: &Connection, id: i64) -> ApiResult {
    let row = one(
        conn,
        "SELECT t.name, b.path, b.sha256 FROM types t JOIN binaries b ON b.id = t.binary_id WHERE t.id = ?1",
        &[&id],
    )?;
    let name = row["name"].as_str().unwrap_or("");
    let path = row["path"].as_str().unwrap_or("");
    let sha = row["sha256"].as_str().unwrap_or("");
    let text = super::funcs::with_binary(path, sha, |obj, _, _| {
        if let Some(cf) = obj.jvm() {
            let siblings = load_jvm_pool(conn, path, obj);
            let pool: std::collections::HashMap<String, &crate::jvm::ClassFile> = siblings
                .iter()
                .map(|c| (c.this_class.clone(), c))
                .collect();
            let pool_opt = (!pool.is_empty()).then_some(&pool);
            return Ok(crate::jvm::decompile::decompile_class_with_pool(cf, pool_opt));
        }
        let asm = obj
            .dotnet()
            .ok_or_else(|| "not a .NET assembly or JVM class".to_string())?;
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
fn disasm(conn: &Connection, id: i64, p: &Params) -> ApiResult {
    #[allow(clippy::type_complexity)]
    let (path, sha, section, address, size, binary_id, debug_file): (
        String,
        String,
        String,
        i64,
        i64,
        i64,
        Option<String>,
    ) = conn
        .query_row(
            "SELECT b.path, b.sha256, f.section, f.address, f.size, f.binary_id, b.debug_file
             FROM functions f JOIN binaries b ON b.id = f.binary_id WHERE f.id = ?1",
            [id],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            },
        )
        .map_err(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => (404, "no such function".to_string()),
            e => db_err(e),
        })?;
    // A part of it (`start`, `stop`: hexadecimal), or past its first 64 KB.
    let (address, size) = range_in(p, address as u64, size as u64)?;
    disasm_at(
        conn,
        binary_id,
        (&path, &sha, debug_file.as_deref()),
        &section,
        address,
        size,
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
fn disasm_range(conn: &Connection, binary_id: i64, p: &Params) -> ApiResult {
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
        binary_id,
        (&path, &sha, debug_file.as_deref()),
        section,
        start,
        size,
        p,
    )
}

/// The functions in a binary's section: address, label, section, and
/// whether people named it (`funcs::symbol_map`'s).
type SectionNames = Vec<(u64, String, String, bool)>;

/// `SectionNames` read from the project.
fn section_names(
    conn: &Connection,
    binary_id: i64,
    section: &str,
) -> Result<SectionNames, (u16, String)> {
    let mut st = conn
        .prepare_cached(&format!(
            "SELECT f.address, {}, f.section, {} IS NOT NULL FROM functions f WHERE f.binary_id = ?1 AND f.section = ?2",
            super::funcs::label("f"),
            super::notes::user_name_sql("f")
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
#[allow(clippy::too_many_arguments)]
fn disasm_at(
    conn: &Connection,
    binary_id: i64,
    (path, sha, debug_file): (&str, &str, Option<&str>),
    section: &str,
    address: u64,
    size: u64,
    p: &Params,
) -> ApiResult {
    let intel = p.text("syntax") != "att";
    let ranges = super::code::data_ranges(conn, sha).map_err(|m| (500, m))?;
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
        None => super::funcs::disassemble(
            path,
            sha,
            section,
            address,
            size,
            intel,
            &section_names(conn, binary_id, section)?,
            debug_file,
            SOURCE_DIRS.get().map(Vec::as_slice).unwrap_or(&[]),
            &ranges,
        )
        .map_err(|msg| (409, msg))?,
    };
    // Where to go on from when it was cut short: the end of the last
    // instruction shown.
    let next = listing
        .truncated
        .then(|| super::funcs::listing_end(&listing.text))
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
    let comments: Vec<Value> = super::notes::comments_in(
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
fn search_code(conn: &Connection, binary_id: i64, p: &Params, writable: bool) -> ApiResult {
    let q = p.text("q");
    let pat = super::grep::Pattern::new(&q)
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
                l = super::funcs::label("f")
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
                    super::funcs::label("f"),
                    super::notes::user_name_sql("f")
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
            super::funcs::disassemble_code(&path, &sha, intel, &names).map_err(|m| (409, m))?;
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
                let (t, n) = super::grep::filter(body, &pat, context, false);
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
            && !super::pending::reanalyzing(conn, binary_id)
            && conn.path().is_some_and(|p| !p.is_empty());
        // Which are kept, and which of those may match: one query (only
        // their code is read).
        let (kept, maybe) = pat
            .likes()
            .and_then(|l| super::store::kept_matching(conn, binary_id, "decompile", &l))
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
            match super::store::cached(conn, f.2, "decompile")
                .and_then(|b| serde_json::from_str::<Value>(&b).ok())
            {
                Some(v) => {
                    let (t, n) =
                        super::grep::filter(v["text"].as_str().unwrap_or(""), &pat, context, true);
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
                        super::grep::filter(v["text"].as_str().unwrap_or(""), &pat, context, true);
                    if n > 0 {
                        texts.push((index[&id], t, n));
                    }
                    if keep && let Some(path) = conn.path() {
                        let body = v.to_string();
                        if !super::store::keep(Path::new(path), id, "decompile", &body) {
                            unwritten.push((id, body));
                        }
                    }
                }
            })?;
            if let Some(path) = conn.path() {
                for (id, body) in unwritten {
                    if !super::store::keep(Path::new(path), id, "decompile", &body) {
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
fn grep_text(v: &mut Value, p: &Params, numbered: bool) -> Result<(), (u16, String)> {
    let pattern = p.text("grep");
    if pattern.trim().is_empty() {
        return Ok(());
    }
    let pat = super::grep::Pattern::new(&pattern)
        .ok_or_else(|| (400, format!("grep: nothing to look for in '{pattern}'")))?;
    let context = p.int("context", 2).clamp(0, 50) as usize;
    let (text, n) = super::grep::filter(v["text"].as_str().unwrap_or(""), &pat, context, numbered);
    v["text"] = json!(text);
    v["matches"] = json!(n);
    v["grep"] = json!(pattern);
    Ok(())
}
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
        super::notes::user_name_sql("f")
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
#[allow(clippy::type_complexity)]
pub(crate) fn binary_names(
    conn: &Connection,
    binary_id: i64,
) -> Result<
    (
        std::collections::HashMap<u64, String>,
        Vec<(u64, u64, String)>,
    ),
    (u16, String),
> {
    let mut names: std::collections::HashMap<u64, String> = std::collections::HashMap::new();
    let mut sized: Vec<(u64, u64, String)> = Vec::new();
    let mut func_addrs: std::collections::HashSet<u64> = std::collections::HashSet::new();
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
            let own = r.2.as_deref().and_then(crate::decompile::static_local);
            let object = own.clone().unwrap_or_else(|| r.1.clone());
            let n = own.unwrap_or_else(|| {
                r.2.as_deref()
                    .filter(|d| d.contains('('))
                    .map(function_qualified_name)
                    .map(str::to_string)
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
                super::funcs::label("f"),
                super::notes::user_name_sql("f")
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
    let known = super::funcs::known_summaries(conn, binary_id);
    let user = super::decls::load(conn, binary_id)?;
    super::funcs::with_binary(&path, &sha, |obj, _, _| {
        let names = names.clone();
        let mut ctx = crate::decompile::context_with(
            obj,
            Box::new(move |a| names.get(&a).cloned()),
            sized.clone(),
        );
        super::funcs::name_ordinals(conn, binary_id, obj, &mut ctx);
        super::funcs::apply_known(&ctx, known.clone());
        super::decls::apply(&ctx, &user);
        crate::decompile::struct_from_usage(obj, &ctx, address as u64, size as u64, var, name)
    })
}

/// `GET /api/function/A/versus/B`: two functions (two versions of one, in
/// two builds) side by side: their decompiled code (`code=disasm`: their
/// disassembly) aligned line by line, the differences marked.
fn versus(conn: &Connection, a: i64, b: i64, p: &Params) -> ApiResult {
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
    let mut out = super::diff::versus_api(&ta, &tb, disasm_mode);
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
    let b = super::funcs::load_binary(&path, &sha).map_err(|m| (409, m))?;
    let r = crate::codesign::report(&b.data);
    let mut v = r.to_json();
    v["text"] = json!(r.text());
    Ok(v)
}

/// A function's disassembly or decompiled code: as the project keeps it,
/// if current (`code_cache`); else worked out, and kept.
fn kept_code(
    conn: &Connection,
    id: i64,
    kind: &str,
    writable: bool,
    make: impl FnOnce() -> ApiResult,
) -> ApiResult {
    if let Some(body) = super::store::cached(conn, id, kind)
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
        .map(|b| super::pending::reanalyzing(conn, b))
        .unwrap_or(true);
    // (Nor when the project is served read-only.)
    if writable
        && !pending
        && let Some(path) = conn.path().filter(|p| !p.is_empty())
    {
        super::store::keep(Path::new(path), id, kind, &v.to_string());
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

fn decompile(conn: &Connection, id: i64) -> ApiResult {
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
fn decompile_each(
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
enum Job {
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
        reply: std::sync::mpsc::Sender<Result<super::funcs::Listing, String>>,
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
fn session(conn: &Connection, binary_id: i64) -> Option<std::sync::mpsc::Sender<Job>> {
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
    let r = super::funcs::with_binary(&path, &sha, |obj, full, file| {
        let mut p: Option<Prep> = None;
        let mut ctx: Option<crate::decompile::Ctx> = None;
        let mut jvm_siblings: Option<Vec<crate::jvm::ClassFile>> = None;
        let mut disasm: std::collections::HashMap<(String, Option<String>), super::funcs::DisasmPrep> =
            Default::default();
        // (The graph's own: names and the analysis's facts only, as
        // `function_graph` sets it up; C that compiles its own, as
        // `compilable_unit` does, with the binary's functions.)
        let mut graph_ctx: Option<crate::decompile::Ctx> = None;
        #[allow(clippy::type_complexity)]
        let mut unit_ctx: Option<(crate::decompile::Ctx, UnitFuncs, crate::decompile::UnitTypes, std::collections::HashMap<u64, String>)> = None;
        // (The exception entries, with the names and functions they need.)
        #[allow(clippy::type_complexity)]
        let mut eh: Option<(
            Vec<crate::eh::FuncEh>,
            std::collections::HashMap<u64, String>,
            std::collections::HashMap<u64, i64>,
        )> = None;
        // (The declarations, for prototypes by name, when the decompiler's
        // facts aren't read.)
        let mut decls: Option<super::decls::UserTypes> = None;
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
                    for (k, &(id, address, size)) in items.iter().enumerate() {
                        if k > 0 && deadline.is_some_and(|d| std::time::Instant::now() > d) {
                            break;
                        }
                        let name = p
                            .names
                            .get(&address)
                            .cloned()
                            .unwrap_or_else(|| format!("sub_{address:x}"));
                        let r = while_busy(|| match decompile_with_jvm_pool(obj, ctx, address, size, &name, siblings) {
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
                                let prep = super::funcs::DisasmPrep::new(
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
                    let l = super::funcs::disassemble_with(obj, &disasm[&key], &section, address, size, intel, &data);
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
                                super::funcs::name_ordinals(&conn, binary_id, obj, &mut c);
                                chunk_facts(&conn, binary_id, &p.sized, &mut c);
                                super::funcs::apply_known(&c, p.known.clone());
                                c.types_memo = Some(memo.clone());
                                super::decls::apply(&c, &p.user);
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
                    let _ = reply.send(unit_with(obj, c, funcs, cnames, types, only, None, &Default::default()));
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
                                match super::decls::load(&conn, binary_id) {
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
                                match super::decls::load(&conn, binary_id) {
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
                        super::decls::recovered_page_with(&conn, binary_id, &user.recovered, &q, offset, Some(limit));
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
                        let label = super::funcs::label("f");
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
                        super::funcs::apply_known(&g, p.known.clone());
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
    known: super::funcs::Known,
    user: super::decls::UserTypes,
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
        super::funcs::known_summaries(conn, binary_id)
    };
    let user = {
        let _s = crate::progress::step("decompiler set-up: declarations");
        super::decls::load(conn, binary_id).map_err(|m| (500, m))?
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
        super::funcs::name_ordinals(conn, binary_id, obj, &mut ctx);
    }
    if !p.lib_resources.is_empty() {
        // (Its own first.)
        let mut all = p.lib_resources.clone();
        all.extend(ctx.resources.iter().map(|(k, v)| (*k, v.clone())));
        ctx.resources = std::sync::Arc::new(all);
    }
    {
        let _s = crate::progress::step("decompiler set-up: the facts applied");
        super::funcs::apply_known(&ctx, p.known.clone());
    }
    {
        let _s = crate::progress::step("decompiler set-up: declarations and recovered structs applied");
        ctx.types_memo = memo.cloned();
        super::decls::apply(&ctx, &p.user);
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
    super::funcs::with_binary(&p.path, &p.sha, |obj, _, _| {
        let ctx = ctx_for(conn, binary_id, obj, &p, None);
        let siblings = load_jvm_pool(conn, &p.path, obj);
        let mut done = 0;
        loop {
            if done > 0 && deadline.is_some_and(|d| std::time::Instant::now() > d) {
                break;
            }
            let Some((id, address, size)) = next() else { break };
            super::jobs::progress(done, total, "functions decompiled");
            let name = p
                .names
                .get(&address)
                .cloned()
                .unwrap_or_else(|| format!("sub_{address:x}"));
            let r = match decompile_with_jvm_pool(obj, &ctx, address, size, &name, &siblings) {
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
    super::funcs::with_binary(&p.path, &p.sha, |obj, _, _| {
        let ctx = ctx_for(conn, binary_id, obj, &p, None);
        let siblings = load_jvm_pool(conn, &p.path, obj);
        let next = std::sync::atomic::AtomicUsize::new(0);
        let (next, p, siblings) = (&next, &p, &siblings);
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
                        let r = while_busy(|| match decompile_with_jvm_pool(obj, &ctx, address, size, &name, siblings) {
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
fn load_jvm_pool(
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
            let Ok(bin) = super::funcs::load_binary(path, sha) else {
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

fn decompile_with_jvm_pool(
    obj: &crate::model::Obj,
    ctx: &crate::decompile::Ctx,
    address: u64,
    size: u64,
    name: &str,
    jvm_siblings: &[crate::jvm::ClassFile],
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
    crate::decompile::decompile(obj, ctx, address, size, name)
}

/// What the resources of a binary's libraries say by id (those it needs
/// and those it loads by name, in the project), the first library's
/// first; each library's read once a process.
fn dependency_resources(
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
                    super::funcs::with_binary(&path, &sha, |obj, _, _| {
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
        "reanalyzing": super::pending::reanalyzing(conn, binary_id),
    }))
}

/// A function decompiled as C that compiles alone (for Compiler
/// Explorer): with the types, globals and prototypes it uses declared.
/// `GET /api/function/ID/recompile[?server=NAME]`: its decompiled code
/// compiled as the binary was, and the machine code compared (see
/// `recompile`).
fn recompile_api(conn: &Connection, id: i64, server: &str) -> ApiResult {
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
    super::recompile::recompile(
        conn,
        binary_id,
        Some(address as u64),
        server,
        None,
        true,
        None,
        None,
    )
}

fn compilable(conn: &Connection, id: i64) -> ApiResult {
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
    let known = super::funcs::known_summaries(conn, binary_id);
    let user = super::decls::load(conn, binary_id).map_err(|m| (500, m))?;
    super::funcs::with_binary(&path, &sha, |obj, _, _| {
        let names2 = names.clone();
        let mut ctx = crate::decompile::context_with(
            obj,
            Box::new(move |a| names2.get(&a).cloned()),
            csized.clone(),
        );
        super::funcs::name_ordinals(conn, binary_id, obj, &mut ctx);
        chunk_facts(conn, binary_id, &sized, &mut ctx);
        super::funcs::apply_known(&ctx, known.clone());
        super::decls::apply(&ctx, &user);
        renamed_protos(&ctx, &given, &names);
        ctx.compilable.set(true);
        let (named, data) = unit_names(&funcs, &names, &sized);
        let types = crate::decompile::UnitTypes::new(&ctx, &named, &data);
        unit_with(obj, &ctx, &funcs, &names, &types, only, asm, &left).map_err(|(_, m)| m)
    })
    .map_err(|msg| (409, msg))
}

/// The assembly file's start for a binary (`asmfile::header`).
pub(crate) fn asm_header(conn: &Connection, binary_id: i64) -> Option<String> {
    let (path, sha): (String, String) = conn
        .query_row("SELECT path, sha256 FROM binaries WHERE id = ?1", [binary_id], |r| Ok((r.get(0)?, r.get(1)?)))
        .ok()?;
    super::funcs::with_binary(&path, &sha, |obj, _, _| Ok(super::asmfile::header(obj))).ok()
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
    super::funcs::with_binary(&path, &sha, |obj, _, _| {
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
fn origins_json(conn: &Connection, binary_id: i64) -> Result<Value, (u16, String)> {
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
#[allow(clippy::type_complexity)]
fn unit_names(
    funcs: &UnitFuncs,
    names: &std::collections::HashMap<u64, String>,
    sized: &[(u64, u64, String)],
) -> (Vec<(String, u64)>, Vec<(u64, u64, String)>) {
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

/// `compilable_unit` with the decompiler set up: the functions (`only`, or
/// all but import stubs) decompiled, and the unit.
#[allow(clippy::too_many_arguments)]
fn unit_with(
    obj: &crate::model::Obj,
    ctx: &crate::decompile::Ctx,
    funcs: &UnitFuncs,
    names: &std::collections::HashMap<u64, String>,
    types: &crate::decompile::UnitTypes,
    only: Option<(u64, u64)>,
    asm: Option<&std::cell::RefCell<String>>,
    // Functions left out (library code, the compiler's), with why.
    left: &crate::hmap::HashMap<u64, (crate::decompile::Origin, String)>,
) -> Result<(String, Vec<String>), (u16, String)> {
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
    let image = super::asmfile::Image::of(obj);
    let starts: std::collections::HashSet<u64> = funcs.iter().map(|f| f.0).collect();
    let symbol = |a: u64| -> Option<String> {
        if !starts.contains(&a) {
            return None;
        }
        Some(super::asmfile::decorated(obj, ctx, a, &name_of(a)))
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
                match super::asmfile::function(obj, *a, *size, &symbol(*a).unwrap_or(name.clone()), &symbol, &image) {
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
    let known = super::funcs::known_summaries(conn, binary_id);
    let user = super::decls::load(conn, binary_id).map_err(|m| (500, m))?;
    super::funcs::with_binary(&path, &sha, |obj, _, _| {
        let cnames = names.clone();
        let mut ctx = crate::decompile::context_with(
            obj,
            Box::new(move |a| cnames.get(&a).cloned()),
            csized.clone(),
        );
        super::funcs::name_ordinals(conn, binary_id, obj, &mut ctx);
        chunk_facts(conn, binary_id, &sized, &mut ctx);
        super::funcs::apply_known(&ctx, known.clone());
        super::decls::apply(&ctx, &user);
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
fn data_sections(conn: &Connection, binary_id: i64) -> Result<Vec<(u64, u64)>, (u16, String)> {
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
    let callees_list = super::funcs::callees(conn, id, 5000).map_err(db_err)?;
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
fn function_graph(conn: &Connection, id: i64) -> ApiResult {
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
    let known = super::funcs::known_summaries(conn, binary_id);
    super::funcs::with_binary(path, sha, |obj, _, _| {
        let ctx =
            crate::decompile::context_with(obj, Box::new(move |a| names.get(&a).cloned()), sized);
        super::funcs::apply_known(&ctx, known);
        crate::decompile::graph(obj, &ctx, address as u64, size as u64)
    })
    .map_err(|msg| (409, msg))
}

/// How close the decompiled code is to the function's source.
fn compare(conn: &Connection, id: i64) -> ApiResult {
    let binary_id: i64 = conn
        .query_row("SELECT binary_id FROM functions WHERE id = ?1", [id], |r| {
            r.get(0)
        })
        .map_err(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => (404, "no such function".to_string()),
            e => db_err(e),
        })?;
    let list = super::check::score_binary(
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

#[allow(clippy::type_complexity)]
/// The decompiled text with the comments people added: the function's
/// after the header comments, each instruction's before the line it is
/// on.
fn with_comments(
    conn: &Connection,
    binary_id: i64,
    address: u64,
    size: u64,
    out: crate::decompile::Output,
) -> Result<(String, Vec<(u64, u32)>), (u16, String)> {
    let comments = super::notes::comments_in(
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

/// The exception handling of a function: its handler and tables, the
/// funclets that belong to it, and notes for the disassembly.
/// `GET /api/binary/ID/exceptions`: readable outline of a binary's exception
/// handling tables (functions with protected ranges, handlers, and schemes).
fn binary_exceptions(conn: &Connection, binary_id: i64) -> ApiResult {
    let (path, sha): (String, String) = conn
        .query_row(
            "SELECT path, sha256 FROM binaries WHERE id = ?1",
            [binary_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|_| (404, "no such binary".to_string()))?;
    let (names, _) = binary_names(conn, binary_id)?;
    let ids = function_ids(conn, binary_id)?;
    let list = super::funcs::with_binary(&path, &sha, |obj, _, _| {
        let n = |a: u64| names.get(&a).cloned();
        Ok(crate::eh::find(obj, &n))
    })
    .map_err(|msg| (409, msg))?;
    let name_lookup = |a: u64| names.get(&a).cloned();
    let mut entries = Vec::new();
    let mut outline = String::new();
    for e in list.iter().filter(|e| !e.regions.is_empty()).take(500) {
        let fname = names
            .get(&e.start)
            .cloned()
            .unwrap_or_else(|| format!("sub_{:x}", e.start));
        let fid = ids.get(&e.start).copied();
        let scheme = e.scheme.describe();
        let mut regs = Vec::new();
        outline.push_str(&format!("{fname} (0x{:x}, {scheme}):\n", e.start));
        for r in &e.regions {
            outline.push_str(&format!("  try [0x{:x}..0x{:x}]\n", r.begin, r.end));
            let mut acts = Vec::new();
            for a in &r.actions {
                let text = a.describe(&name_lookup);
                let target = a.target();
                let target_name = names
                    .get(&target)
                    .cloned()
                    .unwrap_or_else(|| format!("0x{target:x}"));
                outline.push_str(&format!("    {text} -> {target_name}\n"));
                acts.push(json!({
                    "text": text,
                    "target": format!("{target:x}"),
                    "target_name": target_name,
                    "target_id": ids.get(&target).copied(),
                }));
            }
            regs.push(json!({
                "begin": format!("{:x}", r.begin),
                "end": format!("{:x}", r.end),
                "actions": acts,
            }));
        }
        entries.push(json!({
            "function_id": fid,
            "name": fname,
            "start": format!("{:x}", e.start),
            "scheme": scheme,
            "regions": regs,
        }));
    }
    Ok(json!({
        "total": list.iter().filter(|e| !e.regions.is_empty()).count(),
        "entries": entries,
        "outline": outline,
    }))
}

fn exceptions(conn: &Connection, id: i64) -> ApiResult {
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
    let (start, end) = (address as u64, (address + size.max(1)) as u64);
    // (By the binary's kept decompiler, `session`, where there is one: the
    // binary's entries, names and functions read once, not for each
    // function shown. Since change 463.)
    if let Some(s) = session(conn, binary_id) {
        let (tx, rx) = std::sync::mpsc::channel();
        if s.send(Job::Exceptions { start, end, reply: tx }).is_ok()
            && let Ok(r) = rx.recv()
        {
            return r;
        }
    }
    let (names, _) = binary_names(conn, binary_id)?;
    let ids = function_ids(conn, binary_id)?;
    let list = super::funcs::with_binary(&path, &sha, |obj, _, _| {
        let n = |a: u64| names.get(&a).cloned();
        Ok(crate::eh::find(obj, &n))
    })
    .map_err(|msg| (409, msg))?;
    Ok(exceptions_json(&list, &names, &ids, start, end))
}

/// The binary's functions' ids by address (the last of any at one).
fn function_ids(conn: &Connection, binary_id: i64) -> Result<std::collections::HashMap<u64, i64>, (u16, String)> {
    let mut st = conn
        .prepare_cached("SELECT address, id FROM functions WHERE binary_id = ?1")
        .map_err(db_err)?;
    st.query_map([binary_id], |r| Ok((r.get::<_, i64>(0)? as u64, r.get(1)?)))
        .map_err(db_err)?
        .collect::<Result<_, _>>()
        .map_err(db_err)
}

/// The entries of a function from `start` to `end` among `list` (the
/// binary's), as `exceptions` answers.
fn exceptions_json(
    list: &[crate::eh::FuncEh],
    names: &std::collections::HashMap<u64, String>,
    ids: &std::collections::HashMap<u64, i64>,
    start: u64,
    end: u64,
) -> Value {
    let name = |a: u64| names.get(&a).cloned();
    let addr = |a: u64| -> Value {
        json!({ "address": format!("{a:x}"), "id": ids.get(&a), "name": names.get(&a) })
    };
    let entry = |e: &crate::eh::FuncEh| -> Value {
        let regions: Vec<Value> = e
            .regions
            .iter()
            .map(|r| {
                let actions: Vec<Value> = r
                    .actions
                    .iter()
                    .map(|a| {
                        json!({
                            "text": a.describe(&name),
                            "target": addr(a.target()),
                            "filter": a.filter_code().map(addr),
                        })
                    })
                    .collect();
                json!({ "begin": format!("{:x}", r.begin), "end": format!("{:x}", r.end), "actions": actions })
            })
            .collect();
        json!({
            "start": addr(e.start),
            "end": format!("{:x}", e.end),
            "handler": e.handler.map(addr),
            "handler_name": e.handler_name,
            "scheme": e.scheme.describe(),
            "data": e.data.map(|d| format!("{d:x}")),
            "data_kind": if e.scheme == crate::eh::Scheme::Itanium { "LSDA" } else { "handler data" },
            "parent": e.parent.map(addr),
            "role": e.role,
            "notes": e.notes,
            "regions": regions,
        })
    };
    // This function's own entries (one, or its parts), and its funclets.
    let own: Vec<Value> = list
        .iter()
        .filter(|e| e.start >= start && e.start < end && e.parent.is_none_or(|p| p != start))
        .map(entry)
        .collect();
    let funclets: Vec<Value> = list
        .iter()
        .filter(|e| e.parent == Some(start))
        .map(entry)
        .collect();
    let markers: Vec<Value> = crate::eh::markers(list, start, end, &name)
        .into_iter()
        .map(|(a, k, t)| json!([format!("{a:x}"), k, t]))
        .collect();
    json!({ "functions": own, "funclets": funclets, "markers": markers })
}

fn symbols(conn: &Connection, p: &Params) -> ApiResult {
    let q = p.text("q");
    if q.is_empty() {
        return Ok(json!({ "defined": [], "imported": [] }));
    }
    let pat = like_pattern(&q);
    let defined = rows(
        conn,
        "SELECT s.id, s.binary_id, b.name AS binary, s.name, s.demangled, s.version, printf('%x', s.address) AS address,
                s.kind, s.binding, s.exported, s.ordinal, s.forwarder,
                (SELECT COUNT(*) FROM imports i WHERE i.resolved_symbol_id = s.id) AS users,
                (SELECT f.id FROM functions f WHERE f.binary_id = s.binary_id AND f.address = s.address
                   AND (s.section IS NULL OR f.section = s.section) LIMIT 1) AS function_id
         FROM symbols s JOIN binaries b ON b.id = s.binary_id
         WHERE s.name LIKE ?1 ESCAPE '\\' OR s.demangled LIKE ?1 ESCAPE '\\'
         ORDER BY s.name = ?2 DESC, s.exported DESC, length(s.name), s.name LIMIT 300",
        &[&pat, &q],
    )?;
    let imported = rows(
        conn,
        "SELECT i.binary_id, b.name AS binary, i.library, i.name, i.version, i.weak,
                i.resolved_binary_id AS provider_id, p.name AS provider,
                CASE WHEN s.id IS NULL THEN NULL ELSE printf('%x', s.address) END AS address
         FROM imports i JOIN binaries b ON b.id = i.binary_id
         LEFT JOIN binaries p ON p.id = i.resolved_binary_id LEFT JOIN symbols s ON s.id = i.resolved_symbol_id
         WHERE i.name LIKE ?1 ESCAPE '\\'
         ORDER BY i.name = ?2 DESC, length(i.name), i.name, b.name LIMIT 300",
        &[&pat, &q],
    )?;
    Ok(json!({ "defined": defined, "imported": imported }))
}

fn users(conn: &Connection, symbol_id: i64) -> ApiResult {
    let symbol = one(
        conn,
        "SELECT s.id, s.name, s.version, s.binary_id, b.name AS binary, printf('%x', s.address) AS address
         FROM symbols s JOIN binaries b ON b.id = s.binary_id WHERE s.id = ?1",
        &[&symbol_id],
    )?;
    let users = rows(
        conn,
        "SELECT i.binary_id, b.name AS binary, i.library, i.name, i.version, i.weak, i.delay
         FROM imports i JOIN binaries b ON b.id = i.binary_id
         WHERE i.resolved_symbol_id = ?1 ORDER BY b.name COLLATE NOCASE",
        &[&symbol_id],
    )?;
    Ok(json!({ "symbol": symbol, "users": users }))
}

fn unresolved(conn: &Connection) -> ApiResult {
    let libraries = rows(
        conn,
        "SELECT b.id AS binary_id, b.name AS binary, d.library, d.kind, d.lookup
         FROM dependencies d JOIN binaries b ON b.id = d.binary_id
         WHERE d.resolved_id IS NULL AND d.lookup <> 'api-set'
         ORDER BY d.library COLLATE NOCASE, b.name COLLATE NOCASE",
        &[],
    )?;
    let imports = rows(
        conn,
        "SELECT i.binary_id, b.name AS binary, i.library, i.name, i.version,
                EXISTS (SELECT 1 FROM dependencies d WHERE d.binary_id = i.binary_id
                        AND d.library = i.library COLLATE NOCASE AND d.resolved_id IS NULL) AS library_missing
         FROM imports i JOIN binaries b ON b.id = i.binary_id
         WHERE i.resolved_symbol_id IS NULL AND i.weak = 0
           AND NOT (b.format LIKE 'pe%' AND (lower(i.library) LIKE 'api-ms-%' OR lower(i.library) LIKE 'ext-ms-%'))
         ORDER BY b.name COLLATE NOCASE, i.library COLLATE NOCASE, i.name LIMIT 5000",
        &[],
    )?;
    let skipped = one(
        conn,
        "SELECT (SELECT COUNT(*) FROM imports WHERE resolved_symbol_id IS NULL AND weak = 1) AS weak,
                (SELECT COUNT(*) FROM imports i JOIN binaries b ON b.id = i.binary_id
                 WHERE i.resolved_symbol_id IS NULL AND b.format LIKE 'pe%'
                   AND (lower(i.library) LIKE 'api-ms-%' OR lower(i.library) LIKE 'ext-ms-%')) AS api_set",
        &[],
    )?;
    Ok(json!({ "libraries": libraries, "imports": imports, "skipped": skipped }))
}

/// One read-only statement, with a row and time limit.
fn sql(conn: &Connection, q: &str) -> ApiResult {
    if q.is_empty() {
        return Err((400, "no query".into()));
    }
    let start = Instant::now();
    let deadline = start + SQL_TIME_LIMIT;
    conn.progress_handler(10_000, Some(move || Instant::now() > deadline))
        .map_err(db_err)?;
    let result = (|| {
        let mut st = conn.prepare(q).map_err(|e| (400, e.to_string()))?;
        let columns: Vec<String> = st.column_names().iter().map(|s| s.to_string()).collect();
        let mut out: Vec<Value> = Vec::new();
        let mut truncated = false;
        let mut rs = st.query([]).map_err(|e| (400, e.to_string()))?;
        while let Some(r) = rs.next().map_err(|e| (400, e.to_string()))? {
            if out.len() == SQL_MAX_ROWS {
                truncated = true;
                break;
            }
            let row: Vec<Value> = (0..columns.len())
                .map(|i| r.get_ref(i).map(value).unwrap_or(Value::Null))
                .collect();
            out.push(Value::Array(row));
        }
        Ok(
            json!({ "columns": columns, "rows": out, "truncated": truncated, "ms": start.elapsed().as_millis() as u64 }),
        )
    })();
    conn.progress_handler(0, None::<fn() -> bool>)
        .map_err(db_err)?;
    result.map_err(|(code, msg): (u16, String)| {
        if msg.contains("interrupted") {
            (
                400,
                format!(
                    "the query took longer than {} seconds and was stopped",
                    SQL_TIME_LIMIT.as_secs()
                ),
            )
        } else {
            (code, msg)
        }
    })
}

// ---------------------------------------------------------------------------
// Where a call's argument comes from
// ---------------------------------------------------------------------------

/// The arguments of the call to `callee` in a line of decompiled code, as
/// written (top-level commas), if the line calls it.
fn call_args(line: &str, callee: &str) -> Option<Vec<String>> {
    let mut from = 0;
    while let Some(i) = line[from..].find(callee) {
        let at = from + i;
        from = at + callee.len();
        // (A whole name: not the end of a longer one.)
        let before = line[..at].chars().last();
        if before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':') {
            continue;
        }
        let rest = &line[at + callee.len()..];
        let Some(rest) = rest.strip_prefix('(') else {
            continue;
        };
        let mut depth = 0i32;
        let mut cur = String::new();
        let mut args = Vec::new();
        for c in rest.chars() {
            match c {
                '(' | '[' | '{' => {
                    depth += 1;
                    cur.push(c);
                }
                ')' | ']' | '}' if depth == 0 => {
                    if !cur.trim().is_empty() || !args.is_empty() {
                        args.push(cur.trim().to_string());
                    }
                    return Some(args);
                }
                ')' | ']' | '}' => {
                    depth -= 1;
                    cur.push(c);
                }
                ',' if depth == 0 => {
                    args.push(cur.trim().to_string());
                    cur.clear();
                }
                _ => cur.push(c),
            }
        }
    }
    None
}

/// The C identifiers an expression reads (not the names it calls, not
/// types in casts, not member names after `.` or `->`).
fn idents_read(expr: &str) -> Vec<String> {
    const SKIP: &[&str] = &[
        "struct", "union", "enum", "const", "unsigned", "signed", "char", "short", "int", "long",
        "float", "double", "void", "int8_t", "int16_t", "int32_t", "int64_t", "uint8_t",
        "uint16_t", "uint32_t", "uint64_t", "size_t", "bool", "sizeof", "true", "false",
    ];
    let b = expr.as_bytes();
    let mut out: Vec<String> = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i] as char;
        if c.is_ascii_alphabetic() || c == '_' {
            let s = i;
            while i < b.len()
                && ((b[i] as char).is_ascii_alphanumeric()
                    || b[i] == b'_'
                    || (b[i] == b':' && b.get(i + 1) == Some(&b':'))
                    || (b[i] == b':' && i > 0 && b[i - 1] == b':'))
            {
                i += 1;
            }
            let w = &expr[s..i];
            let member =
                expr[..s].trim_end().ends_with('.') || expr[..s].trim_end().ends_with("->");
            let called = expr[i..].trim_start().starts_with('(');
            let in_cast = expr[..s].trim_end().ends_with('(')
                && expr[i..].trim_start().starts_with(['*', ')']);
            if !member
                && !called
                && !in_cast
                && !SKIP.contains(&w)
                && !w.contains("::")
                && !out.iter().any(|x| x == w)
            {
                out.push(w.to_string());
            }
        } else if c.is_ascii_digit() {
            while i < b.len() && ((b[i] as char).is_ascii_alphanumeric()) {
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    out
}

/// The lines of decompiled code that set a variable: assigned (`v = `,
/// `v += `, `v++`), its address passed on (`f(&v)`), or declared with a
/// value; (line number, text).
fn sets_of(text: &str, var: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let t = line.trim();
        if t.starts_with("//") {
            continue;
        }
        let mut hit = false;
        let mut from = 0;
        while let Some(i) = t[from..].find(var) {
            let at = from + i;
            from = at + var.len();
            let before = t[..at].chars().last();
            let after = t[at + var.len()..].chars().next();
            if before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
                || after.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
                || t[..at].ends_with("->")
            {
                continue;
            }
            let rest = t[at + var.len()..].trim_start();
            let assigned = (rest.starts_with('=') && !rest.starts_with("=="))
                || [
                    "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>=", "++", "--",
                ]
                .iter()
                .any(|op| rest.starts_with(op))
                || t[..at].trim_end().ends_with("++")
                || t[..at].trim_end().ends_with("--");
            let address = t[..at].ends_with('&') && !t[..at].ends_with("&&");
            if assigned || address {
                hit = true;
                break;
            }
        }
        if hit {
            out.push((n + 1, t.to_string()));
        }
    }
    out
}

/// Where the arguments of a call come from: the call at `site` (or the
/// first call to `callee`) in a function, its `arg`-th argument (all
/// without): the expression, the lines of the function that set each
/// variable in it, and for a parameter of the function, what each of
/// its callers passes there (one level up). From the decompiled code.
/// `/api/function/ID/arg_source?site=HEX|callee=NAME[&arg=N]`, MCP's
/// `argument_source`.
fn arg_source(conn: &Connection, id: i64, p: &Params, writable: bool) -> ApiResult {
    let code = |f: i64| -> Result<Value, (u16, String)> {
        kept_code(conn, f, "decompile", writable, || decompile(conn, f))
    };
    let v = code(id)?;
    let text = v["text"].as_str().unwrap_or("").to_string();
    let lines: Vec<&str> = text.lines().collect();
    // The call: by its address, or the callee's name.
    let site = p.text("site");
    let callee_q = p.text("callee");
    // (site, callee, its name as the code writes it: the name given, or
    // the qualified demangled one, or the symbol.)
    let calls: Vec<(i64, Option<i64>, String)> = {
        let mut st = conn
            .prepare(&format!(
                "SELECT c.site, c.callee_id, COALESCE(c.import_name, {}, ''), CASE WHEN {} IS NULL THEN f.demangled END
                 FROM calls c LEFT JOIN functions f ON f.id = c.callee_id
                 WHERE c.caller_id = ?1 ORDER BY c.site",
                super::funcs::label("f"),
                super::notes::user_name_sql("f")
            ))
            .map_err(db_err)?;
        st.query_map([id], |r| {
            let label: String = r.get(2)?;
            let dem: Option<String> = r.get(3)?;
            Ok((
                r.get(0)?,
                r.get(1)?,
                dem.map(|d| function_qualified_name(&d).to_string())
                    .unwrap_or(label),
            ))
        })
        .map_err(db_err)?
        .collect::<Result<_, _>>()
        .map_err(db_err)?
    };
    let chosen = if !site.trim().is_empty() {
        let a = i64::from_str_radix(site.trim().trim_start_matches("0x"), 16)
            .map_err(|_| (400, format!("site: '{site}' is not hexadecimal")))?;
        calls.iter().find(|c| c.0 == a).cloned()
    } else if !callee_q.trim().is_empty() {
        let q = callee_q.trim();
        calls
            .iter()
            .find(|c| c.2 == q)
            .or_else(|| calls.iter().find(|c| c.2.ends_with(&format!("::{q}"))))
            .or_else(|| calls.iter().find(|c| c.2.contains(q)))
            .cloned()
    } else {
        return Err((400, "give site (the call's address) or callee".into()));
    };
    let Some((call_site, _, callee_name)) = chosen else {
        return Err((
            404,
            "no such call in the function (function_info lists its calls)".into(),
        ));
    };
    // Its line: by the map of addresses to lines (the nearest before).
    let map: Vec<(u64, usize)> = v["map"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|x| {
            Some((
                u64::from_str_radix(x[0].as_str()?, 16).ok()?,
                x[1].as_u64()? as usize,
            ))
        })
        .collect();
    let line_no = map
        .iter()
        .filter(|(a, _)| *a <= call_site as u64)
        .max_by_key(|(a, _)| *a)
        .map(|x| x.1)
        .unwrap_or(0);
    // The name the code calls it by: the line's call with that name's end.
    let short = |n: &str| -> String {
        let n = n.split('(').next().unwrap_or(n);
        n.rsplit("::").next().unwrap_or(n).to_string()
    };
    let near: Vec<usize> = (line_no.saturating_sub(3)..(line_no + 4).min(lines.len() + 1))
        .filter(|&n| n >= 1)
        .collect();
    let mut found: Option<(usize, String, Vec<String>)> = None;
    for &n in std::iter::once(&line_no).chain(near.iter()) {
        let Some(l) = lines.get(n.wrapping_sub(1)) else {
            continue;
        };
        // (By the name, then by the last part of a qualified one.)
        for name in [callee_name.clone(), short(&callee_name)] {
            if let Some(i) = l
                .find(&format!("{name}("))
                .or_else(|| l.find(&format!("::{name}(")).map(|i| i + 2))
            {
                let start = l[..i]
                    .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == ':'))
                    .map_or(0, |j| j + 1);
                let full = &l[start..i + name.len()];
                if let Some(args) = call_args(l, full) {
                    found = Some((n, full.to_string(), args));
                    break;
                }
            }
        }
        if found.is_some() {
            break;
        }
    }
    let Some((at_line, shown, args)) = found else {
        return Err((
            404,
            format!(
                "the call to {callee_name} at {call_site:x} isn't on a line of its own in the decompiled code (line {line_no})"
            ),
        ));
    };
    let want: Option<usize> = p.text("arg").trim().parse().ok();
    // How many levels of callers: 1 (its callers), up to 3.
    let depth: usize = p.text("depth").trim().parse().unwrap_or(1).clamp(1, 3);
    let params = params_of(&text);
    let mut out_args = Vec::new();
    for (i, a) in args.iter().enumerate() {
        if want.is_some_and(|w| w != i + 1) {
            continue;
        }
        // The variables it reads, then those the lines setting them read
        // (`eax_2 = a2->f_0`: a2), a few steps, a dozen at most.
        let mut queue: std::collections::VecDeque<(String, Option<String>, usize)> =
            idents_read(a).into_iter().map(|v| (v, None, 0)).collect();
        let mut seen: Vec<String> = Vec::new();
        let mut sources = Vec::new();
        while let Some((var, via, step)) = queue.pop_front() {
            if seen.contains(&var) || seen.len() >= 12 {
                continue;
            }
            seen.push(var.clone());
            let param = params.iter().position(|p| *p == var);
            let set_lines: Vec<(usize, String)> = sets_of(&text, &var)
                .into_iter()
                .filter(|(n, _)| *n != at_line || !a.contains(&format!("&{var}")))
                .collect();
            if step < 3 && param.is_none() {
                for (_, t) in &set_lines {
                    if let Some(rhs) = assigned_from(t, &var) {
                        for w in idents_read(&rhs) {
                            if w != var {
                                queue.push_back((w, Some(var.clone()), step + 1));
                            }
                        }
                    }
                }
            }
            let sets: Vec<Value> = set_lines
                .into_iter()
                .map(|(n, t)| json!({ "line": n, "text": t }))
                .collect();
            let mut s = json!({ "name": var, "sets": sets });
            if let Some(v) = via {
                s["via"] = json!(v);
            }
            if let Some(k) = param {
                s["parameter"] = json!(k + 1);
                s["callers"] = json!(callers_pass(conn, id, k, depth, 20, writable));
            }
            sources.push(s);
        }
        out_args.push(json!({ "arg": i + 1, "expr": a, "sources": sources }));
    }
    Ok(json!({
        "function_id": id, "site": format!("{call_site:x}"), "callee": shown, "line": at_line,
        "text": lines.get(at_line.wrapping_sub(1)).map(|l| l.trim()), "args": out_args,
    }))
}

/// A function's parameters, by name, from its decompiled code's first line
/// with `(`.
fn params_of(text: &str) -> Vec<String> {
    let sig = text
        .lines()
        .find(|l| !l.starts_with("//") && l.contains('('))
        .unwrap_or("");
    sig.split_once('(')
        .map(|(_, r)| r.trim_end().trim_end_matches(')').to_string())
        .unwrap_or_default()
        .split(',')
        .map(|p| {
            p.trim()
                .rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .next()
                .unwrap_or("")
                .to_string()
        })
        .collect()
}

/// What a line that sets `var` assigns it (`var = a2->f_0;`, `T var =
/// x + 1;`, `var += n;`): the expression; None for `var++` and an address
/// passed on.
fn assigned_from(line: &str, var: &str) -> Option<String> {
    let mut from = 0;
    while let Some(i) = line[from..].find(var) {
        let at = from + i;
        from = at + var.len();
        let before = line[..at].chars().last();
        let after = line[at + var.len()..].chars().next();
        if before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '>')
            || after.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            continue;
        }
        let rest = line[at + var.len()..].trim_start();
        for op in [
            "<<=", ">>=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "=",
        ] {
            if let Some(r) = rest.strip_prefix(op)
                && !(op == "=" && r.starts_with('='))
            {
                return Some(r.trim().trim_end_matches(';').trim().to_string());
            }
        }
    }
    None
}

/// What each caller of function `id` passes for its parameter `k`: the
/// call, its line and the argument; with `depth` above 1, where the
/// argument is a parameter of that caller, what its callers pass there
/// in turn (`up`). At most `limit` callers (fewer further up).
fn callers_pass(
    conn: &Connection,
    id: i64,
    k: usize,
    depth: usize,
    limit: usize,
    writable: bool,
) -> Vec<Value> {
    let code = |f: i64| -> Result<Value, (u16, String)> {
        kept_code(conn, f, "decompile", writable, || decompile(conn, f))
    };
    let short = |n: &str| -> String {
        let n = n.split('(').next().unwrap_or(n);
        n.rsplit("::").next().unwrap_or(n).to_string()
    };
    let rows: Vec<(i64, i64, String)> = conn
        .prepare(&format!(
            "SELECT c.caller_id, c.site, {} FROM calls c JOIN functions f ON f.id = c.caller_id WHERE c.callee_id = ?1 ORDER BY c.site LIMIT {limit}",
            super::funcs::label("f")
        ))
        .and_then(|mut st| {
            st.query_map([id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<Result<Vec<_>, _>>()
        })
        .unwrap_or_default();
    let me: String = conn
        .query_row(
            &format!(
                "SELECT {}, CASE WHEN {} IS NULL THEN f.demangled END FROM functions f WHERE f.id = ?1",
                super::funcs::label("f"),
                super::notes::user_name_sql("f")
            ),
            [id],
            |r| {
                let l: String = r.get(0)?;
                let d: Option<String> = r.get(1)?;
                Ok(d.map(|d| function_qualified_name(&d).to_string()).unwrap_or(l))
            },
        )
        .unwrap_or_default();
    let mut out = Vec::new();
    for (caller, csite, cname) in rows {
        let Ok(cv) = code(caller) else { continue };
        let ctext = cv["text"].as_str().unwrap_or("");
        let cmap: Vec<(u64, usize)> = cv["map"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|x| {
                Some((
                    u64::from_str_radix(x[0].as_str()?, 16).ok()?,
                    x[1].as_u64()? as usize,
                ))
            })
            .collect();
        let ln = cmap
            .iter()
            .filter(|(a, _)| *a <= csite as u64)
            .max_by_key(|(a, _)| *a)
            .map(|x| x.1)
            .unwrap_or(0);
        let clines: Vec<&str> = ctext.lines().collect();
        let mut got = None;
        for n in [ln, ln + 1, ln.saturating_sub(1), ln + 2] {
            let Some(l) = clines.get(n.wrapping_sub(1)) else {
                continue;
            };
            for name in [me.clone(), short(&me)] {
                if let Some(i) = l.find(&format!("{name}(")) {
                    let start = l[..i]
                        .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == ':'))
                        .map_or(0, |j| j + 1);
                    if let Some(a) = call_args(l, &l[start..i + name.len()]) {
                        got = Some((
                            n,
                            a.get(k).cloned().unwrap_or_default(),
                            l.trim().to_string(),
                        ));
                        break;
                    }
                }
            }
            if got.is_some() {
                break;
            }
        }
        let mut entry = json!({ "function_id": caller, "function": cname, "site": format!("{csite:x}"),
                                "line": got.as_ref().map(|g| g.0), "passes": got.as_ref().map(|g| g.1.clone()),
                                "text": got.as_ref().map(|g| g.2.clone()) });
        // Further up: the caller's own parameters it passes.
        if depth > 1
            && caller != id
            && let Some((_, passes, _)) = &got
        {
            let cparams = params_of(ctext);
            let up: Vec<Value> = idents_read(passes)
                .into_iter()
                .filter_map(|v| {
                    let j = cparams.iter().position(|p| *p == v)?;
                    Some(json!({ "name": v, "parameter": j + 1,
                                 "callers": callers_pass(conn, caller, j, depth - 1, 5, writable) }))
                })
                .collect();
            if !up.is_empty() {
                entry["up"] = json!(up);
            }
        }
        out.push(entry);
    }
    out
}

/// Callers and what they pass, indented by `indent`, and further up.
fn callers_text(out: &mut String, callers: &Value, indent: usize) {
    for c in callers.as_array().into_iter().flatten() {
        out.push_str(&format!(
            "{:indent$}{} (id {}, call at {}) passes {}\n",
            "",
            c["function"].as_str().unwrap_or(""),
            c["function_id"],
            c["site"].as_str().unwrap_or(""),
            c["passes"].as_str().unwrap_or("?")
        ));
        for u in c["up"].as_array().into_iter().flatten() {
            out.push_str(&format!(
                "{:w$}{}: its parameter {}\n",
                "",
                u["name"].as_str().unwrap_or(""),
                u["parameter"],
                w = indent + 2
            ));
            callers_text(out, &u["callers"], indent + 4);
        }
    }
}

/// `arg_source` as text.
pub(crate) fn arg_source_text(v: &Value) -> String {
    let mut out = format!("line {}: {}\n", v["line"], v["text"].as_str().unwrap_or(""));
    for a in v["args"].as_array().into_iter().flatten() {
        out.push_str(&format!(
            "\nargument {} of {}: {}\n",
            a["arg"],
            v["callee"].as_str().unwrap_or(""),
            a["expr"].as_str().unwrap_or("")
        ));
        let srcs = a["sources"].as_array().cloned().unwrap_or_default();
        if srcs.is_empty() {
            out.push_str("  (a constant)\n");
        }
        for s in srcs {
            let name = s["name"].as_str().unwrap_or("");
            let via = s["via"]
                .as_str()
                .map(|v| format!(" (read setting {v})"))
                .unwrap_or_default();
            match s["parameter"].as_u64() {
                Some(k) => out.push_str(&format!("  {name}{via}: parameter {k} of the function\n")),
                None if s["sets"].as_array().is_none_or(Vec::is_empty) => out.push_str(&format!(
                    "  {name}: not set in the function (a global, or set before)\n"
                )),
                None => out.push_str(&format!("  {name}{via}:\n")),
            }
            for l in s["sets"].as_array().into_iter().flatten() {
                out.push_str(&format!(
                    "    line {}: {}\n",
                    l["line"],
                    l["text"].as_str().unwrap_or("")
                ));
            }
            callers_text(&mut out, &s["callers"], 4);
        }
    }
    out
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
        let got: Vec<(u64, String)> = super::compilable_sized(&names, &sized).iter().map(|s| (s.0, s.2.clone())).collect();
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
        conn.execute_batch(include_str!("schema.sql")).unwrap();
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
        let doc = include_str!("../../docs/api.md");
        let src = include_str!("serve.rs");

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
