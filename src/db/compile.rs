//! The viewer's Compiler tab: source code compiled on a compile server
//! (`tools/compile-mcp`, or any MCP server with the same tools), shown as
//! the compiler's assembly, or disassembled and decompiled by Kire,
//! each line tied to the source line it came from (like Compiler
//! Explorer).
//!
//! Compile servers come from `db serve --compile-server URL` and from a
//! file of the user's (`compile-servers.json` in the configuration
//! directory), which the page can change.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;

use serde_json::{Value, json};

type ApiResult = Result<Value, (u16, String)>;

#[derive(Clone, Debug)]
pub struct CompileServer {
    pub name: String,
    pub url: String,
    pub token: Option<String>,
    /// Given on the command line (not in the file; can't be removed).
    pub cli: bool,
}

static CLI: OnceLock<Vec<CompileServer>> = OnceLock::new();

/// `--compile-server [NAME=]URL`; the token from `COMPILE_MCP_TOKEN`.
pub fn set_cli(specs: &[String]) {
    let token = std::env::var("COMPILE_MCP_TOKEN")
        .ok()
        .filter(|t| !t.is_empty());
    let list = specs
        .iter()
        .map(|s| {
            let (name, url) = match s.split_once('=') {
                Some((n, u)) if !n.contains('/') && !n.contains(':') => {
                    (n.to_string(), u.to_string())
                }
                _ => (host_of(s), s.clone()),
            };
            CompileServer {
                name,
                url: normalize(&url),
                token: token.clone(),
                cli: true,
            }
        })
        .collect();
    let _ = CLI.set(list);
}

fn host_of(url: &str) -> String {
    let rest = url.split("://").nth(1).unwrap_or(url);
    rest.split('/').next().unwrap_or(rest).to_string()
}

/// `host:8765` -> `http://host:8765/mcp`.
fn normalize(url: &str) -> String {
    let mut u = url.trim().trim_end_matches('/').to_string();
    if !u.contains("://") {
        u = format!("http://{u}");
    }
    for s in ["/mcp", "/sse"] {
        if let Some(x) = u.strip_suffix(s) {
            u = x.to_string();
        }
    }
    format!("{u}/mcp")
}

/// Where the user's list of compile servers is kept.
fn config_file() -> Option<PathBuf> {
    // (`RSOBJDUMP_COMPILE_SERVERS`: its name before the rename.)
    if let Some(p) = crate::switches::var_os("KIRE_COMPILE_SERVERS")
        .or_else(|| std::env::var_os("RSOBJDUMP_COMPILE_SERVERS"))
    {
        return Some(PathBuf::from(p));
    }
    let base = if cfg!(windows) {
        std::env::var_os("APPDATA").map(PathBuf::from)
    } else if cfg!(target_os = "macos") {
        std::env::var_os("HOME").map(|h| PathBuf::from(h).join("Library/Application Support"))
    } else {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
    }?;
    Some(base.join("rsobjdump").join("compile-servers.json"))
}

fn file_servers() -> Vec<CompileServer> {
    let Some(p) = config_file() else {
        return Vec::new();
    };
    let Ok(text) = std::fs::read_to_string(&p) else {
        return Vec::new();
    };
    let v: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
    v["servers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|s| {
            Some(CompileServer {
                name: s["name"].as_str()?.to_string(),
                url: normalize(s["url"].as_str()?),
                token: s["token"]
                    .as_str()
                    .map(str::to_string)
                    .filter(|t| !t.is_empty()),
                cli: false,
            })
        })
        .collect()
}

fn save_file_servers(list: &[CompileServer]) -> Result<(), String> {
    let p = config_file().ok_or("no configuration directory (set HOME)")?;
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
    }
    let v = json!({ "servers": list.iter().map(|s| json!({ "name": s.name, "url": s.url, "token": s.token })).collect::<Vec<_>>() });
    let text = serde_json::to_string_pretty(&v).unwrap_or_default();
    std::fs::write(&p, text).map_err(|e| format!("{}: {e}", p.display()))?;
    // The tokens: for the user only.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

pub fn servers() -> Vec<CompileServer> {
    let mut v: Vec<CompileServer> = CLI.get().cloned().unwrap_or_default();
    for s in file_servers() {
        if !v.iter().any(|x| x.name == s.name) {
            v.push(s);
        }
    }
    v
}

/// A compile server by name (from the command line or the user's file),
/// or by its URL (`host:8765`; the token from `COMPILE_MCP_TOKEN`).
pub(crate) fn server_spec(spec: &str) -> Result<CompileServer, String> {
    if let Some(s) = servers().into_iter().find(|s| s.name == spec) {
        return Ok(s);
    }
    if spec.contains(':') || spec.contains('/') || spec.contains('.') {
        return Ok(CompileServer {
            name: host_of(spec),
            url: normalize(spec),
            token: std::env::var("COMPILE_MCP_TOKEN")
                .ok()
                .filter(|t| !t.is_empty()),
            cli: true,
        });
    }
    Err(format!(
        "no compile server called {spec:?} (give its URL, or add it on the viewer's Compiler tab)"
    ))
}

fn server(name: &str) -> Result<CompileServer, (u16, String)> {
    servers()
        .into_iter()
        .find(|s| s.name == name)
        .ok_or_else(|| (404, format!("no compile server called {name:?}")))
}

pub fn list_json() -> Value {
    json!({
        "servers": servers().iter().map(|s| json!({ "name": s.name, "url": s.url, "token": s.token.is_some(), "fixed": s.cli })).collect::<Vec<_>>(),
        "file": config_file().map(|p| p.display().to_string()),
    })
}

pub fn add_server(body: &Value) -> ApiResult {
    let name = body["name"].as_str().unwrap_or("").trim().to_string();
    let url = body["url"].as_str().unwrap_or("").trim().to_string();
    if url.is_empty() {
        return Err((400, "give the server's address (http://host:8765)".into()));
    }
    let name = if name.is_empty() { host_of(&url) } else { name };
    if CLI.get().is_some_and(|c| c.iter().any(|s| s.name == name)) {
        return Err((400, format!("{name} is given on the command line")));
    }
    let token = body["token"]
        .as_str()
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_string);
    let mut list = file_servers();
    let keep_token = list
        .iter()
        .find(|s| s.name == name)
        .and_then(|s| s.token.clone());
    list.retain(|s| s.name != name);
    list.push(CompileServer {
        name,
        url: normalize(&url),
        // An empty token field keeps the one it had.
        token: token.or(keep_token),
        cli: false,
    });
    save_file_servers(&list).map_err(|m| (500, m))?;
    Ok(list_json())
}

pub fn remove_server(name: &str) -> ApiResult {
    let mut list = file_servers();
    let before = list.len();
    list.retain(|s| s.name != name);
    if list.len() == before {
        return Err((
            404,
            format!("no compile server called {name:?} in the file"),
        ));
    }
    save_file_servers(&list).map_err(|m| (500, m))?;
    Ok(list_json())
}

// ---------------------------------------------------------------------------
// MCP over HTTP
// ---------------------------------------------------------------------------

pub(crate) struct Client {
    url: String,
    token: Option<String>,
    session: Option<String>,
    agent: ureq::Agent,
    next_id: u64,
}

impl Client {
    pub(crate) fn connect(s: &CompileServer) -> Result<Client, String> {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_connect(Some(Duration::from_secs(10)))
            .timeout_recv_response(Some(Duration::from_secs(900)))
            .http_status_as_error(false)
            .build()
            .into();
        let mut c = Client {
            url: s.url.clone(),
            token: s.token.clone(),
            session: None,
            agent,
            next_id: 1,
        };
        c.rpc(
            "initialize",
            json!({ "protocolVersion": "2025-06-18", "capabilities": {},
                    "clientInfo": { "name": "kire", "version": env!("KIRE_VERSION") } }),
        )?;
        c.notify("notifications/initialized")?;
        Ok(c)
    }

    fn post(&mut self, msg: &Value) -> Result<Option<Value>, String> {
        // A connection dropped (the server busy with other compiles):
        // sent again, a few times, before it counts as an error.
        let mut tries = 0;
        let mut resp = loop {
            let mut req = self
                .agent
                .post(&self.url)
                .header("Content-Type", "application/json")
                .header("Accept", "application/json, text/event-stream");
            if let Some(t) = &self.token {
                req = req.header("Authorization", &format!("Bearer {t}"));
            }
            if let Some(s) = &self.session {
                req = req.header("Mcp-Session-Id", s);
            }
            match req.send(msg.to_string()) {
                Ok(r) => break r,
                Err(e) => {
                    let transient = matches!(e, ureq::Error::Io(_) | ureq::Error::ConnectionFailed);
                    tries += 1;
                    if !transient || tries >= 4 {
                        return Err(format!("{}: {e}", self.url));
                    }
                    std::thread::sleep(std::time::Duration::from_millis(250 << tries));
                }
            }
        };
        let status = resp.status().as_u16();
        if let Some(s) = resp
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
        {
            self.session = Some(s.to_string());
        }
        let ctype = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let body = resp
            .body_mut()
            .with_config()
            .limit(256 << 20)
            .read_to_string()
            .map_err(|e| format!("{}: {e}", self.url))?;
        if status == 401 || status == 403 {
            return Err(format!(
                "{} refused the request (HTTP {status}): check the token",
                self.url
            ));
        }
        if !(200..300).contains(&status) {
            let msg = serde_json::from_str::<Value>(&body)
                .ok()
                .and_then(|v| v["error"]["message"].as_str().map(str::to_string))
                .unwrap_or(body);
            return Err(format!("{}: HTTP {status}: {msg}", self.url));
        }
        if body.trim().is_empty() {
            return Ok(None);
        }
        if ctype.starts_with("text/event-stream") {
            // The response among the events: the last JSON-RPC response.
            let mut last = None;
            for block in body.split("\n\n") {
                let data: Vec<&str> = block
                    .lines()
                    .filter_map(|l| l.strip_prefix("data:"))
                    .map(str::trim_start)
                    .collect();
                if let Ok(v) = serde_json::from_str::<Value>(&data.join("\n"))
                    && v.get("id").is_some()
                {
                    last = Some(v);
                }
            }
            return Ok(last);
        }
        serde_json::from_str(&body)
            .map(Some)
            .map_err(|e| format!("{}: not JSON: {e}", self.url))
    }

    fn rpc(&mut self, method: &str, params: Value) -> Result<Value, String> {
        let id = self.next_id;
        self.next_id += 1;
        let v = self
            .post(&json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }))?
            .ok_or_else(|| format!("{}: no answer to {method}", self.url))?;
        if let Some(e) = v.get("error") {
            return Err(format!(
                "{}: {}",
                self.url,
                e["message"].as_str().unwrap_or("error")
            ));
        }
        Ok(v["result"].clone())
    }

    fn notify(&mut self, method: &str) -> Result<(), String> {
        self.post(&json!({ "jsonrpc": "2.0", "method": method }))
            .map(|_| ())
    }

    /// A tool's result: (structured content, text, is an error).
    pub(crate) fn tool(
        &mut self,
        name: &str,
        args: Value,
    ) -> Result<(Value, String, bool), String> {
        let r = self.rpc("tools/call", json!({ "name": name, "arguments": args }))?;
        let text = r["content"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|c| c["text"].as_str())
            .collect::<Vec<_>>()
            .join("\n");
        let data = match r.get("structuredContent") {
            Some(v) if !v.is_null() => v.clone(),
            // Servers without structured content: the text may be JSON.
            _ => serde_json::from_str(&text).unwrap_or(Value::Null),
        };
        Ok((data, text, r["isError"].as_bool().unwrap_or(false)))
    }

    /// A whole output file, in parts.
    pub(crate) fn file(&mut self, build: &str, file: &str) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        loop {
            let (d, text, err) = self.tool(
                "get_output",
                json!({ "build_id": build, "file": file, "offset": out.len(), "encoding": "base64" }),
            )?;
            if err {
                return Err(text);
            }
            let b = d["base64"].as_str().ok_or("get_output: no data")?;
            let part = base64_decode(b).ok_or("get_output: bad base64")?;
            if part.is_empty() {
                break;
            }
            out.extend(part);
            if !d["more"].as_bool().unwrap_or(false) || out.len() > 512 << 20 {
                break;
            }
        }
        Ok(out)
    }
}

fn client(name: &str) -> Result<Client, (u16, String)> {
    let s = server(name)?;
    Client::connect(&s).map_err(|m| (502, m))
}

pub fn toolchains(name: &str) -> ApiResult {
    let mut c = client(name)?;
    let (d, text, err) = c.tool("list_toolchains", json!({})).map_err(|m| (502, m))?;
    if err {
        return Err((502, text));
    }
    Ok(d)
}

// ---------------------------------------------------------------------------
// Compiling
// ---------------------------------------------------------------------------

/// What the page shows: each output line, the source line it came from
/// (if any), and the instruction address (for disassembly).
struct Out {
    lines: Vec<(String, Option<u32>, Option<u64>)>,
}

impl Out {
    fn push(&mut self, text: impl Into<String>, line: Option<u32>, addr: Option<u64>) {
        self.lines.push((text.into(), line, addr));
    }
}

/// Compile `body.source` on `body.server` and show it as `body.mode`:
/// "asm" (the compiler's assembly), "disasm" or "decompiled" (kire's,
/// of the program or object file it makes).
pub fn compile(body: &Value) -> ApiResult {
    let name = body["server"].as_str().unwrap_or("");
    let source = body["source"].as_str().unwrap_or("");
    if source.trim().is_empty() {
        return Err((400, "nothing to compile".into()));
    }
    let lang = if body["language"].as_str() == Some("c++") {
        "c++"
    } else {
        "c"
    };
    let src_name = if lang == "c++" {
        "example.cpp"
    } else {
        "example.c"
    };
    let mode = body["mode"].as_str().unwrap_or("asm");
    let mut args = json!({
        "sources": [{ "name": src_name, "content": source }],
        "language": lang,
        "optimization": body["optimization"].as_str().unwrap_or("2"),
        "debug": true,
        "name": "example",
    });
    for k in ["toolchain", "arch", "std", "target"] {
        if let Some(v) = body[k].as_str().filter(|v| !v.is_empty()) {
            args[k] = json!(v);
        }
    }
    if let Some(f) = body["flags"].as_str() {
        let flags: Vec<&str> = f.split_whitespace().collect();
        if !flags.is_empty() {
            args["flags"] = json!(flags);
        }
    }
    let intel = body["syntax"].as_str() != Some("att");
    let mut c = client(name)?;
    let started = std::time::Instant::now();
    // Assembly from the compiler; otherwise a program (or, if it doesn't
    // link, an object file) for kire.
    let attempts: Vec<&str> = match mode {
        "asm" => vec!["asm"],
        _ if body["object"].as_bool() == Some(true) => vec!["object"],
        _ => vec!["exe", "object"],
    };
    let mut res = Value::Null;
    let mut first_err: Option<Value> = None;
    for kind in &attempts {
        let mut a = args.clone();
        a["output"] = json!(kind);
        if *kind == "asm" {
            a["asm_syntax"] = json!(if intel { "intel" } else { "att" });
        }
        let (d, text, _) = c.tool("compile", a).map_err(|m| (502, m))?;
        if d.is_null() {
            return Err((502, text));
        }
        if d["ok"].as_bool() == Some(true) {
            res = d;
            break;
        }
        // Not linked (no main, say): the object file still shows the code.
        if first_err.is_none() {
            first_err = Some(d.clone());
        }
        res = d;
    }
    let ok = res["ok"].as_bool() == Some(true);
    let mut reply = json!({
        "ok": ok,
        "build_id": res["build_id"],
        "toolchain": res["toolchain"],
        "arch": res["arch"],
        "output": res["output"],
        "steps": res["steps"],
        "outputs": res["outputs"].as_array().map(|a| a.iter().map(|o| {
            // Not the inline text (the lines below are what to show).
            let mut o = o.clone();
            if let Some(m) = o.as_object_mut() {
                m.remove("text");
                m.remove("url");
            }
            o
        }).collect::<Vec<_>>()),
        "mode": mode,
    });
    if !ok {
        reply["steps"] = first_err
            .map(|e| e["steps"].clone())
            .unwrap_or(res["steps"].clone());
        reply["seconds"] = json!(started.elapsed().as_secs_f64());
        return Ok(reply);
    }
    // A link that failed first and an object file that worked: say so.
    if attempts.len() > 1 && res["output"].as_str() == Some("object") {
        reply["note"] = json!("It didn't link (no main?), so this is the object file.");
    }
    let build = res["build_id"].as_str().unwrap_or("").to_string();
    let outputs: Vec<(String, String)> = res["outputs"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|o| {
            Some((
                o["name"].as_str()?.to_string(),
                o["kind"].as_str().unwrap_or("").to_string(),
            ))
        })
        .collect();
    let family = match body["family"].as_str() {
        Some(f) if !f.is_empty() => f.to_string(),
        _ => toolchain_family(&mut c, res["toolchain"].as_str().unwrap_or("")),
    };
    let mut out = Out { lines: Vec::new() };
    match mode {
        "asm" => {
            let (file, _) = outputs
                .iter()
                .find(|(n, k)| k == "text" || n.ends_with(".s") || n.ends_with(".asm"))
                .ok_or((502, "the compiler made no assembly".to_string()))?;
            let bytes = c.file(&build, file).map_err(|m| (502, m))?;
            let text = String::from_utf8_lossy(&bytes);
            if family == "msvc" {
                filter_msvc(&text, &mut out);
            } else {
                filter_gas(&text, src_name, &mut out);
            }
        }
        _ => {
            let (file, _) = outputs
                .iter()
                .find(|(_, k)| matches!(k.as_str(), "ELF" | "PE" | "Mach-O" | "COFF"))
                .ok_or((502, "the compiler made no binary".to_string()))?;
            let data = c.file(&build, file).map_err(|m| (502, m))?;
            // The PDB of an MSVC program, for its line numbers.
            let pdb = outputs
                .iter()
                .find(|(n, _)| n.to_ascii_lowercase().ends_with(".pdb") && n != "vc.pdb")
                .map(|(n, _)| (n.clone(), c.file(&build, n)))
                .and_then(|(n, r)| r.ok().map(|d| (n, d)));
            let shown = show_binary(
                &ShowBinary {
                    file,
                    data: &data,
                    pdb,
                    src_name,
                    source,
                },
                mode,
                intel,
                &mut out,
            )
                .map_err(|m| (500, m))?;
            reply["functions"] = shown;
        }
    }
    reply["lines"] = Value::Array(
        out.lines
            .iter()
            .map(|(t, l, a)| json!([t, l, a.map(|a| format!("{a:x}"))]))
            .collect(),
    );
    reply["seconds"] = json!(started.elapsed().as_secs_f64());
    Ok(reply)
}

fn toolchain_family(c: &mut Client, id: &str) -> String {
    c.tool("list_toolchains", json!({}))
        .ok()
        .and_then(|(d, _, _)| {
            d["toolchains"]
                .as_array()?
                .iter()
                .find(|t| t["id"].as_str() == Some(id))
                .and_then(|t| t["family"].as_str().map(str::to_string))
        })
        .unwrap_or_default()
}

/// GNU assembler output (gcc, clang) as Compiler Explorer shows it: the
/// code and the data it uses, without directives and debug sections, and
/// each instruction with the source line its `.loc` gives.
fn filter_gas(text: &str, src_name: &str, out: &mut Out) {
    let mut main_files: Vec<u32> = Vec::new();
    // Labels something refers to (jump targets, data the code uses).
    let mut used: std::collections::HashSet<String> = std::collections::HashSet::new();
    let lines: Vec<&str> = text.lines().collect();
    {
        // Only what the code and its data use, not the debug sections.
        let mut debug = false;
        for l in &lines {
            let t = l.trim();
            if let Some(rest) = t.strip_prefix(".section") {
                let n = rest.trim().split([',', ' ']).next().unwrap_or("");
                debug =
                    n.starts_with(".debug") || n.starts_with(".note") || n.starts_with("__DWARF");
                continue;
            }
            if matches!(t, ".text" | ".data" | ".bss") {
                debug = false;
            }
            if debug || t.ends_with(':') || (t.starts_with('.') && !is_data(t)) {
                continue;
            }
            for w in t.split(|c: char| !(c.is_alphanumeric() || c == '_' || c == '.' || c == '$')) {
                if w.starts_with(".L") || w.starts_with("Ltmp") || w.starts_with("LBB") {
                    used.insert(w.to_string());
                }
            }
        }
    }
    let mut in_debug = false;
    let mut cur: Option<u32> = None;
    for l in lines {
        let t = l.trim();
        if t.is_empty() {
            continue;
        }
        // Sections: skip the debug ones.
        if let Some(rest) = t.strip_prefix(".section") {
            let n = rest.trim().split([',', ' ']).next().unwrap_or("");
            in_debug =
                n.starts_with(".debug") || n.starts_with(".note") || n.starts_with("__DWARF");
            continue;
        }
        if matches!(t, ".text" | ".data" | ".bss") || t.starts_with(".text\t") {
            in_debug = false;
            continue;
        }
        if in_debug {
            continue;
        }
        if let Some(rest) = t.strip_prefix(".file") {
            // `.file 1 "dir" "example.c"` or `.file 1 "example.c"`.
            let mut it = rest.split_whitespace();
            if let Some(n) = it.next().and_then(|n| n.parse::<u32>().ok())
                && rest.contains(src_name)
            {
                main_files.push(n);
            }
            continue;
        }
        if let Some(rest) = t.strip_prefix(".loc") {
            let mut it = rest.split_whitespace();
            let f = it.next().and_then(|n| n.parse::<u32>().ok());
            let line = it.next().and_then(|n| n.parse::<u32>().ok());
            cur = match (f, line) {
                (Some(f), Some(l))
                    if l > 0 && (main_files.contains(&f) || main_files.is_empty() && f == 1) =>
                {
                    Some(l)
                }
                _ => None,
            };
            continue;
        }
        if t.starts_with('#') || t.starts_with("//") || t.starts_with(';') {
            continue;
        }
        if let Some(label) = t.strip_suffix(':')
            && !label.contains(char::is_whitespace)
        {
            // Local labels nothing uses (.LFB0, .Ltmp3) are noise.
            if (label.starts_with(".L") || label.starts_with("Ltmp")) && !used.contains(label) {
                continue;
            }
            out.push(format!("{label}:"), None, None);
            continue;
        }
        if t.starts_with('.') {
            if is_data(t) {
                out.push(format!("        {}", t.replace('\t', " ")), None, None);
            }
            continue;
        }
        // An instruction (strip trailing comments).
        let ins = t.split(" #").next().unwrap_or(t).trim_end();
        out.push(format!("        {}", ins.replace('\t', " ")), cur, None);
    }
}

fn is_data(t: &str) -> bool {
    let d = t.split_whitespace().next().unwrap_or("");
    matches!(
        d,
        ".string"
            | ".ascii"
            | ".asciz"
            | ".byte"
            | ".short"
            | ".value"
            | ".long"
            | ".int"
            | ".quad"
            | ".zero"
            | ".word"
            | ".hword"
            | ".xword"
            | ".float"
            | ".double"
            | ".single"
    )
}

/// MSVC's listing (`/FAs`): `; 12   : source` lines set the line; code,
/// labels and PROC/ENDP stay; the rest (declarations, comments) goes.
fn filter_msvc(text: &str, out: &mut Out) {
    let mut cur: Option<u32> = None;
    for l in text.lines() {
        let t = l.trim_end();
        let s = t.trim_start();
        if s.is_empty() {
            continue;
        }
        if let Some(rest) = s.strip_prefix(';') {
            // `; 12   : int f(int x)`
            let rest = rest.trim_start();
            if let Some((n, _)) = rest.split_once(':')
                && let Ok(n) = n.trim().parse::<u32>()
            {
                cur = Some(n);
            }
            continue;
        }
        let first = s.split_whitespace().next().unwrap_or("");
        let up = first.to_ascii_uppercase();
        if matches!(
            up.as_str(),
            "PUBLIC"
                | "EXTRN"
                | "INCLUDELIB"
                | "INCLUDE"
                | "TITLE"
                | "END"
                | ".686P"
                | ".XMM"
                | ".MODEL"
                | "INCLUDE_LISTING"
                | "COMM"
                | "ALIGN"
        ) || first.starts_with('.')
        {
            continue;
        }
        let second = s.split_whitespace().nth(1).unwrap_or("");
        if matches!(second, "SEGMENT" | "ENDS") {
            continue;
        }
        if matches!(second, "PROC" | "ENDP") {
            out.push(
                s.split_whitespace().collect::<Vec<_>>().join(" "),
                None,
                None,
            );
            if second == "ENDP" {
                cur = None;
            }
            continue;
        }
        if s.ends_with(':') && !s.contains(char::is_whitespace) {
            out.push(s.to_string(), None, None);
            continue;
        }
        out.push(format!("        {}", s.replace('\t', " ")), cur, None);
    }
}

struct ShowBinary<'a> {
    file: &'a str,
    data: &'a [u8],
    pdb: Option<(String, Vec<u8>)>,
    src_name: &'a str,
    source: &'a str,
}

/// Disassemble or decompile the functions of the program (or object file)
/// whose code comes from the source file; returns them for the page's
/// list, with scores against the source for decompiled ones.
fn show_binary(
    input: &ShowBinary,
    mode: &str,
    intel: bool,
    out: &mut Out,
) -> Result<Value, String> {
    let ShowBinary {
        file,
        data,
        pdb,
        src_name,
        source,
    } = input;
    let file = *file;
    let data = *data;
    let src_name = *src_name;
    let source = *source;
    // On disk, for the debug information (a PDB is found next to it).
    let dir = std::env::temp_dir().join(format!(
        "kire-compile-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let cleanup = Cleanup(dir.clone());
    let path = dir.join(file.rsplit('/').next().unwrap_or(file));
    std::fs::write(&path, data).map_err(|e| e.to_string())?;
    let pdb_path = pdb.as_ref().map(|(n, d)| {
        let p = dir.join(n.rsplit('/').next().unwrap_or(n));
        let _ = std::fs::write(&p, d);
        p
    });
    let obj = crate::model::Obj::parse(file, data).map_err(|e| format!("{file}: {e}"))?;
    let search = crate::debuginfo::Search {
        file: pdb_path.clone(),
        ..Default::default()
    };
    let debug = if pdb_path.is_some() {
        crate::debuginfo::find(&obj, &path, &search).1
    } else {
        None
    };
    let own;
    let lines = match debug.as_ref().and_then(|d| d.lines.as_ref()) {
        Some(l) => Some(l),
        None => {
            own = obj.file.as_ref().and_then(crate::lines::LineInfo::load);
            own.as_ref()
        }
    };
    let found = crate::functions::find(&obj, false, debug.as_ref());
    let is_main = |f: &str| {
        let f = f.replace('\\', "/");
        f == src_name || f.ends_with(&format!("/{src_name}"))
    };
    // The functions whose code the source file has lines in.
    let mut funcs: Vec<(&crate::functions::Function, Vec<(u64, u32)>)> = Vec::new();
    for f in found
        .list
        .iter()
        .filter(|f| f.size > 0 && f.import.is_none())
    {
        let rows: Vec<(u64, u32)> = match lines {
            Some(l) => l
                .rows_in(f.address, f.end())
                .into_iter()
                .map(|(a, file, line)| (a, if is_main(file) { line } else { 0 }))
                .collect(),
            None => Vec::new(),
        };
        if rows.iter().any(|r| r.1 > 0) {
            funcs.push((f, rows));
        }
    }
    if funcs.is_empty() {
        // No line information (or none for this file): an object file's
        // functions are all the source's.
        if obj.relocatable {
            for f in found
                .list
                .iter()
                .filter(|f| f.size > 0 && f.import.is_none())
            {
                funcs.push((f, Vec::new()));
            }
        } else {
            return Err("no line information ties the program's code to the source (compiled without debug information?)".into());
        }
    }
    let line_at = |rows: &[(u64, u32)], a: u64| -> Option<u32> {
        let i = rows.partition_point(|r| r.0 <= a);
        rows.get(i.checked_sub(1)?).map(|r| r.1).filter(|&l| l > 0)
    };
    let names: Vec<(u64, String, String, bool)> = found
        .list
        .iter()
        .map(|f| (f.address, f.label(), f.section_name.clone(), false))
        .collect();
    let mut shown = Vec::new();
    if mode == "decompiled" {
        let by_addr: HashMap<u64, String> = found
            .list
            .iter()
            .map(|f| {
                let n = f.label();
                let n = f
                    .name
                    .as_deref()
                    .map(crate::symbols::demangle_any)
                    .filter(|d| d.contains('('))
                    .map(|d| crate::decompile::qualified_name(&d).to_string())
                    .unwrap_or(n);
                (f.address, n)
            })
            .collect();
        let names_c = by_addr.clone();
        let ctx = crate::decompile::context_with(
            &obj,
            Box::new(move |a| names_c.get(&a).cloned()),
            Vec::new(),
        );
        ctx.set_protos(crate::decompile::debug_protos(&obj, debug.as_ref()));
        ctx.use_analysis(crate::decompile::analyze_found(&obj, &ctx, &found));
        let src_lines: Vec<String> = source.lines().map(str::to_string).collect();
        for (i, (f, rows)) in funcs.iter().enumerate() {
            let name = by_addr
                .get(&f.address)
                .cloned()
                .unwrap_or_else(|| f.label());
            if i > 0 {
                out.push("", None, None);
            }
            match crate::decompile::decompile(&obj, &ctx, f.address, f.size, &name) {
                Ok(d) => {
                    // Each line: the source line of its first instruction.
                    let mut line_of: HashMap<u32, u32> = HashMap::new();
                    for &(a, l) in &d.map {
                        if let Some(sl) = line_at(rows, a) {
                            line_of.entry(l).or_insert(sl);
                        }
                    }
                    let first_addr: HashMap<u32, u64> =
                        d.map.iter().rev().map(|&(a, l)| (l, a)).collect();
                    for (k, t) in d.text.lines().enumerate() {
                        let n = k as u32 + 1;
                        out.push(t, line_of.get(&n).copied(), first_addr.get(&n).copied());
                    }
                    let smap: Vec<(u64, usize, u32)> = rows
                        .iter()
                        .map(|&(a, l)| (a, if l > 0 { 0 } else { 1 }, l))
                        .collect();
                    let score = (!rows.is_empty()).then(|| {
                        crate::decompile::compare::compare(
                            &smap,
                            &src_lines,
                            1,
                            &d.text,
                            &d.map,
                            &[],
                        )
                    });
                    shown.push(json!({ "name": name, "address": format!("{:x}", f.address),
                                       "score": score.map(|s| s.to_json()) }));
                }
                Err(e) => {
                    out.push(format!("// {name}: {e}"), None, None);
                    shown.push(
                        json!({ "name": name, "address": format!("{:x}", f.address), "error": e }),
                    );
                }
            }
        }
    } else {
        let syms = super::funcs::symbol_map(&obj, &names);
        for (i, (f, rows)) in funcs.iter().enumerate() {
            if i > 0 {
                out.push("", None, None);
            }
            let only = [f.section_name.clone()];
            let opts = crate::disasm::DisasmOpts {
                all: false,
                intel,
                show_raw: false,
                zeros: false,
                start: Some(f.address),
                stop: Some(f.end()),
                relocs: obj.relocatable,
                dyn_relocs: false,
                only: &only,
                symbol: None,
                demangle: true,
                wide: false,
            };
            let mut text = String::new();
            crate::disasm::disassemble(&obj, &syms, &opts, None, &mut text);
            let mut cur: Option<u32> = None;
            for l in text.lines() {
                if l.is_empty() || l.starts_with("Disassembly of section") {
                    continue;
                }
                // `  401136:\tpush   rbp`
                if let Some((a, rest)) = l.split_once(":\t")
                    && let Ok(addr) = u64::from_str_radix(a.trim(), 16)
                {
                    cur = line_at(rows, addr);
                    out.push(
                        format!(
                            "{:>8x}:  {}",
                            addr,
                            rest.trim_start_matches('\t').replace('\t', " ")
                        ),
                        cur,
                        Some(addr),
                    );
                } else if l.starts_with("\t\t\t") {
                    // A relocation: with the instruction it belongs to.
                    out.push(format!("            {}", l.trim()), cur, None);
                } else {
                    out.push(l.trim_end(), None, None);
                }
            }
            shown.push(json!({ "name": f.label(), "address": format!("{:x}", f.address) }));
        }
    }
    drop(cleanup);
    Ok(Value::Array(shown))
}

struct Cleanup(PathBuf);

impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// An output of a build, for downloading.
pub fn download(server: &str, build: &str, file: &str) -> Result<Vec<u8>, (u16, String)> {
    let mut c = client(server)?;
    c.file(build, file).map_err(|m| (502, m))
}

pub(crate) fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32)
    };
    let bytes: Vec<u8> = s
        .bytes()
        .filter(|c| !c.is_ascii_whitespace() && *c != b'=')
        .collect();
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    for chunk in bytes.chunks(4) {
        let mut n = 0u32;
        for (i, &c) in chunk.iter().enumerate() {
            n |= val(c)? << (18 - 6 * i);
        }
        out.push((n >> 16) as u8);
        if chunk.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(n as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_and_urls() {
        assert_eq!(base64_decode("aGVsbG8=").unwrap(), b"hello");
        assert_eq!(base64_decode("aGVsbG8hIQ==").unwrap(), b"hello!!");
        assert_eq!(normalize("box:8765"), "http://box:8765/mcp");
        assert_eq!(normalize("https://b/x/sse/"), "https://b/x/mcp");
    }

    #[test]
    fn gas_filter() {
        let asm = "\t.file\t\"example.c\"\n\t.text\n.Ltext0:\n\t.file 1 \"example.c\"\n\t.globl\tsquare\n\t.type\tsquare, @function\nsquare:\n.LFB0:\n\t.loc 1 2 19\n\t.cfi_startproc\n\tmov\teax, edi\n\t.loc 1 2 30\n\timul\teax, edi\n\tlea\trdi, .LC0[rip]\n\tjne\t.L3\n.L3:\n\tret\n\t.section\t.debug_info,\"\",@progbits\n\t.long\t0x8f\n\t.text\n.LC0:\n\t.string\t\"hi\"\n";
        let mut out = Out { lines: Vec::new() };
        filter_gas(asm, "example.c", &mut out);
        let shown: Vec<(&str, Option<u32>)> =
            out.lines.iter().map(|(t, l, _)| (t.as_str(), *l)).collect();
        assert_eq!(
            shown,
            vec![
                ("square:", None),
                ("        mov eax, edi", Some(2)),
                ("        imul eax, edi", Some(2)),
                ("        lea rdi, .LC0[rip]", Some(2)),
                ("        jne .L3", Some(2)),
                (".L3:", None),
                ("        ret", Some(2)),
                (".LC0:", None),
                ("        .string \"hi\"", None),
            ]
        );
    }

    #[test]
    fn msvc_filter() {
        let asm = "; Listing generated by Microsoft (R) Optimizing Compiler\nINCLUDELIB LIBCMT\nPUBLIC\tsquare\n_TEXT\tSEGMENT\nx$ = 8\nsquare\tPROC\n; 2    : int square(int x) { return x * x; }\n\timul\tecx, ecx\n\tmov\teax, ecx\n\tret\t0\nsquare\tENDP\n_TEXT\tENDS\nEND\n";
        let mut out = Out { lines: Vec::new() };
        filter_msvc(asm, &mut out);
        let shown: Vec<(&str, Option<u32>)> =
            out.lines.iter().map(|(t, l, _)| (t.as_str(), *l)).collect();
        assert_eq!(
            shown,
            vec![
                ("        x$ = 8", None),
                ("square PROC", None),
                ("        imul ecx, ecx", Some(2)),
                ("        mov eax, ecx", Some(2)),
                ("        ret 0", Some(2)),
                ("square ENDP", None),
            ]
        );
    }
}
