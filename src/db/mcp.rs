//! `kire db PROJECT mcp`: the project as an MCP server (Model Context
//! Protocol, JSON-RPC over stdin and stdout), so that an AI assistant can
//! browse and annotate it: list binaries and functions, read disassembly,
//! decompiled code, types, strings and exception handling, run SQL, add
//! binaries, and name functions, comment and bookmark.
//!
//! The tools are the web server's API (`serve.rs`): the same queries, the
//! same changes, and the same names, comments and bookmarks as the page.

use std::io::{BufRead, Write};
use std::path::Path;

use rusqlite::Connection;
use serde_json::{Value, json};
use tiny_http::Method;

/// Tool results longer than this are cut (with a note saying so).
const MAX_TEXT: usize = 200_000;

pub fn run(project: &Path, read_only: bool, projects_dir: Option<&Path>) -> Result<(), String> {
    // Bring the schema up to date first (as `serve` does); a project that
    // doesn't exist yet is made, empty, for `add_binaries`.
    // (An analysis from an older Kire is made again in the
    // background: the server answers at once.)
    if !read_only {
        super::open_quick(project, true)?;
        super::analysis::refresh_in_background(project);
    }
    // (Projects switched while it runs, among those beside it, or in
    // `projects_dir`. Change 624.)
    super::projects::init(project, projects_dir, read_only);
    let started = project.to_path_buf();
    // (A project that can't be opened is an error at once: read-only, one
    // that doesn't exist.)
    drop(super::serve::open(project)?);
    // Tool calls run each on a thread of its own, so a quick one isn't
    // kept waiting behind a long one (a `search_code` over decompiled
    // code, an `add_binaries`); replies go out as calls end (the client
    // matches them by id). What a batch means is kept: a call that reads
    // waits for the calls before it that change the project, and one that
    // changes it waits for every call before it.
    let writes = write_tools();
    let seq = std::sync::Arc::new(Sequence::default());
    // The calls under way by their request id: their number (`jobs`).
    let calls: std::sync::Arc<std::sync::Mutex<std::collections::HashMap<String, u64>>> =
        Default::default();
    let mut workers: Vec<std::thread::JoinHandle<()>> = Vec::new();
    let mut next = 0u64;
    let stdin = std::io::stdin();
    for line in stdin.lock().lines() {
        let line = line.map_err(|e| format!("stdin: {e}"))?;
        if line.trim().is_empty() {
            continue;
        }
        let msg = match serde_json::from_str::<Value>(&line) {
            Ok(msg) => msg,
            Err(e) => {
                send(&json!({
                    "jsonrpc": "2.0", "id": null,
                    "error": { "code": -32700, "message": format!("parse error: {e}") }
                }));
                continue;
            }
        };
        // The client stopped waiting for a call (its time limit): the call
        // goes on to the end (what it decompiles is kept), and its answer
        // is kept for `decompile_status` instead of sent.
        if msg["method"] == "notifications/cancelled" {
            let id = msg["params"]["requestId"].to_string();
            if let Some(&job) = calls.lock().unwrap_or_else(|e| e.into_inner()).get(&id) {
                super::jobs::give_up(job);
            }
            continue;
        }
        let project = super::projects::current(&started);
        let project = project.as_path();
        if msg["method"] != "tools/call" || msg.get("id").is_none() {
            let reply = match super::serve::open(project) {
                Ok(reader) => handle(&reader, project, read_only, true, &msg),
                Err(e) => msg.get("id").map(|id| json!({ "jsonrpc": "2.0", "id": id,
                    "error": { "code": -32603, "message": e } })),
            };
            if let Some(r) = reply {
                send(&r);
            }
            continue;
        }
        let tool = msg["params"]["name"].as_str().unwrap_or("").to_string();
        let write = writes.contains(&tool);
        // (How things stand is told at once, not after the calls before.)
        let status = tool == "decompile_status"
            || tool == "debug_status"
            || (tool == "debug_control"
                && msg["params"]["arguments"]["action"].as_str() == Some("interrupt"));
        let turn = next;
        next += 1;
        let job = turn + 1;
        if !status {
            seq.start(turn, write);
        }
        super::jobs::start(job, &tool, &msg["params"]["arguments"].to_string());
        let key = msg["id"].to_string();
        calls
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key.clone(), job);
        let (seq, calls) = (seq.clone(), calls.clone());
        let started = started.clone();
        workers.push(crate::util::spawn(move || {
            if !status {
                seq.wait(turn, write);
            }
            // (The project now: a call before may have switched it.)
            let project = super::projects::current(&started);
            let reply = match super::serve::open(&project) {
                Ok(conn) => super::jobs::with(job, || handle(&conn, &project, read_only, true, &msg)),
                Err(e) => Some(json!({ "jsonrpc": "2.0", "id": msg["id"],
                    "result": { "content": [{ "type": "text", "text": e }], "isError": true } })),
            };
            let text = reply
                .as_ref()
                .and_then(|r| r["result"]["content"][0]["text"].as_str())
                .unwrap_or("")
                .to_string();
            let waited = super::jobs::end(job, text);
            if let Some(r) = reply
                && waited
            {
                send(&r);
            }
            calls.lock().unwrap_or_else(|e| e.into_inner()).remove(&key);
            if !status {
                seq.done(turn);
            }
        }));
        workers.retain(|w| !w.is_finished());
    }
    // (The input ended: the calls still running answer first.)
    for w in workers {
        let _ = w.join();
    }
    // (And the analysis being made again, which is kept.)
    super::analysis::finish_refresh();
    Ok(())
}

/// The tools that change the project.
fn write_tools() -> std::collections::HashSet<String> {
    let names = |ro: bool| -> std::collections::HashSet<String> {
        tools(ro)
            .iter()
            .filter_map(|t| t["name"].as_str().map(str::to_string))
            .collect()
    };
    let all = names(false);
    let reads = names(true);
    let mut w: std::collections::HashSet<String> = all.difference(&reads).cloned().collect();
    // (A switch of the project waits for the calls before it, and the
    // calls after it for it, as a change does.)
    w.insert("open_project".to_string());
    w
}

/// The HTTP transport's state (`db serve`'s `/mcp`, shared by every
/// client of that server): the calls' order and their job numbers, as
/// the stdio server keeps them.
struct Http {
    writes: std::collections::HashSet<String>,
    seq: Sequence,
    next: std::sync::Mutex<u64>,
    calls: std::sync::Mutex<std::collections::HashMap<String, u64>>,
}

fn http_state() -> &'static Http {
    static HTTP: std::sync::OnceLock<Http> = std::sync::OnceLock::new();
    HTTP.get_or_init(|| Http {
        writes: write_tools(),
        seq: Sequence::default(),
        next: std::sync::Mutex::new(0),
        calls: Default::default(),
    })
}

/// One POST to `db serve`'s `/mcp` (MCP's streamable HTTP transport,
/// answered as JSON): the status and the reply's body (None: 202, a
/// notification). A batch (an array) is answered as one.
pub(crate) fn http_message(project: &Path, read_only: bool, body: &str) -> (u16, Option<String>) {
    let msg = match serde_json::from_str::<Value>(body) {
        Ok(m) => m,
        Err(e) => {
            let r = json!({ "jsonrpc": "2.0", "id": null,
                "error": { "code": -32700, "message": format!("parse error: {e}") } });
            return (400, Some(r.to_string()));
        }
    };
    if let Some(batch) = msg.as_array() {
        let replies: Vec<Value> = batch.iter().filter_map(|m| http_one(project, read_only, m)).collect();
        return if replies.is_empty() { (202, None) } else { (200, Some(Value::Array(replies).to_string())) };
    }
    match http_one(project, read_only, &msg) {
        Some(r) => (200, Some(r.to_string())),
        None => (202, None),
    }
}

fn http_one(project: &Path, read_only: bool, msg: &Value) -> Option<Value> {
    let st = http_state();
    if msg["method"] == "notifications/cancelled" {
        let id = msg["params"]["requestId"].to_string();
        if let Some(&job) = st.calls.lock().unwrap_or_else(|e| e.into_inner()).get(&id) {
            super::jobs::give_up(job);
        }
        return None;
    }
    // (The project now, opened after the calls before have run: one may
    // have switched it.)
    let open_now = || -> Result<(std::path::PathBuf, Connection), Option<Value>> {
        let project = super::projects::current(project);
        match super::serve::open(&project) {
            Ok(c) => Ok((project, c)),
            Err(e) => Err(msg.get("id").map(|id| json!({ "jsonrpc": "2.0", "id": id,
                "error": { "code": -32603, "message": e } }))),
        }
    };
    if msg["method"] != "tools/call" || msg.get("id").is_none() {
        let (project, conn) = match open_now() {
            Ok(x) => x,
            Err(r) => return r,
        };
        return handle(&conn, &project, read_only, false, msg);
    }
    let tool = msg["params"]["name"].as_str().unwrap_or("").to_string();
    let write = st.writes.contains(&tool);
    let status = tool == "decompile_status";
    let turn = {
        let mut n = st.next.lock().unwrap_or_else(|e| e.into_inner());
        *n += 1;
        *n
    };
    let job = turn;
    if !status {
        st.seq.start(turn, write);
    }
    super::jobs::start(job, &tool, &msg["params"]["arguments"].to_string());
    let key = msg["id"].to_string();
    st.calls.lock().unwrap_or_else(|e| e.into_inner()).insert(key.clone(), job);
    if !status {
        st.seq.wait(turn, write);
    }
    let reply = match open_now() {
        Ok((project, conn)) => super::jobs::with(job, || handle(&conn, &project, read_only, false, msg)),
        Err(r) => r,
    };
    let text = reply
        .as_ref()
        .and_then(|r| r["result"]["content"][0]["text"].as_str())
        .unwrap_or("")
        .to_string();
    super::jobs::end(job, text);
    st.calls.lock().unwrap_or_else(|e| e.into_inner()).remove(&key);
    if !status {
        st.seq.done(turn);
    }
    reply
}

/// One message to the client, whole on its line.
fn send(v: &Value) {
    let mut o = std::io::stdout().lock();
    let _ = writeln!(o, "{v}");
    let _ = o.flush();
}

/// The calls under way, by the order they came in: whether each changes
/// the project. A call that reads waits for the earlier ones that change
/// it; one that changes it waits for all earlier ones.
#[derive(Default)]
struct Sequence {
    running: std::sync::Mutex<std::collections::BTreeMap<u64, bool>>,
    changed: std::sync::Condvar,
}

impl Sequence {
    fn start(&self, turn: u64, write: bool) {
        self.running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(turn, write);
    }

    fn wait(&self, turn: u64, write: bool) {
        let mut m = self.running.lock().unwrap_or_else(|e| e.into_inner());
        while m.range(..turn).any(|(_, &w)| write || w) {
            m = self.changed.wait(m).unwrap_or_else(|e| e.into_inner());
        }
    }

    fn done(&self, turn: u64) {
        self.running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&turn);
        self.changed.notify_all();
    }
}

/// One JSON-RPC message; notifications get no reply.
fn handle(conn: &Connection, project: &Path, read_only: bool, stdio: bool, msg: &Value) -> Option<Value> {
    let id = msg.get("id").cloned();
    let method = msg["method"].as_str().unwrap_or("");
    let id = id?;
    let result = match method {
        "initialize" => Ok(json!({
            "protocolVersion": msg["params"]["protocolVersion"].as_str().unwrap_or("2025-06-18"),
            "capabilities": { "tools": {} },
            "serverInfo": { "name": "kire", "version": crate::VERSION },
            "instructions": INSTRUCTIONS,
        })),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({ "tools": tools(read_only) })),
        "tools/call" => {
            let name = msg["params"]["name"].as_str().unwrap_or("");
            let args = msg["params"]["arguments"].clone();
            // How far a long `add_binaries` has got: progress notifications
            // when the client asked for them, and the server's standard
            // error (the client's log) always.
            let token = msg["params"]["_meta"]["progressToken"].clone();
            let count = std::cell::Cell::new(0u64);
            let hook = Box::new(move |line: &str| {
                eprintln!("{line}");
                super::jobs::say(line);
                // (Over HTTP the answer is one reply: no notifications.)
                if stdio && !token.is_null() {
                    count.set(count.get() + 1);
                    let n = json!({ "jsonrpc": "2.0", "method": "notifications/progress",
                        "params": { "progressToken": token, "progress": count.get(), "message": line } });
                    let mut o = std::io::stdout().lock();
                    let _ = writeln!(o, "{n}");
                    let _ = o.flush();
                }
            });
            let result = super::with_progress(hook, || call(conn, project, read_only, name, &args));
            Ok(match result {
                Ok(text) => json!({ "content": [{ "type": "text", "text": cut(text) }] }),
                Err(e) => json!({ "content": [{ "type": "text", "text": e }], "isError": true }),
            })
        }
        m => Err(json!({ "code": -32601, "message": format!("unknown method {m}") })),
    };
    Some(match result {
        Ok(r) => json!({ "jsonrpc": "2.0", "id": id, "result": r }),
        Err(e) => json!({ "jsonrpc": "2.0", "id": id, "error": e }),
    })
}

const INSTRUCTIONS: &str = "A Kire project: binaries (executables, libraries, objects) analysed \
for their dependencies, imports and exports, functions and calls, strings, types and exception \
handling. Start with list_binaries (an empty project: add_binaries first), then list_functions or \
search_symbols. Binaries and types are \
named by the ids these tools return; functions by their id, name or address. Names, comments and bookmarks you add are shown \
everywhere, also in the web viewer (db serve). Other projects of the server's folder: list_projects, \
open_project, new_project (one project for the whole server: switching moves the web viewer too).";

fn cut(mut text: String) -> String {
    if text.len() > MAX_TEXT {
        let mut end = MAX_TEXT;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
        text.push_str("\n… (cut: the result is too long; narrow the query)");
    }
    text
}

fn schema(props: Value, required: &[&str]) -> Value {
    json!({ "type": "object", "properties": props, "required": required })
}

fn tools(read_only: bool) -> Vec<Value> {
    let id = |what: &str| json!({ "type": "integer", "description": what });
    let func = |what: &str| json!({ "type": ["integer", "string"], "description": format!("{what}: its id, or its name (as list_functions shows it, demangled, or a C++ name without the parameters: `Parser::parse`) or address (`0x4012a0`); `BINARY!NAME` for one binary's") });
    let text = |what: &str| json!({ "type": "string", "description": what });
    let page = json!({ "type": "integer", "description": "Rows to return (default 100)" });
    let grep = json!({ "type": "string", "description": "Only lines with this text (case-insensitive; `|` between alternatives, `*` any run: `fld|fstp`, `call*parse`)" });
    let context = json!({ "type": "integer", "description": "With grep: lines around each match (default 2)" });
    let offset = json!({ "type": "integer", "description": "Rows to skip (for the next page)" });
    let mut t = vec![
        json!({ "name": "project_info", "description": "Counts of what the project holds (binaries, functions, imports, strings, types), whether it can be changed and the Kire build answering (`kire`: version (the release's date), then commit and its time, then the analysis version; `meta.analysis_version` is the project's), and the analysis runs (`analysis`: binaries analysed, the time of their last full runs together, how many are from an older Kire, the last run).",
                "inputSchema": schema(json!({}), &[]) }),
        json!({ "name": "list_binaries", "description": "The binaries in the project: id, name, path, kind, format, architecture, and how many of their libraries are missing.",
                "inputSchema": schema(json!({}), &[]) }),
        json!({ "name": "binary_info", "description": "One binary: its metadata, the libraries it needs and the binaries that use it, counts, and the whole-program analysis's last runs (`analysis_runs`, newest first: when, full or an update, why, functions, seconds, which Kire).",
                "inputSchema": schema(json!({ "binary_id": id("Binary id") }), &["binary_id"]) }),
        json!({ "name": "code_signature", "description": "A binary's code signature (PE Authenticode, Mach-O code signature, Linux kernel module signature): whether its bytes are still the ones signed (for Mach-O, which pages changed), whether the signer's signature holds, and who signed it: the certificates as embedded (subject, issuer, serial, validity, thumbprints) and the timestamp. Whether to trust the signer isn't decided: check the certificate where the binary is meant to run.",
                "inputSchema": schema(json!({ "binary_id": id("Binary id") }), &["binary_id"]) }),
        json!({ "name": "list_functions", "description": "Functions of one binary (or all), a line each: id, address, size, calls, callers, name (demangled too). Search by name or address; `*` and `?` are wildcards; with tag, those with a capability (capabilities' tags: network, file-read, ...; direct: only those calling its APIs themselves). With full: every field (how they were found, source position, tags, matches, ...) as JSON.",
                "inputSchema": schema(json!({ "binary_id": id("Binary id (all binaries if left out)"), "query": text("Name or address to look for"),
                    "sort": { "type": "string", "enum": ["address", "name", "size", "calls", "callers"] }, "limit": page, "offset": offset,
                    "tag": text("Only functions with this capability tag (as capabilities lists them)"),
                    "direct": { "type": "boolean", "description": "With tag: only those that call its APIs themselves" },
                    "full": { "type": "boolean", "description": "Every field, as JSON (default false)" } }), &[]) }),
        json!({ "name": "function_info", "description": "One function: address, size, name (and the symbol, if renamed), source position, what it calls and what calls it (across binaries), exports, vtables, comment and bookmark.",
                "inputSchema": schema(json!({ "function_id": func("The function") }), &["function_id"]) }),
        json!({ "name": "call_graph", "description": "The call graph around a function: its callers some levels up and its callees some levels down, across binaries (calls to imports followed to the library's function), as an indented tree; a callback whose address a function takes is under it, with the library function it is given to (`(callback for RegisterClassExW)`).",
                "inputSchema": schema(json!({ "function_id": func("The function"), "up": id("Levels of callers (default 2)"), "down": id("Levels of callees (default 2)") }), &["function_id"]) }),
        json!({ "name": "get_declarations", "description": "The project's C declarations for the decompiler (structs, unions, enums, typedefs, prototypes of functions by name), what they declare (laid out for a binary, if given) and any problems in them.",
                "inputSchema": schema(json!({ "binary_id": id("Lay the structs out for this binary (pointer size, ABI)") }), &[]) }),
        json!({ "name": "disassemble", "description": "A function's disassembly as written (objdump format, Intel or AT&T, with source lines when there is debug information, and comments), or a stretch of a binary's code from an address; 64 KB at most at once (start goes on). With grep, only the lines that match and some around them.",
                "inputSchema": schema(json!({ "function_id": func("The function"), "syntax": { "type": "string", "enum": ["intel", "att"], "description": "Default intel" },
                    "binary_id": id("Or a binary, with start: any stretch of its code, across functions"),
                    "start": text("From this address (hexadecimal); also to go on past the first 64 KB"), "stop": text("To this address (hexadecimal; default: the function's end, or 0x100 on)"),
                    "grep": grep.clone(), "context": context.clone() }), &[]) }),
        json!({ "name": "decompile", "description": "A function decompiled to pseudo-C (x86, x86-64, AArch64), with exception handling and comments. With compilable: as C that compiles alone (gcc, clang -std=gnu17 -fno-strict-aliasing -fwrapv), the types, globals and prototypes it uses declared first, to compile and compare with the disassembly.",
                "inputSchema": schema(json!({ "function_id": func("The function"), "compilable": { "type": "boolean", "description": "C that compiles (default false)" },
                    "grep": grep.clone(), "context": context.clone() }), &["function_id"]) }),
        json!({ "name": "search_code", "description": "Every function of a binary searched for text in its disassembly (default: which functions use fldcw? call strcpy?) or its decompiled code (code c: function by function, the kept code where current, the rest decompiled and kept, to the end, or for at most `seconds` (offset goes on). A search that outlives the client's time limit goes on: decompile_status shows how far it has got and then gives its answer): the functions with lines that match, each with them.",
                "inputSchema": schema(json!({ "binary_id": id("Binary id"), "query": grep.clone(), "code": { "type": "string", "enum": ["disasm", "c"], "description": "Where to look (default disasm)" },
                    "context": json!({ "type": "integer", "description": "Lines around each match (default 0)" }), "limit": json!({ "type": "integer", "description": "Functions at most (default 50)" }),
                    "offset": json!({ "type": "integer", "description": "For code c: the function to go on from (next from the last search)" }), "seconds": json!({ "type": "integer", "description": "For code c: time at most (default: to the end)" }) }), &["binary_id", "query"]) }),
        json!({ "name": "recompile", "description": "A function's decompiled code compiled with the compiler and options the binary was built with (gcc, clang on this machine; MSVC on a compile server), and the machine code that makes compared with the binary's: scores (score: the same instructions in the same order; exact: with the operands; unordered: in any order) and the two listings aligned (differences marked). How faithful the decompiled code is, instruction by instruction.",
                "inputSchema": schema(json!({ "function_id": func("The function"), "server": text("A compile server (name or URL); default: this machine") }), &["function_id"]) }),
        json!({ "name": "compare_functions", "description": "Two functions side by side, usually one function in two builds or versions (a pair diff_binaries found): their decompiled code (or with disasm, their disassembly) aligned line by line, addresses aside, each row marked same, changed, or only in one. What changed between the versions.",
                "inputSchema": schema(json!({ "a": func("The first function"), "b": func("The second function"), "disasm": { "type": "boolean", "description": "Their disassembly instead of decompiled code (default false)" } }), &["a", "b"]) }),
        json!({ "name": "diff_binaries", "description": "Two binaries compared function by function (two versions, two compilers, a stripped copy and one with symbols): how many are matched, identical and changed, and which are only in one; the changed pairs with how alike they are (0 to 1), how they were matched (name, code, strings, fingerprint, calls, alike) and whether the match is sure (about 99% right between two compilers' builds) or only possible (about 80%). With ignore_names the names aren't used to match.",
                "inputSchema": schema(json!({ "a": id("The first binary (older, or with names)"), "b": id("The second binary"), "ignore_names": { "type": "boolean", "description": "Match without names (default false)" }, "all": { "type": "boolean", "description": "List identical pairs too (default false)" } }), &["a", "b"]) }),
        json!({ "name": "exceptions", "description": "A function's exception handling: handler or personality routine, protected ranges and what happens there (catch types, cleanups, __except, __finally), funclets.",
                "inputSchema": schema(json!({ "function_id": func("The function") }), &["function_id"]) }),
        json!({ "name": "function_ir", "description": "Inspect Kire's lifted IR basic blocks and statements for a function (Microcode Viewer / Lucid-style pass inspector).",
                "inputSchema": schema(json!({ "function_id": func("The function") }), &["function_id"]) }),
        json!({ "name": "vuln_audit", "description": "Scan a binary's decompiled functions for dangerous sinks (strcpy, memcpy, sprintf, system, non-literal format strings, etc.) with source-taint hints, ranked by severity.",
                "inputSchema": schema(json!({ "binary_id": id("The binary") }), &["binary_id"]) }),
        json!({ "name": "dataflow_slice", "description": "Compute a backward or forward data-flow slice of a variable through a function's decompiled code, returning dependent variables and relevant lines.",
                "inputSchema": schema(json!({ "function_id": func("The function"), "var": text("Variable or parameter name to slice"), "dir": json!({ "type": "string", "enum": ["backward", "forward"], "description": "Slice direction (default: backward)" }) }), &["function_id", "var"]) }),
        json!({ "name": "decompile_graph", "description": "Export a function's structured JSON AST/CFG (signature, locals, calls, CFG blocks/edges, and numbered lines) with mode fast or thorough.",
                "inputSchema": schema(json!({ "function_id": func("The function"), "mode": json!({ "type": "string", "enum": ["fast", "thorough"], "description": "fast skips binary CFG block lifting; thorough includes CFG blocks (default: thorough)" }) }), &["function_id"]) }),
        json!({ "name": "xref_snippets", "description": "Show decompiled call-site snippets from every caller referencing a function (IDA 9 inline xref decompilations).",
                "inputSchema": schema(json!({ "function_id": func("The target function") }), &["function_id"]) }),
        json!({ "name": "import_callers", "description": "Where the project's binaries call an imported function (`VirtualProtect`, `CreateFile*`): each calling function with its call sites, also calls through a register loaded from the import slot. Works for imports of system libraries added with their exports only, which call_graph can't start from. Without wildcards, the name and its A and W forms.",
                "inputSchema": schema(json!({ "name": text("The import's name (`*` and `?` wildcards)"), "binary_id": id("Only this binary's calls") }), &["name"]) }),
        json!({ "name": "decompile_status", "description": "How things stand: of each binary's functions, how many have their decompiled code kept and current, kept but out of date (worked out again when next asked for) and not made yet; the calls the server is working on (how far each has got: a search_code decompiling, an add_binaries) and those it finished lately. A call the client stopped waiting for (its time limit) goes on to the end: with job, its answer.",
                "inputSchema": schema(json!({ "job": { "type": "integer", "description": "A call's number (from the list): its answer, or how far it has got" }, "binary_id": id("Only this binary's code") }), &[]) }),
        json!({ "name": "search_symbols", "description": "Symbols defined or imported anywhere in the project, by name (`*` and `?` wildcards), with who imports them.",
                "inputSchema": schema(json!({ "query": text("Symbol name") }), &["query"]) }),
        json!({ "name": "read_data", "description": "A binary's data, raw and parsed. Without address or section: its loaded sections. With address and type: the values there (floats, doubles, x87 long doubles, integers, pointers). Otherwise the rows from there: pointers (and what they point to), import slots, strings, entries of the format's tables (the PE function table, ELF .dynamic), raw bytes, runs of zeros; with the names that start at each (symbols, vtables, PE data directories) and the code and data that refer to it. `next` continues.",
                "inputSchema": schema(json!({ "binary_id": id("Binary id"), "address": { "type": "string", "description": "Start here (hexadecimal)" }, "section": { "type": "string", "description": "Or from the start of this section (.rdata, .data, ...)" }, "rows": { "type": "integer", "description": "How many rows (default 60, at most 1000)" },
                    "type": { "type": "string", "enum": crate::dataview::VALUE_TYPES.iter().map(|t| t.0).collect::<Vec<_>>(), "description": "Or the bytes at address read as values of this type (f80: x87's long double; ptr: the binary's pointers, with what they point to)" },
                    "count": { "type": "integer", "description": "With type: how many values one after the other (default 1, at most 1000)" } }), &["binary_id"]) }),
        json!({ "name": "read_global", "description": "Read a global variable or arbitrary address overlaid with a struct/union type (from debug info, or a struct name chosen by hand), including nested struct fields, arrays of structs (`count` or `Foo[4]`), and little/big-endian bit fields.",
                "inputSchema": schema(json!({ "binary_id": id("Binary id"), "address": text("Hexadecimal address"), "type": { "type": "string", "description": "Optional struct/union type name to overlay (e.g. `MyStruct` or `MyStruct[4]`); omit to use debug info at address" }, "count": { "type": "integer", "description": "Number of consecutive struct elements to read (default 1, max 64)" } }), &["binary_id", "address"]) }),
        json!({ "name": "event_map", "description": "A Windows program's events, the way into \"what happens when I click X?\": each window class (its window procedure) and dialog (caption, dialog procedure) with the handler of each message (WM_COMMAND, WM_PAINT, ...) and command (with the menu item or control it is) and the calls each makes, and the other callbacks registered (timers with their id and period, threads, hooks, enumeration callbacks), with where each is registered. Read from the decompiled code (line numbers are its).",
                "inputSchema": schema(json!({ "binary_id": id("Binary") }), &["binary_id"]) }),
        json!({ "name": "file_bytes", "description": "A binary's file as bytes, by file offset (not address): where its headers, sections, signature and overlay (what is past the image, not loaded: an installer's or dropper's payload) lie; with offset, the bytes there (and the section and address they are loaded at); with inflate (auto, zlib, gzip, deflate), what inflates from there and what it looks like (a PE DLL, an archive); with scan, what is embedded from offset, or in the overlay: executables, archives, zlib/gzip streams that inflate. carve takes a range out as a binary of its own.",
                "inputSchema": schema(json!({ "binary_id": id("Binary"), "offset": { "type": "string", "description": "File offset, hexadecimal" }, "length": { "type": "string", "description": "Bytes to show (hexadecimal, default 0x100, at most 0x10000), or to scan" }, "inflate": { "type": "string", "enum": ["auto", "zlib", "gzip", "deflate"] }, "scan": { "type": "boolean", "description": "List what is embedded" } }), &["binary_id"]) }),
        json!({ "name": "what_is_at", "description": "Everything known about one address of a binary: its section and file offset, the function (and instruction) or named data it is in, what the bytes there are (as read_data shows them), and what refers to it. The address can be written as a crash report gives it: `0x4012a3`, a backtrace line (`./prog(+0x12a3) [0x55d4c00012a3]`, `./prog(main+0x1a)`), `prog.exe+0x12a3`, `prog!main+0x1a`, or the address minus where the program was loaded (`0x55d4c00012a3-0x55d4c0000000`); for a return address, the call before it is named.",
                "inputSchema": schema(json!({ "binary_id": id("Binary id"), "address": { "type": "string", "description": "Hexadecimal, or as a crash report gives it" } }), &["binary_id", "address"]) }),
        json!({ "name": "recovered_structs", "description": "The structs recovered from how a binary's whole program uses its pointers (offsets read and written through parameters, results, fields and globals, joined across calls): each declaration, and the functions whose parameters or results point to it. Names are made up (`parse_a1`: the first parameter of parse) until renamed with rename_struct; to edit fields, copy a declaration into set_declarations, whose structs win.",
                "inputSchema": schema(json!({ "binary_id": id("Binary id"), "name": text("Only this struct") }), &["binary_id"]) }),
        json!({ "name": "field_refs", "description": "Where a struct's fields are read and written, by field: each function that reads it or writes it (and maybe reads it) through a pointer of that struct (a parameter, a function's result, an argument passed on, what a call returns), with the width. A struct from recovered_structs (or declared and joined with the program's pointers); with offset, one field's. Which functions use MyCustomRandom's +0x198?",
                "inputSchema": schema(json!({ "binary_id": id("Binary id"), "struct": text("The struct's name"), "offset": text("Only this field (hexadecimal offset)") }), &["binary_id", "struct"]) }),
        json!({ "name": "argument_source", "description": "Where a call's arguments come from, in a function's decompiled code: the call (by its address, or the callee's name), each argument's expression (or the one asked for), the lines that set each variable in it and the variables those read in turn (`eax_2 = a2->f_0`: a2), and for a parameter of the function what each of its callers passes there (with depth, further up while what they pass is a parameter of theirs).",
                "inputSchema": schema(json!({ "function_id": func("The calling function"), "site": text("The call's address (hexadecimal)"), "callee": text("Or the called function's name (its first call)"), "arg": json!({ "type": "integer", "description": "Only this argument (1 for the first)" }), "depth": json!({ "type": "integer", "description": "Levels of callers to follow, 1 to 3 (default 1)" }) }), &["function_id"]) }),
        json!({ "name": "run_function", "description": "Run a function on an emulated machine (x86, 32-bit and 64-bit; AArch64: Linux, Windows, macOS): with the arguments given, what it returns (integer, and float), what it writes (buffers given, the binary's data) and prints. The binary's functions it calls run too; the C library's common ones (math, strings, memory, malloc, printf) have stand-ins; it stops, saying why, at an instruction the decompiler doesn't translate, a call to anything else, or after max_steps. Several calls in order on one machine with calls (a constructor, then a method on the same buffer). Arguments: numbers (with a fraction, a double), {\"double\": x}, {\"float\": x}, {\"string\": \"text\"}, {\"buffer\": \"name\"} (from buffers), {\"pointer\": \"0x1234\"}. With against (an object file, gcc -c: the decompiled code compiled, or a reimplementation), the same calls also run to its functions of the same names, beside the binary (its other names the binary's functions and globals), and what differs is said.",
                "inputSchema": schema(json!({ "function_id": func("The function (or give calls)"), "args": json!({ "type": "array", "description": "Its arguments, in order" }), "calls": json!({ "type": "array", "description": "Or several calls in order: [{\"function\": ..., \"args\": [...]}]" }), "buffers": json!({ "type": "object", "description": "Memory to pass by name: {\"rng\": {\"size\": 1024, \"hex\": \"..\" or \"fill\": 0}}" }), "max_steps": json!({ "type": "integer", "description": "Instructions at most (default 2,000,000)" }), "against": text("An object file's path to run the same calls in, side by side"), "pause": json!({ "type": "object", "description": "Stop and show the machine's state (registers, flags, stack, the instructions there): {\"after\": N} before instruction N of the run, or {\"at\": [\"0x401020\"], \"from\": N} at the first of those addresses reached after instruction N" }), "show_memory": json!({ "type": "array", "description": "Memory to read where it stops or ends: [{\"address\": \"0x404010\", \"size\": 64}]" }), "dumps": json!({ "type": "array", "description": "Memory dumps loaded first, a structure's memory as it really was: [{\"file\": PATH} (a core file or a minidump), {\"file\": PATH, \"address\": \"0x...\"} (raw)]" }), "start": text("\"dump\": run on from the dump's thread (its registers, from where it was) instead of calls"), "binary_id": id("The binary, with start dump and no calls") }), &[]) }),
        json!({ "name": "lookup_declaration", "description": "Look a name up in the project's header files (see list_headers): a function's prototype as the header writes it (what does fchown take, in which order?), a struct's layout, a typedef, an enum, a macro's definition; with the file and line. Exact names first, then those starting so, then containing it.",
                "inputSchema": schema(json!({ "name": text("The name: fchown, stat, O_RDONLY"), "kind": { "type": "string", "enum": ["function", "struct", "union", "typedef", "enum", "macro"], "description": "Only this kind" } }), &["name"]) }),
        json!({ "name": "list_headers", "description": "The directories of header files in the project, each with how it was preprocessed (compiler preset, -D, -U, -I), what it declares and how many problems reading it had.",
                "inputSchema": schema(json!({}), &[]) }),
        json!({ "name": "list_consts", "description": "The project's files of known constants (beyond the built-in AES, SHA, MD5, CRC, base64, deflate ones), each with what it holds, or the errors that keep it from being used.",
                "inputSchema": schema(json!({}), &[]) }),
        json!({ "name": "search_strings", "description": "Strings found in the binaries, with their addresses and the functions that use them. Returns a compact table by default (pass full: true for JSON).",
                "inputSchema": schema(json!({ "query": text("Text to look for (`*` and `?` wildcards)"), "binary_id": id("Only this binary"), "full": { "type": "boolean", "description": "Return full JSON instead of compact table (default false)" }, "limit": page, "offset": offset }), &["query"]) }),
        json!({ "name": "list_types", "description": "Types (classes, structs, unions, enums, typedefs) from debug information and RTTI, by name. Standard library / system types are hidden by default unless `all: true` or `query` is given.",
                "inputSchema": schema(json!({ "query": text("Name to look for"), "binary_id": id("Only this binary"), "all": { "type": "boolean", "description": "Include hidden system / runtime RTTI types (default false)" }, "full": { "type": "boolean", "description": "Return full JSON instead of compact table (default false)" }, "limit": page, "offset": offset }), &[]) }),
        json!({ "name": "type_info", "description": "One type as a C++ declaration with its layout (offsets, sizes, padding), methods, vtables and derived classes.",
                "inputSchema": schema(json!({ "type_id": id("Type id") }), &["type_id"]) }),
        json!({ "name": "imports", "description": "What a binary imports, and which library and symbol each import resolves to.",
                "inputSchema": schema(json!({ "binary_id": id("Binary id") }), &["binary_id"]) }),
        json!({ "name": "exports", "description": "Symbols exported by a binary (names, demangled names, addresses, ordinals, forwarders, and matching function ids).",
                "inputSchema": schema(json!({ "binary_id": id("Binary id"), "query": text("Filter by symbol name (`*` and `?` wildcards)"), "full": { "type": "boolean", "description": "Return full JSON instead of compact table (default false)" }, "limit": page, "offset": offset }), &["binary_id"]) }),
        json!({ "name": "resources", "description": "Embedded binary resources (PE .rsrc: RT_VERSION, RT_DIALOG, RT_STRING, RT_RCDATA, RT_MANIFEST, etc.).",
                "inputSchema": schema(json!({ "binary_id": id("Binary id"), "query": text("Filter by resource origin or text (`*` and `?` wildcards)"), "full": { "type": "boolean", "description": "Return full JSON instead of compact list (default false)" }, "limit": page, "offset": offset }), &["binary_id"]) }),
        json!({ "name": "list_bookmarks", "description": "The bookmarks in the project, with their notes.",
                "inputSchema": schema(json!({}), &[]) }),
        json!({ "name": "annotations", "description": "Everything annotated so far, in one view, by binary and function: names given, comments (on functions and instructions), bookmarks, prototypes, variables named or typed, jump tables given, structs renamed, and how many declarations and header directories. Where the work stands.",
                "inputSchema": schema(json!({ "binary_id": id("Only this binary") }), &[]) }),
        json!({ "name": "capabilities", "description": "What a binary does, from the APIs its functions call (directly or through other functions, also in other binaries): network, file-read, file-write, process-create, registry-write, crypto, ... with the APIs and how many functions. Also the languages and libraries it was built with, and how it was built (compiler and version, options, linker and its options, C runtime; each fact certain when the binary or its debug information records it, otherwise probable). Use list_functions with tag (and direct) to find the functions.",
                "inputSchema": schema(json!({ "binary_id": id("Binary id") }), &["binary_id"]) }),
        json!({ "name": "naming_queue", "description": "For naming a stripped binary bottom-up: its functions without a name, those whose callees all have names first (then the smallest). Name them with function_evidence and rename_functions, then ask again: their callers move up.",
                "inputSchema": schema(json!({ "binary_id": id("Binary id"), "limit": json!({ "type": "integer", "description": "How many (default 30)" }) }), &["binary_id"]) }),
        json!({ "name": "function_evidence", "description": "Everything that hints at what a function does, compactly: what it calls (names, imports), what calls it, the strings it uses, the APIs it reaches (tags), its comment, and its decompiled code.",
                "inputSchema": schema(json!({ "function_id": func("The function"), "code_lines": json!({ "type": "integer", "description": "Lines of decompiled code at most (default 150; 0 for none)" }) }), &["function_id"]) }),
        json!({ "name": "coverage", "description": "What a run executed in a binary: with path, a coverage file on the computer running this server imported (drcov from DynamoRIO, Lighthouse or difftest's --coverage; tiny_tracer's .tag; a list of addresses, one a line, optionally with a count, or module+offset), kept as set `name`; with clear, the binary's coverage (or set `name`) removed. Then, or without either, the functions that ran: how much of each (a share of its bytes) and how often it was entered. The viewer colours what ran in the disassembly and the decompiled code.",
                "inputSchema": schema(json!({ "binary_id": id("Binary id"), "path": text("A coverage file's full path, to import"),
                    "name": text("The set's name (default: the file's)"), "clear": { "type": "boolean", "description": "Remove the coverage (set `name`, or all)" } }), &["binary_id"]) }),
        json!({ "name": "list_projects", "description": "The projects (databases) this server can work on: those in its projects folder, the one worked on now marked. One project for the whole server: switching (open_project) switches the web viewer and every other client too.",
                "inputSchema": schema(json!({}), &[]) }),
        json!({ "name": "open_project", "description": "Work on another project of the projects folder (list_projects), by its file name (`lua.db`, or `lua`): for the whole server, the web viewer and every client, until the next switch. No restart needed.",
                "inputSchema": schema(json!({ "name": text("The project's file name in the projects folder") }), &["name"]) }),
        json!({ "name": "sql", "description": "Run a read-only SQL query on the project database (SQLite). Key tables & columns: binaries(id, name, path, arch, kind, size, image_base, entry, pdb_path), symbols(id, binary_id, name, demangled, address, size, exported, ordinal, forwarder), imports(id, binary_id, library, name, ordinal, resolved_binary_id, resolved_symbol_id), strings(id, binary_id, address, file_offset, section, origin, encoding, text, xrefs), functions(id, binary_id, address, size, name, demangled, matched_name, import_name, calls, callers, sources), calls(caller_id, callee_id, site, target, import_library, import_name), vcalls(caller_id, callee_id, site, tail, via_class, slot), types(id, binary_id, kind, name, size, sources, system, members, vtables), type_members, vtables, vtable_slots, user_names, comments, bookmarks. Use `SELECT sql FROM sqlite_master WHERE type='table'` for full DDL.",
                "inputSchema": schema(json!({ "query": text("SQL") }), &["query"]) }),
        json!({ "name": "debug_status", "description": "Inspect the live debugger session shared with the web viewer: connection state, stop reason, PC (rebased to static address with function/offset), registers (with changed flags), stack, breakpoints, threads, modules, and recent console log. Pass `since_seq` and `wait_ms` (e.g. 5000-25000) to long-poll and return immediately when a breakpoint hits or state changes.",
                "inputSchema": schema(json!({
                    "since_seq": { "type": "integer", "description": "Wait until event_seq > since_seq (for long-polling stop events)" },
                    "wait_ms": { "type": "integer", "description": "Max milliseconds to wait for an event when since_seq is set (default 0, max 30000)" }
                }), &[]) }),
    ];
    if !read_only {
        t.extend([
            json!({ "name": "decompile_all", "description": "Start bulk pre-decompiling all remaining functions of a binary (or all binaries if `binary_id` is omitted) in a background thread. Returns immediately with the background job id; check progress with `decompile_status`.",
                "inputSchema": schema(json!({ "binary_id": id("Binary id (omit to decompile all binaries)") }), &[]) }),
            json!({ "name": "debug_connect", "description": "Connect to a live debugger session shared with the web viewer's Debug tab. Supports `backend: \"gdb\"` (default: GDB RSP over TCP — gdbserver, qemu -s, lldb-server, OpenOCD) and `backend: \"windbg\"` (Microsoft WinDbg / `cdb.exe`: launch a program with `program` & `args`, attach to `pid`, connect to `remote` like `tcp:Port=5005,Server=127.0.0.1`, or open a crash `dump`). Launching runs the program for real, on the machine where cdb.exe or gdbserver runs: WinDbg with no `pid`, `remote` or `dump` launches `program`, or the project's binary when none is given; gdbserver --multi runs `program`. Do it only where running the program is safe (a virtual machine).",
                "inputSchema": schema(json!({
                    "backend": { "type": "string", "enum": ["gdb", "windbg"], "description": "Debugger backend (default gdb)" },
                    "host": text("GDB target host (default 127.0.0.1)"),
                    "port": { "type": "integer", "description": "GDB target TCP port (default 1234)" },
                    "binary_id": id("Project binary to associate and rebase against (default: first binary)"),
                    "base": text("Optional runtime load base override (hex)"),
                    "program": text("Target executable path (for WinDbg launch or gdbserver --multi vRun)"),
                    "args": text("Optional command-line arguments string (or array of strings)"),
                    "pid": { "type": "integer", "description": "WinDbg: attach to running process ID" },
                    "remote": text("WinDbg: remote server string, e.g. tcp:Port=5005,Server=127.0.0.1"),
                    "dump": text("WinDbg: crash dump (.dmp) path to open"),
                    "cdb_path": text("WinDbg: optional explicit path to cdb.exe (auto-detected if omitted)")
                }), &[]) }),
            json!({ "name": "debug_disconnect", "description": "Detach cleanly from the active live debugger session.",
                "inputSchema": schema(json!({}), &[]) }),
            json!({ "name": "debug_control", "description": "Control execution of the live debugged target: `continue`, `interrupt` (pause a running target), `step_into`, `step_over`, `step_out`, `run_to` (`address`), or `restart` (re-run the target via vRun/R00 with optional `program` and `args`, for real; requires gdbserver --multi or a stub supporting restart). Waits up to `timeout_ms` for the target to stop and returns the updated state; if still running, use debug_status with since_seq and wait_ms to catch breakpoint hits.",
                "inputSchema": schema(json!({
                    "action": { "type": "string", "enum": ["continue", "interrupt", "step_into", "step_over", "step_out", "run_to", "restart"], "description": "Execution control action" },
                    "address": text("Target address (hex) for run_to"),
                    "program": text("Optional program path for restart (vRun)"),
                    "args": text("Optional program arguments (command-line string or array of strings) for restart (vRun)"),
                    "raw": { "type": "boolean", "description": "Treat address as raw runtime address instead of static project address" },
                    "timeout_ms": { "type": "integer", "description": "Milliseconds to wait for a stop reply before returning (max 30000)" }
                }), &["action"]) }),
            json!({ "name": "debug_breakpoint", "description": "Set or remove a software/hardware breakpoint or watchpoint on the live debugged target. `address` accepts a hex static address (`0x401000`), a base-relative offset (`base+0x1234`, `+0x1234`, `rva:1234`), a function/symbol name with optional offset (`main`, `main+0x10`, `app!parse`), or a raw runtime address with `raw: true`.",
                "inputSchema": schema(json!({
                    "address": text("Hex address, base+offset (e.g. base+0x1234), or symbol/function name (e.g. main, main+0x10)"),
                    "kind": { "type": "string", "enum": ["sw", "hw", "write", "read", "access"], "description": "Breakpoint or watchpoint kind (default sw)" },
                    "size": { "type": "integer", "description": "Watchpoint/breakpoint byte size (optional)" },
                    "remove": { "type": "boolean", "description": "Remove the breakpoint instead of setting it" },
                    "raw": { "type": "boolean", "description": "Treat hex address as raw runtime address" }
                }), &["address"]) }),
            json!({ "name": "debug_memory", "description": "Read or write live target memory. Omit `hex` to read `size` bytes (default 256, max 65536); provide `hex` bytes (e.g. `9090`) to write memory.",
                "inputSchema": schema(json!({
                    "address": text("Address (hex)"),
                    "size": { "type": "integer", "description": "Bytes to read (default 256, max 65536)" },
                    "hex": text("Hex bytes to write (when present, writes instead of reading)"),
                    "raw": { "type": "boolean", "description": "Treat address as raw runtime address" }
                }), &["address"]) }),
            json!({ "name": "debug_register", "description": "Write a register value on the stopped target (e.g. rax, rip, x0).",
                "inputSchema": schema(json!({
                    "name": text("Register name"),
                    "value": text("New register value (hex)")
                }), &["name", "value"]) }),
            json!({ "name": "debug_thread", "description": "Switch the active thread on the stopped target (thread id from debug_status).",
                "inputSchema": schema(json!({
                    "id": text("Thread id")
                }), &["id"]) }),
            json!({ "name": "debug_command", "description": "Send a raw command to the connected debugger: for WinDbg (`cdb`), runs any native WinDbg command (`k`, `lm`, `!peb`, `dt`, `u`, `!analyze -v`, etc.); for GDB RSP, sends a `monitor` (`qRcmd`) command.",
                "inputSchema": schema(json!({
                    "command": text("WinDbg command or GDB monitor command text")
                }), &["command"]) }),
            json!({ "name": "debug_facts", "description": "List, explicitly record, or delete persisted runtime debugger facts (`breakpoint_regs`, `indirect_call`, `memory_value`, `crash_stack`, `module`) in the project database. Never recorded silently.",
                "inputSchema": schema(json!({
                    "action": { "type": "string", "enum": ["list", "record", "delete"], "description": "Action to perform (default: list)" },
                    "kind": text("Fact kind for record/list: regs, modules, indirect_call, memory_value, crash_stack, all"),
                    "binary_id": id("Optional binary ID"),
                    "address": text("Optional hex static address"),
                    "target": text("Optional hex target address (e.g. resolved indirect call target)"),
                    "value": text("Optional explicit value text/JSON"),
                    "note": text("Optional note describing the recorded fact"),
                    "id": id("Fact ID to delete (for action=delete)")
                }), &[]) }),
            json!({ "name": "sync_annotations", "description": "Export or import git-mergeable annotations (names, comments, prototypes, variables, bookmarks, struct names, debugger facts) as `kire-annotations-v1` JSONL for sharing across projects (and with IDA/Ghidra via `tools/sync/kire_ida.py` and `tools/sync/kire_ghidra.py`).",
                "inputSchema": schema(json!({
                    "action": { "type": "string", "enum": ["export", "import"], "description": "export or import" },
                    "binary_id": id("Optional binary ID (for export)"),
                    "text": text("JSONL text to import (for action=import)")
                }), &["action"]) }),
            json!({ "name": "yara_rule", "description": "Generate a masked YARA rule from a function's machine code (wildcards relocatable displacements, branch targets, and address immediates).",
                "inputSchema": schema(json!({
                    "function_id": id("Function ID"),
                    "max_bytes": { "type": "integer", "description": "Maximum bytes to include (16..1024, default 256)" }
                }), &["function_id"]) }),
            json!({ "name": "resolve_hash", "description": "Resolve 32-bit hashed API imports (HashDB-style: ROR13, Metasploit ror13_add_dll, ROR7, CRC-32, DJB2, FNV-1a, FNV-1, SDBM). Give `hash` (one or comma-separated hex/dec values) to look up directly, or `binary_id` / `function_id` to scan a binary or function for hashed imports.",
                "inputSchema": schema(json!({
                    "hash": text("One or comma-separated 32-bit hashes (e.g. '0xec0e4e8e,0x91afca54')"),
                    "binary_id": id("Binary ID to scan for hashed API imports"),
                    "function_id": id("Function ID to scan for hashed API imports"),
                    "algo": text("Optional algorithm filter: ror13, ror13_add_dll, ror7, crc32, djb2, djb2_xor, fnv1a_32, fnv1_32, sdbm")
                }), &[]) }),
            json!({ "name": "new_project", "description": "Make a new, empty project (database) in the projects folder and work on it from now on (the whole server switches to it, as with open_project); then add_binaries. add_binaries' new_project does both in one call.",
                "inputSchema": schema(json!({ "name": text("The new project's file name (`.db` is added when it has no extension); no folders") }), &["name"]) }),
            json!({ "name": "carry_names", "description": "Match two binaries' functions (as diff_binaries does) and give the second binary's unnamed functions the names, and function comments, of the ones they matched in the first (a stripped build named after one with symbols, a new version after the old one you annotated).",
                "inputSchema": schema(json!({ "a": id("The binary to take names from"), "b": id("The binary to name"), "possible": { "type": "boolean", "description": "The possible matches' names too, each with a comment that it is not sure (default false: only sure matches, about 99% right between two compilers' builds, all but certain between versions of one build)" } }), &["a", "b"]) }),
            json!({ "name": "annotate_function", "description": "Everything about one function in one call, the analysis run once after: its name, prototype, comment, comments on its instructions, its variables' names and types (a struct recovered from the program can be used as a type at once: it is declared from it), a bookmark. Each part optional; what couldn't be done is said.",
                "inputSchema": schema(json!({ "function_id": func("The function"), "name": text("Its name"), "prototype": text("Its C prototype"),
                    "comment": text("A comment on it"),
                    "comments": { "type": "array", "items": { "type": "object", "properties": { "address": { "type": "string" }, "text": { "type": "string" } }, "required": ["address", "text"] }, "description": "Comments on its instructions (address hexadecimal)" },
                    "variables": { "type": "array", "items": { "type": "object", "properties": { "var": { "type": "string" }, "name": { "type": "string" }, "type": { "type": "string" } }, "required": ["var"] }, "description": "Variables as the decompiled code calls them, with a name and/or a type" },
                    "bookmark": text("A bookmark's note") }), &["function_id"]) }),
            json!({ "name": "rename_function", "description": "Give a function a name (shown instead of its symbol everywhere). An empty name goes back to the symbol.",
                    "inputSchema": schema(json!({ "function_id": func("The function"), "name": text("The new name") }), &["function_id", "name"]) }),
            json!({ "name": "set_comment", "description": "Comment on a function (no address) or on one of its instructions (address, hexadecimal). Empty text removes the comment.",
                    "inputSchema": schema(json!({ "function_id": func("The function"), "address": text("Instruction address (hex), for a comment on that instruction"), "text": text("The comment") }), &["function_id", "text"]) }),
            json!({ "name": "add_bookmark", "description": "Bookmark a function, with a note. Bookmarking it again changes the note.",
                    "inputSchema": schema(json!({ "function_id": func("The function"), "note": text("A note") }), &["function_id"]) }),
            json!({ "name": "remove_bookmark", "description": "Remove a bookmark.",
                    "inputSchema": schema(json!({ "bookmark_id": id("Bookmark id") }), &["bookmark_id"]) }),
            json!({ "name": "rename_functions", "description": "Name several functions at once, each optionally with a comment (what it does, why that name). An import of a library can be named the same way, for every binary importing it, whether the library is in the project or not: function_id `LIBRARY#ORDINAL` or `LIBRARY!IMPORT` (`msjet35.dll#101`); when the library's function is in the project, that function is named. An empty name takes a name back.",
                    "inputSchema": schema(json!({ "functions": { "type": "array", "items": { "type": "object", "properties": {
                        "function_id": func("The function"), "name": { "type": "string" }, "comment": { "type": "string" } }, "required": ["function_id", "name"] } } }), &["functions"]) }),
            json!({ "name": "set_prototype", "description": "Give a function its C prototype, e.g. `int parse(const char *s, struct cfg *c)`: the decompiler then uses its parameters' names and types and its result (also at calls to it), and the name names the function. Struct types must be declared first (set_declarations). An empty decl removes it. The analysis of the binary runs again.",
                    "inputSchema": schema(json!({ "function_id": func("The function"), "decl": text("The C prototype") }), &["function_id", "decl"]) }),
            json!({ "name": "rename_struct", "description": "Name a struct recovered from the whole program (recovered_structs); the name stays when the analysis runs again. An empty name gives back the one made up.",
                "inputSchema": schema(json!({ "binary_id": id("Binary id"), "struct": text("Its current name"), "name": text("The new name (a C identifier)") }), &["binary_id", "struct", "name"]) }),
            json!({ "name": "add_headers", "description": "Read a directory of header files into the project (on the computer running this server): preprocessed as a compiler would, with a preset's predefined macros and the defines, undefines and include directories given (all recorded). The decompiler then uses their prototypes and types, and lookup_declaration finds them. The analysis runs again.",
                "inputSchema": schema(json!({
                    "dir": text("Full path of the directory"),
                    "preset": { "type": "string", "enum": crate::cheaders::PRESETS.iter().map(|p| p.0).collect::<Vec<_>>(), "description": "Compiler and target (default: the project's first binary's)" },
                    "defines": { "type": "array", "items": { "type": "string" }, "description": "-D: NAME or NAME=VALUE" },
                    "undefines": { "type": "array", "items": { "type": "string" }, "description": "-U" },
                    "include_dirs": { "type": "array", "items": { "type": "string" }, "description": "-I: more directories for #include, after dir" },
                    "recursive": { "type": "boolean", "description": "Read the headers in its subdirectories too" },
                    "files": { "type": "array", "items": { "type": "string" }, "description": "Only these headers (relative to dir)" },
                }), &["dir"]) }),
            json!({ "name": "remove_headers", "description": "Remove a directory of headers from the project (its id from list_headers). The analysis runs again.",
                "inputSchema": schema(json!({ "id": id("Its id") }), &["id"]) }),
            json!({ "name": "add_consts", "description": "Add known constants to the project: the tables and numbers an algorithm is built from, so the functions using them are named by it (`Uses known constants of: ...`) and get its behaviour tag, in every binary (found again now). The form, one entry each: `algo LABEL id=ID kind=crypto|checksum|encoding|compression names=PART,PART` (an algorithm; names: parts of names a function using it may have); `table NAME | algo=LABEL width=1|2|4|8 length=BYTES` then indented lines of its first entries in hexadecimal (or one \"quoted text\"); `numbers NAME | algo=LABEL min=N [unless=NAME;NAME]` then indented hexadecimal numbers a function holds in its code (N of them at least). Values are numbers, looked for in the binary's byte order; `algo=` may name a built-in algorithm (aes, sha256, crc32, ...). A file with errors is not added; the errors give the line.",
                "inputSchema": schema(json!({ "text": text("The constants, in that form"), "path": text("Or the full path of such a file (on the computer running this server); with text, its name") }), &[]) }),
            json!({ "name": "remove_consts", "description": "Remove a file of known constants from the project (its id from list_consts); the functions using known constants are found again.",
                "inputSchema": schema(json!({ "id": id("Its id") }), &["id"]) }),
            json!({ "name": "set_variable", "description": "Name or type a variable of a function, by any name the decompiled code shows it by: a stack variable (`var_18`, `arg_8`), a register (`rbx`), or the name the decompiler gave it (`buf`, `state`); a name the code doesn't have is refused, with the function's variables. A type such as `struct node*` makes the decompiler show members (`p->next`); a struct type on a stack variable makes it that struct (`cfg.count`); a struct recovered from the program (recovered_structs) can be used at once (it is declared from it). Empty name and type remove what was given. Parameters (`a1`) can be named and typed this way too, or with set_prototype.",
                    "inputSchema": schema(json!({ "function_id": func("The function"), "var": text("The variable as the decompiled code calls it"), "name": text("A C name"), "type": text("A C type") }), &["function_id", "var"]) }),
            json!({ "name": "define_code", "description": "Say where a binary's code and data are, where function discovery got it wrong: a function starts at `address` (kind function: code reached only in ways the tool doesn't follow, a table of pointers it missed), or the bytes from `address` to `end` are data (kind data: text or a table kept in the code section that was taken for a function; no function starts there and the one before ends there). `remove` takes back what was said at `address`. The binary's functions are looked for again (kept when it is added again), then the analysis. Without `address`, what was said about the binary.",
                "inputSchema": schema(json!({
                    "binary_id": id("Binary id"),
                    "address": text("Hexadecimal: the function's start, or where the data starts"),
                    "kind": { "type": "string", "enum": ["function", "data"], "description": "Default function" },
                    "end": text("Data: where it ends (hexadecimal, exclusive)"),
                    "remove": { "type": "boolean", "description": "Take back what was said at address" }
                }), &["binary_id"]) }),
            json!({ "name": "set_jump_table", "description": "Say how many entries a jump table (a switch) has, or list its targets outright, where the decompiler got it wrong or had to guess (its decompiled code says `read until one led outside the function` then): `jump` is the address of the indirect jump through the table (hexadecimal), in the function given. `remove` gives the decompiler's own back. The analysis runs again.",
                "inputSchema": schema(json!({ "function_id": func("The function"), "jump": text("Address of the jump through the table (hexadecimal)"), "count": { "type": "integer", "description": "Entries in the table" }, "targets": text("Or the targets, hexadecimal, comma-separated"), "remove": { "type": "boolean", "description": "Remove what was given" } }), &["function_id", "jump"]) }),
            json!({ "name": "struct_from_usage", "description": "A struct for a pointer variable of a function (`a1`, `rbx`, `var_18`) from the offsets the function reads and writes through it: a field at each (`int32_t f_8`; `struct NAME *f_10` where the pointer moves to what it holds, as in a list). With apply, it is added to the project's declarations and the variable becomes a pointer to it; rename its fields there with set_declarations.",
                "inputSchema": schema(json!({ "function_id": func("The function"), "var": text("The variable, as the decompiled code calls it"), "name": text("The struct's name (default FUNCTION_VAR)"), "apply": { "type": "boolean", "description": "Declare it and type the variable" } }), &["function_id", "var"]) }),
            json!({ "name": "analysis", "description": "Control the analysis that runs again after set_prototype, set_variable and set_declarations: `hold` it for a batch of changes (they then only take effect in other functions once resumed), `resume` (runs what waits), `run` what waits now, or `status`. A function's own decompiled code shows its changes at once either way.",
                    "inputSchema": schema(json!({ "action": { "type": "string", "enum": ["hold", "resume", "run", "status"] } }), &["action"]) }),
            json!({ "name": "set_declarations", "description": "Replace the project's C declarations for the decompiler: structs, unions, enums and typedefs (laid out for each binary's architecture), and prototypes of functions by name (imports, and functions of any binary with that name). Give the whole text (get_declarations has the current one). Declarations with problems are left out and reported. The analysis runs again.",
                    "inputSchema": schema(json!({ "text": text("C declarations") }), &["text"]) }),
            json!({ "name": "library_paths", "description": "Where the project looks for the libraries its binaries need, besides their own folders and the system's places: folders (kept in the project, given to add_binaries or here) and a sysroot (a copy of another machine's files). With add: libraries the binaries lacked that are in those folders are added at once (with what they need). Without arguments: what is kept.",
                    "inputSchema": schema(json!({ "add": { "type": "array", "items": { "type": "string" }, "description": "Folders to look in" }, "remove": { "type": "array", "items": { "type": "string" }, "description": "Folders to stop looking in" }, "sysroot": { "type": "string" }, "no_sysroot": { "type": "boolean" } }), &[]) }),
            json!({ "name": "name_callbacks", "description": "Name a Windows program's callbacks that have no name yet for what registers them (from event_map): window procedures by their class (GuiTest_WndProc), dialog procedures by their caption (AboutGUITest_DlgProc), TimerProc_7, ThreadProc, HookProc_KEYBOARD_LL, EnumWindowsProc, Subclass_WndProc. Functions with a name are left alone.",
                    "inputSchema": schema(json!({ "binary_id": id("Binary") }), &["binary_id"]) }),
            json!({ "name": "guess_names", "description": "Guess names for a stripped binary's functions that have none, from the evidence measured right often enough on binaries with symbols: a message of its own naming it (\"read_config(): ...\") or a wrapper of one import. A guess starts guess_ (guess_CloseHandle, guess_read_config), ranks below every other name, and the function's comment says what it came from; rename_functions gives it a name like any other (drop the prefix to accept it).",
                    "inputSchema": schema(json!({ "binary_id": id("Binary") }), &["binary_id"]) }),
            json!({ "name": "carve", "description": "Take bytes out of a binary's file (from a file offset; length, or to the end; inflated with inflate: auto, zlib, gzip, deflate) and add them to the project as a binary of their own: a payload in the overlay, a DLL a dropper inflates. The file is written beside the project (PROJECT.carved/) and its bytes kept in the project. file_bytes with scan finds what to carve.",
                    "inputSchema": schema(json!({ "binary_id": id("Binary"), "offset": { "type": "string", "description": "File offset, hexadecimal" }, "length": { "type": "string", "description": "Bytes (hexadecimal; default: to the end of the file, or of the stream inflated)" }, "inflate": { "type": "string", "enum": ["auto", "zlib", "gzip", "deflate"] } }), &["binary_id", "offset"]) }),
            json!({ "name": "unpack", "description": "Unpack a packed program (UPX, or a packer of its own: binary_info says when a binary seems packed) by running its own stub in the emulator from the entry point until it runs code it unpacked: the image then in memory is written beside the project (PROJECT.carved/NAME.unpacked.exe) with the original entry point and the imports the stub looked up (GetProcAddress), and added as a binary of its own; its facts (binary_info) say where it came from. A self-extractor is run the same way: the files it writes (Windows' file functions over the emulator's own files, its own file to read) are kept in PROJECT.carved/NAME.extracted/, the programs and libraries among them added, with what it would start. A program carrying a RAR archive after it (RAR 1.5-4 headers; RAR 2.0's method or stored) has the archive's files taken out without running the stub, each checked by its CRC32, kept and added the same way (RAR 2.50's OS/2 self-extractor). A stub that needs what the emulator doesn't give stops, and says where. PE (32- and 64-bit x86), ELF (x86-64 and AArch64 Linux), and LX for archives, so far.",
                    "inputSchema": schema(json!({ "binary_id": id("Binary"), "max_steps": { "type": "integer", "description": "Instructions at most (default 1,000,000,000)" } }), &["binary_id"]) }),
            json!({ "name": "add_binaries", "description": "Analyse files and add them to the project (and the libraries they need). Paths are on the computer running this server.",
                    "inputSchema": schema(json!({ "paths": { "type": "array", "items": { "type": "string" }, "description": "Full paths" },
                        "deps": { "type": "boolean", "description": "Also add the libraries they need (default true)" },
                        "again": { "type": "boolean", "description": "Analyse files already in the project again though they haven't changed (as this version of Kire reads them; names, comments, bookmarks and the rest given are kept). A binary whose file is gone (or on the other system) is read from the project's copy: give its path as the project has it" },
                        "system_libraries": { "type": "boolean", "description": "Analyse the system's libraries (the Windows directory, /usr/lib, ...) as fully as the files and follow their own libraries; by default a system library is added with its exports only (default false: a Windows program's system DLLs, followed, are most of Windows)" },
                        "system_functions": { "type": "boolean", "description": "Analyse the system libraries the files need directly for their functions, without following those libraries' own (default false; system_libraries, when true, goes further)" },
                        "unpack": { "type": "boolean", "description": "Then unpack each file given in the emulator (as the unpack tool: its start run until it jumps into code it wrote; never on this computer): a packed program's image, or an installer's files, added beside it; a file that unpacks nothing stays as it is (default false; takes a while per file)" },
                        "unpack_max_steps": { "type": "integer", "description": "Instructions at most per file when unpack is true (default 1,000,000,000)" },
                        "lib_paths": { "type": "array", "items": { "type": "string" }, "description": "Folders to look for the libraries they need in, before the system's (binaries not installed: their libraries aren't where the system keeps them); kept in the project for later adds (library_paths)" },
                        "sysroot": { "type": "string", "description": "Look up system paths (/usr/lib, C:\\Windows\\System32) under this folder: a copy of another machine's files; kept in the project" },
                        "run_time_libraries": { "type": "boolean", "description": "Also add the libraries the files load by name at run time (LoadLibrary(\"x.dll\"), dlopen; default true): a program's resource DLL, its plug-ins" },
                        "new_project": { "type": "string", "description": "Add them to a new project of this name in the projects folder instead (made empty first; the whole server then works on it, as with new_project)" },
                        "skip_decompile": { "type": "boolean", "description": "Skip bulk pre-decompilation during add (default false); useful for huge 40+ MB binaries so they index quickly and functions decompile on demand" },
                        "embed": { "type": "string", "enum": ["added", "no", "all"], "description": "Whose bytes to keep in the project (compressed), so it is read without the files (from another computer, from the other system: a file added from WSL by a Windows server): added (default: those added, not the system libraries), no, all (all the project's binaries)" } }), &["paths"]) }),
        ]);
    }
    t
}

fn get_id(args: &Value, k: &str) -> Result<i64, String> {
    args[k]
        .as_i64()
        .or_else(|| args[k].as_str().and_then(|s| s.trim().parse().ok()))
        .ok_or_else(|| format!("give {k}"))
}

/// A function argument: its id, or a name or address `funcs::resolve`
/// finds.
/// While the project's analysis is being made again in the background (an
/// older Kire's): a line saying so, for the tools that show decompiled
/// code.
fn refreshing_note() -> String {
    match super::analysis::refresh_progress() {
        Some((done, total, now)) => format!(
            "(The project's analysis is from an older Kire and is being made again: {done} of {total} binaries done{}. Until then this code is from the older analysis.)\n",
            if now.is_empty() {
                String::new()
            } else {
                format!(", now {now}")
            }
        ),
        None => String::new(),
    }
}

fn fn_id(conn: &Connection, args: &Value, k: &str) -> Result<i64, String> {
    match &args[k] {
        Value::Number(n) => n.as_i64().ok_or_else(|| format!("give {k}")),
        Value::String(s) if !s.trim().is_empty() => super::funcs::resolve(conn, s),
        _ => Err(format!("give {k}")),
    }
}

/// `list_functions`' rows as a short table: id, address, size, calls,
/// callers, name (and demangled, the binary when several, the import).
fn functions_text(v: &Value) -> String {
    let rows = v["rows"].as_array().cloned().unwrap_or_default();
    let several = rows
        .iter()
        .map(|r| r["binary_id"].as_i64())
        .collect::<std::collections::HashSet<_>>()
        .len()
        > 1;
    let total = v["total"].as_i64().unwrap_or(rows.len() as i64);
    let offset = v["offset"].as_i64().unwrap_or(0);
    let mut out = format!(
        "{total} function{}{}\n{:>7}  {:>10}  {:>6}  {:>5}  {:>7}  name\n",
        if total == 1 { "" } else { "s" },
        if rows.len() as i64 >= total {
            String::new()
        } else {
            format!(
                ", {}-{} shown (offset goes on)",
                offset + 1,
                offset + rows.len() as i64
            )
        },
        "id",
        "address",
        "size",
        "calls",
        "callers"
    );
    for r in &rows {
        let label = r["label"].as_str().unwrap_or("");
        let mut name = label.to_string();
        if let Some(w) = r["piece_of_name"].as_str() {
            name.push_str(&format!("  [piece of {w}, id {}]", r["piece_of"]));
        }
        if let Some(d) = r["demangled"].as_str().filter(|d| *d != label) {
            name.push_str(&format!("  ({d})"));
        }
        if let Some(i) = r["import_name"].as_str() {
            name.push_str(&format!(
                "  [import {}{i}]",
                r["import_library"]
                    .as_str()
                    .map(|l| format!("{l}!"))
                    .unwrap_or_default()
            ));
        }
        if several {
            name.push_str(&format!("  in {}", r["binary"].as_str().unwrap_or("")));
        }
        out.push_str(&format!(
            "{:>7}  {:>10}  {:>6}  {:>5}  {:>7}  {name}\n",
            r["id"].as_i64().unwrap_or(0),
            r["address"].as_str().unwrap_or(""),
            r["size"].as_i64().unwrap_or(0),
            r["calls"].as_i64().unwrap_or(0),
            r["callers"].as_i64().unwrap_or(0)
        ));
    }
    out
}

fn strings_text(v: &Value) -> String {
    let rows = v["rows"].as_array().cloned().unwrap_or_default();
    let total = v["total"].as_i64().unwrap_or(rows.len() as i64);
    let offset = v["offset"].as_i64().unwrap_or(0);
    let mut out = format!(
        "{total} string{}{}\n",
        if total == 1 { "" } else { "s" },
        if rows.len() as i64 >= total {
            String::new()
        } else {
            format!(", {}-{} shown (offset goes on)", offset + 1, offset + rows.len() as i64)
        }
    );
    for r in &rows {
        let addr = r["address"]
            .as_str()
            .map(|a| format!("0x{a}"))
            .unwrap_or_else(|| format!("@{}", r["file_offset"].as_str().unwrap_or("?")));
        let sec = r["section"].as_str().unwrap_or("");
        let text: String = r["text"].as_str().unwrap_or("").chars().take(120).collect();
        let mut refs: Vec<String> = Vec::new();
        for x in r["refs"].as_array().into_iter().flatten() {
            let lbl = if let Some(l) = x["label"].as_str() {
                format!("{l} (id {})", x["function"])
            } else if x["data"].as_bool() == Some(true) {
                format!("data@0x{}", x["address"].as_str().unwrap_or(""))
            } else {
                format!("0x{}", x["address"].as_str().unwrap_or(""))
            };
            if !refs.contains(&lbl) && refs.len() < 4 {
                refs.push(lbl);
            }
        }
        let ref_total = r["refs"].as_array().map_or(0, Vec::len);
        let ref_str = if refs.is_empty() {
            String::new()
        } else if ref_total > refs.len() {
            format!("  <- {}, +{} more", refs.join(", "), ref_total - refs.len())
        } else {
            format!("  <- {}", refs.join(", "))
        };
        out.push_str(&format!("{addr:>12}  {sec:<8}  {text:?}{ref_str}\n"));
    }
    out
}

fn types_text(v: &Value) -> String {
    let rows = v["rows"].as_array().cloned().unwrap_or_default();
    let total = v["total"].as_i64().unwrap_or(rows.len() as i64);
    let hidden = v["hidden"].as_i64().unwrap_or(0);
    let offset = v["offset"].as_i64().unwrap_or(0);
    let mut out = format!(
        "{total} type{}{}{}\n{:>7}  {:>8}  {:>6}  {:>4}  name\n",
        if total == 1 { "" } else { "s" },
        if hidden > 0 {
            format!(" ({hidden} system/runtime types hidden; pass all: true to show)")
        } else {
            String::new()
        },
        if rows.len() as i64 >= total {
            String::new()
        } else {
            format!(", {}-{} shown", offset + 1, offset + rows.len() as i64)
        },
        "id",
        "kind",
        "size",
        "vtbl"
    );
    for r in &rows {
        let size = r["size"]
            .as_i64()
            .map(|n| n.to_string())
            .unwrap_or_else(|| "-".into());
        out.push_str(&format!(
            "{:>7}  {:>8}  {:>6}  {:>4}  {}\n",
            r["id"].as_i64().unwrap_or(0),
            r["kind"].as_str().unwrap_or(""),
            size,
            r["vtables"].as_i64().unwrap_or(0),
            r["name"].as_str().unwrap_or("")
        ));
    }
    out
}

fn exports_text(v: &Value) -> String {
    let rows = v["rows"].as_array().cloned().unwrap_or_default();
    let total = v["total"].as_i64().unwrap_or(rows.len() as i64);
    let offset = v["offset"].as_i64().unwrap_or(0);
    let mut out = format!(
        "{total} export{}{}\n{:>12}  {:>5}  {:>7}  name\n",
        if total == 1 { "" } else { "s" },
        if rows.len() as i64 >= total {
            String::new()
        } else {
            format!(", {}-{} shown", offset + 1, offset + rows.len() as i64)
        },
        "address",
        "ord",
        "fn_id"
    );
    for r in &rows {
        let addr = r["address"].as_str().unwrap_or("");
        let ord = r["ordinal"]
            .as_i64()
            .map(|n| n.to_string())
            .unwrap_or_else(|| "-".into());
        let fid = r["function_id"]
            .as_i64()
            .map(|n| n.to_string())
            .unwrap_or_else(|| "-".into());
        let mut name = r["name"].as_str().unwrap_or("").to_string();
        if let Some(d) = r["demangled"].as_str()
            && d != name
        {
            name.push_str(&format!("  ({d})"));
        }
        if let Some(f) = r["forwarder"].as_str() {
            name.push_str(&format!("  -> {f}"));
        }
        out.push_str(&format!("{addr:>12}  {ord:>5}  {fid:>7}  {name}\n"));
    }
    out
}

fn resources_text(v: &Value) -> String {
    let rows = v["rows"].as_array().cloned().unwrap_or_default();
    let total = v["total"].as_i64().unwrap_or(rows.len() as i64);
    let offset = v["offset"].as_i64().unwrap_or(0);
    let mut out = format!(
        "{total} resource entr{}{}\n",
        if total == 1 { "y" } else { "ies" },
        if rows.len() as i64 >= total {
            String::new()
        } else {
            format!(", {}-{} shown", offset + 1, offset + rows.len() as i64)
        }
    );
    for r in &rows {
        let origin = r["origin"].as_str().unwrap_or("");
        let text: String = r["text"].as_str().unwrap_or("").chars().take(200).collect();
        out.push_str(&format!("  {origin}: {text:?}\n"));
    }
    out
}

/// `search_code`'s result as text: each function with its matching lines.
fn search_text(v: &Value) -> String {
    let mut out = format!(
        "{} line{} matching {} in {} function{} ({} of {} functions searched, in their {})\n",
        v["matches"],
        if v["matches"] == 1 { "" } else { "s" },
        v["q"].as_str().unwrap_or(""),
        v["found"].as_array().map_or(0, Vec::len)
            + v["more_functions"].as_u64().unwrap_or(0) as usize,
        if v["found"].as_array().map_or(0, Vec::len)
            + v["more_functions"].as_u64().unwrap_or(0) as usize
            == 1
        {
            ""
        } else {
            "s"
        },
        v["searched"],
        v["functions"],
        if v["code"] == "c" {
            "decompiled code"
        } else {
            "disassembly"
        },
    );
    for f in v["found"].as_array().into_iter().flatten() {
        out.push_str(&format!(
            "\n{} (id {}, {}): {}\n{}",
            f["name"].as_str().unwrap_or(""),
            f["function_id"],
            f["address"].as_str().unwrap_or(""),
            f["matches"],
            f["lines"].as_str().unwrap_or("")
        ));
    }
    if let Some(m) = v["more_functions"].as_u64().filter(|&m| m > 0) {
        out.push_str(&format!("\n… and {m} more functions (raise limit)\n"));
    }
    if let Some(s) = v["stopped"].as_object() {
        out.push_str(&format!(
            "\n(the decompiler stopped after {} of the {} functions it had to decompile)\n",
            s["done"], s["of"]
        ));
    } else if let Some(n) = v["next"].as_u64() {
        out.push_str(&format!(
            "\n(stopped for time: offset {n} goes on from the function where it stopped)\n"
        ));
    }
    if let Some(n) = v["not_decompiled_count"].as_u64().filter(|&n| n > 0) {
        let list: Vec<String> = v["not_decompiled"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|f| format!("{}: {}", f["address"].as_str().unwrap_or(""), f["error"].as_str().unwrap_or("")))
            .collect();
        out.push_str(&format!("\nNot decompiled ({n}): {}\n", list.join("; ")));
    }
    if let Some(n) = v["not_kept"].as_u64().filter(|&n| n > 0) {
        out.push_str(&format!("\n({n} functions' code couldn't be kept: the project busy or not writable)\n"));
    }
    out
}

fn query_string(pairs: &[(&str, String)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .filter(|(_, v)| !v.is_empty())
        .map(|(k, v)| (k.to_string(), v.clone()))
        .collect()
}

fn opt(args: &Value, k: &str) -> String {
    match &args[k] {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        _ => String::new(),
    }
}

fn pretty(v: &Value) -> String {
    serde_json::to_string_pretty(v).unwrap_or_default()
}

fn call(
    conn: &Connection,
    project: &Path,
    read_only: bool,
    name: &str,
    args: &Value,
) -> Result<String, String> {
    let get = |path: &str, params: Vec<(String, String)>| -> Result<Value, String> {
        super::serve::api(conn, path, &params, !read_only).map_err(|(_, m)| m)
    };
    let change = |method: Method, path: &str, body: Value| -> Result<Value, String> {
        if read_only {
            return Err("the project is read-only (--read-only)".into());
        }
        let mut rw = super::open(project, false)?;
        let parts: Vec<&str> = path.split('/').collect();
        super::serve::change(&mut rw, &method, &parts, &body).map_err(|(_, m)| m)
    };
    // After a change to what the decompiler is told: the analysis again
    // for what it concerns (unless it is held). What happened, as text.
    let reanalyze = |_: &Value| -> Result<String, String> {
        let mut rw = super::open(project, false)?;
        let mut out = String::new();
        super::pending::after_change(&mut rw, &mut out)?;
        Ok(out)
    };
    let paging = |args: &Value| {
        vec![
            (
                "limit",
                if opt(args, "limit").is_empty() {
                    "100".into()
                } else {
                    opt(args, "limit")
                },
            ),
            ("offset", opt(args, "offset")),
        ]
    };
    // (Projects: switched for the whole server. Change 624.)
    if name == "list_projects" {
        return super::projects::list().map(|v| pretty(&v));
    }
    if name == "open_project" {
        return super::projects::open(&opt(args, "name")).map(|v| {
            format!("Working on {} now (the whole server: web viewer and every client).", v["current"].as_str().unwrap_or(""))
        });
    }
    if name == "new_project" {
        if read_only {
            return Err("the server is read-only (--read-only)".into());
        }
        return super::projects::create(&opt(args, "name")).map(|v| {
            format!("Made {} and working on it now (empty: add_binaries next).", v["current"].as_str().unwrap_or(""))
        });
    }
    if name == "add_binaries" && !opt(args, "new_project").is_empty() {
        if read_only {
            return Err("the server is read-only (--read-only)".into());
        }
        let made = super::projects::create(&opt(args, "new_project"))?;
        let path = std::path::PathBuf::from(made["current"].as_str().unwrap_or(""));
        let conn = super::serve::open(&path)?;
        let mut rest = args.clone();
        if let Some(o) = rest.as_object_mut() {
            o.remove("new_project");
        }
        let text = call(&conn, &path, read_only, "add_binaries", &rest)?;
        return Ok(format!("Made {} and working on it now.\n{text}", path.display()));
    }
    match name {
        "project_info" => get("project", vec![]).map(|v| pretty(&v)),
        "coverage" => {
            let b = get_id(args, "binary_id")?;
            let path = opt(args, "path");
            let clear = args["clear"].as_bool() == Some(true);
            let v = if clear || !path.is_empty() {
                if read_only {
                    return Err("the project is read-only (--read-only)".into());
                }
                let rw = super::open(project, false)?;
                let set = opt(args, "name");
                if clear {
                    super::coverage::clear(&rw, b, (!set.is_empty()).then_some(set.as_str()))?;
                    super::coverage::report(&rw, b)?
                } else {
                    let bytes = std::fs::read(&path).map_err(|err| format!("{path}: {err}"))?;
                    let set = if set.is_empty() {
                        std::path::Path::new(&path)
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_else(|| "coverage".into())
                    } else {
                        set
                    };
                    super::coverage::import(&rw, b, &bytes, &set)?
                }
            } else {
                get(&format!("binary/{b}/coverage"), vec![])?
            };
            Ok(super::coverage::text(&v))
        }
        "read_global" => {
            let b = get_id(args, "binary_id")?;
            let addr = opt(args, "address");
            if addr.is_empty() {
                return Err("address is required".into());
            }
            let ty = opt(args, "type");
            let count = args["count"].as_u64().unwrap_or(1).max(1) as usize;
            let v = super::data::global_overlay(
                conn,
                b,
                &addr,
                (!ty.is_empty()).then_some(ty.as_str()),
                count,
            )
            .map_err(|(_, m)| m)?;
            let mut out = format!(
                "{} as {} at 0x{} ({} bytes{}):\n",
                v["name"].as_str().unwrap_or(""),
                v["type"].as_str().unwrap_or(""),
                v["address"].as_str().unwrap_or(""),
                v["size"],
                if v["in_file"].as_bool() == Some(true) { "" } else { ", not in file" }
            );
            for f in v["fields"].as_array().into_iter().flatten() {
                let off = match (f["offset"].as_i64(), f["bit_offset"].as_i64(), f["bit_size"].as_i64()) {
                    (Some(o), Some(bo), Some(bs)) => format!("+{o:#x}:{bo}({bs}b)"),
                    (Some(o), _, _) => format!("+{o:#x}"),
                    _ => String::new(),
                };
                out.push_str(&format!(
                    "  {:<12} {:<28} {:<18} = {}  [{}]\n",
                    off,
                    f["name"].as_str().unwrap_or(""),
                    f["type"].as_str().unwrap_or(""),
                    f["value"].as_str().unwrap_or("?"),
                    f["bytes"].as_str().unwrap_or(""),
                ));
            }
            Ok(out)
        }
        "read_data" => {
            let rows = if opt(args, "rows").is_empty() {
                "60".to_string()
            } else {
                opt(args, "rows")
            };
            if !opt(args, "type").is_empty() {
                if opt(args, "address").is_empty() {
                    return Err("give address with type".into());
                }
                let q = query_string(&[
                    ("at", opt(args, "address")),
                    ("type", opt(args, "type")),
                    ("count", opt(args, "count")),
                ]);
                return get(&format!("binary/{}/data", get_id(args, "binary_id")?), q)
                    .map(|v| super::data::values_text(&v));
            }
            let q = query_string(&[
                ("at", opt(args, "address")),
                ("section", opt(args, "section")),
                ("rows", rows),
            ]);
            get(&format!("binary/{}/data", get_id(args, "binary_id")?), q)
                .map(|v| super::data::as_text(&v))
        }
        "event_map" => {
            let b = get_id(args, "binary_id")?;
            let v = get(&format!("binary/{b}/events"), vec![])?;
            let name: String = conn
                .query_row("SELECT name FROM binaries WHERE id = ?1", [b], |r| r.get(0))
                .unwrap_or_default();
            Ok(super::events::text(&name, &v))
        }
        "file_bytes" => {
            let q = query_string(&[
                ("offset", opt(args, "offset")),
                ("length", opt(args, "length")),
                ("inflate", opt(args, "inflate")),
                ("scan", opt(args, "scan")),
            ]);
            get(&format!("binary/{}/file", get_id(args, "binary_id")?), q)
                .map(|v| super::filebytes::view_text(&v))
        }
        "library_paths" => {
            let changing = ["add", "remove"]
                .iter()
                .any(|k| args[*k].as_array().is_some_and(|a| !a.is_empty()))
                || !opt(args, "sysroot").is_empty()
                || args["no_sysroot"].as_bool() == Some(true);
            if !changing {
                let v = get("lib_paths", vec![])?;
                let dirs: Vec<std::path::PathBuf> = v["lib_paths"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|d| d.as_str().map(std::path::PathBuf::from))
                    .collect();
                let root = v["sysroot"].as_str().map(std::path::PathBuf::from);
                return Ok(super::libpaths::text(&dirs, root.as_deref()));
            }
            let v = change(
                Method::Put,
                "lib_paths",
                json!({ "add": args["add"], "remove": args["remove"], "sysroot": opt(args, "sysroot"),
                        "no_sysroot": args["no_sysroot"].as_bool().unwrap_or(false) }),
            )?;
            Ok(v["output"].as_str().unwrap_or("").to_string())
        }
        "name_callbacks" => {
            let b = get_id(args, "binary_id")?;
            let v = change(
                Method::Post,
                &format!("binary/{b}/name_callbacks"),
                json!({}),
            )?;
            let named = v["named"].as_array().cloned().unwrap_or_default();
            if named.is_empty() {
                return Ok("No callback without a name (event_map lists them).".into());
            }
            let mut t = format!("{} callbacks named for what registers them:\n", named.len());
            for n in &named {
                t.push_str(&format!(
                    "  {}: {} -> {}\n",
                    n["address"].as_str().unwrap_or(""),
                    n["was"].as_str().unwrap_or(""),
                    n["name"].as_str().unwrap_or("")
                ));
            }
            Ok(t)
        }
        "guess_names" => {
            let b = get_id(args, "binary_id")?;
            let v = change(Method::Post, &format!("binary/{b}/guess_names"), json!({}))?;
            let named = v["named"].as_array().cloned().unwrap_or_default();
            if named.is_empty() {
                return Ok("No function to name by a guess: none without a name has strong enough evidence.".into());
            }
            let mut t = format!("{} functions named by a guess:\n", named.len());
            for n in &named {
                t.push_str(&format!(
                    "  {}: {} -> {} ({})\n",
                    n["address"].as_str().unwrap_or(""),
                    n["was"].as_str().unwrap_or(""),
                    n["name"].as_str().unwrap_or(""),
                    n["from"].as_str().unwrap_or("")
                ));
            }
            Ok(t)
        }
        "unpack" => {
            let mut body = json!({});
            if let Some(n) = args.get("max_steps").and_then(Value::as_u64) {
                body["max_steps"] = json!(n);
            }
            let v = change(
                Method::Post,
                &format!("binary/{}/unpack", get_id(args, "binary_id")?),
                body,
            )?;
            Ok(format!(
                "Written to {}\n{}\nAdded binary ids: {}",
                v["file"].as_str().unwrap_or(""),
                v["output"].as_str().unwrap_or("").trim_end(),
                v["added"]
            ))
        }
        "carve" => {
            let v = change(
                Method::Post,
                &format!("binary/{}/carve", get_id(args, "binary_id")?),
                json!({ "offset": opt(args, "offset"), "length": opt(args, "length"), "inflate": opt(args, "inflate") }),
            )?;
            Ok(format!(
                "Carved into {}\n{}\nAdded binary ids: {}",
                v["file"].as_str().unwrap_or(""),
                v["output"].as_str().unwrap_or("").trim_end(),
                v["added"]
            ))
        }
        "what_is_at" => get(
            &format!("binary/{}/goto", get_id(args, "binary_id")?),
            vec![("q".to_string(), opt(args, "address"))],
        )
        .map(|v| super::data::at_text(&v)),
        "lookup_declaration" => get(
            "headers/lookup",
            vec![
                ("q".to_string(), opt(args, "name")),
                ("kind".to_string(), opt(args, "kind")),
                ("limit".to_string(), "20".to_string()),
            ],
        )
        .map(|v| super::headers::lookup_text(&v)),
        "list_headers" => get("headers", vec![]).map(|v| pretty(&v)),
        "add_headers" => {
            let r = change(Method::Post, "headers", args.clone())?;
            Ok(format!(
                "Headers {} read.\n{}{}",
                r["id"],
                super::headers::report_text(
                    &json!({ "config": { "dir": opt(args, "dir") }, "report": r["report"] })
                ),
                r["output"].as_str().unwrap_or("")
            ))
        }
        "list_consts" => get("consts", vec![]).map(|v| super::consts::list_text(&v)),
        "add_consts" => {
            let r = change(Method::Post, "consts", args.clone())?;
            Ok(format!(
                "Constants {} added: {}.\n{}",
                r["id"],
                r["holds"].as_str().unwrap_or(""),
                r["output"].as_str().unwrap_or("")
            ))
        }
        "remove_consts" => {
            let r = change(
                Method::Delete,
                &format!("consts/{}", get_id(args, "id")?),
                json!({}),
            )?;
            Ok(format!("Removed.\n{}", r["output"].as_str().unwrap_or("")))
        }
        "remove_headers" => {
            let r = change(
                Method::Delete,
                &format!("headers/{}", get_id(args, "id")?),
                json!({}),
            )?;
            Ok(format!("Removed.\n{}", r["output"].as_str().unwrap_or("")))
        }
        "recovered_structs" => {
            let name = opt(args, "name");
            get(
                &format!("binary/{}/structs", get_id(args, "binary_id")?),
                vec![],
            )
            .map(|v| {
                super::decls::recovered_text(&v, Some(name.as_str()).filter(|n| !n.is_empty()))
            })
        }
        "list_binaries" => get("binaries", vec![]).map(|v| pretty(&v)),
        "argument_source" => get(
            &format!("function/{}/arg_source", fn_id(conn, args, "function_id")?),
            query_string(&[
                ("site", opt(args, "site")),
                ("callee", opt(args, "callee")),
                ("arg", opt(args, "arg")),
                ("depth", opt(args, "depth")),
            ]),
        )
        .map(|v| super::serve::arg_source_text(&v)),
        "field_refs" => get(
            &format!("binary/{}/field_refs", get_id(args, "binary_id")?),
            query_string(&[
                ("struct", opt(args, "struct")),
                ("offset", opt(args, "offset")),
            ]),
        )
        .map(|v| super::decls::field_refs_text(&v)),
        "annotations" => get(
            "annotations",
            query_string(&[("binary", opt(args, "binary_id"))]),
        )
        .map(|v| super::notes::annotations_text(&v)),
        "code_signature" => get(
            &format!("binary/{}/signature", get_id(args, "binary_id")?),
            vec![],
        )
        .map(|v| v["text"].as_str().unwrap_or("").to_string()),
        "binary_info" => {
            let mut v = get(&format!("binary/{}", get_id(args, "binary_id")?), vec![])?;
            // (What it does, in short: the capabilities tool has the APIs.)
            if let Some(caps) = v["capabilities"].as_array() {
                let short: Vec<String> = caps
                    .iter()
                    .map(|c| {
                        format!(
                            "{} ({} functions, {} calling its APIs themselves)",
                            c["tag"].as_str().unwrap_or(""),
                            c["functions"],
                            c["direct"]
                        )
                    })
                    .collect();
                v["capabilities"] = json!(short);
                v["capabilities_note"] = json!(
                    "the APIs of each: the capabilities tool; the functions: list_functions with tag"
                );
            }
            Ok(pretty(&v))
        }
        "list_functions" => {
            let mut q = vec![
                ("q", opt(args, "query")),
                ("sort", opt(args, "sort")),
                ("tag", opt(args, "tag")),
                (
                    "direct",
                    if args["direct"].as_bool() == Some(true) {
                        "1".into()
                    } else {
                        String::new()
                    },
                ),
            ];
            q.extend(paging(args));
            let path = match args["binary_id"].as_i64() {
                Some(b) => format!("binary/{b}/functions"),
                None => "functions".into(),
            };
            let v = get(&path, query_string(&q))?;
            Ok(if args["full"].as_bool() == Some(true) {
                pretty(&v)
            } else {
                functions_text(&v)
            })
        }
        "function_info" => get(
            &format!("function/{}", fn_id(conn, args, "function_id")?),
            vec![],
        )
        .map(|v| pretty(&v)),
        "call_graph" => {
            let q = query_string(&[("up", opt(args, "up")), ("down", opt(args, "down"))]);
            get(
                &format!("function/{}/callgraph", fn_id(conn, args, "function_id")?),
                q,
            )
            .map(|v| super::callgraph::as_text(&v))
        }
        "disassemble" => {
            let syntax = if opt(args, "syntax") == "att" {
                "att"
            } else {
                "intel"
            };
            let q = query_string(&[
                ("syntax", syntax.into()),
                ("start", opt(args, "start")),
                ("stop", opt(args, "stop")),
                ("grep", opt(args, "grep")),
                ("context", opt(args, "context")),
            ]);
            let path = if args["function_id"].is_null() {
                if args["binary_id"].is_null() || opt(args, "start").is_empty() {
                    return Err("give function_id, or binary_id and start".into());
                }
                format!("binary/{}/disasm", get_id(args, "binary_id")?)
            } else {
                format!("function/{}/disasm", fn_id(conn, args, "function_id")?)
            };
            let v = get(&path, q)?;
            let mut text = v["text"].as_str().unwrap_or("").to_string();
            if let Some(n) = v["matches"].as_u64() {
                text = format!(
                    "{n} line{} matching {}:\n{text}",
                    if n == 1 { "" } else { "s" },
                    v["grep"].as_str().unwrap_or("")
                );
            }
            if let Some(next) = v["next"].as_str() {
                text.push_str(&format!("\n(64 KB shown, to {next}: start {next} goes on)"));
            } else if v["truncated"].as_bool() == Some(true) {
                text.push_str("\n(only the first 64 KB are shown)");
            }
            if let Some(c) = v["comments"].as_array().filter(|c| !c.is_empty()) {
                text.push_str("\n\nComments:\n");
                for x in c {
                    text.push_str(&format!(
                        "  {}: {}\n",
                        x[0].as_str().unwrap_or(""),
                        x[1].as_str().unwrap_or("")
                    ));
                }
            }
            Ok(text)
        }
        "decompile" => {
            let compilable = args.get("compilable").and_then(Value::as_bool) == Some(true);
            let q = query_string(&[
                ("grep", opt(args, "grep")),
                ("context", opt(args, "context")),
            ]);
            let v = get(
                &format!(
                    "function/{}/{}",
                    fn_id(conn, args, "function_id")?,
                    if compilable {
                        "compilable"
                    } else {
                        "decompile"
                    }
                ),
                q,
            )?;
            let text = v["text"].as_str().unwrap_or("").to_string();
            let text = match v["matches"].as_u64() {
                Some(n) => format!(
                    "{n} line{} matching {} (their numbers in the whole):\n{text}",
                    if n == 1 { "" } else { "s" },
                    v["grep"].as_str().unwrap_or("")
                ),
                None => text,
            };
            Ok(format!("{}{text}", refreshing_note()))
        }
        "run_function" => {
            let calls = match args.get("calls").filter(|c| c.is_array()) {
                Some(c) => c.clone(),
                None if args.get("start").and_then(Value::as_str) == Some("dump") => json!([]),
                None => {
                    let f = fn_id(conn, args, "function_id")?;
                    json!([{ "function": f, "args": args.get("args").cloned().unwrap_or(json!([])) }])
                }
            };
            let mut spec = json!({ "calls": calls, "buffers": args.get("buffers").cloned().unwrap_or(json!({})) });
            if let Some(n) = args.get("max_steps").and_then(Value::as_u64) {
                spec["max_steps"] = json!(n);
            }
            if let Some(a) = args.get("against").and_then(Value::as_str) {
                spec["against"] = json!(a);
            }
            for k in ["pause", "show_memory", "dumps", "start"] {
                if let Some(v) = args.get(k) {
                    spec[k] = v.clone();
                }
            }
            let b = args.get("binary_id").and_then(Value::as_i64);
            let v = super::run::run(conn, b, &spec)?;
            Ok(super::run::run_text(&v))
        }
        "search_code" => {
            // (To the end unless `seconds` is given: a call that outlives
            // the client's own time limit goes on, and decompile_status
            // gives its answer.)
            let q = query_string(&[
                ("q", opt(args, "query")),
                ("code", opt(args, "code")),
                ("context", opt(args, "context")),
                ("limit", opt(args, "limit")),
                ("offset", opt(args, "offset")),
                ("seconds", opt(args, "seconds")),
            ]);
            let v = get(&format!("binary/{}/search", get_id(args, "binary_id")?), q)?;
            Ok(search_text(&v))
        }
        "recompile" => {
            let id = fn_id(conn, args, "function_id")?;
            let q = query_string(&[("server", opt(args, "server"))]);
            let v = get(&format!("function/{id}/recompile"), q)?;
            Ok(recompiled_text(&v))
        }
        "exceptions" => {
            let v = get(
                &format!("function/{}/exceptions", fn_id(conn, args, "function_id")?),
                vec![],
            )?;
            Ok(pretty(
                &json!({ "functions": v["functions"], "funclets": v["funclets"] }),
            ))
        }
        "function_ir" => {
            let v = get(
                &format!("function/{}/ir", fn_id(conn, args, "function_id")?),
                vec![],
            )?;
            Ok(v["ir"].as_str().unwrap_or("").to_string())
        }
        "vuln_audit" => {
            let v = get(&format!("binary/{}/audit", get_id(args, "binary_id")?), vec![])?;
            Ok(pretty(&v))
        }
        "dataflow_slice" => {
            let fid = fn_id(conn, args, "function_id")?;
            let q = query_string(&[
                ("var", opt(args, "var")),
                ("dir", opt(args, "dir")),
            ]);
            let v = get(&format!("function/{fid}/slice"), q)?;
            Ok(pretty(&v))
        }
        "decompile_graph" => {
            let fid = fn_id(conn, args, "function_id")?;
            let q = query_string(&[("mode", opt(args, "mode"))]);
            let v = get(&format!("function/{fid}/decompile-graph"), q)?;
            Ok(pretty(&v))
        }
        "xref_snippets" => {
            let fid = fn_id(conn, args, "function_id")?;
            let v = get(&format!("function/{fid}/xref-snippets"), vec![])?;
            Ok(pretty(&v))
        }
        "decompile_status" => {
            let mut q = vec![
                ("job", opt(args, "job")),
                ("binary", opt(args, "binary_id")),
            ];
            if let Some(me) = super::jobs::current() {
                q.push(("me", me.to_string()));
            }
            get("status", query_string(&q))
                .map(|v| format!("{}{}", refreshing_note(), super::kept::status_text(&v)))
        }
        "decompile_all" => {
            if read_only {
                return Err("the project is read-only (--read-only)".into());
            }
            let rw = super::open(project, false)?;
            let ids: Vec<i64> = match args["binary_id"].as_i64() {
                Some(id) => vec![id],
                None => super::query::select_many(&rw, &[])?
                    .into_iter()
                    .map(|r| r.id)
                    .collect(),
            };
            let v = super::serve::start_decompile_all(project.to_path_buf(), &rw, ids)?;
            Ok(pretty(&v))
        }
        "import_callers" => {
            let q = query_string(&[
                ("name", opt(args, "name")),
                ("binary", opt(args, "binary_id")),
            ]);
            get("import_callers", q).map(|v| super::callgraph::import_callers_text(&v))
        }
        "search_symbols" => {
            get("symbols", query_string(&[("q", opt(args, "query"))])).map(|v| pretty(&v))
        }
        "search_strings" => {
            let mut q = vec![("q", opt(args, "query"))];
            q.extend(paging(args));
            let path = match args["binary_id"].as_i64() {
                Some(b) => format!("binary/{b}/strings"),
                None => "strings".into(),
            };
            let v = get(&path, query_string(&q))?;
            Ok(if args["full"].as_bool() == Some(true) {
                pretty(&v)
            } else {
                strings_text(&v)
            })
        }
        "list_types" => {
            let mut q = vec![
                ("q", opt(args, "query")),
                (
                    "all",
                    if args["all"].as_bool() == Some(true) {
                        "1".into()
                    } else {
                        String::new()
                    },
                ),
            ];
            q.extend(paging(args));
            let path = match args["binary_id"].as_i64() {
                Some(b) => format!("binary/{b}/types"),
                None => "types".into(),
            };
            let v = get(&path, query_string(&q))?;
            Ok(if args["full"].as_bool() == Some(true) {
                pretty(&v)
            } else {
                types_text(&v)
            })
        }
        "exports" => {
            let mut q = vec![("q", opt(args, "query"))];
            q.extend(paging(args));
            let v = get(
                &format!("binary/{}/exports", get_id(args, "binary_id")?),
                query_string(&q),
            )?;
            Ok(if args["full"].as_bool() == Some(true) {
                pretty(&v)
            } else {
                exports_text(&v)
            })
        }
        "resources" => {
            let mut q = vec![("q", opt(args, "query"))];
            q.extend(paging(args));
            let v = get(
                &format!("binary/{}/resources", get_id(args, "binary_id")?),
                query_string(&q),
            )?;
            Ok(if args["full"].as_bool() == Some(true) {
                pretty(&v)
            } else {
                resources_text(&v)
            })
        }
        "type_info" => {
            let v = get(&format!("type/{}", get_id(args, "type_id")?), vec![])?;
            let mut v = v;
            // The C++ text says it best; the rest as data.
            let text = v["text"].as_str().map(str::to_string);
            if let Some(o) = v.as_object_mut() {
                o.remove("text");
            }
            Ok(match text {
                Some(t) => format!("{t}\n\n{}", pretty(&v)),
                None => pretty(&v),
            })
        }
        "imports" => get(
            &format!("binary/{}/imports", get_id(args, "binary_id")?),
            vec![],
        )
        .map(|v| pretty(&v)),
        "list_bookmarks" => get("bookmarks", vec![]).map(|v| pretty(&v)),
        "capabilities" => {
            let v = get(&format!("binary/{}", get_id(args, "binary_id")?), vec![])?;
            Ok(pretty(&json!({
                "binary": v["binary"]["name"],
                "capabilities": v["capabilities"],
                "languages": v["lang"],
                "built_with": v["built_with"],
                "build": v["build"],
                "functions_named_by_matching_code": v["counts"]["functions_matched"],
            })))
        }
        "naming_queue" => naming_queue(
            conn,
            get_id(args, "binary_id")?,
            args["limit"].as_i64().unwrap_or(30),
        ),
        "function_evidence" => {
            let f = fn_id(conn, args, "function_id")?;
            let lines = args["code_lines"].as_i64().unwrap_or(150).max(0) as usize;
            evidence(conn, f, lines, &get)
        }
        "rename_functions" => {
            let list = args["functions"]
                .as_array()
                .ok_or("give functions: [{function_id, name, comment}]")?;
            let mut out = String::new();
            for item in list {
                let f = match fn_id(conn, item, "function_id") {
                    Ok(f) => f,
                    Err(e) => {
                        // A library's import (`msjet35.dll#101`): its
                        // function when the library's code is in the
                        // project, else the import itself, for every
                        // binary importing it.
                        let sel = item["function_id"].as_str().unwrap_or("");
                        let Some((lib, imp)) = super::notes::import_selector(conn, sel) else {
                            out.push_str(&format!("skipped: {e}\n"));
                            continue;
                        };
                        let name = opt(item, "name");
                        let own: Option<i64> = conn
                            .query_row(
                                "SELECT f.id FROM imports i JOIN symbols s ON s.id = i.resolved_symbol_id
                                 JOIN functions f ON f.binary_id = s.binary_id AND f.address = s.address
                                 WHERE i.library = ?1 COLLATE NOCASE AND i.name = ?2 LIMIT 1",
                                rusqlite::params![lib, imp],
                                |r| r.get(0),
                            )
                            .ok();
                        let r = match own {
                            Some(f) => change(
                                Method::Put,
                                &format!("function/{f}/name"),
                                json!({ "name": name }),
                            )
                            .map(|_| format!("{f} ({lib}'s {imp}): {}", name.trim())),
                            None => change(
                                Method::Put,
                                "import-name",
                                json!({ "library": lib, "import": imp, "name": name }),
                            )
                            .map(|v| {
                                format!(
                                    "{lib}!{imp}: {} ({} call{} in the project)",
                                    name.trim(),
                                    v["calls"],
                                    if v["calls"] == json!(1) { "" } else { "s" }
                                )
                            }),
                        };
                        match r {
                            Ok(line) => out.push_str(&format!("{line}\n")),
                            Err(e) => out.push_str(&format!("{sel}: not renamed: {e}\n")),
                        }
                        continue;
                    }
                };
                let name = opt(item, "name");
                let r = change(
                    Method::Put,
                    &format!("function/{f}/name"),
                    json!({ "name": name }),
                )
                .and_then(|_| {
                    let c = opt(item, "comment");
                    if c.trim().is_empty() {
                        Ok(Value::Null)
                    } else {
                        change(
                            Method::Put,
                            &format!("function/{f}/comment"),
                            json!({ "text": c }),
                        )
                    }
                });
                match r {
                    Ok(_) => out.push_str(&format!("{f}: {}\n", name.trim())),
                    Err(e) => out.push_str(&format!("{f}: not renamed: {e}\n")),
                }
            }
            Ok(out)
        }
        "sql" => get("sql", query_string(&[("q", opt(args, "query"))])).map(|v| pretty(&v)),
        "get_declarations" => {
            let mut q = Vec::new();
            if let Some(b) = args["binary_id"].as_i64() {
                q.push(("binary".to_string(), b.to_string()));
            }
            let v = get("declarations", q)?;
            let mut text = format!(
                "Declarations:\n{}\n",
                v["text"].as_str().unwrap_or("(none)")
            );
            if let Some(errs) = v["errors"].as_array().filter(|e| !e.is_empty()) {
                text.push_str("\nProblems (these declarations are left out):\n");
                for e in errs {
                    text.push_str(&format!(
                        "  line {}: {}\n",
                        e["line"],
                        e["message"].as_str().unwrap_or("")
                    ));
                }
            }
            if let Some(d) = v["declared"].as_array().filter(|d| !d.is_empty()) {
                text.push_str("\nAs understood (offsets and sizes):\n");
                for x in d {
                    text.push_str(x.as_str().unwrap_or(""));
                    text.push('\n');
                }
            }
            Ok(text)
        }
        "set_prototype" => {
            let f = fn_id(conn, args, "function_id")?;
            let v = change(
                Method::Put,
                &format!("function/{f}/prototype"),
                json!({ "decl": opt(args, "decl") }),
            )?;
            let ran = reanalyze(&v)?;
            Ok(match v["name"].as_str() {
                Some(n) => format!("Function {f} is now {n}, with that prototype.\n{ran}"),
                None => format!("Function {f} has no prototype given any more.\n{ran}"),
            })
        }
        "set_variable" => {
            let f = fn_id(conn, args, "function_id")?;
            let v = change(
                Method::Put,
                &format!("function/{f}/variable"),
                json!({ "var": opt(args, "var"), "name": opt(args, "name"), "type": opt(args, "type") }),
            )?;
            let ran = reanalyze(&v)?;
            Ok(format!(
                "{} of function {f} set.{}\n{ran}",
                opt(args, "var"),
                v["note"]
                    .as_str()
                    .map(|n| format!(" ({n})"))
                    .unwrap_or_default()
            ))
        }
        "define_code" => {
            let b = opt(args, "binary_id");
            if b.is_empty() {
                return Err("give binary_id".into());
            }
            if opt(args, "address").is_empty() {
                let v = get(&format!("binary/{b}/code"), Vec::new())?;
                let marks = v["marks"].as_array().cloned().unwrap_or_default();
                if marks.is_empty() {
                    return Ok(format!("Nothing is said about the code of binary {b}.\n"));
                }
                let mut out = String::new();
                for m in marks {
                    let a = m["address"].as_str().unwrap_or("");
                    match m["kind"].as_str() {
                        Some("data") => out
                            .push_str(&format!("{a}..{}: data\n", m["end"].as_str().unwrap_or(""))),
                        _ => out.push_str(&format!("{a}: a function starts here\n")),
                    }
                }
                return Ok(out);
            }
            let v = change(
                Method::Put,
                &format!("binary/{b}/code"),
                json!({
                    "address": opt(args, "address"),
                    "kind": opt(args, "kind"),
                    "end": opt(args, "end"),
                    "remove": args["remove"].as_bool().unwrap_or(false),
                }),
            )?;
            Ok(v["text"].as_str().unwrap_or("").to_string())
        }
        "set_jump_table" => {
            let f = fn_id(conn, args, "function_id")?;
            let v = change(
                Method::Put,
                &format!("function/{f}/switch"),
                json!({
                    "jump": opt(args, "jump"),
                    "count": args.get("count").cloned().unwrap_or(Value::Null),
                    "targets": opt(args, "targets"),
                    "remove": args["remove"].as_bool().unwrap_or(false),
                }),
            )?;
            let ran = reanalyze(&v)?;
            Ok(format!(
                "The jump table at {} of function {f} set.\n{ran}",
                opt(args, "jump")
            ))
        }
        "struct_from_usage" => {
            let f = fn_id(conn, args, "function_id")?;
            let apply = args["apply"].as_bool().unwrap_or(false);
            let v = change(
                Method::Post,
                &format!("function/{f}/struct"),
                json!({ "var": opt(args, "var"), "name": opt(args, "name"), "apply": apply }),
            )?;
            let decl = v["decl"].as_str().unwrap_or("").to_string();
            if !apply {
                return Ok(decl);
            }
            let ran = reanalyze(&v)?;
            Ok(format!(
                "{decl}Declared, and {} of function {f} is a struct {}*.\n{ran}",
                opt(args, "var"),
                v["name"].as_str().unwrap_or("")
            ))
        }
        "set_declarations" => {
            let v = change(
                Method::Put,
                "declarations",
                json!({ "text": opt(args, "text") }),
            )?;
            let ran = reanalyze(&v)?;
            let mut text = format!("Declarations stored.\n{ran}");
            if let Some(errs) = v["errors"].as_array().filter(|e| !e.is_empty()) {
                text.push_str("\nProblems (these declarations are left out until fixed):\n");
                for e in errs {
                    text.push_str(&format!(
                        "  line {}: {}\n",
                        e["line"],
                        e["message"].as_str().unwrap_or("")
                    ));
                }
            }
            Ok(text)
        }
        "analysis" => {
            let action = opt(args, "action");
            if read_only && action != "status" {
                return Err("the project is read-only (--read-only)".into());
            }
            let mut rw = super::open(project, false)?;
            let mut out = String::new();
            match action.as_str() {
                "hold" => {
                    super::pending::set_held(&rw, true)?;
                    out.push_str("The analysis is held: changes wait until it is resumed.\n");
                }
                "resume" => {
                    super::pending::set_held(&rw, false)?;
                    let ran = super::pending::run(&mut rw, |_| {})?;
                    out.push_str("The analysis is resumed.\n");
                    super::pending::report(&ran, &mut out);
                }
                "run" => {
                    let ran = super::pending::run(&mut rw, |_| {})?;
                    super::pending::report(&ran, &mut out);
                }
                _ => {}
            }
            let (n, _) = super::pending::waiting(&rw)?;
            out.push_str(&format!(
                "Held: {}. Changes waiting: {n}.\n",
                if super::pending::held(&rw) {
                    "yes"
                } else {
                    "no"
                }
            ));
            Ok(out)
        }
        "rename_struct" => {
            let b = get_id(args, "binary_id")?;
            let old = opt(args, "struct");
            change(
                Method::Put,
                &format!("binary/{b}/struct/{old}"),
                json!({ "name": opt(args, "name") }),
            )?;
            Ok(if opt(args, "name").trim().is_empty() {
                format!("{old} has the name made up for it again.")
            } else {
                format!("{old} is now struct {}.", opt(args, "name").trim())
            })
        }
        "compare_functions" => {
            let (a, b) = (fn_id(conn, args, "a")?, fn_id(conn, args, "b")?);
            let q = if args["disasm"].as_bool().unwrap_or(false) {
                query_string(&[("code", "disasm".into())])
            } else {
                Vec::new()
            };
            let v = get(&format!("function/{a}/versus/{b}"), q)?;
            let mut out = format!(
                "{} (id {a}) and {} (id {b}): {} lines the same, {} changed, {} only in the first, {} only in the second\n\n",
                v["a"]["label"].as_str().unwrap_or("?"),
                v["b"]["label"].as_str().unwrap_or("?"),
                v["same"],
                v["changed"],
                v["only_a"],
                v["only_b"]
            );
            for r in v["rows"].as_array().into_iter().flatten() {
                let mark = match r["kind"].as_str() {
                    Some("same") => ' ',
                    Some("changed") => '~',
                    Some("only-a") => '-',
                    _ => '+',
                };
                out.push_str(&format!(
                    "{mark} {:<60} | {}\n",
                    r["a"].as_str().unwrap_or(""),
                    r["b"].as_str().unwrap_or("")
                ));
            }
            Ok(out)
        }
        "diff_binaries" => {
            let (a, b) = (get_id(args, "a")?, get_id(args, "b")?);
            let flag = |k: &str| {
                if args[k].as_bool().unwrap_or(false) {
                    "1"
                } else {
                    ""
                }
            };
            let q = query_string(&[
                ("ignore_names", flag("ignore_names").into()),
                ("all", flag("all").into()),
            ]);
            get(&format!("diff/{a}/{b}"), q).map(|v| pretty(&v))
        }
        "carry_names" => {
            let (a, b) = (get_id(args, "a")?, get_id(args, "b")?);
            let possible = args["possible"].as_bool().unwrap_or(false);
            let v = change(
                Method::Post,
                &format!("diff/{a}/{b}/carry"),
                json!({ "possible": possible }),
            )?;
            Ok(format!(
                "Carried {} names and {} function comments from binary {a} to binary {b}.",
                v["names"], v["comments"]
            ))
        }
        "annotate_function" => {
            // All of it, then the analysis once.
            let f = fn_id(conn, args, "function_id")?;
            let (binary, _) = super::notes::function_place(conn, f)?;
            let mut done: Vec<String> = Vec::new();
            let mut problems: Vec<String> = Vec::new();
            let mut ran_needed = false;
            let mut note = |what: String, r: Result<Value, String>, done: &mut Vec<String>| match r
            {
                Ok(_) => done.push(what),
                Err(e) => problems.push(format!("{what}: {e}")),
            };
            if let Some(n) = args.get("name").and_then(Value::as_str) {
                let r = change(
                    Method::Put,
                    &format!("function/{f}/name"),
                    json!({ "name": n }),
                );
                note(format!("named {n}"), r, &mut done);
            }
            if let Some(d) = args.get("prototype").and_then(Value::as_str) {
                let r = change(
                    Method::Put,
                    &format!("function/{f}/prototype"),
                    json!({ "decl": d }),
                );
                ran_needed |= r.is_ok();
                note("prototype".into(), r, &mut done);
            }
            if let Some(t) = args.get("comment").and_then(Value::as_str) {
                let r = change(
                    Method::Put,
                    &format!("function/{f}/comment"),
                    json!({ "text": t }),
                );
                note("comment".into(), r, &mut done);
            }
            for c in args["comments"].as_array().into_iter().flatten() {
                let a = opt(c, "address");
                let r = change(
                    Method::Put,
                    &format!("binary/{binary}/comment"),
                    json!({ "address": a, "text": opt(c, "text") }),
                );
                note(format!("comment at {a}"), r, &mut done);
            }
            for v in args["variables"].as_array().into_iter().flatten() {
                let var = opt(v, "var");
                let r = change(
                    Method::Put,
                    &format!("function/{f}/variable"),
                    json!({ "var": var, "name": opt(v, "name"), "type": opt(v, "type") }),
                );
                if let Ok(x) = &r
                    && let Some(n) = x["note"].as_str()
                {
                    done.push(n.to_string());
                }
                ran_needed |= r.is_ok();
                note(format!("variable {var}"), r, &mut done);
            }
            if let Some(b) = args.get("bookmark").and_then(Value::as_str) {
                let r = change(
                    Method::Post,
                    "bookmarks",
                    json!({ "function_id": f, "note": b }),
                );
                note("bookmark".into(), r, &mut done);
            }
            let ran = if ran_needed {
                reanalyze(&json!({}))?
            } else {
                String::new()
            };
            let mut out = format!(
                "Function {f}: {}.\n",
                if done.is_empty() {
                    "nothing done".to_string()
                } else {
                    done.join("; ")
                }
            );
            if !problems.is_empty() {
                out.push_str(&format!("Not done: {}\n", problems.join("; ")));
            }
            out.push_str(&ran);
            Ok(out)
        }
        "rename_function" => {
            let f = fn_id(conn, args, "function_id")?;
            change(
                Method::Put,
                &format!("function/{f}/name"),
                json!({ "name": opt(args, "name") }),
            )?;
            Ok(if opt(args, "name").trim().is_empty() {
                format!("Function {f} is called by its symbol again.")
            } else {
                format!("Function {f} is now called {}.", opt(args, "name").trim())
            })
        }
        "set_comment" => {
            let f = fn_id(conn, args, "function_id")?;
            let text = opt(args, "text");
            let address = opt(args, "address");
            if address.trim().is_empty() {
                change(
                    Method::Put,
                    &format!("function/{f}/comment"),
                    json!({ "text": text }),
                )?;
            } else {
                let (binary, _) = super::notes::function_place(conn, f)?;
                change(
                    Method::Put,
                    &format!("binary/{binary}/comment"),
                    json!({ "address": address, "text": text }),
                )?;
            }
            Ok(if text.trim().is_empty() {
                "Comment removed.".into()
            } else {
                "Comment saved.".into()
            })
        }
        "add_bookmark" => {
            let f = fn_id(conn, args, "function_id")?;
            let v = change(
                Method::Post,
                "bookmarks",
                json!({ "function_id": f, "note": opt(args, "note") }),
            )?;
            Ok(format!("Bookmark {} on function {f}.", v["id"]))
        }
        "remove_bookmark" => {
            let b = get_id(args, "bookmark_id")?;
            change(Method::Delete, &format!("bookmark/{b}"), json!({}))?;
            Ok(format!("Bookmark {b} removed."))
        }
        "add_binaries" => {
            let v = change(
                Method::Post,
                "binaries",
                json!({ "paths": args["paths"], "deps": args["deps"].as_bool().unwrap_or(true),
                        "again": args["again"].as_bool().unwrap_or(false),
                        "system_libraries": args["system_libraries"].as_bool().unwrap_or(false),
                        "system_functions": args["system_functions"].as_bool().unwrap_or(false),
                        "unpack": args["unpack"].as_bool().unwrap_or(false),
                        "unpack_max_steps": args.get("unpack_max_steps").and_then(Value::as_u64),
                        "embed": opt(args, "embed"),
                        "lib_paths": args["lib_paths"], "sysroot": opt(args, "sysroot"),
                        "run_time_libraries": args["run_time_libraries"].as_bool().unwrap_or(true),
                        "skip_decompile": args["skip_decompile"].as_bool().unwrap_or(false) }),
            )?;
            Ok(format!(
                "{}\nAdded binary ids: {}",
                v["output"].as_str().unwrap_or("").trim_end(),
                v["added"]
            ))
        }
        "debug_status" => {
            let q = query_string(&[
                ("since", opt(args, "since_seq")),
                ("wait_ms", opt(args, "wait_ms")),
            ]);
            get("debug/status", q).map(|v| debug_status_text(&v))
        }
        "debug_connect" => {
            let v = change(Method::Post, "debug/connect", args.clone())?;
            Ok(debug_status_text(&v))
        }
        "debug_disconnect" => {
            let v = change(Method::Post, "debug/disconnect", json!({}))?;
            Ok(debug_status_text(&v))
        }
        "debug_control" => {
            let v = change(Method::Post, "debug/control", args.clone())?;
            Ok(debug_status_text(&v))
        }
        "debug_breakpoint" => {
            let v = change(Method::Post, "debug/breakpoint", args.clone())?;
            Ok(debug_status_text(&v))
        }
        "debug_memory" => {
            let hex = opt(args, "hex");
            if hex.trim().is_empty() {
                let q = query_string(&[
                    ("address", opt(args, "address")),
                    ("size", opt(args, "size")),
                    (
                        "raw",
                        if args["raw"].as_bool() == Some(true) {
                            "1".into()
                        } else {
                            String::new()
                        },
                    ),
                ]);
                get("debug/memory", q).map(|v| pretty(&v))
            } else {
                change(Method::Post, "debug/memory", args.clone()).map(|v| pretty(&v))
            }
        }
        "debug_register" => {
            let v = change(Method::Post, "debug/register", args.clone())?;
            Ok(debug_status_text(&v))
        }
        "debug_thread" => {
            let v = change(Method::Post, "debug/thread", args.clone())?;
            Ok(debug_status_text(&v))
        }
        "sync_annotations" => {
            let action = args["action"].as_str().unwrap_or("export");
            if action == "import" {
                let v = change(Method::Post, "annotations/import", args.clone())?;
                Ok(v["summary"].as_str().unwrap_or("imported").to_string())
            } else {
                let mut params = Vec::new();
                if let Some(b) = args["binary_id"].as_i64() {
                    params.push(("binary".into(), b.to_string()));
                }
                let v = get("annotations/export", params)?;
                Ok(v["text"].as_str().unwrap_or("").to_string())
            }
        }
        "yara_rule" => {
            let fid = args["function_id"].as_i64().ok_or("missing function_id")?;
            let max_bytes = args["max_bytes"].as_i64().unwrap_or(256);
            let v = get(
                &format!("function/{fid}/yara"),
                vec![("max_bytes".into(), max_bytes.to_string())],
            )?;
            Ok(v["rule"].as_str().unwrap_or("").to_string())
        }
        "resolve_hash" => {
            let mut q: Vec<(String, String)> = Vec::new();
            if let Some(h) = args["hash"].as_str().filter(|s| !s.is_empty()) {
                q.push(("hash".into(), h.to_string()));
            }
            if let Some(b) = args["binary_id"].as_i64() {
                q.push(("binary".into(), b.to_string()));
            }
            if let Some(f) = args["function_id"].as_i64() {
                q.push(("function".into(), f.to_string()));
            }
            if let Some(a) = args["algo"].as_str().filter(|s| !s.is_empty()) {
                q.push(("algo".into(), a.to_string()));
            }
            let v = get("hashdb", q)?;
            Ok(serde_json::to_string_pretty(&v).unwrap_or_default())
        }
        "debug_facts" => {
            let action = args["action"].as_str().unwrap_or("list");
            match action {
                "record" => {
                    let v = change(Method::Post, "debug/facts/record", args.clone())?;
                    Ok(format!(
                        "Recorded {} debugger fact(s) from {} (ids: {})",
                        v["recorded"],
                        v["source"].as_str().unwrap_or("manual"),
                        v["ids"]
                    ))
                }
                "delete" => {
                    let fid = args["id"].as_i64().ok_or("missing fact id")?;
                    let v = change(Method::Delete, &format!("debug/facts/{fid}"), json!({}))?;
                    Ok(format!("Deleted fact {fid}: {}", v["deleted"]))
                }
                _ => {
                    let mut params = Vec::new();
                    if let Some(b) = args["binary_id"].as_i64() {
                        params.push(("binary".into(), b.to_string()));
                    }
                    if let Some(k) = args["kind"].as_str() {
                        params.push(("kind".into(), k.to_string()));
                    }
                    if let Some(a) = args["address"].as_str() {
                        params.push(("address".into(), a.to_string()));
                    }
                    let v = get("debug/facts", params)?;
                    let arr = v["facts"].as_array().cloned().unwrap_or_default();
                    if arr.is_empty() {
                        return Ok("No recorded debugger facts.".into());
                    }
                    let mut out = format!("Recorded debugger facts ({}):\n", arr.len());
                    for f in arr {
                        out.push_str(&format!(
                            "  #{} [{} / {}] {} -> {}  {}  ({})\n",
                            f["id"],
                            f["source"].as_str().unwrap_or("?"),
                            f["kind"].as_str().unwrap_or("?"),
                            f["address"].as_str().unwrap_or("-"),
                            f["target_address"].as_str().unwrap_or("-"),
                            f["value"].as_str().unwrap_or("").chars().take(120).collect::<String>(),
                            f["note"].as_str().unwrap_or(""),
                        ));
                    }
                    Ok(out)
                }
            }
        }
        "debug_command" => {
            let v = change(Method::Post, "debug/command", args.clone())?;
            let out = v["output"].as_str().unwrap_or("");
            if out.is_empty() {
                Ok(format!(
                    "> {} (no output; event_seq {})",
                    v["command"].as_str().unwrap_or(""),
                    v["event_seq"]
                ))
            } else {
                Ok(format!(
                    "> {}\n{}",
                    v["command"].as_str().unwrap_or(""),
                    out.trim_end()
                ))
            }
        }
        _ => Err(format!("no tool called {name}")),
    }
}

fn debug_status_text(v: &Value) -> String {
    if v["connected"].as_bool() != Some(true) {
        return format!(
            "Debugger disconnected (event_seq {}).",
            v["event_seq"].as_u64().unwrap_or(0)
        );
    }
    let backend = v["backend"].as_str().unwrap_or("gdb");
    let target_str = if backend == "windbg" {
        v["host"].as_str().unwrap_or("cdb").to_string()
    } else {
        format!(
            "{}:{}",
            v["host"].as_str().unwrap_or("?"),
            v["port"].as_u64().unwrap_or(0)
        )
    };
    let mut out = format!(
        "Debugger ({backend}) {} @ {target_str} [{}] (event_seq {})\n",
        v["state"].as_str().unwrap_or("?"),
        v["arch"].as_str().unwrap_or("?"),
        v["event_seq"].as_u64().unwrap_or(0),
    );
    if let Some(reason) = v["stop_reason"].as_str()
        && !reason.is_empty()
    {
        out.push_str(&format!("Reason: {reason}\n"));
    }
    if let Some(sb) = v["static_base"].as_str() {
        out.push_str(&format!(
            "Base: static 0x{sb} | runtime 0x{} (slide +0x{})\n",
            v["runtime_base"].as_str().unwrap_or("0"),
            v["slide"].as_str().unwrap_or("0")
        ));
    }
    if let Some(pc) = v["pc"].as_str() {
        let rt = v["runtime_pc"].as_str().unwrap_or(pc);
        let loc = v["location"]["label"].as_str().unwrap_or("");
        if loc.is_empty() {
            out.push_str(&format!("PC: 0x{pc} (runtime 0x{rt})\n"));
        } else {
            out.push_str(&format!("PC: 0x{pc} (runtime 0x{rt}) — {loc}\n"));
        }
    }
    if let Some(insns) = v["live_disasm"].as_array()
        && !insns.is_empty()
    {
        out.push_str("Instructions at PC:\n");
        for (i, ins) in insns.iter().take(6).enumerate() {
            let mark = if i == 0 { ">" } else { " " };
            out.push_str(&format!(
                " {mark} 0x{}: {}\n",
                ins["address"].as_str().unwrap_or("0"),
                ins["text"].as_str().unwrap_or("")
            ));
        }
    }
    if let Some(regs) = v["registers"].as_array()
        && !regs.is_empty()
    {
        out.push_str("Registers:\n");
        for r in regs.iter().take(24) {
            let mark = if r["changed"].as_bool() == Some(true) {
                "*"
            } else {
                " "
            };
            out.push_str(&format!(
                " {mark}{:<6} = 0x{}\n",
                r["name"].as_str().unwrap_or(""),
                r["hex"].as_str().unwrap_or("0")
            ));
        }
    }
    if let Some(bps) = v["breakpoints"].as_array()
        && !bps.is_empty()
    {
        let list: Vec<String> = bps
            .iter()
            .map(|b| {
                format!(
                    "0x{} ({})",
                    b["address"].as_str().unwrap_or("0"),
                    b["kind"].as_str().unwrap_or("sw")
                )
            })
            .collect();
        out.push_str(&format!("Breakpoints: {}\n", list.join(", ")));
    }
    if let Some(threads) = v["threads"].as_array()
        && !threads.is_empty()
    {
        let cur = v["current_thread"].as_str().unwrap_or("");
        let list: Vec<String> = threads
            .iter()
            .filter_map(Value::as_str)
            .map(|t| if t == cur { format!("*{t}") } else { t.to_string() })
            .collect();
        out.push_str(&format!("Threads: {}\n", list.join(", ")));
    }
    out
}

/// Unnamed functions of a binary, those whose callees all have names first.
fn naming_queue(conn: &Connection, binary: i64, limit: i64) -> Result<String, String> {
    let named = format!(
        "(f.name IS NOT NULL OR f.matched_name IS NOT NULL OR f.import_name IS NOT NULL OR {} IS NOT NULL)",
        super::notes::user_name_sql("f")
    );
    let sql = format!(
        "WITH unnamed AS (SELECT f.id FROM functions f WHERE f.binary_id = ?1 AND NOT {named})
         SELECT f.id, printf('%x', f.address) AS address, f.size, f.calls, f.callers,
                (SELECT COUNT(DISTINCT c.callee_id) FROM calls c
                  WHERE c.caller_id = f.id AND c.callee_id <> f.id AND c.callee_id IN unnamed) AS unnamed_callees,
                (SELECT group_concat(t.tag, ',') FROM function_tags t WHERE t.function_id = f.id AND t.direct >= 1) AS tags
         FROM functions f WHERE f.id IN unnamed
         ORDER BY unnamed_callees, f.size LIMIT ?2"
    );
    let total: i64 = conn
        .query_row(
            &format!("SELECT COUNT(*) FROM functions f WHERE f.binary_id = ?1 AND NOT {named}"),
            [binary],
            |r| r.get(0),
        )
        .map_err(super::e)?;
    let mut st = conn.prepare(&sql).map_err(super::e)?;
    let rows = st
        .query_map(rusqlite::params![binary, limit.clamp(1, 500)], |r| {
            Ok(format!(
                "{}\t0x{}\t{}\t{}\t{}\t{}\t{}",
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, Option<String>>(6)?.unwrap_or_default()
            ))
        })
        .map_err(super::e)?;
    let mut out = format!(
        "{total} functions without a name; those whose callees are all named first.\nid\taddress\tsize\tcalls\tcallers\tunnamed callees\tdoes (APIs it calls)\n"
    );
    for r in rows {
        out.push_str(&r.map_err(super::e)?);
        out.push('\n');
    }
    Ok(out)
}

/// A GET on the API: path and query, the JSON answer.
type ApiGet<'a> = dyn Fn(&str, Vec<(String, String)>) -> Result<Value, String> + 'a;

/// What hints at what a function does, compactly.
fn evidence(conn: &Connection, id: i64, code_lines: usize, get: &ApiGet) -> Result<String, String> {
    let d = get(&format!("function/{id}"), vec![])?;
    let f = &d["function"];
    let s = |v: &Value| v.as_str().unwrap_or("").to_string();
    let mut out = format!(
        "{} (id {id}) in {}, at 0x{}, {} bytes; found by {}\n",
        s(&f["label"]),
        s(&f["binary"]),
        s(&f["address"]),
        f["size"],
        s(&f["sources"])
    );
    if let Some(m) = f["matched_name"].as_str() {
        match f["matched_binary"].as_str() {
            Some(b) => out.push_str(&format!("Same code as {m} in {b}\n")),
            None => out.push_str(&format!("Same code as the library function {m}\n")),
        }
    }
    if let Some(src) = f["source_file"].as_str() {
        out.push_str(&format!("Source: {src}:{}\n", f["source_line"]));
    }
    if let Some(c) = d["comment"].as_str() {
        out.push_str(&format!("Comment: {c}\n"));
    }
    // What it does.
    let tags: Vec<String> = d["tags"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|t| {
                    format!(
                        "{} ({}: {})",
                        s(&t["tag"]),
                        match t["direct"].as_i64() {
                            Some(2) => "is",
                            Some(1) => "calls",
                            _ => "through callees",
                        },
                        s(&t["apis"])
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    if !tags.is_empty() {
        out.push_str(&format!("Does: {}\n", tags.join("; ")));
    }
    // Known constants: what algorithm it is likely part of.
    let mut algos: Vec<String> = Vec::new();
    for c in d["consts"].as_array().into_iter().flatten() {
        let a = s(&c["algo"]).to_string();
        let w = s(&c["what"]).to_string();
        match algos.iter_mut().find(|x| x.starts_with(&format!("{a} ("))) {
            Some(x) => {
                if !x.contains(&w) {
                    x.pop();
                    x.push_str(&format!(", {w})"));
                }
            }
            None => algos.push(format!("{a} ({w})")),
        }
    }
    if !algos.is_empty() {
        out.push_str(&format!("Uses known constants of: {}\n", algos.join("; ")));
    }
    // Calls, grouped.
    let mut calls: Vec<String> = Vec::new();
    for c in d["calls"].as_array().into_iter().flatten() {
        let t = if let Some(f) = c["function"].as_object() {
            format!("{} (id {})", f["label"].as_str().unwrap_or(""), f["id"])
        } else if let Some(i) = c["import"].as_str() {
            i.to_string()
        } else {
            "an indirect call".to_string()
        };
        if !calls.contains(&t) {
            calls.push(t);
        }
    }
    out.push_str(&format!(
        "Calls ({}): {}\n",
        d["calls_total"],
        if calls.is_empty() {
            "nothing".into()
        } else {
            calls.join(", ")
        }
    ));
    let mut callers: Vec<String> = Vec::new();
    for c in d["callers"].as_array().into_iter().flatten() {
        let f = &c["function"];
        let t = format!("{} (id {})", f["label"].as_str().unwrap_or(""), f["id"]);
        if !callers.contains(&t) && callers.len() < 30 {
            callers.push(t);
        }
    }
    out.push_str(&format!(
        "Called by ({}): {}\n",
        d["callers_total"],
        if callers.is_empty() {
            "nothing found (perhaps through a pointer)".into()
        } else {
            callers.join(", ")
        }
    ));
    // Addresses taken: as a callback (by whom), and those it passes on.
    let fns = |key: &str| -> Vec<String> {
        let mut v: Vec<String> = Vec::new();
        for r in d[key].as_array().into_iter().flatten() {
            let f = &r["function"];
            let t = if f.is_null() {
                "stored in data".to_string()
            } else {
                format!("{} (id {})", f["label"].as_str().unwrap_or(""), f["id"])
            };
            if !v.contains(&t) && v.len() < 30 {
                v.push(t);
            }
        }
        v
    };
    let to = fns("refs_to");
    if !to.is_empty() {
        out.push_str(&format!("Its address is taken by: {}\n", to.join(", ")));
    }
    let from = fns("refs_from");
    if !from.is_empty() {
        out.push_str(&format!("Takes the address of: {}\n", from.join(", ")));
    }
    // Vtables containing this function (virtual methods).
    let vts: Vec<String> = d["vtables"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|v| format!("{}[{}]", s(&v["type"]), v["slot"]))
                .collect()
        })
        .unwrap_or_default();
    if !vts.is_empty() {
        out.push_str(&format!("In vtables: {}\n", vts.join(", ")));
    }
    // Strings it uses.
    let start = u64::from_str_radix(f["address"].as_str().unwrap_or("0"), 16).unwrap_or(0);
    let end = start + f["size"].as_u64().unwrap_or(0).max(1);
    let binary = f["binary_id"].as_i64().unwrap_or(0);
    let mut st = conn
        .prepare_cached("SELECT text, xrefs FROM strings WHERE binary_id = ?1 AND xrefs <> ''")
        .map_err(super::e)?;
    let rows = st
        .query_map([binary], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })
        .map_err(super::e)?;
    let mut strings: Vec<(String, usize)> = Vec::new();
    for r in rows {
        let (text, xrefs) = r.map_err(super::e)?;
        let count = xrefs
            .split(',')
            .filter(|x| {
                let a = x.trim().split(' ').next().unwrap_or("");
                u64::from_str_radix(a, 16).is_ok_and(|a| a >= start && a < end)
            })
            .count();
        if count > 0 {
            let t: String = text.chars().take(120).collect();
            let q = format!("{t:?}");
            if let Some(entry) = strings.iter_mut().find(|(s, _)| s == &q) {
                entry.1 += count;
            } else if strings.len() < 40 {
                strings.push((q, count));
            }
        }
    }
    if !strings.is_empty() {
        let formatted: Vec<String> = strings
            .into_iter()
            .map(|(s, n)| if n > 1 { format!("{s} (x{n})") } else { s })
            .collect();
        out.push_str(&format!("Strings: {}\n", formatted.join(", ")));
    }
    if code_lines > 0 {
        match get(&format!("function/{id}/decompile"), vec![]) {
            Ok(v) => {
                let text = v["text"].as_str().unwrap_or("");
                let lines: Vec<&str> = text.lines().collect();
                out.push_str("Decompiled:\n");
                for l in lines.iter().take(code_lines) {
                    out.push_str(l);
                    out.push('\n');
                }
                if lines.len() > code_lines {
                    out.push_str(&format!(
                        "… ({} more lines; use decompile)\n",
                        lines.len() - code_lines
                    ));
                }
            }
            Err(e) => out.push_str(&format!("Decompiled: not available ({e})\n")),
        }
    }
    Ok(out)
}

/// `recompile`'s answer as text: the scores, then the two listings side
/// by side (`|` different, `<` only in the binary, `>` only recompiled).
fn recompiled_text(v: &Value) -> String {
    let pct = |x: &Value| {
        x.as_f64()
            .map_or("-".to_string(), |x| format!("{:.1}%", x * 100.0))
    };
    let mut out = format!(
        "{} (on {})\n",
        v["command"].as_str().unwrap_or(""),
        v["via"].as_str().unwrap_or("")
    );
    if v["compiled"].as_bool() == Some(false) {
        out.push_str("The decompiled code doesn't compile:\n");
        out.push_str(v["errors"].as_str().unwrap_or(""));
        return out;
    }
    out.push_str(&format!(
        "score {} · exact {} · in any order {} · {} instructions in the binary, {} recompiled\n\n",
        pct(&v["score"]),
        pct(&v["exact"]),
        pct(&v["unordered"]),
        v["instructions"][0],
        v["instructions"][1]
    ));
    let o = v["original"].as_array().cloned().unwrap_or_default();
    let n = v["recompiled"].as_array().cloned().unwrap_or_default();
    let text = |x: Option<&Value>| x.and_then(|x| x[1].as_str()).unwrap_or("").to_string();
    for r in v["rows"].as_array().into_iter().flatten() {
        let a = r[0].as_u64().and_then(|i| o.get(i as usize));
        let b = r[1].as_u64().and_then(|i| n.get(i as usize));
        let mark = match (a, b) {
            (Some(x), Some(y)) => {
                let m = |t: &str| t.split_whitespace().next().unwrap_or("").to_string();
                if m(&text(Some(x))) == m(&text(Some(y))) {
                    ' '
                } else {
                    '|'
                }
            }
            (Some(_), None) => '<',
            _ => '>',
        };
        let left: String = text(a).chars().take(48).collect();
        out.push_str(&format!("{left:<48} {mark} {}\n", text(b)));
    }
    out
}

#[cfg(test)]
mod tests {
    /// The tools `tools/list` declares are the ones `call` dispatches, each
    /// once, and read-only mode leaves out only tools that change the
    /// project (the names are written twice; this keeps them in step).
    #[test]
    fn declared_tools_are_dispatched() {
        let names = |ro: bool| -> Vec<String> {
            super::tools(ro)
                .iter()
                .map(|t| t["name"].as_str().unwrap_or("").to_string())
                .collect()
        };
        let mut declared = names(false);
        let n = declared.len();
        declared.sort();
        declared.dedup();
        assert_eq!(declared.len(), n, "a tool is declared twice");
        // (Whatever line ends the checkout has: Git for Windows writes CRLF.)
        let src = include_str!("mcp.rs").replace("\r\n", "\n");
        let body = src
            .split("    match name {\n")
            .nth(1)
            .and_then(|s| s.split("_ => Err(format!(\"no tool called").next())
            .unwrap();
        let mut dispatched: Vec<String> = body
            .lines()
            .filter(|l| l.starts_with("        \"") && l.contains("=>"))
            .flat_map(|l| {
                l.split("=>")
                    .next()
                    .unwrap_or("")
                    .split('|')
                    .map(|s| s.trim().trim_matches('"').to_string())
            })
            .collect();
        // (The projects' tools: before the match, by `if`.)
        dispatched.extend(["list_projects", "open_project", "new_project"].map(String::from));
        dispatched.sort();
        assert_eq!(declared, dispatched);
        for t in names(true) {
            assert!(declared.contains(&t), "{t}");
        }
    }
}
