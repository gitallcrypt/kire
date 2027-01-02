//! Tests for `kire db PROJECT serve`: the web viewer and its JSON API.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_kire")
}

fn fixture(rel: &str) -> String {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(rel)
        .to_string_lossy()
        .into_owned()
}

struct Server {
    child: Child,
    port: u16,
    dir: PathBuf,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Build a project from the PE fixtures and serve it on a free port.
fn start(name: &str) -> Server {
    start_with(
        name,
        &["-L", &fixture("dbapp/lib"), &fixture("dbapp/app.exe")],
    )
}

/// Build a project by adding `args` and serve it on a free port.
fn start_with(name: &str, args: &[&str]) -> Server {
    start_opts(name, args, &[])
}

/// The same, with options for `serve`.
fn start_opts(name: &str, args: &[&str], serve: &[&str]) -> Server {
    start_env(name, args, serve, &[])
}

/// Spawn `kire` with `KIRE_THREADS` capped (unless already set) so parallel
/// `cargo test` runs don't oversubscribe cores by N*N threads.
fn kire_cmd() -> Command {
    let mut c = Command::new(bin());
    if std::env::var_os("KIRE_THREADS").is_none() {
        c.env("KIRE_THREADS", "2");
    }
    c
}

/// The same, with environment variables for `serve`.
fn start_env(name: &str, args: &[&str], serve: &[&str], env: &[(&str, &str)]) -> Server {
    let dir = std::env::temp_dir().join(format!("kire-serve-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("sysroot")).unwrap();
    let db = dir.join("p.db");
    let sysroot = dir.join("sysroot");
    let st = kire_cmd()
        .args([
            "db",
            db.to_str().unwrap(),
            "add",
            "--sysroot",
            sysroot.to_str().unwrap(),
        ])
        .args(args)
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );

    let mut child = kire_cmd()
        .args(["db", db.to_str().unwrap(), "serve", "--port", "0"])
        .args(serve)
        .envs(env.iter().copied())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut first = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut first)
        .unwrap();
    // "Serving PATH at http://localhost:PORT/"
    let port = first
        .trim()
        .trim_end_matches('/')
        .rsplit(':')
        .next()
        .and_then(|p| p.parse().ok())
        .unwrap_or_else(|| panic!("unexpected first line: {first:?}"));
    Server { child, port, dir }
}

/// A raw HTTP/1.1 request; returns (status, headers, body).
fn request(port: u16, method: &str, path: &str, host: &str) -> (u16, String, String) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
    write!(
        s,
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    (status, head.to_string(), body.to_string())
}

/// A request with a body.
fn send(srv: &Server, method: &str, path: &str, ctype: &str, body: &[u8]) -> (u16, String, String) {
    let mut s = TcpStream::connect(("127.0.0.1", srv.port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
    write!(
        s,
        "{method} {path} HTTP/1.1\r\nHost: localhost:{}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        srv.port,
        body.len()
    )
    .unwrap();
    s.write_all(body).unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    (status, head.to_string(), body.to_string())
}

fn json_req(srv: &Server, method: &str, path: &str, body: &str) -> (u16, String) {
    let (status, _, b) = send(srv, method, path, "application/json", body.as_bytes());
    (status, b)
}

fn get(srv: &Server, path: &str) -> (u16, String, String) {
    request(srv.port, "GET", path, &format!("localhost:{}", srv.port))
}

#[test]
fn serves_page_and_api() {
    let srv = start("api");

    let (status, head, body) = get(&srv, "/");
    assert_eq!(status, 200);
    assert!(
        head.contains("Content-Security-Policy: default-src 'none'; script-src 'self'"),
        "{head}"
    );
    assert!(body.contains("<script src=\"/app.js\" defer></script>"));
    for asset in ["/app.js", "/app.css", "/favicon.svg"] {
        assert_eq!(get(&srv, asset).0, 200, "{asset}");
    }

    let (status, _, body) = get(&srv, "/api/project");
    assert_eq!(status, 200);
    assert!(body.contains("\"binaries\":3"), "{body}");
    assert!(body.contains("\"deps_linked\":3"), "{body}");

    let (_, _, body) = get(&srv, "/api/binaries");
    assert!(body.contains("\"name\":\"app.exe\""), "{body}");
    assert!(body.contains("\"name\":\"core.dll\""), "{body}");

    // Imports of app.exe: the forwarded util_add resolves to core.dll.
    let (_, _, body) = get(&srv, "/api/binary/1/imports");
    assert!(body.contains("\"name\":\"util_add\""), "{body}");
    assert!(body.contains("\"provider\":\"core.dll\""), "{body}");

    let (_, _, body) = get(&srv, "/api/binary/2/exports?q=util");
    assert!(body.contains("\"total\":2"), "{body}");
    assert!(body.contains("\"forwarder\":\"core.core_add\""), "{body}");

    let (_, _, body) = get(&srv, "/api/symbols?q=core_*");
    assert!(body.contains("\"defined\":[{"), "{body}");

    let (_, _, body) = get(&srv, "/api/unresolved");
    assert!(body.contains("\"library\":\"kernel32.dll\""), "{body}");
    assert!(body.contains("\"name\":\"core_gone\""), "{body}");

    let (status, _, body) = get(
        &srv,
        "/api/sql?q=SELECT%20COUNT(*)%20AS%20n%20FROM%20binaries",
    );
    assert_eq!(status, 200);
    assert!(
        body.contains("\"columns\":[\"n\"]") && body.contains("\"rows\":[[3]]"),
        "{body}"
    );

    // Functions: the list, one function with its calls and callers, and
    // its disassembly read from the file on disk.
    let (_, _, body) = get(&srv, "/api/project");
    assert!(body.contains("\"functions\":5"), "{body}");
    let (_, _, body) = get(&srv, "/api/binary/1/functions");
    assert!(body.contains("\"label\":\"entry\""), "{body}");
    assert!(body.contains("\"sources\":\"entry,unwind\""), "{body}");
    let (_, _, body) = get(&srv, "/api/functions?q=core_*&sort=name");
    assert!(body.contains("\"total\":2"), "{body}");
    let id = body
        .split("\"id\":")
        .nth(1)
        .and_then(|r| r.split(|c: char| !c.is_ascii_digit()).next())
        .unwrap()
        .to_string();
    let (status, _, body) = get(&srv, &format!("/api/function/{id}"));
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("\"label\":\"core_add\""), "{body}");
    assert!(body.contains("\"via\":\"util_add\""), "{body}");
    assert!(body.contains("\"tail\":true"), "{body}");
    // (The known constants it uses: none.)
    assert!(body.contains("\"consts\":[]"), "{body}");
    // A function side by side with itself: every line the same.
    let (status, _, body) = get(&srv, &format!("/api/function/{id}/versus/{id}"));
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains("\"changed\":0")
            && body.contains("\"only_a\":0")
            && body.contains("\"kind\":\"same\""),
        "{body}"
    );
    let (status, _, body) = get(&srv, &format!("/api/function/{id}/versus/{id}?code=disasm"));
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains("\"code\":\"disasm\"") && body.contains("\"only_b\":0"),
        "{body}"
    );
    let (status, _, body) = get(&srv, &format!("/api/function/{id}/disasm?syntax=intel"));
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("<core_add>:"), "{body}");
    assert!(body.contains("lea    eax,[rcx+rdx*1]"), "{body}");
    let (_, _, body) = get(&srv, "/api/function/1");
    assert!(body.contains("\"remote\":{"), "{body}");
    let (_, _, body) = get(&srv, "/api/function/1/disasm");
    assert!(body.contains("<__imp_util_twice>"), "{body}");
    let (status, _, _) = get(&srv, "/api/function/999");
    assert_eq!(status, 404);
    // A function by its name or address instead of its id; with the
    // binary before `!` (URL-encoded) when the name is in several.
    let (status, _, body) = get(&srv, "/api/function/core_add");
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("\"label\":\"core_add\""), "{body}");
    let (status, _, body) = get(&srv, "/api/function/core.dll%21core_add/disasm");
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("<core_add>:"), "{body}");
    // A part of a function, a stretch of a binary's code, only the lines
    // that match, and every function searched.
    let (status, _, body) = get(&srv, "/api/function/core_add/disasm?grep=lea&context=0");
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains("\"matches\":1") && !body.contains("<core_add>:"),
        "{body}"
    );
    let bin = body
        .split("\"binary_id\":")
        .nth(1)
        .and_then(|r| r.split(|c: char| !c.is_ascii_digit()).next())
        .unwrap()
        .to_string();
    let (status, _, body) = get(&srv, &format!("/api/binary/{bin}/search?q=lea"));
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("\"name\":\"core_add\""), "{body}");
    let (status, _, body) = get(&srv, &format!("/api/binary/{bin}/search?q=core_add&code=c"));
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains("\"code\":\"c\"") && body.contains("\"name\":\"core_add\""),
        "{body}"
    );
    let (status, _, body) = get(&srv, "/api/function/no_such_function");
    assert_eq!(status, 404);
    assert!(body.contains("no function 'no_such_function'"), "{body}");

    let (status, _, _) = get(&srv, "/api/nothing-here");
    assert_eq!(status, 404);
    let (status, _, _) = get(&srv, "/api/binary/999");
    assert_eq!(status, 404);
}

#[test]
fn read_only_and_guarded() {
    let srv = start("guard");

    // The SQL console can't write.
    let (status, _, body) = get(&srv, "/api/sql?q=DELETE%20FROM%20binaries");
    assert_eq!(status, 400);
    assert!(body.contains("readonly"), "{body}");
    let (_, _, body) = get(&srv, "/api/project");
    assert!(body.contains("\"binaries\":3"), "{body}");

    // Changes only as JSON: a form on another site can't send that.
    let (status, _, _) = request(
        srv.port,
        "POST",
        "/api/project",
        &format!("localhost:{}", srv.port),
    );
    assert_eq!(status, 415);
    let (status, _, _) = send(
        &srv,
        "PUT",
        "/api/function/1/name",
        "application/x-www-form-urlencoded",
        b"name=x",
    );
    assert_eq!(status, 415);
    let (status, _, _) = request(srv.port, "POST", "/", &format!("localhost:{}", srv.port));
    assert_eq!(status, 405);

    // Another site's name in the Host header (DNS rebinding) is refused.
    let (status, _, _) = request(srv.port, "GET", "/api/project", "attacker.example");
    assert_eq!(status, 403);
    let (status, _, _) = request(
        srv.port,
        "GET",
        "/api/project",
        &format!("127.0.0.1:{}", srv.port),
    );
    assert_eq!(status, 200);
}

/// The first `"id":N` in a JSON body.
fn first_id(body: &str) -> String {
    body.split("\"id\":")
        .nth(1)
        .and_then(|r| r.split(|c: char| !c.is_ascii_digit()).next())
        .unwrap()
        .to_string()
}

#[test]
fn types_api() {
    let srv = start_with(
        "types",
        &[
            "--no-deps",
            &fixture("types/zoo"),
            &fixture("types/zoo-stripped"),
        ],
    );
    let (_, _, body) = get(&srv, "/api/project");
    assert!(body.contains("\"types\":15"), "{body}");
    let (_, _, body) = get(&srv, "/api/binary/1");
    assert!(
        body.contains("\"types\":11") && body.contains("\"types_scanned\":1"),
        "{body}"
    );

    // The list: paged, searched, by kind, with derived counts.
    let (_, _, body) = get(&srv, "/api/binary/1/types?kind=enum");
    assert!(
        body.contains("\"total\":1") && body.contains("\"name\":\"zoo::Color\""),
        "{body}"
    );
    let (_, _, body) = get(&srv, "/api/types?q=zoo::Animal&sort=derived");
    assert!(
        body.contains("\"total\":3") && body.contains("\"derived\":2"),
        "{body}"
    );

    // One type: members with links to their types, vtables with the
    // functions in them, derived classes and the same type elsewhere.
    let (_, _, body) = get(&srv, "/api/binary/1/types?q=zoo::Dog");
    let id = first_id(&body);
    let (status, _, body) = get(&srv, &format!("/api/type/{id}"));
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains("\"header\":\"class zoo::Dog : public zoo::Animal, public zoo::Named\""),
        "{body}"
    );
    assert!(body.contains("\"name\":\"tricks\",\"offset\":40"), "{body}");
    assert!(
        body.contains("\"demangled\":\"zoo::Dog::sound() const\""),
        "{body}"
    );
    assert!(body.contains("\"method\":\"sound\""), "{body}");
    assert!(body.contains("\"binary\":\"zoo-stripped\""), "{body}");
    assert!(
        body.contains("class Dog : public Animal, public Named {"),
        "{body}"
    );
    // Where it is used (the methods' `this`).
    assert!(body.contains("\"used_by\":{"), "{body}");
    assert!(
        body.contains("\"function\":\"zoo::Dog::sound() const\",\"function_id\":")
            && body.contains("\"how\":[\"parameter 1 (const class zoo::Dog* const this)\"]"),
        "{body}"
    );

    // A function in a vtable says so.
    let (_, _, body) = get(&srv, "/api/binary/1/functions?q=_ZNK3zoo3Dog5soundEv");
    let fid = first_id(&body);
    let (_, _, body) = get(&srv, &format!("/api/function/{fid}"));
    assert!(
        body.contains("\"vtables\":[{") && body.contains("\"type\":\"zoo::Dog\""),
        "{body}"
    );
    // The disassembly comes with its source: which line each stretch of
    // code is from, and the file (found near the binary).
    let (_, _, body) = get(&srv, "/api/binary/1/functions?q=main");
    let fid = first_id(&body);
    let (_, _, body) = get(&srv, &format!("/api/function/{fid}/disasm"));
    assert!(body.contains("\"map\":[[\"119a\",0,96]"), "{body}");
    assert!(
        body.contains("\"file\":\"/root/rso/tests/fixtures/src/types/zoo.cpp\""),
        "{body}"
    );
    // (Found where it is: `\\` between the folders on Windows.)
    assert!(
        body.contains("zoo.cpp\",\"lines\":[\"// zoo: C++ types"),
        "{body}"
    );
    // Decompiled, with each instruction's line.
    let (status, _, body) = get(&srv, &format!("/api/function/{fid}/decompile"));
    assert_eq!(status, 200, "{body}");
    // The prototype from DWARF.
    assert!(body.contains("int main()"), "{body}");
    assert!(body.contains("prototype from DWARF"), "{body}");
    assert!(body.contains("zoo::describe(d)"), "{body}");
    // Locals named and typed from DWARF.
    assert!(body.contains("class zoo::Dog d;"), "{body}");
    assert!(body.contains("\"map\":[[\"119a\","), "{body}");
    // Calls in the decompiled code link to the function they call.
    assert!(body.contains("\"links\":{"), "{body}");
    assert!(body.contains("\"zoo::describe\":"), "{body}");
    // The basic blocks: main has a branch to __stack_chk_fail.
    let (status, _, g) = get(&srv, &format!("/api/function/{fid}/graph"));
    assert_eq!(status, 200, "{g}");
    assert!(g.contains("\"start\":\"119a\""), "{g}");
    assert!(g.contains("\"true\"]") && g.contains("\"false\"]"), "{g}");
    assert!(g.contains("\"end\":\"return\""), "{g}");
    // A string's references, with the function each is in.
    let (_, _, s) = get(&srv, "/api/binary/1/strings?q=woof");
    assert!(
        s.contains("\"refs\":[{\"address\":\"124e\"")
            && s.contains("\"label\":\"zoo::Dog::sound\""),
        "{s}"
    );
    // Compared with the source.
    let (status, _, body) = get(&srv, &format!("/api/function/{fid}/compare"));
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("\"available\":true"), "{body}");
    assert!(body.contains("src/types/zoo.cpp\""), "{body}");
    assert!(
        body.contains("\"calls\":2") && body.contains("\"calls_found\":2"),
        "{body}"
    );
    assert!(body.contains("\"score\":"), "{body}");
    let (status, _, _) = get(&srv, "/api/type/99999");
    assert_eq!(status, 404);
}

#[test]
fn exceptions_api() {
    let srv = start_with(
        "eh",
        &["--no-deps", &fixture("eh/eh"), &fixture("eh/eh.exe")],
    );
    let (_, _, body) = get(&srv, "/api/binary/1/functions?q=guarded");
    let fid = first_id(&body);
    let (status, _, body) = get(&srv, &format!("/api/function/{fid}/exceptions"));
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains("\"handler_name\":\"__gxx_personality_v0\""),
        "{body}"
    );
    assert!(body.contains("\"text\":\"catch (eh::Error)\""), "{body}");
    assert!(body.contains("[\"126d\",\"landing\",\"landing pad for 0x125f..0x1264: catch (eh::NotFound) [selector 1]"), "{body}");
    // Windows: the catch blocks are funclets, linked both ways.
    let (_, _, body) = get(&srv, "/api/binary/2/functions?q=guarded");
    let fid = first_id(&body);
    let (_, _, body) = get(&srv, &format!("/api/function/{fid}/exceptions"));
    assert!(
        body.contains("\"role\":\"catch (eh::NotFound &)\""),
        "{body}"
    );
    assert!(
        body.contains("\"handler_name\":\"__CxxFrameHandler3\""),
        "{body}"
    );
    // The same as with the binary's entries read for each (change 463: by
    // the kept decompiler, read once).
    let old = start_env(
        "eh_each",
        &["--no-deps", &fixture("eh/eh"), &fixture("eh/eh.exe")],
        &[],
        &[("KIRE_SETUP_EACH_REQUEST", "1")],
    );
    for b in [1, 2] {
        let (_, _, body) = get(&srv, &format!("/api/binary/{b}/functions?q=guarded"));
        let (_, _, a) = get(&srv, &format!("/api/function/{}/exceptions", first_id(&body)));
        let (_, _, body) = get(&old, &format!("/api/binary/{b}/functions?q=guarded"));
        let (_, _, e) = get(&old, &format!("/api/function/{}/exceptions", first_id(&body)));
        assert_eq!(a, e);
    }
}

#[test]
fn strings_inside_code_left_out() {
    // Text a scan of a code section found inside a function's code (its
    // bytes read as text: `_^[]` for `pop edi; pop esi; pop ebx; pop ebp`;
    // 108,000 in Spotify's libcef.dll) left out of the strings list unless
    // asked for (change 463); KIRE_STRINGS_IN_CODE: as before.
    let srv = start_with("incode", &["--no-deps", &fixture("decompile/math32.exe")]);
    let ask = |srv: &Server, query: &str| -> serde_json::Value {
        let (_, _, body) = get(srv, &format!("/api/binary/1/strings?limit=50{query}"));
        serde_json::from_str(&body).unwrap()
    };
    let pops = "&q=_%5E%5B%5D";
    assert_eq!(ask(&srv, pops)["total"], 0);
    let found = ask(&srv, &format!("{pops}&in_code=1"));
    assert_eq!(found["total"], 1, "{found}");
    assert_eq!(found["rows"][0]["section"], ".text");
    let n = ask(&srv, "")["total"].as_u64().unwrap();
    let all = ask(&srv, "&in_code=1")["total"].as_u64().unwrap();
    assert!(all > n, "{all} {n}");
    let old = start_env("incode_old", &["--no-deps", &fixture("decompile/math32.exe")], &[], &[("KIRE_STRINGS_IN_CODE", "1")]);
    assert_eq!(ask(&old, "")["total"].as_u64().unwrap(), all);
    assert_eq!(ask(&old, pops)["total"], 1);
}

#[test]
fn changes_api() {
    let srv = start_with("changes", &["--no-deps", &fixture("types/zoo")]);
    let (_, _, body) = get(&srv, "/api/project");
    assert!(body.contains("\"writable\":true"), "{body}");
    let (_, _, body) = get(&srv, "/api/binary/1/functions?q=_ZNK3zoo3Dog5soundEv");
    let fid = first_id(&body);

    // A name: shown instead of the symbol, everywhere, and searchable.
    let (status, body) = json_req(
        &srv,
        "PUT",
        &format!("/api/function/{fid}/name"),
        r#"{"name":"dog_says"}"#,
    );
    assert_eq!(status, 200, "{body}");
    let (_, _, body) = get(&srv, &format!("/api/function/{fid}"));
    assert!(
        body.contains("\"label\":\"dog_says\"") && body.contains("\"user_name\":\"dog_says\""),
        "{body}"
    );
    assert!(body.contains("\"demangled\":null"), "{body}");
    let (_, _, body) = get(&srv, "/api/binary/1/functions?q=dog_says");
    assert!(body.contains("\"total\":1"), "{body}");
    let (status, body) = json_req(
        &srv,
        "PUT",
        &format!("/api/function/{fid}/name"),
        "{\"name\":\"a\\u0007b\"}",
    );
    assert_eq!(status, 400, "{body}");

    // Comments: on the function, on an instruction.
    let (status, _) = json_req(
        &srv,
        "PUT",
        &format!("/api/function/{fid}/comment"),
        r#"{"text":"Says woof."}"#,
    );
    assert_eq!(status, 200);
    let (_, _, body) = get(&srv, &format!("/api/function/{fid}"));
    assert!(body.contains("\"comment\":\"Says woof.\""), "{body}");
    let addr = body
        .split("\"address\":\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();
    let (status, body) = json_req(
        &srv,
        "PUT",
        "/api/binary/1/comment",
        &format!(r#"{{"address":"{addr}","text":"the first one"}}"#),
    );
    assert_eq!(status, 200, "{body}");
    let (_, _, body) = get(&srv, &format!("/api/function/{fid}/disasm"));
    assert!(
        body.contains(&format!("\"comments\":[[\"{addr}\",\"the first one\"]]")),
        "{body}"
    );

    // Bookmarks.
    let (status, body) = json_req(
        &srv,
        "POST",
        "/api/bookmarks",
        &format!(r#"{{"function_id":{fid},"note":"look again"}}"#),
    );
    assert_eq!(status, 200, "{body}");
    let bid = first_id(&body);
    let (_, _, body) = get(&srv, "/api/bookmarks");
    assert!(
        body.contains("\"note\":\"look again\"") && body.contains("\"function\":\"dog_says\""),
        "{body}"
    );
    let (status, _) = json_req(&srv, "DELETE", &format!("/api/bookmark/{bid}"), "");
    assert_eq!(status, 200);
    let (_, _, body) = get(&srv, "/api/bookmarks");
    assert!(body.contains("\"rows\":[]"), "{body}");

    // Binaries: by path on the server, uploaded, removed.
    let (status, body) = json_req(
        &srv,
        "POST",
        "/api/binaries",
        &format!(r#"{{"paths":[{:?}],"deps":false}}"#, fixture("hello")),
    );
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("\"added\":[2]"), "{body}");
    let (status, body) = json_req(
        &srv,
        "POST",
        "/api/binaries",
        r#"{"paths":["relative/path"]}"#,
    );
    assert_eq!(status, 400, "{body}");
    let data = std::fs::read(fixture("eh/eh")).unwrap();
    let (status, _, body) = send(
        &srv,
        "POST",
        "/api/upload?name=eh&deps=0",
        "application/octet-stream",
        &data,
    );
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains("\"added\":[3]") && body.contains("p.db.files"),
        "{body}"
    );
    assert!(srv.dir.join("p.db.files/eh").is_file());
    let (status, body) = json_req(&srv, "DELETE", "/api/binary/2", "");
    assert_eq!(status, 200, "{body}");
    let (_, _, body) = get(&srv, "/api/project");
    assert!(body.contains("\"binaries\":2"), "{body}");

    // The names survive removing and adding the binary again (they belong
    // to its content).
    let (status, body) = json_req(&srv, "DELETE", "/api/binary/1", "");
    assert_eq!(status, 200, "{body}");
    let (_, _, body) = get(&srv, "/api/functions?q=dog_says");
    assert!(body.contains("\"total\":0"), "{body}");
    let (status, body) = json_req(
        &srv,
        "POST",
        "/api/binaries",
        &format!(r#"{{"paths":[{:?}],"deps":false}}"#, fixture("types/zoo")),
    );
    assert_eq!(status, 200, "{body}");
    let (_, _, body) = get(&srv, "/api/functions?q=dog_says");
    assert!(body.contains("\"total\":1"), "{body}");
}

#[test]
fn read_only_option() {
    let srv = start_opts("ro", &["--no-deps", &fixture("hello")], &["--read-only"]);
    let (_, _, body) = get(&srv, "/api/project");
    assert!(body.contains("\"writable\":false"), "{body}");
    let (status, body) = json_req(&srv, "PUT", "/api/function/1/name", r#"{"name":"x"}"#);
    assert_eq!(status, 403, "{body}");
}

/// A POST to `/mcp`, with a token when given: (status, body).
fn mcp_post(srv: &Server, token: Option<&str>, body: &str) -> (u16, String) {
    let mut s = TcpStream::connect(("127.0.0.1", srv.port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
    let auth = token.map(|t| format!("Authorization: Bearer {t}\r\n")).unwrap_or_default();
    write!(
        s,
        "POST /mcp HTTP/1.1\r\nHost: localhost:{}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\n{auth}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        srv.port,
        body.len()
    )
    .unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head.split_whitespace().nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
    (status, body.to_string())
}

#[test]
fn mcp_over_http_beside_the_page() {
    // `db serve`'s `/mcp`: the MCP tools over HTTP, on the same server as
    // the page, so a person and an AI assistant look at one project. A
    // name given over MCP is the page's at once.
    let srv = start_opts("mcp", &["--no-deps", &fixture("hello")], &[]);
    let (status, body) = mcp_post(
        &srv,
        None,
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#,
    );
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("\"serverInfo\""), "{body}");
    let (status, _) = mcp_post(&srv, None, r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
    assert_eq!(status, 202);
    let (_, body) = mcp_post(&srv, None, r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#);
    assert!(body.contains("\"rename_function\""), "{body}");
    let (_, body) = mcp_post(
        &srv,
        None,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"rename_function","arguments":{"function_id":1,"name":"named_over_mcp"}}}"#,
    );
    assert!(!body.contains("\"isError\":true"), "{body}");
    let (_, _, page) = get(&srv, "/api/function/1");
    assert!(page.contains("named_over_mcp"), "{page}");
    // Only POST; the Host check as for the page.
    let (status, _, _) = request(srv.port, "GET", "/mcp", &format!("localhost:{}", srv.port));
    assert_eq!(status, 405);
    let (status, _, _) = request(srv.port, "POST", "/mcp", "evil.example");
    assert_eq!(status, 403);

    // A token, when set, is needed.
    let srv = start_env("mcptok", &["--no-deps", &fixture("hello")], &[], &[("KIRE_MCP_TOKEN", "s3cret")]);
    let ping = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
    assert_eq!(mcp_post(&srv, None, ping).0, 401);
    assert_eq!(mcp_post(&srv, Some("wrong"), ping).0, 401);
    let (status, body) = mcp_post(&srv, Some("s3cret"), ping);
    assert_eq!(status, 200, "{body}");

    // --read-only: the tools that read only; --no-mcp: none.
    let srv = start_opts("mcpro", &["--no-deps", &fixture("hello")], &["--read-only"]);
    let (_, body) = mcp_post(&srv, None, r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#);
    assert!(body.contains("\"list_functions\"") && !body.contains("\"rename_function\""), "{body}");
    let srv = start_opts("nomcp", &["--no-deps", &fixture("hello")], &["--no-mcp"]);
    assert_ne!(mcp_post(&srv, None, ping).0, 200);
}

#[test]
fn projects_switched_and_made_while_serving() {
    // Change 624: one server, its project switched and new ones made from
    // the page and over MCP (for the whole server), among the projects of
    // its folder, by name only; binaries added to a new project at once.
    let srv = start_opts("projects", &["--no-deps", &fixture("hello")], &[]);
    let (status, _, body) = get(&srv, "/api/projects");
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("\"name\":\"p.db\""), "{body}");
    // A new one, empty, opened at once: the page's API follows.
    let (status, body) = json_req(&srv, "POST", "/api/projects/new", r#"{"name":"second"}"#);
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("second.db"), "{body}");
    let (_, _, body) = get(&srv, "/api/binaries");
    assert_eq!(body.trim(), "[]", "{body}");
    // Names only: nothing outside the folder.
    for bad in [r#"{"name":"../x"}"#, r#"{"name":"/tmp/x"}"#, r#"{"name":"missing"}"#] {
        let (status, _) = json_req(&srv, "POST", "/api/projects/open", bad);
        assert_eq!(status, 400, "{bad}");
    }
    let (status, _) = json_req(&srv, "POST", "/api/projects/new", r#"{"name":"second"}"#);
    assert_eq!(status, 400, "made twice");
    // Back over MCP: the page sees the first project's binaries again.
    let (_, body) = mcp_post(&srv, None, r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#);
    for t in ["list_projects", "open_project", "new_project"] {
        assert!(body.contains(&format!("\"{t}\"")), "{t}: {body}");
    }
    let (_, body) = mcp_post(&srv, None, r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"open_project","arguments":{"name":"p"}}}"#);
    assert!(!body.contains("\"isError\":true"), "{body}");
    let (_, _, body) = get(&srv, "/api/binaries");
    assert!(body.contains("hello"), "{body}");
    // Added to a new project in one step, from the page.
    let (status, body) = json_req(
        &srv,
        "POST",
        "/api/binaries",
        &format!(r#"{{"paths":[{:?}],"deps":false,"new_project":"third"}}"#, fixture("hello")),
    );
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("third.db"), "{body}");
    let (_, _, body) = get(&srv, "/api/projects");
    assert!(body.contains("third.db\"") && body.contains("\"current\":true,\"name\":\"third.db\""), "{body}");
    // Read-only: switching yes, making no.
    let srv = start_opts("projectsro", &["--no-deps", &fixture("hello")], &["--read-only"]);
    let (status, _) = json_req(&srv, "POST", "/api/projects/new", r#"{"name":"x"}"#);
    assert_eq!(status, 403);
    let (_, body) = mcp_post(&srv, None, r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#);
    assert!(body.contains("\"open_project\"") && !body.contains("\"new_project\""), "{body}");
}

/// A compile server (tools/compile-mcp) on a free port, without a token.
struct CompileServer {
    child: Child,
    url: String,
    dir: PathBuf,
}

impl Drop for CompileServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn compile_server() -> Option<CompileServer> {
    let have = |c: &str| {
        Command::new(c)
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
    };
    if !have("python3") || !have("gcc") {
        return None;
    }
    let dir = std::env::temp_dir().join(format!("kire-cm-{}", std::process::id()));
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tools/compile-mcp/compile_mcp.py");
    let mut child = Command::new("python3")
        .arg(script)
        .args(["serve", "--port", "0", "--work-dir", dir.to_str().unwrap()])
        .env_remove("COMPILE_MCP_TOKEN")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    // "... MCP (Streamable HTTP): http://127.0.0.1:PORT/mcp ..."
    let mut err = BufReader::new(child.stderr.take().unwrap());
    let mut url = None;
    for _ in 0..20 {
        let mut line = String::new();
        if err.read_line(&mut line).ok()? == 0 {
            break;
        }
        if let Some(i) = line.find("http://") {
            url = Some(line[i..].split_whitespace().next()?.to_string());
            break;
        }
    }
    // Keep reading its log, so it never blocks writing it.
    std::thread::spawn(move || {
        let mut sink = String::new();
        let _ = err.read_to_string(&mut sink);
    });
    Some(CompileServer {
        child,
        url: url?,
        dir,
    })
}

#[test]
fn compiler_tab() {
    let Some(cs) = compile_server() else {
        eprintln!("skipped: needs python3 and gcc");
        return;
    };
    let conf = std::env::temp_dir().join(format!("kire-cs-{}.json", std::process::id()));
    let spec = format!("local={}", cs.url);
    let srv = start_env(
        "compiler",
        &["--no-deps", &fixture("types/zoo")],
        &["--compile-server", &spec],
        &[("KIRE_COMPILE_SERVERS", conf.to_str().unwrap())],
    );
    let (_, _, body) = get(&srv, "/api/compile/servers");
    assert!(
        body.contains("\"name\":\"local\"") && body.contains("\"fixed\":true"),
        "{body}"
    );
    let (status, _, body) = get(&srv, "/api/compile/toolchains?server=local");
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("\"id\":\"gcc\""), "{body}");
    let source = "int square(int x) {\n    return x * x;\n}\nint main(int argc, char **argv) {\n    return square(argc);\n}\n";
    let compile = |mode: &str| {
        let req = format!(
            r#"{{"server":"local","toolchain":"gcc","family":"gcc","source":{},"mode":"{mode}","optimization":"1"}}"#,
            serde_json_string(source)
        );
        let (status, _, body) = send(
            &srv,
            "POST",
            "/api/compile",
            "application/json",
            req.as_bytes(),
        );
        assert_eq!(status, 200, "{body}");
        assert!(body.contains("\"ok\":true"), "{body}");
        body
    };
    // The compiler's assembly: the code of each line, with its line.
    let asm = compile("asm");
    assert!(asm.contains("[\"square:\",null,null]"), "{asm}");
    assert!(
        asm.contains("[\"        ret\",3,null]") || asm.contains("[\"        ret\",2,null]"),
        "{asm}"
    );
    assert!(!asm.contains(".cfi_"), "{asm}");
    // Disassembled and decompiled by Kire: the source's functions.
    let dis = compile("disasm");
    assert!(
        dis.contains("\"name\":\"square\"") && dis.contains("\"name\":\"main\""),
        "{dis}"
    );
    assert!(!dis.contains("_start"), "{dis}");
    let dec = compile("decompiled");
    // Parameter names from the debug information.
    assert!(dec.contains("int square(int x)"), "{dec}");
    assert!(dec.contains("return x * x;"), "{dec}");
    assert!(dec.contains("\"score\":{"), "{dec}");
    // Its program, downloaded and added to the project.
    let build = dec
        .split("\"build_id\":\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();
    let (status, _, bytes) = get(
        &srv,
        &format!("/api/compile/download?server=local&build={build}&file=example"),
    );
    assert_eq!(status, 200);
    assert!(
        bytes.starts_with("\u{7f}ELF"),
        "{}",
        &bytes[..bytes.len().min(40)]
    );
    let req = format!(r#"{{"server":"local","build":"{build}","files":["example"]}}"#);
    let (status, _, body) = send(
        &srv,
        "POST",
        "/api/compile/add",
        "application/json",
        req.as_bytes(),
    );
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("\"added\":[2]"), "{body}");
    // Servers added on the page go to the user's file.
    let (status, _, body) = send(
        &srv,
        "POST",
        "/api/compile/servers",
        "application/json",
        br#"{"name":"other","url":"buildbox:8765","token":"t"}"#,
    );
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains("\"url\":\"http://buildbox:8765/mcp\""),
        "{body}"
    );
    assert!(
        std::fs::read_to_string(&conf)
            .unwrap()
            .contains("\"token\": \"t\"")
    );
    let (status, _, body) = send(
        &srv,
        "DELETE",
        "/api/compile/servers/other",
        "application/json",
        b"",
    );
    assert_eq!(status, 200, "{body}");
    assert!(!body.contains("buildbox"), "{body}");
    // A compile error: the compiler's message.
    let (_, _, body) = send(
        &srv,
        "POST",
        "/api/compile",
        "application/json",
        br#"{"server":"local","toolchain":"gcc","source":"int main( {","mode":"asm"}"#,
    );
    assert!(
        body.contains("\"ok\":false") && body.contains("error"),
        "{body}"
    );
    let _ = std::fs::remove_file(&conf);
}

/// A JSON string literal.
fn serde_json_string(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The decompiled code of a function, by name, as JSON.
fn decompiled_json(srv: &Server, name: &str) -> serde_json::Value {
    let (_, _, body) = get(srv, &format!("/api/binary/1/functions?q={name}"));
    let fid = first_id(&body);
    let (status, _, body) = get(srv, &format!("/api/function/{fid}/decompile"));
    assert_eq!(status, 200, "{body}");
    serde_json::from_str(&body).unwrap()
}

/// Wait until the binary's analysis isn't running again any more.
fn analysis_done(srv: &Server, fid: &str) {
    for _ in 0..200 {
        let (_, _, body) = get(srv, &format!("/api/function/{fid}"));
        if body.contains("\"reanalyzing\":false") {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("the analysis didn't finish");
}

#[test]
fn decompiler_types_api() {
    let srv = start_with("dtypes", &["--no-deps", &fixture("decompile/structs-O2")]);
    let (_, _, body) = get(&srv, "/api/binary/1/functions?q=report");
    let report = first_id(&body);

    // Declarations: structs, and a prototype by name.
    let decls = "struct point { int x, y; };\n\
                 struct node { int value; struct point pos; struct node *next; char name[16]; };\n\
                 struct list { struct node *head; long count; double weights[4]; };\n\
                 int report(struct list *l);\n\
                 struct broken { unknown_t x; };\n";
    let (status, body) = json_req(
        &srv,
        "PUT",
        "/api/declarations",
        &format!("{{\"text\":{}}}", serde_json_string(decls)),
    );
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains("\"line\":5") && body.contains("\"reanalyzing\":true"),
        "{body}"
    );
    let (_, _, body) = get(&srv, "/api/declarations?binary=1");
    assert!(
        body.contains("/* 0x10 */ struct node* next;") && body.contains("char name[16];"),
        "{body}"
    );
    analysis_done(&srv, &report);

    // The declared prototype; its parameter's type reaches what it calls
    // (sum_list(l), count_pos(l->head)).
    let d = decompiled_json(&srv, "report");
    let text = d["text"].as_str().unwrap();
    assert!(text.contains("int report(struct list* l)"), "{text}");
    assert!(text.contains("count_pos(l->head)"), "{text}");
    assert!(text.contains("(int32_t)l->count"), "{text}");
    let text = decompiled_json(&srv, "count_pos")["text"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(text.contains("count_pos(struct node* a1)"), "{text}");
    assert!(
        text.contains("a1 = a1->next;") && text.contains("a1->pos.x"),
        "{text}"
    );
    let d = decompiled_json(&srv, "sum_list");
    let text = d["text"].as_str().unwrap();
    // A register only ever given node pointers is one (and named after
    // it).
    assert!(
        text.contains("struct node* node;") && text.contains("node->pos.y + node->value"),
        "{text}"
    );
    assert!(
        d["vars"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["key"] == "rax" && v["names"][0] == "node"),
        "{d}"
    );

    // A prototype for a function (it names it too), a variable typed.
    let (_, _, body) = get(&srv, "/api/binary/1/functions?q=push");
    let push = first_id(&body);
    let (status, body) = json_req(
        &srv,
        "PUT",
        &format!("/api/function/{push}/prototype"),
        r#"{"decl":"struct node *add_node(struct list *to, int v, const char *name)"}"#,
    );
    assert_eq!(status, 200, "{body}");
    let (status, body) = json_req(
        &srv,
        "PUT",
        &format!("/api/function/{push}/prototype"),
        r#"{"decl":"int bad(struct list *"}"#,
    );
    assert_eq!(status, 400, "{body}");
    let (_, _, body) = get(&srv, &format!("/api/function/{push}"));
    assert!(
        body.contains("\"label\":\"add_node\"")
            && body.contains("\"prototype\":\"struct node *add_node("),
        "{body}"
    );
    let (status, body) = json_req(
        &srv,
        "PUT",
        &format!("/api/function/{push}/variable"),
        r#"{"var":"rbx","name":"n","type":"struct node*"}"#,
    );
    assert_eq!(status, 200, "{body}");
    let (status, body) = json_req(
        &srv,
        "PUT",
        &format!("/api/function/{push}/variable"),
        r#"{"var":"rbp","type":"struct nothing"}"#,
    );
    assert_eq!(status, 400, "{body}");
    analysis_done(&srv, &push);
    let text = decompiled_json(&srv, "add_node")["text"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        text.contains("struct node* add_node(struct list* to, int v, const char* name)"),
        "{text}"
    );
    assert!(
        text.contains("struct node* n;") && text.contains("n->next = "),
        "{text}"
    );
    assert!(text.contains("to->weights["), "{text}");

    // A stack variable typed as a struct: its members by name.
    let (_, _, body) = get(&srv, "/api/binary/1/functions?q=main");
    let main = first_id(&body);
    let d = decompiled_json(&srv, "main");
    let slot = d["vars"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|v| v["kind"] == "stack")
        .map(|v| v["key"].as_str().unwrap().to_string())
        .next()
        .unwrap();
    let (status, body) = json_req(
        &srv,
        "PUT",
        &format!("/api/function/{main}/variable"),
        &format!(r#"{{"var":"{slot}","name":"l","type":"struct list"}}"#),
    );
    assert_eq!(status, 200, "{body}");
    let text = decompiled_json(&srv, "main")["text"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        text.contains("struct list l;") && text.contains("add_node(&l, 3, \"a\")"),
        "{text}"
    );

    // Held for a batch: changes wait, then run when resumed.
    let (status, body) = json_req(&srv, "PUT", "/api/analysis", r#"{"hold":true}"#);
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("\"hold\":true"), "{body}");
    let (status, body) = json_req(
        &srv,
        "PUT",
        &format!("/api/function/{main}/variable"),
        &format!(r#"{{"var":"{slot}","name":"items","type":"struct list"}}"#),
    );
    assert_eq!(status, 200, "{body}");
    let (_, _, body) = get(&srv, "/api/analysis");
    assert!(!body.contains("\"waiting\":0"), "{body}");
    let (_, _, body) = get(&srv, &format!("/api/function/{main}"));
    assert!(body.contains("\"reanalyzing\":false"), "{body}");
    let (status, body) = json_req(&srv, "PUT", "/api/analysis", r#"{"hold":false}"#);
    assert_eq!(status, 200, "{body}");
    analysis_done(&srv, &main);
    let (_, _, body) = get(&srv, "/api/analysis");
    assert!(
        body.contains("\"waiting\":0") && body.contains("\"hold\":false"),
        "{body}"
    );
    // A struct from how a pointer is used: shown, not stored.
    let (_, _, body) = get(&srv, "/api/binary/1/functions?q=sum_list");
    let sum = first_id(&body);
    let (status, body) = json_req(
        &srv,
        "POST",
        &format!("/api/function/{sum}/struct"),
        r#"{"var":"a1","name":"lst"}"#,
    );
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("struct lst {"), "{body}");
    let (_, _, body) = get(&srv, "/api/declarations");
    assert!(!body.contains("struct lst"), "{body}");
}

#[test]
fn run_api() {
    // A function run on the emulated machine: arguments as JSON; and
    // several calls on one machine (`spec`).
    let srv = start_with("run", &["--no-deps", &fixture("decompile/loops-O2")]);
    let q = |s: &str| {
        s.replace('"', "%22")
            .replace(' ', "%20")
            .replace('{', "%7B")
            .replace('}', "%7D")
    };
    let (status, _, body) = get(
        &srv,
        &format!(
            "/api/function/hash/run?args={}",
            q(r#"[{"string":"hello"}]"#)
        ),
    );
    assert_eq!(status, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["results"][0]["returned"]["int32"], 261238937, "{body}");
    let spec =
        r#"{"calls":[{"function":"classify","args":[0]},{"function":"classify","args":[3]}]}"#;
    let (status, _, body) = get(&srv, &format!("/api/binary/1/run?spec={}", q(spec)));
    assert_eq!(status, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["results"][0]["returned"]["int32"], 3, "{body}");
    assert_eq!(v["results"][1]["returned"]["int32"], 15, "{body}");
    assert_eq!(v["data_written"][0]["name"], "counter", "{body}");
    // Stepping (the Run tab): paused before instruction 3 of the run,
    // the state there; `against` only where the viewer may change things.
    let spec = r#"{"calls":[{"function":"classify","args":[3]}],"pause":{"after":2},"show_memory":[{"address":"0","size":4}]}"#;
    let (status, _, body) = get(&srv, &format!("/api/binary/1/run?spec={}", q(spec)));
    assert_eq!(status, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["paused"]["step"], 2, "{body}");
    assert_eq!(v["paused"]["registers"][7]["name"], "rdi", "{body}");
    assert_eq!(v["paused"]["registers"][7]["hex"], "3", "{body}");
    assert!(v["paused"]["instruction"].is_string(), "{body}");
    assert_eq!(v["results"][0]["paused"], true, "{body}");
    assert!(v["memory"][0]["hex"].is_null(), "{body}");
    let spec = r#"{"calls":[{"function":"classify","args":[3]}],"against":"x.o"}"#;
    let (status, _, _) = get(&srv, &format!("/api/binary/1/run?spec={}", q(spec)));
    assert_ne!(status, 403);
}

#[test]
fn data_in_bss_by_address() {
    // A stripped program's `.bss`: `uint32_t table[256]` read by index
    // (`[rdx*4 + 0x202650]`), then `int counter`. Each is its own row,
    // with its own users, not one row of zeros with all of them.
    let srv = start_with("bss", &["--no-deps", &fixture("sig/prog-x86_64")]);
    let (status, _, body) = get(&srv, "/api/binary/1/at/202650");
    assert_eq!(status, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["row"]["kind"], "zeros", "{body}");
    assert_eq!(v["row"]["size"], 1024, "{body}");
    let froms = |v: &serde_json::Value| -> Vec<String> {
        v["row"]["refs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["from"].as_str().unwrap().to_string())
            .collect()
    };
    // The table's users: the indexed reads.
    assert_eq!(froms(&v), ["2014fb", "201512", "201530"], "{body}");
    let (_, _, body) = get(&srv, "/api/binary/1/at/202a50");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["row"]["size"], 4, "{body}");
    let f = froms(&v);
    assert!(f.contains(&"201590".to_string()), "{body}");
    assert!(!f.contains(&"2014fb".to_string()), "{body}");
}

#[test]
fn data_api() {
    // The data view: the sections, the rows from an address (parsed, with
    // what they point to and what refers to them), one address.
    let srv = start_with(
        "data",
        &[
            "--no-deps",
            &fixture("types/zoo.exe"),
            &fixture("types/zoo"),
        ],
    );
    let (status, _, body) = get(&srv, "/api/binary/1/data");
    assert_eq!(status, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(
        v["sections"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["name"] == ".rdata"),
        "{body}"
    );
    let (status, _, body) = get(&srv, "/api/binary/1/data?section=.rdata&rows=40");
    assert_eq!(status, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    let rows = v["rows"].as_array().unwrap();
    // A vtable slot: a pointer to the method, which links to it.
    let slot = rows
        .iter()
        .find(|r| r["targets"][0]["label"] == "zoo::Animal::legs")
        .unwrap_or_else(|| panic!("{body}"));
    assert_eq!(slot["kind"], "pointer");
    assert!(slot["targets"][0]["function_id"].is_i64(), "{body}");
    // RTTI, parsed.
    assert!(
        rows.iter().any(|r| r["labels"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l == "RTTI Complete Object Locator for zoo::Dog")),
        "{body}"
    );
    assert!(v["next"].is_string(), "{body}");
    // One address: a string, and the function that uses it.
    let (status, _, body) = get(&srv, "/api/binary/1/at/1400021da");
    assert_eq!(status, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["section"], ".rdata");
    assert_eq!(v["row"]["kind"], "string");
    assert_eq!(v["refs"][0]["label"], "zoo::Dog::sound");
    let (status, _, _) = get(&srv, "/api/binary/1/at/nothex");
    assert_eq!(status, 400);
    // The data a function uses links to the data view: in its disassembly
    // (`# 4014 <sink>`) and in its decompiled code (`sink`).
    let (_, _, body) = get(&srv, "/api/binary/2/functions?q=main");
    let fid = first_id(&body);
    let (_, _, body) = get(&srv, &format!("/api/function/{fid}/disasm"));
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["data"]["4014"], true, "{body}");
    assert_eq!(v["binary_id"], 2);
    let (_, _, body) = get(&srv, &format!("/api/function/{fid}/decompile"));
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["data"]["sink"], "4014", "{body}");
    assert_eq!(v["data"]["zoo::Dog::vtable"], "3c50", "{body}");
}

#[test]
fn consts_api() {
    // Known constants of one's own, given as text (the MCP tool's way):
    // added and found, listed, a bad text refused with its line, removed.
    let srv = start_with("constsapi", &["--no-deps", &fixture("decompile/consts-stripped")]);
    let text = "algo myhash id=myhash kind=checksum names=checksum\ntable My CRC | algo=myhash width=4 length=1024\n    00000000 77073096 ee0e612c 990951ba\n";
    let (status, body) = json_req(
        &srv,
        "POST",
        "/api/consts",
        &format!("{{\"text\":{},\"path\":\"mine.txt\"}}", serde_json_string(text)),
    );
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("1 algorithms, 1 tables, 0 sets of numbers"), "{body}");
    assert!(body.contains("3 functions use known constants"), "{body}");
    let (_, _, body) = get(&srv, "/api/consts");
    assert!(body.contains("\"path\":\"mine.txt\""), "{body}");
    let (status, body) = json_req(&srv, "POST", "/api/consts", r#"{"text":"table T | algo=nope width=4 length=8\n    1 2\n"}"#);
    assert_eq!(status, 400, "{body}");
    assert!(body.contains("constants.txt:1: no algorithm"), "{body}");
    let (status, body) = json_req(&srv, "DELETE", "/api/consts/1", "{}");
    assert_eq!(status, 200, "{body}");
    let (_, _, body) = get(&srv, "/api/consts");
    assert!(body.contains("\"sets\":[]"), "{body}");
}

#[test]
fn goto_structs_and_headers_api() {
    let srv = start_with(
        "gotostructs",
        &["--no-deps", &fixture("decompile/structs-O2")],
    );
    // An address as a backtrace gives it: the function, the instruction,
    // the call before (a return address).
    let (status, _, body) = get(
        &srv,
        "/api/binary/1/goto?q=.%2Fstructs-O2(report%2B0x10)%20%5B0x55d4c00012f0%5D",
    );
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("\"instruction\":\"12f0\""), "{body}");
    assert!(body.contains("\"call_before\":\"12eb\""), "{body}");
    assert!(body.contains("\"href\":\"#/f/"), "{body}");
    let (status, _, body) = get(&srv, "/api/binary/1/goto?q=nothing%2B4");
    assert_eq!(status, 400, "{body}");
    // Structs recovered, renamed.
    let (_, _, body) = get(&srv, "/api/binary/1/structs");
    assert!(body.contains("\"name\":\"sum_list_a1\""), "{body}");
    let (status, body) = json_req(
        &srv,
        "PUT",
        "/api/binary/1/struct/sum_list_a1",
        r#"{"name":"list"}"#,
    );
    assert_eq!(status, 200, "{body}");
    let (_, _, body) = get(&srv, "/api/binary/1/structs");
    assert!(body.contains("\"name\":\"list\""), "{body}");
    // A page at a time, filtered by the server (change 462): the same
    // structs as all of them, in order.
    let all: serde_json::Value = serde_json::from_str(&body).unwrap();
    let all = all["structs"].as_array().unwrap().clone();
    assert!(all.len() >= 2, "{body}");
    let (_, _, body) = get(&srv, "/api/binary/1/structs?limit=1&offset=1");
    let page: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(page["total"], all.len());
    assert_eq!(page["structs"].as_array().unwrap(), &all[1..2].to_vec());
    assert!(page.get("declarations").is_none(), "{body}");
    // By name, and by a function pointing to one.
    let (_, _, body) = get(&srv, "/api/binary/1/structs?limit=50&q=LIS");
    let found: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(found["structs"].as_array().unwrap().iter().any(|s| s["name"] == "list"), "{body}");
    let user = all.iter().find_map(|s| s["used_by"][0]["function"].as_str()).unwrap().to_string();
    let (_, _, body) = get(&srv, &format!("/api/binary/1/structs?limit=50&q={user}"));
    let found: serde_json::Value = serde_json::from_str(&body).unwrap();
    let want: Vec<&serde_json::Value> = all
        .iter()
        .filter(|s| {
            s["name"].as_str().unwrap().to_lowercase().contains(&user.to_lowercase())
                || s["used_by"].as_array().unwrap().iter().any(|u| u["function"].as_str().unwrap().to_lowercase().contains(&user.to_lowercase()))
        })
        .collect();
    assert_eq!(found["structs"].as_array().unwrap().iter().collect::<Vec<_>>(), want, "{body}");
    // Headers: added, looked up, the prototype of a call by name.
    let dir = srv.dir.join("inc");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("u.h"),
        "typedef unsigned int uid_t;\nint fchown(int fd, uid_t owner, uid_t group);\n",
    )
    .unwrap();
    let (status, body) = json_req(
        &srv,
        "POST",
        "/api/headers",
        &format!("{{\"dir\":{}}}", serde_json_string(dir.to_str().unwrap())),
    );
    assert_eq!(status, 200, "{body}");
    let (_, _, body) = get(&srv, "/api/headers/lookup?q=fchown");
    assert!(
        body.contains("int fchown(int fd, uid_t owner, uid_t group);"),
        "{body}"
    );
    let (_, _, body) = get(&srv, "/api/binary/1/protos?names=fchown@plt,printf");
    assert!(
        body.contains("\"fchown@plt\":{\"decl\":\"int fchown(int fd, uid_t owner, uid_t group);\""),
        "{body}"
    );
    assert!(body.contains("\"printf\""), "{body}");
    let (_, _, body) = get(&srv, "/api/headers");
    assert!(body.contains("--preset gcc-x86_64-linux"), "{body}");
    let (status, body) = json_req(&srv, "DELETE", "/api/headers/1", "{}");
    assert_eq!(status, 200, "{body}");
}

#[test]
fn compilable_c_api() {
    let srv = start_with(
        "compilable",
        &["--no-deps", &fixture("decompile/structs-O0g")],
    );
    let (_, _, body) = get(&srv, "/api/binary/1/functions?q=push");
    let fid = first_id(&body);
    let (status, _, body) = get(&srv, &format!("/api/function/{fid}/compilable"));
    assert_eq!(status, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    let text = v["text"].as_str().unwrap();
    // The types it uses (debug information's, laid out as in the binary),
    // what it calls, then the function.
    assert!(text.contains("#include <stdint.h>"), "{text}");
    assert!(text.contains("struct node {"), "{text}");
    assert!(
        text.contains("__attribute__((packed, aligned(8)))"),
        "{text}"
    );
    assert!(text.contains("malloc("), "{text}");
    assert!(text.contains("/* kire: push */"), "{text}");
    // The whole program, as a file to download.
    let (status, head, all) = get(&srv, "/api/binary/1/compilable");
    assert_eq!(status, 200, "{all}");
    assert!(
        head.contains("attachment") && head.contains("structs-O0g.c"),
        "{head}"
    );
    for f in ["push", "sum_list", "count_pos", "main"] {
        assert!(all.contains(&format!("/* kire: {f} */")), "{f}: {all}");
    }
    // It compiles.
    if let Ok(cc) = std::process::Command::new("cc").arg("--version").output()
        && cc.status.success()
    {
        let dir = std::env::temp_dir().join(format!("rso-compilable-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("push.c");
        std::fs::write(&file, text).unwrap();
        let out = std::process::Command::new("cc")
            .args(["-std=gnu17", "-fsyntax-only", "-w"])
            .arg(&file)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}\n{text}",
            String::from_utf8_lossy(&out.stderr)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn recompile_api() {
    // A function's decompiled code compiled as the binary was, its machine
    // code next to the binary's: aligned rows, the scores.
    let have_gcc = std::process::Command::new("gcc")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    if !have_gcc {
        return;
    }
    let srv = start_with(
        "recompile",
        &["--no-deps", &fixture("decompile/structs-O2")],
    );
    let (_, _, body) = get(&srv, "/api/binary/1/functions?q=sum_list");
    let fid = first_id(&body);
    let (status, _, body) = get(&srv, &format!("/api/function/{fid}/recompile"));
    assert_eq!(status, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["compiler"]["family"], "gcc", "{body}");
    assert!(v["score"].as_f64().is_some(), "{body}");
    assert!(v["unordered"].as_f64().is_some(), "{body}");
    let rows = v["rows"].as_array().unwrap();
    assert!(!rows.is_empty(), "{body}");
    assert!(v["original"].as_array().unwrap().len() > 3, "{body}");
    assert!(
        v["source"]
            .as_str()
            .unwrap()
            .contains("/* kire: sum_list */"),
        "{body}"
    );
    // An unknown compile server is an error that says so.
    let (status, _, body) = get(&srv, &format!("/api/function/{fid}/recompile?server=nope"));
    assert_eq!(status, 400, "{body}");
}

#[test]
fn diff_api() {
    // Two binaries compared function by function; names carried over.
    let srv = start_with(
        "diff",
        &[
            "--no-deps",
            &fixture("decompile/fnptrs"),
            &fixture("decompile/fnptrs-stripped"),
        ],
    );
    let (status, _, body) = get(&srv, "/api/diff/1/2?ignore_names=1");
    assert_eq!(status, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    // (The PLT's header, `.plt`, left out: code the linker made.)
    assert_eq!(v["matched"], 16, "{body}");
    assert_eq!(v["identical"], 16, "{body}");
    assert_eq!(v["sure"], 16, "{body}");
    // (`_fini`, four instructions, is too short to be told by its code.)
    assert_eq!(v["only_b"].as_array().map(|a| a.len()), Some(1), "{body}");
    let (status, body) = json_req(&srv, "POST", "/api/diff/1/2/carry", "{}");
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("\"names\":3"), "{body}");
    let (status, _, _) = get(&srv, "/api/diff/1/99");
    assert_eq!(status, 500);
}

#[test]
fn coverage_api() {
    // A coverage file (difftest's --coverage: drcov, made by running
    // loops-O2's functions on its emulator) imported through the API, the
    // binary's coverage, a function's ranges (and in its own answer, for
    // the viewer to mark what ran), a list of addresses, and removed.
    let srv = start_with("coverage", &["--no-deps", &fixture("decompile/loops-O2")]);
    let drcov = std::fs::read(fixture("coverage/loops-O2.drcov")).unwrap();
    let b64 = {
        const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut s = String::new();
        for c in drcov.chunks(3) {
            let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
            for k in 0..4 {
                s.push(if k <= c.len() { T[(n >> (18 - 6 * k) & 63) as usize] as char } else { '=' });
            }
        }
        s
    };
    let (status, body) = json_req(&srv, "POST", "/api/binary/1/coverage",
        &format!(r#"{{"name":"difftest","base64":"{b64}"}}"#));
    assert_eq!(status, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["imported"]["format"], "drcov", "{body}");
    assert_eq!(v["imported"]["blocks"], 36, "{body}");
    let classify = v["functions"].as_array().unwrap().iter().find(|f| f["name"] == "classify").unwrap().clone();
    assert_eq!(classify["share"], 54.9, "{body}");
    let fid = classify["function_id"].as_i64().unwrap();
    let (_, _, body) = get(&srv, &format!("/api/function/{fid}/coverage"));
    assert!(body.contains(r#"["121c",19,1]"#), "{body}");
    let (_, _, body) = get(&srv, &format!("/api/function/{fid}"));
    assert!(body.contains(r#""coverage":{"#), "{body}");
    // A list: an address a line, with a count.
    let (status, body) = json_req(&srv, "POST", "/api/binary/1/coverage",
        r#"{"name":"list","text":"0x11e0 3\n0x12a0\n"}"#);
    assert_eq!(status, 200, "{body}");
    assert!(body.contains(r#""entered":3"#), "{body}");
    let (status, body) = json_req(&srv, "DELETE", "/api/binary/1/coverage", "{}");
    assert_eq!(status, 200, "{body}");
    let (_, _, body) = get(&srv, "/api/binary/1/coverage");
    assert!(body.contains(r#""sets":[]"#), "{body}");
}

#[test]
fn global_overlay_api() {
    // A global whose debug information gives it a struct type: the type
    // laid over its bytes field by field (a bit field's bits too), a
    // typedef'd one, one in .bss (no bytes in the file), and the type
    // found by its name (`#/b/1/t/cfg` in the viewer).
    let srv = start_with("overlay", &["--no-deps", &fixture("decompile/cfgglobal")]);
    let (status, _, body) = get(&srv, "/api/binary/1/global?at=0x4020");
    assert_eq!(status, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["name"], "cfg", "{body}");
    assert_eq!(v["in_file"], true, "{body}");
    let field = |v: &serde_json::Value, n: &str| v["fields"].as_array().unwrap().iter().find(|f| f["name"] == n).cloned().unwrap_or_default();
    assert_eq!(field(&v, "version")["value"], "3", "{body}");
    assert_eq!(field(&v, "port")["value"], "8080", "{body}");
    assert_eq!(field(&v, "name")["value"], "\"kire\"", "{body}");
    assert!(field(&v, "greeting")["value"].as_str().unwrap().ends_with(" \"hello\""), "{body}");
    assert_eq!(field(&v, "scale")["value"], "1.5", "{body}");
    assert_eq!(field(&v, "scale")["offset"], 24, "{body}");
    assert_eq!(field(&v, "flags")["value"], "5", "{body}");
    assert_eq!(field(&v, "flags")["bit_size"], 3, "{body}");
    // Through a typedef.
    let (_, _, body) = get(&srv, "/api/binary/1/global?at=0x4010");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(field(&v, "lo")["value"], "-2", "{body}");
    assert_eq!(field(&v, "hi")["value"], "1000000", "{body}");
    // In .bss: the fields, no bytes.
    let (_, _, body) = get(&srv, "/api/binary/1/global?at=0x4080");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["in_file"], false, "{body}");
    assert!(field(&v, "version")["value"].is_null(), "{body}");
    // Not a global with a struct type: 404.
    let (status, _, _) = get(&srv, "/api/binary/1/global?at=0x4000");
    assert_eq!(status, 404);
    // A type by its binary and name (the name percent-encoded).
    let (status, _, body) = get(&srv, "/api/binary/1/type/limits%5Ft");
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("struct limits_t {"), "{body}");
    let (status, _, _) = get(&srv, "/api/binary/1/type/nothing");
    assert_eq!(status, 404);
}

#[test]
fn methods_called_as_the_objects_link_to_theirs() {
    // `scanner_->skip(depth)` links to `Scanner::skip`, by the method's own
    // name and with its whole one. Change 1086.
    let args = ["--no-deps", "--no-code", &fixture("decompile/methods")];
    let srv = start_with("methodlinks", &args);
    let v = decompiled_json(&srv, "_ZN6Parser4nextEv");
    assert!(v["text"].as_str().unwrap().contains("scanner_->skip("), "{v}");
    assert_eq!(v["links"]["->skip"][1], "Scanner::skip", "{v}");
    assert!(v["links"]["->skip"][0].is_i64(), "{v}");
}

#[test]
fn decompiler_kept_set_up_between_requests() {
    // A binary's decompiler set up once and kept between requests (change
    // 460: each function shown or graphed had set it all up again, a
    // minute and more for Spotify's libcef.dll); set up again when what it
    // was set up from changes (a name), the same code as set up for each
    // (KIRE_SETUP_EACH_REQUEST).
    let args = ["--no-deps", "--no-code", &fixture("types/zoo")];
    let srv = start_with("keptsetup", &args);
    let old = start_env("keptsetup_each", &args, &[], &[("KIRE_SETUP_EACH_REQUEST", "1")]);
    let text = |srv: &Server, name: &str| decompiled_json(srv, name)["text"].as_str().unwrap().to_string();
    for name in ["main", "_start", "__do_global_dtors_aux", "_ZNK3zoo3Dog5soundEv"] {
        assert_eq!(text(&srv, name), text(&old, name), "{name}");
    }
    let main = text(&srv, "main");
    assert!(main.contains("describe"), "{main}");
    // A name given: the caller's code, made again, has it.
    let (_, _, body) = get(&srv, "/api/binary/1/functions?q=_ZN3zoo8describeERKNS_6AnimalE");
    let fid = first_id(&body);
    let (status, body) = json_req(&srv, "PUT", &format!("/api/function/{fid}/name"), r#"{"name":"tell_about"}"#);
    assert_eq!(status, 200, "{body}");
    let main = text(&srv, "main");
    assert!(main.contains("tell_about") && !main.contains("describe"), "{main}");
    // (Its names read again, the rest kept: change 464. The same code as
    // set up again for each request after the same name.)
    let (_, _, body) = get(&old, "/api/binary/1/functions?q=_ZN3zoo8describeERKNS_6AnimalE");
    let ofid = first_id(&body);
    let (status, body) = json_req(&old, "PUT", &format!("/api/function/{ofid}/name"), r#"{"name":"tell_about"}"#);
    assert_eq!(status, 200, "{body}");
    assert_eq!(main, text(&old, "main"));
    for name in ["_start", "__do_global_dtors_aux"] {
        assert_eq!(text(&srv, name), text(&old, name), "{name}");
    }
    // A second name, and back: each read again.
    let (status, _) = json_req(&srv, "PUT", &format!("/api/function/{fid}/name"), r#"{"name":"say_it"}"#);
    assert_eq!(status, 200);
    let main = text(&srv, "main");
    assert!(main.contains("say_it") && !main.contains("tell_about"), "{main}");
    let (status, _) = json_req(&srv, "PUT", &format!("/api/function/{fid}/name"), r#"{"name":"tell_about"}"#);
    assert_eq!(status, 200);
    assert_eq!(text(&srv, "main"), text(&old, "main"));
    // C that compiles, its types for C kept (change 465): twice, the same
    // as set up for each.
    let (_, _, body) = get(&old, "/api/binary/1/functions?q=main");
    let om = first_id(&body);
    let (_, _, body) = get(&srv, "/api/binary/1/functions?q=main");
    let sm = first_id(&body);
    let (_, _, want) = get(&old, &format!("/api/function/{om}/compilable"));
    assert!(want.contains("tell_about"), "{want}");
    for _ in 0..2 {
        let (_, _, got) = get(&srv, &format!("/api/function/{sm}/compilable"));
        assert_eq!(got, want);
    }
    // The graph too, by the kept decompiler, as set up for it alone.
    let (_, _, body) = get(&srv, "/api/binary/1/functions?q=main");
    let m = first_id(&body);
    let (s1, _, g1) = get(&srv, &format!("/api/function/{m}/graph"));
    let (_, _, body) = get(&old, "/api/binary/1/functions?q=main");
    let (s2, _, g2) = get(&old, &format!("/api/function/{}/graph", first_id(&body)));
    assert_eq!((s1, &g1), (s2, &g2));
    assert!(g1.contains("\"blocks\":[{"), "{g1}");
    // And the disassembly (what the section's needs of the whole binary
    // kept with it), the links in it looked up one by one.
    for syntax in ["", "?syntax=att"] {
        let (_, _, d1) = get(&srv, &format!("/api/function/{m}/disasm{syntax}"));
        let (_, _, body) = get(&old, "/api/binary/1/functions?q=main");
        let (_, _, d2) = get(&old, &format!("/api/function/{}/disasm{syntax}", first_id(&body)));
        let v1: serde_json::Value = serde_json::from_str(&d1).unwrap();
        let v2: serde_json::Value = serde_json::from_str(&d2).unwrap();
        assert_eq!(v1["links"], v2["links"], "{d1}");
        assert!(v1["text"].as_str().unwrap().contains("call"), "{d1}");
        assert!(!v1["links"].as_object().unwrap().is_empty(), "{d1}");
    }
}

/// Minimal in-process mock GDB RSP server for testing `/api/debug/*` and MCP `debug_*` parity.
fn spawn_mock_gdbserver() -> (u16, std::thread::JoinHandle<()>) {
    use std::collections::{BTreeMap, BTreeSet};
    use std::net::TcpListener;

    fn send_pkt(stream: &mut TcpStream, payload: &str) {
        let sum: u8 = payload.bytes().fold(0u8, |a, b| a.wrapping_add(b));
        let pkt = format!("${payload}#{sum:02x}");
        let _ = stream.write_all(pkt.as_bytes());
        let _ = stream.flush();
    }

    fn hex_enc(s: &str) -> String {
        s.bytes().map(|b| format!("{b:02x}")).collect()
    }

    fn hex_dec(h: &str) -> Vec<u8> {
        (0..h.len() / 2)
            .filter_map(|i| u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).ok())
            .collect()
    }

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let mut no_ack = false;
        let mut regs = [0u64; 24];
        regs[7] = 0x7fff_0000; // rsp
        regs[16] = 0x101000; // rip (static 0x1000 + ASLR slide 0x100000)
        let mut bps: BTreeSet<u64> = BTreeSet::new();
        let mut mem: BTreeMap<u64, u8> = BTreeMap::new();
        let mut buf = [0u8; 1];

        loop {
            // Read until '$' or '\x03'
            let got = loop {
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {
                        if buf[0] == b'$' || buf[0] == 0x03 {
                            break buf[0];
                        }
                    }
                }
            };
            if got == 0x03 {
                send_pkt(&mut stream, "T02thread:1;");
                continue;
            }
            let mut payload = Vec::new();
            loop {
                if stream.read_exact(&mut buf).is_err() {
                    return;
                }
                if buf[0] == b'#' {
                    let mut cs = [0u8; 2];
                    let _ = stream.read_exact(&mut cs);
                    break;
                }
                payload.push(buf[0]);
            }
            if !no_ack {
                let _ = stream.write_all(b"+");
                let _ = stream.flush();
            }
            let req = String::from_utf8_lossy(&payload).into_owned();
            if req.starts_with("qSupported") {
                send_pkt(&mut stream, "PacketSize=4000;QStartNoAckMode+;swbreak+;hwbreak+");
            } else if req == "QStartNoAckMode" {
                send_pkt(&mut stream, "OK");
                no_ack = true;
            } else if req == "!" {
                send_pkt(&mut stream, "OK");
            } else if req.starts_with("vRun;") {
                regs[16] = 0x101000;
                bps.clear();
                send_pkt(&mut stream, "T05thread:1;");
            } else if req == "?" {
                send_pkt(&mut stream, "T05thread:1;");
            } else if req == "qOffsets" {
                send_pkt(&mut stream, "Text=100000;Data=100000;Bss=100000");
            } else if req == "qC" {
                send_pkt(&mut stream, "QC1");
            } else if req == "qfThreadInfo" {
                send_pkt(&mut stream, "m1,2");
            } else if req == "qsThreadInfo" {
                send_pkt(&mut stream, "l");
            } else if req.starts_with("Hg") || req.starts_with("Hc") {
                send_pkt(&mut stream, "OK");
            } else if req == "g" {
                let mut out = String::new();
                for r in &regs[..17] {
                    for b in r.to_le_bytes() {
                        out.push_str(&format!("{b:02x}"));
                    }
                }
                // Trailing unavailable register bytes (`xx`) as real gdbserver sends.
                out.push_str("xxxxxxxxxxxxxxxx");
                send_pkt(&mut stream, &out);
            } else if let Some(rest) = req.strip_prefix('P') {
                if let Some((idx_s, val_s)) = rest.split_once('=')
                    && let Ok(idx) = usize::from_str_radix(idx_s, 16)
                    && idx < regs.len()
                {
                    let bytes = hex_dec(val_s);
                    let mut arr = [0u8; 8];
                    let n = bytes.len().min(8);
                    arr[..n].copy_from_slice(&bytes[..n]);
                    regs[idx] = u64::from_le_bytes(arr);
                    send_pkt(&mut stream, "OK");
                } else {
                    send_pkt(&mut stream, "E01");
                }
            } else if let Some(rest) = req.strip_prefix('m') {
                if let Some((a_s, l_s)) = rest.split_once(',')
                    && let (Ok(a), Ok(l)) = (
                        u64::from_str_radix(a_s, 16),
                        usize::from_str_radix(l_s, 16),
                    )
                {
                    let mut out = String::with_capacity(l * 2);
                    for i in 0..l {
                        let b = *mem.get(&(a + i as u64)).unwrap_or(&0x90);
                        out.push_str(&format!("{b:02x}"));
                    }
                    send_pkt(&mut stream, &out);
                } else {
                    send_pkt(&mut stream, "E01");
                }
            } else if let Some(rest) = req.strip_prefix('M') {
                if let Some((hdr, data_s)) = rest.split_once(':')
                    && let Some((a_s, _)) = hdr.split_once(',')
                    && let Ok(a) = u64::from_str_radix(a_s, 16)
                {
                    for (i, b) in hex_dec(data_s).into_iter().enumerate() {
                        mem.insert(a + i as u64, b);
                    }
                    send_pkt(&mut stream, "OK");
                } else {
                    send_pkt(&mut stream, "E01");
                }
            } else if let Some(rest) = req.strip_prefix("Z0,") {
                if let Some((a_s, _)) = rest.split_once(',')
                    && let Ok(a) = u64::from_str_radix(a_s, 16)
                {
                    bps.insert(a);
                    send_pkt(&mut stream, "OK");
                } else {
                    send_pkt(&mut stream, "E01");
                }
            } else if let Some(rest) = req.strip_prefix("z0,") {
                if let Some((a_s, _)) = rest.split_once(',')
                    && let Ok(a) = u64::from_str_radix(a_s, 16)
                {
                    bps.remove(&a);
                    send_pkt(&mut stream, "OK");
                } else {
                    send_pkt(&mut stream, "E01");
                }
            } else if req == "s" {
                // Simulate real gdbserver: if a Z0 breakpoint is still installed at PC,
                // stepping immediately re-hits that breakpoint without advancing PC.
                if bps.contains(&regs[16]) {
                    send_pkt(&mut stream, "T05swbreak:;thread:1;");
                } else {
                    regs[16] += 4;
                    send_pkt(&mut stream, "T05thread:1;");
                }
            } else if req == "c" {
                // Brief delay to exercise async background stop-reply reader + long-poll.
                std::thread::sleep(Duration::from_millis(80));
                if let Some(&bp) = bps.iter().find(|&&a| a >= regs[16]) {
                    regs[16] = bp;
                    send_pkt(&mut stream, "T05swbreak:;thread:1;");
                } else {
                    send_pkt(&mut stream, "T05thread:1;");
                }
            } else if let Some(rest) = req.strip_prefix("qRcmd,") {
                let cmd = String::from_utf8_lossy(&hex_dec(rest)).into_owned();
                send_pkt(&mut stream, &hex_enc(&format!("monitor ok: {cmd}\n")));
            } else if req == "D" {
                send_pkt(&mut stream, "OK");
                return;
            } else {
                send_pkt(&mut stream, "");
            }
        }
    });
    (port, handle)
}

#[test]
fn debug_api_and_mcp_parity() {
    let srv = start("debugparity");
    let (gdb_port, gdb_thread) = spawn_mock_gdbserver();

    // 1. Disconnected initially.
    let (status, _, body) = get(&srv, "/api/debug/status");
    assert_eq!(status, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["connected"], false, "{body}");

    // 2. Connect via HTTP API and verify ASLR rebasing (runtime 0x101000 - slide 0x100000 = 0x1000).
    let (status, body) = json_req(
        &srv,
        "POST",
        "/api/debug/connect",
        &format!(r#"{{"host":"127.0.0.1","port":{gdb_port},"binary_id":1}}"#),
    );
    assert_eq!(status, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["connected"], true, "{body}");
    assert_eq!(v["state"], "stopped", "{body}");
    assert_eq!(v["slide"], "100000", "{body}");
    assert_eq!(v["pc"], "1000", "{body}");
    assert_eq!(v["runtime_pc"], "101000", "{body}");

    // 3. Set a breakpoint at static 0x1040 (runtime 0x101040).
    let (status, body) = json_req(
        &srv,
        "POST",
        "/api/debug/breakpoint",
        r#"{"address":"1040","kind":"sw"}"#,
    );
    assert_eq!(status, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["breakpoints"][0]["address"], "1040", "{body}");
    assert_eq!(v["breakpoints"][0]["runtime_address"], "101040", "{body}");
    let seq_before_run = v["event_seq"].as_u64().unwrap();

    // 4. Start a background long-poll waiting for the breakpoint hit, then continue asynchronously.
    let srv_port = srv.port;
    let poll_handle = std::thread::spawn(move || {
        // Wait until event_seq advances past the running transition to the stopped breakpoint hit.
        let mut since = seq_before_run;
        for _ in 0..4 {
            let mut s = TcpStream::connect(("127.0.0.1", srv_port)).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            write!(
                s,
                "GET /api/debug/status?since={since}&wait_ms=5000 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            )
            .unwrap();
            let mut raw = String::new();
            s.read_to_string(&mut raw).unwrap();
            let body = raw.split_once("\r\n\r\n").map(|x| x.1).unwrap_or("");
            let v: serde_json::Value = serde_json::from_str(body).unwrap();
            if v["state"] == "stopped" && v["pc"] == "1040" {
                return v;
            }
            since = v["event_seq"].as_u64().unwrap_or(since);
        }
        panic!("long-poll did not observe breakpoint stop at 0x1040");
    });

    let (status, body) = json_req(
        &srv,
        "POST",
        "/api/debug/control",
        r#"{"action":"continue","timeout_ms":10}"#,
    );
    assert_eq!(status, 200, "{body}");
    let stopped = poll_handle.join().unwrap();
    assert_eq!(stopped["state"], "stopped", "{stopped}");
    assert_eq!(stopped["pc"], "1040", "{stopped}");
    assert_eq!(stopped["stop_reason"], "software breakpoint", "{stopped}");

    // 5. Write and read back live memory.
    let (status, body) = json_req(
        &srv,
        "POST",
        "/api/debug/memory",
        r#"{"address":"1040","hex":"deadbeef"}"#,
    );
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = get(&srv, "/api/debug/memory?address=1040&size=4");
    assert_eq!(status, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["hex"], "deadbeef", "{body}");

    // 6. Write a register.
    let (status, body) = json_req(
        &srv,
        "POST",
        "/api/debug/register",
        r#"{"name":"rax","value":"0x12345678"}"#,
    );
    assert_eq!(status, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(
        v["registers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["name"] == "rax" && r["hex"] == "12345678"),
        "{body}"
    );

    // 7. Shared session parity via /mcp: inspect, step_into, and monitor command on the SAME session!
    let (status, body) = json_req(
        &srv,
        "POST",
        "/mcp",
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"debug_status","arguments":{}}}"#,
    );
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("0x1040"), "{body}");
    assert!(body.contains("12345678"), "{body}");

    let (status, body) = json_req(
        &srv,
        "POST",
        "/mcp",
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"debug_control","arguments":{"action":"step_into"}}}"#,
    );
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("0x1044"), "{body}");

    // Verify HTTP API immediately reflects the MCP step!
    let (status, _, body) = get(&srv, "/api/debug/status");
    assert_eq!(status, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["pc"], "1044", "{body}");

    let (status, body) = json_req(
        &srv,
        "POST",
        "/mcp",
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"debug_command","arguments":{"command":"info regs"}}}"#,
    );
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("monitor ok: info regs"), "{body}");

    // 7b. Restart via vRun; with arguments and verify PC resets to 0x1000, args saved, breakpoints preserved, and live_disasm decoded.
    let (status, body) = json_req(
        &srv,
        "POST",
        "/api/debug/control",
        r#"{"action":"restart","args":"-v \"hello world\""}"#,
    );
    assert_eq!(status, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["state"], "stopped", "{body}");
    assert_eq!(v["pc"], "1000", "{body}");
    assert_eq!(v["args"], serde_json::json!(["-v", "hello world"]), "{body}");
    assert_eq!(v["breakpoints"][0]["address"], "1040", "{body}");
    assert!(
        !v["live_disasm"].as_array().unwrap().is_empty(),
        "expected live_disasm at PC: {body}"
    );

    // 7c. Base-relative (`base+0x1234`) and symbol (`main`, `main+0x4`) breakpoints.
    let (status, body) = json_req(
        &srv,
        "POST",
        "/api/debug/breakpoint",
        r#"{"address":"base+0x1234"}"#,
    );
    assert_eq!(status, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(
        v["breakpoints"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["address"] == "140001234" && b["runtime_address"] == "140101234"),
        "expected base+0x1234 -> 140001234 / 140101234: {body}"
    );

    let (_, _, fbody) = get(&srv, "/api/binary/1/functions?limit=1");
    let fv: serde_json::Value = serde_json::from_str(&fbody).unwrap();
    let fn_label = fv["rows"][0]["label"].as_str().unwrap().to_string();
    let (status, body) = json_req(
        &srv,
        "POST",
        "/api/debug/breakpoint",
        &format!(r#"{{"address":"{fn_label}+0x4"}}"#),
    );
    assert_eq!(status, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    let want_sym = format!("{fn_label}+0x4");
    assert!(
        v["breakpoints"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["symbol"].as_str().is_some_and(|s| s.contains(&want_sym))),
        "expected {want_sym} breakpoint symbol: {body}"
    );

    // 8. Disconnect cleanly.
    let (status, body) = json_req(&srv, "POST", "/api/debug/disconnect", "{}");
    assert_eq!(status, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["connected"], false, "{body}");
    let _ = gdb_thread.join();

    // 9. --read-only blocks debugger mutations with 403.
    let ro = start_opts(
        "debugreadonly",
        &["-L", &fixture("dbapp/lib"), &fixture("dbapp/app.exe")],
        &["--read-only"],
    );
    let (status, body) = json_req(
        &ro,
        "POST",
        "/api/debug/connect",
        r#"{"host":"127.0.0.1","port":1234}"#,
    );
    assert_eq!(status, 403, "{body}");
}
