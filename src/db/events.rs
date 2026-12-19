//! A Windows program's events: what registers its callbacks (window
//! classes and their window procedures, dialogs and their dialog
//! procedures, timers, threads, hooks, enumeration callbacks), and in each
//! window or dialog procedure what handles each message and command, with
//! the menu item or control the command is, and the calls each makes
//! (`db events`, MCP `event_map`, the API's `binary/ID/events`). The way in
//! for "what happens when I click Save?".
//!
//! Read from the decompiled code (kept, or made): registrations from the
//! calls to the APIs that take callbacks, handlers from the comparisons
//! and cases on a procedure's `msg` and on the command ids from its
//! `wparam`, and the code they guard. As the code is structured, so is
//! this: a handler's calls are those in the branch its test leads to.

use std::collections::{BTreeMap, HashMap};

use rusqlite::Connection;

use serde_json::{Value, json};

/// An API that takes a callback: (name, the callback's argument, what
/// registering one makes, the argument giving its id or resource, if
/// any, and what that is).
type Registers = (
    &'static str,
    usize,
    &'static str,
    Option<(usize, &'static str)>,
);

const REGISTERS: &[Registers] = &[
    ("DialogBoxParamA", 3, "dialog", Some((1, "dialog"))),
    ("DialogBoxParamW", 3, "dialog", Some((1, "dialog"))),
    ("CreateDialogParamA", 3, "dialog", Some((1, "dialog"))),
    ("CreateDialogParamW", 3, "dialog", Some((1, "dialog"))),
    ("DialogBoxIndirectParamA", 3, "dialog", None),
    ("DialogBoxIndirectParamW", 3, "dialog", None),
    ("CreateDialogIndirectParamA", 3, "dialog", None),
    ("CreateDialogIndirectParamW", 3, "dialog", None),
    ("SetTimer", 3, "timer", Some((1, "id"))),
    ("CreateThread", 2, "thread", None),
    ("_beginthreadex", 2, "thread", None),
    ("_beginthread", 0, "thread", None),
    ("CreateTimerQueueTimer", 2, "timer-queue timer", None),
    ("QueueUserAPC", 0, "APC", None),
    ("SetWindowsHookExA", 1, "hook", Some((0, "hook"))),
    ("SetWindowsHookExW", 1, "hook", Some((0, "hook"))),
    ("SetWinEventHook", 3, "event hook", None),
    ("EnumWindows", 0, "EnumWindows callback", None),
    ("EnumChildWindows", 1, "EnumChildWindows callback", None),
    ("EnumThreadWindows", 1, "EnumThreadWindows callback", None),
    ("RegisterWaitForSingleObject", 2, "wait callback", None),
    ("CreateFiber", 1, "fiber", None),
    ("SetWindowLongA", 2, "subclassed window procedure", None),
    ("SetWindowLongW", 2, "subclassed window procedure", None),
    ("SetWindowLongPtrA", 2, "subclassed window procedure", None),
    ("SetWindowLongPtrW", 2, "subclassed window procedure", None),
    ("RegisterClassA", 0, "window class", None),
    ("RegisterClassW", 0, "window class", None),
    ("RegisterClassExA", 0, "window class", None),
    ("RegisterClassExW", 0, "window class", None),
];

/// The arguments of a call written `name(...)` at `at` in `line` (the
/// parenthesis after the name), split at top-level commas.
fn call_args(line: &str, open: usize) -> Option<Vec<String>> {
    let b = line.as_bytes();
    let mut depth = 0i32;
    let mut args = Vec::new();
    let mut start = open + 1;
    let mut in_str = false;
    let mut i = open;
    while i < b.len() {
        let c = b[i];
        if in_str {
            if c == b'\\' {
                i += 2;
                continue;
            }
            if c == b'"' {
                in_str = false;
            }
        } else {
            match c {
                b'"' => in_str = true,
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        args.push(line[start..i].trim().to_string());
                        return Some(args);
                    }
                }
                b',' if depth == 1 => {
                    args.push(line[start..i].trim().to_string());
                    start = i + 1;
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}

/// The comment on an argument (`101 /* dialog "About" */`), and the value
/// without it.
fn split_comment(a: &str) -> (String, Option<String>) {
    match a.find("/*") {
        Some(i) => (
            a[..i].trim().to_string(),
            a[i + 2..]
                .trim_end()
                .strip_suffix("*/")
                .map(|c| c.trim().to_string()),
        ),
        None => (a.trim().to_string(), None),
    }
}

/// The functions named in some code: identifiers followed by `(`, but C's
/// keywords and casts.
fn calls_in(lines: &[&str]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for l in lines {
        let l = l.split("//").next().unwrap_or("");
        let b = l.as_bytes();
        let mut i = 0;
        while i < b.len() {
            if b[i].is_ascii_alphabetic() || b[i] == b'_' {
                let s = i;
                while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b':')
                {
                    i += 1;
                }
                let w = &l[s..i];
                let next = l[i..].trim_start();
                // (Not a type in a cast: `(int64_t (*)())p`.)
                let is_type = matches!(
                    w,
                    "char"
                        | "short"
                        | "int"
                        | "long"
                        | "float"
                        | "double"
                        | "void"
                        | "struct"
                        | "unsigned"
                        | "signed"
                ) || (w.ends_with("_t")
                    && (w.starts_with("int") || w.starts_with("uint") || w == "size_t"));
                if next.starts_with('(')
                    && !next.starts_with("(*)")
                    && !is_type
                    && !matches!(
                        w,
                        "if" | "while" | "for" | "switch" | "return" | "sizeof" | "do"
                    )
                    && !out.iter().any(|x| x == w)
                {
                    out.push(w.to_string());
                }
                continue;
            }
            i += 1;
        }
    }
    out
}

/// The line a block opened on line `i` (ending with `{`) closes on.
fn block_end(lines: &[&str], i: usize) -> usize {
    let mut depth = 0i32;
    for (k, l) in lines.iter().enumerate().skip(i) {
        for c in l.chars() {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        return k;
                    }
                }
                _ => {}
            }
        }
    }
    lines.len().saturating_sub(1)
}

/// The end of the block that line `i` is in (the line of its `}`).
fn enclosing_end(lines: &[&str], i: usize) -> usize {
    let mut depth = 0i32;
    for (k, l) in lines.iter().enumerate().skip(i + 1) {
        for c in l.chars() {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth < 0 {
                        return k;
                    }
                }
                _ => {}
            }
        }
    }
    lines.len().saturating_sub(1)
}

/// What a test guards: for `if (x == K) {`, the block; for `if (x != K)
/// {`, what follows the block (up to the end of the enclosing one); for
/// `case K:`, up to the next case. Lines (from, to).
fn guarded(lines: &[&str], i: usize, eq: bool, case: bool) -> Vec<(usize, usize)> {
    if case {
        // Up to the next case of this switch (not of one inside it).
        let mut k = i + 1;
        let mut depth = 0i32;
        while k < lines.len() {
            let t = lines[k].trim_start();
            if depth == 0 && (t.starts_with("case ") || t.starts_with("default:")) {
                break;
            }
            if t.starts_with('}') && enclosing_end(lines, i) <= k {
                break;
            }
            for c in t.chars() {
                match c {
                    '{' => depth += 1,
                    '}' => depth -= 1,
                    _ => {}
                }
            }
            k += 1;
        }
        return vec![(i + 1, k)];
    }
    let end = block_end(lines, i);
    if eq {
        return vec![(i + 1, end)];
    }
    // (`} else {` right after: the else block.)
    if lines
        .get(end)
        .is_some_and(|l| l.trim_start().starts_with("} else"))
    {
        return vec![(end + 1, enclosing_end(lines, end))];
    }
    // What follows the block, and, where that falls off the end of the
    // block it is in (no `return`), what follows that one (past an else).
    let mut spans = Vec::new();
    let mut at = end;
    for _ in 0..16 {
        let stop = enclosing_end(lines, at);
        spans.push((at + 1, stop));
        let lo = (at + 1).min(lines.len());
        let last = lines[lo..stop.min(lines.len()).max(lo)]
            .iter()
            .rev()
            .map(|l| l.trim())
            .find(|l| !l.is_empty() && *l != "}");
        if last.is_some_and(|l| {
            l.starts_with("return") || l.starts_with("break;") || l.starts_with("goto ")
        }) {
            break;
        }
        if stop + 1 >= lines.len() {
            break;
        }
        at = stop;
        if lines[at].trim_start().starts_with("} else") {
            at = enclosing_end(lines, at);
        }
    }
    spans
}

/// A number as the code writes it (`101`, `0x13eb`).
fn number(t: &str) -> Option<u64> {
    match t.strip_prefix("0x") {
        Some(h) => u64::from_str_radix(h, 16).ok(),
        None => t.parse().ok(),
    }
}

/// The comment right after a value (`1003 /* menu "&Help > &About..." */`).
fn comment(after: &str) -> Option<String> {
    // (A case's: `case 1001: /* menu ... */`.)
    let r = after.trim_start();
    let r = r.strip_prefix(':').unwrap_or(r).trim_start();
    let r = r.strip_prefix("/*")?;
    r.split("*/").next().map(|s| s.trim().to_string())
}

/// The comparisons with a value in a test: (whether `==`, the value, the
/// comment after it, what is compared). `x == 0 || msg != WM_SIZE` is
/// `(true, "0", None, "x")`, `(false, "WM_SIZE", None, "msg")`.
fn comparisons(t: &str) -> Vec<(bool, String, Option<String>, String)> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < t.len() {
        let rest = &t[at..];
        let (p, eq) = match (rest.find(" == "), rest.find(" != ")) {
            (Some(a), Some(b)) if a < b => (a, true),
            (Some(_), Some(b)) => (b, false),
            (Some(a), None) => (a, true),
            (None, Some(b)) => (b, false),
            (None, None) => break,
        };
        let v = &rest[p + 4..];
        let mut end = v.find([')', ' ', ',', ';']).unwrap_or(v.len());
        // (A program's own message: `WM_USER + 21`.)
        if matches!(&v[..end], "WM_USER" | "WM_APP")
            && let Some(n) = v[end..].strip_prefix(" + ")
        {
            let digits = n.bytes().take_while(u8::is_ascii_digit).count();
            if digits > 0 {
                end += 3 + digits;
            }
        }
        let k = v[..end].to_string();
        // What is compared: back to the `&&`, `||` or `if (` before.
        let before = &rest[..p];
        let from = ["&& ", "|| ", "if ("]
            .iter()
            .filter_map(|d| before.rfind(d).map(|i| i + d.len()))
            .max()
            .unwrap_or(0);
        out.push((eq, k, comment(&v[end..]), before[from..].to_string()));
        at += p + 4 + end;
    }
    out
}

/// One handler: what tests it (`WM_COMMAND`, a command id with its menu
/// item), and the calls in what the test guards.
#[derive(Debug, Clone)]
struct Handler {
    what: String,
    note: Option<String>,
    calls: Vec<String>,
    line: usize,
    span: (usize, usize),
}

/// The handlers of a procedure, from its decompiled code: those of its
/// messages, and the commands within (by their position in the code).
fn handlers(
    text: &str,
    ids: Option<&dyn Fn(u64) -> Option<String>>,
) -> (Vec<Handler>, Vec<Handler>, Vec<String>) {
    let lines: Vec<&str> = text.lines().collect();
    let mut msgs = Vec::new();
    let mut cmds = Vec::new();
    for (i, l) in lines.iter().enumerate() {
        let t = l.trim();
        // `if (msg == WM_X)`, `if (msg != WM_X)`, `case WM_X:`; the test
        // may be one of several (`if (ready == 0 || msg != WM_X)`: what
        // follows is WM_X's, when ready).
        let (found, case) = if let Some(r) = t.strip_prefix("case ") {
            let end = r.find(':').unwrap_or(r.len());
            (
                vec![(
                    true,
                    r[..end].to_string(),
                    comment(&r[end..]),
                    String::new(),
                )],
                true,
            )
        } else if t.starts_with("if (") || t.starts_with("} else if (") {
            (comparisons(t), false)
        } else {
            (Vec::new(), false)
        };
        // The message tests, or else the command tests (a value with its
        // menu item or control).
        let mut tests: Vec<(bool, String, Option<String>, bool)> = found
            .iter()
            .filter(|c| c.1.starts_with("WM_"))
            .map(|(eq, k, ..)| (*eq, k.clone(), None, true))
            .collect();
        // (A dialog procedure's commands: its own dialog's controls, by
        // the id compared, `wparam`'s.)
        let found: Vec<(bool, String, Option<String>)> = found
            .into_iter()
            .map(|(eq, k, note, lhs)| {
                let own = ids
                    .filter(|_| case || lhs.contains("wparam"))
                    .and_then(|f| f(number(&k)?));
                (eq, k, own.or(note))
            })
            .collect();
        if tests.is_empty() {
            tests = found
                .into_iter()
                .filter(|c| {
                    c.2.as_deref().is_some_and(|n| {
                        n.starts_with("menu ")
                            || n.starts_with("control ")
                            || matches!(
                                n,
                                "IDOK"
                                    | "IDCANCEL"
                                    | "IDABORT"
                                    | "IDRETRY"
                                    | "IDIGNORE"
                                    | "IDYES"
                                    | "IDNO"
                            )
                    })
                })
                .map(|(eq, k, n)| (eq, k, n, false))
                .collect();
        }
        // (Several: `msg == WM_A || msg == WM_B`, one way; else the first.)
        if tests.iter().any(|x| x.0 != tests[0].0) {
            tests.truncate(1);
        }
        let Some(&(eq, ..)) = tests.first() else {
            continue;
        };
        let spans = guarded(&lines, i, eq, case);
        let body: Vec<&str> = spans
            .iter()
            .flat_map(|&(a, b)| {
                let a = a.min(lines.len());
                lines[a..b.min(lines.len()).max(a)].iter().copied()
            })
            .collect();
        let calls = calls_in(&body);
        let span = (
            spans.first().map_or(i, |x| x.0),
            spans.last().map_or(i, |x| x.1),
        );
        for (_, k, note, msg) in tests {
            let h = Handler {
                what: k,
                note,
                calls: calls.clone(),
                line: i + 1,
                span,
            };
            if msg {
                msgs.push(h);
            } else {
                cmds.push(h);
            }
        }
    }
    // What the rest goes to (the default procedure).
    let fallback: Vec<String> = calls_in(&lines)
        .into_iter()
        .filter(|c| {
            c.starts_with("DefWindowProc")
                || c.starts_with("DefDlgProc")
                || c.starts_with("CallWindowProc")
        })
        .collect();
    (msgs, cmds, fallback)
}

/// A Windows constant of a set by name (`VK_PRIOR`, `SC_CLOSE`).
fn named(set: &str, v: u64) -> Option<String> {
    crate::decompile::consts::named(set, v, 4, crate::decompile::consts::Platform::Windows)
}

/// A message's name (`WM_COMMAND`, `WM_USER + 1`), else its number.
fn message_name(m: u64) -> String {
    crate::decompile::consts::named(
        "window_message",
        m,
        4,
        crate::decompile::consts::Platform::Windows,
    )
    .unwrap_or_else(|| match m {
        0x401..=0x7fff => format!("WM_USER + {}", m - 0x400),
        0x8001..=0xbfff => format!("WM_APP + {}", m - 0x8000),
        _ => format!("{m:#x}"),
    })
}

/// The handlers from the decompiler's `dispatch` (each message's and
/// command's own code, as addresses), as the event map's messages with
/// their commands: lines by the code's address map, calls from those
/// lines. Messages with the same code together (`WM_A, WM_B`). None
/// when the decompiler made none.
fn from_dispatch(
    code: &Value,
    text: &str,
    name_cmd: &dyn Fn(u64) -> Option<String>,
) -> Option<Vec<Value>> {
    let d = code["dispatch"].as_array().filter(|d| !d.is_empty())?;
    let line_of: HashMap<u64, usize> = code["map"]
        .as_array()?
        .iter()
        .filter_map(|e| {
            Some((
                u64::from_str_radix(e[0].as_str()?, 16).ok()?,
                e[1].as_u64()? as usize,
            ))
        })
        .collect();
    let lines: Vec<&str> = text.lines().collect();
    let part = |h: &Value| -> (Vec<usize>, Vec<String>) {
        let mut ls: Vec<usize> = h["addrs"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|a| u64::from_str_radix(a.as_str()?, 16).ok())
            .filter_map(|a| line_of.get(&a).copied())
            .collect();
        ls.sort_unstable();
        ls.dedup();
        // (The decompiler's own list of the calls, else those in the
        // lines.)
        let calls: Vec<String> = match h["calls"].as_array() {
            Some(c) => c
                .iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect(),
            None => {
                let body: Vec<&str> = ls
                    .iter()
                    .filter_map(|&l| lines.get(l.saturating_sub(1)).copied())
                    .collect();
                calls_in(&body)
            }
        };
        (ls, calls)
    };
    // Messages, grouped by their code.
    // (Names, lines, calls, and the first message or the commands' note.)
    type Group<T> = (Vec<String>, Vec<usize>, Vec<String>, T);
    let mut msgs: Vec<Group<u64>> = Vec::new();
    let mut every: Option<(Vec<usize>, Vec<String>)> = None;
    for h in d.iter().filter(|h| h["cmd"].is_null()) {
        let m = h["msg"].as_u64()?;
        if m == u64::MAX {
            // (What most of the messages handled run.)
            every = Some(part(h));
            continue;
        }
        let (mut ls, calls) = part(h);
        // (Handled with no code of its own: where the code tests it.)
        if ls.is_empty() {
            let name = message_name(m);
            if let Some(k) = lines
                .iter()
                .position(|l| l.contains(&format!(" {name})")) || l.contains(&format!(" {name} ")))
            {
                ls.push(k + 1);
            }
        }
        if ls.is_empty() {
            continue;
        }
        match msgs.iter_mut().find(|x| x.1 == ls) {
            Some(x) => x.0.push(message_name(m)),
            None => msgs.push((vec![message_name(m)], ls, calls, m)),
        }
    }
    // (Several messages whose own code calls nothing: what a range test
    // leaves on the way to the default, a table's entries for a `break`.)
    msgs.retain(|x| x.0.len() < 3 || !x.2.is_empty());
    msgs.sort_by_key(|x| x.1.first().copied().unwrap_or(0));
    let mut cmds: Vec<Group<Option<String>>> = Vec::new();
    // (Values `wparam` picks within other messages: keys, characters.)
    let mut subs: Vec<(u64, Vec<Value>)> = Vec::new();
    for h in d.iter().filter(|h| {
        !h["cmd"].is_null() && h["msg"].as_u64() != Some(crate::decompile::dispatch::WM_COMMAND)
    }) {
        let m = h["msg"].as_u64()?;
        let c = h["cmd"].as_u64()?;
        let (ls, calls) = part(h);
        if ls.is_empty() {
            continue;
        }
        let name = match m {
            0x102 if (0x20..0x7f).contains(&c) => format!("'{}'", c as u8 as char),
            0x112 => named("system_command", c).unwrap_or_else(|| format!("{c:#x}")),
            _ => named("virtual_key", c).unwrap_or_else(|| {
                if (0x30..=0x39).contains(&c) || (0x41..=0x5a).contains(&c) {
                    format!("'{}'", c as u8 as char)
                } else {
                    format!("{c:#x}")
                }
            }),
        };
        let v = json!({ "id": name, "is": null, "calls": calls, "line": ls.first() });
        match subs.iter_mut().find(|x| x.0 == m) {
            Some(x) => x.1.push(v),
            None => subs.push((m, vec![v])),
        }
    }
    for h in d.iter().filter(|h| {
        !h["cmd"].is_null() && h["msg"].as_u64() == Some(crate::decompile::dispatch::WM_COMMAND)
    }) {
        let c = h["cmd"].as_u64()?;
        let (ls, calls) = part(h);
        if ls.is_empty() {
            continue;
        }
        let note = name_cmd(c);
        match cmds.iter_mut().find(|x| x.1 == ls) {
            Some(x) => {
                x.0.push(c.to_string());
                if let Some(n) = note {
                    x.3 = Some(match x.3.take() {
                        Some(o) => format!("{o}; {n}"),
                        None => n,
                    });
                }
            }
            None => cmds.push((vec![c.to_string()], ls, calls, note)),
        }
    }
    cmds.sort_by_key(|x| x.1.first().copied().unwrap_or(0));
    let commands: Vec<Value> = cmds
        .iter()
        .map(|(ids, ls, calls, note)| {
            json!({ "id": ids.join(", "), "is": note, "calls": calls, "line": ls.first() })
        })
        .collect();
    let mut out: Vec<Value> = Vec::new();
    let mut placed = false;
    for (names, ls, calls, m) in &msgs {
        let inner = if *m == crate::decompile::dispatch::WM_COMMAND {
            placed = true;
            commands.clone()
        } else {
            let mut v = subs
                .iter()
                .find(|x| x.0 == *m)
                .map(|x| x.1.clone())
                .unwrap_or_default();
            v.sort_by_key(|x| x["line"].as_u64().unwrap_or(0));
            v
        };
        out.push(
            json!({ "message": names.join(", "), "calls": calls, "line": ls.first(),
                         "commands": inner }),
        );
    }
    if !placed && !commands.is_empty() {
        out.push(
            json!({ "message": "WM_COMMAND", "calls": [], "line": commands[0]["line"],
                         "commands": commands }),
        );
    }
    if let Some((ls, calls)) = every.filter(|e| !e.1.is_empty()) {
        out.insert(
            0,
            json!({ "message": "(most messages handled)", "calls": calls,
                    "line": ls.first(), "commands": [] }),
        );
    }
    Some(out)
}

/// The number of a parameter as the code names it (`a3`: 3).
fn param_number(t: &str) -> Option<usize> {
    let n: usize = t.strip_prefix('a')?.parse().ok()?;
    (n >= 1).then_some(n)
}

/// The number of a parameter of the function `code` is, by the name its
/// code gives it (`vars`: `s` for `a1`, a name by convention since change
/// 933, or one from what it is passed to), or as `a3`.
fn param_number_in(code: &Value, t: &str) -> Option<usize> {
    let t = t.trim();
    for v in code["vars"].as_array().into_iter().flatten() {
        if v["kind"] == "param" && v["names"].as_array().is_some_and(|ns| ns.iter().any(|n| n == t)) {
            return v["key"].as_str().and_then(param_number);
        }
    }
    param_number(t)
}

/// The string literals the callers of function `id` (as the code calls
/// it, `name`) pass as its `n`th argument (from 1), as the code writes
/// them (`"MsoCommandBar"`).
fn passed_in(
    conn: &Connection,
    id: i64,
    name: &str,
    n: usize,
    code_of: &dyn Fn(i64) -> Result<Value, String>,
) -> Vec<String> {
    passed_args(conn, id, name, n, code_of, 8, &|a| {
        a.starts_with('"') || a.starts_with("L\"")
    })
}

/// What the callers of function `id` pass as its `n`th argument (from 1)
/// where `want` takes it: string literals, functions of the binary.
fn passed_args(
    conn: &Connection,
    id: i64,
    name: &str,
    n: usize,
    code_of: &dyn Fn(i64) -> Result<Value, String>,
    most: usize,
    want: &dyn Fn(&str) -> bool,
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for args in passed_calls(conn, id, name, code_of, most) {
        if let Some(a) = pick_arg(&args, n, want)
            && !out.contains(&a)
        {
            out.push(a);
        }
    }
    out
}

/// Of a call's arguments, the `n`th (from 1) where `want` takes it; else
/// the one argument `want` takes, where the callee's parameters left one
/// out that it doesn't use and so number differently from the call's
/// arguments.
fn pick_arg(args: &[String], n: usize, want: &dyn Fn(&str) -> bool) -> Option<String> {
    match args.get(n.wrapping_sub(1)) {
        Some(a) if want(a) => Some(a.clone()),
        _ => {
            let lits: Vec<&String> = args.iter().filter(|a| want(a)).collect();
            (lits.len() == 1).then(|| lits[0].clone())
        }
    }
}

/// The arguments of each call of function `id` in its callers' decompiled
/// code (`most` callers at most).
fn passed_calls(
    conn: &Connection,
    id: i64,
    name: &str,
    code_of: &dyn Fn(i64) -> Result<Value, String>,
    most: usize,
) -> Vec<Vec<String>> {
    let callers_of = |id: i64| -> Vec<i64> {
        conn.prepare("SELECT DISTINCT caller_id FROM calls WHERE callee_id = ?1 LIMIT ?2")
            .and_then(|mut st| {
                st.query_map(rusqlite::params![id, most as i64], |r| r.get(0))?
                    .collect::<Result<Vec<i64>, _>>()
            })
            .unwrap_or_default()
    };
    let mut callers = callers_of(id);
    let mut name = name.to_string();
    // (A piece of a function laid out in pieces: the whole one's callers,
    // its code says which: `... is a piece of sub_300dbd2e at 0x300dbd2e`.)
    if callers.is_empty()
        && let Ok(code) = code_of(id)
        && let Some(first) = code["text"].as_str().and_then(|t| t.lines().next())
        && let Some(rest) = first.split(" is a piece of ").nth(1)
    {
        let whole = rest.split(' ').next().unwrap_or("").to_string();
        let at = rest
            .split(" at 0x")
            .nth(1)
            .and_then(|a| u64::from_str_radix(a.split([',', ' ', ':']).next()?, 16).ok());
        if let Some(a) = at
            && let Ok(wid) = conn.query_row(
                "SELECT id FROM functions WHERE address = ?1 AND binary_id = (SELECT binary_id FROM functions WHERE id = ?2)",
                rusqlite::params![a as i64, id],
                |r| r.get::<_, i64>(0),
            )
        {
            callers = callers_of(wid);
            name = whole;
        }
    }
    let name = name.as_str();
    let mut out: Vec<Vec<String>> = Vec::new();
    for c in callers {
        let Ok(code) = code_of(c) else { continue };
        for l in code["text"].as_str().unwrap_or("").lines() {
            let Some(p) = l.find(&format!("{name}(")) else {
                continue;
            };
            if p > 0 && (l.as_bytes()[p - 1].is_ascii_alphanumeric() || l.as_bytes()[p - 1] == b'_')
            {
                continue;
            }
            let Some(args) = call_args(l, p + name.len()) else {
                continue;
            };
            out.push(args.iter().map(|a| split_comment(a).0).collect());
        }
    }
    out
}

/// `*(int32_t*)(a1 * 4 + 0x302883c8)`: a table of pointers indexed by
/// parameter `a1`: (the parameter's number, the scale, the table's
/// address).
fn indexed_table(t: &str, param_number: &dyn Fn(&str) -> Option<usize>) -> Option<(usize, u64, u64)> {
    let t = t.trim().strip_prefix('*')?;
    // (A cast, `(int32_t*)` or `(char**)`, before the address.)
    let t = match t.strip_prefix('(') {
        Some(r) if r.contains("*)") && !r.trim_start().starts_with('a') => {
            r.split_once("*)")?.1.trim_start()
        }
        _ => t,
    };
    let inner = t.strip_prefix('(')?.strip_suffix(')')?;
    let (index, base) = inner.split_once(" + ")?;
    let (param, scale) = index.split_once(" * ")?;
    let n = param_number(param.trim())?;
    let scale = scale.trim().parse::<u64>().ok()?;
    let base = u64::from_str_radix(base.trim().strip_prefix("0x")?, 16).ok()?;
    matches!(scale, 4 | 8).then_some((n, scale, base))
}

/// The strings a table of pointers at `base` holds at `indexes` (`scale`
/// bytes a pointer): MSACCESS's window class names, by class number.
fn table_strings(
    conn: &Connection,
    binary_id: i64,
    base: u64,
    scale: u64,
    indexes: &[u64],
) -> std::collections::HashMap<u64, String> {
    super::data::with_obj(conn, binary_id, |obj, _| {
        let mut out = std::collections::HashMap::new();
        for &i in indexes {
            let Some(w) = crate::dataview::bytes_at(obj, base + i * scale, scale) else {
                continue;
            };
            let p = if scale == 8 {
                u64::from_le_bytes(w.try_into().unwrap_or_default())
            } else {
                u32::from_le_bytes(w.try_into().unwrap_or_default()) as u64
            };
            let mut text = Vec::new();
            for k in 0..256 {
                match crate::dataview::bytes_at(obj, p + k, 1) {
                    Some([0]) | None => break,
                    Some([c]) => text.push(*c),
                    _ => break,
                }
            }
            if !text.is_empty() && text.iter().all(|c| (0x20..0x7f).contains(c)) {
                out.insert(i, format!("\"{}\"", String::from_utf8_lossy(&text)));
            }
        }
        Ok(out)
    })
    .unwrap_or_default()
}

/// The messages with the commands inside their code, and the commands
/// under no message test seen. A value compared inside another message's
/// code than WM_COMMAND's (or WM_NOTIFY's) isn't a command: WM_SIZE's 2 is
/// SIZE_MAXIMIZED, not IDCANCEL; WM_TIMER's 218 a timer's id.
fn place_commands(msgs: &[Handler], cmds: Vec<Handler>) -> (Vec<Value>, Vec<Value>) {
    let commandish = |what: &str| {
        crate::switches::on("KIRE_COMMANDS_ANYWHERE")
            || what.contains("WM_COMMAND")
            || what.contains("WM_NOTIFY")
    };
    let inside = |c: &Handler, m: &Handler| c.line > m.span.0 && c.line <= m.span.1.max(m.span.0);
    let cmds: Vec<Handler> = cmds
        .into_iter()
        .filter(|c| {
            !msgs.iter().any(|m| inside(c, m) && !commandish(&m.what))
                || msgs.iter().any(|m| inside(c, m) && commandish(&m.what))
        })
        .collect();
    let msgs: Vec<Value> = msgs
        .iter()
        .map(|m| {
            // The commands inside this message's code.
            let inner: Vec<Value> = cmds
                .iter()
                .filter(|c| commandish(&m.what) && inside(c, m))
                .map(|c| json!({ "id": c.what, "is": c.note, "calls": c.calls, "line": c.line }))
                .collect();
            json!({ "message": m.what, "calls": m.calls, "line": m.line, "commands": inner })
        })
        .collect();
    // (Commands not under a message test seen: by themselves.)
    let loose: Vec<Value> = cmds
        .iter()
        .filter(|c| {
            !msgs.iter().any(|m| {
                m["commands"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|x| x["line"] == c.line))
            })
        })
        .map(|c| json!({ "id": c.what, "is": c.note, "calls": c.calls, "line": c.line }))
        .collect();
    (msgs, loose)
}

/// The event map of a binary. `text_of` gives a function's decompiled
/// code (by id).
pub(crate) fn events(
    conn: &Connection,
    binary_id: i64,
    names: &std::collections::HashMap<u64, String>,
    code_of: &dyn Fn(i64) -> Result<Value, String>,
    controls: &dyn Fn(Option<u64>, u64) -> Option<String>,
) -> Result<Value, String> {
    let e = |err: rusqlite::Error| err.to_string();
    let apis: Vec<&str> = REGISTERS.iter().map(|r| r.0).collect();
    // The functions that call an API taking a callback.
    let mut callers: Vec<(i64, String)> = {
        let list = apis
            .iter()
            .map(|n| format!("'{n}'"))
            .collect::<Vec<_>>()
            .join(",");
        let mut st = conn
            .prepare(&format!(
                "SELECT DISTINCT c.caller_id FROM calls c WHERE c.binary_id = ?1 AND c.import_name IN ({list}) ORDER BY c.caller_id"
            ))
            .map_err(e)?;
        let ids: Vec<i64> = st
            .query_map([binary_id], |r| r.get(0))
            .map_err(e)?
            .collect::<Result<_, _>>()
            .map_err(e)?;
        ids.into_iter().map(|i| (i, String::new())).collect()
    };
    // Function names to ids (as the code writes them).
    let mut by_name: BTreeMap<String, (i64, u64)> = BTreeMap::new();
    {
        let mut st = conn
            .prepare("SELECT id, address FROM functions WHERE binary_id = ?1")
            .map_err(e)?;
        let rows = st
            .query_map([binary_id], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)? as u64))
            })
            .map_err(e)?;
        for (id, a) in rows.flatten() {
            if let Some(n) = names.get(&a) {
                by_name.insert(n.clone(), (id, a));
            }
            by_name.entry(format!("sub_{a:x}")).or_insert((id, a));
        }
    }
    let name_of = |id: i64| -> String {
        by_name
            .iter()
            .find(|(_, v)| v.0 == id)
            .map(|(k, _)| k.clone())
            .unwrap_or_else(|| format!("function {id}"))
    };
    for c in callers.iter_mut() {
        c.1 = name_of(c.0);
    }
    let mut regs: Vec<Value> = Vec::new();
    let mut procs: Vec<(String, String, String, String)> = Vec::new(); // (kind, title, proc, via)
    for (cid, cname) in &callers {
        let Ok(code) = code_of(*cid) else { continue };
        let text = code["text"].as_str().unwrap_or("").to_string();
        let lines: Vec<&str> = text.lines().collect();
        for (li, l) in lines.iter().enumerate() {
            for &(api, cb, kind, idarg) in REGISTERS {
                let Some(p) = l.find(&format!("{api}(")) else {
                    continue;
                };
                // (A whole name: not `xDialogBoxParamW(`.)
                if p > 0
                    && (l.as_bytes()[p - 1].is_ascii_alphanumeric() || l.as_bytes()[p - 1] == b'_')
                {
                    continue;
                }
                let Some(args) = call_args(l, p + api.len()) else {
                    continue;
                };
                // (A window procedure passed in, `a2`, to the program's own
                // wrapper of RegisterClass (MSACCESS's RegisterWindowClass,
                // edx): each function its callers pass, a class each.)
                let mut passed_procs: Vec<String> = Vec::new();
                // (And the class name each is passed with, from the same
                // call, where that is a parameter too.)
                let mut proc_classes: BTreeMap<String, Vec<String>> = BTreeMap::new();
                let (target, title) = if kind == "window class" {
                    // `wc.lpfnWndProc = proc; ... wc.lpszClassName = L"..."`
                    // before the call.
                    let mut proc_ = None;
                    let mut class = None;
                    for b in lines[..li].iter().rev().take(60) {
                        let b = b.trim();
                        if proc_.is_none() && b.contains(".lpfnWndProc = ") {
                            proc_ = b
                                .split(" = ")
                                .nth(1)
                                .map(|x| x.trim_end_matches(';').trim().to_string());
                        }
                        if class.is_none() && b.contains(".lpszClassName = ") {
                            class = b
                                .split(" = ")
                                .nth(1)
                                .map(|x| x.trim_end_matches(';').trim().to_string());
                        }
                    }
                    let Some(p) = proc_ else { continue };
                    if let Some(n) = param_number_in(&code, &p)
                        && !crate::switches::on("KIRE_WRAPPED_WNDPROC_OFF")
                    {
                        // (Each caller: one class each, MSACCESS's 30.)
                        passed_procs = passed_args(conn, *cid, cname, n, code_of, 64, &|a| {
                            by_name.contains_key(a.trim_start_matches('&'))
                        });
                    }
                    // (A class name from a table the program keeps, by a
                    // number passed in: `*(a1 * 4 + 0x302883c8)`, each
                    // caller's number into the table's string.)
                    if !passed_procs.is_empty()
                        && let Some(pn) = param_number_in(&code, &p)
                        && let Some((cn, scale, base)) = class.as_deref().and_then(|c| indexed_table(c, &|x| param_number_in(&code, x)))
                        && !crate::switches::on("KIRE_TABLE_CLASSES_OFF")
                    {
                        let is_fn = |a: &str| by_name.contains_key(a.trim_start_matches('&'));
                        let number = |a: &str| number(a.trim());
                        let calls = passed_calls(conn, *cid, cname, code_of, 64);
                        let picked: Vec<(String, u64)> = calls
                            .iter()
                            .filter_map(|args| {
                                let f = pick_arg(args, pn, &is_fn)?;
                                let v = number(args.get(cn - 1)?)?;
                                Some((f, v))
                            })
                            .collect();
                        let idx: Vec<u64> = picked.iter().map(|x| x.1).collect();
                        let names = table_strings(conn, binary_id, base, scale, &idx);
                        for (f, v) in picked {
                            if let Some(c) = names.get(&v) {
                                let list = proc_classes.entry(f).or_default();
                                if !list.contains(c) {
                                    list.push(c.clone());
                                }
                            }
                        }
                    }
                    if !passed_procs.is_empty()
                        && let Some(pn) = param_number_in(&code, &p)
                        && let Some(cn) = class.as_deref().and_then(|c| param_number_in(&code, c))
                        && !crate::switches::on("KIRE_PAIRED_CLASSES_OFF")
                    {
                        let is_fn = |a: &str| by_name.contains_key(a.trim_start_matches('&'));
                        let is_text = |a: &str| a.starts_with('"') || a.starts_with("L\"");
                        for args in passed_calls(conn, *cid, cname, code_of, 64) {
                            if let Some(f) = pick_arg(&args, pn, &is_fn)
                                && let Some(c) = pick_arg(&args, cn, &is_text)
                            {
                                let list = proc_classes.entry(f).or_default();
                                if !list.contains(&c) {
                                    list.push(c);
                                }
                            }
                        }
                    }
                    // (A class name passed in, `a3`: what the callers pass.)
                    let class = class.map(|c| match param_number_in(&code, &c) {
                        Some(n) => {
                            let given = passed_in(conn, *cid, cname, n, code_of);
                            if given.is_empty() {
                                c
                            } else {
                                given.join(" / ")
                            }
                        }
                        None => c,
                    });
                    (
                        p,
                        class.map(|c| format!("class {}", c.trim_start_matches('L'))),
                    )
                } else {
                    let Some(a) = args.get(cb) else { continue };
                    let (v, _) = split_comment(a);
                    // (`GWL_WNDPROC` only, for SetWindowLong.)
                    if kind.starts_with("subclassed") {
                        let idx = args.get(1).map(|x| split_comment(x).0).unwrap_or_default();
                        if idx != "-4" && idx != "GWL_WNDPROC" && idx != "GWLP_WNDPROC" {
                            continue;
                        }
                    }
                    let title = idarg.and_then(|(k, what)| {
                        let (v, c) = split_comment(args.get(k)?);
                        Some(match (what, c) {
                            ("dialog", Some(c)) => {
                                format!("{v} {}", c.trim_start_matches("dialog "))
                            }
                            ("dialog", None) => v.clone(),
                            ("id", _) if kind == "timer" => {
                                let ms =
                                    args.get(2).map(|x| split_comment(x).0).unwrap_or_default();
                                // (A period not known here: the expression
                                // the code has, `period = ms` for a variable
                                // named after SetTimer's parameter.)
                                if ms.parse::<u64>().is_ok() || ms.starts_with("0x") {
                                    format!("timer {v}, every {ms} ms")
                                } else if ms.is_empty() {
                                    format!("timer {v}")
                                } else {
                                    format!("timer {v}, period = {ms}")
                                }
                            }
                            (_, _) => format!("{what} {v}"),
                        })
                    });
                    // (A dialog from a template in memory, no resource:
                    // MSACCESS's message boxes, made at run time.)
                    let title = title.or_else(|| {
                        (kind == "dialog" && api.contains("Indirect"))
                            .then(|| "(template made in memory)".to_string())
                    });
                    (v, title)
                };
                let wrapped = !passed_procs.is_empty();
                let targets = if wrapped { passed_procs } else { vec![target] };
                for target in targets {
                    let Some(&(tid, taddr)) = by_name.get(target.trim_start_matches('&')) else {
                        continue;
                    };
                    // (Through a wrapper: the class names passed with this
                    // procedure.)
                    let title = match proc_classes.get(&target) {
                        Some(cs) => Some(format!(
                            "class {}",
                            cs.iter()
                                .map(|c| c.trim_start_matches('L'))
                                .collect::<Vec<_>>()
                                .join(" / ")
                        )),
                        None => title.clone(),
                    };
                    // (The same registered again from the same function: once,
                    // with how many times.)
                    // (Through a wrapper, its two ways of registering, Ex
                    // and not: one class.)
                    if let Some(r) = regs.iter_mut().find(|r| {
                        r["kind"] == kind
                            && (wrapped || r["title"] == json!(title))
                            && r["callback"] == json!(target)
                            && r["in"] == json!(cname)
                    }) {
                        if !wrapped {
                            r["times"] = json!(r["times"].as_u64().unwrap_or(1) + 1);
                        }
                        continue;
                    }
                    regs.push(json!({
                    "kind": kind, "title": title, "callback": target, "callback_id": tid,
                    "callback_address": format!("{taddr:x}"), "api": api, "in": cname, "in_id": cid,
                }));
                    if matches!(
                        kind,
                        "dialog" | "window class" | "subclassed window procedure"
                    ) {
                        procs.push((
                            kind.to_string(),
                            title.clone().unwrap_or_default(),
                            target.clone(),
                            cname.clone(),
                        ));
                    }
                }
            }
        }
    }
    // Each procedure's handlers.
    let mut maps: Vec<Value> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for (kind, title, proc_, via) in &procs {
        // (One procedure for two dialogs: each, with its own controls.)
        if !seen.insert((proc_.clone(), title.clone())) {
            continue;
        }
        let Some(&(pid, _)) = by_name.get(proc_.as_str()) else {
            continue;
        };
        let Ok(code) = code_of(pid) else { continue };
        let text = code["text"].as_str().unwrap_or("").to_string();
        // A dialog's id (`101 "About"`, `0x13eb`): its controls.
        let dialog = (kind == "dialog")
            .then(|| title.split(' ').next().and_then(number))
            .flatten();
        let own = |c: u64| controls(Some(dialog?), c);
        // The decompiler's own reading of each message's code, where it
        // made one (the tests run with the message known).
        // (Not another dialog's control, in a dialog's procedure: the
        // standard id's name, or nothing; the decompiler's way too.)
        let any = |c: u64| match dialog {
            Some(d) if !crate::switches::on("KIRE_OTHER_DIALOG_OFF") => {
                let t = controls(None, c);
                let other = t
                    .as_deref()
                    .and_then(|t| Some(t.rsplit_once(" of dialog ")?.1.parse::<u64>().ok()? != d));
                if other == Some(true) {
                    crate::strings::standard_id(c).map(str::to_string)
                } else {
                    t
                }
            }
            _ => controls(None, c),
        };
        if let Some(v) = from_dispatch(&code, &text, &|c| {
            dialog.and_then(|_| own(c)).or_else(|| any(c))
        }) {
            let fallback = handlers(&text, None).2;
            maps.push(json!({
                "kind": kind, "title": title, "procedure": proc_, "procedure_id": pid,
                "registered_in": via, "messages": v, "commands": [], "otherwise": fallback,
            }));
            continue;
        }
        let (msgs, cmds, fallback) = handlers(
            &text,
            dialog.map(|_| &own as &dyn Fn(u64) -> Option<String>),
        );
        let (msgs, loose) = place_commands(&msgs, cmds);
        maps.push(json!({
            "kind": kind, "title": title, "procedure": proc_, "procedure_id": pid, "registered_in": via,
            "messages": msgs, "commands": loose, "otherwise": fallback,
        }));
    }
    Ok(json!({ "registrations": regs, "procedures": maps }))
}

/// The event map as text.
pub(crate) fn text(name: &str, v: &Value) -> String {
    let s = |x: &Value| x.as_str().unwrap_or("").to_string();
    let calls = |x: &Value| -> String {
        let c: Vec<String> = x
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|c| c.as_str().map(str::to_string))
            .collect();
        if c.is_empty() {
            "(no calls)".into()
        } else {
            c.join(", ")
        }
    };
    let mut out = format!("{name}: events (from the decompiled code; line numbers are its)\n");
    let procs = v["procedures"].as_array().cloned().unwrap_or_default();
    let regs = v["registrations"].as_array().cloned().unwrap_or_default();
    if procs.is_empty() && regs.is_empty() {
        out.push_str("No window procedures, dialogs, timers, threads, hooks or enumeration callbacks registered (none of the APIs that take them is called with a function of the binary).\n");
        return out;
    }
    for p in &procs {
        let title = s(&p["title"]);
        let kind = match s(&p["kind"]).as_str() {
            "window class" => "Window".to_string(),
            "dialog" => "Dialog".to_string(),
            "subclassed window procedure" => "Subclassed window".to_string(),
            k => k.to_string(),
        };
        let head = if title.is_empty() {
            kind
        } else if title.starts_with("class ") {
            format!("Window {title}")
        } else {
            format!("{kind} {title}")
        };
        out.push_str(&format!(
            "\n{head}: {} (registered in {})\n",
            s(&p["procedure"]),
            s(&p["registered_in"])
        ));
        for m in p["messages"].as_array().into_iter().flatten() {
            out.push_str(&format!(
                "  {} (line {}): {}\n",
                s(&m["message"]),
                m["line"],
                calls(&m["calls"])
            ));
            for c in m["commands"].as_array().into_iter().flatten() {
                out.push_str(&format!(
                    "    {}{} (line {}): {}\n",
                    s(&c["id"]),
                    c["is"]
                        .as_str()
                        .map(|n| format!(" {n}"))
                        .unwrap_or_default(),
                    c["line"],
                    calls(&c["calls"])
                ));
            }
        }
        for c in p["commands"].as_array().into_iter().flatten() {
            out.push_str(&format!(
                "  command {} {} (line {}): {}\n",
                s(&c["id"]),
                s(&c["is"]),
                c["line"],
                calls(&c["calls"])
            ));
        }
        if let Some(o) = p["otherwise"].as_array().filter(|o| !o.is_empty()) {
            out.push_str(&format!(
                "  other messages: {}\n",
                calls(&Value::Array(o.clone()))
            ));
        }
    }
    let others: Vec<&Value> = regs
        .iter()
        .filter(|r| {
            !matches!(
                r["kind"].as_str(),
                Some("dialog" | "window class" | "subclassed window procedure")
            )
        })
        .collect();
    if !others.is_empty() {
        out.push_str("\nOther callbacks:\n");
        for r in others {
            out.push_str(&format!(
                "  {}{}: {} ({} in {}{})\n",
                s(&r["kind"]),
                r["title"]
                    .as_str()
                    .map(|t| format!(" ({t})"))
                    .unwrap_or_default(),
                s(&r["callback"]),
                s(&r["api"]),
                s(&r["in"]),
                r["times"]
                    .as_u64()
                    .map(|n| format!(", {n} times"))
                    .unwrap_or_default()
            ));
        }
    }
    out
}

/// A C name made of some text's letters and digits (`"About GUI test"`
/// -> `AboutGUITest`, `GuiTest` as it is).
fn ident_of(t: &str) -> String {
    let mut out = String::new();
    for w in t
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .take(4)
    {
        let mut cs = w.chars();
        if let Some(f) = cs.next() {
            out.push(f.to_ascii_uppercase());
            out.extend(cs);
        }
    }
    out
}

/// The name a callback gets from what registers it.
fn callback_name(r: &Value) -> Option<String> {
    let kind = r["kind"].as_str()?;
    let title = r["title"].as_str().unwrap_or("");
    let quoted = title.split('"').nth(1).unwrap_or("");
    let after = |p: &str| {
        title
            .strip_prefix(p)
            .map(|x| x.split([',', ' ']).next().unwrap_or("").to_string())
    };
    Some(match kind {
        "window class" => {
            let c = ident_of(title.trim_start_matches("class "));
            if c.is_empty() {
                "WndProc".into()
            } else {
                format!("{c}_WndProc")
            }
        }
        "dialog" => {
            let c = ident_of(quoted);
            let id = title.split(' ').next().unwrap_or("");
            match (
                c.is_empty(),
                id.chars().all(|x| x.is_ascii_hexdigit() || x == 'x'),
            ) {
                (false, _) => format!("{c}_DlgProc"),
                (true, true) if !id.is_empty() => {
                    format!("Dialog{}_DlgProc", id.trim_start_matches("0x"))
                }
                _ => "DlgProc".into(),
            }
        }
        "subclassed window procedure" => "Subclass_WndProc".into(),
        "timer" => match after("timer ") {
            Some(id) if id.chars().all(|c| c.is_ascii_alphanumeric()) && !id.is_empty() => {
                format!("TimerProc_{id}")
            }
            _ => "TimerProc".into(),
        },
        "thread" => "ThreadProc".into(),
        "hook" => match after("hook ") {
            Some(h) if h.starts_with("WH_") => format!("HookProc_{}", &h[3..]),
            _ => "HookProc".into(),
        },
        "EnumWindows callback" => "EnumWindowsProc".into(),
        "EnumChildWindows callback" => "EnumChildProc".into(),
        "EnumThreadWindows callback" => "EnumThreadWndProc".into(),
        "timer-queue timer" => "TimerQueueProc".into(),
        "APC" => "ApcProc".into(),
        "event hook" => "WinEventProc".into(),
        "wait callback" => "WaitOrTimerProc".into(),
        "fiber" => "FiberProc".into(),
        _ => return None,
    })
}

/// The callbacks of an event map that have no name yet (`sub_...`) named
/// for what registers them (`GuiTest_WndProc`, `AboutGuiTest_DlgProc`,
/// `TimerProc_7`, `ThreadProc`): (address, old name, new name), done.
pub(crate) fn name_callbacks(
    conn: &Connection,
    binary_id: i64,
    v: &Value,
) -> Result<Vec<(u64, String, String)>, String> {
    let mut taken: std::collections::HashSet<String> = {
        let mut st = conn
            .prepare(&format!(
                "SELECT COALESCE({}, f.name, f.matched_name, '') FROM functions f WHERE f.binary_id = ?1",
                super::notes::user_name_sql("f")
            ))
            .map_err(|e| e.to_string())?;
        st.query_map([binary_id], |r| r.get::<_, String>(0))
            .map_err(|e| e.to_string())?
            .flatten()
            .collect()
    };
    let mut done = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for r in v["registrations"].as_array().into_iter().flatten() {
        let Some(old) = r["callback"].as_str() else {
            continue;
        };
        if !old.starts_with("sub_") || !seen.insert(old.to_string()) {
            continue;
        }
        let Some(base) = callback_name(r) else {
            continue;
        };
        let mut name = base.clone();
        let mut k = 2;
        while taken.contains(&name) {
            name = format!("{base}_{k}");
            k += 1;
        }
        let Some(a) = r["callback_address"]
            .as_str()
            .and_then(|a| u64::from_str_radix(a, 16).ok())
        else {
            continue;
        };
        super::notes::set_name(conn, binary_id, a, &name)?;
        taken.insert(name.clone());
        done.push((a, old.to_string(), name));
    }
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_only_under_wm_command() {
        // MSACCESS's frame procedure: `wParam == 2` under WM_SIZE (the
        // decompiler's comment says IDCANCEL) is no command; 1003 under
        // WM_COMMAND is.
        let code = "LRESULT f(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lparam)
{
    if (msg == WM_SIZE) {
        if (wParam == 2 /* IDCANCEL */) {
            Maximized();
        }
        return 0;
    }
    if (msg == WM_COMMAND) {
        if (wparam_2 == 1003 /* menu \"&Help > &About...\" */) {
            About();
        }
        return 0;
    }
    return DefWindowProcA(hwnd, msg, wParam, lparam);
}
";
        let (msgs, cmds, _) = handlers(code, None);
        let (placed, loose) = place_commands(&msgs, cmds);
        assert!(loose.is_empty(), "{loose:?}");
        assert_eq!(placed[0]["message"], "WM_SIZE");
        assert_eq!(placed[0]["commands"].as_array().unwrap().len(), 0);
        assert_eq!(placed[1]["message"], "WM_COMMAND");
        assert_eq!(placed[1]["commands"][0]["id"], "1003");
    }

    #[test]
    fn message_tests_among_other_conditions() {
        // Access 97's subclassed procedures: the message test second.
        let code = "LRESULT f(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam)
{
    if (*(int32_t*)0x30295250 == 0 || msg != WM_LBUTTONDOWN) {
        result = CallWindowProcA(old, hwnd, msg, wparam, lparam);
    } else {
        eax_2 = SendMessageA(hwnd, 0x130d, 0, p);
    }
    if (msg == WM_SIZE || msg == WM_MOVE) {
        Relayout(hwnd);
    }
    if (ready != 0 && wparam_2 == 1003 /* menu \"&Help > &About...\" */) {
        About();
    }
    switch (msg) {
    case WM_PAINT:
        Paint();
        break;
    }
    if (msg == WM_USER + 21) {
        Mine();
    }
    return result;
}
";
        let (msgs, cmds, fallback) = handlers(code, None);
        let got: Vec<(String, Vec<String>)> = msgs
            .iter()
            .map(|h| (h.what.clone(), h.calls.clone()))
            .collect();
        assert_eq!(
            got,
            vec![
                (
                    "WM_LBUTTONDOWN".to_string(),
                    vec!["SendMessageA".to_string()]
                ),
                ("WM_SIZE".to_string(), vec!["Relayout".to_string()]),
                ("WM_MOVE".to_string(), vec!["Relayout".to_string()]),
                ("WM_PAINT".to_string(), vec!["Paint".to_string()]),
                ("WM_USER + 21".to_string(), vec!["Mine".to_string()]),
            ]
        );
        assert_eq!(cmds.len(), 1);
        assert_eq!(cmds[0].what, "1003");
        assert_eq!(cmds[0].note.as_deref(), Some("menu \"&Help > &About...\""));
        assert_eq!(cmds[0].calls, vec!["About".to_string()]);
        assert_eq!(fallback, vec!["CallWindowProcA".to_string()]);
    }
}
