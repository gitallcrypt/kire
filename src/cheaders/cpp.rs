//! A C preprocessor, for reading header files: `#include` (with `-I`
//! directories), `#define` and `#undef` (object- and function-like macros,
//! `#`, `##`, `__VA_ARGS__`), `#if`/`#ifdef`/`#elif`/`#else`/`#endif` with
//! expressions, `#pragma once`, `#error`. What it read, and every problem,
//! is kept: a project records exactly how its headers were parsed.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::rc::Rc;

/// How to preprocess.
#[derive(Clone, Debug, Default)]
pub struct Options {
    /// Predefined macros: `NAME`, `NAME=VALUE` (the target's, then the
    /// user's `-D`).
    pub defines: Vec<String>,
    /// `-U NAME`.
    pub undefines: Vec<String>,
    /// `-I` directories, searched in order.
    pub include_dirs: Vec<PathBuf>,
}

/// A file read.
#[derive(Clone, Debug)]
pub struct FileRead {
    pub path: PathBuf,
    pub sha256: String,
    pub lines: u32,
}

/// A problem, where it is (file index in `files`, line).
#[derive(Clone, Debug)]
pub struct Problem {
    pub file: Option<u32>,
    pub line: u32,
    pub message: String,
}

/// A macro defined: name, its definition as written, where.
#[derive(Clone, Debug)]
pub struct MacroDef {
    pub name: String,
    pub text: String,
    pub file: u32,
    pub line: u32,
}

/// What preprocessing gave.
#[derive(Debug, Default)]
pub struct Output {
    /// The text, one line per source line with code (as `gcc -E -P` but
    /// with `#pragma pack` kept).
    pub text: String,
    /// For each line of `text`: the file (index in `files`) and line.
    pub origins: Vec<(u32, u32)>,
    pub files: Vec<FileRead>,
    pub problems: Vec<Problem>,
    /// The macros defined at the end (by the headers, not predefined).
    pub macros: Vec<MacroDef>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Ident,
    Number,
    Str,
    Char,
    Punct,
    Other,
}

#[derive(Clone, Debug)]
struct Tok {
    kind: Kind,
    text: Rc<str>,
    /// Whitespace before it.
    space: bool,
    file: u32,
    line: u32,
    /// Macros not to expand again in it (being expanded when it was made).
    hide: Rc<Vec<Rc<str>>>,
}

impl Tok {
    fn is(&self, s: &str) -> bool {
        &*self.text == s
    }
}

#[derive(Clone, Debug)]
struct Macro {
    /// Function-like: the parameters (`__VA_ARGS__` last if variadic).
    params: Option<Vec<Rc<str>>>,
    variadic: bool,
    body: Vec<Tok>,
}

/// A line of a file: its tokens (after comments and line splices), and
/// the line it starts on.
struct Line {
    toks: Vec<Tok>,
    line: u32,
}

const PUNCTS: [&str; 22] = [
    "...", "<<=", ">>=", "->", "++", "--", "<<", ">>", "<=", ">=", "==", "!=", "&&", "||", "*=",
    "/=", "%=", "+=", "-=", "&=", "^=", "|=",
];

/// The lines of a file as tokens.
fn lex(text: &str, file: u32) -> Vec<Line> {
    let b = text.as_bytes();
    let mut lines = Vec::new();
    let mut cur: Vec<Tok> = Vec::new();
    let mut line = 1u32;
    let mut start = 1u32;
    let mut space = false;
    let mut i = 0;
    let none: Rc<Vec<Rc<str>>> = Rc::new(Vec::new());
    let push = |cur: &mut Vec<Tok>, kind, s: &str, space: &mut bool, line| {
        cur.push(Tok {
            kind,
            text: s.into(),
            space: *space,
            file,
            line,
            hide: none.clone(),
        });
        *space = false;
    };
    while i < b.len() {
        let c = b[i];
        // A line spliced with the next.
        if c == b'\\'
            && (b.get(i + 1) == Some(&b'\n')
                || (b.get(i + 1) == Some(&b'\r') && b.get(i + 2) == Some(&b'\n')))
        {
            i += if b[i + 1] == b'\r' { 3 } else { 2 };
            line += 1;
            continue;
        }
        if c == b'\n' {
            lines.push(Line {
                toks: std::mem::take(&mut cur),
                line: start,
            });
            line += 1;
            start = line;
            space = false;
            i += 1;
            continue;
        }
        if c == b' ' || c == b'\t' || c == b'\r' || c == 0x0c || c == 0x0b {
            space = true;
            i += 1;
            continue;
        }
        if c == b'/' && b.get(i + 1) == Some(&b'/') {
            while i < b.len() && b[i] != b'\n' {
                // (A comment continued with a backslash.)
                if b[i] == b'\\' && b.get(i + 1) == Some(&b'\n') {
                    i += 1;
                    line += 1;
                }
                i += 1;
            }
            space = true;
            continue;
        }
        if c == b'/' && b.get(i + 1) == Some(&b'*') {
            i += 2;
            while i < b.len() && !(b[i] == b'*' && b.get(i + 1) == Some(&b'/')) {
                if b[i] == b'\n' {
                    line += 1;
                }
                i += 1;
            }
            i = (i + 2).min(b.len());
            space = true;
            continue;
        }
        let s = i;
        if c.is_ascii_alphabetic() || c == b'_' || c >= 0x80 || c == b'$' {
            while i < b.len()
                && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] >= 0x80 || b[i] == b'$')
            {
                i += 1;
            }
            // A string or character with a prefix (`L"x"`, `u8"x"`).
            if i < b.len()
                && (b[i] == b'"' || b[i] == b'\'')
                && matches!(&text[s..i], "L" | "u" | "U" | "u8")
            {
                let q = b[i];
                i = quoted(b, i, q);
                push(
                    &mut cur,
                    if q == b'"' { Kind::Str } else { Kind::Char },
                    &text[s..i],
                    &mut space,
                    line,
                );
                continue;
            }
            push(&mut cur, Kind::Ident, &text[s..i], &mut space, line);
            continue;
        }
        if c.is_ascii_digit() || (c == b'.' && b.get(i + 1).is_some_and(u8::is_ascii_digit)) {
            // A preprocessing number: digits, letters, `.`, exponents' signs.
            while i < b.len() {
                let x = b[i];
                let sign =
                    (x == b'+' || x == b'-') && matches!(b[i - 1], b'e' | b'E' | b'p' | b'P');
                if x.is_ascii_alphanumeric() || x == b'.' || x == b'_' || x == b'\'' || sign {
                    i += 1;
                } else {
                    break;
                }
            }
            push(&mut cur, Kind::Number, &text[s..i], &mut space, line);
            continue;
        }
        if c == b'"' || c == b'\'' {
            i = quoted(b, i, c);
            push(
                &mut cur,
                if c == b'"' { Kind::Str } else { Kind::Char },
                &text[s..i],
                &mut space,
                line,
            );
            continue;
        }
        if c == b'#' && b.get(i + 1) == Some(&b'#') {
            i += 2;
            push(&mut cur, Kind::Punct, "##", &mut space, line);
            continue;
        }
        if let Some(p) = PUNCTS.iter().find(|p| text[i..].starts_with(*p)) {
            i += p.len();
            push(&mut cur, Kind::Punct, p, &mut space, line);
            continue;
        }
        // One character (UTF-8: the whole of it).
        let ch = text[i..].chars().next().unwrap_or('?');
        i += ch.len_utf8();
        let kind = if ch.is_ascii_punctuation() {
            Kind::Punct
        } else {
            Kind::Other
        };
        push(&mut cur, kind, &text[s..i], &mut space, line);
    }
    if !cur.is_empty() {
        lines.push(Line {
            toks: cur,
            line: start,
        });
    }
    lines
}

/// The end of a string or character starting at `i` (quote `q`).
fn quoted(b: &[u8], mut i: usize, q: u8) -> usize {
    i += 1;
    while i < b.len() && b[i] != q && b[i] != b'\n' {
        if b[i] == b'\\' {
            i += 1;
        }
        i += 1;
    }
    (i + 1).min(b.len())
}

/// Stop reading the header (`#error`).
struct Stop;

/// A conditional's state: is this part kept, was one kept, is the
/// enclosing part kept.
struct Cond {
    on: bool,
    done: bool,
    outer: bool,
}

pub struct Preprocessor {
    opts: Options,
    macros: HashMap<Rc<str>, Macro>,
    /// Where each macro was defined (for `macros`): file, line, text.
    defined_at: HashMap<Rc<str>, (u32, u32, String)>,
    once: HashSet<PathBuf>,
    /// Files by path: index in `out.files`.
    known: HashMap<PathBuf, u32>,
    out: Output,
    /// Output line in progress: its text, origin.
    pending: Option<(String, (u32, u32))>,
    depth: u32,
    counter: u64,
    /// The include directories, the header's own first.
    dirs: Vec<PathBuf>,
}

/// Most output kept (bytes), and files read.
const MAX_TEXT: usize = 256 << 20;
const MAX_FILES: usize = 50_000;

impl Preprocessor {
    pub fn new(opts: Options) -> Preprocessor {
        let mut p = Preprocessor {
            dirs: opts.include_dirs.clone(),
            opts,
            macros: HashMap::new(),
            defined_at: HashMap::new(),
            once: HashSet::new(),
            known: HashMap::new(),
            out: Output::default(),
            pending: None,
            depth: 0,
            counter: 0,
        };
        for d in p.opts.defines.clone() {
            let (name, value) = match d.split_once('=') {
                Some((n, v)) => (n.to_string(), v.to_string()),
                None => (d.clone(), "1".to_string()),
            };
            // `NAME(x)=...`: a function-like one.
            let text = format!("{name} {value}");
            p.define_text(&text, u32::MAX, 0);
        }
        for u in p.opts.undefines.clone() {
            p.macros.remove(u.as_str());
        }
        // (Predefined: not listed as the headers'.)
        p.defined_at.clear();
        p
    }

    /// Read a header (a top-level one: an `#error` stops it alone).
    pub fn header(&mut self, path: &Path) {
        let found = self.dirs.iter().position(|d| path.starts_with(d));
        let _ = self.file(path, found);
        self.flush();
    }

    /// What was read.
    pub fn finish(mut self) -> Output {
        self.flush();
        let mut macros: Vec<MacroDef> = self
            .defined_at
            .iter()
            .filter(|(n, _)| self.macros.contains_key(*n))
            .map(|(n, (f, l, t))| MacroDef {
                name: n.to_string(),
                text: t.clone(),
                file: *f,
                line: *l,
            })
            .collect();
        macros.sort_by_key(|m| (m.file, m.line));
        self.out.macros = macros;
        self.out
    }

    fn problem(&mut self, file: u32, line: u32, message: String) {
        if self.out.problems.len() < 10_000 {
            self.out.problems.push(Problem {
                file: (file != u32::MAX).then_some(file),
                line,
                message,
            });
        }
    }

    /// Read a file found in include directory `dir` (its index), or not
    /// in one.
    fn file(&mut self, path: &Path, dir: Option<usize>) -> Result<(), Stop> {
        let path = crate::util::canonical(path);
        if self.once.contains(&path) {
            return Ok(());
        }
        if self.depth > 200 || self.out.files.len() >= MAX_FILES || self.out.text.len() > MAX_TEXT {
            return Ok(());
        }
        let data = match std::fs::read(&path) {
            Ok(d) => d,
            Err(e) => {
                self.problem(u32::MAX, 0, format!("{}: {e}", path.display()));
                return Ok(());
            }
        };
        let id = match self.known.get(&path) {
            Some(&i) => i,
            None => {
                let i = self.out.files.len() as u32;
                self.out.files.push(FileRead {
                    path: path.clone(),
                    sha256: crate::db::extract::sha256_hex(&data),
                    lines: data.iter().filter(|&&c| c == b'\n').count() as u32,
                });
                self.known.insert(path.clone(), i);
                i
            }
        };
        let text = String::from_utf8_lossy(&data);
        let lines = lex(&text, id);
        self.depth += 1;
        let r = self.lines(&lines, &path, dir, id);
        self.depth -= 1;
        r
    }

    fn lines(
        &mut self,
        lines: &[Line],
        path: &Path,
        dir: Option<usize>,
        id: u32,
    ) -> Result<(), Stop> {
        let mut conds: Vec<Cond> = Vec::new();
        let mut text: Vec<Tok> = Vec::new();
        let on = |conds: &Vec<Cond>| conds.last().is_none_or(|c| c.on);
        for l in lines {
            let toks = &l.toks;
            if toks.first().is_some_and(|t| t.is("#")) {
                let name = toks.get(1).map(|t| t.text.to_string()).unwrap_or_default();
                let rest = toks.get(2..).unwrap_or(&[]);
                match name.as_str() {
                    "if" | "ifdef" | "ifndef" => {
                        let outer = on(&conds);
                        let v = outer
                            && match name.as_str() {
                                "ifdef" => rest
                                    .first()
                                    .is_some_and(|t| self.macros.contains_key(&*t.text)),
                                "ifndef" => rest
                                    .first()
                                    .is_some_and(|t| !self.macros.contains_key(&*t.text)),
                                _ => {
                                    self.emit_text(&mut text);
                                    self.condition(rest, path, dir, id, l.line)
                                }
                            };
                        conds.push(Cond {
                            on: v,
                            done: v,
                            outer,
                        });
                    }
                    "elif" | "elifdef" | "elifndef" => {
                        let Some(c) = conds.last() else {
                            self.problem(id, l.line, format!("#{name} without #if"));
                            continue;
                        };
                        let (outer, done) = (c.outer, c.done);
                        let v = outer
                            && !done
                            && match name.as_str() {
                                "elifdef" => rest
                                    .first()
                                    .is_some_and(|t| self.macros.contains_key(&*t.text)),
                                "elifndef" => rest
                                    .first()
                                    .is_some_and(|t| !self.macros.contains_key(&*t.text)),
                                _ => {
                                    self.emit_text(&mut text);
                                    self.condition(rest, path, dir, id, l.line)
                                }
                            };
                        let c = conds.last_mut().expect("there");
                        c.on = v;
                        c.done |= v;
                    }
                    "else" => match conds.last_mut() {
                        Some(c) => {
                            c.on = c.outer && !c.done;
                            c.done = true;
                        }
                        None => self.problem(id, l.line, "#else without #if".into()),
                    },
                    "endif" => {
                        if conds.pop().is_none() {
                            self.problem(id, l.line, "#endif without #if".into());
                        }
                    }
                    _ if !on(&conds) => {}
                    "define" => {
                        self.emit_text(&mut text);
                        self.define(rest, id, l.line);
                    }
                    "undef" => {
                        self.emit_text(&mut text);
                        if let Some(t) = rest.first() {
                            self.macros.remove(&*t.text);
                            self.defined_at.remove(&*t.text);
                        }
                    }
                    "include" | "include_next" | "import" => {
                        self.emit_text(&mut text);
                        let next = name == "include_next";
                        self.include(rest, path, dir, next, id, l.line)?;
                    }
                    "pragma" => {
                        self.emit_text(&mut text);
                        match rest.first().map(|t| t.text.to_string()).as_deref() {
                            Some("once") => {
                                self.once.insert(path.to_path_buf());
                            }
                            Some("pack") => {
                                let s: String = rest.iter().map(|t| t.text.to_string()).collect();
                                self.flush();
                                self.line(&format!("#pragma {s}"), (id, l.line));
                                self.flush();
                            }
                            _ => {}
                        }
                    }
                    "error" => {
                        self.emit_text(&mut text);
                        let msg = join(rest);
                        self.problem(id, l.line, format!("#error {msg}"));
                        return Err(Stop);
                    }
                    "warning" | "line" | "ident" | "sccs" | "assert" | "unassert" | "" => {}
                    other => {
                        // (`# 12 "file"` line markers, and others.)
                        if !other.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                            self.problem(id, l.line, format!("#{other} left out"));
                        }
                    }
                }
                continue;
            }
            if on(&conds) {
                text.extend(toks.iter().cloned());
            }
        }
        self.emit_text(&mut text);
        if !conds.is_empty() {
            self.problem(
                id,
                lines.last().map_or(0, |l| l.line),
                "#if without #endif".into(),
            );
        }
        Ok(())
    }

    fn define(&mut self, toks: &[Tok], file: u32, line: u32) {
        let Some(name) = toks.first().filter(|t| t.kind == Kind::Ident) else {
            self.problem(file, line, "#define without a name".into());
            return;
        };
        let mut i = 1;
        let mut params = None;
        let mut variadic = false;
        // `NAME(` right after the name: function-like.
        if toks.get(1).is_some_and(|t| t.is("(") && !t.space) {
            let mut ps: Vec<Rc<str>> = Vec::new();
            i = 2;
            while let Some(t) = toks.get(i) {
                i += 1;
                match &*t.text {
                    ")" => break,
                    "," => {}
                    "..." => {
                        variadic = true;
                        ps.push("__VA_ARGS__".into());
                    }
                    _ if t.kind == Kind::Ident => {
                        // `args...` (GNU): named variadic.
                        if toks.get(i).is_some_and(|x| x.is("...")) {
                            variadic = true;
                            i += 1;
                        }
                        ps.push(t.text.clone());
                    }
                    _ => {
                        self.problem(
                            file,
                            line,
                            format!("bad parameter in #define {}", name.text),
                        );
                        return;
                    }
                }
            }
            params = Some(ps);
        }
        let mut body: Vec<Tok> = toks.get(i..).unwrap_or(&[]).to_vec();
        if let Some(b) = body.first_mut() {
            b.space = false;
        }
        let text = join(toks);
        self.defined_at
            .insert(name.text.clone(), (file, line, format!("#define {text}")));
        self.macros.insert(
            name.text.clone(),
            Macro {
                params,
                variadic,
                body,
            },
        );
    }

    /// A definition from text (`NAME VALUE`, `NAME(x) VALUE`).
    fn define_text(&mut self, text: &str, file: u32, line: u32) {
        let lines = lex(text, file);
        if let Some(l) = lines.first() {
            let toks = l.toks.clone();
            self.define(&toks, file, line);
        }
    }

    fn include(
        &mut self,
        toks: &[Tok],
        path: &Path,
        dir: Option<usize>,
        next: bool,
        file: u32,
        line: u32,
    ) -> Result<(), Stop> {
        // `#include MACRO`: expanded first.
        let toks: Vec<Tok> = if toks.first().is_some_and(|t| t.kind == Kind::Ident) {
            self.expand(toks.to_vec())
        } else {
            toks.to_vec()
        };
        let Some((name, quote)) = include_name(&toks) else {
            self.problem(
                file,
                line,
                format!("#include {} not understood", join(&toks)),
            );
            return Ok(());
        };
        match self.find(&name, quote, path, dir, next) {
            Some((p, d)) => self.file(&p, d),
            None => {
                self.problem(
                    file,
                    line,
                    format!(
                        "{} not found",
                        if quote {
                            format!("\"{name}\"")
                        } else {
                            format!("<{name}>")
                        }
                    ),
                );
                Ok(())
            }
        }
    }

    /// Where an included file is: its path and the include directory it is
    /// in. `quote`: `"name"` (first beside the including file); `next`:
    /// `#include_next` (in the directories after the current one's).
    fn find(
        &self,
        name: &str,
        quote: bool,
        from: &Path,
        dir: Option<usize>,
        next: bool,
    ) -> Option<(PathBuf, Option<usize>)> {
        let n = Path::new(name);
        if n.is_absolute() {
            return n.is_file().then(|| (n.to_path_buf(), None));
        }
        if quote
            && !next
            && let Some(parent) = from.parent()
        {
            let p = parent.join(n);
            if p.is_file() {
                return Some((p, dir));
            }
        }
        let first = if next { dir.map_or(0, |d| d + 1) } else { 0 };
        for (k, d) in self.dirs.iter().enumerate().skip(first) {
            let p = d.join(n);
            if p.is_file() {
                return Some((p, Some(k)));
            }
        }
        // Case doesn't matter on Windows: Windows SDK headers include
        // `Windows.h` and `windows.h` both.
        for (k, d) in self.dirs.iter().enumerate().skip(first) {
            if let Some(p) = find_nocase(d, n) {
                return Some((p, Some(k)));
            }
        }
        None
    }

    /// `#if`: the condition, evaluated.
    fn condition(
        &mut self,
        toks: &[Tok],
        path: &Path,
        dir: Option<usize>,
        file: u32,
        line: u32,
    ) -> bool {
        // `defined X`, `__has_include(...)` first: not expanded.
        let mut pre: Vec<Tok> = Vec::new();
        let mut i = 0;
        let one = |t: &Tok, v: bool| Tok {
            kind: Kind::Number,
            text: if v { "1".into() } else { "0".into() },
            ..t.clone()
        };
        while i < toks.len() {
            let t = &toks[i];
            if t.is("defined") {
                let (name, skip) = if toks.get(i + 1).is_some_and(|x| x.is("(")) {
                    (toks.get(i + 2).map(|x| x.text.clone()), 4)
                } else {
                    (toks.get(i + 1).map(|x| x.text.clone()), 2)
                };
                let v = name.is_some_and(|n| self.macros.contains_key(&*n) || is_builtin(&n));
                pre.push(one(t, v));
                i += skip;
                continue;
            }
            if (t.is("__has_include") || t.is("__has_include_next"))
                && toks.get(i + 1).is_some_and(|x| x.is("("))
            {
                let end = (i + 2..toks.len())
                    .find(|&j| toks[j].is(")"))
                    .unwrap_or(toks.len());
                let inner = &toks[i + 2..end.min(toks.len())];
                let inner = if inner.first().is_some_and(|x| x.kind == Kind::Ident) {
                    self.expand(inner.to_vec())
                } else {
                    inner.to_vec()
                };
                let v = include_name(&inner)
                    .and_then(|(n, q)| self.find(&n, q, path, dir, t.is("__has_include_next")))
                    .is_some();
                pre.push(one(t, v));
                i = end + 1;
                continue;
            }
            pre.push(t.clone());
            i += 1;
        }
        let toks = self.expand(pre);
        let mut e = Eval { toks: &toks, i: 0 };
        match e.ternary() {
            Some(v) if e.i >= toks.len() => v.v != 0,
            _ => {
                self.problem(
                    file,
                    line,
                    format!("#if {} not understood (taken as false)", join(&toks)),
                );
                false
            }
        }
    }

    /// Code lines: their macros expanded, into the output.
    fn emit_text(&mut self, text: &mut Vec<Tok>) {
        if text.is_empty() {
            return;
        }
        let toks = self.expand(std::mem::take(text));
        let mut last: Option<(u32, u32)> = None;
        for t in toks {
            // `_Pragma("pack(1)")`: as `#pragma`.
            let at = (t.file, t.line);
            if last != Some(at) {
                // A new line where the source has one.
                if self.pending.as_ref().is_some_and(|p| p.1 != at) {
                    self.flush();
                }
                last = Some(at);
            }
            let p = self.pending.get_or_insert_with(|| (String::new(), at));
            if !p.0.is_empty() && (t.space || needs_space(&p.0, &t.text)) {
                p.0.push(' ');
            }
            p.0.push_str(&t.text);
        }
    }

    fn line(&mut self, s: &str, at: (u32, u32)) {
        self.out.text.push_str(s);
        self.out.text.push('\n');
        self.out.origins.push(at);
    }

    fn flush(&mut self) {
        if let Some((s, at)) = self.pending.take() {
            self.line(&s, at);
        }
    }

    /// Expand the macros in `toks`.
    fn expand(&mut self, toks: Vec<Tok>) -> Vec<Tok> {
        let mut q: VecDeque<Tok> = toks.into();
        let mut out: Vec<Tok> = Vec::new();
        let mut steps = 0u32;
        while let Some(t) = q.pop_front() {
            steps += 1;
            if t.kind != Kind::Ident || steps > 2_000_000 {
                out.push(t);
                continue;
            }
            if let Some(v) = self.builtin(&t, &mut q) {
                out.push(v);
                continue;
            }
            if t.is("_Pragma") || t.is("__pragma") {
                // (`_Pragma("...")`: left out.)
                if q.front().is_some_and(|x| x.is("(")) {
                    let mut depth = 0;
                    while let Some(x) = q.pop_front() {
                        if x.is("(") {
                            depth += 1;
                        } else if x.is(")") {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                    }
                }
                continue;
            }
            let Some(m) = self.macros.get(&*t.text) else {
                out.push(t);
                continue;
            };
            if t.hide.contains(&t.text) {
                out.push(t);
                continue;
            }
            let m = m.clone();
            let mut hide: Vec<Rc<str>> = (*t.hide).clone();
            hide.push(t.text.clone());
            let hide = Rc::new(hide);
            let body = match &m.params {
                None => self.substitute(&m, &[], &t, &hide),
                Some(params) => {
                    if !q.front().is_some_and(|x| x.is("(")) {
                        out.push(t);
                        continue;
                    }
                    let Some(args) = collect_args(&mut q) else {
                        out.push(t);
                        continue;
                    };
                    let args = fit_args(args, params.len(), m.variadic);
                    self.substitute(&m, &args, &t, &hide)
                }
            };
            for (k, x) in body.into_iter().enumerate().rev() {
                let mut x = x;
                if k == 0 {
                    x.space = t.space;
                }
                q.push_front(x);
            }
        }
        out
    }

    /// `__LINE__`, `__FILE__`, `__COUNTER__`, `__has_attribute(x)` ... .
    fn builtin(&mut self, t: &Tok, q: &mut VecDeque<Tok>) -> Option<Tok> {
        let num = |s: String| Tok {
            kind: Kind::Number,
            text: s.into(),
            ..t.clone()
        };
        match &*t.text {
            "__LINE__" => Some(num(t.line.to_string())),
            "__COUNTER__" => {
                self.counter += 1;
                Some(num((self.counter - 1).to_string()))
            }
            "__FILE__" => {
                let f = self
                    .out
                    .files
                    .get(t.file as usize)
                    .map(|f| f.path.display().to_string())
                    .unwrap_or_default();
                Some(Tok {
                    kind: Kind::Str,
                    text: format!("{f:?}").into(),
                    ..t.clone()
                })
            }
            "__has_attribute"
            | "__has_cpp_attribute"
            | "__has_c_attribute"
            | "__has_builtin"
            | "__has_feature"
            | "__has_extension"
            | "__has_declspec_attribute"
            | "__has_warning"
                if q.front().is_some_and(|x| x.is("(")) =>
            {
                let mut depth = 0;
                while let Some(x) = q.pop_front() {
                    if x.is("(") {
                        depth += 1;
                    } else if x.is(")") {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                }
                Some(num("0".into()))
            }
            _ => None,
        }
    }

    /// A macro's body with the arguments put in.
    fn substitute(
        &mut self,
        m: &Macro,
        args: &[Vec<Tok>],
        at: &Tok,
        hide: &Rc<Vec<Rc<str>>>,
    ) -> Vec<Tok> {
        let params: &[Rc<str>] = m.params.as_deref().unwrap_or(&[]);
        let index = |t: &Tok| -> Option<usize> {
            if t.kind != Kind::Ident {
                return None;
            }
            params.iter().position(|p| *p == t.text)
        };
        let body = &m.body;
        let mut out: Vec<Tok> = Vec::new();
        // Whether the token just put out came from `##` (glued).
        let mut i = 0;
        let mut expanded: HashMap<usize, Vec<Tok>> = HashMap::new();
        while i < body.len() {
            let t = &body[i];
            // `#param`: the argument as a string.
            if t.is("#")
                && m.params.is_some()
                && let Some(k) = body.get(i + 1).and_then(index)
            {
                out.push(Tok {
                    kind: Kind::Str,
                    text: stringify(args.get(k).map(Vec::as_slice).unwrap_or(&[])).into(),
                    space: t.space,
                    ..at.clone()
                });
                i += 2;
                continue;
            }
            // `__VA_OPT__(x)`: x if there are variadic arguments.
            if t.is("__VA_OPT__") && m.variadic && body.get(i + 1).is_some_and(|x| x.is("(")) {
                let mut depth = 0;
                let mut j = i + 1;
                let start = j + 1;
                while j < body.len() {
                    if body[j].is("(") {
                        depth += 1;
                    } else if body[j].is(")") {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    j += 1;
                }
                let any = args.last().is_some_and(|a| !a.is_empty());
                if any {
                    let inner: Vec<Tok> = body[start..j.min(body.len())].to_vec();
                    let sub = Macro {
                        params: m.params.clone(),
                        variadic: m.variadic,
                        body: inner,
                    };
                    out.extend(self.substitute(&sub, args, at, hide));
                }
                i = j + 1;
                continue;
            }
            let glued_before = out.last().is_some() && i > 0 && body[i - 1].is("##");
            if t.is("##") {
                // `a ## b`: glued (b as written, not expanded).
                i += 1;
                let Some(next) = body.get(i) else { break };
                let right: Vec<Tok> = match index(next) {
                    Some(k) => args.get(k).cloned().unwrap_or_default(),
                    None => vec![next.clone()],
                };
                // `, ## __VA_ARGS__` with none: the comma goes.
                if right.is_empty() {
                    if next.is("__VA_ARGS__") && out.last().is_some_and(|x| x.is(",")) {
                        out.pop();
                    }
                    i += 1;
                    continue;
                }
                match out.pop() {
                    Some(left) => {
                        let text = format!("{}{}", left.text, right[0].text);
                        let mut toks = lex(&text, at.file)
                            .into_iter()
                            .flat_map(|l| l.toks)
                            .collect::<Vec<_>>();
                        for x in toks.iter_mut() {
                            x.space = false;
                        }
                        if let Some(f) = toks.first_mut() {
                            f.space = left.space;
                        }
                        for x in toks {
                            out.push(Tok {
                                line: at.line,
                                file: at.file,
                                hide: hide.clone(),
                                ..x
                            });
                        }
                    }
                    None => out.push(right[0].clone()),
                }
                for x in &right[1..] {
                    out.push(Tok {
                        line: at.line,
                        file: at.file,
                        hide: hide.clone(),
                        ..x.clone()
                    });
                }
                i += 1;
                continue;
            }
            match index(t) {
                Some(k) => {
                    // Before `##`: as written; otherwise expanded.
                    let raw = body.get(i + 1).is_some_and(|x| x.is("##")) || glued_before;
                    let arg = args.get(k).cloned().unwrap_or_default();
                    let toks = if raw {
                        arg
                    } else {
                        match expanded.get(&k) {
                            Some(e) => e.clone(),
                            None => {
                                let e = self.expand(arg);
                                expanded.insert(k, e.clone());
                                e
                            }
                        }
                    };
                    for (j, x) in toks.into_iter().enumerate() {
                        let mut hs: Vec<Rc<str>> = (*x.hide).clone();
                        for h in hide.iter() {
                            if !hs.contains(h) {
                                hs.push(h.clone());
                            }
                        }
                        out.push(Tok {
                            space: if j == 0 { t.space } else { x.space },
                            line: at.line,
                            file: at.file,
                            hide: Rc::new(hs),
                            ..x
                        });
                    }
                }
                None => out.push(Tok {
                    line: at.line,
                    file: at.file,
                    hide: hide.clone(),
                    ..t.clone()
                }),
            }
            i += 1;
        }
        out
    }
}

fn is_builtin(n: &str) -> bool {
    matches!(
        n,
        "__has_include"
            | "__has_include_next"
            | "__has_attribute"
            | "__has_builtin"
            | "__has_feature"
            | "__has_extension"
            | "__has_cpp_attribute"
            | "__has_c_attribute"
            | "__LINE__"
            | "__FILE__"
            | "__COUNTER__"
    )
}

/// A file in `dir` named `name` whatever the case of its letters.
fn find_nocase(dir: &Path, name: &Path) -> Option<PathBuf> {
    let mut cur = dir.to_path_buf();
    for part in name.components() {
        let part = part.as_os_str().to_string_lossy().to_lowercase();
        let entry = std::fs::read_dir(&cur)
            .ok()?
            .flatten()
            .find(|e| e.file_name().to_string_lossy().to_lowercase() == part)?;
        cur = entry.path();
    }
    cur.is_file().then_some(cur)
}

/// `"name"` or `<name>` from an `#include`'s tokens: the name, quoted.
fn include_name(toks: &[Tok]) -> Option<(String, bool)> {
    let first = toks.first()?;
    if first.kind == Kind::Str {
        return Some((first.text.trim_matches('"').to_string(), true));
    }
    if first.is("<") {
        let mut s = String::new();
        for t in &toks[1..] {
            if t.is(">") {
                return Some((s, false));
            }
            if t.space && !s.is_empty() {
                s.push(' ');
            }
            s.push_str(&t.text);
        }
    }
    None
}

/// The arguments of a call: `(` is next in `q`. None if it doesn't end.
fn collect_args(q: &mut VecDeque<Tok>) -> Option<Vec<Vec<Tok>>> {
    // Find the end first (no change if there is none).
    let mut depth = 0;
    let mut end = None;
    for (k, t) in q.iter().enumerate() {
        if t.is("(") {
            depth += 1;
        } else if t.is(")") {
            depth -= 1;
            if depth == 0 {
                end = Some(k);
                break;
            }
        }
    }
    let end = end?;
    let toks: Vec<Tok> = q.drain(..=end).collect();
    let mut args: Vec<Vec<Tok>> = Vec::new();
    // (Only parentheses nest an argument's commas: `f(a, (b, c))` has two
    // arguments. The brackets are balanced: `end` was found that way.)
    let mut depth = 0usize;
    let mut cur = Vec::new();
    for t in &toks[1..toks.len() - 1] {
        if t.is("(") {
            depth += 1;
        }
        if t.is(")") {
            depth = depth.saturating_sub(1);
        }
        if t.is(",") && depth == 0 {
            args.push(std::mem::take(&mut cur));
            continue;
        }
        cur.push(t.clone());
    }
    args.push(cur);
    Some(args)
}

/// Arguments to the parameters: `f()` gives one empty one; the variadic
/// parameter takes the rest, commas and all.
fn fit_args(mut args: Vec<Vec<Tok>>, n: usize, variadic: bool) -> Vec<Vec<Tok>> {
    if variadic && args.len() > n && n > 0 {
        let rest: Vec<Vec<Tok>> = args.split_off(n - 1);
        let mut joined: Vec<Tok> = Vec::new();
        for (k, a) in rest.into_iter().enumerate() {
            if k > 0
                && let Some(c) = a.first().or(joined.last())
            {
                joined.push(Tok {
                    kind: Kind::Punct,
                    text: ",".into(),
                    space: false,
                    ..c.clone()
                });
            }
            joined.extend(a);
        }
        args.push(joined);
    }
    while args.len() < n {
        args.push(Vec::new());
    }
    args
}

/// Tokens as a C string (`#x`).
fn stringify(toks: &[Tok]) -> String {
    let mut s = String::from("\"");
    for (k, t) in toks.iter().enumerate() {
        if k > 0 && t.space {
            s.push(' ');
        }
        if t.kind == Kind::Str || t.kind == Kind::Char {
            s.push_str(&t.text.replace('\\', "\\\\").replace('"', "\\\""));
        } else {
            s.push_str(&t.text);
        }
    }
    s.push('"');
    s
}

/// Tokens as text.
fn join(toks: &[Tok]) -> String {
    let mut s = String::new();
    for t in toks {
        if !s.is_empty() && (t.space || needs_space(&s, &t.text)) {
            s.push(' ');
        }
        s.push_str(&t.text);
    }
    s
}

/// Would two tokens written together read as one?
fn needs_space(before: &str, next: &str) -> bool {
    let a = before.chars().last().unwrap_or(' ');
    let b = next.chars().next().unwrap_or(' ');
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    (word(a) && word(b))
        || (a == '+' && b == '+')
        || (a == '-' && b == '-')
        || (a == '/' && b == '*')
}

/// A value in `#if`: as C computes it (signed, or unsigned when either
/// side is).
#[derive(Clone, Copy, Debug)]
struct V {
    v: i64,
    u: bool,
}

struct Eval<'t> {
    toks: &'t [Tok],
    i: usize,
}

impl Eval<'_> {
    fn peek(&self) -> &str {
        self.toks.get(self.i).map_or("", |t| &*t.text)
    }

    fn ternary(&mut self) -> Option<V> {
        let c = self.binary(0)?;
        if self.peek() == "?" {
            self.i += 1;
            let a = self.ternary()?;
            if self.peek() != ":" {
                return None;
            }
            self.i += 1;
            let b = self.ternary()?;
            return Some(if c.v != 0 { a } else { b });
        }
        if self.peek() == "," {
            self.i += 1;
            return self.ternary();
        }
        Some(c)
    }

    fn binary(&mut self, min: u8) -> Option<V> {
        let mut a = self.unary()?;
        loop {
            let op = self.peek().to_string();
            let prec = match op.as_str() {
                "*" | "/" | "%" => 10,
                "+" | "-" => 9,
                "<<" | ">>" => 8,
                "<" | ">" | "<=" | ">=" => 7,
                "==" | "!=" => 6,
                "&" => 5,
                "^" => 4,
                "|" => 3,
                "&&" => 2,
                "||" => 1,
                _ => return Some(a),
            };
            if prec <= min {
                return Some(a);
            }
            self.i += 1;
            let b = self.binary(prec)?;
            let u = a.u || b.u;
            let (x, y) = (a.v, b.v);
            let cmp = |r: bool| V {
                v: r as i64,
                u: false,
            };
            a = match op.as_str() {
                "*" => V {
                    v: x.wrapping_mul(y),
                    u,
                },
                "/" if y == 0 => return None,
                "/" => V {
                    v: if u {
                        ((x as u64) / (y as u64)) as i64
                    } else {
                        x.wrapping_div(y)
                    },
                    u,
                },
                "%" if y == 0 => return None,
                "%" => V {
                    v: if u {
                        ((x as u64) % (y as u64)) as i64
                    } else {
                        x.wrapping_rem(y)
                    },
                    u,
                },
                "+" => V {
                    v: x.wrapping_add(y),
                    u,
                },
                "-" => V {
                    v: x.wrapping_sub(y),
                    u,
                },
                "<<" => V {
                    v: x.wrapping_shl(y as u32),
                    u: a.u,
                },
                ">>" => V {
                    v: if a.u {
                        ((x as u64) >> (y as u32 & 63)) as i64
                    } else {
                        x.wrapping_shr(y as u32)
                    },
                    u: a.u,
                },
                "<" => cmp(if u { (x as u64) < (y as u64) } else { x < y }),
                ">" => cmp(if u { (x as u64) > (y as u64) } else { x > y }),
                "<=" => cmp(if u { (x as u64) <= (y as u64) } else { x <= y }),
                ">=" => cmp(if u { (x as u64) >= (y as u64) } else { x >= y }),
                "==" => cmp(x == y),
                "!=" => cmp(x != y),
                "&" => V { v: x & y, u },
                "^" => V { v: x ^ y, u },
                "|" => V { v: x | y, u },
                "&&" => cmp(x != 0 && y != 0),
                "||" => cmp(x != 0 || y != 0),
                _ => return None,
            };
        }
    }

    fn unary(&mut self) -> Option<V> {
        let t = self.toks.get(self.i)?;
        self.i += 1;
        match &*t.text {
            "(" => {
                let v = self.ternary()?;
                if self.peek() != ")" {
                    return None;
                }
                self.i += 1;
                Some(v)
            }
            "!" => {
                let v = self.unary()?;
                Some(V {
                    v: (v.v == 0) as i64,
                    u: false,
                })
            }
            "-" => {
                let v = self.unary()?;
                Some(V {
                    v: v.v.wrapping_neg(),
                    u: v.u,
                })
            }
            "+" => self.unary(),
            "~" => {
                let v = self.unary()?;
                Some(V { v: !v.v, u: v.u })
            }
            _ => match t.kind {
                Kind::Number => number(&t.text),
                Kind::Char => Some(V {
                    v: char_value(&t.text),
                    u: false,
                }),
                // A name left: 0 (`true` and `false` in C++ and C23).
                Kind::Ident => Some(V {
                    v: (&*t.text == "true") as i64,
                    u: false,
                }),
                _ => None,
            },
        }
    }
}

/// An integer literal (`0x10UL`, `017`, `1'000`).
fn number(s: &str) -> Option<V> {
    let s = s.replace('\'', "");
    let lower = s.to_ascii_lowercase();
    let digits = lower.trim_end_matches(['u', 'l', 'z']);
    let u = lower[digits.len()..].contains('u');
    let v = if let Some(h) = digits.strip_prefix("0x") {
        u64::from_str_radix(h, 16).ok()?
    } else if let Some(b) = digits.strip_prefix("0b") {
        u64::from_str_radix(b, 2).ok()?
    } else if digits.len() > 1 && digits.starts_with('0') {
        u64::from_str_radix(&digits[1..], 8).ok()?
    } else {
        digits.parse::<u64>().ok()?
    };
    Some(V {
        v: v as i64,
        u: u || v > i64::MAX as u64,
    })
}

/// A character literal's value (`'a'`, `'\n'`, `'\x41'`).
fn char_value(s: &str) -> i64 {
    let inner = s
        .trim_start_matches(['L', 'u', 'U', '8'])
        .trim_matches('\'');
    let mut cs = inner.chars();
    match cs.next() {
        Some('\\') => match cs.next() {
            Some('n') => 10,
            Some('t') => 9,
            Some('r') => 13,
            Some('0') => 0,
            Some('a') => 7,
            Some('b') => 8,
            Some('f') => 12,
            Some('v') => 11,
            Some('x') => i64::from_str_radix(cs.as_str(), 16).unwrap_or(0),
            Some(c) => c as i64,
            None => 0,
        },
        Some(c) => c as i64,
        None => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(tag: &str, files: &[(&str, &str)], main: &str, defines: &[&str]) -> Output {
        let dir = std::env::temp_dir().join(format!("rso-cpp-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for (n, t) in files {
            let p = dir.join(n);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, t).unwrap();
        }
        let mut p = Preprocessor::new(Options {
            defines: defines.iter().map(|s| s.to_string()).collect(),
            include_dirs: vec![dir.clone()],
            ..Default::default()
        });
        p.header(&dir.join(main));
        let out = p.finish();
        let _ = std::fs::remove_dir_all(&dir);
        out
    }

    #[test]
    fn macros_and_conditions() {
        let out = run(
            "macros",
            &[
                (
                    "a.h",
                    "#pragma once\n#include \"b.h\"\n#define CAT(a, b) a ## b\n#define STR(x) #x\n#define F(...) f(0, ## __VA_ARGS__)\n\
                     /* a comment\n over lines */ int CAT(fo, o)(const char *s); /* x */\n\
                     #if defined(B_H) && B_VALUE >= 0x10 && !defined NOPE\nint yes(void);\n#elif 1\nint no(void);\n#else\nint never(void);\n#endif\n\
                     const char *s = STR(a  +  \"b\");\nint g = F(); int h = F(1, 2);\n\
                     #ifdef WIN\nint win;\n#endif\n#if __has_include(<b.h>) && !__has_include(\"zz.h\") && !__has_attribute(x)\nint inc;\n#endif\n\
                     #define LONG(a, \\\n b) a + b\nint l = LONG(1,\n2);\n#include \"a.h\"\n#error stop\nint after;\n",
                ),
                (
                    "b.h",
                    "#ifndef B_H\n#define B_H\n#define B_VALUE 16\ntypedef unsigned int uid;\n#endif\n",
                ),
            ],
            "a.h",
            &["WIN=1"],
        );
        let t = out.text;
        assert!(t.contains("typedef unsigned int uid;"), "{t}");
        assert!(t.contains("int foo(const char *s);"), "{t}");
        assert!(
            t.contains("int yes(void);") && !t.contains("no(void)") && !t.contains("never"),
            "{t}"
        );
        assert!(t.contains("const char *s = \"a + \\\"b\\\"\";"), "{t}");
        // (As GCC: `, ## __VA_ARGS__` glues the comma to the first.)
        assert!(t.contains("int g = f(0); int h = f(0,1, 2);"), "{t}");
        assert!(t.contains("int win;"), "{t}");
        assert!(t.contains("int inc;"), "{t}");
        assert!(t.contains("int l = 1 + 2"), "{t}");
        assert!(!t.contains("after"), "{t}");
        assert!(
            out.problems.iter().any(|p| p.message == "#error stop"),
            "{:?}",
            out.problems
        );
        assert_eq!(out.files.len(), 2);
        // Where each line came from: `int foo` is a.h's line 7.
        let k = t.lines().position(|l| l.contains("int foo")).unwrap();
        assert_eq!(out.origins[k], (0, 7));
        assert!(
            out.macros
                .iter()
                .any(|m| m.name == "B_VALUE" && m.text == "#define B_VALUE 16")
        );
    }

    #[test]
    fn expansion_stops_at_itself() {
        let out = run(
            "itself",
            &[(
                "a.h",
                "#define f(x) x + f(x)\n#define g f\n#define self self\nint a = g(1); int self;\n",
            )],
            "a.h",
            &[],
        );
        assert!(
            out.text.contains("int a = 1 + f(1); int self;"),
            "{}",
            out.text
        );
    }
}
