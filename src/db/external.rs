//! Another decompiler's output, read from a dump in `tools/compare`'s
//! format (one JSON object per line: `meta`, `function` with its start
//! and C or why not, `name`), so that check-decompiler and recompile score
//! it exactly as they score Kire's own: `--external DUMP` (and
//! `--preamble FILE`, the header its C needs: IDA's `defs.h` and local
//! types, Ghidra's data types). `db PROJECT export-dump BINARY` writes
//! kire's own in the same format.

use std::collections::HashMap;
use std::path::Path;

use serde_json::Value;

/// One function of the dump.
#[derive(Debug, Clone, Default)]
pub struct ExtFunction {
    pub name: String,
    /// The decompiled C, or None (with `error`).
    pub c: Option<String>,
    pub error: Option<String>,
    /// A whole unit that compiles, when the dump has one (kire's
    /// own: its types, globals and prototypes with the function).
    pub unit: Option<String>,
    /// Its variables on the stack, where the dump says where they are:
    /// (offset from the stack pointer on entry, type, name). Ghidra's
    /// `Stack[-0x88]`, IDA's `entry_off`.
    pub vars: Vec<(i64, String, String)>,
}

/// A dump's variables with a stack slot (see `ExtFunction::vars`).
fn stack_vars(v: &Value) -> Vec<(i64, String, String)> {
    let mut out = Vec::new();
    for x in v.as_array().into_iter().flatten() {
        let (Some(name), Some(ty)) = (
            x.get("name").and_then(Value::as_str),
            x.get("type").and_then(Value::as_str),
        ) else {
            continue;
        };
        let off = x.get("entry_off").and_then(Value::as_i64).or_else(|| {
            let st = x.get("storage").and_then(Value::as_str)?;
            let i = st.find("Stack[")?;
            let rest = &st[i + 6..];
            let o = &rest[..rest.find(']')?];
            let (neg, h) = match o.strip_prefix('-') {
                Some(h) => (true, h),
                None => (false, o),
            };
            let v = i64::from_str_radix(h.trim_start_matches("0x"), 16).ok()?;
            Some(if neg { -v } else { v })
        });
        if let Some(o) = off {
            out.push((o, ty.to_string(), name.to_string()));
        }
    }
    out
}

/// A dump, its addresses moved to the binary's.
#[derive(Debug, Clone, Default)]
pub struct External {
    pub tool: String,
    pub version: String,
    /// By start address (the binary's).
    pub functions: HashMap<u64, ExtFunction>,
    /// Every name the tool gave an address (the binary's addresses).
    pub names: Vec<(u64, String)>,
    /// What goes before each function's C when it is compiled.
    pub preamble: String,
    /// How far the dump's addresses were moved (its image base against
    /// the binary's).
    pub delta: i64,
}

/// Read `dump`; `starts`: the binary's function starts, to tell how the
/// tool placed the image (IDA and Ghidra may load a position-independent
/// ELF elsewhere: the dump's image base says where, else whichever puts
/// more of its functions at the binary's).
pub fn load(
    dump: &Path,
    preamble: Option<&Path>,
    image_base: u64,
    starts: &[u64],
) -> Result<External, String> {
    let text = std::fs::read_to_string(dump).map_err(|e| format!("{}: {e}", dump.display()))?;
    let mut x = External::default();
    let mut raw: Vec<(u64, ExtFunction)> = Vec::new();
    let mut names: Vec<(u64, String)> = Vec::new();
    let mut dump_base: Option<u64> = None;
    for (n, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let v: Value =
            serde_json::from_str(line).map_err(|e| format!("{}:{}: {e}", dump.display(), n + 1))?;
        let s = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_string);
        match v.get("kind").and_then(Value::as_str) {
            Some("meta") => {
                x.tool = s("tool").unwrap_or_default();
                x.version = v
                    .get("version")
                    .map(|v| v.to_string().trim_matches('"').to_string())
                    .unwrap_or_default();
                dump_base = v.get("imagebase").and_then(Value::as_u64);
            }
            Some("function") => {
                let Some(start) = v.get("start").and_then(Value::as_u64) else {
                    continue;
                };
                raw.push((
                    start,
                    ExtFunction {
                        name: s("name").unwrap_or_default(),
                        c: s("c"),
                        error: s("error"),
                        unit: s("unit"),
                        vars: v.get("vars").map(stack_vars).unwrap_or_default(),
                    },
                ));
            }
            Some("name") => {
                if let (Some(a), Some(nm)) = (v.get("ea").and_then(Value::as_u64), s("name")) {
                    names.push((a, nm));
                }
            }
            _ => {}
        }
    }
    // Where the dump's addresses are: its image base against the binary's,
    // or as they are; whichever puts more functions at the binary's.
    let set: std::collections::HashSet<u64> = starts.iter().copied().collect();
    let mut cands: Vec<i64> = vec![0];
    if let Some(b) = dump_base {
        cands.push(b as i64 - image_base as i64);
    }
    let hits = |d: i64| {
        raw.iter()
            .filter(|(a, _)| set.contains(&((*a as i64 - d) as u64)))
            .count()
    };
    x.delta = cands.into_iter().max_by_key(|d| hits(*d)).unwrap_or(0);
    let mv = |a: u64| (a as i64 - x.delta) as u64;
    x.functions = raw.into_iter().map(|(a, f)| (mv(a), f)).collect();
    x.names = names.into_iter().map(|(a, n)| (mv(a), n)).collect();
    if let Some(p) = preamble {
        x.preamble = std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
    }
    Ok(x)
}

/// The C to compile for function `a`: the preamble, then the tool's C.
pub fn unit(x: &External, a: u64) -> Option<String> {
    let f = x.functions.get(&a)?;
    if let Some(u) = &f.unit {
        return Some(u.clone());
    }
    let c = f.c.as_ref()?;
    Some(if x.preamble.is_empty() {
        c.clone()
    } else {
        format!("{}\n{c}\n", x.preamble)
    })
}

/// The text check-decompiler scores for function `a`: the tool's C under
/// the heading Kire's own has (`// name at 0x...`), which says which
/// function in it is the one.
pub fn scored_text(x: &External, a: u64) -> Option<String> {
    let f = x.functions.get(&a)?;
    let c = f.c.as_ref()?;
    Some(format!("// {} at {a:#x}\n{c}", f.name))
}

/// The name of the last function a C text defines (`T name(...) {`), not
/// counting declarations: the function of a unit made of a preamble and
/// one function.
pub fn c_function_name(text: &str) -> Option<String> {
    let b = text.as_bytes();
    let mut last = None;
    let (mut i, mut depth) = (0usize, 0i32);
    // (Comments, strings and preprocessor lines skipped; at the top level,
    // an identifier, a balanced `(...)`, then `{`.)
    let mut ident: Option<(usize, usize)> = None;
    while i < b.len() {
        let c = b[i];
        if c == b'/' && b.get(i + 1) == Some(&b'/')
            || c == b'#'
                && text[..i]
                    .rsplit('\n')
                    .next()
                    .is_some_and(|l| l.trim().is_empty())
        {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if c == b'/' && b.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                i += 1;
            }
            i += 2;
            continue;
        }
        if c == b'"' || c == b'\'' {
            i += 1;
            while i < b.len() && b[i] != c {
                if b[i] == b'\\' {
                    i += 1;
                }
                i += 1;
            }
            i += 1;
            continue;
        }
        if depth == 0 && (c.is_ascii_alphabetic() || c == b'_') {
            let s = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            ident = Some((s, i));
            continue;
        }
        match c {
            b'(' if depth == 0 => {
                // The parameters: then `{` (a definition) or not.
                let name = ident;
                let mut d = 0;
                while i < b.len() {
                    match b[i] {
                        b'(' => d += 1,
                        b')' => {
                            d -= 1;
                            if d == 0 {
                                break;
                            }
                        }
                        _ => {}
                    }
                    i += 1;
                }
                i += 1;
                let mut j = i;
                while j < b.len() && b[j].is_ascii_whitespace() {
                    j += 1;
                }
                if b.get(j) == Some(&b'{')
                    && let Some((s, e)) = name
                {
                    last = Some(text[s..e].to_string());
                }
                continue;
            }
            b'{' => depth += 1,
            b'}' => depth -= 1,
            b';' if depth == 0 => ident = None,
            _ => {}
        }
        i += 1;
    }
    last
}

/// `db PROJECT export-dump BINARY`: kire's own decompiled code in
/// tools/compare's format, each function's C with the whole unit that
/// compiles (its types, globals and prototypes), and the binary's names.
pub fn export(conn: &rusqlite::Connection, binary_id: i64, out: &mut String) -> Result<(), String> {
    let units = super::serve::compilable_each(conn, binary_id).map_err(|(_, m)| m)?;
    export_units(conn, binary_id, &units, out)
}

/// The dump `export` writes, from units already made: `recompile` writes
/// it beside its objects (`KIRE_RECOMPILE_DUMP`), so the corpus doesn't
/// decompile every function a second time for it. Change 561.
pub fn export_units(
    conn: &rusqlite::Connection,
    binary_id: i64,
    units: &[super::serve::Unit],
    out: &mut String,
) -> Result<(), String> {
    use std::fmt::Write;
    let path: String = conn
        .query_row(
            "SELECT path FROM binaries WHERE id = ?1",
            [binary_id],
            |r| r.get(0),
        )
        .map_err(|e| e.to_string())?;
    let base = std::fs::read(&path)
        .ok()
        .and_then(|d| {
            use object::Object;
            object::File::parse(&*d)
                .ok()
                .map(|o| o.relative_address_base())
        })
        .unwrap_or(0);
    let t0 = std::time::Instant::now();
    let _ = writeln!(
        out,
        "{}",
        serde_json::json!({"kind": "meta", "tool": "kire", "version": env!("CARGO_PKG_VERSION"),
            "input": path, "imagebase": base})
    );
    let (mut n, mut ok) = (0, 0);
    for (a, name, u) in units {
        n += 1;
        let mut v = serde_json::json!({"kind": "function", "start": a, "name": name});
        match u {
            Ok(u) => {
                let lines: Vec<&str> = u.lines().collect();
                let c = super::recompile::function_spans(u)
                    .into_iter()
                    .find(|s| s.3 == Some(*a))
                    .map(|(s, e, _, _)| lines[s.min(lines.len())..e.min(lines.len())].join("\n"));
                v["c"] = Value::from(c.unwrap_or_else(|| u.clone()));
                v["unit"] = Value::from(u.as_str());
                ok += 1;
            }
            Err(e) => v["error"] = Value::from(e.as_str()),
        }
        let _ = writeln!(out, "{v}");
    }
    let (names, _) = super::serve::binary_names(conn, binary_id).map_err(|(_, m)| m)?;
    let mut names: Vec<(u64, String)> = names.into_iter().collect();
    names.sort();
    for (a, nm) in &names {
        let _ = writeln!(
            out,
            "{}",
            serde_json::json!({"kind": "name", "ea": a, "name": nm})
        );
    }
    let _ = writeln!(
        out,
        "{}",
        serde_json::json!({"kind": "done", "functions": n, "decompiled": ok, "names": names.len(),
            "seconds": t0.elapsed().as_secs_f64()})
    );
    Ok(())
}

/// `load` for binary `binary_id` of a project: its function starts and
/// image base from the project and the file.
pub fn load_for(
    conn: &rusqlite::Connection,
    binary_id: i64,
    dump: &Path,
    preamble: Option<&Path>,
) -> Result<External, String> {
    let path: String = conn
        .query_row(
            "SELECT path FROM binaries WHERE id = ?1",
            [binary_id],
            |r| r.get(0),
        )
        .map_err(|e| e.to_string())?;
    let starts: Vec<u64> = {
        let mut st = conn
            .prepare("SELECT address FROM functions WHERE binary_id = ?1")
            .map_err(|e| e.to_string())?;
        st.query_map([binary_id], |r| r.get::<_, i64>(0).map(|a| a as u64))
            .map_err(|e| e.to_string())?
            .collect::<Result<_, _>>()
            .map_err(|e| e.to_string())?
    };
    let base = std::fs::read(&path)
        .ok()
        .and_then(|d| {
            use object::Object;
            object::File::parse(&*d)
                .ok()
                .map(|o| o.relative_address_base())
        })
        .unwrap_or(0);
    load(dump, preamble, base, &starts)
}

#[cfg(test)]
mod tests {
    #[test]
    fn reads_a_dump_and_moves_it() {
        let dir = std::env::temp_dir().join(format!("rso-ext-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("x.ghidra.jsonl");
        std::fs::write(
            &p,
            "{\"kind\":\"meta\",\"tool\":\"ghidra\",\"version\":\"11.4\",\"imagebase\":1048576}\n\
             {\"kind\":\"function\",\"start\":1052672,\"name\":\"FUN_00101000\",\"c\":\"int FUN_00101000(void) { return 1; }\",\"seconds\":0.1}\n\
             {\"kind\":\"function\",\"start\":1052700,\"name\":\"g\",\"error\":\"timeout\"}\n\
             {\"kind\":\"name\",\"ea\":1064960,\"name\":\"DAT_00104000\"}\n\
             {\"kind\":\"done\"}\n",
        )
        .unwrap();
        let x = super::load(&p, None, 0, &[0x1000, 0x101c]).unwrap();
        assert_eq!(x.delta, 0x100000);
        assert_eq!(x.tool, "ghidra");
        assert!(x.functions[&0x1000].c.is_some());
        assert_eq!(x.functions[&0x101c].error.as_deref(), Some("timeout"));
        assert_eq!(x.names, vec![(0x4000, "DAT_00104000".to_string())]);
        assert!(
            super::scored_text(&x, 0x1000)
                .unwrap()
                .starts_with("// FUN_00101000 at 0x1000\n")
        );
        let unit = "typedef int T;\nint f(int);\nstatic inline int g(int x) { return x; }\n// sub_10\n__int64 __fastcall sub_10(__int64 a1, char *s)\n{\n  if (a1) { return f(1); }\n  return 0;\n}\n";
        assert_eq!(super::c_function_name(unit).as_deref(), Some("sub_10"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
