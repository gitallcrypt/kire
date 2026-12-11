//! `db PROJECT same`: two functions shown to do the same thing (or a case
//! where they don't), with an SMT solver: `decompile::same`.

use rusqlite::Connection;
use serde_json::json;

use crate::decompile::same::{Options, Outcome, Piece};

/// A function of a binary, found by name or address: (binary id, path,
/// sha256, binary name, address, size, label).
type Found = (i64, String, String, String, u64, u64, String);

fn find(conn: &Connection, binary: &str, function: &str) -> Result<Found, String> {
    let b = super::query::one(conn, binary)?;
    let found = super::funcs::find(conn, b.id, function).map_err(|e| e.to_string())?;
    let f = match found.as_slice() {
        [x] => x,
        [] => return Err(format!("no function '{function}' in {}", b.name)),
        _ => return Err(format!("'{function}' matches several functions in {}; use the address", b.name)),
    };
    let a = f.address as u64;
    let size: i64 = conn
        .query_row(
            "SELECT size FROM functions WHERE binary_id = ?1 AND address = ?2",
            rusqlite::params![b.id, a as i64],
            |r| r.get(0),
        )
        .map_err(|e| e.to_string())?;
    let (path, sha): (String, String) = conn
        .query_row("SELECT path, sha256 FROM binaries WHERE id = ?1", [b.id], |r| Ok((r.get(0)?, r.get(1)?)))
        .map_err(|e| e.to_string())?;
    let label = format!("{} ({})", f.label, b.name);
    Ok((b.id, path, sha, b.name.clone(), a, size.max(0) as u64, label))
}

/// The two compared, each with its binary's names, prototypes and what
/// the analysis knows (as `run` and the decompiler have them).
pub fn compare(conn: &Connection, a: (&str, &str), b: (&str, &str), o: &Options) -> Result<Outcome, String> {
    let fa = find(conn, a.0, a.1)?;
    let fb = find(conn, b.0, b.1)?;
    let setup = |id: i64| -> Result<_, String> {
        let (names, sized) = super::serve::binary_names(conn, id).map_err(|e| e.1)?;
        let known = super::funcs::known_summaries(conn, id);
        let user = super::decls::load(conn, id)?;
        Ok((names, sized, known, user))
    };
    let (na, sa, ka, ua) = setup(fa.0)?;
    let (nb, sb, kb, ub) = setup(fb.0)?;
    super::funcs::with_binary(&fa.1, &fa.2, |oa, _, _| {
        let ctx_a = crate::decompile::context_with(oa, Box::new(move |x| na.get(&x).cloned()), sa);
        super::funcs::apply_known(&ctx_a, ka);
        super::decls::apply(&ctx_a, &ua);
        let pa = Piece { obj: oa, ctx: &ctx_a, start: fa.4, size: fa.5, label: fa.6.clone(), also: None, remap: None, strings: None };
        super::funcs::with_binary(&fb.1, &fb.2, |ob, _, _| {
            let ctx_b = crate::decompile::context_with(ob, Box::new(move |x| nb.get(&x).cloned()), sb);
            super::funcs::apply_known(&ctx_b, kb);
            super::decls::apply(&ctx_b, &ub);
            let pb = Piece { obj: ob, ctx: &ctx_b, start: fb.4, size: fb.5, label: fb.6.clone(), also: None, remap: None, strings: None };
            crate::decompile::same::compare(&pa, &pb, o)
        })
    })
}

/// A function against its recompiled code (`recompile --objects DIR`):
/// the object linked right after the binary's image, its calls and
/// globals given the binary's addresses (DIR's manifest, as difftest links
/// it), and compared as two pieces: the recompiled side reads the binary's
/// read-only data too, and its own string literals are taken for the
/// binary's copies with the same bytes.
pub fn compare_recompiled(conn: &Connection, binary: &str, function: &str, dir: &std::path::Path, o: &Options) -> Result<Outcome, String> {
    let fa = find(conn, binary, function)?;
    let man: serde_json::Value = serde_json::from_slice(
        &std::fs::read(dir.join("manifest.json")).map_err(|e| format!("{}: {e}", dir.join("manifest.json").display()))?,
    )
    .map_err(|e| format!("manifest.json: {e}"))?;
    let entry = man["functions"]
        .as_array()
        .and_then(|fs| fs.iter().find(|f| f["address"].as_u64() == Some(fa.4)))
        .ok_or_else(|| format!("{} has no object for {:#x}", dir.display(), fa.4))?;
    let object = entry["object"].as_str().filter(|s| !s.is_empty()).ok_or_else(|| format!("no object for {:#x} (it didn't compile)", fa.4))?;
    let cname = entry["cname"].as_str().filter(|s| !s.is_empty()).or_else(|| entry["name"].as_str().filter(|s| !s.is_empty())).map(str::to_string);
    let data = std::fs::read(dir.join(object)).map_err(|e| format!("{object}: {e}"))?;
    let symbols: std::collections::HashMap<String, u64> = man["symbols"]
        .as_object()
        .map(|m| m.iter().filter_map(|(k, v)| Some((k.clone(), v.as_u64()?))).collect())
        .unwrap_or_default();
    let (na, sa) = super::serve::binary_names(conn, fa.0).map_err(|e| e.1)?;
    let ka = super::funcs::known_summaries(conn, fa.0);
    let kb = super::funcs::known_summaries(conn, fa.0);
    let ua = super::decls::load(conn, fa.0)?;
    super::funcs::with_binary(&fa.1, &fa.2, |oa, _, _| {
        let image_end = oa.sections.iter().filter(|s| s.alloc && s.size > 0).map(|s| s.vma + s.size).max().unwrap_or(0);
        let base: u64 = (image_end + 0x1ffff) & !0xffff;
        let mut by_name: std::collections::HashMap<String, u64> = symbols.clone();
        for (a, n) in na.iter() {
            by_name.entry(n.clone()).or_insert(*a);
        }
        let find_sym = |n: &str| -> Option<u64> {
            by_name.get(n).or_else(|| by_name.get(&format!("{n}@plt"))).copied().or_else(|| {
                let h = n.strip_prefix("sub_").or_else(|| n.strip_prefix("g_"))?;
                u64::from_str_radix(h, 16).ok()
            })
        };
        let linked = crate::objlink::link_with(&data, base, &find_sym).map_err(|e| format!("{object}: {e}"))?;
        let path = dir.join(object).display().to_string();
        let ob = crate::model::Obj::parse(&path, &linked).map_err(|e| format!("{path}: {e}"))?;
        // The recompiled function: by its C name, else the only one.
        let mut start = None;
        let mut own: std::collections::HashMap<u64, String> = Default::default();
        let thumb_bit = ob.arch == crate::model::Arch::Arm && !crate::switches::on("KIRE_SAME_THUMB_BIT_OFF");
        let mut thumb_sym = false;
        if let Some(f) = ob.file.as_ref() {
            use object::{Object, ObjectSymbol};
            let mut texts = Vec::new();
            for sym in f.symbols() {
                if sym.kind() == object::SymbolKind::Text && sym.section_index().is_some()
                    && let Ok(n) = sym.name()
                {
                    // (A Thumb function's symbol has its low bit set: the
                    // code starts at the even address. ARM SQLite's
                    // recompiled functions had been "no code at 0xb0001".
                    // `KIRE_SAME_THUMB_BIT_OFF`.)
                    let a = if thumb_bit { sym.address() & !1 } else { sym.address() };
                    own.insert(a, n.to_string());
                    texts.push((n.to_string(), a, sym.size()));
                }
            }
            start = texts
                .iter()
                .find(|t| cname.as_deref() == Some(t.0.as_str()))
                .or_else(|| (texts.len() == 1).then(|| &texts[0]))
                .map(|t| (t.1, t.2));
            if thumb_bit && let Some((a, _)) = start {
                thumb_sym = f.symbols().any(|sym| sym.kind() == object::SymbolKind::Text && sym.address() == a | 1);
            }
        }
        let (sb, size_b) = start.ok_or_else(|| format!("{path}: no function {}", cname.as_deref().unwrap_or("?")))?;
        // Its own strings for the binary's with the same bytes.
        let mut remap: std::collections::HashMap<u64, u64> = Default::default();
        let ro = |o: &crate::model::Obj| -> Vec<(u64, Vec<u8>)> {
            o.sections
                .iter()
                .filter(|s| s.alloc && s.contents && !s.code && s.flags.iter().any(|x| x == "READONLY"))
                .map(|s| (s.vma, s.data.to_vec()))
                .collect()
        };
        let theirs = ro(oa);
        // (The same string in several places: both sides' pointers to it
        // taken for the binary's first copy, `Piece::strings`; Lua's
        // `"n"`. Change 605, `KIRE_SAME_STRINGS_ANY_COPY`.)
        let canonical = !crate::switches::on("KIRE_SAME_STRINGS_ANY_COPY");
        for (vma, bytes) in ro(&ob) {
            let mut i = 0;
            while i < bytes.len() {
                let end = bytes[i..].iter().position(|&c| c == 0).map(|k| i + k);
                let Some(end) = end else { break };
                if end > i {
                    let needle = &bytes[i..=end];
                    if let Some((tv, k)) = theirs.iter().find_map(|(tv, tb)| {
                        tb.windows(needle.len()).position(|w| w == needle).map(|k| (*tv, k))
                    }) {
                        remap.insert(vma + i as u64, tv + k as u64);
                        // (And each of its tails, which the compiler points
                        // into for a shorter string with the same end:
                        // `"\n"` at the end of `"...%s\n"`, clang
                        // BusyBox's `show_bridge_port`. Change 618,
                        // `KIRE_SAME_STRING_TAILS_OFF`.)
                        if !crate::switches::on("KIRE_SAME_STRING_TAILS_OFF") {
                            for j in i + 1..end {
                                remap.entry(vma + j as u64).or_insert(tv + (k + j - i) as u64);
                            }
                        }
                    }
                }
                i = end + 1;
            }
        }
        // (Its own address, taken: the binary's function's, as difftest
        // links it; Lua's `warnfcont` passing itself to `lua_setwarnf`.)
        remap.insert(sb, fa.4);
        // (A pointer to a Thumb function has the low bit set, on both sides.)
        if thumb_sym {
            remap.insert(sb | 1, fa.4 | 1);
        }
        let na2 = na.clone();
        let ctx_a = crate::decompile::context_with(oa, Box::new(move |x| na.get(&x).cloned()), sa.clone());
        super::funcs::apply_known(&ctx_a, ka);
        super::decls::apply(&ctx_a, &ua);
        let ctx_b = crate::decompile::context_with(
            &ob,
            Box::new(move |x| na2.get(&x).cloned().or_else(|| own.get(&x).cloned())),
            sa,
        );
        super::funcs::apply_known(&ctx_b, kb);
        super::decls::apply(&ctx_b, &ua);
        let pa = Piece {
            obj: oa,
            ctx: &ctx_a,
            start: fa.4,
            size: fa.5,
            label: fa.6.clone(),
            also: None,
            remap: None,
            strings: canonical.then_some(&theirs[..]),
        };
        let pb = Piece {
            obj: &ob,
            ctx: &ctx_b,
            start: sb,
            size: size_b,
            label: format!("the recompiled {}", cname.as_deref().unwrap_or("function")),
            also: Some(oa),
            remap: Some(&remap),
            strings: canonical.then_some(&theirs[..]),
        };
        // (The result's width as the C declares it: change 609,
        // `KIRE_SAME_RESULT_AS_REGISTER`.)
        let mut o = o.clone();
        if o.declared.is_none() && !crate::switches::on("KIRE_SAME_RESULT_AS_REGISTER") {
            o.declared = entry["source"]
                .as_str()
                .and_then(|src| std::fs::read_to_string(dir.join(src)).ok())
                .and_then(|text| declared_width(&text, cname.as_deref()?));
        }
        crate::decompile::same::compare(&pa, &pb, &o)
    })
}

/// The bytes of the integer a C function's definition returns (`int32_t
/// sub_ff20(...)` at the start of a line): None for others (pointers,
/// 64-bit, floats, structs, void).
fn declared_width(text: &str, name: &str) -> Option<u8> {
    let at = format!(" {name}(");
    let line = text.lines().find(|l| l.contains(&at) && !l.trim_end().ends_with(';'))?;
    let ty = line[..line.find(&at)?].trim();
    let ty = ty.strip_prefix("static ").unwrap_or(ty).trim();
    match ty {
        "int8_t" | "uint8_t" | "char" | "signed char" | "unsigned char" | "_Bool" | "bool" => Some(1),
        "int16_t" | "uint16_t" | "short" | "unsigned short" => Some(2),
        "int32_t" | "uint32_t" | "int" | "unsigned" | "unsigned int" => Some(4),
        _ => None,
    }
}

pub fn json(r: &Outcome) -> serde_json::Value {
    json!({
        "verdict": r.verdict,
        "bounded": r.bounded,
        "paths": [r.paths.0, r.paths.1],
        "width": r.width,
        "input": r.input.iter().map(|(n, v)| json!({ "name": n, "value": v, "hex": format!("0x{v:x}") })).collect::<Vec<_>>(),
        "returned": r.returned.map(|(x, y)| json!([x, y])),
        "notes": r.notes,
        "solver": r.solver,
        "seconds": (r.seconds * 1000.0).round() / 1000.0,
    })
}

/// What `same` prints.
pub fn text(r: &Outcome, a: &str, b: &str, rounds: u32) -> String {
    let mut s = String::new();
    let what = if r.width == 0 {
        "the memory they leave outside their stack frames".to_string()
    } else {
        format!("their {}-bit results and the memory they leave outside their stack frames", 8 * r.width as u32)
    };
    match r.verdict.as_str() {
        "same" => {
            s.push_str(&format!("same: {a} and {b} give the same for every input ({what}"));
            if r.bounded {
                s.push_str(&format!("; loops run at most {rounds} rounds, or the paths followed"));
            }
            s.push_str(")\n");
        }
        "differ" => {
            s.push_str(&format!("differ: {a} and {b} give different results ({what})\n"));
            if !r.input.is_empty() {
                let args: Vec<String> = r.input.iter().map(|(n, v)| format!("{n}=0x{v:x}")).collect();
                s.push_str(&format!("  for {}", args.join(", ")));
                if let Some((x, y)) = r.returned {
                    s.push_str(&format!(": {a} returns 0x{x:x}, {b} 0x{y:x}"));
                }
                s.push('\n');
            }
        }
        "query" => {}
        _ => {
            s.push_str(&format!("unknown: the solver couldn't say ({})\n", r.solver_said.trim()));
        }
    }
    if r.verdict != "query" {
        s.push_str(&format!(
            "  {} and {} paths; {} in {:.2} s\n",
            r.paths.0,
            r.paths.1,
            r.solver.as_deref().unwrap_or("no solver"),
            r.seconds
        ));
    }
    for n in &r.notes {
        s.push_str(&format!("  ({n})\n"));
    }
    s
}

#[cfg(test)]
mod declared_tests {
    #[test]
    fn declared_result_width() {
        let c = "int64_t sub_ff20();\nint32_t sub_ff20(struct a* a1, int64_t a2)\n{\n}\n";
        assert_eq!(super::declared_width(c, "sub_ff20"), Some(4));
        assert_eq!(super::declared_width("int64_t f(int a)\n{", "f"), None);
        assert_eq!(super::declared_width("void* f(void)\n{", "f"), None);
    }
}
