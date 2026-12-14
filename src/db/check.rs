//! How well the decompiler does: the functions whose source is known
//! (debug information, and the source file found) scored against their
//! source (see `decompile::compare`). `db PROJECT check-decompiler`, and the
//! viewer's Compare view.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::path::PathBuf;

use rusqlite::Connection;

use super::e;
use crate::decompile::compare::{Scores, compare};

/// One function, scored.
pub struct Scored {
    pub name: String,
    pub address: u64,
    /// The source file most of its code comes from.
    pub file: String,
    /// The scores, or why it could not be decompiled.
    pub result: Result<Scores, String>,
}

/// Score the functions of binary `binary_id` that have source (`only`:
/// just these functions).
/// `blind`: decompile without the prototypes from the debug information
/// (and with the whole-program analysis run without them), so that the
/// signature is the decompiler's own; the prototypes are then what it is
/// scored against.
pub fn score_binary(
    conn: &Connection,
    binary_id: i64,
    only: Option<&[i64]>,
    source_dirs: &[PathBuf],
    blind: bool,
) -> Result<Vec<Scored>, String> {
    score_binary_with(conn, binary_id, only, source_dirs, blind, None).map(|x| x.0)
}

/// `score_binary`, and blind: the structs recovered against the source's
/// (see `layouts`).
/// `external`: another decompiler's output (`--external`) scored instead
/// of Kire's own, function by function at the same addresses
/// (without the decompiled lines' addresses: no statement order, and no
/// argument counts from Kire's own call analysis).
pub fn score_binary_with(
    conn: &Connection,
    binary_id: i64,
    only: Option<&[i64]>,
    source_dirs: &[PathBuf],
    blind: bool,
    external: Option<&super::external::External>,
) -> Result<(Vec<Scored>, Option<super::layouts::Report>), String> {
    let (path, sha, debug_file): (String, String, Option<String>) = conn
        .query_row(
            "SELECT path, sha256, debug_file FROM binaries WHERE id = ?1",
            [binary_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .map_err(e)?;
    let mut funcs: Vec<(i64, u64, u64)> = {
        let mut st = conn
            .prepare(
                "SELECT id, address, size FROM functions
                 WHERE binary_id = ?1 AND size > 0 AND import_name IS NULL
                   AND NOT (COALESCE(name, '') LIKE '%.cold' OR COALESCE(name, '') LIKE '%.cold.%')
                 ORDER BY address",
            )
            .map_err(e)?;
        st.query_map([binary_id], |r| {
            Ok((
                r.get(0)?,
                r.get::<_, i64>(1)? as u64,
                r.get::<_, i64>(2)? as u64,
            ))
        })
        .map_err(e)?
        .collect::<Result<_, _>>()
        .map_err(e)?
    };
    if let Some(ids) = only {
        funcs.retain(|f| ids.contains(&f.0));
    }
    // The calls each function makes, by the name of what they call.
    let mut calls: HashMap<i64, Vec<(u64, String, Option<u64>)>> = HashMap::new();
    {
        let mut st = conn
            .prepare(&format!(
                "SELECT c.caller_id, c.site, COALESCE(f.demangled, c.import_name, {}), f.address FROM calls c
                 LEFT JOIN functions f ON f.id = c.callee_id WHERE c.binary_id = ?1",
                super::funcs::label("f")
            ))
            .map_err(e)?;
        let rows = st
            .query_map([binary_id], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)? as u64,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, Option<i64>>(3)?,
                ))
            })
            .map_err(e)?;
        for (caller, site, name, callee) in rows.flatten() {
            if let Some(n) = name {
                // Calls to imports by their demangled name.
                let n = crate::symbols::demangle_any(&n);
                calls
                    .entry(caller)
                    .or_default()
                    .push((site, n, callee.map(|a| a as u64)));
            }
        }
    }
    let (names, sized) = super::serve::binary_names(conn, binary_id).map_err(|(_, m)| m)?;
    let user = if blind {
        None
    } else {
        Some(super::decls::load(conn, binary_id)?)
    };
    let known = super::funcs::known_summaries(conn, binary_id);
    // (Not a function written in assembly, whose debug information types
    // it `void()` whatever it takes: MSVC's `memset` and `memmove` from
    // memset.asm and memcpy.asm counted "3 of 0", about 120 calls of
    // MSVC's `wrong_args`. Change 756, `KIRE_ARITY_ASM_KEPT`.)
    let asm: HashSet<u64> = if crate::switches::on("KIRE_ARITY_ASM_KEPT") {
        HashSet::default()
    } else {
        let mut out = HashSet::default();
        if let Ok(mut st) =
            conn.prepare("SELECT address, source_file FROM functions WHERE binary_id = ?1 AND source_file IS NOT NULL")
            && let Ok(rows) = st.query_map([binary_id], |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, String>(1)?)))
        {
            for (a, f) in rows.flatten() {
                if assembly_source(&f) {
                    out.insert(a);
                }
            }
        }
        out
    };
    // Each call with its callee's arity, where the debug information gives
    // its prototype (to tell a call with stray arguments).
    let calls: HashMap<i64, Vec<crate::decompile::compare::CallSite>> = calls
        .into_iter()
        .map(|(caller, v)| {
            let v = v
                .into_iter()
                .map(|(site, n, callee)| {
                    let arity = callee
                        .filter(|a| !asm.contains(a))
                        .and_then(|a| known.1.get(&a))
                        .filter(|p| p.source == "dwarf" || p.source == "pdb")
                        .map(|p| {
                            let regs = (0..p.params.len())
                                .map(|k| p.param_parts.get(k).map_or(1, |x| x.len().max(1)))
                                .sum();
                            (p.params.len(), regs, p.variadic)
                        });
                    (site, n, arity)
                })
                .collect();
            (caller, v)
        })
        .collect();
    let all = if blind {
        super::analysis::function_list(conn, binary_id)?
    } else {
        Vec::new()
    };
    // The types the debug information gives (what recovered structs are
    // scored against).
    let real = if blind {
        super::decls::debug_env(conn, binary_id)
            .ok()
            .zip(super::decls::abi_of(conn, binary_id).ok())
    } else {
        None
    };
    let mut layouts = None;
    let list = super::funcs::with_binary(&path, &sha, |obj, full, file| {
        let lines = super::funcs::Lines::load(obj, full, file, debug_file.as_deref(), source_dirs);
        if lines.info().is_none() {
            return Ok(Vec::new());
        }
        let nm = names.clone();
        let ctx =
            crate::decompile::context_with(obj, Box::new(move |a| nm.get(&a).cloned()), sized);
        // (Another decompiler's output scored, `--external`: none of
        // Kire's own analysis is used, so none is made; the whole program's
        // was a third of a corpus copy's names-and-types step. Change 562,
        // `KIRE_CHECK_EXTERNAL_ANALYSIS`.)
        let analysis = external.is_none() || crate::switches::on("KIRE_CHECK_EXTERNAL_ANALYSIS");
        if blind && analysis {
            let list: Vec<(u64, u64)> = all.iter().map(|f| (f.0, f.1)).collect();
            let keep = all.iter().filter(|f| f.2).map(|f| f.0).collect();
            let a = crate::decompile::analysis::analyze(obj, &ctx, &list, &keep);
            if let Some((env, abi)) = &real {
                layouts = Some(super::layouts::score(&a.structs, &known.1, env, *abi));
            }
            ctx.use_analysis(a);
        } else if analysis {
            // As the viewer decompiles it: with the stored analysis, the
            // debug information's types and the project's declarations.
            super::funcs::apply_known(&ctx, known.clone());
            if let Some(u) = &user {
                super::decls::apply(&ctx, u);
            }
        }
        let conv = crate::decompile::conv_of(obj);
        // The functions with source, then decompiled and compared on all
        // cores (in order).
        // (The sources are read here, one function ahead of the workers
        // at most a few: all at once would hold a big file once per
        // function.)
        let threads = crate::decompile::analysis::cores()
            .clamp(1, 16)
            .min(funcs.len().max(1));
        type Job = (
            usize,
            i64,
            u64,
            u64,
            String,
            Vec<(u64, usize, u32)>,
            super::funcs::SourceText,
        );
        let (tx, rx) = std::sync::mpsc::sync_channel::<Job>(threads * 2);
        let rx = std::sync::Mutex::new(rx);
        let mut out: Vec<(usize, Scored)> = std::thread::scope(|sc| {
            let jobs: Vec<_> = (0..threads)
                .map(|_| {
                    let ctx = ctx.fork();
                    let (rx, calls, known) = (&rx, &calls, &known);
                    crate::util::spawn_scoped(sc, move || {
                        let mut done = Vec::new();
                        loop {
                            let job = rx.lock().ok().and_then(|r| r.recv().ok());
                            let Some((i, id, address, size, name, map, main)) = job else {
                                break;
                            };
                            if let Some(x) = external {
                                let result = match x.functions.get(&address) {
                                    Some(f) => match super::external::scored_text(x, address) {
                                        Some(t) => {
                                            if crate::switches::var("KIRE_CHECK_DUMP")
                                                .is_ok_and(|n| n == name || n == "*")
                                            {
                                                eprintln!("{t}");
                                            }
                                            // (Which source lines are the function's
                                            // goes by its instructions' addresses: all
                                            // of them, on no line of the text.)
                                            let dmap: Vec<(u64, u32)> =
                                                map.iter().map(|m| (m.0, 0)).collect();
                                            let sc = compare(
                                                &map,
                                                &main.lines,
                                                main.first,
                                                &t,
                                                &dmap,
                                                &[],
                                            )
                                            .without_order();
                                            Ok(match (known.1.get(&address), conv) {
                                                (Some(p), Some(conv)) => {
                                                    // (The tool's variables with
                                                    // their slots, else those its
                                                    // C declares with one.)
                                                    let slots = if f.vars.is_empty() {
                                                        crate::decompile::compare::stack_decls(&t)
                                                    } else {
                                                        f.vars.clone()
                                                    };
                                                    // (Locals the debug information
                                                    // places from the stack pointer
                                                    // after the prologue: where that
                                                    // is, from Kire's analysis.)
                                                    let low_sp = if p
                                                        .locals
                                                        .iter()
                                                        .any(|l| l.after_prologue)
                                                    {
                                                        crate::decompile::decompile(
                                                            obj, &ctx, address, size, &name,
                                                        )
                                                        .ok()
                                                        .and_then(|d| d.low_sp)
                                                    } else {
                                                        None
                                                    };
                                                    sc.with_signature(&t, p, conv)
                                                        .with_locals(&slots, p, low_sp)
                                                }
                                                _ => sc,
                                            })
                                        }
                                        None => Err(f
                                            .error
                                            .clone()
                                            .unwrap_or_else(|| "not decompiled".into())),
                                    },
                                    None => Err(format!("{} has no function here", x.tool)),
                                };
                                done.push((
                                    i,
                                    Scored {
                                        name,
                                        address,
                                        file: main.file,
                                        result,
                                    },
                                ));
                                continue;
                            }
                            // (Which function a crash happened in, as one
                            // that never ends: KIRE_CHECK_TRACE prints each one
                            // started and finished, on standard error.)
                            let trace = crate::switches::on("KIRE_CHECK_TRACE");
                            if trace {
                                eprintln!("check: start {name} at {address:#x}");
                            }
                            let result = crate::decompile::decompile(
                                obj, &ctx, address, size, &name,
                            )
                            .map(|d| {
                                // (To see what was scored: KIRE_CHECK_DUMP=name, or
                                // `*` for every function.)
                                if crate::switches::var("KIRE_CHECK_DUMP")
                                    .is_ok_and(|n| n == name || n == "*")
                                {
                                    eprintln!("{}", d.text);
                                }
                                let none = Vec::new();
                                let sc = compare(
                                    &map,
                                    &main.lines,
                                    main.first,
                                    &d.text,
                                    &d.map,
                                    calls.get(&id).unwrap_or(&none),
                                )
                                .with_binary_loops(d.cfg_loops);
                                match (known.1.get(&address), conv) {
                                    (Some(p), Some(conv)) => {
                                        sc.with_signature(&d.text, p, conv).with_locals(
                                            &crate::decompile::compare::stack_decls(&d.text),
                                            p,
                                            d.low_sp,
                                        )
                                    }
                                    _ => sc,
                                }
                            });
                            if trace {
                                eprintln!("check: done {name} at {address:#x}");
                            }
                            done.push((
                                i,
                                Scored {
                                    name,
                                    address,
                                    file: main.file,
                                    result,
                                },
                            ));
                        }
                        done
                    })
                })
                .collect();
            for (i, &(id, address, size)) in funcs.iter().enumerate() {
                let (map, sources) = lines.sources(address, address.saturating_add(size));
                let Some(main) = sources.into_iter().next().filter(|s| !s.lines.is_empty()) else {
                    continue;
                };
                let name = names
                    .get(&address)
                    .cloned()
                    .unwrap_or_else(|| format!("sub_{address:x}"));
                // (Each function's own source lines, for tools/compare's
                // judge: KIRE_CHECK_SOURCE=1, a JSON line on standard error
                // after `KIRE_SOURCE\t`; from two lines before the first
                // line its code has to the last.)
                if crate::switches::on("KIRE_CHECK_SOURCE") {
                    let ls: Vec<u32> = map.iter().filter(|m| m.1 == 0).map(|m| m.2).collect();
                    if let (Some(lo), Some(hi)) = (ls.iter().min(), ls.iter().max()) {
                        let a = (lo.saturating_sub(2).max(main.first) - main.first) as usize;
                        let b =
                            ((hi + 1).saturating_sub(main.first) as usize).min(main.lines.len());
                        if a < b {
                            eprintln!(
                                "KIRE_SOURCE\t{}",
                                serde_json::json!({
                                    "address": address,
                                    "name": name,
                                    "file": main.file,
                                    "first": main.first as usize + a,
                                    "source": main.lines[a..b].join("\n"),
                                })
                            );
                        }
                    }
                }
                if tx.send((i, id, address, size, name, map, main)).is_err() {
                    break;
                }
            }
            drop(tx);
            jobs.into_iter()
                .flat_map(|j| j.join().unwrap_or_default())
                .collect()
        });
        out.sort_by_key(|x| x.0);
        let out: Vec<Scored> = out.into_iter().map(|x| x.1).collect();
        Ok(out)
    })?;
    Ok((list, layouts))
}

/// `check-decompiler --json`: every function's scores, per binary.
pub fn json_report(
    conn: &Connection,
    binaries: &[super::query::BinRow],
    source_dirs: &[PathBuf],
    blind: bool,
    external: Option<(&std::path::Path, Option<&std::path::Path>)>,
) -> serde_json::Value {
    let mut out = Vec::new();
    for b in binaries {
        let x = match external {
            Some((dump, pre)) => match super::external::load_for(conn, b.id, dump, pre) {
                Ok(x) => Some(x),
                Err(e) => {
                    out.push(serde_json::json!({ "binary": b.name, "path": b.path, "error": e }));
                    continue;
                }
            },
            None => None,
        };
        let entry = match score_binary_with(conn, b.id, None, source_dirs, blind, x.as_ref()) {
            Ok((list, layouts)) => serde_json::json!({
                "binary": b.name, "path": b.path,
                "structs": layouts.map(|r| r.to_json()),
                "functions": list.iter().map(|s| match &s.result {
                    Ok(sc) => serde_json::json!({ "name": s.name, "address": format!("{:x}", s.address), "file": s.file, "scores": sc.to_json() }),
                    Err(e) => serde_json::json!({ "name": s.name, "address": format!("{:x}", s.address), "file": s.file, "error": e }),
                }).collect::<Vec<_>>(),
            }),
            Err(e) => serde_json::json!({ "binary": b.name, "path": b.path, "error": e }),
        };
        out.push(entry);
    }
    serde_json::Value::Array(out)
}

fn pct(x: Option<f64>) -> String {
    x.map(|v| format!("{:>3.0}%", v * 100.0))
        .unwrap_or_else(|| "   -".into())
}

/// `db PROJECT check-decompiler`: per binary, the average scores and the
/// functions that came out worst.
pub fn report(
    conn: &Connection,
    binaries: &[super::query::BinRow],
    source_dirs: &[PathBuf],
    worst: usize,
    blind: bool,
    out: &mut String,
) -> Result<(), String> {
    let mut checked = 0;
    let mut not_checked = Vec::new();
    for b in binaries {
        let (list, layouts) = match score_binary_with(conn, b.id, None, source_dirs, blind, None) {
            Ok(l) => l,
            Err(msg) => {
                not_checked.push(msg);
                continue;
            }
        };
        if list.is_empty() {
            continue;
        }
        checked += 1;
        let ok: Vec<(&Scored, &Scores)> = list
            .iter()
            .filter_map(|s| s.result.as_ref().ok().map(|r| (s, r)))
            .collect();
        let failed: Vec<&Scored> = list.iter().filter(|s| s.result.is_err()).collect();
        let n = ok.len().max(1) as f64;
        let sum = |f: &dyn Fn(&Scores) -> usize| ok.iter().map(|(_, s)| f(s)).sum::<usize>();
        let ratio = |a: usize, b: usize| (b > 0).then(|| a as f64 / b as f64);
        let mean_score = ok.iter().map(|(_, s)| s.score).sum::<f64>() / n;
        let mean_flow = ok.iter().map(|(_, s)| s.flow_score).sum::<f64>() / n;
        let typed: Vec<f64> = ok.iter().filter_map(|(_, s)| s.typed_score).collect();
        let mean_typed =
            (!typed.is_empty()).then(|| typed.iter().sum::<f64>() / typed.len() as f64);
        let _ = writeln!(
            out,
            "{} ({}): {} functions with source{}",
            b.name,
            b.path,
            list.len(),
            if failed.is_empty() {
                String::new()
            } else {
                format!(", {} not decompiled", failed.len())
            }
        );
        let _ = writeln!(
            out,
            "  score {}   calls {} ({}/{})   order {}   control flow {}   typed {}   signatures {}   gotos {}   __asm {}   lines {} (source {})",
            pct(Some(mean_score)),
            pct(ratio(sum(&|s| s.calls_found), sum(&|s| s.calls))),
            sum(&|s| s.calls_found),
            sum(&|s| s.calls),
            pct(ratio(sum(&|s| s.order_agree), sum(&|s| s.order_pairs))),
            pct(Some(mean_flow)),
            pct(mean_typed),
            pct({
                let sig: Vec<f64> = ok.iter().filter_map(|(_, s)| s.signature_score).collect();
                (!sig.is_empty()).then(|| sig.iter().sum::<f64>() / sig.len() as f64)
            }),
            sum(&|s| s.gotos),
            sum(&|s| s.asm),
            sum(&|s| s.decompiled_lines),
            sum(&|s| s.source_lines),
        );
        if let Some(r) = layouts.as_ref().filter(|r| r.params > 0) {
            let _ = writeln!(out, "  {}", super::layouts::line(r));
        }
        let mut sorted = ok.clone();
        sorted.sort_by(|a, b| a.1.score.total_cmp(&b.1.score));
        let shown: Vec<_> = sorted
            .iter()
            .take(worst)
            .filter(|(_, s)| s.score < 0.999)
            .collect();
        if !shown.is_empty() {
            let _ = writeln!(out, "  worst (loops, branches: decompiled/source):");
        }
        for (f, s) in shown {
            let _ = writeln!(
                out,
                "    {}  {} {:#x} ({})  calls {}/{}  order {}  flow {}  typed {}  loops {}/{}  branches {}/{}  gotos {}",
                pct(Some(s.score)),
                f.name,
                f.address,
                f.file.rsplit(['/', '\\']).next().unwrap_or(&f.file),
                s.calls_found,
                s.calls,
                pct(s.order_score),
                pct(Some(s.flow_score)),
                pct(s.typed_score),
                s.decompiled_loops,
                s.source_loops,
                s.decompiled_branches,
                s.source_branches,
                s.gotos,
            );
        }
        for f in failed {
            let _ = writeln!(
                out,
                "    not decompiled: {} {:#x}: {}",
                f.name,
                f.address,
                f.result.as_ref().err().map(String::as_str).unwrap_or("")
            );
        }
    }
    if checked == 0 {
        out.push_str("No functions with source: the binaries need debug information (line tables), and the source files must be found (use -I DIR).\n");
    }
    if !not_checked.is_empty() {
        let _ = writeln!(out, "Not checked ({}):", not_checked.len());
        for msg in not_checked {
            let _ = writeln!(out, "  {msg}");
        }
    }
    Ok(())
}

/// A source file of assembly (MASM's `.asm`, GNU's `.s` and `.S`): its
/// functions' debug information types them `void()` whatever they take.
/// Also the MSVC runtime's ARM64 assembly, put through the preprocessor
/// first (`...\crt\vcruntime\...\arm64\memset.i`: `memset`,
/// `memmove`, `memcmp` counted "3 of 0", about 140 calls of MSVC's
/// `wrong_args`; change 807, `KIRE_ARITY_ASM_I_KEPT`).
fn assembly_source(path: &str) -> bool {
    let p = path.to_ascii_lowercase().replace('\\', "/");
    p.ends_with(".asm")
        || p.ends_with(".s")
        || (p.ends_with(".i") && p.contains("/crt/") && !crate::switches::on("KIRE_ARITY_ASM_I_KEPT"))
}

#[cfg(test)]
mod assembly_tests {
    #[test]
    fn assembly_sources() {
        assert!(super::assembly_source(r"D:\a\_work\1\s\src\vctools\crt\vcruntime\src\string\i386\memset.asm"));
        assert!(super::assembly_source("crypto/bn/x86_64-mont.s"));
        assert!(super::assembly_source("arch/x86/entry.S"));
        assert!(super::assembly_source(
            r"D:\a\_work\1\s\Intermediate\crt\vcruntime\build\base\mt\libvcruntime_mt_kernel32.vcxproj\objr\arm64\memset.i"
        ));
        assert!(!super::assembly_source("lua/lgc.i"));
        assert!(!super::assembly_source("sqlite3.c"));
        assert!(!super::assembly_source("src/main.rs"));
    }
}
