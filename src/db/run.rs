//! Running functions of a project's binary (`decompile::emulate`): calls
//! in order on one machine, with buffers and strings set up for them, and
//! what each returns, what they write and what they print. The API's
//! `binary/ID/run?spec=JSON` and `function/ID/run?args=JSON`, MCP's
//! `run_function`, the command line's `db PROJECT run`.
//!
//! A spec:
//! `{"calls": [{"function": "MyCustomRandom::MyCustomRandom", "args":
//! [{"buffer": "rng"}, 5]}, {"function": "GetRandomNumber", "args":
//! [{"buffer": "rng"}, 0, 127]}], "buffers": {"rng": {"size": 1024}},
//! "max_steps": 1000000}`. An argument is a number (an integer; one with
//! a fraction a double), `{"int": N}`, `{"double": X}`, `{"float": X}`,
//! `{"string": "text"}` (put in memory, its address passed), `{"buffer":
//! "name"}` (one of `buffers`, its address passed) or `{"pointer":
//! "0x1234"}`. A buffer is `{"size": N}`, with `"hex": "00ff.."` or
//! `"fill": B` for what it starts with. `"stdin": "text"` is what the
//! `read` system call reads. The libraries of the project the binary's
//! imports lead to are loaded with it, and run.

use rusqlite::Connection;
use serde_json::{Value, json};

use crate::decompile::emulate::{Arg, Machine};

/// Run what `spec` asks for in binary `binary_id` (None: the binary of the
/// first call's function).
pub fn run(conn: &Connection, binary_id: Option<i64>, spec: &Value) -> Result<Value, String> {
    let none = Vec::new();
    let calls = match spec["calls"].as_array().filter(|c| !c.is_empty()) {
        Some(c) => c,
        None if spec["start"] == "dump" && binary_id.is_some() => &none,
        None => return Err("give calls: [{\"function\": ..., \"args\": [...]}]".into()),
    };
    // The functions: their ids and addresses, all in one binary.
    let mut targets: Vec<(i64, u64, String)> = Vec::new();
    let mut binary = binary_id;
    for c in calls {
        let sel = match &c["function"] {
            Value::String(s) => s.clone(),
            Value::Number(n) => n.to_string(),
            _ => return Err("each call needs a function (a name, id or address)".into()),
        };
        let sel = match binary {
            Some(b) if !sel.contains('!') && sel.parse::<i64>().is_err() => {
                let name: String = conn
                    .query_row("SELECT name FROM binaries WHERE id = ?1", [b], |r| r.get(0))
                    .map_err(|e| e.to_string())?;
                format!("{name}!{sel}")
            }
            _ => sel,
        };
        let id = super::funcs::resolve(conn, &sel)?;
        let (b, address) = super::notes::function_place(conn, id)?;
        match binary {
            Some(x) if x != b => {
                return Err(format!(
                    "{sel} is in binary {b}, not {x}: the calls run in one binary"
                ));
            }
            _ => binary = Some(b),
        }
        let label: String = conn
            .query_row(
                &format!(
                    "SELECT CASE WHEN f.demangled IS NOT NULL AND f.demangled <> {l} THEN f.demangled ELSE {l} END FROM functions f WHERE f.id = ?1",
                    l = super::funcs::label("f")
                ),
                [id],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        targets.push((id, address, label));
    }
    let binary = binary.ok_or("no binary")?;
    let (path, sha): (String, String) = conn
        .query_row(
            "SELECT path, sha256 FROM binaries WHERE id = ?1",
            [binary],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|e| e.to_string())?;
    let (names, sized) = super::serve::binary_names(conn, binary).map_err(|e| e.1)?;
    let known = super::funcs::known_summaries(conn, binary);
    let user = super::decls::load(conn, binary)?;
    let max_steps = spec["max_steps"]
        .as_u64()
        .unwrap_or(2_000_000)
        .clamp(1, 100_000_000);
    // The libraries of the project its imports lead to, and theirs: their
    // bytes (the binary itself first, by id), and those that couldn't be.
    let mut order: Vec<i64> = vec![binary];
    let mut libs: Vec<(i64, String, String, Vec<u8>)> = Vec::new();
    let mut not_loaded: Vec<String> = Vec::new();
    let mut k = 0;
    while k < order.len() && order.len() < 64 {
        let b = order[k];
        k += 1;
        let next: Vec<i64> = conn
            .prepare(
                "SELECT DISTINCT resolved_binary_id FROM imports WHERE binary_id = ?1 AND resolved_binary_id IS NOT NULL
                 UNION SELECT DISTINCT resolved_id FROM dependencies WHERE binary_id = ?1 AND resolved_id IS NOT NULL",
            )
            .and_then(|mut st| st.query_map([b], |r| r.get(0))?.collect::<Result<Vec<i64>, _>>())
            .unwrap_or_default();
        for n in next {
            if order.contains(&n) {
                continue;
            }
            order.push(n);
            let (lp, ls, lname): (String, String, String) = conn
                .query_row(
                    "SELECT path, sha256, name FROM binaries WHERE id = ?1",
                    [n],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .map_err(|e| e.to_string())?;
            match super::funcs::load_binary(&lp, &ls) {
                Ok(l) => libs.push((n, lname, ls, crate::link::linked(&l.data).into_owned())),
                Err(e) => not_loaded.push(format!("{lname}: {e}")),
            }
        }
    }
    let stdin = spec["stdin"].as_str().unwrap_or("").as_bytes().to_vec();
    super::funcs::with_binary(&path, &sha, |obj, _, _| {
        // Dalvik DEX: run pure bytecode methods (string decryptors, `<clinit>`, helpers)
        // in Kire's sandboxed `dex::emulate::DalvikVm`.
        if let Some(dex) = obj.dex() {
            use crate::dex::emulate::{DalvikVal, DalvikVm};
            let mut vm = DalvikVm::new(dex);
            vm.max_steps = max_steps;
            let mut results = Vec::new();
            for (c, (id, address, label)) in calls.iter().zip(&targets) {
                let mut dargs = Vec::new();
                for a in c["args"].as_array().into_iter().flatten() {
                    dargs.push(dalvik_argument(a)?);
                }
                let r = vm.call_va(*address, &dargs);
                let mut v = json!({
                    "function_id": id,
                    "function": label,
                    "address": format!("{address:x}"),
                    "args": c["args"].clone(),
                    "steps": r.steps,
                });
                if let Some(why) = &r.stopped {
                    v["stopped"] = json!(why);
                } else {
                    v["returned"] = match &r.returned {
                        DalvikVal::Void => json!({ "kind": "void" }),
                        DalvikVal::Null => json!({ "kind": "null" }),
                        DalvikVal::Int(n) => json!({ "int": n, "int32": n, "hex": format!("0x{:x}", *n as u32) }),
                        DalvikVal::Long(n) => json!({ "int": n, "int64": n, "hex": format!("0x{:x}", *n as u64) }),
                        DalvikVal::Float(f) => json!({ "float": f }),
                        DalvikVal::Double(f) => json!({ "float": f }),
                        DalvikVal::String(s) | DalvikVal::StringBuilder(s) => {
                            json!({ "kind": "String", "string": s })
                        }
                        DalvikVal::ByteArray(b) => json!({
                            "kind": "byte[]",
                            "length": b.len(),
                            "hex": b.iter().take(512).map(|x| format!("{x:02x}")).collect::<String>(),
                            "utf8": std::str::from_utf8(b).ok(),
                        }),
                        DalvikVal::CharArray(c) => json!({
                            "kind": "char[]",
                            "length": c.len(),
                            "string": String::from_utf16_lossy(c),
                        }),
                        DalvikVal::IntArray(a) => json!({
                            "kind": "int[]",
                            "length": a.len(),
                            "values": &a[..a.len().min(256)],
                        }),
                        DalvikVal::Object(cls) => json!({ "kind": "object", "class": cls }),
                    };
                }
                let stopped = r.stopped.is_some();
                results.push(v);
                if stopped {
                    break;
                }
            }
            return Ok(json!({
                "binary_id": binary,
                "steps": vm.total_steps,
                "results": results,
                "buffers": [],
                "data_written": [],
                "data_runs": 0,
                "called": vm.calls.iter().map(|(n, k)| json!({ "function": n, "times": k })).collect::<Vec<_>>(),
                "output": "",
                "libraries": [],
                "not_loaded": [],
            }));
        }
        let names2 = names.clone();
        let ctx = crate::decompile::context_with(
            obj,
            Box::new(move |a| names2.get(&a).cloned()),
            sized.clone(),
        );
        super::funcs::apply_known(&ctx, known);
        super::decls::apply(&ctx, &user);
        // The libraries parsed, those of another architecture left out.
        let mut lib_objs: Vec<(i64, String, crate::model::Obj)> = Vec::new();
        for (id, name, lsha, bytes) in &libs {
            match crate::model::Obj::parse(name, bytes) {
                Ok(o) if o.arch == obj.arch => {
                    let exts = super::store::read_riscv_exts_conn(conn, lsha);
                    o.apply_riscv_ext_options(&exts);
                    lib_objs.push((*id, name.clone(), o));
                }
                Ok(_) => not_loaded.push(format!("{name}: another architecture")),
                Err(e) => not_loaded.push(format!("{name}: {e}")),
            }
        }
        let mut m = Machine::with_libraries(
            obj,
            &ctx,
            lib_objs.iter().map(|(_, n, o)| (o, n.clone())).collect(),
        )?;
        m.max_steps = max_steps;
        m.unset_flags_clear = true;
        m.stdin = stdin.clone();
        // The project's links of each one's imports to the exports giving
        // them: (module, name) -> (module, address in its file).
        let ids: Vec<i64> = std::iter::once(binary)
            .chain(lib_objs.iter().map(|x| x.0))
            .collect();
        let mut resolve: std::collections::HashMap<(usize, String), (usize, u64)> =
            Default::default();
        for (k, b) in ids.iter().enumerate() {
            let rows: Vec<(String, i64, i64)> = conn
                .prepare(
                    "SELECT i.name, i.resolved_binary_id, s.address FROM imports i JOIN symbols s ON s.id = i.resolved_symbol_id WHERE i.binary_id = ?1",
                )
                .and_then(|mut st| {
                    st.query_map([b], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                        .collect::<Result<Vec<_>, _>>()
                })
                .unwrap_or_default();
            for (name, rb, addr) in rows {
                if let Some(j) = ids.iter().position(|x| *x == rb) {
                    resolve.insert((k, name), (j, addr as u64));
                }
            }
        }
        m.link(&resolve)?;
        if obj.format_name.starts_with("pe") {
            m.map_headers();
            if crate::unpack::is_pe_driver(obj) {
                let _ = m.windows_kernel_driver();
            } else {
                let _ = m.windows_kernel32();
                let _ = m.windows_blocks();
            }
        } else if obj.is_elf() {
            m.map_segments();
        }
        let targets: Vec<(Option<i64>, u64, String)> =
            targets.iter().map(|(i, a, l)| (Some(*i), *a, l.clone())).collect();
        let mut v = execute(&mut m, &ctx, calls, &targets, spec)?;
        let loaded: Vec<Value> = m
            .loaded()
            .into_iter()
            .map(|(n, a)| json!({ "library": n, "address": format!("{a:x}") }))
            .collect();
        // Side by side (`against`): the same calls to the functions of the
        // same names in an object file (compiled from the decompiled code,
        // or yours), laid out beside the binary on a machine of their own,
        // the names it only uses given the binary's functions and globals;
        // then what differs.
        if let Some(file) = spec["against"].as_str().filter(|_| !crate::switches::on("KIRE_RUN_AGAINST_OFF")) {
            let data = std::fs::read(file).map_err(|e| format!("{file}: {e}"))?;
            // Right after the binary's image: its calls reach the binary's
            // functions (AArch64's `bl` within 128 MB, x86-64's within 2
            // GB), and code compiled without -fPIC holds 32-bit addresses.
            let image_end = obj
                .sections
                .iter()
                .filter(|s| s.alloc && s.size > 0)
                .map(|s| s.vma + s.size)
                .max()
                .unwrap_or(0);
            let base: u64 = (image_end + 0x1ffff) & !0xffff;
            let mut by_name: std::collections::HashMap<String, u64> = Default::default();
            for (a, n) in names.iter() {
                by_name.entry(n.clone()).or_insert(*a);
            }
            for (a, _, n) in &sized {
                by_name.entry(n.clone()).or_insert(*a);
            }
            let find = |n: &str| -> Option<u64> {
                by_name
                    .get(n)
                    .or_else(|| by_name.get(&format!("{n}@plt")))
                    .copied()
                    .or_else(|| {
                        let h = n.strip_prefix("sub_").or_else(|| n.strip_prefix("g_"))?;
                        u64::from_str_radix(h, 16).ok()
                    })
            };
            let linked = crate::objlink::link_with(&data, base, &find).map_err(|e| format!("{file}: {e}"))?;
            let aobj = crate::model::Obj::parse(file, &linked).map_err(|e| format!("{file}: {e}"))?;
            let mut theirs: std::collections::HashMap<String, u64> = Default::default();
            if let Some(f) = aobj.file.as_ref() {
                use object::{Object, ObjectSymbol};
                for sym in f.symbols() {
                    if sym.kind() == object::SymbolKind::Text
                        && sym.section_index().is_some()
                        && let Ok(n) = sym.name()
                    {
                        theirs.insert(n.to_string(), sym.address());
                    }
                }
            }
            let mut tb = Vec::new();
            for (c, (_, _, label)) in calls.iter().zip(&targets) {
                let n = c["against"].as_str().unwrap_or(label);
                let a = theirs
                    .get(n)
                    .ok_or_else(|| format!("{file} has no function {n} (give the call an \"against\": NAME)"))?;
                tb.push((None, *a, n.to_string()));
            }
            let mut mb = Machine::with_libraries(
                obj,
                &ctx,
                lib_objs.iter().map(|(_, n, o)| (o, n.clone())).collect(),
            )?;
            mb.max_steps = max_steps;
            mb.stdin = stdin.clone();
            mb.add_fixed(&aobj, file.to_string())?;
            mb.link(&resolve)?;
            let vb = execute(&mut mb, &ctx, calls, &tb, spec)?;
            let differences = compare(&v, &vb);
            v["against"] = json!({
                "file": file,
                "same": differences.is_empty(),
                "differences": differences,
                "results": vb["results"],
                "buffers": vb["buffers"],
                "called": vb["called"],
                "output": vb["output"],
            });
        }
        v["binary_id"] = json!(binary);
        v["libraries"] = json!(loaded);
        v["not_loaded"] = json!(not_loaded);
        Ok(v)
    })
}

/// A call's function: its id where it has one, address and name.
type Target = (Option<i64>, u64, String);

/// The calls of a spec run on a machine set up for them (`targets`: each
/// call's function id where it has one, address and name): the buffers
/// made, each call's result, what the buffers hold after, the binary's
/// memory written, the functions called, what was printed. Shared by a
/// project's `run` and `--run` of a file (`runcode`).
/// Apply embedded/router emulator options from `spec`:
/// - `embedded`: bool (enables MIPS `kseg0`/`kseg1` aliasing)
/// - `kseg_alias`: bool (explicit override for MIPS `kseg0`/`kseg1` aliasing)
/// - `ram`: `[{ "address": "0x...", "size": N }]` (extra writable SRAM/RAM regions)
/// - `mmio`: `[{ "address": "0x...", "size": N, "kind": "uart"|"const"|"scratch", ... }]`
fn apply_embedded_spec(m: &mut Machine, spec: &Value) -> Result<(), String> {
    use crate::decompile::emulate::{MmioKind, MmioRange};

    let parse_u64 = |v: &Value| -> Option<u64> {
        if let Some(n) = v.as_u64() {
            return Some(n);
        }
        let s = v.as_str()?.trim();
        if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
            u64::from_str_radix(h, 16).ok()
        } else {
            s.parse::<u64>().ok()
        }
    };

    if spec["embedded"].as_bool() == Some(true) {
        m.mips_kseg_alias = true;
    }
    if let Some(b) = spec["kseg_alias"].as_bool() {
        m.mips_kseg_alias = b;
    }
    if let Some(vb) = parse_u64(&spec["vector_base"]) {
        m.arm_vector_base = Some(vb);
    }
    if let Some(rams) = spec["ram"].as_array() {
        for r in rams {
            let addr = parse_u64(&r["address"]).ok_or("ram entry missing valid `address`")?;
            let size = parse_u64(&r["size"]).unwrap_or(0x10000);
            m.map_ram(addr, size);
        }
    }
    if let Some(mmios) = spec["mmio"].as_array() {
        for entry in mmios {
            let start = parse_u64(&entry["address"]).ok_or("mmio entry missing valid `address`")?;
            let size = parse_u64(&entry["size"]).unwrap_or(0x100);
            let kind = match entry["kind"].as_str().unwrap_or("scratch") {
                "uart" => MmioKind::Uart {
                    tx_offset: parse_u64(&entry["tx_offset"]).unwrap_or(0),
                    status_offset: parse_u64(&entry["status_offset"]),
                    status_ready: parse_u64(&entry["status_ready"]).unwrap_or(0x60),
                },
                "const" | "timer" => MmioKind::Const {
                    value: parse_u64(&entry["value"]).unwrap_or(0),
                    step: parse_u64(&entry["step"]).unwrap_or(0),
                },
                _ => MmioKind::Scratch,
            };
            m.mmio.push(MmioRange { start, size, kind });
        }
    }
    Ok(())
}

pub fn execute(
    m: &mut Machine,
    ctx: &crate::decompile::Ctx,
    calls: &[Value],
    targets: &[(Option<i64>, u64, String)],
    spec: &Value,
) -> Result<Value, String> {
    apply_embedded_spec(m, spec)?;
    // Memory dumps first (`"dumps": [{"core": PATH}, {"minidump": PATH},
    // {"file": PATH, "address": "0x..."}]`): their memory as the run's,
    // and the registers of the last that has a thread's, for `"start":
    // "dump"`.
    let mut dumps = Vec::new();
    let mut thread: Option<crate::dumps::Dump> = None;
    if !crate::switches::on("KIRE_RUN_DUMPS_OFF") {
        for e in spec["dumps"].as_array().into_iter().flatten() {
            let d = crate::dumps::read(e, m.arch())?;
            for (a, bytes) in &d.regions {
                m.load_dump(*a, bytes)?;
            }
            dumps.push(json!({ "what": d.what, "registers": d.regs.len(), "pc": d.pc.map(|p| format!("{p:x}")) }));
            if d.pc.is_some() {
                thread = Some(d);
            }
        }
    }
    let from_dump = spec["start"] == "dump";
    let pseudo = [json!({ "function": "the dump's thread", "args": [] })];
    let (calls, targets): (&[Value], Vec<Target>) = if from_dump {
        let t = thread.as_ref().ok_or("start: dump needs a dump with a thread's registers (a core file or a minidump)")?;
        let pc = t.pc.unwrap_or(0);
        for (n, v) in &t.regs {
            m.set_named(n, *v);
        }
        (&pseudo, vec![(None, pc, format!("the dump's thread at 0x{pc:x}"))])
    } else {
        (calls, targets.to_vec())
    };
    let targets = &targets;
    // The buffers, by name: address, size, and what they started with.
    let mut buffers: Vec<(String, u64, u64, Vec<u8>)> = Vec::new();
    if let Some(bs) = spec["buffers"].as_object() {
        for (name, b) in bs {
            let size = b["size"].as_u64().unwrap_or(256).min(1 << 24);
            let mut init = vec![b["fill"].as_u64().unwrap_or(0) as u8; size as usize];
            if let Some(h) = b["hex"].as_str() {
                let bytes =
                    hex(h).ok_or_else(|| format!("buffer {name}: hex isn't hexadecimal"))?;
                for (i, x) in bytes.into_iter().take(size as usize).enumerate() {
                    init[i] = x;
                }
            }
            let a = m.alloc(size)?;
            m.write(a, &init)?;
            buffers.push((name.clone(), a, size, init));
        }
    }
    // Stepping: `"pause": {"after": N}` stops before instruction N of the
    // whole run; `{"at": ["0x401020", ...], "from": N}` at the first of
    // those reached after instruction N. The state there comes back.
    let pause = &spec["pause"];
    let hexnum = |v: &Value| -> Option<u64> {
        match v {
            Value::Number(n) => n.as_u64(),
            Value::String(s) => u64::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok(),
            _ => None,
        }
    };
    if !pause.is_null() {
        m.pause_after = pause["after"].as_u64();
        m.pause_at = pause["at"].as_array().into_iter().flatten().filter_map(hexnum).collect();
        m.pause_from = pause["from"].as_u64().unwrap_or(0);
    }
    let init_regs: Vec<(String, u64)> = spec["regs"]
        .as_object()
        .map(|o| {
            o.iter()
                .filter_map(|(k, v)| {
                    let n = match v {
                        Value::Number(x) => x.as_u64().or_else(|| x.as_i64().map(|i| i as u64)),
                        Value::String(s) => {
                            let s = s.trim();
                            if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                                u64::from_str_radix(h, 16).ok()
                            } else {
                                s.parse::<u64>()
                                    .ok()
                                    .or_else(|| s.parse::<i64>().ok().map(|i| i as u64))
                                    .or_else(|| u64::from_str_radix(s, 16).ok())
                            }
                        }
                        _ => None,
                    }?;
                    Some((k.trim().to_ascii_lowercase(), n))
                })
                .collect()
        })
        .unwrap_or_default();
    let mut paused: Option<Value> = None;
    let mut results = Vec::new();
    for (c, (id, address, label)) in calls.iter().zip(targets) {
        let mut args = Vec::new();
        for a in c["args"].as_array().into_iter().flatten() {
            args.push(argument(m, a, &buffers)?);
        }
        let r = if from_dump {
            m.start_from(*address, thread.as_ref().and_then(|t| t.flags))
        } else {
            m.call_with_regs(*address, &args, &init_regs)
        };
        let mut v = json!({
            "function_id": id, "function": label, "address": format!("{address:x}"),
            "args": c["args"].clone(), "steps": r.steps,
        });
        if let Some(pc) = r.paused.filter(|_| !pause.is_null()) {
            v["paused"] = json!(true);
            let mut st = m.state(pc);
            st["call"] = json!(results.len() + 1);
            paused = Some(st);
            results.push(v);
            break;
        }
        match &r.stop {
            Some(why) => {
                v["stopped"] = json!(why);
                v["at"] = json!(r.at.map(|a| format!("{a:x}")));
                if let Some(a) = r.at {
                    v["at_name"] = json!(m.name_of(a).or_else(|| where_is(ctx, a)));
                }
            }
            None if r.exit.is_some() => {
                v["exited"] = json!(r.exit);
            }
            None => {
                let int32 = r.ret_int as u32 as i32;
                v["returned"] = json!({
                    "int": r.ret_int as i64, "int32": int32, "hex": format!("0x{:x}", r.ret_int),
                });
                // A 64-bit number from 32-bit code, its prototype says
                // (`long long`): both halves, r1:r0, edx:eax or MIPS's
                // v0 and v1, as one.
                if let Some(hi) = r.ret_hi
                    && !crate::switches::on("KIRE_RUN_PAIR_RESULT_OFF")
                    && crate::decompile::returns_int64(ctx, *address)
                {
                    let full = (hi << 32) | (r.ret_lo.unwrap_or(r.ret_int) & 0xffff_ffff);
                    v["returned"]["int64"] = json!(full as i64);
                    v["returned"]["hex"] = json!(format!("0x{full:x}"));
                }
                // (Where the function is known not to return a float,
                // what xmm0 holds is left out.)
                if let Some(f) = r.ret_float
                    && crate::decompile::returns_float(ctx, *address) != Some(false)
                {
                    v["returned"]["float"] = json!(f);
                }
                // If the return value is a managed JNI object handle (jstring, jbyteArray, etc.),
                // decode its contents alongside the raw handle.
                if let Some(jobj) = m.jni_object(r.ret_int) {
                    use crate::decompile::jni::JniObj;
                    v["returned"]["jni"] = match jobj {
                        JniObj::String(s) => json!({ "kind": "jstring", "text": s }),
                        JniObj::ByteArray(b) => json!({
                            "kind": "jbyteArray",
                            "length": b.len(),
                            "hex": b.iter().take(512).map(|x| format!("{x:02x}")).collect::<String>(),
                            "utf8": std::str::from_utf8(b).ok(),
                        }),
                        JniObj::IntArray(vals) => json!({
                            "kind": "jintArray",
                            "length": vals.len(),
                            "values": &vals[..vals.len().min(256)],
                        }),
                        JniObj::Class(c) => json!({ "kind": "jclass", "name": c }),
                        JniObj::DirectBuffer { addr, capacity } => json!({
                            "kind": "DirectByteBuffer",
                            "address": format!("{addr:x}"),
                            "capacity": capacity,
                        }),
                        JniObj::Object(c) => json!({ "kind": "jobject", "class": c }),
                    };
                }
                // A pointer to memory: what is there (a string, as one).
                if r.ret_int >= 0x1000
                    && !crate::switches::on("KIRE_RUN_POINTS_TO_OFF")
                    && let Ok(b) = m.read(r.ret_int, 64)
                {
                    let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
                    let text = n >= 2
                        && b[..n].iter().all(|&c| c == b'\t' || c == b'\n' || (0x20..0x7f).contains(&c));
                    v["returned"]["points_to"] = json!({
                        "hex": b[..32].iter().map(|x| format!("{x:02x}")).collect::<String>(),
                        "string": text.then(|| String::from_utf8_lossy(&b[..n]).into_owned()),
                    });
                }
            }
        }
        let stopped = r.stop.is_some();
        results.push(v);
        if stopped {
            break;
        }
    }
    // What the buffers hold now.
    let mut bufs = Vec::new();
    for (name, a, size, init) in &buffers {
        let now = m.read(*a, *size as usize)?;
        let changed = now.iter().zip(init).filter(|(x, y)| x != y).count();
        let shown = now.len().min(512);
        bufs.push(json!({
            "name": name, "address": format!("{a:x}"), "size": size, "changed": changed,
            "hex": now[..shown].iter().map(|b| format!("{b:02x}")).collect::<String>(),
        }));
    }
    // The binary's own memory written: by run of bytes.
    let mut runs: Vec<(u64, u64)> = Vec::new();
    for &a in &m.written {
        match runs.last_mut() {
            Some((_, e)) if *e == a => *e += 1,
            _ => runs.push((a, a + 1)),
        }
    }
    let mut writes = Vec::new();
    for (s, e) in runs.iter().take(64) {
        let n = (e - s).min(64) as usize;
        let now = m.read(*s, n)?;
        writes.push(json!({
            "address": format!("{s:x}"), "size": e - s, "name": where_is(ctx, *s),
            "hex": now.iter().map(|b| format!("{b:02x}")).collect::<String>(),
        }));
    }
    // Memory asked to be shown (the emulator page's memory view).
    let mut shown = Vec::new();
    for s in spec["show_memory"].as_array().into_iter().flatten() {
        let (Some(a), n) = (hexnum(&s["address"]), s["size"].as_u64().unwrap_or(256).min(4096)) else {
            continue;
        };
        let bytes = m.read(a, n as usize).ok();
        shown.push(json!({
            "address": format!("{a:x}"), "size": n,
            "hex": bytes.map(|b| b.iter().map(|x| format!("{x:02x}")).collect::<String>()),
        }));
    }
    let mut out = json!({
        "dumps": dumps,
        "paused": paused, "memory": shown, "steps": m.total_steps,
        "results": results, "buffers": bufs,
        "data_written": writes, "data_runs": runs.len(),
        "called": m.calls.iter().map(|(n, k)| json!({ "function": n, "times": k })).collect::<Vec<_>>(),
        "output": m.output,
    });
    if !m.jni_registered_natives().is_empty() {
        out["jni_registered_natives"] = json!(
            m.jni_registered_natives()
                .iter()
                .map(|rn| json!({
                    "class": rn.class_name,
                    "name": rn.name,
                    "signature": rn.signature,
                    "address": format!("{:x}", rn.fn_va),
                }))
                .collect::<Vec<_>>()
        );
    }
    if let Some((cls, msg)) = m.jni.as_ref().and_then(|j| j.exception.as_ref()) {
        out["jni_exception"] = json!({ "class": cls, "message": msg });
    }
    Ok(out)
}

/// What differs between two runs of the same calls (`against`): each
/// call's result (a pointer by what it points to), how it ended, the
/// buffers, the binary's data written, the functions called (`@plt` left
/// out), what was printed.
fn compare(a: &Value, b: &Value) -> Vec<String> {
    let mut d = Vec::new();
    let empty = Vec::new();
    let ra = a["results"].as_array().unwrap_or(&empty);
    let rb = b["results"].as_array().unwrap_or(&empty);
    for (k, (x, y)) in ra.iter().zip(rb).enumerate() {
        let name = x["function"].as_str().unwrap_or("?");
        let end = |r: &Value| {
            if let Some(s) = r["stopped"].as_str() {
                format!("stopped: {s}")
            } else if let Some(c) = r["exited"].as_i64() {
                format!("exited with {c}")
            } else {
                "returned".to_string()
            }
        };
        let (ex, ey) = (end(x), end(y));
        if ex != ey {
            d.push(format!("call {} ({name}): the binary's {ex}, the other's {ey}", k + 1));
            continue;
        }
        if ex != "returned" {
            continue;
        }
        let (px, py) = (&x["returned"]["points_to"], &y["returned"]["points_to"]);
        let same_int = x["returned"]["int"] == y["returned"]["int"];
        let same_target = !px.is_null() && px == py;
        if !same_int && !same_target {
            d.push(format!(
                "call {} ({name}): returned {} in the binary, {} in the other",
                k + 1,
                x["returned"]["hex"].as_str().unwrap_or("?"),
                y["returned"]["hex"].as_str().unwrap_or("?")
            ));
        } else if !px.is_null() && !py.is_null() && px != py {
            d.push(format!("call {} ({name}): what the result points to differs", k + 1));
        }
        if let (Some(f), Some(g)) = (x["returned"]["float"].as_f64(), y["returned"]["float"].as_f64())
            && f.to_bits() != g.to_bits()
            && !(f.is_nan() && g.is_nan())
        {
            d.push(format!("call {} ({name}): float {f} in the binary, {g} in the other", k + 1));
        }
    }
    if ra.len() != rb.len() {
        d.push(format!("{} calls ran in the binary, {} in the other", ra.len(), rb.len()));
    }
    for (x, y) in a["buffers"].as_array().unwrap_or(&empty).iter().zip(b["buffers"].as_array().unwrap_or(&empty)) {
        if x["hex"] != y["hex"] {
            let (hx, hy) = (x["hex"].as_str().unwrap_or(""), y["hex"].as_str().unwrap_or(""));
            let at = hx.as_bytes().chunks(2).zip(hy.as_bytes().chunks(2)).position(|(p, q)| p != q).unwrap_or(0);
            d.push(format!("buffer {}: differs from byte {at}", x["name"].as_str().unwrap_or("?")));
        }
    }
    let writes = |v: &Value| -> Vec<(String, String)> {
        v["data_written"]
            .as_array()
            .unwrap_or(&empty)
            .iter()
            .map(|w| (w["address"].as_str().unwrap_or("").to_string(), w["hex"].as_str().unwrap_or("").to_string()))
            .collect()
    };
    if writes(a) != writes(b) {
        d.push("the binary's data written differs".to_string());
    }
    let called = |v: &Value| -> std::collections::BTreeMap<String, i64> {
        let mut m = std::collections::BTreeMap::new();
        for c in v["called"].as_array().unwrap_or(&empty) {
            let n = c["function"].as_str().unwrap_or("");
            let n = n.split('@').next().unwrap_or(n).to_string();
            *m.entry(n).or_insert(0) += c["times"].as_i64().unwrap_or(0);
        }
        m
    };
    let (ca, cb) = (called(a), called(b));
    if ca != cb {
        let show = |m: &std::collections::BTreeMap<String, i64>| {
            m.iter().map(|(n, k)| format!("{n} ({k}x)")).collect::<Vec<_>>().join(", ")
        };
        d.push(format!("called: {} in the binary, {} in the other", show(&ca), show(&cb)));
    }
    if a["output"] != b["output"] {
        d.push("what was printed differs".to_string());
    }
    d
}

fn hex(s: &str) -> Option<Vec<u8>> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

fn dalvik_argument(a: &Value) -> Result<crate::dex::emulate::DalvikVal, String> {
    use crate::dex::emulate::DalvikVal;
    Ok(match a {
        Value::Null => DalvikVal::Null,
        Value::Bool(b) => DalvikVal::Int(i32::from(*b)),
        Value::String(s) => DalvikVal::String(s.clone()),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                if let Ok(i32v) = i32::try_from(i) {
                    DalvikVal::Int(i32v)
                } else {
                    DalvikVal::Long(i)
                }
            } else {
                DalvikVal::Double(n.as_f64().unwrap_or(0.0))
            }
        }
        Value::Object(o) => {
            if let Some(v) = o.get("int") {
                DalvikVal::Int(v.as_i64().ok_or("int: a number")? as i32)
            } else if let Some(v) = o.get("long") {
                DalvikVal::Long(v.as_i64().ok_or("long: a number")?)
            } else if let Some(v) = o.get("float") {
                DalvikVal::Float(v.as_f64().ok_or("float: a number")? as f32)
            } else if let Some(v) = o.get("double") {
                DalvikVal::Double(v.as_f64().ok_or("double: a number")?)
            } else if let Some(v) = o.get("string").or_else(|| o.get("jstring")) {
                DalvikVal::String(v.as_str().ok_or("string: text")?.to_string())
            } else if let Some(v) = o.get("jbytearray").or_else(|| o.get("bytes")) {
                let h = v.as_str().ok_or("jbytearray: hex string")?;
                DalvikVal::ByteArray(hex(h).ok_or("jbytearray: invalid hex")?)
            } else if let Some(v) = o.get("jbytearray_utf8") {
                DalvikVal::ByteArray(
                    v.as_str()
                        .ok_or("jbytearray_utf8: text")?
                        .as_bytes()
                        .to_vec(),
                )
            } else if let Some(v) = o.get("jintarray") {
                let arr = v.as_array().ok_or("jintarray: array of integers")?;
                let mut vals = Vec::with_capacity(arr.len());
                for item in arr {
                    vals.push(item.as_i64().ok_or("jintarray: integer element")? as i32);
                }
                DalvikVal::IntArray(vals)
            } else {
                return Err(format!("unsupported Dalvik argument {a}"));
            }
        }
        _ => return Err(format!("unsupported Dalvik argument {a}")),
    })
}

/// An argument as the spec gives it.
fn argument(
    m: &mut Machine,
    a: &Value,
    buffers: &[(String, u64, u64, Vec<u8>)],
) -> Result<Arg, String> {
    Ok(match a {
        Value::Number(n) => match n.as_i64() {
            Some(i) => Arg::Int(i),
            None => match n.as_u64() {
                Some(u) => Arg::Int(u as i64),
                None => Arg::Double(n.as_f64().unwrap_or(0.0)),
            },
        },
        Value::Bool(b) => Arg::Int(*b as i64),
        Value::Object(o) => {
            if let Some(v) = o.get("int") {
                Arg::Int(
                    v.as_i64()
                        .or_else(|| v.as_u64().map(|u| u as i64))
                        .ok_or("int: a number")?,
                )
            } else if let Some(v) = o.get("double") {
                Arg::Double(v.as_f64().ok_or("double: a number")?)
            } else if let Some(v) = o.get("float") {
                Arg::Float(v.as_f64().ok_or("float: a number")? as f32)
            } else if let Some(v) = o.get("string") {
                let s = v.as_str().ok_or("string: text")?;
                let mut b = s.as_bytes().to_vec();
                b.push(0);
                let p = m.alloc(b.len() as u64)?;
                m.write(p, &b)?;
                Arg::Int(p as i64)
            } else if let Some(v) = o.get("buffer") {
                let n = v.as_str().ok_or("buffer: its name")?;
                let b = buffers
                    .iter()
                    .find(|b| b.0 == n)
                    .ok_or_else(|| format!("no buffer {n} (give it in buffers)"))?;
                Arg::Int(b.1 as i64)
            } else if o.get("jni_env").and_then(Value::as_bool) == Some(true) {
                let (_, env_ptr) = m.setup_jni()?;
                Arg::Int(env_ptr as i64)
            } else if o.get("jni_vm").and_then(Value::as_bool) == Some(true) {
                let (vm_ptr, _) = m.setup_jni()?;
                Arg::Int(vm_ptr as i64)
            } else if let Some(v) = o.get("jstring") {
                let s = v.as_str().ok_or("jstring: text")?;
                Arg::Int(m.jni_new_string(s)? as i64)
            } else if let Some(v) = o.get("jbytearray") {
                let h = v.as_str().ok_or("jbytearray: hex string")?;
                let bytes = hex(h).ok_or("jbytearray: invalid hex")?;
                Arg::Int(m.jni_new_byte_array(bytes)? as i64)
            } else if let Some(v) = o.get("jbytearray_utf8") {
                let s = v.as_str().ok_or("jbytearray_utf8: text")?;
                Arg::Int(m.jni_new_byte_array(s.as_bytes().to_vec())? as i64)
            } else if let Some(v) = o.get("jintarray") {
                let arr = v.as_array().ok_or("jintarray: array of integers")?;
                let mut vals = Vec::with_capacity(arr.len());
                for item in arr {
                    vals.push(item.as_i64().ok_or("jintarray: integer element")? as i32);
                }
                Arg::Int(m.jni_new_int_array(vals)? as i64)
            } else if let Some(v) = o.get("jclass") {
                let s = v.as_str().ok_or("jclass: internal class name")?;
                Arg::Int(m.jni_intern_class(s)? as i64)
            } else if let Some(v) = o.get("pointer") {
                let t = v
                    .as_str()
                    .map(str::to_string)
                    .unwrap_or_else(|| v.to_string());
                let t = t.trim().trim_start_matches("0x");
                Arg::Int(
                    i64::from_str_radix(t, 16)
                        .map_err(|_| format!("pointer: {t} isn't hexadecimal"))?,
                )
            } else {
                return Err(format!(
                    "an argument {a} isn't one of int, double, float, string, buffer, pointer"
                ));
            }
        }
        _ => return Err(format!("an argument {a} isn't a number or an object")),
    })
}

/// A name for an address: the function or data it is in.
fn where_is(ctx: &crate::decompile::Ctx, a: u64) -> Option<String> {
    if let Some(n) = (ctx.name_at)(a) {
        return Some(n);
    }
    (ctx.inside)(a).map(|(n, off)| format!("{n}+0x{off:x}"))
}

/// `run` as text.
pub fn run_text(v: &Value) -> String {
    let mut out = String::new();
    for r in v["results"].as_array().into_iter().flatten() {
        let f = r["function"].as_str().unwrap_or("");
        if f.starts_with("the dump's thread") {
            out.push_str(f);
        } else {
            out.push_str(&format!(
            "{}({})",
            f,
            r["args"]
                .as_array()
                .map(|a| a
                    .iter()
                    .map(|x| x.to_string())
                    .collect::<Vec<_>>()
                    .join(", "))
                .unwrap_or_default()
        ));
        }
        if r["paused"] == true {
            out.push_str(&format!(": paused after {} steps\n", r["steps"]));
        } else if let Some(c) = r["exited"].as_i64() {
            out.push_str(&format!(": exited with {c} after {} steps\n", r["steps"]));
        } else if let Some(s) = r["stopped"].as_str() {
            out.push_str(&format!(
                ": stopped after {} steps at {}{}: {s}\n",
                r["steps"],
                r["at"].as_str().unwrap_or("?"),
                r["at_name"]
                    .as_str()
                    .map(|n| format!(" ({n})"))
                    .unwrap_or_default()
            ));
        } else {
            let ret = &r["returned"];
            out.push_str(&format!(
                " = {} ({}){}{} after {} steps\n",
                if ret["int64"].is_null() { &ret["int32"] } else { &ret["int64"] },
                ret["hex"].as_str().unwrap_or(""),
                ret["float"]
                    .as_f64()
                    .map(|f| format!(", float {f}"))
                    .unwrap_or_default(),
                ret["points_to"]["string"]
                    .as_str()
                    .map(|s| format!(", pointing to {}", serde_json::to_string(s).unwrap_or_default()))
                    .unwrap_or_default(),
                r["steps"]
            ));
        }
    }
    for d in v["dumps"].as_array().into_iter().flatten() {
        out.push_str(&format!("dump loaded: {}{}\n", d["what"].as_str().unwrap_or(""),
            d["pc"].as_str().map(|p| format!(", its thread at {p}")).unwrap_or_default()));
    }
    if let Some(st) = v["paused"].as_object() {
        out.push_str(&format!(
            "\npaused before instruction {} at {}{}: {}\n",
            st["step"].as_u64().unwrap_or(0) + 1,
            st["pc"].as_str().unwrap_or("?"),
            st["function"].as_str().map(|f| format!(" ({f})")).unwrap_or_default(),
            st["instruction"].as_str().unwrap_or("?")
        ));
        let regs: Vec<String> = st["registers"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|r| format!("{}={}", r["name"].as_str().unwrap_or(""), r["hex"].as_str().unwrap_or("")))
            .collect();
        for line in regs.chunks(6) {
            out.push_str(&format!("  {}\n", line.join(" ")));
        }
        if let Some(f) = st["flags"].as_object() {
            out.push_str(&format!(
                "  flags: c={} z={} s={} o={}\n",
                f["c"] == true, f["z"] == true, f["s"] == true, f["o"] == true
            ));
        }
        for x in st["vectors"].as_array().into_iter().flatten() {
            out.push_str(&format!(
                "  {}={}{}\n",
                x["name"].as_str().unwrap_or(""),
                x["hex"].as_str().unwrap_or(""),
                x["float"].as_f64().map(|f| format!(" ({f})")).unwrap_or_default()
            ));
        }
        out.push_str("  stack:\n");
        for s in st["stack"].as_array().into_iter().flatten().take(8) {
            out.push_str(&format!(
                "    {}: {}{}\n",
                s["address"].as_str().unwrap_or(""),
                s["hex"].as_str().unwrap_or(""),
                s["name"].as_str().map(|n| format!(" ({n})")).unwrap_or_default()
            ));
        }
    }
    for mshow in v["memory"].as_array().into_iter().flatten() {
        out.push_str(&format!("\nmemory at {}: {}\n", mshow["address"].as_str().unwrap_or(""), mshow["hex"].as_str().unwrap_or("not set up")));
    }
    let libs: Vec<String> = v["libraries"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|l| {
            format!(
                "{} at {}",
                l["library"].as_str().unwrap_or(""),
                l["address"].as_str().unwrap_or("")
            )
        })
        .collect();
    if !libs.is_empty() {
        out.push_str(&format!("\nlibraries loaded: {}\n", libs.join(", ")));
    }
    for n in v["not_loaded"].as_array().into_iter().flatten() {
        out.push_str(&format!("not loaded: {}\n", n.as_str().unwrap_or("")));
    }
    let called: Vec<String> = v["called"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|c| format!("{} ({}x)", c["function"].as_str().unwrap_or(""), c["times"]))
        .collect();
    if !called.is_empty() {
        out.push_str(&format!("\ncalled: {}\n", called.join(", ")));
    }
    for b in v["buffers"].as_array().into_iter().flatten() {
        out.push_str(&format!(
            "\nbuffer {} at {} ({} bytes, {} changed):\n",
            b["name"].as_str().unwrap_or(""),
            b["address"].as_str().unwrap_or(""),
            b["size"],
            b["changed"]
        ));
        let h = b["hex"].as_str().unwrap_or("");
        // (Rows of zeros left out.)
        let mut skipped = false;
        for (i, chunk) in h.as_bytes().chunks(32).enumerate() {
            if chunk.iter().all(|c| *c == b'0') {
                skipped = true;
                continue;
            }
            if skipped {
                out.push_str("  ...\n");
                skipped = false;
            }
            out.push_str(&format!(
                "  +{:04x}  {}\n",
                i * 16,
                String::from_utf8_lossy(chunk)
                    .as_bytes()
                    .chunks(2)
                    .map(|p| String::from_utf8_lossy(p).to_string())
                    .collect::<Vec<_>>()
                    .join(" ")
            ));
        }
    }
    let w = v["data_written"].as_array().cloned().unwrap_or_default();
    if !w.is_empty() {
        out.push_str(&format!(
            "\nthe binary's data written ({} runs):\n",
            v["data_runs"]
        ));
        for x in w {
            out.push_str(&format!(
                "  {}{} ({} bytes): {}\n",
                x["address"].as_str().unwrap_or(""),
                x["name"]
                    .as_str()
                    .map(|n| format!(" {n}"))
                    .unwrap_or_default(),
                x["size"],
                x["hex"].as_str().unwrap_or("")
            ));
        }
    }
    if let Some(o) = v["output"].as_str().filter(|o| !o.is_empty()) {
        out.push_str(&format!("\noutput:\n{o}"));
        if !o.ends_with('\n') {
            out.push('\n');
        }
    }
    let ag = &v["against"];
    if let Some(file) = ag["file"].as_str() {
        out.push_str(&format!("\nagainst {file}:\n"));
        for r in ag["results"].as_array().into_iter().flatten() {
            let ret = &r["returned"];
            let how = if let Some(s) = r["stopped"].as_str() {
                format!("stopped at {}: {s}", r["at"].as_str().unwrap_or("?"))
            } else if let Some(c) = r["exited"].as_i64() {
                format!("exited with {c}")
            } else {
                format!("= {} ({})", ret["int32"], ret["hex"].as_str().unwrap_or(""))
            };
            out.push_str(&format!("  {} {how}\n", r["function"].as_str().unwrap_or("")));
        }
        if ag["same"] == true {
            out.push_str("  the same: results, buffers, data written, calls and output\n");
        } else {
            out.push_str("  differs:\n");
            for x in ag["differences"].as_array().into_iter().flatten() {
                out.push_str(&format!("    {}\n", x.as_str().unwrap_or("")));
            }
        }
    }
    out
}

/// Emulate an arbitrary assembly snippet or raw hex machine-code bytes without
/// needing a binary in the project database.
pub fn run_asm(spec: &Value) -> Result<Value, String> {
    use crate::model::{Arch, Obj, Section};

    const BASE: u64 = 0x401000;
    let arch_str = spec["arch"].as_str().unwrap_or("x86_64");
    let (arch, bits64, arch_name) = match arch_str {
        "x86_64" | "amd64" | "x64" => (Arch::X86_64, true, "i386:x86-64"),
        "x86" | "i386" | "i686" => (Arch::X86, false, "i386"),
        "aarch64" | "arm64" => (Arch::Aarch64, true, "aarch64"),
        "arm" | "arm32" => (Arch::Arm, false, "arm"),
        "mips" => (Arch::Mips, false, "mips:3000"),
        "riscv64" | "rv64" => (Arch::RiscV64, true, "riscv:rv64"),
        "riscv32" | "rv32" => (Arch::RiscV32, false, "riscv:rv32"),
        other => return Err(format!("unsupported architecture: {other}")),
    };
    let abi = spec["abi"].as_str().unwrap_or("sysv");
    let syntax = spec["syntax"].as_str().unwrap_or("intel");
    let mode = spec["mode"].as_str().unwrap_or("asm");
    let code = spec["code"].as_str().unwrap_or("").trim();
    if code.is_empty() {
        return Err("enter assembly instructions or hex machine-code bytes to emulate".into());
    }
    let bytes = match mode {
        "hex" => parse_hex_code(code)?,
        "asm" => assemble_snippet(arch, syntax, code)?,
        _ => parse_hex_code(code).or_else(|_| assemble_snippet(arch, syntax, code))?,
    };
    if bytes.is_empty() {
        return Err("assembled code is empty".into());
    }
    let format_name = match (arch, abi) {
        (Arch::X86_64, "win64") => "pei-x86-64",
        (Arch::X86, "win64" | "win32") => "pei-i386",
        (Arch::X86_64, _) => "elf64-x86-64",
        (Arch::X86, _) => "elf32-i386",
        (Arch::Aarch64, _) => "elf64-littleaarch64",
        (Arch::Arm, _) => "elf32-littlearm",
        (Arch::Mips, _) => "elf32-tradlittlemips",
        (Arch::RiscV64, _) => "elf64-littleriscv",
        (Arch::RiscV32, _) => "elf32-littleriscv",
        _ => "binary",
    };
    let section = Section {
        index: None,
        name: ".text".into(),
        size: bytes.len() as u64,
        header_size: bytes.len() as u64,
        vma: BASE,
        lma: BASE,
        file_off: 0,
        align_pow: 4,
        flags: ["CONTENTS", "ALLOC", "LOAD", "READONLY", "CODE"]
            .iter()
            .map(|s| s.to_string())
            .collect(),
        contents: true,
        alloc: true,
        code: true,
        data: std::borrow::Cow::Borrowed(&bytes),
    };
    let obj = Obj {
        path: "<snippet>".into(),
        data: &bytes,
        own: None,
        thunks16: Vec::new(),
        file: None,
        sections: vec![section],
        bits64,
        disasm_bits64: std::sync::atomic::AtomicBool::new(bits64),
        pdata: std::sync::OnceLock::new(),
        dotnet: std::sync::OnceLock::new(),
        jvm: std::sync::OnceLock::new(),
        lua: std::sync::OnceLock::new(),
        wasm: std::sync::OnceLock::new(),
        pyc: std::sync::OnceLock::new(),
        dex: std::sync::OnceLock::new(),
        mips_got_calls: std::sync::OnceLock::new(),
        arm_code: std::sync::Mutex::new(None),
        riscv_exts: std::sync::OnceLock::new(),
        machine: Some((arch_name.to_string(), bits64)),
        format_name: format_name.into(),
        arch_name: arch_name.into(),
        arch,
        relocatable: false,
    };
    let ctx = crate::decompile::context_with(&obj, Box::new(|_| None), Default::default());
    let mut m = Machine::with_libraries(&obj, &ctx, Vec::new())?;
    m.max_steps = spec["max_steps"]
        .as_u64()
        .unwrap_or(100_000)
        .clamp(1, 10_000_000);
    m.unset_flags_clear = true;
    m.stdin = spec["stdin"].as_str().unwrap_or("").as_bytes().to_vec();

    let args = spec["args"].as_array().cloned().unwrap_or_default();
    let calls = vec![json!({ "function": "<snippet>", "args": args })];
    let targets: Vec<Target> = vec![(None, BASE, "<snippet>".to_string())];
    let mut v = execute(&mut m, &ctx, &calls, &targets, spec)?;

    // Include assembled hex and instruction listing for the Emulate view.
    let mut assembled_hex = String::with_capacity(bytes.len() * 2);
    for b in &bytes {
        use std::fmt::Write;
        let _ = write!(assembled_hex, "{b:02x}");
    }
    let mut disasm_text = String::new();
    let opts = crate::disasm::DisasmOpts {
        all: false,
        intel: syntax != "att",
        show_raw: true,
        zeros: true,
        start: Some(BASE),
        stop: Some(BASE + bytes.len() as u64),
        relocs: false,
        dyn_relocs: false,
        only: &[],
        symbol: None,
        demangle: false,
        wide: false,
    };
    crate::disasm::disassemble(
        &obj,
        &crate::symbols::SymMap::new(Vec::new(), Default::default(), false),
        &opts,
        None,
        &mut disasm_text,
    );
    let disasm: Vec<Value> = disasm_text
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim_start();
            let (addr, rest) = trimmed.split_once(':')?;
            if addr.is_empty() || !addr.chars().all(|c| c.is_ascii_hexdigit()) {
                return None;
            }
            let rest = rest.trim_start_matches('\t');
            let (raw, text) = match rest.split_once('\t') {
                Some((r, t)) => (r.trim(), t.trim()),
                None => ("", rest.trim()),
            };
            let off = u64::from_str_radix(addr, 16)
                .ok()
                .and_then(|a| a.checked_sub(BASE))
                .map(|o| format!("{o:x}"))
                .unwrap_or_default();
            Some(json!({ "address": addr.to_ascii_lowercase(), "offset": off, "bytes": raw, "text": text }))
        })
        .collect();
    v["arch"] = json!(arch_str);
    v["base"] = json!(format!("{BASE:x}"));
    v["assembled_hex"] = json!(assembled_hex);
    v["disasm"] = json!(disasm);
    Ok(v)
}

/// Parse hex machine code bytes (accepts spaces, commas, `0x` prefixes, and
/// `;` / `//` / `#` line comments).
fn parse_hex_code(s: &str) -> Result<Vec<u8>, String> {
    let mut cleaned = String::new();
    for line in s.lines() {
        let line = line
            .split("//")
            .next()
            .unwrap_or(line)
            .split(';')
            .next()
            .unwrap_or(line)
            .split('#')
            .next()
            .unwrap_or(line);
        for tok in line.split(|c: char| c.is_whitespace() || c == ',' || c == ':') {
            let tok = tok
                .trim()
                .trim_start_matches("0x")
                .trim_start_matches("0X")
                .trim_start_matches("\\x");
            if tok.is_empty() {
                continue;
            }
            if !tok.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(format!("invalid hex byte token: {tok:?}"));
            }
            cleaned.push_str(tok);
        }
    }
    if cleaned.is_empty() {
        return Err("no hex bytes given".into());
    }
    if !cleaned.len().is_multiple_of(2) {
        return Err("odd number of hex digits".into());
    }
    hex(&cleaned).ok_or_else(|| "invalid hexadecimal bytes".into())
}

/// Assemble (or parse hex bytes) without executing, returning the machine code
/// bytes and disassembly listing for the Emulate / defuse.ca view.
pub fn assemble_asm(spec: &Value) -> Result<Value, String> {
    use crate::model::{Arch, Obj, Section};

    let arch_str = spec["arch"].as_str().unwrap_or("x86_64");
    let (arch, bits64, arch_name, format_name) = match arch_str.to_ascii_lowercase().as_str() {
        "x86_64" | "x64" | "amd64" => (Arch::X86_64, true, "i386:x86-64", "elf64-x86-64"),
        "x86" | "i386" | "i686" => (Arch::X86, false, "i386", "elf32-i386"),
        "aarch64" | "arm64" => (Arch::Aarch64, true, "aarch64", "elf64-littleaarch64"),
        "arm" | "arm32" => (Arch::Arm, false, "arm", "elf32-littlearm"),
        "mips" | "mipsel" => (Arch::Mips, false, "mips", "elf32-littlemips"),
        "riscv64" | "rv64" => (Arch::RiscV64, true, "riscv:rv64", "elf64-littleriscv"),
        "riscv32" | "rv32" => (Arch::RiscV32, false, "riscv:rv32", "elf32-littleriscv"),
        other => return Err(format!("unsupported architecture: {other}")),
    };
    let mode = spec["mode"].as_str().unwrap_or("auto");
    let syntax = spec["syntax"].as_str().unwrap_or("intel");
    let code = spec["code"].as_str().ok_or("missing `code`")?;
    let bytes = match mode {
        "hex" => parse_hex_code(code)?,
        "asm" => assemble_snippet(arch, syntax, code)?,
        _ => parse_hex_code(code).or_else(|_| assemble_snippet(arch, syntax, code))?,
    };
    if bytes.is_empty() {
        return Err("assembled code is empty".into());
    }

    const BASE: u64 = 0x40_1000;
    let section = Section {
        index: None,
        name: ".text".into(),
        size: bytes.len() as u64,
        header_size: bytes.len() as u64,
        vma: BASE,
        lma: BASE,
        file_off: 0,
        align_pow: 4,
        flags: ["CONTENTS", "ALLOC", "LOAD", "READONLY", "CODE"]
            .iter()
            .map(|s| s.to_string())
            .collect(),
        contents: true,
        alloc: true,
        code: true,
        data: std::borrow::Cow::Borrowed(&bytes),
    };
    let obj = Obj {
        path: "<asm>".into(),
        data: &bytes,
        own: None,
        thunks16: Vec::new(),
        file: None,
        sections: vec![section],
        bits64,
        disasm_bits64: std::sync::atomic::AtomicBool::new(bits64),
        pdata: std::sync::OnceLock::new(),
        dotnet: std::sync::OnceLock::new(),
        jvm: std::sync::OnceLock::new(),
        lua: std::sync::OnceLock::new(),
        wasm: std::sync::OnceLock::new(),
        pyc: std::sync::OnceLock::new(),
        dex: std::sync::OnceLock::new(),
        mips_got_calls: std::sync::OnceLock::new(),
        arm_code: std::sync::Mutex::new(None),
        riscv_exts: std::sync::OnceLock::new(),
        machine: Some((arch_name.to_string(), bits64)),
        format_name: format_name.into(),
        arch_name: arch_name.into(),
        arch,
        relocatable: false,
    };

    let mut assembled_hex = String::with_capacity(bytes.len() * 2);
    for b in &bytes {
        use std::fmt::Write;
        let _ = write!(assembled_hex, "{b:02x}");
    }
    let mut disasm_text = String::new();
    let opts = crate::disasm::DisasmOpts {
        all: false,
        intel: syntax != "att",
        show_raw: true,
        zeros: true,
        start: Some(BASE),
        stop: Some(BASE + bytes.len() as u64),
        relocs: false,
        dyn_relocs: false,
        only: &[],
        symbol: None,
        demangle: false,
        wide: false,
    };
    crate::disasm::disassemble(
        &obj,
        &crate::symbols::SymMap::new(Vec::new(), Default::default(), false),
        &opts,
        None,
        &mut disasm_text,
    );
    let disasm: Vec<Value> = disasm_text
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim_start();
            let (addr, rest) = trimmed.split_once(':')?;
            if addr.is_empty() || !addr.chars().all(|c| c.is_ascii_hexdigit()) {
                return None;
            }
            let rest = rest.trim_start_matches('\t');
            let (raw, text) = match rest.split_once('\t') {
                Some((r, t)) => (r.trim(), t.trim()),
                None => ("", rest.trim()),
            };
            let off = u64::from_str_radix(addr, 16)
                .ok()
                .and_then(|a| a.checked_sub(BASE))
                .map(|o| format!("{o:x}"))
                .unwrap_or_default();
            Some(json!({ "address": addr.to_ascii_lowercase(), "offset": off, "bytes": raw, "text": text }))
        })
        .collect();

    Ok(json!({
        "arch": arch_str,
        "base": format!("{BASE:x}"),
        "assembled_hex": assembled_hex,
        "byte_count": bytes.len(),
        "disasm": disasm,
    }))
}

/// Assemble an assembly snippet into raw `.text` bytes using Kire's built-in
/// assembler first, falling back to an installed external assembler (`clang`,
/// `gcc`, or `nasm`) only for instructions/directives the built-in assembler
/// does not handle.
fn assemble_snippet(arch: crate::model::Arch, syntax: &str, code: &str) -> Result<Vec<u8>, String> {
    const BASE: u64 = 0x40_1000;
    let builtin_err = match crate::asm::assemble(arch, syntax, code, BASE) {
        Ok(bytes) => return Ok(bytes),
        Err(e) => e,
    };

    use crate::model::Arch;
    use std::io::Write;
    use std::process::{Command, Stdio};

    let tmp_dir = std::env::temp_dir();
    let uniq = format!(
        "kire_asm_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let out_obj = tmp_dir.join(format!("{uniq}.o"));
    let src_file = tmp_dir.join(format!("{uniq}.s"));

    let mut gas_src = String::new();
    if matches!(arch, Arch::X86_64 | Arch::X86) && syntax != "att" {
        gas_src.push_str(".intel_syntax noprefix\n");
    }
    gas_src.push_str(".text\n");
    gas_src.push_str(code);
    gas_src.push('\n');

    let target = match arch {
        Arch::X86_64 => "x86_64-pc-linux-elf",
        Arch::X86 => "i386-pc-linux-elf",
        Arch::Aarch64 => "aarch64-linux-gnu",
        Arch::Arm => "arm-linux-gnueabi",
        Arch::Mips => "mipsel-linux-gnu",
        Arch::RiscV64 => "riscv64-linux-gnu",
        Arch::RiscV32 => "riscv32-linux-gnu",
        _ => return Err("unsupported architecture for assembly".into()),
    };

    let extract_text = |obj_path: &std::path::Path| -> Result<Vec<u8>, String> {
        let data = std::fs::read(obj_path).map_err(|e| format!("read assembled object: {e}"))?;
        let obj = crate::model::Obj::parse("<asm>", &data)?;
        let sec = obj
            .sections
            .iter()
            .find(|s| s.name == ".text" || s.code)
            .ok_or("assembled object has no .text section")?;
        Ok(sec.data.to_vec())
    };

    let mut last_err = None;

    // 1. Try `clang` (cross-assembles all 5 architectures).
    if let Ok(mut child) = Command::new("clang")
        .args(["-x", "assembler", "-c", "-target", target, "-o"])
        .arg(&out_obj)
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(gas_src.as_bytes());
        }
        let out = child.wait_with_output().map_err(|e| e.to_string())?;
        if out.status.success() {
            let res = extract_text(&out_obj);
            let _ = std::fs::remove_file(&out_obj);
            return res;
        }
        let _ = std::fs::remove_file(&out_obj);
        return Err(format!(
            "clang assembler error:\n{}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }

    // 2. Try `gcc` (for x86 / x86_64).
    if matches!(arch, Arch::X86_64 | Arch::X86) {
        let flag = if arch == Arch::X86_64 { "-m64" } else { "-m32" };
        if let Ok(mut child) = Command::new("gcc")
            .args(["-x", "assembler", "-c", flag, "-o"])
            .arg(&out_obj)
            .arg("-")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(gas_src.as_bytes());
            }
            let out = child.wait_with_output().map_err(|e| e.to_string())?;
            if out.status.success() {
                let res = extract_text(&out_obj);
                let _ = std::fs::remove_file(&out_obj);
                return res;
            }
            let _ = std::fs::remove_file(&out_obj);
            return Err(format!(
                "gcc assembler error:\n{}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
    }

    // 3. Try `nasm` (for x86 / x86_64 Intel syntax).
    if matches!(arch, Arch::X86_64 | Arch::X86) && syntax != "att" {
        let mut nasm_src = String::new();
        nasm_src.push_str(if arch == Arch::X86_64 { "bits 64\n" } else { "bits 32\n" });
        nasm_src.push_str(code);
        nasm_src.push('\n');
        if std::fs::write(&src_file, &nasm_src).is_ok()
            && let Ok(out) = Command::new("nasm")
                .args(["-f", "bin", "-o"])
                .arg(&out_obj)
                .arg(&src_file)
                .output()
        {
            let _ = std::fs::remove_file(&src_file);
            if out.status.success() {
                let res = std::fs::read(&out_obj).map_err(|e| e.to_string());
                let _ = std::fs::remove_file(&out_obj);
                return res;
            }
            let _ = std::fs::remove_file(&out_obj);
            last_err = Some(format!(
                "nasm error:\n{}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        let _ = std::fs::remove_file(&src_file);
    }

    Err(last_err.unwrap_or_else(|| format!("Kire assembler: {builtin_err}")))
}

/// Stateful in-memory emulator session so stepping, breakpoints, register
/// edits, and memory reads happen in <1 ms on a live `Machine` instead of
/// reloading the binary and SQLite metadata on every click.
pub mod session {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Mutex, OnceLock, mpsc};

    enum Cmd {
        Step {
            count: u64,
            mem: Option<(String, usize)>,
            reply: mpsc::Sender<Result<Value, String>>,
        },
        Continue {
            breakpoints: Vec<u64>,
            mem: Option<(String, usize)>,
            reply: mpsc::Sender<Result<Value, String>>,
        },
        Back {
            target_step: u64,
            mem: Option<(String, usize)>,
            reply: mpsc::Sender<Result<Value, String>>,
        },
        ReadMemory {
            address: String,
            size: usize,
            reply: mpsc::Sender<Result<Value, String>>,
        },
        WriteReg {
            name: String,
            value: u64,
            reply: mpsc::Sender<Result<Value, String>>,
        },
    }

    struct ActiveSession {
        id: u64,
        tx: mpsc::Sender<Cmd>,
    }

    static ACTIVE: OnceLock<Mutex<Option<ActiveSession>>> = OnceLock::new();
    static NEXT_ID: AtomicU64 = AtomicU64::new(1);

    fn slot() -> &'static Mutex<Option<ActiveSession>> {
        ACTIVE.get_or_init(|| Mutex::new(None))
    }

    fn parse_hex_u64(v: &Value) -> Option<u64> {
        match v {
            Value::Number(x) => x.as_u64().or_else(|| x.as_i64().map(|i| i as u64)),
            Value::String(s) => {
                let s = s.trim();
                u64::from_str_radix(s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s), 16).ok()
            }
            _ => None,
        }
    }

    fn parse_num_u64(v: &Value) -> Option<u64> {
        match v {
            Value::Number(x) => x.as_u64().or_else(|| x.as_i64().map(|i| i as u64)),
            Value::String(s) => {
                let s = s.trim();
                if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                    u64::from_str_radix(h, 16).ok()
                } else {
                    s.parse::<u64>()
                        .ok()
                        .or_else(|| s.parse::<i64>().ok().map(|i| i as u64))
                        .or_else(|| u64::from_str_radix(s, 16).ok())
                }
            }
            _ => None,
        }
    }

    fn parse_regs(v: &Value) -> Vec<(String, u64)> {
        v.as_object()
            .map(|o| {
                o.iter()
                    .filter_map(|(k, val)| {
                        let n = match val {
                            Value::Number(x) => {
                                x.as_u64().or_else(|| x.as_i64().map(|i| i as u64))
                            }
                            Value::String(s) => {
                                let s = s.trim();
                                if let Some(h) =
                                    s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))
                                {
                                    u64::from_str_radix(h, 16).ok()
                                } else {
                                    s.parse::<u64>()
                                        .ok()
                                        .or_else(|| s.parse::<i64>().ok().map(|i| i as u64))
                                        .or_else(|| u64::from_str_radix(s, 16).ok())
                                }
                            }
                            _ => None,
                        }?;
                        Some((k.trim().to_ascii_lowercase(), n))
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    fn parse_mem_req(body: &Value) -> Option<(String, usize)> {
        let m = body.get("memory")?;
        let addr = m["address"].as_str()?.trim();
        if addr.is_empty() {
            return None;
        }
        let size = m["size"].as_u64().unwrap_or(256).clamp(1, 4096) as usize;
        Some((addr.to_string(), size))
    }

    struct SnapCtx<'a> {
        ctx: &'a crate::decompile::Ctx<'a>,
        session_id: u64,
        fn_id: Option<i64>,
        fn_addr: u64,
        fn_label: &'a str,
        args_json: &'a Value,
        extra: &'a Value,
    }

    struct LoopSetup<'a> {
        session_id: u64,
        obj: &'a crate::model::Obj<'a>,
        lib_objs: &'a [(&'a crate::model::Obj<'a>, String)],
        ctx: &'a crate::decompile::Ctx<'a>,
        resolve: &'a std::collections::HashMap<(usize, String), (usize, u64)>,
        fn_id: Option<i64>,
        fn_addr: u64,
        fn_label: String,
        spec: Value,
        pause_first: bool,
        mem_req: Option<(String, usize)>,
        extra: Value,
    }

    /// Snapshot the current `Machine` state into the same JSON shape as `run()`.
    fn build_snapshot(
        m: &mut Machine,
        sc: &SnapCtx,
        last_res: &crate::decompile::emulate::CallResult,
        buffers: &[(String, u64, u64, Vec<u8>)],
        dumps: &[Value],
        mem_req: Option<&(String, usize)>,
    ) -> Value {
        let SnapCtx {
            ctx,
            session_id,
            fn_id,
            fn_addr,
            fn_label,
            args_json,
            extra,
        } = *sc;
        let mut res_v = json!({
            "function_id": fn_id,
            "function": fn_label,
            "address": format!("{fn_addr:x}"),
            "args": args_json,
            "steps": m.total_steps,
        });
        let paused = if let Some(pc) = last_res.paused {
            res_v["paused"] = json!(true);
            let mut st = m.state(pc);
            st["call"] = json!(1);
            Some(st)
        } else {
            match &last_res.stop {
                Some(why) => {
                    res_v["stopped"] = json!(why);
                    res_v["at"] = json!(last_res.at.map(|a| format!("{a:x}")));
                    if let Some(a) = last_res.at {
                        res_v["at_name"] = json!(m.name_of(a).or_else(|| where_is(ctx, a)));
                    }
                }
                None if last_res.exit.is_some() => {
                    res_v["exited"] = json!(last_res.exit);
                }
                None => {
                    let int32 = last_res.ret_int as u32 as i32;
                    res_v["returned"] = json!({
                        "int": last_res.ret_int as i64,
                        "int32": int32,
                        "hex": format!("0x{:x}", last_res.ret_int),
                    });
                    if let Some(f) = last_res.ret_float {
                        res_v["returned"]["float"] = json!(f);
                    }
                    if last_res.ret_int >= 0x1000
                        && let Ok(b) = m.read(last_res.ret_int, 64)
                    {
                        let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
                        let text = n >= 2
                            && b[..n]
                                .iter()
                                .all(|&c| c == b'\t' || c == b'\n' || (0x20..0x7f).contains(&c));
                        res_v["returned"]["points_to"] = json!({
                            "hex": b[..32].iter().map(|x| format!("{x:02x}")).collect::<String>(),
                            "string": text.then(|| String::from_utf8_lossy(&b[..n]).into_owned()),
                        });
                    }
                }
            }
            None
        };

        let mut bufs = Vec::new();
        for (name, a, size, init) in buffers {
            if let Ok(now) = m.read(*a, *size as usize) {
                let changed = now.iter().zip(init).filter(|(x, y)| x != y).count();
                let shown = now.len().min(512);
                bufs.push(json!({
                    "name": name,
                    "address": format!("{a:x}"),
                    "size": size,
                    "changed": changed,
                    "hex": now[..shown].iter().map(|b| format!("{b:02x}")).collect::<String>(),
                }));
            }
        }

        let mut runs: Vec<(u64, u64)> = Vec::new();
        for &a in &m.written {
            match runs.last_mut() {
                Some((_, e)) if *e == a => *e += 1,
                _ => runs.push((a, a + 1)),
            }
        }
        let mut writes = Vec::new();
        for (s, e) in runs.iter().take(64) {
            let n = (e - s).min(64) as usize;
            if let Ok(now) = m.read(*s, n) {
                writes.push(json!({
                    "address": format!("{s:x}"),
                    "size": e - s,
                    "name": where_is(ctx, *s),
                    "hex": now.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                }));
            }
        }

        let mut shown = Vec::new();
        if let Some((addr_str, size)) = mem_req {
            let resolved = if let Some(st) = &paused
                && let Some(reg) = st["registers"]
                    .as_array()
                    .and_then(|arr| {
                        arr.iter()
                            .find(|x| x["name"].as_str() == Some(&addr_str.to_ascii_lowercase()))
                    })
                    .and_then(|x| x["hex"].as_str())
            {
                u64::from_str_radix(reg, 16).ok()
            } else {
                u64::from_str_radix(addr_str.trim_start_matches("0x").trim_start_matches("0X"), 16)
                    .ok()
            };
            if let Some(a) = resolved {
                let bytes = m.read(a, *size).ok();
                shown.push(json!({
                    "address": format!("{a:x}"),
                    "size": size,
                    "hex": bytes.map(|b| b.iter().map(|x| format!("{x:02x}")).collect::<String>()),
                }));
            }
        }

        let mut out = json!({
            "session_id": session_id,
            "dumps": dumps,
            "paused": paused,
            "memory": shown,
            "steps": m.total_steps,
            "results": [res_v],
            "buffers": bufs,
            "data_written": writes,
            "called": m.calls.iter().map(|(n, k)| json!({"function": n, "times": k})).collect::<Vec<_>>(),
            "output": m.output,
        });
        if let Some(obj) = extra.as_object() {
            for (k, v) in obj {
                out[k] = v.clone();
            }
        }
        out
    }

    fn run_loop(
        setup: LoopSetup,
        init_tx: mpsc::Sender<Result<Value, String>>,
        rx: mpsc::Receiver<Cmd>,
    ) {
        let LoopSetup {
            session_id,
            obj,
            lib_objs,
            ctx,
            resolve,
            fn_id,
            fn_addr,
            fn_label,
            spec,
            pause_first,
            mem_req,
            extra,
        } = setup;
        let max_steps = spec["max_steps"]
            .as_u64()
            .unwrap_or(2_000_000)
            .clamp(1, 100_000_000);
        let stdin = spec["stdin"].as_str().unwrap_or("").as_bytes().to_vec();
        let init_regs = parse_regs(&spec["regs"]);
        let from_dump = spec["start"] == "dump";
        let args_json = if let Some(a) = spec["args"].as_array() {
            Value::Array(a.clone())
        } else {
            spec["calls"]
                .as_array()
                .and_then(|c| c.first())
                .map(|c| c["args"].clone())
                .unwrap_or_else(|| json!([]))
        };

        type BuiltMachine<'a> = (
            Machine<'a>,
            Vec<(String, u64, u64, Vec<u8>)>,
            Vec<Value>,
            crate::decompile::emulate::CallResult,
        );
        // Helper that creates and initializes a fresh `Machine` from the
        // already-parsed `Obj` + `Ctx` on this thread's stack (zero SQLite / disk I/O).
        let make_machine = |pause_after: Option<u64>,
                            pause_at: Vec<u64>|
         -> Result<BuiltMachine<'_>, String> {
            let mut m = Machine::with_libraries(obj, ctx, lib_objs.to_vec())?;
            m.max_steps = max_steps;
            m.unset_flags_clear = true;
            m.stdin = stdin.clone();
            if !resolve.is_empty() {
                m.link(resolve)?;
            }
            let mut dumps = Vec::new();
            let mut thread: Option<crate::dumps::Dump> = None;
            if !crate::switches::on("KIRE_RUN_DUMPS_OFF") {
                for e in spec["dumps"].as_array().into_iter().flatten() {
                    let d = crate::dumps::read(e, m.arch())?;
                    for (a, bytes) in &d.regions {
                        m.load_dump(*a, bytes)?;
                    }
                    dumps.push(json!({
                        "what": d.what,
                        "registers": d.regs.len(),
                        "pc": d.pc.map(|p| format!("{p:x}")),
                    }));
                    if d.pc.is_some() {
                        thread = Some(d);
                    }
                }
            }
            let mut buffers: Vec<(String, u64, u64, Vec<u8>)> = Vec::new();
            if let Some(bs) = spec["buffers"].as_object() {
                for (name, b) in bs {
                    let size = b["size"].as_u64().unwrap_or(256).min(1 << 24);
                    let mut init = vec![b["fill"].as_u64().unwrap_or(0) as u8; size as usize];
                    if let Some(h) = b["hex"].as_str() {
                        let bytes = hex(h)
                            .ok_or_else(|| format!("buffer {name}: hex isn't hexadecimal"))?;
                        for (i, x) in bytes.into_iter().take(size as usize).enumerate() {
                            init[i] = x;
                        }
                    }
                    let a = m.alloc(size)?;
                    m.write(a, &init)?;
                    buffers.push((name.clone(), a, size, init));
                }
            }
            let mut args = Vec::new();
            for a in args_json.as_array().into_iter().flatten() {
                args.push(argument(&mut m, a, &buffers)?);
            }
            m.pause_after = pause_after;
            m.pause_at = pause_at;
            m.pause_from = 0;
            let res = if from_dump {
                let t = thread.as_ref().ok_or(
                    "start: dump needs a dump with a thread's registers (a core file or a minidump)",
                )?;
                let pc = t.pc.unwrap_or(0);
                for (n, v) in &t.regs {
                    m.set_named(n, *v);
                }
                for (n, v) in &init_regs {
                    m.set_named(n, *v);
                }
                m.start_from(pc, t.flags)
            } else {
                m.call_with_regs(fn_addr, &args, &init_regs)
            };
            Ok((m, buffers, dumps, res))
        };

        let init_bps: Vec<u64> = spec["pause"]["at"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(parse_hex_u64)
            .collect();
        let init_after = if pause_first {
            Some(0)
        } else {
            spec["pause"]["after"].as_u64()
        };

        let (mut m, mut buffers, mut dumps, mut last_res) = match make_machine(init_after, init_bps)
        {
            Ok(x) => x,
            Err(e) => {
                let _ = init_tx.send(Err(e));
                return;
            }
        };
        let sc = SnapCtx {
            ctx,
            session_id,
            fn_id,
            fn_addr,
            fn_label: &fn_label,
            args_json: &args_json,
            extra: &extra,
        };
        let snap = build_snapshot(&mut m, &sc, &last_res, &buffers, &dumps, mem_req.as_ref());
        if init_tx.send(Ok(snap)).is_err() {
            return;
        }

        while let Ok(cmd) = rx.recv() {
            match cmd {
                Cmd::Step { count, mem, reply } => {
                    let Some(pc) = last_res.paused else {
                        let _ = reply.send(Err("session is not paused (click Start stepping or Run to restart)".into()));
                        continue;
                    };
                    m.pause_after = Some(m.total_steps.saturating_add(count.max(1)));
                    m.pause_at.clear();
                    last_res = m.resume(pc);
                    let snap = build_snapshot(&mut m, &sc, &last_res, &buffers, &dumps, mem.as_ref());
                    let _ = reply.send(Ok(snap));
                }
                Cmd::Continue {
                    breakpoints,
                    mem,
                    reply,
                } => {
                    let Some(pc) = last_res.paused else {
                        let _ = reply.send(Err("session is not paused".into()));
                        continue;
                    };
                    m.pause_after = None;
                    m.pause_at = breakpoints;
                    m.pause_from = m.total_steps.saturating_add(1);
                    last_res = m.resume(pc);
                    let snap = build_snapshot(&mut m, &sc, &last_res, &buffers, &dumps, mem.as_ref());
                    let _ = reply.send(Ok(snap));
                }
                Cmd::Back {
                    target_step,
                    mem,
                    reply,
                } => match make_machine(Some(target_step), Vec::new()) {
                    Ok((nm, nb, nd, nr)) => {
                        m = nm;
                        buffers = nb;
                        dumps = nd;
                        last_res = nr;
                        let snap = build_snapshot(&mut m, &sc, &last_res, &buffers, &dumps, mem.as_ref());
                        let _ = reply.send(Ok(snap));
                    }
                    Err(e) => {
                        let _ = reply.send(Err(e));
                    }
                },
                Cmd::ReadMemory {
                    address,
                    size,
                    reply,
                } => {
                    let resolved = if let Some(pc) = last_res.paused {
                        let st = m.state(pc);
                        st["registers"]
                            .as_array()
                            .and_then(|arr| {
                                arr.iter().find(|x| {
                                    x["name"].as_str() == Some(&address.to_ascii_lowercase())
                                })
                            })
                            .and_then(|x| x["hex"].as_str())
                            .and_then(|h| u64::from_str_radix(h, 16).ok())
                    } else {
                        None
                    }
                    .or_else(|| {
                        u64::from_str_radix(
                            address.trim().trim_start_matches("0x").trim_start_matches("0X"),
                            16,
                        )
                        .ok()
                    });
                    match resolved {
                        Some(a) => {
                            let bytes = m.read(a, size.clamp(1, 4096)).ok();
                            let _ = reply.send(Ok(json!({
                                "address": format!("{a:x}"),
                                "size": size.clamp(1, 4096),
                                "hex": bytes.map(|b| b.iter().map(|x| format!("{x:02x}")).collect::<String>()),
                            })));
                        }
                        None => {
                            let _ = reply.send(Err(format!("invalid address or register: {address}")));
                        }
                    }
                }
                Cmd::WriteReg { name, value, reply } => {
                    if !m.set_named(&name, value) {
                        let _ = reply.send(Err(format!("unknown register: {name}")));
                        continue;
                    }
                    let snap = build_snapshot(&mut m, &sc, &last_res, &buffers, &dumps, None);
                    let _ = reply.send(Ok(snap));
                }
            }
        }
    }

    pub fn start(conn: &Connection, body: &Value) -> Result<Value, String> {
        let kind = body["kind"].as_str().unwrap_or("binary");
        let spec = if body["spec"].is_object() {
            body["spec"].clone()
        } else {
            body.clone()
        };
        let pause_first = body["pause_first"].as_bool().unwrap_or(true);
        let mem_req = parse_mem_req(body);
        let session_id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let (cmd_tx, cmd_rx) = mpsc::channel::<Cmd>();
        let (init_tx, init_rx) = mpsc::channel::<Result<Value, String>>();

        if kind == "asm" {
            const BASE: u64 = 0x401000;
            let arch_str = spec["arch"].as_str().unwrap_or("x86_64").to_string();
            let (arch, bits64, arch_name) = match arch_str.as_str() {
                "x86_64" | "amd64" | "x64" => (crate::model::Arch::X86_64, true, "i386:x86-64"),
                "x86" | "i386" | "i686" => (crate::model::Arch::X86, false, "i386"),
                "aarch64" | "arm64" => (crate::model::Arch::Aarch64, true, "aarch64"),
                "arm" | "arm32" => (crate::model::Arch::Arm, false, "arm"),
                "mips" => (crate::model::Arch::Mips, false, "mips:3000"),
                "riscv64" | "rv64" => (crate::model::Arch::RiscV64, true, "riscv:rv64"),
                "riscv32" | "rv32" => (crate::model::Arch::RiscV32, false, "riscv:rv32"),
                other => return Err(format!("unsupported architecture: {other}")),
            };
            let abi = spec["abi"].as_str().unwrap_or("sysv").to_string();
            let syntax = spec["syntax"].as_str().unwrap_or("intel").to_string();
            let mode = spec["mode"].as_str().unwrap_or("asm");
            let code = spec["code"].as_str().unwrap_or("").trim();
            if code.is_empty() {
                return Err("enter assembly instructions or hex machine-code bytes to emulate".into());
            }
            let bytes = match mode {
                "hex" => parse_hex_code(code)?,
                "asm" => assemble_snippet(arch, &syntax, code)?,
                _ => parse_hex_code(code).or_else(|_| assemble_snippet(arch, &syntax, code))?,
            };
            if bytes.is_empty() {
                return Err("assembled code is empty".into());
            }
            let format_name = match (arch, abi.as_str()) {
                (crate::model::Arch::X86_64, "win64") => "pei-x86-64",
                (crate::model::Arch::X86, "win64" | "win32") => "pei-i386",
                (crate::model::Arch::X86_64, _) => "elf64-x86-64",
                (crate::model::Arch::X86, _) => "elf32-i386",
                (crate::model::Arch::Aarch64, _) => "elf64-littleaarch64",
                (crate::model::Arch::Arm, _) => "elf32-littlearm",
                (crate::model::Arch::Mips, _) => "elf32-tradlittlemips",
                (crate::model::Arch::RiscV64, _) => "elf64-littleriscv",
                (crate::model::Arch::RiscV32, _) => "elf32-littleriscv",
                _ => "binary",
            };
            std::thread::spawn(move || {
                let section = crate::model::Section {
                    index: None,
                    name: ".text".into(),
                    size: bytes.len() as u64,
                    header_size: bytes.len() as u64,
                    vma: BASE,
                    lma: BASE,
                    file_off: 0,
                    align_pow: 4,
                    flags: ["CONTENTS", "ALLOC", "LOAD", "READONLY", "CODE"]
                        .iter()
                        .map(|s| s.to_string())
                        .collect(),
                    contents: true,
                    alloc: true,
                    code: true,
                    data: std::borrow::Cow::Borrowed(&bytes),
                };
                let obj = crate::model::Obj {
                    path: "<snippet>".into(),
                    data: &bytes,
                    own: None,
                    thunks16: Vec::new(),
                    file: None,
                    sections: vec![section],
                    bits64,
                    disasm_bits64: std::sync::atomic::AtomicBool::new(bits64),
                    pdata: std::sync::OnceLock::new(),
                    dotnet: std::sync::OnceLock::new(),
                    jvm: std::sync::OnceLock::new(),
                    lua: std::sync::OnceLock::new(),
                    wasm: std::sync::OnceLock::new(),
                    pyc: std::sync::OnceLock::new(),
                    dex: std::sync::OnceLock::new(),
                    mips_got_calls: std::sync::OnceLock::new(),
                    arm_code: std::sync::Mutex::new(None),
        riscv_exts: std::sync::OnceLock::new(),
                    machine: Some((arch_name.to_string(), bits64)),
                    format_name: format_name.into(),
                    arch_name: arch_name.into(),
                    arch,
                    relocatable: false,
                };
                let mut assembled_hex = String::with_capacity(bytes.len() * 2);
                for b in &bytes {
                    use std::fmt::Write;
                    let _ = write!(assembled_hex, "{b:02x}");
                }
                let mut disasm_text = String::new();
                let opts = crate::disasm::DisasmOpts {
                    all: false,
                    intel: syntax != "att",
                    show_raw: true,
                    zeros: true,
                    start: Some(BASE),
                    stop: Some(BASE + bytes.len() as u64),
                    relocs: false,
                    dyn_relocs: false,
                    only: &[],
                    symbol: None,
                    demangle: false,
                    wide: false,
                };
                crate::disasm::disassemble(
                    &obj,
                    &crate::symbols::SymMap::new(Vec::new(), Default::default(), false),
                    &opts,
                    None,
                    &mut disasm_text,
                );
                let disasm: Vec<Value> = disasm_text
                    .lines()
                    .filter_map(|line| {
                        let trimmed = line.trim_start();
                        let (addr, rest) = trimmed.split_once(':')?;
                        if addr.is_empty() || !addr.chars().all(|c| c.is_ascii_hexdigit()) {
                            return None;
                        }
                        let rest = rest.trim_start_matches('\t');
                        let (raw, text) = match rest.split_once('\t') {
                            Some((r, t)) => (r.trim(), t.trim()),
                            None => ("", rest.trim()),
                        };
                        let off = u64::from_str_radix(addr, 16)
                            .ok()
                            .and_then(|a| a.checked_sub(BASE))
                            .map(|o| format!("{o:x}"))
                            .unwrap_or_default();
                        Some(json!({ "address": addr.to_ascii_lowercase(), "offset": off, "bytes": raw, "text": text }))
                    })
                    .collect();
                let extra = json!({
                    "arch": arch_str,
                    "base": format!("{BASE:x}"),
                    "assembled_hex": assembled_hex,
                    "disasm": disasm,
                });
                let ctx =
                    crate::decompile::context_with(&obj, Box::new(|_| None), Default::default());
                run_loop(
                    LoopSetup {
                        session_id,
                        obj: &obj,
                        lib_objs: &[],
                        ctx: &ctx,
                        resolve: &Default::default(),
                        fn_id: None,
                        fn_addr: BASE,
                        fn_label: "<snippet>".into(),
                        spec,
                        pause_first,
                        mem_req,
                        extra,
                    },
                    init_tx,
                    cmd_rx,
                );
            });
        } else {
            let binary_id = body["binary_id"].as_i64();
            let from_dump = spec["start"] == "dump";
            let (binary, fn_id, fn_addr, fn_label) = if from_dump {
                let b = binary_id.ok_or("binary_id required")?;
                (b, None, 0u64, "dump thread".to_string())
            } else {
                let first_call = spec["calls"]
                    .as_array()
                    .and_then(|c| c.first())
                    .ok_or("give a function to emulate")?;
                let sel = match &first_call["function"] {
                    Value::String(s) => s.clone(),
                    Value::Number(n) => n.to_string(),
                    _ => return Err("function must be a name, id, or hex address".into()),
                };
                let sel = match binary_id {
                    Some(b) if !sel.contains('!') && sel.parse::<i64>().is_err() => {
                        let name: String = conn
                            .query_row("SELECT name FROM binaries WHERE id = ?1", [b], |r| r.get(0))
                            .map_err(|e| e.to_string())?;
                        format!("{name}!{sel}")
                    }
                    _ => sel,
                };
                let id = crate::db::funcs::resolve(conn, &sel)?;
                let (b, address) = crate::db::notes::function_place(conn, id)?;
                let label: String = conn
                    .query_row(
                        &format!(
                            "SELECT CASE WHEN f.demangled IS NOT NULL AND f.demangled <> {l} THEN f.demangled ELSE {l} END FROM functions f WHERE f.id = ?1",
                            l = crate::db::funcs::label("f")
                        ),
                        [id],
                        |r| r.get(0),
                    )
                    .map_err(|e| e.to_string())?;
                (b, Some(id), address, label)
            };

            let (path, sha): (String, String) = conn
                .query_row(
                    "SELECT path, sha256 FROM binaries WHERE id = ?1",
                    [binary],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .map_err(|e| e.to_string())?;
            let (names, sized) = crate::db::serve::binary_names(conn, binary).map_err(|e| e.1)?;
            let bin_loaded = crate::db::funcs::load_binary(&path, &sha)?;
            let bin_bytes = crate::link::linked(&bin_loaded.data).into_owned();
            let bin_exts = crate::db::store::read_riscv_exts_conn(conn, &sha);

            // Linked project libraries.
            let mut order: Vec<i64> = vec![binary];
            let mut libs: Vec<(i64, String, Vec<String>, Vec<u8>)> = Vec::new();
            let mut k = 0;
            while k < order.len() && order.len() < 64 {
                let b = order[k];
                k += 1;
                let next: Vec<i64> = conn
                    .prepare(
                        "SELECT DISTINCT resolved_binary_id FROM imports WHERE binary_id = ?1 AND resolved_binary_id IS NOT NULL
                         UNION SELECT DISTINCT resolved_id FROM dependencies WHERE binary_id = ?1 AND resolved_id IS NOT NULL",
                    )
                    .and_then(|mut st| st.query_map([b], |r| r.get(0))?.collect::<Result<Vec<i64>, _>>())
                    .unwrap_or_default();
                for n in next {
                    if order.contains(&n) {
                        continue;
                    }
                    order.push(n);
                    if let Ok((lp, ls, lname)) = conn.query_row(
                        "SELECT path, sha256, name FROM binaries WHERE id = ?1",
                        [n],
                        |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?)),
                    ) && let Ok(l) = crate::db::funcs::load_binary(&lp, &ls)
                    {
                        let lexts = crate::db::store::read_riscv_exts_conn(conn, &ls);
                        libs.push((n, lname, lexts, crate::link::linked(&l.data).into_owned()));
                    }
                }
            }
            let ids: Vec<i64> = std::iter::once(binary)
                .chain(libs.iter().map(|x| x.0))
                .collect();
            let mut resolve: std::collections::HashMap<(usize, String), (usize, u64)> =
                Default::default();
            for (idx, b) in ids.iter().enumerate() {
                let rows: Vec<(String, i64, i64)> = conn
                    .prepare(
                        "SELECT i.name, i.resolved_binary_id, s.address FROM imports i JOIN symbols s ON s.id = i.resolved_symbol_id WHERE i.binary_id = ?1",
                    )
                    .and_then(|mut st| {
                        st.query_map([b], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                            .collect::<Result<Vec<_>, _>>()
                    })
                    .unwrap_or_default();
                for (name, prov, addr) in rows {
                    if let Some(j) = ids.iter().position(|&x| x == prov) {
                        resolve.insert((idx, name), (j, addr as u64));
                    }
                }
            }

            std::thread::spawn(move || {
                let obj = match crate::model::Obj::parse(&path, &bin_bytes) {
                    Ok(o) => o,
                    Err(e) => {
                        let _ = init_tx.send(Err(e));
                        return;
                    }
                };
                obj.apply_riscv_ext_options(&bin_exts);
                let mut lib_objs: Vec<(String, crate::model::Obj)> = Vec::new();
                for (_, name, lexts, bytes) in &libs {
                    if let Ok(o) = crate::model::Obj::parse(name, bytes)
                        && o.arch == obj.arch
                    {
                        o.apply_riscv_ext_options(lexts);
                        lib_objs.push((name.clone(), o));
                    }
                }
                let lib_refs: Vec<(&crate::model::Obj, String)> =
                    lib_objs.iter().map(|(n, o)| (o, n.clone())).collect();
                let names2 = names.clone();
                let ctx = crate::decompile::context_with(
                    &obj,
                    Box::new(move |a| names2.get(&a).cloned()),
                    sized,
                );
                run_loop(
                    LoopSetup {
                        session_id,
                        obj: &obj,
                        lib_objs: &lib_refs,
                        ctx: &ctx,
                        resolve: &resolve,
                        fn_id,
                        fn_addr,
                        fn_label,
                        spec,
                        pause_first,
                        mem_req,
                        extra: json!({ "binary_id": binary }),
                    },
                    init_tx,
                    cmd_rx,
                );
            });
        }

        let init_res = init_rx
            .recv()
            .map_err(|_| "emulator session failed to start".to_string())??;
        // Replace any prior session (dropping its Sender cleanly stops its thread).
        let mut guard = slot().lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some(ActiveSession {
            id: session_id,
            tx: cmd_tx,
        });
        Ok(init_res)
    }

    fn send_cmd<F>(session_id: Option<u64>, make: F) -> Result<Value, String>
    where
        F: FnOnce(mpsc::Sender<Result<Value, String>>) -> Cmd,
    {
        let tx = {
            let guard = slot().lock().unwrap_or_else(|e| e.into_inner());
            let active = guard
                .as_ref()
                .ok_or("no active emulator session (click Start stepping or Run)")?;
            if let Some(id) = session_id
                && active.id != id
            {
                return Err("emulator session expired; restart stepping".into());
            }
            active.tx.clone()
        };
        let (reply_tx, reply_rx) = mpsc::channel();
        tx.send(make(reply_tx))
            .map_err(|_| "emulator session ended".to_string())?;
        reply_rx
            .recv()
            .map_err(|_| "emulator session crashed".to_string())?
    }

    pub fn step(body: &Value) -> Result<Value, String> {
        let count = body["count"].as_u64().unwrap_or(1).clamp(1, 1_000_000);
        let mem = parse_mem_req(body);
        send_cmd(body["session_id"].as_u64(), |reply| Cmd::Step {
            count,
            mem,
            reply,
        })
    }

    pub fn cont(body: &Value) -> Result<Value, String> {
        let breakpoints: Vec<u64> = body["breakpoints"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(parse_hex_u64)
            .collect();
        let mem = parse_mem_req(body);
        send_cmd(body["session_id"].as_u64(), |reply| Cmd::Continue {
            breakpoints,
            mem,
            reply,
        })
    }

    pub fn back(body: &Value) -> Result<Value, String> {
        let target_step = body["step"].as_u64().unwrap_or(0);
        let mem = parse_mem_req(body);
        send_cmd(body["session_id"].as_u64(), |reply| Cmd::Back {
            target_step,
            mem,
            reply,
        })
    }

    pub fn read_memory(body: &Value) -> Result<Value, String> {
        let address = body["address"]
            .as_str()
            .unwrap_or("")
            .trim()
            .to_string();
        if address.is_empty() {
            return Err("address or register required".into());
        }
        let size = body["size"].as_u64().unwrap_or(256).clamp(1, 4096) as usize;
        send_cmd(body["session_id"].as_u64(), |reply| Cmd::ReadMemory {
            address,
            size,
            reply,
        })
    }

    pub fn write_register(body: &Value) -> Result<Value, String> {
        let name = body["name"].as_str().unwrap_or("").trim().to_string();
        if name.is_empty() {
            return Err("register name required".into());
        }
        let value = parse_num_u64(&body["value"]).ok_or("invalid register value")?;
        send_cmd(body["session_id"].as_u64(), |reply| Cmd::WriteReg {
            name,
            value,
            reply,
        })
    }

    pub fn stop() -> Value {
        let mut guard = slot().lock().unwrap_or_else(|e| e.into_inner());
        *guard = None;
        json!({ "stopped": true })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_asm_hex_args_regs_and_stepping() {
        // x86_64 SysV: mov rax, rdi; imul rax, rax; add rax, rsi; ret
        let r = run_asm(&json!({
            "arch": "x86_64",
            "abi": "sysv",
            "mode": "hex",
            "code": "48 89 f8 ; mov rax, rdi\n48 0f af c0 ; imul rax, rax\n48 01 f0 ; add rax, rsi\nc3 ; ret",
            "args": [6, 7]
        }))
        .unwrap();
        assert_eq!(r["results"][0]["returned"]["int32"], json!(43));
        assert!(r["disasm"].as_array().is_some_and(|a| a.len() == 4));

        // Initial register overrides: add rax, rbx; ret
        let r2 = run_asm(&json!({
            "arch": "x86_64",
            "mode": "hex",
            "code": "48 01 d8 c3",
            "regs": { "rax": "0x10", "rbx": 32 }
        }))
        .unwrap();
        assert_eq!(r2["results"][0]["returned"]["int32"], json!(48));

        // Stepping: pause before instruction 2 (after 1 instruction)
        let r3 = run_asm(&json!({
            "arch": "x86_64",
            "mode": "hex",
            "code": "48 01 d8 c3",
            "regs": { "rax": "0x10", "rbx": "0x20" },
            "pause": { "after": 1, "at": [] }
        }))
        .unwrap();
        assert_eq!(r3["paused"]["pc"], json!("401003"));
        assert_eq!(r3["paused"]["step"], json!(1));
    }

    #[test]
    fn run_asm_builtin_kire_assembler_and_defuse_output() {
        // Assemble-only endpoint: verifies offsets & hex bytes for defuse.ca view
        let a = assemble_asm(&json!({
            "arch": "x86_64",
            "mode": "asm",
            "syntax": "intel",
            "code": "mov rax, rdi\nimul rax, rax\nadd rax, rsi\nret"
        }))
        .unwrap();
        assert_eq!(a["assembled_hex"], json!("4889f8480fafc04801f0c3"));
        assert_eq!(a["byte_count"], json!(11));
        assert_eq!(a["disasm"][0]["offset"], json!("0"));
        assert_eq!(a["disasm"][1]["offset"], json!("3"));
        assert_eq!(a["disasm"][3]["offset"], json!("a"));

        // Assemble and emulate a loop with a label using Kire's built-in assembler
        let r = run_asm(&json!({
            "arch": "x86_64",
            "abi": "sysv",
            "mode": "asm",
            "syntax": "intel",
            "code": "xor eax, eax\nmov rcx, rdi\nloop:\nadd rax, rcx\ndec rcx\njnz loop\nret",
            "args": [10]
        }))
        .unwrap();
        assert_eq!(r["results"][0]["returned"]["int32"], json!(55));
    }

    #[test]
    fn stateful_session_step_reg_back_and_continue() {
        let conn = Connection::open_in_memory().unwrap();
        // Start paused at step 0 on: mov rax, rdi; add rax, rsi; ret
        let s0 = session::start(
            &conn,
            &json!({
                "kind": "asm",
                "pause_first": true,
                "spec": {
                    "arch": "x86_64",
                    "abi": "sysv",
                    "mode": "hex",
                    "code": "48 89 f8 48 01 f0 c3",
                    "args": [10, 5]
                }
            }),
        )
        .unwrap();
        let sid = s0["session_id"].as_u64().unwrap();
        assert_eq!(s0["paused"]["pc"], json!("401000"));
        assert_eq!(s0["paused"]["step"], json!(0));

        // Step 1 instruction (mov rax, rdi)
        let s1 = session::step(&json!({ "session_id": sid, "count": 1 })).unwrap();
        assert_eq!(s1["paused"]["pc"], json!("401003"));
        assert_eq!(s1["paused"]["step"], json!(1));

        // Edit rsi live from 5 -> 90
        let s1b = session::write_register(&json!({ "session_id": sid, "name": "rsi", "value": "90" }))
            .unwrap();
        assert_eq!(s1b["paused"]["pc"], json!("401003"));

        // Continue to completion: 10 + 90 = 100
        let s2 = session::cont(&json!({ "session_id": sid, "breakpoints": [] })).unwrap();
        assert_eq!(s2["results"][0]["returned"]["int32"], json!(100));

        // Step back to step 1 (replays original args: 10, 5)
        let sb = session::back(&json!({ "session_id": sid, "step": 1 })).unwrap();
        assert_eq!(sb["paused"]["pc"], json!("401003"));
        assert_eq!(sb["paused"]["step"], json!(1));

        // Read stack memory via register name
        let mem = session::read_memory(&json!({ "session_id": sid, "address": "rsp", "size": 16 }))
            .unwrap();
        assert!(mem["hex"].as_str().is_some_and(|h| h.len() == 32));

        session::stop();
    }

    #[test]
    fn embedded_mips_kseg_aliasing_and_uart_mmio() {
        // MIPS snippet:
        // 1. Write 0x1234 to kseg0 RAM at 0x8000_2000, read it back via kseg1 0xA000_2000
        // 2. Poll UART LSR at 0x1802_0014 (returns 0x60), write 'O', 'K' to UART TX at 0x1802_0000
        // 3. Return the value read back from kseg1 in $v0
        let code = "
            lui $t0, 0x8000
            ori $t0, $t0, 0x2000
            li  $t1, 0x1234
            sw  $t1, 0($t0)
            lui $t2, 0xa000
            ori $t2, $t2, 0x2000
            lw  $v0, 0($t2)
            lui $t3, 0x1802
            lw  $t4, 20($t3)
            li  $t5, 79
            sb  $t5, 0($t3)
            li  $t5, 75
            sb  $t5, 0($t3)
            jr  $ra
            nop
        ";
        let r = run_asm(&json!({
            "arch": "mips",
            "mode": "asm",
            "code": code,
            "embedded": true,
            "ram": [{ "address": "0x80002000", "size": 4096 }],
            "mmio": [{
                "address": "0x18020000",
                "size": 256,
                "kind": "uart",
                "tx_offset": 0,
                "status_offset": 20,
                "status_ready": "0x60"
            }]
        }))
        .unwrap();
        assert_eq!(r["results"][0]["returned"]["int32"], json!(0x1234));
        assert_eq!(r["output"], json!("OK"));
    }

    #[test]
    fn embedded_arm_exception_vector_svc_dispatch() {
        // Bare-metal ARM32 image mapped at 0x0 with an exception vector table:
        //   0x00: b 0x20 (Reset -> main)
        //   0x04: nop
        //   0x08: b 0x30 (SVC vector -> svc_handler)
        //   ...
        //   0x20 (main):
        //     push {lr}          (0xe52de004)
        //     svc  #0            (0xef000000) -> jumps to 0x08 -> 0x30
        //     pop  {pc}          (0xe49df004)
        //   0x30 (svc_handler):
        //     mov  r0, #0x42     (0xe3a00042)
        //     bx   lr            (0xe12fff1e)
        let mut img = vec![0u8; 0x40];
        let mut put = |off: usize, w: u32| img[off..off + 4].copy_from_slice(&w.to_le_bytes());
        put(0x00, 0xea00_0006); // b 0x20
        put(0x04, 0xe1a0_0000); // nop
        put(0x08, 0xea00_0008); // b 0x30
        put(0x20, 0xe52d_e004); // str lr, [sp, #-4]!
        put(0x24, 0xef00_0000); // svc #0
        put(0x28, 0xe49d_f004); // ldr pc, [sp], #4
        put(0x30, 0xe3a0_0042); // mov r0, #0x42
        put(0x34, 0xe12f_ff1e); // bx lr

        let spec = crate::firmware::parse_raw_arch("arm").unwrap();
        let elf = crate::firmware::wrap_raw_as_elf(&img, spec, 0x0, 0x20, &[("main", 0x20)]);
        let obj = crate::model::Obj::parse("bare_arm.elf", &elf).unwrap();
        let ctx = crate::decompile::context_with(&obj, Box::new(|_| None), Default::default());
        let mut m = crate::decompile::emulate::Machine::with_libraries(&obj, &ctx, Vec::new()).unwrap();
        assert_eq!(m.arm_vector_base, Some(0x0));
        let res = m.call(0x20, &[]);
        assert_eq!(res.stop, None, "unexpected stop: {:?}", res.stop);
        assert_eq!(res.ret_int as u32, 0x42);
    }
}
