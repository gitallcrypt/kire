//! Persisted runtime facts recorded from a live debugger session (GDB RSP or
//! WinDbg `cdb.exe`) ONLY on explicit user/MCP command.
//!
//! Facts are stored in `debugger_facts` keyed by `binary_sha256` with an
//! explicit `source` (`gdb`, `windbg`, `manual`) and `kind`
//! (`breakpoint_regs`, `indirect_call`, `memory_value`, `crash_stack`,
//! `module`), never mixed silently into static decompiler tables.

use rusqlite::{Connection, params};
use serde_json::{Value, json};

use super::e;

/// Insert one runtime fact row and return its new `id`.
pub struct FactInput<'a> {
    pub binary_sha256: &'a str,
    pub kind: &'a str,
    pub address: Option<u64>,
    pub target_address: Option<u64>,
    pub value: &'a str,
    pub source: &'a str,
    pub note: &'a str,
}

pub fn record_fact(conn: &Connection, fact: &FactInput) -> Result<i64, String> {
    let FactInput {
        binary_sha256,
        kind,
        address,
        target_address,
        value,
        source,
        note,
    } = *fact;
    let ts = super::now();
    conn.execute(
        "INSERT INTO debugger_facts(binary_sha256, kind, address, target_address, value, source, note, recorded_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            binary_sha256,
            kind,
            address.map(|a| a as i64),
            target_address.map(|a| a as i64),
            value,
            source,
            note,
            ts
        ],
    )
    .map_err(e)?;
    Ok(conn.last_insert_rowid())
}

/// Explicitly capture facts from the currently active live debugger session
/// (`what`: `"regs"`, `"modules"`, `"indirect_call"`, `"memory"`, `"crash_stack"`, or `"all"`).
pub fn capture_from_session(
    conn: &Connection,
    what: &str,
    binary_id: Option<i64>,
    explicit_addr: Option<u64>,
    explicit_target: Option<u64>,
    explicit_value: Option<&str>,
    note: &str,
) -> Result<Value, String> {
    let status = super::debug::manager().status(conn, None, 0);
    let connected = status["connected"].as_bool().unwrap_or(false);
    let backend = status["backend"].as_str().unwrap_or("manual").to_string();

    // Resolve which binary in the project these facts belong to.
    let sha: String = if let Some(bid) = binary_id {
        conn.query_row("SELECT sha256 FROM binaries WHERE id = ?1", [bid], |r| {
            r.get(0)
        })
        .map_err(e)?
    } else if let Some(bid) = status["binary_id"].as_i64() {
        conn.query_row("SELECT sha256 FROM binaries WHERE id = ?1", [bid], |r| {
            r.get(0)
        })
        .map_err(e)?
    } else {
        conn.query_row("SELECT sha256 FROM binaries ORDER BY id LIMIT 1", [], |r| {
            r.get(0)
        })
        .map_err(|_| "no binary in project to attach debugger fact to".to_string())?
    };

    let pc_static = status["static_pc"]
        .as_str()
        .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok());
    let pc_runtime = status["pc"]
        .as_str()
        .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok());
    let addr = explicit_addr.or(pc_static).or(pc_runtime);

    let mut recorded_ids = Vec::new();
    match what {
        "regs" | "breakpoint" | "breakpoint_regs" => {
            if !connected && explicit_value.is_none() {
                return Err("no active debugger session connected".into());
            }
            let val = match explicit_value {
                Some(v) => v.to_string(),
                None => serde_json::to_string(&status["registers"]).unwrap_or_default(),
            };
            let id = record_fact(
                conn,
                &FactInput {
                    binary_sha256: &sha,
                    kind: "breakpoint_regs",
                    address: addr,
                    target_address: None,
                    value: &val,
                    source: &backend,
                    note,
                },
            )?;
            recorded_ids.push(id);
        }
        "modules" | "module" => {
            if !connected {
                return Err("no active debugger session connected".into());
            }
            let mods = status["modules"].as_array().cloned().unwrap_or_default();
            for m in mods {
                let mname = m["name"]
                    .as_str()
                    .or_else(|| m["path"].as_str())
                    .unwrap_or("module");
                let base = m["base"]
                    .as_str()
                    .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok());
                let id = record_fact(
                    conn,
                    &FactInput {
                        binary_sha256: &sha,
                        kind: "module",
                        address: None,
                        target_address: base,
                        value: mname,
                        source: &backend,
                        note,
                    },
                )?;
                recorded_ids.push(id);
            }
        }
        "indirect_call" => {
            let tgt = explicit_target.ok_or("indirect_call requires target address")?;
            let val = explicit_value.unwrap_or("");
            let id = record_fact(
                conn,
                &FactInput {
                    binary_sha256: &sha,
                    kind: "indirect_call",
                    address: addr,
                    target_address: Some(tgt),
                    value: val,
                    source: &backend,
                    note,
                },
            )?;
            recorded_ids.push(id);
        }
        "memory" | "memory_value" => {
            let val = explicit_value.unwrap_or("");
            let id = record_fact(
                conn,
                &FactInput {
                    binary_sha256: &sha,
                    kind: "memory_value",
                    address: addr,
                    target_address: explicit_target,
                    value: val,
                    source: &backend,
                    note,
                },
            )?;
            recorded_ids.push(id);
        }
        "crash_stack" | "stack" => {
            let val = match explicit_value {
                Some(v) => v.to_string(),
                None => {
                    if !connected {
                        return Err("no active debugger session connected".into());
                    }
                    let cmd = if backend == "windbg" { "kb" } else { "bt" };
                    super::debug::manager()
                        .command(&json!({ "command": cmd }))
                        .ok()
                        .and_then(|v| v["output"].as_str().map(str::to_string))
                        .unwrap_or_else(|| serde_json::to_string(&status["stack"]).unwrap_or_default())
                }
            };
            let id = record_fact(
                conn,
                &FactInput {
                    binary_sha256: &sha,
                    kind: "crash_stack",
                    address: addr,
                    target_address: None,
                    value: &val,
                    source: &backend,
                    note,
                },
            )?;
            recorded_ids.push(id);
        }
        "all" => {
            if !connected {
                return Err("no active debugger session connected".into());
            }
            let regs_val = serde_json::to_string(&status["registers"]).unwrap_or_default();
            if !regs_val.is_empty() && regs_val != "null" {
                let id = record_fact(
                    conn,
                    &FactInput {
                        binary_sha256: &sha,
                        kind: "breakpoint_regs",
                        address: addr,
                        target_address: None,
                        value: &regs_val,
                        source: &backend,
                        note,
                    },
                )?;
                recorded_ids.push(id);
            }
            if let Some(mods) = status["modules"].as_array() {
                for m in mods {
                    let mname = m["name"]
                        .as_str()
                        .or_else(|| m["path"].as_str())
                        .unwrap_or("module");
                    let base = m["base"]
                        .as_str()
                        .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok());
                    let id = record_fact(
                        conn,
                        &FactInput {
                            binary_sha256: &sha,
                            kind: "module",
                            address: None,
                            target_address: base,
                            value: mname,
                            source: &backend,
                            note,
                        },
                    )?;
                    recorded_ids.push(id);
                }
            }
        }
        other => {
            return Err(format!(
                "unknown debugger fact kind '{other}' (expected regs, modules, indirect_call, memory_value, crash_stack, all)"
            ));
        }
    }

    Ok(json!({
        "recorded": recorded_ids.len(),
        "ids": recorded_ids,
        "source": backend,
    }))
}

/// List persisted debugger facts, optionally filtered by binary, kind, or address.
pub fn list_facts(
    conn: &Connection,
    binary_id: Option<i64>,
    kind: Option<&str>,
    address: Option<u64>,
) -> Result<Vec<Value>, String> {
    let mut st = conn
        .prepare(
            "SELECT f.id, b.id, b.name, f.kind, f.address, f.target_address, f.value, f.source, f.note, f.recorded_at
             FROM debugger_facts f
             LEFT JOIN binaries b ON b.sha256 = f.binary_sha256
             WHERE (?1 IS NULL OR b.id = ?1)
               AND (?2 IS NULL OR f.kind = ?2)
               AND (?3 IS NULL OR f.address = ?3)
             ORDER BY f.id DESC LIMIT 500",
        )
        .map_err(e)?;
    let rows = st
        .query_map(
            params![binary_id, kind, address.map(|a| a as i64)],
            |r| {
                let addr: Option<i64> = r.get(4)?;
                let tgt: Option<i64> = r.get(5)?;
                Ok(json!({
                    "id": r.get::<_, i64>(0)?,
                    "binary_id": r.get::<_, Option<i64>>(1)?,
                    "binary": r.get::<_, Option<String>>(2)?,
                    "kind": r.get::<_, String>(3)?,
                    "address": addr.map(|a| format!("0x{:x}", a as u64)),
                    "target_address": tgt.map(|a| format!("0x{:x}", a as u64)),
                    "value": r.get::<_, String>(6)?,
                    "source": r.get::<_, String>(7)?,
                    "note": r.get::<_, String>(8)?,
                    "recorded_at": r.get::<_, String>(9)?,
                }))
            },
        )
        .map_err(e)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(e)
}

/// Delete a persisted debugger fact by ID.
pub fn delete_fact(conn: &Connection, id: i64) -> Result<bool, String> {
    let n = conn
        .execute("DELETE FROM debugger_facts WHERE id = ?1", [id])
        .map_err(e)?;
    Ok(n > 0)
}
