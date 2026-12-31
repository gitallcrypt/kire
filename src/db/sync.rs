//! Shareable, git-mergeable annotations export & import (BinSync-style).
//!
//! Exports names, comments, prototypes, variable names/types, bookmarks,
//! struct names, and recorded debugger facts in deterministic, line-oriented
//! JSONL (`kire-annotations-v1`), sorted by `(binary_sha256, kind, address)`
//! so two analysts' exports merge cleanly in git and import idempotently into
//! another project by binary SHA-256.

use rusqlite::{Connection, params};
use serde_json::{Value, json};

use super::e;

#[derive(Default, Debug, Clone)]
pub struct ImportStats {
    pub names: usize,
    pub comments: usize,
    pub prototypes: usize,
    pub variables: usize,
    pub bookmarks: usize,
    pub struct_names: usize,
    pub debugger_facts: usize,
    pub skipped: usize,
}

impl ImportStats {
    pub fn total(&self) -> usize {
        self.names
            + self.comments
            + self.prototypes
            + self.variables
            + self.bookmarks
            + self.struct_names
            + self.debugger_facts
    }

    pub fn summary(&self) -> String {
        format!(
            "imported {} annotation(s): {} names, {} comments, {} prototypes, {} variables, {} bookmarks, {} struct names, {} debugger facts ({} skipped)",
            self.total(),
            self.names,
            self.comments,
            self.prototypes,
            self.variables,
            self.bookmarks,
            self.struct_names,
            self.debugger_facts,
            self.skipped
        )
    }
}

/// Export all annotations (or those of a single binary) as deterministic JSONL.
pub fn export_annotations(conn: &Connection, binary_id: Option<i64>) -> Result<String, String> {
    let filter_sha: Option<String> = match binary_id {
        Some(bid) => Some(
            conn.query_row("SELECT sha256 FROM binaries WHERE id = ?1", [bid], |r| {
                r.get(0)
            })
            .map_err(e)?,
        ),
        None => None,
    };

    let mut lines: Vec<String> = Vec::new();
    lines.push(
        json!({
            "format": "kire-annotations-v1",
            "version": env!("KIRE_VERSION"),
        })
        .to_string(),
    );

    // 1. user_names
    {
        let mut st = conn
            .prepare(
                "SELECT binary_sha256, address, name FROM user_names
                 WHERE ?1 IS NULL OR binary_sha256 = ?1
                 ORDER BY binary_sha256, address",
            )
            .map_err(e)?;
        let rows = st
            .query_map([&filter_sha], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)? as u64,
                    r.get::<_, String>(2)?,
                ))
            })
            .map_err(e)?;
        for row in rows {
            let (sha, addr, name) = row.map_err(e)?;
            lines.push(
                json!({
                    "kind": "name",
                    "sha256": sha,
                    "address": format!("0x{addr:x}"),
                    "name": name,
                })
                .to_string(),
            );
        }
    }

    // 2. comments
    {
        let mut st = conn
            .prepare(
                "SELECT binary_sha256, address, scope, text FROM comments
                 WHERE ?1 IS NULL OR binary_sha256 = ?1
                 ORDER BY binary_sha256, address, scope",
            )
            .map_err(e)?;
        let rows = st
            .query_map([&filter_sha], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)? as u64,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                ))
            })
            .map_err(e)?;
        for row in rows {
            let (sha, addr, scope, text) = row.map_err(e)?;
            lines.push(
                json!({
                    "kind": "comment",
                    "sha256": sha,
                    "address": format!("0x{addr:x}"),
                    "scope": scope,
                    "text": text,
                })
                .to_string(),
            );
        }
    }

    // 3. user_prototypes
    {
        let mut st = conn
            .prepare(
                "SELECT binary_sha256, address, decl FROM user_prototypes
                 WHERE ?1 IS NULL OR binary_sha256 = ?1
                 ORDER BY binary_sha256, address",
            )
            .map_err(e)?;
        let rows = st
            .query_map([&filter_sha], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)? as u64,
                    r.get::<_, String>(2)?,
                ))
            })
            .map_err(e)?;
        for row in rows {
            let (sha, addr, decl) = row.map_err(e)?;
            lines.push(
                json!({
                    "kind": "prototype",
                    "sha256": sha,
                    "address": format!("0x{addr:x}"),
                    "declaration": decl,
                })
                .to_string(),
            );
        }
    }

    // 4. user_variables
    {
        let mut st = conn
            .prepare(
                "SELECT binary_sha256, address, var, name, type FROM user_variables
                 WHERE ?1 IS NULL OR binary_sha256 = ?1
                 ORDER BY binary_sha256, address, var",
            )
            .map_err(e)?;
        let rows = st
            .query_map([&filter_sha], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)? as u64,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, Option<String>>(4)?,
                ))
            })
            .map_err(e)?;
        for row in rows {
            let (sha, addr, var, name, ty) = row.map_err(e)?;
            lines.push(
                json!({
                    "kind": "variable",
                    "sha256": sha,
                    "address": format!("0x{addr:x}"),
                    "var": var,
                    "name": name,
                    "type": ty,
                })
                .to_string(),
            );
        }
    }

    // 5. bookmarks
    {
        let mut st = conn
            .prepare(
                "SELECT binary_sha256, address, note FROM bookmarks
                 WHERE ?1 IS NULL OR binary_sha256 = ?1
                 ORDER BY binary_sha256, address",
            )
            .map_err(e)?;
        let rows = st
            .query_map([&filter_sha], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)? as u64,
                    r.get::<_, String>(2)?,
                ))
            })
            .map_err(e)?;
        for row in rows {
            let (sha, addr, note) = row.map_err(e)?;
            lines.push(
                json!({
                    "kind": "bookmark",
                    "sha256": sha,
                    "address": format!("0x{addr:x}"),
                    "note": note,
                })
                .to_string(),
            );
        }
    }

    // 6. struct_names
    {
        let mut st = conn
            .prepare(
                "SELECT binary_sha256, anchor, name FROM struct_names
                 WHERE ?1 IS NULL OR binary_sha256 = ?1
                 ORDER BY binary_sha256, anchor",
            )
            .map_err(e)?;
        let rows = st
            .query_map([&filter_sha], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })
            .map_err(e)?;
        for row in rows {
            let (sha, key, name) = row.map_err(e)?;
            lines.push(
                json!({
                    "kind": "struct_name",
                    "sha256": sha,
                    "anchor": key,
                    "name": name,
                })
                .to_string(),
            );
        }
    }

    // 7. debugger_facts
    {
        let mut st = conn
            .prepare(
                "SELECT binary_sha256, kind, address, target_address, value, source, note
                 FROM debugger_facts
                 WHERE ?1 IS NULL OR binary_sha256 = ?1
                 ORDER BY binary_sha256, kind, address, id",
            )
            .map_err(e)?;
        let rows = st
            .query_map([&filter_sha], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<i64>>(2)?,
                    r.get::<_, Option<i64>>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                ))
            })
            .map_err(e)?;
        for row in rows {
            let (sha, fkind, addr, tgt, val, src, note) = row.map_err(e)?;
            lines.push(
                json!({
                    "kind": "debugger_fact",
                    "sha256": sha,
                    "fact_kind": fkind,
                    "address": addr.map(|a| format!("0x{:x}", a as u64)),
                    "target_address": tgt.map(|a| format!("0x{:x}", a as u64)),
                    "value": val,
                    "source": src,
                    "note": note,
                })
                .to_string(),
            );
        }
    }

    let mut out = lines.join("\n");
    out.push('\n');
    Ok(out)
}

fn parse_addr(v: &Value) -> Option<u64> {
    v.as_str()
        .and_then(|s| u64::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok())
        .or_else(|| v.as_u64())
}

/// Import annotations from a `kire-annotations-v1` JSONL string into `conn`.
pub fn import_annotations(conn: &Connection, text: &str) -> Result<ImportStats, String> {
    let mut stats = ImportStats::default();
    let ts = super::now();

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("//") || trimmed.starts_with('#') {
            continue;
        }
        let Ok(v) = serde_json::from_str::<Value>(trimmed) else {
            stats.skipped += 1;
            continue;
        };
        if v.get("format").is_some() {
            continue;
        }
        let Some(kind) = v["kind"].as_str() else {
            stats.skipped += 1;
            continue;
        };
        let Some(sha) = v["sha256"].as_str() else {
            stats.skipped += 1;
            continue;
        };

        match kind {
            "name" => {
                if let (Some(addr), Some(name)) = (parse_addr(&v["address"]), v["name"].as_str()) {
                    conn.execute(
                        "INSERT OR REPLACE INTO user_names(binary_sha256, address, name, updated)
                         VALUES (?1, ?2, ?3, ?4)",
                        params![sha, addr as i64, name, ts],
                    )
                    .map_err(e)?;
                    stats.names += 1;
                } else {
                    stats.skipped += 1;
                }
            }
            "comment" => {
                if let (Some(addr), Some(ctext)) = (parse_addr(&v["address"]), v["text"].as_str()) {
                    let scope = v["scope"].as_str().unwrap_or("line");
                    conn.execute(
                        "INSERT OR REPLACE INTO comments(binary_sha256, address, scope, text, updated)
                         VALUES (?1, ?2, ?3, ?4, ?5)",
                        params![sha, addr as i64, scope, ctext, ts],
                    )
                    .map_err(e)?;
                    stats.comments += 1;
                } else {
                    stats.skipped += 1;
                }
            }
            "prototype" => {
                if let (Some(addr), Some(decl)) =
                    (parse_addr(&v["address"]), v["declaration"].as_str())
                {
                    conn.execute(
                        "INSERT OR REPLACE INTO user_prototypes(binary_sha256, address, decl, updated)
                         VALUES (?1, ?2, ?3, ?4)",
                        params![sha, addr as i64, decl, ts],
                    )
                    .map_err(e)?;
                    stats.prototypes += 1;
                } else {
                    stats.skipped += 1;
                }
            }
            "variable" => {
                if let (Some(addr), Some(var)) = (parse_addr(&v["address"]), v["var"].as_str()) {
                    let name = v["name"].as_str();
                    let ty = v["type"].as_str();
                    conn.execute(
                        "INSERT OR REPLACE INTO user_variables(binary_sha256, address, var, name, type, updated)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                        params![sha, addr as i64, var, name, ty, ts],
                    )
                    .map_err(e)?;
                    stats.variables += 1;
                } else {
                    stats.skipped += 1;
                }
            }
            "bookmark" => {
                if let (Some(addr), Some(note)) = (parse_addr(&v["address"]), v["note"].as_str()) {
                    conn.execute(
                        "INSERT INTO bookmarks(binary_sha256, address, note, created)
                         VALUES (?1, ?2, ?3, ?4)",
                        params![sha, addr as i64, note, ts],
                    )
                    .map_err(e)?;
                    stats.bookmarks += 1;
                } else {
                    stats.skipped += 1;
                }
            }
            "struct_name" => {
                if let (Some(key), Some(name)) = (
                    v["anchor"].as_str().or_else(|| v["layout_key"].as_str()),
                    v["name"].as_str(),
                ) {
                    conn.execute(
                        "INSERT OR REPLACE INTO struct_names(binary_sha256, anchor, name, updated)
                         VALUES (?1, ?2, ?3, ?4)",
                        params![sha, key, name, ts],
                    )
                    .map_err(e)?;
                    stats.struct_names += 1;
                } else {
                    stats.skipped += 1;
                }
            }
            "debugger_fact" => {
                let fkind = v["fact_kind"].as_str().unwrap_or("manual");
                let addr = parse_addr(&v["address"]);
                let tgt = parse_addr(&v["target_address"]);
                let val = v["value"].as_str().unwrap_or("");
                let src = v["source"].as_str().unwrap_or("import");
                let note = v["note"].as_str().unwrap_or("");
                super::debug_facts::record_fact(
                    conn,
                    &super::debug_facts::FactInput {
                        binary_sha256: sha,
                        kind: fkind,
                        address: addr,
                        target_address: tgt,
                        value: val,
                        source: src,
                        note,
                    },
                )?;
                stats.debugger_facts += 1;
            }
            _ => stats.skipped += 1,
        }
    }
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mem_db() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(include_str!("schema.sql")).unwrap();
        conn
    }

    #[test]
    fn annotations_and_debugger_facts_round_trip_across_projects() {
        let db1 = mem_db();
        let sha = "deadbeef0123456789";
        let ts = "2026-12-12T00:00:00Z";
        db1.execute(
            "INSERT INTO user_names(binary_sha256, address, name, updated) VALUES (?1, ?2, ?3, ?4)",
            params![sha, 0x401000i64, "decrypt_packet", ts],
        )
        .unwrap();
        db1.execute(
            "INSERT INTO comments(binary_sha256, address, scope, text, updated) VALUES (?1, ?2, 'line', ?3, ?4)",
            params![sha, 0x401010i64, "XOR loop", ts],
        )
        .unwrap();
        db1.execute(
            "INSERT INTO bookmarks(binary_sha256, address, note, created) VALUES (?1, ?2, ?3, ?4)",
            params![sha, 0x401000i64, "interesting", ts],
        )
        .unwrap();
        super::super::debug_facts::record_fact(
            &db1,
            &super::super::debug_facts::FactInput {
                binary_sha256: sha,
                kind: "indirect_call",
                address: Some(0x401020),
                target_address: Some(0x402500),
                value: "rax",
                source: "gdb",
                note: "resolved handler",
            },
        )
        .unwrap();

        let exported = export_annotations(&db1, None).unwrap();
        assert!(exported.contains("kire-annotations-v1"));
        assert!(exported.contains("decrypt_packet"));
        assert!(exported.contains("indirect_call"));

        let db2 = mem_db();
        let stats = import_annotations(&db2, &exported).unwrap();
        assert_eq!(stats.names, 1);
        assert_eq!(stats.comments, 1);
        assert_eq!(stats.bookmarks, 1);
        assert_eq!(stats.debugger_facts, 1);
        assert_eq!(stats.skipped, 0);

        let facts = super::super::debug_facts::list_facts(&db2, None, Some("indirect_call"), None).unwrap();
        assert_eq!(facts.len(), 1);
        assert_eq!(facts[0]["target_address"].as_str(), Some("0x402500"));
        assert_eq!(facts[0]["source"].as_str(), Some("gdb"));
    }
}
