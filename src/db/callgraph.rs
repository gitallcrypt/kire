//! The call graph around a function: its callers some levels up and its
//! callees some levels down, across binaries (a call to an import is
//! followed to the function in the library that provides it). Used by the
//! viewer's *Call graph* and the MCP server.

use std::collections::{HashMap, VecDeque};

use rusqlite::Connection;
use serde_json::{Value, json};

use super::funcs::{self, FnRef};

/// A node: a function in the project, or an import nothing in the project
/// provides, or an address that isn't a known function.
#[derive(Clone)]
struct Node {
    key: String,
    function: Option<FnRef>,
    /// Import nodes: `library!name`; address nodes: `sub_ADDR`.
    label: String,
    import: bool,
    /// Distance from the function asked about: negative for callers.
    depth: i32,
    /// Calls through pointers (no known target) it makes.
    indirect: usize,
    /// Neighbours left out because the graph got too big.
    more_callers: usize,
    more_callees: usize,
    expanded_up: bool,
    expanded_down: bool,
}

#[derive(Default)]
struct Edge {
    sites: Vec<i64>,
    /// Where the caller takes the callee's address instead (a callback
    /// passed on, a pointer stored).
    refs: Vec<i64>,
    tail: bool,
    /// The import the call goes through (to another binary).
    via: Option<String>,
    /// The library function the address taken is given to (a callback
    /// registered: `RegisterClassExW`, `SetTimer`, `CreateThread`).
    registered: Option<String>,
    /// Resolved virtual or indirect-field call sites (`vcalls`).
    vsites: Vec<i64>,
    /// Dispatch label for `vsites` (e.g. `Dog[3]` or `VfsMethods`).
    vcall_via: Option<String>,
}

/// How many calls after the address is taken the registering call may be
/// (a `WNDCLASS` filled with `LoadIcon`, `LoadCursor`, `GetStockObject`
/// between).
const REGISTER_WITHIN: i64 = 8;

/// The library function taking a callback that function `from` calls
/// soonest after `site` (where it takes a function's address), within a
/// few calls and with only library calls between: what registers the
/// callback.
fn registered_with(conn: &Connection, from: i64, site: i64) -> Option<String> {
    let mut st = conn
        .prepare_cached(
            "SELECT import_name FROM calls WHERE caller_id = ?1 AND site > ?2 ORDER BY site LIMIT ?3",
        )
        .ok()?;
    let names: Vec<Option<String>> = st
        .query_map(rusqlite::params![from, site, REGISTER_WITHIN], |r| r.get(0))
        .ok()?
        .flatten()
        .collect();
    // Over library calls that take none (`LoadIcon`, `LoadCursor` while a
    // `WNDCLASS` is filled), not over the program's own (`atexit` linked
    // in: what it is given is its).
    for n in names {
        let n = n?;
        if crate::functions::takes_callback(&n, 4) || crate::functions::takes_callback(&n, 8) {
            return Some(n);
        }
    }
    None
}

pub struct Limits {
    pub up: i32,
    pub down: i32,
    pub max_nodes: usize,
}

fn fn_key(f: &FnRef) -> String {
    format!("f{}", f.id)
}

/// The call graph around function `id`.
pub fn call_graph(conn: &Connection, id: i64, lim: &Limits) -> Result<Value, String> {
    // (A piece of a function laid out in pieces: the whole function's.)
    let id: i64 = conn
        .query_row(
            "SELECT COALESCE(piece_of, id) FROM functions WHERE id = ?1",
            [id],
            |r| r.get(0),
        )
        .unwrap_or(id);
    let center = conn
        .query_row(
            &format!(
                "SELECT f.id, f.binary_id, b.name, {}, f.address FROM functions f JOIN binaries b ON b.id = f.binary_id WHERE f.id = ?1",
                funcs::label("f")
            ),
            [id],
            |r| {
                Ok(FnRef {
                    id: r.get(0)?,
                    binary_id: r.get(1)?,
                    binary: r.get(2)?,
                    label: r.get(3)?,
                    address: r.get(4)?,
                })
            },
        )
        .map_err(|e| e.to_string())?;
    let mut nodes: Vec<Node> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    let mut edges: HashMap<(usize, usize), Edge> = HashMap::new();
    let add = |nodes: &mut Vec<Node>, index: &mut HashMap<String, usize>, n: Node| -> usize {
        if let Some(&i) = index.get(&n.key) {
            return i;
        }
        index.insert(n.key.clone(), nodes.len());
        nodes.push(n);
        nodes.len() - 1
    };
    let node_of = |f: &FnRef, depth: i32| Node {
        key: fn_key(f),
        label: f.label.clone(),
        function: Some(f.clone()),
        import: false,
        depth,
        indirect: 0,
        more_callers: 0,
        more_callees: 0,
        expanded_up: false,
        expanded_down: false,
    };
    let c = add(&mut nodes, &mut index, node_of(&center, 0));
    let mut queue: VecDeque<(usize, bool)> = VecDeque::from([(c, true), (c, false)]);
    const PER_NODE: i64 = 400;
    while let Some((i, down)) = queue.pop_front() {
        let depth = nodes[i].depth;
        if nodes[i].import {
            continue;
        }
        let Some(f) = nodes[i].function.clone() else {
            continue;
        };
        if down {
            if nodes[i].expanded_down || depth >= lim.down {
                continue;
            }
            nodes[i].expanded_down = true;
            let calls = funcs::callees(conn, f.id, PER_NODE).map_err(|e| e.to_string())?;
            let mut indirect = 0;
            for cl in calls {
                let (target, via) = if let Some(r) = &cl.remote {
                    (node_of(r, depth + 1), cl.import.clone())
                } else if let Some(imp) = &cl.import {
                    // An import nothing in the project provides (the stub,
                    // if any, is where the link goes).
                    (
                        Node {
                            key: format!("i{imp}"),
                            label: imp.clone(),
                            function: cl.local.clone(),
                            import: true,
                            ..node_of(&f, depth + 1)
                        },
                        None,
                    )
                } else if let Some(l) = &cl.local {
                    (node_of(l, depth + 1), None)
                } else if let Some(t) = cl.target {
                    (
                        Node {
                            key: format!("a{}:{t:x}", f.binary_id),
                            label: format!("sub_{t:x}"),
                            function: None,
                            ..node_of(&f, depth + 1)
                        },
                        None,
                    )
                } else {
                    indirect += 1;
                    continue;
                };
                let known = index.get(&target.key).copied();
                let j = match known {
                    Some(j) => j,
                    None if nodes.len() >= lim.max_nodes => {
                        nodes[i].more_callees += 1;
                        continue;
                    }
                    None => {
                        let j = add(&mut nodes, &mut index, target);
                        queue.push_back((j, true));
                        j
                    }
                };
                let e = edges.entry((i, j)).or_default();
                if e.sites.is_empty() {
                    e.tail = cl.tail;
                } else {
                    e.tail &= cl.tail;
                }
                e.sites.push(cl.site);
                if e.via.is_none() {
                    e.via = via;
                }
            }
            nodes[i].indirect = indirect;
            // Functions whose addresses it takes (callbacks it passes on).
            for (g, site) in funcs::refs_from(conn, f.id, PER_NODE).map_err(|e| e.to_string())? {
                let j = match index.get(&fn_key(&g)).copied() {
                    Some(j) => j,
                    None if nodes.len() >= lim.max_nodes => {
                        nodes[i].more_callees += 1;
                        continue;
                    }
                    None => {
                        let j = add(&mut nodes, &mut index, node_of(&g, depth + 1));
                        queue.push_back((j, true));
                        j
                    }
                };
                let e = edges.entry((i, j)).or_default();
                if !e.refs.contains(&site) {
                    e.refs.push(site);
                }
            }
            // Resolved virtual and indirect-field calls (`vcalls`).
            for vc in funcs::vcallees(conn, f.id, PER_NODE).map_err(|e| e.to_string())? {
                let j = match index.get(&fn_key(&vc.function)).copied() {
                    Some(j) => j,
                    None if nodes.len() >= lim.max_nodes => {
                        nodes[i].more_callees += 1;
                        continue;
                    }
                    None => {
                        let j = add(&mut nodes, &mut index, node_of(&vc.function, depth + 1));
                        queue.push_back((j, true));
                        j
                    }
                };
                let e = edges.entry((i, j)).or_default();
                if !e.vsites.contains(&vc.site) {
                    if e.sites.is_empty() && e.vsites.is_empty() {
                        e.tail = vc.tail;
                    } else {
                        e.tail &= vc.tail;
                    }
                    e.vsites.push(vc.site);
                }
                if e.vcall_via.is_none() {
                    e.vcall_via = vc.via_label();
                }
            }
        } else {
            if nodes[i].expanded_up || depth <= -lim.up {
                continue;
            }
            nodes[i].expanded_up = true;
            for cl in funcs::callers(conn, f.id, PER_NODE).map_err(|e| e.to_string())? {
                let key = fn_key(&cl.function);
                let j = match index.get(&key).copied() {
                    Some(j) => j,
                    None if nodes.len() >= lim.max_nodes => {
                        nodes[i].more_callers += 1;
                        continue;
                    }
                    None => {
                        let j = add(&mut nodes, &mut index, node_of(&cl.function, depth - 1));
                        queue.push_back((j, false));
                        j
                    }
                };
                let e = edges.entry((j, i)).or_default();
                if e.sites.contains(&cl.site) {
                    continue;
                }
                if e.sites.is_empty() {
                    e.tail = cl.tail;
                } else {
                    e.tail &= cl.tail;
                }
                e.sites.push(cl.site);
                if e.via.is_none() {
                    e.via = cl.via.clone();
                }
            }
            // Functions that take its address.
            for (from, site) in funcs::refs_to(conn, f.id, PER_NODE).map_err(|e| e.to_string())? {
                let Some(g) = from else { continue };
                let j = match index.get(&fn_key(&g)).copied() {
                    Some(j) => j,
                    None if nodes.len() >= lim.max_nodes => {
                        nodes[i].more_callers += 1;
                        continue;
                    }
                    None => {
                        let j = add(&mut nodes, &mut index, node_of(&g, depth - 1));
                        queue.push_back((j, false));
                        j
                    }
                };
                let e = edges.entry((j, i)).or_default();
                if !e.refs.contains(&site) {
                    e.refs.push(site);
                }
            }
            // Resolved virtual and indirect-field callers (`vcalls`).
            for vc in funcs::vcallers(conn, f.id, PER_NODE).map_err(|e| e.to_string())? {
                let j = match index.get(&fn_key(&vc.function)).copied() {
                    Some(j) => j,
                    None if nodes.len() >= lim.max_nodes => {
                        nodes[i].more_callers += 1;
                        continue;
                    }
                    None => {
                        let j = add(&mut nodes, &mut index, node_of(&vc.function, depth - 1));
                        queue.push_back((j, false));
                        j
                    }
                };
                let e = edges.entry((j, i)).or_default();
                if !e.vsites.contains(&vc.site) {
                    if e.sites.is_empty() && e.vsites.is_empty() {
                        e.tail = vc.tail;
                    } else {
                        e.tail &= vc.tail;
                    }
                    e.vsites.push(vc.site);
                }
                if e.vcall_via.is_none() {
                    e.vcall_via = vc.via_label();
                }
            }
        }
    }
    // Calls among the nodes found that the search didn't walk (a caller of
    // the function that also calls one of its callees).
    let ids: HashMap<i64, usize> = nodes
        .iter()
        .enumerate()
        .filter(|(_, n)| !n.import)
        .filter_map(|(i, n)| Some((n.function.as_ref()?.id, i)))
        .collect();
    for (i, n) in nodes.iter().enumerate() {
        if n.expanded_down || n.import {
            continue;
        }
        let Some(f) = &n.function else { continue };
        for cl in funcs::callees(conn, f.id, PER_NODE).map_err(|e| e.to_string())? {
            let to = cl.remote.as_ref().or(if cl.import.is_none() {
                cl.local.as_ref()
            } else {
                None
            });
            let Some(&j) = to.and_then(|t| ids.get(&t.id)) else {
                continue;
            };
            let e = edges.entry((i, j)).or_default();
            if !e.sites.contains(&cl.site) {
                e.tail = if e.sites.is_empty() {
                    cl.tail
                } else {
                    e.tail && cl.tail
                };
                e.sites.push(cl.site);
                if e.via.is_none() && cl.remote.is_some() {
                    e.via = cl.import.clone();
                }
            }
        }
        for (g, site) in funcs::refs_from(conn, f.id, PER_NODE).map_err(|e| e.to_string())? {
            let Some(&j) = ids.get(&g.id) else { continue };
            let e = edges.entry((i, j)).or_default();
            if !e.refs.contains(&site) {
                e.refs.push(site);
            }
        }
        for vc in funcs::vcallees(conn, f.id, PER_NODE).map_err(|e| e.to_string())? {
            let Some(&j) = ids.get(&vc.function.id) else {
                continue;
            };
            let e = edges.entry((i, j)).or_default();
            if !e.vsites.contains(&vc.site) {
                if e.sites.is_empty() && e.vsites.is_empty() {
                    e.tail = vc.tail;
                } else {
                    e.tail &= vc.tail;
                }
                e.vsites.push(vc.site);
            }
            if e.vcall_via.is_none() {
                e.vcall_via = vc.via_label();
            }
        }
    }
    // What registers the callbacks whose addresses are taken.
    for ((a, _), e) in edges.iter_mut() {
        let Some(f) = nodes[*a].function.as_ref().filter(|_| !nodes[*a].import) else {
            continue;
        };
        e.registered = e.refs.iter().find_map(|&s| registered_with(conn, f.id, s));
    }
    let nodes_json: Vec<Value> = nodes
        .iter()
        .map(|n| {
            let f = n.function.as_ref();
            json!({
                "key": n.key,
                "id": f.map(|f| f.id),
                "label": n.label,
                "binary_id": f.map(|f| f.binary_id),
                "binary": f.map(|f| f.binary.clone()),
                "address": f.filter(|_| !n.import).map(|f| format!("{:x}", f.address)),
                "import": n.import,
                "depth": n.depth,
                "indirect": n.indirect,
                "more_callers": n.more_callers,
                "more_callees": n.more_callees,
                // Whether its callers / callees are all shown.
                "callers_shown": n.expanded_up,
                "callees_shown": n.expanded_down,
            })
        })
        .collect();
    let mut edge_list: Vec<(&(usize, usize), &Edge)> = edges.iter().collect();
    edge_list.sort_by_key(|(k, _)| **k);
    let edges_json: Vec<Value> = edge_list
        .into_iter()
        .map(|((a, b), e)| {
            json!({
                "from": a, "to": b, "calls": e.sites.len(), "refs": e.refs.len(),
                "vcalls": e.vsites.len(), "vcall_via": e.vcall_via,
                "tail": e.tail, "via": e.via, "callback_for": e.registered,
                "sites": e.sites.iter().chain(&e.vsites).take(20).map(|s| format!("{s:x}")).collect::<Vec<_>>(),
            })
        })
        .collect();
    let vtables: Vec<Value> = conn
        .prepare_cached(
            "SELECT t.name, s.slot, printf('%x', v.address)
             FROM vtable_slots s JOIN vtables v ON v.id = s.vtable_id JOIN types t ON t.id = v.type_id
             WHERE s.function_id = ?1 ORDER BY t.name, s.slot",
        )
        .ok()
        .and_then(|mut st| {
            st.query_map([id], |r| {
                Ok(json!({
                    "type": r.get::<_, String>(0)?,
                    "slot": r.get::<_, i64>(1)?,
                    "vtable": r.get::<_, String>(2)?,
                }))
            })
            .ok()
            .map(|rows| rows.flatten().collect())
        })
        .unwrap_or_default();
    Ok(
        json!({ "center": 0, "nodes": nodes_json, "edges": edges_json, "vtables": vtables,
               "up": lim.up, "down": lim.down, "max_nodes": lim.max_nodes }),
    )
}

/// Whole-binary call graph seeded from the binary's entry point and exports,
/// expanded downward up to `lim.down` levels and `lim.max_nodes` nodes.
pub fn binary_call_graph(conn: &Connection, binary_id: i64, lim: &Limits) -> Result<Value, String> {
    let label_sql = funcs::label("f");
    let mut roots: Vec<FnRef> = Vec::new();
    let mut seen_ids = std::collections::HashSet::new();
    let push_rows = |roots: &mut Vec<FnRef>,
                     seen_ids: &mut std::collections::HashSet<i64>,
                     sql: &str,
                     params: &[&dyn rusqlite::ToSql]|
     -> Result<(), String> {
        let mut st = conn.prepare(sql).map_err(|e| e.to_string())?;
        let rs = st
            .query_map(params, |r| {
                Ok(FnRef {
                    id: r.get(0)?,
                    binary_id: r.get(1)?,
                    binary: r.get(2)?,
                    label: r.get(3)?,
                    address: r.get(4)?,
                })
            })
            .map_err(|e| e.to_string())?;
        for r in rs.flatten() {
            if seen_ids.insert(r.id) {
                roots.push(r);
            }
        }
        Ok(())
    };
    push_rows(
        &mut roots,
        &mut seen_ids,
        &format!(
            "SELECT f.id, f.binary_id, b.name, {label_sql}, f.address
             FROM functions f JOIN binaries b ON b.id = f.binary_id
             WHERE f.binary_id = ?1 AND b.entry IS NOT NULL AND f.address = b.entry AND f.import_name IS NULL
             LIMIT 1"
        ),
        &[&binary_id],
    )?;
    push_rows(
        &mut roots,
        &mut seen_ids,
        &format!(
            "SELECT f.id, f.binary_id, b.name, {label_sql}, f.address
             FROM functions f JOIN binaries b ON b.id = f.binary_id
             WHERE f.binary_id = ?1 AND f.import_name IS NULL
               AND f.name IN ('main', 'wmain', 'WinMain', 'wWinMain', 'DllMain', '_start')
             ORDER BY f.address LIMIT 10"
        ),
        &[&binary_id],
    )?;
    push_rows(
        &mut roots,
        &mut seen_ids,
        &format!(
            "SELECT f.id, f.binary_id, b.name, {label_sql}, f.address
             FROM functions f JOIN binaries b ON b.id = f.binary_id
             WHERE f.binary_id = ?1 AND f.exported = 1 AND f.import_name IS NULL
             ORDER BY f.calls DESC, f.address LIMIT 40"
        ),
        &[&binary_id],
    )?;
    if roots.is_empty() {
        push_rows(
            &mut roots,
            &mut seen_ids,
            &format!(
                "SELECT f.id, f.binary_id, b.name, {label_sql}, f.address
                 FROM functions f JOIN binaries b ON b.id = f.binary_id
                 WHERE f.binary_id = ?1 AND f.import_name IS NULL
                 ORDER BY f.calls DESC, f.address LIMIT 12"
            ),
            &[&binary_id],
        )?;
    }

    let mut nodes: Vec<Node> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    let mut edges: HashMap<(usize, usize), Edge> = HashMap::new();
    let add = |nodes: &mut Vec<Node>, index: &mut HashMap<String, usize>, n: Node| -> usize {
        if let Some(&i) = index.get(&n.key) {
            return i;
        }
        index.insert(n.key.clone(), nodes.len());
        nodes.push(n);
        nodes.len() - 1
    };
    let node_of = |f: &FnRef, depth: i32| Node {
        key: fn_key(f),
        label: f.label.clone(),
        function: Some(f.clone()),
        import: false,
        depth,
        indirect: 0,
        more_callers: 0,
        more_callees: 0,
        expanded_up: true,
        expanded_down: false,
    };
    let mut queue: VecDeque<usize> = VecDeque::new();
    let mut root_indices = Vec::new();
    for r in roots.into_iter().take(lim.max_nodes) {
        let i = add(&mut nodes, &mut index, node_of(&r, 0));
        root_indices.push(i);
        queue.push_back(i);
    }
    const PER_NODE: i64 = 200;
    while let Some(i) = queue.pop_front() {
        let depth = nodes[i].depth;
        if nodes[i].import || nodes[i].expanded_down || depth >= lim.down {
            continue;
        }
        let Some(f) = nodes[i].function.clone() else {
            continue;
        };
        nodes[i].expanded_down = true;
        let calls = funcs::callees(conn, f.id, PER_NODE).map_err(|e| e.to_string())?;
        let mut indirect = 0;
        for cl in calls {
            let (target, via) = if let Some(r) = &cl.remote {
                (node_of(r, depth + 1), cl.import.clone())
            } else if let Some(imp) = &cl.import {
                (
                    Node {
                        key: format!("i{imp}"),
                        label: imp.clone(),
                        function: cl.local.clone(),
                        import: true,
                        ..node_of(&f, depth + 1)
                    },
                    None,
                )
            } else if let Some(l) = &cl.local {
                (node_of(l, depth + 1), None)
            } else if let Some(t) = cl.target {
                (
                    Node {
                        key: format!("a{}:{t:x}", f.binary_id),
                        label: format!("sub_{t:x}"),
                        function: None,
                        ..node_of(&f, depth + 1)
                    },
                    None,
                )
            } else {
                indirect += 1;
                continue;
            };
            let j = match index.get(&target.key).copied() {
                Some(j) => j,
                None if nodes.len() >= lim.max_nodes => {
                    nodes[i].more_callees += 1;
                    continue;
                }
                None => {
                    let j = add(&mut nodes, &mut index, target);
                    queue.push_back(j);
                    j
                }
            };
            let e = edges.entry((i, j)).or_default();
            if !e.sites.contains(&cl.site) {
                if e.sites.is_empty() {
                    e.tail = cl.tail;
                } else {
                    e.tail &= cl.tail;
                }
                e.sites.push(cl.site);
                if e.via.is_none() {
                    e.via = via;
                }
            }
        }
        nodes[i].indirect = indirect;
    }
    let nodes_json: Vec<Value> = nodes
        .iter()
        .map(|n| {
            let f = n.function.as_ref();
            json!({
                "key": n.key,
                "id": f.map(|f| f.id),
                "label": n.label,
                "binary_id": f.map(|f| f.binary_id),
                "binary": f.map(|f| f.binary.clone()),
                "address": f.filter(|_| !n.import).map(|f| format!("{:x}", f.address)),
                "import": n.import,
                "depth": n.depth,
                "indirect": n.indirect,
                "more_callers": n.more_callers,
                "more_callees": n.more_callees,
                "callers_shown": n.expanded_up,
                "callees_shown": n.expanded_down,
            })
        })
        .collect();
    let mut edge_list: Vec<(&(usize, usize), &Edge)> = edges.iter().collect();
    edge_list.sort_by_key(|(k, _)| **k);
    let edges_json: Vec<Value> = edge_list
        .into_iter()
        .map(|((a, b), e)| {
            json!({
                "from": a, "to": b, "calls": e.sites.len(), "refs": e.refs.len(),
                "vcalls": e.vsites.len(), "vcall_via": e.vcall_via,
                "tail": e.tail, "via": e.via, "callback_for": e.registered,
                "sites": e.sites.iter().take(20).map(|s| format!("{s:x}")).collect::<Vec<_>>(),
            })
        })
        .collect();
    Ok(json!({
        "center": root_indices.first().copied().unwrap_or(0),
        "roots": root_indices,
        "nodes": nodes_json,
        "edges": edges_json,
        "up": 0,
        "down": lim.down,
        "max_nodes": lim.max_nodes,
        "truncated": nodes.len() >= lim.max_nodes,
    }))
}

/// The call graph as text: one line per call, indented by depth (for the
/// command line and the MCP server).
pub fn as_text(g: &Value) -> String {
    let nodes = g["nodes"].as_array().cloned().unwrap_or_default();
    let edges = g["edges"].as_array().cloned().unwrap_or_default();
    let name = |i: usize| {
        let n = &nodes[i];
        let mut s = n["label"].as_str().unwrap_or("?").to_string();
        if let (Some(b), Some(c)) = (n["binary"].as_str(), nodes[0]["binary"].as_str())
            && b != c
            && !n["import"].as_bool().unwrap_or(false)
        {
            s = format!("{b}!{s}");
        }
        s
    };
    let mut out_edges: HashMap<usize, Vec<(usize, &Value)>> = HashMap::new();
    let mut in_edges: HashMap<usize, Vec<(usize, &Value)>> = HashMap::new();
    for e in &edges {
        let (a, b) = (
            e["from"].as_u64().unwrap_or(0) as usize,
            e["to"].as_u64().unwrap_or(0) as usize,
        );
        out_edges.entry(a).or_default().push((b, e));
        in_edges.entry(b).or_default().push((a, e));
    }
    let note = |e: &Value| {
        let mut s = String::new();
        let k = e["calls"].as_u64().unwrap_or(1);
        let vk = e["vcalls"].as_u64().unwrap_or(0);
        if k > 1 {
            s += &format!(" ×{k}");
        } else if k == 0 && vk > 1 {
            s += &format!(" ×{vk}");
        }
        if vk > 0 {
            let prefix = if k > 0 { "also virtual" } else { "virtual" };
            match e["vcall_via"].as_str() {
                Some(v) => s += &format!(" ({prefix}: {v})"),
                None => s += &format!(" ({prefix})"),
            }
        }
        let refs = e["refs"].as_u64().unwrap_or(0) > 0;
        match e["callback_for"].as_str() {
            Some(api) if refs && k == 0 && vk == 0 => s += &format!(" (callback for {api})"),
            Some(api) if refs => s += &format!(" (also callback for {api})"),
            _ if refs && k == 0 && vk == 0 => s += " (address taken)",
            _ => {}
        }
        if e["tail"].as_bool().unwrap_or(false) {
            s += " (tail call)";
        }
        s
    };
    let mut out = format!("{}\n", name(0));
    if let Some(vts) = g["vtables"].as_array().filter(|a| !a.is_empty()) {
        let list: Vec<String> = vts
            .iter()
            .map(|v| format!("{}[{}]", v["type"].as_str().unwrap_or("?"), v["slot"]))
            .collect();
        out.push_str(&format!("In vtables: {}\n", list.join(", ")));
    }
    // Callers, upwards.
    out += "\nCalled by:\n";
    let mut seen = vec![false; nodes.len()];
    fn walk(
        i: usize,
        level: usize,
        adj: &HashMap<usize, Vec<(usize, &Value)>>,
        seen: &mut [bool],
        name: &dyn Fn(usize) -> String,
        note: &dyn Fn(&Value) -> String,
        out: &mut String,
    ) {
        for (j, e) in adj.get(&i).map(|v| v.as_slice()).unwrap_or(&[]) {
            let again = seen[*j];
            out.push_str(&format!(
                "{}{}{}{}\n",
                "  ".repeat(level),
                name(*j),
                note(e),
                if again && adj.contains_key(j) {
                    " (see above)"
                } else {
                    ""
                }
            ));
            if !again {
                seen[*j] = true;
                walk(*j, level + 1, adj, seen, name, note, out);
            }
        }
    }
    seen[0] = true;
    walk(0, 1, &in_edges, &mut seen, &name, &note, &mut out);
    out += "\nCalls:\n";
    let mut seen = vec![false; nodes.len()];
    seen[0] = true;
    walk(0, 1, &out_edges, &mut seen, &name, &note, &mut out);
    let indirect = nodes[0]["indirect"].as_u64().unwrap_or(0);
    if indirect > 0 {
        out += &format!("  ({indirect} through pointers)\n");
    }
    let more: u64 = nodes
        .iter()
        .map(|n| n["more_callers"].as_u64().unwrap_or(0) + n["more_callees"].as_u64().unwrap_or(0))
        .sum();
    if more > 0 {
        out += &format!(
            "\n({more} more calls left out: the graph is limited to {} functions)\n",
            g["max_nodes"]
        );
    }
    out
}

/// Where a project's binaries call an import: every call site of an
/// imported function whose name matches (`*` and `?` wildcards; without
/// them, the name itself and its `A` and `W` forms), grouped by binary,
/// import and calling function. The import needn't be a function of the
/// project (a system library added with its exports only has none), so
/// `call_graph` can't start from it. Only `binary` (an id) when given.
pub fn import_callers(conn: &Connection, name: &str, binary: Option<i64>) -> Result<Value, String> {
    let name = name.trim();
    if name.is_empty() {
        return Err("give the import's name".into());
    }
    let glob = name.contains(['*', '?']);
    let (cond, pats): (&str, Vec<String>) = if glob {
        let mut p = String::new();
        for c in name.chars() {
            match c {
                '*' => p.push('%'),
                '?' => p.push('_'),
                '%' | '_' | '\\' => {
                    p.push('\\');
                    p.push(c);
                }
                c => p.push(c),
            }
        }
        (
            "(c.import_name LIKE ?1 ESCAPE '\\' OR u.name LIKE ?1 ESCAPE '\\')",
            vec![p],
        )
    } else {
        (
            "(c.import_name IN (?1, ?1 || 'A', ?1 || 'W') OR u.name IN (?1, ?1 || 'A', ?1 || 'W'))",
            vec![name.to_string()],
        )
    };
    let sql = format!(
        "SELECT c.binary_id, b.name, c.import_library, COALESCE(u.name, c.import_name) AS imp_disp, c.caller_id, {}, f.address, c.site, c.tail
         FROM calls c JOIN binaries b ON b.id = c.binary_id JOIN functions f ON f.id = c.caller_id
         LEFT JOIN user_import_names u ON u.library = c.import_library COLLATE NOCASE AND u.import = c.import_name
         WHERE {cond} AND (?2 IS NULL OR c.binary_id = ?2)
         ORDER BY b.name COLLATE NOCASE, imp_disp, f.address, c.site LIMIT 5000",
        funcs::label("f")
    );
    let mut st = conn.prepare(&sql).map_err(|e| e.to_string())?;
    let rows = st
        .query_map(rusqlite::params![pats[0], binary], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, i64>(6)?,
                r.get::<_, i64>(7)?,
                r.get::<_, i64>(8)? != 0,
            ))
        })
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    let truncated = rows.len() >= 5000;
    // binary -> import -> function -> sites
    let mut out: Vec<Value> = Vec::new();
    let mut i = 0;
    while i < rows.len() {
        let (bid, bname, lib, imp) = (
            rows[i].0,
            rows[i].1.clone(),
            rows[i].2.clone(),
            rows[i].3.clone(),
        );
        let mut callers: Vec<Value> = Vec::new();
        while i < rows.len() && rows[i].0 == bid && rows[i].3 == imp {
            let (fid, fname, faddr) = (rows[i].4, rows[i].5.clone(), rows[i].6);
            let mut sites = Vec::new();
            let mut tail = false;
            while i < rows.len() && rows[i].0 == bid && rows[i].3 == imp && rows[i].4 == fid {
                sites.push(format!("{:x}", rows[i].7));
                tail |= rows[i].8;
                i += 1;
            }
            callers.push(json!({
                "function_id": fid, "function": fname, "address": format!("{faddr:x}"),
                "sites": sites, "tail_jump": tail,
            }));
        }
        out.push(json!({
            "binary_id": bid, "binary": bname, "library": lib, "import": imp, "callers": callers,
        }));
    }
    Ok(json!({ "name": name, "imports": out, "truncated": truncated }))
}

/// `import_callers` as text: per binary and import, a line per calling
/// function with its call sites.
pub fn import_callers_text(v: &Value) -> String {
    let mut s = String::new();
    let empty = Vec::new();
    let imports = v["imports"].as_array().unwrap_or(&empty);
    if imports.is_empty() {
        return format!(
            "no calls to an import named {} in the project (search_symbols lists who imports it)\n",
            v["name"].as_str().unwrap_or("")
        );
    }
    for imp in imports {
        let callers = imp["callers"].as_array().unwrap_or(&empty);
        let n: usize = callers
            .iter()
            .map(|c| c["sites"].as_array().map_or(0, |a| a.len()))
            .sum();
        s.push_str(&format!(
            "{} (binary {}) calls {}!{}: {} site{} in {} function{}\n",
            imp["binary"].as_str().unwrap_or(""),
            imp["binary_id"],
            imp["library"].as_str().unwrap_or("?"),
            imp["import"].as_str().unwrap_or(""),
            n,
            if n == 1 { "" } else { "s" },
            callers.len(),
            if callers.len() == 1 { "" } else { "s" },
        ));
        for c in callers {
            let sites: Vec<&str> = c["sites"]
                .as_array()
                .unwrap_or(&empty)
                .iter()
                .filter_map(|x| x.as_str())
                .collect();
            s.push_str(&format!(
                "  {} (id {}, {}): {}{}\n",
                c["function"].as_str().unwrap_or(""),
                c["function_id"],
                c["address"].as_str().unwrap_or(""),
                sites.join(", "),
                if c["tail_jump"].as_bool() == Some(true) {
                    " (a jump)"
                } else {
                    ""
                }
            ));
        }
    }
    if v["truncated"].as_bool() == Some(true) {
        s.push_str("(the first 5000 sites)\n");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decompile::structs::ResolvedCall;

    #[test]
    fn vcalls_appear_in_call_graph_and_text() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(include_str!("schema.sql")).unwrap();
        conn.execute(
            "INSERT INTO binaries(id, name, path, sha256, size, format, arch, kind, bits, endian, explicit, added_at)
             VALUES (1, 'app.exe', '/app.exe', 'deadbeef', 4096, 'pei-x86-64', 'i386:x86-64', 'executable', 64, 'little', 1, '2026-01-01')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO functions(id, binary_id, address, size, size_known, name, section, sources, exported, calls, callers)
             VALUES (1, 1, 4096, 32, 1, 'feed', '.text', 'symbol', 0, 0, 0),
                    (2, 1, 8192, 32, 1, 'Dog::speak', '.text', 'symbol', 0, 0, 0)",
            [],
        )
        .unwrap();
        super::super::analysis::store_vcalls(
            &conn,
            1,
            &[ResolvedCall {
                caller: 4096,
                site: 4112,
                callee: 8192,
                tail: false,
                via_class: Some("Dog".to_string()),
                slot: Some(1),
            }],
        )
        .unwrap();

        let lim = Limits {
            up: 1,
            down: 1,
            max_nodes: 20,
        };
        // From caller (`feed`) downward to `Dog::speak`.
        let g = call_graph(&conn, 1, &lim).unwrap();
        let text = as_text(&g);
        assert!(
            text.contains("Dog::speak (virtual: Dog[1])"),
            "expected virtual callee edge in text:\n{text}"
        );
        // From callee (`Dog::speak`) upward to `feed`.
        let g_up = call_graph(&conn, 2, &lim).unwrap();
        let text_up = as_text(&g_up);
        assert!(
            text_up.contains("feed (virtual: Dog[1])"),
            "expected virtual caller edge in text:\n{text_up}"
        );
    }
}
