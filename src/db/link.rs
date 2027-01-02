//! Linking the binaries in a project together.
//!
//! Two kinds of links are (re)computed from scratch every time the project
//! changes:
//!
//! - each dependency row gets `resolved_id`, the row of the library it names
//!   (by the path it was found at, or else by file name / soname / install
//!   name, among binaries of the same format and architecture);
//! - each import gets `resolved_symbol_id` and `resolved_binary_id`, the
//!   exported symbol that provides it, the way the platform's loader would
//!   bind it:
//!   - PE: in the named DLL, by name or ordinal, following forwarders;
//!   - Mach-O: in the named dylib (two-level namespace) and the libraries it
//!     re-exports; flat-namespace imports search all dependencies;
//!   - ELF: breadth-first through the dependency tree (the loader's search
//!     order), preferring the file and version the import asks for;
//!   - relocatable objects: other objects of the same archive, then any
//!     object of the same format and architecture in the project.

use std::collections::{HashMap, HashSet, VecDeque};

use rusqlite::{Transaction, params};

pub struct Stats {
    pub deps: usize,
    pub deps_linked: usize,
    pub deps_api_set: usize,
    pub imports: usize,
    pub imports_linked: usize,
    /// Functions named after functions with the same code.
    pub matched: usize,
}

impl Stats {
    pub fn summary(&self) -> String {
        let mut s = format!(
            "linked {}/{} dependencies to binaries in the project",
            self.deps_linked,
            self.deps - self.deps_api_set
        );
        if self.deps_api_set > 0 {
            s.push_str(&format!(" ({} API sets not counted)", self.deps_api_set));
        }
        s.push_str(&format!(
            ", resolved {}/{} imports",
            self.imports_linked, self.imports
        ));
        if self.matched > 0 {
            s.push_str(&format!(
                ", named {} functions after others with the same code",
                self.matched
            ));
        }
        s.push('\n');
        s
    }
}

struct Bin {
    id: i64,
    name: String,
    path: String,
    format: String,
    arch: String,
    kind: String,
    soname: Option<String>,
}

impl Bin {
    fn is_pe(&self) -> bool {
        self.format.starts_with("pe")
    }
    fn is_macho(&self) -> bool {
        self.format.starts_with("mach-o")
    }
    /// "lib.a" for an archive member "lib.a(member.o)".
    fn archive(&self) -> Option<&str> {
        self.path
            .strip_suffix(')')
            .and_then(|p| p.rfind('(').map(|i| &self.path[..i]))
    }
}

struct Dep {
    id: i64,
    binary_id: i64,
    library: String,
    kind: String,
    lookup: String,
    resolved_path: Option<String>,
}

#[derive(Clone)]
struct Export {
    id: i64,
    version: Option<String>,
    ordinal: Option<i64>,
    forwarder: Option<String>,
    weak: bool,
}

#[derive(Default)]
struct Exports {
    by_name: HashMap<String, Vec<Export>>,
    by_ordinal: HashMap<i64, Export>,
}

fn base_name(p: &str) -> &str {
    p.rsplit(['/', '\\']).next().unwrap_or(p)
}

/// "libfoo.dylib" for a universal-binary slice "libfoo.dylib[x86_64]".
fn strip_slice(name: &str) -> &str {
    match name
        .strip_suffix(']')
        .and_then(|n| n.rfind('[').map(|i| &name[..i]))
    {
        Some(n) => n,
        None => name,
    }
}

/// Whether binary `b` is what a dependency named `lib` refers to.
fn names_match(b: &Bin, lib: &str) -> bool {
    if b.is_pe() {
        let l = lib.to_ascii_lowercase();
        let with_ext = if l.contains('.') {
            l.clone()
        } else {
            format!("{l}.dll")
        };
        b.name.to_ascii_lowercase() == with_ext
            || b.soname.as_deref().map(str::to_ascii_lowercase) == Some(with_ext)
    } else if b.is_macho() {
        b.soname.as_deref() == Some(lib)
            || strip_slice(&b.path) == lib
            || strip_slice(&b.name) == base_name(lib)
    } else {
        b.soname.as_deref() == Some(lib) || b.path == lib || b.name == base_name(lib)
    }
}

pub fn link(tx: &Transaction) -> rusqlite::Result<Stats> {
    // --- Load the project. ---------------------------------------------
    let bins: Vec<Bin> = {
        let mut st = tx.prepare(
            "SELECT id, name, path, format, arch, kind, soname FROM binaries ORDER BY id",
        )?;
        st.query_map([], |r| {
            Ok(Bin {
                id: r.get(0)?,
                name: r.get(1)?,
                path: r.get(2)?,
                format: r.get(3)?,
                arch: r.get(4)?,
                kind: r.get(5)?,
                soname: r.get(6)?,
            })
        })?
        .collect::<Result<_, _>>()?
    };
    let by_id: HashMap<i64, &Bin> = bins.iter().map(|b| (b.id, b)).collect();
    let by_path: HashMap<&str, &Bin> = bins.iter().map(|b| (b.path.as_str(), b)).collect();

    let deps: Vec<Dep> = {
        let mut st = tx.prepare("SELECT id, binary_id, library, kind, lookup, resolved_path FROM dependencies ORDER BY id")?;
        st.query_map([], |r| {
            Ok(Dep {
                id: r.get(0)?,
                binary_id: r.get(1)?,
                library: r.get(2)?,
                kind: r.get(3)?,
                lookup: r.get(4)?,
                resolved_path: r.get(5)?,
            })
        })?
        .collect::<Result<_, _>>()?
    };

    // --- Dependencies -> binaries. -------------------------------------
    let mut stats = Stats {
        deps: deps.len(),
        deps_linked: 0,
        deps_api_set: 0,
        imports: 0,
        imports_linked: 0,
        matched: 0,
    };
    // binary id -> [(dependency, resolved binary)] in load order.
    let mut graph: HashMap<i64, Vec<(&Dep, Option<i64>)>> = HashMap::new();
    tx.execute("DELETE FROM dep_targets", [])?;
    tx.execute("DELETE FROM import_targets", [])?;
    {
        let mut upd = tx.prepare("UPDATE dependencies SET resolved_id = ?2 WHERE id = ?1")?;
        let mut ins_dt =
            tx.prepare("INSERT OR IGNORE INTO dep_targets(dep_id, resolved_id) VALUES (?1, ?2)")?;
        for d in &deps {
            let Some(owner) = by_id.get(&d.binary_id) else {
                continue;
            };
            if d.lookup == "api-set" {
                stats.deps_api_set += 1;
            }
            let same = |b: &&Bin| {
                b.id != owner.id
                    && b.format == owner.format
                    && b.arch == owner.arch
                    && b.kind != "object"
            };
            let target = if owner.format.starts_with("dalvik-dex") && d.library.ends_with(".so") {
                let mut matches: Vec<&Bin> = bins
                    .iter()
                    .filter(|b| {
                        b.id != owner.id
                            && b.format.starts_with("elf")
                            && b.kind == "shared-library"
                            && names_match(b, &d.library)
                    })
                    .collect();
                matches.sort_by_key(|b| jni_lib_priority(owner, b));
                // If any match lives inside the same extracted APK dir, restrict to that APK.
                if matches.first().is_some_and(|b| same_apk_dir(owner, b)) {
                    matches.retain(|b| same_apk_dir(owner, b));
                }
                for m in &matches {
                    ins_dt.execute(params![d.id, m.id])?;
                }
                matches.first().map(|b| b.id)
            } else {
                d.resolved_path
                    .as_deref()
                    .and_then(|p| {
                        let same_file = |b: &&Bin| b.format == owner.format && b.arch == owner.arch;
                        by_path.get(p).copied().filter(same_file).or_else(|| {
                            // The matching slice of a universal binary.
                            bins.iter()
                                .filter(same_file)
                                .find(|b| b.path.len() > p.len() && strip_slice(&b.path) == p)
                        })
                    })
                    .or_else(|| {
                        bins.iter()
                            .filter(same)
                            .find(|b| names_match(b, &d.library))
                    })
                    .map(|b| b.id)
            };
            if target.is_some() {
                stats.deps_linked += 1;
            }
            upd.execute(params![d.id, target])?;
            graph.entry(d.binary_id).or_default().push((d, target));
        }
    }

    // --- Exported symbols. ---------------------------------------------
    let mut exports: HashMap<i64, Exports> = HashMap::new();
    {
        let mut st = tx.prepare("SELECT id, binary_id, name, version, ordinal, forwarder, binding FROM symbols WHERE exported = 1")?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, i64>(1)?,
                r.get::<_, String>(2)?,
                Export {
                    id: r.get(0)?,
                    version: r.get(3)?,
                    ordinal: r.get(4)?,
                    forwarder: r.get(5)?,
                    weak: r.get::<_, String>(6)? == "weak",
                },
            ))
        })?;
        for row in rows {
            let (bin, name, ex) = row?;
            let e = exports.entry(bin).or_default();
            if let Some(o) = ex.ordinal {
                e.by_ordinal.insert(o, ex.clone());
            }
            e.by_name.entry(name).or_default().push(ex);
        }
    }

    // --- Imports -> exported symbols. ----------------------------------
    struct Imp {
        id: i64,
        binary_id: i64,
        library: Option<String>,
        name: String,
        ordinal: Option<i64>,
        version: Option<String>,
    }
    let imports: Vec<Imp> = {
        let mut st = tx.prepare("SELECT id, binary_id, library, name, ordinal, version FROM imports ORDER BY binary_id, id")?;
        st.query_map([], |r| {
            Ok(Imp {
                id: r.get(0)?,
                binary_id: r.get(1)?,
                library: r.get(2)?,
                name: r.get(3)?,
                ordinal: r.get(4)?,
                version: r.get(5)?,
            })
        })?
        .collect::<Result<_, _>>()?
    };
    stats.imports = imports.len();

    let ctx = Ctx {
        by_id: &by_id,
        bins: &bins,
        graph: &graph,
        exports: &exports,
    };
    let mut scope_cache: HashMap<i64, Vec<i64>> = HashMap::new();
    let mut upd = tx.prepare(
        "UPDATE imports SET resolved_symbol_id = ?2, resolved_binary_id = ?3 WHERE id = ?1",
    )?;
    let mut ins_it = tx.prepare(
        "INSERT OR IGNORE INTO import_targets(import_id, resolved_symbol_id, resolved_binary_id)
         VALUES (?1, ?2, ?3)",
    )?;
    let mut provider_bins: HashSet<i64> = HashSet::new();
    for imp in &imports {
        let Some(owner) = by_id.get(&imp.binary_id) else {
            continue;
        };
        let found = if owner.kind == "object" {
            ctx.object_lookup(owner, &imp.name)
        } else if owner.is_pe() {
            imp.library.as_deref().and_then(|lib| {
                let target = ctx.dep_target(owner.id, lib)?;
                ctx.pe_lookup(target, &imp.name, imp.ordinal, 0)
            })
        } else if owner.is_macho() {
            match imp.library.as_deref() {
                Some(lib) => ctx
                    .dep_target(owner.id, lib)
                    .and_then(|t| ctx.macho_lookup(t, &imp.name, &mut HashSet::new())),
                None => {
                    let scope = scope_cache
                        .entry(owner.id)
                        .or_insert_with(|| ctx.load_order(owner.id));
                    scope
                        .iter()
                        .find_map(|&b| ctx.macho_lookup(b, &imp.name, &mut HashSet::new()))
                }
            }
        } else if owner.format.starts_with("dalvik-dex") && imp.name.starts_with("Java_") {
            // Dalvik `.dex` `native` methods import `Java_pkg_Class_method`: link to
            // ALL matching ABI ELF shared libraries in the same APK (keeping the
            // primary 64-bit ABI in the scalar columns and all ABIs in `import_targets`).
            let all = ctx.jni_lookup_all(owner, &imp.name, imp.version.as_deref());
            for &(sym_id, bin_id) in &all {
                ins_it.execute(params![imp.id, sym_id, bin_id])?;
                provider_bins.insert(bin_id);
            }
            all.first().copied()
        } else if owner.format.starts_with("dalvik-dex") {
            // Multi-DEX call linking: resolve calls to classes defined in sibling
            // `classes2.dex`, `classes3.dex`, ... inside the same extracted APK.
            ctx.dex_lookup(owner, imp.library.as_deref(), &imp.name)
        } else {
            let scope = scope_cache
                .entry(owner.id)
                .or_insert_with(|| ctx.load_order(owner.id));
            ctx.elf_lookup(
                scope,
                imp.library.as_deref(),
                &imp.name,
                imp.version.as_deref(),
            )
        };
        if let Some((_, bin_id)) = found {
            stats.imports_linked += 1;
            provider_bins.insert(bin_id);
        }
        upd.execute(params![imp.id, found.map(|f| f.0), found.map(|f| f.1)])?;
    }
    drop(upd);
    drop(ins_it);
    // Resolve cross-DEX virtual/interface/inherited dispatch edges across sibling
    // `.dex` files in multi-DEX APKs and include affected binaries in count sync.
    let (vcall_caller_bins, vcall_callee_bins) = link_cross_dex_vcalls(tx, &bins)?;
    provider_bins.extend(vcall_callee_bins);
    if !vcall_caller_bins.is_empty() {
        let mut sync_calls = tx.prepare(
            "UPDATE functions SET
                calls = (SELECT COUNT(*) FROM calls c WHERE c.caller_id = functions.id)
                      + (SELECT COUNT(DISTINCT v.site) FROM vcalls v
                         WHERE v.caller_id = functions.id
                           AND NOT EXISTS (
                               SELECT 1 FROM calls c
                               WHERE c.caller_id = v.caller_id AND c.site = v.site
                           ))
             WHERE binary_id = ?1",
        )?;
        for bid in vcall_caller_bins {
            sync_calls.execute([bid])?;
        }
    }
    // Keep `functions.callers` in sync with cross-binary import callers for
    // provider binaries so exported functions called from other binaries (such
    // as `Java_*` JNI entries across all ABI `.so`s or sibling DEX methods)
    // show their callers in the Functions table.
    if !provider_bins.is_empty() {
        let mut sync_callers = tx.prepare(
            "UPDATE functions SET
                callers = (SELECT COUNT(*) FROM calls c WHERE c.callee_id = functions.id)
                        + (SELECT COUNT(*) FROM vcalls v WHERE v.callee_id = functions.id)
                        + (SELECT COUNT(DISTINCT c.rowid)
                           FROM symbols s
                           JOIN (
                               SELECT binary_id, library, name, resolved_symbol_id
                               FROM imports WHERE resolved_symbol_id IS NOT NULL
                               UNION
                               SELECT i.binary_id, i.library, i.name, it.resolved_symbol_id
                               FROM import_targets it JOIN imports i ON i.id = it.import_id
                           ) ri ON ri.resolved_symbol_id = s.id
                           JOIN calls c ON c.binary_id = ri.binary_id AND c.import_name = ri.name
                                AND (c.import_library IS NULL OR ri.library IS NULL OR c.import_library = ri.library COLLATE NOCASE)
                           JOIN functions cf ON cf.id = c.caller_id
                           WHERE s.binary_id = functions.binary_id
                             AND s.address IN (functions.address, functions.address + 1)
              AND (s.address = functions.address OR s.address & 1 AND NOT EXISTS
                   (SELECT 1 FROM functions e WHERE e.binary_id = s.binary_id AND e.address = s.address))
                             AND s.exported = 1
                             AND cf.import_name IS NULL)
             WHERE binary_id = ?1",
        )?;
        for bid in provider_bins {
            sync_callers.execute([bid])?;
        }
    }
    // Names from code signatures, then what functions do (which needs the
    // imports resolved and the names).
    stats.matched = super::analysis::match_signatures(tx)?;
    super::analysis::compute_tags(tx)?;
    Ok(stats)
}

struct Ctx<'a> {
    by_id: &'a HashMap<i64, &'a Bin>,
    bins: &'a [Bin],
    graph: &'a HashMap<i64, Vec<(&'a Dep, Option<i64>)>>,
    exports: &'a HashMap<i64, Exports>,
}

impl Ctx<'_> {
    /// The project binary a dependency of `owner` named `lib` resolved to.
    fn dep_target(&self, owner: i64, lib: &str) -> Option<i64> {
        let deps = self.graph.get(&owner)?;
        deps.iter()
            .find(|(d, _)| d.library == lib)
            .or_else(|| {
                deps.iter()
                    .find(|(d, _)| d.library.eq_ignore_ascii_case(lib))
            })
            .and_then(|(_, t)| *t)
    }

    /// Libraries in the order the ELF loader searches them: breadth-first
    /// through DT_NEEDED, each once. (Mach-O flat namespace: the same.)
    fn load_order(&self, root: i64) -> Vec<i64> {
        let mut order = Vec::new();
        let mut seen = HashSet::from([root]);
        let mut queue = VecDeque::from([root]);
        while let Some(b) = queue.pop_front() {
            for (d, t) in self.graph.get(&b).map(Vec::as_slice).unwrap_or(&[]) {
                // (Not the libraries loaded by name at run time: their
                // symbols are looked up by the program, not bound.)
                if let Some(t) = t
                    && d.kind != "interpreter"
                    && d.kind != "run-time"
                    && seen.insert(*t)
                {
                    order.push(*t);
                    queue.push_back(*t);
                }
            }
        }
        // The dynamic linker itself provides a few symbols (e.g. _r_debug,
        // __tls_get_addr); search it last.
        let interp = self
            .graph
            .get(&root)
            .and_then(|v| v.iter().find(|(d, _)| d.kind == "interpreter"))
            .and_then(|(_, t)| *t);
        if let Some(i) = interp
            && seen.insert(i)
        {
            order.push(i);
        }
        order
    }

    fn elf_lookup(
        &self,
        scope: &[i64],
        file: Option<&str>,
        name: &str,
        version: Option<&str>,
    ) -> Option<(i64, i64)> {
        let find_in = |b: i64, strict: bool| -> Option<(i64, i64)> {
            let cands = self.exports.get(&b)?.by_name.get(name)?;
            let pick = match version {
                Some(v) => cands
                    .iter()
                    .find(|e| e.version.as_deref() == Some(v))
                    .or_else(|| {
                        // An unversioned definition satisfies a versioned
                        // reference (the loader accepts it, with a warning).
                        if strict {
                            None
                        } else {
                            cands.iter().find(|e| e.version.is_none())
                        }
                    }),
                None => cands.iter().find(|e| !e.weak).or(cands.first()),
            };
            pick.map(|e| (e.id, b))
        };
        // The file the version requirement names, if it is in scope.
        if let Some(file) = file
            && let Some(&b) = scope
                .iter()
                .find(|&&b| self.by_id.get(&b).is_some_and(|bin| names_match(bin, file)))
            && let Some(hit) = find_in(b, true)
        {
            return Some(hit);
        }
        // Prefer a strong definition anywhere in scope over a weak one.
        let mut weak = None;
        for &b in scope {
            if let Some(hit) = find_in(b, false) {
                let is_weak = self.exports[&b].by_name[name]
                    .iter()
                    .any(|e| e.id == hit.0 && e.weak);
                if !is_weak {
                    return Some(hit);
                }
                weak.get_or_insert(hit);
            }
        }
        weak
    }

    fn pe_lookup(
        &self,
        dll: i64,
        name: &str,
        ordinal: Option<i64>,
        depth: u32,
    ) -> Option<(i64, i64)> {
        let ex = self.exports.get(&dll)?;
        let hit = match ordinal {
            Some(o) => ex.by_ordinal.get(&o),
            None => ex.by_name.get(name).and_then(|v| v.first()),
        }?;
        // Follow a forwarder ("NTDLL.RtlAllocateHeap" or "DLL.#12") when the
        // target DLL is in the project; otherwise the forwarder itself is the
        // provider.
        if let (Some(fwd), true) = (&hit.forwarder, depth < 8)
            && let Some((module, sym)) = fwd.rsplit_once('.')
        {
            let target = self.dep_target(dll, module).or_else(|| {
                let owner = self.by_id.get(&dll)?;
                self.bins
                    .iter()
                    .find(|b| {
                        b.id != dll
                            && b.format == owner.format
                            && b.arch == owner.arch
                            && names_match(b, module)
                    })
                    .map(|b| b.id)
            });
            if let Some(t) = target {
                let next = match sym.strip_prefix('#').and_then(|n| n.parse::<i64>().ok()) {
                    Some(o) => self.pe_lookup(t, sym, Some(o), depth + 1),
                    None => self.pe_lookup(t, sym, None, depth + 1),
                };
                if next.is_some() {
                    return next;
                }
            }
        }
        Some((hit.id, dll))
    }

    /// A symbol from a dylib, or from the libraries it re-exports.
    fn macho_lookup(&self, lib: i64, name: &str, seen: &mut HashSet<i64>) -> Option<(i64, i64)> {
        if !seen.insert(lib) {
            return None;
        }
        if let Some(e) = self
            .exports
            .get(&lib)
            .and_then(|ex| ex.by_name.get(name))
            .and_then(|v| v.first())
        {
            return Some((e.id, lib));
        }
        let deps = self.graph.get(&lib)?;
        deps.iter()
            .filter(|(d, _)| d.kind == "reexport")
            .filter_map(|(_, t)| *t)
            .find_map(|t| self.macho_lookup(t, name, seen))
    }

    /// An undefined symbol of a relocatable object: defined by another
    /// object of the same archive, else by any compatible object.
    fn object_lookup(&self, owner: &Bin, name: &str) -> Option<(i64, i64)> {
        let compatible = |b: &&Bin| {
            b.id != owner.id
                && b.kind == "object"
                && b.format == owner.format
                && b.arch == owner.arch
        };
        let find = |b: &Bin| -> Option<(i64, i64)> {
            let v = self.exports.get(&b.id)?.by_name.get(name)?;
            v.iter()
                .find(|e| !e.weak)
                .or(v.first())
                .map(|e| (e.id, b.id))
        };
        if let Some(ar) = owner.archive()
            && let Some(hit) = self
                .bins
                .iter()
                .filter(compatible)
                .filter(|b| b.archive() == Some(ar))
                .find_map(find)
        {
            return Some(hit);
        }
        self.bins.iter().filter(compatible).find_map(find)
    }

    /// Resolve a Dalvik cross-DEX method import (`library = Some("com.example.Extra")`,
    /// `name = "Extra.helper"`) against sibling `.dex` files in the same extracted APK.
    fn dex_lookup(&self, owner: &Bin, library: Option<&str>, name: &str) -> Option<(i64, i64)> {
        for b in self.bins {
            if b.id == owner.id
                || !b.format.starts_with("dalvik-dex")
                || !same_apk_dir(owner, b)
            {
                continue;
            }
            let Some(cands) = self.exports.get(&b.id).and_then(|e| e.by_name.get(name)) else {
                continue;
            };
            let hit = match library {
                Some(lib) => cands.iter().find(|e| e.version.as_deref() == Some(lib)),
                None => cands.first(),
            };
            if let Some(ex) = hit {
                return Some((ex.id, b.id));
            }
        }
        None
    }

    /// Resolve a Dalvik JNI `Java_pkg_Class_method` import against ALL matching
    /// ABI ELF `.so` shared libraries in the same APK (or project if standalone),
    /// ordered by ABI priority (64-bit first). Falls back to dynamically registered
    /// `JNI_RegisterNatives::<name><signature>` bindings discovered via `JNI_OnLoad`.
    fn jni_lookup_all(&self, owner: &Bin, name: &str, dyn_sig: Option<&str>) -> Vec<(i64, i64)> {
        let mut candidates: Vec<&Bin> = self
            .bins
            .iter()
            .filter(|b| {
                b.id != owner.id && b.format.starts_with("elf") && b.kind == "shared-library"
            })
            .collect();
        candidates.sort_by_key(|b| jni_lib_priority(owner, b));
        let overload_prefix = format!("{name}__");
        let dyn_name = dyn_sig.map(|sig| format!("JNI_RegisterNatives::{sig}"));
        let mut out: Vec<(i64, i64)> = Vec::new();
        let mut any_same_dir = false;
        for b in candidates {
            let in_same_dir = same_apk_dir(owner, b);
            if any_same_dir && !in_same_dir {
                break;
            }
            let Some(e) = self.exports.get(&b.id) else {
                continue;
            };
            let hit = e
                .by_name
                .get(name)
                .and_then(|list| list.iter().find(|x| !x.weak).or_else(|| list.first()))
                .or_else(|| {
                    e.by_name.iter().find_map(|(sym_name, list)| {
                        sym_name
                            .starts_with(&overload_prefix)
                            .then(|| list.iter().find(|x| !x.weak).or_else(|| list.first()))
                            .flatten()
                    })
                })
                .or_else(|| {
                    dyn_name.as_deref().and_then(|dn| {
                        e.by_name
                            .get(dn)
                            .and_then(|list| list.iter().find(|x| !x.weak).or_else(|| list.first()))
                    })
                });
            if let Some(ex) = hit {
                if in_same_dir {
                    any_same_dir = true;
                }
                out.push((ex.id, b.id));
            }
        }
        out
    }
}

fn same_apk_dir(owner: &Bin, lib: &Bin) -> bool {
    std::path::Path::new(&owner.path)
        .parent()
        .is_some_and(|dir| std::path::Path::new(&lib.path).starts_with(dir))
}

/// Resolve virtual, interface, and inherited call edges that cross sibling `.dex`
/// files inside the same extracted APK directory, storing them in `vcalls`.
/// Returns `(caller_bins_changed, callee_bins_changed)` for count resynchronisation.
fn link_cross_dex_vcalls(
    tx: &Transaction,
    bins: &[Bin],
) -> rusqlite::Result<(HashSet<i64>, HashSet<i64>)> {
    let mut by_dir: HashMap<std::path::PathBuf, Vec<&Bin>> = HashMap::new();
    for b in bins {
        if b.format.starts_with("dalvik-dex")
            && let Some(dir) = std::path::Path::new(&b.path).parent()
        {
            by_dir.entry(dir.to_path_buf()).or_default().push(b);
        }
    }
    let mut caller_bins = HashSet::new();
    let mut callee_bins = HashSet::new();

    for group in by_dir.values() {
        if group.len() < 2 {
            continue;
        }
        // Clear any previously linked cross-DEX vcalls for this APK group while
        // keeping intra-DEX vcalls (where callee belongs to the same binary).
        for b in group {
            let removed = tx.execute(
                "DELETE FROM vcalls
                 WHERE binary_id = ?1
                   AND callee_id NOT IN (SELECT id FROM functions WHERE binary_id = ?1)",
                [b.id],
            )?;
            if removed > 0 {
                caller_bins.insert(b.id);
                callee_bins.extend(group.iter().map(|g| g.id));
            }
        }

        let mut parsed: Vec<(i64, crate::dex::DexFile)> = Vec::new();
        for b in group {
            if let Ok(bytes) = std::fs::read(&b.path)
                && let Ok(dex) = crate::dex::parse(&bytes)
            {
                parsed.push((b.id, dex));
            }
        }
        if parsed.len() < 2 {
            continue;
        }
        let refs: Vec<(i64, &crate::dex::DexFile)> =
            parsed.iter().map(|(id, d)| (*id, d)).collect();
        let vcalls = crate::dex::bytecode::collect_cross_dex_vcalls(&refs);
        if vcalls.is_empty() {
            continue;
        }

        // Map `(binary_id, address) -> function_id` for all DEXs in this group.
        let mut fn_id: HashMap<(i64, u64), i64> = HashMap::new();
        {
            let mut st = tx.prepare(
                "SELECT address, COALESCE(piece_of, id) FROM functions WHERE binary_id = ?1",
            )?;
            for b in group {
                let rows = st.query_map([b.id], |r| {
                    Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)?))
                })?;
                for row in rows {
                    let (addr, fid) = row?;
                    fn_id.insert((b.id, addr), fid);
                }
            }
        }

        let mut ins = tx.prepare(
            "INSERT INTO vcalls(binary_id, caller_id, site, callee_id, tail, via_class, slot)
             SELECT ?1, ?2, ?3, ?4, 0, ?5, NULL
             WHERE NOT EXISTS (
                 SELECT 1 FROM vcalls
                 WHERE caller_id = ?2 AND site = ?3 AND callee_id = ?4
             )",
        )?;
        for vc in vcalls {
            let Some(&cid) = fn_id.get(&(vc.caller_bin, vc.caller)) else {
                continue;
            };
            let Some(&tid) = fn_id.get(&(vc.callee_bin, vc.callee)) else {
                continue;
            };
            let inserted = ins.execute(params![
                vc.caller_bin,
                cid,
                vc.site as i64,
                tid,
                vc.via.as_str(),
            ])?;
            if inserted > 0 {
                caller_bins.insert(vc.caller_bin);
                callee_bins.insert(vc.callee_bin);
            }
        }
    }

    Ok((caller_bins, callee_bins))
}

/// Rank candidate native `.so` libraries for a Dalvik `.dex` file:
/// prefer libraries inside the same extracted APK directory, then 64-bit ABIs.
fn jni_lib_priority(owner: &Bin, lib: &Bin) -> (u8, u8, i64) {
    let same_dir = same_apk_dir(owner, lib);
    let abi_rank = match lib.arch.as_str() {
        "aarch64" => 0,
        "i386:x86-64" | "x86_64" => 1,
        "armv7" | "arm" => 2,
        "i386" | "x86" => 3,
        _ => 4,
    };
    (u8::from(!same_dir), abi_rank, lib.id)
}
