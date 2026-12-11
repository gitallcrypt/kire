//! Recovered structs against the source's (`check-decompiler`, blind):
//! for each parameter the debug information declares a pointer to a
//! struct, the struct the decompiler recovered for it on its own (from how
//! the whole program uses its pointers) against the real one. Which of the
//! recovered members are at a real member's offset (precision), which of
//! the real members were found (recall), with the right width and kind
//! (pointer, integer, floating point); whether the recovered struct is no
//! bigger than the real one; and recovered structs that stand for more
//! than one real struct (merged), or real structs split over several.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde_json::{Value, json};

use crate::decompile::ctypes::{Abi, Record, TypeEnv};
use crate::decompile::proto::{CType, Proto, TKind};

/// A member as compared: where it starts, how many bytes, what it is.
/// A span (`array`): an array or union; a recovered member anywhere in it
/// counts as found at it.
#[derive(Clone, Debug, PartialEq)]
struct Leaf {
    offset: u32,
    size: u32,
    kind: char,
    span: bool,
}

fn kind_of(t: &CType) -> char {
    match t.kind {
        TKind::Pointer => 'p',
        TKind::Float => 'f',
        TKind::Aggregate => 'a',
        _ => 'i',
    }
}

/// The real struct's members as leaves: nested structs flattened, small
/// arrays by element, big arrays and unions as spans.
fn leaves(env: &TypeEnv, r: &Record, base: u32, depth: u32, out: &mut Vec<Leaf>) {
    for f in &r.fields {
        let at = base + f.offset;
        // The recovered structs' padding (`unsigned char _18[8]`).
        let n = &f.name;
        if n.len() > 1 && n.starts_with('_') && n[1..].chars().all(|c| c.is_ascii_hexdigit()) {
            continue;
        }
        if let Some((first, bits)) = f.bits {
            // Bit fields sharing bytes: one member over them all.
            let end = at + (first + bits).div_ceil(8).max(1);
            if let Some(l) = out
                .last_mut()
                .filter(|l| l.span && l.kind == 'i' && at < l.offset + l.size)
            {
                l.size = l.size.max(end - l.offset);
                continue;
            }
            out.push(Leaf {
                offset: at,
                size: end - at,
                kind: 'i',
                span: true,
            });
            continue;
        }
        if let Some(inner) = env.record_of(&f.ty).filter(|_| depth < 4) {
            if inner.union {
                out.push(Leaf {
                    offset: at,
                    size: inner.size,
                    kind: 'a',
                    span: true,
                });
            } else {
                leaves(env, inner, at, depth + 1, out);
            }
            continue;
        }
        // Arrays: the element type is the pointee, the size the whole.
        let array = f.ty.kind == TKind::Aggregate && f.ty.pointee.is_some();
        if array {
            let e = f.ty.pointee.as_deref().unwrap();
            let n = f.ty.size.checked_div(e.size).unwrap_or(0);
            // (Not character arrays: a string's bytes are one member.)
            if e.size > 1 && n <= 16 && env.record_of(e).is_none() && e.pointee.is_none() {
                for k in 0..n {
                    out.push(Leaf {
                        offset: at + k * e.size,
                        size: e.size,
                        kind: kind_of(e),
                        span: false,
                    });
                }
            } else {
                out.push(Leaf {
                    offset: at,
                    size: f.ty.size,
                    kind: 'a',
                    span: true,
                });
            }
            continue;
        }
        // (An aggregate not found by name, such as an anonymous union:
        // a span.)
        out.push(Leaf {
            offset: at,
            size: f.ty.size,
            kind: kind_of(&f.ty),
            span: f.ty.kind == TKind::Aggregate,
        });
    }
}

/// One recovered struct against one real struct.
#[derive(Clone, Debug, Default)]
pub struct PairScore {
    /// Recovered members, and those at a real member.
    pub members: usize,
    pub found: usize,
    /// Of those found: the same width, the same kind.
    pub width: usize,
    pub kind: usize,
    /// Real members (leaves), and those found (in a sum: each real struct
    /// once, its members found by any of the recovered structs that stand
    /// for it).
    pub real: usize,
    pub real_found: usize,
    hit: BTreeSet<usize>,
    /// Recovered members past the real struct's end (not counted as
    /// wrong: the real struct may be the first member of a bigger one, as
    /// C programs derive one struct from another).
    pub beyond: usize,
    /// Recovered and real sizes.
    pub size: u32,
    pub real_size: u32,
    /// Parameters of this pair.
    pub params: usize,
    /// In a sum: the recovered structs no bigger than the real one.
    pub within: usize,
}

fn compare(real: &[Leaf], rec: &[Leaf], real_size: u32) -> PairScore {
    let mut s = PairScore {
        members: rec.len(),
        real: real.len(),
        ..Default::default()
    };
    let mut hit: BTreeSet<usize> = BTreeSet::new();
    for m in rec {
        if m.offset >= real_size {
            s.beyond += 1;
            continue;
        }
        let at = real.iter().position(|l| {
            l.offset == m.offset || (l.span && m.offset > l.offset && m.offset < l.offset + l.size)
        });
        if let Some(k) = at {
            let l = &real[k];
            s.found += 1;
            hit.insert(k);
            if l.size == m.size || (l.span && m.offset + m.size <= l.offset + l.size) {
                s.width += 1;
            }
            if l.kind == m.kind || (l.span && l.kind == 'a') {
                s.kind += 1;
            }
        }
    }
    s.real_found = hit.len();
    s.hit = hit;
    s
}

/// The scores of a binary's recovered structs.
#[derive(Clone, Debug, Default)]
pub struct Report {
    /// Parameters the source declares a pointer to a struct, and those
    /// given a recovered struct.
    pub params: usize,
    pub params_with: usize,
    /// Each (recovered struct, real struct) pair once.
    pub pairs: BTreeMap<(String, String), PairScore>,
    /// C++ classes: their vtables and bases against the real ones.
    pub classes: ClassScore,
}

/// Recovered C++ classes against the debug information's: which real
/// classes with a vtable the decompiler made a class for (by the vtable's
/// address: `class_402008`, or a class RTTI names), and whether the base
/// it gave each is the real one.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ClassScore {
    /// Real classes with a vtable of their own (where their object
    /// starts), and those found.
    pub real: usize,
    pub found: usize,
    /// Classes found that the debug information says have a base with a
    /// vtable: those given a base, and those given the right one.
    pub with_base: usize,
    pub based: usize,
    pub base_right: usize,
    /// Classes made for vtables no real class has (not counted as wrong:
    /// a real class may lack the debug information's description).
    pub extra: usize,
}

/// Score the recovered classes `rec` against the real ones `real`.
pub fn score_classes(rec: &crate::decompile::structs::Recovered, real: &TypeEnv) -> ClassScore {
    let mut sc = ClassScore::default();
    // The real classes by their vtable (the one at their object's start).
    let mut by_vtable: BTreeMap<u64, &str> = BTreeMap::new();
    for (&a, (name, off)) in &real.vtables {
        if *off == 0 {
            by_vtable.insert(a, name.as_str());
        }
    }
    let real_names: BTreeSet<&str> = by_vtable.values().copied().collect();
    // Each recovered class as the real class it stands for.
    let classes: BTreeSet<&str> = rec
        .classes
        .values()
        .map(String::as_str)
        .chain(rec.vtables.values().map(String::as_str))
        .collect();
    let as_real = |c: &str| -> Option<&str> {
        match crate::decompile::unnamed_class_vtable(c) {
            Some(a) => by_vtable.get(&a).copied(),
            None => real_names.get(c).copied(),
        }
    };
    let mut found: BTreeMap<&str, &str> = BTreeMap::new();
    for c in &classes {
        match as_real(c) {
            Some(r) => {
                found.insert(r, c);
            }
            None => sc.extra += 1,
        }
    }
    sc.real = real_names.len();
    sc.found = found.len();
    for (r, c) in &found {
        let Some(rb) = real
            .base_at_start(r)
            .filter(|b| real_names.contains(b.as_str()))
        else {
            continue;
        };
        sc.with_base += 1;
        if let Some(b) = rec.bases.get(*c) {
            sc.based += 1;
            if as_real(b) == Some(rb.as_str()) {
                sc.base_right += 1;
            }
        }
    }
    sc
}

impl Report {
    /// Each recovered struct's main pair: the real struct it has most
    /// members of (then: most parameters). The other pairs are parameters
    /// given another struct's layout (merged).
    fn main_pairs(&self) -> BTreeSet<(&str, &str)> {
        let mut best: BTreeMap<&str, (&str, usize, usize)> = BTreeMap::new();
        for ((r, t), p) in &self.pairs {
            let e = best.entry(r).or_insert((t, p.found, p.params));
            if (p.found, p.params) > (e.1, e.2) {
                *e = (t, p.found, p.params);
            }
        }
        best.into_iter().map(|(r, (t, _, _))| (r, t)).collect()
    }

    /// The main pairs summed (each real struct's members once, found by
    /// any of the recovered structs standing for it).
    pub fn sum(&self) -> PairScore {
        let main = self.main_pairs();
        let mut t = PairScore::default();
        let mut reals: BTreeMap<&str, (usize, BTreeSet<usize>)> = BTreeMap::new();
        for ((r, real), p) in &self.pairs {
            if !main.contains(&(r.as_str(), real.as_str())) {
                continue;
            }
            t.members += p.members;
            t.found += p.found;
            t.width += p.width;
            t.kind += p.kind;
            t.beyond += p.beyond;
            t.params += p.params;
            if p.size <= p.real_size {
                t.within += 1;
            }
            let e = reals.entry(real).or_insert((p.real, BTreeSet::new()));
            e.1.extend(&p.hit);
        }
        for (n, hit) in reals.values() {
            t.real += n;
            t.real_found += hit.len();
        }
        t
    }

    /// Parameters given a struct that stands mainly for another real
    /// struct, and the recovered structs that do (of those recovered).
    pub fn merged(&self) -> (usize, usize, usize) {
        let main = self.main_pairs();
        let mut params = 0;
        let mut recs: BTreeSet<&str> = BTreeSet::new();
        for ((r, t), p) in &self.pairs {
            if !main.contains(&(r.as_str(), t.as_str())) {
                params += p.params;
                recs.insert(r);
            }
        }
        (params, recs.len(), main.len())
    }

    /// Real structs, and those more than one recovered struct stands for.
    pub fn split(&self) -> (usize, usize) {
        let mut by_real: BTreeMap<&str, usize> = BTreeMap::new();
        for (_, t) in self.main_pairs() {
            *by_real.entry(t).or_default() += 1;
        }
        (by_real.len(), by_real.values().filter(|&&n| n > 1).count())
    }

    pub fn to_json(&self) -> Value {
        let t = self.sum();
        let (merged_params, merged, recovered) = self.merged();
        let (reals, split) = self.split();
        json!({
            "params": self.params, "params_with": self.params_with,
            "recovered": recovered, "real_structs": reals,
            "members": t.members, "beyond": t.beyond, "found": t.found,
            "width": t.width, "kind": t.kind,
            "real": t.real, "real_found": t.real_found,
            "within": t.within,
            "merged_params": merged_params, "merged": merged, "split": split,
            "classes": {
                "real": self.classes.real, "found": self.classes.found,
                "with_base": self.classes.with_base, "based": self.classes.based,
                "base_right": self.classes.base_right, "extra": self.classes.extra,
            },
        })
    }
}

/// Score the recovered structs `rec` (declarations in C, parameter types)
/// against the real ones: the debug information's prototypes `protos` and
/// types `real`.
pub fn score<S: std::hash::BuildHasher>(
    rec: &crate::decompile::structs::Recovered,
    protos: &HashMap<u64, Proto, S>,
    real: &TypeEnv,
    abi: Abi,
) -> Report {
    let (env, _) = crate::decompile::ctypes::parse_header(&rec.decls, abi, &TypeEnv::default());
    let mut rep = Report {
        classes: score_classes(rec, real),
        ..Default::default()
    };
    for (&addr, p) in protos {
        for (k, q) in p.params.iter().enumerate() {
            let Some(pointee) =
                q.ty.pointee
                    .as_deref()
                    .filter(|_| q.ty.kind == TKind::Pointer)
            else {
                continue;
            };
            let Some(want) = real
                .record_of(pointee)
                .filter(|r| !r.union && !r.fields.is_empty())
            else {
                continue;
            };
            rep.params += 1;
            let Some(text) = rec.params.get(&(addr, k as u32)) else {
                continue;
            };
            let Some(got) = env
                .parse_type(text, abi)
                .and_then(|t| t.pointee.map(|b| *b))
                .and_then(|t| env.record_of(&t).cloned())
            else {
                continue;
            };
            rep.params_with += 1;
            let key = (got.name.clone(), want.name.clone());
            if let Some(p) = rep.pairs.get_mut(&key) {
                p.params += 1;
                continue;
            }
            let mut real_leaves = Vec::new();
            leaves(real, want, 0, 0, &mut real_leaves);
            let mut got_leaves = Vec::new();
            leaves(&env, &got, 0, 0, &mut got_leaves);
            let mut s = compare(&real_leaves, &got_leaves, want.size);
            s.params = 1;
            // (To see what was compared: KIRE_LAYOUTS_SHOW=1.)
            if crate::switches::on("KIRE_LAYOUTS_SHOW") {
                let show = |l: &[Leaf]| {
                    l.iter()
                        .map(|l| {
                            format!(
                                "{:x}:{}{}{}",
                                l.offset,
                                l.size,
                                l.kind,
                                if l.span { "*" } else { "" }
                            )
                        })
                        .collect::<Vec<_>>()
                        .join(" ")
                };
                eprintln!(
                    "{} ({}) vs {} ({}): found {}/{} ({} beyond), real {}/{}\n  real {}\n  got  {}",
                    got.name,
                    got.size,
                    want.name,
                    want.size,
                    s.found,
                    s.members - s.beyond,
                    s.beyond,
                    s.real_found,
                    s.real,
                    show(&real_leaves),
                    show(&got_leaves)
                );
            }
            s.size = got.size;
            s.real_size = want.size;
            rep.pairs.insert(key, s);
        }
    }
    rep
}

/// The report as a line of text.
pub fn line(rep: &Report) -> String {
    let c = &rep.classes;
    let classes = if c.real > 0 {
        format!(
            "; C++ classes: {} of {} with a vtable found ({} more made), bases {} of {} given, {} right",
            c.found, c.real, c.extra, c.based, c.with_base, c.base_right
        )
    } else {
        String::new()
    };
    let t = rep.sum();
    let pct = |a: usize, b: usize| {
        if b == 0 {
            "-".to_string()
        } else {
            format!("{:.0}%", 100.0 * a as f64 / b as f64)
        }
    };
    let (merged_params, merged, recovered) = rep.merged();
    let (reals, split) = rep.split();
    format!(
        "structs: {} of {} struct parameters given one ({} recovered structs for {} real); members at a real member {} ({}/{}, {} past its end), real members found {} ({}/{}); widths {}, kinds {}; no bigger than the real struct {}; given another struct's layout {} parameters ({} structs); real structs split {}{}",
        rep.params_with,
        rep.params,
        recovered,
        reals,
        pct(t.found, t.members - t.beyond),
        t.found,
        t.members - t.beyond,
        t.beyond,
        pct(t.real_found, t.real),
        t.real_found,
        t.real,
        pct(t.width, t.found),
        pct(t.kind, t.found),
        pct(t.within, recovered),
        merged_params,
        merged,
        split,
        classes,
    )
}
