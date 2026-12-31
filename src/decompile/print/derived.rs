//! Structs that start with another: what a pointer to the first is when the
//! code reads past it. `FT_Face face` read at `face[1].face_flags` is a
//! `BDF_Face`, `struct { FT_FaceRec root; char* charset_encoding; ... }`,
//! cast in the source: `((BDF_Face)face)->charset_encoding`. C's way of
//! classes (FreeType's drivers, GObject, SQLite's file methods). Change
//! 1029, `KIRE_DERIVED_STRUCTS_OFF`.

use super::Printer;
use crate::decompile::ctypes::TypeEnv;
use crate::decompile::ir::*;
use crate::decompile::proto::{CType, TKind};
use crate::hmap::HashMap;

/// A variable a pointer is kept in: a parameter, or a register's value.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(super) enum Key {
    Param(u32),
    Reg(u8, u16),
}

/// How a pointer is read past what it points at.
#[derive(Default)]
struct Past {
    /// Offsets with the width read there (0: an address made).
    at: Vec<(i64, u8, bool)>,
    /// Stepped or indexed by the struct's size: an array of them.
    array: bool,
}

/// The structs that start with one: their names, and the typedef of a
/// pointer to each where there is one.
type Larger = Vec<(String, Option<String>)>;

/// The structs whose first member is each struct, by its name.
#[derive(Default, Debug)]
pub struct Extends(std::sync::OnceLock<HashMap<String, Larger>>);

// (Another environment's records: worked out again.)
impl Clone for Extends {
    fn clone(&self) -> Self {
        Extends::default()
    }
}

impl Extends {
    fn of<'e>(&'e self, env: &TypeEnv, base: &str) -> &'e [(String, Option<String>)] {
        self.0
            .get_or_init(|| {
                let mut pointers: HashMap<String, String> = HashMap::default();
                for (n, t) in &env.typedefs {
                    if t.kind == TKind::Pointer
                        && let Some(r) = t.pointee.as_deref().and_then(|p| env.record_of(p))
                    {
                        // (The first by name, of several.)
                        let e = pointers.entry(r.name.clone()).or_insert_with(|| n.clone());
                        if n < e {
                            *e = n.clone();
                        }
                    }
                }
                let mut out: HashMap<String, Larger> = HashMap::default();
                for r in env.records.values() {
                    // (Not the standard library's: a tree's node is a
                    // `_Rb_tree_node_base` with the value after it, by the
                    // value's type; the one struct that starts with it was
                    // the tree's header. LevelDB. Change 1042.)
                    if r.name.starts_with("std::") && !crate::switches::on("KIRE_DERIVED_LIBRARY_STRUCTS") {
                        continue;
                    }
                    let mut first = r;
                    let mut seen = 0;
                    while !first.union
                        && let Some(f) = first.fields.first()
                        && f.offset == 0
                        && f.bits.is_none()
                        && let Some(b) = env.record_of(&f.ty)
                        && seen < 8
                    {
                        out.entry(b.name.clone()).or_default().push((r.name.clone(), pointers.get(&r.name).cloned()));
                        first = b;
                        seen += 1;
                    }
                }
                for v in out.values_mut() {
                    v.sort();
                    v.dedup();
                }
                out
            })
            .get(base)
            .map_or(&[], |v| v.as_slice())
    }
}

impl Printer<'_> {
    pub(super) fn derived_key(&self, e: &Expr) -> Option<Key> {
        match e {
            Expr::Param(i, w) if *w == self.f.full => Some(Key::Param(*i)),
            Expr::Loc(Loc::Reg(r)) => Some(match self.param_regs.get(r) {
                Some(&(i, _)) => Key::Param(i),
                None => Key::Reg(*r, 0),
            }),
            Expr::Loc(Loc::Web(r, n)) => Some(Key::Reg(*r, *n)),
            _ => None,
        }
    }

    /// The pointers read past the struct they are declared to point at, and
    /// the struct starting with it they are then: the one a variable of the
    /// function has the type of, else the only one all those reads fit.
    pub(super) fn find_derived(&self) -> HashMap<Key, CType> {
        let mut out = HashMap::default();
        if crate::switches::on("KIRE_DERIVED_STRUCTS_OFF") {
            return out;
        }
        let f = self.f;
        let mut size: HashMap<Key, Option<(String, i64)>> = HashMap::default();
        let mut past: HashMap<Key, Past> = HashMap::default();
        let mut struct_of = |p: &Self, e: &Expr| -> Option<(Key, i64)> {
            let k = p.derived_key(e)?;
            size.entry(k)
                .or_insert_with(|| {
                    let t = crate::decompile::typing::Types::leaf_type(p, e)?;
                    let to = t.pointee.as_deref().filter(|_| t.kind == TKind::Pointer)?;
                    let r = p.env.record_of(to)?;
                    (r.size > 0 && !r.union && !r.layout_unknown()).then(|| (r.name.clone(), i64::from(r.size)))
                })
                .as_ref()
                .map(|x| (k, x.1))
        };
        let offset = |e: &Expr| match e {
            Expr::Const(v, w) => Some(sign_extend(*v, *w)),
            _ => None,
        };
        for s in f.blocks.iter().flat_map(|b| &b.stmts) {
            if let StmtKind::Store(Expr::Bin(BinOp::Add, b, c, _), v, w) = &s.kind
                && let Some(c) = offset(c)
                && let Some((k, n)) = struct_of(self, b)
                && c >= n
            {
                past.entry(k).or_default().at.push((c, *w, v.is_float()));
            }
            // (`p++`.)
            if let StmtKind::Assign(l, Expr::Bin(BinOp::Add | BinOp::Sub, b, c, _)) = &s.kind
                && let Some((k, n)) = struct_of(self, b)
                && (offset(c).is_none() || offset(c).is_some_and(|c| c % n == 0) && self.derived_key(&Expr::Loc(*l)).is_some())
            {
                past.entry(k).or_default().array = true;
            }
            for e in s.exprs() {
                e.walk(&mut |x| match x {
                    Expr::Load(a, w, fl) => {
                        if let Expr::Bin(BinOp::Add, b, c, _) = &**a
                            && let Some(c) = offset(c)
                            && let Some((k, n)) = struct_of(self, b)
                            && c >= n
                        {
                            past.entry(k).or_default().at.push((c, *w, *fl));
                        }
                    }
                    Expr::Bin(BinOp::Add, b, c, _) => {
                        if let Some((k, n)) = struct_of(self, b) {
                            match offset(c) {
                                Some(c) if c >= n => past.entry(k).or_default().at.push((c, 0, false)),
                                Some(_) => {}
                                // (Indexed: by its size, an array.)
                                None => {
                                    if x.scaled_index().is_none()
                                        || matches!(&**c, Expr::Bin(BinOp::Mul, _, m, _) if offset(m) == Some(n))
                                    {
                                        past.entry(k).or_default().array = true;
                                    }
                                }
                            }
                        }
                    }
                    _ => {}
                });
            }
        }
        past.retain(|_, p| !p.array && !p.at.is_empty());
        if past.is_empty() {
            return out;
        }
        // The structs the function's variables and parameters point at.
        // (As they name it: FreeType's `TT_Face`, which `CFF_Face` is too.)
        let mut named: HashMap<String, String> = HashMap::default();
        for t in f
            .vars
            .values()
            .filter(|v| v.debug)
            .filter_map(|v| v.ty.as_ref())
            .chain(f.param_decls.iter().flatten().map(|p| &p.1))
            // (`BDF_Face bdfface = (BDF_Face)face`, one register for both:
            // the parameter's variable, the other only in the debug
            // information.)
            .chain(f.proto.iter().flat_map(|p| p.regs.iter().map(|r| &r.ty).chain(p.locals.iter().map(|l| &l.ty))))
        {
            if let Some(r) = t.pointee.as_deref().and_then(|p| self.env.record_of(p)) {
                named.entry(r.name.clone()).or_insert_with(|| t.text.trim().trim_start_matches("const ").to_string());
            }
        }
        for (k, p) in past {
            let Some(Some((base, _))) = size.get(&k) else { continue };
            let fits: Vec<&(String, Option<String>)> = self
                .env
                .extends
                .of(&self.env, base)
                .iter()
                .filter(|(n, _)| {
                    let Some(r) = self.env.records.get(n) else { return false };
                    let t = CType { text: r.name.clone(), size: r.size, kind: TKind::Aggregate, pointee: None };
                    p.at.iter().all(|&(c, w, fl)| crate::decompile::typing::has_member(&self.env, &t, c, w, fl))
                })
                .collect();
            let own: Vec<_> = fits.iter().filter(|(n, _)| named.contains_key(n)).collect();
            let Some((n, typedef)) = (match (&own[..], &fits[..]) {
                ([x], _) => Some(**x),
                ([], [x]) => Some(*x),
                _ => None,
            }) else {
                continue;
            };
            let r = &self.env.records[n];
            let to = CType { text: r.name.clone(), size: r.size, kind: TKind::Aggregate, pointee: None };
            out.insert(
                k,
                CType {
                    text: named.get(n).or(typedef.as_ref()).cloned().unwrap_or_else(|| format!("{}*", r.name)),
                    size: u32::from(f.full),
                    kind: TKind::Pointer,
                    pointee: Some(Box::new(to)),
                },
            );
        }
        out
    }
}
