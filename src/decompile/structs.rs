//! Structs from how the whole program uses its pointers.
//!
//! Each function's facts say what it does through the pointers it has:
//! the offsets it reads and writes through a parameter, through a pointer
//! read from a field of one (`p->next->value`), through what a call returns
//! or a global holds; and where pointers go: passed to a function of the
//! binary, returned, stored in a field. Joining the pointers that meet (a
//! parameter and what its callers pass, a call's result and what the
//! callee returns, a field and what is stored in it) into one type, each
//! type of pointer with fields gets a struct with every field any function
//! uses (`struct computeFloor_a1 { ...; int32_t f_8; int32_t f_c; ...;
//! int8_t f_2b; }`), and the parameters their types.
//!
//! The joining is Steensgaard's: pointers that meet are one type, and so
//! are the fields at the same offset of one type. A function that only
//! passes a pointer on, or that nothing reads fields through, doesn't join
//! what different callers pass it (a `free` wrapper would make every
//! struct one).

use crate::hmap::{HashMap, HashSet};
use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};

use super::ir::*;
use super::passes::Func;
use super::typing::Var;

/// Where a pointer comes from, in a function.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Base {
    Param(u32),
    /// What the function returns.
    Ret,
    /// What a global (pointer) variable holds.
    Global(u64),
    /// What a function of the binary returns.
    CallRet(u64),
    /// What is passed to a function of the binary, as argument k.
    CallArg(u64, u32),
    /// A pointer the function gets otherwise (what a call returns), by
    /// where.
    Local(u32),
}

/// A pointer: a base, then fields read on the way (`p->next->prev`: the
/// pointer read at offset 8, then the one at 0 of that).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Path {
    pub base: Base,
    pub derefs: Vec<i64>,
}

impl Path {
    pub fn of(base: Base) -> Path {
        Path {
            base,
            derefs: Vec::new(),
        }
    }

    fn field(&self, k: i64) -> Option<Path> {
        if self.derefs.len() >= 3 {
            return None;
        }
        let mut p = self.clone();
        p.derefs.push(k);
        Some(p)
    }
}

/// `Base::Local` of a variable on the stack (by its offset), not of what a
/// call returns.
const STACK: u32 = 0x8000_0000;

pub const WRITE: u8 = 1;
pub const FLOAT: u8 = 2;
/// The field holds a pointer (read and used as one, or one stored there).
pub const POINTER: u8 = 4;
/// The field holds the address of a function.
pub const CODE: u8 = 8;
/// The field holds a C++ vtable's address.
pub const VTABLE: u8 = 16;
/// The field is read (`WRITE` and this: both, in one function).
pub const READ: u8 = 32;

/// A call through a field: the pointer, the field's offset, and the
/// arguments that are pointers (by position).
pub type IndirectCall = (Path, i64, Vec<(u32, Path)>);

/// What a function does through its pointers.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PtrFacts {
    /// (pointer, offset, width, flags).
    pub access: Vec<(Path, i64, u8, u8)>,
    /// Pointers that are the same type.
    pub same: Vec<(Path, Path)>,
    /// Pointers that step through an array (`p += 16`): by how much.
    pub steps: Vec<(Path, i64)>,
    /// A pointer into what another points to (`&p->inner`, passed on):
    /// the struct at that offset is the other's type.
    pub inner: Vec<(Path, i64, Path)>,
    /// Vtables stored at the start of what a pointer points to (a C++
    /// constructor or destructor): the class, and its vtable's slots.
    pub vt: Vec<(Path, String, u32)>,
    /// What `operator new(N)` returned: an object of N bytes.
    pub sizes: Vec<(Path, i64)>,
    /// What `malloc(N)` (`calloc(1, N)`, ...) returned: N bytes (a struct,
    /// or an array of them, or a struct with more after it).
    pub allocs: Vec<(Path, i64)>,
    /// Pointers that may be the same type: a pointer stored in a field
    /// (`p->f = q`), a field passed on (`g(p->f)`). Joined only where the
    /// two agree on their fields: such a field may hold pointers to
    /// several types (Lua's `g->allgc` list of every kind of object).
    pub weak: Vec<(Path, Path)>,
    /// A function of the binary's address stored in a field (`p->cb =
    /// f`): (pointer, offset, function).
    pub code: Vec<(Path, i64, u64)>,
    /// A call through a field (`p->cb(a, b)`): (pointer, offset, the
    /// arguments that are pointers, by position).
    pub icalls: Vec<IndirectCall>,
    /// Calls through a field whose result the code reads (`r =
    /// p->cb(a)`): (pointer, offset).
    pub icall_reads: Vec<(Path, i64)>,
    /// How many arguments each call through a field passes (`p->cb(a,
    /// b)`: 2): (pointer, offset, count), each count it is called with
    /// (change 632).
    pub icall_args: Vec<(Path, i64, u32)>,
    /// The same for a jump on through a field (`return p->cb(p)`), apart:
    /// one that passes its own arguments on unseen (SQLite's
    /// `memdbRandomness`, `ORIGVFS(pVfs)->xRandomness(ORIGVFS(pVfs),
    /// nByte, zBufOut)`) sets up fewer than the field's functions take
    /// (change 687).
    pub icall_tail: Vec<(Path, i64, u32)>,
    /// How far each call through a field passes pointers: one past its
    /// last argument that is a pointer the caller has or the address of
    /// a global (`&sqlite3Prng.s`), which `icalls` doesn't list (change
    /// 687).
    pub icall_reach: Vec<(Path, i64, u32)>,
    /// A table in data passed to a function of the binary with numbers
    /// beside it (`sqlite3InsertBuiltinFuncs(aBuiltinFunc, 72)`): what it
    /// is passed as, its address, the numbers; an array of that many
    /// elements where the function steps through it (change 688).
    pub arrays: Vec<(Path, u64, Vec<u64>)>,
    /// A field passed as it is to a library function whose prototype
    /// names that parameter (`fchmod(p->f_18, ...)`, `mode`): (pointer,
    /// offset, the name), what the field is called.
    pub names: Vec<(Path, i64, String)>,
    /// The instruction each local pointer (`Base::Local`) is defined at:
    /// (local, address), so its struct reaches the variable the
    /// decompiled code makes of it (change 535).
    pub local_at: Vec<(u32, u64)>,
    /// Call sites of indirect calls through fields (`call [p + k]`):
    /// (pointer, offset, call instruction address, tail jump).
    pub icall_sites: Vec<(Path, i64, u64, bool)>,
}

impl PtrFacts {
    pub fn is_empty(&self) -> bool {
        self.access.is_empty()
            && self.same.is_empty()
            && self.steps.is_empty()
            && self.inner.is_empty()
            && self.vt.is_empty()
            && self.sizes.is_empty()
            && self.allocs.is_empty()
            && self.weak.is_empty()
            && self.code.is_empty()
            && self.icalls.is_empty()
            && self.icall_reads.is_empty()
            && self.icall_args.is_empty()
            && self.icall_tail.is_empty()
            && self.icall_reach.is_empty()
            && self.arrays.is_empty()
            && self.names.is_empty()
            && self.local_at.is_empty()
            && self.icall_sites.is_empty()
    }

    pub fn to_json(&self) -> Value {
        let mut v = json!({
            "a": self.access.iter().map(|(p, k, w, f)| json!([path_json(p), k, w, f])).collect::<Vec<_>>(),
            "s": self.same.iter().map(|(a, b)| json!([path_json(a), path_json(b)])).collect::<Vec<_>>(),
        });
        if !self.steps.is_empty() {
            v["st"] = self
                .steps
                .iter()
                .map(|(p, k)| json!([path_json(p), k]))
                .collect();
        }
        if !self.inner.is_empty() {
            v["in"] = self
                .inner
                .iter()
                .map(|(p, k, q)| json!([path_json(p), k, path_json(q)]))
                .collect();
        }
        if !self.vt.is_empty() {
            v["vt"] = self
                .vt
                .iter()
                .map(|(p, c, n)| json!([path_json(p), c, n]))
                .collect();
        }
        if !self.sizes.is_empty() {
            v["sz"] = self
                .sizes
                .iter()
                .map(|(p, n)| json!([path_json(p), n]))
                .collect();
        }
        if !self.allocs.is_empty() {
            v["al"] = self
                .allocs
                .iter()
                .map(|(p, n)| json!([path_json(p), n]))
                .collect();
        }
        if !self.weak.is_empty() {
            v["w"] = self
                .weak
                .iter()
                .map(|(a, b)| json!([path_json(a), path_json(b)]))
                .collect();
        }
        if !self.code.is_empty() {
            v["cs"] = self
                .code
                .iter()
                .map(|(p, k, g)| json!([path_json(p), k, g]))
                .collect();
        }
        if !self.icalls.is_empty() {
            v["ic"] = self
                .icalls
                .iter()
                .map(|(p, k, args)| {
                    json!([
                        path_json(p),
                        k,
                        args.iter()
                            .map(|(j, a)| json!([j, path_json(a)]))
                            .collect::<Vec<_>>()
                    ])
                })
                .collect();
        }
        if !self.icall_reads.is_empty() {
            v["icr"] = self
                .icall_reads
                .iter()
                .map(|(p, k)| json!([path_json(p), k]))
                .collect();
        }
        if !self.icall_args.is_empty() {
            v["ica"] = self
                .icall_args
                .iter()
                .map(|(p, k, n)| json!([path_json(p), k, n]))
                .collect();
        }
        if !self.arrays.is_empty() {
            v["ar"] = self
                .arrays
                .iter()
                .map(|(p, a, n)| json!([path_json(p), a, n]))
                .collect();
        }
        if !self.icall_reach.is_empty() {
            v["icx"] = self
                .icall_reach
                .iter()
                .map(|(p, k, n)| json!([path_json(p), k, n]))
                .collect();
        }
        if !self.icall_tail.is_empty() {
            v["ict"] = self
                .icall_tail
                .iter()
                .map(|(p, k, n)| json!([path_json(p), k, n]))
                .collect();
        }
        if !self.icall_sites.is_empty() {
            v["ics"] = self
                .icall_sites
                .iter()
                .map(|(p, k, site, tail)| json!([path_json(p), k, site, *tail as u8]))
                .collect();
        }
        if !self.names.is_empty() {
            v["fn"] = self
                .names
                .iter()
                .map(|(p, k, n)| json!([path_json(p), k, n]))
                .collect();
        }
        if !self.local_at.is_empty() {
            v["la"] = self.local_at.iter().map(|(i, a)| json!([i, a])).collect();
        }
        v
    }

    pub fn from_json(v: &Value) -> Option<PtrFacts> {
        let access = v
            .get("a")?
            .as_array()?
            .iter()
            .filter_map(|x| {
                Some((
                    path_from(x.get(0)?)?,
                    x.get(1)?.as_i64()?,
                    x.get(2)?.as_u64()? as u8,
                    x.get(3)?.as_u64()? as u8,
                ))
            })
            .collect();
        let same = v
            .get("s")?
            .as_array()?
            .iter()
            .filter_map(|x| Some((path_from(x.get(0)?)?, path_from(x.get(1)?)?)))
            .collect();
        let list = |k: &str| {
            v.get(k)
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default()
        };
        let steps = list("st")
            .iter()
            .filter_map(|x| Some((path_from(x.get(0)?)?, x.get(1)?.as_i64()?)))
            .collect();
        let inner = list("in")
            .iter()
            .filter_map(|x| {
                Some((
                    path_from(x.get(0)?)?,
                    x.get(1)?.as_i64()?,
                    path_from(x.get(2)?)?,
                ))
            })
            .collect();
        let vt = list("vt")
            .iter()
            .filter_map(|x| {
                Some((
                    path_from(x.get(0)?)?,
                    x.get(1)?.as_str()?.to_string(),
                    x.get(2)?.as_u64()? as u32,
                ))
            })
            .collect();
        let sizes = list("sz")
            .iter()
            .filter_map(|x| Some((path_from(x.get(0)?)?, x.get(1)?.as_i64()?)))
            .collect();
        let allocs = list("al")
            .iter()
            .filter_map(|x| Some((path_from(x.get(0)?)?, x.get(1)?.as_i64()?)))
            .collect();
        let weak = list("w")
            .iter()
            .filter_map(|x| Some((path_from(x.get(0)?)?, path_from(x.get(1)?)?)))
            .collect();
        let code = list("cs")
            .iter()
            .filter_map(|x| {
                Some((
                    path_from(x.get(0)?)?,
                    x.get(1)?.as_i64()?,
                    x.get(2)?.as_u64()?,
                ))
            })
            .collect();
        let icalls = list("ic")
            .iter()
            .filter_map(|x| {
                let args = x
                    .get(2)?
                    .as_array()?
                    .iter()
                    .filter_map(|a| Some((a.get(0)?.as_u64()? as u32, path_from(a.get(1)?)?)))
                    .collect();
                Some((path_from(x.get(0)?)?, x.get(1)?.as_i64()?, args))
            })
            .collect();
        let icall_reads = list("icr")
            .iter()
            .filter_map(|x| Some((path_from(x.get(0)?)?, x.get(1)?.as_i64()?)))
            .collect();
        let icall_args = list("ica")
            .iter()
            .filter_map(|x| Some((path_from(x.get(0)?)?, x.get(1)?.as_i64()?, x.get(2)?.as_u64()? as u32)))
            .collect();
        let arrays = list("ar")
            .iter()
            .filter_map(|x| {
                Some((
                    path_from(x.get(0)?)?,
                    x.get(1)?.as_u64()?,
                    x.get(2)?.as_array()?.iter().filter_map(Value::as_u64).collect(),
                ))
            })
            .collect();
        let icall_reach = list("icx")
            .iter()
            .filter_map(|x| Some((path_from(x.get(0)?)?, x.get(1)?.as_i64()?, x.get(2)?.as_u64()? as u32)))
            .collect();
        let icall_tail = list("ict")
            .iter()
            .filter_map(|x| Some((path_from(x.get(0)?)?, x.get(1)?.as_i64()?, x.get(2)?.as_u64()? as u32)))
            .collect();
        let names = list("fn")
            .iter()
            .filter_map(|x| {
                Some((
                    path_from(x.get(0)?)?,
                    x.get(1)?.as_i64()?,
                    x.get(2)?.as_str()?.to_string(),
                ))
            })
            .collect();
        let local_at = list("la")
            .iter()
            .filter_map(|x| Some((x.get(0)?.as_u64()? as u32, x.get(1)?.as_u64()?)))
            .collect();
        let icall_sites = list("ics")
            .iter()
            .filter_map(|x| {
                Some((
                    path_from(x.get(0)?)?,
                    x.get(1)?.as_i64()?,
                    x.get(2)?.as_u64()?,
                    x.get(3).and_then(Value::as_u64).unwrap_or(0) != 0,
                ))
            })
            .collect();
        Some(PtrFacts {
            access,
            same,
            steps,
            inner,
            vt,
            sizes,
            allocs,
            weak,
            code,
            icalls,
            icall_reads,
            icall_args,
            icall_tail,
            icall_reach,
            arrays,
            names,
            local_at,
            icall_sites,
        })
    }
}

fn path_json(p: &Path) -> Value {
    let b = match &p.base {
        Base::Param(i) => json!(["p", i]),
        Base::Ret => json!(["r"]),
        Base::Global(g) => json!(["g", g]),
        Base::CallRet(t) => json!(["cr", t]),
        Base::CallArg(t, k) => json!(["ca", t, k]),
        Base::Local(i) => json!(["l", i]),
    };
    json!([b, p.derefs])
}

fn path_from(v: &Value) -> Option<Path> {
    let b = v.get(0)?;
    let base = match b.get(0)?.as_str()? {
        "p" => Base::Param(b.get(1)?.as_u64()? as u32),
        "r" => Base::Ret,
        "g" => Base::Global(b.get(1)?.as_u64()?),
        "cr" => Base::CallRet(b.get(1)?.as_u64()?),
        "ca" => Base::CallArg(b.get(1)?.as_u64()?, b.get(2)?.as_u64()? as u32),
        "l" => Base::Local(b.get(1)?.as_u64()? as u32),
        _ => return None,
    };
    let derefs = v
        .get(1)?
        .as_array()?
        .iter()
        .filter_map(Value::as_i64)
        .collect();
    Some(Path { base, derefs })
}

fn sign_extend(k: u64, w: u8) -> i64 {
    if w >= 8 {
        k as i64
    } else {
        let s = 64 - w as u32 * 8;
        ((k << s) as i64) >> s
    }
}

/// What the decompiler knows about addresses, for `collect`.
pub struct Known<'k> {
    /// Is an address in code?
    pub is_code: &'k dyn Fn(u64) -> bool,
    /// In read-only data?
    pub is_const: &'k dyn Fn(u64) -> bool,
    /// A C++ vtable: its class, where in the object the pointer to it is,
    /// and its slots.
    pub vtable: &'k dyn Fn(u64) -> Option<(String, i64, u32)>,
    /// Is a call to `operator new` (one object, its size the argument)?
    pub is_new: &'k dyn Fn(&Callee) -> bool,
    /// The bytes a call to an allocator (`malloc`, `calloc`, `xzalloc`)
    /// asks for, when its arguments say.
    pub alloc_size: &'k dyn Fn(&Callee, &[Expr]) -> Option<u64>,
    /// The pointer-sized word at an address in read-only data.
    pub word: &'k dyn Fn(u64) -> Option<u64>,
    /// The size of the data object starting at an address, where the
    /// symbols say.
    pub size: &'k dyn Fn(u64) -> Option<u64>,
    /// Is argument k of a call a pointer (a library function's by its
    /// prototype, the binary's by what its code does with it)?
    pub ptr_arg: &'k dyn Fn(&Callee, usize) -> bool,
    /// Does a call to a library function return a pointer (by its
    /// prototype: `strdup`, `malloc`)?
    pub ptr_ret: &'k dyn Fn(&Callee) -> bool,
    /// The function of the binary a call through a pointer stands for
    /// (SDL's dynamic API table: `jump_table.SDL_X(...)` is a call to
    /// `SDL_X_REAL`).
    pub via: &'k dyn Fn(&Callee) -> Option<u64>,
    /// The name a library function's prototype gives its argument k.
    pub arg_name: &'k dyn Fn(&Callee, usize) -> Option<String>,
}

/// What function `f` (its variables split, its parameters known) does
/// through its pointers.
pub fn collect(f: &Func, known: &Known) -> PtrFacts {
    let (is_code, is_const) = (known.is_code, known.is_const);
    let full = f.full;
    let mut out = PtrFacts::default();
    let mut consts: HashSet<u64> = HashSet::default();
    for b in &f.blocks {
        for s in &b.stmts {
            for e in s.exprs() {
                e.walk(&mut |x| {
                    if let Expr::Load(a, _, _) = x
                        && let Expr::Global(g) = **a
                        && is_const(g)
                    {
                        consts.insert(g);
                    }
                });
            }
        }
    }
    // The pointer each variable holds: given by each of its definitions
    // (`p = a1`, `p = p->next`: one type), and none if one gives
    // something else (a register holding `a1`, then an index).
    let mut vars: HashMap<Var, Path> = HashMap::default();
    let mut bad: HashSet<Var> = HashSet::default();
    let mut stepped: Vec<(Var, i64)> = Vec::new();
    let looped = in_loops(f);
    // A copy of what a call returned, in a register that holds other
    // values elsewhere (`mov esi, eax` after `operator new`): the call's
    // pointer, from where the copied value was defined.
    let ssa = std::cell::OnceCell::new();
    let mut defs_of: HashMap<Var, usize> = HashMap::default();
    for b in &f.blocks {
        for s in &b.stmts {
            for d in s.defs() {
                if let Some(v) = Var::of_loc(&d, full) {
                    *defs_of.entry(v).or_default() += 1;
                }
            }
        }
    }
    let copied_call = |bi: usize, si: usize, e: &Expr| -> Option<Path> {
        let Expr::Loc(r) = e else { return None };
        let ssa: &super::ssa::Ssa = ssa.get_or_init(|| super::ssa::Ssa::build(f));
        let v = ssa.var(*r)?;
        let super::ssa::Def::Stmt(b2, s2) = ssa.before(bi, si, v)? else {
            return None;
        };
        match &f.blocks.get(b2)?.stmts.get(s2)?.kind {
            StmtKind::Call { ret: Some(l), .. } if l == r => {
                Some(Path::of(Base::Local((b2 << 16 | s2) as u32)))
            }
            _ => None,
        }
    };
    let clobber_poisons = crate::switches::on("KIRE_CLOBBER_POISONS");
    let tail_drops = crate::switches::on("KIRE_TAIL_ICALL_DROPS");
    let reach_off = crate::switches::on("KIRE_ICALL_REACH_OFF");
    // Whether what a call leaves in a register it clobbers is read (by
    // any statement the call's write reaches, or where that isn't known).
    let clobber_memo: std::cell::RefCell<HashMap<Loc, bool>> = Default::default();
    let clobber_read = |d: Loc| -> bool {
        if let Some(&x) = clobber_memo.borrow().get(&d) {
            return x;
        }
        let ssa: &super::ssa::Ssa = ssa.get_or_init(|| super::ssa::Ssa::build(f));
        let x = (|| {
            let Some(v) = ssa.var(d) else { return true };
            for (bi, b) in f.blocks.iter().enumerate() {
                for (si, s) in b.stmts.iter().enumerate() {
                    if !s.uses().contains(&d) {
                        continue;
                    }
                    let Some(defs) = ssa.reaching(f, bi, si, v, 64) else {
                        return true;
                    };
                    for x in defs {
                        if let super::ssa::Def::Stmt(b2, s2) = x
                            && let StmtKind::Call { clobbers, ret, ret2, .. } = &f.blocks[b2].stmts[s2].kind
                            && clobbers.contains(&d)
                            && *ret != Some(d)
                            && *ret2 != Some(d)
                        {
                            return true;
                        }
                    }
                }
            }
            false
        })();
        clobber_memo.borrow_mut().insert(d, x);
        x
    };
    let mut clobbered: Vec<(Var, Loc)> = Vec::new();
    // (Variables a call clobbers, kept: a register left holding a pointer
    // where a call through a field passes more than it reads is no
    // argument, `pPage->xParseCell(pPage, pCell, &info)` given `rcx` too;
    // only the object the call is through counts.)
    let mut rescued: HashSet<Var> = HashSet::default();
    for round in 0..8 {
        let mut gives: HashMap<Var, Vec<Path>> = HashMap::default();
        let mut poison: HashSet<Var> = HashSet::default();
        let mut later: Vec<(Var, &Expr)> = Vec::new();
        stepped.clear();
        for (bi, b) in f.blocks.iter().enumerate() {
            for (si, s) in b.stmts.iter().enumerate() {
                let given = match &s.kind {
                    // A register given what its old value points to,
                    // outside a loop: something else kept there (not
                    // `p = p->next`).
                    StmtKind::Assign(l, e) if !looped[bi] && reads_itself(l, e, full) => None,
                    StmtKind::Assign(l, e) => {
                        // (A call's result copied: only into a variable set
                        // nowhere else; one that holds other values too would
                        // join their types.)
                        let copied = || {
                            Var::of_loc(l, full)
                                .filter(|v| defs_of.get(v) == Some(&1))
                                .and_then(|_| copied_call(bi, si, e))
                        };
                        match path_of(e, &vars, &consts, full).or_else(copied) {
                            Some(p) => Some((*l, p)),
                            // NULL.
                            None if matches!(e, Expr::Const(0, _)) => continue,
                            // `p += 16`: to the next of an array.
                            None if let Some(k) = step(l, e, full) => {
                                if let Some(v) = Var::of_loc(l, full) {
                                    stepped.push((v, k));
                                }
                                continue;
                            }
                            // `p = p->next` in a loop: once `p` is known.
                            None if reads_itself(l, e, full)
                                && let Some(v) = Var::of_loc(l, full) =>
                            {
                                later.push((v, e));
                                continue;
                            }
                            None => None,
                        }
                    }
                    // What a call returns: the function's own pointer.
                    StmtKind::Call {
                        ret: Some(l),
                        callee,
                        args,
                        ..
                    } => {
                        let size = match args.first() {
                            Some(Expr::Const(n, _)) => Some(*n),
                            Some(Expr::Zext(x, ..)) => match **x {
                                Expr::Const(n, _) => Some(n),
                                _ => None,
                            },
                            _ => None,
                        };
                        if (known.is_new)(callee)
                            && let Some(n) = size
                            && (1..0x100000).contains(&n)
                        {
                            let x = (Path::of(Base::Local((bi << 16 | si) as u32)), n as i64);
                            if !out.sizes.contains(&x) {
                                out.sizes.push(x);
                            }
                        } else if let Some(n) = (known.alloc_size)(callee, args)
                            && (2..0x10000).contains(&n)
                        {
                            let x = (Path::of(Base::Local((bi << 16 | si) as u32)), n as i64);
                            if !out.allocs.contains(&x) {
                                out.allocs.push(x);
                            }
                        }
                        Some((*l, Path::of(Base::Local((bi << 16 | si) as u32))))
                    }
                    _ => None,
                };
                // (A register a call clobbers, its result aside: what is
                // left there is read nowhere, so the pointer it held
                // before stands: `rdx = vfsList; vfsList->xSleep(rdx,
                // n)`. Change 687, `KIRE_CLOBBER_POISONS`.)
                // (Only one the call itself is through, `vfsList->xSleep`:
                // others kept so joined types that don't agree, 32-bit ARM
                // SQLite's `srclistRenumberCursors` given a pointer for a
                // cursor number.)
                let mut through: Vec<Loc> = Vec::new();
                let (clobbers, rets): (&[Loc], [Option<Loc>; 2]) = match &s.kind {
                    StmtKind::Call {
                        clobbers,
                        ret,
                        ret2,
                        callee: Callee::Ptr(e),
                        ..
                    } if !clobber_poisons => {
                        e.reads(&mut through);
                        (clobbers, [*ret, *ret2])
                    }
                    _ => (&[], [None, None]),
                };
                for d in s.defs() {
                    let Some(v) = Var::of_loc(&d, full) else {
                        continue;
                    };
                    match &given {
                        Some((l, p)) if *l == d => gives.entry(v).or_default().push(p.clone()),
                        _ if d == Loc::Flags => {}
                        _ if clobbers.contains(&d) && !rets.contains(&Some(d)) && through.contains(&d) => {
                            clobbered.push((v, d));
                        }
                        _ => {
                            poison.insert(v);
                        }
                    }
                }
            }
        }
        rescued.clear();
        for (v, d) in clobbered.drain(..) {
            if gives.contains_key(&v) && !poison.contains(&v) {
                if clobber_read(d) {
                    poison.insert(v);
                } else {
                    rescued.insert(v);
                }
            }
        }
        let mut with: HashMap<Var, Path> = vars.clone();
        for (v, ps) in &gives {
            with.entry(*v).or_insert_with(|| ps[0].clone());
        }
        for (v, e) in later {
            match path_of(e, &with, &consts, full) {
                Some(p) => gives.entry(v).or_default().push(p),
                None => {
                    poison.insert(v);
                }
            }
        }
        let next: HashMap<Var, Path> = gives
            .iter()
            .filter(|(v, _)| !poison.contains(v))
            .map(|(v, ps)| (*v, ps[0].clone()))
            .collect();
        let done = round > 0 && next == vars && poison == bad;
        vars = next;
        bad = poison;
        if done {
            // (In order: `gives` is a hash map, whose order changes from
            // run to run, and the order pointers are joined in decides
            // which joins are refused for disagreeing.)
            let mut pairs: Vec<(Path, Path)> = Vec::new();
            for (v, ps) in gives {
                if bad.contains(&v) {
                    continue;
                }
                for p in &ps[1..] {
                    pairs.push((ps[0].clone(), p.clone()));
                }
            }
            pairs.sort();
            for pair in pairs {
                let field = !pair.0.derefs.is_empty() || !pair.1.derefs.is_empty();
                if field && dbg_off("givejoin") {
                    continue;
                }
                if pair.0 != pair.1 && !out.same.contains(&pair) {
                    out.same.push(pair);
                }
            }
            break;
        }
    }
    for (v, k) in stepped {
        if let Some(p) = vars.get(&v) {
            let x = (p.clone(), k);
            if !out.steps.contains(&x) {
                out.steps.push(x);
            }
        }
    }
    // What calls of the binary's functions return: their type.
    for (bi, b) in f.blocks.iter().enumerate() {
        for (si, s) in b.stmts.iter().enumerate() {
            if let StmtKind::Call {
                ret: Some(l),
                callee: Callee::Addr(t),
                ..
            } = &s.kind
            {
                let pair = (
                    Path::of(Base::Local((bi << 16 | si) as u32)),
                    Path::of(Base::CallRet(*t)),
                );
                // (Not one copied out of a register that holds other
                // values elsewhere, `mov rbp, rax`: tried, joining those
                // made the program's own `free` join what is freed, gcc
                // SQLite's merged parameters 48 -> 55.)
                if Var::of_loc(l, full).is_some_and(|v| vars.contains_key(&v)) {
                    out.same.push(pair);
                }
            }
        }
    }
    let mut access: BTreeMap<(Path, i64, u8), u8> = BTreeMap::new();
    let mut note = |p: Path, k: i64, w: u8, fl: u8| {
        if (-0x1000..0x10000).contains(&k) && w > 0 {
            *access.entry((p, k, w)).or_default() |= fl;
        }
    };
    let mut same: Vec<(Path, Path)> = Vec::new();
    let mut weak: Vec<(Path, Path)> = Vec::new();
    let mut calls: Vec<(u64, Vec<Expr>, usize, usize)> = Vec::new();
    // A table of functions in data (a C struct of methods,
    // `posixIoMethods`, `memdb_vfs`): the functions at its offsets.
    let table = |g: u64| -> Vec<(i64, u64)> {
        let mut v = Vec::new();
        // (Within the object where the symbols say: not on into the next,
        // SQLite's `statPushFuncdef`, one `FuncDef`, then `defaultMethods`.)
        let n = (known.size)(g).map_or(32, |s| (s / full as u64).min(32));
        for i in 0..n {
            let Some(w) = (known.word)(g + i * full as u64) else {
                break;
            };
            if w != 0 && is_code(w) {
                v.push(((i * full as u64) as i64, w));
            }
        }
        v
    };
    // (The callee, its arguments, whether its result is read, tail jump, site address.)
    let mut icalls: Vec<(Expr, Vec<Expr>, bool, bool, u64)> = Vec::new();
    // Pointers read from fields and used as pointers where no offset
    // says so: indexed (`p->a[i]`), passed to a library function as a
    // pointer (`free(p->buf)`).
    let mut used: Vec<Path> = Vec::new();
    let indexed = |a: &Expr| -> Option<Path> {
        let a = match a {
            Expr::Bin(BinOp::Add, x, k, _) if matches!(**k, Expr::Const(..)) => &**x,
            a => a,
        };
        let Expr::Bin(BinOp::Add, x, y, _) = a else {
            return None;
        };
        let konst = |e: &Expr| matches!(e, Expr::Const(..));
        match (
            path_of(x, &vars, &consts, full),
            path_of(y, &vars, &consts, full),
        ) {
            (Some(p), None) if !konst(y) => Some(p),
            (None, Some(p)) if !konst(x) => Some(p),
            _ => None,
        }
    };
    let mut stack_code: Vec<(i64, u64)> = Vec::new();
    // Two functions' addresses put together in a vector register and
    // stored at once (`w.xExprCallback = f; w.xSelectCallback = g;` as
    // one 16-byte store: gcc's `punpcklqdq`, or a pair loaded from data):
    // the variable holding them, defined once.
    let pair_of = |e: &Expr| -> Option<(u64, u64)> {
        let code = |e: &Expr| match e {
            Expr::Global(g) | Expr::Const(g, _) if is_code(*g) => Some(*g),
            Expr::Bits(x, ..) => match **x {
                Expr::Global(g) | Expr::Const(g, _) if is_code(g) => Some(g),
                _ => None,
            },
            _ => None,
        };
        match e {
            Expr::Call(c, args)
                if matches!(&**c, Callee::Named(n) if n == "_mm_unpacklo_epi64")
                    && args.len() == 2 =>
            {
                Some((code(&args[0])?, code(&args[1])?))
            }
            Expr::Load(a, 16, _) => match **a {
                Expr::Global(d) | Expr::Const(d, _) => {
                    let (x, y) = ((known.word)(d)?, (known.word)(d + 8)?);
                    (full == 8 && is_code(x) && is_code(y)).then_some((x, y))
                }
                _ => None,
            },
            _ => None,
        }
    };
    let mut pairs: HashMap<Loc, (u64, u64)> = HashMap::default();
    let mut loc_defs: HashMap<Loc, usize> = HashMap::default();
    for b in &f.blocks {
        for s in &b.stmts {
            for d in s.defs() {
                *loc_defs.entry(d).or_default() += 1;
            }
            if let StmtKind::Assign(l, e) = &s.kind
                && let Some(x) = pair_of(e)
            {
                pairs.insert(*l, x);
            }
        }
    }
    pairs.retain(|l, _| loc_defs.get(l) == Some(&1));
    // Variables holding what a library function returned as a pointer
    // (`p->name = strdup(s)`), defined once.
    let mut lib_ptrs: HashSet<Loc> = HashSet::default();
    for b in &f.blocks {
        for s in &b.stmts {
            if let StmtKind::Call {
                callee: c,
                ret: Some(l),
                ..
            } = &s.kind
                && !matches!(c, Callee::Addr(_))
                && loc_defs.get(l) == Some(&1)
                && (known.ptr_ret)(c)
                && !dbg_off("libret")
            {
                lib_ptrs.insert(*l);
            }
        }
    }
    let pair_in = |e: &Expr| match e {
        Expr::Loc(l) => pairs.get(l).copied(),
        e => pair_of(e),
    };
    let mut vts: Vec<(Path, String, u32)> = Vec::new();
    // An address made of what a call returned, still in its register
    // (`mov [eax], vtable` after `operator new`), where that register
    // holds other values elsewhere.
    let call_base = |bi: usize, si: usize, a: &Expr| -> Option<(Path, i64)> {
        let (r, k) = match a {
            Expr::Loc(_) => (a, 0),
            Expr::Bin(op @ (BinOp::Add | BinOp::Sub), x, k, _) if matches!(**x, Expr::Loc(_)) => {
                let Expr::Const(k, w) = **k else { return None };
                let k = sign_extend(k, w);
                (&**x, if *op == BinOp::Sub { -k } else { k })
            }
            _ => return None,
        };
        Some((copied_call(bi, si, r)?, k))
    };
    for (bi, b) in f.blocks.iter().enumerate() {
        for (si, s) in b.stmts.iter().enumerate() {
            // `p->top += 16`: a pointer kept in a field stepping through an
            // array.
            if let StmtKind::Store(a, v, w) = &s.kind
                && *w == full
                && let Expr::Bin(op @ (BinOp::Add | BinOp::Sub), x, k, _) = v
                && let Expr::Const(k, kw) = &**k
                && let Some(p) = path_of(x, &vars, &consts, full)
                && base_off(a, &vars, &consts, full).and_then(|(q, o)| q.field(o))
                    == Some(p.clone())
            {
                let k = sign_extend(*k, *kw);
                let k = if *op == BinOp::Sub { -k } else { k };
                if k != 0 && k.abs() < 0x10000 && !out.steps.contains(&(p.clone(), k)) {
                    out.steps.push((p, k));
                }
            }
            // A pointer stored in a global (`vfsList = pVfs`): what the
            // global holds is that pointer, one type (a variable of C,
            // not a field holding several kinds, Lua's `g->allgc`); a
            // table of functions stored there (`vfsList = &memdb_vfs`):
            // its functions in what the global points to
            // (`KIRE_GLOBAL_TABLES_OFF`).
            if let StmtKind::Store(Expr::Global(d), v, w) = &s.kind
                && *w == full
                && !is_code(*d)
                && !crate::switches::on("KIRE_GLOBAL_TABLES_OFF")
            {
                let to = Path::of(Base::Global(*d));
                if let Some(q) = path_of(v, &vars, &consts, full) {
                    same.push((to, q));
                } else if let Expr::Global(g) = v
                    && (known.vtable)(*g).is_none()
                    && !is_code(*g)
                {
                    for (o, x) in table(*g) {
                        let x = (to.clone(), o, x);
                        if !out.code.contains(&x) {
                            out.code.push(x);
                        }
                    }
                }
            }
            if let StmtKind::Store(a, v, w) = &s.kind
                && let Some((p, k)) =
                    base_off(a, &vars, &consts, full).or_else(|| call_base(bi, si, a))
            {
                let mut fl = WRITE;
                if v.is_float() {
                    fl |= FLOAT;
                }
                if *w == full {
                    if matches!(v, Expr::Loc(l) if lib_ptrs.contains(l)) {
                        fl |= POINTER;
                    }
                    if let Some(q) = path_of(v, &vars, &consts, full) {
                        fl |= POINTER;
                        if let Some(field) = p.field(k)
                            && !dbg_off("storejoin")
                        {
                            weak.push((field, q));
                        }
                    }
                    if let Expr::Global(_) = v {
                        fl |= POINTER;
                    }
                    if let Expr::Global(g) | Expr::Const(g, _) = v {
                        if is_code(*g) {
                            fl |= CODE;
                            let x = (p.clone(), k, *g);
                            if !out.code.contains(&x) {
                                out.code.push(x);
                            }
                        } else if let Some((class, o, slots)) = (known.vtable)(*g)
                            && o == k
                        {
                            fl |= VTABLE;
                            vts.push((p.clone(), class, slots));
                        } else if let Some(field) = p.field(k) {
                            // A table of functions in read-only data (a C
                            // struct of methods: `f->pMethods =
                            // &posixIoMethods`): the functions at its
                            // offsets are stored in what the field points
                            // to.
                            for (o, w) in table(*g) {
                                let x = (field.clone(), o, w);
                                if !out.code.contains(&x) {
                                    out.code.push(x);
                                }
                            }
                        }
                    }
                }
                note(p, k, *w, fl);
            }
            if let StmtKind::Store(a, ..) = &s.kind
                && let Some(p) = indexed(a)
            {
                used.push(p);
            }
            // An atomic update of a field (`__atomic_fetch_add(&x->refs, 1,
            // 5)`, a reference count): a field as wide as the value.
            let atomic = |c: &Callee| matches!(c, Callee::Named(n) if n.starts_with("__atomic_") || n.starts_with("__sync_"));
            if let StmtKind::Call { callee, args, .. } = &s.kind
                && atomic(callee)
                && let [a, v, ..] = &args[..]
                && let Some((p, k)) = base_off(a, &vars, &consts, full)
            {
                note(p, k, v.width(), READ | WRITE);
            }
            let lib_call = |c: &Callee, args: &[Expr]| -> Vec<Path> {
                args.iter()
                    .enumerate()
                    .filter_map(|(k, a)| {
                        let p = path_of(a, &vars, &consts, full)?;
                        (!p.derefs.is_empty() && (known.ptr_arg)(c, k)).then_some(p)
                    })
                    .collect()
            };
            for e in s.exprs() {
                e.walk(&mut |x| match x {
                    Expr::Load(a, w, fl) => {
                        if let Some((p, k)) =
                            base_off(a, &vars, &consts, full).or_else(|| call_base(bi, si, a))
                        {
                            note(p, k, *w, READ | if *fl { FLOAT } else { 0 });
                        } else if let Some(p) = indexed(a) {
                            used.push(p);
                        }
                    }
                    Expr::Call(c, args) => match &**c {
                        Callee::Addr(t) => {
                            calls.push((*t, args.clone(), bi, si));
                            if !dbg_off("addrptr") {
                                used.extend(lib_call(c, args));
                            }
                        }
                        Callee::Ptr(e) => match (known.via)(c) {
                            Some(t) => calls.push((t, args.clone(), bi, si)),
                            None => icalls.push((
                                e.clone(),
                                args.clone(),
                                true,
                                false,
                                s.addrs.last().copied().unwrap_or(0),
                            )),
                        },
                        Callee::Named(_) => {
                            // (AArch64's atomics are expressions.)
                            if atomic(c)
                                && let [a, v, ..] = &args[..]
                                && let Some((p, k)) = base_off(a, &vars, &consts, full)
                            {
                                note(p, k, v.width(), READ | WRITE);
                            }
                            used.extend(lib_call(c, args));
                        }
                    },
                    _ => {}
                });
            }
            // Functions stored on the stack (`w.cb = f`, a struct there
            // passed by address).
            match &s.kind {
                StmtKind::Assign(Loc::Stack(o, 16), v)
                | StmtKind::Store(Expr::StackAddr(o), v, 16)
                    if full == 8 && !dbg_off("pairs") =>
                {
                    if let Some((g, h)) = pair_in(v) {
                        stack_code.push((*o, g));
                        stack_code.push((*o + 8, h));
                    }
                }
                StmtKind::Store(a, v, 16) if full == 8 && !dbg_off("pairs") => {
                    if let Some((g, h)) = pair_in(v)
                        && let Some((p, k)) = base_off(a, &vars, &consts, full)
                    {
                        for (j, x) in [(k, g), (k + 8, h)] {
                            let x = (p.clone(), j, x);
                            if !out.code.contains(&x) {
                                out.code.push(x);
                            }
                        }
                    }
                }
                _ => {}
            }
            match &s.kind {
                StmtKind::Assign(Loc::Stack(o, w), Expr::Global(g) | Expr::Const(g, _))
                | StmtKind::Store(Expr::StackAddr(o), Expr::Global(g) | Expr::Const(g, _), w)
                    if *w == full && is_code(*g) =>
                {
                    stack_code.push((*o, *g));
                }
                _ => {}
            }
            match &s.kind {
                StmtKind::Call {
                    callee: c @ Callee::Addr(t),
                    args,
                    ..
                } => {
                    calls.push((*t, args.clone(), bi, si));
                    if !dbg_off("addrptr") {
                        used.extend(lib_call(c, args));
                    }
                }
                StmtKind::Call {
                    callee: c @ Callee::Ptr(e),
                    args,
                    ret,
                    ret2,
                    tail,
                    ..
                } => match (known.via)(c) {
                    Some(t) => calls.push((t, args.clone(), bi, si)),
                    // (A jump on: its result is what this function
                    // returns, read by its callers, not dropped. Change
                    // 687, `KIRE_TAIL_ICALL_DROPS`.)
                    None => icalls.push((
                        e.clone(),
                        args.clone(),
                        ret.is_some() || ret2.is_some() || (*tail && !tail_drops),
                        *tail,
                        s.addrs.last().copied().unwrap_or(0),
                    )),
                },
                StmtKind::Call {
                    callee: c @ Callee::Named(_),
                    args,
                    ..
                } => used.extend(lib_call(c, args)),
                StmtKind::Return(Some(e)) => {
                    if let Some(p) = path_of(e, &vars, &consts, full)
                        && !(dbg_off("retjoin") && !p.derefs.is_empty())
                    {
                        same.push((p, Path::of(Base::Ret)));
                    }
                }
                _ => {}
            }
        }
    }
    for &(t, ref args, bi, si) in &calls {
        for (k, a) in args.iter().enumerate() {
            let p = match a {
                // A variable on the stack passed by address (`&list`).
                Expr::StackAddr(o) => Some(Path::of(Base::Local(STACK | (*o as u32 & !STACK)))),
                // (What a call returned, still in its register: `new`'s
                // object passed to the constructor.)
                a => path_of(a, &vars, &consts, full).or_else(|| copied_call(bi, si, a)),
            };
            let to = Path::of(Base::CallArg(t, k as u32));
            // A table of functions passed (`sqlite3_vfs_register(&memdb_vfs,
            // 0)`): its functions in what the parameter points to.
            // (A parameter its code uses as a pointer: not one of a
            // variadic function's, `sqlite3_config(op, ...)` given tables
            // of several types.)
            if let Expr::Global(g) = a
                && !is_code(*g)
                && (known.vtable)(*g).is_none()
                && (known.ptr_arg)(&Callee::Addr(t), k)
                && !crate::switches::on("KIRE_GLOBAL_TABLES_OFF")
            {
                for (o, x) in table(*g) {
                    let x = (to.clone(), o, x);
                    if !out.code.contains(&x) {
                        out.code.push(x);
                    }
                }
                // (With the numbers passed beside it: an array, maybe.)
                let counts: Vec<u64> = args
                    .iter()
                    .filter_map(|x| match x {
                        Expr::Const(n, _) => Some(*n),
                        Expr::Zext(y, ..) | Expr::Sext(y, ..) => match **y {
                            Expr::Const(n, _) => Some(n),
                            _ => None,
                        },
                        _ => None,
                    })
                    .filter(|n| (2..=4096).contains(n))
                    .collect();
                if !counts.is_empty() && !crate::switches::on("KIRE_TABLE_ARRAYS_OFF") {
                    let x = (to.clone(), *g, counts);
                    if !out.arrays.contains(&x) {
                        out.arrays.push(x);
                    }
                }
            }
            if let Some(p) = p {
                if !p.derefs.is_empty() {
                    if !dbg_off("argjoin") {
                        weak.push((p, to));
                    }
                    continue;
                }
                // A variable on the stack passed by address: joined only
                // where the two agree (the compiler reuses a stack slot
                // for another variable in another scope: a walker there
                // here, an `int` there for an out-parameter).
                if matches!(a, Expr::StackAddr(_)) && !dbg_off("stackweak") {
                    weak.push((p, to));
                    continue;
                }
                same.push((p, to));
            } else if let Some((p, off)) = base_off(a, &vars, &consts, full)
                && off > 0
            {
                // `&p->inner`.
                let x = (p, off, to);
                if !out.inner.contains(&x) {
                    out.inner.push(x);
                }
            }
        }
    }
    // Calls through a field: the pointers passed, by position (a
    // variable on the stack passed by address too).
    let arg_path = |a: &Expr| match a {
        Expr::StackAddr(o) => Some(Path::of(Base::Local(STACK | (*o as u32 & !STACK)))),
        a => path_of(a, &vars, &consts, full),
    };
    let mut stack_bases: BTreeSet<i64> = BTreeSet::new();
    for (e, args, read, tail, site) in &icalls {
        let Expr::Load(a, w, _) = e else { continue };
        if *w != full {
            continue;
        }
        let Some((p, k)) = base_off(a, &vars, &consts, full) else {
            continue;
        };
        // (The field holds a function's address.)
        if !dbg_off("icallptr") && (-0x1000..0x10000).contains(&k) {
            *access.entry((p.clone(), k, full)).or_default() |= POINTER;
        }
        let ps: Vec<(u32, Path)> = args
            .iter()
            .enumerate()
            .filter_map(|(j, a)| {
                let q = arg_path(a)?;
                if let Expr::Loc(l) = a
                    && Var::of_loc(l, full).is_some_and(|v| rescued.contains(&v))
                    && q != p
                {
                    return None;
                }
                Some((j as u32, q))
            })
            .collect();
        let global_addr = |a: &Expr| match a {
            Expr::Global(_) => true,
            Expr::Bin(BinOp::Add, x, y, _) => matches!(**x, Expr::Global(_)) && matches!(**y, Expr::Const(..)),
            _ => false,
        };
        // (A global's address only after arguments that are all set up
        // too: pointers, numbers, addresses; not one left in a register
        // past those a call through `lua_CFunction f` passes, MSVC ARM64
        // Lua's `(*f)(L)` given seven.)
        let path_at = |j: usize| ps.iter().any(|(i, _)| *i == j as u32);
        let konst = |a: &Expr| match a {
            Expr::Const(..) => true,
            Expr::Zext(y, ..) | Expr::Sext(y, ..) => matches!(**y, Expr::Const(..)),
            _ => false,
        };
        let mut reach = ps.iter().map(|(i, _)| i + 1).max().unwrap_or(0);
        for (j, a) in args.iter().enumerate() {
            if !(path_at(j) || global_addr(a) || konst(a)) {
                break;
            }
            if global_addr(a) {
                reach = reach.max(j as u32 + 1);
            }
        }
        let x = (p.clone(), k, reach);
        if !reach_off && !out.icall_reach.contains(&x) {
            out.icall_reach.push(x);
        }
        if *read && !out.icall_reads.contains(&(p.clone(), k)) {
            out.icall_reads.push((p.clone(), k));
        }
        let n = (p.clone(), k, args.len() as u32);
        let to = if *tail && !tail_drops { &mut out.icall_tail } else { &mut out.icall_args };
        if !to.contains(&n) {
            to.push(n);
        }
        let site_rec = (p.clone(), k, *site, *tail);
        if !out.icall_sites.contains(&site_rec) {
            out.icall_sites.push(site_rec);
        }
        let x = (p, k, ps);
        if !out.icalls.contains(&x) {
            out.icalls.push(x);
        }
    }
    // A function stored on the stack: in the struct whose address is
    // passed at or below it (within 0x100 bytes).
    if !stack_code.is_empty() {
        for (_, args, _, _) in &calls {
            for a in args {
                if let Expr::StackAddr(o) = a {
                    stack_bases.insert(*o);
                }
            }
        }
        for (_, args, _, _, _) in &icalls {
            for a in args {
                if let Expr::StackAddr(o) = a {
                    stack_bases.insert(*o);
                }
            }
        }
        for (o, g) in stack_code {
            if let Some(&b) = stack_bases.range(..=o).next_back()
                && o - b < 0x100
            {
                let x = (Path::of(Base::Local(STACK | (b as u32 & !STACK))), o - b, g);
                if !out.code.contains(&x) {
                    out.code.push(x);
                }
            }
        }
    }
    // A field read and used as a pointer holds one: read through, or
    // the same as another pointer (`p = p->next`).
    let mut prefixes: Vec<(Path, i64)> = Vec::new();
    let joined = out
        .same
        .iter()
        .chain(&same)
        .chain(&weak)
        .filter(|_| !dbg_off("ptrsame"))
        .flat_map(|(a, b)| [a, b]);
    if dbg_off("used") {
        used.clear();
    }
    for p in access.keys().map(|(p, ..)| p).chain(joined).chain(&used) {
        if let Some((&k, rest)) = p.derefs.split_last() {
            prefixes.push((
                Path {
                    base: p.base.clone(),
                    derefs: rest.to_vec(),
                },
                k,
            ));
        }
    }
    for (p, k) in prefixes {
        *access.entry((p, k, full)).or_default() |= POINTER;
    }
    // (Where each local pointer the facts name is defined.)
    {
        let mut ls: BTreeSet<u32> = BTreeSet::new();
        let mut add = |p: &Path| {
            if let Base::Local(i) = p.base {
                ls.insert(i);
            }
        };
        for (a, b) in out.same.iter().chain(&weak).chain(&same) {
            add(a);
            add(b);
        }
        for (p, _, _) in access.keys() {
            add(p);
        }
        for i in ls {
            let (bi, si) = ((i >> 16) as usize, (i & 0xffff) as usize);
            if let Some(a) = f.blocks.get(bi).and_then(|b| b.stmts.get(si)).and_then(|s| s.addrs.first()) {
                out.local_at.push((i, *a));
            }
        }
    }
    out.access = access
        .into_iter()
        .map(|((p, k, w), fl)| (p, k, w, fl))
        .collect();
    // Fields passed as they are to library functions that name the
    // parameter.
    if !crate::switches::on("KIRE_FIELD_NAMES_OFF") {
        let mut seen_names: Vec<(Path, i64, String)> = Vec::new();
        let mut visit = |c: &Callee, args: &[Expr]| {
            for (j, a) in args.iter().enumerate() {
                let mut a = a;
                while let Expr::Zext(x, ..) | Expr::Sext(x, ..) | Expr::Trunc(x, _) = a {
                    a = x;
                }
                let Expr::Load(addr, _, false) = a else {
                    continue;
                };
                let Some((p, k)) = base_off(addr, &vars, &consts, full) else {
                    continue;
                };
                if !(0..0x10000).contains(&k) {
                    continue;
                }
                let Some(n) = (known.arg_name)(c, j) else {
                    continue;
                };
                let x = (p, k, n);
                if !seen_names.contains(&x) {
                    seen_names.push(x);
                }
            }
        };
        for b in &f.blocks {
            for st in &b.stmts {
                if let StmtKind::Call { callee, args, .. } = &st.kind {
                    visit(callee, args);
                }
                for e in st.exprs() {
                    e.walk(&mut |x| {
                        if let Expr::Call(c, args) = x {
                            visit(c, args);
                        }
                    });
                }
            }
        }
        out.names = seen_names;
    }
    for pair in same {
        if pair.0 != pair.1 && !out.same.contains(&pair) {
            out.same.push(pair);
        }
    }
    for pair in weak {
        if pair.0 != pair.1 && !out.weak.contains(&pair) && !out.same.contains(&pair) {
            out.weak.push(pair);
        }
    }
    for x in vts {
        if !out.vt.contains(&x) {
            out.vt.push(x);
        }
    }
    out
}

/// (Debugging: `KIRE_STRUCTS_TRACE=f:k,g:j`, two functions' parameters
/// (hexadecimal address, index): the join that first makes them one.)
fn trace_nodes() -> Option<(Node, Node)> {
    let v = crate::switches::var("KIRE_STRUCTS_TRACE").ok()?;
    let mut it = v.split(',').map(|x| {
        let (f, k) = x.split_once(':')?;
        Some(Node::Param(
            u64::from_str_radix(f, 16).ok()?,
            k.parse().ok()?,
        ))
    });
    Some((it.next()??, it.next()??))
}

fn traced(t: &mut Types, tr: &Option<(Node, Node)>, done: &mut bool) -> bool {
    let Some((a, b)) = tr else { return false };
    if *done {
        return false;
    }
    let (Some(&x), Some(&y)) = (t.nodes.get(a), t.nodes.get(b)) else {
        return false;
    };
    if t.find(x) == t.find(y) {
        *done = true;
        return true;
    }
    false
}

/// (Debugging, `KIRE_STRUCTS_ORACLE`: no join of two pointers' types
/// when both hold pointers declared (in the debug information) and none
/// of those agree: what recovery would get if it told types apart as the
/// declarations do, a bound on what telling them apart could gain.)
fn oracle_block(t: &mut Types, x: usize, y: usize) -> bool {
    if t.clash_of.is_empty() || !crate::switches::on("KIRE_STRUCTS_ORACLE") {
        return false;
    }
    let (rx, ry) = (t.find(x), t.find(y));
    let strip = |s: &String| s.trim_start_matches("const ").to_string();
    match (t.clash_kn.get(&rx), t.clash_kn.get(&ry)) {
        (Some(a), Some(b)) if !a.is_empty() && !b.is_empty() => {
            let a: BTreeSet<String> = a.iter().map(strip).collect();
            let b: BTreeSet<String> = b.iter().map(strip).collect();
            a.is_disjoint(&b)
        }
        _ => false,
    }
}

/// (Debugging: print joins of two types with this many fields or more.)
fn big_join() -> Option<usize> {
    crate::switches::var("KIRE_STRUCTS_BIG")
        .ok()
        .and_then(|v| v.parse().ok())
}

/// (Debugging: `KIRE_STRUCTS_OFF` lists what to leave out.)
fn dbg_off(k: &str) -> bool {
    crate::switches::var("KIRE_STRUCTS_OFF").is_ok_and(|v| v.split(',').any(|x| x == k))
}

/// The blocks in a loop (that can come back to themselves).
fn in_loops(f: &Func) -> Vec<bool> {
    let n = f.blocks.len();
    if n > 4000 {
        return vec![true; n];
    }
    (0..n)
        .map(|b| {
            let mut seen = vec![false; n];
            let mut work: Vec<usize> = f.blocks[b].succs.clone();
            while let Some(x) = work.pop() {
                if x == b {
                    return true;
                }
                if x < n && !seen[x] {
                    seen[x] = true;
                    work.extend(f.blocks[x].succs.iter().copied());
                }
            }
            false
        })
        .collect()
}

/// Does `e` read the variable `l` is?
fn reads_itself(l: &Loc, e: &Expr, full: u8) -> bool {
    let Some(v) = Var::of_loc(l, full) else {
        return false;
    };
    let mut yes = false;
    e.walk(&mut |x| {
        if let Expr::Loc(m) = x
            && Var::of_loc(m, full) == Some(v)
        {
            yes = true;
        }
    });
    yes
}

/// `p = p + k` (or `- k`): by how much the variable steps.
fn step(l: &Loc, e: &Expr, full: u8) -> Option<i64> {
    let Expr::Bin(op @ (BinOp::Add | BinOp::Sub), x, k, _) = e else {
        return None;
    };
    let (Expr::Loc(m), Expr::Const(k, w)) = (&**x, &**k) else {
        return None;
    };
    if Var::of_loc(m, full)? != Var::of_loc(l, full)? {
        return None;
    }
    let k = sign_extend(*k, *w);
    let k = if *op == BinOp::Sub { -k } else { k };
    (k != 0 && k.abs() < 0x10000).then_some(k)
}

/// The pointer an expression is, if one the function follows.
fn path_of(e: &Expr, vars: &HashMap<Var, Path>, consts: &HashSet<u64>, full: u8) -> Option<Path> {
    match e {
        Expr::Param(i, w) if *w == full => Some(Path::of(Base::Param(*i))),
        Expr::Loc(l) => vars.get(&Var::of_loc(l, full)?).cloned(),
        Expr::Load(a, w, false) if *w == full => {
            if let Expr::Global(g) = **a {
                // (Not a constant the compiler keeps in read-only data.)
                return (!consts.contains(&g)).then(|| Path::of(Base::Global(g)));
            }
            let (p, k) = base_off(a, vars, consts, full)?;
            p.field(k)
        }
        _ => None,
    }
}

/// An address as a pointer and an offset from it (`p + 16`).
fn base_off(
    a: &Expr,
    vars: &HashMap<Var, Path>,
    consts: &HashSet<u64>,
    full: u8,
) -> Option<(Path, i64)> {
    if let Some(p) = path_of(a, vars, consts, full) {
        return Some((p, 0));
    }
    match a {
        Expr::Bin(BinOp::Add, x, k, _) => {
            let Expr::Const(k, w) = **k else { return None };
            Some((path_of(x, vars, consts, full)?, sign_extend(k, w)))
        }
        Expr::Bin(BinOp::Sub, x, k, _) => {
            let Expr::Const(k, w) = **k else { return None };
            Some((path_of(x, vars, consts, full)?, -sign_extend(k, w)))
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// The whole program
// ---------------------------------------------------------------------------

/// A pointer of the program: a function's parameter, what it returns, what
/// a global holds, one a function gets otherwise.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Node {
    Param(u64, u32),
    Ret(u64),
    Global(u64),
    Local(u64, u32),
}

fn node_of(f: u64, b: &Base) -> Node {
    match b {
        Base::Param(i) => Node::Param(f, *i),
        Base::Ret => Node::Ret(f),
        Base::Global(g) => Node::Global(*g),
        Base::CallRet(t) => Node::Ret(*t),
        Base::CallArg(t, k) => Node::Param(*t, *k),
        Base::Local(i) => Node::Local(f, *i),
    }
}

/// A pointer as one function sees it: a node, or a field read (`p->next`,
/// for that function alone: whether it is a type to join is up to it).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Key {
    Node(Node),
    Field(u64, Path),
}

fn key_of(f: u64, p: &Path) -> Key {
    if p.derefs.is_empty() {
        Key::Node(node_of(f, &p.base))
    } else {
        Key::Field(f, p.clone())
    }
}

/// Can function `f` say what type `p` is? (Its own parameters, result,
/// pointers, fields it reads, and globals; not another function's.)
fn owned(p: &Path) -> bool {
    !p.derefs.is_empty() || !matches!(p.base, Base::CallRet(_) | Base::CallArg(..))
}

#[derive(Clone, Copy, Default)]
struct Field {
    w: u8,
    flags: u8,
    /// The widths it is read and written with (bit `w`: 1 << w).
    seen: u32,
}

/// Types of pointers, joined.
#[derive(Default)]
struct Types {
    parent: Vec<usize>,
    fields: Vec<BTreeMap<i64, Field>>,
    kids: Vec<BTreeMap<i64, usize>>,
    nodes: HashMap<Node, usize>,
    /// The C++ classes whose vtables are stored in each.
    vt: Vec<BTreeSet<String>>,
    /// Fields that hold pointers to types that don't agree (a union of
    /// pointers): what they point to isn't joined with anything.
    cut: HashSet<(usize, i64)>,
    /// (Debugging: where joins are made, and two nodes to trace.)
    site: &'static str,
    trace: Option<(Node, Node)>,
    /// (`KIRE_STRUCTS_TRACE_KID=off`: the second traced node's field at
    /// this offset, what it points to, in place of the node: when a
    /// parameter's type comes to point to itself, `L->top` typed as `L`.)
    trace_kid: Option<i64>,
    trace_done: bool,
    /// (Debugging, while tracing: every join made, and what each kid is
    /// a field of, to print the chain that joined the two.)
    joins: Vec<(usize, usize, &'static str, String)>,
    hint: String,
    /// (Debugging, `KIRE_STRUCTS_CLASH`: the declared types of nodes, the
    /// ones in each class, and the pairs already reported: joins of
    /// classes holding pointers declared as different types.)
    clash_of: HashMap<Node, String>,
    clash_kn: HashMap<usize, BTreeSet<String>>,
    clash_seen: HashSet<(String, String)>,
    kid_of: HashMap<usize, (usize, i64)>,
}

impl Types {
    fn new_class(&mut self) -> usize {
        let i = self.parent.len();
        self.parent.push(i);
        self.fields.push(BTreeMap::new());
        self.kids.push(BTreeMap::new());
        self.vt.push(BTreeSet::new());
        i
    }

    fn find(&mut self, mut i: usize) -> usize {
        while self.parent[i] != i {
            self.parent[i] = self.parent[self.parent[i]];
            i = self.parent[i];
        }
        i
    }

    fn node(&mut self, n: Node) -> usize {
        if let Some(&i) = self.nodes.get(&n) {
            return self.find(i);
        }
        let i = self.new_class();
        self.nodes.insert(n, i);
        if let Some(k) = self.clash_of.get(&n) {
            self.clash_kn.entry(i).or_default().insert(k.clone());
        }
        i
    }

    fn kid(&mut self, c: usize, k: i64) -> usize {
        let c = self.find(c);
        if self.cut.contains(&(c, k)) {
            return self.new_class();
        }
        if let Some(&x) = self.kids[c].get(&k) {
            return self.find(x);
        }
        let x = self.new_class();
        self.kids[c].insert(k, x);
        if self.trace.is_some() {
            self.kid_of.insert(x, (c, k));
        }
        x
    }

    fn path(&mut self, f: u64, p: &Path) -> usize {
        let mut c = self.node(node_of(f, &p.base));
        for &k in &p.derefs {
            c = self.kid(c, k);
        }
        c
    }

    fn union(&mut self, a: usize, b: usize) {
        self.union_(a, b);
        self.hint.clear();
        if let Some((x, y)) = self.trace
            && !self.trace_done
            && let (Some(&x), Some(&y)) = (self.nodes.get(&x), self.nodes.get(&y))
            && let Some(y) = match self.trace_kid {
                None => Some(y),
                Some(k) => {
                    let r = self.find(y);
                    self.kids[r].get(&k).copied()
                }
            }
            && self.find(x) == self.find(y)
        {
            self.trace_done = true;
            eprintln!("traced: joined at {}", self.site);
            self.print_chain(x, y);
        }
    }

    /// (Debugging: the joins that link two classes, by breadth first.)
    fn print_chain(&self, x: usize, y: usize) {
        let mut adj: HashMap<usize, Vec<(usize, &str, &str)>> = HashMap::default();
        for (a, b, s, h) in &self.joins {
            adj.entry(*a).or_default().push((*b, s, h));
            adj.entry(*b).or_default().push((*a, s, h));
        }
        let mut from: HashMap<usize, (usize, &str, &str)> = HashMap::default();
        let mut q = std::collections::VecDeque::from([x]);
        from.insert(x, (x, "", ""));
        while let Some(i) = q.pop_front() {
            if i == y {
                break;
            }
            for &(j, s, h) in adj.get(&i).map(|v| &v[..]).unwrap_or(&[]) {
                if let std::collections::hash_map::Entry::Vacant(e) = from.entry(j) {
                    e.insert((i, s, h));
                    q.push_back(j);
                }
            }
        }
        let names: HashMap<usize, &Node> = self.nodes.iter().map(|(n, i)| (*i, n)).collect();
        let label = |mut i: usize| {
            let mut out = String::new();
            for _ in 0..4 {
                if let Some(n) = names.get(&i) {
                    return format!("{n:x?}{out}");
                }
                match self.kid_of.get(&i) {
                    Some(&(c, k)) => {
                        out = format!("->{k:#x}{out}");
                        i = c;
                    }
                    None => break,
                }
            }
            format!("#{i}{out}")
        };
        let mut i = y;
        while let Some(&(p, s, h)) = from.get(&i) {
            if p == i {
                break;
            }
            eprintln!("  {} = {} ({s}: {h})", label(i), label(p));
            i = p;
        }
    }

    fn union_(&mut self, a: usize, b: usize) {
        let mut work = vec![(a, b)];
        while let Some((a, b)) = work.pop() {
            if self.trace.is_some() && !self.trace_done {
                self.joins.push((a, b, self.site, std::mem::take(&mut self.hint)));
            }
            let (a, b) = (self.find(a), self.find(b));
            if a == b {
                continue;
            }
            self.parent[b] = a;
            if !self.clash_of.is_empty()
                && let Some(kb) = self.clash_kn.remove(&b)
            {
                let ka = self.clash_kn.entry(a).or_default();
                if ka.is_disjoint(&kb)
                    && let (Some(x), Some(y)) = (ka.first().cloned(), kb.first().cloned())
                {
                    let key = if x < y { (x, y) } else { (y, x) };
                    if self.clash_seen.insert(key.clone()) && crate::switches::on("KIRE_STRUCTS_CLASH") {
                        eprintln!("clash: {} + {} at {}: {}", key.0, key.1, self.site, self.hint);
                    }
                }
                self.clash_kn.entry(a).or_default().extend(kb);
            }
            let fb = std::mem::take(&mut self.fields[b]);
            for (k, f) in fb {
                let e = self.fields[a].entry(k).or_default();
                e.w = e.w.max(f.w);
                e.flags |= f.flags;
                e.seen |= f.seen;
            }
            let vb = std::mem::take(&mut self.vt[b]);
            self.vt[a].extend(vb);
            if !self.cut.is_empty() {
                let cb: Vec<i64> = self.cut.iter().filter(|x| x.0 == b).map(|x| x.1).collect();
                for k in cb {
                    self.cut.insert((a, k));
                    self.kids[a].remove(&k);
                }
            }
            let kb = std::mem::take(&mut self.kids[b]);
            for (k, x) in kb {
                if self.cut.contains(&(a, k)) {
                    continue;
                }
                match self.kids[a].get(&k) {
                    Some(&y) => work.push((y, x)),
                    None => {
                        self.kids[a].insert(k, x);
                    }
                }
            }
        }
    }
}

/// An indirect call site resolved through a C++ vtable or recovered struct
/// function-pointer field.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ResolvedCall {
    /// Caller function address.
    pub caller: u64,
    /// Indirect call instruction address (0 if unknown).
    pub site: u64,
    /// Resolved callee function address.
    pub callee: u64,
    /// Tail jump through pointer (`jmp [reg + off]`).
    pub tail: bool,
    /// C++ class name (e.g. `Dog` or `class_140012340`) or struct name for
    /// function-pointer field calls.
    pub via_class: Option<String>,
    /// Vtable slot index for C++ virtual calls; `None` for struct callback fields.
    pub slot: Option<u32>,
}

/// Structs recovered from the whole program.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Recovered {
    /// C declarations of the structs.
    pub decls: String,
    /// The type of parameters that point to one (or to a type declared
    /// for a pointer joined with them): (function, parameter) -> `struct
    /// sub_1234_a1 *`.
    pub params: HashMap<(u64, u32), String>,
    /// Functions' results, the same.
    pub rets: HashMap<u64, String>,
    /// Local pointers, by the instruction that defines them: (function,
    /// address) -> type (change 535).
    pub locals: HashMap<(u64, u64), String>,
    /// The structs declared, and the pointer each is named after (see
    /// `anchor_of`; `/8` after it: the struct the pointer at offset 8 of
    /// that one points to), which keeps the name people give it.
    pub anchors: BTreeMap<String, String>,
    /// Structs of C++ classes (their vtables are stored in them): struct
    /// name -> class.
    pub classes: BTreeMap<String, String>,
    /// Vtables no RTTI names, stored in objects (a program built without
    /// RTTI): address -> the class made for it (`class_402008`).
    pub vtables: BTreeMap<u64, String>,
    /// Each class's base (the class whose object starts its object), as
    /// RTTI or debug information says or the constructors show.
    pub bases: BTreeMap<String, String>,
    /// Functions stored only in fields (`dev->Draw = VULKAN_Draw`) whose
    /// every call through them drops the result (`dev->Draw(...);`), and
    /// that are called through them somewhere: as far as these say, they
    /// return nothing (callers' own reads are checked after).
    pub void_callbacks: Vec<u64>,
    /// Functions stored in fields that the calls through them pass more
    /// arguments than their code reads (`pMethods->xLock(id, n)` for
    /// `memdbLock`): (function, the fewest any call through such a field
    /// passes). Change 632.
    pub callback_args: Vec<(u64, u32)>,
    /// Functions stored in one field of a type, two or more (a table of
    /// methods' slot: `memdbSleep` and `unixSleep`), which take the same
    /// arguments; the top bit set on one that jumps on through a field at
    /// that offset (a forwarder). Used while analysing, then emptied (the
    /// counts go into `callback_args`; change 687).
    pub stored_together: Vec<Vec<u64>>,
    /// Indirect call sites resolved through C++ vtables (RTTI or unnamed) or
    /// recovered struct function-pointer fields / C method tables. Persisted
    /// into the `vcalls` table, not into `recovered_structs.data`.
    pub resolved_calls: Vec<ResolvedCall>,
}

impl Recovered {
    /// With the names people gave structs (by anchor) instead of those
    /// made up. A name some other struct has is left alone.
    pub fn renamed(&self, names: &HashMap<String, String>) -> Recovered {
        let mut map: HashMap<String, String> = HashMap::default();
        let mut taken: HashSet<String> = self.anchors.keys().cloned().collect();
        for (old, anchor) in &self.anchors {
            if let Some(new) = names.get(anchor).map(|n| ident(n))
                && new != *old
                && taken.insert(new.clone())
            {
                map.insert(old.clone(), new);
            }
        }
        if map.is_empty() {
            return self.clone();
        }
        let fix = |text: &str| -> String {
            // `struct old` -> `struct new`, whole words only.
            let mut out = String::new();
            let mut rest = text;
            while let Some(i) = rest.find("struct ") {
                out.push_str(&rest[..i + 7]);
                rest = &rest[i + 7..];
                let end = rest
                    .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                    .unwrap_or(rest.len());
                let word = &rest[..end];
                out.push_str(map.get(word).map(String::as_str).unwrap_or(word));
                rest = &rest[end..];
            }
            out.push_str(rest);
            out
        };
        Recovered {
            decls: fix(&self.decls),
            params: self.params.iter().map(|(k, t)| (*k, fix(t))).collect(),
            rets: self.rets.iter().map(|(k, t)| (*k, fix(t))).collect(),
            locals: self.locals.iter().map(|(k, t)| (*k, fix(t))).collect(),
            anchors: self
                .anchors
                .iter()
                .map(|(n, a)| (map.get(n).cloned().unwrap_or_else(|| n.clone()), a.clone()))
                .collect(),
            classes: self
                .classes
                .iter()
                .map(|(n, c)| (map.get(n).cloned().unwrap_or_else(|| n.clone()), c.clone()))
                .collect(),
            vtables: self.vtables.clone(),
            bases: self.bases.clone(),
            void_callbacks: self.void_callbacks.clone(),
            callback_args: self.callback_args.clone(),
            stored_together: self.stored_together.clone(),
            resolved_calls: self.resolved_calls.clone(),
        }
    }

    pub fn to_json(&self) -> Value {
        let mut params: Vec<_> = self.params.iter().collect();
        params.sort();
        let mut rets: Vec<_> = self.rets.iter().collect();
        rets.sort();
        let mut locals: Vec<_> = self.locals.iter().collect();
        locals.sort();
        json!({
            "decls": self.decls,
            "params": params.iter().map(|((f, k), t)| json!([f, k, t])).collect::<Vec<_>>(),
            "rets": rets.iter().map(|(f, t)| json!([f, t])).collect::<Vec<_>>(),
            "locals": locals.iter().map(|((f, a), t)| json!([f, a, t])).collect::<Vec<_>>(),
            "anchors": self.anchors,
            "classes": self.classes,
            "vtables": self.vtables.iter().map(|(a, c)| json!([a, c])).collect::<Vec<_>>(),
            "bases": self.bases,
            "void_callbacks": self.void_callbacks,
            "callback_args": self.callback_args,
        })
    }

    pub fn from_json(v: &Value) -> Option<Recovered> {
        Some(Recovered {
            decls: v.get("decls")?.as_str()?.to_string(),
            params: v
                .get("params")?
                .as_array()?
                .iter()
                .filter_map(|x| {
                    Some((
                        (x.get(0)?.as_u64()?, x.get(1)?.as_u64()? as u32),
                        x.get(2)?.as_str()?.to_string(),
                    ))
                })
                .collect(),
            rets: v
                .get("rets")?
                .as_array()?
                .iter()
                .filter_map(|x| Some((x.get(0)?.as_u64()?, x.get(1)?.as_str()?.to_string())))
                .collect(),
            locals: v
                .get("locals")
                .and_then(Value::as_array)
                .map(|l| {
                    l.iter()
                        .filter_map(|x| {
                            Some((
                                (x.get(0)?.as_u64()?, x.get(1)?.as_u64()?),
                                x.get(2)?.as_str()?.to_string(),
                            ))
                        })
                        .collect()
                })
                .unwrap_or_default(),
            anchors: v
                .get("anchors")?
                .as_object()?
                .iter()
                .filter_map(|(k, a)| Some((k.clone(), a.as_str()?.to_string())))
                .collect(),
            classes: v
                .get("classes")
                .and_then(Value::as_object)
                .map(|o| {
                    o.iter()
                        .filter_map(|(k, c)| Some((k.clone(), c.as_str()?.to_string())))
                        .collect()
                })
                .unwrap_or_default(),
            vtables: v
                .get("vtables")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|x| {
                            Some((x.get(0)?.as_u64()?, x.get(1)?.as_str()?.to_string()))
                        })
                        .collect()
                })
                .unwrap_or_default(),
            void_callbacks: v
                .get("void_callbacks")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_u64).collect())
                .unwrap_or_default(),
            resolved_calls: Vec::new(),
            callback_args: v
                .get("callback_args")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|x| Some((x.get(0)?.as_u64()?, x.get(1)?.as_u64()? as u32)))
                        .collect()
                })
                .unwrap_or_default(),
            bases: v
                .get("bases")
                .and_then(Value::as_object)
                .map(|o| {
                    o.iter()
                        .filter_map(|(k, c)| Some((k.clone(), c.as_str()?.to_string())))
                        .collect()
                })
                .unwrap_or_default(),
            stored_together: Vec::new(),
        })
    }
}

/// A pointer's name that stays when functions are renamed: `p1234.0`
/// (the first parameter of the function at 0x1234), `r1234` (what it
/// returns), `g4010` (a global), `l1234.5` (one it gets otherwise).
pub fn anchor_of(n: Node) -> String {
    match n {
        Node::Param(f, k) => format!("p{f:x}.{k}"),
        Node::Ret(f) => format!("r{f:x}"),
        Node::Global(g) => format!("g{g:x}"),
        Node::Local(f, i) => format!("l{f:x}.{i}"),
    }
}

/// The fields to declare: a copy of 16 bytes (or more) at once doesn't
/// hide the fields inside it (`p->a = q->a; p->b = q->b` copied with one
/// vector move, `p->b` read alone elsewhere): it ends where the next
/// begins.
fn layout(fields: &BTreeMap<i64, Field>, full: u8) -> Vec<(i64, Field)> {
    let starts: Vec<i64> = fields.keys().copied().collect();
    fields
        .iter()
        .enumerate()
        .map(|(i, (&k, &f))| {
            let mut f = f;
            // (And a number read narrower, with another field inside it:
            // two `int`s copied as one `long`.)
            let below = 1u32.checked_shl(f.w as u32).map_or(u32::MAX, |b| b - 1);
            let narrower = f.flags & (POINTER | FLOAT | VTABLE) == 0 && f.seen & below != 0;
            if (f.w > full || narrower)
                && let Some(&next) = starts.get(i + 1)
                && next < k + f.w as i64
            {
                f.w = (next - k) as u8;
                f.flags &= !FLOAT;
            }
            (k, f)
        })
        .collect()
}

/// Is a type with these fields a struct (not an `int*`)?
fn worth(fields: &BTreeMap<i64, Field>) -> bool {
    fields.len() >= 2 || fields.keys().any(|&k| k > 0)
}

/// Do two types' fields say they aren't one: a pointer where the other
/// has a narrower number, or a floating point one?
fn disagree(a: &BTreeMap<i64, Field>, b: &BTreeMap<i64, Field>, full: u8) -> bool {
    let (a, b) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    a.iter().any(|(k, x)| {
        let Some(y) = b.get(k) else { return false };
        let ptr = |f: &Field| f.flags & POINTER != 0;
        let num = |f: &Field| f.flags & FLOAT != 0 || (f.w < full && f.flags & POINTER == 0);
        (ptr(x) && num(y)) || (ptr(y) && num(x))
    })
}

/// Do two types' fields agree closely enough to join them on a weak fact:
/// one has none, or the same widths and kinds wherever both have a field,
/// at half or more of the fields of the one with fewer.
fn agree_closely(a: &BTreeMap<i64, Field>, b: &BTreeMap<i64, Field>) -> bool {
    if a.is_empty() || b.is_empty() {
        return true;
    }
    let mut shared = 0;
    for (k, x) in a {
        if let Some(y) = b.get(k) {
            if x.w != y.w || (x.flags & (POINTER | FLOAT)) != (y.flags & (POINTER | FLOAT)) {
                return false;
            }
            shared += 1;
        }
    }
    shared * 2 >= a.len().min(b.len())
}

/// `agree_closely`, with integers of different widths at one place
/// agreeing.
fn agree_loosely(a: &BTreeMap<i64, Field>, b: &BTreeMap<i64, Field>) -> bool {
    if a.is_empty() || b.is_empty() {
        return true;
    }
    let mut shared = 0;
    for (k, x) in a {
        if let Some(y) = b.get(k) {
            let kind = |f: &Field| f.flags & (POINTER | FLOAT);
            if kind(x) != kind(y) || (x.w != y.w && kind(x) != 0) {
                return false;
            }
            shared += 1;
        }
    }
    shared * 2 >= a.len().min(b.len())
}

/// Would joining two types join, at a field both have, pointers to
/// types that don't agree (a field holding pointers of several types: a
/// union of pointers, as each of a walker's callbacks reads its own
/// member of it)? One level down.
fn kids_conflict(t: &mut Types, a: usize, b: usize, full: u8) -> bool {
    let ka: Vec<(i64, usize)> = t.kids[a].iter().map(|(k, x)| (*k, *x)).collect();
    for (k, x) in ka {
        let Some(&y) = t.kids[b].get(&k) else {
            continue;
        };
        let (x, y) = (t.find(x), t.find(y));
        if x == y {
            continue;
        }
        let (fx, fy) = (&t.fields[x], &t.fields[y]);
        if disagree(fx, fy, full) || (fx.len() >= 2 && fy.len() >= 2 && !agree_closely(fx, fy)) {
            return true;
        }
    }
    false
}

/// The fields at which `kids_conflict` finds pointers to types that
/// don't agree.
fn conflicting_kids(t: &mut Types, a: usize, b: usize, full: u8) -> Vec<i64> {
    let ka: Vec<(i64, usize)> = t.kids[a].iter().map(|(k, x)| (*k, *x)).collect();
    let mut out = Vec::new();
    for (k, x) in ka {
        let Some(&y) = t.kids[b].get(&k) else {
            continue;
        };
        let (x, y) = (t.find(x), t.find(y));
        if x == y {
            continue;
        }
        let (fx, fy) = (&t.fields[x], &t.fields[y]);
        if disagree(fx, fy, full) || (fx.len() >= 2 && fy.len() >= 2 && !agree_closely(fx, fy)) {
            out.push(k);
        }
    }
    out
}

fn gcd(a: i64, b: i64) -> i64 {
    if b == 0 { a.abs() } else { gcd(b, a % b) }
}

/// A function in a table passed to a function of the binary
/// (`sqlite3_vfs_register(&memdb_vfs, 0)`) past the fields its type is
/// seen to have: on into the next object in data, where no symbols say
/// where one ends (one `FuncDef`, then `defaultMethods`). Change 687.
fn past_table(t: &mut Types, f: u64, p: &Path, k: i64) -> bool {
    if !matches!(p.base, Base::CallArg(..)) || !p.derefs.is_empty() {
        return false;
    }
    let c = t.path(f, p);
    let c = t.find(c);
    k >= extent(&t.fields[c])
}

/// How far fields reach.
fn extent(fields: &BTreeMap<i64, Field>) -> i64 {
    fields
        .iter()
        .map(|(k, f)| k + f.w as i64)
        .max()
        .unwrap_or(0)
}

/// The alignment C gives a struct with these fields.
fn align_of(fields: &BTreeMap<i64, Field>, full: u8) -> i64 {
    fields
        .values()
        .map(|f| {
            if f.w.is_power_of_two() {
                f.w.min(full)
            } else {
                1
            }
        })
        .max()
        .unwrap_or(1) as i64
}

/// Join the pointers of the program (`facts` by function) into types and
/// declare a struct for each with fields. `name_of` names functions,
/// `known` gives a pointer's declared type (debug information, the
/// project's declarations: `DateTime *`), which a type it is joined with
/// takes instead of one of its own. `full` is the pointer size.
#[cfg(test)]
pub fn recover(
    facts: &HashMap<u64, PtrFacts>,
    name_of: &dyn Fn(u64) -> Option<String>,
    known: &dyn Fn(Node) -> Option<String>,
    known_bases: &BTreeMap<String, String>,
    full: u8,
) -> Recovered {
    recover_with(
        facts,
        name_of,
        known,
        known_bases,
        full,
        &|_| None,
        &HashMap::default(),
    )
}

/// `recover`, with `this_class` saying which functions are methods of a
/// C++ class (as their mangled names show): their `this` parameters
/// (the first) are one type, named after the class, also where it has no
/// vtable to know it by, and `vtable_entries` mapping `(class_name,
/// object_offset)` to the function addresses in its vtable slots.
pub fn recover_with(
    facts: &HashMap<u64, PtrFacts>,
    name_of: &dyn Fn(u64) -> Option<String>,
    known: &dyn Fn(Node) -> Option<String>,
    known_bases: &BTreeMap<String, String>,
    full: u8,
    this_class: &dyn Fn(u64) -> Option<String>,
    vtable_entries: &HashMap<(String, i64), Vec<u64>>,
) -> Recovered {
    // (Debugging: leave out kinds of facts.)
    let off = |k: &str| {
        crate::switches::var("KIRE_STRUCTS_OFF").is_ok_and(|v| v.split(',').any(|x| x == k))
    };
    let filtered: HashMap<u64, PtrFacts>;
    let facts = if crate::switches::on("KIRE_STRUCTS_OFF") {
        let stack = |p: &Path| matches!(p.base, Base::Local(i) if i & STACK != 0);
        filtered = facts
            .iter()
            .map(|(f, x)| {
                let mut x = x.clone();
                if off("stack") {
                    x.same.retain(|(a, b)| !stack(a) && !stack(b));
                }
                if off("inner") {
                    x.inner.clear();
                }
                if off("steps") {
                    x.steps.clear();
                }
                if off("vt") {
                    x.vt.clear();
                }
                if off("neg") {
                    x.access.retain(|a| a.1 >= 0);
                }
                if off("fieldjoin") {
                    x.same
                        .retain(|(a, b)| a.derefs.is_empty() && b.derefs.is_empty());
                }
                (*f, x)
            })
            .collect();
        &filtered
    } else {
        facts
    };
    let mut fs: Vec<u64> = facts.keys().copied().collect();
    fs.sort_unstable();
    // The pointers that are types to join: something reads or writes
    // fields through them, in their own function, or they go to one that
    // is (a parameter passed on to a function that reads fields through
    // it, what returns what does). A function that only passes a pointer
    // on (`free(p)`) doesn't join what its callers pass it.
    // (Fields before the start don't count: an allocator's header,
    // `p[-1]` holding the size, is read by `operator delete` for whatever
    // its 1,400 callers free.)
    let headers_too = crate::switches::on("KIRE_HEADER_FIELDS_TYPE");
    let mut typed: HashSet<Key> = HashSet::default();
    for &f in &fs {
        for (p, off, ..) in &facts[&f].access {
            if *off >= 0 || headers_too || !p.derefs.is_empty() {
                typed.insert(key_of(f, p));
            }
        }
    }
    for _ in 0..16 {
        let mut more = false;
        for &f in &fs {
            for (a, b) in facts[&f].same.iter().chain(&facts[&f].weak) {
                for (x, y) in [(a, b), (b, a)] {
                    if owned(x) && typed.contains(&key_of(f, y)) && typed.insert(key_of(f, x)) {
                        more = true;
                    }
                }
            }
        }
        if !more {
            break;
        }
    }
    let mut t = Types::default();
    if crate::switches::on("KIRE_STRUCTS_CLASH") || crate::switches::on("KIRE_STRUCTS_ORACLE") {
        for &f in &fs {
            for n in (0..8).map(|k| Node::Param(f, k)).chain([Node::Ret(f)]) {
                if let Some(k) = known(n) {
                    t.clash_of.insert(n, k);
                }
            }
        }
    }
    let debug = crate::switches::on("KIRE_STRUCTS_DEBUG");
    let trace = trace_nodes();
    let mut trace_done = false;
    t.trace = trace;
    t.trace_kid = crate::switches::var("KIRE_STRUCTS_TRACE_KID")
        .ok()
        .and_then(|v| i64::from_str_radix(v.trim_start_matches("0x"), 16).ok());
    // (With a field traced, only `union` tells.)
    let trace = if t.trace_kid.is_some() { None } else { trace };
    // C++ classes: the vtables stored in what pointers point to. Objects
    // with the same vtable are one type; pointers to objects of different
    // classes aren't joined (a function of the program's that takes any,
    // as a container's does, would make them one).
    let mut by_class: HashMap<String, usize> = HashMap::default();
    let mut slots: HashMap<String, u32> = HashMap::default();
    // Derived class -> its base (a constructor storing the base's vtable,
    // then its own; a destructor the other way round).
    // (What RTTI or debug information says first: a class and the base
    // at its start.)
    let mut parents: BTreeMap<String, String> = known_bases.clone();
    if debug {
        eprintln!("known bases: {known_bases:?}");
    }
    for &f in &fs {
        // An object a function stores more than one vtable in (a
        // constructor storing its base's first, a destructor its base's
        // last) is of the class with the most virtual functions: the most
        // derived (the base's would join every class derived from it).
        let vt = &facts[&f].vt;
        // (Equal numbers of virtual functions, a derived class that adds
        // none: the one RTTI or debug information says derives from the
        // other.)
        let depth = |c: &str| {
            let mut d = 0;
            let mut cur = c;
            while let Some(b) = known_bases.get(cur) {
                d += 1;
                cur = b;
                if d > 16 {
                    break;
                }
            }
            d
        };
        let top = |p: &Path| {
            vt.iter()
                .filter(|x| &x.0 == p)
                .max_by_key(|x| (x.2, depth(&x.1)))
                .map(|x| x.1.clone())
        };
        for (p, class, n) in vt {
            if let Some(d) = top(p)
                && d != *class
            {
                // Its vtable is still known (named, its slots counted),
                // and it is a base of the most derived class.
                slots.insert(class.clone(), *n);
                parents.entry(d).or_insert_with(|| class.clone());
                continue;
            }
            let c = t.path(f, p);
            let c = t.find(c);
            t.vt[c].insert(class.clone());
            slots.insert(class.clone(), *n);
            match by_class.get(class) {
                Some(&d) => {
                    t.site = "vtable class";
                    t.union(d, c)
                }
                None => {
                    by_class.insert(class.clone(), c);
                }
            }
        }
    }
    if debug {
        for (c, &i) in &by_class {
            let r = t.find(i);
            eprintln!("class {c}: node {r} {:?}", t.vt[r]);
        }
    }
    // The methods of a class, as their mangled names say: their `this`
    // an object of it, as a vtable stored in it would say (one type with
    // the class's other objects, kept apart from other classes'), also
    // in methods that store none (`FormMain::GeneraKey`), and for classes
    // without virtual functions.
    if !crate::switches::on("KIRE_THIS_CLASS_OFF") {
        for &f in &fs {
            let Some(class) = this_class(f) else { continue };
            let c = t.path(f, &Path::of(Base::Param(0)));
            let c = t.find(c);
            if !t.vt[c].is_empty() {
                continue;
            }
            t.vt[c].insert(class.clone());
            slots.entry(class.clone()).or_insert(0);
            match by_class.get(&class) {
                Some(&d) => {
                    t.site = "this of one class";
                    t.union(d, c)
                }
                None => {
                    by_class.insert(class.clone(), c);
                }
            }
        }
    }
    // Objects `operator new` made: their size.
    let mut made: Vec<(usize, i64)> = Vec::new();
    for &f in &fs {
        for (p, n) in &facts[&f].sizes {
            made.push((t.path(f, p), *n));
        }
    }
    // What `malloc` made.
    let mut allocated: Vec<(usize, i64)> = Vec::new();
    for &f in &fs {
        for (p, n) in &facts[&f].allocs {
            allocated.push((t.path(f, p), *n));
        }
    }
    // A constructor (or destructor, or method) that passes its object to
    // a function storing another class's vtable in it (the base's
    // constructor, called on the same object): derived from that class.
    let mut stores: HashMap<(u64, u32), &String> = HashMap::default();
    for &f in &fs {
        for (p, class, _) in &facts[&f].vt {
            if let (Base::Param(k), true) = (&p.base, p.derefs.is_empty()) {
                stores.insert((f, *k), class);
            }
        }
    }
    for &f in &fs {
        for (p, class, n) in &facts[&f].vt {
            for (a, b) in &facts[&f].same {
                let other = if a == p {
                    b
                } else if b == p {
                    a
                } else {
                    continue;
                };
                if let (Base::CallArg(g, k), true) = (&other.base, other.derefs.is_empty())
                    && let Some(&v) = stores.get(&(*g, *k))
                    && v != class
                    && slots.get(v).is_some_and(|m| m <= n)
                    && parents.get(v) != Some(class)
                {
                    parents.entry(class.clone()).or_insert_with(|| v.clone());
                }
            }
        }
    }
    // What each function reads and writes through its pointers, before
    // joining them: pointers to things that don't agree on their fields (a
    // pointer at an offset where the other has a number) aren't joined (a
    // variable on the stack whose place is reused, a function that takes
    // things of several types, a cast).
    for &f in &fs {
        for (p, k, w, fl) in &facts[&f].access {
            let c = t.path(f, p);
            let c = t.find(c);
            let e = t.fields[c].entry(*k).or_default();
            e.w = e.w.max(*w);
            e.flags |= *fl;
            e.seen |= 1 << (*w).min(31);
        }
    }
    // A pointer objects of a class reach, with no vtable of its own (a
    // function's parameter), is joined with the class only once all the
    // others are: objects of several classes reaching it make it a
    // pointer to a base of them all, not to the first one.
    // (x, y, whether y is a function's parameter x is passed as).
    let mut deferred: Vec<(usize, usize, bool)> = Vec::new();
    let classes_here = !by_class.is_empty();
    for &f in &fs {
        for (a, b) in &facts[&f].same {
            if typed.contains(&key_of(f, a)) && typed.contains(&key_of(f, b)) {
                let (x, y) = (t.path(f, a), t.path(f, b));
                if t.trace.is_some() || !t.clash_of.is_empty() {
                    t.hint = format!("{f:x}: {a:?} = {b:?}");
                }
                let (rx, ry) = (t.find(x), t.find(y));
                if !t.vt[rx].is_empty() && !t.vt[ry].is_empty() && t.vt[rx].is_disjoint(&t.vt[ry]) {
                    continue;
                }
                // (Where there are classes: what is passed to a function,
                // and pointers of a class with ones of none, later.)
                let call = |p: &Path| matches!(p.base, Base::CallArg(..)) && p.derefs.is_empty();
                if rx != ry
                    && classes_here
                    && (call(a) || call(b) || t.vt[rx].is_empty() != t.vt[ry].is_empty())
                {
                    if debug {
                        eprintln!(
                            "deferred {f:x}: {a:?} {:?} = {b:?} {:?}",
                            t.vt[rx], t.vt[ry]
                        );
                    }
                    if call(a) {
                        deferred.push((y, x, true));
                    } else {
                        deferred.push((x, y, call(b)));
                    }
                    continue;
                }
                if rx != ry && disagree(&t.fields[rx], &t.fields[ry], full) {
                    if debug {
                        eprintln!("not joined {f:x}: {a:?} = {b:?}");
                    }
                    continue;
                }
                if debug && t.find(x) != t.find(y) {
                    let kx = known_in(&mut t, x, known);
                    let ky = known_in(&mut t, y, known);
                    if !kx.is_empty() && !ky.is_empty() && kx.is_disjoint(&ky) {
                        eprintln!("join {f:x}: {a:?} {kx:?} = {b:?} {ky:?}");
                    }
                }
                if let Some(n) = big_join() {
                    let (rx, ry) = (t.find(x), t.find(y));
                    if rx != ry && t.fields[rx].len() >= n && t.fields[ry].len() >= n {
                        eprintln!(
                            "big join same {f:x}: {a:?} ({}) = {b:?} ({})",
                            t.fields[rx].len(),
                            t.fields[ry].len()
                        );
                    }
                }
                if oracle_block(&mut t, x, y) {
                    continue;
                }
                t.site = "same";
                t.union(x, y);
                if traced(&mut t, &trace, &mut trace_done) {
                    eprintln!("traced: joined by same {f:x}: {a:?} = {b:?}");
                }
                if debug {
                    let r = t.find(x);
                    let kids: Vec<(i64, usize)> = t.kids[r].iter().map(|(k, x)| (*k, *x)).collect();
                    for (k, kid) in kids {
                        if t.find(kid) == r && t.fields[r].len() > 8 {
                            eprintln!("self at {k:#x} after {f:x}: {a:?} = {b:?}");
                        }
                    }
                }
            }
        }
    }
    // The weak joins (a pointer stored in a field, a field passed on):
    // where the two agree closely, over and over until nothing changes
    // (one may make two others agree).
    for _ in 0..4 {
        let mut changed = false;
        // Callbacks: the functions stored in one field of a type (`w->cb
        // = f`) and the calls through it (`w->cb(w, e)`) take the same
        // types, parameter by parameter (a walker's callbacks, a table of
        // methods): joined as weakly.
        if !off("callbacks") {
            // (field type -> (position, function, pointer, whether it is
            // a stored function's parameter)).
            let mut groups: BTreeMap<usize, Vec<(u32, u64, Path, bool)>> = BTreeMap::new();
            for &f in &fs {
                for (p, k, g) in &facts[&f].code {
                    let Some(fp) = p.field(*k) else { continue };
                    if past_table(&mut t, f, p, *k) {
                        continue;
                    }
                    let c = t.path(f, &fp);
                    let c = t.find(c);
                    let e = groups.entry(c).or_default();
                    for j in 0..6 {
                        e.push((j, *g, Path::of(Base::Param(j)), true));
                    }
                }
                for (p, k, args) in &facts[&f].icalls {
                    let Some(fp) = p.field(*k) else { continue };
                    let c = t.path(f, &fp);
                    let c = t.find(c);
                    let e = groups.entry(c).or_default();
                    for (j, a) in args {
                        e.push((*j, f, a.clone(), false));
                    }
                }
            }
            for (_, list) in groups {
                let mut by_pos: BTreeMap<u32, Vec<(u64, Path, bool)>> = BTreeMap::new();
                for (j, f, p, callee) in list {
                    if typed.contains(&key_of(f, &p)) {
                        by_pos.entry(j).or_default().push((f, p, callee));
                    }
                }
                for (_, xs) in by_pos {
                    // Each stored function's parameter with each argument
                    // passed (a pointer the caller has: as a strong join,
                    // unless they disagree; a field it read, which may
                    // hold anything, as `void *` user data: where they
                    // agree closely), then with the other functions'
                    // (where they agree closely).
                    let (callees, args): (Vec<_>, Vec<_>) = xs.iter().partition(|x| x.2);
                    type Side = (u64, Path, bool);
                    let mut pairs: Vec<(&Side, &Side, bool)> = Vec::new();
                    for c in &callees {
                        for a in &args {
                            pairs.push((c, a, a.1.derefs.is_empty()));
                        }
                    }
                    for w in callees.windows(2) {
                        pairs.push((w[0], w[1], false));
                    }
                    for ((f, a, _), (g, b, _), strong) in pairs {
                        let (x, y) = (t.path(*f, a), t.path(*g, b));
                        if t.trace.is_some() || !t.clash_of.is_empty() {
                            t.hint = format!("{f:x}: {a:?} = {g:x}: {b:?}");
                        }
                        let (rx, ry) = (t.find(x), t.find(y));
                        if rx == ry
                            || (!t.vt[rx].is_empty()
                                && !t.vt[ry].is_empty()
                                && t.vt[rx].is_disjoint(&t.vt[ry]))
                        {
                            continue;
                        }
                        let agree = if strong {
                            !disagree(&t.fields[rx], &t.fields[ry], full)
                        } else {
                            agree_closely(&t.fields[rx], &t.fields[ry])
                        };
                        let mut ok = agree && !kids_conflict(&mut t, rx, ry, full);
                        if agree && !ok {
                            let ks = conflicting_kids(&mut t, rx, ry, full);
                            if ks.len() == 1 {
                                for k in ks {
                                    t.kids[rx].remove(&k);
                                    t.kids[ry].remove(&k);
                                    t.cut.insert((rx, k));
                                    t.cut.insert((ry, k));
                                }
                                ok = true;
                            }
                        }
                        if !ok {
                            if debug {
                                eprintln!("callback, not joined {f:x}: {a:?} = {g:x}: {b:?}");
                            }
                            continue;
                        }
                        if debug {
                            eprintln!(
                                "callback join {f:x}: {a:?} ({} fields) = {g:x}: {b:?} ({} fields)",
                                t.fields[rx].len(),
                                t.fields[ry].len()
                            );
                        }
                        if let Some(n) = big_join() {
                            let (rx, ry) = (t.find(x), t.find(y));
                            if rx != ry && t.fields[rx].len() >= n && t.fields[ry].len() >= n {
                                eprintln!(
                                    "big join callback {f:x}: {a:?} ({}) = {b:?} ({})",
                                    t.fields[rx].len(),
                                    t.fields[ry].len()
                                );
                            }
                        }
                        t.site = "callback";
                        t.union(x, y);
                        if traced(&mut t, &trace, &mut trace_done) {
                            eprintln!("traced: joined by callback {f:x}: {a:?} = {b:?}");
                        }
                        changed = true;
                    }
                }
            }
        }
        for &f in &fs {
            for (a, b) in &facts[&f].weak {
                if !typed.contains(&key_of(f, a)) || !typed.contains(&key_of(f, b)) {
                    continue;
                }
                let (x, y) = (t.path(f, a), t.path(f, b));
                if t.trace.is_some() || !t.clash_of.is_empty() {
                    t.hint = format!("weak {f:x}: {a:?} = {b:?}");
                }
                let (rx, ry) = (t.find(x), t.find(y));
                if rx == ry {
                    continue;
                }
                if !t.vt[rx].is_empty() && !t.vt[ry].is_empty() && t.vt[rx].is_disjoint(&t.vt[ry]) {
                    continue;
                }
                // (A variable on the stack passed by address: integers of
                // different widths at one place agree, one read narrower,
                // `(int)l->count`.)
                let stack = |p: &Path| {
                    p.derefs.is_empty() && matches!(p.base, Base::Local(i) if i & STACK != 0)
                };
                // (A slot on the stack whose address is passed for
                // functions to fill in, reused for pointers of other
                // types, `&bn` then `&md`: not where what the two point to
                // doesn't agree.)
                let ok = if stack(a) || stack(b) {
                    agree_loosely(&t.fields[rx], &t.fields[ry])
                        && (dbg_off("stackkids") || !kids_conflict(&mut t, rx, ry, full))
                } else {
                    agree_closely(&t.fields[rx], &t.fields[ry])
                };
                if !ok {
                    if debug {
                        eprintln!("weak, not joined {f:x}: {a:?} = {b:?}");
                    }
                    continue;
                }
                if let Some(n) = big_join() {
                    let (rx, ry) = (t.find(x), t.find(y));
                    if rx != ry && t.fields[rx].len() >= n && t.fields[ry].len() >= n {
                        eprintln!(
                            "big join weak {f:x}: {a:?} ({}) = {b:?} ({})",
                            t.fields[rx].len(),
                            t.fields[ry].len()
                        );
                    }
                }
                t.site = "weak";
                t.union(x, y);
                if traced(&mut t, &trace, &mut trace_done) {
                    eprintln!("traced: joined by weak {f:x}: {a:?} = {b:?}");
                }
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    // (Debugging: KIRE_STRUCTS_NODE=function:parameter, in hex, prints
    // that parameter's type's fields once joined.)
    if let Ok(v) = crate::switches::var("KIRE_STRUCTS_NODE")
        && let Some((a, k)) = v.split_once(':')
        && let (Ok(a), Ok(k)) = (u64::from_str_radix(a, 16), u32::from_str_radix(k, 16))
    {
        let c = t.node(Node::Param(a, k));
        let members: Vec<Node> = t
            .nodes
            .iter()
            .map(|(n, &i)| (*n, i))
            .collect::<Vec<_>>()
            .into_iter()
            .filter(|(_, i)| t.find(*i) == c)
            .map(|(n, _)| n)
            .collect();
        eprintln!(
            "node {a:x}:{k}: fields {:?}\n  pointers {members:x?}",
            t.fields[c]
                .iter()
                .map(|(k, x)| (*k, x.w, x.flags))
                .collect::<Vec<_>>()
        );
    }
    let mut base_of: HashMap<usize, BTreeSet<String>> = HashMap::default();
    let ancestors = |c: &str| {
        let mut out = vec![c.to_string()];
        while let Some(p) = out.last().and_then(|c| parents.get(c)) {
            if out.contains(p) || out.len() > 16 {
                break;
            }
            out.push(p.clone());
        }
        out
    };
    let class_of = |t: &Types, c: usize| t.vt[c].iter().next().cloned();
    loop {
        let mut changed = false;
        // A value passed to a class's functions (its constructor): of
        // that class, the most derived where it is passed to several.
        let mut to: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
        for &(x, y, call) in &deferred {
            let (rx, ry) = (t.find(x), t.find(y));
            if call && rx != ry && t.vt[rx].is_empty() && !t.vt[ry].is_empty() {
                to.entry(rx).or_default().insert(ry);
            }
        }
        for (r, cs) in &to {
            let lines: Vec<(usize, Vec<String>)> = cs
                .iter()
                .filter_map(|c| Some((*c, ancestors(&class_of(&t, *c)?))))
                .collect();
            // (The one whose ancestors include all the others.)
            let most = lines
                .iter()
                .find(|(_, l)| lines.iter().all(|(_, m)| l.contains(&m[0])))
                .map(|x| x.0);
            let Some(c) = most else { continue };
            let (rr, rc) = (t.find(*r), t.find(c));
            if rr != rc && t.vt[rr].is_empty() && !disagree(&t.fields[rr], &t.fields[rc], full) {
                if debug {
                    eprintln!("passed to {:?}: {r}", t.vt[rc]);
                }
                t.site = "passed to class";
                t.union(rc, rr);
                changed = true;
            }
        }
        if changed {
            continue;
        }
        // Pointers of no class with each other.
        for &(x, y, _) in &deferred {
            let (rx, ry) = (t.find(x), t.find(y));
            if rx != ry
                && t.vt[rx].is_empty()
                && t.vt[ry].is_empty()
                && !disagree(&t.fields[rx], &t.fields[ry], full)
            {
                t.site = "deferred";
                t.union(rx, ry);
                changed = true;
            }
        }
        if changed {
            continue;
        }
        // Pointers of no class that objects of classes reach: of that
        // class, or the base they all derive from, or a base of their own.
        let mut groups: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
        for &(x, y, _) in &deferred {
            let (rx, ry) = (t.find(x), t.find(y));
            if rx == ry || disagree(&t.fields[rx], &t.fields[ry], full) {
                continue;
            }
            match (t.vt[rx].is_empty(), t.vt[ry].is_empty()) {
                (true, false) => {
                    groups.entry(rx).or_default().insert(ry);
                }
                (false, true) => {
                    groups.entry(ry).or_default().insert(rx);
                }
                (false, false) if !t.vt[rx].is_disjoint(&t.vt[ry]) => {
                    t.site = "deferred classes";
                    t.union(rx, ry);
                    changed = true;
                }
                _ => {}
            }
        }
        if changed {
            continue;
        }
        for (r, cs) in &groups {
            if let [c] = cs.iter().copied().collect::<Vec<_>>()[..] {
                let (rr, rc) = (t.find(*r), t.find(c));
                if rr != rc && t.vt[rr].is_empty() {
                    if debug {
                        eprintln!("to its one class {:?}: {r}", t.vt[rc]);
                    }
                    t.site = "one class";
                    t.union(rc, rr);
                    changed = true;
                }
            }
        }
        if changed {
            continue;
        }
        for (r, cs) in &groups {
            let lines: Vec<Vec<String>> = cs
                .iter()
                .filter_map(|c| class_of(&t, *c).map(|x| ancestors(&x)))
                .collect();
            let common = lines.first().and_then(|l| {
                l.iter()
                    .find(|a| lines.iter().all(|m| m.contains(a)))
                    .cloned()
            });
            if let Some(a) = common
                && let Some(&ac) = by_class.get(&a)
            {
                let (ac, rr) = (t.find(ac), t.find(*r));
                if ac != rr && t.vt[rr].is_empty() && t.vt[ac].contains(&a) {
                    if debug {
                        eprintln!("to the common base {a}: {r} of {cs:?}");
                    }
                    t.site = "common base";
                    t.union(ac, rr);
                    changed = true;
                }
            }
        }
        if changed {
            continue;
        }
        for (r, cs) in groups {
            let names: BTreeSet<String> = cs.iter().flat_map(|c| t.vt[*c].clone()).collect();
            if debug {
                eprintln!("base of {names:?}");
            }
            base_of.insert(t.find(r), names);
        }
        break;
    }
    // (Its vtable: what its virtual calls read.)
    for r in base_of.keys() {
        if let Some(v) = t.fields[*r].get_mut(&0)
            && v.w == full
        {
            v.flags |= VTABLE;
        }
    }
    let has_vt = |t: &mut Types, c: usize| {
        let c = t.find(c);
        !t.vt[c].is_empty() || base_of.contains_key(&c)
    };
    // Arrays: what pointers to each type step by (`p += 16`). Their
    // fields are those of one element (`p[1].x` at 16 is `x`, at 0), and
    // their size the step.
    let mut stride: HashMap<usize, i64> = HashMap::default();
    for &f in &fs {
        for (p, k) in &facts[&f].steps {
            let c = t.path(f, p);
            let e = stride.entry(t.find(c)).or_insert(0);
            *e = gcd(*e, *k);
        }
    }
    let mut size: HashMap<usize, i64> = HashMap::default();
    let roots: Vec<usize> = (0..t.parent.len()).filter(|&i| t.find(i) == i).collect();
    for c in roots {
        let s = stride.get(&c).copied().unwrap_or(0);
        let fields = std::mem::take(&mut t.fields[c]);
        // (An element and its neighbours, `p[-1]` and `p[1]`; not an
        // object with a vtable.)
        let fits = s > 0
            && !has_vt(&mut t, c)
            && fields
                .iter()
                .all(|(k, f)| (-s..2 * s).contains(k) && k.rem_euclid(s) + f.w as i64 <= s);
        if !fits {
            // (Before the start: not a field.)
            t.fields[c] = fields.into_iter().filter(|(k, _)| *k >= 0).collect();
            continue;
        }
        let mut one: BTreeMap<i64, Field> = BTreeMap::new();
        for (k, f) in fields {
            let e = one.entry(k.rem_euclid(s)).or_default();
            e.w = e.w.max(f.w);
            e.flags |= f.flags;
            e.seen |= f.seen;
        }
        t.fields[c] = one;
        size.insert(c, s);
        let kids = std::mem::take(&mut t.kids[c]);
        let mut joins = Vec::new();
        for (k, x) in kids {
            match t.kids[c].get(&k.rem_euclid(s)) {
                Some(&y) => joins.push((x, y)),
                None => {
                    t.kids[c].insert(k.rem_euclid(s), x);
                }
            }
        }
        for (x, y) in joins {
            t.site = "array";
            t.union(x, y);
        }
    }
    // Structs inside others (`&p->inner` passed on): the fields seen
    // through the outer pointer belong to the inner struct too.
    let mut embeds: Vec<(usize, i64, usize)> = Vec::new();
    for &f in &fs {
        for (p, k, q) in &facts[&f].inner {
            let (c, d) = (t.path(f, p), t.path(f, q));
            let (c, d) = (t.find(c), t.find(d));
            if c != d && !embeds.contains(&(c, *k, d)) {
                embeds.push((c, *k, d));
            }
        }
    }
    // A derived class's object starts with its base's: the base's struct
    // inside it (`struct class_3cf8 base;`), the members both have the
    // base's.
    let mut base_parts: HashSet<(usize, usize)> = HashSet::default();
    for (class, b) in &parents {
        if let (Some(&c), Some(&d)) = (by_class.get(class), by_class.get(b)) {
            let (c, d) = (t.find(c), t.find(d));
            if c != d && !embeds.contains(&(c, 0, d)) {
                embeds.push((c, 0, d));
                base_parts.insert((c, d));
            }
        }
    }
    let mut inside: HashMap<usize, BTreeMap<i64, usize>> = HashMap::default();
    for (c, k, d) in embeds {
        let (c, d) = (t.find(c), t.find(d));
        if c == d || t.fields[d].is_empty() || size.contains_key(&c) {
            continue;
        }
        let ext = extent(&t.fields[d]);
        let moved: Vec<(i64, Field)> = t.fields[c]
            .range(k..k + ext)
            .map(|(j, f)| (j - k, *f))
            .collect();
        for (j, f) in moved {
            let e = t.fields[d].entry(j).or_default();
            e.w = e.w.max(f.w);
            e.flags |= f.flags;
            e.seen |= f.seen;
        }
        let ext = extent(&t.fields[d]);
        let a = align_of(&t.fields[d], full);
        let sized = (ext + a - 1) / a * a;
        // Room for it as C lays it out, and aligned.
        let clash = t.fields[c]
            .range(k + 1..k + sized)
            .any(|(j, f)| j + f.w as i64 > k + sized)
            || t.fields[c].range(..k).any(|(j, f)| j + f.w as i64 > k)
            || k % a != 0
            || inside.get(&c).is_some_and(|m| {
                m.range(..k + sized)
                    .next_back()
                    .is_some_and(|(j, x)| j + size.get(x).copied().unwrap_or(0) > k)
            });
        if !clash {
            size.insert(d, sized);
            inside.entry(c).or_default().insert(k, d);
        }
    }
    let vtables: HashMap<usize, BTreeSet<(u32, String)>> = (0..t.parent.len())
        .filter(|&i| t.parent[i] == i && !t.vt[i].is_empty())
        .map(|i| {
            let v = t.vt[i]
                .iter()
                .map(|c| (slots.get(c).copied().unwrap_or(0), c.clone()))
                .collect();
            (i, v)
        })
        .collect();
    // A class's objects are the size `operator new` gave them (the
    // largest, should they differ: a derived class's made as its base).
    let mut object_size: HashMap<usize, i64> = HashMap::default();
    for (x, n) in made {
        let c = t.find(x);
        if !t.vt[c].is_empty() && !size.contains_key(&c) {
            let e = object_size.entry(c).or_insert(0);
            *e = (*e).max(n);
        }
    }
    // A struct is the size `malloc` gives it, where every allocation of
    // it says the same (not an array of them, or one with a string after
    // it, in one allocation of several sizes) and its fields fit.
    if !off("allocs") {
        let mut sizes: HashMap<usize, BTreeSet<i64>> = HashMap::default();
        for (x, n) in allocated {
            let c = t.find(x);
            sizes.entry(c).or_default().insert(n);
        }
        for (c, ns) in sizes {
            let Some(&n) = ns.first() else { continue };
            if ns.len() == 1
                && t.vt[c].is_empty()
                && !size.contains_key(&c)
                && !object_size.contains_key(&c)
                && !stride.contains_key(&c)
                && worth(&t.fields[c])
                && extent(&t.fields[c]) <= n
                && n % align_of(&t.fields[c], full) == 0
            {
                object_size.insert(c, n);
            }
        }
    }
    let mut nodes: Vec<(Node, usize)> = t.nodes.iter().map(|(n, &i)| (*n, i)).collect();
    nodes.sort_unstable();
    // Declared types win.
    let mut types: HashMap<usize, String> = HashMap::default();
    // (A pointer to another class than the object's, as what one caller
    // passes made it: `Counter*` for a function objects of two classes
    // reach, a pointer to their base.)
    let other_class = |t: &Types, c: usize, k: &str| {
        let k = k.trim().trim_end_matches('*').trim();
        let k = k.strip_prefix("struct ").unwrap_or(k).trim();
        by_class.contains_key(k) && !t.vt[c].is_empty() && !t.vt[c].contains(k)
    };
    for (n, i) in &nodes {
        let c = t.find(*i);
        if !types.contains_key(&c)
            && let Some(k) = known(*n)
            && !other_class(&t, c, &k)
        {
            types.insert(c, k);
        }
    }
    let declared: HashSet<usize> = types.keys().copied().collect();
    // A struct for each other type with fields: named after the first
    // function (by address) with a parameter of it, or what holds it.
    let mut names: Vec<(usize, String, String)> = Vec::new();
    let mut taken: HashSet<String> = HashSet::default();
    let fname = |f: u64| match name_of(f) {
        Some(n) if n.starts_with("_R") || n.starts_with("_ZN") => {
            let d = crate::symbols::demangle(&n);
            let base = match d.rsplit_once("::h") {
                Some((b, h)) if h.len() == 16 && h.bytes().all(|c| c.is_ascii_hexdigit()) => b,
                _ => d.as_str(),
            };
            let leaf = base.rsplit("::").next().unwrap_or(base);
            let clean = ident(leaf);
            if clean.is_empty() {
                format!("sub_{f:x}")
            } else {
                clean
            }
        }
        Some(n) => n,
        None => format!("sub_{f:x}"),
    };
    let mut want = |c: usize, base: String, _anchor: &str, types: &mut HashMap<usize, String>| {
        if types.contains_key(&c) {
            return None;
        }
        let base = ident(&base);
        let mut n = base.clone();
        let mut k = 2;
        while !taken.insert(n.clone()) {
            n = format!("{base}_{k}");
            k += 1;
        }
        types.insert(c, format!("struct {n} *"));
        Some(n)
    };
    // A class's: after it (the base the others joined with derive from:
    // the one with the fewest virtual functions).
    let mut classes: BTreeMap<String, String> = BTreeMap::new();
    for (n, i) in &nodes {
        let c = t.find(*i);
        let Some(class) = vtables
            .get(&c)
            .and_then(|v| v.iter().next())
            .map(|x| x.1.clone())
        else {
            continue;
        };
        let anchor = anchor_of(*n);
        let short = class.rsplit("::").next().unwrap_or(&class).to_string();
        if let Some(name) = want(c, short, &anchor, &mut types) {
            classes.insert(name.clone(), class);
            names.push((c, name, anchor));
        }
    }
    // A base of several classes (no vtable of its own known): after the
    // first.
    let mut bases: HashMap<String, Vec<String>> = HashMap::default();
    for (n, i) in &nodes {
        let c = t.find(*i);
        let Some(cs) = base_of.get(&c) else { continue };
        let Some(first) = cs.iter().next() else {
            continue;
        };
        let short = first.rsplit("::").next().unwrap_or(first);
        let anchor = anchor_of(*n);
        if let Some(name) = want(c, format!("{short}_base"), &anchor, &mut types) {
            bases.insert(name.clone(), cs.iter().cloned().collect());
            names.push((c, name, anchor));
        }
    }
    for (n, i) in &nodes {
        let c = t.find(*i);
        if !worth(&t.fields[c]) {
            continue;
        }
        let base = match n {
            Node::Param(f, k) => format!("{}_a{}", fname(*f), k + 1),
            Node::Ret(f) => format!("{}_ret", fname(*f)),
            Node::Global(g) => format!("g_{g:x}"),
            Node::Local(f, _) => format!("{}_obj", fname(*f)),
        };
        let anchor = anchor_of(*n);
        if let Some(name) = want(c, base, &anchor, &mut types) {
            names.push((c, name, anchor));
        }
    }
    // Types only reached through fields of others.
    let mut at = 0;
    while at < names.len() {
        let (c, n, anchor) = names[at].clone();
        at += 1;
        let mut kids: Vec<(i64, usize, &str)> =
            t.kids[c].iter().map(|(k, x)| (*k, *x, "")).collect();
        kids.extend(
            inside
                .get(&c)
                .into_iter()
                .flatten()
                .map(|(k, d)| (*k, *d, "+")),
        );
        for (k, x, how) in kids {
            // (What a vtable points to: its slots, not a struct.)
            if how.is_empty() && t.fields[c].get(&k).is_some_and(|f| f.flags & VTABLE != 0) {
                continue;
            }
            let x = t.find(x);
            let anchor = format!("{anchor}/{how}{k:x}");
            if worth(&t.fields[x])
                && let Some(name) = want(x, format!("{n}_f{k:x}"), &anchor, &mut types)
            {
                names.push((x, name, anchor));
            }
        }
    }
    // The declarations: all named first (they point to each other), then
    // each, a struct inside another first.
    names.sort_by(|a, b| a.1.cmp(&b.1));
    // Fields named after the library parameters they are passed to: the
    // name most calls give, each name once in a struct.
    let mut votes: HashMap<(usize, i64), BTreeMap<String, usize>> = HashMap::default();
    for &f in &fs {
        for (p, k, n) in &facts[&f].names {
            let c = t.path(f, p);
            let c = t.find(c);
            *votes
                .entry((c, *k))
                .or_default()
                .entry(n.clone())
                .or_default() += 1;
        }
    }
    let field_name = |c: usize, k: i64, used: &mut HashSet<String>| -> String {
        let pick = votes.get(&(c, k)).and_then(|m| {
            let best = m.values().copied().max()?;
            // (A tie between two names: neither.)
            let mut top = m.iter().filter(|(_, v)| **v == best).map(|(n, _)| n);
            let n = top.next()?;
            top.next().is_none().then(|| n.clone())
        });
        match pick {
            Some(n)
                if n.len() >= 2
                    && n.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
                    && n.starts_with(|ch: char| ch.is_ascii_alphabetic())
                    && !matches!(n.as_str(), "base" | "vtable")
                    && used.insert(n.clone()) =>
            {
                n
            }
            _ => format!("f_{k:x}"),
        }
    };
    let mut decls = String::new();
    for (_, n, _) in &names {
        decls.push_str(&format!("struct {n};\n"));
    }
    if !names.is_empty() {
        decls.push('\n');
    }
    let named: HashSet<usize> = names.iter().map(|x| x.0).collect();
    let inside: HashMap<usize, BTreeMap<i64, usize>> = inside
        .into_iter()
        .map(|(c, m)| {
            let m = m.into_iter().filter(|(_, d)| named.contains(d)).collect();
            (c, m)
        })
        .collect();
    let mut order: Vec<usize> = Vec::new();
    // (Those in `order` also in `done`: looked for through the list,
    // Spotify's libcef.dll's 576,333 structs took minutes;
    // `KIRE_STRUCT_ORDER_SCAN`: so, as before change 455.)
    fn visit(
        c: usize,
        inside: &HashMap<usize, BTreeMap<i64, usize>>,
        order: &mut Vec<usize>,
        done: &mut HashSet<usize>,
        on: &mut HashSet<usize>,
        scan: bool,
    ) {
        let placed = if scan { order.contains(&c) } else { done.contains(&c) };
        if placed || !on.insert(c) {
            return;
        }
        for d in inside.get(&c).into_iter().flat_map(|m| m.values()) {
            visit(*d, inside, order, done, on, scan);
        }
        order.push(c);
        done.insert(c);
    }
    let scan = crate::switches::on("KIRE_STRUCT_ORDER_SCAN");
    let mut on = HashSet::default();
    let mut done = HashSet::default();
    for (c, ..) in &names {
        visit(*c, &inside, &mut order, &mut done, &mut on, scan);
    }
    let name_of_class: HashMap<usize, String> =
        names.iter().map(|(c, n, _)| (*c, n.clone())).collect();
    for c in &order {
        let n = &name_of_class[c];
        if let Some(class) = classes.get(n) {
            let others: Vec<&str> = vtables[c]
                .iter()
                .map(|x| x.1.as_str())
                .filter(|x| x != class)
                .collect();
            decls.push_str(&format!("// class {class}"));
            if !others.is_empty() {
                decls.push_str(&format!(" (also {})", others.join(", ")));
            }
            if let Some(b) = parents.get(class) {
                decls.push_str(&format!(", derived from {b}"));
            }
            if let Some(n) = object_size.get(c) {
                decls.push_str(&format!(", {n} bytes (operator new)"));
            }
            decls.push('\n');
        } else if let Some(cs) = bases.get(n) {
            decls.push_str(&format!(
                "// a base class of {} (objects of each come here)\n",
                cs.join(", ")
            ));
        }
        decls.push_str(&format!("struct {n} {{\n"));
        let mut at = 0i64;
        if debug {
            let raw: Vec<(i64, u8, u8)> = t.fields[*c]
                .iter()
                .map(|(k, f)| (*k, f.w, f.flags))
                .collect();
            eprintln!("struct {n}: {raw:?} size {:?}", size.get(c));
        }
        let fields = layout(&t.fields[*c], full);
        let embedded = inside.get(c).cloned().unwrap_or_default();
        let mut used: HashSet<String> = HashSet::default();
        let starts: Vec<i64> = fields.iter().map(|x| x.0).chain(embedded.keys().copied()).collect();
        for (k, f) in fields {
            // A struct inside, where it starts.
            if k >= at
                && let Some((&j, &d)) = embedded.range(at..=k).next()
            {
                if j > at {
                    decls.push_str(&format!("    unsigned char _{at:x}[{}];\n", j - at));
                }
                let member = if j == 0 && base_parts.contains(&(*c, d)) {
                    "base".to_string()
                } else {
                    format!("f_{j:x}")
                };
                decls.push_str(&format!("    struct {} {member};\n", name_of_class[&d]));
                at = j + size[&d];
            }
            if k < at {
                // Overlaps the field before (a narrower view of it).
                continue;
            }
            if k > at {
                decls.push_str(&format!("    unsigned char _{at:x}[{}];\n", k - at));
            }
            let pointee = if f.w == full && f.flags & POINTER != 0 {
                let kid = t.kids[*c].get(&k).copied().map(|x| t.find(x));
                kid.and_then(|x| {
                    if let Some(ty) = types.get(&x) {
                        return Some(ty.clone());
                    }
                    // Points to one value.
                    match t.fields[x].get(&0) {
                        Some(v) if v.flags & FLOAT == 0 && matches!(v.w, 1 | 2 | 4 | 8) => {
                            Some(format!("int{}_t *", v.w as u32 * 8))
                        }
                        _ => None,
                    }
                })
            } else {
                None
            };
            // (Where C would put it: a field it would align elsewhere is
            // bytes.)
            let aligned = k % (f.w.min(full).max(1) as i64) == 0 || !f.w.is_power_of_two();
            let fname = if f.w == full && f.flags & VTABLE != 0 {
                String::new()
            } else {
                field_name(*c, k, &mut used)
            };
            // (A `long double` and its padding, sixteen bytes: change 1108.)
            let long = f.w == crate::decompile::simplify::X87_W
                && f.flags & FLOAT != 0
                && full == 8
                && k % 16 == 0
                && !starts.iter().any(|x| (k + 1..k + 16).contains(x))
                && !crate::switches::on("KIRE_LONG_DOUBLE_FIELDS_OFF");
            let line = match (pointee, f.w, f.flags) {
                _ if long => format!("long double {fname}"),
                (_, w, _) if !aligned => format!("unsigned char {fname}[{w}]"),
                (_, w, fl) if w == full && fl & VTABLE != 0 => {
                    if k == 0 {
                        "void **vtable".to_string()
                    } else {
                        format!("void **vtable_{k:x}")
                    }
                }
                (Some(p), ..) => format!("{p}{fname}"),
                (None, w, fl) if w == full && fl & CODE != 0 => format!("void (*{fname})()"),
                (None, w, fl) if w == full && fl & POINTER != 0 => format!("void *{fname}"),
                (None, 4, fl) if fl & FLOAT != 0 => format!("float {fname}"),
                (None, 8, fl) if fl & FLOAT != 0 => format!("double {fname}"),
                (None, w @ (1 | 2 | 4 | 8), _) => format!("int{}_t {fname}", w as u32 * 8),
                (None, w, _) => format!("unsigned char {fname}[{w}]"),
            };
            decls.push_str(&format!("    {line};\n"));
            at = k + if long { 16 } else { f.w as i64 };
        }
        if let Some((&j, &d)) = embedded.range(at..).next() {
            if j > at {
                decls.push_str(&format!("    unsigned char _{at:x}[{}];\n", j - at));
            }
            decls.push_str(&format!("    struct {} f_{j:x};\n", name_of_class[&d]));
            at = j + size[&d];
        }
        // An array's element, or a struct inside another, or an object
        // `operator new` made: its size.
        if let Some(&s) = size.get(c).or(object_size.get(c))
            && s > at
        {
            decls.push_str(&format!("    unsigned char _{at:x}[{}];\n", s - at));
        }
        decls.push_str("};\n\n");
    }
    let vtables: BTreeMap<u64, String> = facts
        .values()
        .flat_map(|x| &x.vt)
        .filter_map(|(_, c, _)| Some((super::unnamed_class_vtable(c)?, c.clone())))
        .collect();
    // Functions stored in fields whose calls all drop the result.
    let void_callbacks = if off("voidcb") {
        Vec::new()
    } else {
        // (field type -> (called through, a call reads the result)).
        let mut calls: HashMap<usize, (bool, bool)> = HashMap::default();
        let mut stored: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
        for &f in &fs {
            let x = &facts[&f];
            for (p, k, _) in &x.icalls {
                let Some(fp) = p.field(*k) else { continue };
                let c = t.path(f, &fp);
                calls.entry(t.find(c)).or_default().0 = true;
            }
            for (p, k) in &x.icall_reads {
                let Some(fp) = p.field(*k) else { continue };
                let c = t.path(f, &fp);
                calls.entry(t.find(c)).or_default().1 = true;
            }
            for (p, k, g) in &x.code {
                let Some(fp) = p.field(*k) else { continue };
                if past_table(&mut t, f, p, *k) {
                    continue;
                }
                let c = t.path(f, &fp);
                stored.entry(*g).or_default().push(t.find(c));
            }
        }
        stored
            .into_iter()
            .filter(|(_, cs)| {
                cs.iter().all(|c| calls.get(c).is_none_or(|x| !x.1))
                    && cs.iter().any(|c| calls.get(c).is_some_and(|x| x.0))
            })
            .map(|(g, _)| g)
            .collect()
    };
    // Functions stored in fields and the arguments the calls through
    // those fields pass: the fewest any such call passes (a call through
    // the same field of the same type passes the same in C; the fewest,
    // as a call's count is what it was seen to set up).
    let callback_args = if off("cbargs") {
        Vec::new()
    } else {
        // (field type -> the fewest arguments a call through it sets up).
        let mut set_up: HashMap<usize, u32> = HashMap::default();
        for &f in &fs {
            for (p, k, n) in &facts[&f].icall_args {
                let Some(fp) = p.field(*k) else { continue };
                let c = t.path(f, &fp);
                let e = set_up.entry(t.find(c)).or_insert(*n);
                *e = (*e).min(*n);
            }
        }
        // (Jumps on through a field: only where no call is.)
        let mut tails: HashMap<usize, u32> = HashMap::default();
        for &f in &fs {
            for (p, k, n) in &facts[&f].icall_tail {
                let Some(fp) = p.field(*k) else { continue };
                let c = t.path(f, &fp);
                let c = t.find(c);
                if !set_up.contains_key(&c) {
                    let e = tails.entry(c).or_insert(*n);
                    *e = (*e).min(*n);
                }
            }
        }
        set_up.extend(tails);
        // As many as reach its last argument that is a pointer the caller
        // has (`pPage->xCellSize(pPage, pCell)`: two), no more than any
        // call sets up: the registers a call was seen to set up alone
        // over-count (clang SQLite's `cellSizePtr` had been given four;
        // `KIRE_CALLBACK_ARGS_SET_UP` counts them).
        let by_set_up = crate::switches::on("KIRE_CALLBACK_ARGS_SET_UP");
        let mut fewest: HashMap<usize, u32> = HashMap::default();
        for &f in &fs {
            for (p, k, n) in &facts[&f].icall_reach {
                let Some(fp) = p.field(*k) else { continue };
                let c = t.path(f, &fp);
                let c = t.find(c);
                let Some(&cap) = set_up.get(&c) else { continue };
                let n = if by_set_up { cap } else { (*n).min(cap) };
                let e = fewest.entry(c).or_insert(0);
                *e = (*e).max(n);
            }
            for (p, k, args) in &facts[&f].icalls {
                let Some(fp) = p.field(*k) else { continue };
                let c = t.path(f, &fp);
                let c = t.find(c);
                let Some(&cap) = set_up.get(&c) else { continue };
                let n = if by_set_up { cap } else { args.iter().map(|(j, _)| j + 1).max().unwrap_or(0).min(cap) };
                let e = fewest.entry(c).or_insert(0);
                *e = (*e).max(n);
            }
        }
        let mut stored: BTreeMap<u64, u32> = BTreeMap::new();
        let mut mixed: HashSet<u64> = HashSet::default();
        for &f in &fs {
            for (p, k, g) in &facts[&f].code {
                let Some(fp) = p.field(*k) else { continue };
                if past_table(&mut t, f, p, *k) {
                    continue;
                }
                let c = t.path(f, &fp);
                if let Some(&n) = fewest.get(&t.find(c)) {
                    // (Stored in fields called with different counts: not
                    // said.)
                    match stored.insert(*g, n) {
                        Some(m) if m != n => {
                            mixed.insert(*g);
                        }
                        _ => {}
                    }
                }
            }
        }
        stored.into_iter().filter(|(g, n)| *n > 0 && !mixed.contains(g)).collect()
    };
    let stored_together = if off("together") || crate::switches::on("KIRE_STORED_TOGETHER_OFF") {
        Vec::new()
    } else {
        // (By the struct and the offset: what the field points to may be
        // joined with other fields' functions.)
        let mut by: BTreeMap<(usize, i64), BTreeSet<u64>> = BTreeMap::new();
        for &f in &fs {
            for (p, k, g) in &facts[&f].code {
                if p.field(*k).is_none() || past_table(&mut t, f, p, *k) {
                    continue;
                }
                let c = t.path(f, p);
                by.entry((t.find(c), *k)).or_default().insert(*g);
            }
        }
        // (A function that jumps on through a field at the same offset
        // passes its arguments on unseen, reading fewer: SQLite's
        // `memdbSleep`, `ORIGVFS(pVfs)->xSleep(ORIGVFS(pVfs), n)`. Marked
        // with the top bit.)
        let forwards = |g: u64, k: i64| {
            facts.get(&g).is_some_and(|x| x.icall_tail.iter().any(|(_, j, _)| *j == k))
        };
        by.into_iter()
            .filter(|(_, v)| v.len() >= 2)
            .map(|((_, k), v)| {
                v.into_iter().map(|g| if forwards(g, k) { g | 1 << 63 } else { g }).collect()
            })
            .collect()
    };
    // Resolve indirect call sites (`call [[obj + vptr_off] + slot*full]` and
    // `call [p + k]`) through recovered C++ vtables and struct function-pointer
    // fields. Capped per site to avoid fan-out explosion on ubiquitous base
    // interfaces (e.g. `IUnknown::Release`).
    const MAX_VCALL_TARGETS: usize = 16;
    let resolved_calls = {
        let mut children: HashMap<&str, Vec<&str>> = HashMap::default();
        for (derived, base) in &parents {
            children.entry(base.as_str()).or_default().push(derived.as_str());
        }
        let mut field_callees: HashMap<usize, BTreeSet<u64>> = HashMap::default();
        for &f in &fs {
            for (p, k, g) in &facts[&f].code {
                let Some(fp) = p.field(*k) else { continue };
                if past_table(&mut t, f, p, *k) {
                    continue;
                }
                let c = t.path(f, &fp);
                field_callees.entry(t.find(c)).or_default().insert(*g);
            }
        }
        let is_purecall = |a: u64| {
            name_of(a).is_some_and(|n| {
                n.contains("_purecall") || n.contains("__cxa_pure_virtual")
            })
        };
        let strip_type = |s: &str| -> String {
            let s = s.trim().trim_end_matches('*').trim();
            let s = s.strip_prefix("const ").unwrap_or(s).trim();
            let s = s
                .strip_prefix("struct ")
                .or_else(|| s.strip_prefix("class "))
                .unwrap_or(s)
                .trim();
            s.to_string()
        };
        let mut out_calls: BTreeSet<ResolvedCall> = BTreeSet::new();
        for &f in &fs {
            if facts[&f].icall_sites.is_empty() {
                continue;
            }
            for (p, k, site, tail) in &facts[&f].icall_sites {
                let mut resolved_vtable = false;
                // 1. C++ virtual call: `call [[obj + vptr_off] + slot * full]`.
                if !vtable_entries.is_empty()
                    && let Some(&vptr_off) = p.derefs.last()
                    && *k >= 0
                    && *k % full as i64 == 0
                {
                    let slot = (*k / full as i64) as usize;
                    let obj_path = Path {
                        base: p.base.clone(),
                        derefs: p.derefs[..p.derefs.len() - 1].to_vec(),
                    };
                    let obj_node = t.path(f, &obj_path);
                    let obj_c = t.find(obj_node);
                    let mut seeds: BTreeSet<String> = BTreeSet::new();
                    for cls in &t.vt[obj_c] {
                        seeds.insert(cls.clone());
                    }
                    if let Some(bs) = base_of.get(&obj_c) {
                        for cls in bs {
                            seeds.insert(cls.clone());
                        }
                    }
                    if seeds.is_empty()
                        && let Some(ty) = types.get(&obj_c)
                    {
                        let cls = strip_type(ty);
                        if vtable_entries.contains_key(&(cls.clone(), vptr_off))
                            || children.contains_key(cls.as_str())
                        {
                            seeds.insert(cls);
                        }
                    }
                    if !seeds.is_empty() {
                        let mut direct: BTreeMap<u64, String> = BTreeMap::new();
                        let mut all: BTreeMap<u64, String> = BTreeMap::new();
                        let mut seen_cls: HashSet<String> = HashSet::default();
                        let mut q: std::collections::VecDeque<(String, usize)> =
                            std::collections::VecDeque::new();
                        for cls in &seeds {
                            if let Some(entries) = vtable_entries.get(&(cls.clone(), vptr_off))
                                && let Some(&callee) = entries.get(slot)
                                && callee != 0
                            {
                                direct.entry(callee).or_insert_with(|| cls.clone());
                                all.entry(callee).or_insert_with(|| cls.clone());
                            }
                            if seen_cls.insert(cls.clone()) {
                                q.push_back((cls.clone(), 0));
                            }
                        }
                        while let Some((cls, d)) = q.pop_front() {
                            if d >= 16 {
                                continue;
                            }
                            if let Some(kids) = children.get(cls.as_str()) {
                                for &kid in kids {
                                    if seen_cls.insert(kid.to_string()) {
                                        if let Some(entries) =
                                            vtable_entries.get(&(kid.to_string(), vptr_off))
                                            && let Some(&callee) = entries.get(slot)
                                            && callee != 0
                                        {
                                            all.entry(callee).or_insert_with(|| kid.to_string());
                                        }
                                        q.push_back((kid.to_string(), d + 1));
                                    }
                                }
                            }
                        }
                        // Drop purecall stubs if any concrete override exists.
                        if all.keys().any(|&a| !is_purecall(a)) {
                            all.retain(|&a, _| !is_purecall(a));
                        }
                        if direct.keys().any(|&a| !is_purecall(a)) {
                            direct.retain(|&a, _| !is_purecall(a));
                        }
                        let chosen = if !all.is_empty() && all.len() <= MAX_VCALL_TARGETS {
                            Some(all)
                        } else if !direct.is_empty() && direct.len() <= MAX_VCALL_TARGETS {
                            Some(direct)
                        } else {
                            None
                        };
                        if let Some(targets) = chosen {
                            resolved_vtable = true;
                            for (callee, cls) in targets {
                                out_calls.insert(ResolvedCall {
                                    caller: f,
                                    site: *site,
                                    callee,
                                    tail: *tail,
                                    via_class: Some(cls),
                                    slot: Some(slot as u32),
                                });
                            }
                        }
                    }
                }
                // 2. Struct callback / C method-table field: `call [p + k]`.
                if !resolved_vtable
                    && let Some(fp) = p.field(*k)
                {
                    let fc = t.path(f, &fp);
                    let fc = t.find(fc);
                    if let Some(callees) = field_callees.get(&fc)
                        && !callees.is_empty()
                        && callees.len() <= MAX_VCALL_TARGETS
                    {
                        let pc = t.path(f, p);
                        let via_struct = name_of_class.get(&t.find(pc)).cloned().or_else(|| {
                            types.get(&t.find(pc)).map(|ty| strip_type(ty))
                        });
                        for &callee in callees {
                            out_calls.insert(ResolvedCall {
                                caller: f,
                                site: *site,
                                callee,
                                tail: *tail,
                                via_class: via_struct.clone(),
                                slot: None,
                            });
                        }
                    }
                }
            }
        }
        out_calls.into_iter().collect::<Vec<_>>()
    };
    let mut out = Recovered {
        void_callbacks,
        callback_args,
        stored_together,
        resolved_calls,
        decls,
        classes,
        vtables,
        bases: parents.clone(),
        anchors: names
            .iter()
            .map(|(_, n, a)| (n.clone(), a.clone()))
            .collect(),
        ..Default::default()
    };
    for (n, i) in nodes {
        let c = t.find(i);
        let Some(ty) = types.get(&c) else { continue };
        // Its own declared type stays.
        if declared.contains(&c) && known(n).is_some() {
            continue;
        }
        match n {
            Node::Param(f, k) => {
                out.params.insert((f, k), ty.clone());
            }
            Node::Ret(f) => {
                out.rets.insert(f, ty.clone());
            }
            Node::Local(f, i) => {
                if let Some(&(_, a)) = facts.get(&f).and_then(|x| x.local_at.iter().find(|(j, _)| *j == i)) {
                    out.locals.insert((f, a), ty.clone());
                }
            }
            _ => {}
        }
    }
    if crate::switches::on("KIRE_STRUCTS_DECLS") {
        eprintln!("{}", out.decls);
    }
    out
}

/// (Debugging) The declared types of the pointers of a type.
fn known_in(t: &mut Types, c: usize, known: &dyn Fn(Node) -> Option<String>) -> HashSet<String> {
    let c = t.find(c);
    let nodes: Vec<(Node, usize)> = t.nodes.iter().map(|(n, &i)| (*n, i)).collect();
    nodes
        .into_iter()
        .filter(|(_, i)| t.find(*i) == c)
        .filter_map(|(n, _)| known(n))
        .collect()
}

/// A name as a C identifier.
fn ident(s: &str) -> String {
    let mut o: String = s
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    while o.contains("__") {
        o = o.replace("__", "_");
    }
    let o = o.trim_matches('_').to_string();
    if o.is_empty() || o.starts_with(|c: char| c.is_ascii_digit()) {
        format!("s_{o}")
    } else {
        o
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(b: Base, d: &[i64]) -> Path {
        Path {
            base: b,
            derefs: d.to_vec(),
        }
    }

    fn facts(access: Vec<(Path, i64, u8, u8)>, same: Vec<(Path, Path)>) -> PtrFacts {
        PtrFacts {
            access,
            same,
            ..Default::default()
        }
    }

    #[test]
    fn callbacks_joined() {
        // walk(w, e): w->cb(w, e) through w->f_8;  setup: w.cb = cb1 on the
        // stack, walk(&w, x);  cb1(w, e): reads w->f_24, e->f_4;  cb2,
        // stored in the same slot elsewhere: reads w->f_20.
        let mut fs = HashMap::default();
        let w = |d: &[i64]| p(Base::Param(0), d);
        fs.insert(
            0x100,
            PtrFacts {
                access: vec![(w(&[]), 0, 8, POINTER), (w(&[]), 8, 8, POINTER)],
                icalls: vec![(w(&[]), 8, vec![(0, w(&[])), (1, p(Base::Param(1), &[]))])],
                ..Default::default()
            },
        );
        let local = p(Base::Local(STACK | 0x40), &[]);
        fs.insert(
            0x200,
            PtrFacts {
                access: vec![(local.clone(), 0, 8, WRITE | POINTER)],
                code: vec![(local.clone(), 8, 0x300)],
                weak: vec![(local.clone(), p(Base::CallArg(0x100, 0), &[]))],
                ..Default::default()
            },
        );
        fs.insert(
            0x300,
            facts(
                vec![(w(&[]), 0x24, 2, 0), (p(Base::Param(1), &[]), 4, 4, 0)],
                vec![],
            ),
        );
        fs.insert(
            0x400,
            PtrFacts {
                access: vec![(w(&[]), 0x20, 4, WRITE)],
                ..Default::default()
            },
        );
        fs.insert(
            0x500,
            PtrFacts {
                access: vec![(p(Base::Param(0), &[]), 0, 8, WRITE | POINTER)],
                code: vec![(p(Base::Param(0), &[]), 8, 0x400)],
                same: vec![(p(Base::Param(0), &[]), p(Base::CallArg(0x100, 0), &[]))],
                ..Default::default()
            },
        );
        let names = |a: u64| Some(format!("f{a:x}"));
        let r = recover(&fs, &names, &|_| None, &BTreeMap::new(), 8);
        let walker = r.params.get(&(0x100, 0)).cloned();
        assert!(walker.is_some(), "{}", r.decls);
        for f in [0x300, 0x400] {
            assert_eq!(r.params.get(&(f, 0)), walker.as_ref(), "{}", r.decls);
        }
    }

    /// Functions stored in one field (`d->draw = f`) whose calls through
    /// it all drop the result (`d->draw(d);`): they return nothing, as
    /// far as these say; one call that reads it keeps their results.
    #[test]
    fn void_callbacks_from_calls_through_a_field() {
        let w = |d: &[i64]| p(Base::Param(0), d);
        let run = |read: bool| {
            let mut fs = HashMap::default();
            // The caller: d->draw(d) through d->f_10.
            fs.insert(
                0x100,
                PtrFacts {
                    access: vec![(w(&[]), 0, 8, POINTER), (w(&[]), 0x10, 8, POINTER)],
                    icalls: vec![(w(&[]), 0x10, vec![(0, w(&[]))])],
                    icall_reads: if read { vec![(w(&[]), 0x10)] } else { vec![] },
                    same: vec![(w(&[]), p(Base::CallArg(0x200, 0), &[]))],
                    ..Default::default()
                },
            );
            // The setup: d->draw = 0x300 (d the same type: passed to the
            // caller).
            fs.insert(
                0x200,
                PtrFacts {
                    access: vec![(w(&[]), 0, 8, WRITE | POINTER)],
                    code: vec![(w(&[]), 0x10, 0x300)],
                    same: vec![(w(&[]), p(Base::CallArg(0x100, 0), &[]))],
                    ..Default::default()
                },
            );
            fs.insert(
                0x300,
                PtrFacts {
                    access: vec![(w(&[]), 0x18, 4, 0)],
                    ..Default::default()
                },
            );
            let names = |a: u64| Some(format!("f{a:x}"));
            recover(&fs, &names, &|_| None, &BTreeMap::new(), 8).void_callbacks
        };
        assert_eq!(run(false), vec![0x300]);
        assert!(run(true).is_empty());
    }

    #[test]
    fn method_tables_in_globals() {
        // Change 687: a table stored in a global (`vfsList = &memdb_vfs`)
        // and called through what the global holds (`vfsList->xRandomness
        // (vfsList, 44, &prng)`: a global's address counts), a forwarder
        // jumping on through the same slot (its own count apart), and a
        // second table's function in the slot (stored together).
        let g = |d: &[i64]| p(Base::Global(0x9000), d);
        let mut fs = HashMap::default();
        fs.insert(
            0x100,
            PtrFacts {
                access: vec![(g(&[]), 0x68, 8, POINTER)],
                icalls: vec![(g(&[]), 0x68, vec![(0, g(&[]))])],
                icall_args: vec![(g(&[]), 0x68, 3)],
                icall_reach: vec![(g(&[]), 0x68, 3)],
                ..Default::default()
            },
        );
        fs.insert(
            0x200,
            PtrFacts {
                code: vec![(g(&[]), 0x68, 0x300), (g(&[]), 0x68, 0x400)],
                ..Default::default()
            },
        );
        // The forwarder 0x300: `jmp [rdi->f_20 + 0x68]`, one set up.
        let w = |d: &[i64]| p(Base::Param(0), d);
        fs.insert(
            0x300,
            PtrFacts {
                icalls: vec![(w(&[0x20]), 0x68, vec![])],
                icall_tail: vec![(w(&[0x20]), 0x68, 1)],
                icall_reach: vec![(w(&[0x20]), 0x68, 0)],
                ..Default::default()
            },
        );
        let names = |a: u64| Some(format!("f{a:x}"));
        let r = recover(&fs, &names, &|_| None, &BTreeMap::new(), 8);
        // Three, by the call's reach: the forwarder's one doesn't cap it.
        assert_eq!(r.callback_args, vec![(0x300, 3), (0x400, 3)]);
        assert_eq!(r.stored_together, vec![vec![0x300 | 1 << 63, 0x400]]);
        // Before change 687: only as far as the pointer paths reach, and
        // no more than the forwarder sets up.
        let mut old = fs.clone();
        for x in old.values_mut() {
            x.icall_reach.clear();
            x.icall_args.append(&mut x.icall_tail);
        }
        let r = recover(&old, &names, &|_| None, &BTreeMap::new(), 8);
        assert_eq!(r.callback_args, vec![(0x300, 1), (0x400, 1)]);
    }

    #[test]
    fn callback_args_from_calls_through_a_field() {
        let w = |d: &[i64]| p(Base::Param(0), d);
        let run = |set_up: u32| {
            let mut fs = HashMap::default();
            // The caller: d->draw(d, q) through d->f_10, q a pointer it has.
            fs.insert(
                0x100,
                PtrFacts {
                    access: vec![(w(&[]), 0, 8, POINTER), (w(&[]), 0x10, 8, POINTER)],
                    icalls: vec![(w(&[]), 0x10, vec![(0, w(&[])), (1, p(Base::Param(1), &[]))])],
                    icall_args: vec![(w(&[]), 0x10, set_up)],
                    same: vec![(w(&[]), p(Base::CallArg(0x200, 0), &[]))],
                    ..Default::default()
                },
            );
            // The setup: d->draw = 0x300.
            fs.insert(
                0x200,
                PtrFacts {
                    access: vec![(w(&[]), 0, 8, WRITE | POINTER)],
                    code: vec![(w(&[]), 0x10, 0x300)],
                    same: vec![(w(&[]), p(Base::CallArg(0x100, 0), &[]))],
                    ..Default::default()
                },
            );
            let names = |a: u64| Some(format!("f{a:x}"));
            recover(&fs, &names, &|_| None, &BTreeMap::new(), 8).callback_args
        };
        // Up to the last pointer argument, not the four registers set up.
        assert_eq!(run(4), vec![(0x300, 2)]);
        // No more than a call sets up.
        assert_eq!(run(1), vec![(0x300, 1)]);
    }

    #[test]
    fn callbacks_joined_with_a_union_of_pointers_left_apart() {
        // Two callbacks of one slot reading the walker's field at 0x28 as
        // pointers to things that don't agree (an `int` there, a pointer
        // in the other): one walker, its field at 0x28 a union of
        // pointers (`void *`), what it points to not joined.
        let mut fs = HashMap::default();
        let w = |d: &[i64]| p(Base::Param(0), d);
        fs.insert(
            0x100,
            PtrFacts {
                access: vec![(w(&[]), 8, 8, POINTER)],
                icalls: vec![(w(&[]), 8, vec![(0, w(&[]))])],
                ..Default::default()
            },
        );
        fs.insert(
            0x200,
            PtrFacts {
                access: vec![(w(&[]), 0, 8, WRITE | POINTER)],
                code: vec![(w(&[]), 8, 0x300), (w(&[]), 8, 0x400)],
                same: vec![(w(&[]), p(Base::CallArg(0x100, 0), &[]))],
                ..Default::default()
            },
        );
        fs.insert(
            0x300,
            facts(
                vec![
                    (w(&[]), 0x28, 8, POINTER),
                    (w(&[0x28]), 0, 4, 0),
                    (w(&[0x28]), 4, 4, 0),
                ],
                vec![],
            ),
        );
        fs.insert(
            0x400,
            facts(
                vec![
                    (w(&[]), 0x28, 8, POINTER),
                    (w(&[0x28]), 0, 8, POINTER),
                    (w(&[0x28]), 0x10, 8, POINTER),
                ],
                vec![],
            ),
        );
        let names = |a: u64| Some(format!("f{a:x}"));
        let r = recover(&fs, &names, &|_| None, &BTreeMap::new(), 8);
        assert_eq!(
            r.params.get(&(0x300, 0)),
            r.params.get(&(0x400, 0)),
            "{}",
            r.decls
        );
        assert!(r.decls.contains("void *f_28;"), "{}", r.decls);
    }

    #[test]
    fn joined_across_calls() {
        // f(a1): a1->f_8 = 1; g(a1);   g(a1): x = a1->f_10; a1 = a1->f_0
        let mut fs = HashMap::default();
        fs.insert(
            0x100,
            facts(
                vec![(p(Base::Param(0), &[]), 8, 4, WRITE)],
                vec![(p(Base::Param(0), &[]), p(Base::CallArg(0x200, 0), &[]))],
            ),
        );
        fs.insert(
            0x200,
            facts(
                vec![
                    (p(Base::Param(0), &[]), 0x10, 4, 0),
                    (p(Base::Param(0), &[]), 0, 8, POINTER),
                ],
                vec![(p(Base::Param(0), &[]), p(Base::Param(0), &[0]))],
            ),
        );
        let names = |a: u64| {
            Some(if a == 0x100 {
                "f".to_string()
            } else {
                "g".to_string()
            })
        };
        let r = recover(&fs, &names, &|_| None, &BTreeMap::new(), 8);
        assert_eq!(
            r.params.get(&(0x100, 0)),
            Some(&"struct f_a1 *".to_string())
        );
        assert_eq!(
            r.params.get(&(0x200, 0)),
            Some(&"struct f_a1 *".to_string())
        );
        assert!(r.decls.contains("struct f_a1 *f_0;"), "{}", r.decls);
        assert!(r.decls.contains("int32_t f_8;"), "{}", r.decls);
        assert!(r.decls.contains("int32_t f_10;"), "{}", r.decls);
        assert_eq!(Recovered::from_json(&r.to_json()), Some(r.clone()));
        // Named by people: the name stays.
        let names: HashMap<String, String> =
            HashMap::from_iter([("p100.0".to_string(), "Node".to_string())]);
        let r = r.renamed(&names);
        assert_eq!(
            r.params.get(&(0x200, 0)),
            Some(&"struct Node *".to_string())
        );
        assert!(r.decls.contains("struct Node *f_0;"), "{}", r.decls);
    }

    #[test]
    fn a_list_of_several_kinds_joins_them_not() {
        // Two constructors, of objects that start alike and differ after,
        // each storing its object in one list's head (`g->all = o`, Lua's
        // `g->allgc`): the field holds both kinds; the kinds stay two.
        let mut fs = HashMap::default();
        for (f, at, w) in [(0x100u64, 0x10i64, 8u8), (0x200, 0x10, 4)] {
            fs.insert(
                f,
                PtrFacts {
                    access: vec![
                        (p(Base::Ret, &[]), 0, 8, WRITE | POINTER),
                        (p(Base::Ret, &[]), 8, 1, WRITE),
                        (p(Base::Ret, &[]), at, w, WRITE),
                        (p(Base::Ret, &[]), 0x18, w, WRITE),
                        (p(Base::Global(0x5000), &[]), 0x58, 8, WRITE | POINTER),
                    ],
                    weak: vec![(p(Base::Global(0x5000), &[0x58]), p(Base::Ret, &[]))],
                    ..Default::default()
                },
            );
        }
        let names = |a: u64| Some(format!("new_{a:x}"));
        let r = recover(&fs, &names, &|_| None, &BTreeMap::new(), 8);
        assert_ne!(r.rets.get(&0x100), r.rets.get(&0x200), "{}", r.decls);
        // One kind only: joined (a list of nodes of one type).
        fs.remove(&0x200);
        let r = recover(&fs, &names, &|_| None, &BTreeMap::new(), 8);
        assert!(r.decls.contains("struct new_100_ret *f_58;"), "{}", r.decls);
    }

    #[test]
    fn generic_functions_join_nothing() {
        // Two callers pass different structs to free_it, which only passes
        // its parameter on; both get theirs from xmalloc, which reads no
        // fields of what it returns.
        let mut fs = HashMap::default();
        for (f, k) in [(0x100u64, 8i64), (0x200, 0x20)] {
            fs.insert(
                f,
                facts(
                    vec![
                        (p(Base::Local(1), &[]), k, 4, 0),
                        (p(Base::Local(1), &[]), k + 4, 4, 0),
                    ],
                    vec![
                        (p(Base::Local(1), &[]), p(Base::CallRet(0x400), &[])),
                        (p(Base::Local(1), &[]), p(Base::CallArg(0x300, 0), &[])),
                    ],
                ),
            );
        }
        fs.insert(0x300, facts(vec![], vec![]));
        fs.insert(
            0x400,
            facts(vec![], vec![(p(Base::Local(1), &[]), p(Base::Ret, &[]))]),
        );
        let names = |a: u64| Some(format!("f{a:x}"));
        let r = recover(&fs, &names, &|_| None, &BTreeMap::new(), 8);
        assert_eq!(r.anchors.len(), 2, "{}", r.decls);
        assert!(r.params.is_empty());
        assert!(r.rets.is_empty());
    }

    #[test]
    fn a_header_read_joins_nothing() {
        // free_it reads the size its allocator keeps before the block
        // (`p[-1]`, as Office's `operator delete` does): that doesn't make
        // what two callers free one struct.
        let mut fs = HashMap::default();
        for (f, k) in [(0x100u64, 8i64), (0x200, 0x20)] {
            fs.insert(
                f,
                facts(
                    vec![
                        (p(Base::Local(1), &[]), k, 4, 0),
                        (p(Base::Local(1), &[]), k + 4, 4, 0),
                    ],
                    vec![(p(Base::Local(1), &[]), p(Base::CallArg(0x300, 0), &[]))],
                ),
            );
        }
        fs.insert(
            0x300,
            facts(vec![(p(Base::Param(0), &[]), -4, 4, 0)], vec![]),
        );
        let names = |a: u64| Some(format!("f{a:x}"));
        let r = recover(&fs, &names, &|_| None, &BTreeMap::new(), 8);
        assert_eq!(r.anchors.len(), 2, "{}", r.decls);
        assert!(r.params.is_empty(), "{}", r.decls);
    }

    #[test]
    fn declared_types_win() {
        // f(DateTime *a1) passes it to g, which reads two fields.
        let mut fs = HashMap::default();
        fs.insert(
            0x100,
            facts(
                vec![],
                vec![(p(Base::Param(0), &[]), p(Base::CallArg(0x200, 0), &[]))],
            ),
        );
        fs.insert(
            0x200,
            facts(
                vec![
                    (p(Base::Param(0), &[]), 0, 8, 0),
                    (p(Base::Param(0), &[]), 8, 4, 0),
                ],
                vec![],
            ),
        );
        // (f's parameter is used: it goes to g's, which is.)
        let known = |n: Node| (n == Node::Param(0x100, 0)).then(|| "DateTime *".to_string());
        let r = recover(&fs, &|_| None, &known, &BTreeMap::new(), 8);
        assert_eq!(r.anchors.len(), 0, "{}", r.decls);
        assert_eq!(r.params.get(&(0x200, 0)), Some(&"DateTime *".to_string()));
        assert_eq!(r.params.get(&(0x100, 0)), None);
    }

    #[test]
    fn arrays_inner_structs_and_classes() {
        let mut fs = HashMap::default();
        // sum(a1): for (p = a1; ...; p += 16) s += p->x (0) + p->y (8),
        // and p[-1].y.
        fs.insert(
            0x100,
            PtrFacts {
                access: vec![
                    (p(Base::Param(0), &[]), -8, 4, 0),
                    (p(Base::Param(0), &[]), 0, 4, 0),
                    (p(Base::Param(0), &[]), 8, 4, 0),
                ],
                steps: vec![(p(Base::Param(0), &[]), 16)],
                ..Default::default()
            },
        );
        // outer(a1): a1->f_0, a1->f_28; inner(&a1->f_10) reads 0 and 8.
        fs.insert(
            0x200,
            PtrFacts {
                access: vec![
                    (p(Base::Param(0), &[]), 0, 8, 0),
                    (p(Base::Param(0), &[]), 0x28, 4, 0),
                ],
                inner: vec![(
                    p(Base::Param(0), &[]),
                    0x10,
                    p(Base::CallArg(0x300, 0), &[]),
                )],
                ..Default::default()
            },
        );
        fs.insert(
            0x300,
            facts(
                vec![
                    (p(Base::Param(0), &[]), 0, 8, 0),
                    (p(Base::Param(0), &[]), 8, 8, 0),
                ],
                vec![],
            ),
        );
        // A constructor: zoo::Dog's vtable, a field.
        fs.insert(
            0x400,
            PtrFacts {
                access: vec![
                    (p(Base::Param(0), &[]), 0, 8, WRITE | VTABLE),
                    (p(Base::Param(0), &[]), 8, 4, WRITE),
                ],
                vt: vec![(p(Base::Param(0), &[]), "zoo::Dog".into(), 3)],
                ..Default::default()
            },
        );
        let names = |a: u64| Some(format!("f{a:x}"));
        let r = recover(&fs, &names, &|_| None, &BTreeMap::new(), 8);
        // One element, 16 bytes.
        assert!(
            r.decls.contains("struct f100_a1 {\n    int32_t f_0;\n    unsigned char _4[4];\n    int32_t f_8;\n    unsigned char _c[4];\n};"),
            "{}",
            r.decls
        );
        // The inner struct, inside, declared first.
        let inner = r.decls.find("struct f300_a1 {").expect("inner");
        let outer = r.decls.find("struct f200_a1 {").expect("outer");
        assert!(inner < outer, "{}", r.decls);
        assert!(
            r.decls
                .contains("    struct f300_a1 f_10;\n    unsigned char _20[8];\n    int32_t f_28;"),
            "{}",
            r.decls
        );
        // The class.
        assert!(
            r.decls
                .contains("// class zoo::Dog\nstruct Dog {\n    void **vtable;\n    int32_t f_8;"),
            "{}",
            r.decls
        );
        assert_eq!(r.classes.get("Dog"), Some(&"zoo::Dog".to_string()));
        assert_eq!(r.params.get(&(0x400, 0)), Some(&"struct Dog *".to_string()));
    }

    #[test]
    fn resolves_vtable_and_callback_calls() {
        let mut fs: HashMap<u64, PtrFacts> = HashMap::default();
        // 0x100: Animal::Animal (base ctor)
        fs.insert(
            0x100,
            PtrFacts {
                access: vec![(p(Base::Param(0), &[]), 0, 8, WRITE | VTABLE)],
                vt: vec![(p(Base::Param(0), &[]), "Animal".into(), 2)],
                ..Default::default()
            },
        );
        // 0x200: Dog::Dog (derived ctor)
        fs.insert(
            0x200,
            PtrFacts {
                access: vec![(p(Base::Param(0), &[]), 0, 8, WRITE | VTABLE)],
                vt: vec![
                    (p(Base::Param(0), &[]), "Animal".into(), 2),
                    (p(Base::Param(0), &[]), "Dog".into(), 2),
                ],
                ..Default::default()
            },
        );
        // 0x300: feed(Animal *a) { a->vtable[1](a); }
        fs.insert(
            0x300,
            PtrFacts {
                access: vec![
                    (p(Base::Param(0), &[]), 0, 8, READ | POINTER),
                    (p(Base::Param(0), &[0]), 8, 8, POINTER),
                ],
                icalls: vec![(p(Base::Param(0), &[0]), 8, vec![(0, p(Base::Param(0), &[]))])],
                icall_sites: vec![(p(Base::Param(0), &[0]), 8, 0x310, false)],
                ..Default::default()
            },
        );
        // 0x400: caller passing Dog to feed
        fs.insert(
            0x400,
            PtrFacts {
                access: vec![(p(Base::Param(0), &[]), 0, 8, READ)],
                vt: vec![(p(Base::Param(0), &[]), "Dog".into(), 2)],
                same: vec![(p(Base::Param(0), &[]), p(Base::CallArg(0x300, 0), &[]))],
                ..Default::default()
            },
        );
        // 0x500: sets callback w->cb = 0x600 and calls w->cb(w)
        fs.insert(
            0x500,
            PtrFacts {
                access: vec![(p(Base::Param(0), &[]), 0x10, 8, WRITE | POINTER)],
                code: vec![(p(Base::Param(0), &[]), 0x10, 0x600)],
                icalls: vec![(p(Base::Param(0), &[]), 0x10, vec![(0, p(Base::Param(0), &[]))])],
                icall_sites: vec![(p(Base::Param(0), &[]), 0x10, 0x520, false)],
                ..Default::default()
            },
        );
        let mut bases = BTreeMap::new();
        bases.insert("Dog".to_string(), "Animal".to_string());
        bases.insert("Cat".to_string(), "Animal".to_string());
        let mut vtable_entries: HashMap<(String, i64), Vec<u64>> = HashMap::default();
        vtable_entries.insert(("Animal".into(), 0), vec![0x900, 0x999]); // 0x999 = _purecall
        vtable_entries.insert(("Dog".into(), 0), vec![0x900, 0x910]);
        vtable_entries.insert(("Cat".into(), 0), vec![0x900, 0x920]);
        let names = |a: u64| match a {
            0x999 => Some("_purecall".to_string()),
            _ => Some(format!("f{a:x}")),
        };
        let r = recover_with(
            &fs,
            &names,
            &|n| match n {
                Node::Param(0x300, 0) => Some("class Animal *".to_string()),
                _ => None,
            },
            &bases,
            8,
            &|_| None,
            &vtable_entries,
        );
        // 0x300 (feed) resolves virtual slot 1 to Dog::speak (0x910) and Cat::speak (0x920),
        // skipping _purecall (0x999).
        assert!(
            r.resolved_calls.iter().any(|c| c.caller == 0x300
                && c.site == 0x310
                && c.callee == 0x910
                && c.slot == Some(1)),
            "expected Dog::speak vcall, got {:?}",
            r.resolved_calls
        );
        assert!(
            !r.resolved_calls.iter().any(|c| c.callee == 0x999),
            "should skip _purecall when concrete overrides exist: {:?}",
            r.resolved_calls
        );
        // 0x500 resolves callback field call to 0x600.
        assert!(
            r.resolved_calls.iter().any(|c| c.caller == 0x500
                && c.site == 0x520
                && c.callee == 0x600
                && c.slot.is_none()),
            "expected callback field call, got {:?}",
            r.resolved_calls
        );
    }
}
