//! The whole-program analysis: a summary of every function of a binary
//! (what it takes, changes and returns, whether it returns at all, its
//! parameters' types), each worked out from those of the functions it
//! calls.
//!
//! - **Rounds, in parallel:** the call graph's strongly connected
//!   components are put in levels (a function's callees in lower ones), and
//!   each round goes up the levels; the components of a level are worked out
//!   at the same time, on all cores. In a loop of calls, the previous
//!   round's answer is used. Rounds run until the summaries settle (functions
//!   found not to return change what their callers' code is; results nobody
//!   reads are dropped), then once more for the types.
//! - **Then a worklist:** what callers pass (typed pointers, strings) says
//!   what the callees' parameters are, which changes what those pass on,
//!   and so on. Only the functions something changed for are worked out
//!   again: a function whose summary changes puts its callers on the list,
//!   one whose arguments say something new puts its callees on it.
//! - **Again after a change** (`reanalyze`): the same worklist, started
//!   from the functions a change concerns (a prototype or variable given,
//!   declarations changed), on the stored results. Each function's facts
//!   (what it calls, which results it reads, what it passes) are stored with
//!   its summary for that.

use crate::hmap::{HashMap, HashSet};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, RwLock};

use serde_json::{Value, json};

use super::passes::Summary;
use super::proto::CType;
use super::{ArgHint, Ctx, arm64, ir, x86};
use crate::model::{Arch, Obj};

/// What a caller calls a value it passes (`Facts::arg_names`).
#[derive(Clone, Debug, PartialEq)]
pub enum ArgName {
    /// A name its code gives it (`fp` from `fp = fopen(...)`).
    Name(String),
    /// Its own parameter, not named in its own code: named as its callers
    /// name it, if they do (a chain of functions passing it on).
    Param(u8),
    /// Something it gives no name (a constant, a register, a struct
    /// pointer named for its type only): a caller passing it at some call
    /// names nothing there.
    Other,
}

/// What a function's code says about the functions it calls.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Facts {
    /// The addresses it calls directly.
    pub calls: Vec<u64>,
    /// For each callee with a result: whether some call reads it.
    pub reads: Vec<(u64, bool)>,
    /// For each callee whose result some call reads: the most bytes of it
    /// read (4: only its low 32 bits, an `int`).
    pub read_bytes: Vec<(u64, u8)>,
    /// What it does with callees' results that says they are pointers
    /// (see `result_hints`): (callee, type).
    pub ret_hints: Vec<(u64, CType)>,
    /// Callees whose result only becomes its own (a tail call, a result
    /// returned as it came): read when its own result is.
    pub passes_on: Vec<u64>,
    /// What it passes them: (callee, argument, hint).
    pub hints: Vec<(u64, usize, ArgHint)>,
    /// Its own result was dropped: no caller reads it.
    pub voided: bool,
    /// The functions it reads a second result of (a pair).
    pub pairs: Vec<u64>,
    /// Functions taken to return nothing whose result it reads.
    pub needs: Vec<u64>,
    /// It was worked out as one whose result its callers read (`needs`):
    /// once it has that result, its callers no longer say so, and worked
    /// out again it lost it (see `needs_of`).
    pub given: bool,
    /// What it reads and writes through its pointers, and where they go.
    pub ptrs: super::structs::PtrFacts,
    /// Function pointers it keeps at fixed addresses: (slot, function).
    pub stores: Vec<(u64, u64)>,
    /// The fixed addresses it calls (or jumps) through.
    pub slot_calls: Vec<u64>,
    /// Globals it passes to library functions as pointers to a struct:
    /// (global, the struct).
    pub globals: Vec<(u64, String)>,
    /// For each direct call: the callee and the argument registers set
    /// before it.
    pub sets: Vec<(u64, u8)>,
    /// ... counted for saying it takes more (see `passed_on`).
    pub sets_more: Vec<(u64, u8)>,
    /// ... only those nothing reads on the way (see `passed_on`).
    pub sets_fresh: Vec<(u64, u8)>,
    /// The functions it passes a sign-extended number in the third and
    /// fourth argument registers (`x, x >> 31`; see
    /// `passes::sign_extended_pairs`).
    pub ext_pairs: Vec<u64>,
    /// What it calls the values it passes functions of the binary: (callee,
    /// argument, name). Change 932 (see `caller_names`).
    pub arg_names: Vec<(u64, u8, ArgName)>,
    /// It jumps on through a pointer with what came in (see `passed_on`).
    pub open: bool,
    /// It calls through a pointer, not last (see `passed_on`: fewer).
    pub open_call: bool,
    /// Its callers' code says it never returns (see `ended_by_callers`).
    pub ended: bool,
}

/// The analysis of a binary: by function address.
#[derive(Clone, Debug, Default)]
pub struct Analysis {
    pub summaries: HashMap<u64, Summary>,
    pub facts: HashMap<u64, Facts>,
    /// Structs from how the whole program uses its pointers (not yet in
    /// the summaries: see `apply_structs`).
    pub structs: super::structs::Recovered,
    /// Pointers at fixed addresses that stand for a function (see
    /// `stand_ins`): by slot.
    pub stand_ins: HashMap<u64, u64>,
    /// A function laid out in pieces (basic-block reordered, `.cold`
    /// parts): by function, its code outside its own range. Only from a
    /// whole run (not an update).
    pub outside: HashMap<u64, Outside>,
    /// The strings the functions build with stores, found from the
    /// functions as the analysis lifted them, and the functions looked at
    /// (`built_from_lifted`); taken by the strings list. Since change 446.
    pub built: Option<(HashSet<u64>, Vec<super::BuiltString>)>,
    /// The columns of tables of records in the data (`table_columns`).
    pub tables: Vec<Vec<u64>>,
}

/// A function's code outside its own range (see `Analysis::outside`).
#[derive(Clone, Debug, Default)]
pub struct Outside {
    /// The functions found that start in it: pieces of this one.
    pub pieces: Vec<u64>,
    /// Its calls from there (the call instructions' addresses).
    pub call_sites: Vec<u64>,
}

/// What a function does with pointers at fixed addresses: the function
/// pointers it stores there, and the ones it calls through.
pub type SlotFacts = HashMap<u64, (Vec<(u64, u64)>, Vec<u64>)>;

/// Pointers at fixed addresses that stand for one function of the binary:
/// all that is stored there (by code, or in the binary's data) is
/// functions, and of those only one doesn't just call on through the
/// pointer itself (SDL's `SDL_Foo_DEFAULT`, which fills the table in and
/// calls through it again: then the pointer stands for `SDL_Foo_REAL`).
/// Calls through such a pointer take and return what that function does.
pub fn stand_ins(ctx: &Ctx, ptr: usize, facts: &SlotFacts) -> HashMap<u64, u64> {
    let mut called: BTreeSet<u64> = BTreeSet::new();
    let mut given: HashMap<u64, BTreeSet<u64>> = HashMap::default();
    for (stores, calls) in facts.values() {
        called.extend(calls.iter().copied());
        for &(slot, t) in stores {
            given.entry(slot).or_default().insert(t);
        }
    }
    let mut out = HashMap::default();
    for slot in called {
        let mut ts = given.remove(&slot).unwrap_or_default();
        // What the binary's data holds there to begin with.
        if let Some(b) = (ctx.read)(slot, ptr) {
            let t = super::read_ptr_endian(&b, ptr as u64, ctx.is_big_endian());
            if t != 0 {
                ts.insert(t);
            }
        }
        if crate::switches::on("KIRE_SLOTS_DEBUG") {
            eprintln!(
                "slot {slot:x}: {:x?} {:?}",
                ts,
                ts.iter()
                    .map(|t| facts.get(t).map(|f| f.1.contains(&slot)))
                    .collect::<Vec<_>>()
            );
        }
        // (A jump thunk stored there stands for where it jumps: SDL's
        // `SDL_strcmp_REAL` is `jmp strcmp`, and thunks aren't analysed.)
        if ctx.x86 {
            ts = ts
                .into_iter()
                .map(|t| {
                    if facts.contains_key(&t) {
                        return t;
                    }
                    match super::x86::follow_thunks(ctx, t, ptr as u32 * 8) {
                        ir::Callee::Addr(u) if facts.contains_key(&u) => u,
                        _ => t,
                    }
                })
                .collect();
        }
        // Only functions (of those analysed).
        if ts.is_empty() || ts.iter().any(|t| !facts.contains_key(t)) {
            continue;
        }
        let real: Vec<u64> = ts
            .into_iter()
            .filter(|t| !facts[t].1.contains(&slot))
            .collect();
        if let [one] = real[..] {
            out.insert(slot, one);
        }
    }
    out
}

/// Functions others may call from outside (`keep`: exported, the entry,
/// in a vtable), with what those that are jump thunks jump to: a stub's
/// target, and for one that jumps through a pointer standing for a
/// function (SDL's exported `SDL_RaiseWindow` is `jmp [jump_table.
/// SDL_RaiseWindow]`), the function in it to begin with (`_DEFAULT`) and
/// the one it stands for (`_REAL`): callers outside may read their results.
fn kept_through(
    ctx: &Ctx,
    obj: &Obj,
    keep: &HashSet<u64>,
    stand: &HashMap<u64, u64>,
) -> (HashSet<u64>, HashSet<u64>) {
    let mut out = keep.clone();
    if !matches!(obj.arch, Arch::X86 | Arch::X86_64) || crate::switches::on("KIRE_KEEP_THROUGH_OFF") {
        return (out, HashSet::default());
    }
    let bits = if obj.bits64 { 64 } else { 32 };
    for &k in keep {
        if let ir::Callee::Addr(u) = x86::follow_thunks(ctx, k, bits)
            && u != k
        {
            out.insert(u);
        }
        // `jmp [slot]` (MSVC's `rex.W jmp`, 7 bytes, too).
        let jump = (ctx.code_from)(k, 7).and_then(|code| match code[..] {
            [0xff, 0x25, a, b, c, d, ..] => Some((6, [a, b, c, d])),
            [0x48, 0xff, 0x25, a, b, c, d] => Some((7, [a, b, c, d])),
            _ => None,
        });
        if let Some((n, v)) = jump {
            let v = u32::from_le_bytes(v);
            let slot = if bits == 64 {
                (k as i64 + n + v as i32 as i64) as u64
            } else {
                v as u64
            };
            if let Some(&t) = stand.get(&slot) {
                out.insert(t);
            }
        }
    }
    let added = out.difference(keep).copied().collect();
    (out, added)
}

/// `SlotFacts` from stored facts.
pub fn slot_facts(facts: &HashMap<u64, Facts>) -> SlotFacts {
    facts
        .iter()
        .map(|(a, f)| (*a, (f.stores.clone(), f.slot_calls.clone())))
        .collect()
}

impl Facts {
    pub fn to_json(&self) -> Value {
        let mut v = json!({
            "calls": self.calls,
            "reads": self.reads.iter().map(|(c, r)| json!([c, r])).collect::<Vec<_>>(),
        });
        if !self.read_bytes.is_empty() {
            v["read_bytes"] = self.read_bytes.iter().map(|(c, w)| json!([c, w])).collect();
        }
        if !self.ret_hints.is_empty() {
            v["ret_hints"] = self
                .ret_hints
                .iter()
                .map(|(c, t)| json!([c, t.to_json()]))
                .collect();
        }
        if !self.hints.is_empty() {
            v["hints"] = self
                .hints
                .iter()
                .map(|(c, k, h)| match h {
                    ArgHint::String(w) => json!([c, k, if *w { "w" } else { "s" }]),
                    ArgHint::Type(t) => json!([c, k, t.to_json()]),
                    ArgHint::Callback(t) => json!([c, k, { "cb": t.to_json() }]),
                    ArgHint::Pointer => json!([c, k, "p"]),
                    ArgHint::Global(g) => json!([c, k, { "g": g }]),
                    ArgHint::Scalar => json!([c, k, "n"]),
                })
                .collect();
        }
        if self.voided {
            v["voided"] = json!(true);
        }
        if !self.pairs.is_empty() {
            v["pairs"] = json!(self.pairs);
        }
        if !self.needs.is_empty() {
            v["needs"] = json!(self.needs);
        }
        if self.given {
            v["given"] = json!(true);
        }
        if !self.ptrs.is_empty() {
            v["ptrs"] = self.ptrs.to_json();
        }
        if !self.stores.is_empty() {
            v["stores"] = self.stores.iter().map(|(a, b)| json!([a, b])).collect();
        }
        if !self.slot_calls.is_empty() {
            v["slot_calls"] = json!(self.slot_calls);
        }
        if !self.sets.is_empty() {
            v["sets"] = self.sets.iter().map(|(c, n)| json!([c, n])).collect();
        }
        if !self.sets_more.is_empty() {
            v["setsm"] = self.sets_more.iter().map(|(c, n)| json!([c, n])).collect();
        }
        if !self.sets_fresh.is_empty() {
            v["setsf"] = self.sets_fresh.iter().map(|(c, n)| json!([c, n])).collect();
        }
        if !self.ext_pairs.is_empty() {
            v["extp"] = json!(self.ext_pairs);
        }
        if !self.arg_names.is_empty() {
            v["anames"] = self
                .arg_names
                .iter()
                .map(|(c, k, n)| match n {
                    ArgName::Name(n) => json!([c, k, n]),
                    ArgName::Param(i) => json!([c, k, i]),
                    ArgName::Other => json!([c, k, null]),
                })
                .collect();
        }
        if self.open {
            v["open"] = json!(true);
        }
        if self.open_call {
            v["open_call"] = json!(true);
        }
        if self.ended {
            v["ended"] = json!(true);
        }
        if !self.globals.is_empty() {
            v["gt"] = self.globals.iter().map(|(g, t)| json!([g, t])).collect();
        }
        v
    }

    pub fn from_json(v: &Value) -> Option<Facts> {
        let calls = v
            .get("calls")?
            .as_array()?
            .iter()
            .filter_map(Value::as_u64)
            .collect();
        let reads = v
            .get("reads")?
            .as_array()?
            .iter()
            .filter_map(|x| Some((x.get(0)?.as_u64()?, x.get(1)?.as_bool()?)))
            .collect();
        let hints = v
            .get("hints")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|x| {
                        let c = x.get(0)?.as_u64()?;
                        let k = x.get(1)?.as_u64()? as usize;
                        let h = match x.get(2)? {
                            Value::String(s) if s == "p" => ArgHint::Pointer,
                            Value::String(s) if s == "n" => ArgHint::Scalar,
                            Value::String(s) => ArgHint::String(s == "w"),
                            Value::Object(o) if o.contains_key("cb") => {
                                ArgHint::Callback(CType::from_json(&o["cb"])?)
                            }
                            Value::Object(o) if o.contains_key("g") => {
                                ArgHint::Global(o["g"].as_u64()?)
                            }
                            t => ArgHint::Type(CType::from_json(t)?),
                        };
                        Some((c, k, h))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let read_bytes = v
            .get("read_bytes")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|x| Some((x.get(0)?.as_u64()?, x.get(1)?.as_u64()? as u8)))
                    .collect()
            })
            .unwrap_or_default();
        let ret_hints = v
            .get("ret_hints")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|x| Some((x.get(0)?.as_u64()?, CType::from_json(x.get(1)?)?)))
                    .collect()
            })
            .unwrap_or_default();
        Some(Facts {
            calls,
            reads,
            read_bytes,
            ret_hints,
            // (Only while analysing: not kept.)
            passes_on: Vec::new(),
            hints,
            voided: v.get("voided").and_then(Value::as_bool).unwrap_or(false),
            given: v.get("given").and_then(Value::as_bool).unwrap_or(false),
            sets: v
                .get("sets")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|x| Some((x.get(0)?.as_u64()?, x.get(1)?.as_u64()? as u8)))
                        .collect()
                })
                .unwrap_or_default(),
            sets_more: v
                .get("setsm")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|x| Some((x.get(0)?.as_u64()?, x.get(1)?.as_u64()? as u8)))
                        .collect()
                })
                .unwrap_or_default(),
            sets_fresh: v
                .get("setsf")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|x| Some((x.get(0)?.as_u64()?, x.get(1)?.as_u64()? as u8)))
                        .collect()
                })
                .unwrap_or_default(),
            ext_pairs: v
                .get("extp")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_u64).collect())
                .unwrap_or_default(),
            arg_names: v
                .get("anames")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|x| {
                            let n = match x.get(2)? {
                                Value::String(n) => ArgName::Name(n.clone()),
                                Value::Null => ArgName::Other,
                                i => ArgName::Param(i.as_u64()? as u8),
                            };
                            Some((x.get(0)?.as_u64()?, x.get(1)?.as_u64()? as u8, n))
                        })
                        .collect()
                })
                .unwrap_or_default(),
            open: v.get("open").and_then(Value::as_bool).unwrap_or(false),
            open_call: v.get("open_call").and_then(Value::as_bool).unwrap_or(false),
            ended: v.get("ended").and_then(Value::as_bool).unwrap_or(false),
            pairs: v
                .get("pairs")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_u64).collect())
                .unwrap_or_default(),
            needs: v
                .get("needs")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_u64).collect())
                .unwrap_or_default(),
            ptrs: v
                .get("ptrs")
                .and_then(super::structs::PtrFacts::from_json)
                .unwrap_or_default(),
            stores: v
                .get("stores")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|x| Some((x.get(0)?.as_u64()?, x.get(1)?.as_u64()?)))
                        .collect()
                })
                .unwrap_or_default(),
            slot_calls: v
                .get("slot_calls")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_u64).collect())
                .unwrap_or_default(),
            globals: v
                .get("gt")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|x| {
                            Some((x.get(0)?.as_u64()?, x.get(1)?.as_str()?.to_string()))
                        })
                        .collect()
                })
                .unwrap_or_default(),
        })
    }
}

// ---------------------------------------------------------------------------
// Threads
// ---------------------------------------------------------------------------

/// Threads taken by analyses running now (beyond their own).
static BUSY: AtomicUsize = AtomicUsize::new(0);

/// Threads this process may use: `KIRE_THREADS`, or the cores.
pub(crate) fn cores() -> usize {
    crate::switches::var("KIRE_THREADS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
        })
        .clamp(1, 64)
}

/// Threads given to one job, given back when dropped.
pub struct Threads(AtomicUsize);

impl Threads {
    /// Up to `want` threads (at least the caller's own): fewer when other
    /// work holds the cores.
    pub fn take(want: usize) -> Threads {
        let t = Threads(AtomicUsize::new(1));
        t.grow(want);
        t
    }

    /// Up to `want` threads in all, taking more of the cores other work
    /// has given back since; how many it has now.
    pub fn grow(&self, want: usize) -> usize {
        // A compare-exchange loop (`fetch_update` is being renamed
        // `try_update` in newer Rust; this builds without warnings on both).
        let have = self.0.load(Ordering::SeqCst);
        let mut busy = BUSY.load(Ordering::SeqCst);
        loop {
            let got = want.saturating_sub(have).min(cores().saturating_sub(busy + 1));
            if got == 0 {
                return have;
            }
            match BUSY.compare_exchange_weak(busy, busy + got, Ordering::SeqCst, Ordering::SeqCst) {
                Ok(_) => return self.0.fetch_add(got, Ordering::SeqCst) + got,
                Err(now) => busy = now,
            }
        }
    }

    /// One thread given back early (a worker with nothing left to do), so
    /// other work can take it; never the caller's own.
    pub fn give_back_one(&self) {
        let mut n = self.0.load(Ordering::SeqCst);
        while n > 1 {
            match self.0.compare_exchange_weak(n, n - 1, Ordering::SeqCst, Ordering::SeqCst) {
                Ok(_) => {
                    BUSY.fetch_sub(1, Ordering::SeqCst);
                    return;
                }
                Err(now) => n = now,
            }
        }
    }

    pub fn count(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
}

impl Drop for Threads {
    fn drop(&mut self) {
        BUSY.fetch_sub(self.count() - 1, Ordering::SeqCst);
    }
}

/// More threads for an analysis as other work gives cores back (several
/// binaries analysed at once: one that started while the others held the
/// cores stayed on one thread, also after they were done).
struct More<'t, 'a> {
    threads: &'t Threads,
    want: usize,
    base: &'t Ctx<'a>,
}

impl<'a> More<'_, 'a> {
    /// As many contexts as threads now: forks of the base, which has what
    /// every context was given since (prototypes, known results).
    fn grow(&self, ctxs: &mut Vec<Ctx<'a>>) {
        if crate::switches::on("KIRE_THREADS_KEPT") {
            return;
        }
        let n = self.threads.grow(self.want);
        while ctxs.len() < n {
            ctxs.push(self.base.fork());
        }
    }
}

/// Run `job(ctx, i)` for i in 0..n, spread over the contexts (one thread
/// each).
fn run_parallel<'a, F>(ctxs: &mut Vec<Ctx<'a>>, n: usize, job: &F)
where
    F: Fn(&Ctx<'a>, usize) + Sync,
{
    if ctxs.len() <= 1 || n <= 1 {
        for i in 0..n {
            job(&ctxs[0], i);
        }
        return;
    }
    let next = AtomicUsize::new(0);
    let workers: Vec<Ctx<'a>> = std::mem::take(ctxs);
    std::thread::scope(|scope| {
        let handles: Vec<_> = workers
            .into_iter()
            .map(|ctx| {
                let next = &next;
                crate::util::spawn_scoped(scope, move || {
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        if i >= n {
                            break;
                        }
                        // A bug in one function leaves it out, not the rest.
                        let _ =
                            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| job(&ctx, i)));
                    }
                    ctx
                })
            })
            .collect();
        for h in handles {
            if let Ok(ctx) = h.join() {
                ctxs.push(ctx);
            }
        }
    });
}

// ---------------------------------------------------------------------------
// The call graph's components, in levels
// ---------------------------------------------------------------------------

struct Graph {
    /// Strongly connected components (functions that call each other).
    sccs: Vec<Vec<u64>>,
    scc_of: HashMap<u64, usize>,
    /// Level of each component: 0 for those that call no other one.
    level: Vec<usize>,
    /// Components by level.
    levels: Vec<Vec<usize>>,
}

/// Tarjan's algorithm (without recursion); components come out callees
/// first.
fn graph(nodes: &[u64], calls: &HashMap<u64, Vec<u64>>) -> Graph {
    let index_of: HashMap<u64, usize> = nodes.iter().enumerate().map(|(i, &a)| (a, i)).collect();
    let succ: Vec<Vec<usize>> = nodes
        .iter()
        .map(|a| {
            calls
                .get(a)
                .map(|cs| cs.iter().filter_map(|c| index_of.get(c).copied()).collect())
                .unwrap_or_default()
        })
        .collect();
    let n = nodes.len();
    let mut index = vec![usize::MAX; n];
    let mut low = vec![0; n];
    let mut on_stack = vec![false; n];
    let mut stack = Vec::new();
    let mut next_index = 0;
    let mut comp = vec![usize::MAX; n];
    let mut sccs: Vec<Vec<u64>> = Vec::new();
    for root in 0..n {
        if index[root] != usize::MAX {
            continue;
        }
        let mut work: Vec<(usize, usize)> = vec![(root, 0)];
        index[root] = next_index;
        low[root] = next_index;
        next_index += 1;
        stack.push(root);
        on_stack[root] = true;
        while let Some(&mut (v, ref mut i)) = work.last_mut() {
            if *i < succ[v].len() {
                let w = succ[v][*i];
                *i += 1;
                if index[w] == usize::MAX {
                    index[w] = next_index;
                    low[w] = next_index;
                    next_index += 1;
                    stack.push(w);
                    on_stack[w] = true;
                    work.push((w, 0));
                } else if on_stack[w] {
                    low[v] = low[v].min(index[w]);
                }
            } else {
                work.pop();
                if let Some(&(u, _)) = work.last() {
                    low[u] = low[u].min(low[v]);
                }
                if low[v] == index[v] {
                    let id = sccs.len();
                    let mut members = Vec::new();
                    while let Some(w) = stack.pop() {
                        on_stack[w] = false;
                        comp[w] = id;
                        members.push(nodes[w]);
                        if w == v {
                            break;
                        }
                    }
                    members.sort_unstable();
                    sccs.push(members);
                }
            }
        }
    }
    // Levels, callees first (the order components come out in).
    let mut level = vec![0usize; sccs.len()];
    for (id, members) in sccs.iter().enumerate() {
        let mut l = 0;
        for m in members {
            for &w in &succ[index_of[m]] {
                if comp[w] != id {
                    l = l.max(level[comp[w]] + 1);
                }
            }
        }
        level[id] = l;
    }
    let depth = level.iter().copied().max().map_or(0, |m| m + 1);
    let mut levels = vec![Vec::new(); depth];
    for (id, &l) in level.iter().enumerate() {
        levels[l].push(id);
    }
    let scc_of = nodes
        .iter()
        .enumerate()
        .map(|(i, &a)| (a, comp[i]))
        .collect();
    Graph {
        sccs,
        scc_of,
        level,
        levels,
    }
}

// ---------------------------------------------------------------------------
// One function
// ---------------------------------------------------------------------------

/// What the analysis needs throughout.
struct Setup<'s> {
    sizes: &'s HashMap<u64, u64>,
    keep: &'s HashSet<u64>,
    /// Register of floating point results (never dropped: they go to calls
    /// in registers the argument finder doesn't follow).
    fret: ir::Loc,
    /// The integer result register (where an `int` is its low 32 bits on
    /// x86-64 and AArch64).
    int: Option<ir::Loc>,
    /// Functions its callers' code says never return (see
    /// `ended_by_callers`).
    ended: &'s HashSet<u64>,
}

fn empty_summary() -> Summary {
    Summary {
        args: 0,
        clobbers: Vec::new(),
        ret: None,
        ret2: None,
        noreturn: false,
        param_types: Vec::new(),
        ret_type: None,
        callback: None,
        variadic: false,
        stack_args: None,
        regs: Vec::new(),
        fargs: 0,
        wfloats: Vec::new(),
        alloc: None,
        ret_bits: None,
        returned: Vec::new(),
        param_names: Vec::new(),
        this_global: None,
        names_down: Vec::new(),
        pairs64: Vec::new(),
        pad: false,
        ret_mem: None,
        unread: Vec::new(),
        floats4: Vec::new(),
        floats16: Vec::new(),
        stack_whole: Vec::new(),
    }
}

/// A function's summary and facts from what `summarize_with` found:
/// noreturn by name, the result from the prototype or dropped (`voided`),
/// `strings` (arguments callers pass string literals for) as `const char*`.
fn finish(
    obj: &Obj,
    ctx: &Ctx,
    t: u64,
    out: super::SumOut,
    voided: bool,
    strings: &HashMap<usize, bool>,
    pointers: &[usize],
) -> (Summary, Facts) {
    let mut s = out.s;
    // Synthetic external-symbol stubs from `objlink` (`.kire.stubs`) contain a trap
    // for the emulator, not a real body: never treat them as noreturn unless their
    // name is a known noreturn function.
    if obj
        .sections
        .iter()
        .any(|sec| sec.name == ".kire.stubs" && sec.contains(t))
    {
        s.noreturn = false;
    }
    // Known by name not to return (`__report_gsfailure`, `exit`).
    if (ctx.name_at)(t).is_some_and(|n| super::is_noreturn(&n)) {
        s.noreturn = true;
    }
    // MSVC's 64-bit shifts on 32-bit x86 (edx:eax by cl), named by their
    // code without a PDB (439): no arguments of their own, as an import
    // of that name has none, so a call of one is the shift
    // (`pairs64`'s), not a call passing what the registers held.
    if (ctx.name_at)(t).is_some_and(|n| matches!(n.trim_start_matches('_'), "allshl" | "allshr" | "aullshr"))
        && !crate::switches::on("KIRE_MSVC_HELPERS_OFF")
    {
        s.args = 0;
        s.regs.clear();
        s.stack_args = Some(0);
    }
    let proto = ctx.protos.borrow().get(&t).cloned().or_else(|| {
        s.callback
            .as_ref()
            .and_then(|cb| super::callback_proto(ctx, cb, None))
    });
    let mut was_voided = false;
    if let Some(p) = &proto {
        s.ret = super::proto_ret(obj, p);
        s.ret2 = None;
        let int = ret_regs_of(obj).0;
        let fret = match fret_of(obj) {
            ir::Loc::Reg(r) => Some(r),
            _ => None,
        };
        let arm32 = matches!(obj.arch, Arch::Arm);
        if let Some((a, b)) = super::passes::pair_locs(p, int, fret, arm32) {
            s.ret = Some(a);
            s.ret2 = Some(b);
        } else if let [l] = super::passes::part_regs(&p.ret_parts, int, fret, arm32)[..] {
            s.ret = Some(l);
        }
    } else if voided && s.ret.is_some() {
        s.ret = None;
        was_voided = true;
    }
    if proto.is_none() {
        let ptr = if obj.bits64 { 8 } else { 4 };
        for (&k, &wide) in strings {
            if let Some(ty) = s.param_types.get_mut(k)
                && ty.as_ref().is_none_or(|x| {
                    x.pointee
                        .as_deref()
                        .is_none_or(super::proto::CType::is_void)
                })
            {
                let c = if wide { "wchar_t" } else { "char" };
                *ty = Some(super::proto::pointer_to(
                    super::proto::base_type(&format!("const {c}"), ptr).with_wide_chars(ctx.abi.wchar),
                    ptr,
                ));
            }
        }
        callers_pointers(&mut s, pointers, ptr);
    }
    let mut reads: HashMap<u64, bool> = HashMap::default();
    let mut passes_on: Vec<u64> = Vec::new();
    let mut read_bytes: HashMap<u64, u8> = HashMap::default();
    for (c, used, w) in out.uses {
        *reads.entry(c).or_default() |= used == 1;
        // (Passed on as its own result: read as its own is, see
        // `int_results`.)
        if used == 1 {
            let e = read_bytes.entry(c).or_default();
            *e = (*e).max(w);
        }
        if used == 2 && !passes_on.contains(&c) {
            passes_on.push(c);
        }
    }
    let mut reads: Vec<(u64, bool)> = reads.into_iter().collect();
    reads.sort_unstable();
    let mut read_bytes: Vec<(u64, u8)> = read_bytes.into_iter().collect();
    read_bytes.sort_unstable();
    passes_on.sort_unstable();
    // In a fixed order (the same whatever order the code came out in).
    let mut hints = out.hints;
    let key = |h: &ArgHint| match h {
        ArgHint::String(w) => format!("s{w}"),
        ArgHint::Type(t) => format!("t{}", t.text),
        ArgHint::Callback(t) => format!("c{}", t.text),
        ArgHint::Pointer => "p".into(),
        ArgHint::Scalar => "n".into(),
        ArgHint::Global(g) => format!("g{g}"),
    };
    hints.sort_by_key(|h| (h.0, h.1, key(&h.2)));
    hints.dedup();
    let facts = Facts {
        calls: out.calls,
        reads,
        read_bytes,
        ret_hints: out.ret_hints,
        passes_on,
        hints,
        voided: was_voided,
        pairs: out.pairs,
        needs: out.needs,
        given: ctx.needs.read().unwrap_or_else(|e| e.into_inner()).contains(&t)
            && !crate::switches::on("KIRE_RESULTS_READ_FORGOTTEN"),
        ptrs: out.ptrs,
        stores: out.slots.0,
        slot_calls: out.slots.1,
        globals: out.globals,
        sets: out.sets,
        sets_more: out.sets_more,
        sets_fresh: out.sets_fresh,
        ext_pairs: out.ext_pairs,
        arg_names: out.arg_names,
        open: out.open,
        open_call: out.open_call,
        ended: false,
    };
    (s, facts)
}

// ---------------------------------------------------------------------------
// Rounds
// ---------------------------------------------------------------------------

/// One round over all functions, up the levels, each level in parallel.
#[allow(clippy::too_many_arguments)]
fn round<'a>(
    obj: &Obj,
    ctxs: &mut Vec<Ctx<'a>>,
    more: &More<'_, 'a>,
    g: &Graph,
    setup: &Setup,
    prev: &HashMap<u64, Summary>,
    voided: &HashSet<u64>,
    types: bool,
) -> HashMap<u64, (Summary, Facts)> {
    let done: RwLock<HashMap<u64, (Summary, Facts)>> = RwLock::new(HashMap::default());
    let none = HashMap::default();
    for (lvl, comps) in g.levels.iter().enumerate() {
        crate::progress::tick(
            &format!("analysis round{}: levels of the call graph", if types { " (types)" } else { "" }),
            lvl,
            g.levels.len(),
        );
        more.grow(ctxs);
        let in_level = std::sync::atomic::AtomicUsize::new(0);
        run_parallel(ctxs, comps.len(), &|ctx: &Ctx, i| {
            crate::progress::tick(
                &format!("analysis round, level {lvl} of {}: parts of the call graph done", g.levels.len()),
                in_level.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
                comps.len(),
            );
            let scc = comps[i];
            let mut local: HashMap<u64, Summary> = HashMap::default();
            let mut results = Vec::new();
            for &t in &g.sccs[scc] {
                let Some(&size) = setup.sizes.get(&t) else {
                    continue;
                };
                // A call to itself: last round's answer, at first one that
                // takes nothing (what it passes itself is then not mistaken
                // for parameters).
                let own = prev.get(&t).cloned().unwrap_or_else(empty_summary);
                let lookup = |c: u64| -> Option<Summary> {
                    if c == t {
                        return Some(own.clone());
                    }
                    let cs = *g.scc_of.get(&c)?;
                    if cs == scc {
                        // In a loop of calls: this round's if done, else the
                        // last one's; at first, like a call to itself, one
                        // that takes nothing (else what one passes another
                        // only to have it passed back, BusyBox's copynode
                        // and copynodelist their rsi, was taken for a
                        // parameter of both, and stayed one).
                        // (With a result, though: a caller using it then
                        // reads it, and the result isn't dropped for a
                        // first round that saw no reader.)
                        let found = local.get(&c).or_else(|| prev.get(&c)).cloned();
                        if found.is_none() && !crate::switches::on("KIRE_SCC_UNKNOWN_FIRST") {
                            return Some(Summary {
                                ret: setup.int,
                                ..empty_summary()
                            });
                        }
                        return found;
                    }
                    if g.level[cs] < lvl {
                        return done
                            .read()
                            .unwrap_or_else(|e| e.into_inner())
                            .get(&c)
                            .map(|x| x.0.clone());
                    }
                    prev.get(&c).cloned()
                };
                let Some(out) =
                    super::summarize_with(obj, ctx, t, size, &lookup, types, None, None)
                else {
                    continue;
                };
                let (mut s, mut f) = finish(obj, ctx, t, out, voided.contains(&t), &none, &[]);
                if setup.ended.contains(&t) {
                    s.noreturn = true;
                    f.ended = true;
                }
                // (KIRE_SUMMARY=address: what each round finds for it.)
                if let Ok(v) = crate::switches::var("KIRE_SUMMARY")
                    && u64::from_str_radix(v.trim_start_matches("0x"), 16).ok() == Some(t)
                {
                    eprintln!(
                        "summary {t:#x} (level {lvl}): {} arguments ({} vector), result {:?}, calls {:?}, parameter types {:?}, returns parameters {:?}",
                        s.args,
                        s.fargs,
                        s.ret,
                        f.calls,
                        s.param_types
                            .iter()
                            .map(|t| t.as_ref().map(|t| t.text.as_str()))
                            .collect::<Vec<_>>(),
                        s.returned
                    );
                }
                local.insert(t, s.clone());
                results.push((t, (s, f)));
            }
            done.write()
                .unwrap_or_else(|e| e.into_inner())
                .extend(results);
        });
    }
    done.into_inner().unwrap_or_else(|e| e.into_inner())
}

/// A function's direct calls: (where, the callee, whether the path ends
/// after it as one that doesn't return). Calls known by name or summary not
/// to return count too (they say nothing new).
fn call_ends(f: &super::passes::Func, int3_at: &dyn Fn(u64) -> bool) -> Vec<(u64, u64, u8)> {
    let mut v = Vec::new();
    for b in &f.blocks {
        for (i, st) in b.stmts.iter().enumerate() {
            if let ir::StmtKind::Call {
                callee: ir::Callee::Addr(c),
                tail: false,
                ..
            } = &st.kind
            {
                // (Or `int3` after it, MSVC's padding: the function's code
                // ends with the call.)
                // (2: `int3` right after the call, padding, the function's
                // code ending with it: the compiler knew the callee never
                // returns, whatever other calls of it seem to do. Not
                // another function after it: a function found in two
                // pieces, stripped cl x86 Lua's `luaM_malloc_`.)
                let end = match b.stmts.get(i + 1).map(|x| &x.kind) {
                    Some(ir::StmtKind::NoReturn) => 1,
                    // (An `int3` the function's code goes on after: a
                    // `__debugbreak()` of its own, SDL3's `SDL_LogError(...);
                    // SDL_TriggerBreakpoint()`, saying nothing decisive.)
                    Some(ir::StmtKind::Call {
                        callee: ir::Callee::Named(n),
                        ..
                    }) if n == "__debugbreak" => 1,
                    // (The last instruction found of the function: padding
                    // or another function after it.)
                    Some(ir::StmtKind::Asm { text, .. }) if text.starts_with("/* falls through to ") => {
                        let at = text
                            .trim_start_matches("/* falls through to ")
                            .trim_end_matches(" */")
                            .trim_start_matches("0x");
                        if u64::from_str_radix(at, 16).is_ok_and(int3_at) { 2 } else { 1 }
                    }
                    _ => 0,
                };
                if let Some(&a) = st.addrs.first() {
                    v.push((a, *c, end));
                }
            }
        }
    }
    v
}

/// Functions of the binary that their callers' code says never return:
/// some call of each ends its path (32-bit x86: the arguments pushed for
/// it never taken off, before code other paths reach, MSVC's way after
/// `exit` or a fatal-error function), and no call of it goes on after it.
/// So the C declares them `noreturn`, as the compiler knew them (code
/// written after their calls is elsewhere's). A call lifted in more than
/// one function (code a jump reaches from another) ends its path if it does
/// in one of them. `ends`: by call site, (the callee, whether it ends).
fn ended_by_callers(ends: HashMap<u64, (u64, u8)>, sizes: &HashMap<u64, u64>) -> HashSet<u64> {
    if crate::switches::on("KIRE_CALLERS_NORETURN_OFF") {
        return HashSet::default();
    }
    // By callee: (some call of it ends, some goes on, some ends its
    // function's code).
    let mut by: HashMap<u64, (bool, bool, bool)> = HashMap::default();
    for (_, (c, end)) in ends {
        let x = by.entry(c).or_default();
        match end {
            0 => x.1 = true,
            1 => x.0 = true,
            _ => {
                x.0 = true;
                x.2 = true;
            }
        }
    }
    // (A call the function's code ends with, `int3` after it, is enough,
    // other calls seeming to go on: stripped MSVC bzip2's `exit`, called
    // last by `configError` and three more, but by the C runtime's
    // start-up in an `ebp` frame, `exit(r); _cexit();` laid out after it,
    // where nothing said the path ended. Change 833,
    // `KIRE_CALLERS_NORETURN_LAST_OFF`.)
    let last_wins = !crate::switches::on("KIRE_CALLERS_NORETURN_LAST_OFF");
    by.into_iter()
        .filter(|(c, (end, goes_on, last))| {
            *end && (!*goes_on || (*last && last_wins)) && sizes.contains_key(c)
        })
        .map(|(c, _)| c)
        .collect()
}

/// The functions lifted that call one whose not returning changed (from
/// `was` to `now`): forgotten, to be lifted again (their code after the
/// call differs). Before change 435 every function was: Spotify's
/// libcef.dll, 775,730 functions, lifted again in each round for 25
/// minutes. `KIRE_RELIFT_ALL`: all of them, as before.
fn forget_callers_of(
    ctx: &Ctx,
    was: &std::collections::BTreeSet<u64>,
    now: &std::collections::BTreeSet<u64>,
) {
    if crate::switches::on("KIRE_RELIFT_ALL") {
        ctx.lifted_mut().clear();
        return;
    }
    let changed: HashSet<u64> = was.symmetric_difference(now).copied().collect();
    let mut lifted = ctx.lifted_mut();
    let before = lifted.len();
    lifted.retain(|_, (f, _)| {
        !f.blocks.iter().flat_map(|b| &b.stmts).any(|s| {
            matches!(&s.kind, ir::StmtKind::Call { callee: ir::Callee::Addr(t), .. } if changed.contains(t))
        })
    });
    crate::progress::say(&format!(
        "analysis: {} functions' not returning changed, {} of {} lifted to be lifted again",
        changed.len(),
        before - lifted.len(),
        before
    ));
}

/// Functions found never to return (a change makes callers' code differ).
fn noreturn_set(m: &HashMap<u64, Summary>) -> std::collections::BTreeSet<u64> {
    m.iter()
        .filter(|(_, s)| s.noreturn)
        .map(|(a, _)| *a)
        .collect()
}

/// The functions to analyse: not jump thunks (calls go through them, and
/// their jumps would count as using every result).
fn sizes_of(obj: &Obj, ctx: &Ctx, funcs: &[(u64, u64)]) -> HashMap<u64, u64> {
    let bits = if obj.bits64 { 64 } else { 32 };
    funcs
        .iter()
        .copied()
        .filter(|f| {
            !matches!(obj.arch, Arch::X86 | Arch::X86_64)
                || x86::follow_thunks(ctx, f.0, bits) == ir::Callee::Addr(f.0)
        })
        .collect()
}

fn fret_of(obj: &Obj) -> ir::Loc {
    ir::Loc::Reg(ret_regs_of(obj).1)
}

/// The registers a function returns an integer and a float in (as the
/// decompiler's `ret_regs`). (32-bit x86: on the x87 stack, st0, as the
/// decompiler has it; it had been analysed with xmm0, so no function of
/// a 32-bit program without debug information returned a double: Lua's
/// `luaL_optnumber` was `int64_t`. Change 488, `KIRE_X87_ANALYSIS_XMM0`.)
fn ret_regs_of(obj: &Obj) -> (u8, u8) {
    match obj.arch {
        Arch::Aarch64 => (0, arm64::V0),
        Arch::Arm => (0, super::arm32::D0),
        Arch::Mips => (2, super::mips::D0),
        Arch::RiscV32 | Arch::RiscV64 => (super::riscv::A0, super::riscv::FA0),
        Arch::X86 if !obj.bits64 && !crate::switches::on("KIRE_X87_ANALYSIS_XMM0") => (x86::RAX, x86::FPU0),
        _ => (x86::RAX, x86::XMM0),
    }
}

/// The whole-program analysis of `funcs` ((address, size)). `keep`:
/// functions whose results callers elsewhere may use (exported, called
/// through pointers), never made `void` for want of a caller that reads
/// them.
pub fn analyze(obj: &Obj, ctx: &Ctx, funcs: &[(u64, u64)], keep: &HashSet<u64>) -> Analysis {
    // (The C++ names, for the methods' `this`.)
    ctx.mangled.get_or_init(|| super::mangled_names(obj));
    if crate::switches::on("KIRE_NO_ANALYSIS") {
        return Analysis::default();
    }
    let timing = crate::switches::on("KIRE_DECOMPILE_TIME") || crate::progress::on();
    let t0 = std::time::Instant::now();
    let sizes = sizes_of(obj, ctx, funcs);
    let mut nodes: Vec<u64> = sizes.keys().copied().collect();
    nodes.sort_unstable();
    ctx.keep_lifted.set(true);
    ctx.known_mut().clear();
    let want = cores().min(nodes.len().div_ceil(16).max(1));
    let threads = Threads::take(want);
    let mut ctxs: Vec<Ctx> = (0..threads.count()).map(|_| ctx.fork()).collect();
    let more = More {
        threads: &threads,
        want,
        base: ctx,
    };

    // Lift everything (in parallel), for the call graph.
    let calls: Mutex<HashMap<u64, Vec<u64>>> = Mutex::new(HashMap::default());
    let slots: Mutex<SlotFacts> = Mutex::new(HashMap::default());
    let pieces_found: Mutex<HashMap<u64, Outside>> = Mutex::new(HashMap::default());
    // For each call of a function of the binary: (the callee, whether the
    // path ends after it in some function's code that has it).
    let ends: Mutex<HashMap<u64, (u64, u8)>> = Mutex::new(HashMap::default());
    let starts: HashSet<u64> = sizes.keys().copied().collect();
    let lifted_n = std::sync::atomic::AtomicUsize::new(0);
    run_parallel(&mut ctxs, nodes.len(), &|c: &Ctx, i| {
        let t = nodes[i];
        crate::progress::tick(
            "analysis: functions lifted",
            lifted_n.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            nodes.len(),
        );
        if let Some((f, _)) = super::lifted(obj, c, t, sizes[&t]) {
            // Its code outside its own range (pieces joined by jumps).
            if !crate::switches::on("KIRE_PIECES_OFF") {
                let own = t..t + sizes[&t].max(1);
                let mut o = Outside::default();
                for b in &f.blocks {
                    // (Not a tail call's block, which starts at its target
                    // but holds only the jump, in the function's range.)
                    if own.contains(&b.start)
                        || !b
                            .stmts
                            .iter()
                            .any(|st| st.addrs.iter().any(|a| !own.contains(a)))
                    {
                        continue;
                    }
                    if starts.contains(&b.start) && !o.pieces.contains(&b.start) {
                        o.pieces.push(b.start);
                    }
                    for st in &b.stmts {
                        if matches!(st.kind, ir::StmtKind::Call { .. })
                            && let Some(&a) = st.addrs.first()
                            && !own.contains(&a)
                        {
                            o.call_sites.push(a);
                        }
                    }
                }
                if crate::switches::on("KIRE_PIECES_DEBUG") {
                    eprintln!(
                        "pieces {t:x} size {:x}: blocks {:x?} -> {:x?}",
                        sizes[&t],
                        f.blocks.iter().map(|b| b.start).collect::<Vec<_>>(),
                        o.pieces
                    );
                }
                if !o.pieces.is_empty() || !o.call_sites.is_empty() {
                    o.pieces.sort_unstable();
                    o.call_sites.sort_unstable();
                    o.call_sites.dedup();
                    pieces_found
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(t, o);
                }
            }
            let cs = super::direct_calls(&f);
            let sl = super::passes::slot_uses(&f, &*c.is_code);
            {
                let mut e = ends.lock().unwrap_or_else(|e| e.into_inner());
                let int3_at = |a: u64| (c.code_from)(a, 1).is_some_and(|b| b.first() == Some(&0xcc));
                for (site, callee, end) in call_ends(&f, &int3_at) {
                    let x = e.entry(site).or_insert((callee, 0));
                    x.1 = x.1.max(end);
                }
            }
            calls
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(t, cs);
            slots
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(t, sl);
        }
    });
    let slots = slots.into_inner().unwrap_or_else(|e| e.into_inner());
    let stand = stand_ins(ctx, if obj.bits64 { 8 } else { 4 }, &slots);
    ctx.set_stand_ins(stand.clone());
    // (Those reached through exported thunks: their results stay, however
    // many of the binary's own calls drop them: outside callers may read
    // them, `bool SDL_RaiseWindow(...)`.)
    let (keep, outside) = kept_through(ctx, obj, keep, &stand);
    let keep = &keep;
    let ended = ended_by_callers(ends.into_inner().unwrap_or_else(|e| e.into_inner()), &sizes);
    let setup = Setup {
        sizes: &sizes,
        keep,
        fret: fret_of(obj),
        int: Some(ir::Loc::Reg(ret_regs_of(obj).0)),
        ended: &ended,
    };
    let mut calls = calls.into_inner().unwrap_or_else(|e| e.into_inner());
    // Calls through a pointer that stands for a function: calls of it.
    for (t, (_, through)) in &slots {
        for s in through {
            if let Some(&u) = stand.get(s)
                && let Some(cs) = calls.get_mut(t)
                && !cs.contains(&u)
            {
                cs.push(u);
            }
        }
    }
    let g = graph(&nodes, &calls);
    // How many functions call each (for how many of them read a result).
    let mut caller_count: HashMap<u64, usize> = HashMap::default();
    for cs in calls.values() {
        let mut cs = cs.clone();
        cs.sort_unstable();
        cs.dedup();
        for t in cs {
            *caller_count.entry(t).or_default() += 1;
        }
    }
    if timing {
        eprintln!(
            "analysis: {} functions, {} components in {} levels, {} threads, lifted in {:.2}s",
            nodes.len(),
            g.sccs.len(),
            g.levels.len(),
            ctxs.len(),
            t0.elapsed().as_secs_f64()
        );
    }

    // Rounds until the summaries settle, then one more for the types.
    let mut prev: HashMap<u64, Summary> = HashMap::default();
    let mut voided: HashSet<u64> = HashSet::default();
    let mut last: HashMap<u64, (Summary, Facts)> = HashMap::default();
    for r in 0..5 {
        let types = r == 4;
        let (was, now) = (noreturn_set(&ctx.known_ref()), noreturn_set(&prev));
        if was != now {
            forget_callers_of(ctx, &was, &now);
        }
        *ctx.known_mut() = prev.clone();
        let cur = round(obj, &mut ctxs, &more, &g, &setup, &prev, &voided, types);
        // Results that direct calls never read.
        let mut read: HashMap<u64, bool> = HashMap::default();
        let mut drops: HashMap<u64, usize> = HashMap::default();
        for (_, f) in cur.values() {
            for &(c, used) in &f.reads {
                *read.entry(c).or_default() |= used;
                if !used {
                    *drops.entry(c).or_default() += 1;
                }
            }
        }
        // Callers no call here reaches, not kept nor described (stored
        // as pointers), that pass a result on: how many for each callee.
        let unseen: HashSet<u64> = cur
            .keys()
            .filter(|t| !read.contains_key(t) && !keep.contains(t) && !ctx.protos.borrow().contains_key(t))
            .copied()
            .collect();
        let mut passers: HashMap<u64, usize> = HashMap::default();
        for t in &unseen {
            for &c in &cur[t].1.passes_on {
                *passers.entry(c).or_default() += 1;
            }
        }
        let direct: HashMap<u64, bool> = read.clone();
        // (32-bit MSVC's SSE2 math functions: their calls are the C
        // functions, `sin(x)`, which read no eax. Since change 457.)
        if obj.arch == Arch::X86 {
            for t in cur.keys() {
                if !read.contains_key(t) && x86::sse2_math(ctx, *t).is_some() {
                    read.insert(*t, false);
                }
            }
        }
        // A result passed on as a caller's own is read where the caller's
        // is, or where the caller may be called from outside (exported,
        // passed as a pointer, described by a prototype), or may have
        // callers nothing here saw.
        for (_, f) in cur.values() {
            for &c in &f.passes_on {
                read.entry(c).or_default();
            }
        }
        let mut changed = true;
        while changed {
            changed = false;
            for (t, (_, f)) in &cur {
                let own = read.get(t).copied().unwrap_or(true)
                    || keep.contains(t)
                    || ctx.protos.borrow().contains_key(t);
                if !own {
                    continue;
                }
                for &c in &f.passes_on {
                    // (Unless the direct calls dropping it outweigh them:
                    // OpenSSL's `ERR_new`, its result dropped by 7,482
                    // calls, passed on by the provider's `core_new_error`
                    // only.)
                    if unseen.contains(t)
                        && direct.get(&c) == Some(&false)
                        && drops_outweigh(drops.get(&c).copied().unwrap_or(0), passers.get(&c).copied().unwrap_or(0))
                    {
                        continue;
                    }
                    if read.get(&c) != Some(&true) {
                        read.insert(c, true);
                        changed = true;
                    }
                }
            }
        }
        let before = voided.len();
        // (A function others may call too, exported or passed: when three
        // or more of the binary's functions call it and none reads a
        // result, it has none either: `void luaK_storevar(...)`.)
        let kept_too = !crate::switches::on("KIRE_KEEP_RESULTS");
        for (t, (s, _)) in &cur {
            // (A floating-point result too, unless KIRE_KEEP_FLOAT_RESULTS:
            // `double open_func(...)` was xmm0 left from copying a struct.)
            let float_ok = !crate::switches::on("KIRE_KEEP_FLOAT_RESULTS");
            if s.ret.is_some_and(|r| float_ok || r != setup.fret)
                && (!keep.contains(t)
                    || (kept_too
                        && !(outside.contains(t) && s.ret_bits.is_some())
                        && caller_count.get(t).copied().unwrap_or(0) >= 3))
                && !ctx.protos.borrow().contains_key(t)
                && read.get(t) == Some(&false)
            {
                voided.insert(*t);
            }
        }
        let mut summaries: HashMap<u64, Summary> =
            cur.iter().map(|(k, v)| (*k, v.0.clone())).collect();
        int_results(
            ctx,
            &setup,
            &cur.iter().map(|(k, v)| (*k, &v.1)).collect(),
            &mut summaries,
        );
        // Second results callers read: those functions return pairs.
        let wanted = pairs_of(cur.values().map(|x| &x.1));
        let mut pairs_changed = {
            let mut p = ctx.pairs.write().unwrap_or_else(|e| e.into_inner());
            let changed = *p != wanted;
            *p = wanted;
            changed
        };
        // Results callers read of functions that seemed to have none.
        let needed = needs_of(cur.iter().map(|(k, x)| (*k, &x.1)));
        // ... among them functions whose prototype says `void` (a PDB's
        // for code written in assembly, or a definition that doesn't say
        // what its callers' declaration does) while their code sets the
        // result register on every path to a return: they return an `int`.
        let mut reprotoed = false;
        for t in &needed {
            // (Most of its callers: a read here and there is a register
            // the decompiler takes for read, not the code's result.)
            let readers = cur.values().filter(|(_, f)| f.needs.contains(t)).count();
            let callers = caller_count.get(t).copied().unwrap_or(0).max(readers);
            // (A constructor MSVC compiled returns the object: one caller
            // that uses it is enough.)
            let constructor = ctx.protos.borrow().get(t).is_some_and(|p| p.ret.is_void() && p.ret.pointee.is_some());
            if !constructor && (readers < 2 || readers * 3 < callers * 2) {
                continue;
            }
            let void = ctx
                .protos
                .borrow()
                .get(t)
                .is_some_and(|p| p.ret.is_void() && !p.variadic);
            // (The code's own: the register set on every path, by
            // assignments, as `returns_with` finds it without the
            // prototype.)
            let sets = void
                && setup.sizes.get(t).is_some_and(|&size| {
                    super::lifted(obj, ctx, *t, size).is_some_and(|(mut f, _)| {
                        super::passes::returns_with(&mut f, &|_| None);
                        f.returns
                            .is_some_and(|(l, _)| l == ir::Loc::Reg(f.ret_regs.0))
                    })
                });
            if void && sets {
                let int = super::proto::base_type("int", ctx.ptr);
                for c in std::iter::once(ctx).chain(ctxs.iter()) {
                    if let Some(p) = c.protos.borrow_mut().get_mut(t) {
                        super::proto::returns_after_all(p, int.clone());
                    }
                }
                reprotoed = true;
            }
        }
        if reprotoed {
            ctx.lifted_mut().clear();
        }
        {
            let mut p = ctx.needs.write().unwrap_or_else(|e| e.into_inner());
            // (Only ever more: a function given a result passes the need
            // on to what it tail-calls.)
            let before = p.len();
            p.extend(needed);
            pairs_changed |= p.len() != before || reprotoed;
            if timing {
                eprintln!("analysis: {} functions with a result callers read", p.len());
            }
        }
        // Functions some caller passes a sign-extended number in the third
        // and fourth argument registers (32-bit ARM and MIPS: a 64-bit
        // parameter's pair, `passes::pair_params`). (Only ever more.)
        {
            let mut p = ctx.ext_pairs.write().unwrap_or_else(|e| e.into_inner());
            let before = p.len();
            p.extend(cur.values().flat_map(|v| v.1.ext_pairs.iter().copied()));
            pairs_changed |= p.len() != before;
        }
        // Functions that pass on what came in through a pointer: what most
        // of their callers set.
        if !crate::switches::on("KIRE_PASSED_ON_OFF") {
            let (found, fewer) = passed_on(cur.iter().map(|(k, v)| (*k, &v.0, &v.1)));
            let mut p = ctx.passed_on.write().unwrap_or_else(|e| e.into_inner());
            for (t, n) in found {
                // (Only ever more, as needs.)
                if p.get(&t).is_none_or(|&m| n > m) {
                    p.insert(t, n);
                    pairs_changed = true;
                }
            }
            if !crate::switches::on("KIRE_PASSED_ON_LESS_OFF") {
                let mut q = ctx.passed_on_less.write().unwrap_or_else(|e| e.into_inner());
                for (t, n) in fewer {
                    // (And only ever fewer.)
                    if q.get(&t).is_none_or(|&m| n < m) {
                        q.insert(t, n);
                        pairs_changed = true;
                    }
                }
            }
        }
        let stable = summaries == prev && voided.len() == before && !pairs_changed;
        if timing {
            eprintln!(
                "analysis round {r}: types {types}, stable {stable}, {} functions, {:.2}s",
                summaries.len(),
                t0.elapsed().as_secs_f64()
            );
        }
        if crate::switches::on("KIRE_ANALYSIS_DEBUG") {
            let mut keys: Vec<&u64> = summaries.keys().collect();
            keys.sort();
            let mut h = std::collections::hash_map::DefaultHasher::new();
            for k in keys {
                use std::hash::Hash;
                format!("{k:x} {:?} {:?}", summaries[k], cur[k].1).hash(&mut h);
            }
            use std::hash::Hasher;
            eprintln!("round {r} digest {:x} voided {}", h.finish(), voided.len());
        }
        prev = summaries;
        last = cur;
        if types {
            break;
        }
        if stable {
            // Straight to the types.
            let types_round = round(obj, &mut ctxs, &more, &g, &setup, &prev, &voided, true);
            if timing {
                eprintln!("analysis types round: {:.2}s", t0.elapsed().as_secs_f64());
            }
            if crate::switches::on("KIRE_ANALYSIS_DEBUG") {
                let mut keys: Vec<&u64> = types_round.keys().collect();
                keys.sort();
                let mut h = std::collections::hash_map::DefaultHasher::new();
                for k in keys {
                    use std::hash::Hash;
                    format!("{k:x} {:?}", types_round[k]).hash(&mut h);
                }
                use std::hash::Hasher;
                eprintln!("types round digest {:x}", h.finish());
                if let Some(path) = crate::switches::var_os("KIRE_ANALYSIS_DUMP") {
                    let mut keys: Vec<&u64> = types_round.keys().collect();
                    keys.sort();
                    let text: String = keys
                        .iter()
                        .map(|k| format!("{k:x} {:?}\n", types_round[k]))
                        .collect();
                    let _ = std::fs::write(path, text);
                }
            }
            last = types_round;
            break;
        }
    }
    let mut a = Analysis {
        stand_ins: stand,
        outside: pieces_found.into_inner().unwrap_or_else(|e| e.into_inner()),
        tables: table_columns(obj, ctx, funcs),
        ..Default::default()
    };
    {
        let mut sums: HashMap<u64, Summary> = last.iter().map(|(k, v)| (*k, v.0.clone())).collect();
        let facts: HashMap<u64, &Facts> = last.iter().map(|(k, v)| (*k, &v.1)).collect();
        int_results(ctx, &setup, &facts, &mut sums);
        if !crate::switches::on("KIRE_RET_PTR_OFF") {
            pointer_results(ctx, &setup, &facts, &mut sums);
        }
        drop(facts);
        for (t, (s, _)) in last.iter_mut() {
            s.ret_bits = sums[t].ret_bits;
            s.ret_type = sums[t].ret_type.clone();
        }
    }
    for (t, (s, f)) in last {
        a.summaries.insert(t, s);
        a.facts.insert(t, f);
    }
    // What callers pass: strings (their parameters are strings), and
    // types and callback prototypes, which go further down (worked out
    // again).
    let mut start: Vec<u64> = Vec::new();
    let callers = callers_of(&a);
    let ptr = if obj.bits64 { 8 } else { 4 };
    let mut ts: Vec<u64> = a.summaries.keys().copied().collect();
    ts.sort_unstable();
    for t in ts {
        let (seeds, strings, callback, pointers) = incoming(&a, &callers, t);
        if seeds.iter().any(Option::is_some) || callback.is_some() {
            start.push(t);
        }
        if !strings.is_empty() && !ctx.protos.borrow().contains_key(&t) {
            let s = a.summaries.get_mut(&t).expect("listed");
            for (k, wide) in strings {
                if let Some(ty) = s.param_types.get_mut(k)
                    && ty.as_ref().is_none_or(|x| {
                        x.pointee
                            .as_deref()
                            .is_none_or(super::proto::CType::is_void)
                    })
                {
                    let c = if wide { "wchar_t" } else { "char" };
                    *ty = Some(super::proto::pointer_to(
                        super::proto::base_type(&format!("const {c}"), ptr).with_wide_chars(ctx.abi.wchar),
                        ptr,
                    ));
                }
            }
        }
        // (After the strings: theirs says more.)
        // (Its callers worked out again: those that pass their own
        // parameters on there now see a pointer.)
        if !pointers.is_empty() && !ctx.protos.borrow().contains_key(&t) {
            let s = a.summaries.get_mut(&t).expect("listed");
            if callers_pointers(s, &pointers, ptr) {
                start.extend(callers.get(&t).into_iter().flatten().copied());
            }
        }
    }
    start.sort_unstable();
    start.dedup();
    let n = worklist(obj, ctx, &mut ctxs, &setup, &mut a, &start, usize::MAX / 2);
    if crate::switches::on("KIRE_ANALYSIS_DEBUG") {
        let mut keys: Vec<&u64> = a.summaries.keys().collect();
        keys.sort();
        let mut h = std::collections::hash_map::DefaultHasher::new();
        for k in keys {
            use std::hash::Hash;
            format!("{k:x} {:?} {:?}", a.summaries[k], a.facts.get(k)).hash(&mut h);
        }
        use std::hash::Hasher;
        eprintln!("final digest {:x}", h.finish());
    }
    if timing {
        eprintln!(
            "analysis: {} functions worked out again for what callers pass, {:.2}s",
            n.unwrap_or(0),
            t0.elapsed().as_secs_f64()
        );
    }
    drop(ctxs);
    ctx.known_mut().clear();
    ctx.summaries.borrow_mut().clear();
    // (The strings the code builds, from the functions as lifted, before
    // they are let go: the strings list lifted them all again.
    // `KIRE_BUILT_IN_ANALYSIS_OFF`: as before change 446.)
    if !crate::switches::on("KIRE_BUILT_IN_ANALYSIS_OFF") {
        let lifted = std::mem::take(&mut *ctx.lifted_mut());
        let _s = crate::progress::step("strings the code builds, from the functions lifted");
        a.built = Some(super::built_from_lifted(obj, ctx, lifted));
    }
    ctx.lifted_mut().clear();
    ctx.keep_lifted.set(false);
    // The results' types again, as `reanalyze` works them out after its
    // worklist: the functions worked out again for their callers lost
    // theirs (the analysis after a change found 36 more `void*` results
    // in the AROS program, and dropped their callers' kept code).
    if !crate::switches::on("KIRE_FINAL_RESULTS_OFF") {
        let facts: HashMap<u64, &Facts> = a.facts.iter().map(|(k, v)| (*k, v)).collect();
        let mut sums = a.summaries.clone();
        int_results(ctx, &setup, &facts, &mut sums);
        if !crate::switches::on("KIRE_RET_PTR_OFF") {
            pointer_results(ctx, &setup, &facts, &mut sums);
        }
        drop(facts);
        a.summaries = sums;
    }
    this_globals(&mut a);
    caller_names(&mut a);
    a.structs = recover_structs(ctx, &a.summaries, &a.facts, keep, &a.tables);
    if timing {
        eprintln!(
            "analysis: {} structs recovered, {:.2}s",
            a.structs.anchors.len(),
            t0.elapsed().as_secs_f64()
        );
    }
    a
}

/// Parameters named by their callers (`Summary::names_down`; change 932,
/// `KIRE_CALLER_NAMES_OFF`): where nothing else names one, the name more
/// than half of its callers give what they pass there, each caller
/// counted once. A caller passing
/// its own parameter on gives that parameter's name, its callers' in
/// turn: worked through until nothing changes (a chain of functions
/// passing it down).
fn caller_names(a: &mut Analysis) {
    for s in a.summaries.values_mut() {
        s.names_down.clear();
    }
    if crate::switches::on("KIRE_CALLER_NAMES_OFF") {
        return;
    }
    let callers = callers_of(a);
    let mut ts: Vec<u64> = a.summaries.keys().copied().collect();
    ts.sort_unstable();
    // (At most so many rounds: each takes the names one call further.)
    for _ in 0..16 {
        let mut found: Vec<(u64, usize, String)> = Vec::new();
        for &t in &ts {
            let Some(us) = callers.get(&t) else { continue };
            let s = &a.summaries[&t];
            // k -> name -> callers
            let mut votes: HashMap<usize, HashMap<String, usize>> = HashMap::default();
            for u in us {
                let Some(f) = a.facts.get(u) else { continue };
                // (Its name for each argument, if every call of it here
                // gives the same: `sub_1240(printer)` and `sub_1240(counter)`
                // name nothing.)
                let mut gave: HashMap<usize, Option<String>> = HashMap::default();
                for (c, k, n) in &f.arg_names {
                    if *c != t {
                        continue;
                    }
                    let n = match n {
                        ArgName::Name(n) => Some(n.clone()),
                        ArgName::Param(i) => a.summaries.get(u).and_then(|su| {
                            let i = *i as usize;
                            su.param_names
                                .get(i)
                                .cloned()
                                .flatten()
                                .or_else(|| su.names_down.get(i).cloned().flatten())
                        }),
                        ArgName::Other => None,
                    };
                    match gave.entry(*k as usize) {
                        std::collections::hash_map::Entry::Vacant(e) => {
                            e.insert(n);
                        }
                        std::collections::hash_map::Entry::Occupied(mut e) => {
                            if *e.get() != n {
                                e.insert(None);
                            }
                        }
                    }
                }
                for (k, n) in gave {
                    if let Some(n) = n {
                        *votes.entry(k).or_default().entry(n).or_default() += 1;
                    }
                }
            }
            // (Callers that pass something it can't name count against:
            // `file` from one of `lua_getfield`'s thirty callers, the
            // others passing strings, isn't what it is.)
            let all = us.iter().filter(|u| a.facts.contains_key(u)).count();
            for (k, names) in votes {
                if k >= s.args
                    || s.param_names.get(k).is_some_and(Option::is_some)
                    || s.names_down.get(k).is_some_and(Option::is_some)
                {
                    continue;
                }
                let mut best: Vec<(&String, &usize)> = names.iter().collect();
                best.sort_by(|x, y| y.1.cmp(x.1).then(x.0.cmp(y.0)));
                if let Some((n, c)) = best.first()
                    && **c * 2 > all
                {
                    found.push((t, k, (*n).clone()));
                }
            }
        }
        if found.is_empty() {
            break;
        }
        for (t, k, n) in found {
            let s = a.summaries.get_mut(&t).expect("listed");
            if s.names_down.len() <= k {
                s.names_down.resize(k + 1, None);
            }
            s.names_down[k] = Some(n);
        }
    }
}

/// The global object each function is always passed as its first argument:
/// every caller passes it (only it) there (`Loader_Extract(&g_loader)`).
fn this_globals(a: &mut Analysis) {
    if crate::switches::on("KIRE_GLOBAL_THIS_OFF") {
        return;
    }
    let callers = callers_of(a);
    for (f, s) in a.summaries.iter_mut() {
        s.this_global = None;
        let Some(us) = callers.get(f) else { continue };
        let mut g = None;
        let mut ok = !us.is_empty();
        for u in us {
            let Some(fx) = a.facts.get(u) else {
                ok = false;
                break;
            };
            let mut seen = false;
            for (c, k, h) in &fx.hints {
                if c != f || *k != 0 {
                    continue;
                }
                match h {
                    ArgHint::Global(x) if g.is_none_or(|y| y == *x) => {
                        g = Some(*x);
                        seen = true;
                    }
                    _ => ok = false,
                }
            }
            ok &= seen;
            if !ok {
                break;
            }
        }
        if ok {
            s.this_global = g;
        }
    }
}

/// A pointer to a struct (or class) declared: `DateTime *`.
/// Functions without a prototype whose callers read only the low 32 bits
/// of the integer register they return (`call f; test eax, eax`): an
/// `int`, as they are given (`ret_bits` 32); only its low byte, a byte (8). A result passed on as a
/// caller's own is read as the caller's is; one a function others may
/// call too (exported, passed as a pointer) needs three callers here.
fn int_results(
    ctx: &Ctx,
    setup: &Setup,
    facts: &HashMap<u64, &Facts>,
    sums: &mut HashMap<u64, Summary>,
) {
    // How many functions call each.
    let mut caller_count: HashMap<u64, usize> = HashMap::default();
    for f in facts.values() {
        let mut cs = f.calls.clone();
        cs.sort_unstable();
        cs.dedup();
        for t in cs {
            *caller_count.entry(t).or_default() += 1;
        }
    }
    if crate::switches::on("KIRE_RET_INT_OFF") {
        return;
    }
    let Some(int) = setup.int else { return };
    let mut bytes: HashMap<u64, u8> = HashMap::default();
    for f in facts.values() {
        for &(c, w) in &f.read_bytes {
            let e = bytes.entry(c).or_default();
            *e = (*e).max(w);
        }
    }
    let protos = ctx.protos.borrow();
    let own = |t: &u64, bytes: &HashMap<u64, u8>| -> u8 {
        if let Some(p) = protos.get(t) {
            return if matches!(p.ret.size, 1..=4) { 4 } else { 8 };
        }
        if setup.keep.contains(t) {
            return 8;
        }
        bytes.get(t).copied().unwrap_or(0)
    };
    for _ in 0..8 {
        let mut changed = false;
        for (t, f) in facts {
            let w = own(t, &bytes);
            for &c in &f.passes_on {
                let e = bytes.entry(c).or_default();
                if w > *e {
                    *e = w;
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
    for (t, s) in sums.iter_mut() {
        if s.ret == Some(int)
            && s.ret2.is_none()
            && s.ret_bits.is_none()
            && !protos.contains_key(t)
            && (!setup.keep.contains(t) || caller_count.get(t).copied().unwrap_or(0) >= 3)
            && bytes.get(t).is_some_and(|&b| (1..=4).contains(&b))
            // (Not a pointer its own code returns: `memcpy`'s copy, read
            // as 32 bits only by callers that test it.)
            && (crate::switches::on("KIRE_RET_PTR_COPIES_OFF")
                || !s
                    .ret_type
                    .as_ref()
                    .is_some_and(|x| x.kind == super::proto::TKind::Pointer))
        {
            // (Only its low byte, `test al, al`: a `bool`'s.)
            s.ret_bits = Some(if bytes.get(t) == Some(&1) { 8 } else { 32 });
        }
    }
}

/// Functions without a prototype whose callers use their result as a
/// pointer (see `result_hints`): they return one, of the type the
/// parameters it is passed for agree on (`const char*`), else `void*`.
fn pointer_results(
    ctx: &Ctx,
    setup: &Setup,
    facts: &HashMap<u64, &Facts>,
    sums: &mut HashMap<u64, Summary>,
) {
    use super::proto::TKind;
    let Some(int) = setup.int else { return };
    let mut hints: HashMap<u64, Vec<&CType>> = HashMap::default();
    for f in facts.values() {
        for (c, t) in &f.ret_hints {
            hints.entry(*c).or_default().push(t);
        }
    }
    let protos = ctx.protos.borrow();
    let ptr = ctx.ptr;
    for (t, s) in sums.iter_mut() {
        let Some(hs) = hints.get(t) else { continue };
        if s.ret != Some(int)
            || s.ret2.is_some()
            || s.ret_bits.is_some()
            || protos.contains_key(t)
            // (A `void *` the code gives, callers using it as a typed
            // pointer: theirs, below.)
            || s.ret_type.as_ref().is_some_and(|x| {
                x.kind == TKind::Pointer
                    && (crate::switches::on("KIRE_RET_PTR_COPIES_OFF")
                        || x.pointee.as_ref().is_some_and(|p| p.kind != TKind::Void))
            })
        {
            continue;
        }
        let void = |x: &CType| x.pointee.as_ref().is_none_or(|p| p.kind == TKind::Void);
        let bare = |x: &CType| x.text.replace("const ", "").replace(' ', "");
        let typed: Vec<&CType> = hs.iter().copied().filter(|x| !void(x)).collect();
        let pick = match typed.first() {
            Some(first) if typed.iter().all(|x| bare(x) == bare(first)) => {
                // (`char*` where some caller passes it for one: the
                // pointer is written through.)
                typed
                    .iter()
                    .find(|x| !x.text.contains("const"))
                    .copied()
                    .unwrap_or(first)
                    .clone()
            }
            // (Callers that don't agree: what the code says, if it says.)
            _ if s.ret_type.is_some() => continue,
            _ => super::proto::pointer_to(super::proto::base_type("void", ptr), ptr),
        };
        // (Over a `void *` the code gives, only a struct pointer or text
        // written through: callers reading 8 bytes through it, OpenSSL's
        // `PBEPARAM_it()` table, say less.)
        if s.ret_type.is_some()
            && !(pick.text == "char*"
                || pick
                    .pointee
                    .as_ref()
                    .is_some_and(|p| p.kind == TKind::Aggregate))
        {
            continue;
        }
        s.ret_type = Some(pick);
    }
}

fn points_to_record(t: &CType) -> bool {
    t.kind == super::proto::TKind::Pointer
        && t.pointee
            .as_ref()
            .is_some_and(|x| x.kind == super::proto::TKind::Aggregate)
}

/// A virtual method's `this` points to its class: the functions in the
/// vtables (those RTTI names, and those of classes without, as stored by
/// constructors) whose first parameter is `this` (in ecx for 32-bit
/// Windows, else the first argument).
fn methods_this(
    ctx: &Ctx,
    summaries: &HashMap<u64, Summary>,
    ptrs: &mut HashMap<u64, super::structs::PtrFacts>,
) {
    use super::structs::{Base, Path};
    let mut vtables = ctx.types.borrow().vtables.clone();
    let mut slots: HashMap<String, u32> = HashMap::default();
    for f in ptrs.values() {
        for (_, c, n) in &f.vt {
            let e = slots.entry(c.clone()).or_insert(0);
            *e = (*e).max(*n);
            if let Some(a) = super::unnamed_class_vtable(c) {
                vtables.entry(a).or_insert((c.clone(), 0));
            }
        }
    }
    if vtables.is_empty() {
        return;
    }
    for (m, (class, _)) in ctx.methods_in(&vtables) {
        let Some(s) = summaries.get(&m) else { continue };
        let this = if ctx.ptr == 4 && ctx.pe {
            s.regs.first() == Some(&super::x86::RCX)
        } else if ctx.ptr == 4 && ctx.x86 {
            s.regs.is_empty()
        } else {
            s.args >= 1
        };
        if !this {
            continue;
        }
        let Some(f) = ptrs.get_mut(&m) else { continue };
        let p = Path::of(Base::Param(0));
        if !f.vt.iter().any(|x| x.0 == p) {
            let n = slots.get(&class).copied().unwrap_or(0);
            f.vt.push((p, class, n));
        }
    }
}

/// Columns of tables of records in the binary's data: arrays whose
/// elements are bigger than a pointer, the same field of each holding a
/// function or nothing (SQLite's `FuncDef` tables, `xSFunc` and the
/// others, which clang had stepped through inlined, at a fixed address,
/// so no array was passed with its length, change 688). Each column's
/// functions, four elements at least. The stride taken is the one giving
/// the column the most functions; a plain array of pointers (the most
/// one pointer apart: `sqlite3Apis`, a vtable) gives none. Change 880,
/// `KIRE_DATA_TABLES_OFF`.
pub fn table_columns(obj: &Obj, ctx: &Ctx, funcs: &[(u64, u64)]) -> Vec<Vec<u64>> {
    if crate::switches::on("KIRE_DATA_TABLES_OFF") {
        return Vec::new();
    }
    let full = ctx.ptr as u64;
    let starts: HashSet<u64> = funcs.iter().map(|f| f.0).collect();
    // (Each aligned word of the data that is a function's address, by
    // address, and the words that are zero.)
    let mut fp: std::collections::BTreeMap<u64, u64> = Default::default();
    let mut zero: HashSet<u64> = HashSet::default();
    for s in &obj.sections {
        // (Not the loader's tables: a RELATIVE relocation's addend, a
        // symbol's value, every 24 bytes, are functions too.)
        const LOADERS: [&str; 22] = [
            ".got", ".rel", ".dyn", ".gnu", ".hash", ".eh_frame", ".note", ".init_array", ".fini_array",
            ".preinit_array", ".ctors", ".dtors", ".gcc_except_table", ".interp", ".symtab", ".strtab",
            ".reloc", ".pdata", ".xdata", ".idata", ".edata", ".ARM.",
        ];
        if !s.alloc
            || !s.contents
            || s.code
            || s.data.is_empty()
            || LOADERS.iter().any(|l| s.name.starts_with(l))
            || s.name.starts_with("__la_symbol_ptr")
            || s.name.starts_with("__nl_symbol_ptr")
            || s.name.starts_with("__got")
        {
            continue;
        }
        let Some(b) = (ctx.read)(s.vma, s.data.len()) else { continue };
        let first = s.vma.next_multiple_of(full);
        let mut a = first;
        while a + full <= s.vma + b.len() as u64 {
            let o = (a - s.vma) as usize;
            let mut v = super::read_ptr_endian(&b[o..o + full as usize], full, ctx.is_big_endian());
            if ctx.arm32 {
                v &= !1;
            }
            if v == 0 {
                zero.insert(a);
            } else if starts.contains(&v) {
                fp.insert(a, v);
            }
            a += full;
        }
    }
    let at = |a: u64| -> Option<Option<u64>> {
        match fp.get(&a) {
            Some(&v) => Some(Some(v)),
            None if zero.contains(&a) => Some(None),
            None => None,
        }
    };
    // (A column: from `a`, both ways, while each element's field holds a
    // function or nothing, and the element's other fields agree with the
    // ones before, a field holding a function in one holding no other
    // number in another: a table next to another of another type ends
    // there. Its first and last hold a function.)
    let column = |a: u64, s: u64| -> Vec<u64> {
        const MOST: u64 = 0x4000;
        let words = (s / full) as usize;
        // (What each field has held: a function, another number.)
        let mut seen = vec![(false, false); words];
        let agrees = |e: u64, seen: &mut Vec<(bool, bool)>| -> bool {
            let kinds: Vec<(bool, bool)> = (0..words)
                .map(|k| {
                    let x = e + k as u64 * full;
                    (fp.contains_key(&x), !fp.contains_key(&x) && !zero.contains(&x))
                })
                .collect();
            if kinds.iter().zip(seen.iter()).any(|(k, s)| (k.0 && s.1) || (k.1 && s.0)) {
                return false;
            }
            for (s, k) in seen.iter_mut().zip(kinds) {
                s.0 |= k.0;
                s.1 |= k.1;
            }
            true
        };
        agrees(a, &mut seen);
        let mut lo = a;
        let mut k = 0;
        while k < MOST && lo >= s && at(lo - s).is_some() && agrees(lo - s, &mut seen) {
            lo -= s;
            k += 1;
        }
        let mut hi = a;
        k = 0;
        while k < MOST && at(hi + s).is_some() && agrees(hi + s, &mut seen) {
            hi += s;
            k += 1;
        }
        while lo < a && !fp.contains_key(&lo) {
            lo += s;
        }
        while hi > a && !fp.contains_key(&hi) {
            hi -= s;
        }
        (0..=(hi - lo) / s).map(|i| lo + i * s).collect()
    };
    let mut used: HashSet<u64> = HashSet::default();
    let mut out = Vec::new();
    for &a in fp.keys() {
        if used.contains(&a) {
            continue;
        }
        // (The most functions, then the fewest empty fields: `{ 0, f }`
        // records are 16 bytes apart, not a pointer array with holes.)
        let mut best: Option<((usize, usize), u64, Vec<u64>)> = None;
        let mut s = full;
        while s <= 0x200 {
            let c = column(a, s);
            let n = c.iter().filter(|x| fp.contains_key(x)).count();
            let score = (n, usize::MAX - (c.len() - n));
            if best.as_ref().is_none_or(|(b, ..)| score > *b) {
                best = Some((score, s, c));
            }
            s += full;
        }
        let Some((_, s, c)) = best else { continue };
        for &x in &c {
            if s == full || fp.contains_key(&x) {
                used.insert(x);
            }
        }
        if s == full || c.len() < 4 {
            continue;
        }
        let mut g: Vec<u64> = c.iter().filter_map(|x| fp.get(x).copied()).collect();
        g.sort_unstable();
        g.dedup();
        if g.len() >= 3 {
            out.push(g);
        }
    }
    out
}

/// Join the pointers of the whole program into structs (see `structs`),
/// from the facts of each function. The types prototypes and summaries
/// give pointers win. (None with `KIRE_NO_STRUCTS` set.)
pub fn recover_structs(
    ctx: &Ctx,
    summaries: &HashMap<u64, Summary>,
    facts: &HashMap<u64, Facts>,
    keep: &HashSet<u64>,
    tables: &[Vec<u64>],
) -> super::structs::Recovered {
    use super::structs::Node;
    if crate::switches::on("KIRE_NO_STRUCTS") {
        return Default::default();
    }
    let mut ptrs: HashMap<u64, super::structs::PtrFacts> = facts
        .iter()
        .filter(|(_, f)| !f.ptrs.is_empty())
        .map(|(t, f)| (*t, f.ptrs.clone()))
        .collect();
    methods_this(ctx, summaries, &mut ptrs);
    // Arrays of structs passed with their length (`sqlite3InsertBuiltinFuncs
    // (aBuiltinFunc, 72)`), which the function steps through (`p += 72`):
    // each element's functions in the element's fields, as the first's
    // (change 688, `KIRE_TABLE_ARRAYS_OFF`).
    if !crate::switches::on("KIRE_TABLE_ARRAYS_OFF") {
        use super::structs::Base;
        fn gcd(a: i64, b: i64) -> i64 {
            if b == 0 { a.abs() } else { gcd(b, a % b) }
        }
        let full = ctx.ptr as u64;
        let stride = |t: u64, k: u32| -> i64 {
            ptrs.get(&t).map_or(0, |x| {
                x.steps
                    .iter()
                    .filter(|(p, s)| matches!(p.base, Base::Param(i) if i == k) && p.derefs.is_empty() && *s > 0)
                    .fold(0, |a, (_, s)| gcd(a, *s))
            })
        };
        let mut add = Vec::new();
        for (f, x) in &ptrs {
            for (p, tab, counts) in &x.arrays {
                let Base::CallArg(t, k) = p.base else { continue };
                let s = stride(t, k);
                // (One number beside it: which is the length otherwise
                // isn't known.)
                let [n] = counts[..] else { continue };
                if s < 2 * full as i64 || s > 0x1000 || n * s as u64 > 0x10_0000 {
                    continue;
                }
                for e in 1..n {
                    for w in 0..s as u64 / full {
                        let a = tab + e * s as u64 + w * full;
                        let Some(b) = (ctx.read)(a, full as usize) else { continue };
                        // (In the file's byte order: big-endian MIPS
                        // SQLite's `FuncDef` tables had read as no
                        // functions, change 887.)
                        let v = super::read_ptr_endian(&b, full, ctx.is_big_endian());
                        if v != 0 && (ctx.is_code)(v) {
                            add.push((*f, (p.clone(), (w * full) as i64, v)));
                        }
                    }
                }
            }
        }
        for (f, x) in add {
            if let Some(e) = ptrs.get_mut(&f)
                && !e.code.contains(&x)
            {
                e.code.push(x);
            }
        }
    }
    // A struct returned through memory the caller gives: the hidden
    // pointer's struct is the function's own, from what it stores, not
    // joined with what its callers pass (an element of their array, a
    // variable of theirs: OpenSSL's `OSSL_PARAM_construct_int` was given
    // `do_keyop`'s, bigger than the 40 bytes it stores, so it couldn't be
    // written as returning it; `KIRE_RET_MEM_OWN_STRUCT_OFF`: joined, as
    // before change 407).
    if !crate::switches::on("KIRE_RET_MEM_OWN_STRUCT_OFF") {
        use super::structs::{Base, Path};
        let hidden = |p: &Path| {
            p.derefs.is_empty()
                && matches!(p.base, Base::CallArg(t, 0) if summaries.get(&t).is_some_and(|s| s.ret_mem.is_some()))
        };
        // (But a function returning one that its hidden pointer is
        // passed on to returns, its own given to another's of the same
        // size, is of the other's struct: the same object. Without it,
        // having only that use, it had none, so wasn't written as
        // returning one either, and its calls passed the pointer, an
        // argument more; `KIRE_RET_MEM_CHAIN_OFF`: not joined.)
        let chain_on = !crate::switches::on("KIRE_RET_MEM_CHAIN_OFF");
        let size = |t: u64| summaries.get(&t).and_then(|s| s.ret_mem);
        for (&at, f) in ptrs.iter_mut() {
            // (Only for one that stores nothing through it itself: one
            // that does has a struct of its own, as big as it stores,
            // where the other's may be bigger, padded to its alignment.)
            let p0 = Path::of(Base::Param(0));
            let stores = f.access.iter().any(|(p, ..)| *p == p0);
            let own = size(at).filter(|_| chain_on && !stores);
            let chained = |a: &Path, b: &Path| {
                let passed_on = |x: &Path, y: &Path| {
                    x.derefs.is_empty()
                        && y.derefs.is_empty()
                        && x.base == Base::Param(0)
                        && matches!(y.base, Base::CallArg(t, 0) if own.is_some() && size(t) == own)
                };
                passed_on(a, b) || passed_on(b, a)
            };
            f.same.retain(|(a, b)| chained(a, b) || (!hidden(a) && !hidden(b)));
            f.weak.retain(|(a, b)| chained(a, b) || (!hidden(a) && !hidden(b)));
            f.inner.retain(|(a, _, b)| !hidden(a) && !hidden(b));
        }
    }
    let protos = ctx.protos.borrow();
    // A parameter or result a prototype declares as no struct pointer
    // (the C library's `char*` and `void*`: `strstr`, `memset`) joins
    // nothing: every string and buffer of the program passed to it was
    // one struct (Lua's strings, its `lua_State` and `Table` together
    // through such calls). Change 524, `KIRE_PLAIN_PARAMS_JOIN`.
    if !crate::switches::on("KIRE_PLAIN_PARAMS_JOIN") {
        use super::structs::{Base, Path};
        let mut found: HashMap<u64, Option<super::proto::Proto>> = HashMap::default();
        for f in ptrs.values() {
            for (a, b) in f.same.iter().chain(&f.weak) {
                for x in [a, b] {
                    if let Base::CallArg(t, _) | Base::CallRet(t) = x.base {
                        found.entry(t).or_insert_with(|| ctx.callee_proto(&super::ir::Callee::Addr(t)));
                    }
                }
            }
        }
        for &t in ptrs.keys() {
            found.entry(t).or_insert_with(|| ctx.callee_proto(&super::ir::Callee::Addr(t)));
        }
        let plain = |t: u64, k: Option<u32>| -> bool {
            found.get(&t).and_then(|p| p.as_ref()).is_some_and(|p| {
                let ty = match k {
                    Some(k) => p.params.get(k as usize).map(|x| &x.ty),
                    None => Some(&p.ret),
                };
                ty.is_some_and(|ty| !ty.is_void() && !points_to_record(ty))
            })
        };
        for (&at, f) in ptrs.iter_mut() {
            let cut = |x: &Path| {
                x.derefs.is_empty()
                    && match x.base {
                        Base::CallArg(t, k) => plain(t, Some(k)),
                        Base::CallRet(t) => plain(t, None),
                        Base::Param(k) => plain(at, Some(k)),
                        Base::Ret => plain(at, None),
                        _ => false,
                    }
            };
            f.same.retain(|(a, b)| !cut(a) && !cut(b));
            f.weak.retain(|(a, b)| !cut(a) && !cut(b));
            f.inner.retain(|(a, _, b)| !cut(a) && !cut(b));
        }
    }
    let known = |n: Node| -> Option<String> {
        let t = match n {
            Node::Param(f, k) => match protos.get(&f) {
                Some(p) => p.params.get(k as usize).map(|p| p.ty.clone()),
                None => summaries.get(&f)?.param_types.get(k as usize)?.clone(),
            },
            Node::Ret(f) => match protos.get(&f) {
                Some(p) => Some(p.ret.clone()),
                None => summaries.get(&f)?.ret_type.clone(),
            },
            _ => None,
        }?;
        points_to_record(&t).then_some(t.text)
    };
    let full = if ctx.ptr == 4 { 4 } else { 8 };
    // Classes RTTI or debug information gives a base at their start (a
    // `base_Shape` member at 0): the hierarchy, for pointers to a base.
    let mut bases = std::collections::BTreeMap::new();
    {
        let env = ctx.types.borrow();
        for name in env.records.keys() {
            if let Some(b) = env.base_at_start(name) {
                bases.insert(name.clone(), b);
            }
        }
    }
    // The methods of C++ classes (their mangled names, and one parameter
    // more than they declare): the class their `this` is of.
    let mangled = ctx.mangled.get();
    let env_records: std::collections::HashSet<String> =
        ctx.types.borrow().records.keys().cloned().collect();
    let this_class = |f: u64| -> Option<String> {
        // (Or a name given by hand as `Class::method`, the same as a
        // mangled method's for this: the Ardamax stub's
        // `CStreamDecompress::Init` and `::Run` share their object.)
        let by_hand = || -> Option<String> {
            if crate::switches::on("KIRE_THIS_BY_NAME_OFF") {
                return None;
            }
            // (Only a name the project's user gave: not Rust's
            // `<ignore::walk::DirEntry>::path` or a C++ namespace's
            // function, as their symbols name them.)
            if !ctx.hand_named.contains(&f) {
                return None;
            }
            let name = (ctx.name_at)(f)?;
            if name.contains(['(', ' ', '<']) {
                return None;
            }
            let (scope, method) = name.rsplit_once("::")?;
            let s = summaries.get(&f)?;
            let found = s.stack_args.unwrap_or(s.args)
                + s.regs.len()
                + if ctx.ptr == 4 { 0 } else { s.args };
            if scope.is_empty() || method.is_empty() || found == 0 || env_records.contains(scope) {
                return None;
            }
            Some(scope.to_string())
        };
        let from_symbol = || -> Option<String> {
            let mangled = mangled?;
            let sym = mangled.by_addr.get(&f)?;
            let s = summaries.get(&f)?;
            // (The parameters it reads: on 32-bit x86, its stack slots and
            // registers; elsewhere its argument registers and stack slots.)
            let found = if ctx.ptr == 4 {
                s.stack_args.unwrap_or(s.args) + s.regs.len()
            } else {
                s.args + s.stack_args.unwrap_or(0)
            };
            if !super::cpp_method(sym, found, mangled) {
                return None;
            }
            let d = crate::symbols::demangle_any(sym);
            let (scope, _, _) = super::method_scope(&d)?;
            // (A class run-time type information or debug information
            // describes is typed from there: its methods' `this` joined into a
            // struct of the program's own besides made tinyxml2's recompiled
            // code differ.)
            if env_records.contains(scope) {
                return None;
            }
            Some(scope.to_string())
        };
        from_symbol().or_else(by_hand)
    };
    // Build `(class_name, object_offset) -> Vec<slot_fn_addr>` from RTTI/debug
    // vtables and unnamed vtables discovered in `ptrs.vt`, so `recover_with`
    // can resolve virtual call sites into call-graph edges.
    let vtable_entries: HashMap<(String, i64), Vec<u64>> = {
        let mut all_vts = ctx.types.borrow().vtables.clone();
        for f in ptrs.values() {
            for (_, c, _) in &f.vt {
                if let Some(a) = super::unnamed_class_vtable(c) {
                    all_vts.entry(a).or_insert((c.clone(), 0));
                }
            }
        }
        let mut entries: HashMap<(String, i64), Vec<u64>> = HashMap::default();
        let ptr_sz = full as u64;
        for (&vt_addr, (class, obj_off)) in &all_vts {
            let mut slots = Vec::new();
            for k in 0..1024u64 {
                if k > 0 && all_vts.contains_key(&(vt_addr + k * ptr_sz)) {
                    break;
                }
                let Some(b) = (ctx.read)(vt_addr + k * ptr_sz, ptr_sz as usize) else {
                    break;
                };
                let a = super::read_ptr_endian(&b, ptr_sz, ctx.is_big_endian());
                if !(ctx.is_code)(a) {
                    break;
                }
                slots.push(a);
            }
            if !slots.is_empty() {
                entries
                    .entry((class.clone(), *obj_off))
                    .and_modify(|cur| {
                        if slots.len() > cur.len() {
                            *cur = slots.clone();
                        }
                    })
                    .or_insert(slots);
            }
        }
        entries
    };
    let mut r = super::structs::recover_with(
        &ptrs,
        &|t| (ctx.name_at)(t),
        &known,
        &bases,
        full,
        &this_class,
        &vtable_entries,
    );
    // Functions called only through fields that drop the result: not one
    // others may call from outside (exported, in a vtable), described by a
    // prototype, or whose result a direct caller reads or passes on.
    let read: HashSet<u64> = facts
        .values()
        .flat_map(|f| {
            f.reads
                .iter()
                .filter(|(_, r)| *r)
                .map(|(c, _)| *c)
                .chain(f.passes_on.iter().copied())
        })
        .collect();
    r.void_callbacks.retain(|g| {
        !keep.contains(g)
            && !protos.contains_key(g)
            && !read.contains(g)
            && summaries.get(g).is_some_and(|s| s.ret.is_some())
    });
    // Callbacks the calls through their fields pass more than they read:
    // as many, up to the argument registers (none on 32-bit x86, whose
    // arguments are on the stack), for one with no prototype.
    let regs: u32 = if ctx.x86 {
        match (ctx.ptr, ctx.pe) {
            (4, _) => 0,
            (_, true) => 4,
            _ => 6,
        }
    } else if ctx.arm32 || ctx.mips.is_some() {
        4
    } else {
        8
    };
    // Functions stored in one field of a type: as many as the one that
    // reads the most (`memdbDlClose` forwarding `pHandle` unseen, as
    // `unixDlClose` reads it), where their fields are never called
    // through (SQLite's `xDlClose` with `SQLITE_OMIT_LOAD_EXTENSION`).
    // Change 687, `KIRE_STORED_TOGETHER_OFF`.
    let together = std::mem::take(&mut r.stored_together);
    let mut most: HashMap<u64, u32> = HashMap::default();
    let mut clash: std::collections::HashSet<u64> = Default::default();
    const FWD: u64 = 1 << 63;
    for group in &together {
        let reads = |g: &u64| -> Option<u32> {
            let s = summaries.get(g)?;
            (!s.variadic && !protos.contains_key(g)).then_some(s.args as u32)
        };
        // What the others read (a forwarder reads fewer): what most of
        // them read, two or more and no other count as often (some read
        // more than they take: MSVC ARM64 Lua's library functions, seven
        // for a few, had made all of their tables' seven), or the one's
        // when only one says.
        let votes: Vec<u32> = group.iter().filter(|g| *g & FWD == 0).filter_map(reads).collect();
        let m = if votes.len() == 1 {
            votes[0]
        } else {
            let times = |x: u32| votes.iter().filter(|&&y| y == x).count();
            let Some(&m) = votes.iter().max_by_key(|&&x| (times(x), x)) else { continue };
            if times(m) < 2 || votes.iter().any(|&x| x != m && times(x) == times(m)) {
                continue;
            }
            m
        };
        for g in group {
            let g = g & !FWD;
            match most.insert(g, m) {
                Some(x) if x != m => {
                    clash.insert(g);
                }
                _ => {}
            }
        }
    }
    // Functions stored in one field of a type return what the field's type
    // says, the same for all: where two, and one in twenty, of three or
    // more give no result by their own code (the register not set on every path, or
    // dropped by its callers), none does (SQLite's `xSFunc`s: `countStep`, `absFunc`
    // returned what their last call had left). Not one a direct caller
    // reads the result of, nor one with a prototype. Change 704,
    // `KIRE_VOID_TOGETHER_OFF`.
    if !crate::switches::on("KIRE_VOID_TOGETHER_OFF") {
        let n = together.len();
        for (i, group) in together.iter().chain(tables).enumerate() {
            if group.len() < 3 {
                continue;
            }
            let voids = group
                .iter()
                .filter(|g| *g & FWD == 0)
                .filter(|g| {
                    summaries.get(g).is_some_and(|s| s.ret.is_none() && !s.noreturn) && !protos.contains_key(g)
                })
                .count();
            // (Two, and one in twenty at least: one void may be the
            // decompiler's mistake, Lua's `io_close` among the first
            // functions of the library's 15 `luaL_Reg` tables, made void
            // by the function it jumps on to.)
            if voids < 2 || voids * 20 < group.len() {
                continue;
            }
            // (A column of a table in the data, one in six and three at
            // least: Lua's `luaL_Reg` tables, the `io` library's next to
            // the file methods', had two of twenty made void by what they
            // jump on to; SQLite's `FuncDef` columns one in six at least.)
            if i >= n && (voids < 3 || voids * 6 < group.len()) {
                continue;
            }
            // (And most of them reading as many arguments: one field's
            // functions are of one type, where OpenSSL's `OSSL_DISPATCH`
            // tables keep functions of every type as `void (*)(void)`, a
            // number beside each saying which.)
            if i >= n {
                let mut by: HashMap<usize, usize> = HashMap::default();
                for g in group {
                    if let Some(s) = summaries.get(g) {
                        *by.entry(s.args).or_default() += 1;
                    }
                }
                let most = by.values().copied().max().unwrap_or(0);
                if most * 2 <= group.len() {
                    continue;
                }
            }
            for g in group {
                let g = g & !FWD;
                if !keep.contains(&g)
                    && !protos.contains_key(&g)
                    && !read.contains(&g)
                    && summaries.get(&g).is_some_and(|s| s.ret.is_some())
                    && !r.void_callbacks.contains(&g)
                {
                    r.void_callbacks.push(g);
                }
            }
        }
    }
    for (g, m) in most {
        if clash.contains(&g) {
            continue;
        }
        match r.callback_args.iter_mut().find(|(x, _)| *x == g) {
            Some(e) => e.1 = e.1.max(m),
            None => r.callback_args.push((g, m)),
        }
    }
    r.callback_args.sort();
    r.callback_args = r
        .callback_args
        .iter()
        .map(|&(g, n)| (g, n.min(regs)))
        .filter(|(g, n)| {
            !protos.contains_key(g) && summaries.get(g).is_some_and(|s| !s.variadic && (s.args as u32) < *n)
        })
        .collect();
    r
}

/// Recovered structs into the context's types, and into the summaries:
/// the type of each parameter and result of one that has none better
/// (no prototype, no type of a struct already, not a string).
pub fn apply_structs(
    ctx: &Ctx,
    summaries: &mut HashMap<u64, Summary>,
    r: &super::structs::Recovered,
) {
    // Callbacks whose calls all drop the result: none.
    for g in &r.void_callbacks {
        if let Some(s) = summaries.get_mut(g)
            && !ctx.protos.borrow().contains_key(g)
        {
            s.ret = None;
            s.ret2 = None;
            s.ret_type = None;
        }
    }
    // Callbacks taking what the calls through their fields pass: the
    // ones their code doesn't read, unread (change 632,
    // `KIRE_CALLBACK_ARGS_OFF`).
    if !crate::switches::on("KIRE_CALLBACK_ARGS_OFF") {
        for &(g, n) in &r.callback_args {
            let n = n as usize;
            if let Some(s) = summaries.get_mut(&g)
                && !ctx.protos.borrow().contains_key(&g)
                && !s.variadic
                && s.args < n
            {
                s.unread.extend((s.args..n).map(|k| k as u8));
                s.args = n;
            }
        }
    }
    if r.params.is_empty() && r.rets.is_empty() && r.decls.is_empty() && r.vtables.is_empty() {
        return;
    }
    let env = ctx.types.borrow().clone();
    // (Kept from the last context set up from the same declarations and
    // structs: `Ctx::types_memo`.)
    let kept = ctx
        .types_memo
        .as_ref()
        .and_then(|m| m.lock().ok().and_then(|k| k.clone()))
        .filter(|_| !r.decls.is_empty());
    if let Some(all) = kept {
        *ctx.types.borrow_mut() = all;
    } else if !r.decls.is_empty() {
        let (mut mine, _) = super::ctypes::parse_header(&r.decls, ctx.abi, &env);
        // A C++ class's struct is the class (`this` in its methods). One
        // RTTI names has only its vtable pointer and bases there (RTTI
        // doesn't give the members): with the members the code uses after
        // them.
        let mut completed = Vec::new();
        for (name, class) in &r.classes {
            let Some(rec) = mine.records.get(&format!("struct {name}")).cloned() else {
                continue;
            };
            match env.records.get(class) {
                None => {}
                Some(x) if x.fields.is_empty() => {}
                Some(x) if x.layout_unknown() => {
                    let end = x
                        .fields
                        .iter()
                        .map(|f| f.offset + f.ty.size.max(1))
                        .max()
                        .unwrap_or(0);
                    let mut fields = x.fields.clone();
                    fields.extend(rec.fields.iter().filter(|f| f.offset >= end).cloned());
                    completed.push(super::ctypes::Record {
                        name: class.clone(),
                        size: x.size.max(rec.size),
                        align: x.align.max(rec.align),
                        union: false,
                        fields,
                        incomplete: false,
                    });
                    continue;
                }
                Some(_) => continue,
            }
            mine.records.insert(
                class.clone(),
                super::ctypes::Record {
                    name: class.clone(),
                    ..rec
                },
            );
        }
        // Declared types (the project's, debug information) win.
        let mut all = mine;
        all.extend(&env);
        let any = !completed.is_empty();
        for rec in completed {
            all.records.insert(rec.name.clone(), rec);
        }
        if any && !crate::switches::on("KIRE_CLASS_SIZES_KEPT") {
            bases_completed(&mut all, ctx.abi);
        }
        // Classes known by their vtables only (no RTTI): the vtables, so
        // virtual methods take `this` and calls through them are named.
        for (&a, class) in &r.vtables {
            all.vtables.entry(a).or_insert_with(|| (class.clone(), 0));
        }
        let all = std::sync::Arc::new(all);
        if let Some(m) = &ctx.types_memo
            && let Ok(mut k) = m.lock()
        {
            *k = Some(all.clone());
        }
        *ctx.types.borrow_mut() = all;
    }
    let env = ctx.types.borrow().clone();
    let protos = ctx.protos.borrow();
    let mut parsed: HashMap<String, Option<CType>> = HashMap::default();
    let mut ty = |text: &str| -> Option<CType> {
        parsed
            .entry(text.to_string())
            .or_insert_with(|| env.parse_type(text, ctx.abi))
            .clone()
    };
    // (A class completed above, which a type given before it is known by
    // its vtable pointers' size: `this` had been stepped by 16 bytes,
    // `this[1].base_IRegistryHub.vptr` for a member at 16. Change 1016,
    // `KIRE_CLASS_SIZES_KEPT`.)
    if !crate::switches::on("KIRE_CLASS_SIZES_KEPT") {
        for s in summaries.values_mut() {
            for t in s.param_types.iter_mut().chain([&mut s.ret_type]) {
                if let Some(x) = t
                    && let Some(p) = &x.pointee
                    && let Some(r) = env.record_of(p)
                    && p.size > 0
                    && r.size > p.size
                    && laid_out_as_said(&env, r)
                    && let Some(new) = ty(&x.text)
                {
                    *t = Some(new);
                }
            }
        }
    }
    // What a pointer's type says less than a struct's.
    // (`void *`, `int64_t *`: not `char *`, a string.)
    let weaker = |t: &Option<CType>| match t {
        None => true,
        Some(t) => {
            use super::proto::TKind;
            t.kind == TKind::Pointer
                && t.pointee.as_ref().is_none_or(|x| {
                    x.kind == TKind::Void
                        || (matches!(x.kind, TKind::Int | TKind::Uint) && !x.text.contains("char"))
                        // (`void**`: what it points at only known to be a
                        // pointer.)
                        || (x.kind == TKind::Pointer
                            && x.pointee.as_ref().is_none_or(|y| y.kind == TKind::Void))
                })
        }
    };
    let mut ps: Vec<_> = r.params.iter().collect();
    ps.sort();
    if crate::switches::on("KIRE_STRUCTS_DEBUG") {
        for ((f, k), text) in &ps {
            eprintln!("param {f:x} {k}: {text}");
        }
    }
    for ((f, k), text) in ps {
        if protos.contains_key(f) {
            continue;
        }
        let Some(s) = summaries.get_mut(f) else {
            continue;
        };
        let Some(slot) = s.param_types.get_mut(*k as usize) else {
            continue;
        };
        // (Or a class whose base this is: a function objects of several
        // classes reach takes their base, whatever one caller passes.)
        if let Some(t) = ty(text)
            && (weaker(slot) || slot.as_ref().is_some_and(|s| widens_to_base(&env, s, &t)))
        {
            *slot = Some(t);
        }
    }
    // Local pointers' structs: for the variables the decompiled code
    // makes of them (change 535).
    {
        let mut lt = ctx.local_types.borrow_mut();
        lt.clear();
        // (An instruction in two functions, given two types: neither.)
        let mut two: HashSet<u64> = HashSet::default();
        for ((_, a), text) in &r.locals {
            if let Some(t) = ty(text) {
                if lt.get(a).is_some_and(|x| x.text != t.text) {
                    two.insert(*a);
                }
                lt.insert(*a, t);
            }
        }
        for a in two {
            lt.remove(&a);
        }
    }
    let mut rs: Vec<_> = r.rets.iter().collect();
    rs.sort();
    for (f, text) in rs {
        if protos.contains_key(f) {
            continue;
        }
        let Some(s) = summaries.get_mut(f) else {
            continue;
        };
        if s.ret.is_some()
            && weaker(&s.ret_type)
            && let Some(t) = ty(text)
            // (A pointer the code gives stays one.)
            && (t.kind == super::proto::TKind::Pointer
                || s.ret_type.as_ref().is_none_or(|x| x.kind != super::proto::TKind::Pointer))
        {
            s.ret_type = Some(t);
        }
    }
    drop(protos);
    ctx.summaries.borrow_mut().clear();
}

/// The bases of classes, which may have been completed with members (as
/// may theirs, a level up): at their size now, the members both had left to the base
/// (`this->base_Case.f_8`). A base was still its vtable pointer's 8 bytes
/// in the class's own layout, and the C's struct had all after it moved.
/// Not where the base would run into another. Change 1016,
/// `KIRE_CLASS_SIZES_KEPT`.
fn bases_completed(env: &mut super::ctypes::TypeEnv, abi: super::ctypes::Abi) {
    let mut names: Vec<String> = env
        .records
        .iter()
        .filter(|(_, r)| !r.union && r.fields.iter().any(|f| f.name.starts_with("base_")))
        .map(|(n, _)| n.clone())
        .collect();
    names.sort();
    for _ in 0..8 {
        let mut any = false;
        for n in &names {
            let Some(mut rec) = env.records.get(n).cloned() else { continue };
            let mut k = 0;
            while k < rec.fields.len() {
                let f = rec.fields[k].clone();
                let grown = f.name.starts_with("base_")
                    && env.record_of(&f.ty).is_some_and(|r| r.size > f.ty.size && !r.incomplete);
                if grown
                    && let Some(t) = env.parse_type(&f.ty.text, abi)
                    && let (from, to) = (f.offset, f.offset + t.size)
                    && rec.fields.iter().enumerate().all(|(i, g)| {
                        i == k
                            || g.offset >= to
                            || g.offset + g.ty.size <= from
                            || g.offset > from && g.offset + g.ty.size <= to && !g.name.starts_with("base_") && !g.name.starts_with("vptr")
                    })
                {
                    rec.fields[k].ty = t;
                    let mut i = 0;
                    rec.fields.retain(|g| {
                        i += 1;
                        i == k + 1 || g.offset >= to || g.offset < from
                    });
                    rec.size = rec.size.max(to);
                    k = rec.fields.iter().position(|g| g.offset == from).unwrap_or(k);
                    any = true;
                }
                k += 1;
            }
            env.records.insert(n.clone(), rec);
        }
        if !any {
            break;
        }
    }
}

/// Is a class laid out as its members' types are?
fn laid_out_as_said(env: &super::ctypes::TypeEnv, r: &super::ctypes::Record) -> bool {
    r.fields.iter().all(|f| env.record_of(&f.ty).is_none_or(|q| q.size <= f.ty.size))
}

/// Is `new` a pointer to a base of the class `old` points to?
fn widens_to_base(env: &super::ctypes::TypeEnv, old: &CType, new: &CType) -> bool {
    let name = |t: &CType| -> Option<String> {
        let p = t.pointee.as_ref()?;
        let n = p.text.trim();
        let n = n
            .strip_prefix("struct ")
            .or_else(|| n.strip_prefix("class "))
            .unwrap_or(n);
        Some(n.trim().to_string())
    };
    match (name(old), name(new)) {
        (Some(o), Some(n)) => o != n && env.derives_from(&o, &n),
        _ => false,
    }
}

/// The functions at least half of whose callers read a second result.
/// (One caller alone isn't enough: optimized code may read a register a
/// call changed where the value doesn't matter.)
fn pairs_of<'f>(facts: impl Iterator<Item = &'f Facts> + Clone) -> HashSet<u64> {
    most_callers(facts, |f| &f.pairs)
}

/// The functions some caller reads a result of they seemed not to have.
/// (rax, unlike rdx, is rarely left to be read where it doesn't matter.)
/// How many arguments the callers of a function that passes on what came
/// in through a pointer say it takes (its own code can't: `jmp r9` with
/// rdi to r8 as they came, OpenSSL's EVP_PKEY_verify): the most argument
/// registers that nine in ten of its calls set, at least three calls, when
/// that is more than it reads itself. And the most that nine in ten of
/// them set at most, at least one, when that is fewer than
/// it reads itself (its own code reads registers one path passes on as
/// they came: `sqlite3_free` on 32-bit ARM, r1 and r2 written on the other
/// path to the same pointer's call, for counters). The second also for a function
/// that calls through a pointer, not last (OpenSSL's `EVP_MAC_CTX_free`,
/// rsi and rdx counted as passed on to `ctx->meth->freectx`).
pub(crate) fn passed_on<'f>(
    funcs: impl Iterator<Item = (u64, &'f Summary, &'f Facts)> + Clone,
) -> (HashMap<u64, usize>, HashMap<u64, usize>) {
    // (A function that calls through a pointer, not last, only ever
    // fewer: what it doesn't set before such a call is only what came in,
    // if anything.)
    let open: HashMap<u64, usize> = funcs
        .clone()
        .filter(|(_, _, f)| f.open || f.open_call)
        .map(|(a, s, _)| (a, s.args))
        .collect();
    let jumps: HashSet<u64> = funcs.clone().filter(|(_, _, f)| f.open).map(|(a, ..)| a).collect();
    // (Any other function, not variadic, for more: parameters its code
    // never reads after the last it does, which its callers set all the
    // same: OpenSSL's `BIO_socket(domain, socktype, protocol, options)`
    // reads three; since change 415, `KIRE_UNUSED_PARAMS_OFF`: not.)
    // (Since change 767 also one calling through a pointer, not last,
    // for more: what it doesn't set before that call is what came in,
    // passed on, SQLite's `btreeGetPage(pBt, pgno, ppPage, flags)` calling
    // `pPager->xGet(pPager, pgno, &pDbPage, flags)` with r3 as it came, its
    // calls "3 of 4" at c763, and `getAndInitPage`, `btreeGetUnusedPage`
    // passing it to it. `KIRE_PASSED_ON_CALLS_OFF`: not.)
    let calls_too = !crate::switches::on("KIRE_PASSED_ON_CALLS_OFF");
    let others: HashMap<u64, usize> = if crate::switches::on("KIRE_UNUSED_PARAMS_OFF") {
        HashMap::default()
    } else {
        funcs
            .clone()
            .filter(|(a, s, f)| {
                !f.open && (!f.open_call || calls_too) && !s.variadic && (!open.contains_key(a) || (calls_too && f.open_call))
            })
            .map(|(a, s, _)| (a, s.args))
            .collect()
    };
    let mut sites: HashMap<u64, Vec<u8>> = HashMap::default();
    let mut sites_more: HashMap<u64, Vec<u8>> = HashMap::default();
    // (For fewer, of one calling through a pointer, not a jump on: the
    // registers set fresh, not one used on the way and left, as SQLite's
    // 32-bit ARM `sqlite3Close` leaves r2 before `bl sqlite3VtabUnlock`,
    // `ldr r2, [r0, #24]; str r2, [r3]`: five of its thirteen calls set r2
    // or r3 so, and its `pVTab->pModule->xDisconnect(pVTab)` was given r1
    // and r2 as they came, "3 of 1" at c767, its callers' too. Change 769,
    // `KIRE_FEWER_FRESH_OFF`: all set.)
    let fewer_fresh = !crate::switches::on("KIRE_FEWER_FRESH_OFF");
    let mut sites_fresh: HashMap<u64, Vec<u8>> = HashMap::default();
    for (_, _, f) in funcs {
        if fewer_fresh {
            for &(t, n) in &f.sets_fresh {
                if open.contains_key(&t) && !jumps.contains(&t) {
                    sites_fresh.entry(t).or_default().push(n);
                }
            }
        }
        for &(t, n) in &f.sets {
            if open.contains_key(&t) {
                sites.entry(t).or_default().push(n);
            }
        }
        for &(t, n) in &f.sets_more {
            if open.contains_key(&t) {
                sites_more.entry(t).or_default().push(n);
            }
        }
        for &(t, n) in &f.sets_fresh {
            if others.contains_key(&t) {
                sites_more.entry(t).or_default().push(n);
            }
        }
    }
    let mut out = HashMap::default();
    let mut fewer = HashMap::default();
    for (t, ns) in &sites_more {
        let Some(&own) = others.get(t) else { continue };
        // (Nine in ten of at least three calls, none a jump on, setting
        // more than it reads.)
        if ns.len() < 3 {
            continue;
        }
        let mut ns = ns.clone();
        ns.sort_unstable();
        let n = ns[ns.len() / 10] as usize;
        if n > own {
            out.insert(*t, n);
        }
    }
    for (t, all) in &sites {
        // (Without tail calls when at least three others call it; else
        // all of them, as before.)
        let mut ns = match sites_more.get(t) {
            Some(m) if m.len() >= 3 => m.clone(),
            _ => all.clone(),
        };
        let t = *t;
        if ns.len() < 3 {
            continue;
        }
        ns.sort_unstable();
        // (The count at the tenth from the bottom: nine in ten set at
        // least that many.)
        let n = ns[ns.len() / 10] as usize;
        if n > open[&t] && jumps.contains(&t) {
            out.insert(t, n);
        }
    }
    for (t, mut ns) in sites {
        if let Some(m) = sites_fresh.get(&t)
            && m.len() >= 3
        {
            ns = m.clone();
        }
        if ns.len() < 3 {
            continue;
        }
        ns.sort_unstable();
        // (At the tenth from the top: nine in ten set at most that many.)
        let k = ns[(ns.len() * 9).div_ceil(10) - 1] as usize;
        if k >= 1 && k < open[&t] {
            fewer.insert(t, k);
        }
    }
    (out, fewer)
}

/// The functions some caller reads a result of they seemed not to have,
/// and those given one for that before (their callers' calls give a result
/// then, and say nothing more: the functions worked out again after the
/// rounds, for what their callers pass them, were `void` again, and the
/// callers read what nothing set. Change 1102,
/// `KIRE_RESULTS_READ_FORGOTTEN`).
fn needs_of<'f>(facts: impl Iterator<Item = (u64, &'f Facts)>) -> HashSet<u64> {
    facts
        .flat_map(|(t, f)| f.needs.iter().copied().chain(f.given.then_some(t)))
        .collect()
}

fn most_callers<'f>(
    facts: impl Iterator<Item = &'f Facts> + Clone,
    pick: impl Fn(&Facts) -> &Vec<u64>,
) -> HashSet<u64> {
    let mut readers: HashMap<u64, usize> = HashMap::default();
    for f in facts.clone() {
        for &t in pick(f) {
            *readers.entry(t).or_default() += 1;
        }
    }
    if readers.is_empty() {
        return HashSet::default();
    }
    let mut callers: HashMap<u64, usize> = HashMap::default();
    for f in facts {
        for c in &f.calls {
            if readers.contains_key(c) {
                *callers.entry(*c).or_default() += 1;
            }
        }
    }
    readers
        .into_iter()
        .filter(|(t, n)| 2 * n >= callers.get(t).copied().unwrap_or(0))
        .map(|(t, _)| t)
        .collect()
}

/// The same summary (no parameter types known is no parameter types, as
/// stored).
fn same(a: &Summary, b: &Summary) -> bool {
    let none = |s: &Summary| s.param_types.iter().all(Option::is_none);
    a.args == b.args
        && a.regs == b.regs
        && a.clobbers == b.clobbers
        && a.ret == b.ret
        && a.ret2 == b.ret2
        && a.noreturn == b.noreturn
        && a.ret_type == b.ret_type
        && a.ret_bits == b.ret_bits
        && a.alloc == b.alloc
        && a.callback == b.callback
        && a.returned == b.returned
        && a.param_names == b.param_names
        && a.pairs64 == b.pairs64
        && a.pad == b.pad
        && a.ret_mem == b.ret_mem
        && (a.param_types == b.param_types || (none(a) && none(b)))
}

/// The callers of each function, from the facts.
fn callers_of(a: &Analysis) -> HashMap<u64, Vec<u64>> {
    let mut out: HashMap<u64, Vec<u64>> = HashMap::default();
    for (&u, f) in &a.facts {
        for &c in &f.calls {
            out.entry(c).or_default().push(u);
        }
    }
    for v in out.values_mut() {
        v.sort_unstable();
        v.dedup();
    }
    out
}

/// What the callers of `t` pass it: the types (where they agree), the
/// arguments they give string literals for (wide or not), and those some
/// caller gives a pointer and none a number.
type Incoming = (
    Vec<Option<CType>>,
    HashMap<usize, bool>,
    Option<CType>,
    Vec<usize>,
);

fn incoming(a: &Analysis, callers: &HashMap<u64, Vec<u64>>, t: u64) -> Incoming {
    let mut types: HashMap<usize, Option<CType>> = HashMap::default();
    let mut strings: HashMap<usize, bool> = HashMap::default();
    // (pointer, number)
    let mut kinds: HashMap<usize, (bool, bool)> = HashMap::default();
    // Passed as a callback: the function pointer type (when all agree).
    let mut callback: Option<Option<CType>> = None;
    // How many callers give each argument a type, and how many pass it
    // something else (a pointer of no known type, a number).
    let mut typed: HashMap<usize, usize> = HashMap::default();
    let mut untyped: HashMap<usize, usize> = HashMap::default();
    for u in callers.get(&t).into_iter().flatten() {
        let Some(f) = a.facts.get(u) else { continue };
        let mut gave: HashMap<usize, bool> = HashMap::default();
        for (c, k, h) in &f.hints {
            if *c != t {
                continue;
            }
            let e = gave.entry(*k).or_default();
            *e |= matches!(h, ArgHint::Type(_));
            match h {
                ArgHint::String(w) => {
                    let e = strings.entry(*k).or_insert(*w);
                    *e |= *w;
                }
                ArgHint::Type(ty) => {
                    let e = types.entry(*k).or_insert_with(|| Some(ty.clone()));
                    if e.as_ref().is_some_and(|x| x.text != ty.text) {
                        *e = None;
                    }
                }
                ArgHint::Callback(ty) => {
                    let e = callback.get_or_insert_with(|| Some(ty.clone()));
                    if e.as_ref().is_some_and(|x| x.text != ty.text) {
                        *e = None;
                    }
                }
                ArgHint::Pointer | ArgHint::Global(_) => kinds.entry(*k).or_default().0 = true,
                ArgHint::Scalar => kinds.entry(*k).or_default().1 = true,
            }
        }
        for (k, t) in gave {
            *if t { typed.entry(k) } else { untyped.entry(k) }.or_default() += 1;
        }
    }
    // A type only a few of many callers give isn't the parameter's (one
    // caller passing `&msg` to `operator delete` made its parameter a
    // `const MSG*` for its 1,400 callers, and the analysis took that type
    // to each of them).
    if !crate::switches::on("KIRE_FEW_TYPED_CALLERS_OFF") {
        types.retain(|k, _| {
            let (n, m) = (
                typed.get(k).copied().unwrap_or(0),
                untyped.get(k).copied().unwrap_or(0),
            );
            m < 4 || n * 4 >= n + m
        });
    }
    let n = types.keys().copied().max().map_or(0, |m| m + 1);
    let mut seeds = vec![None; n];
    for (k, ty) in types {
        seeds[k] = ty;
    }
    // (Strings and struct pointers count as pointers too.)
    let more: Vec<usize> = strings
        .keys()
        .copied()
        .chain(
            seeds
                .iter()
                .enumerate()
                .filter(|x| x.1.is_some())
                .map(|x| x.0),
        )
        .collect();
    for k in more {
        kinds.entry(k).or_default().0 = true;
    }
    let mut pointers: Vec<usize> = kinds
        .into_iter()
        .filter(|(_, (p, n))| *p && !*n)
        .map(|(k, _)| k)
        .collect();
    pointers.sort_unstable();
    (seeds, strings, callback.flatten(), pointers)
}

/// A parameter its callers pass pointers for (`&buf`, a global's address,
/// a pointer they read through; never a number), which its own code
/// leaves a pointer-wide integer or doesn't use: a `void*` (which struct
/// recovery may make a struct).
fn callers_pointers(s: &mut Summary, pointers: &[usize], ptr: u32) -> bool {
    if crate::switches::on("KIRE_CALLER_POINTERS_OFF") {
        return false;
    }
    let mut changed = false;
    for &k in pointers {
        if k >= s.args {
            continue;
        }
        if s.param_types.len() <= k {
            s.param_types.resize(k + 1, None);
        }
        let ty = &mut s.param_types[k];
        if ty
            .as_ref()
            .is_none_or(|x| x.kind == super::proto::TKind::Int && x.size == ptr)
        {
            *ty = Some(super::proto::pointer_to(super::proto::CType::void(), ptr));
            changed = true;
        }
    }
    changed
}

/// Work functions out again until nothing changes, starting with `start`:
/// a function whose summary changes puts its callers on the list, one that
/// passes something new puts its callees on it. The list is worked through
/// in waves, each in parallel (on what the waves before found). Returns how
/// many were worked out, or None after `limit` of them.
fn worklist<'a>(
    obj: &Obj,
    ctx: &Ctx<'a>,
    ctxs: &mut Vec<Ctx<'a>>,
    setup: &Setup,
    a: &mut Analysis,
    start: &[u64],
    limit: usize,
) -> Option<usize> {
    let mut callers = callers_of(a);
    let mut queue: BTreeSet<u64> = start
        .iter()
        .copied()
        .filter(|t| setup.sizes.contains_key(t))
        .collect();
    *ctx.known_mut() = a.summaries.clone();
    *ctx.pairs.write().unwrap_or_else(|e| e.into_inner()) = pairs_of(a.facts.values());
    *ctx.needs.write().unwrap_or_else(|e| e.into_inner()) = needs_of(a.facts.iter().map(|(k, f)| (*k, f)));
    ctx.keep_lifted.set(true);
    let mut n = 0;
    // How often each function was worked out: one that keeps changing
    // (what callers pass it and what it passes them going round) stops
    // after a few times.
    let mut times: HashMap<u64, u32> = HashMap::default();
    const MAX_TIMES: u32 = 12;
    while !queue.is_empty() {
        let mut wave: Vec<u64> = std::mem::take(&mut queue)
            .into_iter()
            .filter(|t| {
                let ok = times.get(t).is_none_or(|&k| k < MAX_TIMES);
                if !ok && crate::switches::on("KIRE_ANALYSIS_DEBUG") {
                    eprintln!("worked out {MAX_TIMES} times, left: {t:#x}");
                }
                ok
            })
            .collect();
        // LPT scheduling (largest functions first) so heavy functions start at
        // the beginning of the wave instead of straggling at the end.
        wave.sort_unstable_by(|a, b| {
            setup
                .sizes
                .get(b)
                .copied()
                .unwrap_or(0)
                .cmp(&setup.sizes.get(a).copied().unwrap_or(0))
                .then_with(|| a.cmp(b))
        });
        for &t in &wave {
            *times.entry(t).or_default() += 1;
        }
        n += wave.len();
        if n > limit {
            return None;
        }
        crate::progress::tick(
            &format!("analysis: functions worked out again so far (this wave {})", wave.len()),
            n,
            0,
        );
        // Each function of the wave, from what is known now.
        let results: Vec<Mutex<Option<(Summary, Facts)>>> =
            wave.iter().map(|_| Mutex::new(None)).collect();
        {
            let a: &Analysis = a;
            let callers = &callers;
            run_parallel(ctxs, wave.len(), &|c: &Ctx, i| {
                let t = wave[i];
                if let Some(r) = work_out(obj, c, setup, a, callers, t) {
                    *results[i].lock().unwrap_or_else(|e| e.into_inner()) = Some(r);
                }
            });
        }
        for (i, &t) in wave.iter().enumerate() {
            let Some((s, facts)) = results[i].lock().unwrap_or_else(|e| e.into_inner()).take()
            else {
                continue;
            };
            let old_facts = a.facts.get(&t).cloned().unwrap_or_default();
            let push = |x: u64, queue: &mut BTreeSet<u64>| {
                if setup.sizes.contains_key(&x) {
                    queue.insert(x);
                }
            };
            // Callees told something new: what it passes them, and whether it
            // reads their results.
            let hint_targets = |f: &Facts| -> HashMap<u64, Vec<(usize, ArgHint)>> {
                let mut m: HashMap<u64, Vec<(usize, ArgHint)>> = HashMap::default();
                for (c, k, h) in &f.hints {
                    m.entry(*c).or_default().push((*k, h.clone()));
                }
                m
            };
            let (old_h, new_h) = (hint_targets(&old_facts), hint_targets(&facts));
            let mut targets: Vec<u64> = old_h.keys().chain(new_h.keys()).copied().collect();
            targets.sort_unstable();
            targets.dedup();
            for c in targets {
                // Strings say nothing that goes further down: only types.
                let types = |m: &HashMap<u64, Vec<(usize, ArgHint)>>| -> Vec<(usize, ArgHint)> {
                    m.get(&c)
                        .into_iter()
                        .flatten()
                        .filter(|(_, h)| matches!(h, ArgHint::Type(_) | ArgHint::Callback(_)))
                        .cloned()
                        .collect()
                };
                if types(&old_h) != types(&new_h) {
                    push(c, &mut queue);
                }
            }
            for (c, r) in &facts.reads {
                if !old_facts.reads.contains(&(*c, *r)) {
                    push(*c, &mut queue);
                }
            }
            if facts.calls != old_facts.calls {
                for c in &old_facts.calls {
                    if let Some(v) = callers.get_mut(c) {
                        v.retain(|u| *u != t);
                    }
                }
                for c in &facts.calls {
                    let v = callers.entry(*c).or_default();
                    if !v.contains(&t) {
                        v.push(t);
                    }
                }
            }
            let old = a.summaries.get(&t);
            if old.is_none_or(|o| !same(o, &s)) {
                // Callers: their calls to it take, change and give what it does
                // now (if it returns now, or doesn't, their code is different);
                // a parameter now a pointer to a struct says what they pass it.
                let calls_differ = old.is_none_or(|o| {
                    o.args != s.args
                        || o.clobbers != s.clobbers
                        || o.ret != s.ret
                        || o.noreturn != s.noreturn
                });
                let struct_ptr = |t: &Option<CType>| {
                    t.as_ref()
                        .and_then(|t| t.pointee.as_ref())
                        .is_some_and(|p| p.kind == super::proto::TKind::Aggregate)
                };
                let types_say_more =
                    old.is_none_or(|o| {
                        s.param_types.iter().enumerate().any(|(k, t)| {
                            struct_ptr(t) && o.param_types.get(k).is_none_or(|x| x != t)
                        }) || (s.ret_type != o.ret_type && struct_ptr(&s.ret_type))
                    });
                if calls_differ || types_say_more {
                    let noreturn = old.map(|x| x.noreturn) != Some(s.noreturn);
                    for u in callers.get(&t).cloned().unwrap_or_default() {
                        if noreturn {
                            ctx.lifted_mut().remove(&u);
                        }
                        push(u, &mut queue);
                    }
                }
                ctx.known_mut().insert(t, s.clone());
                a.summaries.insert(t, s);
            }
            a.facts.insert(t, facts);
        }
    }
    Some(n)
}

/// Do `drops` direct calls dropping a result outweigh `passers` callers
/// that pass it on and that no call reaches (stored as pointers): two to
/// one, three drops at least (ten to one before change 879). Change 707,
/// not if `KIRE_PASS_ON_DROPS_OFF`.
fn drops_outweigh(drops: usize, passers: usize) -> bool {
    // (Twice the passers, and three drops at least: it had been ten times,
    // and the direct calls that drop a result decide too few: the C
    // library's callbacks with no caller of their own, passing on
    // `sqlite3_result_int64`'s, kept it read, and themselves (FreeBSD's
    // SQLite stripped: 161 void functions given a result, 149 since;
    // Lua 33, 12; gcc Lua 23, 13). Change 879,
    // `KIRE_PASS_ON_DROPS_TEN`.)
    let k = if crate::switches::on("KIRE_PASS_ON_DROPS_TEN") { 10 } else { 2 };
    !crate::switches::on("KIRE_PASS_ON_DROPS_OFF") && drops >= 3 && drops >= k * passers.max(1)
}

/// Work one function out again (in the worklist): with the types its
/// callers pass it, its result dropped if no caller reads it.
fn work_out(
    obj: &Obj,
    ctx: &Ctx,
    setup: &Setup,
    a: &Analysis,
    callers: &HashMap<u64, Vec<u64>>,
    t: u64,
) -> Option<(Summary, Facts)> {
    let size = *setup.sizes.get(&t)?;
    let (seeds, strings, callback, pointers) = incoming(a, callers, t);
    let own = a.summaries.get(&t).cloned().unwrap_or_else(empty_summary);
    let summaries = &a.summaries;
    let lookup = |c: u64| -> Option<Summary> {
        if c == t {
            return Some(own.clone());
        }
        setup
            .sizes
            .contains_key(&c)
            .then(|| summaries.get(&c).cloned())
            .flatten()
    };
    let out = super::summarize_with(
        obj,
        ctx,
        t,
        size,
        &lookup,
        true,
        Some(&seeds),
        callback.as_ref(),
    )?;
    // Dropped results stay dropped; another is dropped when no caller
    // reads it any more.
    let natural = out.s.ret;
    let mut voided = a.facts.get(&t).is_some_and(|f| f.voided);
    if !voided
        && natural.is_some_and(|r| r != setup.fret)
        && !setup.keep.contains(&t)
        && !ctx.protos.borrow().contains_key(&t)
    {
        let mut read: Option<bool> = None;
        let mut drops = 0;
        // Callers passing it on that no call here reaches (as in the
        // rounds): their reads count only if the dropping calls don't
        // outweigh them.
        let mut unseen = 0;
        for u in callers.get(&t).into_iter().flatten() {
            let Some(f) = a.facts.get(u) else { continue };
            if let Some((_, r)) = f.reads.iter().find(|(c, _)| *c == t) {
                *read.get_or_insert(false) |= *r;
                if !*r {
                    drops += 1;
                }
            }
            if f.passes_on.contains(&t)
                && callers.get(u).is_none_or(|v| v.is_empty())
                && !setup.keep.contains(u)
                && !ctx.protos.borrow().contains_key(u)
            {
                unseen += 1;
            }
        }
        let outweighed = read == Some(false) && drops_outweigh(drops, unseen);
        for u in callers.get(&t).into_iter().flatten() {
            let Some(f) = a.facts.get(u) else { continue };
            if outweighed
                && callers.get(u).is_none_or(|v| v.is_empty())
                && !setup.keep.contains(u)
                && !ctx.protos.borrow().contains_key(u)
            {
                continue;
            }
            // A caller that passes it on as its own result (`return
            // vgetopt32(...)`) reads it where its own is read: while it
            // has a result, as the rounds count it (BusyBox's getopt lost
            // its result here once its callers were worked out again, and
            // every applet's `opts = getopt32(...)` with it).
            if f.passes_on.contains(&t)
                && (a.summaries.get(u).is_some_and(|s| s.ret.is_some())
                    || setup.keep.contains(u)
                    || ctx.protos.borrow().contains_key(u))
            {
                read = Some(true);
            }
        }
        voided = read == Some(false);
    }
    let (mut s, mut f) = finish(obj, ctx, t, out, voided, &strings, &pointers);
    if setup.ended.contains(&t) {
        s.noreturn = true;
        f.ended = true;
    }
    Some((s, f))
}

/// The analysis again after a change, from the stored one: only the
/// functions in `changed` and what they lead to are worked out again.
/// Fails (to run the whole analysis instead) when the stored one lacks the
/// facts, or when the change reaches more than a quarter of the functions.
pub fn reanalyze(
    obj: &Obj,
    ctx: &Ctx,
    funcs: &[(u64, u64)],
    keep: &HashSet<u64>,
    mut a: Analysis,
    changed: &[u64],
) -> Result<(Analysis, usize), String> {
    ctx.mangled.get_or_init(|| super::mangled_names(obj));
    let sizes = sizes_of(obj, ctx, funcs);
    let missing = sizes.keys().filter(|t| !a.facts.contains_key(t)).count();
    if missing > sizes.len() / 10 + 1 {
        return Err(format!("{missing} functions have no stored facts"));
    }
    // Functions not analysed before (new): worked out too.
    let mut start: Vec<u64> = changed.to_vec();
    start.extend(sizes.keys().filter(|t| !a.facts.contains_key(t)));
    start.sort_unstable();
    start.dedup();
    a.stand_ins = stand_ins(ctx, if obj.bits64 { 8 } else { 4 }, &slot_facts(&a.facts));
    ctx.set_stand_ins(a.stand_ins.clone());
    let (keep, _) = kept_through(ctx, obj, keep, &a.stand_ins);
    let keep = &keep;
    // Those found never to return by their callers' code (see
    // `ended_by_callers`): as the whole analysis found (the callers' code
    // isn't lifted again here).
    let ended: HashSet<u64> = if crate::switches::on("KIRE_CALLERS_NORETURN_OFF") {
        HashSet::default()
    } else {
        a.facts.iter().filter(|(_, f)| f.ended).map(|(t, _)| *t).collect()
    };
    let setup = Setup {
        sizes: &sizes,
        keep,
        fret: fret_of(obj),
        int: Some(ir::Loc::Reg(ret_regs_of(obj).0)),
        ended: &ended,
    };
    let limit = (sizes.len() / 4).max(200);
    let threads = Threads::take(cores().min(start.len().max(1)));
    let mut ctxs: Vec<Ctx> = (0..threads.count()).map(|_| ctx.fork()).collect();
    let n = worklist(obj, ctx, &mut ctxs, &setup, &mut a, &start, limit);
    drop(ctxs);
    ctx.known_mut().clear();
    ctx.summaries.borrow_mut().clear();
    ctx.lifted_mut().clear();
    ctx.keep_lifted.set(false);
    let facts: HashMap<u64, &Facts> = a.facts.iter().map(|(k, v)| (*k, v)).collect();
    let mut sums = a.summaries.clone();
    int_results(ctx, &setup, &facts, &mut sums);
    if !crate::switches::on("KIRE_RET_PTR_OFF") {
        pointer_results(ctx, &setup, &facts, &mut sums);
    }
    drop(facts);
    a.summaries = sums;
    this_globals(&mut a);
    caller_names(&mut a);
    match n {
        Some(n) => {
            a.structs = recover_structs(ctx, &a.summaries, &a.facts, keep, &a.tables);
            Ok((a, n))
        }
        None => Err(format!("the change reaches more than {limit} functions")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_class_is_laid_out_with_its_completed_bases() {
        use crate::decompile::ctypes::{Abi, Field, Record, TypeEnv};
        let abi = Abi::new(8, false);
        let mut env = TypeEnv::default();
        let class = |n: &str, size, fields: Vec<(&str, u32, &str, u32)>| Record {
            name: n.into(),
            size,
            align: 8,
            union: false,
            fields: fields
                .into_iter()
                .map(|(name, offset, ty, size)| {
                    let mut t = crate::decompile::proto::base_type(ty, 8);
                    t.size = size;
                    if name.starts_with("base_") {
                        t.kind = crate::decompile::proto::TKind::Aggregate;
                    }
                    Field { name: name.into(), offset, ty: t, bits: None }
                })
                .collect(),
            incomplete: false,
        };
        // `Test: Fixture: Case`, all their vtable pointers' 8 bytes to
        // each other; Case and Test completed.
        for r in [
            class("t::Case", 16, vec![("vptr", 0, "int64_t", 8), ("f_8", 8, "int64_t", 8)]),
            class("t::Fixture", 8, vec![("base_Case", 0, "t::Case", 8)]),
            class("t::Test", 24, vec![("base_Fixture", 0, "t::Fixture", 8), ("f_8", 8, "int64_t", 8), ("f_10", 16, "int64_t", 8)]),
        ] {
            env.records.insert(r.name.clone(), r);
        }
        assert!(!super::laid_out_as_said(&env, &env.records["t::Fixture"]));
        super::bases_completed(&mut env, abi);
        let r = &env.records["t::Test"];
        let f: Vec<(&str, u32, u32)> = r.fields.iter().map(|f| (f.name.as_str(), f.offset, f.ty.size)).collect();
        assert_eq!(f, [("base_Fixture", 0, 16), ("f_10", 16, 8)]);
        assert_eq!((env.records["t::Fixture"].size, r.size), (16, 24));
        assert!(super::laid_out_as_said(&env, r));
    }

    #[test]
    fn parameters_named_by_their_callers() {
        // Function 100 takes two parameters: callers 1 and 2 pass `fp` in
        // the first, caller 3 something unnamed; only caller 1 names the
        // second (`len`), one of three. Function 200 is passed 100's
        // first parameter, 300's own code names its parameter already.
        let mut a = Analysis::default();
        let sum = |args| Summary {
            args,
            ..empty_summary()
        };
        a.summaries.insert(100, sum(2));
        a.summaries.insert(200, sum(1));
        let mut named = sum(1);
        named.param_names = vec![Some("path".into())];
        a.summaries.insert(300, named);
        for u in 1..=3u64 {
            a.summaries.insert(u, sum(0));
            let mut arg_names = Vec::new();
            if u < 3 {
                arg_names.push((100, 0, ArgName::Name("fp".into())));
            }
            if u == 1 {
                arg_names.push((100, 1, ArgName::Name("len".into())));
                arg_names.push((300, 0, ArgName::Name("file".into())));
            }
            a.facts.insert(
                u,
                Facts {
                    calls: vec![100, 300],
                    arg_names,
                    ..Default::default()
                },
            );
        }
        a.facts.insert(
            100,
            Facts {
                calls: vec![200],
                arg_names: vec![(200, 0, ArgName::Param(0))],
                ..Default::default()
            },
        );
        caller_names(&mut a);
        assert_eq!(a.summaries[&100].names_down, vec![Some("fp".to_string())]);
        assert_eq!(a.summaries[&200].names_down, vec![Some("fp".to_string())]);
        assert!(a.summaries[&300].names_down.is_empty());
        // (Kept with the summary.)
        let back = crate::decompile::summary_from_json(&crate::decompile::summary_json(&a.summaries[&100]))
            .expect("read back");
        assert_eq!(back.names_down, vec![Some("fp".to_string())]);
    }

    #[test]
    fn a_type_few_callers_give_is_not_taken() {
        // Function 100 (`operator delete`): caller 1 passes `&msg` (a
        // `const MSG*`), callers 2-6 pointers of no known type. The MSG
        // type isn't the parameter's; with two callers it would be.
        let msg = crate::decompile::proto::pointer_to(
            crate::decompile::proto::base_type("const MSG", 4),
            4,
        );
        let mut a = Analysis::default();
        let mut callers: HashMap<u64, Vec<u64>> = HashMap::default();
        for u in 1..=6u64 {
            let h = if u == 1 {
                ArgHint::Type(msg.clone())
            } else {
                ArgHint::Pointer
            };
            a.facts.insert(
                u,
                Facts {
                    calls: vec![100],
                    hints: vec![(100, 0, h)],
                    ..Default::default()
                },
            );
            callers.entry(100).or_default().push(u);
        }
        let (seeds, ..) = incoming(&a, &callers, 100);
        assert!(seeds.iter().all(Option::is_none), "{seeds:?}");
        callers.insert(100, vec![1, 2]);
        let (seeds, ..) = incoming(&a, &callers, 100);
        assert_eq!(
            seeds[0].as_ref().map(|t| t.text.as_str()),
            Some("const MSG*")
        );
    }

    #[test]
    fn fewer_counts_registers_set_fresh() {
        // Function 100 calls through a pointer (not last) and reads one
        // parameter itself, three passing on: thirteen calls set r0, four
        // of them r2 or r3 too, used on the way and left (SQLite's 32-bit
        // ARM `sqlite3Close` before `bl sqlite3VtabUnlock`), fresh only r0.
        let mut own = empty_summary();
        own.args = 3;
        let target = Facts { open_call: true, ..Facts::default() };
        let mut callers = Vec::new();
        for u in 0..13u8 {
            let all = if u < 4 { 3 + u % 2 } else { 1 };
            callers.push(Facts {
                sets: vec![(100, all)],
                sets_more: vec![(100, all)],
                sets_fresh: vec![(100, 1)],
                ..Facts::default()
            });
        }
        let other = empty_summary();
        let run = || {
            let funcs: Vec<(u64, &Summary, &Facts)> = std::iter::once((100u64, &own, &target))
                .chain(callers.iter().enumerate().map(|(k, f)| (1 + k as u64, &other, f)))
                .collect();
            passed_on(funcs.into_iter()).1.get(&100).copied()
        };
        // (`KIRE_FEWER_FRESH_OFF`: None, nine in ten setting up to 4.)
        assert_eq!(run(), Some(1));
    }

    #[test]
    fn components_in_levels() {
        // 1 -> 2 -> 3 -> 2 (a loop), 1 -> 4, 5 alone.
        let calls: HashMap<u64, Vec<u64>> = [
            (1, vec![2, 4]),
            (2, vec![3]),
            (3, vec![2]),
            (4, vec![]),
            (5, vec![]),
        ]
        .into_iter()
        .collect();
        let g = graph(&[1, 2, 3, 4, 5], &calls);
        assert_eq!(g.sccs.len(), 4);
        let lvl = |a: u64| g.level[g.scc_of[&a]];
        assert_eq!(g.scc_of[&2], g.scc_of[&3]);
        assert_eq!((lvl(2), lvl(4), lvl(5)), (0, 0, 0));
        assert_eq!(lvl(1), 1);
        assert_eq!(g.levels.len(), 2);
    }

    #[test]
    fn callers_pointers_rule() {
        use super::super::proto::{CType, base_type};
        let mut a = Analysis::default();
        let callee = 0x3000;
        let hint = |k, h| Facts {
            calls: vec![callee],
            hints: vec![(callee, k, h)],
            ..Facts::default()
        };
        // Argument 0: a pointer from one caller, nothing from the other;
        // 1: a pointer and a number; 2: a string and a pointer.
        let mut f1 = hint(0, ArgHint::Pointer);
        f1.hints.push((callee, 1, ArgHint::Pointer));
        f1.hints.push((callee, 2, ArgHint::String(false)));
        let mut f2 = hint(1, ArgHint::Scalar);
        f2.hints.push((callee, 2, ArgHint::Pointer));
        a.facts.insert(0x1000, f1);
        a.facts.insert(0x2000, f2);
        let callers = callers_of(&a);
        let (_, strings, _, pointers) = incoming(&a, &callers, callee);
        assert_eq!(pointers, vec![0, 2]);
        assert!(strings.contains_key(&2));
        // Only where the callee's own code says no more than an integer as
        // wide as a pointer (or nothing): not its `int32_t`, nor beyond its
        // parameters.
        let mut s = empty_summary();
        s.args = 2;
        s.param_types = vec![Some(base_type("int64_t", 8)), Some(base_type("int32_t", 8))];
        callers_pointers(&mut s, &[0, 1, 2], 8);
        assert_eq!(
            s.param_types[0].as_ref().map(|t| t.text.as_str()),
            Some("void*")
        );
        assert_eq!(
            s.param_types[1].as_ref().map(|t| t.text.as_str()),
            Some("int32_t")
        );
        assert_eq!(s.param_types.len(), 2);
        let _ = CType::void();
    }

    #[test]
    fn facts_round_trip() {
        let f = Facts {
            calls: vec![0x1000, 0x2000],
            reads: vec![(0x1000, true), (0x2000, false)],
            read_bytes: vec![(0x1000, 4)],
            ret_hints: Vec::new(),
            passes_on: Vec::new(),
            hints: vec![
                (0x1000, 1, ArgHint::String(true)),
                (0x1000, 2, ArgHint::Pointer),
                (0x2000, 0, ArgHint::Scalar),
            ],
            voided: true,
            pairs: vec![0x2000],
            needs: vec![0x1000],
            given: true,
            stores: vec![(0x5000, 0x1000)],
            slot_calls: vec![0x5008],
            globals: vec![(0x9000, "struct stat".into())],
            sets: vec![(0x1000, 3), (0x2000, 0)],
            sets_more: vec![(0x1000, 3)],
            sets_fresh: vec![(0x1000, 2)],
            ext_pairs: vec![0x3000],
            arg_names: vec![
                (0x1000, 0, ArgName::Name("fp".into())),
                (0x2000, 1, ArgName::Param(2)),
                (0x2000, 2, ArgName::Other),
            ],
            open: true,
            open_call: true,
            ended: true,
            ptrs: super::super::structs::PtrFacts {
                access: vec![(
                    super::super::structs::Path {
                        base: super::super::structs::Base::Param(0),
                        derefs: vec![8],
                    },
                    16,
                    4,
                    1,
                )],
                steps: vec![(
                    super::super::structs::Path {
                        base: super::super::structs::Base::Param(1),
                        derefs: vec![],
                    },
                    24,
                )],
                vt: vec![(
                    super::super::structs::Path {
                        base: super::super::structs::Base::Local(3),
                        derefs: vec![],
                    },
                    "zoo::Dog".into(),
                    4,
                )],
                ..Default::default()
            },
        };
        assert_eq!(Facts::from_json(&f.to_json()), Some(f));
    }
}
