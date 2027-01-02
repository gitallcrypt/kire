//! Two pieces of code shown to do the same thing, with an SMT solver.
//!
//! Both are lifted (as the emulator and the decompiler lift them, machine
//! code to the IR, nothing simplified away) and run symbolically: their
//! registers, flags and memory as expressions of the same inputs (the
//! argument registers, the other registers, memory), along every path
//! (a loop's body at most `rounds` times). What each path returns, and
//! the memory it leaves, are put together under the paths' conditions;
//! the solver is asked for inputs that make the two results differ.
//! None (`unsat`): they do the same thing, proven, for code without loops
//! (with loops: for those rounds). One: the inputs, a concrete case that
//! shows the difference.
//!
//! The query is SMT-LIB 2 (bit-vectors, arrays for memory, uninterpreted
//! functions for calls), run by a solver found on this machine: `z3`
//! (`cvc5` too), or Python's `z3` module (`pip install z3-solver`); or
//! only written out (`smt_only`). Nothing is linked into Kire for it.
//!
//! What is taken for the same: the integer result (its prototype's width,
//! else the register's), and the bytes of memory outside the function's
//! own stack frame, and the calls made: compared in lockstep, as difftest
//! compares them (the k-th call of one side against the other's k-th: the
//! same callee, the same arguments at the prototype's widths, the same
//! memory outside the frame). Assumed: the arguments don't point into
//! that frame; the k-th call, when it is the same, gives both sides the
//! same result and leaves memory outside the frame the same way (each a
//! new unknown, shared). Floating point isn't compared yet.

use std::collections::HashMap;

use super::ir::*;
use super::passes::Func;
use super::{Conv, Ctx};
use crate::model::Obj;

/// One of the two pieces: a function of a binary.
pub struct Piece<'a> {
    pub obj: &'a Obj<'a>,
    pub ctx: &'a Ctx<'a>,
    pub start: u64,
    pub size: u64,
    pub label: String,
    /// Another binary whose read-only data this piece reads too (a
    /// recompiled function linked beside the binary it came from: the
    /// binary's tables, at the binary's addresses).
    pub also: Option<&'a Obj<'a>>,
    /// Addresses taken for others (the recompiled code's own string
    /// literals for the binary's copies with the same bytes: passed to a
    /// call, the same argument on both sides).
    pub remap: Option<&'a HashMap<u64, u64>>,
    /// The binary's read-only data (address, bytes): a pointer to a
    /// string (to its start or into it) is taken for the first place in it
    /// with the same bytes, on both sides, so the same string passed is
    /// the same pointer however each side's copy was laid out (change
    /// 605).
    pub strings: Option<&'a [(u64, Vec<u8>)]>,
}

#[derive(Clone, Debug)]
pub struct Options {
    /// How many times a path may go through the same block (a loop's
    /// rounds).
    pub rounds: u32,
    /// Paths of each piece, at most.
    pub max_paths: usize,
    /// Bytes of the result compared (None: by the prototype, else the
    /// register's width; 0: memory only).
    pub width: Option<u8>,
    /// The solver to run (a command; None: the first found).
    pub solver: Option<String>,
    /// Seconds the solver may take.
    pub timeout: u32,
    /// Only make the query (no solver run).
    pub smt_only: bool,
    /// Bytes of the result the recompiled C declares (an integer
    /// narrower than the register): compared at most that many, as its
    /// callers in the C read no more (stripped Lua's `sub_ff20`, an
    /// `int32_t` returning the callee's rax untouched on one path in the
    /// binary: its high half isn't part of the result). Change 609.
    pub declared: Option<u8>,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            rounds: 16,
            max_paths: 256,
            width: None,
            solver: None,
            timeout: 60,
            smt_only: false,
            declared: None,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Outcome {
    /// "same", "differ" or "unknown" ("query" with `smt_only`).
    pub verdict: String,
    /// Some path went round a loop more than `rounds` times (or past
    /// `max_paths`): what is proven is for the paths explored.
    pub bounded: bool,
    /// Paths explored on each side.
    pub paths: (usize, usize),
    /// Bytes of the result compared (0: memory only).
    pub width: u8,
    /// A case that tells them apart: each argument register's value, and
    /// what each returned.
    pub input: Vec<(String, u64)>,
    pub returned: Option<(u64, u64)>,
    /// What else to know (assumptions taken, what wasn't compared).
    pub notes: Vec<String>,
    /// The solver run, and what it said.
    pub solver: Option<String>,
    pub solver_said: String,
    pub seconds: f64,
    /// The query.
    pub smt: String,
}

/// Where the stack pointer starts (the frame below it, arguments above).
fn stack_top(bits: u32) -> u64 {
    if bits == 64 { 0x7ff0_0000_0000 } else { 0x7ff0_0000 }
}

/// The stack frame's bytes, which aren't compared: [top - 1 MB, top + 16).
fn frame(bits: u32) -> (u64, u64) {
    let t = stack_top(bits);
    (t - 0x10_0000, t + 16)
}

/// A term's text with each `(select ...)` in it left out (what is read
/// from memory).
fn without_selects(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find("(select ") {
        out.push_str(&rest[..i]);
        let mut depth = 0usize;
        let mut end = rest.len();
        for (k, c) in rest[i..].char_indices() {
            match c {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        end = i + k + 1;
                        break;
                    }
                }
                _ => {}
            }
        }
        out.push_str(" x ");
        rest = &rest[end..];
    }
    out.push_str(rest);
    out
}

/// Memory kept as two arrays (change 608).
fn split_on() -> bool {
    !crate::switches::on("KIRE_SAME_MEMORY_LAMBDAS") && !crate::switches::on("KIRE_SAME_CALLS_UF")
}

/// A term: a bit-vector of so many bits, or a condition.
#[derive(Clone, Debug, PartialEq)]
enum T {
    Bv(String, u32),
    Bool(String),
}

/// Flags as the operation that set them, as the emulator keeps them.
#[derive(Clone, Debug)]
struct SymFlags {
    op: FlagOp,
    a: T,
    b: T,
    w: u8,
}

/// The query being written: its declarations and definitions, in order.
struct Smt {
    lines: Vec<String>,
    n: usize,
    /// Uninterpreted functions declared: name -> its declaration.
    funs: HashMap<String, String>,
    /// The address width.
    abits: u32,
    big: bool,
    /// Callees by name, numbered the same on both sides (calls in
    /// lockstep: the k-th call's callee compared as a number).
    callees: HashMap<String, u64>,
    /// Terms derived from the stack pointer (a frame address): such a value
    /// passed to a call isn't compared, as each side lays out its frame its
    /// own way (change 606).
    tainted: std::collections::HashSet<String>,
    /// Of those, the ones that are pointers into the frame (not read from
    /// memory: `frame_pointer`).
    ptrs: std::collections::HashSet<String>,
    /// Floating point taken as unknown functions (the same operation of
    /// the same operands, the same result): a "same" holds for the real
    /// ones too, a "differ" may not (change 625).
    uf_float: bool,
    /// Some path ended in a call that doesn't return (change 625).
    noreturn: bool,
}

/// A condition's negation (of a known one, the other).
fn not(c: &str) -> String {
    match c {
        "true" => "false".into(),
        "false" => "true".into(),
        c => match c.strip_prefix("(not ").and_then(|x| x.strip_suffix(')')) {
            // (Only when what is inside is one term: `(not a)`.)
            Some(inner) if inner.matches('(').count() == inner.matches(')').count() && !inner.contains(' ') => inner.into(),
            _ => format!("(not {c})"),
        },
    }
}

/// Flags of constants: (carry, zero, sign, overflow, parity), as the
/// emulator's `flag_bits`.
fn const_flags(op: FlagOp, a: u64, b: u64, bits: u32) -> Option<(bool, bool, bool, bool, bool)> {
    let m = if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 };
    let (a, b) = (a & m, b & m);
    let msb = |x: u64| (x >> (bits - 1)) & 1 == 1;
    let res = |r: u64, cf: bool, of: bool| {
        let r = r & m;
        (cf, r == 0, msb(r), of, (r as u8).count_ones().is_multiple_of(2))
    };
    Some(match op {
        FlagOp::Sub | FlagOp::SubR => {
            let x = if op == FlagOp::Sub { a } else { a.wrapping_add(b) & m };
            let r = x.wrapping_sub(b) & m;
            res(r, x < b, msb(x) != msb(b) && msb(r) != msb(x))
        }
        FlagOp::AddR => {
            let x = a.wrapping_sub(b) & m;
            res(a, a < b, msb(x) == msb(b) && msb(a) != msb(x))
        }
        FlagOp::Logic => res(a & b, false, false),
        FlagOp::LogicR | FlagOp::ResultOnly => res(a, false, false),
        FlagOp::LogicC => res(a, b & 1 != 0, false),
        _ => return None,
    })
}

/// A bit-vector constant's value (up to 64 bits).
fn lit(s: &str) -> Option<u64> {
    if let Some(h) = s.strip_prefix("#x") {
        return (h.len() <= 16).then(|| u64::from_str_radix(h, 16).ok()).flatten();
    }
    if let Some(b) = s.strip_prefix("#b") {
        return (b.len() <= 64).then(|| u64::from_str_radix(b, 2).ok()).flatten();
    }
    let rest = s.strip_prefix("(_ bv")?.strip_suffix(')')?;
    let (v, w) = rest.split_once(' ')?;
    (w.parse::<u32>().ok()? <= 64).then(|| v.parse().ok()).flatten()
}

fn bv(v: u64, bits: u32) -> String {
    let v = if bits >= 64 { v } else { v & ((1u64 << bits) - 1) };
    if bits.is_multiple_of(4) {
        format!("#x{:0w$x}", v, w = (bits / 4) as usize)
    } else {
        format!("(_ bv{v} {bits})")
    }
}

impl Smt {
    fn new(abits: u32, big: bool) -> Smt {
        Smt { lines: Vec::new(), n: 0, funs: HashMap::new(), abits, big, callees: HashMap::new(), tainted: Default::default(), ptrs: Default::default(), uf_float: false, noreturn: false }
    }

    fn mem_sort(&self) -> String {
        format!("(Array (_ BitVec {}) (_ BitVec 8))", self.abits)
    }

    /// Whether a term is derived from the stack pointer: it holds a number
    /// within 1 MB of where the stack starts, or a term that is.
    fn stack_derived(&self, text: &str) -> bool {
        self.derived(text, &self.tainted)
    }

    /// Whether a term is a pointer into the frame: as `stack_derived`, but
    /// what is read from memory isn't, wherever it was read from (a value
    /// spilled to the frame and read back: recompiled `sub_ff20` of
    /// stripped Lua). Change 609.
    fn frame_pointer(&self, text: &str) -> bool {
        if text.contains("(select ") {
            self.derived(&without_selects(text), &self.ptrs)
        } else {
            self.derived(text, &self.ptrs)
        }
    }

    fn derived(&self, text: &str, names: &std::collections::HashSet<String>) -> bool {
        let top = stack_top(self.abits);
        let mut tok = String::new();
        let check = |t: &str| -> bool {
            if let Some(h) = t.strip_prefix("#x")
                && h.len() * 4 == self.abits as usize
                && let Ok(v) = u64::from_str_radix(h, 16)
            {
                return v >= top - 0x10_0000 && v < top + 0x10_0000;
            }
            names.contains(t)
        };
        for c in text.chars() {
            if c.is_ascii_alphanumeric() || c == '_' || c == '#' || c == '|' || c == ' ' && tok.starts_with('|') {
                tok.push(c);
            } else {
                if !tok.is_empty() && check(&tok) {
                    return true;
                }
                tok.clear();
            }
        }
        !tok.is_empty() && check(&tok)
    }

    /// A long term given a name of its own (the query stays linear).
    fn def(&mut self, t: T) -> T {
        let (text, sort) = match &t {
            T::Bv(s, b) => (s, format!("(_ BitVec {b})")),
            T::Bool(s) => (s, "Bool".to_string()),
        };
        if text.len() <= 48 {
            return t;
        }
        self.n += 1;
        let name = format!("t{}", self.n);
        if self.stack_derived(text) {
            self.tainted.insert(name.clone());
        }
        if self.frame_pointer(text) {
            self.ptrs.insert(name.clone());
        }
        self.lines.push(format!("(define-fun {name} () {sort} {text})"));
        match t {
            T::Bv(_, b) => T::Bv(name, b),
            T::Bool(_) => T::Bool(name),
        }
    }

    fn def_mem(&mut self, text: String) -> String {
        if text.len() <= 48 {
            return text;
        }
        self.n += 1;
        let name = format!("m{}", self.n);
        let sort = self.mem_sort();
        self.lines.push(format!("(define-fun {name} () {sort} {text})"));
        name
    }

    /// A floating-point operation as an unknown function of its operands'
    /// bits (`fadd64`, `flt32`): the result bits (`ret` bits) or, with
    /// `ret` 0, a condition. Change 625, `KIRE_SAME_FLOATS_OFF`.
    fn fp_fun(&mut self, name: &str, args: &[(String, u32)], ret: u32) -> T {
        self.uf_float = true;
        let sig: Vec<String> = args.iter().map(|(_, b)| format!("(_ BitVec {b})")).collect();
        let rs = if ret == 0 { "Bool".to_string() } else { format!("(_ BitVec {ret})") };
        self.declare_fun(name, format!("(declare-fun {name} ({}) {rs})", sig.join(" ")));
        let call = format!("({name} {})", args.iter().map(|(a, _)| a.as_str()).collect::<Vec<_>>().join(" "));
        if ret == 0 { T::Bool(call) } else { T::Bv(call, ret) }
    }

    fn declare_fun(&mut self, name: &str, decl: String) {
        if !self.funs.contains_key(name) {
            self.lines.push(decl.clone());
            self.funs.insert(name.to_string(), decl);
        }
    }

    // Bit-vector helpers.
    fn bits_of(&mut self, t: T) -> (String, u32) {
        match t {
            T::Bv(s, b) => (s, b),
            T::Bool(c) => (format!("(ite {c} #x01 #x00)"), 8),
        }
    }

    /// `t` as `bits` bits: its low ones, or zeros above it.
    fn resize(&mut self, t: T, bits: u32) -> String {
        let (s, b) = self.bits_of(t);
        // (A constant: worked out here.)
        if bits <= 64
            && let Some(v) = lit(&s)
        {
            return bv(v, bits);
        }
        match b.cmp(&bits) {
            std::cmp::Ordering::Equal => s,
            std::cmp::Ordering::Greater => format!("((_ extract {} 0) {s})", bits - 1),
            std::cmp::Ordering::Less => format!("((_ zero_extend {}) {s})", bits - b),
        }
    }

    fn sext(&mut self, t: T, from: u32, to: u32) -> String {
        let s = self.resize(t, from);
        if to <= 64
            && from < 64
            && let Some(v) = lit(&s)
        {
            let sh = 64 - from;
            return bv((((v << sh) as i64) >> sh) as u64, to);
        }
        if to > from { format!("((_ sign_extend {}) {s})", to - from) } else { s }
    }

    fn cond(&mut self, t: T) -> String {
        match t {
            T::Bool(c) => c,
            T::Bv(s, _) if lit(&s).is_some() => (lit(&s) != Some(0)).to_string(),
            T::Bv(s, b) => format!("(not (= {s} {}))", bv(0, b)),
        }
    }

    /// A memory load of `w` bytes at `a` from `m`.
    fn load(&mut self, m: &str, a: &str, w: u8) -> String {
        let ab = self.abits;
        let byte = |k: u8| {
            if k == 0 {
                format!("(select {m} {a})")
            } else {
                format!("(select {m} (bvadd {a} {}))", bv(k as u64, ab))
            }
        };
        if w == 1 {
            return byte(0);
        }
        // (`concat` takes its high part first.)
        let order: Vec<u8> = if self.big { (0..w).collect() } else { (0..w).rev().collect() };
        let parts: Vec<String> = order.into_iter().map(byte).collect();
        format!("(concat {})", parts.join(" "))
    }

    fn store(&mut self, m: &str, a: &str, v: &str, w: u8) -> String {
        let ab = self.abits;
        let mut out = m.to_string();
        for k in 0..w {
            // (Byte k of the value: the low one first, little-endian.)
            let bit = if self.big { 8 * (w - 1 - k) as u32 } else { 8 * k as u32 };
            let byte = format!("((_ extract {} {bit}) {v})", bit + 7);
            let at = if k == 0 { a.to_string() } else { format!("(bvadd {a} {})", bv(k as u64, ab)) };
            out = format!("(store {out} {at} {byte})");
        }
        out
    }
}

/// One path's state.
#[derive(Clone)]
struct State {
    regs: HashMap<u8, T>,
    temps: HashMap<u32, T>,
    /// Memory outside the frame (with `split`, change 608; else all of it).
    mem: String,
    /// The frame's memory, apart (change 608): calls don't see or change
    /// it, and no lambda is needed to keep it from them.
    fmem: String,
    flags: Option<SymFlags>,
    /// The path's condition (its branches taken, in order).
    pc: Vec<String>,
    /// Blocks gone through, how many times.
    visits: HashMap<usize, u32>,
    /// Stores at known addresses since the last at an unknown one (or a
    /// call): (address, bytes, value), read back as they are (an -O0
    /// loop's counter on the stack stays a known number).
    stores: Vec<(u64, u8, T)>,
    /// The calls made on the path so far, in order (calls in lockstep).
    calls: Vec<CallRec>,
    /// Registers given a value on the path so far.
    written: std::collections::BTreeSet<u8>,
    /// Pointers into the frame stored outside it so far (change 609).
    framerefs: u32,
}

/// A call made on a path: which (its number in `Smt::callees`), its
/// arguments (at the prototype's widths, widened to a register's) and
/// memory outside the frame as it saw it.
#[derive(Clone)]
struct CallRec {
    callee: u64,
    args: Vec<String>,
    /// Each argument derived from the stack pointer (`Smt::stack_derived`).
    frame: Vec<bool>,
    seen: String,
}

/// A path to its end: its condition, result and memory, and its calls.
struct PathEnd {
    pc: String,
    ret: String,
    mem: String,
    calls: Vec<CallRec>,
}

/// What a piece's paths leave, put together under their conditions.
struct Explored {
    any: String,
    ret: String,
    mem: String,
    paths: usize,
    bounded: bool,
    /// Calls in lockstep: how many calls the path taken makes (16 bits),
    /// and the k-th call's callee, arguments and memory seen.
    count: String,
    calls: Vec<(String, Vec<String>, String)>,
    /// For each call and argument: derived from the stack pointer on some
    /// path.
    frame: Vec<Vec<bool>>,
}

struct Explorer<'s, 'a> {
    smt: &'s mut Smt,
    f: &'s Func,
    ctx: &'a Ctx<'a>,
    full_bits: u32,
    ret_bits: u32,
    rounds: u32,
    max_paths: usize,
    bounded: bool,
    ends: Vec<PathEnd>,
    /// "a" or "b": its read-only data (`in_rom_SIDE`), which no call
    /// changes.
    side: String,
    /// Statements run so far, over all paths: a limit, so a big function
    /// says so quickly instead of running for many minutes (change 604).
    steps: usize,
    /// Where the frame's objects whose address is taken start (passed to
    /// a call, stored outside), found by a first run: what a call may
    /// change through a pointer to one ends at the next (change 609).
    taken: Vec<u64>,
    /// Those found on this run.
    found: std::collections::BTreeSet<u64>,
}

fn unsupported<T2>(what: &str) -> Result<T2, String> {
    Err(what.to_string())
}

impl<'s, 'a> Explorer<'s, 'a> {
    fn reg(&mut self, st: &State, r: u8) -> T {
        if let Some(t) = st.regs.get(&r) {
            return t.clone();
        }
        // (An input: the same name on both sides; a vector register's
        // 128 bits.)
        if super::simplify::is_vec(r) && !crate::switches::on("KIRE_SAME_VECTOR_COPIES_OFF") {
            return T::Bv(format!("vreg{r}"), 128);
        }
        let name = match self.f.arg_regs.iter().position(|x| *x == r) {
            Some(k) => format!("arg{k}"),
            None => format!("reg{r}"),
        };
        T::Bv(name, self.full_bits)
    }

    fn eval(&mut self, st: &mut State, e: &Expr) -> Result<T, String> {
        let t = self.eval_inner(st, e)?;
        Ok(self.smt.def(t))
    }

    fn eval_inner(&mut self, st: &mut State, e: &Expr) -> Result<T, String> {
        let wb = |w: u8| 8 * w.clamp(1, 16) as u32;
        Ok(match e {
            Expr::Const(v, w) => T::Bv(bv(*v, wb(*w)), wb(*w)),
            Expr::Global(a) => T::Bv(bv(*a, self.smt.abits), self.smt.abits),
            Expr::Loc(Loc::Reg(r)) | Expr::Loc(Loc::Web(r, _)) => self.reg(st, *r),
            Expr::Loc(Loc::Temp(t)) => match st.temps.get(t) {
                Some(v) => v.clone(),
                None => return unsupported("reads a temporary nothing set"),
            },
            Expr::Loc(_) | Expr::StackAddr(_) | Expr::Param(..) => {
                return unsupported("reads a location of the decompiler's (lifted too far)");
            }
            Expr::Load(a, w, _) => {
                let a = self.eval(st, a)?;
                let a = self.smt.resize(a, self.smt.abits);
                // (16 bytes, a copy through a vector register: as one
                // 128-bit value; wider, not yet. Change 607.)
                if *w > 16 || (*w > 8 && crate::switches::on("KIRE_SAME_VECTOR_COPIES_OFF")) {
                    return unsupported("loads a vector");
                }
                self.in_frame(st, &a);
                if let Some(x) = lit(&a) {
                    // (The last store over these bytes, if it is exactly
                    // them; one overlapping otherwise: not known.)
                    for (sa, sw, v) in st.stores.iter().rev() {
                        if *sa == x && sw == w {
                            return Ok(v.clone());
                        }
                        if *sa < x + *w as u64 && x < sa + *sw as u64 {
                            break;
                        }
                    }
                }
                if self.split() {
                    self.no_straddle(st, &a, *w);
                    self.assume_outside(st, &a);
                    let t = self.load_split(st, &a, *w);
                    T::Bv(t, 8 * *w as u32)
                } else {
                    let m = st.mem.clone();
                    T::Bv(self.smt.load(&m, &a, *w), 8 * *w as u32)
                }
            }
            Expr::Bin(op, a, b, w) => {
                let bits = wb(*w);
                if matches!(op, BinOp::FAdd | BinOp::FSub | BinOp::FMul | BinOp::FDiv) {
                    if crate::switches::on("KIRE_SAME_FLOATS_OFF") || !matches!(bits, 32 | 64) {
                        return unsupported("uses floating point arithmetic");
                    }
                    let x = self.eval(st, a)?;
                    let y = self.eval(st, b)?;
                    let (mut x, mut y) = (self.smt.resize(x, bits), self.smt.resize(y, bits));
                    // (Addition and multiplication commute, in IEEE
                    // arithmetic too: the operands in one order.)
                    if matches!(op, BinOp::FAdd | BinOp::FMul) && y < x {
                        std::mem::swap(&mut x, &mut y);
                    }
                    let name = match op {
                        BinOp::FAdd => "fadd",
                        BinOp::FSub => "fsub",
                        BinOp::FMul => "fmul",
                        _ => "fdiv",
                    };
                    return Ok(self.smt.fp_fun(&format!("{name}{bits}"), &[(x, bits), (y, bits)], bits));
                }
                let x = self.eval(st, a)?;
                let y = self.eval(st, b)?;
                let x = self.smt.resize(x, bits);
                let y = self.smt.resize(y, bits);
                // (`xor eax, eax`: zero, whatever eax held.)
                if x == y && matches!(op, BinOp::Xor | BinOp::Sub) {
                    return Ok(T::Bv(bv(0, bits), bits));
                }
                if bits <= 64
                    && let (Some(p), Some(q)) = (lit(&x), lit(&y))
                {
                    let m = if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 };
                    let c = (q & if bits == 64 { 63 } else { 31 }) as u32;
                    let sx = |v: u64| ((v << (64 - bits)) as i64) >> (64 - bits);
                    let v = match op {
                        BinOp::Add => Some(p.wrapping_add(q)),
                        BinOp::Sub => Some(p.wrapping_sub(q)),
                        BinOp::Mul => Some(p.wrapping_mul(q)),
                        BinOp::And => Some(p & q),
                        BinOp::Or => Some(p | q),
                        BinOp::Xor => Some(p ^ q),
                        BinOp::Shl => Some(if c >= bits { 0 } else { p << c }),
                        BinOp::Shr => Some(if c >= bits { 0 } else { p >> c }),
                        BinOp::Sar => Some((sx(p) >> c.min(63)) as u64),
                        _ => None,
                    };
                    if let Some(v) = v {
                        return Ok(T::Bv(bv(v & m, bits), bits));
                    }
                }
                let s = match op {
                    BinOp::Add => format!("(bvadd {x} {y})"),
                    BinOp::Sub => format!("(bvsub {x} {y})"),
                    BinOp::Mul => format!("(bvmul {x} {y})"),
                    BinOp::SDiv => format!("(bvsdiv {x} {y})"),
                    BinOp::UDiv => format!("(bvudiv {x} {y})"),
                    BinOp::SRem => format!("(bvsrem {x} {y})"),
                    BinOp::URem => format!("(bvurem {x} {y})"),
                    BinOp::And => format!("(bvand {x} {y})"),
                    BinOp::Or => format!("(bvor {x} {y})"),
                    BinOp::Xor => format!("(bvxor {x} {y})"),
                    // (As the emulator: the count's low 5 bits, 6 for 64;
                    // past the width, 0 or the sign.)
                    BinOp::Shl | BinOp::Shr | BinOp::Sar | BinOp::Rol | BinOp::Ror => {
                        let m = if bits == 64 { 63 } else { 31 };
                        let c = format!("(bvand {y} {})", bv(m, bits));
                        match op {
                            BinOp::Shl => format!("(bvshl {x} {c})"),
                            BinOp::Shr => format!("(bvlshr {x} {c})"),
                            BinOp::Sar => format!("(bvashr {x} {c})"),
                            _ => {
                                let k = format!("(bvurem {c} {})", bv(bits as u64, bits));
                                let back = format!("(bvsub {} {k})", bv(bits as u64, bits));
                                if *op == BinOp::Rol {
                                    format!("(bvor (bvshl {x} {k}) (bvlshr {x} {back}))")
                                } else {
                                    format!("(bvor (bvlshr {x} {k}) (bvshl {x} {back}))")
                                }
                            }
                        }
                    }
                    _ => unreachable!(),
                };
                T::Bv(s, bits)
            }
            Expr::Neg(a, w) => {
                let x = self.eval(st, a)?;
                let x = self.smt.resize(x, wb(*w));
                T::Bv(format!("(bvneg {x})"), wb(*w))
            }
            Expr::Not(a, w) => {
                let x = self.eval(st, a)?;
                let x = self.smt.resize(x, wb(*w));
                T::Bv(format!("(bvnot {x})"), wb(*w))
            }
            Expr::LNot(a) => {
                let c = self.eval(st, a)?;
                T::Bool(not(&self.smt.cond(c)))
            }
            Expr::LAnd(a, b) | Expr::LOr(a, b) => {
                let x = self.eval(st, a)?;
                let y = self.eval(st, b)?;
                let (x, y) = (self.smt.cond(x), self.smt.cond(y));
                let and = matches!(e, Expr::LAnd(..));
                T::Bool(match (x.as_str(), y.as_str(), and) {
                    ("false", _, true) | (_, "false", true) => "false".into(),
                    ("true", _, false) | (_, "true", false) => "true".into(),
                    ("true", _, true) | ("false", _, false) => y,
                    (_, "true", true) | (_, "false", false) => x,
                    _ => format!("({} {x} {y})", if and { "and" } else { "or" }),
                })
            }
            Expr::Cmp(op, a, b, w) => {
                let bits = wb(*w);
                if matches!(op, CmpOp::FLt | CmpOp::FLe | CmpOp::FGt | CmpOp::FGe) {
                    if crate::switches::on("KIRE_SAME_FLOATS_OFF") || !matches!(bits, 32 | 64) {
                        return unsupported("compares floating point numbers");
                    }
                    let x = self.eval(st, a)?;
                    let y = self.eval(st, b)?;
                    let (x, y) = (self.smt.resize(x, bits), self.smt.resize(y, bits));
                    // (a > b is b < a: one function for both.)
                    let (name, x, y) = match op {
                        CmpOp::FLt => ("flt", x, y),
                        CmpOp::FLe => ("fle", x, y),
                        CmpOp::FGt => ("flt", y, x),
                        _ => ("fle", y, x),
                    };
                    return Ok(self.smt.fp_fun(&format!("{name}{bits}"), &[(x, bits), (y, bits)], 0));
                }
                let x = self.eval(st, a)?;
                let y = self.eval(st, b)?;
                let x = self.smt.resize(x, bits);
                let y = self.smt.resize(y, bits);
                if bits <= 64
                    && let (Some(p), Some(q)) = (lit(&x), lit(&y))
                {
                    let sx = |v: u64| ((v << (64 - bits)) as i64) >> (64 - bits);
                    let r = match op {
                        CmpOp::Eq => p == q,
                        CmpOp::Ne => p != q,
                        CmpOp::Lt => sx(p) < sx(q),
                        CmpOp::Le => sx(p) <= sx(q),
                        CmpOp::Gt => sx(p) > sx(q),
                        CmpOp::Ge => sx(p) >= sx(q),
                        CmpOp::Ult => p < q,
                        CmpOp::Ule => p <= q,
                        CmpOp::Ugt => p > q,
                        _ => p >= q,
                    };
                    return Ok(T::Bool(r.to_string()));
                }
                T::Bool(match op {
                    CmpOp::Eq => format!("(= {x} {y})"),
                    CmpOp::Ne => format!("(not (= {x} {y}))"),
                    CmpOp::Lt => format!("(bvslt {x} {y})"),
                    CmpOp::Le => format!("(bvsle {x} {y})"),
                    CmpOp::Gt => format!("(bvsgt {x} {y})"),
                    CmpOp::Ge => format!("(bvsge {x} {y})"),
                    CmpOp::Ult => format!("(bvult {x} {y})"),
                    CmpOp::Ule => format!("(bvule {x} {y})"),
                    CmpOp::Ugt => format!("(bvugt {x} {y})"),
                    CmpOp::Uge => format!("(bvuge {x} {y})"),
                    _ => unreachable!(),
                })
            }
            Expr::Trunc(a, w) | Expr::Bits(a, w, _) => {
                let x = self.eval(st, a)?;
                T::Bv(self.smt.resize(x, wb(*w)), wb(*w))
            }
            Expr::Zext(a, f, t) => {
                let x = self.eval(st, a)?;
                let x = self.smt.resize(x, wb(*f));
                T::Bv(self.smt.resize(T::Bv(x, wb(*f)), wb(*t)), wb(*t))
            }
            Expr::Sext(a, f, t) => {
                let x = self.eval(st, a)?;
                T::Bv(self.smt.sext(x, wb(*f), wb(*t)), wb(*t))
            }
            Expr::Select(c, a, b) => {
                let c = self.eval(st, c)?;
                let c = self.smt.cond(c);
                if c == "true" {
                    return self.eval_inner(st, a);
                }
                if c == "false" {
                    return self.eval_inner(st, b);
                }
                let x = self.eval(st, a)?;
                let y = self.eval(st, b)?;
                match (x, y) {
                    (T::Bool(x), T::Bool(y)) => T::Bool(format!("(ite {c} {x} {y})")),
                    (x, y) => {
                        let (_, bx) = self.smt.bits_of(x.clone());
                        let (_, by) = self.smt.bits_of(y.clone());
                        let bits = bx.max(by);
                        let (x, y) = (self.smt.resize(x, bits), self.smt.resize(y, bits));
                        T::Bv(format!("(ite {c} {x} {y})"), bits)
                    }
                }
            }
            Expr::Cond(cc, f) => {
                let f = self.flags(st, f)?;
                T::Bool(self.cc(&f, *cc)?)
            }
            Expr::Call(c, args) => {
                let Callee::Named(n) = &**c else {
                    return unsupported("calls a function inside an expression");
                };
                let mut vals = Vec::new();
                for a in args {
                    let v = self.eval(st, a)?;
                    vals.push(v);
                }
                self.builtin(n, vals)?
            }
            Expr::FConst(v, w) if matches!(w, 4 | 8) && !crate::switches::on("KIRE_SAME_FLOATS_OFF") => {
                if *w == 4 {
                    T::Bv(bv((*v as f32).to_bits() as u64, 32), 32)
                } else {
                    T::Bv(bv(v.to_bits(), 64), 64)
                }
            }
            Expr::IntToFloat(a, f, t) | Expr::FloatToInt(a, f, t) | Expr::FloatToFloat(a, f, t)
                if matches!(f, 1 | 2 | 4 | 8) && matches!(t, 1 | 2 | 4 | 8) && !crate::switches::on("KIRE_SAME_FLOATS_OFF") =>
            {
                let kind = match e {
                    Expr::IntToFloat(..) => "i2f",
                    Expr::FloatToInt(..) => "f2i",
                    _ => "f2f",
                };
                let (fb, tb) = (8 * *f as u32, 8 * *t as u32);
                let x = self.eval(st, a)?;
                let x = self.smt.resize(x, fb);
                self.smt.fp_fun(&format!("{kind}_{fb}_{tb}"), &[(x, fb)], tb)
            }
            Expr::FConst(..) | Expr::IntToFloat(..) | Expr::FloatToInt(..) | Expr::FloatToFloat(..) => {
                return unsupported("uses floating point arithmetic");
            }
            Expr::Flags(..) => return unsupported("reads flags as a value"),
            Expr::Unknown(s) => return Err(format!("has a value the lifter couldn't say ({s})")),
            Expr::Literal(_) => return unsupported("has a string literal (lifted too far)"),
        })
    }

    /// A builtin: those whose meaning is plain written out, the others
    /// uninterpreted (the same name and arguments, the same result).
    fn builtin(&mut self, n: &str, vals: Vec<T>) -> Result<T, String> {
        let one = |me: &mut Self, bits: u32| -> String {
            let v = vals[0].clone();
            me.smt.resize(v, bits)
        };
        Ok(match (n, vals.len()) {
            ("__umulh" | "__mulh", 2) => {
                let bits = match &vals[0] {
                    T::Bv(_, b) => *b,
                    _ => self.full_bits,
                };
                let signed = n == "__mulh";
                let ext = |me: &mut Self, t: T| {
                    if signed {
                        me.smt.sext(t, bits, 2 * bits)
                    } else {
                        let s = me.smt.resize(t, bits);
                        format!("((_ zero_extend {bits}) {s})")
                    }
                };
                let x = ext(self, vals[0].clone());
                let y = ext(self, vals[1].clone());
                T::Bv(format!("((_ extract {} {bits}) (bvmul {x} {y}))", 2 * bits - 1), bits)
            }
            ("__builtin_bswap32" | "__builtin_bswap64", 1) => {
                let bits = if n.ends_with("32") { 32 } else { 64 };
                let x = one(self, bits);
                let parts: Vec<String> = (0..bits / 8).map(|k| format!("((_ extract {} {}) {x})", 8 * k + 7, 8 * k)).collect();
                T::Bv(format!("(concat {})", parts.join(" ")), bits)
            }
            _ => {
                let mut sorts = Vec::new();
                let mut args = Vec::new();
                for v in vals {
                    let (s, b) = self.smt.bits_of(v);
                    sorts.push(format!("(_ BitVec {b})"));
                    args.push(s);
                }
                let fname = format!("|builtin {n} {}|", sorts.join(" "));
                let bits = self.full_bits;
                self.smt.declare_fun(&fname, format!("(declare-fun {fname} ({}) (_ BitVec {bits}))", sorts.join(" ")));
                if args.is_empty() {
                    T::Bv(fname, bits)
                } else {
                    T::Bv(format!("({fname} {})", args.join(" ")), bits)
                }
            }
        })
    }

    fn flags(&mut self, st: &mut State, e: &Expr) -> Result<SymFlags, String> {
        match e {
            Expr::Loc(Loc::Flags) => st.flags.clone().ok_or_else(|| "reads flags nothing has set".to_string()),
            Expr::Flags(op, a, b, w) => {
                if *op == FlagOp::FCmp && (crate::switches::on("KIRE_SAME_FLOATS_OFF") || !matches!(w, 4 | 8)) {
                    return unsupported("compares floating point numbers");
                }
                let a = self.eval(st, a)?;
                let b = self.eval(st, b)?;
                Ok(SymFlags { op: *op, a, b, w: *w })
            }
            _ => unsupported("sets the flags in a way this doesn't follow"),
        }
    }

    /// A condition code from flags, as the emulator works it out.
    fn cc(&mut self, f: &SymFlags, cc: Cc) -> Result<String, String> {
        let w = f.w.clamp(1, 8);
        let bits = 8 * w as u32;
        let a = self.smt.resize(f.a.clone(), bits);
        let b = self.smt.resize(f.b.clone(), bits);
        // (Of constants: worked out here, as the emulator does, so a loop
        // whose counter is known goes one way.)
        if let (Some(x), Some(y)) = (lit(&a), lit(&b))
            && let Some(v) = const_flags(f.op, x, y, bits)
        {
            let t = |c: bool| c.to_string();
            return Ok(Self::combine(cc, &t(v.0), &t(v.1), &t(v.2), &t(v.3), &t(v.4)));
        }
        let z = bv(0, bits);
        let msb = |x: &str| format!("(= ((_ extract {0} {0}) {x}) #b1)", bits - 1);
        // (carry, zero, sign, overflow) as conditions.
        let (cf, r, of): (String, String, String) = match f.op {
            FlagOp::Sub | FlagOp::SubR => {
                let (a, b) = if f.op == FlagOp::Sub { (a, b) } else { (format!("(bvadd {a} {b})"), b) };
                let r = format!("(bvsub {a} {b})");
                let of = format!("(and (not (= {} {})) (not (= {} {})))", msb(&a), msb(&b), msb(&r), msb(&a));
                (format!("(bvult {a} {b})"), r, of)
            }
            FlagOp::AddR | FlagOp::AddCR => {
                let one = if f.op == FlagOp::AddCR { format!("(bvsub {a} {})", bv(1, bits)) } else { a.clone() };
                let x = format!("(bvsub {one} {b})");
                let of = format!("(and (= {} {}) (not (= {} {})))", msb(&x), msb(&b), msb(&a), msb(&x));
                let cf = if f.op == FlagOp::AddCR { format!("(bvule {a} {b})") } else { format!("(bvult {a} {b})") };
                (cf, a.clone(), of)
            }
            FlagOp::SubCR => {
                let x = format!("(bvadd (bvadd {a} {b}) {})", bv(1, bits));
                let of = format!("(and (not (= {} {})) (not (= {} {})))", msb(&x), msb(&b), msb(&a), msb(&x));
                (format!("(bvule {x} {b})"), a.clone(), of)
            }
            FlagOp::Logic => ("false".into(), format!("(bvand {a} {b})"), "false".into()),
            FlagOp::LogicR | FlagOp::ResultOnly => ("false".into(), a.clone(), "false".into()),
            FlagOp::LogicC => (format!("(= ((_ extract 0 0) {b}) #b1)"), a.clone(), "false".into()),
            FlagOp::Bit => {
                let k = format!("(bvurem {b} {})", bv(bits as u64, bits));
                (format!("(= ((_ extract 0 0) (bvlshr {a} {k})) #b1)"), z.clone(), "false".into())
            }
            FlagOp::Mul | FlagOp::UMul => {
                let wide = if f.op == FlagOp::Mul {
                    let (x, y) = (self.smt.sext(f.a.clone(), bits, 2 * bits), self.smt.sext(f.b.clone(), bits, 2 * bits));
                    format!("(bvmul {x} {y})")
                } else {
                    format!("(bvmul ((_ zero_extend {bits}) {a}) ((_ zero_extend {bits}) {b}))")
                };
                let lo = format!("((_ extract {} 0) {wide})", bits - 1);
                let o = if f.op == FlagOp::Mul {
                    format!("(not (= {wide} ((_ sign_extend {bits}) {lo})))")
                } else {
                    format!("(not (= ((_ extract {} {bits}) {wide}) {z}))", 2 * bits - 1)
                };
                (o.clone(), lo, o)
            }
            FlagOp::Fixed => {
                let x = self.smt.resize(f.a.clone(), 64);
                let bit = |k: u32| format!("(= ((_ extract {k} {k}) {x}) #b1)");
                let (cf, zf, sf, of) = (bit(0), bit(1), bit(2), bit(3));
                return Ok(Self::combine(cc, &cf, &zf, &sf, &of, &bit(4)));
            }
            // (x86's flags of `ucomisd`: carry for less or unordered, zero
            // for equal or unordered, parity for unordered; as unknown
            // functions, `fp_fun`.)
            FlagOp::FCmp => {
                let lt = self.smt.fp_fun(&format!("flt{bits}"), &[(a.clone(), bits), (b.clone(), bits)], 0);
                let eq = self.smt.fp_fun(&format!("feq{bits}"), &[(a.clone(), bits), (b.clone(), bits)], 0);
                let un = self.smt.fp_fun(&format!("funord{bits}"), &[(a.clone(), bits), (b.clone(), bits)], 0);
                let (T::Bool(lt), T::Bool(eq), T::Bool(un)) = (lt, eq, un) else { unreachable!() };
                let cf = format!("(or {un} {lt})");
                let zf = format!("(or {un} {eq})");
                return Ok(Self::combine(cc, &cf, &zf, "false", "false", &un));
            }
        };
        let r = self.smt.def(T::Bv(r, bits));
        let T::Bv(r, _) = r else { unreachable!() };
        let zf = format!("(= {r} {z})");
        let sf = msb(&r);
        // (The parity of the low byte: an even number of ones, set.)
        let mut acc = format!("((_ extract 0 0) {r})");
        for k in 1..8 {
            acc = format!("(bvxor {acc} ((_ extract {k} {k}) {r}))");
        }
        let pf = format!("(= #b0 {acc})");
        Ok(Self::combine(cc, &cf, &zf, &sf, &of, &pf))
    }

    fn combine(cc: Cc, cf: &str, zf: &str, sf: &str, of: &str, pf: &str) -> String {
        // (Known flags: the condition known.)
        let known = |x: &str| x == "true" || x == "false";
        if [cf, zf, sf, of, pf].iter().all(|x| known(x)) {
            let b = |x: &str| x == "true";
            let (cf, zf, sf, of, pf) = (b(cf), b(zf), b(sf), b(of), b(pf));
            return match cc {
                Cc::O => of,
                Cc::No => !of,
                Cc::B => cf,
                Cc::Ae => !cf,
                Cc::E => zf,
                Cc::Ne => !zf,
                Cc::Be => cf || zf,
                Cc::A => !cf && !zf,
                Cc::S => sf,
                Cc::Ns => !sf,
                Cc::P => pf,
                Cc::Np => !pf,
                Cc::L => sf != of,
                Cc::Ge => sf == of,
                Cc::Le => zf || sf != of,
                Cc::G => !zf && sf == of,
            }
            .to_string();
        }
        match cc {
            Cc::O => of.to_string(),
            Cc::No => format!("(not {of})"),
            Cc::B => cf.to_string(),
            Cc::Ae => format!("(not {cf})"),
            Cc::E => zf.to_string(),
            Cc::Ne => format!("(not {zf})"),
            Cc::Be => format!("(or {cf} {zf})"),
            Cc::A => format!("(and (not {cf}) (not {zf}))"),
            Cc::S => sf.to_string(),
            Cc::Ns => format!("(not {sf})"),
            Cc::P => pf.to_string(),
            Cc::Np => format!("(not {pf})"),
            Cc::L => format!("(not (= {sf} {of}))"),
            Cc::Ge => format!("(= {sf} {of})"),
            Cc::Le => format!("(or {zf} (not (= {sf} {of})))"),
            Cc::G => format!("(and (not {zf}) (= {sf} {of}))"),
        }
    }

    /// Memory as a call sees it: the frame's bytes hidden (zeros), so the
    /// two sides' different frames don't make the same call differ.
    fn outside_frame(&mut self, m: &str) -> String {
        let ab = self.smt.abits;
        self.smt.def_mem(format!("(lambda ((x (_ BitVec {ab}))) (ite (outside x) (select {m} x) #x00))"))
    }

    /// A call, uninterpreted: its result, the registers it changes and
    /// memory outside the frame, functions of its name, its argument
    /// registers and that memory.
    fn call(&mut self, st: &mut State, callee: &Callee, clobbers: &[Loc]) -> Result<(), String> {
        if !crate::switches::on("KIRE_SAME_CALLS_UF") {
            return self.call_lockstep(st, callee, clobbers);
        }
        let name = match callee {
            Callee::Named(n) => n.clone(),
            Callee::Addr(a) => (self.ctx.name_at)(*a).unwrap_or_else(|| format!("sub_{a:x}")),
            Callee::Ptr(_) => "(through a pointer)".to_string(),
        };
        let fb = self.full_bits;
        let mut args: Vec<String> = Vec::new();
        let regs = self.f.arg_regs.clone();
        for r in regs {
            let v = self.reg(st, r);
            args.push(self.smt.resize(v, fb));
        }
        if let Callee::Ptr(e) = callee {
            let t = self.eval(st, e)?;
            args.push(self.smt.resize(t, fb));
        }
        let m = st.mem.clone();
        let seen = self.outside_frame(&m);
        let ab = self.smt.abits;
        let n = args.len();
        let arg_sorts = vec![format!("(_ BitVec {fb})"); n].join(" ");
        let msort = self.smt.mem_sort();
        let key = name.replace('|', "_");
        let all = format!("{} {seen}", args.join(" "));
        // Each changed register.
        for c in clobbers {
            let Loc::Reg(r) = c else { continue };
            let f = format!("|call {key} r{r}|");
            self.smt.declare_fun(&f, format!("(declare-fun {f} ({arg_sorts} {msort}) (_ BitVec {fb}))"));
            let t = self.smt.def(T::Bv(format!("({f} {all})"), fb));
            st.regs.insert(*r, t);
        }
        // (The result register, when the call's clobbers don't list it.)
        let rr = self.f.ret_regs.0;
        if !clobbers.contains(&Loc::Reg(rr)) {
            let f = format!("|call {key} r{rr}|");
            self.smt.declare_fun(&f, format!("(declare-fun {f} ({arg_sorts} {msort}) (_ BitVec {fb}))"));
            let t = self.smt.def(T::Bv(format!("({f} {all})"), fb));
            st.regs.insert(rr, t);
        }
        let f = format!("|call {key} memory|");
        self.smt.declare_fun(&f, format!("(declare-fun {f} ({arg_sorts} {msort}) {msort})"));
        let after = self.smt.def_mem(format!("({f} {all})"));
        st.mem = self.smt.def_mem(format!(
            "(lambda ((x (_ BitVec {ab}))) (ite (outside x) (select {after} x) (select {m} x)))"
        ));
        st.flags = None;
        st.stores.clear();
        Ok(())
    }

    /// A call in lockstep (as difftest compares calls): the k-th call of a
    /// path is compared with the other side's k-th (the same callee, the
    /// same arguments, the same memory outside the frame: `compare` asks
    /// for any input where they differ); its result and the memory outside
    /// the frame after it are new unknowns, the same for both sides' k-th
    /// call.
    fn call_lockstep(&mut self, st: &mut State, callee: &Callee, clobbers: &[Loc]) -> Result<(), String> {
        let name = match callee {
            Callee::Named(n) => n.clone(),
            Callee::Addr(a) => (self.ctx.name_at)(*a).unwrap_or_else(|| format!("sub_{a:x}")),
            Callee::Ptr(_) => "(through a pointer)".to_string(),
        };
        let fb = self.full_bits;
        // The arguments compared: the prototype's integer ones at their
        // widths (a register beyond them holds whatever it held), else
        // every argument register.
        // (How many it takes not known (through a pointer, variadic, not
        // analysed): a register the path didn't set holds what came in,
        // and the other side may have set it for nothing: not compared.
        // OpenSSL's `a6->f_48(a4, a5, a6->f_50, a4, a5)` with r9 still a6.
        // Change 606.)
        let proto = self.ctx.callee_proto(callee);
        let counted = matches!(&proto, Some(pr) if !pr.variadic)
            || matches!(callee, Callee::Addr(t) if self.ctx.known_ref().get(t).is_some_and(|k| !k.variadic));
        let widths: Vec<u32> = match proto {
            Some(pr) if !pr.variadic => {
                pr.params.iter().filter(|x| !x.ty.is_float()).map(|x| 8 * x.ty.size.clamp(1, fb / 8)).take(self.f.arg_regs.len()).collect()
            }
            // (No prototype: as many as the analysis says it reads, as
            // the binary's function takes them; registers beyond hold what
            // each side left there: Lua's `sub_7140(a1)`, change 605.)
            _ => match callee {
                Callee::Addr(t) if !crate::switches::on("KIRE_SAME_ALL_ARG_REGS") => {
                    match self.ctx.known_ref().get(t).filter(|k| !k.variadic).map(|k| k.args) {
                        Some(n) => vec![fb; n.min(self.f.arg_regs.len())],
                        None => vec![fb; self.f.arg_regs.len()],
                    }
                }
                _ => vec![fb; self.f.arg_regs.len()],
            },
        };
        let mut args: Vec<String> = Vec::new();
        let regs = self.f.arg_regs.clone();
        for (r, w) in regs.into_iter().zip(widths) {
            let v = self.reg(st, r);
            let v = self.smt.resize(v, w);
            args.push(self.smt.resize(T::Bv(v, w), fb));
        }
        if let Callee::Ptr(e) = callee {
            let t = self.eval(st, e)?;
            args.push(self.smt.resize(t, fb));
        }
        let regs2 = self.f.arg_regs.clone();
        let frame: Vec<bool> = args
            .iter()
            .enumerate()
            .map(|(j, a)| {
                self.smt.stack_derived(a)
                    || (!counted
                        && !crate::switches::on("KIRE_SAME_UNSET_ARGS_COMPARED")
                        && regs2.get(j).is_some_and(|r| !st.written.contains(r)))
            })
            .collect();
        // (Pointers into the frame passed: what the callee leaves in the
        // frame there, read back after (`lua_getinfo(L, "Slnt", &ar)`,
        // then `ar.namewhat`; `luaL_checklstring(L, 2, &l)`, then `l`), the
        // same on both sides at the same offset from the j-th such pointer,
        // up to 4 KB above it, the nearest pointer below an address
        // deciding. Change 609, `KIRE_SAME_CALLS_LEAVE_FRAME`.)
        let fptrs: Vec<String> = if self.split() && !crate::switches::on("KIRE_SAME_CALLS_LEAVE_FRAME") {
            args.iter().filter(|a| self.smt.frame_pointer(a)).cloned().collect()
        } else {
            Vec::new()
        };
        let m = st.mem.clone();
        let seen = if self.split() { m.clone() } else { self.outside_frame(&m) };
        let n = self.smt.callees.len() as u64;
        let id = *self.smt.callees.entry(name).or_insert(n);
        let k = st.calls.len();
        st.calls.push(CallRec { callee: id, args, frame, seen });
        let ab = self.smt.abits;
        // (Not a register the calling convention has callees keep: what
        // the analysis says a callee may change can be more than it does,
        // and the recompiled code relies on the convention: Lua's
        // `lua_rawset` keeps L in rbx across `index2value`. Change 608,
        // `KIRE_SAME_CLOBBERS_AS_LISTED`.)
        let keep: Vec<u8> = if crate::switches::on("KIRE_SAME_CLOBBERS_AS_LISTED") { Vec::new() } else { self.f.preserved.clone() };
        // (The callee's own clobbers when the analysis has them: gcc's
        // interprocedural register allocation lets the binary keep rdi
        // across a static callee that leaves it, Lua's `index2value`;
        // the call's own list is the convention's. Change 608.)
        let known_clobbers: Option<Vec<Loc>> = match callee {
            Callee::Addr(t) if !crate::switches::on("KIRE_SAME_CLOBBERS_AS_LISTED") => {
                self.ctx.known_ref().get(t).map(|k| k.clobbers.clone())
            }
            _ => None,
        };
        let clobbers: &[Loc] = known_clobbers.as_deref().unwrap_or(clobbers);
        let mut changed: Vec<u8> = clobbers
            .iter()
            .filter_map(|c| if let Loc::Reg(r) = c { Some(*r) } else { None })
            .filter(|r| !keep.contains(r) && *r != self.f.sp)
            .collect();
        if !changed.contains(&self.f.ret_regs.0) {
            changed.push(self.f.ret_regs.0);
        }
        for r in changed {
            // (Only the result counts as set: a register a call left
            // garbage in isn't an argument to a call of unknown arity,
            // BusyBox's `sub_6092a` with rdx as `sub_60703` left it before
            // the variadic `sub_121a0("if%d", a1)`. Change 610,
            // `KIRE_SAME_CLOBBERED_ARGS_COMPARED`.)
            if r == self.f.ret_regs.0 || crate::switches::on("KIRE_SAME_CLOBBERED_ARGS_COMPARED") {
                st.written.insert(r);
            } else {
                st.written.remove(&r);
            }
            let c = format!("|call{k} r{r}|");
            // (A callee's result doesn't point into the caller's frame,
            // whose layout each side has its own: a pointer read back
            // through it differed, Lua's `index2value`. Change 608.)
            if crate::switches::on("KIRE_SAME_RESULTS_INTO_FRAME") {
                self.smt.declare_fun(&c, format!("(declare-const {c} (_ BitVec {fb}))"));
            } else {
                self.smt.declare_fun(&c, format!("(declare-const {c} (_ BitVec {fb}))\n(assert (outside {c}))"));
            }
            st.regs.insert(r, T::Bv(c, fb));
        }
        let c = format!("|call{k} memory|");
        let msort = self.smt.mem_sort();
        self.smt.declare_fun(&c, format!("(declare-const {c} {msort})"));
        // (Read-only data stays as it is: the GOT of a recompiled
        // function read after a call, `mov rsi, [rip+warnfon@GOT]`.)
        let side = self.side.clone();
        for p in &fptrs {
            if let Some(v) = lit(p) {
                self.found.insert(v);
            }
        }
        if !fptrs.is_empty() {
            let ab = self.smt.abits;
            // (Up to the next object whose address is taken, at most 4 KB;
            // the frame's top, the return address, not.)
            let top = stack_top(ab);
            let taken = self.taken.clone();
            let inw = |p: &str| {
                let size = match lit(p) {
                    Some(v) if v < top => {
                        let next = taken.iter().copied().filter(|&t| t > v).min().unwrap_or(top);
                        next.min(top).min(v + 0x1000) - v
                    }
                    _ => 0x1000,
                };
                format!("(bvult (bvsub x {p}) {})", bv(size, ab))
            };
            let mut e = format!("(select {} x)", st.fmem);
            for (j, p) in fptrs.iter().enumerate().rev() {
                let fj = format!("|call{k} frame {j}|");
                self.smt.declare_fun(&fj, format!("(declare-const {fj} {msort})"));
                let mut cond = vec![inw(p)];
                for (i, q) in fptrs.iter().enumerate() {
                    if i != j {
                        cond.push(format!("(not (and {} (bvugt {q} {p})))", inw(q)));
                    }
                }
                let cond = match &cond[..] {
                    [one] => one.clone(),
                    _ => format!("(and {})", cond.join(" ")),
                };
                e = format!("(ite {cond} (select {fj} (bvsub x {p})) {e})");
            }
            st.fmem = self.smt.def_mem(format!("(lambda ((x (_ BitVec {ab}))) {e})"));
        }
        st.mem = if self.split() {
            c.clone()
        } else {
            self.smt.def_mem(format!(
                "(lambda ((x (_ BitVec {ab}))) (ite (and (outside x) (not (in_rom_{side} x))) (select {c} x) (select {m} x)))"
            ))
        };
        st.flags = None;
        // (What the function stored in its own frame at known places stays
        // known across a call that gets no pointer that could reach it,
        // the frame being kept apart (608): a register spilled before the
        // call and read back after is the value it was, not something read
        // from the frame, which counted as derived from the stack pointer
        // and so as an address in the frame (clang BusyBox's `full_read`,
        // whose `errno` pointer was read from the wrong memory). Change
        // 617, `KIRE_SAME_FRAME_STORES_FORGOTTEN`.)
        if self.split() && !crate::switches::on("KIRE_SAME_FRAME_STORES_FORGOTTEN") {
            let (lo, hi) = self::frame(self.smt.abits);
            let below = fptrs.iter().map(|p| lit(p)).collect::<Option<Vec<u64>>>().map(|v| v.into_iter().min().unwrap_or(hi));
            match below {
                Some(b) => st.stores.retain(|&(x, w, _)| x >= lo && x + w as u64 <= b.min(hi)),
                None => st.stores.clear(),
            }
        } else {
            st.stores.clear();
        }
        Ok(())
    }

    /// Memory kept as two arrays, outside the frame and the frame (change
    /// 608): no lambdas, which made the solver time out on many paths.
    fn split(&self) -> bool {
        split_on()
    }

    /// Which memory an address is in: Some(true) outside the frame,
    /// Some(false) in it, None not known (both, by a condition).
    fn where_is(&self, a: &str) -> Option<bool> {
        let (lo, hi) = frame(self.smt.abits);
        if let Some(x) = lit(a) {
            return Some(x < lo || x >= hi);
        }
        if self.smt.stack_derived(a) {
            return Some(false);
        }
        (!crate::switches::on("KIRE_SAME_POINTERS_INTO_FRAME")).then_some(true)
    }

    /// An access of `w` bytes at an address not known lies wholly on one
    /// side of each boundary (the frame's, the read-only data's): a C
    /// object doesn't straddle them; the solver had read half of a
    /// pointer from each side (Lua's `lua_rawset`). Change 608.
    fn no_straddle(&mut self, st: &mut State, a: &str, w: u8) {
        if w <= 1 || lit(a).is_some() {
            return;
        }
        let ab = self.smt.abits;
        let end = format!("(bvadd {a} {})", bv(w as u64 - 1, ab));
        let side = self.side.clone();
        st.pc.push(format!("(= (outside {a}) (outside {end}))"));
        st.pc.push(format!("(= (in_rom_{side} {a}) (in_rom_{side} {end}))"));
    }

    /// An address not made from the stack pointer is assumed outside the
    /// frame (memory, results and arguments don't hold the frame's
    /// addresses: a pointer read from memory into the frame had reached each
    /// side's own layout, Lua's `lua_rawset`). Change 608,
    /// `KIRE_SAME_POINTERS_INTO_FRAME`.
    fn assume_outside(&mut self, st: &mut State, a: &str) {
        if lit(a).is_none() && !self.smt.stack_derived(a) && !crate::switches::on("KIRE_SAME_POINTERS_INTO_FRAME") {
            st.pc.push(format!("(outside {a})"));
        }
    }

    fn load_split(&mut self, st: &State, a: &str, w: u8) -> String {
        let (m, f) = (st.mem.clone(), st.fmem.clone());
        // (Outside the frame, the binary's read-only data where it is,
        // read from it: memory never holds it, so nothing has to lay it
        // over memory again after each call.)
        let side = self.side.clone();
        let rom = format!("rom_{side}");
        let x = self.smt.load(&m, a, w);
        let r = self.smt.load(&rom, a, w);
        let pred = if lit(a).is_some() { "in_rom" } else { "in_rom_sym" };
        let outside = format!("(ite ({pred}_{side} {a}) {r} {x})");
        match self.where_is(a) {
            Some(true) => outside,
            Some(false) => self.smt.load(&f, a, w),
            None => {
                let y = self.smt.load(&f, a, w);
                format!("(ite (outside {a}) {outside} {y})")
            }
        }
    }

    fn store_split(&mut self, st: &mut State, a: &str, v: &str, w: u8) {
        let (m, f) = (st.mem.clone(), st.fmem.clone());
        let at = self.where_is(a);
        // (A pointer into the frame stored outside it: the n-th such on
        // both sides is the same pointer, as each side's frame layout puts
        // the local elsewhere; Lua's parser linking `&bl` into
        // `fs->bl`, `sub_18c50`. Change 609,
        // `KIRE_SAME_FRAME_POINTERS_STORED_AS_THEY_ARE`.)
        let fr;
        let v = if at != Some(false)
            && w == self.f.full
            && self.smt.frame_pointer(v)
            && !crate::switches::on("KIRE_SAME_FRAME_POINTERS_STORED_AS_THEY_ARE")
        {
            if let Some(x) = lit(v) {
                self.found.insert(x);
            }
            let c = format!("|frameref {}|", st.framerefs);
            st.framerefs += 1;
            let bits = 8 * self.f.full as u32;
            self.smt.declare_fun(&c, format!("(declare-const {c} (_ BitVec {bits}))\n(assert (not (outside {c})))"));
            fr = c;
            fr.as_str()
        } else {
            v
        };
        match at {
            Some(true) => {
                let t = self.smt.store(&m, a, v, w);
                st.mem = self.smt.def_mem(t);
            }
            Some(false) => {
                let t = self.smt.store(&f, a, v, w);
                st.fmem = self.smt.def_mem(t);
            }
            None => {
                let t = self.smt.store(&m, a, v, w);
                let t = self.smt.def_mem(t);
                st.mem = self.smt.def_mem(format!("(ite (outside {a}) {t} {m})"));
                let u = self.smt.store(&f, a, v, w);
                let u = self.smt.def_mem(u);
                st.fmem = self.smt.def_mem(format!("(ite (outside {a}) {f} {u})"));
            }
        }
    }

    /// An address made from the stack pointer and a value not known
    /// (`buf[n]`, `n` a callee's result): assumed inside the frame, as C
    /// keeps it; out of it each side's frame layout puts the bytes in
    /// other places (BusyBox's `read_pid`). Change 606,
    /// `KIRE_SAME_FRAME_ACCESS_ANYWHERE`.
    fn in_frame(&mut self, st: &mut State, a: &str) {
        if lit(a).is_none() && self.smt.stack_derived(a) && !crate::switches::on("KIRE_SAME_FRAME_ACCESS_ANYWHERE") {
            st.pc.push(format!("(not (outside {a}))"));
        }
    }

    fn exec_block(&mut self, mut st: State, bi: usize) -> Result<(), String> {
        if self.ends.len() >= self.max_paths {
            self.bounded = true;
            return Ok(());
        }
        let v = st.visits.entry(bi).or_insert(0);
        *v += 1;
        if *v > self.rounds {
            self.bounded = true;
            return Ok(());
        }
        let f = self.f;
        let b = &f.blocks[bi];
        let goto = |me: &mut Self, st: State, t: u64| -> Result<(), String> {
            match f.blocks.iter().position(|x| x.start == t) {
                Some(i) => me.exec_block(st, i),
                None => Err(format!("jumps to 0x{t:x}, outside the function")),
            }
        };
        for s in &b.stmts {
            self.steps += 1;
            if self.steps > 400_000 && !crate::switches::on("KIRE_SAME_NO_STEP_LIMIT") {
                return unsupported("is too much to follow (400,000 statements over its paths): fewer rounds");
            }
            match &s.kind {
                StmtKind::Assign(Loc::Reg(r), e) => {
                    st.written.insert(*r);
                    let v = self.eval(&mut st, e)?;
                    let fb = self.full_bits;
                    let v = match v {
                        T::Bool(_) => T::Bv(self.smt.resize(v, fb), fb),
                        T::Bv(s2, b2) if b2 < fb => T::Bv(self.smt.resize(T::Bv(s2, b2), fb), fb),
                        v => v,
                    };
                    st.regs.insert(*r, v);
                }
                StmtKind::Assign(Loc::Temp(t), e) => {
                    let v = self.eval(&mut st, e)?;
                    st.temps.insert(*t, v);
                }
                // (Flags left undefined, `div`'s, or that this doesn't
                // follow, `sbb eax, eax`'s: none, an error only where a
                // condition reads them; they are mostly set again first.
                // Change 616, `KIRE_SAME_UNKNOWN_FLAGS_FAIL`.)
                StmtKind::Assign(Loc::Flags, Expr::Unknown(_)) if !crate::switches::on("KIRE_SAME_UNKNOWN_FLAGS_FAIL") => {
                    st.flags = None;
                }
                StmtKind::Assign(Loc::Flags, e) => {
                    let fl = self.flags(&mut st, e)?;
                    st.flags = Some(fl);
                }
                StmtKind::Assign(..) => return unsupported("writes a location of the decompiler's (lifted too far)"),
                StmtKind::Store(a, v, w) => {
                    if *w > 16 || (*w > 8 && crate::switches::on("KIRE_SAME_VECTOR_COPIES_OFF")) {
                        return unsupported("stores a vector");
                    }
                    let a = self.eval(&mut st, a)?;
                    let a = self.smt.resize(a, self.smt.abits);
                    self.in_frame(&mut st, &a);
                    let v = self.eval(&mut st, v)?;
                    let v = self.smt.resize(v, 8 * *w as u32);
                    match lit(&a) {
                        Some(x) => st.stores.push((x, *w, T::Bv(v.clone(), 8 * *w as u32))),
                        // (A store outside the frame doesn't touch what is
                        // known of it: change 617.)
                        None if self.split()
                            && self.where_is(&a) == Some(true)
                            && !crate::switches::on("KIRE_SAME_FRAME_STORES_FORGOTTEN") =>
                        {
                            let (lo, hi) = frame(self.smt.abits);
                            st.stores.retain(|&(x, _, _)| x >= lo && x < hi);
                        }
                        None => st.stores.clear(),
                    }
                    if self.split() {
                        self.no_straddle(&mut st, &a, *w);
                        self.assume_outside(&mut st, &a);
                        self.store_split(&mut st, &a, &v, *w);
                    } else {
                        let m = st.mem.clone();
                        let text = self.smt.store(&m, &a, &v, *w);
                        st.mem = self.smt.def_mem(text);
                    }
                }
                StmtKind::Call { callee, clobbers, tail, .. } => {
                    self.call(&mut st, callee, clobbers)?;
                    if *tail {
                        return self.end(st);
                    }
                }
                StmtKind::Asm { text, .. } => {
                    return Err(format!("has an instruction the lifter doesn't translate ({text})"));
                }
                StmtKind::Nop => {}
                StmtKind::Jump(t) => return goto(self, st, *t),
                StmtKind::Branch(c, t, e) => {
                    let c = self.eval(&mut st, c)?;
                    let c = self.smt.cond(c);
                    // (A condition known: one way only.)
                    if c == "true" {
                        return goto(self, st, *t);
                    }
                    if c == "false" {
                        return goto(self, st, *e);
                    }
                    let mut yes = st.clone();
                    yes.pc.push(c.clone());
                    goto(self, yes, *t)?;
                    let mut no = st;
                    no.pc.push(not(&c));
                    goto(self, no, *e)?;
                    return Ok(());
                }
                StmtKind::IndirectJump(e, targets) => {
                    if targets.is_empty() {
                        return unsupported("jumps through a pointer to places not known");
                    }
                    let x = self.eval(&mut st, e)?;
                    let x = self.smt.resize(x, self.smt.abits);
                    for t in targets.iter().filter(|t| **t != super::TABLE_HOLE) {
                        let mut one = st.clone();
                        one.pc.push(format!("(= {x} {})", bv(*t, self.smt.abits)));
                        goto(self, one, *t)?;
                    }
                    return Ok(());
                }
                StmtKind::Return(_) => return self.end(st),
                StmtKind::NoReturn => {
                    // (A path that ends in a call that doesn't return
                    // (`luaG_runerror`): an end too, its calls and memory
                    // compared, its result none (0 on both sides); a case
                    // telling the functions apart is then not said, as one
                    // side may go on after the call. Before change 625 left
                    // out: "no path returns" for every function that only
                    // ends so. `KIRE_SAME_NORETURN_ENDS_OFF`.)
                    // (Not the stack protector's failure, `__stack_chk_fail`:
                    // the C leaves its check out (the compiler adds it), so
                    // the one side ends there where the other returns, and
                    // a case the solver gives of a canary changed is no
                    // case: gcc Lua's `luaD_pcall`, `str_rep`, "same"
                    // before change 625 and "unknown" after. Left out as
                    // before. `KIRE_SAME_STACK_CHK_ENDS`.)
                    let guard = !crate::switches::on("KIRE_SAME_STACK_CHK_ENDS")
                        && b.stmts.iter().rev().find_map(|x| match &x.kind {
                            StmtKind::Call { callee, .. } => Some(match callee {
                                Callee::Named(n) => Some(n.clone()),
                                Callee::Addr(a) => (self.ctx.name_at)(*a),
                                Callee::Ptr(_) => None,
                            }),
                            _ => None,
                        })
                        .flatten()
                        .is_some_and(|n| {
                            let n = n.split('@').next().unwrap_or(&n).trim_start_matches('_');
                            matches!(n, "stack_chk_fail" | "stack_chk_fail_local" | "report_gsfailure" | "security_check_cookie")
                        });
                    if crate::switches::on("KIRE_SAME_NORETURN_ENDS_OFF") || guard {
                        self.bounded = true;
                        return Ok(());
                    }
                    self.smt.noreturn = true;
                    let mut st = st;
                    let rr = self.f.ret_regs.0;
                    st.regs.insert(rr, T::Bv(bv(0, self.full_bits), self.full_bits));
                    return self.end(st);
                }
            }
        }
        // Running on into the next block.
        match b.succs.first() {
            Some(&n) => self.exec_block(st, n),
            None => unsupported("runs off the end of its code"),
        }
    }

    fn end(&mut self, st: State) -> Result<(), String> {
        let rr = self.f.ret_regs.0;
        let v = self.reg(&st, rr);
        let rb = self.ret_bits.max(8);
        let ret = self.smt.resize(v, rb);
        let pc = match st.pc.len() {
            0 => "true".to_string(),
            1 => st.pc[0].clone(),
            _ => format!("(and {})", st.pc.join(" ")),
        };
        let pc = match self.smt.def(T::Bool(pc)) {
            T::Bool(s) => s,
            _ => unreachable!(),
        };
        self.ends.push(PathEnd { pc, ret, mem: st.mem, calls: st.calls });
        Ok(())
    }
}

/// What a piece leaves, for every path: (paths' conditions covered,
/// result, memory) as terms, and whether the paths were all followed.
/// The binary's read-only data the function refers to (a table of
/// constants: what is in the file is what it reads), laid over memory
/// for its side: `in_rom_SIDE` says where, `mem_init_SIDE` is memory
/// with it.
fn rom(smt: &mut Smt, p: &Piece, f: &Func, side: &str) {
    let ab = smt.abits;
    let ro: Vec<&crate::model::Section> = p
        .obj
        .sections
        .iter()
        .chain(p.also.into_iter().flat_map(|o| o.sections.iter()))
        // (And the GOT the object linker made for a recompiled function:
        // the addresses it holds are fixed, `mov rsi, [rip+warnfon@GOT]`.)
        .filter(|s| s.alloc && s.contents && !s.code && (s.flags.iter().any(|x| x == "READONLY")
            || s.name == ".kire.got"
            // (And the binary's own GOT: its addresses are fixed once loaded,
            // and the file holds them, `R_X86_64_RELATIVE`'s too: clang
            // BusyBox's `echo_stream` reads `bb_common_bufsiz1` through it.
            // Change 606.)
            || (s.name == ".got" && !crate::switches::on("KIRE_SAME_GOT_WRITABLE"))
            // (And `.data.rel.ro`, read-only once relocated: the pointers
            // it holds are in the file, OpenSSL's `sub_2e5d80` storing a
            // method table's function pointer it read there, which the C
            // writes as `sub_2e5ec0`. Change 617,
            // `KIRE_SAME_RELRO_WRITABLE`.)
            || (s.name.starts_with(".data.rel.ro") && !crate::switches::on("KIRE_SAME_RELRO_WRITABLE"))) && !s.data.is_empty())
        .collect();
    let mut wins: Vec<(u64, u64)> = Vec::new();
    for b in &f.blocks {
        for st in &b.stmts {
            for e in st.exprs() {
                e.walk(&mut |x| {
                    let g = match x {
                        Expr::Global(g) => *g,
                        Expr::Const(g, w) if *w >= 4 => *g,
                        _ => return,
                    };
                    if let Some(sec) = ro.iter().find(|s| g >= s.vma && g < s.vma + s.data.len() as u64) {
                        let end = sec.vma + sec.data.len() as u64;
                        wins.push((g.saturating_sub(64).max(sec.vma), (g + 4096).min(end)));
                    }
                });
            }
        }
    }
    wins.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (lo, hi) in wins {
        match merged.last_mut() {
            Some(m) if lo <= m.1 => m.1 = m.1.max(hi),
            _ => merged.push((lo, hi)),
        }
    }
    // (At most 64 KB of it.)
    let mut total = 0;
    merged.retain(|(lo, hi)| {
        total += hi - lo;
        total <= 0x1_0000
    });
    let ms = smt.mem_sort();
    // (Each byte from the section it is in: a window can run on into the
    // next section, OpenSSL's crashed here; the stores written in one go,
    // not the whole term copied for each byte.)
    let mut tail = String::new();
    let mut n = 0usize;
    for &(lo, hi) in &merged {
        for a in lo..hi {
            let Some(sec) = ro.iter().find(|s| a >= s.vma && a < s.vma + s.data.len() as u64) else { continue };
            let byte = sec.data[(a - sec.vma) as usize];
            if byte != 0 {
                tail.push_str(&format!(" {} {})", bv(a, ab), bv(byte as u64, 8)));
                n += 1;
            }
        }
    }
    let arr = format!("{}((as const {ms}) #x00){tail}", "(store ".repeat(n));
    smt.lines.push(format!("(define-fun rom_{side} () {ms} {arr})"));
    let inside: Vec<String> = merged.iter().map(|(lo, hi)| format!("(and (bvuge x {}) (bvult x {}))", bv(*lo, ab), bv(*hi, ab))).collect();
    let cond = match inside.len() {
        0 => "false".to_string(),
        1 => inside[0].clone(),
        _ => format!("(or {})", inside.join(" ")),
    };
    smt.lines.push(format!("(define-fun in_rom_{side} ((x (_ BitVec {ab}))) Bool {cond})"));
    // (Read at an address the code doesn't name, a pointer read from
    // memory or given: not the recompiled object's own read-only data and
    // GOT, which the binary hasn't, else its bytes read differently on the
    // two sides (clang BusyBox's `full_read`, `errno`'s pointer taken to
    // point into the object's GOT); only the binary's. Change 617,
    // `KIRE_SAME_POINTERS_INTO_OBJECT`.)
    let own = |lo: u64| p.also.is_some() && p.obj.sections.iter().any(|s| s.alloc && lo >= s.vma && lo < s.vma + s.data.len() as u64);
    let sym: Vec<String> = merged
        .iter()
        .filter(|(lo, _)| crate::switches::on("KIRE_SAME_POINTERS_INTO_OBJECT") || !own(*lo))
        .map(|(lo, hi)| format!("(and (bvuge x {}) (bvult x {}))", bv(*lo, ab), bv(*hi, ab)))
        .collect();
    let cond = match sym.len() {
        0 => "false".to_string(),
        1 => sym[0].clone(),
        _ => format!("(or {})", sym.join(" ")),
    };
    smt.lines.push(format!("(define-fun in_rom_sym_{side} ((x (_ BitVec {ab}))) Bool {cond})"));
    if crate::switches::on("KIRE_SAME_MEMORY_LAMBDAS") || crate::switches::on("KIRE_SAME_CALLS_UF") {
        smt.lines.push(format!(
            "(define-fun mem_init_{side} () {ms} (lambda ((x (_ BitVec {ab}))) (ite (in_rom_{side} x) (select rom_{side} x) (select mem0 x))))"
        ));
    } else {
        smt.lines.push(format!("(define-fun mem_init_{side} () {ms} mem0)"));
    }
}

fn explore(smt: &mut Smt, p: &Piece, f: &Func, ret_bits: u32, o: &Options, side: &str) -> Result<Explored, String> {
    // (A first run, on a query of its own, for the frame's objects whose
    // address is taken: change 609. And when no path returns within the
    // rounds, a loop going round a known number of times (Lua's
    // `luaX_init` over its 22 reserved words): again with 4 and 16 times
    // the rounds, as far as the statement limit lets it. Change 615,
    // `KIRE_SAME_ROUNDS_FIXED`.)
    let probing = !crate::switches::on("KIRE_SAME_CALLS_LEAVE_FRAME") && split_on();
    let more_rounds = !crate::switches::on("KIRE_SAME_ROUNDS_FIXED");
    let mut o2 = o.clone();
    let mut taken: Vec<u64> = Vec::new();
    if probing || more_rounds {
        for k in [1u32, 4, 16] {
            if k > 1 && !more_rounds {
                break;
            }
            o2.rounds = o.rounds.max(1).saturating_mul(k);
            let mut probe = Smt::new(smt.abits, smt.big);
            match run_paths(&mut probe, p, f, ret_bits, &o2, side, Vec::new()) {
                Ok((ends, _, found)) => {
                    if probing {
                        taken = found.into_iter().collect();
                    }
                    if !ends.is_empty() {
                        break;
                    }
                }
                Err(_) => {
                    o2.rounds = o.rounds;
                    break;
                }
            }
        }
    }
    let (ends, bounded, _) = run_paths(smt, p, f, ret_bits, &o2, side, taken)?;
    if ends.is_empty() {
        o2.rounds = o.rounds;
    }
    finish_explore(smt, p, f, ret_bits, &o2, side, ends, bounded)
}

#[allow(clippy::too_many_arguments)]
fn run_paths(
    smt: &mut Smt,
    p: &Piece,
    f: &Func,
    ret_bits: u32,
    o: &Options,
    side: &str,
    taken: Vec<u64>,
) -> Result<(Vec<PathEnd>, bool, std::collections::BTreeSet<u64>), String> {
    let full_bits = 8 * f.full as u32;
    rom(smt, p, f, side);
    let mut st = State {
        regs: HashMap::new(),
        temps: HashMap::new(),
        mem: format!("mem_init_{side}"),
        fmem: "mem0".to_string(),
        flags: None,
        pc: Vec::new(),
        visits: HashMap::new(),
        stores: Vec::new(),
        calls: Vec::new(),
        written: Default::default(),
        framerefs: 0,
    };
    st.regs.insert(f.sp, T::Bv(bv(stack_top(full_bits), full_bits), full_bits));
    let mut ex = Explorer {
        smt: &mut *smt,
        f,
        ctx: p.ctx,
        full_bits,
        ret_bits,
        rounds: o.rounds.max(1),
        max_paths: o.max_paths.max(1),
        bounded: false,
        ends: Vec::new(),
        side: side.to_string(),
        steps: 0,
        taken,
        found: Default::default(),
    };
    ex.exec_block(st, 0).map_err(|e| format!("{}: {e}", p.label))?;
    let ends = std::mem::take(&mut ex.ends);
    let found = std::mem::take(&mut ex.found);
    Ok((ends, ex.bounded, found))
}

#[allow(clippy::too_many_arguments)]
fn finish_explore(
    smt: &mut Smt,
    p: &Piece,
    f: &Func,
    ret_bits: u32,
    o: &Options,
    side: &str,
    ends: Vec<PathEnd>,
    bounded: bool,
) -> Result<Explored, String> {
    let _ = f;
    let Some(last) = ends.last() else {
        return Err(format!("{}: no path returns within {} rounds of its loops (more with --rounds)", p.label, o.rounds));
    };
    // The result and memory under the paths' conditions, the last path's
    // the rest.
    let (mut ret, mut mem) = (last.ret.clone(), last.mem.clone());
    for e in ends.iter().rev().skip(1) {
        ret = format!("(ite {} {} {ret})", e.pc, e.ret);
        mem = format!("(ite {} {} {mem})", e.pc, e.mem);
    }
    let rb = ret_bits.max(8);
    smt.lines.push(format!("(define-fun ret_{side} () (_ BitVec {rb}) {ret})"));
    let ms = smt.mem_sort();
    smt.lines.push(format!("(define-fun mem_{side} () {ms} {mem})"));
    let any = if ends.len() == 1 {
        ends[0].pc.clone()
    } else {
        format!("(or {})", ends.iter().map(|e| e.pc.clone()).collect::<Vec<_>>().join(" "))
    };
    // Calls in lockstep: the k-th call of the path taken.
    let pick = |f: &dyn Fn(&PathEnd) -> String| -> String {
        let mut t = f(last);
        for e in ends.iter().rev().skip(1) {
            let v = f(e);
            if v != t {
                t = format!("(ite {} {v} {t})", e.pc);
            }
        }
        t
    };
    let count = pick(&|e: &PathEnd| bv(e.calls.len() as u64, 16));
    smt.lines.push(format!("(define-fun calls_{side} () (_ BitVec 16) {count})"));
    let most = ends.iter().map(|e| e.calls.len()).max().unwrap_or(0);
    let fb = 8 * f.full as u32;
    let mut calls = Vec::new();
    let mut frame: Vec<Vec<bool>> = Vec::new();
    for k in 0..most {
        let callee = pick(&|e: &PathEnd| bv(e.calls.get(k).map_or(0xffff, |c| c.callee), 16));
        smt.lines.push(format!("(define-fun callee{k}_{side} () (_ BitVec 16) {callee})"));
        let na = ends.iter().filter_map(|e| e.calls.get(k)).map(|c| c.args.len()).max().unwrap_or(0);
        let mut args = Vec::new();
        frame.push(
            (0..na)
                .map(|j| ends.iter().filter_map(|e| e.calls.get(k)).any(|c| c.frame.get(j).copied().unwrap_or(false)))
                .collect::<Vec<bool>>(),
        );
        for j in 0..na {
            let a = pick(&|e: &PathEnd| e.calls.get(k).and_then(|c| c.args.get(j).cloned()).unwrap_or_else(|| bv(0, fb)));
            smt.lines.push(format!("(define-fun call{k}_arg{j}_{side} () (_ BitVec {fb}) {a})"));
            args.push(format!("call{k}_arg{j}_{side}"));
        }
        let seen = pick(&|e: &PathEnd| e.calls.get(k).map_or_else(|| "mem0".to_string(), |c| c.seen.clone()));
        smt.lines.push(format!("(define-fun call{k}_mem_{side} () {ms} {seen})"));
        calls.push((format!("callee{k}_{side}"), args, format!("call{k}_mem_{side}")));
    }
    Ok(Explored {
        any,
        ret: format!("ret_{side}"),
        mem: format!("mem_{side}"),
        paths: ends.len(),
        bounded,
        count: format!("calls_{side}"),
        calls,
        frame,
    })
}

/// Pointers to strings taken for the first place in the binary's
/// read-only data with the same bytes (`Piece::strings`).
fn canonical_strings(f: &mut Func, p: &Piece, ro: &[(u64, Vec<u8>)]) {
    let secs: Vec<(u64, &[u8])> = p
        .obj
        .sections
        .iter()
        .chain(p.also.into_iter().flat_map(|o| o.sections.iter()))
        .filter(|s| s.alloc && s.contents && !s.code && !s.data.is_empty())
        .map(|s| (s.vma, &s.data[..]))
        .collect();
    let content = |v: u64| -> Option<&[u8]> {
        let (vma, d) = secs.iter().find(|(vma, d)| v >= *vma && v < vma + d.len() as u64)?;
        let i = (v - vma) as usize;
        let end = d[i..].iter().position(|&c| c == 0)?;
        // (Text: printable bytes, at least one.)
        ((1..=4096).contains(&end) && d[i..i + end].iter().all(|&c| c == b'\t' || c == b'\n' || (0x20..0x7f).contains(&c)))
            .then(|| &d[i..=i + end])
    };
    let mut memo: HashMap<u64, Option<u64>> = HashMap::new();
    let mut canon = |v: u64| -> Option<u64> {
        *memo.entry(v).or_insert_with(|| {
            let needle = content(v)?;
            ro.iter()
                .find_map(|(tv, tb)| tb.windows(needle.len()).position(|w| w == needle).map(|k| tv + k as u64))
        })
    };
    for b in &mut f.blocks {
        for st in &mut b.stmts {
            st.map_exprs(&mut |e| {
                e.map(&mut |x| match x {
                    Expr::Const(v, w) if w >= 4 => Expr::Const(canon(v).unwrap_or(v), w),
                    Expr::Global(g) => Expr::Global(canon(g).unwrap_or(g)),
                    x => x,
                })
            });
        }
    }
}

/// `printf("text\n")` with no `%` in the text is `puts("text")`, the
/// call a compiler makes of it (clang BusyBox's `show_bridge_port`:
/// `printf("\n\n")` in the binary, `puts("\n")` recompiled): the call
/// taken for the `puts`, its string for the first in the binary's
/// read-only data with the shorter text (as `canonical_strings` takes
/// strings), on both sides alike. Change 620,
/// `KIRE_SAME_PRINTF_AS_PUTS_OFF`.
fn printf_as_puts(f: &mut Func, p: &Piece, ro: &[(u64, Vec<u8>)]) {
    let Some(&first) = f.arg_regs.first() else {
        return;
    };
    let text_at = |v: u64| -> Option<Vec<u8>> {
        let (tv, tb) = ro.iter().find(|(tv, tb)| v >= *tv && v < tv + tb.len() as u64)?;
        let i = (v - tv) as usize;
        let end = tb[i..].iter().position(|&c| c == 0)?;
        Some(tb[i..i + end].to_vec())
    };
    let find = |needle: &[u8]| -> Option<u64> {
        ro.iter().find_map(|(tv, tb)| tb.windows(needle.len()).position(|w| w == needle).map(|k| tv + k as u64))
    };
    for b in &mut f.blocks {
        // The statement that last set the first argument register, and
        // the constant it set.
        let mut set: Option<(usize, u64)> = None;
        for i in 0..b.stmts.len() {
            match &b.stmts[i].kind {
                StmtKind::Assign(Loc::Reg(r), e) if *r == first => {
                    set = match e {
                        Expr::Const(v, w) if *w >= 4 => Some((i, *v)),
                        Expr::Global(g) => Some((i, *g)),
                        _ => None,
                    };
                }
                StmtKind::Call { callee, tail: false, .. } => {
                    let name = match callee {
                        Callee::Named(n) => Some(n.clone()),
                        Callee::Addr(a) => (p.ctx.name_at)(*a),
                        Callee::Ptr(_) => None,
                    };
                    let printf = name.as_deref().map(|n| n.split('@').next().unwrap_or(n)) == Some("printf");
                    if let (true, Some((j, v))) = (printf, set) {
                        let t = text_at(v);
                        if let Some(t) = t.filter(|t| t.last() == Some(&b'\n') && !t.contains(&b'%')) {
                            let mut short = t[..t.len() - 1].to_vec();
                            short.push(0);
                            if let Some(nv) = find(&short) {
                                if let StmtKind::Assign(_, e) = &mut b.stmts[j].kind {
                                    *e = match e {
                                        Expr::Global(_) => Expr::Global(nv),
                                        Expr::Const(_, w) => Expr::Const(nv, *w),
                                        _ => unreachable!(),
                                    };
                                }
                                if let StmtKind::Call { callee, .. } = &mut b.stmts[i].kind {
                                    *callee = Callee::Named("puts".into());
                                }
                            }
                        }
                    }
                    set = None;
                }
                _ if b.stmts[i].defs().contains(&Loc::Reg(first)) => set = None,
                _ => {}
            }
        }
    }
}

/// Constant addresses taken for others (`Piece::remap`).
fn remap_addresses(f: &mut Func, m: &HashMap<u64, u64>) {
    for b in &mut f.blocks {
        for st in &mut b.stmts {
            st.map_exprs(&mut |e| {
                e.map(&mut |x| match x {
                    Expr::Const(v, w) if w >= 4 && m.contains_key(&v) => Expr::Const(m[&v], w),
                    Expr::Global(g) if m.contains_key(&g) => Expr::Global(m[&g]),
                    x => x,
                })
            });
        }
    }
}

/// The result's width: the prototype's (an integer's), else the
/// register's; 0 for none (void, or a float: memory only).
fn ret_width(p: &Piece, full: u8, notes: &mut Vec<String>) -> u8 {
    match p.ctx.callee_proto(&Callee::Addr(p.start)) {
        Some(pr) if pr.ret.is_void() => 0,
        Some(pr) if pr.ret.is_float() => {
            notes.push(format!("{} returns a float, which isn't compared yet: memory only", p.label));
            0
        }
        Some(pr) if pr.ret.size >= 1 && pr.ret.size <= full as u32 => pr.ret.size as u8,
        // (No prototype: what the analysis found it returns; nothing, and
        // what is left in the result register isn't compared: BusyBox's
        // `sub_10d19` with rax as a callee left it. Change 606.)
        _ if !crate::switches::on("KIRE_SAME_VOID_BY_ANALYSIS_OFF")
            && p.ctx.known_ref().get(&p.start).is_some_and(|k| k.ret.is_none() && !k.noreturn) =>
        {
            notes.push(format!("{} returns nothing (as the analysis found): memory only", p.label));
            0
        }
        _ => full,
    }
}

pub fn compare(a: &Piece, b: &Piece, o: &Options) -> Result<Outcome, String> {
    let lift = |p: &Piece| -> Result<Func, String> {
        let (f, _) = super::prepare_with(p.obj, p.ctx, p.start, p.size, true).map_err(|e| format!("{}: {e}", p.label))?;
        Ok(f)
    };
    let mut fa = lift(a)?;
    let mut fb = lift(b)?;
    for (f, p) in [(&mut fa, a), (&mut fb, b)] {
        if let Some(m) = p.remap {
            remap_addresses(f, m);
        }
    }
    for (f, p) in [(&mut fa, a), (&mut fb, b)] {
        if let Some(ro) = p.strings {
            canonical_strings(f, p, ro);
            if !crate::switches::on("KIRE_SAME_PRINTF_AS_PUTS_OFF") {
                printf_as_puts(f, p, ro);
            }
        }
    }
    if fa.conv != fb.conv || fa.full != fb.full {
        return Err(format!(
            "{} and {} take their arguments in different ways ({:?}, {:?}): not compared",
            a.label, b.label, fa.conv, fb.conv
        ));
    }
    if fa.conv == Conv::GoAmd64 {
        return Err("Go's register convention isn't compared yet".into());
    }
    let mut out = Outcome::default();
    let width = match o.width {
        Some(w) => w.min(fa.full),
        None => {
            let wa = ret_width(a, fa.full, &mut out.notes);
            let wb = ret_width(b, fb.full, &mut out.notes);
            let w = wa.min(wb);
            match o.declared {
                Some(d) if d < w => {
                    out.notes.push(format!("the C declares a {d}-byte result: that much compared"));
                    d
                }
                _ => w,
            }
        }
    };
    out.width = width;
    let bits = 8 * fa.full as u32;
    let big = a.obj.file.as_ref().is_some_and(|f| !object::Object::is_little_endian(f));
    let mut smt = Smt::new(bits, big);
    let (lo, hi) = frame(bits);
    smt.lines.push("(set-logic ALL)".into());
    smt.lines.push("(set-option :produce-models true)".into());
    smt.lines.push(format!("(declare-const mem0 {})", smt.mem_sort()));
    for k in 0..fa.arg_regs.len() {
        smt.lines.push(format!("(declare-const arg{k} (_ BitVec {bits}))"));
    }
    // The other registers each piece reads (declared when first read:
    // collected after).
    smt.lines.push(format!(
        "(define-fun outside ((x (_ BitVec {bits}))) Bool (or (bvult x {}) (bvuge x {})))",
        bv(lo, bits),
        bv(hi, bits)
    ));
    // (A pointer passed to a call is compared only far from the stack:
    // within 1 MB of where it starts, above too (one past a big local
    // buffer, BusyBox's `sub_b76e8`), each side's frame lays it out its
    // own way. Change 606.)
    let near = if crate::switches::on("KIRE_SAME_FRAME_ARGS_COMPARED") { 16 } else { 0x10_0000 };
    smt.lines.push(format!(
        "(define-fun far ((x (_ BitVec {bits}))) Bool (or (bvult x {}) (bvuge x {})))",
        bv(lo, bits),
        bv(stack_top(bits) + near, bits)
    ));
    let header = smt.lines.len();
    let rb = 8 * width as u32;
    let ea = explore(&mut smt, a, &fa, rb, o, "a")?;
    let eb = explore(&mut smt, b, &fb, rb, o, "b")?;
    let (any_a, ret_a, mem_a) = (ea.any.clone(), ea.ret.clone(), ea.mem.clone());
    let (any_b, ret_b, mem_b) = (eb.any.clone(), eb.ret.clone(), eb.mem.clone());
    out.paths = (ea.paths, eb.paths);
    out.bounded = ea.bounded || eb.bounded;
    // Registers read before written (`regN`): inputs too.
    let body = smt.lines[header..].join("\n");
    let mut regs: Vec<u32> = Vec::new();
    for (i, _) in body.match_indices("reg") {
        let rest = &body[i + 3..];
        let n: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        let prev = body[..i].chars().last();
        if !n.is_empty() && !prev.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
            && let Ok(k) = n.parse::<u32>()
            && !regs.contains(&k)
        {
            regs.push(k);
        }
    }
    regs.sort_unstable();
    // The arguments shown with a case: the prototype's integer ones (at
    // their widths), else those read.
    let used = |k: usize| {
        let w = format!("arg{k}");
        body.match_indices(&w).any(|(i, _)| !body[i + w.len()..].starts_with(|c: char| c.is_ascii_digit()))
    };
    let int_params = |p: &Piece| {
        p.ctx.callee_proto(&Callee::Addr(p.start)).filter(|pr| !pr.variadic).map(|pr| {
            pr.params.iter().filter(|x| !x.ty.is_float()).map(|x| (x.ty.size.clamp(1, fa.full as u32)) as u8).collect::<Vec<u8>>()
        })
    };
    let shown: Vec<(usize, u8)> = match int_params(a).or_else(|| int_params(b)) {
        Some(ws) => ws.into_iter().enumerate().take(fa.arg_regs.len()).collect(),
        None => (0..fa.arg_regs.len()).filter(|k| used(*k)).map(|k| (k, fa.full)).collect(),
    };
    let mut decls: Vec<String> = regs.iter().map(|k| format!("(declare-const reg{k} (_ BitVec {bits}))")).collect();
    let mut vregs: Vec<u32> = Vec::new();
    for (i, _) in body.match_indices("vreg") {
        let n: String = body[i + 4..].chars().take_while(|c| c.is_ascii_digit()).collect();
        if let Ok(k) = n.parse::<u32>()
            && !vregs.contains(&k)
        {
            vregs.push(k);
        }
    }
    decls.extend(vregs.iter().map(|k| format!("(declare-const vreg{k} (_ BitVec 128))")));
    smt.lines.splice(header..header, decls);
    // The assumptions: the arguments don't point into the frame; a path
    // explored is taken (with every path followed, always so).
    for k in 0..fa.arg_regs.len() {
        smt.lines.push(format!("(assert (outside arg{k}))"));
        // (Nor into a recompiled function's own object, linked beside the
        // binary: its GOT and constants are no input's memory; an argument
        // pointing at BusyBox's recompiled `.kire.got` read different bytes
        // on each side. Change 606.)
        for p in [a, b] {
            if p.also.is_some() && !crate::switches::on("KIRE_SAME_ARGS_INTO_OBJECT") {
                let secs = p.obj.sections.iter().filter(|s| s.alloc && s.vma != 0);
                let lo = secs.clone().map(|s| s.vma).min();
                let hi = secs.map(|s| s.vma + s.size).max();
                if let (Some(lo), Some(hi)) = (lo, hi) {
                    smt.lines.push(format!(
                        "(assert (not (and (bvuge arg{k} {}) (bvult arg{k} {}))))",
                        bv(lo, bits),
                        bv(hi, bits)
                    ));
                }
            }
        }
    }
    smt.lines.push(format!("(assert {any_a})"));
    smt.lines.push(format!("(assert {any_b})"));
    // What differs: the result, or a byte outside the frame.
    smt.lines.push(format!("(declare-const where (_ BitVec {bits}))"));
    let mem_differs = format!(
        "(and (outside where) (not (in_rom_a where)) (not (in_rom_b where)) (not (= (select {mem_a} where) (select {mem_b} where))))"
    );
    let mut ways = vec![mem_differs];
    if width > 0 {
        ways.push(format!("(not (= {ret_a} {ret_b}))"));
    }
    // Calls in lockstep: a different number of calls, or a k-th call to
    // another function, with other arguments or other memory outside the
    // frame.
    if !crate::switches::on("KIRE_SAME_CALLS_UF") {
        let (ca, cb) = (&ea.count, &eb.count);
        if ca != "#x0000" || cb != "#x0000" {
            ways.push(format!("(not (= {ca} {cb}))"));
        }
        for (k, (x, y)) in ea.calls.iter().zip(&eb.calls).enumerate() {
            let w = format!("where{k}");
            smt.lines.push(format!("(declare-const {w} (_ BitVec {bits}))"));
            let mut one = vec![format!("(not (= {} {}))", x.0, y.0)];
            // (An argument pointing into each side's own frame, a local
            // buffer passed to `fread`, is at another address on each side:
            // not compared, as the frames' bytes aren't.)
            for (j, (p, q)) in x.1.iter().zip(&y.1).enumerate() {
                let fa = ea.frame.get(k).and_then(|v| v.get(j)).copied().unwrap_or(false);
                let fb2 = eb.frame.get(k).and_then(|v| v.get(j)).copied().unwrap_or(false);
                if (fa || fb2) && !crate::switches::on("KIRE_SAME_FRAME_ARGS_COMPARED") {
                    continue;
                }
                if crate::switches::on("KIRE_SAME_FRAME_ARGS_COMPARED") {
                    one.push(format!("(not (= {p} {q}))"));
                } else {
                    one.push(format!("(and (or (far {p}) (far {q})) (not (= {p} {q})))"));
                }
            }
            one.push(format!(
                "(and (outside {w}) (not (in_rom_a {w})) (not (in_rom_b {w})) (not (= (select {} {w}) (select {} {w}))))",
                x.2, y.2
            ));
            ways.push(format!("(and (bvult {} {ca}) (bvult {} {cb}) (or {}))", bv(k as u64, 16), bv(k as u64, 16), one.join(" ")));
        }
    }
    let differs = match &ways[..] {
        [one] => one.clone(),
        _ => format!("(or {})", ways.join(" ")),
    };
    smt.lines.push(format!("(assert {differs})"));
    smt.lines.push("(check-sat)".into());
    let mut values: Vec<String> = (0..fa.arg_regs.len()).map(|k| format!("arg{k}")).collect();
    // (32-bit x86's arguments are on the stack: its first words above the
    // return address.)
    let stack_args = if fa.conv == Conv::Cdecl32 { 4 } else { 0 };
    for k in 0..stack_args {
        let at = stack_top(bits) + 4 * (k as u64 + 1);
        let word = smt.load("mem0", &bv(at, bits), 4);
        smt.lines.insert(smt.lines.len() - 2, format!("(define-fun stack_arg{k} () (_ BitVec 32) {word})"));
        values.push(format!("stack_arg{k}"));
    }
    if width > 0 {
        values.push(ret_a.clone());
        values.push(ret_b.clone());
    }
    values.push("where".into());
    smt.lines.push(format!("(get-value ({}))", values.join(" ")));
    let text = smt.lines.join("\n") + "\n";
    if text.len() > 64 << 20 {
        return Err(format!("the query is too large ({} MB): fewer rounds or a smaller piece", text.len() >> 20));
    }
    out.notes.push(if crate::switches::on("KIRE_SAME_CALLS_UF") {
        "assumed: the arguments don't point into the functions' own stack frames, and a call of the same function with the same arguments gives the same result".into()
    } else {
        "assumed: the arguments don't point into the functions' own stack frames; calls are compared in lockstep (the same calls in the same order, with the same arguments and memory outside the frame), and the k-th call gives both sides the same result".into()
    });
    if smt.funs.contains_key("|frameref 0|") {
        out.notes.push("assumed: the n-th pointer into its frame each side stores outside it points at the same local".into());
    }
    let uf_float = smt.uf_float;
    let noreturn = smt.noreturn;
    if noreturn {
        out.notes.push("paths that end in a call that doesn't return compared up to that call (their calls and memory)".into());
    }
    if uf_float {
        out.notes.push("floating point arithmetic taken as unknown functions of the operands' bits (the same operation of the same operands, the same result)".into());
    }
    out.smt = text;
    if o.smt_only {
        out.verdict = "query".into();
        return Ok(out);
    }
    let t0 = std::time::Instant::now();
    let (name, said) = run_solver(&out.smt, o)?;
    out.seconds = t0.elapsed().as_secs_f64();
    out.solver = Some(name);
    let first = said.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("").to_string();
    out.solver_said = said.clone();
    out.verdict = match first.as_str() {
        "unsat" => "same".into(),
        "sat" => {
            let vals = parse_values(&said);
            for &(k, w) in &shown {
                if let Some(v) = vals.get(&format!("arg{k}")) {
                    let v = if w >= 8 { *v } else { *v & ((1u64 << (8 * w)) - 1) };
                    out.input.push((reg_name(fa.conv, fa.arg_regs[k], w), v));
                }
            }
            for k in 0..stack_args {
                if let Some(v) = vals.get(&format!("stack_arg{k}")) {
                    out.input.push((format!("[sp+{}]", 4 * (k + 1)), *v));
                }
            }
            if width > 0
                && let (Some(x), Some(y)) = (vals.get(&ret_a), vals.get(&ret_b))
            {
                out.returned = Some((*x, *y));
            }
            // (Told apart with floating point as unknown functions: maybe
            // only where they aren't what the machine does. Not said.)
            if uf_float {
                out.notes.push("floating point taken as unknown functions: a case that tells them apart may not be one the real arithmetic gives".into());
                "unknown".into()
            } else if noreturn {
                out.notes.push("a path ends in a call that doesn't return: a case that tells them apart may be one where the other side goes on after it".into());
                "unknown".into()
            } else {
                "differ".into()
            }
        }
        _ => "unknown".into(),
    };
    Ok(out)
}

/// A register's name, for the case shown.
fn reg_name(conv: Conv, r: u8, w: u8) -> String {
    match conv {
        Conv::SysV | Conv::Win64 | Conv::GoAmd64 => super::x86::reg_name(r, 64, w.max(4)),
        Conv::Cdecl32 => super::x86::reg_name(r, 32, 4),
        Conv::Aapcs64 | Conv::GoArm64 => super::arm64::reg_name(r, w.max(4)),
        Conv::Aapcs32 => super::arm32::reg_name(r, 4),
        Conv::O32 => super::mips::reg_name(r, 4),
        Conv::RiscV32 => super::riscv::reg_name(r, 4),
        Conv::RiscV64 => super::riscv::reg_name(r, 8),
    }
}

/// `((name #x...) (name2 #b...))`: the values.
fn parse_values(s: &str) -> HashMap<String, u64> {
    let mut out = HashMap::new();
    let toks: Vec<String> = s
        .replace('(', " ( ")
        .replace(')', " ) ")
        .split_whitespace()
        .map(String::from)
        .collect();
    let mut i = 0;
    while i + 1 < toks.len() {
        let (n, v) = (&toks[i], &toks[i + 1]);
        let val = if let Some(h) = v.strip_prefix("#x") {
            u64::from_str_radix(h.get(h.len().saturating_sub(16)..).unwrap_or(h), 16).ok()
        } else if let Some(b) = v.strip_prefix("#b") {
            u64::from_str_radix(b.get(b.len().saturating_sub(64)..).unwrap_or(b), 2).ok()
        } else {
            None
        };
        if let Some(x) = val
            && n != "("
            && n != ")"
        {
            out.insert(n.clone(), x);
            i += 2;
            continue;
        }
        i += 1;
    }
    out
}

/// The solvers looked for, in order: (what to say, program, its
/// arguments; the query on its standard input).
fn solvers(timeout: u32) -> Vec<(String, String, Vec<String>)> {
    vec![
        ("z3".into(), "z3".into(), vec!["-in".into(), "-smt2".into(), format!("-T:{timeout}")]),
        ("cvc5".into(), "cvc5".into(), vec!["--lang=smt2".into(), "--produce-models".into(), format!("--tlimit={}", timeout as u64 * 1000)]),
        (
            "Python's z3 module".into(),
            if cfg!(windows) { "python".into() } else { "python3".into() },
            vec!["-c".into(), PY_Z3.into(), timeout.to_string()],
        ),
    ]
}

/// Python's z3 module as a solver: the query from stdin, `sat`/`unsat`
/// and the values asked for, as z3 itself prints them.
const PY_Z3: &str = r#"
import sys
try:
    import z3
except ImportError:
    sys.exit(3)
text = sys.stdin.read()
body, _, ask = text.rpartition("(get-value (")
body = body.replace("(check-sat)", "")
names = ask.rsplit("))", 1)[0].split()
s = z3.Solver()
s.set("timeout", int(sys.argv[1]) * 1000)
s.from_string(body)
r = s.check()
print(r)
if r == z3.sat:
    m = s.model()
    decls = {d.name(): d for d in m.decls()}
    out = []
    for n in names:
        try:
            e = z3.parse_smt2_string(body + "(assert (= %s %s))" % (n, n), decls={})[-1].arg(0)
        except Exception:
            continue
        v = m.eval(e, model_completion=True)
        if z3.is_bv_value(v):
            out.append("(%s #x%0*x)" % (n, (v.size() + 3) // 4, v.as_long()))
    print("(" + " ".join(out) + ")")
"#;

fn run_solver(smt: &str, o: &Options) -> Result<(String, String), String> {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let list: Vec<(String, String, Vec<String>)> = match &o.solver {
        Some(cmd) => {
            let mut parts = cmd.split_whitespace().map(String::from);
            let prog = parts.next().ok_or("an empty solver command")?;
            let mut args: Vec<String> = parts.collect();
            if args.is_empty() && prog.contains("z3") {
                args = vec!["-in".into(), "-smt2".into(), format!("-T:{}", o.timeout)];
            }
            vec![(cmd.clone(), prog, args)]
        }
        None => solvers(o.timeout),
    };
    let mut tried = Vec::new();
    // (One run of a solver: `None` when it isn't there.)
    let go = |prog: &str, args: &[String], input: &str| -> Option<std::io::Result<std::process::Output>> {
        let mut child = Command::new(prog).args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().ok()?;
        if let Some(mut si) = child.stdin.take() {
            let _ = si.write_all(input.as_bytes());
        }
        Some(child.wait_with_output())
    };
    for (name, prog, args) in list {
        // (z3 itself: its preprocessing first, the query's equalities
        // solved and unconstrained parts dropped before the search.
        // gcc Lua's `sub_ff20` proven the same in 0.2 s against 11.5 s,
        // and two 256-path ones 41 s -> 26-32 s; the values asked for
        // read back as before. Change 631, `KIRE_SAME_Z3_TACTIC_OFF`.)
        let tactic = prog.contains("z3")
            && !name.starts_with("Python")
            && !crate::switches::on("KIRE_SAME_Z3_TACTIC_OFF")
            && smt.contains("\n(check-sat)\n");
        // (The preprocessing for a few seconds only, then the query as it
        // is with the time left: it loses some the plain search proves
        // quickly (corpus c632: gcc SQLite's `tokenExpr` the same in 3.4 s
        // as it is, still unknown after 20 s with the preprocessing; gcc
        // and clang curl, clang OpenSSL one each).
        // `KIRE_SAME_Z3_TACTIC_FALLBACK_OFF`: the preprocessing alone, as
        // 631 had it.)
        let fallback = tactic && !crate::switches::on("KIRE_SAME_Z3_TACTIC_FALLBACK_OFF");
        let started = std::time::Instant::now();
        let first = if tactic {
            let t = "(then simplify propagate-values solve-eqs elim-uncnstr simplify smt)";
            let using = if fallback {
                // (Two seconds at most, then the query as it is with the
                // whole limit: corpus c637 still lost 3 "same" with 5 s
                // and the rest of the limit, gcc and clang OpenSSL and gcc
                // BusyBox one each. Change 638.)
                format!("\n(check-sat-using (try-for {t} {}))\n", (o.timeout as u64 * 100).clamp(500, 2000))
            } else {
                format!("\n(check-sat-using {t})\n")
            };
            smt.replacen("\n(check-sat)\n", &using, 1)
        } else {
            smt.to_string()
        };
        let Some(r) = go(&prog, &args, &first) else {
            tried.push(prog);
            continue;
        };
        let mut r = r.map_err(|e| format!("{prog}: {e}"))?;
        if fallback
            && String::from_utf8_lossy(&r.stdout).lines().next().is_some_and(|l| l.trim() == "unknown")
        {
            let _ = started;
            if let Some(again) = go(&prog, &args, smt) {
                r = again.map_err(|e| format!("{prog}: {e}"))?;
            }
        }
        // (Python without the module: the next one.)
        if name.starts_with("Python") && r.status.code() == Some(3) {
            tried.push("python's z3 module".into());
            continue;
        }
        let said = String::from_utf8_lossy(&r.stdout).into_owned();
        // (Nothing from Python: not one with the module, or Windows' stand-in
        // for Python that offers to install it.)
        if said.trim().is_empty() && name.starts_with("Python") && o.solver.is_none() {
            tried.push("python's z3 module".into());
            continue;
        }
        if said.trim().is_empty() {
            return Err(format!("{name} said nothing: {}", String::from_utf8_lossy(&r.stderr).trim()));
        }
        return Ok((name, said));
    }
    Err(format!(
        "no SMT solver found ({} tried): install z3 (or `pip install z3-solver`), or give one with --solver, or write the query with --smt FILE",
        tried.join(", ")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_read_back() {
        let v = parse_values("sat\n((arg0 #x0000000000000007)\n (ret_a #x00000003) (where #b101))\n");
        assert_eq!(v.get("arg0"), Some(&7));
        assert_eq!(v.get("ret_a"), Some(&3));
        assert_eq!(v.get("where"), Some(&5));
    }

    #[test]
    fn memory_in_both_byte_orders() {
        let mut s = Smt::new(32, false);
        assert_eq!(s.load("m", "a", 2), "(concat (select m (bvadd a #x00000001)) (select m a))");
        let mut s = Smt::new(32, true);
        assert_eq!(s.load("m", "a", 2), "(concat (select m a) (select m (bvadd a #x00000001)))");
        assert!(s.store("m", "a", "v", 2).contains("((_ extract 15 8) v)"));
    }
}
