//! Exception handling: which code is protected, by what, and where control
//! goes when an exception arrives.
//!
//! - Windows x64 and ARM64: the `.pdata` entry of a function points at
//!   unwind information that may name a handler and carry its data:
//!   `__C_specific_handler` (and `__GSHandlerCheck_SEH`) with a scope table
//!   for `__try`/`__except`/`__finally`; `__CxxFrameHandler3` (and
//!   `__GSHandlerCheck_EH`) with the C++ `FuncInfo` (try blocks, catch
//!   handlers with their types, destructors to run, and the map from code
//!   to state); `__CxxFrameHandler4` (and `__GSHandlerCheck_EH4`) with the
//!   compressed form of the same; `__GSHandlerCheck`, which only checks the
//!   stack cookie; and MinGW's `__gxx_personality_seh0` with an LSDA.
//! - ELF and Mach-O: each FDE in `.eh_frame` names a personality routine
//!   (`__gxx_personality_v0`) through its CIE and may point at an LSDA in
//!   `.gcc_except_table`: call sites, their landing pads, and what each
//!   landing pad does (catch types, cleanups, exception specifications).
//!
//! Everything is read from the binary on demand; nothing is stored.

use std::collections::{BTreeMap, HashMap, HashSet};

use object::{Object, ObjectSymbol, RelocationTarget};

use crate::model::{Arch, Obj};
use crate::types::rtti::{Mem, itanium_type_name};

/// The exception handling of one function (or one part of a function: a
/// funclet, or the cold part of a split function).
#[derive(Clone, Debug)]
pub struct FuncEh {
    pub start: u64,
    pub end: u64,
    /// The handler (Windows) or personality routine (Itanium ABI).
    pub handler: Option<u64>,
    pub handler_name: Option<String>,
    pub scheme: Scheme,
    /// Where the handler's data (scope table, `FuncInfo`, LSDA) is.
    pub data: Option<u64>,
    /// For a funclet (a catch block, `__finally` block, filter or cleanup
    /// compiled as its own function): the function it belongs to.
    pub parent: Option<u64>,
    /// What the funclet is (`catch (int)`, `__finally`, ...).
    pub role: Option<String>,
    pub regions: Vec<Region>,
    pub notes: Vec<String>,
    /// 32-bit: filters in the function that only give a constant (`mov
    /// eax, 1; ret`, said as `__except (EXCEPTION_EXECUTE_HANDLER)`).
    pub const_filters: Vec<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    /// `__try` / `__except` / `__finally` (scope table).
    Seh,
    /// C++ exceptions, MSVC `FuncInfo` (`__CxxFrameHandler3`).
    Cxx3,
    /// C++ exceptions, MSVC compressed `FuncInfo4` (`__CxxFrameHandler4`).
    Cxx4,
    /// Only the stack cookie is checked (`__GSHandlerCheck`).
    Gs,
    /// Itanium ABI: personality routine and LSDA.
    Itanium,
    /// A handler this doesn't know.
    Other,
    /// No handler: a funclet found through its parent's tables.
    Funclet,
}

impl Scheme {
    pub fn describe(self) -> &'static str {
        match self {
            Scheme::Seh => "structured exception handling (__try)",
            Scheme::Cxx3 => "C++ exceptions (MSVC FuncInfo)",
            Scheme::Cxx4 => "C++ exceptions (MSVC FuncInfo4)",
            Scheme::Gs => "stack cookie check",
            Scheme::Itanium => "C++ exceptions (Itanium ABI)",
            Scheme::Other => "unknown handler",
            Scheme::Funclet => "funclet",
        }
    }
}

/// Code from `begin` to `end` (exclusive) is protected; when an exception
/// arrives there, the actions apply in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Region {
    pub begin: u64,
    pub end: u64,
    pub actions: Vec<Action>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// `catch (ty)`; `None` is `catch (...)`. Itanium: the selector value
    /// the landing pad gets for this clause.
    Catch {
        ty: Option<String>,
        target: u64,
        selector: Option<i64>,
        /// MSVC x64: where the runtime puts what is caught (its address
        /// for a reference), from the establisher frame.
        obj: Option<i64>,
        /// MSVC's FuncInfo4: where the function goes on after the catch,
        /// by the number its funclet returns (FuncInfo3's funclets return
        /// the address itself).
        conts: Vec<u64>,
    },
    /// Destructors run (Itanium landing pad without a catch, MSVC unwind
    /// funclet or destructor).
    Cleanup { target: u64 },
    /// `__except (filter)`, then `target` runs.
    Except { filter: Filter, target: u64 },
    /// `__finally`: `target` runs while unwinding.
    Finally { target: u64 },
    /// Exception specification (`throw(A, B)`; empty: `throw()`): other
    /// exceptions call `std::unexpected`.
    Spec { types: Vec<String>, target: u64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Filter {
    Const(i64),
    Code(u64),
}

impl Action {
    pub fn target(&self) -> u64 {
        match self {
            Action::Catch { target, .. }
            | Action::Cleanup { target }
            | Action::Except { target, .. }
            | Action::Finally { target }
            | Action::Spec { target, .. } => *target,
        }
    }

    /// `catch (int)`, `__except (EXCEPTION_EXECUTE_HANDLER)`, ...
    pub fn describe(&self, names: &dyn Fn(u64) -> Option<String>) -> String {
        match self {
            Action::Catch { ty: Some(t), .. } => format!("catch ({t})"),
            Action::Catch { ty: None, .. } => "catch (...)".into(),
            Action::Cleanup { .. } => "cleanup".into(),
            Action::Except { filter, .. } => {
                let f = match filter {
                    Filter::Const(1) => "EXCEPTION_EXECUTE_HANDLER".to_string(),
                    Filter::Const(0) => "EXCEPTION_CONTINUE_SEARCH".to_string(),
                    Filter::Const(-1) => "EXCEPTION_CONTINUE_EXECUTION".to_string(),
                    Filter::Const(c) => c.to_string(),
                    Filter::Code(a) => {
                        format!("filter {}", names(*a).unwrap_or_else(|| format!("{a:#x}")))
                    }
                };
                format!("__except ({f})")
            }
            Action::Finally { .. } => "__finally".into(),
            Action::Spec { types, .. } => format!("throw({})", types.join(", ")),
        }
    }

    pub fn filter_code(&self) -> Option<u64> {
        match self {
            Action::Except {
                filter: Filter::Code(a),
                ..
            } => Some(*a),
            _ => None,
        }
    }
}

/// The exception handling tables of the binary, by function start.
pub fn find(obj: &Obj, names: &dyn Fn(u64) -> Option<String>) -> Vec<FuncEh> {
    let Some(file) = obj.file.as_ref() else {
        return Vec::new();
    };
    if obj.relocatable {
        return Vec::new();
    }
    let mem = Mem { obj };
    let mut out = match file.format() {
        object::BinaryFormat::Pe if obj.arch == Arch::X86 => pe32(obj, &mem, names),
        object::BinaryFormat::Pe => pe(obj, &mem, names),
        object::BinaryFormat::Elf | object::BinaryFormat::MachO => itanium(obj, &mem, names),
        _ => Vec::new(),
    };
    out.sort_by_key(|f| f.start);
    out
}

/// The entry for the function starting at `start` (or containing it).
pub fn for_function(list: &[FuncEh], start: u64, end: u64) -> Vec<&FuncEh> {
    list.iter()
        .filter(|f| f.start < end.max(start + 1) && f.end > start)
        .collect()
}

/// Notes on instructions of the code from `start` to `end`, for the
/// disassembly: where protected ranges begin and end, and landing pads.
/// (address, kind, text); kind is "try", "end" or "landing".
pub fn markers(
    list: &[FuncEh],
    start: u64,
    end: u64,
    names: &dyn Fn(u64) -> Option<String>,
) -> Vec<(u64, &'static str, String)> {
    let mut out: Vec<(u64, &'static str, String)> = Vec::new();
    let inside = |a: u64| a >= start && a < end;
    for f in list {
        for r in &f.regions {
            if inside(r.begin) {
                out.push((
                    r.begin,
                    "try",
                    format!(
                        "protected to {:#x}: {}",
                        r.end,
                        grouped_text(&r.actions, names)
                    ),
                ));
            }
            if inside(r.end) && r.end > r.begin {
                out.push((
                    r.end,
                    "end",
                    format!("end of protected range from {:#x}", r.begin),
                ));
            }
        }
        if let (Some(p), Some(role)) = (f.parent, &f.role)
            && inside(f.start)
        {
            out.push((
                f.start,
                "landing",
                format!(
                    "funclet of {}: {role}",
                    names(p).unwrap_or_else(|| format!("{p:#x}"))
                ),
            ));
        }
    }
    // Landing pads and handlers in the code (funclets have the line above).
    for (a, text, _) in entries(list, start, end, names) {
        out.push((a, "landing", text));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0).then(kind_order(a.1).cmp(&kind_order(b.1))));
    out.dedup();
    out
}

/// `catch (A), catch (B) -> X; cleanup -> Y`: actions with the same
/// target together.
pub fn grouped_text(actions: &[Action], names: &dyn Fn(u64) -> Option<String>) -> String {
    let mut groups: Vec<(u64, Vec<String>)> = Vec::new();
    for a in actions {
        let t = a.target();
        match groups.last_mut() {
            Some((g, v)) if *g == t => v.push(a.describe(names)),
            _ => groups.push((t, vec![a.describe(names)])),
        }
    }
    groups
        .into_iter()
        .map(|(t, v)| {
            let to = match names(t) {
                Some(n) => format!("{n} ({t:#x})"),
                None => format!("{t:#x}"),
            };
            format!("{} -> {to}", v.join(", "))
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn kind_order(k: &str) -> u8 {
    match k {
        "end" => 0,
        "landing" => 1,
        _ => 2,
    }
}

/// `catch (int) -> 0x1234` (with the target's name when it has one).
pub fn action_text(a: &Action, names: &dyn Fn(u64) -> Option<String>) -> String {
    let t = a.target();
    let to = match names(t) {
        Some(n) => format!("{n} ({t:#x})"),
        None => format!("{t:#x}"),
    };
    let mut s = format!("{} -> {to}", a.describe(names));
    if let Action::Catch { conts, .. } = a
        && !conts.is_empty()
    {
        let c: Vec<String> = conts.iter().map(|c| format!("{c:#x}")).collect();
        s.push_str(&format!(", then {}", c.join(" or ")));
    }
    s
}

/// Landing pads and handlers inside `start..end` (code only reached when an
/// exception arrives), with what they are: for the decompiler.
pub fn entries(
    list: &[FuncEh],
    start: u64,
    end: u64,
    names: &dyn Fn(u64) -> Option<String>,
) -> Vec<(u64, String, u64)> {
    // Funclets are functions of their own.
    let separate: HashSet<u64> = list.iter().map(|f| f.start).collect();
    // target -> (what, protected address)
    let mut by: BTreeMap<u64, (Vec<String>, u64)> = BTreeMap::new();
    for f in list {
        for r in &f.regions {
            let mut add = |t: u64, d: String| {
                if t > start && t < end && !separate.contains(&t) {
                    let e = by.entry(t).or_insert_with(|| (Vec::new(), r.begin));
                    if !e.0.contains(&d) {
                        e.0.push(d);
                    }
                }
            };
            let kind = if f.scheme == Scheme::Itanium {
                "landing pad"
            } else {
                "handler"
            };
            let mut per: BTreeMap<u64, Vec<String>> = BTreeMap::new();
            for a in &r.actions {
                let mut d = a.describe(names);
                if let Action::Catch {
                    selector: Some(sel),
                    ..
                } = a
                {
                    d.push_str(&format!(" [selector {sel}]"));
                }
                per.entry(a.target()).or_default().push(d);
                if let Some(c) = a.filter_code() {
                    add(
                        c,
                        format!("exception filter for {:#x}..{:#x}", r.begin, r.end),
                    );
                }
            }
            for (t, ds) in per {
                add(
                    t,
                    format!("{kind} for {:#x}..{:#x}: {}", r.begin, r.end, ds.join(", ")),
                );
            }
        }
    }
    by.into_iter()
        .map(|(a, (v, p))| (a, v.join("; "), p))
        .collect()
}

/// Pre-indexed exception-handling table for O(log N) per-function lookups
/// during decompilation on very large binaries (e.g. `libcef.dll`).
#[derive(Debug, Default)]
pub struct EhIndex {
    /// All entries, sorted by `(start, end)`.
    pub list: Vec<FuncEh>,
    /// Prefix maximum of `list[0..=i].end` for O(log N + K) overlap queries.
    max_end: Vec<u64>,
    /// All function/funclet start addresses (built once).
    separate: HashSet<u64>,
    /// Sorted `(handler_or_filter_target, list_index)` pairs for O(log N) `entries()`.
    by_target: Vec<(u64, usize)>,
    /// `parent_start -> Vec<list_index>` for O(1) funclet child lookup.
    by_parent: HashMap<u64, Vec<usize>>,
}

impl EhIndex {
    pub fn new(mut list: Vec<FuncEh>) -> Self {
        list.sort_by_key(|f| (f.start, f.end));
        let mut max_end = Vec::with_capacity(list.len());
        let mut cur_max = 0u64;
        let mut separate = HashSet::with_capacity(list.len());
        let mut by_target = Vec::new();
        let mut by_parent: HashMap<u64, Vec<usize>> = HashMap::default();
        for (idx, f) in list.iter().enumerate() {
            cur_max = cur_max.max(f.end);
            max_end.push(cur_max);
            separate.insert(f.start);
            if let Some(p) = f.parent {
                by_parent.entry(p).or_default().push(idx);
            }
            for r in &f.regions {
                for a in &r.actions {
                    by_target.push((a.target(), idx));
                    if let Some(c) = a.filter_code() {
                        by_target.push((c, idx));
                    }
                }
            }
        }
        by_target.sort_unstable();
        by_target.dedup();
        Self {
            list,
            max_end,
            separate,
            by_target,
            by_parent,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.list.is_empty()
    }

    pub fn iter(&self) -> std::slice::Iter<'_, FuncEh> {
        self.list.iter()
    }

    /// All `FuncEh` entries whose `start == addr` (O(log N)).
    pub fn at_start(&self, addr: u64) -> &[FuncEh] {
        let lo = self.list.partition_point(|f| f.start < addr);
        let hi = self.list[lo..].partition_point(|f| f.start == addr) + lo;
        &self.list[lo..hi]
    }

    /// First `FuncEh` entry whose `start == addr` (O(log N)).
    pub fn find_start(&self, addr: u64) -> Option<&FuncEh> {
        self.at_start(addr).first()
    }

    /// All `FuncEh` entries with `start` in `[lo, hi)` (O(log N)).
    pub fn starts_in(&self, lo: u64, hi: u64) -> &[FuncEh] {
        let a = self.list.partition_point(|f| f.start < lo);
        let b = self.list[a..].partition_point(|f| f.start < hi) + a;
        &self.list[a..b]
    }

    /// All `FuncEh` entries whose `parent == Some(parent)` (O(1)).
    pub fn children(&self, parent: u64) -> Vec<&FuncEh> {
        self.by_parent
            .get(&parent)
            .map(|idxs| idxs.iter().map(|&i| &self.list[i]).collect())
            .unwrap_or_default()
    }

    /// All `FuncEh` entries overlapping `[start, end)` (O(log N + K)).
    pub fn for_function(&self, start: u64, end: u64) -> Vec<&FuncEh> {
        let hi = end.max(start + 1);
        let right = self.list.partition_point(|f| f.start < hi);
        let mut out = Vec::new();
        for i in (0..right).rev() {
            if self.max_end[i] <= start {
                break;
            }
            if self.list[i].end > start {
                out.push(&self.list[i]);
            }
        }
        out.reverse();
        out
    }

    /// Landing pads and handlers inside `start..end`, using the pre-built
    /// `by_target` and `separate` indexes (O(log N + K)).
    pub fn entries(
        &self,
        start: u64,
        end: u64,
        names: &dyn Fn(u64) -> Option<String>,
    ) -> Vec<(u64, String, u64)> {
        if self.by_target.is_empty() || end <= start + 1 {
            return Vec::new();
        }
        let lo = self.by_target.partition_point(|&(t, _)| t <= start);
        let hi = self.by_target[lo..].partition_point(|&(t, _)| t < end) + lo;
        if lo == hi {
            return Vec::new();
        }
        let mut func_idxs: Vec<usize> = self.by_target[lo..hi].iter().map(|&(_, idx)| idx).collect();
        func_idxs.sort_unstable();
        func_idxs.dedup();
        let mut by: BTreeMap<u64, (Vec<String>, u64)> = BTreeMap::new();
        for idx in func_idxs {
            let f = &self.list[idx];
            for r in &f.regions {
                let mut add = |t: u64, d: String| {
                    if t > start && t < end && !self.separate.contains(&t) {
                        let e = by.entry(t).or_insert_with(|| (Vec::new(), r.begin));
                        if !e.0.contains(&d) {
                            e.0.push(d);
                        }
                    }
                };
                let kind = if f.scheme == Scheme::Itanium {
                    "landing pad"
                } else {
                    "handler"
                };
                let mut per: BTreeMap<u64, Vec<String>> = BTreeMap::new();
                for a in &r.actions {
                    let mut d = a.describe(names);
                    if let Action::Catch {
                        selector: Some(sel),
                        ..
                    } = a
                    {
                        d.push_str(&format!(" [selector {sel}]"));
                    }
                    per.entry(a.target()).or_default().push(d);
                    if let Some(c) = a.filter_code() {
                        add(
                            c,
                            format!("exception filter for {:#x}..{:#x}", r.begin, r.end),
                        );
                    }
                }
                for (t, ds) in per {
                    add(
                        t,
                        format!("{kind} for {:#x}..{:#x}: {}", r.begin, r.end, ds.join(", ")),
                    );
                }
            }
        }
        by.into_iter()
            .map(|(a, (v, p))| (a, v.join("; "), p))
            .collect()
    }
}

/// Names for addresses: functions (as `decompile` names them) and import
/// slots.
pub fn names(
    obj: &Obj,
    demangle: bool,
    debug: Option<&crate::debuginfo::DebugInfo>,
) -> HashMap<u64, String> {
    let found = crate::functions::find(obj, true, debug);
    let mut names = crate::decompile::names_of(obj, &found, demangle);
    for (a, imp) in crate::functions::import_slots(obj) {
        names.entry(a).or_insert(imp.name);
    }
    names.into_iter().collect()
}

/// `kire --exceptions`.
pub fn cli(
    obj: &Obj,
    demangle: bool,
    debug: Option<&crate::debuginfo::DebugInfo>,
    out: &mut String,
) {
    if obj.file.is_none() {
        return;
    }
    let names = names(obj, demangle, debug);
    dump(obj, &|a| names.get(&a).cloned(), out);
}

/// The text form (`kire --exceptions`).
pub fn dump(obj: &Obj, names: &dyn Fn(u64) -> Option<String>, out: &mut String) {
    use std::fmt::Write as _;
    let list = find(obj, names);
    let with: Vec<&FuncEh> = list
        .iter()
        .filter(|f| !f.regions.is_empty() || f.handler.is_some() || f.parent.is_some())
        .collect();
    let _ = writeln!(
        out,
        "\nException handling: {} function(s) with handlers or tables",
        with.len()
    );
    if with.is_empty() {
        if obj.arch == Arch::X86 && obj.format_name.starts_with("pe") {
            let _ = writeln!(
                out,
                "(32-bit Windows code registers its handlers in its prologues: none found)"
            );
        }
        return;
    }
    let name = |a: u64| names(a).unwrap_or_else(|| format!("sub_{a:x}"));
    for f in with {
        let _ = write!(out, "\n{} [{:#x}..{:#x}]", name(f.start), f.start, f.end);
        if let Some(h) = f.handler {
            let _ = write!(
                out,
                "  handler {} ({h:#x})",
                f.handler_name.clone().unwrap_or_else(|| "?".into())
            );
        } else if let Some(h) = &f.handler_name {
            let _ = write!(out, "  personality {h}");
        }
        let _ = writeln!(out, ": {}", f.scheme.describe());
        if let Some(d) = f.data {
            let _ = writeln!(
                out,
                "  {} at {d:#x}",
                if f.scheme == Scheme::Itanium {
                    "LSDA"
                } else {
                    "handler data"
                }
            );
        }
        if let Some(p) = f.parent {
            let _ = writeln!(
                out,
                "  funclet of {} ({p:#x}){}",
                name(p),
                f.role
                    .as_ref()
                    .map(|r| format!(": {r}"))
                    .unwrap_or_default()
            );
        }
        for n in &f.notes {
            let _ = writeln!(out, "  note: {n}");
        }
        for r in &f.regions {
            let _ = writeln!(out, "  {:#x}..{:#x}", r.begin, r.end);
            for a in &r.actions {
                let _ = writeln!(out, "      {}", action_text(a, names));
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Windows
// ---------------------------------------------------------------------------

/// Where an x64 Windows function's establisher frame is, from its stack
/// pointer at entry (`-0x48`): what its funclets get as their second
/// argument, to reach its frame. The stack pointer when the prologue
/// sets the frame register, or after it, without one (from the unwind
/// codes).
pub fn establisher_offset(obj: &Obj, start: u64) -> Option<i64> {
    frame_offsets(obj, start).map(|x| x.0)
}

/// Where an x64 Windows function's frame pointer (rbp) is, from its stack
/// pointer at entry, when its prologue sets one (the unwind codes say).
pub fn frame_pointer_offset(obj: &Obj, start: u64) -> Option<i64> {
    frame_offsets(obj, start).and_then(|x| x.1)
}

/// (establisher frame, frame pointer) from the stack pointer at entry.
fn frame_offsets(obj: &Obj, start: u64) -> Option<(i64, Option<i64>)> {
    // (ARM64: the stack pointer as it came. Decompiled, what the cookie's
    // helper takes off the stack isn't counted.)
    if obj.arch == Arch::Aarch64 && !crate::switches::on("KIRE_ARM64_FUNCLET_FRAMES_OFF") {
        return arm64_frame(obj, start).map(|f| (f.pushed, None));
    }
    if obj.arch != Arch::X86_64 {
        return None;
    }
    let mem = Mem { obj };
    let rf = if crate::switches::on("KIRE_PDATA_ONCE_OFF") {
        pdata_raw(obj, &mem).into_iter().find(|e| e.0 == start)?
    } else {
        let table = obj.pdata.get_or_init(|| {
            let mut v = pdata_raw(obj, &mem);
            // (Stable: of two entries for one start, the first in the
            // table, as the search through it found.)
            v.sort_by_key(|e| e.0);
            v
        });
        let i = table.partition_point(|e| e.0 < start);
        *table.get(i).filter(|e| e.0 == start)?
    };
    let hdr = mem.bytes(rf.1, 4)?;
    let (flags, count, fp_off) = (hdr[0] >> 3, hdr[2] as usize, (hdr[3] >> 4) as i64 * 16);
    // (Chained unwind information: the rest is elsewhere.)
    if flags & 4 != 0 {
        return None;
    }
    let codes = mem.bytes(rf.1 + 4, 2 * count)?;
    let slot = |i: usize| u16::from_le_bytes([codes[2 * i], codes[2 * i + 1]]) as u64;
    // (Codes in the order the prologue runs them is the reverse.)
    let mut sizes: Vec<(u8, u64)> = Vec::new();
    let mut i = 0;
    while i < count {
        let (op, info) = (codes[2 * i + 1] & 15, codes[2 * i + 1] >> 4);
        let (n, size) = match op {
            0 => (1, 8),
            1 if info == 0 => (2, if i + 1 < count { slot(i + 1) * 8 } else { 0 }),
            1 => (
                3,
                if i + 2 < count {
                    slot(i + 1) | (slot(i + 2) << 16)
                } else {
                    0
                },
            ),
            2 => (1, info as u64 * 8 + 8),
            3 => (1, 0),
            4 | 8 => (2, 0),
            5 | 9 => (3, 0),
            10 => (1, if info == 0 { 40 } else { 48 }),
            _ => return None,
        };
        sizes.push((op, size));
        i += n;
    }
    let fp = sizes.iter().position(|x| x.0 == 3);
    let before: u64 = match fp {
        // (Listed after it: run before it.)
        Some(k) => sizes[k + 1..].iter().map(|x| x.1).sum(),
        None => sizes.iter().map(|x| x.1).sum(),
    };
    let e = -(before as i64);
    Some((e, fp.map(|_| e + fp_off)))
}

/// MSVC x64 C++ exceptions (`FuncInfo`): where, from the establisher
/// frame, the function keeps the slot its prologue sets to -2 for the
/// runtime (`dispUnwindHelp`), when it has one.
pub fn unwind_help(obj: &Obj, fe: &FuncEh) -> Option<i64> {
    let arm64 = obj.arch == Arch::Aarch64 && !crate::switches::on("KIRE_ARM64_FUNCLET_FRAMES_OFF");
    if !(obj.arch == Arch::X86_64 || arm64) || fe.scheme != Scheme::Cxx3 {
        return None;
    }
    let mem = Mem { obj };
    let base = obj.file.as_ref()?.relative_address_base();
    let fi = base + mem.u32(fe.data?)? as u64;
    if !FH3_MAGIC.contains(&mem.u32(fi)?) {
        return None;
    }
    let d = mem.u32(fi + 28)? as i32;
    (d != 0).then_some(d as i64)
}

/// An ARM64 Windows function's frame, from its prologue.
#[derive(Debug, Default, PartialEq)]
pub struct Arm64Frame {
    /// The registers it keeps an address of its frame in (`mov x29, sp`,
    /// and `mov x26, sp` for a large or changing frame), from the stack
    /// pointer as it came: its funclets, called with them as they were,
    /// find its variables through them.
    pub regs: Vec<(u8, i64)>,
    /// What `__security_push_cookie`, called by the prologue, took off the
    /// stack pointer (16).
    pub pushed: i64,
}

/// `Arm64Frame` of the function at `start`. Change 1063,
/// `KIRE_ARM64_FUNCLET_FRAMES_OFF`.
pub fn arm64_frame(obj: &Obj, start: u64) -> Option<Arm64Frame> {
    let mem = Mem { obj };
    // (Windows: only there do funclets come with it.)
    if !matches!(obj.file.as_ref(), Some(object::File::Pe64(_))) {
        return None;
    }
    arm64_prologue(&|a| mem.u32(a), start)
}

fn arm64_prologue(word: &dyn Fn(u64) -> Option<u32>, start: u64) -> Option<Arm64Frame> {
    let mut f = Arm64Frame::default();
    let mut sp = 0i64;
    let mut x15 = 0i64;
    for k in 0..48u64 {
        let at = start + 4 * k;
        let w = word(at)?;
        let signed = |v: u32, bits: u32| i64::from(((v << (32 - bits)) as i32) >> (32 - bits));
        let on_sp = (w >> 5) & 31 == 31;
        let (imm7, imm9, imm12) = (signed((w >> 15) & 0x7f, 7), signed((w >> 12) & 0x1ff, 9), i64::from((w >> 10) & 0xfff));
        let imm12 = if w & (1 << 22) != 0 { imm12 << 12 } else { imm12 };
        if on_sp && matches!(w & 0xffc0_0000, 0xa980_0000 | 0x6d80_0000) {
            sp += 8 * imm7;
        } else if on_sp && w & 0xffc0_0000 == 0xad80_0000 {
            sp += 16 * imm7;
        } else if on_sp && matches!(w & 0xffe0_0c00, 0xf800_0c00 | 0xfc00_0c00) {
            sp += imm9;
        } else if w & 0xff80_03ff == 0xd100_03ff {
            sp -= imm12;
        } else if w == 0xcb2f_73ff {
            // sub sp, sp, x15, lsl #4 (after `__chkstk`)
            sp -= 16 * x15;
        } else if matches!(w & 0xffe0_001f, 0xd280_000f | 0x5280_000f) {
            x15 = i64::from((w >> 5) & 0xffff);
        } else if matches!(w & 0xffe0_001f, 0xf2a0_000f | 0x72a0_000f) {
            x15 = x15 & 0xffff | i64::from((w >> 5) & 0xffff) << 16;
        } else if w & 0xff80_03e0 == 0x9100_03e0 && w & 31 != 31 {
            // add xN, sp, #n (`mov xN, sp`)
            let r = (w & 31) as u8;
            if r == 29 || (imm12 == 0 && (19..29).contains(&r)) {
                f.regs.push((r, sp + imm12));
            }
        } else if w >> 26 == 0x25 {
            // A helper of the prologue's: one that looks at the stack for
            // x15's worth, or that leaves the stack pointer lower.
            let to = at.wrapping_add_signed(4 * signed(w & 0x3ff_ffff, 26));
            let (mut net, mut probes) = (0, false);
            for j in 0..12u64 {
                let Some(w) = word(to + 4 * j) else { break };
                if w == 0xd65f_03c0 {
                    break;
                }
                let n = i64::from((w >> 10) & 0xfff);
                match w & 0xffc0_03ff {
                    0xd100_03ff => net -= n,
                    0x9100_03ff => net += n,
                    _ => {}
                }
                probes |= w == 0xeb2f_73f0;
            }
            if net != -16 && !probes {
                break;
            }
            sp += net;
            f.pushed -= net;
        } else if w >> 26 == 5
            || w & 0xff00_0000 == 0x5400_0000
            || matches!(w & 0x7e00_0000, 0x3400_0000 | 0x3600_0000)
            || w & 0xfe00_0000 == 0xd600_0000
        {
            break;
        }
    }
    Some(f)
}

/// `.pdata`'s x64 entries: (function start, unwind information address).
fn pdata_raw(obj: &Obj, mem: &Mem) -> Vec<(u64, u64)> {
    use object::LittleEndian as LE;
    use object::pe;
    let Some(object::File::Pe64(p)) = obj.file.as_ref() else {
        return Vec::new();
    };
    let base = obj
        .file
        .as_ref()
        .map(|f| f.relative_address_base())
        .unwrap_or(0);
    let Some(dir) = p.data_directory(pe::IMAGE_DIRECTORY_ENTRY_EXCEPTION) else {
        return Vec::new();
    };
    let Some(table) = mem.bytes(
        base + dir.virtual_address.get(LE) as u64,
        dir.size.get(LE) as usize,
    ) else {
        return Vec::new();
    };
    let w = |b: &[u8], i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap()) as u64;
    table
        .as_chunks::<12>()
        .0
        .iter()
        .filter(|e| w(&e[..], 0) != 0 && w(&e[..], 8) & 1 == 0)
        .map(|e| (base + w(&e[..], 0), base + w(&e[..], 8)))
        .collect()
}

/// A `.pdata` entry: function range and where its unwind info is.
struct Rf {
    begin: u64,
    end: u64,
    handler: Option<u64>,
    data: Option<u64>,
}

fn pdata(obj: &Obj, mem: &Mem) -> Vec<Rf> {
    use object::LittleEndian as LE;
    use object::pe;
    let Some(file) = obj.file.as_ref() else {
        return Vec::new();
    };
    let base = file.relative_address_base();
    let dir = match file {
        object::File::Pe64(p) => p.data_directory(pe::IMAGE_DIRECTORY_ENTRY_EXCEPTION),
        object::File::Pe32(p) => p.data_directory(pe::IMAGE_DIRECTORY_ENTRY_EXCEPTION),
        _ => None,
    };
    let Some(dir) = dir else {
        return Vec::new();
    };
    let (rva, size) = (
        dir.virtual_address.get(LE) as u64,
        dir.size.get(LE) as usize,
    );
    let Some(table) = mem.bytes(base + rva, size) else {
        return Vec::new();
    };
    let w = |b: &[u8], i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap()) as u64;
    let mut out = Vec::new();
    match obj.arch {
        Arch::X86_64 => {
            for e in table.as_chunks::<12>().0.iter() {
                let (begin, end, unwind) = (w(e, 0), w(e, 4), w(e, 8));
                if begin == 0 || end <= begin || unwind & 1 != 0 {
                    continue;
                }
                let mut rf = Rf {
                    begin: base + begin,
                    end: base + end,
                    handler: None,
                    data: None,
                };
                if let Some(hdr) = mem.bytes(base + unwind, 4) {
                    let flags = hdr[0] >> 3;
                    let count = hdr[2] as u64;
                    if flags & 3 != 0 && flags & 4 == 0 {
                        let at = base + unwind + 4 + 2 * ((count + 1) & !1);
                        if let Some(h) = mem.u32(at) {
                            rf.handler = Some(base + h as u64);
                            rf.data = Some(at + 4);
                        }
                    }
                }
                out.push(rf);
            }
        }
        Arch::Aarch64 => {
            for e in table.as_chunks::<8>().0.iter() {
                let (begin, data) = (w(e, 0), w(e, 4));
                if begin == 0 {
                    continue;
                }
                if data & 3 != 0 {
                    // Packed unwind data: no handler.
                    if data & 3 == 1 {
                        let len = ((data >> 2) & 0x7ff) * 4;
                        out.push(Rf {
                            begin: base + begin,
                            end: base + begin + len,
                            handler: None,
                            data: None,
                        });
                    }
                    continue;
                }
                let x = base + data;
                let Some(h) = mem.u32(x) else { continue };
                let len = (h & 0x3ffff) as u64 * 4;
                let has_x = h >> 20 & 1 != 0;
                let e_bit = h >> 21 & 1 != 0;
                let (mut epilogs, mut words, mut at) = ((h >> 22) & 0x1f, (h >> 27) & 0x1f, x + 4);
                if epilogs == 0 && words == 0 {
                    let Some(ext) = mem.u32(x + 4) else { continue };
                    epilogs = ext & 0xffff;
                    words = (ext >> 16) & 0xff;
                    at += 4;
                }
                if !e_bit {
                    at += epilogs as u64 * 4;
                }
                at += words as u64 * 4;
                let mut rf = Rf {
                    begin: base + begin,
                    end: base + begin + len,
                    handler: None,
                    data: None,
                };
                if has_x && let Some(hr) = mem.u32(at) {
                    rf.handler = Some(base + hr as u64);
                    rf.data = Some(at + 4);
                }
                out.push(rf);
            }
        }
        _ => {}
    }
    out.sort_by_key(|r| r.begin);
    out
}

/// Which handler: by its name, else by what its data looks like.
fn classify(name: Option<&str>) -> Option<Scheme> {
    let n = name?;
    let n = n.trim_start_matches("__imp_");
    Some(match n {
        "__C_specific_handler" | "_C_specific_handler" | "__C_specific_handler_noexcept" => {
            Scheme::Seh
        }
        "__GSHandlerCheck_SEH" | "__GSHandlerCheck_SEH_noexcept" => Scheme::Seh,
        "__CxxFrameHandler3"
        | "__CxxFrameHandler2"
        | "__CxxFrameHandler"
        | "__GSHandlerCheck_EH" => Scheme::Cxx3,
        "__CxxFrameHandler4" | "__GSHandlerCheck_EH4" => Scheme::Cxx4,
        "__GSHandlerCheck" => Scheme::Gs,
        "__gxx_personality_seh0"
        | "__gcc_personality_seh0"
        | "_GCC_specific_handler"
        | "rust_eh_personality" => Scheme::Itanium,
        _ => return None,
    })
}

fn pe(obj: &Obj, mem: &Mem, names: &dyn Fn(u64) -> Option<String>) -> Vec<FuncEh> {
    let entries = pdata(obj, mem);
    let base = obj
        .file
        .as_ref()
        .map(|f| f.relative_address_base())
        .unwrap_or(0);
    // The function (pdata entry) an address is in.
    let starts: Vec<(u64, u64)> = entries.iter().map(|e| (e.begin, e.end)).collect();
    let containing = |a: u64| -> Option<(u64, u64)> {
        let i = starts.partition_point(|s| s.0 <= a);
        let s = *starts.get(i.checked_sub(1)?)?;
        (a < s.1).then_some(s)
    };
    let tables = Tables { mem, obj, base };
    let mut out = Vec::new();
    // Per-handler cache for stripped/statically-linked `__CxxFrameHandler4`
    // (and `__GSHandlerCheck_EH4`), which have no symbol name and no 32-bit
    // magic like FH3's `0x19930522`.
    let mut inferred_fh4: HashMap<u64, bool> = HashMap::new();
    // FuncInfo4: catch funclet -> the catches around it.
    let mut catch_lists: HashMap<u64, Vec<Action>> = HashMap::new();
    for e in &entries {
        let (Some(h), Some(data)) = (e.handler, e.data) else {
            continue;
        };
        let hname = handler_name(mem, h, names);
        let mut scheme = classify(hname.as_deref())
            .or_else(|| is_gs_check(mem, h).then_some(Scheme::Gs))
            .unwrap_or_else(|| tables.guess(data));
        if scheme == Scheme::Other {
            let is_fh4 = *inferred_fh4.entry(h).or_insert_with(|| {
                let mut tested = 0usize;
                let mut ok = 0usize;
                let mut has_code_action = false;
                for pe_e in entries.iter().filter(|x| x.handler == Some(h)) {
                    let Some(d) = pe_e.data else { continue };
                    let Some(fi) = tables.rva(d) else { continue };
                    tested += 1;
                    if let Some(hdr) = mem.bytes(fi, 1).and_then(|b| b.first().copied())
                        && hdr & 0x80 == 0
                        && hdr & (8 | 0x10) != 0
                        && let Ok((regs, _)) = tables.fh4(fi, pe_e.begin, pe_e.end)
                    {
                        let valid = regs.iter().all(|r| {
                            r.begin < r.end
                                && r.begin >= pe_e.begin
                                && r.end <= pe_e.end
                                && r.actions.iter().all(|a| mem.is_code(a.target()))
                        });
                        if valid {
                            ok += 1;
                            if regs.iter().any(|r| !r.actions.is_empty()) {
                                has_code_action = true;
                            }
                        }
                    }
                    if tested >= 32 {
                        break;
                    }
                }
                has_code_action && ok * 2 >= tested && ok > 0
            });
            if is_fh4 {
                scheme = Scheme::Cxx4;
            }
        }
        let mut f = FuncEh {
            start: e.begin,
            end: e.end,
            handler: Some(h),
            handler_name: hname.clone(),
            scheme,
            data: Some(data),
            parent: None,
            role: None,
            regions: Vec::new(),
            notes: Vec::new(),
            const_filters: Vec::new(),
        };
        let gs = hname
            .as_deref()
            .is_some_and(|n| n.starts_with("__GSHandlerCheck"));
        let r = match scheme {
            Scheme::Seh => tables.scope_table(data),
            Scheme::Cxx3 => mem
                .u32(data)
                .ok_or_else(|| "no FuncInfo".to_string())
                .and_then(|rva| tables.fh3(base + rva as u64, e.begin, e.end, &containing)),
            Scheme::Cxx4 => mem
                .u32(data)
                .ok_or_else(|| "no FuncInfo4".to_string())
                .and_then(|rva| tables.fh4(base + rva as u64, e.begin, e.end))
                .map(|(r, inside)| {
                    for (t, l) in inside {
                        catch_lists.entry(t).or_insert(l);
                    }
                    r
                }),
            Scheme::Itanium => mem
                .u32(data)
                .ok_or_else(|| "no LSDA".to_string())
                .and_then(|rva| {
                    let lsda = base + rva as u64;
                    f.data = Some(lsda);
                    let it = ItaniumCtx::new(obj, mem);
                    it.lsda(lsda, e.begin)
                        .ok_or_else(|| "the LSDA can't be read".into())
                }),
            Scheme::Gs => {
                f.notes
                    .push("checks the stack cookie (/GS) when the stack is unwound".into());
                Ok(Vec::new())
            }
            _ => Ok(Vec::new()),
        };
        match r {
            Ok(regions) => f.regions = regions,
            Err(e) => f.notes.push(format!("the tables can't be read: {e}")),
        }
        if gs && f.scheme != Scheme::Gs {
            f.notes.push("also checks the stack cookie (/GS)".into());
        }
        out.push(f);
    }
    // Funclets: catch blocks, cleanups, filters and __finally blocks are
    // functions of their own; their parent is the function whose tables
    // name them.
    let mut roles: HashMap<u64, (u64, String)> = HashMap::new();
    for f in &out {
        for r in &f.regions {
            for a in &r.actions {
                let role = a.describe(names);
                let parent = f.parent.unwrap_or(f.start);
                let t = a.target();
                if containing(t).is_some_and(|c| c.0 == t && t != f.start) {
                    roles.entry(t).or_insert((parent, role.clone()));
                }
                if let Some(c) = a.filter_code()
                    && containing(c).is_some_and(|x| x.0 == c)
                {
                    roles
                        .entry(c)
                        .or_insert((parent, format!("filter of {role}")));
                }
            }
        }
    }
    let have: HashSet<u64> = out.iter().map(|f| f.start).collect();
    for f in &mut out {
        if let Some((p, role)) = roles.get(&f.start) {
            f.parent = Some(*p);
            f.role = Some(role.clone());
        }
    }
    for e in &entries {
        if !have.contains(&e.begin)
            && let Some((p, role)) = roles.get(&e.begin)
        {
            out.push(FuncEh {
                start: e.begin,
                end: e.end,
                handler: None,
                handler_name: None,
                scheme: Scheme::Funclet,
                data: None,
                parent: Some(*p),
                role: Some(role.clone()),
                regions: Vec::new(),
                notes: Vec::new(),
                const_filters: Vec::new(),
            });
        }
    }
    for f in &mut out {
        if f.regions.is_empty()
            && let Some(l) = catch_lists.get(&f.start)
        {
            f.regions.push(Region {
                begin: f.start,
                end: f.end,
                actions: l.clone(),
            });
        }
    }
    out
}

/// The handler's name; a `jmp [import]` thunk by its import.
fn handler_name(mem: &Mem, h: u64, names: &dyn Fn(u64) -> Option<String>) -> Option<String> {
    if let Some(n) = names(h) {
        return Some(n);
    }
    names(import_thunk(mem, h)?)
}

/// The import slot a thunk jumps through: `jmp [rip+disp]` (x64) or
/// `adrp x16, page; ldr x16, [x16, #off]; br x16` (ARM64).
pub fn import_thunk(mem: &Mem, h: u64) -> Option<u64> {
    let b = mem.bytes(h, 12)?;
    if b[0] == 0xff && b[1] == 0x25 {
        let disp = i32::from_le_bytes(b[2..6].try_into().unwrap()) as i64;
        return Some((h as i64 + 6 + disp) as u64);
    }
    let w = |i: usize| u32::from_le_bytes(b[i * 4..i * 4 + 4].try_into().unwrap());
    let (adrp, ldr, br) = (w(0), w(1), w(2));
    if adrp & 0x9f00_001f == 0x9000_0010 && ldr & 0xffc0_03ff == 0xf940_0210 && br == 0xd61f_0200 {
        let imm = (((adrp >> 5) & 0x7ffff) << 2 | (adrp >> 29) & 3) as i64;
        let imm = (imm << 43) >> 31; // sign-extend 21 bits, times 4096
        let page = ((h & !0xfff) as i64 + imm) as u64;
        return Some(page + ((ldr >> 10) & 0xfff) as u64 * 8);
    }
    None
}

/// MSVC's `__GSHandlerCheck` (linked in, so often without a name):
/// `sub rsp, 28h; mov r8, [r9+38h]` (the handler data of the dispatcher
/// context) on x64.
fn is_gs_check(mem: &Mem, h: u64) -> bool {
    mem.bytes(h, 8) == Some(&[0x48, 0x83, 0xec, 0x28, 0x4d, 0x8b, 0x41, 0x38][..])
}

struct Tables<'m, 'o, 'a> {
    mem: &'m Mem<'o, 'a>,
    obj: &'m Obj<'a>,
    base: u64,
}

const FH3_MAGIC: [u32; 3] = [0x1993_0520, 0x1993_0521, 0x1993_0522];

impl Tables<'_, '_, '_> {
    fn rva(&self, at: u64) -> Option<u64> {
        self.mem.u32(at).map(|v| self.base + v as u64)
    }

    fn i32(&self, at: u64) -> Option<i32> {
        self.mem.u32(at).map(|v| v as i32)
    }

    /// An unknown handler: what does its data look like?
    fn guess(&self, data: u64) -> Scheme {
        if let Some(fi) = self.rva(data)
            && let Some(m) = self.mem.u32(fi)
            && FH3_MAGIC.contains(&m)
        {
            return Scheme::Cxx3;
        }
        if let Some(n) = self.mem.u32(data)
            && (1..=256).contains(&n)
            && (0..n as u64).all(|i| {
                let at = data + 4 + 16 * i;
                matches!(
                    (self.rva(at), self.rva(at + 4)),
                    (Some(b), Some(e)) if e > b && self.mem.is_code(b)
                )
            })
        {
            return Scheme::Seh;
        }
        Scheme::Other
    }

    /// `__C_specific_handler`'s scope table: count, then (begin, end,
    /// handler or filter, jump target) RVAs.
    fn scope_table(&self, data: u64) -> Result<Vec<Region>, String> {
        let n = self.mem.u32(data).ok_or("no scope table")?;
        if n > 4096 {
            return Err(format!("{n} scopes"));
        }
        let mut out = Vec::new();
        for i in 0..n as u64 {
            let at = data + 4 + 16 * i;
            let (Some(b), Some(e), Some(h), Some(t)) = (
                self.mem.u32(at),
                self.mem.u32(at + 4),
                self.mem.u32(at + 8),
                self.mem.u32(at + 12),
            ) else {
                return Err("the scope table is cut off".into());
            };
            let action = if t == 0 {
                Action::Finally {
                    target: self.base + h as u64,
                }
            } else {
                let fa = self.base + h as u64;
                let filter = if self.mem.is_code(fa) && h > 0x100 {
                    Filter::Code(fa)
                } else {
                    Filter::Const(h as i32 as i64)
                };
                Action::Except {
                    filter,
                    target: self.base + t as u64,
                }
            };
            out.push(Region {
                begin: self.base + b as u64,
                end: self.base + e as u64,
                actions: vec![action],
            });
        }
        Ok(out)
    }

    /// The name of the type an MSVC `TypeDescriptor` describes.
    fn type_descriptor(&self, td: u64, adjectives: u32) -> Option<String> {
        if adjectives & 0x40 != 0 {
            return None;
        }
        let ptr = if self.obj.bits64 { 8 } else { 4 };
        let raw = self.mem.cstr(td + 2 * ptr)?;
        let mut name = msvc_type_name(&raw);
        if adjectives & 1 != 0 {
            name = format!("const {name}");
        }
        if adjectives & 2 != 0 {
            name = format!("volatile {name}");
        }
        if adjectives & 8 != 0 {
            name.push_str(" &");
        }
        Some(name)
    }

    /// `__CxxFrameHandler3` `FuncInfo`: the regions of `begin..end`.
    fn fh3(
        &self,
        fi: u64,
        begin: u64,
        end: u64,
        containing: &dyn Fn(u64) -> Option<(u64, u64)>,
    ) -> Result<Vec<Region>, String> {
        let magic = self.mem.u32(fi).ok_or("no FuncInfo")?;
        if !FH3_MAGIC.contains(&magic) {
            return Err(format!("FuncInfo magic {magic:#x}"));
        }
        let max_state = self.i32(fi + 4).unwrap_or(0).clamp(0, 100_000) as usize;
        let unwind_map = self.mem.u32(fi + 8).unwrap_or(0);
        let n_try = self.mem.u32(fi + 12).unwrap_or(0).min(10_000);
        let try_map = self.mem.u32(fi + 16).unwrap_or(0);
        let n_ip = self.mem.u32(fi + 20).unwrap_or(0).min(1_000_000);
        let ip_map = self.mem.u32(fi + 24).unwrap_or(0);

        // State -> (parent state, cleanup).
        let mut unwind = Vec::with_capacity(max_state);
        for s in 0..max_state as u64 {
            let at = self.base + unwind_map as u64 + 8 * s;
            let to = self.i32(at).ok_or("the unwind map is cut off")?;
            let action = self.mem.u32(at + 4).unwrap_or(0);
            unwind.push((to, (action != 0).then(|| self.base + action as u64)));
        }
        let mut tries = Vec::new();
        for t in 0..n_try as u64 {
            let at = self.base + try_map as u64 + 20 * t;
            let (Some(low), Some(high), Some(n), Some(arr)) = (
                self.i32(at),
                self.i32(at + 4),
                self.mem.u32(at + 12),
                self.mem.u32(at + 16),
            ) else {
                return Err("the try block map is cut off".into());
            };
            let mut catches = Vec::new();
            for c in 0..n.min(1000) as u64 {
                let h = self.base + arr as u64 + 20 * c;
                let adj = self.mem.u32(h).unwrap_or(0);
                let td = self.mem.u32(h + 4).unwrap_or(0);
                let handler = self.rva(h + 12).unwrap_or(0);
                let disp = self.i32(h + 8).unwrap_or(0);
                let ty = if td == 0 {
                    None
                } else {
                    self.type_descriptor(self.base + td as u64, adj)
                };
                catches.push(Action::Catch {
                    ty,
                    target: handler,
                    selector: None,
                    obj: (self.obj.bits64 && disp != 0).then_some(disp as i64),
                    conts: Vec::new(),
                });
            }
            tries.push(Try {
                low,
                high,
                catch_high: high,
                catches,
            });
        }
        let mut ips = Vec::new();
        for i in 0..n_ip as u64 {
            let at = self.base + ip_map as u64 + 8 * i;
            let (Some(ip), Some(st)) = (self.rva(at), self.i32(at + 4)) else {
                break;
            };
            ips.push((ip, st));
        }
        // Each entry covers the code up to the next one (or the end of its
        // function).
        let mut ranges = Vec::new();
        for (i, &(ip, st)) in ips.iter().enumerate() {
            if ip < begin || ip >= end {
                continue;
            }
            let fend = containing(ip).map(|c| c.1).unwrap_or(end);
            let next = ips.get(i + 1).map(|n| n.0).unwrap_or(fend).min(fend);
            if next > ip {
                ranges.push((ip, next, st));
            }
        }
        Ok(state_regions(&ranges, &unwind, &tries))
    }

    /// `__CxxFrameHandler4` `FuncInfo4` (compressed): the regions of
    /// `begin..end`.
    /// With the catches around each catch block (FuncInfo4's funclets have
    /// no tables of their own: a try block's catches are in the states
    /// after it, which the blocks around it cover).
    #[allow(clippy::type_complexity)]
    fn fh4(
        &self,
        fi: u64,
        begin: u64,
        end: u64,
    ) -> Result<(Vec<Region>, Vec<(u64, Vec<Action>)>), String> {
        let mut p = Cursor {
            mem: self.mem,
            at: fi,
        };
        let header = p.u8().ok_or("no FuncInfo4")?;
        if header & 0x80 != 0 {
            return Err(format!("FuncInfo4 header {header:#x}"));
        }
        let (separated, bbt, has_unwind, has_try) = (
            header & 2 != 0,
            header & 4 != 0,
            header & 8 != 0,
            header & 0x10 != 0,
        );
        if bbt {
            p.fh4_uint().ok_or("bad FuncInfo4")?;
        }
        let unwind_rva = if has_unwind {
            Some(p.u32().ok_or("bad FuncInfo4")?)
        } else {
            None
        };
        let try_rva = if has_try {
            Some(p.u32().ok_or("bad FuncInfo4")?)
        } else {
            None
        };
        let ip_rva = p.u32().ok_or("bad FuncInfo4")?;

        // Unwind map: entries linked to their parent by a byte offset back.
        let mut unwind: Vec<(i32, Option<u64>)> = Vec::new();
        if let Some(rva) = unwind_rva {
            let mut u = Cursor {
                mem: self.mem,
                at: self.base + rva as u64,
            };
            let n = u.fh4_uint().ok_or("bad unwind map")?.min(100_000);
            let first = u.at;
            let mut offsets: Vec<u64> = Vec::new();
            let mut raw: Vec<(u64, Option<u64>)> = Vec::new();
            for _ in 0..n {
                let here = u.at;
                let flags = u.fh4_uint().ok_or("the unwind map is cut off")?;
                let kind = flags & 3;
                let back = (flags >> 2) as u64;
                let action = match kind {
                    1 | 2 => {
                        let a = u.u32().ok_or("the unwind map is cut off")?;
                        u.fh4_uint();
                        Some(self.base + a as u64)
                    }
                    3 => Some(self.base + u.u32().ok_or("the unwind map is cut off")? as u64),
                    _ => None,
                };
                let prev = if back == 0 || here < first + back {
                    None
                } else {
                    Some(here - back)
                };
                offsets.push(here);
                raw.push((prev.unwrap_or(u64::MAX), action));
            }
            for (prev, action) in raw {
                let to = offsets
                    .iter()
                    .position(|&o| o == prev)
                    .map(|i| i as i32)
                    .unwrap_or(-1);
                unwind.push((to, action));
            }
        }
        // Try blocks.
        let mut tries = Vec::new();
        if let Some(rva) = try_rva {
            let mut t = Cursor {
                mem: self.mem,
                at: self.base + rva as u64,
            };
            let n = t.fh4_uint().ok_or("bad try block map")?.min(10_000);
            for _ in 0..n {
                let low = t.fh4_uint().ok_or("the try block map is cut off")? as i32;
                let high = t.fh4_uint().ok_or("the try block map is cut off")? as i32;
                let catch_high = t.fh4_uint().unwrap_or(0) as i32;
                let arr = t.u32().ok_or("the try block map is cut off")?;
                let mut c = Cursor {
                    mem: self.mem,
                    at: self.base + arr as u64,
                };
                let count = c.fh4_uint().unwrap_or(0).min(1000);
                let mut catches = Vec::new();
                for _ in 0..count {
                    let h = c.u8().ok_or("bad catch block")?;
                    if h & 0xc0 != 0 || h & 0x30 == 0x30 {
                        return Err(format!("catch block header {h:#x}"));
                    }
                    let adj = if h & 1 != 0 {
                        c.fh4_uint().unwrap_or(0)
                    } else {
                        0
                    };
                    let td = if h & 2 != 0 { c.u32().unwrap_or(0) } else { 0 };
                    let disp = if h & 4 != 0 { c.fh4_uint() } else { None };
                    let handler = c.u32().ok_or("bad catch block")?;
                    let n_conts = match h & 0x30 {
                        0x10 => 1,
                        0x20 => 2,
                        _ => 0,
                    };
                    // (Continuations: image-relative, or from the start of
                    // the function the table is for.)
                    let mut conts = Vec::new();
                    for _ in 0..n_conts {
                        let a = if h & 8 != 0 {
                            c.u32().map(|r| self.base + r as u64)
                        } else {
                            c.fh4_uint().map(|o| begin + o as u64)
                        };
                        conts.push(a.ok_or("bad catch block")?);
                    }
                    let ty = if td == 0 {
                        None
                    } else {
                        self.type_descriptor(self.base + td as u64, adj)
                    };
                    catches.push(Action::Catch {
                        ty,
                        target: self.base + handler as u64,
                        selector: None,
                        obj: disp
                            .filter(|d| self.obj.bits64 && *d != 0)
                            .map(|d| d as i64),
                        conts,
                    });
                }
                tries.push(Try {
                    low,
                    high,
                    catch_high,
                    catches,
                });
            }
        }
        // IP-to-state map: for a separated function, one per funclet.
        let mut map_at = self.base + ip_rva as u64;
        let mut map_base = begin;
        if separated {
            let mut s = Cursor {
                mem: self.mem,
                at: map_at,
            };
            let n = s.fh4_uint().ok_or("bad separated IP map")?.min(10_000);
            let mut found = None;
            for _ in 0..n {
                let f = s.u32().ok_or("bad separated IP map")?;
                let m = s.u32().ok_or("bad separated IP map")?;
                if self.base + f as u64 == begin {
                    found = Some(m);
                }
            }
            map_at = self.base + found.ok_or("no IP map for this part")? as u64;
            map_base = begin;
        }
        let mut m = Cursor {
            mem: self.mem,
            at: map_at,
        };
        let n = m.fh4_uint().ok_or("bad IP map")?.min(1_000_000);
        let mut ips = Vec::new();
        let mut ip = map_base;
        for _ in 0..n {
            ip += m.fh4_uint().ok_or("the IP map is cut off")? as u64;
            let st = m.fh4_uint().ok_or("the IP map is cut off")? as i64 - 1;
            ips.push((ip, st as i32));
        }
        let mut ranges = Vec::new();
        for (i, &(ip, st)) in ips.iter().enumerate() {
            let next = ips.get(i + 1).map(|n| n.0).unwrap_or(end).min(end);
            if ip >= begin && next > ip {
                ranges.push((ip, next, st));
            }
        }
        let mut inside = Vec::new();
        for t in &tries {
            if t.catch_high <= t.high {
                continue;
            }
            let st = t.high + 1;
            let around: Vec<Action> = tries
                .iter()
                .filter(|u| u.low <= st && st <= u.high)
                .flat_map(|u| u.catches.iter().cloned())
                .collect();
            if around.is_empty() {
                continue;
            }
            for c in &t.catches {
                inside.push((c.target(), around.clone()));
            }
        }
        Ok((state_regions(&ranges, &unwind, &tries), inside))
    }
}

struct Try {
    low: i32,
    high: i32,
    /// The last state of its catch blocks (FuncInfo4's are read: its
    /// funclets have no states of their own).
    catch_high: i32,
    catches: Vec<Action>,
}

/// From the state each range of code is in to what happens there: the
/// catches of the try blocks around it (innermost first), with the
/// cleanups that run before each.
fn state_regions(
    ranges: &[(u64, u64, i32)],
    unwind: &[(i32, Option<u64>)],
    tries: &[Try],
) -> Vec<Region> {
    let mut out: Vec<Region> = Vec::new();
    for &(b, e, st) in ranges {
        if st < 0 {
            continue;
        }
        // The states unwinding goes through, with their cleanups.
        let mut chain = Vec::new();
        let mut s = st;
        let mut guard = 0;
        while s >= 0 && (s as usize) < unwind.len() && guard < 10_000 {
            chain.push((s, unwind[s as usize].1));
            s = unwind[s as usize].0;
            guard += 1;
        }
        let mut actions = Vec::new();
        let mut i = 0;
        for t in tries.iter().filter(|t| t.low <= st && st <= t.high) {
            while i < chain.len() && chain[i].0 >= t.low {
                if let Some(c) = chain[i].1 {
                    actions.push(Action::Cleanup { target: c });
                }
                i += 1;
            }
            actions.extend(t.catches.iter().cloned());
        }
        for c in &chain[i..] {
            if let Some(c) = c.1 {
                actions.push(Action::Cleanup { target: c });
            }
        }
        if actions.is_empty() {
            continue;
        }
        match out.last_mut() {
            Some(last) if last.end == b && last.actions == actions => last.end = e,
            _ => out.push(Region {
                begin: b,
                end: e,
                actions,
            }),
        }
    }
    out
}

/// `.?AVNotFound@eh@@` -> `eh::NotFound`, `.H` -> `int`.
pub fn msvc_type_name(raw: &str) -> String {
    if let Some((_, n)) = crate::types::rtti::msvc_name(raw) {
        return n;
    }
    // Other types (`.H`, `.PEAD`): as the type of a variable `x`.
    let ty = raw.strip_prefix('.').unwrap_or(raw);
    for sym in [format!("?x@@3{ty}A"), format!("?x@@3{ty}EA")] {
        if let Ok(d) = msvc_demangler::demangle(&sym, msvc_demangler::DemangleFlags::llvm())
            && let Some(t) = d.strip_suffix('x')
            && !t.contains('`')
        {
            return t.trim().to_string();
        }
    }
    raw.to_string()
}

/// Reads from memory by address.
struct Cursor<'m, 'o, 'a> {
    mem: &'m Mem<'o, 'a>,
    at: u64,
}

impl Cursor<'_, '_, '_> {
    fn u8(&mut self) -> Option<u8> {
        let b = self.mem.bytes(self.at, 1)?[0];
        self.at += 1;
        Some(b)
    }
    fn u16(&mut self) -> Option<u16> {
        let b = self.mem.bytes(self.at, 2)?;
        self.at += 2;
        Some(u16::from_le_bytes(b.try_into().unwrap()))
    }
    fn u32(&mut self) -> Option<u32> {
        let v = self.mem.u32(self.at)?;
        self.at += 4;
        Some(v)
    }
    fn u64(&mut self) -> Option<u64> {
        let v = self.mem.u64(self.at)?;
        self.at += 8;
        Some(v)
    }
    fn uleb(&mut self) -> Option<u64> {
        let mut v = 0u64;
        let mut shift = 0;
        loop {
            let b = self.u8()?;
            if shift < 64 {
                v |= ((b & 0x7f) as u64) << shift;
            }
            shift += 7;
            if b & 0x80 == 0 {
                return Some(v);
            }
        }
    }
    fn sleb(&mut self) -> Option<i64> {
        let mut v = 0i64;
        let mut shift = 0;
        let mut b;
        loop {
            b = self.u8()?;
            if shift < 64 {
                v |= ((b & 0x7f) as i64) << shift;
            }
            shift += 7;
            if b & 0x80 == 0 {
                break;
            }
        }
        if shift < 64 && b & 0x40 != 0 {
            v |= -1i64 << shift;
        }
        Some(v)
    }
    /// FH4's compressed unsigned integer: the low bits of the first byte
    /// say how many bytes follow.
    fn fh4_uint(&mut self) -> Option<u32> {
        let b0 = self.mem.bytes(self.at, 1)?[0];
        let len = match b0 {
            b if b & 1 == 0 => 1,
            b if b & 3 == 1 => 2,
            b if b & 7 == 3 => 3,
            b if b & 15 == 7 => 4,
            _ => 5,
        };
        let b = self.mem.bytes(self.at, len)?;
        self.at += len as u64;
        Some(match len {
            1 => (b[0] >> 1) as u32,
            2 => (b[0] >> 2) as u32 | (b[1] as u32) << 6,
            3 => (b[0] >> 3) as u32 | (b[1] as u32) << 5 | (b[2] as u32) << 13,
            4 => {
                (b[0] >> 4) as u32 | (b[1] as u32) << 4 | (b[2] as u32) << 12 | (b[3] as u32) << 20
            }
            _ => u32::from_le_bytes(b[1..5].try_into().unwrap()),
        })
    }
}

// ---------------------------------------------------------------------------
// Itanium ABI (ELF, Mach-O, MinGW)
// ---------------------------------------------------------------------------

/// A pointer as the loader will set it.
enum Ptr {
    Addr(u64),
    Sym(String),
}

struct ItaniumCtx<'m, 'o, 'a> {
    mem: &'m Mem<'o, 'a>,
    ptr_size: u64,
    /// Dynamic relocations: address -> what the pointer there will be.
    relocs: HashMap<u64, Ptr>,
    /// Symbols by address (typeinfo objects preferred).
    syms: HashMap<u64, String>,
}

impl<'m, 'o, 'a> ItaniumCtx<'m, 'o, 'a> {
    fn new(obj: &'m Obj<'a>, mem: &'m Mem<'o, 'a>) -> Self {
        let mut relocs = HashMap::new();
        let mut syms: HashMap<u64, String> = HashMap::new();
        if let Some(file) = obj.file.as_ref() {
            if let Some(dr) = file.dynamic_relocations() {
                let dynsyms = file.dynamic_symbol_table();
                for (off, r) in dr {
                    let p = match r.target() {
                        RelocationTarget::Symbol(i) if i.0 != 0 => {
                            let Some(s) = dynsyms.as_ref().and_then(|t| {
                                use object::ObjectSymbolTable;
                                t.symbol_by_index(i).ok()
                            }) else {
                                continue;
                            };
                            if s.is_undefined() {
                                Ptr::Sym(s.name().unwrap_or("").to_string())
                            } else {
                                Ptr::Addr(s.address().wrapping_add(r.addend() as u64))
                            }
                        }
                        _ => Ptr::Addr(r.addend() as u64),
                    };
                    relocs.insert(off, p);
                }
            }
            for s in file.symbols().chain(file.dynamic_symbols()) {
                if s.is_undefined() || s.address() == 0 {
                    continue;
                }
                let Ok(n) = s.name() else { continue };
                if n.is_empty() {
                    continue;
                }
                let n = n
                    .strip_prefix('_')
                    .filter(|r| r.starts_with("_Z"))
                    .unwrap_or(n);
                let better = |old: &String| !old.starts_with("_ZTI") && n.starts_with("_ZTI");
                match syms.get(&s.address()) {
                    Some(old) if !better(old) => {}
                    _ => {
                        syms.insert(s.address(), n.to_string());
                    }
                }
            }
        }
        ItaniumCtx {
            mem,
            ptr_size: if obj.bits64 { 8 } else { 4 },
            relocs,
            syms,
        }
    }

    /// The pointer stored at `at`.
    fn ptr_at(&self, at: u64) -> Option<Ptr> {
        if let Some(p) = self.relocs.get(&at) {
            return Some(match p {
                Ptr::Addr(a) => Ptr::Addr(*a),
                Ptr::Sym(s) => Ptr::Sym(s.clone()),
            });
        }
        self.mem.ptr(at, self.ptr_size).map(Ptr::Addr)
    }

    /// A value encoded with a `DW_EH_PE_*` encoding, read at `c`.
    fn encoded(&self, c: &mut Cursor, enc: u8, func: u64) -> Option<Ptr> {
        let at = c.at;
        if enc & 0x0f == 0 && enc & 0x70 == 0 {
            // An absolute pointer, maybe set by a relocation.
            let p = self.ptr_at(at)?;
            c.at += self.ptr_size;
            return if enc & 0x80 != 0 {
                match p {
                    Ptr::Addr(a) => self.ptr_at(a),
                    s => Some(s),
                }
            } else {
                Some(p)
            };
        }
        let v: i64 = match enc & 0x0f {
            0x00 => {
                if self.ptr_size == 8 {
                    c.u64()? as i64
                } else {
                    c.u32()? as i64
                }
            }
            0x01 => c.uleb()? as i64,
            0x02 => c.u16()? as i64,
            0x03 => c.u32()? as i64,
            0x04 => c.u64()? as i64,
            0x09 => c.sleb()?,
            0x0a => c.u16()? as i16 as i64,
            0x0b => c.u32()? as i32 as i64,
            0x0c => c.u64()? as i64,
            _ => return None,
        };
        if v == 0 {
            // Null stays null (catch (...) in the type table).
            return Some(Ptr::Addr(0));
        }
        let base = match enc & 0x70 {
            0x00 => 0,
            0x10 => at,
            0x40 => func,
            _ => return None,
        };
        let a = (base as i64).wrapping_add(v) as u64;
        if enc & 0x80 != 0 {
            self.ptr_at(a)
        } else {
            Some(Ptr::Addr(a))
        }
    }

    /// The size of a value with this encoding (for the type table).
    fn enc_size(&self, enc: u8) -> u64 {
        match enc & 0x0f {
            0x02 | 0x0a => 2,
            0x03 | 0x0b => 4,
            0x04 | 0x0c => 8,
            _ => self.ptr_size,
        }
    }

    /// The type a typeinfo pointer is for (`None`: catch everything).
    fn type_name(&self, p: Ptr) -> Option<String> {
        let sym = match p {
            Ptr::Addr(0) => return None,
            Ptr::Sym(s) => s,
            Ptr::Addr(a) => match self.syms.get(&a) {
                Some(s) if s.starts_with("_ZTI") => s.clone(),
                _ => {
                    // The typeinfo object: vtable pointer, then the name.
                    if let Some(Ptr::Addr(n)) = self.ptr_at(a + self.ptr_size)
                        && let Some(m) = self.mem.cstr(n)
                    {
                        return Some(itanium_type_name(m.trim_start_matches('*')));
                    }
                    return Some(format!("typeinfo at {a:#x}"));
                }
            },
        };
        let sym = sym.split('@').next().unwrap_or(&sym);
        let sym = sym
            .strip_prefix('_')
            .filter(|s| s.starts_with("_ZTI"))
            .unwrap_or(sym);
        Some(match sym.strip_prefix("_ZTI") {
            Some(m) => itanium_type_name(m),
            None => crate::symbols::demangle(sym),
        })
    }

    /// The LSDA of the function starting at `func`.
    fn lsda(&self, at: u64, func: u64) -> Option<Vec<Region>> {
        let mut c = Cursor { mem: self.mem, at };
        let lp_enc = c.u8()?;
        let lpstart = if lp_enc != 0xff {
            match self.encoded(&mut c, lp_enc, func)? {
                Ptr::Addr(a) => a,
                Ptr::Sym(_) => return None,
            }
        } else {
            func
        };
        let tt_enc = c.u8()?;
        let ttbase = if tt_enc != 0xff {
            let off = c.uleb()?;
            Some(c.at + off)
        } else {
            None
        };
        let cs_enc = c.u8()?;
        let cs_len = c.uleb()?;
        let cs_end = c.at + cs_len;
        let actions = cs_end;
        let raw = |c: &mut Cursor| -> Option<u64> {
            // Call site offsets: not relative to where they are.
            match self.encoded(c, cs_enc & 0x0f, 0)? {
                Ptr::Addr(a) => Some(a),
                Ptr::Sym(_) => None,
            }
        };
        let mut out = Vec::new();
        let mut guard = 0;
        while c.at < cs_end && guard < 100_000 {
            guard += 1;
            let start = raw(&mut c)?;
            let len = raw(&mut c)?;
            let lp = raw(&mut c)?;
            let action = c.uleb()?;
            if lp == 0 {
                // No landing pad: exceptions go on to the caller.
                continue;
            }
            let target = lpstart.wrapping_add(lp);
            let mut acts = Vec::new();
            if action == 0 {
                acts.push(Action::Cleanup { target });
            } else {
                let mut p = actions + action - 1;
                for _ in 0..256 {
                    let mut a = Cursor {
                        mem: self.mem,
                        at: p,
                    };
                    let filter = a.sleb()?;
                    let next_at = a.at;
                    let disp = a.sleb()?;
                    let act = if filter == 0 {
                        Action::Cleanup { target }
                    } else if filter > 0 {
                        Action::Catch {
                            ty: ttbase.and_then(|tb| self.type_at(tb, tt_enc, filter as u64, func)),
                            target,
                            selector: Some(filter),
                            obj: None,
                            conts: Vec::new(),
                        }
                    } else {
                        let mut types = Vec::new();
                        if let Some(tb) = ttbase {
                            let mut s = Cursor {
                                mem: self.mem,
                                at: tb + (-filter) as u64 - 1,
                            };
                            for _ in 0..64 {
                                let i = s.uleb()?;
                                if i == 0 {
                                    break;
                                }
                                types.push(
                                    self.type_at(tb, tt_enc, i, func)
                                        .unwrap_or_else(|| "...".into()),
                                );
                            }
                        }
                        Action::Spec { types, target }
                    };
                    if !acts.contains(&act) {
                        acts.push(act);
                    }
                    if disp == 0 {
                        break;
                    }
                    p = (next_at as i64 + disp) as u64;
                }
            }
            let region = Region {
                begin: func + start,
                end: func + start + len,
                actions: acts,
            };
            match out.last_mut() {
                Some(Region { end, actions, .. })
                    if *end == region.begin && *actions == region.actions =>
                {
                    *end = region.end;
                }
                _ => out.push(region),
            }
        }
        Some(out)
    }

    /// Entry `i` (1-based) of the type table, which grows down from `tb`.
    fn type_at(&self, tb: u64, enc: u8, i: u64, func: u64) -> Option<String> {
        let size = self.enc_size(enc);
        let mut c = Cursor {
            mem: self.mem,
            at: tb.checked_sub(i * size)?,
        };
        self.type_name(self.encoded(&mut c, enc, func)?)
    }
}

fn itanium(obj: &Obj, mem: &Mem, names: &dyn Fn(u64) -> Option<String>) -> Vec<FuncEh> {
    let it = ItaniumCtx::new(obj, mem);
    let mut out = eh_frame(obj, &it, names);
    let have: HashSet<u64> = out.iter().map(|f| f.start).collect();
    out.extend(
        compact_unwind(obj, &it, names)
            .into_iter()
            .filter(|f| !have.contains(&f.start)),
    );
    out
}

/// The personality routine's name, without Mach-O's extra underscore.
fn personality_name(obj: &Obj, n: String) -> String {
    let n = n
        .split('@')
        .next()
        .unwrap_or(&n)
        .trim_start_matches("DW.ref.")
        .to_string();
    if obj.format_name.starts_with("mach-o") {
        n.strip_prefix('_').map(str::to_string).unwrap_or(n)
    } else {
        n
    }
}

/// A pointer in a Mach-O data segment: rebased in place, or a chained
/// fixup (the target in the low bits; binds to imports have no address).
fn macho_pointer(it: &ItaniumCtx, slot: u64, image_base: u64) -> Option<u64> {
    let raw = it.mem.u64(slot)?;
    if raw >> 63 != 0 {
        return None;
    }
    if raw >> 36 != 0 {
        let t = raw & 0xf_ffff_ffff;
        return Some(if t < image_base { image_base + t } else { t });
    }
    Some(raw)
}

/// macOS `__unwind_info`: functions with a compact unwind encoding keep
/// their personality and LSDA there instead of in `__eh_frame`.
fn compact_unwind(
    obj: &Obj,
    it: &ItaniumCtx,
    names: &dyn Fn(u64) -> Option<String>,
) -> Vec<FuncEh> {
    let mut out = Vec::new();
    let Some(sec) = obj
        .sections
        .iter()
        .find(|s| s.name == "__TEXT.__unwind_info")
    else {
        return out;
    };
    let Some(file) = obj.file.as_ref() else {
        return out;
    };
    // Offsets are from the Mach-O header (the start of __TEXT).
    use object::ObjectSegment;
    let base = file
        .segments()
        .find(|s| s.name().ok().flatten() == Some("__TEXT"))
        .map(|s| s.address())
        .unwrap_or(0);
    let d: &[u8] = &sec.data;
    let w = |o: usize| -> Option<u32> {
        d.get(o..o + 4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
    };
    let h = |o: usize| -> Option<u16> {
        d.get(o..o + 2)
            .map(|b| u16::from_le_bytes(b.try_into().unwrap()))
    };
    let (
        Some(1),
        Some(common_off),
        Some(common_n),
        Some(pers_off),
        Some(pers_n),
        Some(idx_off),
        Some(idx_n),
    ) = (w(0), w(4), w(8), w(12), w(16), w(20), w(24))
    else {
        return out;
    };
    let (common_off, common_n, pers_off, pers_n, idx_off, idx_n) = (
        common_off as usize,
        common_n as usize,
        pers_off as usize,
        pers_n as usize,
        idx_off as usize,
        (idx_n as usize).min(100_000),
    );
    // Every function with its encoding, from the second-level pages.
    let mut funcs: BTreeMap<u64, u32> = BTreeMap::new();
    let mut lsdas: Vec<(u64, u64)> = Vec::new();
    for i in 0..idx_n {
        let e = idx_off + 12 * i;
        let (Some(fo), Some(page), Some(lo)) = (w(e), w(e + 4), w(e + 8)) else {
            break;
        };
        if i + 1 < idx_n {
            let next_lo = w(e + 12 + 8).unwrap_or(lo) as usize;
            let mut l = lo as usize;
            while l + 8 <= next_lo && l + 8 <= d.len() {
                lsdas.push((base + w(l).unwrap() as u64, base + w(l + 4).unwrap() as u64));
                l += 8;
            }
        } else {
            // The last index is the end marker.
            funcs.entry(base + fo as u64).or_insert(0);
        }
        if page == 0 {
            continue;
        }
        let page = page as usize;
        match w(page) {
            Some(2) => {
                let (Some(eo), Some(n)) = (h(page + 4), h(page + 6)) else {
                    continue;
                };
                for k in 0..n as usize {
                    let at = page + eo as usize + 8 * k;
                    if let (Some(f), Some(enc)) = (w(at), w(at + 4)) {
                        funcs.insert(base + f as u64, enc);
                    }
                }
            }
            Some(3) => {
                let (Some(eo), Some(n), Some(enc_off)) = (h(page + 4), h(page + 6), h(page + 8))
                else {
                    continue;
                };
                for k in 0..n as usize {
                    let Some(v) = w(page + eo as usize + 4 * k) else {
                        break;
                    };
                    let ei = (v >> 24) as usize;
                    let enc = if ei < common_n {
                        w(common_off + 4 * ei)
                    } else {
                        w(page + enc_off as usize + 4 * (ei - common_n))
                    }
                    .unwrap_or(0);
                    funcs.insert(base + fo as u64 + (v & 0xff_ffff) as u64, enc);
                }
            }
            _ => {}
        }
    }
    for (start, lsda) in lsdas {
        let enc = funcs.get(&start).copied().unwrap_or(0);
        let end = funcs
            .range(start + 1..)
            .next()
            .map(|(a, _)| *a)
            .unwrap_or(start);
        let pi = ((enc >> 28) & 3) as usize;
        let (mut handler, mut handler_name) = (None, None);
        if pi > 0
            && pi <= pers_n
            && let Some(slot) = w(pers_off + 4 * (pi - 1))
        {
            let slot = base + slot as u64;
            match macho_pointer(it, slot, base) {
                Some(a) => {
                    handler = Some(a);
                    handler_name = names(a).or_else(|| it.syms.get(&a).cloned());
                }
                None => handler_name = Some("(imported)".into()),
            }
        }
        let mut f = FuncEh {
            start,
            end,
            handler,
            handler_name: handler_name.map(|n| personality_name(obj, n)),
            scheme: Scheme::Itanium,
            data: Some(lsda),
            parent: None,
            role: None,
            regions: Vec::new(),
            notes: Vec::new(),
            const_filters: Vec::new(),
        };
        match it.lsda(lsda, start) {
            Some(r) => f.regions = r,
            None => f.notes.push("the LSDA can't be read".into()),
        }
        out.push(f);
    }
    out
}

fn eh_frame(obj: &Obj, it: &ItaniumCtx, names: &dyn Fn(u64) -> Option<String>) -> Vec<FuncEh> {
    use gimli::UnwindSection;
    let Some(file) = obj.file.as_ref() else {
        return Vec::new();
    };
    let Some(sec) = obj
        .sections
        .iter()
        .find(|s| s.name == ".eh_frame" || s.name == "__TEXT.__eh_frame")
    else {
        return Vec::new();
    };
    if sec.data.is_empty() {
        return Vec::new();
    }
    let endian = if file.is_little_endian() {
        gimli::RunTimeEndian::Little
    } else {
        gimli::RunTimeEndian::Big
    };
    let mut eh = gimli::EhFrame::new(&sec.data, endian);
    eh.set_address_size(if obj.bits64 { 8 } else { 4 });
    let find = |n: &str| obj.sections.iter().find(|s| s.name == n).map(|s| s.vma);
    let mut bases = gimli::BaseAddresses::default().set_eh_frame(sec.vma);
    if let Some(t) = find(".text").or_else(|| find("__TEXT.__text")) {
        bases = bases.set_text(t);
    }
    if let Some(g) = find(".got") {
        bases = bases.set_got(g);
    }
    let mut out = Vec::new();
    let mut entries = eh.entries(&bases);
    while let Ok(Some(e)) = entries.next() {
        let gimli::CieOrFde::Fde(partial) = e else {
            continue;
        };
        let Ok(fde) = partial.parse(|s, b, o| s.cie_from_offset(b, o)) else {
            continue;
        };
        let personality = fde.cie().personality();
        let lsda = fde.lsda();
        if personality.is_none() && lsda.is_none() {
            continue;
        }
        let start = fde.initial_address();
        let end = start + fde.len();
        let (handler, handler_name) = match personality {
            Some(gimli::Pointer::Direct(a)) => {
                (Some(a), names(a).or_else(|| it.syms.get(&a).cloned()))
            }
            Some(gimli::Pointer::Indirect(slot)) => match it.ptr_at(slot) {
                Some(Ptr::Sym(s)) => (None, Some(s)),
                Some(Ptr::Addr(a)) if a != 0 => {
                    (Some(a), names(a).or_else(|| it.syms.get(&a).cloned()))
                }
                _ => (
                    None,
                    it.syms
                        .get(&slot)
                        .map(|s| s.trim_start_matches("DW.ref.").to_string()),
                ),
            },
            None => (None, None),
        };
        let handler_name = handler_name.map(|n| personality_name(obj, n));
        let mut f = FuncEh {
            start,
            end,
            handler,
            handler_name,
            scheme: Scheme::Itanium,
            data: None,
            parent: None,
            role: None,
            regions: Vec::new(),
            notes: Vec::new(),
            const_filters: Vec::new(),
        };
        if let Some(gimli::Pointer::Direct(l) | gimli::Pointer::Indirect(l)) = lsda {
            f.data = Some(l);
            match it.lsda(l, start) {
                Some(r) => f.regions = r,
                None => f.notes.push("the LSDA can't be read".into()),
            }
        }
        out.push(f);
    }
    out
}

// ---------------------------------------------------------------------------
// 32-bit Windows: handlers registered on the stack
// ---------------------------------------------------------------------------

/// 32-bit MSVC code has no tables of where its handlers are: each function
/// registers one in its prologue (`push ebp; mov ebp, esp; push -1; push
/// X; ...; mov eax, fs:[0]`), X a stub that names its `FuncInfo` (C++) or,
/// followed by `push __except_handler3`, a scope table (`__try`). Where
/// each try block is comes from the code: the state (C++) or try level
/// (`__try`) it stores at `[ebp-4]`, followed from the function's start
/// and each handler's.
fn pe32(obj: &Obj, mem: &Mem, names: &dyn Fn(u64) -> Option<String>) -> Vec<FuncEh> {
    let mut out = Vec::new();
    if crate::switches::on("KIRE_EH32_OFF") {
        return out;
    }
    let tables = Tables { mem, obj, base: 0 };
    for sec in obj.sections.iter().filter(|s| s.code) {
        let d: &[u8] = &sec.data;
        let u32_at = |i: usize| u32::from_le_bytes([d[i], d[i + 1], d[i + 2], d[i + 3]]) as u64;
        let fs0 = [0x64u8, 0xa1, 0, 0, 0, 0];
        let eh_prolog = !crate::switches::on("KIRE_EH_PROLOG_OFF");
        let mut i = 0;
        while i + 30 < d.len() {
            // (`mov eax, fs:[0]` first, as Visual C++ 5 has it, or after.)
            let (start_at, j, fs_first) =
                if d[i..i + 6] == fs0 && d[i + 6..i + 9] == [0x55, 0x8b, 0xec] {
                    (i, i + 6, true)
                } else {
                    (i, i, false)
                };
            if d[j..j + 3] == [0x55, 0x8b, 0xec]
                && d[j + 3] == 0x6a
                && (d[j + 4] == 0xff || d[j + 4] == 0xfe)
                && d[j + 5] == 0x68
            {
                let start = sec.vma + start_at as u64;
                let x = u32_at(j + 6);
                let k = j + 10;
                // What follows: the registration completed (`mov eax,
                // fs:[0]`, or `push eax` after it was read first).
                let completes = |at: usize| {
                    if fs_first {
                        d[at] == 0x50
                    } else {
                        d[at..at + 6] == fs0
                    }
                };
                let f = if completes(k) {
                    cxx32(&tables, start, x, names)
                } else if d[k] == 0x68 && completes(k + 5) {
                    seh32(&tables, start, x, u32_at(k + 1), d[j + 4] == 0xfe, names)
                } else {
                    None
                };
                if let Some(f) = f {
                    out.push(f);
                }
                i = j + 3;
                continue;
            }
            // (`mov eax, fs:[0]` between: `push ebp; mov ebp, esp; mov eax,
            // fs:[0]; push -1; push X; push eax`.)
            if eh_prolog
                && d[i..i + 3] == [0x55, 0x8b, 0xec]
                && d[i + 3..i + 9] == fs0
                && d[i + 9..i + 12] == [0x6a, 0xff, 0x68]
                && d[i + 16] == 0x50
                && let Some(f) = cxx32(&tables, sec.vma + i as u64, u32_at(i + 12), names)
            {
                out.push(f);
                i += 16;
                continue;
            }
            // The shared prologue of C++ functions built for size: `mov eax,
            // X; call __EH_prolog`, or `push size; mov eax, X; call
            // __EH_prolog3` and kin. Change 1010, `KIRE_EH_PROLOG_OFF`.
            let sized = match d[i] {
                0x6a => 2,
                0x68 => 5,
                _ => 0,
            };
            if d[i + sized] == 0xb8 && d[i + sized + 5] == 0xe8 && eh_prolog {
                let at = i + sized;
                let to = (sec.vma + at as u64 + 10)
                    .wrapping_add(u32_at(at + 6) as i32 as i64 as u64)
                    & 0xffff_ffff;
                let heads: &[u8] = if sized == 0 {
                    &[0x6a, 0xff, 0x50, 0x64, 0xa1, 0, 0, 0, 0, 0x50]
                } else {
                    &[0x50, 0x64, 0xff, 0x35, 0, 0, 0, 0]
                };
                if mem.bytes(to, heads.len()).is_some_and(|c| c == heads)
                    && let Some(f) = cxx32(&tables, sec.vma + i as u64, u32_at(at + 1), names)
                {
                    out.push(f);
                    i = at + 10;
                    continue;
                }
            }
            // MSVC's shared prologue: `push size; push scope_table; call
            // __SEH_prolog4` (which registers `_except_handler4`).
            let size_push = if d[i] == 0x6a {
                Some(2)
            } else if d[i] == 0x68 {
                Some(5)
            } else {
                None
            };
            if let Some(n) = size_push
                && d[i + n] == 0x68
                && d[i + n + 5] == 0xe8
            {
                let call = sec.vma + (i + n + 5) as u64;
                let to = (call + 5).wrapping_add(i32::from_le_bytes([
                    d[i + n + 6],
                    d[i + n + 7],
                    d[i + n + 8],
                    d[i + n + 9],
                ]) as i64 as u64)
                    & 0xffff_ffff;
                let named =
                    names(to).is_some_and(|m| m.trim_start_matches('_').starts_with("SEH_prolog4"));
                let code = mem.bytes(to, 12);
                let looks = code
                    .is_some_and(|c| c[0] == 0x68 && c[5..12] == [0x64, 0xff, 0x35, 0, 0, 0, 0]);
                if (named || looks)
                    && let Some(f) = seh32(
                        &tables,
                        sec.vma + i as u64,
                        u32_at(i + n + 1),
                        code.filter(|_| looks)
                            .map(|c| u32::from_le_bytes([c[1], c[2], c[3], c[4]]) as u64)
                            .unwrap_or(to),
                        true,
                        names,
                    )
                {
                    out.push(f);
                    i += n + 10;
                    continue;
                }
            }
            i += 1;
        }
    }
    out
}

/// What 32-bit code at each address does to the frame's state, followed
/// from `roots` (address, state there).
struct Flow32 {
    /// Instruction -> (its length, the state there).
    insns: BTreeMap<u64, (u64, i32)>,
    /// Code that returns a constant address in the function (`mov eax,
    /// cont; ret`, a catch block's end): (where, the address).
    returns: Vec<(u64, u64)>,
}

fn flow32(
    mem: &Mem,
    start: u64,
    roots: &[(u64, i32)],
    seen: &mut BTreeMap<u64, (u64, i32)>,
    names: &dyn Fn(u64) -> Option<String>,
) -> Flow32 {
    use iced_x86::{Decoder, DecoderOptions, FlowControl, Mnemonic, OpKind, Register};
    let limit = start + 0x10000;
    let mut out = Flow32 {
        insns: BTreeMap::new(),
        returns: Vec::new(),
    };
    let mut work: Vec<(u64, i32, HashMap<Register, i64>)> =
        roots.iter().map(|&(a, s)| (a, s, HashMap::new())).collect();
    while let Some((mut ip, mut state, mut regs)) = work.pop() {
        let mut prev_const: Option<u64> = None;
        loop {
            if ip < start || ip >= limit || seen.contains_key(&ip) || !mem.is_code(ip) {
                break;
            }
            let Some(bytes) = mem.bytes(ip, 16).or_else(|| mem.bytes(ip, 1)) else {
                break;
            };
            let mut dec = Decoder::with_ip(32, bytes, ip, DecoderOptions::NONE);
            let ins = dec.decode();
            if ins.is_invalid() {
                break;
            }
            let len = ins.len() as u64;
            // The state's slot written: `mov dword/byte [ebp-4], n` (`and
            // dword [ebp-4], 0` for 0).
            if ins.mnemonic() == Mnemonic::And
                && ins.op0_kind() == OpKind::Memory
                && ins.memory_base() == Register::EBP
                && ins.memory_index() == Register::None
                && ins.memory_displacement32() as i32 == -4
                && matches!(ins.op1_kind(), OpKind::Immediate8to32 | OpKind::Immediate32)
                && ins.immediate(1) == 0
            {
                state = 0;
            }
            if ins.mnemonic() == Mnemonic::Mov
                && ins.op0_kind() == OpKind::Memory
                && ins.memory_base() == Register::EBP
                && ins.memory_index() == Register::None
                && ins.memory_displacement32() as i32 == -4
            {
                match ins.op1_kind() {
                    OpKind::Immediate8 | OpKind::Immediate32 | OpKind::Immediate8to32 => {
                        state = ins.immediate(1) as i64 as i32;
                        if ins.op1_kind() == OpKind::Immediate8 {
                            state = ins.immediate8() as i8 as i32;
                        }
                    }
                    OpKind::Register => {
                        if let Some(&v) = regs.get(&ins.op1_register().full_register32()) {
                            state = v as i32;
                        }
                    }
                    _ => {}
                }
            }
            seen.insert(ip, (len, state));
            out.insns.insert(ip, (len, state));
            // Registers holding a constant (`xor esi, esi` before `mov
            // [ebp-4], esi`).
            let mut this_const = None;
            match ins.mnemonic() {
                Mnemonic::Xor
                    if ins.op0_kind() == OpKind::Register
                        && ins.op1_kind() == OpKind::Register
                        && ins.op0_register() == ins.op1_register() =>
                {
                    regs.insert(ins.op0_register().full_register32(), 0);
                }
                Mnemonic::Mov
                    if ins.op0_kind() == OpKind::Register
                        && matches!(
                            ins.op1_kind(),
                            OpKind::Immediate32 | OpKind::Immediate8to32
                        ) =>
                {
                    let r = ins.op0_register().full_register32();
                    regs.insert(r, ins.immediate(1) as i64);
                    if r == Register::EAX {
                        this_const = Some(ins.immediate(1) as u32 as u64);
                    }
                }
                _ => {
                    if ins.op0_kind() == OpKind::Register {
                        regs.remove(&ins.op0_register().full_register32());
                    }
                }
            }
            let next = ins.next_ip();
            match ins.flow_control() {
                FlowControl::Return => {
                    if let Some(c) = prev_const
                        && c > start
                        && c < limit
                        && mem.is_code(c)
                    {
                        out.returns.push((ip, c));
                    }
                    break;
                }
                FlowControl::UnconditionalBranch => {
                    if ins.op0_kind() == OpKind::NearBranch32 {
                        let t = ins.near_branch_target();
                        if t >= start && t < limit {
                            work.push((t, state, regs.clone()));
                        }
                    }
                    break;
                }
                FlowControl::ConditionalBranch => {
                    work.push((ins.near_branch_target(), state, regs.clone()));
                }
                FlowControl::Call => {
                    let t = ins.near_branch_target();
                    let n = names(t).unwrap_or_default();
                    if n.contains("CxxThrowException") || n.contains("_noreturn") {
                        break;
                    }
                    for r in [Register::EAX, Register::ECX, Register::EDX] {
                        regs.remove(&r);
                    }
                }
                FlowControl::IndirectBranch | FlowControl::Exception => break,
                FlowControl::Interrupt if ins.mnemonic() == Mnemonic::Int3 => break,
                _ => {}
            }
            prev_const = this_const;
            ip = next;
        }
    }
    out
}

/// Ranges of instructions in one state (adjacent instructions joined).
fn state_ranges(insns: &BTreeMap<u64, (u64, i32)>) -> Vec<(u64, u64, i32)> {
    let mut out: Vec<(u64, u64, i32)> = Vec::new();
    for (&a, &(len, st)) in insns {
        match out.last_mut() {
            Some(l) if l.1 == a && l.2 == st => l.1 = a + len,
            _ => out.push((a, a + len, st)),
        }
    }
    out
}

/// A 32-bit C++ function: its `FuncInfo` (from the handler stub, `mov eax,
/// FuncInfo; jmp __CxxFrameHandler3`), its try blocks from the states its
/// code stores, its catch blocks (code of the function's) with where each
/// goes on (the address it returns).
fn cxx32(
    t: &Tables,
    start: u64,
    stub: u64,
    names: &dyn Fn(u64) -> Option<String>,
) -> Option<FuncEh> {
    let mem = t.mem;
    let mut h = stub;
    while mem.bytes(h, 1)? == [0x90] && h < stub + 8 {
        h += 1;
    }
    // Plain stub: `mov eax, FuncInfo; jmp __CxxFrameHandler3` (`b8 <fi> e9 <rel>`).
    // With `/GS`, MSVC emits one or two `@__security_check_cookie@4` checks
    // (`mov edx, [esp+8]; lea eax, [edx+0xc]; ...`) before `b8 <fi> e9 <rel>`.
    let mut found = None;
    let scan = mem.bytes(h, 56).or_else(|| mem.bytes(h, 10))?;
    let max_off = if scan.starts_with(&[0x8b, 0x54, 0x24, 0x08]) {
        scan.len().saturating_sub(10)
    } else {
        0
    };
    for off in 0..=max_off {
        let b = &scan[off..off + 10];
        if b[0] == 0xb8 && b[5] == 0xe9 {
            let fi = u32::from_le_bytes([b[1], b[2], b[3], b[4]]) as u64;
            if let Some(magic) = mem.u32(fi)
                && FH3_MAGIC.contains(&magic)
            {
                let target = (h + off as u64 + 10)
                    .wrapping_add(i32::from_le_bytes([b[6], b[7], b[8], b[9]]) as i64 as u64)
                    & 0xffff_ffff;
                found = Some((fi, target));
                break;
            }
        }
    }
    let (fi, target) = found?;
    let max_state = t.i32(fi + 4)?.clamp(0, 10_000) as u64;
    let unwind_map = mem.u32(fi + 8)? as u64;
    let n_try = mem.u32(fi + 12)?.min(1000) as u64;
    let try_map = mem.u32(fi + 16)? as u64;
    let mut unwind = Vec::new();
    for s in 0..max_state {
        let to = t.i32(unwind_map + 8 * s)?;
        let action = mem.u32(unwind_map + 8 * s + 4)? as u64;
        unwind.push((to, (action != 0).then_some(action)));
    }
    // Try blocks, and each catch block with the state its code runs in
    // (the one around the try block).
    let mut tries = Vec::new();
    // (Catch block, the state it runs in, its try block's first state.)
    let mut handlers: Vec<(u64, i32, i32)> = Vec::new();
    for k in 0..n_try {
        let at = try_map + 20 * k;
        let (low, high, catch_high) = (t.i32(at)?, t.i32(at + 4)?, t.i32(at + 8)?);
        let n = mem.u32(at + 12)?.min(100) as u64;
        let arr = mem.u32(at + 16)? as u64;
        let outer = unwind.get(low.max(0) as usize).map(|u| u.0).unwrap_or(-1);
        let mut catches = Vec::new();
        for c in 0..n {
            let hb = arr + 16 * c;
            let adj = mem.u32(hb)?;
            let td = mem.u32(hb + 4)? as u64;
            let disp = t.i32(hb + 8)?;
            let handler = mem.u32(hb + 12)? as u64;
            handlers.push((handler, outer, low));
            catches.push(Action::Catch {
                ty: if td == 0 {
                    None
                } else {
                    t.type_descriptor(td, adj)
                },
                target: handler,
                selector: None,
                obj: (disp != 0).then_some(disp as i64),
                conts: Vec::new(),
            });
        }
        tries.push(Try {
            low,
            high,
            catch_high,
            catches,
        });
    }
    // The code: the function's, then each catch block's (and where it goes
    // on: code with the state around its try block).
    let mut seen = BTreeMap::new();
    let mut flow = flow32(mem, start, &[(start, -1)], &mut seen, names);
    // (The outer catch blocks first: a try block in one is its code.)
    handlers.sort_by_key(|h| h.1);
    let mut conts: HashMap<u64, Vec<u64>> = HashMap::new();
    // Each catch block's code (the instructions its flow reached).
    let mut owned: HashMap<u64, Vec<u64>> = HashMap::new();
    let mut done: HashSet<u64> = HashSet::new();
    loop {
        let mut more = false;
        for &(hd, st, low) in &handlers {
            if done.contains(&hd) {
                continue;
            }
            done.insert(hd);
            more = true;
            let f = flow32(mem, start, &[(hd, st)], &mut seen, names);
            owned.insert(hd, f.insns.keys().copied().collect());
            let cs: Vec<u64> = f.returns.iter().map(|r| r.1).collect();
            flow.insns.extend(f.insns);
            for c in cs {
                conts.entry(hd).or_default().push(c);
                let g = flow32(mem, start, &[(c, st)], &mut seen, names);
                flow.insns.extend(g.insns.clone());
                // (Code there that only returns an address: the catch block
                // around this one going on, the one whose code holds this
                // one's try block.)
                if !g.returns.is_empty()
                    && let Some(&(o, ost, _)) = handlers.iter().find(|(o, _, _)| {
                        owned.get(o).is_some_and(|ins| {
                            ins.iter()
                                .any(|a| flow.insns.get(a).is_some_and(|v| v.1 == low))
                        }) && *o != hd
                    })
                {
                    owned.entry(o).or_default().extend(g.insns.keys().copied());
                    for &(_, c2) in &g.returns {
                        conts.entry(o).or_default().push(c2);
                        let k = flow32(mem, start, &[(c2, ost)], &mut seen, names);
                        flow.insns.extend(k.insns);
                    }
                }
            }
        }
        if !more {
            break;
        }
    }
    for v in conts.values_mut() {
        v.sort_unstable();
        v.dedup();
    }
    for tr in &mut tries {
        for c in &mut tr.catches {
            if let Action::Catch {
                target, conts: cs, ..
            } = c
            {
                *cs = conts.get(target).cloned().unwrap_or_default();
            }
        }
    }
    let end = flow.insns.iter().map(|(a, (l, _))| a + l).max()?;
    let ranges = state_ranges(&flow.insns);
    let regions = state_regions(&ranges, &unwind, &tries);
    Some(FuncEh {
        start,
        end,
        handler: Some(stub),
        handler_name: names(target).or_else(|| Some("__CxxFrameHandler3".into())),
        scheme: Scheme::Cxx3,
        data: Some(fi),
        parent: None,
        role: None,
        regions,
        notes: vec!["handler registered by the prologue (32-bit); try blocks from the states the code stores".into()],
        const_filters: Vec::new(),
    })
}

/// A 32-bit `__try` function: the scope table it registers (with
/// `_except_handler3`, or `_except_handler4`'s with its cookie offsets
/// first), its entries as many as the try levels its code stores.
fn seh32(
    t: &Tables,
    start: u64,
    table: u64,
    handler: u64,
    eh4: bool,
    names: &dyn Fn(u64) -> Option<String>,
) -> Option<FuncEh> {
    let mem = t.mem;
    let first = if eh4 { table + 16 } else { table };
    let entry = |l: i32| -> Option<(i32, u64, u64)> {
        let at = first + 12 * l as u64;
        Some((t.i32(at)?, mem.u32(at + 4)? as u64, mem.u32(at + 8)? as u64))
    };
    let mut seen = BTreeMap::new();
    let mut flow = flow32(mem, start, &[(start, -1)], &mut seen, names);
    let mut done: HashSet<i32> = HashSet::new();
    let mut levels: Vec<(i32, u64, u64)> = Vec::new();
    loop {
        let max = flow.insns.values().map(|v| v.1).max().unwrap_or(-1);
        if !(0..=255).contains(&max) {
            break;
        }
        let mut more = false;
        for l in 0..=max {
            if !done.insert(l) {
                continue;
            }
            more = true;
            let e = entry(l)?;
            if e.0 >= l || !mem.is_code(e.2) || (e.1 != 0 && !mem.is_code(e.1)) {
                return None;
            }
            while levels.len() <= l as usize {
                levels.push((-1, 0, 0));
            }
            levels[l as usize] = e;
            // An `__except` block runs at the level around its block; a
            // `__finally` block is code the function calls.
            let f = flow32(mem, start, &[(e.2, e.0)], &mut seen, names);
            flow.insns.extend(f.insns);
            if e.1 != 0 {
                let f = flow32(mem, start, &[(e.1, -1)], &mut seen, names);
                flow.insns.extend(f.insns);
            }
        }
        if !more {
            break;
        }
    }
    if levels.is_empty() {
        return None;
    }
    let filter_of = |a: u64| -> Filter {
        match mem.bytes(a, 6) {
            Some([0xb8, b0, b1, b2, b3, 0xc3]) => {
                Filter::Const(i32::from_le_bytes([*b0, *b1, *b2, *b3]) as i64)
            }
            _ => Filter::Code(a),
        }
    };
    let mut regions: Vec<Region> = Vec::new();
    for (b, e, st) in state_ranges(&flow.insns) {
        let mut actions = Vec::new();
        let mut l = st;
        let mut guard = 0;
        while l >= 0 && (l as usize) < levels.len() && guard < 256 {
            let (outer, filter, h) = levels[l as usize];
            actions.push(if filter == 0 {
                Action::Finally { target: h }
            } else {
                Action::Except {
                    filter: filter_of(filter),
                    target: h,
                }
            });
            l = outer;
            guard += 1;
        }
        if actions.is_empty() {
            continue;
        }
        match regions.last_mut() {
            Some(last) if last.end == b && last.actions == actions => last.end = e,
            _ => regions.push(Region {
                begin: b,
                end: e,
                actions,
            }),
        }
    }
    let end = flow.insns.iter().map(|(a, (l, _))| a + l).max()?;
    Some(FuncEh {
        start,
        end,
        handler: Some(handler),
        handler_name: names(handler).or_else(|| {
            Some(
                if eh4 {
                    "_except_handler4"
                } else {
                    "_except_handler3"
                }
                .into(),
            )
        }),
        scheme: Scheme::Seh,
        data: Some(table),
        parent: None,
        role: None,
        regions,
        notes: vec!["handler registered by the prologue (32-bit); try levels from the code".into()],
        const_filters: levels
            .iter()
            .map(|l| l.1)
            .filter(|&a| a != 0 && matches!(filter_of(a), Filter::Const(_)))
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arm64_prologues() {
        // MSVC tinyxml2's `main`: `mov x29, sp`, the cookie's helper, then
        // a large frame, `mov x26, sp`.
        let main = [
            0xa9b9_7bfdu32, // stp x29, x30, [sp, #-0x70]!
            0xa901_53f3,    // stp x19, x20, [sp, #0x10]
            0x9100_03fd,    // mov x29, sp
            0x9400_000a,    // bl push_cookie (0x1034)
            0xd283_322f,    // mov x15, #0x1991
            0x9400_000b,    // bl __chkstk (0x1040)
            0xcb2f_73ff,    // sub sp, sp, x15, lsl #4
            0x9100_03fa,    // mov x26, sp
            0xd65f_03c0,
            0,
            0,
            0,
            0,
            0xd100_43ff,    // 0x1034: sub sp, sp, #0x10
            0xd65f_03c0,
            0,
            0xeb2f_73f0,    // 0x1040: subs x16, sp, x15, lsl #4
            0xd65f_03c0,
        ];
        let word = |a: u64| main.get(((a - 0x1000) / 4) as usize).copied();
        let f = arm64_prologue(&word, 0x1000).unwrap();
        assert_eq!(f, Arm64Frame { regs: vec![(29, -0x70), (26, -0x70 - 0x10 - 0x19910)], pushed: 16 });
    }

    #[test]
    fn msvc_names() {
        assert_eq!(msvc_type_name(".?AUNotFound@eh@@"), "eh::NotFound");
        assert_eq!(msvc_type_name(".H"), "int");
        assert_eq!(msvc_type_name(".PEAD"), "char *");
        assert_eq!(msvc_type_name(".PEBD"), "char const *");
    }

    #[test]
    fn eh_index_matches_linear_lookup() {
        let f1 = FuncEh {
            start: 0x1000,
            end: 0x1200,
            scheme: Scheme::Itanium,
            handler: None,
            handler_name: None,
            data: None,
            parent: None,
            role: None,
            regions: vec![Region {
                begin: 0x1010,
                end: 0x1080,
                actions: vec![Action::Cleanup { target: 0x1100 }],
            }],
            notes: vec![],
            const_filters: vec![],
        };
        let f2 = FuncEh {
            start: 0x2000,
            end: 0x2100,
            scheme: Scheme::Funclet,
            handler: None,
            handler_name: None,
            data: None,
            parent: Some(0x1000),
            role: None,
            regions: vec![],
            notes: vec![],
            const_filters: vec![],
        };
        let raw = vec![f2.clone(), f1.clone()];
        let idx = EhIndex::new(raw.clone());
        assert_eq!(idx.find_start(0x1000).map(|f| f.end), Some(0x1200));
        assert_eq!(idx.children(0x1000).len(), 1);
        assert_eq!(idx.children(0x1000)[0].start, 0x2000);
        assert_eq!(idx.for_function(0x1050, 0x1090).len(), 1);
        let no_names = |_: u64| None;
        assert_eq!(
            idx.entries(0x1000, 0x1200, &no_names),
            entries(&raw, 0x1000, 0x1200, &no_names)
        );
    }
}
