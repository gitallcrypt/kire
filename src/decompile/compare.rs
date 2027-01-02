//! How close the decompiled code is to the original source, for functions
//! whose source is known (debug information, and the file found).
//!
//! Both are tied to the machine code: the line table gives each
//! instruction's source line, the decompiler each instruction's line of
//! pseudo-C. That gives measures that don't need to understand C:
//!
//! - **calls:** of the calls whose callee the source line names, how many
//!   the decompiled line names too;
//! - **order:** for consecutive instructions on different lines in both,
//!   whether the decompiled lines go the same way as the source lines (the
//!   code reads in the same order);
//! - **control flow:** how many loops and conditionals each has, and how
//!   many `goto`s the decompiled code needed;
//! - **size:** lines of decompiled code per line of source, and
//!   instructions left as `__asm`;
//! - **typed:** the lines that say what they do in terms of the program's
//!   types, rather than as raw memory: no reinterpreting access
//!   (`*(int64_t*)&x`), no bytes of a variable by offset (`*(int32_t*)
//!   ((char*)&b + 36)`), no `__bits_` views, no float written as its bit
//!   pattern (`0x403e000000000000` for 30.0).

use crate::hmap::HashMap;
use std::collections::BTreeSet;

#[derive(Clone, Debug, Default)]
pub struct Scores {
    /// Instructions with both a source line and a decompiled line.
    pub instructions: usize,
    pub calls: usize,
    pub calls_found: usize,
    pub order_pairs: usize,
    pub order_agree: usize,
    pub source_lines: usize,
    pub decompiled_lines: usize,
    pub source_loops: usize,
    pub decompiled_loops: usize,
    pub source_branches: usize,
    pub decompiled_branches: usize,
    /// Of `source_loops` and `source_branches`, those on the lines of
    /// code inlined from other functions of the same file (the lines its
    /// instructions are on: a `for`, a `while`, an `if`).
    pub inlined_loops: usize,
    pub inlined_branches: usize,
    /// Calls named as in the source but with more or fewer arguments than
    /// the callee's prototype (not counted as found).
    pub wrong_args: usize,
    /// Those calls: "callee: k of n" (k written, n the prototype's).
    pub wrong_calls: Vec<String>,
    pub gotos: usize,
    /// The `goto`s in the function's own source (inlined code aside):
    /// those a decompiler should keep (SAILR's measure counts only the
    /// ones beyond them).
    pub source_gotos: usize,
    /// The `goto`s that jump into a block that doesn't hold them (an `if`
    /// arm, a loop's body: their label inside braces the `goto` is
    /// outside of), worse to read than those that only leave blocks.
    /// Change 942.
    pub gotos_into: usize,
    pub asm: usize,
    /// Lines that read flags the decompiler couldn't turn into a
    /// comparison (`__flags_`, `__cc_`).
    pub flags: usize,
    /// Casts written (`(int32_t)x`, `(char*)p`).
    pub casts: usize,
    /// Variables declared.
    pub vars: usize,
    /// Lines that work on raw memory or bits (see `raw_line`).
    pub raw: usize,
    /// 0..1 each; `None` when there is nothing to measure.
    pub call_score: Option<f64>,
    pub order_score: Option<f64>,
    pub flow_score: f64,
    /// The lines that aren't raw, of the decompiled lines.
    pub typed_score: Option<f64>,
    /// The signature against the prototype in the debug information:
    /// parameters (decompiled, declared) and whether a value is returned.
    pub params: Option<(usize, usize)>,
    pub ret_ok: Option<bool>,
    /// Parameters whose pointer-ness agrees with the prototype, of those
    /// it declares.
    pub pointers: Option<(usize, usize)>,
    pub signature_score: Option<f64>,
    /// Pointers to structs the prototype has (after the hidden result
    /// pointer): (declared as pointers to a struct, of those).
    pub struct_params: Option<(usize, usize)>,
    /// Parameters' types against the prototype's, of those both have:
    /// (the same type, written alike; the same kind and size, a pointer
    /// to the same kind of thing; the same kind only: a number of another
    /// width, a pointer to another kind; of all). Not in the overall
    /// score.
    pub param_types: Option<(usize, usize, usize, usize)>,
    /// The control-flow graph's edit distance to the source's (an upper
    /// bound: see `cfg`), with the sizes of both (nodes and edges):
    /// (distance, source's, decompiled's). Not in the overall score.
    pub cfg_distance: Option<(usize, usize, usize)>,
    /// Parameters named as the prototype names them (of those it names).
    pub param_names: Option<(usize, usize)>,
    /// Parameters given a name of their own at all, not the made-up `aN`
    /// (of all the prototype's): names that tell something without being
    /// the source's (`path` for `filename`). Change 931.
    pub param_names_any: Option<(usize, usize)>,
    /// The return type: 3 the same, 2 the same kind and size, 1 the same
    /// kind only, 0 not (see `type_distance`).
    pub ret_type: Option<u8>,
    /// `void` where the prototype returns a value: often a value no caller
    /// in the program reads, which can't be seen without the source;
    /// counted apart (as a 0 in `ret_type` too).
    pub ret_dropped: Option<bool>,
    /// The function's local variables on the stack, as the debug
    /// information describes them (by their slot: the offset from the
    /// stack pointer on entry), against the decompiled code's variables:
    /// (described, a variable at the same slot, of the same type, of the
    /// same kind and size, named as the source names it). Locals kept in
    /// registers have no slot and aren't counted. Not in the overall score.
    pub locals: Option<(usize, usize, usize, usize, usize)>,
    /// The locals at a variable's slot given a name of their own, not the
    /// made-up `var_18` (of those at a slot). Change 931.
    pub locals_named_any: Option<(usize, usize)>,
    /// Accesses through pointers: (by member name, `p->f` or `s.f`; by
    /// offset, `*(int32_t*)(p + 16)`). Not in the overall score.
    pub fields: (usize, usize),
    /// How much of the source the decompiled code shows as the source
    /// has it (found, of the distinct ones in the function's source): its
    /// constants (other than 0 and 1, compared by value), its string
    /// literals, the members it names (`->next`, `.count`).
    pub constants: (usize, usize),
    pub strings: (usize, usize),
    pub members: (usize, usize),
    /// The share of constants and strings found, over the kinds there are
    /// (members aside: without the debug information's types their names
    /// are made up). Not in the overall score.
    pub likeness: Option<f64>,
    /// The natural loops of the machine code's control flow, and the
    /// control flow measured against those rather than the source's
    /// counts (an optimizer adds and removes loops and branches; what the
    /// decompiler can do is one loop per loop there, and no `goto`s).
    pub binary_loops: Option<usize>,
    pub binary_flow: Option<f64>,
    /// The mean of the scores there are.
    pub score: f64,
    /// The function's own lines of source (first, last): code inlined
    /// from elsewhere in the same file (one big file such as SQLite's
    /// amalgamation) is outside them and not counted.
    pub body: Option<(u32, u32)>,
}

impl Scores {
    pub fn to_json(&self) -> serde_json::Value {
        let mut v = serde_json::json!({
            "instructions": self.instructions,
            "calls": self.calls, "calls_found": self.calls_found,
            "order_pairs": self.order_pairs, "order_agree": self.order_agree,
            "source_lines": self.source_lines, "decompiled_lines": self.decompiled_lines,
            "source_loops": self.source_loops, "decompiled_loops": self.decompiled_loops,
            "source_branches": self.source_branches, "decompiled_branches": self.decompiled_branches,
            "inlined_loops": self.inlined_loops, "inlined_branches": self.inlined_branches,
            "wrong_args": self.wrong_args,
            "gotos": self.gotos, "source_gotos": self.source_gotos, "gotos_into": self.gotos_into, "asm": self.asm,
            "flags": self.flags, "casts": self.casts, "vars": self.vars, "raw": self.raw, "typed_score": self.typed_score,
            "call_score": self.call_score, "order_score": self.order_score,
            "flow_score": self.flow_score, "score": self.score,
            "params": self.params, "ret_ok": self.ret_ok, "pointers": self.pointers,
            "signature_score": self.signature_score,
            "struct_params": self.struct_params,
            "fields_named": self.fields.0, "fields_raw": self.fields.1,
            "constants": self.constants, "strings": self.strings, "members": self.members,
            "likeness": self.likeness,
            "binary_loops": self.binary_loops, "binary_flow": self.binary_flow,
            "body": self.body,
        });
        // (Apart: one `json!` that big passes the macro recursion limit.)
        v["param_types"] = serde_json::json!(self.param_types);
        v["param_names"] = serde_json::json!(self.param_names);
        v["param_names_any"] = serde_json::json!(self.param_names_any);
        v["ret_type"] = serde_json::json!(self.ret_type);
        v["ret_dropped"] = serde_json::json!(self.ret_dropped);
        v["locals"] = serde_json::json!(self.locals);
        v["locals_named_any"] = serde_json::json!(self.locals_named_any);
        v["cfg_distance"] = serde_json::json!(self.cfg_distance);
        if !self.wrong_calls.is_empty() {
            v["wrong_calls"] = serde_json::json!(self.wrong_calls);
        }
        v
    }

    /// The control flow against the machine code's natural loops (`n`):
    /// loops as many as there, less the share of `goto`s.
    pub fn with_binary_loops(mut self, n: usize) -> Scores {
        let (dl, db, dg) = (self.decompiled_loops, self.decompiled_branches, self.gotos);
        let loops = if n.max(dl) == 0 {
            1.0
        } else {
            1.0 - n.abs_diff(dl) as f64 / n.max(dl) as f64
        };
        let goto_penalty = if dg == 0 {
            0.0
        } else {
            dg as f64 / (dg + dl + db).max(1) as f64
        };
        self.binary_loops = Some(n);
        self.binary_flow = Some((loops - goto_penalty).max(0.0));
        self
    }

    /// The stack locals against the debug information's (`locals`):
    /// `slots` the decompiled variables with a stack slot, (offset from
    /// the stack pointer on entry, type, name).
    /// `low_sp`: the stack pointer after the prologue, from the one on
    /// entry (for locals the debug information places from there: clang
    /// without a frame pointer, MSVC); those are left out without it.
    pub fn with_locals(
        mut self,
        slots: &[(i64, String, String)],
        p: &super::proto::Proto,
        low_sp: Option<i64>,
    ) -> Scores {
        let want: Vec<(i64, &super::proto::ProtoLocal)> = p
            .locals
            .iter()
            .filter_map(|l| match (l.after_prologue, low_sp) {
                (false, _) => Some((l.offset, l)),
                (true, Some(sp)) => Some((sp + l.offset, l)),
                (true, None) => None,
            })
            .filter(|(o, _)| *o < 0)
            .collect();
        if want.is_empty() {
            return self;
        }
        let (mut at, mut same, mut close, mut named) = (0, 0, 0, 0);
        let mut own = 0;
        for (o, l) in &want {
            let Some((_, ty, name)) = slots.iter().find(|s| s.0 == *o) else {
                continue;
            };
            at += 1;
            let d = if ty.contains('[') && l.ty.kind == super::proto::TKind::Aggregate {
                // (An array: the same kind; its element type and length
                // alike, the same type.)
                if type_distance(ty, &l.ty) == 3 { 3 } else { 2 }
            } else {
                type_distance(ty, &l.ty)
            };
            match d {
                3 => same += 1,
                2 => close += 1,
                _ => {}
            }
            if *name == l.name {
                named += 1;
            }
            if !made_up_name(name) {
                own += 1;
            }
            if crate::switches::on("KIRE_PARAM_DUMP") {
                // (Each stack local: the source's type and name, ours;
                // change 931.)
                eprintln!("KIRE_LOCAL\t{}\t{}\t{}\t{}\t{o}", l.ty.text, l.name, ty, name);
            }
        }
        self.locals = Some((want.len(), at, same, same + close, named));
        self.locals_named_any = Some((own, at));
        self
    }

    /// Score the decompiled signature (`int f(int a1, int64_t a2)`, the
    /// first line of code in `decompiled`) against the prototype.
    /// For decompiled code whose lines' addresses aren't known (another
    /// decompiler's): no statement order; the score of the rest.
    pub fn without_order(mut self) -> Scores {
        self.order_pairs = 0;
        self.order_agree = 0;
        self.order_score = None;
        let parts: Vec<f64> = [self.call_score, Some(self.flow_score), self.typed_score]
            .into_iter()
            .flatten()
            .collect();
        self.score = parts.iter().sum::<f64>() / parts.len().max(1) as f64;
        self
    }

    pub fn with_signature(
        mut self,
        decompiled: &str,
        p: &super::proto::Proto,
        conv: super::Conv,
    ) -> Scores {
        let Some(sig) = decompiled
            .lines()
            .find(|l| !l.trim_start().starts_with("//") && l.contains('('))
        else {
            return self;
        };
        let open = sig.find('(').unwrap_or(0);
        // (One closing parenthesis: a function pointer's `()` before it
        // stays, `int64_t (*a1)()`.)
        let inner = sig[open + 1..].trim_end();
        let inner = inner.strip_suffix(')').unwrap_or(inner);
        let mut depth = 0i32;
        let mut n = usize::from(!inner.trim().is_empty() && inner.trim() != "void");
        for c in inner.chars() {
            match c {
                '(' | '<' => depth += 1,
                ')' | '>' => depth -= 1,
                ',' if depth == 0 => n += 1,
                _ => {}
            }
        }
        if inner.contains("...") {
            n = n.saturating_sub(1);
        }
        let hidden = usize::from(p.returns_in_memory(conv) && conv != super::Conv::Cdecl32);
        // Parameters at the end the code never reads can't be seen in it.
        let declared = p
            .params
            .iter()
            .rposition(|q| !q.unused)
            .map_or(0, |i| i + 1);
        let want = declared + hidden;
        let returns_void = sig.trim_start().starts_with("void ");
        let ret_ok = returns_void == (p.ret.is_void() && hidden == 0) || hidden == 1;
        self.params = Some((n, want));
        self.ret_ok = Some(ret_ok);
        let params_score = if n == want {
            1.0
        } else {
            1.0 - (n.abs_diff(want) as f64 / n.max(want) as f64)
        };
        // Pointers where the prototype has pointers (and not elsewhere).
        let decl: Vec<String> = {
            let mut v = Vec::new();
            let mut depth = 0i32;
            let mut cur = String::new();
            for c in inner.chars() {
                match c {
                    '(' | '<' => depth += 1,
                    ')' | '>' => depth -= 1,
                    _ => {}
                }
                if c == ',' && depth == 0 {
                    v.push(std::mem::take(&mut cur));
                } else {
                    cur.push(c);
                }
            }
            v.push(cur);
            v
        };
        let want_ptrs: Vec<bool> = (0..hidden)
            .map(|_| true)
            .chain(
                p.params
                    .iter()
                    .take(declared)
                    .map(|q| q.ty.kind == super::proto::TKind::Pointer),
            )
            .collect();
        let agree = want_ptrs
            .iter()
            .zip(&decl)
            .filter(|(w, d)| **w == (d.contains('*') || d.contains('[')))
            .count();
        let types_score = if want_ptrs.is_empty() {
            1.0
        } else {
            agree as f64 / want_ptrs.len() as f64
        };
        self.pointers = Some((agree, want_ptrs.len()));
        // Pointers to structs: declared as pointers to some struct (or a
        // class, or a typedef of one: a name that isn't a C type).
        let struct_ptr = |t: &super::proto::CType| {
            t.kind == super::proto::TKind::Pointer
                && t.pointee
                    .as_ref()
                    .is_some_and(|x| x.kind == super::proto::TKind::Aggregate)
        };
        let wanted: Vec<usize> = p
            .params
            .iter()
            .take(declared)
            .enumerate()
            .filter(|(_, q)| struct_ptr(&q.ty))
            .map(|(i, _)| i + hidden)
            .collect();
        let named_struct = |d: &str| {
            let d = d.trim();
            d.contains('*')
                && (d.starts_with("struct ")
                    || d.starts_with("class ")
                    || d.starts_with("union ")
                    || {
                        let w = d
                            .split(|c: char| !(c.is_alphanumeric() || c == '_'))
                            .next()
                            .unwrap_or("");
                        !w.is_empty() && !is_c_type_word(w)
                    })
        };
        let hits = wanted
            .iter()
            .filter(|&&i| decl.get(i).is_some_and(|d| named_struct(d)))
            .count();
        self.struct_params = Some((hits, wanted.len()));
        // Each parameter's type and name against the prototype's.
        let (mut same, mut close, mut kind, mut both) = (0, 0, 0, 0);
        let (mut named, mut names) = (0, 0);
        let mut own = 0;
        for (i, q) in p.params.iter().take(declared).enumerate() {
            let Some(d) = decl.get(i + hidden) else { break };
            let (ty, name) = split_decl(d);
            both += 1;
            let distance = type_distance(&ty, &q.ty);
            if crate::switches::on("KIRE_PARAM_DUMP") {
                // (Each parameter scored: the source's type, ours, how
                // close; for sorting what is left.)
                let fname = sig[..open]
                    .rsplit(|c: char| !(c.is_alphanumeric() || c == '_' || c == '.'))
                    .next()
                    .unwrap_or("");
                // (And the names: the source's, ours; change 931.)
                eprintln!(
                    "KIRE_PARAM\t{}\t{}\t{distance}\t{fname}\t{i}\t{}\t{}",
                    q.ty.text,
                    ty.trim(),
                    q.name.as_deref().unwrap_or(""),
                    name
                );
            }
            match distance {
                3 => same += 1,
                2 => close += 1,
                1 => kind += 1,
                _ => {}
            }
            if let Some(want) = q.name.as_deref().filter(|n| !n.is_empty()) {
                names += 1;
                if name == want {
                    named += 1;
                }
            }
            if !made_up_name(&name) {
                own += 1;
            }
        }
        self.param_names_any = Some((own, both));
        self.param_types = Some((same, close, kind, both));
        self.param_names = Some((named, names));
        if hidden == 0 {
            // (Without calling conventions and attributes: IDA's
            // `__int64 __fastcall f(`, `void __noreturn f(`.)
            let head: String = sig[..open]
                .split_whitespace()
                .filter(|w| !is_call_attr(w))
                .collect::<Vec<_>>()
                .join(" ");
            let ret_text = head
                .trim()
                .rsplit_once(|c: char| c.is_whitespace() || c == '*')
                .map(|(t, _)| {
                    // `char* f(` splits at the `*`: keep it in the type.
                    let stars = head.trim().matches('*').count();
                    format!("{}{}", t.trim().trim_end_matches('*'), "*".repeat(stars))
                })
                .unwrap_or_default();
            self.ret_type = Some(type_distance(&ret_text, &p.ret));
            if crate::switches::on("KIRE_PARAM_DUMP") {
                // (The result scored too: index `ret`.)
                let fname = sig[..open]
                    .rsplit(|c: char| !(c.is_alphanumeric() || c == '_' || c == '.'))
                    .next()
                    .unwrap_or("");
                eprintln!(
                    "KIRE_PARAM\t{}\t{}\t{}\t{fname}\tret",
                    p.ret.text,
                    ret_text.trim(),
                    type_distance(&ret_text, &p.ret)
                );
            }
            self.ret_dropped = Some(returns_void && !p.ret.is_void());
        }
        let sig_score = (params_score + if ret_ok { 1.0 } else { 0.0 } + types_score) / 3.0;
        self.signature_score = Some(sig_score);
        let parts: Vec<f64> = [
            self.call_score,
            self.order_score,
            Some(self.flow_score),
            self.typed_score,
            self.signature_score,
        ]
        .into_iter()
        .flatten()
        .collect();
        self.score = parts.iter().sum::<f64>() / parts.len() as f64;
        self
    }
}

/// A name the decompiler makes up when it knows nothing better: a
/// parameter's `a2`, a stack slot's `var_18` (`var_18_2`), a register's
/// own name (`rax`, `x19`, `ecx_3`), `v5`; none at all. Change 931.
pub fn made_up_name(n: &str) -> bool {
    let n = n.trim();
    if n.is_empty() {
        return true;
    }
    let made_up = |x: &str| {
        let digits_after = |p: &str| x.strip_prefix(p).is_some_and(|r| !r.is_empty() && r.bytes().all(|c| c.is_ascii_digit()));
        digits_after("a")
            || digits_after("v")
            || digits_after("arg")
            || digits_after("param")
            // (A struct a call gives, `ret1`.)
            || digits_after("ret")
            || x.strip_prefix("var_").is_some_and(|r| !r.is_empty() && r.bytes().all(|c| c.is_ascii_hexdigit()))
            || register_names().contains(x)
            // (One renamed beside a type of its name, Redis's `rax`:
            // `rax_r`, `rax_r2`.)
            || x.rsplit_once("_r").is_some_and(|(r, k)| {
                k.bytes().all(|c| c.is_ascii_digit()) && register_names().contains(r)
            })
    };
    // (Or with the `_2` the splitting of a variable adds: `ecx_3`,
    // `var_18_2`.)
    made_up(n)
        || n.rsplit_once('_').is_some_and(|(b, k)| !b.is_empty() && k.bytes().all(|c| c.is_ascii_digit()) && made_up(b))
}

/// Every register's name the decompiler gives a variable, on each
/// architecture at each width (`rax`, `r8d`, `xmm3`, `x19`, `w0`, `d8`,
/// `r4`, `lr`, `t0`, `ra`).
fn register_names() -> &'static std::collections::HashSet<String> {
    static NAMES: std::sync::OnceLock<std::collections::HashSet<String>> = std::sync::OnceLock::new();
    NAMES.get_or_init(|| {
        let mut out = std::collections::HashSet::new();
        for r in 0..=255u8 {
            for w in [1u8, 2, 4, 8, 16, 32] {
                for bits in [32u32, 64] {
                    out.insert(super::x86::reg_name(r, bits, w));
                }
                out.insert(super::arm64::reg_name(r, w));
                out.insert(super::arm32::reg_name(r, w));
                out.insert(super::mips::reg_name(r, w));
                out.insert(super::riscv::reg_name(r, w));
            }
        }
        out.retain(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_'));
        // (Not `fp`, ARM's and MIPS's frame pointer: the name the
        // decompiler gives a `FILE*`. Change 932.)
        out.remove("fp");
        out
    })
}

/// A declaration (`const char* name`, `int32_t a2`, `void (*cb)(int)`)
/// split into its type and its name (none: an unnamed parameter).
pub fn split_decl(d: &str) -> (String, String) {
    let d = d.trim();
    // A function pointer: the name inside `(*name)`.
    if let Some(i) = d.find("(*") {
        let rest = &d[i + 2..];
        let end = rest.find(')').unwrap_or(rest.len());
        let name = rest[..end].trim().to_string();
        return (
            format!(
                "{}(*){}",
                &d[..i],
                rest[end.min(rest.len())..].trim_start_matches(')')
            ),
            name,
        );
    }
    // An array parameter (`char buf[16]`): its name before the brackets.
    let (d, array) = match d.find('[') {
        Some(i) if d.ends_with(']') => (d[..i].trim_end(), true),
        _ => (d, false),
    };
    let end = d.len();
    let start = d
        .rfind(|c: char| !(c.is_alphanumeric() || c == '_'))
        .map_or(0, |i| i + 1);
    let name = &d[start..end];
    let ty = d[..start].trim();
    if ty.is_empty() || is_c_type_word(name) {
        // Only a type (`int`, `char*`).
        return (d.to_string(), String::new());
    }
    // (A parameter declared as an array is a pointer.)
    let ty = if array {
        format!("{ty}*")
    } else {
        ty.to_string()
    };
    (ty, name.to_string())
}

/// The variables kire's decompiled code declares with a stack slot
/// (`char buf[64]; // [sp-0x88]`): (offset from the stack pointer on
/// entry, type, name). An array keeps its length in the type
/// (`char[64]`).
pub fn stack_decls(text: &str) -> Vec<(i64, String, String)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let Some(i) = line.find("// [sp") else {
            continue;
        };
        let c = &line[i + 6..];
        let Some(end) = c.find(']') else { continue };
        let o = &c[..end];
        let (neg, hex) = match o.strip_prefix('-').or_else(|| o.strip_prefix('+')) {
            Some(h) => (o.starts_with('-'), h),
            None => continue,
        };
        let Ok(v) = i64::from_str_radix(hex.trim_start_matches("0x"), 16) else {
            continue;
        };
        let decl = line[..i].trim().trim_end_matches(';').trim();
        let (decl, dims) = match decl.find('[') {
            Some(k) if decl.ends_with(']') && !decl.contains('{') => (&decl[..k], &decl[k..]),
            _ => (decl, ""),
        };
        let (ty, name) = split_decl(decl);
        if name.is_empty() {
            continue;
        }
        out.push((if neg { -v } else { v }, format!("{ty}{dims}"), name));
    }
    out
}

/// A calling convention or attribute some decompilers write in a
/// signature (IDA's `__fastcall`, `__noreturn`, `__usercall`...).
fn is_call_attr(w: &str) -> bool {
    matches!(
        w,
        "__fastcall"
            | "__cdecl"
            | "__stdcall"
            | "__thiscall"
            | "__vectorcall"
            | "__usercall"
            | "__userpurge"
            | "__noreturn"
            | "__pascal"
            | "__golang"
            | "__swiftcall"
            | "__high"
            | "__hidden"
            | "__noinline"
            | "static"
            | "inline"
            | "extern"
    ) || w.starts_with("__spoils<")
}

/// What a C type written as text is: kind, size (0 not known), and for a
/// pointer the kind of what it points at.
fn text_kind(t: &str) -> (super::proto::TKind, u32, Option<super::proto::TKind>) {
    use super::proto::TKind;
    let t = t.replace("const ", "").replace("volatile ", "");
    let t = t.trim();
    let base = |w: &str| -> (TKind, u32) {
        let w = w.trim();
        match w {
            "int8_t" | "char" | "signed char" | "i8" => (TKind::Int, 1),
            "uint8_t" | "unsigned char" | "u8" | "_Bool" | "bool" | "BYTE" => (TKind::Uint, 1),
            "int16_t" | "short" | "short int" | "i16" => (TKind::Int, 2),
            "uint16_t" | "unsigned short" | "u16" | "WORD" => (TKind::Uint, 2),
            "int32_t" | "int" | "signed" | "signed int" | "i32" | "long32" => (TKind::Int, 4),
            "uint32_t" | "unsigned" | "unsigned int" | "u32" | "DWORD" => (TKind::Uint, 4),
            "int64_t" | "long long" | "ssize_t" | "intptr_t" | "ptrdiff_t" | "i64" | "off_t" => {
                (TKind::Int, 8)
            }
            "uint64_t" | "unsigned long long" | "size_t" | "uintptr_t" | "u64" => (TKind::Uint, 8),
            // (8 bytes on Linux, 4 on Windows.)
            "long" | "long int" => (TKind::Int, 0),
            "unsigned long" => (TKind::Uint, 0),
            // IDA's names.
            "__int8" | "signed __int8" => (TKind::Int, 1),
            "unsigned __int8" | "_BYTE" | "_BOOL1" => (TKind::Uint, 1),
            "__int16" | "signed __int16" => (TKind::Int, 2),
            "unsigned __int16" | "_WORD" | "_BOOL2" => (TKind::Uint, 2),
            "__int32" | "signed __int32" => (TKind::Int, 4),
            "unsigned __int32" | "_DWORD" | "_BOOL4" => (TKind::Uint, 4),
            "__int64" | "signed __int64" => (TKind::Int, 8),
            "unsigned __int64" | "_QWORD" | "_BOOL8" | "QWORD" => (TKind::Uint, 8),
            "__int128" | "signed __int128" => (TKind::Int, 16),
            "unsigned __int128" | "_OWORD" => (TKind::Uint, 16),
            // Ghidra's.
            "undefined" | "undefined1" | "byte" | "uchar" => (TKind::Uint, 1),
            "undefined2" | "ushort" | "word" => (TKind::Uint, 2),
            "undefined4" | "uint" | "dword" => (TKind::Uint, 4),
            "undefined8" | "ulonglong" | "qword" => (TKind::Uint, 8),
            "longlong" => (TKind::Int, 8),
            // (`long`: 8 bytes on Linux, 4 on Windows; Ghidra's `ulong`.)
            "ulong" => (TKind::Uint, 0),
            "float" => (TKind::Float, 4),
            "double" => (TKind::Float, 8),
            "long double" => (TKind::Float, 16),
            "void" => (TKind::Void, 0),
            _ => (TKind::Aggregate, 0),
        }
    };
    // A pointer to a function (`int64_t (*)()`): what it points to isn't
    // a number or a struct.
    if t.contains("(*") {
        return (TKind::Pointer, 8, None);
    }
    if t.contains('*') || t.contains('[') {
        let inner = t.split(['*', '[']).next().unwrap_or("");
        let inner = inner
            .trim_start_matches("struct ")
            .trim_start_matches("union ")
            .trim_start_matches("class ");
        return (TKind::Pointer, 8, Some(base(inner).0));
    }
    if t.starts_with("struct ") || t.starts_with("union ") || t.starts_with("class ") {
        return (TKind::Aggregate, 0, None);
    }
    let (k, n) = base(t);
    (k, n, None)
}

/// A decompiled type (text) against the prototype's: 3 the same (written
/// alike, `const`, `struct` and spaces aside), 2 the same kind and size
/// (signedness aside; a pointer to the same kind of thing: a struct, a
/// number, a float; a pointer to `void` or to something unknown on
/// either side goes with any pointer), 1 the same kind only (a number of
/// another width, a pointer to another kind of thing), 0 not.
pub fn type_distance(decompiled: &str, want: &super::proto::CType) -> u8 {
    use super::proto::TKind;
    let norm = |t: &str| {
        t.replace("const ", "")
            .replace("struct ", "")
            .replace("union ", "")
            .replace("class ", "")
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>()
    };
    if !decompiled.trim().is_empty() && norm(decompiled) == norm(&want.text) {
        return 3;
    }
    let (k, n, pk) = text_kind(decompiled);
    let num = |k: TKind| matches!(k, TKind::Int | TKind::Uint);
    let want_k = want.kind;
    match (k, want_k) {
        (TKind::Pointer, TKind::Pointer) => {
            let wp = want.pointee.as_ref().map(|x| x.kind);
            let ok = match (pk, wp) {
                (Some(TKind::Void) | None, _) | (_, Some(TKind::Void) | None) => true,
                (Some(a), Some(b)) => a == b || (num(a) && num(b)),
            };
            if ok { 2 } else { 1 }
        }
        (TKind::Aggregate, TKind::Aggregate) => 2,
        (a, b) if a == b || (num(a) && num(b)) => {
            if n == 0 || want.size == 0 || n == want.size {
                2
            } else {
                1
            }
        }
        _ => 0,
    }
}

/// A line of decompiled code that works on raw memory or bits rather than
/// in the program's types: a reinterpreting access (`*(int64_t*)&x`),
/// bytes of a variable by offset (`(char*)&b + 36`), memory at an address
/// with no name (`*(int32_t*)0x4014`), a `__bits_` view, or a float written
/// as its bit pattern.
pub fn raw_line(line: &str) -> bool {
    let t = match line.find("//") {
        Some(i) => &line[..i],
        None => line,
    };
    if t.contains("*)&") || t.contains("(char*)&") || t.contains("__bits_") {
        return true;
    }
    // Memory at an address with no name: `*(int32_t*)0x4014`.
    if t.contains("*)0x") {
        return true;
    }
    // 0x403e000000000000: 30.0 as bits. A 16-digit constant whose double
    // is a plain number (few digits, a sensible size).
    let mut rest = t;
    while let Some(i) = rest.find("0x") {
        let hex: String = rest[i + 2..]
            .chars()
            .take_while(|c| c.is_ascii_hexdigit())
            .collect();
        rest = &rest[i + 2 + hex.len()..];
        if hex.len() != 16 {
            continue;
        }
        let Ok(bits) = u64::from_str_radix(&hex, 16) else {
            continue;
        };
        if super::ir::plain_double(bits).is_some() {
            return true;
        }
    }
    false
}

/// The braces of C or Rust text, in order: (line index, opening?, the
/// line's text starts in column 0). Comments, strings and character
/// constants are skipped.
fn braces(source: &[String]) -> Vec<(usize, bool)> {
    let mut out = Vec::new();
    let mut block_comment = false;
    for (k, line) in source.iter().enumerate() {
        let b = line.as_bytes();
        let mut i = 0;
        while i < b.len() {
            let c = b[i];
            if block_comment {
                if c == b'*' && b.get(i + 1) == Some(&b'/') {
                    block_comment = false;
                    i += 1;
                }
            } else {
                match c {
                    b'/' if b.get(i + 1) == Some(&b'/') => break,
                    b'/' if b.get(i + 1) == Some(&b'*') => {
                        block_comment = true;
                        i += 1;
                    }
                    // (A Rust lifetime, `'a`, isn't a character constant.)
                    b'\'' if !(b.get(i + 1) == Some(&b'\\') || b.get(i + 2) == Some(&b'\'')) => {}
                    b'"' | b'\'' => {
                        // To the closing quote (escapes skipped).
                        i += 1;
                        while i < b.len() && b[i] != c {
                            if b[i] == b'\\' {
                                i += 1;
                            }
                            i += 1;
                        }
                    }
                    b'{' => out.push((k, true)),
                    b'}' => out.push((k, false)),
                    _ => {}
                }
            }
            i += 1;
        }
    }
    out
}

/// The lines of the function (first, last) whose code includes line
/// `entry` (the line of its first instruction: often inside the body in
/// optimized code): the outermost block around it that isn't a type,
/// namespace or `impl` (whose `{` lines say so), to the brace closing it.
/// `source` holds the lines from `first`.
pub fn body_range(source: &[String], first: u32, entry: u32) -> Option<(u32, u32)> {
    let e = entry.checked_sub(first)? as usize;
    if e >= source.len() {
        return None;
    }
    let ev = braces(source);
    // A block that holds functions rather than being one.
    let scope = |line: usize| -> bool {
        let t = source[line].trim_start();
        let words = [
            "impl",
            "mod ",
            "trait ",
            "namespace",
            "class ",
            "struct ",
            "union ",
            "enum ",
            "extern \"C\"",
            "pub mod ",
            "pub trait ",
            "pub struct ",
            "pub enum ",
            "unsafe impl",
        ];
        words.iter().any(|w| t.starts_with(w)) || t.starts_with("pub(crate) mod ")
    };
    // Backwards from the end of the entry line: each `{` not closed
    // before the entry line encloses it.
    let mut depth = 0i32;
    let mut open: Option<usize> = None;
    let upto = ev.partition_point(|x| x.0 <= e);
    for &(line, opening) in ev[..upto].iter().rev() {
        if opening {
            if depth == 0 {
                if scope(line) {
                    break;
                }
                open = Some(line);
            } else {
                depth -= 1;
            }
        } else {
            // The end of another function, at the outermost level.
            if depth == 0 && open.is_some() && source[line].starts_with('}') {
                break;
            }
            if depth == 0 && open.is_none() && line < e && source[line].starts_with('}') {
                break;
            }
            depth += 1;
        }
    }
    // None around it: the function starts on the entry line (`int f(void)
    // {` with the brace on that line or the next few).
    let start = match open {
        Some(o) => o,
        None => ev
            .iter()
            .find(|x| x.1 && x.0 >= e && x.0 <= e + 40)
            .map(|x| x.0)?,
    };
    // Forwards to the brace that closes it.
    let mut d = 0i32;
    let from = ev.partition_point(|x| x.0 < start);
    for &(line, opening) in &ev[from..] {
        if opening {
            d += 1;
        } else {
            d -= 1;
            if d == 0 {
                // Its signature: back to the line after the previous
                // statement or block (a few lines at most).
                let mut lo = start;
                while lo > 0 && start - lo < 8 {
                    let prev = source[lo - 1].trim();
                    if prev.is_empty()
                        || prev.ends_with(';')
                        || prev.ends_with('}')
                        || prev.ends_with('{')
                        || prev.ends_with("*/")
                        || prev.starts_with('#')
                        || prev.starts_with("//")
                    {
                        break;
                    }
                    lo -= 1;
                }
                // The entry line may be the signature, above the brace.
                lo = lo.min(e);
                return Some((first + lo as u32, first + line as u32));
            }
            if d < 0 {
                return None;
            }
        }
    }
    None
}

/// Words that are C's own types (not a struct or typedef someone named).
fn is_c_type_word(w: &str) -> bool {
    matches!(
        w,
        "void"
            | "char"
            | "short"
            | "int"
            | "long"
            | "float"
            | "double"
            | "signed"
            | "unsigned"
            | "bool"
            | "const"
            | "volatile"
            | "size_t"
            | "ssize_t"
            | "wchar_t"
            | "__m128"
    ) || (w.ends_with("_t") && (w.starts_with("int") || w.starts_with("uint")))
}

/// Accesses to members in a line of decompiled code: (by name: `p->f`,
/// `s.f`; by offset from a pointer: `*(int32_t*)(p + 16)`, `p[4]` of a
/// cast pointer is not counted).
pub fn field_accesses(line: &str) -> (usize, usize) {
    let t = match line.find("//") {
        Some(i) => &line[..i],
        None => line,
    };
    let b = t.as_bytes();
    let mut named = t.matches("->").count();
    // `s.f`: a dot between identifier characters (not a number's).
    for i in 1..b.len().saturating_sub(1) {
        if b[i] == b'.'
            && (b[i - 1].is_ascii_alphanumeric()
                || b[i - 1] == b'_'
                || b[i - 1] == b']'
                || b[i - 1] == b')')
            && (b[i + 1].is_ascii_alphabetic() || b[i + 1] == b'_')
        {
            // Not inside a number (`1.5e3`) or a string.
            let before = t[..i]
                .rsplit(|c: char| !(c.is_alphanumeric() || c == '_'))
                .next()
                .unwrap_or("");
            if !before.chars().all(|c| c.is_ascii_digit()) || before.is_empty() {
                named += 1;
            }
        }
    }
    if t.matches('"').count() > 0 {
        // Strings may hold dots and arrows; count only outside them.
        let mut outside = String::new();
        let mut q = false;
        for c in t.chars() {
            if c == '"' {
                q = !q;
            } else if !q {
                outside.push(c);
            }
        }
        if outside.len() != t.len() {
            return field_accesses(&outside);
        }
    }
    // `*(T*)(x + 16)`: a cast pointer read at an offset.
    let mut raw = 0;
    let mut rest = t;
    while let Some(i) = rest.find("*)(") {
        let after = &rest[i + 3..];
        let mut depth = 1;
        let mut end = None;
        for (k, c) in after.char_indices() {
            match c {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(k);
                        break;
                    }
                }
                _ => {}
            }
        }
        if let Some(e) = end {
            let inner = after[..e].trim();
            if let Some((base, off)) = inner.rsplit_once(" + ")
                && (off.starts_with("0x") || off.chars().all(|c| c.is_ascii_digit()))
                && !base.contains("StackAddr")
                && !base.starts_with('&')
            {
                raw += 1;
            }
        }
        rest = after;
    }
    (named, raw)
}

/// The number of arguments of the first call to `name` in `line`.
fn args_of(line: &str, name: &str) -> Option<usize> {
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut from = 0;
    while let Some(i) = line[from..].find(name) {
        let at = from + i;
        from = at + name.len();
        if line[..at].chars().next_back().is_some_and(word) {
            continue;
        }
        let rest = line[from..].trim_start();
        let Some(inner) = rest.strip_prefix('(') else {
            continue;
        };
        let (mut depth, mut count, mut any) = (0i32, 0usize, false);
        let mut quote: Option<char> = None;
        let mut esc = false;
        for c in inner.chars() {
            if let Some(q) = quote {
                if esc {
                    esc = false;
                } else if c == '\\' {
                    esc = true;
                } else if c == q {
                    quote = None;
                }
                continue;
            }
            match c {
                '"' | '\'' => {
                    quote = Some(c);
                    any = true;
                }
                '(' | '[' | '{' => {
                    depth += 1;
                    any = true;
                }
                ')' | ']' | '}' if depth == 0 => return Some(if any { count + 1 } else { 0 }),
                ')' | ']' | '}' => depth -= 1,
                ',' if depth == 0 => count += 1,
                c if !c.is_whitespace() => any = true,
                _ => {}
            }
        }
        return None;
    }
    None
}

/// Does `line` name `name` as a word followed by `(` (a call or a
/// definition)?
fn calls_name(line: &str, name: &str) -> bool {
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut from = 0;
    while let Some(i) = line[from..].find(name) {
        let at = from + i;
        let before = line[..at].chars().next_back();
        let after = line[at + name.len()..].trim_start();
        if !before.is_some_and(word) && after.starts_with('(') {
            return true;
        }
        from = at + name.len();
    }
    false
}

/// Loops and conditionals in C text (comments and strings aside, roughly);
/// with `rust`, in Rust: `loop`, `match` and its arms, `?`.
/// A line without its `//` comment and with its string and character
/// literals emptied (`"invalid option for 'X'"` names no `for`).
fn code_of(l: &str) -> String {
    let mut out = String::with_capacity(l.len());
    let mut chars = l.chars().peekable();
    while let Some(c) = chars.next() {
        // (A Rust lifetime, `&'a str`, isn't a character literal.)
        let char_lit = c == '\'' && {
            let rest: Vec<char> = chars.clone().take(3).collect();
            matches!(rest.as_slice(), ['\\', ..] | [_, '\'', ..])
        };
        match c {
            '"' => {
                out.push(c);
                while let Some(d) = chars.next() {
                    if d == '\\' {
                        chars.next();
                    } else if d == '"' {
                        out.push(c);
                        break;
                    }
                }
            }
            '\'' if char_lit => {
                out.push(c);
                while let Some(d) = chars.next() {
                    if d == '\\' {
                        chars.next();
                    } else if d == '\'' {
                        out.push(c);
                        break;
                    }
                }
            }
            '/' if chars.peek() == Some(&'/') => break,
            _ => out.push(c),
        }
    }
    out
}

/// The lines from `lo` to `hi` without the parts of preprocessor
/// conditionals (`#if` ... `#elif` ... `#else` ... `#endif`) that hold no
/// line with code (`code`): compiled out, or nothing in them makes code.
fn live_lines<'a>(
    lo: u32,
    hi: u32,
    text: &dyn Fn(u32) -> Option<&'a str>,
    code: &BTreeSet<u32>,
) -> Vec<u32> {
    // Open parts: where in `out` each began, whether it has code.
    let mut stack: Vec<(usize, bool)> = Vec::new();
    let mut out = Vec::new();
    for l in lo..=hi {
        let t = text(l).unwrap_or("").trim_start();
        if let Some(d) = t.strip_prefix('#').map(str::trim_start) {
            if d.starts_with("if") {
                stack.push((out.len(), false));
                continue;
            }
            if d.starts_with("elif") || d.starts_with("else") {
                if let Some(s) = stack.last_mut() {
                    if !s.1 {
                        out.truncate(s.0);
                    }
                    *s = (out.len(), false);
                }
                continue;
            }
            if d.starts_with("endif") {
                if let Some(s) = stack.pop()
                    && !s.1
                {
                    out.truncate(s.0);
                }
                continue;
            }
        }
        if code.contains(&l) {
            for s in &mut stack {
                s.1 = true;
            }
        }
        out.push(l);
    }
    out
}

/// The `goto`s in C `lines` whose label is inside a block (braces) that
/// doesn't hold the `goto`: a jump into an `if` arm or a loop's body
/// (`if (a) { L: x(); } ... goto L;`). Those that only leave blocks, to
/// a label in one around them, aren't counted. A label is a line of its
/// own, `L_1234:` (`case` and `default` aren't). Change 942.
pub fn gotos_into(lines: &[&str]) -> usize {
    let mut path: Vec<usize> = Vec::new();
    let mut next = 0usize;
    let mut labels: HashMap<String, Vec<usize>> = HashMap::default();
    let mut gotos: Vec<(String, Vec<usize>)> = Vec::new();
    let ident = |w: &str| {
        !w.is_empty()
            && w.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            && !w.starts_with(|c: char| c.is_ascii_digit())
    };
    for l in lines {
        // (Code not reached from the entry, printed after the function's
        // end: no reader gets to its `goto`s.)
        if l.trim() == "// not reached from the entry:" {
            break;
        }
        let code = code_of(l);
        let t = code.trim();
        if let Some(name) = t.strip_suffix(":;").or_else(|| t.strip_suffix(':'))
            && ident(name)
            && name != "default"
        {
            labels.insert(name.to_string(), path.clone());
            continue;
        }
        let b = code.as_bytes();
        let mut i = 0;
        while i < b.len() {
            match b[i] {
                b'{' => {
                    next += 1;
                    path.push(next);
                }
                b'}' => {
                    path.pop();
                }
                b'g' if code[i..].starts_with("goto")
                    && (i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_')) =>
                {
                    let rest = code[i + 4..].trim_start();
                    let name: String = rest
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                        .collect();
                    if rest.len() < code[i + 4..].len() && ident(&name) {
                        gotos.push((name, path.clone()));
                    }
                    i += 4;
                    continue;
                }
                _ => {}
            }
            i += 1;
        }
    }
    gotos
        .iter()
        .filter(|(name, at)| labels.get(name).is_some_and(|lp| !at.starts_with(lp)))
        .count()
}

fn constructs(lines: &[&str], rust: bool) -> (usize, usize, usize) {
    let (mut loops, mut branches, mut gotos) = (0, 0, 0);
    for l in lines {
        let code = code_of(l);
        let code = code.as_str();
        let words: Vec<&str> = code
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .filter(|w| !w.is_empty())
            .collect();
        let do_while_end = code.trim_start().starts_with('}') && code.contains("while");
        for w in &words {
            match *w {
                "for" | "do" => loops += 1,
                "while" if !do_while_end => loops += 1,
                "if" | "switch" | "case" => branches += 1,
                "goto" => gotos += 1,
                "loop" if rust => loops += 1,
                "match" if rust => branches += 1,
                _ => {}
            }
        }
        if rust {
            // Each arm of a match (like a case), and each `?` (a return
            // when it fails).
            branches += code.matches("=>").count();
            let b = code.as_bytes();
            branches += (0..b.len())
                .filter(|&i| {
                    b[i] == b'?'
                        && i > 0
                        && (b[i - 1].is_ascii_alphanumeric()
                            || matches!(b[i - 1], b')' | b']' | b'_'))
                        && b.get(i + 1)
                            .is_none_or(|c| matches!(c, b';' | b'.' | b')' | b',' | b'?' | b' '))
                })
                .count();
        } else {
            // `else if` counted once (as the if); a ternary is a branch too.
            branches += code.matches(" ? ").count();
        }
    }
    (loops, branches, gotos)
}

/// A call in the binary: its site, the callee's name, and, when its
/// prototype is known, its number of parameters, of registers they take
/// (a struct passed by value in two counts twice: the decompiled call may
/// pass its halves), and whether it takes more (`...`).
pub type CallSite = (u64, String, Option<(usize, usize, bool)>);

/// Compare. `source_map`: (address, file index, line) runs, each to the
/// next; file 0 is the main file, whose lines (from `first`) are
/// `source`. `decompiled`: the text, and (address, line) per instruction.
/// `calls`: call sites and the name of what they call.
pub fn compare(
    source_map: &[(u64, usize, u32)],
    source: &[String],
    first: u32,
    decompiled: &str,
    decompiled_map: &[(u64, u32)],
    calls: &[CallSite],
) -> Scores {
    let mut s = Scores::default();
    let src_at = |a: u64| -> Option<(usize, u32)> {
        let i = source_map.partition_point(|m| m.0 <= a);
        let m = source_map.get(i.checked_sub(1)?)?;
        Some((m.1, m.2))
    };
    let dec_lines: Vec<&str> = decompiled.lines().collect();
    let src_text = |line: u32| -> Option<&str> {
        source
            .get(line.checked_sub(first)? as usize)
            .map(String::as_str)
    };
    // Instruction by instruction, in address order.
    let mut pairs: Vec<(u32, u32)> = Vec::new(); // (source line, decompiled line), main file only
    let mut src_set: BTreeSet<u32> = BTreeSet::new();
    let dec_of: HashMap<u64, u32> = decompiled_map.iter().copied().collect();
    // The function's own lines: from the line its first instruction is on
    // to the brace that closes its body.
    // (The lowest address may be split off code the compiler put before
    // the function, `f.cold`, and the first statement may be inlined: of
    // the lines of the first few statements, the one whose function holds
    // most of the instructions.)
    let mut printed: Vec<(u32, u64)> = decompiled_map.iter().map(|&(a, l)| (l, a)).collect();
    printed.sort_unstable();
    let mut candidates: Vec<u32> = Vec::new();
    let lowest = decompiled_map.iter().map(|m| m.0).min();
    for a in lowest.into_iter().chain(printed.iter().map(|p| p.1)) {
        if let Some((0, l)) = src_at(a)
            && !candidates.contains(&l)
        {
            candidates.push(l);
        }
        if candidates.len() >= 6 {
            break;
        }
    }
    let lines_of_code: Vec<u32> = decompiled_map
        .iter()
        .filter_map(|&(a, _)| src_at(a))
        .filter(|e| e.0 == 0)
        .map(|e| e.1)
        .collect();
    // The function's name, from the decompiled text's heading (`// name
    // at 0x...`), without the compiler's suffixes (`.part.0`, `.isra.0`,
    // `.cold`) or a C++ scope: a body whose signature names it is the
    // function's own (an inlined callee may have more of the code).
    let name: Option<String> = decompiled.lines().find_map(|l| {
        let rest = l.strip_prefix("// ")?;
        let (n, _) = rest.split_once(" at 0x")?;
        let n = n.split('.').next()?;
        let n = n.split('(').next()?;
        let n = n.rsplit("::").next()?;
        (!n.is_empty()).then(|| n.to_string())
    });
    let names_it = |lo: u32, hi: u32| -> bool {
        let Some(n) = &name else { return false };
        (lo..=hi.min(lo + 6))
            .filter_map(src_text)
            .any(|t| calls_name(t, n))
    };
    let mut best: Option<(bool, usize, u32, (u32, u32))> = None;
    for &c in &candidates {
        if let Some((lo, hi)) = body_range(source, first, c) {
            let n = lines_of_code
                .iter()
                .filter(|&&l| lo <= l && l <= hi)
                .count();
            let own = names_it(lo, hi);
            if best.is_none_or(|b| (own, n) > (b.0, b.1)) {
                best = Some((own, n, c, (lo, hi)));
            }
        }
    }
    // None of them: where the source defines a function of that name,
    // if code is there.
    if !best.is_some_and(|b| b.0)
        && let Some(n) = &name
    {
        for (k, t) in source.iter().enumerate() {
            let l = first + k as u32;
            let tt = t.trim_end();
            if !calls_name(tt, n) || tt.ends_with(';') || t.starts_with(char::is_whitespace) {
                continue;
            }
            if let Some((lo, hi)) = body_range(source, first, l)
                && names_it(lo, hi)
            {
                let c = lines_of_code
                    .iter()
                    .filter(|&&x| lo <= x && x <= hi)
                    .count();
                if c > 0 {
                    best = Some((true, c, l, (lo, hi)));
                    break;
                }
            }
        }
    }
    s.body = best.map(|b| b.3);
    let mine = |l: u32| s.body.is_none_or(|(lo, hi)| lo <= l && l <= hi);
    // Lines of the main file outside the function: code inlined into it.
    let mut inlined: BTreeSet<u32> = BTreeSet::new();
    for &(a, dl) in decompiled_map {
        if let Some((f, sl)) = src_at(a) {
            if f == 0 && !mine(sl) {
                inlined.insert(sl);
            }
            s.instructions += 1;
            if f == 0 && mine(sl) {
                pairs.push((sl, dl));
                src_set.insert(sl);
            }
        }
    }
    // Order: consecutive instructions that move to another line in both.
    for w in pairs.windows(2) {
        let ((s0, d0), (s1, d1)) = (w[0], w[1]);
        if s0 != s1 && d0 != d1 {
            s.order_pairs += 1;
            if (s1 > s0) == (d1 > d0) {
                s.order_agree += 1;
            }
        }
    }
    // Calls the source names.
    let base = |n: &str| -> String {
        // `zoo::describe(...)`, `public: int __cdecl zoo::describe(...)`,
        // `describe@plt`, `max<int>` -> `describe`, `max`.
        let n = n.split('@').next().unwrap_or(n);
        let n = n.split('(').next().unwrap_or(n);
        let mut plain = String::new();
        let mut depth = 0;
        for c in n.chars() {
            match c {
                '<' => depth += 1,
                '>' => depth -= 1,
                _ if depth == 0 => plain.push(c),
                _ => {}
            }
        }
        let n = plain.rsplit("::").next().unwrap_or(&plain);
        let n = n.trim().rsplit(' ').next().unwrap_or(n);
        n.trim_start_matches('_').to_string()
    };
    for (site, name, arity) in calls {
        let b = base(name);
        if b.len() < 2 {
            continue;
        }
        let Some((0, sl)) = src_at(*site) else {
            continue;
        };
        if !mine(sl) {
            continue;
        }
        if !src_text(sl).is_some_and(|t| t.contains(b.as_str())) {
            continue;
        }
        s.calls += 1;
        if let Some(&dl) = dec_of.get(site)
            && let Some(t) = dec_lines.get(dl as usize - 1)
            && t.contains(b.as_str())
        {
            // (With the callee's prototype known: as many arguments as
            // it takes; more or fewer is a wrong call, not a found one.)
            let wrong = match (arity, args_of(t, &b)) {
                (Some((n, regs, variadic)), Some(k)) => {
                    let w = if *variadic { k < *n } else { k != *n && k != *regs };
                    w.then(|| format!("{b}: {k} of {n}"))
                }
                _ => None,
            };
            if let Some(w) = wrong {
                s.wrong_args += 1;
                s.wrong_calls.push(w);
            } else {
                s.calls_found += 1;
            }
        }
    }
    // The function's source: from its first to its last line.
    // (Without the parts of `#if`s compiled out: no instruction is on
    // them.)
    let code_lines: BTreeSet<u32> = lines_of_code.iter().copied().collect();
    let src_body: Vec<&str> = match (src_set.first(), src_set.last()) {
        (Some(&lo), Some(&hi)) => live_lines(lo, hi, &src_text, &code_lines)
            .into_iter()
            .filter_map(src_text)
            .collect(),
        _ => Vec::new(),
    };
    s.source_lines = src_body
        .iter()
        .filter(|l| {
            let t = l.trim();
            !t.is_empty() && !t.starts_with("//") && t != "{" && t != "}"
        })
        .count();
    let dec_body: Vec<&str> = dec_lines
        .iter()
        .copied()
        .filter(|l| {
            let t = l.trim();
            !t.is_empty() && !t.starts_with("//") && t != "{" && t != "}"
        })
        .collect();
    // Without the signature line.
    s.decompiled_lines = dec_body.len().saturating_sub(1);
    // Rust source: `fn` in the signature.
    let rust = src_body.iter().take(3).any(|l| {
        let t = l.trim_start();
        (t.starts_with("fn ") || t.contains(" fn ")) && t.contains('(')
    });
    // (C's `/* ... */` comments aside: "called while ..." is no loop.)
    let src_plain: Vec<String> = if rust {
        src_body.iter().map(|l| l.to_string()).collect()
    } else {
        strip_comments(&src_body)
    };
    let src_plain: Vec<&str> = src_plain.iter().map(String::as_str).collect();
    let (mut sl, mut sb, sg) = constructs(&src_plain, rust);
    s.source_gotos = sg;
    // The control-flow graphs, the function's whole body against the
    // decompiled code's (SAILR's edit distance; C only).
    if !rust && let Some((lo, hi)) = s.body {
        let text: Vec<&str> = live_lines(lo, hi, &src_text, &code_lines)
            .into_iter()
            .filter_map(src_text)
            .collect();
        if let (Some(a), Some(b)) = (
            super::cfg::build(&text.join("\n")),
            super::cfg::build(decompiled),
        ) && let Some(d) = super::cfg::edit_distance(&a, &b)
        {
            s.cfg_distance = Some((d, a.nodes() + a.edges(), b.nodes() + b.edges()));
        }
    }
    // The loops and conditionals of inlined code count too: the
    // decompiled code has them. (A `do { ... } while (c);` shows as its
    // `while` line, which has the code; the `do` line has none.)
    if s.body.is_some() {
        let plain: Vec<String> = inlined
            .iter()
            .filter_map(|&l| src_text(l))
            .map(|l| {
                if rust {
                    l.to_string()
                } else {
                    strip_comments(&[l]).concat()
                }
            })
            .collect();
        let lines: Vec<&str> = plain.iter().map(String::as_str).collect();
        let (il, ib, _) = constructs(&lines, rust);
        let do_ends = lines
            .iter()
            .filter(|l| {
                let c = code_of(l);
                c.trim_start().starts_with('}') && c.contains("while")
            })
            .count();
        s.inlined_loops = il + do_ends;
        s.inlined_branches = ib;
        sl += s.inlined_loops;
        sb += s.inlined_branches;
    }
    let (dl, db, dg) = constructs(&dec_body, false);
    s.source_loops = sl;
    s.source_branches = sb;
    s.decompiled_loops = dl;
    s.decompiled_branches = db;
    s.gotos = dg;
    s.gotos_into = gotos_into(&dec_lines);
    s.asm = dec_body.iter().filter(|l| l.contains("__asm(")).count();
    s.flags = dec_body
        .iter()
        .filter(|l| l.contains("__flags_") || l.contains("__cc_"))
        .count();
    s.casts = dec_body.iter().map(|l| casts_in(l)).sum();
    s.vars = dec_body
        .iter()
        .skip(1)
        .take_while(|l| declaration(l))
        .count();
    // Declarations (`int64_t var_20;  // [sp-0x20]`, `int64_t rax;`)
    // aren't code.
    let decls: Vec<&str> = dec_body
        .iter()
        .skip(1)
        .take_while(|l| declaration(l))
        .copied()
        .collect();
    let ints = integer_vars(&decls);
    let code: Vec<&&str> = dec_body
        .iter()
        .skip(1 + decls.len())
        .filter(|l| !l.contains("// [sp"))
        .collect();
    // Raw: a reinterpreting access, memory at an offset from a cast
    // pointer (`*(int64_t*)(rax + 16)`), through a variable that holds a
    // number (`*(int8_t*)rbx`), or a register's bytes merged by mask
    // (`rax & -256 | 1`).
    s.raw = code
        .iter()
        .filter(|l| {
            raw_line(l) || field_accesses(l).1 > 0 || through_number(l, &ints) || register_merge(l)
        })
        .count();
    s.fields = code.iter().fold((0, 0), |(n, r), l| {
        let (a, b) = field_accesses(l);
        (n + a, r + b)
    });

    // What the source has that the decompiled code should show too.
    // (Without the function's own lines found, only the lines its
    // instructions are on: the span from first to last may be most of a
    // file its inlined code comes from.)
    let src_code: Vec<String> = if s.body.is_some() {
        strip_comments(&src_body)
    } else {
        let lines: Vec<&str> = src_set.iter().filter_map(|&l| src_text(l)).collect();
        strip_comments(&lines)
    };
    let dec_code: Vec<String> = strip_comments(&dec_body);
    let (sc, ss, sm) = literals(&src_code);
    let (dc, ds, dm) = literals(&dec_code);
    let dec_text = dec_code.join("\n");
    s.constants = (
        sc.iter()
            .filter(|v| dc.iter().any(|d| same_value(**v, *d)))
            .count(),
        sc.len(),
    );
    s.strings = (
        ss.iter()
            .filter(|t| ds.iter().any(|d| d.contains(t.as_str())) || dec_text.contains(t.as_str()))
            .count(),
        ss.len(),
    );
    s.members = (sm.iter().filter(|m| dm.contains(*m)).count(), sm.len());
    // (Members only count with the debug information's types: without,
    // the names are made up, `f_10`.)
    let shares: Vec<f64> = [s.constants, s.strings]
        .iter()
        .filter(|x| x.1 > 0)
        .map(|x| x.0 as f64 / x.1 as f64)
        .collect();
    s.likeness = (!shares.is_empty()).then(|| shares.iter().sum::<f64>() / shares.len() as f64);

    let near = |a: usize, b: usize| -> f64 {
        let m = a.max(b);
        if m == 0 {
            1.0
        } else {
            1.0 - (a.abs_diff(b) as f64 / m as f64)
        }
    };
    s.call_score = (s.calls > 0).then(|| s.calls_found as f64 / s.calls as f64);
    // (One or two steps say little about the order.)
    s.order_score = (s.order_pairs >= 3).then(|| s.order_agree as f64 / s.order_pairs as f64);
    let structure = (near(sl, dl) + near(sb, db)) / 2.0;
    let goto_penalty = if dg == 0 {
        0.0
    } else {
        dg as f64 / (dg + dl + db).max(1) as f64
    };
    s.flow_score = (structure - goto_penalty).max(0.0);
    s.typed_score = (!code.is_empty()).then(|| 1.0 - s.raw as f64 / code.len() as f64);
    let parts: Vec<f64> = [
        s.call_score,
        s.order_score,
        Some(s.flow_score),
        s.typed_score,
    ]
    .into_iter()
    .flatten()
    .collect();
    s.score = parts.iter().sum::<f64>() / parts.len() as f64;
    s
}

/// The casts on a line: a parenthesised type (`(int32_t)`, `(char*)`,
/// `(struct node*)`, `(int64_t (*)())`) before a value.
/// The lines without comments (`//`, `/* ... */`, also across lines) and
/// without the text of character and string literals' escapes changed.
fn strip_comments(lines: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    let mut in_block = false;
    for l in lines {
        let mut t = String::new();
        let b = l.as_bytes();
        let mut i = 0;
        let mut quote: Option<u8> = None;
        while i < b.len() {
            let c = b[i];
            if in_block {
                if c == b'*' && b.get(i + 1) == Some(&b'/') {
                    in_block = false;
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            match quote {
                Some(q) => {
                    t.push(c as char);
                    if c == b'\\' && i + 1 < b.len() {
                        t.push(b[i + 1] as char);
                        i += 2;
                        continue;
                    }
                    if c == q {
                        quote = None;
                    }
                }
                None => {
                    if c == b'/' && b.get(i + 1) == Some(&b'/') {
                        break;
                    }
                    if c == b'/' && b.get(i + 1) == Some(&b'*') {
                        in_block = true;
                        i += 2;
                        continue;
                    }
                    if c == b'"' || c == b'\'' {
                        quote = Some(c);
                    }
                    t.push(c as char);
                }
            }
            i += 1;
        }
        out.push(t);
    }
    out
}

/// The constants (other than 0 and 1; character literals by value), the
/// string literals (their text, escapes as written) and the member names
/// (`->x`, `.x`) in some lines of C.
fn literals(lines: &[String]) -> (BTreeSet<i64>, BTreeSet<String>, BTreeSet<String>) {
    let mut consts = BTreeSet::new();
    let mut strings = BTreeSet::new();
    let mut members = BTreeSet::new();
    for l in lines {
        let b = l.as_bytes();
        let mut i = 0;
        while i < b.len() {
            let c = b[i];
            if c == b'"' {
                let start = i + 1;
                let mut j = start;
                while j < b.len() && b[j] != b'"' {
                    j += if b[j] == b'\\' { 2 } else { 1 };
                }
                let text = &l[start..j.min(b.len())];
                // (Short ones say little: `""`, `"r"`.)
                if text.len() >= 3 {
                    strings.insert(text.to_string());
                }
                i = j + 1;
                continue;
            }
            if c == b'\'' {
                let mut j = i + 1;
                let mut text = String::new();
                while j < b.len() && b[j] != b'\'' {
                    if b[j] == b'\\' && j + 1 < b.len() {
                        text.push(match b[j + 1] {
                            b'n' => '\n',
                            b't' => '\t',
                            b'r' => '\r',
                            b'0' => '\0',
                            x => x as char,
                        });
                        j += 2;
                    } else {
                        text.push(b[j] as char);
                        j += 1;
                    }
                }
                let mut cs = text.chars();
                if let (Some(ch), None) = (cs.next(), cs.next())
                    && (ch as i64) > 1
                {
                    consts.insert(ch as i64);
                }
                i = j + 1;
                continue;
            }
            // A member: `->name` or `.name` (not a number's `.5`).
            if (c == b'.' || (c == b'>' && i > 0 && b[i - 1] == b'-'))
                && b.get(i + 1)
                    .is_some_and(|x| x.is_ascii_alphabetic() || *x == b'_')
                && !(c == b'.' && i > 0 && b[i - 1].is_ascii_digit())
            {
                let start = i + 1;
                let mut j = start;
                while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_') {
                    j += 1;
                }
                members.insert(l[start..j].to_string());
                i = j;
                continue;
            }
            // A number, not part of a name.
            if c.is_ascii_digit()
                && (i == 0
                    || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_' || b[i - 1] == b'.'))
            {
                let start = i;
                let mut j = i;
                while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'.') {
                    j += 1;
                }
                let tok = &l[start..j];
                i = j;
                // (Floating point, and suffixes: `10UL`, `0x10u`.)
                if tok.contains('.')
                    || (tok.contains(['e', 'E'])
                        && !tok.starts_with("0x")
                        && !tok.starts_with("0X"))
                {
                    continue;
                }
                let t = tok.trim_end_matches(['u', 'U', 'l', 'L']);
                let v = if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
                    u64::from_str_radix(h, 16).ok().map(|v| v as i64)
                } else if t.len() > 1 && t.starts_with('0') {
                    u64::from_str_radix(&t[1..], 8).ok().map(|v| v as i64)
                } else {
                    t.parse::<u64>().ok().map(|v| v as i64)
                };
                if let Some(v) = v
                    && v > 1
                {
                    consts.insert(v);
                }
                continue;
            }
            i += 1;
        }
    }
    (consts, strings, members)
}

/// The same constant, as the source writes it and as the decompiled code
/// does (`-1` for `0xffffffff`, at 32 or 64 bits).
fn same_value(a: i64, b: i64) -> bool {
    a == b
        || (a as u32 == b as u32
            && (a >> 32 == 0 || a >> 32 == -1)
            && (b >> 32 == 0 || b >> 32 == -1))
}

fn casts_in(line: &str) -> usize {
    let b = line.as_bytes();
    let mut n = 0;
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'(' {
            let rest = &line[i + 1..];
            let ty = rest.split(')').next().unwrap_or("");
            let t = ty.trim_end_matches(['*', ' ']);
            let base = t
                .trim_start_matches("const ")
                .trim_start_matches("struct ")
                .trim_start_matches("union ");
            let typeish = base.ends_with("_t")
                || matches!(
                    base,
                    "char" | "void" | "double" | "float" | "int" | "unsigned" | "bool" | "long"
                )
                || rest.starts_with("int64_t (*)");
            if typeish
                && !base.is_empty()
                && base
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ' ')
            {
                n += 1;
            }
        }
        i += 1;
    }
    n
}

/// A variable's declaration (`int64_t rax;`, `char buf[16];  // [sp-0x20]`).
/// The variables declared with a C integer type (`int64_t rax;`, not a
/// pointer).
fn integer_vars(decls: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for d in decls {
        let t = d.split("//").next().unwrap_or("").trim();
        let Some(body) = t.strip_suffix(';') else {
            continue;
        };
        if body.contains('*') || body.contains('[') || body.contains('{') {
            continue;
        }
        let words: Vec<&str> = body.split_whitespace().collect();
        let Some((name, ty)) = words.split_last() else {
            continue;
        };
        if !ty.is_empty()
            && ty
                .iter()
                .all(|w| is_c_type_word(w) && !matches!(*w, "float" | "double" | "void" | "__m128"))
        {
            out.push(name.to_string());
        }
    }
    out
}

/// Memory reached through a variable that holds a number: `*(int8_t*)rbx`,
/// `((int32_t*)r9)[i]`.
fn through_number(line: &str, ints: &[String]) -> bool {
    let t = line.split("//").next().unwrap_or("");
    let mut rest = t;
    while let Some(i) = rest.find("*)") {
        let after = &rest[i + 2..];
        let name: String = after
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if !name.is_empty()
            && !name.starts_with(|c: char| c.is_ascii_digit())
            && ints.contains(&name)
        {
            return true;
        }
        rest = after;
    }
    false
}

/// A register's low bytes set by mask and merge (`rax & -256 | x`,
/// `eax & 0xffff0000 | y`).
fn register_merge(line: &str) -> bool {
    [
        "& -256 |",
        "& -65536 |",
        "& 0xffffff00 |",
        "& 0xffff0000 |",
        "& 0xffffffffffffff00 |",
        "& 0xffffffffffff0000 |",
        "& 0xffffffff00000000 |",
    ]
    .iter()
    .any(|p| line.contains(p))
}

fn declaration(line: &str) -> bool {
    let t = line.trim();
    let t = t.split("//").next().unwrap_or("").trim();
    let Some(body) = t.strip_suffix(';') else {
        return false;
    };
    !body.contains('=')
        && !body.contains('(') | body.contains("(*")
        && body.split_whitespace().count() >= 2
        && !body.starts_with("return")
        && !body.starts_with("goto")
}

#[cfg(test)]
mod tests {
    #[test]
    fn stack_locals_by_slot() {
        use super::super::proto::{CType, Proto, ProtoLocal, TKind};
        let text = "int f(int n)\n{\n    char buf[64];                   // [sp-0x88]\n    int64_t var_20;  // [sp-0x20]\n    int32_t x;\n\n    return 0;\n}\n";
        let slots = super::stack_decls(text);
        assert_eq!(
            slots,
            vec![
                (-0x88, "char[64]".to_string(), "buf".to_string()),
                (-0x20, "int64_t".to_string(), "var_20".to_string())
            ]
        );
        let local = |offset, name: &str, kind, size, text: &str| ProtoLocal {
            offset,
            name: name.into(),
            ty: CType {
                kind,
                size,
                text: text.into(),
                ..Default::default()
            },
            after_prologue: false,
            from_fp: false,
        };
        let p = Proto {
            locals: vec![
                local(-0x88, "buf", TKind::Aggregate, 64, "char[64]"),
                local(-0x20, "count", TKind::Int, 4, "int"),
                local(-0x40, "gone", TKind::Int, 4, "int"),
            ],
            ..Default::default()
        };
        let sc = super::Scores::default().with_locals(&slots, &p, None);
        // Three described, two with a variable at their slot, one of the
        // same type (`buf`; `int64_t` for an `int` is the kind only), one
        // named as the source names it.
        assert_eq!(sc.locals, Some((3, 2, 1, 1, 1)));
    }

    #[test]
    fn made_up_names_told_from_names_of_their_own() {
        // (Change 931: what "named at all" doesn't count.)
        for n in ["a2", "a12", "var_18", "var_468_2", "rax", "ecx_3", "x19", "w0", "d8", "r4", "v5", "lr", "ret1", ""] {
            assert!(super::made_up_name(n), "{n}");
        }
        for n in ["path", "buf", "src_2", "argc", "fmt", "count", "L", "var", "avail", "fp"] {
            assert!(!super::made_up_name(n), "{n}");
        }
    }

    #[test]
    fn parameter_types_and_names() {
        use super::super::proto::{CType, TKind};
        use super::{split_decl, type_distance};
        assert_eq!(
            split_decl("const char* name"),
            ("const char*".into(), "name".into())
        );
        assert_eq!(split_decl(" int32_t a2"), ("int32_t".into(), "a2".into()));
        assert_eq!(split_decl("int"), ("int".into(), String::new()));
        assert_eq!(split_decl("char buf[16]"), ("char*".into(), "buf".into()));
        assert_eq!(split_decl("void (*cb)(int)").1, "cb");
        let int = CType {
            text: "int".into(),
            size: 4,
            kind: TKind::Int,
            pointee: None,
        };
        let st = CType {
            text: "lua_State".into(),
            size: 200,
            kind: TKind::Aggregate,
            pointee: None,
        };
        let ptr = CType {
            text: "lua_State*".into(),
            size: 8,
            kind: TKind::Pointer,
            pointee: Some(Box::new(st)),
        };
        let chr = CType {
            text: "char".into(),
            size: 1,
            kind: TKind::Int,
            pointee: None,
        };
        let cptr = CType {
            text: "const char*".into(),
            size: 8,
            kind: TKind::Pointer,
            pointee: Some(Box::new(chr)),
        };
        assert_eq!(type_distance("int", &int), 3);
        assert_eq!(type_distance("int32_t", &int), 2);
        assert_eq!(type_distance("uint32_t", &int), 2);
        assert_eq!(type_distance("int64_t", &int), 1);
        assert_eq!(type_distance("double", &int), 0);
        assert_eq!(type_distance("struct lua_State*", &ptr), 3);
        assert_eq!(type_distance("struct lstop_a1*", &ptr), 2);
        assert_eq!(type_distance("void*", &ptr), 2);
        assert_eq!(type_distance("char*", &ptr), 1);
        assert_eq!(type_distance("int64_t", &ptr), 0);
        assert_eq!(type_distance("char*", &cptr), 3);
        assert_eq!(type_distance("uint8_t*", &cptr), 2);
        // IDA's and Ghidra's names.
        assert_eq!(type_distance("__int64", &int), 1);
        assert_eq!(type_distance("_DWORD", &int), 2);
        assert_eq!(type_distance("undefined4", &int), 2);
        assert_eq!(type_distance("undefined8", &ptr), 0);
        assert_eq!(type_distance("_QWORD *", &ptr), 1);
        assert_eq!(type_distance("void *", &ptr), 2);
    }

    #[test]
    fn constructs_not_in_literals() {
        let lines = [
            r#"    luaL_argerror(L, 1, "invalid next option for option 'X'"); // while"#,
            r#"    if (c == '"') { url = "http://x"; } while (n) n--;"#,
            r#"    fn f<'a>(s: &'a str) -> &'a str { s } // for"#,
        ];
        assert_eq!(constructs(&lines, false), (1, 1, 0));
    }

    #[test]
    fn likeness_literals() {
        let src = [
            "    if (p->count > 16 && c == 'x') /* 99 */",
            "        printf(\"%d items\\n\", s.total + 0x20, 1.5, 0, 1);",
        ];
        let (c, st, m) = literals(&strip_comments(&src));
        assert_eq!(c.into_iter().collect::<Vec<_>>(), vec![16, 32, 'x' as i64]);
        assert_eq!(
            st.into_iter().collect::<Vec<_>>(),
            vec!["%d items\\n".to_string()]
        );
        assert_eq!(
            m.into_iter().collect::<Vec<_>>(),
            vec!["count".to_string(), "total".to_string()]
        );
        assert!(same_value(-1, 0xffffffff));
        assert!(!same_value(2, 3));
    }

    use super::*;

    #[test]
    fn member_accesses() {
        assert_eq!(field_accesses("    x = p->next->value + s.count;"), (3, 0));
        assert_eq!(
            field_accesses("    *(int32_t*)(a1 + 16) = *(int64_t*)(a1 + 0x28);"),
            (0, 2)
        );
        assert_eq!(field_accesses("    puts(\"a.b->c\"); y = 1.5;"), (0, 0));
        assert_eq!(field_accesses("    x = *(int32_t*)a1;  // a.b"), (0, 0));
    }

    #[test]
    fn function_body() {
        let src: Vec<String> = [
            "/* helper { */",
            "static int g(int x){ return x + '{'; }",
            "int f(int n)",
            "{",
            "  char *s = \"}\"; // }",
            "  if (n) { n++; }",
            "  return n;",
            "}",
            "int h(void) { return 0; }",
            "fn r<'a>(s: &'a str) -> &'a str {",
            "    s",
            "}",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        // From the signature, from inside the body, from the brace.
        assert_eq!(body_range(&src, 10, 12), Some((12, 17)));
        assert_eq!(body_range(&src, 10, 15), Some((12, 17)));
        assert_eq!(body_range(&src, 10, 13), Some((12, 17)));
        assert_eq!(body_range(&src, 10, 11), Some((11, 11)));
        assert_eq!(body_range(&src, 10, 20), Some((19, 21)));
        // A method in an impl block.
        let rs: Vec<String> = [
            "impl Foo {",
            "    fn a(&self) -> u32 {",
            "        1",
            "    }",
            "    fn b(&self, x: u32) -> u32 {",
            "        if x > 0 {",
            "            x",
            "        } else { 0 }",
            "    }",
            "}",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(body_range(&rs, 1, 7), Some((5, 9)));
        assert_eq!(body_range(&rs, 1, 3), Some((2, 4)));
    }

    #[test]
    fn scores() {
        let source: Vec<String> = [
            "int f(int n) {",
            "    int s = 0;",
            "    for (int i = 0; i < n; i++)",
            "        s += get(i);",
            "    return s;",
            "}",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let dec = "int f(int a1)\n{\n    ebx = 0;\n    while (x < a1) {\n        ebx += get(x);\n    }\n    return ebx;\n}\n";
        let smap = [
            (0x10, 0, 11),
            (0x14, 0, 12),
            (0x18, 0, 13),
            (0x20, 0, 14),
            (0x28, 0, 13),
            (0x30, 0, 15),
        ];
        let dmap = [
            (0x10, 1),
            (0x14, 3),
            (0x18, 4),
            (0x20, 5),
            (0x28, 4),
            (0x30, 7),
        ];
        let s = compare(
            &smap,
            &source,
            11,
            dec,
            &dmap,
            &[(0x20, "ns::get(int)".into(), Some((1, 1, false)))],
        );
        assert_eq!((s.calls, s.calls_found), (1, 1));
        assert_eq!(s.order_pairs, 5);
        assert_eq!(s.order_agree, 5);
        assert_eq!((s.source_loops, s.decompiled_loops), (1, 1));
        assert_eq!(s.gotos, 0);
        assert!(s.score > 0.99, "{s:?}");
    }

    #[test]
    fn a_goto_into_a_block_is_counted_apart() {
        // `goto L1` jumps into the `if`'s arm; `goto L2` only leaves it.
        let c = "int f(int a)\n{\n    if (a) {\n    L1:\n        a++;\n        if (a > 9) {\n            goto L2;\n        }\n    }\n    if (a < 0) {\n        goto L1;\n    }\nL2:\n    return a;\n}\n";
        let lines: Vec<&str> = c.lines().collect();
        assert_eq!(gotos_into(&lines), 1);
        // Code not reached from the entry, after the end: not counted.
        let c = "int f(int a)\n{\n    while (a) {\n    L1:\n        a--;\n    }\n    return a;\n    // not reached from the entry:\n    goto L1;\n}\n";
        let lines: Vec<&str> = c.lines().collect();
        assert_eq!(gotos_into(&lines), 0);
    }

    #[test]
    fn the_sources_own_gotos_are_counted_apart() {
        // One `goto` in the source, two in the decompiled code: one
        // beyond the source's (SAILR's count).
        let source: Vec<String> = [
            "int f(int n) {",
            "    if (n < 0)",
            "        goto out;",
            "    n = get(n);",
            "out:",
            "    return n;",
            "}",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let dec = "int f(int a1)\n{\n    if (a1 < 0)\n        goto L1;\n    if (a1 == 0)\n        goto L1;\n    a1 = get(a1);\nL1:\n    return a1;\n}\n";
        let smap = [(0x10, 0, 12), (0x14, 0, 13), (0x18, 0, 14), (0x20, 0, 16)];
        let dmap = [(0x10, 3), (0x14, 4), (0x18, 7), (0x20, 9)];
        let s = compare(&smap, &source, 11, dec, &dmap, &[(0x18, "get".into(), Some((1, 1, false)))]);
        assert_eq!((s.source_gotos, s.gotos), (1, 2), "{s:?}");
    }

    #[test]
    fn inlined_loops_count() {
        // `sum` inlined into `f`: its loop is in the decompiled code, and
        // counts as the source's (its lines are the instructions').
        let source: Vec<String> = [
            "static int sum(int *a, int n) {",
            "    int s = 0;",
            "    do {",
            "        s += a[--n];",
            "    } while (n > 0);",
            "    return s;",
            "}",
            "int f(int *a, int n) {",
            "    if (n == 0) return 0;",
            "    return sum(a, n);",
            "}",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        // (The heading names the function: `sum`'s body has more of the
        // instructions, but isn't `f`'s.)
        let dec = "// f at 0x10\nint f(int* a, int n)\n{\n    if (n == 0) {\n        return 0;\n    }\n    do {\n        s += a[--n];\n    } while (n > 0);\n    return s;\n}\n";
        let smap = [
            (0x10, 0, 9),
            (0x18, 0, 2),
            (0x20, 0, 4),
            (0x28, 0, 5),
            (0x30, 0, 10),
        ];
        let dmap = [(0x10, 4), (0x18, 7), (0x20, 8), (0x28, 9), (0x30, 10)];
        let s = compare(&smap, &source, 1, dec, &dmap, &[]);
        assert_eq!((s.inlined_loops, s.inlined_branches), (1, 0), "{s:?}");
        assert_eq!((s.source_loops, s.decompiled_loops), (1, 1));
        assert_eq!((s.source_branches, s.decompiled_branches), (1, 1));
    }

    #[test]
    fn argument_counts() {
        assert_eq!(args_of("    x = f(a, g(b, c), \"x,y\");", "f"), Some(3));
        assert_eq!(args_of("    f();", "f"), Some(0));
        assert_eq!(
            args_of("    if (gzclose(a2, a2, rdx) != 0) {", "gzclose"),
            Some(3)
        );
        assert_eq!(args_of("    xf(1); f(2, 3);", "f"), Some(2));
    }

    #[test]
    fn raw_through_numbers() {
        let ints = integer_vars(&["    int64_t rbx;", "    char* p;", "    uint8_t al;"]);
        assert_eq!(ints, ["rbx", "al"]);
        assert!(through_number("    *(int8_t*)rbx = 0;", &ints));
        assert!(through_number("    x = ((int32_t*)rbx)[2];", &ints));
        assert!(!through_number("    *p = 0;", &ints));
        assert!(!through_number("    x = (int64_t)rbx;", &ints));
        assert!(register_merge("    return rax & -256 | 1;"));
        assert!(!register_merge("    x = y & 255;"));
    }

    #[test]
    fn raw_lines() {
        assert!(raw_line("    *(int64_t*)&b.wingspan = 0x403e000000000000;"));
        assert!(raw_line("    b.x = 0x403e000000000000;"));
        assert!(raw_line("    *(int32_t*)((char*)&b + 36) = 2;"));
        assert!(raw_line(
            "    xmm1 = _mm_unpacklo_epi64(__bits_double(&r), x);"
        ));
        assert!(raw_line("    *(int32_t*)0x4014 = eax;"));
        assert!(!raw_line("    b.wingspan = 30.0;"));
        assert!(!raw_line("    p = 0x1400021e0;"));
        assert!(!raw_line("    h = h * 0x100000001b3;"));
        assert!(!raw_line("    k = 0xcbf29ce484222325;"));
    }
}
