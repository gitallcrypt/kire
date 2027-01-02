//! Reads an instruction set's description (`isa/*.isa`) and writes the
//! Rust that decodes and prints its instructions. Run by `build.rs`; a
//! mistake in the description stops the build with its line.
//!
//! The description, line by line (`#` starts a comment):
//!
//! - `levels 1 2 32 32r2`: the ISA levels in order; `@32r2` on an
//!   instruction is "this level and later".
//! - `names gpr zero at v0 ...`: a table of names by number. `$f{0..31}`
//!   is `$f0 $f1 ... $f31`; `-` is a number with no name (a field naming
//!   it doesn't decode).
//! - `field rs names:gpr`: how a field prints: `names:TABLE`, `dec`,
//!   `sdec` (signed by its width), `hex` (`0x1f`), `pre:TEXT` (TEXT and the
//!   number, `$fcc3`), `branch` (pc + 4 + offset * 4, as an address) or
//!   `jump` (the 256 MB region of pc + 4, as an address).
//! - An instruction: `mnemonic operands | pattern [@level] [@delay]
//!   [?condition]` (`@delay`: a branch with a delay slot).
//!   The pattern is 32 bits, most significant first: `0`/`1`, `x` (any),
//!   and fields `name:width`. In the mnemonic and operands, a field's
//!   name prints it; `{expr}` / `{expr:x}` an expression of fields in
//!   decimal / hex; `{f(a,b)}` a helper written by hand
//!   (`helpers::f(out, level, &[a, b])`); `"text"` text as it is. The
//!   condition is a Rust expression of the fields (`rs == rt`). The first
//!   instruction whose pattern, names and condition fit is the one.
//! - After the pattern, `=> semantics`: what the instruction does, for the
//!   decompiler's lifter: statements separated by `;`. `x = e` sets a
//!   register field (`set_gpr(n, e)` for a field of `names:gpr`) or a named
//!   location (`hi = e`: `set_hi(e)`; `fcc(c) = e`: `set_fcc(c, e)`);
//!   `let t = e` names a value; `f(a, b)` alone is a statement of the
//!   lifter's (`call(...)`, `store(...)`). In expressions a register field
//!   reads it (`gpr(n)`), `%field` is its number as it prints (signed,
//!   or a branch's target address), numbers are constants (`imm(n)`),
//!   `+ - * & | ^ << >>` and unary `- ~` are the lifter's `add`, `sub`,
//!   ..., `neg`, `not`, and `f(a, b)` is the lifter's `f`. The words are
//!   the lifter's (`super::Sem`), so the Rust compiler checks them.

use std::collections::HashMap;
use std::fmt::Write as _;

#[derive(Clone)]
enum Format {
    Names(String),
    Dec,
    Sdec,
    Hex,
    Pre(String),
    Branch,
    BranchByte,
    Jump,
}

#[derive(Clone)]
struct Piece {
    word_lo: u32,
    val_lo: u32,
    width: u32,
}

#[derive(Clone)]
struct Field {
    name: String,
    pieces: Vec<Piece>,
    /// Logical width of the field (for contiguous `name:w`, equals `w`; for
    /// sliced fields `name[hi:lo]`, equals `max(hi) + 1`).
    width: u32,
}

enum Seg {
    Lit(String),
    Field(String),
    Expr(String, bool),
    Call(String, Vec<String>),
}

struct Insn {
    line: usize,
    mnemonic: Vec<Seg>,
    operands: Vec<Seg>,
    mask: u32,
    value: u32,
    level: usize,
    /// `@=level`: match only this exact level (not `level >= N`).
    exact_level: bool,
    fields: Vec<Field>,
    cond: Option<String>,
    /// `@delay`: a branch or jump with a delay slot.
    delay: bool,
    /// What it does, as Rust (the body of its arm in `lift`).
    sem: Option<String>,
}

struct Desc {
    width: u32,
    dispatch_hi: u32,
    dispatch_lo: u32,
    pc_bias: u64,
    module: String,
    levels: Vec<String>,
    names: HashMap<String, Vec<String>>,
    formats: HashMap<String, Format>,
    insns: Vec<Insn>,
}

fn err(line: usize, msg: impl std::fmt::Display) -> String {
    format!("line {line}: {msg}")
}

/// `$f{0..31}` → `$f0 ... $f31`.
fn expand(word: &str, line: usize) -> Result<Vec<String>, String> {
    let (Some(a), Some(b)) = (word.find('{'), word.find('}')) else {
        return Ok(vec![word.to_string()]);
    };
    let inner = &word[a + 1..b];
    let (lo, hi) = inner
        .split_once("..")
        .ok_or_else(|| err(line, format!("`{word}`: expected {{A..B}}")))?;
    let (lo, hi): (u32, u32) = (
        lo.parse().map_err(|_| err(line, format!("`{word}`")))?,
        hi.parse().map_err(|_| err(line, format!("`{word}`")))?,
    );
    Ok((lo..=hi)
        .map(|n| format!("{}{n}{}", &word[..a], &word[b + 1..]))
        .collect())
}

fn is_ident(s: &str) -> bool {
    let mut c = s.chars();
    matches!(c.next(), Some(ch) if ch.is_ascii_alphabetic() || ch == '_')
        && c.all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
}

/// An expression of fields as Rust, each field `(f_NAME as i64)`; only
/// numbers, fields, and C's operators.
fn expr(src: &str, fields: &[Field], line: usize) -> Result<String, String> {
    let mut out = String::new();
    let b = src.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let c = b[i] as char;
        if c.is_ascii_whitespace() {
            i += 1;
        } else if c.is_ascii_alphabetic() || c == '_' {
            let s = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            let id = &src[s..i];
            if !fields.iter().any(|f| f.name == id) {
                return Err(err(
                    line,
                    format!("`{id}` is not a field of this instruction"),
                ));
            }
            let _ = write!(out, "(f_{id} as i64)");
        } else if c.is_ascii_digit() {
            let s = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric()) {
                i += 1;
            }
            let _ = write!(out, "{}i64", &src[s..i]);
        } else if "+-*/%&|^!<>=()".contains(c) {
            out.push(' ');
            out.push(c);
            i += 1;
        } else {
            return Err(err(line, format!("`{c}` in `{src}`")));
        }
    }
    // (Two-character operators were split by the spaces: join them.)
    for (from, to) in [
        (" = =", " =="),
        (" ! =", " !="),
        (" < =", " <="),
        (" > =", " >="),
        (" & &", " &&"),
        (" | |", " ||"),
        (" < <", " <<"),
        (" > >", " >>"),
    ] {
        out = out.replace(from, to);
    }
    Ok(out)
}

fn template(
    src: &str,
    fields: &[Field],
    d: &Desc,
    line: usize,
    mnemonic: bool,
) -> Result<Vec<Seg>, String> {
    let mut segs = Vec::new();
    let b = src.as_bytes();
    let mut i = 0;
    let mut lit = String::new();
    let flush = |lit: &mut String, segs: &mut Vec<Seg>| {
        if !lit.is_empty() {
            segs.push(Seg::Lit(std::mem::take(lit)));
        }
    };
    while i < b.len() {
        let c = b[i] as char;
        if c == '"' {
            let end = src[i + 1..]
                .find('"')
                .ok_or_else(|| err(line, "`\"` not closed"))?;
            lit.push_str(&src[i + 1..i + 1 + end]);
            i += end + 2;
        } else if c == '{' {
            let end = src[i..]
                .find('}')
                .ok_or_else(|| err(line, "`{` not closed"))?;
            let inner = &src[i + 1..i + end];
            i += end + 1;
            flush(&mut lit, &mut segs);
            if fields.iter().any(|f| f.name == inner) {
                if !d.formats.contains_key(inner) {
                    return Err(err(line, format!("field `{inner}` has no format")));
                }
                segs.push(Seg::Field(inner.to_string()));
            } else if let Some(p) = inner.find('(')
                && is_ident(&inner[..p])
                && inner.ends_with(')')
            {
                let args = inner[p + 1..inner.len() - 1]
                    .split(',')
                    .map(|a| expr(a, fields, line))
                    .collect::<Result<Vec<_>, _>>()?;
                segs.push(Seg::Call(inner[..p].to_string(), args));
            } else {
                let (e, hex) = match inner.strip_suffix(":x") {
                    Some(e) => (e, true),
                    None => (inner.strip_suffix(":d").unwrap_or(inner), false),
                };
                segs.push(Seg::Expr(expr(e, fields, line)?, hex));
            }
        } else if c.is_ascii_alphabetic() || c == '_' {
            let s = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            let id = &src[s..i];
            if fields.iter().any(|f| f.name == id) {
                if !d.formats.contains_key(id) {
                    return Err(err(
                        line,
                        format!("field `{id}` has no format (`field {id} ...`)"),
                    ));
                }
                flush(&mut lit, &mut segs);
                segs.push(Seg::Field(id.to_string()));
            } else if mnemonic {
                // (A mnemonic's own letters.)
                lit.push_str(id);
            } else {
                return Err(err(
                    line,
                    format!("`{id}` is not a field (text goes in quotes)"),
                ));
            }
        } else {
            lit.push(c);
            i += 1;
        }
    }
    flush(&mut lit, &mut segs);
    Ok(segs)
}

fn parse(src: &str) -> Result<Desc, String> {
    let mut d = Desc {
        width: 32,
        dispatch_hi: 31,
        dispatch_lo: 26,
        pc_bias: 4,
        module: "generated".to_string(),
        levels: Vec::new(),
        names: HashMap::new(),
        formats: HashMap::new(),
        insns: Vec::new(),
    };
    for (n, raw) in src.lines().enumerate() {
        let line = n + 1;
        let text = raw.split('#').next().unwrap_or("").trim();
        let (text, sem_src) = match text.split_once(" => ") {
            Some((t, s)) => (t.trim(), Some(s.trim())),
            None => (text, None),
        };
        if text.is_empty() {
            continue;
        }
        let mut words = text.split_whitespace();
        let first = words.next().unwrap();
        if !text.contains('|') {
            match first {
                "width" => {
                    let w: u32 = words
                        .next()
                        .ok_or_else(|| err(line, "`width 16` or `width 32`"))?
                        .parse()
                        .map_err(|_| err(line, "bad width"))?;
                    if w != 16 && w != 32 {
                        return Err(err(line, "width must be 16 or 32"));
                    }
                    d.width = w;
                    if w == 16 && d.dispatch_hi >= 16 {
                        d.dispatch_hi = 1;
                        d.dispatch_lo = 0;
                    }
                }
                "dispatch" => {
                    let spec = words
                        .next()
                        .ok_or_else(|| err(line, "`dispatch HI:LO`"))?;
                    let (h, l) = spec
                        .split_once(':')
                        .ok_or_else(|| err(line, "`dispatch HI:LO`"))?;
                    let hi: u32 = h.parse().map_err(|_| err(line, "bad dispatch hi"))?;
                    let lo: u32 = l.parse().map_err(|_| err(line, "bad dispatch lo"))?;
                    if hi < lo || hi >= d.width || hi - lo + 1 > 8 {
                        return Err(err(line, "invalid dispatch range"));
                    }
                    d.dispatch_hi = hi;
                    d.dispatch_lo = lo;
                }
                "pc_bias" => {
                    d.pc_bias = words
                        .next()
                        .ok_or_else(|| err(line, "`pc_bias N`"))?
                        .parse()
                        .map_err(|_| err(line, "bad pc_bias"))?;
                }
                "module" => {
                    let m = words.next().ok_or_else(|| err(line, "`module NAME`"))?;
                    if !is_ident(m) {
                        return Err(err(line, format!("invalid module `{m}`")));
                    }
                    d.module = m.to_string();
                }
                "levels" => d.levels = words.map(str::to_string).collect(),
                "names" => {
                    let name = words
                        .next()
                        .ok_or_else(|| err(line, "names without a name"))?;
                    let mut v = Vec::new();
                    for w in words {
                        for item in expand(w, line)? {
                            // `s0/fp` prints as `s0` (matching `isa_asm.rs` aliases).
                            let primary = item.split('/').next().unwrap_or(&item);
                            v.push(primary.to_string());
                        }
                    }
                    if d.names.insert(name.to_string(), v).is_some() {
                        return Err(err(line, format!("names `{name}` twice")));
                    }
                }
                "field" => {
                    let (Some(name), Some(f)) = (words.next(), words.next()) else {
                        return Err(err(line, "`field NAME FORMAT`"));
                    };
                    let f = match f {
                        "dec" => Format::Dec,
                        "sdec" => Format::Sdec,
                        "hex" => Format::Hex,
                        "branch" => Format::Branch,
                        "branch_byte" => Format::BranchByte,
                        "jump" => Format::Jump,
                        _ => match f.split_once(':') {
                            Some(("names", t)) => {
                                if !d.names.contains_key(t) {
                                    return Err(err(line, format!("no names `{t}` (yet)")));
                                }
                                Format::Names(t.to_string())
                            }
                            Some(("pre", t)) => Format::Pre(t.to_string()),
                            _ => return Err(err(line, format!("format `{f}`"))),
                        },
                    };
                    d.formats.insert(name.to_string(), f);
                }
                _ => return Err(err(line, format!("`{first}`?"))),
            }
            continue;
        }
        let (left, right) = text.split_once('|').unwrap();
        let left = left.trim();
        let (mn, ops) = match left.split_once(char::is_whitespace) {
            Some((m, o)) => (m, o.trim()),
            None => (left, ""),
        };
        let (pat, cond) = match right.split_once('?') {
            Some((p, c)) => (p, Some(c.trim())),
            None => (right, None),
        };
        let mut bits = 0u32;
        let (mut mask, mut value) = (0u32, 0u32);
        let mut fields: Vec<Field> = Vec::new();
        let mut level = 0;
        let mut exact_level = false;
        let mut delay = false;
        let mut pieces = Vec::new();
        for tok in pat.split_whitespace() {
            if tok == "@delay" {
                delay = true;
                continue;
            }
            if let Some(l) = tok.strip_prefix("@=") {
                level = d
                    .levels
                    .iter()
                    .position(|x| x == l)
                    .ok_or_else(|| err(line, format!("no level `{l}`")))?;
                exact_level = true;
                continue;
            }
            if let Some(l) = tok.strip_prefix('@') {
                level = d
                    .levels
                    .iter()
                    .position(|x| x == l)
                    .ok_or_else(|| err(line, format!("no level `{l}`")))?;
                continue;
            }
            pieces.push(tok);
        }
        for tok in &pieces {
            if let Some(brack) = tok.find('[')
                && tok.ends_with(']')
            {
                let name = &tok[..brack];
                let range = &tok[brack + 1..tok.len() - 1];
                let (hi, lo): (u32, u32) = if let Some((h, l)) = range.split_once(':') {
                    (
                        h.parse().map_err(|_| err(line, format!("`{tok}`")))?,
                        l.parse().map_err(|_| err(line, format!("`{tok}`")))?,
                    )
                } else {
                    let b: u32 = range.parse().map_err(|_| err(line, format!("`{tok}`")))?;
                    (b, b)
                };
                if !is_ident(name) || hi < lo || hi >= 32 {
                    return Err(err(line, format!("`{tok}`")));
                }
                let w = hi - lo + 1;
                bits += w;
                if bits > d.width {
                    return Err(err(line, format!("more than {} bits", d.width)));
                }
                let piece = Piece {
                    word_lo: d.width - bits,
                    val_lo: lo,
                    width: w,
                };
                if let Some(existing) = fields.iter_mut().find(|f| f.name == name) {
                    existing.pieces.push(piece);
                    existing.width = existing.width.max(hi + 1);
                } else {
                    fields.push(Field {
                        name: name.to_string(),
                        pieces: vec![piece],
                        width: hi + 1,
                    });
                }
            } else if let Some((name, w)) = tok.split_once(':') {
                let w: u32 = w.parse().map_err(|_| err(line, format!("`{tok}`")))?;
                if !is_ident(name) || w == 0 {
                    return Err(err(line, format!("`{tok}`")));
                }
                bits += w;
                if bits > d.width {
                    return Err(err(line, format!("more than {} bits", d.width)));
                }
                if fields.iter().any(|f| f.name == name) {
                    return Err(err(line, format!("field `{name}` twice")));
                }
                fields.push(Field {
                    name: name.to_string(),
                    pieces: vec![Piece {
                        word_lo: d.width - bits,
                        val_lo: 0,
                        width: w,
                    }],
                    width: w,
                });
            } else if tok.chars().all(|c| matches!(c, '0' | '1' | 'x')) {
                for c in tok.chars() {
                    bits += 1;
                    if bits > d.width {
                        return Err(err(line, format!("more than {} bits", d.width)));
                    }
                    let bit = 1u32 << (d.width - bits);
                    if c != 'x' {
                        mask |= bit;
                    }
                    if c == '1' {
                        value |= bit;
                    }
                }
            } else {
                return Err(err(line, format!("`{tok}` in the pattern")));
            }
        }
        if bits != d.width {
            return Err(err(
                line,
                format!("the pattern has {bits} bits, not {}", d.width),
            ));
        }
        let cond = match cond {
            Some(c) => Some(expr(c, &fields, line)?),
            None => None,
        };
        let mnemonic = template(mn, &fields, &d, line, true)?;
        let operands = template(ops, &fields, &d, line, false)?;
        d.insns.push(Insn {
            line,
            mnemonic,
            operands,
            mask,
            value,
            level,
            exact_level,
            fields,
            cond,
            delay,
            sem: None,
        });
        if let Some(s) = sem_src {
            let ins = d.insns.last().unwrap();
            let code = semantics(s, &ins.fields, &d, line)?;
            d.insns.last_mut().unwrap().sem = Some(code);
        }
    }
    // Two instructions alike in all (an exact repeat) are a mistake.
    for (i, a) in d.insns.iter().enumerate() {
        for b in &d.insns[..i] {
            if a.mask == b.mask
                && a.value == b.value
                && a.level == b.level
                && a.exact_level == b.exact_level
                && a.cond.is_none()
                && b.cond.is_none()
                && a.fields
                    .iter()
                    .all(|f| !matches!(d.formats.get(&f.name), Some(Format::Names(_))))
            {
                return Err(err(
                    a.line,
                    format!(
                        "never chosen: line {} has the same pattern before it",
                        b.line
                    ),
                ));
            }
        }
    }
    Ok(d)
}

fn emit_segs(out: &mut String, segs: &[Seg], d: &Desc, ins: &Insn) {
    for s in segs {
        match s {
            Seg::Lit(t) => {
                let _ = writeln!(out, "        out.push_str({t:?});");
            }
            Seg::Field(name) => {
                let f = ins.fields.iter().find(|f| &f.name == name).unwrap();
                let v = format!("f_{name}");
                let line = match &d.formats[name] {
                    Format::Names(t) => {
                        format!("out.push_str(NAMES_{}[{v} as usize]);", t.to_uppercase())
                    }
                    Format::Dec => format!("let _ = write!(out, \"{{}}\", {v});"),
                    Format::Hex => format!("let _ = write!(out, \"0x{{:x}}\", {v});"),
                    Format::Sdec => format!(
                        "let _ = write!(out, \"{{}}\", (({v} << {s}) as i32) >> {s});",
                        s = 32 - f.width
                    ),
                    Format::Pre(p) => format!("let _ = write!(out, \"{p}{{}}\", {v});"),
                    Format::Branch => format!(
                        "target(out, pc.wrapping_add({}).wrapping_add(((((({v} << {s}) as i32) >> {s}) as i64) << 2) as u64));",
                        d.pc_bias,
                        s = 32 - f.width
                    ),
                    Format::BranchByte => format!(
                        "target(out, pc.wrapping_add({}).wrapping_add((((({v} << {s}) as i32) >> {s}) as i64) as u64));",
                        d.pc_bias,
                        s = 32 - f.width
                    ),
                    Format::Jump => format!(
                        "target(out, (pc.wrapping_add({}) & !0x0fff_ffff) | (({v} as u64) << 2));",
                        d.pc_bias
                    ),
                };
                let _ = writeln!(out, "        {line}");
            }
            Seg::Expr(e, hex) => {
                let _ = if *hex {
                    writeln!(
                        out,
                        "        let _ = write!(out, \"0x{{:x}}\", ({e}) as u32);"
                    )
                } else {
                    writeln!(out, "        let _ = write!(out, \"{{}}\", {e});")
                };
            }
            Seg::Call(name, args) => {
                let args: Vec<String> = args.iter().map(|a| format!("({a}) as u32")).collect();
                let _ = writeln!(
                    out,
                    "        super::helpers::{name}(out, level, &[{}]);",
                    args.join(", ")
                );
            }
        }
    }
}

fn field_lets(out: &mut String, ins: &Insn, indent: &str) {
    for f in &ins.fields {
        let mut parts = Vec::with_capacity(f.pieces.len());
        for p in &f.pieces {
            let m = if p.width == 32 {
                u32::MAX
            } else {
                (1u32 << p.width) - 1
            };
            let base = if p.word_lo == 0 {
                format!("(w & 0x{m:x})")
            } else {
                format!("((w >> {}) & 0x{m:x})", p.word_lo)
            };
            if p.val_lo == 0 {
                parts.push(base);
            } else {
                parts.push(format!("({base} << {})", p.val_lo));
            }
        }
        let _ = writeln!(out, "{indent}let f_{} = {};", f.name, parts.join(" | "));
    }
}

fn emit(d: &Desc) -> String {
    let mut out = String::new();
    out.push_str("// Written by build.rs from the description; not to be edited.\n");
    out.push_str("#[allow(unused_variables, unused_parens, unused_imports, dead_code, clippy::all)]\n");
    let _ = writeln!(
        out,
        "pub mod {} {{\nuse std::fmt::Write as _;\nuse super::target;\n",
        d.module
    );
    let mut names: Vec<_> = d.names.iter().collect();
    names.sort_by_key(|n| n.0.clone());
    for (n, v) in names {
        let items: Vec<String> = v
            .iter()
            .map(|s| {
                if s == "-" {
                    "\"\"".into()
                } else {
                    format!("{s:?}")
                }
            })
            .collect();
        let _ = writeln!(
            out,
            "pub static NAMES_{}: [&str; {}] = [{}];",
            n.to_uppercase(),
            v.len(),
            items.join(", ")
        );
    }
    let _ = writeln!(
        out,
        "\npub const LEVELS: [&str; {}] = {:?};",
        d.levels.len(),
        d.levels
    );
    let _ = writeln!(out, "pub const COUNT: usize = {};\n", d.insns.len());
    // Decoding: by the configured dispatch bitfield (default: top 6 bits for
    // MIPS; low 7 bits for RISC-V), candidates in description order.
    let d_shift = d.dispatch_lo;
    let d_bits = d.dispatch_hi - d.dispatch_lo + 1;
    let d_count = 1u32 << d_bits;
    let d_val_mask = d_count - 1;
    let d_word_mask = d_val_mask << d_shift;
    let d_expr = if d_shift == 0 {
        format!("w & 0x{d_val_mask:x}")
    } else if d.dispatch_hi + 1 == d.width && d.width == 32 {
        format!("w >> {d_shift}")
    } else {
        format!("(w >> {d_shift}) & 0x{d_val_mask:x}")
    };
    out.push_str("/// The instruction `w` is (its line's index), at ISA level `level`.\n");
    let _ = writeln!(
        out,
        "pub fn find(w: u32, level: usize) -> Option<usize> {{\n    match {d_expr} {{"
    );
    for g in 0..d_count {
        let disp_val = g << d_shift;
        let cands: Vec<(usize, &Insn)> = d
            .insns
            .iter()
            .enumerate()
            .filter(|(_, i)| (disp_val ^ i.value) & i.mask & d_word_mask == 0)
            .collect();
        if cands.is_empty() {
            continue;
        }
        let _ = writeln!(out, "        {g} => {{");
        for (k, ins) in cands {
            let mut checks = vec![format!("w & 0x{:08x} == 0x{:08x}", ins.mask, ins.value)];
            if ins.exact_level {
                checks.push(format!("level == {}", ins.level));
            } else if ins.level > 0 {
                checks.push(format!("level >= {}", ins.level));
            }
            let _ = writeln!(out, "            // line {}", ins.line);
            let _ = writeln!(out, "            if {} {{", checks.join(" && "));
            let mut inner = Vec::new();
            for f in &ins.fields {
                if let Some(Format::Names(t)) = d.formats.get(&f.name) {
                    let used = ins
                        .mnemonic
                        .iter()
                        .chain(&ins.operands)
                        .any(|s| matches!(s, Seg::Field(n) if n == &f.name));
                    if used {
                        inner.push(format!(
                            "NAMES_{}.get(f_{} as usize).is_some_and(|n| !n.is_empty())",
                            t.to_uppercase(),
                            f.name
                        ));
                    }
                }
            }
            if let Some(c) = &ins.cond {
                inner.push(format!("({c})"));
            }
            if inner.is_empty() {
                let _ = writeln!(out, "                return Some({k});");
            } else {
                field_lets(&mut out, ins, "                ");
                let _ = writeln!(
                    out,
                    "                if {} {{ return Some({k}); }}",
                    inner.join(" && ")
                );
            }
            out.push_str("            }\n");
        }
        out.push_str("        }\n");
    }
    out.push_str("        _ => {}\n    }\n    None\n}\n\n");
    let delays: Vec<String> = d
        .insns
        .iter()
        .enumerate()
        .filter(|(_, i)| i.delay)
        .map(|(k, _)| k.to_string())
        .collect();
    out.push_str("/// Instruction `id` has a delay slot.\n");
    let _ = writeln!(
        out,
        "pub fn delay(id: usize) -> bool {{\n    matches!(id, {})\n}}\n",
        if delays.is_empty() {
            "usize::MAX".to_string()
        } else {
            delays.join(" | ")
        }
    );
    // Lifting: what each instruction does, in the lifter's words.
    out.push_str("/// What instruction `id` does, said to the lifter `l`; false: no\n");
    out.push_str("/// semantics in the description.\n");
    out.push_str("pub fn lift<L: super::Sem>(id: usize, w: u32, pc: u64, l: &mut L) -> bool {\n    match id {\n");
    for (k, ins) in d.insns.iter().enumerate() {
        let Some(sem) = &ins.sem else { continue };
        let _ = writeln!(out, "    {k} => {{ // line {}", ins.line);
        field_lets(&mut out, ins, "        ");
        out.push_str(sem);
        out.push_str("        true\n    }\n");
    }
    out.push_str("    _ => false,\n    }\n}\n\n");
    // Printing.
    out.push_str("/// Instruction `id` (from `find`) as GNU prints it, at `pc`.\n");
    out.push_str("pub fn text(id: usize, w: u32, pc: u64, level: usize, out: &mut super::Out) {\n    match id {\n");
    for (k, ins) in d.insns.iter().enumerate() {
        let _ = writeln!(out, "    {k} => {{ // line {}", ins.line);
        field_lets(&mut out, ins, "        ");
        emit_segs(&mut out, &ins.mnemonic, d, ins);
        if !ins.operands.is_empty() {
            out.push_str("        out.push('\\t');\n");
            emit_segs(&mut out, &ins.operands, d, ins);
        }
        out.push_str("    }\n");
    }
    out.push_str("    _ => {}\n    }\n}\n}\n");
    out
}

// ---------------------------------------------------------------- semantics

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Id(String),
    Raw(String),
    Num(i64),
    P(&'static str),
}

fn lex(src: &str, line: usize) -> Result<Vec<Tok>, String> {
    let mut out = Vec::new();
    let b = src.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let c = b[i] as char;
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if c.is_ascii_alphabetic() || c == '_' || c == '%' {
            let raw = c == '%';
            let s = if raw { i + 1 } else { i };
            i = s;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            let id = src[s..i].to_string();
            if id.is_empty() {
                return Err(err(line, "`%` without a field"));
            }
            out.push(if raw { Tok::Raw(id) } else { Tok::Id(id) });
            continue;
        }
        if c.is_ascii_digit() {
            let s = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric()) {
                i += 1;
            }
            let t = &src[s..i];
            let v = match t.strip_prefix("0x") {
                Some(h) => i64::from_str_radix(h, 16),
                None => t.parse(),
            }
            .map_err(|_| err(line, format!("number `{t}`")))?;
            out.push(Tok::Num(v));
            continue;
        }
        let two = src.get(i..i + 2).unwrap_or("");
        if let Some(p) = ["<<", ">>"].iter().find(|p| **p == two) {
            out.push(Tok::P(p));
            i += 2;
            continue;
        }
        let one: &'static str = match c {
            '+' => "+",
            '-' => "-",
            '*' => "*",
            '&' => "&",
            '|' => "|",
            '^' => "^",
            '~' => "~",
            '(' => "(",
            ')' => ")",
            ',' => ",",
            '=' => "=",
            ';' => ";",
            _ => return Err(err(line, format!("`{c}` in the semantics"))),
        };
        out.push(Tok::P(one));
        i += 1;
    }
    Ok(out)
}

struct Sem<'a> {
    toks: Vec<Tok>,
    pos: usize,
    fields: &'a [Field],
    d: &'a Desc,
    line: usize,
    out: String,
    temps: usize,
    lets: Vec<String>,
}

impl Sem<'_> {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }
    fn next(&mut self) -> Option<Tok> {
        let t = self.toks.get(self.pos).cloned();
        self.pos += 1;
        t
    }
    fn eat(&mut self, p: &str) -> bool {
        if self.peek()
            == Some(&Tok::P(match p {
                "(" => "(",
                ")" => ")",
                "," => ",",
                "=" => "=",
                ";" => ";",
                _ => return false,
            }))
        {
            self.pos += 1;
            true
        } else {
            false
        }
    }
    fn expect(&mut self, p: &str) -> Result<(), String> {
        if self.eat(p) {
            Ok(())
        } else {
            Err(err(self.line, format!("expected `{p}` in the semantics")))
        }
    }
    fn temp(&mut self, code: String) -> String {
        let t = format!("t{}", self.temps);
        self.temps += 1;
        let _ = writeln!(self.out, "        let {t} = {code};");
        t
    }
    fn field(&self, name: &str) -> Option<&Field> {
        self.fields.iter().find(|f| f.name == name)
    }
    /// A field's number as it prints: signed, or a target address.
    fn raw(&self, name: &str) -> Result<String, String> {
        let f = self.field(name).ok_or_else(|| {
            err(
                self.line,
                format!("`%{name}`: not a field of this instruction"),
            )
        })?;
        let v = format!("f_{name}");
        let s = 32 - f.width;
        Ok(match self.d.formats.get(name) {
            Some(Format::Sdec) => format!("((({v} << {s}) as i32) >> {s}) as i64"),
            Some(Format::Branch) => format!(
                "(pc.wrapping_add({}).wrapping_add(((((({v} << {s}) as i32) >> {s}) as i64) << 2) as u64) & 0xffff_ffff) as i64",
                self.d.pc_bias
            ),
            Some(Format::BranchByte) => format!(
                "pc.wrapping_add({}).wrapping_add((((({v} << {s}) as i32) >> {s}) as i64) as u64) as i64",
                self.d.pc_bias
            ),
            Some(Format::Jump) => {
                format!(
                    "((pc.wrapping_add({}) & !0x0fff_ffff) | (({v} as u64) << 2)) as i64",
                    self.d.pc_bias
                )
            }
            _ => format!("{v} as i64"),
        })
    }
    fn args(&mut self) -> Result<Vec<String>, String> {
        let mut v = Vec::new();
        if self.eat(")") {
            return Ok(v);
        }
        loop {
            v.push(self.expr(0)?);
            if self.eat(")") {
                return Ok(v);
            }
            self.expect(",")?;
        }
    }
    fn atom(&mut self) -> Result<String, String> {
        match self.next() {
            Some(Tok::Num(n)) => Ok(self.temp(format!("l.imm({n})"))),
            Some(Tok::Raw(r)) => {
                let v = self.raw(&r)?;
                Ok(self.temp(format!("l.imm({v})")))
            }
            Some(Tok::P("(")) => {
                let e = self.expr(0)?;
                self.expect(")")?;
                Ok(e)
            }
            Some(Tok::P("-")) => {
                let e = self.unary()?;
                Ok(self.temp(format!("l.neg({e})")))
            }
            Some(Tok::P("~")) => {
                let e = self.unary()?;
                Ok(self.temp(format!("l.not({e})")))
            }
            Some(Tok::Id(id)) => {
                if self.eat("(") {
                    let a = self.args()?;
                    return Ok(self.temp(format!("l.{id}({})", a.join(", "))));
                }
                if self.lets.contains(&id) {
                    return Ok(format!("{id}.clone()"));
                }
                if self.field(&id).is_some() {
                    return match self.d.formats.get(&id) {
                        Some(Format::Names(t)) => Ok(self.temp(format!("l.{t}(f_{id})"))),
                        _ => Err(err(
                            self.line,
                            format!("`{id}`: not a register; its number is `%{id}`"),
                        )),
                    };
                }
                Ok(self.temp(format!("l.get_{id}()")))
            }
            t => Err(err(self.line, format!("{t:?} in the semantics"))),
        }
    }
    fn unary(&mut self) -> Result<String, String> {
        self.atom()
    }
    /// Precedence climbing: `|` < `^` < `&` < `<< >>` < `+ -` < `*`.
    fn expr(&mut self, min: u8) -> Result<String, String> {
        let mut a = self.unary()?;
        loop {
            let (op, prec) = match self.peek() {
                Some(Tok::P("|")) => ("or", 1),
                Some(Tok::P("^")) => ("xor", 2),
                Some(Tok::P("&")) => ("and", 3),
                Some(Tok::P("<<")) => ("shl", 4),
                Some(Tok::P(">>")) => ("shr", 4),
                Some(Tok::P("+")) => ("add", 5),
                Some(Tok::P("-")) => ("sub", 5),
                Some(Tok::P("*")) => ("mul", 6),
                _ => break,
            };
            if prec < min {
                break;
            }
            self.pos += 1;
            let b = self.expr(prec + 1)?;
            a = self.temp(format!("l.{op}({a}, {b})"));
        }
        Ok(a)
    }
    fn statement(&mut self) -> Result<(), String> {
        match self.next() {
            Some(Tok::Id(k)) if k == "let" => {
                let Some(Tok::Id(name)) = self.next() else {
                    return Err(err(self.line, "`let` without a name"));
                };
                self.expect("=")?;
                let e = self.expr(0)?;
                let _ = writeln!(self.out, "        let {name} = {e};");
                self.lets.push(name);
                Ok(())
            }
            Some(Tok::Id(id)) => {
                if self.eat("(") {
                    let a = self.args()?;
                    if self.eat("=") {
                        let e = self.expr(0)?;
                        let mut a = a;
                        a.push(e);
                        let _ = writeln!(self.out, "        l.set_{id}({});", a.join(", "));
                    } else {
                        let _ = writeln!(self.out, "        l.{id}({});", a.join(", "));
                    }
                    return Ok(());
                }
                self.expect("=")?;
                let e = self.expr(0)?;
                if self.field(&id).is_some() {
                    match self.d.formats.get(&id) {
                        Some(Format::Names(t)) => {
                            let _ = writeln!(self.out, "        l.set_{t}(f_{id}, {e});");
                        }
                        _ => return Err(err(self.line, format!("`{id}` is not a register"))),
                    }
                } else {
                    let _ = writeln!(self.out, "        l.set_{id}({e});");
                }
                Ok(())
            }
            t => Err(err(
                self.line,
                format!("a statement can't start with {t:?}"),
            )),
        }
    }
}

/// The semantics `src` as the body of the instruction's arm in `lift`.
fn semantics(src: &str, fields: &[Field], d: &Desc, line: usize) -> Result<String, String> {
    let mut s = Sem {
        toks: lex(src, line)?,
        pos: 0,
        fields,
        d,
        line,
        out: String::new(),
        temps: 0,
        lets: Vec::new(),
    };
    while s.pos < s.toks.len() {
        s.statement()?;
        if s.pos < s.toks.len() {
            s.expect(";")?;
        }
    }
    Ok(s.out)
}

/// The Rust for the description `src`, or what is wrong with it.
pub fn generate(src: &str) -> Result<String, String> {
    let d = parse(src)?;
    Ok(emit(&d))
}
