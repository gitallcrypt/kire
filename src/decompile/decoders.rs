//! Data a function decodes, decoded: a call to a function of the binary
//! given the address of data that isn't text (`unscramble(buf, 0x402000,
//! 13)`), with constants and buffers of its caller's for the rest, is run
//! in the emulator (`emulate`); text that appears in a buffer it was given,
//! or in the data itself (decoded in place), or at the address it returns,
//! is what the call stands for: `// decoded: "Licence check"` above it.
//! Whatever the scheme (XOR, a rolling key, a table, RC4), the program's
//! own code does the decoding.
//!
//! Calls given what their caller works out (a table's entries in a loop,
//! a length another call counts) are run as the caller runs them: the
//! caller from its start to the call, each time it gets there, the
//! arguments as they are then, and the call run on; only calls to a
//! function that reads like a decoder (a loop storing bytes it XORs).
//! Calls that need more (a file, a key from outside, the caller's own
//! arguments) stop, and nothing is said.

use super::Ctx;
use super::emulate::{Arg, Machine};
use super::ir::*;
use super::passes::Func;
use crate::model::Obj;

/// What a call decodes.
#[derive(Clone, Debug)]
pub struct Decoded {
    /// The call's address.
    pub at: u64,
    /// The function called.
    pub by: u64,
    /// The encoded data it was given.
    pub data: u64,
    pub text: String,
}

/// Most calls run in one function, steps each.
const MAX_CALLS: usize = 8;
/// Most times a caller gets to one call (a loop over a table).
const MAX_TIMES: usize = 16;
const MAX_STEPS: u64 = 200_000;

/// Whether `b` reads as text: printable, some letters, four characters or
/// more.
fn text_of(b: &[u8]) -> Option<String> {
    let end = b.iter().position(|&c| c == 0)?;
    let t = &b[..end];
    let printable = t
        .iter()
        .all(|&c| (0x20..0x7f).contains(&c) || matches!(c, b'\t' | b'\n' | b'\r'));
    let letters = t.iter().filter(|c| c.is_ascii_alphabetic()).count();
    (t.len() >= 4 && printable && letters * 2 >= t.len())
        .then(|| String::from_utf8_lossy(t).into_owned())
}

/// Whether `b` reads as UTF-16LE wide text: printable ASCII/Latin-1 code units
/// ending in `0x0000`, at least four characters, at least half letters.
fn wide_text_of(b: &[u8]) -> Option<String> {
    let mut units = Vec::new();
    for &pair in b.as_chunks::<2>().0 {
        let u = u16::from_le_bytes(pair);
        if u == 0 {
            if units.len() < 4 {
                return None;
            }
            let printable = units.iter().all(|&c| {
                (0x20..0x7f).contains(&c) || matches!(c, 0x09 | 0x0a | 0x0d)
            });
            let letters = units
                .iter()
                .filter(|&&c| c < 0x80 && (c as u8).is_ascii_alphabetic())
                .count();
            return (printable && letters * 2 >= units.len())
                .then(|| String::from_utf16_lossy(&units));
        }
        units.push(u);
    }
    None
}

/// Whether `t` lies inside a `.vmp*` / unpacked protector section or jumps
/// straight into one (such as `VMProtectDecryptStringA@plt`).
fn target_is_vmp(obj: &Obj, t: u64) -> bool {
    let extra = super::vmir::unpacked_vmp_vmas(obj);
    let in_vmp = |a: u64| {
        obj.sections
            .iter()
            .any(|s| (s.name.starts_with(".vmp") || extra.contains(&s.vma)) && s.contains(a))
    };
    in_vmp(t) || super::vmir::starts_with_vmp_entry(obj, t)
}

/// Up to 256 bytes at `a`, as many as there are (a small section ends
/// sooner).
fn read_some(m: &mut Machine, a: u64) -> Vec<u8> {
    if let Ok(b) = m.read(a, 256) {
        return b;
    }
    let mut out = Vec::new();
    while out.len() < 256 {
        match m.read(a + out.len() as u64, 1) {
            Ok(b) => out.extend(b),
            Err(_) => break,
        }
    }
    out
}

/// `n` bytes of the binary's data at `a` (writable data too).
fn data_bytes(obj: &Obj, a: u64, n: usize) -> Option<Vec<u8>> {
    let s = obj.sections.iter().find(|s| {
        s.contents && !s.code && a >= s.vma && a.checked_add(n as u64).is_some_and(|e| e <= s.vma + s.data.len() as u64)
    })?;
    let off = (a - s.vma) as usize;
    Some(s.data[off..off + n].to_vec())
}

/// The calls of `f` that decode data, by the call's address (and the
/// function called): what each decoded (in order of the arguments it went
/// into, then what it returns).
pub fn decoded(f: &Func, obj: &Obj, ctx: &Ctx, start: u64) -> Vec<Decoded> {
    let mut out = Vec::new();
    if crate::switches::on("KIRE_DECODERS_OFF")
        || !matches!(
            obj.arch,
            crate::model::Arch::X86 | crate::model::Arch::X86_64
        ) && !(obj.arch == crate::model::Arch::Aarch64 && !crate::switches::on("KIRE_DECODERS_AARCH64_OFF"))
    {
        return out;
    }
    // The candidates: a call to code of the binary, its arguments
    // constants, addresses and the caller's stack, one of them data that
    // isn't text (nor a string, nor code).
    let mut sites: Vec<(u64, u64, u64, Vec<Expr>)> = Vec::new();
    // (Calls given more than that: run as the caller runs them, below.)
    let mut computed: Vec<(u64, u64, usize)> = Vec::new();
    for b in &f.blocks {
        for s in &b.stmts {
            let (callee, args) = match &s.kind {
                StmtKind::Call { callee, args, .. } => (callee, args),
                _ => continue,
            };
            let Callee::Addr(t) = callee else { continue };
            if !(ctx.is_code)(*t) || args.is_empty() {
                continue;
            }
            // (A constant widened, AArch64's `mov w2, #13` passed in x2,
            // as the constant.)
            let args: Vec<Expr> = args.iter().map(widened_const).collect();
            let args = &args;
            let vmp_callee = target_is_vmp(obj, *t);
            let simple = args
                .iter()
                .all(|a| matches!(a, Expr::Const(..) | Expr::Global(_) | Expr::StackAddr(_)));
            // (Data: bytes, not zeros (an empty buffer to fill), not text.)
            let encoded = args.iter().find_map(|a| match a {
                Expr::Global(g)
                    if (ctx.in_image)(*g)
                        && !(ctx.is_code)(*g)
                        && (ctx.string_at)(*g).is_none()
                        && (ctx.rodata)(*g, 8)
                            .or_else(|| data_bytes(obj, *g, 8))
                            .is_some_and(|b| b.iter().filter(|c| **c != 0).count() >= 4) =>
                {
                    Some(*g)
                }
                _ => None,
            });
            // Protector string decryptors (`VMProtectDecryptStringA`/`W`): the
            // original string bytes at `g` were wiped to zeros and moved into
            // `.vmp*` keyed by `g`, while `VMENTER`'s full-register push can
            // add phantom trailing `Param(1..)` arguments on the call site.
            let vmp_site = if vmp_callee
                && let Some(first) = args.first()
                && let Expr::Global(g) | Expr::Const(g, _) = first
                && (ctx.in_image)(*g)
                && !(ctx.is_code)(*g)
                && (ctx.string_at)(*g).is_none()
                && args[1..].iter().all(|a| {
                    matches!(
                        a,
                        Expr::Const(..)
                            | Expr::Global(_)
                            | Expr::StackAddr(_)
                            | Expr::Param(..)
                            | Expr::Loc(..)
                    )
                })
            {
                Some(*g)
            } else {
                None
            };
            if simple
                && let Some(data) = encoded
                && let Some(&at) = s.addrs.first()
            {
                sites.push((at, *t, data, args.clone()));
            } else if let Some(data) = vmp_site
                && let Some(&at) = s.addrs.first()
            {
                sites.push((at, *t, data, vec![Expr::Global(data)]));
            } else if !crate::switches::on("KIRE_DECODERS_COMPUTED_OFF")
                && let Some(at) = call_insn(obj, &s.addrs)
            {
                computed.push((at, *t, args.len()));
            }
        }
    }
    sites.truncate(MAX_CALLS);
    let mut like: crate::hmap::HashMap<u64, bool> = Default::default();
    computed.retain(|c| *like.entry(c.1).or_insert_with(|| decoder_like(obj, c.1)));
    computed.truncate(MAX_CALLS.saturating_sub(sites.len()));
    for (at, target, data, args) in sites {
        // (A machine of its own for each: a call decoding in place mustn't
        // see another's work.)
        let Ok(mut m) = Machine::with_libraries(obj, ctx, Vec::new()) else {
            return out;
        };
        let vmp_callee = target_is_vmp(obj, target);
        if vmp_callee {
            let _ = m.link(&Default::default());
            if obj.format_name.starts_with("pe") {
                m.map_headers();
                let _ = m.windows_kernel32();
                let _ = m.windows_blocks();
            } else if obj.is_elf() {
                m.map_segments();
            }
            m.vm_ensure_vmp_init(obj);
            m.max_steps = 2_500_000;
        } else {
            m.max_steps = MAX_STEPS;
        }
        let mut call_args = Vec::new();
        let mut pointers: Vec<(u64, Vec<u8>)> = Vec::new();
        let mut ok = true;
        for a in &args {
            match a {
                Expr::Const(c, w) => {
                    let v = if *w < 8 && (*c >> (*w as u32 * 8 - 1)) & 1 == 1 {
                        (*c | !mask(u64::MAX, *w)) as i64
                    } else {
                        *c as i64
                    };
                    call_args.push(Arg::Int(v));
                }
                Expr::Global(g) => {
                    let before = read_some(&mut m, *g);
                    pointers.push((*g, before));
                    call_args.push(Arg::Int(*g as i64));
                }
                Expr::StackAddr(_) => match m.alloc(4096) {
                    Ok(p) => {
                        pointers.push((p, vec![0; 256]));
                        call_args.push(Arg::Int(p as i64));
                    }
                    Err(_) => ok = false,
                },
                _ => ok = false,
            }
        }
        if !ok {
            continue;
        }
        let r = m.call(target, &call_args);
        if r.stop.is_some() {
            continue;
        }
        let mut found: Vec<String> = Vec::new();
        for (p, before) in &pointers {
            let after = read_some(&mut m, *p);
            let n = after.len().min(before.len());
            if after[..n] == before[..n] {
                continue;
            }
            if let Some(t) = text_of(&after).or_else(|| wide_text_of(&after))
                && !found.contains(&t)
            {
                found.push(t);
            }
        }
        // (What it returns: a pointer to text it made.)
        if found.is_empty()
            && r.ret_int != 0
            && let b = read_some(&mut m, r.ret_int)
            && let Some(t) = text_of(&b).or_else(|| wide_text_of(&b))
        {
            found.push(t);
        }
        // (Not text the call was given: a copy isn't a decoding.)
        let given: Vec<String> = args
            .iter()
            .filter_map(|a| match a {
                Expr::Global(g) => (ctx.string_at)(*g).map(|s| s.0),
                _ => None,
            })
            .collect();
        for t in found {
            if !given.contains(&t) {
                out.push(Decoded {
                    at,
                    by: target,
                    data,
                    text: t,
                });
            }
        }
    }
    for (at, target, nargs) in computed {
        out.extend(run_in_caller(obj, ctx, start, at, target, nargs));
    }
    out
}

/// What a call decodes each time its caller gets to it: the caller run
/// from `start` (its own arguments zeros), paused at the call, the
/// arguments read, the call run on to the next instruction.
fn run_in_caller(
    obj: &Obj,
    ctx: &Ctx,
    start: u64,
    at: u64,
    target: u64,
    nargs: usize,
) -> Vec<Decoded> {
    let mut out: Vec<Decoded> = Vec::new();
    let Some(next) = next_ip(obj, at) else {
        return out;
    };
    let Ok(mut m) = Machine::with_libraries(obj, ctx, Vec::new()) else {
        return out;
    };
    m.max_steps = MAX_STEPS;
    m.lenient = true;
    if m.link(&Default::default()).is_err() {
        return out;
    }
    m.stop_at = Some(at);
    let mut r = m.call(start, &[]);
    let mut times = 0;
    while r.paused == Some(at) && times < MAX_TIMES {
        times += 1;
        let Ok(vals) = m.arg_values(nargs) else {
            break;
        };
        // (What the pointers among them point at, before.)
        let mut before: Vec<(u64, Vec<u8>)> = Vec::new();
        for &v in &vals {
            if v > 0x10000 && m.read(v, 1).is_ok() {
                let b = read_some(&mut m, v);
                before.push((v, b));
            }
        }
        // (The data: an argument in the binary's data, not code.)
        let data = vals
            .iter()
            .copied()
            .find(|&v| (ctx.in_image)(v) && !(ctx.is_code)(v))
            .unwrap_or(0);
        let given: Vec<String> = before.iter().filter_map(|(_, b)| text_of(b)).collect();
        m.stop_at = Some(next);
        r = m.resume(at);
        if r.paused != Some(next) {
            break;
        }
        let mut found: Vec<String> = Vec::new();
        for (p, b) in &before {
            let after = read_some(&mut m, *p);
            let n = after.len().min(b.len());
            if after[..n] != b[..n]
                && let Some(t) = text_of(&after)
                && !found.contains(&t)
            {
                found.push(t);
            }
        }
        let ret = m.int_result();
        if found.is_empty()
            && ret > 0x10000
            && let b = read_some(&mut m, ret)
            && let Some(t) = text_of(&b)
        {
            found.push(t);
        }
        for t in found {
            if !given.contains(&t) && !out.iter().any(|d| d.text == t) {
                out.push(Decoded {
                    at,
                    by: target,
                    data,
                    text: t,
                });
            }
        }
        m.stop_at = Some(at);
        r = m.resume(next);
    }
    out
}

/// A constant zero-extended as the constant: `Zext(Const(13, 4), 4, 8)`
/// as 13 of 8 bytes.
fn widened_const(e: &Expr) -> Expr {
    match e {
        Expr::Zext(inner, _, to) => match &**inner {
            Expr::Const(c, _) => Expr::Const(*c, *to),
            _ => e.clone(),
        },
        _ => e.clone(),
    }
}

/// The call instruction among a statement's instructions (its pushes
/// come before it).
fn call_insn(obj: &Obj, addrs: &[u64]) -> Option<u64> {
    if obj.arch == crate::model::Arch::Aarch64 {
        return addrs.iter().rev().copied().find(|&a| {
            a64_at(obj, a).is_some_and(|i| {
                matches!(i.opcode, yaxpeax_arm::armv8::a64::Opcode::BL | yaxpeax_arm::armv8::a64::Opcode::BLR)
            })
        });
    }
    let bits = if obj.bits64 { 64 } else { 32 };
    addrs.iter().rev().copied().find(|&a| {
        obj.sections
            .iter()
            .find(|s| s.code && a >= s.vma && a < s.vma + s.data.len() as u64)
            .is_some_and(|s| {
                let off = (a - s.vma) as usize;
                let mut dec = iced_x86::Decoder::with_ip(
                    bits,
                    &s.data[off..],
                    a,
                    iced_x86::DecoderOptions::NONE,
                );
                matches!(
                    dec.decode().flow_control(),
                    iced_x86::FlowControl::Call | iced_x86::FlowControl::IndirectCall
                )
            })
    })
}

/// The address after the instruction at `a`.
fn next_ip(obj: &Obj, a: u64) -> Option<u64> {
    let s = obj
        .sections
        .iter()
        .find(|s| s.code && a >= s.vma && a < s.vma + s.data.len() as u64)?;
    // (AArch64: every instruction four bytes.)
    if obj.arch == crate::model::Arch::Aarch64 {
        return a64_at(obj, a).map(|_| a + 4);
    }
    let bits = if obj.bits64 { 64 } else { 32 };
    let off = (a - s.vma) as usize;
    let mut dec =
        iced_x86::Decoder::with_ip(bits, &s.data[off..], a, iced_x86::DecoderOptions::NONE);
    let ins = dec.decode();
    (!ins.is_invalid()).then(|| ins.next_ip())
}

/// The AArch64 instruction at `a` in code.
fn a64_at(obj: &Obj, a: u64) -> Option<yaxpeax_arm::armv8::a64::Instruction> {
    use yaxpeax_arch::{Decoder as _, U8Reader};
    let s = obj
        .sections
        .iter()
        .find(|s| s.code && a >= s.vma && a.checked_add(4).is_some_and(|e| e <= s.vma + s.data.len() as u64))?;
    let off = (a - s.vma) as usize;
    let mut r = U8Reader::new(&s.data[off..off + 4]);
    yaxpeax_arm::armv8::a64::InstDecoder::default().decode(&mut r).ok()
}

/// `decoder_like` for AArch64: a branch back, an `eor` of two different
/// things, a byte stored (`strb`), before the first `ret`.
fn decoder_like_a64(obj: &Obj, t: u64) -> bool {
    use yaxpeax_arm::armv8::a64::{Opcode as O, Operand};
    let (mut back, mut xor, mut byte_store) = (false, false, false);
    for k in 0..400u64 {
        let a = t + 4 * k;
        let Some(i) = a64_at(obj, a) else {
            break;
        };
        match i.opcode {
            O::RET => break,
            O::B | O::Bcc(_) | O::CBZ | O::CBNZ | O::TBZ | O::TBNZ => {
                let target = i.operands.iter().find_map(|o| match o {
                    Operand::PCOffset(off) => Some(a.wrapping_add(*off as u64)),
                    _ => None,
                });
                if target.is_some_and(|x| x <= a && x >= t) {
                    back = true;
                }
            }
            O::EOR => {
                let same = matches!((&i.operands[1], &i.operands[2]),
                    (Operand::Register(_, x), Operand::Register(_, y)) if x == y);
                if !same {
                    xor = true;
                }
            }
            O::STRB => byte_store = true,
            _ => {}
        }
    }
    back && xor && byte_store
}

/// Whether the function at `t` reads like a decoder: before its first
/// return, a loop (a branch back) and an `xor` of two different things,
/// and a byte stored.
fn decoder_like(obj: &Obj, t: u64) -> bool {
    use iced_x86::{FlowControl, Mnemonic, OpKind};
    if obj.arch == crate::model::Arch::Aarch64 {
        return decoder_like_a64(obj, t);
    }
    let Some(s) = obj
        .sections
        .iter()
        .find(|s| s.code && t >= s.vma && t < s.vma + s.data.len() as u64)
    else {
        return false;
    };
    let bits = if obj.bits64 { 64 } else { 32 };
    let off = (t - s.vma) as usize;
    let mut dec =
        iced_x86::Decoder::with_ip(bits, &s.data[off..], t, iced_x86::DecoderOptions::NONE);
    let (mut back, mut xor, mut byte_store) = (false, false, false);
    for _ in 0..400 {
        if !dec.can_decode() {
            break;
        }
        let ins = dec.decode();
        if ins.is_invalid() {
            break;
        }
        match ins.flow_control() {
            FlowControl::Return => break,
            FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch
                if ins.near_branch_target() <= ins.ip() && ins.near_branch_target() >= t =>
            {
                back = true
            }
            _ => {}
        }
        if ins.mnemonic() == Mnemonic::Xor
            && !(ins.op0_kind() == OpKind::Register
                && ins.op1_kind() == OpKind::Register
                && ins.op0_register() == ins.op1_register())
        {
            xor = true;
        }
        if ins.op_count() > 0
            && ins.op0_kind() == OpKind::Memory
            && ins.memory_size().size() == 1
            && matches!(ins.mnemonic(), Mnemonic::Mov | Mnemonic::Xor)
        {
            byte_store = true;
        }
    }
    back && xor && byte_store
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wide_text_of_utf16le() {
        let mut wide = Vec::new();
        for ch in "WideAlphaKey".encode_utf16() {
            wide.extend_from_slice(&ch.to_le_bytes());
        }
        wide.extend_from_slice(&0u16.to_le_bytes());
        assert_eq!(wide_text_of(&wide).as_deref(), Some("WideAlphaKey"));

        // Too short (< 4 UTF-16 code units)
        let short = [b'A', 0, b'B', 0, b'C', 0, 0, 0];
        assert_eq!(wide_text_of(&short), None);

        // Binary garbage without printable letters
        let bin = [0x01, 0x00, 0xff, 0x7f, 0x80, 0x02, 0x00, 0x00];
        assert_eq!(wide_text_of(&bin), None);
    }
}
