//! Pieces of a function that lie apart from it: cold parts, blocks moved by a
//! linker or an optimizer, and which function a piece belongs to.

use super::*;

/// Find the function's code, lift it, and build the function (blocks
/// linked, nothing else done yet).
/// The `.cold` parts of the function at `start` its code jumps to: their
/// address and code.
pub(super) fn cold_parts(ctx: &Ctx, start: u64, len: u64, d: &x86::Decoded) -> Vec<(u64, Vec<u8>)> {
    let Some(name) = (ctx.name_at)(start) else {
        return Vec::new();
    };
    let mut out: Vec<(u64, Vec<u8>)> = Vec::new();
    for ins in d.insns.values() {
        if !matches!(
            ins.flow_control(),
            iced_x86::FlowControl::ConditionalBranch | iced_x86::FlowControl::UnconditionalBranch
        ) || !matches!(
            ins.op0_kind(),
            iced_x86::OpKind::NearBranch64
                | iced_x86::OpKind::NearBranch32
                | iced_x86::OpKind::NearBranch16
        ) {
            continue;
        }
        let t = ins.near_branch_target();
        if (t >= start && t < start + len) || out.iter().any(|(s, _)| *s == t) {
            continue;
        }
        let Some(n) = (ctx.name_at)(t) else { continue };
        if n != format!("{name}.cold") && !n.starts_with(&format!("{name}.cold.")) {
            continue;
        }
        // Its size: as far as the addresses are still in it.
        let mut size = 0u64;
        let mut step = 0x8000u64;
        while step > 0 {
            if (ctx.inside)(t + size + step).is_some_and(|(m, off)| m == n && off == size + step) {
                size += step;
            } else {
                step /= 2;
            }
        }
        if let Some(b) = (ctx.code_from)(t, (size + 1) as usize) {
            out.push((t, b));
        }
    }
    out
}

/// A frame-setting or guarded entry (`push ebp; mov ebp, esp`, with a
/// hot-patch `mov edi, edi` or `endbr` before it): a real function, not a
/// chunk of another.
pub(super) fn sets_up_frame(b: &[u8]) -> bool {
    let b = b
        .strip_prefix(&[0x8b, 0xff])
        .or_else(|| b.strip_prefix(&[0xf3, 0x0f, 0x1e, 0xfb]))
        .or_else(|| b.strip_prefix(&[0xf3, 0x0f, 0x1e, 0xfa]))
        .unwrap_or(b);
    b.starts_with(&[0x55, 0x8b, 0xec])
        || b.starts_with(&[0x55, 0x89, 0xe5])
        || b.starts_with(&[0x55, 0x48, 0x8b, 0xec])
        || b.starts_with(&[0x55, 0x48, 0x89, 0xe5])
}

/// x86-64 code that starts by saving a callee-saved register (`push r15`,
/// `push rbx`): a function's entry. A chunk runs in its function's frame
/// and saves nothing (in 32-bit code a `push` may be an argument instead).
pub(super) fn saves_registers_x64(b: &[u8]) -> bool {
    let b = b.strip_prefix(&[0xf3, 0x0f, 0x1e, 0xfa]).unwrap_or(b);
    !crate::switches::on("KIRE_TAIL_PUSH_OFF")
        && (matches!(b.first(), Some(0x53 | 0x55)) || matches!(b, [0x41, 0x54..=0x57, ..]))
}

/// Padding between functions (`int3`, `nop`s, zeros), where the code before
/// ends, perhaps after a call that doesn't return but isn't known not to
/// (MSVC's `_invoke_watson`): not a chunk to join.
pub(super) fn is_padding(b: &[u8]) -> bool {
    matches!(b.first(), Some(0xcc | 0x90))
        || b.starts_with(&[0x00, 0x00])
        || b.starts_with(&[0x66, 0x90])
        || b.starts_with(&[0x0f, 0x1f])
        || b.starts_with(&[0x66, 0x0f, 0x1f])
}

/// A name a chunk may have: only its address (`sub_...`), or one given by
/// hand as its function's name and a number (`WinMainCRTStartup_2`, after
/// the function the pieces are of), which says it is a piece, not a
/// function of its own. `parent` is that function's name, when known.
pub(super) fn chunk_name(name: &str, parent: Option<&str>) -> bool {
    if name.starts_with("sub_") {
        return true;
    }
    if crate::switches::on("KIRE_CHUNK_NAMES_OFF") {
        return false;
    }
    let Some((base, n)) = name.rsplit_once('_') else {
        return false;
    };
    !base.is_empty()
        && !n.is_empty()
        && n.bytes().all(|b| b.is_ascii_digit())
        && parent.is_none_or(|p| p == base)
}

/// The entry of the function `f` is a piece of, when `f` is a chunk (never
/// called, named only by its address, no frame of its own) that the piece
/// before it runs into or jumps to, back to a piece that is no chunk (the
/// function's entry). `None` for a function of its own, or when the piece
/// before doesn't lead to it.
pub(super) fn chunk_entry(obj: &Obj, ctx: &Ctx, f: u64) -> Option<u64> {
    if !ctx.reroot
        || crate::switches::on("KIRE_BBT_CHUNKS_OFF")
        || !matches!(obj.arch, Arch::X86 | Arch::X86_64)
    {
        return None;
    }
    const MAX_HOPS: usize = 32;
    let use_pieces = !crate::switches::on("KIRE_PIECES_OFF");
    let mut cur = f;
    let mut root = None;
    let mut seen = crate::hmap::HashSet::default();
    seen.insert(cur);
    for _ in 0..MAX_HOPS {
        if use_pieces
            && let Some(&w) = ctx.pieces.get(&cur)
            && w != cur
        {
            if !seen.insert(w) {
                break;
            }
            cur = w;
            root = Some(cur);
            continue;
        }
        let Some(prev) = chunk_prev_entry(obj, ctx, cur, use_pieces) else {
            break;
        };
        if !seen.insert(prev) {
            break;
        }
        cur = prev;
        root = Some(cur);
    }
    root
}

pub(super) fn chunk_prev_entry(obj: &Obj, ctx: &Ctx, f: u64, use_pieces: bool) -> Option<u64> {
    let called = ctx.called.as_ref()?;
    let is_chunk = |a: u64| -> bool {
        !called(a)
            && (ctx.name_at)(a).is_none_or(|n| chunk_name(&n, None))
            && (ctx.code_from)(a, 16).is_some_and(|h| {
                !sets_up_frame(&h) && !(obj.arch == Arch::X86_64 && saves_registers_x64(&h))
            })
    };
    if !is_chunk(f) {
        return None;
    }
    let bits = if obj.arch == Arch::X86_64 { 64 } else { 32 };
    let mut cur = f;
    for _ in 0..64 {
        let i = ctx.starts.partition_point(|&s| s < cur);
        let prev = *ctx.starts.get(i.checked_sub(1)?)?;
        let len = cur - prev;
        if len == 0 || len > 0x10000 {
            return None;
        }
        let code = (ctx.code_from)(prev, len as usize)?;
        let d = x86::discover(&code, prev, bits, ctx, &[], false);
        let reaches = d.insns.values().any(|ins| {
            let fc = ins.flow_control();
            let falls = matches!(
                fc,
                iced_x86::FlowControl::Next
                    | iced_x86::FlowControl::Call
                    | iced_x86::FlowControl::ConditionalBranch
            ) && ins.next_ip() == cur
                && !(fc == iced_x86::FlowControl::Call && x86::call_noreturn(ins, ctx));
            let jumps = matches!(
                fc,
                iced_x86::FlowControl::ConditionalBranch
                    | iced_x86::FlowControl::UnconditionalBranch
            ) && matches!(
                ins.op0_kind(),
                iced_x86::OpKind::NearBranch64
                    | iced_x86::OpKind::NearBranch32
                    | iced_x86::OpKind::NearBranch16
            ) && ins.near_branch_target() == cur;
            falls || jumps
        });
        if !reaches {
            return None;
        }
        if use_pieces
            && let Some(&w) = ctx.pieces.get(&prev)
            && w != prev
        {
            return Some(prev);
        }
        if !is_chunk(prev) {
            // (Pieces named by hand after their function: after this one.)
            let entry = (ctx.name_at)(prev);
            let mut a = f;
            loop {
                if let Some(n) = (ctx.name_at)(a)
                    && !n.starts_with("sub_")
                    && !chunk_name(&n, entry.as_deref())
                {
                    return None;
                }
                if a == cur {
                    break;
                }
                let i = ctx.starts.partition_point(|&s| s < a);
                a = *ctx.starts.get(i.checked_sub(1)?)?;
            }
            return Some(prev);
        }
        cur = prev;
    }
    None
}

/// The chunks of a basic-block-reordered function (Microsoft's BBT/POGO
/// moves a function's blocks apart, joined by jumps; Office 97 is built
/// this way). A branch target of the code so far that lies outside the
/// function and its parts, is never the target of a direct `call`
/// (`ctx.called`), has only an address for a name (`sub_...`, not a real
/// symbol), and does not set up its own frame is a chunk of this function,
/// not a function it tail-calls. Returns the new chunks (address and
/// code), to add to `parts` and decode again (a chunk may jump to another).
pub(super) fn bbt_parts(
    ctx: &Ctx,
    start: u64,
    len: u64,
    d: &x86::Decoded,
    parts: &[(u64, Vec<u8>)],
) -> Vec<(u64, Vec<u8>)> {
    if crate::switches::on("KIRE_BBT_CHUNKS_OFF") {
        return Vec::new();
    }
    let Some(called) = ctx.called.as_ref() else {
        return Vec::new();
    };
    let in_part = |a: u64| parts.iter().any(|(s, b)| a >= *s && a < s + b.len() as u64);
    let parent = (ctx.name_at)(start);
    let x64 = d
        .insns
        .values()
        .next()
        .is_some_and(|i| i.code_size() == iced_x86::CodeSize::Code64);
    let mut out: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut seen: std::collections::BTreeSet<u64> = Default::default();
    // A function has only so many chunks; stop well before anything runs
    // away (a mis-measured part reaching across the binary).
    let cap = 128usize;
    // Where the code goes outside the function and its parts: the targets
    // of its branches, and where it runs off the end into the next piece
    // (the finder cut a function where a cold chunk jumps back into it).
    let mut targets: Vec<u64> = Vec::new();
    for ins in d.insns.values() {
        let fc = ins.flow_control();
        let near = matches!(
            ins.op0_kind(),
            iced_x86::OpKind::NearBranch64
                | iced_x86::OpKind::NearBranch32
                | iced_x86::OpKind::NearBranch16
        );
        if near
            && matches!(
                fc,
                iced_x86::FlowControl::ConditionalBranch
                    | iced_x86::FlowControl::UnconditionalBranch
            )
        {
            targets.push(ins.near_branch_target());
        }
        // (Not after a call that doesn't return: `exit` ends the code.)
        if matches!(
            fc,
            iced_x86::FlowControl::Next
                | iced_x86::FlowControl::Call
                | iced_x86::FlowControl::ConditionalBranch
        ) && !(fc == iced_x86::FlowControl::Call && x86::call_noreturn(ins, ctx))
            && ctx.bbt_falls
            && !crate::switches::on("KIRE_BBT_FALLTHROUGH_OFF")
        {
            targets.push(ins.next_ip());
        }
    }
    for t in targets {
        if out.len() >= cap {
            break;
        }
        if (t >= start && t < start + len) || in_part(t) || !seen.insert(t) {
            continue;
        }
        if !(ctx.in_image)(t) || !(ctx.is_code)(t) || called(t) {
            continue;
        }
        // Not a function of its own (a real name means a tail call, not a
        // chunk); an auto name (`sub_...`), no name, or one given after
        // this function (`NAME_2`) is a chunk.
        if (ctx.name_at)(t).is_some_and(|n| !chunk_name(&n, parent.as_deref())) {
            continue;
        }
        let Some(head) = (ctx.code_from)(t, 16) else {
            continue;
        };
        if sets_up_frame(&head) || is_padding(&head) || (x64 && saves_registers_x64(&head)) {
            continue;
        }
        // Its extent: up to the next function start (a chunk runs to the
        // function after it), capped so a mis-measure can't reach far.
        let next = ctx.starts.partition_point(|&s| s <= t);
        let end = ctx.starts.get(next).copied().unwrap_or(t + 0x4000);
        let size = (end - t).min(0x4000);
        if size == 0 {
            continue;
        }
        if let Some(b) = (ctx.code_from)(t, size as usize) {
            // (C that compiles: only a piece that comes back into the
            // function, a cold part; code only jumped to may be a function
            // tail-called, which run inline is no longer the call difftest
            // sees: gcc Lua's `sub_1af30`. Change 598.)
            if ctx.chunks_come_back
                && !crate::switches::on("KIRE_COMPILABLE_ANY_CHUNK")
                && !comes_back(&b, t, x64, start, len)
            {
                continue;
            }
            out.push((t, b));
        }
    }
    out
}

/// Whether the code at `t` (its first instructions, to a return or a
/// jump away) branches back into the function at `start`.
pub fn comes_back(b: &[u8], t: u64, x64: bool, start: u64, len: u64) -> bool {
    let mut dec = iced_x86::Decoder::with_ip(if x64 { 64 } else { 32 }, b, t, iced_x86::DecoderOptions::NONE);
    for _ in 0..256 {
        if !dec.can_decode() {
            break;
        }
        let ins = dec.decode();
        let fc = ins.flow_control();
        if matches!(fc, iced_x86::FlowControl::ConditionalBranch | iced_x86::FlowControl::UnconditionalBranch)
            && matches!(ins.op0_kind(), iced_x86::OpKind::NearBranch64 | iced_x86::OpKind::NearBranch32)
        {
            let to = ins.near_branch_target();
            if to >= start && to < start + len {
                return true;
            }
        }
        if matches!(fc, iced_x86::FlowControl::Return | iced_x86::FlowControl::IndirectBranch | iced_x86::FlowControl::Interrupt)
            || ins.is_invalid()
        {
            break;
        }
        if fc == iced_x86::FlowControl::UnconditionalBranch {
            // (Jumping on within the piece: read on; away: done.)
            let to = ins.near_branch_target();
            if to < t || to >= t + b.len() as u64 {
                break;
            }
        }
    }
    false
}
