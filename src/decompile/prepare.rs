//! A function read and lifted, its known parts put in place, before the
//! passes that make it readable (`prepare_with`).

use super::*;

/// Is the instruction at `a` an indirect jump (`jmp rax`, `jmp [table +
/// rax*8]`, AArch64's `br x1`): what a jump table is gone through with?
pub fn is_indirect_jump(obj: &Obj, ctx: &Ctx, a: u64) -> bool {
    match obj.arch {
        Arch::Aarch64 => (ctx.read)(a, 4).is_some_and(|b| {
            let w = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
            // BR, BRAA/BRAB and the like: 1101011 0?00 11111 0000?? Rn ...
            w & 0xfefff800 == 0xd61f0000 || w & 0xfefff800 == 0xd61f0800
        }),
        Arch::RiscV32 | Arch::RiscV64 => (ctx.read)(a, 4).is_some_and(|b| {
            let lo16 = u16::from_le_bytes([b[0], b[1]]);
            if lo16 & 3 != 3 {
                // c.jr rs1 (not c.jr ra == ret): 100 0 rs1(5) 00000 10
                lo16 & 0xf07f == 0x8002 && lo16 != 0x8082 && lo16 != 0x8002
            } else {
                let w = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                // jalr zero, 0(rs1) (not ret)
                w & 0x0000_7fff == 0x0000_0067 && w != 0x0000_8067
            }
        }),
        Arch::X86_64 | Arch::X86 => (ctx.read)(a, 15).is_some_and(|b| {
            let bits = if obj.arch == Arch::X86 { 32 } else { 64 };
            let ins =
                iced_x86::Decoder::with_ip(bits, &b, a, iced_x86::DecoderOptions::NONE).decode();
            ins.flow_control() == iced_x86::FlowControl::IndirectBranch
        }),
        _ => false,
    }
}

pub(super) fn prepare(obj: &Obj, ctx: &Ctx, start: u64, size: u64) -> Result<(passes::Func, u32), String> {
    prepare_with(obj, ctx, start, size, false)
}

/// `prepare`; `raw`: keep the checks compilers add (the stack
/// protector's, Go's stack check), for the graph of the machine code.
pub(super) fn prepare_with(
    obj: &Obj,
    ctx: &Ctx,
    start: u64,
    size: u64,
    raw: bool,
) -> Result<(passes::Func, u32), String> {
    let (bits, conv) = match obj.arch {
        Arch::X86_64 if ctx.go_abi => (64, Conv::GoAmd64),
        Arch::X86_64 => {
            let pe = obj.format_name.starts_with("pe") || obj.format_name.starts_with("pei");
            (64, if pe { Conv::Win64 } else { Conv::SysV })
        }
        Arch::X86 if obj.is_16bit() => (16, Conv::Cdecl32),
        Arch::X86 => (32, Conv::Cdecl32),
        Arch::Aarch64 if ctx.go_abi => (64, Conv::GoArm64),
        Arch::Aarch64 => (64, Conv::Aapcs64),
        Arch::Arm => (32, Conv::Aapcs32),
        Arch::Mips => (32, Conv::O32),
        Arch::RiscV32 => (32, Conv::RiscV32),
        Arch::RiscV64 => (64, Conv::RiscV64),
        _ => {
            return Err(format!(
                "decompiling {} code isn't supported yet",
                obj.arch_name
            ));
        }
    };
    let sec = obj
        .sections
        .iter()
        .find(|s| s.code && start >= s.vma && start < s.vma + s.data.len() as u64)
        .ok_or_else(|| format!("{start:#x} is not in a code section"))?;
    let off = (start - sec.vma) as usize;
    let max = if size == 0 { 0x10000 } else { size as usize };
    let code = &sec.data[off..sec.data.len().min(off + max)];
    simplify::FULL.with(|f| f.set((bits / 8) as u8));
    simplify::BIG_ENDIAN.with(|b| {
        b.set(
            obj.file
                .as_ref()
                .is_some_and(|f| !object::Object::is_little_endian(f)),
        )
    });
    let arm = matches!(conv, Conv::Aapcs64 | Conv::GoArm64);
    let arm32 = conv == Conv::Aapcs32;
    let mips = conv == Conv::O32;
    let riscv = matches!(conv, Conv::RiscV32 | Conv::RiscV64);
    // (32-bit ARM: the state from the symbols; a stripped program's
    // guessed from its code.)
    let arm32_thumb = arm32
        && (ctx.thumb)(start).unwrap_or_else(|| arm32::guess_thumb(code, start));
    simplify::VEC_BASE.with(|v| {
        v.set(if arm {
            arm64::V0
        } else if arm32 {
            arm32::D0
        } else if mips {
            mips::D0
        } else if riscv {
            riscv::F0
        } else {
            x86::XMM0
        })
    });

    // The unwind data knows where a function ends (sizes from debug
    // information may include its funclets).
    let mut code = code;
    // (And past a size that stops short of it: a Mach-O function's size
    // to its first return, its landing pads after it.)
    if let Some(e) = ctx.eh.find_start(start)
        && e.end > start + code.len() as u64
        && !crate::switches::on("KIRE_EH_END_OFF")
    {
        code = &sec.data[off..sec.data.len().min(off + (e.end - start) as usize)];
    }
    if let Some(e) = ctx.eh.find_start(start)
        && e.end > start
        && ((e.end - start) as usize) < code.len()
    {
        // Parts of it with unwind data of their own right after it (ARM64
        // and x64 fragments; not funclets) are more of it.
        let mut stop = e.end;
        while let Some(n) = ctx
            .eh
            .at_start(stop)
            .iter()
            .find(|x| x.end > x.start && x.parent.is_none())
            && ((n.end - start) as usize) <= code.len()
        {
            stop = n.end;
        }
        // Up to its first funclet; with none in its size, all of it (x64
        // fragments with chained unwind data, not listed here: the rest
        // after a save shrink-wrapped into the middle).
        let end = start + code.len() as u64;
        let funclet = ctx
            .eh
            .children(start)
            .into_iter()
            .filter(|x| x.start >= e.end && x.start < end)
            .map(|x| x.start)
            .min();
        if let Some(f) = funclet {
            stop = stop.max(e.end).min(f);
            code = &code[..(stop.max(e.end) - start) as usize];
        } else if !ctx.eh.starts_in(stop, end).is_empty() {
            code = &code[..(stop - start) as usize];
        }
    }
    // Landing pads and handlers in the function: entries of their own.
    let end = start + code.len() as u64;
    let names = |a: u64| (ctx.name_at)(a);
    let entries = ctx.eh.entries(start, end, &names);
    // Where the function goes on after a catch, when the tables say
    // (FuncInfo4): reached from the runtime, with the stack as at the
    // protected code (the establisher frame).
    let resumes: Vec<(u64, u64)> = ctx
        .eh
        .at_start(start)
        .iter()
        .flat_map(|e| e.regions.iter())
        .flat_map(|r| {
            r.actions.iter().flat_map(move |a| match a {
                crate::eh::Action::Catch { conts, .. } => {
                    conts.iter().map(|&c| (c, r.begin)).collect::<Vec<_>>()
                }
                _ => Vec::new(),
            })
        })
        .chain(fh3_resumes(obj, ctx, start, end))
        .filter(|&(c, _)| c > start && c < end)
        .collect();
    // (32-bit MSVC: catch and `__except` blocks run with the stack the
    // prologue left, which it keeps for them.)
    let (entries, resumes) = match eh32(obj, ctx, start).and_then(|_| eh32_saved_sp(obj, start)) {
        Some(sp) => (
            entries
                .into_iter()
                .map(|(a, n, _)| (a, n, sp))
                .collect::<Vec<_>>(),
            resumes
                .into_iter()
                .map(|(a, _)| (a, sp))
                .collect::<Vec<_>>(),
        ),
        None => (entries, resumes),
    };
    let roots: Vec<u64> = entries
        .iter()
        .map(|e| e.0)
        .chain(resumes.iter().map(|r| r.0))
        .collect();
    let pad_regs = match conv {
        Conv::SysV => " (rax: the exception, edx: the selector)",
        Conv::Aapcs64 | Conv::GoArm64 => " (x0: the exception, w1: the selector)",
        _ => "",
    };
    let fill = size != 0;
    // Instruction starts, to place protected ranges on instructions.
    let starts: Vec<u64>;
    let notes: Vec<String>;
    let jump_tables: Vec<(u64, TableSize, usize)>;
    let mut blocks = if riscv {
        let info = ctx
            .riscv
            .as_deref()
            .cloned()
            .unwrap_or_else(|| riscv::info(obj));
        let d = riscv::discover(code, start, ctx, &info, &roots);
        if d.insns.is_empty() {
            return Err(format!("no code at {start:#x}"));
        }
        starts = d.insns.keys().copied().collect();
        notes = table_notes(&d.sizes);
        jump_tables = table_list(&d.sizes);
        riscv::lift(&d, ctx, &info, start)
    } else if mips {
        let Some(info) = ctx.mips.as_deref() else {
            return Err("a MIPS program whose ISA level isn't decoded".into());
        };
        let d = mips::discover(code, start, ctx, info, &roots);
        if d.insns.is_empty() {
            return Err(format!("no code at {start:#x}"));
        }
        starts = d.insns.keys().copied().collect();
        notes = table_notes(&d.sizes);
        jump_tables = table_list(&d.sizes);
        mips::lift(&d, ctx, info, start)
    } else if arm32 {
        // (Not filling in what nothing reaches: in 32-bit ARM code that
        // is mostly literal pools, data.)
        let d = arm32::discover(code, start, arm32_thumb, ctx, &roots, false);
        if d.insns.is_empty() {
            return Err(format!("no code at {start:#x}"));
        }
        starts = d.insns.keys().copied().collect();
        notes = table_notes(&d.sizes);
        jump_tables = table_list(&d.sizes);
        arm32::lift(&d, ctx)
    } else if arm {
        let d = arm64::discover(code, start, ctx, &roots, fill);
        if d.insns.is_empty() {
            return Err(format!("no code at {start:#x}"));
        }
        starts = d.insns.keys().copied().collect();
        notes = table_notes(&d.sizes);
        jump_tables = table_list(&d.sizes);
        arm64::lift(&d, ctx)
    } else {
        let mut d = x86::discover(code, start, bits, ctx, &roots, fill);
        // GCC's `f.cold`: the rarely taken paths of f, jumped to and back
        // from; part of it, not a function it calls. And a
        // basic-block-reordered function's other chunks (Office 97 built
        // with BBT/POGO): jumped to, never called, part of the same frame.
        let mut parts = cold_parts(ctx, start, code.len() as u64, &d);
        if !parts.is_empty() {
            d = x86::discover_with(code, start, bits, ctx, &roots, fill, &parts);
        }
        loop {
            let more = bbt_parts(ctx, start, code.len() as u64, &d, &parts);
            if more.is_empty() {
                break;
            }
            parts.extend(more);
            d = x86::discover_with(code, start, bits, ctx, &roots, fill, &parts);
        }
        // (A catch's continuation in the middle of code already read: a
        // block starts there.)
        for &(c, _) in &resumes {
            if d.insns.contains_key(&c) {
                d.leaders.insert(c);
            }
        }
        if d.insns.is_empty() {
            return Err(format!("no code at {start:#x}"));
        }
        // Bytes that aren't code (encrypted, data), or more code than one
        // function is worth: said so, not a long wait for C of no use —
        // unless `start` is a VM-protected entry stub whose inline bytecode
        // after `call vm_enter` was misread as junk instructions.
        let junk = x86::not_worth_it(&d);
        let vm_entry = !raw && vmir::starts_with_vmp_entry(obj, start);
        if let Some(ref why) = junk
            && (raw || (d.insns.len() > 256 && !vm_entry))
        {
            return Err(why.clone());
        }
        starts = d.insns.keys().copied().collect();
        let mut n = table_notes(&d.sizes);
        if x86::has_dynamic_probes(&d) {
            n.push(
                "stack clash protection's probes of memory taken at run time left out: added by the compiler"
                    .into(),
            );
        }
        let mut lifted_blocks = x86::lift(&d, bits, conv, ctx).0;
        let mut devirt = false;
        if !raw
            && vmir::is_vm_candidate(obj, start, &lifted_blocks)
            && let Some((vm_blocks, vm_note)) = vmir::try_lift_vm(obj, ctx, start, bits, conv)
        {
            n.push(vm_note);
            lifted_blocks = vm_blocks;
            devirt = true;
        }
        if !devirt && let Some(why) = junk {
            return Err(why);
        }
        notes = n;
        jump_tables = table_list(&d.sizes);
        lifted_blocks
    };
    // (The dispatch's target: x64 rax, ARM64 x15; 32-bit x86 has none.)
    let target_reg = if mips || arm32 || riscv {
        None
    } else if arm {
        Some(15)
    } else {
        (bits == 64).then_some(x86::RAX)
    };
    guard_calls(&mut blocks, ctx.guard_ptrs, target_reg);
    // MSVC's tables start a range after the call's first byte (they
    // look up return addresses): the instruction it starts in.
    let snap = |a: u64| -> u64 {
        let i = starts.partition_point(|&s| s <= a);
        i.checked_sub(1).map(|i| starts[i]).unwrap_or(a)
    };
    let (_, arg_regs) = call_regs(conv);
    let preserved: Vec<u8> = match conv {
        Conv::SysV => vec![x86::RBX, x86::RBP, 12, 13, 14, 15],
        // (And xmm6-xmm15, saved 16 bytes at a time: what a callee does
        // with them doesn't change them for its callers, `math_atan`'s
        // first number kept in xmm6 across `luaL_optnumber`.)
        Conv::Win64 => [x86::RBX, x86::RBP, x86::RSI, x86::RDI, 12, 13, 14, 15]
            .into_iter()
            .chain((6..16).map(|i| x86::XMM0 + i))
            .collect(),
        Conv::Cdecl32 => vec![x86::RBX, x86::RBP, x86::RSI, x86::RDI],
        // The frame pointer, the goroutine (r14) and the GOT (r15).
        Conv::GoAmd64 => vec![x86::RBP, 14, 15],
        // x19..x28, the frame pointer and the link register (saved by the
        // prologue), and d8-d15 (the same on ARM64: `math_atan`'s first
        // number in d8 across `luaL_optnumber`).
        Conv::Aapcs64 => (19..=30).chain((8..16).map(|i| arm64::V0 + i)).collect(),
        // x28 (g), x29 (fp), x30 (lr).
        Conv::GoArm64 => vec![28, 29, 30],
        // r4-r11 and lr (saved by the prologue), d8-d15 and the singles
        // in them.
        Conv::Aapcs32 => (4..=11)
            .chain([arm32::LR])
            .chain((8..16).map(|i| arm32::D0 + i))
            .chain((16..32).map(|i| arm32::S0 + i))
            .collect(),
        // s0-s7, fp, ra (saved by the prologue), $gp, and $f20-$f31.
        Conv::O32 => (16..=23)
            .chain([mips::GP, mips::FP, mips::RA])
            .chain((20..32).map(|i| mips::F0 + i))
            .chain((10..16).map(|i| mips::D0 + i))
            .collect(),
        // s0/fp, s1, s2-s11, ra, gp, tp, and fs0-fs11.
        Conv::RiscV32 | Conv::RiscV64 => [riscv::RA, riscv::GP, riscv::TP, riscv::FP, 9]
            .into_iter()
            .chain(18..=27)
            .chain([riscv::F0 + 8, riscv::F0 + 9])
            .chain((18..=27).map(|i| riscv::F0 + i))
            .collect(),
    };
    let mut f = passes::Func {
        blocks,
        conv,
        sp: if arm {
            arm64::SP
        } else if arm32 {
            arm32::SP
        } else if mips {
            mips::SP
        } else if riscv {
            riscv::SP
        } else {
            x86::RSP
        },
        // (32-bit ARM: r11 in ARM state, r7 in Thumb.)
        fp: Some(if arm {
            arm64::FP
        } else if arm32 {
            if arm32_thumb { 7 } else { 11 }
        } else if mips {
            mips::FP
        } else if riscv {
            riscv::FP
        } else {
            x86::RBP
        }),
        full: (bits / 8) as u8,
        preserved,
        arg_regs: arg_regs
            .iter()
            .filter_map(|l| match l {
                ir::Loc::Reg(r) => Some(*r),
                _ => None,
            })
            .collect(),
        ret_regs: if arm {
            (0, Some(arm64::V0))
        } else if arm32 {
            (0, Some(arm32::D0))
        } else if mips {
            (2, Some(mips::D0))
        } else if riscv {
            (riscv::A0, Some(riscv::FA0))
        } else {
            (
                x86::RAX,
                Some(if bits == 32 { x86::FPU0 } else { x86::XMM0 }),
            )
        },
        params: Vec::new(),
        returns: None,
        returns2: None,
        saved: Vec::new(),
        frame: 0,
        escaped: Default::default(),
        slot_webs: Default::default(),
        values_apart: false,
        gives_nothing: false,
        sparse: Default::default(),
        debug_names: Default::default(),
        shared_objects: Default::default(),
        vcall_pops: Default::default(),
        float_slots: Default::default(),
        quad_slots: Default::default(),
        elf: !ctx.pe && ctx.platform != consts::Platform::MacOs,
        notes,
        jump_tables,
        entry_notes: entries
            .iter()
            .map(|(a, n, _)| {
                let regs = if n.starts_with("landing pad") {
                    pad_regs
                } else {
                    ""
                };
                (*a, format!("{n}{regs}"))
            })
            .collect(),
        tries: Vec::new(),
        try_regions: Vec::new(),
        filters: Default::default(),
        held_pads: Vec::new(),
        eh32_sp_slot: eh32(obj, ctx, start).map(|e| {
            if e.scheme == crate::eh::Scheme::Seh {
                -0x1c
            } else {
                -0x14
            }
        }),
        fp_offset: None,
        struct_args: Default::default(),
        args_end: Default::default(),
        passed: Default::default(),
        stack_structs: Default::default(),
        decoded: Vec::new(),
        folded_away: Default::default(),
        entry_seeds: entries
            .iter()
            .map(|(a, _, p)| (*a, *p))
            .chain(resumes.iter().copied())
            .collect(),
        frame_shared: false,
        low_sp: None,
        own_methods: Default::default(),
        max_args: matches!(conv, Conv::GoAmd64 | Conv::GoArm64)
            .then(|| ctx.go_args.get(&start).map(|a| (*a / 8) as usize))
            .flatten(),
        min_args: None,
        variadic: false,
        proto: ctx.protos.borrow().get(&start).cloned().or_else(|| {
            // (The EABI's float conversions in the program: as they are
            // called, `long long __floatdidf(long long)`.)
            let n = (ctx.name_at)(start).filter(|_| ctx.arm32)?;
            if !proto::base_abi_on_arm(&n) || crate::switches::on("KIRE_ARM_BASE_ABI_BITS_OFF") {
                return None;
            }
            proto::arm_base_abi_proto(&n)
        })
        .map(|p| if ctx.compilable.get() || p.result_place(conv).is_some() { p.result_said(conv) } else { p }),
        param_decls: Vec::new(),
        this_param: false,
        named_params: Vec::new(),
        caller_names: Vec::new(),
        ret_decl: None,
        vars: HashMap::default(),
        big_endian: obj
            .file
            .as_ref()
            .is_some_and(|f| !object::Object::is_little_endian(f)),
        pairs64: Vec::new(),
        pad: false,
        ret_mem: None,
    };
    if f.proto
        .as_ref()
        .is_some_and(|p| p.locals.iter().any(|l| l.from_fp))
    {
        f.fp_offset = crate::eh::frame_pointer_offset(obj, start);
    }
    // MSVC's protected ranges (each with what happens there, the inner
    // try blocks' clauses first), for `try_blocks`.
    let mut msvc_regions: Vec<(u64, u64, Vec<crate::eh::Action>)> = Vec::new();
    for e in ctx.eh.for_function(start, end) {
        if e.start != start {
            // Funclets after the function: their own.
        } else if let Some(p) = e.parent {
            f.notes.push(format!(
                "funclet of {}{}",
                names(p).unwrap_or_else(|| format!("{p:#x}")),
                e.role
                    .as_ref()
                    .map(|r| format!(" ({r})"))
                    .unwrap_or_default()
            ));
        }
        if e.start == start
            && let Some(h) = &e.handler_name
        {
            f.notes
                .push(format!("exception handler {h}: {}", e.scheme.describe()));
        }
        if e.start == start
            && matches!(
                e.scheme,
                crate::eh::Scheme::Cxx3 | crate::eh::Scheme::Cxx4 | crate::eh::Scheme::Seh
            )
            && !e.regions.is_empty()
            // (32-bit's handlers are the function's own code.)
            && eh32(obj, ctx, start).is_none()
        {
            f.frame_shared = true;
            f.notes
                .push("funclets use this frame: stack variables are kept in memory".into());
        }
        for r in &e.regions {
            if r.begin >= start && r.begin < end {
                f.tries.push((
                    snap(r.begin),
                    r.end,
                    crate::eh::grouped_text(&r.actions, &names),
                ));
                use crate::eh::Action;
                // (GCC's and Clang's: catch clauses sharing one landing pad
                // in the function, each chosen by its selector value.)
                let sel_reg = match conv {
                    Conv::SysV => Some(x86::RDX),
                    Conv::Aapcs64 => Some(1u8),
                    _ => None,
                };
                if e.scheme == crate::eh::Scheme::Itanium
                    && !crate::switches::on("KIRE_TRY_PADS_OFF")
                    && !crate::switches::on("KIRE_CLEANUP_LINES_OFF")
                    && let Some(Action::Cleanup { target }) = r.actions.first()
                    && r.actions
                        .iter()
                        .all(|a| matches!(a, Action::Cleanup { .. }))
                    && *target > start
                    && *target < end
                {
                    f.try_regions.push(passes::TryRegion {
                        begin: snap(r.begin),
                        end: r.end,
                        seh: false,
                        clauses: vec![("cleanup".into(), *target)],
                        objs: vec![None],
                        pad: None,
                        level: 0,
                    });
                    continue;
                }
                if e.scheme == crate::eh::Scheme::Itanium
                    && !crate::switches::on("KIRE_TRY_PADS_OFF")
                    && let Some(reg) = sel_reg
                    && let Some(groups) = pad_groups(&e.regions, r, start, end, &names)
                {
                    if groups.is_empty()
                        && let Some(a) =
                            r.actions.iter().find(|a| matches!(a, Action::Catch { .. }))
                    {
                        f.held_pads.push((snap(r.begin), r.end, a.target()));
                    }
                    for (level, group) in groups.into_iter().enumerate() {
                        f.try_regions.push(passes::TryRegion {
                            begin: snap(r.begin),
                            end: r.end,
                            seh: false,
                            clauses: group
                                .iter()
                                .map(|a| (a.describe(&names), a.target()))
                                .collect(),
                            objs: vec![None; group.len()],
                            level,
                            pad: Some((
                                reg,
                                group
                                    .iter()
                                    .map(|a| match a {
                                        Action::Catch {
                                            selector: Some(s), ..
                                        } => *s,
                                        _ => 0,
                                    })
                                    .collect(),
                            )),
                        });
                    }
                    continue;
                }
                if e.scheme != crate::eh::Scheme::Itanium {
                    // (C++'s ranges end a byte past a call's return
                    // address, to keep the return address in the call's
                    // state: the instruction there is the code after.)
                    let end =
                        if matches!(e.scheme, crate::eh::Scheme::Cxx3 | crate::eh::Scheme::Cxx4)
                            && r.end > r.begin + 1
                            && starts.binary_search(&(r.end - 1)).is_ok()
                            && !crate::switches::on("KIRE_TRY_END_AS_IS")
                        {
                            r.end - 1
                        } else {
                            r.end
                        };
                    msvc_regions.push((snap(r.begin), end, r.actions.clone()));
                }
            }
        }
    }
    if !raw && !ctx.compilable.get() && !crate::switches::on("KIRE_FILTERS_BY_NAME") {
        except_filters(&mut f, &msvc_regions);
    }
    // (A catch funclet's own ranges are those of the try blocks around
    // the one it catches for: where the flattened lists split.)
    let enclosing: Vec<Vec<crate::eh::Action>> = ctx
        .eh
        .iter()
        .filter(|e| e.parent == Some(start))
        .flat_map(|e| e.regions.iter().map(|r| r.actions.clone()))
        .collect();
    try_blocks(
        &mut f,
        &msvc_regions,
        &enclosing,
        funclet_frame(obj, ctx, start).or_else(|| eh32(obj, ctx, start).map(|_| -4)),
        &names,
        eh32(obj, ctx, start).is_some(),
    );
    arm64_funclet_frame(obj, ctx, start, &mut f);
    if matches!(conv, Conv::GoAmd64 | Conv::GoArm64) && !raw {
        go_stack_check(&mut f, ctx);
        go_wrapper_prologue(&mut f);
        go_write_barrier(&mut f, ctx);
        go_zero_xmm15(&mut f);
    }
    f.link();
    // A loop that starts with the function's first instruction (clang's
    // `while (n->state != 2) { ...; n = n->up; }`, no prologue before it;
    // GCC has its `endbr64`): a block of its own before it, which nothing
    // comes back to. What the function is given was taken for the loop's
    // value all along, `n = n->up` lost, and the way in with it. Change
    // 1021, `KIRE_ENTRY_IN_LOOP`.
    if !raw && f.blocks.first().is_some_and(|b| !b.preds.is_empty()) && !crate::switches::on("KIRE_ENTRY_IN_LOOP") {
        let to = f.blocks[0].start;
        let own = (1..).map(|k| to.wrapping_sub(k)).find(|a| f.index_of(*a).is_none()).unwrap_or(to);
        f.blocks.insert(
            0,
            ir::Block {
                start: own,
                stmts: vec![ir::Stmt::new(ir::StmtKind::Jump(to), to)],
                succs: Vec::new(),
                preds: Vec::new(),
            },
        );
        f.link();
    }
    // Calls and tail jumps to jump thunks: to where they lead.
    if !ctx.own_stubs.is_empty() {
        for st in f.blocks.iter_mut().flat_map(|b| &mut b.stmts) {
            if let ir::StmtKind::Call { callee: ir::Callee::Addr(t), .. } = &mut st.kind
                && let Some(to) = ctx.own_stubs.get(t)
            {
                *t = *to;
            }
        }
    }
    if !arm {
        for b in &mut f.blocks {
            for st in &mut b.stmts {
                if let ir::StmtKind::Call { callee, .. } = &mut st.kind
                    && let ir::Callee::Addr(t) = callee
                {
                    *callee = x86::follow_thunks(ctx, *t, bits);
                }
            }
        }
    }
    if !raw {
        mingw_main_call(&mut f, ctx);
    }
    if !raw && stack_checks(&mut f, ctx) {
        f.link();
    }
    Ok((f, bits))
}

/// With the stack checks left out (`stack_checks`): the canary or cookie
/// the prologue stores in a stack slot nothing reads any more (`var_30 =
/// __readfsqword(40)`, `var_4 = __security_cookie ^ &var_78`).
/// Is `dest` (a parameter, or a local) where the prototype says data
/// other than characters is: a pointer to `int`, a local `double`?
pub(super) fn typed_other(f: &passes::Func) -> impl Fn(&ir::Expr) -> bool + use<> {
    let chars = |t: &proto::CType| {
        let t = t
            .text
            .trim_start_matches("const ")
            .trim_start_matches("unsigned ");
        let t = t.trim_start_matches("signed ");
        [
            "char", "int8_t", "uint8_t", "wchar_t", "char16_t", "char32_t", "void", "BYTE", "WCHAR",
        ]
        .iter()
        .any(|c| t == *c || t.starts_with(&format!("{c}[")) || t.starts_with(&format!("{c} [")))
    };
    let params: Vec<bool> = f
        .proto
        .as_ref()
        .map(|p| {
            p.params
                .iter()
                .map(|q| {
                    q.ty.pointee
                        .as_deref()
                        .is_some_and(|t| !chars(t) && t.kind != proto::TKind::Aggregate)
                })
                .collect()
        })
        .unwrap_or_default();
    let locals: Vec<(i64, u32, bool)> = f
        .proto
        .as_ref()
        .map(|p| {
            p.locals
                .iter()
                .filter(|l| !l.after_prologue)
                .map(|l| {
                    let elem = l.ty.pointee.as_deref().unwrap_or(&l.ty);
                    (
                        l.offset,
                        l.ty.size,
                        !chars(elem) && elem.kind != proto::TKind::Aggregate,
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    move |e: &ir::Expr| {
        let base = match e {
            ir::Expr::Bin(ir::BinOp::Add, b, _, _) => &**b,
            b => b,
        };
        match base {
            ir::Expr::Param(i, _) => params.get(*i as usize).copied().unwrap_or(false),
            ir::Expr::StackAddr(o) => locals
                .iter()
                .any(|&(lo, size, other)| other && lo <= *o && *o < lo + size.max(1) as i64),
            _ => false,
        }
    }
}

/// Reads of constants the compiler keeps in read-only data, nameless
/// (a float's constant pool, a vbtable): their values. A float read gives
/// the float; other reads the bits, which the types then show. Named data,
/// strings, import slots and pointers stay reads.
pub(super) fn constant_reads(f: &mut passes::Func, ctx: &Ctx) -> bool {
    use ir::Expr;
    let mut changed = false;
    let big = f.big_endian;
    let f_full = f.full;
    let value = |g: u64, w: u8, fl: bool| -> Option<Expr> {
        // (A GOT slot of the program's own data: the address it holds, so a
        // sum with it is one with the array, `(char*)gains + row * 8`, not
        // `row * 8 + gains`, eight rows in C. Change 1008,
        // `KIRE_OWN_DATA_SLOT_READ`.)
        if !fl
            && w == f_full
            && (ctx.slot_data)(g)
            && let Some(&t) = ctx.relocated.get(&g)
            && !crate::switches::on("KIRE_OWN_DATA_SLOT_READ")
        {
            return Some(Expr::Global(t));
        }
        // (32-bit ARM: a float loaded from a literal pool inside a
        // function's code, `vldr d6, [pc, #60]`, is the constant it holds,
        // whatever its value; read relative to the function's own symbol,
        // `*(double*)((char*)&sqlite3VdbeIntValue + 120)`, the recompiled
        // copy read its own code's bytes. Change 611,
        // `KIRE_A32_POOL_FLOATS_OFF`.)
        // (AArch64 too: MSVC keeps its constants after a function's code,
        // `ldr d0, [pc, #80]`, ARM64 Lua's `luaopen_coroutine` read
        // `*(double*)((char*)&luaopen_coroutine + 80)` for 504.0; a 4-byte
        // number as well, never an address there. Change 954,
        // `KIRE_A64_POOL_CONSTS_OFF`.)
        let a64 = !ctx.x86
            && !ctx.arm32
            && ctx.mips.is_none()
            && !crate::switches::on("KIRE_A64_POOL_CONSTS_OFF");
        // (32-bit ARM: a word of one too, a `double` stored by its halves,
        // `add r2, pc, #240; ldm r2, {r2, r3}; strd r2, r3, [r4, #40]`,
        // SQLite's `pragmaVtabBestIndex`. Change 1046,
        // `KIRE_A32_POOL_WORDS_OFF`.)
        let a32 = ctx.arm32 && !crate::switches::on("KIRE_A32_POOL_WORDS_OFF");
        if (fl && (w == 4 || w == 8) || w == 8 || (a64 || a32) && w == 4)
            && (ctx.arm32 || a64)
            && (ctx.inside)(g).is_some()
            && (ctx.name_at)(g).is_none()
            && !crate::switches::on("KIRE_A32_POOL_FLOATS_OFF")
            && g.is_multiple_of(4)
            && let Some(bytes) = (ctx.code_from)(g, w as usize)
            && bytes.len() >= w as usize
        {
            let v = if big {
                bytes[..w as usize].iter().fold(0u64, |v, b| v << 8 | *b as u64)
            } else {
                bytes[..w as usize].iter().rev().fold(0u64, |v, b| v << 8 | *b as u64)
            };
            // (And a 64-bit number, `ldrd` from the pool: computeYMD's
            // divisor. On AArch64 not one that is an address in the
            // binary: a pointer, which the loader moves.)
            if !fl {
                if (a64 && w == 8 || a32 && w == 4)
                    && ((ctx.code_from)(v, 1).is_some() || (ctx.inside)(v).is_some() || (ctx.rodata)(v, 1).is_some())
                {
                    return None;
                }
                return Some(Expr::Const(v, w));
            }
            let x = if w == 8 { f64::from_bits(v) } else { f32::from_bits(v as u32) as f64 };
            // (An infinity too, `HUGE_VAL` in Lua's `luaopen_math`; not a
            // NaN, whose bits the C wouldn't keep.)
            if !x.is_nan() {
                return Some(Expr::FConst(x, w));
            }
        }
        if (ctx.slot_name)(g).is_some()
            || (ctx.name_at)(g).is_some()
            || (ctx.inside)(g).is_some()
            || (!fl && (ctx.string_at)(g).is_some())
        {
            return None;
        }
        // (A `long double`: the number where a `double` is exactly it; the
        // printer writes the others.)
        if fl && w == simplify::X87_W {
            let bytes = (ctx.rodata)(g, ctx.long_bytes())?;
            return simplify::long_value(&bytes).map(|x| Expr::FConst(x, w));
        }
        let v = (ctx.constant)(g, w)?;
        // Read into a float register: the float when it is a plausible one
        // (data is copied through those registers too: the bits then).
        if fl && v == 0 {
            return Some(Expr::FConst(0.0, w));
        }
        // (And a whole number too big for that test whose low half is all
        // zero bits, ±2^63 or 2^53 as a conversion's bounds: Lua's
        // `luaV_flttointns`, `comisd xmm0, [-9.2233720368547758e18]`
        // had compared a double with the integer 0xc3e0000000000000.
        // Change 482, `KIRE_WIDE_FLOAT_CONST_OFF`.)
        let wide = |v: u64| {
            let x = f64::from_bits(v);
            w == 8
                && x.is_finite()
                && x.fract() == 0.0
                && x.abs() >= 1e12
                && x.abs() <= 1.9e19
                && v & 0xffff_ffff == 0
                && !crate::switches::on("KIRE_WIDE_FLOAT_CONST_OFF")
        };
        Some(match ir::plain_float(v, w) {
            Some(x) if fl => Expr::FConst(x, w),
            _ if fl && wide(v) => Expr::FConst(f64::from_bits(v), w),
            _ => Expr::Const(v, w),
        })
    };
    let thread_block =
        ctx.pe && !ctx.x86 && !ctx.arm32 && ctx.mips.is_none() && !crate::switches::on("KIRE_X18_A_VARIABLE");
    for s in f.all_stmts_mut() {
        s.map_exprs(&mut |e| {
            e.map(&mut |x| match x {
                // (Windows on ARM64 keeps the thread's block in x18: a word
                // of it, by MSVC's intrinsic, as x86-64's `gs:` is; it was
                // read through a variable nothing sets, `x18 = 0;
                // *(int64_t*)(x18 + 8)`, MSVC's
                // `__scrt_acquire_startup_lock`. Change 1047,
                // `KIRE_X18_A_VARIABLE`.)
                Expr::Load(a, w @ (1 | 2 | 4 | 8), false)
                    if thread_block && let Some(at) = arm64::teb_offset(&a) =>
                {
                    changed = true;
                    let size = match w {
                        1 => "byte",
                        2 => "word",
                        4 => "dword",
                        _ => "qword",
                    };
                    Expr::Call(Box::new(ir::Callee::Named(format!("__readx18{size}"))), vec![Expr::c(at, 4)])
                }
                Expr::Load(a, w, fl) => match *a {
                    Expr::Global(g) if let Some(v) = value(g, w, fl) => {
                        changed = true;
                        v
                    }
                    // (MIPS: an address made by `lui` and `addiu` in
                    // different blocks, a number until propagated.)
                    Expr::Const(g, _)
                        if ctx.mips.is_some()
                            && (ctx.in_image)(g)
                            && let Some(v) = value(g, w, fl) =>
                    {
                        changed = true;
                        v
                    }
                    a => Expr::Load(Box::new(a), w, fl),
                },
                // (A pool's float taken apart as integers, its halves
                // moved to core registers, `(int32_t)(x >> 32)`: its bits,
                // not the double; SQLite's `strftimeFunc` on 32-bit ARM had
                // `59.999 >> 32`. Change 614.)
                Expr::Bin(op, a, b, w)
                    if ctx.arm32
                        && !matches!(op, ir::BinOp::FAdd | ir::BinOp::FSub | ir::BinOp::FMul | ir::BinOp::FDiv)
                        && matches!((&*a, &*b), (Expr::FConst(..), _) | (_, Expr::FConst(..))) =>
                {
                    let bits = |e: Expr| match e {
                        Expr::FConst(x, 8) => Expr::Const(x.to_bits(), 8),
                        Expr::FConst(x, 4) => Expr::Const((x as f32).to_bits() as u64, 4),
                        e => e,
                    };
                    Expr::Bin(op, Box::new(bits(*a)), Box::new(bits(*b)), w)
                }
                Expr::Trunc(a, w) if ctx.arm32 && matches!(*a, Expr::FConst(_, 8)) => {
                    let Expr::FConst(x, _) = *a else { unreachable!() };
                    Expr::Const(x.to_bits() & ((1u64 << (8 * w as u32).min(63)) - 1), w)
                }
                x => x,
            })
        });
    }
    changed
}

/// Stack slots marked as holding a float when the code was first read,
/// whose float writes and reads later passes folded away, leaving only an
/// integer register written there: not floats. (AArch64 Lua's
/// `luaV_execute` piece: `var_70 = d0`, a spill, gone once `frint` is
/// translated, and the pointer the slot then held declared `double`; C
/// can't cast that to a pointer. Change 489,
/// `KIRE_FLOAT_SLOT_RECHECK_OFF`.)
pub(super) fn recheck_float_slots(f: &mut passes::Func) {
    use ir::{Expr, Loc, StmtKind};
    if f.float_slots.is_empty() || crate::switches::on("KIRE_FLOAT_SLOT_RECHECK_OFF") {
        return;
    }
    let vec_base = simplify::VEC_BASE.with(|v| v.get());
    let mut floaty: std::collections::BTreeSet<i64> = std::collections::BTreeSet::new();
    let mut int: std::collections::BTreeSet<i64> = std::collections::BTreeSet::new();
    for s in f.blocks.iter().flat_map(|b| b.stmts.iter()) {
        if let StmtKind::Assign(Loc::Stack(o, _), v) | StmtKind::Store(Expr::StackAddr(o), v, _) = &s.kind {
            if matches!(v, Expr::Loc(l) if l.reg_base().is_some_and(|r| r < vec_base)) {
                int.insert(*o);
            } else if !matches!(v, Expr::Const(..)) {
                floaty.insert(*o);
            }
        }
        for e in s.exprs() {
            e.walk(&mut |x| {
                if let Expr::Load(a, _, true) = x
                    && let Expr::StackAddr(o) = **a
                {
                    floaty.insert(o);
                }
            });
        }
    }
    f.float_slots.retain(|o| floaty.contains(o) || !int.contains(o));
}

/// A parameter's home slot (Win64's [entry+8..0x20]) the function stores
/// the parameter in once and nothing else in, its address not taken, read
/// as the parameter (`rdi = arg_10` on the way back from an `__except`
/// block is `rdi = a2`). Whether anything changed.
pub(super) fn home_params(f: &mut passes::Func) -> bool {
    use ir::{Expr, Loc, StmtKind};
    let mut taken: Vec<i64> = Vec::new();
    let mut writes: crate::hmap::HashMap<i64, usize> = Default::default();
    let mut homes: Vec<(i64, u8, Expr)> = Vec::new();
    for st in f.blocks.iter().flat_map(|b| &b.stmts) {
        let exprs: Vec<&Expr> = match &st.kind {
            StmtKind::Store(Expr::StackAddr(_), v, _) => vec![v],
            _ => st.exprs(),
        };
        // (Addresses taken: not those only loaded from.)
        fn walk(e: &Expr, taken: &mut Vec<i64>) {
            match e {
                Expr::Load(a, _, _) if matches!(**a, Expr::StackAddr(_)) => {}
                Expr::StackAddr(o) => taken.push(*o),
                e => {
                    for c in e.children() {
                        walk(c, taken);
                    }
                }
            }
        }
        for e in exprs {
            walk(e, &mut taken);
        }
        match &st.kind {
            StmtKind::Store(Expr::StackAddr(o), v, w) | StmtKind::Assign(Loc::Stack(o, w), v) => {
                *writes.entry(*o).or_default() += 1;
                if *o > 0 && matches!(v, Expr::Param(..)) {
                    homes.push((*o, *w, v.clone()));
                }
            }
            _ => {
                // (Written otherwise: a call's result, a store through a
                // computed address into the frame can't be seen here.)
                for l in st.defs() {
                    if let Loc::Stack(o, _) = l {
                        *writes.entry(o).or_default() += 1;
                    }
                }
            }
        }
    }
    if !taken.iter().all(|&o| o >= 0) {
        // (An address of a local taken: anything may write through it.)
        return false;
    }
    homes.retain(|h| writes.get(&h.0) == Some(&1) && !taken.contains(&h.0));
    if homes.is_empty() {
        return false;
    }
    let mut changed = false;
    for st in f.blocks.iter_mut().flat_map(|b| b.stmts.iter_mut()) {
        // (Not the store itself.)
        if matches!(&st.kind, StmtKind::Store(Expr::StackAddr(o), ..) | StmtKind::Assign(Loc::Stack(o, _), _)
            if homes.iter().any(|h| h.0 == *o))
        {
            continue;
        }
        for (o, w, p) in &homes {
            let (o, w) = (*o, *w);
            st.map_exprs(&mut |e| {
                e.map(&mut |x| match x {
                    Expr::Load(a, lw, _) if lw == w && matches!(*a, Expr::StackAddr(k) if k == o) => {
                        changed = true;
                        p.clone()
                    }
                    Expr::Loc(Loc::Stack(k, lw)) if k == o && lw == w => {
                        changed = true;
                        p.clone()
                    }
                    x => x,
                })
            });
        }
    }
    changed
}

/// A frame MSVC keeps in memory for its funclets, all of them brought in:
/// stores to a variable nothing reads (`var_18 = result;`, the copy kept
/// for an `__except` block that doesn't read it) left out, and a
/// parameter's home slot, given the parameter once and nothing else, read
/// as the parameter (`rdi = arg_10` in an `__except` block is `rdi = a2`).
pub(super) fn frame_stores(f: &mut passes::Func) {
    use ir::{Expr, Loc, StmtKind};
    // Slots read (offset, width), slots whose address is taken.
    let mut read: Vec<(i64, i64)> = Vec::new();
    let mut taken: Vec<i64> = Vec::new();
    for st in f.blocks.iter().flat_map(|b| &b.stmts) {
        for l in st.uses() {
            if let Loc::Stack(o, w) = l {
                read.push((o, w as i64));
            }
        }
        let exprs: Vec<&Expr> = match &st.kind {
            StmtKind::Store(Expr::StackAddr(_), v, _) => vec![v],
            _ => st.exprs(),
        };
        for e in exprs {
            fn walk(e: &Expr, read: &mut Vec<(i64, i64)>, taken: &mut Vec<i64>) {
                match e {
                    Expr::Load(a, w, _) if matches!(**a, Expr::StackAddr(_)) => {
                        let Expr::StackAddr(o) = **a else {
                            unreachable!()
                        };
                        read.push((o, *w as i64));
                    }
                    Expr::StackAddr(o) => taken.push(*o),
                    e => {
                        for c in e.children() {
                            walk(c, read, taken);
                        }
                    }
                }
            }
            walk(e, &mut read, &mut taken);
        }
    }
    if !taken.iter().all(|&o| o >= 0) {
        // (An address of a local taken: anything may read through it.)
        return;
    }
    let unread = |o: i64, w: i64| !read.iter().any(|&(r, rw)| r < o + w && o < r + rw);
    // Home slots given a parameter once.
    let mut homes: Vec<(i64, u8, Expr)> = Vec::new();
    let mut writes: crate::hmap::HashMap<i64, usize> = Default::default();
    for st in f.blocks.iter().flat_map(|b| &b.stmts) {
        match &st.kind {
            StmtKind::Assign(Loc::Stack(o, w), v) | StmtKind::Store(Expr::StackAddr(o), v, w) => {
                *writes.entry(*o).or_default() += 1;
                if *o > 0 && matches!(v, Expr::Param(..)) {
                    homes.push((*o, *w, v.clone()));
                }
            }
            _ => {}
        }
    }
    homes.retain(|h| writes.get(&h.0) == Some(&1) && !taken.contains(&h.0));
    for b in &mut f.blocks {
        for st in &mut b.stmts {
            let drop = match &st.kind {
                StmtKind::Assign(Loc::Stack(o, w), v)
                | StmtKind::Store(Expr::StackAddr(o), v, w) => {
                    (*o < 0 && unread(*o, *w as i64) && !v.has_call())
                        || homes.iter().any(|h| h.0 == *o)
                }
                _ => false,
            };
            if drop {
                st.kind = StmtKind::Nop;
                continue;
            }
            for (o, w, p) in &homes {
                let (o, w, p) = (*o, *w, p.clone());
                st.map_exprs(&mut |e| {
                    e.map(&mut |x| match x {
                        Expr::Load(a, lw, _)
                            if lw == w && matches!(*a, Expr::StackAddr(k) if k == o) =>
                        {
                            p.clone()
                        }
                        Expr::Loc(Loc::Stack(k, lw)) if k == o && lw == w => p.clone(),
                        x => x,
                    })
                });
            }
        }
    }
    f.simplify_all();
    passes::propagate(f);
}
