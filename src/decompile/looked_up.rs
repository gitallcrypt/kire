//! Functions a program looks up by name at run time and keeps in a
//! global: `g = GetProcAddress(module, "ZwQuerySystemInformation")`. Such
//! a global is a slot for that function, as an import slot is: calls
//! through it are calls of the function, with its prototype
//! (`ZwQuerySystemInformation(a1, a2, a3, a4)`, not
//! `((int64_t (*)())g_10003060)(a1, a2, a3, a4, edi, esi, ...)`).
//!
//! Found in the machine code (x86 and x86-64 Windows programs, and ELF
//! ones with `dlsym`): a call of `GetProcAddress` or `dlsym` (through its
//! import slot, a register loaded from it, or a `jmp [slot]` thunk: a PLT
//! entry) whose name argument is a string in the binary,
//! and its result stored in a global right after. Only a global every
//! store of the code puts that function in (or 0) is taken: one also set
//! to something else (a fallback of the program's own) is a variable.

use crate::model::{Arch, Obj};
use crate::hmap::HashMap;
use iced_x86::{Code, Decoder, DecoderOptions, Instruction, Mnemonic, OpKind, Register};

/// The globals holding a function looked up by name: address, name.
/// `slots`: the import slots and the names of the functions they are for.
/// `KIRE_LOOKED_UP_OFF` turns it off.
///
/// And the variables: globals given a function looked up by
/// name and something else as well (`p_puts = dlsym(h, "puts")`, or the
/// program's own `no_puts`). Those stay variables, but of that function's
/// type (C gives a pointer one type: what else it holds takes the same
/// arguments), so a call through one passes what the function takes.
pub fn globals_and_variables(
    obj: &Obj,
    slots: &HashMap<u64, String>,
) -> (HashMap<u64, String>, HashMap<u64, String>) {
    let out: HashMap<u64, String> = HashMap::default();
    let pe = obj.format_name.starts_with("pe");
    let macho = obj.format_name.starts_with("mach-o");
    if crate::switches::on("KIRE_LOOKED_UP_OFF")
        || !(pe || obj.is_elf() || macho)
        || (!pe && crate::switches::on("KIRE_DLSYM_OFF"))
    {
        return (out, HashMap::default());
    }
    if obj.arch == Arch::Aarch64 && !crate::switches::on("KIRE_DLSYM_AARCH64_OFF") {
        return globals_aarch64(obj, slots);
    }
    if !matches!(obj.arch, Arch::X86 | Arch::X86_64) {
        return (out, HashMap::default());
    }
    // The functions that look one up: Windows' GetProcAddress(module,
    // name), and dlsym(handle, name) (and dlvsym / _dlsym) on ELF & Mach-O.
    let lookers: &[&str] = if pe {
        &["GetProcAddress"]
    } else if macho {
        &["dlsym", "_dlsym", "dlvsym", "_dlvsym"]
    } else {
        &["dlsym", "dlvsym"]
    };
    let gpa: Vec<u64> = slots
        .iter()
        .filter(|(_, n)| lookers.contains(&n.split('@').next().unwrap_or(n)))
        .map(|(a, _)| *a)
        .collect();
    if gpa.is_empty() {
        return (out, HashMap::default());
    }
    let bits = if obj.bits64 { 64 } else { 32 };
    let read = |a: u64, n: usize| -> Option<&[u8]> {
        let s = obj
            .sections
            .iter()
            .find(|s| s.contents && s.alloc && a >= s.vma && a < s.vma + s.data.len() as u64)?;
        let off = (a - s.vma) as usize;
        s.data.get(off..off + n)
    };
    // A string in the binary at an address: the name looked up.
    let name_at = |a: u64| -> Option<String> {
        let s = obj
            .sections
            .iter()
            .find(|s| s.contents && s.alloc && !s.code && a >= s.vma && a < s.vma + s.data.len() as u64)?;
        let rest = &s.data[(a - s.vma) as usize..];
        let end = rest.iter().take(256).position(|&c| c == 0)?;
        let t = std::str::from_utf8(&rest[..end]).ok()?;
        (!t.is_empty() && t.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '@' || c == '?' || c == '$'))
            .then(|| t.to_string())
    };
    // GOT base for 32-bit ELF PIC (`jmp [ebx + off]` PLT stubs & `[ebx + off]` data).
    let elf32_got = (obj.is_elf() && !obj.bits64).then(|| {
        obj.sections
            .iter()
            .find(|s| s.name == ".got.plt")
            .or_else(|| obj.sections.iter().find(|s| s.name == ".got"))
            .map(|s| s.vma)
    }).flatten();
    // A `jmp [slot]` thunk of the looker at an address (an ELF PLT entry:
    // after `endbr64` and `bnd`, in `.plt.sec`, Mach-O `__stubs`, or 32-bit
    // ELF PIC `jmp [ebx + off]`).
    let thunk_slot = |a: u64| -> Option<u64> {
        let mut a = a;
        if read(a, 4).is_some_and(|b| b == [0xf3, 0x0f, 0x1e, 0xfa] || b == [0xf3, 0x0f, 0x1e, 0xfb]) {
            a += 4;
        }
        if read(a, 1) == Some(&[0xf2][..]) {
            a += 1;
        }
        let b = read(a, 6)?;
        if b[0] == 0xff && b[1] == 0x25 {
            let d = u32::from_le_bytes([b[2], b[3], b[4], b[5]]) as u64;
            return Some(if obj.bits64 {
                (a + 6).wrapping_add(d as i32 as i64 as u64)
            } else {
                d
            });
        }
        // 32-bit ELF PIC PLT entry: `jmp dword ptr [ebx + disp32]` (`ff a3 disp32`)
        if !obj.bits64 && b[0] == 0xff && b[1] == 0xa3 && let Some(got) = elf32_got {
            let d = u32::from_le_bytes([b[2], b[3], b[4], b[5]]) as i32 as i64 as u64;
            return Some(got.wrapping_add(d));
        }
        None
    };
    let thunk = |a: u64| thunk_slot(a).is_some_and(|g| gpa.contains(&g));
    // Wrappers of the looker (x86-64): functions whose first call is it,
    // with the module and the name they were given, and which return what
    // it returned (SDL's SDL_LoadFunction: `proc = GetProcAddress(handle,
    // name); if (!proc) SDL_SetError(...); return proc;`). Calls of them
    // are lookups too.
    let wrappers: crate::hmap::HashSet<u64> = if obj.bits64 && !crate::switches::on("KIRE_LOOKUP_WRAPPERS_OFF") {
        lookup_wrappers(obj, pe, &|g| gpa.contains(&g), &thunk)
    } else {
        Default::default()
    };
    // The functions giving a module's handle from its name (Windows/ELF/Mach-O),
    // and whether they take it wide: `LoadLibraryW(L"XInput1_4.dll")`, `dlopen("libfoo.so", ...)`.
    let module_fns: HashMap<u64, bool> = slots
        .iter()
        .filter_map(|(a, n)| {
            let n = n.split('@').next().unwrap_or(n).trim_start_matches('_');
            let wide = match n {
                "LoadLibraryA" | "LoadLibraryExA" | "GetModuleHandleA" | "GetModuleHandleExA" | "dlopen" => false,
                "LoadLibraryW" | "LoadLibraryExW" | "GetModuleHandleW" | "GetModuleHandleExW" => true,
                _ => return None,
            };
            Some((*a, wide))
        })
        .collect();
    // A library's name at an address, as one of those takes it.
    let lib_at = |a: u64, wide: bool| -> Option<String> {
        let s = obj
            .sections
            .iter()
            .find(|s| s.contents && s.alloc && !s.code && a >= s.vma && a < s.vma + s.data.len() as u64)?;
        let rest = &s.data[(a - s.vma) as usize..];
        let t: String = if wide {
            let units: Vec<u16> = rest
                .as_chunks::<2>()
                .0
                .iter()
                .take(260)
                .map(|c| u16::from_le_bytes(*c))
                .take_while(|&u| u != 0)
                .collect();
            String::from_utf16(&units).ok()?
        } else {
            let end = rest.iter().take(260).position(|&c| c == 0)?;
            std::str::from_utf8(&rest[..end]).ok()?.to_string()
        };
        (!t.is_empty() && t.chars().all(|c| c.is_ascii_alphanumeric() || "_.-\\/: ".contains(c)))
            .then_some(t)
    };
    // A global an instruction's memory operand names: displacement only,
    // RIP-relative (x86-64), or PIC-base-relative (`[ebx + disp]` in 32-bit ELF).
    let global_with = |i: &Instruction, op: u32, reg_const: &HashMap<Register, u64>| -> Option<u64> {
        if i.op_kind(op) != OpKind::Memory {
            return None;
        }
        let base = i.memory_base();
        if i.memory_index() != Register::None {
            return None;
        }
        if base == Register::None || base == Register::RIP {
            return Some(i.memory_displacement64());
        }
        if !obj.bits64 && let Some(&b) = reg_const.get(&base.full_register()) {
            let disp = i.memory_displacement32() as i32 as i64 as u64;
            return Some(b.wrapping_add(disp) & 0xffff_ffff);
        }
        None
    };
    let global = |i: &Instruction, op: u32| -> Option<u64> {
        if i.op_kind(op) != OpKind::Memory {
            return None;
        }
        let base = i.memory_base();
        (i.memory_index() == Register::None && (base == Register::None || base == Register::RIP))
            .then(|| i.memory_displacement64())
    };
    let full = |r: Register| r.full_register();
    // Per global: the names stored, and whether anything else is.
    let mut stored: HashMap<u64, Vec<String>> = HashMap::default();
    let mut other: crate::hmap::HashSet<u64> = Default::default();
    let mut proc_stores: crate::hmap::HashSet<u64> = Default::default();
    // The libraries whose handles each global is given (`s_pXInputDLL =
    // LoadLibraryW(L"XInput1_4.dll")`), for `GetProcAddress(module, 100)`:
    // a lookup by ordinal, named from the table when the library is known.
    // A second pass when one was seen before the store that tells.
    let mut global_libs: HashMap<u64, Vec<String>> = HashMap::default();
    let mut again = false;
    for pass in 0..2 {
        if pass == 1 && !again {
            break;
        }
        if pass == 1 {
            stored.clear();
            other.clear();
            proc_stores.clear();
        }
        for s in obj.sections.iter().filter(|s| s.code && s.contents) {
            let mut d = Decoder::with_ip(bits, &s.data, s.vma, DecoderOptions::NONE);
            let mut insns: Vec<Instruction> = Vec::new();
            let mut i = Instruction::default();
            while d.can_decode() {
                d.decode_out(&mut i);
                insns.push(i);
            }
            // What registers hold: an import slot's function (loaded from the
            // slot), or a constant (`mov reg, imm`, `lea reg, [rip+x]`).
            let mut reg_slot: HashMap<Register, u64> = HashMap::default();
            let mut reg_const: HashMap<Register, u64> = HashMap::default();
            let mut pushes: Vec<Option<u64>> = Vec::new();
            // The libraries a register's module handle, or a pushed one, is of.
            let mut reg_libs: HashMap<Register, Vec<String>> = HashMap::default();
            let mut push_libs: Vec<Option<Vec<String>>> = Vec::new();
            for (k, ins) in insns.iter().enumerate() {
                if ins.code() == Code::INVALID {
                    reg_slot.clear();
                    reg_const.clear();
                    pushes.clear();
                    reg_libs.clear();
                    push_libs.clear();
                    continue;
                }
                // A module handle stored in a global: what it is of.
                if ins.mnemonic() == Mnemonic::Mov
                    && ins.op_count() == 2
                    && ins.op1_kind() == OpKind::Register
                    && let Some(g) = global(ins, 0)
                    && let Some(l) = reg_libs.get(&full(ins.op1_register()))
                {
                    let e = global_libs.entry(g).or_default();
                    for x in l {
                        if !e.contains(x) {
                            e.push(x.clone());
                        }
                    }
                }
                // Every store into a global (not the ones taken below).
                if global(ins, 0).is_some()
                    && !matches!(ins.mnemonic(), Mnemonic::Cmp | Mnemonic::Test | Mnemonic::Push | Mnemonic::Call | Mnemonic::Jmp)
                    && !(ins.op_count() >= 2 && ins.op_kind(1) == OpKind::Memory)
                    && let Some(g) = global(ins, 0)
                    && !proc_stores.contains(&ins.ip())
                {
                    // (0 stored: `mov [g], 0`, `and [g], 0`, a register known
                    // to be 0.)
                    let imm = matches!(
                        ins.op_kind(1),
                        OpKind::Immediate32 | OpKind::Immediate32to64 | OpKind::Immediate8to32 | OpKind::Immediate8to64
                    );
                    // (A vector register zeroed, stored over several:
                    // `xorps xmm0, xmm0; movups [g], xmm0`, SDL_zero of a
                    // struct of pointers.)
                    let zero = (matches!(ins.mnemonic(), Mnemonic::Mov | Mnemonic::And) && imm && ins.immediate(1) == 0)
                        || (matches!(
                            ins.mnemonic(),
                            Mnemonic::Mov
                                | Mnemonic::Movups
                                | Mnemonic::Movaps
                                | Mnemonic::Movdqu
                                | Mnemonic::Movdqa
                                | Mnemonic::Movq
                                | Mnemonic::Vmovups
                                | Mnemonic::Vmovaps
                                | Mnemonic::Vmovdqu
                                | Mnemonic::Vmovdqa
                        ) && ins.op_kind(1) == OpKind::Register
                            && reg_const.get(&full(ins.op1_register())) == Some(&0));
                    if !zero {
                        other.insert(g);
                    }
                }
                match ins.mnemonic() {
                    Mnemonic::Push => {
                        let v = match ins.op0_kind() {
                            OpKind::Immediate32 | OpKind::Immediate8to32 => Some(ins.immediate(0)),
                            OpKind::Register => reg_const.get(&full(ins.op0_register())).copied(),
                            _ => None,
                        };
                        pushes.push(v);
                        push_libs.push(match ins.op0_kind() {
                            OpKind::Register => reg_libs.get(&full(ins.op0_register())).cloned(),
                            _ => global(ins, 0).and_then(|g| global_libs.get(&g).cloned()),
                        });
                        continue;
                    }
                    Mnemonic::Call => {
                        // The import slot called through, if any.
                        let slot = global(ins, 0).filter(|g| slots.contains_key(g)).or_else(|| {
                            (ins.op0_kind() == OpKind::Register)
                                .then(|| reg_slot.get(&full(ins.op0_register())).copied())
                                .flatten()
                        });
                        let callee_gpa = slot.is_some_and(|g| gpa.contains(&g))
                            || (matches!(ins.op0_kind(), OpKind::NearBranch32 | OpKind::NearBranch64)
                                && (thunk(ins.near_branch_target()) || wrappers.contains(&ins.near_branch_target())));
                        if callee_gpa {
                            // The name: the first argument pushed (x86, the
                            // second of two), `rdx` (x86-64 Windows), `rsi`
                            // (x86-64 System V).
                            let name = if obj.bits64 {
                                reg_const.get(&if pe { Register::RDX } else { Register::RSI }).copied()
                            } else if pushes.len() >= 2 {
                                pushes[pushes.len() - 2]
                            } else {
                                None
                            };
                            // By ordinal (a number below 0x10000 for the
                            // name, Windows): its name from the table, when
                            // the module's library is known.
                            let module = if obj.bits64 {
                                reg_libs.get(&Register::RCX).cloned()
                            } else {
                                push_libs.last().cloned().flatten()
                            };
                            let by_ordinal = name.filter(|&o| pe && o > 0 && o < 0x10000).and_then(|o| {
                                if module.is_none() && pass == 0 {
                                    again = true;
                                }
                                // (A made-up name only when the library is
                                // one: `xinput1_4_ordinal_100`.)
                                let libs = module.iter().flatten().collect::<Vec<_>>();
                                let mut names: Vec<String> =
                                    libs.iter().filter_map(|l| by_ordinal(l, o)).map(str::to_string).collect();
                                if names.is_empty() && libs.len() == 1 {
                                    names.extend(ordinal_name(libs[0], o));
                                }
                                (!names.is_empty() && names.iter().all(|n| *n == names[0]))
                                    .then(|| names[0].clone())
                            });
                            if let Some(name) = by_ordinal.or_else(|| name.and_then(name_at)) {
                                // The result stored right after, through copies.
                                let ret = if obj.bits64 { Register::RAX } else { Register::EAX };
                                let mut holds: Vec<Register> = vec![full(ret)];
                                // (A holder given something else instead
                                // on one way: `test rax, rax; cmove rax,
                                // rdx` with rdx the program's own fallback.)
                                let mut mixed = false;
                                for n in insns.iter().skip(k + 1).take(8) {
                                    match n.mnemonic() {
                                        Mnemonic::Call | Mnemonic::Ret | Mnemonic::Jmp => break,
                                        Mnemonic::Cmove
                                        | Mnemonic::Cmovne
                                            if n.op_count() == 2
                                                && n.op0_kind() == OpKind::Register
                                                && holds.contains(&full(n.op0_register()))
                                                && !crate::switches::on("KIRE_LOOKED_UP_VARS_OFF") =>
                                        {
                                            mixed = true;
                                        }
                                        Mnemonic::Mov
                                            if n.op_count() == 2
                                                && n.op1_kind() == OpKind::Register
                                                && holds.contains(&full(n.op1_register())) =>
                                        {
                                            if let Some(g) = global_with(n, 0, &reg_const) {
                                                stored.entry(g).or_default().push(name.clone());
                                                proc_stores.insert(n.ip());
                                                if mixed {
                                                    other.insert(g);
                                                }
                                                break;
                                            }
                                            if n.op0_kind() == OpKind::Register {
                                                holds.push(full(n.op0_register()));
                                            }
                                        }
                                        _ => {
                                            // A holder written over is lost.
                                            if n.op_count() > 0 && n.op0_kind() == OpKind::Register
                                                && !matches!(n.mnemonic(), Mnemonic::Test | Mnemonic::Cmp)
                                            {
                                                let r = full(n.op0_register());
                                                holds.retain(|&h| h != r);
                                            }
                                        }
                                    }
                                    if holds.is_empty() {
                                        break;
                                    }
                                }
                            }
                        }
                        // 32-bit ELF PIC thunk (`call __x86.get_pc_thunk.bx` -> `mov reg, [esp]; ret`):
                        // sets the thunk's register to `ins.next_ip()`.
                        if !obj.bits64
                            && ins.op0_kind() == OpKind::NearBranch32
                            && let Some(tb) = read(ins.near_branch_target(), 4)
                            && tb[0] == 0x8b
                            && tb[2] == 0x24
                            && tb[3] == 0xc3
                            && let Some(pic_reg) = match tb[1] {
                                0x04 => Some(Register::EAX),
                                0x0c => Some(Register::ECX),
                                0x14 => Some(Register::EDX),
                                0x1c => Some(Register::EBX),
                                0x2c => Some(Register::EBP),
                                0x34 => Some(Register::ESI),
                                0x3c => Some(Register::EDI),
                                _ => None,
                            }
                        {
                            reg_const.insert(full(pic_reg), ins.next_ip());
                            continue;
                        }
                        // What the call takes off the stack (stdcall: an API
                        // function's arguments): pushed before it, for a call
                        // after it (`GetProcAddress(GetModuleHandleA("ntdll"),
                        // name)` pushes the name first). Not known: all of it.
                        let pops = if obj.bits64 {
                            None
                        } else {
                            slot.and_then(|g| slots.get(&g))
                                .and_then(|n| super::api_arg_bytes(n))
                                .map(|b| b as usize / 4)
                        };
                        // A module's handle from its name: what rax holds after.
                        let module_fn = slot
                            .or_else(|| {
                                matches!(ins.op0_kind(), OpKind::NearBranch32 | OpKind::NearBranch64)
                                    .then(|| thunk_slot(ins.near_branch_target()))
                                    .flatten()
                            })
                            .and_then(|g| module_fns.get(&g).copied());
                        let lib = module_fn.and_then(|wide| {
                            let a = if obj.bits64 { reg_const.get(&Register::RCX).copied() } else { pushes.last().copied().flatten() };
                            lib_at(a?, wide)
                        });
                        match pops {
                            Some(n) if n <= pushes.len() => {
                                pushes.truncate(pushes.len() - n);
                                push_libs.truncate(push_libs.len().saturating_sub(n));
                            }
                            _ => {
                                pushes.clear();
                                push_libs.clear();
                            }
                        }
                        // (The registers a call keeps: esi, edi, ebx, ebp, and
                        // on x86-64 rbx, rbp, rsi, rdi, r12-r15.)
                        for r in [Register::EAX, Register::ECX, Register::EDX, Register::RAX, Register::RCX, Register::RDX, Register::R8, Register::R9, Register::R10, Register::R11] {
                            reg_slot.remove(&r);
                            reg_const.remove(&r);
                            reg_libs.remove(&r);
                        }
                        if let Some(l) = lib {
                            reg_libs.insert(if obj.bits64 { Register::RAX } else { Register::EAX }, vec![l]);
                        }
                        continue;
                    }
                    Mnemonic::Ret | Mnemonic::Jmp | Mnemonic::Int3 => {
                        reg_slot.clear();
                        reg_const.clear();
                        pushes.clear();
                        reg_libs.clear();
                        push_libs.clear();
                        continue;
                    }
                    _ => {}
                }
                // Registers written: what they hold now.
                if ins.op_count() >= 1 && ins.op0_kind() == OpKind::Register {
                    let r = full(ins.op0_register());
                    if matches!(ins.mnemonic(), Mnemonic::Cmp | Mnemonic::Test) {
                        continue;
                    }
                    reg_slot.remove(&r);
                    let prev_const = reg_const.remove(&r);
                    let libs_from = match ins.mnemonic() {
                        Mnemonic::Mov if ins.op_count() == 2 && ins.op1_kind() == OpKind::Register => {
                            reg_libs.get(&full(ins.op1_register())).cloned()
                        }
                        Mnemonic::Mov if ins.op_count() == 2 => global(ins, 1).and_then(|g| global_libs.get(&g).cloned()),
                        _ => None,
                    };
                    match libs_from {
                        Some(l) => {
                            reg_libs.insert(r, l);
                        }
                        None => {
                            reg_libs.remove(&r);
                        }
                    }
                    match ins.mnemonic() {
                        Mnemonic::Mov
                            if ins.op_count() == 2
                                && let Some(g) = global(ins, 1).filter(|g| slots.contains_key(g)) =>
                        {
                            reg_slot.insert(r, g);
                        }
                        Mnemonic::Mov
                            if ins.op_count() == 2
                                && matches!(ins.op1_kind(), OpKind::Immediate32 | OpKind::Immediate32to64 | OpKind::Immediate64) =>
                        {
                            reg_const.insert(r, ins.immediate(1));
                        }
                        Mnemonic::Xor | Mnemonic::Sub | Mnemonic::Xorps | Mnemonic::Pxor
                            if ins.op_count() == 2
                                && ins.op1_kind() == OpKind::Register
                                && full(ins.op1_register()) == r =>
                        {
                            reg_const.insert(r, 0);
                        }
                        Mnemonic::Vxorps | Mnemonic::Vpxor
                            if ins.op_count() == 3
                                && ins.op1_kind() == OpKind::Register
                                && ins.op2_kind() == OpKind::Register
                                && ins.op1_register() == ins.op2_register() =>
                        {
                            reg_const.insert(r, 0);
                        }
                        Mnemonic::Add
                            if !obj.bits64
                                && ins.op_count() == 2
                                && matches!(ins.op1_kind(), OpKind::Immediate32 | OpKind::Immediate8to32)
                                && let Some(cur) = prev_const =>
                        {
                            let next = cur.wrapping_add(ins.immediate(1)) & 0xffff_ffff;
                            reg_const.insert(r, next);
                        }
                        Mnemonic::Lea if ins.memory_base() == Register::RIP && ins.memory_index() == Register::None => {
                            reg_const.insert(r, ins.memory_displacement64());
                        }
                        Mnemonic::Lea
                            if !obj.bits64
                                && ins.memory_index() == Register::None
                                && let Some(b) = {
                                    let br = full(ins.memory_base());
                                    if br == r { prev_const } else { reg_const.get(&br).copied() }
                                } =>
                        {
                            let disp = ins.memory_displacement32() as i32 as i64 as u64;
                            reg_const.insert(r, b.wrapping_add(disp) & 0xffff_ffff);
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    split_stored(stored, &other, slots, out)
}

/// `globals` for AArch64 ELF programs: `adrp x1, page; add x1, x1, #off`
/// giving the name, `bl dlsym@plt` (a PLT entry: `adrp x16; ldr x17,
/// [x16, #off]; ...; br x17`) or `blr` of a register loaded from dlsym's
/// GOT slot, and `str x0, [xN, #off]` (xN a page an `adrp` gave) right
/// after, through `mov` copies.
/// The globals given one function's address looked up by name: slots
/// (`out`), or, given something else too, variables of its type.
fn split_stored(
    stored: HashMap<u64, Vec<String>>,
    other: &crate::hmap::HashSet<u64>,
    slots: &HashMap<u64, String>,
    mut out: HashMap<u64, String>,
) -> (HashMap<u64, String>, HashMap<u64, String>) {
    let mut vars: HashMap<u64, String> = HashMap::default();
    for (g, names) in stored {
        if slots.contains_key(&g) || !names.iter().all(|n| *n == names[0]) {
            continue;
        }
        if other.contains(&g) {
            if !crate::switches::on("KIRE_LOOKED_UP_VARS_OFF") {
                vars.insert(g, names[0].clone());
            }
        } else {
            out.insert(g, names[0].clone());
        }
    }
    (out, vars)
}

fn globals_aarch64(
    obj: &Obj,
    slots: &HashMap<u64, String>,
) -> (HashMap<u64, String>, HashMap<u64, String>) {
    let out: HashMap<u64, String> = HashMap::default();
    let pe = obj.format_name.starts_with("pe");
    let gpa: Vec<u64> = slots
        .iter()
        .filter(|(_, n)| {
            let bare = n.split('@').next().unwrap_or(n).trim_start_matches('_');
            if pe {
                bare == "GetProcAddress"
            } else {
                matches!(bare, "dlsym" | "dlvsym")
            }
        })
        .map(|(a, _)| *a)
        .collect();
    if gpa.is_empty() {
        return (out, HashMap::default());
    }
    let word = |a: u64| -> Option<u32> {
        let s = obj
            .sections
            .iter()
            .find(|s| s.contents && s.code && a >= s.vma && a.checked_add(4).is_some_and(|e| e <= s.vma + s.data.len() as u64))?;
        let o = (a - s.vma) as usize;
        Some(u32::from_le_bytes(s.data[o..o + 4].try_into().ok()?))
    };
    let name_at = |a: u64| -> Option<String> {
        let s = obj
            .sections
            .iter()
            .find(|s| s.contents && s.alloc && !s.code && a >= s.vma && a < s.vma + s.data.len() as u64)?;
        let rest = &s.data[(a - s.vma) as usize..];
        let end = rest.iter().take(256).position(|&c| c == 0)?;
        let t = std::str::from_utf8(&rest[..end]).ok()?;
        (!t.is_empty() && t.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '@' || c == '$'))
            .then(|| t.to_string())
    };
    let adrp = |w: u32, pc: u64| -> Option<(u32, u64)> {
        (w & 0x9f00_0000 == 0x9000_0000).then(|| {
            let imm = ((w >> 29 & 3) | (w >> 5 & 0x7ffff) << 2) as i64;
            let imm = (imm << 43) >> 43 << 12;
            (w & 31, ((pc & !0xfff) as i64 + imm) as u64)
        })
    };
    // The GOT/IAT slot a PLT/stub entry jumps through:
    // - ELF PLT:    `adrp x16, page; ldr x17, [x16, #off]` (`0xf940_0211`)
    // - Mach-O stub / PE thunk: `adrp x16, page; ldr x16, [x16, #off]` (`0xf940_0210`)
    let plt_slot = |a: u64| -> Option<u64> {
        let (r, page) = adrp(word(a)?, a)?;
        let w2 = word(a + 4)?;
        let ldr_ok = w2 & 0xffc0_03ff == 0xf940_0211 || w2 & 0xffc0_03ff == 0xf940_0210;
        (r == 16 && ldr_ok).then(|| page + (w2 >> 10 & 0xfff) as u64 * 8)
    };
    let mut stored: HashMap<u64, Vec<String>> = HashMap::default();
    let mut other: crate::hmap::HashSet<u64> = Default::default();
    let mut taken: crate::hmap::HashSet<u64> = Default::default();
    for s in obj.sections.iter().filter(|s| s.code && s.contents) {
        let n = s.data.len() / 4;
        let w_at = |k: usize| u32::from_le_bytes(s.data[k * 4..k * 4 + 4].try_into().unwrap());
        // What registers hold: a constant (an address), or an import slot's
        // function (loaded from the slot).
        let mut consts: HashMap<u32, u64> = HashMap::default();
        let mut slot_of: HashMap<u32, u64> = HashMap::default();
        for k in 0..n {
            let pc = s.vma + 4 * k as u64;
            let w = w_at(k);
            // Stores into a global.
            if w & 0xffc0_0000 == 0xf900_0000 {
                let (rt, rn) = (w & 31, w >> 5 & 31);
                if let Some(&b) = consts.get(&rn) {
                    let g = b + (w >> 10 & 0xfff) as u64 * 8;
                    if rt != 31 && !taken.contains(&pc) {
                        other.insert(g);
                    }
                }
                continue;
            }
            let call_target = if w & 0xfc00_0000 == 0x9400_0000 {
                let imm = ((w & 0x03ff_ffff) as i64) << 38 >> 36;
                Some(Err((pc as i64 + imm) as u64))
            } else if w & 0xffff_fc1f == 0xd63f_0000 {
                Some(Ok(w >> 5 & 31))
            } else {
                None
            };
            if let Some(t) = call_target {
                let lookup = match t {
                    Err(a) => plt_slot(a).is_some_and(|g| gpa.contains(&g)),
                    Ok(r) => slot_of.get(&r).is_some_and(|g| gpa.contains(g)),
                };
                if lookup && let Some(name) = consts.get(&1).copied().and_then(name_at) {
                    // The result stored right after, through copies.
                    let mut holds = vec![0u32];
                    // Chosen with something else (`csel x1, x0, x1, eq`:
                    // the program's own fallback when the lookup fails).
                    let mut mixed = false;
                    let more = !crate::switches::on("KIRE_LOOKED_UP_A64_MORE_OFF");
                    for j in k + 1..(k + 9).min(n) {
                        let w2 = w_at(j);
                        if w2 & 0xfc00_0000 == 0x9400_0000
                            || w2 & 0x7c00_0000 == 0x1400_0000
                            || w2 & 0xff9f_fc1f == 0xd61f_0000
                        {
                            break;
                        }
                        if w2 & 0xffc0_0000 == 0xf900_0000 && holds.contains(&(w2 & 31)) {
                            if let Some(&b) = consts.get(&(w2 >> 5 & 31)) {
                                let g = b + (w2 >> 10 & 0xfff) as u64 * 8;
                                stored.entry(g).or_default().push(name.clone());
                                taken.insert(s.vma + 4 * j as u64);
                                if mixed {
                                    other.insert(g);
                                }
                            }
                            break;
                        }
                        // csel xd, xn, xm, cond (64-bit)
                        if more && w2 & 0xffe0_0c00 == 0x9a80_0000 {
                            let (rd, rn, rm) = (w2 & 31, w2 >> 5 & 31, w2 >> 16 & 31);
                            let from = holds.contains(&rn) || holds.contains(&rm);
                            holds.retain(|&h| h != rd);
                            if from {
                                holds.push(rd);
                                mixed = true;
                            }
                            consts.remove(&rd);
                            continue;
                        }
                        // add xd, xn, #imm: the global's address made after
                        // the call.
                        if more && w2 & 0xff80_0000 == 0x9100_0000 {
                            let (rd, rn) = (w2 & 31, w2 >> 5 & 31);
                            let imm = ((w2 >> 10 & 0xfff) as u64) << if w2 >> 22 & 1 == 1 { 12 } else { 0 };
                            match consts.get(&rn).copied() {
                                Some(b) => {
                                    consts.insert(rd, b + imm);
                                }
                                None => {
                                    consts.remove(&rd);
                                }
                            }
                            holds.retain(|&h| h != rd);
                            continue;
                        }
                        if w2 & 0xffe0_ffe0 == 0xaa00_03e0 && holds.contains(&(w2 >> 16 & 31)) {
                            holds.push(w2 & 31);
                            continue;
                        }
                        // (A page set for the store after it.)
                        if let Some((r, page)) = adrp(w2, s.vma + 4 * j as u64) {
                            holds.retain(|&h| h != r);
                            consts.insert(r, page);
                            continue;
                        }
                        let rd = w2 & 31;
                        holds.retain(|&h| h != rd);
                    }
                }
                // (A call keeps x19-x28.)
                consts.retain(|r, _| (19..=28).contains(r) || *r == 29);
                slot_of.retain(|r, _| (19..=28).contains(r));
                continue;
            }
            // Branches, returns: what registers held is lost.
            if w & 0x7c00_0000 == 0x1400_0000 || w & 0xff9f_fc1f == 0xd61f_0000 {
                consts.clear();
                slot_of.clear();
                continue;
            }
            if let Some((r, page)) = adrp(w, pc) {
                consts.insert(r, page);
                slot_of.remove(&r);
                continue;
            }
            // add xd, xn, #imm (64-bit)
            if w & 0xff80_0000 == 0x9100_0000 {
                let (rd, rn) = (w & 31, w >> 5 & 31);
                let imm = ((w >> 10 & 0xfff) as u64) << if w >> 22 & 1 == 1 { 12 } else { 0 };
                match consts.get(&rn).copied() {
                    Some(b) => {
                        consts.insert(rd, b + imm);
                    }
                    None => {
                        consts.remove(&rd);
                    }
                }
                slot_of.remove(&rd);
                continue;
            }
            // ldr xt, [xn, #imm]: an import slot's function.
            if w & 0xffc0_0000 == 0xf940_0000 {
                let (rt, rn) = (w & 31, w >> 5 & 31);
                let slot = consts.get(&rn).map(|b| b + (w >> 10 & 0xfff) as u64 * 8);
                consts.remove(&rt);
                match slot.filter(|g| slots.contains_key(g)) {
                    Some(g) => {
                        slot_of.insert(rt, g);
                    }
                    None => {
                        slot_of.remove(&rt);
                    }
                }
                continue;
            }
            // mov xd, xm
            if w & 0xffe0_ffe0 == 0xaa00_03e0 {
                let (rd, rm) = (w & 31, w >> 16 & 31);
                match consts.get(&rm).copied() {
                    Some(v) => consts.insert(rd, v),
                    None => consts.remove(&rd),
                };
                match slot_of.get(&rm).copied() {
                    Some(v) => slot_of.insert(rd, v),
                    None => slot_of.remove(&rd),
                };
                continue;
            }
            // Other stores and compares write no register; anything else
            // is taken to write its first operand's.
            let store = w & 0x0a00_0000 == 0x0800_0000 && w >> 22 & 1 == 0;
            let compare = w & 0x1f00_001f == 0x0b00_001f || w & 0x1f00_001f == 0x1100_001f;
            if !store && !compare {
                consts.remove(&(w & 31));
                slot_of.remove(&(w & 31));
            }
        }
    }
    split_stored(stored, &other, slots, out)
}

/// A Windows DLL's function by ordinal, when the DLL isn't there to say
/// (`ordinals.txt`: ws2_32's 23 is `socket`, xinput1_4's 100
/// `XInputGetStateEx`). `lib` as a program names it (`WS2_32.dll`,
/// `bin\XInput1_3.dll`). `KIRE_ORDINAL_TABLE_OFF` turns it off.
pub fn by_ordinal(lib: &str, ordinal: u64) -> Option<&'static str> {
    use std::sync::OnceLock;
    static TABLE: OnceLock<HashMap<(&'static str, u64), &'static str>> = OnceLock::new();
    if crate::switches::on("KIRE_ORDINAL_TABLE_OFF") {
        return None;
    }
    let table = TABLE.get_or_init(|| {
        include_str!("ordinals.txt")
            .lines()
            .filter(|l| !l.starts_with('#'))
            .filter_map(|l| {
                let mut t = l.split_whitespace();
                let (lib, o, name) = (t.next()?, t.next()?.parse().ok()?, t.next()?);
                Some(((lib, o), name))
            })
            .collect()
    });
    let base = lib.rsplit(['\\', '/']).next().unwrap_or(lib).to_ascii_lowercase();
    let base = base.strip_suffix(".dll").unwrap_or(&base);
    table.get(&(base, ordinal)).copied()
}

/// The functions of x86-64 code that wrap the looker (see `globals`):
/// called directly somewhere, their first call is the looker (through its
/// slot, or `thunk`) with the module and name registers as they came in,
/// and every `ret` after it, in address order up to the first jump back
/// or a few dozen instructions, returns what it returned.
fn lookup_wrappers(
    obj: &Obj,
    pe: bool,
    is_looker_slot: &dyn Fn(u64) -> bool,
    thunk: &dyn Fn(u64) -> bool,
) -> crate::hmap::HashSet<u64> {
    let mut out: crate::hmap::HashSet<u64> = Default::default();
    let (module, name) = if pe { (Register::RCX, Register::RDX) } else { (Register::RDI, Register::RSI) };
    let mut targets: crate::hmap::HashSet<u64> = Default::default();
    for s in obj.sections.iter().filter(|s| s.code && s.contents) {
        let mut d = Decoder::with_ip(64, &s.data, s.vma, DecoderOptions::NONE);
        let mut i = Instruction::default();
        while d.can_decode() {
            d.decode_out(&mut i);
            if i.mnemonic() == Mnemonic::Call && i.op0_kind() == OpKind::NearBranch64 {
                targets.insert(i.near_branch_target());
            }
        }
    }
    let looker_call = |i: &Instruction| -> bool {
        if !matches!(i.mnemonic(), Mnemonic::Call | Mnemonic::Jmp) {
            return false;
        }
        match i.op0_kind() {
            OpKind::NearBranch64 => thunk(i.near_branch_target()),
            OpKind::Memory if i.memory_base() == Register::RIP && i.memory_index() == Register::None => {
                is_looker_slot(i.memory_displacement64())
            }
            _ => false,
        }
    };
    for t in targets {
        let Some(s) = obj
            .sections
            .iter()
            .find(|s| s.code && s.contents && t >= s.vma && t < s.vma + s.data.len() as u64)
        else {
            continue;
        };
        let off = (t - s.vma) as usize;
        let mut d = Decoder::with_ip(64, &s.data[off..], t, DecoderOptions::NONE);
        let mut i = Instruction::default();
        // Up to the looker's call: the module and the name untouched.
        let mut called = false;
        for _ in 0..24 {
            if !d.can_decode() {
                break;
            }
            d.decode_out(&mut i);
            if looker_call(&i) {
                called = true;
                break;
            }
            let writes = i.op_count() > 0
                && i.op0_kind() == OpKind::Register
                && !matches!(i.mnemonic(), Mnemonic::Cmp | Mnemonic::Test | Mnemonic::Push)
                && matches!(i.op0_register().full_register(), r if r == module || r == name);
            if writes
                || matches!(i.mnemonic(), Mnemonic::Call | Mnemonic::Ret | Mnemonic::Jmp)
                || i.code() == Code::INVALID
                || i.is_jcc_short_or_near()
            {
                break;
            }
        }
        if !called {
            continue;
        }
        // A tail jump to it returns what it returns.
        if i.mnemonic() == Mnemonic::Jmp {
            out.insert(t);
            continue;
        }
        // After: the registers holding its result, and every `ret` with
        // rax one of them.
        let mut holds: Vec<Register> = vec![Register::RAX];
        let mut rets = 0;
        let mut ok = true;
        // (The furthest a jump forward goes: a `ret` past it ends the
        // function.)
        let mut reach = 0u64;
        // (What the holders were at each jump forward: after a `ret`, the
        // code at a jump's target goes on from there, not from the way
        // that returned: `pop rbx` before the first `ret`.)
        let mut at_jump: HashMap<u64, Vec<Register>> = HashMap::default();
        let mut dead = false;
        for _ in 0..64 {
            if !d.can_decode() {
                break;
            }
            d.decode_out(&mut i);
            if dead {
                match at_jump.get(&i.ip()) {
                    Some(h) => {
                        holds = h.clone();
                        dead = false;
                    }
                    None => continue,
                }
            }
            if i.is_jcc_short_or_near() || (i.mnemonic() == Mnemonic::Jmp && i.op0_kind() == OpKind::NearBranch64) {
                let t = i.near_branch_target();
                reach = reach.max(t);
                if t > i.ip() {
                    at_jump.entry(t).or_insert_with(|| holds.clone());
                }
                if i.mnemonic() == Mnemonic::Jmp && t > i.ip() {
                    dead = true;
                    continue;
                }
            }
            match i.mnemonic() {
                Mnemonic::Ret => {
                    if !holds.contains(&Register::RAX) {
                        ok = false;
                        break;
                    }
                    rets += 1;
                    if i.next_ip() > reach {
                        break;
                    }
                    dead = true;
                    continue;
                }
                Mnemonic::Call => {
                    holds.retain(|r| !matches!(r, Register::RAX | Register::RCX | Register::RDX | Register::R8 | Register::R9 | Register::R10 | Register::R11));
                    if !pe {
                        holds.retain(|r| !matches!(r, Register::RSI | Register::RDI));
                    }
                    continue;
                }
                Mnemonic::Jmp if i.op0_kind() != OpKind::NearBranch64 || i.near_branch_target() <= i.ip() => break,
                _ => {}
            }
            if i.code() == Code::INVALID {
                ok = false;
                break;
            }
            if i.op_count() > 0
                && i.op0_kind() == OpKind::Register
                && !matches!(i.mnemonic(), Mnemonic::Cmp | Mnemonic::Test | Mnemonic::Push)
            {
                let r = i.op0_register().full_register();
                let copy = i.mnemonic() == Mnemonic::Mov
                    && i.op_count() == 2
                    && i.op1_kind() == OpKind::Register
                    && holds.contains(&i.op1_register().full_register());
                // (`pop` of a saved register: not a holder now.)
                holds.retain(|&h| h != r);
                if copy {
                    holds.push(r);
                }
            }
        }
        if ok && rets > 0 {
            out.insert(t);
        }
    }
    out
}

/// The C name of a library's function by ordinal: the table's
/// (`by_ordinal`), else one made from the library and the number
/// (`ws2_32_ordinal_23`, `msjet35_ordinal_101`): real C, never taken for
/// the export's own name. `KIRE_ORDINAL_MADE_NAMES_OFF` leaves an unknown one
/// as None (printed `#23`).
pub fn ordinal_name(lib: &str, ordinal: u64) -> Option<String> {
    if let Some(n) = by_ordinal(lib, ordinal) {
        return Some(n.to_string());
    }
    if crate::switches::on("KIRE_ORDINAL_MADE_NAMES_OFF") {
        return None;
    }
    let base = lib.rsplit(['\\', '/']).next().unwrap_or(lib).to_ascii_lowercase();
    let base = base.strip_suffix(".dll").unwrap_or(&base);
    let mut id: String = base
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    if id.is_empty() || id.starts_with(|c: char| c.is_ascii_digit()) {
        id.insert(0, '_');
    }
    Some(format!("{id}_ordinal_{ordinal}"))
}
