//! Packed programs unpacked by running their own stub: from the entry
//! point in the emulator (`decompile::emulate`) until the program runs
//! code it wrote itself, outside the stub's section (the original entry
//! point a packer like UPX jumps to once it has decompressed the program
//! and looked its imports up). The image is then taken from memory, and
//! written as a PE file again: its sections as they are in memory, the
//! entry point the original one, and an import table rebuilt from what
//! the stub looked up (`GetProcAddress`), at the slots it stored them in.
//! The new file says what it is (its `.rsounp` section): the packer, the
//! original entry, how long the stub ran.
//!
//! An ELF program's stub (UPX's for Linux) is run as Linux starts a
//! program, its system calls given (`mmap` at fixed addresses, its own
//! file from /proc/self/exe), until it opens the program interpreter to
//! map: the program it unpacked is then in memory, written back as a
//! file with section headers made from its segments and dynamic table.
//!
//! A self-extractor is run the same way: what it writes with Windows'
//! file functions (reading its own file, `CreateFileA`, `WriteFile`) is
//! kept, file by file, with the programs it would start.
//!
//! Whatever the packer (UPX, or one written for the program), its own
//! code does the work; a stub that needs more than the emulator gives
//! (a debugger check, threads) stops, and says where.

use object::{Object, ObjectSection};

use crate::decompile::emulate::Machine;
use crate::model::{Arch, Obj};

/// Most instructions the stub runs (a large program's decompression takes
/// tens of millions, VMProtect's decryption of a small one 450 million).
const MAX_STEPS: u64 = 1_000_000_000;

/// An import the stub looked up, and where it put it.
#[derive(Clone, Debug)]
pub struct Import {
    pub library: String,
    /// The function's name, or `#N` for an ordinal.
    pub function: String,
    /// The slot the program calls it through (its address).
    pub slot: u64,
}

/// What running the stub gave.
#[derive(Clone, Debug)]
pub struct Unpacked {
    pub image_base: u64,
    /// Where the stub started (the packed file's entry point).
    pub entry: u64,
    /// Where it went into the code it wrote: the original entry point.
    pub original_entry: u64,
    pub steps: u64,
    /// The sections as they are in memory then: name, address, bytes.
    pub sections: Vec<(String, u64, Vec<u8>)>,
    pub imports: Vec<Import>,
    /// What it looked up that no slot holds (a function called through a
    /// register, or looked up and not kept).
    pub unplaced: Vec<(String, String)>,
    /// The packer, as the packed file says (`UPX 4.22`), if it does.
    pub packer: Option<String>,
    /// Code it wrote that the stub called first (a DLL's TLS callbacks).
    pub called: Vec<u64>,
}

/// What a self-extractor wrote, run.
#[derive(Clone, Debug)]
pub struct Extracted {
    pub entry: u64,
    pub steps: u64,
    /// The files it wrote: their names as it gave them, their bytes.
    pub files: Vec<(String, Vec<u8>)>,
    /// The programs it would have started (their command lines).
    pub launched: Vec<String>,
    /// How the run ended.
    pub ended: String,
}

/// What running a program's stub gave: the program it unpacked in
/// memory, or the files it wrote.
#[derive(Clone, Debug)]
pub enum Outcome {
    Image(Box<Unpacked>),
    Files(Extracted),
    /// A program written whole already (an ELF's), and what the run did.
    Rebuilt(Vec<u8>, String),
}

/// Whether `obj` is a Windows kernel-mode PE driver (`IMAGE_SUBSYSTEM_NATIVE`).
pub fn is_pe_driver(obj: &Obj) -> bool {
    if crate::switches::on("KIRE_KERNEL_DRIVER_OFF") {
        return false;
    }
    let d = obj.data;
    if d.len() < 0x40 || &d[..2] != b"MZ" {
        return false;
    }
    let pe = get32(d, 0x3c) as usize;
    if pe.saturating_add(24) > d.len() || &d[pe..pe + 4] != b"PE\0\0" {
        return false;
    }
    let coff = pe + 4;
    let optsize = get16(d, coff + 16) as usize;
    let opt = coff + 20;
    if optsize < 70 || opt.saturating_add(70) > d.len() {
        return false;
    }
    let magic = get16(d, opt);
    matches!(magic, 0x10b | 0x20b) && get16(d, opt + 68) == 1
}

/// Allocate and populate a `UNICODE_STRING` + UTF-16LE buffer using `poke`
/// so setup bytes do not count as program-written memory.
fn alloc_kernel_ustr(m: &mut Machine, ptr: u8, s: &str) -> Result<u64, String> {
    let utf16: Vec<u16> = s.encode_utf16().collect();
    let byte_len = (utf16.len() * 2) as u64;
    let hdr = if ptr == 8 { 16u64 } else { 8u64 };
    let base = m.alloc(hdr + byte_len + 2)?;
    let buf = base + hdr;
    for (i, ch) in utf16.iter().enumerate() {
        m.poke(buf + (i * 2) as u64, *ch as u64, 2)?;
    }
    m.poke(buf + byte_len, 0, 2)?;
    m.poke(base, byte_len, 2)?;
    m.poke(base + 2, byte_len + 2, 2)?;
    m.poke(base + ptr as u64, buf, ptr)?;
    Ok(base)
}

/// Set up fake `_DRIVER_OBJECT`, `_KLDR_DATA_TABLE_ENTRY`, `_DRIVER_EXTENSION`,
/// and `RegistryPath` for `DriverEntry(DriverObject, RegistryPath)`.
fn setup_driver_entry(
    obj: &Obj,
    m: &mut Machine,
    image_base: u64,
    entry: u64,
) -> Result<(u64, u64), String> {
    let ptr = if obj.bits64 { 8u8 } else { 4u8 };
    let img_end = obj
        .sections
        .iter()
        .filter(|s| s.alloc)
        .map(|s| s.end())
        .max()
        .unwrap_or(image_base + 0x10000);
    let img_size = img_end.saturating_sub(image_base).max(0x1000);

    let drv_obj = m.alloc(0x180)?;
    let drv_ext = m.alloc(0x40)?;
    let ldr = m.alloc(0x100)?;
    let reg_us = alloc_kernel_ustr(
        m,
        ptr,
        "\\Registry\\Machine\\System\\CurrentControlSet\\Services\\Driver",
    )?;
    let drv_name = alloc_kernel_ustr(m, ptr, "\\Driver\\Driver")?;

    m.poke(drv_ext, drv_obj, ptr)?;
    m.poke(ldr, ldr, ptr)?;
    m.poke(ldr + ptr as u64, ldr, ptr)?;
    if ptr == 8 {
        m.poke(ldr + 0x30, image_base, 8)?;
        m.poke(ldr + 0x38, entry, 8)?;
        m.poke(ldr + 0x40, img_size, 4)?;

        m.poke(drv_obj, 4, 2)?;
        m.poke(drv_obj + 2, 0x150, 2)?;
        m.poke(drv_obj + 0x18, image_base, 8)?;
        m.poke(drv_obj + 0x20, img_size, 4)?;
        m.poke(drv_obj + 0x28, ldr, 8)?;
        m.poke(drv_obj + 0x30, drv_ext, 8)?;
        for off in (0..16u64).step_by(2) {
            let v = m.read_uint(drv_name + off, 2).unwrap_or(0);
            m.poke(drv_obj + 0x38 + off, v, 2)?;
        }
        m.poke(drv_obj + 0x58, entry, 8)?;
    } else {
        m.poke(ldr + 0x18, image_base, 4)?;
        m.poke(ldr + 0x1c, entry, 4)?;
        m.poke(ldr + 0x20, img_size, 4)?;

        m.poke(drv_obj, 4, 2)?;
        m.poke(drv_obj + 2, 0xa8, 2)?;
        m.poke(drv_obj + 0x0c, image_base, 4)?;
        m.poke(drv_obj + 0x10, img_size, 4)?;
        m.poke(drv_obj + 0x14, ldr, 4)?;
        m.poke(drv_obj + 0x18, drv_ext, 4)?;
        for off in (0..8u64).step_by(2) {
            let v = m.read_uint(drv_name + off, 2).unwrap_or(0);
            m.poke(drv_obj + 0x1c + off, v, 2)?;
        }
        m.poke(drv_obj + 0x2c, entry, 4)?;
    }
    Ok((drv_obj, reg_us))
}

/// Run an export driver's `DllInitialize`, any `DriverObject->MajorFunction`
/// IRP handlers registered by `DriverEntry`, and any Warbird/MDL in-place
/// decryption routines.
fn exercise_kernel_driver(
    obj: &Obj,
    m: &mut Machine,
    entry: u64,
    drv_obj: u64,
    reg_us: u64,
) -> Result<u64, String> {
    use crate::decompile::emulate::Arg;
    let mut steps = 0u64;
    let ptr = if obj.bits64 { 8u8 } else { 4u8 };
    let in_code = |va: u64| obj.sections.iter().any(|s| s.code && s.contains(va));

    if let Some(file) = obj.file.as_ref()
        && let Ok(exports) = file.exports()
    {
        for ex in exports.flatten() {
            if let (
                object::NameOrOrdinal::Name(b"DllInitialize"),
                object::ExportTarget::Address { address: va },
            ) = (ex.name(), ex.target())
                && va != entry
                && in_code(va)
            {
                let er = m.call(va, &[Arg::Int(reg_us as i64)]);
                steps += er.steps;
            }
        }
    }

    // Dispatch fake IRPs through unique MajorFunction handlers registered by DriverEntry.
    let dev_off = if ptr == 8 { 0x08u64 } else { 0x04u64 };
    let mj_off = if ptr == 8 { 0x70u64 } else { 0x38u64 };
    let mut handlers: Vec<(u8, u64)> = Vec::new();
    let mut seen_fn = std::collections::HashSet::new();
    for mj in 0..28u64 {
        let fn_va = m.read_uint(drv_obj + mj_off + mj * ptr as u64, ptr).unwrap_or(0);
        if fn_va != 0 && fn_va != entry && in_code(fn_va) && seen_fn.insert(fn_va) {
            handlers.push((mj as u8, fn_va));
        }
    }
    if !handlers.is_empty() {
        let mut dev_obj = m.read_uint(drv_obj + dev_off, ptr).unwrap_or(0);
        if dev_obj == 0 {
            dev_obj = m.alloc(0x200)?;
            m.poke(dev_obj, 3, 2)?;
            if ptr == 8 {
                m.poke(dev_obj + 2, 0x150, 2)?;
                m.poke(dev_obj + 0x08, drv_obj, 8)?;
                m.poke(dev_obj + 0x30, 0x04, 4)?;
                m.poke(dev_obj + 0x40, dev_obj + 0x160, 8)?;
            } else {
                m.poke(dev_obj + 2, 0xb8, 2)?;
                m.poke(dev_obj + 0x08, drv_obj, 4)?;
                m.poke(dev_obj + 0x1c, 0x04, 4)?;
                m.poke(dev_obj + 0x28, dev_obj + 0xc0, 4)?;
            }
        }
        let irp = m.alloc(0x140)?;
        let io_stack = m.alloc(0x60)?;
        let file_obj = m.alloc(0xe0)?;
        let io_buf = m.alloc(0x100)?;
        m.poke(irp, 6, 2)?;
        if ptr == 8 {
            m.poke(irp + 2, 0x118, 2)?;
            m.poke(irp + 0x18, io_buf, 8)?;
            m.poke(irp + 0x42, 1, 1)?;
            m.poke(irp + 0x43, 1, 1)?;
            m.poke(irp + 0x70, io_buf, 8)?;
            m.poke(irp + 0xb8, io_stack, 8)?;

            m.poke(io_stack + 0x08, 0x100, 4)?;
            m.poke(io_stack + 0x10, 0x100, 4)?;
            m.poke(io_stack + 0x18, 0x0022_0000, 4)?;
            m.poke(io_stack + 0x20, io_buf, 8)?;
            m.poke(io_stack + 0x28, dev_obj, 8)?;
            m.poke(io_stack + 0x30, file_obj, 8)?;
        } else {
            m.poke(irp + 2, 0x94, 2)?;
            m.poke(irp + 0x0c, io_buf, 4)?;
            m.poke(irp + 0x22, 1, 1)?;
            m.poke(irp + 0x23, 1, 1)?;
            m.poke(irp + 0x3c, io_buf, 4)?;
            m.poke(irp + 0x60, io_stack, 4)?;

            m.poke(io_stack + 0x04, 0x100, 4)?;
            m.poke(io_stack + 0x08, 0x100, 4)?;
            m.poke(io_stack + 0x0c, 0x0022_0000, 4)?;
            m.poke(io_stack + 0x10, io_buf, 4)?;
            m.poke(io_stack + 0x14, dev_obj, 4)?;
            m.poke(io_stack + 0x18, file_obj, 4)?;
        }
        for (mj, fn_va) in handlers {
            m.poke(io_stack, mj as u64, 1)?;
            let status_off = if ptr == 8 { 0x30 } else { 0x18 };
            m.poke(irp + status_off, 0, ptr)?;
            m.poke(irp + status_off + ptr as u64, 0, ptr)?;
            let dr = m.call(fn_va, &[Arg::Int(dev_obj as i64), Arg::Int(irp as i64)]);
            steps += dr.steps;
        }
    }

    steps += decrypt_warbird_blocks(obj, m)?;
    Ok(steps)
}

fn warbird_gpr_idx(reg: iced_x86::Register) -> Option<usize> {
    use iced_x86::Register as R;
    Some(match reg {
        R::RAX | R::EAX | R::AX | R::AL => 0,
        R::RCX | R::ECX | R::CX | R::CL => 1,
        R::RDX | R::EDX | R::DX | R::DL => 2,
        R::RBX | R::EBX | R::BX | R::BL => 3,
        R::RSP | R::ESP | R::SP | R::SPL => 4,
        R::RBP | R::EBP | R::BP | R::BPL => 5,
        R::RSI | R::ESI | R::SI | R::SIL => 6,
        R::RDI | R::EDI | R::DI | R::DIL => 7,
        R::R8 | R::R8D | R::R8W | R::R8L => 8,
        R::R9 | R::R9D | R::R9W | R::R9L => 9,
        R::R10 | R::R10D | R::R10W | R::R10L => 10,
        R::R11 | R::R11D | R::R11W | R::R11L => 11,
        R::R12 | R::R12D | R::R12W | R::R12L => 12,
        R::R13 | R::R13D | R::R13W | R::R13L => 13,
        R::R14 | R::R14D | R::R14W | R::R14L => 14,
        R::R15 | R::R15D | R::R15W | R::R15L => 15,
        _ => return None,
    })
}

fn warbird_imm(instr: &iced_x86::Instruction, op: u32, bits64: bool) -> Option<u64> {
    use iced_x86::OpKind::*;
    let v = match instr.op_kind(op) {
        Immediate8 | Immediate16 | Immediate32 | Immediate64 | Immediate8to16
        | Immediate8to32 | Immediate8to64 | Immediate32to64 => instr.immediate(op),
        _ => return None,
    };
    Some(if bits64 { v } else { v & 0xffff_ffff })
}

/// Scan `bytes` at `base_va` with a constant/parameter tracker and invoke `on_call`
/// at every direct `call`/`jmp` targeting `targets`.
fn scan_warbird_calls<F>(
    bytes: &[u8],
    base_va: u64,
    bits64: bool,
    seed: Option<(u64, u64)>,
    targets: &std::collections::HashSet<u64>,
    mut on_call: F,
) where
    F: FnMut(u64, [Option<u64>; 16], &[Option<u64>]),
{
    use iced_x86::{Decoder, DecoderOptions, FlowControl, Mnemonic, OpKind, Register};
    let bitness = if bits64 { 64 } else { 32 };
    let end_va = base_va + bytes.len() as u64;
    let mut dec = Decoder::with_ip(bitness, bytes, base_va, DecoderOptions::NONE);
    let mut regs: [Option<u64>; 16] = [None; 16];
    let mut stack_slots: std::collections::HashMap<i64, u64> = std::collections::HashMap::new();
    type SavedState = ([Option<u64>; 16], std::collections::HashMap<i64, u64>);
    let mut branch_states: std::collections::HashMap<u64, SavedState> =
        std::collections::HashMap::new();
    let mut pushes: Vec<Option<u64>> = Vec::new();
    if let Some((a1, a2)) = seed {
        regs[1] = Some(a1);
        regs[2] = Some(a2);
    }
    let mut instr = iced_x86::Instruction::default();
    while dec.can_decode() {
        dec.decode_out(&mut instr);
        if let Some((saved_regs, saved_slots)) = branch_states.get(&instr.ip()).cloned() {
            for (r, sr) in regs.iter_mut().zip(saved_regs.iter()) {
                if r.is_none() {
                    *r = *sr;
                }
            }
            for (k, v) in saved_slots {
                stack_slots.entry(k).or_insert(v);
            }
        }
        if instr.is_invalid() {
            regs = [None; 16];
            pushes.clear();
            continue;
        }
        if instr.flow_control() == FlowControl::ConditionalBranch
            && matches!(
                instr.op0_kind(),
                OpKind::NearBranch64 | OpKind::NearBranch32 | OpKind::NearBranch16
            )
        {
            let bt = instr.near_branch_target();
            if bt > instr.ip() && bt < end_va {
                branch_states
                    .entry(bt)
                    .or_insert_with(|| (regs, stack_slots.clone()));
            }
        }
        match instr.mnemonic() {
            Mnemonic::Call | Mnemonic::Jmp => {
                if matches!(
                    instr.op0_kind(),
                    OpKind::NearBranch64 | OpKind::NearBranch32 | OpKind::NearBranch16
                ) {
                    let t = instr.near_branch_target();
                    if targets.contains(&t) {
                        on_call(t, regs, &pushes);
                    } else if instr.mnemonic() == Mnemonic::Jmp && t > instr.ip() && t < end_va {
                        branch_states
                            .entry(t)
                            .or_insert_with(|| (regs, stack_slots.clone()));
                    }
                }
                if instr.mnemonic() == Mnemonic::Call {
                    for v in [0usize, 1, 2, 8, 9, 10, 11] {
                        regs[v] = None;
                    }
                    pushes.clear();
                } else {
                    regs = [None; 16];
                    pushes.clear();
                }
            }
            Mnemonic::Ret | Mnemonic::Int3 => {
                regs = [None; 16];
                pushes.clear();
            }
            Mnemonic::Push if !bits64 => {
                let pv = if let Some(imm) = warbird_imm(&instr, 0, false) {
                    Some(imm)
                } else if instr.op0_kind() == OpKind::Register {
                    warbird_gpr_idx(instr.op0_register()).and_then(|r| regs[r])
                } else {
                    None
                };
                pushes.push(pv);
                if pushes.len() > 8 {
                    pushes.remove(0);
                }
            }
            Mnemonic::Lea => {
                if instr.op0_kind() == OpKind::Register
                    && let Some(d) = warbird_gpr_idx(instr.op0_register())
                {
                    if instr.is_ip_rel_memory_operand() {
                        regs[d] = Some(instr.ip_rel_memory_address());
                    } else {
                        regs[d] = None;
                    }
                }
            }
            Mnemonic::Mov => {
                if instr.op0_kind() == OpKind::Register
                    && let Some(d) = warbird_gpr_idx(instr.op0_register())
                {
                    if let Some(imm) = warbird_imm(&instr, 1, bits64) {
                        let is32 = instr.op0_register().size() == 4;
                        regs[d] = Some(if is32 { imm & 0xffff_ffff } else { imm });
                    } else if instr.op1_kind() == OpKind::Register {
                        regs[d] = warbird_gpr_idx(instr.op1_register()).and_then(|s| regs[s]);
                    } else if instr.op1_kind() == OpKind::Memory
                        && matches!(
                            instr.memory_base(),
                            Register::RSP | Register::RBP | Register::ESP | Register::EBP
                        )
                        && instr.memory_index() == Register::None
                    {
                        let key = instr.memory_displacement64() as i64;
                        regs[d] = stack_slots.get(&key).copied();
                    } else {
                        regs[d] = None;
                    }
                } else if instr.op0_kind() == OpKind::Memory
                    && instr.op1_kind() == OpKind::Register
                    && matches!(
                        instr.memory_base(),
                        Register::RSP | Register::RBP | Register::ESP | Register::EBP
                    )
                    && instr.memory_index() == Register::None
                    && let Some(s) = warbird_gpr_idx(instr.op1_register())
                {
                    let key = instr.memory_displacement64() as i64;
                    if let Some(val) = regs[s] {
                        stack_slots.insert(key, val);
                    } else {
                        stack_slots.remove(&key);
                    }
                }
            }
            Mnemonic::Xor | Mnemonic::Sub => {
                if instr.op0_kind() == OpKind::Register
                    && let Some(d) = warbird_gpr_idx(instr.op0_register())
                {
                    if instr.op1_kind() == OpKind::Register
                        && instr.op0_register() == instr.op1_register()
                    {
                        regs[d] = Some(0);
                    } else {
                        regs[d] = None;
                    }
                }
            }
            Mnemonic::And => {
                if instr.op0_kind() == OpKind::Register
                    && let Some(d) = warbird_gpr_idx(instr.op0_register())
                {
                    if warbird_imm(&instr, 1, bits64) == Some(0) {
                        regs[d] = Some(0);
                    } else {
                        regs[d] = None;
                    }
                }
            }
            Mnemonic::Cmp | Mnemonic::Test => {}
            _ => {
                if instr.op0_kind() == OpKind::Register
                    && let Some(d) = warbird_gpr_idx(instr.op0_register())
                {
                    regs[d] = None;
                }
            }
        }
    }
}

fn slice_has_rel32_to(bytes: &[u8], base_va: u64, targets: &std::collections::HashSet<u64>) -> bool {
    if bytes.len() < 5 {
        return false;
    }
    for i in 0..=bytes.len() - 5 {
        if matches!(bytes[i], 0xe8 | 0xe9) {
            let rel = i32::from_le_bytes([bytes[i + 1], bytes[i + 2], bytes[i + 3], bytes[i + 4]]);
            let t = (base_va + i as u64 + 5).wrapping_add(rel as i64 as u64);
            if targets.contains(&t) {
                return true;
            }
        }
    }
    false
}

/// Find and execute Warbird / MDL in-place block decryption routines across
/// all code sections (including nested decryption calls revealed in `PAGEwx*`).
fn decrypt_warbird_blocks(obj: &Obj, m: &mut Machine) -> Result<u64, String> {
    use crate::decompile::emulate::Arg;
    use std::collections::HashSet;

    const MDL_APIS: &[&str] = &[
        "IoAllocateMdl",
        "MmMapLockedPagesSpecifyCache",
        "MmMapLockedPages",
        "MmChangeImageProtection",
    ];
    let slots = crate::functions::import_slots(obj);
    let has_mdl = slots.iter().any(|(_, imp)| {
        let bare = imp.name.split('@').next().unwrap_or(&imp.name);
        MDL_APIS.contains(&bare)
    });
    if !has_mdl {
        return Ok(0);
    }
    let iat_vas: HashSet<u64> = slots.iter().map(|(va, _)| *va).collect();
    let is_data_va = |va: u64| -> bool {
        !iat_vas.contains(&va)
            && obj
                .sections
                .iter()
                .any(|s| s.alloc && !s.code && s.contains(va))
    };

    let funcs = crate::functions::find(obj, true, None);
    let mut level0: HashSet<usize> = HashSet::new();
    for c in &funcs.calls {
        if let Some(imp) = &c.import {
            let bare = imp.name.split('@').next().unwrap_or(&imp.name);
            if MDL_APIS.contains(&bare) {
                level0.insert(c.caller);
            }
        }
    }
    if level0.is_empty() {
        return Ok(0);
    }
    let mut level1: HashSet<usize> = HashSet::new();
    for c in &funcs.calls {
        if let Some(t) = c.callee
            && level0.contains(&t)
            && !level0.contains(&c.caller)
        {
            level1.insert(c.caller);
        }
    }
    let mut level2: HashSet<usize> = HashSet::new();
    for c in &funcs.calls {
        if let Some(t) = c.callee
            && level1.contains(&t)
            && !level0.contains(&c.caller)
            && !level1.contains(&c.caller)
        {
            level2.insert(c.caller);
        }
    }

    let fn_len = |idx: usize| -> usize {
        let f = &funcs.list[idx];
        if f.size > 0 {
            (f.size as usize).min(0x4000)
        } else {
            let sec_end = obj
                .sections
                .iter()
                .find(|s| s.contains(f.address))
                .map(|s| s.end())
                .unwrap_or(f.address + 0x400);
            let next_fn = funcs
                .list
                .get(idx + 1)
                .map(|nf| nf.address)
                .filter(|&a| a > f.address && a <= sec_end)
                .unwrap_or(sec_end);
            next_fn.saturating_sub(f.address).min(0x4000) as usize
        }
    };

    // Identify 2-arg decrypt wrappers `(a1, a2) -> core(a1, a2, 0)` and 3-arg core engines.
    const PARAM_A1: u64 = 0xffff_fffe_0000_0001;
    const PARAM_A2: u64 = 0xffff_fffe_0000_0002;
    let lower_vas: HashSet<u64> = level0
        .iter()
        .chain(level1.iter())
        .map(|&i| funcs.list[i].address)
        .collect();

    let mut decrypt_2arg: HashSet<u64> = HashSet::new();
    let mut core_3arg: HashSet<u64> = HashSet::new();
    let mut reject_2arg: HashSet<u64> = HashSet::new();

    for &idx in level1.iter().chain(level2.iter()) {
        let fva = funcs.list[idx].address;
        let len = fn_len(idx);
        let Ok(bytes) = m.read(fva, len) else {
            continue;
        };
        let mut passes_zero = None;
        let mut passes_other = false;
        scan_warbird_calls(
            &bytes,
            fva,
            obj.bits64,
            Some((PARAM_A1, PARAM_A2)),
            &lower_vas,
            |target, regs, pushes| {
                if obj.bits64 {
                    if regs[1] == Some(PARAM_A1) && regs[2] == Some(PARAM_A2) {
                        if regs[8] == Some(0) {
                            passes_zero = Some(target);
                        } else {
                            passes_other = true;
                        }
                    }
                } else if pushes.len() >= 3 {
                    let n = pushes.len();
                    if pushes[n - 3] == Some(0) {
                        passes_zero = Some(target);
                    } else {
                        passes_other = true;
                    }
                }
            },
        );
        if let Some(core) = passes_zero
            && !passes_other
        {
            decrypt_2arg.insert(fva);
            core_3arg.insert(core);
        } else if passes_other {
            reject_2arg.insert(fva);
        }
    }

    // Fallback for single-layer 2-arg MDL decryptors without a 3-arg core `(desc, state, is_enc)`.
    if decrypt_2arg.is_empty() && core_3arg.is_empty() {
        for &idx in level0.iter().chain(level1.iter()) {
            let fva = funcs.list[idx].address;
            if !reject_2arg.contains(&fva) {
                decrypt_2arg.insert(fva);
            }
        }
    }

    let mut all_targets: HashSet<u64> = decrypt_2arg.union(&core_3arg).copied().collect();
    all_targets.retain(|t| !reject_2arg.contains(t));
    if all_targets.is_empty() {
        return Ok(0);
    }

    let fn_ranges: Vec<(u64, usize)> = (0..funcs.list.len())
        .filter(|&i| obj.sections.iter().any(|s| s.code && s.contains(funcs.list[i].address)))
        .map(|i| (funcs.list[i].address, fn_len(i)))
        .filter(|&(_, l)| l >= 5)
        .collect();

    let mut done_blocks: HashSet<(u64, u64)> = HashSet::new();
    let mut total_steps = 0u64;

    for _round in 0..6 {
        let mut pending: Vec<(u64, u64, u64, bool)> = Vec::new();
        let mut record = |callee: u64, regs: [Option<u64>; 16], pushes: &[Option<u64>]| {
            if decrypt_2arg.contains(&callee) {
                let pair = if obj.bits64 {
                    regs[1].zip(regs[2])
                } else if let Some(p) = regs[1].zip(regs[2]) {
                    Some(p)
                } else if pushes.len() >= 2 {
                    let n = pushes.len();
                    pushes[n - 1].zip(pushes[n - 2])
                } else {
                    None
                };
                if let Some((desc, state)) = pair
                    && desc != state
                    && is_data_va(desc)
                    && is_data_va(state)
                    && !done_blocks.contains(&(desc, state))
                {
                    pending.push((callee, desc, state, false));
                }
            } else if core_3arg.contains(&callee) {
                let triple = if obj.bits64 {
                    match (regs[1], regs[2], regs[8]) {
                        (Some(d), Some(s), Some(0)) => Some((d, s)),
                        _ => None,
                    }
                } else if pushes.len() >= 3 {
                    let n = pushes.len();
                    match (pushes[n - 1], pushes[n - 2], pushes[n - 3]) {
                        (Some(d), Some(s), Some(0)) => Some((d, s)),
                        _ => None,
                    }
                } else {
                    None
                };
                if let Some((desc, state)) = triple
                    && desc != state
                    && is_data_va(desc)
                    && is_data_va(state)
                    && !done_blocks.contains(&(desc, state))
                {
                    pending.push((callee, desc, state, true));
                }
            }
        };

        // 1. Scan all known function ranges using live memory bytes (covers `.text`,
        // `PAGE`, `INIT`, and `.pdata`-backed `PAGEwx*` functions once decrypted).
        let mut covered: Vec<(u64, u64)> = Vec::with_capacity(fn_ranges.len());
        for &(fva, len) in &fn_ranges {
            covered.push((fva, fva + len as u64));
            let Ok(bytes) = m.read(fva, len) else {
                continue;
            };
            if !slice_has_rel32_to(&bytes, fva, &all_targets) {
                continue;
            }
            scan_warbird_calls(&bytes, fva, obj.bits64, None, &all_targets, &mut record);
        }
        covered.sort_unstable_by_key(|r| r.0);

        // 2. Also scan any uncovered `0xE8`/`0xE9` call sites in executable sections
        // (such as newly decrypted `PAGEwx*` helpers without `.pdata` entries).
        for sec in obj.sections.iter().filter(|s| s.code && s.size >= 5) {
            let Ok(bytes) = m.read(sec.vma, sec.size as usize) else {
                continue;
            };
            for i in 0..=bytes.len() - 5 {
                if !matches!(bytes[i], 0xe8 | 0xe9) {
                    continue;
                }
                let call_va = sec.vma + i as u64;
                let rel =
                    i32::from_le_bytes([bytes[i + 1], bytes[i + 2], bytes[i + 3], bytes[i + 4]]);
                let target = (call_va + 5).wrapping_add(rel as i64 as u64);
                if !all_targets.contains(&target) {
                    continue;
                }
                let in_cov = covered
                    .binary_search_by(|&(lo, hi)| {
                        if call_va < lo {
                            std::cmp::Ordering::Greater
                        } else if call_va >= hi {
                            std::cmp::Ordering::Less
                        } else {
                            std::cmp::Ordering::Equal
                        }
                    })
                    .is_ok();
                if in_cov {
                    continue;
                }
                let win_start = i.saturating_sub(48);
                let win_end = (i + 5).min(bytes.len());
                // Find the earliest clean instruction boundary in the window that lands on `call_va`.
                let bitness = if obj.bits64 { 64 } else { 32 };
                let mut best_off = i;
                for start_off in win_start..i {
                    let mut dec = iced_x86::Decoder::with_ip(
                        bitness,
                        &bytes[start_off..win_end],
                        sec.vma + start_off as u64,
                        iced_x86::DecoderOptions::NONE,
                    );
                    let mut ok = false;
                    let mut ins = iced_x86::Instruction::default();
                    while dec.can_decode() {
                        dec.decode_out(&mut ins);
                        if ins.is_invalid() {
                            break;
                        }
                        if ins.ip() == call_va {
                            ok = true;
                            break;
                        }
                        if ins.ip() > call_va {
                            break;
                        }
                    }
                    if ok {
                        best_off = start_off;
                        break;
                    }
                }
                scan_warbird_calls(
                    &bytes[best_off..win_end],
                    sec.vma + best_off as u64,
                    obj.bits64,
                    None,
                    &all_targets,
                    &mut record,
                );
            }
        }

        if pending.is_empty() {
            break;
        }
        // Prefer 2-arg wrapper calls over raw 3-arg core calls when both exist for the same block.
        pending.sort_by_key(|&(_, d, s, is_core)| (is_core, d, s));
        let mut ran_any = false;
        for (callee, desc, state, is_core) in pending {
            if !done_blocks.insert((desc, state)) {
                continue;
            }
            // Skip blocks already marked decrypted (`*(u32*)state != 0`).
            if m.read_uint(state, 4).unwrap_or(1) != 0 {
                continue;
            }
            let cr = if is_core {
                m.call(
                    callee,
                    &[Arg::Int(desc as i64), Arg::Int(state as i64), Arg::Int(0)],
                )
            } else {
                m.call(callee, &[Arg::Int(desc as i64), Arg::Int(state as i64)])
            };
            total_steps += cr.steps;
            if is_core && cr.stop.is_none() && (cr.ret_int as i32) >= 0 {
                let _ = m.write_uint(state, 1, 4);
            }
            ran_any = true;
        }
        if !ran_any {
            break;
        }
    }
    Ok(total_steps)
}

/// Run the stub of `obj` until it reaches the code it unpacked, or ends
/// having written files (`max_steps`: optional instruction cap; `None` uses
/// `KIRE_UNPACK_STEPS` when set, otherwise `MAX_STEPS`).
pub fn unpack(obj: &Obj, max_steps: Option<u64>) -> Result<Outcome, String> {
    // .NET Single-File apphost bundle: extract embedded assemblies directly without emulation.
    if let Some(bundle) = crate::dotnet::bundle::parse_bundle(obj.data) {
        let mut files = Vec::new();
        let ((), left) = crate::util::left_out::during(|| {
            for entry in &bundle.entries {
                if let Some(bytes) = crate::dotnet::bundle::extract_entry(obj.data, entry) {
                    files.push((entry.relative_path.clone(), bytes));
                }
            }
        });
        let left = left.map(|l| format!("; {l}")).unwrap_or_default();
        if !files.is_empty() {
            let n = files.len();
            return Ok(Outcome::Files(Extracted {
                entry: obj.file.as_ref().map_or(0, |f| f.entry()),
                steps: 0,
                files,
                launched: Vec::new(),
                ended: format!(
                    ".NET Single-File bundle v{}.{} ({n} files extracted{left})",
                    bundle.major_version, bundle.minor_version
                ),
            }));
        }
    }
    let step_limit = max_steps
        .or_else(|| {
            crate::switches::var("KIRE_UNPACK_STEPS")
                .ok()
                .and_then(|s| s.parse().ok())
        })
        .unwrap_or(MAX_STEPS);
    let file = obj.file.as_ref().ok_or("not a PE file")?;
    if file.format() == object::BinaryFormat::Elf {
        return unpack_elf(obj, step_limit);
    }
    if file.format() != object::BinaryFormat::Pe {
        return Err("only PE files are unpacked so far".into());
    }
    if !matches!(obj.arch, Arch::X86 | Arch::X86_64) {
        return Err("only x86 programs are unpacked so far".into());
    }
    let entry = file.entry();
    let image_base = file.relative_address_base();
    let stub = obj
        .sections
        .iter()
        .find(|s| s.alloc && s.contains(entry))
        .ok_or_else(|| format!("the entry point 0x{entry:x} isn't in a section"))?;
    let ctx = crate::decompile::context_with(obj, Box::new(|_| None), Vec::new());
    let mut m = Machine::with_libraries(obj, &ctx, Vec::new())?;
    m.link(&Default::default())?;
    m.map_headers();
    let driver = is_pe_driver(obj);
    // (A kernel32 for a stub that finds it by itself; Windows programs.
    // For a Windows kernel driver (`IMAGE_SUBSYSTEM_NATIVE`), stand in for
    // the kernel (`KPCR`, `KUSER_SHARED_DATA`, `/GS` cookie) instead.)
    if driver {
        m.windows_kernel_driver()?;
    } else if obj.format_name.starts_with("pe") && !crate::switches::on("KIRE_UNPACK_KERNEL32_OFF") {
        m.windows_kernel32()?;
        m.windows_blocks()?;
    }
    m.max_steps = step_limit;
    m.stop_on_written = Some((stub.vma, stub.end()));
    if stub.name.starts_with(".vmp") {
        m.stop_on_oep_in = obj
            .sections
            .iter()
            .filter(|s| s.code && !s.name.starts_with(".vmp") && s.size > 0)
            .map(|s| (s.vma, s.end()))
            .collect();
    }
    m.unset_flags_clear = true;
    // (Its messages and the like do nothing.)
    m.lenient = true;
    m.capture_pre_error = true;
    // (A DLL's entry is `DllMain(instance, DLL_PROCESS_ATTACH, 0)`; a
    // kernel export driver also sets `IMAGE_FILE_DLL` alongside
    // `IMAGE_SUBSYSTEM_NATIVE`, so check `driver` first.)
    let dll = matches!(file.flags(), object::FileFlags::Coff { characteristics }
        if characteristics.0 & object::pe::IMAGE_FILE_DLL.0 != 0);
    let mut driver_ctx = None;
    let args: Vec<crate::decompile::emulate::Arg> = if driver {
        use crate::decompile::emulate::Arg;
        let (drv_obj, reg_us) = setup_driver_entry(obj, &mut m, image_base, entry)?;
        driver_ctx = Some((drv_obj, reg_us));
        vec![Arg::Int(drv_obj as i64), Arg::Int(reg_us as i64)]
    } else if dll {
        use crate::decompile::emulate::Arg;
        vec![Arg::Int(image_base as i64), Arg::Int(1), Arg::Int(0)]
    } else if obj.format_name == "lx-i386" {
        // An OS/2 program's entry is passed its module handle, a word
        // kept, its environment and its command line (the program's path,
        // then its arguments: none), as DosGetInfoBlocks's PIB has them.
        use crate::decompile::emulate::Arg;
        let name = std::path::Path::new(&obj.path)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "program.exe".into());
        let mut block = vec![0u8, 0];
        let cmd = block.len() as u64;
        block.extend_from_slice(format!("C:\\program\\{name}").as_bytes());
        block.extend_from_slice(&[0, 0, 0]);
        let at = m.alloc(block.len() as u64)?;
        m.write(at, &block)?;
        vec![
            Arg::Int(0x1234),
            Arg::Int(0),
            Arg::Int(at as i64),
            Arg::Int((at + cmd) as i64),
        ]
    } else {
        Vec::new()
    };
    let mut r = m.call(entry, &args);
    // (Code it wrote that the stub calls, rather than jumps to, is a
    // callback of the program's (UPX calls a DLL's TLS callbacks): run
    // through, back to the stub, and on.)
    let mut called = Vec::new();
    let mut steps = 0;
    while let Some(at) = r.reached
        && let Some(ret) = m.top_of_stack()
        && ((ret >= stub.vma && ret < stub.end())
            || matches!(m.region(ret), Some("heap") | Some("mapped")))
        && called.len() < 16
    {
        called.push(at);
        steps += r.steps;
        m.stop_on_written = None;
        m.stop_at = Some(ret);
        let back = m.resume(at);
        steps += back.steps;
        if back.paused != Some(ret) {
            r = back;
            break;
        }
        m.stop_at = None;
        m.stop_on_written = Some((stub.vma, stub.end()));
        r = m.resume(ret);
    }
    r.steps += steps;
    if let Some((drv_obj, reg_us)) = driver_ctx
        && r.reached.is_none()
    {
        m.stop_on_written = None;
        r.steps += exercise_kernel_driver(obj, &mut m, entry, drv_obj, reg_us)?;
    }
    if r.reached.is_none() {
        m.restore_pre_error_if_any();
    }
    // Multi-layer packer stubs (e.g. double-packed UPX): if the first OEP
    // itself starts with a known packer stub prologue (`pushad; mov esi, ...`
    // or `pushfq`/UPX x64 stub), keep unpacking through up to 4 layers.
    let mut layer_steps = r.steps;
    for _ in 0..3 {
        let Some(oep) = r.reached else { break };
        if !looks_like_nested_stub(&mut m, oep, obj.bits64) {
            break;
        }
        let oep_page = oep & !0xfff;
        m.written.clear();
        m.stop_on_written = Some((oep_page, oep_page.saturating_add(0x2000)));
        let next = m.resume(oep);
        layer_steps = layer_steps.saturating_add(next.steps);
        if next.reached.is_some() {
            r = next;
        } else {
            break;
        }
    }
    r.steps = layer_steps;
    let mut facts = Vec::new();
    crate::packing::facts(obj, &mut facts);
    let packer = facts
        .iter()
        .find(|f| f.what == "packer")
        .map(|f| f.value.clone());
    let files: Vec<(String, Vec<u8>)> = m
        .vfiles
        .iter()
        .filter(|f| f.written && !f.data.is_empty())
        .map(|f| (f.name.clone(), f.data.clone()))
        .collect();
    let sec_page_end = |s: &crate::model::Section<'_>| -> u64 {
        let next_vma = obj
            .sections
            .iter()
            .filter(|x| x.alloc && x.vma > s.vma)
            .map(|x| x.vma)
            .min()
            .unwrap_or(u64::MAX);
        (s.vma + s.size.next_multiple_of(0x1000))
            .min(next_vma)
            .max(s.end())
    };
    let in_place_code = r.reached.is_none()
        && files.is_empty()
        && !crate::switches::on("KIRE_UNPACK_IN_PLACE_OFF")
        && obj
            .sections
            .iter()
            .filter(|s| (s.code || (packer.is_some() && s.alloc)) && s.vma != stub.vma && s.size > 0)
            .any(|s| m.written.range(s.vma..sec_page_end(s)).next().is_some());
    let Some(original_entry) = r.reached.or_else(|| in_place_code.then_some(entry)) else {
        let why = match (&r.stop, r.exit) {
            (_, Some(c)) => format!("the program exited (code {c})"),
            (Some(s), _) => match r.at {
                Some(a) => format!("the program stopped at 0x{a:x}: it {s}"),
                None => format!("the program stopped: it {s}"),
            },
            (None, None) => "the program returned".into(),
        };
        if !files.is_empty() {
            return Ok(Outcome::Files(Extracted {
                entry,
                steps: r.steps,
                files,
                launched: m.launched.clone(),
                ended: why,
            }));
        }
        // (What it showed, when it gave up with a message: a protector's
        // "Protection Error".)
        let shown: Vec<String> = m
            .messages
            .iter()
            .map(|(c, t)| format!("\"{}: {}\"", c.trim(), t.trim()))
            .collect();
        let shown = if shown.is_empty() {
            String::new()
        } else {
            format!("; it showed {}", shown.join(", "))
        };
        return Err(format!(
            "{why} without running code it wrote or writing a file (after {} instructions){shown}",
            r.steps
        ));
    };
    // The image as it is now (including any bytes written into a section's
    // mapped page tail before the next section, where protectors such as
    // VMProtect store their runtime heap pointer).
    let p = if obj.bits64 { 8 } else { 4 };
    let preserve_static_imports = in_place_code || stub.name.starts_with(".vmp");
    let static_imports = if preserve_static_imports {
        crate::functions::import_slots(obj)
    } else {
        Vec::new()
    };
    let orig_static_slots: std::collections::HashSet<u64> =
        static_imports.iter().map(|(s, _)| *s).collect();
    let mut copied_static_by_addr: std::collections::HashMap<u64, (String, String)> =
        std::collections::HashMap::new();
    for (_, imp) in &static_imports {
        if let Some(lib) = &imp.library
            && let Some(t) = m.imported_thunk(&imp.name)
        {
            copied_static_by_addr
                .entry(t)
                .or_insert_with(|| (lib.clone(), imp.name.clone()));
        }
    }
    let mut sections = Vec::new();
    for s in obj.sections.iter().filter(|s| s.alloc && s.size > 0) {
        let tail_written = m.written.range(s.end()..sec_page_end(s)).next().is_some();
        let full = if tail_written {
            sec_page_end(s).saturating_sub(s.vma)
        } else {
            s.size
        };
        let n = full.min(1 << 28) as usize;
        let mut bytes = Vec::with_capacity(n);
        for off in (0..n).step_by(4096) {
            let k = 4096.min(n - off);
            bytes.extend(m.read(s.vma + off as u64, k)?);
        }
        sections.push((s.name.clone(), s.vma, bytes));
    }
    let slice_refs: Vec<&[u8]> = sections.iter().map(|s| s.2.as_slice()).collect();
    let max_extra = 64usize.saturating_sub(sections.len());
    if !driver
        && let Ok(heap_segs) = m.referenced_heap(&slice_refs)
    {
        for (hva, hbytes) in heap_segs.into_iter().take(max_extra) {
            if hva >= image_base && hva - image_base + hbytes.len() as u64 <= u32::MAX as u64 {
                sections.push((".rsoheap".to_string(), hva, hbytes));
            }
        }
    }
    // The slots holding what the stub looked up: words of the image equal
    // to the addresses standing in for them.
    let mut by_addr: std::collections::HashMap<u64, (String, String)> = m
        .lib_names
        .iter()
        .filter_map(|(&a, nf)| {
            let (f, l) = nf.split_once('@')?;
            Some((a, (l.to_string(), f.to_string())))
        })
        .collect();
    for (l, f, a) in &m.looked_up {
        by_addr.insert(*a, (l.clone(), f.clone()));
    }
    let mut imports = Vec::new();
    let mut placed = std::collections::HashSet::new();
    let mut slot_taken = std::collections::HashSet::new();
    for (_, vma, bytes) in &sections {
        for (i, w) in bytes.chunks_exact(p).enumerate() {
            let mut x = [0u8; 8];
            x[..p].copy_from_slice(w);
            let v = u64::from_le_bytes(x);
            let slot = vma + (i * p) as u64;
            let found = by_addr.get(&v).or_else(|| {
                (m.written.contains(&slot) && !orig_static_slots.contains(&slot))
                    .then(|| copied_static_by_addr.get(&v))
                    .flatten()
            });
            if let Some((l, f)) = found {
                imports.push(Import {
                    library: l.clone(),
                    function: f.clone(),
                    slot,
                });
                placed.insert(v);
                slot_taken.insert(slot);
            }
        }
    }
    if preserve_static_imports {
        if !imports.is_empty() {
            // Preserve untouched static PE imports alongside dynamically
            // resolved slots (`MmGetSystemRoutineAddress` / `GetProcAddress`)
            // when `.rsounp` replaces the PE import directory.
            for (slot, imp) in &static_imports {
                let cur_v = m.read_uint(*slot, p as u8).unwrap_or(0);
                if !slot_taken.contains(slot)
                    && (!m.written.contains(slot) || m.vm_thunk_name(cur_v).is_some())
                    && let Some(lib) = &imp.library
                {
                    imports.push(Import {
                        library: lib.clone(),
                        function: imp.name.clone(),
                        slot: *slot,
                    });
                }
            }
        } else {
            // Restore original file bytes in untouched static IAT slots so
            // `Machine::link`'s stand-in thunk addresses don't leak into `.rdata`.
            for (slot, _) in &static_imports {
                let cur_v = m.read_uint(*slot, p as u8).unwrap_or(0);
                if m.written.contains(slot) && m.vm_thunk_name(cur_v).is_none() {
                    continue;
                }
                if let Some(orig_sec) = obj.sections.iter().find(|s| {
                    *slot >= s.vma && *slot + p as u64 <= s.vma + s.data.len() as u64
                }) && let Some((_, vma, bytes)) = sections.iter_mut().find(|(_, vma, b)| {
                    *slot >= *vma && *slot + p as u64 <= *vma + b.len() as u64
                }) {
                    let so = (*slot - orig_sec.vma) as usize;
                    let dst = (*slot - *vma) as usize;
                    bytes[dst..dst + p].copy_from_slice(&orig_sec.data[so..so + p]);
                }
            }
        }
    }
    let unplaced = m
        .looked_up
        .iter()
        .filter(|x| !placed.contains(&x.2))
        .map(|x| (x.0.clone(), x.1.clone()))
        .collect();
    Ok(Outcome::Image(Box::new(Unpacked {
        image_base,
        entry,
        original_entry,
        steps: r.steps,
        sections,
        imports,
        unplaced,
        packer,
        called,
    })))
}

/// An ELF program's stub run as Linux starts a program (its stack with
/// the auxiliary vector), until it opens a file of the system's (the
/// program interpreter it maps next): the program it unpacked is then in
/// memory, its own ELF header at its start.
fn unpack_elf(obj: &Obj, step_limit: u64) -> Result<Outcome, String> {
    let file = obj.file.as_ref().ok_or("not an ELF file")?;
    // (The stub runs as Linux starts it on either: what it does is the
    // system's, its own machine's instructions run by the emulator.)
    let machine: u16 = match obj.arch {
        Arch::X86 => 3,
        Arch::X86_64 => 62,
        Arch::Aarch64 if !crate::switches::on("KIRE_UNPACK_AARCH64_OFF") => 183,
        _ => return Err("only x86, x86-64, and AArch64 ELF programs are unpacked so far".into()),
    };
    let is_32 = obj.arch == Arch::X86;
    let entry = file.entry();
    let ctx = crate::decompile::context_with(obj, Box::new(|_| None), Vec::new());
    let mut m = Machine::with_libraries(obj, &ctx, Vec::new())?;
    m.map_segments();
    // The dynamic linker's work, for a program that has it done (its
    // relocations, its imports filled with stand-ins; VMProtect's stub
    // calls the C library through them): none for UPX's static stubs.
    m.link(&Default::default())?;
    m.mapped_code = true;
    m.unset_flags_clear = true;
    m.max_steps = step_limit;
    let d = obj.data;
    let rd = |o: usize, n: usize| -> u64 {
        let mut b = [0u8; 8];
        b[..n].copy_from_slice(&d[o..o + n]);
        u64::from_le_bytes(b)
    };
    if d.len() < if is_32 { 52 } else { 64 } {
        return Err("not an ELF file".into());
    }
    let (phoff, phentsize, phnum) = if is_32 {
        (rd(28, 4), rd(42, 2).max(32), rd(44, 2))
    } else {
        (rd(32, 8), rd(54, 2).max(56), rd(56, 2))
    };
    // The program's own code segments other than the stub's (the entry's,
    // DT_INIT's): a protector decrypts the program there in place, and
    // running what it wrote there is the program starting.
    let init_at = crate::decompile::emulate::elf_dynamic_tags(d)
        .and_then(|(t, _)| t.get(&12).copied())
        .unwrap_or(entry);
    let mut in_place: Vec<(u64, u64)> = Vec::new();
    // (And its segments not marked executable: UPX's first one, which the
    // stub fills with the program and makes executable. Running code
    // written there is the program starting too: a static program has no
    // interpreter for the stub to open first.)
    let mut also_stop: Vec<(u64, u64)> = Vec::new();
    let mut phdr_va: Option<u64> = None;
    let mut load_phdr_va: Option<u64> = None;
    for i in 0..phnum as usize {
        let o = phoff as usize + i * phentsize as usize;
        if o + if is_32 { 32 } else { 56 } > d.len() {
            break;
        }
        let (t, fl, poff, va, fsz, msz) = if is_32 {
            (
                rd(o, 4),
                rd(o + 24, 4),
                rd(o + 4, 4),
                rd(o + 8, 4),
                rd(o + 16, 4),
                rd(o + 20, 4),
            )
        } else {
            (
                rd(o, 4),
                rd(o + 4, 4),
                rd(o + 8, 8),
                rd(o + 16, 8),
                rd(o + 32, 8),
                rd(o + 40, 8),
            )
        };
        if t == 6 && va != 0 {
            phdr_va = Some(va);
        } else if t == 1 && load_phdr_va.is_none() && poff <= phoff && phoff < poff + fsz {
            load_phdr_va = Some(va + (phoff - poff));
        }
        let has = |a: u64| a >= va && a < va + msz;
        let is_stub = has(init_at) || (init_at == entry && has(entry));
        // (Whole pages: VMProtect writes the program's original code at
        // its old addresses, in the page of a segment of one byte.)
        if t == 1 && fl & 1 != 0 && msz > 0 && !is_stub {
            in_place.push((va & !0xfff, align(va + msz, 0x1000)));
        } else if t == 1 && fl & 1 == 0 && msz > 0 && !is_stub {
            also_stop.push((va & !0xfff, align(va + msz, 0x1000)));
        }
    }
    let at_phdr = phdr_va.or(load_phdr_va).unwrap_or(phoff);
    let mut full_watch = Vec::new();
    if !crate::switches::on("KIRE_UNPACK_IN_PLACE_OFF") {
        full_watch.extend_from_slice(&in_place);
    }
    if !crate::switches::on("KIRE_UNPACK_DATA_SEGMENTS_OFF") {
        full_watch.extend(also_stop);
    }
    // When `DT_INIT` lives in a separate protector segment (`init_at != entry`)
    // and `entry` already lies inside one of the original code segments, let
    // `DT_INIT` run to completion without stopping prematurely on scattered VM
    // handlers placed inside `.text`, preserving `entry` (`_start`).
    let entry_in_orig_code =
        init_at != 0 && init_at != entry && in_place.iter().any(|&(lo, hi)| entry >= lo && entry < hi);
    if entry_in_orig_code {
        m.stop_on_written_in = Vec::new();
    } else if init_at != entry
        && in_place.len() > 1
        && !crate::switches::on("KIRE_UNPACK_IN_PLACE_OFF")
    {
        m.stop_on_written_in = in_place[..1].to_vec();
    } else {
        m.stop_on_written_in = full_watch.clone();
    }
    let name = m.stack_text("/program");
    let env_path = m.stack_text("PATH=/usr/local/bin:/usr/bin:/bin");
    let env_home = m.stack_text("HOME=/tmp");
    let env_lang = m.stack_text("LANG=C.UTF-8");
    let platform = m.stack_text(if machine == 183 { "aarch64" } else { "x86_64" });
    let random = m.stack_text("0123456789abcdef");
    let words = [
        1, name, 0, // argc, argv[0], NULL
        env_path, env_home, env_lang, 0, // envp[0..3], NULL
        3, at_phdr, 4, phentsize, 5, phnum, 6, 4096, 7, 0, 8, 0, 9, entry, 11, 1000, 12, 1000,
        13, 1000, 14, 1000, 15, platform, 16, 0xbfeb_fbff, 17, 100, 23, 0, 25, random, 31, name,
        0, 0,
    ];
    m.setup_elf_stack(&words)?;
    m.capture_pre_error = true;
    // What the dynamic linker runs first (DT_INIT, DT_INIT_ARRAY): a
    // protector's stub can be there.
    let (init_stop, init_steps, init_reached) = m.run_init(name);
    if crate::switches::on("KIRE_EMU_TRACE") {
        eprintln!("init: {init_steps} instructions, {init_stop:?}");
    }
    m.stop_on_written_in = full_watch;
    let entry_already_in_place = init_at != entry
        && init_steps > 0
        && in_place.iter().any(|&(lo, hi)| entry >= lo && entry < hi)
        && in_place
            .iter()
            .any(|&(lo, hi)| m.written.range(lo..hi).next().is_some());
    // (Not started when what DT_INIT gives already reached the program,
    // or stopped, or `entry` is already the unpacked `.text` entry point
    // initialized by `DT_INIT`.)
    let mut r = if init_reached.is_some() || init_stop.is_some() {
        crate::decompile::emulate::CallResult {
            stop: init_stop.clone(),
            reached: init_reached,
            ..Default::default()
        }
    } else if entry_already_in_place {
        crate::decompile::emulate::CallResult {
            reached: Some(entry),
            ..Default::default()
        }
    } else if m.restored_pre_error {
        crate::decompile::emulate::CallResult::default()
    } else {
        m.start(entry, &words)
    };
    r.steps += init_steps;
    let ended = match (&r.stop, r.exit) {
        (_, Some(c)) => format!("exited (code {c})"),
        (Some(s), _) => s.clone(),
        (None, None) if r.reached.is_some() => "went into the program it wrote".into(),
        (None, None) => "returned".into(),
    };
    // The program it unpacked: an ELF header at the start of memory it
    // mapped, for this machine.
    let mut found = None;
    for (lo, hi, kind) in m.regions() {
        if !matches!(kind, "mapped" | "heap") {
            continue;
        }
        let mut a = lo;
        while a + 64 <= hi && found.is_none() {
            if let Ok(h) = m.read(a, 64)
                && &h[..4] == b"\x7fELF"
                && h[4] == 2
                && u16::from_le_bytes([h[18], h[19]]) == machine
                && matches!(u16::from_le_bytes([h[16], h[17]]), 2 | 3)
                && d.get(..64) != Some(h.as_slice())
            {
                found = Some(a);
            }
            a += 0x1000;
            if a - lo > 1 << 26 {
                break;
            }
        }
    }
    let mut facts = Vec::new();
    crate::packing::facts(obj, &mut facts);
    let packer = facts
        .iter()
        .find(|f| f.what == "packer")
        .map(|f| f.value.clone());
    let name = std::path::Path::new(&obj.path)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| obj.path.clone());
    if let Some(base) = found {
        let bytes = rebuild_elf(&mut m, base, &packer, &name, entry, r.steps, None)?;
        let said = format!(
            "the stub at 0x{entry:x} ran {} instructions ({ended}); the program it unpacked was at 0x{base:x}",
            r.steps
        );
        return Ok(Outcome::Rebuilt(bytes, said));
    }
    // Else the program decrypted in place: its own code segments written.
    let written: Vec<(u64, usize)> = in_place
        .iter()
        .map(|&(lo, hi)| (lo, m.written.range(lo..hi).count()))
        .filter(|&(_, n)| n > 0)
        .collect();
    if written.is_empty() || crate::switches::on("KIRE_UNPACK_IN_PLACE_OFF") {
        return Err(format!(
            "the stub {ended} (after {} instructions) with no program in memory",
            r.steps
        ));
    }
    let first = in_place.iter().map(|r| r.0).chain(
        (0..phnum as usize)
            .filter(|i| rd(phoff as usize + i * 56, 4) == 1)
            .map(|i| rd(phoff as usize + i * 56 + 16, 8)),
    ).min().unwrap_or(0);
    let bytes = rebuild_elf(&mut m, first, &packer, &name, entry, r.steps, Some((r.reached, d)))?;
    let parts: Vec<String> = written.iter().map(|(a, n)| format!("{n} bytes at 0x{a:x}")).collect();
    // (Where it went into what it wrote: the program's entry point, or
    // the protector's next stage there, as VMProtect's.)
    let start = match (r.reached, init_reached) {
        (Some(a), Some(_)) => format!("what DT_INIT gives then went there, to 0x{a:x} (the file's entry point now)"),
        (Some(a), None) => format!("it then went there, to 0x{a:x} (the file's entry point now)"),
        (None, _) => "it didn't go there (the entry point left as it was)".into(),
    };
    let said = format!(
        "the stub at 0x{entry:x} ran {} instructions ({ended}); it wrote the program in place, in its own segments ({}); {start}",
        r.steps,
        parts.join(", ")
    );
    Ok(Outcome::Rebuilt(bytes, said))
}

/// A section header to write: name, type, flags, address, offset, size,
/// link, info, alignment, entry size.
type Shdr = (String, u32, u64, u64, u64, u64, u32, u32, u64, u64);

/// The ELF program at `base` in the machine's memory written as a file:
/// each loadable segment's bytes where its file offset says, and section
/// headers made from the segments and the dynamic table (the program's
/// own aren't loaded): `.text`/`.rodata`/`.data` by the segments' rights,
/// `.dynamic`, `.dynsym`, `.dynstr`, `.rela.dyn`, `.rela.plt`, and
/// `.rsounp` with the note of where it came from.
fn rebuild_elf(
    m: &mut Machine,
    base: u64,
    packer: &Option<String>,
    from: &str,
    stub: u64,
    steps: u64,
    // (Written in place: each segment as it is in memory, all of it, at
    // the offset of its address (after the headers, when the first
    // segment doesn't hold them); with the entry point reached, if it
    // was; the headers from the file given.)
    in_place: Option<(Option<u64>, &[u8])>,
) -> Result<Vec<u8>, String> {
    let h = match in_place {
        Some((_, file)) => file.get(..64.min(file.len())).ok_or("not an ELF file")?.to_vec(),
        None => m.read(base, 64)?,
    };
    if h.len() < 52 {
        return Err("not an ELF file".into());
    }
    let is_32 = h[4] == 1;
    let u16at = |b: &[u8], o: usize| u16::from_le_bytes([b[o], b[o + 1]]) as u64;
    let u32at = |b: &[u8], o: usize| u32::from_le_bytes(b[o..o + 4].try_into().expect("4")) as u64;
    let u64at = |b: &[u8], o: usize| u64::from_le_bytes(b[o..o + 8].try_into().expect("8"));
    let (phoff, phentsize, phnum) = if is_32 {
        (u32at(&h, 28), u16at(&h, 42).max(32), u16at(&h, 44))
    } else {
        (u64at(&h, 32), u16at(&h, 54).max(56), u16at(&h, 56))
    };
    let ph = match in_place {
        Some((_, file)) => file
            .get(phoff as usize..(phoff + phentsize * phnum) as usize)
            .ok_or("program headers past the end of the file")?
            .to_vec(),
        None => m.read(base + phoff, (phentsize * phnum) as usize)?,
    };
    // (type, flags, offset, vaddr, filesz, memsz)
    let segs: Vec<(u64, u64, u64, u64, u64, u64)> = (0..phnum as usize)
        .map(|i| {
            let o = i * phentsize as usize;
            if is_32 {
                (
                    u32at(&ph, o),
                    u32at(&ph, o + 24),
                    u32at(&ph, o + 4),
                    u32at(&ph, o + 8),
                    u32at(&ph, o + 16),
                    u32at(&ph, o + 20),
                )
            } else {
                (
                    u32at(&ph, o),
                    u32at(&ph, o + 4),
                    u64at(&ph, o + 8),
                    u64at(&ph, o + 16),
                    u64at(&ph, o + 32),
                    u64at(&ph, o + 40),
                )
            }
        })
        .collect();
    let mut segs = segs;
    let first_load = *segs.iter().find(|s| s.0 == 1).ok_or("no loadable segment")?;
    // (Written in place: each loadable segment made whole pages, as far as
    // the next one; the stub may have written all of a page it maps, as
    // VMProtect does the program's original code.)
    let orig = segs.clone();
    if in_place.is_some() {
        let idx: Vec<usize> = (0..segs.len()).filter(|&i| segs[i].0 == 1).collect();
        let mut prev_end = 0u64;
        for (k, &i) in idx.iter().enumerate() {
            let (va, end) = (segs[i].3, segs[i].3 + segs[i].5);
            let lo = (va & !0xfff).max(prev_end).min(va);
            let next = idx.get(k + 1).map(|&j| segs[j].3 & !0xfff).unwrap_or(u64::MAX);
            let hi = align(end, 0x1000).min(next.max(end));
            segs[i].3 = lo;
            segs[i].5 = hi - lo;
            prev_end = hi;
        }
    }
    let first = segs.iter().find(|s| s.0 == 1).map(|s| s.3).unwrap_or(first_load.3);
    // (Room for the headers before the segments, when the first doesn't
    // hold them.)
    let room = if in_place.is_some() && first_load.2 != 0 {
        align(phoff + phentsize * phnum, 0x1000)
    } else {
        0
    };
    if in_place.is_some() {
        for s in segs.iter_mut() {
            if s.0 != 0 && s.3 >= first && (s.4 > 0 || s.5 > 0) {
                s.2 = s.3 - first + room;
            }
            if s.0 == 1 {
                s.4 = s.5;
            }
        }
    }
    let loads: Vec<_> = segs.iter().filter(|s| s.0 == 1).copied().collect();
    let size = loads.iter().map(|s| s.2 + s.4).max().unwrap_or(0) as usize;
    let mut out = vec![0u8; size];
    for s in &loads {
        let at = base + s.3 - first;
        let b = match m.read(at, s.4 as usize) {
            Ok(b) => b,
            // (A page past what the emulator set up: zeros there.)
            Err(_) if in_place.is_some() => (0..s.4).map(|i| m.read(at + i, 1).map(|b| b[0]).unwrap_or(0)).collect(),
            Err(e) => return Err(e),
        };
        out[s.2 as usize..(s.2 + s.4) as usize].copy_from_slice(&b);
    }
    if let Some((reached, _)) = in_place {
        // The headers (from the file, when the first segment doesn't hold
        // them), the program headers as the file now is, and the entry
        // point.
        if room > 0 {
            out[..64].copy_from_slice(&h);
            out[phoff as usize..phoff as usize + ph.len()].copy_from_slice(&ph);
        }
        for (i, s) in segs.iter().enumerate() {
            let o = (phoff + i as u64 * phentsize) as usize;
            if o + 56 <= out.len() {
                out[o + 8..o + 16].copy_from_slice(&s.2.to_le_bytes());
                if s.3 != orig[i].3 {
                    out[o + 16..o + 24].copy_from_slice(&s.3.to_le_bytes());
                    out[o + 24..o + 32].copy_from_slice(&s.3.to_le_bytes());
                }
                out[o + 32..o + 40].copy_from_slice(&s.4.to_le_bytes());
                out[o + 40..o + 48].copy_from_slice(&s.5.to_le_bytes());
            }
        }
        if let Some(e) = reached {
            out[24..32].copy_from_slice(&e.to_le_bytes());
        }
    }
    // (A virtual address's file offset.)
    let off_of = |v: u64| {
        loads
            .iter()
            .find(|s| v >= s.3 && v < s.3 + s.4)
            .map(|s| v - s.3 + s.2)
    };
    // The dynamic table.
    let mut dynamic: Vec<(u64, u64)> = Vec::new();
    let dyn_seg = segs.iter().find(|s| s.0 == 2).copied();
    if let Some(d) = dyn_seg
        && let Some(o) = off_of(d.3)
    {
        let o = o as usize;
        let mut i = o;
        while i + 16 <= (o + d.4 as usize).min(out.len()) {
            let (t, v) = (u64at(&out, i), u64at(&out, i + 8));
            if t == 0 {
                break;
            }
            dynamic.push((t, v));
            i += 16;
        }
    }
    let tag = |t: u64| dynamic.iter().find(|d| d.0 == t).map(|d| d.1);
    // Section headers: (name, type, flags, addr, offset, size, link, info, align, entsize).
    let mut secs: Vec<Shdr> = vec![(String::new(), 0, 0, 0, 0, 0, 0, 0, 0, 0)];
    for s in &loads {
        let (x, w) = (s.1 & 1 != 0, s.1 & 2 != 0);
        let (name, flags) = if x {
            (".text", 2 | 4)
        } else if w {
            (".data", 2 | 1)
        } else {
            (".rodata", 2)
        };
        if s.4 > 0 {
            secs.push((name.into(), 1, flags, s.3, s.2, s.4, 0, 0, 16, 0));
        }
        if s.5 > s.4 {
            secs.push((
                ".bss".into(),
                8,
                2 | 1,
                s.3 + s.4,
                s.2 + s.4,
                s.5 - s.4,
                0,
                0,
                16,
                0,
            ));
        }
    }
    // Preserve live startup heap pages referenced by pointers in the unpacked image
    // (such as VMProtect's runtime state allocated during `DT_INIT`).
    let heap_segs = m.referenced_heap(&[out.as_slice()]).unwrap_or_default();
    let mut extra_phdrs: Vec<(u64, u64, u64, u64, u64, u64)> = Vec::new();
    for (hva, hbytes) in heap_segs {
        while !out.len().is_multiple_of(0x1000) {
            out.push(0);
        }
        let hoff = out.len() as u64;
        let hsz = hbytes.len() as u64;
        out.extend(&hbytes);
        secs.push((".rsoheap".into(), 1, 2 | 1, hva, hoff, hsz, 0, 0, 0x1000, 0));
        extra_phdrs.push((1, 6, hoff, hva, hsz, hsz));
    }
    if !extra_phdrs.is_empty() && phentsize == 56 {
        while !out.len().is_multiple_of(8) {
            out.push(0);
        }
        let new_phoff = out.len() as u64;
        let new_phnum = phnum + extra_phdrs.len() as u64;
        for s in &segs {
            let mut entry = [0u8; 56];
            entry[0..4].copy_from_slice(&(s.0 as u32).to_le_bytes());
            entry[4..8].copy_from_slice(&(s.1 as u32).to_le_bytes());
            let (off_v, fsz_v, msz_v) = if s.0 == 6 {
                // PT_PHDR: point to the relocated program header table.
                (new_phoff, new_phnum * 56, new_phnum * 56)
            } else {
                (s.2, s.4, s.5)
            };
            entry[8..16].copy_from_slice(&off_v.to_le_bytes());
            entry[16..24].copy_from_slice(&s.3.to_le_bytes());
            entry[24..32].copy_from_slice(&s.3.to_le_bytes());
            entry[32..40].copy_from_slice(&fsz_v.to_le_bytes());
            entry[40..48].copy_from_slice(&msz_v.to_le_bytes());
            let al = if s.0 == 1 { 0x1000u64 } else { 8u64 };
            entry[48..56].copy_from_slice(&al.to_le_bytes());
            out.extend(&entry);
        }
        for ep in &extra_phdrs {
            let mut entry = [0u8; 56];
            entry[0..4].copy_from_slice(&(ep.0 as u32).to_le_bytes());
            entry[4..8].copy_from_slice(&(ep.1 as u32).to_le_bytes());
            entry[8..16].copy_from_slice(&ep.2.to_le_bytes());
            entry[16..24].copy_from_slice(&ep.3.to_le_bytes());
            entry[24..32].copy_from_slice(&ep.3.to_le_bytes());
            entry[32..40].copy_from_slice(&ep.4.to_le_bytes());
            entry[40..48].copy_from_slice(&ep.5.to_le_bytes());
            entry[48..56].copy_from_slice(&0x1000u64.to_le_bytes());
            out.extend(&entry);
        }
        out[32..40].copy_from_slice(&new_phoff.to_le_bytes());
        out[56..58].copy_from_slice(&(new_phnum as u16).to_le_bytes());
    }
    let dynstr_ix = (tag(5), tag(10)).0.and_then(|a| off_of(a).map(|o| (a, o)));
    let mut dynsym_ix = 0u32;
    if let (Some((sa, so)), Some(sz)) = (dynstr_ix, tag(10)) {
        let str_i = secs.len() as u32 + 1;
        if let Some(sym) = tag(6)
            && let Some(o) = off_of(sym)
            && sa > sym
        {
            secs.push((".dynsym".into(), 11, 2, sym, o, sa - sym, str_i, 1, 8, 24));
            dynsym_ix = secs.len() as u32 - 1;
        }
        secs.push((".dynstr".into(), 3, 2, sa, so, sz, 0, 0, 1, 0));
        let str_i = secs.len() as u32 - 1;
        if dynsym_ix != 0 {
            secs[dynsym_ix as usize].6 = str_i;
        }
        if let Some(d) = dyn_seg
            && let Some(o) = off_of(d.3)
        {
            secs.push((".dynamic".into(), 6, 2 | 1, d.3, o, d.4, str_i, 0, 8, 16));
        }
    }
    for (name, at, len) in [(".rela.dyn", 7, 8), (".rela.plt", 23, 2)] {
        if let (Some(a), Some(n)) = (tag(at), tag(len))
            && let Some(o) = off_of(a)
        {
            let info_flag = if name == ".rela.plt" { 0x40 } else { 0 };
            secs.push((name.into(), 4, 2 | info_flag, a, o, n, dynsym_ix, 0, 8, 24));
        }
    }
    let entry_val = if is_32 { u32at(&out, 24) } else { u64at(&out, 24) };
    let mut note = format!(
        "{NOTE} from {from}; packer: {}; the stub at 0x{stub:x} ran {steps} instructions; the program's entry point 0x{entry_val:x}; section headers made from its segments",
        packer.as_deref().unwrap_or("unknown"),
    )
    .into_bytes();
    note.push(0);
    let note_off = out.len() as u64;
    out.extend(&note);
    secs.push((
        ".rsounp".into(),
        1,
        0,
        0,
        note_off,
        note.len() as u64,
        0,
        0,
        1,
        0,
    ));
    // The names, then the headers.
    secs.push((".shstrtab".into(), 3, 0, 0, 0, 0, 0, 0, 1, 0));
    let mut names = vec![0u8];
    let mut name_at = Vec::new();
    for s in &secs {
        if s.0.is_empty() {
            name_at.push(0u32);
            continue;
        }
        name_at.push(names.len() as u32);
        names.extend(s.0.as_bytes());
        names.push(0);
    }
    let strtab_off = out.len() as u64;
    out.extend(&names);
    let last = secs.len() - 1;
    secs[last].4 = strtab_off;
    secs[last].5 = names.len() as u64;
    while !out.len().is_multiple_of(8) {
        out.push(0);
    }
    let shoff = out.len() as u64;
    if is_32 {
        for (i, s) in secs.iter().enumerate() {
            out.extend(name_at[i].to_le_bytes());
            out.extend((s.1).to_le_bytes());
            out.extend((s.2 as u32).to_le_bytes());
            out.extend((s.3 as u32).to_le_bytes());
            out.extend((s.4 as u32).to_le_bytes());
            out.extend((s.5 as u32).to_le_bytes());
            out.extend(s.6.to_le_bytes());
            out.extend(s.7.to_le_bytes());
            out.extend((s.8 as u32).to_le_bytes());
            out.extend((s.9 as u32).to_le_bytes());
        }
        out[32..36].copy_from_slice(&(shoff as u32).to_le_bytes());
        out[46..48].copy_from_slice(&40u16.to_le_bytes());
        out[48..50].copy_from_slice(&(secs.len() as u16).to_le_bytes());
        out[50..52].copy_from_slice(&(last as u16).to_le_bytes());
    } else {
        for (i, s) in secs.iter().enumerate() {
            out.extend(name_at[i].to_le_bytes());
            out.extend(s.1.to_le_bytes());
            out.extend(s.2.to_le_bytes());
            out.extend(s.3.to_le_bytes());
            out.extend(s.4.to_le_bytes());
            out.extend(s.5.to_le_bytes());
            out.extend(s.6.to_le_bytes());
            out.extend(s.7.to_le_bytes());
            out.extend(s.8.to_le_bytes());
            out.extend(s.9.to_le_bytes());
        }
        out[40..48].copy_from_slice(&shoff.to_le_bytes());
        out[58..60].copy_from_slice(&64u16.to_le_bytes());
        out[60..62].copy_from_slice(&(secs.len() as u16).to_le_bytes());
        out[62..64].copy_from_slice(&(last as u16).to_le_bytes());
    }
    Ok(out)
}

fn align(v: u64, a: u64) -> u64 {
    if a <= 1 { v } else { v.div_ceil(a) * a }
}

fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
fn get16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}
fn get32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().expect("4 bytes"))
}

/// The note the new file carries about where it came from (its `.rsounp`
/// section starts with it).
pub const NOTE: &str = "kire unpacked:";

/// The unpacked program as a PE file: the packed file's headers, its
/// sections with their bytes from memory, the original entry point, and
/// an import table in a section of its own (`.rsounp`).
pub fn rebuild(obj: &Obj, u: &Unpacked, from: &str) -> Result<Vec<u8>, String> {
    let d = obj.data;
    if d.len() < 0x40 || &d[..2] != b"MZ" {
        return Err("not a PE file".into());
    }
    let pe = get32(d, 0x3c) as usize;
    if pe + 24 > d.len() || &d[pe..pe + 4] != b"PE\0\0" {
        return Err("not a PE file".into());
    }
    let coff = pe + 4;
    let nsec = get16(d, coff + 2) as usize;
    let optsize = get16(d, coff + 16) as usize;
    let opt = coff + 20;
    let magic = get16(d, opt);
    let plus = magic == 0x20b;
    let file_align = get32(d, opt + 36).max(0x200) as u64;
    let sect_align = get32(d, opt + 32).max(0x1000) as u64;
    let headers = get32(d, opt + 60) as u64;
    let dirs = opt + if plus { 112 } else { 96 };
    let ndirs = get32(d, opt + if plus { 108 } else { 92 }) as usize;
    let table = opt + optsize;
    // (The headers grow by a section header where they must: up to the
    // first section.)
    let first_rva = u
        .sections
        .iter()
        .map(|s| s.1 - u.image_base)
        .min()
        .unwrap_or(0x1000);
    let extra_count = u.sections.len().saturating_sub(nsec);
    let need = align((table + 40 * (nsec + 2 + extra_count)) as u64, file_align);
    if headers as usize > d.len() || need > first_rva.max(headers) {
        return Err("no room in the headers for more sections".into());
    }
    let old_headers = headers;
    let headers = headers.max(need);
    let p = if plus { 8 } else { 4 };
    let base = u.image_base;
    // The slots, by library: runs of consecutive slots of one library.
    let mut imps = u.imports.clone();
    imps.sort_by_key(|i| i.slot);
    let mut runs: Vec<Vec<Import>> = Vec::new();
    for i in imps {
        match runs.last_mut() {
            Some(r)
                if r.last()
                    .is_some_and(|l| l.library == i.library && i.slot == l.slot + p as u64) =>
            {
                r.push(i)
            }
            _ => runs.push(vec![i]),
        }
    }
    // The new section: the note, the descriptors, the names' table of each
    // run, the names, the libraries' names.
    let new_rva = u
        .sections
        .iter()
        .map(|s| align(s.1 - base + s.2.len() as u64, sect_align))
        .max()
        .unwrap_or(sect_align)
        .max(
            obj.sections
                .iter()
                .filter(|s| s.alloc)
                .map(|s| align(s.end() - base, sect_align))
                .max()
                .unwrap_or(0),
        );
    let mut note = format!(
        "{NOTE} from {from}; packer: {}; original entry point 0x{:x}; the stub at 0x{:x} ran {} instructions; {} imports rebuilt",
        u.packer.as_deref().unwrap_or("unknown"),
        u.original_entry,
        u.entry,
        u.steps,
        u.imports.len()
    );
    if !u.called.is_empty() {
        note.push_str(&format!(
            "; the stub called first: {}",
            u.called
                .iter()
                .map(|a| format!("0x{a:x}"))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if !u.unplaced.is_empty() {
        note.push_str(&format!(
            "; looked up and not kept in a slot: {}",
            u.unplaced
                .iter()
                .map(|(l, f)| format!("{l}!{f}"))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    let mut sec: Vec<u8> = note.into_bytes();
    sec.push(0);
    while !sec.len().is_multiple_of(16) {
        sec.push(0);
    }
    let desc_at = sec.len();
    sec.resize(desc_at + 20 * (runs.len() + 1), 0);
    // (Each run's names' table, then the names.)
    let mut thunks: Vec<(usize, usize)> = Vec::new();
    for r in &runs {
        let at = sec.len();
        sec.resize(at + p * (r.len() + 1), 0);
        thunks.push((at, r.len()));
    }
    let rva = |off: usize| new_rva + off as u64;
    let mut slot_values: Vec<(u64, u64)> = Vec::new();
    for (k, r) in runs.iter().enumerate() {
        let (tab, _) = thunks[k];
        for (j, i) in r.iter().enumerate() {
            let v = if let Some(n) = i
                .function
                .strip_prefix('#')
                .and_then(|n| n.parse::<u64>().ok())
            {
                n | if plus { 1 << 63 } else { 1 << 31 }
            } else {
                if sec.len() % 2 == 1 {
                    sec.push(0);
                }
                let at = sec.len();
                sec.extend([0, 0]);
                sec.extend(i.function.as_bytes());
                sec.push(0);
                rva(at)
            };
            let e = tab + j * p;
            sec[e..e + p].copy_from_slice(&v.to_le_bytes()[..p]);
            slot_values.push((i.slot, v));
        }
        let name_at = sec.len();
        sec.extend(r[0].library.as_bytes());
        sec.push(0);
        let dsc = desc_at + 20 * k;
        put32(&mut sec, dsc, rva(tab) as u32);
        put32(&mut sec, dsc + 12, rva(name_at) as u32);
        put32(&mut sec, dsc + 16, (r[0].slot - base) as u32);
    }
    // The file: headers, then each section's bytes (trailing zeros left in
    // memory), then the new one.
    let mut out = d[..old_headers as usize].to_vec();
    out.resize(headers as usize, 0);
    put32(&mut out, opt + 60, headers as u32);
    let mut at = align(headers, file_align);
    out.resize(at as usize, 0);
    let mut dir_ranges: Vec<(u64, u64)> = Vec::new();
    for di in 0..ndirs.min(16) {
        if matches!(di, 4 | 11) || (!runs.is_empty() && matches!(di, 1 | 12)) {
            continue;
        }
        let drva = get32(d, dirs + 8 * di) as u64;
        let dsz = get32(d, dirs + 8 * di + 4) as u64;
        if drva != 0 && dsz != 0 {
            dir_ranges.push((base + drva, base + drva + dsz));
        }
    }
    let mut sec_bytes: Vec<Vec<u8>> = Vec::new();
    for (k, (_, vma, bytes)) in u.sections.iter().enumerate() {
        let mut b = bytes.clone();
        for (slot, v) in &slot_values {
            if *slot >= *vma && *slot + p as u64 <= vma + b.len() as u64 {
                let o = (slot - vma) as usize;
                b[o..o + p].copy_from_slice(&v.to_le_bytes()[..p]);
            }
        }
        let mut used = b.iter().rposition(|&x| x != 0).map_or(0, |i| i + 1);
        let sec_end = *vma + b.len() as u64;
        for &(ds, de) in &dir_ranges {
            if ds < sec_end && de > *vma {
                used = used.max((de.min(sec_end) - *vma) as usize);
            }
        }
        b.truncate(used);
        sec_bytes.push(b);
        let _ = k;
    }
    // The sections as they will be: each of the file's, matched to the
    // image's by address; the one holding the original entry point split
    // where its code ends, when that is known (64-bit code's unwind table
    // says where its functions end): a packer's one section for all of
    // the program's would make its data code.
    struct Out {
        name: [u8; 8],
        rva: u64,
        vsize: u64,
        bytes: Vec<u8>,
        flags: u32,
    }
    let mut outs: Vec<Out> = Vec::new();
    let code_end = unwind_end(d, dirs, ndirs, &u.sections, base)
        .or_else(|| (!plus).then(|| heuristic_code_end_32(&u.sections, u.original_entry, &u.imports)).flatten());
    let mut matched_u = vec![false; u.sections.len()];
    for i in 0..nsec {
        let h = table + 40 * i;
        let mut name = [0u8; 8];
        name.copy_from_slice(&d[h..h + 8]);
        let va = get32(d, h + 12) as u64 + base;
        let mut flags = get32(d, h + 36);
        let vsize0 = get32(d, h + 8) as u64;
        let Some(k) = u.sections.iter().position(|s| s.1 == va) else {
            outs.push(Out {
                name,
                rva: va - base,
                vsize: vsize0,
                bytes: Vec::new(),
                flags,
            });
            continue;
        };
        matched_u[k] = true;
        let b = sec_bytes[k].clone();
        let vsize = vsize0.max(u.sections[k].2.len() as u64);
        if !b.is_empty() && flags & 0x80 != 0 {
            // (Bytes now: initialised data, not uninitialised.)
            flags = (flags & !0x80) | 0x40;
        }
        let contains_oep = u.original_entry >= va && u.original_entry < va + vsize;
        if !contains_oep {
            outs.push(Out {
                name,
                rva: va - base,
                vsize,
                bytes: b,
                flags,
            });
            continue;
        }
        match code_end {
            Some(e)
                if u.original_entry != u.entry
                    && e > u.original_entry
                    && e < va + vsize
                    && !crate::switches::on("KIRE_UNPACK_SPLIT_OFF") =>
            {
                let cut = (e - va) as usize;
                let (code, data) = b.split_at(cut.min(b.len()));
                outs.push(Out {
                    name,
                    rva: va - base,
                    vsize: e - va,
                    bytes: code.to_vec(),
                    flags: (flags & !0xc000_00c0) | 0x6000_0020,
                });
                let mut dname = [0u8; 8];
                let n = name.iter().position(|&c| c == 0).unwrap_or(8).min(5);
                dname[..n].copy_from_slice(&name[..n]);
                dname[n..n + 3].copy_from_slice(b".rw");
                let data = data.to_vec();
                let used = data.iter().rposition(|&x| x != 0).map_or(0, |i| i + 1);
                outs.push(Out {
                    name: dname,
                    rva: e - base,
                    vsize: va + vsize - e,
                    bytes: data[..used].to_vec(),
                    flags: (flags & !0x2000_00a0) | 0xc000_0040,
                });
            }
            _ => outs.push(Out {
                name,
                rva: va - base,
                vsize,
                bytes: b,
                flags: flags | 0x2000_0020 | 0x4000_0000,
            }),
        }
    }
    for (k, (sname, va, orig_b)) in u.sections.iter().enumerate() {
        if matched_u[k] || *va < base {
            continue;
        }
        let mut name = [0u8; 8];
        let nb = sname.as_bytes();
        let n = nb.len().min(8);
        name[..n].copy_from_slice(&nb[..n]);
        outs.push(Out {
            name,
            rva: *va - base,
            vsize: orig_b.len() as u64,
            bytes: sec_bytes[k].clone(),
            flags: 0xc000_0040,
        });
    }
    outs.push(Out {
        name: *b".rsounp\0",
        rva: new_rva,
        vsize: sec.len() as u64,
        bytes: sec.clone(),
        flags: 0xc000_0040,
    });
    if table + 40 * outs.len() > headers as usize {
        return Err("no room in the headers for the sections".into());
    }
    for (j, o) in outs.iter().enumerate() {
        let h = table + 40 * j;
        let raw = align(o.bytes.len() as u64, file_align);
        out[h..h + 8].copy_from_slice(&o.name);
        put32(&mut out, h + 8, o.vsize as u32);
        put32(&mut out, h + 12, o.rva as u32);
        put32(&mut out, h + 16, raw as u32);
        put32(&mut out, h + 20, if raw == 0 { 0 } else { at as u32 });
        for z in 24..36 {
            out[h + z] = 0;
        }
        put32(&mut out, h + 36, o.flags);
        if raw > 0 {
            out.extend(&o.bytes);
            out.resize((at + raw) as usize, 0);
            at += raw;
        }
    }
    put16(&mut out, coff + 2, outs.len() as u16);
    // The optional header: entry, image size, checksum, directories.
    put32(&mut out, opt + 16, (u.original_entry - base) as u32);
    put32(
        &mut out,
        opt + 56,
        align(new_rva + sec.len() as u64, sect_align) as u32,
    );
    put32(&mut out, opt + 64, 0);
    let mut dir = |k: usize, rva: u32, size: u32| {
        if k < ndirs {
            put32(&mut out, dirs + 8 * k, rva);
            put32(&mut out, dirs + 8 * k + 4, size);
        }
    };
    if !runs.is_empty() {
        dir(1, rva(desc_at) as u32, (20 * (runs.len() + 1)) as u32);
        dir(12, 0, 0);
    }
    // (The signature no longer holds, nor the packer's bound imports.)
    dir(4, 0, 0);
    dir(11, 0, 0);
    // Keep a DLL's base relocations usable: if directory 5 (BASERELOC) is
    // present and non-zero, make sure IMAGE_FILE_RELOCS_STRIPPED (0x0001) is
    // cleared in COFF characteristics.
    if ndirs > 5 {
        let reloc_rva = get32(&out, dirs + 40);
        let reloc_sz = get32(&out, dirs + 44);
        if reloc_rva != 0 && reloc_sz != 0 {
            let chars = get16(&out, coff + 18);
            put16(&mut out, coff + 18, chars & !0x0001);
        }
    }
    Ok(out)
}

/// Heuristic check for a nested packer stub (multi-layer UPX): detects common
/// x86 (`pushad; mov esi, imm32`) and x86-64 UPX stub prologues at `oep`.
fn looks_like_nested_stub(m: &mut Machine, oep: u64, bits64: bool) -> bool {
    let Ok(b) = m.read(oep, 16) else {
        return false;
    };
    if !bits64 {
        // Classic 32-bit UPX stub: `60 be ?? ?? ?? ??` (pushad; mov esi, imm32)
        if b.len() >= 6 && b[0] == 0x60 && matches!(b[1], 0xbe | 0xe8) {
            return true;
        }
    } else {
        // 64-bit UPX stub: `53 55 56 57 48 8d 35` or `9c 50 53 51 52 55 56 57`
        if b.len() >= 7 && &b[..7] == b"\x53\x55\x56\x57\x48\x8d\x35" {
            return true;
        }
        if b.len() >= 6 && b[0] == 0x9c && b[1] == 0x50 && b[2] == 0x53 && b[3] == 0x51 {
            return true;
        }
    }
    false
}

/// Heuristic code/data split for 32-bit PE binaries unpacked from a single
/// packer section (e.g. UPX `UPX0`) where there is no 64-bit `.pdata` unwind
/// table. Uses the lowest import-slot page after `oep` (MSVC/MinGW place the
/// IAT at the start of `.rdata` immediately after `.text`), or falls back to
/// scanning 4 KiB pages for the first string/data-heavy page without x86
/// function prologues.
fn heuristic_code_end_32(
    sections: &[(String, u64, Vec<u8>)],
    oep: u64,
    imports: &[Import],
) -> Option<u64> {
    let (_, vma, bytes) = sections
        .iter()
        .find(|s| oep >= s.1 && oep < s.1 + s.2.len() as u64)?;
    let sec_end = vma + bytes.len() as u64;
    let first_after_oep = (oep & !0xfff) + 0x1000;
    if first_after_oep >= sec_end {
        return None;
    }
    // 1. Lowest IAT page strictly after OEP inside the same section.
    let min_iat_page = imports
        .iter()
        .map(|i| i.slot & !0xfff)
        .filter(|&p| p >= first_after_oep && p < sec_end)
        .min();

    // 2. Scan pages up to min_iat_page for the first data/string page with no
    //    standard x86 function prologues (`push ebp; mov ebp, esp`).
    let limit = min_iat_page.unwrap_or(sec_end);
    let mut page = first_after_oep;
    while page < limit {
        let off = (page - vma) as usize;
        let end = (off + 0x1000).min(bytes.len());
        let sl = &bytes[off..end];
        let has_prologue = sl
            .windows(3)
            .any(|w| w == [0x55, 0x8b, 0xec] || w == [0x55, 0x89, 0xe5]);
        if !has_prologue {
            // Count null-terminated printable ASCII strings of length >= 5
            let mut str_runs = 0usize;
            let mut run = 0usize;
            for &b in sl {
                if (0x20..0x7f).contains(&b) {
                    run += 1;
                } else {
                    if b == 0 && run >= 5 {
                        str_runs += 1;
                    }
                    run = 0;
                }
            }
            if str_runs >= 4 {
                return Some(page);
            }
        }
        page += 0x1000;
    }
    min_iat_page
}

/// Where the code ends, by the unwind table (64-bit code's exception
/// directory, its entries' ends), at a page: where the image holds it.
fn unwind_end(
    d: &[u8],
    dirs: usize,
    ndirs: usize,
    sections: &[(String, u64, Vec<u8>)],
    base: u64,
) -> Option<u64> {
    if ndirs <= 3 {
        return None;
    }
    let rva = get32(d, dirs + 24) as u64;
    let size = get32(d, dirs + 28) as u64;
    if rva == 0 || size < 12 {
        return None;
    }
    let a = base + rva;
    let (_, vma, bytes) = sections
        .iter()
        .find(|s| a >= s.1 && a + size <= s.1 + s.2.len() as u64)?;
    let t = &bytes[(a - vma) as usize..(a - vma + size) as usize];
    let end = t
        .as_chunks::<12>()
        .0
        .iter()
        .map(|e| get32(e, 4) as u64)
        .filter(|&e| e != 0)
        .max()?;
    Some(align(base + end, 0x1000))
}

/// What the `.rsounp` section of an unpacked file says (`packing` shows
/// it with the binary's facts).
pub fn note_of(obj: &Obj) -> Option<String> {
    let file = obj.file.as_ref()?;
    let s = file.section_by_name(".rsounp")?;
    let data = s.data().ok()?;
    let end = data.iter().position(|&b| b == 0)?;
    let t = std::str::from_utf8(&data[..end]).ok()?;
    t.strip_prefix(NOTE).map(|r| r.trim().to_string())
}
