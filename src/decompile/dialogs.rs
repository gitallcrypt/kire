//! Which dialogs a dialog procedure is the procedure of: the template ids
//! passed with it to `DialogBoxParam` or `CreateDialogParam`, read from
//! the instructions before the call (`push 0; push offset proc; push hwnd;
//! push 102; push hinst; call [DialogBoxParamA]`). A command id the
//! procedure tests is then that dialog's control, where the id alone
//! could be any dialog's.

use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register};

use crate::hmap::HashMap;
use crate::model::{Arch, Obj};

/// The APIs taking a dialog template (argument 2) and its procedure
/// (argument 4).
fn api(name: &str) -> bool {
    let b = name.trim_start_matches("__imp_").trim_start_matches('_');
    let b = b.split('@').next().unwrap_or(b);
    matches!(
        b,
        "DialogBoxParamA" | "DialogBoxParamW" | "CreateDialogParamA" | "CreateDialogParamW"
    )
}

/// Dialog procedures (by address) and the template ids passed with them.
pub fn procedures(obj: &Obj, slots: &HashMap<u64, String>) -> HashMap<u64, Vec<u64>> {
    let mut out: HashMap<u64, Vec<u64>> = HashMap::default();
    if !matches!(obj.arch, Arch::X86 | Arch::X86_64)
        || crate::switches::on("KIRE_OWN_DIALOG_OFF")
        || !slots.values().any(|n| api(n))
    {
        return out;
    }
    let bits = if obj.arch == Arch::X86_64 { 64 } else { 32 };
    let is_code = |a: u64| crate::pointers::is_code(obj, a);
    for sec in obj.sections.iter().filter(|s| s.code && s.contents) {
        let mut dec = Decoder::with_ip(bits, &sec.data, sec.vma, DecoderOptions::NONE);
        let mut ins = Instruction::default();
        // The instructions since the last call or jump.
        let mut window: Vec<Instruction> = Vec::new();
        // Registers holding an import's address (`mov esi,
        // [DialogBoxParamA]`, then `call esi`).
        let mut reg_slot: HashMap<Register, u64> = HashMap::default();
        while dec.can_decode() {
            dec.decode_out(&mut ins);
            if ins.is_invalid() {
                window.clear();
                reg_slot.clear();
                continue;
            }
            match ins.flow_control() {
                FlowControl::Next => {
                    if let Some(r) = written(&ins) {
                        reg_slot.remove(&r);
                        if ins.mnemonic() == Mnemonic::Mov
                            && ins.op1_kind() == OpKind::Memory
                            && let Some(s) = absolute(&ins)
                            && slots.contains_key(&s)
                        {
                            reg_slot.insert(r, s);
                        }
                    }
                    window.push(ins);
                    if window.len() > 24 {
                        window.remove(0);
                    }
                }
                FlowControl::IndirectCall | FlowControl::Call => {
                    let slot = match ins.op0_kind() {
                        OpKind::Memory => absolute(&ins),
                        OpKind::Register => {
                            reg_slot.get(&ins.op0_register().full_register()).copied()
                        }
                        _ => None,
                    };
                    if let Some(s) = slot
                        && slots.get(&s).is_some_and(|n| api(n))
                        && let Some((template, proc)) = arguments(&window, bits)
                        && (1..=0xffff).contains(&template)
                        && is_code(proc)
                    {
                        let v = out.entry(proc).or_default();
                        if !v.contains(&template) {
                            v.push(template);
                        }
                    }
                    window.clear();
                    for r in [
                        Register::EAX,
                        Register::ECX,
                        Register::EDX,
                        Register::RAX,
                        Register::RCX,
                        Register::RDX,
                    ] {
                        reg_slot.remove(&r);
                    }
                }
                FlowControl::Return
                | FlowControl::UnconditionalBranch
                | FlowControl::IndirectBranch => {
                    window.clear();
                    reg_slot.clear();
                }
                _ => window.clear(),
            }
        }
    }
    out
}

/// The address an instruction's memory operand names outright (`[0x40a0f0]`,
/// `[rip + x]`).
fn absolute(ins: &Instruction) -> Option<u64> {
    if ins.is_ip_rel_memory_operand() {
        return Some(ins.ip_rel_memory_address());
    }
    (ins.memory_base() == Register::None && ins.memory_index() == Register::None)
        .then(|| ins.memory_displacement64())
}

/// The full register an instruction writes as its first operand.
fn written(ins: &Instruction) -> Option<Register> {
    if ins.op_count() == 0
        || ins.op0_kind() != OpKind::Register
        || matches!(
            ins.mnemonic(),
            Mnemonic::Cmp | Mnemonic::Test | Mnemonic::Push
        )
    {
        return None;
    }
    Some(ins.op0_register().full_register())
}

/// The template (argument 2) and the procedure (argument 4) of the call
/// the window's instructions lead to, where they are constants.
fn arguments(window: &[Instruction], bits: u32) -> Option<(u64, u64)> {
    let mut regs: HashMap<Register, u64> = HashMap::default();
    let mut pushed: Vec<Option<u64>> = Vec::new();
    for ins in window {
        let full = |r: Register| r.full_register();
        match ins.mnemonic() {
            Mnemonic::Push => {
                let v = match ins.op0_kind() {
                    OpKind::Immediate8to32
                    | OpKind::Immediate32
                    | OpKind::Immediate8
                    | OpKind::Immediate16 => Some(ins.immediate(0) & 0xffff_ffff),
                    OpKind::Register => regs.get(&full(ins.op0_register())).copied(),
                    _ => None,
                };
                pushed.push(v);
                continue;
            }
            Mnemonic::Pop => {
                pushed.pop();
            }
            _ => {}
        }
        let Some(r) = written(ins) else {
            continue;
        };
        if r == Register::ESP || r == Register::RSP {
            pushed.clear();
            continue;
        }
        let v = match ins.mnemonic() {
            Mnemonic::Mov
                if ins.op1_kind() != OpKind::Register && ins.op1_kind() != OpKind::Memory =>
            {
                Some(ins.immediate(1))
            }
            Mnemonic::Mov if ins.op1_kind() == OpKind::Register => {
                regs.get(&full(ins.op1_register())).copied()
            }
            Mnemonic::Xor | Mnemonic::Sub
                if ins.op1_kind() == OpKind::Register && full(ins.op1_register()) == r =>
            {
                Some(0)
            }
            Mnemonic::Lea => absolute(ins),
            _ => None,
        };
        match v {
            Some(v) => regs.insert(r, v),
            None => regs.remove(&r),
        };
    }
    if bits == 64 {
        Some((*regs.get(&Register::RDX)?, *regs.get(&Register::R9)?))
    } else {
        let n = pushed.len();
        if n < 4 {
            return None;
        }
        Some((pushed[n - 2]?, pushed[n - 4]?))
    }
}
