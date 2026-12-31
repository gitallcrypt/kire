//! Static JVM bytecode deobfuscation: sandboxed pure-function evaluator for
//! obfuscated string decoders (Allatori, Zelix KlassMaster, Stringer, DashO,
//! custom XOR / shift / Base64 / stack-trace-keyed decoders).

use std::collections::HashMap;

use super::bytecode::{Insn, Operand, decode};
use super::{
    ACC_STATIC, ClassFile, CpEntry, cp_class, cp_member_ref, cp_utf8, quote_java_string,
};

const MAX_STEPS: usize = 20_000;
const MAX_ARR_LEN: usize = 65_536;

#[derive(Clone, Debug)]
enum JVal {
    Null,
    Int(i32),
    Long(i64),
    Str(String),
    CharArr(Vec<u16>),
    ByteArr(Vec<i8>),
    IntArr(Vec<i32>),
    StrBuilder(String),
    StackTrace(Vec<(String, String)>),
    StackFrame(String, String),
    NewMarker,
}

impl JVal {
    fn as_int(&self) -> Option<i32> {
        match self {
            JVal::Int(n) => Some(*n),
            _ => None,
        }
    }

    fn as_long(&self) -> Option<i64> {
        match self {
            JVal::Long(n) => Some(*n),
            JVal::Int(n) => Some(*n as i64),
            _ => None,
        }
    }
}

/// Attempt to statically evaluate a call to a `static` string-decoder method in `cf`.
/// Returns `Some(quoted_java_string)` when all arguments are compile-time constants
/// and the decoder terminates cleanly within `MAX_STEPS` returning a `String`.
pub fn try_eval_string_decoder(
    cf: &ClassFile,
    method_name: &str,
    desc: &str,
    arg_exprs: &[String],
    caller_class: &str,
    caller_method: &str,
) -> Option<String> {
    if !desc.ends_with(")Ljava/lang/String;") || arg_exprs.is_empty() {
        return None;
    }
    let m = cf.methods.iter().find(|m| {
        (m.access_flags & ACC_STATIC) != 0 && m.name == method_name && m.descriptor == desc
    })?;
    let code = m.code.as_ref()?;
    if code.code.is_empty() || code.code.len() > 4096 {
        return None;
    }

    // Parse all call arguments as constant literals; bail immediately on any non-constant.
    let mut locals: Vec<JVal> = vec![JVal::Null; (code.max_locals as usize).max(arg_exprs.len() * 2 + 4)];
    let mut slot = 0usize;
    for expr in arg_exprs {
        let v = parse_const_arg(expr)?;
        let is_wide = matches!(v, JVal::Long(_));
        if slot >= locals.len() {
            locals.resize(slot + 2, JVal::Null);
        }
        locals[slot] = v;
        slot += if is_wide { 2 } else { 1 };
    }

    let insns = decode(&code.code);
    if insns.is_empty() {
        return None;
    }
    let pc_to_idx: HashMap<u32, usize> = insns
        .iter()
        .enumerate()
        .map(|(idx, ins)| (ins.pc, idx))
        .collect();

    let caller_dot = caller_class.replace('/', ".");
    let this_dot = cf.this_class.replace('/', ".");
    let result = run_jvm(
        cf,
        &insns,
        &pc_to_idx,
        &mut locals,
        &caller_dot,
        caller_method,
        &this_dot,
        method_name,
    )?;

    // Reject control-character garbage (e.g. if a decoder depended on runtime state we don't have).
    if result.len() > 4096
        || result
            .chars()
            .any(|c| c == '\0' || (c.is_control() && !matches!(c, '\n' | '\r' | '\t')))
    {
        return None;
    }
    Some(quote_java_string(&result))
}

fn parse_const_arg(expr: &str) -> Option<JVal> {
    let s = expr.trim();
    if s.starts_with('"') && s.ends_with('"') && s.len() >= 2 {
        return Some(JVal::Str(unescape_java_string(&s[1..s.len() - 1])?));
    }
    if s.starts_with('\'') && s.ends_with('\'') && s.len() >= 3 {
        let inner = unescape_java_string(&s[1..s.len() - 1])?;
        let ch = inner.chars().next()?;
        return Some(JVal::Int(ch as i32));
    }
    if let Some(l) = s.strip_suffix('L')
        && let Ok(n) = l.parse::<i64>()
    {
        return Some(JVal::Long(n));
    }
    if let Ok(n) = s.parse::<i32>() {
        return Some(JVal::Int(n));
    }
    if let Some(inner) = s
        .strip_prefix("new byte[]{")
        .and_then(|r| r.strip_suffix('}'))
    {
        let mut arr = Vec::new();
        for tok in inner.split(',') {
            let t = tok.trim();
            if t.is_empty() {
                continue;
            }
            let v = t.parse::<i32>().ok()?;
            arr.push(v as i8);
        }
        return Some(JVal::ByteArr(arr));
    }
    if let Some(inner) = s
        .strip_prefix("new char[]{")
        .and_then(|r| r.strip_suffix('}'))
    {
        let mut arr = Vec::new();
        for tok in inner.split(',') {
            let t = tok.trim();
            if t.is_empty() {
                continue;
            }
            let v = match parse_const_arg(t)? {
                JVal::Int(n) => n as u16,
                _ => return None,
            };
            arr.push(v);
        }
        return Some(JVal::CharArr(arr));
    }
    if let Some(inner) = s
        .strip_prefix("new int[]{")
        .and_then(|r| r.strip_suffix('}'))
    {
        let mut arr = Vec::new();
        for tok in inner.split(',') {
            let t = tok.trim();
            if t.is_empty() {
                continue;
            }
            arr.push(t.parse::<i32>().ok()?);
        }
        return Some(JVal::IntArr(arr));
    }
    None
}

fn unescape_java_string(s: &str) -> Option<String> {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next()? {
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            '\\' => out.push('\\'),
            '"' => out.push('"'),
            '\'' => out.push('\''),
            '0' => out.push('\0'),
            'u' => {
                let hex: String = chars.by_ref().take(4).collect();
                if hex.len() != 4 {
                    return None;
                }
                let code = u32::from_str_radix(&hex, 16).ok()?;
                out.push(char::from_u32(code)?);
            }
            other => out.push(other),
        }
    }
    Some(out)
}

#[allow(clippy::too_many_arguments)]
fn run_jvm(
    cf: &ClassFile,
    insns: &[Insn],
    pc_to_idx: &HashMap<u32, usize>,
    locals: &mut Vec<JVal>,
    caller_cls: &str,
    caller_method: &str,
    this_cls: &str,
    this_method: &str,
) -> Option<String> {
    let mut stack: Vec<JVal> = Vec::with_capacity(16);
    let mut ip: usize = 0;
    let mut steps: usize = 0;
    let mut did_transform = false;

    while ip < insns.len() {
        steps += 1;
        if steps > MAX_STEPS {
            return None;
        }
        let insn = &insns[ip];
        match insn.opcode {
            0x00 => {}
            0x01 => stack.push(JVal::Null),
            0x02..=0x08 => stack.push(JVal::Int((insn.opcode as i32) - 3)),
            0x09 => stack.push(JVal::Long(0)),
            0x0a => stack.push(JVal::Long(1)),
            0x10 | 0x11 => {
                if let Operand::Int(v) = insn.operand {
                    stack.push(JVal::Int(v));
                } else {
                    return None;
                }
            }
            0x12..=0x14 => {
                let Operand::Cp(idx) = insn.operand else {
                    return None;
                };
                match cf.constant_pool.get(idx as usize)? {
                    CpEntry::Integer(v) => stack.push(JVal::Int(*v)),
                    CpEntry::Long(v) => stack.push(JVal::Long(*v)),
                    CpEntry::String(u) => {
                        let s = cp_utf8(&cf.constant_pool, *u)?;
                        stack.push(JVal::Str(s.to_string()));
                    }
                    _ => return None,
                }
            }
            0x15..=0x19 => {
                let Operand::Local(s) = insn.operand else {
                    return None;
                };
                stack.push(locals.get(s as usize)?.clone());
            }
            0x1a..=0x2d => {
                let s = ((insn.opcode - 0x1a) % 4) as usize;
                stack.push(locals.get(s)?.clone());
            }
            // Array loads: iaload (2e), baload (33), caload (34), aaload (32)
            0x2e | 0x32 | 0x33 | 0x34 => {
                let idx = stack.pop()?.as_int()? as usize;
                let arr = stack.pop()?;
                match arr {
                    JVal::IntArr(v) => stack.push(JVal::Int(*v.get(idx)?)),
                    JVal::ByteArr(v) => stack.push(JVal::Int(*v.get(idx)? as i32)),
                    JVal::CharArr(v) => stack.push(JVal::Int(*v.get(idx)? as i32)),
                    JVal::StackTrace(frames) => {
                        let (c, m) = frames.get(idx)?;
                        stack.push(JVal::StackFrame(c.clone(), m.clone()));
                    }
                    _ => return None,
                }
            }
            // Local stores
            0x36..=0x4e => {
                let s = if insn.opcode <= 0x3a {
                    match insn.operand {
                        Operand::Local(l) => l as usize,
                        _ => return None,
                    }
                } else {
                    ((insn.opcode - 0x3b) % 4) as usize
                };
                let v = stack.pop()?;
                if s >= locals.len() {
                    locals.resize(s + 2, JVal::Null);
                }
                locals[s] = v;
            }
            // Array stores: iastore (4f), bastore (54), castore (55)
            0x4f | 0x54 | 0x55 => {
                let val = stack.pop()?.as_int()?;
                let idx = stack.pop()?.as_int()? as usize;
                let arr = stack.pop()?;
                // Mutate the matching array copy on stack/locals (Java arrays are reference types).
                let mut updated = arr;
                match &mut updated {
                    JVal::IntArr(v) => *v.get_mut(idx)? = val,
                    JVal::ByteArr(v) => *v.get_mut(idx)? = val as i8,
                    JVal::CharArr(v) => *v.get_mut(idx)? = val as u16,
                    _ => return None,
                }
                // Sync updated array back into any matching local slot or stack top if dup'd.
                did_transform = true;
                update_array_alias(&updated, &mut stack, locals);
            }
            0x57 | 0x58 => {
                stack.pop()?;
            }
            0x59 => {
                let top = stack.last()?.clone();
                stack.push(top);
            }
            0x5a => {
                let len = stack.len();
                if len < 2 {
                    return None;
                }
                let b = stack.last()?.clone();
                stack.insert(len - 2, b);
            }
            0x5c => {
                let len = stack.len();
                if len >= 2 {
                    let a = stack[len - 2].clone();
                    let b = stack[len - 1].clone();
                    stack.push(a);
                    stack.push(b);
                } else {
                    return None;
                }
            }
            0x5f => {
                let len = stack.len();
                if len < 2 {
                    return None;
                }
                stack.swap(len - 1, len - 2);
            }
            // Int arithmetic & bitwise
            0x60 | 0x64 | 0x68 | 0x6c | 0x70 | 0x78 | 0x7a | 0x7c | 0x7e | 0x80 | 0x82 => {
                let b = stack.pop()?.as_int()?;
                let a = stack.pop()?.as_int()?;
                let res = match insn.opcode {
                    0x60 => a.wrapping_add(b),
                    0x64 => a.wrapping_sub(b),
                    0x68 => a.wrapping_mul(b),
                    0x6c => a.checked_div(b)?,
                    0x70 => a.checked_rem(b)?,
                    0x78 => a.wrapping_shl((b & 31) as u32),
                    0x7a => a.wrapping_shr((b & 31) as u32),
                    0x7c => ((a as u32).wrapping_shr((b & 31) as u32)) as i32,
                    0x7e => a & b,
                    0x80 => a | b,
                    _ => a ^ b,
                };
                if matches!(insn.opcode, 0x78 | 0x7a | 0x7c | 0x7e | 0x80 | 0x82) {
                    did_transform = true;
                }
                stack.push(JVal::Int(res));
            }
            // Long arithmetic & bitwise
            0x61 | 0x65 | 0x69 | 0x6d | 0x71 | 0x79 | 0x7b | 0x7d | 0x7f | 0x81 | 0x83 => {
                let b = stack.pop()?.as_long()?;
                let a = stack.pop()?.as_long()?;
                let res = match insn.opcode {
                    0x61 => a.wrapping_add(b),
                    0x65 => a.wrapping_sub(b),
                    0x69 => a.wrapping_mul(b),
                    0x6d => a.checked_div(b)?,
                    0x71 => a.checked_rem(b)?,
                    0x79 => a.wrapping_shl((b & 63) as u32),
                    0x7b => a.wrapping_shr((b & 63) as u32),
                    0x7d => ((a as u64).wrapping_shr((b & 63) as u32)) as i64,
                    0x7f => a & b,
                    0x81 => a | b,
                    _ => a ^ b,
                };
                stack.push(JVal::Long(res));
            }
            0x74 => {
                let a = stack.pop()?.as_int()?;
                stack.push(JVal::Int(a.wrapping_neg()));
            }
            0x75 => {
                let a = stack.pop()?.as_long()?;
                stack.push(JVal::Long(a.wrapping_neg()));
            }
            0x84 => {
                let Operand::Iinc(s, delta) = insn.operand else {
                    return None;
                };
                let cur = locals.get(s as usize)?.as_int()?;
                locals[s as usize] = JVal::Int(cur.wrapping_add(delta as i32));
            }
            // Primitive casts
            0x85 => {
                let a = stack.pop()?.as_int()?;
                stack.push(JVal::Long(a as i64));
            }
            0x88 => {
                let a = stack.pop()?.as_long()?;
                stack.push(JVal::Int(a as i32));
            }
            0x91 => {
                let a = stack.pop()?.as_int()?;
                stack.push(JVal::Int((a as i8) as i32));
            }
            0x92 => {
                let a = stack.pop()?.as_int()?;
                stack.push(JVal::Int((a as u16) as i32));
            }
            0x93 => {
                let a = stack.pop()?.as_int()?;
                stack.push(JVal::Int((a as i16) as i32));
            }
            // Conditional branches
            0x99..=0x9e => {
                let Operand::Branch(target) = insn.operand else {
                    return None;
                };
                let a = stack.pop()?.as_int()?;
                let take = match insn.opcode {
                    0x99 => a == 0,
                    0x9a => a != 0,
                    0x9b => a < 0,
                    0x9c => a >= 0,
                    0x9d => a > 0,
                    _ => a <= 0,
                };
                if take {
                    ip = *pc_to_idx.get(&target)?;
                    continue;
                }
            }
            0x9f..=0xa4 => {
                let Operand::Branch(target) = insn.operand else {
                    return None;
                };
                let b = stack.pop()?.as_int()?;
                let a = stack.pop()?.as_int()?;
                let take = match insn.opcode {
                    0x9f => a == b,
                    0xa0 => a != b,
                    0xa1 => a < b,
                    0xa2 => a >= b,
                    0xa3 => a > b,
                    _ => a <= b,
                };
                if take {
                    ip = *pc_to_idx.get(&target)?;
                    continue;
                }
            }
            0xa7 | 0xc8 => {
                let Operand::Branch(target) = insn.operand else {
                    return None;
                };
                ip = *pc_to_idx.get(&target)?;
                continue;
            }
            0xaa => {
                let Operand::TableSwitch {
                    default_pc,
                    low,
                    high,
                    targets,
                } = &insn.operand
                else {
                    return None;
                };
                let k = stack.pop()?.as_int()?;
                let tgt = if k >= *low && k <= *high {
                    targets[(k - *low) as usize]
                } else {
                    *default_pc
                };
                ip = *pc_to_idx.get(&tgt)?;
                continue;
            }
            0xab => {
                let Operand::LookupSwitch { default_pc, pairs } = &insn.operand else {
                    return None;
                };
                let k = stack.pop()?.as_int()?;
                let tgt = pairs
                    .iter()
                    .find(|&&(key, _)| key == k)
                    .map(|&(_, t)| t)
                    .unwrap_or(*default_pc);
                ip = *pc_to_idx.get(&tgt)?;
                continue;
            }
            0xb0 => {
                // areturn — only inline if the method actually transformed/built a string
                // (avoids folding plain `switch` lookup helpers like `dayName(2)`).
                if !did_transform {
                    return None;
                }
                return match stack.pop()? {
                    JVal::Str(s) => Some(s),
                    _ => None,
                };
            }
            0xbb => {
                let Operand::Cp(idx) = insn.operand else {
                    return None;
                };
                let _ = cp_class(&cf.constant_pool, idx)?;
                stack.push(JVal::NewMarker);
            }
            0xbc => {
                let Operand::NewArray(atype) = insn.operand else {
                    return None;
                };
                let n = stack.pop()?.as_int()?;
                if n < 0 || (n as usize) > MAX_ARR_LEN {
                    return None;
                }
                let n = n as usize;
                match atype {
                    5 => stack.push(JVal::CharArr(vec![0; n])),
                    8 => stack.push(JVal::ByteArr(vec![0; n])),
                    10 => stack.push(JVal::IntArr(vec![0; n])),
                    _ => return None,
                }
            }
            0xbe => {
                let arr = stack.pop()?;
                let len = match arr {
                    JVal::CharArr(v) => v.len(),
                    JVal::ByteArr(v) => v.len(),
                    JVal::IntArr(v) => v.len(),
                    JVal::StackTrace(v) => v.len(),
                    _ => return None,
                };
                stack.push(JVal::Int(len as i32));
            }
            0xb6..=0xb8 => {
                let Operand::Cp(idx) = insn.operand else {
                    return None;
                };
                let (owner, name, desc) = cp_member_ref(&cf.constant_pool, idx)?;
                if matches!(
                    (owner.as_str(), name.as_str()),
                    ("java/util/Base64$Decoder", "decode")
                        | ("java/lang/String", "toCharArray" | "getBytes")
                        | ("java/lang/StringBuilder" | "java/lang/StringBuffer", "append")
                ) {
                    did_transform = true;
                }
                eval_jdk_call(
                    &owner,
                    &name,
                    &desc,
                    insn.opcode == 0xb8,
                    &mut stack,
                    caller_cls,
                    caller_method,
                    this_cls,
                    this_method,
                )?;
            }
            0xc6 | 0xc7 => {
                let Operand::Branch(target) = insn.operand else {
                    return None;
                };
                let v = stack.pop()?;
                let is_null = matches!(v, JVal::Null);
                if (insn.opcode == 0xc6 && is_null) || (insn.opcode == 0xc7 && !is_null) {
                    ip = *pc_to_idx.get(&target)?;
                    continue;
                }
            }
            _ => return None,
        }
        ip += 1;
    }
    None
}

/// Propagate an in-place array write back to the array slot in `locals` or `stack`
/// (handles `new char[n]; astore_1` followed by `aload_1; ...; castore`, as well as `dup` chains).
fn update_array_alias(updated: &JVal, stack: &mut [JVal], locals: &mut [JVal]) {
    let same_kind = |v: &JVal| match (v, updated) {
        (JVal::CharArr(a), JVal::CharArr(b)) => a.len() == b.len(),
        (JVal::ByteArr(a), JVal::ByteArr(b)) => a.len() == b.len(),
        (JVal::IntArr(a), JVal::IntArr(b)) => a.len() == b.len(),
        _ => false,
    };
    if let Some(top) = stack.last_mut()
        && same_kind(top)
    {
        *top = updated.clone();
    }
    for loc in locals.iter_mut().rev() {
        if same_kind(loc) {
            *loc = updated.clone();
            break;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn eval_jdk_call(
    owner: &str,
    name: &str,
    desc: &str,
    is_static: bool,
    stack: &mut Vec<JVal>,
    caller_cls: &str,
    caller_method: &str,
    this_cls: &str,
    this_method: &str,
) -> Option<()> {
    match (owner, name, desc, is_static) {
        ("java/lang/String", "toCharArray", "()[C", false) => {
            let JVal::Str(s) = stack.pop()? else {
                return None;
            };
            stack.push(JVal::CharArr(s.encode_utf16().collect()));
        }
        ("java/lang/String", "getBytes", "()[B", false) => {
            let JVal::Str(s) = stack.pop()? else {
                return None;
            };
            stack.push(JVal::ByteArr(s.bytes().map(|b| b as i8).collect()));
        }
        ("java/lang/String", "length", "()I", false) => {
            let JVal::Str(s) = stack.pop()? else {
                return None;
            };
            stack.push(JVal::Int(s.encode_utf16().count() as i32));
        }
        ("java/lang/String", "charAt", "(I)C", false) => {
            let idx = stack.pop()?.as_int()? as usize;
            let JVal::Str(s) = stack.pop()? else {
                return None;
            };
            let u16s: Vec<u16> = s.encode_utf16().collect();
            stack.push(JVal::Int(*u16s.get(idx)? as i32));
        }
        ("java/lang/String", "intern", "()Ljava/lang/String;", false) => {}
        ("java/lang/String", "valueOf", "([C)Ljava/lang/String;", true) => {
            let JVal::CharArr(v) = stack.pop()? else {
                return None;
            };
            stack.push(JVal::Str(String::from_utf16(&v).ok()?));
        }
        ("java/lang/String", "<init>", "([C)V", false) => {
            let JVal::CharArr(v) = stack.pop()? else {
                return None;
            };
            let _marker = stack.pop()?;
            let s = String::from_utf16(&v).ok()?;
            if let Some(top @ JVal::NewMarker) = stack.last_mut() {
                *top = JVal::Str(s);
            }
        }
        ("java/lang/String", "<init>", "([B)V", false) => {
            let JVal::ByteArr(v) = stack.pop()? else {
                return None;
            };
            let _marker = stack.pop()?;
            let bytes: Vec<u8> = v.iter().map(|&b| b as u8).collect();
            let s = String::from_utf8(bytes).ok()?;
            if let Some(top @ JVal::NewMarker) = stack.last_mut() {
                *top = JVal::Str(s);
            }
        }
        ("java/lang/String", "<init>", "([BLjava/lang/String;)V" | "([BLjava/nio/charset/Charset;)V", false) => {
            let _charset = stack.pop()?;
            let JVal::ByteArr(v) = stack.pop()? else {
                return None;
            };
            let _marker = stack.pop()?;
            let bytes: Vec<u8> = v.iter().map(|&b| b as u8).collect();
            let s = String::from_utf8(bytes).ok()?;
            if let Some(top @ JVal::NewMarker) = stack.last_mut() {
                *top = JVal::Str(s);
            }
        }
        ("java/lang/StringBuilder" | "java/lang/StringBuffer", "<init>", "()V", false) => {
            let _marker = stack.pop()?;
            if let Some(top @ JVal::NewMarker) = stack.last_mut() {
                *top = JVal::StrBuilder(String::new());
            }
        }
        ("java/lang/StringBuilder" | "java/lang/StringBuffer", "<init>", "(I)V", false) => {
            let _cap = stack.pop()?;
            let _marker = stack.pop()?;
            if let Some(top @ JVal::NewMarker) = stack.last_mut() {
                *top = JVal::StrBuilder(String::new());
            }
        }
        ("java/lang/StringBuilder" | "java/lang/StringBuffer", "<init>", "(Ljava/lang/String;)V", false) => {
            let JVal::Str(s) = stack.pop()? else {
                return None;
            };
            let _marker = stack.pop()?;
            if let Some(top @ JVal::NewMarker) = stack.last_mut() {
                *top = JVal::StrBuilder(s);
            }
        }
        ("java/lang/StringBuilder" | "java/lang/StringBuffer", "append", "(C)Ljava/lang/StringBuilder;" | "(C)Ljava/lang/StringBuffer;", false) => {
            let ch = char::from_u32(stack.pop()?.as_int()? as u32)?;
            let JVal::StrBuilder(mut sb) = stack.pop()? else {
                return None;
            };
            sb.push(ch);
            stack.push(JVal::StrBuilder(sb));
        }
        ("java/lang/StringBuilder" | "java/lang/StringBuffer", "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;" | "(Ljava/lang/String;)Ljava/lang/StringBuffer;", false) => {
            let JVal::Str(s) = stack.pop()? else {
                return None;
            };
            let JVal::StrBuilder(mut sb) = stack.pop()? else {
                return None;
            };
            sb.push_str(&s);
            stack.push(JVal::StrBuilder(sb));
        }
        ("java/lang/StringBuilder" | "java/lang/StringBuffer", "toString", "()Ljava/lang/String;", false) => {
            let JVal::StrBuilder(sb) = stack.pop()? else {
                return None;
            };
            stack.push(JVal::Str(sb));
        }
        ("java/lang/Thread", "currentThread", "()Ljava/lang/Thread;", true) => {
            stack.push(JVal::Null);
        }
        ("java/lang/Thread", "getStackTrace", "()[Ljava/lang/StackTraceElement;", false) => {
            let _thread = stack.pop()?;
            // [0] = Thread.getStackTrace, [1] = decoder method, [2] = caller method
            stack.push(JVal::StackTrace(vec![
                ("java.lang.Thread".into(), "getStackTrace".into()),
                (this_cls.to_string(), this_method.to_string()),
                (caller_cls.to_string(), caller_method.to_string()),
            ]));
        }
        ("java/lang/StackTraceElement", "getClassName", "()Ljava/lang/String;", false) => {
            let JVal::StackFrame(cls, _) = stack.pop()? else {
                return None;
            };
            stack.push(JVal::Str(cls));
        }
        ("java/lang/StackTraceElement", "getMethodName", "()Ljava/lang/String;", false) => {
            let JVal::StackFrame(_, mname) = stack.pop()? else {
                return None;
            };
            stack.push(JVal::Str(mname));
        }
        ("java/util/Base64", "getDecoder", "()Ljava/util/Base64$Decoder;", true) => {
            stack.push(JVal::Null);
        }
        ("java/util/Base64$Decoder", "decode", "(Ljava/lang/String;)[B", false) => {
            let JVal::Str(s) = stack.pop()? else {
                return None;
            };
            let _dec = stack.pop()?;
            let bytes = decode_base64(&s)?;
            stack.push(JVal::ByteArr(bytes.into_iter().map(|b| b as i8).collect()));
        }
        ("java/util/Base64$Decoder", "decode", "([B)[B", false) => {
            let JVal::ByteArr(v) = stack.pop()? else {
                return None;
            };
            let _dec = stack.pop()?;
            let s: String = v.iter().map(|&b| b as u8 as char).collect();
            let bytes = decode_base64(&s)?;
            stack.push(JVal::ByteArr(bytes.into_iter().map(|b| b as i8).collect()));
        }
        _ => return None,
    }
    Some(())
}

fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for b in input.bytes() {
        if b == b'=' || b.is_ascii_whitespace() {
            continue;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        buf = (buf << 6) | (val as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Some(out)
}

/// Recovered semantic name hints for ProGuard/R8-stripped classes, fields, and getter/setter methods.
#[derive(Clone, Debug, Default)]
pub struct StrippedHints {
    pub class_hint: Option<String>,
    pub field_hints: HashMap<String, String>,
    pub method_hints: HashMap<String, String>,
}

/// Recover semantic name hints from field annotations (`@SerializedName`, `@JsonProperty`,
/// `@Column`, `@XmlElement`), `toString()` templates (`"User{id=" + this.a + ", email=" + this.b}`),
/// getter/setter bodies, and JDK superclasses/interfaces.
pub fn recover_stripped_names(cf: &ClassFile) -> StrippedHints {
    let mut hints = StrippedHints::default();
    let (_, simple) = cf.package_and_simple_name();
    let is_stripped_cls = simple.len() <= 2
        || (simple.len() <= 3 && simple.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()));

    // 1. Field hints from serialization/ORM annotations
    for f in &cf.fields {
        for ann in &f.annotations {
            let ann_simple = ann
                .type_desc
                .trim_start_matches('L')
                .trim_end_matches(';')
                .rsplit('/')
                .next()
                .unwrap_or("");
            if matches!(
                ann_simple,
                "SerializedName" | "JsonProperty" | "JsonAlias" | "Column" | "XmlElement"
            ) {
                for (k, v) in &ann.elements {
                    if (k == "value" || k == "name")
                        && let super::ElementValue::Const(raw) = v
                        && let Some(unq) = raw.strip_prefix('"').and_then(|s| s.strip_suffix('"'))
                        && !unq.is_empty()
                        && unq != f.name
                    {
                        hints
                            .field_hints
                            .entry(f.name.clone())
                            .or_insert_with(|| unq.to_string());
                    }
                }
            }
        }
    }

    // 2. Field & class hints from `toString()` (`"User{id=" + this.a + ", email=" + this.b + "}"`)
    if let Some(ts) = cf
        .methods
        .iter()
        .find(|m| m.name == "toString" && m.descriptor == "()Ljava/lang/String;")
        && let Some(code) = &ts.code
    {
        let insns = decode(&code.code);
        // Collect `getfield this.F` in execution order and check `StringConcatFactory` recipe or `ldc` strings.
        let mut fields_read: Vec<String> = Vec::new();
        let mut recipe_opt: Option<String> = None;
        let mut ldc_strings: Vec<(usize, String)> = Vec::new();
        for (idx, ins) in insns.iter().enumerate() {
            match ins.opcode {
                0xb4 => {
                    if let Operand::Cp(ci) = ins.operand
                        && let Some((owner, fname, _)) = cp_member_ref(&cf.constant_pool, ci)
                        && owner == cf.this_class
                    {
                        fields_read.push(fname);
                    }
                }
                0x12 | 0x13 => {
                    if let Operand::Cp(ci) = ins.operand
                        && let Some(CpEntry::String(ui)) = cf.constant_pool.get(ci as usize)
                        && let Some(s) = cp_utf8(&cf.constant_pool, *ui)
                    {
                        ldc_strings.push((idx, s.to_string()));
                    }
                }
                0xba => {
                    if let Operand::InvokeDynamic(ci) = ins.operand
                        && let Some(CpEntry::InvokeDynamic(bsm_idx, _)) =
                            cf.constant_pool.get(ci as usize)
                        && let Some(bsm) = cf.bootstrap_methods.get(*bsm_idx as usize)
                        && let Some(&first_arg) = bsm.args.first()
                        && let Some(CpEntry::String(ui)) = cf.constant_pool.get(first_arg as usize)
                        && let Some(recipe) = cp_utf8(&cf.constant_pool, *ui)
                    {
                        recipe_opt = Some(recipe.to_string());
                    }
                }
                _ => {}
            }
        }
        // Parse `"User{id=\x01, email=\x01}"` recipe
        let fragments: Vec<String> = if let Some(ref rec) = recipe_opt {
            rec.split('\x01').map(String::from).collect()
        } else {
            ldc_strings.into_iter().map(|(_, s)| s).collect()
        };
        if let Some(first_frag) = fragments.first()
            && is_stripped_cls
            && let Some(pos) = first_frag.find(['{', '[', '('])
        {
            let cname = first_frag[..pos].trim();
            if cname.len() >= 2
                && cname.as_bytes()[0].is_ascii_uppercase()
                && cname.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                hints.class_hint = Some(cname.to_string());
            }
        }
        for (frag, fname) in fragments.iter().zip(fields_read.iter()) {
            if let Some(label) = extract_tostring_field_label(frag)
                && label != *fname
            {
                hints
                    .field_hints
                    .entry(fname.clone())
                    .or_insert(label);
            }
        }
    }

    // 3. Class hint from JDK superclass/interfaces when stripped and no `toString()` class hint
    if is_stripped_cls && hints.class_hint.is_none() {
        if let Some(sup) = &cf.super_class
            && sup != "java/lang/Object"
            && sup != "java/lang/Enum"
            && sup != "java/lang/Record"
        {
            let sname = sup.rsplit('/').next().unwrap_or(sup);
            if sname.len() >= 3 {
                hints.class_hint = Some(format!("{sname}Sub"));
            }
        }
        if hints.class_hint.is_none() {
            for iface in &cf.interfaces {
                let iname = iface.rsplit('/').next().unwrap_or(iface);
                if matches!(
                    iname,
                    "Runnable"
                        | "Callable"
                        | "Comparator"
                        | "ActionListener"
                        | "MouseListener"
                        | "KeyListener"
                        | "Iterator"
                        | "Closeable"
                        | "AutoCloseable"
                        | "Filter"
                        | "Servlet"
                        | "HttpHandler"
                ) {
                    hints.class_hint = Some(format!("{iname}Impl"));
                    break;
                }
            }
        }
    }

    // 4. Propagate field hints to stripped 1-2 char getters and setters
    if !hints.field_hints.is_empty() {
        for m in &cf.methods {
            if m.name.starts_with('<') || m.name.len() > 2 {
                continue;
            }
            let Some(code) = &m.code else { continue };
            let insns = decode(&code.code);
            // Getter: `aload_0; getfield this.F; *return`
            if insns.len() == 3
                && insns[0].opcode == 0x2a
                && insns[1].opcode == 0xb4
                && matches!(insns[2].opcode, 0xac..=0xb0)
                && let Operand::Cp(ci) = insns[1].operand
                && let Some((owner, fname, _)) = cp_member_ref(&cf.constant_pool, ci)
                && owner == cf.this_class
                && let Some(hname) = hints.field_hints.get(&fname)
            {
                hints
                    .method_hints
                    .insert(m.name.clone(), format!("get{}", capitalize(hname)));
            }
            // Setter: `aload_0; *load_1; putfield this.F; return`
            if insns.len() == 4
                && insns[0].opcode == 0x2a
                && matches!(insns[1].opcode, 0x15..=0x2d)
                && insns[2].opcode == 0xb5
                && insns[3].opcode == 0xb1
                && let Operand::Cp(ci) = insns[2].operand
                && let Some((owner, fname, _)) = cp_member_ref(&cf.constant_pool, ci)
                && owner == cf.this_class
                && let Some(hname) = hints.field_hints.get(&fname)
            {
                hints
                    .method_hints
                    .insert(m.name.clone(), format!("set{}", capitalize(hname)));
            }
        }
    }

    hints
}

fn extract_tostring_field_label(frag: &str) -> Option<String> {
    let trimmed = frag.trim_end().strip_suffix('=')?;
    let trimmed = trimmed.trim_end();
    let start = trimmed
        .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .map(|p| p + 1)
        .unwrap_or(0);
    let label = &trimmed[start..];
    if !label.is_empty() && label.as_bytes()[0].is_ascii_alphabetic() {
        Some(label.to_string())
    } else {
        None
    }
}

fn capitalize(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) => format!("{}{}", c.to_ascii_uppercase(), chars.as_str()),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jvm::{ACC_PUBLIC, CodeAttr, MethodInfo};

    fn make_class_with_method(
        cp: Vec<CpEntry>,
        name: &str,
        desc: &str,
        code: Vec<u8>,
    ) -> ClassFile {
        ClassFile {
            minor_version: 0,
            major_version: 61,
            constant_pool: cp,
            access_flags: ACC_PUBLIC,
            this_class: "obf/StrDec".to_string(),
            super_class: Some("java/lang/Object".to_string()),
            interfaces: Vec::new(),
            fields: Vec::new(),
            methods: vec![MethodInfo {
                access_flags: ACC_PUBLIC | ACC_STATIC,
                name: name.to_string(),
                descriptor: desc.to_string(),
                signature: None,
                code: Some(CodeAttr {
                    max_stack: 8,
                    max_locals: 8,
                    code_offset: 0,
                    code,
                    exception_table: Vec::new(),
                    line_numbers: Vec::new(),
                    local_vars: Vec::new(),
                    local_var_types: Vec::new(),
                }),
                exceptions: Vec::new(),
                annotations: Vec::new(),
            }],
            source_file: None,
            signature: None,
            bootstrap_methods: Vec::new(),
            inner_classes: Vec::new(),
            record_components: Vec::new(),
            annotations: Vec::new(),
        }
    }

    #[test]
    fn evaluates_static_xor_string_decoder_and_stops_on_infinite_loop() {
        // Constant pool:
        // 1: Utf8 "java/lang/String"
        // 2: Class(1)
        // 3: Utf8 "toCharArray"
        // 4: Utf8 "()[C"
        // 5: NameAndType(3, 4)
        // 6: Methodref(2, 5)  -> String.toCharArray()
        // 7: Utf8 "<init>"
        // 8: Utf8 "([C)V"
        // 9: NameAndType(7, 8)
        // 10: Methodref(2, 9) -> new String(char[])
        let cp = vec![
            CpEntry::Empty,
            CpEntry::Utf8("java/lang/String".into()),
            CpEntry::Class(1),
            CpEntry::Utf8("toCharArray".into()),
            CpEntry::Utf8("()[C".into()),
            CpEntry::NameAndType(3, 4),
            CpEntry::Methodref(2, 5),
            CpEntry::Utf8("<init>".into()),
            CpEntry::Utf8("([C)V".into()),
            CpEntry::NameAndType(7, 8),
            CpEntry::Methodref(2, 9),
        ];
        // static String dec(String s, int key):
        //   char[] a = s.toCharArray();
        //   for (int i = 0; i < a.length; i++) a[i] = (char)(a[i] ^ key);
        //   return new String(a);
        // Exact offsets:
        //  0: aload_0 (1)
        //  1: invokevirtual #6 (3) -> 4
        //  4: astore_2 (1) -> 5
        //  5: iconst_0 (1) -> 6
        //  6: istore_3 (1) -> 7
        //  7: iload_3 (1) -> 8
        //  8: aload_2 (1) -> 9
        //  9: arraylength (1) -> 10
        // 10: if_icmpge +18 (3) -> 28
        // 13: aload_2 (1) -> 14
        // 14: iload_3 (1) -> 15
        // 15: aload_2 (1) -> 16
        // 16: iload_3 (1) -> 17
        // 17: caload (1) -> 18
        // 18: iload_1 (1) -> 19
        // 19: ixor (1) -> 20
        // 20: i2c (1) -> 21
        // 21: castore (1) -> 22
        // 22: iinc 3, 1 (3) -> 25
        // 25: goto -18 (3) -> 7
        // 28: new #2 (3) -> 31
        // 31: dup (1) -> 32
        // 32: aload_2 (1) -> 33
        // 33: invokespecial #10 (3) -> 36
        // 36: areturn (1)
        let xor_code: Vec<u8> = vec![
            0x2a, 0xb6, 0x00, 0x06, 0x4d, 0x03, 0x3e, 0x1d, 0x2c, 0xbe, 0xa2, 0x00, 0x12, 0x2c,
            0x1d, 0x2c, 0x1d, 0x34, 0x1b, 0x82, 0x92, 0x55, 0x84, 0x03, 0x01, 0xa7, 0xff, 0xee,
            0xbb, 0x00, 0x02, 0x59, 0x2c, 0xb7, 0x00, 0x0a, 0xb0,
        ];
        let cf = make_class_with_method(cp.clone(), "dec", "(Ljava/lang/String;I)Ljava/lang/String;", xor_code);
        // "idmmn" XOR 1 == "hello"
        let got = try_eval_string_decoder(
            &cf,
            "dec",
            "(Ljava/lang/String;I)Ljava/lang/String;",
            &["\"idmmn\"".to_string(), "1".to_string()],
            "obf/App",
            "main",
        );
        assert_eq!(got.as_deref(), Some("\"hello\""));

        // Infinite loop (`goto 0`) must hit MAX_STEPS and return None cleanly
        let loop_cf = make_class_with_method(cp, "hang", "()Ljava/lang/String;", vec![0xa7, 0x00, 0x00]);
        assert!(try_eval_string_decoder(&loop_cf, "hang", "()Ljava/lang/String;", &[], "obf/App", "main").is_none());

        assert_eq!(extract_tostring_field_label("User{name="), Some("name".into()));
        assert_eq!(extract_tostring_field_label(", count = "), Some("count".into()));
        assert_eq!(capitalize("userId"), "UserId");
    }
}
