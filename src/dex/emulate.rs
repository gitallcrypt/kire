//! Sandboxed pure Dalvik (`.dex`) bytecode interpreter for running string decryptors,
//! `<clinit>` static table initializers, encoders, and pure helper methods offline
//! without an Android OS.

use std::collections::{BTreeMap, HashMap};

use super::bytecode::{
    self, Instr, Operand, decode_fill_array_data, decode_packed_switch, decode_sparse_switch,
};
use super::{
    ACC_STATIC, ClassDef, DexFile, EncodedMethod, EncodedValue, type_reg_width,
};

const MAX_CALL_DEPTH: usize = 32;
const MAX_ARRAY_ALLOC: usize = 4 << 20;

/// A runtime value inside [`DalvikVm`].
#[derive(Clone, Debug, PartialEq)]
pub enum DalvikVal {
    Void,
    Null,
    Int(i32),
    Long(i64),
    Float(f32),
    Double(f64),
    String(String),
    ByteArray(Vec<u8>),
    CharArray(Vec<u16>),
    IntArray(Vec<i32>),
    StringBuilder(String),
    Object(String),
}

impl DalvikVal {
    pub fn as_i32(&self) -> i32 {
        match self {
            DalvikVal::Int(v) => *v,
            DalvikVal::Long(v) => *v as i32,
            DalvikVal::Float(v) => *v as i32,
            DalvikVal::Double(v) => *v as i32,
            _ => 0,
        }
    }

    pub fn as_i64(&self) -> i64 {
        match self {
            DalvikVal::Long(v) => *v,
            DalvikVal::Int(v) => *v as i64,
            DalvikVal::Float(v) => *v as i64,
            DalvikVal::Double(v) => *v as i64,
            _ => 0,
        }
    }

    pub fn as_f32(&self) -> f32 {
        match self {
            DalvikVal::Float(v) => *v,
            DalvikVal::Int(v) => f32::from_bits(*v as u32),
            DalvikVal::Double(v) => *v as f32,
            _ => 0.0,
        }
    }

    pub fn as_f64(&self) -> f64 {
        match self {
            DalvikVal::Double(v) => *v,
            DalvikVal::Long(v) => f64::from_bits(*v as u64),
            DalvikVal::Float(v) => *v as f64,
            _ => 0.0,
        }
    }

    fn to_display_string(&self) -> String {
        match self {
            DalvikVal::Void => String::new(),
            DalvikVal::Null => "null".to_string(),
            DalvikVal::Int(v) => v.to_string(),
            DalvikVal::Long(v) => v.to_string(),
            DalvikVal::Float(v) => v.to_string(),
            DalvikVal::Double(v) => v.to_string(),
            DalvikVal::String(s) | DalvikVal::StringBuilder(s) => s.clone(),
            DalvikVal::CharArray(u) => String::from_utf16_lossy(u),
            DalvikVal::ByteArray(b) => String::from_utf8_lossy(b).into_owned(),
            DalvikVal::IntArray(v) => format!("{v:?}"),
            DalvikVal::Object(cls) => format!("{cls}@0"),
        }
    }
}

/// Outcome of executing one Dalvik method on [`DalvikVm`].
#[derive(Clone, Debug)]
pub struct DalvikCallResult {
    pub returned: DalvikVal,
    pub steps: u64,
    pub stopped: Option<String>,
}

/// Sandboxed Dalvik VM holding static field state across sequential method calls
/// (e.g. running `<clinit>` before calling a string decryptor).
pub struct DalvikVm<'a> {
    dex: &'a DexFile,
    pub max_steps: u64,
    pub total_steps: u64,
    pub calls: BTreeMap<String, usize>,
    static_fields: HashMap<(String, String), DalvikVal>,
    clinit_ran: std::collections::HashSet<String>,
}

impl<'a> DalvikVm<'a> {
    pub fn new(dex: &'a DexFile) -> Self {
        let mut static_fields = HashMap::new();
        for cls in &dex.classes {
            for (i, fld) in cls.static_fields.iter().enumerate() {
                if let (Some(fid), Some(val)) = (dex.field_id(fld), cls.static_values.get(i)) {
                    static_fields.insert(
                        (cls.class_desc.clone(), fid.name.clone()),
                        encoded_to_val(val),
                    );
                }
            }
        }
        Self {
            dex,
            max_steps: 200_000,
            total_steps: 0,
            calls: BTreeMap::new(),
            static_fields,
            clinit_ran: std::collections::HashSet::new(),
        }
    }

    /// Execute a method located by its code VA (`code_offset`) with the given arguments.
    pub fn call_va(&mut self, va: u64, args: &[DalvikVal]) -> DalvikCallResult {
        let Some((cls, method)) = self.dex.method_by_va(va) else {
            return DalvikCallResult {
                returned: DalvikVal::Void,
                steps: 0,
                stopped: Some(format!("no DEX method with bytecode at 0x{va:x}")),
            };
        };
        let mut budget = self.max_steps;
        let start = budget;
        match self.exec_method(cls, method, args, &mut budget, 0) {
            Ok(returned) => {
                let steps = start - budget;
                self.total_steps += steps;
                DalvikCallResult {
                    returned,
                    steps,
                    stopped: None,
                }
            }
            Err(why) => {
                let steps = start - budget;
                self.total_steps += steps;
                DalvikCallResult {
                    returned: DalvikVal::Void,
                    steps,
                    stopped: Some(why),
                }
            }
        }
    }

    fn ensure_clinit(&mut self, class_desc: &str, budget: &mut u64, depth: usize) {
        if depth >= MAX_CALL_DEPTH || !self.clinit_ran.insert(class_desc.to_string()) {
            return;
        }
        if let Some(cls) = self.dex.classes.iter().find(|c| c.class_desc == class_desc)
            && let Some(clinit) = cls
                .direct_methods
                .iter()
                .find(|m| self.dex.method_id(m).is_some_and(|id| id.name == "<clinit>"))
            && clinit.code.is_some()
        {
            let _ = self.exec_method(cls, clinit, &[], budget, depth + 1);
        }
    }

    fn find_method(
        &self,
        class_desc: &str,
        name: &str,
        proto_idx: usize,
    ) -> Option<(&'a ClassDef, &'a EncodedMethod)> {
        let mut cur = Some(class_desc);
        let mut hops = 0usize;
        while let Some(desc) = cur
            && hops < 16
        {
            hops += 1;
            let cls = self.dex.classes.iter().find(|c| c.class_desc == desc)?;
            for m in cls.all_methods() {
                if let Some(mid) = self.dex.method_id(m)
                    && mid.name == name
                    && mid.proto_idx == proto_idx
                    && m.code.is_some()
                {
                    return Some((cls, m));
                }
            }
            cur = cls.superclass_desc.as_deref();
        }
        None
    }

    fn exec_method(
        &mut self,
        cls: &'a ClassDef,
        method: &'a EncodedMethod,
        args: &[DalvikVal],
        budget: &mut u64,
        depth: usize,
    ) -> Result<DalvikVal, String> {
        if depth > MAX_CALL_DEPTH {
            return Err("maximum Dalvik call depth exceeded".into());
        }
        let Some(code) = &method.code else {
            return Err("method has no Dalvik bytecode (native or abstract)".into());
        };
        let mid = self.dex.method_id(method);
        let mname = mid.map(|m| m.name.as_str()).unwrap_or("unknown");
        let (_, simple) = cls.package_and_simple_name();
        *self.calls.entry(format!("{simple}.{mname}")).or_default() += 1;

        if mname == "<clinit>" {
            self.clinit_ran.insert(cls.class_desc.clone());
        } else {
            self.ensure_clinit(&cls.class_desc, budget, depth);
        }

        let insns: Vec<Instr> = bytecode::decode(&code.insns);
        let mut pc_to_idx: HashMap<usize, usize> = HashMap::with_capacity(insns.len());
        for (i, ins) in insns.iter().enumerate() {
            pc_to_idx.insert(ins.pc, i);
        }

        let mut regs: Vec<DalvikVal> =
            vec![DalvikVal::Int(0); (code.registers_size as usize).max(1)];
        let is_static = (method.access_flags & ACC_STATIC) != 0;
        let proto = mid.and_then(|m| self.dex.method_proto(m));
        let mut cur_reg = (code.registers_size.saturating_sub(code.ins_size)) as usize;
        let mut arg_i = 0usize;
        if !is_static {
            if cur_reg < regs.len() {
                regs[cur_reg] = args
                    .get(arg_i)
                    .cloned()
                    .unwrap_or_else(|| DalvikVal::Object(cls.class_desc.clone()));
            }
            cur_reg += 1;
            if args.len() > proto.map(|p| p.params.len()).unwrap_or(0) {
                arg_i += 1;
            }
        }
        if let Some(p) = proto {
            for pdesc in &p.params {
                let w = type_reg_width(pdesc) as usize;
                if let Some(v) = args.get(arg_i)
                    && cur_reg < regs.len()
                {
                    regs[cur_reg] = v.clone();
                }
                cur_reg += w;
                arg_i += 1;
            }
        } else {
            for v in args.iter().skip(arg_i) {
                if cur_reg < regs.len() {
                    regs[cur_reg] = v.clone();
                }
                cur_reg += 1;
            }
        }

        let mut idx = 0usize;
        let mut last_result = DalvikVal::Void;

        while idx < insns.len() {
            if *budget == 0 {
                return Err("Dalvik step budget exceeded".into());
            }
            *budget -= 1;
            let ins = &insns[idx];
            let next_idx = idx + 1;
            let r_get = |regs: &[DalvikVal], pos: usize| -> DalvikVal {
                ins.regs
                    .get(pos)
                    .and_then(|&r| regs.get(r as usize))
                    .cloned()
                    .unwrap_or(DalvikVal::Int(0))
            };
            let r_set = |regs: &mut [DalvikVal], pos: usize, val: DalvikVal| {
                if let Some(&r) = ins.regs.get(pos)
                    && let Some(slot) = regs.get_mut(r as usize)
                {
                    *slot = val;
                }
            };

            match ins.opcode {
                0x00 => {} // nop
                // move / move-wide / move-object
                0x01..=0x09 => {
                    let v = r_get(&regs, 1);
                    r_set(&mut regs, 0, v);
                }
                // move-result / move-result-wide / move-result-object
                0x0a..=0x0c => {
                    r_set(&mut regs, 0, last_result.clone());
                }
                // return-void
                0x0e => return Ok(DalvikVal::Void),
                // return / return-wide / return-object
                0x0f..=0x11 => return Ok(r_get(&regs, 0)),
                // const/4, const/16, const, const/high16
                0x12..=0x15 => {
                    if let Operand::Lit(v) = ins.operand {
                        r_set(&mut regs, 0, DalvikVal::Int(v as i32));
                    }
                }
                // const-wide/*
                0x16..=0x19 => {
                    if let Operand::Lit(v) = ins.operand {
                        r_set(&mut regs, 0, DalvikVal::Long(v));
                    }
                }
                // const-string / const-string/jumbo
                0x1a | 0x1b => {
                    if let Operand::String(sidx) = ins.operand {
                        let s = self
                            .dex
                            .strings
                            .get(sidx as usize)
                            .cloned()
                            .unwrap_or_default();
                        r_set(&mut regs, 0, DalvikVal::String(s));
                    }
                }
                // const-class
                0x1c => {
                    if let Operand::Type(tidx) = ins.operand {
                        let t = self
                            .dex
                            .types
                            .get(tidx as usize)
                            .cloned()
                            .unwrap_or_default();
                        r_set(&mut regs, 0, DalvikVal::Object(t));
                    }
                }
                // monitor-enter / monitor-exit / check-cast (no-ops in sandbox)
                0x1d..=0x1f => {}
                // instance-of
                0x20 => {
                    let v = r_get(&regs, 1);
                    let matched = if let Operand::Type(tidx) = ins.operand
                        && let Some(t) = self.dex.types.get(tidx as usize)
                    {
                        match (&v, t.as_str()) {
                            (DalvikVal::String(_), "Ljava/lang/String;") => true,
                            (DalvikVal::ByteArray(_), "[B") => true,
                            (DalvikVal::CharArray(_), "[C") => true,
                            (DalvikVal::IntArray(_), "[I") => true,
                            (DalvikVal::Object(c), x) => c == x,
                            _ => false,
                        }
                    } else {
                        false
                    };
                    r_set(&mut regs, 0, DalvikVal::Int(i32::from(matched)));
                }
                // array-length
                0x21 => {
                    let len = match r_get(&regs, 1) {
                        DalvikVal::ByteArray(b) => b.len() as i32,
                        DalvikVal::CharArray(c) => c.len() as i32,
                        DalvikVal::IntArray(a) => a.len() as i32,
                        _ => 0,
                    };
                    r_set(&mut regs, 0, DalvikVal::Int(len));
                }
                // new-instance
                0x22 => {
                    if let Operand::Type(tidx) = ins.operand {
                        let desc = self
                            .dex
                            .types
                            .get(tidx as usize)
                            .cloned()
                            .unwrap_or_default();
                        let val = if desc == "Ljava/lang/StringBuilder;"
                            || desc == "Ljava/lang/StringBuffer;"
                        {
                            DalvikVal::StringBuilder(String::new())
                        } else {
                            DalvikVal::Object(desc)
                        };
                        r_set(&mut regs, 0, val);
                    }
                }
                // new-array
                0x23 => {
                    let len = (r_get(&regs, 1).as_i32()).clamp(0, MAX_ARRAY_ALLOC as i32) as usize;
                    let desc = if let Operand::Type(tidx) = ins.operand {
                        self.dex.types.get(tidx as usize).map(String::as_str).unwrap_or("[I")
                    } else {
                        "[I"
                    };
                    let val = match desc {
                        "[B" | "[Z" => DalvikVal::ByteArray(vec![0u8; len]),
                        "[C" => DalvikVal::CharArray(vec![0u16; len]),
                        _ => DalvikVal::IntArray(vec![0i32; len]),
                    };
                    r_set(&mut regs, 0, val);
                }
                // fill-array-data
                0x26 => {
                    if let Operand::Payload(p) = ins.operand
                        && let Some((width, raw)) = decode_fill_array_data(&code.insns, p as usize)
                    {
                        let target = r_get(&regs, 0);
                        let filled = match (target, width) {
                            (DalvikVal::ByteArray(_), 1) => DalvikVal::ByteArray(raw),
                            (DalvikVal::CharArray(_), 2) => DalvikVal::CharArray(
                                raw.as_chunks::<2>()
                                    .0
                                    .iter()
                                    .map(|&c| u16::from_le_bytes(c))
                                    .collect(),
                            ),
                            (_, 4) => DalvikVal::IntArray(
                                raw.as_chunks::<4>()
                                    .0
                                    .iter()
                                    .map(|&c| i32::from_le_bytes(c))
                                    .collect(),
                            ),
                            (_, 2) => DalvikVal::IntArray(
                                raw.as_chunks::<2>()
                                    .0
                                    .iter()
                                    .map(|&c| i16::from_le_bytes(c) as i32)
                                    .collect(),
                            ),
                            _ => DalvikVal::ByteArray(raw),
                        };
                        r_set(&mut regs, 0, filled);
                    }
                }
                // throw
                0x27 => {
                    let v = r_get(&regs, 0);
                    return Err(format!("threw exception: {}", v.to_display_string()));
                }
                // goto / goto/16 / goto/32
                0x28..=0x2a => {
                    if let Operand::Branch(tgt) = ins.operand
                        && let Some(&ti) = pc_to_idx.get(&(tgt as usize))
                    {
                        idx = ti;
                        continue;
                    }
                    return Err("invalid Dalvik goto target".into());
                }
                // packed-switch / sparse-switch
                0x2b | 0x2c => {
                    if let Operand::Payload(p) = ins.operand {
                        let key = r_get(&regs, 0).as_i32();
                        let pairs = if ins.opcode == 0x2b {
                            decode_packed_switch(&code.insns, ins.pc, p as usize)
                        } else {
                            decode_sparse_switch(&code.insns, ins.pc, p as usize)
                        };
                        if let Some(pairs) = pairs
                            && let Some(&(_, tgt)) = pairs.iter().find(|&&(k, _)| k == key)
                            && let Some(&ti) = pc_to_idx.get(&(tgt as usize))
                        {
                            idx = ti;
                            continue;
                        }
                    }
                }
                // cmp*
                0x2d..=0x31 => {
                    let res = match ins.opcode {
                        0x2d => {
                            let (a, b) = (r_get(&regs, 1).as_f32(), r_get(&regs, 2).as_f32());
                            if a < b { -1 } else if a > b { 1 } else if a == b { 0 } else { -1 }
                        }
                        0x2e => {
                            let (a, b) = (r_get(&regs, 1).as_f32(), r_get(&regs, 2).as_f32());
                            if a < b { -1 } else if a > b { 1 } else if a == b { 0 } else { 1 }
                        }
                        0x2f => {
                            let (a, b) = (r_get(&regs, 1).as_f64(), r_get(&regs, 2).as_f64());
                            if a < b { -1 } else if a > b { 1 } else if a == b { 0 } else { -1 }
                        }
                        0x30 => {
                            let (a, b) = (r_get(&regs, 1).as_f64(), r_get(&regs, 2).as_f64());
                            if a < b { -1 } else if a > b { 1 } else if a == b { 0 } else { 1 }
                        }
                        _ => r_get(&regs, 1).as_i64().cmp(&r_get(&regs, 2).as_i64()) as i32,
                    };
                    r_set(&mut regs, 0, DalvikVal::Int(res));
                }
                // if-eq..if-le (2 regs)
                0x32..=0x37 => {
                    let (a, b) = (r_get(&regs, 0).as_i32(), r_get(&regs, 1).as_i32());
                    let taken = match ins.opcode {
                        0x32 => a == b,
                        0x33 => a != b,
                        0x34 => a < b,
                        0x35 => a >= b,
                        0x36 => a > b,
                        _ => a <= b,
                    };
                    if taken
                        && let Operand::Branch(tgt) = ins.operand
                        && let Some(&ti) = pc_to_idx.get(&(tgt as usize))
                    {
                        idx = ti;
                        continue;
                    }
                }
                // if-eqz..if-lez (1 reg vs 0 / null)
                0x38..=0x3d => {
                    let v = r_get(&regs, 0);
                    let is_zero = matches!(v, DalvikVal::Null | DalvikVal::Int(0));
                    let a = v.as_i32();
                    let taken = match ins.opcode {
                        0x38 => is_zero,
                        0x39 => !is_zero,
                        0x3a => a < 0,
                        0x3b => a >= 0,
                        0x3c => a > 0,
                        _ => a <= 0,
                    };
                    if taken
                        && let Operand::Branch(tgt) = ins.operand
                        && let Some(&ti) = pc_to_idx.get(&(tgt as usize))
                    {
                        idx = ti;
                        continue;
                    }
                }
                // aget*
                0x44..=0x4a => {
                    let arr = r_get(&regs, 1);
                    let i = r_get(&regs, 2).as_i32();
                    let elem = if i < 0 {
                        DalvikVal::Int(0)
                    } else {
                        let ui = i as usize;
                        match arr {
                            DalvikVal::ByteArray(b) => {
                                let byte = b.get(ui).copied().unwrap_or(0);
                                let v = if ins.opcode == 0x48 {
                                    (byte as i8) as i32
                                } else {
                                    byte as i32
                                };
                                DalvikVal::Int(v)
                            }
                            DalvikVal::CharArray(c) => {
                                DalvikVal::Int(c.get(ui).copied().unwrap_or(0) as i32)
                            }
                            DalvikVal::IntArray(a) => {
                                DalvikVal::Int(a.get(ui).copied().unwrap_or(0))
                            }
                            _ => DalvikVal::Int(0),
                        }
                    };
                    r_set(&mut regs, 0, elem);
                }
                // aput*
                0x4b..=0x51 => {
                    let val = r_get(&regs, 0);
                    let i = r_get(&regs, 2).as_i32();
                    if i >= 0
                        && let Some(&arr_reg) = ins.regs.get(1)
                        && let Some(slot) = regs.get_mut(arr_reg as usize)
                    {
                        let ui = i as usize;
                        match slot {
                            DalvikVal::ByteArray(b) => {
                                if let Some(el) = b.get_mut(ui) {
                                    *el = val.as_i32() as u8;
                                }
                            }
                            DalvikVal::CharArray(c) => {
                                if let Some(el) = c.get_mut(ui) {
                                    *el = val.as_i32() as u16;
                                }
                            }
                            DalvikVal::IntArray(a) => {
                                if let Some(el) = a.get_mut(ui) {
                                    *el = val.as_i32();
                                }
                            }
                            _ => {}
                        }
                    }
                }
                // sget*
                0x60..=0x66 => {
                    if let Operand::Field(fidx) = ins.operand
                        && let Some(fid) = self.dex.fields.get(fidx as usize)
                    {
                        self.ensure_clinit(&fid.class_desc, budget, depth);
                        let val = self
                            .static_fields
                            .get(&(fid.class_desc.clone(), fid.name.clone()))
                            .cloned()
                            .unwrap_or(DalvikVal::Int(0));
                        r_set(&mut regs, 0, val);
                    }
                }
                // sput*
                0x67..=0x6d => {
                    if let Operand::Field(fidx) = ins.operand
                        && let Some(fid) = self.dex.fields.get(fidx as usize)
                    {
                        let val = r_get(&regs, 0);
                        self.static_fields
                            .insert((fid.class_desc.clone(), fid.name.clone()), val);
                    }
                }
                // invoke-* & invoke-*/range
                0x6e..=0x72 | 0x74..=0x78 => {
                    last_result = self.exec_invoke(ins, &mut regs, budget, depth)?;
                }
                // Unary ops (0x7b..=0x8f)
                0x7b..=0x8f => {
                    let s = r_get(&regs, 1);
                    let out = match ins.opcode {
                        0x7b => DalvikVal::Int(s.as_i32().wrapping_neg()),
                        0x7c => DalvikVal::Int(!s.as_i32()),
                        0x7d => DalvikVal::Long(s.as_i64().wrapping_neg()),
                        0x7e => DalvikVal::Long(!s.as_i64()),
                        0x7f => DalvikVal::Float(-s.as_f32()),
                        0x80 => DalvikVal::Double(-s.as_f64()),
                        0x81 => DalvikVal::Long(s.as_i32() as i64),
                        0x82 => DalvikVal::Float(s.as_i32() as f32),
                        0x83 => DalvikVal::Double(s.as_i32() as f64),
                        0x84 => DalvikVal::Int(s.as_i64() as i32),
                        0x85 => DalvikVal::Float(s.as_i64() as f32),
                        0x86 => DalvikVal::Double(s.as_i64() as f64),
                        0x87 => DalvikVal::Int(s.as_f32() as i32),
                        0x88 => DalvikVal::Long(s.as_f32() as i64),
                        0x89 => DalvikVal::Double(s.as_f32() as f64),
                        0x8a => DalvikVal::Int(s.as_f64() as i32),
                        0x8b => DalvikVal::Long(s.as_f64() as i64),
                        0x8c => DalvikVal::Float(s.as_f64() as f32),
                        0x8d => DalvikVal::Int((s.as_i32() as i8) as i32),
                        0x8e => DalvikVal::Int((s.as_i32() as u16) as i32),
                        _ => DalvikVal::Int((s.as_i32() as i16) as i32),
                    };
                    r_set(&mut regs, 0, out);
                }
                // Binary 3-reg (0x90..=0xaf) & /2addr (0xb0..=0xcf)
                0x90..=0xcf => {
                    let is_2addr = ins.opcode >= 0xb0;
                    let base_op = if is_2addr {
                        ins.opcode - 0x20
                    } else {
                        ins.opcode
                    };
                    let (v1, v2) = if is_2addr {
                        (r_get(&regs, 0), r_get(&regs, 1))
                    } else {
                        (r_get(&regs, 1), r_get(&regs, 2))
                    };
                    let res = eval_binop(base_op, &v1, &v2)?;
                    r_set(&mut regs, 0, res);
                }
                // Binary /lit16 (0xd0..=0xd7) & /lit8 (0xd8..=0xe2)
                0xd0..=0xe2 => {
                    let a = r_get(&regs, 1).as_i32();
                    let k = match ins.operand {
                        Operand::Lit(v) => v as i32,
                        _ => 0,
                    };
                    let res = match ins.opcode {
                        0xd0 | 0xd8 => a.wrapping_add(k),
                        0xd1 | 0xd9 => k.wrapping_sub(a),
                        0xd2 | 0xda => a.wrapping_mul(k),
                        0xd3 | 0xdb => {
                            if k == 0 {
                                return Err("division by zero".into());
                            }
                            a.wrapping_div(k)
                        }
                        0xd4 | 0xdc => {
                            if k == 0 {
                                return Err("remainder by zero".into());
                            }
                            a.wrapping_rem(k)
                        }
                        0xd5 | 0xdd => a & k,
                        0xd6 | 0xde => a | k,
                        0xd7 | 0xdf => a ^ k,
                        0xe0 => a.wrapping_shl((k & 0x1f) as u32),
                        0xe1 => a.wrapping_shr((k & 0x1f) as u32),
                        _ => ((a as u32).wrapping_shr((k & 0x1f) as u32)) as i32,
                    };
                    r_set(&mut regs, 0, DalvikVal::Int(res));
                }
                _ => {
                    return Err(format!(
                        "unsupported Dalvik opcode 0x{:02x} ({}) at pc 0x{:x}",
                        ins.opcode, ins.mnemonic, ins.pc
                    ));
                }
            }
            idx = next_idx;
        }
        Ok(DalvikVal::Void)
    }

    fn exec_invoke(
        &mut self,
        ins: &Instr,
        regs: &mut [DalvikVal],
        budget: &mut u64,
        depth: usize,
    ) -> Result<DalvikVal, String> {
        let midx = match ins.operand {
            Operand::Method(i) | Operand::MethodProto(i, _) => i as usize,
            _ => return Err("invoke missing method operand".into()),
        };
        let Some(mid) = self.dex.methods.get(midx) else {
            return Err(format!("invalid method index {midx}"));
        };
        let is_static = matches!(ins.opcode, 0x71 | 0x77);
        let proto = self.dex.method_proto(mid);

        // Extract typed arguments (respecting wide register pairs)
        let mut call_args: Vec<DalvikVal> = Vec::new();
        let recv_reg = (!is_static).then(|| ins.regs.first().copied()).flatten();
        let mut pos = usize::from(!is_static);
        if let Some(p) = proto {
            for pdesc in &p.params {
                if let Some(&r) = ins.regs.get(pos) {
                    call_args.push(regs.get(r as usize).cloned().unwrap_or(DalvikVal::Null));
                }
                pos += type_reg_width(pdesc) as usize;
            }
        } else {
            for &r in ins.regs.get(pos..).unwrap_or(&[]) {
                call_args.push(regs.get(r as usize).cloned().unwrap_or(DalvikVal::Null));
            }
        }

        // 1. Built-in JDK / Android stdlib hooks for pure helper & decryptor methods
        let recv_val = recv_reg.and_then(|r| regs.get(r as usize).cloned());
        if let Some((ret, updated_recv)) =
            try_stdlib_call(&mid.class_desc, &mid.name, recv_val.as_ref(), &call_args)
        {
            if let (Some(rr), Some(new_r)) = (recv_reg, updated_recv)
                && let Some(slot) = regs.get_mut(rr as usize)
            {
                *slot = new_r;
            }
            return Ok(ret);
        }

        // 2. Intra-DEX call
        if let Some((tcls, tmethod)) = self.find_method(&mid.class_desc, &mid.name, mid.proto_idx) {
            let mut full_args = Vec::with_capacity(call_args.len() + 1);
            if let Some(rv) = recv_val {
                full_args.push(rv);
            }
            full_args.extend(call_args);
            return self.exec_method(tcls, tmethod, &full_args, budget, depth + 1);
        }

        Err(format!(
            "unimplemented external Java/Android API {}.{}",
            super::short_class_name(&mid.class_desc),
            mid.name
        ))
    }
}

fn encoded_to_val(v: &EncodedValue) -> DalvikVal {
    match v {
        EncodedValue::Byte(x) => DalvikVal::Int(*x as i32),
        EncodedValue::Short(x) => DalvikVal::Int(*x as i32),
        EncodedValue::Char(x) => DalvikVal::Int(*x as i32),
        EncodedValue::Int(x) => DalvikVal::Int(*x),
        EncodedValue::Long(x) => DalvikVal::Long(*x),
        EncodedValue::Float(x) => DalvikVal::Float(*x),
        EncodedValue::Double(x) => DalvikVal::Double(*x),
        EncodedValue::Bool(b) => DalvikVal::Int(i32::from(*b)),
        EncodedValue::String(s) => DalvikVal::String(s.clone()),
        EncodedValue::Null => DalvikVal::Null,
        EncodedValue::Array(items) => {
            if items.iter().all(|e| matches!(e, EncodedValue::Byte(_))) {
                DalvikVal::ByteArray(
                    items
                        .iter()
                        .map(|e| match e {
                            EncodedValue::Byte(b) => *b as u8,
                            _ => 0,
                        })
                        .collect(),
                )
            } else {
                DalvikVal::IntArray(
                    items
                        .iter()
                        .map(|e| encoded_to_val(e).as_i32())
                        .collect(),
                )
            }
        }
        _ => DalvikVal::Null,
    }
}

fn eval_binop(base_op: u8, v1: &DalvikVal, v2: &DalvikVal) -> Result<DalvikVal, String> {
    Ok(match base_op {
        // int ops
        0x90 => DalvikVal::Int(v1.as_i32().wrapping_add(v2.as_i32())),
        0x91 => DalvikVal::Int(v1.as_i32().wrapping_sub(v2.as_i32())),
        0x92 => DalvikVal::Int(v1.as_i32().wrapping_mul(v2.as_i32())),
        0x93 => {
            let b = v2.as_i32();
            if b == 0 {
                return Err("int division by zero".into());
            }
            DalvikVal::Int(v1.as_i32().wrapping_div(b))
        }
        0x94 => {
            let b = v2.as_i32();
            if b == 0 {
                return Err("int remainder by zero".into());
            }
            DalvikVal::Int(v1.as_i32().wrapping_rem(b))
        }
        0x95 => DalvikVal::Int(v1.as_i32() & v2.as_i32()),
        0x96 => DalvikVal::Int(v1.as_i32() | v2.as_i32()),
        0x97 => DalvikVal::Int(v1.as_i32() ^ v2.as_i32()),
        0x98 => DalvikVal::Int(v1.as_i32().wrapping_shl((v2.as_i32() & 0x1f) as u32)),
        0x99 => DalvikVal::Int(v1.as_i32().wrapping_shr((v2.as_i32() & 0x1f) as u32)),
        0x9a => DalvikVal::Int(((v1.as_i32() as u32).wrapping_shr((v2.as_i32() & 0x1f) as u32)) as i32),
        // long ops
        0x9b => DalvikVal::Long(v1.as_i64().wrapping_add(v2.as_i64())),
        0x9c => DalvikVal::Long(v1.as_i64().wrapping_sub(v2.as_i64())),
        0x9d => DalvikVal::Long(v1.as_i64().wrapping_mul(v2.as_i64())),
        0x9e => {
            let b = v2.as_i64();
            if b == 0 {
                return Err("long division by zero".into());
            }
            DalvikVal::Long(v1.as_i64().wrapping_div(b))
        }
        0x9f => {
            let b = v2.as_i64();
            if b == 0 {
                return Err("long remainder by zero".into());
            }
            DalvikVal::Long(v1.as_i64().wrapping_rem(b))
        }
        0xa0 => DalvikVal::Long(v1.as_i64() & v2.as_i64()),
        0xa1 => DalvikVal::Long(v1.as_i64() | v2.as_i64()),
        0xa2 => DalvikVal::Long(v1.as_i64() ^ v2.as_i64()),
        0xa3 => DalvikVal::Long(v1.as_i64().wrapping_shl((v2.as_i32() & 0x3f) as u32)),
        0xa4 => DalvikVal::Long(v1.as_i64().wrapping_shr((v2.as_i32() & 0x3f) as u32)),
        0xa5 => DalvikVal::Long(((v1.as_i64() as u64).wrapping_shr((v2.as_i32() & 0x3f) as u32)) as i64),
        // float / double ops
        0xa6 => DalvikVal::Float(v1.as_f32() + v2.as_f32()),
        0xa7 => DalvikVal::Float(v1.as_f32() - v2.as_f32()),
        0xa8 => DalvikVal::Float(v1.as_f32() * v2.as_f32()),
        0xa9 => DalvikVal::Float(v1.as_f32() / v2.as_f32()),
        0xaa => DalvikVal::Float(v1.as_f32() % v2.as_f32()),
        0xab => DalvikVal::Double(v1.as_f64() + v2.as_f64()),
        0xac => DalvikVal::Double(v1.as_f64() - v2.as_f64()),
        0xad => DalvikVal::Double(v1.as_f64() * v2.as_f64()),
        0xae => DalvikVal::Double(v1.as_f64() / v2.as_f64()),
        _ => DalvikVal::Double(v1.as_f64() % v2.as_f64()),
    })
}

/// Built-in Java / Android stdlib method hooks (`(return_val, optional_updated_receiver)`).
fn try_stdlib_call(
    class_desc: &str,
    name: &str,
    recv: Option<&DalvikVal>,
    args: &[DalvikVal],
) -> Option<(DalvikVal, Option<DalvikVal>)> {
    match (class_desc, name) {
        ("Ljava/lang/Object;", "<init>") => Some((DalvikVal::Void, None)),
        // --- String ---
        ("Ljava/lang/String;", "<init>") => {
            let s = match args.first() {
                Some(DalvikVal::ByteArray(b)) => {
                    if args.len() >= 3 && matches!(args.get(1), Some(DalvikVal::Int(_))) {
                        let off = args[1].as_i32().max(0) as usize;
                        let len = args[2].as_i32().max(0) as usize;
                        let end = off.saturating_add(len).min(b.len());
                        String::from_utf8_lossy(b.get(off..end).unwrap_or(&[])).into_owned()
                    } else {
                        String::from_utf8_lossy(b).into_owned()
                    }
                }
                Some(DalvikVal::CharArray(c)) => {
                    if args.len() >= 3 {
                        let off = args[1].as_i32().max(0) as usize;
                        let len = args[2].as_i32().max(0) as usize;
                        let end = off.saturating_add(len).min(c.len());
                        String::from_utf16_lossy(c.get(off..end).unwrap_or(&[]))
                    } else {
                        String::from_utf16_lossy(c)
                    }
                }
                Some(DalvikVal::String(s)) => s.clone(),
                _ => String::new(),
            };
            Some((DalvikVal::Void, Some(DalvikVal::String(s))))
        }
        ("Ljava/lang/String;", "length") => {
            let n = match recv {
                Some(DalvikVal::String(s)) => s.encode_utf16().count() as i32,
                _ => 0,
            };
            Some((DalvikVal::Int(n), None))
        }
        ("Ljava/lang/String;", "isEmpty") => {
            let empty = match recv {
                Some(DalvikVal::String(s)) => s.is_empty(),
                _ => true,
            };
            Some((DalvikVal::Int(i32::from(empty)), None))
        }
        ("Ljava/lang/String;", "charAt") => {
            let i = args.first().map(DalvikVal::as_i32).unwrap_or(0).max(0) as usize;
            let ch = match recv {
                Some(DalvikVal::String(s)) => s.encode_utf16().nth(i).unwrap_or(0) as i32,
                _ => 0,
            };
            Some((DalvikVal::Int(ch), None))
        }
        ("Ljava/lang/String;", "getBytes") => {
            let b = match recv {
                Some(DalvikVal::String(s)) => s.as_bytes().to_vec(),
                _ => Vec::new(),
            };
            Some((DalvikVal::ByteArray(b), None))
        }
        ("Ljava/lang/String;", "toCharArray") => {
            let c: Vec<u16> = match recv {
                Some(DalvikVal::String(s)) => s.encode_utf16().collect(),
                _ => Vec::new(),
            };
            Some((DalvikVal::CharArray(c), None))
        }
        ("Ljava/lang/String;", "substring") => {
            let units: Vec<u16> = match recv {
                Some(DalvikVal::String(s)) => s.encode_utf16().collect(),
                _ => Vec::new(),
            };
            let start = args.first().map(DalvikVal::as_i32).unwrap_or(0).max(0) as usize;
            let end = args
                .get(1)
                .map(|v| v.as_i32().max(0) as usize)
                .unwrap_or(units.len())
                .min(units.len());
            let sub = String::from_utf16_lossy(units.get(start.min(end)..end).unwrap_or(&[]));
            Some((DalvikVal::String(sub), None))
        }
        ("Ljava/lang/String;", "equals") => {
            let eq = match (recv, args.first()) {
                (Some(DalvikVal::String(a)), Some(DalvikVal::String(b))) => a == b,
                _ => false,
            };
            Some((DalvikVal::Int(i32::from(eq)), None))
        }
        ("Ljava/lang/String;", "concat") => {
            let mut s = recv.map(DalvikVal::to_display_string).unwrap_or_default();
            if let Some(a) = args.first() {
                s.push_str(&a.to_display_string());
            }
            Some((DalvikVal::String(s), None))
        }
        ("Ljava/lang/String;", "toLowerCase") => {
            let s = recv
                .map(DalvikVal::to_display_string)
                .unwrap_or_default()
                .to_lowercase();
            Some((DalvikVal::String(s), None))
        }
        ("Ljava/lang/String;", "toUpperCase") => {
            let s = recv
                .map(DalvikVal::to_display_string)
                .unwrap_or_default()
                .to_uppercase();
            Some((DalvikVal::String(s), None))
        }
        ("Ljava/lang/String;", "trim") => {
            let s = recv
                .map(DalvikVal::to_display_string)
                .unwrap_or_default()
                .trim()
                .to_string();
            Some((DalvikVal::String(s), None))
        }
        ("Ljava/lang/String;", "valueOf") => {
            let s = args.first().map(DalvikVal::to_display_string).unwrap_or_default();
            Some((DalvikVal::String(s), None))
        }
        // --- StringBuilder / StringBuffer ---
        ("Ljava/lang/StringBuilder;" | "Ljava/lang/StringBuffer;", "<init>") => {
            let init = match args.first() {
                Some(DalvikVal::String(s)) => s.clone(),
                _ => String::new(),
            };
            Some((DalvikVal::Void, Some(DalvikVal::StringBuilder(init))))
        }
        ("Ljava/lang/StringBuilder;" | "Ljava/lang/StringBuffer;", "append") => {
            let mut cur = match recv {
                Some(DalvikVal::StringBuilder(s)) => s.clone(),
                _ => String::new(),
            };
            if let Some(a) = args.first() {
                cur.push_str(&a.to_display_string());
            }
            let updated = DalvikVal::StringBuilder(cur);
            Some((updated.clone(), Some(updated)))
        }
        ("Ljava/lang/StringBuilder;" | "Ljava/lang/StringBuffer;", "reverse") => {
            let cur: String = match recv {
                Some(DalvikVal::StringBuilder(s)) => s.chars().rev().collect(),
                _ => String::new(),
            };
            let updated = DalvikVal::StringBuilder(cur);
            Some((updated.clone(), Some(updated)))
        }
        ("Ljava/lang/StringBuilder;" | "Ljava/lang/StringBuffer;", "length") => {
            let n = match recv {
                Some(DalvikVal::StringBuilder(s)) => s.encode_utf16().count() as i32,
                _ => 0,
            };
            Some((DalvikVal::Int(n), None))
        }
        ("Ljava/lang/StringBuilder;" | "Ljava/lang/StringBuffer;", "toString") => {
            let s = match recv {
                Some(DalvikVal::StringBuilder(s)) => s.clone(),
                _ => String::new(),
            };
            Some((DalvikVal::String(s), None))
        }
        // --- Base64 (android.util.Base64 & java.util.Base64) ---
        ("Landroid/util/Base64;", "decode")
        | ("Ljava/util/Base64$Decoder;", "decode") => {
            let input: Vec<u8> = match args.first() {
                Some(DalvikVal::String(s)) => s.as_bytes().to_vec(),
                Some(DalvikVal::ByteArray(b)) => b.clone(),
                _ => Vec::new(),
            };
            Some((DalvikVal::ByteArray(decode_base64(&input)), None))
        }
        ("Ljava/util/Base64;", "getDecoder") | ("Ljava/util/Base64;", "getUrlDecoder") => {
            Some((DalvikVal::Object("Ljava/util/Base64$Decoder;".into()), None))
        }
        // --- Integer / Math / Character ---
        ("Ljava/lang/Integer;", "parseInt") => {
            let s = args.first().map(DalvikVal::to_display_string).unwrap_or_default();
            let radix = args.get(1).map(DalvikVal::as_i32).unwrap_or(10).clamp(2, 36) as u32;
            let v = i32::from_str_radix(s.trim(), radix).unwrap_or(0);
            Some((DalvikVal::Int(v), None))
        }
        ("Ljava/lang/Math;", "abs") => {
            let v = args.first().map(DalvikVal::as_i32).unwrap_or(0).wrapping_abs();
            Some((DalvikVal::Int(v), None))
        }
        ("Ljava/lang/Math;", "min") => {
            let a = args.first().map(DalvikVal::as_i32).unwrap_or(0);
            let b = args.get(1).map(DalvikVal::as_i32).unwrap_or(0);
            Some((DalvikVal::Int(a.min(b)), None))
        }
        ("Ljava/lang/Math;", "max") => {
            let a = args.first().map(DalvikVal::as_i32).unwrap_or(0);
            let b = args.get(1).map(DalvikVal::as_i32).unwrap_or(0);
            Some((DalvikVal::Int(a.max(b)), None))
        }
        _ => None,
    }
}

fn decode_base64(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u32;
    for &b in input {
        let val = match b {
            b'A'..=b'Z' => (b - b'A') as u32,
            b'a'..=b'z' => (b - b'a' + 26) as u32,
            b'0'..=b'9' => (b - b'0' + 52) as u32,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => break,
            _ => continue,
        };
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dex::test_builder::{SynthDex, SynthMethod};
    use crate::dex::{ACC_PUBLIC, ACC_STATIC};

    #[test]
    fn executes_dalvik_xor_string_decryptor_and_base64() {
        // Build a synthetic DEX class `Decryptor` with:
        //   static String xorDecode(byte[] data, int key) {
        //       int n = data.length;
        //       byte[] out = new byte[n];
        //       int i = 0;
        //       while (i < n) { out[i] = (byte)(data[i] ^ key); i++; }
        //       return new String(out);
        //   }
        //   static String b64Decode(String s) {
        //       return new String(android.util.Base64.decode(s, 0));
        //   }
        let strings: Vec<String> = [
            "Lcom/example/Decryptor;", // 0
            "Ljava/lang/Object;",      // 1
            "Ljava/lang/String;",      // 2
            "Landroid/util/Base64;",   // 3
            "[B",                      // 4
            "I",                       // 5
            "V",                       // 6
            "VL",                      // 7
            "LLI",                     // 8
            "LL",                      // 9
            "<init>",                  // 10
            "decode",                  // 11
            "xorDecode",               // 12
            "b64Decode",               // 13
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        // Types: 0=Decryptor, 1=Object, 2=String, 3=Base64, 4=[B, 5=I, 6=V
        let types = vec![0, 1, 2, 3, 4, 5, 6];
        // Protos:
        // 0: ([B)V        (String.<init>)
        // 1: (String,I)[B (Base64.decode)
        // 2: ([B,I)String (xorDecode)
        // 3: (String)String (b64Decode)
        let protos = vec![
            (7, 6, vec![4]),
            (8, 4, vec![2, 5]),
            (8, 2, vec![4, 5]),
            (9, 2, vec![2]),
        ];

        let ext_str_init = SynthMethod {
            class_idx: 2, proto_idx: 0, name_idx: 10, access_flags: ACC_PUBLIC,
            is_virtual: false, registers_size: 0, ins_size: 0, outs_size: 0,
            insns: vec![], tries: vec![], param_names: vec![],
        };
        let ext_b64_decode = SynthMethod {
            class_idx: 3, proto_idx: 1, name_idx: 11, access_flags: ACC_PUBLIC | ACC_STATIC,
            is_virtual: false, registers_size: 0, ins_size: 0, outs_size: 0,
            insns: vec![], tries: vec![], param_names: vec![],
        };

        // Method 2: xorDecode(byte[] v4, int v5) -> String
        // registers=6, ins=2 -> v4=data, v5=key
        //  0: array-length v0, v4             [0x4021]
        //  1: new-array v1, v0, [B (4)        [0x0123, 4]
        //  3: const/4 v2, 0                   [0x0212]
        //  4: if-ge v2, v0, +9 (pc 13)        [0x0235, 9]
        //  6: aget-byte v3, v4, v2            [0x0348, 0x0204]
        //  8: xor-int/2addr v3, v5            [0x53b7]
        //  9: aput-byte v3, v1, v2            [0x034f, 0x0201]
        // 11: add-int/lit8 v2, v2, 1          [0x02d8, 0x0102]
        // 13: goto -9 (pc 4)                  [0xf728]  -- wait pc12+1=13! Let's check pcs:
        // Recalc exact PCs:
        //  0 (1u): array-length v0, v4        [0x4021]
        //  1 (2u): new-array v1, v0, [B (4)   [0x0123, 4]
        //  3 (1u): const/4 v2, 0              [0x0212]
        //  4 (2u): if-ge v2, v0, +10 (pc 14)  [0x0235, 10]
        //  6 (2u): aget-byte v3, v4, v2       [0x0348, 0x0204]
        //  8 (1u): xor-int/2addr v3, v5       [0x53b7]
        //  9 (2u): aput-byte v3, v1, v2       [0x034f, 0x0201]
        // 11 (2u): add-int/lit8 v2, v2, 1     [0x02d8, 0x0102]
        // 13 (1u): goto -9 (pc 4)             [0xf728]
        // 14 (2u): new-instance v0, String(2) [0x0022, 2]
        // 16 (3u): invoke-direct {v0,v1}, 0   [0x2070, 0, 0x0010]
        // 19 (1u): return-object v0           [0x0011]
        let xor_decode = SynthMethod {
            class_idx: 0, proto_idx: 2, name_idx: 12, access_flags: ACC_PUBLIC | ACC_STATIC,
            is_virtual: false, registers_size: 6, ins_size: 2, outs_size: 2,
            insns: vec![
                0x4021,
                0x0123, 4,
                0x0212,
                0x0235, 10,
                0x0348, 0x0204,
                0x53b7,
                0x034f, 0x0201,
                0x02d8, 0x0102,
                0xf728,
                0x0022, 2,
                0x2070, 0, 0x0010,
                0x0011,
            ],
            tries: vec![], param_names: vec![],
        };

        // Method 3: b64Decode(String v2) -> String
        // registers=3, ins=1 -> v2=s
        //  0: const/4 v0, 0                    [0x0012]
        //  1: invoke-static {v2, v0}, Base64.decode(1) [0x2071, 1, 0x0002]
        //  4: move-result-object v1            [0x010c]
        //  5: new-instance v0, String(2)       [0x0022, 2]
        //  7: invoke-direct {v0, v1}, String.<init>(0) [0x2070, 0, 0x0010]
        // 10: return-object v0                 [0x0011]
        let b64_decode = SynthMethod {
            class_idx: 0, proto_idx: 3, name_idx: 13, access_flags: ACC_PUBLIC | ACC_STATIC,
            is_virtual: false, registers_size: 3, ins_size: 1, outs_size: 2,
            insns: vec![
                0x0012,
                0x2071, 1, 0x0002,
                0x010c,
                0x0022, 2,
                0x2070, 0, 0x0010,
                0x0011,
            ],
            tries: vec![], param_names: vec![],
        };

        let dex_bytes = SynthDex {
            strings,
            types,
            protos,
            fields: vec![],
            methods: vec![ext_str_init, ext_b64_decode, xor_decode, b64_decode],
            class_idx: 0,
            class_access: ACC_PUBLIC,
            super_idx: 1,
            source_file_idx: None,
        }
        .build();

        let dex = crate::dex::parse(&dex_bytes).expect("parse decryptor dex");
        let mut vm = DalvikVm::new(&dex);

        let xor_va = dex.classes[0]
            .all_methods()
            .find(|m| dex.method_id(m).is_some_and(|id| id.name == "xorDecode"))
            .and_then(|m| m.code.as_ref().map(|c| c.code_offset))
            .expect("xorDecode va");
        let enc: Vec<u8> = b"KireSecret!".iter().map(|&b| b ^ 0x5a).collect();
        let res = vm.call_va(xor_va, &[DalvikVal::ByteArray(enc), DalvikVal::Int(0x5a)]);
        assert_eq!(res.stopped, None);
        assert_eq!(res.returned, DalvikVal::String("KireSecret!".into()));

        let b64_va = dex.classes[0]
            .all_methods()
            .find(|m| dex.method_id(m).is_some_and(|id| id.name == "b64Decode"))
            .and_then(|m| m.code.as_ref().map(|c| c.code_offset))
            .expect("b64Decode va");
        let res2 = vm.call_va(b64_va, &[DalvikVal::String("SGVsbG8gS2lyZSE=".into())]);
        assert_eq!(res2.stopped, None);
        assert_eq!(res2.returned, DalvikVal::String("Hello Kire!".into()));
    }
}
