//! ECMA-335 `#Blob` signature decoder (II.23.2): types, methods, fields,
//! local variables, properties, and generic instantiations.

use super::{Assembly, Token};

/// Compressed unsigned integer (ECMA-335 II.23.2).
pub fn read_compressed_u32(data: &[u8], pos: &mut usize) -> Option<u32> {
    let b0 = *data.get(*pos)?;
    if (b0 & 0x80) == 0 {
        *pos += 1;
        Some(b0 as u32)
    } else if (b0 & 0xC0) == 0x80 {
        let b1 = *data.get(*pos + 1)?;
        *pos += 2;
        Some((((b0 & 0x3F) as u32) << 8) | (b1 as u32))
    } else if (b0 & 0xE0) == 0xC0 {
        let b1 = *data.get(*pos + 1)?;
        let b2 = *data.get(*pos + 2)?;
        let b3 = *data.get(*pos + 3)?;
        *pos += 4;
        Some(
            (((b0 & 0x1F) as u32) << 24)
                | ((b1 as u32) << 16)
                | ((b2 as u32) << 8)
                | (b3 as u32),
        )
    } else {
        None
    }
}

/// Compressed signed integer (ECMA-335 II.23.2).
pub fn read_compressed_i32(data: &[u8], pos: &mut usize) -> Option<i32> {
    let b0 = *data.get(*pos)?;
    let (raw, bits) = if (b0 & 0x80) == 0 {
        *pos += 1;
        (b0 as u32, 7u32)
    } else if (b0 & 0xC0) == 0x80 {
        let b1 = *data.get(*pos + 1)?;
        *pos += 2;
        (((((b0 & 0x3F) as u32) << 8) | (b1 as u32)), 14u32)
    } else if (b0 & 0xE0) == 0xC0 {
        let b1 = *data.get(*pos + 1)?;
        let b2 = *data.get(*pos + 2)?;
        let b3 = *data.get(*pos + 3)?;
        *pos += 4;
        (
            ((((b0 & 0x1F) as u32) << 24)
                | ((b1 as u32) << 16)
                | ((b2 as u32) << 8)
                | (b3 as u32)),
            29u32,
        )
    } else {
        return None;
    };
    let sign = raw & 1;
    let mag = raw >> 1;
    if sign != 0 {
        Some((mag | (!0u32 << (bits - 1))) as i32)
    } else {
        Some(mag as i32)
    }
}

/// Decode a `TypeDefOrRefEncoded` compressed token (ECMA-335 II.23.2.8).
fn read_type_def_or_ref(data: &[u8], pos: &mut usize) -> Option<Token> {
    let v = read_compressed_u32(data, pos)?;
    let table = match v & 3 {
        0 => 0x02, // TypeDef
        1 => 0x01, // TypeRef
        2 => 0x1B, // TypeSpec
        _ => return None,
    };
    Some(Token::new(table, v >> 2))
}

/// A decoded ECMA-335 type signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TypeSig {
    Void,
    Boolean,
    Char,
    I1,
    U1,
    I2,
    U2,
    I4,
    U4,
    I8,
    U8,
    R4,
    R8,
    String,
    Object,
    IntPtr,
    UIntPtr,
    TypedByRef,
    Ptr(Box<TypeSig>),
    ByRef(Box<TypeSig>),
    SzArray(Box<TypeSig>),
    Array(Box<TypeSig>, u32),
    ValueType(Token),
    Class(Token),
    GenericInst {
        is_value_type: bool,
        def: Token,
        args: Vec<TypeSig>,
    },
    /// Generic type parameter (`!0`, `!1`, ...).
    Var(u32),
    /// Generic method parameter (`!!0`, `!!1`, ...).
    MVar(u32),
    FnPtr(Box<MethodSig>),
    Pinned(Box<TypeSig>),
    Sentinel,
    Unknown(u8),
}

impl TypeSig {
    pub fn is_void(&self) -> bool {
        matches!(self, TypeSig::Void)
    }

    pub fn is_bool(&self) -> bool {
        matches!(self, TypeSig::Boolean)
    }

    pub fn is_byref(&self) -> bool {
        matches!(self, TypeSig::ByRef(_))
    }

    /// Format as idiomatic C# type name.
    pub fn format_cs(
        &self,
        asm: &Assembly,
        type_gen_params: &[String],
        method_gen_params: &[String],
    ) -> String {
        match self {
            TypeSig::Void => "void".into(),
            TypeSig::Boolean => "bool".into(),
            TypeSig::Char => "char".into(),
            TypeSig::I1 => "sbyte".into(),
            TypeSig::U1 => "byte".into(),
            TypeSig::I2 => "short".into(),
            TypeSig::U2 => "ushort".into(),
            TypeSig::I4 => "int".into(),
            TypeSig::U4 => "uint".into(),
            TypeSig::I8 => "long".into(),
            TypeSig::U8 => "ulong".into(),
            TypeSig::R4 => "float".into(),
            TypeSig::R8 => "double".into(),
            TypeSig::String => "string".into(),
            TypeSig::Object => "object".into(),
            TypeSig::IntPtr => "nint".into(),
            TypeSig::UIntPtr => "nuint".into(),
            TypeSig::TypedByRef => "TypedReference".into(),
            TypeSig::Ptr(inner) => {
                format!("{}*", inner.format_cs(asm, type_gen_params, method_gen_params))
            }
            TypeSig::ByRef(inner) => {
                format!(
                    "ref {}",
                    inner.format_cs(asm, type_gen_params, method_gen_params)
                )
            }
            TypeSig::SzArray(inner) => {
                format!(
                    "{}[]",
                    inner.format_cs(asm, type_gen_params, method_gen_params)
                )
            }
            TypeSig::Array(inner, rank) => {
                let commas = ",".repeat(rank.saturating_sub(1) as usize);
                format!(
                    "{}[{commas}]",
                    inner.format_cs(asm, type_gen_params, method_gen_params)
                )
            }
            TypeSig::ValueType(tok) | TypeSig::Class(tok) => {
                let name = asm.short_type_name(*tok);
                strip_generic_arity(&name).to_string()
            }
            TypeSig::GenericInst { def, args, .. } => {
                let raw = asm.short_type_name(*def);
                // System.Nullable<T> -> T?
                let base = strip_generic_arity(&raw);
                if (base == "Nullable" || base == "System.Nullable") && args.len() == 1 {
                    return format!(
                        "{}?",
                        args[0].format_cs(asm, type_gen_params, method_gen_params)
                    );
                }
                let formatted_args: Vec<String> = args
                    .iter()
                    .map(|a| a.format_cs(asm, type_gen_params, method_gen_params))
                    .collect();
                format_generic_type_name(&raw, &formatted_args)
            }
            TypeSig::Var(idx) => type_gen_params
                .get(*idx as usize)
                .cloned()
                .unwrap_or_else(|| format!("T{idx}")),
            TypeSig::MVar(idx) => method_gen_params
                .get(*idx as usize)
                .cloned()
                .unwrap_or_else(|| format!("M{idx}")),
            TypeSig::FnPtr(msig) => {
                let mut parts: Vec<String> = msig
                    .params
                    .iter()
                    .map(|p| p.format_cs(asm, type_gen_params, method_gen_params))
                    .collect();
                parts.push(msig.ret.format_cs(asm, type_gen_params, method_gen_params));
                format!("delegate*<{}>", parts.join(", "))
            }
            TypeSig::Pinned(inner) => inner.format_cs(asm, type_gen_params, method_gen_params),
            TypeSig::Sentinel => "...".into(),
            TypeSig::Unknown(b) => format!("/*sig 0x{b:02x}*/ object"),
        }
    }

    /// Format as `ildasm`-style IL type name.
    pub fn format_il(
        &self,
        asm: &Assembly,
        type_gen_params: &[String],
        method_gen_params: &[String],
    ) -> String {
        match self {
            TypeSig::Void => "void".into(),
            TypeSig::Boolean => "bool".into(),
            TypeSig::Char => "char".into(),
            TypeSig::I1 => "int8".into(),
            TypeSig::U1 => "uint8".into(),
            TypeSig::I2 => "int16".into(),
            TypeSig::U2 => "uint16".into(),
            TypeSig::I4 => "int32".into(),
            TypeSig::U4 => "uint32".into(),
            TypeSig::I8 => "int64".into(),
            TypeSig::U8 => "uint64".into(),
            TypeSig::R4 => "float32".into(),
            TypeSig::R8 => "float64".into(),
            TypeSig::String => "string".into(),
            TypeSig::Object => "object".into(),
            TypeSig::IntPtr => "native int".into(),
            TypeSig::UIntPtr => "native uint".into(),
            TypeSig::TypedByRef => "typedref".into(),
            TypeSig::Ptr(inner) => {
                format!("{}*", inner.format_il(asm, type_gen_params, method_gen_params))
            }
            TypeSig::ByRef(inner) => {
                format!("{}&", inner.format_il(asm, type_gen_params, method_gen_params))
            }
            TypeSig::SzArray(inner) => {
                format!("{}[]", inner.format_il(asm, type_gen_params, method_gen_params))
            }
            TypeSig::Array(inner, rank) => {
                let dims = vec!["..."; (*rank).max(1) as usize].join(",");
                format!(
                    "{}[{dims}]",
                    inner.format_il(asm, type_gen_params, method_gen_params)
                )
            }
            TypeSig::ValueType(tok) => format!("valuetype {}", asm.il_type_name(*tok)),
            TypeSig::Class(tok) => format!("class {}", asm.il_type_name(*tok)),
            TypeSig::GenericInst {
                is_value_type,
                def,
                args,
            } => {
                let kw = if *is_value_type { "valuetype" } else { "class" };
                let formatted: Vec<String> = args
                    .iter()
                    .map(|a| a.format_il(asm, type_gen_params, method_gen_params))
                    .collect();
                format!("{kw} {}<{}>", asm.il_type_name(*def), formatted.join(", "))
            }
            TypeSig::Var(idx) => type_gen_params
                .get(*idx as usize)
                .map(|n| format!("!{n}"))
                .unwrap_or_else(|| format!("!{idx}")),
            TypeSig::MVar(idx) => method_gen_params
                .get(*idx as usize)
                .map(|n| format!("!!{n}"))
                .unwrap_or_else(|| format!("!!{idx}")),
            TypeSig::FnPtr(_) => "method *".into(),
            TypeSig::Pinned(inner) => {
                format!(
                    "{} pinned",
                    inner.format_il(asm, type_gen_params, method_gen_params)
                )
            }
            TypeSig::Sentinel => "...".into(),
            TypeSig::Unknown(b) => format!("/*0x{b:02x}*/"),
        }
    }
}

/// Strip ECMA-335 generic arity suffix (`List`1` -> `List`).
pub fn strip_generic_arity(name: &str) -> &str {
    match name.rfind('`') {
        Some(idx) if name[idx + 1..].chars().all(|c| c.is_ascii_digit()) => &name[..idx],
        _ => name,
    }
}

/// Format a CLI generic type name (including nested types like ``Outer`1.Inner``)
/// with its formatted type arguments: ``Outer`1.Inner`` + `["T"]` -> `Outer<T>.Inner`.
pub fn format_generic_type_name(raw: &str, formatted_args: &[String]) -> String {
    if formatted_args.is_empty() {
        return raw
            .split('.')
            .map(strip_generic_arity)
            .collect::<Vec<_>>()
            .join(".");
    }
    let mut idx = 0usize;
    let mut segs: Vec<String> = Vec::new();
    for seg in raw.split('.') {
        if let Some((name, arity_str)) = seg.rsplit_once('`')
            && !arity_str.is_empty()
            && arity_str.bytes().all(|b| b.is_ascii_digit())
            && let Ok(arity) = arity_str.parse::<usize>()
        {
            if arity > 0 && idx + arity <= formatted_args.len() {
                segs.push(format!(
                    "{name}<{}>",
                    formatted_args[idx..idx + arity].join(", ")
                ));
                idx += arity;
            } else {
                segs.push(name.to_string());
            }
        } else {
            segs.push(seg.to_string());
        }
    }
    if idx < formatted_args.len() {
        let rest = formatted_args[idx..].join(", ");
        if let Some(last) = segs.last_mut() {
            last.push('<');
            last.push_str(&rest);
            last.push('>');
        } else {
            segs.push(format!("<{rest}>"));
        }
    }
    segs.join(".")
}

/// Decoded method signature (MethodDef, MemberRef, StandAloneSig).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MethodSig {
    pub has_this: bool,
    pub explicit_this: bool,
    pub generic_param_count: u32,
    pub calling_conv: u8,
    pub ret: TypeSig,
    pub params: Vec<TypeSig>,
}

impl Default for MethodSig {
    fn default() -> Self {
        Self {
            has_this: false,
            explicit_this: false,
            generic_param_count: 0,
            calling_conv: 0,
            ret: TypeSig::Void,
            params: Vec::new(),
        }
    }
}

/// Parse a single `TypeSig` from a `#Blob` slice, with recursion limit.
pub fn parse_type_sig(data: &[u8], pos: &mut usize, depth: usize) -> Option<TypeSig> {
    if depth > 32 {
        return Some(TypeSig::Object);
    }
    loop {
        let b = *data.get(*pos)?;
        *pos += 1;
        return Some(match b {
            0x01 => TypeSig::Void,
            0x02 => TypeSig::Boolean,
            0x03 => TypeSig::Char,
            0x04 => TypeSig::I1,
            0x05 => TypeSig::U1,
            0x06 => TypeSig::I2,
            0x07 => TypeSig::U2,
            0x08 => TypeSig::I4,
            0x09 => TypeSig::U4,
            0x0A => TypeSig::I8,
            0x0B => TypeSig::U8,
            0x0C => TypeSig::R4,
            0x0D => TypeSig::R8,
            0x0E => TypeSig::String,
            0x0F => TypeSig::Ptr(Box::new(parse_type_sig(data, pos, depth + 1)?)),
            0x10 => TypeSig::ByRef(Box::new(parse_type_sig(data, pos, depth + 1)?)),
            0x11 => TypeSig::ValueType(read_type_def_or_ref(data, pos)?),
            0x12 => TypeSig::Class(read_type_def_or_ref(data, pos)?),
            0x13 => TypeSig::Var(read_compressed_u32(data, pos)?),
            0x14 => {
                let elem = parse_type_sig(data, pos, depth + 1)?;
                let rank = read_compressed_u32(data, pos)?;
                let num_sizes = read_compressed_u32(data, pos)?;
                for _ in 0..num_sizes.min(64) {
                    let _ = read_compressed_u32(data, pos)?;
                }
                let num_lo = read_compressed_u32(data, pos)?;
                for _ in 0..num_lo.min(64) {
                    let _ = read_compressed_i32(data, pos)?;
                }
                TypeSig::Array(Box::new(elem), rank)
            }
            0x15 => {
                let kind = *data.get(*pos)?;
                *pos += 1;
                let is_value_type = kind == 0x11;
                let def = read_type_def_or_ref(data, pos)?;
                let arg_count = read_compressed_u32(data, pos)?;
                let mut args = Vec::with_capacity((arg_count as usize).min(32));
                for _ in 0..arg_count.min(64) {
                    args.push(parse_type_sig(data, pos, depth + 1)?);
                }
                TypeSig::GenericInst {
                    is_value_type,
                    def,
                    args,
                }
            }
            0x16 => TypeSig::TypedByRef,
            0x18 => TypeSig::IntPtr,
            0x19 => TypeSig::UIntPtr,
            0x1B => TypeSig::FnPtr(Box::new(parse_method_sig_at(data, pos, depth + 1)?)),
            0x1C => TypeSig::Object,
            0x1D => TypeSig::SzArray(Box::new(parse_type_sig(data, pos, depth + 1)?)),
            0x1E => TypeSig::MVar(read_compressed_u32(data, pos)?),
            // CMOD_REQD / CMOD_OPT: skip the modifier token and continue to underlying type.
            0x1F | 0x20 => {
                let _ = read_type_def_or_ref(data, pos)?;
                continue;
            }
            0x41 => TypeSig::Sentinel,
            0x45 => TypeSig::Pinned(Box::new(parse_type_sig(data, pos, depth + 1)?)),
            other => TypeSig::Unknown(other),
        });
    }
}

/// Parse a `MethodDefSig` / `MethodRefSig` / `StandAloneMethodSig`.
pub fn parse_method_sig(blob: &[u8]) -> Option<MethodSig> {
    let mut pos = 0;
    parse_method_sig_at(blob, &mut pos, 0)
}

fn parse_method_sig_at(blob: &[u8], pos: &mut usize, depth: usize) -> Option<MethodSig> {
    let flags = *blob.get(*pos)?;
    *pos += 1;
    let has_this = (flags & 0x20) != 0;
    let explicit_this = (flags & 0x40) != 0;
    let is_generic = (flags & 0x10) != 0;
    let calling_conv = flags & 0x0F;
    let generic_param_count = if is_generic {
        read_compressed_u32(blob, pos)?
    } else {
        0
    };
    let param_count = read_compressed_u32(blob, pos)?;
    let ret = parse_type_sig(blob, pos, depth + 1)?;
    let mut params = Vec::with_capacity((param_count as usize).min(64));
    for _ in 0..param_count.min(256) {
        // Handle VARARG sentinel (0x41)
        if blob.get(*pos) == Some(&0x41) {
            *pos += 1;
        }
        if let Some(t) = parse_type_sig(blob, pos, depth + 1) {
            params.push(t);
        } else {
            break;
        }
    }
    Some(MethodSig {
        has_this,
        explicit_this,
        generic_param_count,
        calling_conv,
        ret,
        params,
    })
}

/// Parse a `FieldSig` (starts with `0x06`).
pub fn parse_field_sig(blob: &[u8]) -> Option<TypeSig> {
    if *blob.first()? != 0x06 {
        return None;
    }
    let mut pos = 1;
    parse_type_sig(blob, &mut pos, 0)
}

/// Parse a `PropertySig` (starts with `0x08` or `0x28`).
pub fn parse_property_sig(blob: &[u8]) -> Option<(bool, TypeSig, Vec<TypeSig>)> {
    let flags = *blob.first()?;
    if (flags & 0x0F) != 0x08 {
        return None;
    }
    let has_this = (flags & 0x20) != 0;
    let mut pos = 1;
    let param_count = read_compressed_u32(blob, &mut pos)?;
    let prop_type = parse_type_sig(blob, &mut pos, 0)?;
    let mut params = Vec::new();
    for _ in 0..param_count.min(32) {
        params.push(parse_type_sig(blob, &mut pos, 0)?);
    }
    Some((has_this, prop_type, params))
}

/// Parse a `LocalVarSig` (starts with `0x07`).
pub fn parse_local_var_sig(blob: &[u8]) -> Option<Vec<TypeSig>> {
    if *blob.first()? != 0x07 {
        return None;
    }
    let mut pos = 1;
    let count = read_compressed_u32(blob, &mut pos)?;
    let mut locals = Vec::with_capacity((count as usize).min(256));
    for _ in 0..count.min(1024) {
        locals.push(parse_type_sig(blob, &mut pos, 0)?);
    }
    Some(locals)
}

/// Parse a `MethodSpec` instantiation blob (starts with `0x0A`).
pub fn parse_method_spec_sig(blob: &[u8]) -> Option<Vec<TypeSig>> {
    if *blob.first()? != 0x0A {
        return None;
    }
    let mut pos = 1;
    let count = read_compressed_u32(blob, &mut pos)?;
    let mut args = Vec::with_capacity((count as usize).min(32));
    for _ in 0..count.min(64) {
        args.push(parse_type_sig(blob, &mut pos, 0)?);
    }
    Some(args)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_generic_type_formatting() {
        assert_eq!(strip_generic_arity("List`1"), "List");
        assert_eq!(
            format_generic_type_name("List`1", &["string".into()]),
            "List<string>"
        );
        assert_eq!(
            format_generic_type_name(
                "System.Collections.Concurrent.ConcurrentStack`1.Node",
                &["T".into()]
            ),
            "System.Collections.Concurrent.ConcurrentStack<T>.Node"
        );
        assert_eq!(
            format_generic_type_name("Outer`1.Inner`2", &["K".into(), "V".into(), "W".into()]),
            "Outer<K>.Inner<V, W>"
        );
    }
}
