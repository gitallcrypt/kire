//! Android Dalvik Executable (`.dex`, versions 035–041) & `.apk` parser,
//! bytecode disassembler, and Dalvik-to-Java decompiler.

pub mod apk;
pub mod arsc;
pub mod bytecode;
pub mod decompile;
pub mod emulate;

use std::collections::HashMap;

use crate::util::bytes;

// ---------------------------------------------------------------------------
// DEX access flags (Android Dalvik Executable Format spec)
// ---------------------------------------------------------------------------

pub const ACC_PUBLIC: u32 = 0x0001;
pub const ACC_PRIVATE: u32 = 0x0002;
pub const ACC_PROTECTED: u32 = 0x0004;
pub const ACC_STATIC: u32 = 0x0008;
pub const ACC_FINAL: u32 = 0x0010;
pub const ACC_SYNCHRONIZED: u32 = 0x0020;
pub const ACC_VOLATILE: u32 = 0x0040;
pub const ACC_BRIDGE: u32 = 0x0040;
pub const ACC_TRANSIENT: u32 = 0x0080;
pub const ACC_VARARGS: u32 = 0x0080;
pub const ACC_NATIVE: u32 = 0x0100;
pub const ACC_INTERFACE: u32 = 0x0200;
pub const ACC_ABSTRACT: u32 = 0x0400;
pub const ACC_STRICT: u32 = 0x0800;
pub const ACC_SYNTHETIC: u32 = 0x1000;
pub const ACC_ANNOTATION: u32 = 0x2000;
pub const ACC_ENUM: u32 = 0x4000;
pub const ACC_CONSTRUCTOR: u32 = 0x1_0000;
pub const ACC_DECLARED_SYNCHRONIZED: u32 = 0x2_0000;

/// Maximum table size accepted from untrusted DEX headers (prevents OOM).
const MAX_TABLE_ITEMS: usize = 2_000_000;
const MAX_CODE_UNITS: usize = 4_000_000;
const MAX_ARRAY_ELEMS: usize = 100_000;
const MAX_VALUE_DEPTH: usize = 32;

const ENDIAN_CONSTANT: u32 = 0x1234_5678;
const REVERSE_ENDIAN_CONSTANT: u32 = 0x7856_3412;

/// Fast check whether `data` starts with a Dalvik `.dex` magic header (`dex\n035\0`–`041\0`).
pub fn is_dex_file(data: &[u8]) -> bool {
    if data.len() < 112 {
        return false;
    }
    if &data[0..4] != b"dex\n" || data[7] != 0 {
        return false;
    }
    let ver = &data[4..7];
    if !ver.iter().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Ok(v) = std::str::from_utf8(ver).unwrap_or("").parse::<u32>() else {
        return false;
    };
    if !(35..=41).contains(&v) {
        return false;
    }
    let endian = bytes::u32_le(data, 40).unwrap_or(0);
    endian == ENDIAN_CONSTANT || endian == REVERSE_ENDIAN_CONSTANT
}

// ---------------------------------------------------------------------------
// Parsed DEX metadata structures
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct DexFile {
    pub version: String,
    pub big_endian: bool,
    pub file_size: u32,
    pub strings: Vec<String>,
    pub types: Vec<String>,
    pub protos: Vec<ProtoId>,
    pub fields: Vec<FieldId>,
    pub methods: Vec<MethodId>,
    pub classes: Vec<ClassDef>,
}

#[derive(Clone, Debug)]
pub struct ProtoId {
    pub shorty: String,
    pub return_type: String,
    pub params: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct FieldId {
    pub class_desc: String,
    pub type_desc: String,
    pub name: String,
}

#[derive(Clone, Debug)]
pub struct MethodId {
    pub class_desc: String,
    pub proto_idx: usize,
    pub name: String,
}

#[derive(Clone, Debug)]
pub struct ClassDef {
    pub class_idx: usize,
    pub class_desc: String,
    pub access_flags: u32,
    pub superclass_desc: Option<String>,
    pub interfaces: Vec<String>,
    pub source_file: Option<String>,
    pub static_fields: Vec<EncodedField>,
    pub instance_fields: Vec<EncodedField>,
    pub direct_methods: Vec<EncodedMethod>,
    pub virtual_methods: Vec<EncodedMethod>,
    pub static_values: Vec<EncodedValue>,
    pub annotations: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct EncodedField {
    pub field_idx: usize,
    pub access_flags: u32,
    pub annotations: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct EncodedMethod {
    pub method_idx: usize,
    pub access_flags: u32,
    pub code: Option<CodeItem>,
    pub annotations: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct CodeItem {
    pub registers_size: u16,
    pub ins_size: u16,
    pub outs_size: u16,
    /// File byte offset of the `insns` array (stable function VMA in Kire).
    pub code_offset: u64,
    pub insns: Vec<u16>,
    pub tries: Vec<TryItem>,
    pub debug_info: Option<DebugInfo>,
}

#[derive(Clone, Debug)]
pub struct TryItem {
    /// Start address in 16-bit code units (inclusive).
    pub start_addr: u32,
    /// Protected length in 16-bit code units.
    pub insn_count: u16,
    pub handlers: Vec<CatchPair>,
    pub catch_all_addr: Option<u32>,
}

#[derive(Clone, Debug)]
pub struct CatchPair {
    pub type_desc: String,
    pub addr: u32,
}

#[derive(Clone, Debug, Default)]
pub struct DebugInfo {
    pub line_start: u32,
    pub param_names: Vec<Option<String>>,
    pub line_numbers: Vec<(u32, u32)>,
    pub local_vars: Vec<LocalVar>,
}

#[derive(Clone, Debug)]
pub struct LocalVar {
    pub reg: u16,
    pub start_pc: u32,
    pub end_pc: u32,
    pub name: String,
    pub type_desc: String,
}

#[derive(Clone, Debug)]
pub enum EncodedValue {
    Byte(i8),
    Short(i16),
    Char(u16),
    Int(i32),
    Long(i64),
    Float(f32),
    Double(f64),
    String(String),
    Type(String),
    Field(String),
    Method(String),
    Enum(String),
    Array(Vec<EncodedValue>),
    Annotation(String),
    Null,
    Bool(bool),
}

impl ClassDef {
    /// Iterate over all fields (static then instance).
    pub fn all_fields(&self) -> impl Iterator<Item = &EncodedField> {
        self.static_fields.iter().chain(self.instance_fields.iter())
    }

    /// Iterate over all methods (direct then virtual).
    pub fn all_methods(&self) -> impl Iterator<Item = &EncodedMethod> {
        self.direct_methods
            .iter()
            .chain(self.virtual_methods.iter())
    }

    /// `(package, simple_name)` split from `Lcom/example/Foo;`.
    pub fn package_and_simple_name(&self) -> (String, String) {
        let internal = desc_to_internal(&self.class_desc);
        match internal.rsplit_once('/') {
            Some((pkg, simple)) => (pkg.replace('/', "."), simple.to_string()),
            None => (String::new(), internal.to_string()),
        }
    }

    /// Dotted Java FQN (`com.example.Foo`).
    pub fn full_java_name(&self) -> String {
        format_class_name(&self.class_desc)
    }
}

impl DexFile {
    /// Find the `(ClassDef, EncodedMethod)` whose `code_offset == va`.
    pub fn method_by_va(&self, va: u64) -> Option<(&ClassDef, &EncodedMethod)> {
        for cls in &self.classes {
            for m in cls.all_methods() {
                if m.code.as_ref().is_some_and(|c| c.code_offset == va) {
                    return Some((cls, m));
                }
            }
        }
        None
    }

    /// Find a class by dotted Java name (`com.example.Foo`) or descriptor (`Lcom/example/Foo;`).
    pub fn class_by_name(&self, name: &str) -> Option<&ClassDef> {
        self.classes
            .iter()
            .find(|c| c.class_desc == name || c.full_java_name() == name)
    }

    /// Return the `MethodId` for an `EncodedMethod`.
    pub fn method_id(&self, m: &EncodedMethod) -> Option<&MethodId> {
        self.methods.get(m.method_idx)
    }

    /// Return the `ProtoId` for a `MethodId`.
    pub fn method_proto(&self, mid: &MethodId) -> Option<&ProtoId> {
        self.protos.get(mid.proto_idx)
    }

    /// Return the `FieldId` for an `EncodedField`.
    pub fn field_id(&self, f: &EncodedField) -> Option<&FieldId> {
        self.fields.get(f.field_idx)
    }

    /// Build a map from `method_idx` -> `code_offset` VMA for internal call resolution.
    pub fn method_va_map(&self) -> HashMap<usize, u64> {
        let mut map = HashMap::new();
        for cls in &self.classes {
            for m in cls.all_methods() {
                if let Some(code) = &m.code {
                    map.insert(m.method_idx, code.code_offset);
                }
            }
        }
        map
    }

    /// Total count of methods with bytecode bodies across all classes.
    pub fn total_code_methods(&self) -> usize {
        self.classes
            .iter()
            .map(|c| c.all_methods().filter(|m| m.code.is_some()).count())
            .sum()
    }
}

// ---------------------------------------------------------------------------
// Descriptor & access flag formatting helpers
// ---------------------------------------------------------------------------

/// Strip leading `L` and trailing `;` from a class descriptor (`Lcom/foo/Bar;` -> `com/foo/Bar`).
pub fn desc_to_internal(desc: &str) -> &str {
    desc.strip_prefix('L')
        .and_then(|s| s.strip_suffix(';'))
        .unwrap_or(desc)
}

/// Convert a class or array descriptor (`Lcom/foo/Bar;`, `[[Landroid/graphics/Rect;`, `[I`)
/// into a dotted Java name (`com.foo.Bar`, `android.graphics.Rect[][]`, `int[]`).
pub fn format_class_name(desc: &str) -> String {
    if desc.starts_with('[') {
        let mut dims = 0usize;
        let mut rest = desc;
        while let Some(r) = rest.strip_prefix('[') {
            dims += 1;
            rest = r;
        }
        let base = match rest {
            "V" => "void".to_string(),
            "Z" => "boolean".to_string(),
            "B" => "byte".to_string(),
            "S" => "short".to_string(),
            "C" => "char".to_string(),
            "I" => "int".to_string(),
            "J" => "long".to_string(),
            "F" => "float".to_string(),
            "D" => "double".to_string(),
            _ => desc_to_internal(rest).replace('/', "."),
        };
        return format!("{base}{}", "[]".repeat(dims));
    }
    desc_to_internal(desc).replace('/', ".")
}

/// Short unqualified class or array name (`Ljava/lang/String;` -> `String`,
/// `[[Landroid/graphics/Rect;` -> `Rect[][]`, `[I` -> `int[]`).
pub fn short_class_name(desc: &str) -> String {
    if desc.starts_with('[') {
        return short_type_name(desc);
    }
    let internal = desc_to_internal(desc);
    internal
        .rsplit('/')
        .next()
        .unwrap_or(internal)
        .to_string()
}

/// Format any Dalvik type descriptor into a Java type name (`[Ljava/lang/String;` -> `String[]`).
pub fn format_type_desc(desc: &str) -> String {
    let mut dims = 0usize;
    let mut rest = desc;
    while let Some(r) = rest.strip_prefix('[') {
        dims += 1;
        rest = r;
    }
    let base = match rest {
        "V" => "void".to_string(),
        "Z" => "boolean".to_string(),
        "B" => "byte".to_string(),
        "S" => "short".to_string(),
        "C" => "char".to_string(),
        "I" => "int".to_string(),
        "J" => "long".to_string(),
        "F" => "float".to_string(),
        "D" => "double".to_string(),
        s if s.starts_with('L') && s.ends_with(';') => {
            let internal = desc_to_internal(s);
            if let Some(simple) = internal.strip_prefix("java/lang/")
                && !simple.contains('/')
            {
                simple.to_string()
            } else {
                internal.replace('/', ".")
            }
        }
        other => other.to_string(),
    };
    if dims == 0 {
        base
    } else {
        format!("{base}{}", "[]".repeat(dims))
    }
}

/// Short Java type name (unqualified class names, e.g., `Landroid/os/Bundle;` -> `Bundle`).
pub fn short_type_name(desc: &str) -> String {
    let mut dims = 0usize;
    let mut rest = desc;
    while let Some(r) = rest.strip_prefix('[') {
        dims += 1;
        rest = r;
    }
    let base = match rest {
        "V" => "void".to_string(),
        "Z" => "boolean".to_string(),
        "B" => "byte".to_string(),
        "S" => "short".to_string(),
        "C" => "char".to_string(),
        "I" => "int".to_string(),
        "J" => "long".to_string(),
        "F" => "float".to_string(),
        "D" => "double".to_string(),
        s if s.starts_with('L') && s.ends_with(';') => short_class_name(s),
        other => other.to_string(),
    };
    if dims == 0 {
        base
    } else {
        format!("{base}{}", "[]".repeat(dims))
    }
}

/// Number of 32-bit Dalvik virtual registers occupied by a type (`J`/`D` = 2, others = 1).
pub fn type_reg_width(desc: &str) -> u16 {
    match desc {
        "J" | "D" => 2,
        _ => 1,
    }
}

/// Format Java class modifiers from DEX access flags.
pub fn format_class_modifiers(flags: u32) -> String {
    let mut parts = Vec::new();
    if (flags & ACC_PUBLIC) != 0 {
        parts.push("public");
    } else if (flags & ACC_PRIVATE) != 0 {
        parts.push("private");
    } else if (flags & ACC_PROTECTED) != 0 {
        parts.push("protected");
    }
    if (flags & ACC_STATIC) != 0 {
        parts.push("static");
    }
    if (flags & ACC_FINAL) != 0 && (flags & (ACC_ENUM | ACC_INTERFACE)) == 0 {
        parts.push("final");
    }
    if (flags & ACC_ANNOTATION) != 0 {
        parts.push("@interface");
    } else if (flags & ACC_INTERFACE) != 0 {
        parts.push("interface");
    } else if (flags & ACC_ENUM) != 0 {
        parts.push("enum");
    } else {
        if (flags & ACC_ABSTRACT) != 0 {
            parts.push("abstract");
        }
        parts.push("class");
    }
    parts.join(" ")
}

/// Format Java field modifiers from DEX access flags.
pub fn format_field_modifiers(flags: u32) -> String {
    let mut parts = Vec::new();
    if (flags & ACC_PUBLIC) != 0 {
        parts.push("public");
    } else if (flags & ACC_PRIVATE) != 0 {
        parts.push("private");
    } else if (flags & ACC_PROTECTED) != 0 {
        parts.push("protected");
    }
    if (flags & ACC_STATIC) != 0 {
        parts.push("static");
    }
    if (flags & ACC_FINAL) != 0 {
        parts.push("final");
    }
    if (flags & ACC_TRANSIENT) != 0 {
        parts.push("transient");
    }
    if (flags & ACC_VOLATILE) != 0 {
        parts.push("volatile");
    }
    parts.join(" ")
}

/// Format Java method modifiers from DEX access flags.
pub fn format_method_modifiers(flags: u32, in_interface: bool) -> String {
    let mut parts = Vec::new();
    if (flags & ACC_PUBLIC) != 0 {
        if !in_interface {
            parts.push("public");
        }
    } else if (flags & ACC_PRIVATE) != 0 {
        parts.push("private");
    } else if (flags & ACC_PROTECTED) != 0 {
        parts.push("protected");
    }
    if (flags & ACC_STATIC) != 0 {
        parts.push("static");
    }
    if (flags & ACC_ABSTRACT) != 0 && !in_interface {
        parts.push("abstract");
    }
    if (flags & ACC_FINAL) != 0 {
        parts.push("final");
    }
    if (flags & (ACC_SYNCHRONIZED | ACC_DECLARED_SYNCHRONIZED)) != 0 {
        parts.push("synchronized");
    }
    if (flags & ACC_NATIVE) != 0 {
        parts.push("native");
    }
    parts.join(" ")
}

impl EncodedValue {
    /// Format an `EncodedValue` as a Java literal.
    pub fn format_java(&self) -> String {
        match self {
            EncodedValue::Byte(v) => format!("{v}"),
            EncodedValue::Short(v) => format!("{v}"),
            EncodedValue::Char(c) => format_java_char(*c),
            EncodedValue::Int(v) => format!("{v}"),
            EncodedValue::Long(v) => format!("{v}L"),
            EncodedValue::Float(v) => format_java_float(*v),
            EncodedValue::Double(v) => format_java_double(*v),
            EncodedValue::String(s) => format_java_string(s),
            EncodedValue::Type(t) => format!("{}.class", short_type_name(t)),
            EncodedValue::Field(f) | EncodedValue::Enum(f) | EncodedValue::Method(f) => f.clone(),
            EncodedValue::Array(elems) => {
                let items: Vec<String> = elems.iter().map(EncodedValue::format_java).collect();
                format!("{{ {} }}", items.join(", "))
            }
            EncodedValue::Annotation(a) => format!("@{a}"),
            EncodedValue::Null => "null".to_string(),
            EncodedValue::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        }
    }
}

pub fn format_java_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn format_java_char(c: u16) -> String {
    match c {
        0x08 => "'\\b'".to_string(),
        0x09 => "'\\t'".to_string(),
        0x0a => "'\\n'".to_string(),
        0x0c => "'\\f'".to_string(),
        0x0d => "'\\r'".to_string(),
        0x27 => "'\\''".to_string(),
        0x5c => "'\\\\'".to_string(),
        0x20..=0x7e => format!("'{}'", (c as u8) as char),
        _ => format!("'\\u{c:04x}'"),
    }
}

pub fn format_java_float(v: f32) -> String {
    if v.is_nan() {
        "Float.NaN".to_string()
    } else if v.is_infinite() {
        if v.is_sign_positive() {
            "Float.POSITIVE_INFINITY".to_string()
        } else {
            "Float.NEGATIVE_INFINITY".to_string()
        }
    } else {
        let s = format!("{v}");
        if s.contains('.') || s.contains('e') || s.contains('E') {
            format!("{s}f")
        } else {
            format!("{s}.0f")
        }
    }
}

pub fn format_java_double(v: f64) -> String {
    if v.is_nan() {
        "Double.NaN".to_string()
    } else if v.is_infinite() {
        if v.is_sign_positive() {
            "Double.POSITIVE_INFINITY".to_string()
        } else {
            "Double.NEGATIVE_INFINITY".to_string()
        }
    } else {
        let s = format!("{v}");
        if s.contains('.') || s.contains('e') || s.contains('E') {
            s
        } else {
            format!("{s}.0")
        }
    }
}

// ---------------------------------------------------------------------------
// Endian-aware readers + LEB128 + MUTF-8
// ---------------------------------------------------------------------------

struct DexReader<'a> {
    data: &'a [u8],
    be: bool,
}

impl<'a> DexReader<'a> {
    fn u16(&self, off: usize) -> Option<u16> {
        if self.be {
            bytes::u16_be(self.data, off)
        } else {
            bytes::u16_le(self.data, off)
        }
    }

    fn u32(&self, off: usize) -> Option<u32> {
        if self.be {
            bytes::u32_be(self.data, off)
        } else {
            bytes::u32_le(self.data, off)
        }
    }
}

fn read_uleb128(data: &[u8], pos: &mut usize) -> Option<u32> {
    let mut result = 0u32;
    for shift in (0..35).step_by(7) {
        let b = *data.get(*pos)?;
        *pos += 1;
        result |= ((b & 0x7f) as u32).checked_shl(shift)?;
        if (b & 0x80) == 0 {
            return Some(result);
        }
    }
    None
}

fn read_uleb128p1(data: &[u8], pos: &mut usize) -> Option<Option<u32>> {
    let v = read_uleb128(data, pos)?;
    Some(if v == 0 { None } else { Some(v - 1) })
}

fn read_sleb128(data: &[u8], pos: &mut usize) -> Option<i32> {
    let mut result = 0i32;
    let mut shift = 0u32;
    for _ in 0..5 {
        let b = *data.get(*pos)?;
        *pos += 1;
        result |= ((b & 0x7f) as i32).wrapping_shl(shift);
        shift += 7;
        if (b & 0x80) == 0 {
            if shift < 32 && (b & 0x40) != 0 {
                result |= !0i32 << shift;
            }
            return Some(result);
        }
    }
    None
}

/// Decode a Dalvik MUTF-8 byte slice (stopping at the terminating NUL byte).
pub fn decode_mutf8(bytes: &[u8]) -> String {
    let mut utf16: Vec<u16> = Vec::with_capacity(bytes.len().min(4096));
    let mut i = 0usize;
    let limit = bytes.len().min(1 << 20);
    while i < limit {
        let a = bytes[i];
        if a == 0 {
            break;
        }
        if a < 0x80 {
            utf16.push(a as u16);
            i += 1;
        } else if (a & 0xe0) == 0xc0 {
            let Some(&b) = bytes.get(i + 1) else {
                break;
            };
            let code = (((a & 0x1f) as u16) << 6) | ((b & 0x3f) as u16);
            utf16.push(code);
            i += 2;
        } else if (a & 0xf0) == 0xe0 {
            let (Some(&b), Some(&c)) = (bytes.get(i + 1), bytes.get(i + 2)) else {
                break;
            };
            let code = (((a & 0x0f) as u16) << 12)
                | (((b & 0x3f) as u16) << 6)
                | ((c & 0x3f) as u16);
            utf16.push(code);
            i += 3;
        } else {
            // Non-standard 4-byte UTF-8 fallback
            utf16.push(0xfffd);
            i += 1;
        }
    }
    String::from_utf16_lossy(&utf16)
}

// ---------------------------------------------------------------------------
// DEX binary parser
// ---------------------------------------------------------------------------

/// Parse a Dalvik `.dex` file (versions 035–041).
pub fn parse(data: &[u8]) -> Result<DexFile, String> {
    if !is_dex_file(data) {
        return Err("not a valid DEX file".to_string());
    }
    let version = std::str::from_utf8(&data[4..7]).unwrap_or("035").to_string();
    let endian_raw = bytes::u32_le(data, 40).ok_or("truncated DEX header")?;
    let be = endian_raw == REVERSE_ENDIAN_CONSTANT;
    let r = DexReader { data, be };

    let file_size = r.u32(32).ok_or("truncated DEX file_size")?;
    let header_size = r.u32(36).ok_or("truncated DEX header_size")?;
    if header_size < 0x70 {
        return Err(format!("invalid DEX header_size {header_size:#x}"));
    }

    let string_ids_size = (r.u32(56).ok_or("truncated header")? as usize).min(MAX_TABLE_ITEMS);
    let string_ids_off = r.u32(60).ok_or("truncated header")? as usize;
    let type_ids_size = (r.u32(64).ok_or("truncated header")? as usize).min(MAX_TABLE_ITEMS);
    let type_ids_off = r.u32(68).ok_or("truncated header")? as usize;
    let proto_ids_size = (r.u32(72).ok_or("truncated header")? as usize).min(MAX_TABLE_ITEMS);
    let proto_ids_off = r.u32(76).ok_or("truncated header")? as usize;
    let field_ids_size = (r.u32(80).ok_or("truncated header")? as usize).min(MAX_TABLE_ITEMS);
    let field_ids_off = r.u32(84).ok_or("truncated header")? as usize;
    let method_ids_size = (r.u32(88).ok_or("truncated header")? as usize).min(MAX_TABLE_ITEMS);
    let method_ids_off = r.u32(92).ok_or("truncated header")? as usize;
    let class_defs_size = (r.u32(96).ok_or("truncated header")? as usize).min(MAX_TABLE_ITEMS);
    let class_defs_off = r.u32(100).ok_or("truncated header")? as usize;

    // 1. String IDs -> MUTF-8 strings
    let mut strings = Vec::with_capacity(string_ids_size.min(65_536));
    for i in 0..string_ids_size {
        let Some(entry_off) = string_ids_off.checked_add(i.saturating_mul(4)) else {
            break;
        };
        let Some(str_data_off) = r.u32(entry_off).map(|v| v as usize) else {
            break;
        };
        let mut p = str_data_off;
        let text = if read_uleb128(data, &mut p).is_some()
            && let Some(slice) = data.get(p..)
        {
            decode_mutf8(slice)
        } else {
            String::new()
        };
        strings.push(text);
    }

    // 2. Type IDs
    let mut types = Vec::with_capacity(type_ids_size.min(65_536));
    for i in 0..type_ids_size {
        let Some(entry_off) = type_ids_off.checked_add(i.saturating_mul(4)) else {
            break;
        };
        let Some(desc_idx) = r.u32(entry_off).map(|v| v as usize) else {
            break;
        };
        types.push(strings.get(desc_idx).cloned().unwrap_or_default());
    }

    // 3. Proto IDs
    let mut protos = Vec::with_capacity(proto_ids_size.min(65_536));
    for i in 0..proto_ids_size {
        let Some(off) = proto_ids_off.checked_add(i.saturating_mul(12)) else {
            break;
        };
        let (Some(shorty_idx), Some(ret_idx), Some(params_off)) =
            (r.u32(off), r.u32(off + 4), r.u32(off + 8))
        else {
            break;
        };
        let shorty = strings.get(shorty_idx as usize).cloned().unwrap_or_default();
        let return_type = types.get(ret_idx as usize).cloned().unwrap_or_else(|| "V".into());
        let params = parse_type_list(&r, params_off as usize, &types);
        protos.push(ProtoId {
            shorty,
            return_type,
            params,
        });
    }

    // 4. Field IDs
    let mut fields = Vec::with_capacity(field_ids_size.min(65_536));
    for i in 0..field_ids_size {
        let Some(off) = field_ids_off.checked_add(i.saturating_mul(8)) else {
            break;
        };
        let (Some(cls_idx), Some(ty_idx), Some(name_idx)) =
            (r.u16(off), r.u16(off + 2), r.u32(off + 4))
        else {
            break;
        };
        fields.push(FieldId {
            class_desc: types.get(cls_idx as usize).cloned().unwrap_or_default(),
            type_desc: types.get(ty_idx as usize).cloned().unwrap_or_default(),
            name: strings.get(name_idx as usize).cloned().unwrap_or_default(),
        });
    }

    // 5. Method IDs
    let mut methods = Vec::with_capacity(method_ids_size.min(65_536));
    for i in 0..method_ids_size {
        let Some(off) = method_ids_off.checked_add(i.saturating_mul(8)) else {
            break;
        };
        let (Some(cls_idx), Some(proto_idx), Some(name_idx)) =
            (r.u16(off), r.u16(off + 2), r.u32(off + 4))
        else {
            break;
        };
        methods.push(MethodId {
            class_desc: types.get(cls_idx as usize).cloned().unwrap_or_default(),
            proto_idx: proto_idx as usize,
            name: strings.get(name_idx as usize).cloned().unwrap_or_default(),
        });
    }

    // 6. Class Defs
    let mut classes = Vec::with_capacity(class_defs_size.min(65_536));
    for i in 0..class_defs_size {
        let Some(off) = class_defs_off.checked_add(i.saturating_mul(32)) else {
            break;
        };
        let (
            Some(class_idx),
            Some(access_flags),
            Some(super_idx),
            Some(ifaces_off),
            Some(src_idx),
            Some(annos_off),
            Some(class_data_off),
            Some(static_vals_off),
        ) = (
            r.u32(off),
            r.u32(off + 4),
            r.u32(off + 8),
            r.u32(off + 12),
            r.u32(off + 16),
            r.u32(off + 20),
            r.u32(off + 24),
            r.u32(off + 28),
        )
        else {
            break;
        };

        let class_desc = types
            .get(class_idx as usize)
            .cloned()
            .unwrap_or_else(|| format!("LClass_{i};"));
        let superclass_desc = if super_idx == u32::MAX {
            None
        } else {
            types.get(super_idx as usize).cloned()
        };
        let interfaces = parse_type_list(&r, ifaces_off as usize, &types);
        let source_file = if src_idx == u32::MAX {
            None
        } else {
            strings.get(src_idx as usize).cloned()
        };

        let (class_annos, field_annos, method_annos) =
            parse_annotations_dir(&r, annos_off as usize, &types);

        let (mut static_fields, mut instance_fields, mut direct_methods, mut virtual_methods) =
            if class_data_off != 0 {
                parse_class_data(&r, class_data_off as usize, &strings, &types)
            } else {
                (Vec::new(), Vec::new(), Vec::new(), Vec::new())
            };

        for fld in static_fields.iter_mut().chain(instance_fields.iter_mut()) {
            if let Some(a) = field_annos.get(&fld.field_idx) {
                fld.annotations = a.clone();
            }
        }
        for m in direct_methods.iter_mut().chain(virtual_methods.iter_mut()) {
            if let Some(a) = method_annos.get(&m.method_idx) {
                m.annotations = a.clone();
            }
        }

        let static_values = if static_vals_off != 0 {
            let mut pos = static_vals_off as usize;
            parse_encoded_array(data, &mut pos, &strings, &types, &fields, &methods, 0)
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        classes.push(ClassDef {
            class_idx: class_idx as usize,
            class_desc,
            access_flags,
            superclass_desc,
            interfaces,
            source_file,
            static_fields,
            instance_fields,
            direct_methods,
            virtual_methods,
            static_values,
            annotations: class_annos,
        });
    }

    Ok(DexFile {
        version,
        big_endian: be,
        file_size,
        strings,
        types,
        protos,
        fields,
        methods,
        classes,
    })
}

fn parse_type_list(r: &DexReader, off: usize, types: &[String]) -> Vec<String> {
    if off == 0 {
        return Vec::new();
    }
    let Some(size) = r.u32(off).map(|n| (n as usize).min(65_536)) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(size.min(64));
    for i in 0..size {
        let Some(p) = off.checked_add(4 + i * 2) else {
            break;
        };
        let Some(tidx) = r.u16(p) else {
            break;
        };
        out.push(types.get(tidx as usize).cloned().unwrap_or_default());
    }
    out
}

type ClassData = (
    Vec<EncodedField>,
    Vec<EncodedField>,
    Vec<EncodedMethod>,
    Vec<EncodedMethod>,
);

fn parse_class_data(r: &DexReader, off: usize, strings: &[String], types: &[String]) -> ClassData {
    let mut pos = off;
    let (Some(n_sf), Some(n_if), Some(n_dm), Some(n_vm)) = (
        read_uleb128(r.data, &mut pos),
        read_uleb128(r.data, &mut pos),
        read_uleb128(r.data, &mut pos),
        read_uleb128(r.data, &mut pos),
    ) else {
        return (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    };

    let read_fields = |pos: &mut usize, count: u32| -> Vec<EncodedField> {
        let cap = (count as usize).min(65_536);
        let mut out = Vec::with_capacity(cap.min(128));
        let mut idx = 0usize;
        for _ in 0..cap {
            if *pos >= r.data.len() {
                break;
            }
            let (Some(diff), Some(flags)) = (
                read_uleb128(r.data, pos),
                read_uleb128(r.data, pos),
            ) else {
                break;
            };
            idx = idx.saturating_add(diff as usize);
            out.push(EncodedField {
                field_idx: idx,
                access_flags: flags,
                annotations: Vec::new(),
            });
        }
        out
    };

    let read_methods = |pos: &mut usize, count: u32| -> Vec<EncodedMethod> {
        let cap = (count as usize).min(65_536);
        let mut out = Vec::with_capacity(cap.min(128));
        let mut idx = 0usize;
        for _ in 0..cap {
            if *pos >= r.data.len() {
                break;
            }
            let (Some(diff), Some(flags), Some(code_off)) = (
                read_uleb128(r.data, pos),
                read_uleb128(r.data, pos),
                read_uleb128(r.data, pos),
            ) else {
                break;
            };
            idx = idx.saturating_add(diff as usize);
            let code = if code_off != 0 {
                parse_code_item(r, code_off as usize, strings, types)
            } else {
                None
            };
            out.push(EncodedMethod {
                method_idx: idx,
                access_flags: flags,
                code,
                annotations: Vec::new(),
            });
        }
        out
    };

    let sf = read_fields(&mut pos, n_sf);
    let inf = read_fields(&mut pos, n_if);
    let dm = read_methods(&mut pos, n_dm);
    let vm = read_methods(&mut pos, n_vm);
    (sf, inf, dm, vm)
}

fn parse_code_item(
    r: &DexReader,
    off: usize,
    strings: &[String],
    types: &[String],
) -> Option<CodeItem> {
    let registers_size = r.u16(off)?;
    let ins_size = r.u16(off + 2)?;
    let outs_size = r.u16(off + 4)?;
    let tries_size = r.u16(off + 6)? as usize;
    let debug_info_off = r.u32(off + 8)? as usize;
    let insns_size = r.u32(off + 12)? as usize;
    if insns_size > MAX_CODE_UNITS {
        return None;
    }
    let insns_off = off.checked_add(16)?;
    let insns_byte_len = insns_size.checked_mul(2)?;
    if insns_off.checked_add(insns_byte_len)? > r.data.len() {
        return None;
    }

    let mut insns = Vec::with_capacity(insns_size);
    for i in 0..insns_size {
        insns.push(r.u16(insns_off + i * 2)?);
    }

    let mut tries = Vec::new();
    if tries_size > 0 {
        let mut tries_off = insns_off + insns_byte_len;
        if insns_size % 2 == 1 {
            tries_off = tries_off.checked_add(2)?; // 2-byte padding before try_item[]
        }
        let handlers_base = tries_off.checked_add(tries_size.checked_mul(8)?)?;
        if handlers_base <= r.data.len() {
            for i in 0..tries_size {
                let toff = tries_off + i * 8;
                let (Some(start_addr), Some(insn_count), Some(handler_off)) =
                    (r.u32(toff), r.u16(toff + 4), r.u16(toff + 6))
                else {
                    break;
                };
                let (handlers, catch_all_addr) =
                    parse_catch_handler(r.data, handlers_base + handler_off as usize, types);
                tries.push(TryItem {
                    start_addr,
                    insn_count,
                    handlers,
                    catch_all_addr,
                });
            }
        }
    }

    let debug_info = if debug_info_off != 0 {
        parse_debug_info(r.data, debug_info_off, strings, types)
    } else {
        None
    };

    Some(CodeItem {
        registers_size,
        ins_size,
        outs_size,
        code_offset: insns_off as u64,
        insns,
        tries,
        debug_info,
    })
}

fn parse_catch_handler(
    data: &[u8],
    off: usize,
    types: &[String],
) -> (Vec<CatchPair>, Option<u32>) {
    let mut pos = off;
    let Some(size) = read_sleb128(data, &mut pos) else {
        return (Vec::new(), None);
    };
    let count = size.unsigned_abs().min(1024) as usize;
    let mut handlers = Vec::with_capacity(count);
    for _ in 0..count {
        let (Some(tidx), Some(addr)) =
            (read_uleb128(data, &mut pos), read_uleb128(data, &mut pos))
        else {
            break;
        };
        let type_desc = types
            .get(tidx as usize)
            .cloned()
            .unwrap_or_else(|| "Ljava/lang/Throwable;".to_string());
        handlers.push(CatchPair { type_desc, addr });
    }
    let catch_all_addr = if size <= 0 {
        read_uleb128(data, &mut pos)
    } else {
        None
    };
    (handlers, catch_all_addr)
}

fn parse_debug_info(
    data: &[u8],
    off: usize,
    strings: &[String],
    types: &[String],
) -> Option<DebugInfo> {
    let mut pos = off;
    let line_start = read_uleb128(data, &mut pos)?;
    let params_size = (read_uleb128(data, &mut pos)? as usize).min(256);
    let mut param_names = Vec::with_capacity(params_size);
    for _ in 0..params_size {
        let idx = read_uleb128p1(data, &mut pos)?;
        param_names.push(idx.and_then(|i| strings.get(i as usize).cloned()));
    }

    let mut addr: u32 = 0;
    let mut line: i64 = line_start as i64;
    let mut line_numbers: Vec<(u32, u32)> = Vec::new();
    let mut local_vars: Vec<LocalVar> = Vec::new();
    let mut active: HashMap<u16, (u32, String, String)> = HashMap::new();
    let mut last_ended: HashMap<u16, (String, String)> = HashMap::new();

    for _ in 0..200_000 {
        let Some(&op) = data.get(pos) else {
            break;
        };
        pos += 1;
        match op {
            0x00 => break, // DBG_END_SEQUENCE
            0x01 => {
                // DBG_ADVANCE_PC
                let Some(d) = read_uleb128(data, &mut pos) else {
                    break;
                };
                addr = addr.saturating_add(d);
            }
            0x02 => {
                // DBG_ADVANCE_LINE
                let Some(d) = read_sleb128(data, &mut pos) else {
                    break;
                };
                line = line.saturating_add(d as i64);
            }
            0x03 | 0x04 => {
                // DBG_START_LOCAL / DBG_START_LOCAL_EXTENDED
                let (Some(reg), Some(name_idx), Some(type_idx)) = (
                    read_uleb128(data, &mut pos),
                    read_uleb128p1(data, &mut pos),
                    read_uleb128p1(data, &mut pos),
                ) else {
                    break;
                };
                if op == 0x04 && read_uleb128p1(data, &mut pos).is_none() {
                    break;
                }
                let reg = reg as u16;
                if let Some((start_pc, old_name, old_ty)) = active.remove(&reg) {
                    local_vars.push(LocalVar {
                        reg,
                        start_pc,
                        end_pc: addr,
                        name: old_name,
                        type_desc: old_ty,
                    });
                }
                if let Some(n) = name_idx.and_then(|i| strings.get(i as usize).cloned()) {
                    let ty = type_idx
                        .and_then(|i| types.get(i as usize).cloned())
                        .unwrap_or_else(|| "Ljava/lang/Object;".to_string());
                    active.insert(reg, (addr, n, ty));
                }
            }
            0x05 => {
                // DBG_END_LOCAL
                let Some(reg) = read_uleb128(data, &mut pos) else {
                    break;
                };
                let reg = reg as u16;
                if let Some((start_pc, name, ty)) = active.remove(&reg) {
                    last_ended.insert(reg, (name.clone(), ty.clone()));
                    local_vars.push(LocalVar {
                        reg,
                        start_pc,
                        end_pc: addr,
                        name,
                        type_desc: ty,
                    });
                }
            }
            0x06 => {
                // DBG_RESTART_LOCAL
                let Some(reg) = read_uleb128(data, &mut pos) else {
                    break;
                };
                let reg = reg as u16;
                if let Some((name, ty)) = last_ended.get(&reg).cloned() {
                    active.insert(reg, (addr, name, ty));
                }
            }
            0x07 | 0x08 => {} // DBG_SET_PROLOGUE_END / DBG_SET_EPILOGUE_BEGIN
            0x09 => {
                // DBG_SET_FILE
                if read_uleb128p1(data, &mut pos).is_none() {
                    break;
                }
            }
            special => {
                let adj = (special - 0x0a) as i64;
                addr = addr.saturating_add((adj / 15) as u32);
                line = line.saturating_add(-4 + (adj % 15));
                if line > 0 {
                    line_numbers.push((addr, line as u32));
                }
            }
        }
    }

    for (reg, (start_pc, name, type_desc)) in active {
        local_vars.push(LocalVar {
            reg,
            start_pc,
            end_pc: u32::MAX,
            name,
            type_desc,
        });
    }

    Some(DebugInfo {
        line_start,
        param_names,
        line_numbers,
        local_vars,
    })
}

type AnnotationMap = (Vec<String>, HashMap<usize, Vec<String>>, HashMap<usize, Vec<String>>);

fn parse_annotations_dir(r: &DexReader, off: usize, types: &[String]) -> AnnotationMap {
    if off == 0 {
        return (Vec::new(), HashMap::new(), HashMap::new());
    }
    let (Some(cls_off), Some(n_fld), Some(n_mth)) =
        (r.u32(off), r.u32(off + 4), r.u32(off + 8))
    else {
        return (Vec::new(), HashMap::new(), HashMap::new());
    };
    let cls_annos = parse_annotation_set(r, cls_off as usize, types);
    let mut pos = off + 16;
    let mut fld_annos = HashMap::new();
    for _ in 0..(n_fld as usize).min(65_536) {
        let (Some(fidx), Some(aoff)) = (r.u32(pos), r.u32(pos + 4)) else {
            break;
        };
        pos += 8;
        let list = parse_annotation_set(r, aoff as usize, types);
        if !list.is_empty() {
            fld_annos.insert(fidx as usize, list);
        }
    }
    let mut mth_annos = HashMap::new();
    for _ in 0..(n_mth as usize).min(65_536) {
        let (Some(midx), Some(aoff)) = (r.u32(pos), r.u32(pos + 4)) else {
            break;
        };
        pos += 8;
        let list = parse_annotation_set(r, aoff as usize, types);
        if !list.is_empty() {
            mth_annos.insert(midx as usize, list);
        }
    }
    (cls_annos, fld_annos, mth_annos)
}

fn parse_annotation_set(r: &DexReader, off: usize, types: &[String]) -> Vec<String> {
    if off == 0 {
        return Vec::new();
    }
    let Some(size) = r.u32(off).map(|n| (n as usize).min(256)) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(size);
    for i in 0..size {
        let Some(item_off) = r.u32(off + 4 + i * 4).map(|v| v as usize) else {
            break;
        };
        // annotation_item: visibility(u8), encoded_annotation: type_idx(uleb128)
        let mut p = item_off.saturating_add(1);
        if let Some(tidx) = read_uleb128(r.data, &mut p)
            && let Some(t) = types.get(tidx as usize)
        {
            out.push(short_class_name(t));
        }
    }
    out
}

fn parse_encoded_array(
    data: &[u8],
    pos: &mut usize,
    strings: &[String],
    types: &[String],
    fields: &[FieldId],
    methods: &[MethodId],
    depth: usize,
) -> Option<Vec<EncodedValue>> {
    if depth >= MAX_VALUE_DEPTH {
        return None;
    }
    let count = (read_uleb128(data, pos)? as usize).min(MAX_ARRAY_ELEMS);
    let mut out = Vec::with_capacity(count.min(256));
    for _ in 0..count {
        if *pos >= data.len() {
            break;
        }
        out.push(parse_encoded_value(
            data,
            pos,
            strings,
            types,
            fields,
            methods,
            depth + 1,
        )?);
    }
    Some(out)
}

fn read_signed_le(data: &[u8], pos: &mut usize, n: usize) -> Option<i64> {
    let slice = data.get(*pos..pos.checked_add(n)?)?;
    *pos += n;
    let mut v = 0i64;
    for (i, &b) in slice.iter().enumerate() {
        v |= (b as i64) << (i * 8);
    }
    let shift = 64usize.saturating_sub(n * 8);
    Some((v << shift) >> shift)
}

fn read_unsigned_le(data: &[u8], pos: &mut usize, n: usize) -> Option<u64> {
    let slice = data.get(*pos..pos.checked_add(n)?)?;
    *pos += n;
    let mut v = 0u64;
    for (i, &b) in slice.iter().enumerate() {
        v |= (b as u64) << (i * 8);
    }
    Some(v)
}

fn read_float_bytes(data: &[u8], pos: &mut usize, n: usize, total: usize) -> Option<u64> {
    let slice = data.get(*pos..pos.checked_add(n)?)?;
    *pos += n;
    let mut buf = [0u8; 8];
    let start = total.saturating_sub(n);
    for (i, &b) in slice.iter().enumerate() {
        if start + i < 8 {
            buf[start + i] = b;
        }
    }
    Some(u64::from_le_bytes(buf))
}

fn parse_encoded_value(
    data: &[u8],
    pos: &mut usize,
    strings: &[String],
    types: &[String],
    fields: &[FieldId],
    methods: &[MethodId],
    depth: usize,
) -> Option<EncodedValue> {
    if depth >= MAX_VALUE_DEPTH {
        return None;
    }
    let header = *data.get(*pos)?;
    *pos += 1;
    let vtype = header & 0x1f;
    let varg = (header >> 5) as usize;
    let size = varg + 1;
    match vtype {
        0x00 => Some(EncodedValue::Byte(read_signed_le(data, pos, 1)? as i8)),
        0x02 => Some(EncodedValue::Short(read_signed_le(data, pos, size.min(2))? as i16)),
        0x03 => Some(EncodedValue::Char(read_unsigned_le(data, pos, size.min(2))? as u16)),
        0x04 => Some(EncodedValue::Int(read_signed_le(data, pos, size.min(4))? as i32)),
        0x06 => Some(EncodedValue::Long(read_signed_le(data, pos, size.min(8))?)),
        0x10 => {
            let bits = read_float_bytes(data, pos, size.min(4), 4)? as u32;
            Some(EncodedValue::Float(f32::from_bits(bits)))
        }
        0x11 => {
            let bits = read_float_bytes(data, pos, size.min(8), 8)?;
            Some(EncodedValue::Double(f64::from_bits(bits)))
        }
        0x17 => {
            let idx = read_unsigned_le(data, pos, size.min(4))? as usize;
            Some(EncodedValue::String(
                strings.get(idx).cloned().unwrap_or_default(),
            ))
        }
        0x18 => {
            let idx = read_unsigned_le(data, pos, size.min(4))? as usize;
            Some(EncodedValue::Type(
                types.get(idx).cloned().unwrap_or_default(),
            ))
        }
        0x19 => {
            let idx = read_unsigned_le(data, pos, size.min(4))? as usize;
            let name = fields
                .get(idx)
                .map(|f| format!("{}.{}", short_class_name(&f.class_desc), f.name))
                .unwrap_or_default();
            Some(EncodedValue::Field(name))
        }
        0x1a => {
            let idx = read_unsigned_le(data, pos, size.min(4))? as usize;
            let name = methods
                .get(idx)
                .map(|m| format!("{}.{}", short_class_name(&m.class_desc), m.name))
                .unwrap_or_default();
            Some(EncodedValue::Method(name))
        }
        0x1b => {
            let idx = read_unsigned_le(data, pos, size.min(4))? as usize;
            let name = fields
                .get(idx)
                .map(|f| format!("{}.{}", short_class_name(&f.class_desc), f.name))
                .unwrap_or_default();
            Some(EncodedValue::Enum(name))
        }
        0x1c => {
            let elems = parse_encoded_array(data, pos, strings, types, fields, methods, depth + 1)?;
            Some(EncodedValue::Array(elems))
        }
        0x1d => {
            let tidx = read_uleb128(data, pos)? as usize;
            let n = (read_uleb128(data, pos)? as usize).min(256);
            for _ in 0..n {
                let _name = read_uleb128(data, pos)?;
                let _val = parse_encoded_value(data, pos, strings, types, fields, methods, depth + 1)?;
            }
            let name = types
                .get(tidx)
                .map(|t| short_class_name(t))
                .unwrap_or_default();
            Some(EncodedValue::Annotation(name))
        }
        0x1e => Some(EncodedValue::Null),
        0x1f => Some(EncodedValue::Bool(varg != 0)),
        // MethodType (0x15), MethodHandle (0x16): consume index bytes
        0x15 | 0x16 => {
            let _ = read_unsigned_le(data, pos, size.min(4))?;
            Some(EncodedValue::Null)
        }
        _ => None,
    }
}

/// Official JNI C symbol name for a Dalvik `native` method:
/// `Lcom/example/Foo;` + `my_func` -> `Java_com_example_Foo_my_1func`
/// (with optional `__<mangled_params>` suffix for overloaded methods).
pub fn jni_export_name(
    class_desc: &str,
    method_name: &str,
    overloaded_params: Option<&[String]>,
) -> String {
    fn mangle(s: &str, slash_to_underscore: bool) -> String {
        let mut out = String::with_capacity(s.len());
        for ch in s.chars() {
            match ch {
                '/' if slash_to_underscore => out.push('_'),
                '_' => out.push_str("_1"),
                ';' => out.push_str("_2"),
                '[' => out.push_str("_3"),
                c if c.is_ascii_alphanumeric() => out.push(c),
                c => {
                    for u in c.encode_utf16(&mut [0; 2]) {
                        out.push_str(&format!("_0{u:04x}"));
                    }
                }
            }
        }
        out
    }
    let internal = desc_to_internal(class_desc);
    let mut name = format!(
        "Java_{}_{}",
        mangle(internal, true),
        mangle(method_name, false)
    );
    if let Some(params) = overloaded_params {
        name.push_str("__");
        for p in params {
            name.push_str(&mangle(p, true));
        }
    }
    name
}

/// Collect `lib<name>.so` native library filenames passed to `System.loadLibrary("...")`
/// or `Runtime.loadLibrary("...")` in DEX bytecode.
pub fn collect_load_library_names(dex: &DexFile) -> Vec<String> {
    let mut libs = Vec::new();
    for cls in &dex.classes {
        for m in cls.all_methods() {
            let Some(code) = &m.code else { continue };
            let insns = bytecode::decode(&code.insns);
            let mut str_regs: HashMap<u16, String> = HashMap::new();
            for ins in &insns {
                match ins.operand {
                    bytecode::Operand::String(sidx) => {
                        if let (Some(&r), Some(s)) = (ins.regs.first(), dex.strings.get(sidx as usize)) {
                            str_regs.insert(r, s.clone());
                        }
                    }
                    bytecode::Operand::Method(midx) => {
                        if let Some(mid) = dex.methods.get(midx as usize)
                            && mid.name == "loadLibrary"
                            && matches!(
                                mid.class_desc.as_str(),
                                "Ljava/lang/System;" | "Ljava/lang/Runtime;"
                            )
                        {
                            // Static `System.loadLibrary(arg0)` has arg in regs[0];
                            // virtual `Runtime.loadLibrary(this, arg0)` has arg in regs[1].
                            let arg_reg = if matches!(ins.opcode, 0x71 | 0x77) {
                                ins.regs.first().copied()
                            } else {
                                ins.regs.get(1).copied()
                            };
                            if let Some(r) = arg_reg
                                && let Some(lib_name) = str_regs.get(&r)
                                && !lib_name.is_empty()
                            {
                                let so = format!("lib{lib_name}.so");
                                if !libs.contains(&so) {
                                    libs.push(so);
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    libs
}

/// Collect `(short_label, jni_symbol_name)` for every `ACC_NATIVE` method declared in `dex`.
pub fn native_method_jni_exports(dex: &DexFile) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for cls in &dex.classes {
        let (_, simple) = cls.package_and_simple_name();
        // Count native overloads by method name to know if overloaded JNI form is needed
        let mut counts: HashMap<&str, usize> = HashMap::new();
        for m in cls.all_methods() {
            if (m.access_flags & ACC_NATIVE) != 0
                && let Some(mid) = dex.method_id(m)
            {
                *counts.entry(mid.name.as_str()).or_default() += 1;
            }
        }
        for m in cls.all_methods() {
            if (m.access_flags & ACC_NATIVE) == 0 {
                continue;
            }
            let Some(mid) = dex.method_id(m) else {
                continue;
            };
            let short = jni_export_name(&cls.class_desc, &mid.name, None);
            out.push((format!("{simple}.{}", mid.name), short));
            if counts.get(mid.name.as_str()).copied().unwrap_or(0) > 1
                && let Some(proto) = dex.method_proto(mid)
            {
                let long = jni_export_name(&cls.class_desc, &mid.name, Some(&proto.params));
                out.push((format!("{simple}.{}", mid.name), long));
            }
        }
    }
    out
}

/// Collect `(short_label, jni_symbol_name, dynamic_sig_key)` for every `ACC_NATIVE`
/// method declared in `dex`, where `dynamic_sig_key` is `"<name>(<params>)<ret>"` for
/// matching dynamic `JNI_OnLoad` / `RegisterNatives` bindings.
pub fn native_method_jni_imports_with_sigs(
    dex: &DexFile,
) -> Vec<(String, String, Option<String>)> {
    let mut out = Vec::new();
    for cls in &dex.classes {
        let (_, simple) = cls.package_and_simple_name();
        let mut counts: HashMap<&str, usize> = HashMap::new();
        for m in cls.all_methods() {
            if (m.access_flags & ACC_NATIVE) != 0
                && let Some(mid) = dex.method_id(m)
            {
                *counts.entry(mid.name.as_str()).or_default() += 1;
            }
        }
        for m in cls.all_methods() {
            if (m.access_flags & ACC_NATIVE) == 0 {
                continue;
            }
            let Some(mid) = dex.method_id(m) else {
                continue;
            };
            let proto = dex.method_proto(mid);
            let sig_key = proto.map(|p| {
                format!("{}({}){}", mid.name, p.params.join(""), p.return_type)
            });
            let short = jni_export_name(&cls.class_desc, &mid.name, None);
            out.push((format!("{simple}.{}", mid.name), short, sig_key.clone()));
            if counts.get(mid.name.as_str()).copied().unwrap_or(0) > 1
                && let Some(p) = proto
            {
                let long = jni_export_name(&cls.class_desc, &mid.name, Some(&p.params));
                out.push((format!("{simple}.{}", mid.name), long, sig_key));
            }
        }
    }
    out
}

/// A dynamically registered JNI binding recovered from a `JNINativeMethod` table
/// (`{ const char *name; const char *signature; void *fnPtr; }`) inside an ELF `.so`
/// library that exports `JNI_OnLoad`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DynamicJniBinding {
    pub name: String,
    pub signature: String,
    pub fn_va: u64,
}

/// Strict grammar check for a JNI method descriptor (`(params)ret`), e.g. `([B)[B`,
/// `(ILjava/lang/String;)Z`, `()V`.
pub fn is_valid_jni_signature(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 3 || b[0] != b'(' {
        return false;
    }
    fn parse_field_type(b: &[u8], mut i: usize) -> Option<usize> {
        let mut arr_depth = 0usize;
        while i < b.len() && b[i] == b'[' {
            arr_depth += 1;
            if arr_depth > 8 {
                return None;
            }
            i += 1;
        }
        let &ch = b.get(i)?;
        match ch {
            b'Z' | b'B' | b'C' | b'S' | b'I' | b'J' | b'F' | b'D' => Some(i + 1),
            b'L' => {
                i += 1;
                let start = i;
                while i < b.len() && b[i] != b';' {
                    let c = b[i];
                    if !(c.is_ascii_alphanumeric() || matches!(c, b'/' | b'_' | b'$')) {
                        return None;
                    }
                    i += 1;
                }
                if i == start || i >= b.len() || b[i] != b';' {
                    return None;
                }
                Some(i + 1)
            }
            _ => None,
        }
    }
    let mut i = 1usize;
    let mut param_count = 0usize;
    while i < b.len() && b[i] != b')' {
        let Some(next) = parse_field_type(b, i) else {
            return false;
        };
        i = next;
        param_count += 1;
        if param_count > 64 {
            return false;
        }
    }
    if i >= b.len() || b[i] != b')' {
        return false;
    }
    i += 1;
    if i >= b.len() {
        return false;
    }
    let end = if b[i] == b'V' {
        i + 1
    } else {
        match parse_field_type(b, i) {
            Some(e) => e,
            None => return false,
        }
    };
    end == b.len()
}

fn is_valid_jni_method_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if s.len() > 128 || !(first.is_ascii_alphabetic() || first == '_' || first == '$') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}

/// Scan an ELF `.so` shared library for `JNINativeMethod` tables
/// (`{ const char *name, const char *signature, void *fnPtr }`) in `.data.rel.ro`,
/// `.data`, and `.rodata`, resolving both static pointers and ELF PIC `RELATIVE` /
/// symbol dynamic relocations.
pub fn scan_elf_register_natives(obj: &crate::model::Obj) -> Vec<DynamicJniBinding> {
    use object::{Object, ObjectSymbol, ObjectSymbolTable, RelocationFlags, RelocationTarget};

    if !obj.is_elf() {
        return Vec::new();
    }
    let ptr_size: usize = if obj.bits64 { 8 } else { 4 };
    let stride = ptr_size * 3;

    // Collect relocated pointer targets (handles `-fPIC` Android NDK `.data.rel.ro`
    // where raw slot bytes are zero and `.rela.dyn`/`.rel.dyn` holds the real VAs).
    let mut reloc_targets: HashMap<u64, u64> = HashMap::new();
    if let Some(file) = obj.file.as_ref()
        && let Some(relocs) = file.dynamic_relocations()
    {
        let dynsyms = file.dynamic_symbol_table();
        for (slot_va, rel) in relocs {
            let is_relative = matches!(
                rel.flags(),
                RelocationFlags::Elf { r_type } if matches!(
                    (obj.arch, r_type),
                    (crate::model::Arch::Aarch64, object::elf::R_AARCH64_RELATIVE)
                        | (crate::model::Arch::X86_64, object::elf::R_X86_64_RELATIVE)
                        | (crate::model::Arch::Arm, object::elf::R_ARM_RELATIVE)
                        | (crate::model::Arch::X86, object::elf::R_386_RELATIVE)
                )
            );
            if is_relative {
                let addend = rel.addend() as u64;
                if addend != 0 {
                    reloc_targets.insert(slot_va, addend);
                }
            } else if let RelocationTarget::Symbol(sidx) = rel.target()
                && let Some(ref table) = dynsyms
                && let Ok(sym) = table.symbol_by_index(sidx)
                && sym.address() != 0
            {
                reloc_targets.insert(slot_va, sym.address().wrapping_add(rel.addend() as u64));
            }
        }
    }

    let read_ptr = |sec: &crate::model::Section, off: usize| -> Option<u64> {
        let slot_va = sec.vma.checked_add(off as u64)?;
        if let Some(&t) = reloc_targets.get(&slot_va) {
            return Some(t);
        }
        let v = if obj.bits64 {
            bytes::u64_le(&sec.data, off)?
        } else {
            bytes::u32_le(&sec.data, off)? as u64
        };
        (v != 0).then_some(v)
    };

    let read_cstr = |va: u64, max_len: usize| -> Option<String> {
        let sec = obj
            .sections
            .iter()
            .find(|s| !s.code && !s.data.is_empty() && s.contains(va))?;
        let off = (va - sec.vma) as usize;
        let tail = sec.data.get(off..)?;
        let limit = tail.len().min(max_len);
        let nul = tail[..limit].iter().position(|&b| b == 0)?;
        if nul == 0 {
            return None;
        }
        std::str::from_utf8(&tail[..nul])
            .ok()
            .map(str::to_string)
    };

    let is_code_va = |va: u64| -> bool {
        let clean = if obj.arch == crate::model::Arch::Arm {
            va & !1
        } else {
            va
        };
        obj.sections
            .iter()
            .any(|s| s.code && !s.data.is_empty() && s.name != ".plt" && s.contains(clean))
    };

    let mut out = Vec::new();
    let mut seen: std::collections::HashSet<(String, String, u64)> = Default::default();
    for sec in &obj.sections {
        if sec.code || sec.data.len() < stride {
            continue;
        }
        if !matches!(
            sec.name.as_str(),
            ".data.rel.ro" | ".data.rel.ro.local" | ".data" | ".rodata"
        ) {
            continue;
        }
        let mut off = 0usize;
        while off + stride <= sec.data.len() {
            if let (Some(name_va), Some(sig_va), Some(fn_va)) = (
                read_ptr(sec, off),
                read_ptr(sec, off + ptr_size),
                read_ptr(sec, off + 2 * ptr_size),
            ) && is_code_va(fn_va)
                && let Some(name) = read_cstr(name_va, 128)
                && is_valid_jni_method_ident(&name)
                && let Some(sig) = read_cstr(sig_va, 256)
                && is_valid_jni_signature(&sig)
            {
                if seen.insert((name.clone(), sig.clone(), fn_va)) {
                    out.push(DynamicJniBinding {
                        name,
                        signature: sig,
                        fn_va,
                    });
                }
                off += stride;
                continue;
            }
            off += ptr_size;
        }
    }
    out
}

/// Collect string literals referenced by Dalvik bytecode (`const-string` / `const-string/jumbo`)
/// along with their call-site VMAs.
pub fn collect_referenced_strings(dex: &DexFile) -> Vec<(usize, String, Vec<u64>)> {
    let mut refs: HashMap<usize, Vec<u64>> = HashMap::new();
    for cls in &dex.classes {
        for m in cls.all_methods() {
            let Some(code) = &m.code else { continue };
            for insn in bytecode::decode(&code.insns) {
                if let bytecode::Operand::String(sidx) = insn.operand {
                    refs.entry(sidx as usize)
                        .or_default()
                        .push(code.code_offset + (insn.pc as u64) * 2);
                }
            }
        }
    }
    let mut out: Vec<(usize, String, Vec<u64>)> = refs
        .into_iter()
        .filter_map(|(idx, xrefs)| {
            let s = dex.strings.get(idx)?;
            if s.is_empty() {
                None
            } else {
                Some((idx, s.clone(), xrefs))
            }
        })
        .collect();
    out.sort_by_key(|(idx, _, _)| *idx);
    out
}

#[cfg(test)]
pub(crate) mod test_builder {
    //! Minimal synthetic DEX v035 builder for unit tests.

    pub fn write_uleb128(out: &mut Vec<u8>, mut v: u32) {
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
    }

    pub fn write_sleb128(out: &mut Vec<u8>, mut v: i32) {
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            let done = (v == 0 && (b & 0x40) == 0) || (v == -1 && (b & 0x40) != 0);
            out.push(if done { b } else { b | 0x80 });
            if done {
                break;
            }
        }
    }

    pub type SynthTry = (u32, u16, Vec<(u32, u32)>, Option<u32>);

    pub struct SynthMethod {
        pub class_idx: u16,
        pub proto_idx: u16,
        pub name_idx: u32,
        pub access_flags: u32,
        pub is_virtual: bool,
        pub registers_size: u16,
        pub ins_size: u16,
        pub outs_size: u16,
        pub insns: Vec<u16>,
        pub tries: Vec<SynthTry>,
        pub param_names: Vec<Option<u32>>,
    }

    pub struct SynthField {
        pub class_idx: u16,
        pub type_idx: u16,
        pub name_idx: u32,
        pub access_flags: u32,
        pub is_static: bool,
    }

    pub struct SynthDex {
        pub strings: Vec<String>,
        pub types: Vec<u32>,
        pub protos: Vec<(u32, u32, Vec<u16>)>,
        pub fields: Vec<SynthField>,
        pub methods: Vec<SynthMethod>,
        pub class_idx: u32,
        pub class_access: u32,
        pub super_idx: u32,
        pub source_file_idx: Option<u32>,
    }

    impl SynthDex {
        pub fn build(&self) -> Vec<u8> {
            let mut buf = vec![0u8; 112];
            buf[0..8].copy_from_slice(b"dex\n035\0");
            buf[36..40].copy_from_slice(&112u32.to_le_bytes()); // header_size
            buf[40..44].copy_from_slice(&0x1234_5678u32.to_le_bytes()); // endian

            let str_ids_off = buf.len() as u32;
            buf.resize(buf.len() + self.strings.len() * 4, 0);

            let type_ids_off = buf.len() as u32;
            for &t in &self.types {
                buf.extend_from_slice(&t.to_le_bytes());
            }

            let proto_ids_off = buf.len() as u32;
            let proto_table_start = buf.len();
            buf.resize(buf.len() + self.protos.len() * 12, 0);

            let field_ids_off = buf.len() as u32;
            for f in &self.fields {
                buf.extend_from_slice(&f.class_idx.to_le_bytes());
                buf.extend_from_slice(&f.type_idx.to_le_bytes());
                buf.extend_from_slice(&f.name_idx.to_le_bytes());
            }

            let method_ids_off = buf.len() as u32;
            for m in &self.methods {
                buf.extend_from_slice(&m.class_idx.to_le_bytes());
                buf.extend_from_slice(&m.proto_idx.to_le_bytes());
                buf.extend_from_slice(&m.name_idx.to_le_bytes());
            }

            let class_defs_off = buf.len() as u32;
            let class_def_pos = buf.len();
            buf.resize(buf.len() + 32, 0);

            // Data section
            let data_off = buf.len() as u32;

            // Write strings & patch string_ids
            for (i, s) in self.strings.iter().enumerate() {
                let off = buf.len() as u32;
                let p = str_ids_off as usize + i * 4;
                buf[p..p + 4].copy_from_slice(&off.to_le_bytes());
                write_uleb128(&mut buf, s.encode_utf16().count() as u32);
                buf.extend_from_slice(s.as_bytes());
                buf.push(0);
            }

            // Write proto param type_lists & patch proto_ids
            for (i, (shorty, ret, params)) in self.protos.iter().enumerate() {
                let params_off = if params.is_empty() {
                    0u32
                } else {
                    while !buf.len().is_multiple_of(4) {
                        buf.push(0);
                    }
                    let o = buf.len() as u32;
                    buf.extend_from_slice(&(params.len() as u32).to_le_bytes());
                    for &pt in params {
                        buf.extend_from_slice(&pt.to_le_bytes());
                    }
                    o
                };
                let p = proto_table_start + i * 12;
                buf[p..p + 4].copy_from_slice(&shorty.to_le_bytes());
                buf[p + 4..p + 8].copy_from_slice(&ret.to_le_bytes());
                buf[p + 8..p + 12].copy_from_slice(&params_off.to_le_bytes());
            }

            // Write code items for methods that have insns
            let mut code_offs: Vec<u32> = Vec::new();
            for m in &self.methods {
                if m.insns.is_empty() {
                    code_offs.push(0);
                    continue;
                }
                let debug_off = if !m.param_names.is_empty() {
                    let doff = buf.len() as u32;
                    write_uleb128(&mut buf, 1); // line_start
                    write_uleb128(&mut buf, m.param_names.len() as u32);
                    for pn in &m.param_names {
                        write_uleb128(&mut buf, pn.map_or(0, |x| x + 1));
                    }
                    buf.push(0x00); // DBG_END_SEQUENCE
                    doff
                } else {
                    0
                };
                while !buf.len().is_multiple_of(4) {
                    buf.push(0);
                }
                let coff = buf.len() as u32;
                code_offs.push(coff);
                buf.extend_from_slice(&m.registers_size.to_le_bytes());
                buf.extend_from_slice(&m.ins_size.to_le_bytes());
                buf.extend_from_slice(&m.outs_size.to_le_bytes());
                buf.extend_from_slice(&(m.tries.len() as u16).to_le_bytes());
                buf.extend_from_slice(&debug_off.to_le_bytes());
                buf.extend_from_slice(&(m.insns.len() as u32).to_le_bytes());
                for &u in &m.insns {
                    buf.extend_from_slice(&u.to_le_bytes());
                }
                if !m.tries.is_empty() {
                    if m.insns.len() % 2 == 1 {
                        buf.extend_from_slice(&0u16.to_le_bytes());
                    }
                    let mut hblob = Vec::new();
                    write_uleb128(&mut hblob, m.tries.len() as u32);
                    let mut hoffs = Vec::new();
                    for (_, _, pairs, catch_all) in &m.tries {
                        hoffs.push(hblob.len() as u16);
                        let sz = if catch_all.is_some() {
                            -(pairs.len() as i32)
                        } else {
                            pairs.len() as i32
                        };
                        write_sleb128(&mut hblob, sz);
                        for &(tidx, addr) in pairs {
                            write_uleb128(&mut hblob, tidx);
                            write_uleb128(&mut hblob, addr);
                        }
                        if let Some(ca) = catch_all {
                            write_uleb128(&mut hblob, *ca);
                        }
                    }
                    for (ti, (start, cnt, _, _)) in m.tries.iter().enumerate() {
                        buf.extend_from_slice(&start.to_le_bytes());
                        buf.extend_from_slice(&cnt.to_le_bytes());
                        buf.extend_from_slice(&hoffs[ti].to_le_bytes());
                    }
                    buf.extend_from_slice(&hblob);
                }
            }

            // Write class_data_item (only fields & methods belonging to self.class_idx)
            let class_data_off = buf.len() as u32;
            let sf: Vec<usize> = self
                .fields
                .iter()
                .enumerate()
                .filter(|(_, f)| f.class_idx as u32 == self.class_idx && f.is_static)
                .map(|(i, _)| i)
                .collect();
            let inf: Vec<usize> = self
                .fields
                .iter()
                .enumerate()
                .filter(|(_, f)| f.class_idx as u32 == self.class_idx && !f.is_static)
                .map(|(i, _)| i)
                .collect();
            let dm: Vec<usize> = self
                .methods
                .iter()
                .enumerate()
                .filter(|(_, m)| m.class_idx as u32 == self.class_idx && !m.is_virtual)
                .map(|(i, _)| i)
                .collect();
            let vm: Vec<usize> = self
                .methods
                .iter()
                .enumerate()
                .filter(|(_, m)| m.class_idx as u32 == self.class_idx && m.is_virtual)
                .map(|(i, _)| i)
                .collect();
            write_uleb128(&mut buf, sf.len() as u32);
            write_uleb128(&mut buf, inf.len() as u32);
            write_uleb128(&mut buf, dm.len() as u32);
            write_uleb128(&mut buf, vm.len() as u32);
            for list in [&sf, &inf] {
                let mut prev = 0usize;
                for &idx in list {
                    write_uleb128(&mut buf, (idx - prev) as u32);
                    write_uleb128(&mut buf, self.fields[idx].access_flags);
                    prev = idx;
                }
            }
            for list in [&dm, &vm] {
                let mut prev = 0usize;
                for &idx in list {
                    write_uleb128(&mut buf, (idx - prev) as u32);
                    write_uleb128(&mut buf, self.methods[idx].access_flags);
                    write_uleb128(&mut buf, code_offs[idx]);
                    prev = idx;
                }
            }

            // Patch class_def
            buf[class_def_pos..class_def_pos + 4].copy_from_slice(&self.class_idx.to_le_bytes());
            buf[class_def_pos + 4..class_def_pos + 8]
                .copy_from_slice(&self.class_access.to_le_bytes());
            buf[class_def_pos + 8..class_def_pos + 12]
                .copy_from_slice(&self.super_idx.to_le_bytes());
            buf[class_def_pos + 16..class_def_pos + 20]
                .copy_from_slice(&self.source_file_idx.unwrap_or(u32::MAX).to_le_bytes());
            buf[class_def_pos + 24..class_def_pos + 28]
                .copy_from_slice(&class_data_off.to_le_bytes());

            // Patch header sizes/offsets
            let file_size = buf.len() as u32;
            let data_size = file_size - data_off;
            buf[32..36].copy_from_slice(&file_size.to_le_bytes());
            buf[56..60].copy_from_slice(&(self.strings.len() as u32).to_le_bytes());
            buf[60..64].copy_from_slice(&str_ids_off.to_le_bytes());
            buf[64..68].copy_from_slice(&(self.types.len() as u32).to_le_bytes());
            buf[68..72].copy_from_slice(&type_ids_off.to_le_bytes());
            buf[72..76].copy_from_slice(&(self.protos.len() as u32).to_le_bytes());
            buf[76..80].copy_from_slice(&proto_ids_off.to_le_bytes());
            buf[80..84].copy_from_slice(&(self.fields.len() as u32).to_le_bytes());
            buf[84..88].copy_from_slice(&field_ids_off.to_le_bytes());
            buf[88..92].copy_from_slice(&(self.methods.len() as u32).to_le_bytes());
            buf[92..96].copy_from_slice(&method_ids_off.to_le_bytes());
            buf[96..100].copy_from_slice(&1u32.to_le_bytes());
            buf[100..104].copy_from_slice(&class_defs_off.to_le_bytes());
            buf[104..108].copy_from_slice(&data_size.to_le_bytes());
            buf[108..112].copy_from_slice(&data_off.to_le_bytes());
            buf
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mutf8_and_descriptors_and_rejects_malformed_dex() {
        assert_eq!(decode_mutf8(b"hello\xC0\x80world\0"), "hello\0world");
        assert_eq!(format_type_desc("Ljava/lang/String;"), "String");
        assert_eq!(format_type_desc("[Lcom/example/Item;"), "com.example.Item[]");
        assert_eq!(format_class_name("[[Landroid/graphics/Rect;"), "android.graphics.Rect[][]");
        assert_eq!(short_class_name("[[Landroid/graphics/Rect;"), "Rect[][]");
        assert_eq!(format_class_name("[I"), "int[]");
        assert_eq!(short_class_name("[I"), "int[]");
        assert_eq!(short_type_name("[[Landroid/os/Bundle;"), "Bundle[][]");
        assert_eq!(type_reg_width("J"), 2);
        assert_eq!(type_reg_width("I"), 1);

        // Malformed / huge counts must return Err or empty safely without panicking/OOM
        assert!(!is_dex_file(b"not a dex"));
        let mut huge = vec![0u8; 112];
        huge[0..8].copy_from_slice(b"dex\n039\0");
        huge[36..40].copy_from_slice(&112u32.to_le_bytes());
        huge[40..44].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        huge[56..60].copy_from_slice(&0xffff_ffffu32.to_le_bytes()); // absurd string_ids_size
        huge[60..64].copy_from_slice(&112u32.to_le_bytes());
        assert!(is_dex_file(&huge));
        let parsed = parse(&huge).expect("bounded parse on truncated huge count");
        assert!(parsed.strings.is_empty());
    }

    #[test]
    fn mangles_jni_names_and_extracts_load_library_and_native_exports() {
        use test_builder::{SynthDex, SynthMethod};

        assert_eq!(
            jni_export_name("Lcom/example/my_app/Bridge;", "compute_hash", None),
            "Java_com_example_my_1app_Bridge_compute_1hash"
        );
        assert_eq!(
            jni_export_name("Lcom/example/Outer$Inner;", "init", None),
            "Java_com_example_Outer_00024Inner_init"
        );
        assert_eq!(
            jni_export_name(
                "Lcom/example/Bridge;",
                "run",
                Some(&["I".to_string(), "Ljava/lang/String;".to_string()])
            ),
            "Java_com_example_Bridge_run__ILjava_lang_String_2"
        );
        assert!(is_valid_jni_signature("([B)[B"));
        assert!(is_valid_jni_signature("(ILjava/lang/String;[[J)V"));
        assert!(is_valid_jni_signature("()Z"));
        assert!(!is_valid_jni_signature("not_a_sig"));
        assert!(!is_valid_jni_signature("(I)"));
        assert!(!is_valid_jni_signature("()X"));

        // Build a synthetic DEX with:
        // - static { System.loadLibrary("crypto"); }
        // - public static native int compute(int x);
        let strings: Vec<String> = [
            "Lcom/example/NativeBridge;",
            "Ljava/lang/Object;",
            "Ljava/lang/System;",
            "Ljava/lang/String;",
            "V",
            "I",
            "VL",
            "II",
            "loadLibrary",
            "<clinit>",
            "compute",
            "crypto",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        // Types: 0=NativeBridge, 1=Object, 2=System, 3=String, 4=V, 5=I
        let types = vec![0, 1, 2, 3, 4, 5];
        // Protos: 0=()V, 1=(String)V, 2=(I)I
        let protos = vec![(4, 4, vec![]), (6, 4, vec![3]), (7, 5, vec![5])];

        // Method 0: System.loadLibrary(String)V (external)
        let ext_load = SynthMethod {
            class_idx: 2,
            proto_idx: 1,
            name_idx: 8,
            access_flags: ACC_PUBLIC | ACC_STATIC,
            is_virtual: false,
            registers_size: 0,
            ins_size: 0,
            outs_size: 0,
            insns: Vec::new(),
            tries: Vec::new(),
            param_names: Vec::new(),
        };
        // Method 1: NativeBridge.<clinit>()V -> const-string v0, "crypto"(11); invoke-static {v0}, method@0; return-void
        let clinit = SynthMethod {
            class_idx: 0,
            proto_idx: 0,
            name_idx: 9,
            access_flags: ACC_STATIC | ACC_CONSTRUCTOR,
            is_virtual: false,
            registers_size: 1,
            ins_size: 0,
            outs_size: 1,
            insns: vec![0x001a, 11, 0x1071, 0, 0x0000, 0x000e],
            tries: Vec::new(),
            param_names: Vec::new(),
        };
        // Method 2: public static native int compute(int)
        let native_compute = SynthMethod {
            class_idx: 0,
            proto_idx: 2,
            name_idx: 10,
            access_flags: ACC_PUBLIC | ACC_STATIC | ACC_NATIVE,
            is_virtual: false,
            registers_size: 0,
            ins_size: 0,
            outs_size: 0,
            insns: Vec::new(),
            tries: Vec::new(),
            param_names: Vec::new(),
        };

        let bytes = SynthDex {
            strings,
            types,
            protos,
            fields: Vec::new(),
            methods: vec![ext_load, clinit, native_compute],
            class_idx: 0,
            class_access: ACC_PUBLIC,
            super_idx: 1,
            source_file_idx: None,
        }
        .build();

        let dex = parse(&bytes).expect("parse jni dex");
        assert_eq!(collect_load_library_names(&dex), vec!["libcrypto.so"]);
        let natives = native_method_jni_exports(&dex);
        assert_eq!(natives.len(), 1);
        assert_eq!(natives[0].1, "Java_com_example_NativeBridge_compute");
    }
}
