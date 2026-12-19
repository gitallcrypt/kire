//! Java / JVM (`.class`) binary parser, bytecode disassembler, and Java decompiler.
//!
//! Parses standard JVMS class files (`0xCAFEBABE`, major version 45+ / Java 1.1+)
//! directly without requiring a JVM.

#![allow(dead_code)]

pub mod bytecode;
pub mod decompile;
pub mod deobf;
pub mod jar;

/// Parsed JVM `.class` file.
#[derive(Clone, Debug)]
pub struct ClassFile {
    pub minor_version: u16,
    pub major_version: u16,
    pub constant_pool: Vec<CpEntry>,
    pub access_flags: u16,
    pub this_class: String,
    pub super_class: Option<String>,
    pub interfaces: Vec<String>,
    pub fields: Vec<FieldInfo>,
    pub methods: Vec<MethodInfo>,
    pub source_file: Option<String>,
    pub signature: Option<String>,
    pub bootstrap_methods: Vec<BootstrapMethod>,
    pub inner_classes: Vec<InnerClassInfo>,
    pub record_components: Vec<RecordComponent>,
    pub annotations: Vec<Annotation>,
}

/// Parsed JVMS §4.7.16 annotation (`RuntimeVisibleAnnotations` / `RuntimeInvisibleAnnotations`).
#[derive(Clone, Debug)]
pub struct Annotation {
    /// Field descriptor of annotation type (e.g. `Ljava/lang/Deprecated;`).
    pub type_desc: String,
    pub elements: Vec<(String, ElementValue)>,
}

#[derive(Clone, Debug)]
pub enum ElementValue {
    Const(String),
    Enum(String, String),
    Class(String),
    Annotation(Annotation),
    Array(Vec<ElementValue>),
}

/// Constant pool entry (1-indexed in JVMS; index 0 and second slots of Long/Double are `Empty`).
#[derive(Clone, Debug)]
pub enum CpEntry {
    Empty,
    Utf8(String),
    Integer(i32),
    Float(f32),
    Long(i64),
    Double(f64),
    Class(u16),
    String(u16),
    Fieldref(u16, u16),
    Methodref(u16, u16),
    InterfaceMethodref(u16, u16),
    NameAndType(u16, u16),
    MethodHandle(u8, u16),
    MethodType(u16),
    Dynamic(u16, u16),
    InvokeDynamic(u16, u16),
    Module(u16),
    Package(u16),
}

#[derive(Clone, Debug)]
pub struct FieldInfo {
    pub access_flags: u16,
    pub name: String,
    pub descriptor: String,
    pub signature: Option<String>,
    pub constant_value: Option<u16>,
    pub annotations: Vec<Annotation>,
}

#[derive(Clone, Debug)]
pub struct MethodInfo {
    pub access_flags: u16,
    pub name: String,
    pub descriptor: String,
    pub signature: Option<String>,
    pub code: Option<CodeAttr>,
    pub exceptions: Vec<String>,
    pub annotations: Vec<Annotation>,
}

#[derive(Clone, Debug)]
pub struct CodeAttr {
    pub max_stack: u16,
    pub max_locals: u16,
    /// File offset of the first bytecode byte inside the `.class` file.
    pub code_offset: u64,
    pub code: Vec<u8>,
    pub exception_table: Vec<ExceptionEntry>,
    pub line_numbers: Vec<(u16, u16)>,
    pub local_vars: Vec<LocalVarEntry>,
    pub local_var_types: Vec<LocalVarEntry>,
}

#[derive(Clone, Debug)]
pub struct ExceptionEntry {
    pub start_pc: u16,
    pub end_pc: u16,
    pub handler_pc: u16,
    /// `None` means `finally` / catch-all (`catch_type == 0`).
    pub catch_type: Option<String>,
}

#[derive(Clone, Debug)]
pub struct LocalVarEntry {
    pub start_pc: u16,
    pub length: u16,
    pub name: String,
    pub descriptor: String,
    pub index: u16,
}

#[derive(Clone, Debug)]
pub struct BootstrapMethod {
    pub method_ref: u16,
    pub args: Vec<u16>,
}

#[derive(Clone, Debug)]
pub struct InnerClassInfo {
    pub inner: String,
    pub outer: Option<String>,
    pub inner_name: Option<String>,
    pub access_flags: u16,
}

#[derive(Clone, Debug)]
pub struct RecordComponent {
    pub name: String,
    pub descriptor: String,
    pub signature: Option<String>,
}

// JVMS access flags
pub const ACC_PUBLIC: u16 = 0x0001;
pub const ACC_PRIVATE: u16 = 0x0002;
pub const ACC_PROTECTED: u16 = 0x0004;
pub const ACC_STATIC: u16 = 0x0008;
pub const ACC_FINAL: u16 = 0x0010;
pub const ACC_SYNCHRONIZED: u16 = 0x0020;
pub const ACC_SUPER: u16 = 0x0020;
pub const ACC_VOLATILE: u16 = 0x0040;
pub const ACC_BRIDGE: u16 = 0x0040;
pub const ACC_TRANSIENT: u16 = 0x0080;
pub const ACC_VARARGS: u16 = 0x0080;
pub const ACC_NATIVE: u16 = 0x0100;
pub const ACC_INTERFACE: u16 = 0x0200;
pub const ACC_ABSTRACT: u16 = 0x0400;
pub const ACC_STRICT: u16 = 0x0800;
pub const ACC_SYNTHETIC: u16 = 0x1000;
pub const ACC_ANNOTATION: u16 = 0x2000;
pub const ACC_ENUM: u16 = 0x4000;
pub const ACC_MODULE: u16 = 0x8000;

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
    fn u8(&mut self) -> Option<u8> {
        let b = *self.data.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }
    fn u16(&mut self) -> Option<u16> {
        let b = self.data.get(self.pos..self.pos + 2)?;
        self.pos += 2;
        Some(u16::from_be_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> Option<u32> {
        let b = self.data.get(self.pos..self.pos + 4)?;
        self.pos += 4;
        Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn i32(&mut self) -> Option<i32> {
        Some(self.u32()? as i32)
    }
    fn i64(&mut self) -> Option<i64> {
        let b = self.data.get(self.pos..self.pos + 8)?;
        self.pos += 8;
        Some(i64::from_be_bytes(b.try_into().ok()?))
    }
    fn slice(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let s = self.data.get(self.pos..end)?;
        self.pos = end;
        Some(s)
    }
}

/// Decode JVMS Modified UTF-8 (standard UTF-8 plus 2-byte `0xC0 0x80` for NUL).
fn decode_mutf8(bytes: &[u8]) -> String {
    if let Ok(s) = std::str::from_utf8(bytes) {
        return s.to_string();
    }
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b < 0x80 {
            out.push(b as char);
            i += 1;
        } else if b == 0xC0 && bytes.get(i + 1) == Some(&0x80) {
            out.push('\0');
            i += 2;
        } else if (b & 0xE0) == 0xC0 && i + 1 < bytes.len() {
            let cp = (((b & 0x1F) as u32) << 6) | ((bytes[i + 1] & 0x3F) as u32);
            out.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
            i += 2;
        } else if (b & 0xF0) == 0xE0 && i + 2 < bytes.len() {
            let cp = (((b & 0x0F) as u32) << 12)
                | (((bytes[i + 1] & 0x3F) as u32) << 6)
                | ((bytes[i + 2] & 0x3F) as u32);
            out.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
            i += 3;
        } else {
            out.push('\u{FFFD}');
            i += 1;
        }
    }
    out
}

/// Returns `true` if `data` starts with a JVM `.class` header (distinguished from
/// Mach-O fat binaries, which also start with `0xCAFEBABE`, by checking `major_version >= 45`).
pub fn is_class_file(data: &[u8]) -> bool {
    if data.len() < 10 || data[0..4] != [0xCA, 0xFE, 0xBA, 0xBE] {
        return false;
    }
    let major = u16::from_be_bytes([data[6], data[7]]);
    (45..=90).contains(&major)
}

/// Parse a JVM `.class` binary. Returns `None` if `data` is not a valid `.class` file.
pub fn parse(data: &[u8]) -> Option<ClassFile> {
    if !is_class_file(data) {
        return None;
    }
    let mut c = Cursor::new(data);
    let magic = c.u32()?;
    if magic != 0xCAFE_BABE {
        return None;
    }
    let minor_version = c.u16()?;
    let major_version = c.u16()?;
    let cp_count = c.u16()? as usize;
    if cp_count < 1 {
        return None;
    }
    let mut cp = vec![CpEntry::Empty; cp_count];
    let mut i = 1usize;
    while i < cp_count {
        let tag = c.u8()?;
        let entry = match tag {
            1 => {
                let len = c.u16()? as usize;
                let s = decode_mutf8(c.slice(len)?);
                CpEntry::Utf8(s)
            }
            3 => CpEntry::Integer(c.i32()?),
            4 => CpEntry::Float(f32::from_bits(c.u32()?)),
            5 => {
                let v = c.i64()?;
                cp[i] = CpEntry::Long(v);
                i += 2;
                continue;
            }
            6 => {
                let v = f64::from_bits(c.i64()? as u64);
                cp[i] = CpEntry::Double(v);
                i += 2;
                continue;
            }
            7 => CpEntry::Class(c.u16()?),
            8 => CpEntry::String(c.u16()?),
            9 => CpEntry::Fieldref(c.u16()?, c.u16()?),
            10 => CpEntry::Methodref(c.u16()?, c.u16()?),
            11 => CpEntry::InterfaceMethodref(c.u16()?, c.u16()?),
            12 => CpEntry::NameAndType(c.u16()?, c.u16()?),
            15 => CpEntry::MethodHandle(c.u8()?, c.u16()?),
            16 => CpEntry::MethodType(c.u16()?),
            17 => CpEntry::Dynamic(c.u16()?, c.u16()?),
            18 => CpEntry::InvokeDynamic(c.u16()?, c.u16()?),
            19 => CpEntry::Module(c.u16()?),
            20 => CpEntry::Package(c.u16()?),
            _ => return None,
        };
        cp[i] = entry;
        i += 1;
    }

    let access_flags = c.u16()?;
    let this_idx = c.u16()?;
    let super_idx = c.u16()?;
    let this_class = cp_class(&cp, this_idx).unwrap_or_else(|| "Unknown".to_string());
    let super_class = if super_idx == 0 {
        None
    } else {
        cp_class(&cp, super_idx)
    };

    let if_count = c.u16()? as usize;
    let mut interfaces = Vec::with_capacity(if_count);
    for _ in 0..if_count {
        let idx = c.u16()?;
        if let Some(name) = cp_class(&cp, idx) {
            interfaces.push(name);
        }
    }

    // Fields
    let field_count = c.u16()? as usize;
    let mut fields = Vec::with_capacity(field_count);
    for _ in 0..field_count {
        let flags = c.u16()?;
        let name = cp_utf8(&cp, c.u16()?).unwrap_or_default().to_string();
        let descriptor = cp_utf8(&cp, c.u16()?).unwrap_or_default().to_string();
        let attr_count = c.u16()? as usize;
        let mut signature = None;
        let mut constant_value = None;
        let mut annotations = Vec::new();
        for _ in 0..attr_count {
            let aname = cp_utf8(&cp, c.u16()?).unwrap_or_default().to_string();
            let alen = c.u32()? as usize;
            let adata = c.slice(alen)?;
            match aname.as_str() {
                "ConstantValue" if adata.len() >= 2 => {
                    constant_value = Some(u16::from_be_bytes([adata[0], adata[1]]));
                }
                "Signature" if adata.len() >= 2 => {
                    let sidx = u16::from_be_bytes([adata[0], adata[1]]);
                    signature = cp_utf8(&cp, sidx).map(str::to_string);
                }
                "RuntimeVisibleAnnotations" | "RuntimeInvisibleAnnotations" => {
                    parse_annotations_attr(adata, &cp, &mut annotations);
                }
                _ => {}
            }
        }
        fields.push(FieldInfo {
            access_flags: flags,
            name,
            descriptor,
            signature,
            constant_value,
            annotations,
        });
    }

    // Methods
    let method_count = c.u16()? as usize;
    let mut methods = Vec::with_capacity(method_count);
    for _ in 0..method_count {
        let flags = c.u16()?;
        let name = cp_utf8(&cp, c.u16()?).unwrap_or_default().to_string();
        let descriptor = cp_utf8(&cp, c.u16()?).unwrap_or_default().to_string();
        let attr_count = c.u16()? as usize;
        let mut signature = None;
        let mut code = None;
        let mut exceptions = Vec::new();
        let mut annotations = Vec::new();
        for _ in 0..attr_count {
            let aname = cp_utf8(&cp, c.u16()?).unwrap_or_default().to_string();
            let alen = c.u32()? as usize;
            let attr_file_off = c.pos as u64;
            let adata = c.slice(alen)?;
            match aname.as_str() {
                "Code" => {
                    code = parse_code_attr(adata, attr_file_off, &cp);
                }
                "Exceptions" => {
                    let mut ec = Cursor::new(adata);
                    if let Some(n) = ec.u16() {
                        for _ in 0..n {
                            if let Some(idx) = ec.u16()
                                && let Some(cn) = cp_class(&cp, idx)
                            {
                                exceptions.push(cn);
                            }
                        }
                    }
                }
                "Signature" if adata.len() >= 2 => {
                    let sidx = u16::from_be_bytes([adata[0], adata[1]]);
                    signature = cp_utf8(&cp, sidx).map(str::to_string);
                }
                "RuntimeVisibleAnnotations" | "RuntimeInvisibleAnnotations" => {
                    parse_annotations_attr(adata, &cp, &mut annotations);
                }
                _ => {}
            }
        }
        methods.push(MethodInfo {
            access_flags: flags,
            name,
            descriptor,
            signature,
            code,
            exceptions,
            annotations,
        });
    }

    // Class attributes
    let attr_count = c.u16()? as usize;
    let mut source_file = None;
    let mut signature = None;
    let mut bootstrap_methods = Vec::new();
    let mut inner_classes = Vec::new();
    let mut record_components = Vec::new();
    let mut annotations = Vec::new();
    for _ in 0..attr_count {
        let aname = cp_utf8(&cp, c.u16()?).unwrap_or_default().to_string();
        let alen = c.u32()? as usize;
        let adata = c.slice(alen)?;
        match aname.as_str() {
            "SourceFile" if adata.len() >= 2 => {
                let sidx = u16::from_be_bytes([adata[0], adata[1]]);
                source_file = cp_utf8(&cp, sidx).map(str::to_string);
            }
            "Signature" if adata.len() >= 2 => {
                let sidx = u16::from_be_bytes([adata[0], adata[1]]);
                signature = cp_utf8(&cp, sidx).map(str::to_string);
            }
            "BootstrapMethods" => {
                let mut bc = Cursor::new(adata);
                if let Some(n) = bc.u16() {
                    for _ in 0..n {
                        let Some(mref) = bc.u16() else { break };
                        let Some(argc) = bc.u16() else { break };
                        let mut args = Vec::with_capacity(argc as usize);
                        for _ in 0..argc {
                            if let Some(a) = bc.u16() {
                                args.push(a);
                            }
                        }
                        bootstrap_methods.push(BootstrapMethod {
                            method_ref: mref,
                            args,
                        });
                    }
                }
            }
            "InnerClasses" => {
                let mut ic = Cursor::new(adata);
                if let Some(n) = ic.u16() {
                    for _ in 0..n {
                        let (Some(ii), Some(oi), Some(ni), Some(fl)) =
                            (ic.u16(), ic.u16(), ic.u16(), ic.u16())
                        else {
                            break;
                        };
                        if let Some(inner) = cp_class(&cp, ii) {
                            inner_classes.push(InnerClassInfo {
                                inner,
                                outer: if oi == 0 { None } else { cp_class(&cp, oi) },
                                inner_name: if ni == 0 {
                                    None
                                } else {
                                    cp_utf8(&cp, ni).map(str::to_string)
                                },
                                access_flags: fl,
                            });
                        }
                    }
                }
            }
            "Record" => {
                let mut rc = Cursor::new(adata);
                if let Some(n) = rc.u16() {
                    for _ in 0..n {
                        let (Some(ni), Some(di), Some(ac)) = (rc.u16(), rc.u16(), rc.u16()) else {
                            break;
                        };
                        let name = cp_utf8(&cp, ni).unwrap_or_default().to_string();
                        let descriptor = cp_utf8(&cp, di).unwrap_or_default().to_string();
                        let mut sig = None;
                        for _ in 0..ac {
                            let Some(ani) = rc.u16() else { break };
                            let Some(al) = rc.u32() else { break };
                            let Some(ad) = rc.slice(al as usize) else { break };
                            if cp_utf8(&cp, ani) == Some("Signature") && ad.len() >= 2 {
                                let si = u16::from_be_bytes([ad[0], ad[1]]);
                                sig = cp_utf8(&cp, si).map(str::to_string);
                            }
                        }
                        record_components.push(RecordComponent {
                            name,
                            descriptor,
                            signature: sig,
                        });
                    }
                }
            }
            "RuntimeVisibleAnnotations" | "RuntimeInvisibleAnnotations" => {
                parse_annotations_attr(adata, &cp, &mut annotations);
            }
            _ => {}
        }
    }

    Some(ClassFile {
        minor_version,
        major_version,
        constant_pool: cp,
        access_flags,
        this_class,
        super_class,
        interfaces,
        fields,
        methods,
        source_file,
        signature,
        bootstrap_methods,
        inner_classes,
        record_components,
        annotations,
    })
}

fn parse_code_attr(adata: &[u8], attr_file_off: u64, cp: &[CpEntry]) -> Option<CodeAttr> {
    let mut c = Cursor::new(adata);
    let max_stack = c.u16()?;
    let max_locals = c.u16()?;
    let code_len = c.u32()? as usize;
    let code_offset = attr_file_off + c.pos as u64;
    let code = c.slice(code_len)?.to_vec();

    let ex_count = c.u16()? as usize;
    let mut exception_table = Vec::with_capacity(ex_count);
    for _ in 0..ex_count {
        let start_pc = c.u16()?;
        let end_pc = c.u16()?;
        let handler_pc = c.u16()?;
        let catch_idx = c.u16()?;
        let catch_type = if catch_idx == 0 {
            None
        } else {
            cp_class(cp, catch_idx)
        };
        exception_table.push(ExceptionEntry {
            start_pc,
            end_pc,
            handler_pc,
            catch_type,
        });
    }

    let sub_count = c.u16()? as usize;
    let mut line_numbers = Vec::new();
    let mut local_vars = Vec::new();
    let mut local_var_types = Vec::new();
    for _ in 0..sub_count {
        let aname = cp_utf8(cp, c.u16()?).unwrap_or_default();
        let alen = c.u32()? as usize;
        let sub = c.slice(alen)?;
        match aname {
            "LineNumberTable" => {
                let mut sc = Cursor::new(sub);
                if let Some(n) = sc.u16() {
                    for _ in 0..n {
                        if let (Some(pc), Some(line)) = (sc.u16(), sc.u16()) {
                            line_numbers.push((pc, line));
                        }
                    }
                }
            }
            "LocalVariableTable" => {
                let mut sc = Cursor::new(sub);
                if let Some(n) = sc.u16() {
                    for _ in 0..n {
                        if let (Some(start_pc), Some(length), Some(ni), Some(di), Some(index)) =
                            (sc.u16(), sc.u16(), sc.u16(), sc.u16(), sc.u16())
                        {
                            local_vars.push(LocalVarEntry {
                                start_pc,
                                length,
                                name: cp_utf8(cp, ni).unwrap_or_default().to_string(),
                                descriptor: cp_utf8(cp, di).unwrap_or_default().to_string(),
                                index,
                            });
                        }
                    }
                }
            }
            "LocalVariableTypeTable" => {
                let mut sc = Cursor::new(sub);
                if let Some(n) = sc.u16() {
                    for _ in 0..n {
                        if let (Some(start_pc), Some(length), Some(ni), Some(si), Some(index)) =
                            (sc.u16(), sc.u16(), sc.u16(), sc.u16(), sc.u16())
                        {
                            local_var_types.push(LocalVarEntry {
                                start_pc,
                                length,
                                name: cp_utf8(cp, ni).unwrap_or_default().to_string(),
                                descriptor: cp_utf8(cp, si).unwrap_or_default().to_string(),
                                index,
                            });
                        }
                    }
                }
            }
            _ => {}
        }
    }

    Some(CodeAttr {
        max_stack,
        max_locals,
        code_offset,
        code,
        exception_table,
        line_numbers,
        local_vars,
        local_var_types,
    })
}

fn parse_annotations_attr(data: &[u8], cp: &[CpEntry], out: &mut Vec<Annotation>) {
    let mut c = Cursor::new(data);
    let Some(n) = c.u16() else { return };
    for _ in 0..n {
        if let Some(ann) = parse_annotation(&mut c, cp, 0) {
            out.push(ann);
        } else {
            break;
        }
    }
}

fn parse_annotation(c: &mut Cursor<'_>, cp: &[CpEntry], depth: usize) -> Option<Annotation> {
    if depth > 8 {
        return None;
    }
    let type_idx = c.u16()?;
    let type_desc = cp_utf8(cp, type_idx)?.to_string();
    let num_pairs = c.u16()? as usize;
    let mut elements = Vec::with_capacity(num_pairs);
    for _ in 0..num_pairs {
        let name_idx = c.u16()?;
        let name = cp_utf8(cp, name_idx)?.to_string();
        let val = parse_element_value(c, cp, depth + 1)?;
        elements.push((name, val));
    }
    Some(Annotation {
        type_desc,
        elements,
    })
}

fn parse_element_value(c: &mut Cursor<'_>, cp: &[CpEntry], depth: usize) -> Option<ElementValue> {
    if depth > 12 {
        return None;
    }
    let tag = c.u8()?;
    match tag {
        b'B' | b'C' | b'D' | b'F' | b'I' | b'J' | b'S' | b'Z' | b's' => {
            let idx = c.u16()?;
            let s = match (tag, cp.get(idx as usize)?) {
                (b'Z', CpEntry::Integer(v)) => if *v != 0 { "true".into() } else { "false".into() },
                (b'C', CpEntry::Integer(v)) => {
                    if (32..=126).contains(v) {
                        format!("'{}'", *v as u8 as char)
                    } else {
                        format!("(char) {v}")
                    }
                }
                (b'B' | b'I' | b'S', CpEntry::Integer(v)) => v.to_string(),
                (b'J', CpEntry::Long(v)) => format!("{v}L"),
                (b'F', CpEntry::Float(v)) => format!("{v}f"),
                (b'D', CpEntry::Double(v)) => format!("{v}"),
                (b's', CpEntry::Utf8(u)) => quote_java_string(u),
                _ => "null".into(),
            };
            Some(ElementValue::Const(s))
        }
        b'e' => {
            let type_idx = c.u16()?;
            let const_idx = c.u16()?;
            let ty = parse_field_type(cp_utf8(cp, type_idx)?).0;
            let cname = cp_utf8(cp, const_idx)?.to_string();
            Some(ElementValue::Enum(ty, cname))
        }
        b'c' => {
            let idx = c.u16()?;
            let desc = cp_utf8(cp, idx)?;
            let ty = if desc == "V" {
                "void".into()
            } else {
                parse_field_type(desc).0
            };
            Some(ElementValue::Class(ty))
        }
        b'@' => Some(ElementValue::Annotation(parse_annotation(c, cp, depth + 1)?)),
        b'[' => {
            let n = c.u16()? as usize;
            let mut items = Vec::with_capacity(n);
            for _ in 0..n {
                items.push(parse_element_value(c, cp, depth + 1)?);
            }
            Some(ElementValue::Array(items))
        }
        _ => None,
    }
}

/// Format a parsed `Annotation` as valid Java syntax (e.g. `@Deprecated`, `@SerializedName("id")`).
pub fn format_annotation(ann: &Annotation) -> String {
    let ty = parse_field_type(&ann.type_desc).0;
    if ann.elements.is_empty() {
        return format!("@{ty}");
    }
    if ann.elements.len() == 1 && ann.elements[0].0 == "value" {
        return format!("@{ty}({})", format_element_value(&ann.elements[0].1));
    }
    let pairs: Vec<String> = ann
        .elements
        .iter()
        .map(|(k, v)| format!("{k} = {}", format_element_value(v)))
        .collect();
    format!("@{ty}({})", pairs.join(", "))
}

fn format_element_value(ev: &ElementValue) -> String {
    match ev {
        ElementValue::Const(s) => s.clone(),
        ElementValue::Enum(ty, c) => format!("{ty}.{c}"),
        ElementValue::Class(ty) => format!("{ty}.class"),
        ElementValue::Annotation(a) => format_annotation(a),
        ElementValue::Array(items) => {
            if items.len() == 1 {
                format_element_value(&items[0])
            } else {
                let inner: Vec<String> = items.iter().map(format_element_value).collect();
                format!("{{{}}}", inner.join(", "))
            }
        }
    }
}

pub fn cp_utf8(cp: &[CpEntry], idx: u16) -> Option<&str> {
    match cp.get(idx as usize)? {
        CpEntry::Utf8(s) => Some(s.as_str()),
        _ => None,
    }
}

pub fn cp_class(cp: &[CpEntry], idx: u16) -> Option<String> {
    match cp.get(idx as usize)? {
        CpEntry::Class(ni) => cp_utf8(cp, *ni).map(str::to_string),
        _ => None,
    }
}

pub fn cp_name_and_type(cp: &[CpEntry], idx: u16) -> Option<(&str, &str)> {
    match cp.get(idx as usize)? {
        CpEntry::NameAndType(ni, di) => Some((cp_utf8(cp, *ni)?, cp_utf8(cp, *di)?)),
        _ => None,
    }
}

/// Resolve a `Fieldref`, `Methodref`, or `InterfaceMethodref` into `(owner, name, descriptor)`.
pub fn cp_member_ref(cp: &[CpEntry], idx: u16) -> Option<(String, String, String)> {
    let (ci, nti) = match cp.get(idx as usize)? {
        CpEntry::Fieldref(c, nt)
        | CpEntry::Methodref(c, nt)
        | CpEntry::InterfaceMethodref(c, nt) => (*c, *nt),
        _ => return None,
    };
    let owner = cp_class(cp, ci)?;
    let (name, desc) = cp_name_and_type(cp, nti)?;
    Some((owner, name.to_string(), desc.to_string()))
}

impl ClassFile {
    /// Human-readable Java release for `major_version` (e.g. `Java 17`).
    pub fn java_version(&self) -> String {
        match self.major_version {
            45 => "Java 1.1".into(),
            46 => "Java 1.2".into(),
            47 => "Java 1.3".into(),
            48 => "Java 1.4".into(),
            49 => "Java 5".into(),
            50 => "Java 6".into(),
            51 => "Java 7".into(),
            52 => "Java 8".into(),
            v if v >= 53 => format!("Java {}", v - 44),
            v => format!("classfile v{v}"),
        }
    }

    /// Package and simple class name (e.g. `("com.example", "App")`).
    pub fn package_and_simple_name(&self) -> (Option<String>, String) {
        if let Some((pkg, simple)) = self.this_class.rsplit_once('/') {
            (Some(pkg.replace('/', ".")), simple.to_string())
        } else {
            (None, self.this_class.clone())
        }
    }

    /// Format a constant-pool entry for disassembly comments or Java literals.
    pub fn format_cp_comment(&self, idx: u16) -> String {
        match self.constant_pool.get(idx as usize) {
            Some(CpEntry::Integer(v)) => format!("int {v}"),
            Some(CpEntry::Float(v)) => format!("float {v}f"),
            Some(CpEntry::Long(v)) => format!("long {v}L"),
            Some(CpEntry::Double(v)) => format!("double {v}d"),
            Some(CpEntry::String(si)) => {
                let s = cp_utf8(&self.constant_pool, *si).unwrap_or("");
                format!("String {}", quote_java_string(s))
            }
            Some(CpEntry::Class(ni)) => {
                let n = cp_utf8(&self.constant_pool, *ni).unwrap_or("?");
                format!("class {n}")
            }
            Some(CpEntry::Fieldref(..)) => {
                if let Some((o, n, d)) = cp_member_ref(&self.constant_pool, idx) {
                    format!("Field {o}.{n}:{d}")
                } else {
                    format!("#{idx}")
                }
            }
            Some(CpEntry::Methodref(..)) => {
                if let Some((o, n, d)) = cp_member_ref(&self.constant_pool, idx) {
                    format!("Method {o}.{n}:{d}")
                } else {
                    format!("#{idx}")
                }
            }
            Some(CpEntry::InterfaceMethodref(..)) => {
                if let Some((o, n, d)) = cp_member_ref(&self.constant_pool, idx) {
                    format!("InterfaceMethod {o}.{n}:{d}")
                } else {
                    format!("#{idx}")
                }
            }
            Some(CpEntry::InvokeDynamic(bsm, nti)) => {
                if let Some((n, d)) = cp_name_and_type(&self.constant_pool, *nti) {
                    format!("InvokeDynamic #{bsm}:{n}:{d}")
                } else {
                    format!("InvokeDynamic #{bsm}:#{nti}")
                }
            }
            Some(CpEntry::MethodType(di)) => {
                let d = cp_utf8(&self.constant_pool, *di).unwrap_or("?");
                format!("MethodType {d}")
            }
            _ => format!("#{idx}"),
        }
    }

    /// Format a constant-pool entry as a Java expression literal.
    pub fn format_cp_literal(&self, idx: u16) -> String {
        match self.constant_pool.get(idx as usize) {
            Some(CpEntry::Integer(v)) => v.to_string(),
            Some(CpEntry::Float(v)) => format!("{v}f"),
            Some(CpEntry::Long(v)) => format!("{v}L"),
            Some(CpEntry::Double(v)) => {
                let s = format!("{v}");
                if s.contains('.') || s.contains('e') || s.contains('E') {
                    s
                } else {
                    format!("{s}.0")
                }
            }
            Some(CpEntry::String(si)) => {
                let s = cp_utf8(&self.constant_pool, *si).unwrap_or("");
                quote_java_string(s)
            }
            Some(CpEntry::Class(ni)) => {
                let n = cp_utf8(&self.constant_pool, *ni).unwrap_or("Object");
                format!("{}.class", short_class_name(n))
            }
            _ => format!("/* cp#{idx} */"),
        }
    }
}

/// Convert an internal JVM class name (`java/lang/String`) to a readable Java name (`String` for
/// `java/lang/*`, otherwise `pkg.Class` or simple name).
pub fn short_class_name(internal: &str) -> String {
    if internal.starts_with('[') {
        return parse_field_type(internal).0;
    }
    if let Some(rest) = internal.strip_prefix("java/lang/")
        && !rest.contains('/')
    {
        return rest.replace('$', ".");
    }
    internal.replace(['/', '$'], ".")
}

/// Parse one JVM field descriptor (`I`, `Ljava/lang/String;`, `[B`) into `(java_type, rest)`.
pub fn parse_field_type(desc: &str) -> (String, &str) {
    let bytes = desc.as_bytes();
    if bytes.is_empty() {
        return ("void".into(), "");
    }
    match bytes[0] {
        b'B' => ("byte".into(), &desc[1..]),
        b'C' => ("char".into(), &desc[1..]),
        b'D' => ("double".into(), &desc[1..]),
        b'F' => ("float".into(), &desc[1..]),
        b'I' => ("int".into(), &desc[1..]),
        b'J' => ("long".into(), &desc[1..]),
        b'S' => ("short".into(), &desc[1..]),
        b'Z' => ("boolean".into(), &desc[1..]),
        b'V' => ("void".into(), &desc[1..]),
        b'L' => {
            if let Some(semi) = desc.find(';') {
                let inner = &desc[1..semi];
                (short_class_name(inner), &desc[semi + 1..])
            } else {
                (short_class_name(&desc[1..]), "")
            }
        }
        b'[' => {
            let (elem, rest) = parse_field_type(&desc[1..]);
            (format!("{elem}[]"), rest)
        }
        _ => (desc.to_string(), ""),
    }
}

/// Parse a JVM method descriptor `(ILjava/lang/String;)Z` into `(param_types, return_type)`.
pub fn parse_method_descriptor(desc: &str) -> (Vec<String>, String) {
    let mut params = Vec::new();
    let Some(rest) = desc.strip_prefix('(') else {
        return (params, "void".into());
    };
    let mut cur = rest;
    while !cur.is_empty() && !cur.starts_with(')') {
        let (ty, next) = parse_field_type(cur);
        params.push(ty);
        if next.len() == cur.len() {
            break;
        }
        cur = next;
    }
    let ret_str = cur.strip_prefix(')').unwrap_or("");
    let (ret, _) = parse_field_type(ret_str);
    (params, ret)
}

/// Number of JVM local variable slots occupied by a field descriptor (`long`/`double` take 2).
pub fn descriptor_slots(desc: &str) -> u16 {
    if matches!(desc.as_bytes().first(), Some(b'J' | b'D')) {
        2
    } else {
        1
    }
}

/// Number of JVM local variable slots occupied by a Java type name (`long`/`double` take 2).
pub fn java_type_slots(ty: &str) -> u16 {
    if matches!(ty, "long" | "double") { 2 } else { 1 }
}

pub fn quote_java_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn format_class_modifiers(flags: u16) -> String {
    let mut parts = Vec::new();
    if flags & ACC_PUBLIC != 0 {
        parts.push("public");
    }
    if flags & ACC_PRIVATE != 0 {
        parts.push("private");
    }
    if flags & ACC_PROTECTED != 0 {
        parts.push("protected");
    }
    if flags & ACC_STATIC != 0 {
        parts.push("static");
    }
    if flags & ACC_FINAL != 0 && flags & ACC_ENUM == 0 {
        parts.push("final");
    }
    if flags & ACC_ABSTRACT != 0 && flags & ACC_INTERFACE == 0 {
        parts.push("abstract");
    }
    if flags & ACC_ANNOTATION != 0 {
        parts.push("@interface");
    } else if flags & ACC_INTERFACE != 0 {
        parts.push("interface");
    } else if flags & ACC_ENUM != 0 {
        parts.push("enum");
    } else {
        parts.push("class");
    }
    parts.join(" ")
}

pub fn format_member_modifiers(flags: u16, is_method: bool) -> String {
    let mut parts = Vec::new();
    if flags & ACC_PUBLIC != 0 {
        parts.push("public");
    } else if flags & ACC_PRIVATE != 0 {
        parts.push("private");
    } else if flags & ACC_PROTECTED != 0 {
        parts.push("protected");
    }
    if flags & ACC_STATIC != 0 {
        parts.push("static");
    }
    if flags & ACC_FINAL != 0 {
        parts.push("final");
    }
    if is_method {
        if flags & ACC_ABSTRACT != 0 {
            parts.push("abstract");
        }
        if flags & ACC_SYNCHRONIZED != 0 {
            parts.push("synchronized");
        }
        if flags & ACC_NATIVE != 0 {
            parts.push("native");
        }
    } else {
        if flags & ACC_VOLATILE != 0 {
            parts.push("volatile");
        }
        if flags & ACC_TRANSIENT != 0 {
            parts.push("transient");
        }
    }
    parts.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal valid `.class` file in memory for testing parser,
    /// bytecode disassembler, decompiler, and `Obj::parse`.
    fn build_sample_class() -> Vec<u8> {
        let mut b = Vec::new();
        let push_u16 = |v: &mut Vec<u8>, x: u16| v.extend_from_slice(&x.to_be_bytes());
        let push_u32 = |v: &mut Vec<u8>, x: u32| v.extend_from_slice(&x.to_be_bytes());
        let push_utf8 = |v: &mut Vec<u8>, s: &str| {
            v.push(1);
            push_u16(v, s.len() as u16);
            v.extend_from_slice(s.as_bytes());
        };

        // Magic + minor 0 + major 61 (Java 17)
        push_u32(&mut b, 0xCAFE_BABE);
        push_u16(&mut b, 0);
        push_u16(&mut b, 61);

        // Constant pool: 12 entries (indices 1..=11)
        push_u16(&mut b, 12);
        // #1 Utf8 "com/example/Calc"
        push_utf8(&mut b, "com/example/Calc");
        // #2 Class #1
        b.push(7);
        push_u16(&mut b, 1);
        // #3 Utf8 "java/lang/Object"
        push_utf8(&mut b, "java/lang/Object");
        // #4 Class #3
        b.push(7);
        push_u16(&mut b, 3);
        // #5 Utf8 "Code"
        push_utf8(&mut b, "Code");
        // #6 Utf8 "sumUpTo"
        push_utf8(&mut b, "sumUpTo");
        // #7 Utf8 "(I)I"
        push_utf8(&mut b, "(I)I");
        // #8 Utf8 "VERSION"
        push_utf8(&mut b, "VERSION");
        // #9 Utf8 "I"
        push_utf8(&mut b, "I");
        // #10 Utf8 "ConstantValue"
        push_utf8(&mut b, "ConstantValue");
        // #11 Integer 42
        b.push(3);
        push_u32(&mut b, 42);

        // access_flags: public super
        push_u16(&mut b, ACC_PUBLIC | ACC_SUPER);
        // this_class = #2, super_class = #4, interfaces_count = 0
        push_u16(&mut b, 2);
        push_u16(&mut b, 4);
        push_u16(&mut b, 0);

        // 1 field: `public static final int VERSION = 42;`
        push_u16(&mut b, 1);
        push_u16(&mut b, ACC_PUBLIC | ACC_STATIC | ACC_FINAL);
        push_u16(&mut b, 8); // "VERSION"
        push_u16(&mut b, 9); // "I"
        push_u16(&mut b, 1); // 1 attr: ConstantValue
        push_u16(&mut b, 10);
        push_u32(&mut b, 2);
        push_u16(&mut b, 11); // Integer 42

        // 1 method: `public static int sumUpTo(int arg0)`
        //   int sum = 0;         // slot 1
        //   int i = 0;           // slot 2
        //   while (i < arg0) {
        //       sum = sum + i;
        //       i++;
        //   }
        //   return sum;
        let code: &[u8] = &[
            0x03, // 0: iconst_0
            0x3c, // 1: istore_1  (sum = 0)
            0x03, // 2: iconst_0
            0x3d, // 3: istore_2  (i = 0)
            0x1c, // 4: iload_2   (loop header)
            0x1a, // 5: iload_0
            0xa2, 0x00, 0x0c, // 6: if_icmpge 18 (exit)
            0x1b, // 9: iload_1
            0x1c, // 10: iload_2
            0x60, // 11: iadd
            0x3c, // 12: istore_1
            0x84, 0x02, 0x01, // 13: iinc 2, 1
            0xa7, 0xff, 0xf4, // 16: goto 4 (-12)
            0x1b, // 19? wait: 6 + 12 = 18! Let's check: 16..19 is 3 bytes, so 19 is iload_1!
        ];
        // Recompute exact branch offset: 6 + 13 = 19, 16 - 12 = 4.
        let mut code_vec = code.to_vec();
        code_vec[7] = 0x00;
        code_vec[8] = 13; // 6 + 13 = 19
        code_vec.push(0xac); // 20: ireturn

        push_u16(&mut b, 1); // 1 method
        push_u16(&mut b, ACC_PUBLIC | ACC_STATIC);
        push_u16(&mut b, 6); // "sumUpTo"
        push_u16(&mut b, 7); // "(I)I"
        push_u16(&mut b, 1); // 1 attr: Code
        push_u16(&mut b, 5); // "Code"
        let code_attr_len = 2 + 2 + 4 + code_vec.len() + 2 + 2;
        push_u32(&mut b, code_attr_len as u32);
        push_u16(&mut b, 2); // max_stack
        push_u16(&mut b, 3); // max_locals
        push_u32(&mut b, code_vec.len() as u32);
        b.extend_from_slice(&code_vec);
        push_u16(&mut b, 0); // exception_table_length
        push_u16(&mut b, 0); // attributes_count

        // Class attributes_count = 0
        push_u16(&mut b, 0);
        b
    }

    #[test]
    fn parse_disasm_and_decompile_jvm_class() {
        let bytes = build_sample_class();
        assert!(is_class_file(&bytes));
        // Mach-O fat binary (`nfat_arch = 2`) must not be misidentified as `.class`.
        assert!(!is_class_file(&[0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 2, 0, 0]));

        let cf = parse(&bytes).expect("valid .class");
        assert_eq!(cf.this_class, "com/example/Calc");
        assert_eq!(cf.java_version(), "Java 17");
        assert_eq!(cf.fields.len(), 1);
        assert_eq!(cf.methods.len(), 1);

        let disasm = bytecode::format_class_disasm(&cf);
        assert!(disasm.contains("if_icmpge"), "{disasm}");
        assert!(disasm.contains("iinc"), "{disasm}");
        assert!(disasm.contains("ireturn"), "{disasm}");

        let java = decompile::decompile_class(&cf);
        assert!(java.contains("package com.example;"), "{java}");
        assert!(java.contains("public class Calc"), "{java}");
        assert!(java.contains("public static final int VERSION = 42;"), "{java}");
        assert!(java.contains("public static int sumUpTo(int n)"), "{java}");
        assert!(java.contains("for (int n3 = 0; n3 < n; n3++)"), "{java}");
        assert!(java.contains("n2 += n3;"), "{java}");
        assert!(java.contains("return n2;"), "{java}");

        // End-to-end Obj::parse + functions::find
        let obj = crate::model::Obj::parse("Calc.class", &bytes).expect("Obj::parse");
        assert_eq!(obj.format_name, "jvm-class");
        let funcs = crate::functions::find(&obj, false, None);
        assert_eq!(funcs.list.len(), 1);
        assert_eq!(funcs.list[0].name.as_deref(), Some("Calc.sumUpTo"));
    }
}
