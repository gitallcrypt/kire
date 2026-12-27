//! ECMA-335 (.NET / CLR) metadata parser, CIL disassembler, and C# decompiler.
//!
//! Parses the CLI header (`IMAGE_COR20_HEADER`), BSJB metadata root, heaps
//! (`#Strings`, `#US`, `#Blob`, `#GUID`), and metadata tables (`#~`/`#-`)
//! directly from PE files with zero external .NET dependencies.

#![allow(dead_code)]

pub mod bundle;
pub mod cil;
pub mod decompile;
pub mod deobf;
pub mod pdb;
pub mod sig;

use std::collections::HashMap;

use object::LittleEndian as LE;
use object::pe;
use object::read::pe::ImageOptionalHeader;

use crate::model::Obj;
use sig::{MethodSig, TypeSig};

/// An ECMA-335 metadata token: top byte is the table ID, low 24 bits are the
/// 1-based row index (or `#US` heap offset when `table == 0x70`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct Token(pub u32);

impl Token {
    pub const fn new(table: u8, row: u32) -> Self {
        Self(((table as u32) << 24) | (row & 0x00FF_FFFF))
    }

    pub const fn table(self) -> u8 {
        (self.0 >> 24) as u8
    }

    pub const fn row(self) -> u32 {
        self.0 & 0x00FF_FFFF
    }

    pub const fn is_null(self) -> bool {
        self.row() == 0
    }
}

/// CLI header flags (`COR20_FLAGS`).
pub const COMIMAGE_FLAGS_ILONLY: u32 = 0x0000_0001;
pub const COMIMAGE_FLAGS_32BITREQUIRED: u32 = 0x0000_0002;
pub const COMIMAGE_FLAGS_STRONGNAMESIGNED: u32 = 0x0000_0008;
pub const COMIMAGE_FLAGS_NATIVE_ENTRYPOINT: u32 = 0x0000_0010;
pub const COMIMAGE_FLAGS_32BITPREFERRED: u32 = 0x0002_0000;

/// Metadata table IDs (ECMA-335 II.22).
pub const TBL_MODULE: u8 = 0x00;
pub const TBL_TYPE_REF: u8 = 0x01;
pub const TBL_TYPE_DEF: u8 = 0x02;
pub const TBL_FIELD: u8 = 0x04;
pub const TBL_METHOD_DEF: u8 = 0x06;
pub const TBL_PARAM: u8 = 0x08;
pub const TBL_INTERFACE_IMPL: u8 = 0x09;
pub const TBL_MEMBER_REF: u8 = 0x0A;
pub const TBL_CONSTANT: u8 = 0x0B;
pub const TBL_CUSTOM_ATTR: u8 = 0x0C;
pub const TBL_FIELD_MARSHAL: u8 = 0x0D;
pub const TBL_DECL_SECURITY: u8 = 0x0E;
pub const TBL_CLASS_LAYOUT: u8 = 0x0F;
pub const TBL_FIELD_LAYOUT: u8 = 0x10;
pub const TBL_STAND_ALONE_SIG: u8 = 0x11;
pub const TBL_EVENT_MAP: u8 = 0x12;
pub const TBL_EVENT: u8 = 0x14;
pub const TBL_PROPERTY_MAP: u8 = 0x15;
pub const TBL_PROPERTY: u8 = 0x17;
pub const TBL_METHOD_SEMANTICS: u8 = 0x18;
pub const TBL_METHOD_IMPL: u8 = 0x19;
pub const TBL_MODULE_REF: u8 = 0x1A;
pub const TBL_TYPE_SPEC: u8 = 0x1B;
pub const TBL_IMPL_MAP: u8 = 0x1C;
pub const TBL_FIELD_RVA: u8 = 0x1D;
pub const TBL_ASSEMBLY: u8 = 0x20;
pub const TBL_ASSEMBLY_REF: u8 = 0x23;
pub const TBL_FILE: u8 = 0x26;
pub const TBL_EXPORTED_TYPE: u8 = 0x27;
pub const TBL_MANIFEST_RESOURCE: u8 = 0x28;
pub const TBL_NESTED_CLASS: u8 = 0x29;
pub const TBL_GENERIC_PARAM: u8 = 0x2A;
pub const TBL_METHOD_SPEC: u8 = 0x2B;
pub const TBL_GENERIC_PARAM_CONSTRAINT: u8 = 0x2C;

/// `TypeAttributes` bitmasks (ECMA-335 II.23.1.15).
pub const TD_VISIBILITY_MASK: u32 = 0x0000_0007;
pub const TD_PUBLIC: u32 = 0x0000_0001;
pub const TD_NESTED_PUBLIC: u32 = 0x0000_0002;
pub const TD_NESTED_PRIVATE: u32 = 0x0000_0003;
pub const TD_NESTED_FAMILY: u32 = 0x0000_0004;
pub const TD_NESTED_ASSEMBLY: u32 = 0x0000_0005;
pub const TD_NESTED_FAM_OR_ASSEM: u32 = 0x0000_0007;
pub const TD_INTERFACE: u32 = 0x0000_0020;
pub const TD_ABSTRACT: u32 = 0x0000_0080;
pub const TD_SEALED: u32 = 0x0000_0100;

/// `MethodAttributes` bitmasks (ECMA-335 II.23.1.10).
pub const MD_ACCESS_MASK: u16 = 0x0007;
pub const MD_PRIVATE: u16 = 0x0001;
pub const MD_FAM_AND_ASSEM: u16 = 0x0002;
pub const MD_ASSEM: u16 = 0x0003;
pub const MD_FAMILY: u16 = 0x0004;
pub const MD_FAM_OR_ASSEM: u16 = 0x0005;
pub const MD_PUBLIC: u16 = 0x0006;
pub const MD_STATIC: u16 = 0x0010;
pub const MD_FINAL: u16 = 0x0020;
pub const MD_VIRTUAL: u16 = 0x0040;
pub const MD_ABSTRACT: u16 = 0x0400;
pub const MD_SPECIAL_NAME: u16 = 0x0800;
pub const MD_PINVOKE_IMPL: u16 = 0x2000;

/// `FieldAttributes` bitmasks (ECMA-335 II.23.1.5).
pub const FD_ACCESS_MASK: u16 = 0x0007;
pub const FD_PRIVATE: u16 = 0x0001;
pub const FD_ASSEM: u16 = 0x0003;
pub const FD_FAMILY: u16 = 0x0004;
pub const FD_FAM_OR_ASSEM: u16 = 0x0005;
pub const FD_PUBLIC: u16 = 0x0006;
pub const FD_STATIC: u16 = 0x0010;
pub const FD_INIT_ONLY: u16 = 0x0020;
pub const FD_LITERAL: u16 = 0x0040;

#[derive(Clone, Debug)]
pub struct AssemblyInfo {
    pub name: String,
    pub version: (u16, u16, u16, u16),
    pub culture: String,
}

#[derive(Clone, Debug)]
pub struct AssemblyRef {
    pub name: String,
    pub version: (u16, u16, u16, u16),
    pub culture: String,
}

#[derive(Clone, Debug)]
pub struct TypeRef {
    pub resolution_scope: Token,
    pub name: String,
    pub namespace: String,
}

#[derive(Clone, Debug)]
pub struct TypeDef {
    pub token: Token,
    pub flags: u32,
    pub name: String,
    pub namespace: String,
    pub extends: Token,
    pub field_start: u32,
    pub field_end: u32,
    pub method_start: u32,
    pub method_end: u32,
}

#[derive(Clone, Debug)]
pub struct FieldDef {
    pub token: Token,
    pub flags: u16,
    pub name: String,
    pub signature: Vec<u8>,
    pub field_type: Option<TypeSig>,
    pub owner_type: Token,
}

#[derive(Clone, Debug)]
pub struct MethodDef {
    pub token: Token,
    pub rva: u32,
    pub impl_flags: u16,
    pub flags: u16,
    pub name: String,
    pub signature_blob: Vec<u8>,
    pub signature: MethodSig,
    pub param_start: u32,
    pub param_end: u32,
    pub owner_type: Token,
}

#[derive(Clone, Debug)]
pub struct ParamDef {
    pub flags: u16,
    pub sequence: u16,
    pub name: String,
}

#[derive(Clone, Debug)]
pub struct MemberRef {
    pub class: Token,
    pub name: String,
    pub signature: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct PInvokeInfo {
    pub mapping_flags: u16,
    pub member: Token,
    pub import_name: String,
    pub module_name: String,
}

#[derive(Clone, Debug)]
pub struct PropertyDef {
    pub flags: u16,
    pub name: String,
    pub signature: Vec<u8>,
    pub owner_type: Token,
    pub getter: Option<Token>,
    pub setter: Option<Token>,
}

#[derive(Clone, Debug)]
pub struct EventDef {
    pub flags: u16,
    pub name: String,
    pub event_type: Token,
    pub owner_type: Token,
    pub adder: Option<Token>,
    pub remover: Option<Token>,
}

#[derive(Clone, Debug)]
pub struct CustomAttr {
    pub parent: Token,
    pub ctor: Token,
    pub value: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct GenericParam {
    pub number: u16,
    pub flags: u16,
    pub owner: Token,
    pub name: String,
    pub constraints: Vec<Token>,
}

#[derive(Clone, Debug)]
pub struct MethodSpec {
    pub method: Token,
    pub instantiation: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct ConstantDef {
    pub elem_type: u8,
    pub parent: Token,
    pub value: Vec<u8>,
}

/// Parsed ECMA-335 .NET assembly metadata.
#[derive(Clone, Debug)]
pub struct Assembly {
    pub image_base: u64,
    pub runtime_version: String,
    pub cli_flags: u32,
    pub entry_point_token: Token,
    pub module_name: String,
    pub assembly: Option<AssemblyInfo>,
    pub assembly_refs: Vec<AssemblyRef>,
    pub module_refs: Vec<String>,
    pub type_refs: Vec<TypeRef>,
    pub type_defs: Vec<TypeDef>,
    pub fields: Vec<FieldDef>,
    pub methods: Vec<MethodDef>,
    pub params: Vec<ParamDef>,
    pub interfaces: Vec<(Token, Token)>,
    pub member_refs: Vec<MemberRef>,
    pub type_specs: Vec<Vec<u8>>,
    pub stand_alone_sigs: Vec<Vec<u8>>,
    pub method_specs: Vec<MethodSpec>,
    pub pinvokes: Vec<PInvokeInfo>,
    pub properties: Vec<PropertyDef>,
    pub events: Vec<EventDef>,
    pub custom_attrs: Vec<CustomAttr>,
    pub generic_params: Vec<GenericParam>,
    pub constants: Vec<ConstantDef>,
    /// Nested type -> enclosing type.
    pub nested_enclosing: HashMap<Token, Token>,
    /// Field token -> RVA (for `FieldRVA` static initializers).
    pub field_rvas: HashMap<Token, u32>,
    /// Raw `#US` user string heap bytes.
    pub us_heap: Vec<u8>,
    /// Lookup from method VA (`image_base + rva`) -> 0-based index into `methods`.
    pub method_by_va: HashMap<u64, usize>,
    /// Lookup from method token -> 0-based index into `methods`.
    pub method_by_token: HashMap<Token, usize>,
    /// Optional local variable names from a companion Portable PDB (`MethodDef row -> slot -> name`).
    pub local_names: pdb::LocalNamesByMethod,
    /// ReadyToRun (R2R) native method entrypoints `(native_rva, method_def_token)`.
    pub r2r_entry_points: Vec<(u32, Token)>,
}

impl Assembly {
    /// True when the assembly contains only managed CIL (no native x86/x64 code).
    pub fn is_il_only(&self) -> bool {
        (self.cli_flags & COMIMAGE_FLAGS_ILONLY) != 0
            && (self.cli_flags & COMIMAGE_FLAGS_NATIVE_ENTRYPOINT) == 0
    }

    /// Look up a `MethodDef` by its virtual address (`image_base + rva`).
    pub fn method_at_va(&self, va: u64) -> Option<&MethodDef> {
        let &idx = self.method_by_va.get(&va)?;
        self.methods.get(idx)
    }

    /// Look up a `MethodDef` by its metadata token.
    pub fn method_by_tok(&self, tok: Token) -> Option<&MethodDef> {
        let &idx = self.method_by_token.get(&tok)?;
        self.methods.get(idx)
    }

    /// Look up a `TypeDef` by its metadata token.
    pub fn type_def(&self, tok: Token) -> Option<&TypeDef> {
        if tok.table() != TBL_TYPE_DEF || tok.row() == 0 {
            return None;
        }
        self.type_defs.get((tok.row() - 1) as usize)
    }

    /// Look up a `FieldDef` by its metadata token.
    pub fn field_def(&self, tok: Token) -> Option<&FieldDef> {
        if tok.table() != TBL_FIELD || tok.row() == 0 {
            return None;
        }
        self.fields.get((tok.row() - 1) as usize)
    }

    /// Read a UTF-16 user string from the `#US` heap by token (`0x70xxxxxx`) or offset.
    pub fn user_string(&self, token_or_off: u32) -> Option<String> {
        let off = (token_or_off & 0x00FF_FFFF) as usize;
        if off == 0 || off >= self.us_heap.len() {
            return None;
        }
        let mut pos = off;
        let len = sig::read_compressed_u32(&self.us_heap, &mut pos)? as usize;
        if len == 0 {
            return Some(String::new());
        }
        let byte_len = len.saturating_sub(1); // trailing terminal byte
        let bytes = self.us_heap.get(pos..pos + byte_len)?;
        let u16s: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_le_bytes(c))
            .collect();
        Some(String::from_utf16_lossy(&u16s))
    }

    /// Enumerate all non-empty user strings in `#US` as `(token, text)`.
    pub fn all_user_strings(&self) -> Vec<(u32, String)> {
        let mut out = Vec::new();
        let mut pos = 1usize; // offset 0 is always empty
        while pos < self.us_heap.len() {
            let start = pos;
            let Some(len) = sig::read_compressed_u32(&self.us_heap, &mut pos) else {
                break;
            };
            let len = len as usize;
            if pos + len > self.us_heap.len() {
                break;
            }
            if len >= 2 {
                let byte_len = len - 1;
                let bytes = &self.us_heap[pos..pos + byte_len];
                let u16s: Vec<u16> = bytes
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|&c| u16::from_le_bytes(c))
                    .collect();
                let s = String::from_utf16_lossy(&u16s);
                if !s.is_empty() {
                    out.push((0x7000_0000 | (start as u32), s));
                }
            }
            pos += len;
        }
        out
    }

    /// Generic parameter names for a TypeDef or MethodDef.
    pub fn generic_param_names(&self, owner: Token) -> Vec<String> {
        let mut list: Vec<&GenericParam> = self
            .generic_params
            .iter()
            .filter(|g| g.owner == owner)
            .collect();
        list.sort_by_key(|g| g.number);
        list.into_iter().map(|g| g.name.clone()).collect()
    }

    /// Format C# `where T : ...` clauses for a generic TypeDef or MethodDef.
    pub fn format_generic_constraints(
        &self,
        owner: Token,
        type_gen: &[String],
        method_gen: &[String],
    ) -> String {
        let mut list: Vec<&GenericParam> = self
            .generic_params
            .iter()
            .filter(|g| g.owner == owner)
            .collect();
        list.sort_by_key(|g| g.number);
        let mut out = String::new();
        for gp in list {
            let is_class = (gp.flags & 0x0004) != 0;
            let is_struct = (gp.flags & 0x0008) != 0;
            let is_new = (gp.flags & 0x0010) != 0;
            let mut parts: Vec<String> = Vec::new();
            if is_struct {
                parts.push("struct".into());
            } else if is_class {
                parts.push("class".into());
            }
            for &ctok in &gp.constraints {
                let full = self.full_type_name_with_gen(ctok, type_gen, method_gen);
                if is_struct && full == "System.ValueType" {
                    continue;
                }
                let cname = self.short_type_name_with_gen(ctok, type_gen, method_gen);
                if !cname.is_empty() && cname != "object" {
                    parts.push(cname);
                }
            }
            if is_new && !is_struct {
                parts.push("new()".into());
            }
            if !parts.is_empty() {
                out.push_str(&format!(" where {} : {}", gp.name, parts.join(", ")));
            }
        }
        out
    }

    /// Parameter names for a `MethodDef` (1-based `sequence` -> name).
    pub fn method_param_names(&self, m: &MethodDef) -> HashMap<u16, String> {
        let mut map = HashMap::new();
        let start = m.param_start.saturating_sub(1) as usize;
        let end = m.param_end.saturating_sub(1) as usize;
        if let Some(slice) = self.params.get(start..end.min(self.params.len())) {
            for p in slice {
                if !p.name.is_empty() {
                    map.insert(p.sequence, p.name.clone());
                }
            }
        }
        map
    }

    /// Parameter flags for a `MethodDef` (1-based `sequence` -> flags).
    pub fn method_param_flags(&self, m: &MethodDef) -> HashMap<u16, u16> {
        let mut map = HashMap::new();
        let start = m.param_start.saturating_sub(1) as usize;
        let end = m.param_end.saturating_sub(1) as usize;
        if let Some(slice) = self.params.get(start..end.min(self.params.len())) {
            for p in slice {
                map.insert(p.sequence, p.flags);
            }
        }
        map
    }

    /// Full qualified name of a `TypeDef`, `TypeRef`, or `TypeSpec`.
    pub fn full_type_name(&self, tok: Token) -> String {
        self.full_type_name_with_gen(tok, &[], &[])
    }

    /// Full qualified name of a `TypeDef`, `TypeRef`, or `TypeSpec`, substituting
    /// enclosing type/method generic parameter names into `TypeSpec` signatures.
    pub fn full_type_name_with_gen(
        &self,
        tok: Token,
        type_gen: &[String],
        method_gen: &[String],
    ) -> String {
        match tok.table() {
            TBL_TYPE_DEF => {
                let Some(td) = self.type_def(tok) else {
                    return format!("TypeDef_{:06x}", tok.row());
                };
                let tname = deobf::sanitize_ident(&td.name, "Type", tok);
                if let Some(&enc) = self.nested_enclosing.get(&tok) {
                    format!("{}+{tname}", self.full_type_name(enc))
                } else if td.namespace.is_empty() {
                    tname
                } else {
                    format!("{}.{tname}", td.namespace)
                }
            }
            TBL_TYPE_REF => {
                let Some(tr) = tok.row().checked_sub(1).and_then(|i| self.type_refs.get(i as usize)) else {
                    return format!("TypeRef_{:06x}", tok.row());
                };
                if tr.resolution_scope.table() == TBL_TYPE_REF {
                    format!("{}+{}", self.full_type_name(tr.resolution_scope), tr.name)
                } else if tr.namespace.is_empty() {
                    tr.name.clone()
                } else {
                    format!("{}.{}", tr.namespace, tr.name)
                }
            }
            TBL_TYPE_SPEC => {
                if let Some(blob) = tok.row().checked_sub(1).and_then(|i| self.type_specs.get(i as usize)) {
                    let mut pos = 0;
                    if let Some(ts) = sig::parse_type_sig(blob, &mut pos, 0) {
                        return ts.format_cs(self, type_gen, method_gen);
                    }
                }
                format!("TypeSpec_{:06x}", tok.row())
            }
            _ => format!("Token_{:08x}", tok.0),
        }
    }

    /// Short C#-friendly type name (omits common `System.` namespace prefixes).
    pub fn short_type_name(&self, tok: Token) -> String {
        self.short_type_name_with_gen(tok, &[], &[])
    }

    /// Short C#-friendly type name with generic parameter substitution for `TypeSpec`.
    pub fn short_type_name_with_gen(
        &self,
        tok: Token,
        type_gen: &[String],
        method_gen: &[String],
    ) -> String {
        let full = self.full_type_name_with_gen(tok, type_gen, method_gen);
        match full.as_str() {
            "System.Void" => return "void".into(),
            "System.Boolean" => return "bool".into(),
            "System.Char" => return "char".into(),
            "System.SByte" => return "sbyte".into(),
            "System.Byte" => return "byte".into(),
            "System.Int16" => return "short".into(),
            "System.UInt16" => return "ushort".into(),
            "System.Int32" => return "int".into(),
            "System.UInt32" => return "uint".into(),
            "System.Int64" => return "long".into(),
            "System.UInt64" => return "ulong".into(),
            "System.Single" => return "float".into(),
            "System.Double" => return "double".into(),
            "System.String" => return "string".into(),
            "System.Object" => return "object".into(),
            "System.Decimal" => return "decimal".into(),
            _ => {}
        }
        // Strip common namespaces for concise C# output
        for prefix in &[
            "System.Collections.Generic.",
            "System.Threading.Tasks.",
            "System.Runtime.CompilerServices.",
            "System.Text.",
            "System.IO.",
            "System.Linq.",
            "System.",
        ] {
            if let Some(rest) = full.strip_prefix(prefix)
                && !rest.contains('.')
            {
                return rest.replace('+', ".");
            }
        }
        full.replace('+', ".")
    }

    /// `ildasm`-style type name including `[AssemblyRef]` prefix for external types.
    pub fn il_type_name(&self, tok: Token) -> String {
        match tok.table() {
            TBL_TYPE_REF => {
                let Some(tr) = tok.row().checked_sub(1).and_then(|i| self.type_refs.get(i as usize)) else {
                    return format!("TypeRef_{:06x}", tok.row());
                };
                let scope = match tr.resolution_scope.table() {
                    TBL_ASSEMBLY_REF => tr
                        .resolution_scope
                        .row()
                        .checked_sub(1)
                        .and_then(|i| self.assembly_refs.get(i as usize))
                        .map(|a| format!("[{}]", a.name))
                        .unwrap_or_default(),
                    TBL_MODULE_REF => tr
                        .resolution_scope
                        .row()
                        .checked_sub(1)
                        .and_then(|i| self.module_refs.get(i as usize))
                        .map(|m| format!("[.module {m}]"))
                        .unwrap_or_default(),
                    _ => String::new(),
                };
                format!("{scope}{}", self.full_type_name(tok))
            }
            TBL_TYPE_SPEC => {
                if let Some(blob) = tok.row().checked_sub(1).and_then(|i| self.type_specs.get(i as usize)) {
                    let mut pos = 0;
                    if let Some(ts) = sig::parse_type_sig(blob, &mut pos, 0) {
                        return ts.format_il(self, &[], &[]);
                    }
                }
                format!("TypeSpec_{:06x}", tok.row())
            }
            _ => self.full_type_name(tok),
        }
    }

    /// Qualified method display name (`Namespace.Type::Method`).
    pub fn method_qualified_name(&self, m: &MethodDef) -> String {
        let owner = self.full_type_name(m.owner_type);
        let mname = deobf::sanitize_ident(&m.name, "Method", m.token);
        if owner == "<Module>" || owner.is_empty() {
            mname
        } else {
            format!("{owner}::{mname}")
        }
    }

    /// Resolve a `MethodDef`, `MemberRef`, or `MethodSpec` token to `(owner_short, name, sig, generic_args)`.
    pub fn resolve_method_token(
        &self,
        tok: Token,
    ) -> (String, String, Option<MethodSig>, Vec<TypeSig>) {
        self.resolve_method_token_with_gen(tok, &[], &[])
    }

    /// Resolve a method token with enclosing type/method generic parameter names.
    pub fn resolve_method_token_with_gen(
        &self,
        tok: Token,
        type_gen: &[String],
        method_gen: &[String],
    ) -> (String, String, Option<MethodSig>, Vec<TypeSig>) {
        match tok.table() {
            TBL_METHOD_DEF => {
                if let Some(m) = self.method_by_tok(tok) {
                    (
                        self.short_type_name_with_gen(m.owner_type, type_gen, method_gen),
                        m.name.clone(),
                        Some(m.signature.clone()),
                        Vec::new(),
                    )
                } else {
                    (String::new(), format!("method_{:06x}", tok.row()), None, Vec::new())
                }
            }
            TBL_MEMBER_REF => {
                if let Some(mr) = tok.row().checked_sub(1).and_then(|i| self.member_refs.get(i as usize)) {
                    let owner = match mr.class.table() {
                        TBL_TYPE_DEF | TBL_TYPE_REF | TBL_TYPE_SPEC => {
                            self.short_type_name_with_gen(mr.class, type_gen, method_gen)
                        }
                        TBL_METHOD_DEF => self
                            .method_by_tok(mr.class)
                            .map(|m| self.short_type_name_with_gen(m.owner_type, type_gen, method_gen))
                            .unwrap_or_default(),
                        TBL_MODULE_REF => mr
                            .class
                            .row()
                            .checked_sub(1)
                            .and_then(|i| self.module_refs.get(i as usize))
                            .cloned()
                            .unwrap_or_default(),
                        _ => String::new(),
                    };
                    let msig = sig::parse_method_sig(&mr.signature);
                    (owner, mr.name.clone(), msig, Vec::new())
                } else {
                    (String::new(), format!("memberref_{:06x}", tok.row()), None, Vec::new())
                }
            }
            TBL_METHOD_SPEC => {
                if let Some(ms) = tok.row().checked_sub(1).and_then(|i| self.method_specs.get(i as usize)) {
                    let (owner, name, msig, _) =
                        self.resolve_method_token_with_gen(ms.method, type_gen, method_gen);
                    let args = sig::parse_method_spec_sig(&ms.instantiation).unwrap_or_default();
                    (owner, name, msig, args)
                } else {
                    (String::new(), format!("methodspec_{:06x}", tok.row()), None, Vec::new())
                }
            }
            _ => (String::new(), format!("tok_{:08x}", tok.0), None, Vec::new()),
        }
    }

    /// Resolve a `FieldDef` or `MemberRef` (field) token to `(owner_short, name, field_type)`.
    pub fn resolve_field_token(&self, tok: Token) -> (String, String, Option<TypeSig>) {
        self.resolve_field_token_with_gen(tok, &[], &[])
    }

    /// Resolve a field token with enclosing type/method generic parameter names.
    pub fn resolve_field_token_with_gen(
        &self,
        tok: Token,
        type_gen: &[String],
        method_gen: &[String],
    ) -> (String, String, Option<TypeSig>) {
        match tok.table() {
            TBL_FIELD => {
                if let Some(f) = self.field_def(tok) {
                    (
                        self.short_type_name_with_gen(f.owner_type, type_gen, method_gen),
                        f.name.clone(),
                        f.field_type.clone(),
                    )
                } else {
                    (String::new(), format!("field_{:06x}", tok.row()), None)
                }
            }
            TBL_MEMBER_REF => {
                if let Some(mr) = tok.row().checked_sub(1).and_then(|i| self.member_refs.get(i as usize)) {
                    let owner = self.short_type_name_with_gen(mr.class, type_gen, method_gen);
                    let ft = sig::parse_field_sig(&mr.signature);
                    (owner, mr.name.clone(), ft)
                } else {
                    (String::new(), format!("fieldref_{:06x}", tok.row()), None)
                }
            }
            _ => (String::new(), format!("field_{:08x}", tok.0), None),
        }
    }

    /// Look up the constant value attached to a Field, Param, or Property.
    pub fn constant_for(&self, parent: Token) -> Option<&ConstantDef> {
        self.constants.iter().find(|c| c.parent == parent)
    }

    /// Decode an integer `ConstantDef` as `i64`.
    pub fn constant_as_i64(c: &ConstantDef) -> Option<i64> {
        let b = &c.value;
        match c.elem_type {
            0x04 => Some(b.first().copied().unwrap_or(0) as i8 as i64),
            0x05 => Some(b.first().copied().unwrap_or(0) as i64),
            0x06 => Some(b.get(..2).map(|x| i16::from_le_bytes([x[0], x[1]])).unwrap_or(0) as i64),
            0x07 => Some(b.get(..2).map(|x| u16::from_le_bytes([x[0], x[1]])).unwrap_or(0) as i64),
            0x08 => Some(b.get(..4).map(|x| i32::from_le_bytes([x[0], x[1], x[2], x[3]])).unwrap_or(0) as i64),
            0x09 => Some(b.get(..4).map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]])).unwrap_or(0) as i64),
            0x0A => Some(b.get(..8).map(|x| i64::from_le_bytes(x.try_into().unwrap_or([0; 8]))).unwrap_or(0)),
            0x0B => Some(b.get(..8).map(|x| u64::from_le_bytes(x.try_into().unwrap_or([0; 8]))).unwrap_or(0) as i64),
            _ => None,
        }
    }

    /// True if `tok` is a `TypeDef` defining a C# `enum` (extends `System.Enum`).
    pub fn is_enum_type(&self, tok: Token) -> bool {
        if tok.table() != TBL_TYPE_DEF {
            return false;
        }
        self.type_def(tok)
            .is_some_and(|td| self.full_type_name(td.extends) == "System.Enum")
    }

    /// Format an integer value as a C# enum expression (e.g. `Color.Red`,
    /// `Perms.Read | Perms.Write`, or `(Color)99`), if `tok` is a known enum.
    pub fn format_enum_value(&self, tok: Token, val: i64) -> Option<String> {
        if !self.is_enum_type(tok) {
            return None;
        }
        let td = self.type_def(tok)?;
        let tname = self.short_type_name(tok);
        let mut members: Vec<(&str, i64)> = Vec::new();
        let fstart = td.field_start.saturating_sub(1) as usize;
        let fend = (td.field_end.saturating_sub(1) as usize).min(self.fields.len());
        for f in self.fields.get(fstart..fend).unwrap_or(&[]) {
            if (f.flags & 0x0040) != 0
                && let Some(c) = self.constant_for(f.token)
                && let Some(v) = Self::constant_as_i64(c)
            {
                if v == val {
                    return Some(format!("{tname}.{}", f.name));
                }
                if v != 0 {
                    members.push((f.name.as_str(), v));
                }
            }
        }
        if val != 0 {
            let mut rem = val as u64;
            let mut parts: Vec<String> = Vec::new();
            for &(mname, mv) in &members {
                let mu = mv as u64;
                if mu != 0 && (rem & mu) == mu {
                    parts.push(format!("{tname}.{mname}"));
                    rem &= !mu;
                }
            }
            if rem == 0 && !parts.is_empty() {
                return Some(parts.join(" | "));
            }
        }
        Some(format!("({tname}){val}"))
    }

    /// True if parameter `param_idx` (0-based, excluding `this`) of `tok` is an `out` parameter.
    pub fn method_param_is_out(&self, tok: Token, param_idx: usize, total_params: usize) -> bool {
        let base_tok = if tok.table() == TBL_METHOD_SPEC {
            tok.row()
                .checked_sub(1)
                .and_then(|i| self.method_specs.get(i as usize))
                .map(|ms| ms.method)
                .unwrap_or(tok)
        } else {
            tok
        };
        if base_tok.table() == TBL_METHOD_DEF
            && let Some(m) = self.method_by_tok(base_tok)
        {
            let seq = (param_idx + 1) as u16;
            let start = m.param_start.saturating_sub(1) as usize;
            let end = (m.param_end.saturating_sub(1) as usize).min(self.params.len());
            if let Some(slice) = self.params.get(start..end) {
                for p in slice {
                    if p.sequence == seq {
                        // ParamAttributes::Out (0x0002) without In (0x0001)
                        return (p.flags & 0x0002) != 0 && (p.flags & 0x0001) == 0;
                    }
                }
            }
            return false;
        }
        // External MemberRef: standard .NET `Try*` convention (`TryParse`, `TryGetValue`, ...)
        if base_tok.table() == TBL_MEMBER_REF
            && param_idx + 1 == total_params
            && let Some(mr) = base_tok
                .row()
                .checked_sub(1)
                .and_then(|i| self.member_refs.get(i as usize))
        {
            return mr.name.starts_with("Try");
        }
        false
    }

    /// Format a `ConstantDef` as a C# literal.
    pub fn format_constant(c: &ConstantDef) -> String {
        let b = &c.value;
        match c.elem_type {
            0x02 => if b.first().copied().unwrap_or(0) != 0 { "true" } else { "false" }.into(),
            0x03 => {
                let ch = b.get(..2).map(|x| u16::from_le_bytes([x[0], x[1]])).unwrap_or(0);
                format!("'{}'", char::from_u32(ch as u32).unwrap_or('?').escape_default())
            }
            0x04 => format!("{}", b.first().copied().unwrap_or(0) as i8),
            0x05 => format!("{}", b.first().copied().unwrap_or(0)),
            0x06 => format!("{}", b.get(..2).map(|x| i16::from_le_bytes([x[0], x[1]])).unwrap_or(0)),
            0x07 => format!("{}", b.get(..2).map(|x| u16::from_le_bytes([x[0], x[1]])).unwrap_or(0)),
            0x08 => format!("{}", b.get(..4).map(|x| i32::from_le_bytes([x[0], x[1], x[2], x[3]])).unwrap_or(0)),
            0x09 => format!("{}u", b.get(..4).map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]])).unwrap_or(0)),
            0x0A => format!("{}L", b.get(..8).map(|x| i64::from_le_bytes(x.try_into().unwrap_or([0; 8]))).unwrap_or(0)),
            0x0B => format!("{}UL", b.get(..8).map(|x| u64::from_le_bytes(x.try_into().unwrap_or([0; 8]))).unwrap_or(0)),
            0x0C => format!("{}f", b.get(..4).map(|x| f32::from_le_bytes([x[0], x[1], x[2], x[3]])).unwrap_or(0.0)),
            0x0D => format!("{}", b.get(..8).map(|x| f64::from_le_bytes(x.try_into().unwrap_or([0; 8]))).unwrap_or(0.0)),
            0x0E => {
                let u16s: Vec<u16> = b
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|&x| u16::from_le_bytes(x))
                    .collect();
                format!("{:?}", String::from_utf16_lossy(&u16s))
            }
            0x12 => "null".into(),
            _ => "default".into(),
        }
    }

    /// Look up P/Invoke metadata for a `MethodDef` token.
    pub fn pinvoke_for(&self, method_tok: Token) -> Option<&PInvokeInfo> {
        self.pinvokes.iter().find(|p| p.member == method_tok)
    }

    /// Return custom attribute type names attached to `parent`.
    pub fn custom_attr_names(&self, parent: Token) -> Vec<(String, &[u8])> {
        let mut out = Vec::new();
        for ca in &self.custom_attrs {
            if ca.parent == parent {
                let (owner, _, _, _) = self.resolve_method_token(ca.ctor);
                out.push((owner, ca.value.as_slice()));
            }
        }
        out
    }

    /// Read bytes from `obj` at a PE RVA.
    pub fn rva_slice<'a>(&self, obj: &'a Obj, rva: u32) -> Option<&'a [u8]> {
        rva_slice_with_base(obj, self.image_base, rva)
    }
}

fn rva_slice_with_base<'a>(obj: &'a Obj, image_base: u64, rva: u32) -> Option<&'a [u8]> {
    if rva == 0 {
        return None;
    }
    let va = image_base.checked_add(rva as u64)?;
    for s in &obj.sections {
        if s.contents && va >= s.vma && va < s.vma + s.data.len() as u64 {
            let off = (va - s.vma) as usize;
            return Some(&s.data[off..]);
        }
    }
    None
}

/// Parse .NET metadata from `obj` if it is a PE file with a valid CLR header.
pub fn parse(obj: &Obj) -> Option<Assembly> {
    let (image_base, clr_rva, clr_size) = match obj.file.as_ref() {
        Some(object::File::Pe32(p)) => {
            let dir = p.data_directory(pe::IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR)?;
            let rva = dir.virtual_address.get(LE);
            let sz = dir.size.get(LE);
            if rva == 0 || sz < 72 {
                return None;
            }
            (p.nt_headers().optional_header.image_base(), rva, sz)
        }
        Some(object::File::Pe64(p)) => {
            let dir = p.data_directory(pe::IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR)?;
            let rva = dir.virtual_address.get(LE);
            let sz = dir.size.get(LE);
            if rva == 0 || sz < 72 {
                return None;
            }
            (p.nt_headers().optional_header.image_base(), rva, sz)
        }
        _ => return None,
    };
    let _ = clr_size;
    let cor20 = rva_slice_with_base(obj, image_base, clr_rva)?;
    if cor20.len() < 72 {
        return None;
    }
    let meta_rva = u32::from_le_bytes(cor20[8..12].try_into().ok()?);
    let meta_size = u32::from_le_bytes(cor20[12..16].try_into().ok()?) as usize;
    let cli_flags = u32::from_le_bytes(cor20[16..20].try_into().ok()?);
    let entry_point_token = Token(u32::from_le_bytes(cor20[20..24].try_into().ok()?));

    let meta_full = rva_slice_with_base(obj, image_base, meta_rva)?;
    let meta = meta_full.get(..meta_size.min(meta_full.len()))?;
    if meta.len() < 16 || &meta[0..4] != b"BSJB" {
        return None;
    }
    let ver_len = u32::from_le_bytes(meta[12..16].try_into().ok()?) as usize;
    let ver_end = 16usize.checked_add(ver_len)?;
    if ver_end + 4 > meta.len() {
        return None;
    }
    let runtime_version = String::from_utf8_lossy(&meta[16..ver_end])
        .trim_end_matches('\0')
        .to_string();
    let mut pos = ver_end;
    pos += 2; // Flags
    let stream_count = u16::from_le_bytes(meta[pos..pos + 2].try_into().ok()?) as usize;
    pos += 2;

    let mut tables_stream: Option<&[u8]> = None;
    let mut strings_heap: &[u8] = &[];
    let mut us_heap: &[u8] = &[];
    let mut blob_heap: &[u8] = &[];
    let mut _guid_heap: &[u8] = &[];

    for _ in 0..stream_count {
        if pos + 8 > meta.len() {
            break;
        }
        let s_off = u32::from_le_bytes(meta[pos..pos + 4].try_into().ok()?) as usize;
        let s_size = u32::from_le_bytes(meta[pos + 4..pos + 8].try_into().ok()?) as usize;
        pos += 8;
        let name_start = pos;
        while pos < meta.len() && meta[pos] != 0 {
            pos += 1;
        }
        let s_name = std::str::from_utf8(&meta[name_start..pos]).unwrap_or("");
        pos += 1; // NUL
        pos = (pos + 3) & !3; // 4-byte align

        let Some(slice) = meta.get(s_off..s_off.saturating_add(s_size).min(meta.len())) else {
            continue;
        };
        match s_name {
            "#~" | "#-" => tables_stream = Some(slice),
            "#Strings" => strings_heap = slice,
            "#US" => us_heap = slice,
            "#Blob" => blob_heap = slice,
            "#GUID" => _guid_heap = slice,
            _ => {}
        }
    }

    let ts = tables_stream?;
    let mut asm = parse_tables(
        ts,
        strings_heap,
        us_heap,
        blob_heap,
        image_base,
        runtime_version,
        cli_flags,
        entry_point_token,
    )?;
    asm.local_names = pdb::load_companion_local_names(&obj.path);
    asm.r2r_entry_points = parse_r2r_entry_points(obj, image_base, cor20);
    Some(asm)
}

fn read_str(heap: &[u8], idx: u32) -> String {
    let off = idx as usize;
    if off >= heap.len() {
        return String::new();
    }
    let end = heap[off..]
        .iter()
        .position(|&b| b == 0)
        .map(|p| off + p)
        .unwrap_or(heap.len());
    String::from_utf8_lossy(&heap[off..end]).into_owned()
}

fn read_blob(heap: &[u8], idx: u32) -> Vec<u8> {
    let mut pos = idx as usize;
    if pos == 0 || pos >= heap.len() {
        return Vec::new();
    }
    let Some(len) = sig::read_compressed_u32(heap, &mut pos) else {
        return Vec::new();
    };
    heap.get(pos..pos.saturating_add(len as usize).min(heap.len()))
        .unwrap_or(&[])
        .to_vec()
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn u16(&mut self) -> u16 {
        let v = self
            .data
            .get(self.pos..self.pos + 2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
            .unwrap_or(0);
        self.pos += 2;
        v
    }
    fn u32(&mut self) -> u32 {
        let v = self
            .data
            .get(self.pos..self.pos + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
            .unwrap_or(0);
        self.pos += 4;
        v
    }
    fn idx(&mut self, wide: bool) -> u32 {
        if wide { self.u32() } else { self.u16() as u32 }
    }
    fn skip(&mut self, n: usize) {
        self.pos = self.pos.saturating_add(n);
    }
}

fn coded_wide(counts: &[u32; 64], tables: &[u8], tag_bits: u32) -> bool {
    let limit = 1u32 << (16 - tag_bits);
    tables
        .iter()
        .any(|&t| (t as usize) < counts.len() && counts[t as usize] >= limit)
}

fn decode_coded(val: u32, tables: &[u8], tag_bits: u32) -> Token {
    let mask = (1u32 << tag_bits) - 1;
    let tag = (val & mask) as usize;
    let row = val >> tag_bits;
    match tables.get(tag) {
        Some(&t) if t != 0xFF => Token::new(t, row),
        _ => Token(0),
    }
}

const CI_TYPEDEF_OR_REF: &[u8] = &[TBL_TYPE_DEF, TBL_TYPE_REF, TBL_TYPE_SPEC];
const CI_HAS_CONSTANT: &[u8] = &[TBL_FIELD, TBL_PARAM, TBL_PROPERTY];
const CI_HAS_CUSTOM_ATTR: &[u8] = &[
    TBL_METHOD_DEF,
    TBL_FIELD,
    TBL_TYPE_REF,
    TBL_TYPE_DEF,
    TBL_PARAM,
    TBL_INTERFACE_IMPL,
    TBL_MEMBER_REF,
    TBL_MODULE,
    TBL_DECL_SECURITY,
    TBL_PROPERTY,
    TBL_EVENT,
    TBL_STAND_ALONE_SIG,
    TBL_MODULE_REF,
    TBL_TYPE_SPEC,
    TBL_ASSEMBLY,
    TBL_ASSEMBLY_REF,
    TBL_FILE,
    TBL_EXPORTED_TYPE,
    TBL_MANIFEST_RESOURCE,
    TBL_GENERIC_PARAM,
    TBL_GENERIC_PARAM_CONSTRAINT,
    TBL_METHOD_SPEC,
];
const CI_HAS_FIELD_MARSHAL: &[u8] = &[TBL_FIELD, TBL_PARAM];
const CI_HAS_DECL_SECURITY: &[u8] = &[TBL_TYPE_DEF, TBL_METHOD_DEF, TBL_ASSEMBLY];
const CI_MEMBER_REF_PARENT: &[u8] = &[
    TBL_TYPE_DEF,
    TBL_TYPE_REF,
    TBL_MODULE_REF,
    TBL_METHOD_DEF,
    TBL_TYPE_SPEC,
];
const CI_HAS_SEMANTICS: &[u8] = &[TBL_EVENT, TBL_PROPERTY];
const CI_METHOD_DEF_OR_REF: &[u8] = &[TBL_METHOD_DEF, TBL_MEMBER_REF];
const CI_MEMBER_FORWARDED: &[u8] = &[TBL_FIELD, TBL_METHOD_DEF];
const CI_IMPLEMENTATION: &[u8] = &[TBL_FILE, TBL_ASSEMBLY_REF, TBL_EXPORTED_TYPE];
const CI_CUSTOM_ATTR_TYPE: &[u8] = &[0xFF, 0xFF, TBL_METHOD_DEF, TBL_MEMBER_REF, 0xFF];
const CI_RESOLUTION_SCOPE: &[u8] = &[TBL_MODULE, TBL_MODULE_REF, TBL_ASSEMBLY_REF, TBL_TYPE_REF];
const CI_TYPE_OR_METHOD_DEF: &[u8] = &[TBL_TYPE_DEF, TBL_METHOD_DEF];

#[allow(clippy::too_many_arguments)]
fn parse_tables(
    ts: &[u8],
    strings: &[u8],
    us_heap: &[u8],
    blobs: &[u8],
    image_base: u64,
    runtime_version: String,
    cli_flags: u32,
    entry_point_token: Token,
) -> Option<Assembly> {
    if ts.len() < 24 {
        return None;
    }
    let heap_sizes = ts[6];
    let str_w = (heap_sizes & 0x01) != 0;
    let guid_w = (heap_sizes & 0x02) != 0;
    let blob_w = (heap_sizes & 0x04) != 0;
    let valid = u64::from_le_bytes(ts[8..16].try_into().ok()?);

    let mut cur = Cursor { data: ts, pos: 24 };
    let mut counts = [0u32; 64];
    for (i, c) in counts.iter_mut().enumerate() {
        if (valid & (1u64 << i)) != 0 {
            *c = cur.u32();
        }
    }
    if (heap_sizes & 0x40) != 0 {
        let _ = cur.u32(); // extra data in uncompressed #- stream
    }

    let tbl_w = |t: u8| counts[t as usize] >= 0x1_0000;
    let sz_str = if str_w { 4 } else { 2 };
    let sz_guid = if guid_w { 4 } else { 2 };
    let sz_blob = if blob_w { 4 } else { 2 };
    let sz_tbl = |t: u8| if tbl_w(t) { 4 } else { 2 };

    let w_tdr = coded_wide(&counts, CI_TYPEDEF_OR_REF, 2);
    let w_hc = coded_wide(&counts, CI_HAS_CONSTANT, 2);
    let w_hca = coded_wide(&counts, CI_HAS_CUSTOM_ATTR, 5);
    let w_hfm = coded_wide(&counts, CI_HAS_FIELD_MARSHAL, 1);
    let w_hds = coded_wide(&counts, CI_HAS_DECL_SECURITY, 2);
    let w_mrp = coded_wide(&counts, CI_MEMBER_REF_PARENT, 3);
    let w_hs = coded_wide(&counts, CI_HAS_SEMANTICS, 1);
    let w_mdr = coded_wide(&counts, CI_METHOD_DEF_OR_REF, 1);
    let w_mf = coded_wide(&counts, CI_MEMBER_FORWARDED, 1);
    let w_imp = coded_wide(&counts, CI_IMPLEMENTATION, 2);
    let w_cat = coded_wide(&counts, CI_CUSTOM_ATTR_TYPE, 3);
    let w_rs = coded_wide(&counts, CI_RESOLUTION_SCOPE, 2);
    let w_tmd = coded_wide(&counts, CI_TYPE_OR_METHOD_DEF, 1);

    let mut module_name = String::new();
    let mut type_refs = Vec::new();
    let mut type_defs = Vec::new();
    let mut fields = Vec::new();
    let mut methods = Vec::new();
    let mut params = Vec::new();
    let mut interfaces = Vec::new();
    let mut member_refs = Vec::new();
    let mut constants = Vec::new();
    let mut custom_attrs = Vec::new();
    let mut stand_alone_sigs = Vec::new();
    let mut event_maps: Vec<(Token, u32)> = Vec::new();
    let mut raw_events: Vec<(u16, String, Token)> = Vec::new();
    let mut prop_maps: Vec<(Token, u32)> = Vec::new();
    let mut raw_props: Vec<(u16, String, Vec<u8>)> = Vec::new();
    let mut method_semantics: Vec<(u16, Token, Token)> = Vec::new();
    let mut module_refs = Vec::new();
    let mut type_specs = Vec::new();
    let mut raw_impl_maps: Vec<(u16, Token, String, u32)> = Vec::new();
    let mut field_rvas = HashMap::new();
    let mut assembly: Option<AssemblyInfo> = None;
    let mut assembly_refs = Vec::new();
    let mut nested_enclosing = HashMap::new();
    let mut generic_params = Vec::new();
    let mut method_specs = Vec::new();

    for t in 0u8..64 {
        let n = counts[t as usize];
        if n == 0 {
            continue;
        }
        match t {
            TBL_MODULE => {
                for i in 0..n {
                    let _gen = cur.u16();
                    let name = read_str(strings, cur.idx(str_w));
                    cur.skip(sz_guid * 3);
                    if i == 0 {
                        module_name = name;
                    }
                }
            }
            TBL_TYPE_REF => {
                for _ in 0..n {
                    let rs = decode_coded(cur.idx(w_rs), CI_RESOLUTION_SCOPE, 2);
                    let name = read_str(strings, cur.idx(str_w));
                    let namespace = read_str(strings, cur.idx(str_w));
                    type_refs.push(TypeRef {
                        resolution_scope: rs,
                        name,
                        namespace,
                    });
                }
            }
            TBL_TYPE_DEF => {
                for i in 0..n {
                    let flags = cur.u32();
                    let name = read_str(strings, cur.idx(str_w));
                    let namespace = read_str(strings, cur.idx(str_w));
                    let extends = decode_coded(cur.idx(w_tdr), CI_TYPEDEF_OR_REF, 2);
                    let field_start = cur.idx(tbl_w(TBL_FIELD));
                    let method_start = cur.idx(tbl_w(TBL_METHOD_DEF));
                    type_defs.push(TypeDef {
                        token: Token::new(TBL_TYPE_DEF, i + 1),
                        flags,
                        name,
                        namespace,
                        extends,
                        field_start,
                        field_end: 0,
                        method_start,
                        method_end: 0,
                    });
                }
            }
            0x03 => cur.skip(n as usize * sz_tbl(TBL_FIELD)), // FieldPtr
            TBL_FIELD => {
                for i in 0..n {
                    let flags = cur.u16();
                    let name = read_str(strings, cur.idx(str_w));
                    let signature = read_blob(blobs, cur.idx(blob_w));
                    let field_type = sig::parse_field_sig(&signature);
                    fields.push(FieldDef {
                        token: Token::new(TBL_FIELD, i + 1),
                        flags,
                        name,
                        signature,
                        field_type,
                        owner_type: Token(0),
                    });
                }
            }
            0x05 => cur.skip(n as usize * sz_tbl(TBL_METHOD_DEF)), // MethodPtr
            TBL_METHOD_DEF => {
                for i in 0..n {
                    let rva = cur.u32();
                    let impl_flags = cur.u16();
                    let flags = cur.u16();
                    let name = read_str(strings, cur.idx(str_w));
                    let signature_blob = read_blob(blobs, cur.idx(blob_w));
                    let signature = sig::parse_method_sig(&signature_blob).unwrap_or_default();
                    let param_start = cur.idx(tbl_w(TBL_PARAM));
                    methods.push(MethodDef {
                        token: Token::new(TBL_METHOD_DEF, i + 1),
                        rva,
                        impl_flags,
                        flags,
                        name,
                        signature_blob,
                        signature,
                        param_start,
                        param_end: 0,
                        owner_type: Token(0),
                    });
                }
            }
            0x07 => cur.skip(n as usize * sz_tbl(TBL_PARAM)), // ParamPtr
            TBL_PARAM => {
                for _ in 0..n {
                    let flags = cur.u16();
                    let sequence = cur.u16();
                    let name = read_str(strings, cur.idx(str_w));
                    params.push(ParamDef {
                        flags,
                        sequence,
                        name,
                    });
                }
            }
            TBL_INTERFACE_IMPL => {
                for _ in 0..n {
                    let class = Token::new(TBL_TYPE_DEF, cur.idx(tbl_w(TBL_TYPE_DEF)));
                    let iface = decode_coded(cur.idx(w_tdr), CI_TYPEDEF_OR_REF, 2);
                    interfaces.push((class, iface));
                }
            }
            TBL_MEMBER_REF => {
                for _ in 0..n {
                    let class = decode_coded(cur.idx(w_mrp), CI_MEMBER_REF_PARENT, 3);
                    let name = read_str(strings, cur.idx(str_w));
                    let signature = read_blob(blobs, cur.idx(blob_w));
                    member_refs.push(MemberRef {
                        class,
                        name,
                        signature,
                    });
                }
            }
            TBL_CONSTANT => {
                for _ in 0..n {
                    let elem_type = cur.u16() as u8;
                    let parent = decode_coded(cur.idx(w_hc), CI_HAS_CONSTANT, 2);
                    let value = read_blob(blobs, cur.idx(blob_w));
                    constants.push(ConstantDef {
                        elem_type,
                        parent,
                        value,
                    });
                }
            }
            TBL_CUSTOM_ATTR => {
                for _ in 0..n {
                    let parent = decode_coded(cur.idx(w_hca), CI_HAS_CUSTOM_ATTR, 5);
                    let ctor = decode_coded(cur.idx(w_cat), CI_CUSTOM_ATTR_TYPE, 3);
                    let value = read_blob(blobs, cur.idx(blob_w));
                    custom_attrs.push(CustomAttr {
                        parent,
                        ctor,
                        value,
                    });
                }
            }
            TBL_FIELD_MARSHAL => {
                let row = (if w_hfm { 4 } else { 2 }) + sz_blob;
                cur.skip(n as usize * row);
            }
            TBL_DECL_SECURITY => {
                let row = 2 + (if w_hds { 4 } else { 2 }) + sz_blob;
                cur.skip(n as usize * row);
            }
            TBL_CLASS_LAYOUT => {
                let row = 2 + 4 + sz_tbl(TBL_TYPE_DEF);
                cur.skip(n as usize * row);
            }
            TBL_FIELD_LAYOUT => {
                let row = 4 + sz_tbl(TBL_FIELD);
                cur.skip(n as usize * row);
            }
            TBL_STAND_ALONE_SIG => {
                for _ in 0..n {
                    stand_alone_sigs.push(read_blob(blobs, cur.idx(blob_w)));
                }
            }
            TBL_EVENT_MAP => {
                for _ in 0..n {
                    let parent = Token::new(TBL_TYPE_DEF, cur.idx(tbl_w(TBL_TYPE_DEF)));
                    let event_start = cur.idx(tbl_w(TBL_EVENT));
                    event_maps.push((parent, event_start));
                }
            }
            0x13 => cur.skip(n as usize * sz_tbl(TBL_EVENT)), // EventPtr
            TBL_EVENT => {
                for _ in 0..n {
                    let flags = cur.u16();
                    let name = read_str(strings, cur.idx(str_w));
                    let etype = decode_coded(cur.idx(w_tdr), CI_TYPEDEF_OR_REF, 2);
                    raw_events.push((flags, name, etype));
                }
            }
            TBL_PROPERTY_MAP => {
                for _ in 0..n {
                    let parent = Token::new(TBL_TYPE_DEF, cur.idx(tbl_w(TBL_TYPE_DEF)));
                    let prop_start = cur.idx(tbl_w(TBL_PROPERTY));
                    prop_maps.push((parent, prop_start));
                }
            }
            0x16 => cur.skip(n as usize * sz_tbl(TBL_PROPERTY)), // PropertyPtr
            TBL_PROPERTY => {
                for _ in 0..n {
                    let flags = cur.u16();
                    let name = read_str(strings, cur.idx(str_w));
                    let signature = read_blob(blobs, cur.idx(blob_w));
                    raw_props.push((flags, name, signature));
                }
            }
            TBL_METHOD_SEMANTICS => {
                for _ in 0..n {
                    let sem = cur.u16();
                    let method = Token::new(TBL_METHOD_DEF, cur.idx(tbl_w(TBL_METHOD_DEF)));
                    let assoc = decode_coded(cur.idx(w_hs), CI_HAS_SEMANTICS, 1);
                    method_semantics.push((sem, method, assoc));
                }
            }
            TBL_METHOD_IMPL => {
                let row = sz_tbl(TBL_TYPE_DEF) + (if w_mdr { 4 } else { 2 }) * 2;
                cur.skip(n as usize * row);
            }
            TBL_MODULE_REF => {
                for _ in 0..n {
                    module_refs.push(read_str(strings, cur.idx(str_w)));
                }
            }
            TBL_TYPE_SPEC => {
                for _ in 0..n {
                    type_specs.push(read_blob(blobs, cur.idx(blob_w)));
                }
            }
            TBL_IMPL_MAP => {
                for _ in 0..n {
                    let mapping_flags = cur.u16();
                    let member = decode_coded(cur.idx(w_mf), CI_MEMBER_FORWARDED, 1);
                    let import_name = read_str(strings, cur.idx(str_w));
                    let scope = cur.idx(tbl_w(TBL_MODULE_REF));
                    raw_impl_maps.push((mapping_flags, member, import_name, scope));
                }
            }
            TBL_FIELD_RVA => {
                for _ in 0..n {
                    let rva = cur.u32();
                    let field = Token::new(TBL_FIELD, cur.idx(tbl_w(TBL_FIELD)));
                    field_rvas.insert(field, rva);
                }
            }
            0x1E | 0x1F => cur.skip(n as usize * 8), // ENCLog, ENCMap
            TBL_ASSEMBLY => {
                for i in 0..n {
                    let _hash = cur.u32();
                    let maj = cur.u16();
                    let min = cur.u16();
                    let bld = cur.u16();
                    let rev = cur.u16();
                    let _flags = cur.u32();
                    let _pk = cur.idx(blob_w);
                    let name = read_str(strings, cur.idx(str_w));
                    let culture = read_str(strings, cur.idx(str_w));
                    if i == 0 {
                        assembly = Some(AssemblyInfo {
                            name,
                            version: (maj, min, bld, rev),
                            culture,
                        });
                    }
                }
            }
            0x21 => cur.skip(n as usize * 4), // AssemblyProcessor
            0x22 => cur.skip(n as usize * 12), // AssemblyOS
            TBL_ASSEMBLY_REF => {
                for _ in 0..n {
                    let maj = cur.u16();
                    let min = cur.u16();
                    let bld = cur.u16();
                    let rev = cur.u16();
                    let _flags = cur.u32();
                    let _pk = cur.idx(blob_w);
                    let name = read_str(strings, cur.idx(str_w));
                    let culture = read_str(strings, cur.idx(str_w));
                    let _hash = cur.idx(blob_w);
                    assembly_refs.push(AssemblyRef {
                        name,
                        version: (maj, min, bld, rev),
                        culture,
                    });
                }
            }
            0x24 => cur.skip(n as usize * (4 + sz_tbl(TBL_ASSEMBLY_REF))),
            0x25 => cur.skip(n as usize * (12 + sz_tbl(TBL_ASSEMBLY_REF))),
            TBL_FILE => {
                let row = 4 + sz_str + sz_blob;
                cur.skip(n as usize * row);
            }
            TBL_EXPORTED_TYPE => {
                let row = 4 + 4 + sz_str * 2 + (if w_imp { 4 } else { 2 });
                cur.skip(n as usize * row);
            }
            TBL_MANIFEST_RESOURCE => {
                let row = 4 + 4 + sz_str + (if w_imp { 4 } else { 2 });
                cur.skip(n as usize * row);
            }
            TBL_NESTED_CLASS => {
                for _ in 0..n {
                    let nested = Token::new(TBL_TYPE_DEF, cur.idx(tbl_w(TBL_TYPE_DEF)));
                    let enclosing = Token::new(TBL_TYPE_DEF, cur.idx(tbl_w(TBL_TYPE_DEF)));
                    nested_enclosing.insert(nested, enclosing);
                }
            }
            TBL_GENERIC_PARAM => {
                for _ in 0..n {
                    let number = cur.u16();
                    let flags = cur.u16();
                    let owner = decode_coded(cur.idx(w_tmd), CI_TYPE_OR_METHOD_DEF, 1);
                    let name = read_str(strings, cur.idx(str_w));
                    generic_params.push(GenericParam {
                        number,
                        flags,
                        owner,
                        name,
                        constraints: Vec::new(),
                    });
                }
            }
            TBL_METHOD_SPEC => {
                for _ in 0..n {
                    let method = decode_coded(cur.idx(w_mdr), CI_METHOD_DEF_OR_REF, 1);
                    let instantiation = read_blob(blobs, cur.idx(blob_w));
                    method_specs.push(MethodSpec {
                        method,
                        instantiation,
                    });
                }
            }
            TBL_GENERIC_PARAM_CONSTRAINT => {
                let w_gp = tbl_w(TBL_GENERIC_PARAM);
                for _ in 0..n {
                    let owner_row = cur.idx(w_gp);
                    let constraint = decode_coded(cur.idx(w_tdr), CI_TYPEDEF_OR_REF, 2);
                    if owner_row >= 1
                        && let Some(gp) = generic_params.get_mut((owner_row - 1) as usize)
                    {
                        gp.constraints.push(constraint);
                    }
                }
            }
            _ => {
                // Unknown future table — stop reading further tables.
                break;
            }
        }
    }

    // Fill end ranges on TypeDef and MethodDef, and back-link owners.
    let field_total = fields.len() as u32 + 1;
    let method_total = methods.len() as u32 + 1;
    let param_total = params.len() as u32 + 1;

    for i in 0..type_defs.len() {
        let f_end = type_defs
            .get(i + 1)
            .map(|t| t.field_start)
            .unwrap_or(field_total);
        let m_end = type_defs
            .get(i + 1)
            .map(|t| t.method_start)
            .unwrap_or(method_total);
        type_defs[i].field_end = f_end;
        type_defs[i].method_end = m_end;
        let owner = type_defs[i].token;
        let fs = type_defs[i].field_start.saturating_sub(1) as usize;
        let fe = f_end.saturating_sub(1).min(fields.len() as u32) as usize;
        for f in fields.get_mut(fs..fe).into_iter().flatten() {
            f.owner_type = owner;
        }
        let ms = type_defs[i].method_start.saturating_sub(1) as usize;
        let me = m_end.saturating_sub(1).min(methods.len() as u32) as usize;
        for m in methods.get_mut(ms..me).into_iter().flatten() {
            m.owner_type = owner;
        }
    }

    for i in 0..methods.len() {
        methods[i].param_end = methods
            .get(i + 1)
            .map(|m| m.param_start)
            .unwrap_or(param_total);
    }

    // Build properties & events with their owners and getter/setter/adder/remover.
    let mut properties: Vec<PropertyDef> = raw_props
        .into_iter()
        .map(|(flags, name, signature)| PropertyDef {
            flags,
            name,
            signature,
            owner_type: Token(0),
            getter: None,
            setter: None,
        })
        .collect();
    for i in 0..prop_maps.len() {
        let (owner, start) = prop_maps[i];
        let end = prop_maps
            .get(i + 1)
            .map(|x| x.1)
            .unwrap_or(properties.len() as u32 + 1);
        let s = start.saturating_sub(1) as usize;
        let e = end.saturating_sub(1).min(properties.len() as u32) as usize;
        for p in properties.get_mut(s..e).into_iter().flatten() {
            p.owner_type = owner;
        }
    }

    let mut events: Vec<EventDef> = raw_events
        .into_iter()
        .map(|(flags, name, event_type)| EventDef {
            flags,
            name,
            event_type,
            owner_type: Token(0),
            adder: None,
            remover: None,
        })
        .collect();
    for i in 0..event_maps.len() {
        let (owner, start) = event_maps[i];
        let end = event_maps
            .get(i + 1)
            .map(|x| x.1)
            .unwrap_or(events.len() as u32 + 1);
        let s = start.saturating_sub(1) as usize;
        let e = end.saturating_sub(1).min(events.len() as u32) as usize;
        for ev in events.get_mut(s..e).into_iter().flatten() {
            ev.owner_type = owner;
        }
    }

    for (sem, method, assoc) in method_semantics {
        match assoc.table() {
            TBL_PROPERTY => {
                if let Some(p) = assoc
                    .row()
                    .checked_sub(1)
                    .and_then(|i| properties.get_mut(i as usize))
                {
                    if (sem & 0x0002) != 0 {
                        p.getter = Some(method);
                    }
                    if (sem & 0x0001) != 0 {
                        p.setter = Some(method);
                    }
                }
            }
            TBL_EVENT => {
                if let Some(ev) = assoc
                    .row()
                    .checked_sub(1)
                    .and_then(|i| events.get_mut(i as usize))
                {
                    if (sem & 0x0008) != 0 {
                        ev.adder = Some(method);
                    }
                    if (sem & 0x0010) != 0 {
                        ev.remover = Some(method);
                    }
                }
            }
            _ => {}
        }
    }

    let pinvokes: Vec<PInvokeInfo> = raw_impl_maps
        .into_iter()
        .map(|(mapping_flags, member, import_name, scope)| {
            let module_name = scope
                .checked_sub(1)
                .and_then(|i| module_refs.get(i as usize))
                .cloned()
                .unwrap_or_default();
            PInvokeInfo {
                mapping_flags,
                member,
                import_name,
                module_name,
            }
        })
        .collect();

    let mut method_by_va = HashMap::new();
    let mut method_by_token = HashMap::new();
    for (idx, m) in methods.iter().enumerate() {
        method_by_token.insert(m.token, idx);
        if m.rva != 0 {
            method_by_va
                .entry(image_base + m.rva as u64)
                .or_insert(idx);
        }
    }

    Some(Assembly {
        image_base,
        runtime_version,
        cli_flags,
        entry_point_token,
        module_name,
        assembly,
        assembly_refs,
        module_refs,
        type_refs,
        type_defs,
        fields,
        methods,
        params,
        interfaces,
        member_refs,
        type_specs,
        stand_alone_sigs,
        method_specs,
        pinvokes,
        properties,
        events,
        custom_attrs,
        generic_params,
        constants,
        nested_enclosing,
        field_rvas,
        us_heap: us_heap.to_vec(),
        method_by_va,
        method_by_token,
        local_names: HashMap::new(),
        r2r_entry_points: Vec::new(),
    })
}

/// Decode ReadyToRun (R2R) native `MethodDef` entrypoints from `IMAGE_COR20_HEADER.ManagedNativeHeader`.
/// Returns `(native_rva, MethodDef token)` pairs.
fn parse_r2r_entry_points(obj: &Obj, image_base: u64, cor20: &[u8]) -> Vec<(u32, Token)> {
    let mut out = Vec::new();
    if cor20.len() < 72 {
        return out;
    }
    let mnh_rva = u32::from_le_bytes([cor20[64], cor20[65], cor20[66], cor20[67]]);
    if mnh_rva == 0 {
        return out;
    }
    let Some(rtr) = rva_slice_with_base(obj, image_base, mnh_rva) else {
        return out;
    };
    if rtr.len() < 16 || &rtr[0..4] != b"RTR\0" {
        return out;
    }
    let n_sec = u32::from_le_bytes([rtr[12], rtr[13], rtr[14], rtr[15]]) as usize;
    let mut rf_sec: Option<(u32, usize)> = None;
    let mut ep_sec: Option<(u32, usize)> = None;
    for i in 0..n_sec.min(64) {
        let o = 16 + i * 12;
        if o + 12 > rtr.len() {
            break;
        }
        let sec_type = u32::from_le_bytes([rtr[o], rtr[o + 1], rtr[o + 2], rtr[o + 3]]);
        let sec_rva = u32::from_le_bytes([rtr[o + 4], rtr[o + 5], rtr[o + 6], rtr[o + 7]]);
        let sec_sz = u32::from_le_bytes([rtr[o + 8], rtr[o + 9], rtr[o + 10], rtr[o + 11]]) as usize;
        match sec_type {
            102 => rf_sec = Some((sec_rva, sec_sz)), // READYTORUN_SECTION_RUNTIME_FUNCTIONS
            103 => ep_sec = Some((sec_rva, sec_sz)), // READYTORUN_SECTION_METHODDEF_ENTRYPOINTS
            _ => {}
        }
    }
    let (Some((rf_rva, rf_sz)), Some((ep_rva, ep_sz))) = (rf_sec, ep_sec) else {
        return out;
    };
    let (Some(rf_buf), Some(ep_buf)) = (
        rva_slice_with_base(obj, image_base, rf_rva),
        rva_slice_with_base(obj, image_base, ep_rva),
    ) else {
        return out;
    };
    let rf_buf = &rf_buf[..rf_sz.min(rf_buf.len())];
    let ep_buf = &ep_buf[..ep_sz.min(ep_buf.len())];
    let rf_count = rf_buf.len() / 12;

    fn read_r2r_varint(buf: &[u8], pos: usize) -> Option<(u32, usize)> {
        let b0 = *buf.get(pos)?;
        if (b0 & 1) == 0 {
            Some(((b0 >> 1) as u32, pos + 1))
        } else if (b0 & 2) == 0 {
            let b1 = *buf.get(pos + 1)? as u32;
            Some((((b0 >> 2) as u32) | (b1 << 6), pos + 2))
        } else if (b0 & 4) == 0 {
            let b1 = *buf.get(pos + 1)? as u32;
            let b2 = *buf.get(pos + 2)? as u32;
            Some((((b0 >> 3) as u32) | (b1 << 5) | (b2 << 13), pos + 3))
        } else if (b0 & 8) == 0 {
            let b1 = *buf.get(pos + 1)? as u32;
            let b2 = *buf.get(pos + 2)? as u32;
            let b3 = *buf.get(pos + 3)? as u32;
            Some((((b0 >> 4) as u32) | (b1 << 4) | (b2 << 12) | (b3 << 20), pos + 4))
        } else {
            let b = buf.get(pos + 1..pos + 5)?;
            Some((u32::from_le_bytes([b[0], b[1], b[2], b[3]]), pos + 5))
        }
    }

    let Some((hdr, p0)) = read_r2r_varint(ep_buf, 0) else {
        return out;
    };
    let esz = 1usize << (hdr & 3);
    let count = (hdr >> 2) as usize;
    if esz > 4 || count > 500_000 {
        return out;
    }
    for idx in 0..count {
        let blk = idx / 16;
        let boff_pos = p0 + blk * esz;
        let Some(slice) = ep_buf.get(boff_pos..boff_pos + esz) else {
            break;
        };
        let mut b_off = 0usize;
        for (k, &byte) in slice.iter().enumerate() {
            b_off |= (byte as usize) << (k * 8);
        }
        let mut cur = b_off;
        let mut ok = true;
        for _ in 0..(idx % 16) {
            if let Some((_, next)) = read_r2r_varint(ep_buf, cur) {
                cur = next;
            } else {
                ok = false;
                break;
            }
        }
        if !ok {
            continue;
        }
        let Some((delta, _)) = read_r2r_varint(ep_buf, cur) else {
            continue;
        };
        if delta == 0 {
            continue;
        }
        let Some((ep_val, _)) = read_r2r_varint(ep_buf, cur + delta as usize) else {
            continue;
        };
        let rf_idx = (ep_val >> 1) as usize;
        if rf_idx < rf_count {
            let r = rf_idx * 12;
            let begin_rva = u32::from_le_bytes([rf_buf[r], rf_buf[r + 1], rf_buf[r + 2], rf_buf[r + 3]]);
            if begin_rva != 0 {
                let mtok = Token(((TBL_METHOD_DEF as u32) << 24) | ((idx as u32) + 1));
                out.push((begin_rva, mtok));
            }
        }
    }
    out
}
