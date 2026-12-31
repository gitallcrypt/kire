//! WebAssembly (`.wasm`) binary module parser, WAT disassembler, and
//! structured C-like decompiler.

pub mod bytecode;
pub mod decompile;

use std::collections::HashMap;

/// WebAssembly binary magic (`\0asm`) + version 1 (`01 00 00 00`).
pub const WASM_MAGIC: &[u8; 8] = b"\x00asm\x01\x00\x00\x00";

/// Quick magic check for a WebAssembly v1 binary module.
pub fn is_wasm_file(data: &[u8]) -> bool {
    data.len() >= 8 && &data[0..8] == WASM_MAGIC
}

/// WebAssembly value type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValType {
    I32,
    I64,
    F32,
    F64,
    V128,
    FuncRef,
    ExternRef,
    ExnRef,
}

impl ValType {
    pub fn from_byte(b: u8) -> Option<Self> {
        match b {
            0x7f => Some(Self::I32),
            0x7e => Some(Self::I64),
            0x7d => Some(Self::F32),
            0x7c => Some(Self::F64),
            0x7b => Some(Self::V128),
            0x70 => Some(Self::FuncRef),
            0x6f => Some(Self::ExternRef),
            0x69 => Some(Self::ExnRef),
            _ => None,
        }
    }

    pub fn wat_name(self) -> &'static str {
        match self {
            Self::I32 => "i32",
            Self::I64 => "i64",
            Self::F32 => "f32",
            Self::F64 => "f64",
            Self::V128 => "v128",
            Self::FuncRef => "funcref",
            Self::ExternRef => "externref",
            Self::ExnRef => "exnref",
        }
    }

    pub fn c_name(self) -> &'static str {
        match self {
            Self::I32 => "int32_t",
            Self::I64 => "int64_t",
            Self::F32 => "float",
            Self::F64 => "double",
            Self::V128 => "v128_t",
            Self::FuncRef => "void*",
            Self::ExternRef => "void*",
            Self::ExnRef => "void*",
        }
    }
}

/// Function type signature (`(params) -> (results)`).
#[derive(Debug, Clone)]
pub struct FuncType {
    pub params: Vec<ValType>,
    pub results: Vec<ValType>,
}

/// Imported entity kind.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub enum ImportKind {
    Func(u32), // type_idx
    Table,
    Memory,
    Global(ValType, bool),
    Tag(u32), // type_idx
}

/// Imported entity from Section 2.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct WasmImport {
    pub module: String,
    pub name: String,
    pub kind: ImportKind,
}

/// Export kind (Section 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportKind {
    Func,
    Table,
    Memory,
    Global,
    Tag,
}

/// Exported entity from Section 7.
#[derive(Debug, Clone)]
pub struct WasmExport {
    pub name: String,
    pub kind: ExportKind,
    pub index: u32,
}

/// Global variable definition from Section 6.
#[derive(Debug, Clone)]
pub struct WasmGlobal {
    pub val_type: ValType,
    pub mutable: bool,
    pub init_val: Option<i64>,
}

/// Exception tag definition from Section 13 (or Tag import).
#[derive(Debug, Clone)]
pub struct WasmTag {
    pub type_idx: u32,
    pub name: String,
}

/// Active/passive linear memory data segment from Section 11.
#[derive(Debug, Clone)]
pub struct DataSegment {
    pub offset: Option<u32>,
    pub data: Vec<u8>,
}

/// A defined function body from Section 10.
#[derive(Debug, Clone)]
pub struct WasmFunc {
    /// Global function index (after imported functions).
    pub func_idx: u32,
    /// Index into `module.types`.
    pub type_idx: u32,
    /// Resolved display name (export name, `name` custom section, or `func_N`).
    pub name: String,
    /// Whether this function is exported.
    pub exported: bool,
    /// File offset where the function's bytecode begins (used as Kire VA).
    pub code_offset: u64,
    /// Local variable types (excluding parameters; parameters come from `FuncType`).
    pub locals: Vec<ValType>,
    /// Optional local names from the `name` custom section (`local_idx -> name`).
    pub local_names: HashMap<u32, String>,
    /// Raw WASM instruction bytes (up to and including trailing `0x0b` `end`).
    pub body: Vec<u8>,
}

/// Parsed WebAssembly module.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct WasmModule {
    pub module_name: Option<String>,
    pub types: Vec<FuncType>,
    pub imports: Vec<WasmImport>,
    pub imported_funcs: Vec<(String, String, u32)>, // (module, name, type_idx)
    pub funcs: Vec<WasmFunc>,
    pub exports: Vec<WasmExport>,
    pub globals: Vec<WasmGlobal>,
    pub tags: Vec<WasmTag>,
    pub start_func: Option<u32>,
    /// Indirect function table mapping (`table_slot -> global_func_idx`) from Section 9 (`Element`).
    pub table_funcs: HashMap<u32, u32>,
    pub data_segments: Vec<DataSegment>,
}

impl WasmModule {
    /// Look up a function's display name by global function index (imports + defined).
    pub fn func_name(&self, idx: u32) -> String {
        let ni = self.imported_funcs.len() as u32;
        if idx < ni {
            let (m, n, _) = &self.imported_funcs[idx as usize];
            if m.is_empty() {
                n.clone()
            } else {
                format!("{m}.{n}")
            }
        } else if let Some(f) = self.funcs.get((idx - ni) as usize) {
            f.name.clone()
        } else {
            format!("func_{idx}")
        }
    }

    /// Look up a function's `FuncType` by global function index.
    pub fn func_type(&self, idx: u32) -> Option<&FuncType> {
        let ni = self.imported_funcs.len() as u32;
        let tidx = if idx < ni {
            self.imported_funcs[idx as usize].2
        } else {
            self.funcs.get((idx - ni) as usize)?.type_idx
        };
        self.types.get(tidx as usize)
    }

    /// Look up a tag's display name by tag index.
    pub fn tag_name(&self, idx: u32) -> String {
        self.tags
            .get(idx as usize)
            .map(|t| t.name.clone())
            .unwrap_or_else(|| format!("tag_{idx}"))
    }

    /// Look up a tag's `FuncType` (exception payload types) by tag index.
    pub fn tag_type(&self, idx: u32) -> Option<&FuncType> {
        let tidx = self.tags.get(idx as usize)?.type_idx;
        self.types.get(tidx as usize)
    }

    /// Look up a defined function by its `code_offset` VA.
    pub fn func_by_va(&self, va: u64) -> Option<&WasmFunc> {
        self.funcs.iter().find(|f| f.code_offset == va)
    }

    /// Look up a defined function's VA by global function index.
    pub fn func_va(&self, idx: u32) -> Option<u64> {
        let ni = self.imported_funcs.len() as u32;
        if idx < ni {
            None
        } else {
            self.funcs.get((idx - ni) as usize).map(|f| f.code_offset)
        }
    }

    /// Resolve an indirect function-table slot (from Section 9 `Element`) to a function name.
    pub fn table_func_name(&self, slot: u32) -> Option<String> {
        self.table_funcs.get(&slot).map(|&fidx| self.func_name(fidx))
    }

    /// Read a little-endian `u32` from active linear-memory `DataSegment`s at `addr`.
    pub fn read_u32(&self, addr: u32) -> Option<u32> {
        for seg in &self.data_segments {
            let Some(base) = seg.offset else { continue };
            if let Some(off) = addr.checked_sub(base)
                && let Some(v) = crate::util::bytes::u32_le(&seg.data, off as usize)
            {
                return Some(v);
            }
        }
        None
    }

    /// Read a NUL-terminated printable ASCII string from linear memory `DataSegment`s at `addr`.
    pub fn read_cstr(&self, addr: u32) -> Option<String> {
        for seg in &self.data_segments {
            let Some(base) = seg.offset else { continue };
            if addr >= base && (addr - base) < seg.data.len() as u32 {
                let start = (addr - base) as usize;
                let slice = &seg.data[start..];
                let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len().min(128));
                if (2..=128).contains(&end) && slice[..end].iter().all(|&b| (0x20..=0x7e).contains(&b) || b == b'\n' || b == b'\t') {
                    return Some(String::from_utf8_lossy(&slice[..end]).into_owned());
                }
            }
        }
        None
    }
}

/// Binary cursor for LEB128 & WASM section parsing.
pub(crate) struct Reader<'a> {
    pub data: &'a [u8],
    pub pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub fn eof(&self) -> bool {
        self.pos >= self.data.len()
    }

    pub fn u8(&mut self) -> Result<u8, String> {
        let b = *self.data.get(self.pos).ok_or("unexpected EOF in WASM")?;
        self.pos += 1;
        Ok(b)
    }

    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self.pos.checked_add(n).ok_or("WASM offset overflow")?;
        if end > self.data.len() {
            return Err("unexpected EOF in WASM".into());
        }
        let s = &self.data[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    pub fn u32(&mut self) -> Result<u32, String> {
        let mut res = 0u32;
        let mut shift = 0u32;
        loop {
            let b = self.u8()?;
            res |= ((b & 0x7f) as u32).wrapping_shl(shift);
            if (b & 0x80) == 0 {
                return Ok(res);
            }
            shift += 7;
            if shift >= 35 {
                return Err("WASM u32 LEB128 overflow".into());
            }
        }
    }

    pub fn i32(&mut self) -> Result<i32, String> {
        let mut res = 0i32;
        let mut shift = 0u32;
        loop {
            let b = self.u8()?;
            res |= ((b & 0x7f) as i32).wrapping_shl(shift);
            shift += 7;
            if (b & 0x80) == 0 {
                if shift < 32 && (b & 0x40) != 0 {
                    res |= !0i32 << shift;
                }
                return Ok(res);
            }
            if shift >= 35 {
                return Err("WASM i32 LEB128 overflow".into());
            }
        }
    }

    pub fn i64(&mut self) -> Result<i64, String> {
        let mut res = 0i64;
        let mut shift = 0u32;
        loop {
            let b = self.u8()?;
            res |= ((b & 0x7f) as i64).wrapping_shl(shift);
            shift += 7;
            if (b & 0x80) == 0 {
                if shift < 64 && (b & 0x40) != 0 {
                    res |= !0i64 << shift;
                }
                return Ok(res);
            }
            if shift >= 70 {
                return Err("WASM i64 LEB128 overflow".into());
            }
        }
    }

    pub fn f32(&mut self) -> Result<f32, String> {
        let b = self.bytes(4)?;
        crate::util::bytes::f32_le(b, 0).ok_or_else(|| "unexpected EOF in WASM".into())
    }

    pub fn f64(&mut self) -> Result<f64, String> {
        let b = self.bytes(8)?;
        crate::util::bytes::f64_le(b, 0).ok_or_else(|| "unexpected EOF in WASM".into())
    }

    pub fn name(&mut self) -> Result<String, String> {
        let len = self.u32()? as usize;
        let b = self.bytes(len)?;
        Ok(String::from_utf8_lossy(b).into_owned())
    }
}

/// Skip a constant init expression (ending in `0x0b`), returning its integer value if simple.
fn read_init_expr(r: &mut Reader<'_>) -> Result<Option<i64>, String> {
    let mut val = None;
    loop {
        let op = r.u8()?;
        match op {
            0x0b => return Ok(val),
            0x41 => val = Some(r.i32()? as i64),
            0x42 => val = Some(r.i64()?),
            0x43 => {
                let _ = r.f32()?;
            }
            0x44 => {
                let _ = r.f64()?;
            }
            0x23 => {
                let _ = r.u32()?; // global.get
            }
            0xd0 => {
                let _ = r.u8()?; // ref.null
            }
            0xd2 => {
                let _ = r.u32()?; // ref.func
            }
            _ => {
                // Skip unknown init op until 0x0b
            }
        }
    }
}

fn skip_limits(r: &mut Reader<'_>) -> Result<(), String> {
    let flags = r.u8()?;
    let _min = r.u32()?;
    if (flags & 1) != 0 {
        let _max = r.u32()?;
    }
    Ok(())
}

/// Parse a WebAssembly v1 binary module.
pub fn parse(data: &[u8]) -> Result<WasmModule, String> {
    if !is_wasm_file(data) {
        return Err("not a WebAssembly binary module".into());
    }
    let mut r = Reader::new(data);
    r.pos = 8;

    let mut module_name = None;
    let mut types = Vec::new();
    let mut imports = Vec::new();
    let mut imported_funcs = Vec::new();
    let mut func_type_idxs = Vec::new();
    let mut exports = Vec::new();
    let mut globals = Vec::new();
    let mut tags: Vec<WasmTag> = Vec::new();
    let mut start_func = None;
    let mut table_funcs: HashMap<u32, u32> = HashMap::new();
    let mut data_segments = Vec::new();
    let mut code_bodies: Vec<(u64, Vec<ValType>, Vec<u8>)> = Vec::new();
    let mut custom_func_names: HashMap<u32, String> = HashMap::new();
    let mut custom_local_names: HashMap<u32, HashMap<u32, String>> = HashMap::new();

    while !r.eof() {
        let sec_id = r.u8()?;
        let sec_len = r.u32()? as usize;
        let sec_start = r.pos;
        let sec_bytes = r.bytes(sec_len)?;
        let mut sr = Reader::new(sec_bytes);

        match sec_id {
            // Custom section (`name`)
            0 => {
                if let Ok(cname) = sr.name()
                    && cname == "name"
                {
                    parse_name_section(
                        &mut sr,
                        &mut module_name,
                        &mut custom_func_names,
                        &mut custom_local_names,
                    );
                }
            }
            // Type section
            1 => {
                let n = sr.u32()?;
                for _ in 0..n {
                    let form = sr.u8()?;
                    if form != 0x60 {
                        return Err(format!("unsupported WASM type form 0x{form:02x}"));
                    }
                    let np = sr.u32()?;
                    let mut params = Vec::with_capacity((np as usize).min(1024));
                    for _ in 0..np {
                        params.push(ValType::from_byte(sr.u8()?).unwrap_or(ValType::I32));
                    }
                    let nr = sr.u32()?;
                    let mut results = Vec::with_capacity((nr as usize).min(1024));
                    for _ in 0..nr {
                        results.push(ValType::from_byte(sr.u8()?).unwrap_or(ValType::I32));
                    }
                    types.push(FuncType { params, results });
                }
            }
            // Import section
            2 => {
                let n = sr.u32()?;
                for _ in 0..n {
                    let module = sr.name()?;
                    let name = sr.name()?;
                    let kind_b = sr.u8()?;
                    let kind = match kind_b {
                        0x00 => {
                            let tidx = sr.u32()?;
                            imported_funcs.push((module.clone(), name.clone(), tidx));
                            ImportKind::Func(tidx)
                        }
                        0x01 => {
                            let _et = sr.u8()?;
                            skip_limits(&mut sr)?;
                            ImportKind::Table
                        }
                        0x02 => {
                            skip_limits(&mut sr)?;
                            ImportKind::Memory
                        }
                        0x03 => {
                            let vt = ValType::from_byte(sr.u8()?).unwrap_or(ValType::I32);
                            let mut_b = sr.u8()? != 0;
                            ImportKind::Global(vt, mut_b)
                        }
                        0x04 => {
                            let _attr = sr.u8()?;
                            let tidx = sr.u32()?;
                            tags.push(WasmTag {
                                type_idx: tidx,
                                name: name.clone(),
                            });
                            ImportKind::Tag(tidx)
                        }
                        _ => break,
                    };
                    imports.push(WasmImport { module, name, kind });
                }
            }
            // Function section
            3 => {
                let n = sr.u32()?;
                for _ in 0..n {
                    func_type_idxs.push(sr.u32()?);
                }
            }
            // Global section
            6 => {
                let n = sr.u32()?;
                for _ in 0..n {
                    let vt = ValType::from_byte(sr.u8()?).unwrap_or(ValType::I32);
                    let mutable = sr.u8()? != 0;
                    let init_val = read_init_expr(&mut sr).ok().flatten();
                    globals.push(WasmGlobal {
                        val_type: vt,
                        mutable,
                        init_val,
                    });
                }
            }
            // Export section
            7 => {
                let n = sr.u32()?;
                for _ in 0..n {
                    let name = sr.name()?;
                    let kind = match sr.u8()? {
                        0x00 => ExportKind::Func,
                        0x01 => ExportKind::Table,
                        0x02 => ExportKind::Memory,
                        0x03 => ExportKind::Global,
                        0x04 => ExportKind::Tag,
                        _ => continue,
                    };
                    let index = sr.u32()?;
                    exports.push(WasmExport { name, kind, index });
                }
            }
            // Start section
            8 => {
                start_func = Some(sr.u32()?);
            }
            // Element section (indirect function table initialization)
            9 => {
                let n = sr.u32()?;
                for _ in 0..n {
                    let flags = sr.u32()?;
                    match flags {
                        // Active segment for table 0 with function indices
                        0 => {
                            let base = read_init_expr(&mut sr).ok().flatten().unwrap_or(0) as u32;
                            let count = sr.u32()?;
                            for k in 0..count {
                                let fidx = sr.u32()?;
                                table_funcs.insert(base.wrapping_add(k), fidx);
                            }
                        }
                        // Active segment with explicit table index and elemkind
                        2 => {
                            let _tbl = sr.u32()?;
                            let base = read_init_expr(&mut sr).ok().flatten().unwrap_or(0) as u32;
                            let _kind = sr.u8()?;
                            let count = sr.u32()?;
                            for k in 0..count {
                                let fidx = sr.u32()?;
                                table_funcs.insert(base.wrapping_add(k), fidx);
                            }
                        }
                        _ => break,
                    }
                }
            }
            // Code section
            10 => {
                let n = sr.u32()?;
                for _ in 0..n {
                    let body_len = sr.u32()? as usize;
                    let body_start_in_sec = sr.pos;
                    let body_bytes = sr.bytes(body_len)?;
                    let mut br = Reader::new(body_bytes);
                    let local_decl_count = br.u32()?;
                    let mut locals = Vec::new();
                    for _ in 0..local_decl_count {
                        let cnt = br.u32()?;
                        let vt = ValType::from_byte(br.u8()?).unwrap_or(ValType::I32);
                        for _ in 0..cnt.min(4096) {
                            locals.push(vt);
                        }
                    }
                    let code_offset = (sec_start + body_start_in_sec + br.pos) as u64;
                    let code = br.data[br.pos..].to_vec();
                    code_bodies.push((code_offset, locals, code));
                }
            }
            // Data section
            11 => {
                let n = sr.u32()?;
                for _ in 0..n {
                    let flags = sr.u32()?;
                    let offset = match flags {
                        0 => read_init_expr(&mut sr).ok().flatten().map(|v| v as u32),
                        1 => None, // passive
                        2 => {
                            let _mem = sr.u32()?;
                            read_init_expr(&mut sr).ok().flatten().map(|v| v as u32)
                        }
                        _ => None,
                    };
                    let dlen = sr.u32()? as usize;
                    let seg_data = sr.bytes(dlen)?.to_vec();
                    data_segments.push(DataSegment {
                        offset,
                        data: seg_data,
                    });
                }
            }
            // Tag section (Exception Handling)
            13 => {
                let n = sr.u32()?;
                for _ in 0..n {
                    let _attr = sr.u8()?;
                    let tidx = sr.u32()?;
                    let idx = tags.len();
                    tags.push(WasmTag {
                        type_idx: tidx,
                        name: format!("tag_{idx}"),
                    });
                }
            }
            _ => {}
        }
    }

    // Build export name map for functions and tags
    let mut export_func_names: HashMap<u32, String> = HashMap::new();
    for ex in &exports {
        if ex.kind == ExportKind::Func {
            export_func_names.entry(ex.index).or_insert_with(|| ex.name.clone());
        } else if ex.kind == ExportKind::Tag
            && let Some(tag) = tags.get_mut(ex.index as usize)
        {
            tag.name = ex.name.clone();
        }
    }

    let num_imports = imported_funcs.len() as u32;
    let mut funcs = Vec::with_capacity(code_bodies.len());
    for (i, (code_offset, locals, body)) in code_bodies.into_iter().enumerate() {
        let func_idx = num_imports + i as u32;
        let type_idx = func_type_idxs.get(i).copied().unwrap_or(0);
        let exported = export_func_names.contains_key(&func_idx);
        let name = export_func_names
            .get(&func_idx)
            .cloned()
            .or_else(|| custom_func_names.get(&func_idx).cloned())
            .unwrap_or_else(|| format!("func_{func_idx}"));
        let local_names = custom_local_names.remove(&func_idx).unwrap_or_default();
        funcs.push(WasmFunc {
            func_idx,
            type_idx,
            name,
            exported,
            code_offset,
            locals,
            local_names,
            body,
        });
    }

    Ok(WasmModule {
        module_name,
        types,
        imports,
        imported_funcs,
        funcs,
        exports,
        globals,
        tags,
        start_func,
        table_funcs,
        data_segments,
    })
}

fn parse_name_section(
    sr: &mut Reader<'_>,
    module_name: &mut Option<String>,
    func_names: &mut HashMap<u32, String>,
    local_names: &mut HashMap<u32, HashMap<u32, String>>,
) {
    while !sr.eof() {
        let Ok(sub_id) = sr.u8() else { break };
        let Ok(sub_len) = sr.u32() else { break };
        let Ok(sub_bytes) = sr.bytes(sub_len as usize) else { break };
        let mut r = Reader::new(sub_bytes);
        match sub_id {
            0 => {
                if let Ok(n) = r.name() {
                    *module_name = Some(n);
                }
            }
            1 => {
                if let Ok(cnt) = r.u32() {
                    for _ in 0..cnt {
                        let (Ok(idx), Ok(name)) = (r.u32(), r.name()) else { break };
                        func_names.insert(idx, name);
                    }
                }
            }
            2 => {
                if let Ok(fcnt) = r.u32() {
                    for _ in 0..fcnt {
                        let (Ok(fidx), Ok(lcnt)) = (r.u32(), r.u32()) else { break };
                        let entry = local_names.entry(fidx).or_default();
                        for _ in 0..lcnt {
                            let (Ok(lidx), Ok(name)) = (r.u32(), r.name()) else { break };
                            entry.insert(lidx, name);
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_leb_u32(out: &mut Vec<u8>, mut v: u32) {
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

    fn push_section(out: &mut Vec<u8>, id: u8, payload: &[u8]) {
        out.push(id);
        push_leb_u32(out, payload.len() as u32);
        out.extend_from_slice(payload);
    }

    #[test]
    fn parse_disasm_and_decompile_wasm_factorial_and_add() {
        let mut wasm = Vec::new();
        wasm.extend_from_slice(WASM_MAGIC);

        // Type section:
        //   type 0: (i32, i32) -> i32
        //   type 1: (i32) -> i32
        let types = [
            2, // 2 types
            0x60, 2, 0x7f, 0x7f, 1, 0x7f, // (i32, i32) -> i32
            0x60, 1, 0x7f, 1, 0x7f,       // (i32) -> i32
        ];
        push_section(&mut wasm, 1, &types);

        // Function section: func 0 -> type 0, func 1 -> type 1
        push_section(&mut wasm, 3, &[2, 0, 1]);

        // Export section: "add" -> func 0, "fact" -> func 1
        let mut exp = vec![2];
        exp.push(3);
        exp.extend_from_slice(b"add");
        exp.push(0x00);
        exp.push(0);
        exp.push(4);
        exp.extend_from_slice(b"fact");
        exp.push(0x00);
        exp.push(1);
        push_section(&mut wasm, 7, &exp);

        // Code section:
        //   func 0 (add): local.get 0; local.get 1; i32.add; end
        let body0 = [0, 0x20, 0, 0x20, 1, 0x6a, 0x0b];
        //   func 1 (fact):
        //     local 1: i32 (acc = 1)
        //     i32.const 1; local.set 1
        //     block $exit
        //       loop $top
        //         local.get 0; i32.const 1; i32.le_s; br_if 1
        //         local.get 1; local.get 0; i32.mul; local.set 1
        //         local.get 0; i32.const 1; i32.sub; local.set 0
        //         br 0
        //       end
        //     end
        //     local.get 1
        //     end
        let body1 = [
            1, 1, 0x7f, // 1 local of i32
            0x41, 1, 0x21, 1, // acc = 1
            0x02, 0x40,       // block
            0x03, 0x40,       // loop
            0x20, 0, 0x41, 1, 0x4c, 0x0d, 1, // if (a0 <= 1) break
            0x20, 1, 0x20, 0, 0x6c, 0x21, 1, // acc = acc * a0
            0x20, 0, 0x41, 1, 0x6b, 0x21, 0, // a0 = a0 - 1
            0x0c, 0,          // br 0 (continue)
            0x0b,             // end loop
            0x0b,             // end block
            0x20, 1,          // return acc
            0x0b,
        ];
        let mut code = vec![2];
        push_leb_u32(&mut code, body0.len() as u32);
        code.extend_from_slice(&body0);
        push_leb_u32(&mut code, body1.len() as u32);
        code.extend_from_slice(&body1);
        push_section(&mut wasm, 10, &code);

        assert!(is_wasm_file(&wasm));
        let m = parse(&wasm).expect("parse WASM module");
        assert_eq!(m.funcs.len(), 2);
        assert_eq!(m.funcs[0].name, "add");
        assert_eq!(m.funcs[1].name, "fact");

        let wat = bytecode::disassemble_module(&m);
        assert!(wat.contains("(func $add"), "{wat}");
        assert!(wat.contains("i32.add"), "{wat}");
        assert!(wat.contains("(func $fact"), "{wat}");
        assert!(wat.contains("i32.mul"), "{wat}");

        let dec = decompile::decompile_module(&m);
        assert!(dec.contains("int32_t add(int32_t p0, int32_t p1)"), "{dec}");
        assert!(dec.contains("return p0 + p1;"), "{dec}");
        assert!(dec.contains("int32_t fact(int32_t p0)"), "{dec}");
        assert!(dec.contains("while (1)"), "{dec}");
        assert!(dec.contains("if (p0 <= 1) break;"), "{dec}");
    }

    #[test]
    fn malformed_type_section_huge_param_count_returns_err_not_oom() {
        let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        // Type section: 1 func type, form 0x60, np = 0x7fff_ffff (truncated right after)
        let body = [0x01, 0x60, 0xff, 0xff, 0xff, 0xff, 0x07];
        push_section(&mut wasm, 1, &body);
        assert!(parse(&wasm).is_err());
    }
}
