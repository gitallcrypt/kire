//! Function prototypes: from debug information (DWARF, PDB) and from a table
//! of common library functions. They give a function its parameters (names,
//! types, where they arrive), what it returns, and the arguments of calls
//! to it.

use crate::hmap::HashMap;

use serde_json::{Value, json};

use super::Conv;
use super::ir::Loc;

/// What kind of value a type holds, for the calling convention and for
/// printing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum TKind {
    #[default]
    Int,
    Uint,
    Float,
    Pointer,
    /// A struct, union or array passed by value.
    Aggregate,
    Void,
}

/// A C type, as much of it as the decompiler needs.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct CType {
    /// As C writes it: `const char*`, `struct point*`, `unsigned int`.
    pub text: String,
    /// Bytes (0 when not known).
    pub size: u32,
    pub kind: TKind,
    /// For a pointer: what it points at.
    pub pointee: Option<Box<CType>>,
}

impl CType {
    /// The `void` of a constructor MSVC compiled, which returns the object
    /// all the same: `this`'s type noted, for where a caller uses it
    /// (`returns_after_all`). Change 1010, `KIRE_CONSTRUCTORS_VOID`.
    pub fn constructed(this: CType) -> CType {
        CType { pointee: Some(Box::new(this)), ..CType::void() }
    }

    /// The type with `wchar_t` as wide as the platform has it.
    pub fn with_wide_chars(mut self, wchar: u32) -> CType {
        self.wide_chars(wchar);
        self
    }

    /// `wchar_t` as wide as the platform has it (`Abi::wchar`: 4 bytes, an
    /// `int`, on Unix), here and in what it points at.
    pub fn wide_chars(&mut self, wchar: u32) {
        if wchar == 4 {
            let bare = self.text.trim_start_matches("const ").trim_start_matches("volatile ").trim();
            if bare == "wchar_t" {
                self.size = 4;
                self.kind = TKind::Int;
            }
            if let Some(p) = &mut self.pointee {
                p.wide_chars(wchar);
            }
        }
    }

    pub fn void() -> CType {
        CType {
            text: "void".into(),
            size: 0,
            kind: TKind::Void,
            pointee: None,
        }
    }

    pub fn is_void(&self) -> bool {
        self.kind == TKind::Void
    }

    /// Passed in a floating point register.
    pub fn is_float(&self) -> bool {
        self.kind == TKind::Float
    }

    pub fn to_json(&self) -> Value {
        let k = match self.kind {
            TKind::Int => "i",
            TKind::Uint => "u",
            TKind::Float => "f",
            TKind::Pointer => "p",
            TKind::Aggregate => "a",
            TKind::Void => "v",
        };
        let mut v = json!({ "t": self.text, "s": self.size, "k": k });
        if let Some(p) = &self.pointee {
            v["p"] = p.to_json();
        }
        v
    }

    pub fn from_json(v: &Value) -> Option<CType> {
        let kind = match v.get("k")?.as_str()? {
            "i" => TKind::Int,
            "u" => TKind::Uint,
            "f" => TKind::Float,
            "p" => TKind::Pointer,
            "a" => TKind::Aggregate,
            _ => TKind::Void,
        };
        Some(CType {
            text: v.get("t")?.as_str()?.to_string(),
            size: v.get("s").and_then(Value::as_u64).unwrap_or(0) as u32,
            kind,
            pointee: v.get("p").and_then(CType::from_json).map(Box::new),
        })
    }

    /// `T x` (or `T* x`), for a declaration.
    pub fn declare(&self, name: &str) -> String {
        declare_text(&self.text, name)
    }
}

/// A declaration of `name` with the type C writes as `text` (`int (*)(int)`
/// declares `int (*f)(int)`; `void (*)() (*)(int)`, a pointer to a
/// function returning a function pointer, `void (*(*f)(int))()`).
pub fn declare_text(text: &str, name: &str) -> String {
    let text = text.trim();
    // A pointer to a function: `R (*)(P)` (the `(*)` outside the
    // parentheses).
    if text.ends_with(')')
        && let Some(i) = outside_parens(text, "(*)")
        && balanced(&text[i + 3..])
    {
        let ret = text[..i].trim_end();
        let params = &text[i + 3..];
        return declare_text(ret, &format!("(*{name}){params}"));
    }
    // A pointer to one, `R (*)(P)*`, or to one of those (the map of a
    // `std::deque` of them in a PDB, `R (*)(P)**`, which gave no C and with
    // it nothing that uses the class. Change 1087).
    // (Or a reference to one, `bool (*&f)(int)`. Change 1095.)
    if let base = text.trim_end_matches(['*', '&'])
        && base.len() < text.len()
        && base.trim_end().ends_with(')')
        && base.contains("(*)")
    {
        return declare_text(base, &format!("{}{name}", &text[base.len()..]));
    }
    // A pointer to an array: `int (*m)[3]`.
    if let Some(base) = text.strip_suffix('*')
        && let Some(open) = base.find('[')
        && base.ends_with(']')
    {
        return format!("{} (*{name}){}", base[..open].trim_end(), &base[open..]);
    }
    // An array: `char name[16]`, `int m[2][3]`, `int (*fs[2])(int)`.
    if text.ends_with(']') {
        let mut open = text.len();
        while text[..open].ends_with(']')
            && let Some(o) = text[..open].rfind('[')
        {
            open = o;
        }
        if open < text.len() {
            return declare_text(text[..open].trim_end(), &format!("{name}{}", &text[open..]));
        }
    }
    if name.is_empty() {
        return text.to_string();
    }
    format!("{text} {name}")
}

/// The last place `pat` is in `text` outside parentheses.
pub(crate) fn outside_parens(text: &str, pat: &str) -> Option<usize> {
    let mut depth = 0i32;
    let mut found = None;
    for (i, c) in text.char_indices() {
        if depth == 0 && text[i..].starts_with(pat) {
            found = Some(i);
        }
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            _ => {}
        }
    }
    found
}

/// `(a, (b))`: one parenthesized list, all of the text.
fn balanced(t: &str) -> bool {
    if !t.starts_with('(') {
        return false;
    }
    let mut depth = 0;
    for (i, c) in t.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return i == t.len() - 1;
                }
            }
            _ => {}
        }
    }
    false
}

/// Where `Proto::place` puts each parameter: the location (or none),
/// the registers of a struct in parts, a 32-bit x86 struct's stack offset.
type Placed = (Vec<Option<Loc>>, Vec<Vec<Loc>>, Vec<Option<i64>>);

/// A local variable kept on the stack, as debug information gives it.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct ProtoLocal {
    /// From the stack pointer on entry (the decompiler's stack offsets:
    /// `var_88` is -0x88).
    pub offset: i64,
    pub name: String,
    pub ty: CType,
    /// `offset` is from the stack pointer after the prologue (MSVC's
    /// rsp-relative locals), not on entry.
    pub after_prologue: bool,
    /// `offset` is from the frame pointer the prologue sets (MSVC x64's
    /// rbp-relative locals: `S_DEFRANGE_FRAMEPOINTER_REL`).
    pub from_fp: bool,
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct ProtoParam {
    pub name: Option<String>,
    pub ty: CType,
    /// The code never reads it (debug information gives it no location):
    /// nothing in the machine code shows it is there.
    pub unused: bool,
}

/// A variable of the function's (or of one inlined in it) in a register,
/// with where it is: debug information's. Change 979.
#[derive(Clone, Debug, PartialEq)]
pub struct ProtoReg {
    pub name: String,
    pub ty: CType,
    /// As the decompiler numbers them (`Loc::Reg`).
    pub reg: u8,
    /// The addresses it is there at (from, to: past the last).
    pub ranges: Vec<(u64, u64)>,
    /// How deep it is declared: the function's own first, then its blocks'
    /// and those of what is inlined.
    pub level: u8,
}

/// A function's prototype.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct Proto {
    pub ret: CType,
    pub params: Vec<ProtoParam>,
    /// Takes more arguments after these (`...`).
    pub variadic: bool,
    /// Where it came from: "dwarf", "pdb", "library".
    pub source: &'static str,
    /// 32-bit x86: the leading integer parameters passed in ecx (and edx)
    /// rather than on the stack: 1 for thiscall (`this`), 2 for fastcall.
    pub reg_args: u8,
    /// With `reg_args`: they are in eax, edx and ecx, in that order (GCC's
    /// regparm, which GCC also gives functions only its own file calls).
    pub regparm: bool,
    /// 32-bit x86: it takes its stack arguments off as it returns
    /// (stdcall: a Windows API function, or the binary's own with `ret N`),
    /// set for C that compiles (`emit::conv_attr`).
    pub stdcall: bool,
    /// Debug information's local variables on the stack (names and types
    /// for the decompiler's stack variables).
    pub locals: Vec<ProtoLocal>,
    /// ... and those in registers.
    pub regs: Vec<ProtoReg>,
    /// The source file of its unit (not kept in a project, which has its
    /// functions' files).
    pub file: Option<std::sync::Arc<str>>,
    /// The result comes back in two registers (Rust's `&str`, `(u64,
    /// u64)`, `Option<usize>`): what each holds. Empty: `ret` in one.
    pub ret_parts: Vec<CType>,
    /// C's small structs passed by value in registers (SysV's and
    /// AAPCS64's up to 16 bytes): for each parameter, what each register
    /// holds of it, by eight bytes. Empty: as `ty` says.
    pub param_parts: Vec<Vec<CType>>,
    /// `ret_parts` are the bytes of the struct `ret` (C), not two values.
    pub ret_struct: bool,
    /// The result goes through a hidden pointer whatever its size (a PDB
    /// says so of a C++ class with constructors). Change 1007.
    pub ret_memory: bool,
}

impl CType {
    /// Is an access of `w` bytes one of a whole value of this type? (An
    /// 80-bit `long double` has 16 bytes, 10 of them its value's.)
    pub fn holds(&self, w: u32) -> bool {
        // (Sixteen bytes of a vector are no `long double`: change 1108.)
        self.size == w && !(w == 16 && self.text == "long double") || w == u32::from(super::simplify::X87_W) && self.size == 16 && self.is_float()
    }

    /// x86-64 System V's `long double`: 80 bits in 16 bytes, on the stack
    /// as a parameter and in st(0) as a result. (Not `__float128`, in a
    /// vector register.) Change 1045, `KIRE_LONG_DOUBLE_OFF`.
    pub fn is_x87(&self, conv: Conv) -> bool {
        conv == Conv::SysV
            && self.is_float()
            && self.size == 16
            && !self.text.contains("128")
            && !crate::switches::on("KIRE_LONG_DOUBLE_OFF")
    }

    /// AArch64's `long double` (`__float128` too): 128 bits in a vector
    /// register. Change 1108, `KIRE_QUADS_OFF`.
    pub fn is_quad(&self, conv: Conv) -> bool {
        conv == Conv::Aapcs64 && self.is_float() && self.size == 16 && !crate::switches::on("KIRE_QUADS_OFF")
    }
}

impl Proto {
    pub fn to_json(&self) -> Value {
        let mut v = self.to_json_();
        if !self.regs.is_empty() {
            v["regs"] = self
                .regs
                .iter()
                .map(|r| {
                    // (Each from where the one before ends.)
                    let mut at = 0u64;
                    let mut d: Vec<u64> = Vec::new();
                    for &(a, b) in &r.ranges {
                        d.extend([a.wrapping_sub(at), b.wrapping_sub(a)]);
                        at = b;
                    }
                    json!({ "n": r.name, "t": r.ty.to_json(), "r": r.reg, "l": r.level, "a": d })
                })
                .collect::<Vec<_>>()
                .into();
        }
        v
    }

    fn to_json_(&self) -> Value {
        json!({
            "ret": self.ret.to_json(),
            "params": self.params.iter().map(|p| {
                let mut v = json!({ "n": p.name, "t": p.ty.to_json() });
                if p.unused {
                    v["u"] = json!(true);
                }
                v
            }).collect::<Vec<_>>(),
            "variadic": self.variadic,
            "source": self.source,
            "ra": self.reg_args,
            "rpm": self.regparm,
            "rp": self.ret_parts.iter().map(CType::to_json).collect::<Vec<_>>(),
            "pp": self.param_parts.iter().map(|v| v.iter().map(CType::to_json).collect::<Vec<_>>()).collect::<Vec<_>>(),
            "rs": self.ret_struct,
            "rm": self.ret_memory,
            "locals": self.locals.iter().map(|l| json!({
                "o": l.offset, "n": l.name, "t": l.ty.to_json(), "p": l.after_prologue, "fp": l.from_fp,
            })).collect::<Vec<_>>(),
        })
    }

    pub fn from_json(v: &Value) -> Option<Proto> {
        Some(Proto {
            ret: CType::from_json(v.get("ret")?)?,
            params: v
                .get("params")?
                .as_array()?
                .iter()
                .filter_map(|p| {
                    Some(ProtoParam {
                        name: p.get("n").and_then(Value::as_str).map(str::to_string),
                        ty: CType::from_json(p.get("t")?)?,
                        unused: p.get("u").and_then(Value::as_bool).unwrap_or(false),
                    })
                })
                .collect(),
            variadic: v.get("variadic").and_then(Value::as_bool).unwrap_or(false),
            source: match v.get("source").and_then(Value::as_str) {
                Some("dwarf") => "dwarf",
                Some("pdb") => "pdb",
                Some("user") => "user",
                Some("declared") => "declared",
                Some("header") => "header",
                Some("rust-trait") => "rust-trait",
                _ => "library",
            },
            reg_args: v.get("ra").and_then(Value::as_u64).unwrap_or(0) as u8,
            regparm: v.get("rpm").and_then(Value::as_bool).unwrap_or(false),
            stdcall: false,
            file: None,
            ret_parts: v
                .get("rp")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(CType::from_json).collect())
                .unwrap_or_default(),
            param_parts: v
                .get("pp")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .map(|x| {
                            x.as_array()
                                .map(|b| b.iter().filter_map(CType::from_json).collect())
                                .unwrap_or_default()
                        })
                        .collect()
                })
                .unwrap_or_default(),
            ret_struct: v.get("rs").and_then(Value::as_bool).unwrap_or(false),
            ret_memory: v.get("rm").and_then(Value::as_bool).unwrap_or(false),
            regs: v
                .get("regs")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|r| {
                            let mut at = 0u64;
                            let d: Vec<u64> = r.get("a")?.as_array()?.iter().filter_map(Value::as_u64).collect();
                            let mut ranges = Vec::with_capacity(d.len() / 2);
                            for [gap, len] in d.as_chunks::<2>().0 {
                                let from = at.wrapping_add(*gap);
                                at = from.wrapping_add(*len);
                                ranges.push((from, at));
                            }
                            Some(ProtoReg {
                                name: r.get("n")?.as_str()?.to_string(),
                                ty: CType::from_json(r.get("t")?)?,
                                reg: r.get("r")?.as_u64()? as u8,
                                level: r.get("l")?.as_u64()? as u8,
                                ranges,
                            })
                        })
                        .collect()
                })
                .unwrap_or_default(),
            locals: v
                .get("locals")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|l| {
                            Some(ProtoLocal {
                                offset: l.get("o")?.as_i64()?,
                                name: l.get("n")?.as_str()?.to_string(),
                                ty: CType::from_json(l.get("t")?)?,
                                after_prologue: l
                                    .get("p")
                                    .and_then(Value::as_bool)
                                    .unwrap_or(false),
                                from_fp: l.get("fp").and_then(Value::as_bool).unwrap_or(false),
                            })
                        })
                        .collect()
                })
                .unwrap_or_default(),
        })
    }

    /// The C declaration: `int f(const char* s, int n)`.
    pub fn declaration(&self, name: &str) -> String {
        let mut params: Vec<String> = self
            .params
            .iter()
            .enumerate()
            .map(|(i, p)| {
                let n = p.name.clone().unwrap_or_else(|| format!("a{}", i + 1));
                p.ty.declare(&n)
            })
            .collect();
        if self.variadic {
            params.push("...".into());
        }
        if params.is_empty() {
            params.push("void".into());
        }
        // (A function returning a function pointer: `void (*f(int))()`.)
        self.ret.declare(&format!("{name}({})", params.join(", ")))
    }

    /// A 64-bit integer that 32-bit ARM and MIPS pass and return in a pair
    /// of registers (`long long`: r0:r1, a2:a3, v0:v1).
    pub fn pair64(conv: Conv, t: &CType) -> bool {
        matches!(conv, Conv::Aapcs32 | Conv::O32)
            && t.size == 8
            && !t.is_float()
            && !matches!(t.kind, TKind::Aggregate | TKind::Pointer)
            && !crate::switches::on("KIRE_PAIRS64_OFF")
    }

    /// Is `t` a 16-byte Rust fat pointer (`&str`, `&[T]`, `&mut [T]`,
    /// `&dyn Trait`, `*const [T]`, etc.)? In the Rust ABI, fat pointers are
    /// `ScalarPair`s passed and returned in two registers even on Win64
    /// (never by hidden pointer or `sret`).
    pub fn is_rust_fat_ptr(t: &CType) -> bool {
        if t.kind != TKind::Aggregate || t.size != 16 {
            return false;
        }
        let s = t.text.trim();
        matches!(
            s,
            "ref$<str$>"
                | "ref_mut$<str$>"
                | "ptr_const$<str$>"
                | "ptr_mut$<str$>"
                | "&str"
                | "&mut str"
                | "*const str"
                | "*mut str"
        ) || [
            "ref$<slice2$<",
            "ref_mut$<slice2$<",
            "ptr_const$<slice2$<",
            "ptr_mut$<slice2$<",
            "ref$<dyn$",
            "ref_mut$<dyn$",
            "ptr_const$<dyn$",
            "ptr_mut$<dyn$",
            "&[",
            "&mut [",
            "*const [",
            "*mut [",
            "&dyn ",
            "&mut dyn ",
        ]
        .iter()
        .any(|p| s.starts_with(p))
    }

    /// Is a parameter of this type passed by its address (a copy the
    /// caller makes): Win64's structs of other sizes than 1, 2, 4 and 8
    /// bytes, AArch64's larger than 16 (`SDL_GUID guid` arrives as a
    /// pointer in rcx). Since change 419, `KIRE_STRUCT_BY_ADDRESS_OFF`: not.
    pub fn by_address(conv: Conv, t: &CType) -> bool {
        t.kind == TKind::Aggregate
            && t.size > 0
            && !Self::is_rust_fat_ptr(t)
            && match conv {
                Conv::Win64 => !matches!(t.size, 1 | 2 | 4 | 8),
                Conv::Aapcs64 | Conv::GoArm64 | Conv::RiscV64 => t.size > 16,
                Conv::RiscV32 => t.size > 8,
                _ => false,
            }
            && !crate::switches::on("KIRE_STRUCT_BY_ADDRESS_OFF")
    }

    /// Is parameter `i` passed by its address? (AArch64: not one of up to
    /// four `double`s, in a vector register each. Change 1004. RV32D: not two
    /// `double`s in `fa0`/`fa1`.)
    pub fn param_by_address(&self, conv: Conv, i: usize) -> bool {
        self.params.get(i).is_some_and(|p| Self::by_address(conv, &p.ty))
            && !(matches!(conv, Conv::Aapcs64 | Conv::RiscV32)
                && self.param_parts.get(i).is_some_and(|v| !v.is_empty()))
    }

    /// Are the structs a call's registers have no room for followed where
    /// they are on the stack (`stack_structs`)? x86-64 System V, and AArch64
    /// since change 1004.
    pub fn structs_on_stack(conv: Conv) -> bool {
        match conv {
            Conv::SysV => !crate::switches::on("KIRE_X64_STACK_STRUCT_ARGS_OFF"),
            Conv::Aapcs64 => !crate::switches::on("KIRE_A64_STRUCT_PARTS_OFF"),
            Conv::Aapcs32 => !crate::switches::on("KIRE_ARM_STRUCT_PARTS_OFF"),
            _ => false,
        }
    }

    /// Are 32-bit x86's structs of up to 8 bytes by value structs where
    /// they are on the stack, not numbers? Since change 1007.
    pub fn small_structs32() -> bool {
        !crate::switches::on("KIRE_X86_SMALL_STRUCTS_OFF")
    }

    /// Does the function return its result through a hidden pointer (a
    /// struct too big for registers)?
    pub fn returns_in_memory(&self, conv: Conv) -> bool {
        self.ret_parts.is_empty()
            && self.ret.kind == TKind::Aggregate
            && (self.ret_memory || match conv {
                Conv::SysV => self.ret.size > 16,
                Conv::Win64 => !matches!(self.ret.size, 1 | 2 | 4 | 8),
                Conv::Aapcs64 | Conv::RiscV64 => self.ret.size > 16,
                Conv::RiscV32 => self.ret.size > 8,
                Conv::Aapcs32 | Conv::O32 => self.ret.size > 4,
                Conv::Cdecl32 => self.ret.size > 8,
                // Go spreads results over registers, or the stack.
                Conv::GoAmd64 | Conv::GoArm64 => false,
            })
    }

    /// What the hidden pointer to a returned class is called: `result`, or
    /// another name where a parameter is (`Status NewLogger(const string&
    /// name, Logger** result)`, LevelDB). Change 1042,
    /// `KIRE_HIDDEN_RESULT_NAME_KEPT`.
    pub fn hidden_result_name(&self) -> &'static str {
        let has = |n: &str| self.params.iter().any(|p| p.name.as_deref() == Some(n)) || self.locals.iter().any(|l| l.name == n);
        if has("result") && !crate::switches::on("KIRE_HIDDEN_RESULT_NAME_KEPT") {
            if has("returned") { "returned_" } else { "returned" }
        } else {
            "result"
        }
    }

    /// For C that compiles: a C++ class returned through a hidden pointer
    /// where C returns a struct of its size in registers (7-Zip's 16-byte
    /// `UString` on x86-64), with the pointer said: `UString* f(UString*
    /// result, ...)`, the same registers. (Not on AArch64, whose x8 C has
    /// no parameter in.) Change 1010, `KIRE_HIDDEN_RESULT_UNSAID`.
    pub fn result_said(self, conv: Conv) -> Proto {
        let name = self.hidden_result_name();
        if let Some(at) = self.result_place(conv) {
            let mut p = Proto { ret_memory: false, ..self };
            let to = pointer_to(p.ret.clone(), if conv == Conv::Cdecl32 { 4 } else { 8 });
            p.ret = to.clone();
            p.params.insert(at, ProtoParam { name: Some(name.into()), ty: to, ..Default::default() });
            if !p.param_parts.is_empty() {
                p.param_parts.insert(at, Vec::new());
            }
            return p;
        }
        if !self.ret_memory
            || !self.ret_parts.is_empty()
            || self.ret.kind != TKind::Aggregate
            || !matches!(conv, Conv::SysV | Conv::Win64 | Conv::Cdecl32)
            || conv == Conv::Cdecl32 && self.reg_args != 0
            || crate::switches::on("KIRE_HIDDEN_RESULT_UNSAID")
        {
            return self;
        }
        let by_c = Proto { ret_memory: false, ..self.clone() };
        // (32-bit x86: Linux's C returns every struct through memory.)
        if by_c.returns_in_memory(conv) || conv == Conv::Cdecl32 && self.source != "pdb" {
            return self;
        }
        let mut p = by_c;
        let to = pointer_to(p.ret.clone(), if conv == Conv::Cdecl32 { 4 } else { 8 });
        p.ret = to.clone();
        p.params.insert(
            0,
            ProtoParam { name: Some(name.into()), ty: to, ..Default::default() },
        );
        if !p.param_parts.is_empty() {
            p.param_parts.insert(0, Vec::new());
        }
        p
    }

    /// Where among the parameters MSVC passes the pointer to a class a
    /// function returns, where that isn't what `locations` takes: after
    /// `this` (rdx, x1, the second stack word), in ecx for `__fastcall`,
    /// in x0 on ARM64 (x8 is C's structs' only). `result_said` puts it
    /// there, in the readable view too, whose body had `this` for both:
    /// 7-Zip's `UString CReparseAttr::GetPath() const`, and every other
    /// method returning a class. Change 1010, `KIRE_MSVC_RESULT_FIRST`.
    pub fn result_place(&self, conv: Conv) -> Option<usize> {
        if self.source != "pdb"
            || self.regparm
            || !self.returns_in_memory(conv)
            || crate::switches::on("KIRE_MSVC_RESULT_FIRST")
        {
            return None;
        }
        let this = self.params.first().is_some_and(|p| p.name.as_deref() == Some("this"));
        match conv {
            Conv::Cdecl32 if self.reg_args == 2 && !this => Some(0),
            Conv::Win64 | Conv::Cdecl32 if this => Some(1),
            Conv::Aapcs64 if self.ret_memory => Some(usize::from(this)),
            _ => None,
        }
    }

    /// Where each parameter arrives (`None`: in a way the decompiler
    /// doesn't follow, such as a large struct copied to the stack). Stack
    /// offsets are from the stack pointer on entry, as `Loc::Stack` uses
    /// them. `int_regs` and `float_regs`: the calling convention's
    /// argument registers.
    pub fn locations(&self, conv: Conv, int_regs: &[u8], float_regs: &[u8]) -> Vec<Option<Loc>> {
        self.place(conv, int_regs, float_regs).0
    }

    /// With `locations`: for each parameter in `param_parts`, every
    /// register it arrives in (empty: not in registers).
    pub fn part_locations(&self, conv: Conv, int_regs: &[u8], float_regs: &[u8]) -> Vec<Vec<Loc>> {
        self.place(conv, int_regs, float_regs).1
    }

    /// What each register holds of a struct in registers: the offset, the
    /// width, and whether it is floating point. (x86-64: eight bytes in
    /// each; AArch64: a vector register for each floating point member.)
    /// Nothing where one is floating point with
    /// `KIRE_STRUCT_FLOAT_PARTS_OFF`, as before change 1003.
    pub fn part_places(conv: Conv, parts: &[CType], size: u32) -> Vec<(i64, u8, bool)> {
        if parts.iter().any(CType::is_float) && crate::switches::on("KIRE_STRUCT_FLOAT_PARTS_OFF") {
            return Vec::new();
        }
        // RISC-V hardware FP calling convention: 1 or 2 scalar fields (including
        // mixed `{int, float}` or `{float, float}`) occupy their naturally
        // aligned C struct offsets and exact scalar widths.
        if matches!(conv, Conv::RiscV32 | Conv::RiscV64) && parts.iter().any(CType::is_float) {
            let mut at = 0i64;
            return parts
                .iter()
                .map(|t| {
                    let sz = i64::from(t.size.max(1));
                    let align = sz.min(8);
                    at = (at + align - 1) / align * align;
                    let p = (at, t.size as u8, t.is_float());
                    at += sz;
                    p
                })
                .collect();
        }
        let packed = matches!(conv, Conv::Aapcs64 | Conv::Aapcs32) && parts.iter().all(CType::is_float);
        // (32-bit ARM / RV32: a word in each.)
        let word: u8 = if matches!(conv, Conv::Aapcs32 | Conv::Cdecl32 | Conv::RiscV32) {
            4
        } else {
            8
        };
        let mut at = 0;
        parts
            .iter()
            .map(|t| {
                // (The last one only what is left of the struct: 4 of one
                // of 12 bytes. Written as 8, past its end, clang left the
                // store out.)
                let left = i64::from(size) - at;
                let w = match left {
                    _ if t.is_float() => t.size as u8,
                    1 | 2 | 4 if !crate::switches::on("KIRE_STRUCT_FLOAT_PARTS_OFF") => left as u8,
                    _ => word,
                };
                let p = (at, w, t.is_float());
                at += if packed { i64::from(t.size) } else { i64::from(word) };
                p
            })
            .collect()
    }

    /// 32-bit x86: for each struct over 8 bytes passed by value (x86-64
    /// System V: over 16, or of 9 to 16 with too few registers left,
    /// changes 968 and 969), its
    /// stack offset (as `Loc::Stack` counts them: from the stack pointer on
    /// entry), where `locations` has none.
    pub fn stack_structs(&self, conv: Conv, int_regs: &[u8], float_regs: &[u8]) -> Vec<Option<i64>> {
        self.place(conv, int_regs, float_regs).2
    }

    /// x86-64 System V: does struct parameter `i`, of 9 to 16 bytes, fit
    /// in the `ints` and `floats` registers left?
    fn fits_registers(&self, i: usize, ints: usize, floats: usize) -> bool {
        match self.param_parts.get(i).filter(|v| !v.is_empty()) {
            Some(parts) => {
                let nint = parts.iter().filter(|t| !t.is_float()).count();
                nint <= ints && parts.len() - nint <= floats
            }
            None => ints >= 2,
        }
    }

    fn place(
        &self,
        conv: Conv,
        int_regs: &[u8],
        float_regs: &[u8],
    ) -> Placed {
        let mut out = Vec::new();
        let mut parts_out: Vec<Vec<Loc>> = Vec::new();
        let mut structs_out: Vec<Option<i64>> = vec![None; self.params.len()];
        let (mut ni, mut nf) = (0usize, 0usize);
        // The hidden result pointer takes the first integer register (x8 on
        // AArch64, which isn't an argument register).
        if self.returns_in_memory(conv) && conv != Conv::Aapcs64 {
            ni = 1;
        }
        let mut stack: i64 = match conv {
            Conv::Win64 => 0x28,
            // (After the hidden result pointer, when there is one: change
            // 634, `KIRE_X86_RET_MEM_OFF`.)
            Conv::Cdecl32 if self.returns_in_memory(conv) && !crate::switches::on("KIRE_X86_RET_MEM_OFF") => 8,
            Conv::Cdecl32 => 4,
            Conv::SysV | Conv::GoAmd64 => 8,
            Conv::Aapcs64 | Conv::GoArm64 | Conv::Aapcs32 | Conv::RiscV32 | Conv::RiscV64 => 0,
            // (o32: what doesn't fit in a0-a3 goes where it would be if
            // they too were on the stack, from sp + 16.)
            Conv::O32 => 16,
        };
        let word: i64 = if matches!(conv, Conv::Cdecl32 | Conv::Aapcs32 | Conv::O32 | Conv::RiscV32) {
            4
        } else {
            8
        };
        // o32: the words taken so far (a0-a3 are the first four), and
        // whether only floating point parameters came before.
        let mut words = 0usize;
        let mut all_float = true;
        // 32-bit ARM, hard float: the singles s0-s15 taken (a double takes
        // an aligned pair, a single the first free one: AAPCS's
        // back-filling).
        let mut vfp_used = [false; 16];
        for (i, p) in self.params.iter().enumerate() {
            let size = p.ty.size.max(1) as i64;
            let on_stack = |stack: &mut i64| {
                let w = if matches!(conv, Conv::Cdecl32 | Conv::Aapcs32 | Conv::O32 | Conv::RiscV32) {
                    (size + 3) / 4 * 4
                } else {
                    word
                };
                let l = Loc::Stack(*stack, w.min(8) as u8);
                *stack += w;
                Some(l)
            };
            let loc = match conv {
                Conv::Cdecl32
                    if (ni as u8) < self.reg_args
                        && p.ty.kind != TKind::Aggregate
                        && !p.ty.is_float()
                        && size <= 4 =>
                {
                    // thiscall's `this`, fastcall's first two (regparm:
                    // eax, edx, ecx).
                    ni += 1;
                    let order = if self.regparm {
                        [super::x86::RAX, super::x86::RDX, super::x86::RCX]
                    } else {
                        [super::x86::RCX, super::x86::RDX, super::x86::RDX]
                    };
                    Some(Loc::Reg(order[(ni - 1).min(2)]))
                }
                // (Without its words, a prototype kept by an older analysis:
                // one of up to 8 bytes as a number, as it was.)
                Conv::Aapcs32
                    if p.ty.kind == TKind::Aggregate
                        && Self::structs_on_stack(conv)
                        && (size > 8 || self.param_parts.get(i).is_some_and(|v| !v.is_empty())) =>
                {
                    let parts = self.param_parts.get(i).cloned().unwrap_or_default();
                    let words = ((size + 3) / 4) as usize;
                    let mut whole_on_stack = |stack: &mut i64, even: bool| {
                        if even {
                            *stack = (*stack + 7) / 8 * 8;
                        }
                        structs_out[i] = Some(*stack);
                        *stack += 4 * words as i64;
                        None
                    };
                    if let Some(t) = parts.first().filter(|t| t.is_float()) {
                        // Vector registers one after another, or none (and
                        // none for what comes after).
                        let step = (t.size / 4) as usize;
                        let n = parts.len() * step;
                        match (0..=16 - n).step_by(step).find(|&k| vfp_used[k..k + n].iter().all(|u| !u)) {
                            Some(k) => {
                                vfp_used[k..k + n].fill(true);
                                let regs: Vec<Loc> = (0..parts.len())
                                    .map(|j| {
                                        Loc::Reg(if step == 1 {
                                            super::arm32::S0 + (k + j) as u8
                                        } else {
                                            super::arm32::D0 + (k / 2 + j) as u8
                                        })
                                    })
                                    .collect();
                                let first = regs[0];
                                parts_out.resize(i, Vec::new());
                                parts_out.push(regs);
                                Some(first)
                            }
                            None => {
                                vfp_used = [true; 16];
                                whole_on_stack(&mut stack, step == 2)
                            }
                        }
                    } else {
                        let even = parts.first().is_some_and(|t| t.text == EVEN_WORD);
                        if even && ni % 2 == 1 {
                            ni += 1;
                        }
                        let left = int_regs.len().saturating_sub(ni);
                        if words <= left || left > 0 && stack == 0 {
                            // (What the registers have no room for: on the
                            // stack, from its start.)
                            let regs: Vec<Loc> = (0..words)
                                .map(|j| {
                                    if j < left {
                                        Loc::Reg(int_regs[ni + j])
                                    } else {
                                        Loc::Stack(4 * (j - left) as i64, 4)
                                    }
                                })
                                .collect();
                            ni += words.min(left);
                            stack += 4 * words.saturating_sub(left) as i64;
                            if parts.is_empty() {
                                None
                            } else {
                                let first = regs[0];
                                parts_out.resize(i, Vec::new());
                                parts_out.push(regs);
                                Some(first)
                            }
                        } else {
                            ni = int_regs.len();
                            whole_on_stack(&mut stack, even)
                        }
                    }
                }
                Conv::Aapcs32 => {
                    if p.ty.is_float() {
                        let found = if size == 8 {
                            (0..8).find(|&k| !vfp_used[2 * k] && !vfp_used[2 * k + 1]).map(|k| {
                                vfp_used[2 * k] = true;
                                vfp_used[2 * k + 1] = true;
                                super::arm32::D0 + k as u8
                            })
                        } else {
                            (0..16).find(|&k| !vfp_used[k]).map(|k| {
                                vfp_used[k] = true;
                                super::arm32::S0 + k as u8
                            })
                        };
                        match found {
                            Some(r) => Some(Loc::Reg(r)),
                            None => on_stack(&mut stack),
                        }
                    } else {
                        // r0-r3; 64 bits in an even pair (r0:r1, r2:r3).
                        let regs = ((size + 3) / 4) as usize;
                        if size == 8 && ni % 2 == 1 {
                            ni += 1;
                        }
                        if regs <= 2 && ni + regs <= int_regs.len() {
                            ni += regs;
                            Some(Loc::Reg(int_regs[ni - regs]))
                        } else if regs > 2 {
                            ni = int_regs.len();
                            stack += (size + 3) / 4 * 4;
                            None
                        } else {
                            ni = int_regs.len();
                            if size == 8 {
                                stack = (stack + 7) / 8 * 8;
                            }
                            on_stack(&mut stack)
                        }
                    }
                }
                Conv::O32 => {
                    // Words in order, 64 bits at an even one; the first
                    // two floating point parameters in $f12 and $f14 when
                    // nothing else came before them.
                    let n = ((size + 3) / 4) as usize;
                    if size == 8 && words % 2 == 1 {
                        words += 1;
                    }
                    let first = words;
                    words += n;
                    let float = p.ty.is_float() && all_float && nf < float_regs.len();
                    all_float &= p.ty.is_float();
                    if float {
                        nf += 1;
                        let r = float_regs[nf - 1];
                        // (A single in $f12 itself, not the pair.)
                        Some(Loc::Reg(if size == 4 {
                            super::mips::F0 + 12 + 2 * (nf as u8 - 1)
                        } else {
                            r
                        }))
                    } else if n <= 2 && words <= int_regs.len() {
                        ni = words;
                        Some(Loc::Reg(int_regs[first]))
                    } else if n > 2 {
                        None
                    } else {
                        ni = int_regs.len();
                        stack = 4 * first as i64;
                        on_stack(&mut stack)
                    }
                }
                Conv::Cdecl32 => {
                    // (Up to 8 bytes too: change 1007,
                    // `KIRE_X86_SMALL_STRUCTS_OFF`, a number.)
                    if p.ty.kind == TKind::Aggregate && (size > 8 || p.ty.size > 0 && Self::small_structs32()) {
                        structs_out[i] = Some(stack);
                        stack += (size + 3) / 4 * 4;
                        None
                    } else {
                        on_stack(&mut stack)
                    }
                }
                Conv::Win64 => {
                    // One slot per parameter, whatever its kind — except
                    // Rust ScalarPair fat pointers (`&str`, `&[T]`, `&dyn T`)
                    // whose `param_parts` occupy two consecutive Win64 slots.
                    if let Some(parts) = self.param_parts.get(i).filter(|v| !v.is_empty()) {
                        let mut regs = Vec::with_capacity(parts.len());
                        for (k, t) in parts.iter().enumerate() {
                            let slot = i + ni + k;
                            let l = if slot < 4 {
                                Loc::Reg(if t.is_float() {
                                    float_regs[slot]
                                } else {
                                    int_regs[slot]
                                })
                            } else {
                                let l = Loc::Stack(stack, 8);
                                stack += 8;
                                l
                            };
                            regs.push(l);
                        }
                        ni += parts.len() - 1;
                        let first = regs[0];
                        parts_out.resize(i, Vec::new());
                        parts_out.push(regs);
                        Some(first)
                    } else {
                        let slot = i + ni;
                        if slot < 4 {
                            Some(Loc::Reg(if p.ty.is_float() {
                                float_regs[slot]
                            } else {
                                int_regs[slot]
                            }))
                        } else {
                            on_stack(&mut stack)
                        }
                    }
                }
                Conv::SysV
                | Conv::Aapcs64
                | Conv::GoAmd64
                | Conv::GoArm64
                | Conv::RiscV32
                | Conv::RiscV64 => {
                    let max_f = match conv {
                        Conv::GoAmd64 => 15,
                        Conv::GoArm64 => 16,
                        _ => 8,
                    };
                    if p.ty.is_x87(conv) {
                        stack = (stack + 7) / 16 * 16 + 8;
                        stack += 16;
                        Some(Loc::Stack(stack - 16, super::x86::X87_W))
                    } else if p.ty.is_float() {
                        if nf < max_f.min(float_regs.len()) {
                            nf += 1;
                            Some(Loc::Reg(float_regs[nf - 1]))
                        } else {
                            on_stack(&mut stack)
                        }
                    } else if p.ty.kind == TKind::Aggregate
                        && size > 2 * word
                        && !(matches!(conv, Conv::Aapcs64 | Conv::RiscV32)
                            && self.param_parts.get(i).is_some_and(|v| !v.is_empty()))
                    {
                        if matches!(conv, Conv::Aapcs64 | Conv::RiscV32 | Conv::RiscV64)
                            && ni < int_regs.len()
                        {
                            // Passed by reference.
                            ni += 1;
                            Some(Loc::Reg(int_regs[ni - 1]))
                        } else if matches!(conv, Conv::Aapcs64 | Conv::RiscV32 | Conv::RiscV64)
                            && Self::structs_on_stack(conv)
                        {
                            // (Its address on the stack.)
                            stack += word;
                            Some(Loc::Stack(stack - word, word as u8))
                        } else {
                            if conv == Conv::SysV {
                                structs_out[i] = Some(stack);
                            }
                            stack += (size + word - 1) / word * word;
                            None
                        }
                    } else if p.ty.kind == TKind::Aggregate
                        && size > 8
                        && Self::structs_on_stack(conv)
                        && !self.fits_registers(i, int_regs.len().saturating_sub(ni), float_regs.len().min(8).saturating_sub(nf))
                    {
                        // (Two eight bytes and too few registers left: all
                        // of it on the stack, as a larger one: `f(st, a, b,
                        // c)` with a pointer and three structs of 16. It
                        // had been its first eight bytes, as a number.
                        // Change 969.)
                        structs_out[i] = Some(stack);
                        stack += (size + 7) / 8 * 8;
                        // (AArch64: once one doesn't fit, none after it goes
                        // in registers of that kind.)
                        if conv == Conv::Aapcs64 {
                            if self.param_parts.get(i).and_then(|v| v.first()).is_some_and(CType::is_float) {
                                nf = max_f;
                            } else {
                                ni = int_regs.len();
                            }
                        }
                        None
                    } else if let Some(parts) = self.param_parts.get(i).filter(|v| !v.is_empty()) {
                        // Each eight bytes in an integer or a vector
                        // register; all on the stack if they don't fit.
                        let nint = parts.iter().filter(|t| !t.is_float()).count();
                        let nfl = parts.len() - nint;
                        if ni + nint <= int_regs.len() && nf + nfl <= float_regs.len().min(8) {
                            let regs: Vec<Loc> = parts
                                .iter()
                                .map(|t| {
                                    if t.is_float() {
                                        nf += 1;
                                        Loc::Reg(float_regs[nf - 1])
                                    } else {
                                        ni += 1;
                                        Loc::Reg(int_regs[ni - 1])
                                    }
                                })
                                .collect();
                            let first = regs[0];
                            parts_out.resize(i, Vec::new());
                            parts_out.push(regs);
                            Some(first)
                        } else {
                            let l = on_stack(&mut stack);
                            stack += (size + 7) / 8 * 8 - 8;
                            if conv == Conv::Aapcs64 && Self::structs_on_stack(conv) {
                                if nfl > 0 {
                                    nf = max_f;
                                } else {
                                    ni = int_regs.len();
                                }
                            }
                            l
                        }
                    } else {
                        let regs = if size > word { 2 } else { 1 };
                        if ni + regs <= int_regs.len() {
                            ni += regs;
                            Some(Loc::Reg(int_regs[ni - regs]))
                        } else {
                            on_stack(&mut stack)
                        }
                    }
                }
            };
            out.push(loc);
        }
        parts_out.resize(out.len(), Vec::new());
        (out, parts_out, structs_out)
    }
}

/// The type of each word of a 32-bit ARM struct aligned to eight bytes
/// (`Proto::param_parts`), which starts at an even register.
pub const EVEN_WORD: &str = "uint32_t even";

/// Prototypes of common C library, POSIX and Windows functions, for calls
/// to imports (and to statically linked copies found by name).
const LIBRARY: &str = include_str!("protos.txt");

/// The library prototype for a function name (without `@plt`, leading
/// underscores of decorated names, `__imp_` or symbol versions); `ptr` is
/// the pointer size.
/// A `void` prototype (a PDB's, for a C library function written in
/// assembly) of a function the library table says returns something:
/// that return type (and its parameters, if the PDB gives none).
pub fn library_ret_over_void(p: &mut Proto, name: &str, ptr: u32) {
    if !p.ret.is_void() || p.variadic {
        return;
    }
    let Some(lib) = library(name, ptr) else {
        return;
    };
    if lib.ret.is_void() {
        return;
    }
    if p.params.is_empty() {
        *p = lib;
    } else if p.params.len() == lib.params.len() {
        p.ret = lib.ret;
    }
}

/// A `void` prototype of code that sets the result register on every path
/// to a return, whose callers read it: it returns `ret` after all (the
/// source says so: `dwarf-ret`, `pdb-ret`).
pub fn returns_after_all(p: &mut Proto, ret: CType) {
    if !p.ret.is_void() {
        return;
    }
    // (A constructor's, MSVC's: the object, `CType::constructed`.)
    p.ret = match p.ret.pointee.take() {
        Some(this) => *this,
        None => ret,
    };
    p.ret_parts.clear();
    p.source = match p.source {
        "dwarf" => "dwarf-ret",
        "pdb" => "pdb-ret",
        _ => "ret",
    };
}

/// The prototype of a Rust function that implements a standard trait's
/// method whose signature is fixed, as its (mangled) name says: the
/// formatting traits' `fmt(&self, &mut Formatter) -> fmt::Result`
/// (`<T as core::fmt::Debug>::fmt`), `Drop::drop(&mut self)`,
/// `fmt::Write::write_char(&mut self, char)`. `self` and the `Formatter`
/// as `void*` (their layout isn't known); `fmt::Result` as the `bool` it
/// is (Err true). Methods that return a value in memory, or take a `&str`
/// (two registers), aren't here.
pub fn rust_trait_proto(mangled: &str, ptr: u32) -> Option<Proto> {
    let d = crate::symbols::demangle_any(mangled);
    if d == mangled {
        return None;
    }
    // (The old mangling's hash: `::h0123456789abcdef`.)
    let d = match d.rsplit_once("::h") {
        Some((head, h)) if h.len() == 16 && h.chars().all(|c| c.is_ascii_hexdigit()) => head,
        _ => d.as_str(),
    };
    let (head, method) = d.rsplit_once(">::")?;
    let (ty, tr) = head.rsplit_once(" as ")?;
    // (An unsized type's `&self` is two registers, a pointer and a length
    // or a vtable: `<str as Debug>::fmt(ptr, len, f)`. Not these.)
    let ty = ty.trim_start_matches('<');
    if ty == "str" || ty.starts_with('[') || ty.starts_with("dyn ") || ty.contains(" dyn ") {
        return None;
    }
    let decl = match (tr, method) {
        (
            "core::fmt::Debug"
            | "core::fmt::Display"
            | "core::fmt::LowerHex"
            | "core::fmt::UpperHex"
            | "core::fmt::Octal"
            | "core::fmt::Binary"
            | "core::fmt::Pointer"
            | "core::fmt::LowerExp"
            | "core::fmt::UpperExp",
            "fmt",
        ) => "bool fmt(void *self, void *f)",
        ("core::ops::drop::Drop", "drop") => "void drop(void *self)",
        ("core::fmt::Write", "write_char") => "bool write_char(void *self, uint32_t c)",
        _ => return None,
    };
    let (_, mut p) = parse_decl(decl, ptr)?;
    p.source = "rust-trait";
    Some(p)
}

/// libgcc's GCC-named conversions between 64-bit integers and floating
/// point: on 32-bit ARM the EABI's under another name (`__fixdfdi` is
/// `__aeabi_d2lz`), taking and giving floats in core registers whatever
/// the program's convention, so the table's prototype (a `double` in d0
/// with hard-float) is wrong there.
pub fn base_abi_on_arm(name: &str) -> bool {
    let n = name.split('@').next().unwrap_or(name);
    matches!(
        n,
        "__fixdfdi"
            | "__fixunsdfdi"
            | "__fixsfdi"
            | "__fixunssfdi"
            | "__floatdidf"
            | "__floatundidf"
            | "__floatdisf"
            | "__floatundisf"
    ) || (matches!(
        n,
        // (The EABI names themselves, change 612: `__aeabi_d2lz(x)` with
        // no prototype passed the double in d0 under hard-float, where the
        // helper reads r0:r1: SQLite's `computeJD`.)
        "__aeabi_d2lz" | "__aeabi_d2ulz" | "__aeabi_f2lz" | "__aeabi_f2ulz"
    ) && !crate::switches::on("KIRE_ARM_EABI_NAMES_OFF"))
        && !crate::switches::on("KIRE_ARM_BASE_ABI_OFF")
}

/// On 32-bit ARM, the EABI's float conversions as they really are called
/// (`base_abi_on_arm`): floats in core registers, so here as their bits
/// (`long long __floatdidf(long long)`: the double comes back in r0:r1).
pub fn arm_base_abi_proto(name: &str) -> Option<Proto> {
    let n = name.split('@').next().unwrap_or(name);
    let line = match n {
        "__fixdfdi" | "__aeabi_d2lz" => "long long __fixdfdi(long long bits)",
        "__fixunsdfdi" | "__aeabi_d2ulz" => "unsigned long long __fixunsdfdi(long long bits)",
        "__fixsfdi" | "__aeabi_f2lz" => "long long __fixsfdi(int bits)",
        "__fixunssfdi" | "__aeabi_f2ulz" => "unsigned long long __fixunssfdi(int bits)",
        "__floatdidf" | "__aeabi_l2d" => "long long __floatdidf(long long a)",
        "__floatundidf" | "__aeabi_ul2d" => "long long __floatundidf(unsigned long long a)",
        "__floatdisf" | "__aeabi_l2f" => "int __floatdisf(long long a)",
        "__floatundisf" | "__aeabi_ul2f" => "int __floatundisf(unsigned long long a)",
        _ => return None,
    };
    parse_decl(line, 4).map(|x| x.1)
}

pub fn library(name: &str, ptr: u32) -> Option<Proto> {
    use std::sync::OnceLock;
    static TABLE: OnceLock<[HashMap<String, Proto>; 2]> = OnceLock::new();
    let tables = TABLE.get_or_init(|| [parse_table(4), parse_table(8)]);
    let table = &tables[usize::from(ptr == 8)];
    let mut n = name.strip_prefix("__imp_").unwrap_or(name);
    n = n.split('@').next().unwrap_or(n);
    if let Some(p) = table.get(n) {
        return Some(p.clone());
    }
    // Mach-O's underscore before C names (`___cxa_begin_catch`).
    if let Some(p) = n.strip_prefix('_').and_then(|m| table.get(m)) {
        return Some(p.clone());
    }
    // `_strlen` (32-bit Windows C names), `__printf_chk`; glibc's
    // `__isoc23_strtol` and `__isoc99_sscanf` (the C23 and C99 behaviour of
    // the same functions).
    let bare = n.trim_start_matches('_');
    let bare = bare
        .strip_prefix("isoc23_")
        .or_else(|| bare.strip_prefix("isoc99_"))
        .unwrap_or(bare);
    if let Some(p) = table.get(bare) {
        return Some(p.clone());
    }
    // glibc's large-file names (`open64`, `lseek64`, `fopen64`): the same
    // functions, with 64-bit offsets.
    if let Some(p) = bare.strip_suffix("64").and_then(|b| table.get(b))
        && !bare.ends_with("_64")
    {
        return Some(p.clone());
    }
    // Rust v0-mangled (`_R...`) and legacy (`_ZN...`) stdlib / allocator /
    // panic functions whose exact signatures are known across all platforms.
    if (n.starts_with("_R") || n.starts_with("_ZN"))
        && let Some(p) = rust_stdlib_proto(n, ptr, table)
    {
        return Some(p);
    }
    let chk = bare.strip_suffix("_chk")?;
    let p = table.get(chk)?;
    // The checked variants take more arguments, where glibc puts them:
    // the printf family a `flag` before the format (and `sprintf`'s the
    // buffer's size after it: `__sprintf_chk(char *s, int flag, size_t
    // slen, const char *fmt, ...)`, `__snprintf_chk(s, maxlen, flag, slen,
    // fmt, ...)`); the others the destination's size last
    // (`__memcpy_chk(..., size_t destlen)`).
    let mut p = p.clone();
    let param = |name: &str, ty: &str| ProtoParam {
        name: Some(name.into()),
        ty: base_type(ty, ptr),
        ..Default::default()
    };
    match chk {
        "printf" | "vprintf" | "wprintf" | "vwprintf" => {
            p.params.insert(0, param("flag", "int"));
        }
        "fprintf" | "vfprintf" | "dprintf" | "vdprintf" | "syslog" | "vsyslog" | "fwprintf"
        | "vfwprintf" | "asprintf" | "vasprintf" => {
            p.params.insert(1.min(p.params.len()), param("flag", "int"));
        }
        "sprintf" | "vsprintf" => {
            let at = 1.min(p.params.len());
            p.params.insert(at, param("flag", "int"));
            p.params.insert(at + 1, param("slen", "size_t"));
        }
        "snprintf" | "vsnprintf" | "swprintf" | "vswprintf" => {
            let at = 2.min(p.params.len());
            p.params.insert(at, param("flag", "int"));
            p.params.insert(at + 1, param("slen", "size_t"));
        }
        _ if p.variadic => {
            // (Another variadic one: where its flag goes isn't known.)
            return None;
        }
        // (`__longjmp_chk(env, val)` checks the stack it jumps to, with
        // no size: `longjmp`'s arguments. A `destlen` made up there was a
        // third parameter of every function on the way to it: Lua's
        // `luaD_throw`, `luaG_errormsg`, `luaM_malloc_`.)
        "longjmp" | "siglongjmp" => {}
        _ => p.params.push(param("destlen", "size_t")),
    }
    Some(p)
}

fn rust_stdlib_proto(n: &str, ptr: u32, table: &HashMap<String, Proto>) -> Option<Proto> {
    // Fast path for Rust v0 allocator shims (`_RNvCs..._7___rustc11___rdl_alloc`).
    if n.starts_with("_R") {
        let rust_alloc = if n.ends_with("___rdl_alloc") || n.ends_with("___rust_alloc") {
            Some("__rust_alloc")
        } else if n.ends_with("___rdl_alloc_zeroed") || n.ends_with("___rust_alloc_zeroed") {
            Some("__rust_alloc_zeroed")
        } else if n.ends_with("___rdl_dealloc") || n.ends_with("___rust_dealloc") {
            Some("__rust_dealloc")
        } else if n.ends_with("___rdl_realloc") || n.ends_with("___rust_realloc") {
            Some("__rust_realloc")
        } else if n.ends_with("___rust_alloc_error_handler") {
            Some("__rust_alloc_error_handler")
        } else {
            None
        };
        if let Some(key) = rust_alloc
            && let Some(p) = table.get(key)
        {
            return Some(p.clone());
        }
    }
    let d = crate::symbols::demangle(n);
    // Strip trailing `::h<16-hex>` disambiguator if present.
    let base = match d.rsplit_once("::h") {
        Some((b, h)) if h.len() == 16 && h.bytes().all(|c| c.is_ascii_hexdigit()) => b,
        _ => d.as_str(),
    };
    let decl = match base {
        "core::option::expect_failed" | "core::panicking::panic" => {
            "void f(const char* msg, size_t msg_len, const void* loc)"
        }
        "core::option::unwrap_failed" | "core::panicking::panic_explicit" => {
            "void f(const void* loc)"
        }
        "core::result::unwrap_failed" => {
            "void f(const char* msg, size_t msg_len, const void* err, const void* vtable, const void* loc)"
        }
        "core::panicking::panic_fmt" => {
            "void f(const void* fmt_template, const void* args, const void* loc)"
        }
        "core::panicking::panic_nounwind" => "void f(const char* msg, size_t msg_len)",
        "core::panicking::panic_bounds_check"
        | "core::slice::index::slice_end_index_len_fail"
        | "core::slice::index::slice_start_index_len_fail"
        | "core::slice::index::slice_index_order_fail" => {
            "void f(size_t index, size_t len, const void* loc)"
        }
        "std::io::stdio::_print" | "std::io::stdio::_eprint" => {
            "void f(const void* fmt_template, const void* args)"
        }
        "alloc::fmt::format::format_inner" | "alloc::fmt::format" => {
            "void f(void* out, const void* fmt_template, const void* args)"
        }
        "core::fmt::write" => {
            "int f(void* out, const void* vtable, const void* fmt_template, const void* args)"
        }
        "<std::fs::OpenOptions>::_open" => {
            let mut p = parse_decl("void f(const void* self, const char* path, size_t len)", ptr)?.1;
            let word = base_type("uint64_t", ptr);
            p.ret = base_type("uint64_t", ptr);
            p.ret_parts = vec![word.clone(), word];
            return Some(p);
        }
        "std::env::args_os" | "std::env::args" => "void f(void* out)",
        "<std::env::Args as core::iter::traits::iterator::Iterator>::next"
        | "<std::env::ArgsOs as core::iter::traits::iterator::Iterator>::next" => {
            "void f(void* out, void* iter)"
        }
        "alloc::string::String::push_str" => "void f(void* self, const char* s, size_t len)",
        "core::slice::index::slice_error_fail" => {
            "void f(const char* s, size_t len, size_t index, const void* loc)"
        }
        "alloc::raw_vec::handle_error" => "void f(const void* err)",
        _ if base.starts_with("core::panicking::assert_failed") => {
            "void f(int kind, const void* left, const void* right, const void* msg_opt, const void* loc)"
        }
        _ if base.starts_with("core::panicking::panic_const::panic_const_") => {
            "void f(const void* loc)"
        }
        _ if base == "std::panicking::begin_panic::<&str>"
            || base == "std::rt::begin_panic::<&str>" =>
        {
            "void f(const char* msg, size_t msg_len, const void* loc)"
        }
        _ => return None,
    };
    parse_decl(decl, ptr).map(|(_, p)| p)
}

fn parse_table(ptr: u32) -> HashMap<String, Proto> {
    let mut out = HashMap::default();
    for line in LIBRARY.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // (Twelve bytes on 32-bit Linux, eight on Windows: left out.)
        if line.contains("long double") && ptr == 4 {
            continue;
        }
        if let Some((name, p)) = parse_decl(line, ptr) {
            out.insert(name, p);
        }
    }
    out
}

/// `const char* strchr(const char *s, int c)`, as written in protos.txt.
pub fn parse_decl(line: &str, ptr: u32) -> Option<(String, Proto)> {
    let line = line.trim().trim_end_matches(';');
    let open = line.find('(')?;
    let close = line.rfind(')')?;
    let (head, args) = (&line[..open], &line[open + 1..close]);
    let (ret, name) = split_decl(head, ptr)?;
    let mut p = Proto {
        ret,
        params: Vec::new(),
        variadic: false,
        source: "library",
        reg_args: 0,
        regparm: false,
        stdcall: false,
        locals: Vec::new(),
            regs: Vec::new(),
            file: None,
        ret_parts: Vec::new(),
        param_parts: Vec::new(),
        ret_struct: false,
        ret_memory: false,
    };
    for a in top_level(args) {
        let a = a.trim();
        if a.is_empty() || a == "void" {
            continue;
        }
        if a == "..." {
            p.variadic = true;
            continue;
        }
        let (ty, n) = match fn_pointer_decl(a, ptr) {
            Some(x) => x,
            None => split_decl(a, ptr)?,
        };
        p.params.push(ProtoParam {
            name: (!n.is_empty()).then_some(n),
            ty,
            ..Default::default()
        });
    }
    Some((name, p))
}

/// The parts of a parameter list, split at the commas outside parentheses.
fn top_level(args: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let (mut depth, mut start) = (0i32, 0);
    for (i, c) in args.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            ',' if depth == 0 => {
                out.push(&args[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(&args[start..]);
    out
}

/// A function pointer parameter: `int (*cmp)(const void *, const void *)`
/// -> (`int (*)(const void*, const void*)`, `cmp`).
fn fn_pointer_decl(d: &str, ptr: u32) -> Option<(CType, String)> {
    let open = d.find("(*")?;
    let close = open + d[open..].find(')')?;
    let name = d[open + 2..close].trim().to_string();
    let rest = d[close + 1..].trim();
    let args = rest.strip_prefix('(')?.strip_suffix(')')?;
    let (_, p) = parse_decl(&format!("{} f({args})", &d[..open]), ptr)?;
    Some((fn_pointer(&p, ptr), name))
}

/// The type of a pointer to a function with prototype `p`:
/// `int (*)(const void*, const void*)`.
pub fn fn_pointer(p: &Proto, ptr: u32) -> CType {
    let mut ps: Vec<String> = p.params.iter().map(|x| x.ty.text.clone()).collect();
    if p.variadic {
        ps.push("...".into());
    }
    CType {
        text: format!("{} (*)({})", p.ret.text, ps.join(", ")),
        size: ptr,
        kind: TKind::Pointer,
        pointee: None,
    }
}

/// The prototype of the functions a function pointer type points at
/// (`int (*)(const void*, const void*)`), with the library's names for
/// types; `parse` reads a declaration with other names known (see
/// `ctypes::parse_prototype`).
pub fn pointed_proto(t: &CType, ptr: u32, parse: &dyn Fn(&str) -> Option<Proto>) -> Option<Proto> {
    let i = t.text.find("(*)")?;
    if t.kind != TKind::Pointer || !t.text[i + 3..].trim_start().starts_with('(') {
        return None;
    }
    let decl = format!("{} __callback{}", &t.text[..i], &t.text[i + 3..]);
    parse(&decl).or_else(|| parse_decl(&decl, ptr).map(|x| x.1))
}

/// `const char *s` -> (`const char*`, `s`).
fn split_decl(d: &str, ptr: u32) -> Option<(CType, String)> {
    let d = d.trim();
    let stars = d.matches('*').count();
    // A `const` after a `*` qualifies the pointer itself (`char *const
    // *argv`): nothing a caller passes differs, so it is left out.
    let first_star = d.find('*').unwrap_or(d.len());
    let words: Vec<&str> = d[..first_star]
        .split(char::is_whitespace)
        .chain(
            d[first_star..]
                .split(|c: char| c.is_whitespace() || c == '*')
                .filter(|w| *w != "const" && *w != "volatile"),
        )
        .filter(|w| !w.is_empty())
        .collect();
    // The last word is the name unless the rest wouldn't be a type.
    let (base_words, name) = if words.len() >= 2 && !is_type_word(words[words.len() - 1]) {
        (
            &words[..words.len() - 1],
            words[words.len() - 1].to_string(),
        )
    } else {
        (&words[..], String::new())
    };
    let base_text = base_words.join(" ");
    let mut ty = base_type(&base_text, ptr);
    // (A `volatile` after a `*` qualifies that pointer, which a
    // redeclaration must say as the compiler's built-in does:
    // `_InterlockedCompareExchangePointer(void * volatile *a, ...)` had
    // been `void**`, which clang rejects beside its own. Change 682.)
    let after: Vec<&str> = d[first_star..].split('*').skip(1).collect();
    for k in 0..stars {
        ty = pointer_to(ty, ptr);
        if after.get(k).is_some_and(|w| w.split_whitespace().next() == Some("volatile"))
            && !crate::switches::on("KIRE_VOLATILE_POINTERS_OFF")
        {
            ty.text.push_str(" volatile");
        }
    }
    Some((ty, name))
}

fn is_type_word(w: &str) -> bool {
    matches!(
        w,
        "int" | "char" | "short" | "long" | "unsigned" | "signed" | "double" | "float" | "void"
    )
}

/// A pointer to `t`.
pub fn pointer_to(t: CType, ptr: u32) -> CType {
    let text = format!("{}*", t.text);
    CType {
        text,
        size: ptr,
        kind: TKind::Pointer,
        pointee: Some(Box::new(t)),
    }
}

/// AArch64's `long double`.
pub fn long_double() -> CType {
    CType {
        text: "long double".into(),
        size: 16,
        kind: TKind::Float,
        pointee: None,
    }
}

/// A named base type or typedef from protos.txt (unknown names: a struct,
/// only used through pointers there).
/// (`wchar_t` as Windows has it, 2 bytes: `CType::wide_chars` for others.)
pub fn base_type(text: &str, ptr: u32) -> CType {
    let t = text.trim();
    let bare = t
        .trim_start_matches("const ")
        .trim_start_matches("volatile ")
        .trim();
    let (size, kind) = match bare {
        "void" => (0, TKind::Void),
        "char" | "signed char" => (1, TKind::Int),
        "unsigned char" | "bool" | "_Bool" | "BYTE" | "BOOLEAN" | "uint8_t" => (1, TKind::Uint),
        "int8_t" => (1, TKind::Int),
        "short" | "short int" | "int16_t" | "SHORT" => (2, TKind::Int),
        "unsigned short" | "uint16_t" | "WORD" | "wchar_t" | "WCHAR" | "char16_t" => {
            (2, TKind::Uint)
        }
        "int" | "signed int" | "int32_t" | "INT" | "LONG" | "BOOL" | "HRESULT" | "NTSTATUS" => {
            (4, TKind::Int)
        }
        "unsigned" | "unsigned int" | "uint32_t" | "UINT" | "DWORD" | "ULONG" | "mode_t"
        | "uid_t" | "gid_t" | "socklen_t" | "char32_t" => (4, TKind::Uint),
        "pid_t" | "key_t" => (4, TKind::Int),
        "long" | "long int" | "ssize_t" | "off_t" | "time_t" | "intptr_t" | "ptrdiff_t"
        | "clock_t" | "LONG_PTR" | "INT_PTR" => (ptr, TKind::Int),
        "unsigned long" | "size_t" | "uintptr_t" | "ULONG_PTR" | "SIZE_T" | "DWORD_PTR"
        | "UINT_PTR" | "WPARAM" => (ptr, TKind::Uint),
        "LPARAM" | "LRESULT" => (ptr, TKind::Int),
        "long long" | "int64_t" | "LONGLONG" | "INT64" | "off64_t" => (8, TKind::Int),
        "unsigned long long" | "uint64_t" | "ULONGLONG" | "UINT64" | "DWORD64" => (8, TKind::Uint),
        "float" => (4, TKind::Float),
        "double" => (8, TKind::Float),
        "long double" => (16, TKind::Float),
        // Handles and opaque pointers.
        "va_list" | "HANDLE" | "HMODULE" | "HINSTANCE" | "HWND" | "HKEY" | "LPVOID" | "PVOID"
        | "LPCVOID" | "FARPROC" | "HLOCAL" | "HGLOBAL" | "SOCKET" | "HDC" | "HMENU" | "HICON"
        | "HCURSOR" | "HBRUSH" | "SC_HANDLE" | "HINTERNET" => {
            return CType {
                text: t.to_string(),
                size: ptr,
                kind: if bare == "SOCKET" {
                    TKind::Uint
                } else {
                    TKind::Pointer
                },
                pointee: None,
            };
        }
        "LPSTR" | "LPCSTR" => {
            return CType {
                text: t.to_string(),
                size: ptr,
                kind: TKind::Pointer,
                pointee: Some(Box::new(base_type("char", ptr))),
            };
        }
        "LPWSTR" | "LPCWSTR" => {
            return CType {
                text: t.to_string(),
                size: ptr,
                kind: TKind::Pointer,
                pointee: Some(Box::new(base_type("wchar_t", ptr))),
            };
        }
        "LPDWORD" => {
            return pointer_to(base_type("DWORD", ptr), ptr);
        }
        _ => (0, TKind::Aggregate),
    };
    CType {
        text: t.to_string(),
        size,
        kind,
        pointee: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn library_prototypes() {
        let p = library("strlen", 8).unwrap();
        assert_eq!(p.declaration("strlen"), "size_t strlen(const char* s)");
        assert_eq!(p.params[0].ty.kind, TKind::Pointer);
        assert_eq!(p.params[0].ty.pointee.as_ref().unwrap().size, 1);
        let p = library("printf@GLIBC_2.2.5", 8).unwrap();
        assert!(p.variadic);
        let p = library("__printf_chk", 8).unwrap();
        assert_eq!(p.params.len(), 2);
        // The checked printf family's extra arguments where glibc puts
        // them (the format after them).
        let names = |n: &str| -> Vec<String> {
            library(n, 8)
                .unwrap()
                .params
                .iter()
                .map(|p| p.name.clone().unwrap_or_default())
                .collect()
        };
        assert_eq!(names("__fprintf_chk"), ["f", "flag", "fmt"]);
        assert_eq!(names("__sprintf_chk")[1..4], ["flag", "slen", "fmt"]);
        assert_eq!(names("__snprintf_chk")[2..5], ["flag", "slen", "fmt"]);
        assert_eq!(names("__memcpy_chk").last().unwrap(), "destlen");
        assert_eq!(names("__longjmp_chk").len(), 2);
        // glibc's C23 names; open64; C++'s operator new.
        assert_eq!(library("__isoc23_strtol", 8).unwrap().params.len(), 3);
        assert!(library("open64", 8).is_some());
        assert_eq!(library("_Znwm", 8).unwrap().ret.kind, TKind::Pointer);
        // A Rust trait method's fixed prototype, from its mangled name.
        let p = rust_trait_proto(
            "_RNvXNtCs4r6tYf7Ls4O_6anyhow7wrapperINtB2_12MessageErrorNtNtCs40k4W9msRzi_5alloc6string6StringENtNtCscI6d9CVNmLh_4core3fmt5Debug3fmtCsahDEpo08QaP_2rg",
            8,
        )
        .unwrap();
        assert_eq!(p.params.len(), 2);
        assert_eq!(p.params[0].name.as_deref(), Some("self"));
        assert_eq!(p.ret.text, "bool");
        assert!(rust_trait_proto("_ZN4core3fmt5write17h0123456789abcdefE", 8).is_none());
        // (`<str as Debug>::fmt` takes `&str` in two registers: not this.)
        assert!(rust_trait_proto("_RNvXsh_NtCscI6d9CVNmLh_4core3fmteNtB5_5Debug3fmt", 8).is_none());
        // A pointer's own `const` left out: `char *const *argv`.
        let p = library("getopt", 8).unwrap();
        assert_eq!(p.params[1].ty.text, "char**");
        assert_eq!(p.params[1].name.as_deref(), Some("argv"));
        assert!(library("free", 8).unwrap().ret.is_void());
        // A PDB's `void` for MSVC's assembly `_strncmp`: the table's `int`.
        let mut p = library("strncmp", 4).unwrap();
        p.ret = library("free", 4).unwrap().ret;
        library_ret_over_void(&mut p, "_strncmp", 4);
        assert_eq!(p.ret.text, "int");
        let mut q = library("free", 4).unwrap();
        library_ret_over_void(&mut q, "free", 4);
        assert!(q.ret.is_void());
        assert_eq!(library("_strlen", 4).unwrap().ret.size, 4);
        let p = library("CreateFileW", 8).unwrap();
        assert_eq!(p.params.len(), 7);
        let back = Proto::from_json(&p.to_json()).unwrap();
        assert_eq!(back, p);
        // Callbacks: their prototype from the function pointer's type.
        let p = library("qsort", 8).unwrap();
        assert_eq!(p.params.len(), 4);
        assert_eq!(p.params[3].ty.text, "int (*)(const void*, const void*)");
        assert_eq!(p.params[3].name.as_deref(), Some("cmp"));
        let cb = pointed_proto(&p.params[3].ty, 8, &|_| None).unwrap();
        assert_eq!(cb.params.len(), 2);
        assert_eq!(cb.ret.size, 4);
        assert_eq!(cb.params[0].ty.text, "const void*");
    }

    #[test]
    fn locations() {
        let (_, p) = parse_decl("double f(int a, double b, char *c, float d)", 8).unwrap();
        // SysV: rdi, xmm0, rsi, xmm1.
        let l = p.locations(
            Conv::SysV,
            &[7, 6, 2, 1, 8, 9],
            &[16, 17, 18, 19, 20, 21, 22, 23],
        );
        assert_eq!(
            l,
            vec![
                Some(Loc::Reg(7)),
                Some(Loc::Reg(16)),
                Some(Loc::Reg(6)),
                Some(Loc::Reg(17))
            ]
        );
        // Win64: by position.
        let l = p.locations(Conv::Win64, &[1, 2, 8, 9], &[16, 17, 18, 19]);
        assert_eq!(
            l,
            vec![
                Some(Loc::Reg(1)),
                Some(Loc::Reg(17)),
                Some(Loc::Reg(8)),
                Some(Loc::Reg(19))
            ]
        );
        // x86: the stack.
        let (_, p) = parse_decl("double f(int a, double b, char *c, float d)", 4).unwrap();
        let l = p.locations(Conv::Cdecl32, &[], &[]);
        assert_eq!(
            l,
            vec![
                Some(Loc::Stack(4, 4)),
                Some(Loc::Stack(8, 8)),
                Some(Loc::Stack(16, 4)),
                Some(Loc::Stack(20, 4))
            ]
        );
    }
}

#[cfg(test)]
mod declare_tests {
    use super::declare_text;

    #[test]
    fn declarators() {
        assert_eq!(declare_text("int", "x"), "int x");
        assert_eq!(declare_text("char[16]", "b"), "char b[16]");
        assert_eq!(declare_text("int[2][3]", "m"), "int m[2][3]");
        assert_eq!(declare_text("int (*)(int)", "f"), "int (*f)(int)");
        assert_eq!(
            declare_text("void (*)() (*)(int)", "f"),
            "void (*(*f)(int))()"
        );
        assert_eq!(declare_text("void (*)()*", "p"), "void (**p)()");
        assert_eq!(declare_text("C* (*)()**", "map"), "C* (***map)()");
        assert_eq!(
            declare_text("const int (*)(sqlite3*)[2]", "e"),
            "const int (*e[2])(sqlite3*)"
        );
        assert_eq!(declare_text("int", "f(int a)"), "int f(int a)");
        assert_eq!(declare_text("void (*)()", "f(int a)"), "void (*f(int a))()");
    }

    #[test]
    fn rust_fat_ptr_and_stdlib_protos() {
        use super::*;
        let str_ty = CType {
            text: "ref$<str$>".into(),
            size: 16,
            kind: TKind::Aggregate,
            pointee: None,
        };
        assert!(Proto::is_rust_fat_ptr(&str_ty));
        assert!(!Proto::by_address(Conv::Win64, &str_ty));

        let word = base_type("uint64_t", 8);
        let p = Proto {
            ret: str_ty.clone(),
            params: vec![
                ProtoParam {
                    name: Some("s".into()),
                    ty: str_ty,
                    ..Default::default()
                },
                ProtoParam {
                    name: Some("n".into()),
                    ty: word.clone(),
                    ..Default::default()
                },
            ],
            ret_parts: vec![word.clone(), word.clone()],
            param_parts: vec![vec![word.clone(), word], Vec::new()],
            ret_struct: true,
            ret_memory: false,
            ..Default::default()
        };
        assert!(!p.returns_in_memory(Conv::Win64));
        let int_regs = [1u8, 2, 8, 9];
        let float_regs = [16u8, 17, 18, 19];
        assert_eq!(
            p.locations(Conv::Win64, &int_regs, &float_regs),
            vec![Some(Loc::Reg(1)), Some(Loc::Reg(8))]
        );
        assert_eq!(
            p.part_locations(Conv::Win64, &int_regs, &float_regs),
            vec![vec![Loc::Reg(1), Loc::Reg(2)], Vec::new()]
        );

        let expect = library("_RNvNtCs8xEFJqa6dYS_4core6option13expect_failed", 8).unwrap();
        assert_eq!(expect.params.len(), 3);
        assert_eq!(expect.params[2].name.as_deref(), Some("loc"));

        let bounds = library("_RNvNtCs8xEFJqa6dYS_4core9panicking18panic_bounds_check", 8).unwrap();
        assert_eq!(bounds.params.len(), 3);
        assert_eq!(bounds.params[0].name.as_deref(), Some("index"));

        let begin = library("_RINvNtCse0R8cuyqEa_3std9panicking11begin_panicReEB4_", 8).unwrap();
        assert_eq!(begin.params.len(), 3);
        assert_eq!(begin.params[2].name.as_deref(), Some("loc"));

        let print = library("_ZN3std2io5stdio6_print17h0123456789abcdefE", 8).unwrap();
        assert_eq!(print.params.len(), 2);
        assert_eq!(print.params[0].name.as_deref(), Some("fmt_template"));
    }
}
