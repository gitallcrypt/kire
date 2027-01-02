//! Expressions: `expr_p`, which writes any `Expr` as C at a precedence,
//! with globals, tables and array indexing.

use super::*;

/// A shift's count that is something less a value (`-(n + 32)`, `~n`) as
/// the machine takes it, by its low bits: `32 - n`, `31 - n`, `-n & 31`.
/// None for one that is that already.
fn count_in_range(count: &Expr, bits: u64, masked: bool) -> Option<Expr> {
    /// `(less, k, x)`: `k - x` or `k + x`, by its low byte.
    fn linear(e: &Expr) -> (bool, u64, &Expr) {
        match e {
            Expr::Neg(x, _) => {
                let (less, k, x) = linear(x);
                (!less, k.wrapping_neg(), x)
            }
            Expr::Not(x, _) => {
                let (less, k, x) = linear(x);
                (!less, (!0u64).wrapping_sub(k), x)
            }
            Expr::Bin(BinOp::Add, x, c, _) if let Expr::Const(c, _) = **c => {
                let (less, k, x) = linear(x);
                (less, k.wrapping_add(c), x)
            }
            Expr::Bin(BinOp::Sub, x, c, _) if let Expr::Const(c, _) = **c => {
                let (less, k, x) = linear(x);
                (less, k.wrapping_sub(c), x)
            }
            Expr::Bin(BinOp::Sub, c, x, _) if let Expr::Const(c, _) = **c => {
                let (less, k, x) = linear(x);
                (!less, c.wrapping_sub(k), x)
            }
            Expr::Zext(x, ..) | Expr::Sext(x, ..) | Expr::Trunc(x, _)
                if matches!(**x, Expr::Neg(..) | Expr::Not(..) | Expr::Bin(BinOp::Add | BinOp::Sub, ..)) =>
            {
                linear(x)
            }
            e => (false, 0, e),
        }
    }
    let (less, k, x) = linear(count);
    // (`op + 119`, the byte gcc adds for `op - 137`, whose immediate is the
    // shorter: 256 and more in C, which then takes the shift for none.
    // PCRE2's `is_anchored`, `1 << (op - OP_BRA)`. Change 1049.)
    let byte = k & 0xff;
    if !less
        && (bits..128).contains(&byte)
        && !matches!(x, Expr::Const(..))
        && !matches!(count, Expr::Bin(BinOp::Sub, ..))
        && !crate::switches::on("KIRE_SHIFT_COUNT_WRAPPED")
    {
        let w = crate::decompile::simplify::width(x).max(4);
        // (Which of the two isn't known, `x + 81` of an `x` from -81 to -52
        // is as it should be: by its low bits in C that compiles. Mbed
        // TLS's `mbedtls_to_psa_error`. Change 1082, `KIRE_SHIFT_COUNT_UNMASKED`.)
        if masked && !crate::switches::on("KIRE_SHIFT_COUNT_UNMASKED") {
            let sum = Expr::Bin(BinOp::Add, Box::new(x.clone()), Box::new(Expr::c(byte % bits, w)), w);
            return Some(Expr::Bin(BinOp::And, Box::new(sum), Box::new(Expr::c(bits - 1, w)), w));
        }
        return Some(Expr::Bin(BinOp::Sub, Box::new(x.clone()), Box::new(Expr::c(256 - byte, w)), w));
    }
    if !less || matches!(x, Expr::Const(..)) {
        return None;
    }
    let k = k % bits;
    let w = crate::decompile::simplify::width(x);
    let past = matches!(x, Expr::Bin(BinOp::And, _, m, _) if matches!(**m, Expr::Const(m, _) if m > k));
    if k == 0 || past {
        let less = if k == 0 {
            Expr::Neg(Box::new(x.clone()), w)
        } else {
            Expr::Bin(BinOp::Sub, Box::new(Expr::c(k, w)), Box::new(x.clone()), w)
        };
        return Some(Expr::Bin(BinOp::And, Box::new(less), Box::new(Expr::c(bits - 1, w)), w));
    }
    if matches!(count, Expr::Bin(BinOp::Sub, c, _, _) if matches!(**c, Expr::Const(c, _) if c == k)) {
        return None;
    }
    Some(Expr::Bin(BinOp::Sub, Box::new(Expr::c(k, w)), Box::new(x.clone()), w))
}

/// A shift's count that is a multiple of something unbounded, `i * 8`, as
/// the machine takes it, by its low six or five bits: `(i & 7) * 8`, whose
/// mask the compiler left out because the machine has it (Mbed TLS's
/// SHA-3, `v << ((index & 7) << 3)`). None for one that is that already.
/// Change 1082, `KIRE_STEPPED_SHIFT_COUNTS`.
fn count_of_steps(count: &Expr, bits: u64) -> Option<Expr> {
    match count {
        Expr::Trunc(x, w) => Some(Expr::Trunc(Box::new(count_of_steps(x, bits)?), *w)),
        Expr::Zext(x, f, t) => Some(Expr::Zext(Box::new(count_of_steps(x, bits)?), *f, *t)),
        Expr::Bin(op @ (BinOp::Mul | BinOp::Shl), x, k, w) => {
            let Expr::Const(c, _) = **k else { return None };
            let step = if *op == BinOp::Mul { c } else { 1u64.checked_shl(c as u32)? };
            if !step.is_power_of_two() || !(2..bits).contains(&step) {
                return None;
            }
            let most = bits / step - 1;
            let inner = {
                let mut y = &**x;
                while let Expr::Trunc(z, _) | Expr::Zext(z, ..) = y {
                    y = z;
                }
                y
            };
            if matches!(inner, Expr::Const(..))
                || matches!(inner, Expr::Bin(BinOp::And, _, m, _) if matches!(**m, Expr::Const(m, _) if m <= most))
            {
                return None;
            }
            let low = Expr::Bin(BinOp::And, x.clone(), Box::new(Expr::c(most, *w)), *w);
            Some(Expr::Bin(*op, Box::new(low), k.clone(), *w))
        }
        _ => None,
    }
}

/// What is written `&name`: an address, also one read from the table of
/// addresses the loader fills in (`mov rcx, [rip + table@GOTPCREL]`), which
/// C steps by the whole of what is there. Change 1082.
fn at_address(e: &Expr) -> bool {
    match e {
        Expr::Global(_) | Expr::StackAddr(_) => true,
        Expr::Load(a, ..) => matches!(**a, Expr::Global(_)),
        _ => false,
    }
}

impl Printer<'_> {
    /// A pointer to an object made one to its base elsewhere in it, as C++
    /// does (a null one stays null): `(Writer*)f` for `f != 0 ?
    /// &f->base_Writer : f`. Not in C that compiles. Change 1103,
    /// `KIRE_BASES_METHODS_UNNAMED`.
    fn to_base(&self, c: &Expr, a: &Expr, b: &Expr) -> Option<String> {
        if self.ctx.compilable.get() || crate::switches::on("KIRE_BASES_METHODS_UNNAMED") {
            return None;
        }
        let Expr::Cmp(op @ (CmpOp::Ne | CmpOp::Eq), x, z, _) = c else { return None };
        if !matches!(**z, Expr::Const(0, _)) {
            return None;
        }
        let (part, null) = if *op == CmpOp::Ne { (a, b) } else { (b, a) };
        if *null != **x && !matches!(null, Expr::Const(0, _)) {
            return None;
        }
        let text = self.expr(part, 0);
        let whole = of_base(&text)?;
        if whole != self.expr(x, 0) {
            return None;
        }
        let t = crate::decompile::typing::expr_type(self, part)?;
        t.pointee.is_some().then(|| format!("({}){whole}", t.text))
    }

    /// A global variable nothing names (writable data, not a string, not
    /// inside a named object, not a function's address): named after its
    /// address, `g_415918`, the same in each function that uses it.
    pub(super) fn unnamed_global(&self, g: u64) -> Option<String> {
        // (One holding a function looked up by name: named after it.)
        if !self.ctx.compilable.get()
            && let Some(n) = self.ctx.looked_up.get(&g)
        {
            return Some(n.clone());
        }
        (!self.ctx.compilable.get()
            && !crate::switches::on("KIRE_GLOBAL_NAMES_OFF")
            && (self.ctx.in_image)(g)
            && !(self.ctx.is_code)(g)
            && !(self.ctx.fixed)(g)
            && (self.ctx.string_at)(g).is_none()
            && (self.ctx.inside)(g).is_none()
            && (self.ctx.name_at)(g).is_none()
            && self.ctx.stands_for(g).is_none())
        .then(|| format!("g_{g:x}"))
    }

    /// The low `w` bytes of the integer variable at stack offset `o`, of a
    /// type given (a parameter's prototype, debug information: a window
    /// procedure's `WPARAM`), as a cast: `(int16_t)wparam` (`LOWORD`), not
    /// `*(int16_t*)&wparam`.
    pub(super) fn low_part(&self, o: i64, w: u8) -> Option<String> {
        let (start, t) = self
            .param_slots
            .get(&o)
            .and_then(|i| self.param_decl(*i))
            .map(|(_, t)| (o, t.clone()))
            .or_else(|| crate::decompile::typing::Types::stack_var(self, o))?;
        (start == o
            && matches!(
                t.kind,
                crate::decompile::proto::TKind::Int | crate::decompile::proto::TKind::Uint
            )
            && t.size > w as u32)
            // (`WPARAM`'s low word unsigned, as `LOWORD` gives it.)
            .then(|| {
                let unsigned = t.kind == crate::decompile::proto::TKind::Uint;
                self.cast_str(&super::int_type(w, !unsigned), &self.slot_name(o), 16).0
            })
    }
    /// C that compiles: a parameter or a stack variable declared a number
    /// (or a pointer) as wide, read as a float (`fld dword [esp+8]` of a
    /// stripped function's parameter typed `int32_t` by its other uses):
    /// its bits, `(double)__bits_float(a2)`, not its value converted,
    /// `(double)a2` (stripped x86 SDL3's `_SDL_SetRenderScale_REAL`).
    /// Change 678, `KIRE_NUMBER_READ_AS_FLOAT_OFF`.
    fn number_as_float(&self, a: &Expr, w: u8) -> Option<String> {
        use crate::decompile::proto::TKind;
        if !self.ctx.compilable.get() || !matches!(w, 4 | 8) || crate::switches::on("KIRE_NUMBER_READ_AS_FLOAT_OFF") {
            return None;
        }
        let number = |t: &crate::decompile::proto::CType| {
            matches!(t.kind, TKind::Int | TKind::Uint | TKind::Pointer) && t.size == u32::from(w) && !t.text.contains('[')
        };
        let ft = if w == 8 { "double" } else { "float" };
        match a {
            // (Untyped: declared a number as wide, `int32_t a2`.)
            Expr::Param(i, pw)
                if *pw == w
                    && match self.param_decl(*i) {
                        Some((_, t)) => number(t),
                        None => !self.param_is_float(*i),
                    } =>
            {
                Some(format!("__bits_{ft}({})", self.expr(a, 0)))
            }
            Expr::Loc(Loc::Stack(_, sw)) if *sw == w && self.c_type(a).is_some_and(|t| number(&t)) => {
                Some(format!("*({ft}*)&{}", self.expr(a, 15)))
            }
            // (A parameter's slot read as a float, `flds 0xc(%ebp)`.)
            Expr::Load(at, lw, true)
                if *lw == w
                    && let Expr::StackAddr(o) = **at
                    && let Some(&i) = self.param_slots.get(&o)
                    && match self.param_decl(i) {
                        Some((_, t)) => number(t),
                        None => !self.param_is_float(i),
                    } =>
            {
                let text = self.expr(a, 15);
                text.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_')
                    .then(|| format!("*({ft}*)&{text}"))
            }
            _ => None,
        }
    }


    /// C that compiles: a stack slot read as a float where it is declared
    /// a pointer or an integer as wide (MSVC x86 reusing a dead
    /// parameter's slot for a float, `fld dword [esp+8]` of `SDL_Window*
    /// window`): its bytes, `*(float*)&window`, not `(double)window`,
    /// which C refuses for a pointer and converts the value of an integer.
    /// Change 651, `KIRE_SLOT_FLOAT_BYTES_OFF`.
    pub(super) fn float_bits_slot(&self, a: &Expr, w: u8) -> Option<String> {
        let (o, lw) = match a {
            Expr::Loc(Loc::Stack(o, lw)) => (*o, *lw),
            // (Read from memory as a float: the variable there, whole.)
            Expr::Load(p, lw, true) => match **p {
                Expr::StackAddr(o) => (o, *lw),
                _ => return None,
            },
            _ => return None,
        };
        let fits = self.declared_slot_type(o).is_some_and(|t| {
            t.size == u32::from(w)
                && matches!(
                    t.kind,
                    crate::decompile::proto::TKind::Pointer
                        | crate::decompile::proto::TKind::Int
                        | crate::decompile::proto::TKind::Uint
                )
        });
        if !(self.ctx.compilable.get()
            && lw == w
            && matches!(w, 4 | 8)
            && fits
            && !crate::switches::on("KIRE_SLOT_FLOAT_BYTES_OFF"))
        {
            return None;
        }
        let name = match a {
            Expr::Load(..) => self.slot_name(o),
            _ => self.expr(a, 15),
        };
        Some(format!("*({}*)&{name}", if w == 8 { "double" } else { "float" }))
    }

    /// C that compiles: a number or a pointer stored into a stack slot
    /// whose variable is declared a float as wide (an outgoing argument's
    /// slot, one variable for every call that passes something there:
    /// `var_1a8 = &pointer_type` into a `double var_1a8`): its bytes,
    /// `*(void**)&var_1a8 = &pointer_type`. Change 661,
    /// `KIRE_ARG_SLOT_BITS_OFF`.
    pub(super) fn number_bits_slot(&self, o: i64, v: &Expr, w: u8) -> Option<String> {
        use crate::decompile::proto::TKind;
        if !self.ctx.compilable.get()
            || v.is_float()
            || !matches!(w, 1 | 2 | 4 | 8)
            || crate::switches::on("KIRE_ARG_SLOT_BITS_OFF")
            // (A constant: written as the float its bits are already,
            // `fR = 1.0f` for `mov dword [rsp+x], 3f800000h`.)
            || matches!(v, Expr::Const(..))
        {
            return None;
        }
        // (32-bit x86, a general register's: what it holds, as bits. Change
        // 1007.)
        if matches!(v, Expr::Loc(l) if l.reg_base().is_some_and(|r| !self.vector(r) && !crate::decompile::simplify::is_fpu(r)))
            && self.held_float(&Expr::Load(Box::new(Expr::StackAddr(o)), w, false)).is_some()
            && self.in_stack_var(o, w, false).is_none()
        {
            return Some(format!("*({}*)&{} = {}", type_of(w, false), self.slot_name(o), self.expr(v, 2)));
        }
        let t = self.declared_slot_type(o)?;
        if t.kind != TKind::Float || t.size < u32::from(w) {
            return None;
        }
        // (Only a value known to be a number or a pointer: a call whose
        // result is a `double` (`double sub_41e630();`, stripped x86 Lua's
        // 0x423ba0) or a float held in a general register is what it is.)
        // (And eight bytes loaded as a number: Lua's `dumpFunction` wrote
        // an integer constant's into the slot its floats go through, `var_60
        // = *(int64_t*)x22`, converted. Change 979.)
        if !match self.c_type(v) {
            Some(x) => matches!(x.kind, TKind::Int | TKind::Uint | TKind::Pointer),
            None => {
                matches!(v, Expr::Load(_, lw, false) if *lw == w)
                    // (A struct's integer register. Change 1003.)
                    || matches!(v, Expr::Loc(Loc::Stack(p, pw))
                        if *pw == w
                            && *p >= crate::decompile::passes::STRUCT_PARAMS
                            && !self.f.float_slots.contains(p))
            }
        } {
            return None;
        }
        if let Expr::Call(c, _) = v
            && self.ctx.callee_proto(c).is_none_or(|p| p.ret.is_float() || p.ret.is_void())
        {
            return None;
        }
        let ty = if w == self.f.full && self.c_type(v).is_some_and(|x| x.kind == TKind::Pointer) {
            "void*".to_string()
        } else {
            int_type(w, true)
        };
        Some(format!("*({ty}*)&{} = {}", self.slot_name(o), self.expr(v, 2)))
    }

    /// A stack slot's declared type: a parameter's, else that of the
    /// variable starting there (not a struct's member).
    pub(super) fn declared_slot_type(&self, o: i64) -> Option<crate::decompile::proto::CType> {
        if let Some(t) = self.param_slots.get(&o).and_then(|i| self.param_decl(*i)).map(|(_, t)| t.clone()) {
            return Some(t);
        }
        // (Inside a variable that starts before it, a struct's member: not
        // a variable of its own.)
        if let Some((start, t)) = crate::decompile::typing::Types::stack_var(self, o) {
            return (start == o).then_some(t);
        }
        if let Some(t) = self.slot_type(o) {
            return Some(t);
        }
        // (As `slot_decl` declares one nothing types: a float where the
        // code moves floats through it, else a number, as wide as it is
        // mostly used. Change 661.)
        // (Only a slot declared as a variable of its own, as the
        // declarations do it: else `var_10c`, never declared.)
        if crate::switches::on("KIRE_ARG_SLOT_BITS_OFF")
            || (self.f.escaped.contains(&o) && !self.f.float_slots.contains(&o))
            || !self.slot_widths.contains_key(&o)
            || self.inside_slot(o).is_some()
        {
            return None;
        }
        let w = self.main_width(o);
        if !matches!(w, 1 | 2 | 4 | 8) {
            return None;
        }
        let float = self.f.float_slots.contains(&o);
        Some(crate::decompile::proto::CType {
            text: if float { self.float_type(w).to_string() } else { int_type(w, true) },
            size: u32::from(w),
            kind: if float { crate::decompile::proto::TKind::Float } else { crate::decompile::proto::TKind::Int },
            pointee: None,
        })
    }

    pub(super) fn go_meta_name(&self, a: u64) -> Option<String> {
        if let Some(it) = (self.ctx.go_itab_at)(a) {
            return Some(format!("itab({}, {})", it.typ, it.inter));
        }
        (self.ctx.go_type_at)(a).map(|gt| format!("&type:{}", gt.name))
    }

    pub(super) fn global(&self, a: u64) -> String {
        // A global holding a function looked up by name: named after it
        // (`ZwQuerySystemInformation = GetProcAddress(...)`), as reading
        // it and calling through it are.
        if !self.ctx.compilable.get()
            && let Some(n) = self.ctx.looked_up.get(&a)
        {
            return n.clone();
        }
        if let Some(n) = self.vtable_name(a) {
            self.note_data(n.trim_start_matches('&'), a);
            return n;
        }
        // (Not a string inside a named object written from the object in C
        // that compiles, change 723's second rule, taken out in 724:
        // `&op_tokens[134]` for `")"` made clang BusyBox's
        // `evaluate_string` pass another address.)
        if !self.ctx.compilable.get()
            && matches!(
                self.f.conv,
                crate::decompile::Conv::GoAmd64 | crate::decompile::Conv::GoArm64
            )
        {
            if let Some(n) = self.go_meta_name(a) {
                self.note_data(&n, a);
                return n;
            }
            if let Some(s) = self.go_str_consts.get(&a) {
                let t = format!("\"{}\"", escape(s));
                self.note_data(&t, a);
                return t;
            }
        }
        // Go's strings have a length, not a NUL (see `go_strings`).
        if !matches!(
            self.f.conv,
            crate::decompile::Conv::GoAmd64 | crate::decompile::Conv::GoArm64
        )
            && !self.no_string.get()
            // (Nor one the code steps on from into the next element of a
            // table, or measures a distance from: `signals[1]`, not
            // `"HUP"`, where there is a name to write. Change 976.)
            && !(self.walked_strings.contains(&a)
                && (self.ctx.compilable.get()
                    || (self.ctx.name_at)(a).is_some()
                    || self.env.global_at(a).is_some()
                    || (self.ctx.inside)(a).is_some()))
            // (Not a variable of a struct type, whose first bytes happen to
            // be a character and a NUL: gdtoa's `static FPI fpi = { 53,
            // ...}` was passed as `"5"`; more than three characters are
            // no accident, whatever type was made out. Change 970,
            // `KIRE_STRUCT_AS_STRING`.)
            && (crate::switches::on("KIRE_STRUCT_AS_STRING")
                || !self.env.global_at(a).is_some_and(|(start, _, t)| start == a && self.env.record_of(t).is_some())
                || (self.ctx.string_at)(a).is_some_and(|(s, _)| s.chars().count() > 3))
            // (Nor an array of structs, whatever its bytes look like: `t5 +
            // i`, not `L"(b[T"`, a table's first numbers. Change 995,
            // `KIRE_TABLE_AS_STRING`.)
            && (crate::switches::on("KIRE_TABLE_AS_STRING")
                || !self.env.global_at(a).is_some_and(|(start, _, t)| {
                    let mut row = t;
                    while let Some(p) = row.pointee.as_deref().filter(|_| row.kind == crate::decompile::proto::TKind::Aggregate) {
                        row = p;
                    }
                    // (Where one of them starts, whose first member isn't text.)
                    t.pointee.is_some()
                        && t.kind == crate::decompile::proto::TKind::Aggregate
                        && self.env.record_of(row).is_some_and(|r| {
                            r.size > 0
                                && (a - start).is_multiple_of(u64::from(r.size))
                                && r.fields.first().is_none_or(|f| f.ty.kind != crate::decompile::proto::TKind::Aggregate)
                        })
                }))
            && let Some((s, wide)) = (self.ctx.string_at)(a)
            // (Not the NUL ending the string before it, a pointer to which
            // the code steps on from before it reads: `""` there is
            // another string's address, SQLite's `sqlite3IsRowid` walking
            // "ROWID" from the byte before it. Change 536,
            // `KIRE_EMPTY_STRING_END`.)
            && !(s.is_empty()
                && !wide
                && !crate::switches::on("KIRE_EMPTY_STRING_END")
                && a > 0
                && (self.ctx.rodata)(a - 1, 1).is_some_and(|b| b.first().is_some_and(|c| *c != 0))
                && self.reads_string_before(a))
            // In Rust, `.rdata` string literals are packed without NUL
            // terminators: skip C-string auto-detection when `a` sits in the
            // middle of packed printable ASCII or runs into control bytes
            // (paired `(ptr, len)` calls/assignments decode the exact slice).
            && !(self.rust_mode()
                && !wide
                && (s.chars().any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
                    || (a > 0
                        && (self.ctx.rodata)(a - 1, 1)
                            .is_some_and(|b| b.first().is_some_and(|&c| (0x20..=0x7e).contains(&c))))))
        {
            let t = format!("{}\"{}\"", if wide { "L" } else { "" }, escape(&s));
            self.note_data(&t, a);
            return t;
        }
        if let Some(t) = self.string_end(a) {
            return t;
        }
        if let Some(n) = (self.ctx.name_at)(a) {
            if (self.ctx.is_code)(a) {
                if self.ctx.rust && !self.ctx.compilable.get() {
                    return super::calls::rust_call_name(&n);
                }
                return n;
            }
            // (The linker's mark for where a section starts, on the first
            // variable in it: the variable, `&fpi`.)
            let n = match self.env.global_at(a) {
                Some((start, v, _))
                    if start == a && matches!(n.trim_matches('_'), "data_start" | "bss_start" | "rdata_start" | "edata") =>
                {
                    v.to_string()
                }
                _ => n,
            };
            self.note_data(&n, a);
            // An array is its first element's address: `aliases + i` steps
            // by elements, `&aliases + i` by the whole array (curl's
            // `findlongopt`).
            let array = self.env.global_at(a).is_some_and(|(start, name, t)| {
                start == a
                    && name == n
                    && t.kind == crate::decompile::proto::TKind::Aggregate
                    && t.pointee.is_some()
            });
            return if array { n } else { format!("&{n}") };
        }
        // A member of a global variable of a known type: `&g.x`, `g.name`
        // (an array is its address).
        if let Some(p) =
            // (Its start too, where no symbol names it: the same object as
            // its members to C, `rax != sqlite3Prng.out` stepping from
            // `&sqlite3Prng`; from `(char*)&__image + 0xfd320` the compiler
            // takes them for two that never meet: gcc SQLite's
            // `sqlite3_randomness`. Change 973, `KIRE_GLOBAL_START_OFF`.)
            crate::decompile::typing::global_addr(self, a)
                .filter(|p| !p.segs.is_empty() || !crate::switches::on("KIRE_GLOBAL_START_OFF"))
        {
            if let crate::decompile::typing::Base::Global(s, n) = &p.base {
                self.note_data(n, *s);
            }
            let t = self.path(&p);
            return if p.ty.kind == crate::decompile::proto::TKind::Aggregate
                && p.ty.pointee.is_some()
            {
                t
            } else {
                format!("&{t}")
            };
        }
        // (32-bit ARM: a Thumb function's address with the low bit set, as
        // a pointer to it is: the function, whose address in the
        // recompiled code has the bit already; `(char*)&sub_4a20 + 1` set
        // it twice, stripped Thumb SQLite's `sub_ab1c` storing a callback.
        // Change 714, `KIRE_THUMB_FN_PLUS_ONE`.)
        if self.ctx.arm32
            && a & 1 == 1
            && !crate::switches::on("KIRE_THUMB_FN_PLUS_ONE")
            // (An odd address in code is no instruction's: a Thumb
            // pointer, whatever the mapping symbols say or don't.)
            && (self.ctx.thumb)(a - 1) != Some(false)
            && let Some(n) = (self.ctx.name_at)(a - 1)
            && (self.ctx.is_code)(a - 1)
        {
            return n;
        }
        if let Some((n, off)) = (self.ctx.inside)(a) {
            self.note_data(&n, a - off);
            return format!("(char*)&{n} + {off}");
        }
        // C that compiles: an address in the binary nothing names, from
        // the image's start (`__image`, which the recompiled code is linked
        // to: a number would stay where the binary was loaded).
        // (And the readable view compiled to be run, `KIRE_RECOMPILE_READABLE`:
        // where the binary's data is, the same.)
        if (self.ctx.compilable.get() || crate::switches::on("KIRE_RECOMPILE_READABLE"))
            && (self.ctx.in_image)(a)
        {
            return self.image_address(a);
        }
        // A global variable nothing names: its address (`&g_415920`), as
        // it is read and written by name.
        if let Some(n) = self.unnamed_global(a) {
            return format!("&{n}");
        }
        // (Past the end of the image, where a pointer into its last variable
        // stops: from that variable, or the image's start; the bare number
        // is no address once the code is loaded elsewhere. Change 995,
        // `KIRE_PAST_END_NUMBER`.)
        if self.ctx.compilable.get()
            && !crate::switches::on("KIRE_PAST_END_NUMBER")
            && [1u64, 0x40, 0x200, 0x1000].iter().any(|k| a.checked_sub(*k).is_some_and(|b| (self.ctx.in_image)(b)))
        {
            return self.image_address(a);
        }
        let t = format!("{a:#x}");
        if obj_section_data(self.ctx, a) {
            self.note_data(&t, a);
        }
        t
    }

    /// A call through a table of functions (`(*table[i])(a, b)`): which
    /// functions it may reach.
    pub(super) fn table_note(&self, s: &Stmt) -> Option<String> {
        // Loads from a table of functions, called or passed on.
        let mut ptrs: Vec<Expr> = Vec::new();
        for e in s.exprs() {
            e.walk(&mut |x| {
                if matches!(x, Expr::Load(..)) {
                    ptrs.push(x.clone());
                }
            });
        }
        let full = self.f.full as u64;
        for p in ptrs {
            let Expr::Load(a, w, false) = &p else {
                continue;
            };
            if *w as u64 != full {
                continue;
            }
            let Expr::Bin(BinOp::Add, base, idx, _) = &**a else {
                continue;
            };
            let (Expr::Global(t) | Expr::Const(t, _)) = **base else {
                continue;
            };
            let scaled = match &**idx {
                Expr::Bin(BinOp::Mul, _, k, _) => matches!(**k, Expr::Const(k, _) if k == full),
                Expr::Bin(BinOp::Shl, _, k, _) => {
                    matches!(**k, Expr::Const(k, _) if 1u64 << k == full)
                }
                _ => false,
            };
            if !scaled {
                continue;
            }
            let mut names = Vec::new();
            for k in 0..64 {
                let Some(b) = (self.ctx.read)(t + k * full, full as usize) else {
                    break;
                };
                if b.len() < full as usize {
                    return None;
                }
                let v = super::super::read_ptr_endian(&b, full, self.ctx.is_big_endian());
                match (self.ctx.name_at)(v) {
                    Some(n) if (self.ctx.is_code)(v) => {
                        if !names.contains(&n) {
                            names.push(n);
                        }
                    }
                    _ => break,
                }
            }
            if names.len() >= 2 {
                return Some(format!("one of {}", names.join(", ")));
            }
        }
        None
    }

    /// Does its prototype say it returns an integer?
    pub(super) fn gives_number(&self, c: &Callee) -> bool {
        use crate::decompile::proto::TKind;
        !crate::switches::on("KIRE_RESULT_BITS_AS_NUMBER")
            && self
                .ctx
                .callee_proto(c)
                .is_some_and(|p| p.ret_parts.is_empty() && matches!(p.ret.kind, TKind::Int | TKind::Uint | TKind::Pointer))
    }

    /// What a register holds of a struct, as the eight bytes it is.
    fn part_bits(&self, a: &Expr) -> String {
        let held = self.held_float(a);
        let a = held.as_ref().unwrap_or(a);
        let v = if a.is_float() { self.vec_scalar(a, a.width(), true) } else { None }.unwrap_or_else(|| self.expr(a, 0));
        match (a.is_float() && !crate::switches::on("KIRE_STRUCT_FLOAT_PARTS_OFF"), a.width()) {
            (true, 8) => format!("__bits_int64_t({v})"),
            (true, 4) => format!("(uint32_t)__bits_int32_t({v})"),
            // (A string as the first would fill the array. Change 1104.)
            _ if (v.starts_with('"') || v.starts_with("L\"")) && v.ends_with('"') => format!("(uintptr_t){v}"),
            _ => v,
        }
    }

    /// A struct of one register the function returns, whose value was put
    /// together in place: `return (angle){x};`. Change 1003.
    pub(super) fn struct_returned(&self, e: &Expr) -> Option<String> {
        let p = self.f.proto.as_ref().filter(|p| p.ret.kind == crate::decompile::proto::TKind::Aggregate)?;
        // (Its `float`s, each worked out: `lanes`.)
        let two;
        let e = if let Some(parts) = crate::decompile::lanes::parts(e) {
            if let Some(t) = self.struct_of_lanes(&p.ret.text, std::slice::from_ref(e)) {
                return Some(t);
            }
            two = crate::decompile::lanes::together(parts);
            &two
        } else {
            e
        };
        if crate::switches::on("KIRE_STRUCT_FLOAT_PARTS_OFF") {
            return None;
        }
        // (A whole struct variable: it.)
        let whole = match e {
            Expr::Bits(x, _, true) => &**x,
            e => e,
        };
        if let Expr::Loc(Loc::Stack(o, _)) = whole
            && crate::decompile::typing::Types::stack_var(self, *o).is_some_and(|(s, v)| s == *o && v.text == p.ret.text)
        {
            return Some(self.slot_name(*o));
        }
        if !p.ret_struct || p.ret_parts.len() != 1 {
            return None;
        }
        // (Another function's, passed on.)
        if let Expr::Call(c, _) = e
            && self.ctx.callee_proto(c).is_some_and(|q| q.ret.text == p.ret.text)
        {
            return None;
        }
        let t = &p.ret.text;
        Some(
            self.struct_of_parts(t, std::slice::from_ref(e))
                .unwrap_or_else(|| format!("*({t}*)(uint64_t[1]){{{}}}", self.part_bits(e))),
        )
    }

    /// The end of a string a call is given the start of too, `std::string(
    /// first, last)`: `("Reporter" + 8)`, not an address of its own (which C that
    /// compiles gave from the image, no part of the literal: a length made
    /// of two unrelated pointers). Change 1017, `KIRE_STRING_END_ADDRESS`.
    fn string_end(&self, a: u64) -> Option<String> {
        if self.rust_mode() || crate::switches::on("KIRE_STRING_END_ADDRESS") {
            return None;
        }
        let byte = |a: u64| (self.ctx.rodata)(a, 1).and_then(|b| b.first().copied());
        if byte(a)? != 0 {
            return None;
        }
        let mut from = a;
        while a - from < 4096 && from > 0 && byte(from - 1).is_some_and(|c| c != 0) {
            from -= 1;
        }
        // (Both given to one call: what follows the text may as well be a
        // table that starts with 0.)
        let mut start = None;
        let mut both = |args: &[Expr]| {
            let at = |x: &Expr| match x {
                Expr::Global(g) | Expr::Const(g, _) => Some(*g),
                _ => None,
            };
            if args.iter().any(|x| at(x) == Some(a)) {
                start = start.max(args.iter().filter_map(at).filter(|g| (from..a).contains(g)).max());
            }
        };
        for s in self.f.blocks.iter().flat_map(|b| &b.stmts) {
            if let StmtKind::Call { args, .. } = &s.kind {
                both(args);
            }
            for e in s.exprs() {
                e.walk(&mut |e| {
                    if let Expr::Call(_, args) = e {
                        both(args);
                    }
                });
            }
        }
        let s = start?;
        let (t, wide) = (self.ctx.string_at)(s)?;
        (!wide && t.len() as u64 == a - s).then(|| format!("(\"{}\" + {})", escape(&t), a - s))
    }

    /// Does the function name an address in the string that ends at `a`
    /// (its NUL)? If not, `a` is an empty string of the source's that the
    /// linker put there, sharing the NUL: `StringRef("")`. Change 1017,
    /// `KIRE_SHARED_EMPTY_STRING_KEPT`.
    fn reads_string_before(&self, a: u64) -> bool {
        if crate::switches::on("KIRE_SHARED_EMPTY_STRING_KEPT") || self.ctx.pe {
            return true;
        }
        let mut from = a;
        while a - from < 4096
            && from > 0
            && (self.ctx.rodata)(from - 1, 1).is_some_and(|b| b.first().is_some_and(|c| *c != 0))
        {
            from -= 1;
        }
        let mut hit = false;
        for (b, blk) in self.f.blocks.iter().enumerate() {
            for (i, s) in blk.stmts.iter().enumerate() {
                for e in s.exprs() {
                    e.walk(&mut |e| {
                        hit |= matches!(e, Expr::Global(g) | Expr::Const(g, _) if (from.saturating_sub(1)..a).contains(g));
                    });
                }
                // (Or steps on from it: SQLite's "ROWID" again.)
                if let StmtKind::Assign(l, Expr::Global(g) | Expr::Const(g, _)) = &s.kind
                    && *g == a
                {
                    hit |= self.stepped_from(*l, b, i + 1);
                }
            }
        }
        hit
    }

    /// Is `l`, as it is before statement `i` of block `b`, stepped on
    /// (`l = l + 1`) before it is given another value?
    fn stepped_from(&self, l: Loc, b: usize, i: usize) -> bool {
        let mut seen: HashSet<usize> = HashSet::default();
        let mut work = vec![(b, i)];
        while let Some((b, i)) = work.pop() {
            let next = self.f.blocks[b].stmts[i..].iter().find(|s| s.defs().contains(&l));
            match next.map(|s| &s.kind) {
                Some(StmtKind::Assign(_, e)) if e.count_loc(l) > 0 => return true,
                Some(_) => {}
                None => work.extend(self.f.blocks[b].succs.iter().filter(|t| seen.insert(**t)).map(|&t| (t, 0))),
            }
        }
        false
    }

    /// A struct whose members are what its registers hold, one each, some
    /// floating point: `(point){x, y}`. Change 1003.
    fn struct_of_parts(&self, t: &str, args: &[Expr]) -> Option<String> {
        use crate::decompile::proto::TKind;
        // (32-bit ARM: words too, `(Token){z, n}`. Change 1004.)
        let word = u32::from(self.f.full);
        // (And 64-bit code's, `(StringRef){"filename", 8}`: change 1016,
        // `KIRE_STRUCT_WORDS_AS_ARRAY`.)
        if !args.iter().any(Expr::is_float)
            && !matches!(self.f.conv, crate::decompile::Conv::Aapcs32 | crate::decompile::Conv::Cdecl32)
            && crate::switches::on("KIRE_STRUCT_WORDS_AS_ARRAY")
        {
            return None;
        }
        let ty = self.env.parse_type(t, self.ctx.abi)?;
        let r = self.env.record_of(&ty)?;
        // (C++'s class of nothing, `std::forward_iterator_tag`, which
        // AArch64 passes in a register nothing sets: `(tag){0}`, not what
        // the register was left with. Change 1031. In C++ `(tag){}`: one
        // with a base class has no constructor from a number.)
        if !crate::switches::on("KIRE_EMPTY_STRUCT_AS_REGISTER") && self.holds_nothing(r, 0) {
            return Some(format!("({t}){{}}"));
        }
        if r.union || r.fields.len() != args.len() || self.f.big_endian {
            return None;
        }
        // (AArch64: a `float` in each register; else eight bytes.)
        let step = match self.f.conv {
            crate::decompile::Conv::Aapcs64 if args.iter().all(|a| a.is_float() && a.width() == 4) => 4,
            crate::decompile::Conv::Aapcs32 | crate::decompile::Conv::Cdecl32
                if !args.iter().all(|a| a.is_float() && a.width() == 8) =>
            {
                4
            }
            _ => 8,
        };
        let mut next = 0;
        let mut close = true;
        let mut out = Vec::new();
        for (k, (f, a)) in r.fields.iter().zip(args).enumerate() {
            let whole = if a.is_float() {
                f.ty.kind == TKind::Float && f.ty.size == u32::from(a.width())
            } else {
                f.ty.size == word && matches!(f.ty.kind, TKind::Int | TKind::Uint | TKind::Pointer)
            };
            if f.bits.is_some() || !whole || f.offset != step * k as u32 {
                return None;
            }
            close &= f.offset == next;
            next = f.offset + f.ty.size;
            let v = if a.is_float() { self.vec_scalar(a, a.width(), true) } else { None };
            out.push((f.name.clone(), v.unwrap_or_else(|| self.expr(a, 2))));
        }
        let list: Vec<String> = out
            .into_iter()
            .map(|(n, v)| if close { v } else { format!(".{n} = {v}") })
            .collect();
        Some(format!("({t}){{{}}}", list.join(", ")))
    }

    /// A struct whose four-byte members are given each on its own (`lanes`):
    /// `(ImVec2){x, y}`. Change 1051.
    fn struct_of_lanes(&self, t: &str, args: &[Expr]) -> Option<String> {
        use crate::decompile::proto::{CType, TKind};
        let mut parts: Vec<&Expr> = Vec::new();
        for a in args {
            match crate::decompile::lanes::parts(a) {
                Some(p) => parts.extend(p),
                // (The third of three, alone in its register.)
                None if args.len() > 1 => match a {
                    Expr::Zext(x, 4, 8) => parts.push(match &**x {
                        Expr::Bits(y, 4, false) if y.is_float() => y,
                        x => x,
                    }),
                    a if a.is_float() && a.width() == 4 => parts.push(a),
                    _ => return None,
                },
                None => return None,
            }
        }
        // Its members, those of the structs in it too.
        fn leaves(p: &Printer, t: &CType, at: u32, out: &mut Vec<(u32, TKind)>, depth: u8) -> bool {
            if t.kind != TKind::Aggregate {
                out.push((at, t.kind));
                return t.size == 4;
            }
            if let Some(e) = t.pointee.as_deref() {
                return depth < 4
                    && e.size > 0
                    && t.size / e.size <= 4
                    && (0..t.size / e.size).all(|k| leaves(p, e, at + k * e.size, out, depth + 1));
            }
            p.env.record_of(t).is_some_and(|r| {
                !r.union && depth < 4 && r.fields.iter().all(|f| f.bits.is_none() && leaves(p, &f.ty, at + f.offset, out, depth + 1))
            })
        }
        let mut all = Vec::new();
        let ty = self.env.parse_type(t, self.ctx.abi)?;
        if !leaves(self, &ty, 0, &mut all, 0)
            || all.len() != parts.len()
            || all.iter().enumerate().any(|(k, (at, _))| *at != 4 * k as u32)
        {
            return None;
        }
        let list: Vec<String> = parts
            .into_iter()
            .zip(all)
            .map(|(e, (_, k))| match e {
                Expr::Bits(x, 4, true) if k != TKind::Float && x.width() == 4 && !x.is_float() && !matches!(**x, Expr::Loc(Loc::Reg(_) | Loc::Web(..))) => {
                    self.expr(x, 2)
                }
                e => self.vec_lane(e, 4, k == TKind::Float).unwrap_or_else(|| match k {
                    TKind::Float => self.expr(e, 2),
                    _ => self.expr(&Expr::Bits(Box::new(e.clone()), 4, false), 2),
                }),
            })
            .collect();
        Some(format!("({t}){{{}}}", list.join(", ")))
    }

    /// A struct of one byte without a member (or whose members are such
    /// structs): C++'s empty classes.
    fn holds_nothing(&self, r: &crate::decompile::ctypes::Record, depth: u8) -> bool {
        r.size <= 1
            && depth < 8
            && r.fields.iter().all(|f| {
                f.ty.kind == crate::decompile::proto::TKind::Aggregate
                    && self.env.record_of(&f.ty).is_some_and(|q| self.holds_nothing(q, depth + 1))
            })
    }

    /// The end of an array on the stack that no variable starts at:
    /// `ballers + 2`, where a loop over `struct cf_hc_baller* ballers[2]`
    /// stops (the binary's `rsp+0x58`). Not `&var_48`, a variable of its
    /// own that the recompiling compiler puts anywhere: the loop ran on.
    pub(super) fn one_past(&self, o: i64) -> Option<String> {
        let (start, t) = self.stack_vars.range(..o).next_back()?;
        let elem = t.pointee.as_deref()?;
        if t.kind != crate::decompile::proto::TKind::Aggregate
            || elem.size == 0
            || t.size == 0
            || start + t.size as i64 != o
            || t.size % elem.size != 0
            // (Passed to a call that sets it, read after: the variable that
            // starts there, `aesgcm_GHASH(H, aad, 16, ..., &tag)`.)
            || self.set_by_callee.contains(&o)
        {
            return None;
        }
        Some(format!(
            "{} + {}",
            self.slot_name(*start),
            t.size / elem.size
        ))
    }

    /// In a landing pad's catch clause, what the C++ runtime's
    /// `__cxa_begin_catch` gives read as the clause's variable: its value
    /// for a scalar (`*(int32_t*)__cxa_begin_catch(exc)` is `x`), its
    /// fields for a class (`*(int32_t*)(__cxa_begin_catch(exc) + 8)` is
    /// `e.f_8`, or the field's name the class gives).
    fn caught_object(&self, e: &Expr) -> Option<String> {
        let c = self.catch_obj.borrow();
        let (ty, name, class) = c.as_ref()?;
        let is_bc = |x: &Expr| match x {
            Expr::Loc(l) => self.catch_vars.borrow().contains(l),
            Expr::Call(callee, _) => {
                let n = self.callee(callee);
                n == "__cxa_begin_catch" || n == "___cxa_begin_catch"
            }
            _ => false,
        };
        let text = match e {
            Expr::Load(a, _, _) if !*class && is_bc(a) => name.clone(),
            Expr::Load(a, w, fl) if *class => {
                let Expr::Bin(BinOp::Add, b, k, _) = &**a else {
                    return None;
                };
                let (Expr::Const(k, _), true) = (&**k, is_bc(b)) else {
                    return None;
                };
                let field = self
                    .env
                    .parse_type(
                        ty,
                        crate::decompile::ctypes::Abi::new(self.f.full as u32, false),
                    )
                    .and_then(|t| {
                        let r = self.env.record_of(&t)?;
                        self.env
                            .field_at(r, *k as u32, *w as u32, *fl)
                            .filter(|f| f.offset == *k as u32)
                            .map(|f| f.name.clone())
                    })
                    .unwrap_or_else(|| format!("f_{k:x}"));
                format!("{name}.{field}")
            }
            x if *class && is_bc(x) => format!("&{name}"),
            _ => return None,
        };
        drop(c);
        self.catch_used.set(true);
        Some(text)
    }

    /// A virtual call of what a clause caught, `e.what()`: the object's
    /// address is what `__cxa_begin_catch` gave. Of the library's own
    /// classes of exceptions the third method is `what`, those of the
    /// program's by their vtables. Change 1105, `KIRE_CAUGHT_BY_ADDRESS`.
    pub(super) fn caught_method(&self, c: &Callee, args: &[Expr]) -> Option<String> {
        let (ty, name) = match self.catch_obj.borrow().as_ref() {
            Some((ty, name, true)) => (ty.clone(), name.clone()),
            _ => return None,
        };
        if self.ctx.compilable.get() || self.ctx.pe || crate::switches::on("KIRE_CAUGHT_BY_ADDRESS") {
            return None;
        }
        let full = self.f.full;
        let Callee::Ptr(Expr::Load(a, w, _)) = c else { return None };
        let (vptr, k) = match &**a {
            Expr::Bin(BinOp::Add, v, k, _) if let Expr::Const(k, kw) = **k => (&**v, sign_extend(k, kw)),
            v => (v, 0),
        };
        let Expr::Load(obj, vw, _) = vptr else { return None };
        if *w != full || *vw != full || self.caught_object(obj)? != format!("&{name}") || args.first() != Some(&**obj) {
            return None;
        }
        let class = ty.trim_start_matches("const ").trim_start_matches("class ").trim_start_matches("struct ");
        let method = if class.starts_with("std::") && k == 2 * i64::from(full) {
            "what".to_string()
        } else {
            self.slot_function(class, k)?
        };
        let rest: Vec<String> = args[1..].iter().map(|a| self.arg(a)).collect();
        Some(format!("{name}.{method}({})", rest.join(", ")))
    }

    /// C that compiles: an operator's operand that is a call giving a
    /// struct of 1, 2, 4 or 8 bytes in a register (OpenSSL's `OSSL_TIME`,
    /// `(*s->method->get_timeout)() / 1000000000`): its bits, through a
    /// union made of it, as 732 has it for a store; C does no arithmetic
    /// on a struct. The expression with such operands so written, or
    /// none. Change 746, `KIRE_STRUCT_RESULT_OPERAND_OFF`.
    pub(super) fn struct_results_as_bits(&self, e: &Expr) -> Option<Expr> {
        if !self.ctx.compilable.get() {
            return None;
        }
        let agg = |t: &crate::decompile::proto::CType, w: u8| {
            t.kind == crate::decompile::proto::TKind::Aggregate && t.size == u32::from(w) && !t.text.contains('[')
        };
        // (The register it came in, cut to the struct's size: `FT_Color
        // color`'s 32 bits of r9, `color >> 24`. FreeType's
        // `FT_Bitmap_Blend`. Change 1027.)
        let cut = |x: &Expr| match x {
            Expr::Trunc(a, w) if matches!(w, 1 | 2 | 4) => match **a {
                Expr::Param(i, _) if self.param_decl(i).is_some_and(|(_, t)| agg(t, *w)) => {
                    Some(Expr::Literal(format!("*({}*)&{}", int_type(*w, false), self.param_name(i))))
                }
                // (Still in its register.)
                Expr::Loc(Loc::Reg(r))
                    if self
                        .param_regs
                        .get(&r)
                        .is_some_and(|p| self.param_decl(p.0).is_some_and(|(_, t)| agg(t, *w))) =>
                {
                    Some(Expr::Literal(format!("*({}*)&{}", int_type(*w, false), self.param_name(self.param_regs[&r].0))))
                }
                _ => None,
            },
            _ => None,
        };
        let bits = |x: &Expr| -> Option<Expr> {
            if let Some(c) = cut(x) {
                return Some(c);
            }
            // (Or in the slot it was kept in.)
            let slot = match x {
                Expr::Load(a, w, _) => match **a {
                    Expr::StackAddr(o) => Some((o, w)),
                    _ => None,
                },
                Expr::Loc(Loc::Stack(o, w)) => Some((*o, w)),
                _ => None,
            };
            if let Some((o, w @ (1 | 2 | 4 | 8))) = slot
                && let Some(&i) = self.param_slots.get(&o)
                && self.param_decl(i).is_some_and(|(_, t)| {
                    // (`deadline.t` where a member is all of it.)
                    agg(t, *w) && ![false, true].iter().any(|fl| crate::decompile::typing::has_member(&self.env, t, 0, *w, *fl))
                })
            {
                return Some(Expr::Literal(format!("*({}*)&{}", int_type(*w, false), self.param_name(i))));
            }
            // (A variable or parameter of such a struct, `OSSL_TIME
            // deadline` compared with -1: its bytes read from its
            // address, `*(uint64_t*)&deadline`, as 381 has it for a
            // part.)
            match x {
                Expr::Param(i, w)
                    if matches!(w, 1 | 2 | 4 | 8) && self.param_decl(*i).is_some_and(|(_, t)| agg(t, *w)) =>
                {
                    return Some(Expr::Literal(format!("*({}*)&{}", int_type(*w, false), self.param_name(*i))));
                }
                Expr::Loc(_) if matches!(x.width(), 1 | 2 | 4 | 8) && self.c_type(x).is_some_and(|t| agg(&t, x.width())) => {
                    let name = self.expr(x, 16);
                    if name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                        return Some(Expr::Literal(format!("*({}*)&{name}", int_type(x.width(), false))));
                    }
                    return None;
                }
                _ => {}
            }
            let Expr::Call(callee, _) = x else { return None };
            let p = self.ctx.callee_proto(callee).or_else(|| self.fn_ptr_proto(callee))?;
            (p.ret.kind == crate::decompile::proto::TKind::Aggregate
                && matches!(p.ret.size, 1 | 2 | 4 | 8)
                && p.ret_parts.is_empty()
                && !p.ret.text.contains('['))
            .then(|| {
                Expr::Literal(format!(
                    "((union {{ {}; {} i_; }}){{ {} }}).i_",
                    p.ret.declare("s_").trim_end(),
                    int_type(p.ret.size as u8, false),
                    self.expr(x, 0)
                ))
            })
        };
        let one = |a: &Expr| bits(a).map(Box::new);
        let two = |a: &Expr, b: &Expr| -> Option<(Box<Expr>, Box<Expr>)> {
            match (bits(a), bits(b)) {
                (None, None) => None,
                (x, y) => Some((
                    Box::new(x.unwrap_or_else(|| a.clone())),
                    Box::new(y.unwrap_or_else(|| b.clone())),
                )),
            }
        };
        let quick = |x: &Expr| {
            matches!(x, Expr::Call(..) | Expr::Param(..) | Expr::Loc(_))
                || matches!(x, Expr::Trunc(a, _) if matches!(**a, Expr::Param(..) | Expr::Loc(Loc::Reg(_))))
                || matches!(x, Expr::Load(a, ..) if matches!(**a, Expr::StackAddr(_)))
        };
        // (Its bytes kept by a mask, `mov eax, r9d`: `r9 & 0xffffffff`, for
        // a struct of four. Change 1037.)
        let masked = |a: &Expr, m: &Expr, w: u8| -> Option<Expr> {
            let Expr::Const(m, _) = *m else { return None };
            [4u8, 2, 1].into_iter().filter(|&n| n < w).find_map(|n| {
                let all = (1u64 << (8 * u32::from(n))) - 1;
                let c = (m <= all).then(|| cut(&Expr::Trunc(Box::new(a.clone()), n))).flatten()?;
                let c = Expr::Zext(Box::new(c), n, w);
                Some(if m == all { c } else { Expr::Bin(BinOp::And, Box::new(c), Box::new(Expr::Const(m, w)), w) })
            })
        };
        let out = match e {
            Expr::Bin(BinOp::And, a, m, w)
                if matches!(**a, Expr::Param(..) | Expr::Loc(Loc::Reg(_)))
                    && let Some(c) = masked(a, m, *w) =>
            {
                c
            }
            Expr::Bin(op, a, b, w) if quick(a) || quick(b) => {
                let (a, b) = two(a, b)?;
                Expr::Bin(*op, a, b, *w)
            }
            Expr::Cmp(op, a, b, w) if quick(a) || quick(b) => {
                let (a, b) = two(a, b)?;
                Expr::Cmp(*op, a, b, *w)
            }
            Expr::LAnd(a, b) if quick(a) || quick(b) => {
                let (a, b) = two(a, b)?;
                Expr::LAnd(a, b)
            }
            Expr::LOr(a, b) if quick(a) || quick(b) => {
                let (a, b) = two(a, b)?;
                Expr::LOr(a, b)
            }
            Expr::Neg(a, w) if quick(a) => Expr::Neg(one(a)?, *w),
            Expr::Not(a, w) if quick(a) => Expr::Not(one(a)?, *w),
            Expr::LNot(a) if quick(a) => Expr::LNot(one(a)?),
            Expr::Trunc(..) if let Some(c) = cut(e) => c,
            // (A part of a variable is its member, `lfp.int_partl`, by
            // the rules for parts: only a call's.)
            Expr::Trunc(a, w) if matches!(**a, Expr::Call(..)) => Expr::Trunc(one(a)?, *w),
            Expr::Zext(a, f, t) if quick(a) => Expr::Zext(one(a)?, *f, *t),
            Expr::Sext(a, f, t) if quick(a) => Expr::Sext(one(a)?, *f, *t),
            Expr::IntToFloat(a, f, t) if quick(a) => Expr::IntToFloat(one(a)?, *f, *t),
            Expr::Bits(a, w, fl) if matches!(**a, Expr::Call(..)) => Expr::Bits(one(a)?, *w, *fl),
            Expr::Select(c, a, b) if quick(c) => Expr::Select(one(c)?, a.clone(), b.clone()),
            // (Read through: a struct of one pointer the code reads and
            // writes through, MSVC's C runtime's `__crt_stdio_stream
            // stream` as `*(int64_t*)stream`, which C refuses: through its
            // bits, `*(int64_t*)*(uint64_t*)&stream`. Change 925,
            // `KIRE_STRUCT_ADDRESS_BITS_OFF`.)
            Expr::Load(a, w, fl)
                if matches!(**a, Expr::Param(..) | Expr::Loc(_))
                    && !crate::switches::on("KIRE_STRUCT_ADDRESS_BITS_OFF") =>
            {
                Expr::Load(one(a)?, *w, *fl)
            }
            _ => return None,
        };
        (!crate::switches::on("KIRE_STRUCT_RESULT_OPERAND_OFF")).then_some(out)
    }

    /// An expression, parenthesised if its precedence is below `ctx`.
    pub fn expr(&self, e: &Expr, ctx: u8) -> String {
        let (s, p) = self.expr_p(e);
        if p < ctx { format!("({s})") } else { s }
    }

    fn expr_p(&self, e: &Expr) -> (String, u8) {
        let full = self.f.full;
        if let Some(t) = self.caught_object(e) {
            return (t, 16);
        }
        if let Some(e) = self.struct_results_as_bits(e) {
            return self.expr_p(&e);
        }
        if matches!(e, Expr::Bin(BinOp::And | BinOp::Shr, ..))
            && let Some(t) = self.bit_value(e)
        {
            return (t, 16);
        }
        match e {
            // (A `long double` constant no `double` is: `LDBL_MAX`, `0.1L`.)
            Expr::Load(a, crate::decompile::simplify::X87_W, true)
                if let Expr::Global(g) | Expr::Const(g, _) = **a
                    && let Some(t) = (self.ctx.rodata)(g, self.ctx.long_bytes()).and_then(|b| {
                        crate::decompile::simplify::long_literal(&b, !self.ctx.compilable.get())
                    }) =>
            {
                (t, 15)
            }
            // An unsigned member of a struct variable masked out of the
            // bytes read (`*(int64_t*)&v & 255`, AArch64's way): it.
            Expr::Bin(BinOp::And, a, m, _)
                if let Expr::Const(m, _) = **m
                    && let Some(n) = match m {
                        0xff => Some(1u8),
                        0xffff => Some(2),
                        0xffff_ffff => Some(4),
                        _ => None,
                    }
                    && let Some(t) = self.unsigned_part(a, n) =>
            {
                (t, 16)
            }
            Expr::Const(v, w)
                if *w == full
                    && let Some(n) = self.vtable_name(*v) =>
            {
                (n, 15)
            }
            Expr::Const(v, w)
                if *w == full
                    && !self.ctx.compilable.get()
                    && matches!(
                        self.f.conv,
                        crate::decompile::Conv::GoAmd64 | crate::decompile::Conv::GoArm64
                    )
                    && let Some(n) = self.go_meta_name(*v) =>
            {
                self.note_data(&n, *v);
                (n, 15)
            }
            Expr::Const(v, w)
                if *w == full
                    && self.go_mode()
                    && let Some(s) = self.go_str_consts.get(v) =>
            {
                let t = format!("\"{}\"", escape(s));
                self.note_data(&t, *v);
                (t, 16)
            }
            Expr::Const(v, w) => {
                let s = constant(*v, *w);
                let p = if s.starts_with('-') { 15 } else { 16 };
                (s, p)
            }
            Expr::FConst(v, w) => {
                // (A `float` constant as one, `1.0f`: `x + 1.0` with `x` a
                // float is a double addition, rounded twice. Change 625,
                // `KIRE_FLOAT_SUFFIX_OFF`.)
                let s = if *w == 4 && v.is_finite() && !crate::switches::on("KIRE_FLOAT_SUFFIX_OFF") {
                    single_text(*v)
                } else {
                    float_text(*v)
                };
                let p = if s.starts_with('-') { 15 } else { 16 };
                (s, p)
            }
            Expr::Loc(Loc::Stack(o, w))
                if !self.f.float_slots.contains(o)
                    && *w < self.main_width(*o)
                    && let Some(t) = self.low_part(*o, *w) =>
            {
                (t, 15)
            }
            // C that compiles: more bytes than the variable is declared
            // with (two pushed arguments read as one 64-bit number, 381's
            // `__allmul` made a `*`, from a slot typed `PgHdr**`): read
            // from its address, not the variable alone (`n * ppPage_2`).
            Expr::Loc(Loc::Stack(o, w))
                if self.ctx.compilable.get()
                    && !self.f.float_slots.contains(o)
                    && self
                        .var_info(crate::decompile::typing::Var::Stack(*o))
                        .and_then(|i| i.ty.as_ref())
                        .is_some_and(|t| {
                        t.size > 0
                            && t.size < u32::from(*w)
                            && t.kind != crate::decompile::proto::TKind::Aggregate
                    })
                    && !crate::switches::on("KIRE_WIDE_SLOT_READ_OFF") =>
            {
                (format!("*({}*)&{}", int_type(*w, false), self.slot_name(*o)), 15)
            }
            Expr::Loc(l) => {
                let t = self.loc(l, full);
                let p = if t.starts_with('(') {
                    15
                } else if self.rust_mode() && t.contains(" as ") {
                    14
                } else {
                    16
                };
                (t, p)
            }
            // (A struct passed by value, read in part, 381's halves of a
            // 64-bit stack argument: from its address, since C casts no
            // struct to a number; `SDL_Point`'s `x`.)
            Expr::Param(i, w)
                if self.narrowed_param(*i, *w)
                    && self.ctx.compilable.get()
                    && self
                        .param_decl(*i)
                        .is_some_and(|(_, t)| t.kind == crate::decompile::proto::TKind::Aggregate)
                    && !crate::switches::on("KIRE_STRUCT_PARAM_PART_OFF") =>
            {
                (format!("*({}*)&{}", int_type(*w, true), self.param_name(*i)), 15)
            }
            // Fewer bytes than it is declared with (the low half of a
            // pointer): cast.
            Expr::Param(i, w) if self.narrowed_param(*i, *w) => {
                self.cast_str(&int_type(*w, true), &self.param_name(*i), 16)
            }
            Expr::Param(i, _) => (self.param_name(*i), 16),
            Expr::Load(..) => self.load_p(e),
            // (One the debug information names is typed, and steps by
            // elements: `A - 1 + n`, below.)
            Expr::StackAddr(o)
                if let Some(&start) = self.one_below.get(o)
                    && super::vars::below_array(self.f, *o).is_none() =>
            {
                (format!("(char*){} - {}", self.slot_name(start), start - o), 12)
            }
            Expr::StackAddr(o) => match crate::decompile::typing::stack_addr(self, *o) {
                // An array is its address already (`strcpy(buf, ...)`).
                Some(p)
                    if p.ty.kind == crate::decompile::proto::TKind::Aggregate
                        && p.ty.pointee.is_some() =>
                {
                    // (An array of arrays: its first row, a pointer to what
                    // it holds as the others are, `buf[0]` as `buf[1]`.)
                    let rows = p.ty.pointee.as_ref().is_some_and(|e| {
                        e.kind == crate::decompile::proto::TKind::Aggregate && e.pointee.is_some()
                    });
                    let row = if rows && !crate::switches::on("KIRE_ARRAY_ROW_ADDR_OFF") { "[0]" } else { "" };
                    (format!("{}{row}", self.path(&p)), 16)
                }
                Some(p) => (format!("&{}", self.place(&p)), 15),
                None => match crate::decompile::typing::Types::stack_var(self, *o) {
                    // (One element below the array after it, in no element of
                    // this one: that one's, `(char*)ind - 1 + n`, whose loop
                    // counts from 1. C needn't have the two side by side.
                    // Change 1008, `KIRE_BELOW_ARRAY_OFF`.)
                    Some((start, _))
                        if start != *o
                            && !crate::switches::on("KIRE_BELOW_ARRAY_OFF")
                            && super::vars::below_array(self.f, *o).is_none()
                            && let Some((next, t)) = self.stack_vars.range(*o + 1..).next()
                            && t.kind == crate::decompile::proto::TKind::Aggregate
                            && let Some(mut e) = t.pointee.as_deref()
                            && {
                                while let Some(x) = e.pointee.as_deref()
                                    && e.kind == crate::decompile::proto::TKind::Aggregate
                                {
                                    e = x;
                                }
                                i64::from(e.size) == next - o
                            } =>
                    {
                        (format!("(char*){} - {}", self.slot_name(*next), next - o), 12)
                    }
                    // Inside a variable, where its type says nothing.
                    Some((start, _)) if start != *o => (
                        format!("(char*)&{} + {}", self.slot_name(start), o - start),
                        12,
                    ),
                    None if let Some(t) = self.one_past(*o) => (t, 12),
                    None if !crate::switches::on("KIRE_BELOW_ARRAY_OFF")
                        && let Some((start, k)) = super::vars::below_array(self.f, *o) =>
                    {
                        (format!("{} - {k}", self.slot_name(start)), 12)
                    }
                    _ => (format!("&{}", self.slot_name(*o)), 15),
                },
            },
            Expr::Bin(BinOp::Add, ..)
                if let Some(p) = crate::decompile::typing::addr_of(self, e) =>
            {
                // An array member is its address already.
                if p.ty.kind == crate::decompile::proto::TKind::Aggregate && p.ty.pointee.is_some()
                {
                    (self.path(&p), 16)
                } else {
                    (format!("&{}", self.place(&p)), 15)
                }
            }
            // C that compiles, 32-bit x86: a function declared with a
            // convention of its own (`__stdcall`, 381) as a value, through
            // `void*`: MSVC takes it for no pointer to a cdecl function
            // (`SetWindowsHookExW(..., _WIN_KeyboardHookProc_12, ...)`,
            // "cannot convert", SDL3's `WIN_GrabKeyboard` lost).
            Expr::Global(g)
                if self.ctx.compilable.get()
                    && self.ctx.ptr == 4
                    && self.ctx.x86
                    && !crate::switches::on("KIRE_X86_CONV_FN_VALUE_OFF")
                    && (self.ctx.is_code)(*g)
                    && self
                        .ctx
                        .declared_proto(*g)
                        .is_some_and(|p| !crate::decompile::emit::conv_attr(&p).is_empty()) =>
            {
                (format!("(void*){}", self.global(*g)), 15)
            }
            Expr::Global(g) => {
                let t = self.global(*g);
                let p = if t.starts_with("(char*)") {
                    12
                } else if t.starts_with('&') {
                    15
                } else {
                    16
                };
                (t, p)
            }
            // The bytes between two pointers to the same type, divided by
            // its size: C's difference of pointers (in elements).
            Expr::Bin(op @ (BinOp::Shr | BinOp::Sar | BinOp::SDiv | BinOp::UDiv), x, k, _)
                if let Expr::Bin(BinOp::Sub, a, b, _) = &**x
                    && let Expr::Const(k, _) = **k
                    && let Some(pa) = self.typed_pointee(a).filter(|p| p.size > 1)
                    && self.typed_pointee(b).is_some_and(|pb| pb.text == pa.text)
                    && if matches!(op, BinOp::Shr | BinOp::Sar) {
                        k < 63 && 1u64 << k == pa.size as u64
                    } else {
                        k == pa.size as u64
                    } =>
            {
                let p = BinOp::Sub.precedence();
                (format!("{} - {}", self.expr(a, p), self.expr(b, p + 1)), p)
            }
            // C that compiles: a string indexed by a number that isn't a
            // constant (`"* " + i * 3`, a table of 3-byte strings): the
            // bytes in the binary, which go on past the literal's end.
            // (The readable view too, change 557, where the string is one
            // letter (`"* " + i * 3`, a table of two-letter strings, stays): `"p" + i` reads as the one-letter string, where
            // the code reads a table that starts there, SQLite's on 32-bit
            // ARM; the address, `(char*)0x932c8 + i`. And the readable
            // check always, as C that compiles.
            // `KIRE_READABLE_STRING_BASE_OFF`.)
            // (clang's table of strings by distance: an element of it.)
            Expr::Bin(BinOp::Add, ..)
                if let Some((base, index)) = crate::decompile::string_tables::element(self.ctx, e) =>
            {
                let mut i = &index;
                while let Expr::Zext(x, 4, 8) | Expr::Sext(x, 4, 8) = i {
                    i = x;
                }
                (format!("{}[{}]", crate::decompile::string_tables::name(self.ctx, base), self.expr(i, 0)), 16)
            }
            // (A library's data object, its address from the GOT, and an
            // offset into it, `(char*)&_ZTVSt9basic_ios... + 16`: in bytes,
            // not of the type it is declared with. Change 1012,
            // `KIRE_IMPORTED_DATA_STEPS`.)
            Expr::Bin(op @ (BinOp::Add | BinOp::Sub), a, b, _)
                if matches!(**b, Expr::Const(..))
                    && matches!(&**a, Expr::Load(g, w, false) if *w == self.f.full
                        && matches!(**g, Expr::Global(g) if (self.ctx.slot_data)(g) && !self.ctx.relocated.contains_key(&g)))
                    && !crate::switches::on("KIRE_IMPORTED_DATA_STEPS")
                    && self.expr(a, 0).starts_with('&') =>
            {
                (format!("(char*){} {} {}", self.expr(a, 15), op.symbol(), self.expr(b, 13)), 12)
            }
            Expr::Bin(BinOp::Add, a, b, _)
                if let Expr::Global(g) = **a
                    && !matches!(**b, Expr::Const(..))
                    && (self.ctx.in_image)(g)
                    && let Some(text) = (self.ctx.string_at)(g)
                    && (self.ctx.compilable.get()
                        || (!crate::switches::on("KIRE_READABLE_STRING_BASE_OFF")
                            && (crate::switches::on("KIRE_RECOMPILE_READABLE") || text.0.chars().count() <= 1))) =>
            {
                let p = BinOp::Add.precedence();
                let base = if self.ctx.compilable.get() || crate::switches::on("KIRE_RECOMPILE_READABLE") {
                    self.image_address(g)
                } else {
                    format!("(char*){g:#x}")
                };
                (format!("{base} + {}", self.expr(b, p + 1)), p)
            }
            // C that compiles: two pointers added (one of them a number
            // really): the second as one.
            Expr::Bin(BinOp::Add, a, b, _)
                if self.ctx.compilable.get() && self.ptr_like(a) && self.ptr_like(b) =>
            {
                let p = BinOp::Add.precedence();
                // (A number then, what a sum of two addresses goes on in, `n -
                // (a + b)`. Change 988.)
                let t = if crate::switches::on("KIRE_TWO_POINTERS_OFF") { "(char*)" } else { "(intptr_t)" };
                (format!("{t}{} + (intptr_t){}", self.expr(a, 15), self.expr(b, 15)), p)
            }
            // A number less a pointer: the pointer as a number.
            // (An address in the binary is one too, printed as
            // `(char*)&__image + 0x1af0c8`: glibc's vtable check `vtable -
            // __start___libc_IO_vtables` didn't compile, 88 functions of
            // the ARM and AArch64 C libraries. Change 590,
            // `KIRE_SUB_IMAGE_ADDR_OFF`.)
            Expr::Bin(BinOp::Sub, a, b, _)
                if (self.is_pointer(b) || (self.ctx.compilable.get() && self.ptr_like(b)) || self.image_const(b))
                    && !self.is_pointer(a)
                    && !(self.ctx.compilable.get() && self.ptr_like(a))
                    && !self.image_const(a) =>
            {
                let p = BinOp::Sub.precedence();
                (
                    format!("{} - (intptr_t){}", self.expr(a, p), self.expr(b, 15)),
                    p,
                )
            }
            // C that compiles: stack memory the function takes at run time
            // (`rsp -= n`, a variable-length array or `alloca`), reached
            // from a variable on the stack: below it in the binary's
            // frame, which C has no word for: `alloca`.
            // (The readable view too: `alloca(n)` reads as what it is, where
            // `(char*)&var_38 - n` names memory below a variable. Change
            // 557, `KIRE_READABLE_ALLOCA_OFF`.)
            Expr::Bin(BinOp::Sub, a, b, _)
                if (self.ctx.compilable.get() || !crate::switches::on("KIRE_READABLE_ALLOCA_OFF"))
                    && matches!(**a, Expr::StackAddr(o) if !self.past_a_variable(o))
                    && !matches!(**b, Expr::Const(..)) =>
            {
                let f = if self.ctx.compilable.get() || crate::switches::on("KIRE_RECOMPILE_READABLE") {
                    "__builtin_alloca"
                } else {
                    "alloca"
                };
                (format!("(char*){f}({})", self.expr(b, 0)), 15)
            }
            // (Or from the stack pointer where an `alloca` left it.)
            Expr::Bin(BinOp::Sub, a, b, _)
                if self.stack_pointer(a) && !matches!(**b, Expr::Const(..)) =>
            {
                (format!("(char*){}({})", self.alloca_name(), self.expr(b, 0)), 15)
            }
            // (Taken in two parts: whole pages, then the rest, as stack
            // clash protection does.)
            Expr::Bin(BinOp::Sub, a, b, _)
                if self.ctx.compilable.get()
                    && let Expr::Bin(BinOp::Sub, a2, b2, _) = &**a
                    && matches!(**a2, Expr::StackAddr(o) if !self.past_a_variable(o))
                    && !matches!(**b2, Expr::Const(..)) =>
            {
                let p = BinOp::Add.precedence();
                (
                    format!(
                        "(char*)__builtin_alloca({} + {})",
                        self.expr(b2, p),
                        self.expr(b, p + 1)
                    ),
                    15,
                )
            }
            // C that compiles: two pointers of different types subtracted, or
            // two added (one of them a distance at times, zlib's
            // `gzungetc`; or a step in `n - (a + b)`): as numbers of bytes.
            // Change 988.
            Expr::Bin(op @ (BinOp::Add | BinOp::Sub), a, b, w)
                if self.ctx.compilable.get()
                    && *w == self.f.full
                    && !crate::switches::on("KIRE_TWO_POINTERS_OFF")
                    && self.pointer_text(a)
                    && self.pointer_text(b)
                    && (*op == BinOp::Add
                        || !matches!((self.points_to(a), self.points_to(b)), (Some(x), Some(y)) if x.text == y.text)) =>
            {
                let p = op.precedence();
                (
                    format!("(intptr_t){} {} (intptr_t){}", self.expr(a, 15), op.symbol(), self.expr(b, 15)),
                    p,
                )
            }
            // (A number less a pointer: the same.)
            Expr::Bin(BinOp::Sub, a, b, w)
                if self.ctx.compilable.get()
                    && *w == self.f.full
                    && !crate::switches::on("KIRE_TWO_POINTERS_OFF")
                    && !matches!(**a, Expr::Global(_))
                    && self.pointer_text(b)
                    && !self.pointer_text(a) =>
            {
                let p = BinOp::Sub.precedence();
                (format!("{} - (intptr_t){}", self.expr(a, p), self.expr(b, 15)), p)
            }
            // One of two pointers plus a number of bytes (`(p ? p : q) +
            // 33`): bytes, not elements of what they point to.
            Expr::Bin(op @ (BinOp::Add | BinOp::Sub), a, b, _)
                if matches!(**b, Expr::Const(..))
                    && let Expr::Select(_, x, y) = &**a
                    && [x, y].iter().any(|e| {
                        crate::decompile::typing::expr_type(self, e).is_some_and(|t| {
                            t.kind == crate::decompile::proto::TKind::Pointer
                                && t.pointee.as_deref().is_some_and(|p| p.size != 1)
                        })
                    }) =>
            {
                let p = op.precedence();
                if self.rust_mode() {
                    let base = self.cast_expr("uint8_t*", a).0;
                    (format!("({base}) {} {}", op.symbol(), self.expr(b, p + 1)), p)
                } else {
                    (
                        format!(
                            "(char*){} {} {}",
                            self.expr(a, 15),
                            op.symbol(),
                            self.expr(b, p + 1)
                        ),
                        p,
                    )
                }
            }
            // A pointer to a type nothing describes: bytes.
            Expr::Bin(op @ (BinOp::Add | BinOp::Sub), a, b, _)
                if self.opaque_pointer(a)
                    || (self.ctx.compilable.get() && self.void_pointer(a)) =>
            {
                let p = op.precedence();
                // (Less another pointer: bytes too.)
                let right = if *op == BinOp::Sub
                    && crate::decompile::typing::expr_type(self, b)
                        .is_some_and(|t| t.kind == crate::decompile::proto::TKind::Pointer)
                {
                    format!("(char*){}", self.expr(b, 15))
                } else {
                    self.expr(b, p + 1)
                };
                (
                    if self.rust_mode() {
                    let base = self.cast_expr("uint8_t*", a).0;
                    format!("({base}) {} {right}", op.symbol())
                } else if self.go_mode() {
                    format!("(*byte)({}) {} {right}", self.expr(a, 0), op.symbol())
                } else {
                    format!("(char*){} {} {right}", self.expr(a, 15), op.symbol())
                },
                    p,
                )
            }
            // (A number plus such a pointer: the same.)
            Expr::Bin(BinOp::Add, a, b, _)
                if !self.c_pointer(a)
                    && (self.opaque_pointer(b)
                        || (self.ctx.compilable.get() && self.void_pointer(b))) =>
            {
                let p = BinOp::Add.precedence();
                (
                    format!("{} + (char*){}", self.expr(a, p), self.expr(b, 15)),
                    p,
                )
            }
            // The low bytes of two pointers subtracted (`sub rsi, rdi;
            // movsxd`): the difference, narrowed (`zEnd - (int32_t)zStart`
            // would step the pointer).
            Expr::Bin(BinOp::Sub, a, b, w)
                if *w < 8
                    && let (Some(x), Some(y)) = (
                        self.narrowed_pointer(a, *w, 12),
                        self.narrowed_pointer(b, *w, 13),
                    ) =>
            {
                // (Of different types: as bytes. So are two of one that
                // isn't a byte: `(int32_t)(p - q)` counts the structs
                // between them, not the bytes. Change 988,
                // `KIRE_NARROW_DIFF_ELEMS`.)
                let byte = |e: &Expr| match e {
                    Expr::Param(i, _) => {
                        self.param_decl(*i).and_then(|d| d.1.pointee.as_ref()).is_some_and(|p| p.size == 1)
                    }
                    Expr::Trunc(x, _) => self.points_to(x).is_some_and(|p| p.size == 1),
                    _ => false,
                };
                let elems = crate::switches::on("KIRE_NARROW_DIFF_ELEMS");
                let (x, y) = if x.1 == y.1 && (elems || byte(a)) {
                    (x.0, y.0)
                } else {
                    (
                        format!(
                            "(char*){}",
                            self.narrowed_pointer(a, *w, 15).unwrap_or_default().0
                        ),
                        format!(
                            "(char*){}",
                            self.narrowed_pointer(b, *w, 15).unwrap_or_default().0
                        ),
                    )
                };
                (format!("({})({x} - {y})", int_type(*w, true)), 15)
            }
            // C that compiles: a number less the low half of a pointer.
            Expr::Bin(BinOp::Sub, a, b, w)
                if *w < self.f.full
                    && self.ctx.compilable.get()
                    && !crate::switches::on("KIRE_TWO_POINTERS_OFF")
                    && self.narrowed_pointer(a, *w, 12).is_none()
                    && let Some((x, _)) = self.narrowed_pointer(b, *w, 15) =>
            {
                let p = BinOp::Sub.precedence();
                (format!("{} - ({})(intptr_t){x}", self.expr(a, p), int_type(*w, true)), p)
            }
            // A number plus a typed pointer, or plus a global's address
            // (`&log_2`, an array: C would step by the whole array): the
            // pointer first, as below, where it is stepped in bytes.
            Expr::Bin(BinOp::Add, a, b, w)
                if (self.typed_pointee(b).is_some_and(|p| p.size > 1)
                    || (matches!(**b, Expr::Global(_)) && !matches!(**a, Expr::Global(_))))
                    && self.typed_pointee(a).is_none()
                    && !self.c_pointer(a)
                    && !self.is_pointer(a) =>
            {
                self.expr_p(&Expr::Bin(BinOp::Add, b.clone(), a.clone(), *w))
            }
            Expr::Bin(op @ (BinOp::Add | BinOp::Sub), a, b, _)
                if let Some(pt) = self.typed_pointee(a).filter(|p| p.size > 1) =>
            {
                let name = self.expr(a, op.precedence());
                // (An array C has by another name than its type's, `tab.1`
                // for a function's `static W tab[8]`, declared as bytes: its
                // address, `&tab_1`, would step by all of it. Change 995,
                // `KIRE_RENAMED_ARRAY_STEP`.)
                let renamed = matches!(**a, Expr::Global(g) if self.env.global_at(g).is_some_and(|(start, _, t)| {
                    start == g && t.pointee.is_some() && t.kind == crate::decompile::proto::TKind::Aggregate
                })) && name.starts_with('&')
                    && !crate::switches::on("KIRE_RENAMED_ARRAY_STEP");
                let name = match **a {
                    Expr::Global(g) if renamed && !self.ctx.compilable.get() => {
                        self.env.global_at(g).map_or(name, |(_, n, _)| n.to_string())
                    }
                    _ => name,
                };
                // (As a pointer to its elements, so that what is added to the
                // sum counts them too: `(char*)&tab + n * 4 + 11`, the 11
                // elements of two bytes, wrote Dear ImGui's Japanese ranges
                // into each other. Change 1050, `KIRE_RENAMED_ARRAY_BYTES`.)
                let named = pt.size > 0 && !pt.text.contains(['[', '(', '{']) && !crate::switches::on("KIRE_RENAMED_ARRAY_BYTES");
                let name = if renamed && self.ctx.compilable.get() && named {
                    format!("({}*){name}", pt.text.trim())
                } else {
                    name
                };
                if renamed && !named && self.ctx.compilable.get() && !matches!(**b, Expr::Const(..)) {
                    let p = op.precedence();
                    return (format!("(char*){name} {} {}", op.symbol(), self.expr(b, p + 1)), p);
                }
                // As bytes: the cast binds to all of it (`(char*)(p + i) + 6`).
                let bytes = || {
                    if self.go_mode() {
                        format!("(*byte)({})", self.expr(a, 0))
                    } else {
                        format!("(char*){}", self.expr(a, 15))
                    }
                };
                // C scales pointer arithmetic by the size of what it points
                // at; the machine code counts bytes.
                let p = op.precedence();
                let s = pt.size as u64;
                // (How many, in a variable that holds a pointer elsewhere:
                // SQLite's `balance` on 32-bit ARM, `apNew + memPage_7`.
                // Change 977.)
                let steps = |i: &Expr| {
                    if self.ctx.compilable.get() && self.ptr_like(i) {
                        format!("(intptr_t){}", self.expr(i, 15))
                    } else {
                        self.expr(i, p + 1)
                    }
                };
                match &**b {
                    Expr::Const(v, cw) => {
                        let v = sign_extend(*v, *cw);
                        let v = if *op == BinOp::Sub { -v } else { v };
                        // (A class RTTI gives no members of: its size isn't
                        // known, so bytes.)
                        let unknown = self.env.record_of(&pt).is_some_and(|r| r.layout_unknown());
                        if v % s as i64 == 0 && !unknown {
                            let k = v / s as i64;
                            if k < 0 {
                                (format!("{name} - {}", -k), p)
                            } else {
                                (format!("{name} + {k}"), p)
                            }
                        } else if v < 0 {
                            (format!("{} - {}", bytes(), -v), p)
                        } else {
                            (format!("{} + {v}", bytes()), p)
                        }
                    }
                    Expr::Bin(BinOp::Mul, i, k, _)
                        if *op == BinOp::Add && matches!(**k, Expr::Const(k, _) if k == s) =>
                    {
                        (format!("{name} + {}", steps(i)), p)
                    }
                    // (`(int64_t)i << 4` for 16-byte elements: i of them.)
                    Expr::Bin(BinOp::Shl, i, k, _)
                        if *op == BinOp::Add
                            && matches!(**k, Expr::Const(k, _) if k < 63 && 1u64 << k == s) =>
                    {
                        (format!("{name} + {}", steps(i)), p)
                    }
                    // (A sum of elements, `i * 16 - 16`: `i - 1` of them.
                    // Change 991, `KIRE_ONE_STEP_ELEMENTS`.
                    // Taken off, too (`top - nargs`, which typed as an element
                    // had printed as bytes: Lua's `lua_pcallk` then took 1
                    // byte off for its `- 16`). Change 998,
                    // `KIRE_ELEMENTS_BACK_OFF`.)
                    b if (*op == BinOp::Add || !crate::switches::on("KIRE_ELEMENTS_BACK_OFF"))
                        && matches!(b, Expr::Bin(BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Shl, ..))
                        && !crate::switches::on("KIRE_ONE_STEP_ELEMENTS")
                        && let Some(terms) = crate::decompile::typing::elements(b, s as i64) =>
                    {
                        let mut t = name;
                        for (i, k) in terms {
                            let k = if *op == BinOp::Sub { -k } else { k };
                            let (sign, n) = if k < 0 { ('-', -k) } else { ('+', k) };
                            match i {
                                Some(i) if n == 1 => t += &format!(" {sign} {}", steps(i)),
                                Some(i) => {
                                    let full = self.f.full;
                                    let m = Expr::Bin(BinOp::Mul, Box::new(i.clone()), Box::new(Expr::Const(n as u64, full)), full);
                                    t += &format!(" {sign} {}", self.expr(&m, p + 1));
                                }
                                None if n == 0 => {}
                                None => t += &format!(" {sign} {n}"),
                            }
                        }
                        (t, p)
                    }
                    // Bytes between two pointers.
                    _ if *op == BinOp::Sub
                        && (self.typed_pointee(b).is_some()
                            || crate::decompile::typing::expr_type(self, b).is_some_and(|t| {
                                t.kind == crate::decompile::proto::TKind::Pointer
                            })) =>
                    {
                        (format!("{} - (char*){}", bytes(), self.expr(b, 15)), p)
                    }
                    _ => (
                        format!("{} {} {}", bytes(), op.symbol(), self.expr(b, p + 1)),
                        p,
                    ),
                }
            }
            // C that compiles: a sum with a pointer in it, of a type the sum
            // doesn't say, and something more: bytes. Change 995,
            // `KIRE_SHIFTED_ROWS_OFF`.
            Expr::Bin(op @ (BinOp::Add | BinOp::Sub), a, b, w)
                if self.ctx.compilable.get()
                    && *w == self.f.full
                    && matches!(**a, Expr::Bin(BinOp::Add | BinOp::Sub, ..))
                    && !crate::switches::on("KIRE_SHIFTED_ROWS_OFF")
                    && self.typed_pointee(a).is_none()
                    && self.pointer_text(a)
                    && !self.byte_pointer(a)
                    && !self.pointer_text(b) =>
            {
                let p = op.precedence();
                let (op, b) = match &**b {
                    Expr::Const(v, cw) if *op == BinOp::Add && sign_extend(*v, *cw) < 0 => {
                        (BinOp::Sub, Box::new(Expr::Const(mask(sign_extend(*v, *cw).unsigned_abs(), *cw), *cw)))
                    }
                    _ => (*op, b.clone()),
                };
                let t = self.expr(a, p);
                let t = if self.go_mode() {
                    if t.starts_with("(*byte)(") {
                        t
                    } else {
                        format!("(*byte)({})", self.expr(a, 0))
                    }
                } else if t.starts_with("(char*)") {
                    t
                } else {
                    format!("(char*){}", self.expr(a, 15))
                };
                (format!("{t} {} {}", op.symbol(), self.expr(&b, p + 1)), p)
            }
            // (C that compiles: a choice with a pointer in it shifted or
            // multiplied, `(n != 1 ? 1 : (char*)n - 1) << 3`. Change 1046.)
            Expr::Bin(op @ (BinOp::Shl | BinOp::Shr | BinOp::Sar | BinOp::Mul), a, b, w)
                if matches!(**a, Expr::Select(..)) && *w == self.f.full && self.any_ptr_bits(a) =>
            {
                let p = op.precedence();
                let t = if *op == BinOp::Shr { "uintptr_t" } else { "intptr_t" };
                (format!("({t}){} {} {}", self.expr(a, 15), op.symbol(), self.expr(b, p + 1)), p)
            }
            // Bits of a pointer, or a number that happens to be an
            // address: as numbers.
            // (C that compiles: any operand C takes for a pointer, a
            // parameter's register reused for a byte, `pChanged =
            // pChanged & 0xffffffffffffff00 | (uint8_t)(r14d >= edx_2)` in
            // gcc SQLite's `walTryBeginRead`, which C refused, `int *` and
            // a number. Change 962, `KIRE_PTR_BITS_ANY_OFF`.)
            Expr::Bin(op @ (BinOp::And | BinOp::Or | BinOp::Xor), a, b, _)
                if [a, b].iter().any(|x| {
                    matches!(***x, Expr::Global(_)) || self.pointer_bits(x) || self.any_ptr_bits(x)
                }) =>
            {
                let p = op.precedence();
                let side = |x: &Expr, q: u8| match x {
                    Expr::Global(g) => format!("{g:#x}"),
                    x if self.pointer_bits(x) || self.any_ptr_bits(x) => format!("(intptr_t){}", self.expr(x, 15)),
                    x => self.expr(x, q),
                };
                (
                    format!("{} {} {}", side(a, p), op.symbol(), side(b, p + 1)),
                    p,
                )
            }
            Expr::Bin(..) => self.bin_p(e),
            // C that compiles: a whole vector variable negated as the
            // scalar it holds (`-v0`, which C can't do to a vector: its low
            // lane; change 468, `KIRE_VECTOR_LOW_ASSIGN_OFF` too).
            Expr::Neg(a, w)
                if matches!(*w, 4 | 8)
                    && !crate::switches::on("KIRE_VECTOR_LOW_ASSIGN_OFF")
                    && let Some(t) = self.vec_scalar_var(a, *w, e.is_float() || matches!(**a, Expr::Bits(_, _, true))) =>
            {
                (format!("-{t}"), 15)
            }
            Expr::Neg(a, _) | Expr::Not(a, _) if self.ctx.compilable.get() && self.ptr_like(a) => {
                let o = if matches!(e, Expr::Neg(..)) { '-' } else { '~' };
                (format!("{o}(intptr_t){}", self.expr(a, 15)), 15)
            }
            // (A narrow unsigned value's complement or negation: C does it
            // in `int`, which sets the bits above the width: `(uint8_t)~r10b
            // & -64`, not `~r10b & -64`, never 0: xz's `sparc_code`, gcc's
            // `not eax; test al, 0xc0`. Change 859, `KIRE_NARROW_NOT_OFF`.)
            Expr::Neg(a, w) | Expr::Not(a, w)
                if *w < 4
                    && !matches!(**a, Expr::Const(..))
                    && !crate::switches::on("KIRE_NARROW_NOT_OFF")
                    && {
                        let t = self.expr(a, 15);
                        // (Or a variable declared unsigned, read at its width:
                        // `Trunc(r10, 1)`, `uint8_t r10b`.)
                        let var = match &**a {
                            Expr::Trunc(x, tw) if tw == w => &**x,
                            x => x,
                        };
                        self.sign_of(a, &t) == Some(false)
                            || (matches!(var, Expr::Loc(Loc::Reg(_) | Loc::Web(..)))
                                && (self.declared_signed(var) == Some(false)
                                    || match var {
                                        Expr::Loc(Loc::Reg(r)) => {
                                            self.unsigned.contains(&(*r, 0)) && self.declared_width(*r, 0) == *w
                                        }
                                        Expr::Loc(Loc::Web(r, n)) => {
                                            self.unsigned.contains(&(*r, *n)) && self.declared_width(*r, *n) == *w
                                        }
                                        _ => false,
                                    }))
                    } =>
            {
                let o = if matches!(e, Expr::Neg(..)) { '-' } else { '~' };
                (format!("({}){o}{}", int_type(*w, false), self.expr(a, 15)), 15)
            }
            // Of a value narrower than the operation (a 32-bit variable
            // the processor zero-extended): widened first (`-(uint64_t)
            // (uint32_t)eax`; `-(uint32_t)eax` would negate in 32 bits,
            // then widen).
            Expr::Neg(a, w) | Expr::Not(a, w) if *w == 8 && !matches!(**a, Expr::Const(..)) => {
                let o = if matches!(e, Expr::Neg(..)) { '-' } else { '~' };
                let t = self.expr(a, 15);
                let narrow = ["(uint32_t)", "(uint16_t)", "(uint8_t)"]
                    .iter()
                    .any(|c| t.starts_with(c))
                    || matches!(**a, Expr::Zext(_, f, 8) if f < 8)
                    || match **a {
                        Expr::Loc(Loc::Reg(r)) => self.declared_width(r, 0) < 8 && !self.vector(r),
                        Expr::Loc(Loc::Web(r, n)) => {
                            self.declared_width(r, n) < 8 && !self.vector(r)
                        }
                        _ => false,
                    };
                if narrow {
                    (format!("{o}(uint64_t){t}"), 15)
                } else {
                    (format!("{o}{t}"), 15)
                }
            }
            Expr::Neg(a, _) => (format!("-{}", self.expr(a, 15)), 15),
            Expr::Not(a, _) => (format!("~{}", self.expr(a, 15)), 15),
            Expr::LNot(a) => (format!("!{}", self.expr(a, 15)), 15),
            Expr::LAnd(a, b) => (format!("{} && {}", self.expr(a, 5), self.expr(b, 6)), 5),
            Expr::LOr(a, b) => (format!("{} || {}", self.expr(a, 4), self.expr(b, 5)), 4),
            Expr::Cmp(..) => self.cmp_p(e),
            Expr::Trunc(..) => self.trunc_p(e),
            Expr::Zext(..) => self.zext_p(e),
            Expr::Sext(..) => self.sext_p(e),
            // (C that compiles: a pointer as the number it holds.)
            // (A 64-bit number converted as an unsigned one, `ucvtf`.)
            Expr::IntToFloat(a, 8, t) if let Some(x) = unsigned(a) => {
                let of = self.c_type(x).map(|t| t.kind);
                let text = if of == Some(crate::decompile::proto::TKind::Float) {
                    format!("(uint64_t)__bits_int64_t({})", self.expr(x, 0))
                } else if of == Some(crate::decompile::proto::TKind::Uint) {
                    self.expr(x, 15)
                } else {
                    self.expr(a, 15)
                };
                (format!("({}){text}", self.float_type(*t)), 15)
            }
            Expr::IntToFloat(a, _, t) if self.ctx.compilable.get() && self.ptr_like(a) => (
                format!("({})(intptr_t){}", self.float_type(*t), self.expr(a, 15)),
                15,
            ),
            // (An integer the C declares floating point, a slot holding a
            // `long long` argument on entry and a `double` later (32-bit
            // MSVC's `__ltod3` of a parameter whose slot then keeps the
            // result): its bits converted, not the double it is in C.
            // Since change 451, with `KIRE_INT_TO_FLOAT_SIGN_OFF`.)
            Expr::IntToFloat(a, _, t)
                if matches!(crate::decompile::simplify::width(a), 4 | 8)
                    && (self
                        .c_type(a)
                        .is_some_and(|ty| ty.kind == crate::decompile::proto::TKind::Float)
                        || match &**a {
                            Expr::Load(p, _, false) => match **p {
                                Expr::StackAddr(o) => {
                                    self.f.float_slots.contains(&o)
                                        || self.stack_vars.get(&o).is_some_and(|ty| {
                                            ty.kind == crate::decompile::proto::TKind::Float
                                        })
                                }
                                _ => false,
                            },
                            Expr::Loc(Loc::Stack(o, _)) => self.f.float_slots.contains(o),
                            // (A floating point register the C declares
                            // `float`, holding an integer loaded into it:
                            // 32-bit ARM's `vldr s15, [sp]; vcvt.f64.s32 d7,
                            // s15`, SQLite's `toLocaltime` had `(double)s15`.
                            // Change 617, `KIRE_INT_TO_FLOAT_REG_BITS_OFF`.)
                            // (`float` only: a `double` register here
                            // holds the integer as its value, assigned
                            // from a conversion, SQLite's `computeYMD`'s
                            // `s14 = (int32_t)(...)`.)
                            // (As its declaration says: `float s15`, not
                            // `double s14`.)
                            Expr::Loc(Loc::Reg(r) | Loc::Web(r, _)) => {
                                let n = if let Expr::Loc(Loc::Web(_, n)) = &**a { *n } else { 0 };
                                self.vector(*r)
                                    && self.typed_float_size(a).map_or(self.vector_width(*r, n) == 4, |z| z == 4)
                                    && !crate::switches::on("KIRE_INT_TO_FLOAT_REG_BITS_OFF")
                            }
                            _ => false,
                        })
                    && !crate::switches::on("KIRE_INT_TO_FLOAT_SIGN_OFF") =>
            {
                // (As wide as the float the C declares: `s15` a `float`,
                // 4 bytes, whatever the register's width.)
                let bw = match &**a {
                    Expr::Loc(Loc::Reg(r) | Loc::Web(r, _)) if self.vector(*r) && !crate::switches::on("KIRE_INT_TO_FLOAT_REG_BITS_OFF") => 4,
                    _ => crate::decompile::simplify::width(a) as u32,
                };
                (format!("({})__bits_int{}_t({})", self.float_type(*t), bw * 8, self.expr(a, 0)), 15)
            }
            // (The machine converts signed (`cvtsi2sd`, `scvtf`, `fild`):
            // a value C takes for unsigned, cast to signed first, as a
            // 64-bit number put together from halves (32-bit MSVC's
            // `__ltod3`); `KIRE_INT_TO_FLOAT_SIGN_OFF`: as written, as
            // before change 451.)
            Expr::IntToFloat(a, _, t)
                if matches!(crate::decompile::simplify::width(a), 4 | 8)
                    && !matches!(**a, Expr::Zext(..) | Expr::Const(..))
                    && (self.sign_of(a, &self.expr(a, 15)) == Some(false)
                        || (self.mixed_unsigned(a) && !crate::switches::on("KIRE_INT_TO_FLOAT_MIXED_OFF"))
                        // (A variable the C declares unsigned, `(float)
                        // (int32_t)eax_2`. Change 1008.)
                        || (matches!(&**a, Expr::Trunc(x, _) if matches!(**x, Expr::Loc(Loc::Reg(_) | Loc::Web(..))))
                            && self.sign_of(a, &self.expr(a, 15)).is_none()
                            && self.declared_signed(a) == Some(false)))
                    && !crate::switches::on("KIRE_INT_TO_FLOAT_SIGN_OFF") =>
            {
                (
                    format!(
                        "({})({}){}",
                        self.float_type(*t),
                        int_type(crate::decompile::simplify::width(a), true),
                        self.expr(a, 15)
                    ),
                    15,
                )
            }
            Expr::IntToFloat(a, _, t) => self.cast_expr(self.float_type(*t), a),
            // (C that compiles: from a whole vector variable, its low lane,
            // `cvttsd2si edx, xmm1` after packed arithmetic on xmm1: `(int32_t)
            // xmm1` C can't convert; change 468, `KIRE_VECTOR_LOW_ASSIGN_OFF`
            // too.)
            Expr::Call(..) if let Some(x) = unsigned(e) => (format!("(uint64_t){}", self.expr(x, 15)), 15),
            // (AArch64's into an unsigned number, `fcvtzu`.)
            Expr::Call(c, args)
                if let Callee::Named(n) = &**c
                    && matches!(n.as_str(), "__f2u32" | "__f2u64")
                    && let [a] = args.as_slice() =>
            {
                let f = a.width();
                let v = self
                    .float_bits_slot(a, f)
                    .or_else(|| self.vector_operand(a, f))
                    .unwrap_or_else(|| self.expr(a, 15));
                (format!("({}){v}", int_type(if n == "__f2u32" { 4 } else { 8 }, false)), 15)
            }
            Expr::FloatToInt(a, f, t) => {
                let v = self
                    .float_bits_slot(a, *f)
                    .or_else(|| self.vector_operand(a, *f))
                    .unwrap_or_else(|| self.expr(a, 15));
                (format!("({}){v}", int_type(*t, true)), 15)
            }
            Expr::FloatToFloat(a, f, t) => {
                let v = self
                    .float_bits_slot(a, *f)
                    .or_else(|| self.vector_operand(a, *f))
                    .or_else(|| self.number_as_float(a, *f))
                    .unwrap_or_else(|| self.expr(a, 15));
                (format!("({}){v}", self.float_type(*t)), 15)
            }
            // (C that compiles: a `float` kept in a register whose variable is
            // a `double`, as it holds one at other times: as a `float`, so
            // what is computed with it rounds as one. Change 1008,
            // `KIRE_FLOAT_IN_DOUBLE_VAR`.)
            Expr::Bits(a, 4, true)
                if self.ctx.compilable.get()
                    && self.ctx.x86
                    && !self.ctx.arm32
                    && self.ctx.mips.is_none()
                    && let Expr::Loc(l @ (Loc::Reg(r) | Loc::Web(r, _))) = &**a
                    && self.vector(*r)
                    && !crate::decompile::simplify::is_fpu(*r)
                    && self.vector_width(*r, if let Loc::Web(_, n) = l { *n } else { 0 }) == 8
                    && self.c_type(a).is_none_or(|t| t.kind == crate::decompile::proto::TKind::Float)
                    && !crate::switches::on("KIRE_FLOAT_IN_DOUBLE_VAR") =>
            {
                // (Not two `float`s: the first. Change 1050.)
                match self.first_of_pair(&Expr::Loc(*l)) {
                    Some(t) => (t, 16),
                    None => (format!("(float){}", self.lvalue(l).0), 15),
                }
            }
            // AArch64's `long double` of a vector, or a vector of one: change
            // 1108. (A variable of either is that already.)
            Expr::Bits(a, crate::decompile::simplify::X87_W, true)
                if self.f.conv == crate::decompile::Conv::Aapcs64 =>
            {
                let long = match &**a {
                    Expr::Loc(Loc::Reg(_) | Loc::Web(..)) => true,
                    Expr::Load(p, 16, _) if matches!(**p, Expr::StackAddr(_)) => {
                        matches!(**p, Expr::StackAddr(o) if self.slot_type(o).is_some_and(|t| t.text.contains("long double")))
                    }
                    Expr::Loc(Loc::Stack(o, 16)) => self.slot_type(*o).is_some_and(|t| t.text.contains("long double")),
                    a => self.long_double(a),
                };
                let slot = match &**a {
                    Expr::Load(p, 16, _) if matches!(**p, Expr::StackAddr(_)) => Some((**p).clone()),
                    Expr::Loc(Loc::Stack(o, 16)) => Some(Expr::StackAddr(*o)),
                    _ => None,
                };
                if let Some(p) = slot.filter(|_| long) {
                    return self.expr_p(&Expr::Load(Box::new(p), crate::decompile::simplify::X87_W, true));
                }
                if long || !self.ctx.compilable.get() {
                    return self.expr_p(a);
                }
                (format!("__lo_ld({})", self.expr(a, 0)), 16)
            }
            Expr::Bits(a, 16, false) if self.long_double(a) => {
                if !self.ctx.compilable.get() {
                    return self.expr_p(a);
                }
                (format!("__vec_ld({})", self.expr(a, 0)), 16)
            }
            Expr::Bits(a, w, fl) => {
                // The readable view: memory read as the other kind, the
                // same bytes: read as that kind (`*(double*)&a3->f_10`), not
                // an integer read given to a float (which reads as a
                // conversion of its value). Change 537,
                // `KIRE_READABLE_BITS_LOAD_OFF`.
                if !self.ctx.compilable.get()
                    && !crate::switches::on("KIRE_READABLE_BITS_LOAD_OFF")
                    && let Expr::Load(addr, lw, lf) = &**a
                    && *lw == *w
                    && *lf != *fl
                {
                    return self.expr_p(&Expr::Load(addr.clone(), *w, *fl));
                }
                // (The first of two floats in a struct's register: that
                // member, `p.x`. Change 1003.)
                // (Or a `float` or `double` in an integer register's part of
                // a struct, AArch64's and 32-bit ARM's: `r.whole`, not
                // `__bits_double(*(int64_t*)&r.whole)`. Change 1004.)
                if *fl && !crate::switches::on("KIRE_STRUCT_FLOAT_PARTS_OFF") {
                    let slot = match &**a {
                        Expr::Loc(Loc::Stack(o, 8)) if *w == 4 => Some(*o),
                        Expr::Loc(Loc::Stack(o, lw)) if lw == w && !self.f.float_slots.contains(o) => Some(*o),
                        Expr::Trunc(x, 4) if let Expr::Loc(Loc::Stack(o, 8)) = **x => Some(o),
                        _ => None,
                    };
                    let in_struct = |o: &i64| {
                        *o >= crate::decompile::passes::STRUCT_PARAMS
                            && crate::decompile::typing::Types::stack_var(self, *o)
                                .is_some_and(|(_, t)| t.kind == crate::decompile::proto::TKind::Aggregate)
                    };
                    if let Some(o) = slot.filter(in_struct) {
                        return self.expr_p(&Expr::Load(Box::new(Expr::StackAddr(o)), *w, true));
                    }
                }
                if *fl && matches!(**a, Expr::Loc(Loc::Reg(_) | Loc::Web(..))) {
                    // C that compiles: a general register's variable is an
                    // integer or a pointer (`movq xmm1, rdx`): its bits.
                    if self.ctx.compilable.get()
                        && let Expr::Loc(l) = &**a
                        && l.reg_base().is_some_and(|r| !self.vector(r))
                        && matches!(*w, 4 | 8)
                        && self
                            .c_type(a)
                            .is_none_or(|t| t.kind != crate::decompile::proto::TKind::Float)
                    {
                        let t = if *w == 8 { "double" } else { "float" };
                        return (format!("__bits_{t}({})", self.expr(a, 0)), 16);
                    }
                    // (The readable view: an integer variable's bits as a
                    // float, `*(double*)&r14`: not `log(r14)`, which reads
                    // as converting its value. Change 537,
                    // `KIRE_READABLE_BITS_LOAD_OFF`.)
                    if !self.ctx.compilable.get()
                        && !crate::switches::on("KIRE_READABLE_BITS_LOAD_OFF")
                        && let Expr::Loc(l) = &**a
                        && l.reg_base().is_some_and(|r| !self.vector(r))
                        && matches!(*w, 4 | 8)
                        && self
                            .c_type(a)
                            .is_none_or(|t| t.kind != crate::decompile::proto::TKind::Float)
                    {
                        let t = if *w == 8 { "double" } else { "float" };
                        return (format!("*({t}*)&{}", self.expr(a, 15)), 15);
                    }
                    return self.expr_p(a);
                }
                // C that compiles: a 16-byte vector slot read as its low
                // 4 or 8 bytes (a register spilled whole, `ldr q0, [sp,
                // #32]` then `str d0`): its low lane, `__lo_f64(var_90)`;
                // C assigns no `__m128` to a double (FreeBSD AArch64
                // SQLite's `memjrnlWrite`). Item 7, `KIRE_SCALAR_SPILL_OFF`.
                if self.ctx.compilable.get()
                    && *fl
                    && matches!(*w, 4 | 8)
                    && let Expr::Loc(Loc::Stack(o, 16)) = &**a
                    && self.slot_type(*o).is_none_or(|t| t.text.contains("__m128"))
                    && !crate::switches::on("KIRE_SCALAR_SPILL_OFF")
                {
                    let f = if *w == 8 { "__lo_f64" } else { "__lo_f32" };
                    return (format!("{f}({})", self.expr(a, 0)), 16);
                }
                // A value that is floating point already.
                if *fl
                    && matches!(
                        **a,
                        Expr::Bin(BinOp::FAdd | BinOp::FSub | BinOp::FMul | BinOp::FDiv, ..)
                            | Expr::FConst(..)
                            | Expr::IntToFloat(..)
                            | Expr::FloatToFloat(..)
                            | Expr::Load(_, _, true)
                    )
                {
                    return self.expr_p(a);
                }
                // (A number a function returned, moved to a vector register:
                // its bits. Change 1003, `KIRE_RESULT_BITS_AS_NUMBER`.)
                // (Or a byte swap, `rev x1, x1; fmov d0, x1`. Change 1040,
                // `KIRE_NUMBER_INTO_FLOAT`.)
                let swap = |c: &Callee| {
                    matches!(c, Callee::Named(n) if n.starts_with("__builtin_bswap"))
                        && !self.rust_mode()
                        && !crate::switches::on("KIRE_NUMBER_INTO_FLOAT")
                };
                if *fl
                    && matches!(*w, 4 | 8)
                    && let Expr::Call(c, _) = &**a
                    && (self.ctx.compilable.get() && self.gives_number(c) || swap(c))
                {
                    let t = if *w == 8 { "double" } else { "float" };
                    return (format!("__bits_{t}({})", self.expr(a, 0)), 16);
                }
                // A call whose result came back in a float register.
                if *fl && matches!(**a, Expr::Call(..)) {
                    let (t, p) = self.expr_p(a);
                    return match super::stmts::through_float_pointer(&t, *w) {
                        Some(t) => (t, p),
                        None => (t, p),
                    };
                }
                // A floating point parameter.
                if let Expr::Param(i, _) = **a
                    && self.param_is_float(i) == *fl
                {
                    return self.expr_p(a);
                }
                if *fl
                    && let Expr::Loc(Loc::Stack(o, sw)) = **a
                    && self.f.float_slots.contains(&o)
                {
                    // (C that compiles: a slot declared a pointer or an
                    // integer as wide, holding a float MSVC x86 put there
                    // (a dead parameter's slot reused): its bytes, `x =
                    // *(float*)&rect`, not the pointer. Change 675,
                    // `KIRE_FLOAT_INTO_POINTER_OFF`.)
                    if self.ctx.compilable.get()
                        && !crate::switches::on("KIRE_FLOAT_INTO_POINTER_OFF")
                        && sw == *w
                        && matches!(*w, 4 | 8)
                        && self.c_type(a).is_some_and(|t| {
                            matches!(
                                t.kind,
                                crate::decompile::proto::TKind::Pointer
                                    | crate::decompile::proto::TKind::Int
                                    | crate::decompile::proto::TKind::Uint
                            ) && t.size == u32::from(*w)
                                && !t.text.contains('[')
                        })
                    {
                        return (format!("*({}*)&{}", type_of(*w, true), self.expr(a, 15)), 15);
                    }
                    return self.expr_p(a);
                }
                if !*fl
                    && matches!(**a, Expr::Loc(Loc::Reg(r) | Loc::Web(r, _)) if r < crate::decompile::simplify::VEC_BASE.with(|v| v.get()))
                {
                    return self.expr_p(&Expr::Trunc(a.clone(), *w));
                }
                (
                    format!("__bits_{}({})", type_of(*w, *fl), self.expr(a, 3)),
                    16,
                )
            }
            Expr::Select(c, a, b) if let Some(t) = self.to_base(c, a, b) => (t, 14),
            Expr::Select(c, a, b) => {
                // C that compiles: an arm that is a whole vector beside one
                // that is a scalar (`minss`/`maxss`: `1.0 < __lo_f32(xmm1) ?
                // 1.0 : xmm1`, which C can't type): its low lane, as wide as
                // the other arm (change 477, `KIRE_SELECT_LANE_OFF`).
                let lane = |x: &Expr, other: &Expr| -> Option<String> {
                    if !self.ctx.compilable.get()
                        || crate::switches::on("KIRE_SELECT_LANE_OFF")
                        || self.vec_scalar_var(other, 8, true).is_some()
                    {
                        return None;
                    }
                    let w = other.width();
                    let float = self
                        .c_type(other)
                        .is_none_or(|t| t.kind == crate::decompile::proto::TKind::Float);
                    // (An AArch64 intrinsic's vector beside a number, `x > 1 ?
                    // 0.5f : vmov_n_u32(...)`: change 1009.)
                    if matches!(w, 4 | 8)
                        && matches!(match x { Expr::Bits(y, ..) | Expr::Trunc(y, _) => &**y, x => x },
                            Expr::Call(c, _) if matches!(&**c, Callee::Named(n) if crate::decompile::neon::helper(n).is_some()))
                        && !crate::switches::on("KIRE_NEON_LOW_LANE_OFF")
                    {
                        return self.vec_scalar(x, w, float);
                    }
                    self.vec_scalar_var(x, w, float)
                };
                // C that compiles: a pointer beside a number (not a null
                // one): the pointer as a number, else C takes the whole
                // for a pointer and scales what is added to it (Lua's
                // `index2stack` in Thumb `lua_pcallk`: `(e <= 0 ? top + e
                // : e << 4) + ci->func` added `ci->func` 16 times). Change
                // 620, `KIRE_SELECT_MIXED_PTR_OFF`.
                let mixed = |x: &Expr, other: &Expr| -> Option<String> {
                    ((self.ctx.compilable.get() || crate::switches::on("KIRE_RECOMPILE_READABLE"))
                        && !crate::switches::on("KIRE_SELECT_MIXED_PTR_OFF")
                        && self.ptr_like(x)
                        && !self.ptr_like(other)
                        && !matches!(other, Expr::Const(..)))
                    .then(|| format!("(intptr_t)({})", self.expr(x, 0)))
                };
                // (Both whole vectors, the two compared, `minss` of one with
                // the other: their low lanes. Change 1008,
                // `KIRE_SELECT_BOTH_LANES_OFF`.)
                let both = match &**c {
                    Expr::Cmp(_, x, y, w @ (4 | 8))
                        if !crate::switches::on("KIRE_SELECT_BOTH_LANES_OFF")
                            && (x.is_float() || y.is_float())
                            && [a, b].iter().all(|s| {
                                let bare = |e: &Expr| match e {
                                    Expr::Bits(e, ..) | Expr::Trunc(e, _) => (**e).clone(),
                                    e => e.clone(),
                                };
                                bare(s) == bare(x) || bare(s) == bare(y)
                            }) =>
                    {
                        self.vec_scalar_var(a, *w, true).zip(self.vec_scalar_var(b, *w, true))
                    }
                    _ => None,
                };
                if let Some((x, y)) = both {
                    return (format!("{} ? {x} : {y}", self.expr(c, 4)), 3);
                }
                let t_str = lane(a, b)
                    .or_else(|| mixed(a, b))
                    .unwrap_or_else(|| self.expr(a, if self.rust_mode() { 0 } else { 3 }));
                let f_str = lane(b, a)
                    .or_else(|| mixed(b, a))
                    .unwrap_or_else(|| self.expr(b, if self.rust_mode() { 0 } else { 3 }));
                if self.rust_mode() {
                    (format!("if {} {{ {t_str} }} else {{ {f_str} }}", self.expr(c, 0)), 3)
                } else {
                    (format!("{} ? {t_str} : {f_str}", self.expr(c, 4)), 3)
                }
            }
            // C that compiles: the flags as x86's bits (the preamble's
            // `__flags`), which `__cc_*` test. (And the readable check,
            // `KIRE_RECOMPILE_READABLE`: `__flags_sub(a, b)` there took no
            // width, and a byte compare's flags came out as a 64-bit one's;
            // the readable view itself keeps the short form. Change 557,
            // `KIRE_READABLE_CHECK_FLAGS_OFF`.)
            // (A float compare's flags, C that compiles: x86's from the
            // operands' bits, `__flags(2, ...)`; `__flags_fcmp`, the readable
            // view's, had been a call to nothing: 32-bit ARM SQLite's
            // `kahanBabuskaNeumaierStep`. Change 625.)
            Expr::Flags(FlagOp::FCmp, a, b, w)
                if matches!(w, 4 | 8)
                    && (self.ctx.compilable.get() || crate::switches::on("KIRE_RECOMPILE_READABLE"))
                    && !crate::switches::on("KIRE_FCMP_FLAGS_CALL") =>
            {
                let bits = 8 * *w as u32;
                let side = |x: &Expr| -> String {
                    if let Some(l) = self.vec_lane(x, *w, true) {
                        format!("__f{bits}_bits({l})")
                    } else if self.declared_float(x).is_some() || x.is_float() || matches!(x, Expr::Call(..)) {
                        format!("__f{bits}_bits({})", self.expr(x, 0))
                    } else {
                        format!("(uint64_t)({})", self.expr(x, 0))
                    }
                };
                (format!("__flags(2, {}, {}, {w})", side(a), side(b)), 16)
            }
            Expr::Flags(op, a, b, w)
                if (self.ctx.compilable.get()
                    || (crate::switches::on("KIRE_RECOMPILE_READABLE")
                        && !crate::switches::on("KIRE_READABLE_CHECK_FLAGS_OFF")))
                    && *op != FlagOp::FCmp =>
            {
                let k = match op {
                    FlagOp::Sub => 0,
                    FlagOp::Logic => 1,
                    FlagOp::FCmp => 2,
                    FlagOp::SubR => 3,
                    FlagOp::AddR => 4,
                    FlagOp::LogicR => 5,
                    FlagOp::ResultOnly => 6,
                    FlagOp::Bit => 7,
                    FlagOp::Mul => 8,
                    FlagOp::UMul => 9,
                    FlagOp::Fixed => 10,
                    FlagOp::AddCR => 11,
                    FlagOp::SubCR => 12,
                    FlagOp::LogicC => 13,
                };
                let num = |e: &Expr| format!("(uint64_t)({})", self.expr(e, 0));
                (format!("__flags({k}, {}, {}, {w})", num(a), num(b)), 16)
            }
            Expr::Flags(op, a, b, _) => {
                let n = match op {
                    FlagOp::Sub => "sub",
                    FlagOp::Logic => "and",
                    FlagOp::FCmp => "fcmp",
                    FlagOp::SubR => "sub_result",
                    FlagOp::AddR => "add_result",
                    FlagOp::LogicR => "logic_result",
                    FlagOp::ResultOnly => "result",
                    FlagOp::Bit => "bit",
                    FlagOp::LogicC => "logic_carry",
                    FlagOp::Fixed => "fixed",
                    FlagOp::Mul => "mul",
                    FlagOp::UMul => "umul",
                    FlagOp::AddCR => "adc_result",
                    FlagOp::SubCR => "sbb_result",
                };
                (
                    format!("__flags_{n}({}, {})", self.expr(a, 3), self.expr(b, 3)),
                    16,
                )
            }
            Expr::Cond(cc, f) => (format!("__cc_{}({})", cc.name(), self.expr(f, 3)), 16),
            // (Two `float`s where a struct of them doesn't say so.)
            e if let Some(parts) = crate::decompile::lanes::parts(e) => {
                self.expr_p(&crate::decompile::lanes::together(parts))
            }
            Expr::Call(c, args)
                if let Callee::Named(n) = &**c
                    && let Some(t) = n.strip_prefix(crate::decompile::passes::STRUCT_ARG) =>
            {
                // (What another function returned, passed on: the call,
                // `use2(mk2(a, b), 5)`. Change 968,
                // `KIRE_STRUCT_RESULT_HALF_OFF`.)
                if let [x @ Expr::Call(callee, _)] = args.as_slice()
                    && !crate::switches::on("KIRE_STRUCT_RESULT_HALF_OFF")
                    && self
                        .ctx
                        .callee_proto(callee)
                        .is_some_and(|p| p.ret.text == t && p.ret_parts.is_empty())
                {
                    return self.expr_p(x);
                }
                // A struct passed in registers: the variable whose bytes
                // they hold, or the bytes as the struct.
                use crate::decompile::typing::Types;
                let word = self.f.full;
                let slots: Vec<Option<(i64, u8)>> = args
                    .iter()
                    .map(|a| match a {
                        Expr::Loc(Loc::Stack(o, w)) => Some((*o, *w)),
                        // (A floating point part: change 1003.)
                        Expr::Bits(x, 4 | 8, true) if let Expr::Loc(Loc::Stack(o, w)) = **x => Some((o, w)),
                        // (The last bytes of one of 12.)
                        Expr::Zext(x, ..) if let Expr::Loc(Loc::Stack(o, w)) = **x => Some((o, w)),
                        _ => None,
                    })
                    .collect();
                // (AArch64: a register for each `float` of a struct of
                // them, else eight bytes in each.)
                let step = |k: usize| match slots.first() {
                    Some(Some((_, 4))) => 4 * k as i64,
                    _ => i64::from(word) * k as i64,
                };
                if let Some(Some((o, _))) = slots.first()
                    && slots
                        .iter()
                        .enumerate()
                        .all(|(k, x)| x.is_some_and(|x| x.0 == o + step(k) && (x.1 == word || k + 1 == slots.len() || matches!(args[k], Expr::Bits(..)))))
                    && self
                        .stack_var(*o)
                        .is_some_and(|(s, v)| s == *o && v.text == t)
                {
                    return (self.slot_name(*o), 16);
                }
                // (A member, or an element, of that type read whole:
                // `ItemSize(bb.Max)`, not its eight bytes made one. Change
                // 1051, `KIRE_MEMBER_PASSED_AS_BYTES`.)
                if !crate::switches::on("KIRE_MEMBER_PASSED_AS_BYTES") {
                    let bytes = |a: &Expr| {
                        let mut a = a;
                        while let Expr::Bits(x, 8, _) = a {
                            a = x;
                        }
                        match a {
                            Expr::Load(p, 8, _) => Some(Expr::Load(p.clone(), 8, false)),
                            _ => None,
                        }
                    };
                    let words: Option<Vec<Expr>> = args.iter().map(bytes).collect();
                    if let Some(words) = words
                        && let Some(a) = match words.as_slice() {
                            [Expr::Load(p, ..)] => Some(&**p),
                            ws => consecutive_words(ws, 8),
                        }
                        && let Some(p) = crate::decompile::typing::whole_access(self, a, 8 * args.len() as u32)
                        && p.ty.text.trim_start_matches("struct ") == t.trim_start_matches("struct ")
                    {
                        return (self.path(&p), 16);
                    }
                }
                // (Its words read one after another from one place: that
                // place as the struct, `*(_GUID*)&D3D_IID_DXGI_DEBUG_ALL`,
                // or the variable there when it is one. Change 671.)
                if let Some(a) = consecutive_words(args, word)
                    && !crate::switches::on("KIRE_PTR_STRUCT_ARGS_OFF")
                {
                    if let Expr::Global(g) | Expr::Const(g, _) = a
                        && self.env.global_at(*g).is_some_and(|(s, _, ty)| s == *g && ty.text == t)
                    {
                        let at = self.expr(a, 15);
                        if let Some(n) = at.strip_prefix('&')
                            && n.chars().all(|c| c.is_alphanumeric() || c == '_')
                        {
                            return (n.to_string(), 16);
                        }
                    }
                    return (format!("*({t}*){}", self.expr(a, 15)), 15);
                }
                if let Some(s) = self.struct_of_lanes(t, args) {
                    return (s, 16);
                }
                // (Not such a struct: the eight bytes they are.)
                if args.iter().any(|a| crate::decompile::lanes::parts(a).is_some()) {
                    use crate::decompile::lanes::{parts, together};
                    let args = args.iter().map(|a| parts(a).map_or_else(|| a.clone(), together)).collect();
                    return self.expr_p(&Expr::Call(c.clone(), args));
                }
                if let Some(s) = self.struct_of_parts(t, args) {
                    return (s, 16);
                }
                // (AArch64's and 32-bit ARM's floating point aggregate, a
                // number in each register, its members in arrays or structs
                // of their own: C fills those in order. Change 1004.)
                if matches!(self.f.conv, crate::decompile::Conv::Aapcs64 | crate::decompile::Conv::Aapcs32)
                    && args.iter().all(Expr::is_float)
                    && !t.contains("{...}")
                {
                    let v: Vec<String> = args
                        .iter()
                        .map(|a| self.vec_scalar(a, a.width(), true).unwrap_or_else(|| self.expr(a, 2)))
                        .collect();
                    return (format!("({t}){{{}}}", v.join(", ")), 16);
                }
                // (A floating point part by its bits: change 1003.)
                let parts: Vec<String> = args
                    .iter()
                    .map(|a| self.part_bits(a))
                    .collect();
                // (32-bit x86: eight bytes stored at once.)
                let word = if matches!(&args[..], [a] if a.width() == 8) { 8 } else { word };
                (
                    format!("*({t}*)(uint{}_t[{}]){{{}}}", 8 * word as u32, parts.len(), parts.join(", ")),
                    15,
                )
            }
            Expr::Call(c, args)
                if let Callee::Named(n) = &**c
                    && let Some(t) = n.strip_prefix(crate::decompile::passes::STRUCT_REF)
                    && args.len() == 1 =>
            {
                // A struct passed by its address: the variable there, or
                // what the address points at.
                use crate::decompile::typing::Types;
                if let Expr::StackAddr(o) = &args[0]
                    && self.stack_var(*o).is_some_and(|(s, v)| s == *o && v.text == t)
                {
                    return (self.slot_name(*o), 16);
                }
                (format!("*({t}*){}", self.expr(&args[0], 15)), 15)
            }
            Expr::Call(c, args) if matches!(&**c, Callee::Named(n) if n == crate::decompile::passes::PAIR) =>
            {
                if (self.rust_mode() || self.go_mode())
                    && args.len() == 2
                    && let Some(s) = self.rust_pair_str(&args[0], &args[1])
                {
                    return s;
                }
                let parts: Vec<String> = args.iter().map(|a| self.expr(a, 0)).collect();
                if self.rust_mode() {
                    (format!("({})", parts.join(", ")), 16)
                } else if self.go_mode() {
                    (parts.join(", "), 16)
                } else {
                    (format!("{{{}}}", parts.join(", ")), 16)
                }
            }
            Expr::Call(..) if let Some((neg, x, w)) = sign_idiom(self.ctx, e) => {
                // C that compiles: on a whole vector, its low lane
                // (`__builtin_fabs(xmm2_2)`, which C can't take; change
                // 477, `KIRE_SELECT_LANE_OFF`).
                let lane = (!crate::switches::on("KIRE_SELECT_LANE_OFF"))
                    .then(|| self.vec_lane(x, w, true))
                    .flatten()
                    // (Two `float`s together: the first. Change 1050.)
                    .or_else(|| (w == 4).then(|| self.first_of_pair(x)).flatten());
                if neg {
                    (format!("-{}", lane.unwrap_or_else(|| self.expr(x, 15))), 15)
                } else {
                    let f = if w == 4 {
                        "__builtin_fabsf"
                    } else {
                        "__builtin_fabs"
                    };
                    (format!("{f}({})", lane.unwrap_or_else(|| self.expr(x, 0))), 16)
                }
            }
            // The high half of a 32-bit (or 16-bit) product (x86's `mul`
            // into edx): the 64-bit product's top, not `__umulh`, the
            // 64-bit operands' (0 for these; and MSVC has no `__umulh` on
            // 32-bit x86: the recompiled code called nothing). Change 470,
            // `KIRE_NARROW_MULH_OFF`.
            Expr::Call(c, args)
                if args.len() == 2
                    && matches!(&**c, Callee::Named(n) if n == "__umulh" || n == "__mulh")
                    && matches!(crate::decompile::simplify::width(&args[0]), 2 | 4)
                    && !crate::switches::on("KIRE_NARROW_MULH_OFF") =>
            {
                let w = crate::decompile::simplify::width(&args[0]);
                let signed = matches!(&**c, Callee::Named(n) if n == "__mulh");
                let (n, wide) = (int_type(w, signed), if signed { "int64_t" } else { "uint64_t" });
                (
                    format!(
                        "({n})(({wide})({n}){} * ({n}){} >> {})",
                        self.expr(&args[0], 15),
                        self.expr(&args[1], 15),
                        w as u32 * 8
                    ),
                    15,
                )
            }
            // C that compiles: `__builtin_isunordered` of a value declared
            // an integer (a float parameter whose bits the code also read,
            // `mfc1`, typed by those uses: a stripped MIPS libm's
            // `remainderf`): on the float those bits are. Change 621,
            // `KIRE_FLOAT_BITS_OFF`.
            Expr::Call(c, args)
                if self.ctx.compilable.get()
                    && !crate::switches::on("KIRE_FLOAT_BITS_OFF")
                    && matches!(&**c, Callee::Named(n) if n == "__builtin_isunordered" || n == "__isunordered")
                    && args.len() == 2
                    && args.iter().any(|x| self.not_float(x)) =>
            {
                let arg = |x: &Expr| -> String {
                    let w = crate::decompile::simplify::width(x);
                    if self.not_float(x) {
                        let ty = if w == 4 { "float" } else { "double" };
                        format!("__bits_{ty}({})", self.expr(x, 0))
                    } else {
                        self.expr(x, 0)
                    }
                };
                // (By the name it has: `__isunordered` is the preamble's,
                // which MSVC takes; `__builtin_isunordered` it doesn't.)
                let Callee::Named(n) = &**c else { unreachable!() };
                (format!("{n}({}, {})", arg(&args[0]), arg(&args[1])), 16)
            }
            // (A call inside an expression: its result is used, as one
            // assigned is. Through SQLite's `aSyscall[0].pCurrent`,
            // declared `void (*)(void)` and first holding the local
            // `posixOpen`: `if (osOpen("/dev/null", 0, m) < 0)` had been
            // `(*aSyscall[0].pCurrent)() < 0`, its arguments dropped and a
            // `void` compared, C that doesn't compile. Change 962,
            // `KIRE_CALL_IN_EXPR_USED_OFF`.)
            Expr::Call(c, args) => {
                let prev = self.result_used.get();
                if !crate::switches::on("KIRE_CALL_IN_EXPR_USED_OFF") {
                    self.result_used.set(true);
                }
                let t = self.call_text(c, args);
                self.result_used.set(prev);
                // (`os << x`: an operator's.)
                let p = if self.operator_text(c, args).is_some_and(|o| o == t) { BinOp::Shl.precedence() } else { 16 };
                (t, p)
            }
            Expr::Unknown(s) => (format!("__unknown(\"{}\")", escape(s)), 16),
            Expr::Literal(s) => (s.clone(), 16),
        }
    }

    /// A load: a member, an array element, a variable's bytes, or `*(T*)p`.
    fn load_p(&self, e: &Expr) -> (String, u8) {
        let full = self.f.full;
        let Expr::Load(a, w, fl) = e else {
            unreachable!()
        };
        // More bytes read than the string at the address holds with its end
        // (`movaps xmm5, [const_sp_db+24]`, where "r" happens to start):
        // the address as the data it is in, not the string, whose copy in
        // the recompiled code is followed by other bytes (BusyBox's
        // `get_S` copied 14 bytes of something else). Change 723,
        // `KIRE_WIDE_LOAD_STRING`.
        if !self.no_string.get()
            && let Expr::Global(g) = **a
            && (self.ctx.string_at)(g).is_some_and(|(t, wide)| (t.len() + 1) * if wide { self.ctx.abi.wchar as usize } else { 1 } < *w as usize)
            && !crate::switches::on("KIRE_WIDE_LOAD_STRING")
        {
            self.no_string.set(true);
            let r = self.load_p(e);
            self.no_string.set(false);
            return r;
        }
        // C's errno (`*__errno_location()`).
        if *w == 4
            && !*fl
            && !self.ctx.compilable.get()
            && self.value_source(e, 0).as_deref() == Some("errno")
        {
            return ("errno".into(), 16);
        }
        // <ctype.h>'s tolower and toupper (`(*__ctype_tolower_loc())[c]`).
        if *w == 4
            && let Some(t) = self.ctype_call(e, None)
        {
            return (t, 16);
        }
        // More bytes read than a string there holds with its end (`0a
        // 00 00 00 00 00 00 00`, a constant of 10 the compiler keeps
        // in memory, read 8 bytes at a time): the number, not
        // `*(int64_t*)"\n"`.
        if matches!(*w, 2 | 4 | 8)
            && !*fl
            && let Expr::Global(g) = **a
            && (self.ctx.name_at)(g).is_none()
            && (self.ctx.slot_name)(g).is_none()
            && (self.ctx.string_at)(g).is_some_and(|(t, wide)| !wide && t.len() + 1 < *w as usize)
            && let Some(v) = (self.ctx.constant)(g, *w)
        {
            return (constant(v, *w), 16);
        }
        // 16 bytes of read-only data with no name (a vector constant
        // the compiler keeps in memory): the constant.
        if *w == 16
            && let Expr::Global(g) | Expr::Const(g, _) = **a
            && (self.ctx.name_at)(g).is_none()
            && let Some(b) = (self.ctx.rodata)(g, 16)
        {
            let half = |k: usize| {
                let mut x = [0u8; 8];
                x.copy_from_slice(&b[k..k + 8]);
                u64::from_le_bytes(x)
            };
            return (format!("__vec_u64x2({:#x}, {:#x})", half(0), half(8)), 16);
        }
        // Read through a data object's GOT slot: the object itself
        // (`stdin`, not `*(int64_t*)&stdin`).
        if let Expr::Load(inner, iw, _) = &**a
            && *iw == full
            && let Expr::Global(g) = **inner
            && (self.ctx.slot_data)(g)
            // (Not the program's own data, change 731's slots: read as
            // before, through the address.)
            && (self.ctx.relocated.get(&g).is_none() || crate::switches::on("KIRE_OWN_DATA_SLOT_OFF"))
            && let Some(n) = (self.ctx.slot_name)(g)
        {
            let n = n.split('@').next().unwrap_or(&n).to_string();
            // (C that compiles declares an object it knows nothing
            // of as pointer-sized: a narrower read, `optind`'s 4
            // bytes, through a pointer of that width.)
            if *w != full && self.ctx.compilable.get() {
                return (format!("*({}*)&{n}", type_of(*w, *fl)), 15);
            }
            return (n, 16);
        }
        match &**a {
            Expr::StackAddr(o) => {
                if *w == 16 && self.vector_companions().contains(o) {
                    return (format!("{}_v", self.slot_name(*o)), 16);
                }
                if let Some(t) = self.in_stack_var(*o, *w, *fl) {
                    return (t, 16);
                }
                // (A float read from a slot declared a pointer or an
                // integer: its bytes. Change 651.)
                if *fl && let Some(t) = self.float_bits_slot(&Expr::Load(a.clone(), *w, true), *w) {
                    return (t, 15);
                }
                let name = self.slot_name(*o);
                // (A number read from a slot declared a float, 32-bit x86:
                // its bits. Change 1007.)
                if !*fl && self.held_float(e).is_some() {
                    return (format!("*({}*)&{name}", type_of(*w, false)), 15);
                }
                // (C that compiles: part of a struct passed by value, its
                // slot read narrower, `SDL_Color`'s first byte: from its
                // address, not the struct, `(uint8_t)c2`.)
                if self.ctx.compilable.get()
                    && let Some(&i) = self.param_slots.get(o)
                    && self.param_decl(i).is_some_and(|(_, t)| {
                        t.kind == crate::decompile::proto::TKind::Aggregate && t.size != u32::from(*w)
                    })
                    && !crate::switches::on("KIRE_STRUCT_PARAM_PART_OFF")
                {
                    return (format!("*({}*)&{name}", type_of(*w, *fl)), 15);
                }
                if *w == self.main_width(*o) {
                    return (name, 16);
                }
                if !*fl && let Some(t) = self.low_part(*o, *w) {
                    return (t, 15);
                }
                return (format!("*({}*)&{name}", type_of(*w, *fl)), 15);
            }
            Expr::Global(g) => {
                // A pointer slot (IAT, GOT): the function or data
                // it points at.
                if *w == full
                    && let Some(n) = (self.ctx.slot_name)(*g)
                {
                    // (A data object's slot: its address.)
                    if (self.ctx.slot_data)(*g) {
                        // (The program's own: as its address is written
                        // elsewhere, an array its name, `bb_common_bufsiz1
                        // + 352`, not `&bb_common_bufsiz1 + 352`, which
                        // steps by the whole array. Change 731.)
                        if let Some(&t) = self.ctx.relocated.get(g)
                            && !crate::switches::on("KIRE_OWN_DATA_SLOT_OFF")
                        {
                            let t = self.global(t);
                            let p = if t.starts_with("(char*)") {
                                12
                            } else if t.starts_with('&') {
                                15
                            } else {
                                16
                            };
                            return (t, p);
                        }
                        let n = n.split('@').next().unwrap_or(&n).to_string();
                        return (format!("&{n}"), 15);
                    }
                    // (C that compiles: a function looked up by name kept
                    // in a variable the debug information names: that
                    // variable. Change 650.)
                    if let Some(v) = self.ctx.looked_up_rename(&n) {
                        return (v, 16);
                    }
                    // (C that compiles, 32-bit x86: a stdcall import as a
                    // value through `void*`, as a function of the binary's:
                    // `wce.lpfnWndProc = DefWindowProcW`.)
                    if self.ctx.compilable.get()
                        && self.ctx.ptr == 4
                        && self.ctx.x86
                        && !crate::switches::on("KIRE_X86_CONV_FN_VALUE_OFF")
                        && self
                            .ctx
                            .declared_import_proto(&n)
                            .is_some_and(|p| !crate::decompile::emit::conv_attr(&p).is_empty())
                    {
                        return (format!("(void*){n}"), 15);
                    }
                    return (n, 16);
                }
                if let Some(p) = crate::decompile::typing::global_access(self, *g, *w, *fl)
                    .filter(|p| !p.segs.is_empty())
                {
                    if let crate::decompile::typing::Base::Global(s, n) = &p.base {
                        self.note_data(n, *s);
                    }
                    return (self.path(&p), 16);
                }
                if (self.ctx.string_at)(*g).is_none()
                    && let Some(n) = (self.ctx.name_at)(*g)
                {
                    self.note_data(&n, *g);
                    // Part of it: through its address.
                    // (Not when its declared type is as wide as the read: a
                    // symbol's size can include the padding up to the
                    // next, x86 SDL3's `static SDL_JoystickID
                    // *SDL_joystick_players` 8 bytes by its symbol, read as
                    // `(*(int32_t*)&SDL_joystick_players)[i]`, which C
                    // can't index. Change 674, `KIRE_GLOBAL_DECLARED_WIDTH_OFF`.)
                    let declared = !crate::switches::on("KIRE_GLOBAL_DECLARED_WIDTH_OFF")
                        && self.env.global_at(*g).is_some_and(|(start, _, t)| {
                            start == *g
                                && t.size == u32::from(*w)
                                && t.is_float() == *fl
                                && t.kind != crate::decompile::proto::TKind::Aggregate
                                && !t.text.contains('[')
                        });
                    if !declared
                        && (self.ctx.data_size)(*g).is_some_and(|s| s != *w as u64)
                        && !(self.ctx.is_code)(*g)
                    {
                        return (format!("*({}*)&{n}", type_of(*w, *fl)), 15);
                    }
                    // (C that compiles: a struct read whole into a vector
                    // register, `movups xmm0, [GUID_NULL]`: its bytes as
                    // the register's type, `*(__m128*)&GUID_NULL`; since change
                    // 419, `KIRE_STRUCT_GLOBAL_BYTES_OFF`: not.)
                    // (Of eight bytes or fewer too: `rax = outer_size`, an
                    // `ImVec2`. Change 1050, `KIRE_SMALL_STRUCT_GLOBAL_WHOLE`.)
                    if self.ctx.compilable.get()
                        && (*w > 8
                            || !crate::switches::on("KIRE_SMALL_STRUCT_GLOBAL_WHOLE")
                                && self.env.global_at(*g).is_some_and(|(start, _, t)| {
                                    start == *g && t.kind == crate::decompile::proto::TKind::Aggregate
                                }))
                        // (Or one of no known type, declared a number:
                        // BusyBox's `K256`. Change 1006.)
                        && self.env.global_at(*g).is_none_or(|(start, _, t)| {
                            start == *g && t.kind == crate::decompile::proto::TKind::Aggregate
                        })
                        && !crate::switches::on("KIRE_STRUCT_GLOBAL_BYTES_OFF")
                    {
                        return (format!("*({}*)&{n}", type_of(*w, *fl)), 15);
                    }
                    // (A `double` kept in what is declared an integer, or
                    // the other way: its bytes, not the number converted;
                    // `__real_ninf`, an `unsigned long long`, passed as a
                    // `double` in MSVC's `log`. Change 1047,
                    // `KIRE_GLOBAL_FLOAT_CONVERTED`.)
                    if matches!(*w, 4 | 8)
                        && !crate::switches::on("KIRE_GLOBAL_FLOAT_CONVERTED")
                        && self.env.global_at(*g).is_some_and(|(start, _, t)| {
                            use crate::decompile::proto::TKind;
                            start == *g
                                && t.size == u32::from(*w)
                                && !t.text.contains('[')
                                && if *fl {
                                    matches!(t.kind, TKind::Int | TKind::Uint)
                                } else {
                                    t.kind == TKind::Float
                                }
                        })
                    {
                        return (format!("*({}*)&{n}", type_of(*w, *fl)), 15);
                    }
                    return (n, 16);
                }
                if let Some(n) = self.unnamed_global(*g) {
                    return (n, 16);
                }
                // A function pointer with no name that stands for
                // a function: named after its address.
                if *w == full && self.ctx.stands_for(*g).is_some() {
                    match (self.ctx.inside)(*g) {
                        None => return (format!("fp_{g:x}"), 16),
                        // A table of them (SDL's `jump_table`).
                        Some((n, off)) if off % full as u64 == 0 => {
                            self.note_data(&n, *g - off);
                            return (format!("((void**){n})[{}]", off / full as u64), 16);
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
        // (A number plus a global's address: the global first, as
        // the typing and the indexing read it, `tolowermap[c]`.)
        let swapped;
        let a = match &**a {
            Expr::Bin(BinOp::Add, x, g, w2)
                if matches!(**g, Expr::Global(_)) && !matches!(**x, Expr::Global(_)) =>
            {
                swapped = Box::new(Expr::Bin(BinOp::Add, g.clone(), x.clone(), *w2));
                &swapped
            }
            _ => a,
        };
        // C that compiles: through a `void*` as the width read.
        if self.ctx.compilable.get() && self.void_pointer(a) {
            return (self.deref_cast(&type_of(*w, *fl), a, false), 15);
        }
        if let Some(s) = self.go_field_expr(a, *w) {
            return (s, 16);
        }
        if let Some(s) = self.biased_index(a, *w, *fl) {
            let p = if s.starts_with('*') { 15 } else { 16 };
            return (s, p);
        }
        if let Some(s) = self.access_text(a, *w, *fl) {
            // (`*p` binds less tightly than a member after it: `(*argv)->flags`,
            // not `*argv->flags`.)
            let p = if s.starts_with('*') && !crate::switches::on("KIRE_DEREF_PREC_OFF") {
                15
            } else {
                16
            };
            return (s, p);
        }
        // The low part of a wider integer member: `(int32_t)l->count`.
        if !*fl
            && let Some(p) = crate::decompile::typing::access_start(self, a)
            && p.ty.size > *w as u32
            && matches!(
                p.ty.kind,
                crate::decompile::proto::TKind::Int | crate::decompile::proto::TKind::Uint
            )
        {
            return (format!("({}){}", int_type(*w, true), self.path(&p)), 15);
        }
        if let Some(s) = self.index(a, *w, *fl) {
            return (s, 16);
        }
        if let Some(t) = self.struct_step_bytes(a, *w, *fl) {
            return (t, 15);
        }
        (self.deref_cast(&type_of(*w, *fl), a, false), 15)
    }

    /// C that compiles: what a struct pointer reaches with no member there,
    /// a whole number of structs on, in bytes (change 511): the unit's
    /// struct may grow after this function is printed (tinyxml2 x86's
    /// `std__exception`, 4 bytes then 8: `*(int8_t*)(a2 + 1)` for byte 4
    /// became byte 8). `KIRE_STRUCT_STEP_BYTES_OFF`.
    ///
    /// The readable view too since change 537 (`a2 + 1` reads as the next
    /// struct, where the code reads past the end of the one it has, or a
    /// member nothing knew of yet; `KIRE_READABLE_STRUCT_STEP`: as before).
    pub(super) fn struct_step_bytes(&self, a: &Expr, w: u8, fl: bool) -> Option<String> {
        if crate::switches::on("KIRE_STRUCT_STEP_BYTES_OFF")
            || (!self.ctx.compilable.get() && crate::switches::on("KIRE_READABLE_STRUCT_STEP"))
        {
            return None;
        }
        let Expr::Bin(op @ (BinOp::Add | BinOp::Sub), p, k, _) = a else { return None };
        let Expr::Const(v, cw) = **k else { return None };
        let pt = self.typed_pointee(p).filter(|t| t.size > 1)?;
        self.env.record_of(&pt)?;
        let v = sign_extend(v, cw);
        let v = if *op == BinOp::Sub { -v } else { v };
        (v != 0 && v % pt.size as i64 == 0).then(|| {
            let (sym, n) = if v < 0 { ("-", -v) } else { ("+", v) };
            format!("*({}*)((char*){} {sym} {n})", type_of(w, fl), self.expr(p, 15))
        })
    }

    /// Arithmetic the arms before didn't write some other way.
    /// C that compiles: an address in the binary nothing names, from the
    /// image's start: `(char*)&__image + 0x42e94c` (`__image` the address 0
    /// the recompiled code is linked to); in a 64-bit PE from the linker's
    /// `__ImageBase` and the address's offset from it, which a 32-bit
    /// relative reference reaches (from 0x140000000, 0 is out of its reach:
    /// difftest couldn't place 359 functions of x64 Lua's stripped copy;
    /// change 468, `KIRE_IMAGE_BASE_NAME_OFF`).
    fn image_address(&self, a: u64) -> String {
        match self.ctx.image_base64 {
            Some(b)
                if a >= b && a - b < 0x8000_0000 && !crate::switches::on("KIRE_IMAGE_BASE_NAME_OFF") =>
            {
                format!("(char*)&__ImageBase + {:#x}", a - b)
            }
            _ => format!("(char*)&__image + {a:#x}"),
        }
    }

    /// An address in the binary that C that compiles writes as one
    /// (`(char*)&__image + 0x1af0c8`, `&g_...`): a pointer in C.
    fn image_const(&self, e: &Expr) -> bool {
        let v = match e {
            Expr::Const(v, w) if *w >= 4 => *v,
            Expr::Global(g) => *g,
            _ => return false,
        };
        (self.ctx.compilable.get() || crate::switches::on("KIRE_RECOMPILE_READABLE"))
            && (self.ctx.in_image)(v)
            && !crate::switches::on("KIRE_SUB_IMAGE_ADDR_OFF")
    }

    /// A floating-point operand that is a whole vector variable, in C that
    /// compiles: its low lane of `w` bytes (`__lo_f64(xmm1)`).
    pub(super) fn vector_operand(&self, a: &Expr, w: u8) -> Option<String> {
        if !matches!(w, 4 | 8) || crate::switches::on("KIRE_VECTOR_LOW_ASSIGN_OFF") {
            return None;
        }
        self.vec_lane(a, w, true)
    }

    /// A value declared floating point, or its low part (`floaty`'s
    /// operands get their bits, change 601).
    fn floaty(&self, x: &Expr) -> bool {
        self.declared_float(x).is_some() || matches!(x, Expr::Trunc(y, _) if self.declared_float(y).is_some())
    }

    fn bin_p(&self, e: &Expr) -> (String, u8) {
        let Expr::Bin(op, a, b, w) = e else {
            unreachable!()
        };
        // (A shift by less than nothing, `x >> -((n & 15) + 32)`: the
        // machine takes the count's low bits, `32 - (n & 15)`; C says
        // nothing, and clang made of a string's hash 0. Change 1046,
        // `KIRE_NEGATIVE_SHIFT_COUNTS`.)
        if matches!(op, BinOp::Shl | BinOp::Shr | BinOp::Sar)
            && matches!(w, 4 | 8)
            && !self.ctx.arm32
            && !crate::switches::on("KIRE_NEGATIVE_SHIFT_COUNTS")
            && let Some(n) = count_in_range(b, 8 * u64::from(*w), self.ctx.compilable.get())
        {
            return self.expr_p(&Expr::Bin(*op, a.clone(), Box::new(n), *w));
        }
        if matches!(op, BinOp::Shl | BinOp::Shr | BinOp::Sar)
            && matches!(w, 4 | 8)
            && self.ctx.compilable.get()
            && !self.ctx.arm32
            && !crate::switches::on("KIRE_STEPPED_SHIFT_COUNTS")
            && let Some(n) = count_of_steps(b, 8 * u64::from(*w))
        {
            return self.expr_p(&Expr::Bin(*op, a.clone(), Box::new(n), *w));
        }
        // (A 32-bit constant made wider: the constant, `(uint64_t)n *
        // 0xd1b71759`, or C multiplies in 32 bits. BusyBox's
        // `smart_ulltoa5` by clang. Change 1041.)
        if let Expr::Zext(c, from, to) = &**b
            && let Expr::Const(v, _) = **c
        {
            let v = Expr::Const(crate::decompile::ir::mask(v, *from), *to);
            return self.expr_p(&Expr::Bin(*op, a.clone(), Box::new(v), *w));
        }
        // C that compiles: an integer operation on a value declared
        // floating point (a double's bits taken as an integer, MIPS
        // `mfc1`/`mfhc1`: `a1 >> 32`, "invalid operands to binary >>"):
        // on its bits. Change 601, `KIRE_FLOAT_BITS_OFF`. (In readable
        // text too: `(uint64_t)d7 >> 32` reads as the number converted,
        // SQLite's `avgFinalize` on 32-bit ARM. Change 717,
        // `KIRE_FLOAT_BITS_READABLE_OFF`.)
        if (self.ctx.compilable.get() || !crate::switches::on("KIRE_FLOAT_BITS_READABLE_OFF"))
            && !crate::switches::on("KIRE_FLOAT_BITS_OFF")
            && matches!(op, BinOp::Shl | BinOp::Shr | BinOp::Sar | BinOp::And | BinOp::Or | BinOp::Xor)
            && (self.floaty(a) || self.floaty(b))
        {
            let p = op.precedence();
            let bits = |x: &Expr| -> Option<String> {
                match self.declared_float(x) {
                    Some(4) => Some(format!("__f32_bits({})", self.expr(x, 0))),
                    Some(_) => Some(format!("__f64_bits({})", self.expr(x, 0))),
                    None => None,
                }
            };
            let side = |x: &Expr, q: u8| -> String {
                if let Some(t) = bits(x) {
                    return t;
                }
                // (Its low part: `(uint32_t)__f64_bits(f12)`.)
                if let Expr::Trunc(y, tw) = x
                    && let Some(t) = bits(y)
                {
                    return format!("(uint{}_t){t}", 8 * *tw as u32);
                }
                self.expr(x, q)
            };
            let text = format!("{} {} {}", side(a, p), op.symbol(), side(b, p + 1));
            let _ = w;
            return (text, p);
        }
        // A <ctype.h> test (`isalpha(c)`).
        if *op == BinOp::And
            && let Expr::Const(m, _) = **b
        {
            let mut x = &**a;
            while let Expr::Zext(y, ..) | Expr::Sext(y, ..) = x {
                x = y;
            }
            if let Some(t) = self.ctype_call(x, Some(m)) {
                return (t, 16);
            }
        }
        let p = op.precedence();
        if matches!(op, BinOp::Rol | BinOp::Ror) {
            // The bytes of a 16-bit value swapped (`rol ax, 8`).
            if *w == 2 && matches!(**b, Expr::Const(8, _)) {
                if self.rust_mode() {
                    let x = self.expr(a, 16);
                    let x = if x.contains(" as ") && !(x.starts_with('(') && x.ends_with(')')) {
                        format!("({x})")
                    } else {
                        x
                    };
                    return (format!("{x}.swap_bytes()"), 16);
                }
                return (format!("__builtin_bswap16({})", self.expr(a, 3)), 16);
            }
            // At the operation's width: a 64-bit rotate of a
            // narrower value brings in its upper bits.
            let f = match (*op == BinOp::Rol, *w) {
                (true, 8) => "__rol",
                (false, 8) => "__ror",
                (true, 4) => "__rol32",
                (false, 4) => "__ror32",
                (true, 2) => "__rol16",
                (false, 2) => "__ror16",
                (true, _) => "__rol8",
                (false, _) => "__ror8",
            };
            return (format!("{f}({}, {})", self.expr(a, 3), self.expr(b, 3)), 16);
        }
        // A small constant shifted in 64 bits (`1 << (size * 8 - 1)`):
        // C shifts in the left operand's type, an `int` for `1`.
        if *w == 8
            && matches!(op, BinOp::Shl)
            && let Expr::Const(v, _) = match &**a {
                Expr::Zext(x, ..) => &**x,
                x => x,
            }
            // (Or a negative one, `~((int64_t)-1 << bits)`, which had been
            // shifted in 32 bits: Redis's `checkUnsignedBitfieldOverflow`.
            // Change 1040, `KIRE_NEGATIVE_SHIFTED_IN_INT`.)
            && (*v <= i32::MAX as u64
                || (sign_extend(*v, 8) < 0
                    && sign_extend(*v, 8) >= i32::MIN as i64
                    && !crate::switches::on("KIRE_NEGATIVE_SHIFTED_IN_INT")))
        {
            let v = *v;
            let s = sign_extend(v, 8);
            let t = if s < 0 {
                if self.rust_mode() { format!("({s}_i64)") } else { format!("(int64_t){s}") }
            } else if self.ctx.compilable.get() || v == 1 {
                format!("(int64_t){v}")
            } else {
                constant(v, 8)
            };
            return (format!("{t} << {}", self.expr(b, p + 1)), p);
        }
        // Floating-point arithmetic with a constant's bits (from the
        // constant pool, `mulsd xmm0, [rip+...]`): the number.
        if matches!(op, BinOp::FAdd | BinOp::FSub | BinOp::FMul | BinOp::FDiv)
            && matches!(*w, 4 | 8)
            && [a, b].iter().any(|x| matches!(***x, Expr::Const(..)))
        {
            let side = |x: &Expr, q: u8| match *x {
                Expr::Const(v, _) => {
                    let f = if *w == 4 {
                        f32::from_bits(v as u32) as f64
                    } else {
                        f64::from_bits(v)
                    };
                    let t = if *w == 4 { single_text(f) } else { float_text(f) };
                    if t.starts_with('-') && q > 15 {
                        format!("({t})")
                    } else {
                        t
                    }
                }
                // (C that compiles: a whole vector there, on its low lane;
                // change 489.)
                _ => self
                    .ctx
                    .compilable
                    .get()
                    .then(|| self.low_lane(x, *w))
                    .flatten()
                    .unwrap_or_else(|| self.expr(x, q)),
            };
            return (
                format!("{} {} {}", side(a, p), op.symbol(), side(b, p + 1)),
                p,
            );
        }
        // a + -c reads better as a - c.
        // A 64-bit register whose variable is declared 32 bits wide, as the
        // processor zero-extended it.
        let narrow_var = |x: &Expr| -> bool {
            self.f.full == 8
                && !crate::switches::on("KIRE_NARROW_SUM_WIDEN_OFF")
                && match *x {
                    Expr::Loc(Loc::Reg(r)) => !self.vector(r) && self.declared_width(r, 0) == 4,
                    Expr::Loc(Loc::Web(r, n)) => !self.vector(r) && self.declared_width(r, n) == 4,
                    _ => false,
                }
        };
        // (Or in 8 or 16: `(uint64_t)edi - r9b`, not a difference in 32 bits
        // made wider with zeros. Lua's `block` by clang. Change 1040,
        // `KIRE_NARROW_LESS_BYTE_OFF`.)
        let smaller_var = |x: &Expr| -> bool {
            self.f.full == 8
                && !crate::switches::on("KIRE_NARROW_LESS_BYTE_OFF")
                && match *x {
                    Expr::Loc(Loc::Reg(r)) => !self.vector(r) && matches!(self.declared_width(r, 0), 1 | 2),
                    Expr::Loc(Loc::Web(r, n)) => !self.vector(r) && matches!(self.declared_width(r, n), 1 | 2),
                    _ => false,
                }
        };
        if *op == BinOp::Add
            && let Expr::Const(v, cw) = **b
        {
            let s = sign_extend(v, cw);
            if s < 0 && s > -0x10000 {
                let left = self.expr(a, p);
                let left = if at_address(a)
                    && left.starts_with('&')
                {
                    format!("(char*){left}")
                } else {
                    left
                };
                // (As a sum with any other constant, change 972: clang
                // SQLite's `writeJournalHdr` clears `(uint64_t)(uint32_t)r12d
                // - 28` bytes. Change 973.)
                let wide = if *w == 8 && narrow_var(a) { "(uint64_t)" } else { "" };
                return (format!("{wide}{left} - {}", -s), p);
            }
        }
        // (In 64 bits too, where that is the shorter number: `t +
        // 0xfe624e212ac18000` is unsigned in C and so is its division by
        // 10,000,000, MSVC's `time` for a year before 1601's end; and the
        // years between Windows' epoch and Unix's are `0x19db1ded53e8000`.
        // Change 1047, `KIRE_NEGATIVE_HEX64`.)
        if *w == 8
            && matches!(op, BinOp::Add)
            && let Expr::Const(v, 8) = **b
            && let n = sign_extend(v, 8).unsigned_abs()
            && sign_extend(v, 8) < 0
            && n < 1 << 60
            && !matches!(**a, Expr::Global(_) | Expr::StackAddr(_))
            && !self.rust_mode()
            && !self.go_mode()
            && !crate::switches::on("KIRE_NEGATIVE_HEX64")
        {
            let wide = if narrow_var(a) { "(uint64_t)" } else { "" };
            return (format!("{wide}{} - {}", self.expr(a, p), constant(n, 8)), p);
        }
        // 32-bit arithmetic with a negative constant: the negative
        // number (`-1001000 - idx`): `0xfff0b9d8` is an `unsigned`
        // in C, which would make the arithmetic, and a comparison
        // of its result, unsigned.
        if *w == 4 && matches!(op, BinOp::Add | BinOp::Sub) {
            let neg = |e: &Expr| match *e {
                Expr::Const(v, 4) => {
                    let n = sign_extend(v, 4);
                    (n < 0 && n > i32::MIN as i64).then_some(n)
                }
                _ => None,
            };
            if let Some(n) = neg(a) {
                return (format!("{n} {} {}", op.symbol(), self.expr(b, p + 1)), p);
            }
            if let Some(n) = neg(b) {
                let o = if *op == BinOp::Add { "-" } else { "+" };
                return (format!("{} {o} {}", self.expr(a, p), -n), p);
            }
        }
        // (Two unsigned bytes: C divides them as `int`s neither of which is
        // negative, `a / b`, not `(uint32_t)(uint32_t)a / (uint32_t)b`.
        // Change 1050, `KIRE_BYTES_DIVIDED_CAST`.)
        if let (BinOp::UDiv | BinOp::URem, Expr::Zext(x, 1 | 2, _), Expr::Zext(y, 1 | 2, _)) = (op, &**a, &**b)
            && !self.ctx.rust
            && matches!((&**x, &**y), (Expr::Param(..), Expr::Param(..)))
            && self.declared_signed(x) == Some(false)
            && self.declared_signed(y) == Some(false)
            && !crate::switches::on("KIRE_BYTES_DIVIDED_CAST")
        {
            let p = op.precedence();
            return (format!("{} {} {}", self.expr(x, p), op.symbol(), self.expr(y, p + 1)), p);
        }
        let (ta, qa) = self.expr_p(a);
        // (An arithmetic shift of what C takes for unsigned, a sum
        // with a `(uint64_t)` term: a logical one, a negative
        // difference shifted into a huge count; the stripped Lua's
        // `lua_settop`.)
        let unsigned_left = || {
            self.sign_of(a, &ta) == Some(false)
                || self.declared_signed(a) == Some(false)
                || (!a.is_simple() && ta.contains("(uint"))
                || (!a.is_simple() && self.unsigned_arith(a, *w))
        };
        let left = if let (true, Expr::Const(k, _)) = (
            matches!(op, BinOp::Shr | BinOp::UDiv | BinOp::URem) && ta.starts_with('-'),
            &**a,
        ) {
            // (A constant divided unsigned: not `-32 / n`, a signed
            // division in C; `0xffffffe0 / n`.)
            let m = if *w >= 8 {
                u64::MAX
            } else {
                (1u64 << (8 * *w)) - 1
            };
            format!("{:#x}", *k & m)
        } else if matches!((op, &**a), (BinOp::UDiv | BinOp::URem, Expr::Const(k, kw)) if sign_extend(*k, *kw) >= 0)
            && *w >= 4
            && (self.declared_signed(b) == Some(true) || self.sign_of(b, &self.expr(b, 15)) == Some(true))
            && !crate::switches::on("KIRE_CONST_DIVIDED_SIGNED")
        {
            // (Any other constant: C divides it signed by what is signed,
            // `0x7fffffffffffffff / count` with a `count` read as a number
            // of its own. FreeType's `FT_QREALLOC`. Change 1027.)
            format!("({}){ta}", int_type(*w, false))
        } else if matches!(op, BinOp::Shr | BinOp::UDiv | BinOp::URem)
            && (!a.is_simple()
                || self.declared_signed(a) == Some(true)
                // (A parameter declared signed: `(uint32_t)n >> 31`.)
                || self.sign_of(a, &ta) == Some(true))
            // (A variable declared unsigned, as its uses voted (518):
            // already, `ecx >> 16`, not `(uint32_t)ecx >> 16`. Change 532,
            // `KIRE_UNSIGNED_SHIFT_CAST`.)
            && !(self.declared_unsigned_var(a, *w) && !crate::switches::on("KIRE_UNSIGNED_SHIFT_CAST"))
            && !self.plain_unsigned(a, *w, &ta)
        {
            let t = if qa < 15 { format!("({ta})") } else { ta };
            // (An integer register's low part, `(int32_t)r11`: the cast
            // to unsigned at its width alone, `(uint32_t)r11 >> 16`, not
            // `(uint32_t)(int32_t)r11 >> 16`; the same bits. Change 569,
            // `KIRE_SHIFT_DOUBLE_CAST`.)
            let low = matches!(&**a, Expr::Trunc(x, tw) if tw == w
                && matches!(&**x, Expr::Loc(Loc::Reg(r) | Loc::Web(r, _)) if !self.vector(*r)));
            let signed = format!("({})", int_type(*w, true));
            let t = match t.strip_prefix(&signed) {
                Some(rest) if low && !crate::switches::on("KIRE_SHIFT_DOUBLE_CAST") => rest.to_string(),
                _ => t,
            };
            self.cast_str(&int_type(*w, false), &t, qa.max(15)).0
        } else if matches!(op, BinOp::Sar | BinOp::SDiv | BinOp::SRem)
            && ((self.sign_of(a, &ta) != Some(true) && unsigned_left())
                // (Narrow arithmetic shifted with its sign: C does
                // the arithmetic in `int`, where `al + al` doesn't
                // wrap to negative; `(int8_t)(al + al) >> 7`.)
                || (*w < 4
                    && !a.is_simple()
                    && !matches!(**a, Expr::Load(..))
                    // (Not already a cast to it, as a whole: not
                    // `(int8_t)x + (int8_t)x`, a sum in `int`.)
                    && !(qa >= 14 && ta.starts_with(&format!("({})", int_type(*w, true))))))
        {
            self.cast_str(&int_type(*w, true), &ta, qa).0
        } else if (*op == BinOp::Shl
            || *op == BinOp::Mul
            || (matches!(op, BinOp::Add | BinOp::Sub)
                && (matches!(**b, Expr::Const(..)) || narrow_var(b) || (narrow_var(a) && smaller_var(b)))))
            && *w == 8
            // (A comparison isn't cast by its own left side: `((uint64_t)a <
            // (uint64_t)b) << 32` is an `int` shifted by 32; clang
            // OpenSSL's `bn_sqr_comba8` lost its carries. Change 972,
            // `KIRE_NARROW_SUM_WIDEN_OFF`.)
            && (!(ta.starts_with("(uint64_t)") || ta.starts_with("(int64_t)"))
                || (qa < 14
                    && matches!(&**a, Expr::Zext(x, ..) if x.is_condition())
                    && !crate::switches::on("KIRE_NARROW_SUM_WIDEN_OFF")))
            && (matches!(**a, Expr::Zext(_, f, 8) if f < 8)
                || ["(uint32_t)", "(uint16_t)", "(uint8_t)"]
                    .iter()
                    .any(|c| ta.starts_with(c) && qa >= 14)
                // (A variable declared narrower, the processor's
                // zero-extended register: `lea rax, [rax+rax*2]` of a
                // 32-bit `eax` is `(uint64_t)eax * 2` in the sum, not
                // `eax * 2`, which multiplies in 32 bits: xz's
                // `lzma_lzma2_block_size`. Change 859,
                // `KIRE_NARROW_VAR_WIDEN_OFF`.)
                || (!crate::switches::on("KIRE_NARROW_VAR_WIDEN_OFF")
                    && self.f.full == 8
                    && !self.ptr_like(a)
                    && !self.c_type(a).is_some_and(|t| t.kind == crate::decompile::proto::TKind::Pointer)
                    && ({
                        // (Only where C's arithmetic in 32 bits can overflow:
                        // not `dl * 2` of an 8-bit `dl`, nor a product with a
                        // 64-bit variable, which C widens anyway.)
                        let var_width = |x: &Expr| match *x {
                            Expr::Loc(Loc::Reg(r)) if !self.vector(r) => Some(self.declared_width(r, 0)),
                            Expr::Loc(Loc::Web(r, n)) if !self.vector(r) => Some(self.declared_width(r, n)),
                            // (A parameter: `(long)a << 48` of an `int a`
                            // was `a << 48`, nothing in C. Change 1003,
                            // `KIRE_NARROW_PARAM_SHIFT`.)
                            Expr::Param(_, pw) if !crate::switches::on("KIRE_NARROW_PARAM_SHIFT") => Some(pw),
                            _ => None,
                        };
                        // (Or such a variable masked by a constant of 32
                        // bits, which C still computes in 32: `ubfiz x2, x8,
                        // #4, #32` of a 32-bit `w8` read 64 bits wide
                        // elsewhere, `(w8 & 0xffffffff) << 4`; FreeBSD
                        // AArch64 Lua's `luaH_free`. Item 7,
                        // `KIRE_MASKED_VAR_WIDEN_OFF`.)
                        let width_of = |x: &Expr| match x {
                            Expr::Bin(BinOp::And | BinOp::Or | BinOp::Xor, v, c, _)
                                if !crate::switches::on("KIRE_MASKED_VAR_WIDEN_OFF")
                                    && matches!(**c, Expr::Const(k, _) if k <= 0xffff_ffff) =>
                            {
                                var_width(v)
                            }
                            _ => var_width(x),
                        };
                        match width_of(a) {
                            Some(dw) if dw < 8 => {
                                let bits = 8 * u32::from(dw);
                                match (op, &**b) {
                                    (BinOp::Shl, Expr::Const(k, _)) => bits + (*k as u32) > 31,
                                    // (By a variable number of bits: `X[i / 8] |=
                                    // (uint64_t)in[i] << (i % 8 * 8)` was `al << n`,
                                    // in 32 bits, at Mbed TLS's big numbers and
                                    // SHA-3. Change 1082, `KIRE_VARIABLE_SHIFT_NARROW`.)
                                    (BinOp::Shl, k) if !crate::switches::on("KIRE_VARIABLE_SHIFT_NARROW") => {
                                        let most = match k {
                                            Expr::Bin(BinOp::And, _, m, _) if let Expr::Const(m, _) = **m => m.min(63) as u32,
                                            _ => 63,
                                        };
                                        bits + most > 31
                                    }
                                    (BinOp::Mul, Expr::Const(c, _)) => bits + (64 - c.leading_zeros()) > 31,
                                    (BinOp::Mul, y) => width_of(y).is_some_and(|v| v < 8),
                                    (BinOp::Add | BinOp::Sub, _) => dw == 4,
                                    _ => false,
                                }
                            }
                            _ => false,
                        }
                    })))
        {
            // A narrower value the processor zero-extended, shifted
            // (multiplied, added to) in 64 bits: widened first
            // (`(uint64_t)(uint32_t)n << 3`; `(uint32_t)n << 3`
            // shifts in 32 bits, `(uint32_t)n * 0xcccccccd`
            // multiplies in 32: BusyBox's `smart_ulltoa5`).
            let t = if qa < 15 { format!("({ta})") } else { ta };
            format!("(uint64_t){t}")
        } else if qa < p {
            format!("({ta})")
        } else {
            ta
        };
        // `&g + n` would step by g's size: bytes.
        let left = if matches!(op, BinOp::Add | BinOp::Sub)
            && at_address(a)
            && left.starts_with('&')
        {
            if self.go_mode() {
                format!("(*byte)({left})")
            } else {
                format!("(char*){left}")
            }
        } else {
            left
        };
        let mut right = self.expr(b, p + 1);
        // Bits of a value widened with zeros: those it has, `(uint64_t)x &
        // 0xffff0000`, not `& 0xffffffffffff0000`. Change 1049,
        // `KIRE_MASK_ABOVE_VALUE`.
        if *op == BinOp::And
            && *w == 8
            && let (Expr::Zext(_, f @ (1 | 2 | 4), _), Expr::Const(m, _)) = (&**a, &**b)
            && mask(*m, *f) != *m
            && !crate::switches::on("KIRE_MASK_ABOVE_VALUE")
        {
            right = constant(mask(*m, *f), 8);
        }
        // `64 - (uint32_t)ebp` in 64 bits: C subtracts in 32, the constant
        // an `int` (clang OpenSSL's `RIPEMD160_Update`). Change 972.
        if *w == 8
            && matches!(op, BinOp::Add | BinOp::Sub | BinOp::Mul)
            && matches!(**a, Expr::Const(v, _) if v <= u64::from(u32::MAX) || v >= (i32::MIN as i64) as u64)
            && narrow_var(b)
        {
            right = format!("(uint64_t){}", self.expr(b, 15));
        }
        // `n + &g` too: the address on the right (`lea -0x170(,%rdx,8),
        // %rsi; add %rbp,%rsi` with a frame pointer, FreeBSD's SQLite's
        // `rowSetEntrySort`: `edx * 8 - 368 + &var_8` had stepped by 8s).
        // Change 867, `KIRE_ADDR_RIGHT_BYTES_OFF`.
        // (Not a byte's address, `x + &buf[24]`: bytes already.)
        let bytes = |e: &Expr| match e {
            Expr::StackAddr(o) => crate::decompile::typing::stack_addr(self, *o)
                .is_some_and(|p| p.ty.size == 1 && p.ty.kind != crate::decompile::proto::TKind::Aggregate),
            _ => false,
        };
        if *op == BinOp::Add
            && at_address(b)
            && right.starts_with('&')
            && !bytes(b)
            && !crate::switches::on("KIRE_ADDR_RIGHT_BYTES_OFF")
        {
            right = if self.go_mode() {
                format!("(*byte)({right})")
            } else {
                format!("(char*){right}")
            };
        }
        // (A signed division's divisor C takes for unsigned, `(uint64_t)lo
        // | (uint64_t)hi << 32`: signed too, else C divides unsigned;
        // MSVC's `__allrem` named by its code, 439.)
        if matches!(op, BinOp::SDiv | BinOp::SRem)
            && !crate::switches::on("KIRE_SIGNED_DIVISOR_OFF")
            && (self.sign_of(b, &right) == Some(false)
                || self.declared_signed(b) == Some(false)
                || (!b.is_simple() && right.contains("(uint")))
        {
            right = format!("({})({})", int_type(*w, true), self.expr(b, 0));
        }
        let mut left = left;
        // Floating-point arithmetic on a parameter typed as an integer by
        // its other uses (32-bit x86's `fld qword [esp+N]; fadd qword
        // [esp+M]`, Lua's `numarith`): its bits as the float, not the
        // number converted (`a3 + a4` had added two integers). Since
        // change 439; `KIRE_FLOAT_OP_PARAM_BITS_OFF`.
        if matches!(op, BinOp::FAdd | BinOp::FSub | BinOp::FMul | BinOp::FDiv)
            && matches!(*w, 4 | 8)
            && !crate::switches::on("KIRE_FLOAT_OP_PARAM_BITS_OFF")
        {
            let bits = |x: &Expr| -> Option<String> {
                match x {
                    Expr::Param(i, pw) if *pw == *w && !self.param_is_float(*i) => {
                        Some(self.expr(&Expr::Bits(Box::new(x.clone()), *w, true), 16))
                    }
                    _ => None,
                }
            };
            if let Some(t) = bits(a) {
                left = t;
            }
            if let Some(t) = bits(b) {
                right = t;
            }
        }
        // C that compiles: a scalar float operation on what is a
        // whole vector (an intrinsic's result): on its low lane.
        if self.ctx.compilable.get()
            && matches!(op, BinOp::FAdd | BinOp::FSub | BinOp::FMul | BinOp::FDiv)
            && matches!(*w, 4 | 8)
        {
            if let Some(t) = self.low_lane(a, *w) {
                left = t;
            }
            if let Some(t) = self.low_lane(b, *w) {
                right = t;
            }
        }
        // C that compiles: a division by a constant zero (MSVC's C2124,
        // even for floating point: the run-time's `1.0 / 0.0` for
        // HUGE_VAL) as the product with infinity, the same value for
        // every dividend (change 467; `KIRE_FDIV_ZERO_AS_WRITTEN`).
        if self.ctx.compilable.get()
            && *op == BinOp::FDiv
            && let Expr::FConst(z, _) = &**b
            && *z == 0.0
            && !crate::switches::on("KIRE_FDIV_ZERO_AS_WRITTEN")
        {
            let sign = if z.is_sign_negative() { "-" } else { "" };
            return (format!("{left} * {sign}__builtin_inf()"), p);
        }
        // C that compiles: pointers in arithmetic C doesn't do on
        // them (two added, multiplied, shifted) as numbers.
        if self.ctx.compilable.get() {
            // (Or printed as one, `(char*)&sub_410ac + 174 + r3 | 1`, a
            // Thumb address made: change 626, `KIRE_PTR_TEXT_OPS_OFF`. A
            // number taken for one is only cast to a number.)
            let by_text = |t: &str| ptr_text(t) && !crate::switches::on("KIRE_PTR_TEXT_OPS_OFF");
            let pa = self.ptr_like(a) || left.starts_with('&') || left.starts_with('"') || (arith_op(*op) && by_text(&left));
            let pb = self.ptr_like(b) || right.starts_with('&') || right.starts_with('"') || (arith_op(*op) && by_text(&right));
            let both = pa && pb;
            let arith = !matches!(op, BinOp::Add | BinOp::Sub);
            // (As unsigned numbers for an unsigned operation: a pointer's
            // remainder by `__aeabi_uidivmod`, Lua's `hashpointer` in
            // Thumb `mainpositionTV`, was signed, wrong above 2 GB.
            // Change 620, `KIRE_PTR_UNSIGNED_OPS_SIGNED`.)
            let cast = if matches!(op, BinOp::UDiv | BinOp::URem | BinOp::Shr)
                && !crate::switches::on("KIRE_PTR_UNSIGNED_OPS_SIGNED")
            {
                "(uintptr_t)"
            } else {
                "(intptr_t)"
            };
            if (arith || both) && pb {
                right = format!("{cast}{}", self.expr(b, 15));
            }
            if (arith || (both && *op == BinOp::Sub)) && pa {
                left = format!("{cast}({})", self.expr(a, 0));
            }
        }
        if self.rust_mode()
            && *op == BinOp::Xor
            && let Expr::Const(v, cw) = **b
            && let Some(note) = ascii_const_note(v, cw, left.contains(".swap_bytes()"))
        {
            right.push_str(&note);
        }
        (format!("{left} {} {right}", op.symbol()), p)
    }

    /// An expression cast to a pointer (a function's, to call through):
    /// C that compiles takes no float there, so one declared floating
    /// point goes by its bits (a stack slot taken for a `float`, a pointer
    /// copied through a VFP register: ARM glibc's `_dl_mcount_wrapper`
    /// callers, "cannot convert to a pointer type"). Change 625.
    pub(super) fn ptr_operand(&self, e: &Expr) -> String {
        if self.ctx.compilable.get()
            && !crate::switches::on("KIRE_FLOAT_BITS_OFF")
            && let Some(n) = self.declared_float(e)
        {
            return format!("(uintptr_t)__f{}_bits({})", 8 * n as u32, self.expr(e, 0));
        }
        self.expr(e, 15)
    }

    /// A 4- or 8-byte value C doesn't take for floating point (for
    /// `__builtin_isunordered`'s arguments).
    fn not_float(&self, x: &Expr) -> bool {
        matches!(crate::decompile::simplify::width(x), 4 | 8)
            && self.declared_float(x).is_none()
            && !matches!(x, Expr::FConst(..) | Expr::Bits(_, _, true))
            && !x.is_float()
            && self.c_type(x).is_none_or(|t| t.kind != crate::decompile::proto::TKind::Float)
    }

    /// The bit field that `n` bits from bit `at` of the `w` bytes at `a`
    /// are, exactly: `data->set.verbose` for `*(int8_t*)((char*)data +
    /// 2605) & 16`. Little-endian. Change 980, `KIRE_BIT_FIELDS_OFF`.
    pub(super) fn bit_member(&self, a: &Expr, at: u32, n: u32, w: u8) -> Option<String> {
        self.bit_member_at(a, at, n, w)
    }

    /// The integer member of a struct that the `w` bytes at `a` are part
    /// of, how many bits up in it they are, and its bytes. Change 1041,
    /// `KIRE_FLAG_BYTES_KEPT`.
    pub(super) fn wider_member(&self, a: &Expr, w: u8) -> Option<(String, u32, u8)> {
        use crate::decompile::proto::TKind;
        if w >= 8
            || self.ctx.is_big_endian()
            || self.rust_mode()
            || self.go_mode()
            || crate::switches::on("KIRE_FLAG_BYTES_KEPT")
        {
            return None;
        }
        let (base, off) = match a {
            Expr::Bin(BinOp::Add, b, c, bw) if let Expr::Const(c, cw) = **c => ((**b).clone(), Some((sign_extend(c, cw), *bw))),
            Expr::Global(g) => (Expr::Global(*g), None),
            Expr::Loc(_) | Expr::Param(..) | Expr::Load(..) => (a.clone(), Some((0, self.f.full))),
            _ => return None,
        };
        // (A member of its own there: as it is.)
        if crate::decompile::typing::access(self, a, w, false).is_some() {
            return None;
        }
        // (Of what a union without a name is pointed to, declared `void*`:
        // `r15[-5] & 0x80000000000` is no C; MSVC SQLite's `fixSelectCb`.
        // Change 1047.)
        if self.void_pointer(&base) {
            return None;
        }
        for k in 0..8i64 {
            let there = match (&base, off) {
                (Expr::Global(g), None) => Expr::Global(g.checked_sub(k as u64)?),
                (_, Some((0, _))) if k == 0 => base.clone(),
                (_, Some((c, _))) if c == k => base.clone(),
                (_, Some((c, bw))) => Expr::Bin(BinOp::Add, Box::new(base.clone()), Box::new(Expr::c((c - k) as u64, bw)), bw),
                _ => return None,
            };
            for mw in [2u8, 4, 8] {
                if mw > w
                    && k + i64::from(w) <= i64::from(mw)
                    && let Some(p) = crate::decompile::typing::access(self, &there, mw, false)
                    && matches!(p.ty.kind, TKind::Int | TKind::Uint)
                    && p.ty.size == u32::from(mw)
                    && !p.segs.is_empty()
                {
                    let t = self.path(&p);
                    if t.contains("*(") || t.contains(".f") && t.contains("->f_") {
                        return None;
                    }
                    return Some((t, 8 * k as u32, mw));
                }
            }
        }
        None
    }

    fn bit_member_at(&self, a: &Expr, at: u32, n: u32, w: u8) -> Option<String> {
        if n == 0
            || at + n > 8 * u32::from(w)
            || self.ctx.is_big_endian()
            || crate::switches::on("KIRE_BIT_FIELDS_OFF")
        {
            return None;
        }
        let k = i64::from(at / 8);
        let there = match a {
            a if k == 0 => a.clone(),
            Expr::StackAddr(o) => Expr::StackAddr(o + k),
            Expr::Global(g) => Expr::Global(g + k as u64),
            Expr::Bin(BinOp::Add, b, c, bw) if let Expr::Const(c, cw) = **c => {
                let c = sign_extend(c, cw) + k;
                Expr::Bin(BinOp::Add, b.clone(), Box::new(Expr::c(c as u64, cw)), *bw)
            }
            a => Expr::Bin(BinOp::Add, Box::new(a.clone()), Box::new(Expr::c(k as u64, self.f.full)), self.f.full),
        };
        let p = crate::decompile::typing::bit_access(self, &there, at % 8, n)?;
        Some(self.path(&p))
    }

    /// The bits `m` leaves of what `e` loads: the address, the first bit,
    /// how many, the bytes loaded; and whether they are moved down to the
    /// first.
    fn loaded_bits<'e>(&self, e: &'e Expr) -> Option<(&'e Expr, u32, u32, u8, bool)> {
        let Expr::Bin(BinOp::And, x, m, _) = e else { return None };
        let Expr::Const(m, _) = **m else { return None };
        // (Under the widenings, and the bits none of them cuts off.)
        fn bare(mut e: &Expr) -> (&Expr, u32) {
            let mut kept = 64;
            while let Expr::Zext(x, w, _) | Expr::Sext(x, w, _) | Expr::Trunc(x, w) = e {
                kept = kept.min(8 * u32::from(*w));
                e = x;
            }
            (e, kept)
        }
        let (at, n) = (m.trailing_zeros(), m.count_ones());
        if m == 0 || n > 32 || m >> at != u64::MAX >> (64 - n) {
            return None;
        }
        let (x, kept) = bare(x);
        if at + n > kept {
            return None;
        }
        match x {
            Expr::Load(a, w, false) => {
                (at + n <= 8 * u32::from(*w)).then_some((&**a, at, n, *w, at == 0))
            }
            Expr::Bin(BinOp::Shr, x, k, _) if at == 0 => {
                let (Expr::Const(k, _), (Expr::Load(a, w, false), kept)) = (&**k, bare(x)) else {
                    return None;
                };
                let k = u32::try_from(*k).ok().filter(|k| *k < 64)?;
                (k + n <= kept.min(8 * u32::from(*w))).then_some((&**a, k, n, *w, true))
            }
            _ => None,
        }
    }

    /// The bit fields that `mask` of the `w` bytes at `a` is, all of each
    /// and several of them: the names, the first bit and how many. A
    /// compiler tests `a.x || a.y` so. Change 984, `KIRE_BIT_FIELD_LISTS_OFF`.
    pub(super) fn bit_members(&self, a: &Expr, mask: u64, w: u8) -> Option<Vec<(String, u32, u32)>> {
        if w > 8 || crate::switches::on("KIRE_BIT_FIELD_LISTS_OFF") {
            return None;
        }
        let mut left = mask;
        let mut out = Vec::new();
        while left != 0 {
            let at = left.trailing_zeros();
            let run = (left >> at).trailing_ones().min(32);
            let (t, n) = (1..=run).rev().find_map(|n| Some((self.bit_member(a, at, n, w)?, n)))?;
            out.push((t, at, n));
            left &= !((u64::MAX >> (64 - n)) << at);
            if out.len() > 4 {
                return None;
            }
        }
        (out.len() > 1).then_some(out)
    }

    /// Several bit fields tested at once: `(*(int32_t*)&d->state & 0x22008)
    /// != 0x20008` as what is said of each.
    fn bit_list_test(&self, eq: bool, a: &Expr, v: u64) -> Option<(String, u8)> {
        let Expr::Bin(BinOp::And, x, m, _) = a else { return None };
        let Expr::Const(m, _) = **m else { return None };
        let mut x = &**x;
        let mut kept = 64;
        while let Expr::Zext(y, w, _) | Expr::Sext(y, w, _) | Expr::Trunc(y, w) = x {
            kept = kept.min(8 * u32::from(*w));
            x = y;
        }
        let Expr::Load(p, w, false) = x else { return None };
        if m == 0 || v & !m != 0 || 64 - m.leading_zeros() > kept.min(8 * u32::from(*w)) {
            return None;
        }
        let parts: Vec<String> = self
            .bit_members(p, m, *w)?
            .into_iter()
            .map(|(t, at, n)| {
                let f = (v >> at) & (u64::MAX >> (64 - n));
                match n {
                    1 if (f == 1) == eq => t,
                    1 => format!("!{t}"),
                    _ => format!("{t} {} {f}", if eq { "==" } else { "!=" }),
                }
            })
            .collect();
        Some(if eq { (parts.join(" && "), 5) } else { (parts.join(" || "), 4) })
    }

    /// `loaded_bits` as the bit field they are, where its value is the
    /// expression's; moved down after the mask, or without one, too.
    fn bit_value(&self, e: &Expr) -> Option<String> {
        if let Expr::Bin(BinOp::Shr, x, k, sw) = e {
            let Expr::Const(k, _) = **k else { return None };
            if let Some((a, at, n, w, down)) = self.loaded_bits(x) {
                return (!down && u64::from(at) == k && matches!(**x, Expr::Bin(..)) && at > 0 && at + n <= 8 * u32::from(*sw))
                    .then(|| self.bit_member(a, at, n, w))?;
            }
            let mut x = &**x;
            let mut top = 8 * u32::from(*sw);
            while let Expr::Zext(y, w, _) = x {
                top = top.min(8 * u32::from(*w));
                x = y;
            }
            let Expr::Load(a, w, false) = x else { return None };
            let bits = 8 * u32::from(*w);
            return (bits <= top && k > 0 && k < u64::from(bits)).then(|| self.bit_member(a, k as u32, bits - k as u32, *w))?;
        }
        let (a, at, n, w, down) = self.loaded_bits(e)?;
        if !down {
            return None;
        }
        self.bit_member(a, at, n, w)
    }

    /// A comparison, with its operands' signedness and types.
    fn cmp_p(&self, e: &Expr) -> (String, u8) {
        let Expr::Cmp(op, a, b, w) = e else {
            unreachable!()
        };
        // (A flag tested: `data->set.verbose`, `!conn->bits.close`.)
        if matches!(op, CmpOp::Eq | CmpOp::Ne)
            && matches!(**b, Expr::Const(0, _))
            && let Some((x, at, n, xw, _)) = self.loaded_bits(a)
            && let Some(t) = self.bit_member(x, at, n, xw)
        {
            return match (op, n) {
                (CmpOp::Ne, 1) => (t, 16),
                (CmpOp::Eq, 1) => (format!("!{t}"), 15),
                (op, _) => (format!("{t} {} 0", if *op == CmpOp::Eq { "==" } else { "!=" }), 9),
            };
        }
        if matches!(op, CmpOp::Eq | CmpOp::Ne)
            && let Expr::Const(v, _) = **b
            && v != 0
            && let Some((x, at, n, xw, false)) = self.loaded_bits(a)
            && v & !((u64::MAX >> (64 - n)) << at) == 0
            && let Some(t) = self.bit_member(x, at, n, xw)
        {
            return match (op, n) {
                (CmpOp::Eq, 1) => (t, 16),
                (_, 1) => (format!("!{t}"), 15),
                (op, _) => (format!("{t} {} {}", if *op == CmpOp::Eq { "==" } else { "!=" }, v >> at), 9),
            };
        }
        if matches!(op, CmpOp::Eq | CmpOp::Ne)
            && let Expr::Const(v, _) = **b
            && let Some(t) = self.bit_list_test(*op == CmpOp::Eq, a, v)
        {
            return t;
        }
        let p = if matches!(op, CmpOp::Eq | CmpOp::Ne) {
            9
        } else {
            10
        };
        // (Two pointers to one type: C compares them as the addresses they
        // are, `cur < limit`, not `(uint64_t)cur < (uint64_t)limit`. Not a
        // sum, which a compiler takes not to wrap. Change 1030,
        // `KIRE_POINTER_CMP_CASTS`.)
        if op.unsigned()
            && u32::from(*w) == self.ctx.ptr
            && [a, b].iter().all(|e| matches!(***e, Expr::Loc(_) | Expr::Param(..) | Expr::Load(..)))
            && !self.rust_mode()
            && !self.go_mode()
            && !crate::switches::on("KIRE_POINTER_CMP_CASTS")
            && let Some(ta) = self.c_type(a)
            && let Some(tb) = self.c_type(b)
            && ta.kind == crate::decompile::proto::TKind::Pointer
            && ta.pointee.is_some()
            && ta.text.trim_start_matches("const ") == tb.text.trim_start_matches("const ")
        {
            return (format!("{} {} {}", self.expr(a, p + 1), op.symbol(), self.expr(b, p + 1)), p);
        }
        // (A flag in one byte of a wider member, `test byte [rbx+9], 4`: in
        // the member, `(c->flags & 0x400) == 0`. Change 1041.)
        if matches!(op, CmpOp::Eq | CmpOp::Ne)
            && let Expr::Const(v, _) = **b
            && let Some((x, m, xw)) = masked_load(a)
            && (v == 0 || v == m)
            && let Some((t, shift, _)) = self.wider_member(x, xw)
        {
            let set = constant(m << shift, 8);
            let v = if v == 0 { "0".to_string() } else { set.clone() };
            return (format!("({t} & {set}) {} {v}", op.symbol()), p);
        }
        // (A flag that is the sign bit of the bytes: `test al, al; js`.)
        if matches!(op, CmpOp::Lt | CmpOp::Ge)
            && matches!(**b, Expr::Const(0, _))
            && let Expr::Load(x, xw, false) = &**a
            && xw == w
            && let Some(t) = self.bit_member(x, 8 * u32::from(*xw) - 1, 1, *xw)
        {
            return if *op == CmpOp::Lt { (t, 16) } else { (format!("!{t}"), 15) };
        }
        // Each operand printed once (a cast reuses the text: printing
        // again would be exponential in nested comparisons).
        let wrap = |(t, q): &(String, u8), ctx: u8| {
            if *q < ctx {
                format!("({t})")
            } else {
                t.clone()
            }
        };
        // The end of a stack array compared with (a pointer walking
        // it): from the array, not the next variable's address.
        let end_of = |e: &Expr| -> Option<(String, u8)> {
            let Expr::StackAddr(o) = e else { return None };
            if !self.walked_ends.contains(o) {
                return None;
            }
            let (start, t) = self.stack_vars.range(..*o).next_back()?;
            (start + t.size as i64 == *o && t.text.ends_with(']')).then(|| {
                (
                    format!(
                        "{} + {}",
                        self.slot_name(*start),
                        t.size / t.pointee.as_ref().map_or(1, |p| p.size.max(1))
                    ),
                    BinOp::Add.precedence(),
                )
            })
        };
        let (mut ea, mut eb) = (
            end_of(a).unwrap_or_else(|| self.expr_p(a)),
            end_of(b).unwrap_or_else(|| self.expr_p(b)),
        );
        // C that compiles: a float compared with a vector (an
        // intrinsic's result): its low lane.
        if self.ctx.compilable.get() && matches!(*w, 4 | 8) {
            let (la, lb) = (self.low_lane(a, *w), self.low_lane(b, *w));
            // (Both vectors: C compares neither; their low lanes.)
            {
                if let Some(t) = la {
                    ea = (t, 16);
                }
                if let Some(t) = lb {
                    eb = (t, 16);
                }
            }
        }
        // C that compiles a function alone: a call nothing says the result
        // of, compared at fewer bytes than the 64 it is declared to give
        // (`int64_t f();`): at the compare's width, `(int32_t)sub_441ad4(...) > 1`,
        // not edx too (MSVC x86 Lua's `GetLocaleNameFromDefault`). Change
        // 529, `KIRE_CMP_CALL_WIDTH_OFF`.
        if (self.ctx.compilable.get() || crate::switches::on("KIRE_RECOMPILE_READABLE"))
            && self.ctx.alone.get()
            && *w < 8
            && !crate::switches::on("KIRE_CMP_CALL_WIDTH_OFF")
        {
            let undeclared = |e: &Expr| match e {
                Expr::Call(c, _) => {
                    self.ctx.callee_proto(c).is_none()
                        && !matches!(&**c, Callee::Named(n) if n.starts_with("_mm_") || n.starts_with("__"))
                        && !matches!(&**c, Callee::Ptr(x) if self.fn_ptr_text(x).is_some())
                }
                _ => false,
            };
            if undeclared(a) {
                ea = (format!("({}){}", int_type(*w, true), wrap(&ea, 15)), 15);
            }
            if undeclared(b) {
                eb = (format!("({}){}", int_type(*w, true), wrap(&eb, 15)), 15);
            }
        }
        let mut left = wrap(&ea, p);
        let mut right = wrap(&eb, p + 1);
        // What a library function returned (or errno) compared with
        // one of its constants: by name (`errno == EINTR`).
        if matches!(op, CmpOp::Eq | CmpOp::Ne)
            && !self.ctx.compilable.get()
            && let Expr::Const(v, cw) = **b
            && let Some(src) = self.value_source(a, 0)
            && let Some(t) = crate::decompile::consts::symbolic_ret(&src, v, cw, self.ctx.platform)
        {
            return (format!("{left} {} {t}", op.symbol()), p);
        }
        // A variable a library function wrote through a pointer to it,
        // compared with one of its constants: by name (`code ==
        // STILL_ACTIVE` after `GetExitCodeProcess(h, &code)`).
        if matches!(op, CmpOp::Eq | CmpOp::Ne)
            && !self.ctx.compilable.get()
            && !crate::switches::on("KIRE_OUT_CONSTS_OFF")
            && let Expr::Const(v, cw) = **b
            && let Some((f, k)) = self.written_by(a)
            && let Some(t) = crate::decompile::consts::symbolic_out(&f, k, v, cw, self.ctx.platform)
        {
            return (format!("{left} {} {t}", op.symbol()), p);
        }
        // A Windows exception code compared: by name (`code ==
        // EXCEPTION_ACCESS_VIOLATION`).
        if matches!(op, CmpOp::Eq | CmpOp::Ne)
            && !self.ctx.compilable.get()
            && let Expr::Const(v, cw) = **b
            && let Some(t) = crate::decompile::consts::windows_status(v, cw, self.ctx.platform)
        {
            return (format!("{left} {} {t}", op.symbol()), p);
        }
        // A value of a declared enum's type compared: by its enumerator
        // (`s->mode == HEAD`).
        if matches!(op, CmpOp::Eq | CmpOp::Ne)
            && let Expr::Const(v, cw) = **b
            && let Some(t) = self.enumerator(a, v, cw)
        {
            return (format!("{left} {} {t}", op.symbol()), p);
        }
        // A window procedure's command id: the menu item or control.
        if matches!(op, CmpOp::Eq | CmpOp::Ne)
            && let Expr::Const(v, _) = **b
            && let Some(t) = self.command_note(a, v)
        {
            // (`(uint16_t)wparam == 1`: the low word widened compares
            // the same.)
            let left = match &**a {
                Expr::Zext(inner, f, _) if *f < 8 && v < 1u64 << (*f as u32 * 8) => {
                    wrap(&self.expr_p(inner), p)
                }
                _ => left,
            };
            return (format!("{left} {} {right} /* {t} */", op.symbol()), p);
        }
        // A byte compared for equality with a printable character: that
        // character (`*p == '/'`, not `*p == 47`), as text is tested.
        if matches!(op, CmpOp::Eq | CmpOp::Ne)
            && let Expr::Const(v, _) = **b
            && (0x20..0x7f).contains(&v)
            && (*w == 1 || matches!(**a, Expr::Zext(_, 1, _) | Expr::Sext(_, 1, _)))
            && !crate::switches::on("KIRE_CHAR_CONSTS_OFF")
            // (Not bits masked out of a byte: a number, Lua's opcode in
            // `(ecx & 127) == 51`, not `'3'`. Change 531,
            // `KIRE_MASKED_CHARS`.)
            && (crate::switches::on("KIRE_MASKED_CHARS") || !masked(a))
        {
            let lit = match v as u8 as char {
                '\\' => "'\\\\'".to_string(),
                '\'' => "'\\''".to_string(),
                c => format!("'{c}'"),
            };
            return (format!("{left} {} {lit}", op.symbol()), p);
        }
        // C compares in the operands' types (narrower ones made
        // `int`): cast an operand whose signedness isn't the
        // comparison's (`(int16_t)x != di`, di a `uint16_t`).
        let signed_op = matches!(op, CmpOp::Lt | CmpOp::Le | CmpOp::Gt | CmpOp::Ge);
        // A pointer compared signed with a number (a member of a
        // struct the pointer's type doesn't describe): C would
        // compare it as an address, unsigned; as the number.
        // (Two pointers compared signed too: a compiler compares
        // addresses unsigned, so they are numbers: curl's sizes in
        // members a stripped binary's struct takes for pointers.)
        // (32-bit code too: a 4-byte compare of a pointer, 32-bit ARM's
        // `pThis->eLock > eLock` with eLock in a member typed a pointer;
        // `KIRE_PTR_CMP32_OFF`: 8 bytes only, as before change 398.)
        let ptr_w = if crate::switches::on("KIRE_PTR_CMP32_OFF") { 8 } else { self.f.full };
        let ptr_vs_number = |x: &Expr, _y: &Expr| *w == ptr_w && self.c_pointer(x);
        // (Arithmetic one operand of which C has unsigned is unsigned,
        // whatever the first starts with: `((int64_t)n + (uint64_t)a) * k <
        // m`. Change 994, `KIRE_CMP_MIXED_OFF`.)
        let mixed = |e: &Expr| {
            signed_op
                && *w >= 4
                && matches!(e, Expr::Bin(..) | Expr::Neg(..) | Expr::Not(..) | Expr::Select(..))
                && !crate::switches::on("KIRE_CMP_MIXED_OFF")
                && self.mixed_unsigned(e)
        };
        // (A variable nothing else says the sign of: as declared.)
        let (sa, sb) = (
            self.sign_of(a, &left)
                .or_else(|| self.c_unsigned(a).then_some(false))
                .or_else(|| (!a.is_simple() && self.unsigned_arith(a, *w)).then_some(false))
                .or_else(|| mixed(a).then_some(false))
                .or_else(|| self.declared_signed(a)),
            self.sign_of(b, &right)
                .or_else(|| self.c_unsigned(b).then_some(false))
                .or_else(|| (!b.is_simple() && self.unsigned_arith(b, *w)).then_some(false))
                .or_else(|| mixed(b).then_some(false))
                .or_else(|| self.declared_signed(b)),
        );
        // (A register's low part cast to its unsigned twin: one cast,
        // `(uint32_t)rdx > 13`. As for shifts, change 569.)
        let twin = |e: &Expr, t: &str| -> String {
            let low = matches!(e, Expr::Trunc(x, tw) if tw == w
                && matches!(&**x, Expr::Loc(Loc::Reg(r) | Loc::Web(r, _)) if !self.vector(*r)));
            match t.strip_prefix(&format!("({})", int_type(*w, true))) {
                Some(rest) if low && !crate::switches::on("KIRE_SHIFT_DOUBLE_CAST") => rest.to_string(),
                _ => t.to_string(),
            }
        };
        let mut either_unsigned = false;
        let want = if op.unsigned() {
            Some(false)
        } else if signed_op {
            Some(true)
        } else if *w < 4 && sa.is_some() && sb.is_some() && sa != sb {
            sa
        } else {
            None
        };
        // A sum that may wrap compared signed (`(x << 24) +
        // 0x1000000 >= 0x2000000`, clang's `WIFSIGNALED`): the sum
        // in unsigned, so C doesn't take it not to overflow (and
        // fold the comparison into `x << 24 >= 0x1000000`).
        let wraps = signed_op
            && *w >= 4
            && matches!(&**a, Expr::Bin(BinOp::Add, x, c, _)
                if matches!(**c, Expr::Const(..))
                    && matches!(**x, Expr::Bin(BinOp::Shl | BinOp::Mul, ..)));
        if wraps
            && let Expr::Bin(_, x, c, _) = &**a
            && let Expr::Const(k, _) = **c
        {
            left = format!(
                "({})(({}){} + {:#x})",
                int_type(*w, true),
                int_type(*w, false),
                self.expr(x, 15),
                mask(k, *w)
            );
        } else if op.unsigned() {
            // (Not a variable declared unsigned and as wide, the other side a
            // constant or unsigned too: C compares them unsigned as they
            // are, `edx <= 255`; change 518.)
            let plain = *w >= 4
                && sa == Some(false)
                && !crate::switches::on("KIRE_UNSIGNED_VARS_OFF")
                && match &**a {
                    Expr::Loc(l @ (Loc::Reg(_) | Loc::Web(..))) => self.lvalue(l).1 == *w,
                    Expr::Param(..) => self.plain_unsigned(a, *w, &left),
                    // (A 64-bit register's 32-bit variable.)
                    Expr::Trunc(x, tw) if tw == w => {
                        matches!(&**x, Expr::Loc(l @ (Loc::Reg(_) | Loc::Web(..))) if self.lvalue(l).1 == *w)
                    }
                    _ => false,
                }
                && !self.c_pointer(a)
                && (matches!(**b, Expr::Const(..)) || (sb == Some(false) && !self.c_pointer(b)));
            // (Either side a 32-bit variable declared unsigned, the other a
            // 32-bit number: C compares them unsigned as they are, `result
            // < a1->f_c`, not `(uint32_t)result < (uint32_t)a1->f_c`. Change
            // 572, `KIRE_CMP_UNSIGNED_SIDE_OFF`.)
            let var4 = |e: &Expr, s: Option<bool>| {
                s == Some(false)
                    && !self.c_pointer(e)
                    && match e {
                        Expr::Loc(l @ (Loc::Reg(_) | Loc::Web(..))) => self.lvalue(l).1 == 4,
                        Expr::Trunc(x, 4) => {
                            matches!(&**x, Expr::Loc(l @ (Loc::Reg(_) | Loc::Web(..))) if self.lvalue(l).1 == 4)
                        }
                        _ => false,
                    }
            };
            let number4 = |e: &Expr| e.width() == 4 && !self.c_pointer(e) && !matches!(e, Expr::Const(..));
            either_unsigned = *w == 4
                && !crate::switches::on("KIRE_UNSIGNED_VARS_OFF")
                && !crate::switches::on("KIRE_CMP_UNSIGNED_SIDE_OFF")
                && ((var4(a, sa) && number4(b)) || (var4(b, sb) && number4(a)));
            if !plain && !either_unsigned {
                left = self.cast_str(&int_type(*w, false), &twin(a, &ea.0), ea.1).0;
            } else if let Expr::Const(v, _) = **b
                && sign_extend(v, *w) < 0
            {
                // (A negative constant as the unsigned number C takes it
                // for: `result > 0xfffffffd`, not `result > -3`.)
                right = format!("{:#x}", mask(v, *w));
            }
        } else if let Some(t) = want
            && *w == ptr_w
            && self.ctx.compilable.get()
            && let Expr::Bin(BinOp::Add, x, y, _) = &**a
            && ((self.ptr_like(x) && self.ptr_like(y))
                // (Or a pointer and a number: `(char*)p->f_c +
                // *(int32_t*)p > 0` compares an address, unsigned, where
                // the machine compared the sum signed: 32-bit ARM
                // SQLite's `sqlite3VdbeMemExpandBlob`, `n + nZero > 0`,
                // once its struct took the first member for bytes.
                // `KIRE_PTR_NUM_SUM_CMP_OFF`.)
                || (!crate::switches::on("KIRE_PTR_NUM_SUM_CMP_OFF") && (self.ptr_like(x) || self.ptr_like(y))))
            && !crate::switches::on("KIRE_PTR_SUM_CMP_OFF")
        {
            // Two pointers added (members a stripped binary's struct takes
            // for pointers, numbers really) compared in order: the sum of
            // the numbers, or C compares an address (`(char*)p->f_40 +
            // (intptr_t)p->f_3c < 0`, never true: MSVC x86 SQLite's
            // `sqlite3VdbeResolveLabel`, `nLabel + nLabelAlloc < 0`).
            // Change 544, `KIRE_PTR_SUM_CMP_OFF`.
            left = format!(
                "({})((uintptr_t){} + (uintptr_t){})",
                int_type(*w, t),
                self.expr(x, 15),
                self.expr(y, 15)
            );
        } else if let Some(t) = want
            && (sa.is_some_and(|x| x != t)
                || (t && ptr_vs_number(a, b))
                // (A narrow element of a table of no known sign:
                // C makes it an `int`, never negative if the
                // table is declared unsigned.)
                || (t && *w < 4 && sa.is_none() && matches!(**a, Expr::Load(..))))
            // (Not a narrow unsigned value compared signed at 32 bits:
            // C makes it an `int` already, `(uint8_t)p[10] < n`, not
            // `(int32_t)(uint8_t)p[10] < n`. Change 570,
            // `KIRE_CMP_PROMOTED_CAST`.)
            && !(t
                && *w == 4
                && matches!(**a, Expr::Zext(_, 1 | 2, 4))
                && ea.1 >= 15
                && (ea.0.starts_with("(uint8_t)") || ea.0.starts_with("(uint16_t)"))
                && !crate::switches::on("KIRE_CMP_PROMOTED_CAST"))
        {
            left = self.cast_str(&int_type(*w, t), &twin(a, &ea.0), ea.1).0;
        }
        // A narrow constant as the other side reads (`al == 173`
        // with al a `uint8_t`, not `-83`: never equal).
        if *w < 4
            && let Expr::Const(v, _) = **b
            && let Some(t) = want.or(sa)
        {
            let shown = if t {
                sign_extend(v, *w).to_string()
            } else {
                mask(v, *w).to_string()
            };
            // (Arithmetic the machine did at this width: C does it
            // in `int`, where `127 + 1` doesn't wrap to -128.)
            let narrow_sum = matches!(
                **a,
                Expr::Bin(BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Shl, ..)
            );
            if sa.is_some_and(|x| x != t) || narrow_sum {
                left = self.cast_str(&int_type(*w, t), &ea.0, ea.1).0;
            }
            return (format!("{left} {} {shown}", op.symbol()), p);
        }
        // A narrow constant with its top bit set compared for equality
        // with a value of no known sign (`(cl & 0xe0) == 0xc0`, cl a
        // `uint8_t`: C makes the left an `int` from 0 to 255, never
        // -64): both at the width compared, unsigned
        // (`KIRE_NARROW_EQ_CAST_OFF`: as before change 442).
        if *w < 4
            && matches!(op, CmpOp::Eq | CmpOp::Ne)
            && let Expr::Const(v, _) = **b
            && sign_extend(v, *w) < 0
            && !crate::switches::on("KIRE_NARROW_EQ_CAST_OFF")
        {
            left = self.cast_str(&int_type(*w, false), &ea.0, ea.1).0;
            return (format!("{left} {} {}", op.symbol(), mask(v, *w)), p);
        }
        // A constant with its top bit set, compared signed: as the
        // negative number it is (`idx >= -1000999`; `0xfff0b9d9` is
        // an `unsigned` in C, which would make the comparison
        // unsigned).
        if (want == Some(true) || (want.is_none() && sa == Some(true)))
            && *w >= 4
            && let Expr::Const(v, _) = **b
            && sign_extend(v, *w) < 0
        {
            right = match sign_extend(v, *w) {
                // (A code in the upper half of a word, compared for equality:
                // `== 0x80140000`, not `-2146172928`. As `case`s are.)
                n if *w == 4
                    && matches!(op, CmpOp::Eq | CmpOp::Ne)
                    && n < -0x10000
                    && n & 0xffff == 0
                    && !crate::switches::on("KIRE_ROUND_HEX_DECIMAL") =>
                {
                    format!("{:#x}", mask(v, *w))
                }
                i64::MIN => "(-9223372036854775807 - 1)".to_string(),
                n if *w == 4 && n == i32::MIN as i64 => "(-2147483647 - 1)".to_string(),
                n => n.to_string(),
            };
        }
        if let Some(t) = want
            && !matches!(**b, Expr::Const(..))
            && !either_unsigned
            && (t && ptr_vs_number(b, a)
                // (A pointer compared as a number: as one, or C compares
                // addresses, and takes `p + n < p` never to wrap: SQLite's
                // `jsonPrettyIndent` on 32-bit ARM, its carry. Change 527.)
                || (!t
                    && *w == self.f.full
                    && self.c_pointer(b)
                    && !crate::switches::on("KIRE_UNSIGNED_PARAM_REGS"))
                || match sb {
                    Some(x) => x != t,
                    // Unknown: only an unsigned comparison of narrow
                    // values needs it (they become `int`).
                    None => !t && *w < 4,
                })
            // (Nor, as on the left, a narrow unsigned value compared signed
            // at 32 bits. Change 570.)
            && !(t
                && *w == 4
                && matches!(**b, Expr::Zext(_, 1 | 2, 4))
                && eb.1 >= 15
                && (eb.0.starts_with("(uint8_t)") || eb.0.starts_with("(uint16_t)"))
                && !crate::switches::on("KIRE_CMP_PROMOTED_CAST"))
        {
            right = self.cast_str(&int_type(*w, t), &twin(b, &eb.0), eb.1).0;
        }
        if self.rust_mode()
            && let Expr::Const(v, cw) = **b
            && let Some(note) = ascii_const_note(v, cw.max(*w), left.contains(".swap_bytes()"))
        {
            right.push_str(&note);
        }
        (format!("{left} {} {right}", op.symbol()), p)
    }

    /// Fewer bytes of a value: a cast, or the part it is.
    fn trunc_p(&self, e: &Expr) -> (String, u8) {
        let Expr::Trunc(a, w) = e else { unreachable!() };
        if let Some(t) = self.part_of_slot(a, *w) {
            return (t, 16);
        }
        // (An intrinsic's whole vector: its low lane's bits,
        // `(float)__lo_i32(_mm_or_ps(...))`.)
        if matches!(**a, Expr::Call(..))
            && matches!(*w, 4 | 8)
            && let Some(t) = self.vec_lane(a, *w, false)
        {
            return (t, 16);
        }
        // (C that compiles: the low bytes of a small struct variable, a
        // 4-byte `SDL_Color` parameter in a register (ARM64) or on the stack
        // (x86) taken as a number, `(int32_t)c1`, which C refuses for a
        // struct: its bytes, `*(int32_t*)&c1`. Change 653,
        // `KIRE_STRUCT_LOW_BYTES_OFF`.)
        if self.ctx.compilable.get()
            && matches!(**a, Expr::Loc(..) | Expr::Param(..))
            && !crate::switches::on("KIRE_STRUCT_LOW_BYTES_OFF")
            && self.c_type(a).is_some_and(|t| {
                t.kind == crate::decompile::proto::TKind::Aggregate
                    && matches!(t.size, 1 | 2 | 4 | 8)
                    && t.size >= u32::from(*w)
            })
        {
            return (format!("*({}*)&{}", int_type(*w, true), self.expr(a, 15)), 15);
        }
        // (A floating-point register variable's low word, 32-bit ARM's
        // `vmov r4, r5, d7`: its bits, as for a parameter below; SQLite's
        // `avgFinalize` stored `r4 = d7`, the average converted, as the
        // double's low word. Change 717, `KIRE_FLOAT_REG_LOW_BITS_OFF`.)
        if matches!(**a, Expr::Loc(Loc::Reg(_) | Loc::Web(..)))
            && !crate::switches::on("KIRE_FLOAT_REG_LOW_BITS_OFF")
            && let Some(fw) = self.declared_float(a)
            && *w < fw
        {
            let bits = if fw == 8 { "__f64_bits" } else { "__f32_bits" };
            return (format!("({}){bits}({})", int_type(*w, true), self.expr(a, 0)), 15);
        }
        if let Expr::Loc(l @ (Loc::Reg(_) | Loc::Web(..))) = &**a {
            let t = self.reg_loc(l, *w);
            let p = if t.starts_with('(') { 15 } else { 16 };
            return (t, p);
        }
        // A call's result at the width it returns (an int when
        // nothing says otherwise; not in C that compiles, which
        // declares such a function `int64_t f();`: `inet_pton(...)
        // <= 0` compared all 64 bits of an `int`'s result).
        if let Expr::Call(c, _) = &**a {
            let ret = self.ctx.callee_proto(c).map(|p| p.ret.size);
            // (Intrinsics and helpers are declared as what they
            // give.)
            // (A typed function pointer gives its own: as wide as its
            // declared result, not any width; `int64_t (*a2)()` whose call
            // the binary tested as 32 bits (`test eax, eax`) had been
            // printed `(*a2)(rbp) != 0`, all 64 bits: BusyBox's sub_454ff,
            // found by the solver. Change 606, `KIRE_PTR_CALL_ANY_WIDTH`.)
            let ptr_width = |t: &str| -> Option<u32> {
                let head = t.split("(*)").next()?.trim();
                Some(if head.ends_with('*') {
                    self.f.full as u32
                } else {
                    match head.trim_start_matches("const ").trim() {
                        "int64_t" | "uint64_t" | "long" | "unsigned long" | "long long" | "size_t" | "intptr_t" | "uintptr_t" => 8,
                        "int32_t" | "uint32_t" | "int" | "unsigned int" | "unsigned" | "BOOL" => 4,
                        "int16_t" | "uint16_t" | "short" => 2,
                        "int8_t" | "uint8_t" | "char" | "bool" => 1,
                        _ => return None,
                    }
                })
            };
            let helper = matches!(&**c, Callee::Named(n) if n.starts_with("_mm_") || n.starts_with("__"))
                || matches!(&**c, Callee::Ptr(e) if self.fn_ptr_text(e).is_some_and(|t| {
                    crate::switches::on("KIRE_PTR_CALL_ANY_WIDTH") || ptr_width(&t).is_none_or(|pw| pw == *w as u32)
                }));
            // (The readable check, `KIRE_RECOMPILE_READABLE`: its unit
            // declares such a function `int64_t f();`, so the cast stays,
            // what a reader takes the call to give. Change 550,
            // `KIRE_READABLE_CHECK_CALL_WIDTH_OFF`.)
            let check = crate::switches::on("KIRE_RECOMPILE_READABLE")
                && !crate::switches::on("KIRE_READABLE_CHECK_CALL_WIDTH_OFF");
            if ret.map_or(*w == 4 && ((!self.ctx.compilable.get() && !check) || helper), |r| {
                r == *w as u32
            }) {
                return self.expr_p(a);
            }
        }
        // (A floating-point parameter's low word, 32-bit ARM's `vmov r2,
        // r3, d0`: its bits, not the number converted; SQLite's
        // `sqlite3_result_double` stored `(int32_t)rVal`, 1 for 1.0, as
        // the double's low word. Change 711, `KIRE_FLOAT_LOW_AS_NUMBER`.)
        if matches!(**a, Expr::Param(..))
            && !crate::switches::on("KIRE_FLOAT_LOW_AS_NUMBER")
            && let Some(fw) = self.declared_float(a)
            && *w < fw
        {
            let bits = if fw == 8 { "__f64_bits" } else { "__f32_bits" };
            return (format!("({}){bits}({})", int_type(*w, true), self.expr(a, 0)), 15);
        }
        // (A parameter declared unsigned: its low part unsigned too,
        // `(uint16_t)wparam` as `LOWORD` gives it.)
        let unsigned = matches!(**a, Expr::Param(..))
            && crate::decompile::typing::expr_type(self, a)
                .is_some_and(|t| t.kind == crate::decompile::proto::TKind::Uint);
        self.cast_expr(&int_type(*w, !unsigned), a)
    }

    /// A value made wider with zeros.
    fn zext_p(&self, e: &Expr) -> (String, u8) {
        let Expr::Zext(a, f, t) = e else {
            unreachable!()
        };
        if a.is_condition() {
            return self.expr_p(a);
        }
        // (Conditions joined bit by bit, `r12d == 0 | ebp != 0`: 0 or 1 too,
        // an `int` in C, not `(uint64_t)(uint8_t)(...)`. Change 547,
        // `KIRE_ZEXT_BIT_CONDITIONS_OFF`.)
        fn bits01(e: &Expr) -> bool {
            match e {
                Expr::Bin(BinOp::And | BinOp::Or | BinOp::Xor, x, y, _) => {
                    (x.is_condition() || bits01(x)) && (y.is_condition() || bits01(y))
                }
                _ => false,
            }
        }
        if bits01(a) && !crate::switches::on("KIRE_ZEXT_BIT_CONDITIONS_OFF") {
            return self.expr_p(a);
        }
        if let Expr::Const(v, _) = **a {
            return (constant(v, *t), 16);
        }
        // An unsigned load: movzx eax, byte [x]; through a typed
        // pointer, the element (`(uint64_t)s[1]`).
        if let Expr::Load(addr, lw, false) = &**a
            && lw == f
            && let Some(e) = self.access_text(addr, *lw, false)
        {
            // The unsigned value (what C's promotion then keeps);
            // 32 bits widened to 64 as such (`(uint64_t)p->pgno`:
            // arithmetic on a `(uint32_t)` one stays in 32 bits).
            let w = if *f == 4 && *t == 8 { *t } else { *f };
            // (A signed member widens with its sign in C: the
            // unsigned 32 bits first, `(uint64_t)(uint32_t)p->n`.)
            let signed = w == 8
                && crate::decompile::typing::expr_type(self, a)
                    .is_some_and(|ty| ty.kind == crate::decompile::proto::TKind::Int);
            if signed {
                if self.rust_mode() || self.go_mode() {
                    return self.cast_str("uint64_t", &self.cast_str("uint32_t", &e, 15).0, 14);
                }
                return (format!("(uint64_t)(uint32_t){e}"), 15);
            }
            // (One that is that type already, `lengths[i]` of a `uint8_t
            // lengths[]`: as it is, an `int` in C as the cast is. Change
            // 1049, `KIRE_ELEMENT_CAST_TWICE`.)
            if w < 4
                && !self.rust_mode()
                && !self.go_mode()
                && !crate::switches::on("KIRE_ELEMENT_CAST_TWICE")
                && crate::decompile::typing::expr_type(self, a)
                    .is_some_and(|ty| {
                        ty.kind == crate::decompile::proto::TKind::Uint
                            && ty.size == u32::from(w)
                            // (Not a plain `char`, read without its sign
                            // here and taken with it by C: the length before
                            // a DHCP option's text, `p[-1]`, BusyBox's
                            // `send_ACK`. Change 1068.)
                            && ty.text.split(' ').all(|t| !matches!(t, "char" | "wchar_t") || ty.text.contains("unsigned"))
                    })
            {
                return (e, 16);
            }
            return self.cast_str(&int_type(w, false), &e, 15);
        }
        // (An array's element from a base below it: the array's.)
        if let Expr::Load(addr, lw, false) = &**a
            && lw == f
            && let Expr::Bin(BinOp::Add, base, ..) = &**addr
            && matches!(**base, Expr::StackAddr(o) if self.far_below.contains_key(&o))
            && let Some(e) = self.biased_index(addr, *lw, false)
        {
            let wide = if *f == 4 && *t == 8 { "(uint64_t)" } else { "" };
            return (format!("{wide}({}){e}", int_type(*f, false)), 15);
        }
        if let Expr::Load(addr, lw, false) = &**a
            && lw == f
            && !matches!(**addr, Expr::StackAddr(_))
        {
            if self.rust_mode() || self.go_mode() {
                let d = self.deref_cast(&int_type(*f, false), addr, false);
                return self.cast_str(&int_type(*t, false), &d, 15);
            }
            return (
                format!(
                    "({})*({}*){}",
                    int_type(*t, false),
                    int_type(*f, false),
                    self.expr(addr, 15)
                ),
                15,
            );
        }
        // C widens a signed value with its sign: the unsigned
        // narrow value first (`(uint64_t)(uint16_t)x`, not
        // `(uint64_t)(int16_t)x`), unless it is unsigned already.
        let inner = self.expr(a, 15);
        let signed_cast = format!("({})", int_type(*f, true));
        // (Arithmetic at the narrow width is done in `int`: what it puts
        // above the width, a shift's or a sum's, goes only with the cast,
        // whatever the operands' sign (`(uint16_t)(uint8_t)x | (int16_t)y <<
        // 8`, `movzwl` of an `or`: clang's bzip2 uInt64_toAscii).)
        let wraps = matches!(
            a.as_ref(),
            Expr::Bin(BinOp::Shl | BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Or | BinOp::Xor, ..)
                | Expr::Neg(..)
                | Expr::Not(..)
        ) && *f < 4
            && !crate::switches::on("KIRE_ZEXT_NARROW_ARITH_OFF");
        if self.rust_mode() || self.go_mode() {
            let (inner_s, inner_p) = self.expr_p(a);
            let inner = if *f >= *t
                || !matches!(*f, 1 | 2 | 4)
                || (!wraps && self.sign_of(a, &inner_s) == Some(false))
            {
                (inner_s, inner_p)
            } else {
                self.cast_str(&int_type(*f, false), &inner_s, inner_p)
            };
            return self.cast_str(&int_type(*t, false), &inner.0, inner.1);
        }
        let inner = if *f >= *t || !matches!(*f, 1 | 2 | 4) {
            inner
        } else if let Some(rest) = inner.strip_prefix(&signed_cast) {
            format!("({}){rest}", int_type(*f, false))
        } else if !wraps && self.sign_of(a, &inner) == Some(false) {
            inner
        } else {
            format!("({}){inner}", int_type(*f, false))
        };
        (format!("({}){}", int_type(*t, false), inner), 15)
    }

    /// An index of 8 or 16 bits that is arithmetic: done in `int` in C, so
    /// as that width whatever its first operand's cast says, unless nothing
    /// can be above it (`crc_table[(uint8_t)(rdi ^ *(int8_t*)rsi)]`; without
    /// the cast a byte above 127 gave an index before the table: zlib's
    /// `crc32_z`). None: not such an index, or no cast needed. Change 972,
    /// `KIRE_NARROW_INDEX_ARITH_OFF`.
    pub(super) fn narrow_index(&self, x: &Expr, f: u8) -> Option<String> {
        let Expr::Bin(op, l, r, _) = x else { return None };
        if f > 2
            || matches!(op, BinOp::Shr | BinOp::Sar)
            || self.fits_unsigned(x)
            || crate::switches::on("KIRE_NARROW_INDEX_ARITH_OFF")
        {
            return None;
        }
        let mut t = self.expr(x, 0);
        // (The low part of a variable is the variable there: what is above
        // it goes with the cast.)
        let whole = |e: &Expr| -> Option<(String, String)> {
            let Expr::Trunc(y, w) = e else { return None };
            if *w != f || !matches!(**y, Expr::Loc(Loc::Reg(_) | Loc::Web(..)) | Expr::Param(..)) {
                return None;
            }
            let known = crate::decompile::typing::expr_type(self, y).is_none_or(|t| {
                matches!(t.kind, crate::decompile::proto::TKind::Int | crate::decompile::proto::TKind::Uint)
            });
            if !known || self.ptr_like(y) || y.is_float() {
                return None;
            }
            let t = self.expr(e, 15);
            let rest = [true, false].iter().find_map(|s| t.strip_prefix(&format!("({})", int_type(f, *s))))?;
            let name = rest.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
            (name && !rest.is_empty()).then(|| (t.clone(), rest.to_string()))
        };
        if matches!(op, BinOp::Xor | BinOp::Or | BinOp::And | BinOp::Add | BinOp::Sub) {
            if let Some((c, n)) = whole(l)
                && let Some(rest) = t.strip_prefix(&format!("{c} "))
            {
                t = format!("{n} {rest}");
            }
            if let Some((c, n)) = whole(r)
                && let Some(rest) = t.strip_suffix(&format!(" {c}"))
            {
                t = format!("{rest} {n}");
            }
        }
        Some(format!("({})({t})", int_type(f, false)))
    }

    /// An index of 32 bits widened with its sign that C computes unsigned
    /// and that can be below zero: `(int32_t)((c + n & 127) - n)` for a
    /// `uint32_t c`, `(int)c % 128` in PCRE2's `GET_UCD`, whose -1 was
    /// element 4294967295. Change 1049, `KIRE_SIGNED_INDEX_ARITH_OFF`.
    pub(super) fn signed_index(&self, x: &Expr) -> Option<String> {
        fn less(e: &Expr) -> bool {
            match e {
                Expr::Bin(BinOp::Sub, ..) | Expr::Neg(..) | Expr::Not(..) => true,
                Expr::Bin(BinOp::Add, a, b, w) => {
                    matches!(**b, Expr::Const(c, _) if crate::decompile::ir::sign_extend(c, *w) < 0) || less(a) || less(b)
                }
                _ => false,
            }
        }
        if !less(x) || !self.unsigned_arith(x, 4) || crate::switches::on("KIRE_SIGNED_INDEX_ARITH_OFF") {
            return None;
        }
        Some(self.cast_str("int32_t", &self.expr(x, 0), 0).0)
    }

    /// Is a narrow value, as C computes it (in `int`), never negative nor
    /// above its width?
    fn fits_unsigned(&self, e: &Expr) -> bool {
        match e {
            Expr::Bin(BinOp::Xor | BinOp::Or, x, y, _) => self.fits_unsigned(x) && self.fits_unsigned(y),
            Expr::Bin(BinOp::And, x, y, _) => self.fits_unsigned(x) || self.fits_unsigned(y),
            Expr::Bin(BinOp::Shr, x, ..) => self.fits_unsigned(x),
            Expr::Bin(..) | Expr::Neg(..) | Expr::Not(..) => false,
            Expr::Const(v, w) => crate::decompile::ir::sign_extend(*v, *w) >= 0,
            x => {
                let t = self.expr(x, 0);
                self.sign_of(x, &t) == Some(false)
            }
        }
    }

    /// A value made wider with its sign.
    fn sext_p(&self, e: &Expr) -> (String, u8) {
        let Expr::Sext(a, f, t) = e else {
            unreachable!()
        };
        // C widens with the sign only what is signed and narrow
        // already: arithmetic on narrow values is done in `int`
        // (`(int32_t)(r8b ^ cl)` is 0..255, where `movsx edx, dl`
        // gives -35), an unsigned value without it.
        let inner = self.expr(a, 15);
        let signed_cast = format!("({})", int_type(*f, true));
        let inner = if *f >= *t || !matches!(*f, 1 | 2 | 4) || inner.starts_with(&signed_cast) {
            inner
        } else if (*f < 4
            && match &**a {
                Expr::Bin(..) => true,
                // (A choice of one, `c ? x + x : y` of `short`s. Change
                // 1003, `KIRE_NARROW_CHOICE_WIDEN_OFF`.)
                Expr::Select(_, x, y) => {
                    (matches!(**x, Expr::Bin(..)) || matches!(**y, Expr::Bin(..)))
                        && !crate::switches::on("KIRE_NARROW_CHOICE_WIDEN_OFF")
                }
                _ => false,
            })
            || self.sign_of(a, &inner).or_else(|| self.declared_signed(a)) == Some(false)
            // (Arithmetic an operand of which is unsigned: `(int64_t)((a |
            // 7) - ecx)`, ecx a `uint32_t`, widened with zeros. Change 994,
            // `KIRE_CMP_MIXED_OFF`.)
            || (*f == 4
                && matches!(**a, Expr::Bin(..) | Expr::Neg(..) | Expr::Not(..) | Expr::Select(..))
                && !crate::switches::on("KIRE_CMP_MIXED_OFF")
                && (self.mixed_unsigned(a) || self.unsigned_arith(a, 4)))
            // (What a function declared with an unsigned or a wider result
            // gives: `movslq` of BusyBox's `xatou_range(...)`, an `unsigned`
            // widened with zeros. Change 1025, `KIRE_CALL_RESULT_SIGN_OFF`.)
            || (matches!(match &**a { Expr::Trunc(x, _) => &**x, x => x }, Expr::Call(c, _) if match self.ctx.callee_proto(c) {
                Some(p) => {
                    let r = &p.ret;
                    let int = matches!(
                        r.kind,
                        crate::decompile::proto::TKind::Int | crate::decompile::proto::TKind::Uint
                    );
                    int && (r.size > u32::from(*f)
                        || r.size == u32::from(*f) && r.kind == crate::decompile::proto::TKind::Uint)
                }
                // (Through a pointer nothing is known of, called as
                // `int64_t (*)()`. FreeType's `kerning->x =
                // sfnt->get_kerning(...)`. Change 1027.)
                None => self.ctx.compilable.get() && *f < self.f.full && matches!(**c, Callee::Ptr(_)),
            }) && !crate::switches::on("KIRE_CALL_RESULT_SIGN_OFF"))
            // (A plain `char` off x86, where it may be unsigned (32-bit ARM,
            // AArch64): its sign said (`ldrsb` through a `char*`: stripped
            // Thumb SQLite's `sqlite3VdbeSerialGet` read 0xff as 255).
            // Change 715, `KIRE_PLAIN_CHAR_SIGN_OFF`.)
            || (*f == 1
                // (`ctx.x86` is "not AArch64": 32-bit ARM said apart.)
                && (self.ctx.arm32 || !self.ctx.x86)
                && !crate::switches::on("KIRE_PLAIN_CHAR_SIGN_OFF")
                && crate::decompile::typing::expr_type(self, a)
                    .is_some_and(|t| t.text.trim_start_matches("const ").trim() == "char"))
        {
            format!("{signed_cast}{inner}")
        } else {
            inner
        };
        if self.rust_mode() || self.go_mode() {
            let (inner_s, inner_p) = self.expr_p(a);
            let inner = if *f < *t && matches!(*f, 1 | 2 | 4) && self.sign_of(a, &inner_s) != Some(true) {
                self.cast_str(&int_type(*f, true), &inner_s, inner_p)
            } else {
                (inner_s, inner_p)
            };
            return self.cast_str(&int_type(*t, true), &inner.0, inner.1);
        }
        (format!("({}){}", int_type(*t, true), inner), 15)
    }

    /// An address a few elements below a stack array plus an index, read
    /// or written: the array (`ftab[rax - 3]`, not
    /// `((int32_t*)&var_4e4)[rax]` or `(&var_668[97])[rax]`, a variable of
    /// its own C may put anywhere, or the end of the array below: bzip2's
    /// `fallbackSort` wrote past them). Item 7, `KIRE_BELOW_ARRAY_INDEX_OFF`.
    pub(super) fn biased_index(&self, a: &Expr, w: u8, fl: bool) -> Option<String> {
        let Expr::Bin(BinOp::Add, base, _, _) = a else { return None };
        let Expr::StackAddr(o) = **base else { return None };
        if let Some(&(start, k)) = self.far_below.get(&o) {
            // (In a struct, or bytes.)
            if let Expr::Bin(_, _, off, _) = a
                && let Some((i, size)) = super::vars::scaled_index(off, w)
                && self
                    .stack_vars
                    .get(&start)
                    .is_some_and(|t| t.pointee.as_deref().is_none_or(|p| i64::from(p.size) != size))
            {
                let ty = if fl { self.float_type(w).to_string() } else { int_type(w, true) };
                return Some(format!("(({ty}*)&{})[{} - {k}]", self.slot_name(start), self.expr(i, 12)));
            }
            if let Expr::Bin(_, _, off, _) = a
                && let Some((i, size)) = super::vars::scaled_index(off, w)
                && (size != i64::from(w)
                    || self.stack_vars.get(&start).and_then(|t| t.pointee.as_deref()).is_some_and(|p| {
                        (p.kind == crate::decompile::proto::TKind::Float) != fl
                    }))
            {
                let ty = if fl { self.float_type(w).to_string() } else { int_type(w, true) };
                return Some(format!("*({ty}*)&{}[{} - {k}]", self.slot_name(start), self.expr(i, 12)));
            }
            self.biasing.set(true);
            let r = self.index(a, w, fl);
            self.biasing.set(false);
            return r;
        }
        // (Not a variable's own start, an array indexed from its first
        // element (`apOld[i]`, not `apNew[i - 4]` for the array after it).)
        if crate::switches::on("KIRE_BELOW_ARRAY_INDEX_OFF")
            || self.direct_slots.contains(&o)
            || self.stack_vars.contains_key(&o)
            || crate::decompile::typing::Types::stack_var(self, o).is_some_and(|(s, _)| s == o)
            // (Nor more than one element before the end of another
            // variable the debug information gives: clang OpenSSL's
            // `ossl_gf_mul` reads `(&aa[1])[j]` for `j` up to 2, all inside
            // `uint64_t aa[4]`, which had been written `bbb[j - 3]` for the
            // array after it, an index C doesn't allow, and clang then
            // ordered those reads apart from the writes to `aa`. From the
            // last element on, the array after it is still meant:
            // FreeBSD bzip2's `fallbackSort` reads `(&ftabCopy[255])[sp]`
            // for its `stackLo[sp - 1]`. Change 961,
            // `KIRE_BELOW_ARRAY_INSIDE_OFF`.)
            || (!crate::switches::on("KIRE_BELOW_ARRAY_INSIDE_OFF")
                && crate::decompile::typing::Types::stack_var(self, o).is_some_and(|(s, t)| {
                    s + i64::from(t.size) - o > i64::from(w)
                        && self
                            .var_info(crate::decompile::typing::Var::Stack(s))
                            .is_some_and(|v| v.debug && v.name.is_some())
                }))
        {
            return None;
        }
        let (start, k) = super::vars::biased_base(o, w, &Default::default(), &self.stack_vars)?;
        self.biasing.set(true);
        let r = self.index(a, w, fl);
        self.biasing.set(false);
        let name = self.slot_name(start);
        r.filter(|t| t.starts_with(&format!("{name}[")) && t.ends_with(&format!(" - {k}]")))
    }

    /// `base + i * size` read with that size: `base[i]`, with `base` cast
    /// to a pointer to the element type unless it is a named array.
    pub(super) fn index(&self, a: &Expr, w: u8, fl: bool) -> Option<String> {
        let Expr::Bin(BinOp::Add, base, off, _) = a else {
            return None;
        };
        let (i, scale) = match &**off {
            Expr::Bin(BinOp::Mul, i, s, _) => match **s {
                Expr::Const(s, _) => (i, s),
                _ => return None,
            },
            Expr::Bin(BinOp::Shl, i, s, _) => match **s {
                Expr::Const(s, _) if s < 4 => (i, 1u64 << s),
                _ => return None,
            },
            _ if w == 1 && (!off.is_simple() || self.biasing.get()) && !matches!(**base, Expr::Const(..)) => (off, 1),
            _ => return None,
        };
        if scale != w as u64 {
            return None;
        }
        let is_ptr = |e: &Expr| {
            crate::decompile::typing::expr_type(self, e)
                .is_some_and(|t| t.kind == crate::decompile::proto::TKind::Pointer)
        };
        // Bytes at a pointer plus a number: the pointer is the base.
        let (base, i): (&Expr, &Expr) = if scale == 1 && is_ptr(i) && !is_ptr(base) {
            (i, base)
        } else {
            (base, i)
        };
        let idx = match i {
            // A signed value widened without its sign: as unsigned
            // (`map[(uint8_t)c]`; `map[c]` would read before the table
            // for a negative `char`).
            Expr::Zext(x, f, _) if *f < 8 && self.narrow_index(x, *f).is_some() => {
                self.narrow_index(x, *f).unwrap_or_default()
            }
            Expr::Zext(x, f, _) if *f < 8 => {
                let t = self.expr(x, 0);
                // (Or an element of a `char*` the readable view reads
                // without a cast, 523: `map[(uint8_t)a2[rax]]`, not
                // `map[a2[rax]]`, a negative index for bytes above 127.
                // Change 557, `KIRE_INDEX_CHAR_SIGN_OFF`.)
                let element = || {
                    if crate::switches::on("KIRE_INDEX_CHAR_SIGN_OFF") {
                        return None;
                    }
                    let Expr::Load(addr, lw, false) = &**x else { return None };
                    if lw != f {
                        return None;
                    }
                    let p = match &**addr {
                        Expr::Bin(BinOp::Add, p, q, _) => {
                            if self.typed_pointee(p).is_some() { p } else { q }
                        }
                        p => p,
                    };
                    self.typed_pointee(p)
                        .filter(|ty| ty.size == u32::from(*f))
                        .map(|ty| ty.kind == crate::decompile::proto::TKind::Int)
                };
                // (Unless it is known to be unsigned: a byte of unknown
                // sign widened by `movzx`, a parameter typed `int8_t` from
                // that use (`a1[a2]`), or a truncation printed with a
                // signed cast (`a1[(int8_t)(ebx >> 8)]`), indexed below
                // the table for bytes above 127. ClipSp.sys's
                // `sub_1800333e0`, a permutation of 8-byte slots. Change
                // 645, `KIRE_INDEX_ZEXT_UNKNOWN_SIGN_OFF`.)
                let sign = self.sign_of(x, &t).or_else(|| self.declared_signed(x));
                let unknown_too = !crate::switches::on("KIRE_INDEX_ZEXT_UNKNOWN_SIGN_OFF");
                let signed_cast = format!("({})", int_type(*f, true));
                let narrow = unknown_too && *f <= 2;
                if element() == Some(true)
                    || sign == Some(true)
                    || (narrow && sign.is_none())
                    || (narrow && t.starts_with(&signed_cast))
                {
                    match t.strip_prefix(&signed_cast) {
                        Some(rest) if narrow => self.cast_str(&int_type(*f, false), rest, 15).0,
                        _ => self.cast_expr(&int_type(*f, false), x).0,
                    }
                } else {
                    t
                }
            }
            Expr::Sext(x, 4, _) if let Some(t) = self.signed_index(x) => t,
            Expr::Sext(x, ..) | Expr::Zext(x, ..) => self.expr(x, 0),
            x if is_ptr(x) => format!("(intptr_t){}", self.expr(x, 15)),
            // (C that compiles: an index printed as a pointer, `(char*)p +
            // r4` (ARM glibc's regex tables): as the number. Change 626,
            // `KIRE_PTR_TEXT_OPS_OFF`.)
            x => {
                let t = self.expr(x, 0);
                // (Or C takes it for one, a pointer in a variable plus a
                // number: Lua's `luaB_tonumber`, `[r14 + rax_2]`; change
                // 977.)
                if self.ctx.compilable.get()
                    && (ptr_text(&t) || self.ptr_like(x))
                    && !crate::switches::on("KIRE_PTR_TEXT_OPS_OFF")
                {
                    format!("(intptr_t)({t})")
                } else {
                    t
                }
            }
        };
        if self.biasing.get()
            && let Expr::StackAddr(o) = *base
            && let far = self.far_below.get(&o).copied()
            && let Some((start, k)) =
                far.or_else(|| super::vars::biased_base(o, w, &Default::default(), &self.stack_vars))
            && self.stack_vars.get(&start).and_then(|t| t.pointee.as_deref()).is_some_and(|p| {
                (p.kind == crate::decompile::proto::TKind::Float) == fl
            })
            && (far.is_some() || !self.direct_slots.contains(&o))
        {
            let idx = if idx.contains(' ') { format!("({idx})") } else { idx };
            return Some(format!("{}[{idx} - {k}]", self.slot_name(start)));
        }
        if let Expr::Global(g) = *base
            && (self.ctx.string_at)(g).is_none()
            && let Some(n) = (self.ctx.name_at)(g)
        {
            self.note_data(&n, g);
            // (C that compiles declares an object of no known type as
            // bytes: its elements, if wider, through a pointer to them.)
            // (Also when the readable view is compiled to check it, change
            // 540: the unit declares the object as bytes, as above, and
            // `luaT_typenames_[a2 + 1]` would read one.)
            if w != 1
                && (self.ctx.compilable.get()
                    || (crate::switches::on("KIRE_RECOMPILE_READABLE")
                        && !crate::switches::on("KIRE_READABLE_CHECK_INDEX_OFF")))
            {
                return Some(format!("(({}*)&{n})[{idx}]", type_of(w, fl)));
            }
            // (A struct's bytes one by one, `memcmp` of a `GUID` written
            // out: through a pointer to them, C indexing no struct. Change
            // 1010, `KIRE_STRUCT_INDEXED`.)
            if w == 1
                && crate::decompile::typing::Types::env(self).global_at(g).is_some_and(|(_, _, t)| {
                    // (A number's too, `((unsigned char*)&x)[i]`. Change 1082.)
                    t.kind != crate::decompile::proto::TKind::Pointer && !t.text.contains('[')
                })
                && !crate::switches::on("KIRE_STRUCT_INDEXED")
            {
                return Some(format!("(({}*)&{n})[{idx}]", type_of(w, fl)));
            }
            return Some(format!("{n}[{idx}]"));
        }
        // An address in an object, or an element before it (a loop whose
        // index starts at 1: `searchers[i - 1]`): through the object.
        if let Expr::Global(g) = *base
            && (self.ctx.name_at)(g).is_none()
            && (self.ctx.string_at)(g).is_none()
        {
            let wide = w as u64;
            let near = (self.ctx.inside)(g)
                .map(|(n, k)| (n, k as i64))
                .or_else(|| (self.ctx.name_at)(g + wide).map(|n| (n, -(w as i64))))
                .or_else(|| (self.ctx.inside)(g + wide).map(|(n, k)| (n, k as i64 - w as i64)));
            if let Some((n, k)) = near
                && k % w as i64 == 0
            {
                self.note_data(&n, g.wrapping_sub(k as u64));
                let steps = k / w as i64;
                let idx = if idx.contains(' ') {
                    format!("({idx})")
                } else {
                    idx
                };
                let idx = match steps {
                    0 => idx,
                    s if s < 0 => format!("{idx} - {}", -s),
                    s => format!("{idx} + {s}"),
                };
                return Some(format!("(({}*)&{n})[{idx}]", type_of(w, fl)));
            }
        }
        // The readable view: a pointer to numbers as wide as those read
        // (a `char*` read a byte at a time) needs no cast (`a3[eax]`, not
        // `((int8_t*)a3)[eax]`; whether C reads it signed is the
        // compiled code's business). Change 523, `KIRE_STRING_VARS_OFF`.
        if !self.ctx.compilable.get()
            && !fl
            && !crate::switches::on("KIRE_STRING_VARS_OFF")
            && self.typed_pointee(base).is_some_and(|t| {
                t.size == w as u32
                    && matches!(
                        t.kind,
                        crate::decompile::proto::TKind::Int | crate::decompile::proto::TKind::Uint
                    )
            })
        {
            return Some(format!("{}[{idx}]", self.expr(base, 16)));
        }
        if self.rust_mode() {
            return Some(format!(
                "({} as *mut {})[{idx}]",
                self.expr(base, 14),
                super::rust_type(&type_of(w, fl))
            ));
        }
        if self.go_mode() {
            return Some(format!(
                "(*{})({})[{idx}]",
                super::go_type(&type_of(w, fl)),
                self.expr(base, 0)
            ));
        }
        Some(format!(
            "(({}*){})[{idx}]",
            type_of(w, fl),
            self.expr(base, 15)
        ))
    }

    /// A call argument: a 32-bit value the register was zero-extended from
    /// is passed as is.
    pub(super) fn arg(&self, a: &Expr) -> String {
        match a {
            // (C that compiles: a float constant as a float, `4.0f`: an
            // intrinsic takes its argument by its type, `_mm_shuffle_ps(4.0,
            // ...)` the low half of the double 4.0, 0.)
            Expr::FConst(v, 4)
                if self.ctx.compilable.get()
                    && v.is_finite()
                    && !crate::switches::on("KIRE_FLOAT_ARG_SUFFIX_OFF") =>
            {
                single_text(*v)
            }
            Expr::Zext(x, 4, 8) if !x.is_condition() => self.expr(x, 3),
            // A variable written narrower: as itself (C widens it).
            Expr::Loc(l @ (Loc::Reg(_) | Loc::Web(..)))
                if !l.reg_base().is_some_and(|r| self.vector(r)) =>
            {
                self.lvalue(l).0
            }
            a => self.expr(a, 3),
        }
    }

    /// Format a scalar cast: `expr as T` in pseudo-Rust mode, `(T)expr` in C mode.
    pub(super) fn cast_str(&self, c_ty: &str, expr: &str, inner_prec: u8) -> (String, u8) {
        if self.rust_mode() {
            let rt = super::rust_type(c_ty);
            // Collapse redundant chained same-width casts (`x as i8 as u8` -> `x as u8`,
            // `x as u8 as u8` -> `x as u8`).
            let expr = if inner_prec >= 14 {
                if expr.ends_with(&format!(" as {rt}")) {
                    return (expr.to_string(), 14);
                }
                let flip = match rt.as_str() {
                    "u8" => Some(" as i8"),
                    "i8" => Some(" as u8"),
                    "u16" => Some(" as i16"),
                    "i16" => Some(" as u16"),
                    "u32" => Some(" as i32"),
                    "i32" => Some(" as u32"),
                    "u64" => Some(" as i64"),
                    "i64" => Some(" as u64"),
                    _ => None,
                };
                if let Some(suf) = flip
                    && let Some(stem) = expr.strip_suffix(suf)
                {
                    return (format!("{stem} as {rt}"), 14);
                }
                expr
            } else {
                expr
            };
            if inner_prec < 14 {
                (format!("({expr}) as {rt}"), 14)
            } else {
                (format!("{expr} as {rt}"), 14)
            }
        } else if self.go_mode() {
            let gt = super::go_type(c_ty);
            if gt.is_empty() {
                return (expr.to_string(), inner_prec);
            }
            if expr.starts_with(&format!("{gt}(")) && expr.ends_with(')') {
                return (expr.to_string(), 16);
            }
            if gt.starts_with('*') {
                (format!("({gt})({expr})"), 16)
            } else {
                (format!("{gt}({expr})"), 16)
            }
        } else {
            let wrapped = if inner_prec < 15 {
                format!("({expr})")
            } else {
                expr.to_string()
            };
            (format!("({c_ty}){wrapped}"), 15)
        }
    }

    pub(super) fn cast_expr(&self, c_ty: &str, e: &Expr) -> (String, u8) {
        let (s, p) = self.expr_p(e);
        self.cast_str(c_ty, &s, p)
    }

    /// Format a raw typed pointer dereference: `*(addr as *const T)` /
    /// `*(addr as *mut T)` in pseudo-Rust mode, `*(*T)(addr)` in pseudo-Go
    /// mode, `*(T*)addr` in C mode.
    pub(super) fn deref_cast(&self, c_ty: &str, addr: &Expr, mutable: bool) -> String {
        if self.rust_mode() {
            let rt = super::rust_type(c_ty);
            let kw = if mutable { "*mut" } else { "*const" };
            let (s, p) = self.expr_p(addr);
            if p < 14 {
                format!("*(({s}) as {kw} {rt})")
            } else {
                format!("*({s} as {kw} {rt})")
            }
        } else if self.go_mode() {
            let s = self.expr(addr, 0);
            if let Some(indexed) = s.strip_prefix('&')
                && indexed.ends_with(']')
                && matches!(addr, Expr::Call(..))
            {
                return indexed.to_string();
            }
            let gt = super::go_type(c_ty);
            format!("*(*{gt})({s})")
        } else {
            format!("*({c_ty}*){}", self.expr(addr, 15))
        }
    }

    /// Resolve a Rust `{ptr, len}` pair expression (e.g. a returned `&str`)
    /// into a string literal `"..."` or conditional `cond ? "a" : "b"`.
    pub(super) fn rust_pair_str(&self, ptr_e: &Expr, len_e: &Expr) -> Option<(String, u8)> {
        if let (Some(a), Some(n)) = (self.const_u64(ptr_e, 0, true), self.const_u64(len_e, 0, true))
            && let Some(t) = self.slice_str_at(a, n)
        {
            return Some((format!("\"{}\"", escape(&t)), 16));
        }
        if let Expr::Select(cond, t_ptr, f_ptr) = ptr_e
            && let (Some(a_t), Some(a_f)) = (
                self.const_u64(t_ptr, 0, true),
                self.const_u64(f_ptr, 0, true),
            )
            && let (Some(n_t), Some(n_f)) = (
                eval_len_for_cond(len_e, cond, true, 0),
                eval_len_for_cond(len_e, cond, false, 0),
            )
            && let (Some(s_t), Some(s_f)) = (self.slice_str_at(a_t, n_t), self.slice_str_at(a_f, n_f))
        {
            return Some((
                format!(
                    "if {} {{ \"{}\" }} else {{ \"{}\" }}",
                    self.expr(cond, 0),
                    escape(&s_t),
                    escape(&s_f)
                ),
                3,
            ));
        }
        // LLVM relative-offset `&str` lookup table:
        // `ptr_e = base + sext(load4(base + idx * 4))`, `len_e = load8(len_base + idx * 8)`.
        if let Some((base, idx_p)) = rel_table_ptr(ptr_e)
            && let Some((len_base, idx_l)) = addr_table_len(len_e)
            && idx_p == idx_l
        {
            let be = self.ctx.is_big_endian();
            let mut items = Vec::new();
            for k in 0..16u64 {
                let Some(ob) = (self.ctx.read)(base + k * 4, 4) else { break };
                let Some(lb) = (self.ctx.read)(len_base + k * 8, 8) else { break };
                use crate::util::bytes::{i32_be, i32_le, u64_be, u64_le};
                let (off, len) = if be { (i32_be(&ob, 0), u64_be(&lb, 0)) } else { (i32_le(&ob, 0), u64_le(&lb, 0)) };
                let (Some(off), Some(len)) = (off, len) else { break };
                let addr = base.wrapping_add(off as i64 as u64);
                let Some(s) = self.slice_str_at(addr, len) else { break };
                items.push(format!("\"{}\"", escape(&s)));
            }
            if items.len() >= 2 {
                return Some((format!("[{}][{}]", items.join(", "), self.expr(idx_p, 0)), 16));
            }
        }
        None
    }
}

/// Evaluate a Rust slice length expression `e` assuming boolean condition
/// `cond` has value `val` (e.g. `(x != 0) * 4 + 4` when `cond` is `x == 0`).
fn eval_len_for_cond(e: &Expr, cond: &Expr, val: bool, depth: u8) -> Option<u64> {
    if depth > 8 {
        return None;
    }
    if e == cond {
        return Some(u64::from(val));
    }
    if is_negated_cond(e, cond) {
        return Some(u64::from(!val));
    }
    match e {
        Expr::Const(n, _) => Some(*n),
        Expr::Zext(x, _, _) | Expr::Sext(x, _, _) | Expr::Trunc(x, _) => {
            eval_len_for_cond(x, cond, val, depth + 1)
        }
        Expr::Select(c, t, f) => {
            let take_t = if &**c == cond {
                val
            } else if is_negated_cond(c, cond) {
                !val
            } else {
                return None;
            };
            eval_len_for_cond(if take_t { t } else { f }, cond, val, depth + 1)
        }
        Expr::Bin(op, l, r, _) => {
            let a = eval_len_for_cond(l, cond, val, depth + 1)?;
            let b = eval_len_for_cond(r, cond, val, depth + 1)?;
            match op {
                BinOp::Add => Some(a.wrapping_add(b)),
                BinOp::Sub => Some(a.wrapping_sub(b)),
                BinOp::Mul => Some(a.wrapping_mul(b)),
                BinOp::Shl => Some(a.wrapping_shl(b as u32)),
                BinOp::Or => Some(a | b),
                BinOp::Xor => Some(a ^ b),
                BinOp::And => Some(a & b),
                _ => None,
            }
        }
        _ => None,
    }
}

fn strip_idx_ext(e: &Expr) -> &Expr {
    match e {
        Expr::Zext(x, _, _) | Expr::Sext(x, _, _) | Expr::Trunc(x, _) => strip_idx_ext(x),
        _ => e,
    }
}

/// Match `base + idx * scale` or `idx * scale + base` (or `idx << shift`) for a table load.
fn table_base_idx(addr: &Expr, scale: u64) -> Option<(u64, &Expr)> {
    let Expr::Bin(BinOp::Add, l, r, _) = addr else {
        return None;
    };
    let (base, scaled) = match (&**l, &**r) {
        (Expr::Global(b) | Expr::Const(b, _), s) | (s, Expr::Global(b) | Expr::Const(b, _)) => {
            (*b, s)
        }
        _ => return None,
    };
    let shift = scale.trailing_zeros() as u64;
    let idx = match scaled {
        Expr::Bin(BinOp::Mul, x, k, _) | Expr::Bin(BinOp::Mul, k, x, _)
            if matches!(&**k, Expr::Const(c, _) if *c == scale) =>
        {
            strip_idx_ext(x)
        }
        Expr::Bin(BinOp::Shl, x, k, _) if matches!(&**k, Expr::Const(c, _) if *c == shift) => {
            strip_idx_ext(x)
        }
        _ => return None,
    };
    Some((base, idx))
}

/// Match LLVM's relative-offset pointer table: `base + sext(load4(base + idx * 4))`.
fn rel_table_ptr(e: &Expr) -> Option<(u64, &Expr)> {
    let Expr::Bin(BinOp::Add, l, r, _) = e else {
        return None;
    };
    let (base, load_e) = match (&**l, &**r) {
        (Expr::Global(b) | Expr::Const(b, _), s) | (s, Expr::Global(b) | Expr::Const(b, _)) => {
            (*b, s)
        }
        _ => return None,
    };
    let load = match load_e {
        Expr::Sext(x, 4, 8) => &**x,
        _ => return None,
    };
    let Expr::Load(addr, 4, _) = load else {
        return None;
    };
    let (tbase, idx) = table_base_idx(addr, 4)?;
    (tbase == base).then_some((base, idx))
}

/// Match a 64-bit length table load: `load8(len_base + idx * 8)`.
fn addr_table_len(e: &Expr) -> Option<(u64, &Expr)> {
    let Expr::Load(addr, 8, _) = e else {
        return None;
    };
    table_base_idx(addr, 8)
}

fn is_negated_cond(a: &Expr, b: &Expr) -> bool {
    let (Expr::Cmp(op1, l1, r1, _), Expr::Cmp(op2, l2, r2, _)) = (a, b) else {
        return false;
    };
    if l1 != l2 || r1 != r2 {
        return false;
    }
    matches!(
        (op1, op2),
        (CmpOp::Eq, CmpOp::Ne)
            | (CmpOp::Ne, CmpOp::Eq)
            | (CmpOp::Lt, CmpOp::Ge)
            | (CmpOp::Ge, CmpOp::Lt)
            | (CmpOp::Le, CmpOp::Gt)
            | (CmpOp::Gt, CmpOp::Le)
            | (CmpOp::Ult, CmpOp::Uge)
            | (CmpOp::Uge, CmpOp::Ult)
            | (CmpOp::Ule, CmpOp::Ugt)
            | (CmpOp::Ugt, CmpOp::Ule)
    )
}

/// If a 2-, 4-, or 8-byte integer constant in a comparison/xor is printable
/// ASCII (e.g. `0x682d` -> `"-h"`, `0x636c697070793a3a` -> `"clippy::"`),
/// return an inline `/* "..." */` annotation.
fn ascii_const_note(v: u64, w: u8, big_endian: bool) -> Option<String> {
    let n = match w {
        2 | 4 | 8 => w as usize,
        _ => return None,
    };
    let raw = if big_endian {
        let b = v.to_be_bytes();
        b[8 - n..].to_vec()
    } else {
        v.to_le_bytes()[..n].to_vec()
    };
    if !raw.iter().all(|&b| (0x20..=0x7e).contains(&b)) {
        return None;
    }
    // Skip splat masks like `0x20202020` / `0x2d2d2d2d` / `0x5f5f5f5f` unless
    // it's the 2-byte CLI separator `"--"`.
    if raw.iter().all(|&b| b == raw[0]) && !(n == 2 && raw[0] == b'-') {
        return None;
    }
    if !raw.iter().any(|&b| b.is_ascii_alphabetic() || b == b'-' || b == b':') {
        return None;
    }
    let s = std::str::from_utf8(&raw).ok()?;
    Some(format!(" /* \"{}\" */", escape(s)))
}

/// Bits masked out of a value (`x & 127`, widened or not).
pub(super) fn masked(e: &Expr) -> bool {
    match e {
        Expr::Zext(x, ..) | Expr::Sext(x, ..) | Expr::Trunc(x, _) => masked(x),
        Expr::Bin(BinOp::And, _, k, _) => matches!(**k, Expr::Const(..)),
        _ => false,
    }
}

/// Operations C doesn't do on a pointer at all (not `+`, `-`).
fn arith_op(op: BinOp) -> bool {
    !matches!(op, BinOp::Add | BinOp::Sub)
}

/// Printed C that starts with a cast to a pointer, `(char*)p + 4`, or is a
/// string: a pointer as C reads it (or one of its sums).
fn ptr_text(t: &str) -> bool {
    if t.starts_with('"') {
        return true;
    }
    let Some(rest) = t.strip_prefix('(') else { return false };
    let Some(close) = rest.find(')') else { return false };
    let ty = &rest[..close];
    ty.ends_with('*')
        && !ty.contains('(')
        && ty.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | ' ' | '*'))
        && rest.len() > close + 1
}

/// Loads of 8 bytes each, one after another from one address (a struct
/// passed in registers, read from memory): that address.
fn consecutive_words(args: &[Expr], word: u8) -> Option<&Expr> {
    fn split(e: &Expr) -> (Option<&Expr>, i64) {
        match e {
            Expr::Global(g) | Expr::Const(g, _) => (None, *g as i64),
            Expr::Bin(BinOp::Add, x, k, _) if let Expr::Const(c, _) = &**k => (Some(&**x), *c as i64),
            x => (Some(x), 0),
        }
    }
    let Some(Expr::Load(a0, w, _)) = args.first() else {
        return None;
    };
    if *w != word {
        return None;
    }
    if args.len() < 2 {
        return None;
    }
    let (b0, o0) = split(a0);
    for (k, x) in args.iter().enumerate().skip(1) {
        let Expr::Load(a, w, _) = x else { return None };
        let (b, o) = split(a);
        if *w != word || b != b0 || o != o0 + i64::from(word) * k as i64 {
            return None;
        }
    }
    Some(&**a0)
}

/// `*(T*)x & m`, under what widens it: the address, the bits, the bytes
/// loaded.
fn masked_load(e: &Expr) -> Option<(&Expr, u64, u8)> {
    match e {
        Expr::Zext(x, ..) => masked_load(x),
        Expr::Bin(BinOp::And, x, m, _) => {
            let Expr::Const(m, _) = **m else { return None };
            let mut x = &**x;
            let mut kept = 8;
            while let Expr::Zext(y, w, _) | Expr::Sext(y, w, _) | Expr::Trunc(y, w) = x {
                kept = kept.min(*w);
                x = y;
            }
            let Expr::Load(a, w, false) = x else { return None };
            (m != 0 && *w <= kept && *w < 8 && m < 1 << (8 * *w)).then_some((a, m, *w))
        }
        _ => None,
    }
}

/// What is converted as an unsigned number of 64 bits (`arm64::unsigned64`).
fn unsigned(e: &Expr) -> Option<&Expr> {
    match e {
        Expr::Call(c, args) if matches!(&**c, Callee::Named(n) if n == "__u64") => args.first(),
        _ => None,
    }
}
