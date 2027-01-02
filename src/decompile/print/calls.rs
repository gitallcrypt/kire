//! Calls: the callee's text, the arguments (function pointers, Go's
//! strings), virtual calls through a vtable.

use super::*;

impl Printer<'_> {
    /// The type of a function pointer as C writes it (`int (*)(void*,
    /// int)`), through typedefs (`in_func`).
    pub(super) fn fn_ptr_text(&self, e: &Expr) -> Option<String> {
        self.fn_ptr_text_of(crate::decompile::typing::expr_type(self, e)?.text)
    }

    /// The same of a type's name.
    pub(super) fn fn_ptr_text_of(&self, mut t: String) -> Option<String> {
        for _ in 0..8 {
            if t.contains("(*)") {
                return Some(t);
            }
            let bare = t.trim().trim_start_matches("const ").trim();
            // A pointer to a typedef'd function type (`handler*`).
            if let Some(base) = bare.strip_suffix('*')
                && let Some(f) = self.env.typedefs.get(base.trim())
                && crate::decompile::emit::function_type(f)
            {
                return Some(f.text.clone());
            }
            t = self.env.typedefs.get(bare)?.text.clone();
        }
        None
    }

    /// A call: `f(a, b)`, or a virtual call as the method it is
    /// (`s->area()`).
    /// The struct this function returns through memory its caller gives
    /// (its first parameter the hidden pointer), by its prototype.
    pub(super) fn ret_mem_self(&self) -> Option<crate::decompile::proto::CType> {
        let (int_regs, _) = crate::decompile::arg_reg_lists(self.f.conv);
        // (32-bit x86: the first stack argument; change 634.)
        let h = match crate::decompile::passes::hidden_result_reg(self.f.conv, &int_regs) {
            Some(r) => Loc::Reg(r),
            None if self.f.conv == crate::decompile::Conv::Cdecl32 && !crate::switches::on("KIRE_X86_RET_MEM_OFF") => {
                Loc::Stack(4, 4)
            }
            None => return None,
        };
        if !self.f.params.first().is_some_and(|(l, _)| *l == h)
            || crate::switches::on("KIRE_RET_MEM_SELF_OFF")
        {
            return None;
        }
        if let Some(p) = self.f.proto.as_ref() {
            return p.returns_in_memory(self.f.conv).then(|| p.ret.clone());
        }
        // (Without one, as the analysis found: the struct the hidden
        // pointer's type points at.)
        let n = self.f.ret_mem?;
        let t = self.param_decl(0)?.1.pointee.as_deref()?.clone();
        (t.kind == crate::decompile::proto::TKind::Aggregate && t.size == n && !t.text.contains('['))
            .then_some(t)
    }

    /// The struct a callee returns through memory the caller gives (a
    /// hidden pointer): its type, by the callee's prototype or as the
    /// analysis found.
    pub(super) fn ret_mem_type(&self, c: &Callee) -> Option<crate::decompile::proto::CType> {
        self.ctx
            .ret_mem_of(c, self.f.conv)
            .or_else(|| self.ctx.ret_mem_of(&Callee::Addr(self.compared_with(c)?), self.f.conv))
    }

    /// The function a pointer that is called is compared with somewhere in
    /// the function (`CallHints::compared`, change 1043): one of its type.
    fn compared_with(&self, c: &Callee) -> Option<u64> {
        // (The call being written, as the pass before found.)
        if let Some((x, g)) = &*self.compared.borrow()
            && x == c
        {
            return Some(*g);
        }
        let Callee::Ptr(e @ Expr::Loc(_)) = c else { return None };
        if crate::switches::on("KIRE_COMPARED_CALLEE_OFF") {
            return None;
        }
        let mut found = None;
        for s in self.f.blocks.iter().flat_map(|b| &b.stmts) {
            for x in s.exprs() {
                x.walk(&mut |x| {
                    if let Expr::Cmp(CmpOp::Eq | CmpOp::Ne, a, b, _) = x
                        && let Some(g) = match (&**a, &**b) {
                            (a, Expr::Global(g)) if a == e => Some(*g),
                            (Expr::Global(g), b) if b == e => Some(*g),
                            _ => None,
                        }
                        && (self.ctx.is_code)(g)
                    {
                        found = found.or(Some(g));
                    }
                });
            }
        }
        found
    }

    pub(super) fn call_text(&self, c: &Callee, args: &[Expr]) -> String {
        // (32-bit x86 on Windows, C that compiles: through a pointer whose
        // callee takes its arguments off, as one that does. Change 846.)
        let pops = self.call_pops.take();
        if self.ctx.compilable.get()
            && let Some(t) = self.callee_pops_call(c, args, pops)
        {
            return t;
        }
        // (C that compiles: through a function pointer whose type returns
        // a struct through memory (Win64's 16-byte `SDL_GUID`), the first
        // register holds the hidden pointer: the struct stored there and
        // the pointer the call gives back, `(*(SDL_GUID*)&var_28 =
        // (*drv->GetDeviceGUID)(edx), &var_28)`; it had passed the pointer
        // for the parameter, `(*drv->GetDeviceGUID)(&var_28)`, and
        // dereferenced the struct (x64 SDL3). Change 685,
        // `KIRE_PTR_RET_MEM_OFF`.)
        if self.ctx.compilable.get()
            && matches!(self.f.conv, crate::decompile::Conv::Win64 | crate::decompile::Conv::SysV)
            && !crate::switches::on("KIRE_PTR_RET_MEM_OFF")
            && let Callee::Ptr(_) = c
            && self.ctx.callee_proto(c).is_none()
            && let Some(p) = self.fn_ptr_proto(c)
            && !p.variadic
            && p.returns_in_memory(self.f.conv)
            && p.ret.kind == crate::decompile::proto::TKind::Aggregate
            && !p.ret.text.contains('[')
            && args.len() > p.params.len()
        {
            let hidden = self.expr(&args[0], 15);
            let call = self.call_text_plain(c, &args[1..]);
            return format!("(*({}*){hidden} = {call}, {hidden})", p.ret.declare("").trim_end());
        }
        self.call_text_plain(c, args)
    }

    /// The object an address says, as C++ names it (`s` for `&s`, for a
    /// reference and what refers to one; `*p`), and how its members are
    /// reached. None for one that takes more than a name.
    fn object(&self, e: &Expr) -> Option<(String, &'static str)> {
        let t = self.expr(e, 15);
        let name = |t: &str| {
            !t.is_empty()
                && !t.starts_with(|c: char| c.is_ascii_digit())
                && t.replace("->", ".").chars().all(|c| c.is_alphanumeric() || matches!(c, '_' | '.' | ':' | '[' | ']'))
        };
        if let Some(x) = t.strip_prefix('&').filter(|x| name(x)) {
            return Some((x.to_string(), "."));
        }
        if !name(&t) {
            return None;
        }
        let referred = self.c_type(e).is_some_and(|t| t.text.trim_end().ends_with('&'));
        Some(if referred { (t, ".") } else { (format!("*{t}"), "->") })
    }

    /// A call of an operator, and of what the library's inlined code does
    /// to a string, as C++ writes it, readable view: `os << name << '\n'`,
    /// `s = "text"`, `s.clear()`. Change 1020, `KIRE_OPERATORS_AS_CALLS`.
    pub(super) fn operator_text(&self, c: &Callee, args: &[Expr]) -> Option<String> {
        use crate::decompile::inlined::{CLEAR, DROP, MAKE, PUT, shift_name};
        if self.ctx.compilable.get() || args.is_empty() || crate::switches::on("KIRE_OPERATORS_AS_CALLS") {
            return None;
        }
        // A string or text given where the callee takes an object.
        let given = |e: &Expr| match e {
            Expr::StackAddr(_) | Expr::Param(..) | Expr::Loc(_) | Expr::Load(..) | Expr::Bin(..) => self.object(e).map(|t| t.0),
            e => Some(self.expr(e, 12)),
        };
        if let Callee::Named(n) = c
            && let n = n.as_str()
            && [MAKE, DROP, CLEAR].contains(&n)
        {
            let (s, dot) = self.object(&args[0])?;
            let p = if dot == "->" { &s[1..] } else { &s[..] };
            return Some(match (n, &args[1..]) {
                (DROP, _) => format!("{p}{dot}~string()"),
                (CLEAR, _) => format!("{p}{dot}clear()"),
                (_, []) => format!("{s} = \"\""),
                (_, [from]) => format!("{s} = {}", given(from)?),
                (_, more) => {
                    let more: Vec<String> = more.iter().map(|a| self.expr(a, 2)).collect();
                    format!("{s} = std::string({})", more.join(", "))
                }
            });
        }
        let name = match c {
            Callee::Named(n) => n.clone(),
            Callee::Addr(a) => (self.ctx.name_at)(*a)?,
            Callee::Ptr(_) => return None,
        };
        // (By its symbol where names are kept as they are.)
        if name.starts_with("_Z") && !self.ctx.demangled {
            return None;
        }
        // (libstdc++'s own name for a string's copy. Change 1086,
        // `KIRE_STRING_COPY_AS_CALL`.)
        if let [to, from] = args
            && name.starts_with("std::__cxx11::basic_string<")
            && name.ends_with("::_M_assign")
            && !crate::switches::on("KIRE_STRING_COPY_AS_CALL")
        {
            return Some(format!("{} = {}", self.object(to)?.0, given(from)?));
        }
        if let [to] = args
            && (name.starts_with("_ZNSo5flushEv") || name == "std::ostream::flush")
        {
            let (t, _) = self.object(to)?;
            return Some(format!("{}.flush()", t.trim_start_matches('*')));
        }
        let [to, what] = args else { return None };
        // (A number widened to be passed.)
        let mut what = what;
        while let Expr::Zext(x, ..) | Expr::Sext(x, ..) = what {
            what = x;
        }
        let op = shift_name(&name)?;
        let to = match to {
            Expr::Call(c, a) => match self.operator_text(c, a) {
                Some(t) => t,
                None => self.expr(to, 15),
            },
            // (A stream is nearly always referred to: `m_stream`.)
            to => {
                let (t, _) = self.object(to)?;
                t.strip_prefix('*').map(str::to_string).unwrap_or(t)
            }
        };
        let by_reference = name == PUT
            || self
                .ctx
                .callee_proto(c)
                .and_then(|p| p.params.last().map(|q| q.ty.text.trim_end().ends_with('&')))
                .unwrap_or(false)
            || matches!(what, Expr::StackAddr(_));
        let what = if by_reference { given(what)? } else { self.expr(what, 12) };
        Some(format!("{to} {op} {what}"))
    }

    fn call_text_plain(&self, c: &Callee, args: &[Expr]) -> String {
        // (The `va_list` itself, not its address. Change 1052.)
        if let Callee::Named(n) = c
            && n == crate::decompile::varargs::VA_START
            && let [Expr::StackAddr(o), last] = args
        {
            return format!("va_start({}, {})", self.slot_name(*o), self.expr(last, 2));
        }
        // (C that compiles: a compare's mask, `x > y ? -1 : 0`, given to a
        // vector operation: eight bytes of it, not the four of the `int`
        // it is in C, which left the upper half 0: `_mm_and_pd(..., 1.0)`
        // was 0 always. Change 970, `KIRE_MASK_ARG_INT`.)
        let mask = |a: &Expr| -> bool {
            let a = match a {
                Expr::Bits(x, 8, _) => x,
                a => a,
            };
            matches!(a, Expr::Select(_, y, n)
                if [y, n].iter().all(|k| matches!(***k, Expr::Const(..)))
                    && [y, n].iter().any(|k| matches!(***k, Expr::Const(v, 8) if (v as i64) < 0)))
        };
        if self.ctx.compilable.get()
            && matches!(c, Callee::Named(n) if n.starts_with("_mm_"))
            && args.iter().any(mask)
            && !crate::switches::on("KIRE_MASK_ARG_INT")
        {
            let v: Vec<Expr> = args
                .iter()
                .map(|a| if mask(a) { Expr::Literal(format!("(int64_t){}", self.expr(a, 16))) } else { a.clone() })
                .collect();
            return self.call_text_plain(c, &v);
        }
        if let Some(v) = self.struct_args_through_ptr(c, args) {
            return self.call_text(c, &v);
        }
        if let Some(t) = self.caught_method(c, args).or_else(|| self.virtual_call(c, args)) {
            return t;
        }
        // (An object's first member made or freed, its address the object's
        // own: `std::string::~string(&log->head)`, not `(log)`. Change
        // 1019.)
        if !self.ctx.compilable.get()
            && let Callee::Named(n) = c
            && {
                use crate::decompile::inlined::{CLEAR, DROP, MAKE};
                [MAKE, DROP, CLEAR].contains(&n.as_str())
            }
            && let Some(first @ (Expr::Param(..) | Expr::Loc(_) | Expr::StackAddr(_))) = args.first()
            && let Some(m) = crate::decompile::typing::whole_access(self, first, 32)
            && !m.segs.is_empty()
            && m.ty.text.contains("string")
        {
            let mut v = args.to_vec();
            v[0] = Expr::Literal(format!("&{}", self.path(&m)));
            return self.call_text_plain(c, &v);
        }
        if let Some(t) = self.operator_text(c, args) {
            return t;
        }
        // A parameter passed where a library function takes a double
        // (32-bit x86's `fld qword [esp+4]; call __CIfmod` is `fmod(a1,
        // ...)`, the parameter typed by its other uses): its bits as the
        // double, not converted.
        if let Callee::Named(n) = c
            && args.iter().any(|a| matches!(a, Expr::Param(_, 8)))
            && let Some(p) = self.ctx.named_proto(n)
        {
            let mut changed = false;
            let v: Vec<Expr> = args
                .iter()
                .enumerate()
                .map(|(k, a)| match a {
                    Expr::Param(i, 8)
                        if !self.param_is_float(*i)
                            && p.params.get(k).is_some_and(|q| q.ty.is_float() && q.ty.size == 8) =>
                    {
                        changed = true;
                        Expr::Bits(Box::new(a.clone()), 8, true)
                    }
                    a => a.clone(),
                })
                .collect();
            if changed {
                return self.call_text(c, &v);
            }
        }
        // The other way: a whole number moved through a float register on
        // its way (32-bit ARM's `vldr d7, [sp, #24]; vstr d7, [sp]` for a
        // `sqlite3_uint64`): the number, not a double, which C converts.
        // SQLite's `sqlite3_bind_blob64`. Change 976,
        // `KIRE_NUMBER_AS_FLOAT_ARG`.
        if args.iter().any(|a| matches!(a, Expr::Bits(_, 4 | 8, true)))
            && !crate::switches::on("KIRE_NUMBER_AS_FLOAT_ARG")
            && let Some(p) = self.ctx.callee_proto(c)
        {
            use crate::decompile::proto::TKind;
            let number = |k: usize, a: &Expr| -> Option<Expr> {
                let Expr::Bits(x, w, true) = a else { return None };
                let t = &p.params.get(k)?.ty;
                let whole = |t: &crate::decompile::proto::CType| {
                    matches!(t.kind, TKind::Int | TKind::Uint | TKind::Pointer) && t.size == u32::from(*w)
                };
                (whole(t) && !x.is_float() && self.c_type(x).is_some_and(|t| whole(&t))).then(|| (**x).clone())
            };
            let v: Vec<Option<Expr>> = args.iter().enumerate().map(|(k, a)| number(k, a)).collect();
            if v.iter().any(Option::is_some) {
                let v: Vec<Expr> = args.iter().zip(v).map(|(a, x)| x.unwrap_or_else(|| a.clone())).collect();
                return self.call_text(c, &v);
            }
        }
        // (32-bit ARM's EABI float conversions take the double's bits in
        // r0:r1 (`long long __fixdfdi(long long bits)`): a float variable
        // passed is its bits, not converted to an integer, Lua's
        // `luaV_flttointeger`. Change 611, `KIRE_A32_CONV_BITS_OFF`.)
        if self.ctx.arm32 && !crate::switches::on("KIRE_A32_CONV_BITS_OFF") {
            let name = match c {
                Callee::Named(n) => Some(n.clone()),
                // (By its own name where C that compiles calls it by
                // address, `sub_8b624` for `__fixdfdi`: change 718.)
                Callee::Addr(a) => self.ctx.own_name_at(*a),
                _ => None,
            };
            // (Float to integer: `__fixdfdi` a double's 8 bytes,
            // `__fixsfdi` a float's 4.)
            let width = name
                .as_deref()
                .filter(|n| {
                    let m = n.trim_start_matches('_');
                    crate::decompile::proto::base_abi_on_arm(n) && (m.starts_with("fix") || m.starts_with("aeabi_d2") || m.starts_with("aeabi_f2"))
                })
                .map(|n| if n.contains("df") || n.contains("_d2") { 8u8 } else { 4 });
            let floaty = |a: &Expr| {
                !matches!(a, Expr::Bits(..))
                    && (self.c_type(a).is_some_and(|t| t.is_float())
                        || matches!(a, Expr::Loc(Loc::Reg(r) | Loc::Web(r, _)) if self.vector(*r))
                        || a.is_float())
            };
            if let Some(w) = width
                && args.first().is_some_and(floaty)
            {
                let mut v = args.to_vec();
                v[0] = Expr::Bits(Box::new(v[0].clone()), w, false);
                return self.call_text(c, &v);
            }
        }
        // C that compiles, 32-bit Windows: a function of the binary
        // without a prototype that takes its arguments off (stdcall,
        // thiscall, fastcall: `Ctx::guessed_conv`) given as many as it
        // takes, 0 for those the code didn't set (a push the analysis
        // took for something else), past them left out where they hold no
        // call (declared with that many: clang wants a prototype).
        if self.ctx.compilable.get()
            && let Callee::Addr(a) = c
            && let Some((_, n)) = self.ctx.guessed_conv(*a)
            && args.len() != n
            && args[n.min(args.len())..].iter().all(|x| !x.has_call())
        {
            let mut v: Vec<Expr> = args.iter().take(n).cloned().collect();
            while v.len() < n {
                v.push(Expr::c(0, 4));
            }
            return self.call_text(c, &v);
        }
        // C that compiles: floats compared, where one is a vector.
        if self.ctx.compilable.get()
            && matches!(c, Callee::Named(n) if n == "__isunordered")
            && args.len() == 2
        {
            let w = if args.iter().any(|a| a.width() == 4) {
                4
            } else {
                8
            };
            let text: Vec<String> = args
                .iter()
                .map(|a| self.low_lane(a, w).unwrap_or_else(|| self.expr(a, 3)))
                .collect();
            return format!("__isunordered({})", text.join(", "));
        }
        // C that compiles: a rounding helper's argument a whole vector
        // (`__rnd_mode(v0, 1)`): its low lane (change 489); each of the
        // fused multiply-add's (change 490).
        if self.ctx.compilable.get()
            && let Callee::Named(n) = c
            && (n.starts_with("__rnd_") || n.starts_with("__fused_madd") || matches!(n.as_str(), "__rsqrtss" | "__rcpss"))
            && !args.is_empty()
        {
            let w = if n.ends_with('f') || n.ends_with("ss") { 4 } else { 8 };
            let all = n.starts_with("__fused_madd");
            // (A constant there is the float's bits, from the constant
            // pool: the number, as in float arithmetic; it had been the
            // integer, converted. Change 491, `KIRE_HELPER_CONST_BITS`.)
            let number = |a: &Expr| match *a {
                Expr::Const(v, _) if !crate::switches::on("KIRE_HELPER_CONST_BITS") => {
                    let f = if w == 4 { f32::from_bits(v as u32) as f64 } else { f64::from_bits(v) };
                    Some(if w == 4 { single_text(f) } else { float_text(f) })
                }
                _ => None,
            };
            let lanes: Vec<Option<String>> = args
                .iter()
                .enumerate()
                .map(|(k, a)| (k == 0 || all).then(|| number(a).or_else(|| self.low_lane(a, w))).flatten())
                .collect();
            if lanes.iter().any(|l| l.is_some()) {
                let text: Vec<String> = args
                    .iter()
                    .zip(lanes)
                    .map(|(a, l)| l.unwrap_or_else(|| self.expr(a, 16)))
                    .collect();
                return format!("{n}({})", text.join(", "));
            }
        }
        // C that compiles: a `double` given where the callee takes a
        // whole vector register (AArch64's `long double`, `floats16`):
        // made one, `__vec_f64(x)` (change 625: AArch64 libm's
        // `sub_53040(a2, 0.0)`, a `__m128` comparison). The arguments
        // being its integer ones, then its float ones.
        // `KIRE_FLOAT16_RESULT_OFF`.
        if self.ctx.compilable.get()
            && let Callee::Addr(t) = c
            && !crate::switches::on("KIRE_FLOAT16_RESULT_OFF")
            // (Where `long double` is 16 bytes only: on Windows a callee
            // copying its `double` whole isn't given a vector, `atan(x)`,
            // not `atan(__vec_f64(x))` against its `double atan(double)`:
            // MSVC ARM64 SDL3's `SDL_atan_REAL`. `KIRE_FLOAT16_EVERYWHERE`.)
            && self.float_type(16) == "__m128"
            && let Some(s) = self.ctx.known_ref().get(t).cloned()
            && !s.floats16.is_empty()
            && s.stack_args == Some(0)
            && args.len() == s.args + s.fargs
        {
            let wide = |a: &Expr| {
                a.width() == 16
                    || self.c_type(a).is_some_and(|t| t.size == 16)
                    || match a {
                        Expr::Loc(Loc::Reg(r)) => {
                            (self.vector(*r) && self.vector_width(*r, 0) == 16)
                                || self.f.params.contains(&(Loc::Reg(*r), 16))
                        }
                        Expr::Loc(Loc::Web(r, n)) => self.vector(*r) && self.vector_width(*r, *n) == 16,
                        Expr::Call(c, _) => match &**c {
                            Callee::Addr(t) => self
                                .ctx
                                .known_ref()
                                .get(t)
                                .is_some_and(|q| q.ret_type.as_ref().is_some_and(|r| r.size == 16)),
                            _ => false,
                        },
                        Expr::Param(i, w) => {
                            *w == 16
                                || self.f.params.get(*i as usize).is_some_and(|p| p.1 == 16)
                                || self.param_decl(*i).is_some_and(|(_, t)| t.size == 16)
                        }
                        _ => false,
                    }
            };
            if s.floats16.iter().any(|&k| args.get(s.args + k as usize).is_some_and(|a| !wide(a)))
                && let Some(name) = self.call_text(c, &[]).strip_suffix("()").map(str::to_string)
            {
                let text: Vec<String> = args
                    .iter()
                    .enumerate()
                    .map(|(i, a)| {
                        let k = i.checked_sub(s.args);
                        if k.is_some_and(|k| s.floats16.contains(&(k as u8))) && !wide(a) {
                            format!("__vec_f64({})", self.expr(a, 16))
                        } else {
                            self.expr(a, 16)
                        }
                    })
                    .collect();
                return format!("{name}({})", text.join(", "));
            }
        }
        // C that compiles: a whole vector passed to a function declared
        // with its float parameters (`float f(float)`, `float_sig_of`): its
        // low lane (change 492).
        if self.ctx.compilable.get()
            && let Callee::Addr(t) = c
            && let Some((_, ps)) = crate::decompile::float_sig_of(self.ctx, *t)
        {
            let ws: Vec<u8> = ps.split(", ").map(|p| if p == "float" { 4 } else { 8 }).collect();
            let lanes: Vec<Option<String>> = args
                .iter()
                .enumerate()
                .map(|(k, a)| ws.get(k).and_then(|w| self.low_lane(a, *w)))
                .collect();
            if lanes.iter().any(|l| l.is_some())
                && let Some(name) = self.call_text(c, &[]).strip_suffix("()").map(str::to_string)
            {
                let text: Vec<String> = args
                    .iter()
                    .zip(lanes)
                    .map(|(a, l)| l.unwrap_or_else(|| self.expr(a, 16)))
                    .collect();
                return format!("{name}({})", text.join(", "));
            }
        }
        // C that compiles, Win64: a whole vector passed where a function of
        // the binary takes a float in its vector register (`wfloats`): its
        // low lane (mingw Lua's `lua_pushnumber(a1, __lo_f64(xmm1))` after
        // `sqrtsd`, change 779). Not where a prototype says, below: its
        // `float` is the low 4 bytes (MSVC SDL3's
        // `SDL_PrivateJoystickSensorRate(..., __lo_f64(...))` with the PDB
        // passed the double, agree -> differ at MSVC c782; change 785).
        if self.ctx.compilable.get()
            && self.f.conv == crate::decompile::Conv::Win64
            && (crate::switches::on("KIRE_WIN64_LANE_PROTO_KEPT") || self.ctx.callee_proto(c).is_none())
            && let Callee::Addr(t) = c
            && let Some(s) = self.ctx.known_ref().get(t).filter(|s| !s.wfloats.is_empty()).cloned()
        {
            let lanes: Vec<Option<String>> = args
                .iter()
                .enumerate()
                .map(|(k, a)| {
                    if !s.wfloats.contains(&(k as u8)) {
                        return None;
                    }
                    let w = match s.param_types.get(k) {
                        Some(Some(t)) if t.kind == crate::decompile::proto::TKind::Float && t.size == 4 => 4,
                        _ => 8,
                    };
                    self.low_lane(a, w)
                })
                .collect();
            if lanes.iter().any(|l| l.is_some())
                && let Some(name) = self.call_text(c, &[]).strip_suffix("()").map(str::to_string)
            {
                let text: Vec<String> = args
                    .iter()
                    .zip(lanes)
                    .map(|(a, l)| l.unwrap_or_else(|| self.expr(a, 16)))
                    .collect();
                return format!("{name}({})", text.join(", "));
            }
        }
        // Pseudo-Rust: map 1-arg C bit-manipulation builtins to Rust methods.
        if self.rust_mode()
            && let Callee::Named(n) = c
            && args.len() == 1
            && let Some(method) = match n.as_str() {
                "__builtin_bswap16" | "__builtin_bswap32" | "__builtin_bswap64" => {
                    Some("swap_bytes")
                }
                "__builtin_clz" | "__builtin_clzl" | "__builtin_clzll" => Some("leading_zeros"),
                "__builtin_ctz" | "__builtin_ctzl" | "__builtin_ctzll" => Some("trailing_zeros"),
                "__builtin_popcount" | "__builtin_popcountl" | "__builtin_popcountll" => {
                    Some("count_ones")
                }
                "__builtin_bitreverse8"
                | "__builtin_bitreverse16"
                | "__builtin_bitreverse32"
                | "__builtin_bitreverse64" => Some("reverse_bits"),
                _ => None,
            }
        {
            let x = self.expr(&args[0], 16);
            let x = if x.contains(" as ") && !(x.starts_with('(') && x.ends_with(')')) {
                format!("({x})")
            } else {
                x
            };
            return format!("{x}.{method}()");
        }
        // Pseudo-Go: resolve interface `itab` method calls and rewrite Go
        // runtime builtins (`newobject`, `makeslice`, `makemap`, `makechan`,
        // `chansend1`, `chanrecv1`, `closechan`, `newproc`, `gopanic`,
        // `mapassign*`, `mapaccess1*`, `mapdelete*`, `concatstring*`, etc.).
        if self.go_mode()
            && let Some(s) = self.go_call_text(c, args)
        {
            return s;
        }
        // An atomic update (`lock xadd`): its address as wide as the value,
        // the member there when its type is that wide, else a cast (a
        // reference count where struct recovery joined a wider member).
        if let Callee::Named(n) = c
            && (n.starts_with("__atomic_") || n.starts_with("__sync_"))
            && let [a, v, rest @ ..] = args
        {
            let load = self.expr(&Expr::Load(Box::new(a.clone()), v.width(), false), 2);
            let addr = match load.strip_prefix('*') {
                Some(x) => x.to_string(),
                // (The low part of a wider member, `(int32_t)r14->f_8`: its
                // address as one to that. Change 1107,
                // `KIRE_ATOMIC_OF_A_CAST`.)
                None if let ty = int_type(v.width(), true)
                    && let Some(x) = load.strip_prefix(&format!("({ty})"))
                    && !crate::switches::on("KIRE_ATOMIC_OF_A_CAST") =>
                {
                    format!("({ty}*)&{x}")
                }
                None => format!("&{load}"),
            };
            let mut text = vec![addr, self.expr(v, 16)];
            text.extend(rest.iter().map(|x| self.expr(x, 16)));
            return format!("{n}({})", text.join(", "));
        }
        // C that compiles: through a function pointer whose type doesn't
        // fit the call (fewer arguments than it takes, a result used that
        // it doesn't give), as through one that takes anything.
        if self.ctx.compilable.get()
            && let Callee::Ptr(e) = c
            && let Some(t) = self.fn_ptr_text(e)
            && let Some(i) = crate::decompile::proto::outside_parens(&t, "(*)")
            && let Some(n) = fn_ptr_params(&t[i + 3..])
            && (n > args.len()
                || (self.result_used.get() && t[..i].trim() == "void")
                || self.structs_as_numbers(c, args))
        {
            let text = self.go_strings(args);
            // (Returning what the function the slot first holds returns,
            // as the rule after this does: SQLite's `osRmdir(z) < 0` in
            // `dotlockUnlock`, `rmdir`'s int, not an `int64_t` whose upper
            // half the comparison reads. Change 962,
            // `KIRE_FNPTR_CAST_RET_OFF`.)
            let ret = self
                .ctx
                .init_proto(e)
                .and_then(|p| scalar_c(&p.ret))
                .filter(|_| !crate::switches::on("KIRE_FNPTR_CAST_RET_OFF"))
                .unwrap_or("int64_t");
            return format!("(({ret} (*)()){})({})", self.ptr_operand(e), text.join(", "));
        }
        // C that compiles: through a pointer in writable data that first
        // holds an import (SQLite's `aSyscall[4].pCurrent`, declared `void
        // (*)(void)`, `stat` at first): the import's arguments, through it
        // as through one that takes anything.
        // (Returning what the import returns: `rmdir`'s -1 as an int, not
        // 0xffffffff in an `int64_t` that `>= 0` then takes for success.)
        if self.ctx.compilable.get()
            && let Callee::Ptr(e) = c
            && self.ctx.init_slot(e).is_some()
        {
            let text = self.go_strings(args);
            let ret = self
                .ctx
                .init_proto(e)
                .and_then(|p| scalar_c(&p.ret))
                .filter(|_| !crate::switches::on("KIRE_WRITABLE_SLOTS_RET_OFF"))
                .unwrap_or("int64_t");
            return format!("(({ret} (*)()){})({})", self.ptr_operand(e), text.join(", "));
        }
        // C that compiles: through what C doesn't take for a function
        // pointer (a variable declared as a number), as through one.
        if self.ctx.compilable.get()
            && let Callee::Ptr(e) = c
            && self.fn_ptr_text(e).is_none()
            && self.ctx.via(c).is_none()
        {
            let text = self.go_strings(args);
            // (A virtual method whose object's type isn't known here:
            // returning what it does.)
            // (Or the function its pointer is compared with.)
            let known = || self.ctx.callee_proto(&Callee::Addr(self.compared_with(c)?)).filter(|p| !p.ret.is_void());
            let ret = self.ctx.vcall_proto(c).or_else(known).map(|p| self.method_result(&p)).unwrap_or_default();
            let ret = if ret.is_empty() { "int64_t" } else { &ret };
            return format!("(({ret} (*)()){})({})", self.ptr_operand(e), text.join(", "));
        }
        // Through a typed function pointer: the arguments it takes (the
        // registers it doesn't read hold nothing for it).
        let args = match c {
            Callee::Ptr(e)
                if let Some(t) = self.fn_ptr_text(e)
                    && let Some(i) = crate::decompile::proto::outside_parens(&t, "(*)")
                    && let Some(n) = fn_ptr_params(&t[i + 3..])
                    && n < args.len()
                    // (A struct among them takes more than one register.)
                    && !self.structs_as_numbers(c, args) =>
            {
                &args[..n]
            }
            _ => args,
        };
        let mut text = self.go_strings(args);
        // Rust panic/unwrap/expect/bounds-check calls carry a `core::panic::Location`
        // pointer (`{ file: &str, line: u32, col: u32 }`) in `.rdata`/`.rodata`:
        // decode it as `Location("file.rs:line:col")` in readability mode.
        if self.ctx.rust && !self.ctx.compilable.get() {
            let proto = self.ctx.callee_proto(c);
            let is_panic = match c {
                Callee::Named(n) => is_rust_panic_name(n),
                Callee::Addr(t) => (self.ctx.name_at)(*t).is_some_and(|n| is_rust_panic_name(&n)),
                Callee::Ptr(_) => false,
            };
            let mut saw_fmt_template = false;
            for (i, a) in args.iter().enumerate() {
                let pname = proto
                    .as_ref()
                    .and_then(|p| p.params.get(i))
                    .and_then(|q| q.name.as_deref());
                if pname == Some("fmt_template")
                    && let Some(addr) = self.const_u64(a, 0, true)
                    && let Some(fmt) = self.rust_fmt_template_at(addr)
                {
                    text[i] = fmt;
                    saw_fmt_template = true;
                    continue;
                }
                if saw_fmt_template
                    && pname == Some("args")
                    && let Some(unpacked) = self.rust_fmt_args_list(&text[i])
                {
                    text[i] = unpacked;
                    continue;
                }
                let is_loc_param = pname == Some("loc");
                if (is_loc_param || is_panic)
                    && let Some(addr) = self.const_u64(a, 0, true)
                    && let Some(loc) = self.rust_panic_location_at(addr)
                {
                    text[i] = loc;
                }
            }
        }
        // A constant where the callee takes a `double` or a `float`: the
        // number its bits are (`lua_pushnumber(L, 3.141592653589793)`, not
        // `0x400921fb54442d18`, which C would convert as an integer).
        if let Some(p) = self.ctx.callee_proto(c) {
            for (i, a) in args.iter().enumerate() {
                let Some(q) = p.params.get(i) else { break };
                // (A negative constant where it takes a signed integer:
                // the negative number, `lua_touserdata(L, -1001001)`.)
                // (A character where the C library takes one as an `int`:
                // `strchr(what, 'S')`, not `strchr(what, 83)`; widened to
                // the register too.)
                let ch = match a {
                    Expr::Const(v, _) => Some(*v),
                    Expr::Zext(x, 4, 8) => match **x {
                        Expr::Const(v, _) => Some(v),
                        _ => None,
                    },
                    _ => None,
                };
                if q.ty.kind == crate::decompile::proto::TKind::Int
                    && let Some(v) = ch
                    && (0x20..0x7f).contains(&v)
                    && !crate::switches::on("KIRE_CHAR_CONSTS_OFF")
                    && let Some(name) = match c {
                        Callee::Named(n) => Some(n.clone()),
                        Callee::Addr(t) => (self.ctx.name_at)(*t),
                        Callee::Ptr(_) => None,
                    }
                    && char_param(&name) == Some(i)
                {
                    text[i] = match v as u8 as char {
                        '\\' => "'\\\\'".to_string(),
                        '\'' => "'\\''".to_string(),
                        ch => format!("'{ch}'"),
                    };
                    continue;
                }
                if q.ty.kind == crate::decompile::proto::TKind::Int
                    && matches!(q.ty.size, 4 | 8)
                    && let Expr::Const(v, _) = a
                {
                    let n = sign_extend(*v, q.ty.size as u8);
                    if n < 0 && n > i32::MIN as i64 {
                        text[i] = n.to_string();
                    }
                    continue;
                }
                if q.ty.kind != crate::decompile::proto::TKind::Float || !matches!(q.ty.size, 4 | 8)
                {
                    continue;
                }
                let w = q.ty.size as u8;
                let bits = match a {
                    Expr::Const(v, cw) if *cw == w || (*cw == 8 && w == 4 && *v >> 32 == 0) => *v,
                    Expr::Zext(x, 4, 8) if w == 4 => match **x {
                        Expr::Const(v, _) => v,
                        _ => continue,
                    },
                    // (Read from the constants as a number, and written as
                    // one: `SameLine(0.0f, -1.0f)`, not `0xbf800000`.
                    // Change 1050, `KIRE_FLOAT_ARG_LOADED_AS_INT`.)
                    Expr::Load(p, lw, false)
                        if *lw == w
                            && text[i].starts_with(|c: char| c.is_ascii_digit() || c == '-')
                            && !crate::switches::on("KIRE_FLOAT_ARG_LOADED_AS_INT") =>
                    {
                        let (Expr::Global(g) | Expr::Const(g, _)) = **p else { continue };
                        let Some(b) = (self.ctx.rodata)(g, usize::from(w)).filter(|b| b.len() == usize::from(w)) else { continue };
                        crate::decompile::read_ptr_endian(&b, u64::from(w), self.ctx.is_big_endian())
                    }
                    _ => continue,
                };
                let f = if w == 4 {
                    f32::from_bits(bits as u32) as f64
                } else {
                    f64::from_bits(bits)
                };
                text[i] = self.expr(&Expr::FConst(f, w), 0);
            }
        }
        // A vector variable where the callee takes a `double` (or a
        // number): its low lane.
        if self.ctx.compilable.get()
            && let Some(p) = self.ctx.callee_proto(c)
        {
            // (A 16-byte stack variable, `__m128`, too: clang Lua's
            // `math_modf`, `ceil(var_18)`, "passing '__m128' to parameter
            // of incompatible type 'double'". Change 964,
            // `KIRE_VEC_SLOT_SCALAR_OFF`. Only that argument, since 1050:
            // the others beside it had lost what is done for theirs.)
            let slot = |a: &Expr, t: &crate::decompile::proto::CType| -> Option<String> {
                let Expr::Loc(l @ Loc::Stack(_, 16)) = a else { return None };
                (t.kind == crate::decompile::proto::TKind::Float
                    && !crate::switches::on("KIRE_VEC_SLOT_SCALAR_OFF")
                    && self.c_type(&Expr::Loc(*l)).is_none_or(|t| t.text.trim() == "__m128"))
                .then(|| format!("{}({})", if t.size == 8 { "__lo_f64" } else { "__lo_f32" }, self.expr(a, 0)))
            };
            for (i, a) in args.iter().enumerate() {
                let Some(q) = p.params.get(i) else { break };
                if matches!(q.ty.size, 4 | 8)
                    && q.ty.kind != crate::decompile::proto::TKind::Aggregate
                    && let Some(v) = self.vec_scalar(
                        a,
                        q.ty.size as u8,
                        q.ty.kind == crate::decompile::proto::TKind::Float,
                    ).or_else(|| slot(a, &q.ty)).or_else(|| {
                        (q.ty.size == 4 && q.ty.kind == crate::decompile::proto::TKind::Float)
                            .then(|| self.first_of_pair(a))
                            .flatten()
                    })
                {
                    text[i] = v;
                }
            }
        }
        // (The same by its own code, without a prototype.)
        if self.ctx.compilable.get()
            && let Callee::Addr(t) = c
            && self.ctx.callee_proto(c).is_none()
            && let Some(known) = self.ctx.known_ref().get(t)
            && known.fargs > 0
            && args.len() == known.args + known.fargs
            && args.len() == text.len()
        {
            for k in &known.floats4 {
                let i = known.args + usize::from(*k);
                if let Some(v) = args.get(i).and_then(|a| self.first_of_pair(a)) {
                    text[i] = v;
                }
            }
        }
        // 32-bit ARM: a `va_list` is a struct of one pointer, passed in a
        // register; what the code passes is that pointer (`ap_2`, the
        // saved r2 and r3): one made of it (`*(va_list*)&(void*){ap_2}`).
        if self.ctx.compilable.get()
            && self.f.conv == crate::decompile::Conv::Aapcs32
            && !crate::switches::on("KIRE_ARM_VA_LIST_OFF")
            && let Some(p) = self.ctx.callee_proto(c)
        {
            for (i, a) in args.iter().enumerate() {
                let Some(q) = p.params.get(i) else { break };
                if q.ty.text.contains("va_list")
                    // (Not one put together as the struct already, 1004's.)
                    && !matches!(a, Expr::Call(k, _) if matches!(&**k, Callee::Named(n) if n.starts_with(crate::decompile::passes::STRUCT_ARG)))
                    && !self.c_type(a).is_some_and(|t| t.text.contains("va_list"))
                    && i < text.len()
                {
                    text[i] = format!("*(va_list*)&(void*){{{}}}", text[i]);
                }
            }
        }
        // AArch64 (not Windows or macOS): a `va_list` is a struct of 32
        // bytes, passed as the address of a copy: the struct there,
        // `vsnprintf(msg, 1024, fmt, *(va_list*)ap_2)` (Redis's
        // `serverLog`). Change 1039, `KIRE_A64_VA_LIST_OFF`.
        if self.ctx.compilable.get()
            && self.f.conv == crate::decompile::Conv::Aapcs64
            && !crate::switches::on("KIRE_A64_VA_LIST_OFF")
            && let Some(p) = self.ctx.callee_proto(c)
        {
            for (i, a) in args.iter().enumerate() {
                let Some(q) = p.params.get(i) else { break };
                if q.ty.text.trim_end().ends_with("va_list")
                    && !self.ctx.pe
                    && !matches!(a, Expr::Load(..) | Expr::Call(..))
                    && !self.c_type(a).is_some_and(|t| t.text.trim_end().ends_with("va_list"))
                    && i < text.len()
                {
                    text[i] = match text[i].strip_prefix('&') {
                        Some(v) if matches!(a, Expr::StackAddr(o) if self.slot_type(*o).is_some_and(|t| t.text.trim_end().ends_with("va_list"))) => {
                            v.to_string()
                        }
                        _ => format!("*(va_list*){}", self.expr(a, 15)),
                    };
                }
            }
        }
        // A number where the callee takes a struct of 1, 2, 4 or 8 bytes,
        // passed in a register or stack slot as those bits (MSVC's
        // `__crt_stdio_stream`, one FILE*; `D3D12_CPU_DESCRIPTOR_HANDLE`):
        // a struct made of the bits, `*(T*)&(uint64_t){(uint64_t)(x)}`,
        // since C converts no number to a struct (cl's C2440 in MSVC x64
        // Lua's `pushline`). Change 643, `KIRE_SCALAR_TO_STRUCT_ARGS_OFF`.
        if self.ctx.compilable.get()
            && !crate::switches::on("KIRE_SCALAR_TO_STRUCT_ARGS_OFF")
            && let Some(p) = self.ctx.callee_proto(c)
        {
            for (i, a) in args.iter().enumerate() {
                let Some(q) = p.params.get(i) else { break };
                // (Not a `va_list`, made of its pointer above: 32-bit ARM's
                // variadic functions had it wrapped twice, `lua_pushfstring`
                // in the Thumb Lua stand-in, 644.)
                if q.ty.kind == crate::decompile::proto::TKind::Aggregate
                    && matches!(q.ty.size, 1 | 2 | 4 | 8)
                    && !q.ty.text.contains('[')
                    && !q.ty.text.contains("va_list")
                    && !a.is_float()
                    && i < text.len()
                    // (Or of no known type, a number read from memory,
                    // `*(int32_t*)(x27_7 - 20)` for ARM64 SDL3's
                    // `SDL_SW_BlitTriangle`'s `SDL_Color`. Change 667.)
                    && match self.c_type(a) {
                        Some(t) => matches!(
                            t.kind,
                            crate::decompile::proto::TKind::Int
                                | crate::decompile::proto::TKind::Uint
                                | crate::decompile::proto::TKind::Pointer
                        ),
                        None => (matches!(a, Expr::Load(_, lw, false) if u32::from(*lw) == q.ty.size)
                            // (Or a register's variable, declared a number,
                            // `__acrt_stdio_free_stream(rcx)` in MSVC's C
                            // runtime. Change 925,
                            // `KIRE_SCALAR_VAR_TO_STRUCT_ARGS_OFF`.)
                            // (Or narrower, a 32-bit register's,
                            // zero-extended, `w8` for ARM64's
                            // `_CRT_DOUBLE`.)
                            || (matches!(a, Expr::Loc(Loc::Reg(_) | Loc::Web(..)))
                                && u32::from(a.width()) <= q.ty.size
                                && !crate::switches::on("KIRE_SCALAR_VAR_TO_STRUCT_ARGS_OFF")))
                            && !crate::switches::on("KIRE_SCALAR_TO_STRUCT_ARGS_OFF"),
                    }
                {
                    let it = int_type(q.ty.size as u8, false);
                    text[i] = format!("*({}*)&({it}){{({it})({})}}", q.ty.text, text[i]);
                }
            }
        }
        // (A stack slot whose variable is declared a float where the
        // callee takes a number or a pointer, or the other way round: the
        // slot's bytes as the parameter's type. An outgoing argument's slot
        // is one variable for every call that passes something there, x64
        // SDL3's `WIN_WindowProc` passing a `double var_1a8` for an
        // `SDL_VideoData*`. Change 661, `KIRE_ARG_SLOT_BITS_OFF`.)
        if self.ctx.compilable.get()
            && !crate::switches::on("KIRE_ARG_SLOT_BITS_OFF")
            && let Some(p) = self.ctx.callee_proto(c)
        {
            use crate::decompile::proto::TKind;
            for (i, a) in args.iter().enumerate() {
                let Some(q) = p.params.get(i) else { break };
                let (o, mut name) = match a {
                    Expr::Loc(Loc::Stack(o, _)) => (*o, self.expr(a, 16)),
                    Expr::Load(x, _, _) if let Expr::StackAddr(o) = **x => (o, self.slot_name(o)),
                    _ => continue,
                };
                // (A part of a wider slot made a union of its parts, as
                // written, `var_50.f4`: of the kind the part is declared,
                // a float where floats move through it. x86 SDL3's
                // `_WIN_SetError(var_50.f4)` for a `char*`.)
                let member = i < text.len() && {
                    let mut it = text[i].splitn(2, '.');
                    let (head, tail) = (it.next().unwrap_or(""), it.next().unwrap_or(""));
                    !head.is_empty()
                        && head.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
                        && tail.starts_with('f')
                        && tail.len() > 1
                        && tail[1..].chars().all(|ch| ch.is_ascii_hexdigit())
                };
                // (And all of one, `var_28.v`, eight bytes. Change 1053.)
                let all = i < text.len()
                    && self.main_width(o) == 8
                    && text[i].strip_suffix(".v").is_some_and(|h| h == self.slot_name(o))
                    && !crate::switches::on("KIRE_DOUBLE_HALF_AS_FLOAT");
                let t = match self.declared_slot_type(o).filter(|_| !all) {
                    Some(t) => t,
                    None if member || all => {
                        let w = self.main_width(o);
                        let float = self.slot_is_float(o, w);
                        name = text[i].clone();
                        crate::decompile::proto::CType {
                            text: String::new(),
                            size: u32::from(w),
                            kind: if float { TKind::Float } else { TKind::Int },
                            pointee: None,
                        }
                    }
                    None => continue,
                };
                let number = |k: TKind| matches!(k, TKind::Int | TKind::Uint | TKind::Pointer);
                if ((q.ty.kind == TKind::Float && number(t.kind)) || (number(q.ty.kind) && t.kind == TKind::Float))
                    && matches!(q.ty.size, 1 | 2 | 4 | 8)
                    && q.ty.size <= t.size
                    && !q.ty.text.contains('(')
                    && !q.ty.text.contains('[')
                    && name.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '.')
                    && i < text.len()
                {
                    text[i] = format!("*({}*)&{name}", q.ty.text.trim());
                }
            }
        }
        // (Memory read as a float where the callee takes a number or a
        // pointer as wide, `*(float*)((char*)&var_130 + 60)` for x86 SDL3's
        // `D3D12_UpdateViewport` passing its `SDL_Renderer*` from bytes of a
        // `Float4X4` local MSVC reused: the same bytes read as the
        // parameter's type. Change 669, `KIRE_ARG_SLOT_BITS_OFF` too.)
        if self.ctx.compilable.get()
            && !crate::switches::on("KIRE_ARG_SLOT_BITS_OFF")
            && let Some(p) = self.ctx.callee_proto(c)
        {
            use crate::decompile::proto::TKind;
            for (i, q) in p.params.iter().enumerate() {
                if i >= text.len() || i >= args.len() {
                    break;
                }
                if !matches!(q.ty.kind, TKind::Int | TKind::Uint | TKind::Pointer)
                    || q.ty.text.contains('(')
                    || q.ty.text.contains('[')
                {
                    continue;
                }
                let head = match q.ty.size {
                    4 => "*(float*)",
                    8 => "*(double*)",
                    _ => continue,
                };
                let Some(rest) = text[i].strip_prefix(head) else {
                    // (A float member or variable passed for a pointer as
                    // wide, MSVC x86 having kept the pointer in a PDB
                    // float's bytes: its bytes as the pointer,
                    // `D3D12_SetScissor(*(SDL_Renderer**)&var_6c.r, ...)`.
                    // Change 675, `KIRE_FLOAT_INTO_POINTER_OFF`.)
                    let lvalue = !text[i].is_empty()
                        && text[i].chars().all(|ch| ch.is_ascii_alphanumeric() || "_.[]>-".contains(ch));
                    let float_bits = || {
                        !crate::switches::on("KIRE_FLOAT_INTO_POINTER_OFF")
                        && matches!(&args[i], Expr::Load(..) | Expr::Loc(Loc::Stack(..)))
                        && u32::from(args[i].width()) == q.ty.size
                        && match self.c_type(&args[i]) {
                            Some(t) => t.is_float() && t.size == q.ty.size,
                            // (A part of a pair variable Kire made,
                            // `var_6c.r`: a float where the slot is one.)
                            None => matches!(&args[i], Expr::Loc(Loc::Stack(o, _)) if self.f.float_slots.contains(o)),
                        }
                    };
                    // (A struct of one pointer passed where the callee
                    // takes a pointer: C++'s conversion of a wrapper class,
                    // MSVC's C runtime's `__crt_stdio_stream` passed to
                    // `_lock_file(FILE*)`, which the PDB's prototype calls
                    // by value. Its bytes as the pointer, as the machine
                    // passes them, `_lock_file(*(_iobuf**)&stream)`. Change
                    // 925, `KIRE_STRUCT_INTO_POINTER_OFF`.)
                    let struct_bits = || {
                        !crate::switches::on("KIRE_STRUCT_INTO_POINTER_OFF")
                            && self
                                .c_type(&args[i])
                                .is_some_and(|t| t.kind == TKind::Aggregate && t.pointee.is_none() && t.size == q.ty.size)
                    };
                    if q.ty.kind == TKind::Pointer && lvalue && (float_bits() || struct_bits()) {
                        text[i] = format!("*({}*)&{}", q.ty.text.trim(), text[i]);
                    }
                    continue;
                };
                // (One operand: a parenthesized address or `&name`.)
                let whole = if let Some(inner) = rest.strip_prefix('(') {
                    let mut depth = 1i32;
                    let mut end = None;
                    for (k, ch) in inner.char_indices() {
                        match ch {
                            '(' => depth += 1,
                            ')' => {
                                depth -= 1;
                                if depth == 0 {
                                    end = Some(k);
                                    break;
                                }
                            }
                            _ => {}
                        }
                    }
                    end == Some(inner.len() - 1)
                } else {
                    rest.strip_prefix('&').is_some_and(|n| !n.is_empty() && n.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '.'))
                };
                if whole {
                    text[i] = format!("*({}*){rest}", q.ty.text.trim());
                }
            }
        }
        // A 32-bit value where the callee takes 64 bits (`size_t n`): the
        // processor zero-extended it; C would sign-extend an `int`. (In
        // 32-bit code too, since change 400: `sqlite3DbRealloc(db, p, u64
        // n)` passed an `int32_t` with r3 = 0, `KIRE_ZEXT_ARGS32_OFF`: as
        // before.)
        let code32 = self.f.full == 4 && !crate::switches::on("KIRE_ZEXT_ARGS32_OFF");
        if (self.f.full == 8 || code32)
            && let Some(p) = self.ctx.callee_proto(c)
        {
            for (i, a) in args.iter().enumerate() {
                let Some(q) = p.params.get(i) else { break };
                if q.ty.size != 8 || q.ty.kind == crate::decompile::proto::TKind::Float {
                    continue;
                }
                let narrow = match a {
                    Expr::Zext(x, 4, 8) => !x.is_condition() && !matches!(**x, Expr::Const(..)),
                    Expr::Loc(l @ (Loc::Reg(_) | Loc::Web(..))) if self.f.full == 8 => {
                        let (r, n) = match l {
                            Loc::Web(r, n) => (*r, *n),
                            Loc::Reg(r) => (*r, 0),
                            _ => continue,
                        };
                        !self.vector(r)
                            // (The parameter itself; not a later value in its
                            // register, `edi_2`, which C widened with its
                            // sign. Change 1000, `KIRE_ZEXT_ARG_WEBS_OFF`.)
                            && !(self.param_regs.contains_key(&r)
                                && (n == 0 || crate::switches::on("KIRE_ZEXT_ARG_WEBS_OFF")))
                            && self.declared_width(r, n) == 4
                            && self
                                .var_info(if n == 0 {
                                    crate::decompile::typing::Var::Reg(r)
                                } else {
                                    crate::decompile::typing::Var::Web(r, n)
                                })
                                .is_none_or(|v| v.name.is_none())
                    }
                    _ => false,
                };
                if narrow && self.sign_of(a, &text[i]) != Some(false) {
                    let t = &text[i];
                    let t = if t.chars().all(|c| c.is_alphanumeric() || c == '_') {
                        t.clone()
                    } else {
                        format!("({t})")
                    };
                    text[i] = format!("(uint32_t){t}");
                }
            }
        }
        // A byte or 16 bits kept in a variable of that width, the rest of the
        // register zero (`movzx`), passed where more is taken: C widens an
        // `int8_t` with its sign. Change 1000, `KIRE_NARROW_ARGS_SIGNED`.
        if !crate::switches::on("KIRE_NARROW_ARGS_SIGNED") {
            let proto = self.ctx.callee_proto(c);
            for (i, a) in args.iter().enumerate() {
                let (r, n) = match a {
                    Expr::Loc(Loc::Web(r, n)) => (*r, *n),
                    Expr::Loc(Loc::Reg(r)) => (*r, 0),
                    _ => continue,
                };
                if self.vector(r) || (n == 0 && self.param_regs.contains_key(&r)) {
                    continue;
                }
                let dw = self.declared_width(r, n);
                let taken = proto.as_ref().and_then(|p| p.params.get(i));
                if matches!(dw, 1 | 2)
                    && taken.is_none_or(|q| q.ty.size > u32::from(dw) && q.ty.kind != crate::decompile::proto::TKind::Float)
                    && self.sign_of(a, &text[i]) != Some(false)
                    && text[i].chars().all(|c| c.is_alphanumeric() || c == '_')
                {
                    text[i] = self.cast_str(&int_type(dw, false), &text[i], 16).0;
                }
            }
        }
        // A string's destination: the character array it is in.
        if let Callee::Named(n) = c
            && matches!(n.as_str(), "strcpy" | "wcscpy" | "memcpy" | "memset")
            && let Some(first) = args.first()
            // (The struct it starts, where that many bytes are the struct's:
            // `memset(&header, 0, 512)`, not its first member, `header.name`.)
            && !args.get(2).is_some_and(|n| {
                let n = match n {
                    Expr::Const(n, _) => *n,
                    Expr::Zext(x, ..) | Expr::Sext(x, ..) if let Expr::Const(n, _) = **x => n,
                    _ => return false,
                };
                let p = match first {
                    Expr::StackAddr(o) => crate::decompile::typing::stack_addr(self, *o),
                    a => crate::decompile::typing::addr_of(self, a),
                };
                p.is_some_and(|p| {
                    p.ty.kind == crate::decompile::proto::TKind::Aggregate
                        && p.ty.pointee.is_none()
                        && u64::from(p.ty.size) == n
                })
            })
            && let Some(d) = self.char_array_at(first)
        {
            text[0] = d;
        }
        let name = self.callee(c);
        // Library constants by name (`O_WRONLY | O_CREAT`, `AF_INET`);
        // not in C that compiles, which doesn't include the headers.
        if !self.ctx.compilable.get() {
            for (i, a) in args.iter().enumerate() {
                let (v, w) = match a {
                    Expr::Const(v, w) => (*v, *w),
                    Expr::Zext(x, _, _) | Expr::Sext(x, _, _) => match **x {
                        Expr::Const(v, w) => (v, w),
                        _ => continue,
                    },
                    _ => continue,
                };
                if let Some(t) =
                    crate::decompile::consts::symbolic(&name, i, v, w, self.ctx.platform)
                {
                    text[i] = t;
                } else if let Some(t) = self.enum_arg(c, i, v, w) {
                    text[i] = t;
                } else if let Some(t) = self.resource_arg(&name, i, v) {
                    // A resource by its id: what it is.
                    text[i] = format!("{} /* {t} */", text[i]);
                }
            }
        }
        if self.go_mode() {
            text = self.collapse_go_call_args(args, text);
        }
        let refs = self.references(c, args, &mut text);
        if let Some((o, rest)) = text.split_first()
            && let Some(t) = self.method_call(c, args, &name, o, rest, &refs)
        {
            return t;
        }
        format!("{name}({})", text.join(", "))
    }

    /// What is given for a reference, as C++ writes it, readable view: the
    /// object, `p.fail(why)`, not its address. Which were. Change 1093,
    /// `KIRE_REFERENCES_AS_ADDRESSES`.
    fn references(&self, c: &Callee, args: &[Expr], text: &mut [String]) -> Vec<bool> {
        let mut out = vec![false; text.len()];
        if self.ctx.compilable.get()
            || self.rust_mode()
            || self.go_mode()
            || crate::switches::on("KIRE_REFERENCES_AS_ADDRESSES")
        {
            return out;
        }
        let Some(p) = self.ctx.callee_proto(c).filter(|p| !p.returns_in_memory(self.f.conv)) else { return out };
        for (i, (e, t)) in args.iter().zip(text.iter_mut()).enumerate() {
            if p.params.get(i).is_some_and(|q| q.ty.text.trim_end().ends_with('&'))
                && let Some(x) = self.referred(e, t)
            {
                *t = x;
                out[i] = true;
            }
        }
        out
    }

    /// The object at the address `e`, said as `x`.
    fn referred(&self, e: &Expr, x: &str) -> Option<String> {
        // (One made there: `f(x = A(1))`.)
        if let Some(y) = x.strip_prefix("&(").and_then(|y| y.strip_suffix(')'))
            && y.split_once(" = ").is_some_and(|(o, _)| after_dot(o))
        {
            return Some(y.to_string());
        }
        match x.strip_prefix('&') {
            Some(y) => after_dot(y).then(|| y.to_string()),
            None if !after_dot(x) => None,
            None if self.c_type(e).is_some_and(|t| t.text.trim_end().ends_with('&')) => Some(x.to_string()),
            None => Some(format!("*{x}")),
        }
    }

    /// A method called at its address, as C++ writes it, readable view:
    /// `this->m_pState->ForceFlow`, `tokens.empty`, for
    /// `YAML::EmitterState::ForceFlow` given the object as `o`. Where debug
    /// information says it is a method (its first parameter is `this`) and
    /// the object is known to be of its class or one derived from it, whose
    /// own method of the name it isn't: otherwise the full name says what a
    /// reader can't see. Constructors stay functions (an object isn't made
    /// by a call of its method). Change 1086, `KIRE_METHODS_AS_FUNCTIONS`.
    /// An operator is written as one (`scanner_->skip(n)`, `last_ = why`).
    fn method_call(&self, c: &Callee, args: &[Expr], name: &str, o: &str, rest: &[String], refs: &[bool]) -> Option<String> {
        if self.ctx.compilable.get()
            || self.rust_mode()
            || self.go_mode()
            || !name.contains("::")
            || crate::switches::on("KIRE_METHODS_AS_FUNCTIONS")
        {
            return None;
        }
        // (A constructor's first parameter is `this` by any name: GCC's copy
        // of `std::string`'s from text has what its code says, `a1`,
        // `basic_string_2cc70(&msg, "...")`. Change 1096.)
        let bare = |n: &str| n.split('<').next().unwrap_or(n).to_string();
        let makes = |name: &str| {
            crate::decompile::names::last_scope(name).is_some_and(|(class, method)| {
                let own = bare(crate::decompile::names::last_scope(class).map_or(class, |x| x.1));
                bare(method).strip_prefix(&own).is_some_and(|x| {
                    x.is_empty() || x.strip_prefix('_').is_some_and(|x| x.bytes().all(|c| c.is_ascii_hexdigit()))
                })
            })
        };
        // (A library's, imported without a prototype: where the object is
        // exactly of the class whose function it is.)
        let proto = self.ctx.callee_proto(c);
        if let Some(p) = &proto
            && (p.params.first()?.name.as_deref() != Some("this") && !makes(name) || p.returns_in_memory(self.f.conv))
        {
            return None;
        }
        let (params, proto) = (proto.as_ref().map(|p| p.params.clone()).unwrap_or_default(), proto.is_some());
        // (Another's imported, where its symbol says it is no static
        // function: a `const` one.)
        let constant = || match c {
            Callee::Addr(a) => self.ctx.import_names.get(a).is_some_and(|m| m.starts_with("_ZNK")),
            _ => false,
        };
        if !proto && !name.starts_with("std::") && !constant() {
            return None;
        }
        let (class, method) = crate::decompile::names::last_scope(name)?;
        // (A constructor with its address, one of several: `RegEx_20070`.)
        let constructor = makes(name);
        // (A string's from text or another string is `s = "text"`, as
        // those the library's inlined code makes, 1088; any other class's
        // is `token = YAML::Token(type, mark)`, of an object that is here:
        // not through a pointer, which may be memory just allocated, nor a
        // base's part of one. Change 1093, `KIRE_CONSTRUCTORS_AS_FUNCTIONS`.)
        let text_at = |k: usize| params.get(k).is_some_and(|p| {
            let t = p.ty.text.trim_end();
            (t.ends_with('*') || t.ends_with('&')) && t.contains("char") && !t.starts_with("const std::allocator") && !t.starts_with("std::allocator")
        });
        let alone = match rest.len() {
            1 => true,
            2 => params.get(2).is_some_and(|p| p.ty.text.contains("std::allocator") && !p.ty.text.contains("basic_string")),
            _ => false,
        };
        // (Or, without a prototype, given text.)
        let text = alone && (text_at(1) || params.is_empty() && rest[0].starts_with('"'));
        if constructor && (!o.starts_with('&') || !text && (!proto || crate::switches::on("KIRE_CONSTRUCTORS_AS_FUNCTIONS"))) {
            return None;
        }
        // (Whether to make the virtual bases too is the compiler's: 1091.)
        let rest = match params.last() {
            Some(p) if constructor && p.name.as_deref() == Some("initVBases") && rest.len() + 1 == params.len() => &rest[..rest.len() - 1],
            _ => rest,
        };
        // What the object is.
        let e = args.first()?;
        // (A string made from text in a place nothing is known of, a piece
        // of a function's frame, `arg_10`: what is made says what it is.)
        if text
            && rest[0].starts_with('"')
            && let Some(x) = o.strip_prefix('&').filter(|x| after_dot(x))
            && let Expr::StackAddr(at) = e
            && crate::decompile::typing::stack_addr(self, *at).is_none_or(|p| p.ty.kind != crate::decompile::proto::TKind::Aggregate)
            && name.starts_with("std::")
            && name.contains("basic_string<char")
        {
            return Some(format!("{x} = {}", rest[0]));
        }
        let (t, referred) = match o.strip_prefix('&') {
            Some(_) => {
                let p = match e {
                    Expr::StackAddr(o) => crate::decompile::typing::stack_addr(self, *o),
                    e => crate::decompile::typing::addr_of(self, e),
                }?;
                (p.ty, false)
            }
            None => {
                let t = self.c_type(e).or_else(|| crate::decompile::typing::expr_type(self, e))?;
                let referred = t.text.trim_end().ends_with('&');
                (*t.pointee?, referred)
            }
        };
        let plain = |t: &str| {
            let t = t.trim().trim_start_matches("const ").trim_end_matches(" const");
            // (MSVC's function names have `class std::deque<struct T, ...>`
            // where its types have `std::deque<T,...>`.)
            let t = t.replace("struct ", "").replace("class ", "").replace("enum ", "").replace("union ", "");
            let t: String = t.chars().filter(|c| *c != ' ').collect();
            match t.as_str() {
                "std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>"
                | "std::basic_string<char,std::char_traits<char>,std::allocator<char>>"
                | "std::__cxx11::string" => "std::string".to_string(),
                _ => t,
            }
        };
        let class = plain(class);
        let text = text && class == "std::string";
        if constructor && !text && class == "std::string" && !rest.is_empty() {
            return None;
        }
        let rest = if constructor && text { &rest[..1] } else { rest };
        // Or a base of it, or its first member, whose address is the
        // object's: `this->INPUT.peek()` in yaml-cpp's `Scanner`, not
        // `YAML::Stream::peek(this)`.
        let (mut ty, mut inside, mut of_base) = (t, String::new(), false);
        for depth in 0.. {
            let r = self.env.record_of(&ty);
            if plain(&ty.text) == class || r.is_some_and(|r| plain(&r.name) == class) {
                break;
            }
            let first = || Some(r?.fields.iter().filter(|f| f.offset == 0));
            let base = first()?.find(|f| f.name == "base" || f.name.starts_with("base_"));
            let f = base.or_else(|| first()?.next())?;
            if depth > 16 || f.ty.kind != crate::decompile::proto::TKind::Aggregate || f.ty.text.contains('[') || f.bits.is_some() {
                return None;
            }
            of_base = base.is_some();
            if !of_base {
                inside.push('.');
                inside.push_str(&f.name);
            }
            ty = f.ty.clone();
        }
        // (A destructor's template arguments, its class's again, and those
        // of a library's own inner function, which the source doesn't have:
        // `~deque()`, `_M_realloc_insert(...)`.)
        let method = match method.find('<') {
            Some(i) if method.starts_with(['~', '_']) && method.ends_with('>') => &method[..i],
            _ => method,
        };
        // (A base's own, of a method the derived class has too.)
        let method = if of_base && self.env.virtuals.values().any(|m| m.values().any(|x| x.0 == method)) {
            format!("{}::{method}", crate::decompile::names::last_scope(&class).map_or(class.as_str(), |x| x.1))
        } else {
            method.to_string()
        };
        // The object, and what its members come after.
        let (object, before) = if let Some(x) = o.strip_prefix('&') {
            if !after_dot(x) {
                return None;
            }
            (format!("{x}{inside}"), format!("{x}{inside}."))
        } else {
            if !after_dot(o) {
                return None;
            }
            // (A smart pointer's `->` is its `get()`'s.)
            let p = [".get()", ".operator->()"].iter().find_map(|x| o.strip_suffix(x));
            let p = p.filter(|_| !crate::switches::on("KIRE_SMART_POINTERS_OFF")).unwrap_or(o);
            let arrow = if referred { "." } else { "->" };
            match inside.strip_prefix('.') {
                Some(x) => (format!("{p}{arrow}{x}"), format!("{p}{arrow}{x}.")),
                None => (if referred { o.to_string() } else { format!("*{o}") }, format!("{p}{arrow}")),
            }
        };
        // (With its address where the class has several: an operator's
        // arguments say which.)
        let op = method.strip_prefix("operator").map(|x| match x.rsplit_once('_') {
            Some((x, a)) if !a.is_empty() && a.bytes().all(|c| c.is_ascii_hexdigit()) => x,
            _ => x,
        });
        // (Where its result is used, as MSVC's and 32-bit ARM's give the
        // object's address: the assignment's.)
        let made = |t: String| if constructor && self.result_used.get() { format!("&({t})") } else { t };
        if constructor && !text {
            // (A part of another, its base or first member: as it was.)
            if of_base || !inside.is_empty() {
                return None;
            }
            let class = ty.text.trim().trim_start_matches("class ").trim_start_matches("struct ");
            return Some(made(format!("{object} = {class}({})", rest.join(", "))));
        }
        let op = if constructor { Some("=") } else { op };
        match (op, rest) {
            (Some("()"), _) => return Some(format!("{object}({})", rest.join(", "))),
            (Some("->"), []) => return Some(format!("{before}operator->()")),
            (Some(op @ ("=" | "+=" | "-=" | "==" | "!=" | "<" | "[]")), [x]) => {
                // What is given: by reference, the object it is the
                // address of.
                let e = args.get(1)?;
                let by_reference = match params.get(1) {
                    Some(p) => p.ty.text.trim_end().ends_with('&'),
                    None if x.starts_with('"') => false,
                    // (A library's without a prototype: by what is given,
                    // another of the class or text.)
                    None => {
                        let t = match e {
                            Expr::StackAddr(o) => crate::decompile::typing::stack_addr(self, *o).map(|p| p.ty),
                            e => self.c_type(e).and_then(|t| t.pointee.map(|t| *t)),
                        }?;
                        match plain(&t.text) {
                            t if t == class => true,
                            t if t == "char" => false,
                            _ => return None,
                        }
                    }
                };
                let x = match by_reference {
                    // (Said so already, `references`.)
                    true if params.get(1).is_some() => x.clone(),
                    true => self.referred(e, x)?,
                    false => x.clone(),
                };
                if by_reference && params.get(1).is_some() && refs.get(1) != Some(&true) {
                    return None;
                }
                let paren = |t: &str| if t.starts_with('*') { format!("({t})") } else { t.to_string() };
                return Some(match op {
                    "[]" => format!("{}[{x}]", paren(&object)),
                    "=" | "+=" | "-=" => made(format!("{object} {op} {x}")),
                    op => format!("({object} {op} {x})"),
                });
            }
            _ => {}
        }
        Some(format!("{before}{method}({})", rest.join(", ")))
    }

    /// Format a Go `(ptr, len)` string argument pair as a string literal,
    /// collapsed field (`p.Name`), or `string(ptr, len)`.
    fn go_str_pair(&self, ptr_e: &Expr, len_e: &Expr) -> String {
        if let Some(a) = match ptr_e {
            Expr::Global(a) => Some(*a),
            Expr::Const(a, 8) => Some(*a),
            _ => self.const_u64(ptr_e, 0, true),
        } && let Some(n) = self.const_u64(len_e, 0, true)
            && let Some(t) = self.slice_str_at(a, n)
        {
            return format!("\"{}\"", escape(&t));
        }
        let p = self.arg(ptr_e);
        let l = self.arg(len_e);
        if let Some(stem) = p.strip_suffix(".ptr")
            && l == format!("{stem}.len")
        {
            return stem.to_string();
        }
        format!("string({p}, {l})")
    }

    /// Is a register variable declared a `double` only ever given eight bytes
    /// as they are (loaded, or a struct's), not a `float` C makes one of?
    fn given_bytes(&self, l: &Loc) -> bool {
        let mut any = false;
        for s in self.f.blocks.iter().flat_map(|b| &b.stmts) {
            if !s.defs().contains(l) {
                continue;
            }
            let bytes = |e: &Expr| {
                let e = match e {
                    Expr::Bits(x, 8 | 16, _) => &**x,
                    e => e,
                };
                matches!(e, Expr::Load(_, 8, _) | Expr::Loc(Loc::Stack(_, 8)))
            };
            match &s.kind {
                crate::decompile::ir::StmtKind::Assign(_, e) if bytes(e) => any = true,
                // (What a call leaves there, nothing reads.)
                crate::decompile::ir::StmtKind::Call { ret, ret2, .. } if *ret != Some(*l) && *ret2 != Some(*l) => {}
                _ => return false,
            }
        }
        any
    }

    /// Two `float`s held together, given where the first is taken: it, not
    /// the `double` their bytes make converted. Change 1050,
    /// `KIRE_PAIR_AS_FLOAT_ARG`.
    pub(super) fn first_of_pair(&self, a: &Expr) -> Option<String> {
        use crate::decompile::proto::TKind;
        if crate::switches::on("KIRE_PAIR_AS_FLOAT_ARG") {
            return None;
        }
        match a {
            Expr::Load(p, 8, true) => Some(self.expr(&Expr::Load(p.clone(), 4, true), 0)),
            Expr::Bits(x, 8 | 16, true) if matches!(**x, Expr::Loc(Loc::Stack(_, 8))) => self.first_of_pair(x),
            // (A struct a call gave: its first member.)
            Expr::Loc(Loc::Stack(o, 8)) if *o >= crate::decompile::passes::STRUCT_LOCALS => {
                Some(self.expr(&Expr::Load(Box::new(Expr::StackAddr(*o)), 4, true), 0))
            }
            Expr::Loc(l @ (Loc::Reg(r) | Loc::Web(r, _)))
                if self.ctx.compilable.get()
                    && self.vector(*r)
                    && self.vector_width(*r, if let Loc::Web(_, n) = l { *n } else { 0 }) == 8
                    && self.c_type(a).is_none_or(|t| t.kind == TKind::Float && t.size == 8)
                    && self.given_bytes(l) =>
            {
                Some(format!("__lo_f32(__vec_f64({}))", self.expr(a, 0)))
            }
            _ => None,
        }
    }

    /// Collapse redundant Go ABI argument tuples in readability mode:
    /// - `("literal", const_len)` -> `"literal"`
    /// - `(x.Field.ptr, x.Field.len, x.Field.cap)` -> `x.Field`
    /// - `(x.Field.ptr, x.Field.len)` -> `x.Field`
    fn collapse_go_call_args(&self, args: &[Expr], text: Vec<String>) -> Vec<String> {
        let mut out = Vec::with_capacity(text.len());
        let mut i = 0usize;
        while i < text.len() {
            if i + 2 < text.len()
                && let Some(stem) = text[i].strip_suffix(".ptr")
                && text[i + 1] == format!("{stem}.len")
                && text[i + 2] == format!("{stem}.cap")
            {
                out.push(stem.to_string());
                i += 3;
                continue;
            }
            if i + 1 < text.len() {
                if let Some(stem) = text[i].strip_suffix(".ptr")
                    && text[i + 1] == format!("{stem}.len")
                {
                    out.push(stem.to_string());
                    i += 2;
                    continue;
                }
                if i + 1 < args.len()
                    && text[i].starts_with('"')
                    && text[i].ends_with('"')
                    && self.const_u64(&args[i + 1], 0, true).is_some()
                {
                    out.push(text[i].clone());
                    i += 2;
                    continue;
                }
            }
            out.push(text[i].clone());
            i += 1;
        }
        out
    }

    /// Pseudo-Go readability rewrites for interface `itab` method dispatch and
    /// Go runtime allocation/map/channel/goroutine/string calls.
    fn go_call_text(&self, c: &Callee, args: &[Expr]) -> Option<String> {
        // 1. Interface method dispatch through `itab.fun[slot]` (`+0x18 + 8*slot`).
        if let Callee::Ptr(e) = c
            && let Expr::Load(addr, w, false) = e
            && *w == self.f.full
        {
            let (base, off) = match &**addr {
                Expr::Bin(BinOp::Add, b, k, _) if let Expr::Const(v, kw) = **k => {
                    let off = crate::decompile::ir::sign_extend(v, kw);
                    (&**b, off)
                }
                x => (x, 0),
            };
            let ptr = i64::from(self.f.full);
            let fun_off = 2 * ptr + 8;
            if off >= fun_off
                && (off - fun_off) % ptr == 0
                && let Some(it) = self.go_itab_of_expr(base)
                && let Some((mname, fva)) = it.methods.get(((off - fun_off) / ptr) as usize)
                && !args.is_empty()
            {
                let mut n_args = self
                    .ctx
                    .known_ref()
                    .get(fva)
                    .map(|s| s.args)
                    .filter(|&n| n >= 1 && n <= args.len())
                    .unwrap_or(args.len());
                let recv = self.arg(&args[0]);
                if n_args == 2
                    && self.arg(&args[1]) == recv
                    && self
                        .ctx
                        .go_args
                        .get(fva)
                        .is_some_and(|&b| b <= u32::from(self.f.full))
                {
                    n_args = 1;
                }
                let rest = &args[1..n_args];
                let rest_text = self.collapse_go_call_args(rest, self.go_strings(rest));
                return Some(format!("{recv}.{mname}({})", rest_text.join(", ")));
            }
            return None;
        }

        // 2. Named Go runtime builtins. Match the callee name and arity BEFORE
        // formatting arguments so non-matching calls never evaluate `args`
        // twice (which would blow up exponentially on nested call chains like
        // Go's `runtime.callbackasm`).
        let owned_name;
        let name: &str = match c {
            Callee::Named(n) => n.as_str(),
            Callee::Addr(a) => {
                owned_name = (self.ctx.name_at)(*a)?;
                owned_name.as_str()
            }
            Callee::Ptr(_) => return None,
        };
        let is_go_builtin = matches!(
            name,
            "runtime.newobject"
                | "runtime.makeslice"
                | "runtime.makeslice64"
                | "runtime.makemap"
                | "runtime.makemap64"
                | "runtime.makemap_small"
                | "runtime.makechan"
                | "runtime.makechan64"
                | "runtime.chansend1"
                | "runtime.chanrecv1"
                | "runtime.closechan"
                | "runtime.newproc"
                | "runtime.gopanic"
                | "runtime.mapassign"
                | "runtime.mapassign_fast32"
                | "runtime.mapassign_fast64"
                | "runtime.mapassign_faststr"
                | "runtime.mapaccess1"
                | "runtime.mapaccess1_fast32"
                | "runtime.mapaccess1_fast64"
                | "runtime.mapaccess1_faststr"
                | "runtime.mapdelete"
                | "runtime.mapdelete_fast32"
                | "runtime.mapdelete_fast64"
                | "runtime.mapdelete_faststr"
                | "runtime.concatstring2"
                | "runtime.concatstring3"
                | "runtime.slicebytetostring"
                | "runtime.stringtoslicebyte"
                | "runtime.intstring"
        );
        if !is_go_builtin {
            return None;
        }
        fn strip_type(s: &str) -> Option<&str> {
            s.strip_prefix("&type:").map(str::trim)
        }
        let raw = self.go_strings(args);
        let sargs = self.collapse_go_call_args(args, raw);
        match name {
            "runtime.newobject" if sargs.len() == 1 => {
                let t = strip_type(&sargs[0])?;
                Some(format!("new({t})"))
            }
            "runtime.makeslice" | "runtime.makeslice64" if sargs.len() >= 3 => {
                let t = strip_type(&sargs[0])?;
                if sargs[1] == sargs[2] {
                    Some(format!("make([]{t}, {})", sargs[1]))
                } else {
                    Some(format!("make([]{t}, {}, {})", sargs[1], sargs[2]))
                }
            }
            "runtime.makemap" | "runtime.makemap64" if sargs.len() >= 2 => {
                let t = strip_type(&sargs[0])?;
                if sargs[1] == "0" {
                    Some(format!("make({t})"))
                } else {
                    Some(format!("make({t}, {})", sargs[1]))
                }
            }
            "runtime.makemap_small" => Some("make(map)".into()),
            "runtime.makechan" | "runtime.makechan64" if sargs.len() >= 2 => {
                let t = strip_type(&sargs[0])?;
                if sargs[1] == "0" {
                    Some(format!("make({t})"))
                } else {
                    Some(format!("make({t}, {})", sargs[1]))
                }
            }
            "runtime.chansend1" if sargs.len() >= 2 => {
                let v = sargs[1]
                    .strip_prefix('&')
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("*{}", sargs[1]));
                Some(format!("{} <- {v}", sargs[0]))
            }
            "runtime.chanrecv1" if sargs.len() >= 2 => {
                let dst = sargs[1]
                    .strip_prefix('&')
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("*{}", sargs[1]));
                Some(format!("{dst} = <-{}", sargs[0]))
            }
            "runtime.closechan" if !sargs.is_empty() => Some(format!("close({})", sargs[0])),
            "runtime.newproc" if !sargs.is_empty() => Some(format!("go {}()", sargs[0])),
            "runtime.gopanic" if sargs.len() >= 2 => Some(format!("panic({})", sargs[1])),
            "runtime.mapassign_faststr" | "runtime.mapaccess1_faststr" if args.len() >= 4 => {
                let key = self.go_str_pair(&args[2], &args[3]);
                Some(format!("&{}[{key}]", self.arg(&args[1])))
            }
            "runtime.mapassign"
            | "runtime.mapassign_fast32"
            | "runtime.mapassign_fast64"
            | "runtime.mapaccess1"
            | "runtime.mapaccess1_fast32"
            | "runtime.mapaccess1_fast64"
                if sargs.len() >= 3 =>
            {
                let key = sargs[2].strip_prefix('&').unwrap_or(&sargs[2]);
                Some(format!("&{}[{key}]", sargs[1]))
            }
            "runtime.mapdelete_faststr" if args.len() >= 4 => {
                let key = self.go_str_pair(&args[2], &args[3]);
                Some(format!("delete({}, {key})", self.arg(&args[1])))
            }
            "runtime.mapdelete"
            | "runtime.mapdelete_fast32"
            | "runtime.mapdelete_fast64"
                if sargs.len() >= 3 =>
            {
                let key = sargs[2].strip_prefix('&').unwrap_or(&sargs[2]);
                Some(format!("delete({}, {key})", sargs[1]))
            }
            "runtime.concatstring2" if args.len() == 5 => Some(format!(
                "{} + {}",
                self.go_str_pair(&args[1], &args[2]),
                self.go_str_pair(&args[3], &args[4]),
            )),
            "runtime.concatstring3" if args.len() == 7 => Some(format!(
                "{} + {} + {}",
                self.go_str_pair(&args[1], &args[2]),
                self.go_str_pair(&args[3], &args[4]),
                self.go_str_pair(&args[5], &args[6]),
            )),
            "runtime.slicebytetostring" if args.len() >= 3 => {
                let inner = self.go_str_pair(&args[1], &args[2]);
                if inner.starts_with("string(") {
                    Some(inner)
                } else {
                    Some(format!("string({inner})"))
                }
            }
            "runtime.stringtoslicebyte" if args.len() >= 3 => {
                let inner = self.go_str_pair(&args[1], &args[2]);
                let inner = inner
                    .strip_prefix("string(")
                    .and_then(|s| s.strip_suffix(')'))
                    .unwrap_or(&inner);
                Some(format!("[]byte({inner})"))
            }
            "runtime.intstring" if args.len() >= 2 => {
                Some(format!("string(rune({}))", self.arg(&args[1])))
            }
            _ => None,
        }
    }

    /// The arguments; in Go and Rust, an address in the binary followed by
    /// a small length is a string (`"division by zero", 16`).
    /// The character array an address is in, from where: `ps[0].name`,
    /// `buf + 31`; None if it isn't in one.
    fn char_array_at(&self, a: &Expr) -> Option<String> {
        use crate::decompile::typing::{Index, Seg};
        for w in [1u8, 2, 4] {
            let p = match a {
                Expr::StackAddr(o) => crate::decompile::typing::stack_access(self, *o, w, false),
                a => crate::decompile::typing::access(self, a, w, false),
            };
            let Some(mut p) = p else { continue };
            let Some(Seg::Index(Index::Const(k))) = p.segs.last() else {
                return None;
            };
            let k = *k;
            p.segs.pop();
            // Indexing the pointer itself (`p[6]`): plain `p + 6`.
            if p.segs.is_empty() && matches!(p.base, crate::decompile::typing::Base::Ptr(_)) {
                return None;
            }
            let s = self.path(&p);
            return Some(if k == 0 { s } else { format!("{s} + {k}") });
        }
        None
    }

    /// Look backwards through the most recently emitted lines in the current
    /// block for `<var_name> = <const>;` (handles reused stack/register arg
    /// slots like `var_328 = 0x14003c0a8;` or `var_328 = 13;` right before a call).
    pub(super) fn prev_assign_u64(&self, var_name: &str) -> Option<u64> {
        let prefix = format!("{var_name} = ");
        for line in self.lines.iter().rev().take(12) {
            let s = line.trim();
            if s.ends_with('{') || s == "}" {
                break;
            }
            if let Some(rest) = s.strip_prefix(&prefix) {
                let rhs = rest.split("//").next().unwrap_or(rest).trim().strip_suffix(';')?;
                if let Some(hex) = rhs.strip_prefix("0x") {
                    return u64::from_str_radix(hex, 16).ok();
                }
                if let Ok(n) = rhs.parse::<u64>() {
                    return Some(n);
                }
                return None;
            }
        }
        None
    }

    /// Extract a constant integer/address from `e`, optionally following
    /// single-definition locals or an immediately preceding assignment in the
    /// same block (for Rust `(ptr, len)` slice pairs and `Location` stack args).
    pub(super) fn const_u64(&self, e: &Expr, depth: u8, follow_loc: bool) -> Option<u64> {
        match e {
            Expr::Global(a) => Some(*a),
            Expr::Const(n, _) => Some(*n),
            Expr::Zext(c, _, _) | Expr::Sext(c, _, _) | Expr::Trunc(c, _) if depth < 3 => {
                self.const_u64(c, depth + 1, follow_loc)
            }
            Expr::Loc(l) if follow_loc && depth < 2 => {
                if let Some(def) = self.single_defs().get(l)
                    && let Some(v) = self.const_u64(def, depth + 1, follow_loc)
                {
                    return Some(v);
                }
                self.prev_assign_u64(&self.lvalue(l).0)
            }
            _ => None,
        }
    }

    /// Decode a non-NUL-terminated Rust/Go UTF-8 string slice `(addr, len)`
    /// from read-only data.
    pub(super) fn slice_str_at(&self, a: u64, n: u64) -> Option<String> {
        if n == 0 || n > 4096 || (self.ctx.is_code)(a) {
            return None;
        }
        let b = (self.ctx.read)(a, n as usize)?;
        let t = std::str::from_utf8(&b).ok()?;
        if t.chars().all(|c| !c.is_control() || matches!(c, '\n' | '\t' | '\r')) {
            Some(t.to_string())
        } else {
            None
        }
    }

    /// Decode a `core::panic::Location` struct (`{ file: &str, line: u32, col: u32 }`)
    /// at `a` in read-only data into `Location("file.rs:line:col")`.
    pub(super) fn rust_panic_location_at(&self, a: u64) -> Option<String> {
        if (self.ctx.is_code)(a) {
            return None;
        }
        let full = self.f.full as usize;
        let be = self.ctx.is_big_endian();
        let b = (self.ctx.read)(a, full * 2 + 8)?;
        let file_ptr = super::super::read_ptr_endian(&b[..full], full as u64, be);
        let file_len = super::super::read_ptr_endian(&b[full..full * 2], full as u64, be);
        let u32_at = |off: usize| -> u32 {
            use crate::util::bytes::{u32_be, u32_le};
            if be { u32_be(&b, off) } else { u32_le(&b, off) }.unwrap_or(0)
        };
        let line = u32_at(full * 2);
        let col = u32_at(full * 2 + 4);
        if !(1..=512).contains(&file_len) || !(1..=1_000_000).contains(&line) || !(1..=10_000).contains(&col) {
            return None;
        }
        let file = self.slice_str_at(file_ptr, file_len)?;
        if !file.ends_with(".rs") && !file.contains(".rs") {
            return None;
        }
        let base = file.rsplit(['/', '\\']).next().unwrap_or(&file);
        Some(format!("Location(\"{}:{line}:{col}\")", escape(base)))
    }

    /// Decode a `rustc 1.89+` compact `core::fmt::Arguments` byte template at
    /// `a` (`0x00` end, `0x01..=0x7f` literal len, `0x80` u16 literal len,
    /// `0xc0` `{}` placeholder) into a quoted format string literal.
    pub(super) fn rust_fmt_template_at(&self, a: u64) -> Option<String> {
        if (self.ctx.is_code)(a) {
            return None;
        }
        let mut out = String::new();
        let mut off = 0u64;
        let mut pieces = 0usize;
        let mut placeholders = 0usize;
        while off < 2048 {
            let tag = (self.ctx.read)(a + off, 1)?[0];
            off += 1;
            match tag {
                0x00 => break,
                0x01..=0x7f => {
                    let len = tag as u64;
                    let s = self.slice_str_at(a + off, len)?;
                    out.push_str(&s);
                    off += len;
                    pieces += 1;
                }
                0x80 => {
                    let lb = (self.ctx.read)(a + off, 2)?;
                    let len = u16::from_le_bytes([lb[0], lb[1]]) as u64;
                    off += 2;
                    if len == 0 || len > 1024 {
                        return None;
                    }
                    let s = self.slice_str_at(a + off, len)?;
                    out.push_str(&s);
                    off += len;
                    pieces += 1;
                }
                0xc0 => {
                    out.push_str("{}");
                    placeholders += 1;
                }
                _ => return None,
            }
        }
        if (pieces == 0 && placeholders == 0) || out.is_empty() {
            return None;
        }
        Some(format!("\"{}\"", escape(&out)))
    }

    /// Collect the value pointers stored into a `core::fmt::rt::Argument`
    /// array (`args[0] = &v0; args[1] = fmt; args[2] = &v1; ...`) immediately
    /// before a `_print`/`panic_fmt`/`format_inner` call.
    fn rust_fmt_args_list(&self, arg_expr: &str) -> Option<String> {
        let name = arg_expr.trim().trim_start_matches('&');
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return None;
        }
        let mut slots: std::collections::BTreeMap<usize, String> = std::collections::BTreeMap::new();
        let prefix_idx = format!("{name}[");
        let full = self.f.full as usize;
        for line in self.lines.iter().rev().take(24) {
            let s = line.trim();
            if let Some(rest) = s.strip_prefix(&prefix_idx)
                && let Some((idx_s, rhs)) = rest.split_once("] = ")
                && let Ok(idx) = idx_s.parse::<usize>()
                && idx % 2 == 0
                && let Some(val) = rhs.strip_suffix(';')
            {
                slots.entry(idx / 2).or_insert_with(|| val.to_string());
            } else if let Some(after) = s.strip_prefix(&format!("*(int64_t*)&{name}["))
                && let Some((off_s, rhs)) = after.split_once("] = ")
                && let Ok(off) = off_s.parse::<usize>()
                && off % (full * 2) == 0
                && let Some(val) = rhs.strip_suffix(';')
            {
                slots.entry(off / (full * 2)).or_insert_with(|| val.to_string());
            } else if s.ends_with('{') || s == "}" {
                break;
            }
        }
        if slots.is_empty() {
            return None;
        }
        let mut vals = Vec::with_capacity(slots.len());
        for k in 0..slots.len() {
            vals.push(slots.get(&k)?.clone());
        }
        Some(format!("[{}]", vals.join(", ")))
    }

    pub(super) fn go_strings(&self, args: &[Expr]) -> Vec<String> {
        let mut out: Vec<String> = args.iter().map(|a| self.arg(a)).collect();
        let is_go = matches!(
            self.f.conv,
            crate::decompile::Conv::GoAmd64 | crate::decompile::Conv::GoArm64
        );
        if !is_go && !self.ctx.rust {
            return out;
        }
        let follow = (self.ctx.rust || is_go) && !self.ctx.compilable.get();
        for i in 0..args.len().saturating_sub(1) {
            let Some(a) = (match &args[i] {
                Expr::Global(a) => Some(*a),
                Expr::Const(a, 8) => Some(*a),
                Expr::Loc(_) if follow => self.const_u64(&args[i], 0, true),
                _ => None,
            }) else {
                continue;
            };
            let Some(n) = self.const_u64(&args[i + 1], 0, follow) else {
                continue;
            };
            if let Some(t) = self.slice_str_at(a, n) {
                out[i] = format!("\"{}\"", escape(&t));
            }
        }
        out
    }

    /// The prototype a function pointer's type gives (`HRESULT
    /// (*)(IDXGIDebug*, _GUID, DXGI_DEBUG_RLO_FLAGS)`, a COM method in its
    /// vtable), for a call through it.
    pub(super) fn fn_ptr_proto(&self, c: &Callee) -> Option<crate::decompile::proto::Proto> {
        let Callee::Ptr(e) = c else { return None };
        let t = self.fn_ptr_text(e)?;
        let i = crate::decompile::proto::outside_parens(&t, "(*)")?;
        let decl = format!("{} kire_fp_{};", &t[..i], &t[i + 3..]);
        crate::decompile::ctypes::parse_prototype(&decl, self.ctx.abi, &self.env)
            .ok()
            .map(|x| x.1)
    }

    /// A call through a function pointer whose type takes or gives a struct
    /// by value, where the code has the registers it is passed in as
    /// numbers (`el->callback(&ctx, event.id, event.dataver, data)`, Redis's
    /// `moduleFireServerEvent`). Change 1040, `KIRE_STRUCTS_BY_POINTER_OFF`.
    fn structs_as_numbers(&self, c: &Callee, args: &[Expr]) -> bool {
        use crate::decompile::proto::TKind;
        if crate::switches::on("KIRE_STRUCTS_BY_POINTER_OFF") {
            return false;
        }
        let Some(p) = self.fn_ptr_proto(c) else { return false };
        // (A result of up to 8 bytes is made a number where it is used.)
        // (Not one kept as the struct, `st1 = (*jump_table.SDL_StringToGUID)(a)`.
        // Change 1047.)
        (p.ret.kind == TKind::Aggregate
            && p.ret.size > 8
            && self.result_used.get()
            && !self.result_a_struct.get()
            && !p.returns_in_memory(self.f.conv))
            || p.params.iter().enumerate().any(|(i, q)| {
                q.ty.kind == TKind::Aggregate
                    && !q.ty.text.contains("va_list")
                    && !args
                        .get(i)
                        .and_then(|a| self.c_type(a))
                        .is_some_and(|t| t.kind == TKind::Aggregate)
            })
    }

    /// Is every scalar a type is made of floating point (AAPCS64's
    /// homogeneous aggregates, passed in vector registers)? None: a part
    /// not known.
    pub(super) fn all_float(&self, t: &crate::decompile::proto::CType, depth: u32) -> Option<bool> {
        use crate::decompile::proto::TKind;
        if depth > 6 {
            return None;
        }
        if t.is_float() {
            return Some(true);
        }
        if t.kind != TKind::Aggregate {
            return Some(false);
        }
        if let Some(r) = self.env.record_of(t) {
            if r.fields.is_empty() {
                return None;
            }
            let mut all = true;
            for f in &r.fields {
                all &= self.all_float(&f.ty, depth + 1)?;
            }
            return Some(all);
        }
        // An array: its element's.
        let k = t.text.find('[')?;
        let el = self.env.parse_type(t.text[..k].trim(), self.ctx.abi)?;
        self.all_float(&el, depth + 1)
    }

    /// AArch64: through a function pointer whose type takes a struct of
    /// 9 to 16 bytes by value (not all floating point), the two integer
    /// registers that bring it, as that struct: MSVC ARM64
    /// SDL3's `ReportLiveObjects(iDXGIDebug, *(int64_t*)&D3D_IID_DXGI_DEBUG_ALL,
    /// *(int64_t*)D3D_IID_DXGI_DEBUG_ALL.Data4)` passed a `_GUID` as two
    /// numbers and left out the flags after it. Change 671,
    /// `KIRE_PTR_STRUCT_ARGS_OFF`.
    fn struct_args_through_ptr(&self, c: &Callee, args: &[Expr]) -> Option<Vec<Expr>> {
        use crate::decompile::passes::STRUCT_ARG;
        use crate::decompile::proto::TKind;
        if self.f.conv != crate::decompile::Conv::Aapcs64 || crate::switches::on("KIRE_PTR_STRUCT_ARGS_OFF") {
            return None;
        }
        let Callee::Ptr(_) = c else { return None };
        if args
            .iter()
            .any(|a| matches!(a, Expr::Call(k, _) if matches!(&**k, Callee::Named(n) if n.starts_with(STRUCT_ARG))))
        {
            return None;
        }
        let p = self.fn_ptr_proto(c)?;
        if p.variadic {
            return None;
        }
        let mut words = Vec::new();
        let mut raw = 0;
        for q in &p.params {
            if q.ty.is_float() {
                return None;
            }
            // (Over 8 bytes: one of 8 is a number in a register already,
            // which a call through a pointer taking anything passes as
            // well, `CreateSampler(..., x2)` of a
            // `D3D12_CPU_DESCRIPTOR_HANDLE`.)
            if q.ty.kind == TKind::Aggregate && (9..=16).contains(&q.ty.size) {
                if self.env.record_of(&q.ty).is_none_or(|r| r.align > 8) || self.all_float(&q.ty, 0) != Some(false) {
                    return None;
                }
                let k = q.ty.size.div_ceil(8) as usize;
                words.push(k);
                raw += k;
            } else {
                words.push(0);
                raw += 1;
            }
        }
        if words.iter().all(|k| *k == 0) || raw > 8 || args.len() < raw {
            return None;
        }
        let mut out = Vec::new();
        let mut j = 0;
        for (q, &k) in p.params.iter().zip(&words) {
            if k == 0 {
                out.push(args[j].clone());
                j += 1;
            } else {
                out.push(Expr::Call(
                    Box::new(Callee::Named(format!("{STRUCT_ARG}{}", q.ty.text))),
                    args[j..j + k].to_vec(),
                ));
                j += k;
            }
        }
        Some(out)
    }


    /// A call through a slot of the vtable of the object passed first,
    /// whose callee takes `n` bytes of arguments off the stack (32-bit x86
    /// on Windows, C that compiles): through it cast to a `__stdcall`
    /// function taking the arguments (a COM method, `this` pushed), or,
    /// one more argument than those bytes hold, `this` in ecx (MSVC's
    /// thiscall), to a `__fastcall` one taking it and a dummy for edx (as
    /// the decompiler declares thiscall methods: cl has no `__thiscall` in
    /// C).
    /// `((int64_t (__fastcall *)(void*, int32_t, void*))(*(void***)visitor)[2])
    /// (visitor, 0, this)` in tinyxml2's `XMLDocument::Accept`, which had
    /// been a cdecl call passing `this` on the stack. None when the
    /// pointer's type already says how (a declared `WNDPROC`), or the
    /// arguments don't fill those bytes.
    fn callee_pops_call(&self, c: &Callee, args: &[Expr], pops: super::CallPops) -> Option<String> {
        if !self.ctx.compilable.get()
            || self.f.conv != crate::decompile::Conv::Cdecl32
            || !self.ctx.pe
            || crate::switches::on("KIRE_PTR_CALL_CONV_OFF")
        {
            return None;
        }
        let Callee::Ptr(e) = c else { return None };
        // (The statement's own, or, the call folded into what reads its
        // result, its slot's, a slot and count called once: the call's
        // address, which the header's note names, for the run side by
        // side; change 848.)
        let k = crate::decompile::vtable_slot_of_first(c, args)?;
        let (own, this_ecx) = match pops {
            Some(own) => own,
            None => {
                let v = self.f.vcall_pops.get(&(k, args.len()))?;
                let first = *v.first()?;
                if v.iter().any(|x| *x != first) {
                    return None;
                }
                first
            }
        };
        // (A method taking nothing off, its object in ecx: MSVC's thiscall
        // with no stack arguments, `__fastcall` with the dummy for edx,
        // not `this` on the stack, where the callee doesn't look: tinyxml2's
        // `ToText()`. Change 852, `KIRE_THIS_ECX_OFF`.)
        let no_stack = own.is_none() && this_ecx && args.len() == 1 && !crate::switches::on("KIRE_THIS_ECX_OFF");
        let (at, n) = match own {
            Some(p) => p,
            None if no_stack => (0, 0),
            None => return None,
        };
        if !no_stack && (n == 0 || n % 4 != 0) {
            return None;
        }
        if let Some(t) = self.fn_ptr_text(e)
            && ["__stdcall", "__fastcall", "__thiscall", "__cdecl", "WINAPI", "CALLBACK", "APIENTRY"]
                .iter()
                .any(|k| t.contains(k))
        {
            return None;
        }
        // (Only a method in an object's vtable: what the caller's code
        // shows of a call through another pointer can be the caller's
        // cleanup put off past a branch, bzip2's `bzalloc` with its last
        // argument pushed before one.)
        // (A vtable's slot as the decompiler writes one, with the method's
        // name when it is known.)
        let vslot = || -> Option<(String, Expr)> {
            let full = self.f.full;
            let Expr::Load(a, w, _) = e else { return None };
            let (vptr, k) = match &**a {
                Expr::Bin(BinOp::Add, v, k, _) => match **k {
                    Expr::Const(k, kw) => (&**v, sign_extend(k, kw)),
                    _ => return None,
                },
                v => (v, 0),
            };
            let Expr::Load(obj, vw, _) = vptr else { return None };
            if *w != full || *vw != full || k < 0 || k % full as i64 != 0 {
                return None;
            }
            Some((format!("(*(void***){})[{}]", self.expr(obj, 15), k / full as i64), (**obj).clone()))
        };
        let (ptr, obj) = vslot()?;
        if args.first() != Some(&obj) {
            return None;
        }
        // Each argument's type and its 4-byte slots (an address the
        // typing doesn't know, `&var_18`, `(char*)&__image + 0x10`, as a
        // pointer).
        let mut text = self.go_strings(args);
        // Rust panic/unwrap/expect/bounds-check calls carry a `core::panic::Location`
        // pointer (`{ file: &str, line: u32, col: u32 }`) in `.rdata`/`.rodata`:
        // decode it as `Location("file.rs:line:col")` in readability mode.
        if self.ctx.rust && !self.ctx.compilable.get() {
            let proto = self.ctx.callee_proto(c);
            let is_panic = match c {
                Callee::Named(n) => is_rust_panic_name(n),
                Callee::Addr(t) => (self.ctx.name_at)(*t).is_some_and(|n| is_rust_panic_name(&n)),
                Callee::Ptr(_) => false,
            };
            let mut saw_fmt_template = false;
            for (i, a) in args.iter().enumerate() {
                let pname = proto
                    .as_ref()
                    .and_then(|p| p.params.get(i))
                    .and_then(|q| q.name.as_deref());
                if pname == Some("fmt_template")
                    && let Some(addr) = self.const_u64(a, 0, true)
                    && let Some(fmt) = self.rust_fmt_template_at(addr)
                {
                    text[i] = fmt;
                    saw_fmt_template = true;
                    continue;
                }
                if saw_fmt_template
                    && pname == Some("args")
                    && let Some(unpacked) = self.rust_fmt_args_list(&text[i])
                {
                    text[i] = unpacked;
                    continue;
                }
                let is_loc_param = pname == Some("loc");
                if (is_loc_param || is_panic)
                    && let Some(addr) = self.const_u64(a, 0, true)
                    && let Some(loc) = self.rust_panic_location_at(addr)
                {
                    text[i] = loc;
                }
            }
        }
        let typed: Vec<(&str, u32)> = args
            .iter()
            .zip(&text)
            .map(|(a, s)| {
                use crate::decompile::proto::TKind;
                let t = crate::decompile::typing::expr_type(self, a);
                match t.as_ref().map(|t| (t.kind, t.size)) {
                    Some((TKind::Float, 8)) => ("double", 2),
                    Some((TKind::Float, _)) => ("float", 1),
                    Some((TKind::Pointer, _)) => ("void*", 1),
                    Some((TKind::Int | TKind::Uint, 8)) => ("int64_t", 2),
                    _ if s.starts_with('&') || s.starts_with('"') || s.starts_with("(char*)") || s.starts_with("L\"") => {
                        ("void*", 1)
                    }
                    _ => ("int32_t", 1),
                }
            })
            .collect();
        let slots = |v: &[(&str, u32)]| v.iter().map(|t| t.1).sum::<u32>();
        let want = n / 4;
        let (conv, params) = if no_stack {
            text.insert(1, "0".to_string());
            ("__fastcall", vec!["void*", "int32_t"])
        } else if slots(&typed) == want {
            ("__stdcall", typed.iter().map(|t| t.0).collect::<Vec<_>>())
        } else if !typed.is_empty() && typed[0].1 == 1 && slots(&typed[1..]) == want {
            text.insert(1, "0".to_string());
            let mut p = vec!["void*", "int32_t"];
            p.extend(typed[1..].iter().map(|t| t.0));
            ("__fastcall", p)
        } else {
            return None;
        };
        let ret = "int64_t";
        let name = self
            .virtual_call(c, args)
            .and_then(|t| t.rfind(" /* ").filter(|_| t.ends_with(" */")).map(|i| t[i..].to_string()))
            .unwrap_or_default();
        // (The call's address and the bytes in a mark the function's
        // text takes out, the calls whose casts are in it named in a note:
        // change 848. Text printed and not used names none.)
        let mark = if no_stack { String::new() } else { format!("{POPS_MARK}{at:#x} {n}*/") };
        // (Through the member of its class's vtable struct, when the
        // object's type says the class: change 850.)
        if let Some(t) = self.vtbl_call(&obj, k, ("", conv, &params), &text, &mark) {
            return Some(t);
        }
        Some(format!("(({ret} ({conv}{mark} *)({})){ptr})({}){name}", params.join(", "), text.join(", ")))
    }

    /// C that compiles: a call through slot `k` (bytes) of the vtable of
    /// `obj`, whose type is a pointer to a class holding its vtable
    /// pointer first, as a call of that slot's member of the class's
    /// vtable struct: `visitor->vtbl->VisitEnter(visitor, 0, this)`, the
    /// member's type the one the cast would have had (`conv`, `params`;
    /// none: `int64_t (*)()`), so the code compiles as it did. The struct
    /// (`struct tinyxml2__XMLVisitor__vtbl`) is the unit's: the call
    /// carries a mark (`print::VSLOT_MARK`) from which `emit` declares its
    /// members, each named by its method (`slot_2` where none is known),
    /// and gives the class's `vptr` a second name, `vtbl`, of that type
    /// (`((struct X__vtbl*)p->vptr)->...` where it can't). `ret`: the
    /// member's result type (none: `int64_t`). Change 850,
    /// `KIRE_VTABLE_STRUCTS_OFF`.
    pub(super) fn vtbl_call(
        &self,
        obj: &Expr,
        k: i64,
        (ret, conv, params): (&str, &str, &[&str]),
        args: &[String],
        mark: &str,
    ) -> Option<String> {
        if ret.contains(['|', '*', '/']) || !self.ctx.compilable.get() || crate::switches::on("KIRE_VTABLE_STRUCTS_OFF") {
            return None;
        }
        let full = self.f.full;
        if k < 0 || k % full as i64 != 0 {
            return None;
        }
        let slot = k / full as i64;
        // The class: the record the object points at, or the base at its
        // start that holds the vtable pointer.
        let t = crate::decompile::typing::expr_type(self, obj)?;
        let mut r = self.env.record_of(t.pointee.as_deref()?)?;
        for _ in 0..8 {
            if r.union {
                return None;
            }
            if r.fields.iter().any(|f| f.offset == 0 && f.name == "vptr") {
                break;
            }
            let base = r.fields.iter().find(|f| f.offset == 0 && f.name.starts_with("base_"))?;
            r = self.env.record_of(&base.ty)?;
        }
        let vptr = r.fields.iter().find(|f| f.offset == 0 && f.name == "vptr")?;
        if vptr.ty.size != u32::from(full) || r.name.contains(['|', '*', '/']) {
            return None;
        }
        // (As the printer writes the vtable pointer: through the object's
        // members, which its declared type has; not `*(void**)obj`.)
        let vp = self.expr(&Expr::Load(Box::new(obj.clone()), full, false), 16);
        if !(vp.ends_with("->vptr") || vp.ends_with(".vptr"))
            || vp.contains(VSLOT_MARK)
            || r.fields.iter().any(|f| f.name == "vtbl")
        {
            return None;
        }
        // (A const method's other name, for a class with both:
        // `ToText_const`.)
        let (method, alt) = match self.virtual_method_name(obj, k) {
            Some((n, sig)) => {
                let m = crate::decompile::emit::member_ident(&n);
                let alt = if sig.trim_end().ends_with(" const") { format!("{m}_const") } else { String::new() };
                (m, alt)
            }
            None => (format!("slot_{slot}"), String::new()),
        };
        Some(format!(
            "{mark}{VSLOT_MARK}{}|{slot}|{ret}|{conv}|{}|{alt}|{}*/{vp}->{method}({})",
            r.name,
            params.join(", "),
            vp.len(),
            args.join(", ")
        ))
    }

    /// The method in slot `k` (bytes) of `obj`'s class's vtable, by the
    /// object's type: its name (`VisitEnter`; `sub_40c1d0`, the function
    /// there, for a class known from RTTI alone) and signature, when
    /// known (`bool () const`).
    fn virtual_method_name(&self, obj: &Expr, k: i64) -> Option<(String, String)> {
        let full = self.f.full;
        let t = crate::decompile::typing::expr_type(self, obj)?;
        let r = self.env.record_of(t.pointee.as_deref()?)?;
        match self.env.virtual_method(r, (k / full as i64) as u32) {
            Some(m) => Some(m),
            None => Some((self.slot_function(&r.name, k)?, String::new())),
        }
    }

    /// The result type a virtual method is called through a pointer with,
    /// in C that compiles (empty: `int64_t`): a struct, a `double`, a number
    /// of less than eight bytes. Change 1017.
    fn method_result(&self, p: &crate::decompile::proto::Proto) -> String {
        use crate::decompile::proto::TKind;
        match (p.ret.kind, p.ret.size) {
            // (Its struct, not a typedef, which may come after.)
            (TKind::Aggregate, _) => match self.env.record_of(&p.ret) {
                Some(r) if !r.name.contains(' ') || r.name.contains('<') => {
                    format!("{} {}", if r.union { "union" } else { "struct" }, r.name)
                }
                Some(r) => r.name.clone(),
                None => p.ret.text.clone(),
            },
            (TKind::Float, 4) => "float".into(),
            (TKind::Float, 8) => "double".into(),
            (TKind::Int, n @ (1 | 2 | 4)) => format!("int{}_t", 8 * n),
            (TKind::Uint, n @ (1 | 2 | 4)) => format!("uint{}_t", 8 * n),
            _ => String::new(),
        }
    }

    /// A call through slot `k` of an object's vtable (`(*(*o + 8))(o)`),
    /// when the object's class and the method in that slot are known:
    /// `o->area()`. The object passed first is the method's `this` (on
    /// 32-bit x86 thiscall it is in ecx and not among the arguments).
    fn virtual_call(&self, c: &Callee, args: &[Expr]) -> Option<String> {
        let full = self.f.full;
        let Callee::Ptr(e) = c else { return None };
        let Expr::Load(a, w, _) = e else { return None };
        if *w != full {
            return None;
        }
        let (vptr, k) = match &**a {
            Expr::Bin(BinOp::Add, v, k, _) => match **k {
                Expr::Const(k, kw) => (&**v, sign_extend(k, kw)),
                _ => return None,
            },
            v => (v, 0),
        };
        let Expr::Load(obj, vw, _) = vptr else {
            return None;
        };
        if *vw != full || k < 0 || k % full as i64 != 0 {
            return None;
        }
        let by_type = || -> Option<(String, String)> {
            let t = crate::decompile::typing::expr_type(self, obj)?;
            let p = t.pointee.as_deref()?;
            let r = self.env.record_of(p)?;
            match self.env.virtual_method(r, (k / full as i64) as u32) {
                Some(m) => Some(m),
                // A class known from RTTI: the function in its own vtable's
                // slot (`legs` from `zoo::Dog::legs() const`, or `sub_1242`).
                None => Some((self.slot_function(&r.name, k)?, String::new())),
            }
        };
        let (name, sig) = match by_type() {
            Some(m) => m,
            None => (self.slot_of_global(obj, k)?, String::new()),
        };
        // (The method's prototype known: its arguments as they are, the
        // pointer to its result before the object when it takes one.
        // Change 1017.)
        let known = self.ctx.vcall_proto(c);
        // (Nor known: the object second says so by itself. The result's
        // pointer had been left out, and what the method gave wasn't what
        // the code read: `s = file->Sync();` in LevelDB's `BuildTable`.
        // Change 1042, `KIRE_VIRTUAL_RESULT_POINTER_OFF`.)
        let hidden = match args {
            [r, a, ..]
                if (known.is_some() || !crate::switches::on("KIRE_VIRTUAL_RESULT_POINTER_OFF"))
                    && r != &**obj
                    && a == &**obj =>
            {
                Some(self.arg(r))
            }
            _ => None,
        };
        let mut rest = match args.first() {
            Some(a0) if a0 == &**obj => &args[1..],
            _ if hidden.is_some() => &args[2..],
            _ => args,
        };
        // As many as the method takes (registers set for something else
        // look like arguments of a call through a pointer).
        if known.is_none()
            && let Some(n) = param_count(&sig)
        {
            rest = &rest[..n.min(rest.len())];
        }
        let rest: Vec<String> = rest.iter().map(|a| self.arg(a)).collect();
        // C has no methods: through the vtable's slot.
        if self.ctx.compilable.get() {
            let o = self.expr(obj, 15);
            let mut all: Vec<String> = hidden.into_iter().collect();
            all.push(o.clone());
            all.extend(rest);
            // What it returns, where eight bytes in rax isn't all of it or
            // more than it: a struct, a `double`, a `bool`.
            // (Or as the function it is compared with gives.)
            let ret = known
                .or_else(|| self.ctx.callee_proto(&Callee::Addr(self.compared_with(c)?)).filter(|p| !p.ret.is_void()))
                .map_or(String::new(), |p| self.method_result(&p));
            if let Some(t) = self.vtbl_call(obj, k, (&ret, "", &[]), &all, "") {
                return Some(t);
            }
            let ret = if ret.is_empty() { "int64_t" } else { &ret };
            return Some(format!(
                "(({ret} (*)())(*(void***){o})[{}])({}) /* {name} */",
                k / full as i64,
                all.join(", ")
            ));
        }
        let rest: Vec<String> = hidden.into_iter().chain(rest).collect();
        if sig.ends_with(" delete") {
            return Some(format!("delete {}", self.expr(obj, 14)));
        }
        Some(format!("{}->{name}({})", self.whole_object(obj), rest.join(", ")))
    }

    /// The object a method is called on, `f` where it is called on a base's
    /// part of it: `f->flush(1)` for `(&f->base_Writer)->flush(1)`.
    fn whole_object(&self, obj: &Expr) -> String {
        let bare = self.expr(obj, 0);
        match crate::decompile::print::of_base(&bare) {
            Some(whole) if !crate::switches::on("KIRE_BASES_METHODS_UNNAMED") => whole.to_string(),
            _ => self.expr(obj, 16),
        }
    }

    /// The function in slot `k` of the vtable a global object holds, when
    /// `obj` is that object: its address (`&g_loader`), or this function's
    /// first parameter that every caller passes it for (`this` of a method
    /// only ever called on it). The object's type need not say (a struct
    /// declared by hand for it); its own vtable pointer does.
    fn slot_of_global(&self, obj: &Expr, k: i64) -> Option<String> {
        if crate::switches::on("KIRE_GLOBAL_THIS_OFF") {
            return None;
        }
        // (A register that only ever holds what came first: `rbx = rdi`.)
        let mut obj = obj.clone();
        for _ in 0..4 {
            match &obj {
                Expr::Loc(l) => match self.single_defs().get(l) {
                    Some(e) => obj = e.clone(),
                    None => break,
                },
                _ => break,
            }
        }
        let first = |l: &Loc| self.f.params.first().is_some_and(|(p, _)| p == l);
        let g = match &obj {
            Expr::Global(g) => *g,
            Expr::Const(g, w) if *w as u32 == self.ctx.ptr => *g,
            Expr::Param(0, _) => self.ctx.this_global_of(self.start.get())?,
            Expr::Loc(l) if first(l) => self.ctx.this_global_of(self.start.get())?,
            _ => return None,
        };
        let full = self.f.full as usize;
        let b = (self.ctx.read)(g, full)?;
        if b.len() < full {
            return None;
        }
        let vt = super::super::read_ptr_endian(&b, full as u64, self.ctx.is_big_endian());
        let (class, _) = self.env.vtables.get(&vt)?.clone();
        self.slot_function(&class, k)
    }

    /// The locations given a value in one place only, and that value.
    pub(super) fn single_defs(&self) -> &HashMap<Loc, Expr> {
        self.single_defs.get_or_init(|| {
            let mut out: HashMap<Loc, Expr> = HashMap::default();
            let mut many: HashSet<Loc> = HashSet::default();
            for b in &self.f.blocks {
                for st in &b.stmts {
                    let given = match &st.kind {
                        StmtKind::Assign(l, e) => Some((*l, e.clone())),
                        StmtKind::Call {
                            ret: Some(l),
                            callee,
                            args,
                            ..
                        } => Some((*l, Expr::Call(Box::new(callee.clone()), args.clone()))),
                        _ => None,
                    };
                    for d in st.defs() {
                        match &given {
                            Some((l, e)) if *l == d && !many.contains(&d) => {
                                if out.insert(d, e.clone()).is_some() {
                                    out.remove(&d);
                                    many.insert(d);
                                }
                            }
                            _ => {
                                out.remove(&d);
                                many.insert(d);
                            }
                        }
                    }
                }
            }
            out
        })
    }

    /// What a value is: the result of a library function (its name), or
    /// C's `errno` (`*__errno_location()`), for its constants by name.
    /// The function (and argument) a stack variable's address is passed
    /// to, when one call takes it: what wrote the variable
    /// (`GetExitCodeProcess(h, &code)`).
    pub(super) fn written_by(&self, e: &Expr) -> Option<(String, usize)> {
        let o = match e {
            Expr::Trunc(x, _) | Expr::Zext(x, ..) | Expr::Sext(x, ..) => return self.written_by(x),
            Expr::Loc(Loc::Stack(o, _)) => *o,
            Expr::Load(a, _, _) => match **a {
                Expr::StackAddr(o) => o,
                _ => return None,
            },
            _ => return None,
        };
        let mut found: Option<(String, usize)> = None;
        let mut many = false;
        let mut see = |c: &Callee, args: &[Expr]| {
            for (k, a) in args.iter().enumerate() {
                if matches!(a, Expr::StackAddr(x) if *x == o) {
                    let n = match c {
                        Callee::Named(n) => Some(n.clone()),
                        Callee::Addr(t) => (self.ctx.name_at)(*t),
                        Callee::Ptr(_) => self.ctx.via(c).and_then(|t| (self.ctx.name_at)(t)),
                    };
                    match (n, &found) {
                        (Some(n), None) => found = Some((n, k)),
                        _ => many = true,
                    }
                }
            }
        };
        for b in &self.f.blocks {
            for st in &b.stmts {
                if let StmtKind::Call { callee, args, .. } = &st.kind {
                    see(callee, args);
                }
                for x in st.exprs() {
                    x.walk(&mut |y| {
                        if let Expr::Call(c, args) = y {
                            see(c, args);
                        }
                    });
                }
            }
        }
        if many { None } else { found }
    }

    pub(super) fn value_source(&self, e: &Expr, depth: u32) -> Option<String> {
        if depth > 4 {
            return None;
        }
        let errno_fn = |n: &str| {
            matches!(
                n.trim_start_matches("__imp_")
                    .split('@')
                    .next()
                    .unwrap_or(n),
                "__errno_location" | "__error" | "_errno" | "___errno" | "__errno"
            )
        };
        match e {
            Expr::Trunc(x, _) | Expr::Zext(x, ..) | Expr::Sext(x, ..) => {
                self.value_source(x, depth + 1)
            }
            Expr::Loc(l) => {
                let v = self.single_defs().get(l)?.clone();
                self.value_source(&v, depth + 1)
            }
            Expr::Call(c, _) => {
                let n = match &**c {
                    Callee::Named(n) if self.rust_mode() && n == "__builtin_trap" => {
                "unreachable!".into()
            }
            Callee::Named(n)
                if self.rust_mode()
                    && (n.starts_with("_R") || n.starts_with("_ZN")) =>
            {
                rust_call_name(n)
            }
            Callee::Named(n) => n.clone(),
                    Callee::Addr(a) => (self.ctx.name_at)(*a)?,
                    Callee::Ptr(_) => (self.ctx.name_at)(self.ctx.via(c)?)?,
                };
                Some(if errno_fn(&n) { "&errno".into() } else { n })
            }
            Expr::Load(a, 4, false) => {
                let p = match &**a {
                    Expr::Loc(l) => self.single_defs().get(l).cloned()?,
                    x => x.clone(),
                };
                (self.value_source(&p, depth + 1)? == "&errno").then(|| "errno".into())
            }
            // The table glibc's <ctype.h> macros read (`*__ctype_b_loc()`).
            Expr::Load(a, w, false) if *w == self.f.full => {
                let p = match &**a {
                    Expr::Loc(l) => self.single_defs().get(l).cloned()?,
                    x => x.clone(),
                };
                let n = self.value_source(&p, depth + 1)?;
                matches!(
                    n.as_str(),
                    "__ctype_b_loc" | "__ctype_tolower_loc" | "__ctype_toupper_loc"
                )
                .then(|| format!("*{n}"))
            }
            _ => None,
        }
    }

    /// The <ctype.h> table a register holds, where it is written more than
    /// once: by the call (`rax = __ctype_b_loc()`), by reading the table's
    /// address through what the call gave (`rax = *rax`), and otherwise
    /// only by what uses the lookup itself (`rax = (*rax)[c]`, returned).
    fn ctype_table(&self, base: &Expr, load: &Expr) -> Option<String> {
        let (l, deref) = match base {
            Expr::Loc(l) => (*l, false),
            Expr::Load(a, w, false) if *w == self.f.full => match **a {
                Expr::Loc(l) => (l, true),
                _ => return None,
            },
            _ => return None,
        };
        let mut table = None;
        let mut loaded = false;
        for st in self.f.blocks.iter().flat_map(|b| &b.stmts) {
            let rhs = match &st.kind {
                StmtKind::Assign(d, e) if *d == l => Some(e),
                StmtKind::Call {
                    ret: Some(r),
                    callee,
                    ..
                } if *r == l => {
                    let n = match callee {
                        Callee::Named(n) if self.rust_mode() && n == "__builtin_trap" => {
                "unreachable!".into()
            }
            Callee::Named(n)
                if self.rust_mode()
                    && (n.starts_with("_R") || n.starts_with("_ZN")) =>
            {
                rust_call_name(n)
            }
            Callee::Named(n) => n.clone(),
                        Callee::Addr(a) => (self.ctx.name_at)(*a)?,
                        Callee::Ptr(_) => return None,
                    };
                    let n = n
                        .trim_end_matches("@plt")
                        .split('@')
                        .next()
                        .unwrap_or("")
                        .to_string();
                    if !matches!(
                        n.as_str(),
                        "__ctype_b_loc" | "__ctype_tolower_loc" | "__ctype_toupper_loc"
                    ) || table.as_ref().is_some_and(|t| *t != n)
                    {
                        return None;
                    }
                    table = Some(n);
                    None
                }
                _ if st.defs().contains(&l) => return None,
                _ => None,
            };
            let Some(e) = rhs else { continue };
            match e {
                Expr::Call(c, _) => {
                    let n = match &**c {
                        Callee::Named(n) if self.rust_mode() && n == "__builtin_trap" => {
                "unreachable!".into()
            }
            Callee::Named(n)
                if self.rust_mode()
                    && (n.starts_with("_R") || n.starts_with("_ZN")) =>
            {
                rust_call_name(n)
            }
            Callee::Named(n) => n.clone(),
                        Callee::Addr(a) => (self.ctx.name_at)(*a)?,
                        Callee::Ptr(_) => return None,
                    };
                    let n = n
                        .trim_end_matches("@plt")
                        .split('@')
                        .next()
                        .unwrap_or("")
                        .to_string();
                    if !n.starts_with("__ctype_") || table.as_ref().is_some_and(|t| *t != n) {
                        return None;
                    }
                    table = Some(n);
                }
                Expr::Load(a, w, false) if *w == self.f.full && **a == Expr::Loc(l) => {
                    loaded = true
                }
                e if e.walk_any(load) => {}
                _ => return None,
            }
        }
        // (Read through the call's pointer once: here, or in its own
        // statement before.)
        (deref != loaded).then_some(())?;
        Some(format!("*{}", table?))
    }

    /// A lookup in glibc's <ctype.h> tables, as the macro the source wrote
    /// (`isalpha(c)` for `(*__ctype_b_loc())[c] & 0x400`, `tolower(c)` for
    /// `(*__ctype_tolower_loc())[c]`): the call, or none. `mask` is the
    /// bits tested of the element read (`load`), `None` for tolower and
    /// toupper's tables.
    pub(super) fn ctype_call(&self, load: &Expr, mask: Option<u64>) -> Option<String> {
        if crate::switches::on("KIRE_CTYPE_OFF") || self.ctx.compilable.get() {
            return None;
        }
        let Expr::Load(a, w, false) = load else {
            return None;
        };
        // base + index * size (+ 1: the element's high byte).
        let mut terms = vec![&**a];
        let (mut base, mut index, mut off) = (None, None, 0u64);
        while let Some(t) = terms.pop() {
            match t {
                Expr::Bin(BinOp::Add, x, y, _) => {
                    terms.push(x);
                    terms.push(y);
                }
                Expr::Const(k, _) => off = off.wrapping_add(*k),
                Expr::Bin(BinOp::Mul, x, k, _) if matches!(**k, Expr::Const(2 | 4, _)) => {
                    let Expr::Const(k, _) = **k else { return None };
                    index = Some((&**x, k));
                }
                Expr::Bin(BinOp::Shl, x, k, _) if matches!(**k, Expr::Const(1 | 2, _)) => {
                    let Expr::Const(k, _) = **k else { return None };
                    index = Some((&**x, 1u64 << k));
                }
                x if base.is_none() => base = Some(x),
                _ => return None,
            }
        }
        let (base, (index, size)) = (base?, index?);
        let table = self
            .value_source(base, 0)
            .or_else(|| self.ctype_table(base, load))?;
        let mut i = index;
        while let Expr::Sext(x, ..) | Expr::Zext(x, ..) = i {
            i = x;
        }
        let arg = self.expr(i, 0);
        match (table.as_str(), mask) {
            ("*__ctype_tolower_loc", None) if size == 4 && *w == 4 && off == 0 => {
                Some(format!("tolower({arg})"))
            }
            ("*__ctype_toupper_loc", None) if size == 4 && *w == 4 && off == 0 => {
                Some(format!("toupper({arg})"))
            }
            ("*__ctype_b_loc", Some(m)) if size == 2 => {
                // (The 16-bit element's bits, as glibc numbers them on a
                // little-endian machine.)
                let bits = match (*w, off) {
                    (2, 0) => m,
                    (1, 0) => m & 0xff,
                    (1, 1) => (m & 0xff) << 8,
                    _ => return None,
                };
                let name = match bits {
                    0x100 => "isupper",
                    0x200 => "islower",
                    0x400 => "isalpha",
                    0x800 => "isdigit",
                    0x1000 => "isxdigit",
                    0x2000 => "isspace",
                    0x4000 => "isprint",
                    0x8000 => "isgraph",
                    0x1 => "isblank",
                    0x2 => "iscntrl",
                    0x4 => "ispunct",
                    0x8 => "isalnum",
                    _ => return None,
                };
                Some(format!("{name}({arg})"))
            }
            _ => None,
        }
    }

    pub(super) fn callee(&self, c: &Callee) -> String {
        match c {
            // Into the middle of a function (C that compiles only).
            Callee::Addr(a)
                if self.ctx.compilable.get()
                    && (self.ctx.name_at)(*a).is_none()
                    && let Some((n, off)) = (self.ctx.inside)(*a) =>
            {
                format!("((int64_t (*)())((char*){n} + {off:#x}))")
            }
            Callee::Addr(a) => {
                let name = (self.ctx.name_at)(*a)
                    .or_else(|| (self.ctx.inside)(*a).map(|(n, off)| format!("{n}+{off:#x}")))
                    .unwrap_or_else(|| format!("sub_{a:x}"));
                if self.ctx.rust
                    && !self.ctx.compilable.get()
                    && (name.starts_with("_R") || name.starts_with("_ZN"))
                {
                    rust_call_name(&name)
                } else {
                    name
                }
            }
            // An import by an MSVC C++ name (`??2@YAPAXI@Z`): as the
            // source wrote it (`operator new`), not in compilable C.
            Callee::Named(n) if n.starts_with('?') && !self.ctx.compilable.get() => {
                msvc_call_name(n)
            }
            // (C that compiles: a function looked up by name kept in a
            // variable the debug information names, through it. Change 650.)
            Callee::Named(n) if let Some(v) = self.ctx.looked_up_rename(n) => format!("(*{v})"),
            Callee::Named(n) if self.rust_mode() && n == "__builtin_trap" => {
                "unreachable!".into()
            }
            Callee::Named(n)
                if self.rust_mode()
                    && (n.starts_with("_R") || n.starts_with("_ZN")) =>
            {
                rust_call_name(n)
            }
            // (`std::ostream::operator<<`, as those called at an address.)
            Callee::Named(n) if self.ctx.demangled && n.starts_with("_Z") => {
                let d = crate::symbols::demangle_any(n.split('@').next().unwrap_or(n));
                if d.contains('(') { crate::decompile::qualified_name(&d).to_string() } else { n.clone() }
            }
            Callee::Named(n) => n.clone(),
            // C that compiles: through a pointer that stands for a function
            // (a slot set once, SDL's dynamic API table, MinGW's `fp_`
            // pointers) but isn't declared as a function pointer: through it
            // as one (the call stays a call through the slot, as compiled).
            Callee::Ptr(e)
                if self.ctx.compilable.get()
                    && self.ctx.via(c).is_some()
                    && self.fn_ptr_text(e).is_none() =>
            {
                format!("((int64_t (*)()){})", self.ptr_operand(e))
            }
            // (Through an integer: as a function pointer, so C calls it.)
            // (Returning what the import it first holds returns, as C that
            // compiles has since change 383: `((int32_t (*)())g_fd030)(path)
            // >= 0`, through SQLite's `aSyscall`, not an `int64_t` that `>= 0`
            // reads whole. Change 551, `KIRE_READABLE_SLOT_RET_OFF`.)
            Callee::Ptr(e)
                if !crate::decompile::typing::expr_type(self, e)
                    .is_some_and(|t| t.kind == crate::decompile::proto::TKind::Pointer) =>
            {
                let default_ret = if self.f.full <= 4 { "int32_t" } else { "int64_t" };
                // (As the function it is compared with gives.)
                if !self.rust_mode()
                    && !self.go_mode()
                    && let Some(p) = self.compared_with(c).and_then(|g| self.ctx.callee_proto(&Callee::Addr(g)))
                    && let t = if p.ret.is_void() { String::new() } else { self.method_result(&p) }
                    && !t.is_empty()
                {
                    return format!("(({t} (*)()){})", self.ptr_operand(e));
                }
                let ret = self
                    .ctx
                    .init_proto(e)
                    .and_then(|p| scalar_c(&p.ret))
                    .filter(|_| !crate::switches::on("KIRE_READABLE_SLOT_RET_OFF"))
                    .unwrap_or(default_ret);
                if self.rust_mode() {
                    let rt = super::rust_type(ret);
                    if rt == "()" {
                        format!("({} as fn())", self.ptr_operand(e))
                    } else {
                        format!("({} as fn() -> {rt})", self.ptr_operand(e))
                    }
                } else if self.go_mode() {
                    format!("({})", self.ptr_operand(e))
                } else {
                    format!("(({ret} (*)()){})", self.ptr_operand(e))
                }
            }
            // (Through a field declared `void (*)()`, a function stored
            // there, whose result is used here: as one that returns one.)
            Callee::Ptr(e)
                if self.ctx.compilable.get()
                    && crate::decompile::typing::expr_type(self, e).is_some_and(|t| {
                        t.kind == crate::decompile::proto::TKind::Pointer
                            && t.pointee.is_none()
                            && t.text.starts_with("void (*)(")
                    }) =>
            {
                if self.rust_mode() {
                    format!("({} as fn() -> i64)", self.ptr_operand(e))
                } else {
                    format!("((int64_t (*)()){})", self.ptr_operand(e))
                }
            }
            Callee::Ptr(e) if self.rust_mode() => format!("({})", self.expr(e, 15)),
            Callee::Ptr(e) => format!("(*{})", self.expr(e, 15)),
        }
    }
}

impl crate::decompile::print::Printer<'_> {
    /// Argument `i` of a call to `name` given as a resource id: what the
    /// binary's resources hold there (`LoadString`'s string, the dialog of
    /// `DialogBoxParam`).
    fn resource_arg(&self, name: &str, i: usize, v: u64) -> Option<String> {
        use crate::strings::ResKind;
        if self.ctx.resources.is_empty() || v > 0xffff {
            return None;
        }
        let n = name.strip_prefix("__imp_").unwrap_or(name);
        let n = n.split('@').next().unwrap_or(n).trim_start_matches('_');
        let kind = match (n, i) {
            ("LoadStringA" | "LoadStringW", 1) => ResKind::String,
            (
                "DialogBoxParamA" | "DialogBoxParamW" | "CreateDialogParamA" | "CreateDialogParamW"
                | "DialogBoxA" | "DialogBoxW" | "CreateDialogA" | "CreateDialogW",
                1,
            ) => ResKind::Dialog,
            ("CheckMenuItem" | "EnableMenuItem" | "GetMenuState", 1) => ResKind::Command,
            (
                "GetDlgItem"
                | "SetDlgItemTextA"
                | "SetDlgItemTextW"
                | "GetDlgItemTextA"
                | "GetDlgItemTextW"
                | "SetDlgItemInt"
                | "GetDlgItemInt"
                | "CheckDlgButton"
                | "IsDlgButtonChecked"
                | "SendDlgItemMessageA"
                | "SendDlgItemMessageW",
                1,
            ) => {
                if let Some(t) = self.own_control(v) {
                    return Some(t);
                }
                ResKind::Command
            }
            _ => return None,
        };
        self.ctx.resources.get(&(kind, v)).cloned()
    }
}

fn is_rust_panic_name(n: &str) -> bool {
    let d = rust_call_name(n);
    d.contains("::panicking::")
        || d.contains("::expect_failed")
        || d.contains("::unwrap_failed")
        || d.contains("slice_end_index_len_fail")
        || d.contains("slice_start_index_len_fail")
        || d.contains("slice_index_order_fail")
}

/// Demangle a Rust v0 (`_R...`) or legacy (`_ZN...`) symbol name for
/// readability mode, stripping any trailing `::h<16-hex>` disambiguator hash.
pub(super) fn rust_call_name(n: &str) -> String {
    let d = crate::symbols::demangle(n);
    if d == n {
        return n.to_string();
    }
    if let Some((base, hash)) = d.rsplit_once("::h")
        && hash.len() == 16
        && hash.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return base.to_string();
    }
    d
}

/// An MSVC C++ name as a call writes it: the function's qualified name,
/// without its result, convention and parameters (`??2@YAPAXI@Z` is
/// `operator new`, `?f@C@@QAEHXZ` is `C::f`). The name as it is when it
/// doesn't demangle.
fn msvc_call_name(n: &str) -> String {
    let d = crate::symbols::demangle_any(n);
    if d == n {
        return n.to_string();
    }
    // (Up to the parameters: the last top-level parenthesis.)
    let mut depth = 0i32;
    let mut cut = d.len();
    for (i, c) in d.char_indices().rev() {
        match c {
            ')' => depth += 1,
            '(' => {
                depth -= 1;
                if depth == 0 {
                    cut = i;
                    break;
                }
            }
            _ => {}
        }
    }
    let head = &d[..cut];
    let after = [
        "__cdecl ",
        "__thiscall ",
        "__stdcall ",
        "__fastcall ",
        "__clrcall ",
        "__vectorcall ",
    ]
    .iter()
    .filter_map(|c| head.rfind(c).map(|i| i + c.len()))
    .max();
    let name = match after {
        Some(i) => &head[i..],
        None => head.rsplit(": ").next().unwrap_or(head),
    };
    let name = name.trim();
    if name.is_empty() {
        n.to_string()
    } else {
        name.to_string()
    }
}

/// The parameter of a C library function that takes a character as an
/// `int` (`strchr`'s second, `putchar`'s first).
fn char_param(name: &str) -> Option<usize> {
    let name = name.strip_prefix("__").unwrap_or(name);
    let name = name.strip_suffix("_chk").unwrap_or(name);
    Some(match name {
        "strchr" | "strrchr" | "memchr" | "strchrnul" | "memrchr" | "rawmemchr" | "index"
        | "rindex" | "wcschr" => 1,
        "putchar" | "putchar_unlocked" | "fputc" | "putc" | "fputc_unlocked" | "putc_unlocked"
        | "ungetc" | "toupper" | "tolower" | "isalpha" | "isdigit" | "isspace" | "isalnum"
        | "isupper" | "islower" | "isxdigit" | "ispunct" | "isprint" | "iscntrl" | "isgraph" => 0,
        _ => return None,
    })
}

/// A number's or a float's type as `<stdint.h>` writes it (`int32_t` for
/// `int`), for a cast that names no type the unit may not have.
fn scalar_c(t: &crate::decompile::proto::CType) -> Option<&'static str> {
    use crate::decompile::proto::TKind;
    Some(match (t.kind, t.size) {
        (TKind::Int, 1) => "int8_t",
        (TKind::Int, 2) => "int16_t",
        (TKind::Int, 4) => "int32_t",
        (TKind::Int, 8) => "int64_t",
        (TKind::Uint, 1) => "uint8_t",
        (TKind::Uint, 2) => "uint16_t",
        (TKind::Uint, 4) => "uint32_t",
        (TKind::Uint, 8) => "uint64_t",
        (TKind::Float, 4) => "float",
        (TKind::Float, 8) => "double",
        _ => return None,
    })
}

/// A place, or a call's result: what `.` and `->` go after.
fn after_dot(x: &str) -> bool {
    let mut depth = 0i32;
    x.starts_with(|c: char| c.is_alphabetic() || c == '_')
        && x.replace("->", ".").chars().all(|c| {
            match c {
                '(' | '[' | '<' => depth += 1,
                ')' | ']' | '>' => depth -= 1,
                _ => {}
            }
            depth > 0 || c.is_alphanumeric() || matches!(c, '_' | '.' | ':' | ')' | ']' | '>' | '~')
        })
}
