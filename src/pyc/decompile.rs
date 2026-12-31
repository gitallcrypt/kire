//! Structured Python decompiler for CPython 3.8–3.13 `.pyc` bytecode.

use std::collections::HashMap;
use std::fmt::Write;

use super::bytecode::{CMP_OPS, NB_OPS, PyInsn, PyOp, decode_code};
use super::{
    CO_COROUTINE, CO_VARARGS, CO_VARKEYWORDS, PyCode, PyFuncEntry, PyObj, PyVersion, PycFile,
};

/// Stack value during expression lifting.
#[derive(Clone, Debug)]
enum Val {
    /// Sentinel `NULL` pushed before calls in CPython 3.11+ (`PUSH_NULL` / `LOAD_GLOBAL` bit 0).
    Null,
    /// `__build_class__` marker (`LOAD_BUILD_CLASS`).
    BuildClass,
    /// A rendered Python expression string.
    Expr(String),
    /// A marshaled code object constant (for `MAKE_FUNCTION`).
    Code(Box<PyCode>),
    /// A pending function object (`MAKE_FUNCTION`) with positional defaults, kwonly defaults, and decorators.
    Func(Box<PyCode>, Vec<String>, Vec<(String, String)>, Vec<String>),
    /// A pending `IMPORT_NAME` module (`from_list`, `module_name`).
    ImportMod(String, Vec<String>),
    /// Pending `UNPACK_SEQUENCE` target count.
    Unpack(String, #[allow(dead_code)] usize),
    /// In-place augmented operation `(lhs, op_str, rhs)` so `STORE_*` emits `x += y`.
    Inplace(String, String, String),
    /// Raw constant object (keeps string/tuple structure for `KW_NAMES`, `IMPORT_NAME`, f-strings).
    Const(PyObj),
}

impl Val {
    fn as_expr(&self) -> String {
        match self {
            Val::Null => "None".into(),
            Val::BuildClass => "__build_class__".into(),
            Val::Expr(s) => s.clone(),
            Val::Code(c) => format!("<code {}>", c.name),
            Val::Func(c, _, _, _) => c.name.clone(),
            Val::ImportMod(m, _) => m.clone(),
            Val::Unpack(s, _) => s.clone(),
            Val::Inplace(lhs, op, rhs) => format!("{lhs} {op} {rhs}"),
            Val::Const(o) => o.repr(),
        }
    }
}

/// Decompile the entire `.pyc` module into readable Python source code.
pub fn decompile_file(pyc: &PycFile) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# Decompiled by Kire from Python {} (magic {}, source: {})",
        pyc.version, pyc.magic, pyc.root.filename
    );
    if let Some(h) = pyc.source_hash {
        let _ = writeln!(
            out,
            "# PEP 552 hash-based: 0x{h:016x} (check_source={})",
            pyc.check_source()
        );
    } else if pyc.timestamp != 0 || pyc.source_size != 0 {
        let ts = if pyc.timestamp != 0 {
            crate::util::ctime_utc(pyc.timestamp as i64)
        } else {
            "0".into()
        };
        let _ = writeln!(
            out,
            "# PEP 552 timestamp-based: mtime {ts}, source {} bytes",
            pyc.source_size
        );
    }
    let body = decompile_code(pyc.version, &pyc.root, 0, false);
    out.push_str(&body);
    out
}

/// Decompile a single code object (used by Kire's per-function decompile / viewer).
pub fn decompile_func(pyc: &PycFile, func: &PyFuncEntry) -> String {
    let mut out = String::new();
    let c = &func.code;
    if c.name == "<module>" {
        let _ = writeln!(
            out,
            "# Python {} module ({})",
            pyc.version, c.filename
        );
        out.push_str(&decompile_code(pyc.version, c, 0, false));
    } else {
        let sig = format_signature(c, &[], &[]);
        let _ = writeln!(out, "{sig}");
        let body = decompile_code(pyc.version, c, 1, false);
        if body.trim().is_empty() {
            out.push_str("    pass\n");
        } else {
            out.push_str(&body);
        }
    }
    out
}

/// Collect string constants across all code objects for Kire's `--strings` and DB.
pub fn collect_strings(pyc: &PycFile) -> Vec<(u64, String)> {
    let mut out = Vec::new();
    for f in &pyc.funcs {
        for (ci, c) in f.code.consts.iter().enumerate() {
            if let PyObj::Str(s) = c
                && !s.is_empty()
                && s.len() <= 4096
            {
                out.push((f.vma + ci as u64, s.clone()));
            }
        }
    }
    out
}

fn format_signature(
    code: &PyCode,
    defaults: &[String],
    kwdefaults: &[(String, String)],
) -> String {
    let kw = if (code.flags & CO_COROUTINE) != 0 {
        "async def"
    } else {
        "def"
    };
    let pos_total = code.argcount as usize;
    let posonly = code.posonlyargcount as usize;
    let kwonly = code.kwonlyargcount as usize;
    let mut params = Vec::new();

    let default_start = pos_total.saturating_sub(defaults.len());
    for i in 0..pos_total {
        let pname = code
            .localsplusnames
            .get(i)
            .cloned()
            .unwrap_or_else(|| format!("arg{i}"));
        if i >= default_start {
            let def_val = &defaults[i - default_start];
            params.push(format!("{pname}={def_val}"));
        } else {
            params.push(pname);
        }
        if posonly > 0 && i + 1 == posonly {
            params.push("/".into());
        }
    }

    let mut next_idx = pos_total;
    if (code.flags & CO_VARARGS) != 0 {
        let vname = code
            .localsplusnames
            .get(next_idx)
            .cloned()
            .unwrap_or_else(|| "args".into());
        params.push(format!("*{vname}"));
        next_idx += 1;
    } else if kwonly > 0 {
        params.push("*".into());
    }

    for i in 0..kwonly {
        let kname = code
            .localsplusnames
            .get(next_idx + i)
            .cloned()
            .unwrap_or_else(|| format!("kw{i}"));
        if let Some((_, def_val)) = kwdefaults.iter().find(|(k, _)| k == &kname) {
            params.push(format!("{kname}={def_val}"));
        } else {
            params.push(kname);
        }
    }
    next_idx += kwonly;

    if (code.flags & CO_VARKEYWORDS) != 0 {
        let kwname = code
            .localsplusnames
            .get(next_idx)
            .cloned()
            .unwrap_or_else(|| "kwargs".into());
        params.push(format!("**{kwname}"));
    }

    format!("{kw} {}({}):", code.name, params.join(", "))
}

fn decompile_code(ver: PyVersion, code: &PyCode, indent: usize, is_class_body: bool) -> String {
    let insns = decode_code(ver, code);
    let mut off_to_idx: HashMap<usize, usize> = HashMap::with_capacity(insns.len());
    for (idx, ins) in insns.iter().enumerate() {
        off_to_idx.insert(ins.offset, idx);
    }
    let mut ctx = DecompCtx {
        ver,
        code,
        insns: &insns,
        off_to_idx: &off_to_idx,
        is_class_body,
        out: String::new(),
    };
    ctx.emit_range(0, insns.len(), indent, None, None);
    ctx.out
}

struct DecompCtx<'a> {
    ver: PyVersion,
    code: &'a PyCode,
    insns: &'a [PyInsn],
    off_to_idx: &'a HashMap<usize, usize>,
    is_class_body: bool,
    out: String,
}

impl<'a> DecompCtx<'a> {
    fn ind(indent: usize) -> String {
        "    ".repeat(indent)
    }

    fn line(&mut self, indent: usize, text: &str) {
        self.out.push_str(&Self::ind(indent));
        self.out.push_str(text);
        self.out.push('\n');
    }

    fn idx_of(&self, off: usize) -> usize {
        if let Some(&idx) = self.off_to_idx.get(&off) {
            return idx;
        }
        // Fallback: first instruction at or after `off`.
        self.insns
            .iter()
            .position(|ins| ins.offset >= off)
            .unwrap_or(self.insns.len())
    }

    fn local_name(&self, arg: u32) -> String {
        self.code
            .localsplusnames
            .get(arg as usize)
            .cloned()
            .unwrap_or_else(|| format!("v{arg}"))
    }

    fn deref_name(&self, arg: u32) -> String {
        if self.ver.minor >= 11 {
            return self.local_name(arg);
        }
        let idx = arg as usize;
        if idx < self.code.cellvars.len() {
            self.code.cellvars[idx].clone()
        } else if idx - self.code.cellvars.len() < self.code.freevars.len() {
            self.code.freevars[idx - self.code.cellvars.len()].clone()
        } else {
            format!("cell{arg}")
        }
    }

    fn global_name(&self, arg: u32) -> (String, bool) {
        if self.ver.minor >= 11 {
            let idx = (arg >> 1) as usize;
            let push_null = (arg & 1) != 0;
            let name = self
                .code
                .names
                .get(idx)
                .cloned()
                .unwrap_or_else(|| format!("g{idx}"));
            (name, push_null)
        } else {
            let name = self
                .code
                .names
                .get(arg as usize)
                .cloned()
                .unwrap_or_else(|| format!("g{arg}"));
            (name, false)
        }
    }

    fn attr_name(&self, arg: u32) -> (String, bool) {
        if self.ver.minor >= 12 {
            let idx = (arg >> 1) as usize;
            let is_method = (arg & 1) != 0;
            let name = self
                .code
                .names
                .get(idx)
                .cloned()
                .unwrap_or_else(|| format!("attr{idx}"));
            (name, is_method)
        } else {
            let name = self
                .code
                .names
                .get(arg as usize)
                .cloned()
                .unwrap_or_else(|| format!("attr{arg}"));
            (name, false)
        }
    }

    fn emit_range(
        &mut self,
        start: usize,
        end: usize,
        indent: usize,
        loop_hdr_off: Option<usize>,
        loop_end_off: Option<usize>,
    ) {
        let mut stack: Vec<Val> = Vec::new();
        let mut kw_names: Option<Vec<String>> = None;
        let mut pending_comp_restore: Option<String> = None;
        let mut i = start;

        while i < end {
            // Skip unreachable `with`-statement exception-handler tail (`PUSH_EXC_INFO; WITH_EXCEPT_START ...`).
            if stack.is_empty()
                && self.insns[i].op == PyOp::PushExcInfo
                && i + 1 < end
                && self.insns[i + 1].op == PyOp::WithExceptStart
            {
                i = self.skip_exc_cleanup_block(i, end);
                continue;
            }
            // Skip unreachable PEP 709 comprehension cleanup tail (`SWAP 2; POP_TOP; SWAP 2; STORE_FAST; RERAISE`).
            if stack.is_empty()
                && self.insns[i].op == PyOp::Swap
                && i + 4 < end
                && self.insns[i + 1].op == PyOp::PopTop
                && self.insns[i + 2].op == PyOp::Swap
                && self.insns[i + 4].op == PyOp::Reraise
            {
                i += 5;
                continue;
            }

            // Check for CPython 3.11+ `try:` block starting at `self.insns[i].offset`.
            let cur_off = self.insns[i].offset;
            if let Some(exc) = self
                .code
                .exceptiontable
                .iter()
                .find(|e| {
                    e.start == cur_off
                        && !e.lasti
                        && e.depth == 0
                        && e.target >= e.end
                        && e.end <= self.end_off(end)
                })
                .cloned()
                && stack.is_empty()
                && !self.is_for_or_with_exc(i, exc.end)
            {
                let handler_idx = self.idx_of(exc.target).min(end);
                if handler_idx > i {
                    let exc_end_idx = self.idx_of(exc.end).min(handler_idx);
                    // When `exc.end` stops right before a single `RETURN_*` at `handler_idx - 1`,
                    // include that `RETURN_*` in the `try:` body (`try: return a / b`).
                    let (body_end, post_try_range) = if exc_end_idx < handler_idx
                        && exc_end_idx + 1 == handler_idx
                        && matches!(
                            self.insns[exc_end_idx].op,
                            PyOp::ReturnValue | PyOp::ReturnConst
                        ) {
                        (handler_idx, None)
                    } else if exc_end_idx < handler_idx
                        && self.insns[exc_end_idx].op != PyOp::JumpForward
                    {
                        (exc_end_idx, Some((exc_end_idx, handler_idx)))
                    } else if self.insns[handler_idx - 1].op == PyOp::JumpForward {
                        (handler_idx - 1, None)
                    } else {
                        (handler_idx, None)
                    };
                    let after_except_idx = self.find_try_merge(handler_idx, end);
                    if after_except_idx > handler_idx {
                        self.line(indent, "try:");
                        let before_len = self.out.len();
                        self.emit_range(i, body_end, indent + 1, loop_hdr_off, loop_end_off);
                        if self.out.len() == before_len {
                            self.line(indent + 1, "pass");
                        }
                        self.emit_except_handler(
                            handler_idx,
                            after_except_idx,
                            indent,
                            loop_hdr_off,
                            loop_end_off,
                        );
                        let mut next_i = after_except_idx;
                        // Check for an attached `finally:` handler right at `after_except_idx`:
                        // `PUSH_EXC_INFO; <finally body>; RERAISE 0; COPY 3; POP_EXCEPT; RERAISE 1`
                        if next_i < end && self.insns[next_i].op == PyOp::PushExcInfo {
                            let fin_end = self.find_try_merge(next_i, end);
                            let mut fin_body_end = fin_end;
                            if fin_body_end >= next_i + 3
                                && self.insns[fin_body_end - 3].op == PyOp::Copy
                                && self.insns[fin_body_end - 2].op == PyOp::PopExcept
                                && self.insns[fin_body_end - 1].op == PyOp::Reraise
                            {
                                fin_body_end -= 3;
                            }
                            if fin_body_end > next_i && self.insns[fin_body_end - 1].op == PyOp::Reraise {
                                fin_body_end -= 1;
                            }
                            if fin_body_end > next_i + 1 {
                                self.line(indent, "finally:");
                                let fin_start_len = self.out.len();
                                self.emit_range(
                                    next_i + 1,
                                    fin_body_end,
                                    indent + 1,
                                    loop_hdr_off,
                                    loop_end_off,
                                );
                                if self.out.len() == fin_start_len {
                                    self.line(indent + 1, "pass");
                                }
                                // Emit any statements after the duplicated finally body in `post_try_range`
                                // (e.g. `return res` right after the normal-path `print('done')`).
                                if let Some((pt_start, pt_end)) = post_try_range {
                                    let fin_insn_count = fin_body_end - (next_i + 1);
                                    if pt_start + fin_insn_count < pt_end {
                                        self.emit_range(
                                            pt_start + fin_insn_count,
                                            pt_end,
                                            indent,
                                            loop_hdr_off,
                                            loop_end_off,
                                        );
                                    }
                                }
                                next_i = fin_end;
                            }
                        } else if let Some((pt_start, pt_end)) = post_try_range {
                            self.emit_range(pt_start, pt_end, indent, loop_hdr_off, loop_end_off);
                        }
                        i = next_i;
                        continue;
                    }
                }
            }

            // Detect `while` loop header: an instruction inside `i..end` has a `JumpBackward`
            // back to `cur_off`!
            if stack.is_empty()
                && loop_hdr_off != Some(cur_off)
                && let Some(back_idx) = self.find_while_backedge(i, end, cur_off)
            {
                let after_loop_idx = (back_idx + 1).min(end);
                let after_loop_off = self.end_off(after_loop_idx);
                // Check if the loop starts with a condition + `PopJumpIfFalse/True` to `after_loop_off`.
                if let Some((cond_str, body_start_idx)) =
                    self.extract_while_cond(i, back_idx, after_loop_off)
                {
                    self.line(indent, &format!("while {cond_str}:"));
                    let before_len = self.out.len();
                    self.emit_range(
                        body_start_idx,
                        back_idx,
                        indent + 1,
                        Some(cur_off),
                        Some(after_loop_off),
                    );
                    if self.out.len() == before_len {
                        self.line(indent + 1, "pass");
                    }
                    i = after_loop_idx;
                    continue;
                }
            }

            let ins = self.insns[i].clone();
            match ins.op {
                PyOp::Nop
                | PyOp::Cache
                | PyOp::Resume
                | PyOp::EndFor
                | PyOp::EndSend
                | PyOp::MakeCell
                | PyOp::CopyFreeVars
                | PyOp::SetupAnnotations
                | PyOp::ReturnGenerator
                | PyOp::PopBlock
                | PyOp::PopExcept => {
                    i += 1;
                }
                PyOp::PushNull => {
                    stack.push(Val::Null);
                    i += 1;
                }
                PyOp::LoadBuildClass => {
                    stack.push(Val::BuildClass);
                    i += 1;
                }
                PyOp::LoadAssertionError => {
                    stack.push(Val::Expr("AssertionError".into()));
                    i += 1;
                }
                PyOp::LoadConst => {
                    let obj = self
                        .code
                        .consts
                        .get(ins.arg as usize)
                        .cloned()
                        .unwrap_or(PyObj::None);
                    match obj {
                        PyObj::Code(c) => stack.push(Val::Code(c)),
                        other => stack.push(Val::Const(other)),
                    }
                    i += 1;
                }
                PyOp::LoadFast | PyOp::LoadFastCheck | PyOp::LoadFastAndClear => {
                    stack.push(Val::Expr(self.local_name(ins.arg)));
                    i += 1;
                }
                PyOp::LoadName => {
                    let n = self
                        .code
                        .names
                        .get(ins.arg as usize)
                        .cloned()
                        .unwrap_or_else(|| format!("n{}", ins.arg));
                    stack.push(Val::Expr(n));
                    i += 1;
                }
                PyOp::LoadGlobal => {
                    let (n, push_null) = self.global_name(ins.arg);
                    if push_null {
                        stack.push(Val::Null);
                    }
                    stack.push(Val::Expr(n));
                    i += 1;
                }
                PyOp::LoadDeref | PyOp::LoadClosure => {
                    stack.push(Val::Expr(self.deref_name(ins.arg)));
                    i += 1;
                }
                PyOp::LoadLocals => {
                    stack.push(Val::Expr("locals()".into()));
                    i += 1;
                }
                PyOp::LoadAttr => {
                    let (attr, is_method) = self.attr_name(ins.arg);
                    let obj = pop_expr(&mut stack);
                    if is_method {
                        // CPython 3.12: LOAD_ATTR with bit 0 pushes (method, self) or (NULL, bound).
                        // We push a single combined `obj.attr` + Null marker so `CALL` handles it.
                        stack.push(Val::Null);
                        stack.push(Val::Expr(format!("{obj}.{attr}")));
                    } else {
                        stack.push(Val::Expr(format!("{obj}.{attr}")));
                    }
                    i += 1;
                }
                PyOp::LoadMethod => {
                    let attr = self
                        .code
                        .names
                        .get(ins.arg as usize)
                        .cloned()
                        .unwrap_or_else(|| format!("m{}", ins.arg));
                    let obj = pop_expr(&mut stack);
                    stack.push(Val::Null);
                    stack.push(Val::Expr(format!("{obj}.{attr}")));
                    i += 1;
                }
                PyOp::LoadSuperAttr => {
                    let idx = (ins.arg >> 2) as usize;
                    let attr = self
                        .code
                        .names
                        .get(idx)
                        .cloned()
                        .unwrap_or_else(|| format!("super_attr{idx}"));
                    let _self_obj = stack.pop();
                    let _cls_obj = stack.pop();
                    let _super_fn = stack.pop();
                    if (ins.arg & 1) != 0 {
                        stack.push(Val::Null);
                    }
                    stack.push(Val::Expr(format!("super().{attr}")));
                    i += 1;
                }
                PyOp::StoreFast | PyOp::StoreName | PyOp::StoreGlobal | PyOp::StoreDeref => {
                    let name = match ins.op {
                        PyOp::StoreFast => self.local_name(ins.arg),
                        PyOp::StoreDeref => self.deref_name(ins.arg),
                        _ => self
                            .code
                            .names
                            .get(ins.arg as usize)
                            .cloned()
                            .unwrap_or_else(|| format!("v{}", ins.arg)),
                    };
                    if ins.op == PyOp::StoreFast
                        && pending_comp_restore.as_deref() == Some(name.as_str())
                    {
                        pending_comp_restore = None;
                        i += 1;
                        continue;
                    }
                    if let Some(val) = stack.pop() {
                        self.emit_store(&name, val, indent, &mut stack);
                    }
                    i += 1;
                }
                PyOp::StoreAttr => {
                    let attr = self
                        .code
                        .names
                        .get(ins.arg as usize)
                        .cloned()
                        .unwrap_or_else(|| format!("a{}", ins.arg));
                    let obj = pop_expr(&mut stack);
                    let val = stack.pop().unwrap_or(Val::Const(PyObj::None));
                    let target = format!("{obj}.{attr}");
                    self.emit_store(&target, val, indent, &mut stack);
                    i += 1;
                }
                PyOp::StoreSubscr => {
                    let key = pop_expr(&mut stack);
                    let obj = pop_expr(&mut stack);
                    let val = stack.pop().unwrap_or(Val::Const(PyObj::None));
                    let target = format!("{obj}[{key}]");
                    self.emit_store(&target, val, indent, &mut stack);
                    i += 1;
                }
                PyOp::StoreSlice => {
                    let stop = pop_expr(&mut stack);
                    let start_e = pop_expr(&mut stack);
                    let obj = pop_expr(&mut stack);
                    let val = pop_expr(&mut stack);
                    let slice = format_slice(&start_e, &stop, "None");
                    self.line(indent, &format!("{obj}[{slice}] = {val}"));
                    i += 1;
                }
                PyOp::DeleteFast | PyOp::DeleteName | PyOp::DeleteGlobal | PyOp::DeleteDeref => {
                    let name = match ins.op {
                        PyOp::DeleteFast => self.local_name(ins.arg),
                        PyOp::DeleteDeref => self.deref_name(ins.arg),
                        _ => self
                            .code
                            .names
                            .get(ins.arg as usize)
                            .cloned()
                            .unwrap_or_else(|| format!("v{}", ins.arg)),
                    };
                    self.line(indent, &format!("del {name}"));
                    i += 1;
                }
                PyOp::DeleteAttr => {
                    let attr = self
                        .code
                        .names
                        .get(ins.arg as usize)
                        .cloned()
                        .unwrap_or_else(|| format!("a{}", ins.arg));
                    let obj = pop_expr(&mut stack);
                    self.line(indent, &format!("del {obj}.{attr}"));
                    i += 1;
                }
                PyOp::DeleteSubscr => {
                    let key = pop_expr(&mut stack);
                    let obj = pop_expr(&mut stack);
                    self.line(indent, &format!("del {obj}[{key}]"));
                    i += 1;
                }
                PyOp::PopTop => {
                    if let Some(v) = stack.pop() {
                        match v {
                            Val::Null => {}
                            Val::Const(PyObj::None) => {}
                            Val::Expr(s) if !s.is_empty() => {
                                // Standalone expression statement (e.g. `print(...)`, `lst.append(x)`).
                                self.line(indent, &s);
                            }
                            _ => {}
                        }
                    }
                    i += 1;
                }
                PyOp::Copy => {
                    let idx = ins.arg as usize;
                    if idx >= 1 && idx <= stack.len() {
                        let v = stack[stack.len() - idx].clone();
                        stack.push(v);
                    }
                    i += 1;
                }
                PyOp::Swap => {
                    let idx = ins.arg as usize;
                    let len = stack.len();
                    if idx >= 2 && idx <= len {
                        stack.swap(len - 1, len - idx);
                    }
                    i += 1;
                }
                PyOp::RotTwo => {
                    let len = stack.len();
                    if len >= 2 {
                        stack.swap(len - 1, len - 2);
                    }
                    i += 1;
                }
                PyOp::RotThree => {
                    let len = stack.len();
                    if len >= 3
                        && let Some(top) = stack.pop()
                    {
                        stack.insert(len - 3, top);
                    }
                    i += 1;
                }
                PyOp::DupTop => {
                    if let Some(v) = stack.last().cloned() {
                        stack.push(v);
                    }
                    i += 1;
                }
                PyOp::DupTopTwo => {
                    let len = stack.len();
                    if len >= 2 {
                        let a = stack[len - 2].clone();
                        let b = stack[len - 1].clone();
                        stack.push(a);
                        stack.push(b);
                    }
                    i += 1;
                }
                PyOp::UnaryPositive => {
                    let a = pop_expr(&mut stack);
                    stack.push(Val::Expr(format!("+{a}")));
                    i += 1;
                }
                PyOp::UnaryNegative => {
                    let a = pop_expr(&mut stack);
                    stack.push(Val::Expr(format!("-{a}")));
                    i += 1;
                }
                PyOp::UnaryNot => {
                    let a = pop_expr(&mut stack);
                    stack.push(Val::Expr(format!("not {a}")));
                    i += 1;
                }
                PyOp::UnaryInvert => {
                    let a = pop_expr(&mut stack);
                    stack.push(Val::Expr(format!("~{a}")));
                    i += 1;
                }
                PyOp::BinaryOp => {
                    let sym = NB_OPS.get(ins.arg as usize).copied().unwrap_or("+");
                    let rhs = pop_expr(&mut stack);
                    let lhs = pop_expr(&mut stack);
                    if sym.ends_with('=') {
                        stack.push(Val::Inplace(lhs, sym.to_string(), rhs));
                    } else {
                        stack.push(Val::Expr(format_binop(&lhs, sym, &rhs)));
                    }
                    i += 1;
                }
                PyOp::BinaryAdd
                | PyOp::BinarySubtract
                | PyOp::BinaryMultiply
                | PyOp::BinaryMatrixMultiply
                | PyOp::BinaryFloorDivide
                | PyOp::BinaryTrueDivide
                | PyOp::BinaryModulo
                | PyOp::BinaryPower
                | PyOp::BinaryLshift
                | PyOp::BinaryRshift
                | PyOp::BinaryAnd
                | PyOp::BinaryXor
                | PyOp::BinaryOr => {
                    let sym = legacy_binop_sym(ins.op);
                    let rhs = pop_expr(&mut stack);
                    let lhs = pop_expr(&mut stack);
                    stack.push(Val::Expr(format_binop(&lhs, sym, &rhs)));
                    i += 1;
                }
                PyOp::InplaceAdd
                | PyOp::InplaceSubtract
                | PyOp::InplaceMultiply
                | PyOp::InplaceMatrixMultiply
                | PyOp::InplaceFloorDivide
                | PyOp::InplaceTrueDivide
                | PyOp::InplaceModulo
                | PyOp::InplacePower
                | PyOp::InplaceLshift
                | PyOp::InplaceRshift
                | PyOp::InplaceAnd
                | PyOp::InplaceXor
                | PyOp::InplaceOr => {
                    let sym = legacy_inplace_sym(ins.op);
                    let rhs = pop_expr(&mut stack);
                    let lhs = pop_expr(&mut stack);
                    stack.push(Val::Inplace(lhs, sym.to_string(), rhs));
                    i += 1;
                }
                PyOp::BinarySubscr => {
                    let key = pop_expr(&mut stack);
                    let obj = pop_expr(&mut stack);
                    stack.push(Val::Expr(format!("{obj}[{key}]")));
                    i += 1;
                }
                PyOp::BinarySlice => {
                    let stop = pop_expr(&mut stack);
                    let start_e = pop_expr(&mut stack);
                    let obj = pop_expr(&mut stack);
                    let slice = format_slice(&start_e, &stop, "None");
                    stack.push(Val::Expr(format!("{obj}[{slice}]")));
                    i += 1;
                }
                PyOp::BuildSlice => {
                    let step = if ins.arg == 3 {
                        pop_expr(&mut stack)
                    } else {
                        "None".into()
                    };
                    let stop = pop_expr(&mut stack);
                    let start_e = pop_expr(&mut stack);
                    stack.push(Val::Expr(format_slice(&start_e, &stop, &step)));
                    i += 1;
                }
                PyOp::CompareOp => {
                    let idx = if self.ver.minor >= 13 {
                        (ins.arg >> 5) as usize
                    } else if self.ver.minor == 12 {
                        (ins.arg >> 4) as usize
                    } else {
                        ins.arg as usize
                    };
                    let sym = CMP_OPS.get(idx).copied().unwrap_or("==");
                    let rhs = pop_expr(&mut stack);
                    let lhs = pop_expr(&mut stack);
                    stack.push(Val::Expr(format!("{lhs} {sym} {rhs}")));
                    i += 1;
                }
                PyOp::IsOp => {
                    let sym = if ins.arg == 0 { "is" } else { "is not" };
                    let rhs = pop_expr(&mut stack);
                    let lhs = pop_expr(&mut stack);
                    stack.push(Val::Expr(format!("{lhs} {sym} {rhs}")));
                    i += 1;
                }
                PyOp::ContainsOp => {
                    let sym = if ins.arg == 0 { "in" } else { "not in" };
                    let rhs = pop_expr(&mut stack);
                    let lhs = pop_expr(&mut stack);
                    stack.push(Val::Expr(format!("{lhs} {sym} {rhs}")));
                    i += 1;
                }
                PyOp::BuildTuple => {
                    let items = pop_n_exprs(&mut stack, ins.arg as usize);
                    let s = if items.is_empty() {
                        "()".into()
                    } else if items.len() == 1 {
                        format!("({},)", items[0])
                    } else {
                        format!("({})", items.join(", "))
                    };
                    stack.push(Val::Expr(s));
                    i += 1;
                }
                PyOp::BuildList => {
                    let items = pop_n_exprs(&mut stack, ins.arg as usize);
                    stack.push(Val::Expr(format!("[{}]", items.join(", "))));
                    i += 1;
                }
                PyOp::BuildSet => {
                    let items = pop_n_exprs(&mut stack, ins.arg as usize);
                    let s = if items.is_empty() {
                        "set()".into()
                    } else {
                        format!("{{{}}}", items.join(", "))
                    };
                    stack.push(Val::Expr(s));
                    i += 1;
                }
                PyOp::BuildMap => {
                    let n = ins.arg as usize;
                    let mut pairs = Vec::with_capacity(n);
                    for _ in 0..n {
                        let v = pop_expr(&mut stack);
                        let k = pop_expr(&mut stack);
                        pairs.push(format!("{k}: {v}"));
                    }
                    pairs.reverse();
                    stack.push(Val::Expr(format!("{{{}}}", pairs.join(", "))));
                    i += 1;
                }
                PyOp::BuildConstKeyMap => {
                    let n = ins.arg as usize;
                    let keys_val = stack.pop();
                    let keys: Vec<String> = match keys_val {
                        Some(Val::Const(PyObj::Tuple(ks))) => ks.iter().map(PyObj::repr).collect(),
                        _ => (0..n).map(|k| format!("k{k}")).collect(),
                    };
                    let vals = pop_n_exprs(&mut stack, n);
                    let pairs: Vec<String> = keys
                        .into_iter()
                        .zip(vals)
                        .map(|(k, v)| format!("{k}: {v}"))
                        .collect();
                    stack.push(Val::Expr(format!("{{{}}}", pairs.join(", "))));
                    i += 1;
                }
                PyOp::ListExtend => {
                    let ext = stack.pop();
                    let list = stack.pop();
                    if let (Some(Val::Expr(l)), Some(Val::Const(PyObj::Tuple(items)))) =
                        (&list, &ext)
                        && l == "[]"
                    {
                        let elems: Vec<String> = items.iter().map(PyObj::repr).collect();
                        stack.push(Val::Expr(format!("[{}]", elems.join(", "))));
                    } else if let (Some(Val::Expr(l)), Some(other)) = (&list, &ext)
                        && l.starts_with('[')
                        && l.ends_with(']')
                    {
                        let inner = l[1..l.len() - 1].trim();
                        let star = format!("*{}", other.as_expr());
                        if inner.is_empty() {
                            stack.push(Val::Expr(format!("[{star}]")));
                        } else {
                            stack.push(Val::Expr(format!("[{inner}, {star}]")));
                        }
                    } else if let Some(l) = list {
                        stack.push(l);
                    }
                    i += 1;
                }
                PyOp::SetUpdate => {
                    let ext = stack.pop();
                    let set = stack.pop();
                    if let (Some(Val::Expr(s)), Some(Val::Const(PyObj::FrozenSet(items)))) =
                        (&set, &ext)
                        && s == "set()"
                    {
                        let elems: Vec<String> = items.iter().map(PyObj::repr).collect();
                        stack.push(Val::Expr(format!("{{{}}}", elems.join(", "))));
                    } else if let Some(s) = set {
                        stack.push(s);
                    }
                    i += 1;
                }
                PyOp::DictUpdate | PyOp::DictMerge => {
                    let other = stack.pop();
                    let base = stack.pop();
                    if let (Some(Val::Expr(b)), Some(o)) = (&base, &other)
                        && b.starts_with('{')
                        && b.ends_with('}')
                    {
                        let inner = b[1..b.len() - 1].trim();
                        let dstar = format!("**{}", o.as_expr());
                        if inner.is_empty() {
                            stack.push(Val::Expr(format!("{{{dstar}}}")));
                        } else {
                            stack.push(Val::Expr(format!("{{{inner}, {dstar}}}")));
                        }
                    } else if let Some(b) = base {
                        stack.push(b);
                    }
                    i += 1;
                }
                PyOp::FormatValue => {
                    let fmt_spec = if (ins.arg & 0x04) != 0 {
                        Some(pop_expr(&mut stack))
                    } else {
                        None
                    };
                    let val = pop_expr(&mut stack);
                    let conv = match ins.arg & 0x03 {
                        1 => "!s",
                        2 => "!r",
                        3 => "!a",
                        _ => "",
                    };
                    let inner = if let Some(spec) = fmt_spec {
                        let clean_spec = spec.trim_matches('\'');
                        format!("{{{val}{conv}:{clean_spec}}}")
                    } else {
                        format!("{{{val}{conv}}}")
                    };
                    stack.push(Val::Expr(inner));
                    i += 1;
                }
                PyOp::BuildString => {
                    let n = ins.arg as usize;
                    let mut parts = Vec::with_capacity(n);
                    for _ in 0..n {
                        if let Some(v) = stack.pop() {
                            match v {
                                Val::Const(PyObj::Str(s)) => parts.push(s),
                                other => parts.push(other.as_expr()),
                            }
                        }
                    }
                    parts.reverse();
                    let joined = parts.concat();
                    let escaped = joined.replace('\\', "\\\\").replace('"', "\\\"");
                    stack.push(Val::Expr(format!("f\"{escaped}\"")));
                    i += 1;
                }
                PyOp::KwNames => {
                    if let Some(PyObj::Tuple(ks)) = self.code.consts.get(ins.arg as usize) {
                        kw_names = Some(
                            ks.iter()
                                .filter_map(|o| o.as_str().map(String::from))
                                .collect(),
                        );
                    }
                    i += 1;
                }
                PyOp::MakeFunction => {
                    // CPython 3.8–3.10 pushes qualname above code; 3.11+ pushes only code.
                    if self.ver.minor <= 10 {
                        let _qualname = stack.pop();
                    }
                    let code_val = stack.pop();
                    let mut defaults: Vec<String> = Vec::new();
                    if (ins.arg & 0x08) != 0 {
                        let _closure = stack.pop();
                    }
                    if (ins.arg & 0x04) != 0 {
                        let _annotations = stack.pop();
                    }
                    let mut kwdefaults: Vec<(String, String)> = Vec::new();
                    if (ins.arg & 0x02) != 0
                        && let Some(kw_val) = stack.pop()
                    {
                        match kw_val {
                            Val::Const(PyObj::Dict(pairs)) => {
                                for (k, v) in pairs {
                                    if let Some(ks) = k.as_str() {
                                        kwdefaults.push((ks.to_string(), v.repr()));
                                    }
                                }
                            }
                            Val::Expr(s) => {
                                let inner = s.trim_start_matches('{').trim_end_matches('}');
                                for pair in inner.split(',') {
                                    if let Some((k, v)) = pair.split_once(':') {
                                        let ks = k.trim().trim_matches('\'').trim_matches('"');
                                        if !ks.is_empty() {
                                            kwdefaults.push((ks.to_string(), v.trim().to_string()));
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    if (ins.arg & 0x01) != 0
                        && let Some(def_val) = stack.pop()
                    {
                        match def_val {
                            Val::Const(PyObj::Tuple(items)) => {
                                defaults = items.iter().map(PyObj::repr).collect();
                            }
                            Val::Expr(s) => {
                                let inner = s.trim_start_matches('(').trim_end_matches(')');
                                if !inner.is_empty() {
                                    defaults = inner
                                        .split(',')
                                        .map(|p| p.trim().to_string())
                                        .filter(|p| !p.is_empty())
                                        .collect();
                                }
                            }
                            _ => {}
                        }
                    }
                    if let Some(Val::Code(c)) = code_val {
                        if c.name == "<lambda>" {
                            let body = decompile_code(self.ver, &c, 0, false);
                            let expr = body
                                .trim()
                                .strip_prefix("return ")
                                .unwrap_or(body.trim())
                                .to_string();
                            let params: Vec<String> = (0..c.argcount as usize)
                                .map(|pi| {
                                    c.localsplusnames
                                        .get(pi)
                                        .cloned()
                                        .unwrap_or_else(|| format!("x{pi}"))
                                })
                                .collect();
                            stack.push(Val::Expr(format!(
                                "lambda {}: {expr}",
                                params.join(", ")
                            )));
                        } else {
                            stack.push(Val::Func(c, defaults, kwdefaults, Vec::new()));
                        }
                    } else {
                        stack.push(Val::Expr("<function>".into()));
                    }
                    i += 1;
                }
                PyOp::Call | PyOp::CallFunction | PyOp::CallMethod => {
                    let nargs = ins.arg as usize;
                    let mut raw_args = Vec::with_capacity(nargs);
                    for _ in 0..nargs {
                        raw_args.push(stack.pop().unwrap_or(Val::Const(PyObj::None)));
                    }
                    raw_args.reverse();
                    let callee = stack.pop().unwrap_or(Val::Const(PyObj::None));
                    // Pop CPython 3.11+ `PUSH_NULL` / method self sentinel if present.
                    if matches!(stack.last(), Some(Val::Null)) {
                        stack.pop();
                    }

                    // CPython 3.12 decorator call: `LOAD_NAME deco; MAKE_FUNCTION; CALL 0`
                    // (`deco` sits below `Val::Func` with no `PUSH_NULL`).
                    if nargs == 0
                        && let Val::Func(code, defaults, kwdefaults, mut decos) = callee
                    {
                        if let Some(Val::Expr(deco)) = stack.last().cloned() {
                            stack.pop();
                            decos.push(deco);
                        }
                        stack.push(Val::Func(code, defaults, kwdefaults, decos));
                        kw_names = None;
                        i += 1;
                        continue;
                    }
                    // Standard decorator call: `PUSH_NULL; LOAD_NAME deco; MAKE_FUNCTION; CALL 1`
                    if nargs == 1
                        && let Some(Val::Func(code, defaults, kwdefaults, mut decos)) =
                            raw_args.first().cloned()
                        && !matches!(callee, Val::BuildClass)
                    {
                        decos.push(callee.as_expr());
                        stack.push(Val::Func(code, defaults, kwdefaults, decos));
                        kw_names = None;
                        i += 1;
                        continue;
                    }

                    // Class definition pattern: `__build_class__(func, 'ClassName', *bases)`
                    if matches!(callee, Val::BuildClass)
                        && raw_args.len() >= 2
                        && let Val::Func(cls_code, _, _, _) = &raw_args[0]
                    {
                        let cls_name = match &raw_args[1] {
                            Val::Const(PyObj::Str(s)) => s.clone(),
                            other => other.as_expr().trim_matches('\'').to_string(),
                        };
                        let bases: Vec<String> =
                            raw_args[2..].iter().map(Val::as_expr).collect();
                        let header = if bases.is_empty() {
                            format!("class {cls_name}:")
                        } else {
                            format!("class {cls_name}({}):", bases.join(", "))
                        };
                        if indent == 0 && !self.out.is_empty() && !self.out.ends_with("\n\n") {
                            self.out.push('\n');
                        }
                        self.line(indent, &header);
                        let body = decompile_code(self.ver, cls_code, indent + 1, true);
                        if body.trim().is_empty() {
                            self.line(indent + 1, "pass");
                        } else {
                            self.out.push_str(&body);
                        }
                        // Push a dummy marker so the following `STORE_NAME ClassName` is suppressed.
                        stack.push(Val::Null);
                        kw_names = None;
                        i += 1;
                        continue;
                    }

                    let formatted_args = format_call_args(&raw_args, kw_names.take());
                    let callee_str = callee.as_expr();
                    stack.push(Val::Expr(format!(
                        "{callee_str}({})",
                        formatted_args.join(", ")
                    )));
                    i += 1;
                }
                PyOp::CallFunctionKw => {
                    let nargs = ins.arg as usize;
                    let kw_tuple = stack.pop();
                    let kws: Option<Vec<String>> = match kw_tuple {
                        Some(Val::Const(PyObj::Tuple(ks))) => {
                            Some(ks.iter().filter_map(|o| o.as_str().map(String::from)).collect())
                        }
                        _ => None,
                    };
                    let mut raw_args = Vec::with_capacity(nargs);
                    for _ in 0..nargs {
                        raw_args.push(stack.pop().unwrap_or(Val::Const(PyObj::None)));
                    }
                    raw_args.reverse();
                    let callee = stack.pop().unwrap_or(Val::Const(PyObj::None));
                    let formatted_args = format_call_args(&raw_args, kws);
                    stack.push(Val::Expr(format!(
                        "{}({})",
                        callee.as_expr(),
                        formatted_args.join(", ")
                    )));
                    i += 1;
                }
                PyOp::CallFunctionEx => {
                    let kwargs = if (ins.arg & 1) != 0 {
                        Some(pop_expr(&mut stack))
                    } else {
                        None
                    };
                    let args = pop_expr(&mut stack);
                    let callee = pop_expr(&mut stack);
                    if matches!(stack.last(), Some(Val::Null)) {
                        stack.pop();
                    }
                    let mut parts = Vec::new();
                    if args != "()" && args != "[]" {
                        if args.starts_with('[') && args.ends_with(']') {
                            let inner = args[1..args.len() - 1].trim();
                            if !inner.is_empty() {
                                parts.push(inner.to_string());
                            }
                        } else {
                            parts.push(format!("*{args}"));
                        }
                    }
                    if let Some(kw) = kwargs
                        && kw != "{}"
                    {
                        if kw.starts_with("{**") && kw.ends_with('}') && !kw.contains(',') {
                            parts.push(kw[1..kw.len() - 1].to_string());
                        } else {
                            parts.push(format!("**{kw}"));
                        }
                    }
                    stack.push(Val::Expr(format!("{callee}({})", parts.join(", "))));
                    i += 1;
                }
                PyOp::ImportName => {
                    let mod_name = self
                        .code
                        .names
                        .get(ins.arg as usize)
                        .cloned()
                        .unwrap_or_default();
                    let fromlist_val = stack.pop();
                    let _level = stack.pop();
                    let fromlist = match fromlist_val {
                        Some(Val::Const(PyObj::Tuple(items))) => items
                            .iter()
                            .filter_map(|o| o.as_str().map(String::from))
                            .collect(),
                        _ => Vec::new(),
                    };
                    stack.push(Val::ImportMod(mod_name, fromlist));
                    i += 1;
                }
                PyOp::ImportFrom => {
                    let sym = self
                        .code
                        .names
                        .get(ins.arg as usize)
                        .cloned()
                        .unwrap_or_default();
                    let mod_name = match stack.last() {
                        Some(Val::ImportMod(m, _)) => m.clone(),
                        _ => String::new(),
                    };
                    // Emit `from mod import sym` when stored right after.
                    stack.push(Val::ImportMod(format!("from {mod_name} import {sym}"), vec![sym]));
                    i += 1;
                }
                PyOp::UnpackSequence => {
                    let count = ins.arg as usize;
                    let src = pop_expr(&mut stack);
                    // Collect the next `count` Store* instructions to emit `a, b = src`.
                    let mut targets = Vec::new();
                    let mut j = i + 1;
                    while j < end && targets.len() < count {
                        match self.insns[j].op {
                            PyOp::StoreFast => {
                                targets.push(self.local_name(self.insns[j].arg));
                                j += 1;
                            }
                            PyOp::StoreName | PyOp::StoreGlobal => {
                                targets.push(
                                    self.code
                                        .names
                                        .get(self.insns[j].arg as usize)
                                        .cloned()
                                        .unwrap_or_else(|| format!("v{}", self.insns[j].arg)),
                                );
                                j += 1;
                            }
                            _ => break,
                        }
                    }
                    if targets.len() == count {
                        self.line(indent, &format!("{} = {src}", targets.join(", ")));
                        i = j;
                    } else {
                        for k in (0..count).rev() {
                            stack.push(Val::Unpack(format!("{src}[{k}]"), k));
                        }
                        i += 1;
                    }
                }
                PyOp::GetIter => {
                    let iterable = pop_expr(&mut stack);
                    // Check for Python 3.12+ PEP 709 inlined comprehension:
                    // `GET_ITER; LOAD_FAST_AND_CLEAR x; SWAP 2; BUILD_{LIST,SET,MAP} 0; SWAP 2; FOR_ITER ... END_FOR`
                    if let Some((comp_expr, restore_var, next_i)) =
                        self.try_decompile_pep709_comp(i, end, &iterable)
                    {
                        stack.push(Val::Expr(comp_expr));
                        pending_comp_restore = Some(restore_var);
                        i = next_i;
                        continue;
                    }
                    // Check for `FOR_ITER` immediately following `GET_ITER`!
                    if i + 1 < end && self.insns[i + 1].op == PyOp::ForIter {
                        let for_ins = &self.insns[i + 1];
                        let for_hdr_off = for_ins.offset;
                        let after_for_off = for_ins.target.unwrap_or(for_ins.next_offset);
                        let after_for_idx = self.idx_of(after_for_off).min(end);
                        // Extract loop target variable (`StoreFast` / `StoreName` / `UnpackSequence`).
                        let (var_str, body_start) = self.extract_for_target(i + 2, after_for_idx);
                        // Exclude trailing `JUMP_BACKWARD` and `END_FOR` from loop body.
                        let mut body_end = after_for_idx;
                        while body_end > body_start
                            && matches!(
                                self.insns[body_end - 1].op,
                                PyOp::EndFor | PyOp::PopTop | PyOp::JumpBackward
                            )
                        {
                            let op = self.insns[body_end - 1].op;
                            body_end -= 1;
                            if op == PyOp::JumpBackward {
                                break;
                            }
                        }
                        self.line(indent, &format!("for {var_str} in {iterable}:"));
                        let before_len = self.out.len();
                        self.emit_range(
                            body_start,
                            body_end,
                            indent + 1,
                            Some(for_hdr_off),
                            Some(after_for_off),
                        );
                        if self.out.len() == before_len {
                            self.line(indent + 1, "pass");
                        }
                        // Skip any `END_FOR` right at `after_for_idx`.
                        i = after_for_idx;
                        if i < end && self.insns[i].op == PyOp::EndFor {
                            i += 1;
                        }
                    } else {
                        stack.push(Val::Expr(format!("iter({iterable})")));
                        i += 1;
                    }
                }
                PyOp::PopJumpIfFalse
                | PyOp::PopJumpIfTrue
                | PyOp::PopJumpIfNone
                | PyOp::PopJumpIfNotNone => {
                    let raw_cond = pop_expr(&mut stack);
                    let cond = match ins.op {
                        PyOp::PopJumpIfFalse => raw_cond.clone(),
                        PyOp::PopJumpIfTrue => negate_cond(&raw_cond),
                        PyOp::PopJumpIfNone => format!("{raw_cond} is not None"),
                        PyOp::PopJumpIfNotNone => format!("{raw_cond} is None"),
                        _ => raw_cond.clone(),
                    };
                    let target_off = ins.target.unwrap_or(ins.next_offset);
                    // Loop `break` / `continue` check:
                    if loop_end_off == Some(target_off) {
                        self.line(indent, &format!("if {}:", negate_cond(&cond)));
                        self.line(indent + 1, "break");
                        i += 1;
                        continue;
                    }
                    if loop_hdr_off == Some(target_off) {
                        self.line(indent, &format!("if {}:", negate_cond(&cond)));
                        self.line(indent + 1, "continue");
                        i += 1;
                        continue;
                    }
                    let else_idx = self.idx_of(target_off).min(end);
                    if else_idx <= i + 1 {
                        i += 1;
                        continue;
                    }
                    // Short-circuit `a and b` / `a or b` (CPython 3.12: `COPY 1; POP_JUMP_IF_FALSE/TRUE; POP_TOP; <rhs>`):
                    if matches!(ins.op, PyOp::PopJumpIfFalse | PyOp::PopJumpIfTrue)
                        && self.insns[i + 1].op == PyOp::PopTop
                        && stack.last().is_some_and(|v| v.as_expr() == raw_cond)
                        && let Some(rhs) = self.eval_pure_expr(i + 2, else_idx)
                    {
                        stack.pop();
                        let op_word = if ins.op == PyOp::PopJumpIfFalse {
                            "and"
                        } else {
                            "or"
                        };
                        stack.push(Val::Expr(format!("{raw_cond} {op_word} {rhs}")));
                        i = else_idx;
                        continue;
                    }
                    // CPython 3.12 loop-inverted `while cond:`:
                    // `cond; POP_JUMP_IF_FALSE exit; <body>; <cond>; POP_JUMP_IF_FALSE exit; JUMP_BACKWARD body_start`
                    if else_idx > i + 1
                        && self.insns[else_idx - 1].op == PyOp::JumpBackward
                        && self.insns[else_idx - 1].target == Some(self.insns[i + 1].offset)
                    {
                        let mut body_end = else_idx - 1;
                        // Strip the repeated latch condition + `POP_JUMP_IF_* exit` right before `JUMP_BACKWARD`.
                        if body_end > i + 1
                            && matches!(
                                self.insns[body_end - 1].op,
                                PyOp::PopJumpIfFalse
                                    | PyOp::PopJumpIfTrue
                                    | PyOp::PopJumpIfNone
                                    | PyOp::PopJumpIfNotNone
                            )
                            && self.insns[body_end - 1].target == Some(target_off)
                        {
                            body_end -= 1;
                            while body_end > i + 1 && is_pure_cond_op(self.insns[body_end - 1].op) {
                                body_end -= 1;
                            }
                        }
                        self.line(indent, &format!("while {cond}:"));
                        let before_len = self.out.len();
                        self.emit_range(
                            i + 1,
                            body_end,
                            indent + 1,
                            Some(self.insns[i + 1].offset),
                            Some(target_off),
                        );
                        if self.out.len() == before_len {
                            self.line(indent + 1, "pass");
                        }
                        i = else_idx;
                        continue;
                    }
                    // Check if the then-branch ends with a `JumpForward` skipping an `else:` block.
                    let (then_end, else_end) = if else_idx > i + 1
                        && self.insns[else_idx - 1].op == PyOp::JumpForward
                    {
                        let merge_off = self.insns[else_idx - 1]
                            .target
                            .unwrap_or(self.insns[else_idx - 1].next_offset);
                        let merge_idx = self.idx_of(merge_off).min(end);
                        if merge_idx > else_idx {
                            (else_idx - 1, Some(merge_idx))
                        } else {
                            (else_idx - 1, None)
                        }
                    } else {
                        (else_idx, None)
                    };

                    // Ternary expression `then_expr if cond else else_expr`:
                    if let Some(ee) = else_end
                        && let Some(then_e) = self.eval_pure_expr(i + 1, then_end)
                        && let Some(else_e) = self.eval_pure_expr(else_idx, ee)
                    {
                        stack.push(Val::Expr(format!("{then_e} if {cond} else {else_e}")));
                        i = ee;
                        continue;
                    }

                    self.line(indent, &format!("if {cond}:"));
                    let before_len = self.out.len();
                    self.emit_range(i + 1, then_end, indent + 1, loop_hdr_off, loop_end_off);
                    if self.out.len() == before_len {
                        self.line(indent + 1, "pass");
                    }
                    if let Some(ee) = else_end {
                        self.line(indent, "else:");
                        let before_else = self.out.len();
                        self.emit_range(else_idx, ee, indent + 1, loop_hdr_off, loop_end_off);
                        if self.out.len() == before_else {
                            self.line(indent + 1, "pass");
                        }
                        i = ee;
                    } else {
                        i = else_idx;
                    }
                }
                PyOp::JumpForward | PyOp::JumpAbsolute => {
                    let target_off = ins.target.unwrap_or(ins.next_offset);
                    if loop_end_off == Some(target_off) {
                        self.line(indent, "break");
                    } else if loop_hdr_off == Some(target_off) {
                        self.line(indent, "continue");
                    }
                    i += 1;
                }
                PyOp::JumpBackward => {
                    let target_off = ins.target.unwrap_or(ins.next_offset);
                    if loop_hdr_off == Some(target_off) && i + 1 < end {
                        self.line(indent, "continue");
                    }
                    i += 1;
                }
                PyOp::ReturnValue => {
                    let val = stack.pop().unwrap_or(Val::Const(PyObj::None));
                    let is_implicit_none = matches!(val, Val::Const(PyObj::None))
                        && i + 1 >= end
                        && (self.code.name == "<module>" || self.is_class_body);
                    if !is_implicit_none {
                        if matches!(val, Val::Const(PyObj::None)) && i + 1 >= end {
                            // Omit trailing implicit `return None` in void-like functions only
                            // if there are already statements; otherwise keep `return None`.
                        } else {
                            self.line(indent, &format!("return {}", val.as_expr()));
                        }
                    }
                    i += 1;
                }
                PyOp::ReturnConst => {
                    let obj = self
                        .code
                        .consts
                        .get(ins.arg as usize)
                        .cloned()
                        .unwrap_or(PyObj::None);
                    let is_implicit_none = matches!(obj, PyObj::None)
                        && i + 1 >= end
                        && (self.code.name == "<module>" || self.is_class_body);
                    if !is_implicit_none {
                        if matches!(obj, PyObj::None) && i + 1 >= end && !self.out.is_empty() {
                            // Omit trailing implicit `return None`.
                        } else {
                            self.line(indent, &format!("return {}", obj.repr()));
                        }
                    }
                    i += 1;
                }
                PyOp::YieldValue => {
                    let val = pop_expr(&mut stack);
                    self.line(indent, &format!("yield {val}"));
                    stack.push(Val::Null);
                    i += 1;
                }
                PyOp::RaiseVarargs => {
                    match ins.arg {
                        0 => self.line(indent, "raise"),
                        1 => {
                            let exc = pop_expr(&mut stack);
                            self.line(indent, &format!("raise {exc}"));
                        }
                        _ => {
                            let cause = pop_expr(&mut stack);
                            let exc = pop_expr(&mut stack);
                            self.line(indent, &format!("raise {exc} from {cause}"));
                        }
                    }
                    i += 1;
                }
                PyOp::Reraise => {
                    self.line(indent, "raise");
                    i += 1;
                }
                PyOp::BeforeWith => {
                    let mgr = pop_expr(&mut stack);
                    // Look for the matching `STORE_*` or `POP_TOP` right after `BEFORE_WITH`.
                    let body_entry_off = self.insns.get(i + 1).map(|x| x.offset).unwrap_or(0);
                    let (as_var, body_start) = if i + 1 < end {
                        match self.insns[i + 1].op {
                            PyOp::StoreFast => (Some(self.local_name(self.insns[i + 1].arg)), i + 2),
                            PyOp::StoreName => (
                                self.code.names.get(self.insns[i + 1].arg as usize).cloned(),
                                i + 2,
                            ),
                            PyOp::PopTop => (None, i + 2),
                            _ => (None, i + 1),
                        }
                    } else {
                        (None, i + 1)
                    };
                    if let Some(v) = as_var {
                        self.line(indent, &format!("with {mgr} as {v}:"));
                    } else {
                        self.line(indent, &format!("with {mgr}:"));
                    }
                    // Find the matching CPython 3.11+ exception table range for this `with` block.
                    if let Some(exc) = self
                        .code
                        .exceptiontable
                        .iter()
                        .find(|e| e.start == body_entry_off && e.end > e.start)
                        .cloned()
                    {
                        let body_end = self.idx_of(exc.end).min(end);
                        let before_len = self.out.len();
                        self.emit_range(
                            body_start,
                            body_end,
                            indent + 1,
                            loop_hdr_off,
                            loop_end_off,
                        );
                        if self.out.len() == before_len {
                            self.line(indent + 1, "pass");
                        }
                        // Skip the compiler's normal-exit `__exit__(None, None, None)` sequence:
                        // `LOAD_CONST None; LOAD_CONST None; LOAD_CONST None; CALL 2; POP_TOP`
                        let mut next_i = body_end;
                        if next_i + 4 < end
                            && self.insns[next_i].op == PyOp::LoadConst
                            && self.insns[next_i + 1].op == PyOp::LoadConst
                            && self.insns[next_i + 2].op == PyOp::LoadConst
                            && self.insns[next_i + 3].op == PyOp::Call
                            && self.insns[next_i + 4].op == PyOp::PopTop
                        {
                            next_i += 5;
                        }
                        i = next_i;
                    } else {
                        i = body_start;
                    }
                }
                PyOp::GetLen => {
                    if let Some(v) = stack.last() {
                        let s = v.as_expr();
                        stack.push(Val::Expr(format!("len({s})")));
                    }
                    i += 1;
                }
                PyOp::GetAwaitable => {
                    let a = pop_expr(&mut stack);
                    stack.push(Val::Expr(format!("await {a}")));
                    i += 1;
                }
                _ => {
                    i += 1;
                }
            }
        }
    }

    fn emit_store(&mut self, name: &str, val: Val, indent: usize, stack: &mut Vec<Val>) {
        // Suppress class-body boilerplate (`__module__ = __name__`, `__qualname__ = '...'`).
        if self.is_class_body && matches!(name, "__module__" | "__qualname__" | "__firstlineno__") {
            return;
        }
        match val {
            Val::Null => {
                // Class definition already emitted via `LOAD_BUILD_CLASS` + `CALL`.
            }
            Val::Func(code, defaults, kwdefaults, decorators) => {
                if indent == 0 && !self.out.is_empty() && !self.out.ends_with("\n\n") {
                    self.out.push('\n');
                }
                for deco in decorators.iter().rev() {
                    self.line(indent, &format!("@{deco}"));
                }
                let sig = format_signature(&code, &defaults, &kwdefaults);
                self.line(indent, &sig);
                let body = decompile_code(self.ver, &code, indent + 1, false);
                if body.trim().is_empty() {
                    self.line(indent + 1, "pass");
                } else {
                    self.out.push_str(&body);
                }
            }
            Val::ImportMod(mod_str, fromlist) => {
                if mod_str.starts_with("from ") {
                    let sym = fromlist.first().map(String::as_str).unwrap_or("");
                    if sym == name {
                        self.line(indent, &mod_str);
                    } else {
                        self.line(indent, &format!("{mod_str} as {name}"));
                    }
                } else if mod_str == name {
                    self.line(indent, &format!("import {mod_str}"));
                } else {
                    self.line(indent, &format!("import {mod_str} as {name}"));
                }
                // If top of stack is the parent ImportMod (after `from x import y`), leave it for
                // subsequent `IMPORT_FROM` or `POP_TOP`.
                let _ = stack;
            }
            Val::Inplace(lhs, op, rhs) if lhs == name => {
                self.line(indent, &format!("{name} {op} {rhs}"));
            }
            other => {
                self.line(indent, &format!("{name} = {}", other.as_expr()));
            }
        }
    }

    fn end_off(&self, idx: usize) -> usize {
        self.insns
            .get(idx)
            .map(|ins| ins.offset)
            .unwrap_or(self.code.code.len())
    }

    fn is_for_or_with_exc(&self, start_idx: usize, exc_end_off: usize) -> bool {
        let end_idx = self.idx_of(exc_end_off).min(self.insns.len());
        (start_idx..end_idx).any(|k| matches!(self.insns[k].op, PyOp::BeforeWith | PyOp::WithExceptStart))
    }

    fn find_try_merge(&self, handler_idx: usize, end: usize) -> usize {
        // Case 1: try body ends with `JumpForward` right before `handler_idx`.
        if handler_idx > 0
            && self.insns[handler_idx - 1].op == PyOp::JumpForward
            && let Some(t) = self.insns[handler_idx - 1].target
        {
            return self.idx_of(t).min(end);
        }
        // Case 2: try body terminates (e.g. `return`/`raise`). Scan handler for the
        // CPython 3.11+ cleanup tail (`COPY 3; POP_EXCEPT; RERAISE 1`) or last `RERAISE`.
        let mut k = handler_idx;
        while k < end {
            if self.insns[k].op == PyOp::Copy
                && k + 2 < end
                && self.insns[k + 1].op == PyOp::PopExcept
                && self.insns[k + 2].op == PyOp::Reraise
            {
                return (k + 3).min(end);
            }
            k += 1;
        }
        end
    }

    fn emit_except_handler(
        &mut self,
        handler_idx: usize,
        after_idx: usize,
        indent: usize,
        loop_hdr_off: Option<usize>,
        loop_end_off: Option<usize>,
    ) {
        let mut i = handler_idx;
        if i < after_idx && self.insns[i].op == PyOp::PushExcInfo {
            i += 1;
        }
        // Trim trailing CPython 3.11+ cleanup epilogue (`COPY 3; POP_EXCEPT; RERAISE 1`).
        let mut limit = after_idx;
        if limit >= i + 3
            && self.insns[limit - 3].op == PyOp::Copy
            && self.insns[limit - 2].op == PyOp::PopExcept
            && self.insns[limit - 1].op == PyOp::Reraise
        {
            limit -= 3;
        }
        if limit > i && self.insns[limit - 1].op == PyOp::Reraise {
            limit -= 1;
        }

        // Loop over one or more `except` clauses (`LOAD_GLOBAL T; CHECK_EXC_MATCH; POP_JUMP_IF_FALSE next`).
        while i < limit {
            let mut exc_type: Option<String> = None;
            let mut exc_var: Option<String> = None;
            let mut next_clause_idx = limit;

            if i + 2 < limit && self.insns[i + 1].op == PyOp::CheckExcMatch {
                exc_type = match self.insns[i].op {
                    PyOp::LoadGlobal => Some(self.global_name(self.insns[i].arg).0),
                    PyOp::LoadName => self.code.names.get(self.insns[i].arg as usize).cloned(),
                    _ => None,
                };
                i += 2;
                if i < limit && self.insns[i].op == PyOp::PopJumpIfFalse {
                    if let Some(t) = self.insns[i].target {
                        next_clause_idx = self.idx_of(t).min(limit);
                    }
                    i += 1;
                }
            }
            // Skip `POP_TOP` or capture `STORE_FAST e` for `except Exc as e:`.
            if i < next_clause_idx {
                match self.insns[i].op {
                    PyOp::PopTop => i += 1,
                    PyOp::StoreFast => {
                        exc_var = Some(self.local_name(self.insns[i].arg));
                        i += 1;
                    }
                    PyOp::StoreName => {
                        exc_var = self.code.names.get(self.insns[i].arg as usize).cloned();
                        i += 1;
                    }
                    _ => {}
                }
            }
            let header = match (exc_type, exc_var.as_deref()) {
                (Some(t), Some(v)) => format!("except {t} as {v}:"),
                (Some(t), None) => format!("except {t}:"),
                (None, _) => "except Exception:".into(),
            };
            self.line(indent, &header);

            let mut body_end = next_clause_idx;
            // Strip CPython's `except Exc as e:` cleanup boilerplate (`e = None; del e; RERAISE/JUMP`).
            loop {
                let prev = body_end;
                while body_end > i
                    && matches!(
                        self.insns[body_end - 1].op,
                        PyOp::Reraise | PyOp::PopExcept | PyOp::JumpForward | PyOp::JumpBackward
                    )
                {
                    body_end -= 1;
                }
                if let Some(ref ev) = exc_var
                    && body_end >= i + 3
                    && self.insns[body_end - 1].op == PyOp::DeleteFast
                    && self.local_name(self.insns[body_end - 1].arg) == *ev
                    && self.insns[body_end - 2].op == PyOp::StoreFast
                    && self.local_name(self.insns[body_end - 2].arg) == *ev
                    && self.insns[body_end - 3].op == PyOp::LoadConst
                {
                    body_end -= 3;
                }
                if body_end == prev {
                    break;
                }
            }
            let before_len = self.out.len();
            self.emit_range(i, body_end, indent + 1, loop_hdr_off, loop_end_off);
            if self.out.len() == before_len {
                self.line(indent + 1, "pass");
            }
            if next_clause_idx <= i {
                break;
            }
            i = next_clause_idx;
            if i < limit && self.insns[i].op == PyOp::Reraise {
                break;
            }
        }
    }

    /// Skip a CPython 3.11+ compiler-generated exception cleanup tail (`PUSH_EXC_INFO; WITH_EXCEPT_START ... COPY 3; POP_EXCEPT; RERAISE 1`).
    fn skip_exc_cleanup_block(&self, start: usize, end: usize) -> usize {
        let mut k = start;
        while k < end {
            if self.insns[k].op == PyOp::Copy
                && k + 2 < end
                && self.insns[k + 1].op == PyOp::PopExcept
                && self.insns[k + 2].op == PyOp::Reraise
            {
                return (k + 3).min(end);
            }
            k += 1;
        }
        end
    }

    /// Evaluate a short side-effect-free expression range `start..end` into a single Python expression.
    /// Returns `None` if the range contains statements, jumps, or doesn't produce exactly 1 stack value.
    fn eval_pure_expr(&self, start: usize, end: usize) -> Option<String> {
        if start >= end {
            return None;
        }
        let mut stack: Vec<Val> = Vec::new();
        for k in start..end {
            let ins = &self.insns[k];
            match ins.op {
                PyOp::Nop | PyOp::Cache => {}
                PyOp::PushNull => stack.push(Val::Null),
                PyOp::LoadFast | PyOp::LoadFastCheck => {
                    stack.push(Val::Expr(self.local_name(ins.arg)));
                }
                PyOp::LoadName => {
                    let n = self
                        .code
                        .names
                        .get(ins.arg as usize)
                        .cloned()
                        .unwrap_or_else(|| format!("n{}", ins.arg));
                    stack.push(Val::Expr(n));
                }
                PyOp::LoadGlobal => {
                    let (n, push_null) = self.global_name(ins.arg);
                    if push_null {
                        stack.push(Val::Null);
                    }
                    stack.push(Val::Expr(n));
                }
                PyOp::LoadDeref => stack.push(Val::Expr(self.deref_name(ins.arg))),
                PyOp::LoadConst => {
                    let obj = self
                        .code
                        .consts
                        .get(ins.arg as usize)
                        .cloned()
                        .unwrap_or(PyObj::None);
                    stack.push(Val::Const(obj));
                }
                PyOp::LoadAttr => {
                    let (attr, is_method) = self.attr_name(ins.arg);
                    let obj = pop_expr(&mut stack);
                    if is_method {
                        stack.push(Val::Null);
                    }
                    stack.push(Val::Expr(format!("{obj}.{attr}")));
                }
                PyOp::UnaryPositive => {
                    let a = pop_expr(&mut stack);
                    stack.push(Val::Expr(format!("+{a}")));
                }
                PyOp::UnaryNegative => {
                    let a = pop_expr(&mut stack);
                    stack.push(Val::Expr(format!("-{a}")));
                }
                PyOp::UnaryNot => {
                    let a = pop_expr(&mut stack);
                    stack.push(Val::Expr(format!("not {a}")));
                }
                PyOp::UnaryInvert => {
                    let a = pop_expr(&mut stack);
                    stack.push(Val::Expr(format!("~{a}")));
                }
                PyOp::BinaryOp => {
                    let sym = NB_OPS.get(ins.arg as usize).copied().unwrap_or("+");
                    if sym.ends_with('=') {
                        return None;
                    }
                    let rhs = pop_expr(&mut stack);
                    let lhs = pop_expr(&mut stack);
                    stack.push(Val::Expr(format_binop(&lhs, sym, &rhs)));
                }
                PyOp::BinaryAdd
                | PyOp::BinarySubtract
                | PyOp::BinaryMultiply
                | PyOp::BinaryMatrixMultiply
                | PyOp::BinaryFloorDivide
                | PyOp::BinaryTrueDivide
                | PyOp::BinaryModulo
                | PyOp::BinaryPower
                | PyOp::BinaryLshift
                | PyOp::BinaryRshift
                | PyOp::BinaryAnd
                | PyOp::BinaryXor
                | PyOp::BinaryOr => {
                    let sym = legacy_binop_sym(ins.op);
                    let rhs = pop_expr(&mut stack);
                    let lhs = pop_expr(&mut stack);
                    stack.push(Val::Expr(format_binop(&lhs, sym, &rhs)));
                }
                PyOp::BinarySubscr => {
                    let key = pop_expr(&mut stack);
                    let obj = pop_expr(&mut stack);
                    stack.push(Val::Expr(format!("{obj}[{key}]")));
                }
                PyOp::CompareOp => {
                    let idx = if self.ver.minor >= 13 {
                        (ins.arg >> 5) as usize
                    } else if self.ver.minor == 12 {
                        (ins.arg >> 4) as usize
                    } else {
                        ins.arg as usize
                    };
                    let sym = CMP_OPS.get(idx).copied().unwrap_or("==");
                    let rhs = pop_expr(&mut stack);
                    let lhs = pop_expr(&mut stack);
                    stack.push(Val::Expr(format!("{lhs} {sym} {rhs}")));
                }
                PyOp::IsOp => {
                    let sym = if ins.arg == 0 { "is" } else { "is not" };
                    let rhs = pop_expr(&mut stack);
                    let lhs = pop_expr(&mut stack);
                    stack.push(Val::Expr(format!("{lhs} {sym} {rhs}")));
                }
                PyOp::ContainsOp => {
                    let sym = if ins.arg == 0 { "in" } else { "not in" };
                    let rhs = pop_expr(&mut stack);
                    let lhs = pop_expr(&mut stack);
                    stack.push(Val::Expr(format!("{lhs} {sym} {rhs}")));
                }
                PyOp::Call | PyOp::CallFunction | PyOp::CallMethod => {
                    let nargs = ins.arg as usize;
                    let mut raw_args = Vec::with_capacity(nargs);
                    for _ in 0..nargs {
                        raw_args.push(stack.pop()?);
                    }
                    raw_args.reverse();
                    let callee = stack.pop()?;
                    if matches!(stack.last(), Some(Val::Null)) {
                        stack.pop();
                    }
                    let formatted = format_call_args(&raw_args, None);
                    stack.push(Val::Expr(format!(
                        "{}({})",
                        callee.as_expr(),
                        formatted.join(", ")
                    )));
                }
                PyOp::GetLen => {
                    let s = stack.last()?.as_expr();
                    stack.push(Val::Expr(format!("len({s})")));
                }
                _ => return None,
            }
        }
        if stack.len() == 1 {
            stack.pop().map(|v| v.as_expr())
        } else {
            None
        }
    }

    /// Detect Python 3.12+ PEP 709 inlined list/set/dict comprehension starting at `GET_ITER` (`i`).
    /// Returns `(comp_expr, restore_var_name, next_insn_idx_after_end_for)`.
    fn try_decompile_pep709_comp(
        &self,
        i: usize,
        end: usize,
        iterable: &str,
    ) -> Option<(String, String, usize)> {
        if i + 6 >= end {
            return None;
        }
        if self.insns[i + 1].op != PyOp::LoadFastAndClear
            || self.insns[i + 2].op != PyOp::Swap
            || self.insns[i + 4].op != PyOp::Swap
            || self.insns[i + 5].op != PyOp::ForIter
        {
            return None;
        }
        let kind = match self.insns[i + 3].op {
            PyOp::BuildList if self.insns[i + 3].arg == 0 => 'L',
            PyOp::BuildSet if self.insns[i + 3].arg == 0 => 'S',
            PyOp::BuildMap if self.insns[i + 3].arg == 0 => 'D',
            _ => return None,
        };
        let restore_var = self.local_name(self.insns[i + 1].arg);
        let for_ins = &self.insns[i + 5];
        let for_hdr_off = for_ins.offset;
        let after_for_off = for_ins.target?;
        let after_for_idx = self.idx_of(after_for_off).min(end);
        let (var_str, mut body_pos) = self.extract_for_target(i + 6, after_for_idx);

        // Find the `LIST_APPEND` / `SET_ADD` / `MAP_ADD` instruction inside `body_pos..after_for_idx`.
        let append_op = match kind {
            'L' => PyOp::ListAppend,
            'S' => PyOp::SetAdd,
            _ => PyOp::MapAdd,
        };
        let append_idx = (body_pos..after_for_idx).find(|&k| self.insns[k].op == append_op)?;

        // Check for an optional filter clause: `<cond>; POP_JUMP_IF_TRUE elem_start; JUMP_BACKWARD for_hdr`
        // or `<cond>; POP_JUMP_IF_FALSE for_hdr`.
        let mut filter_str = String::new();
        for k in body_pos..append_idx {
            if self.insns[k].op == PyOp::PopJumpIfTrue
                && k + 1 < append_idx
                && self.insns[k + 1].op == PyOp::JumpBackward
                && self.insns[k + 1].target == Some(for_hdr_off)
            {
                if let Some(cond) = self.eval_pure_expr(body_pos, k) {
                    filter_str = format!(" if {cond}");
                }
                body_pos = k + 2;
                break;
            }
            if self.insns[k].op == PyOp::PopJumpIfFalse && self.insns[k].target == Some(for_hdr_off)
            {
                if let Some(cond) = self.eval_pure_expr(body_pos, k) {
                    filter_str = format!(" if {cond}");
                }
                body_pos = k + 1;
                break;
            }
        }

        // Evaluate the element expression (or key + value for dict comprehension).
        let elem_str = if kind == 'D' {
            // Dict comprehension pushes `key` then `val` before `MAP_ADD`.
            // Evaluate `body_pos..append_idx` using a mini stack expecting 2 items.
            let mut k_end = None;
            for split in (body_pos + 1)..append_idx {
                if let (Some(k_e), Some(v_e)) = (
                    self.eval_pure_expr(body_pos, split),
                    self.eval_pure_expr(split, append_idx),
                ) {
                    k_end = Some(format!("{k_e}: {v_e}"));
                    break;
                }
            }
            k_end?
        } else {
            self.eval_pure_expr(body_pos, append_idx)?
        };

        let expr = match kind {
            'L' => format!("[{elem_str} for {var_str} in {iterable}{filter_str}]"),
            'S' => format!("{{{elem_str} for {var_str} in {iterable}{filter_str}}}"),
            _ => format!("{{{elem_str} for {var_str} in {iterable}{filter_str}}}"),
        };

        let mut next_i = after_for_idx;
        if next_i < end && self.insns[next_i].op == PyOp::EndFor {
            next_i += 1;
        }
        Some((expr, restore_var, next_i))
    }

    fn find_while_backedge(&self, start: usize, end: usize, hdr_off: usize) -> Option<usize> {
        // Don't mistake a `FOR_ITER` loop for a `while` loop.
        if self.insns[start].op == PyOp::ForIter {
            return None;
        }
        let mut last = None;
        for k in (start + 1)..end {
            if self.insns[k].op == PyOp::JumpBackward && self.insns[k].target == Some(hdr_off) {
                last = Some(k);
            }
        }
        last
    }

    fn extract_while_cond(
        &self,
        start: usize,
        back_idx: usize,
        after_loop_off: usize,
    ) -> Option<(String, usize)> {
        // Find the first conditional jump in `start..back_idx` targeting `after_loop_off`.
        let mut stack: Vec<Val> = Vec::new();
        for k in start..back_idx {
            let ins = &self.insns[k];
            match ins.op {
                PyOp::PopJumpIfFalse | PyOp::PopJumpIfTrue | PyOp::PopJumpIfNone | PyOp::PopJumpIfNotNone
                    if ins.target == Some(after_loop_off) =>
                {
                    let raw = pop_expr(&mut stack);
                    let cond = match ins.op {
                        PyOp::PopJumpIfFalse => raw,
                        PyOp::PopJumpIfTrue => negate_cond(&raw),
                        PyOp::PopJumpIfNone => format!("{raw} is not None"),
                        PyOp::PopJumpIfNotNone => format!("{raw} is None"),
                        _ => raw,
                    };
                    return Some((cond, k + 1));
                }
                PyOp::LoadFast | PyOp::LoadFastCheck => {
                    stack.push(Val::Expr(self.local_name(ins.arg)));
                }
                PyOp::LoadName => {
                    stack.push(Val::Expr(
                        self.code
                            .names
                            .get(ins.arg as usize)
                            .cloned()
                            .unwrap_or_default(),
                    ));
                }
                PyOp::LoadGlobal => {
                    let (n, _) = self.global_name(ins.arg);
                    stack.push(Val::Expr(n));
                }
                PyOp::LoadConst => {
                    let obj = self
                        .code
                        .consts
                        .get(ins.arg as usize)
                        .cloned()
                        .unwrap_or(PyObj::None);
                    stack.push(Val::Const(obj));
                }
                PyOp::CompareOp => {
                    let idx = if self.ver.minor >= 13 {
                        (ins.arg >> 5) as usize
                    } else if self.ver.minor == 12 {
                        (ins.arg >> 4) as usize
                    } else {
                        ins.arg as usize
                    };
                    let sym = CMP_OPS.get(idx).copied().unwrap_or("==");
                    let rhs = pop_expr(&mut stack);
                    let lhs = pop_expr(&mut stack);
                    stack.push(Val::Expr(format!("{lhs} {sym} {rhs}")));
                }
                PyOp::BinaryOp => {
                    let sym = NB_OPS.get(ins.arg as usize).copied().unwrap_or("+");
                    let rhs = pop_expr(&mut stack);
                    let lhs = pop_expr(&mut stack);
                    stack.push(Val::Expr(format_binop(&lhs, sym, &rhs)));
                }
                PyOp::UnaryNot => {
                    let a = pop_expr(&mut stack);
                    stack.push(Val::Expr(format!("not {a}")));
                }
                PyOp::Nop | PyOp::Cache => {}
                _ => return Some(("True".into(), start)),
            }
        }
        Some(("True".into(), start))
    }

    fn extract_for_target(&self, idx: usize, limit: usize) -> (String, usize) {
        if idx >= limit {
            return ("_".into(), idx);
        }
        let ins = &self.insns[idx];
        match ins.op {
            PyOp::StoreFast => (self.local_name(ins.arg), idx + 1),
            PyOp::StoreName | PyOp::StoreGlobal => (
                self.code
                    .names
                    .get(ins.arg as usize)
                    .cloned()
                    .unwrap_or_else(|| "_".into()),
                idx + 1,
            ),
            PyOp::UnpackSequence => {
                let count = ins.arg as usize;
                let mut vars = Vec::new();
                let mut j = idx + 1;
                while j < limit && vars.len() < count {
                    match self.insns[j].op {
                        PyOp::StoreFast => {
                            vars.push(self.local_name(self.insns[j].arg));
                            j += 1;
                        }
                        PyOp::StoreName | PyOp::StoreGlobal => {
                            vars.push(
                                self.code
                                    .names
                                    .get(self.insns[j].arg as usize)
                                    .cloned()
                                    .unwrap_or_else(|| "_".into()),
                            );
                            j += 1;
                        }
                        _ => break,
                    }
                }
                (vars.join(", "), j)
            }
            _ => ("_".into(), idx),
        }
    }
}

fn pop_expr(stack: &mut Vec<Val>) -> String {
    stack.pop().map(|v| v.as_expr()).unwrap_or_else(|| "None".into())
}

fn pop_n_exprs(stack: &mut Vec<Val>, n: usize) -> Vec<String> {
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        v.push(pop_expr(stack));
    }
    v.reverse();
    v
}

fn format_call_args(raw_args: &[Val], kw_names: Option<Vec<String>>) -> Vec<String> {
    let kws = kw_names.unwrap_or_default();
    let pos_count = raw_args.len().saturating_sub(kws.len());
    let mut out = Vec::with_capacity(raw_args.len());
    for (idx, a) in raw_args.iter().enumerate() {
        if idx >= pos_count {
            let kw = &kws[idx - pos_count];
            out.push(format!("{kw}={}", a.as_expr()));
        } else {
            out.push(a.as_expr());
        }
    }
    out
}

fn binop_prec(sym: &str) -> u8 {
    match sym {
        "|" => 1,
        "^" => 2,
        "&" => 3,
        "<<" | ">>" => 4,
        "+" | "-" => 5,
        "*" | "@" | "/" | "//" | "%" => 6,
        "**" => 7,
        _ => 5,
    }
}

/// Lowest precedence among top-level spaced binary operators in `expr` (depth 0, outside quotes).
fn top_level_binop_prec(expr: &str) -> Option<u8> {
    let b = expr.as_bytes();
    let mut depth = 0i32;
    let mut quote: u8 = 0;
    let mut min_p: Option<u8> = None;
    let mut i = 0;
    while i < b.len() {
        let ch = b[i];
        if quote != 0 {
            if ch == b'\\' {
                i += 2;
                continue;
            }
            if ch == quote {
                quote = 0;
            }
            i += 1;
            continue;
        }
        match ch {
            b'\'' | b'"' => quote = ch,
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            b' ' if depth == 0 => {
                let rest = &expr[i..];
                for (tok, p) in [
                    (" or ", 0u8),
                    (" and ", 0),
                    (" if ", 0),
                    (" | ", 1),
                    (" ^ ", 2),
                    (" & ", 3),
                    (" << ", 4),
                    (" >> ", 4),
                    (" + ", 5),
                    (" - ", 5),
                    (" * ", 6),
                    (" @ ", 6),
                    (" / ", 6),
                    (" // ", 6),
                    (" % ", 6),
                    (" ** ", 7),
                ] {
                    if rest.starts_with(tok) {
                        min_p = Some(min_p.map_or(p, |m| m.min(p)));
                        i += tok.len() - 1;
                        break;
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    min_p
}

fn format_binop(lhs: &str, sym: &str, rhs: &str) -> String {
    let p = binop_prec(sym);
    let wrap_lhs = top_level_binop_prec(lhs)
        .is_some_and(|lp| lp < p || (lp == p && sym == "**"));
    let wrap_rhs = top_level_binop_prec(rhs).is_some_and(|rp| {
        rp < p
            || (rp == p && matches!(sym, "-" | "/" | "//" | "%" | "<<" | ">>"))
    });
    match (wrap_lhs, wrap_rhs) {
        (true, true) => format!("({lhs}) {sym} ({rhs})"),
        (true, false) => format!("({lhs}) {sym} {rhs}"),
        (false, true) => format!("{lhs} {sym} ({rhs})"),
        (false, false) => format!("{lhs} {sym} {rhs}"),
    }
}

fn format_slice(start: &str, stop: &str, step: &str) -> String {
    let s = if start == "None" { "" } else { start };
    let e = if stop == "None" { "" } else { stop };
    if step == "None" {
        format!("{s}:{e}")
    } else {
        format!("{s}:{e}:{step}")
    }
}

fn negate_cond(cond: &str) -> String {
    if let Some(rest) = cond.strip_prefix("not ") {
        return rest.to_string();
    }
    for (op, neg) in [
        (" == ", " != "),
        (" != ", " == "),
        (" <= ", " > "),
        (" >= ", " < "),
        (" < ", " >= "),
        (" > ", " <= "),
        (" is not ", " is "),
        (" is ", " is not "),
        (" not in ", " in "),
        (" in ", " not in "),
    ] {
        if let Some((a, b)) = cond.split_once(op) {
            return format!("{a}{neg}{b}");
        }
    }
    format!("not ({cond})")
}

fn legacy_binop_sym(op: PyOp) -> &'static str {
    match op {
        PyOp::BinaryAdd => "+",
        PyOp::BinarySubtract => "-",
        PyOp::BinaryMultiply => "*",
        PyOp::BinaryMatrixMultiply => "@",
        PyOp::BinaryFloorDivide => "//",
        PyOp::BinaryTrueDivide => "/",
        PyOp::BinaryModulo => "%",
        PyOp::BinaryPower => "**",
        PyOp::BinaryLshift => "<<",
        PyOp::BinaryRshift => ">>",
        PyOp::BinaryAnd => "&",
        PyOp::BinaryXor => "^",
        PyOp::BinaryOr => "|",
        _ => "+",
    }
}

fn legacy_inplace_sym(op: PyOp) -> &'static str {
    match op {
        PyOp::InplaceAdd => "+=",
        PyOp::InplaceSubtract => "-=",
        PyOp::InplaceMultiply => "*=",
        PyOp::InplaceMatrixMultiply => "@=",
        PyOp::InplaceFloorDivide => "//=",
        PyOp::InplaceTrueDivide => "/=",
        PyOp::InplaceModulo => "%=",
        PyOp::InplacePower => "**=",
        PyOp::InplaceLshift => "<<=",
        PyOp::InplaceRshift => ">>=",
        PyOp::InplaceAnd => "&=",
        PyOp::InplaceXor => "^=",
        PyOp::InplaceOr => "|=",
        _ => "+=",
    }
}

fn is_pure_cond_op(op: PyOp) -> bool {
    matches!(
        op,
        PyOp::LoadFast
            | PyOp::LoadFastCheck
            | PyOp::LoadName
            | PyOp::LoadGlobal
            | PyOp::LoadConst
            | PyOp::LoadDeref
            | PyOp::LoadAttr
            | PyOp::CompareOp
            | PyOp::ContainsOp
            | PyOp::IsOp
            | PyOp::UnaryNot
            | PyOp::UnaryNegative
            | PyOp::UnaryPositive
            | PyOp::UnaryInvert
            | PyOp::BinaryOp
            | PyOp::BinaryAdd
            | PyOp::BinarySubtract
            | PyOp::BinaryMultiply
            | PyOp::BinaryTrueDivide
            | PyOp::BinaryFloorDivide
            | PyOp::BinaryModulo
            | PyOp::BinarySubscr
            | PyOp::GetLen
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pyc::{CO_OPTIMIZED, ExcEntry, PYC_BASE_VMA, PyCode, PyFuncEntry, PyObj, PyVersion, PycFile};

    fn wrap_pyc(minor: u8, code: PyCode) -> PycFile {
        let entry = PyFuncEntry {
            index: 0,
            vma: PYC_BASE_VMA,
            display_name: code.qualname.clone(),
            code: code.clone(),
        };
        PycFile {
            magic: match minor {
                8 => 3413,
                10 => 3439,
                11 => 3495,
                12 => 3531,
                _ => 3571,
            },
            version: PyVersion { major: 3, minor },
            flags: 0,
            timestamp: 0,
            source_size: 0,
            source_hash: None,
            root: code,
            funcs: vec![entry],
        }
    }

    #[test]
    fn decompiles_python_38_and_310_if_else_and_binary_ops() {
        // def max2(a, b):
        //     if a > b: return a
        //     return b
        // 3.8/3.10 opcodes: LOAD_FAST(124), COMPARE_OP(107, 4='>'), POP_JUMP_IF_FALSE(114), RETURN_VALUE(83)
        // Note: 3.10 jump args are instruction-index (word) offsets; 3.8 are byte offsets.
        let code_38 = PyCode {
            argcount: 2,
            posonlyargcount: 0,
            kwonlyargcount: 0,
            nlocals: 2,
            stacksize: 2,
            flags: CO_OPTIMIZED,
            code: vec![
                124, 0, // 0: LOAD_FAST a
                124, 1, // 2: LOAD_FAST b
                107, 4, // 4: COMPARE_OP >
                114, 12, // 6: POP_JUMP_IF_FALSE -> 12
                124, 0, // 8: LOAD_FAST a
                83, 0, // 10: RETURN_VALUE
                124, 1, // 12: LOAD_FAST b
                83, 0, // 14: RETURN_VALUE
            ],
            consts: vec![PyObj::None],
            names: Vec::new(),
            varnames: vec!["a".into(), "b".into()],
            freevars: Vec::new(),
            cellvars: Vec::new(),
            localsplusnames: vec!["a".into(), "b".into()],
            filename: "m.py".into(),
            name: "max2".into(),
            qualname: "max2".into(),
            firstlineno: 1,
            exceptiontable: Vec::new(),
        };
        let pyc38 = wrap_pyc(8, code_38);
        let src38 = decompile_func(&pyc38, &pyc38.funcs[0]);
        assert!(src38.contains("def max2(a, b):"), "{src38}");
        assert!(src38.contains("if a > b:"), "{src38}");
        assert!(src38.contains("return a"), "{src38}");
        assert!(src38.contains("return b"), "{src38}");

        // Python 3.10: POP_JUMP_IF_FALSE arg=6 (word offset -> byte 12)
        let mut code_310 = pyc38.root.clone();
        code_310.code[7] = 6;
        let pyc310 = wrap_pyc(10, code_310);
        let src310 = decompile_func(&pyc310, &pyc310.funcs[0]);
        assert!(src310.contains("if a > b:"), "{src310}");
        assert!(src310.contains("return b"), "{src310}");
    }

    #[test]
    fn decompiles_python_311_and_313_with_exception_table() {
        // Python 3.11: try: return a // b except Exception: return 0
        // 0: RESUME(151, 0)
        // 2: LOAD_FAST(124, 0) a
        // 4: LOAD_FAST(124, 1) b
        // 6: BINARY_OP(122, 2='//') + CACHE(0, 0)
        // 10: RETURN_VALUE(83, 0)
        // 12: PUSH_EXC_INFO(35, 0)
        // 14: POP_TOP(1, 0)
        // 16: LOAD_CONST(100, 1) 0
        // 18: POP_EXCEPT(89, 0)
        // 20: RETURN_VALUE(83, 0)
        let code_311 = PyCode {
            argcount: 2,
            posonlyargcount: 0,
            kwonlyargcount: 0,
            nlocals: 2,
            stacksize: 4,
            flags: CO_OPTIMIZED,
            code: vec![
                151, 0, 124, 0, 124, 1, 122, 2, 0, 0, 83, 0, 35, 0, 1, 0, 100, 1, 89, 0, 83, 0,
            ],
            consts: vec![PyObj::None, PyObj::Int(0)],
            names: Vec::new(),
            varnames: vec!["a".into(), "b".into()],
            freevars: Vec::new(),
            cellvars: Vec::new(),
            localsplusnames: vec!["a".into(), "b".into()],
            filename: "div.py".into(),
            name: "safe_div".into(),
            qualname: "safe_div".into(),
            firstlineno: 1,
            exceptiontable: vec![ExcEntry {
                start: 2,
                end: 12,
                target: 12,
                depth: 0,
                lasti: false,
            }],
        };
        let pyc311 = wrap_pyc(11, code_311);
        let src311 = decompile_func(&pyc311, &pyc311.funcs[0]);
        assert!(src311.contains("try:"), "{src311}");
        assert!(src311.contains("return a // b"), "{src311}");
        assert!(src311.contains("except"), "{src311}");
        assert!(src311.contains("return 0"), "{src311}");

        // Python 3.13: RETURN_CONST(121)
        let mut code_313 = pyc311.root.clone();
        code_313.exceptiontable.clear();
        code_313.code = vec![151, 0, 121, 1];
        let pyc313 = wrap_pyc(13, code_313);
        let src313 = decompile_func(&pyc313, &pyc313.funcs[0]);
        assert!(src313.contains("return 0"), "{src313}");
    }
}
