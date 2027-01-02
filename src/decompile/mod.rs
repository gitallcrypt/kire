//! A decompiler: machine code to pseudo-C.
//!
//! The function's code is followed from its start through every branch
//! (`x86::discover`), each instruction is lifted to statements over
//! expression trees (`ir`), and passes make that readable:
//!
//! - `passes::stack`: the stack pointer is tracked, stack slots become
//!   variables (`var_18`), the frame setup goes away;
//! - `passes::saved_registers`: callee-saved registers pushed on entry and
//!   popped before returning are listed instead of shown;
//! - `passes::call_args`, `params`, `returns`: the calling convention
//!   (System V, Win64, cdecl) gives the arguments of calls, the
//!   parameters and the return value;
//! - `passes::propagate`: values are substituted into their uses, flags
//!   into comparisons (`simplify`), and what is never read goes;
//! - `structure`: branches become `if`/`else`, `while`, `do`/`while`,
//!   `switch` (jump tables), `break` and `continue`, or `goto`;
//! - `print`: C text, with the line each instruction ended up on.
//!
//! Nothing is dropped silently: an instruction the lifter doesn't know is
//! printed as `__asm("...")`, and every instruction maps to a line.

pub mod analysis;
pub(crate) mod arith;
mod arm32;
mod arm64;
pub mod built;
pub mod cfg;
mod chains;
mod checks;
mod chunks;
pub mod compare;
pub mod consts;
mod context;
mod cpp_casts;
pub mod ctypes;
pub mod decoders;
pub mod dialogs;
pub mod dispatch;
pub mod emit;
pub mod emulate;
mod exceptions;
pub mod fingerprint;
mod go;
mod hints;
mod implied;
mod inlined;
mod inlined_msvc;
mod ir;
pub mod jni;
mod lanes;
mod lift;
pub mod looked_up;
pub mod mips;
mod names;
pub mod neon;
pub mod neon_crypto;
mod origins;
mod pairs;
#[cfg(test)]
mod pass_tests;
pub mod passes;
mod prepare;
pub mod print;
pub mod proto;
mod quads;
mod recover;
pub mod riscv;
pub mod same;
pub mod simplify;
mod split;
pub(crate) mod ssa;
pub mod sse_emu;
mod string_tables;
pub mod structs;
mod structure;
mod summary;
mod tree_nodes;
mod trees;
pub mod typing;
mod unflatten;
mod unit;
mod varargs;
mod variables;
mod virtuals;
pub mod vmir;
mod x86;

use checks::*;
pub use chunks::*;
pub use context::*;
pub use exceptions::*;
use go::*;
pub use hints::*;
pub use names::*;
pub use origins::*;
pub use prepare::*;
pub use summary::*;
pub use unit::*;
use variables::*;

use crate::hmap::{HashMap, HashSet};

use crate::model::{Arch, Obj};

/// 32-bit x86: the length of a frame that does nothing before a
/// `jmp [slot]` at a function's start (`x86::hotpatch_frame_len`).
pub fn hotpatch_frame_len(code: &[u8]) -> usize {
    x86::hotpatch_frame_len(code)
}

/// The decompiled function.
pub struct Output {
    pub text: String,
    /// Instruction address -> line (1-based), by address.
    pub map: Vec<(u64, u32)>,
    /// The variables in the text, for naming and typing them.
    pub vars: Vec<print::VarRef>,
    /// Data the text names, as written (`sink`, `"woof"`, `0x4014`), and
    /// its address.
    pub data: Vec<(String, u64)>,
    /// Its jump tables: the jump's address, how the size was found, how
    /// many entries.
    pub tables: Vec<(u64, TableSize, usize)>,
    /// The natural loops of its control flow graph (as many as the code
    /// can have as loops).
    pub cfg_loops: usize,
    /// The stack pointer after the prologue, from the one on entry (where
    /// locals placed from there are, as the variables' `[sp-0x..]`).
    pub low_sp: Option<i64>,
    /// A window or dialog procedure's code for each message and command.
    pub dispatch: Vec<dispatch::Handler>,
    /// What its calls decode (`decoders`).
    pub decoded: Vec<decoders::Decoded>,
}

/// Whether a function is a window or dialog procedure (its parameters
/// named `msg`, `wparam`, one after the other): those parameters' numbers.
fn window_procedure(names: &[String]) -> Option<(u32, u32)> {
    let find = |name: &str| names.iter().position(|n| n == name).map(|i| i as u32);
    let m = find("msg")?;
    let w = find("wparam")?;
    (m + 1 == w).then_some((m, w))
}

/// A C++ class known only by its vtable (no RTTI names it): `class_402008`.
pub fn unnamed_class(vtable: u64) -> String {
    format!("class_{vtable:x}")
}

/// The vtable of a class `unnamed_class` named.
pub fn unnamed_class_vtable(class: &str) -> Option<u64> {
    u64::from_str_radix(class.strip_prefix("class_")?, 16).ok()
}

/// Is the binary C++: symbols or imports with C++ names (`_Z...`, `?...@`)
/// or of its runtime (`__cxa_*`, `__gxx_personality_v0`,
/// `__CxxFrameHandler`, `msvcp`, `libstdc++`)?
fn is_cpp(obj: &Obj) -> bool {
    use object::{Object, ObjectSymbol};
    let Some(file) = &obj.file else { return false };
    let cpp_name = |n: &str| {
        let n = n.trim_start_matches("__imp_");
        let n = n
            .strip_prefix('_')
            .filter(|r| r.starts_with("_Z"))
            .unwrap_or(n);
        n.starts_with("_Z")
            || (n.starts_with('?') && n.contains('@'))
            // (Not `__cxa_finalize` and `__cxa_atexit`: glibc's, which
            // every C program built position-independent imports.)
            || (n.starts_with("__cxa_")
                && !n.starts_with("__cxa_finalize")
                && !n.starts_with("__cxa_atexit"))
            || n.starts_with("__gxx_personality")
            || n.starts_with("__CxxFrameHandler")
    };
    let cpp_lib = |l: &str| {
        let l = l.to_ascii_lowercase();
        // (Not vcruntime: MSVC's C programs import memcpy from it.)
        l.contains("stdc++") || l.contains("c++") || l.starts_with("msvcp")
    };
    if let Ok(mut imports) = file.imports()
        && imports.any(|i| {
            i.is_ok_and(|i| {
                matches!(i.name(), object::NameOrOrdinal::Name(n) if std::str::from_utf8(n).is_ok_and(cpp_name))
                    || std::str::from_utf8(i.library()).is_ok_and(cpp_lib)
            })
        })
    {
        return true;
    }
    if file
        .symbols()
        .chain(file.dynamic_symbols())
        .take(200_000)
        .any(|s| s.name().is_ok_and(cpp_name))
    {
        return true;
    }
    crate::langmeta::has_cpp_rdata_markers(obj)
}

#[cfg(test)]
mod guard_tests {
    use super::ir::{BinOp, Block, Callee, CallHints, Expr, Loc, Stmt, StmtKind};

    fn call(callee: Callee, tail: bool) -> StmtKind {
        StmtKind::Call {
            ret: Some(Loc::Reg(0)),
            ret2: None,
            callee,
            args: Vec::new(),
            clobbers: (0..18).map(Loc::Reg).collect(),
            arg_regs: (0..8).map(Loc::Reg).collect(),
            tail,
            hints: CallHints::default(),
        }
    }

    fn block(kinds: Vec<StmtKind>) -> Block {
        Block {
            start: 0x1000,
            stmts: kinds.into_iter().map(|kind| Stmt { kind, addrs: vec![0x1000] }).collect(),
            succs: Vec::new(),
            preds: Vec::new(),
        }
    }

    /// Control Flow Guard's calls as what they stand for (change 472).
    #[test]
    fn guard_calls_as_what_they_do() {
        let (check, dispatch) = (0x1_4006_42f0u64, 0x1_4006_42f8u64);
        // ARM64: `mov x15, x0; adrp x16, page; ldr x16, [x16, #0x2f0];
        // blr x16; blr x15`: the check left out, the call through x15 kept.
        let page = Expr::Global(0x1_4006_4000);
        let load = Expr::load(Expr::Bin(BinOp::Add, Box::new(Expr::reg(16)), Box::new(Expr::c(0x2f0, 8)), 8), 8);
        let mut b = vec![block(vec![
            StmtKind::Assign(Loc::Reg(15), Expr::reg(0)),
            StmtKind::Assign(Loc::Reg(16), page.clone()),
            StmtKind::Assign(Loc::Reg(16), load.clone()),
            call(Callee::Ptr(Expr::reg(16)), false),
            call(Callee::Ptr(Expr::reg(15)), false),
        ])];
        super::guard_calls(&mut b, Some((check, dispatch)), Some(15));
        assert!(matches!(b[0].stmts[3].kind, StmtKind::Nop), "{:?}", b[0].stmts[3].kind);
        assert!(matches!(&b[0].stmts[4].kind, StmtKind::Call { callee: Callee::Ptr(Expr::Loc(Loc::Reg(15))), .. }));
        // x64: `call [__guard_dispatch_icall_fptr]` is the call through rax.
        let mut b = vec![block(vec![call(Callee::Ptr(Expr::load(Expr::c(dispatch, 8), 8)), false)])];
        super::guard_calls(&mut b, Some((check, dispatch)), Some(super::x86::RAX));
        assert!(matches!(&b[0].stmts[0].kind, StmtKind::Call { callee: Callee::Ptr(Expr::Loc(Loc::Reg(r))), .. } if *r == super::x86::RAX));
        // A tail call to the check: a return. Another pointer: as it was.
        let mut b = vec![block(vec![
            call(Callee::Ptr(Expr::load(Expr::c(0x1_4006_4300, 8), 8)), false),
            call(Callee::Ptr(Expr::load(Expr::c(check, 8), 8)), true),
        ])];
        super::guard_calls(&mut b, Some((check, dispatch)), Some(15));
        assert!(matches!(b[0].stmts[0].kind, StmtKind::Call { .. }));
        assert!(matches!(b[0].stmts[1].kind, StmtKind::Return(None)));
        // Without the pointers (not a PE, or no load configuration): as it was.
        let mut b = vec![block(vec![call(Callee::Ptr(Expr::load(Expr::c(check, 8), 8)), false)])];
        super::guard_calls(&mut b, None, Some(15));
        assert!(matches!(b[0].stmts[0].kind, StmtKind::Call { .. }));
    }
}

pub fn decompile(
    obj: &Obj,
    ctx: &Ctx,
    start: u64,
    size: u64,
    name: &str,
) -> Result<Output, String> {
    decompile_with_reroot(obj, ctx, start, size, name, true)
}

fn decompile_with_reroot(
    obj: &Obj,
    ctx: &Ctx,
    start: u64,
    size: u64,
    name: &str,
    allow_reroot: bool,
) -> Result<Output, String> {
    // JVM `.class` method: decompile bytecode to Java directly.
    if let Some(cf) = obj.jvm()
        && let Some(method) = cf
            .methods
            .iter()
            .find(|m| m.code.as_ref().is_some_and(|c| c.code_offset == start))
    {
        return Ok(Output {
            text: crate::jvm::decompile::decompile_method(cf, method),
            map: Vec::new(),
            vars: Vec::new(),
            data: Vec::new(),
            tables: Vec::new(),
            cfg_loops: 0,
            low_sp: None,
            dispatch: Vec::new(),
            decoded: Vec::new(),
        });
    }
    // Lua `.luac` function prototype: decompile bytecode to Lua directly.
    if let Some(chunk) = obj.lua()
        && let Some(proto) = chunk.proto_by_va(start)
    {
        return Ok(Output {
            text: crate::lua::decompile::decompile_proto(proto, chunk.version),
            map: Vec::new(),
            vars: Vec::new(),
            data: Vec::new(),
            tables: Vec::new(),
            cfg_loops: 0,
            low_sp: None,
            dispatch: Vec::new(),
            decoded: Vec::new(),
        });
    }
    // WebAssembly `.wasm` function: decompile structured WASM to C-like code.
    if let Some(wm) = obj.wasm()
        && let Some(func) = wm.func_by_va(start)
    {
        return Ok(Output {
            text: crate::wasm::decompile::decompile_func(wm, func),
            map: Vec::new(),
            vars: Vec::new(),
            data: Vec::new(),
            tables: Vec::new(),
            cfg_loops: 0,
            low_sp: None,
            dispatch: Vec::new(),
            decoded: Vec::new(),
        });
    }
    // Python `.pyc` code object: decompile CPython bytecode to Python.
    if let Some(pyc) = obj.pyc()
        && let Some(func) = pyc.func_by_vma(start)
    {
        return Ok(Output {
            text: crate::pyc::decompile::decompile_func(pyc, func),
            map: Vec::new(),
            vars: Vec::new(),
            data: Vec::new(),
            tables: Vec::new(),
            cfg_loops: 0,
            low_sp: None,
            dispatch: Vec::new(),
            decoded: Vec::new(),
        });
    }
    // Android Dalvik `.dex` method: decompile Dalvik bytecode to Java.
    if let Some(dex) = obj.dex()
        && let Some((cls, method)) = dex.method_by_va(start)
    {
        let rt = crate::dex::arsc::ResourceTable::load_sibling_for_dex(&obj.path);
        return Ok(Output {
            text: crate::dex::decompile::decompile_method_with_resources(
                dex,
                cls,
                method,
                rt.as_ref(),
            ),
            map: Vec::new(),
            vars: Vec::new(),
            data: Vec::new(),
            tables: Vec::new(),
            cfg_loops: 0,
            low_sp: None,
            dispatch: Vec::new(),
            decoded: Vec::new(),
        });
    }
    // .NET managed method: decompile CIL to C# directly.
    if let Some(asm) = obj.dotnet()
        && let Some(method) = asm.method_at_va(start)
    {
        let dec = crate::dotnet::decompile::decompile_method(obj, asm, method);
        let map = dec
            .line_addrs
            .into_iter()
            .map(|(line, va)| (va, line as u32))
            .collect();
        return Ok(Output {
            text: dec.code,
            map,
            vars: Vec::new(),
            data: Vec::new(),
            tables: Vec::new(),
            cfg_loops: 0,
            low_sp: None,
            dispatch: Vec::new(),
            decoded: Vec::new(),
        });
    }
    // (Its source file's types, where they differ: change 744.)
    ctx.enter_fn(start);
    // The PLT's header and lazy-binding entries: the linker's code, with
    // no source to give (its jumps decompiled would read as a function).
    if matches!(obj.arch, Arch::X86 | Arch::X86_64)
        && let Some((_, n)) = crate::disasm::x86::plt_header(obj, start)
    {
        let entries = n / 16 - 1;
        let mut text = format!(
            "// {name} at {start:#x}: the PLT's header, code the linker made (no source):\n\
             // it pushes the GOT's second entry and jumps through its third, to the\n\
             // dynamic linker's resolver.\n"
        );
        if entries > 0 {
            text.push_str(&format!(
                "// Then {entries} lazy-binding entries (endbr64; push N; jmp {start:#x}), one\n\
                 // for each import: the first call through the import's `name@plt` (in\n\
                 // .plt.sec) comes here, to have the resolver look up `.rela.plt`'s Nth\n\
                 // relocation and fill in its GOT slot.\n"
            ));
        }
        return Ok(Output {
            text,
            map: vec![(start, 1)],
            vars: Vec::new(),
            data: Vec::new(),
            tables: Vec::new(),
            cfg_loops: 0,
            low_sp: None,
            dispatch: Vec::new(),
            decoded: Vec::new(),
        });
    }
    // A function in a section Microsoft's Warbird keeps encrypted until the
    // program runs (ClipSp.sys's `PAGEwx3`, entropy 7.75): its bytes as
    // they are aren't its code, so not decompiled. Change 646,
    // `KIRE_WARBIRD_OFF`.
    if obj.format_name.starts_with("pe")
        && !crate::switches::on("KIRE_WARBIRD_OFF")
        && let Some(sec) = obj.sections.iter().find(|s| {
            s.name.starts_with("PAGEwx")
                && s.name[6..].chars().all(|c| c.is_ascii_digit())
                && s.contains(start)
                && s.data.len() >= 512
                && crate::packing::entropy(&s.data) > 7.5
        })
    {
        return Ok(Output {
            text: format!(
                "// {name} at {start:#x}: in {}, a section Microsoft's Warbird keeps\n\
                 // encrypted until the driver runs (its bytes' entropy {:.2}): read as they\n\
                 // are they aren't its code, so it isn't decompiled. The disassembly shows\n\
                 // the encrypted bytes.\n",
                sec.name,
                crate::packing::entropy(&sec.data)
            ),
            map: vec![(start, 1)],
            vars: Vec::new(),
            data: Vec::new(),
            tables: Vec::new(),
            cfg_loops: 0,
            low_sp: None,
            dispatch: Vec::new(),
            decoded: Vec::new(),
        });
    }
    // MIPS's lazy-binding stubs (`.MIPS.stubs`): the linker's code too.
    if obj.arch == Arch::Mips
        && let Some(sec) = obj
            .sections
            .iter()
            .find(|s| s.name == ".MIPS.stubs" && start >= s.vma && start < s.vma + s.size)
    {
        let n = (sec.vma + sec.size - start) / 16;
        let text = format!(
            "// {name} at {start:#x}: lazy-binding stubs the linker made (no source), about\n\
             // {n} of them: each loads the dynamic linker's resolver from the GOT's first\n\
             // entry, keeps ra in t7 and calls it with a dynamic symbol's number in t8; an\n\
             // import's GOT entry points at its stub until the first call fills it in.\n"
        );
        return Ok(Output {
            text,
            map: vec![(start, 1)],
            vars: Vec::new(),
            data: Vec::new(),
            tables: Vec::new(),
            cfg_loops: 0,
            low_sp: None,
            dispatch: Vec::new(),
            decoded: Vec::new(),
        });
    }
    // A piece of a function laid out in pieces (basic-block reordering),
    // asked for alone: the whole function, from its entry, where the piece
    // starts said. Resolved iteratively (`chunk_entry`), and `allow_reroot`
    // turns re-rooting off on the entry call so long chains of frameless
    // chunks cannot recurse on the call stack.
    if allow_reroot
        && let Some(entry) = chunk_entry(obj, ctx, start)
    {
        let ename = (ctx.name_at)(entry).unwrap_or_else(|| format!("sub_{entry:x}"));
        let next = ctx.starts.partition_point(|&s| s <= entry);
        let esize = ctx.starts.get(next).map_or(size, |&n| n - entry).max(1);
        let span = start..start + size.max(1);
        if let Ok(mut out) = decompile_with_reroot(obj, ctx, entry, esize, &ename, false)
            && let Some(line) = out
                .map
                .iter()
                .filter(|(a, _)| span.contains(a))
                .map(|&(_, l)| l)
                .min()
        {
            out.text = format!(
                "// {name} at {start:#x} is a piece of {ename} at {entry:#x}, a function laid out in pieces joined by jumps: shown whole ({name} starts at line {})\n{}",
                line + 1,
                out.text
            );
            for m in out.map.iter_mut() {
                m.1 += 1;
            }
            return Ok(out);
        }
    }
    let before = ssa::FOR_READER.with(|x| x.replace(true));
    note_panic_places();
    PANIC_AT.with(|p| p.borrow_mut().take());
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        decompile_inner(obj, ctx, start, size, name)
    }));
    ssa::FOR_READER.with(|x| x.set(before));
    match r {
        Ok(r) => r,
        Err(e) => {
            let msg = e
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_default();
            // (Where in Kire: to fix it from the report alone.)
            let at = PANIC_AT
                .with(|p| p.borrow_mut().take())
                .map(|a| format!(" at {a}"))
                .unwrap_or_default();
            Err(format!("the decompiler failed on this function ({msg}{at})"))
        }
    }
}

thread_local! {
    /// Where the last panic on this thread happened (file:line:column).
    static PANIC_AT: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

/// A panic hook (once, before the one there) that notes where each panic
/// happened, for the error a function the decompiler failed on reports.
fn note_panic_places() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if let Some(l) = info.location() {
                let at = format!("{}:{}:{}", l.file().replace('\\', "/"), l.line(), l.column());
                let _ = PANIC_AT.try_with(|p| *p.borrow_mut() = Some(at));
            }
            prev(info);
        }));
    });
}

/// A basic block of a function, for drawing its control flow graph.
pub struct GraphBlock {
    pub start: u64,
    /// Its instructions.
    pub addrs: Vec<u64>,
    /// Where it goes: (block start, kind): "true" and "false" for the two
    /// ways of a conditional branch, "jump", "next" (falls through),
    /// "switch" (a jump table).
    pub succs: Vec<(u64, &'static str)>,
    /// How it ends: "return", "noreturn" (a call that doesn't return, a
    /// trap), "indirect" (a jump nothing is known about), or "".
    pub end: &'static str,
    /// Reached from the function's entry (others: landing pads, handlers
    /// and code nothing was found to reach).
    pub reached: bool,
}

/// The basic blocks of the function at `start` (the decompiler's
/// discovery, before any of its passes).
pub fn graph(obj: &Obj, ctx: &Ctx, start: u64, size: u64) -> Result<Vec<GraphBlock>, String> {
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let (f, _) = prepare_with(obj, ctx, start, size, true)?;
        let reached: crate::hmap::HashSet<usize> = f.rpo().into_iter().collect();
        let mut out = Vec::new();
        for (i, b) in f.blocks.iter().enumerate() {
            let mut addrs: Vec<u64> = b
                .stmts
                .iter()
                .flat_map(|s| s.addrs.iter().copied())
                .collect();
            addrs.sort_unstable();
            addrs.dedup();
            let next = f.blocks.get(i + 1).map(|n| n.start);
            let mut succs = Vec::new();
            let mut end = "";
            match b.stmts.last().map(|s| &s.kind) {
                Some(ir::StmtKind::Branch(_, t, e)) => {
                    succs.push((*t, "true"));
                    succs.push((*e, "false"));
                }
                Some(ir::StmtKind::Jump(t)) => {
                    succs.push((*t, if Some(*t) == next { "next" } else { "jump" }));
                }
                Some(ir::StmtKind::IndirectJump(_, ts)) => {
                    for t in ts.iter().filter(|t| **t != TABLE_HOLE) {
                        if !succs.iter().any(|(x, _)| x == t) {
                            succs.push((*t, "switch"));
                        }
                    }
                    if ts.is_empty() {
                        end = "indirect";
                    }
                }
                Some(ir::StmtKind::Return(_)) => end = "return",
                Some(ir::StmtKind::Call { tail: true, .. }) => end = "return",
                Some(ir::StmtKind::NoReturn) => end = "noreturn",
                _ => {}
            }
            // Successors that aren't blocks (outside the function): kept
            // as edges only if they are blocks.
            succs.retain(|(t, _)| f.blocks.iter().any(|x| x.start == *t));
            out.push(GraphBlock {
                start: b.start,
                addrs,
                succs,
                end,
                reached: reached.contains(&i),
            });
        }
        Ok(out)
    }));
    match r {
        Ok(r) => r,
        Err(_) => Err("the decompiler failed on this function".into()),
    }
}

/// Dump the lifted IR basic blocks and statements of the function at `start`
/// (IDA 9 Microcode Viewer / Lucid-style pass inspector).
pub fn dump_ir(obj: &Obj, ctx: &Ctx, start: u64, size: u64) -> Result<String, String> {
    if let Some(cf) = obj.jvm()
        && let Some(m) = cf
            .methods
            .iter()
            .find(|m| m.code.as_ref().is_some_and(|c| c.code_offset == start))
    {
        return Ok(crate::jvm::bytecode::format_method_listing(cf, m));
    }
    if let Some(chunk) = obj.lua()
        && let Some(p) = chunk.proto_by_va(start)
    {
        return Ok(crate::lua::bytecode::disassemble_proto(p, chunk.version));
    }
    if let Some(wm) = obj.wasm()
        && let Some(f) = wm.func_by_va(start)
    {
        return Ok(crate::wasm::bytecode::disassemble_func(wm, f));
    }
    if let Some(pyc) = obj.pyc()
        && let Some(f) = pyc.func_by_vma(start)
    {
        return Ok(crate::pyc::bytecode::disassemble_func(pyc, f));
    }
    if let Some(dex) = obj.dex()
        && let Some((cls, m)) = dex.method_by_va(start)
    {
        return Ok(crate::dex::bytecode::format_method_listing(dex, cls, m));
    }
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        use std::fmt::Write;
        let (f, _) = prepare_with(obj, ctx, start, size, true)?;
        let reached: crate::hmap::HashSet<usize> = f.rpo().into_iter().collect();
        let mut out = String::new();
        let _ = writeln!(
            out,
            "; Kire IR for function at {start:#x} ({} blocks, {} reachable)",
            f.blocks.len(),
            reached.len()
        );
        for (i, b) in f.blocks.iter().enumerate() {
            let tag = if reached.contains(&i) { "" } else { " [unreachable]" };
            let _ = writeln!(out, "\nbb_{i} ({:#x}){tag}:", b.start);
            for s in &b.stmts {
                let addr = s
                    .addrs
                    .first()
                    .map(|a| format!("{a:#x}"))
                    .unwrap_or_else(|| "?".into());
                let _ = writeln!(out, "  {addr:>12}: {:?}", s.kind);
            }
        }
        Ok(out)
    }));
    match r {
        Ok(r) => r,
        Err(_) => Err("the decompiler failed while lifting IR for this function".into()),
    }
}

/// The note on a 32-bit frame helper (`x86::is_frame_helper`), which
/// `export-c --asm` and `recompile --objects` look for.
pub(crate) const FRAME_HELPER_NOTE: &str = "a helper rewriting its caller's frame (C can't): kept as assembly with --asm";

/// The note on a function using AVX's 256-bit vectors, which the C here
/// holds as 16 bytes (`_mm256_add_epi32` of `__m128`s: neither compiles
/// nor computes the upper half); `export-c --asm` and `recompile
/// --objects` keep it as assembly. Change 673, `KIRE_AVX256_IN_C`.
pub(crate) const AVX256_NOTE: &str = "AVX's 256-bit vectors (C here holds 16 bytes): kept as assembly with --asm";

/// The note on a function of the binary named as a compiler built-in
/// (MSVC ARM64's out-of-line `_InterlockedIncrement`, `_InterlockedAdd`),
/// which a C unit can't define ("definition of builtin function"):
/// kept as assembly with `--asm`. Change 682, `KIRE_BUILTIN_BODIES_IN_C`.
pub(crate) const BUILTIN_BODY_NOTE: &str = "a compiler built-in's own code (C can't define it): kept as assembly with --asm";

/// A name the compilers know as an interlocked built-in
/// (`_InterlockedIncrement`, `_InterlockedCompareExchange64_acq`), not
/// MSVC ARM64's own helpers around them (`_InterlockedExchange_acq_Function`,
/// `_InterlockedDetectSupport`), whose C compiles and agrees.
fn builtin_interlocked(n: &str) -> bool {
    let Some(mut b) = n.strip_prefix("_Interlocked") else {
        return false;
    };
    for s in ["_acq", "_rel", "_nf"] {
        b = b.strip_suffix(s).unwrap_or(b);
    }
    for s in ["64", "16", "8"] {
        b = b.strip_suffix(s).unwrap_or(b);
    }
    matches!(
        b,
        "Increment" | "Decrement" | "Add" | "Exchange" | "ExchangeAdd" | "CompareExchange"
            | "CompareExchangePointer" | "ExchangePointer" | "Or" | "And" | "Xor"
    )
}

/// Does a function's C say it is kept as assembly with `--asm`?
pub(crate) fn kept_as_asm_note(text: &str) -> bool {
    text.contains(FRAME_HELPER_NOTE) || text.contains(AVX256_NOTE) || text.contains(BUILTIN_BODY_NOTE)
}

/// The function as the passes leave it, ready to be structured and
/// printed.
pub(crate) fn final_ir(
    obj: &Obj,
    ctx: &Ctx,
    start: u64,
    size: u64,
) -> Result<(passes::Func, u32), String> {
    let (mut f, bits) = prepare(obj, ctx, start, size)?;
    // A helper that rewrites its caller's frame: said so, for `export-c
    // --asm` to keep it as assembly (change 495, `KIRE_ASM_KEPT_OFF`).
    if ctx.compilable.get() && ctx.x86 && !crate::switches::on("KIRE_ASM_KEPT_OFF") && x86::is_frame_helper(ctx, start) {
        f.notes.push(FRAME_HELPER_NOTE.into());
    }
    if ctx.compilable.get()
        && ctx.x86
        && !crate::switches::on("KIRE_AVX256_IN_C")
        && f.blocks.iter().flat_map(|b| &b.stmts).any(|s| {
            s.exprs().iter().any(|e| {
                let mut hit = false;
                e.walk(&mut |x| {
                    hit |= matches!(x, ir::Expr::Call(c, _) if matches!(&**c, ir::Callee::Named(n) if n.starts_with("_mm256_")));
                });
                hit
            })
        })
    {
        f.notes.push(AVX256_NOTE.into());
    }
    if ctx.compilable.get()
        && ctx.pe
        && !crate::switches::on("KIRE_BUILTIN_BODIES_IN_C")
        && (ctx.name_at)(start).is_some_and(|n| builtin_interlocked(&n))
    {
        f.notes.push(BUILTIN_BODY_NOTE.into());
    }
    // Passed as a callback: the prototype its type gives.
    if f.proto.is_none()
        && let Some(k) = ctx.known_ref().get(&start).cloned()
        && let Some(cb) = k.callback.clone()
        && let Some(p) = callback_proto(ctx, &cb, (f.conv != Conv::Cdecl32).then_some(k.args))
    {
        f.notes.push(format!("passed as a callback: {}", cb.text));
        f.proto = Some(p);
    }
    // One that ends by jumping on to a function giving nothing gives
    // nothing itself, whatever its debug information says: a clone of GCC's
    // that dropped a result nobody read (`vector::emplace_back.isra.0`,
    // which had returned 0 there). Change 1016, `KIRE_CLONE_RESULTS_KEPT`.
    if let Some(p) = &f.proto
        && !p.ret.is_void()
        && p.ret.kind != proto::TKind::Aggregate
        && f.blocks.iter().flat_map(|b| &b.stmts).any(|s| {
            matches!(&s.kind, ir::StmtKind::Call { callee: c @ ir::Callee::Addr(a), tail: true, .. }
                if !ctx.known_noreturn(*a) && ctx.callee_proto(c).is_some_and(|q| q.ret.is_void()))
        })
        && !crate::switches::on("KIRE_CLONE_RESULTS_KEPT")
    {
        let mut p = p.clone();
        p.ret = proto::CType::void();
        f.proto = Some(p);
    }
    let debug = crate::switches::on("KIRE_DECOMPILE_DEBUG");
    let dump = |f: &passes::Func, what: &str| {
        if debug {
            eprintln!("== {what}");
            for (i, b) in f.blocks.iter().enumerate() {
                eprintln!("block {i} {:#x} succs {:?}", b.start, b.succs);
                for s in &b.stmts {
                    eprintln!("    {:x?} {:?}", s.addrs, s.kind);
                }
            }
        }
    };
    dump(&f, "lifted");
    if unflatten::unflatten(&mut f) {
        dump(&f, "unflattened");
    }
    stack_struct_args(&mut f, ctx);
    f.values_apart = true;
    passes::unset_halves(&mut f);
    passes::stack(&mut f);
    passes::split_stack_arg_copies(&mut f);
    quads::long_doubles(&mut f, &|c| ctx.called_name(c), &|c| ctx.long_doubles_of(c));
    dump(&f, "stack");
    constant_reads(&mut f, ctx);
    f.simplify_all();
    // (As when it is summarized.)
    if implied::implied_branches_memo(&mut f, start, &ctx.implied) {
        dump(&f, "implied branches");
    }
    passes::resolve_register_callees(&mut f, &|e| code_value(ctx, e));
    passes::fold_slot_callees(&mut f);
    // (PE, and MIPS through its GOT: ELF and Mach-O call imports through
    // their stubs elsewhere. AArch64: the globals given a function looked
    // up by name, loaded into a register and called through it.)
    if ctx.pe || ctx.mips.is_some() {
        if ctx.pe && f.conv == Conv::Aapcs64 {
            passes::import_slot_loads(&mut f, &|g| (ctx.slot_name)(g));
        }
        passes::import_reg_callees(&mut f, &|g| (ctx.slot_name)(g));
    } else if f.conv == Conv::Aapcs64 && !ctx.looked_up.is_empty() {
        passes::import_reg_callees(&mut f, &|g| ctx.looked_up.get(&g).cloned());
    }
    // What the functions it calls take and change (compilers that know
    // their callees keep values in registers the ABI says a call changes).
    let summary = |t: u64| -> Option<passes::Summary> {
        if t == start {
            // A recursive call: what the whole-program analysis found.
            return ctx.known_ref().get(&t).cloned();
        }
        cached_summary(obj, ctx, t, 0)
    };
    ctx.vcalls.borrow_mut().clear();
    let vcalls = virtuals::virtual_calls(&mut f, ctx);
    *ctx.vcalls.borrow_mut() = vcalls;
    virtuals::compared_callees(&mut f, ctx);
    library_calls(&mut f, ctx);
    virtuals::own_methods(&mut f, ctx, start, &summary);
    passes::call_args(
        &mut f,
        &summary,
        &|c| ctx.callee_proto(c),
        &|c| ctx.via(c),
        &|a| (ctx.string_at)(a).filter(|x| !x.1).map(|x| x.0),
    );
    passes::narrow_call_args(&mut f, &summary, &|c| ctx.callee_proto(c), &|c| ctx.via(c));
    passes::unread_args(&mut f, &summary, &|c| ctx.via(c));
    passes::choices_branched_on(&mut f);
    passes::widened_results(&mut f, &|c| ctx.callee_proto(c));
    passes::struct_results(&mut f, &|c| ctx.callee_proto(c));
    passes::kept_lanes(&mut f);
    passes::div32_helpers(&mut f, &|c| match c {
        ir::Callee::Named(n) => Some(n.clone()),
        ir::Callee::Addr(t) => (ctx.name_at)(*t),
        ir::Callee::Ptr(_) => ctx.via(c).and_then(|t| (ctx.name_at)(t)),
    });
    passes::pair_results(&mut f, &|c| ctx.callee_proto(c));
    passes::helper_operators(&mut f, &|c| match c {
        ir::Callee::Named(n) => Some(n.clone()),
        ir::Callee::Addr(t) => (ctx.name_at)(*t),
        ir::Callee::Ptr(_) => ctx.via(c).and_then(|t| (ctx.name_at)(t)),
    });
    simplify::FULL.with(|x| x.set((bits / 8) as u8));
    // `main` found from the start-up without being passed as a callback
    // (Borland's, from its module table): C's prototype, with as many
    // parameters as it reads.
    if f.proto.is_none()
        && !crate::switches::on("KIRE_MAIN_PROTO_OFF")
        && (ctx.name_at)(start).as_deref() == Some("main")
    {
        let env = ctx.types.borrow().clone();
        if let Ok((_, mut p)) = ctypes::parse_prototype(
            "int main(int argc, char **argv, char **envp)",
            ctx.abi,
            &env,
        ) {
            // (As many as it reads: the parameters without a prototype.)
            let mut probe = f.clone();
            passes::params(&mut probe);
            p.params.truncate(probe.params.len());
            // (One that ends in `exit` and returns nothing: `void`.)
            if ctx.known_ref().get(&start).is_some_and(|k| k.ret.is_none()) {
                p.ret = proto::CType::void();
            }
            p.source = "main";
            f.proto = Some(p);
        }
    }
    // Jumping on through a pointer with what came in, taking fewer than
    // its code reads, as its callers pass (the analysis's
    // `passed_on_less`): its own parameters as many.
    if f.proto.is_none()
        && !crate::switches::on("KIRE_PASSED_ON_LESS_OFF")
        && let Some(k) = ctx.known_ref().get(&start).map(|k| k.args)
        && k >= 1
        && (passes::passes_on_through_pointer(&f, &|c| ctx.callee_proto(c).is_some() || ctx.via(c).is_some())
            || (!crate::switches::on("KIRE_PASSED_ON_CALL_OFF")
                && passes::calls_through_pointer(&f, &|c| {
                    ctx.callee_proto(c).is_some() || ctx.via(c).is_some()
                })))
    {
        f.max_args = Some(f.max_args.map_or(k, |m| m.min(k)));
    }
    // Taking more than its code reads, as its summary says (the ones its
    // code doesn't read, `unread`: what its callers or the calls through
    // the fields it is stored in pass; `analysis::passed_on`,
    // `Recovered::callback_args`): its own parameters as many. (A
    // project keeps the summary but not `passed_on`.) Change 632,
    // `KIRE_UNREAD_ARGS_OWN_OFF`.
    if f.proto.is_none()
        && !f.variadic
        && !crate::switches::on("KIRE_UNREAD_ARGS_OWN_OFF")
        && let Some(k) = ctx.known_ref().get(&start).filter(|k| !k.unread.is_empty()).map(|k| k.args)
        && !passes::passes_on_through_pointer(&f, &|c| ctx.callee_proto(c).is_some() || ctx.via(c).is_some())
    {
        f.min_args = Some(f.min_args.map_or(k, |m| m.max(k)));
    }
    // Taking more than its code reads, as nine in ten of its calls set
    // (the analysis's `passed_on`, for one not jumping on through a
    // pointer): its own parameters as many.
    if f.proto.is_none()
        && !f.variadic
        && let Some(&n) = ctx.passed_on.read().unwrap_or_else(|e| e.into_inner()).get(&start)
        && ctx.known_ref().get(&start).is_some_and(|k| k.args >= n)
        && !passes::passes_on_through_pointer(&f, &|c| ctx.callee_proto(c).is_some() || ctx.via(c).is_some())
    {
        f.min_args = Some(n);
    }
    // 64-bit parameters in pairs of registers, and a struct returned
    // through memory the caller gives, as the analysis found.
    if f.proto.is_none()
        && let Some(k) = ctx.known_ref().get(&start)
    {
        f.pairs64 = k.pairs64.clone();
        f.pad = k.pad;
        f.ret_mem = k.ret_mem;
    }
    passes::params(&mut f);
    // (What a call through a pointer would pass that nothing sets.)
    passes::drop_unset_ptr_args(&mut f);
    // A prototype given by hand that takes nothing in ecx, for a function
    // that reads ecx before setting it (a method: `this`): said, as the
    // fix is in the prototype (`__thiscall`).
    if bits == 32
        && let Some(p) = f.proto.as_ref()
        && matches!(p.source, "user" | "declared")
        && p.reg_args == 0
        && !f.blocks.is_empty()
        && split::live_in(&f, ir::Loc::Reg(1)).first() == Some(&true)
    {
        f.notes.push(
            "ecx is read before it is set, and the prototype given passes nothing in it: if this is a method (`this` in ecx), declare it __thiscall".into(),
        );
    }
    // Parameter types the whole-program analysis inferred.
    if f.proto.is_none()
        && let Some(k) = ctx.known_ref().get(&start)
        // (Or more, for one taking fewer than its code reads, as its
        // callers pass: the first ones.)
        && (k.param_types.len() == f.params.len()
            || (k.param_types.len() > f.params.len() && f.max_args == Some(f.params.len()))
            // (Or fewer, for one taking more than its code reads, as its
            // summary's `unread` says (change 632's own parameters): the
            // ones after, unread, untyped. Before, all the types were
            // dropped: BusyBox's `zbc_num_sub(BcNum*, BcNum*, BcNum*,
            // size_t)` all `int64_t`, difftest's runs fault on both
            // sides. `KIRE_UNREAD_ARGS_TYPES_OFF`.)
            || (k.param_types.len() < f.params.len()
                && !crate::switches::on("KIRE_UNREAD_ARGS_TYPES_OFF")
                && (k.param_types.len()..f.params.len()).all(|i| k.unread.contains(&(i as u8)))))
        && k.param_types.iter().take(f.params.len()).any(Option::is_some)
    {
        f.param_decls = (0..f.params.len())
            .map(|i| k.param_types.get(i).cloned().flatten().map(|t| (format!("a{}", i + 1), t)))
            .collect();
        f.ret_decl = k.ret_type.clone();
        f.notes.push("parameter types inferred".into());
    } else if f.proto.is_none()
        && let Some(t) = ctx.known_ref().get(&start).and_then(|k| k.ret_type.clone())
    {
        // (A result type without parameter types: from its callers.)
        f.ret_decl = Some(t);
    }
    // What the analysis found it returns, where what it tail-calls doesn't
    // say (a call through a pointer).
    let own_ret = ctx
        .known_ref()
        .get(&start)
        .and_then(|k| k.ret)
        .filter(|_| f.proto.is_none());
    passes::returns_with_image(&mut f, &*ctx.in_image, &|c| {
        let given = match c {
            ir::Callee::Addr(t) if *t == start => None,
            ir::Callee::Addr(t) if ctx.known_ref().contains_key(t) => {
                let k = ctx.known_ref().get(t)?.clone();
                k.ret.map(|r| (r, ret_width(ctx, c, &k)))
            }
            ir::Callee::Ptr(_)
                if ctx
                    .via(c)
                    .is_some_and(|t| t != start && ctx.known_ref().contains_key(&t)) =>
            {
                let t = ctx.via(c)?;
                let k = ctx.known_ref().get(&t)?.clone();
                k.ret.map(|r| (r, ret_width(ctx, &ir::Callee::Addr(t), &k)))
            }
            c => gives_by_proto(obj, ctx, c),
        };
        given.or(own_ret.map(|r| (r, 8)))
    }, &|c| void_by_proto(ctx, c));
    if f.proto.is_some() {
        // The prototype knows.
        passes::proto_returns(&mut f);
    } else if left_nothing(&f) || for_the_unwinder(obj, ctx, start) || ctx.known_ref().get(&start).is_some_and(|k| k.ret.is_none()) {
        // (Or the stack protector's check left its own in the register.)
        // The whole-program analysis found that no caller reads a result.
        passes::make_void(&mut f);
    } else if ctx
        .known_ref()
        .get(&start)
        .is_some_and(|k| k.ret2.is_some())
    {
        // ... or that callers read a second one.
        passes::second_return(&mut f);
    } else if passes::pair_by_code(&f, &|c| ctx.callee_proto(c).is_some_and(|p| proto::Proto::pair64(f.conv, &p.ret)))
        || go_pair_by_code(obj, &f, ctx)
    {
        // ... or the code gives back a pair (32-bit ARM, MIPS, Go).
        passes::second_return(&mut f);
    }
    // Only 32 bits of what it returns mean something (its callers read
    // no more, `test eax, eax`): it returns an `int`.
    if f.proto.is_none()
        && ctx.known_ref().get(&start).and_then(|k| k.ret_bits) == Some(32)
        && !crate::switches::on("KIRE_RET_INT_OFF")
        && let Some((l, w)) = f.returns
        && l == ir::Loc::Reg(f.ret_regs.0)
        && w > 4
        && f.returns2.is_none()
    {
        f.returns = Some((l, 4));
        f.ret_decl = Some(proto::base_type("int32_t", ctx.ptr));
    }
    // Only a byte of what it returns means something (`setne bl; mov eax,
    // ebx`): it returns a byte.
    if f.proto.is_none()
        && ctx.known_ref().get(&start).and_then(|k| k.ret_bits) == Some(8)
        && let Some((l, w)) = f.returns
        && w > 1
        && f.returns2.is_none()
    {
        f.returns = Some((l, 1));
        f.ret_decl = Some(proto::base_type("uint8_t", ctx.ptr));
    }
    // What it returns decided: partial writes that keep bits nothing reads,
    // again (a `void` function's eax).
    if f.proto.is_some() || ctx.known_ref().get(&start).is_some() {
        passes::dead_kept_bits_decided(&mut f);
    }
    if !crate::switches::on("KIRE_ROOTS_TWICE") && passes::one_root(&mut f, &|c| ctx.called_name(c)) {
        passes::propagate(&mut f);
    }
    // The one way out copied onto each jump to it.
    passes::copy_value_returns(&mut f);
    // Registers saved around calls and loaded back: kept instead.
    passes::spills(&mut f);
    passes::propagate(&mut f);
    if drop_canary(&mut f, ctx) | constant_reads(&mut f, ctx) | errno_calls(&mut f, ctx) {
        passes::propagate(&mut f);
    }
    if ssa::stack_elements(&mut f) {
        passes::propagate(&mut f);
    }
    // The standard library's code put inline: the readable view has it as
    // the source does.
    if ctx.printing.get() && !ctx.compilable.get() && inlined_msvc::as_source(&mut f, ctx) {
        passes::propagate(&mut f);
    }
    if ctx.printing.get() && !ctx.compilable.get() && inlined::as_source(&mut f, ctx) {
        passes::propagate(&mut f);
        if inlined::joined(&mut f, ctx) {
            passes::propagate(&mut f);
            inlined::joined(&mut f, ctx);
        }
    }
    // Strings built by stores: the call they stand for (what fed the
    // stores goes with them).
    let typed = typed_other(&f);
    let strings = built::rewrite(&mut f.blocks, ctx, f.full, &typed);
    if !strings.is_empty() {
        passes::propagate(&mut f);
    }
    passes::narrow_params(&mut f, &|c, k| {
        int_param_width(ctx, c, k, &|t| ctx.known_ref().get(&t).cloned())
    });
    passes::fold_branches(&mut f);
    passes::merge_conditions(&mut f);
    if !crate::switches::on("KIRE_NO_REGIONS") {
        passes::merge_condition_regions(&mut f);
    }
    f.simplify_all();
    // (Flags whose conditions were joined just now.)
    if !crate::switches::on("KIRE_FLAGS_JOINED_KEPT") {
        passes::flags_webs(&mut f);
    }
    // Division by constants, remainders and tests of divisibility the
    // compiler wrote as multiplications.
    if arith::rewrite(&mut f) | arith::rewrite_across(&mut f) {
        passes::propagate(&mut f);
        // (What propagation joined: a remainder's parts in two blocks, a
        // loop's last `x - x / 255 * 255` read after it.)
        if !crate::switches::on("KIRE_DIVIDEND_SUM_OFF") && arith::rewrite(&mut f) {
            passes::propagate(&mut f);
        }
    }
    // `(i + i * 2) * 8`, two `lea`s for one element of 24 bytes: `i * 24`.
    passes::scaled_sums(&mut f);
    // One stack area two objects in two branches: each its own.
    split::shared_objects(&mut f, ctx);
    // Registers holding unrelated values: a variable for each.
    split::variables(&mut f);
    passes::low_bytes(&mut f);
    // (The readable view: a call whose result struct recovery typed
    // stays in its variable, which is declared with the struct (change
    // 536): `eax->f_8`, not `*(int8_t*)(f(...) + 8)`.)
    {
        let lt = ctx.local_types.borrow();
        // (A function of the binary's nothing declares: a library
        // function's result is what its prototype says, `__cxa_begin_catch`
        // the caught object.)
        let keep = |a: u64, c: &ir::Callee| {
            !ctx.compilable.get()
                && !crate::switches::on("KIRE_LOCAL_STRUCTS_OFF")
                && lt.contains_key(&a)
                && matches!(c, ir::Callee::Addr(_))
                && ctx.callee_proto(c).is_none()
        };
        // (What vtable calls' callees take off, before the calls fold:
        // change 846.)
        f.vcall_pops = vcall_pops(&f);
        split::fold_calls_keeping(&mut f, &keep);
    }
    split::coalesce(&mut f);
    split::spill_pairs(&mut f);
    split::drop_self_copies(&mut f);
    split::tail_stack_args(&mut f);
    if ctx.compilable.get() {
        if !crate::switches::on("KIRE_FLOOR_COMPILABLE_OFF") {
            split::floor_idioms(&mut f, true);
        }
    } else {
        split::floor_idioms(&mut f, false);
        split::errno_registers(&mut f, &|c| match c {
            ir::Callee::Named(n) => Some(n.clone()),
            ir::Callee::Addr(a) => (ctx.name_at)(*a),
            ir::Callee::Ptr(_) => (ctx.name_at)(ctx.via(c)?),
        });
    }
    // A switch tested by subtracting (`eax = msg - 134; if (eax == 0)`):
    // the value compared (`msg == 134`).
    chains::subtraction_chains(&mut f);
    // A stack buffer a string is built in is a char array (unless the
    // debug information says what is there).
    let described: Vec<(i64, i64)> = f
        .proto
        .as_ref()
        .map(|p| {
            p.locals
                .iter()
                .filter(|l| !l.after_prologue)
                .map(|l| (l.offset, l.offset + l.ty.size.max(1) as i64))
                .collect()
        })
        .unwrap_or_default();
    // (Of several built in one buffer the longest, and what is read of it
    // whole, `*(__m128*)&dst`: with the first one's nine bytes, "Eggplant",
    // the others wrote over what lay after it. Dear ImGui's
    // `ExampleAppDocuments::ExampleAppDocuments`. Change 1050,
    // `KIRE_FIRST_STRING_SIZE`.)
    let mut strings = strings;
    if !crate::switches::on("KIRE_FIRST_STRING_SIZE") {
        let mut most: HashMap<i64, (usize, usize)> = HashMap::default();
        for s in &strings {
            if let ir::Expr::StackAddr(o) = s.dest {
                let m = most.entry(o).or_insert((0, 0));
                *m = (m.0.max(s.bytes.len()), m.1 + 1);
            }
        }
        most.retain(|_, m| m.1 > 1);
        if !most.is_empty() {
            let mut slots: Vec<(i64, i64)> = Vec::new();
            for s in f.blocks.iter().flat_map(|b| &b.stmts) {
                for l in s.defs() {
                    if let ir::Loc::Stack(o, w) = l {
                        slots.push((o, i64::from(w)));
                    }
                }
                for e in s.exprs() {
                    e.walk(&mut |x| match x {
                        ir::Expr::Loc(ir::Loc::Stack(o, w)) => slots.push((*o, i64::from(*w))),
                        ir::Expr::Load(a, w, _) if let ir::Expr::StackAddr(o) = **a => slots.push((o, i64::from(*w))),
                        _ => {}
                    });
                }
            }
            slots.sort_unstable();
            for s in &mut strings {
                if let ir::Expr::StackAddr(o) = s.dest
                    && let Some(&(n, _)) = most.get(&o)
                {
                    let mut end = o + n as i64;
                    for &(a, w) in &slots {
                        if a >= o && a < end {
                            end = end.max(a + w);
                        }
                    }
                    s.bytes.resize((end - o) as usize, 0);
                }
            }
        }
    }
    for s in strings {
        if let ir::Expr::StackAddr(o) = s.dest
            && !described
                .iter()
                .any(|&(a, b)| a < o + s.bytes.len() as i64 && o < b)
            && !f
                .proto
                .as_ref()
                .is_some_and(|p| p.locals.iter().any(|l| l.after_prologue))
        {
            f.vars
                .entry(typing::Var::Stack(o))
                .or_insert(typing::VarInfo {
                    name: None,
                    ty: Some(built::buffer_type(&s, ctx.pe)),
                    debug: true,
                });
        }
    }
    if ctx.arm32 {
        passes::floats_chosen(&mut f);
    }
    passes::stores_of_built_vectors(&mut f);
    let two = f.proto.as_ref().is_some_and(|p| p.ret.kind == proto::TKind::Aggregate && p.ret.size == 8);
    let vector = match (ctx.x86, ctx.arm32) {
        (true, false) => Some(x86::XMM0),
        (true, true) => None,
        _ => Some(arm64::V0),
    };
    if !ctx.got.is_empty() {
        got_relative(&mut f, &ctx.got);
    }
    lanes::split(&mut f, two.then_some(2), vector, &*ctx.rodata);
    varargs::starting(&mut f, ctx.compilable.get());
    passes::alloca_addresses(&mut f);
    passes::split_jump_targets(&mut f);
    passes::merge_dispatch(&mut f);
    // (MIPS: a call through t9 holding a function's address: of it.)
    if ctx.mips.is_some() {
        for s in f.all_stmts_mut() {
            if let ir::StmtKind::Call { callee, .. } = &mut s.kind
                && let ir::Callee::Ptr(ir::Expr::Global(t)) = callee
                && (ctx.is_code)(*t)
            {
                *callee = ir::Callee::Addr(*t);
            }
        }
    }
    dump(&f, "final");
    Ok((f, bits))
}

fn decompile_inner(
    obj: &Obj,
    ctx: &Ctx,
    start: u64,
    size: u64,
    name: &str,
) -> Result<Output, String> {
    ctx.printing.set(true);
    let ir = final_ir(obj, ctx, start, size);
    ctx.printing.set(false);
    let (mut f, bits) = ir?;
    // Data its calls decode, decoded by running them.
    f.decoded = decoders::decoded(&f, obj, ctx, start);
    if let Some(note) = library_stub(obj, ctx, start) {
        f.notes.push(note);
    }
    // A C++ method without debug information: its first parameter is
    // `this` (as its demangled name says, or one parameter more than it
    // declares).
    if f.proto.is_none() && !f.params.is_empty() && !crate::switches::on("KIRE_NO_THIS") {
        let mangled = ctx.mangled.get_or_init(|| mangled_names(obj));
        let sym = match mangled.by_addr.get(&start) {
            Some(m) => m.as_str(),
            None => name,
        };
        f.this_param = cpp_method(sym, f.params.len(), mangled);
    }
    // A Rust trait method with a fixed signature: its parameters' names.
    if f.proto.is_none()
        && let Some(p) = ctx.trait_protos.get(&start)
    {
        f.named_params = p
            .params
            .iter()
            .enumerate()
            .take(f.params.len())
            .filter_map(|(k, q)| Some((k as u32, q.name.clone()?)))
            .collect();
        f.notes
            .push("parameters named as the Rust trait method its name says it implements".into());
    }

    // Parameters named by their callers (change 932).
    if f.proto.is_none()
        && let Some(k) = ctx.known_ref().get(&start)
    {
        f.caller_names = k
            .names_down
            .iter()
            .enumerate()
            .take(f.params.len())
            .filter_map(|(i, n)| Some((i as u32, n.clone()?)))
            .collect();
    }

    // MSVC's catch and `__finally` blocks, compiled as functions of their
    // own: brought in, to print in their `try` blocks.
    inline_funclets(obj, ctx, start, &mut f);

    // (Again: `final_ir`'s later passes moved calls into tests, so more
    // blocks are now tests alone, and merge.)
    if !crate::switches::on("KIRE_NO_REGIONS") && !crate::switches::on("KIRE_NO_REGIONS2") {
        passes::merge_condition_regions(&mut f);
    }
    void_param_vars(ctx, &mut f);
    tree_nodes::into_variables(ctx, &mut f);
    flag_copies(ctx, &mut f);
    whole_stores(ctx, &mut f);
    trees::tree_switches(&mut f);
    structure::merge_tests(&mut f);
    let cfg_loops = structure::Structurer::new(&f).loop_count();
    if !crate::switches::on("KIRE_NO_SPLIT") {
        f = fewest_gotos(f);
    }
    // A landing pad for a range in a catch's code that the blocks around
    // it hold: its code (end that catch, then theirs) is written there,
    // so it is said in a note, not printed again.
    if f.try_regions.iter().any(|r| r.pad.is_some()) {
        for (b, e, pad) in f.held_pads.clone() {
            let Some(pi) = f.index_of(pad) else { continue };
            // Its blocks: those only it reaches.
            let others: Vec<usize> = std::iter::once(0)
                .chain(
                    f.entry_notes
                        .keys()
                        .chain(f.entry_seeds.keys())
                        .filter(|a| **a != pad)
                        .filter_map(|a| f.index_of(*a)),
                )
                .collect();
            let mut shared = vec![false; f.blocks.len()];
            for o in others {
                for x in f.rpo_from(o) {
                    shared[x] = true;
                }
            }
            for x in f.rpo_from(pi) {
                if !shared[x] {
                    for st in &mut f.blocks[x].stmts {
                        st.kind = ir::StmtKind::Nop;
                    }
                }
            }
            f.entry_notes.remove(&pad);
            f.entry_seeds.remove(&pad);
            f.notes.push(format!(
                "landing pad for {b:#x}..{e:#x} (in a catch's code): ends that catch, then the catch of the blocks around it, as written there"
            ));
        }
        f.link();
    }
    // An epilogue nothing reaches (MSVC leaves one after a `__finally`'s
    // code), only returning a register: said in a note, not printed.
    if !f.try_regions.is_empty() && !crate::switches::on("KIRE_UNREACHED_EPILOGUE_KEEP") {
        let mut reached = vec![false; f.blocks.len()];
        let roots: Vec<usize> = std::iter::once(0)
            .chain(
                f.entry_notes
                    .keys()
                    .chain(f.entry_seeds.keys())
                    .filter_map(|a| f.index_of(*a)),
            )
            .collect();
        for r in roots {
            for x in f.rpo_from(r) {
                reached[x] = true;
            }
        }
        let mut dropped = false;
        for (i, b) in f.blocks.iter_mut().enumerate() {
            let live: Vec<&ir::Stmt> = b
                .stmts
                .iter()
                .filter(|s| !matches!(s.kind, ir::StmtKind::Nop))
                .collect();
            let bare_return = match live.as_slice() {
                [s] => match &s.kind {
                    ir::StmtKind::Return(None) => true,
                    ir::StmtKind::Return(Some(e)) => matches!(
                        match e {
                            ir::Expr::Trunc(x, _)
                            | ir::Expr::Zext(x, ..)
                            | ir::Expr::Sext(x, ..) => &**x,
                            e => e,
                        },
                        ir::Expr::Loc(_)
                    ),
                    _ => false,
                },
                _ => false,
            };
            if !reached[i] && b.preds.is_empty() && bare_return {
                for st in &mut b.stmts {
                    st.kind = ir::StmtKind::Nop;
                }
                dropped = true;
            }
        }
        if dropped {
            f.notes
                .push("an epilogue nothing reaches (only a return) left out".into());
        }
    }
    let mut st = structure::Structurer::new(&f);
    let mut nodes = st.run();
    if crate::switches::on("KIRE_NODES_DEBUG") {
        for (i, b) in f.blocks.iter().enumerate() {
            eprintln!("block {i} {:#x} succs {:?} preds {:?} last {:?}", b.start, b.succs, b.preds, b.stmts.last().map(|s| &s.kind));
        }
        eprintln!("{nodes:#?}");
    }
    // (`goto`s to short code that goes on as the code after them would:
    // that code repeated. Change 938.)
    // (And a `case` that only jumps to another's start: one case with both
    // values. Change 939.)
    structure::merge_goto_cases(&mut nodes);
    // (Code only one `goto` reaches, moved into its place. Change 942.)
    structure::move_goto_tails(&mut nodes);
    let mut left = structure::copy_goto_tails(&mut nodes, &f);
    // (Code nothing reaches, left after a `goto` or `return`. Change 943.)
    // (Not where `try` regions or other ways in than the entry are, which
    // the unwinder enters: as the printer's own, change 685.)
    if f.try_regions.is_empty() && f.entry_seeds.is_empty() && structure::drop_unreached(&mut nodes) > 0 {
        left = structure::goto_targets(&nodes);
    }
    structure::merge_same_cases(&mut nodes, &f, &left);
    let gotos: crate::hmap::HashSet<usize> = st.gotos.iter().copied().filter(|b| left.contains(b)).collect();
    if crate::switches::on("KIRE_GOTO_STATS") {
        for r in st.goto_report() {
            eprintln!("GOTO {r}");
        }
    }
    // The code of `try` blocks' clauses: out of the end, into the blocks.
    let clause_code: Vec<u64> = f
        .try_regions
        .iter()
        .flat_map(|r| r.clauses.iter().map(|c| c.1))
        .chain(f.filters.values().copied())
        .collect();
    let mut filters: crate::hmap::HashMap<u64, ir::Expr> = Default::default();
    let mut handlers = if clause_code.is_empty() || crate::switches::on("KIRE_TRY_BLOCKS_OFF") {
        Default::default()
    } else {
        // (`__except` handlers in the function, which go back to the code
        // after their block.)
        let back: Vec<u64> = f
            .try_regions
            .iter()
            .filter(|r| r.seh)
            .flat_map(|r| {
                r.clauses
                    .iter()
                    .filter(|c| c.0.starts_with("__except"))
                    .map(|c| c.1)
            })
            .collect();
        // (Targets only cleanups go to: no catch.)
        let cleanups: Vec<u64> = clause_code
            .iter()
            .copied()
            .filter(|t| {
                f.try_regions
                    .iter()
                    .flat_map(|r| &r.clauses)
                    .filter(|c| c.1 == *t)
                    .all(|c| c.0 == "cleanup")
            })
            .collect();
        let mut handlers = structure::take_handlers(&mut nodes, &f, &clause_code, &back, &cleanups);
        // (A filter that is one expression: in the `__except`'s brackets.
        // Another: shown at the end, as it was.)
        for (t, c) in f.filters.clone() {
            let Some(mut body) = handlers.remove(&c) else { continue };
            let at = f.index_of(c);
            match (filter_expression(&f, &body), at) {
                (Some(e), Some(i)) => {
                    f.blocks[i].stmts = vec![ir::Stmt::new(filter_value(e.clone()), c)];
                    filters.insert(t, e);
                }
                _ => {
                    for st in f.blocks.iter_mut().flat_map(|b| &mut b.stmts) {
                        filter_returned(st);
                    }
                    body.iter_mut().for_each(|n| {
                        if let structure::Node::Stmt(s) = n {
                            filter_returned(s);
                        }
                    });
                    if let Some(n) = f.entry_notes.get(&c) {
                        nodes.push(structure::Node::Comment(format!("{n}:")));
                    }
                    nodes.extend(body);
                }
            }
        }
        structure::repeat_handler_tails(&mut handlers);
        handlers
    };
    // A landing pad's code for each clause: where its selector tests lead
    // for the clause's value (each clause's code then has a place of its
    // own); a pad whose tests don't all say is left as it was.
    let mut next_key = u64::MAX;
    let mut decided: Vec<Option<Vec<Vec<structure::Node>>>> = Vec::new();
    for r in &f.try_regions {
        let Some((reg, sels)) = r.pad.clone() else {
            decided.push(None);
            continue;
        };
        let pad = r.clauses.first().and_then(|c| handlers.get(&c.1)).cloned();
        // (Each decided: none still reading the selector, through a copy
        // of it as GCC makes for nested blocks.)
        let bodies: Option<Vec<Vec<structure::Node>>> = pad.and_then(|pad| {
            let copies = if crate::switches::on("KIRE_PAD_NESTING_OFF") {
                Vec::new()
            } else {
                structure::selector_copies(&pad, &f, reg)
            };
            sels.iter()
                .map(|&s| structure::select(&pad, reg, &copies, s))
                .collect::<Option<Vec<_>>>()
                .filter(|bs| !bs.iter().any(|b| structure::reads_reg(b, &f, reg, &copies)))
        });
        decided.push(Some(bodies.unwrap_or_default()));
    }
    for (r, d) in f.try_regions.iter_mut().zip(decided) {
        let Some(bodies) = d else { continue };
        if bodies.is_empty() {
            r.pad = None;
            r.clauses.clear();
            continue;
        }
        for (c, b) in r.clauses.iter_mut().zip(bodies) {
            c.1 = next_key;
            handlers.insert(next_key, b);
            next_key -= 1;
        }
    }
    f.try_regions.retain(|r| !r.clauses.is_empty());
    let conv = f.conv;
    let go_abi = ctx.go_abi;
    // (Names the source gave its own variables, `v1` on AArch64: the
    // register's variable is `v1_r` there. Change 1007,
    // `KIRE_REG_NAMES_SHARED`.)
    let given: std::collections::HashSet<String> = if crate::switches::on("KIRE_REG_NAMES_SHARED") {
        Default::default()
    } else {
        f.vars
            .values()
            .filter_map(|v| v.name.clone())
            .chain(f.proto.iter().flat_map(|p| p.locals.iter().map(|l| l.name.clone())))
            // (A parameter's name is `KIRE_REG_PARAM_WIDTHS_OFF`'s.)
            .filter(|n| !f.param_decls.iter().flatten().any(|p| p.0 == *n))
            .collect()
    };
    let reg_name = move |r: u8, w: u8| {
        let n = match conv {
            Conv::GoAmd64 if r == 14 => "g".to_string(),
            Conv::GoArm64 if r == 28 => "g".to_string(),
            Conv::Aapcs64 if go_abi && r == 28 => "g".to_string(),
            Conv::Aapcs64 | Conv::GoArm64 => arm64::reg_name(r, w),
            Conv::Aapcs32 => arm32::reg_name(r, w),
            Conv::O32 => mips::reg_name(r, w),
            Conv::RiscV32 | Conv::RiscV64 => riscv::reg_name(r, w),
            _ => x86::reg_name(r, bits, w),
        };
        if given.contains(&n) { n + "_r" } else { n }
    };
    // What catch clauses catch, in the variables the runtime puts it in
    // (a reference's address).
    for (ty, o) in f
        .try_regions
        .iter()
        .flat_map(|r| r.objs.iter().flatten().cloned())
        .collect::<Vec<_>>()
    {
        let text = ty.trim_end_matches('&').trim();
        let text = if ty.ends_with('&') {
            format!("{text}*")
        } else {
            text.to_string()
        };
        let parsed = ctx.types.borrow().parse_type(&text, ctx.abi);
        if let Some(t) = parsed {
            f.vars
                .entry(typing::Var::Stack(o))
                .or_insert(typing::VarInfo {
                    name: None,
                    ty: Some(t),
                    debug: true,
                });
        }
    }
    // Names and types people gave the variables.
    user_vars_into(ctx, start, &mut f, &reg_name);
    recheck_float_slots(&mut f);
    if ctx.compilable.get() {
        names_apart_from_types(ctx, &mut f);
    }
    string_tables::say(&mut f, ctx);
    let mut printer = print::Printer::new(&f, ctx, &reg_name, &gotos);
    printer.handler_nodes = handlers;
    printer.filters = filters;
    // A window or dialog procedure (its parameters printed `msg`,
    // `wparam`): each message's own code.
    let dispatch = window_procedure(&printer.param_names())
        .or_else(|| {
            (!crate::switches::on("KIRE_PARAM_COPY_NAMES_OFF"))
                .then(|| printer.window_params())
                .flatten()
        })
        .map(|(m, w)| {
            let ids: Vec<u64> = ctx
                .resources
                .keys()
                .filter(|(k, _)| {
                    matches!(
                        k,
                        crate::strings::ResKind::Command | crate::strings::ResKind::Control(_)
                    )
                })
                .map(|(_, v)| *v)
                .collect();
            let callee_name = |c: &ir::Callee| match c {
                ir::Callee::Named(n) => Some(
                    n.trim_start_matches("__imp_")
                        .trim_start_matches('_')
                        .split('@')
                        .next()
                        .unwrap_or(n)
                        .to_string(),
                ),
                ir::Callee::Addr(a) => {
                    Some((ctx.name_at)(*a).unwrap_or_else(|| format!("sub_{a:x}")))
                }
                ir::Callee::Ptr(_) => None,
            };
            dispatch::handlers(&f, m, w, &ids, &|a, n| (ctx.read)(a, n), &callee_name)
        })
        .unwrap_or_default();
    let vars = printer.vars();
    let (mut text, mut map, data) = printer.function(name, start, &nodes);
    if !ctx.compilable.get() {
        text = print::throws::as_source(text, &mut map);
        text = inlined::named_strings(text);
        // (Names as the source has them, debug information's.)
        if f.proto.as_ref().is_some_and(|p| {
            matches!(p.source, "dwarf" | "pdb") && p.params.first().is_some_and(|q| q.name.as_deref() == Some("this"))
        }) {
            let made = |n: &str| n.strip_prefix("f_").is_some_and(|x| !x.is_empty() && x.bytes().all(|c| c.is_ascii_hexdigit()));
            text = print::this::left_out(text, made);
        }
    }
    map.sort();
    map.dedup_by_key(|m| m.0);
    Ok(Output {
        text,
        map,
        vars,
        data,
        tables: f.jump_tables.clone(),
        cfg_loops,
        low_sp: f.low_sp,
        dispatch,
        decoded: f.decoded.clone(),
    })
}

/// A block that only returns a register, reached from blocks that each set
/// it to a number last: each of them returns its number instead.
fn split_returned_numbers(g: &mut passes::Func) {
    use ir::{Expr, StmtKind};
    // (One set in the same block: `result = 1; return (int32_t)result;`.)
    for b in &mut g.blocks {
        let Some(k) = b
            .stmts
            .iter()
            .rposition(|s| matches!(s.kind, StmtKind::Return(Some(_))))
        else {
            continue;
        };
        let StmtKind::Return(Some(e)) = &b.stmts[k].kind else {
            continue;
        };
        let inner = match e {
            Expr::Zext(x, ..) | Expr::Sext(x, ..) | Expr::Trunc(x, ..) => &**x,
            e => e,
        };
        let Expr::Loc(l) = inner else { continue };
        let l = *l;
        let Some(j) = b.stmts[..k].iter().rposition(|s| s.defs().contains(&l)) else {
            continue;
        };
        if let StmtKind::Assign(_, v @ Expr::Const(..)) = &b.stmts[j].kind {
            b.stmts[k].kind = StmtKind::Return(Some(v.clone()));
        }
    }
    let mut changed = false;
    for ri in 0..g.blocks.len() {
        let live: Vec<&ir::Stmt> = g.blocks[ri]
            .stmts
            .iter()
            .filter(|s| !matches!(s.kind, StmtKind::Nop))
            .collect();
        let [ret] = live.as_slice() else { continue };
        let StmtKind::Return(Some(e)) = &ret.kind else {
            continue;
        };
        let Expr::Loc(l) = (match e {
            Expr::Zext(x, ..) | Expr::Sext(x, ..) | Expr::Trunc(x, ..) => &**x,
            e => e,
        }) else {
            continue;
        };
        let (l, ret) = (*l, (*ret).clone());
        let rstart = g.blocks[ri].start;
        let preds = g.blocks[ri].preds.clone();
        let mut split = 0;
        for &p in &preds {
            if p == ri {
                continue;
            }
            let b = &mut g.blocks[p];
            let Some(k) = b.stmts.iter().rposition(|s| s.defs().contains(&l)) else {
                continue;
            };
            let StmtKind::Assign(_, v @ Expr::Const(..)) = &b.stmts[k].kind else {
                continue;
            };
            let v = v.clone();
            let last = b
                .stmts
                .iter()
                .rposition(|s| !matches!(s.kind, StmtKind::Nop));
            let tail = match last.map(|i| &b.stmts[i].kind) {
                Some(StmtKind::Jump(t)) if *t == rstart => last,
                Some(StmtKind::Jump(_) | StmtKind::Branch(..) | StmtKind::Return(_)) => continue,
                _ => None,
            };
            let mut r = ret.clone();
            r.kind = StmtKind::Return(Some(v));
            match tail {
                Some(i) => b.stmts[i] = r,
                None => b.stmts.push(r),
            }
            changed = true;
            split += 1;
        }
        // (Nothing goes there any more: no code left.)
        if split > 0 && split == preds.len() {
            for st in &mut g.blocks[ri].stmts {
                st.kind = StmtKind::Nop;
            }
        }
    }
    if changed {
        g.link();
    }
}

/// Blocks the compiler shared between paths copied back where that saves
/// `goto`s: all at once, else one by one (in smaller functions); kept only
/// when there are fewer.
fn fewest_gotos(mut f: passes::Func) -> passes::Func {
    let rounds: usize = crate::switches::var("KIRE_SPLIT_ROUNDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(12);
    // (Copies that leave as many: one may let the next save one.)
    let ties = !crate::switches::on("KIRE_SPLIT_NO_TIES");
    let limit: usize = crate::switches::var("KIRE_SPLIT_LIMIT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(600);
    // (Copies can make tests that only lead to each other.)
    let remerge = |g: &mut passes::Func| {
        if !crate::switches::on("KIRE_SPLIT_NO_REMERGE") {
            passes::merge_condition_regions(g);
        }
    };
    let count = |g: &passes::Func| {
        let mut st = structure::Structurer::new(g);
        let nodes = st.run_for_gotos();
        (structure::count_gotos(&nodes), st.gotos.clone())
    };
    let (mut gotos, mut targets) = count(&f);
    let mut best: Option<(passes::Func, usize)> = None;
    let orig = ties.then(|| f.clone());
    let mut tried: crate::hmap::HashSet<usize> = Default::default();
    // (Fewest copies first: one block copied that saves as many `goto`s as
    // copying them all, the smallest, rather than every candidate at once:
    // gcc's `lua_isnumber` had its shared tail copied into each way in,
    // where copying one small block on two ways leaves none.)
    let smallest = !crate::switches::on("KIRE_SPLIT_ALL_FIRST");
    for _ in 0..rounds {
        if gotos == 0 {
            break;
        }
        let cands = structure::split_candidates(&f, &targets);
        if smallest {
            let mut pick: Option<(usize, usize, passes::Func, crate::hmap::HashSet<usize>)> = None;
            // (A block, or a tail of several with its tests and loops:
            // change 938.)
            for (&c, region) in cands.iter().take(32).flat_map(|c| [(c, false), (c, true)]) {
                let mut g = f.clone();
                let cost = if !region && structure::split_shared(&mut g, &[c]) {
                    structure::copy_cost(&f, c)
                } else if region && structure::split_region(&mut g, c) {
                    structure::region_cost(&f, c)
                } else {
                    continue;
                };
                remerge(&mut g);
                let (after, t2) = count(&g);
                if after < gotos && pick.as_ref().is_none_or(|p| (after, cost) < (p.0, p.1)) {
                    pick = Some((after, cost, g, t2));
                }
            }
            if let Some((after, _, g, t2)) = pick {
                (f, gotos, targets) = (g, after, t2);
                best = Some((f.clone(), gotos));
                continue;
            }
        }
        let mut g = f.clone();
        if structure::split_shared(&mut g, &cands) {
            remerge(&mut g);
            let (after, t2) = count(&g);
            if after < gotos {
                (f, gotos, targets) = (g, after, t2);
                best = Some((f.clone(), gotos));
                continue;
            }
        }
        if f.blocks.len() > limit {
            break;
        }
        let mut moved = false;
        let mut tie: Option<(passes::Func, usize, crate::hmap::HashSet<usize>, usize)> = None;
        for (&c, region) in cands.iter().take(32).flat_map(|c| [(c, false), (c, true)]) {
            let mut g = f.clone();
            let done = if region {
                structure::split_region(&mut g, c)
            } else {
                structure::split_shared(&mut g, &[c])
            };
            if !done {
                continue;
            }
            remerge(&mut g);
            let (after, t2) = count(&g);
            if after < gotos {
                (f, gotos, targets) = (g, after, t2);
                best = Some((f.clone(), gotos));
                moved = true;
                break;
            }
            if ties && after == gotos && tie.is_none() && !tried.contains(&c) {
                tie = Some((g, after, t2, c));
            }
        }
        if !moved {
            let Some((g, after, t2, c)) = tie else { break };
            tried.insert(c);
            (f, gotos, targets) = (g, after, t2);
        }
    }
    // The fewest found (ties alone gain nothing: as it was).
    match (best, orig) {
        (Some((g, _)), _) => f = g,
        (None, Some(o)) => f = o,
        _ => {}
    }
    f
}

/// A struct declaration for the pointer `var` of the function at `start`
/// (`a1`, `rbx`, `rax_2`, `var_18`, as the decompiled code calls it), from
/// the offsets it is read and written at; the struct is called `name`.
pub fn struct_from_usage(
    obj: &Obj,
    ctx: &Ctx,
    start: u64,
    size: u64,
    var: &str,
    name: &str,
) -> Result<String, String> {
    let (f, bits) = final_ir(obj, ctx, start, size)?;
    let conv = f.conv;
    let go_abi = ctx.go_abi;
    let reg_name = move |r: u8, w: u8| match conv {
        Conv::GoAmd64 if r == 14 => "g".to_string(),
        Conv::GoArm64 if r == 28 => "g".to_string(),
        Conv::Aapcs64 if go_abi && r == 28 => "g".to_string(),
        Conv::Aapcs64 | Conv::GoArm64 => arm64::reg_name(r, w),
        Conv::Aapcs32 => arm32::reg_name(r, w),
        Conv::O32 => mips::reg_name(r, w),
        Conv::RiscV32 | Conv::RiscV64 => riscv::reg_name(r, w),
        _ => x86::reg_name(r, bits, w),
    };
    let var = var.trim();
    let p = match var.strip_prefix('a').and_then(|n| n.parse::<u32>().ok()) {
        Some(n) if n >= 1 && (n as usize) <= f.params.len() => recover::Pointer {
            vars: recover::param_places(&f, n - 1),
            param: Some(n - 1),
        },
        _ => recover::Pointer {
            vars: vec![
                var_key(var, &f, &reg_name).ok_or_else(|| format!("no variable {var} here"))?,
            ],
            param: None,
        },
    };
    // Its use here, and in the functions it is passed to (two levels
    // down).
    let mut use_ = recover::usage(&f, &p);
    let mut seen: crate::hmap::HashSet<u64> = crate::hmap::HashSet::from_iter([start]);
    let mut todo: Vec<(u64, u32, u32)> = recover::passed_to(&f, &p)
        .into_iter()
        .map(|(t, k)| (t, k, 1))
        .collect();
    while let Some((t, k, depth)) = todo.pop() {
        if !seen.insert(t) {
            continue;
        }
        // Its size isn't known here: followed from its start.
        let Ok((g, _)) = final_ir(obj, ctx, t, 0) else {
            continue;
        };
        let q = recover::Pointer {
            vars: recover::param_places(&g, k),
            param: Some(k),
        };
        if depth < 2 {
            todo.extend(
                recover::passed_to(&g, &q)
                    .into_iter()
                    .map(|(t, k)| (t, k, depth + 1)),
            );
        }
        use_.merge(recover::usage(&g, &q));
    }
    // If the pointer already has a known struct type (or `name` is already a
    // declared struct in `ctx.types`), merge its existing fields and offer
    // only the missing ones.
    let types = ctx.types.borrow();
    let user_ty_name = ctx
        .user_vars
        .borrow()
        .get(&start)
        .and_then(|vs| vs.iter().find(|v| v.var == var || v.name.as_deref() == Some(var)))
        .and_then(|v| v.ty.as_deref())
        .map(|t| {
            let s = t.trim().trim_end_matches('*').trim();
            s.strip_prefix("struct ").unwrap_or(s).to_string()
        });
    let existing = types
        .records
        .get(name)
        .or_else(|| user_ty_name.as_deref().and_then(|s| types.records.get(s)));
    let merged_name = existing.map(|r| r.name.as_str()).unwrap_or(name);
    use_.declare_merging(merged_name, f.full, existing)
        .map_err(|e| format!("{var}: {e}"))
}

/// Does the function at `a` return a float, as far as its prototype or the
/// analysis says (None: nothing known)?
/// Whether the function at `a` returns a 64-bit integer, by its prototype
/// (on 32-bit code: in edx:eax, r1:r0).
pub fn returns_int64(ctx: &Ctx, a: u64) -> bool {
    ctx.callee_proto(&ir::Callee::Addr(a)).is_some_and(|p| {
        p.ret.size == 8 && matches!(p.ret.kind, proto::TKind::Int | proto::TKind::Uint)
    })
}

/// How wide the `float` or `double` one of the binary's functions gives
/// is, as the C declares it (`float_ret`).
pub fn float_result_width(ctx: &Ctx, a: u64) -> Option<u8> {
    if returns_float(ctx, a) != Some(true) {
        return None;
    }
    let size = match ctx.callee_proto(&ir::Callee::Addr(a)) {
        Some(p) => p.ret.size,
        None if crate::switches::on("KIRE_FLOAT_DECL_OFF") => 8,
        None => ctx.known_ref().get(&a).and_then(|s| s.ret_type.as_ref()).map_or(8, |t| t.size),
    };
    matches!(size, 4 | 8).then_some(size as u8)
}

pub fn returns_float(ctx: &Ctx, a: u64) -> Option<bool> {
    if let Some(p) = ctx.callee_proto(&ir::Callee::Addr(a)) {
        return Some(!p.ret.is_void() && p.ret.is_float());
    }
    let from = |s: &passes::Summary| match &s.ret_type {
        Some(t) => t.is_float(),
        // (In xmm0 or on the x87 stack; in rax or nowhere, not. AArch64's
        // v0, 32-bit ARM's d0 and MIPS's $f0 too, unless
        // `KIRE_RETURNS_FLOAT_X86_ONLY`: change 489.)
        None => matches!(s.ret, Some(ir::Loc::Reg(r)) if r == 16 || r == simplify::FPU0
            || (!crate::switches::on("KIRE_RETURNS_FLOAT_X86_ONLY")
                && if ctx.x86 {
                    false
                } else if ctx.mips.is_some() {
                    r == mips::D0
                } else if ctx.arm32 {
                    r == arm32::D0
                } else {
                    r == arm64::V0
                })),
    };
    if let Some(s) = ctx.known_ref().get(&a) {
        return Some(from(s));
    }
    let sums = ctx.summaries.borrow();
    let s = sums.iter().find(|(k, _)| k.0 == a)?.1.as_ref()?;
    Some(from(s))
}

#[cfg(test)]
mod static_local_tests {
    #[test]
    fn named_by_their_function() {
        let n = |s: &str| super::static_local(s);
        assert_eq!(n("ns::Exp::Blank()::e").as_deref(), Some("ns::Exp::Blank::e"));
        assert_eq!(n("guard variable for ns::f(int, a::b const&)::e").as_deref(), Some("ns::f::e_guard"));
        assert_eq!(n("reference temporary #0 for C::g() const::x").as_deref(), Some("C::g::x_temp"));
        assert_eq!(n("ns::(anonymous namespace)::x"), None);
        assert_eq!(n("C::g() const"), None);
        assert_eq!(n("f(int)::{lambda()#1}::operator()() const"), None);
    }
}

/// Functions (address, size, name) decompiled on all cores, in order: each
/// one's text, or why it couldn't be.
pub fn decompile_many(
    obj: &Obj,
    ctx: &Ctx,
    funcs: &[(u64, u64, String)],
) -> Vec<Result<String, String>> {
    let mut threads = analysis::cores()
        .clamp(1, 16)
        .min(funcs.len().max(1));
    if let Some(cap) = crate::util::active_thread_cap() {
        threads = threads.min(cap).max(1);
    }
    // The next one to do (sizes vary too much to split them evenly).
    let next = std::sync::atomic::AtomicUsize::new(0);
    let mut out: Vec<(usize, Result<String, String>)> = std::thread::scope(|sc| {
        let jobs: Vec<_> = (0..threads)
            .map(|_| {
                let ctx = ctx.fork();
                let next = &next;
                crate::util::spawn_scoped(sc, move || {
                    let mut done = Vec::new();
                    loop {
                        let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let Some((a, size, name)) = funcs.get(i) else {
                            break;
                        };
                        done.push((i, decompile(obj, &ctx, *a, *size, name).map(|o| o.text)));
                    }
                    done
                })
            })
            .collect();
        jobs.into_iter()
            .flat_map(|j| j.join().unwrap_or_default())
            .collect()
    });
    out.sort_by_key(|x| x.0);
    out.into_iter().map(|x| x.1).collect()
}

/// Decompile matching classes or methods from a Dalvik `.dex` file, using an optional
/// `resources.arsc` table to annotate `0x7f...` resource IDs as `R.type.name`.
pub fn dump_dex_with_resources(
    dex: &crate::dex::DexFile,
    pattern: &str,
    rt: Option<&crate::dex::arsc::ResourceTable>,
    out: &mut String,
) {
    for cls in &dex.classes {
        let full_cls = cls.full_java_name();
        let (_, simple) = cls.package_and_simple_name();
        if !pattern.is_empty() && matches(&full_cls, 0, pattern) {
            out.push_str(&crate::dex::decompile::decompile_class_with_resources(
                dex, cls, rt,
            ));
            out.push('\n');
            continue;
        }
        for m in cls.all_methods() {
            let Some(code) = &m.code else { continue };
            let mname = dex
                .method_id(m)
                .map(|mid| mid.name.as_str())
                .unwrap_or("unknown");
            let disp = format!("{simple}.{mname}");
            if matches(&disp, code.code_offset, pattern) || matches(mname, code.code_offset, pattern)
            {
                out.push_str(&crate::dex::decompile::decompile_method_with_resources(
                    dex, cls, m, rt,
                ));
                out.push('\n');
            }
        }
    }
}

/// `kire --decompile`: each function as pseudo-C.
#[allow(clippy::too_many_arguments)]
pub fn dump(
    obj: &Obj,
    pattern: &str,
    only: &[String],
    start: Option<u64>,
    stop: Option<u64>,
    demangle: bool,
    debug: Option<&crate::debuginfo::DebugInfo>,
    declarations: Option<&str>,
    compile: bool,
    out: &mut String,
) {
    use std::fmt::Write as _;
    // Lua and WebAssembly: the functions whose name or address matches,
    // each by its own decompiler (the whole file goes to the chunk's or
    // module's decompiler in main.rs).
    if let Some(chunk) = obj.lua() {
        for p in chunk.all_protos() {
            if matches(&p.name, p.code_offset, pattern) {
                out.push_str(&crate::lua::decompile::decompile_proto(p, chunk.version));
                out.push('\n');
            }
        }
        return;
    }
    if let Some(wm) = obj.wasm() {
        for f in &wm.funcs {
            if matches(&f.name, f.code_offset, pattern) {
                out.push_str(&crate::wasm::decompile::decompile_func(wm, f));
                out.push('\n');
            }
        }
        return;
    }
    if let Some(pyc) = obj.pyc() {
        for f in &pyc.funcs {
            if matches(&f.display_name, f.vma, pattern) || matches(&f.code.name, f.vma, pattern) {
                out.push_str(&crate::pyc::decompile::decompile_func(pyc, f));
                out.push('\n');
            }
        }
        return;
    }
    if let Some(dex) = obj.dex() {
        let rt = crate::dex::arsc::ResourceTable::load_sibling_for_dex(&obj.path);
        dump_dex_with_resources(dex, pattern, rt.as_ref(), out);
        return;
    }
    if obj.file.is_none() {
        return;
    }
    let found = crate::functions::find(obj, true, debug);
    let names = names_of(obj, &found, demangle);
    let names2 = names.clone();
    // Data symbols and functions, for addresses inside them.
    let mut sized = sized_symbols(obj);
    sized.extend(found.data.iter().filter(|d| d.1 > 0).cloned());
    sized.extend(found.list.iter().filter(|f| f.size > 0).map(|f| {
        (
            f.address,
            f.size,
            names.get(&f.address).cloned().unwrap_or_else(|| f.label()),
        )
    }));
    let mut ctx = context_with(obj, Box::new(move |a| names2.get(&a).cloned()), sized);
    ctx.demangled = demangle && !compile && !crate::switches::on("KIRE_SLOT_NAMES_MANGLED");
    if demangle && !crate::switches::on("KIRE_STRING_ARGS_UNSAID") {
        let stub = |f: &crate::functions::Function| Some((f.address, f.import.as_ref()?.name.clone()));
        ctx.import_names = std::sync::Arc::new(found.list.iter().filter_map(stub).collect());
    }
    // Direct `call` targets, so a basic-block-reordered function's chunks
    // (jumped to, never called) can be told from a tail-called function.
    let called: crate::hmap::HashSet<u64> = found
        .calls
        .iter()
        .filter(|c| !c.tail)
        .filter_map(|c| c.target)
        .chain(found.list.iter().filter(|f| f.exported).map(|f| f.address))
        .collect();
    ctx.called = Some(std::sync::Arc::new(move |a| called.contains(&a)));
    let mut starts: Vec<u64> = found.list.iter().map(|f| f.address).collect();
    starts.sort_unstable();
    starts.dedup();
    ctx.starts = std::sync::Arc::new(starts);
    // Types: from debug information, and the declarations given.
    let mut protos = if !crate::switches::on("KIRE_NO_PROTOS") {
        debug_protos(obj, debug)
    } else {
        HashMap::default()
    };
    let mut env = debug_env_of(&crate::types::find(obj, debug), ctx.abi);
    if let Some(text) = declarations {
        let (mine, errors) = ctypes::parse_header(text, ctx.abi, &env);
        for e in errors {
            let _ = writeln!(out, "// declarations, line {}: {}", e.line, e.message);
        }
        env.extend(&mine);
        // Prototypes of the binary's functions, by name.
        for f in &found.list {
            let n = names.get(&f.address).cloned().unwrap_or_else(|| f.label());
            if let Some(p) = mine
                .funcs
                .get(&n)
                .or_else(|| mine.funcs.get(qualified_name(&n)))
            {
                protos.insert(f.address, p.clone());
            }
        }
    }
    // (Each function the types of its own file, as in a project. Change
    // 983.)
    if !env.unit_defs.is_empty() {
        let of = protos.iter().filter_map(|(a, p)| Some((*a, p.file.as_ref()?.to_string())));
        ctx.set_unit_files(env.files_of(of));
    }
    ctx.set_types(std::sync::Arc::new(env));
    ctx.set_protos(protos);
    if !crate::switches::on("KIRE_NO_ANALYSIS") {
        let t0 = std::time::Instant::now();
        let a = analyze_found(obj, &ctx, &found);
        if crate::switches::on("KIRE_DECOMPILE_TIME") {
            eprintln!(
                "analysis: {} functions in {:.3}s",
                a.summaries.len(),
                t0.elapsed().as_secs_f64()
            );
        }
        // The structs recovered, when the whole program is shown.
        if pattern.is_empty() && start.is_none() && stop.is_none() && !a.structs.decls.is_empty() && !compile {
            let _ = writeln!(
                out,
                "\n// Structs from how the program uses its pointers (names and fields made up).\n"
            );
            out.push_str(a.structs.decls.trim_end());
            out.push('\n');
        }
        ctx.use_analysis(a);
    }
    if !compile {
        let _ = writeln!(out);
    }
    ctx.compilable.set(compile);
    let mut texts: Vec<String> = Vec::new();
    for f in &found.list {
        if f.import.is_some()
            || !(only.is_empty() || only.contains(&f.section_name))
            || start.is_some_and(|s| f.address < s)
            || stop.is_some_and(|s| f.address >= s)
        {
            continue;
        }
        let name = names.get(&f.address).cloned().unwrap_or_else(|| f.label());
        if !matches(&name, f.address, pattern) && !matches(&f.label(), f.address, pattern) {
            continue;
        }
        let t0 = std::time::Instant::now();
        let r = decompile(obj, &ctx, f.address, f.size, &name);
        if crate::switches::on("KIRE_DECOMPILE_TIME") {
            eprintln!("{:8.3} {name}", t0.elapsed().as_secs_f64());
        }
        match r {
            Ok(o) if compile => texts.push(o.text),
            Ok(o) => {
                out.push_str(&o.text);
                out.push('\n');
            }
            Err(e) if compile => texts.push(format!(
                "// {name} at {:#x}: not decompiled: {e}\n",
                f.address
            )),
            Err(e) => {
                let _ = writeln!(out, "// {name} at {:#x}: {e}\n", f.address);
            }
        }
    }
    if compile {
        let funcs: Vec<(String, u64)> = found
            .list
            .iter()
            .map(|f| {
                (
                    names.get(&f.address).cloned().unwrap_or_else(|| f.label()),
                    f.address,
                )
            })
            .collect();
        out.push_str(&compilable(&ctx, &texts, &funcs, &sized_symbols(obj)));
    }
}

/// A string the code builds with stores (see `built`), for the strings
/// list.
#[derive(Clone, Debug)]
pub struct BuiltString {
    /// The instructions that write it, in order.
    pub addrs: Vec<u64>,
    pub text: String,
    /// Bytes a character (1; 2 or 4 for wide text).
    pub unit: u8,
    /// Bytes written.
    pub bytes: usize,
}

/// The strings the functions build with stores, at least `min_len`
/// characters.
pub fn built_strings(
    obj: &Obj,
    found: &crate::functions::Functions,
    min_len: usize,
) -> Vec<BuiltString> {
    built_strings_but(obj, found, min_len, &Default::default())
}

/// The architectures whose code `built` reads.
fn builds_strings(obj: &Obj) -> bool {
    matches!(obj.arch, Arch::X86 | Arch::X86_64 | Arch::Aarch64) && obj.file.is_some() && !obj.relocatable
}

/// `built_strings`, but not for the functions in `done` (looked at by the
/// whole-program analysis already, `built_from_lifted`).
pub fn built_strings_but(
    obj: &Obj,
    found: &crate::functions::Functions,
    min_len: usize,
    done: &crate::hmap::HashSet<u64>,
) -> Vec<BuiltString> {
    if !builds_strings(obj) {
        return Vec::new();
    }
    let names = names_of(obj, found, false);
    let ctx = context_with(obj, Box::new(move |a| names.get(&a).cloned()), Vec::new());
    let funcs: Vec<(u64, u64)> = found
        .list
        .iter()
        .filter(|f| f.import.is_none() && (ctx.is_code)(f.address) && !done.contains(&f.address))
        .map(|f| (f.address, f.size))
        .collect();
    let threads = analysis::cores().clamp(1, 16);
    // The functions taken a few at a time by whichever thread is free
    // (not a fixed share each: libcef.dll's run went on for an hour on
    // one core, the other threads done with theirs); how far, every 30
    // seconds with `--progress`. `KIRE_STRINGS_SHARES_OFF`: fixed shares,
    // as before change 445.
    let dynamic = !crate::switches::on("KIRE_STRINGS_SHARES_OFF");
    let chunk = if dynamic { 64 } else { funcs.len().div_ceil(threads).max(1) };
    let next = std::sync::atomic::AtomicUsize::new(0);
    let parts: Vec<&[(u64, u64)]> = funcs.chunks(chunk).collect();
    let workers = if dynamic { threads.min(parts.len()) } else { parts.len() };
    let mut out: Vec<BuiltString> = std::thread::scope(|sc| {
        let jobs: Vec<_> = (0..workers)
            .map(|w| {
                let ctx = ctx.fork();
                let (next, parts, funcs) = (&next, &parts, &funcs);
                crate::util::spawn_scoped(sc, move || {
                    let mut out = Vec::new();
                    loop {
                        // (Fixed shares: each worker its own, once.)
                        let k = if dynamic {
                            next.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                        } else {
                            w
                        };
                        let Some(part) = parts.get(k) else { break };
                        if dynamic {
                            crate::progress::tick(
                                "strings the code builds: functions read",
                                (k * chunk).min(funcs.len()),
                                funcs.len(),
                            );
                        }
                        for &(start, size) in *part {
                            let Some((f, _)) = lifted(obj, &ctx, start, size) else {
                                continue;
                            };
                            if f.blocks.len() > 2000 {
                                continue;
                            }
                            for s in built::find(&f.blocks, &ctx, min_len.max(3)) {
                                out.push(BuiltString {
                                    addrs: s.addrs,
                                    text: s.text,
                                    unit: s.unit,
                                    bytes: s.bytes.len(),
                                });
                            }
                        }
                        if !dynamic {
                            break;
                        }
                    }
                    out
                })
            })
            .collect();
        jobs.into_iter()
            .flat_map(|j| j.join().unwrap_or_default())
            .collect()
    });
    out.sort_by_key(|s| s.addrs.first().copied());
    out.dedup_by_key(|s| s.addrs.first().copied());
    out
}

/// The strings the functions the whole-program analysis lifted build
/// (its lifted functions, as it ends: `built_strings` had lifted every
/// function again, a second time over Spotify's libcef.dll's 780,000), at
/// least 3 characters (the strings list takes its own fewest after); and
/// the functions looked at. Since change 446.
pub(crate) fn built_from_lifted(
    obj: &Obj,
    ctx: &Ctx,
    lifted: HashMap<u64, (passes::Func, u32)>,
) -> (crate::hmap::HashSet<u64>, Vec<BuiltString>) {
    if !builds_strings(obj) {
        return Default::default();
    }
    let funcs: Vec<(u64, passes::Func)> = lifted.into_iter().map(|(a, (f, _))| (a, f)).collect();
    let done: crate::hmap::HashSet<u64> = funcs.iter().map(|x| x.0).collect();
    let threads = analysis::cores().clamp(1, 16);
    let next = std::sync::atomic::AtomicUsize::new(0);
    let parts: Vec<&[(u64, passes::Func)]> = funcs.chunks(64).collect();
    let mut out: Vec<BuiltString> = std::thread::scope(|sc| {
        let jobs: Vec<_> = (0..threads.min(parts.len()))
            .map(|_| {
                let ctx = ctx.fork();
                let (next, parts) = (&next, &parts);
                crate::util::spawn_scoped(sc, move || {
                    let mut out = Vec::new();
                    while let Some(part) = parts.get(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed)) {
                        for (_, f) in *part {
                            if f.blocks.len() > 2000 {
                                continue;
                            }
                            for s in built::find(&f.blocks, &ctx, 3) {
                                out.push(BuiltString {
                                    addrs: s.addrs,
                                    text: s.text,
                                    unit: s.unit,
                                    bytes: s.bytes.len(),
                                });
                            }
                        }
                    }
                    out
                })
            })
            .collect();
        jobs.into_iter()
            .flat_map(|j| j.join().unwrap_or_default())
            .collect()
    });
    out.sort_by_key(|s| s.addrs.first().copied());
    out.dedup_by_key(|s| s.addrs.first().copied());
    (done, out)
}

#[cfg(test)]
mod cpp_this_tests {
    use super::{Mangled, class_of_symbol, cpp_method};

    #[test]
    fn methods_take_this() {
        let mut known = Mangled::default();
        known.classes.extend(["Foo", "ns::Bar"].map(str::to_string));
        known.namespaces.insert("ns".to_string());
        let m = |n: &str, found: usize| cpp_method(n, found, &known);
        // Itanium: `const` methods, constructors and destructors always;
        // otherwise, in a class, one parameter more than the name declares.
        assert!(m("_ZNK3Foo3getEv", 1));
        assert!(m("_ZN3FooC2Ev", 1));
        assert!(m("_ZN3FooD2Ev", 1));
        assert!(m("_ZN3Foo3barEi", 2));
        assert!(!m("_ZN3Foo3barEi", 1));
        // A static method: as many as declared.
        assert!(!m("_ZN8tinyxml27XMLUtil14SkipWhiteSpaceEPKcPi", 2));
        // A function in a known namespace: never, whatever it reads
        // (`ns::f(P)` with `P` two words takes two registers).
        assert!(!m("_ZN2ns1fEi", 1));
        assert!(!m("_ZN2ns1fEi", 2));
        assert!(!m("_ZN2ns1fENS_1PE", 2));
        // A scope nothing is known about: one more than declared.
        assert!(m("_ZN3Baz3barEi", 2));
        assert!(!m("_ZN3Baz3barEi", 1));
        // Not C++: never.
        assert!(!m("main", 2));
        // MSVC says: a member, unless static.
        assert!(m("?bar@Foo@@QEAAXH@Z", 2));
        assert!(!m("?bar@Foo@@SAXH@Z", 1));
    }

    #[test]
    fn classes_from_symbols() {
        assert_eq!(
            class_of_symbol("_ZTVN8tinyxml27XMLNodeE").as_deref(),
            Some("tinyxml2::XMLNode")
        );
        assert_eq!(class_of_symbol("_ZTI3Foo").as_deref(), Some("Foo"));
        assert_eq!(class_of_symbol("_ZN3FooC2Ev").as_deref(), Some("Foo"));
        assert_eq!(
            class_of_symbol("_ZN2ns3FooD1Ev").as_deref(),
            Some("ns::Foo")
        );
        assert_eq!(
            class_of_symbol("_ZNK2ns3Foo3getEv").as_deref(),
            Some("ns::Foo")
        );
        assert_eq!(class_of_symbol("_ZN2ns3Foo3setEi"), None);
        assert_eq!(class_of_symbol("_ZN2ns1fEi"), None);
        assert_eq!(class_of_symbol("main"), None);
    }

    #[test]
    fn arguments_library_names_declare() {
        use super::library_args;
        assert_eq!(library_args("_ZNSt8ios_baseD2Ev"), Some((1, true)));
        // `std::string`'s own. Change 1078.
        let string = |f: &str| library_args(&format!("_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE{f}"));
        assert_eq!(string("6resizeEmc"), Some((3, true)));
        assert_eq!(string("9_M_assignERKS4_"), Some((2, true)));
        assert_eq!(string("7_S_copyEPcPKcm"), Some((3, true)));
        assert_eq!(library_args("_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE6substrEmm"), None);
        assert_eq!(library_args("_ZNSo3putEc@GLIBCXX_3.4"), Some((2, true)));
        assert_eq!(library_args("_ZNSo9_M_insertIdEERSoT_"), Some((1, true)));
        assert_eq!(library_args("_ZSt16__throw_bad_castv"), Some((0, true)));
        assert_eq!(library_args("_ZSt20__throw_length_errorPKc"), Some((1, true)));
        assert_eq!(library_args("std::ios_base::~ios_base()"), Some((1, true)));
        assert_eq!(library_args("std::ostream::put"), Some((2, true)));
        assert_eq!(library_args("std::ostream::operator<<"), Some((2, false)));
        assert_eq!(library_args("_ZNSolsEi@GLIBCXX_3.4"), Some((2, true)));
        assert_eq!(library_args("_ZNSo9_M_insertIdEERSoT_"), Some((1, true)));
        // The virtual bases' table too.
        assert_eq!(library_args("_ZNSdD2Ev"), Some((2, false)));
        // What may return a class through a pointer: not said.
        assert_eq!(library_args("_ZNKSt8ios_base6getlocEv"), None);
        assert_eq!(library_args("printf"), None);
        assert_eq!(library_args("_ZN5Catch3runEv"), None);
    }

    #[test]
    fn scopes_of_demangled_names() {
        use super::method_scope;
        assert_eq!(method_scope("ns::C::f(int)"), Some(("ns::C", "f", "int")));
        assert_eq!(method_scope("f(int)"), None);
        // A template method shows its return type, and `::` in its arguments.
        assert_eq!(
            method_scope(
                "tinyxml2::XMLText* tinyxml2::XMLDocument::CreateUnlinkedNode<tinyxml2::XMLText, 112ul>(tinyxml2::MemPoolT<112ul>&)"
            ),
            Some((
                "tinyxml2::XMLDocument",
                "CreateUnlinkedNode<tinyxml2::XMLText, 112ul>",
                "tinyxml2::MemPoolT<112ul>&"
            ))
        );
        assert_eq!(
            method_scope("Foo::operator()(int, int)"),
            Some(("Foo", "operator()", "int, int"))
        );
        assert_eq!(
            method_scope("ns::Foo::~Foo()"),
            Some(("ns::Foo", "~Foo", ""))
        );
        // A template argument with a cast in it (how the demangler writes
        // `10ul`): not the argument list. (`cpp_method` used to take the
        // first `(` for it and miss this destructor's `this`.)
        assert_eq!(
            method_scope("tinyxml2::DynArray<char, (unsigned long)10>::~DynArray()"),
            Some((
                "tinyxml2::DynArray<char, (unsigned long)10>",
                "~DynArray",
                ""
            ))
        );
    }
}

#[cfg(test)]
mod format_tests {
    use super::format_convs;

    fn texts(f: &str) -> Option<Vec<String>> {
        format_convs(f, 8).map(|v| {
            v.into_iter()
                .map(|t| t.map(|t| t.text).unwrap_or_else(|| "?".into()))
                .collect()
        })
    }

    #[test]
    fn conversions_in_order() {
        assert_eq!(
            texts("Doing %s ops for %ds on %d size blocks: %%"),
            Some(vec!["const char*".into(), "int".into(), "int".into()])
        );
        assert_eq!(
            texts("%*s %lu %p"),
            Some(vec![
                "int".into(),
                "const char*".into(),
                "int64_t".into(),
                "void*".into()
            ])
        );
        // Floats can't be lined up with the integer arguments; an unknown
        // conversion ends the list.
        assert_eq!(texts("%s %.2f"), None);
        assert_eq!(
            texts("%s %n %d"),
            Some(vec!["const char*".into(), "?".into()])
        );
    }
}

#[cfg(test)]
mod less_specific_tests {
    use super::{less_specific, proto};

    #[test]
    fn text_is_not_less_than_a_struct() {
        let st = proto::CType::from_json(&serde_json::json!(
            {"k": "p", "p": {"k": "a", "s": 144, "t": "struct stat"}, "s": 8, "t": "struct stat*"}
        ))
        .unwrap();
        let text = proto::pointer_to(proto::base_type("const char", 8), 8);
        let void = proto::pointer_to(proto::base_type("void", 8), 8);
        // (A caller's struct takes a `void *`'s place, not text's.)
        assert!(less_specific(&void, &st));
        assert!(!less_specific(&text, &st));
    }
}

#[cfg(test)]
mod library_region_tests {
    use super::library_region_of;
    use crate::hmap::{HashMap, HashSet};

    #[test]
    fn the_end_where_matches_are_most_is_library_code() {
        // 100 functions of the program, then 60 of library code, 40 of them
        // matched (every third not); a match among the program's calls one
        // of the program's (the same code as a library function's), another
        // only the library's.
        let addrs: Vec<u64> = (0..160).map(|i| 0x1000 + i * 0x10).collect();
        let mut matched: HashSet<u64> = (100..160u64).filter(|i| i % 3 != 0).map(|i| 0x1000 + i * 0x10).collect();
        let stub = 0x1000 + 10 * 0x10;
        let inline = 0x1000 + 20 * 0x10;
        matched.insert(stub);
        matched.insert(inline);
        let mut callees: HashMap<u64, Vec<u64>> = HashMap::default();
        callees.insert(stub, vec![0x1000 + 11 * 0x10]);
        callees.insert(inline, vec![0x1000 + 101 * 0x10]);
        let (range, wrong) = library_region_of(&addrs, &matched, &HashSet::default(), &callees, false);
        assert_eq!(range, Some((0x1000 + 100 * 0x10, u64::MAX)));
        assert!(wrong.contains(&stub));
        assert!(!wrong.contains(&inline));
        // Fewer than 20 matches: no region.
        let few: HashSet<u64> = (140..150u64).map(|i| 0x1000 + i * 0x10).collect();
        assert_eq!(library_region_of(&addrs, &few, &HashSet::default(), &HashMap::default(), false).0, None);
        // GNU-linked (change 515): what follows the libraries (`main`, the
        // `.cold` parts) isn't in the region.
        let mut addrs2 = addrs.clone();
        addrs2.extend((160..170u64).map(|i| 0x1000 + i * 0x10));
        let (range, _) = library_region_of(&addrs2, &matched, &HashSet::default(), &HashMap::default(), true);
        assert_eq!(range, Some((0x1000 + 100 * 0x10, 0x1000 + 158 * 0x10)));
    }
}

#[cfg(test)]
mod chunk_entry_tests {
    use super::{chunk_entry, context_with, decompile};
    use crate::hmap::HashMap;
    use iced_x86::{Code, Encoder, Instruction, Register};
    use std::sync::Arc;

    fn encode_at(ip: u64, insns: &[Instruction], pad_to: usize) -> Vec<u8> {
        let mut enc = Encoder::new(64);
        let mut at = ip;
        for ins in insns {
            let n = enc.encode(ins, at).expect("encode instruction");
            at += n as u64;
        }
        let mut buf = enc.take_buffer();
        let nop = {
            let mut e = Encoder::new(64);
            e.encode(&Instruction::with(Code::Nopd), 0).expect("nop");
            e.take_buffer()[0]
        };
        while buf.len() < pad_to {
            buf.push(nop);
        }
        buf
    }

    #[test]
    fn a_rel_tables_pointers_are_read_with_the_word_at_the_place() {
        // (32-bit ARM's RELATIVE relocations keep their addend at the
        // place: `defs[]`'s strings and functions, not null; change 885.)
        let bytes = std::fs::read("tests/fixtures/decompile/datatab-arm32").expect("read datatab-arm32");
        let obj = crate::model::Obj::parse("datatab-arm32", &bytes).expect("parse");
        let ctx = super::context_with(&obj, Box::new(|_| None), Vec::new());
        let raw = |a: u64| {
            let s = obj.sections.iter().find(|s| s.contents && s.vma <= a && a < s.vma + s.data.len() as u64).unwrap();
            let o = (a - s.vma) as usize;
            u32::from_le_bytes(s.data[o..o + 4].try_into().unwrap())
        };
        let mut n = 0;
        for &a in ctx.relocated.keys() {
            let read = u32::from_le_bytes((ctx.read)(a, 4).unwrap().try_into().unwrap());
            assert_eq!(read, raw(a), "{a:x}");
            n += usize::from(read != 0);
        }
        assert!(n >= 12, "{n}");
    }

    #[test]
    fn long_frameless_chunk_chains_and_cycles_do_not_overflow_stack() {
        let handle = std::thread::Builder::new()
            .stack_size(1 << 20)
            .spawn(|| {
                let bytes = std::fs::read("tests/fixtures/hello").expect("read hello fixture");
                let mut obj = crate::model::Obj::parse("hello", &bytes).expect("parse hello");

                // 1. Short 3-hop chain from a framed root resolves back to the root.
                let short_base = 0x50_0000u64;
                let mut short_mem = Vec::new();
                short_mem.extend(encode_at(
                    short_base,
                    &[
                        Instruction::with1(Code::Push_r64, Register::RBP).unwrap(),
                        Instruction::with2(Code::Mov_r64_rm64, Register::RBP, Register::RSP)
                            .unwrap(),
                        Instruction::with_branch(Code::Jmp_rel8_64, short_base + 0x10).unwrap(),
                    ],
                    0x10,
                ));
                for k in 1..3u64 {
                    let ip = short_base + k * 0x10;
                    short_mem.extend(encode_at(
                        ip,
                        &[
                            Instruction::with2(Code::Add_rm32_imm8, Register::EAX, 1).unwrap(),
                            Instruction::with_branch(Code::Jmp_rel8_64, ip + 0x10).unwrap(),
                        ],
                        0x10,
                    ));
                }
                short_mem.extend(encode_at(
                    short_base + 0x30,
                    &[
                        Instruction::with1(Code::Pop_r64, Register::RBP).unwrap(),
                        Instruction::with(Code::Retnq),
                    ],
                    0x10,
                ));

                // 2. 2,000-node alternating `ctx.pieces` + fallthrough/jump frameless chain.
                let chain_base = 0x60_0000u64;
                let count = 2_000usize;
                let stride = 0x10u64;
                let mut chain_mem = Vec::with_capacity((count + 1) * stride as usize);
                for k in 0..count {
                    let ip = chain_base + k as u64 * stride;
                    let insns = if k + 1 < count {
                        vec![
                            Instruction::with2(Code::Add_rm32_imm8, Register::EAX, 1).unwrap(),
                            Instruction::with_branch(Code::Jmp_rel8_64, ip + stride).unwrap(),
                        ]
                    } else {
                        vec![Instruction::with(Code::Retnq)]
                    };
                    chain_mem.extend(encode_at(ip, &insns, stride as usize));
                }

                // 3. 2-node `ctx.pieces` cycle.
                let cycle_base = 0x70_0000u64;
                let mut cycle_mem = Vec::new();
                for k in 0..2u64 {
                    cycle_mem.extend(encode_at(
                        cycle_base + k * 0x10,
                        &[Instruction::with(Code::Retnq)],
                        0x10,
                    ));
                }

                let mut starts: Vec<u64> = (0..4).map(|k| short_base + k * 0x10).collect();
                starts.extend((0..count as u64).map(|k| chain_base + k * stride));
                starts.extend([cycle_base, cycle_base + 0x10]);
                starts.sort_unstable();

                let mut pieces: HashMap<u64, u64> = HashMap::default();
                for k in (2..count).step_by(2) {
                    pieces.insert(
                        chain_base + k as u64 * stride,
                        chain_base + (k as u64 - 1) * stride,
                    );
                }
                pieces.insert(cycle_base, cycle_base + 0x10);
                pieces.insert(cycle_base + 0x10, cycle_base);

                let sec = obj
                    .sections
                    .iter_mut()
                    .find(|s| s.code)
                    .expect("code section");
                let total_len = ((cycle_base - short_base) as usize) + cycle_mem.len();
                let mut combined = vec![0u8; total_len];
                combined[..short_mem.len()].copy_from_slice(&short_mem);
                let chain_off = (chain_base - short_base) as usize;
                combined[chain_off..chain_off + chain_mem.len()].copy_from_slice(&chain_mem);
                let cycle_off = (cycle_base - short_base) as usize;
                combined[cycle_off..cycle_off + cycle_mem.len()].copy_from_slice(&cycle_mem);
                sec.vma = short_base;
                sec.lma = short_base;
                sec.size = combined.len() as u64;
                sec.data = std::borrow::Cow::Owned(combined);

                let mut ctx = context_with(&obj, Box::new(|_| None), Vec::new());
                ctx.reroot = true;
                ctx.called = Some(Arc::new(|_| false));
                ctx.starts = Arc::new(starts);
                ctx.pieces = Arc::new(pieces);
                ctx.name_at = Arc::new(|_| None);

                assert_eq!(chunk_entry(&obj, &ctx, short_base + 0x30), Some(short_base));

                let tail = chain_base + (count as u64 - 1) * stride;
                let hop_capped = chunk_entry(&obj, &ctx, tail);
                assert!(hop_capped.is_some());
                assert!(hop_capped.unwrap() > chain_base);

                let code_chain = decompile(&obj, &ctx, tail, stride, "sub_tail").expect("decompile chain");
                assert!(!code_chain.text.is_empty());

                let code_cycle = decompile(&obj, &ctx, cycle_base, 0x10, "sub_cycle").expect("decompile cycle");
                assert!(!code_cycle.text.is_empty());
            })
            .expect("spawn 1MB thread");
        handle.join().expect("thread finished without stack overflow");
    }
}

#[cfg(test)]
mod overrun_tests {
    /// The report itself, and MSVC x86's `__security_check_cookie`, the
    /// report only in what lies after its `ret`.
    #[test]
    fn overrun_report_ends_with_its_function() {
        let status = 0xc000_0409u32.to_le_bytes();
        // push 2; pop ecx; int 0x29; push 0xc0000409; call +0
        let report: &[u8] = &[0x6a, 2, 0x59, 0xcd, 0x29, 0x68, 9, 4, 0, 0xc0, 0xe8, 0, 0, 0, 0];
        assert!(super::reports_overrun(report, 32, status));
        // cmp ecx, [0x101ef180]; jne +1; ret; jmp +0
        let mut check = vec![0x3b, 0x0d, 0x80, 0xf1, 0x1e, 0x10, 0x75, 1, 0xc3, 0xe9, 0, 0, 0, 0];
        check.extend_from_slice(report);
        assert!(!super::reports_overrun(&check, 32, status));
    }
}
