//! Unit tests for passes the corpus alone covered: each builds a few
//! statements of IR by hand (`Func::from_stmts`) and checks what one pass
//! makes of them.

use super::Conv;
use super::ir::{BinOp, CallHints, Callee, Cc, Expr, Loc, Stmt, StmtKind};
use super::passes::Func;
use super::x86::{RAX, RBP, RDI, RSP};

impl Func {
    /// A function of x86-64 System V code for tests: blocks given as
    /// (start, statements), each statement at its block's start plus its
    /// index, linked by their last statements' targets.
    pub fn from_stmts(blocks: &[(u64, Vec<StmtKind>)]) -> Func {
        let (_, arg_regs) = super::call_regs(Conv::SysV);
        let mut f = Func {
            blocks: blocks
                .iter()
                .map(|(start, stmts)| super::ir::Block {
                    start: *start,
                    stmts: stmts
                        .iter()
                        .enumerate()
                        .map(|(i, k)| Stmt::new(k.clone(), start + i as u64))
                        .collect(),
                    succs: Vec::new(),
                    preds: Vec::new(),
                })
                .collect(),
            conv: Conv::SysV,
            sp: RSP,
            fp: Some(RBP),
            full: 8,
            preserved: vec![super::x86::RBX, RBP, 12, 13, 14, 15],
            arg_regs: arg_regs
                .iter()
                .filter_map(|l| match l {
                    Loc::Reg(r) => Some(*r),
                    _ => None,
                })
                .collect(),
            ret_regs: (RAX, Some(super::x86::XMM0)),
            params: Vec::new(),
            returns: None,
            returns2: None,
            saved: Vec::new(),
            frame: 0,
            escaped: Default::default(),
            slot_webs: Default::default(),
            values_apart: false,
        gives_nothing: false,
        sparse: Default::default(),
        debug_names: Default::default(),
            shared_objects: Default::default(),
            vcall_pops: Default::default(),
            float_slots: Default::default(),
            quad_slots: Default::default(),
            elf: true,
            notes: Vec::new(),
            jump_tables: Vec::new(),
            entry_notes: Default::default(),
            tries: Vec::new(),
            try_regions: Vec::new(),
            filters: Default::default(),
            held_pads: Vec::new(),
            eh32_sp_slot: None,
            fp_offset: None,
            struct_args: Default::default(),
            args_end: Default::default(),
            passed: Default::default(),
            stack_structs: Default::default(),
            decoded: Vec::new(),
            folded_away: Default::default(),
            entry_seeds: Default::default(),
            frame_shared: false,
            low_sp: None,
            max_args: None,
            own_methods: Default::default(),
            min_args: None,
            variadic: false,
            proto: None,
            param_decls: Vec::new(),
            this_param: false,
            named_params: Vec::new(),
            caller_names: Vec::new(),
            ret_decl: None,
            vars: Default::default(),
            big_endian: false,
            pairs64: Vec::new(),
            pad: false,
            ret_mem: None,
        };
        f.link();
        f
    }

    /// Every statement, in block order (for assertions).
    fn stmts(&self) -> Vec<&StmtKind> {
        self.blocks
            .iter()
            .flat_map(|b| &b.stmts)
            .map(|s| &s.kind)
            .collect()
    }
}

fn reg(r: u8) -> Expr {
    Expr::reg(r)
}

fn add(a: Expr, c: i64) -> Expr {
    Expr::bin(BinOp::Add, a, Expr::c(c as u64, 8), 8)
}

fn sub(a: Expr, c: u64) -> Expr {
    Expr::bin(BinOp::Sub, a, Expr::c(c, 8), 8)
}

fn set(r: u8, e: Expr) -> StmtKind {
    StmtKind::Assign(Loc::Reg(r), e)
}

fn call(to: u64) -> StmtKind {
    StmtKind::Call {
        ret: None,
        ret2: None,
        callee: Callee::Addr(to),
        args: Vec::new(),
        clobbers: vec![Loc::Reg(RAX), Loc::Reg(RDI)],
        arg_regs: vec![Loc::Reg(RDI)],
        tail: false,
        hints: CallHints::default(),
    }
}

fn depth(f: &Func) -> usize {
    f.blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .map(Stmt::depth)
        .max()
        .unwrap_or(0)
}

/// The stack pass, with a frame pointer: `push rbp; mov rbp, rsp; sub rsp,
/// 0x10; mov dword [rbp-4], 7; call; leave; ret`. Slots are numbered from
/// the stack pointer on entry (the return address at 0).
#[test]
fn stack_with_a_frame_pointer() {
    let mut f = Func::from_stmts(&[(
        0x1000,
        vec![
            set(RSP, sub(reg(RSP), 8)),
            StmtKind::Store(reg(RSP), reg(RBP), 8),
            set(RBP, reg(RSP)),
            set(RSP, sub(reg(RSP), 0x10)),
            StmtKind::Store(add(reg(RBP), -4), Expr::c(7, 4), 4),
            call(0x2000),
            set(RSP, reg(RBP)),
            set(RBP, Expr::load(reg(RSP), 8)),
            set(RSP, add(reg(RSP), 8)),
            StmtKind::Return(None),
        ],
    )]);
    super::passes::stack(&mut f);
    let s = f.stmts();
    // The pointers' own changes are gone; what they addressed are slots.
    assert!(matches!(s[0], StmtKind::Nop));
    assert!(matches!(
        s[1],
        StmtKind::Assign(Loc::Stack(-8, 8), Expr::Loc(Loc::Reg(RBP)))
    ));
    assert!(matches!(s[2], StmtKind::Nop));
    assert!(matches!(
        s[4],
        StmtKind::Assign(Loc::Stack(-12, 4), Expr::Const(7, 4))
    ));
    assert!(matches!(
        s[7],
        StmtKind::Assign(Loc::Reg(RBP), Expr::Loc(Loc::Stack(-8, 8)))
    ));
    // Where the stack is at the call, for arguments passed on it.
    let StmtKind::Call { hints, .. } = s[5] else {
        panic!("{:?}", s[5])
    };
    assert_eq!(hints.sp, Some(-24));
    assert_eq!(f.frame, 12);
}

/// Without a frame pointer (MSVC's x64 code): `sub rsp, 0x28; mov [rsp+0x20],
/// rdi; call; add rsp, 0x28; ret`.
#[test]
fn stack_without_a_frame_pointer() {
    let mut f = Func::from_stmts(&[(
        0x1000,
        vec![
            set(RSP, sub(reg(RSP), 0x28)),
            StmtKind::Store(add(reg(RSP), 0x20), reg(RDI), 8),
            call(0x2000),
            set(RSP, add(reg(RSP), 0x28)),
            StmtKind::Return(None),
        ],
    )]);
    super::passes::stack(&mut f);
    let s = f.stmts();
    assert!(matches!(
        s[1],
        StmtKind::Assign(Loc::Stack(-8, 8), Expr::Loc(Loc::Reg(RDI)))
    ));
    let StmtKind::Call { hints, .. } = s[2] else {
        panic!("{:?}", s[2])
    };
    assert_eq!(hints.sp, Some(-0x28));
    assert!(matches!(s[3], StmtKind::Nop));
}

/// Register splitting: a register given unrelated values in turn becomes
/// a variable for each (`rax` here, then a web of its own).
#[test]
fn split_unrelated_values() {
    let mut f = Func::from_stmts(&[(
        0x1000,
        vec![
            set(RAX, Expr::c(1, 8)),
            StmtKind::Store(Expr::Global(0x5000), reg(RAX), 8),
            set(RAX, reg(RDI)),
            StmtKind::Store(Expr::Global(0x5008), reg(RAX), 8),
            StmtKind::Return(None),
        ],
    )]);
    super::split::variables(&mut f);
    let s = f.stmts();
    let StmtKind::Store(_, Expr::Loc(first), _) = s[1] else {
        panic!("{:?}", s[1])
    };
    let StmtKind::Assign(second, _) = s[2] else {
        panic!("{:?}", s[2])
    };
    assert_ne!(first, second);
    assert!(matches!(s[3], StmtKind::Store(_, Expr::Loc(l), _) if l == second));
}

/// ... but values that meet (an `if` giving the register one value or
/// another, read after) stay one variable.
#[test]
fn split_keeps_values_that_meet() {
    let mut f = Func::from_stmts(&[
        (
            0x1000,
            vec![StmtKind::Branch(
                Expr::Cmp(
                    super::ir::CmpOp::Eq,
                    Box::new(reg(RDI)),
                    Box::new(Expr::c(0, 8)),
                    8,
                ),
                0x1010,
                0x1020,
            )],
        ),
        (
            0x1010,
            vec![set(RAX, Expr::c(1, 8)), StmtKind::Jump(0x1030)],
        ),
        (
            0x1020,
            vec![set(RAX, Expr::c(2, 8)), StmtKind::Jump(0x1030)],
        ),
        (
            0x1030,
            vec![
                StmtKind::Store(Expr::Global(0x5000), reg(RAX), 8),
                StmtKind::Return(None),
            ],
        ),
    ]);
    super::split::variables(&mut f);
    let def = |b: usize| match &f.blocks[b].stmts[0].kind {
        StmtKind::Assign(l, _) => *l,
        k => panic!("{k:?}"),
    };
    let StmtKind::Store(_, Expr::Loc(used), _) = &f.blocks[3].stmts[0].kind else {
        panic!()
    };
    assert_eq!(def(1), def(2));
    assert_eq!(def(1), *used);
}

/// ... unless they meet by code nothing runs (after a call that never
/// returns, the jump back into the function): a count returned isn't the
/// pointer that code reads from the same register (AArch64 Lua's
/// `luaB_coresume`, its count a `lua_State*`; change 976).
#[test]
fn split_leaves_out_ways_nothing_runs() {
    let store = |a: u64| StmtKind::Store(Expr::Global(a), reg(RAX), 8);
    let mut f = Func::from_stmts(&[
        (
            0x1000,
            vec![
                set(RAX, Expr::c(1, 8)),
                store(0x5000),
                set(RAX, Expr::c(2, 8)),
                StmtKind::Jump(0x1020),
            ],
        ),
        (0x1010, vec![store(0x5008), StmtKind::Jump(0x1020)]),
        (0x1020, vec![store(0x5010), StmtKind::Return(None)]),
    ]);
    super::split::variables(&mut f);
    let read = |b: usize| match &f.blocks[b].stmts[0].kind {
        StmtKind::Store(_, Expr::Loc(l), _) => *l,
        k => panic!("{k:?}"),
    };
    let StmtKind::Assign(second, _) = f.blocks[0].stmts[2].kind else {
        panic!()
    };
    assert_eq!(read(2), second);
    assert_ne!(read(1), second);
}

/// A long chain of values each used once (`rax = rax * rsi`, 400 times)
/// isn't folded into one expression deeper than `MAX_EXPR_DEPTH`: every
/// walk over an expression is recursive.
#[test]
fn propagation_stops_at_the_depth_cap() {
    let mut stmts = vec![set(RAX, reg(RDI))];
    for _ in 0..400 {
        stmts.push(set(
            RAX,
            Expr::bin(BinOp::Mul, reg(RAX), reg(super::x86::RSI), 8),
        ));
    }
    stmts.push(StmtKind::Return(Some(reg(RAX))));
    let mut f = Func::from_stmts(&[(0x1000, stmts)]);
    super::split::variables(&mut f);
    super::passes::propagate(&mut f);
    let d = depth(&f);
    // Folded whole it would be 401 deep.
    const _: () = assert!(super::passes::MAX_EXPR_DEPTH < 401);
    assert!(d <= super::passes::MAX_EXPR_DEPTH, "{d}");
    // (Folded up to the cap, not stopped early.)
    assert!(d > super::passes::MAX_EXPR_DEPTH / 2, "{d}");
}

/// `Expr::depth` counts without recursion.
#[test]
fn expression_depth() {
    assert_eq!(reg(RAX).depth(), 1);
    assert_eq!(add(reg(RAX), 1).depth(), 2);
    let mut e = reg(RAX);
    for _ in 0..100_000 {
        e = Expr::Neg(Box::new(e), 8);
    }
    assert_eq!(e.depth(), 100_001);
    // (Dropping a tree that deep recurses too: leave it.)
    std::mem::forget(e);
}

/// The x87 stack's depth before each instruction (32-bit code): two loads,
/// an add that pops one, a store that pops the other; a call whose
/// result the code after reads in st(0) leaves one value.
#[test]
fn x87_depths() {
    let code: &[u8] = &[
        0xdd, 0x44, 0x24, 0x04, // fld qword [esp+4]
        0xdd, 0x44, 0x24, 0x0c, // fld qword [esp+0xc]
        0xde, 0xc1, // faddp st(1), st
        0xdd, 0x5c, 0x24, 0x14, // fstp qword [esp+0x14]
        0xe8, 0x00, 0x00, 0x00, 0x00, // call (the next instruction)
        0xdd, 0x5c, 0x24, 0x14, // fstp qword [esp+0x14]
        0xc3, // ret
    ];
    let mut insns = std::collections::BTreeMap::new();
    let mut dec = iced_x86::Decoder::with_ip(32, code, 0x1000, iced_x86::DecoderOptions::NONE);
    while dec.can_decode() {
        let ins = dec.decode();
        insns.insert(ins.ip(), ins);
    }
    let d = super::x86::Decoded {
        insns,
        leaders: [0x1000].into_iter().collect(),
        tables: Default::default(),
        data: Vec::new(),
        sizes: Default::default(),
        start: 0x1000,
        reached: 0,
        junk: 0,
        zeros: 0,
    };
    let depths = super::x86::fpu_depths(&d, 0x1000, &[]);
    let at = |a: u64| depths.get(&a).copied();
    assert_eq!(at(0x1000), Some(0));
    assert_eq!(at(0x1004), Some(1));
    assert_eq!(at(0x1008), Some(2));
    assert_eq!(at(0x100a), Some(1));
    assert_eq!(at(0x100e), Some(0));
    assert_eq!(at(0x1013), Some(1));
    assert_eq!(at(0x1017), Some(0));
}

/// `infer_param_types` on one block, with one 8-byte parameter in rdi;
/// `callee` the types callees expect, `returns` the parameters callees
/// return as they came.
fn param_types(
    stmts: Vec<StmtKind>,
    callee: &dyn Fn(&Callee, usize) -> Option<super::proto::CType>,
    returns: &dyn Fn(&Callee) -> Vec<u8>,
) -> Vec<Option<String>> {
    let mut f = Func::from_stmts(&[(0x1000, stmts)]);
    f.params = vec![(Loc::Reg(RDI), 8)];
    super::passes::infer_param_types(&f, callee, returns)
        .into_iter()
        .map(|t| t.map(|t| t.text))
        .collect()
}

fn p0() -> Expr {
    Expr::Param(0, 8)
}

fn none(_: &Callee, _: usize) -> Option<super::proto::CType> {
    None
}

fn nothing(_: &Callee) -> Vec<u8> {
    Vec::new()
}

fn void_ptr(_: &Callee, _: usize) -> Option<super::proto::CType> {
    Some(super::proto::pointer_to(
        super::proto::base_type("void", 8),
        8,
    ))
}

/// A parameter copied into another register, which is read through
/// (`result = a1; ... *result`): a pointer.
#[test]
fn param_read_through_a_copy() {
    let t = param_types(
        vec![
            set(RAX, p0()),
            set(RAX, Expr::c(0, 8)),
            StmtKind::Store(Expr::Global(0x5000), Expr::load(reg(RAX), 1), 1),
            StmtKind::Return(None),
        ],
        &none,
        &nothing,
    );
    assert_eq!(t, [Some("char*".to_string())]);
}

/// An atomic update through it (a reference count, 192 bytes in): a
/// pointer, to a record (struct recovery makes the field).
#[test]
fn param_updated_atomically() {
    let t = param_types(
        vec![
            StmtKind::Call {
                ret: Some(Loc::Reg(RAX)),
                ret2: None,
                callee: Callee::Named("__atomic_fetch_add".into()),
                args: vec![add(p0(), 192), Expr::c(1, 4), Expr::c(5, 4)],
                clobbers: Vec::new(),
                arg_regs: Vec::new(),
                tail: false,
                hints: CallHints::default(),
            },
            StmtKind::Return(None),
        ],
        &none,
        &nothing,
    );
    assert_eq!(t, [Some("void*".to_string())]);
}

/// A member's address passed where a pointer is expected (`f(a1 + 8)`): a
/// `void*` (what the member is says nothing of the struct).
#[test]
fn param_member_passed() {
    let mut c = call(0x2000);
    if let StmtKind::Call { args, .. } = &mut c {
        *args = vec![add(p0(), 8)];
    }
    let t = param_types(vec![c, StmtKind::Return(None)], &void_ptr, &nothing);
    assert_eq!(t, [Some("void*".to_string())]);
}

/// Given to a callee that returns it as it came (`ctx =
/// get_concrete(a1)`), its result read through: a pointer.
#[test]
fn param_returned_by_a_callee_and_read_through() {
    let mut c = call(0x2000);
    if let StmtKind::Call { args, ret, .. } = &mut c {
        *args = vec![p0()];
        *ret = Some(Loc::Reg(RAX));
    }
    let t = param_types(
        vec![
            c,
            set(super::x86::RBX, reg(RAX)),
            StmtKind::Store(
                Expr::Global(0x5000),
                Expr::load(add(reg(super::x86::RBX), 176), 8),
                8,
            ),
            StmtKind::Return(None),
        ],
        &none,
        &|_| vec![0],
    );
    assert!(t[0].as_deref().is_some_and(|t| t.ends_with('*')), "{t:?}");
}

/// Kept in a global and read through it (`argv = a2; *argv`): a pointer.
#[test]
fn param_read_through_a_global() {
    let t = param_types(
        vec![
            StmtKind::Store(Expr::Global(0x5000), p0(), 8),
            StmtKind::Store(
                Expr::Global(0x5008),
                Expr::load(Expr::load(Expr::Global(0x5000), 8), 8),
                8,
            ),
            StmtKind::Return(None),
        ],
        &none,
        &nothing,
    );
    assert!(t[0].as_deref().is_some_and(|t| t.ends_with('*')), "{t:?}");
}

/// What it points at passed as a pointer (`free(*a1)`): it points at
/// pointers.
#[test]
fn param_points_at_pointers() {
    let mut c = call(0x2000);
    if let StmtKind::Call { args, .. } = &mut c {
        *args = vec![Expr::load(p0(), 8)];
    }
    let t = param_types(
        vec![
            c,
            StmtKind::Store(p0(), Expr::c(0, 8), 8),
            StmtKind::Return(None),
        ],
        &void_ptr,
        &nothing,
    );
    assert_eq!(t, [Some("void**".to_string())]);
}

/// A slot holding it passed by address as a `void**` (`ASN1_item_free`'s
/// `&var_8`): it is a `void*`, also when clang's `push rax` (keeping the
/// stack aligned) stored a register's value from before the entry there
/// first; not when the code itself stored something else there.
#[test]
fn param_held_in_a_slot_passed_on() {
    let ptr_ptr = |_: &Callee, _: usize| {
        Some(super::proto::pointer_to(
            super::proto::pointer_to(super::proto::base_type("void", 8), 8),
            8,
        ))
    };
    let body = |first: Expr| {
        let mut c = call(0x2000);
        if let StmtKind::Call { args, .. } = &mut c {
            *args = vec![Expr::StackAddr(-8)];
        }
        vec![
            StmtKind::Store(Expr::StackAddr(-8), first, 8),
            StmtKind::Store(Expr::StackAddr(-8), p0(), 8),
            c,
            StmtKind::Return(None),
        ]
    };
    let t = param_types(body(Expr::Loc(Loc::Reg(RAX))), &ptr_ptr, &nothing);
    assert_eq!(t, [Some("void*".to_string())]);
    let t = param_types(body(Expr::c(5, 8)), &ptr_ptr, &nothing);
    assert_ne!(t, [Some("void*".to_string())]);
}

/// Read only at fixed offsets reaching 16 bytes in (`a1[72] & 2`): a
/// record's field, not a string's 73rd character, so a plain pointer
/// (struct recovery may make it the record); an array read at an index
/// keeps its elements' type.
#[test]
fn param_read_as_a_record_or_an_array() {
    let read = |a: Expr| StmtKind::Store(Expr::Global(0x5000), Expr::load(a, 1), 1);
    let t = param_types(
        vec![read(add(p0(), 72)), StmtKind::Return(None)],
        &none,
        &nothing,
    );
    assert_eq!(t, [Some("void*".to_string())]);
    let t = param_types(
        vec![read(add(p0(), 1)), read(p0()), StmtKind::Return(None)],
        &none,
        &nothing,
    );
    assert_eq!(t, [Some("char*".to_string())]);
    let index = Expr::bin(BinOp::Add, p0(), reg(super::x86::RSI), 8);
    let t = param_types(
        vec![read(index), read(add(p0(), 72)), StmtKind::Return(None)],
        &none,
        &nothing,
    );
    assert_eq!(t, [Some("char*".to_string())]);
}

/// A parameter used only as a float (32-bit x86 passes floats on the
/// stack: `FloatToFloat(a1, 4, 8)`) is a `float`; one also used as an
/// integer isn't.
#[test]
fn param_used_as_a_float() {
    let mut f = Func::from_stmts(&[(
        0x1000,
        vec![
            set(
                super::x86::XMM0,
                Expr::FloatToFloat(Box::new(Expr::Param(0, 4)), 4, 8),
            ),
            StmtKind::Return(None),
        ],
    )]);
    f.params = vec![(Loc::Stack(4, 4), 4)];
    assert_eq!(super::passes::param_float_width(&f, 0), Some(4));
    f.blocks[0].stmts.insert(
        1,
        Stmt::new(
            StmtKind::Store(Expr::Global(0x5000), add(Expr::Param(0, 4), 1), 4),
            0x1001,
        ),
    );
    assert_eq!(super::passes::param_float_width(&f, 0), None);
}

/// A stack parameter kept in its slot from the start (its address is
/// taken) and returned on the x87 stack by a float load of the slot is a
/// `double` (change 818); one whose slot is also given another value
/// isn't.
#[test]
fn param_in_its_slot_returned_as_a_float() {
    let slot = || Expr::StackAddr(4);
    let mut f = Func::from_stmts(&[(
        0x1000,
        vec![
            StmtKind::Store(slot(), Expr::Param(0, 8), 8),
            StmtKind::Return(Some(Expr::Load(Box::new(slot()), 8, true))),
        ],
    )]);
    f.params = vec![(Loc::Stack(4, 8), 8)];
    f.returns = Some((Loc::Reg(super::x86::FPU0), 8));
    assert_eq!(super::passes::param_float_width(&f, 0), Some(8));
    f.blocks[0].stmts.insert(
        1,
        Stmt::new(StmtKind::Store(slot(), Expr::c(1, 8), 8), 0x1001),
    );
    assert_eq!(super::passes::param_float_width(&f, 0), None);
}

#[test]
fn jump_without_an_address_out_of_the_function() {
    // A jump put in where a block was split has no address of its own; one
    // out of the function (a tail call) is linked without one (fd: the
    // decompiler failed on a closure, an index out of bounds).
    let mut f = Func::from_stmts(&[(0x1000, vec![set(RAX, Expr::Const(1, 8)), StmtKind::Return(None)])]);
    f.blocks[0].stmts.pop();
    f.blocks[0].stmts.push(Stmt {
        kind: StmtKind::Jump(0x9000),
        addrs: Vec::new(),
    });
    f.link();
    assert!(matches!(
        f.blocks[0].stmts.last().map(|s| &s.kind),
        Some(StmtKind::Call { tail: true, .. })
    ));
    // And a block of only that jump.
    let mut g = Func::from_stmts(&[(0x2000, vec![StmtKind::Return(None)])]);
    g.blocks[0].stmts = vec![Stmt {
        kind: StmtKind::Jump(0x9000),
        addrs: Vec::new(),
    }];
    g.link();
}

#[test]
fn printf_formats_counted() {
    use super::passes::{format_counts, format_wide_ints};
    assert_eq!(format_counts("can't execute '%s'"), Some((1, 0)));
    assert_eq!(format_counts("%*s %.2f %%"), Some((2, 1)));
    assert_eq!(format_counts("%zu %Zd"), Some((2, 0)));
    // nginx's `%Z` (its NUL, no argument) after its own conversions:
    // glibc's Z is a length, so no count rather than one too many.
    assert_eq!(format_counts("%ui%Z"), None);
    assert_eq!(format_counts("^Ft:T:"), None);
    assert_eq!(format_wide_ints("%s %lld %llx %jd %ld %Lf %%lld"), 3);
}

/// A call through a register both paths give the same function's address
/// (MIPS's `lw t9, %got(f)(gp)` before each jump to a shared `jalr t9`)
/// is a call of that function; given two different ones, it stays a call
/// through the register.
#[test]
fn joined_register_callee() {
    let build = |second: u64| {
        let mut f = Func::from_stmts(&[
            (
                0x1000,
                vec![StmtKind::Branch(
                    Expr::Cmp(super::ir::CmpOp::Eq, Box::new(reg(RDI)), Box::new(Expr::c(0, 8)), 8),
                    0x1010,
                    0x1020,
                )],
            ),
            (0x1010, vec![set(RAX, Expr::Global(0x4000)), StmtKind::Jump(0x1030)]),
            (0x1020, vec![set(RAX, Expr::Global(second)), StmtKind::Jump(0x1030)]),
            (
                0x1030,
                vec![
                    StmtKind::Call {
                        ret: None,
                        ret2: None,
                        callee: Callee::Ptr(reg(RAX)),
                        args: Vec::new(),
                        clobbers: vec![Loc::Reg(RAX)],
                        arg_regs: vec![Loc::Reg(RDI)],
                        tail: false,
                        hints: CallHints::default(),
                    },
                    StmtKind::Return(None),
                ],
            ),
        ]);
        super::passes::resolve_register_callees(&mut f, &|e| match e {
            Expr::Global(g) if *g >= 0x4000 => Some(*g),
            _ => None,
        });
        match &f.blocks[3].stmts[0].kind {
            StmtKind::Call { callee, .. } => callee.clone(),
            k => panic!("{k:?}"),
        }
    };
    assert_eq!(build(0x4000), Callee::Addr(0x4000));
    assert_eq!(build(0x4100), Callee::Ptr(reg(RAX)));
}

/// clang's loop writing a number's bytes, unrolled by eight: `if (n ==
/// 0)`, `if ((n & 7) == 0)` to the unrolled part, and there `if (n < 8)`
/// past it. n is at least 8 there: the third test never skips (and the
/// register the loop sets is no parameter for a way that can't be gone).
/// Reached another way, without the first test, it stays.
#[test]
fn branches_the_tests_on_the_way_decide() {
    use super::ir::{Cc, FlagOp};
    const RCX: u8 = 1;
    const R10: u8 = 10;
    let flags = |op: FlagOp, a: Expr, b: Expr| {
        StmtKind::Assign(Loc::Flags, Expr::Flags(op, Box::new(a), Box::new(b), 8))
    };
    let branch = |cc: Cc, t: u64, e: u64| {
        StmtKind::Branch(Expr::Cond(cc, Box::new(Expr::Loc(Loc::Flags))), t, e)
    };
    let build = |other_way: bool| {
        let mut entry = vec![
            set(RCX, Expr::Load(Box::new(reg(RDI)), 8, false)),
            flags(FlagOp::Logic, reg(RCX), reg(RCX)),
            branch(Cc::E, 0x1050, 0x1010),
        ];
        if other_way {
            // (A way to the third test from the entry no test is on.)
            entry = vec![
                set(RCX, Expr::Load(Box::new(reg(RDI)), 8, false)),
                flags(FlagOp::Logic, reg(RDI), reg(RDI)),
                branch(Cc::E, 0x1030, 0x1010),
            ];
        }
        let mut f = Func::from_stmts(&[
            (0x1000, entry),
            (
                0x1010,
                vec![
                    set(R10, reg(RCX)),
                    set(R10, Expr::bin(BinOp::And, reg(R10), Expr::c(7, 8), 8)),
                    flags(FlagOp::LogicR, reg(R10), Expr::c(7, 8)),
                    branch(Cc::E, 0x1030, 0x1020),
                ],
            ),
            (0x1020, vec![set(9, reg(RCX)), StmtKind::Jump(0x1040)]),
            (
                0x1030,
                vec![
                    flags(FlagOp::Sub, reg(RCX), Expr::c(8, 8)),
                    branch(Cc::B, 0x1040, 0x1048),
                ],
            ),
            (0x1048, vec![set(9, reg(RCX)), StmtKind::Jump(0x1040)]),
            (
                0x1040,
                vec![
                    StmtKind::Store(Expr::Global(0x5000), reg(9), 8),
                    StmtKind::Return(None),
                ],
            ),
            (0x1050, vec![StmtKind::Return(None)]),
        ]);
        super::implied::implied_branches(&mut f);
        f.blocks[3].stmts.last().unwrap().kind.clone()
    };
    assert!(matches!(build(false), StmtKind::Jump(0x1048)));
    assert!(matches!(build(true), StmtKind::Branch(..)));
}

#[test]
fn conditional_writes_are_no_reads_of_a_calls_result() {
    // (Change 719.) A call that may change rdx, then rdx written on a
    // condition that keeps it otherwise (`movge r1, #0`): not a read of
    // what the call left; then two writes on opposite conditions (`ite eq;
    // moveq; andne`), which write it on every way: a read after them reads
    // theirs, not the call's.
    let rdx = super::x86::RDX;
    let call_rdx = StmtKind::Call {
        ret: Some(Loc::Reg(RAX)),
        ret2: None,
        callee: Callee::Addr(0x100),
        args: Vec::new(),
        clobbers: vec![Loc::Reg(RAX), Loc::Reg(rdx), Loc::Reg(RDI)],
        arg_regs: vec![Loc::Reg(RDI)],
        tail: false,
        hints: CallHints::default(),
    };
    let keep = |cc: Cc, v: Expr| {
        set(rdx, Expr::Select(Box::new(Expr::Cond(cc, Box::new(Expr::Loc(Loc::Flags)))), Box::new(v), Box::new(reg(rdx))))
    };
    let one = Func::from_stmts(&[(
        0x10,
        vec![call_rdx.clone(), keep(Cc::Ge, Expr::c(0, 8)), StmtKind::Return(Some(reg(RAX)))],
    )]);
    assert!(super::passes::second_result_reads(&one).is_empty());
    let two = Func::from_stmts(&[(
        0x10,
        vec![
            call_rdx,
            keep(Cc::E, Expr::c(0, 8)),
            keep(Cc::Ne, reg(RAX)),
            StmtKind::Return(Some(add(reg(rdx), 0))),
        ],
    )]);
    assert!(super::passes::second_result_reads(&two).is_empty());
}

/// A byte write whose value reads the bits the write before kept (`mov
/// al, ah; shl al, 2; ...; or al, ah`): those keep the rest, not
/// `eax = (uint8_t)...` (change 753: MSVC x86 SQLite's
/// `sqlite3PagerSetFlags` lost `ah` once the `or`'s flags no longer read
/// it).
#[test]
fn kept_bits_read_by_the_next_byte_write() {
    let keep = |v: Expr| {
        set(
            RAX,
            Expr::bin(
                BinOp::Or,
                Expr::bin(BinOp::And, reg(RAX), Expr::c(0xffff_ff00, 4), 4),
                Expr::zext(v, 1, 4),
                4,
            ),
        )
    };
    let ah = || Expr::trunc(Expr::bin(BinOp::Shr, reg(RAX), Expr::c(8, 1), 4), 1);
    let al = || Expr::trunc(reg(RAX), 1);
    let mut f = Func::from_stmts(&[(
        0x1000,
        vec![
            keep(Expr::bin(BinOp::Shl, ah(), Expr::c(2, 1), 1)),
            keep(Expr::bin(BinOp::Or, al(), ah(), 1)),
            StmtKind::Store(Expr::Global(0x5000), al(), 1),
            StmtKind::Return(None),
        ],
    )]);
    f.conv = Conv::Cdecl32;
    // (A `void` function: the return reads nothing.)
    f.returns = None;
    super::passes::dead_kept_bits_decided(&mut f);
    // (The first keeps the rest: the second reads `ah`.)
    assert!(
        matches!(&f.blocks[0].stmts[0].kind, StmtKind::Assign(_, Expr::Bin(BinOp::Or, k, _, _)) if matches!(**k, Expr::Bin(BinOp::And, ..))),
        "{:?}",
        f.blocks[0].stmts[0].kind
    );
}

/// A 64-bit compare whose high half reads the second parameter only
/// through a load (`p->nUsed + N` against `p->nAlloc`: SQLite's
/// `jsonPrintf(N, p, zFormat, ...)` on 32-bit ARM) is no pair of the
/// first two parameters; one whose high half is the second parameter
/// itself is (change 766).
#[test]
fn a_half_read_through_a_parameter_is_no_pair() {
    use super::ir::CmpOp;
    let p = |i: u32| Expr::Param(i, 4);
    let pair = |hi: Expr, lo: Expr| {
        Expr::bin(
            BinOp::Or,
            Expr::bin(BinOp::Shl, Expr::zext(hi, 4, 8), Expr::c(32, 8), 8),
            Expr::zext(lo, 4, 8),
            8,
        )
    };
    let compare = |hi_base: Expr| {
        let lo = Expr::bin(BinOp::Add, p(0), reg(6), 4);
        let carry = Expr::zext(Expr::Cmp(CmpOp::Ult, Box::new(lo.clone()), Box::new(reg(6)), 4), 1, 4);
        let hi = Expr::bin(
            BinOp::Add,
            Expr::bin(BinOp::Add, hi_base, Expr::bin(BinOp::Sar, p(0), Expr::c(31, 4), 4), 4),
            carry,
            4,
        );
        let alloc = pair(reg(2), Expr::Load(Box::new(Expr::bin(BinOp::Add, p(1), Expr::c(8, 4), 4)), 4, false));
        Expr::Cmp(CmpOp::Ult, Box::new(pair(hi, lo)), Box::new(alloc), 8)
    };
    let func = |hi_base: Expr| {
        let mut f = Func::from_stmts(&[(0x1000, vec![set(7, compare(hi_base)), StmtKind::Return(None)])]);
        f.conv = Conv::Aapcs32;
        f.full = 4;
        f.arg_regs = vec![0, 1, 2, 3];
        f.params = vec![(Loc::Reg(0), 4), (Loc::Reg(1), 4), (Loc::Reg(2), 4)];
        f
    };
    let loaded = Expr::Load(Box::new(Expr::bin(BinOp::Add, p(1), Expr::c(20, 4), 4)), 4, false);
    assert_eq!(super::passes::pair_params(&func(loaded), false), Vec::<u8>::new());
    assert_eq!(super::passes::pair_params(&func(p(1)), false), vec![0]);
}

/// A call through the link register as it came (ARM code decoded as
/// Thumb in a stripped copy: `r0 = lr()`) is no call through a pointer
/// for callers' votes; one through another register is (change 768).
#[test]
fn a_call_through_the_link_register_is_no_pointer_call() {
    let call_through = |r: u8| StmtKind::Call {
        ret: None,
        ret2: None,
        callee: Callee::Ptr(reg(r)),
        args: Vec::new(),
        clobbers: Vec::new(),
        arg_regs: Vec::new(),
        tail: false,
        hints: CallHints::default(),
    };
    let func = |r: u8| {
        let mut f = Func::from_stmts(&[(0x1000, vec![call_through(r), StmtKind::Return(None)])]);
        f.conv = Conv::Aapcs32;
        f
    };
    assert!(super::passes::calls_through_link_register(&func(super::arm32::LR)));
    assert!(!super::passes::calls_through_link_register(&func(3)));
}

/// A 64-bit compare of two registers past a join, one path bringing the
/// third and fourth parameters, the other a length computed there (SQLite's
/// `sqlite3VdbeMemSetStr(pMem, z, n, enc, xDel)` on 32-bit ARM, `n` as
/// r3:r4): the pair r2:r3 (change 770); two different parameters brought
/// to one register are neither.
#[test]
fn a_pair_compared_past_a_join_is_a_pair() {
    use super::ir::CmpOp;
    let p = |i: u32| Expr::Param(i, 4);
    let pair = |hi: Expr, lo: Expr| {
        Expr::bin(
            BinOp::Or,
            Expr::bin(BinOp::Shl, Expr::zext(hi, 4, 8), Expr::c(32, 8), 8),
            Expr::zext(lo, 4, 8),
            8,
        )
    };
    let func = |other_lo: Expr| {
        let test = Expr::Cmp(CmpOp::Lt, Box::new(reg(3)), Box::new(Expr::c(0, 4)), 4);
        let limit = pair(reg(10), reg(7));
        let cmp = Expr::Cmp(CmpOp::Lt, Box::new(limit), Box::new(pair(reg(3), reg(4))), 8);
        let mut f = Func::from_stmts(&[
            (0x1000, vec![set(4, p(2)), set(3, p(3)), StmtKind::Branch(test, 0x1010, 0x1020)]),
            (0x1010, vec![set(4, other_lo), set(3, Expr::c(0, 4)), StmtKind::Jump(0x1020)]),
            (0x1020, vec![set(7, cmp), StmtKind::Return(None)]),
        ]);
        f.conv = Conv::Aapcs32;
        f.full = 4;
        f.arg_regs = vec![0, 1, 2, 3];
        f.params = vec![(Loc::Reg(0), 4), (Loc::Reg(1), 4), (Loc::Reg(2), 4), (Loc::Reg(3), 4)];
        f
    };
    // (`KIRE_PAIR_COPIES_OFF`: none.)
    assert_eq!(super::passes::pair_params(&func(Expr::c(7, 4)), false), vec![2]);
    assert_eq!(super::passes::pair_params(&func(p(1)), false), Vec::<u8>::new());
}

/// A register set by an instruction that also sets the flags from it
/// (Thumb's `movs r3, #0`: `r3 = 0; flags = logic(r3)`) is set fresh for
/// the call after it: the flags are no read of it (change 774).
#[test]
fn a_register_whose_flags_are_set_is_set_fresh() {
    let flags = Expr::Flags(super::ir::FlagOp::LogicC, Box::new(reg(3)), Box::new(Expr::c(0, 4)), 4);
    let mut c = call(0x2000);
    if let StmtKind::Call { arg_regs, .. } = &mut c {
        *arg_regs = vec![Loc::Reg(0), Loc::Reg(1), Loc::Reg(2), Loc::Reg(3)];
    }
    let f = Func::from_stmts(&[(
        0x1000,
        vec![
            set(3, Expr::c(0, 4)),
            StmtKind::Assign(Loc::Flags, flags),
            set(2, Expr::c(8, 4)),
            set(1, Expr::c(1, 4)),
            set(0, reg(7)),
            c,
            StmtKind::Return(None),
        ],
    )]);
    // (`KIRE_FRESH_FLAGS_READ_OFF`: 3, r3 read by the flags.)
    assert_eq!(super::passes::args_set_fresh(&f, &|_| None), vec![(0x2000, 4)]);
}

/// Win64: a function reading rcx and xmm1 at its entry takes two
/// arguments, the second in xmm1 (mingw Lua's `lua_pushnumber(L, n)`:
/// change 779).
#[test]
fn a_win64_float_parameter_counts() {
    use super::x86::{RCX, XMM0};
    let mut f = Func::from_stmts(&[(
        0x1000,
        vec![
            StmtKind::Store(Expr::Global(0x5000), reg(XMM0 + 1), 8),
            StmtKind::Store(Expr::Global(0x5008), reg(RCX), 8),
            StmtKind::Return(None),
        ],
    )]);
    f.conv = Conv::Win64;
    f.arg_regs = vec![RCX, super::x86::RDX, 8, 9];
    let s = super::passes::summary(&f, &|_| None);
    assert_eq!((s.args, s.wfloats.clone()), (2, vec![1]));
}

/// A vector register's low half written from another's high half, its own
/// high half kept (`movhlps xmm3, xmm11`), is no read of it as an argument
/// (mingw bzip2's `BZ2_decompress`: change 786).
#[test]
fn movehl_reads_no_argument() {
    use super::x86::{RCX, XMM0};
    let mut f = Func::from_stmts(&[(
        0x1000,
        vec![
            StmtKind::Store(Expr::Global(0x5008), reg(RCX), 8),
            set(
                XMM0 + 3,
                Expr::Call(
                    Box::new(Callee::Named("_mm_movehl_ps".into())),
                    vec![reg(XMM0 + 3), reg(XMM0 + 11)],
                ),
            ),
            StmtKind::Store(Expr::Global(0x5000), reg(XMM0 + 3), 8),
            StmtKind::Return(None),
        ],
    )]);
    f.conv = Conv::Win64;
    f.arg_regs = vec![RCX, super::x86::RDX, 8, 9];
    let s = super::passes::summary(&f, &|_| None);
    // (`KIRE_MOVEHL_READ_KEPT`: 4, xmm3 a `double`.)
    assert_eq!((s.args, s.wfloats.clone()), (1, vec![]));
}

/// Win64, the frame pointer set from `mov rax, rsp` (`lea rbp,
/// [rax-0x58]`): only the saves of kept registers through rax are read as
/// stack slots, not a parameter's spill to its home slot (`mov [rax+8],
/// rcx`), which reads through rbp further on wouldn't see (change 781).
/// Without such a frame pointer, both.
#[test]
fn entry_aliases_where_the_frame_comes_from_them() {
    use super::x86::{RBX, RCX, XMM0};
    let func = |frame: bool| {
        let mut stmts = vec![
            set(RAX, Expr::StackAddr(0)),
            StmtKind::Store(add(reg(RAX), 8), reg(RCX), 8),
            StmtKind::Store(add(reg(RAX), 16), reg(RBX), 8),
            StmtKind::Store(Expr::bin(BinOp::Sub, reg(RAX), Expr::c(0x48, 8), 8), reg(XMM0 + 6), 16),
        ];
        if frame {
            stmts.push(set(RBP, Expr::bin(BinOp::Sub, reg(RAX), Expr::c(0x58, 8), 8)));
        }
        stmts.push(StmtKind::Return(None));
        let mut f = Func::from_stmts(&[(0x1000, stmts)]);
        f.conv = Conv::Win64;
        super::passes::propagate_entry_stack_aliases(&mut f);
        f.blocks[0]
            .stmts
            .iter()
            .filter(|s| matches!(&s.kind, StmtKind::Store(Expr::StackAddr(_), _, _)))
            .count()
    };
    // (`KIRE_ENTRY_ALIAS_SAVES_ONLY_OFF`: 3 with the frame too.)
    assert_eq!(func(true), 2);
    assert_eq!(func(false), 3);
}

/// Win64: argument registers saved to their home slots are no variable
/// argument list by the saves alone (MSVC CRT's `_CallSETranslator`), nor
/// where more than one has its address taken, parameters passed on by
/// reference (`_fwrite_internal`); one address taken, the first not
/// named, is a `va_list` (change 782).
#[test]
fn several_home_slots_taken_are_no_va_list() {
    use super::x86::RCX;
    let func = |taken: &[i64]| {
        let mut stmts = Vec::new();
        for (k, r) in [RCX, super::x86::RDX, 8, 9].into_iter().enumerate() {
            stmts.push(StmtKind::Store(Expr::StackAddr(8 + 8 * k as i64), reg(r), 8));
        }
        for (i, o) in taken.iter().enumerate() {
            stmts.push(StmtKind::Store(Expr::Global(0x5000 + 8 * i as u64), Expr::StackAddr(*o), 8));
        }
        stmts.push(StmtKind::Return(None));
        let mut f = Func::from_stmts(&[(0x1000, stmts)]);
        f.conv = Conv::Win64;
        f.arg_regs = vec![RCX, super::x86::RDX, 8, 9];
        super::passes::variadic_fixed(&f, &Default::default())
    };
    assert_eq!(func(&[16]), Some(1));
    // (`KIRE_WIN64_VA_TAKEN_OFF`: Some(0) for both.)
    assert_eq!(func(&[]), None);
    assert_eq!(func(&[8, 16, 24, 32]), None);
}

/// A register set before a call and read by the call after it (a function
/// whose count is known: 4) is not set fresh for the first call, the
/// compiler knowing that one leaves it (MSVC x64 SDL3's `RemapButton(ctx,
/// button)` with r9 for the call after: change 780).
#[test]
fn a_register_the_next_call_reads_is_not_set_fresh() {
    let with_regs = |to: u64| {
        let mut c = call(to);
        if let StmtKind::Call { arg_regs, .. } = &mut c {
            *arg_regs = vec![Loc::Reg(0), Loc::Reg(1), Loc::Reg(2), Loc::Reg(3)];
        }
        c
    };
    let f = Func::from_stmts(&[(
        0x1000,
        vec![
            set(3, reg(7)),
            set(1, Expr::c(1, 4)),
            set(0, reg(6)),
            with_regs(0x2000),
            set(2, Expr::c(5, 4)),
            set(0, reg(5)),
            with_regs(0x3000),
            StmtKind::Return(None),
        ],
    )]);
    let takes = |t: u64| (t == 0x3000).then_some(4);
    // (`KIRE_FRESH_READ_AFTER_OFF`: 4 for the first call.)
    assert_eq!(super::passes::args_set_fresh(&f, &takes), vec![(0x2000, 1), (0x3000, 3)]);
    // (Not known what the second takes: 4.)
    assert_eq!(super::passes::args_set_fresh(&f, &|_| None)[0], (0x2000, 4));
}

/// 32-bit ARM: a conditional move before a branch on the same condition
/// (`moveq r3, r4; beq out`) is the move where r3 is dead the other way;
/// a choice where the other way reads r3 (change 777).
#[test]
fn a_conditional_move_before_its_branch_is_the_move() {
    let eq = || Expr::Cond(super::ir::Cc::E, Box::new(Expr::Loc(Loc::Flags)));
    let func = |other_reads_r3: bool| {
        let other = if other_reads_r3 {
            vec![set(0, reg(3)), StmtKind::Return(None)]
        } else {
            vec![set(3, Expr::c(0, 4)), set(0, reg(3)), StmtKind::Return(None)]
        };
        let mut f = Func::from_stmts(&[
            (0x1000, vec![StmtKind::Assign(Loc::Flags, Expr::Flags(super::ir::FlagOp::SubR, Box::new(reg(1)), Box::new(Expr::c(0, 4)), 4)), StmtKind::Jump(0x1004)]),
            (0x1004, vec![StmtKind::Assign(Loc::Reg(3), Expr::Select(Box::new(eq()), Box::new(reg(1)), Box::new(reg(3)))), StmtKind::Jump(0x1008)]),
            (0x1008, vec![StmtKind::Branch(eq(), 0x1020, 0x100c)]),
            (0x100c, other),
            (0x1020, vec![set(0, reg(3)), StmtKind::Return(None)]),
        ]);
        f.conv = Conv::Aapcs32;
        f.full = 4;
        f.arg_regs = vec![0, 1, 2, 3];
        super::passes::choices_branched_on(&mut f);
        f.blocks[1].stmts[0].kind.clone()
    };
    // (`KIRE_ARM32_CHOICE_BRANCHED_OFF`: the choice both times.)
    assert!(matches!(func(false), StmtKind::Assign(Loc::Reg(3), Expr::Loc(Loc::Reg(1)))));
    assert!(matches!(func(true), StmtKind::Assign(Loc::Reg(3), Expr::Select(..))));
}

/// 32-bit x86: the low stack parameter compared unsigned only on the way
/// where the high one was tested, past a branch never taken (MSVC's 64-bit
/// compare in SQLite's `sqlite3Malloc(n)`: `test ecx, ecx; ja; jb; cmp
/// esi, 0x7ffffeff; ja`) is one 64-bit parameter (change 808); not where
/// the test is of what the high one points to (`dropCell`'s `*pRC`).
#[test]
fn a_64_bit_compare_of_two_stack_parameters_is_a_pair() {
    use super::ir::CmpOp;
    let p = |i: u32| Expr::Param(i, 4);
    let func = |hi: Expr| {
        let test = Expr::Cmp(CmpOp::Ne, Box::new(hi), Box::new(Expr::c(0, 4)), 4);
        let low = Expr::Cmp(CmpOp::Ugt, Box::new(p(0)), Box::new(Expr::c(0x7ffffeff, 4)), 4);
        let mut f = Func::from_stmts(&[
            (0x1000, vec![StmtKind::Branch(test, 0x1030, 0x1010)]),
            (0x1010, vec![StmtKind::Branch(Expr::c(0, 1), 0x1040, 0x1020)]),
            (0x1020, vec![StmtKind::Branch(low, 0x1030, 0x1040)]),
            (0x1030, vec![StmtKind::Return(None)]),
            (0x1040, vec![StmtKind::Return(None)]),
        ]);
        f.conv = Conv::Cdecl32;
        f.full = 4;
        f.params = vec![(Loc::Stack(4, 4), 4), (Loc::Stack(8, 4), 4)];
        f
    };
    assert_eq!(super::passes::pair_params(&func(p(1)), false), vec![0]);
    let loaded = Expr::Load(Box::new(p(1)), 4, false);
    assert_eq!(super::passes::pair_params(&func(loaded), false), Vec::<u8>::new());
}

/// 32-bit x86 without a prototype: a jump on to MSVC's `__allshl` (edx:eax
/// by cl) is the function's result, the shift, as with one (change 809:
/// cl x86 Lua's `luaV_shiftl` had `return __allshl();`).
#[test]
fn a_blind_jump_on_to_a_shift_helper_is_the_shift() {
    let tail = StmtKind::Call {
        ret: None,
        ret2: None,
        callee: Callee::Named("__allshl".into()),
        args: Vec::new(),
        clobbers: Vec::new(),
        arg_regs: Vec::new(),
        tail: true,
        hints: CallHints::default(),
    };
    let mut f = Func::from_stmts(&[(0x1000, vec![tail])]);
    f.conv = Conv::Cdecl32;
    f.full = 4;
    super::passes::helper_operators(&mut f, &|c| match c {
        Callee::Named(n) => Some(n.clone()),
        _ => None,
    });
    let kinds: Vec<&StmtKind> = f.blocks[0].stmts.iter().map(|s| &s.kind).collect();
    assert!(
        matches!(kinds.first(), Some(StmtKind::Assign(Loc::Stack(..), Expr::Bin(BinOp::Shl, ..)))),
        "{kinds:?}"
    );
    assert!(matches!(kinds.last(), Some(StmtKind::Return(None))));
}

fn test_rdi(op: super::ir::CmpOp, c: u64) -> Expr {
    Expr::Cmp(op, Box::new(reg(RDI)), Box::new(Expr::c(c, 8)), 8)
}

/// Code after a `goto` up to a label nothing jumps to any more: nothing
/// reaches it, so it goes, a `goto` in it too, and then the code its
/// label had (change 943); a label still jumped to stays, and so does
/// the code shown as not reached from the entry.
#[test]
fn code_after_a_goto_nothing_reaches_goes() {
    use super::structure::{Node, drop_unreached};
    let st = |k: StmtKind| Node::Stmt(Stmt::new(k, 0x1000));
    let c = test_rdi(super::ir::CmpOp::Eq, 0);
    let mut nodes = vec![
        Node::Label(1),
        Node::If(c.clone(), vec![Node::Goto(1)], Vec::new(), Vec::new()),
        Node::Goto(1),
        st(call(0x9000)),
        Node::Goto(3),
        Node::Label(3),
        st(call(0x9100)),
        st(StmtKind::Return(None)),
        Node::Comment("not reached from the entry:".into()),
        st(call(0x9200)),
    ];
    // `f()`, `goto L3`, then `L3:` (no `goto` left), `g()`, `return`.
    assert_eq!(drop_unreached(&mut nodes), 5, "{nodes:#?}");
    assert_eq!(nodes.len(), 5, "{nodes:#?}");
    assert!(matches!(nodes[3], Node::Comment(_)), "{nodes:#?}");
    // A loop after the `goto` with a label inside that is jumped to stays.
    let mut nodes = vec![
        Node::If(c.clone(), vec![Node::Goto(4)], Vec::new(), Vec::new()),
        st(StmtKind::Return(None)),
        st(call(0x9000)),
        Node::Loop(super::structure::LoopKind::Forever, vec![Node::Label(4), st(call(0x9100))], Vec::new()),
    ];
    assert_eq!(drop_unreached(&mut nodes), 1, "{nodes:#?}");
    assert!(matches!(nodes[2], Node::Loop(..)), "{nodes:#?}");
}

/// Code after the function's `return` that only one `goto` reaches,
/// itself going back to the loop's start or returning (change 942): moved
/// into the `goto`'s place, inside the loop, its `goto` back only leaving
/// blocks.
#[test]
fn code_only_one_goto_reaches_is_moved_there() {
    use super::structure::{Node, move_goto_tails};
    let st = |k: StmtKind| Node::Stmt(Stmt::new(k, 0x1000));
    let c = test_rdi(super::ir::CmpOp::Eq, 0);
    // L1: while (...) { if (c) goto L2; f(); }  return;  L2: g(); if (c) goto L1; return;
    let mut nodes = vec![
        Node::Loop(
            super::structure::LoopKind::Forever,
            vec![
                Node::Label(1),
                Node::If(c.clone(), vec![Node::Goto(2)], Vec::new(), Vec::new()),
                st(call(0x9000)),
            ],
            Vec::new(),
        ),
        st(StmtKind::Return(None)),
        Node::Label(2),
        st(call(0x9100)),
        Node::If(c.clone(), vec![Node::Goto(1)], Vec::new(), Vec::new()),
        st(StmtKind::Return(None)),
    ];
    assert_eq!(move_goto_tails(&mut nodes), 1);
    assert_eq!(nodes.len(), 2, "{nodes:#?}");
    let Node::Loop(_, body, _) = &nodes[0] else { panic!() };
    let Node::If(_, t, _, _) = &body[1] else { panic!() };
    assert_eq!(t.len(), 3, "{t:#?}");
    // Not when code before the label goes on into it.
    let mut nodes = vec![
        Node::If(c.clone(), vec![Node::Goto(2)], Vec::new(), Vec::new()),
        st(call(0x9000)),
        Node::Label(2),
        st(call(0x9100)),
        st(StmtKind::Return(None)),
    ];
    assert_eq!(move_goto_tails(&mut nodes), 0);
}

/// Arms that meet only at the function's return, one a call on the way
/// there, the other the rest of the function with two tests of its own
/// (change 941): `if (x == 0) { f(); return; }` and the rest after the
/// `if`, not in its `else`. Off by default since 944.
#[test]
fn a_short_arm_to_the_return_returns_and_the_rest_follows() {
    use super::ir::CmpOp;
    use super::structure::{Node, Structurer};
    let f = Func::from_stmts(&[
        (0x1000, vec![StmtKind::Branch(test_rdi(CmpOp::Eq, 0), 0x1010, 0x1020)]),
        (0x1010, vec![call(0x9000), StmtKind::Jump(0x1050)]),
        // (Two tests of its own, and more than a short return itself:
        // nine calls.)
        (0x1020, vec![StmtKind::Branch(test_rdi(CmpOp::Eq, 1), 0x1028, 0x1040)]),
        (0x1028, vec![StmtKind::Branch(test_rdi(CmpOp::Eq, 2), 0x1030, 0x1040)]),
        (0x1030, vec![call(0x9100), call(0x9110), call(0x9120), call(0x9130), call(0x9140), StmtKind::Jump(0x1050)]),
        (0x1040, vec![call(0x9200), call(0x9210), call(0x9220), call(0x9230), StmtKind::Jump(0x1050)]),
        (0x1050, vec![StmtKind::Return(None)]),
    ]);
    // (Off by default since 944: turned on here.)
    let mut st = Structurer::new(&f);
    st.early_returns = true;
    let nodes = st.run();
    let ifs = nodes.iter().filter(|n| matches!(n, Node::If(..))).count();
    assert_eq!(ifs, 2, "{nodes:#?}");
    let nodes = Structurer::new(&f).run();
    let ifs = nodes.iter().filter(|n| matches!(n, Node::If(..))).count();
    assert_eq!(ifs, 1, "{nodes:#?}");
}

/// A tail that ends the function, with a test and a loop, entered from
/// two places (change 938): copied for the second, so neither jumps
/// into the other's code. (Off by default since 941: the limit given.)
#[test]
fn a_tail_with_a_loop_is_copied_for_each_way_in() {
    use super::ir::CmpOp;
    let mut f = Func::from_stmts(&[
        (0x1000, vec![StmtKind::Branch(test_rdi(CmpOp::Eq, 0), 0x1010, 0x1020)]),
        (0x1010, vec![call(0x9000), StmtKind::Jump(0x1030)]),
        (0x1020, vec![call(0x9100), StmtKind::Jump(0x1030)]),
        // The tail: a test, a loop, a return.
        (0x1030, vec![StmtKind::Branch(test_rdi(CmpOp::Ne, 1), 0x1040, 0x1050)]),
        (0x1040, vec![call(0x9200), StmtKind::Branch(test_rdi(CmpOp::Ne, 2), 0x1040, 0x1050)]),
        (0x1050, vec![StmtKind::Return(None)]),
    ]);
    let tail = super::structure::exit_region_upto(&f, 3, 24).expect("a tail");
    assert_eq!(tail.len(), 3);
    // (Not from a block a loop goes back to.)
    assert!(super::structure::exit_region_upto(&f, 4, 24).is_none());
    assert!(super::structure::split_region_upto(&mut f, 3, 24));
    assert_eq!(f.blocks.len(), 9);
    assert_eq!(f.blocks[3].preds.len(), 1);
    let copy = f.blocks.iter().position(|b| b.start == 0x1031).expect("the copy");
    assert_eq!(f.blocks[copy].preds.len(), 1);
    // The copy's own loop and return.
    assert!(f.blocks.iter().any(|b| b.start == 0x1041 && b.succs.contains(&b_index(&f, 0x1041))));
    assert!(f.blocks.iter().any(|b| b.start == 0x1051));
}

fn b_index(f: &Func, start: u64) -> usize {
    f.blocks.iter().position(|b| b.start == start).expect("a block")
}

/// `goto L` where the code from `L:` goes on where the code after the
/// `goto` would (change 938): that code in its place; not where it
/// would go on elsewhere. (Off by default since 941: the limit given.)
#[test]
fn a_goto_to_short_code_that_goes_on_alike_is_that_code() {
    use super::structure::{Node, copy_goto_tails_upto};
    let f = Func::from_stmts(&[(0x1000, vec![StmtKind::Return(None)])]);
    let st = |k: StmtKind| Node::Stmt(Stmt::new(k, 0x1000));
    let c = test_rdi(super::ir::CmpOp::Eq, 0);
    let mut nodes = vec![
        Node::If(
            c.clone(),
            vec![Node::Goto(7)],
            vec![st(call(0x9000)), Node::Label(7), st(call(0x9100))],
            Vec::new(),
        ),
        st(StmtKind::Return(None)),
    ];
    let left = copy_goto_tails_upto(&mut nodes, &f, 8);
    assert!(left.is_empty());
    let Node::If(_, t, _, _) = &nodes[0] else { panic!() };
    assert!(matches!(&t[..], [Node::Stmt(s)] if matches!(s.kind, StmtKind::Call { callee: Callee::Addr(0x9100), .. })));
    // After the `goto`, something else first: it stays.
    let mut nodes = vec![
        Node::If(
            c.clone(),
            vec![Node::Goto(7), st(call(0x9300))],
            vec![Node::Label(7), st(call(0x9100))],
            Vec::new(),
        ),
        st(StmtKind::Return(None)),
    ];
    assert_eq!(copy_goto_tails_upto(&mut nodes, &f, 8).len(), 1);
    // Code that returns: anywhere, but not when it has a `goto` itself.
    let mut nodes = vec![
        Node::If(c.clone(), vec![Node::Goto(7)], Vec::new(), Vec::new()),
        st(call(0x9300)),
        Node::Label(7),
        st(call(0x9100)),
        st(StmtKind::Return(None)),
    ];
    assert!(copy_goto_tails_upto(&mut nodes, &f, 8).is_empty());
    let mut nodes = vec![
        Node::If(c, vec![Node::Goto(7)], Vec::new(), Vec::new()),
        st(call(0x9300)),
        Node::Label(7),
        Node::Label(8),
        st(call(0x9100)),
        Node::Goto(8),
    ];
    assert_eq!(copy_goto_tails_upto(&mut nodes, &f, 8).len(), 2);
}

/// A `case` that only jumps to where another case of its switch starts
/// (change 939): one case with both values; the `default` jumping to a
/// case makes that case the `default`.
#[test]
fn a_case_that_only_jumps_to_another_is_that_case() {
    use super::structure::{Node, merge_goto_cases};
    let st = |k: StmtKind| Node::Stmt(Stmt::new(k, 0x1000));
    let mut nodes = vec![Node::Switch(
        reg(RDI),
        vec![
            (vec![1], vec![Node::Goto(7)]),
            (vec![2, 3], vec![Node::Label(7), st(call(0x9000)), Node::Break]),
            (Vec::new(), vec![st(call(0x9100)), Node::Break]),
        ],
        Vec::new(),
    )];
    assert_eq!(merge_goto_cases(&mut nodes), 1);
    let Node::Switch(_, arms, _) = &nodes[0] else { panic!() };
    assert_eq!(arms.len(), 2);
    assert_eq!(arms[0].0, vec![2, 3, 1]);
    let mut nodes = vec![Node::Switch(
        reg(RDI),
        vec![
            (vec![2], vec![Node::Label(7), st(call(0x9000)), Node::Break]),
            (Vec::new(), vec![Node::Goto(7)]),
        ],
        Vec::new(),
    )];
    assert_eq!(merge_goto_cases(&mut nodes), 1);
    let Node::Switch(_, arms, _) = &nodes[0] else { panic!() };
    assert_eq!(arms.len(), 1);
    assert!(arms[0].0.is_empty());
}

/// `p = &var - n` (an `alloca`), then a store through `&var + -n`: through
/// `p` (change 1025: BusyBox's `echo_dg` wrote `lsa->len` below its own
/// variables).
#[test]
fn memory_from_alloca_is_reached_through_its_pointer() {
    const RCX: u8 = 1;
    let sp = || Box::new(Expr::StackAddr(-0x28));
    let size = || Box::new(reg(RCX));
    let mut f = Func::from_stmts(&[(
        0x1000,
        vec![
            StmtKind::Assign(Loc::Reg(RDI), Expr::Bin(BinOp::Sub, sp(), size(), 8)),
            StmtKind::Store(
                Expr::Bin(BinOp::Add, sp(), Box::new(Expr::Neg(size(), 8)), 8),
                Expr::c(1, 4),
                4,
            ),
            StmtKind::Assign(Loc::Reg(RCX), Expr::c(3, 8)),
            StmtKind::Store(
                Expr::Bin(BinOp::Add, sp(), Box::new(Expr::Neg(size(), 8)), 8),
                Expr::c(2, 4),
                4,
            ),
        ],
    )]);
    f.full = 8;
    super::passes::alloca_addresses(&mut f);
    let s = &f.blocks[0].stmts;
    assert!(matches!(&s[1].kind, StmtKind::Store(Expr::Loc(Loc::Reg(RDI)), ..)), "{:?}", s[1].kind);
    // (Another size by then.)
    assert!(matches!(&s[3].kind, StmtKind::Store(Expr::Bin(..), ..)), "{:?}", s[3].kind);
}

/// A floating-point register given memory by a choice reads a `double`
/// there (change 1025: 32-bit ARM SQLite's `avgFinalize`).
#[test]
fn a_double_chosen_from_memory_is_its_bits() {
    let d7 = super::simplify::VEC_BASE.with(|v| v.get()) + 7;
    let load = Expr::Load(Box::new(reg(RDI)), 8, false);
    let pick = |r: u8| {
        Expr::Select(Box::new(Expr::c(1, 1)), Box::new(load.clone()), Box::new(reg(r)))
    };
    let mut f = Func::from_stmts(&[(
        0x1000,
        vec![StmtKind::Assign(Loc::Reg(d7), pick(d7)), StmtKind::Assign(Loc::Reg(RDI), pick(RDI))],
    )]);
    super::passes::floats_chosen(&mut f);
    let float = |i: usize| {
        matches!(&f.blocks[0].stmts[i].kind, StmtKind::Assign(_, Expr::Select(_, a, _))
            if matches!(**a, Expr::Load(_, 8, true)))
    };
    assert!(float(0) && !float(1));
}

/// What `alloca` gives on Windows x64 is past the room calls' arguments
/// get at the stack pointer: `(rsp - n) + 32` is `alloca(n)` (change 1026).
#[test]
fn room_for_arguments_below_an_alloca_is_left_out() {
    let mut f = Func::from_stmts(&[(
        0x1000,
        vec![StmtKind::Assign(
            Loc::Reg(RDI),
            Expr::Bin(
                BinOp::Add,
                Box::new(Expr::Bin(BinOp::Sub, Box::new(Expr::StackAddr(-0x58)), Box::new(reg(1)), 8)),
                Box::new(Expr::c(32, 8)),
                8,
            ),
        )],
    )]);
    f.full = 8;
    f.conv = Conv::Win64;
    super::passes::alloca_addresses(&mut f);
    let kind = &f.blocks[0].stmts[0].kind;
    assert!(matches!(kind, StmtKind::Assign(_, Expr::Bin(BinOp::Sub, ..))), "{kind:?}");
}
