//! CPython 3.8–3.13 bytecode decoder, disassembler, and call-target extractor.

use std::fmt::Write;

use super::{PyCode, PyFuncEntry, PyVersion, PycFile};

/// Canonical normalized opcode across CPython 3.8–3.13.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PyOp {
    Cache,
    Nop,
    Resume,
    PopTop,
    PushNull,
    EndFor,
    EndSend,
    Swap,
    Copy,
    RotTwo,
    RotThree,
    DupTop,
    DupTopTwo,
    UnaryPositive,
    UnaryNegative,
    UnaryNot,
    UnaryInvert,
    BinaryOp,
    BinaryPower,
    BinaryMultiply,
    BinaryMatrixMultiply,
    BinaryFloorDivide,
    BinaryTrueDivide,
    BinaryModulo,
    BinaryAdd,
    BinarySubtract,
    BinarySubscr,
    BinaryLshift,
    BinaryRshift,
    BinaryAnd,
    BinaryXor,
    BinaryOr,
    InplacePower,
    InplaceMultiply,
    InplaceMatrixMultiply,
    InplaceFloorDivide,
    InplaceTrueDivide,
    InplaceModulo,
    InplaceAdd,
    InplaceSubtract,
    InplaceLshift,
    InplaceRshift,
    InplaceAnd,
    InplaceXor,
    InplaceOr,
    BinarySlice,
    StoreSlice,
    StoreSubscr,
    DeleteSubscr,
    GetIter,
    GetYieldFromIter,
    LoadBuildClass,
    LoadAssertionError,
    ReturnGenerator,
    ReturnValue,
    ReturnConst,
    YieldValue,
    SetupAnnotations,
    LoadLocals,
    PopExcept,
    PushExcInfo,
    CheckExcMatch,
    CheckEgMatch,
    Reraise,
    RaiseVarargs,
    StoreName,
    DeleteName,
    UnpackSequence,
    UnpackEx,
    ForIter,
    StoreAttr,
    DeleteAttr,
    StoreGlobal,
    DeleteGlobal,
    LoadConst,
    LoadName,
    LoadGlobal,
    LoadFast,
    LoadFastCheck,
    LoadFastAndClear,
    StoreFast,
    DeleteFast,
    LoadDeref,
    StoreDeref,
    DeleteDeref,
    LoadClosure,
    MakeCell,
    CopyFreeVars,
    LoadAttr,
    LoadMethod,
    LoadSuperAttr,
    CompareOp,
    IsOp,
    ContainsOp,
    ImportName,
    ImportFrom,
    JumpForward,
    JumpBackward,
    JumpAbsolute,
    PopJumpIfFalse,
    PopJumpIfTrue,
    PopJumpIfNone,
    PopJumpIfNotNone,
    JumpIfFalseOrPop,
    JumpIfTrueOrPop,
    BuildTuple,
    BuildList,
    BuildSet,
    BuildMap,
    BuildConstKeyMap,
    BuildString,
    BuildSlice,
    ListAppend,
    SetAdd,
    MapAdd,
    ListExtend,
    SetUpdate,
    DictMerge,
    DictUpdate,
    FormatValue,
    MakeFunction,
    Call,
    CallFunction,
    CallFunctionKw,
    CallFunctionEx,
    CallMethod,
    KwNames,
    CallIntrinsic1,
    CallIntrinsic2,
    BeforeWith,
    WithExceptStart,
    SetupWith,
    SetupFinally,
    PopBlock,
    GetLen,
    GetAwaitable,
    Unknown(u8),
}

/// One decoded CPython instruction.
#[derive(Clone, Debug)]
pub struct PyInsn {
    /// Byte offset in `co_code`.
    pub offset: usize,
    /// Raw opcode byte.
    pub raw_op: u8,
    /// Canonical opcode.
    pub op: PyOp,
    /// Accumulated argument (including any `EXTENDED_ARG` prefixes).
    pub arg: u32,
    /// Resolved bytecode jump target (byte offset), if this instruction jumps.
    pub target: Option<usize>,
    /// Byte offset of the next non-CACHE instruction.
    pub next_offset: usize,
}

/// Binary operator symbols for CPython 3.11+ `BINARY_OP` (`_nb_ops`).
pub const NB_OPS: &[&str] = &[
    "+", "&", "//", "<<", "@", "*", "%", "|", "**", ">>", "-", "/", "^",
    "+=", "&=", "//=", "<<=", "@=", "*=", "%=", "|=", "**=", ">>=", "-=", "/=", "^=",
];

/// Comparison operator symbols for `COMPARE_OP`.
pub const CMP_OPS: &[&str] = &["<", "<=", "==", "!=", ">", ">=", "in", "not in", "is", "is not"];

/// Decode a raw opcode byte for the given CPython 3.x version.
pub fn decode_op(ver: PyVersion, raw: u8) -> PyOp {
    match ver.minor {
        12 | 13 => decode_op_312(raw),
        11 => decode_op_311(raw),
        _ => decode_op_310(raw),
    }
}

fn decode_op_312(raw: u8) -> PyOp {
    match raw {
        0 => PyOp::Cache,
        1 => PyOp::PopTop,
        2 => PyOp::PushNull,
        4 => PyOp::EndFor,
        5 => PyOp::EndSend,
        9 => PyOp::Nop,
        11 => PyOp::UnaryNegative,
        12 => PyOp::UnaryNot,
        15 => PyOp::UnaryInvert,
        25 => PyOp::BinarySubscr,
        26 => PyOp::BinarySlice,
        27 => PyOp::StoreSlice,
        30 => PyOp::GetLen,
        35 => PyOp::PushExcInfo,
        36 => PyOp::CheckExcMatch,
        37 => PyOp::CheckEgMatch,
        49 => PyOp::WithExceptStart,
        53 => PyOp::BeforeWith,
        60 => PyOp::StoreSubscr,
        61 => PyOp::DeleteSubscr,
        68 => PyOp::GetIter,
        69 => PyOp::GetYieldFromIter,
        71 => PyOp::LoadBuildClass,
        74 => PyOp::LoadAssertionError,
        75 => PyOp::ReturnGenerator,
        83 => PyOp::ReturnValue,
        85 => PyOp::SetupAnnotations,
        87 => PyOp::LoadLocals,
        89 => PyOp::PopExcept,
        90 => PyOp::StoreName,
        91 => PyOp::DeleteName,
        92 => PyOp::UnpackSequence,
        93 => PyOp::ForIter,
        94 => PyOp::UnpackEx,
        95 => PyOp::StoreAttr,
        96 => PyOp::DeleteAttr,
        97 => PyOp::StoreGlobal,
        98 => PyOp::DeleteGlobal,
        99 => PyOp::Swap,
        100 => PyOp::LoadConst,
        101 => PyOp::LoadName,
        102 => PyOp::BuildTuple,
        103 => PyOp::BuildList,
        104 => PyOp::BuildSet,
        105 => PyOp::BuildMap,
        106 => PyOp::LoadAttr,
        107 => PyOp::CompareOp,
        108 => PyOp::ImportName,
        109 => PyOp::ImportFrom,
        110 => PyOp::JumpForward,
        114 => PyOp::PopJumpIfFalse,
        115 => PyOp::PopJumpIfTrue,
        116 => PyOp::LoadGlobal,
        117 => PyOp::IsOp,
        118 => PyOp::ContainsOp,
        119 => PyOp::Reraise,
        120 => PyOp::Copy,
        121 => PyOp::ReturnConst,
        122 => PyOp::BinaryOp,
        124 => PyOp::LoadFast,
        125 => PyOp::StoreFast,
        126 => PyOp::DeleteFast,
        127 => PyOp::LoadFastCheck,
        128 => PyOp::PopJumpIfNotNone,
        129 => PyOp::PopJumpIfNone,
        130 => PyOp::RaiseVarargs,
        131 => PyOp::GetAwaitable,
        132 => PyOp::MakeFunction,
        133 => PyOp::BuildSlice,
        134 => PyOp::JumpBackward,
        135 => PyOp::MakeCell,
        136 => PyOp::LoadClosure,
        137 => PyOp::LoadDeref,
        138 => PyOp::StoreDeref,
        139 => PyOp::DeleteDeref,
        140 => PyOp::JumpBackward,
        141 => PyOp::LoadSuperAttr,
        142 => PyOp::CallFunctionEx,
        143 => PyOp::LoadFastAndClear,
        145 => PyOp::ListAppend,
        146 => PyOp::SetAdd,
        147 => PyOp::MapAdd,
        149 => PyOp::CopyFreeVars,
        150 => PyOp::YieldValue,
        151 => PyOp::Resume,
        155 => PyOp::FormatValue,
        156 => PyOp::BuildConstKeyMap,
        157 => PyOp::BuildString,
        162 => PyOp::ListExtend,
        163 => PyOp::SetUpdate,
        164 => PyOp::DictMerge,
        165 => PyOp::DictUpdate,
        171 => PyOp::Call,
        172 => PyOp::KwNames,
        173 => PyOp::CallIntrinsic1,
        174 => PyOp::CallIntrinsic2,
        other => PyOp::Unknown(other),
    }
}

fn decode_op_311(raw: u8) -> PyOp {
    match raw {
        0 => PyOp::Cache,
        1 => PyOp::PopTop,
        2 => PyOp::PushNull,
        9 => PyOp::Nop,
        10 => PyOp::UnaryPositive,
        11 => PyOp::UnaryNegative,
        12 => PyOp::UnaryNot,
        15 => PyOp::UnaryInvert,
        25 => PyOp::BinarySubscr,
        30 => PyOp::GetLen,
        35 => PyOp::PushExcInfo,
        36 => PyOp::CheckExcMatch,
        37 => PyOp::CheckEgMatch,
        49 => PyOp::WithExceptStart,
        53 => PyOp::BeforeWith,
        60 => PyOp::StoreSubscr,
        61 => PyOp::DeleteSubscr,
        68 => PyOp::GetIter,
        69 => PyOp::GetYieldFromIter,
        71 => PyOp::LoadBuildClass,
        74 => PyOp::LoadAssertionError,
        75 => PyOp::ReturnGenerator,
        83 => PyOp::ReturnValue,
        85 => PyOp::SetupAnnotations,
        89 => PyOp::PopExcept,
        90 => PyOp::StoreName,
        91 => PyOp::DeleteName,
        92 => PyOp::UnpackSequence,
        93 => PyOp::ForIter,
        94 => PyOp::UnpackEx,
        95 => PyOp::StoreAttr,
        96 => PyOp::DeleteAttr,
        97 => PyOp::StoreGlobal,
        98 => PyOp::DeleteGlobal,
        99 => PyOp::Swap,
        100 => PyOp::LoadConst,
        101 => PyOp::LoadName,
        102 => PyOp::BuildTuple,
        103 => PyOp::BuildList,
        104 => PyOp::BuildSet,
        105 => PyOp::BuildMap,
        106 => PyOp::LoadAttr,
        107 => PyOp::CompareOp,
        108 => PyOp::ImportName,
        109 => PyOp::ImportFrom,
        110 => PyOp::JumpForward,
        111 => PyOp::JumpIfFalseOrPop,
        112 => PyOp::JumpIfTrueOrPop,
        114 => PyOp::PopJumpIfFalse,
        115 => PyOp::PopJumpIfTrue,
        116 => PyOp::LoadGlobal,
        117 => PyOp::IsOp,
        118 => PyOp::ContainsOp,
        119 => PyOp::Reraise,
        120 => PyOp::Copy,
        122 => PyOp::BinaryOp,
        124 => PyOp::LoadFast,
        125 => PyOp::StoreFast,
        126 => PyOp::DeleteFast,
        128 => PyOp::PopJumpIfNotNone,
        129 => PyOp::PopJumpIfNone,
        130 => PyOp::RaiseVarargs,
        131 => PyOp::GetAwaitable,
        132 => PyOp::MakeFunction,
        133 => PyOp::BuildSlice,
        134 => PyOp::JumpBackward,
        135 => PyOp::MakeCell,
        136 => PyOp::LoadClosure,
        137 => PyOp::LoadDeref,
        138 => PyOp::StoreDeref,
        139 => PyOp::DeleteDeref,
        140 => PyOp::JumpBackward,
        142 => PyOp::CallFunctionEx,
        145 => PyOp::ListAppend,
        146 => PyOp::SetAdd,
        147 => PyOp::MapAdd,
        149 => PyOp::CopyFreeVars,
        150 => PyOp::YieldValue,
        151 => PyOp::Resume,
        155 => PyOp::FormatValue,
        156 => PyOp::BuildConstKeyMap,
        157 => PyOp::BuildString,
        160 => PyOp::LoadMethod,
        162 => PyOp::ListExtend,
        163 => PyOp::SetUpdate,
        164 => PyOp::DictMerge,
        165 => PyOp::DictUpdate,
        166 => PyOp::Cache, // PRECALL in 3.11 (no-op for decompilation)
        171 => PyOp::Call,
        172 => PyOp::KwNames,
        173 => PyOp::PopJumpIfFalse, // POP_JUMP_BACKWARD_IF_FALSE
        174 => PyOp::PopJumpIfTrue,  // POP_JUMP_BACKWARD_IF_TRUE
        other => PyOp::Unknown(other),
    }
}

fn decode_op_310(raw: u8) -> PyOp {
    match raw {
        1 => PyOp::PopTop,
        2 => PyOp::RotTwo,
        3 => PyOp::RotThree,
        4 => PyOp::DupTop,
        5 => PyOp::DupTopTwo,
        9 => PyOp::Nop,
        10 => PyOp::UnaryPositive,
        11 => PyOp::UnaryNegative,
        12 => PyOp::UnaryNot,
        15 => PyOp::UnaryInvert,
        19 => PyOp::BinaryPower,
        20 => PyOp::BinaryMultiply,
        22 => PyOp::BinaryModulo,
        23 => PyOp::BinaryAdd,
        24 => PyOp::BinarySubtract,
        25 => PyOp::BinarySubscr,
        26 => PyOp::BinaryFloorDivide,
        27 => PyOp::BinaryTrueDivide,
        28 => PyOp::InplaceFloorDivide,
        29 => PyOp::InplaceTrueDivide,
        55 => PyOp::InplaceAdd,
        56 => PyOp::InplaceSubtract,
        57 => PyOp::InplaceMultiply,
        59 => PyOp::InplaceModulo,
        60 => PyOp::StoreSubscr,
        61 => PyOp::DeleteSubscr,
        62 => PyOp::BinaryLshift,
        63 => PyOp::BinaryRshift,
        64 => PyOp::BinaryAnd,
        65 => PyOp::BinaryXor,
        66 => PyOp::BinaryOr,
        67 => PyOp::InplacePower,
        68 => PyOp::GetIter,
        69 => PyOp::GetYieldFromIter,
        71 => PyOp::LoadBuildClass,
        74 => PyOp::LoadAssertionError,
        75 => PyOp::InplaceLshift,
        76 => PyOp::InplaceRshift,
        77 => PyOp::InplaceAnd,
        78 => PyOp::InplaceXor,
        79 => PyOp::InplaceOr,
        83 => PyOp::ReturnValue,
        85 => PyOp::SetupAnnotations,
        86 => PyOp::YieldValue,
        87 => PyOp::PopBlock,
        89 => PyOp::PopExcept,
        90 => PyOp::StoreName,
        91 => PyOp::DeleteName,
        92 => PyOp::UnpackSequence,
        93 => PyOp::ForIter,
        94 => PyOp::UnpackEx,
        95 => PyOp::StoreAttr,
        96 => PyOp::DeleteAttr,
        97 => PyOp::StoreGlobal,
        98 => PyOp::DeleteGlobal,
        100 => PyOp::LoadConst,
        101 => PyOp::LoadName,
        102 => PyOp::BuildTuple,
        103 => PyOp::BuildList,
        104 => PyOp::BuildSet,
        105 => PyOp::BuildMap,
        106 => PyOp::LoadAttr,
        107 => PyOp::CompareOp,
        108 => PyOp::ImportName,
        109 => PyOp::ImportFrom,
        110 => PyOp::JumpForward,
        111 => PyOp::JumpIfFalseOrPop,
        112 => PyOp::JumpIfTrueOrPop,
        113 => PyOp::JumpAbsolute,
        114 => PyOp::PopJumpIfFalse,
        115 => PyOp::PopJumpIfTrue,
        116 => PyOp::LoadGlobal,
        117 => PyOp::IsOp,
        118 => PyOp::ContainsOp,
        119 => PyOp::Reraise,
        122 => PyOp::SetupFinally,
        124 => PyOp::LoadFast,
        125 => PyOp::StoreFast,
        126 => PyOp::DeleteFast,
        130 => PyOp::RaiseVarargs,
        131 => PyOp::CallFunction,
        132 => PyOp::MakeFunction,
        133 => PyOp::BuildSlice,
        135 => PyOp::LoadClosure,
        136 => PyOp::LoadDeref,
        137 => PyOp::StoreDeref,
        138 => PyOp::DeleteDeref,
        141 => PyOp::CallFunctionKw,
        142 => PyOp::CallFunctionEx,
        143 => PyOp::SetupWith,
        145 => PyOp::ListAppend,
        146 => PyOp::SetAdd,
        147 => PyOp::MapAdd,
        155 => PyOp::FormatValue,
        156 => PyOp::BuildConstKeyMap,
        157 => PyOp::BuildString,
        160 => PyOp::LoadMethod,
        161 => PyOp::CallMethod,
        162 => PyOp::ListExtend,
        163 => PyOp::SetUpdate,
        164 => PyOp::DictMerge,
        165 => PyOp::DictUpdate,
        other => PyOp::Unknown(other),
    }
}

/// Number of inline `CACHE` 2-byte entries immediately following an instruction
/// in CPython 3.11 / 3.12 (so jumps skip past them automatically).
fn cache_entries(ver: PyVersion, op: PyOp) -> usize {
    if ver.minor < 11 {
        return 0;
    }
    if ver.minor == 11 {
        return match op {
            PyOp::BinarySubscr | PyOp::StoreSubscr | PyOp::BinaryOp | PyOp::ForIter => 4,
            PyOp::CompareOp => 2,
            PyOp::LoadGlobal => 5,
            PyOp::LoadAttr => 4,
            PyOp::LoadMethod => 10,
            PyOp::Call => 4,
            _ => 0,
        };
    }
    // CPython 3.12 (exact inline cache counts):
    match op {
        PyOp::BinarySubscr | PyOp::StoreSubscr | PyOp::BinaryOp | PyOp::CompareOp
        | PyOp::ForIter | PyOp::UnpackSequence | PyOp::LoadSuperAttr => 1,
        PyOp::Call => 3,
        PyOp::LoadGlobal => 4,
        PyOp::LoadAttr => 9,
        _ => 0,
    }
}

/// Decode all instructions in a `PyCode`, skipping inline `CACHE` entries and
/// resolving `EXTENDED_ARG` and jump targets.
pub fn decode_code(ver: PyVersion, code: &PyCode) -> Vec<PyInsn> {
    let bytes = &code.code;
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut ext_arg: u32 = 0;

    while i + 1 < bytes.len() {
        let offset = i;
        let raw_op = bytes[i];
        let raw_arg = bytes[i + 1] as u32;
        i += 2;

        if raw_op == 144 {
            // EXTENDED_ARG
            ext_arg = (ext_arg | raw_arg) << 8;
            continue;
        }
        let arg = ext_arg | raw_arg;
        ext_arg = 0;

        let op = decode_op(ver, raw_op);
        if op == PyOp::Cache {
            continue;
        }

        // Skip inline CACHE entries that follow this opcode in 3.11+.
        let skip = cache_entries(ver, op) * 2;
        let next_offset = (i + skip).min(bytes.len());
        // Advance `i` only past actual CACHE (0x00) pairs so we stay safe across minor revisions.
        let mut advanced = i;
        while advanced < next_offset && advanced + 1 < bytes.len() && bytes[advanced] == 0 {
            advanced += 2;
        }
        i = advanced;

        let target = resolve_jump_target(ver, op, raw_op, offset, i, arg);
        out.push(PyInsn {
            offset,
            raw_op,
            op,
            arg,
            target,
            next_offset: i,
        });
    }
    out
}

fn resolve_jump_target(
    ver: PyVersion,
    op: PyOp,
    raw_op: u8,
    _offset: usize,
    next_after_caches: usize,
    arg: u32,
) -> Option<usize> {
    let delta = if ver.minor >= 10 {
        (arg as usize) * 2
    } else {
        arg as usize
    };
    match op {
        PyOp::JumpForward | PyOp::ForIter | PyOp::SetupFinally | PyOp::SetupWith => {
            Some(next_after_caches.saturating_add(delta))
        }
        PyOp::JumpBackward => Some(next_after_caches.saturating_sub(delta)),
        PyOp::JumpAbsolute => Some(delta),
        PyOp::PopJumpIfFalse
        | PyOp::PopJumpIfTrue
        | PyOp::PopJumpIfNone
        | PyOp::PopJumpIfNotNone
        | PyOp::JumpIfFalseOrPop
        | PyOp::JumpIfTrueOrPop => {
            if ver.minor >= 11 {
                // 3.11 backward pop-jumps (raw 173/174) subtract; 3.12+ all pop-jumps are forward.
                if ver.minor == 11 && matches!(raw_op, 173 | 174) {
                    Some(next_after_caches.saturating_sub(delta))
                } else {
                    Some(next_after_caches.saturating_add(delta))
                }
            } else {
                Some(delta)
            }
        }
        _ => None,
    }
}

pub fn op_name(op: PyOp) -> &'static str {
    match op {
        PyOp::Cache => "CACHE",
        PyOp::Nop => "NOP",
        PyOp::Resume => "RESUME",
        PyOp::PopTop => "POP_TOP",
        PyOp::PushNull => "PUSH_NULL",
        PyOp::EndFor => "END_FOR",
        PyOp::EndSend => "END_SEND",
        PyOp::Swap => "SWAP",
        PyOp::Copy => "COPY",
        PyOp::RotTwo => "ROT_TWO",
        PyOp::RotThree => "ROT_THREE",
        PyOp::DupTop => "DUP_TOP",
        PyOp::DupTopTwo => "DUP_TOP_TWO",
        PyOp::UnaryPositive => "UNARY_POSITIVE",
        PyOp::UnaryNegative => "UNARY_NEGATIVE",
        PyOp::UnaryNot => "UNARY_NOT",
        PyOp::UnaryInvert => "UNARY_INVERT",
        PyOp::BinaryOp => "BINARY_OP",
        PyOp::BinaryPower => "BINARY_POWER",
        PyOp::BinaryMultiply => "BINARY_MULTIPLY",
        PyOp::BinaryMatrixMultiply => "BINARY_MATRIX_MULTIPLY",
        PyOp::BinaryFloorDivide => "BINARY_FLOOR_DIVIDE",
        PyOp::BinaryTrueDivide => "BINARY_TRUE_DIVIDE",
        PyOp::BinaryModulo => "BINARY_MODULO",
        PyOp::BinaryAdd => "BINARY_ADD",
        PyOp::BinarySubtract => "BINARY_SUBTRACT",
        PyOp::BinarySubscr => "BINARY_SUBSCR",
        PyOp::BinaryLshift => "BINARY_LSHIFT",
        PyOp::BinaryRshift => "BINARY_RSHIFT",
        PyOp::BinaryAnd => "BINARY_AND",
        PyOp::BinaryXor => "BINARY_XOR",
        PyOp::BinaryOr => "BINARY_OR",
        PyOp::InplacePower => "INPLACE_POWER",
        PyOp::InplaceMultiply => "INPLACE_MULTIPLY",
        PyOp::InplaceMatrixMultiply => "INPLACE_MATRIX_MULTIPLY",
        PyOp::InplaceFloorDivide => "INPLACE_FLOOR_DIVIDE",
        PyOp::InplaceTrueDivide => "INPLACE_TRUE_DIVIDE",
        PyOp::InplaceModulo => "INPLACE_MODULO",
        PyOp::InplaceAdd => "INPLACE_ADD",
        PyOp::InplaceSubtract => "INPLACE_SUBTRACT",
        PyOp::InplaceLshift => "INPLACE_LSHIFT",
        PyOp::InplaceRshift => "INPLACE_RSHIFT",
        PyOp::InplaceAnd => "INPLACE_AND",
        PyOp::InplaceXor => "INPLACE_XOR",
        PyOp::InplaceOr => "INPLACE_OR",
        PyOp::BinarySlice => "BINARY_SLICE",
        PyOp::StoreSlice => "STORE_SLICE",
        PyOp::StoreSubscr => "STORE_SUBSCR",
        PyOp::DeleteSubscr => "DELETE_SUBSCR",
        PyOp::GetIter => "GET_ITER",
        PyOp::GetYieldFromIter => "GET_YIELD_FROM_ITER",
        PyOp::LoadBuildClass => "LOAD_BUILD_CLASS",
        PyOp::LoadAssertionError => "LOAD_ASSERTION_ERROR",
        PyOp::ReturnGenerator => "RETURN_GENERATOR",
        PyOp::ReturnValue => "RETURN_VALUE",
        PyOp::ReturnConst => "RETURN_CONST",
        PyOp::YieldValue => "YIELD_VALUE",
        PyOp::SetupAnnotations => "SETUP_ANNOTATIONS",
        PyOp::LoadLocals => "LOAD_LOCALS",
        PyOp::PopExcept => "POP_EXCEPT",
        PyOp::PushExcInfo => "PUSH_EXC_INFO",
        PyOp::CheckExcMatch => "CHECK_EXC_MATCH",
        PyOp::CheckEgMatch => "CHECK_EG_MATCH",
        PyOp::Reraise => "RERAISE",
        PyOp::RaiseVarargs => "RAISE_VARARGS",
        PyOp::StoreName => "STORE_NAME",
        PyOp::DeleteName => "DELETE_NAME",
        PyOp::UnpackSequence => "UNPACK_SEQUENCE",
        PyOp::UnpackEx => "UNPACK_EX",
        PyOp::ForIter => "FOR_ITER",
        PyOp::StoreAttr => "STORE_ATTR",
        PyOp::DeleteAttr => "DELETE_ATTR",
        PyOp::StoreGlobal => "STORE_GLOBAL",
        PyOp::DeleteGlobal => "DELETE_GLOBAL",
        PyOp::LoadConst => "LOAD_CONST",
        PyOp::LoadName => "LOAD_NAME",
        PyOp::LoadGlobal => "LOAD_GLOBAL",
        PyOp::LoadFast => "LOAD_FAST",
        PyOp::LoadFastCheck => "LOAD_FAST_CHECK",
        PyOp::LoadFastAndClear => "LOAD_FAST_AND_CLEAR",
        PyOp::StoreFast => "STORE_FAST",
        PyOp::DeleteFast => "DELETE_FAST",
        PyOp::LoadDeref => "LOAD_DEREF",
        PyOp::StoreDeref => "STORE_DEREF",
        PyOp::DeleteDeref => "DELETE_DEREF",
        PyOp::LoadClosure => "LOAD_CLOSURE",
        PyOp::MakeCell => "MAKE_CELL",
        PyOp::CopyFreeVars => "COPY_FREE_VARS",
        PyOp::LoadAttr => "LOAD_ATTR",
        PyOp::LoadMethod => "LOAD_METHOD",
        PyOp::LoadSuperAttr => "LOAD_SUPER_ATTR",
        PyOp::CompareOp => "COMPARE_OP",
        PyOp::IsOp => "IS_OP",
        PyOp::ContainsOp => "CONTAINS_OP",
        PyOp::ImportName => "IMPORT_NAME",
        PyOp::ImportFrom => "IMPORT_FROM",
        PyOp::JumpForward => "JUMP_FORWARD",
        PyOp::JumpBackward => "JUMP_BACKWARD",
        PyOp::JumpAbsolute => "JUMP_ABSOLUTE",
        PyOp::PopJumpIfFalse => "POP_JUMP_IF_FALSE",
        PyOp::PopJumpIfTrue => "POP_JUMP_IF_TRUE",
        PyOp::PopJumpIfNone => "POP_JUMP_IF_NONE",
        PyOp::PopJumpIfNotNone => "POP_JUMP_IF_NOT_NONE",
        PyOp::JumpIfFalseOrPop => "JUMP_IF_FALSE_OR_POP",
        PyOp::JumpIfTrueOrPop => "JUMP_IF_TRUE_OR_POP",
        PyOp::BuildTuple => "BUILD_TUPLE",
        PyOp::BuildList => "BUILD_LIST",
        PyOp::BuildSet => "BUILD_SET",
        PyOp::BuildMap => "BUILD_MAP",
        PyOp::BuildConstKeyMap => "BUILD_CONST_KEY_MAP",
        PyOp::BuildString => "BUILD_STRING",
        PyOp::BuildSlice => "BUILD_SLICE",
        PyOp::ListAppend => "LIST_APPEND",
        PyOp::SetAdd => "SET_ADD",
        PyOp::MapAdd => "MAP_ADD",
        PyOp::ListExtend => "LIST_EXTEND",
        PyOp::SetUpdate => "SET_UPDATE",
        PyOp::DictMerge => "DICT_MERGE",
        PyOp::DictUpdate => "DICT_UPDATE",
        PyOp::FormatValue => "FORMAT_VALUE",
        PyOp::MakeFunction => "MAKE_FUNCTION",
        PyOp::Call => "CALL",
        PyOp::CallFunction => "CALL_FUNCTION",
        PyOp::CallFunctionKw => "CALL_FUNCTION_KW",
        PyOp::CallFunctionEx => "CALL_FUNCTION_EX",
        PyOp::CallMethod => "CALL_METHOD",
        PyOp::KwNames => "KW_NAMES",
        PyOp::CallIntrinsic1 => "CALL_INTRINSIC_1",
        PyOp::CallIntrinsic2 => "CALL_INTRINSIC_2",
        PyOp::BeforeWith => "BEFORE_WITH",
        PyOp::WithExceptStart => "WITH_EXCEPT_START",
        PyOp::SetupWith => "SETUP_WITH",
        PyOp::SetupFinally => "SETUP_FINALLY",
        PyOp::PopBlock => "POP_BLOCK",
        PyOp::GetLen => "GET_LEN",
        PyOp::GetAwaitable => "GET_AWAITABLE",
        PyOp::Unknown(_) => "UNKNOWN",
    }
}

/// Format operand annotation for disassembly output (similar to Python's `dis.dis`).
fn format_operand(ver: PyVersion, code: &PyCode, ins: &PyInsn) -> String {
    match ins.op {
        PyOp::LoadConst | PyOp::ReturnConst | PyOp::KwNames => {
            if let Some(c) = code.consts.get(ins.arg as usize) {
                format!("{} ({})", ins.arg, c.repr())
            } else {
                ins.arg.to_string()
            }
        }
        PyOp::LoadName
        | PyOp::StoreName
        | PyOp::DeleteName
        | PyOp::StoreAttr
        | PyOp::DeleteAttr
        | PyOp::StoreGlobal
        | PyOp::DeleteGlobal
        | PyOp::ImportName
        | PyOp::ImportFrom
        | PyOp::LoadMethod => {
            if let Some(n) = code.names.get(ins.arg as usize) {
                format!("{} ({n})", ins.arg)
            } else {
                ins.arg.to_string()
            }
        }
        PyOp::LoadGlobal => {
            let idx = if ver.minor >= 11 {
                (ins.arg >> 1) as usize
            } else {
                ins.arg as usize
            };
            let prefix = if ver.minor >= 11 && (ins.arg & 1) != 0 {
                "NULL + "
            } else {
                ""
            };
            if let Some(n) = code.names.get(idx) {
                format!("{} ({prefix}{n})", ins.arg)
            } else {
                ins.arg.to_string()
            }
        }
        PyOp::LoadAttr => {
            let idx = if ver.minor >= 12 {
                (ins.arg >> 1) as usize
            } else {
                ins.arg as usize
            };
            if let Some(n) = code.names.get(idx) {
                format!("{} ({n})", ins.arg)
            } else {
                ins.arg.to_string()
            }
        }
        PyOp::LoadFast
        | PyOp::LoadFastCheck
        | PyOp::LoadFastAndClear
        | PyOp::StoreFast
        | PyOp::DeleteFast => {
            if let Some(n) = code.localsplusnames.get(ins.arg as usize) {
                format!("{} ({n})", ins.arg)
            } else {
                ins.arg.to_string()
            }
        }
        PyOp::LoadDeref | PyOp::StoreDeref | PyOp::DeleteDeref | PyOp::LoadClosure | PyOp::MakeCell => {
            let name = if ver.minor >= 11 {
                code.localsplusnames.get(ins.arg as usize)
            } else {
                let idx = ins.arg as usize;
                if idx < code.cellvars.len() {
                    code.cellvars.get(idx)
                } else {
                    code.freevars.get(idx - code.cellvars.len())
                }
            };
            if let Some(n) = name {
                format!("{} ({n})", ins.arg)
            } else {
                ins.arg.to_string()
            }
        }
        PyOp::BinaryOp => {
            let sym = NB_OPS.get(ins.arg as usize).copied().unwrap_or("?");
            format!("{} ({sym})", ins.arg)
        }
        PyOp::CompareOp => {
            let idx = if ver.minor >= 13 {
                (ins.arg >> 5) as usize
            } else if ver.minor == 12 {
                (ins.arg >> 4) as usize
            } else {
                ins.arg as usize
            };
            let sym = CMP_OPS.get(idx).copied().unwrap_or("?");
            format!("{} ({sym})", ins.arg)
        }
        PyOp::IsOp => format!("{} ({})", ins.arg, if ins.arg == 0 { "is" } else { "is not" }),
        PyOp::ContainsOp => format!("{} ({})", ins.arg, if ins.arg == 0 { "in" } else { "not in" }),
        _ => {
            if let Some(t) = ins.target {
                format!("{} (to {t})", ins.arg)
            } else if ins.arg != 0 || ins.raw_op >= 90 {
                ins.arg.to_string()
            } else {
                String::new()
            }
        }
    }
}

/// Disassemble a single code object into a readable bytecode listing.
pub fn disassemble_func(pyc: &PycFile, func: &PyFuncEntry) -> String {
    let mut out = String::new();
    let c = &func.code;
    let _ = writeln!(
        out,
        "; Python {} code object {} ({}:{}, {} args, {} locals)",
        pyc.version, func.display_name, c.filename, c.firstlineno, c.argcount, c.nlocals
    );
    let insns = decode_code(pyc.version, c);
    for ins in &insns {
        let addr = func.vma + ins.offset as u64;
        let name = op_name(ins.op);
        let opnd = format_operand(pyc.version, c, ins);
        if opnd.is_empty() {
            let _ = writeln!(out, "  {addr:08x}  {:4}  {name}", ins.offset);
        } else {
            let _ = writeln!(out, "  {addr:08x}  {:4}  {name:<22} {opnd}", ins.offset);
        }
    }
    if !c.exceptiontable.is_empty() {
        let _ = writeln!(out, "; ExceptionTable:");
        for e in &c.exceptiontable {
            let _ = writeln!(
                out,
                ";   {}..{} -> {} [depth={}{}]",
                e.start,
                e.end,
                e.target,
                e.depth,
                if e.lasti { " lasti" } else { "" }
            );
        }
    }
    out
}

/// Disassemble every code object in a `.pyc` file.
pub fn disassemble_file(pyc: &PycFile) -> String {
    let mut out = String::new();
    for (i, f) in pyc.funcs.iter().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        out.push_str(&disassemble_func(pyc, f));
    }
    out
}

/// Extract statically visible global/name call targets from a code object (for call graphs).
pub fn func_calls(pyc: &PycFile, code: &PyCode) -> Vec<String> {
    let insns = decode_code(pyc.version, code);
    let mut calls = Vec::new();
    let mut last_name: Option<String> = None;
    for ins in &insns {
        match ins.op {
            PyOp::LoadGlobal => {
                let idx = if pyc.version.minor >= 11 {
                    (ins.arg >> 1) as usize
                } else {
                    ins.arg as usize
                };
                last_name = code.names.get(idx).cloned();
            }
            PyOp::LoadName => {
                last_name = code.names.get(ins.arg as usize).cloned();
            }
            PyOp::LoadAttr => {
                let idx = if pyc.version.minor >= 12 {
                    (ins.arg >> 1) as usize
                } else {
                    ins.arg as usize
                };
                if let Some(attr) = code.names.get(idx) {
                    last_name = Some(attr.clone());
                }
            }
            PyOp::Call | PyOp::CallFunction | PyOp::CallFunctionKw | PyOp::CallMethod => {
                if let Some(n) = last_name.take()
                    && !calls.contains(&n)
                {
                    calls.push(n);
                }
            }
            _ => {}
        }
    }
    calls
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pyc::{CO_OPTIMIZED, PYC_BASE_VMA, PyObj};

    fn make_code(code: Vec<u8>, consts: Vec<PyObj>, names: Vec<&str>, vars: Vec<&str>) -> PyCode {
        PyCode {
            argcount: vars.len() as u32,
            posonlyargcount: 0,
            kwonlyargcount: 0,
            nlocals: vars.len() as u32,
            stacksize: 4,
            flags: CO_OPTIMIZED,
            code,
            consts,
            names: names.into_iter().map(str::to_string).collect(),
            varnames: vars.iter().map(|s| (*s).to_string()).collect(),
            freevars: Vec::new(),
            cellvars: Vec::new(),
            localsplusnames: vars.into_iter().map(str::to_string).collect(),
            filename: "t.py".into(),
            name: "f".into(),
            qualname: "f".into(),
            firstlineno: 1,
            exceptiontable: Vec::new(),
        }
    }

    #[test]
    fn decodes_extended_arg_cache_and_jump_targets_across_38_to_313() {
        // Python 3.10: EXTENDED_ARG(1) + LOAD_CONST(2) => arg 0x102; JUMP_FORWARD(+4) -> offset 10
        let c310 = make_code(vec![144, 1, 100, 2, 110, 2, 100, 0, 83, 0], vec![PyObj::None], vec![], vec![]);
        let insns310 = decode_code(PyVersion { major: 3, minor: 10 }, &c310);
        assert_eq!(insns310[0].op, PyOp::LoadConst);
        assert_eq!(insns310[0].arg, 0x102);
        assert_eq!(insns310[1].op, PyOp::JumpForward);
        assert_eq!(insns310[1].target, Some(10));

        // Python 3.11: inline CACHE entries skipped in next_offset + PRECALL(166) treated as Cache
        let c311 = make_code(
            vec![151, 0, 116, 1, 0, 0, 0, 0, 166, 0, 171, 0, 0, 0, 83, 0],
            vec![PyObj::None],
            vec!["foo"],
            vec![],
        );
        let insns311 = decode_code(PyVersion { major: 3, minor: 11 }, &c311);
        assert!(insns311.iter().any(|i| i.op == PyOp::LoadGlobal && i.arg == 1));
        assert!(insns311.iter().any(|i| i.op == PyOp::Call));
        let pyc311 = PycFile {
            magic: 3495,
            version: PyVersion { major: 3, minor: 11 },
            flags: 0,
            timestamp: 0,
            source_size: 0,
            source_hash: None,
            root: c311.clone(),
            funcs: vec![PyFuncEntry {
                index: 0,
                vma: PYC_BASE_VMA,
                display_name: "f".into(),
                code: c311.clone(),
            }],
        };
        assert_eq!(func_calls(&pyc311, &c311), vec!["foo".to_string()]);

        // Python 3.13: RETURN_CONST(121) + BINARY_OP(122)
        let c313 = make_code(vec![124, 0, 124, 1, 122, 0, 0, 0, 121, 0], vec![PyObj::Int(42)], vec![], vec!["a", "b"]);
        let insns313 = decode_code(PyVersion { major: 3, minor: 13 }, &c313);
        assert!(insns313.iter().any(|i| i.op == PyOp::BinaryOp));
        assert!(insns313.iter().any(|i| i.op == PyOp::ReturnConst && i.arg == 0));
    }
}
