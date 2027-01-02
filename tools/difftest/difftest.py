#!/usr/bin/env python3
"""Run a binary's functions and their recompiled decompiled code side by
side, and compare what they do.

`kire db PROJECT recompile BINARY --objects DIR` compiles each
function's decompiled C as the binary was compiled and keeps the object
files, with a manifest. This loads the binary into an emulator (Unicorn),
places each recompiled function next to it (its undefined symbols resolved
to the binary's own functions and globals, by name), and runs both on the
same inputs:

- arguments as the function's prototype (the C compiled) says: integers
  from a few interesting values and random ones, pointers to buffers of
  random bytes (some of whose words point to other buffers), floats;
- every other function of the binary, and every import, stands in for
  itself: the call is recorded (callee and arguments) and returns a value
  made from them, the same for both sides; common C library functions
  (memcpy, strlen, malloc, ...) do what they do; a call through a pointer
  read from the buffers' random bytes stands in the same way (the buffers
  and the heap aren't executable);
- then compared: the result, the calls made in order with their arguments,
  and the memory written (the binary's data, the buffers, the heap),
  pointers to the same string counting as the same.

A function agrees when every run that finished on both sides gave the same;
one that differs is a bug in the decompiled code (or in what the
decompiler knows of a callee), which the instruction compare of `db
recompile` can't show: the same shape with a wrong constant, or a
different but equivalent instruction sequence that counts as a mismatch
there.

    python3 tools/difftest/difftest.py DIR                # every function in DIR's manifest
    python3 tools/difftest/difftest.py DIR --only name    # one function, with what differed
    python3 tools/difftest/difftest.py DIR --json out.json
    python3 tools/difftest/difftest.py DIR --jobs 8       # 8 functions at a time

Needs `pip install unicorn pyelftools`. x86-64 ELF (gcc and clang builds),
x86-64 PE (MinGW's: COFF objects, the Windows x64 convention), 32-bit x86
PE (MinGW's and MSVC's: cdecl, stdcall, fastcall, thiscall), AArch64 ELF
and PE (MSVC's), and 32-bit ARM ELF (Thumb and ARM code, the hard-float
convention).
"""

import argparse
import copy
import hashlib
import json
import os
import random
import re
import struct
import sys
import time
import zlib

from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from elftools.elf.sections import SymbolTableSection
from unicorn import (UC_ARCH_ARM, UC_ARCH_ARM64, UC_MODE_ARM, UC_ARCH_X86, UC_ARCH_RISCV, UC_MODE_RISCV64, UC_HOOK_INSN_INVALID, UC_HOOK_BLOCK, UC_HOOK_CODE, UC_HOOK_INTR, UC_HOOK_MEM_FETCH_PROT, UC_HOOK_MEM_FETCH_UNMAPPED,
                     UC_HOOK_MEM_READ_UNMAPPED, UC_HOOK_MEM_WRITE_UNMAPPED, UC_MODE_32, UC_MODE_64, UC_PROT_ALL, UC_PROT_READ,
                     UC_PROT_WRITE, UC_HOOK_MEM_WRITE, Uc, UcError)
from unicorn.x86_const import (UC_X86_REG_FS_BASE, UC_X86_REG_GS_BASE, UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RAX, UC_X86_REG_RCX,
                               UC_X86_REG_RDI, UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSI, UC_X86_REG_RSP,
                               UC_X86_REG_XMM0, UC_X86_REG_XMM1, UC_X86_REG_XMM2, UC_X86_REG_XMM3, UC_X86_REG_XMM4,
                               UC_X86_REG_XMM5, UC_X86_REG_XMM6, UC_X86_REG_XMM7, UC_X86_REG_RBX, UC_X86_REG_RBP,
                               UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15, UC_X86_REG_R10,
                               UC_X86_REG_R11, UC_X86_REG_XMM8, UC_X86_REG_XMM9, UC_X86_REG_XMM10,
                               UC_X86_REG_XMM11, UC_X86_REG_XMM12, UC_X86_REG_XMM13, UC_X86_REG_XMM14,
                               UC_X86_REG_XMM15)

PAGE = 0x1000
IMAGE_BASE = 0x4_0000_0000      # where a position-independent binary goes
OBJ_BASE = 0x4_4000_0000        # the recompiled function and its data
STUB_BASE = 0x4_6000_0000       # imports: one int3 each
# Control Flow Guard's pointers, by name (with and without the leading
# underscore 32-bit names have), and the stand-in each holds.
GUARD_POINTERS = {
    p + n: g
    for p in ("", "_")
    for n, g in (
        ("__guard_dispatch_icall_fptr", "_guard_dispatch_icall"),
        ("__guard_xfg_dispatch_icall_fptr", "_guard_dispatch_icall"),
        ("__guard_check_icall_fptr", "_guard_check_icall"),
        ("__guard_xfg_check_icall_fptr", "_guard_check_icall"),
    )
}


def stub_data(image):
    """The words kept in stubs (`GUARD_POINTERS`), written again whenever
    the stubs are filled with traps."""
    if not hasattr(image, "stub_words"):
        image.stub_words = {}
    return image.stub_words
SENTINEL = 0x4_6fff_0000        # the return address: an int3
TLS_BASE = 0x7f00_0000_0000     # fs: the stack protector's canary at fs:0x28
STACK_TOP = 0x7ff0_0000_0000
STACK_SIZE = 0x10_0000
ARG_BASE = 0x6000_0000_0000     # the buffers pointer arguments point to
# (Their distance a multiple of the usual struct sizes, 24, 40, 48, 56,
# 72: a compiler divides the difference of two pointers to such by a
# multiplication that is only right for a multiple, and the decompiled code
# says what the source does, `(b - a) / 48`. It was 4096. Change 1021.)
ARG_BUF = 5040
ARG_BUFS = 16
# (Whole pages, all of it set before each run: what is past the last buffer
# was left as the run before had written it, 20 functions of 22,802 differed
# for it. Change 1024.)
ARG_SIZE = 0x14000
HEAP_BASE = 0x6100_0000_0000    # malloc's
HEAP_SIZE = 0x40_0000
ZERO_STACK = bytes(0x10_0000)
CANARY = 0x2f8b_31a4_09c6_d500
WORD = 8                        # a pointer's size (32-bit ARM: 4)
LONG_DOUBLE = 8                 # a `long double`'s value (x86-64 System V: 10, on the stack and in st(0))
MASK = 2 ** 64 - 1
OBJ_SIZE = 0x100_0000           # room for the recompiled function and its data
STUBS_SIZE = 0x1000_0000
LIMIT = 200_000                 # instructions per run
# Functions of the C and C++ runtimes that don't come back.
NO_RETURN = {"__stack_chk_fail", "abort", "exit", "_exit", "__assert_fail", "longjmp", "__longjmp_chk",
             "siglongjmp", "__cxa_throw", "_Unwind_Resume", "__fortify_fail", "__chk_fail",
             "ExitProcess", "_assert", "_wassert", "__report_gsfailure", "RaiseException",
             "_invalid_parameter_noinfo_noreturn", "__report_rangecheckfailure", "_CxxThrowException",
             "terminate", "quick_exit"}
NO_RETURN_BARE = {n.lstrip("_") for n in NO_RETURN}
MAX_CALLS = 2_000               # calls per run

INT_REGS = [UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RDX, UC_X86_REG_RCX, UC_X86_REG_R8, UC_X86_REG_R9]
# Windows x64: the first four arguments by position, an integer one in
# these, a floating point one in xmm0-3; then on the stack after 32 bytes
# the callee may keep them in.
WIN_INT_REGS = [UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9]

# AArch64 (AAPCS64): x0-x7 and d0-d7 (v0-v7) the arguments, x0 and d0 the
# result, x30 the return address; x0-x17 and v0-v7, v16-v31 a call's.
from unicorn import arm64_const as A64  # noqa: E402
ARM_INT = [getattr(A64, f"UC_ARM64_REG_X{i}") for i in range(8)]
ARM_FP = [getattr(A64, f"UC_ARM64_REG_D{i}") for i in range(8)]
ARM_SCRATCH = [getattr(A64, f"UC_ARM64_REG_X{i}") for i in range(8, 29)]
ARM_VEC = [getattr(A64, f"UC_ARM64_REG_Q{i}") for i in range(32)]
ARM_CALL_CLOBBERS = [getattr(A64, f"UC_ARM64_REG_X{i}") for i in range(18)]

# 64-bit RISC-V (LP64D): a0-a7 and fa0-fa7 the arguments, a0/a1 and
# fa0/fa1 the results. Change 1111.
from unicorn import riscv_const as RV  # noqa: E402

RV_X = [getattr(RV, f"UC_RISCV_REG_X{i}") for i in range(32)]
RV_F = [getattr(RV, f"UC_RISCV_REG_F{i}") for i in range(32)]
RV_INT, RV_FP = RV_X[10:18], RV_F[10:18]
RV_CALL_CLOBBERS = RV_X[5:8] + RV_X[10:18] + RV_X[28:32]
RV_TRAP = b"\x02\x90"           # c.ebreak

# 32-bit ARM (AAPCS, hard float: arm-linux-gnueabihf): r0-r3 the integer
# arguments (a 64-bit one in an even pair), s0-s15 / d0-d7 the floating
# point ones, then the stack; r0 (r0:r1) or s0 / d0 the result, lr the
# return address; r0-r3 and r12 a call's.
from unicorn import arm_const as A32  # noqa: E402
A32_INT = [getattr(A32, f"UC_ARM_REG_R{i}") for i in range(4)]
A32_SCRATCH = [getattr(A32, f"UC_ARM_REG_R{i}") for i in range(4, 13)]
A32_D = [getattr(A32, f"UC_ARM_REG_D{i}") for i in range(32)]
A32_S = [getattr(A32, f"UC_ARM_REG_S{i}") for i in range(32)]
A32_CALL_CLOBBERS = A32_INT + [A32.UC_ARM_REG_R12]
# What stops the emulator, in either instruction set: as an ARM word
# `bkpt #0xbe0`, its first halfword Thumb's `bkpt #0x70` (a function's
# start, a stub, the return address reached in Thumb or ARM state).
A32_TRAP = b"\x70\xbe\x20\xe1"

# 32-bit x86 (Windows): the arguments on the stack (fastcall's first two,
# thiscall's first, in ecx and edx), the result in eax (edx:eax), a
# floating point one in st(0); eax, ecx, edx a call's.
from unicorn import x86_const as X86  # noqa: E402
X32_SCRATCH = [X86.UC_X86_REG_EAX, X86.UC_X86_REG_EBX, X86.UC_X86_REG_ECX, X86.UC_X86_REG_EDX,
               X86.UC_X86_REG_ESI, X86.UC_X86_REG_EDI, X86.UC_X86_REG_EBP]
X32_CALL_CLOBBERS = [X86.UC_X86_REG_EAX, X86.UC_X86_REG_ECX, X86.UC_X86_REG_EDX]
# The registers by their number in an instruction.
X86_NUMBERED = {w: [getattr(X86, "UC_X86_REG_" + n) for n in names.split()] for w, names in (
    (64, "RAX RCX RDX RBX RSP RBP RSI RDI R8 R9 R10 R11 R12 R13 R14 R15"),
    (32, "EAX ECX EDX EBX ESP EBP ESI EDI"))}
X87 = [getattr(X86, f"UC_X86_REG_FP{i}") for i in range(8)]
# The C runtime's DLLs: their functions cdecl; every other DLL's stdcall.
CRT_DLLS = re.compile(r"^(msvcr\w*|msvcp\w*|ucrtbase\w*|vcruntime\w*|api-ms-win-crt-\w*|libgcc\w*|libwinpthread\w*)\.dll$")
BRK = b"\x00\x00\x20\xd4"     # brk #0: AArch64's int3
XMM_REGS = [UC_X86_REG_XMM0, UC_X86_REG_XMM1, UC_X86_REG_XMM2, UC_X86_REG_XMM3, UC_X86_REG_XMM4, UC_X86_REG_XMM5,
            UC_X86_REG_XMM6, UC_X86_REG_XMM7]
XMM_ALL = XMM_REGS + [UC_X86_REG_XMM8, UC_X86_REG_XMM9, UC_X86_REG_XMM10, UC_X86_REG_XMM11, UC_X86_REG_XMM12,
                      UC_X86_REG_XMM13, UC_X86_REG_XMM14, UC_X86_REG_XMM15]
SCRATCH = [UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RBP, UC_X86_REG_R10, UC_X86_REG_R11, UC_X86_REG_R12,
           UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15]


def align(x, a=PAGE):
    return (x + a - 1) & ~(a - 1)


# ---------------------------------------------------------------------------
# Prototypes, from the C the decompiler wrote
# ---------------------------------------------------------------------------

INT_SIZES = {
    "char": 1, "signed char": 1, "unsigned char": 1, "bool": 1, "_Bool": 1, "int8_t": 1, "uint8_t": 1,
    "short": 2, "unsigned short": 2, "short int": 2, "short unsigned int": 2, "int16_t": 2, "uint16_t": 2,
    "int": 4, "unsigned": 4, "unsigned int": 4, "int32_t": 4, "uint32_t": 4, "long int": 8, "long": 8,
    "unsigned long": 8, "long unsigned int": 8, "long long": 8, "unsigned long long": 8, "long long int": 8,
    "long long unsigned int": 8, "int64_t": 8, "uint64_t": 8, "size_t": 8, "ssize_t": 8, "intptr_t": 8,
    "uintptr_t": 8, "ptrdiff_t": 8, "off_t": 8, "__int64": 8,
}
QUALS = {"const", "volatile", "restrict", "__restrict", "static", "inline", "extern", "struct", "union", "enum",
         "signed", "_Atomic"}


class CType:
    """What a value is for calling: 'i' (integer of `size`), 'p'
    (pointer), 'f' (float of `size`), 'v' (void), 'a' (by value
    aggregate: can't be passed here)."""

    def __init__(self, kind, size=None, boolean=False):
        # (Unsized: a pointer's, or the machine word's.)
        self.kind, self.size = kind, WORD if size is None else size
        # (A `bool`: any value but 0 is true. A callee standing in returns
        # a number that isn't 0 or 1; code that returns what it returned
        # as a bool is right to make it 1 or not.)
        self.boolean = boolean
        # (An enumeration without a constant below 0.)
        self.unsigned_enum = False
        # A struct by value: its scalars, [(offset, CType)] (None: not
        # known), and its alignment.
        self.fields = None
        self.align = 1
        # A register's worth of a struct passed by value (`pieces`): the
        # struct it is of, which of the arguments, where in it; and whether
        # it goes on the stack whatever registers are left, or points to
        # the struct, or is the hidden pointer in AArch64's x8.
        self.of = None
        self.stack = self.points = self.x8 = False
        # What a pointer points to, as the C says it.
        self.to = None

    def __repr__(self):
        return f"{self.kind}{self.size}"


class Unit:
    """A unit's typedefs and prototypes (its declarations and the function
    it defines)."""

    def __init__(self, text):
        text0 = text
        # Functions declared not to return.
        # (GCC's spelling, or MSVC's.)
        self.noreturn = set(re.findall(r"(?:__attribute__\(\(noreturn\)\)|__declspec\(noreturn\))[^;(]*?(\w+)\(", text))
        # (32-bit x86: a calling convention, GCC's spelling or MSVC's.)
        text = re.sub(r"__attribute__\(\((stdcall|fastcall|thiscall|cdecl)\)\)", r"__\1", text)
        text = re.sub(r"__attribute__\(\(regparm\((\d)\)\)\)", r"__regparm\1", text)
        text = re.sub(r"__attribute__\(\((?:[^()]|\([^()]*\))*\)\)\s*", "", text)
        self.conv = {}
        self.typedefs = {}
        self.records = set()
        self.enums = set()
        self.protos = {}
        self.named = {}
        for m in re.finditer(r"^typedef\s+(.+?)\s+(\w+)\s*;", text, re.M):
            self.typedefs[m.group(2)] = m.group(1)
        for m in re.finditer(r"^(?:struct|union)\s+(\w+)\s*\{", text, re.M):
            self.records.add(m.group(1))
        # (One with a constant below 0 is signed in C, one without isn't:
        # a value above 2^31 passed as it is another number to C than to
        # the binary, which may have been compiled from C++ and widens it
        # with its sign, `_errorNames[errorID]`: no value the source
        # means. Change 976.)
        self.unsigned_enums = set()
        for m in re.finditer(r"^enum\s+(\w+)\s*\{([^}]*)", text, re.M):
            self.enums.add(m.group(1))
            if not re.search(r"=\s*-", m.group(2)):
                self.unsigned_enums.add(m.group(1))
        self.structs = {}
        # (MSVC's packing and alignment, before the name, as GCC's after
        # the body. Change 1007.)
        packs = [m.span() for m in re.finditer(r"^#pragma pack\(push, 1\)$.*?^#pragma pack\(pop\)$", text0, re.M | re.S)]
        for m in re.finditer(r"^(struct|union)\s+(?:__declspec\(align\((\d+)\)\)\s*)?(\w+)\s*\{(.*?)^\}([^;\n]*)", text0, re.M | re.S):
            attrs = m.group(5)
            if m.group(2):
                attrs += f" aligned({m.group(2)})"
            if any(x <= m.start() < y for x, y in packs):
                attrs += " packed"
            self.structs[m.group(3)] = (m.group(1), m.group(4), attrs)
        self.layouts = {}
        self.partly = False
        # `T name(params);` and the definition `T name(params)` (then `{`).
        for m in re.finditer(r"^([A-Za-z_][\w\s\*]*?[\s\*])(\w+)\((.*)\)\s*;?\s*$", text, re.M):
            ret, name, params = m.group(1).strip(), m.group(2), m.group(3)
            if ret.startswith(("typedef", "return", "#", "//")) or name in ("if", "while", "for", "switch"):
                continue
            cv = re.search(r"\b_*(stdcall|fastcall|thiscall|cdecl|regparm\d)\b", ret)
            if cv:
                ret = re.sub(r"\b_*(stdcall|fastcall|thiscall|cdecl|regparm\d)\b", " ", ret).strip()
                conv = cv.group(1)
                # (MSVC's C for thiscall: fastcall with an unused second
                # parameter for edx, kire's `int __edx_`: thiscall, without
                # it.)
                if conv == "fastcall" and re.match(r"[^,]*,\s*int __edx_\s*(,|$)", params):
                    conv = "thiscall"
                    params = re.sub(r",\s*int __edx_\s*", "", params, count=1)
                self.conv.setdefault(name, conv)
            self.protos.setdefault(name, (self.ctype(ret), self.params(params)))
            # (A variadic one's named parameters.)
            if re.search(r",\s*\.\.\.\s*$", params):
                self.named.setdefault(name, self.params(re.sub(r",\s*\.\.\.\s*$", "", params)))
        # A struct returned through memory the caller gives (kire says
        # which, `/* returned in memory: f */`): the hidden pointer before
        # the arguments, and given back, as the calling convention has it.
        self.in_memory = {}
        # (Those whose C returns the struct itself: `Machine.by_x8`.)
        self.said_in_memory = set()
        for m in re.finditer(r"^/\* returned in memory: (\w+) (\d+) \*/$", text, re.M):
            p = self.protos.get(m.group(1))
            # (One whose members are known: `flatten`'s.)
            # (Nor one in memory with members over each other, `std::string`'s
            # buffer and capacity: what isn't set differs. Change 1074.)
            def over(fields):
                at = sorted((o, o + f.size) for o, f in fields)
                return any(x[1] > y[0] for x, y in zip(at, at[1:]))
            if p is not None and (p[0].fields is None or int(m.group(2)) > 16 and over(p[0].fields)):
                # (Declared without its parameters, `T f();`: any after it.)
                self.protos[m.group(1)] = (CType("p"), None if p[1] is None else [CType("p")] + p[1])
                self.in_memory[m.group(1)] = int(m.group(2))
            elif p is not None:
                self.said_in_memory.add(m.group(1))

    def ctype(self, t, depth=0):
        t = t.strip()
        if "*" in t or "[" in t:
            c = CType("p")
            c.to = t[:-1].strip() if t.count("*") == 1 and t.endswith("*") else None
            return c
        words = [w for w in t.split() if w not in QUALS]
        base = " ".join(words)
        if base == "void":
            return CType("v", 0)
        if base == "float":
            return CType("f", 4)
        if base == "double":
            return CType("f", 8)
        if base == "long double":
            c = CType("f", LONG_DOUBLE)
            c.stack = c.size == 10
            return c
        # (A list of arguments: the address of one, on the stack.)
        if base in ("va_list", "__gnuc_va_list", "__builtin_va_list"):
            return CType("p")
        if base in ("bool", "_Bool"):
            return CType("i", 1, True)
        if base in INT_SIZES:
            return CType("i", INT_SIZES[base])
        if base == "__m128":
            return CType("a", 16)
        # (Two results without a type of their own, in rax and rdx, x0 and
        # x1: as a struct of two. Change 1021.)
        if base in ("unsigned __int128", "__int128"):
            c = CType("a", 16)
            c.fields, c.align = [(0, CType("i")), (8, CType("i"))], 16
            return c
        if t.startswith("enum") or base in self.enums:
            c = CType("i", 4)
            c.unsigned_enum = base.split()[-1] in self.unsigned_enums
            return c
        if base in self.typedefs and depth < 8:
            return self.ctype(self.typedefs[base], depth + 1)
        if t.startswith(("struct", "union")) or base in self.records:
            return self.struct(base)
        return CType("i")

    def struct(self, name):
        """A struct passed by value, with its scalars by offset where the
        C says what it is (size 0: not declared, a system header's)."""
        if name not in self.layouts:
            self.layouts[name] = None       # (inside itself: not a layout)
            self.layouts[name] = self.layout(name)
        size, al, fields = self.layouts[name] or (0, 1, None)
        c = CType("a", size)
        c.fields, c.align = fields, al
        return c

    def layout(self, name):
        """(size, alignment, [(offset, scalar)]) as C lays it out; None
        for what isn't read here (bit fields, vectors, `long double`)."""
        if name not in self.structs:
            return None
        what, body, attrs = self.structs[name]
        packed = "packed" in attrs
        m = re.search(r"aligned\((\d+)\)", attrs)
        al = int(m.group(1)) if m else 1
        body = re.sub(r"/\*.*?\*/|//[^\n]*", "", body, flags=re.S)
        # (Those without a name inside it, a class's bases at one address:
        # `union { struct { tag base; }; struct { char* current; }; };`, as
        # structs of their own. Change 1074.)
        while not os.environ.get("DIFFTEST_UNNAMED_UNREAD"):
            m = re.search(r"\b(struct|union)\s*\{([^{}]*)\}([^;{}]*);", body)
            if not m:
                break
            inner = f"unnamed_{len(self.structs)}_"
            self.structs[inner] = (m.group(1), m.group(2), m.group(3))
            called = re.sub(r"__attribute__\s*\(\((?:[^()]|\([^()]*\))*\)\)", "", m.group(3)).strip() or "m_"
            body = body[:m.start()] + f"struct {inner} {called};" + body[m.end():]
        if re.search(r"\{|__attribute__|__m128|long double|_Complex|__int128", body):
            return None
        at = size = 0
        fields = []
        for d in body.split(";"):
            d = d.strip()
            if not d:
                continue
            if re.search(r":\s*\d+$", d):
                return None
            pad = False
            if "(*" in d:
                t, dims = CType("p"), []
            else:
                m = re.match(r"(.*?)(\w+)((?:\s*\[\d+\])*)$", d, re.S)
                if not m or not m.group(1).strip():
                    return None
                t = self.ctype(m.group(1))
                dims = [int(x) for x in re.findall(r"\[(\d+)\]", m.group(3))]
                # (Padding Kire writes as bytes: no member.)
                pad = re.fullmatch(r"_pad\d+", m.group(2)) is not None
            if t.kind == "v" or (t.kind == "a" and t.fields is None):
                return None
            n = 1
            for x in dims:
                n *= x
            a = t.align if t.kind == "a" else t.size
            if not packed:
                at = align(at, a)
                al = max(al, a)
            # (By value, not a long array's; where only the `bool`s are asked
            # for, `bools_made`, without it.)
            if n > 64 and not self.partly:
                return None
            for k in range(0 if pad or n > 64 else n):
                base = (0 if what == "union" else at) + k * t.size
                fields += [(base + o, f) for o, f in t.fields] if t.kind == "a" else [(base, t)]
            size = max(size, at + n * t.size)
            if what != "union":
                at += n * t.size
        return align(size, al), al, fields

    def params(self, text):
        """[CType] or None (variadic or unprototyped: any arguments)."""
        text = text.strip()
        if text in ("void",):
            return []
        if text == "" or "..." in text:
            return None
        out, depth, cur = [], 0, ""
        for c in text:
            if c in "([":
                depth += 1
            elif c in ")]":
                depth -= 1
            if c == "," and depth == 0:
                out.append(cur)
                cur = ""
            else:
                cur += c
        out.append(cur)
        types = []
        for p in out:
            p = p.strip()
            # The type: all but the name (a function pointer: a pointer).
            if "(*" in p:
                types.append(CType("p"))
                continue
            m = re.match(r"(.*?)(\w+)\s*(\[[^\]]*\])?$", p)
            t = m.group(1) if m and m.group(1).strip() else p
            if m and m.group(3):
                t += "*"
            types.append(self.ctype(t))
        return types


# ---------------------------------------------------------------------------
# The binary
# ---------------------------------------------------------------------------

class Image:
    """An ELF binary's loadable segments, with its relocations applied:
    imports go to stubs."""

    win = False
    arm = False
    a32 = False

    def __init__(self, path):
        self.path = path
        f = open(path, "rb")
        self.elf = ELFFile(f)
        if self.elf["e_machine"] not in ("EM_X86_64", "EM_386", "EM_AARCH64", "EM_ARM", "EM_RISCV"):
            raise SystemExit(f"{path}: only x86-64, 32-bit x86, AArch64 and 32-bit ARM ELF for now")
        # 32-bit x86 (change 1053), as a PE's: what each function takes off
        # the stack.
        self.x32 = self.elf["e_machine"] == "EM_386"
        self.pops, self.call_pops, self.x8_calls, self.iat, self.dll = {}, {}, {}, {}, {}
        self.arm = self.elf["e_machine"] == "EM_AARCH64"
        self.a32 = self.elf["e_machine"] == "EM_ARM"
        self.rv = self.elf["e_machine"] == "EM_RISCV"
        # 32-bit ARM: the functions that are Thumb code (set by setup()).
        self.thumb = set()
        self.base = IMAGE_BASE if self.elf["e_type"] == "ET_DYN" else 0
        self.segments = []   # (address, bytes, writable, executable)
        for seg in self.elf.iter_segments():
            if seg["p_type"] != "PT_LOAD":
                continue
            data = bytearray(seg.data()) + bytes(seg["p_memsz"] - seg["p_filesz"])
            self.segments.append([self.base + seg["p_vaddr"], data, bool(seg["p_flags"] & 2),
                                  bool(seg["p_flags"] & 1)])
        self.imports = {}    # name -> stub address
        self.stub_names = {}
        self.data_slots = {}  # GOT slot -> the library data object's address
        # (RISC-V: what gp holds, for a program linked at its address.)
        self.gp = 0
        table = self.elf.get_section_by_name(".symtab") if self.rv else None
        for s in (table.get_symbol_by_name("__global_pointer$") or []) if table else []:
            self.gp = self.base + s["st_value"]
        self.relocate()

    def stub(self, name):
        if name not in self.imports:
            a = STUB_BASE + 16 * len(self.imports)
            self.imports[name] = a
            self.stub_names[a] = name
        return self.imports[name]

    def seg_of(self, a):
        for s in self.segments:
            if s[0] <= a < s[0] + len(s[1]):
                return s
        return None

    def put64(self, a, v):
        s = self.seg_of(a)
        if s:
            struct.pack_into("<Q", s[1], a - s[0], v & 0xFFFF_FFFF_FFFF_FFFF)

    def get32(self, a):
        s = self.seg_of(a)
        return struct.unpack_from("<I", s[1], a - s[0])[0] if s else 0

    def put32(self, a, v):
        s = self.seg_of(a)
        if s:
            struct.pack_into("<I", s[1], a - s[0], v & 0xFFFF_FFFF)

    def relocate32(self, dynsym):
        """32-bit ARM's and x86's dynamic relocations (REL: the addend in
        place)."""
        x86 = {8: 23, 1: 2, 6: 21, 7: 22, 42: 160, 2: 3}
        for sec in self.elf.iter_sections():
            if not isinstance(sec, RelocationSection) or sec.name not in (".rel.dyn", ".rel.plt"):
                continue
            for r in sec.iter_relocations():
                t, off = r["r_info_type"], self.base + r["r_offset"]
                if self.x32:
                    t = x86.get(t, -t)
                if t == 23:     # RELATIVE
                    self.put32(off, self.get32(off) + self.base)
                elif t in (2, 21, 22) and dynsym is not None:   # ABS32, GLOB_DAT, JUMP_SLOT
                    sym = dynsym.get_symbol(r["r_info_sym"])
                    if sym["st_shndx"] != "SHN_UNDEF" and sym["st_value"]:
                        v = self.base + sym["st_value"]
                    elif sym["st_info"]["bind"] == "STB_WEAK":
                        v = 0
                    else:
                        v = self.stub(sym.name)
                        if t == 21 and sym["st_info"]["type"] == "STT_OBJECT":
                            self.data_slots[off] = v
                    self.put32(off, v + (self.get32(off) if t == 2 else 0))
                elif t == 160:  # IRELATIVE
                    self.put32(off, self.stub("ifunc"))

    def relocate(self):
        dynsym = self.elf.get_section_by_name(".dynsym")
        if self.a32 or self.x32:
            return self.relocate32(dynsym)
        for sec in self.elf.iter_sections():
            if not isinstance(sec, RelocationSection) or sec.name not in (".rela.dyn", ".rela.plt"):
                continue
            # (AArch64's numbers for the same: RELATIVE, ABS64, GLOB_DAT,
            # JUMP_SLOT, IRELATIVE.)
            arm = {1027: 8, 257: 1, 1025: 6, 1026: 7, 1032: 37}
            # (RISC-V's: one number, 64, for the GOT's too.)
            riscv = {3: 8, 2: 6, 5: 7, 58: 37}
            for r in sec.iter_relocations():
                t, off = r["r_info_type"], self.base + r["r_offset"]
                if self.arm:
                    t = arm.get(t, -t)
                elif self.rv:
                    t = riscv.get(t, -t)
                add = r["r_addend"] if r.is_RELA() else 0
                if t == 8:   # RELATIVE
                    self.put64(off, self.base + add)
                elif t in (1, 6, 7) and dynsym is not None:   # 64, GLOB_DAT, JUMP_SLOT
                    sym = dynsym.get_symbol(r["r_info_sym"])
                    if sym["st_shndx"] != "SHN_UNDEF" and sym["st_value"]:
                        v = self.base + sym["st_value"]
                    elif sym["st_info"]["bind"] == "STB_WEAK":
                        v = 0      # a weak symbol nothing defines: null
                    else:
                        v = self.stub(sym.name)
                        # A library's data object (`stderr`): the slot
                        # holds its address (a stub's).
                        if t == 6 and sym["st_info"]["type"] == "STT_OBJECT":
                            self.data_slots[off] = v
                    self.put64(off, v + (add if t == 1 or self.rv else 0))
                elif t == 37:   # IRELATIVE
                    self.put64(off, self.stub("ifunc"))

    def readonly(self, a):
        s = self.seg_of(a)
        return s is not None and not s[2]


def _cstr(d, off):
    end = d.index(b"\0", off)
    return d[off:end].decode("latin-1")


class PEImage:
    """A PE binary (x86-64, MinGW's or MSVC's) as Windows would load it at
    its preferred address: its sections, the import address table pointing
    to stubs."""

    win = True
    arm = False
    a32 = False
    thumb = set()
    x32 = False

    def __init__(self, path):
        self.path = path
        d = open(path, "rb").read()
        pe = struct.unpack_from("<I", d, 0x3C)[0]
        if d[pe:pe + 4] != b"PE\0\0":
            raise SystemExit(f"{path}: not a PE file")
        machine, nsec, _, _, _, optsize, _ = struct.unpack_from("<HHIIIHH", d, pe + 4)
        if machine not in (0x8664, 0x14C, 0xAA64):
            raise SystemExit(f"{path}: only x86-64, 32-bit x86 and ARM64 PE for now")
        self.x32 = machine == 0x14C
        self.arm = machine == 0xAA64
        opt = pe + 24
        if self.x32:
            self.image_base = struct.unpack_from("<I", d, opt + 28)[0]
            ndirs = struct.unpack_from("<I", d, opt + 92)[0]
            dirs = [struct.unpack_from("<II", d, opt + 96 + 8 * i) for i in range(min(ndirs, 16))]
        else:
            self.image_base = struct.unpack_from("<Q", d, opt + 24)[0]
            ndirs = struct.unpack_from("<I", d, opt + 108)[0]
            dirs = [struct.unpack_from("<II", d, opt + 112 + 8 * i) for i in range(min(ndirs, 16))]
        # Absolute addresses throughout (the manifest's are too).
        self.base = 0
        self.segments = []   # (address, bytes, writable, executable)
        self.sections = []   # (rva, raw size, file offset)
        at = opt + optsize
        for i in range(nsec):
            vsize, va, rawsize, rawptr = struct.unpack_from("<IIII", d, at + 8)
            ch = struct.unpack_from("<I", d, at + 36)[0]
            at += 40
            size = align(max(vsize, rawsize), 0x10) if vsize else rawsize
            data = bytearray(d[rawptr:rawptr + min(rawsize, size)])
            data += bytes(size - len(data))
            self.segments.append([self.image_base + va, data, bool(ch & 0x80000000), bool(ch & 0x20000000)])
            self.sections.append((va, rawsize, rawptr))
        self.imports = {}    # name -> stub address
        self.stub_names = {}
        self.data_slots = {}
        self.iat = {}        # import name -> its slot in the import address table
        self.dll = {}        # import name -> its DLL (lower case)
        self.pops = {}       # 32-bit x86: function address -> what its `ret N` takes (setup())
        self.x8_calls = {}  # AArch64: a call's return address -> the size of the class it gives through x8 (1043)
        self.call_pops = {}  # 32-bit x86: a call's return address -> what its callee takes (847)
        self._d = d
        if len(dirs) > 1 and dirs[1][0]:
            self.link_imports(dirs[1][0])
        # Control Flow Guard's helpers the binary's pointers hold
        # (`_guard_check_icall_nop`, a `ret`; `_guard_dispatch_icall_nop`,
        # `jmp rax` / `br x15`), from the load configuration: run as they
        # are, not stood in for as functions it calls (the decompiled C
        # calls the target itself since change 472; the binary's call to
        # the check counted as a call the C doesn't make).
        self.guard_helpers = set()
        if len(dirs) > 10 and dirs[10][0] and not os.environ.get("DIFFTEST_FRAME_HELPERS_TRAPPED"):
            try:
                o = self._off(dirs[10][0])
                size = struct.unpack_from("<I", d, o)[0]
                w, at = (4, (0x48, 0x4C)) if self.x32 else (8, (0x70, 0x78))
                for k in at:
                    if k + w <= size:
                        cell = struct.unpack_from("<I" if w == 4 else "<Q", d, o + k)[0]
                        s = self.seg_of(cell) if cell else None
                        if s:
                            v = struct.unpack_from("<I" if w == 4 else "<Q", s[1], cell - s[0])[0]
                            if v:
                                self.guard_helpers.add(v)
            except (ValueError, struct.error):
                pass
        del self._d

    def _off(self, rva):
        for va, raw, ptr in self.sections:
            if va <= rva < va + raw:
                return ptr + rva - va
        raise ValueError(f"rva {rva:#x} not in a section")

    def link_imports(self, rva):
        d = self._d
        at = self._off(rva)
        while True:
            oft, _, _, name_rva, ft = struct.unpack_from("<IIIII", d, at)
            if not (oft or name_rva or ft):
                break
            at += 20
            dll = _cstr(d, self._off(name_rva))
            names_at = self._off(oft or ft)
            k = 0
            w = 4 if self.x32 else 8
            while True:
                e = struct.unpack_from("<I" if self.x32 else "<Q", d, names_at + w * k)[0]
                if e == 0:
                    break
                if e >> (8 * w - 1):
                    name = f"{dll}#{e & 0xFFFF}"
                    # (OLE Automation's, which every program takes by
                    # number: by the name Kire gives them. Change 1010.)
                    if dll.lower() == "oleaut32.dll":
                        name = OLEAUT32.get(e & 0xFFFF, name)
                else:
                    name = _cstr(d, self._off(e & 0x7FFFFFFF) + 2)
                slot = self.image_base + ft + w * k
                self.iat[name] = slot
                self.dll[name] = dll.lower()
                if self.x32:
                    Image.put32(self, slot, self.stub(name))
                else:
                    self.put64(slot, self.stub(name))
                k += 1

    def stub(self, name):
        return Image.stub(self, name)

    def seg_of(self, a):
        return Image.seg_of(self, a)

    def put64(self, a, v):
        Image.put64(self, a, v)

    def readonly(self, a):
        return Image.readonly(self, a)


# ---------------------------------------------------------------------------
# A recompiled function
# ---------------------------------------------------------------------------

class Placed:
    """An object file's allocated sections placed at `base`, relocated
    against the binary's names: the function it defines, at `entry`."""

    def __init__(self, path, cname, base, symbols, image, starts):
        self.base = base
        self.code = bytearray()
        self.ro = []            # (start, end): its read-only data
        f = open(path, "rb")
        elf = ELFFile(f)
        sec_addr = {}
        layout = bytearray()
        for i, sec in enumerate(elf.iter_sections()):
            if not sec["sh_flags"] & 2:    # SHF_ALLOC
                continue
            al = max(1, sec["sh_addralign"])
            off = (len(layout) + al - 1) & ~(al - 1)
            layout += bytes(off - len(layout))
            sec_addr[i] = base + off
            data = bytes(sec["sh_size"]) if sec["sh_type"] == "SHT_NOBITS" else sec.data()
            layout += data
            if not sec["sh_flags"] & 1 and not sec["sh_flags"] & 4:   # not writable, not code
                self.ro.append((base + off, base + off + len(data)))
        # A GOT for GOTPCREL.
        got = {}
        got_at = (len(layout) + 7) & ~7
        layout += bytes(got_at - len(layout))
        got_org = base + got_at
        a32 = elf["e_machine"] == "EM_ARM"
        x32 = elf["e_machine"] == "EM_386"
        if a32 or x32:
            # (Its first word: what GOT-relative offsets start from.)
            layout += bytes(4)
        symtab = elf.get_section_by_name(".symtab")
        syms = list(symtab.iter_symbols()) if isinstance(symtab, SymbolTableSection) else []
        self.unknown = set()

        def value(sym):
            if sym["st_shndx"] not in ("SHN_UNDEF", "SHN_ABS", "SHN_COMMON"):
                return sec_addr.get(sym["st_shndx"], base) + sym["st_value"]
            n = sym.name
            # (A weak one nothing defines: null, as the binary's own slot
            # for it: `if (__gmon_start__) __gmon_start__();`. Change 976.)
            if sym["st_shndx"] == "SHN_UNDEF" and sym["st_info"]["bind"] == "STB_WEAK":
                return 0
            # A library function or object the binary imports: where the
            # binary's own references to it go (its stub), not its PLT
            # entry (`data->set.fwrite_func = fwrite` stores the GOT's
            # value in the binary, the stub).
            if n in image.imports:
                return image.imports[n]
            if (a32 or x32) and n == "_GLOBAL_OFFSET_TABLE_":
                # (Its own GOT's, not the binary's: what the code finds
                # through it is what this places there.)
                return got_org
            if n in symbols:
                # (The decompiled code names a library's data object by
                # its GOT slot: the object is where the slot points.)
                a = image.base + symbols[n]
                # (32-bit ARM: a Thumb function's address has the low bit
                # set, as the binary's own pointers to it.)
                if a in image.thumb:
                    return a | 1
                return image.data_slots.get(a, a)
            # A global Kire names by its address where the binary doesn't
            # name it (`fp_312648`, a stripped FreeBSD SQLite's table of
            # system calls): there, as for PE's objects. (Had been a stub:
            # the call through it went to the stub's trap bytes,
            # `0xcccccccccccccccc`.) Change 867,
            # `DIFFTEST_ELF_ADDR_NAMES_OFF`.
            mm = re.fullmatch(r"(?:g|fp)_([0-9a-f]+)", n)
            if mm and not os.environ.get("DIFFTEST_ELF_ADDR_NAMES_OFF"):
                a = image.base + int(mm.group(1), 16)
                if image.seg_of(a):
                    return image.data_slots.get(a, a)
            self.unknown.add(n)
            return image.stub(n)

        self.entry = None
        for s in syms:
            if s.name == cname and s["st_shndx"] not in ("SHN_UNDEF",):
                self.entry = value(s)
        relocs = []
        for sec in elf.iter_sections():
            if not isinstance(sec, RelocationSection):
                continue
            target = sec["sh_info"]
            if target not in sec_addr:
                continue
            for r in sec.iter_relocations():
                relocs.append((target, r))
        arm = elf["e_machine"] == "EM_AARCH64"
        if elf["e_machine"] == "EM_RISCV":
            riscv_relocs(layout, base, got, [(sec_addr[t], r, syms[r["r_info_sym"]]) for t, r in relocs], value)
            relocs = []
        for target, r in relocs:
            t = r["r_info_type"]
            sym = syms[r["r_info_sym"]]
            P = sec_addr[target] + r["r_offset"]
            A = r["r_addend"] if r.is_RELA() else 0
            S = value(sym)
            at = P - base
            # (A call of the null above: never made, the code tests it.)
            if S == 0 and t in ((282, 283) if arm else (28, 29, 30, 10) if a32 else (4,)):
                continue
            if a32:
                if t in (26, 96):                       # GOT_BREL, GOT_PREL
                    if S not in got:
                        got[S] = base + len(layout)
                        layout += struct.pack("<I", S & 0xFFFF_FFFF)
                    S = got[S]
                arm32_reloc(layout, at, t, S, P, got_org)
                continue
            if arm:
                if t in (311, 312):                     # GOT page, GOT low 12
                    if S not in got:
                        while len(layout) % 8:
                            layout.append(0)
                        got[S] = base + len(layout)
                        layout += struct.pack("<Q", S)
                    S, A = got[S], 0
                    t = 275 if t == 311 else 286
                arm_reloc(layout, at, t, S, A, P)
                continue
            if x32:
                i386_reloc(layout, at, t, S, P, got_org, got, base)
                continue
            if t == 1:                                  # 64
                struct.pack_into("<Q", layout, at, (S + A) & (2 ** 64 - 1))
            elif t in (2, 4):                           # PC32, PLT32
                struct.pack_into("<i", layout, at, S + A - P)
            elif t in (9, 41, 42):                      # GOTPCREL(X)
                if S not in got:
                    got[S] = base + len(layout)
                    layout += struct.pack("<Q", S)
                struct.pack_into("<i", layout, at, got[S] + A - P)
            elif t == 24:                               # PC64
                struct.pack_into("<q", layout, at, S + A - P)
            elif t in (10, 11):                         # 32, 32S
                v = S + A
                if not (-2 ** 31 <= v < 2 ** 32):
                    raise ValueError("absolute 32-bit relocation out of reach")
                struct.pack_into("<I", layout, at, v & 0xFFFFFFFF)
            else:
                raise ValueError(f"relocation type {t}")
        self.data = layout

    def readonly(self, a):
        return any(s <= a < e for s, e in self.ro)


def riscv_relocs(layout, base, got, relocs, value):
    """RISC-V's relocations of an object: the low halves of an address
    made from the program counter name the `auipc` of its high half."""
    def word(at):
        return struct.unpack_from("<I", layout, at)[0]

    def put(at, w):
        struct.pack_into("<I", layout, at, w & 0xFFFF_FFFF)

    def reach(v, bits):
        if not (-(1 << bits - 1) <= v < 1 << bits - 1):
            raise ValueError("relocation out of reach")
        return v

    def high(at, v):
        reach(v + 0x800, 32)
        put(at, word(at) & 0xFFF | (v + 0x800) & 0xFFFF_F000)

    def low_i(at, v):
        put(at, word(at) & 0xF_FFFF | (v & 0xFFF) << 20)

    def low_s(at, v):
        put(at, word(at) & 0x01FF_F07F | (v >> 5 & 0x7F) << 25 | (v & 0x1F) << 7)

    parts = {}                  # an auipc's address -> what it and its low half add up to
    later = []
    for target, r, sym in relocs:
        t, P, A = r["r_info_type"], target + r["r_offset"], r["r_addend"]
        at = P - base
        if t in (0, 43, 51):                # none, ALIGN, RELAX
            continue
        if t in (24, 25):                   # PCREL_LO12: by its auipc
            later.append((t, at, value(sym) + A))
            continue
        S = value(sym)
        v = S + A
        if t == 20:                         # GOT_HI20
            if v not in got:
                while len(layout) % 8:
                    layout.append(0)
                got[v] = base + len(layout)
                layout += struct.pack("<Q", v & (1 << 64) - 1)
            v = got[v]
        if t in (20, 23):                   # PCREL_HI20
            parts[P] = v - P
            high(at, v - P)
        elif t in (18, 19):                 # CALL, CALL_PLT: auipc and jalr
            if S == 0:
                continue
            high(at, v - P)
            low_i(at + 4, v - P)
        elif t == 26:                       # HI20
            high(at, v)
        elif t == 27:
            low_i(at, v)
        elif t == 28:
            low_s(at, v)
        elif t == 16:                       # BRANCH
            o = reach(v - P, 13)
            put(at, word(at) & 0x01FF_F07F | (o >> 12 & 1) << 31 | (o >> 5 & 0x3F) << 25 | (o >> 1 & 0xF) << 8 | (o >> 11 & 1) << 7)
        elif t == 17:                       # JAL
            o = reach(v - P, 21)
            put(at, word(at) & 0xFFF | (o >> 20 & 1) << 31 | (o >> 1 & 0x3FF) << 21 | (o >> 11 & 1) << 20 | (o >> 12 & 0xFF) << 12)
        elif t in (44, 45):                 # RVC_BRANCH, RVC_JUMP
            w = struct.unpack_from("<H", layout, at)[0]
            if t == 44:
                o = reach(v - P, 9)
                w = w & 0xE383 | (o >> 8 & 1) << 12 | (o >> 3 & 3) << 10 | (o >> 6 & 3) << 5 | (o >> 1 & 3) << 3 | (o >> 5 & 1) << 2
            else:
                o = reach(v - P, 12)
                w = w & 0xE003 | (o >> 11 & 1) << 12 | (o >> 4 & 1) << 11 | (o >> 8 & 3) << 9 | (o >> 10 & 1) << 8 \
                    | (o >> 6 & 1) << 7 | (o >> 7 & 1) << 6 | (o >> 1 & 7) << 3 | (o >> 5 & 1) << 2
            struct.pack_into("<H", layout, at, w)
        elif t == 2:                        # 64
            struct.pack_into("<Q", layout, at, v & (1 << 64) - 1)
        elif t in (1, 57):                  # 32, 32_PCREL
            put(at, v - (P if t == 57 else 0))
        elif 33 <= t <= 40 or 52 <= t <= 56:
            # ADD and SUB of 8 to 64 bits, SUB6, SET6 to SET32: differences
            # of labels, in tables.
            size = {33: 1, 34: 2, 35: 4, 36: 8, 37: 1, 38: 2, 39: 4, 40: 8, 52: 1, 53: 1, 54: 1, 55: 2, 56: 4}[t]
            old = int.from_bytes(layout[at:at + size], "little")
            new = old + v if t <= 36 else old - v if t <= 40 else v
            if t in (52, 53):
                new = old & 0xC0 | ((old - v if t == 52 else v) & 0x3F)
            layout[at:at + size] = (new & (1 << 8 * size) - 1).to_bytes(size, "little")
        else:
            raise ValueError(f"relocation type {t}")
    for t, at, label in later:
        if label not in parts:
            raise ValueError("a low half without its high one")
        (low_i if t == 24 else low_s)(at, parts[label])


def i386_reloc(layout, at, t, S, P, got_org, got, base):
    """One 32-bit x86 ELF relocation (REL: the addend in place)."""
    if t == 0:                                          # NONE
        return
    A = struct.unpack_from("<I", layout, at)[0]
    if t in (3, 43):                                    # GOT32, GOT32X
        if S not in got:
            got[S] = base + len(layout)
            layout += struct.pack("<I", S & 0xFFFF_FFFF)
        # (Without a base register the slot's address: `mov eax, [slot]`.)
        v = got[S] + A - (0 if t == 43 and layout[at - 1] & 0xC7 == 5 else got_org)
    elif t == 1:                                        # 32
        v = S + A
    elif t in (2, 4):                                   # PC32, PLT32
        v = S + A - P
    elif t == 9:                                        # GOTOFF
        v = S + A - got_org
    elif t == 10:                                       # GOTPC
        v = got_org + A - P
    else:
        raise ValueError(f"32-bit x86 relocation type {t}")
    struct.pack_into("<I", layout, at, v & 0xFFFF_FFFF)


def arm32_reloc(layout, at, t, S, P, got_org):
    """One 32-bit ARM ELF relocation (REL: the addend is what the
    instruction or word holds) applied at `layout[at]`. A branch keeps its
    kind (a `bl` to code of the other instruction set isn't made a `blx`):
    what it reaches is a stand-in's trap, the same in both."""
    def reach(v, bits):
        if not -(1 << (bits - 1)) <= v < (1 << (bits - 1)):
            raise ValueError(f"relative {bits}-bit relocation out of reach")
        return v
    word = struct.unpack_from("<I", layout, at)[0]
    if t == 0 or t == 40:                               # NONE, V4BX
        return
    if t == 2:                                          # ABS32
        struct.pack_into("<I", layout, at, (word + S) & 0xFFFF_FFFF)
    elif t == 3:                                        # REL32
        struct.pack_into("<I", layout, at, (word + S - P) & 0xFFFF_FFFF)
    elif t == 25:                                       # BASE_PREL (S: the GOT's origin)
        struct.pack_into("<I", layout, at, (word + got_org - P) & 0xFFFF_FFFF)
    elif t == 26:                                       # GOT_BREL (S: the slot)
        struct.pack_into("<I", layout, at, (word + S - got_org) & 0xFFFF_FFFF)
    elif t == 24:                                       # GOTOFF32
        struct.pack_into("<I", layout, at, (word + S - got_org) & 0xFFFF_FFFF)
    elif t == 96:                                       # GOT_PREL
        struct.pack_into("<I", layout, at, (word + S - P) & 0xFFFF_FFFF)
    elif t == 42:                                       # PREL31
        A = ((word & 0x7FFF_FFFF) ^ 0x4000_0000) - 0x4000_0000
        v = (S + A - P) & 0x7FFF_FFFF
        struct.pack_into("<I", layout, at, (word & 0x8000_0000) | v)
    elif t in (1, 28, 29):                              # PC24, CALL, JUMP24 (ARM b, bl)
        A = (((word & 0xFF_FFFF) ^ 0x80_0000) - 0x80_0000) << 2
        v = reach((S & ~1) + A - P, 26) >> 2
        struct.pack_into("<I", layout, at, (word & 0xFF00_0000) | (v & 0xFF_FFFF))
    elif t in (10, 30):                                 # THM_CALL, THM_JUMP24 (Thumb bl, b.w)
        h1, h2 = struct.unpack_from("<HH", layout, at)
        sgn = (h1 >> 10) & 1
        i1 = 1 - (((h2 >> 13) & 1) ^ sgn)
        i2 = 1 - (((h2 >> 11) & 1) ^ sgn)
        imm = (sgn << 24) | (i1 << 23) | (i2 << 22) | ((h1 & 0x3FF) << 12) | ((h2 & 0x7FF) << 1)
        A = (imm ^ (1 << 24)) - (1 << 24)
        v = reach((S & ~1) + A - P, 25)
        sgn = (v >> 24) & 1
        j1 = 1 - (((v >> 23) & 1) ^ sgn)
        j2 = 1 - (((v >> 22) & 1) ^ sgn)
        h1 = (h1 & 0xF800) | (sgn << 10) | ((v >> 12) & 0x3FF)
        h2 = (h2 & 0xD000) | (j1 << 13) | (j2 << 11) | ((v >> 1) & 0x7FF)
        struct.pack_into("<HH", layout, at, h1, h2)
    elif t == 51:                                       # THM_JUMP19 (Thumb b<cond>.w)
        h1, h2 = struct.unpack_from("<HH", layout, at)
        imm = (((h1 >> 10) & 1) << 20) | (((h2 >> 11) & 1) << 19) | (((h2 >> 13) & 1) << 18) | \
            ((h1 & 0x3F) << 12) | ((h2 & 0x7FF) << 1)
        A = (imm ^ (1 << 20)) - (1 << 20)
        v = reach((S & ~1) + A - P, 21)
        h1 = (h1 & 0xFBC0) | (((v >> 20) & 1) << 10) | ((v >> 12) & 0x3F)
        h2 = (h2 & 0xD000) | (((v >> 18) & 1) << 13) | (((v >> 19) & 1) << 11) | ((v >> 1) & 0x7FF)
        struct.pack_into("<HH", layout, at, h1, h2)
    elif t in (43, 44, 45, 46):                         # MOVW_ABS_NC, MOVT_ABS, MOVW_PREL_NC, MOVT_PREL (ARM)
        A = ((word >> 4) & 0xF000) | (word & 0xFFF)
        A = (A ^ 0x8000) - 0x8000
        X = S + A - (P if t in (45, 46) else 0)
        v = (X >> 16) & 0xFFFF if t in (44, 46) else X & 0xFFFF
        struct.pack_into("<I", layout, at, (word & 0xFFF0_F000) | ((v & 0xF000) << 4) | (v & 0xFFF))
    elif t in (47, 48, 49, 50):                         # THM_MOVW_ABS_NC, THM_MOVT_ABS, THM_MOVW_PREL_NC, THM_MOVT_PREL
        h1, h2 = struct.unpack_from("<HH", layout, at)
        A = ((h1 & 0xF) << 12) | (((h1 >> 10) & 1) << 11) | (((h2 >> 12) & 7) << 8) | (h2 & 0xFF)
        A = (A ^ 0x8000) - 0x8000
        X = S + A - (P if t in (49, 50) else 0)
        v = (X >> 16) & 0xFFFF if t in (48, 50) else X & 0xFFFF
        h1 = (h1 & 0xFBF0) | ((v >> 12) & 0xF) | (((v >> 11) & 1) << 10)
        h2 = (h2 & 0x8F00) | (((v >> 8) & 7) << 12) | (v & 0xFF)
        struct.pack_into("<HH", layout, at, h1, h2)
    else:
        raise ValueError(f"32-bit ARM relocation type {t}")


def arm64_coff_reloc(layout, at, t, S, P, image_base):
    """One ARM64 COFF relocation (MSVC's objects: the addend in the
    instruction or word) applied at `layout[at]`, as a linker does it."""
    w = struct.unpack_from("<I", layout, at)[0]

    def reach(v, bits):
        if not -(1 << (bits - 1)) <= v < (1 << (bits - 1)):
            raise ValueError(f"relative {bits}-bit relocation out of reach")
        return v

    def sext(v, bits):
        return (v ^ (1 << (bits - 1))) - (1 << (bits - 1))
    if t in (0, 8, 9, 0xA, 0xB, 0xC, 0xD):              # ABSOLUTE, SECREL*, TOKEN, SECTION (debug information)
        return
    if t == 1:                                          # ADDR32
        struct.pack_into("<I", layout, at, (w + S) & 0xFFFF_FFFF)
    elif t == 2:                                        # ADDR32NB
        struct.pack_into("<I", layout, at, (w + S - image_base) & 0xFFFF_FFFF)
    elif t == 0xE:                                      # ADDR64
        v = struct.unpack_from("<Q", layout, at)[0]
        struct.pack_into("<Q", layout, at, (v + S) & 0xFFFF_FFFF_FFFF_FFFF)
    elif t == 0x11:                                     # REL32
        struct.pack_into("<I", layout, at, (w + S - (P + 4)) & 0xFFFF_FFFF)
    elif t == 3:                                        # BRANCH26
        v = reach(S + (sext(w & 0x3FF_FFFF, 26) << 2) - P, 28) >> 2
        struct.pack_into("<I", layout, at, (w & 0xFC00_0000) | (v & 0x3FF_FFFF))
    elif t == 0xF:                                      # BRANCH19
        v = reach(S + (sext((w >> 5) & 0x7FFFF, 19) << 2) - P, 21) >> 2
        struct.pack_into("<I", layout, at, (w & ~(0x7FFFF << 5)) | ((v & 0x7FFFF) << 5))
    elif t == 0x10:                                     # BRANCH14
        v = reach(S + (sext((w >> 5) & 0x3FFF, 14) << 2) - P, 16) >> 2
        struct.pack_into("<I", layout, at, (w & ~(0x3FFF << 5)) | ((v & 0x3FFF) << 5))
    elif t in (4, 5):                                   # PAGEBASE_REL21 (adrp), REL21 (adr)
        imm = sext(((w >> 29) & 3) | ((w >> 3) & 0x1F_FFFC), 21)
        X = S + imm
        v = reach((X >> 12) - (P >> 12), 21) if t == 4 else reach(X - P, 21)
        struct.pack_into("<I", layout, at, (w & 0x9F00_001F) | ((v & 3) << 29) | (((v >> 2) & 0x7FFFF) << 5))
    elif t == 6:                                        # PAGEOFFSET_12A (add)
        v = (S + ((w >> 10) & 0xFFF)) & 0xFFF
        struct.pack_into("<I", layout, at, (w & ~(0xFFF << 10)) | (v << 10))
    elif t == 7:                                        # PAGEOFFSET_12L (ldr, str: scaled)
        size = w >> 30
        if w & 0x0480_0000 == 0x0480_0000:              # (a 128-bit vector register)
            size += 4 if size == 0 else 0
        v = ((S & 0xFFF) + (((w >> 10) & 0xFFF) << size)) & 0xFFF
        struct.pack_into("<I", layout, at, (w & ~(0xFFF << 10)) | ((v >> size) << 10))
    else:
        raise ValueError(f"ARM64 COFF relocation type {t}")


def arm_reloc(layout, at, t, S, A, P):
    """One AArch64 ELF relocation applied to the instruction or word at
    `layout[at]`."""
    def ins(mask_shift_bits, v):
        w = struct.unpack_from("<I", layout, at)[0]
        for shift, bits, val in mask_shift_bits:
            m = (1 << bits) - 1
            w = (w & ~(m << shift)) | ((val & m) << shift)
        struct.pack_into("<I", layout, at, w)

    def reach(v, bits):
        if not -(1 << (bits - 1)) <= v < (1 << (bits - 1)):
            raise ValueError(f"relative {bits}-bit relocation out of reach")
        return v
    X = S + A
    if t == 257:                                        # ABS64
        struct.pack_into("<Q", layout, at, X & (2 ** 64 - 1))
    elif t == 258:                                      # ABS32
        struct.pack_into("<I", layout, at, X & 0xFFFFFFFF)
    elif t == 260:                                      # PREL64
        struct.pack_into("<q", layout, at, X - P)
    elif t == 261:                                      # PREL32
        struct.pack_into("<i", layout, at, reach(X - P, 32))
    elif t == 274:                                      # ADR_PREL_LO21
        v = reach(X - P, 21)
        ins([(29, 2, v & 3), (5, 19, v >> 2)], v)
    elif t in (275, 276):                               # ADR_PREL_PG_HI21(_NC)
        v = reach(((X & ~0xFFF) - (P & ~0xFFF)) >> 12, 21)
        ins([(29, 2, v & 3), (5, 19, v >> 2)], v)
    elif t == 277:                                      # ADD_ABS_LO12_NC
        ins([(10, 12, X & 0xFFF)], X)
    elif t in (278, 284, 285, 286, 299):                # LDST{8,16,32,64,128}_ABS_LO12_NC
        sh = {278: 0, 284: 1, 285: 2, 286: 3, 299: 4}[t]
        ins([(10, 12, (X & 0xFFF) >> sh)], X)
    elif t == 279:                                      # TSTBR14
        ins([(5, 14, reach(X - P, 16) >> 2)], X)
    elif t == 280:                                      # CONDBR19
        ins([(5, 19, reach(X - P, 21) >> 2)], X)
    elif t in (282, 283):                               # JUMP26, CALL26
        ins([(0, 26, reach(X - P, 28) >> 2)], X)
    elif 263 <= t <= 269:                               # MOVW_UABS_G0..G3
        k = (t - 263) // 2
        ins([(5, 16, X >> (16 * k))], X)
    else:
        raise ValueError(f"AArch64 relocation type {t}")


class PlacedCOFF:
    """A COFF object file (MinGW's, MSVC's) placed at `base` and relocated
    against a PE binary: the function it defines, at `entry`."""

    # Sections the run doesn't need: unwind tables (image-relative), debug
    # information, the linker's directives.
    SKIP = (".pdata", ".xdata", ".drectve", ".llvm_addrsig", ".debug", ".rdata$zzz")

    def __init__(self, path, cname, base, symbols, image, starts):
        self.base = base
        self.ro = []
        d = open(path, "rb").read()
        machine, nsec, _, symptr, nsym, optsize, _ = struct.unpack_from("<HHIIIHH", d, 0)
        if machine not in (0x8664, 0x14C, 0xAA64):
            raise ValueError(f"COFF machine {machine:#x}")
        i386 = machine == 0x14C
        arm64 = machine == 0xAA64
        strtab = symptr + 18 * nsym

        def sname(raw):
            if raw[:4] == b"\0\0\0\0":
                return _cstr(d, strtab + struct.unpack_from("<I", raw, 4)[0])
            return raw.rstrip(b"\0").decode("latin-1")

        layout = bytearray()
        sec_addr = {}
        secs = []
        at = 20 + optsize
        for i in range(nsec):
            raw = d[at:at + 8]
            name = sname(raw) if not raw.startswith(b"/") else _cstr(d, strtab + int(raw[1:].rstrip(b"\0")))
            _, _, rawsize, rawptr, relptr, _, nrel, _, ch = struct.unpack_from("<IIIIIIHHI", d, at + 8)
            at += 40
            secs.append((name, rawsize, rawptr, relptr, nrel, ch))
            # (32-bit x86: `.xdata` holds a `__try`'s scope table, which
            # the function's own code points at (`push __sehtable$_f`), not
            # unwind tables: kept. Change 468: 57 of x86 Lua's stripped
            # functions hadn't been placed; DIFFTEST_X86_XDATA_OFF: as
            # before.)
            keep_xdata = i386 and name.startswith(".xdata") and not os.environ.get("DIFFTEST_X86_XDATA_OFF")
            if ch & 0x00000A00 or ch & 0x02000000 or (any(name.startswith(x) for x in self.SKIP) and not keep_xdata):
                continue
            ab = (ch >> 20) & 0xF
            al = 1 << (ab - 1) if ab else 16
            off = (len(layout) + al - 1) & ~(al - 1)
            layout += bytes(off - len(layout))
            sec_addr[i] = base + off
            data = bytes(rawsize) if ch & 0x80 else d[rawptr:rawptr + rawsize]
            layout += data
            if not ch & 0x80000000 and not ch & 0x20:
                self.ro.append((base + off, base + off + len(data)))
        syms = []
        i = 0
        while i < nsym:
            raw = d[symptr + 18 * i:symptr + 18 * i + 18]
            value, secnum, _, storage, naux = struct.unpack_from("<IhHBB", raw, 8)
            syms.append((sname(raw[:8]), value, secnum, storage))
            syms.extend([None] * naux)
            i += 1 + naux
        # Slots for `__imp_X` the binary has none of.
        slots = {}
        self.unknown = set()

        def value(k):
            name, val, secnum, storage = syms[k]
            if secnum > 0:
                if secnum - 1 not in sec_addr:
                    raise ValueError(f"symbol {name} in a section left out")
                return sec_addr[secnum - 1] + val
            if secnum == 0 and val and storage == 2:     # common
                a = (len(layout) + 15) & ~15
                layout.extend(bytes(a - len(layout) + val))
                syms[k] = (name, a, -99, storage)
                return base + a
            if secnum == -99:
                return base + val
            n = name
            if n.startswith("__imp_"):
                n = n[6:]
                if i386:
                    n = undecorate(n)
                if n in image.iat:
                    return image.iat[n]
                if n not in slots:
                    a = (len(layout) + 7) & ~7
                    layout.extend(bytes(a - len(layout)))
                    slots[n] = base + len(layout)
                    layout.extend(struct.pack("<I" if i386 else "<Q", value_of_name(n)))
                return slots[n]
            if i386:
                # (The C's name: the object's without the underscore cdecl
                # and stdcall put before it, nor stdcall's and fastcall's
                # `@N` after it. Kire's names keep a 32-bit binary's own
                # underscores: `_luaO_ceillog2`, the object's
                # `__luaO_ceillog2`.)
                u = undecorate(n)
                if u not in image.imports and u not in symbols and u.replace("@", "_") in symbols:
                    u = u.replace("@", "_")
                return value_of_name(u)
            return value_of_name(n)

        def undecorate(n):
            if n.startswith("@"):
                return n[1:].split("@")[0]
            n = n[1:] if n.startswith("_") else n
            return re.sub(r"@\d+$", "", n)

        def value_of_name(n):
            # (MSVC's jump tables and other tables of offsets: from the
            # image's start, `__ImageBase`, the linker's name for it.)
            if n == "__ImageBase" and hasattr(image, "image_base"):
                return image.image_base
            if n in image.imports:
                return image.imports[n]
            if n in symbols:
                return image.base + symbols[n]
            # Control Flow Guard's pointers (`call [__guard_dispatch_icall_fptr]`,
            # code compiled /guard:cf) where the binary doesn't name its
            # own (without its PDB): a word holding the stand-in that does
            # what the check or the dispatch does (see `on_call`), not the
            # stub's own trap bytes, called as `0xcccccccccccccccc`.
            guard = GUARD_POINTERS.get(n)
            if guard is not None:
                a = image.stub(n)
                stub_data(image)[a] = struct.pack("<Q" if WORD == 8 else "<I", image.stub(guard))
                return a
            # A global kire names by its address where the binary doesn't
            # name it (`g_42e348`, a function pointer `fp_1802423e0`,
            # without symbols or a PDB): there.
            mm = re.fullmatch(r"(?:g|fp)_([0-9a-f]+)", n)
            if mm and image.seg_of(image.base + int(mm.group(1), 16)):
                return image.base + int(mm.group(1), 16)
            self.unknown.add(n)
            return image.stub(n)

        self.entry = None
        for k, sy in enumerate(syms):
            if sy and sy[2] > 0 and (sy[0] == cname or i386 and sy[0] in (
                    "_" + cname, ) or i386 and re.fullmatch(r"[_@]" + re.escape(cname) + r"@\d+", sy[0])):
                self.entry = value(k)
        for i, (name, rawsize, rawptr, relptr, nrel, ch) in enumerate(secs):
            if i not in sec_addr:
                continue
            for r in range(nrel):
                va, symidx, t = struct.unpack_from("<IIH", d, relptr + 10 * r)
                P = sec_addr[i] + va
                at = P - base
                S = value(symidx)
                if t == 0:
                    continue
                if arm64:
                    arm64_coff_reloc(layout, at, t, S, P, image.image_base)
                    continue
                if i386:
                    if t in (6, 7):                           # DIR32, DIR32NB
                        A = struct.unpack_from("<I", layout, at)[0]
                        v = S + A - (image.image_base if t == 7 else 0)
                        struct.pack_into("<I", layout, at, v & 0xFFFFFFFF)
                    elif t == 0x14:                           # REL32
                        A = struct.unpack_from("<i", layout, at)[0]
                        struct.pack_into("<I", layout, at, (S + A - (P + 4)) & 0xFFFFFFFF)
                    elif t in (0xA, 0xB):                     # SECTION, SECREL (debug information)
                        pass
                    else:
                        raise ValueError(f"COFF i386 relocation type {t}")
                    continue
                if t == 1:                                    # ADDR64
                    A = struct.unpack_from("<Q", layout, at)[0]
                    struct.pack_into("<Q", layout, at, (S + A) & (2 ** 64 - 1))
                elif t == 2:                                  # ADDR32
                    A = struct.unpack_from("<I", layout, at)[0]
                    v = S + A
                    if not 0 <= v < 2 ** 32:
                        raise ValueError("absolute 32-bit relocation out of reach")
                    struct.pack_into("<I", layout, at, v)
                elif t == 3:                                  # ADDR32NB
                    A = struct.unpack_from("<I", layout, at)[0]
                    struct.pack_into("<I", layout, at, (S + A - image.image_base) & 0xFFFFFFFF)
                elif 4 <= t <= 9:                             # REL32, REL32_1..5
                    A = struct.unpack_from("<i", layout, at)[0]
                    v = S + A - (P + 4 + (t - 4))
                    if not -2 ** 31 <= v < 2 ** 31:
                        raise ValueError("relative 32-bit relocation out of reach")
                    struct.pack_into("<i", layout, at, v)
                else:
                    raise ValueError(f"COFF relocation type {t}")
        self.data = layout

    def readonly(self, a):
        return any(s <= a < e for s, e in self.ro)


# ---------------------------------------------------------------------------
# Running
# ---------------------------------------------------------------------------

# OLEAUT32.dll's functions by their fixed numbers.
OLEAUT32 = {2: "SysAllocString", 3: "SysReAllocString", 4: "SysAllocStringLen", 5: "SysReAllocStringLen",
            6: "SysFreeString", 7: "SysStringLen", 8: "VariantInit", 9: "VariantClear", 10: "VariantCopy",
            11: "VariantCopyInd", 12: "VariantChangeType", 149: "SysStringByteLen", 150: "SysAllocStringByteLen",
            161: "LoadTypeLib", 184: "SystemTimeToVariantTime", 185: "VariantTimeToSystemTime"}


class Stop(Exception):
    pass


def frame_helper_head(b):
    """Whether 32-bit code starting with bytes `b` is one of MSVC's shared
    frame helpers: `__SEH_prolog4` (`push handler; push fs:[0]`),
    `__EH_prolog3` and kin (`push eax; push fs:[0]`), or an epilogue
    putting the SEH frame back (`mov ecx, [ebp-0x10|-0xc]; mov fs:[0],
    ecx`)."""
    fs0_push = bytes.fromhex("64ff3500000000")
    if len(b) >= 12 and b[0] == 0x68 and b[5:12] == fs0_push:
        return True
    if len(b) >= 8 and b[0] == 0x50 and b[1:8] == fs0_push:
        return True
    # (`__EH_prolog`, of code built for size: `push -1; push eax; mov eax,
    # fs:[0]`. Change 1010.)
    if b[:9] == bytes.fromhex("6aff5064a100000000"):
        return True
    if len(b) >= 10 and b[:2] == bytes.fromhex("8b4d") and b[2] in (0xF0, 0xF4) \
            and b[3:10] == bytes.fromhex("64890d00000000"):
        return True
    return False


def seh4_handlers(m, at):
    """The filters and handlers of the 32-bit MSVC function at `at`'s
    `__try` blocks, from the scope table it gives `__SEH_prolog4` (`push N;
    push TABLE; call`): after the table's four cookie offsets, entries of
    (enclosing level, filter, handler), a filter of 0 for `__finally`."""
    if os.environ.get("DIFFTEST_FRAME_HELPERS_TRAPPED"):
        return []
    seg = m.image.seg_of(at)
    if not seg:
        return []
    head = bytes(seg[1][at - seg[0]:at - seg[0] + 16])
    if head[:1] == b"\x6a" and head[2:3] == b"\x68":
        table = struct.unpack_from("<I", head, 3)[0]
    elif head[:1] == b"\x68" and head[5:6] == b"\x68":
        table = struct.unpack_from("<I", head, 6)[0]
    else:
        return []
    tseg = m.image.seg_of(table)
    if not tseg:
        return []
    out = []

    def code(a):
        s = m.image.seg_of(a)
        return s is not None and s[3]
    for k in range(16):
        off = table - tseg[0] + 16 + 12 * k
        if off + 12 > len(tseg[1]):
            break
        level, filt, handler = struct.unpack_from("<III", tseg[1], off)
        if not (level == 0xFFFF_FFFE or level < k) or not code(handler) or (filt and not code(filt)):
            break
        out += [a for a in (filt, handler) if a]
    return out


class Machine:
    """One emulator for a binary: the image mapped once; writable memory
    restored before each run."""

    def __init__(self, image, starts, names):
        self.trial = 0
        self.image = image
        self.arm = image.arm
        self.a32 = image.a32
        self.x32 = getattr(image, "x32", False)
        self.rv = getattr(image, "rv", False)
        # (x86: the checks and probes of Windows' compilers, rax's result.)
        self.x86 = not self.arm and not self.a32 and not self.rv
        if self.rv:
            self.uc = Uc(UC_ARCH_RISCV, UC_MODE_RISCV64)
            # (The floating point unit on: `mstatus.FS`.)
            self.uc.reg_write(RV.UC_RISCV_REG_MSTATUS, self.uc.reg_read(RV.UC_RISCV_REG_MSTATUS) | 0x6000)
        elif self.x32:
            self.uc = Uc(UC_ARCH_X86, UC_MODE_32)
        elif self.a32:
            # (The instruction set a run starts in: by the address's low
            # bit, as a `bx` takes it.)
            self.uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
            # (The floating point unit on, as Linux has it: else a `vpush
            # {d8}` the recompiling compiler chose to zero two words with
            # was an invalid instruction, gcc SQLite's
            # `sqlite3IndexedExprLookup` on 32-bit ARM. Change 610,
            # `KIRE_DIFFTEST_A32_VFP_OFF`.)
            if os.environ.get("KIRE_DIFFTEST_A32_VFP_OFF") != "1":
                self.uc.reg_write(A32.UC_ARM_REG_C1_C0_2, self.uc.reg_read(A32.UC_ARM_REG_C1_C0_2) | (0xF << 20))
                self.uc.reg_write(A32.UC_ARM_REG_FPEXC, 0x40000000)
        else:
            self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM) if self.arm else Uc(UC_ARCH_X86, UC_MODE_64)
        # What stops the emulator where a stand-in takes over.
        self.trap = A32_TRAP if self.a32 else BRK if self.arm else RV_TRAP if self.rv else b"\xcc"
        if self.rv:
            self.REG_RET, self.REG_SP, self.REG_PC = RV_X[10], RV_X[2], RV.UC_RISCV_REG_PC
            self.REG_FRET = RV_F[10]
        elif self.x32:
            self.REG_RET, self.REG_SP, self.REG_PC = X86.UC_X86_REG_EAX, X86.UC_X86_REG_ESP, X86.UC_X86_REG_EIP
            self.REG_FRET = None    # st(0)
        elif self.a32:
            self.REG_RET, self.REG_SP, self.REG_PC = A32.UC_ARM_REG_R0, A32.UC_ARM_REG_SP, A32.UC_ARM_REG_PC
            self.REG_FRET = A32.UC_ARM_REG_D0
        elif self.arm:
            self.REG_RET, self.REG_SP, self.REG_PC = A64.UC_ARM64_REG_X0, A64.UC_ARM64_REG_SP, A64.UC_ARM64_REG_PC
            self.REG_FRET = A64.UC_ARM64_REG_D0
        else:
            self.REG_RET, self.REG_SP, self.REG_PC = UC_X86_REG_RAX, UC_X86_REG_RSP, UC_X86_REG_RIP
            self.REG_FRET = UC_X86_REG_XMM0
        self.names = names          # address -> C name (the binary's functions)
        lo = min(s[0] for s in image.segments) & ~(PAGE - 1)
        hi = align(max(s[0] + len(s[1]) for s in image.segments))
        self.uc.mem_map(lo, hi - lo, UC_PROT_ALL)
        for s in image.segments:
            self.uc.mem_write(s[0], bytes(s[1]))
        # (Read-only data too: everything is mapped writable, and a
        # function writing through a bad pointer into `.rodata`, BusyBox's
        # `makedevs_main`, changed the `"-"` a later one passes.)
        self.writable = [(s[0], bytes(s[1])) for s in image.segments if s[2] or not s[3]]
        # Every other function stands in for itself: an int3 at its start.
        self.starts = [image.base + a for a in starts]
        self.saved = {}
        self.heads = {}
        # (32-bit ARM: a trap is 4 bytes, a Thumb function can be 2: the
        # bytes saved are the image's, and as many as are its before the
        # next function's; written in order, every start keeps its own.)
        self.starts.sort()
        nxt = {a: b for a, b in zip(self.starts, self.starts[1:])}
        for a in self.starts:
            # (A function's `.cold` part is run as part of it: no trap.)
            n = names.get(a - image.base, "")
            if n.endswith((".cold", "_cold")) or ".cold." in n or "_cold_" in n:
                continue
            # (32-bit MSVC's shared frame set-up and tear-down,
            # `__SEH_prolog4`, `__SEH_epilog4`, `__EH_prolog3` and kin:
            # they set the caller's ebp and SEH frame, which no stand-in
            # does (the binary's side went on with ebp unset and faulted:
            # 45 of x86 Lua's `__try` functions); run as they are. Change
            # 468; DIFFTEST_FRAME_HELPERS_TRAPPED: as before.)
            if self.x32 and image.seg_of(a) and image.seg_of(a)[3] \
                    and not os.environ.get("DIFFTEST_FRAME_HELPERS_TRAPPED"):
                seg = image.seg_of(a)
                if frame_helper_head(bytes(seg[1][a - seg[0]:a - seg[0] + 16])):
                    continue
            if a in getattr(image, "guard_helpers", ()):
                continue
            # (Position-independent code's `mov ebx, [esp]; ret`, its own
            # address: run as it is. Change 1053.)
            if self.x32 and not image.win and image.seg_of(a):
                seg = image.seg_of(a)
                b = bytes(seg[1][a - seg[0]:a - seg[0] + 4])
                if len(b) == 4 and b[0] == 0x8B and b[1] & 0xC7 == 4 and b[2:] == b"\x24\xc3":
                    continue
            if image.seg_of(a) and image.seg_of(a)[3]:
                seg = image.seg_of(a)
                n = max(2, min(len(self.trap), nxt.get(a, a + 16) - a)) if self.a32 else len(self.trap)
                self.saved[a] = bytes(seg[1][a - seg[0]:a - seg[0] + n])
                # (Its first instruction, for `thunk_target`.)
                for n in (10, 5):
                    try:
                        self.heads[a] = bytes(self.uc.mem_read(a, n))
                        break
                    except UcError:
                        pass
                self.uc.mem_write(a, self.trap[:len(self.saved[a])])
        self.uc.mem_map(STUB_BASE, STUBS_SIZE, UC_PROT_ALL)
        self.uc.mem_write(STUB_BASE, self.trap * (0x10_0000 // len(self.trap)))
        for a, w in stub_data(self.image).items():
            self.uc.mem_write(a, w)
        self.uc.mem_write(SENTINEL, self.trap)
        # 32-bit x86: the x87 math helpers' stand-ins (`x87_thunk`).
        self.thunks = {}
        if getattr(image, "x32", False):
            at = SENTINEL - 0x8000
            for key, code in X87_THUNKS.items():
                self.uc.mem_write(at, code)
                self.thunks[key] = at
                at += 128
        self.uc.mem_map(OBJ_BASE, OBJ_SIZE, UC_PROT_ALL)
        self.uc.mem_map(TLS_BASE, 0x10000, UC_PROT_ALL)
        self.uc.mem_map(STACK_TOP - STACK_SIZE, STACK_SIZE, UC_PROT_ALL)
        # (Data, not code: a function pointer read from random bytes is
        # called as a stand-in, not run; see on_fetch.)
        self.uc.mem_map(ARG_BASE, ARG_SIZE, UC_PROT_READ | UC_PROT_WRITE)
        self.uc.mem_map(HEAP_BASE, HEAP_SIZE, UC_PROT_READ | UC_PROT_WRITE)
        if self.a32:
            self.uc.reg_write(A32.UC_ARM_REG_C13_C0_3, TLS_BASE + 0x8000)
        elif self.arm:
            self.uc.reg_write(A64.UC_ARM64_REG_TPIDR_EL0, TLS_BASE + 0x8000)
        elif self.rv:
            self.uc.reg_write(RV_X[4], TLS_BASE + 0x8000)
        elif self.x32:
            # fs: the thread's block (TEB), through a descriptor table
            # (32-bit mode has no base register to set).
            # (And a flat one for ss: with a table, the stack's segment
            # would be taken for a 16-bit one.)
            gdt = self.gdt()
            self.uc.mem_write(TLS_BASE, gdt)
            self.uc.reg_write(X86.UC_X86_REG_GDTR, (0, TLS_BASE, len(gdt) - 1, 0))
            self.uc.reg_write(X86.UC_X86_REG_FS, 1 << 3)
            if not image.win:
                # (Linux has it in gs: `gs:0x14`, the stack protector's.)
                self.uc.reg_write(X86.UC_X86_REG_GS, 1 << 3)
            self.uc.reg_write(X86.UC_X86_REG_SS, 2 << 3)
        else:
            self.uc.reg_write(UC_X86_REG_FS_BASE, TLS_BASE + 0x8000)
            self.uc.reg_write(UC_X86_REG_GS_BASE, TLS_BASE + 0x8000)
        self.write_ctype()
        self.win = image.win
        self.int_regs = [] if self.x32 else A32_INT if self.a32 else ARM_INT if self.arm else RV_INT if self.rv else \
            WIN_INT_REGS if self.win else INT_REGS
        self.uc.hook_add(UC_HOOK_INTR, self.on_intr)
        if self.rv:
            self.uc.hook_add(UC_HOOK_INSN_INVALID, self.on_ebreak)
        # (--coverage: the binary's blocks that ran, the recompiled code's
        # not: from where the image starts to where that is put.)
        self.coverage = None
        if COVERAGE is not None:
            self.coverage = {}
            self.cov_base = image.image_base if hasattr(image, "image_base") else \
                min(s[0] for s in image.segments) & ~0xfff
            self.uc.hook_add(UC_HOOK_BLOCK, self.on_block, begin=self.cov_base, end=OBJ_BASE - 1)
        self.uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED, self.on_fault)
        self.uc.hook_add(UC_HOOK_MEM_FETCH_UNMAPPED | UC_HOOK_MEM_FETCH_PROT, self.on_fetch)
        # Writes where `reset` doesn't write again: the image's code and
        # what lies between its parts, and the page the runs return to.
        # Each page written is put back as it was before the first write
        # (a function writing through a garbage pointer onto the return's
        # trap, 32-bit SQLite's `winFileSize`, made every function run
        # after it on that machine end the other way: their verdicts
        # depended on which functions ran before them, hundreds changed
        # between two runs of the same code).
        self.clean = {}             # page -> its bytes before the first write
        self.dirty = set()
        kept = sorted((a, a + len(d)) for a, d in self.writable)
        spans, at = [], lo
        for a, b in kept:
            if a > at:
                spans.append((at, a))
            at = max(at, b)
        if at < hi:
            spans.append((at, hi))
        spans.append((SENTINEL & ~(PAGE - 1), (SENTINEL & ~(PAGE - 1)) + PAGE))
        for a, b in spans:
            self.uc.hook_add(UC_HOOK_MEM_WRITE, self.on_write, begin=a, end=b - 1)
        self.protos = {}
        self.named = {}
        self.conv = {}              # name -> 32-bit x86 calling convention the C declares
        self.decorated = {}         # import -> stdcall's bytes, from its import library's name
        self.api_pops = {}          # import -> stdcall's bytes, from Kire's table (manifest)
        self.noreturn = set()
        self.in_memory = {}         # name -> the size of the struct it returns through memory
        self.by_x8, self.own_x8, self.own_size = set(), False, 0
        self.places = {}            # name -> where the struct it returns comes back
        self.structs = []           # the structs passed by address in this run: (address, bytes)
        self.placed = None

    def on_write(self, uc, access, address, size, value, _):
        # (Before the write: the page as it is.)
        for page in {address & ~(PAGE - 1), (address + size - 1) & ~(PAGE - 1)}:
            if page not in self.clean:
                try:
                    clean = bytearray(uc.mem_read(page, PAGE))
                except UcError:
                    continue
                # (Where the page holds the binary's data, its bytes as
                # loaded, not as this run has left them: a write across the
                # end of the data (into the page after it, unmapped: a
                # fault) took the data's last page as it was then, and each
                # reset after put that back over the data, for every
                # function run after it on that machine: one gcc BusyBox
                # function differed in each readable check, a different one
                # each time, BusyBox's `bb_common_bufsiz1`. Change 581.)
                for a, data in self.writable:
                    lo, hi = max(a, page), min(a + len(data), page + PAGE)
                    if lo < hi:
                        clean[lo - page:hi - page] = data[lo - a:hi - a]
                self.clean[page] = bytes(clean)
            self.dirty.add(page)

    def on_block(self, uc, address, size, _):
        k = (address & ~1, size)
        self.coverage[k] = self.coverage.get(k, 0) + 1

    def write_drcov(self, path, binary):
        """The blocks that ran, as a drcov file (version 2, its blocks as
        binary records): one module, the binary, where it was put."""
        top = max(s[0] + len(s[1]) for s in self.image.segments)
        blocks = sorted(self.coverage)
        head = (f"DRCOV VERSION: 2\nDRCOV FLAVOR: difftest\nModule Table: version 2, count 1\n"
                f"Columns: id, base, end, entry, checksum, timestamp, path\n"
                f"  0, {self.cov_base:#x}, {top:#x}, 0x0, 0x0, 0x0, {os.path.abspath(binary)}\n"
                f"BB Table: {len(blocks)} bbs\n").encode()
        body = b"".join(struct.pack("<IHH", a - self.cov_base, min(n, 0xffff), 0) for a, n in blocks)
        with open(path, "wb") as f:
            f.write(head + body)

    # -- stand-ins -----------------------------------------------------------

    def read_cstr(self, a, n=256):
        try:
            b = bytes(self.uc.mem_read(a, n))
        except UcError:
            return None
        return b.split(b"\0")[0]

    def whole_cstr(self, a, unit=1, most=0x10000):
        """The string at `a`, of `unit` bytes a character: read page by
        page, since the memory there is may end before `most` bytes (a
        `strlen` of what starts in the last 64 KB of the test's memory had
        been 0, where the loop a compiler writes in its place counts;
        change 1026). None when the memory ends before the string does."""
        out = b""
        while len(out) < most:
            n = min(0x1000 - ((a + len(out)) & 0xFFF), most - len(out))
            try:
                out += bytes(self.uc.mem_read(a + len(out), n))
            except UcError:
                return None
            for i in range(max(0, len(out) - n - unit) // unit * unit, len(out) - unit + 1, unit):
                if out[i:i + unit] == bytes(unit):
                    return out[:i]
        return out

    def norm(self, v, kind="p"):
        """A value as it compares: pointers to the stack or to constant
        strings by what they are, not where."""
        # The function's own address (stored, passed on): the binary's,
        # or the recompiled copy's. (Whatever the type says: a pointer to
        # a function may be declared through a typedef taken for a
        # number.)
        if self.placed and v in (self.placed.entry, getattr(self, "orig", None)):
            return "itself"
        if kind == "i":
            return v
        if STACK_TOP - STACK_SIZE <= v < STACK_TOP:
            return "stack"
        if self.image.readonly(v) or (self.placed and self.placed.readonly(v)):
            s = self.read_cstr(v, 64)
            return ("str", s)
        return v

    def arg_raw(self, k, p, ints, floats):
        """The k-th argument at a call (the callee's first instruction):
        its bits, or None where it isn't read."""
        uc = self.uc
        if self.win and not self.arm:
            if k >= 4:
                rsp = uc.reg_read(UC_X86_REG_RSP)
                return struct.unpack("<Q", uc.mem_read(rsp + 0x28 + 8 * (k - 4), 8))[0]
            if p.kind == "f":
                return uc.reg_read(XMM_REGS[k])
            return uc.reg_read(WIN_INT_REGS[k])
        if self.rv:
            if p.kind == "f":
                return uc.reg_read(RV_FP[floats]) if floats < 8 else None
            return uc.reg_read(RV_INT[ints]) if ints < 8 else None
        if self.arm:
            if p.kind == "f":
                return uc.reg_read((ARM_VEC if p.size == 16 else ARM_FP)[floats]) if floats < 8 else None
            return uc.reg_read(ARM_INT[ints]) if ints < 8 else None
        if p.kind == "f":
            return uc.reg_read(XMM_REGS[floats]) if floats < 8 else None
        return uc.reg_read(INT_REGS[ints]) if ints < 6 else None

    def read_slot(self, slot, sp):
        """32-bit ARM: an argument's bits where `a32_slots` put it."""
        uc, kind, i = self.uc, slot[0], slot[1]
        if kind == "x":
            return uc.reg_read(i) & 0xFFFF_FFFF
        if kind == "r":
            return uc.reg_read(A32_INT[i]) & 0xFFFF_FFFF
        if kind == "rr":
            return (uc.reg_read(A32_INT[i]) & 0xFFFF_FFFF) | (uc.reg_read(A32_INT[i + 1]) & 0xFFFF_FFFF) << 32
        if kind == "s":
            return uc.reg_read(A32_S[i]) & 0xFFFF_FFFF
        if kind == "d":
            return uc.reg_read(A32_D[i])
        try:
            return int.from_bytes(bytes(uc.mem_read(sp + i, slot[2])), "little")
        except UcError:
            return None

    def write_slot(self, slot, sp, v):
        uc, kind, i = self.uc, slot[0], slot[1]
        if kind == "x":
            uc.reg_write(i, v & 0xFFFF_FFFF)
        elif kind == "r":
            uc.reg_write(A32_INT[i], v & 0xFFFF_FFFF)
        elif kind == "rr":
            uc.reg_write(A32_INT[i], v & 0xFFFF_FFFF)
            uc.reg_write(A32_INT[i + 1], (v >> 32) & 0xFFFF_FFFF)
        elif kind == "s":
            uc.reg_write(A32_S[i], v & 0xFFFF_FFFF)
        elif kind == "d":
            uc.reg_write(A32_D[i], v & 0xFFFF_FFFF_FFFF_FFFF)
        else:
            uc.mem_write(sp + i, (v & ((1 << (8 * slot[2])) - 1)).to_bytes(slot[2], "little"))

    def boxed(self, p, v):
        """A `float` as RISC-V has it in a register: the upper half ones."""
        return v | 0xFFFF_FFFF_0000_0000 if self.rv and p.size == 4 else v

    def args(self, params, n=6, conv=None):
        out = []
        ints = floats = words = 0
        slots = None
        pieces = params is not None and any(p.of is not None or p.stack for p in params)
        if pieces:
            n = len(params)
        if params is not None and self.a32:
            slots = a32_slots(params[:n])
        elif params is not None and self.x32:
            # (At the callee's first instruction: the return address at
            # esp, the arguments after it.)
            slots = [s if s[0] == "x" else ("m", s[1] + 4, s[2]) for s in x32_slots(params, conv)[:n]]
        sp = self.uc.reg_read(self.REG_SP) if slots or pieces else 0
        for k, p in enumerate(params[:n] if params is not None else []):
            if slots:
                raw = self.read_slot(slots[k], sp)
                if p.kind == "f" and raw is not None:
                    raw = raw & ((1 << (8 * p.size)) - 1)
                out.append(raw if (p.kind == "f" and p.of is None) or raw is None else self.arg_value(p, raw))
                continue
            if p.x8:
                out.append("result")
                continue
            if p.stack and not (self.win and not self.arm):
                # (On the stack: a struct's words compared, others as
                # before: not read.)
                raw = None
                if p.size == 10:
                    words += words & 1
                    try:
                        raw = int.from_bytes(bytes(self.uc.mem_read(sp + 8 + 8 * words, 10)), "little")
                    except UcError:
                        pass
                    words += 2
                    out.append(raw)
                    continue
                if p.of is not None:
                    try:
                        raw = int.from_bytes(bytes(self.uc.mem_read(sp + (0 if self.arm or self.rv else 8) + 8 * words, 8)), "little")
                    except UcError:
                        pass
                words += 1
                out.append(None if raw is None else self.arg_value(p, raw))
                continue
            if p.kind == "f":
                raw = self.arg_raw(k, p, ints, floats)
                words += not self.win and floats >= 8
                if raw is not None:
                    raw = int.from_bytes((raw & ((1 << 128) - 1)).to_bytes(16, "little")[:p.size], "little")
                floats += 1
                out.append(self.arg_value(p, raw) if p.of is not None and raw is not None else raw)
            else:
                v = self.arg_raw(k, p, ints, floats)
                words += not self.win and ints >= (8 if self.arm or self.rv else 6)
                ints += 1
                if v is None:
                    out.append(None)
                    continue
                out.append(self.arg_value(p, v))
        return out

    def arg_value(self, p, v):
        """An integer or pointer argument's bits as they compare."""
        if p.of is not None:
            if p.arg == -1:
                return "result"
            if p.points:
                try:
                    return field_values(self, p.of, bytes(self.uc.mem_read(v, p.of.size)))
                except UcError:
                    return "struct"
            # (A struct of nothing, `std::forward_iterator_tag`: AArch64
            # passes one in a register nobody sets. Change 1031.)
            if p.of.fields == []:
                return ()
            # (A register never set: 0, as below.)
            if v & 0xFFFF_FFFF == FILL & 0xFFFF_FFFF:
                return 0
            return field_values(self, p.of, (v & ((1 << 64) - 1)).to_bytes(8, "little")[:p.size], p.at, p.size)
        if p.kind == "i":
            # (A register never set, the starting value still: 0.
            # A callee that doesn't read the parameter isn't
            # passed one; the recompiled code's compiler passes
            # what it likes for a variable never set.)
            if v in (FILL, FILL & 0xFFFF_FFFF):
                v = 0
            v &= (1 << (8 * p.size)) - 1
            return int(v != 0) if p.boolean else self.norm(v, "i")
        return self.norm(v)

    def ret_to_caller(self, value, library=False, pops=0):
        uc = self.uc
        if self.x32:
            sp = uc.reg_read(X86.UC_X86_REG_ESP)
            ra = struct.unpack("<I", uc.mem_read(sp, 4))[0]
            uc.reg_write(X86.UC_X86_REG_ESP, sp + 4 + pops)
            if library:
                for r in X32_CALL_CLOBBERS:
                    uc.reg_write(r, FILL & 0xFFFF_FFFF)
            uc.reg_write(X86.UC_X86_REG_EAX, value & 0xFFFF_FFFF)
            uc.reg_write(X86.UC_X86_REG_EIP, ra)
            return
        if self.a32:
            ra = uc.reg_read(A32.UC_ARM_REG_LR)
            if library:
                for r in A32_CALL_CLOBBERS:
                    uc.reg_write(r, FILL & 0xFFFF_FFFF)
            uc.reg_write(A32.UC_ARM_REG_R0, value & 0xFFFF_FFFF)
            self.goto(ra)
            return
        if self.rv:
            ra = uc.reg_read(RV_X[1])
            if library:
                for r in RV_CALL_CLOBBERS:
                    uc.reg_write(r, FILL)
            uc.reg_write(RV_X[10], value & 0xFFFF_FFFF_FFFF_FFFF)
            uc.reg_write(self.REG_PC, ra)
            return
        if self.arm:
            ra = uc.reg_read(A64.UC_ARM64_REG_X30)
            if library:
                for r in ARM_CALL_CLOBBERS:
                    uc.reg_write(r, FILL)
            uc.reg_write(A64.UC_ARM64_REG_X0, value & 0xFFFF_FFFF_FFFF_FFFF)
            uc.reg_write(A64.UC_ARM64_REG_PC, ra)
            return
        rsp = uc.reg_read(UC_X86_REG_RSP)
        ra = struct.unpack("<Q", uc.mem_read(rsp, 8))[0]
        uc.reg_write(UC_X86_REG_RSP, rsp + 8)
        # A library function: the registers it may change, changed, to the
        # value they all start with (an argument passed in one nothing set
        # after the call counts as anything). (Not the binary's own: GCC
        # knows which registers those keep, `-fipa-ra`, and counts on it.)
        if library:
            for r in self.int_regs + [UC_X86_REG_R10, UC_X86_REG_R11]:
                uc.reg_write(r, FILL)
        uc.reg_write(UC_X86_REG_RAX, value & 0xFFFF_FFFF_FFFF_FFFF)
        uc.reg_write(UC_X86_REG_RIP, ra)

    def goto(self, a):
        """32-bit ARM: on at `a`, in the instruction set its low bit says
        (as `bx`)."""
        # (Unicorn takes the state from the low bit of what pc is set to.)
        self.uc.reg_write(A32.UC_ARM_REG_PC, a)

    def at_pc(self):
        """Where the emulator stopped, to start it again there (32-bit
        ARM: the low bit set in Thumb state)."""
        pc = self.uc.reg_read(self.REG_PC)
        if self.a32 and self.uc.reg_read(A32.UC_ARM_REG_CPSR) & 0x20:
            pc |= 1
        return pc

    def aeabi(self, name, a):
        """32-bit ARM's run-time helpers (division, 64-bit shifts and
        conversions: in the binary, called by both sides; done for real,
        not stood in for): r0's result, the other registers in
        `self.extra`. (Their convention is the base one, no floating point
        registers, hard float or not.)"""
        M32, M64 = 0xFFFF_FFFF, 0xFFFF_FFFF_FFFF_FFFF

        def s(x, bits):
            return x - (1 << bits) if x >> (bits - 1) & 1 else x

        def tdiv(x, y):
            q = abs(x) // abs(y)
            return q if (x < 0) == (y < 0) else -q

        def pair(v, at=0):
            self.extra[A32_INT[at + 1]] = (v >> 32) & M32
            return v & M32
        x64, y64 = a[0] | a[1] << 32, a[2] | a[3] << 32
        if name in ("__aeabi_idiv", "__divsi3", "__aeabi_idivmod", "__modsi3"):
            x, y = s(a[0], 32), s(a[1], 32)
            q = tdiv(x, y) if y else 0
            self.extra[A32_INT[1]] = (x - q * y) & M32 if y else 0
            return (x - q * y) & M32 if name == "__modsi3" else q & M32
        if name in ("__aeabi_uidiv", "__udivsi3", "__aeabi_uidivmod", "__umodsi3"):
            q = a[0] // a[1] if a[1] else 0
            self.extra[A32_INT[1]] = (a[0] - q * a[1]) if a[1] else 0
            return (a[0] - q * a[1]) & M32 if name == "__umodsi3" else q
        if name in ("__aeabi_ldivmod", "__divdi3", "__moddi3"):
            x, y = s(x64, 64), s(y64, 64)
            q = tdiv(x, y) if y else 0
            r = x - q * y if y else 0
            self.extra[A32_INT[2]], self.extra[A32_INT[3]] = r & M32, (r >> 32) & M32
            return pair((r if name == "__moddi3" else q) & M64)
        if name in ("__aeabi_uldivmod", "__udivdi3", "__umoddi3"):
            q = x64 // y64 if y64 else 0
            r = x64 - q * y64 if y64 else 0
            self.extra[A32_INT[2]], self.extra[A32_INT[3]] = r & M32, (r >> 32) & M32
            return pair(r if name == "__umoddi3" else q)
        if name in ("__aeabi_lmul", "__muldi3"):
            return pair((x64 * y64) & M64)
        if name in ("__aeabi_llsl", "__ashldi3"):
            return pair((x64 << (a[2] & 63)) & M64)
        if name in ("__aeabi_llsr", "__lshrdi3"):
            return pair(x64 >> (a[2] & 63))
        if name in ("__aeabi_lasr", "__ashrdi3"):
            return pair((s(x64, 64) >> (a[2] & 63)) & M64)

        def to_int(f, lo, hi):
            if f != f:
                return 0
            return max(lo, min(hi, int(f))) if f not in (float("inf"), float("-inf")) else (hi if f > 0 else lo)
        dbl = struct.unpack("<d", struct.pack("<Q", x64 & M64))[0]
        flt = struct.unpack("<f", struct.pack("<I", a[0]))[0]
        if name in ("__aeabi_d2lz", "__fixdfdi"):
            return pair(to_int(dbl, -2 ** 63, 2 ** 63 - 1) & M64)
        if name in ("__aeabi_d2ulz", "__fixunsdfdi"):
            return pair(to_int(dbl, 0, 2 ** 64 - 1))
        if name in ("__aeabi_f2lz", "__fixsfdi"):
            return pair(to_int(flt, -2 ** 63, 2 ** 63 - 1) & M64)
        if name in ("__aeabi_f2ulz", "__fixunssfdi"):
            return pair(to_int(flt, 0, 2 ** 64 - 1))
        if name in ("__aeabi_l2d", "__floatdidf", "__aeabi_ul2d", "__floatundidf"):
            v = s(x64, 64) if name in ("__aeabi_l2d", "__floatdidf") else x64
            return pair(struct.unpack("<Q", struct.pack("<d", float(v)))[0])
        if name in ("__aeabi_l2f", "__floatdisf", "__aeabi_ul2f", "__floatundisf"):
            v = s(x64, 64) if name in ("__aeabi_l2f", "__floatdisf") else x64
            return struct.unpack("<I", struct.pack("<f", float(v)))[0]
        return None

    def gdt(self):
        """32-bit x86's descriptor table: null, fs (the TEB), a flat ss."""
        teb = TLS_BASE + 0x8000
        return bytes(8) + struct.pack("<HHBBBB", 0xFFFF, teb & 0xFFFF, (teb >> 16) & 0xFF, 0x92, 0x4F, teb >> 24) + \
            struct.pack("<HHBBBB", 0xFFFF, 0, 0, 0x92, 0xCF, 0)

    def push_st0(self, f):
        """32-bit x86: `f` pushed on the x87 stack (a callee's floating
        point result)."""
        uc = self.uc
        sw = uc.reg_read(X86.UC_X86_REG_FPSW)
        top = (((sw >> 11) & 7) - 1) & 7
        uc.reg_write(X86.UC_X86_REG_FPSW, (sw & ~0x3800) | (top << 11))
        uc.reg_write(X87[top], to_x87(f))
        tag = uc.reg_read(X86.UC_X86_REG_FPTAG)
        uc.reg_write(X86.UC_X86_REG_FPTAG, tag & ~(3 << (2 * top)))

    def st0(self):
        """32-bit x86: st(0) as a Python float (None: the stack empty)."""
        uc = self.uc
        top = (uc.reg_read(X86.UC_X86_REG_FPSW) >> 11) & 7
        if (uc.reg_read(X86.UC_X86_REG_FPTAG) >> (2 * top)) & 3 == 3:
            return None
        return from_x87(uc.reg_read(X87[top]))

    def x86_helper(self, name):
        """32-bit x86's 64-bit arithmetic helpers (libgcc's `__divdi3`,
        MSVC's `_alldiv`, ...), done for real: (eax, edx, what the callee
        takes off the stack), or None."""
        uc = self.uc
        n = name.lstrip("_").split("@")[0]
        if n not in X86_HELPERS:
            return None
        M32, M64 = 0xFFFF_FFFF, 0xFFFF_FFFF_FFFF_FFFF
        sp = uc.reg_read(X86.UC_X86_REG_ESP)
        try:
            x, y = struct.unpack("<QQ", uc.mem_read(sp + 4, 16))
        except UcError:
            x = y = 0

        def s64(v):
            return v - (1 << 64) if v >> 63 else v

        def tdiv(a, b):
            q = abs(a) // abs(b)
            return q if (a < 0) == (b < 0) else -q
        eax = uc.reg_read(X86.UC_X86_REG_EAX) & M32
        edx = uc.reg_read(X86.UC_X86_REG_EDX) & M32
        cl = uc.reg_read(X86.UC_X86_REG_ECX) & 0xFF
        pops = 16 if n.startswith(("all", "aull")) and n not in ("allshl", "allshr", "aullshr") else 0
        # MSVC's conversions (SSE2, their own convention): edx:ecx to
        # xmm0's double; xmm0's double to edx:eax, truncated, out of range
        # (and NaN) the helpers' own answers (change 451).
        if n in ("ltod3", "ultod3"):
            ecx = uc.reg_read(X86.UC_X86_REG_ECX) & M32
            v = ecx | edx << 32
            d = float(s64(v) if n == "ltod3" else v)
            bits = struct.unpack("<Q", struct.pack("<d", d))[0]
            x0 = uc.reg_read(X86.UC_X86_REG_XMM0)
            uc.reg_write(X86.UC_X86_REG_XMM0, (x0 & ~M64) | bits)
            return eax, edx, 0
        if n in ("dtol3", "dtoul3"):
            d = struct.unpack("<d", struct.pack("<Q", uc.reg_read(X86.UC_X86_REG_XMM0) & M64))[0]
            if d != d:
                v = 1 << 63 if n == "dtol3" else M64
            elif n == "dtol3":
                v = int(d) if -(2.0 ** 63) <= d < 2.0 ** 63 else 1 << 63
            else:
                v = int(d) if -1.0 < d < 2.0 ** 64 else M64
            v &= M64
            return v & M32, v >> 32, 0
        if n in ("allshl", "allshr", "aullshr"):
            v = eax | edx << 32
            v = (v << (cl & 63)) & M64 if n == "allshl" else \
                (s64(v) >> (cl & 63)) & M64 if n == "allshr" else v >> (cl & 63)
            return v & M32, v >> 32, 0
        if n in ("divdi3", "alldiv", "moddi3", "allrem", "alldvrm"):
            q = tdiv(s64(x), s64(y)) if y else 0
            r = s64(x) - q * s64(y) if y else 0
            if n == "alldvrm":
                uc.reg_write(X86.UC_X86_REG_ECX, r & M32)
                uc.reg_write(X86.UC_X86_REG_EBX, (r >> 32) & M32)
            v = (r if n in ("moddi3", "allrem") else q) & M64
        elif n in ("udivdi3", "aulldiv", "umoddi3", "aullrem", "aulldvrm"):
            q = x // y if y else 0
            r = x - q * y if y else 0
            if n == "aulldvrm":
                uc.reg_write(X86.UC_X86_REG_ECX, r & M32)
                uc.reg_write(X86.UC_X86_REG_EBX, (r >> 32) & M32)
            v = r if n in ("umoddi3", "aullrem") else q
        elif n in ("muldi3", "allmul"):
            v = (x * y) & M64
        else:
            return None
        return v & M32, v >> 32, pops

    def write_ctype(self):
        """The C library's character tables in the thread's memory (change
        560), on 64-bit code: written at the start and again after each
        run's reset, which clears that memory (before change 573 only the
        machine's first run had them: the first function a job ran could
        differ in its first run, a BusyBox function in each readable
        check, another each time)."""
        if self.a32 or self.x32:
            return
        cb, clo, cup = ctype_tables()
        self.uc.mem_write(TLS_BASE + CTYPE_B, cb)
        self.uc.mem_write(TLS_BASE + CTYPE_LOWER, clo)
        self.uc.mem_write(TLS_BASE + CTYPE_UPPER, cup)
        self.uc.mem_write(TLS_BASE + CTYPE_SLOTS, struct.pack(
            "<3Q", TLS_BASE + CTYPE_B + 256, TLS_BASE + CTYPE_LOWER + 512, TLS_BASE + CTYPE_UPPER + 512))

    def libc(self, name, r):
        """Some C library functions done for real (by name): their result,
        or None."""
        uc = self.uc
        # (Nothing left from an earlier call for the registers after this
        # one: unset before, the first call of a 32-bit ARM function being
        # `__errno_location` stopped the run, "no attribute 'extra'":
        # SQLite's `unixGetLastError`. Change 621.)
        self.extra = {}
        # (errno's place, as the C library gives it: the same address every
        # call, in the thread's memory. Before change 540 an unknown call,
        # each result another number: a decompiled `errno` read again
        # where the binary kept the pointer was another call, and moved
        # what every later call returned.)
        if name in ERRNO_FUNCS:
            return TLS_BASE + 0x7000
        if not self.x32 and not self.a32 and not self.win:
            self.extra = {}
            if name == "__ctype_b_loc":
                return TLS_BASE + CTYPE_SLOTS
            if name == "__ctype_tolower_loc":
                return TLS_BASE + CTYPE_SLOTS + 8
            if name == "__ctype_toupper_loc":
                return TLS_BASE + CTYPE_SLOTS + 16
            if name in CTYPE_BITS or name in ("tolower", "toupper"):
                c = self.uc.reg_read(self.int_regs[0]) & 0xFFFF_FFFF
                c = c - (1 << 32) if c >= 1 << 31 else c
                if not -128 <= c < 256:
                    return 0
                if name == "tolower":
                    return (ord(chr(c & 0xFF).lower()) if 0 <= c < 128 else c) & 0xFFFF_FFFF
                if name == "toupper":
                    return (ord(chr(c & 0xFF).upper()) if 0 <= c < 128 else c) & 0xFFFF_FFFF
                return (ctype_class(c & 0xFF) if c >= 0 else 0) & CTYPE_BITS[name]
        if self.x32:
            # (The arguments on the stack, after the return address.)
            sp = uc.reg_read(X86.UC_X86_REG_ESP)
            try:
                a = list(struct.unpack("<4I", uc.mem_read(sp + 4, 16)))
            except UcError:
                a = [0, 0, 0, 0]
            name = name.lstrip("_") if name.lstrip("_") in LIBC_NAMES else name
        else:
            a = [uc.reg_read(x) for x in self.int_regs]
        self.extra = {}
        if self.a32 and name in AEABI:
            return self.aeabi(name, a)
        if self.a32 and name.startswith("__aeabi_mem"):
            # (The run-time's own memcpy and memset: `__aeabi_memset(p, n,
            # c)`, the size before the byte.)
            base = name[len("__aeabi_"):].rstrip("48")
            if base == "memclr":
                name, a = "memset", [a[0], 0, a[1]]
            elif base == "memset":
                name, a = "memset", [a[0], a[2], a[1]]
            else:
                name = base
            if name in ("memset", "memcpy", "memmove"):
                try:
                    if a[2] < 0x10_0000:
                        data = bytes([a[1] & 0xFF]) * a[2] if name == "memset" else bytes(uc.mem_read(a[1], a[2]))
                        uc.mem_write(a[0], data)
                except UcError:
                    pass
                return a[0]
        # (A size no block has, a negative number of elements times their
        # size: the real one runs off the memory there is, as the loop gcc
        # writes in its place does. SQLite's `sqlite3WhereBegin` with
        # `nSrc` -90. Change 976, `DIFFTEST_HUGE_SIZE_IGNORED`.)
        if (name in ("memset", "memcpy", "memmove", "__memset_chk", "__memcpy_chk", "__memmove_chk",
                     "mempcpy", "__mempcpy_chk")
                and a[2] > (MASK >> 1)
                and not os.environ.get("DIFFTEST_HUGE_SIZE_IGNORED")):
            self.result = ("fault", self.norm(a[0]))
            return a[0]
        try:
            if name in ("memcpy", "memmove", "__memcpy_chk", "__memmove_chk"):
                if a[2] < 0x10_0000:
                    uc.mem_write(a[0], bytes(uc.mem_read(a[1], a[2])))
                return a[0]
            # (A compiler makes one of these of another, or of a string it
            # knows the bytes themselves: BusyBox's `which_main` copies its
            # default PATH, `tls_handshake` calls mempcpy. Change 976.)
            if name in ("mempcpy", "__mempcpy_chk"):
                if a[2] < 0x10_0000:
                    uc.mem_write(a[0], bytes(uc.mem_read(a[1], a[2])))
                return (a[0] + a[2]) & MASK
            # (`strncpy(d, s, n)` gives `d`, which GCC goes on with: Dear
            # ImGui's `ImGuiTextFilter::ImGuiTextFilter`. Change 1050.)
            if name in ("strncpy", "__strncpy_chk"):
                if a[2] < 0x10_0000:
                    t = self.whole_cstr(a[1], 1, a[2]) or b""
                    uc.mem_write(a[0], t[:a[2]].ljust(a[2], b"\0"))
                return a[0]
            if name in ("strcpy", "__strcpy_chk", "stpcpy", "__stpcpy_chk"):
                t = self.whole_cstr(a[1])
                n = 0 if t is None else len(t)
                if t is not None:
                    uc.mem_write(a[0], bytes(uc.mem_read(a[1], n + 1)))
                return (a[0] + (n if "stp" in name else 0)) & MASK
            if name in ("memset", "__memset_chk"):
                if a[2] < 0x10_0000:
                    uc.mem_write(a[0], bytes([a[1] & 0xFF]) * a[2])
                return a[0]
            if name in ("strlen", "wcslen"):
                unit = 1 if name == "strlen" else 2 if self.win else 4
                t = self.whole_cstr(a[0], unit)
                if t is None:
                    # (The real one runs off the memory there is.)
                    self.result = ("fault", self.norm(a[0]))
                    return 0
                return len(t) // unit
            if name in ("strcmp", "strncmp"):
                n = a[2] if name == "strncmp" else 0x10000
                x, y = (self.whole_cstr(p, 1, min(n, 0x10000)) for p in a[:2])
                if x is None or y is None:
                    self.result = ("fault", self.norm(a[0]))
                    return 0
                return ((x > y) - (x < y)) & 0xFFFF_FFFF
            # (`strchr("rwa", c)` is `memchr("rwa", c, 4)` to GCC.)
            if name in ("strchr", "memchr"):
                t = self.whole_cstr(a[0]) if name == "strchr" else bytes(uc.mem_read(a[0], min(a[2], 0x10000)))
                if t is None:
                    self.result = ("fault", self.norm(a[0]))
                    return 0
                at = (t + b"\0" if name == "strchr" else t).find(bytes([a[1] & 0xFF]))
                return 0 if at < 0 else a[0] + at
            if name in ("memcmp", "bcmp"):
                x = bytes(uc.mem_read(a[0], min(a[2], 0x10000)))
                y = bytes(uc.mem_read(a[1], min(a[2], 0x10000)))
                # (An `int`: the 32 bits, the rest 0 as the C library's
                # `sub eax, ecx` leaves them, not -1 in all 64.)
                return ((x > y) - (x < y)) & 0xFFFF_FFFF
            if name in ("malloc", "calloc", "realloc"):
                size = a[0] * a[1] if name == "calloc" else (a[1] if name == "realloc" else a[0])
                if size > 0x10_0000:
                    return 0
                p = HEAP_BASE + self.heap
                self.heap = align(self.heap + max(size, 1), 16)
                if self.heap > HEAP_SIZE:
                    return 0
                if name == "realloc" and a[0]:
                    uc.mem_write(p, bytes(uc.mem_read(a[0], min(size, 0x1000))))
                return p
            if name == "free":
                # (What it pointed to is gone: what is left there isn't
                # compared, a compiler leaving out stores to it before.)
                if a[0]:
                    self.freed.add(a[0])
                return 0
        except UcError:
            # (memcpy and memset return where they wrote, whatever the
            # bytes were: a compiler keeps that, not its own copy.)
            return a[0] if name in MEM_FUNCS else 0
        return None

    def out_params(self, name):
        """What a C library function stood in for writes through a
        pointer it is given, made the same way on both sides: `frexp`'s
        exponent, `modf`'s whole part (before change 620 nothing, and each
        side read what its own stack slot held: Lua's `l_hashfloat` in
        Thumb `mainpositionTV`)."""
        n = name.lstrip("_").split("@")[0]
        kind = {"frexp": ("i", 8), "frexpf": ("i", 4), "modf": ("d", 8), "modff": ("f", 4)}.get(n)
        # (`asprintf(&msg, fmt, ...)`: a string of the heap's. Each side
        # had gone on with what its own slot held: clang BusyBox's
        # `bb_verror_msg`. Change 976.)
        if n in ("asprintf", "vasprintf", "asprintf_chk", "vasprintf_chk") and not self.x32:
            try:
                text = b"text%d\0" % (zlib.crc32(repr((name, self.order())).encode()) % 1000)
                p = HEAP_BASE + self.heap
                self.heap = align(self.heap + 64, 16)
                if self.heap <= HEAP_SIZE:
                    self.uc.mem_write(p, text)
                    self.uc.mem_write(self.uc.reg_read(self.int_regs[0]), p.to_bytes(WORD, "little"))
            except UcError:
                pass
            return
        # (`sincosf(x, &s, &c)`: both.)
        if n in ("sincos", "sincosf") and not self.x32 and not self.win:
            size, f = (4, "f") if n == "sincosf" else (8, "d")
            e = ">" if getattr(self, "big", False) else "<"
            for k in (0, 1):
                seed = zlib.crc32(repr((name, self.order(), k)).encode())
                try:
                    self.uc.mem_write(self.uc.reg_read(self.int_regs[k]), struct.pack(e + f, (seed % 2000) / 1000 - 1))
                except UcError:
                    pass
            return
        if kind is None:
            return
        out, xsize = kind
        uc = self.uc
        try:
            if self.x32:
                sp = uc.reg_read(X86.UC_X86_REG_ESP)
                ptr = struct.unpack("<I", uc.mem_read(sp + 4 + xsize, 4))[0]
            else:
                # (Windows x64: by its place, the second argument.)
                ptr = uc.reg_read(self.int_regs[1 if self.win and not self.arm else 0])
            seed = zlib.crc32(repr((name, self.order(), "out")).encode())
            big = getattr(self, "big", False)
            e = ">" if big else "<"
            if out == "i":
                data = struct.pack(e + "i", seed % 64 - 32)
            elif out == "d":
                data = struct.pack(e + "d", float(seed % 1000))
            else:
                data = struct.pack(e + "f", float(seed % 1000))
            uc.mem_write(ptr, data)
        except (UcError, struct.error):
            pass

    def format_out(self):
        """32-bit x86: a function of the binary stood in for that is given
        a buffer and a `printf` format (`snprintf(buf, size, "%d", v)`,
        `sprintf(buf, "%d", v)`, MSVC's `_snprintf_s(buf, size, count,
        fmt, ...)`): the text written there, the same on both sides. Before
        change 828 nothing, and code reading the buffer after read what
        each side's stack held (MSVC tinyxml2's
        `XMLAttribute::SetAttribute(int)` took `strlen` of it).
        `DIFFTEST_FORMAT_OUT_OFF`: as before."""
        if not self.x32 or os.environ.get("DIFFTEST_FORMAT_OUT_OFF"):
            return
        uc = self.uc
        try:
            sp = uc.reg_read(X86.UC_X86_REG_ESP)
            words = list(struct.unpack("<16I", uc.mem_read(sp + 4, 64)))
        except UcError:
            return
        k = None
        # (The format after a size, `snprintf(buf, size, fmt, ...)`, or a
        # size and a count, `_snprintf_s(buf, size, count, fmt, ...)`:
        # not `(L, fmt, ...)`, Lua's `luaO_pushfstring` given its state.)
        for i in (2, 3):
            f = self.read_cstr(words[i], 256) if words[i] >= 0x10000 else None
            if f and b"%" in f and all(32 <= c < 127 or c in (9, 10, 13) for c in f):
                k = i
                break
        if k is None or words[0] < 0x10000 or not 0 < words[1] <= 0x10000:
            return
        if k == 3 and not (words[2] <= words[1] or words[2] == 0xFFFF_FFFF):
            return

        def writable(a):
            # (The stack, the arguments' buffers or the heap: not a global,
            # a `FILE` or an object of the program's, given to `fprintf`.)
            return (STACK_TOP - STACK_SIZE <= a < STACK_TOP or ARG_BASE <= a < ARG_BASE + ARG_SIZE
                    or HEAP_BASE <= a < HEAP_BASE + HEAP_SIZE)
        if not writable(words[0]):
            return
        # (`sscanf(text, "%lld", &v)`: its first number's argument a place
        # to write, not a value; the text is its input, not its output.)
        fmt = self.read_cstr(words[k], 256)
        i = k + 1
        for m in re.finditer(rb"%[-+ #0]*(\*|\d+)?(?:\.(\*|\d+))?(hh|h|ll|l|L|I64|I32|z|j|t)?([diouxXcspfFeEgGaAn%])", fmt):
            if m.group(4) == b"%":
                continue
            if m.group(1) == b"*" or m.group(2) == b"*":
                break
            if m.group(4) in b"diouxXfFeEgGaAn" and len(m.group(4)) == 1:
                if i < len(words) and writable(words[i]):
                    return
                break
            i += 1
        # (The size: the word after the buffer, when the format is past
        # it and it is a size.)
        size = words[1]
        text = printf_text(fmt, words[k + 1:], self.read_cstr)
        if text is None:
            return
        data = text[:size - 1] + b"\0"
        try:
            uc.mem_write(words[0], data)
        except UcError:
            pass

    def x87_thunk(self, at, name):
        """32-bit x86: where a call of an x87 math helper goes instead:
        code that does what it does with the FPU itself, on both sides
        (`fmod` by `fprem`, `atan2` by `fpatan`, ...). MSVC's helpers
        (`__CIfmod`, by name, or by their code without one: `mov edx, T;
        jmp __cintrindisp2`, T starting with the function's name, its
        length first) take their arguments on the x87 stack; the C
        library's functions (`fmod`, which the decompiled code calls for
        them) on the stack. Not recorded as calls: what they return is
        compared where it is used."""
        if not self.thunks:
            return None
        n = name.lstrip("_@").split("@")[0]
        if n in ("ftol2", "ftol", "ftol2_pentium4") and ("ftol", "conv") in self.thunks:
            return self.thunks[("ftol", "conv")]
        if n in ("ftoi2", "ftol2_sse") and ("ftoi", "conv") in self.thunks:
            return self.thunks[("ftoi", "conv")]
        if self.ftoi2_code(at):
            return self.thunks.get(("ftoi", "conv"))
        # (A binary without names: the call reaches a stub named after the
        # function's address, `sub_10156690`; its code is there.)
        m = re.match(r"sub_([0-9a-f]+)$", n)
        if m and self.ftoi2_code(int(m[1], 16)):
            return self.thunks.get(("ftoi", "conv"))
        if n.startswith("CI") and (n[2:], "x87") in self.thunks:
            return self.thunks[(n[2:], "x87")]
        m = re.match(r"libm_sse2_(\w+?)(_precise)?$", n)
        if m and (m[1], "sse2") in self.thunks:
            return self.thunks[(m[1], "sse2")]
        if (n, "stack") in self.thunks and at in self.image.stub_names:
            return self.thunks[(n, "stack")]
        h = self.heads.get(at)
        if h and len(h) >= 7 and h[0] == 0xBA and h[5] in (0xE9, 0xEB):
            try:
                head = bytes(self.uc.mem_read(struct.unpack("<I", h[1:5])[0], 9))
            except UcError:
                return None
            k = head[0]
            if 0 < k < 8:
                fn = head[1:1 + k].decode("ascii", "replace")
                return self.thunks.get((fn, "x87"))
        return None

    def ftoi2_code(self, at):
        """Whether `at` is MSVC's `__ftoi2` by its code, or a `jmp` to it
        (`__ftol2_sse` in a binary without names). From the image's bytes:
        in memory the functions' first bytes are traps."""
        def code(a):
            seg = self.image.seg_of(a)
            return bytes(seg[1][a - seg[0]:a - seg[0] + 17]) if seg else b""
        head = code(at)
        if len(head) >= 5 and head[0] == 0xE9:
            head = code((at + 5 + struct.unpack("<i", head[1:5])[0]) & 0xFFFFFFFF)
        return len(head) >= 17 and all(b == "??" or head[i] == int(b, 16) for i, b in enumerate(_FTOI2.split()))

    def thunk_target(self, at, name):
        """The name of the function `at` jumps on to, when all it does is
        jump (`jmp rel32`, x86); else `name`. Through a chain of them, to
        the last one named (MSVC's `operator delete` jumping on to `free`,
        which jumps on to `_free_base`: decompiled code calling either;
        tinyxml2's destructors, 32 functions "differ" at c809).
        DIFFTEST_THUNK_ONE_HOP: only the first, as before."""
        if not self.x86:
            return name
        hops = 1 if os.environ.get("DIFFTEST_THUNK_ONE_HOP") else 4
        out = name
        for _ in range(hops):
            h = self.heads.get(at)
            if not h or h[0] != 0xE9:
                break
            at = (at + 5 + struct.unpack("<i", h[1:5])[0]) & (0xFFFF_FFFF if self.x32 else 0xFFFF_FFFF_FFFF_FFFF)
            n = self.names.get(at - self.image.base)
            if n:
                out = n
        return self.import_jumped_to(at) or out

    def import_jumped_to(self, at):
        """The import `at` jumps to, when all it does is jump through the
        import table (`jmp [rip+x]`, x86-64 Windows; 32-bit x86's address
        as it is), else None: MinGW's `write` is the import `_write`, by
        which decompiled code calls it, and with its prototype, and a
        second `fprintf` (the header's own is a function too), named after
        its address, is `fprintf`. Change 970, DIFFTEST_IMPORT_THUNK_NAMED:
        by the thunk's name, as before."""
        h = self.heads.get(at) or b""
        if len(h) < 6 or h[:2] != b"\xff\x25" or os.environ.get("DIFFTEST_IMPORT_THUNK_NAMED"):
            return None
        disp = struct.unpack("<i", h[2:6])[0]
        slot = disp & 0xFFFF_FFFF if self.x32 else at + 6 + disp
        try:
            to = int.from_bytes(self.uc.mem_read(slot, 4 if self.x32 else 8), "little")
        except UcError:
            return None
        return self.image.stub_names.get(to)

    def order(self):
        # A call's place among the calls, the ones a compiler adds or
        # leaves out as it likes (memset, memcpy: compared by what they
        # leave in memory) not counted: the zeroing GCC writes as a
        # `memset` after a call through `Curl_ccalloc`, a pointer it can't
        # know gives zeroed memory, as `calloc` does, didn't change what
        # the calls after it return.
        return sum(1 for c in self.calls if not quiet(c[0]))

    def beyond(self, at):
        """RISC-V: how a run ends at an instruction Unicorn refuses: no
        verdict for one of an extension it hasn't (`clmul`), else a trap."""
        try:
            word = struct.unpack("<I", self.uc.mem_read(at, 4))[0]
        except UcError:
            word = 0
        if word & 3 == 3 and word & 0x7F != 0x73 and word != 0xFFFF_FFFF:
            return ("error", "an instruction Unicorn hasn't")
        return ("trap", None)

    def on_ebreak(self, uc, _):
        """RISC-V: an `ebreak`, which Unicorn has for an instruction that
        isn't one: a stand-in's; another, or an `ecall`, a trap on both
        sides. The run goes on where the stand-in returns to (`run`)."""
        at = uc.reg_read(self.REG_PC)
        try:
            ebreak = bytes(uc.mem_read(at, 2)) == RV_TRAP
        except UcError:
            ebreak = False
        if not ebreak:
            self.result = self.beyond(at)
            uc.emu_stop()
            return True
        self.on_intr(uc, 7, None)
        self.resume = not self.done and self.result is None
        return True

    def on_intr(self, uc, intno, _):
        if intno != (3 if self.x86 else 7):
            # Which one is not compared: the emulator can give the same
            # division by zero as 0 (#DE) on one side and 8 (a double
            # fault) on the other. (But a `div`/`idiv` that trapped is
            # told apart: C leaves division by zero undefined; change
            # 476, DIFFTEST_DIVIDE_TRAP_COMPARED.)
            what = None
            if self.x86 and intno in (0, 8) and not os.environ.get("DIFFTEST_DIVIDE_TRAP_COMPARED"):
                try:
                    code = bytes(uc.mem_read(uc.reg_read(self.REG_PC), 16))
                except Exception:
                    code = b""
                i = 0
                while i < len(code) and (code[i] in (0x66, 0x67, 0xF2, 0xF3) or (0x40 <= code[i] <= 0x4F and not self.x32)):
                    i += 1
                if i + 1 < len(code) and code[i] in (0xF6, 0xF7) and (code[i + 1] >> 3) & 7 in (6, 7):
                    what = "divide"
            self.result = self.beyond(uc.reg_read(self.REG_PC)) if self.rv else ("trap", what)
            uc.emu_stop()
            return
        at = uc.reg_read(self.REG_PC) - (1 if self.x86 else 0)
        if at == SENTINEL:
            self.done = True
            uc.emu_stop()
            return
        # (AArch64's `brk #imm` with a number of its own, not the stand-ins'
        # `brk #0`: Windows' `__fastfail` (`brk #0xf003`) or
        # `__debugbreak` (`#0xf000`), a trap on both sides, as x86's `int
        # 0x29` is (which number not compared: the C writes
        # `__breakpoint(0xf003)` as `__debugbreak()`), not a call to
        # wherever it is. Before change 838 a
        # call to that address, which differs between the binary and the
        # recompiled code (MSVC ARM64's `__scrt_fastfail`, `_invoke_watson`).
        # `DIFFTEST_BRK_AS_CALL`: as before.)
        if self.arm and not os.environ.get("DIFFTEST_BRK_AS_CALL"):
            try:
                word = struct.unpack("<I", uc.mem_read(at, 4))[0]
            except UcError:
                word = 0
            if word & 0xFFE0_001F == 0xD420_0000 and (word >> 5) & 0xFFFF:
                self.result = ("trap", None)
                uc.emu_stop()
                return
        name = self.image.stub_names.get(at) or self.names.get(at - self.image.base) or hex(at)
        # (A word of C++'s, which the decompiled C++ has with a `_`: RE2's
        # placement `new` at -O0. Change 1095.)
        if name in ("new", "delete") and name + "_" in self.protos:
            name += "_"
        # A function that only jumps on (MSVC's CRT `free` to `_free_base`):
        # the call is the one it jumps to, which decompiled code may name
        # instead.
        name = self.thunk_target(at, name)
        if self.x32:
            t = self.x87_thunk(at, name)
            if t is not None:
                uc.reg_write(X86.UC_X86_REG_EIP, t)
                return
        # MSVC's checks the compiler adds: the stack protector's (decided
        # by each compiler for its own frame, so in one side and not the
        # other) returns; Control Flow Guard's dispatch calls through rax.
        # (Without decoration: `@__security_check_cookie@4`, which Kire's
        # names give as `_security_check_cookie_4` too.)
        bare = re.sub(r"_\d+$", "", name.lstrip("_@").split("@")[0]) if self.x32 else name
        if self.x32 and bare in ("security_check_cookie", "guard_check_icall", "guard_check_icall_nop"):
            # (32-bit: fastcall, the cookie in ecx; nothing to take off.)
            sp = uc.reg_read(X86.UC_X86_REG_ESP)
            uc.reg_write(X86.UC_X86_REG_ESP, sp + 4)
            uc.reg_write(X86.UC_X86_REG_EIP, struct.unpack("<I", uc.mem_read(sp, 4))[0])
            return
        if self.x32 and bare in ("chkstk", "alloca_probe", "alloca_probe_16", "alloca_probe_8", "chkstk_ms", "alloca"):
            # The stack probe, 32-bit: MSVC's `_chkstk` and MinGW's
            # `___chkstk`/`__alloca` take eax's bytes off esp themselves
            # (`_alloca_probe_16`: esp then 16-aligned); MinGW's
            # `___chkstk_ms` leaves esp to the caller.
            sp = uc.reg_read(X86.UC_X86_REG_ESP)
            ra = struct.unpack("<I", uc.mem_read(sp, 4))[0]
            new = sp + 4
            if bare != "chkstk_ms":
                new -= uc.reg_read(X86.UC_X86_REG_EAX) & 0xFFFF_FFFF
                if name.endswith(("_16", "_8")):
                    new &= ~(15 if name.endswith("_16") else 7)
            uc.reg_write(X86.UC_X86_REG_ESP, new & 0xFFFF_FFFF)
            uc.reg_write(X86.UC_X86_REG_EIP, ra)
            return
        if self.x32 and bare == "EH_prolog" and not os.environ.get("DIFFTEST_FRAME_HELPERS_TRAPPED"):
            # (The recompiled C's own, built for size: a frame set up by
            # MSVC's shared helper, outside the object file. The state, the
            # handler (eax) and the list's head below the caller's ebp,
            # which goes where the return address was. Change 1010.)
            teb = TLS_BASE + 0x8000
            sp = uc.reg_read(X86.UC_X86_REG_ESP)
            ra = struct.unpack("<I", uc.mem_read(sp, 4))[0]
            uc.mem_write(sp - 12, bytes(uc.mem_read(teb, 4)) + struct.pack(
                "<III", uc.reg_read(X86.UC_X86_REG_EAX) & 0xFFFF_FFFF, 0xFFFF_FFFF, uc.reg_read(X86.UC_X86_REG_EBP) & 0xFFFF_FFFF))
            uc.mem_write(teb, struct.pack("<I", sp - 12))
            uc.reg_write(X86.UC_X86_REG_EBP, sp)
            uc.reg_write(X86.UC_X86_REG_ESP, sp - 12)
            uc.reg_write(X86.UC_X86_REG_EIP, ra)
            return
        if self.x32 and bare in ("SEH_prolog", "SEH_epilog") and not os.environ.get("DIFFTEST_FRAME_HELPERS_TRAPPED"):
            # (`__try`'s, the same: `push SIZE; push TABLE; call`; ebp where
            # the size was, the frame below, ebx, esi and edi saved; and all
            # of it taken back.)
            teb = TLS_BASE + 0x8000
            regs = (X86.UC_X86_REG_EDI, X86.UC_X86_REG_ESI, X86.UC_X86_REG_EBX)
            sp = uc.reg_read(X86.UC_X86_REG_ESP)
            if bare == "SEH_prolog":
                ra, table, size = struct.unpack("<III", uc.mem_read(sp, 12))
                new = sp - 8 - size - 12
                uc.mem_write(new, struct.pack("<III", *(uc.reg_read(r) & 0xFFFF_FFFF for r in regs)))
                ebp = uc.reg_read(X86.UC_X86_REG_EBP) & 0xFFFF_FFFF
                uc.mem_write(sp - 8, bytes(uc.mem_read(teb, 4)) + struct.pack("<IIII", 0, table, 0xFFFF_FFFF, ebp))
                uc.mem_write(sp + 8 - 0x18, struct.pack("<I", new))
                uc.mem_write(teb, struct.pack("<I", sp - 8))
                uc.reg_write(X86.UC_X86_REG_EBP, sp + 8)
            else:
                ebp = uc.reg_read(X86.UC_X86_REG_EBP)
                ra, *saved = struct.unpack("<IIII", uc.mem_read(sp, 16))
                for r, v in zip(regs, saved):
                    uc.reg_write(r, v)
                uc.mem_write(teb, bytes(uc.mem_read(ebp - 0x10, 4)))
                uc.reg_write(X86.UC_X86_REG_EBP, struct.unpack("<I", uc.mem_read(ebp, 4))[0])
                new = ebp + 4
            uc.reg_write(X86.UC_X86_REG_ESP, new)
            uc.reg_write(X86.UC_X86_REG_EIP, ra)
            return
        # (32-bit Windows: a call recorded by the name without the
        # underscores and `@N` a binary's names keep, `___getmainargs` the
        # import `__getmainargs`, `_strchr` `strchr`; the prototype by
        # either.)
        rec = name
        if self.x32:
            rec = name.lstrip("_@").split("@")[0] or name
            if name not in self.protos:
                for alt in (rec, "_" + rec, "__" + rec):
                    if alt in self.protos:
                        name = alt
                        break
        if self.x32:
            h = self.x86_helper(name)
            if h is not None:
                self.ret_to_caller(h[0], False, h[2])
                uc.reg_write(X86.UC_X86_REG_EDX, h[1])
                return
        # (AArch64's `long double` arithmetic, done for real: which of them
        # a compiler calls, `__subtf3` or `__addtf3` of `-0.1L`, it chooses.
        # Change 1108.)
        if self.arm and quad_helper(name) in QUAD:
            value = QUAD[quad_helper(name)](*(uc.reg_read(r) for r in (ARM_VEC[0], ARM_VEC[1], A64.UC_ARM64_REG_X0)))
            self.ret_to_caller(FILL if value[0] is None else value[0], at in self.image.stub_names)
            if value[1] is not None:
                uc.reg_write(ARM_VEC[0], value[1])
            return
        if self.arm and self.win and name in ("__security_check_cookie", "_guard_check_icall", "_guard_check_icall_nop",
                                               "__chkstk", "__security_push_cookie", "__security_pop_cookie"):
            # (Windows on ARM64: the stack protector's check, Control
            # Flow Guard's, and the stack probe, x15 sixteenths, every
            # register kept: back to x30.)
            # (The cookie is kept in 16 bytes the first takes below the
            # frame and the second gives back: without them the frame's
            # last slot was x30's. Change 1026.)
            move = {"__security_push_cookie": -16, "__security_pop_cookie": 16}.get(name, 0)
            if move:
                uc.reg_write(self.REG_SP, uc.reg_read(self.REG_SP) + move)
            uc.reg_write(self.REG_PC, uc.reg_read(A64.UC_ARM64_REG_X30))
            return
        if self.arm and self.win and name in ("_InterlockedIncrement", "_InterlockedDecrement"):
            # (Functions in MSVC's ARM64 library, which the compiler makes
            # itself where the C calls them: what they do, and no call.
            # Change 1047.)
            at = uc.reg_read(A64.UC_ARM64_REG_X0)
            try:
                v = struct.unpack("<I", uc.mem_read(at, 4))[0] + (1 if name.endswith("Increment") else -1)
                uc.mem_write(at, struct.pack("<I", v & 0xFFFF_FFFF))
            except UcError:
                self.result = ("fault", self.norm(at))
                uc.emu_stop()
                return
            self.ret_to_caller(v & 0xFFFF_FFFF)
            return
        if name in ("__security_check_cookie", "_guard_check_icall", "_guard_check_icall_nop") and self.x86:
            sp = uc.reg_read(UC_X86_REG_RSP)
            uc.reg_write(UC_X86_REG_RSP, sp + 8)
            uc.reg_write(UC_X86_REG_RIP, struct.unpack("<Q", uc.mem_read(sp, 8))[0])
            return
        # (A second dispatch thunk in a stripped copy, named after its
        # address too, `_guard_dispatch_icall_14002c510`: Kire names each
        # `jmp [__guard_dispatch_icall_fptr]` so since change 959.)
        if self.x86 and (name in ("_guard_dispatch_icall", "_guard_dispatch_icall_nop")
                         or re.fullmatch(r"_guard_dispatch_icall_[0-9a-f]+", name or "")):
            uc.reg_write(UC_X86_REG_RIP, uc.reg_read(UC_X86_REG_RAX))
            return
        # GCC's `.cold` part of a function (jumped to, not called): part of
        # the function, as the decompiled code has it (the rarely taken
        # paths written where they go); run on into it.
        if name.endswith("_cold") or "_cold_" in name or name.endswith(".cold") or ".cold." in name:
            return
        # The stack probe before a big frame (MSVC's `__chkstk`, MinGW's
        # `___chkstk_ms`): touches the pages and returns with every
        # register as it was (rax the frame's size, which the caller then
        # takes off rsp); not a call the C makes.
        if name in ("__chkstk", "__chkstk_ms", "___chkstk_ms", "_alloca_probe", "__alloca_probe") and self.x86 \
                and not self.x32:
            sp = uc.reg_read(UC_X86_REG_RSP)
            ra = struct.unpack("<Q", uc.mem_read(sp, 8))[0]
            uc.reg_write(UC_X86_REG_RSP, sp + 8)
            uc.reg_write(UC_X86_REG_RIP, ra)
            return
        # (`TerminateProcess(GetCurrentProcess(), code)`: the process
        # ends there, as Kire takes it (`ends_own_process`); the handle
        # the stand-in for `GetCurrentProcess` gave, or the pseudo-handle
        # -1. Before change 838 it returned, and the binary went on to
        # `ExitProcess` where the C the decompiler wrote for MSVC's
        # `exit_or_terminate_process` returned. `DIFFTEST_TERMINATE_SELF_RETURNS`:
        # as before.)
        if rec == "TerminateProcess" and not os.environ.get("DIFFTEST_TERMINATE_SELF_RETURNS"):
            a = self.args(self.protos.get(name, (None, None))[1] or [], conv=self.conv.get(name))
            h = self.first_word()
            if h is not None and (h in self.own_process or h in (0xFFFF_FFFF, MASK)):
                self.calls.append((rec, a))
                self.result = ("noreturn", rec)
                uc.emu_stop()
                return
        # (32-bit Windows' names have an underscore more, or none here: what MSVC's inline
        # code calls for a broken heap returned there, and the binary went
        # on into the padding, `binary ('0x40286a', '?')`. Change 1090.)
        if name in self.noreturn or rec in NO_RETURN or self.x32 and rec.lstrip("_") in NO_RETURN_BARE:
            self.calls.append((rec, self.args(self.protos.get(name, (None, None))[1] or [],
                                              conv=self.conv.get(name))))
            self.result = ("noreturn", rec)
            uc.emu_stop()
            return
        proto = self.protos.get(name)
        params = proto[1] if proto else None
        if len(self.calls) >= MAX_CALLS:
            self.result = ("limit", None)
            uc.emu_stop()
            return
        conv = self.conv.get(name)
        args = self.args(params, conv=conv) if params is not None else "?"
        # (Where a struct returned in memory goes isn't compared: the binary
        # has the callee fill a static object, or a member, itself; the C
        # assigns the result, which a compiler may put in a place of its own
        # first (`e = operator|(a, b);`). What is there afterwards is
        # compared. Change 1012, `DIFFTEST_RESULT_PLACE`: as before.)
        if (proto and isinstance(args, list) and args and not self.arm
                and (proto[0].kind == "a" and self.places.get(name) == "memory" or name in self.in_memory and not self.x32)
                and not os.environ.get("DIFFTEST_RESULT_PLACE")):
            args = ["result"] + args[1:]
        # (`calloc(n, m)` as `malloc(n * m)`: a compiler makes `malloc`
        # then `memset(p, 0, n)` one `calloc`, undeclared in the C, and the
        # heap starts zeroed.)
        if rec == "calloc":
            if self.x32:
                sp = self.uc.reg_read(X86.UC_X86_REG_ESP)
                n, m = struct.unpack("<II", self.uc.mem_read(sp + 4, 8))
            else:
                n, m = (self.uc.reg_read(r) for r in self.int_regs[:2])
            self.calls.append(("malloc", [(n * m) & MASK]))
        else:
            self.calls.append((rec, args))
        fret = None
        v = self.libc(rec if self.x32 else name, None)
        if self.result is not None:
            uc.emu_stop()
            return
        if v is None:
            # The same for the same callee and arguments: its order among
            # the calls, and the arguments.
            # (An argument never set, the starting value still: as 0, so
            # a callee declared with a parameter it doesn't take returns
            # the same to code that sets it.)
            args = self.calls[-1][1]
            if isinstance(args, list):
                args = [0 if isinstance(u, int) and u in (FILL, FILL & 0xFFFF_FFFF) else u for u in args]
            v = zlib.crc32(repr((name, self.order(), args)).encode())
            self.out_params(name)
            self.format_out()
            if proto and proto[0].kind == "v":
                # (A void function leaves rax as it found it: what the
                # call found there, which a caller GCC's `-fipa-ra` knows
                # the callee keeps reads after it (32-bit ARM SQLite's
                # `sqlite3SrcListIndexedBy` stored r0 after
                # `sqlite3Dequote(z)`: `z`); compiled C never reads it
                # after a void call. Before change 720, the starting value,
                # FILL: `DIFFTEST_VOID_FILL`.)
                v = FILL if os.environ.get("DIFFTEST_VOID_FILL") else self.uc.reg_read(self.REG_RET)
                # (A result of the binary's that is still just that is none,
                # as FILL was: a function void in the binary, a GCC `.isra`
                # clone that dropped its result and ends calling
                # `sqlite3_free`, whose C says it returns a value. Change
                # 725; the binary's side only since 726: the recompiled
                # code's constant 0 equal to it had been "unset".)
                self.void_left = v
            elif proto and proto[0].boolean:
                # A `bool` is 0 or 1: the compiler counts on it (`(b | x)
                # != 1` taken for `!(b | x)`).
                v &= 1
            elif proto and proto[0].kind == "a" and self.places.get(name) is not None:
                # A struct whose members are known: made member by member,
                # in its registers or where the hidden pointer points.
                c, places = proto[0], self.places[name]
                if self.running_binary and name in self.by_x8:
                    places = "memory"
                data = made_struct(c, (name, self.order(), args), self.trial)
                if places == "memory":
                    if self.x32:
                        sp = self.uc.reg_read(X86.UC_X86_REG_ESP)
                        hidden = struct.unpack("<I", self.uc.mem_read(sp + 4, 4))[0]
                    else:
                        hidden = self.uc.reg_read(A64.UC_ARM64_REG_X8 if self.arm else A32_INT[0] if self.a32 else self.int_regs[0])
                    try:
                        self.uc.mem_write(hidden, data)
                    except UcError:
                        pass
                    if not self.arm:
                        v = hidden
                else:
                    # (All of it in vector registers: the integer one as
                    # the call found it, which GCC knows of the binary's
                    # own functions and counts on.)
                    if self.REG_RET not in [r for r, _, _ in places] and at not in self.image.stub_names:
                        v = self.uc.reg_read(self.REG_RET)
                    for r, o, n in places:
                        self.extra = {**(self.extra or {}), r: int.from_bytes(data[o:o + n], "little")}
            elif name in self.in_memory and not self.x32:
                # A struct returned through memory the caller gives: the
                # struct (its bytes made the same way) where the hidden
                # pointer points, and the pointer given back, as the
                # convention has it (else code that gets the struct into
                # a place of its own and copies it on, as C may, copied
                # what was there before).
                hidden = self.uc.reg_read(self.int_regs[0] if not self.arm else A64.UC_ARM64_REG_X8)
                n = self.in_memory[name]
                if 0 < n <= 0x10000:
                    seed = zlib.crc32(repr((name, self.order(), "struct")).encode())
                    data = bytes((seed >> (8 * (i % 4)) ^ i) & 0xFF for i in range(n))
                    try:
                        self.uc.mem_write(hidden, data)
                    except UcError:
                        pass
                v = hidden
            elif proto and proto[0].kind == "p":
                # A null pointer (the caller's error path) on some trials,
                # a buffer of the arguments' on others (the path on).
                if self.trial % 2 == 0:
                    v = 0
                else:
                    v = ARG_BASE + ARG_BUF * (v % ARG_BUFS) + 0x100
            elif proto and proto[0].kind == "f":
                # A `double` (or `float`) in xmm0: a small number made the
                # same way, not what was left there (`asin` on Windows).
                f = float(v % 1000) / 8
                bits = struct.unpack("<Q", struct.pack("<d", f))[0] if proto[0].size == 8 else \
                    struct.unpack("<I", struct.pack("<f", f))[0]
                if self.x32 or proto[0].size == 10:
                    fret = f
                elif self.arm and proto[0].size == 16:
                    self.uc.reg_write(ARM_VEC[0], to_quad(f))
                else:
                    self.uc.reg_write(self.REG_FRET, self.boxed(proto[0], bits))
        # (`GetProcAddress(module, "SHGetKnownFolderPath")`, `dlsym(h,
        # "f")`, not null: the stand-in of the function of that name, which
        # the binary then calls through the pointer and C that names the
        # function calls by its name (Kire's `looked_up.rs`): the same
        # stand-in on both sides. Before change 853 a buffer, and the
        # binary's call met the stand-in for code that isn't there: SDL3's
        # `SDL_SYS_GetUserFolder`. `DIFFTEST_PROC_STUBS_OFF`: as before.)
        if rec in ("GetProcAddress", "dlsym") and v and not os.environ.get("DIFFTEST_PROC_STUBS_OFF"):
            proc = self.second_string()
            if proc is not None:
                v = self.image.stub(proc)
        if rec == "GetCurrentProcess":
            self.own_process.add(v & (0xFFFF_FFFF if self.x32 else MASK))
        if self.x32:
            self.ret_to_caller(v, at in self.image.stub_names, self.pops_of(name, at, params, conv))
            if fret is not None:
                self.push_st0(fret)
            if proto and proto[0].kind == "i" and proto[0].size == 8:
                self.uc.reg_write(X86.UC_X86_REG_EDX, zlib.crc32(repr((name, self.order(), "high")).encode()))
        else:
            if self.rv and proto and proto[0].kind == "i" and proto[0].size == 4:
                # (A 32-bit result is held sign-extended.)
                v = ((v & 0xFFFF_FFFF ^ 0x8000_0000) - 0x8000_0000) & MASK
            self.ret_to_caller(v, at in self.image.stub_names)
            if fret is not None:
                self.push_st0(fret)
        for r, x in (self.extra or {}).items():
            self.uc.reg_write(r, x)
        self.extra = {}
        if self.a32 and proto and proto[0].kind == "i" and proto[0].size == 8 and name not in AEABI:
            # (32-bit ARM: a 64-bit result in r0:r1, the high half made
            # the same way.)
            self.uc.reg_write(A32.UC_ARM_REG_R1, zlib.crc32(repr((name, self.order(), "high")).encode()))
        if proto and proto[0].kind == "a" and self.places.get(name) is None and (8 < proto[0].size <= 16 or proto[0].size == 0) \
                and (self.arm or not self.win) and not self.a32 and not self.x32:
            # A struct of up to 16 bytes comes back in two registers (rax
            # and rdx, x0 and x1): the second made the same way too, not
            # what the caller happened to leave there. (Size 0: a system
            # header's, `struct timeval`, which the C doesn't define.)
            w = zlib.crc32(repr((name, self.order(), "second")).encode())
            self.uc.reg_write(A64.UC_ARM64_REG_X1 if self.arm else RV_X[11] if self.rv else UC_X86_REG_RDX, w)

    def first_word(self):
        """At a callee's first instruction: its first integer argument
        as passed (32-bit x86: the word after the return address)."""
        try:
            if self.x32:
                sp = self.uc.reg_read(X86.UC_X86_REG_ESP)
                return struct.unpack("<I", self.uc.mem_read(sp + 4, 4))[0]
            return self.uc.reg_read(self.int_regs[0]) & MASK
        except (UcError, IndexError, AttributeError):
            return None

    def second_string(self):
        """At a callee's first instruction: the C identifier its second
        argument points at (`GetProcAddress`'s name), or None (an
        ordinal, a pointer to anything else)."""
        try:
            if self.x32:
                sp = self.uc.reg_read(X86.UC_X86_REG_ESP)
                p = struct.unpack("<I", self.uc.mem_read(sp + 8, 4))[0]
            elif self.a32:
                p = self.uc.reg_read(A32.UC_ARM_REG_R1)
            else:
                p = self.uc.reg_read(self.int_regs[1]) & MASK
            if p < 0x1_0000:
                return None
            b = bytes(self.uc.mem_read(p, 128))
        except (UcError, IndexError, AttributeError):
            return None
        t = b.split(b"\0", 1)[0]
        if len(t) == len(b) or not re.fullmatch(rb"[A-Za-z_][A-Za-z0-9_]*", t):
            return None
        return t.decode()

    def pops_of(self, name, at, params, conv):
        """32-bit x86: what a callee standing in takes off the stack as it
        returns: the binary's own function what its `ret N` does (the
        manifest's `pops`), whatever the C declares; an import from a
        DLL that isn't the C runtime's stdcall's arguments (the number
        its import library's name says, or the prototype's)."""
        # (An ELF file's own function that takes arguments in ecx and edx and
        # leaves the stack to its caller, clang's for static ones: C has no
        # such convention, and `fastcall`'s takes them off. The C's own calls
        # as the C declares. Change 1053.)
        if not self.image.win and conv in ("fastcall", "thiscall") and params is not None \
                and at not in self.image.stub_names and not getattr(self, "running_binary", False):
            n = sum(8 if p.size == 8 else 4 for p in params)
            return max(0, n - (8 if conv == "fastcall" else 4))
        if at in self.image.pops:
            return self.image.pops[at]
        if at not in self.image.stub_names:
            return 0
        if CRT_DLLS.match(self.image.dll.get(name, "")):
            return 0
        # (The binary calls a Windows API function as it is, stdcall,
        # whatever the C declares: through a pointer it keeps in its data
        # too, SQLite's `aSyscall[]` (`call [0x4dd480]`, `FlushFileBuffers`,
        # which the C calls through an undeclared pointer). Before change
        # 834 it took nothing off there, the binary's stack 4 bytes off
        # after each such call. `DIFFTEST_BINARY_API_POPS_OFF`: as before.)
        if getattr(self, "running_binary", False) and name in self.api_pops \
                and not os.environ.get("DIFFTEST_BINARY_API_POPS_OFF"):
            return self.api_pops[name]
        if conv == "cdecl":
            return 0
        if name in self.decorated:
            return self.decorated[name]
        # A Windows API function the unit declares stdcall (Kire does where
        # its calls pass as many arguments as it takes off): as many off,
        # on both sides. Declared otherwise (a thunk that jumps on with its
        # caller's arguments, `return FlsGetValue();`): as before, none.
        if conv == "stdcall" and name in self.api_pops:
            return self.api_pops[name]
        if params is None:
            return 0
        n = sum(8 if p.size == 8 else 4 for p in params)
        return max(0, n - (8 if conv == "fastcall" else 4 if conv == "thiscall" else 0))

    def ret_bits(self):
        """The integer result's bits (32-bit ARM: r0:r1; 32-bit x86:
        edx:eax)."""
        if self.x32:
            return (self.uc.reg_read(X86.UC_X86_REG_EAX) & 0xFFFF_FFFF) | \
                (self.uc.reg_read(X86.UC_X86_REG_EDX) & 0xFFFF_FFFF) << 32
        if self.a32:
            return (self.uc.reg_read(A32.UC_ARM_REG_R0) & 0xFFFF_FFFF) | \
                (self.uc.reg_read(A32.UC_ARM_REG_R1) & 0xFFFF_FFFF) << 32
        return self.uc.reg_read(self.REG_RET)

    def on_fault(self, uc, access, address, size, value, _):
        # (`DIFFTEST_WHERE=1`: where a side faulted, and after which calls,
        # on stderr; for looking at one function with --only.)
        if os.environ.get("DIFFTEST_WHERE"):
            print("  fault at pc %#x, address %#x, after %d calls: %s" % (
                uc.reg_read(self.REG_PC), address, len(self.calls),
                ", ".join(str(c[0]) for c in self.calls[-6:])), file=sys.stderr)
        self.result = ("fault", self.norm(address))
        return False

    def on_fetch(self, uc, access, address, size, value, _):
        # Code run from where there is none: a call through a function
        # pointer the random bytes of a buffer gave (a callback member of
        # a struct). Running those bytes as code made the two sides differ
        # by whatever was left in the registers; it stands in for a callee
        # instead (run() does the call, once the emulator has stopped).
        # (A call through a null pointer, or near one, is the fault it is.)
        if address < 0x10000:
            self.result = ("fault", address)
            return False
        self.fetched = address
        return False

    # -- a run ---------------------------------------------------------------

    def reset(self):
        uc = self.uc
        # The processor as it was before the first run: all its state, not
        # only the registers the runs set (flags, MXCSR, the x87 unit, and
        # what an exception left: after a division by zero that the
        # emulator raised as a double fault, the next function ran out of
        # steps on both sides, and its verdict depended on the function
        # run before it; change 477, DIFFTEST_CONTEXT_KEPT).
        if not os.environ.get("DIFFTEST_CONTEXT_KEPT"):
            if getattr(self, "fresh", None) is None:
                self.fresh = uc.context_save()
            else:
                uc.context_restore(self.fresh)
        for a, data in self.writable:
            uc.mem_write(a, data)
        if self.dirty:
            # The pages written where nothing else puts them back, as they
            # were; the functions' traps on them again (but the function
            # run, whose own bytes are its code).
            run = getattr(self, "orig", None)
            for page in self.dirty:
                uc.mem_write(page, self.clean[page])
                for a, b in self.saved.items():
                    if page <= a < page + PAGE or page <= a + len(b) - 1 < page + PAGE:
                        uc.mem_write(a, b if run is not None and a == run & ~1 else self.trap[:len(b)])
            if SENTINEL & ~(PAGE - 1) in self.dirty:
                uc.mem_write(SENTINEL, self.trap)
            self.dirty = set()
            uc.ctl_flush_tb()
        if self.placed:
            uc.mem_write(OBJ_BASE, bytes(self.placed.data))
        uc.mem_write(TLS_BASE, bytes(0x10000))
        self.write_ctype()
        uc.mem_write(TLS_BASE + 0x8000 + 0x28, struct.pack("<Q", CANARY))
        # (glibc's thread block: %fs:0 and %fs:0x10 point at itself; C that
        # reads the canary through the thread pointer, Ghidra's
        # `in_FS_OFFSET + 0x28`, finds it there.)
        tp = struct.pack("<Q", TLS_BASE + 0x8000)
        if self.x32:
            # (32-bit Windows' TEB: the exception list's end at fs:0, the
            # stack's base and limit, itself at fs:0x18; and the
            # descriptor table fs comes from, at TLS_BASE.)
            teb = TLS_BASE + 0x8000
            uc.mem_write(teb, struct.pack("<IIII", 0xFFFF_FFFF, STACK_TOP, STACK_TOP - STACK_SIZE, 0))
            uc.mem_write(teb + 0x18, struct.pack("<I", teb))
            uc.mem_write(TLS_BASE, self.gdt())
        else:
            uc.mem_write(TLS_BASE + 0x8000, tp)
            uc.mem_write(TLS_BASE + 0x8000 + 0x10, tp)
        uc.mem_write(ARG_BASE, self.arg_mem)
        # The heap as far as the last run took it, and the whole stack: a
        # function with a big frame, or one that allocated much, left its
        # bytes for the next one to read uninitialized (BusyBox's
        # `cat_main` differed after `makedevs_main`, agreed alone).
        self.heap_top = max(getattr(self, "heap_top", 0), getattr(self, "heap", 0))
        uc.mem_write(HEAP_BASE, bytes(max(0x10000, min(self.heap_top, HEAP_SIZE))))
        uc.mem_write(STACK_TOP - STACK_SIZE, ZERO_STACK)
        # The imports' stand-ins as loaded, a library's data objects among
        # them (`optind`, `stdout`): what a function before (or the
        # binary's run before the recompiled code's) wrote there is gone.
        uc.mem_write(STUB_BASE, self.trap * (16 * len(self.image.imports) // len(self.trap)))
        for a, w in stub_data(self.image).items():
            uc.mem_write(a, w)
        self.heap = 0
        self.calls = []
        self.own_process = set()
        # (What the last void callee left in the result register: change 725.)
        self.void_left = None
        self.freed = set()
        self.result = None
        self.done = False

    def struct_result(self, c, binary):
        """The struct a function returned: its members."""
        places = "memory" if binary and self.own_x8 else result_places(c, self)
        if places == "memory":
            at = STACK_TOP - STRUCTS_AT
            data = bytes(self.uc.mem_read(at, c.size))
            unset = [i for i in range(c.size) if data[i] == UNSET]
        else:
            data, unset = bytearray(c.size), []
            for r, o, n in places:
                v = self.uc.reg_read(r)
                if v & 0xFFFF_FFFF == FILL & 0xFFFF_FFFF:
                    unset += range(o, o + n)
                data[o:o + n] = (v & ((1 << 128) - 1)).to_bytes(16, "little")[:n]
            data = bytes(data)
        unset = set(unset)
        out = ["struct"]
        for o, f in c.fields:
            if binary and all(i in unset for i in range(o, o + f.size)):
                out.append("unset")
            else:
                out += field_values(self, copy_with(c, [(o, f)]), data)
        return tuple(out)

    def run(self, entry, inputs, params, ret, conv=None, binary=False):
        uc = self.uc
        self.reset()
        self.pops_unknown = False
        self.missing_pops = []
        if binary:
            self.learned_pops = []
        self.running_binary = binary
        rsp = STACK_TOP - 0x8000
        if self.x32:
            uc.mem_write(rsp, struct.pack("<I", SENTINEL))
            for r in X32_SCRATCH:
                uc.reg_write(r, FILL & 0xFFFF_FFFF)
            for r in XMM_REGS:
                uc.reg_write(r, 0)
            # (The x87 stack empty.)
            uc.reg_write(X86.UC_X86_REG_FPSW, 0)
            uc.reg_write(X86.UC_X86_REG_FPTAG, 0xFFFF)
            # (The x87's precision as Windows starts a program: doubles,
            # 53 bits, exceptions masked. Unicorn's 0 rounded to floats'
            # 24 bits: x87 code on one side and SSE2 on the other differed
            # in the low bits of a double; DIFFTEST_FPCW0=1: as before
            # change 451.)
            if not os.environ.get("DIFFTEST_FPCW0"):
                uc.reg_write(X86.UC_X86_REG_FPCW, 0x27F)
            uc.reg_write(X86.UC_X86_REG_ESP, rsp)
            for slot, v in zip(x32_slots(params, conv), inputs):
                self.write_slot(slot if slot[0] == "x" else ("m", slot[1] + 4, slot[2]), rsp, v)
        elif self.x86:
            uc.mem_write(rsp, struct.pack("<Q", SENTINEL))
        # Every register the same on both sides and in every run: the
        # argument registers no parameter takes too (left as the last run
        # had them, the binary and the recompiled code would start from
        # different values, and a function's verdict would depend on the
        # function run before it).
        if self.x32:
            pass
        elif self.a32:
            for r in A32_INT + A32_SCRATCH:
                uc.reg_write(r, FILL & 0xFFFF_FFFF)
            for r in A32_D:
                uc.reg_write(r, 0)
        else:
            for r in (ARM_SCRATCH + ARM_INT) if self.arm else RV_X[5:] if self.rv else (SCRATCH + INT_REGS):
                uc.reg_write(r, 0x5a5a_5a5a_5a5a_5a5a)
            for r in ARM_VEC if self.arm else RV_F if self.rv else XMM_ALL:
                uc.reg_write(r, 0)
        uc.reg_write(self.REG_SP, rsp)
        if self.a32:
            uc.reg_write(A32.UC_ARM_REG_LR, SENTINEL)
            for k, (slot, v) in enumerate(zip(a32_slots(params), inputs)):
                self.write_slot(slot, rsp, v)
        if self.arm:
            uc.reg_write(A64.UC_ARM64_REG_X30, SENTINEL)
            uc.reg_write(A64.UC_ARM64_REG_X29, 0)
            if self.win:
                # (Windows on ARM64: x18 the thread's block.)
                uc.reg_write(A64.UC_ARM64_REG_X18, TLS_BASE + 0x8000)
        if self.rv:
            uc.reg_write(RV_X[1], SENTINEL)
            uc.reg_write(RV_X[3], self.image.gp)
            uc.reg_write(RV_X[8], 0)
        ints = floats = 0
        stack_args = []
        for a, data in self.structs:
            uc.mem_write(a, data)
        if binary and self.own_x8:
            # (0, as the stack where the C keeps its own: read before it
            # is set where a constructor is a stand-in.)
            uc.mem_write(STACK_TOP - STRUCTS_AT, bytes(self.own_size))
            uc.reg_write(A64.UC_ARM64_REG_X8, STACK_TOP - STRUCTS_AT)
        for k, (p, v) in enumerate(zip(params, inputs) if not self.a32 and not self.x32 else []):
            if p.x8:
                uc.reg_write(A64.UC_ARM64_REG_X8, v)
                continue
            if p.stack and not (self.win and not self.arm):
                if p.size == 10:
                    # (A `long double`: sixteen bytes, at a multiple of
                    # sixteen.)
                    stack_args += [0] * (len(stack_args) & 1) + [v & MASK, v >> 64]
                    continue
                stack_args.append(v)
                continue
            if self.rv:
                if p.kind == "i" and p.size == 4 and v & 0x8000_0000:
                    # (Every 32-bit value is held sign-extended, an
                    # unsigned one too.)
                    v |= 0xFFFF_FFFF_0000_0000
                if p.kind == "f" and floats < 8:
                    uc.reg_write(RV_FP[floats], self.boxed(p, v))
                    floats += 1
                elif ints < 8:
                    uc.reg_write(RV_INT[ints], v)
                    ints += 1
                else:
                    stack_args.append(v)
                continue
            if self.arm:
                if p.kind == "f" and floats < 8:
                    uc.reg_write((ARM_VEC if p.size == 16 else ARM_FP)[floats], v)
                    floats += 1
                elif p.kind != "f" and ints < 8:
                    uc.reg_write(ARM_INT[ints], v)
                    ints += 1
                else:
                    stack_args.append(v)
            elif self.win:
                if k >= 4:
                    stack_args.append(v)
                elif p.kind == "f":
                    uc.reg_write(XMM_REGS[k], v)
                else:
                    uc.reg_write(WIN_INT_REGS[k], v)
            elif p.kind == "f":
                if floats < 8:
                    uc.reg_write(XMM_REGS[floats], v)
                floats += 1
            elif ints < 6:
                uc.reg_write(INT_REGS[ints], v)
                ints += 1
            else:
                stack_args.append(v)
        if binary and self.arm:
            for r, v in getattr(self, "frame", None) or []:
                uc.reg_write(getattr(A64, f"UC_ARM64_REG_X{r}"), v & MASK)
        # (Windows: after the 32 bytes the callee may keep its register
        # arguments in.)
        first = rsp + (0 if self.arm or self.rv else 0x28 if self.win else 8)
        for i, v in enumerate(stack_args):
            uc.mem_write(first + 8 * i, struct.pack("<Q", v & 0xFFFF_FFFF_FFFF_FFFF))
        # (x86-64: `al`, the count of a variadic call's vector registers.
        # Not AArch64, whose x0 is the first argument too: every function
        # had run with a null one until change 1026.)
        if self.x86 and not self.x32:
            uc.reg_write(self.REG_RET, getattr(self, "vectors", 0))
        start = entry
        while True:
            self.fetched = None
            self.resume = False
            try:
                uc.emu_start(start, SENTINEL + 1, count=LIMIT)
            except UcError as e:
                if self.result is None and self.fetched is None and not self.resume and not self.done:
                    self.result = ("error", str(e))
            # (RISC-V: from where the stand-in returned to.)
            if self.resume and self.fetched is None and self.result is None and len(self.calls) < MAX_CALLS:
                start = uc.reg_read(self.REG_PC)
                continue
            if self.fetched is None or self.result is not None:
                break
            # A call (or a jump, as a tail call) to data: the callee, by
            # its address, made no difference to the arguments it was
            # passed, which nothing says; its result as for any callee.
            if len(self.calls) >= MAX_CALLS:
                self.result = ("limit", None)
                break
            name = "(code at %s)" % fmt(self.norm(self.fetched))
            self.calls.append((name, "?"))
            # (32-bit x86: what the callee takes off, as the manifest's
            # `call_pops` gives it for the binary's call by its return
            # address (Kire reading the caller's code: no `add esp, N`
            # after it), and the recompiled code's same call, the n-th to
            # code that isn't there, as the binary's n-th was. Change 847,
            # `DIFFTEST_CALL_POPS_OFF`.)
            pops = 0
            known = False
            if self.x32 and not os.environ.get("DIFFTEST_CALL_POPS_OFF"):
                k = len(self.missing_pops)
                if binary:
                    try:
                        sp = uc.reg_read(X86.UC_X86_REG_ESP)
                        back = struct.unpack("<I", uc.mem_read(sp, 4))[0]
                    except UcError:
                        back = None
                    if back is not None and back in getattr(self.image, "call_pops", {}):
                        pops = self.image.call_pops[back]
                        known = True
                    self.missing_pops.append(pops if known else None)
                    self.learned_pops = list(self.missing_pops)
                else:
                    if k < len(self.learned_pops) and self.learned_pops[k] is not None:
                        pops = self.learned_pops[k]
                    self.missing_pops.append(pops)
            # (32-bit x86, the binary's call: the caller not taking the
            # arguments off after it (`add esp, N`), the callee does, as
            # many as it takes, which a stand-in for code that isn't
            # there can't know: a C++ virtual call through a garbage
            # vtable, thiscall. What follows isn't the binary's.)
            if binary and self.x32 and not known and not os.environ.get("DIFFTEST_UNKNOWN_POPS_TRUSTED"):
                try:
                    sp = uc.reg_read(X86.UC_X86_REG_ESP)
                    back = struct.unpack("<I", uc.mem_read(sp, 4))[0]
                    nxt = bytes(uc.mem_read(back, 2))
                    if not (nxt[0] in (0x83, 0x81) and nxt[1] == 0xC4):
                        self.pops_unknown = True
                except UcError:
                    pass
            # (Its low byte 0 or 1, as a `bool` is: a method giving one,
            # whose result a C++ program stores as the byte it is and C as
            # whether it is anything; and the second register of a pair of
            # results as made up as the first. Change 1042.)
            v = zlib.crc32(repr((name, self.order())).encode())
            # (AArch64: a small class the binary's callee puts where x8
            # says, and C's gives in x0 and x1: the same bytes there.
            # Change 1043.)
            if binary and self.arm and self.image.x8_calls:
                n = self.image.x8_calls.get(uc.reg_read(A64.UC_ARM64_REG_X30))
                if n:
                    w = zlib.crc32(repr((name, self.order(), "second")).encode())
                    try:
                        uc.mem_write(uc.reg_read(A64.UC_ARM64_REG_X8), struct.pack("<QQ", v & ~0xFE, w)[:n])
                    except UcError:
                        pass
            self.ret_to_caller(v & ~0xFE, pops=pops)
            if not self.a32 and not self.x32 and not self.win:
                uc.reg_write(A64.UC_ARM64_REG_X1 if self.arm else RV_X[11] if self.rv else UC_X86_REG_RDX,
                             zlib.crc32(repr((name, self.order(), "second")).encode()))
            start = self.at_pc()
        if self.done:
            if ret.kind == "f" and ret.size == 10:
                f = self.st0()
                self.result = ("return", "unset" if f is None else repr(f))
            elif ret.kind == "f" and self.x32:
                # (st(0), as the declared type's bits.)
                f = self.st0()
                if f is None:
                    self.result = ("return", "unset")
                else:
                    try:
                        bits = struct.unpack("<Q", struct.pack("<d", f))[0] if ret.size == 8 else \
                            struct.unpack("<I", struct.pack("<f", f))[0]
                    except OverflowError:
                        bits = "overflow"
                    self.result = ("return", bits)
            elif ret.kind == "f":
                bits = uc.reg_read(ARM_VEC[0] if self.arm and ret.size == 16 else self.REG_FRET) & ((1 << (8 * ret.size)) - 1)
                self.result = ("return", bits)
            elif ret.kind == "v":
                self.result = ("return", None)
            elif ret.kind == "a":
                self.result = ("return", self.struct_result(ret, binary))
            elif self.ret_bits() & ((1 << (8 * max(ret.size, 1))) - 1) in (
                    FILL & ((1 << (8 * max(ret.size, 1))) - 1),) or (
                    binary
                    and self.void_left is not None
                    and self.ret_bits() & ((1 << (8 * max(ret.size, 1))) - 1)
                    == self.void_left & ((1 << (8 * max(ret.size, 1))) - 1)):
                # What a void callee left, or rax never set: a result no
                # caller reads (a compiler drops a static function's
                # result nobody uses, `closeUnixFile`), whatever the
                # prototype says.
                self.result = ("return", "unset")
            elif ret.kind == "p":
                self.result = ("return", self.norm(self.ret_bits() & MASK))
            else:
                v = self.ret_bits() & ((1 << (8 * max(ret.size, 1))) - 1)
                if ret.boolean:
                    v = int(v != 0)
                # (A 64-bit number that points to a string or the stack is
                # one: a function without a prototype, `int64_t`, returning
                # a string the recompiled code keeps in its own data.)
                n = self.norm(v) if ret.size == WORD else v
                self.result = ("return", n if not isinstance(n, int) else v)
        elif self.result is None:
            self.result = ("limit", None)
        # What it left in memory: the binary's data, the buffers, the heap.
        mem = []
        for a, data in self.writable:
            mem.append((a, bytes(uc.mem_read(a, len(data)))))
        mem.append((ARG_BASE, bytes(uc.mem_read(ARG_BASE, ARG_SIZE))))
        mem.append((HEAP_BASE, bytes(uc.mem_read(HEAP_BASE, 0x10000))))
        return self.result, list(self.calls), mem, set(self.freed)


# What compilers call or leave out as they like (`rep stosq` or memset):
# compared by what they leave in memory, not as calls.
MEM_FUNCS = {"memset", "memcpy", "memmove", "__memset_chk", "__memcpy_chk", "__memmove_chk",
             # (And what only reads memory, done for real here: a compiler
             # moves `strlen(p)` after another call, the result being the
             # same, AArch64 Lua's `luaL_addgsub`.)
             "strlen", "wcslen", "strcmp", "strncmp", "memcmp", "bcmp", "strchr", "memchr",
             "mempcpy", "__mempcpy_chk", "strcpy", "__strcpy_chk", "stpcpy", "__stpcpy_chk", "strncpy", "__strncpy_chk"}


# 32-bit ARM's run-time helpers (`Machine.aeabi`): what a compiler calls
# or does inline as it likes (a division by a constant), done for real.
AEABI = {"__aeabi_idiv", "__divsi3", "__aeabi_idivmod", "__modsi3", "__aeabi_uidiv", "__udivsi3",
         "__aeabi_uidivmod", "__umodsi3", "__aeabi_ldivmod", "__divdi3", "__moddi3", "__aeabi_uldivmod",
         "__udivdi3", "__umoddi3", "__aeabi_lmul", "__muldi3", "__aeabi_llsl", "__ashldi3", "__aeabi_llsr",
         "__lshrdi3", "__aeabi_lasr", "__ashrdi3", "__aeabi_d2lz", "__fixdfdi", "__aeabi_d2ulz", "__fixunsdfdi",
         "__aeabi_f2lz", "__fixsfdi", "__aeabi_f2ulz", "__fixunssfdi", "__aeabi_l2d", "__floatdidf",
         "__aeabi_ul2d", "__floatundidf", "__aeabi_l2f", "__floatdisf", "__aeabi_ul2f", "__floatundisf"}


# The functions giving errno's address (glibc, macOS, MSVC, bionic and
# newlib): done here (`Machine.libc`), and not compared as calls, as
# reading errno twice or once is the same.
ERRNO_FUNCS = {"__errno_location", "__error", "_errno", "__errno"}


def quiet(name):
    """A call compared by what it leaves (memory, a result), not as a
    call."""
    return name in MEM_FUNCS or name in AEABI or quad_helper(name) in QUAD or name.startswith("__aeabi_mem") or name in ERRNO_FUNCS \
        or name in CTYPE_FUNCS


def quiet_calls(calls):
    # (`free(NULL)` does nothing: a compiler that knows the pointer is
    # null leaves it out.)
    return [c for c in calls if not quiet(c[0]) and not (c[0] == "free" and c[1] == [0])]


# 32-bit ARM's run-time library (libgcc's division and soft float
# helpers, linked into the binary).
RUNTIME_A32 = re.compile(r"^__(aeabi_\w+|[a-z]+(sf|df|tf|si|di|ti)[234]?|(clz|ctz|ffs|popcount|parity|bswap)\w+)$")


# 32-bit x86's 64-bit arithmetic helpers (`Machine.x86_helper`), by name
# without underscores: libgcc's (cdecl) and MSVC's (`_alldiv`: the callee
# takes its 16 bytes off; `_allshl`: edx:eax by cl).
X86_HELPERS = {"divdi3", "udivdi3", "moddi3", "umoddi3", "muldi3", "alldiv", "aulldiv", "allrem", "aullrem",
               "allmul", "alldvrm", "aulldvrm", "allshl", "allshr", "aullshr",
               "ltod3", "ultod3", "dtol3", "dtoul3"}
# C library functions `Machine.libc` does, as 32-bit Windows binaries may
# name them (`_memcpy`).
# The x87 math helpers' stand-ins (`Machine.x87_thunk`), 32-bit x86 code
# ending in `ret`: by (the C function, where its arguments are). "x87":
# on the x87 stack as MSVC's `__CI` helpers take them (the first in
# st(1)); "stack": a cdecl call's doubles (the first at [esp+4]).
_FPREM = bytes.fromhex("d9f8 dfe0 9e 7af9 ddd9")     # fprem loop; fstp st(1)
_LD2 = bytes.fromhex("dd44240c dd442404")           # fld [esp+12]; fld [esp+4]: st0 the first
_LD2R = bytes.fromhex("dd442404 dd44240c")          # st0 the second, st1 the first
_LD1 = bytes.fromhex("dd442404")
_POW2 = bytes.fromhex("d9c0 d9fc dce9 d9c9 d9f0 d9e8 dec1 d9fd ddd9")  # fld st0; frndint; fsub st1, st0; fxch; f2xm1; fld1; faddp; fscale; fstp st1
_ROOT1 = bytes.fromhex("d9c0 d8c8 d9e8 dee1 d9fa")  # fld st0; fmul st0, st0; fld1; fsubrp; fsqrt
_EXP_INV = bytes.fromhex("d9ea dec9") + _POW2 + bytes.fromhex("d9e8 d8f1")  # exp(x); fld1; fdiv st0, st1: 1/e, e
_HALF = bytes.fromhex("d9e8 d8c0 def9")  # fld1; fadd st0, st0; fdivp st1, st0
X87_THUNKS = {
    ("fmod", "x87"): bytes.fromhex("d9c9") + _FPREM + b"\xc3",
    ("fmod", "stack"): _LD2 + _FPREM + b"\xc3",
    ("atan2", "x87"): bytes.fromhex("d9f3 c3"),
    ("atan2", "stack"): _LD2R + bytes.fromhex("d9f3 c3"),
    ("sin", "x87"): bytes.fromhex("d9fe c3"),
    ("sin", "stack"): _LD1 + bytes.fromhex("d9fe c3"),
    ("cos", "x87"): bytes.fromhex("d9ff c3"),
    ("cos", "stack"): _LD1 + bytes.fromhex("d9ff c3"),
    ("sqrt", "x87"): bytes.fromhex("d9fa c3"),
    ("sqrt", "stack"): _LD1 + bytes.fromhex("d9fa c3"),
    # (fptan pushes 1 after the tangent, unless out of its range, 2**63
    # and more: then it leaves the argument, and pushes nothing.)
    ("tan", "x87"): bytes.fromhex("d9f2 dfe0 f6c404 7502 ddd8 c3"),
    ("tan", "stack"): _LD1 + bytes.fromhex("d9f2 dfe0 f6c404 7502 ddd8 c3"),
    ("atan", "x87"): bytes.fromhex("d9e8 d9f3 c3"),
    ("atan", "stack"): _LD1 + bytes.fromhex("d9e8 d9f3 c3"),
    ("log", "x87"): bytes.fromhex("d9ed d9c9 d9f1 c3"),
    ("log", "stack"): _LD1 + bytes.fromhex("d9ed d9c9 d9f1 c3"),
    ("log10", "x87"): bytes.fromhex("d9ec d9c9 d9f1 c3"),
    ("log10", "stack"): _LD1 + bytes.fromhex("d9ec d9c9 d9f1 c3"),
    # (2 to the power of st0: its whole part by fscale, the rest by f2xm1.)
    ("exp", "x87"): bytes.fromhex("d9ea dec9") + _POW2 + b"\xc3",
    ("exp", "stack"): _LD1 + bytes.fromhex("d9ea dec9") + _POW2 + b"\xc3",
    ("pow", "x87"): bytes.fromhex("d9c9 d9f1") + _POW2 + b"\xc3",
    ("pow", "stack"): _LD2 + bytes.fromhex("d9f1") + _POW2 + b"\xc3",
    # (asin(x) = atan2(x, sqrt(1 - x * x)), acos(x) the other way round.)
    ("asin", "x87"): _ROOT1 + bytes.fromhex("d9f3 c3"),
    ("asin", "stack"): _LD1 + _ROOT1 + bytes.fromhex("d9f3 c3"),
    ("acos", "x87"): _ROOT1 + bytes.fromhex("d9c9 d9f3 c3"),
    ("acos", "stack"): _LD1 + _ROOT1 + bytes.fromhex("d9c9 d9f3 c3"),
    # (From e = exp(x) and 1/e: sinh (e - 1/e) / 2, cosh (e + 1/e) / 2,
    # tanh (e - 1/e) / (e + 1/e).)
    ("sinh", "x87"): _EXP_INV + bytes.fromhex("dee9") + _HALF + b"\xc3",
    ("sinh", "stack"): _LD1 + _EXP_INV + bytes.fromhex("dee9") + _HALF + b"\xc3",
    ("cosh", "x87"): _EXP_INV + bytes.fromhex("dec1") + _HALF + b"\xc3",
    ("cosh", "stack"): _LD1 + _EXP_INV + bytes.fromhex("dec1") + _HALF + b"\xc3",
    ("tanh", "x87"): _EXP_INV + bytes.fromhex("d9c1 d8e1 d9ca dec1 def9 c3"),
    ("tanh", "stack"): _LD1 + _EXP_INV + bytes.fromhex("d9c1 d8e1 d9ca dec1 def9 c3"),
}
# MSVC's SSE2 math functions (`__libm_sse2_sin_precise`: xmm0, and xmm1
# for a second, in; xmm0 out; change 457): the "stack" stand-in with its
# arguments put where it reads them, its result back in xmm0.
_SSE2_IN = bytes.fromhex("83ec14 f20f11442404 f20f114c240c")    # sub esp, 20; movsd [esp+4], xmm0; [esp+12], xmm1
_SSE2_OUT = bytes.fromhex("dd5c2404 f20f10442404 83c414 c3")     # fstp [esp+4]; movsd xmm0, [esp+4]; add esp, 20
for (_f, _how), _code in list(X87_THUNKS.items()):
    if _how == "stack":
        X87_THUNKS[(_f, "sse2")] = _SSE2_IN + _code[:-1] + _SSE2_OUT
# MSVC's x87 conversions to integers (change 656 decompiles them as the
# conversions): st(0) truncated and popped; `__ftol2` and `_ftol` give 64
# bits in edx:eax, `__ftoi2` (and `__ftol2_sse`, which jumps to it) 32 in
# eax. Stood in for on both sides, as the math helpers are: as stubs they
# had returned a made-up number, which decompiled code calling `__ftoi2()`
# for nothing had matched.
X87_THUNKS[("ftol", "conv")] = bytes.fromhex("83ec08 dd0c24 58 5a c3")    # sub esp, 8; fisttp qword [esp]; pop eax; pop edx
# (32 bits by SSE2's cvttsd2si, which gives 0x80000000 out of range as
# the processor's x87 does; the emulator's fisttp gave 0x7fffffff, x86
# SDL3's `RotatePad`.)
X87_THUNKS[("ftoi", "conv")] = bytes.fromhex("83ec08 dd1c24 f20f2c0424 83c408 c3")  # sub esp, 8; fstp qword [esp]; cvttsd2si eax, [esp]; add esp, 8
_FTOI2 = "83 3d ?? ?? ?? ?? 02 7c 08 83 ec 04 db 0c 24 58 c3"

# The C library's character classes in the "C" locale, as glibc gives
# them (little-endian bit values): `__ctype_b_loc()` points at a pointer to
# 384 shorts, indexed from -128; `__ctype_tolower_loc()` and
# `__ctype_toupper_loc()` at pointers to 384 ints. `isalpha(c)` and the
# rest give the bits glibc's own functions give. (Change 560: before, the
# binary's table read went through an unknown call's random pointer and
# faulted where the decompiled `isalpha(c)` returned a number.)
CTYPE_BITS = {"isupper": 0x100, "islower": 0x200, "isalpha": 0x400, "isdigit": 0x800, "isxdigit": 0x1000,
              "isspace": 0x2000, "isprint": 0x4000, "isgraph": 0x8000, "isblank": 0x1, "iscntrl": 0x2,
              "ispunct": 0x4, "isalnum": 0x8}
# (Quiet calls too: the binary reads the table where the C calls the
# function, and both give the same.)
CTYPE_FUNCS = set(CTYPE_BITS) | {"tolower", "toupper", "__ctype_b_loc", "__ctype_tolower_loc", "__ctype_toupper_loc"}
CTYPE_B, CTYPE_LOWER, CTYPE_UPPER = 0x2000, 0x3000, 0x3800   # tables' places in the thread's memory
CTYPE_SLOTS = 0x7100                                       # the three pointers the *_loc functions return


def ctype_class(c):
    """glibc's "C" locale bits for a byte (0..255; none above 127)."""
    if c >= 128:
        return 0
    ch = chr(c)
    bits = 0
    if ch.isupper(): bits |= 0x100 | 0x400 | 0x8
    if ch.islower(): bits |= 0x200 | 0x400 | 0x8
    if ch.isdigit(): bits |= 0x800 | 0x8
    if ch in "0123456789abcdefABCDEF": bits |= 0x1000
    if ch in " \t\n\v\f\r": bits |= 0x2000
    if 32 <= c < 127: bits |= 0x4000
    if 33 <= c < 127: bits |= 0x8000
    if ch in " \t": bits |= 0x1
    if c < 32 or c == 127: bits |= 0x2
    if 33 <= c < 127 and not ch.isalnum(): bits |= 0x4
    return bits


def ctype_tables():
    """The three tables' bytes, each from -128."""
    b = bytearray()
    lo = bytearray()
    up = bytearray()
    for i in range(-128, 256):
        c = i & 0xFF
        b += struct.pack("<H", ctype_class(c) if i >= 0 else 0)
        lo += struct.pack("<i", (ord(chr(c).lower()) if c < 128 else c) if i >= 0 else i)
        up += struct.pack("<i", (ord(chr(c).upper()) if c < 128 else c) if i >= 0 else i)
    return bytes(b), bytes(lo), bytes(up)


LIBC_NAMES = {"memcpy", "memmove", "memset", "strcpy", "strlen", "wcslen", "strcmp", "strncmp", "memcmp", "bcmp", "strchr", "memchr", "malloc", "calloc",
              "realloc", "free"}


def x32_slots(params, conv=None):
    """32-bit x86: where each argument is at a call, from esp after the
    call pushed its return address minus 4 (so the first stack argument
    is ("m", 0, size), the caller's view): fastcall's first two 32-bit
    integers in ecx and edx, thiscall's first in ecx ("x", register)."""
    regs = [X86.UC_X86_REG_ECX, X86.UC_X86_REG_EDX] if conv == "fastcall" else \
        [X86.UC_X86_REG_ECX] if conv == "thiscall" else []
    if conv and conv.startswith("regparm"):
        # (GCC's regparm(N): eax, edx, ecx.)
        regs = [X86.UC_X86_REG_EAX, X86.UC_X86_REG_EDX, X86.UC_X86_REG_ECX][:int(conv[7:])]
    out = []
    off = 0
    for p in params:
        if regs and p.kind != "f" and p.size <= 4:
            out.append(("x", regs.pop(0)))
            continue
        n = 8 if p.size == 8 else 4
        out.append(("m", off, p.size if p.kind == "f" else n))
        off += n
    return out


def printf_text(fmt, words, read_cstr):
    """`printf`'s text for a format and its arguments as 32-bit words on
    the stack (a double two of them), or None for what it doesn't know."""
    out = bytearray()
    i = 0
    w = list(words)

    def take(n):
        if len(w) < n:
            raise IndexError
        v = 0
        for j in range(n):
            v |= w.pop(0) << (32 * j)
        return v
    try:
        while i < len(fmt):
            c = fmt[i]
            if c != 0x25:
                out.append(c)
                i += 1
                continue
            m = re.match(rb"%([-+ #0]*)(\*|\d+)?(?:\.(\*|\d+))?(hh|h|ll|l|L|I64|I32|z|j|t)?([diouxXcspfFeEgGaA%])", fmt[i:])
            if not m:
                return None
            flags, width, prec, length, conv = m.groups()
            conv = conv.decode()
            i += m.end()
            if conv == "%":
                out += b"%"
                continue
            if width == b"*":
                width = str(take(1) & 0x7FFFFFFF).encode()
            if prec == b"*":
                prec = str(take(1) & 0x7FFFFFFF).encode()
            spec = "%" + flags.decode() + (width or b"").decode() + ("." + prec.decode() if prec is not None else "")
            wide = length in (b"ll", b"I64", b"L") and conv not in "fFeEgGaA"
            if conv in "di":
                v = take(2 if wide else 1)
                bits = 64 if wide else 32
                if length == b"h":
                    v, bits = v & 0xFFFF, 16
                elif length == b"hh":
                    v, bits = v & 0xFF, 8
                v = v - (1 << bits) if v >> (bits - 1) & 1 else v
                out += (spec + "d").__mod__(v).encode()
            elif conv in "ouxX":
                v = take(2 if wide else 1)
                if length == b"h":
                    v &= 0xFFFF
                elif length == b"hh":
                    v &= 0xFF
                out += (spec + ("d" if conv == "u" else conv)).__mod__(v).encode()
            elif conv == "c":
                out.append(take(1) & 0xFF)
            elif conv == "p":
                out += b"%08X" % take(1)
            elif conv == "s":
                s = read_cstr(take(1), 0x1000)
                s = b"(null)" if s is None else s
                if prec is not None:
                    s = s[:int(prec)]
                if width:
                    n = int(width)
                    s = s.ljust(n) if b"-" in flags else s.rjust(n)
                out += s
            else:
                f = struct.unpack("<d", struct.pack("<Q", take(2)))[0]
                if conv in "aA":
                    return None
                out += (spec + conv).__mod__(f).encode()
    except (IndexError, ValueError, OverflowError, TypeError):
        return None
    return bytes(out)


def to_x87(f):
    """A float as the x87's 80 bits: (mantissa, sign and exponent)."""
    import math
    if f == 0:
        return (0, 0x8000 if math.copysign(1, f) < 0 else 0)
    sign = 0x8000 if f < 0 else 0
    m, e = math.frexp(abs(f))
    return (int(m * (1 << 64)) & 0xFFFF_FFFF_FFFF_FFFF, sign | (e - 1 + 16383))


def from_x87(v):
    mant, se = v
    e = se & 0x7FFF
    if e == 0 and mant == 0:
        return -0.0 if se & 0x8000 else 0.0
    if e == 0x7FFF:
        return float("nan") if mant & 0x7FFF_FFFF_FFFF_FFFF else (float("-inf") if se & 0x8000 else float("inf"))
    try:
        f = mant * 2.0 ** (e - 16383 - 63)
    except OverflowError:
        f = float("inf")
    return -f if se & 0x8000 else f


def to_quad(f):
    """A float, a fraction or a whole number as AArch64's `long double`:
    128 bits, rounded to the nearest."""
    from fractions import Fraction
    import math
    if isinstance(f, float):
        if f != f:
            return 0x7FFF8 << 108
        if f in (float("inf"), float("-inf")) or f == 0:
            return (1 << 127 if math.copysign(1, f) < 0 else 0) | (0x7FFF << 112 if f else 0)
    f = Fraction(f)
    if f == 0:
        return 0
    sign, f = (1 << 127, -f) if f < 0 else (0, f)
    e = f.numerator.bit_length() - f.denominator.bit_length()
    if f < Fraction(2) ** e:
        e -= 1
    e = max(e, -16382)
    m = round(f / Fraction(2) ** (e - 112))     # (to the even one)
    if m >> 113:
        m, e = m >> 1, e + 1
    if e > 16383:
        return sign | 0x7FFF << 112
    return sign | (((e + 16383) << 112) + m - (1 << 112) if m >> 112 else m)


def from_quad(v):
    """What a `long double`'s bits are: a fraction, or a float where no
    fraction is it (an infinity, not a number, -0)."""
    from fractions import Fraction
    e, m, neg = v >> 112 & 0x7FFF, v & ((1 << 112) - 1), v >> 127 & 1
    if e == 0x7FFF:
        return float("nan") if m else float("-inf") if neg else float("inf")
    if e == 0 and m == 0:
        return -0.0 if neg else 0.0
    f = Fraction(m + (1 << 112 if e else 0)) * Fraction(2) ** (max(e, 1) - 16383 - 112)
    return -f if neg else f


def _quad_helpers():
    import math
    from fractions import Fraction
    exact = lambda x: isinstance(x, Fraction) or x == 0
    frac = lambda x: Fraction(x)
    near = lambda x: float(x) if not isinstance(x, Fraction) else -1.0 if x < 0 else 1.0

    def arith(exactly, otherwise):
        def op(a, b, _):
            x, y = from_quad(a), from_quad(b)
            if exact(x) and exact(y):
                z = exactly(frac(x), frac(y))
                if z:
                    return None, to_quad(z)
            # (A zero with its sign, an infinity, not a number: as
            # numbers of their kind give.)
            return None, to_quad(otherwise(near(x), near(y)) if z_kind(x, y) else 0.0)
        return op

    def z_kind(x, y):
        # (Two equal and opposite numbers: +0.)
        return not (isinstance(x, Fraction) and isinstance(y, Fraction))

    def over(x, y):
        if y == 0:
            return float("nan") if x == 0 or x != x else math.copysign(float("inf"), x) * math.copysign(1.0, y)
        return x / y

    def divide(a, b, _):
        x, y = from_quad(a), from_quad(b)
        if isinstance(x, Fraction) and isinstance(y, Fraction):
            return None, to_quad(x / y)
        return None, to_quad(over(near(x), near(y)))

    def order(unordered):
        def op(a, b, _):
            x, y = from_quad(a), from_quad(b)
            r = unordered if x != x or y != y else (x > y) - (x < y)
            return r & 0xFFFF_FFFF, None
        return op

    def narrow(code, size):
        # (Through the fraction: rounded once.)
        def op(a, _, __):
            x = from_quad(a)
            if isinstance(x, Fraction):
                x = shorter(x, size)
            return None, int.from_bytes(struct.pack(code, x), "little")
        return op

    def shorter(x, size):
        bits, low = (53, -1074) if size == 8 else (24, -149)
        e = max(abs(x).numerator.bit_length() - x.denominator.bit_length() - bits, low)
        if abs(x) / Fraction(2) ** e >= 1 << bits:
            e += 1
        m = round(x / Fraction(2) ** e)
        try:
            f = math.copysign(math.ldexp(m, e), -1 if x < 0 else 1)
            struct.pack("<f" if size == 4 else "<d", f)
            return f
        except OverflowError:
            return float("inf") if x > 0 else float("-inf")

    def to_int(bits, signed):
        lo, hi = (-(1 << bits - 1), (1 << bits - 1) - 1) if signed else (0, (1 << bits) - 1)

        def op(a, _, __):
            x = from_quad(a)
            n = (0 if x != x else hi if x > 0 else lo) if x in (float("inf"), float("-inf")) or x != x else int(x)
            return max(lo, min(hi, n)) & ((1 << bits) - 1), None
        return op

    def from_int(bits, signed):
        def op(_, __, x):
            x &= (1 << bits) - 1
            return None, to_quad(x - (1 << bits) if signed and x >> bits - 1 else x)
        return op

    wide = lambda code, n: lambda a, _, __: (None, to_quad(struct.unpack(code, (a & (1 << 8 * n) - 1).to_bytes(n, "little"))[0]))
    return {
        "__addtf3": arith(lambda x, y: x + y, lambda x, y: x + y),
        "__subtf3": arith(lambda x, y: x - y, lambda x, y: x - y),
        "__multf3": arith(lambda x, y: x * y, lambda x, y: x * y),
        "__divtf3": divide,
        "__negtf2": lambda a, _, __: (None, a ^ 1 << 127),
        "__eqtf2": order(1), "__netf2": order(1), "__lttf2": order(1), "__letf2": order(1), "__cmptf2": order(1),
        "__gttf2": order(-1), "__getf2": order(-1),
        "__unordtf2": lambda a, b, _: (int(from_quad(a) != from_quad(a) or from_quad(b) != from_quad(b)), None),
        "__extendsftf2": wide("<f", 4), "__extenddftf2": wide("<d", 8),
        "__trunctfsf2": narrow("<f", 4), "__trunctfdf2": narrow("<d", 8),
        "__floatsitf": from_int(32, True), "__floatunsitf": from_int(32, False),
        "__floatditf": from_int(64, True), "__floatunditf": from_int(64, False),
        "__fixtfsi": to_int(32, True), "__fixunstfsi": to_int(32, False),
        "__fixtfdi": to_int(64, True), "__fixunstfdi": to_int(64, False),
    }


QUAD = _quad_helpers()


def quad_helper(name):
    # (Zig's: `compiler_rt.addf3.__addtf3`.)
    return name.rsplit(".", 1)[-1] if name.startswith("compiler_rt.") else name


# 32-bit x86's 64-bit helpers in the binary (names without underscores).
RUNTIME_X32 = re.compile(r"^(u?(div|mod|divmod)di[34]|muldi3|(ash|lsh)[lr]di3|ashrdi3|all\w+|aull\w+|u?ltod3|dtou?l3)$")


def struct_bytes(c, pick):
    """A struct's bytes: each scalar from `pick(k, scalar)`, padding 0."""
    out = bytearray(c.size)
    for k, (o, f) in enumerate(c.fields):
        out[o:o + f.size] = (pick(k, f) & ((1 << (8 * f.size)) - 1)).to_bytes(f.size, "little")
    return bytes(out)


def scalar_bits(f, x):
    return struct.unpack("<Q", struct.pack("<d", x))[0] if f.size == 8 else struct.unpack("<I", struct.pack("<f", x))[0]


def made_struct(c, seed, trial):
    """What a stand-in gives of a struct: numbers, small floats, pointers
    to the arguments' buffers (or null), as its other results are."""
    def pick(k, f):
        v = zlib.crc32(repr((seed, k)).encode())
        if f.kind == "p":
            return 0 if trial % 2 == 0 else ARG_BASE + ARG_BUF * (v % ARG_BUFS) + 0x100
        if f.kind == "f":
            return scalar_bits(f, float(v % 1000) / 8)
        return v & 1 if f.boolean else v | zlib.crc32(repr((seed, k, "high")).encode()) << 32
    return struct_bytes(c, pick)


def piece(of, arg, at, size, kind="i", stack=False):
    p = CType(kind, size)
    p.of, p.arg, p.at, p.stack = of, arg, at, stack
    return p


def struct_pieces(c, arg, m, ints, floats):
    """How a struct is passed: (its pieces, the integer and the vector
    registers left after it); None: not known here."""
    if c.fields is None or c.size == 0:
        return None
    words = [(o, min(8, c.size - o)) for o in range(0, c.size, 8)]
    if m.x32:
        return [piece(c, arg, o, 4) for o in range(0, c.size, 4)], ints, floats
    if m.a32:
        if hfa(c):
            return [piece(c, arg, o, f.size, "f") for o, f in c.fields], ints, floats
        got = [piece(c, arg, o, 4) for o in range(0, c.size, 4)]
        # (Eight bytes in it aligned to eight: from an even register.)
        got[0].even = c.size % 8 == 0 and any(f.size == 8 and o % 8 == 0 for o, f in c.fields)
        return got, ints, floats
    if (m.win and c.size not in (1, 2, 4, 8) and not m.arm) or (m.arm and c.size > 16 and not hfa(c)) \
            or m.rv and c.size > 16:
        p = piece(c, arg, 0, 8, "p")
        p.points = True
        p.stack = ints < 1
        return [p], ints - 1, floats
    if m.arm:
        if hfa(c):
            n = len(c.fields)
            if n <= floats:
                return [piece(c, arg, o, f.size, "f") for o, f in c.fields], ints, floats - n
            return [piece(c, arg, o, n, "i", True) for o, n in words], ints, 0
        if len(words) <= ints:
            return [piece(c, arg, o, n) for o, n in words], ints - len(words), floats
        return [piece(c, arg, o, n, "i", True) for o, n in words], 0, floats
    if m.win:
        return [piece(c, arg, 0, c.size)], ints, floats
    if m.rv:
        # (One or two members, a floating point one among them: each in a
        # register of its kind. Others by words, the last of the registers
        # and the stack between them.)
        f = float_pair(c)
        nf = sum(t.kind == "f" for _, t in f)
        if f and nf <= floats and len(f) - nf <= ints:
            return [piece(c, arg, o, t.size, "f" if t.kind == "f" else "i") for o, t in f], ints - len(f) + nf, floats - nf
        out = []
        for o, n in words:
            out.append(piece(c, arg, o, n, "i", ints < 1))
            ints -= 1
        return out, max(ints, 0), floats
    kinds = eightbytes(c)
    if kinds and kinds.count("i") <= ints and kinds.count("f") <= floats:
        return ([piece(c, arg, o, n, k) for (o, n), k in zip(words, kinds)],
                ints - kinds.count("i"), floats - kinds.count("f"))
    return [piece(c, arg, o, n, "i", True) for o, n in words], ints, floats


def hfa(c):
    """AArch64's and 32-bit ARM's: up to four floating point members of
    one size and nothing else."""
    f = c.fields
    return bool(f) and len(f) <= 4 and all(t.kind == "f" and t.size == f[0][1].size for _, t in f) \
        and c.size == len(f) * f[0][1].size


def float_pair(c):
    """RISC-V: a struct's one or two members, a `float` or `double` among
    them, which go in registers of their kinds; else nothing."""
    f = c.fields or []
    return f if len(f) in (1, 2) and any(t.kind == "f" for _, t in f) else []


def eightbytes(c):
    """x86-64 System V: the kind of register each eight bytes of a struct
    go in (none: in memory)."""
    if c.size > 16 or any(o % t.size for o, t in c.fields):
        return []
    out = []
    for at in range(0, c.size, 8):
        inside = [t for o, t in c.fields if at <= o < at + 8]
        out.append("f" if inside and all(t.kind == "f" for t in inside) else "i")
    return out


def result_places(c, m):
    """Where a struct comes back: [(register, offset, bytes)], or "memory"
    (None: not known here)."""
    if c.fields is None or c.size == 0:
        return None
    if m.x32:
        if c.size in (1, 2, 4, 8):
            return [(r, o, min(4, c.size - o)) for r, o in ((X86.UC_X86_REG_EAX, 0), (X86.UC_X86_REG_EDX, 4)) if o < c.size]
        return "memory"
    if m.a32:
        if hfa(c):
            regs = A32_S if c.fields[0][1].size == 4 else A32_D
            return [(regs[k], o, f.size) for k, (o, f) in enumerate(c.fields)]
        return [(A32_INT[0], 0, c.size)] if c.size <= 4 else "memory"
    if m.arm:
        if hfa(c):
            return [(ARM_VEC[k], o, f.size) for k, (o, f) in enumerate(c.fields)]
        return [(ARM_INT[k], 8 * k, min(8, c.size - 8 * k)) for k in range((c.size + 7) // 8)] if c.size <= 16 else "memory"
    if m.win:
        return [(UC_X86_REG_RAX, 0, c.size)] if c.size in (1, 2, 4, 8) else "memory"
    if m.rv:
        if c.size > 16:
            return "memory"
        left = {"i": RV_INT[:2], "f": RV_FP[:2]}
        f = float_pair(c)
        if f:
            return [(left["f" if t.kind == "f" else "i"].pop(0), o, t.size) for o, t in f]
        return [(RV_INT[k], 8 * k, min(8, c.size - 8 * k)) for k in range((c.size + 7) // 8)]
    kinds = eightbytes(c)
    if not kinds:
        return "memory"
    left = {"i": [UC_X86_REG_RAX, UC_X86_REG_RDX], "f": [UC_X86_REG_XMM0, UC_X86_REG_XMM1]}
    return [(left[k].pop(0), 8 * i, min(8, c.size - 8 * i)) for i, k in enumerate(kinds)]


def flatten(ret, params, m):
    """A prototype with each struct passed by value as the registers and
    stack words the calling convention makes of it, and the hidden pointer
    of a struct returned in memory first; and where the result comes back
    (`result_places`). None: a struct whose members aren't known."""
    places = None
    out = []
    ints = 8 if m.arm or m.rv else 4 if m.win or m.a32 else 6
    floats = 8 if not m.a32 else 16
    if ret.kind == "a":
        places = result_places(ret, m)
        if places is None:
            return None
        if places == "memory":
            p = piece(ret, -1, 0, WORD, "p")
            p.x8 = m.arm
            out.append(p)
            if not m.arm:
                ints -= 1
    for k, p in enumerate(params):
        if p.kind == "a":
            got = struct_pieces(p, k, m, ints, floats)
            if got is None:
                return None
            out += got[0]
            ints, floats = got[1], got[2]
            continue
        if p.size == 10:
            out.append(p)
            continue
        q = copy.copy(p)
        if p.kind == "f":
            q.stack = floats < 1
            floats -= 1
        else:
            q.stack = ints < 1
            ints -= 1
        out.append(q)
    return out, places


def copy_with(c, fields):
    q = copy.copy(c)
    q.fields = fields
    return q


def field_values(m, c, data, at=0, size=None):
    """A struct's scalars in `data` (its bytes from `at` on), as they
    compare."""
    end = at + (len(data) if size is None else size)
    out = []
    for o, f in c.fields:
        # (Those that start before this piece or end after it, a packed
        # struct's: the bytes here.)
        a, b = max(o, at), min(o + f.size, end)
        if a < b:
            v = int.from_bytes(data[a - at:b - at], "little")
            whole = b - a == f.size
            out.append(int(v != 0) if whole and f.boolean else m.norm(v) if whole and f.size == WORD and f.kind != "f" else v)
    return tuple(out)


def same_result(a, b):
    """Two results the same: a struct's members one by one, one the
    binary never set as anything."""
    if a == b:
        return True
    if a[0] != "return" or b[0] != "return" or not isinstance(a[1], tuple) or not isinstance(b[1], tuple) \
            or not a[1] or a[1][0] != "struct" or b[1][:1] != ("struct",):
        return False
    return len(a[1]) == len(b[1]) and all(x == y or x == "unset" for x, y in zip(a[1], b[1]))


# Where the caller keeps structs passed by their address, and the one a
# function returns in memory (its bytes before: `UNSET`).
STRUCTS_AT = 0x3000
UNSET = 0xA5


def a32_slots(params):
    """32-bit ARM (AAPCS, hard float): where each argument goes, ("r",
    n), ("rr", n) (a 64-bit one: an even pair), ("s", n), ("d", n), or
    ("m", offset, size) (the stack, from sp)."""
    out = []
    ncrn = nsaa = 0
    free = [True] * 16      # s0-s15
    vfp_stack = False
    for k, p in enumerate(params):
        # (A struct's pieces, together: vector registers one after another
        # or none, integer ones and what is left on the stack only where
        # nothing is there yet.)
        if p.of is not None and not p.points and p.arg != -1:
            if k and params[k - 1].of is p.of and params[k - 1].arg == p.arg:
                continue
            all_of = [q for q in params[k:] if q.of is p.of and q.arg == p.arg]
            if p.kind == "f":
                n = p.size // 4
                want = n * len(all_of)
                i = None if vfp_stack else next((i for i in range(0, 17 - want, n) if all(free[i:i + want])), None)
                if i is None:
                    vfp_stack = True
                    nsaa = (nsaa + p.size - 1) & ~(p.size - 1)
                    out += [("m", nsaa + j * p.size, p.size) for j in range(len(all_of))]
                    nsaa += p.size * len(all_of)
                else:
                    free[i:i + want] = [False] * want
                    out += [("s", i + j) if n == 1 else ("d", i // 2 + j) for j in range(len(all_of))]
                continue
            if getattr(p, "even", False):
                ncrn += ncrn & 1
            if ncrn + len(all_of) > 4 and nsaa or ncrn >= 4:
                ncrn = 4
                if getattr(p, "even", False):
                    nsaa = (nsaa + 7) & ~7
            for _ in all_of:
                if ncrn < 4:
                    out.append(("r", ncrn))
                    ncrn += 1
                else:
                    out.append(("m", nsaa, 4))
                    nsaa += 4
            continue
        if p.kind == "f":
            slot = None
            if not vfp_stack:
                if p.size == 4:
                    i = next((i for i in range(16) if free[i]), None)
                    if i is not None:
                        free[i] = False
                        slot = ("s", i)
                else:
                    i = next((i for i in range(0, 16, 2) if free[i] and free[i + 1]), None)
                    if i is not None:
                        free[i] = free[i + 1] = False
                        slot = ("d", i // 2)
            if slot is None:
                vfp_stack = True
                nsaa = (nsaa + p.size - 1) & ~(p.size - 1)
                slot = ("m", nsaa, p.size)
                nsaa += p.size
            out.append(slot)
        elif p.size == 8:
            ncrn += ncrn & 1
            if ncrn <= 2:
                out.append(("rr", ncrn))
                ncrn += 2
            else:
                ncrn = 4
                nsaa = (nsaa + 7) & ~7
                out.append(("m", nsaa, 8))
                nsaa += 8
        elif ncrn < 4:
            out.append(("r", ncrn))
            ncrn += 1
        else:
            out.append(("m", nsaa, 4))
            nsaa += 4
    return out


FILL = 0x5a5a_5a5a_5a5a_5a5a


# Calls a compiler turns into one another (`printf("done\n")` is
# `puts("done")`, `fprintf(f, "x")` `fwrite("x", 1, 1, f)`): the same
# call, the recompiling compiler having done it where the binary's didn't
# (or the other way round).
SAME_CALLS = [{"printf", "puts", "putchar"}, {"fprintf", "fputs", "fwrite", "fputc", "putc"}]


# The struct a function returns through memory: where, and its size.
RETURNED = (0, 0)


def same_call(x, y):
    """Two recorded calls the same: an argument the binary never set
    (still the value every register starts with: a parameter the callee's
    declaration has and a clone of it, `findfile.constprop.0`, doesn't
    take) counting as the same as anything."""
    if x == y:
        return True
    if x is not None and y is not None and x[0] != y[0] and any(x[0] in g and y[0] in g for g in SAME_CALLS):
        return True
    if x is None or y is None or x[0] != y[0] or not isinstance(x[1], list) or not isinstance(y[1], list):
        return False
    # (The place of the struct the function returns through memory, which
    # the binary has a callee fill or read: a variable's in the C, which
    # returns a copy. Change 1016, `DIFFTEST_RETURNED_AS_MEMORY`.)
    # (What nothing set in it, read and passed on, is anything too: the
    # constructor that would set it is a stand-in, yaml-cpp's
    # `RegEx ret(REGEX_NOT); ret.m_params.push_back(ex);`. Change 1078.)
    at, n = RETURNED
    unset = (int.from_bytes(bytes([UNSET]) * WORD, "little"),) if not os.environ.get("DIFFTEST_UNSET_PASSED") else ()

    def same(u, v):
        if u == v:
            return True
        if isinstance(u, tuple) and isinstance(v, tuple):
            return len(u) == len(v) and all(p == q or p in unset for p, q in zip(u, v))
        return isinstance(u, int) and (
            u in (FILL, FILL & 0xFFFF_FFFF) or u in unset or v == "stack" and at <= u < at + n)

    return len(x[1]) == len(y[1]) and all(same(u, v) for u, v in zip(x[1], y[1]))


def same_calls(a, b):
    return len(a) == len(b) and all(same_call(x, y) for x, y in zip(a, b))


def returned_alike(at, size, was, x, y, base):
    """A word of a struct returned through memory (`x`
    the binary's, `y` the C's, which returns a copy of a variable): the
    bytes the binary left as they `was` aren't set, and what it points to
    inside itself (a short `std::string`'s text) is inside the variable.
    Change 1016, `DIFFTEST_RETURNED_AS_MEMORY`: compared as any memory."""
    if all(p == q or p == w for p, q, w in zip(x, y, was)):
        return True
    vx, vy = (int.from_bytes(v, "little") for v in (x, y))
    if not (at <= vx <= at + size and STACK_TOP - 0x100000 <= vy < STACK_TOP):
        return False
    base.add(vy - (vx - at))
    return len(base) == 1


def memory_diff(m, a, b, freed=(), returned=None, ended=False):
    """The first word that differs between two memories (after the same
    run), pointers to the same string counting as the same; not in what
    was freed (from the pointer to the end of its page)."""
    gone = [(p, (p | 0xFFF) + 1) for p in freed]
    base = set()
    for (addr, x), (_, y) in zip(a, b):
        if x == y:
            continue
        for i in range(0, len(x) - WORD + 1, WORD):
            if any(lo <= addr + i < hi for lo, hi in gone):
                continue
            if x[i:i + WORD] != y[i:i + WORD]:
                if returned and returned[0] <= addr + i < returned[0] + returned[1]:
                    # (Not come to the copy, after a call that doesn't
                    # return: what it held so far.)
                    if ended:
                        continue
                    o = addr + i - ARG_BASE
                    if returned_alike(*returned, m.arg_mem[o:o + WORD], x[i:i + WORD], y[i:i + WORD], base):
                        continue
                vx, vy = struct.unpack("<QQ" if WORD == 8 else "<II", x[i:i + WORD] + y[i:i + WORD])
                if m.norm(vx) == m.norm(vy) and not isinstance(m.norm(vx), int):
                    continue
                return addr + i, vx, vy
    return None


def bools_made(unit, params, inputs, memory):
    """The buffers (`memory`) with 0 or 1 in each `bool` the arguments lead
    to, by their types and their members': None, if they all are. No program
    puts another value there, and a compiler counts on it: the binary tests
    one bit of it, the recompiled code the byte (RE2's
    `Prog::SearchDFA`)."""
    if not unit.partly:
        unit = copy.copy(unit)
        unit.partly, unit.layouts = True, {}
    new = bytearray(memory)
    todo = [(a, p.to, 0) for a, p in zip(inputs, params) if p.kind == "p" and p.to and isinstance(a, int)]
    seen = set()
    while todo:
        a, to, depth = todo.pop()
        o = a - ARG_BASE
        t = unit.ctype(to)
        if (a, to) in seen or not 0 <= o < len(new) - max(t.size, 1):
            continue
        seen.add((a, to))
        for at, f in t.fields or [(0, t)]:
            if f.boolean:
                new[o + at] &= 1
            elif f.kind == "p" and f.to and depth < 3:
                todo.append((int.from_bytes(new[o + at:o + at + WORD], "little"), f.to, depth + 1))
    return bytes(new) if new != memory else None


def inputs_for(params, rng, trial, structs=None, first=0):
    """One set of arguments: the first runs with simple values. `first`:
    the number of the first, by which a pointer has a buffer of its own (a
    struct's members had the first arguments', the place of the result
    among them: change 1016)."""
    out = []
    given = {}
    for k, p in enumerate(params):
        if p.of is not None:
            # (A struct made once, its members as arguments of their own;
            # each piece its bytes.)
            at = STACK_TOP - STRUCTS_AT + 0x100 * (p.arg + 1)
            if p.arg == -1:
                structs.append((at, bytes([UNSET]) * p.of.size))
                out.append(at)
                continue
            if p.arg not in given:
                values = inputs_for([f for _, f in p.of.fields], rng, trial, None, k)
                given[p.arg] = struct_bytes(p.of, lambda i, _, v=values: v[i])
            if p.points:
                structs.append((at, given[p.arg]))
                out.append(at)
            else:
                out.append(int.from_bytes(given[p.arg][p.at:p.at + p.size], "little"))
            continue
        if p.kind == "p":
            out.append(ARG_BASE + ARG_BUF * ((first + k) % ARG_BUFS) + 0x100)
        elif p.kind == "f":
            x = [0.0, 1.0, -2.5, 3.75e10][trial] if trial < 4 else rng.uniform(-1e6, 1e6)
            if p.size == 10:
                m, e = to_x87(x)
                out.append(m | e << 64)
                continue
            if p.size == 16:
                out.append(to_quad(x))
                continue
            bits = struct.unpack("<Q", struct.pack("<d", x))[0] if p.size == 8 else \
                struct.unpack("<I", struct.pack("<f", x))[0]
            out.append(bits)
        else:
            simple = [0, 1, 2, 7, 0xFF, 0x7FFFFFFF, 0xFFFFFFFF, 0x1000]
            v = simple[(trial + k) % len(simple)] if trial < 3 else rng.choice(
                [rng.randrange(0, 16), rng.randrange(0, 1 << 16), rng.getrandbits(8 * p.size), (1 << (8 * p.size)) - 1])
            if p.unsigned_enum:
                v &= 0x7FFF_FFFF
            # (A `bool` is 0 or 1: the compiler counts on it.)
            out.append(int(v != 0) if p.boolean else v & ((1 << (8 * p.size)) - 1))
    return out


_ARG_MEMORY = {}


# How many of the buffers' words point to another buffer, by trial: a
# third (the random bytes and zeros take the code down its error paths),
# then most and nearly all (structs of pointers followed deeper: a third
# made most runs of code that follows pointers fault on both sides).
DENSITY = [0.3, 0.7, 0.95]


def arg_memory_for(seed, trial):
    """The buffers of one run (the same for every function: made once)."""
    k = (seed, trial)
    if k not in _ARG_MEMORY:
        _ARG_MEMORY[k] = arg_memory(random.Random(seed * 1000 + trial), DENSITY[trial % len(DENSITY)])
    return _ARG_MEMORY[k]


def arg_memory(rng, density=0.3):
    """The buffers: random bytes, a share of the words (`density`)
    pointers to (the middle of) another buffer, some zeros and small
    numbers."""
    b = bytearray(rng.randbytes(ARG_SIZE))
    rest = 1.0 - density
    w = "<Q" if WORD == 8 else "<I"
    for i in range(0, len(b), WORD):
        r = rng.random()
        if r < density:
            struct.pack_into(w, b, i, ARG_BASE + ARG_BUF * rng.randrange(ARG_BUFS) + 0x100)
        elif r < density + rest * 0.3:
            struct.pack_into(w, b, i, 0)
        elif r < density + rest * 0.45:
            struct.pack_into(w, b, i, rng.randrange(0, 64))
    return bytes(b)


# The C runtime's own (startup and teardown): not the program's.
CRT = {"_init", "_fini", "_start", "deregister_tm_clones", "register_tm_clones", "__do_global_dtors_aux",
       "frame_dummy", "__libc_csu_init", "__libc_csu_fini"}


def fault_kind(x):
    """Where a fault was: in the arguments' buffers, the heap, the stack,
    near null, or elsewhere (a garbage pointer)."""
    if not isinstance(x, int):
        return "at " + str(x)[:20]
    if x < 0x10000:
        return "near null"
    if ARG_BASE <= x < ARG_BASE + ARG_SIZE + 0x10000:
        return "past the argument buffers"
    if HEAP_BASE <= x < HEAP_BASE + 0x20000:
        return "in the heap"
    if STACK_TOP - 0x20000 <= x <= STACK_TOP + 0x1000:
        return "on the stack"
    return "elsewhere"


def scans_no_bit(m, f, run_at, inputs, params, ret, conv):
    """Does the binary's function run a `bsr` or `bsf` of a register that is
    0, with nothing testing for that after it (`je`, `jne`, `cmove`,
    `cmovne` in the next bytes)? The binary run again, looked at one
    instruction at a time: only where the two differ.
    DIFFTEST_BIT_SCAN_COMPARED: never, as before."""
    if not m.x86 or os.environ.get("DIFFTEST_BIT_SCAN_COMPARED"):
        return False
    start, size = m.image.base + f["address"], f.get("size") or 0
    code = bytes(m.uc.mem_read(start, size)) if size else b""
    if not re.search(rb"\x0f[\xbc\xbd]", code):
        return False
    regs = X86_NUMBERED[32 if m.x32 else 64]
    found = []

    def look(uc, at, n, _):
        c = code[at - start:at - start + n]
        i = rex = 0
        while i < len(c) and c[i] == 0x66:
            i += 1
        if i < len(c) and not m.x32 and 0x40 <= c[i] <= 0x4F:
            rex, i = c[i], i + 1
        if c[i:i + 2] not in (b"\x0f\xbc", b"\x0f\xbd") or i + 2 >= len(c) or c[i + 2] < 0xC0:
            return
        v = uc.reg_read(regs[(c[i + 2] & 7) | (rex & 1) << 3])
        if v & (MASK if rex & 8 else 0xFFFF_FFFF):
            return
        after = code[at - start + n:at - start + n + 12]
        if not re.search(rb"[\x74\x75]|\x0f[\x44\x45\x84\x85]", after):
            found.append(at)

    h = m.uc.hook_add(UC_HOOK_CODE, look, begin=start, end=start + size - 1)
    m.uc.ctl_flush_tb()
    try:
        m.run(run_at, inputs, params, ret, conv, binary=True)
    finally:
        m.uc.hook_del(h)
        m.uc.ctl_flush_tb()
    return bool(found)


def runs_off_the_end(m, f, run_at, inputs, params, ret, conv):
    """Does the binary's function go on into the padding after it? There
    a `switch` leads for the values its source says can't be (clang's
    `default: __builtin_unreachable()`, Lua's `propagatemark` given a type
    no object has), and it does whatever the next code does. The binary
    run again: only where the two differ. Change 976,
    DIFFTEST_OFF_THE_END_COMPARED: never, as before."""
    size = f.get("size") or 0
    end = m.image.base + f["address"] + size
    if not size or os.environ.get("DIFFTEST_OFF_THE_END_COMPARED"):
        return False
    found = []
    h = m.uc.hook_add(UC_HOOK_CODE, lambda uc, at, n, _: found.append(at), begin=end, end=end + 15)
    m.uc.ctl_flush_tb()
    # (Another function's start is a call made by jumping there.)
    others = set(m.starts)
    try:
        m.run(run_at, inputs, params, ret, conv, binary=True)
    finally:
        m.uc.hook_del(h)
        m.uc.ctl_flush_tb()
    return bool(found) and found[0] not in others


def test_function(m, man_dir, f, symbols, trials, seed):
    """Run one function both ways: (verdict, details)."""
    global RETURNED
    # Kept as assembly (kire's `export-c --asm`: the C would hold an
    # instruction it doesn't translate): counted apart, not run (the
    # assembly is the binary's own code). DIFFTEST_ASM_RUN runs its C.
    if f.get("asm") and not os.environ.get("DIFFTEST_ASM_RUN"):
        return "asm", "kept as assembly"
    if f["name"] in CRT:
        return "skipped", "the C runtime's"
    if f["name"].endswith(".cold") or ".cold." in f["name"]:
        return "skipped", "a part of another function (.cold)"
    if m.x32 and RUNTIME_X32.match(f["name"].lstrip("_").split("@")[0]):
        # (libgcc's and MSVC's 64-bit helpers in the binary: their C is
        # `a / b`, which the compiler makes a call of the helper itself.)
        return "skipped", "the run-time's 64-bit helper"
    if m.x32 and re.match(r"_*libm_sse2_\w+$", f["name"]):
        # (MSVC's SSE2 math functions: their arguments in xmm0 and xmm1,
        # which no C function takes; change 457.)
        return "skipped", "the run-time's SSE2 math function"
    if m.a32 and RUNTIME_A32.match(f["name"]):
        # (Hand-written, in the run-time's own convention: floating
        # point in integer registers, results in several.)
        return "skipped", "the run-time's (its own convention)"
    obj = os.path.join(man_dir, f["object"])
    src = open(os.path.join(man_dir, f["source"]), encoding="utf-8", errors="replace").read()
    unit = Unit(src)
    # (AArch64: the hidden pointer is in x8, not the first argument's
    # register, and doesn't come back: change 1016, the same switch.)
    if m.arm and not os.environ.get("DIFFTEST_RETURNED_AS_MEMORY"):
        for n in unit.in_memory:
            r, ps = unit.protos[n]
            if ps:
                ps[0].x8 = True
            if n == f["cname"]:
                unit.protos[n] = (CType("v", 0), ps)
    proto = unit.protos.get(f["cname"])
    if proto is None:
        return "skipped", "no prototype in its C"
    ret, params = proto
    m.vectors = 0
    if params is None:
        # (Where the C says `va_start`: with three numbers and two doubles
        # after the named ones; on Windows and 32-bit x86 four numbers.
        # Change 1052.)
        named = unit.named.get(f["cname"])
        if named is None or not re.search(r"^\s+va_start\(", src, re.M) or m.a32 or os.environ.get("DIFFTEST_VARIADIC_SKIPPED"):
            return "skipped", "variadic"
        m.vectors = 2
        params = named + [CType("i", 4 if m.x32 else 8) for _ in range(4)] if m.win or m.x32 else named + [CType("i", 8), CType("f", 8), CType("i", 8), CType("i", 8), CType("f", 8)]
    if any(p.kind == "a" for p in params) or ret.kind == "a":
        flat = None if os.environ.get("DIFFTEST_STRUCTS_SKIPPED") else flatten(ret, params, m)
        if flat is None:
            return "skipped", "a struct passed or returned by value"
        params = flat[0]
        # (A struct bigger than its place among them.)
        if any(p.of is not None and p.of.size > 0x100 and (p.points or p.arg == -1) for p in params):
            return "skipped", "a struct passed or returned by value"
    try:
        placer = PlacedCOFF if m.win else Placed
        placed = placer(obj, f["cname"], OBJ_BASE, symbols, m.image, None)
    except (ValueError, KeyError) as e:
        return "skipped", f"can't place its object file: {e}"
    if placed.entry is None:
        return "skipped", "its object file doesn't define it"
    if len(placed.data) > OBJ_SIZE:
        return "skipped", "too big"
    # (`void abort(void) { abort(); }`: a jump to the import of its own
    # name, which C has no way to say: this calls itself. Change 970.)
    jumps_to = m.import_jumped_to(m.image.base + f["address"]) if m.x86 else None
    if jumps_to and jumps_to.lstrip("_") == f["name"].lstrip("_").split("@")[0]:
        return "skipped", "a jump to the import of its own name"
    m.placed = placed
    m.protos = {n: p for n, p in unit.protos.items()}
    m.places = {}
    if not os.environ.get("DIFFTEST_STRUCTS_SKIPPED"):
        for n, (r, ps) in unit.protos.items():
            if r.kind == "a" or any(p.kind == "a" for p in ps or []):
                flat = flatten(r, ps or [], m)
                if flat is not None:
                    m.protos[n] = (r, None if ps is None else flat[0])
                    m.places[n] = flat[1]
    m.in_memory = dict(unit.in_memory)
    # (A class of up to 16 bytes with a destructor, 7-Zip's `AString`:
    # through x8 in the binary; the C, which has no way to say so, returns
    # it in registers. Each side as it does. Change 1031.)
    m.by_x8 = {n for n in unit.said_in_memory if m.arm and m.places.get(n) not in (None, "memory")}
    m.own_x8 = f["cname"] in m.by_x8
    m.own_size = ret.size
    m.conv = unit.conv
    m.noreturn = unit.noreturn
    conv = unit.conv.get(f["cname"])
    orig = m.image.base + f["address"]
    # (32-bit ARM: a Thumb function is run, and pointed to, with the low
    # bit set.)
    run_at = orig | 1 if orig in m.image.thumb else orig
    m.orig = run_at
    # The function itself runs: no stand-in at its start. (New code where
    # other code was: the emulator's translations of it dropped.)
    if orig in m.saved:
        m.uc.mem_write(orig, m.saved[orig])
    # (32-bit MSVC: its `__try` blocks' handlers and `__finally` code,
    # which it calls itself and the decompiled C has in place, run as
    # part of it, not as other functions' stand-ins. Change 468;
    # DIFFTEST_FRAME_HELPERS_TRAPPED: as before.)
    # (A start a few bytes on, too: the `__finally` code the function
    # calls can start after its handler's first instruction.)
    hs = seh4_handlers(m, orig) if m.x32 else []
    own = [a for a in m.saved if any(h <= a < h + 8 for h in hs) and a != orig]
    for a in own:
        m.uc.mem_write(a, m.saved[a])
    m.uc.mem_write(OBJ_BASE, bytes(placed.data))
    # (What the last function's bigger object left after it: zeros, as
    # for the first function.)
    left = getattr(m, "placed_len", 0) - len(placed.data)
    if left > 0:
        m.uc.mem_write(OBJ_BASE + len(placed.data), bytes(left))
    m.placed_len = max(getattr(m, "placed_len", 0), len(placed.data))
    m.uc.ctl_flush_tb()
    rng = random.Random(seed ^ f["address"])
    agreed = ran = 0
    first = None
    # Why runs gave no verdict: (binary's end, recompiled's end) kinds.
    why = {}
    try:
        # A run that differed is run again with 0 or 1 in each `bool`
        # (`bools_made`), and stands if it then differs too or has no
        # verdict (`held`: what differed). Change 1074,
        # DIFFTEST_BOOLS_ANY.
        todo = [(t, None, None) for t in reversed(range(trials))]
        held = None
        while todo or held:
            if held and not (todo and todo[-1][1]):
                ran += 1
                first = first or held
                held = None
                continue
            t, inputs, made = todo.pop()
            again = inputs is not None
            m.trial = t
            m.arg_mem = made or arg_memory_for(seed, t)
            if not again:
                m.structs = []
                inputs = inputs_for(params, rng, t, m.structs)
            # (ARM64 Windows: a funclet finds its function's variables
            # through registers, `x26 + 0x1978`, which its C works out from
            # its second argument: that one such that the first of them
            # points into a buffer. Change 1063.)
            m.frame = f.get("frame") or []
            if m.frame:
                at = ARG_BASE + ARG_BUF * (t % ARG_BUFS) + 0x100 - m.frame[0][1]
                if len(inputs) > 1:
                    inputs[1] = at
                m.frame = [(r, at + off) for r, off in m.frame]
            n = unit.in_memory.get(f["cname"])
            RETURNED = (inputs[0], n) if n and not os.environ.get("DIFFTEST_RETURNED_AS_MEMORY") else (0, 0)
            a = m.run(run_at, inputs, params, ret, conv, binary=True)
            a_pops_unknown = m.pops_unknown
            b = m.run(placed.entry, inputs, params, ret, conv)
            ends = (a[0][0], b[0][0])
            # Runs that didn't finish, or faulted on both sides (garbage
            # pointers read in another order): no verdict.
            # (The stack protector firing: the binary wrote past a buffer
            # on these inputs, which the decompiled code doesn't check.)
            chk = ("noreturn", "__stack_chk_fail")
            # Both faulting at the same place after the same calls: the
            # recompiled code did what the binary did up to there (a
            # garbage pointer followed the same way); compared as a run.
            same_fault = ends == ("fault", "fault") and a[0] == b[0] and same_calls(quiet_calls(a[1]), quiet_calls(b[1]))
            # The binary faulting where the recompiled code went on, after
            # the same calls: a read whose value nothing used, which C lets
            # a compiler leave out or move after a test (`isDupColumn`
            # reading `pPk->aiColumn[iCol]` before `nKey > 0`); no verdict.
            qa, qb = quiet_calls(a[1]), quiet_calls(b[1])
            unread = (ends[0] == "fault" and ends[1] != "fault" and len(qb) >= len(qa)
                      and same_calls(qa, qb[:len(qa)]))
            if unread:
                why["fault/" + ends[1]] = why.get("fault/" + ends[1], 0) + 1
                continue
            # The binary faulting after a call to code that isn't there,
            # its arguments taken off by the callee (32-bit x86's
            # thiscall), which the stand-in can't do: its stack wasn't the
            # binary's after; no verdict (MSVC tinyxml2's
            # `XMLPrinter::PrintString`, its `Write` through a garbage
            # vtable). DIFFTEST_UNKNOWN_POPS_TRUSTED: compared as before.
            if a_pops_unknown and ends[0] == "fault" and ends[1] != "fault":
                why["fault after unknown code/" + ends[1]] = why.get("fault after unknown code/" + ends[1], 0) + 1
                continue
            # The binary dividing by zero where the recompiled code went on,
            # after the same calls: C leaves that undefined, and a compiler
            # may move the division to where it is used (SDL3's blits:
            # `incy = (src_h << 16) / dst_h` before a loop that doesn't run
            # when `dst_h` is 0, which MSVC put in the loop); no verdict.
            if (a[0] == ("trap", "divide") and ends[1] != "trap" and len(qb) >= len(qa)
                    and same_calls(qa, qb[:len(qa)])):
                why["divide by zero/" + ends[1]] = why.get("divide by zero/" + ends[1], 0) + 1
                continue
            if not same_fault and ("limit" in ends or "error" in ends or ends == ("fault", "fault") or chk in (a[0], b[0])):
                k = "stack protector" if chk in (a[0], b[0]) else "/".join(ends)
                if "fault" in ends and ends == ("fault", "fault"):
                    # Where: an address of the arguments' buffers, the
                    # image, the stack, or other (a garbage pointer).
                    k += " " + fault_kind(a[0][1])
                why[k] = why.get(k, 0) + 1
                continue
            ran += 1
            diff = None
            alike = same_calls(quiet_calls(a[1]), quiet_calls(b[1]))
            # (A result that differs after calls that do: the first of
            # those, which says more.)
            if not same_result(a[0], b[0]) and a[0] != ("return", "unset") and (alike or ends != ("return", "return")):
                diff = f"result: binary {fmt(a[0])}, recompiled {fmt(b[0])}"
            elif not alike:
                qa, qb = quiet_calls(a[1]), quiet_calls(b[1])
                k = next((i for i, (x, y) in enumerate(zip(qa, qb)) if not same_call(x, y)), min(len(qa), len(qb)))
                ca = qa[k] if k < len(qa) else None
                cb = qb[k] if k < len(qb) else None
                diff = f"call {k + 1}: binary {fmt(ca)}, recompiled {fmt(cb)}"
            elif not same_fault:
                # (Up to a fault, the memory written isn't compared: a store
                # before the faulting load in one and after it in the other
                # is the same code, the order free where they don't overlap.)
                d = memory_diff(m, a[2], b[2], a[3] | b[3], RETURNED[1] and RETURNED, ends == ("noreturn", "noreturn"))
                if d:
                    where = d[0] - m.image.base if d[0] < OBJ_BASE else d[0]
                    diff = f"memory at {where:#x}: binary {d[1]:#x}, recompiled {d[2]:#x}"
            # (`bsr` or `bsf` of 0 leaves its result as it was, which C has
            # as undefined, `__builtin_clz(0)`: gdtoa's `__b2d_D2A` given a
            # number of all zeros; no verdict. Change 970.)
            if diff is not None and scans_no_bit(m, f, run_at, inputs, params, ret, conv):
                ran -= 1
                why["a bit scan of 0"] = why.get("a bit scan of 0", 0) + 1
                continue
            if diff is not None and runs_off_the_end(m, f, run_at, inputs, params, ret, conv):
                ran -= 1
                why["off the function's end"] = why.get("off the function's end", 0) + 1
                continue
            if diff is not None and not again and not os.environ.get("DIFFTEST_BOOLS_ANY"):
                made = bools_made(unit, params, inputs, m.arg_mem)
                if made:
                    ran -= 1
                    todo.append((t, inputs, made))
                    held = (f"run {t + 1} (arguments {', '.join(hex(x) if isinstance(x, int) else str(x) for x in inputs)}): "
                            f"{diff}")
                    continue
            if again:
                # (Differs still: as it was said first.)
                if diff is None:
                    held = None
                    agreed += 1
                else:
                    ran -= 1
                continue
            if diff is None:
                agreed += 1
            elif first is None:
                first = f"run {t + 1} (arguments {', '.join(hex(x) if isinstance(x, int) else str(x) for x in inputs)}): {diff}"
    finally:
        if orig in m.saved:
            m.uc.mem_write(orig, m.trap[:len(m.saved[orig])])
        for a in own:
            m.uc.mem_write(a, m.trap[:len(m.saved[a])])
        m.uc.ctl_flush_tb()
        m.placed = None
    if ran == 0:
        kinds = ", ".join(f"{k} {n}" for k, n in sorted(why.items(), key=lambda x: -x[1]))
        return "inconclusive", f"no run finished on both sides ({kinds})"
    if first:
        return "differs", first
    return "agrees", f"{agreed} runs"


def fmt(x):
    if isinstance(x, tuple):
        return "(" + ", ".join(fmt(y) for y in x) + ")"
    if isinstance(x, list):
        return "[" + ", ".join(fmt(y) for y in x) + "]"
    if isinstance(x, int):
        return hex(x)
    return repr(x)


def setup(man):
    """The machine for the manifest's binary (and where the recompiled
    code and the stubs go): in the main process and in each worker."""
    global OBJ_BASE, STUB_BASE, SENTINEL, IMAGE_BASE, TLS_BASE, STACK_TOP, ARG_BASE, HEAP_BASE, WORD, MASK
    global OBJ_SIZE, STUBS_SIZE, LONG_DOUBLE
    arm = man["arch"] == "aarch64" and man["format"].startswith(("elf", "pei-aarch64"))
    a32 = man["arch"] == "arm" and man["format"].startswith("elf32-little")
    x32 = man["arch"] == "x86" and man["format"] in ("pei-i386", "elf32-i386")
    rv = man["arch"] == "riscv64" and man["format"].startswith("elf64")
    if not rv and not arm and not a32 and not x32 and (man["arch"] != "x86_64"
                                            or not man["format"].startswith(("elf", "pei-x86-64"))):
        sys.exit(f"{man['binary']}: {man['format']} {man['arch']}: only x86-64 and 32-bit x86 ELF and PE, "
                 "AArch64 ELF and PE, 32-bit ARM and 64-bit RISC-V ELF, for now")
    if man["arch"] == "x86_64" and man["format"].startswith("elf"):
        LONG_DOUBLE = 10
    if arm and man["format"].startswith("elf"):
        LONG_DOUBLE = 16
    if a32 or x32 and man["format"].startswith("elf"):
        # A 32-bit address space: everything below 4 GB, the recompiled
        # code and the stubs within a Thumb `bl`'s reach (16 MB) of the
        # binary.
        WORD, MASK = 4, 0xFFFF_FFFF
        INT_SIZES.update({n: 4 for n in ("long", "long int", "unsigned long", "long unsigned int", "size_t",
                                         "ssize_t", "intptr_t", "uintptr_t", "ptrdiff_t", "off_t")})
        IMAGE_BASE = 0x1000_0000
        TLS_BASE, STACK_TOP = 0xE000_0000, 0xD000_0000
        ARG_BASE, HEAP_BASE = 0x6000_0000, 0x6100_0000
        e = ELFFile(open(man["binary"], "rb"))
        base = IMAGE_BASE if e["e_type"] == "ET_DYN" else 0
        top = max(seg["p_vaddr"] + seg["p_memsz"] for seg in e.iter_segments() if seg["p_type"] == "PT_LOAD")
        OBJ_SIZE = STUBS_SIZE = 0x40_0000
        OBJ_BASE = align(base + top + 0x10_0000, 0x10_0000)
        STUB_BASE = OBJ_BASE + OBJ_SIZE
        SENTINEL = STUB_BASE + STUBS_SIZE - 0x1_0000
    if (arm or rv) and man["format"].startswith("elf"):
        # The recompiled code and the stubs within a branch's reach (128
        # MB) of the binary.
        e = ELFFile(open(man["binary"], "rb"))
        base = IMAGE_BASE if e["e_type"] == "ET_DYN" else 0
        top = max(seg["p_vaddr"] + seg["p_memsz"] for seg in e.iter_segments() if seg["p_type"] == "PT_LOAD")
        OBJ_BASE = align(base + top + 0x100_0000, 0x100_0000)
        STUB_BASE = OBJ_BASE + 0x200_0000
        SENTINEL = STUB_BASE + 0xfff_0000
    if man["arch"] == "x86_64" and man["format"].startswith("elf") and os.environ.get("DIFFTEST_EXEC_FAR") is None:
        # A binary not position-independent stays where it was linked (low,
        # 0x400000): the recompiled code and the stubs within reach of a
        # 32-bit offset from it (the recompiled code reaches the binary's
        # globals PC-relative), not 17 GB away.
        e = ELFFile(open(man["binary"], "rb"))
        if e["e_type"] == "ET_EXEC":
            top = max(seg["p_vaddr"] + seg["p_memsz"] for seg in e.iter_segments() if seg["p_type"] == "PT_LOAD")
            OBJ_BASE = align(top + 0x100_0000, 0x100_0000)
            STUB_BASE = OBJ_BASE + 0x200_0000
            SENTINEL = STUB_BASE + 0xfff_0000
    if man["format"].startswith("pei"):
        # The binary stays where it was linked; the recompiled code and the
        # imports' stubs within reach of 32-bit offsets from it (a call to
        # an import in the recompiled code is a direct one).
        d = open(man["binary"], "rb").read(0x400)
        pe = struct.unpack_from("<I", d, 0x3C)[0]
        x32 = struct.unpack_from("<H", d, pe + 4)[0] == 0x14C
        image_base = struct.unpack_from("<I" if x32 else "<Q", d, pe + 24 + (28 if x32 else 24))[0]
        size = struct.unpack_from("<I", d, pe + 24 + 56)[0]
        OBJ_BASE = align(image_base + size + 0x100_0000, 0x100_0000)
        STUB_BASE = OBJ_BASE + 0x200_0000
        SENTINEL = STUB_BASE + 0xfff_0000
        # (Windows' `long` is 32 bits, on 64-bit processors too. Change
        # 1005; `DIFFTEST_WIN64_LONG_8`: 64, as before.)
        if not os.environ.get("DIFFTEST_WIN64_LONG_8"):
            INT_SIZES.update({n: 4 for n in ("long", "long int", "unsigned long", "long unsigned int")})
        if x32:
            # A 32-bit address space (as for 32-bit ARM).
            WORD, MASK = 4, 0xFFFF_FFFF
            INT_SIZES.update({n: 4 for n in ("long", "long int", "unsigned long", "long unsigned int", "size_t",
                                             "ssize_t", "intptr_t", "uintptr_t", "ptrdiff_t", "off_t")})
            TLS_BASE, STACK_TOP = 0xE000_0000, 0xD000_0000
            ARG_BASE, HEAP_BASE = 0x6000_0000, 0x6100_0000
            OBJ_SIZE = STUBS_SIZE = 0x40_0000
            OBJ_BASE = align(image_base + size + 0x10_0000, 0x10_0000)
            STUB_BASE = OBJ_BASE + OBJ_SIZE
            SENTINEL = STUB_BASE + STUBS_SIZE - 0x1_0000
        image = PEImage(man["binary"])
        if image.x32:
            image.pops = {int(a): n for a, n in man.get("pops", {}).items()}
            image.call_pops = {int(a): n for a, n in man.get("call_pops", {}).items()}
    else:
        image = Image(man["binary"])
        if image.x32:
            image.pops = {int(a) + image.base: n for a, n in man.get("pops", {}).items()}
            image.call_pops = {int(a) + image.base: n for a, n in man.get("call_pops", {}).items()}
        if image.a32:
            image.thumb = {image.base + a for a in man.get("thumb", [])}
    image.x8_calls = {image.base + int(a): n for a, n in man.get("x8_calls", {}).items()}
    symbols = man["symbols"]
    names = {}
    for n, addr in symbols.items():
        # (The name the C declares it by, `join`, not `_Z4joinRK3StrPKc`,
        # which no prototype is found under: its arguments weren't
        # compared, nor a struct it returns made. Change 1031.)
        if addr not in names or names[addr].startswith("_Z") and not n.startswith("_"):
            names[addr] = n
    # (A function's own name before another at its address: MSVC's ARM64
    # library has a label `ReverseBytePos` where `__security_push_cookie`
    # is, which wasn't known for it: every function whose recompiled code
    # has a cookie, and whose binary's hasn't, differed. Change 1047.)
    for f in man["functions"]:
        n = f.get("cname")
        if n and symbols.get(n) == f["address"] and not n.startswith("_Z"):
            names[f["address"]] = n
    for n in ("__security_push_cookie", "__security_pop_cookie", "__security_check_cookie"):
        if n in symbols:
            names[symbols[n]] = n
    m = Machine(image, man["starts"], names)
    if getattr(image, "x32", False):
        # (MinGW's import libraries name a stdcall function with its
        # arguments' bytes, `_Sleep@4`, which the binary's names keep:
        # `_Sleep_4`.)
        for n in symbols:
            mm = re.fullmatch(r"_(\w+?)_(\d+)", n)
            if mm and mm.group(1) in image.iat:
                m.decorated[mm.group(1)] = int(mm.group(2))
        # (And the Windows API functions Kire's table says are stdcall:
        # change 501.)
        m.api_pops = {n: int(k) for n, k in man.get("import_pops", {}).items()}
    return m


# --coverage's file (None: no coverage kept).
COVERAGE = None

# A worker's machine and what it was started with (--jobs).
_WORKER = {}


def _worker_init(man, man_dir, symbols, trials, seed):
    _WORKER.update(m=setup(man), man_dir=man_dir, symbols=symbols, trials=trials, seed=seed)


def _worker_run(f):
    w = _WORKER
    try:
        return test_function(w["m"], w["man_dir"], f, w["symbols"], w["trials"], w["seed"])
    except Exception as e:      # a bug here, not in the decompiler
        return "skipped", f"{type(e).__name__}: {e}"


# No function done for so many seconds: one doesn't end.
STUCK = int(os.environ.get("KIRE_DIFFTEST_STUCK") or 120)


def run_apart(funcs, jobs, setting):
    """Each function's verdict, `jobs` at a time in processes of their own,
    in order. An emulator that crashes takes its process with it, which a
    `multiprocessing.Pool` waits for without end (change 1085: MSVC's
    32-bit jsoncpp on Windows): those not done then are run again, the ones
    it may have been alone."""
    from concurrent.futures import ProcessPoolExecutor, wait, FIRST_COMPLETED
    from concurrent.futures.process import BrokenProcessPool
    out = [None] * len(funcs)

    def some(which, n):
        """Run those; False where a process was lost or stuck."""
        ex = ProcessPoolExecutor(n, initializer=_worker_init, initargs=setting)
        left = {ex.submit(_worker_run, funcs[i]): i for i in which}
        whole = True
        while left and whole:
            done, _ = wait(left, timeout=STUCK, return_when=FIRST_COMPLETED)
            whole = bool(done)
            for f in done:
                i = left.pop(f)
                try:
                    out[i] = f.result()
                except BrokenProcessPool:
                    whole = False
        if not whole:
            for p in list((ex._processes or {}).values()):
                p.terminate()
        ex.shutdown(wait=whole, cancel_futures=True)
        return whole

    todo = list(range(len(funcs)))
    while todo and not some(todo, min(jobs, len(todo))):
        todo = [i for i in todo if out[i] is None]
        # (Taken in order: it was one of the first left.)
        for i in todo[:2 * jobs + 1]:
            if not some([i], 1):
                out[i] = ("inconclusive", "the emulator crashed, or didn't end")
        todo = [i for i in todo if out[i] is None]
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("dir", help="what `db recompile --objects DIR` wrote")
    ap.add_argument("--only", help="comma-separated function names (or addresses)")
    ap.add_argument("--trials", type=int, default=12, help="runs per function (default 12)")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--json", help="write the results to this file")
    ap.add_argument("--quiet", action="store_true", help="only the summary")
    ap.add_argument("--sample", type=int, help="at most N functions, chosen by a hash of their address "
                    "(DIFFTEST_STRIDE_SAMPLE=1: every n-th, as before)")
    ap.add_argument("--cache", default=os.environ.get("KIRE_DIFFTEST_CACHE"),
                    help="keep each verdict here, by what decides it (this script, the binary, the "
                         "function's object file and C, the runs), and take it from there next time "
                         "(default: $KIRE_DIFFTEST_CACHE)")
    ap.add_argument("--jobs", type=int, default=1,
                    help="functions run at a time, each set in a process of its own (default 1)")
    ap.add_argument("--coverage", metavar="FILE",
                    help="write the binary's blocks that ran (on its side of every run) as a drcov file, "
                         "for `kire db PROJECT coverage` (the functions run one at a time, none from the cache)")
    a = ap.parse_args()
    global COVERAGE
    if a.coverage:
        COVERAGE = a.coverage
        a.jobs, a.cache = 1, None
    man = json.load(open(os.path.join(a.dir, "manifest.json")))
    m = setup(man)
    symbols = man["symbols"]
    funcs = man["functions"]
    if a.only:
        want = set(a.only.split(","))
        funcs = [f for f in funcs if f["name"] in want or f["cname"] in want or hex(f["address"]) in want]
    funcs = sorted(funcs, key=lambda f: f["address"])
    if a.sample and len(funcs) > a.sample:
        # Chosen by each function's own address (a hash of it), so one
        # more function compiling changes the sample by at most one, where
        # taking every n-th moved the whole stride (and two runs of the
        # corpus compared different functions).
        if os.environ.get("DIFFTEST_STRIDE_SAMPLE"):
            step = len(funcs) / a.sample
            funcs = [funcs[int(i * step)] for i in range(a.sample)]
        else:
            rank = lambda f: hashlib.sha256(f"{f['address']:x}".encode()).digest()
            funcs = sorted(sorted(funcs, key=rank)[:a.sample], key=lambda f: f["address"])
    results = []
    counts = {}
    t0 = time.time()
    # What every verdict here depends on besides the function's own files.
    common = None
    if a.cache:
        h = hashlib.sha256()
        h.update(b"difftest cache 2\0")
        h.update(open(os.path.abspath(__file__), "rb").read())
        h.update(open(man["binary"], "rb").read())
        # (All the manifest says besides its functions and the binary's
        # path: what each callee takes off, `pops` and `import_pops`, the
        # Thumb functions. Before change 844 only the symbols and starts,
        # so a verdict made with other `pops` (843's) was reused.)
        rest = {k: v for k, v in man.items() if k not in ("functions", "binary")}
        h.update(json.dumps([symbols, man["starts"], a.trials, a.seed, rest], sort_keys=True).encode())
        common = h.digest()
    hits = 0
    funcs = sorted(funcs, key=lambda f: f["address"])
    # The verdicts the cache has; the others run (on --jobs processes).
    found, keys = {}, {}
    for i, f in enumerate(funcs):
        if common is None:
            continue
        h = hashlib.sha256(common)
        h.update(json.dumps(f, sort_keys=True).encode())
        for k in ("object", "source"):
            p = os.path.join(a.dir, f.get(k) or "")
            h.update(open(p, "rb").read() if f.get(k) and os.path.isfile(p) else b"-")
        keys[i] = h.hexdigest()
        path = os.path.join(a.cache, keys[i][:2], keys[i])
        try:
            with open(path) as cf:
                found[i] = tuple(json.load(cf))
            hits += 1
            # (Used now: the corpus's pruning keeps it.)
            try:
                os.utime(path)
            except OSError:
                pass
        except (OSError, ValueError):
            pass
    todo = [i for i in range(len(funcs)) if i not in found]
    if a.jobs > 1 and len(todo) > 1:
        # (Each function runs on its own machine state, as the cache
        # assumes: the order doesn't change a verdict.)
        found.update(zip(todo, run_apart([funcs[i] for i in todo], a.jobs, (man, a.dir, symbols, a.trials, a.seed))))
    else:
        for i in todo:
            try:
                found[i] = test_function(m, a.dir, funcs[i], symbols, a.trials, a.seed)
            except Exception as e:      # a bug here, not in the decompiler
                found[i] = ("skipped", f"{type(e).__name__}: {e}")
    for i in todo:
        if i in keys:
            path = os.path.join(a.cache, keys[i][:2], keys[i])
            os.makedirs(os.path.dirname(path), exist_ok=True)
            tmp = f"{path}.tmp{os.getpid()}"
            with open(tmp, "w") as cf:
                json.dump(list(found[i]), cf)
            os.replace(tmp, path)
    for i, f in enumerate(funcs):
        verdict, detail = found[i]
        counts[verdict] = counts.get(verdict, 0) + 1
        results.append({"name": f["name"], "address": f["address"], "verdict": verdict, "detail": detail})
        if not a.quiet and (verdict == "differs" or a.only):
            print(f"  {verdict:<12} {f['name']} @{f['address']:x}: {detail}")
    n = len(results)
    tested = counts.get("agrees", 0) + counts.get("differs", 0)
    why = {}
    for r in results:
        if r["verdict"] == "skipped":
            k = re.sub(r"0x[0-9a-f]+|\d+", "N", r["detail"])[:70]
            why[k] = why.get(k, 0) + 1
    if why and not a.quiet:
        print("  skipped: " + "; ".join(f"{v} {k}" for k, v in sorted(why.items(), key=lambda x: -x[1])))
    print(f"{os.path.basename(man['binary'])}: {n} functions, {tested} run on both sides: "
          f"{counts.get('agrees', 0)} agree, {counts.get('differs', 0)} differ; "
          f"{counts.get('inconclusive', 0)} inconclusive, {counts.get('skipped', 0)} skipped"
          + (f", {counts['asm']} kept as assembly" if counts.get("asm") else "")
          + f" ({time.time() - t0:.0f} s"
          + (f"; {hits} from the cache)" if common is not None else ")"))
    if a.json:
        with open(a.json, "w") as f:
            json.dump({"binary": man["binary"], "counts": counts, "results": results}, f, indent=1)
    if a.coverage:
        m.write_drcov(a.coverage, man["binary"])
        print(f"coverage: {len(m.coverage)} blocks written to {a.coverage}")


if __name__ == "__main__":
    main()
