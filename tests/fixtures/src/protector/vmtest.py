# Generates four synthetic VM-protected binaries (two ELF64 SysV builds and
# two PE32+ Win64 builds) with identical protected functions compiled/protected
# twice with randomized opcode tables, keys, handler layouts, and VM registers:
#   ../../protector/vmp_elf_1
#   ../../protector/vmp_elf_2
#   ../../protector/vmp_pe_1.exe
#   ../../protector/vmp_pe_2.exe
#
# Each binary has:
# - An unpacking stub in `.vmp0` that decrypts `.text` in place and jumps to OEP.
# - Exported symbols (`vm_compute`, `vm_sum`, `vm_mem`, `vm_call`, `native_helper`).
# - Virtualized functions entering a stack-based VM (`push bc_addr; jmp vm_enter`)
#   with indirect-jump handler dispatch (`jmp rax`), encrypted bytecode,
#   `pushfq`-based comparison extraction, conditional branching, a loop,
#   pointer load/store, and a native call.

import os
import random
import struct

REG_IDX = {
    "rax": 0, "rcx": 1, "rdx": 2, "rbx": 3,
    "rsp": 4, "rbp": 5, "rsi": 6, "rdi": 7,
    "r8": 8, "r9": 9, "r10": 10, "r11": 11,
    "r12": 12, "r13": 13, "r14": 14, "r15": 15,
}


def rex(w=1, r=0, x=0, b=0):
    v = 0x40 | (w << 3) | ((r >> 3) << 2) | ((x >> 3) << 1) | (b >> 3)
    return bytes([v]) if v != 0x40 else b""


def modrm(mod, reg, rm):
    return bytes([(mod << 6) | ((reg & 7) << 3) | (rm & 7)])


def sib(scale, idx, base):
    return bytes([(scale << 6) | ((idx & 7) << 3) | (base & 7)])


def push_reg(r):
    r = REG_IDX[r]
    return (bytes([0x41]) if r >= 8 else b"") + bytes([0x50 + (r & 7)])


def pop_reg(r):
    r = REG_IDX[r]
    return (bytes([0x41]) if r >= 8 else b"") + bytes([0x58 + (r & 7)])


def mov_rr(dst, src):
    d, s = REG_IDX[dst], REG_IDX[src]
    return rex(1, s, 0, d) + b"\x89" + modrm(3, s, d)


def mov_ri64(dst, imm):
    d = REG_IDX[dst]
    return rex(1, 0, 0, d) + bytes([0xB8 + (d & 7)]) + struct.pack("<Q", imm & 0xFFFFFFFFFFFFFFFF)


def mov_ri32(dst, imm):
    d = REG_IDX[dst]
    return rex(0, 0, 0, d) + bytes([0xB8 + (d & 7)]) + struct.pack("<I", imm & 0xFFFFFFFF)


def add_ri32(dst, imm):
    d = REG_IDX[dst]
    return rex(1, 0, 0, d) + b"\x81" + modrm(3, 0, d) + struct.pack("<i", imm)


def sub_ri32(dst, imm):
    d = REG_IDX[dst]
    return rex(1, 0, 0, d) + b"\x81" + modrm(3, 5, d) + struct.pack("<i", imm)


def add_rr(dst, src):
    d, s = REG_IDX[dst], REG_IDX[src]
    return rex(1, s, 0, d) + b"\x01" + modrm(3, s, d)


def sub_rr(dst, src):
    d, s = REG_IDX[dst], REG_IDX[src]
    return rex(1, s, 0, d) + b"\x29" + modrm(3, s, d)


def xor_rr(dst, src):
    d, s = REG_IDX[dst], REG_IDX[src]
    return rex(1, s, 0, d) + b"\x31" + modrm(3, s, d)


def and_rr(dst, src):
    d, s = REG_IDX[dst], REG_IDX[src]
    return rex(1, s, 0, d) + b"\x21" + modrm(3, s, d)


def or_rr(dst, src):
    d, s = REG_IDX[dst], REG_IDX[src]
    return rex(1, s, 0, d) + b"\x09" + modrm(3, s, d)


def imul_rr(dst, src):
    d, s = REG_IDX[dst], REG_IDX[src]
    return rex(1, d, 0, s) + b"\x0F\xAF" + modrm(3, d, s)


def not_r(dst):
    d = REG_IDX[dst]
    return rex(1, 0, 0, d) + b"\xF7" + modrm(3, 2, d)


def cmp_rr(a, b):
    ra, rb = REG_IDX[a], REG_IDX[b]
    return rex(1, rb, 0, ra) + b"\x39" + modrm(3, rb, ra)


def test_rr(a, b):
    ra, rb = REG_IDX[a], REG_IDX[b]
    return rex(1, rb, 0, ra) + b"\x85" + modrm(3, rb, ra)


def mov_rm_disp(dst, base, disp=0, width=8):
    d, b = REG_IDX[dst], REG_IDX[base]
    op = b"\x8B" if width in (4, 8) else b"\x0F\xB6" if width == 1 else b"\x0F\xB7"
    w = 1 if width == 8 else 0
    pref = rex(w, d, 0, b)
    need_sib = (b & 7) == 4
    if disp == 0 and (b & 7) != 5:
        m = modrm(0, d, b) + (sib(0, 4, b) if need_sib else b"")
    elif -128 <= disp <= 127:
        m = modrm(1, d, b) + (sib(0, 4, b) if need_sib else b"") + struct.pack("<b", disp)
    else:
        m = modrm(2, d, b) + (sib(0, 4, b) if need_sib else b"") + struct.pack("<i", disp)
    return pref + op + m


def mov_mr_disp(base, disp, src, width=8):
    s, b = REG_IDX[src], REG_IDX[base]
    op = b"\x89" if width in (4, 8) else b"\x88"
    w = 1 if width == 8 else 0
    pref = rex(w, s, 0, b)
    need_sib = (b & 7) == 4
    if disp == 0 and (b & 7) != 5:
        m = modrm(0, s, b) + (sib(0, 4, b) if need_sib else b"")
    elif -128 <= disp <= 127:
        m = modrm(1, s, b) + (sib(0, 4, b) if need_sib else b"") + struct.pack("<b", disp)
    else:
        m = modrm(2, s, b) + (sib(0, 4, b) if need_sib else b"") + struct.pack("<i", disp)
    return pref + op + m


def mov_rm_idx(dst, base, idx, scale=3):
    d, b, x = REG_IDX[dst], REG_IDX[base], REG_IDX[idx]
    return rex(1, d, x, b) + b"\x8B" + modrm(0, d, 4) + sib(scale, x, b)


def cmovnz_rr(dst, src):
    d, s = REG_IDX[dst], REG_IDX[src]
    return rex(1, d, 0, s) + b"\x0F\x45" + modrm(3, d, s)


def jmp_r(r):
    rm = REG_IDX[r]
    return (bytes([0x41]) if rm >= 8 else b"") + b"\xFF" + modrm(3, 4, rm)


def call_r(r):
    rm = REG_IDX[r]
    return (bytes([0x41]) if rm >= 8 else b"") + b"\xFF" + modrm(3, 2, rm)


def jmp_rel32(rel):
    return b"\xE9" + struct.pack("<i", rel)


def jcc_rel32(cc, rel):
    # cc: 0x84 jz, 0x85 jnz, 0x87 ja, 0x82 jb
    return bytes([0x0F, cc]) + struct.pack("<i", rel)


def shr_r_imm(dst, cnt):
    d = REG_IDX[dst]
    return rex(1, 0, 0, d) + b"\xC1" + modrm(3, 5, d) + bytes([cnt & 63])


def shl_r_imm(dst, cnt):
    d = REG_IDX[dst]
    return rex(1, 0, 0, d) + b"\xC1" + modrm(3, 4, d) + bytes([cnt & 63])


def and_ri32(dst, imm):
    d = REG_IDX[dst]
    return rex(1, 0, 0, d) + b"\x81" + modrm(3, 4, d) + struct.pack("<i", imm)


def xor_ri8(dst, imm):
    d = REG_IDX[dst]
    return rex(1, 0, 0, d) + b"\x83" + modrm(3, 6, d) + struct.pack("<b", imm)


def lea_r_rip(dst, disp):
    d = REG_IDX[dst]
    return rex(1, d, 0, 0) + b"\x8D" + modrm(0, d, 5) + struct.pack("<i", disp)


# VM opcodes (symbolic names, shuffled per build)
VM_OPS = [
    "PUSH_IMM64",
    "PUSH_REG",
    "POP_REG",
    "ADD64",
    "SUB64",
    "XOR64",
    "AND64",
    "MUL64",
    "LOAD32",
    "STORE32",
    "CMP64",
    "JCC_A",   # jump if CF==0 && ZF==0 (unsigned >)
    "JCC_B",   # jump if CF==1 (unsigned <)
    "JMP",
    "CALL_NATIVE",
    "EXIT",
]


def build_vm_machine(seed, pe_mode):
    rng = random.Random(seed)
    op_bytes = rng.sample(range(1, 250), len(VM_OPS))
    opmap = dict(zip(VM_OPS, op_bytes))

    # Randomize VM register assignment per build
    if seed % 2 == 1:
        vip, vsp, vctx, vkey = "r12", "r13", "r14", "r15"
    else:
        vip, vsp, vctx, vkey = "rbx", "rbp", "r12", "r13"

    # Randomize save order of native regs in CONTEXT
    save_regs = ["rax", "rcx", "rdx", "rbx", "rbp", "rsi", "rdi",
                 "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]
    ctx_offsets = {r: i * 8 for i, r in enumerate(save_regs)}
    # rflags saved at offset len(save_regs)*8
    flags_off = len(save_regs) * 8
    ctx_size = flags_off + 8

    bc_key0 = rng.randint(17, 230)
    bc_step = rng.randint(3, 41)
    text_key0 = rng.randint(11, 240)
    text_step = rng.randint(5, 59)

    # Helper to encrypt a bytecode stream for a function (given start VA)
    def encode_bytecode(insns, base_va):
        raw = bytearray()
        def enc_u8(addr, b):
            k = ((addr * bc_step) + bc_key0) & 0xFF
            return b ^ k

        # Two-pass assembly for relative/absolute VM jumps
        labels = {}
        offsets = []
        pos = 0
        for item in insns:
            if item[0] == "LABEL":
                labels[item[1]] = pos
            else:
                offsets.append((pos, item))
                op = item[0]
                if op in ("PUSH_IMM64", "JMP", "JCC_A", "JCC_B", "CALL_NATIVE"):
                    pos += 9
                elif op in ("PUSH_REG", "POP_REG"):
                    pos += 2
                else:
                    pos += 1
        # Second pass with resolved signed offsets relative to post-imm VIP
        for pos, item in offsets:
            op = item[0]
            raw.append(enc_u8(base_va + pos, opmap[op]))
            if op == "PUSH_IMM64":
                for i in range(8):
                    raw.append(enc_u8(base_va + pos + 1 + i, (item[1] >> (8 * i)) & 0xFF))
            elif op in ("PUSH_REG", "POP_REG"):
                raw.append(enc_u8(base_va + pos + 1, ctx_offsets[item[1]]))
            elif op in ("JMP", "JCC_A", "JCC_B"):
                target_pos = labels[item[1]]
                delta = target_pos - (pos + 9)
                v = delta & 0xFFFFFFFFFFFFFFFF
                for i in range(8):
                    raw.append(enc_u8(base_va + pos + 1 + i, (v >> (8 * i)) & 0xFF))
            elif op == "CALL_NATIVE":
                v = item[1] & 0xFFFFFFFFFFFFFFFF
                for i in range(8):
                    raw.append(enc_u8(base_va + pos + 1 + i, (v >> (8 * i)) & 0xFF))
        return bytes(raw)

    # Assemble VM handlers & dispatcher in `.vmp0`
    # Layout inside `.vmp0`:
    #   [0x000..] entry_stub (decrypts .text, jumps to OEP)
    #   [...]     vm_enter
    #   [...]     dispatch
    #   [...]     handlers (randomized order)
    #   [aligned] handler_table (256 * 8 bytes, patched to absolute VA)
    #   [...]     bytecodes (for each virtualized function)
    return {
        "rng": rng,
        "opmap": opmap,
        "vip": vip,
        "vsp": vsp,
        "vctx": vctx,
        "vkey": vkey,
        "save_regs": save_regs,
        "ctx_offsets": ctx_offsets,
        "flags_off": flags_off,
        "ctx_size": ctx_size,
        "bc_key0": bc_key0,
        "bc_step": bc_step,
        "text_key0": text_key0,
        "text_step": text_step,
        "nand_mode": (seed % 2 == 0),
        "pe_mode": pe_mode,
        "encode_bytecode": encode_bytecode,
    }


def emit_vmp0_code(vm, vmp0_va, text_va, text_size_placeholder_fn, oep_va, helper_va, bc_programs):
    # We need addresses of labels in vmp0 before fixing up handler table and JMP/LEA displacements.
    # Let's build vmp0 iteratively (two-pass or placeholder patching).
    vip, vsp, vctx, vkey = vm["vip"], vm["vsp"], vm["vctx"], vm["vkey"]
    save_regs = vm["save_regs"]
    ctx_offsets = vm["ctx_offsets"]
    flags_off = vm["flags_off"]
    ctx_size = vm["ctx_size"]
    nand_mode = vm["nand_mode"]
    pe_mode = vm["pe_mode"]

    # Choose scratch registers distinct from vip, vsp, vctx, vkey
    used = {vip, vsp, vctx, vkey}
    scratch = [r for r in ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "rbx", "rbp", "r14", "r15"] if r not in used]
    s0, s1, s2, s3 = scratch[0], scratch[1], scratch[2], scratch[3]

    # Note: s0 should be "rax" for convenient mul/ret/etc.; actually let's use rax, rcx, rdx, r8/r9/r10/r11
    # Check none of rax, rcx, rdx, r8, r9, r10, r11 are in {vip, vsp, vctx, vkey}
    assert not ({ "rax", "rcx", "rdx", "r8", "r9", "r10", "r11" } & used)

    buf = bytearray()
    patches = []  # (offset, kind, target)

    def cur_va():
        return vmp0_va + len(buf)

    def emit_jmp(label):
        buf.extend(jmp_rel32(0))
        patches.append((len(buf) - 4, "rel32", label))

    def emit_jcc(cc, label):
        buf.extend(jcc_rel32(cc, 0))
        patches.append((len(buf) - 4, "rel32", label))

    def emit_lea_rip(reg, label):
        buf.extend(lea_r_rip(reg, 0))
        patches.append((len(buf) - 4, "rel32", label))

    labels = {}

    # 1. Unpacker entry stub: decrypt `.text` in place and jump to OEP
    labels["unpack_entry"] = cur_va()
    text_len = text_size_placeholder_fn()
    buf.extend(mov_ri64("rsi", text_va))
    buf.extend(mov_ri32("rcx", text_len))
    buf.extend(mov_ri32("rdx", vm["text_key0"]))
    loop_top = cur_va()
    # xor byte ptr [rsi], dl
    buf.extend(b"\x30\x16")
    # inc rsi
    buf.extend(b"\x48\xFF\xC6")
    # add edx, text_step
    buf.extend(add_ri32("rdx", vm["text_step"]))
    # dec rcx; jnz loop_top
    buf.extend(b"\x48\xFF\xC9")
    rel = loop_top - (cur_va() + 6)
    buf.extend(jcc_rel32(0x85, rel))
    # jmp oep_va
    buf.extend(mov_ri64("rax", oep_va))
    buf.extend(jmp_r("rax"))

    # 2. vm_enter: stack has [rsp] = bytecode_addr, [rsp+8] = caller_ret_addr
    labels["vm_enter"] = cur_va()
    buf.extend(b"\x9C")  # pushfq
    for r in reversed(save_regs):
        buf.extend(push_reg(r))
    # Now rsp points to CONTEXT (save_regs[0..15] + flags)
    # Allocate VM stack + scratch below rsp
    buf.extend(mov_rr(vctx, "rsp"))
    buf.extend(sub_ri32("rsp", 0x400))
    buf.extend(mov_rr(vsp, vctx))
    buf.extend(sub_ri32(vsp, 0x40))
    # Load bytecode pointer from [vctx + ctx_size]
    buf.extend(mov_rm_disp(vip, vctx, ctx_size, 8))
    buf.extend(mov_ri64(vkey, vm["bc_key0"]))
    emit_jmp("dispatch")

    # Helper to emit decrypt-byte into dst (clears upper bits): key = (vip * bc_step + bc_key0) & 0xff
    def emit_read_bc_u8(dst="rax"):
        buf.extend(mov_rm_disp(dst, vip, 0, 1))
        buf.extend(mov_rr("r8", vip))
        buf.extend(mov_ri64(vkey, vm["bc_step"]))
        buf.extend(imul_rr("r8", vkey))
        buf.extend(add_ri32("r8", vm["bc_key0"]))
        buf.extend(and_ri32("r8", 0xFF))
        buf.extend(xor_rr(dst, "r8"))
        buf.extend(add_ri32(vip, 1))

    def emit_read_bc_u64(dst="rax"):
        # Read 8 decrypted bytes little-endian into dst using r9, r10
        buf.extend(mov_ri64(dst, 0))
        for byte_i in range(8):
            emit_read_bc_u8("r9")
            if byte_i > 0:
                buf.extend(shl_r_imm("r9", byte_i * 8))
            buf.extend(or_rr(dst, "r9"))

    def emit_vpush(src):
        buf.extend(sub_ri32(vsp, 8))
        buf.extend(mov_mr_disp(vsp, 0, src, 8))

    def emit_vpop(dst):
        buf.extend(mov_rm_disp(dst, vsp, 0, 8))
        buf.extend(add_ri32(vsp, 8))

    # 3. dispatch: fetch opcode, decrypt, lookup handler_table[op], jmp rax
    labels["dispatch"] = cur_va()
    emit_read_bc_u8("rax")
    emit_lea_rip("r8", "handler_table")
    buf.extend(mov_rm_idx("rax", "r8", "rax", 3))
    buf.extend(jmp_r("rax"))

    # 4. Handlers in randomized order
    handler_order = list(VM_OPS)
    vm["rng"].shuffle(handler_order)
    for op in handler_order:
        labels[f"h_{op}"] = cur_va()
        if op == "PUSH_IMM64":
            emit_read_bc_u64("rax")
            emit_vpush("rax")
            emit_jmp("dispatch")
        elif op == "PUSH_REG":
            emit_read_bc_u8("rax")
            buf.extend(mov_rm_idx("rax", vctx, "rax", 0))
            emit_vpush("rax")
            emit_jmp("dispatch")
        elif op == "POP_REG":
            emit_read_bc_u8("r10")
            emit_vpop("rax")
            # mov [vctx + r10], rax
            rc, rx, rs = REG_IDX[vctx], REG_IDX["r10"], REG_IDX["rax"]
            buf.extend(rex(1, rs, rx, rc) + b"\x89" + modrm(0, rs, 4) + sib(0, rx, rc))
            emit_jmp("dispatch")
        elif op == "ADD64":
            emit_vpop("rcx")  # rhs (top)
            emit_vpop("rax")  # lhs
            buf.extend(add_rr("rax", "rcx"))
            buf.extend(b"\x9C")  # pushfq
            buf.extend(pop_reg("r8"))
            emit_vpush("rax")
            emit_vpush("r8")
            emit_jmp("dispatch")
        elif op == "SUB64":
            emit_vpop("rcx")
            emit_vpop("rax")
            buf.extend(sub_rr("rax", "rcx"))
            buf.extend(b"\x9C")
            buf.extend(pop_reg("r8"))
            emit_vpush("rax")
            emit_vpush("r8")
            emit_jmp("dispatch")
        elif op == "CMP64":
            emit_vpop("rcx")
            emit_vpop("rax")
            buf.extend(cmp_rr("rax", "rcx"))
            buf.extend(b"\x9C")
            buf.extend(pop_reg("r8"))
            emit_vpush("r8")
            emit_jmp("dispatch")
        elif op == "XOR64":
            emit_vpop("rcx")
            emit_vpop("rax")
            if nand_mode:
                # a ^ b = ~((~(a & ~(a & b))) & (~(b & ~(a & b))))
                buf.extend(mov_rr("r9", "rax"))
                buf.extend(and_rr("r9", "rcx"))
                buf.extend(not_r("r9"))       # t = ~(a & b)
                buf.extend(and_rr("rax", "r9"))
                buf.extend(not_r("rax"))      # ~(a & t)
                buf.extend(and_rr("rcx", "r9"))
                buf.extend(not_r("rcx"))      # ~(b & t)
                buf.extend(and_rr("rax", "rcx"))
                buf.extend(not_r("rax"))
            else:
                buf.extend(xor_rr("rax", "rcx"))
            buf.extend(b"\x9C")
            buf.extend(pop_reg("r8"))
            emit_vpush("rax")
            emit_vpush("r8")
            emit_jmp("dispatch")
        elif op == "AND64":
            emit_vpop("rcx")
            emit_vpop("rax")
            if nand_mode:
                buf.extend(and_rr("rax", "rcx"))
                buf.extend(not_r("rax"))
                buf.extend(not_r("rax"))
            else:
                buf.extend(and_rr("rax", "rcx"))
            buf.extend(b"\x9C")
            buf.extend(pop_reg("r8"))
            emit_vpush("rax")
            emit_vpush("r8")
            emit_jmp("dispatch")
        elif op == "MUL64":
            emit_vpop("rcx")
            emit_vpop("rax")
            buf.extend(imul_rr("rax", "rcx"))
            buf.extend(b"\x9C")
            buf.extend(pop_reg("r8"))
            emit_vpush("rax")
            emit_vpush("r8")
            emit_jmp("dispatch")
        elif op == "LOAD32":
            emit_vpop("rcx")
            buf.extend(mov_rm_disp("rax", "rcx", 0, 4))
            emit_vpush("rax")
            emit_jmp("dispatch")
        elif op == "STORE32":
            emit_vpop("rax")  # val
            emit_vpop("rcx")  # addr
            buf.extend(mov_mr_disp("rcx", 0, "rax", 4))
            emit_jmp("dispatch")
        elif op == "JMP":
            emit_read_bc_u64("rax")
            buf.extend(add_rr(vip, "rax"))
            emit_jmp("dispatch")
        elif op == "JCC_A":
            # Pop flags from vsp, read 64-bit delta; take branch if CF==0 and ZF==0 (bits 0 and 6)
            emit_read_bc_u64("rcx")
            emit_vpop("rax")
            buf.extend(and_ri32("rax", 0x41))
            buf.extend(test_rr("rax", "rax"))
            if nand_mode:
                # Branchless cmovnz selection of delta (0 vs rcx)
                buf.extend(mov_ri64("rdx", 0))
                buf.extend(cmovnz_rr("rcx", "rdx"))
                buf.extend(add_rr(vip, "rcx"))
                emit_jmp("dispatch")
            else:
                emit_jcc(0x85, "jcc_skip")
                buf.extend(add_rr(vip, "rcx"))
                labels["jcc_skip"] = cur_va()
                emit_jmp("dispatch")
        elif op == "JCC_B":
            # Pop flags, read 64-bit delta; take branch if CF==1 (bit 0)
            emit_read_bc_u64("rcx")
            emit_vpop("rax")
            buf.extend(and_ri32("rax", 1))
            buf.extend(test_rr("rax", "rax"))
            emit_jcc(0x84, "jccb_skip")
            buf.extend(add_rr(vip, "rcx"))
            labels["jccb_skip"] = cur_va()
            emit_jmp("dispatch")
        elif op == "CALL_NATIVE":
            # Reads 64-bit target addr, pops 1 arg from vsp, sets ABI arg0, calls, pushes rax
            emit_read_bc_u64("r11")
            emit_vpop("rax")
            if pe_mode:
                buf.extend(mov_rr("rcx", "rax"))
                buf.extend(sub_ri32("rsp", 0x20))
                buf.extend(call_r("r11"))
                buf.extend(add_ri32("rsp", 0x20))
            else:
                buf.extend(mov_rr("rdi", "rax"))
                buf.extend(call_r("r11"))
            emit_vpush("rax")
            emit_jmp("dispatch")
        elif op == "EXIT":
            buf.extend(mov_rr("rsp", vctx))
            for r in save_regs:
                buf.extend(pop_reg(r))
            buf.extend(b"\x9D")  # popfq
            buf.extend(add_ri32("rsp", 8))  # pop bytecode_addr
            buf.extend(b"\xC3")  # ret

    # Align and emit handler table
    while len(buf) % 8 != 0:
        buf.append(0x90)
    labels["handler_table"] = cur_va()
    htab_off = len(buf)
    buf.extend(b"\x00" * (256 * 8))

    for op, opcode in vm["opmap"].items():
        addr = labels[f"h_{op}"]
        struct.pack_into("<Q", buf, htab_off + opcode * 8, addr)

    # Emit bytecode programs
    bc_addrs = {}
    for name, prog in bc_programs.items():
        bc_addrs[name] = cur_va()
        buf.extend(vm["encode_bytecode"](prog, bc_addrs[name]))

    # Apply rel32 patches
    for off, kind, target in patches:
        if kind == "rel32":
            src_next = vmp0_va + off + 4
            struct.pack_into("<i", buf, off, labels[target] - src_next)

    return bytes(buf), labels["vm_enter"], labels["unpack_entry"], bc_addrs


def make_programs(arg_regs, helper_va):
    a0, a1, a2 = arg_regs[0], arg_regs[1], arg_regs[2]
    # 1. vm_compute(a, b, c):
    #    if ((a ^ b) > c) return a * 3 + b; else return (b - c) & 0xff;
    compute = [
        ("PUSH_REG", a0),
        ("PUSH_REG", a1),
        ("XOR64",),
        ("POP_REG", "r10"),      # discard flags
        ("PUSH_REG", a2),
        ("CMP64",),
        ("JCC_A", "then_blk"),
        ("PUSH_REG", a1),
        ("PUSH_REG", a2),
        ("SUB64",),
        ("POP_REG", "r10"),
        ("PUSH_IMM64", 0xFF),
        ("AND64",),
        ("POP_REG", "r10"),
        ("POP_REG", "rax"),
        ("EXIT",),
        ("LABEL", "then_blk"),
        ("PUSH_REG", a0),
        ("PUSH_IMM64", 3),
        ("MUL64",),
        ("POP_REG", "r10"),
        ("PUSH_REG", a1),
        ("ADD64",),
        ("POP_REG", "r10"),
        ("POP_REG", "rax"),
        ("EXIT",),
    ]

    # 2. vm_sum(n):
    #    s = 0; i = 0; while (i < n) { s += i; i += 1; } return s;
    # Keep s in r8, i in r9 (inside CONTEXT)
    vsum = [
        ("PUSH_IMM64", 0),
        ("POP_REG", "r8"),       # s = 0
        ("PUSH_IMM64", 0),
        ("POP_REG", "r9"),       # i = 0
        ("LABEL", "loop_hdr"),
        ("PUSH_REG", "r9"),
        ("PUSH_REG", a0),
        ("CMP64",),
        ("JCC_B", "loop_body"),
        ("PUSH_REG", "r8"),
        ("POP_REG", "rax"),
        ("EXIT",),
        ("LABEL", "loop_body"),
        ("PUSH_REG", "r8"),
        ("PUSH_REG", "r9"),
        ("ADD64",),
        ("POP_REG", "r10"),
        ("POP_REG", "r8"),       # s += i
        ("PUSH_REG", "r9"),
        ("PUSH_IMM64", 1),
        ("ADD64",),
        ("POP_REG", "r10"),
        ("POP_REG", "r9"),       # i += 1
        ("JMP", "loop_hdr"),
    ]

    # 3. vm_mem(ptr, val):
    #    old = *(uint32_t*)ptr; *(uint32_t*)ptr = (old ^ val) + 1; return old;
    vmem = [
        ("PUSH_REG", a0),
        ("LOAD32",),
        ("POP_REG", "r8"),       # r8 = old
        ("PUSH_REG", a0),        # addr for STORE32
        ("PUSH_REG", "r8"),
        ("PUSH_REG", a1),
        ("XOR64",),
        ("POP_REG", "r10"),
        ("PUSH_IMM64", 1),
        ("ADD64",),
        ("POP_REG", "r10"),
        ("STORE32",),
        ("PUSH_REG", "r8"),
        ("POP_REG", "rax"),
        ("EXIT",),
    ]

    # 4. vm_call(x):
    #    return native_helper(x + 5) * 2;
    vcall = [
        ("PUSH_REG", a0),
        ("PUSH_IMM64", 5),
        ("ADD64",),
        ("POP_REG", "r10"),
        ("CALL_NATIVE", helper_va),
        ("PUSH_IMM64", 2),
        ("MUL64",),
        ("POP_REG", "r10"),
        ("POP_REG", "rax"),
        ("EXIT",),
    ]

    return {
        "vm_compute": compute,
        "vm_sum": vsum,
        "vm_mem": vmem,
        "vm_call": vcall,
    }


def build_text_section(text_va, pe_mode, bc_addrs, vm_enter_va):
    # Layout in .text:
    #   oep: call vm_compute / exit (or ret in PE)
    #   native_helper(x): return x ^ 0x1234
    #   vm_compute, vm_sum, vm_mem, vm_call: push imm64 (mov rax, bc; push rax); jmp vm_enter
    buf = bytearray()
    syms = {}

    def pad16():
        while len(buf) % 16 != 0:
            buf.append(0xCC)

    # OEP: calls native_helper(10) and exits/returns
    syms["oep"] = text_va + len(buf)
    if pe_mode:
        buf.extend(mov_ri64("rax", 42))
        buf.extend(b"\xC3")
    else:
        buf.extend(mov_ri32("rdi", 42))
        buf.extend(mov_ri32("rax", 60))
        buf.extend(b"\x0F\x05")  # syscall exit(42)

    pad16()
    syms["native_helper"] = text_va + len(buf)
    arg0 = "rcx" if pe_mode else "rdi"
    buf.extend(mov_rr("rax", arg0))
    buf.extend(b"\x48\x35\x34\x12\x00\x00")  # xor rax, 0x1234
    buf.extend(b"\xC3")  # ret

    for name in ("vm_compute", "vm_sum", "vm_mem", "vm_call"):
        pad16()
        syms[name] = text_va + len(buf)
        # Keep incoming arg regs intact! Push bc_addr via r10/rax (Wait: rax isn't an arg reg in Win64 or SysV)
        buf.extend(mov_ri64("rax", bc_addrs[name]))
        buf.extend(push_reg("rax"))
        buf.extend(mov_ri64("rax", vm_enter_va))
        buf.extend(jmp_r("rax"))

    return bytes(buf), syms


def encrypt_text(vm, raw):
    out = bytearray(raw)
    k = vm["text_key0"]
    for i in range(len(out)):
        out[i] ^= k & 0xFF
        k = (k + vm["text_step"]) & 0xFF
    return bytes(out)


def write_elf(path, seed):
    # ELF64 segments:
    #   PT_LOAD 0: headers + .dynsym + .dynstr + .dynamic (R, 0x400000, file_off 0)
    #   PT_LOAD 1: .text (R|X, 0x401000, file_off 0x1000) -> encrypted in file, decrypted in place!
    #   PT_LOAD 2: .vmp0 (R|X, 0x402000, file_off 0x2000) -> entry / unpacker / VM
    #   PT_DYNAMIC: inside PT_LOAD 0
    base = 0x400000
    text_va = 0x401000
    vmp0_va = 0x402000
    helper_va = text_va + 0x20  # pad16 after OEP (12 bytes -> 0x10..0x20 -> helper at +0x10? Wait let's compute!)

    # Compute exact helper_va by dry-running build_text_section
    dummy_bc = {k: 0 for k in ("vm_compute", "vm_sum", "vm_mem", "vm_call")}
    raw_text_dry, dry_syms = build_text_section(text_va, False, dummy_bc, 0)
    helper_va = dry_syms["native_helper"]
    text_len = len(raw_text_dry)

    vm = build_vm_machine(seed, pe_mode=False)
    progs = make_programs(["rdi", "rsi", "rdx"], helper_va)
    vmp0_bytes, vm_enter_va, unpack_entry_va, bc_addrs = emit_vmp0_code(
        vm, vmp0_va, text_va, lambda: text_len, dry_syms["oep"], helper_va, progs
    )
    raw_text, syms = build_text_section(text_va, False, bc_addrs, vm_enter_va)
    assert len(raw_text) == text_len
    enc_text = encrypt_text(vm, raw_text)

    # Build .dynstr, .dynsym, .dynamic in segment 0 at offset 0x200
    dynstr = bytearray(b"\x00")
    sym_names = ["native_helper", "vm_compute", "vm_sum", "vm_mem", "vm_call"]
    sym_Entries = [b"\x00" * 24]  # STN_UNDEF
    for name in sym_names:
        noff = len(dynstr)
        dynstr.extend(name.encode("ascii") + b"\x00")
        addr = syms[name]
        # Elf64_Sym: st_name(4), st_info(1: STB_GLOBAL<<4 | STT_FUNC=0x12), st_other(1), st_shndx(2), st_value(8), st_size(8)
        sz = 24 if name != "native_helper" else 16
        sym_Entries.append(struct.pack("<IBBHQQ", noff, 0x12, 0, 1, addr, sz))
    dynsym = b"".join(sym_Entries)

    dynsym_off = 0x200
    dynstr_off = dynsym_off + len(dynsym)
    while dynstr_off % 8 != 0:
        dynstr_off += 1
    dynamic_off = dynstr_off + len(dynstr)
    while dynamic_off % 8 != 0:
        dynamic_off += 1

    # DT_SYMTAB=6, DT_STRTAB=5, DT_STRSZ=10, DT_SYMENT=11, DT_NULL=0
    dynamic = b"".join([
        struct.pack("<QQ", 6, base + dynsym_off),
        struct.pack("<QQ", 5, base + dynstr_off),
        struct.pack("<QQ", 10, len(dynstr)),
        struct.pack("<QQ", 11, 24),
        struct.pack("<QQ", 0, 0),
    ])
    seg0_end = dynamic_off + len(dynamic)

    ehsize, phsize = 64, 56
    phnum = 4
    eh = struct.pack(
        "<4sBBBBB7xHHIQQQIHHHHHH",
        b"\x7FELF", 2, 1, 1, 0, 0,
        2, 62, 1, unpack_entry_va, ehsize, 0, 0, ehsize, phsize, phnum, 0, 0, 0
    )
    ph0 = struct.pack("<IIQQQQQQ", 1, 4, 0, base, base, seg0_end, seg0_end, 0x1000)
    ph1 = struct.pack("<IIQQQQQQ", 1, 7, 0x1000, text_va, text_va, len(enc_text), len(enc_text), 0x1000)
    ph2 = struct.pack("<IIQQQQQQ", 1, 5, 0x2000, vmp0_va, vmp0_va, len(vmp0_bytes), len(vmp0_bytes), 0x1000)
    ph_dyn = struct.pack("<IIQQQQQQ", 2, 6, dynamic_off, base + dynamic_off, base + dynamic_off, len(dynamic), len(dynamic), 8)

    vmp0_off = 0x2000
    total_size = vmp0_off + len(vmp0_bytes)
    out = bytearray(total_size)
    out[0:ehsize] = eh
    out[ehsize:ehsize + phsize] = ph0
    out[ehsize + phsize:ehsize + 2 * phsize] = ph1
    out[ehsize + 2 * phsize:ehsize + 3 * phsize] = ph2
    out[ehsize + 3 * phsize:ehsize + 4 * phsize] = ph_dyn
    out[dynsym_off:dynsym_off + len(dynsym)] = dynsym
    out[dynstr_off:dynstr_off + len(dynstr)] = dynstr
    out[dynamic_off:dynamic_off + len(dynamic)] = dynamic
    out[0x1000:0x1000 + len(enc_text)] = enc_text
    out[vmp0_off:vmp0_off + len(vmp0_bytes)] = vmp0_bytes

    open(path, "wb").write(out)


def write_pe(path, seed):
    # PE32+ (x86-64) with .text (encrypted, decrypted in place by .vmp0), .rdata (exports), .vmp0 (stub + VM)
    base = 0x140000000
    text_rva = 0x1000
    rdata_rva = 0x2000
    vmp0_rva = 0x3000
    text_va = base + text_rva
    vmp0_va = base + vmp0_rva

    dummy_bc = {k: 0 for k in ("vm_compute", "vm_sum", "vm_mem", "vm_call")}
    raw_text_dry, dry_syms = build_text_section(text_va, True, dummy_bc, 0)
    helper_va = dry_syms["native_helper"]
    text_len = len(raw_text_dry)

    vm = build_vm_machine(seed, pe_mode=True)
    progs = make_programs(["rcx", "rdx", "r8"], helper_va)
    vmp0_bytes, vm_enter_va, unpack_entry_va, bc_addrs = emit_vmp0_code(
        vm, vmp0_va, text_va, lambda: text_len, dry_syms["oep"], helper_va, progs
    )
    raw_text, syms = build_text_section(text_va, True, bc_addrs, vm_enter_va)
    assert len(raw_text) == text_len
    enc_text = encrypt_text(vm, raw_text)

    # Build .rdata with IMAGE_EXPORT_DIRECTORY (sorted by name!)
    export_names = sorted(["native_helper", "vm_call", "vm_compute", "vm_mem", "vm_sum"])
    nexp = len(export_names)
    dir_size = 40
    eat_off = dir_size
    npt_off = eat_off + 4 * nexp
    ord_off = npt_off + 4 * nexp
    str_off = ord_off + 2 * nexp
    rdata = bytearray(str_off)
    dll_name_rva = rdata_rva + len(rdata)
    rdata.extend(os.path.basename(path).encode("ascii") + b"\x00")
    for i, name in enumerate(export_names):
        struct.pack_into("<I", rdata, eat_off + 4 * i, syms[name] - base)
        struct.pack_into("<I", rdata, npt_off + 4 * i, rdata_rva + len(rdata))
        struct.pack_into("<H", rdata, ord_off + 2 * i, i)
        rdata.extend(name.encode("ascii") + b"\x00")
    # Fill IMAGE_EXPORT_DIRECTORY
    struct.pack_into(
        "<IIHHIIIIIII", rdata, 0,
        0, 0, 0, 0,
        dll_name_rva, 1, nexp, nexp,
        rdata_rva + eat_off, rdata_rva + npt_off, rdata_rva + ord_off
    )

    fa = 0x200
    sa = 0x1000
    def align(v, a):
        return (v + a - 1) & ~(a - 1)

    sec_text = enc_text.ljust(align(len(enc_text), fa), b"\x00")
    sec_rdata = bytes(rdata).ljust(align(len(rdata), fa), b"\x00")
    sec_vmp0 = vmp0_bytes.ljust(align(len(vmp0_bytes), fa), b"\x00")

    sections = [
        (b".text\x00\x00\x00", len(enc_text), text_rva, len(sec_text), 0x400, 0xE0000020),
        (b".rdata\x00\x00", len(rdata), rdata_rva, len(sec_rdata), 0x400 + len(sec_text), 0x40000040),
        (b".vmp0\x00\x00\x00", len(vmp0_bytes), vmp0_rva, len(sec_vmp0), 0x400 + len(sec_text) + len(sec_rdata), 0x60000020),
    ]

    hdr = bytearray(0x400)
    hdr[0:2] = b"MZ"
    pe = 0x40
    struct.pack_into("<I", hdr, 0x3C, pe)
    hdr[pe:pe + 4] = b"PE\0\0"
    # COFF: Machine=0x8664 (AMD64), NumberOfSections=3, SizeOfOptionalHeader=0xF0, Characteristics=0x22 (EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE)
    struct.pack_into("<HHIIIHH", hdr, pe + 4, 0x8664, len(sections), 0, 0, 0, 0xF0, 0x0022)
    opt = pe + 24
    # OptionalHeader64
    struct.pack_into("<HBBIIIII", hdr, opt,
                     0x020B, 1, 0, len(sec_text) + len(sec_vmp0), len(sec_rdata), 0,
                     unpack_entry_va - base, text_rva)
    struct.pack_into("<QIIHHHHHHIIIIHHQQQQII", hdr, opt + 24,
                     base, sa, fa, 6, 0, 0, 0, 6, 0, 0,
                     align(vmp0_rva + len(vmp0_bytes), sa), 0x400, 0,
                     3, 0, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    # DataDirectory[0] = Export Table
    dirs = opt + 112
    struct.pack_into("<II", hdr, dirs, rdata_rva, len(rdata))

    sec_table = opt + 0xF0
    for i, (name, vsize, rva, rsize, foff, flags) in enumerate(sections):
        struct.pack_into("<8sIIIIIIHHI", hdr, sec_table + 40 * i,
                         name, vsize, rva, rsize, foff, 0, 0, 0, 0, flags)

    out = bytes(hdr) + sec_text + sec_rdata + sec_vmp0
    open(path, "wb").write(out)


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    dst = os.path.join(here, "../../protector")
    write_elf(os.path.join(dst, "vmp_elf_1"), seed=101)
    write_elf(os.path.join(dst, "vmp_elf_2"), seed=202)
    write_pe(os.path.join(dst, "vmp_pe_1.exe"), seed=101)
    write_pe(os.path.join(dst, "vmp_pe_2.exe"), seed=202)


if __name__ == "__main__":
    main()
