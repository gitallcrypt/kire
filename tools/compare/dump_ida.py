# Dump what IDA found in a binary, for Kire's comparison with IDA and
# Ghidra (tools/compare/README.md). Run headless, once per binary:
#
#   idat -A -L"OUT\prog.ida.log" -o"OUT\prog.i64" -S"\"dump_ida.py\" \"OUT\prog.ida.jsonl\"" prog
#
# (IDA 9: idat.exe; IDA 8 and older: idat64.exe. run_ida.ps1 does this
# for a folder of binaries.)
#
# Writes OUT\prog.ida.jsonl, one JSON object per line:
#   {"kind": "meta", ...}                   IDA's version, image base, timings
#   {"kind": "function", ...}               one per function: start, chunks,
#                                           name, flags, prototype, the
#                                           decompiled C (or why not), seconds
#   {"kind": "name", "ea": ..., "name": ...} every name IDA gave an address,
#                                           with its C declaration for data
#                                           ("decl": "_DWORD dword_4040;")
#   {"kind": "done", ...}                   counts (missing: the run stopped)
# and beside it prog.ida.types.h (IDA's local types as C) and a copy of
# IDA's defs.h (the macros its C uses: _DWORD, LODWORD, __ROL4__, ...),
# both needed to compile the decompiled C. Nothing here changes the binary.

import json
import os
import shutil
import sys
import time
import traceback

import ida_auto
import ida_bytes
import ida_funcs
import ida_kernwin
import ida_lines
import ida_name
import ida_nalt
import ida_pro
import ida_segment
import ida_typeinf
import idautils
import idc

try:
    import ida_hexrays
except ImportError:  # no decompiler licence for this processor
    ida_hexrays = None


def args():
    a = list(idc.ARGV[1:])
    if not a:
        path = ida_nalt.get_input_file_path() or idc.get_root_filename()
        a = [os.path.splitext(path)[0] + ".ida.jsonl"]
    return a


def file_type():
    try:
        import ida_loader
        return ida_loader.get_file_type_name()
    except Exception:
        return None


def lvars(cf, f=None):
    """The decompiled function's variables: name, type, parameter or not,
    where it lives (stack offset or register), named by a person or not;
    for scoring names and types against the debug information. A stack
    variable's slot also as the offset from the stack pointer on entry
    (`entry_off`, where the return address is: the debug information's
    and the other tools' measure), with what it is worked out from."""
    out = []
    try:
        delta = cf.get_stkoff_delta()
    except Exception:
        delta = None
    try:
        import ida_frame
        retaddr = ida_frame.frame_off_retaddr(f) if f is not None else None
    except Exception:
        retaddr = None
    try:
        for lv in cf.get_lvars():
            v = {"name": lv.name, "type": str(lv.type()), "arg": bool(lv.is_arg_var)}
            try:
                if lv.is_stk_var():
                    v["stkoff"] = lv.get_stkoff()
                    if delta is not None and retaddr is not None:
                        v["stkoff_delta"] = delta
                        v["retaddr_off"] = retaddr
                        v["entry_off"] = lv.get_stkoff() + delta - retaddr
                elif lv.is_reg_var():
                    v["reg"] = lv.get_reg1()
                v["user_name"] = bool(lv.has_user_name)
            except Exception:
                pass
            out.append(v)
    except Exception as e:
        out.append({"error": str(e)})
    return out


def f_items(f):
    for s, e in idautils.Chunks(f.start_ea):
        for ea in idautils.Heads(s, e):
            yield ea


def data_decl(ea, name):
    """The C declaration of the data at `ea` (`char *progname;`), or of
    the import there (`char *strerror(int errnum);`), from the type IDA
    has for it, else its guess, else its item's size; None for code."""
    flags = ida_bytes.get_flags(ea)
    if ida_bytes.is_code(flags):
        return None
    tif = ida_typeinf.tinfo_t()
    ok = ida_nalt.get_tinfo(tif, ea)
    if not ok:
        try:
            ok = ida_typeinf.guess_tinfo(tif, ea) == ida_typeinf.GUESS_FUNC_OK
        except Exception:
            ok = False
    # (An import's type is a function's: its prototype, which C that
    # calls it needs.)
    if ok:
        try:
            s = ida_typeinf.print_tinfo("", 0, 0, ida_typeinf.PRTYPE_1LINE | ida_typeinf.PRTYPE_SEMI, tif, name, "")
            if s:
                return ida_lines.tag_remove(s)
        except Exception:
            pass
    size = ida_bytes.get_item_size(ea)
    if ida_bytes.is_strlit(flags):
        return "char %s[%d];" % (name, size)
    if ida_bytes.is_off0(flags):
        return "void *%s;" % name
    base = {1: "_BYTE", 2: "_WORD", 4: "_DWORD", 8: "_QWORD", 16: "_OWORD"}
    if ida_bytes.is_float(flags):
        return "float %s;" % name
    if ida_bytes.is_double(flags):
        return "double %s;" % name
    if size in base:
        return "%s %s;" % (base[size], name)
    return "_BYTE %s[%d];" % (name, max(1, size))


def main():
    t0 = time.time()
    out = args()[0]
    base = os.path.splitext(out)[0]
    if base.endswith(".ida"):
        base = base[:-4]
    ida_auto.auto_wait()
    t_analysis = time.time() - t0
    hexrays = bool(ida_hexrays and ida_hexrays.init_hexrays_plugin())
    w = open(out, "w", encoding="utf-8", newline="\n")

    def put(obj):
        w.write(json.dumps(obj, ensure_ascii=False) + "\n")

    put({
        "kind": "meta",
        "tool": "ida",
        "version": ida_kernwin.get_kernel_version(),
        "hexrays": ida_hexrays.get_hexrays_version() if hexrays else None,
        "input": ida_nalt.get_input_file_path(),
        "sha256": (ida_nalt.retrieve_input_file_sha256() or b"").hex(),
        "imagebase": ida_nalt.get_imagebase(),
        "analysis_seconds": round(t_analysis, 3),
        "file_type": file_type(),
    })

    n_funcs = n_ok = 0
    data_refs = set()
    t_dec = time.time()
    for ea in idautils.Functions():
        f = ida_funcs.get_func(ea)
        if f is None:
            continue
        seg = ida_segment.getseg(ea)
        if seg is not None and seg.type == ida_segment.SEG_XTRN:
            continue  # imports
        n_funcs += 1
        rec = {
            "kind": "function",
            "start": f.start_ea,
            "end": f.end_ea,
            "chunks": [[s, e] for s, e in idautils.Chunks(ea)],
            "name": ida_funcs.get_func_name(ea),
            "segment": ida_segment.get_segm_name(seg) if seg else None,
            "library": bool(f.flags & ida_funcs.FUNC_LIB),
            "thunk": bool(f.flags & ida_funcs.FUNC_THUNK),
            "noreturn": bool(f.flags & ida_funcs.FUNC_NORET),
            "prototype": idc.get_type(ea),
            "user_name": bool(ida_bytes.has_user_name(ida_bytes.get_flags(ea))),
        }
        if hexrays:
            t = time.time()
            try:
                fail = ida_hexrays.hexrays_failure_t()
                cf = ida_hexrays.decompile(f, fail)
                if cf is None:
                    rec["error"] = fail.desc() if hasattr(fail, "desc") else str(fail.str)
                else:
                    rec["c"] = str(cf)
                    try:
                        rec["c_prototype"] = ida_lines.tag_remove(cf.print_dcl())
                    except Exception:
                        pass
                    rec["vars"] = lvars(cf, f)
                    # (The data its C names, for their declarations.)
                    for item in f_items(f):
                        for x in idautils.DataRefsFrom(item):
                            if ida_funcs.get_func(x) is None:
                                data_refs.add(x)
                    n_ok += 1
            except Exception as e:  # DecompilationFailure and the rest
                rec["error"] = "%s: %s" % (type(e).__name__, e)
            rec["seconds"] = round(time.time() - t, 4)
        put(rec)
    t_dec = time.time() - t_dec

    # Every name, and for data the declaration IDA's C needs to compile
    # (its type there); the dummy names of data the C refers to too
    # (`dword_4040`, `off_5060`: not in Names()).
    n_names = 0
    seen = set()
    for ea, name in idautils.Names():
        rec = {"kind": "name", "ea": ea, "name": name}
        d = data_decl(ea, name)
        if d:
            rec["decl"] = d
        put(rec)
        seen.add(ea)
        n_names += 1
    for ea in sorted(data_refs - seen):
        name = ida_name.get_name(ea)
        if not name:
            continue
        rec = {"kind": "name", "ea": ea, "name": name, "dummy": True}
        d = data_decl(ea, name)
        if d:
            rec["decl"] = d
        put(rec)
        n_names += 1

    # Local types as C (structs the decompiled code uses).
    types_ok = False
    try:
        limit = (ida_typeinf.get_ordinal_limit(None) if hasattr(ida_typeinf, "get_ordinal_limit")
                 else ida_typeinf.get_ordinal_qty(None) + 1)
        ordinals = ",".join(str(i) for i in range(1, limit))
        flags = getattr(idc, "PDF_INCL_DEPS", 1) | getattr(idc, "PDF_DEF_FWD", 2)
        decls = idc.print_decls(ordinals, flags) if ordinals else ""
        open(base + ".ida.types.h", "w", encoding="utf-8", newline="\n").write(decls or "")
        types_ok = True
    except Exception:
        open(base + ".ida.types.err", "w").write(traceback.format_exc())

    # IDA's defs.h, for compiling.
    defs = None
    try:
        import ida_diskio
        # (IDA 9 keeps it with the SDK, if installed.)
        for d in (ida_diskio.idadir("plugins"), ida_diskio.idadir(""),
                  os.path.join(ida_diskio.idadir(""), "sdk", "include"),
                  os.path.join(ida_diskio.idadir("plugins"), "hexrays_sdk", "include")):
            p = os.path.join(d, "defs.h")
            if os.path.exists(p):
                defs = p
                shutil.copyfile(p, os.path.join(os.path.dirname(os.path.abspath(out)), "ida-defs.h"))
                break
    except Exception:
        pass

    put({
        "kind": "done",
        "functions": n_funcs,
        "decompiled": n_ok,
        "names": n_names,
        "types": types_ok,
        "defs_h": defs,
        "decompile_seconds": round(t_dec, 3),
        "seconds": round(time.time() - t0, 3),
    })
    w.close()


try:
    main()
except Exception:
    with open(args()[0] + ".error.txt", "w") as e:
        e.write(traceback.format_exc())
finally:
    # Run headless with an output path: leave IDA (the database is kept
    # where -o says). Run from File > Script file, IDA stays open.
    if idc.ARGV[1:]:
        ida_pro.qexit(0)
