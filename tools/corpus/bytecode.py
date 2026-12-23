#!/usr/bin/env python3
"""Kire's Lua and WebAssembly decompilers measured.

Lua, on Lua's own test suite.

Each test file of Lua's `testes/` is compiled with that version's `luac`
(with its debug information, and stripped with `-s`), and Kire's
decompiled Lua is checked three ways:

- functions: each function of the chunk (`kire --functions`) decompiled
  on its own (`kire --decompile=ADDRESS`) and given to `luac -p`: does it
  parse;
- the file: the whole chunk decompiled (`kire --decompile`), given to
  `luac -p`;
- run: the file as decompiled run in a copy of `testes/` with that
  version's `lua`, against the original bytecode run the same way. The
  tests check themselves (`assert`), so a run that ends without an error
  is the verdict "the same" (three runs, `--runs`, each must: some tests
  draw random numbers); a file whose original doesn't pass here is left
  out ("no verdict").

WebAssembly, on C programs built with clang for WASI (`wasm32-wasi`):
each function decompiled (`kire --decompile=ADDRESS`) and compiled as C
for the same target (`clang -fsyntax-only`), after the module's own
declarations (its imports and globals, as Kire writes them) and a
prototype of each of its functions.

    tools/corpus/bytecode.py                       # both
    tools/corpus/bytecode.py --what lua --versions 5.4 --only sort,strings
    tools/corpus/bytecode.py --what wasm
    KIRE=target/release/kire tools/corpus/bytecode.py --json target/bytecode-result.json

Needs `lua5.x` and `luac5.x` on PATH, clang with WASI's C library
(`tools/setup/wsl-setup.sh`), and git (the sources come from their
repositories, at fixed tags). The programs run are Lua's tests, inside
Lua's own VM, on Linux.
"""

import argparse
import collections
import concurrent.futures
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))

# Version -> the tag of Lua's repository whose testes/ is used.
LUA_TAGS = {"5.4": "v5.4.7", "5.3": "v5.3.6"}
# Test files not run on their own: the driver, and the ones that take
# minutes or gigabytes.
LUA_SKIP = {"all", "heavy", "big", "verybig"}
TIMEOUT = 60


# Memory a test run may take (a decompiled loop that never ends may build
# tables until the machine runs out): 1 GB.
RUN_MEMORY = 1 << 30


def limit_memory():
    import resource
    resource.setrlimit(resource.RLIMIT_AS, (RUN_MEMORY, RUN_MEMORY))


def run(argv, timeout=TIMEOUT, **kw):
    try:
        return subprocess.run(argv, capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=timeout, **kw)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(argv, -9, "", "timeout")


def fetch_tests(version, src_root):
    """Lua's repository at the version's tag; its testes/ folder."""
    tag = LUA_TAGS[version]
    dst = os.path.join(src_root, f"lua-{tag}")
    if not os.path.isdir(os.path.join(dst, "testes")):
        shutil.rmtree(dst, ignore_errors=True)
        r = run(["git", "clone", "-q", "--depth", "1", "--branch", tag,
                 "https://github.com/lua/lua.git", dst], timeout=600)
        if r.returncode != 0:
            sys.exit(f"git clone of Lua {tag} failed: {r.stderr.strip()}")
    return os.path.join(dst, "testes")


def first_error(stderr):
    """A parse or run error without its file and line, to group by."""
    line = next((l for l in stderr.strip().splitlines() if l.strip()), "")
    line = re.sub(r"^\S*luac?[0-9.]*: ", "", line)
    line = re.sub(r"^[^:\s]*:\d+: ", "", line)
    line = re.sub(r"'L_\d+'", "'L_N'", line)
    line = re.sub(r"\bline \d+\b", "line N", line)
    line = re.sub(r"near '[^']*'", "near '...'", line)
    return line[:160]


def body(kire_out):
    """Kire's output without its header (`FILE: file format ...`)."""
    lines = kire_out.splitlines()
    i = 0
    while i < len(lines) and (not lines[i].strip() or "file format" in lines[i]):
        i += 1
    return "\n".join(lines[i:]) + "\n"


def functions_of(kire, luac_file):
    r = run([kire, "--functions", luac_file])
    out = []
    for line in r.stdout.splitlines():
        m = re.match(r"^([0-9a-f]{8})\s+[0-9a-f]+\s+\.luac\s+\S+\s+\d+\s+\d+\s+(.*?)(\s+\[exported\])?$", line)
        if m:
            out.append((int(m.group(1), 16), m.group(2)))
    return out


def parses(luac, text, work, name):
    path = os.path.join(work, name)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    r = run([luac, "-p", path])
    return r.returncode == 0, first_error(r.stderr)


def as_chunk(text):
    """A function's text (`function NAME(...)`) made a chunk luac takes: its
    name, which may be any label (`<main>`, `func_L12`), replaced."""
    lines = text.splitlines()
    if lines and lines[0].startswith("function "):
        lines[0] = re.sub(r"^function [^(]*\(", "function __f(", lines[0])
    elif lines and lines[0].startswith("-- <main>"):
        lines = lines[1:]
    return "\n".join(lines) + "\n"


def measure_file(kire, version, tests, name, strip, work_root, runs=3):
    luac, lua = f"luac{version}", f"lua{version}"
    work = tempfile.mkdtemp(prefix=f"{name}-", dir=work_root)
    res = {"file": name, "version": version, "stripped": strip}
    bc = os.path.join(work, f"{name}.luac")
    r = run([luac, *(["-s"] if strip else []), "-o", bc, os.path.join(tests, f"{name}.lua")])
    if r.returncode != 0:
        res["error"] = f"luac: {first_error(r.stderr)}"
        return res
    # The functions, one at a time.
    funcs = functions_of(kire, bc)
    res["functions"] = len(funcs)
    ok, errs = 0, []
    for addr, fname in funcs:
        r = run([kire, f"--decompile={addr:#x}", bc])
        text = body(r.stdout)
        if r.returncode != 0 or not text.strip():
            errs.append({"function": fname, "error": "kire: " + first_error(r.stderr or "no output")})
            continue
        good, err = parses(luac, as_chunk(text), work, "one.lua")
        if good:
            ok += 1
        else:
            errs.append({"function": fname, "error": err})
    res["functions_parse"] = ok
    res["function_errors"] = errs
    # The whole file.
    r = run([kire, "--decompile", bc])
    text = body(r.stdout)
    res["decompiled_lines"] = text.count("\n")
    if r.returncode != 0:
        res["file_parses"] = False
        res["file_error"] = "kire: " + first_error(r.stderr)
        return res
    good, err = parses(luac, text, work, "whole.lua")
    res["file_parses"] = good
    if not good:
        res["file_error"] = err
    # Run: the original bytecode, then the decompiled file, each in its own
    # copy of the tests' folder (they write files there).
    def run_in_copy(script_path, tag):
        d = os.path.join(work, tag)
        shutil.copytree(tests, d, symlinks=True)
        dst = os.path.join(d, os.path.basename(script_path))
        shutil.copyfile(script_path, dst)
        return run([lua, "-e", "_port=true; _soft=true", os.path.basename(dst)], cwd=d, preexec_fn=limit_memory)
    o = run_in_copy(bc, "orig")
    res["original_passes"] = o.returncode == 0
    if not res["original_passes"]:
        res["verdict"] = "no verdict"
        res["original_error"] = first_error(o.stderr)
    elif not good:
        res["verdict"] = "doesn't parse"
    else:
        whole = os.path.join(work, f"{name}.dec.lua")
        shutil.move(os.path.join(work, "whole.lua"), whole)
        # (Several times: some tests draw random numbers, and a mistake
        # can show only with some of them.)
        for k in range(max(1, runs)):
            d = run_in_copy(whole, f"dec{k}")
            if d.returncode != 0:
                break
        res["verdict"] = "same" if d.returncode == 0 else "differs"
        if d.returncode != 0:
            res["run_error"] = first_error(d.stderr)
            if k:
                res["run_error_after"] = k
    shutil.rmtree(work, ignore_errors=True)
    return res


def summary(results):
    by = collections.OrderedDict()
    for r in results:
        k = (r["version"], "stripped" if r["stripped"] else "debug")
        s = by.setdefault(k, collections.Counter())
        s["files"] += 1
        s["functions"] += r.get("functions", 0)
        s["functions_parse"] += r.get("functions_parse", 0)
        s["files_parse"] += bool(r.get("file_parses"))
        s[r.get("verdict", "error")] += 1
    return by


# C programs built for WASI: name, repository, tag, sources (from the
# checkout), flags. (WASI has no signals, process clocks or owners: their
# emulations, and `fchmod`/`fchown` that do nothing.)
WASM_PROGRAMS = [
    ("zlib", "https://github.com/madler/zlib.git", "v1.3.1",
     ["test/minigzip.c"] + [f"{f}.c" for f in ("adler32 crc32 deflate infback inffast inflate inftrees trees "
                                                "zutil compress uncompr gzclose gzlib gzread gzwrite").split()],
     ["-DZ_HAVE_UNISTD_H", "-I", "."]),
    ("bzip2", "https://github.com/libarchive/bzip2.git", "bzip2-1.0.8",
     ["bzip2.c", "blocksort.c", "huffman.c", "crctable.c", "randtable.c", "compress.c", "decompress.c", "bzlib.c"],
     ["-D_FILE_OFFSET_BITS=64", "-D_WASI_EMULATED_SIGNAL", "-D_WASI_EMULATED_PROCESS_CLOCKS",
      "-Dfchmod(f,m)=0", "-Dfchown(f,u,g)=0", "-lwasi-emulated-signal", "-lwasi-emulated-process-clocks"]),
    ("lz4", "https://github.com/lz4/lz4.git", "v1.9.4",
     ["programs/lz4cli.c", "programs/lz4io.c", "programs/bench.c", "programs/datagen.c",
      "lib/lz4.c", "lib/lz4hc.c", "lib/lz4frame.c", "lib/xxhash.c"],
     ["-I", "lib", "-D_WASI_EMULATED_SIGNAL", "-D_WASI_EMULATED_PROCESS_CLOCKS",
      "-Dchmod(f,m)=0", "-Dchown(f,u,g)=0", "-lwasi-emulated-signal", "-lwasi-emulated-process-clocks"]),
    # (Lua: floats, a large `switch`, calls through pointers. WASI has no
    # `setjmp`: a stand-in that aborts on `longjmp`, so a Lua error or a
    # coroutine's yield ends the run; no `system`, `tmpnam`, `tmpfile`.)
    ("lua", "https://github.com/lua/lua.git", "v5.4.7",
     ["onelua.c", "kire-wasi/tmpfile.c"],
     ["-Ikire-wasi", "-D_WASI_EMULATED_SIGNAL", "-D_WASI_EMULATED_PROCESS_CLOCKS", "-Dl_system(c)=(-1)",
      "-Dlua_tmpnam(b,e)={e=1;}", "-DLUA_TMPNAMBUFSIZE=32", "-lm", "-lwasi-emulated-signal",
      "-lwasi-emulated-process-clocks"]),
]
# Files written into a checkout before it is built.
WASM_EXTRA = {
    "lua": {
        "kire-wasi/setjmp.h": "#ifndef KIRE_WASI_SETJMP\n#define KIRE_WASI_SETJMP\n#include <stdlib.h>\n"
                              "typedef int jmp_buf[1];\n#define setjmp(b) 0\n#define longjmp(b, v) abort()\n#endif\n",
        "kire-wasi/tmpfile.c": "#include <stdio.h>\nFILE *tmpfile(void) { return 0; }\n",
    },
}
WASM_CFLAGS = ["--target=wasm32-wasi", "-O2", "-g"]

# A function definition's first line as Kire writes it (`int32_t f(int32_t
# p0) {`, perhaps after `/* export */`).
WASM_DEF = re.compile(r"^(?:/\* export \*/ )?([A-Za-z_][\w ]*?[\w*])\s*\b([A-Za-z_][\w.$]*)\((.*)\) \{$")


def wasm_build(name, url, tag, sources, flags, root):
    """The program built for WASI, or None (and why)."""
    src = os.path.join(root, "src", f"{name}-{tag}")
    if not os.path.isdir(src):
        r = run(["git", "clone", "-q", "--depth", "1", "--branch", tag, url, src], timeout=600)
        if r.returncode != 0:
            return None, f"git clone: {r.stderr.strip()[:200]}"
    for rel, text in WASM_EXTRA.get(name, {}).items():
        os.makedirs(os.path.dirname(os.path.join(src, rel)), exist_ok=True)
        with open(os.path.join(src, rel), "w") as f:
            f.write(text)
    out = os.path.join(root, "wasm", f"{name}.wasm")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    if not os.path.exists(out):
        libs = [f for f in flags if f.startswith("-l")]
        r = run(["clang", *WASM_CFLAGS, *[f for f in flags if not f.startswith("-l")], "-o", out, *sources, *libs],
                cwd=src, timeout=600)
        if r.returncode != 0:
            return None, f"clang: {first_error(r.stderr)}"
    return out, None


def wasm_split(text):
    """Kire's module text: its declarations (before the first function) and
    its functions (name -> text)."""
    lines = text.splitlines()
    head, funcs, cur, name = [], {}, None, None
    for line in lines:
        m = WASM_DEF.match(line) if cur is None else None
        # (`static void __wasm_init_data(void) {`: Kire's own helper, among
        # the declarations, not the program's first function.)
        if m and not m.group(1).startswith("static"):
            cur, name = [line], m.group(2)
            continue
        if cur is not None:
            cur.append(line)
            if line == "}":
                funcs[name] = "\n".join(cur) + "\n"
                cur = None
            continue
        if not funcs and "file format" not in line:
            head.append(line)
    return "\n".join(head) + "\n", funcs


def wasm_prototype(text):
    m = WASM_DEF.match(text.splitlines()[0])
    return f"{m.group(1)} {m.group(2)}({m.group(3) or 'void'});" if m else ""


def measure_wasm(kire, root, jobs):
    results = []
    for name, url, tag, sources, flags in WASM_PROGRAMS:
        wasm, why = wasm_build(name, url, tag, sources, flags, root)
        res = {"program": name}
        results.append(res)
        if not wasm:
            res["error"] = why
            continue
        found = re.findall(r"^[0-9a-f]{8}\s", run([kire, "--functions", wasm]).stdout, re.M)
        whole = run([kire, "--decompile", wasm], timeout=600)
        head, funcs = wasm_split(whole.stdout)
        res["functions"] = len(found)
        res["decompiled"] = len(funcs)
        protos = "\n".join(wasm_prototype(t) for t in funcs.values())
        preamble = "#include <stdint.h>\n" + head + "\n" + protos + "\n"
        work = tempfile.mkdtemp(prefix=f"kire-wasm-{name}-")

        def one(item):
            i, (fname, text) = item
            path = os.path.join(work, f"f{i}.c")
            with open(path, "w", encoding="utf-8") as f:
                f.write(preamble + text)
            r = run(["clang", "--target=wasm32-wasi", "-ffreestanding", "-fsyntax-only", "-w", path])
            if r.returncode == 0:
                return fname, None
            err = next((l for l in r.stderr.splitlines() if "error:" in l), "error")
            err = re.sub(r"^.*?error: ", "", err)
            err = re.sub(r"'[^']*'", "'...'", err)
            return fname, err
        ok, errs = 0, collections.Counter()
        examples = {}
        with concurrent.futures.ThreadPoolExecutor(jobs) as ex:
            for fname, err in ex.map(one, enumerate(funcs.items())):
                if err is None:
                    ok += 1
                else:
                    errs[err] += 1
                    examples.setdefault(err, fname)
        shutil.rmtree(work, ignore_errors=True)
        res["compile"] = ok
        res["first_errors"] = [{"error": e, "count": n, "example": examples[e]} for e, n in errs.most_common()]
    return results


# What each WebAssembly program is run with: arguments, and stdin: the
# input file, (False) what the original's first run wrote: compressed and
# back, or a file of this folder by name (Lua's script).
WASM_RUNS = {
    "zlib": [(["minigzip"], True), (["minigzip", "-9"], True), (["minigzip", "-d"], False)],
    "bzip2": [(["bzip2", "-c"], True), (["bzip2", "-c", "-1"], True), (["bzip2", "-dc"], False)],
    "lz4": [(["lz4", "-c"], True), (["lz4", "-c", "-9"], True), (["lz4", "-dc"], False)],
    "lua": [(["lua", "-"], "wasm-input.lua")],
}


def wasm_layout(path):
    """A module's memory: its initial pages and its active data segments
    (offset, bytes)."""
    data = open(path, "rb").read()
    pos = 8
    pages, segs = 0, []

    def leb(p):
        v = sh = 0
        while True:
            b = data[p]
            p += 1
            v |= (b & 0x7F) << sh
            sh += 7
            if b < 0x80:
                return v, p
    while pos < len(data):
        sid = data[pos]
        size, p = leb(pos + 1)
        end = p + size
        if sid == 5:
            _, p = leb(p)
            flags = data[p]
            pages, p = leb(p + 1)
        elif sid == 11:
            n, p = leb(p)
            for _ in range(n):
                flags, p = leb(p)
                if flags == 1:
                    ln, p = leb(p)
                    p += ln
                    continue
                if flags == 2:
                    _, p = leb(p)
                if data[p] != 0x41:  # i32.const
                    return pages, None
                off, p = leb(p + 1)  # (offsets here are small and positive)
                p += 1  # end
                ln, p = leb(p)
                segs.append((off, data[p:p + ln]))
                p += ln
        pos = end
    return pages, segs


def wasm_recompile(c_text, out, base_pages):
    """The module's decompiled C built again as a module (above the
    original's memory, which the run fills with its data)."""
    src = out + ".c"
    with open(src, "w", encoding="utf-8") as f:
        f.write("#include <stdint.h>\n" + c_text)
    base = 64 << 20
    # (Names wasm-ld makes itself, which the module's own functions had:
    # renamed in the build.)
    reserved = [f"-D{n}=kire_{n}" for n in ("__wasm_call_ctors", "__wasm_call_dtors", "__wasm_apply_data_relocs",
                                            "__wasm_init_memory", "__wasm_init_tls")]
    r = run(["clang", "--target=wasm32-wasi", "-O1", "-mbulk-memory", "-ffreestanding", "-nostdlib", "-w", *reserved,
             "-Wl,--no-entry", "-Wl,--export=_start", "-Wl,--export-memory", f"-Wl,--global-base={base}",
             f"-Wl,--initial-memory={max(base + (16 << 20), base_pages << 16)}", "-Wl,--allow-undefined",
             "-o", out, src], timeout=600)
    return r.returncode == 0, first_error(r.stderr)


def wasm_run(path, args, stdin_bytes, segs):
    """Run a module's `_start` under WASI (wasmtime) with `args` and stdin;
    its exit code and stdout. With `segs`, its memory gets the original's
    data first."""
    import wasmtime
    work = tempfile.mkdtemp(prefix="kire-wasm-run-")
    inp, outp = os.path.join(work, "in"), os.path.join(work, "out")
    with open(inp, "wb") as f:
        f.write(stdin_bytes)
    # (A loop that never ends stops when the fuel runs out: ten billion
    # instructions, far more than the original takes.)
    conf = wasmtime.Config()
    conf.consume_fuel = True
    engine = wasmtime.Engine(conf)
    store = wasmtime.Store(engine)
    store.set_fuel(10_000_000_000)
    cfg = wasmtime.WasiConfig()
    cfg.argv = args
    cfg.stdin_file = inp
    cfg.stdout_file = outp
    store.set_wasi(cfg)
    store.set_limits(memory_size=1 << 30)
    linker = wasmtime.Linker(engine)
    linker.define_wasi()
    code = 0
    try:
        inst = linker.instantiate(store, wasmtime.Module.from_file(engine, path))
        if segs:
            mem = inst.exports(store)["memory"]
            for off, b in segs:
                mem.write(store, b, off)
        inst.exports(store)["_start"](store)
    except wasmtime.ExitTrap as e:
        code = e.code
    except Exception as e:  # a trap: the code went wrong
        code = f"trap: {str(e).splitlines()[0][:120]}"
    out = open(outp, "rb").read() if os.path.exists(outp) else b""
    shutil.rmtree(work, ignore_errors=True)
    return code, out


def measure_wasm_runs(kire, root, results):
    """Each program as decompiled, built again and run against the original
    on the same input: the same exit code and output."""
    sample = os.path.join(ROOT, "docs", "measuring.md")
    inp = open(sample, "rb").read()
    for res in results:
        name = res["program"]
        wasm = os.path.join(root, "wasm", f"{name}.wasm")
        if "error" in res or not os.path.exists(wasm):
            continue
        pages, segs = wasm_layout(wasm)
        text = run([kire, "--decompile", wasm], timeout=600).stdout
        text = text[text.find("// Decompiled"):]
        rec = os.path.join(root, "wasm", f"{name}.rec.wasm")
        ok, err = wasm_recompile(text, rec, pages)
        res["rebuilt"] = ok
        if not ok:
            res["rebuild_error"] = err
            continue
        runs = []
        first = None
        for args, from_input in WASM_RUNS.get(name, []):
            # (The sample, the first run's output, or a file of this folder.)
            if isinstance(from_input, str):
                stdin = open(os.path.join(HERE, from_input), "rb").read()
            else:
                stdin = inp if from_input else (first or b"")
            a = wasm_run(wasm, args, stdin, None)
            b = wasm_run(rec, args, stdin, segs)
            if first is None:
                first = a[1]
            runs.append({"args": " ".join(args), "same": a == b,
                         "original": str(a[0]), "rebuilt": str(b[0]),
                         "output": [len(a[1]), len(b[1])]})
        res["runs"] = runs


def print_wasm(results):
    print("WebAssembly (clang, wasm32-wasi, -O2):")
    for r in results:
        if "error" in r:
            print(f"  {r['program']:8} not built: {r['error']}")
            continue
        print(f"  {r['program']:8} functions {r['functions']}, decompiled {r['decompiled']}, "
              f"compile {r['compile']} of {r['decompiled']}")
        if r.get("rebuilt") is False:
            print(f"           built again: no ({r['rebuild_error']})")
        for run_ in r.get("runs", []):
            verdict = "the same" if run_["same"] else \
                f"differs (exit {run_['original']} -> {run_['rebuilt']}, output {run_['output'][0]} -> {run_['output'][1]} bytes)"
            print(f"           run `{run_['args']}`: {verdict}")
    errs = collections.Counter()
    ex = {}
    for r in results:
        for e in r.get("first_errors", []):
            errs[e["error"]] += e["count"]
            ex.setdefault(e["error"], f"{r['program']}:{e['example']}")
    if errs:
        print("  Functions that don't compile, by first error:")
        for e, n in errs.most_common(12):
            print(f"    {n:5}  {e}  (e.g. {ex[e]})")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--what", default="lua,wasm", help="lua, wasm or both (default)")
    ap.add_argument("--versions", default="5.4,5.3", help="Lua versions (default 5.4,5.3)")
    ap.add_argument("--only", help="test files, by name (sort,strings)")
    ap.add_argument("--out", default=os.path.join(HERE, "out"), help="where Lua's sources go (default tools/corpus/out)")
    ap.add_argument("--json", help="write every file's results here")
    ap.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 2) - 2))
    ap.add_argument("--debug-only", action="store_true", help="not the stripped (-s) builds")
    ap.add_argument("--runs", type=int, default=3,
                    help="run each decompiled Lua file this many times (default 3): \"the same\" only if every run is")
    a = ap.parse_args()
    kire = os.environ.get("KIRE") or os.path.join(ROOT, "target", "release", "kire")
    if not os.path.exists(kire):
        sys.exit(f"no {kire}: build it first (cargo build --release) or set KIRE")
    what = set(a.what.split(","))
    out = {}
    if "wasm" in what:
        if not shutil.which("clang"):
            sys.exit("no clang on PATH (tools/setup/wsl-setup.sh)")
        wasm = measure_wasm(kire, a.out, a.jobs)
        try:
            import wasmtime  # noqa: F401
            measure_wasm_runs(kire, a.out, wasm)
        except ImportError:
            print("(no wasmtime for Python: the programs not run; tools/setup/wsl-setup.sh)")
        print_wasm(wasm)
        out["wasm"] = wasm
    if "lua" not in what:
        if a.json:
            with open(a.json, "w") as f:
                json.dump(out, f, indent=1)
        return
    versions = [v for v in a.versions.split(",") if v]
    for v in versions:
        if v not in LUA_TAGS:
            sys.exit(f"Lua {v}: no tests known (have {', '.join(LUA_TAGS)})")
        for t in (f"lua{v}", f"luac{v}"):
            if not shutil.which(t):
                sys.exit(f"no {t} on PATH (tools/setup/wsl-setup.sh)")
    only = set(a.only.split(",")) if a.only else None
    src_root = os.path.join(a.out, "src")
    os.makedirs(src_root, exist_ok=True)
    work_root = tempfile.mkdtemp(prefix="kire-bytecode-")
    jobs = []
    for v in versions:
        tests = fetch_tests(v, src_root)
        names = sorted(f[:-4] for f in os.listdir(tests) if f.endswith(".lua"))
        for n in names:
            if n in LUA_SKIP or (only and n not in only):
                continue
            for strip in ([False] if a.debug_only else [False, True]):
                jobs.append((v, tests, n, strip))
    t0 = time.time()
    results = []
    with concurrent.futures.ThreadPoolExecutor(a.jobs) as ex:
        futs = [ex.submit(measure_file, kire, v, tests, n, strip, work_root, a.runs) for v, tests, n, strip in jobs]
        for f in futs:
            results.append(f.result())
    shutil.rmtree(work_root, ignore_errors=True)
    print(f"Lua: {len(results)} test files in {time.time() - t0:.0f} s")
    print(f"  {'version':12} {'functions parse':>18} {'files parse':>12} {'same':>5} {'differ':>6} {'no verdict':>10}")
    for (v, kind), s in summary(results).items():
        print(f"  {v + ' ' + kind:12} {s['functions_parse']:>7} of {s['functions']:<7} {s['files_parse']:>5} of {s['files']:<4}"
              f" {s['same']:>5} {s['differs']:>6} {s['no verdict']:>10}")
    errs = collections.Counter()
    for r in results:
        for e in r.get("function_errors", []):
            errs[e["error"]] += 1
    if errs:
        print("  Functions that don't parse, by first error:")
        for e, n in errs.most_common(12):
            print(f"    {n:5}  {e}")
    runs = collections.Counter(r.get("run_error") for r in results if r.get("verdict") == "differs")
    if runs:
        print("  Files that run differently, by error:")
        for e, n in runs.most_common(8):
            print(f"    {n:5}  {e}")
    if a.json:
        out["lua"] = {"files": results, "summary": {f"{v} {k}": dict(s) for (v, k), s in summary(results).items()}}
        with open(a.json, "w") as f:
            json.dump(out, f, indent=1)


if __name__ == "__main__":
    main()
