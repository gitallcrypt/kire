#!/usr/bin/env python3
"""Benchmark kire's disassembler and decompiler on known programs.

Builds the programs in src/ with every compiler found (gcc and clang at -O0
and -O2, the AArch64 and MinGW cross compilers at -O2), all with debug
information, then measures:

- disassembly: kire -d against GNU objdump -d (the matching objdump for
  each target), line by line, in AT&T and Intel syntax;
- decompilation: `kire db check-decompiler --json` (calls, statement
  order and control flow against the source), and warning signs in the
  decompiled code (__asm, goto, __unknown, stack notes).

    tools/bench/bench.py                       # build, measure, compare with baseline.json
    tools/bench/bench.py --save                # ... and make this the new baseline
    tools/bench/bench.py --show gcc-O2/04_switch:tokens   # one function: source, decompiled
    tools/bench/bench.py --msvc http://localhost:8765/mcp  # fetch MSVC builds (see below)

MSVC builds come from a compile server (tools/compile-mcp) on a Windows
machine with the EWDK or Visual Studio: `--msvc URL` sends the programs to it,
builds them for x64 (/Od and /O2) and x86 (/O2), saves the .exe and .pdb files
in --out/msvc-*/ and stops. It needs only Python, so it can run on the Windows
machine itself. Later runs (anywhere) include the msvc-* directories found in
--out, compared with the MinGW objdumps.

Nothing here is needed to build or test Kire; it is a yardstick for
changing the decompiler.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
SRC = os.path.join(HERE, "src")
# (Not `RSOBJDUMP`, the old name: see corpus.py.)
if os.environ.get("RSOBJDUMP") and not os.environ.get("KIRE"):
    sys.exit("RSOBJDUMP is no longer read (the rsobjdump command is gone since change 771): set KIRE to the kire binary instead")
RSO = os.environ.get("KIRE") or os.path.join(ROOT, "target", "release", "kire")

# name, C compiler, C++ compiler, flags, objdump, Intel syntax available
CONFIGS = [
    ("gcc-O0", "gcc", "g++", ["-O0"], "objdump", True),
    ("gcc-O2", "gcc", "g++", ["-O2"], "objdump", True),
    ("clang-O0", "clang", "clang++", ["-O0"], "objdump", True),
    ("clang-O2", "clang", "clang++", ["-O2"], "objdump", True),
    ("arm64-O2", "aarch64-linux-gnu-gcc", "aarch64-linux-gnu-g++", ["-O2"], "aarch64-linux-gnu-objdump", False),
    ("mingw64-O2", "x86_64-w64-mingw32-gcc", "x86_64-w64-mingw32-g++", ["-O2"], "x86_64-w64-mingw32-objdump", True),
    ("mingw32-O2", "i686-w64-mingw32-gcc", "i686-w64-mingw32-g++", ["-O2"], "i686-w64-mingw32-objdump", True),
]

WARNINGS = {
    "asm": re.compile(r"__asm\("),
    "goto": re.compile(r"\bgoto\b"),
    "unknown": re.compile(r"__unknown\("),
    "stack": re.compile(r"stack pointer differs"),
    "unreached": re.compile(r"not reached from the entry"),
    "sub+off call": re.compile(r"\b\w+\+0x[0-9a-f]+\("),
}


# MSVC configurations fetched with --msvc: name, arch, optimization, objdump.
MSVC_CONFIGS = [
    ("msvc-x64-Od", "x64", "0", "x86_64-w64-mingw32-objdump"),
    ("msvc-x64-O2", "x64", "2", "x86_64-w64-mingw32-objdump"),
    ("msvc-x86-O2", "x86", "2", "i686-w64-mingw32-objdump"),
]


def run(argv, **kw):
    return subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace", **kw)


def build(out):
    """Compile every program with every configuration that has a compiler."""
    built = []
    for name, cc, cxx, flags, objdump, intel in CONFIGS:
        if not shutil.which(cc):
            print(f"  {name}: no {cc}, skipped")
            continue
        d = os.path.join(out, name)
        os.makedirs(d, exist_ok=True)
        for src in sorted(os.listdir(SRC)):
            if not src.endswith((".c", ".cpp")):
                continue
            compiler = cxx if src.endswith(".cpp") else cc
            if not shutil.which(compiler):
                continue
            exe = os.path.join(d, os.path.splitext(src)[0] + (".exe" if "mingw" in name else ""))
            extra = ["-static-libgcc", "-static-libstdc++"] if "mingw" in name and src.endswith(".cpp") else []
            r = run([compiler, *flags, "-g", "-I", SRC, os.path.join(SRC, src), "-o", exe, *extra])
            if r.returncode != 0:
                print(f"  {name}/{src}: build failed:\n{r.stderr[:2000]}")
                continue
            built.append((name, exe, objdump, intel))
    # MSVC builds fetched earlier with --msvc.
    for name, _, _, objdump in MSVC_CONFIGS:
        d = os.path.join(out, name)
        if os.path.isdir(d):
            exes = sorted(f for f in os.listdir(d) if f.endswith(".exe"))
            print(f"  {name}: {len(exes)} programs fetched earlier")
            built.extend((name, os.path.join(d, f), objdump, True) for f in exes)
    return built


class McpClient:
    """Just enough of the MCP Streamable HTTP client for the compile server."""

    def __init__(self, url, token=None):
        self.url = url
        self.token = token
        self.session = None
        self.next_id = 0
        self.rpc("initialize", {"protocolVersion": "2025-03-26", "capabilities": {},
                                "clientInfo": {"name": "kire-bench", "version": "1"}})
        self.post({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def post(self, msg):
        import urllib.request
        headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        if self.session:
            headers["Mcp-Session-Id"] = self.session
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        req = urllib.request.Request(self.url, json.dumps(msg).encode(), headers)
        with urllib.request.urlopen(req, timeout=600) as r:
            self.session = r.headers.get("Mcp-Session-Id") or self.session
            body = r.read().decode("utf-8", "replace")
            if "text/event-stream" in (r.headers.get("Content-Type") or ""):
                data = [l[5:].strip() for l in body.splitlines() if l.startswith("data:")]
                body = data[-1] if data else ""
        return json.loads(body) if body.strip() else None

    def rpc(self, method, params):
        self.next_id += 1
        r = self.post({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params})
        if "error" in r:
            raise RuntimeError(f"{method}: {r['error'].get('message')}")
        return r["result"]

    def tool(self, name, args):
        r = self.rpc("tools/call", {"name": name, "arguments": args})
        if r.get("isError"):
            text = "".join(c.get("text", "") for c in r.get("content", []))
            raise RuntimeError(f"{name}: {text[:3000]}")
        return r.get("structuredContent") or {}

    def download(self, build_id, name):
        import base64
        data, offset = b"", 0
        while True:
            r = self.tool("get_output", {"build_id": build_id, "file": name, "offset": offset, "encoding": "base64"})
            chunk = base64.b64decode(r.get("base64", ""))
            data += chunk
            offset += len(chunk)
            if not r.get("more") or not chunk:
                return data


def fetch_msvc(url, out, token=None):
    """Build the programs with MSVC on a compile server and save them."""
    c = McpClient(url, token)
    tcs = [t for t in c.tool("list_toolchains", {}).get("toolchains", []) if t.get("family") == "msvc"]
    if not tcs:
        sys.exit("the compile server has no MSVC toolchain (is the EWDK mounted?)")
    tc = tcs[0]
    print(f"Using {tc['id']} ({tc.get('version', '')})")
    header = open(os.path.join(SRC, "bench.h"), encoding="utf-8").read()
    for name, arch, opt, _ in MSVC_CONFIGS:
        d = os.path.join(out, name)
        os.makedirs(d, exist_ok=True)
        for src in sorted(os.listdir(SRC)):
            if not src.endswith((".c", ".cpp")):
                continue
            prog = os.path.splitext(src)[0]
            text = open(os.path.join(SRC, src), encoding="utf-8").read()
            try:
                r = c.tool("compile", {"sources": [{"name": src, "content": text}, {"name": "bench.h", "content": header}],
                                       "toolchain": tc["id"], "output": "exe", "name": prog, "arch": arch,
                                       "optimization": opt, "debug": True})
            except RuntimeError as e:
                print(f"  {name}/{src}: build failed:\n{e}")
                continue
            got = []
            for o in r.get("outputs", []):
                if o["name"].lower().endswith((".exe", ".pdb")):
                    with open(os.path.join(d, os.path.basename(o["name"])), "wb") as f:
                        f.write(c.download(r["build_id"], o["name"]))
                    got.append(os.path.basename(o["name"]))
            print(f"  {name}/{src}: {', '.join(got) or 'no outputs'}")
    print(f"Saved in {out}")


def norm(line):
    return " ".join(line.split())


def disasm_compare(built):
    """kire -d against objdump -d: differing instruction lines."""
    results = {}
    samples = defaultdict(list)
    for name, exe, objdump, intel in built:
        if not shutil.which(objdump):
            continue
        for syntax in (["-M", "intel"], []) if intel else ([],):
            want = run([objdump, "-d", *syntax, exe]).stdout.splitlines()
            # objdump reads no PDB: neither may we, for the same labels.
            got = run([RSO, "-d", "--no-debug-files", *syntax, exe]).stdout.splitlines()
            # Instruction lines ("  addr:\tbytes\tinsn"), matched by address.
            def ins(ls):
                d = {}
                for l in ls:
                    m = re.match(r"^\s+([0-9a-f]+):\t", l)
                    if m:
                        d[m.group(1)] = l
                return d
            w, g = ins(want), ins(got)
            diff = 0
            for addr, a in w.items():
                b = g.get(addr)
                if b is None or norm(a) != norm(b):
                    diff += 1
                    if len(samples[name]) < 400:
                        samples[name].append((os.path.basename(exe), a.strip(), (b or "(missing)").strip()))
            diff += sum(1 for addr in g if addr not in w)
            key = f"{name}/{os.path.basename(exe)}" + ("" if not syntax else "/intel")
            results[key] = {"lines": len(w), "differ": diff}
    return results, samples


def decompile_scores(built, out):
    """check-decompiler on a project of all the programs."""
    db = os.path.join(out, "bench.db")
    if os.path.exists(db):
        os.remove(db)
    exes = [exe for _, exe, _, _ in built]
    r = run([RSO, "db", db, "add", "--no-deps", "--no-strings", "--no-code", "--no-embed", *exes])
    if r.returncode != 0:
        sys.exit(f"db add failed: {r.stderr}")
    r = run([RSO, "db", db, "check-decompiler", "--json", "-I", SRC])
    if r.returncode != 0:
        sys.exit(f"check-decompiler failed: {r.stderr}")
    data = json.loads(r.stdout)
    by_path = {exe: name for name, exe, _, _ in built}
    corpus = {f for f in os.listdir(SRC) if f.endswith((".c", ".cpp"))}
    funcs = {}
    for b in data:
        cfg = by_path.get(b.get("path"), "?")
        prog = os.path.splitext(os.path.basename(b.get("path", "")))[0]
        for f in b.get("functions", []):
            if os.path.basename(f.get("file", "").replace("\\", "/")) not in corpus:
                continue
            funcs[f"{cfg}/{prog}:{f['name']}"] = f
    return funcs


def decompiled_texts(built):
    """Each function's decompiled code, by config/program:name."""
    texts = {}
    for name, exe, _, _ in built:
        out = run([RSO, "--decompile", exe]).stdout
        prog = os.path.splitext(os.path.basename(exe))[0]
        for m in re.finditer(r"^// (\S+) at 0x[0-9a-f]+.*?(?=^// \S+ at 0x|\Z)", out, re.M | re.S):
            texts[f"{name}/{prog}:{m.group(1)}"] = m.group(0)
    return texts


def summarize(funcs, texts, disasm):
    per_cfg = defaultdict(lambda: {"functions": 0, "score": 0.0, "failed": 0, "sig": [], "warnings": defaultdict(int)})
    for key, f in funcs.items():
        cfg = key.split("/")[0]
        c = per_cfg[cfg]
        c["functions"] += 1
        if "scores" in f:
            c["score"] += f["scores"]["score"]
            if f["scores"].get("signature_score") is not None:
                c["sig"].append(f["scores"]["signature_score"])
        else:
            c["failed"] += 1
        t = texts.get(key, "")
        for w, rx in WARNINGS.items():
            if rx.search(t):
                c["warnings"][w] += 1
    summary = {}
    for cfg, c in sorted(per_cfg.items()):
        n = max(1, c["functions"] - c["failed"])
        summary[cfg] = {"functions": c["functions"], "failed": c["failed"], "score": round(c["score"] / n, 4),
                        "signature": round(sum(c["sig"]) / len(c["sig"]), 4) if c["sig"] else None,
                        "warnings": dict(c["warnings"])}
    dis = defaultdict(lambda: [0, 0])
    for key, v in disasm.items():
        cfg = key.split("/")[0] + ("/intel" if key.endswith("/intel") else "")
        dis[cfg][0] += v["differ"]
        dis[cfg][1] += v["lines"]
    return summary, {k: {"differ": v[0], "lines": v[1]} for k, v in sorted(dis.items())}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default=os.path.join(HERE, "out"), help="where to build (default tools/bench/out)")
    ap.add_argument("--save", action="store_true", help="save the results as baseline.json")
    ap.add_argument("--show", help="config/program:function: show its source lines and decompiled code")
    ap.add_argument("--worst", type=int, default=15, help="list the N worst functions")
    ap.add_argument("--disasm-samples", type=int, default=12, help="show N differing disassembly lines")
    ap.add_argument("--no-disasm", action="store_true", help="skip the disassembly comparison (faster)")
    ap.add_argument("--msvc", metavar="URL", help="only fetch MSVC builds from a compile server (e.g. http://localhost:8765/mcp)")
    ap.add_argument("--token", default=os.environ.get("COMPILE_MCP_TOKEN"),
                    help="the compile server's bearer token, if it has one (or COMPILE_MCP_TOKEN)")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    if a.msvc:
        fetch_msvc(a.msvc, a.out, a.token)
        return
    print("Building...")
    built = build(a.out)
    if a.show:
        cfg, rest = a.show.split("/", 1)
        prog, fn = rest.split(":", 1)
        exe = next((e for n, e, _, _ in built if n == cfg and os.path.splitext(os.path.basename(e))[0] == prog), None)
        print(run([RSO, f"--decompile={fn}", exe]).stdout)
        return
    disasm, samples = {}, {}
    if not a.no_disasm:
        print("Disassembling...")
        disasm, samples = disasm_compare(built)
    print("Decompiling...")
    funcs = decompile_scores(built, a.out)
    texts = decompiled_texts(built)
    summary, dis = summarize(funcs, texts, disasm)
    result = {
        "kire": run([RSO, "--version"]).stdout.strip(),
        "compilers": {n: run([cc, "--version"]).stdout.splitlines()[0] for n, cc, *_ in CONFIGS if shutil.which(cc)},
        "decompiler": summary,
        "disassembly": dis,
        "functions": {k: (f["scores"]["score"] if "scores" in f else None) for k, f in sorted(funcs.items())},
    }
    base_path = os.path.join(HERE, "baseline.json")
    base = json.load(open(base_path)) if os.path.exists(base_path) else None
    if a.no_disasm and base:
        result["disassembly"] = base.get("disassembly", {})

    print("\nDecompiler (mean score of the corpus's functions; warnings: functions with them)")
    print(f"  {'config':12} {'funcs':>5} {'fail':>4} {'score':>6} {'base':>6} {'sigs':>6} {'base':>6}  warnings")
    pc = lambda x: ('%5.1f%%' % (x * 100)) if x is not None else '     -'
    for cfg, s in summary.items():
        b = base and base["decompiler"].get(cfg, {}).get("score")
        bs = base and base["decompiler"].get(cfg, {}).get("signature")
        print(f"  {cfg:12} {s['functions']:>5} {s['failed']:>4} {pc(s['score'])} {pc(b)} {pc(s.get('signature'))} {pc(bs)}  "
              + ", ".join(f"{k} {v}" for k, v in sorted(s["warnings"].items())))
    allf = [v for v in result["functions"].values() if v is not None]
    print(f"  {'all':12} {len(result['functions']):>5}      {100*sum(allf)/max(1,len(allf)):>5.1f}%"
          + (f" {100*sum(v for v in base['functions'].values() if v is not None)/max(1,len([v for v in base['functions'].values() if v is not None])):5.1f}%" if base else ""))
    print("\nDisassembly (instruction lines that differ from objdump)")
    for cfg, d in dis.items():
        bd = base and base["disassembly"].get(cfg, {}).get("differ")
        print(f"  {cfg:20} {d['differ']:>6} of {d['lines']:>7}" + (f"   (baseline {bd})" if bd is not None else ""))
    shown = 0
    for cfg, lst in samples.items():
        for exe, w, g in lst:
            if shown >= a.disasm_samples:
                break
            print(f"    {cfg}/{exe}\n      objdump:   {w}\n      kire: {g}")
            shown += 1
    print(f"\nWorst {a.worst} functions")
    worst = sorted(((v, k) for k, v in result["functions"].items() if v is not None))[: a.worst]
    for v, k in worst:
        b = base and base["functions"].get(k)
        print(f"  {v*100:5.1f}%  {k}" + (f"   (was {b*100:.1f}%)" if b is not None and abs(b - v) > 1e-9 else ""))
    if base:
        better = [(k, base["functions"][k], v) for k, v in result["functions"].items()
                  if v is not None and base["functions"].get(k) is not None and v > base["functions"][k] + 1e-9]
        worse = [(k, base["functions"][k], v) for k, v in result["functions"].items()
                 if v is not None and base["functions"].get(k) is not None and v < base["functions"][k] - 1e-9]
        print(f"\nAgainst the baseline: {len(better)} functions better, {len(worse)} worse")
        for k, b, v in sorted(worse, key=lambda x: x[2] - x[1])[:15]:
            print(f"  worse  {b*100:5.1f}% -> {v*100:5.1f}%  {k}")
    json.dump(result, open(os.path.join(a.out, "result.json"), "w"), indent=1)
    if a.save:
        json.dump(result, open(base_path, "w"), indent=1, sort_keys=True)
        print(f"\nSaved {base_path}")


if __name__ == "__main__":
    main()
