#!/usr/bin/env python3
"""Small random C functions, compiled, decompiled, compiled again and run
beside themselves (difftest.py): finds C that says something else than the
code, the kind no program at hand happens to have.

    python3 tools/difftest/randprog.py --kire target/release/kire --seeds 1-20
    python3 tools/difftest/randprog.py --kire ... --seeds 7 --kind tables --keep DIR
    python3 tools/difftest/randprog.py --kire ... --seeds 1 --kind spills --shrink 2

Kinds: `sums` (products and sums of mixed signs and widths, compared,
divided, shifted), `tables` (static tables of structs, walked and indexed),
`paths` (the same arithmetic through branches, switches and loops), `spills`
(more values alive over calls than registers: slots used in turn), `values`
(structs passed and returned by value). Each seed is one program of 40 to 60
functions per kind, built with gcc and
clang at -O2. Prints the functions that run differently or whose C doesn't
compile, with their source; exit code 1 if there are any.
"""
import argparse
import json
import os
import random
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
FACTORS = [3, 5, 6, 9, 10, 12, 15, 18, 20, 24, 25, 27, 36, 40, 45, 48, 72, 80, 96]


def sums(r):
    types = ["int", "unsigned", "long", "unsigned long", "unsigned short", "unsigned char"]

    def ex(d):
        if d == 0:
            return r.choice(["a", "b", "x", str(r.choice([1, 2, 3, 7, 100]))])
        k = r.random()
        if k < .5:
            return f"({ex(d - 1)} * {r.choice(FACTORS)})"
        if k < .8:
            return f"({ex(d - 1)} {r.choice('+-+&|^')} {ex(d - 1)})"
        if k < .9:
            return f"({ex(d - 1)} >> {r.choice([1, 2, 3, 5])})"
        return f"({r.choice(['(unsigned)', '(long)', '(int)', '(unsigned long)'])}{ex(d - 1)})"

    out = ["struct s { int k, v; char c; };",
           "static const struct s tab[8][3] = {{{1,2,3},{4,5,6}},{{7,8,9}},{{1,3,5},{7,9,11},{2,4,6}}};",
           "static const unsigned lim[7][3] = {{1,2,3},{9,8,7},{4,5,6}};"]
    for i in range(60):
        a, b = r.choice(types), r.choice(types)
        body = r.choice([
            lambda: f"return {ex(3)} {r.choice(['<', '>', '<=', '>='])} {ex(2)};",
            lambda: f"x += tab[(unsigned)a % 8][(unsigned)b % 3].v; return tab[(unsigned)({ex(1)}) % 7 + 1][0].k * x > {ex(2)};",
            lambda: f"unsigned n = (unsigned)({ex(1)}) % 6; return lim[n][(unsigned)b % 3] + lim[n + 1][1] < (unsigned){ex(2)};",
            lambda: f"for (int i = 0; i < (int)((unsigned)b % 9); i++) x += {ex(2)} * i; "
                    f"return (int)(x {r.choice('%/')} {r.choice([3, 5, 7, 10, 12])}) + ({ex(2)} < {ex(1)});",
        ])()
        out.append(f"int f{i}({a} a, {b} b) {{ long x = a; {body} }}")
    return out


def tables(r):
    fields = ["int", "unsigned", "unsigned char", "short", "long", "const char*", "double"]
    whole = ("int", "unsigned", "long", "short", "unsigned char")
    out, tabs = [], []
    for t in range(8):
        fs = [r.choice(fields) for _ in range(r.choice([2, 3, 3, 4, 5, 6]))]
        if not any(f in whole for f in fs):
            fs[0] = "int"
        rows, cols = r.choice([5, 6, 8, 9]), r.choice([0, 0, 2, 3, 5])

        def row():
            return "{" + ",".join(f'"s{r.randrange(9)}"' if "*" in f else str(r.randrange(100)) for f in fs) + "}"
        line = (lambda: "{" + ",".join(row() for _ in range(cols)) + "}") if cols else row
        table = (f"{r.choice(['static const', 'static', 'const', ''])} struct T{t} t{t}[{rows}]{f'[{cols}]' if cols else ''}"
                 " = {" + ",".join(line() for _ in range(rows)) + "};")
        out.append(f"struct T{t} {{ " + " ".join(f"{f} m{i};" for i, f in enumerate(fs)) + " };")
        # (Some inside each function that uses them: `t3.0` to the linker.)
        own = r.random() < .25
        if not own:
            out.append(table)
        tabs.append((t, rows, cols, [i for i, f in enumerate(fs) if f in whole], table if own else ""))
    for i in range(50):
        t, rows, cols, m, own = r.choice(tabs)
        off = r.choice([0, 0, 1, -1, -2])
        a, b = r.choice(["int", "unsigned", "size_t"]), r.choice(["int", "unsigned", "size_t"])
        lo, hi = max(0, -off), rows - max(0, off)
        shift = f" + {off}" if off > 0 else (f" - {-off}" if off < 0 else "")
        k = r.randrange(max(cols, 1))
        kk = r.choice([str(k), f"(unsigned)b % {cols}"]) if cols else 0

        def at(ix, k):
            return f"t{t}[{ix}{shift}]" + (f"[{k}]" if cols else "") + f".m{r.choice(m)}"
        inside = f"(long)a < 0 || a >= {hi}" if lo == 0 else f"a < {lo} || a >= {hi}"
        body = r.choice([
            lambda: f"if ({inside}) return 0; return b >= {at('a', kk)} && b <= {at('a', k)} + 60;",
            lambda: f"if ({inside}) return -1; const struct T{t} *p = &t{t}[a{shift}]" + (f"[{kk}]" if cols else "")
                    + f"; return p->m{r.choice(m)} * 3 < b + p->m{r.choice(m)};",
            lambda: f"int s = 0; for ({a} i = {lo}; i < {hi}; i++) if ({at('i', k)} > b) s += {at('i', kk)}; else if (i == a) break; return s;",
        ])()
        own = own if own.startswith("static") else ("static " + own.strip() if own else "")
        out.append(f"int f{i}({a} a, {b} b) {{ {own} {body} }}")
    return out


def paths(r):
    types = ["size_t", "size_t", "int", "unsigned", "long"]

    def at(d):
        if d <= 0:
            return r.choice(["a", "b", "a", "b", "c", str(r.choice([1, 2, 4, 7, 16, 100, 1000]))])
        k = r.random()
        if k < .35:
            return f"({at(d - 1)} * {r.choice(FACTORS)})"
        if k < .6:
            return f"({at(d - 1)} {r.choice('+-+')} {at(d - 1)})"
        if k < .72:
            return f"({at(d - 1)} >> {r.choice([1, 2, 3, 4, 8])})"
        if k < .82:
            return f"({at(d - 1)} / {r.choice([2, 3, 4, 5, 8, 10])})"
        if k < .9:
            return f"({at(d - 1)} < {at(d - 1)} ? {at(d - 1)} : {at(d - 1)})"
        return f"({at(d - 1)} & {r.choice([7, 15, 63, 255, -8, -4])})"

    def cond(d):
        return f"{at(d)} {r.choice(['<', '>', '<=', '>=', '==', '!='])} {at(d - 1)}"
    out = []
    for i in range(60):
        a, b, c = (r.choice(types) for _ in range(3))
        body = r.choice([
            lambda: f"{c} c = 1; c = {at(2)}; return {cond(2)};",
            lambda: f"{c} c = a; if ({cond(1)}) return {cond(1)} && {cond(1)}; c = {at(1)}; return {cond(1)};",
            lambda: f"{c} c = 2; if ({cond(1)}) c = {at(2)}; else c += {at(1)}; return {cond(1)} || {cond(2)};",
            lambda: f"{c} c = 3; switch (a & 7) {{ case 1: c = {at(1)}; break; case 2: c += {at(1)}; break; "
                    f"case 5: return {cond(1)}; default: c = 3; }} return {cond(1)};",
            lambda: f"{c} c = 0; while (c < (a & 15)) {{ c++; if ({cond(1)}) break; }} return {cond(1)};",
        ])()
        out.append(f"int f{i}({a} a, {b} b) {{ {body} }}")
    return out


def spills(r):
    """More values alive over calls than there are registers, of all widths,
    in blocks after one another: stack slots used again for others."""
    types = ["int", "long", "unsigned", "unsigned char", "short", "size_t", "const char *", "signed char", "int", "long"]
    out = ["__attribute__((noinline)) long mix(long a, long b) { return (a ^ (b >> 3)) * 31 + b; }",
           "static const char text[64] = \"the quick brown fox jumps over the lazy dog, twice a day\";"]
    for i in range(40):
        n = 0
        body = []

        def value(live):
            k = r.random()
            if live and k < .6:
                t, v = r.choice(live)
                return f"*{v}" if "*" in t else v
            return r.choice(["a", "b", "x", str(r.choice([1, 3, 200, 70000]))])

        def block(depth, live, pad):
            nonlocal n
            live = list(live)
            for _ in range(r.randint(4, 9)):
                t = r.choice(types)
                n += 1
                e = f"mix({value(live)}, {value(live)})"
                body.append(f"{pad}{t} v{n} = " + (f"text + ({e} & 31);" if "*" in t else f"{e};"))
                live.append((t, f"v{n}"))
            for _ in range(r.randint(2, 5)):
                k = r.random()
                t, v = r.choice(live)
                if k < .3:
                    body.append(f"{pad}x += mix({value(live)}, {value(live)});")
                elif k < .5:
                    body.append(f"{pad}{v}" + ("++;" if "*" in t else f" += mix({value(live)}, x);"))
                elif depth < 2:
                    head = r.choice([f"if ({value(live)} > {value(live)}) {{", f"for (int i = 0; i < ({value(live)} & 3); i++) {{"])
                    body.append(pad + head)
                    block(depth + 1, live, pad + "  ")
                    body.append(pad + "}")
            for t, v in r.sample(live, min(len(live), 6)):
                body.append(f"{pad}x = mix(x, {'*' if '*' in t else ''}{v});")

        for _ in range(r.randint(1, 3)):
            body.append("  {")
            block(0, [], "    ")
            body.append("  }")
        # (No narrower parameters: clang takes them widened by the caller,
        # which the arguments tried aren't.)
        a, b = r.choice(["int", "long", "unsigned"]), r.choice(["int", "long", "size_t"])
        out += [f"int f{i}({a} a, {b} b) {{", "  long x = a;", *body, "  return (int)(x ^ x >> 32);", "}"]
    return out


def values(r):
    """Structs passed and returned by value, of all sizes and mixes of
    members: in registers, in two kinds of them, on the stack, in memory
    the caller gives."""
    kinds = ["int", "int", "unsigned", "long", "short", "unsigned char", "double", "double", "float", "float", "const char *"]
    whole = ("int", "unsigned", "long", "short", "unsigned char")
    out, structs = [], []
    for t in range(12):
        n = r.choice([1, 2, 2, 2, 3, 3, 4, 5])
        # (Some of one type of number, `struct { float x, y, z; }`.)
        fs = [r.choice(["float", "double"])] * r.choice([1, 2, 3, 4]) if r.random() < .3 else [r.choice(kinds) for _ in range(n)]
        lens = [r.choice([2, 3]) if r.random() < .12 and "*" not in f else 0 for f in fs]
        out.append(f"typedef struct {{ " + " ".join(f"{f} m{i}{f'[{k}]' if k else ''};" for i, (f, k) in enumerate(zip(fs, lens))) + f" }} S{t};")
        structs.append((t, fs, lens))
    # (One inside another.)
    for t in range(12, 15):
        inner = r.choice(structs[:12])
        fs = [f"S{inner[0]}", r.choice(kinds)]
        out.append(f"typedef struct {{ {fs[0]} m0; {fs[1]} m1; }} S{t};")
        structs.append((t, fs, [0, 0]))
    out += ["static const char text[64] = \"the quick brown fox jumps over the lazy dog, twice a day\";",
            "__attribute__((noinline)) long mix(long a, long b) { return (a ^ (b >> 3)) * 31 + b; }"]

    def numbers(name, t):
        """Its numbers, as expressions."""
        _, fs, lens = structs[t]
        for i, (f, k) in enumerate(zip(fs, lens)):
            at = f"{name}.m{i}"
            if f.startswith("S"):
                yield from numbers(at, int(f[1:]))
            else:
                yield from ((f, f"{at}[{j}]") for j in range(k)) if k else [(f, at)]

    def number(f, x):
        # (A number for a call: a floating point one of any size may not
        # fit a `long`.)
        return f"{x}[a & 1]" if "*" in f else f"({x} > 2)" if f in ("float", "double") else x

    def fill(name, t, a, pad, both=False):
        return [pad + f"{x} = " + (f"text + ({r.choice(a)} & 31);" if "*" in f else f"{r.choice(a)} * {r.choice([1, 2, 3, 7])};")
                for f, x in numbers(name, t)] + ([pad + f"{x} += {'(a ^ b) & 1' if '*' in f else 'a ^ b'};" for f, x in list(numbers(name, t))[:1]] if both else [])
    # What the others call (and what is tried by itself).
    makers = []
    for i in range(12):
        t = r.randrange(15)
        makers.append(t)
        out += [f"__attribute__((noinline)) S{t} make{i}(int a, long b)", "{", f"  S{t} s;", *fill("s", t, ["a", "b", "(a ^ b)"], "  ", True), "  return s;", "}"]
    takers = []
    for i in range(12):
        ts = [r.randrange(15) for _ in range(r.choice([1, 1, 2, 3]))]
        extra = r.choice([[], ["int"], ["long", "int"], ["double"], ["int", "int", "int", "long"]])
        ps = [f"S{t}" for t in ts] + extra
        r.shuffle(ps)
        takers.append(ps)
        body = ["  long x = 7;"]
        for j, p in enumerate(ps):
            got = list(numbers(f"p{j}", int(p[1:]))) if p.startswith("S") else [(p, f"p{j}")]
            body += [f"  x = mix(x, {number(f, x).replace('a & 1', '1')});" for f, x in got]
        out += [f"__attribute__((noinline)) long take{i}({', '.join(f'{p} p{j}' for j, p in enumerate(ps))})", "{", *body, "  return x;", "}"]
    for i in range(40):
        t = r.randrange(15)
        args = [r.randrange(15) for _ in range(r.choice([0, 1, 1, 2]))]
        ps = r.choice([["int a", "long b"], ["int a", "double d", "long b"], ["long b", "int a"]])
        ps = ps + [f"S{u} s{j}" for j, u in enumerate(args)]
        if r.random() < .3:
            r.shuffle(ps)
        ret = r.choice(["int", "int", f"S{t}", f"S{t}", "double"])
        body = ["  long x = a;"]
        live = [(f"s{j}", u) for j, u in enumerate(args)]
        for k in range(r.randint(1, 4)):
            w = r.random()
            if w < .4 or not live:
                m = r.randrange(12)
                body.append(f"  S{makers[m]} v{k} = make{m}((int)x + {k}, b);")
                live.append((f"v{k}", makers[m]))
            elif w < .6:
                n, u = r.choice(live)
                body.append(f"  if (x & {r.choice([1, 2, 4])}) {{")
                body += fill(n, u, ["a", "b", "x"], "    ")[:3]
                body.append("  }")
            elif w < .8:
                n, u = r.choice(live)
                body.append(f"  S{u} v{k} = {n};")
                live.append((f"v{k}", u))
            m = r.randrange(12)
            passed = []
            for p in takers[m]:
                same = [n for n, u in live if f"S{u}" == p]
                passed.append(r.choice(same) if same else f"make{makers.index(int(p[1:]))}(a, x)" if p.startswith("S") and int(p[1:]) in makers
                              else f"({p}){{0}}" if p.startswith("S") else r.choice(["a", "b", "x", "3"]))
            body.append(f"  x += take{m}({', '.join(passed)});")
        for n, u in live:
            f, x = r.choice(list(numbers(n, u)))
            body.append(f"  x = mix(x, {number(f, x)});")
        if ret == "int":
            body.append("  return (int)(x ^ x >> 32);")
        elif ret == "double":
            body.append("  return (double)(int)x / 4;")
        else:
            same = [n for n, u in live if u == t]
            if same and r.random() < .7:
                body.append(f"  return {r.choice(same)};")
            else:
                body += [f"  S{t} res;", *fill("res", t, ["a", "b", "x"], "  "), "  return res;"]
        out += [f"{ret} f{i}({', '.join(ps)})", "{", *body, "}"]
    return out


START = re.compile(r"(?:int|long|double|S\d+) (f\d+)\(")
KINDS = {"values": values, "sums": sums, "tables": tables, "paths": paths, "spills": spills}


def differ(kire, lines, compiler, opt, work, base):
    """The program compiled, decompiled and run beside itself: how each
    function goes wrong that does (none: `lines` don't compile)."""
    src = os.path.join(work, base + ".c")
    with open(src, "w", encoding="utf-8") as f:
        f.write("#include <stddef.h>\n" + "\n".join(lines) + "\nint main(void) { return 0; }\n")
    exe, db, objs = (os.path.join(work, f"{base}-{compiler}{x}") for x in ("", ".db", ".objects"))
    if "mingw" in compiler:
        exe += ".exe"
    for old in (db, os.path.join(objs, "manifest.json")):
        if os.path.exists(old):
            os.remove(old)
    if subprocess.run([compiler, opt, "-w", "-g", "-fwrapv", "-o", exe, src], capture_output=True).returncode:
        return None
    subprocess.run([kire, "db", db, "add", "--no-deps", exe], check=True, capture_output=True)
    subprocess.run([kire, "db", db, "recompile", os.path.basename(exe), "--objects", objs], check=True, capture_output=True)
    text = subprocess.run([sys.executable, os.path.join(HERE, "difftest.py"), objs, "--jobs", "2"], capture_output=True, text=True).stdout
    with open(os.path.join(objs, "manifest.json"), encoding="utf-8") as f:
        have = {x["name"] for x in json.load(f)["functions"]}
    names = [m.group(1) for line in lines if (m := re.match(r"(?:__attribute__\(\(noinline\)\) )?\w+ ((?:f|make|take)\d+)\(", line))]
    bad = {n: "its C doesn't compile" for n in names if n not in have}
    bad.update((m.group(1), m.group(2)) for m in re.finditer(r"^  differs +(\w+) (.*)$", text, re.M))
    return bad


def functions(lines):
    """The functions' lines by name, and the lines before the first."""
    out, before, name = {}, [], None
    for line in lines:
        if m := START.match(line):
            name = m.group(1)
            out[name] = []
        (out[name] if name else before).append(line)
    return before, out


def shrink(kire, before, lines, name, compiler, opt, work):
    """The fewest of a function's lines that still go wrong the same way."""
    def bad(t):
        got = differ(kire, before + t, compiler, opt, work, "small")
        return got and name in got and (got[name] == "its C doesn't compile") == broken

    got = differ(kire, before + lines, compiler, opt, work, "small")
    if not got or name not in got:
        return lines
    broken = got[name] == "its C doesn't compile"
    n = max(1, len(lines) // 2)
    while n:
        i, less = 1, False
        while i < len(lines) - 1:
            t = lines[:i] + lines[i + n:]
            if t[-1] == "}" and t[0] == lines[0] and bad(t):
                lines, less = t, True
            else:
                i += 1
        if n == 1:
            # The braces around lines, alone.
            for i, line in enumerate(lines[1:-1], 1):
                ind = len(line) - len(line.lstrip())
                if line.rstrip().endswith("{"):
                    j = next(j for j in range(i + 1, len(lines)) if len(lines[j]) - len(lines[j].lstrip()) <= ind)
                    t = lines[:i] + lines[i + 1:j] + lines[j + 1:]
                    if bad(t):
                        lines, less = t, True
                        break
        if not less or n > 1:
            n //= 2
    return lines


def run(kire, kind, seed, compiler, opt, work, small):
    base = f"{kind}{seed}"
    lines = KINDS[kind](random.Random(seed))
    before, each = functions(lines)
    bad = differ(kire, lines, compiler, opt, work, base)
    if bad is None:
        sys.exit(f"{base}: {compiler} doesn't compile it")
    for k, (n, why) in enumerate(bad.items()):
        print(f"{base} {compiler} {n}: {why[:200]}", flush=True)
        source = each.get(n, [])
        if k < small:
            source = shrink(kire, before, source, n, compiler, opt, work)
        if len(source) == 1 or k < small:
            print("\n".join("    " + line for line in source), flush=True)
    return len(each), len(bad)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--kire", required=True, help="the kire to test")
    ap.add_argument("--seeds", default="1-5", help="N or N-M (default 1-5)")
    ap.add_argument("--kind", action="append", choices=sorted(KINDS), help="only this kind (may be repeated)")
    ap.add_argument("--compiler", action="append", help="gcc and clang by default")
    ap.add_argument("--opt", default="-O2")
    ap.add_argument("--keep", metavar="DIR", help="keep the programs and results there")
    ap.add_argument("--shrink", type=int, default=0, metavar="N", help="cut the first N of each program down to the lines that matter")
    a = ap.parse_args()
    first, _, last = a.seeds.partition("-")
    kire = os.path.abspath(a.kire)
    total = wrong = 0
    with tempfile.TemporaryDirectory() as tmp:
        work = a.keep or tmp
        os.makedirs(work, exist_ok=True)
        for seed in range(int(first), int(last or first) + 1):
            for kind in a.kind or sorted(KINDS):
                for compiler in a.compiler or ["gcc", "clang"]:
                    n, bad = run(kire, kind, seed, compiler, a.opt, work, a.shrink)
                    total, wrong = total + n, wrong + bad
    print(f"{total} functions, {wrong} wrong")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
