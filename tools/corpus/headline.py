#!/usr/bin/env python3
"""The number that matters most, from corpus.py's results (result.json,
or a copy): how many functions' decompiled C compiles, and of those run
side by side (tools/difftest), how many behave the same. Per kind of
copy measured (with debug information, symbols only, stripped).

    python3 tools/corpus/headline.py tools/corpus/out/result.json [OLD.json]
    python3 tools/corpus/headline.py --only arm64 FILE [OLD.json]   (its AArch64 builds; --not arm64: the rest)
    python3 tools/corpus/headline.py --not jsoncpp FILE [OLD.json]  (without one program's, or --only it)

Since change 502 also by where the functions came from (the program's
own code, library code linked in, code the compiler made), from the
debug information.

With two (both from corpus.py since change 469, which keeps each
function's verdict): also the two compared on the functions both
difftest samples hold, and how many moved from one verdict to another.
"""
import json
import os
import sys


def totals(rc):
    t = dict(functions=0, compiled=0, agrees=0, differs=0, inconclusive=0, skipped=0, asm=0)
    for v in rc.values():
        if not isinstance(v, dict) or "functions" not in v:
            continue
        t["functions"] += v["functions"] or 0
        t["compiled"] += (v["functions"] or 0) - (v.get("not_compiling") or 0)
        for k in ("agrees", "differs", "inconclusive", "skipped", "asm"):
            t[k] += (v.get("difftest") or {}).get(k, 0)
    return t


def kinds(r):
    yield "debug info", r.get("recompile") or {}
    for k in ("symbols_only", "stripped"):
        yield k.replace("_", " "), {b: v for b, v in (r.get(k) or {}).items() if isinstance(v, dict)}


ORIGINS = (("p", "the program's"), ("l", "libraries'"), ("g", "compiler's"))


def by_origin(r, rc):
    """Behaving the same by where the functions came from (the debug
    information's origins, change 502): the program's own code, library
    code linked in, code the compiler made."""
    o = r.get("origins") or {}
    if not o:
        return
    t = {k: [0, 0] for k, _ in ORIGINS}
    for b, v in rc.items():
        ob = o.get(b) or {}
        for addr, x in (v.get("verdicts") or {}).items():
            g = ob.get(addr)
            if g in t and x in "ad":
                t[g][x == "d"] += 1
    parts = [f"{label} {a}/{a + d} ({100 * a / (a + d):.1f}%)" for k, label in ORIGINS
             for a, d in [t[k]] if a + d]
    if parts:
        print(f"  {'':<12} by origin: {'; '.join(parts)}")
    # Compiling by origin (change 854): with a PDB most of what doesn't
    # compile is the C runtime's (its C++ types), which no first error
    # names among the program's.
    tc = {k: [0, 0] for k, _ in ORIGINS}
    for b, v in rc.items():
        ob = o.get(b) or {}
        for addr, x in (v.get("compiled") or {}).items():
            g = ob.get(addr)
            if g in tc:
                tc[g][x == "n"] += 1
    parts = [f"{label} {a}/{a + d} ({100 * a / (a + d):.1f}%)" for k, label in ORIGINS
             for a, d in [tc[k]] if a + d]
    if parts:
        print(f"  {'':<12} compile by origin: {'; '.join(parts)}")
    # By Kire's own origins (change 510; stripped copies), and how they
    # compare with the debug information's on all functions both have.
    tk = {k: [0, 0] for k, _ in ORIGINS}
    agree = {}
    for b, v in rc.items():
        ko = v.get("kire_origins") or {}
        ob = o.get(b) or {}
        for addr, x in (v.get("verdicts") or {}).items():
            g = ko.get(addr)
            if g in tk and x in "ad":
                tk[g][x == "d"] += 1
        for addr, g in ko.items():
            if addr in ob:
                agree[(ob[addr], g)] = agree.get((ob[addr], g), 0) + 1
    parts = [f"{label} {a}/{a + d} ({100 * a / (a + d):.1f}%)" for k, label in ORIGINS
             for a, d in [tk[k]] if a + d]
    if parts:
        print(f"  {'':<12} by Kire's origin: {'; '.join(parts)}")
    if agree:
        word = {"p": "program", "l": "library", "g": "compiler"}
        def row(k):
            n = sum(c for (a, _), c in agree.items() if a == k)
            return n and f"{word[k]} {n}: " + ", ".join(
                f"{c} {word[g]}" for (a, g), c in sorted(agree.items()) if a == k)
        rows = [r for r in (row(k) for k, _ in ORIGINS) if r]
        print(f"  {'':<12} the PDB's origins as Kire's: {'; '.join(rows)}")


def readability_line(r, rc):
    """How much the C still reads like the machine code (change 516;
    readability.py), the readable view and the C that compiles, for the
    program's own functions by the debug information's origins where there
    are some (else all): marks per 100 lines."""
    import os
    import sys as _sys
    _sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import readability
    o = r.get("origins") or {}
    for view in ("readable", "compilable"):
        ms = []
        for b, v in rc.items():
            ob = o.get(b) or {}
            for addr, l in ((v.get("readability") or {}).get(view) or {}).items():
                if not ob or ob.get(addr, "p") == "p":
                    ms.append(readability.unpack(l))
        if ms:
            t = readability.totals(ms)
            print(f"  {'':<12} reads like machine code, {view}: {readability.describe(t)}")


def load(fn, only, without):
    """The results, of the configurations whose name starts with `only`,
    without those starting with `without`."""
    r = json.load(open(fn))
    # (A run cut off: what corpus.py had saved, the copies' beside it.)
    if os.path.basename(fn) == "part-full.json":
        more = os.path.join(os.path.dirname(fn), "part-stripped.json")
        if os.path.exists(more):
            r["stripped"] = json.load(open(more))
    if only or without:
        for k in ("binaries", "recompile", "symbols_only", "stripped"):
            if isinstance(r.get(k), dict):
                r[k] = {b: v for b, v in r[k].items()
                        if (not only or named(b, only)) and not (without and named(b, without))}
    return r


def named(build, name):
    """`arm64-O2/jq` is of `arm64` and of `jq`."""
    return build.startswith(name) or build.split("/")[-1] == name


def main():
    argv, opts = sys.argv[1:], {"--only": None, "--not": None}
    while len(argv) > 1 and argv[0] in opts:
        opts[argv[0]] = argv[1]
        argv = argv[2:]
    only, without = opts["--only"], opts["--not"]
    for fn in argv:
        r = load(fn, only, without)
        print(fn)
        found_line(r)
        for name, rc in kinds(r):
            t = totals(rc)
            n = t["functions"]
            if not n:
                continue
            run = t["agrees"] + t["differs"]
            print(f"  {name:<12} compile {t['compiled']}/{n} ({100 * t['compiled'] / n:.1f}%); "
                  f"behave the same {t['agrees']}/{run} run side by side ({100 * t['agrees'] / max(1, run):.1f}%), "
                  f"{t['differs']} differ, {t['inconclusive']} no verdict, {t['skipped']} not run"
                  + (f", {t['asm']} kept as assembly" if t.get("asm") else ""))
            by_origin(r, rc)
            readability_line(r, rc)
            # The readable view run side by side too (change 548,
            # `--readable-check`).
            rcs = [v["readable_check"] for v in rc.values()
                   if isinstance(v, dict) and isinstance(v.get("readable_check"), dict) and "agreeing" in v["readable_check"]]
            if rcs:
                ag = sum(x["agreeing"] for x in rcs)
                di = sum(x["differ"] for x in rcs)
                print(f"  {'':<12} readable view run side by side: {di} of the {ag} agreeing differ")
            # The solver on the functions difftest can't settle (change
            # 602, `--solver`).
            sv = [v["solver"] for v in rc.values() if isinstance(v, dict) and isinstance(v.get("solver"), dict)]
            if sv:
                asked = sum(x["asked"] for x in sv)
                c = {}
                for x in sv:
                    for k, n in x["counts"].items():
                        c[k] = c.get(k, 0) + n
                print(f"  {'':<12} the solver on {asked} without a verdict: {c.get('same', 0)} the same, "
                      f"{c.get('differ', 0)} differ, {c.get('unknown', 0)} unknown, {c.get('not handled', 0)} not handled")
    if len(argv) == 2:
        print(f"{argv[0]} against {argv[1]}")
        common(load(argv[0], only, without), load(argv[1], only, without))


def found_line(r):
    """Functions found in the stripped copies (change 617): of those the
    symbols name, those found at their address; the others found, by kind:
    import stubs and start-up code, false starts inside a named function,
    starts in no named function (unnamed code, or data taken for code),
    outside the executable sections; and of those found at the right
    start, the size Kire gives against the symbol's."""
    b = [v for v in (r.get("binaries") or {}).values() if isinstance(v, dict) and "symbols" in v]
    if not b:
        return
    sym = sum(v["symbols"] for v in b)
    fnd = sum(v["found"] for v in b)
    ext = sum(v.get("extra", 0) for v in b)
    k = {}
    for v in b:
        for x, n in (v.get("extra_kinds") or {}).items():
            if isinstance(n, int):
                k[x] = k.get(x, 0) + n
    line = f"  functions found {fnd}/{sym} ({100 * fnd / max(1, sym):.1f}%), {ext} more"
    if k:
        line += (f": {k.get('stubs', 0)} import stubs and start-up, {k.get('inside', 0)} starting inside a function, "
                 f"{k.get('between', 0)} in no named function, {k.get('not code', 0)} outside the code; "
                 f"of those found, {k.get('shorter', 0)} shorter and {k.get('longer', 0)} longer than the symbol says"
                 + (f" ({k['shorter, data']} more shorter by a literal pool or table after the code)"
                    if k.get("shorter, data") else ""))
    print(line)


def common(new, old):
    """The two runs' verdicts on the functions both samples hold."""
    a = dict(kinds(old))
    for name, rc in kinds(new):
        moves = {}
        same = {"agrees": [0, 0], "differs": [0, 0]}
        n = 0
        for b, v in rc.items():
            w = (a.get(name) or {}).get(b)
            if not isinstance(w, dict) or "verdicts" not in v or "verdicts" not in w:
                continue
            for addr, x in v["verdicts"].items():
                y = w["verdicts"].get(addr)
                if y is None:
                    continue
                n += 1
                for k, letter in (("agrees", "a"), ("differs", "d")):
                    same[k][0] += y == letter
                    same[k][1] += x == letter
                if x != y:
                    moves[f"{y}->{x}"] = moves.get(f"{y}->{x}", 0) + 1
        if n:
            print(f"  {name:<12} on the {n} functions both samples hold: behave the same "
                  f"{same['agrees'][0]} -> {same['agrees'][1]}, differ {same['differs'][0]} -> {same['differs'][1]}; "
                  f"moved (a agrees, d differs, i no verdict, s not run, k kept as assembly): "
                  f"{', '.join(f'{k} {c}' for k, c in sorted(moves.items(), key=lambda m: -m[1])) or 'none'}")
        # How much the C reads like machine code, on the functions both
        # runs measured (change 516).
        import os
        import sys as _sys
        _sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import readability
        for view in ("readable", "compilable"):
            ta, tb = [], []
            # (Only what both measured: a count added since, `copies` in
            # 519, isn't in the older result.)
            width = len(readability.FIELDS)
            for b, v in rc.items():
                w = (a.get(name) or {}).get(b)
                if not isinstance(w, dict):
                    continue
                old_r = (w.get("readability") or {}).get(view) or {}
                for addr, l in ((v.get("readability") or {}).get(view) or {}).items():
                    if addr in old_r:
                        width = min(width, len(old_r[addr]), len(l))
                        ta.append(readability.unpack(old_r[addr]))
                        tb.append(readability.unpack(l))
            for m in ta + tb:
                for k in readability.FIELDS[width:]:
                    m[k] = 0
            if ta:
                x, y = readability.totals(ta), readability.totals(tb)
                print(f"  {'':<12} reads like machine code, {view}, on the {len(ta)} functions both measured: "
                      f"{100 * readability.marks(x) / max(1, x['lines']):.1f} -> "
                      f"{100 * readability.marks(y) / max(1, y['lines']):.1f} marks per 100 lines")


if __name__ == "__main__":
    main()
