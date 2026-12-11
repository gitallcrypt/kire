#!/usr/bin/env python3
"""Item 2, step 4: inlined std code found by what it computes.

Each pattern function and each program function is reduced to its facts
(`kire db P facts BIN --generic`: the stores, tests and calls, as canonical
text over generic leaves, each with its instruction's address). A pattern
matches where a window of a program function holds most of its facts;
facts rare in the program weigh more. Scored as match_anchors.py does.

    match_facts.py PATTERN_DB PATTERN_BIN PATTERN_SYMBOLS PROGRAM_DB PROGRAM_BIN KEY.json
        [--symbols PROGRAM_WITH_SYMBOLS] [--kire PATH] [--min-score 0.8]
"""
import argparse, collections, math, os, re, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from match_anchors import family_of, score  # noqa: E402


ADD = re.compile(r"\(add 8 0x([0-9a-f]+):8 x:8\)")
LOADX = re.compile(r"\((load \d+) x:8\)")


def relative(t):
    """Offsets from a base made relative within the fact: an object inlined
    at `x + 0x28` reads the fields the pattern reads at `x`, `x + 0x10`
    (`--relative`)."""
    offs = [int(m.group(1), 16) for m in ADD.finditer(t)]
    if LOADX.search(t):
        offs.append(0)
    if not offs:
        return t
    m = min(offs)
    if m == 0:
        return t
    t = LOADX.sub(lambda g: f"({g.group(1)} (add 8 0x0:8 x:8))", t)
    t = ADD.sub(lambda g: "x:8" if int(g.group(1), 16) == m else f"(add 8 {int(g.group(1), 16) - m:#x}:8 x:8)", t)
    return t


def facts(kire, db, binary, rel=False):
    out = subprocess.run([kire, "db", db, "facts", binary, "--generic"], capture_output=True, text=True).stdout
    by = collections.defaultdict(list)
    for l in out.splitlines():
        f, at, t = l.split("\t", 2)
        # (A return is the pattern's own, not part of a copy inlined
        # elsewhere; a call to a function of the binary says nothing.)
        if t.startswith("ret ") or t == "call fn":
            continue
        by[int(f, 16)].append((int(at, 16), relative(t) if rel else t))
    return by


def names(binary):
    out = subprocess.run(["nm", "--defined-only", binary], capture_output=True, text=True).stdout
    return {int(x.split()[0], 16): x.split()[2] for x in out.splitlines() if len(x.split()) == 3}


def candidates(pats, prog, min_score):
    """(score, facts, function, pattern, lo, hi) of every window of a
    program function that holds most of a pattern's facts."""
    # How rare each fact is in the program: rarer ones weigh more.
    df = collections.Counter(t for fs in prog.values() for t in {t for _, t in fs})
    nf = max(1, len(prog))
    weight = lambda t: math.log(1 + nf / (1 + df.get(t, 0)))
    where = collections.defaultdict(list)
    for f, fs in prog.items():
        fs.sort()
        for i, (at, t) in enumerate(fs):
            where[t].append((f, i))
    cands = []
    for n, (need, span) in pats.items():
        total = sum(weight(t) * c for t, c in need.items())
        rare = min(need, key=lambda t: df.get(t, 0))
        seen = set()
        for f, i in where.get(rare, []):
            fs = prog[f]
            at = fs[i][0]
            lo, hi = at - 2 * span - 32, at + 2 * span + 32
            win = [(x, t) for x, t in fs if lo <= x <= hi and t in need]
            have = collections.Counter(t for _, t in win)
            got = sum(weight(t) * min(c, have[t]) for t, c in need.items())
            sc = got / total if total else 0
            if sc >= min_score:
                xs = [x for x, _ in win]
                key = (f, min(xs))
                if key in seen:
                    continue
                seen.add(key)
                cands.append((sc, len(need), f, n, min(xs), max(xs) + 1))
    return cands


def anchors(ma, a):
    """match_anchors.py's matches, by function address."""
    pf, pev = ma.events(a.kire, a.with_anchors)
    pats = {}
    for fid, (addr, size, name) in pf.items():
        if ma.family_of(name)[0]:
            toks = frozenset(t for _, t in pev.get(fid, []))
            if len(toks) >= 2:
                pats[name] = toks
    order = sorted(pats, key=lambda n: -len(pats[n]))
    gf, gev = ma.events(a.kire, a.program_db)
    out = []
    for fid, evs in gev.items():
        evs.sort()
        taken = []
        for name in order:
            toks = pats[name]
            for s0 in [s for s, t in evs if t in toks]:
                win = [(s, t) for s, t in evs if s0 <= s < s0 + 256 and t in toks]
                if {t for _, t in win} >= toks:
                    lo, hi = s0, max(s for s, _ in win) + 1
                    if not any(l <= lo < h or lo <= l < hi for l, h in taken):
                        taken.append((lo, hi))
                        out.append((gf[fid][0], gf[fid][2], name, lo, hi))
                    break
    return out


def main():
    ap = argparse.ArgumentParser()
    for x in ("pattern_db", "pattern_bin", "pattern_symbols", "program_db", "program_bin", "key"):
        ap.add_argument(x)
    ap.add_argument("--symbols")
    ap.add_argument("--kire", default="kire")
    ap.add_argument("--min-score", type=float, default=0.8)
    ap.add_argument("--min-facts", type=int, default=2, help="patterns with fewer distinct facts are not tried")
    ap.add_argument("--min-bytes", type=int, default=16)
    ap.add_argument("--show", type=int, default=0)
    ap.add_argument("--relative", action="store_true", help="offsets from a base relative within each fact")
    ap.add_argument("--negative", action="append", default=[], metavar="DB:BIN",
                    help="a program with no std code (C): patterns matching there are left out")
    ap.add_argument("--with-anchors", metavar="ANCHOR_PATTERN_DB",
                    help="match_anchors.py's matches first (on this pattern project), then these where they don't overlap")
    a = ap.parse_args()
    nm = names(a.pattern_symbols)
    pats = {}
    for f, fs in facts(a.kire, a.pattern_db, a.pattern_bin, a.relative).items():
        n = nm.get(f)
        # (Not a pattern's cold part, which gcc splits off.)
        if not n or ".cold" in n or not family_of(n)[0] or len({t for _, t in fs}) < a.min_facts:
            continue
        span = max(x for x, _ in fs) - min(x for x, _ in fs) + 1
        pats[n] = (collections.Counter(t for _, t in fs), span)
    # Patterns that match in a program with no std code say nothing.
    for neg in a.negative:
        db, binary = neg.split(":", 1)
        bad = {c[3] for c in candidates(pats, facts(a.kire, db, binary, a.relative), a.min_score)}
        for n in bad:
            del pats[n]
        print(f"left out, matching in {os.path.basename(binary)}: {len(bad)} ({', '.join(sorted(bad))})")
    prog = facts(a.kire, a.program_db, a.program_bin, a.relative)
    cands = candidates(pats, prog, a.min_score)
    # Best first, no overlaps within a function.
    cands.sort(key=lambda c: (-c[0], -c[1]))
    taken = collections.defaultdict(list)
    matches = []
    if a.with_anchors:
        import match_anchors as ma
        for addr, gname, n, lo, hi in anchors(ma, a):
            taken[addr].append((lo, hi))
            matches.append((addr, gname, n, lo, hi))
    for sc, k, f, n, lo, hi in cands:
        if any(l <= lo < h or lo <= l < hi for l, h in taken[f]):
            continue
        taken[f].append((lo, hi))
        matches.append((f, hex(f), n, lo, hi))
    print(f"patterns with {a.min_facts}+ facts: {len(pats)}")
    score(matches, a.key, a.symbols, a.min_bytes, a.show)
    print("matches by pattern family:", dict(collections.Counter(family_of(m[2])[0] for m in matches).most_common(14)))


if __name__ == "__main__":
    main()
