#!/usr/bin/env python3
"""Item 2, before step 5 (e-graphs): why a pattern's facts are missing
from an answer copy it should match. For each outermost copy of a family
the patterns cover, the best pattern of that family and, for each of its
facts not in the copy's facts, the nearest one there:

- same but for constants (offsets, sizes): what relative offsets and
  wildcards are for;
- same after the rewrites an e-graph would apply (`x << k` as `x * 2^k`,
  widenings and narrowings dropped, operands' order): what equality
  saturation could add;
- absent: nothing alike (the code is laid out or split otherwise:
  structure, not algebra).

    near_misses.py PATTERN_DB PATTERN_BIN PATTERN_SYMBOLS PROGRAM_DB PROGRAM_BIN KEY.json [--kire PATH]
"""
import argparse, collections, json, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from match_anchors import FAMILIES, base, family_of  # noqa: E402
from match_facts import facts, names, relative  # noqa: E402

CONST = re.compile(r"0x[0-9a-f]+:\d")


def masked(t):
    return CONST.sub("C", t)


def rewritten(t):
    """What rewriting by algebra would make one form: shifts by a constant
    as products, widenings and narrowings dropped, constants masked, the
    words of each parenthesised group sorted (operands' order)."""
    t = re.sub(r"\(shl (\d) (.+?) 0x([0-9a-f]+):\d\)", lambda m: f"(mul {m.group(1)} {m.group(2)} K)", t)
    t = re.sub(r"\((zext|sext) \d \d ", "(", t)
    t = re.sub(r"\(trunc \d ", "(", t)
    t = masked(t)
    t = re.sub(r"\b(add|mul|and|or|xor) \d\b", r"\1", t)
    return " ".join(sorted(re.findall(r"[a-zA-Z_]+|C|K", t)))


def main():
    ap = argparse.ArgumentParser()
    for x in ("pattern_db", "pattern_bin", "pattern_symbols", "program_db", "program_bin", "key"):
        ap.add_argument(x)
    ap.add_argument("--kire", default="kire")
    ap.add_argument("--min-bytes", type=int, default=16)
    a = ap.parse_args()
    nm = names(a.pattern_symbols)
    pats = collections.defaultdict(list)
    for f, fs in facts(a.kire, a.pattern_db, a.pattern_bin, True).items():
        n = nm.get(f)
        if n and ".cold" not in n and family_of(n)[0]:
            pats[family_of(n)[0]].append((n, [t for _, t in fs]))
    prog = facts(a.kire, a.program_db, a.program_bin, True)
    allf = sorted((at, t) for fs in prog.values() for at, t in fs)
    key = [k for k in json.load(open(a.key))["library_outermost"]
           if sum(h - l for l, h in k["ranges"]) >= a.min_bytes]
    cats = collections.Counter()
    copies = collections.Counter()
    for k in key:
        fams = [p for p, fs in FAMILIES if any(f in base(k["name"]) for f in fs)]
        if not fams:
            continue
        here = [t for at, t in allf if any(l <= at < h for l, h in k["ranges"])]
        if not here:
            copies["no facts in the copy"] += 1
            continue
        best = None
        for fam in fams:
            for n, need in pats.get(fam, []):
                if not need:
                    continue
                miss = [t for t in need if t not in here]
                if best is None or len(miss) / len(need) < best[0]:
                    best = (len(miss) / len(need), n, need, miss)
        if best is None:
            copies["no pattern with facts"] += 1
            continue
        _, n, need, miss = best
        copies["all facts there" if not miss else "facts missing"] += 1
        hm = {masked(t) for t in here}
        hr = {rewritten(t) for t in here}
        for t in miss:
            if masked(t) in hm:
                cats["same but for constants"] += 1
            elif rewritten(t) in hr:
                cats["same after rewriting"] += 1
            else:
                cats["absent"] += 1
    print("copies:", dict(copies))
    tot = sum(cats.values()) or 1
    print("missing facts:", {c: f"{n} ({100 * n / tot:.0f}%)" for c, n in cats.most_common()})


if __name__ == "__main__":
    main()
