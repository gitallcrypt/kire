#!/usr/bin/env python3
"""How well `db diff` matches functions, where the answer is known.

    score.py PROJECT.db A B [--truth name|address] [--kire PATH] [--show N]

Runs `db diff A B --ignore-names --all --json` (the names left out of the
matching) and scores the pairs against the truth:

- `name`: the functions' own names (symbols) in both binaries: two
  builds of one program (gcc and clang, two releases). A pair is right
  when both have the same name; the functions that can be matched are
  those whose name is in both, once each.
- `address`: the same address: a binary against a stripped copy of
  itself.

Prints precision (of the pairs it could check, the right ones) and recall
(of the functions that can be matched, the ones matched right), of the
sure pairs (what `--carry` names after) and of all, and per stage.
"""
import argparse
import collections
import json
import os
import re
import sqlite3
import subprocess
import sys


def main():
    # (Not `RSOBJDUMP`, the old name: see tools/corpus/corpus.py.)
    if os.environ.get("RSOBJDUMP") and not os.environ.get("KIRE"):
        sys.exit("RSOBJDUMP is no longer read (the rsobjdump command is gone since change 771): set KIRE to the kire binary instead")
    ap = argparse.ArgumentParser()
    ap.add_argument("db")
    ap.add_argument("a")
    ap.add_argument("b")
    ap.add_argument("--truth", choices=["name", "address"], default="name")
    ap.add_argument("--kire", default=os.environ.get("KIRE", "kire"))
    ap.add_argument("--show", type=int, default=0, help="list N wrong pairs")
    ap.add_argument("--json", help="write the scores here")
    ap.add_argument("--names-from", help="B's names from this binary (id) at the same addresses: B is a stripped copy of it")
    args = ap.parse_args()
    out = subprocess.run([args.kire, "db", args.db, "diff", args.a, args.b, "--ignore-names", "--all", "--json"],
                         capture_output=True, text=True)
    if out.returncode != 0:
        sys.exit(out.stderr)
    d = json.loads(out.stdout)
    con = sqlite3.connect(args.db)
    # (GCC's clones and parts by the function they are of: `f.isra.0` is
    # clang's `f`.)
    # (And C++'s complete and base object constructors and destructors,
    # C1/C2 and D1/D2, as one: compilers make one an alias of the other,
    # or emit both alike.)
    def norm(n):
        n = n.split(".")[0]
        return re.sub(r"(C|D)[12](E|Ev)", r"\1x\2", n) if n.startswith("_Z") else n
    name = {i: norm(n) for i, n in con.execute("SELECT id, name FROM functions WHERE name IS NOT NULL")}
    if args.names_from:
        by_addr = {a: norm(n) for a, n in con.execute(
            "SELECT address, name FROM functions WHERE binary_id = ? AND name IS NOT NULL", (args.names_from,))}
        for i, a in con.execute("SELECT f.id, f.address FROM functions f WHERE f.binary_id = ?", (d["b"]["id"],)):
            name[i] = by_addr.get(a)

    def key(f):
        if args.truth == "address":
            return f["address"]
        return name.get(f["id"])

    def possible():
        ka = collections.Counter(k for k in map(key, d["pairs_a_all"]) if k is not None)
        kb = collections.Counter(k for k in map(key, d["pairs_b_all"]) if k is not None)
        return sum(1 for k, n in ka.items() if n == 1 and kb.get(k) == 1)

    # Every function of each side: matched or not.
    d["pairs_a_all"] = [p["a"] for p in d["pairs"]] + d["only_a"]
    d["pairs_b_all"] = [p["b"] for p in d["pairs"]] + d["only_b"]
    total = possible()
    ka_all = collections.Counter(k for k in map(key, d["pairs_a_all"]) if k is not None)
    kb_all = collections.Counter(k for k in map(key, d["pairs_b_all"]) if k is not None)
    unique = {k for k, n in ka_all.items() if n == 1 and kb_all.get(k) == 1}
    checked = right = 0
    sure_checked = sure_right = 0
    stages = collections.defaultdict(lambda: [0, 0])
    wrong = []
    for p in d["pairs"]:
        ka, kb = key(p["a"]), key(p["b"])
        # (A name more than one function has, `f` and its clone
        # `f.part.0`, two static `f`s: can't tell which is which.)
        if ka is None or kb is None or ka not in unique or kb not in unique:
            continue
        checked += 1
        ok = ka == kb
        right += ok
        if p["sure"]:
            sure_checked += 1
            sure_right += ok
        stages[p["how"]][0] += 1
        stages[p["how"]][1] += ok
        if not ok:
            wrong.append((p["similarity"], p["how"], ka, kb, "sure" if p["sure"] else "possible"))
    prec = right / checked if checked else 0
    rec = right / total if total else 0
    sprec = sure_right / sure_checked if sure_checked else 0
    srec = sure_right / total if total else 0
    print(f"{d['a']['name']} ({d['a']['functions']}) vs {d['b']['name']} ({d['b']['functions']}): "
          f"sure: precision {sprec:.1%} ({sure_right}/{sure_checked}), recall {srec:.1%}; "
          f"with the possible: precision {prec:.1%} ({right}/{checked}), recall {rec:.1%} ({right}/{total})")
    print("  by stage: " + ", ".join(f"{k} {v[1]}/{v[0]}" for k, v in sorted(stages.items())))
    if args.show:
        # The functions that could have been matched and weren't: unmatched
        # on both sides, or matched elsewhere.
        pa = {key(p["a"]): p for p in d["pairs"]}
        pb = {key(p["b"]): p for p in d["pairs"]}
        oa = {key(f): f for f in d["only_a"]}
        ob = {key(f): f for f in d["only_b"]}
        kinds = collections.Counter()
        for k in set(oa) | set(ob) | set(pa) | set(pb):
            if k is None or (k in pa and key(pa[k]["b"]) == k):
                continue
            if k in oa and k in ob:
                kinds["both unmatched"] += 1
                kinds["both unmatched, small"] += max(oa[k]["size"], ob[k]["size"]) < 64
            elif (k in oa or k in pa) and (k in ob or k in pb):
                kinds["matched elsewhere"] += 1
        print("  missed: " + ", ".join(f"{k} {v}" for k, v in kinds.items()))
        both = sorted(k for k in set(oa) & set(ob) if k is not None)
        print("  e.g. " + ", ".join(f"{k} ({oa[k]['size']}/{ob[k]['size']})" for k in both[:args.show]))
    for w in sorted(wrong, reverse=True)[:args.show]:
        print(f"  wrong ({w[4]}) {w[0]:.3f} {w[1]}: {w[2]} -> {w[3]}")
    if args.json:
        with open(args.json, "w") as f:
            json.dump({"sure_precision": sprec, "sure_recall": srec,
                       "precision": prec, "recall": rec, "right": right, "checked": checked, "possible": total,
                       "matched": d["matched"], "stages": stages}, f, indent=1)


if __name__ == "__main__":
    main()
