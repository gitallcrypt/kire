#!/usr/bin/env python3
"""Score a parser written from the binary alone against the sealed
expectations: score.py OUTDIR PARSER.py. The parser is run as
`python3 PARSER.py SAMPLE` and prints JSON: {"version", "flags",
"entries": [{"name", "size", "sha256"}]} (the sizes and hashes of the
files the container holds, unpacked), or for a database {"tables": [{"name",
"columns", "rows"}]}. Prints, per sample, how many of its fields are
right; nothing of the spec."""
import json, os, subprocess, sys

out, parser = sys.argv[1], sys.argv[2]
total = right = 0
for f in sorted(os.listdir(os.path.join(out, "samples"))):
    want = json.load(open(os.path.join(out, "sealed", "expected", f.replace(".bin", ".json"))))
    r = subprocess.run([sys.executable, parser, os.path.join(out, "samples", f)], capture_output=True, text=True)
    try:
        got = json.loads(r.stdout)
    except Exception:
        got = {}
    n = ok = 0
    if "tables" in want:
        # A database: per table its name, columns and row count, then each
        # row (in the index's order).
        gt = got.get("tables", [])
        for i, t in enumerate(want["tables"]):
            g = gt[i] if i < len(gt) else {}
            for k in ("name", "columns"):
                n += 1
                ok += g.get(k) == t[k]
            n += 1
            ok += len(g.get("rows", [])) == len(t["rows"])
            for j, row in enumerate(t["rows"]):
                n += 1
                ok += j < len(g.get("rows", [])) and g["rows"][j] == row
        total += n
        right += ok
        print(f"{f}: {ok}/{n}" + ("" if r.returncode == 0 else f" (parser failed: {r.stderr.strip()[-200:]})"))
        continue
    for k in ("version", "flags"):
        n += 1
        ok += got.get(k) == want[k]
    n += 1
    ok += len(got.get("entries", [])) == len(want["entries"])
    for i, e in enumerate(want["entries"]):
        g = got.get("entries", [])[i] if i < len(got.get("entries", [])) else {}
        for k in ("name", "size", "sha256"):
            n += 1
            ok += g.get(k) == e[k]
    total += n
    right += ok
    print(f"{f}: {ok}/{n}" + ("" if r.returncode == 0 else f" (parser failed: {r.stderr.strip()[-200:]})"))
print(f"all: {right}/{total}")
