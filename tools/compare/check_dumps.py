#!/usr/bin/env python3
"""Summarise the dumps of tools/compare (dump_ida.py, DumpGhidra.java):
for each, the tool and version, functions, how many decompiled, the
commonest errors, the time taken, and whether the run finished. A first
look before the scoring; it reads only the dumps.

    python3 check_dumps.py DIR [DIR...]
"""
import collections
import glob
import json
import os
import re
import sys


def main():
    files = []
    for d in sys.argv[1:] or ["."]:
        files += sorted(glob.glob(os.path.join(d, "*.ida.jsonl")) + glob.glob(os.path.join(d, "*.ghidra.jsonl")))
    if not files:
        sys.exit("no *.ida.jsonl or *.ghidra.jsonl files")
    for path in files:
        meta, done, funcs, names = None, None, [], 0
        bad = 0
        for line in open(path, encoding="utf-8"):
            try:
                o = json.loads(line)
            except ValueError:
                bad += 1
                continue
            k = o.get("kind")
            if k == "meta":
                meta = o
            elif k == "done":
                done = o
            elif k == "function":
                funcs.append(o)
            elif k == "name":
                names += 1
        ok = sum(1 for f in funcs if "c" in f)
        errs = collections.Counter((f.get("error") or "")[:70] for f in funcs if "error" in f)
        secs = sum(f.get("seconds") or 0 for f in funcs)
        print(f"{os.path.basename(path)}: {meta and meta.get('tool')} {meta and meta.get('version')}")
        # Functions still named by address: few in a debug or symbols copy
        # (else the tool didn't read the symbols or the PDB).
        unnamed = sum(1 for f in funcs if (f.get("name") or "").split("::")[-1].startswith(("sub_", "FUN_", "thunk_FUN_")))
        extra = ""
        if meta and "pdb_loaded" in meta:
            extra = f", PDB loaded: {meta['pdb_loaded']}"
        print(f"  {meta and (meta.get('file_type') or meta.get('format'))}{extra}; named by address: {unnamed} of {len(funcs)}")
        print(f"  functions {len(funcs)}, decompiled {ok}, names {names}, decompiling {secs:.0f} s"
              + ("" if done else "   ** NOT FINISHED (no 'done' line) **")
              + (f"   ({bad} unreadable lines)" if bad else ""))
        for e, n in errs.most_common(3):
            print(f"    {n:5}  {e}")
        base = path[: -len(".jsonl")]
        # IDA's log: the PDB it loaded (a stripped copy gets none; the
        # others their own folder's), and what Lumina gave (nothing: it
        # is to be off for the comparison).
        log = base + ".log"
        if path.endswith(".ida.jsonl") and os.path.exists(log):
            text = open(log, encoding="utf-8", errors="replace").read()
            lum = sum(int(n) for n in re.findall(r"lumina: applied metadata to (\d+)", text))
            if lum:
                print(f"  ** Lumina gave {lum} functions names or types: switch it off and dump again **")
            inp = (meta or {}).get("input") or ""
            for pdb in re.findall(r"PDB: loading (.+)", text):
                pdb = pdb.strip()
                own = os.path.dirname(pdb.replace("\\", "/")).lower() == os.path.dirname(inp.replace("\\", "/")).lower()
                stripped = "stripped" in os.path.basename(path)
                note = ""
                if stripped:
                    note = "   ** a stripped copy got a PDB **"
                elif not own:
                    note = "   ** not the copy's own PDB **"
                print(f"  PDB {pdb}{note}")
        for extra in (base + ".types.h",):
            if not os.path.exists(extra):
                print(f"  (no {os.path.basename(extra)})")


if __name__ == "__main__":
    main()
