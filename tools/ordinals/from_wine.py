#!/usr/bin/env python3
"""Writes src/decompile/ordinals.txt: functions of Windows DLLs by ordinal,
for imports by ordinal and `GetProcAddress(module, ordinal)` when the DLL
itself isn't there to say. The facts (library, ordinal, name) are read
from Wine's export lists (`dlls/<lib>/<lib>.spec`), which match Windows'
ordinals because programs import by them.

Only ordinals Windows keeps from version to version: every one of the
libraries that are imported by ordinal as a rule (ws2_32, wsock32,
oleaut32, xinput), and of the others (comctl32, shell32, shlwapi) only
functions exported by ordinal alone (`-noname`, `-ordinal`), whose
numbers are all they have.

    python3 tools/ordinals/from_wine.py SPEC_DIR > src/decompile/ordinals.txt

SPEC_DIR holds the .spec files (from github.com/wine-mirror/wine).
"""
import os, re, sys

ALL = ["ws2_32", "wsock32", "oleaut32", "xinput1_3", "xinput1_4"]
BY_ORDINAL_ONLY = ["comctl32", "shell32", "shlwapi"]

def entries(path, only_ordinal):
    for line in open(path, encoding="utf-8"):
        line = line.split("#", 1)[0]
        m = re.match(r"^\s*(\d+)\s+(\S+)\s+(.*)$", line)
        if not m:
            continue
        ordinal, kind, rest = int(m.group(1)), m.group(2), m.group(3).split()
        flags = [t for t in rest if t.startswith("-")]
        names = [t for t in rest if not t.startswith("-")]
        if not names or kind in ("equate", "variable"):
            continue
        name = names[0].split("(")[0]
        if "-private" in flags or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
            continue
        if only_ordinal and not ({"-noname", "-ordinal"} & set(flags)):
            continue
        yield ordinal, name

def main():
    d = sys.argv[1]
    print("# Functions of Windows DLLs by ordinal (see tools/ordinals/from_wine.py,")
    print("# which wrote this from Wine's export lists): library ordinal name.")
    for lib in ALL + BY_ORDINAL_ONLY:
        p = os.path.join(d, lib + ".spec")
        seen = set()
        for o, n in entries(p, lib in BY_ORDINAL_ONLY):
            if o not in seen:
                seen.add(o)
                print(f"{lib} {o} {n}")

if __name__ == "__main__":
    main()
