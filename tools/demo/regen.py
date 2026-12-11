"""Regenerate the demo project (demo/demo.db) with the current build:
relink, analyze, and the per-binary summaries the viewer shows.

    python tools/demo/regen.py [--kire PATH] [--db demo/demo.db] [--rescan]

--rescan adds the demo files and the test fixtures again (after a change
to what `db add` finds); without it, only the fixtures not in the project
yet are added. Run from anywhere; paths are the repository's.
"""

import argparse
import hashlib
import os
import sqlite3
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
EXE = ".exe" if os.name == "nt" else ""


def run(argv):
    print("$", " ".join(argv), flush=True)
    r = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
    lines = r.stdout.strip().splitlines()
    if lines:
        print(lines[-1], flush=True)
    if r.returncode != 0:
        print(r.stdout[-4000:], flush=True)
        sys.exit("failed: exit code %d" % r.returncode)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--kire", default=os.path.join(ROOT, "target", "release", "kire" + EXE))
    ap.add_argument("--db", default=os.path.join(ROOT, "demo", "demo.db"))
    ap.add_argument("--rescan", action="store_true")
    a = ap.parse_args()
    r, db = a.kire, a.db
    if not os.path.exists(db):
        sys.exit("%s: no such project" % db)
    f = lambda *p: os.path.join(ROOT, "tests", "fixtures", *p)
    d = lambda *p: os.path.join(ROOT, "demo", "files", *p)
    more = [("dbobj", "main.o"), ("dbobj", "libab.a"), ("dbg", "win", "shapes.exe"), ("dbg", "linux", "tool"), ("dbg", "mac", "mtool"),
            ("types", "zoo"), ("types", "zoo.exe"), ("built", "built"), ("built", "built.exe"), ("types", "zoo-stripped"),
            ("decompile", "loops-O2"), ("decompile", "loops.exe"), ("decompile", "loops32.exe"), ("decompile", "loops-arm64"),
            ("eh", "eh"), ("eh", "eh.exe"), ("eh", "eh-mac"), ("eh", "nested"), ("eh", "nested.exe"), ("eh", "nested-fh4.exe"),
            ("caps", "caps"), ("caps", "caps.exe"), ("go", "shapes"), ("objc", "zoo"),
            ("datacode", "switches.exe"), ("regwrap", "shared.exe"), ("eh", "nested-x86.exe"), ("sfx2", "sfx2.exe"),
            ("lookup", "lookup32.dll"), ("lookup", "lookup64.dll"), ("protector", "flagops"), ("protector", "flagops-nosections"),
            ("sig", "libmini-x86_64.a"), ("sig", "prog-x86_64")]
    if not a.rescan:
        c = sqlite3.connect(db)
        have = {row[0] for row in c.execute("SELECT sha256 FROM binaries")}
        c.close()
        new = [f(*p) for p in more if hashlib.sha256(open(f(*p), "rb").read()).hexdigest() not in have]
        if new:
            run([r, "db", db, "add", "--no-code", "--no-deps"] + new)
    if a.rescan:
        c = sqlite3.connect(db)
        c.execute("UPDATE binaries SET functions_scanned = 0")
        c.commit()
        c.close()
        run([r, "db", db, "add", "--no-code", "--system-libraries", "--sysroot", d(), d("distlib", "t64.exe"), d("distlib", "t32.exe"), d("distlib", "t64-arm.exe"), d("usr", "bin", "ls"), d("usr", "bin", "grep")])
        run([r, "db", db, "add", "--no-code", "--system-libraries", "--sysroot", f("dbmac"), f("dbmac", "mapp")])
        run([r, "db", db, "add", "--no-code", f("dbapp", "app.exe")])
        run([r, "db", db, "add", "--no-code", "--no-deps"] + [f(*p) for p in more])
    run([r, "db", db, "relink"])
    run([r, "db", db, "analyze"])
    c = sqlite3.connect(db)
    ids = [row[0] for row in c.execute("SELECT id FROM binaries")]
    c.close()
    for i in ids:
        subprocess.run([r, "db", db, "info", str(i)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    c = sqlite3.connect(db)
    c.execute("VACUUM")
    c.close()
    print("%s: %d binaries, %d bytes" % (db, len(ids), os.path.getsize(db)))


if __name__ == "__main__":
    main()
