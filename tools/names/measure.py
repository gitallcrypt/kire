#!/usr/bin/env python3
"""How right `db guess-names` is: binaries with symbols (ELF with a symbol
table, PE with its PDB beside it) are copied without them (ELF stripped,
PE copied away from its PDB), the copies' names guessed, and each guess
compared with the real name at the same address.

A guess is scored by its words: the words of the guessed name (split at
`_` and case changes, lower case, a plural `s` dropped; a lower-case API
prefix like `vk` and the `Wrapper` suffix left out) that are in the real
name, over the guessed words: the word precision, 0 to 1 per function.

    python3 tools/names/measure.py BINARY... [--kire PATH]

Prints, per binary and kind of evidence (message, table, known constants,
wrapper), how many
functions were named, how many have at least one right word, and the mean
word precision; the guesses with no right word are listed.
"""
import argparse, os, re, shutil, sqlite3, subprocess, sys, tempfile

STOP = {"wrapper"}

def words(n):
    n = re.sub(r"_\d+$", "", n)                      # a clash's _2
    n = re.sub(r"^[a-z]{1,3}(?=[A-Z])", "", n)       # vkCreateSemaphore
    n = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", n)
    n = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", n)
    out = []
    for w in re.split(r"[^A-Za-z]+", n):
        w = w.lower()
        if len(w) < 2 or w in STOP:
            continue
        if w.endswith("s") and len(w) > 3:
            w = w[:-1]
        out.append(w)
    return out

def real_name(name, dem):
    n = dem or name
    while True:                                      # generic arguments
        m = re.sub(r"<[^<>]*>", "", n)
        if m == n:
            break
        n = m
    n = n.split("::")[-1].split("(")[0]
    n = n.split(".")[0]                              # foo.isra.0
    n = re.sub(r"@\d+$", "", n)                      # stdcall
    return n.lstrip("_?")

def run(rso, *args):
    r = subprocess.run([rso, *args], capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit(f"{' '.join(args)}: {r.stderr.strip()}")
    return r.stdout

def main():
    # (Not `RSOBJDUMP`, the old name: see tools/corpus/corpus.py.)
    if os.environ.get("RSOBJDUMP") and not os.environ.get("KIRE"):
        sys.exit("RSOBJDUMP is no longer read (the rsobjdump command is gone since change 771): set KIRE to the kire binary instead")
    ap = argparse.ArgumentParser()
    ap.add_argument("binaries", nargs="+")
    ap.add_argument("--kire", default=os.environ.get("KIRE", "target/release/kire"))
    a = ap.parse_args()
    tmp = tempfile.mkdtemp(prefix="guess-measure-")
    total = {}
    try:
        for b in a.binaries:
            base = os.path.basename(b)
            real_db = os.path.join(tmp, base + ".real.db")
            run(a.kire, "db", real_db, "add", "--no-deps", "--no-code", b)
            bare = os.path.join(tmp, "bare", base)
            os.makedirs(os.path.dirname(bare), exist_ok=True)
            with open(b, "rb") as f:
                elf = f.read(4) == b"\x7fELF"
            if elf:
                subprocess.run(["objcopy", "--strip-all", b, bare], check=True)
            else:
                shutil.copy(b, bare)
            bare_db = os.path.join(tmp, base + ".bare.db")
            # (`add` guesses names itself since change 520: not here, so
            # `guess-names` says what it named and from what.)
            run(a.kire, "db", bare_db, "add", "--no-deps", "--no-code", "--no-guess-names", bare)
            out = run(a.kire, "db", bare_db, "guess-names", base)
            db = sqlite3.connect(real_db)
            kinds = {}
            for line in out.splitlines():
                m = re.match(r"([0-9a-f]+): \S+ named guess_(\S+) \((.*)\)$", line)
                if not m:
                    continue
                kind = ("wrapper" if m.group(3).endswith("a wrapper")
                        else "table" if m.group(3).startswith("a table")
                        else "consts" if m.group(3).startswith("it uses known constants") else "message")
                r = db.execute("SELECT name, demangled FROM functions WHERE address = ?",
                               (int(m.group(1), 16),)).fetchone()
                if not r or not r[0]:
                    continue
                g, rw = words(m.group(2)), set(words(real_name(*r)))
                if not g or not rw:
                    continue
                right = sum(w in rw for w in g)
                k = kinds.setdefault(kind, [0, 0.0, 0, []])
                k[0] += 1; k[1] += right / len(g); k[2] += right > 0
                if not right:
                    k[3].append(f"{r[0]} <- guess_{m.group(2)}")
            for kind, (n, prec, hit, wrong) in sorted(kinds.items()):
                print(f"{base}: {kind}: {n} functions named; at least one right word: {hit}; "
                      f"mean word precision {prec / n:.2f} (0-1)")
                for w in wrong:
                    print(f"    no right word: {w}")
                t = total.setdefault(kind, [0, 0.0, 0])
                t[0] += n; t[1] += prec; t[2] += hit
        for kind, (n, prec, hit) in sorted(total.items()):
            print(f"all: {kind}: {n} functions named; at least one right word: {hit}; "
                  f"mean word precision {prec / max(n, 1):.2f} (0-1)")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

if __name__ == "__main__":
    main()
