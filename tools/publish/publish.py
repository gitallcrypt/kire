#!/usr/bin/env python3
"""Copy the last commit, without notes/, into a checkout of the public
repository.

    python tools/publish/publish.py --dry-run [--to PUBLIC]
        what would go public (and, with --to, what would change there),
        and the scan for private words; nothing is written
    python tools/publish/publish.py --to PUBLIC
        write it into PUBLIC (a git checkout of the public repository):
        files added and changed, files no longer published removed, all
        staged with `git add -A`; then commit and push there yourself
    python tools/publish/publish.py --to PUBLIC --commit "MESSAGE"
        ... and commit it there (never pushes)

What is published is the committed tree (HEAD), not the working tree, so
uncommitted work never goes out. Left out: notes/ (the working notes:
plans, history, findings).

Before anything is written, every published file is searched for the
words in notes/private-words.txt (one per line, case-insensitive; `#`
starts a comment): user and computer names, private paths. They are
looked for as ASCII and as UTF-16 (Windows resources and PDBs keep names
so). Any hit stops the publish and is listed; fix the file (a test
program built under a user folder: rebuild it elsewhere) and commit.
"""
import argparse, io, os, subprocess, sys, tarfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PRIVATE = ("notes/",)
WORDS = os.path.join(ROOT, "notes", "private-words.txt")


def git(*args, cwd=ROOT, data=False):
    r = subprocess.run(["git", *args], cwd=cwd, capture_output=True)
    if r.returncode != 0:
        sys.exit("git %s: %s" % (" ".join(args), r.stderr.decode(errors="replace").strip()))
    return r.stdout if data else r.stdout.decode()


def published():
    """The committed tree without the private paths: {path: bytes}."""
    tar = tarfile.open(fileobj=io.BytesIO(git("archive", "--format=tar", "HEAD", data=True)))
    out = {}
    for m in tar.getmembers():
        if m.isfile() and not m.name.startswith(PRIVATE):
            out[m.name] = tar.extractfile(m).read()
    return out


def words():
    if not os.path.exists(WORDS):
        sys.exit("no %s: list the private words there first (it is never published)" % os.path.relpath(WORDS, ROOT))
    out = []
    for line in open(WORDS, encoding="utf-8"):
        w = line.split("#", 1)[0].strip()
        if w:
            out.append(w)
    if not out:
        sys.exit("%s lists no words" % os.path.relpath(WORDS, ROOT))
    return out


def scan(files, ws):
    """(path, word) for each private word found, as ASCII or UTF-16LE."""
    hits = []
    forms = []
    for w in ws:
        low = w.lower()
        forms.append((w, low.encode("utf-8"), low.encode("utf-16-le")))
    for path, data in sorted(files.items()):
        low = data.lower()
        for w, a, u in forms:
            # (lower() on bytes only folds ASCII: UTF-16LE's ASCII letters
            # are single bytes beside zeros, so they fold too.)
            if a in low or u in low:
                hits.append((path, w))
    return hits


def checkout_files(to):
    return set(p for p in git("ls-files", "-z", cwd=to).split("\0") if p)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--to", help="a git checkout of the public repository")
    ap.add_argument("--dry-run", action="store_true", help="write nothing")
    ap.add_argument("--commit", metavar="MESSAGE", help="commit in --to after writing (never pushes)")
    a = ap.parse_args()
    if not a.dry_run and not a.to:
        sys.exit("give --to PUBLIC, or --dry-run")
    if a.to:
        to = os.path.abspath(a.to)
        if not os.path.isdir(os.path.join(to, ".git")):
            sys.exit("%s is not a git checkout" % to)
        if os.path.samefile(to, ROOT):
            sys.exit("--to is this repository: give the public repository's checkout")
    head = git("rev-parse", "--short", "HEAD").strip()
    files = published()
    size = sum(len(d) for d in files.values())
    print("HEAD %s: %d files, %.1f MB to publish (left out: %s)" % (head, len(files), size / 1e6, ", ".join(PRIVATE)))
    hits = scan(files, words())
    if hits:
        print("private words found, nothing written:")
        for path, w in hits:
            print("  %s: %s" % (path, w))
        sys.exit(1)
    print("no private words found")
    if not a.to:
        return
    there = checkout_files(to)
    added = sorted(p for p in files if p not in there)
    removed = sorted(p for p in there if p not in files)
    changed = []
    for p in sorted(files):
        if p in there:
            full = os.path.join(to, p)
            if not os.path.exists(full) or open(full, "rb").read() != files[p]:
                changed.append(p)
    print("in %s: %d added, %d changed, %d removed" % (to, len(added), len(changed), len(removed)))
    for kind, ps in (("added", added), ("changed", changed), ("removed", removed)):
        for p in ps[:40]:
            print("  %s %s" % (kind, p))
        if len(ps) > 40:
            print("  ... %d more %s" % (len(ps) - 40, kind))
    if a.dry_run:
        return
    for p in removed:
        os.remove(os.path.join(to, p))
    for p in added + changed:
        full = os.path.join(to, p)
        os.makedirs(os.path.dirname(full) or to, exist_ok=True)
        with open(full, "wb") as f:
            f.write(files[p])
    git("add", "-A", cwd=to)
    if a.commit:
        git("commit", "-q", "-m", a.commit, cwd=to)
        print(git("log", "--oneline", "-1", cwd=to).strip())
    else:
        print("staged in %s; commit and push there" % to)


if __name__ == "__main__":
    main()
