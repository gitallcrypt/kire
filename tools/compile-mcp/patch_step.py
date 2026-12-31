"""Apply and commit a patch made elsewhere (the cloud session's change-N),
run by the compile server as the user (so git's lock files are no
trouble). The files are in target/: change-N.patch, expected-N.md5 (the
md5 of each file the patch makes, `md5sum` format) and commitmsg-N.txt.

    python tools/compile-mcp/patch_step.py apply N    git apply, then check the md5s
    python tools/compile-mcp/patch_step.py check N    only check the md5s
    python tools/compile-mcp/patch_step.py commit N   git add those files, commit
    python tools/compile-mcp/patch_step.py undo N     put back the files the patch touched
    python tools/compile-mcp/patch_step.py lf         text files checked out with CRLF made LF
    python tools/compile-mcp/patch_step.py diff       what differs from the last commit (stat, then the start of the diff)
    python tools/compile-mcp/patch_step.py tree       the tree's checksum
    python tools/compile-mcp/patch_step.py incoming   what is fetched from the branch's upstream and not merged
    python tools/compile-mcp/patch_step.py merge      merge that (nothing fetched or pushed); on a conflict, all put back
    python tools/compile-mcp/patch_step.py fetch BUILD FILE
        copy a file a compile-server build made (its out/ folder, under the
        server's default work folder) to target/fetched/, with its sha256:
        for the cloud session to stage (fixtures built by MSVC)
    python tools/compile-mcp/patch_step.py lost TASK
        end a task the server still takes for running after the computer
        restarted, where its process is another program's now: written as
        lost in its folder, nothing stopped

The tree's checksum is the md5 of `HASH  PATH` lines of `git ls-tree -r
HEAD`, sorted by path (file modes left out: core.filemode is off here).
"""
import hashlib, os, re, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
NAME = "E"
EMAIL = "337813182+gitallcrypt@users.noreply.github.com"


def git(*args, check=True):
    r = subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True)
    out = (r.stdout + r.stderr).strip()
    if out:
        print(out)
    if check and r.returncode != 0:
        sys.exit("git %s failed (%d)" % (" ".join(args), r.returncode))
    return r


def expected(n):
    rows = []
    with open(os.path.join(ROOT, "target", "expected-%s.md5" % n), encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\r\n")
            if line:
                h, p = line.split(None, 1)
                rows.append((h, p.lstrip("*")))
    return rows


def check(n):
    bad = 0
    for h, p in expected(n):
        full = os.path.join(ROOT, p)
        got = "missing"
        if os.path.exists(full):
            data = open(full, "rb").read()
            got = hashlib.md5(data).hexdigest()
            # (Git for Windows with core.autocrlf writes CRLF; what it
            # commits is the LF the md5 was made of.)
            if got != h and hashlib.md5(data.replace(b"\r\n", b"\n")).hexdigest() == h:
                got = h
        if got != h:
            print("DIFFERS %s (%s, expected %s)" % (p, got, h))
            bad += 1
    if bad:
        sys.exit("%d file(s) differ" % bad)
    print("all %d files as expected" % len(expected(n)))


def tree():
    r = subprocess.run(["git", "ls-tree", "-r", "HEAD"], cwd=ROOT, capture_output=True, text=True, check=True)
    rows = []
    for line in r.stdout.splitlines():
        meta, path = line.split("\t", 1)
        rows.append((path, meta.split()[2]))
    rows.sort()
    text = "".join("%s  %s\n" % (h, p) for p, h in rows)
    print("tree checksum", hashlib.md5(text.encode("utf-8")).hexdigest())


def incoming():
    git("log", "--oneline", "HEAD..@{upstream}")
    print("against the last common commit:")
    git("diff", "--stat=140", "HEAD...@{upstream}")
    print("changed on both sides:")
    both = [set(subprocess.run(["git", "diff", "--name-only", r], cwd=ROOT, capture_output=True, text=True, check=True).stdout.split("\n"))
            for r in ("HEAD...@{upstream}", "@{upstream}...HEAD")]
    print("\n".join(sorted((both[0] & both[1]) - {""})) or "(none)")


def merge():
    git("diff", "--cached", "--quiet")
    r = git("-c", "user.name=" + NAME, "-c", "user.email=" + EMAIL, "-c", "core.autocrlf=false",
            "merge", "--no-edit", "@{upstream}", check=False)
    if r.returncode != 0:
        git("diff", "--name-only", "--diff-filter=U", check=False)
        git("merge", "--abort", check=False)
        git("status", "--short")
        sys.exit("not merged: put back as it was")
    git("log", "--oneline", "-3")
    git("status", "--short")
    tree()


def fetch(args):
    if len(args) != 2 or not re.match(r"^[0-9]{8}-[0-9]{6}-[0-9a-f]+$", args[0]) \
            or not re.match(r"^[A-Za-z0-9_.+-]+$", args[1]) or args[1].startswith("."):
        sys.exit("fetch BUILD_ID FILE (a build's id, a file name in its outputs)")
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import shutil
    from compile_mcp import default_work_dir
    src = os.path.join(default_work_dir(), "builds", args[0], "out", args[1])
    if not os.path.isfile(src):
        sys.exit("%s: no such output" % src)
    dst_dir = os.path.join(ROOT, "target", "fetched")
    os.makedirs(dst_dir, exist_ok=True)
    dst = os.path.join(dst_dir, args[1])
    shutil.copyfile(src, dst)
    data = open(dst, "rb").read()
    print("%s: %d bytes, sha256 %s" % (dst, len(data), hashlib.sha256(data).hexdigest()))


def lost(args):
    if len(args) != 1 or not re.match(r"^[0-9]{8}-[0-9]{6}(-[0-9]+)?-[a-z-]+$", args[0]):
        sys.exit("lost TASK_ID")
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import json, time
    from compile_mcp import default_work_dir, pid_alive
    d = os.path.join(default_work_dir(), "tasks", args[0])
    ended = os.path.join(d, "exit.json")
    if os.path.exists(ended):
        sys.exit("%s has ended" % args[0])
    with open(os.path.join(d, "task.json"), encoding="utf-8") as f:
        m = json.load(f)
    for k in ("runner_pid", "child_pid"):
        if pid_alive(m.get(k), m["started"]):
            sys.exit("%s still runs (%s %s)" % (args[0], k, m[k]))
        print("%s %s: %s" % (k, m.get(k), "another program's" if pid_alive(m.get(k)) else "gone"))
    with open(ended, "w", encoding="utf-8") as f:
        json.dump({"exit_code": None, "error": "lost: the computer restarted", "seconds": round(time.time() - m["started"], 1)}, f)
    print("%s: lost" % args[0])


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    what = sys.argv[1]
    n = sys.argv[2] if len(sys.argv) > 2 else None
    if what == "fetch":
        fetch(sys.argv[2:])
        return
    if what == "lost":
        lost(sys.argv[2:])
        return
    if what not in ("tree", "lf", "diff", "incoming", "merge") and (not n or not re.match(r"^[0-9]+[a-z]?$", n)):
        sys.exit("give the change's number (243, 243b)")
    if what == "apply":
        # (Written with LF: Git for Windows' core.autocrlf would write CRLF,
        # which tests reading their own source by lines don't expect. The
        # files it changes first made LF where a checkout left them CRLF,
        # as the patch's lines are: git commits LF either way.)
        for _, p in expected(n):
            full = os.path.join(ROOT, p)
            if os.path.isfile(full):
                data = open(full, "rb").read()
                # (Not a binary file: a fixture's bytes 0d 0a are its own;
                # made LF, it no longer matches the patch's preimage.)
                if b"\r\n" in data and b"\0" not in data:
                    open(full, "wb").write(data.replace(b"\r\n", b"\n"))
                    print("made LF:", p)
        git("-c", "core.autocrlf=false", "apply", "--whitespace=nowarn",
            os.path.join("target", "change-%s.patch" % n))
        check(n)
    elif what == "check":
        check(n)
    elif what == "commit":
        check(n)
        git("add", "--", *[p for _, p in expected(n)])
        git("-c", "user.name=" + NAME, "-c", "user.email=" + EMAIL, "commit", "-q", "-F",
            os.path.join("target", "commitmsg-%s.txt" % n))
        git("log", "--oneline", "-1")
        git("status", "--short")
        tree()
    elif what == "undo":
        paths = [p for _, p in expected(n)]
        tracked = git("ls-files", "--", *paths, check=False).stdout.split()
        if tracked:
            git("checkout", "--", *tracked)
        for p in paths:
            if p not in tracked and os.path.exists(os.path.join(ROOT, p)):
                os.remove(os.path.join(ROOT, p))
                print("removed", p)
        git("status", "--short")
    elif what == "lf":
        # (.gitattributes says LF; files a checkout left CRLF made so.)
        r = subprocess.run(["git", "ls-files", "--eol"], cwd=ROOT, capture_output=True, text=True, check=True)
        n = 0
        for line in r.stdout.splitlines():
            meta, path = line.split("\t", 1)
            parts = meta.split()
            if len(parts) >= 2 and parts[0] == "i/lf" and parts[1] in ("w/crlf", "w/mixed"):
                full = os.path.join(ROOT, path)
                data = open(full, "rb").read()
                open(full, "wb").write(data.replace(b"\r\n", b"\n"))
                n += 1
        print("made LF:", n, "files")
        git("status", "--short")
    elif what == "diff":
        git("status", "--short")
        git("diff", "--stat")
        r = subprocess.run(["git", "diff"], cwd=ROOT, capture_output=True, text=True, errors="replace")
        print("\n".join(r.stdout.splitlines()[:80]))
        r = subprocess.run(["git", "ls-files", "--eol"], cwd=ROOT, capture_output=True, text=True)
        odd = [l for l in r.stdout.splitlines() if not l.startswith(("i/lf    w/lf", "i/-text w/-text"))]
        print("line endings not LF on both sides:", len(odd))
        print("\n".join(odd[:20]))
    elif what == "tree":
        tree()
    elif what == "incoming":
        incoming()
    elif what == "merge":
        merge()
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
