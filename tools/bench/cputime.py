#!/usr/bin/env python3
"""Time `kire db add` for two or more Kire builds, in CPU seconds.

The agreed timing measure (per batch of changes): user + system CPU
seconds of `kire db PROJECT add --no-deps --no-code FILE`, the builds run
in turn, round after round (interleaved), on a machine otherwise quiet.
Wall time and CPU time on a shared machine move by several percent with
other jobs, and by a few percent between quiet runs, so one run of each
says little: compare the medians, and look at the spread.

    tools/bench/cputime.py old=/path/kire-414 new=target/release/kire \\
        --file MSACCESS.EXE --file MSO97.DLL --rounds 3

A build can be given switches: `off=target/release/kire+KIRE_X_OFF=1`.
Each run's line is printed as it ends, then for each file the median and
total of each build, and each build's ratios against the first.

Only adds the files to a new project (never runs them). The projects
are written to a temporary directory and removed.
"""
import argparse
import os
import resource
import shutil
import statistics
import subprocess
import sys
import tempfile
import time


def parse_build(spec):
    label, sep, rest = spec.partition("=")
    if not sep or not rest:
        sys.exit(f"cputime: a build is LABEL=BINARY[+NAME=VALUE...], not {spec!r}")
    parts = rest.split("+")
    env = {}
    for kv in parts[1:]:
        k, _, v = kv.partition("=")
        env[k] = v
    return label, parts[0], env


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("builds", nargs="+", help="LABEL=BINARY[+NAME=VALUE...]; the first is the one compared against")
    ap.add_argument("--file", action="append", required=True, help="a file to add (repeatable)")
    ap.add_argument("--rounds", type=int, default=3, help="rounds of every build on every file (default 3)")
    a = ap.parse_args()
    builds = [parse_build(b) for b in a.builds]
    for _, b, _ in builds:
        if not os.path.isfile(b):
            sys.exit(f"cputime: no such build: {b}")
    for f in a.file:
        if not os.path.isfile(f):
            sys.exit(f"cputime: no such file: {f}")
    tmp = tempfile.mkdtemp(prefix="kire-cputime-")
    cpu = {}
    try:
        for _ in range(a.rounds):
            for label, binp, extra in builds:
                env = dict(os.environ, **extra)
                for f in a.file:
                    db = os.path.join(tmp, f"{label}.db")
                    if os.path.exists(db):
                        os.remove(db)
                    r0 = resource.getrusage(resource.RUSAGE_CHILDREN)
                    t0 = time.time()
                    r = subprocess.run([binp, "db", db, "add", "--no-deps", "--no-code", f],
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
                    t1 = time.time()
                    r1 = resource.getrusage(resource.RUSAGE_CHILDREN)
                    c = (r1.ru_utime - r0.ru_utime) + (r1.ru_stime - r0.ru_stime)
                    cpu.setdefault((label, f), []).append(c)
                    note = "" if r.returncode == 0 else f" (exit {r.returncode})"
                    print(f"{label} {os.path.basename(f)} wall {t1 - t0:.1f} cpu {c:.1f}{note}", flush=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    first = builds[0][0]
    for f in a.file:
        print(f"\n{os.path.basename(f)}:")
        base = cpu[(first, f)]
        for label, _, _ in builds:
            v = cpu[(label, f)]
            line = f"  {label}: median {statistics.median(v):.1f}, total {sum(v):.1f}, runs {' '.join(f'{x:.1f}' for x in v)}"
            if label != first:
                line += (f"; against {first}: median {statistics.median(v) / statistics.median(base):.3f},"
                         f" total {sum(v) / sum(base):.3f}")
            print(line)


if __name__ == "__main__":
    main()
