#!/usr/bin/env python3
"""fuzz.py BIN WORKDIR N [SEED] [FIXTURES]: damaged copies of the fixture
binaries through BIN, for panics.

Each fixture gets N damaged copies in turn: truncated at a random point, a
random run of bytes overwritten, random bits flipped in the first 4 KB
(the headers). Each goes through -x, -d, --decompile, --functions, -s,
--types, --strings, --exceptions, --build and --lang. Reports every panic
(where, with the first frames) and every run over 120 s.

Use a debug build (`cargo build`): its overflow checks turn an addition
that wraps in release, and gives a wrong number, into a panic here.
"""
import os
import pathlib
import random
import subprocess
import sys

BIN, OUT, N = sys.argv[1], sys.argv[2], int(sys.argv[3])
random.seed(int(sys.argv[4]) if len(sys.argv) > 4 else 7)
FIX = pathlib.Path(sys.argv[5] if len(sys.argv) > 5 else
                   pathlib.Path(__file__).resolve().parent / '../../tests/fixtures')
SKIP = {'.txt', '.c', '.cpp', '.h', '.md', '.rs', '.py', '.sh', '.s', '.rc', '.json', '.pdb'}
files = sorted(p for p in FIX.rglob('*') if p.is_file() and p.suffix not in SKIP
               and 'sig' not in p.suffix and p.stat().st_size > 64)
os.makedirs(OUT, exist_ok=True)
MODES = [['-x'], ['-d'], ['--decompile'], ['--functions'], ['-s'], ['--types'],
         ['--strings'], ['--exceptions'], ['--build'], ['--lang']]
panics = {}
slow = []
count = 0
for f in files:
    data = f.read_bytes()
    for k in range(N):
        d = bytearray(data)
        kind = k % 3
        if kind == 0:
            d = d[:random.randrange(1, len(d))]
        elif kind == 1:
            a = random.randrange(0, len(d))
            b = min(len(d), a + random.randrange(1, 512))
            for i in range(a, b):
                d[i] = random.randrange(256)
        else:
            for _ in range(random.randrange(1, 12)):
                i = random.randrange(0, min(len(d), 4096))
                d[i] ^= 1 << random.randrange(8)
        p = pathlib.Path(OUT) / f'{f.name}.{k}'
        p.write_bytes(d)
        for m in MODES:
            count += 1
            try:
                r = subprocess.run([BIN] + m + [str(p)], capture_output=True, timeout=120,
                                   env={**os.environ, 'RUST_BACKTRACE': '1'})
            except subprocess.TimeoutExpired:
                slow.append((str(p), m))
                continue
            err = r.stderr.decode('utf-8', 'replace')
            if 'panicked at' in err:
                line = next((l for l in err.splitlines() if 'panicked at' in l), '')
                key = line.split('panicked at', 1)[1].strip()
                msg = err.split('panicked at', 1)[1].splitlines()[0:2]
                bt = [l.strip() for l in err.splitlines() if 'kire::' in l or 'src/' in l][:6]
                panics.setdefault(key, []).append((str(p), m, msg, bt))
        p.unlink()
print(f'{count} runs over {len(files)} fixtures x {N} damaged copies')
print(f'{len(panics)} distinct panic sites, {sum(len(v) for v in panics.values())} panics, '
      f'{len(slow)} over 120 s')
for k, v in sorted(panics.items(), key=lambda kv: -len(kv[1])):
    print(f'\n== {k}  ({len(v)} times)')
    p, m, msg, bt = v[0]
    print('   e.g.', ' '.join(m), p)
    for l in msg:
        print('   ', l)
    for l in bt:
        print('     ', l)
for s in slow:
    print('slow:', s)
sys.exit(1 if panics else 0)
