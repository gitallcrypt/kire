#!/usr/bin/env python3
"""Random Lua programs through Kire's Lua decompiler.

Each program is compiled to bytecode with its names and stripped,
decompiled (`kire --decompile`), and the decompiled source run in the same
Lua; what it prints must be what the bytecode prints. Finds Lua that loads
and says something else, the kind Lua's own test suite doesn't have.

    tools/corpus/luafuzz.py --setup                      # once: builds the Luas
    tools/corpus/luafuzz.py                              # 1-100, all versions
    tools/corpus/luafuzz.py --versions 5.4,jit --seeds 200-400
    tools/corpus/luafuzz.py --versions 5.4 --seeds 7 --shrink 3 --stripped
    tools/corpus/luafuzz.py --cases                      # tools/corpus/lua-cases
    tools/corpus/luafuzz.py --files DIR                  # real .lua files: do they load again

`--shrink N` cuts the first N failing programs of each kind down to the few
lines that matter and shows them beside what Kire makes of them. A seed is
the same program each time. `--files` only compiles the files, it doesn't
run them.

Verdicts: `ok`; `no load` (Lua refuses the decompiled source); `fails` (it
stops with an error or doesn't end); `differs` (it prints something else);
`no verdict` (the bytecode itself doesn't end in time).

`--setup` needs git, gcc and make, on Linux or in WSL: Lua 5.1 to 5.4 and
LuaJIT from their repositories, into tools/corpus/out/luafuzz (not in git).
The programs run in Lua's own VM, for at most 10 seconds and 1 GB each.
KIRE or --kire names the binary (default target/release/kire).
"""
import argparse
import collections
import concurrent.futures as cf
import functools
import glob
import os
import random
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
OUT = os.path.join(HERE, "out", "luafuzz")
TAGS = {51: "v5.1.1", 52: "v5.2.2", 53: "v5.3.6", 54: "v5.4.7"}
JIT = 21
NAMES = {51: "5.1", 52: "5.2", 53: "5.3", 54: "5.4", JIT: "jit"}

# Writes a file's bytecode, with its names or without (5.1's and 5.2's
# string.dump can't leave them out).
DUMP_C = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "lua.h"
#include "lauxlib.h"
#include "lobject.h"
#include "lstate.h"
#include "lundump.h"
static int w(lua_State *L, const void *p, size_t n, void *u) { (void)L; return n && fwrite(p, n, 1, (FILE*)u) != 1; }
int main(int c, char **v) { /* dump IN OUT STRIP CHUNKNAME */
  lua_State *L = luaL_newstate();
#if LUA_VERSION_NUM == 501
  FILE *f = fopen(v[1], "rb"); fseek(f,0,SEEK_END); long n = ftell(f); rewind(f); char *b = malloc(n+1); n = fread(b,1,n,f); fclose(f);
  if (luaL_loadbuffer(L, b, n, v[4]))
#else
  FILE *f = fopen(v[1], "rb"); fseek(f,0,SEEK_END); long n = ftell(f); rewind(f); char *b = malloc(n+1); n = fread(b,1,n,f); fclose(f);
  if (luaL_loadbufferx(L, b, n, v[4], "t"))
#endif
  { fprintf(stderr, "%s\n", lua_tostring(L, -1)); return 1; }
#if LUA_VERSION_NUM == 501
  const Proto *p = clvalue(L->top - 1)->l.p;
#elif LUA_VERSION_NUM == 502 || LUA_VERSION_NUM == 503
  const Proto *p = getproto(L->top - 1);
#else
  const Proto *p = getproto(s2v(L->top.p - 1));
#endif
  f = fopen(v[2], "wb"); luaU_dump(L, p, w, f, atoi(v[3])); fclose(f); return 0; }
"""


def sh(argv, **kw):
    r = subprocess.run(argv, capture_output=True, text=True, **kw)
    if r.returncode:
        sys.exit("%s: %s" % (" ".join(argv[:4]), (r.stderr or r.stdout)[-600:]))


def setup():
    os.makedirs(OUT, exist_ok=True)
    dump = os.path.join(OUT, "dump.c")
    with open(dump, "w") as f:
        f.write(DUMP_C)
    for v, tag in TAGS.items():
        d = os.path.join(OUT, "lua-" + tag)
        if not os.path.isdir(d):
            sh(["git", "clone", "-q", "--depth", "1", "--branch", tag, "https://github.com/lua/lua.git", d])
        skip = {"ltests.c", "onelua.c", "lua.c", "luac.c", "print.c"}
        files = sorted(f for f in os.listdir(d) if f.endswith(".c") and f not in skip)
        flags = ["gcc", "-O2", "-w", "-DLUA_USE_POSIX", "-DLUA_COMPAT_ALL", "-I."]
        sh(flags + files + ["lua.c", "-o", os.path.join(OUT, "lua%d" % v), "-lm", "-ldl", "-Wl,-E"], cwd=d)
        sh(flags + files + [dump, "-o", os.path.join(OUT, "dump%d" % v), "-lm", "-ldl"], cwd=d)
        print("Lua", NAMES[v], "built")
    d = os.path.join(OUT, "LuaJIT")
    if not os.path.isdir(d):
        sh(["git", "clone", "-q", "--depth", "1", "https://github.com/LuaJIT/LuaJIT.git", d])
    sh(["make", "-j4"], cwd=d)
    print("LuaJIT built")


def limits():
    import resource
    resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30))


def run(argv, limited=True):
    env = dict(os.environ, LUA_PATH=os.path.join(OUT, "LuaJIT", "src", "?.lua") + ";;")
    try:
        return subprocess.run(argv, capture_output=True, timeout=10, env=env, preexec_fn=limits if limited else None)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(argv, -9, b"", b"doesn't end")


def vm(v):
    return os.path.join(OUT, "LuaJIT", "src", "luajit") if v == JIT else os.path.join(OUT, "lua%d" % v)


def compiled(v, src, out, strip):
    """`src` as bytecode; false: this Lua doesn't take it."""
    if v == JIT:
        return run([vm(v), "-b", "-s" if strip else "-g", src, out]).returncode == 0
    return run([os.path.join(OUT, "dump%d" % v), src, out, str(int(strip)), "@x.lua"]).returncode == 0


def decompiled(kire, bc, out):
    """Kire's source for `bc` in `out`; the error, if any."""
    d = run([kire, "--decompile", bc], limited=False)
    i = d.stdout.find(b"-- Decompiled")
    if d.returncode or i < 0:
        return d.stderr.decode(errors="replace")[-200:].strip() or "no code"
    with open(out, "wb") as f:
        f.write(d.stdout[i:])


# ---- the programs

class Gen:
    """One random program, as lines: ifs, loops, closures, goto and
    and/or over calls that print, so that every wrong turn shows."""

    def __init__(self, seed, v):
        self.r = random.Random(seed)
        self.ints = v in (53, 54)  # // & | ~ << >>
        self.goto = v != 51
        self.close = v == 54
        self.out = []
        self.n = 0
        self.budget = self.r.randint(12, 55)

    def name(self):
        self.n += 1
        return "x%d" % self.n

    def put(self, depth, text):
        self.out.append("  " * depth + text)

    # -- expressions

    def number(self):
        k = self.r.random()
        if k < .75:
            return str(self.r.choice([0, 1, 2, 3, 4, 5, 7, 8, 10, 16, 100, 255, 256, 1000, 70000]))
        if k < .85:
            return self.r.choice(["0.5", "1.5", "2.25", "1e3", "3.0"])
        return "(-%d)" % self.r.choice([1, 2, 3, 7])

    def atom(self, names):
        k = self.r.random()
        if names and k < .62:
            return self.r.choice(names)
        if k < .85:
            return self.number()
        return self.r.choice(["nil", "true", "false", '"a"', '"xy"', '""', '"10"', "G1", "G2"])

    def arith(self, d, names):
        r = self.r
        if d <= 0 or r.random() < .25:
            return "n(%s)" % self.atom(names) if r.random() < .7 else self.number()
        k = r.random()
        if k < .7:
            op = r.choice(["+", "-", "*", "+", "-", "%"] + (["//", "&", "|", "~", "<<", ">>"] if self.ints else []))
            a, b = self.arith(d - 1, names), self.arith(d - 1, names)
            if op in ("%", "//"):
                b = str(r.choice([2, 3, 5, 7]))
            if op in ("<<", ">>"):
                b = str(r.choice([1, 2, 3]))
            if op in ("&", "|", "~", "<<", ">>"):
                a, b = "I(%s)" % a, "I(%s)" % b
            return "(%s %s %s)" % (a, op, b)
        if k < .8:
            return "(-%s)" % self.arith(d - 1, names)
        if k < .9:
            return "#" + r.choice(["T", "S", '"abc"', "{1, 2, 3}"])
        return "f1(%s)" % self.expr(d - 1, names)

    def test(self, d, names):
        r, k = self.r, self.r.random()
        if d <= 0 or k < .35:
            return "%s %s %s" % (self.arith(d - 1, names), r.choice(["<", "<=", ">", ">=", "==", "~="]), self.arith(d - 1, names))
        if k < .5:
            return "%s %s %s" % (self.atom(names), r.choice(["==", "~="]), self.atom(names))
        if k < .6:
            return "not (%s)" % self.test(d - 1, names)
        if k < .7:
            return self.atom(names)
        return "(%s) %s (%s)" % (self.test(d - 1, names), r.choice(["and", "or"]), self.test(d - 1, names))

    def expr(self, d, names):
        r, k = self.r, self.r.random()
        if d <= 0:
            return self.atom(names)
        if k < .25:
            return self.arith(d, names)
        if k < .4:
            return self.test(d, names)
        if k < .55:
            return "(%s) %s (%s)" % (self.expr(d - 1, names), r.choice(["and", "or"]), self.expr(d - 1, names))
        if k < .62:
            return "(%s) and %s or %s" % (self.test(1, names), self.atom(names), self.atom(names))
        if k < .68:
            return 's(%s) .. s(%s) .. "z"' % (self.expr(d - 1, names), self.expr(d - 1, names))
        if k < .76:
            return "T[%s]" % r.choice(["1", "2", '"k"', "n(%s) %% 4" % self.atom(names)])
        if k < .8:
            return "T." + r.choice("kqz")
        if k < .86:
            return "f%d(%s)" % (r.choice([1, 2, 3]), ", ".join(self.expr(d - 1, names) for _ in range(r.randint(0, 3))))
        if k < .9:
            return "O:m(%s)" % self.expr(d - 1, names)
        if k < .94:
            return "#{%s}" % ", ".join(self.number() for _ in range(r.randint(0, 4)))
        if k < .97:
            return "(f2(%s))" % self.expr(d - 1, names)
        a, b, c = (self.atom(names) for _ in range(3))
        return "s({%s, k = %s, [%s] = %s, f2(1, 2)})" % (a, b, r.choice(["5", '"w"']), c)

    def exprs(self, d, names, n):
        return ", ".join(self.expr(d, names) for _ in range(n))

    # -- statements

    def block(self, i, names, loop, fn, depth):
        names = list(names)
        for _ in range(self.r.randint(1, 4)):
            if self.budget <= 0:
                break
            self.stmt(i, names, loop, fn, depth)

    def loop_body(self, i, names, fn, depth):
        """The body, at times with a `goto` on to its end; whether it had one."""
        if not self.goto or self.r.random() >= .3:
            self.block(i, names, True, fn, depth)
            return False
        self.n += 1
        label = "L%d" % self.n
        self.put(i, "do")
        self.block(i + 1, names, True, fn, depth)
        self.put(i + 1, "if %s then goto %s end" % (self.test(1, names), label))
        self.block(i + 1, names, True, fn, depth)
        self.put(i, "end")
        self.put(i, "::%s::" % label)
        return True

    def stmt(self, i, names, loop, fn, depth):
        """A statement at indent `i`; the locals it declares join `names`."""
        r = self.r
        self.budget -= 1
        k = r.random()
        if k < .17:
            self.local(i, names)
        elif k < .3 and names:
            n = min(r.choice([1, 1, 1, 2, 2]), len(names))
            to = r.sample(names, n)
            if r.random() < .2:
                to[0] = r.choice(["T.k", "T[1]", "G1", "T.q"])
            self.put(i, "%s = %s" % (", ".join(to), self.exprs(2, names, n)))
        elif k < .42:
            self.put(i, "P(%s)" % self.exprs(2, names, r.randint(1, 3)))
        elif k < .95 and depth <= 4:
            self.compound(i, names, loop, fn, depth, k)
        elif k < .975 and loop:
            self.put(i, "do break end" if r.random() < .5 else "if %s then break end" % self.test(1, names))
        elif fn:
            if r.random() < .5:
                self.put(i, "do return %s end" % self.exprs(1, names, r.randint(0, 2)))
            else:
                self.put(i, "if %s then return %s end" % (self.test(1, names), self.expr(1, names)))
        else:
            self.put(i, "f2(%s)" % self.expr(1, names))

    def local(self, i, names):
        r = self.r
        new = [self.name() for _ in range(r.choice([1, 1, 1, 2, 3]))]
        n = len(new)
        if r.random() < .12:
            self.put(i, "local " + ", ".join(new))
        elif n > 1 and r.random() < .4:
            self.put(i, "local %s = f3(%s)" % (", ".join(new), self.expr(1, names)))
        elif self.close and n == 1 and r.random() < .12:
            self.put(i, "local %s <close> = C(%s)" % (new[0], self.number()))
            return
        else:
            self.put(i, "local %s = %s" % (", ".join(new), self.exprs(2, names, r.choice([n, n, n, max(1, n - 1)]))))
        names.extend(new)

    def compound(self, i, names, loop, fn, depth, k):
        r = self.r
        if k < .62:
            self.put(i, "if %s then" % self.test(2, names))
            self.block(i + 1, names, loop, fn, depth + 1)
            while r.random() < .25:
                self.put(i, "elseif %s then" % self.test(1, names))
                self.block(i + 1, names, loop, fn, depth + 1)
            if r.random() < .5:
                self.put(i, "else")
                self.block(i + 1, names, loop, fn, depth + 1)
            self.put(i, "end")
        elif k < .68:
            c = self.name()
            self.put(i, "local %s = 0" % c)
            more = " and (%s)" % self.test(1, names) if r.random() < .4 else ""
            self.put(i, "while %s < %d%s do" % (c, r.randint(1, 4), more))
            self.put(i + 1, "%s = %s + 1" % (c, c))
            self.loop_body(i + 1, names, fn, depth + 1)
            self.put(i, "end")
        elif k < .74:
            c = self.name()
            self.put(i, "local %s = 0" % c)
            self.put(i, "repeat")
            self.put(i + 1, "%s = %s + 1" % (c, c))
            times = r.randint(1, 3)
            # (No local after a label: the `goto` would jump into its scope.)
            if self.loop_body(i + 1, names, fn, depth + 1):
                self.put(i, "until %s >= %d" % (c, times))
            else:
                last = self.name()
                self.put(i + 1, "local %s = %s" % (last, self.expr(1, names)))
                self.put(i, "until %s >= %d or (%s)" % (c, times, self.test(1, names + [last])))
        elif k < .81:
            x = self.name()
            self.put(i, "for %s = %s do" % (x, r.choice(["1, 3", "3, 1, -1", "1, n(%s) %% 5" % self.atom(names), "0, 1, 0.5", "2, 1"])))
            self.loop_body(i + 1, names + [x], fn, depth + 1)
            self.put(i, "end")
        elif k < .86:
            x, y = self.name(), self.name()
            over = r.choice(["ipairs({4, 5, 6})", 'ipairs({"a", "b"})', "ipairs({f3(%s)})" % self.atom(names), "ipairs(A)", "each(ipairs(A))"])
            self.put(i, "for %s, %s in %s do" % (x, y, over))
            self.loop_body(i + 1, names + [x, y], fn, depth + 1)
            self.put(i, "end")
        elif k < .93:
            f = self.name()
            params = [self.name() for _ in range(r.randint(0, 3))]
            dots = ["..."] if r.random() < .3 else []
            head = "local function %s(%s)" if r.random() < .5 else "local %s = function(%s)"
            self.put(i, head % (f, ", ".join(params + dots)))
            self.block(i + 1, names + params, False, True, depth + 1)
            if r.random() < .7:
                back = [self.expr(1, names + params) for _ in range(r.randint(1, 2))]
                self.put(i + 1, "return " + ", ".join(back + dots))
            self.put(i, "end")
            # Called here, or after everything else (its upvalues as left).
            if r.random() < .75:
                self.put(i, "P(pcall(%s, %s))" % (f, self.exprs(1, names, r.randint(1, 3))))
            else:
                self.put(i, "K[#K + 1] = %s" % f)
        else:
            self.put(i, "do")
            self.block(i + 1, names, loop, fn, depth + 1)
            self.put(i, "end")


# What the programs call. Values are shown without addresses and error
# messages left out (they name variables, which a stripped program lost).
HEAD = r"""local out = {}
local show
show = function(x, d)
  d = d or 0
  if type(x) == "table" then
    if d > 2 then return "{..}" end
    local t = {}
    for i = 1, 6 do t[i] = show(x[i], d + 1) end
    t[7] = show(x.k, d + 1)
    t[8] = show(x.w, d + 1)
    return "{" .. table.concat(t, ",") .. "}"
  elseif type(x) == "number" then return string.format("%.6g", x)
  elseif type(x) == "function" then return "function" end
  return tostring(x)
end
function P(...)
  local t = {}
  for i = 1, select("#", ...) do t[i] = show((select(i, ...))) end
  if t[1] == "false" and #t == 2 and type((select(2, ...))) == "string" then t[2] = "error" end
  if #out < 3000 then out[#out + 1] = table.concat(t, " ") end
end
function s(x) return show(x) end
function n(x)
  if type(x) == "number" and x == x and x > -1e9 and x < 1e9 then return x end
  if type(x) == "string" then return #x end
  return x and 3 or 0
end
function I(x) return math.floor(n(x)) end
function f1(a) return n(a) + 1 end
function f2(a, b) P("f2", a, b) return a, b, 7 end
function f3(...) return select("#", ...), ... end
function each(f, state, i) return f, state, i end
function C(x) return setmetatable({}, { __close = function() P("close", x) end }) end
K = {} A = {9, 8, 7} S = "hello" G1 = 11 G2 = "g"
T = {1, 2, 3, k = 5, q = "q"}
O = { b = 3 }
function O:m(x) return n(x) + self.b end
function FIN(ok)
  for i, f in ipairs(K) do P(pcall(f, i, 2)) end
  P(ok, show(T), G1, G2)
  io.write(table.concat(out, "\n"), "\n")
end
"""


def program(seed, v):
    g = Gen(seed, v)
    names = []
    while g.budget > 0:
        g.stmt(0, names, False, False, 0)
    return g.out


# ---- the checks

MAIN = 'dofile("%s/h.lua") local f, e = loadfile(arg[1]) if not f then print("LOAD", e) os.exit(3) end FIN(pcall(f))'


def check(kire, lines, v, strip, work):
    """None: the same; else what is wrong, or that there is no verdict."""
    at = functools.partial(os.path.join, work)
    for name, text in (("h.lua", HEAD), ("a.lua", "\n".join(lines) + "\n"), ("m.lua", MAIN % work)):
        with open(at(name), "w") as f:
            f.write(text)
    if not compiled(v, at("a.lua"), at("a.bc"), strip):
        return "no verdict: not a program for this Lua"
    want = run([vm(v), at("m.lua"), at("a.bc")])
    if want.returncode:
        return "no verdict: the bytecode doesn't end"
    err = decompiled(kire, at("a.bc"), at("b.lua"))
    if err:
        return "kire: " + err
    got = run([vm(v), at("m.lua"), at("b.lua")])
    if got.stdout.startswith(b"LOAD"):
        return "no load: " + re.sub(r"^.*?b\.lua:", "line ", got.stdout.decode(errors="replace").strip())
    if got.returncode:
        return "fails: " + got.stderr.decode(errors="replace")[-200:].strip()
    return None if got.stdout == want.stdout else "differs"


def kind(why):
    return why.split(":")[0] if why else "ok"


def shrink(kire, lines, v, strip, work):
    """The fewest lines that still go wrong the same way."""
    k = kind(check(kire, lines, v, strip, work))

    def bad(t):
        return t and kind(check(kire, t, v, strip, work)) == k

    n = max(1, len(lines) // 2)
    while n:
        i, less = 0, False
        while i < len(lines):
            t = lines[:i] + lines[i + n:]
            if bad(t):
                lines, less = t, True
            else:
                i += 1
        if n == 1 and not less:
            # A block, or its first and last line.
            for i, line in enumerate(lines):
                ind = len(line) - len(line.lstrip())
                j = next((j for j in range(i + 1, len(lines)) if len(lines[j]) - len(lines[j].lstrip()) <= ind), None)
                if j is None:
                    continue
                t = next((t for t in (lines[:i] + lines[j + 1:], lines[:i] + lines[i + 1:j] + lines[j + 1:]) if bad(t)), None)
                if t:
                    lines, less = t, True
                    break
        if not less:
            n //= 2
    return lines


def job(a):
    kire, v, seed, strip = a
    with tempfile.TemporaryDirectory() as work:
        return v, seed, strip, check(kire, program(seed, v), v, strip, work)


def shrink_job(a):
    kire, v, seed, strip, _ = a
    with tempfile.TemporaryDirectory() as work:
        lines = shrink(kire, program(seed, v), v, strip, work)
        why = check(kire, lines, v, strip, work)
        with open(os.path.join(work, "b.lua"), errors="replace") as f:
            return v, seed, strip, why, lines, f.read().split("\n")[1:60]


def file_job(a):
    kire, path, v, strip = a
    with tempfile.TemporaryDirectory() as work:
        at = functools.partial(os.path.join, work)
        if not compiled(v, path, at("a.bc"), strip):
            return v, strip, path, None
        err = decompiled(kire, at("a.bc"), at("b.lua"))
        if err:
            return v, strip, path, "kire: " + err
        return v, strip, path, "ok" if compiled(v, at("b.lua"), at("b.bc"), strip) else "no load"


def cases(kire, versions):
    bad = 0
    print("%-28s" % "(with names, stripped)", *["%-16s" % NAMES[v] for v in versions])
    for path in sorted(glob.glob(os.path.join(HERE, "lua-cases", "*.lua"))):
        row = []
        for v in versions:
            both = []
            for strip in (False, True):
                with tempfile.TemporaryDirectory() as work:
                    at = functools.partial(os.path.join, work)
                    if not compiled(v, path, at("a.bc"), strip):
                        both.append("-")
                        continue
                    want = run([vm(v), path])
                    if decompiled(kire, at("a.bc"), at("b.lua")):
                        r = "kire"
                    elif not compiled(v, at("b.lua"), at("b.bc"), strip):
                        r = "no load"
                    else:
                        got = run([vm(v), at("b.lua")])
                        r = "fails" if got.returncode else "ok" if got.stdout == want.stdout else "differs"
                    bad += r != "ok"
                    both.append(r)
            row.append("%-16s" % ", ".join(both))
        print("%-28s" % os.path.basename(path)[:-4], *row)
    return bad


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--kire", default=os.environ.get("KIRE", os.path.join(ROOT, "target", "release", "kire")))
    ap.add_argument("--versions", default="5.1,5.2,5.3,5.4,jit")
    ap.add_argument("--seeds", default="1-100", help="7 or 1-100")
    ap.add_argument("--shrink", type=int, default=0, metavar="N", help="show the first N of each kind, cut down")
    ap.add_argument("--stripped", action="store_true", help="only without names")
    ap.add_argument("--named", action="store_true", help="only with names")
    ap.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 2) - 2))
    ap.add_argument("--setup", action="store_true", help="fetch and build the Luas")
    ap.add_argument("--cases", action="store_true", help="the small programs in lua-cases")
    ap.add_argument("--files", metavar="DIR", help="every .lua file under DIR: does it load again")
    a = ap.parse_args()
    if a.setup:
        setup()
        return 0
    back = {n: v for v, n in NAMES.items()}
    try:
        versions = [back[x] for x in a.versions.split(",")]
    except KeyError as e:
        sys.exit("no version %s: 5.1, 5.2, 5.3, 5.4 or jit" % e)
    if not all(os.path.exists(vm(v)) for v in versions):
        sys.exit("run tools/corpus/luafuzz.py --setup first")
    a.kire = os.path.abspath(a.kire)
    if not os.path.exists(a.kire):
        sys.exit("%s: no such binary (--kire)" % a.kire)
    if a.cases:
        return 1 if cases(a.kire, versions) else 0
    strips = [False] if a.named else [True] if a.stripped else [False, True]
    label = {False: "with names", True: "stripped"}
    count, bad = collections.Counter(), []
    with cf.ProcessPoolExecutor(a.jobs) as ex:
        if a.files:
            paths = [os.path.join(r, x) for r, _, xs in os.walk(a.files) for x in sorted(xs) if x.endswith(".lua")]
            for v, strip, path, why in ex.map(file_job, [(a.kire, p, v, s) for v in versions for p in paths for s in strips], chunksize=8):
                if why:
                    count[v, strip, kind(why)] += 1
                    if why != "ok":
                        bad.append(why)
                        print("%s, %s: %s: %s" % (NAMES[v], label[strip], os.path.relpath(path, a.files), why))
        else:
            lo, _, hi = a.seeds.partition("-")
            seeds = range(int(lo), int(hi or lo) + 1)
            for v, seed, strip, why in ex.map(job, [(a.kire, v, s, st) for v in versions for s in seeds for st in strips], chunksize=4):
                count[v, strip, kind(why)] += 1
                if kind(why) not in ("ok", "no verdict"):
                    bad.append((a.kire, v, seed, strip, why))
        for v in versions:
            for s in strips:
                n = {k: c for (w, t, k), c in count.items() if (w, t) == (v, s)}
                print("%-4s %-10s  %d of %d ok%s" % (NAMES[v], label[s], n.pop("ok", 0), sum(n.values()) + count[v, s, "ok"],
                                                    "".join(", %d %s" % (c, k) for k, c in sorted(n.items()))))
        if a.shrink and not a.files:
            seen, todo = collections.Counter(), []
            for b in bad:
                k = (b[1], b[3], kind(b[4]))
                seen[k] += 1
                if seen[k] <= a.shrink:
                    todo.append(b)
            for v, seed, strip, why, lines, code in ex.map(shrink_job, todo):
                print("\n===== %s, seed %d, %s: %s" % (NAMES[v], seed, label[strip], why))
                print("\n".join(lines))
                print("---- decompiled")
                print("\n".join(code).rstrip())
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
