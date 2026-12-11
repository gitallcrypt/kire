#!/usr/bin/env python3
"""How much decompiled C still reads like the machine code (change 516).

Compiling and behaving the same is the floor; this counts, per function,
what a person reading the C sees of the machine underneath:

  lines     statements (lines that aren't blank, a comment, or a brace alone)
  regs      variables named after registers (`eax`, `rbx_2`, `x19`, `w8`,
            `xmm0`, `r4`, `v0`), each once (not MIPS's `a0`-`a3`: Kire's
            parameters are `a1`, `a2`, ...)
  stack     variables named after stack offsets (`var_20`), each once
  derefs    memory read or written through a cast (`*(int32_t*)(p + 8)`),
            where a field, an element or a typed variable would be
  casts     other casts (`(uint64_t)x`)
  gotos     `goto`s (and labels jumped to)
  bits      bit-pattern helpers (`__bits_double`, `pair_`, `__real__`, ...)
  unions    unions made of a stack slot (`union { int64_t v; ... }`)
  image     addresses from the image's start (`(char*)&__image + 0x4010`)
  copies    a variable copied into another and nothing else (`edx = r12d;`,
            `a2_2 = a2;`, a register spilled to the stack and back,
            `var_4 = eax;`): one more name to follow for the same value; a
            global stored or read isn't one (since change 519; older
            results have none)

`marks` is their sum but `lines`, and the headline gives marks per 100
lines: lower reads more like source. Comments and string literals are left
out first. Used by corpus.py (both the readable view, from the project's
cache, and the C that compiles, from recompile's objects) and headline.py;
alone: `readability.py PROJECT.db BINARY` for a project's readable view.
"""
import json
import re
import sqlite3
import sys

FIELDS = ("lines", "regs", "stack", "derefs", "casts", "gotos", "bits", "unions", "image", "copies")

# Register names as Kire names variables after them, with a `_N` copy
# number: x86 (8/16/32/64-bit, SSE, x87), AArch64, 32-bit ARM, MIPS.
REG = re.compile(
    r"\b(?:"
    r"[re]?(?:ax|bx|cx|dx|si|di|bp|sp)|[abcd][lh]|[sd]il|[sb]pl|r(?:[89]|1[0-5])[dwb]?"
    r"|[xy]mm\d+|st\d"
    r"|[xw](?:\d|[12]\d|30)|[qdsbhv](?:\d|[12]\d|3[01])"
    r"|r(?:\d|1[0-2])|ip|lr"
    r"|[vtsk]\d"
    r")(?:_\d+)?\b"
)
STACK = re.compile(r"\bvar_[0-9a-f]+\b")
TYPE = (r"(?:const\s+)?(?:unsigned\s+|signed\s+)?"
        r"(?:u?int(?:8|16|32|64|128)_t|char|short|int|long(?:\s+long)?|float|double|void|bool|_Bool"
        r"|size_t|ptrdiff_t|intptr_t|uintptr_t|__m128i?|__m128d|struct\s+\w+|union\s+\w+|\w+_t)")
DEREF = re.compile(r"\*\s*\(\s*" + TYPE + r"\s*\*+\s*\)")
CAST = re.compile(r"\(\s*" + TYPE + r"\s*\**\s*\)\s*(?=[\w(*&~!-])")
GOTO = re.compile(r"\bgoto\b")
BITS = re.compile(r"\b(?:__bits_\w+|__pair128\w*|pair_|__real__|__imag__|__builtin_complex)\b")
UNION = re.compile(r"\bunion\s*\{")
IMAGE = re.compile(r"&__image\b")
COPY = re.compile(r"^\s*([A-Za-z_]\w*)\s*=\s*([A-Za-z_]\w*)\s*;\s*$", re.M)
KEYWORDS = {"NULL", "true", "false"}
# (A global stored or read is the program's state, not a copy.)
GLOBAL = re.compile(r"(?:g|dword|word|byte|qword|off|unk|data)_[0-9a-f]+$")
COMMENT = re.compile(r"/\*.*?\*/|//[^\n]*", re.S)
STRING = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])\'')


def clean(text):
    """The C without comments and string literals."""
    return COMMENT.sub("", STRING.sub('""', text))


def measure(text):
    """The counts for one function's C (its definition alone)."""
    t = clean(text)
    lines = [l.strip() for l in t.splitlines()]
    n = sum(1 for l in lines if l and l not in ("{", "}", "};") and not l.startswith("#"))
    # (A register name as a parameter of the signature is no variable.)
    body = t[t.find("{"):] if "{" in t else t
    regs = {m.group(0) for m in REG.finditer(body)}
    derefs = len(DEREF.findall(body))
    casts = len(CAST.findall(body)) - derefs
    return {
        "lines": n,
        "regs": len(regs),
        "stack": len({m.group(0) for m in STACK.finditer(body)}),
        "derefs": derefs,
        "casts": max(0, casts),
        "gotos": len(GOTO.findall(body)),
        "bits": len(BITS.findall(body)),
        "unions": len(UNION.findall(body)),
        "image": len(IMAGE.findall(body)),
        "copies": sum(1 for m in COPY.finditer(body)
                      if m.group(2) not in KEYWORDS and m.group(1) != m.group(2)
                      and not GLOBAL.match(m.group(1)) and not GLOBAL.match(m.group(2))),
    }


def pack(m):
    """`measure`'s counts as a list, in FIELDS' order (compact in result.json)."""
    return [m[k] for k in FIELDS]


def unpack(l):
    # (A result from before a field was added: none of it.)
    return {k: (l[i] if i < len(l) else 0) for i, k in enumerate(FIELDS)}


def marks(m):
    return sum(v for k, v in m.items() if k != "lines")


def definition(unit, name):
    """A function's definition in a unit of C (what recompile compiles: its
    declarations, then the function): from its signature to its closing
    brace at the start of a line."""
    lines = unit.splitlines()
    pat = re.compile(r"^[A-Za-z_][^;=]*\b" + re.escape(name) + r"\s*\(")
    for i, l in enumerate(lines):
        if pat.match(l) and not l.rstrip().endswith(";"):
            for j in range(i + 1, len(lines)):
                if lines[j].startswith("}"):
                    return "\n".join(lines[i:j + 1])
    return None


def readable(db, binary):
    """Each function's counts for a project's readable view (the cache
    `kire db P cache --fill` fills), by address (hex). `binary`: its name,
    if no other binary has it, or its path (the corpus's copies share
    names across architectures)."""
    con = sqlite3.connect(db)
    norm = lambda p: (p or "").replace("\\", "/").lower()
    bins = con.execute("SELECT id, name, path FROM binaries").fetchall()
    ids = [i for i, n, p in bins if norm(p) == norm(binary)] or \
          [i for i, n, p in bins if n == binary]
    if len(ids) != 1:
        con.close()
        return {}
    rows = con.execute(
        "SELECT f.address, c.body FROM code_cache c JOIN functions f ON f.id = c.function_id"
        " WHERE c.kind = 'decompile' AND f.binary_id = ?", (ids[0],)).fetchall()
    con.close()
    out = {}
    for a, body in rows:
        try:
            text = json.loads(body).get("text") or ""
        except ValueError:
            continue
        # (A piece of a function laid out in pieces shows the whole one
        # again: counted once, with that function.)
        first = text.lstrip().split("\n", 1)[0]
        if "{" in text and " is a piece of " not in first:
            out[f"{a:x}"] = measure(text)
    return out


def totals(ms):
    t = dict.fromkeys(FIELDS, 0)
    for m in ms:
        for k in FIELDS:
            t[k] += m[k]
    return t


def describe(t):
    n = max(1, t["lines"])
    parts = ", ".join(f"{k} {100 * t[k] / n:.1f}" for k in FIELDS[1:])
    return f"{100 * marks(t) / n:.1f} marks per 100 lines ({parts})"


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    ms = readable(sys.argv[1], sys.argv[2])
    t = totals(ms.values())
    print(f"{len(ms)} functions, {t['lines']} lines: {describe(t)}")


if __name__ == "__main__":
    main()
