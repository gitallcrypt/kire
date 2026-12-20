#!/usr/bin/env python3
"""Score kire, IDA and Ghidra on the same binaries, the same way.

    python3 tools/compare/score.py --cmp DIR --src SRC [--progs lua=lua,...]

DIR holds what tools/compare/README.md says to send back:

    DIR/bins/prog, prog.debug, prog.stripped   (and prog.json)
    DIR/ida/prog[.debug|.stripped].ida.jsonl   (and .ida.types.h, .ida.log)
    DIR/ghidra/prog[...].ghidra.jsonl          (and .ghidra.types.h, .ghidra.log)

or, for a Windows program, a folder of copies, each with its PDB:

    DIR/bins/prog/{debug,normal,stripped}/x.exe (and prog/x.exe.json)
    DIR/ida/prog-debug-x.exe.ida.jsonl ...     (the path with `-` for each backslash)

An MSVC program's C (every tool's) is compiled with clang for the MSVC
ABI (`KIRE_MSVC_AS_CLANG`: no MSVC here; one compiler for the three, as
DecompileBench does), and run side by side as the others.

SRC/<source> is each program's source tree (`--progs prog=source`, the
corpus's names: lua, zlib, tinyxml2). kire is run here on the same
three copies (DIR/work: its projects and dumps, the preambles, the
objects). For every program, tool and copy:

- functions found: of the debug copy's functions with source (not
  imports, not empty), those the tool starts a function at; a `.cold`
  part counts as found inside its parent's ranges (IDA and Ghidra make
  it a chunk of the parent); and of those found, the ends that agree;
- decompiled: those it gave C for;
- check-decompiler's measures of its C (`--external`, scored on the
  debug copy: the same functions, the source and DWARF answer): control
  flow, gotos, the graph's edit distance to the source's, the source's
  constants and strings found, the parameter types, names and return
  type against the DWARF prototype (and `void` for a value apart);
- compiled and compared (`recompile --external`: each function's C with
  a preamble, the compiler and options the binary records, on that
  copy's own project as the corpus does), and run side by side with the
  original (tools/difftest);
- seconds the tool took: its analysis (IDA's in its dump, Ghidra's from
  its log's `Total Time`, kire's `db add`) and its decompiling.

The preamble for IDA's and Ghidra's C: ida-types.h or ghidra-types.h
(their types and helpers), the tool's own types header, a declaration of
each function it knows (its C's first line) and of each global its C
names (the dump's `decl`, else IDA's or Ghidra's name for the address
says the type: `dword_`, `off_`, `PTR_`...). Declarations that don't
compile are left out, and counted. Writes DIR/work/score.json and a
table to standard output.
"""
import argparse
import glob
import json
import os
import re
import shutil
import statistics as st
import subprocess
import sys
import time
from collections import Counter, defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
DIFFTEST = os.path.join(ROOT, "tools", "difftest", "difftest.py")
COPIES = {"debug": ".debug", "normal": "", "stripped": ".stripped"}
TOOLS = ("kire", "ida", "ghidra")
IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def load_dump(p):
    meta, funcs, names, done = {}, [], [], None
    for line in open(p, encoding="utf-8"):
        if not line.strip():
            continue
        o = json.loads(line)
        k = o.get("kind")
        if k == "meta":
            meta = o
        elif k == "function":
            funcs.append(o)
        elif k == "name":
            names.append(o)
        elif k == "done":
            done = o
    return meta, funcs, names, done


def sql(rso, db, q):
    r = run([rso, "db", db, "sql", q])
    if r.returncode != 0:
        raise SystemExit(f"{db}: {r.stderr[-300:]}")
    return [l.split("\t") for l in r.stdout.splitlines()[1:]]


def ranges_of(f):
    """A function's address ranges: IDA's chunks, Ghidra's ranges, or
    start to end."""
    if f.get("chunks"):
        return [tuple(c) for c in f["chunks"]]
    if f.get("ranges"):
        return [tuple(c) for c in f["ranges"]]
    if f.get("end"):
        return [(f["start"], f["end"])]
    return []


def strip_tags(s):
    """IDA's colour codes (\\x01X ... \\x02X), if a dump kept them."""
    return re.sub(r"[\x01\x02].", "", s or "")


def signature(c):
    """The first line of a function's C that declares it: its prototype."""
    head = (c or "").split("{", 1)[0]
    lines = [l for l in head.splitlines() if l.strip() and not l.strip().startswith("//")]
    return " ".join(l.strip() for l in lines) if lines else None


# What IDA's and Ghidra's names for addresses say of the data there.
IDA_PREFIX = {"byte": "_BYTE", "word": "_WORD", "dword": "_DWORD", "qword": "_QWORD",
              "xmmword": "_OWORD", "off": "void *", "unk": "_UNKNOWN", "flt": "float",
              "dbl": "double", "stru": "_UNKNOWN", "asc": "char", "funcs": "void *"}
IDA_DUMMY = re.compile(r"^(byte|word|dword|qword|xmmword|ymmword|off|unk|flt|dbl|stru|asc|funcs|sub|nullsub|j_sub|loc)_([0-9A-F]+)$")
GHIDRA_DUMMY = re.compile(r"^_?(DAT|PTR|FUN|LAB|s|u|PTR_FUN|PTR_DAT|PTR_LAB)_.*?([0-9a-f]{6,16})$")
GHIDRA_TYPEDEFS = [  # (name, the type, for an LP64 program; LLP64: long is 4 bytes)
    ("undefined", "unsigned char"), ("undefined1", "unsigned char"), ("undefined2", "unsigned short"),
    ("undefined3", "unsigned int"), ("undefined4", "unsigned int"), ("undefined5", "unsigned long long"),
    ("undefined6", "unsigned long long"), ("undefined7", "unsigned long long"),
    ("undefined8", "unsigned long long"), ("byte", "unsigned char"), ("uchar", "unsigned char"),
    ("ushort", "unsigned short"), ("uint", "unsigned int"), ("ulong", "unsigned long"),
    ("ulonglong", "unsigned long long"), ("longlong", "long long"), ("word", "unsigned short"),
    ("dword", "unsigned int"), ("qword", "unsigned long long"), ("uint1", "unsigned char"),
    ("uint2", "unsigned short"), ("uint4", "unsigned int"), ("uint8", "unsigned long long"),
    ("int1", "signed char"), ("int2", "short"), ("int4", "int"), ("int8", "long long"),
    ("float4", "float"), ("float8", "double"), ("float10", "long double"), ("pointer", "void *"),
    ("pointer32", "unsigned int"), ("pointer64", "unsigned long long"), ("code", "void"),
    ("ImageBaseOffset32", "unsigned int"), ("wchar16", "unsigned short"), ("wchar32", "unsigned int"),
    ("undefined16", "unsigned __int128"), ("dwfenc", "unsigned char"), ("string", "char"),
]


def guess_decl(tool, name):
    """A declaration from the name alone (dumps older than the `decl`
    field): IDA's `dword_4040`, Ghidra's `PTR_...` and `s_...`."""
    if tool == "ida":
        m = IDA_DUMMY.match(name)
        if m and m.group(1) in IDA_PREFIX:
            t = IDA_PREFIX[m.group(1)]
            if m.group(1) in ("unk", "stru", "asc"):
                return f"{t} {name}[];" if t != "char" else f"char {name}[];"
            return f"{t} {name};" if not t.endswith("*") else f"{t}{name};"
        if m and m.group(1) == "ymmword":
            return f"_BYTE {name}[32];"
        if m and m.group(1) == "loc":
            return f"_BYTE {name}[];"
        if re.match(r"^a[A-Z0-9]", name):  # a string IDA named after its text
            return f"char {name}[];"
    elif tool == "ghidra":
        if name.startswith("PTR_"):
            return f"void *{name};"
        if name.startswith("s_") or name.startswith("u_"):
            return f"{'char' if name[0] == 's' else 'unsigned short'} {name}[];"
    return None


def address_of(tool, name):
    """The address a dummy name says (`dword_4040`, `DAT_00104040`)."""
    m = IDA_DUMMY.match(name) if tool == "ida" else GHIDRA_DUMMY.match(name)
    return int(m.group(2), 16) if m else None


def compiler_for(meta_json):
    """The C compiler to check a preamble with, the one that will compile
    the C: clang for the MSVC ABI for an MSVC program (see the module's
    doc), MinGW's for another PE, clang for a program clang built, gcc."""
    fmt = (meta_json or {}).get("format", "")
    if (meta_json or {}).get("msvc"):
        return ["clang", "--target=x86_64-pc-windows-msvc", "-fms-extensions", "-fms-compatibility"]
    if fmt.startswith("pe") and shutil.which("x86_64-w64-mingw32-gcc"):
        return ["x86_64-w64-mingw32-gcc"]
    # (clang's for a program clang built: what compiles it, stricter than
    # gcc on some declarations, `void main(int, long)`.)
    if "clang" in ((meta_json or {}).get("producer", "") + (meta_json or {}).get("build", "")).lower():
        return ["clang", "-ferror-limit=0"]
    return ["gcc"]


def copies_of(bins, prog):
    """Each copy of a program: (binary, the stem of its files' names). A
    folder of Windows copies (`prog/debug/x.exe`) or `prog.debug`..."""
    d = os.path.join(bins, prog)
    if os.path.isdir(d):
        out = {}
        for cv in COPIES:
            exes = sorted(f for f in os.listdir(os.path.join(d, cv))
                          if f.lower().endswith((".exe", ".dll")))
            if exes:
                out[cv] = (os.path.join(d, cv, exes[0]), f"{prog}-{cv}-{exes[0]}")
        return out
    return {cv: (os.path.join(bins, prog + suf), prog + suf) for cv, suf in COPIES.items()}


def bins_json_of(bins, prog, copies):
    """What the build says (`prog.json`, or the Windows copies' `x.exe.json`),
    with the format and whether MSVC built it."""
    d = os.path.join(bins, prog)
    if os.path.isdir(d):
        exe = os.path.basename(copies["debug"][0])
        bj = os.path.join(d, exe + ".json")
    else:
        bj = os.path.join(bins, prog + ".json")
    out = json.load(open(bj, encoding="utf-8")) if os.path.exists(bj) else {}
    if "format" not in out:
        head = open(copies["debug"][0], "rb").read(2)
        out["format"] = "pe" if head == b"MZ" else "elf"
    if os.path.isdir(d) and ("MSVC" in out.get("build", "") or "cl.exe" in out.get("build", "")):
        out["msvc"] = True
    return out


def analysis_seconds(tool, dump, meta):
    """The tool's analysis before decompiling: IDA's in its dump, Ghidra's
    in its log (`Total Time N secs`)."""
    if tool == "ida":
        return meta.get("analysis_seconds")
    if tool == "ghidra":
        log = re.sub(r"\.jsonl$", ".log", dump)
        if os.path.exists(log):
            m = re.findall(r"Total Time\s+(\d+(?:\.\d+)?) secs", open(log, encoding="utf-8", errors="replace").read())
            if m:
                return float(m[-1])
    return None


def statements(text):
    """Top-level declarations of a header, with their first lines (1-based):
    split at `;` or `}` closing depth 0, preprocessor lines alone."""
    out, cur, start, depth = [], [], 1, 0
    for i, line in enumerate(text.splitlines(), 1):
        if not cur:
            start = i
        if not cur and line.lstrip().startswith("#"):
            out.append((start, line))
            continue
        cur.append(line)
        for ch in line:
            if ch in "{(":
                depth += 1
            elif ch in "})":
                depth -= 1
        if depth <= 0 and line.rstrip().endswith(";"):
            out.append((start, "\n".join(cur)))
            cur, depth = [], 0
    if cur:
        out.append((start, "\n".join(cur)))
    return out


def checked(parts, cc, tmp, rounds=200):
    """`parts`: [(label, declaration)], in order: the compat header, types,
    prototypes, globals. Compile them as one file; a declaration an error
    points into goes to the end of its group if the error is a name not
    declared yet (IDA's types aren't in the order C wants), up to four
    times, else it is left out; until it compiles. Returns the C and the
    labels left out (and None if it never compiled)."""
    group = lambda label: 2 if label.startswith("proto") else 3 if label.startswith("global") else 1
    keep = list(parts)
    moved = Counter()
    dropped = []
    for rnd in range(rounds):
        text, owner = [], []
        for k, (label, d) in enumerate(keep):
            d = d.rstrip("\n")
            owner.extend([k] * (d.count("\n") + 1))
            text.append(d)
        src = "\n".join(text) + "\n"
        open(tmp, "w").write(src)
        r = run(cc + ["-std=gnu17", "-w", "-fsyntax-only", "-x", "c", tmp])
        if r.returncode == 0:
            return src, dropped
        if os.environ.get("KIRE_SCORE_DEBUG"):
            errs = Counter(re.sub(r"[‘'][^’']*[’']", "X", l.split("error:", 1)[1].strip())
                           for l in r.stderr.splitlines() if "error:" in l)
            print(f"round {rnd}: {sum(errs.values())} errors", errs.most_common(8), file=sys.stderr)
        defer, bad, replaced = set(), set(), set()
        for m in re.finditer(re.escape(tmp) + r":(\d+):\d+: (?:fatal )?error: (.*)", r.stderr):
            ln = int(m.group(1)) - 1
            if not 0 <= ln < len(owner):
                continue
            k = owner[ln]
            if k in replaced:
                continue
            if keep[k][0] == "compat":
                raise SystemExit(f"{tmp}:{ln + 1}: the compat header doesn't compile: {m.group(2)}")
            # (An enum whose constants another enum has already, Ghidra's
            # copies of one from two compile units: the type as an int.)
            en = re.match(r"\s*typedef\s+enum\s+\w*\s*\{.*\}\s*(\w+)\s*;\s*$",
                          re.sub(r"/\*.*?\*/|//[^\n]*", "", keep[k][1], flags=re.S), re.S)
            if "redeclaration of enumerator" in m.group(2) and en:
                keep[k] = (keep[k][0], f"typedef int {en.group(1)};")
                replaced.add(k)
                continue
            later = re.search(r"unknown type name|incomplete (element )?type|undeclared|storage size", m.group(2))
            if later and moved[keep[k][0]] < 4:
                defer.add(k)
            else:
                bad.add(k)
        defer -= bad
        if not bad and not defer and not replaced:
            break
        dropped += [keep[k][0] for k in sorted(bad)]
        for k in defer:
            moved[keep[k][0]] += 1
        rest = [p for k, p in enumerate(keep) if k not in bad and k not in defer]
        for k in sorted(defer):
            g = group(keep[k][0])
            at = max((i + 1 for i, p in enumerate(rest) if group(p[0]) <= g), default=0)
            rest.insert(at, keep[k])
        keep = rest
    return None, dropped


def c_templates(c):
    """A C++ template's name one C identifier, the same wherever it
    stands: `std::pair<StringPiece const,Edge *>::pair<...>` is
    `std::pair_L_StringPiececonst_C_Edge_P_R___pair_L_..._R_` (the
    `::` before it left to the callers' rule). An identifier straight
    before `<` is taken for a template's: the decompilers space a `<`
    that compares."""
    out, i = [], 0
    pat = re.compile(r"[A-Za-z_]\w*<")
    while True:
        m = pat.search(c, i)
        if not m:
            out.append(c[i:])
            return "".join(out)
        if c[m.start():m.end() - 1].endswith("operator"):
            out.append(c[i:m.end()])
            i = m.end()
            continue
        j, depth = m.end(), 1
        while j < len(c) and depth:
            depth += {"<": 1, ">": -1}.get(c[j], 0)
            if c[j] in ';{}\n"':
                break
            j += 1
        if depth:
            out.append(c[i:m.end()])
            i = m.end()
            continue
        # (On through `::name` and `::name<...>`: one name.)
        while True:
            q = re.match(r"::~?[A-Za-z_]\w*", c[j:])
            if not q:
                break
            j += q.end()
            if c[j:j + 1] == "<":
                k, d = j + 1, 1
                while k < len(c) and d:
                    d += {"<": 1, ">": -1}.get(c[k], 0)
                    if c[k] in ';{}\n"':
                        break
                    k += 1
                if d:
                    break
                j = k
        name = c[m.start():j]
        for a, b in (("::", "__"), ("<", "_L_"), (">", "_R_"), (",", "_C_"), ("*", "_P_"), ("&", "_A_"), ("~", "_D_")):
            name = name.replace(a, b)
        name = re.sub(r"\s+", "", name)
        out.append(c[i:m.start()] + re.sub(r"\W", "_", name))
        i = j


def fix_ida_c(c, enums, name=None):
    """IDA's C++ spellings in C: `KOption::Knop` (an enum's constant) is
    `Knop`, a nested type `CallInfo::$9B00...` one name, `CallInfo___anon_9B00...`,
    a template's name one identifier (`c_templates`); an import's
    prototype without its name (`char *(int)`) gets it."""
    c = re.sub(r"\$([0-9A-F]{8,})", r"_anon_\1", c)
    c = c_templates(c)
    c = re.sub(r"\b(\w+)::~(?=\w)", r"\1___D_", c)
    c = re.sub(r"\b(\w+)::(\w+)", lambda m: m.group(2) if m.group(1) in enums else f"{m.group(1)}__{m.group(2)}", c)
    c = re.sub(r"\b(\w+)::(?=\w)", r"\1__", c)
    if name and name not in c:
        c = re.sub(r"\(", f" {name}(", c, count=1)
    return c


def fix_ghidra_c(c):
    """Ghidra's names C can't spell: a type renamed for a clash
    (`anon_union_1024_6_fd43c7cc_for_init.conflict`), a namespace
    (`std::string`, `anon_unknown.dwarf_3f3cc1::f`), a template's name
    (`c_templates`), a destructor (`X::~X`): one identifier each."""
    c = re.sub(r"\b(\w+)\.(conflict\w*)", r"\1_\2", c)
    c = re.sub(r"\b(\w+)\.(dwarf_\w+)", r"\1_\2", c)
    c = c_templates(c)
    c = re.sub(r"\b(\w+)::~(?=\w)", r"\1___D_", c)
    return re.sub(r"\b(\w+)::(?=\w)", r"\1__", c)


def preamble(tool, dump, funcs, names, bins_json, work, tag):
    """The C before each of IDA's or Ghidra's functions (see the module's
    doc), checked; the dump with the dummy names its C uses added (their
    addresses from the names), for linking. Returns (preamble path, dump
    path, notes)."""
    compat = open(os.path.join(HERE, f"{tool}-types.h")).read()
    types_h = re.sub(r"\.jsonl$", ".types.h", dump)
    types = open(types_h, encoding="utf-8", errors="replace").read() if os.path.exists(types_h) else ""
    if tool == "ida":
        # (IDA's annotations the compiler doesn't know.)
        types = re.sub(r"__offset\([^)]*\)|__off\b|__hex\b|__dec\b|__oct\b|__bin\b|__char\b|__enum\([^)]*\)"
                       r"|__strlit\([^)]*\)|__tabform\([^)]*\)|__stroff\([^)]*\)|__cppobj\b|__unaligned\b"
                       r"|__attribute__\(\(packed\)\) ", " ", types)
        types = re.sub(r"\$([0-9A-F]{8,})", r"_anon_\1", types)
        types = c_templates(types)
        # (An enum's underlying type, `enum KOption : __int32`: C23.)
        types = re.sub(r"\b(enum\s+\w+)\s*:\s*[\w ]+?(?=\s*(\{|;|$))", r"\1", types, flags=re.M)
        # (Nested types, `CallInfo::$9B00...`: one C name.)
        types = re.sub(r"\b(\w+)::(?=\w)", r"\1__", types)
        # (IDA writes C++: a struct's tag is its type's name. In C, a
        # typedef of each, first.)
        tags = []
        msvc = bool((bins_json or {}).get("msvc"))
        for kind, name in re.findall(r"\b(struct|union|enum)\s+(?:__attribute__\(\((?:[^()]|\([^()]*\))*\)\)\s*"
                                     r"|__declspec\((?:[^()]|\([^()]*\))*\)\s*)*([A-Za-z_]\w*)", types):
            # (Not the vector types immintrin.h has. C for MSVC has no
            # immintrin.h (ida-types.h includes it in a block to_msvc
            # drops), and IDA's `union __m128i` is MSVC's own type: a
            # typedef of it like the rest, but for `__m128`, which
            # recompile's helpers for MSVC define.)
            if (kind, name) not in tags and not re.fullmatch(r"__m128" if msvc else r"__m\d+[a-z]?", name):
                tags.append((kind, name))
        types = "".join(f"typedef {k} {n} {n};\n" for k, n in tags) + types
        enums = {n for k, n in tags if k == "enum"}
    else:
        enums = set()
    if tool == "ghidra":
        types = fix_ghidra_c(types)
    # (What the unit has before the preamble: a type the tool's header
    # declares again, Ghidra's `typedef short wchar_t;`, is left out.)
    parts = [("compat", "#include <stdint.h>\n#include <stddef.h>\n#include <stdbool.h>\n" + compat)]
    if tool == "ghidra":
        defined = set(re.findall(r"typedef\s+[^;]*?\b(\w+)\s*;", types))
        llp64 = (bins_json or {}).get("format", "").startswith("pe")
        for n, t in GHIDRA_TYPEDEFS:
            if n not in defined:
                if llp64 and t == "unsigned long":
                    t = "unsigned int"
                parts.append((f"typedef {n}", f"typedef {t} {n};"))
    for k, (ln, d) in enumerate(statements(types)):
        parts.append((f"types:{ln}", d))
    # The identifiers the C uses.
    used = Counter()
    for f in funcs:
        if f.get("c"):
            used.update(IDENT.findall(f["c"]))
    fnames = {f.get("name") for f in funcs}
    # Functions: their C's first line (IDA's and Ghidra's own prototype).
    protos = 0
    for f in funcs:
        nm = f.get("name") or ""
        if not IDENT.fullmatch(nm) or nm not in used:
            continue
        sig = signature(f.get("c")) or strip_tags(f.get("c_prototype"))
        if sig and "(" in sig:
            sig = fix_ida_c(sig, enums) if tool == "ida" else fix_ghidra_c(sig)
            parts.append((f"proto {nm}", sig.rstrip(";") + ";"))
            protos += 1
    # Globals: the dump's declaration, Ghidra's per-function ones, or what
    # the name says.
    decls = {}
    for f in funcs:
        for g in f.get("globals") or []:
            if g.get("name") and g.get("decl"):
                decls.setdefault(g["name"], g["decl"])
    for n in names:
        if n.get("decl"):
            decls.setdefault(n["name"], n["decl"])
    by_name = {n["name"]: n["ea"] for n in names if "name" in n and "ea" in n}
    extra_names = []
    guessed = typed = 0
    for ident in sorted(used):
        if ident in fnames or not IDENT.fullmatch(ident):
            continue
        d = decls.get(ident)
        if d:
            typed += 1
        else:
            d = guess_decl(tool, ident)
            if d is None:
                continue
            guessed += 1
        d = fix_ida_c(d, enums) if tool == "ida" else fix_ghidra_c(d)
        # (A library function's prototype too: `char *strerror(int);`,
        # IDA's declaration of an import.)
        parts.append((f"global {ident}", "extern " + d.strip().rstrip(";") + ";"))
        if ident not in by_name:
            a = address_of(tool, ident)
            if a is not None:
                extra_names.append({"kind": "name", "ea": a, "name": ident, "synthetic": True})
    for f in funcs:
        for g in f.get("globals") or []:
            if g.get("name") and g.get("ea") is not None and g["name"] not in by_name:
                by_name[g["name"]] = g["ea"]
                extra_names.append({"kind": "name", "ea": g["ea"], "name": g["name"], "synthetic": True})
    cc = compiler_for(bins_json)
    tmp = os.path.join(work, f"{tag}.check.c")
    text, dropped = checked(parts, cc, tmp)
    if text is None:
        # (Never compiled: the compat header and the prototypes alone.)
        text, more = checked([p for p in parts if p[0] == "compat" or p[0].startswith("proto")], cc, tmp)
        dropped = [p[0] for p in parts if p[0].startswith(("types:", "typedef", "global"))] + more
        text = text or ""
    pre = os.path.join(work, f"{tag}.preamble.h")
    open(pre, "w").write(text)
    out_dump = os.path.join(work, f"{tag}.jsonl")
    with open(out_dump, "w", encoding="utf-8") as w:
        for line in open(dump, encoding="utf-8"):
            if tool in ("ida", "ghidra") and '"c":' in line:
                o = json.loads(line)
                if o.get("c"):
                    o["c"] = fix_ida_c(o["c"], enums) if tool == "ida" else fix_ghidra_c(o["c"])
                    line = json.dumps(o, ensure_ascii=False)
            w.write(line if line.endswith("\n") else line + "\n")
        seen = set()
        for n in extra_names:
            if n["name"] not in seen:
                seen.add(n["name"])
                w.write(json.dumps(n) + "\n")
    notes = {"prototypes": protos, "globals_typed": typed, "globals_from_names": guessed,
             "names_added": len(extra_names), "left_out": len(dropped), "left_out_examples": dropped[:8]}
    return pre, out_dump, notes


def mean(xs):
    xs = [x for x in xs if x is not None]
    return st.mean(xs) if xs else None


def check_measures(fs):
    sc = [f["scores"] for f in fs if f.get("scores")]
    pt = [0, 0, 0, 0]
    pn = [0, 0]
    for s in sc:
        if s.get("param_types"):
            pt = [a + b for a, b in zip(pt, s["param_types"])]
        if s.get("param_names"):
            pn = [a + b for a, b in zip(pn, s["param_names"])]
    lc = [0, 0, 0, 0, 0]
    for s in sc:
        if s.get("locals"):
            lc = [a + b for a, b in zip(lc, s["locals"])]
    rt = [s for s in sc if s.get("ret_type") is not None]
    kept = [s for s in rt if not s.get("ret_dropped")]
    sum2 = lambda k: [sum(s[k][0] for s in sc if s.get(k)), sum(s[k][1] for s in sc if s.get(k))]
    cs, ss = sum2("constants"), sum2("strings")
    return {
        "scored": len(sc),
        "score": mean(s.get("score") for s in sc),
        "flow": mean(s.get("flow_score") for s in sc),
        "binary_flow": mean(s.get("binary_flow") for s in sc),
        "typed": mean(s.get("typed_score") for s in sc),
        "gotos_per_function": mean(s.get("gotos") for s in sc),
        "functions_with_gotos": sum(1 for s in sc if s.get("gotos")) / len(sc) if sc else None,
        # SAILR's count: the gotos beyond the source's own (which a
        # decompiler should keep), and the functions with any.
        "source_gotos_per_function": mean(s.get("source_gotos") for s in sc),
        "extra_gotos_per_function": mean(max(0, (s.get("gotos") or 0) - (s.get("source_gotos") or 0)) for s in sc),
        # Those that jump into a block (an `if` arm, a loop's body) that
        # doesn't hold them: worse to read than those that leave (942).
        "gotos_into_per_function": mean(s.get("gotos_into") for s in sc),
        "functions_with_extra_gotos": sum(1 for s in sc if (s.get("gotos") or 0) > (s.get("source_gotos") or 0))
        / len(sc) if sc else None,
        "cfg_distance": mean(s["cfg_distance"][0] for s in sc if s.get("cfg_distance")),
        "cfg_distance_relative": mean(s["cfg_distance"][0] / max(1, s["cfg_distance"][1])
                                      for s in sc if s.get("cfg_distance")),
        "likeness": mean(s.get("likeness") for s in sc),
        "constants": cs[0] / cs[1] if cs[1] else None,
        "strings": ss[0] / ss[1] if ss[1] else None,
        "casts_per_function": mean(s.get("casts") for s in sc),
        "lines_against_source": mean(s["decompiled_lines"] / max(1, s["source_lines"]) for s in sc
                                     if s.get("source_lines")),
        "params_right_count": sum(1 for s in sc if s.get("params") and s["params"][0] == s["params"][1]) / len(sc)
        if sc else None,
        "param_types_same": pt[0] / pt[3] if pt[3] else None,
        "param_types_close": (pt[0] + pt[1]) / pt[3] if pt[3] else None,
        "param_names": pn[0] / pn[1] if pn[1] else None,
        "ret_same": sum(1 for s in rt if s["ret_type"] == 3) / len(rt) if rt else None,
        "ret_close": sum(1 for s in rt if s["ret_type"] >= 2) / len(rt) if rt else None,
        "ret_dropped": sum(1 for s in rt if s.get("ret_dropped")),
        "ret_close_without_dropped": sum(1 for s in kept if s["ret_type"] >= 2) / len(kept) if kept else None,
        # Stack locals by slot (the dump's slots: Ghidra's `Stack[...]`,
        # IDA's `entry_off` from 2026-11-05's script, kire's
        # `// [sp-0x..]`).
        "locals": lc[0],
        "locals_at_slot": lc[1] / lc[0] if lc[0] else None,
        "locals_type_same": lc[2] / lc[0] if lc[0] else None,
        "locals_type_close": lc[3] / lc[0] if lc[0] else None,
        "locals_named": lc[4] / lc[0] if lc[0] else None,
    }


def recompile_measures(rso, db, binary, dump, pre, objs, difftest, msvc=False):
    shutil.rmtree(objs, ignore_errors=True)
    cmd = [rso, "db", db, "recompile", binary, "--json", "--external", dump, "--objects", objs]
    if pre:
        cmd += ["--preamble", pre]
    r = run(cmd, env=dict(os.environ, KIRE_MSVC_AS_CLANG="1") if msvc else None)
    if r.returncode != 0:
        return {"error": r.stderr[-500:]}
    v = json.loads(r.stdout)
    out = {k: v.get(k) for k in ("command", "functions", "compared", "not_compiling", "not_found", "score", "exact")}
    res = {f["address"]: f for f in v.get("results", [])}
    if difftest and os.path.exists(os.path.join(objs, "manifest.json")):
        dj = os.path.join(objs, "difftest.json")
        dr = run([sys.executable, DIFFTEST, objs, "--json", dj, "--quiet", "--trials", "8", "--sample", "1500"])
        if dr.returncode == 0 and os.path.exists(dj):
            d = json.load(open(dj))
            out["difftest"] = d["counts"]
            for f in d["results"]:
                res.setdefault(f"{f['address']:x}", {})["difftest"] = f["verdict"]
        else:
            out["difftest_error"] = (dr.stderr or dr.stdout)[-500:]
    return out, res


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--cmp", required=True, help="the folder sent back (bins, ida, ghidra)")
    ap.add_argument("--src", required=True, help="the folder of the programs' source trees")
    ap.add_argument("--progs", default="", help="prog=source,... (default: every program in bins, source = its name)")
    ap.add_argument("--rso", default=os.path.join(ROOT, "target", "release", "kire"))
    ap.add_argument("--tools", default=",".join(TOOLS))
    ap.add_argument("--copies", default=",".join(COPIES))
    ap.add_argument("--no-recompile", action="store_true")
    ap.add_argument("--no-difftest", action="store_true")
    ap.add_argument("--keep-objects", action="store_true", help="keep the objects and their C (DIR/work/objects)")
    a = ap.parse_args()
    bins = os.path.join(a.cmp, "bins")
    work = os.path.join(a.cmp, "work")
    os.makedirs(os.path.join(work, "db"), exist_ok=True)
    if a.progs:
        progs = dict(p.split("=", 1) for p in a.progs.split(","))
    else:
        progs = {os.path.basename(p)[:-len(".debug")]: None for p in glob.glob(os.path.join(bins, "*.debug"))}
        progs.update({os.path.basename(os.path.dirname(os.path.dirname(p))): None
                      for p in glob.glob(os.path.join(bins, "*", "debug", "*.exe"))})
        progs = {p: p for p in progs}
    tools = a.tools.split(",")
    copies = {c: COPIES[c] for c in a.copies.split(",")}
    # (What earlier runs scored stays: each program's numbers are written
    # as soon as they are done.)
    out_json = os.path.join(work, "score.json")
    try:
        report = json.load(open(out_json))
    except (OSError, ValueError):
        report = {}
    for prog, srcname in progs.items():
        cps = copies_of(bins, prog)
        bins_json = bins_json_of(bins, prog, cps)
        msvc = bool(bins_json.get("msvc"))
        # kire's projects, one per copy, and its dumps.
        dbs = {}
        for cv, (b, stem) in cps.items():
            db = os.path.join(work, "db", f"{stem}.db")
            if not os.path.exists(db):
                t = time.time()
                r = run([a.rso, "db", db, "add", "--no-deps", "--no-code", "--no-embed", b])
                if r.returncode != 0:
                    raise SystemExit(f"{b}: {r.stderr[-300:]}")
                open(db + ".seconds", "w").write(f"{time.time() - t:.2f}\n")
                print(f"{stem}: added ({time.time() - t:.0f}s)", file=sys.stderr)
            dbs[cv] = db
            dp = os.path.join(work, f"{stem}.kire.jsonl")
            if "kire" in tools and not os.path.exists(dp):
                r = run([a.rso, "db", db, "export-dump", os.path.basename(b), "-o", dp])
                if r.returncode != 0:
                    raise SystemExit(f"export-dump {b}: {r.stderr[-300:]}")
        dbg = dbs["debug"]
        dbg_name = os.path.basename(cps["debug"][0])
        rows = sql(a.rso, dbg, "SELECT address, size, name FROM functions WHERE source_file IS NOT NULL "
                               "AND import_name IS NULL AND size > 0")
        answer = {int(x): (int(s), n) for x, s, n in rows}
        src_dir = os.path.join(a.src, srcname)
        # (Tools scored before for it stay: `--tools ida` adds IDA's.)
        report.setdefault(prog, {})["functions_with_source"] = len(answer)
        report[prog].setdefault("tools", {})
        for tool in tools:
            for cv in copies:
                if cv not in cps:
                    continue
                stem = cps[cv][1]
                dump = (os.path.join(work, f"{stem}.kire.jsonl") if tool == "kire"
                        else os.path.join(a.cmp, tool, f"{stem}.{tool}.jsonl"))
                key = f"{tool}/{cv}"
                if not os.path.exists(dump):
                    report[prog]["tools"][key] = {"missing": dump}
                    continue
                meta, funcs, names, done = load_dump(dump)
                base = meta.get("imagebase") or 0
                starts = {f["start"]: f for f in funcs}
                delta = max((0, base), key=lambda d: sum(1 for x in starts if x - d in answer))
                found = {x - delta: f for x, f in starts.items() if x - delta in answer}
                # `.cold` parts inside their parent's ranges.
                spans = [(s - delta, e - delta) for f in funcs for s, e in ranges_of(f)]
                spans.sort()
                cold_inside = 0
                for x, (size, n) in answer.items():
                    if x in found or ".cold" not in n:
                        continue
                    if any(s <= x < e for s, e in spans):
                        cold_inside += 1
                has_ends = any(ranges_of(f) for f in found.values())
                ends = 0
                for x, f in found.items():
                    rs = ranges_of(f)
                    if rs and max(e for _, e in rs) - delta == x + answer[x][0]:
                        ends += 1
                e = {
                    "version": meta.get("version"),
                    "found": len(found) + cold_inside,
                    "found_as_functions": len(found),
                    "cold_inside_parent": cold_inside,
                    "ends_agree": ends if has_ends else None,
                    "decompiled": sum(1 for f in found.values() if f.get("c")),
                    "failed": sum(1 for f in found.values() if not f.get("c")),
                    "functions_in_dump": len(funcs),
                    "seconds": (done or {}).get("seconds") or round(sum(f.get("seconds") or 0 for f in funcs), 1),
                    "decompile_seconds": round(sum(f.get("seconds") or 0 for f in funcs), 1),
                }
                if tool == "kire":
                    # (Its analysis is `db add`'s: timed when the project
                    # was made here, else not counted.)
                    sp = os.path.join(work, "db", f"{stem}.db.seconds")
                    e["analysis_seconds"] = float(open(sp).read()) if os.path.exists(sp) else None
                    if e["analysis_seconds"] is not None:
                        e["seconds"] = round(e["seconds"] + e["analysis_seconds"], 2)
                elif tool == "ghidra":
                    # (Its dump times the decompiling only: the analysis
                    # before is in the headless log.)
                    e["analysis_seconds"] = analysis_seconds(tool, dump, meta)
                    if e["analysis_seconds"] is not None:
                        e["seconds"] = round(e["decompile_seconds"] + e["analysis_seconds"], 2)
                else:
                    e["analysis_seconds"] = analysis_seconds(tool, dump, meta)
                pre, rdump, notes = None, dump, None
                if tool != "kire":
                    pre, rdump, notes = preamble(tool, dump, funcs, names, bins_json, work, f"{stem}.{tool}")
                    e["preamble"] = notes
                r = run([a.rso, "db", dbg, "check-decompiler", dbg_name, "--json", "-I", src_dir,
                         "--external", rdump])
                try:
                    fs = json.loads(r.stdout)[0]["functions"]
                    e.update(check_measures(fs))
                except Exception:
                    e["check_error"] = r.stderr[-500:]
                if not a.no_recompile:
                    objs = os.path.join(work, "objects", f"{stem}.{tool}")
                    # (On the copy's own project, as the corpus does: the
                    # functions and names the tool saw stand in for the
                    # callees.)
                    rm = recompile_measures(a.rso, dbs[cv], os.path.basename(cps[cv][0]), rdump, pre, objs,
                                            not a.no_difftest, msvc)
                    if not a.keep_objects:
                        shutil.rmtree(objs, ignore_errors=True)
                    if isinstance(rm, dict):
                        e["recompile"] = rm
                    else:
                        out, res = rm
                        own = [res[f"{x:x}"] for x in answer if f"{x:x}" in res]
                        out["own_functions"] = len(own)
                        out["own_compiled"] = sum(1 for f in own if f.get("compiled") is not False
                                                  and f.get("decompiled") is not False)
                        out["own_compared"] = sum(1 for f in own if "score" in f)
                        out["own_agree"] = sum(1 for f in own if f.get("difftest") == "agrees")
                        out["own_differ"] = sum(1 for f in own if f.get("difftest") == "differs")
                        out["own_ran"] = sum(1 for f in own if f.get("difftest") in ("agrees", "differs"))
                        out["own_score"] = mean(f.get("score") for f in own)
                        e["recompile"] = out
                report[prog]["tools"][key] = e
                json.dump(report, open(out_json, "w"), indent=1)
                print(f"{prog} {key}: done", file=sys.stderr)
    json.dump(report, open(out_json, "w"), indent=1)
    table({p: report[p] for p in progs if p in report})


def table(report):
    pc = lambda x: "   - " if x is None else f"{100 * x:5.1f}"
    f2 = lambda x: "   - " if x is None else f"{x:5.2f}"
    cols = [("found", lambda e, n: e["found"] / n), ("ends", lambda e, n: None if e.get("ends_agree") is None
                                                       else e["ends_agree"] / max(1, e["found_as_functions"])),
            ("decomp", lambda e, n: e["decompiled"] / n), ("flow", lambda e, n: e.get("flow")),
            ("goto/f", lambda e, n: e.get("gotos_per_function")),
            ("+goto/f", lambda e, n: e.get("extra_gotos_per_function")),
            ("into/f", lambda e, n: e.get("gotos_into_per_function")), ("cfg ed", lambda e, n: e.get("cfg_distance")),
            ("consts", lambda e, n: e.get("constants")), ("strs", lambda e, n: e.get("strings")),
            ("ptype~", lambda e, n: e.get("param_types_close")), ("pname", lambda e, n: e.get("param_names")),
            ("ret~", lambda e, n: e.get("ret_close")), ("lslot", lambda e, n: e.get("locals_at_slot")),
            ("ltype~", lambda e, n: e.get("locals_type_close")), ("lname", lambda e, n: e.get("locals_named")), ("compil", lambda e, n: (e.get("recompile") or {}).get("own_compiled", None) and
                                                          e["recompile"]["own_compiled"] / n),
            ("agree", lambda e, n: (lambda r: r["own_agree"] / r["own_ran"] if r.get("own_ran") else None)(e.get("recompile") or {})),
            ("secs", lambda e, n: e.get("seconds"))]
    floats = {"goto/f", "+goto/f", "into/f", "cfg ed", "secs"}
    for prog, d in report.items():
        n = d["functions_with_source"]
        print(f"\n{prog} ({n} functions with source)")
        print(f"  {'tool/copy':<20}" + "".join(f"{c:>7}" for c, _ in cols))
        for key, e in d["tools"].items():
            if "missing" in e:
                print(f"  {key:<20} (no dump)")
                continue
            cells = []
            for c, fn in cols:
                try:
                    v = fn(e, n)
                except Exception:
                    v = None
                cells.append((f2(v) if c in floats else pc(v)).rjust(7))
            print(f"  {key:<20}" + "".join(cells))


if __name__ == "__main__":
    main()
