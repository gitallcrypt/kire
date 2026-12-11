#!/usr/bin/env python3
"""Item 2, step 3: inlined std code found by its calls alone ("anchors").

Each pattern function (patterns.cc, built into an executable and added to a
Kire project) is reduced to the imports it calls and the strings it uses
(`strlen`, `__throw_length_error`, "basic_string::append", `_M_append`);
a program's function where all of one pattern's anchors occur within a
window is a match there. Scored against answer_key.py's key: a match is
right where an inlined copy of the pattern's family covers its anchors.

    match_anchors.py PATTERN_DB PROGRAM_DB KEY.json [--kire PATH] [--window 256]
"""
import argparse, collections, json, re, subprocess, sys

# Pattern name -> the answer key's family names it stands for (substrings
# of the family as answer_key.py prints it).
FAMILIES = [
    ("string_dtor", ["basic_string::~basic_string"]),
    ("string_ctor", ["basic_string::basic_string"]),
    ("string_append", ["basic_string::append", "basic_string::operator+="]),
    ("string_push_back", ["basic_string::push_back"]),
    ("string_assign", ["basic_string::operator=", "basic_string::assign"]),
    ("string_move_assign", ["basic_string::operator=", "basic_string::assign"]),
    ("string_clear", ["basic_string::clear"]),
    ("string_resize", ["basic_string::resize"]),
    ("string_reserve", ["basic_string::reserve"]),
    ("string_compare", ["basic_string::compare", "operator=="]),
    ("string_eq", ["operator==", "basic_string::compare"]),
    ("string_plus", ["std::operator+"]),
    ("string_find_char", ["basic_string::find"]),
    ("string_substr", ["basic_string::substr"]),
    ("vector_push_back", ["vector::push_back", "vector::emplace_back"]),
    ("vector_emplace_back", ["vector::emplace_back", "vector::push_back"]),
    ("vector_dtor", ["vector::~vector"]),
    ("vector_copy", ["vector::vector"]),
    ("vector_resize", ["vector::resize"]),
    ("vector_reserve", ["vector::reserve"]),
    ("vector_insert", ["vector::insert"]),
    ("vector_erase", ["vector::erase", "vector::_M_erase"]),
    ("vector_size", ["vector::size"]),
    ("vector_clear", ["vector::clear"]),
    ("vector_assign", ["vector::operator="]),
    ("shared_ptr_dtor", ["shared_ptr::~shared_ptr", "__shared_ptr::~__shared_ptr", "__shared_count::~__shared_count"]),
    ("shared_ptr_copy", ["shared_ptr::shared_ptr", "__shared_ptr::__shared_ptr"]),
    ("shared_ptr_assign", ["shared_ptr::operator=", "__shared_ptr::operator="]),
    ("make_shared", ["make_shared", "allocate_shared"]),
    ("unique_ptr_reset", ["unique_ptr::reset"]),
    ("map_insert", ["map::insert", "map::emplace"]),
    ("map_find", ["map::find"]),
    ("map_index", ["map::operator[]"]),
    ("map_erase", ["map::erase"]),
    ("map_clear", ["map::clear"]),
    ("map_dtor", ["map::~map"]),
    ("set_insert", ["set::insert", "set::emplace"]),
    ("set_count", ["set::count", "set::find"]),
    ("set_dtor", ["set::~set"]),
    ("umap_insert", ["unordered_map::emplace", "unordered_map::insert"]),
    ("umap_find", ["unordered_map::find"]),
    ("umap_dtor", ["unordered_map::~unordered_map"]),
    ("deque_size", ["deque::size"]),
    ("deque_index", ["deque::operator[]"]),
    ("deque_push_back", ["deque::push_back", "deque::emplace_back"]),
    ("deque_pop_front", ["deque::pop_front"]),
    ("mutex_lock", ["mutex::lock"]),
    ("mutex_unlock", ["mutex::unlock"]),
    ("lock_guard", ["lock_guard::lock_guard", "lock_guard::~lock_guard", "mutex::lock"]),
]
# Calls that say nothing of what is inlined.
NOISE = {"_Unwind_Resume", "__stack_chk_fail", "__cxa_end_catch", "__cxa_begin_catch",
         "__cxa_rethrow", "__gmon_start__"}


def base(n):
    """A demangled name's family: template arguments and parameters left
    out (`std::basic_string::~basic_string`), as answer_key.py prints it."""
    n = n.split("(")[0] if not n.startswith("std::enable_if") else n
    out, d = [], 0
    for ch in n:
        if ch == "<":
            d += 1
        elif ch == ">":
            d -= 1
        elif d == 0:
            out.append(ch)
    return "".join(out).replace("std::__cxx11::", "std::").replace(" ", "")


def family_of(pattern):
    for p, fams in FAMILIES:
        if pattern.startswith(p):
            return p, fams
    return None, []


def sql(kire, db, q):
    out = subprocess.run([kire, "db", db, "sql", q], capture_output=True, text=True).stdout
    lines = out.splitlines()
    if not lines:
        return []
    n = len(lines[0].split("\t"))
    # (A string's text may hold tabs: the first and last columns split off.)
    rows = []
    for l in lines[1:]:
        x = l.split("\t")
        if len(x) < n:
            continue
        if len(x) > n:
            x = x[:1] + ["\t".join(x[1:len(x) - n + 2])] + x[len(x) - n + 2:]
        rows.append(x)
    return rows


def events(kire, db):
    """Per function (address -> (name, size)), its anchors: (site, token)."""
    funcs = {}
    for fid, addr, size, name in sql(kire, db, "select id, address, size, name from functions"):
        funcs[int(fid)] = (int(addr), int(size or 0), name)
    ev = collections.defaultdict(list)
    for caller, site, imp, callee in sql(kire, db, "select c.caller_id, c.site, c.import_name, f.name from calls c "
                                         "left join functions f on f.id = c.callee_id"):
        tok = imp if imp and imp != "NULL" else callee
        if not tok or tok == "NULL" or tok.startswith(("sub_", "fp_", "guess_")) or tok in NOISE:
            continue
        ev[int(caller)].append((int(site), "call:" + tok))
    by_addr = sorted((a, s, i) for i, (a, s, _) in funcs.items())
    import bisect
    starts = [a for a, _, _ in by_addr]
    for addr, text, xrefs in sql(kire, db, "select address, text, xrefs from strings where xrefs != ''"):
        for m in re.finditer(r"([0-9a-f]+) <", xrefs):
            site = int(m.group(1), 16)
            k = bisect.bisect_right(starts, site) - 1
            if k >= 0 and site < by_addr[k][0] + max(by_addr[k][1], 1):
                ev[by_addr[k][2]].append((site, "str:" + text))
    return funcs, ev


def score(matches, key_path, symbols, min_bytes, show=0):
    """Matches (function address, its name, pattern, lo, hi) against the
    answer key; prints the counts."""
    full = json.load(open(key_path))
    key = full["library_outermost"]
    nbytes = lambda k: sum(h - l for l, h in k["ranges"])
    key = [k for k in key if nbytes(k) >= min_bytes]
    lib = [k for k in full["all"] if k["name"].startswith(("std::", "__gnu_cxx::", "boost::"))
           or " std::" in k["name"][:12]]
    # Functions by address, from the program with symbols.
    funcs = []
    if symbols:
        out = subprocess.run(["nm", "-C", "-S", "--defined-only", symbols], capture_output=True, text=True).stdout
        for l in out.splitlines():
            x = l.split(" ", 3)
            if len(x) == 4 and x[2] in "tTwW":
                funcs.append((int(x[0], 16), int(x[1], 16), x[3]))
    def inside(lo, hi, k):
        return any(l <= lo < h or l < hi <= h or (lo <= l and h <= hi) for l, h in k["ranges"])
    covered = lambda k: any(fam in base(k["name"]) for _, fams in FAMILIES for fam in fams)
    right, other, wrong, found = 0, 0, [], set()
    for addr, gname, name, lo, hi in matches:
        _, fams = family_of(name)
        here = [k for k in lib if inside(lo, hi, k)]
        own = [n for f0, sz, n in funcs if f0 <= lo < f0 + sz]
        if any(f in base(k["name"]) for k in here for f in fams) or any(f in base(n) for n in own for f in fams):
            right += 1
            found.update(i for i, k in enumerate(key) if inside(lo, hi, k))
        elif here or any(n.startswith(("std::", "__gnu_cxx::", "void std::")) for n in own):
            other += 1
            wrong.append((gname, name, hex(lo), "library code of another family"))
        else:
            wrong.append((gname, name, hex(lo), "the program's own code"))
    cov = [i for i, k in enumerate(key) if covered(k)]
    print(f"matches: {len(matches)}: right {right}, library code of another family {other}, "
          f"the program's own code {len(wrong) - other}")
    print(f"answer copies (outermost, {min_bytes}+ bytes) of the families patterns cover: {len(cov)}, "
          f"found {len(found & set(cov))} ({sum(nbytes(key[i]) for i in found & set(cov))} of "
          f"{sum(nbytes(key[i]) for i in cov)} bytes)")
    for w in wrong[:show]:
        print("  wrong:", *w)
    return right, other, len(wrong) - other


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("patterns")
    ap.add_argument("program")
    ap.add_argument("key")
    ap.add_argument("--kire", default="kire")
    ap.add_argument("--window", type=int, default=256)
    ap.add_argument("--min-bytes", type=int, default=16)
    ap.add_argument("--show", type=int, default=0, help="list this many wrong matches")
    ap.add_argument("--symbols", help="the program with its symbols: a match in a function that is itself "
                    "library code (an out-of-line `_M_construct`) is right by the function's name")
    ap.add_argument("--min-anchors", type=int, default=2,
                    help="patterns with fewer distinct anchors are not tried (one call alone says little)")
    a = ap.parse_args()
    pf, pev = events(a.kire, a.patterns)
    pats = {}
    for fid, (addr, size, name) in pf.items():
        fam, _ = family_of(name)
        if not fam:
            continue
        toks = frozenset(t for _, t in pev.get(fid, []))
        if len(toks) >= a.min_anchors:
            pats[name] = toks
    # Patterns whose anchors are another's subset are tried after it.
    order = sorted(pats, key=lambda n: -len(pats[n]))
    gf, gev = events(a.kire, a.program)
    matches = []
    for fid, evs in gev.items():
        evs.sort()
        taken = []
        for name in order:
            toks = pats[name]
            sites = [s for s, t in evs if t in toks]
            if not sites:
                continue
            for i, s0 in enumerate(sites):
                win = [(s, t) for s, t in evs if s0 <= s < s0 + a.window and t in toks]
                if {t for _, t in win} >= toks:
                    lo, hi = s0, max(s for s, _ in win) + 1
                    if any(l <= lo < h or lo <= l < hi for l, h in taken):
                        continue
                    taken.append((lo, hi))
                    matches.append((gf[fid][0], gf[fid][2], name, lo, hi))
                    break
    print(f"patterns with anchors: {len(pats)} of {sum(1 for n in (x[2] for x in pf.values()) if family_of(n)[0])}")
    score(matches, a.key, a.symbols, a.min_bytes, a.show)
    byfam = collections.Counter(family_of(m[2])[0] for m in matches)
    print("matches by pattern family:", dict(byfam.most_common(12)))


if __name__ == "__main__":
    main()
