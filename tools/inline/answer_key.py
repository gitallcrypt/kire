#!/usr/bin/env python3
"""Item 2's answer key: the library code a C++ program has inlined, from its
DWARF (DW_TAG_inlined_subroutine): for each, the function it was inlined
into, the inlined function's qualified name and the address ranges its
code covers.

    answer_key.py BINARY [--out key.json] [--prefix std:: --prefix boost::]

Prints the most inlined library functions (by count and by bytes) and
writes the key as JSON: [{"into": name, "into_pc": addr, "name": qualified
name, "ranges": [[lo, hi], ...], "depth": nesting}, ...].
"""
import argparse, collections, json, subprocess, sys
from elftools.elf.elffile import ELFFile


def demangle(names):
    if not names:
        return {}
    p = subprocess.run(["c++filt"], input="\n".join(names), capture_output=True, text=True)
    return dict(zip(names, p.stdout.split("\n")))


def attr(die, name):
    a = die.attributes.get(name)
    return a.value if a else None


def origin(die):
    """The DIE that names it: through abstract_origin and specification."""
    seen = 0
    while seen < 8:
        seen += 1
        for k in ("DW_AT_abstract_origin", "DW_AT_specification"):
            if k in die.attributes:
                die = die.get_DIE_from_attribute(k)
                break
        else:
            return die
    return die


def qualified(die):
    """namespace::class::name from the DIE's parents (where there's no
    linkage name)."""
    parts = []
    d = die
    while d is not None:
        n = attr(d, "DW_AT_name")
        if d.tag in ("DW_TAG_namespace", "DW_TAG_class_type", "DW_TAG_structure_type",
                     "DW_TAG_union_type", "DW_TAG_subprogram"):
            parts.append(n.decode() if n else "(anonymous)")
        d = d.get_parent()
        if d is not None and d.tag == "DW_TAG_compile_unit":
            break
    return "::".join(reversed(parts))


def ranges_of(die, cu, rl, dwarf):
    lo = attr(die, "DW_AT_low_pc")
    if lo is not None and "DW_AT_high_pc" in die.attributes:
        hi_a = die.attributes["DW_AT_high_pc"]
        hi = hi_a.value if hi_a.form == "DW_FORM_addr" else lo + hi_a.value
        return [[lo, hi]]
    if "DW_AT_ranges" in die.attributes and rl is not None:
        base = attr(cu.get_top_DIE(), "DW_AT_low_pc") or 0
        out = []
        try:
            for r in rl.get_range_list_at_offset(die.attributes["DW_AT_ranges"].value, cu=cu):
                if hasattr(r, "begin_offset"):
                    b, e = r.begin_offset, r.end_offset
                    if getattr(r, "is_absolute", False):
                        out.append([b, e])
                    else:
                        out.append([base + b, base + e])
                elif hasattr(r, "base_address"):
                    base = r.base_address
        except Exception:
            pass
        return out
    return []


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("binary")
    ap.add_argument("--out")
    ap.add_argument("--prefix", action="append", default=[])
    ap.add_argument("--top", type=int, default=30)
    ap.add_argument("--min-bytes", type=int, default=16,
                    help="summary: only inlined copies at least this long (short ones match by accident)")
    a = ap.parse_args()
    prefixes = tuple(a.prefix or ["std::", "__gnu_cxx::", "boost::"])
    elf = ELFFile(open(a.binary, "rb"))
    dwarf = elf.get_dwarf_info()
    rl = dwarf.range_lists()
    raw = []
    for cu in dwarf.iter_CUs():
        top = cu.get_top_DIE()

        def walk(d, into, into_pc, depth):
            for c in d.iter_children():
                if c.tag == "DW_TAG_subprogram" and ("DW_AT_low_pc" in c.attributes or "DW_AT_ranges" in c.attributes):
                    o = origin(c)
                    ln = attr(o, "DW_AT_linkage_name") or attr(o, "DW_AT_MIPS_linkage_name")
                    nm = ln.decode() if ln else qualified(o)
                    walk(c, nm, attr(c, "DW_AT_low_pc") or 0, 0)
                elif c.tag == "DW_TAG_inlined_subroutine" and into is not None:
                    o = origin(c)
                    ln = attr(o, "DW_AT_linkage_name") or attr(o, "DW_AT_MIPS_linkage_name")
                    raw.append({"into": into, "into_pc": into_pc, "mangled": ln.decode() if ln else None,
                                "qual": qualified(o), "ranges": ranges_of(c, cu, rl, dwarf), "depth": depth})
                    walk(c, into, into_pc, depth + 1)
                else:
                    walk(c, into, into_pc, depth)

        walk(top, None, 0, 0)
    dm = demangle(sorted({r["mangled"] for r in raw if r["mangled"]} | {r["into"] for r in raw if r["into"].startswith("_Z")}))
    key = []
    for r in raw:
        name = dm.get(r["mangled"], r["qual"]) if r["mangled"] else r["qual"]
        key.append({"into": dm.get(r["into"], r["into"]), "into_pc": r["into_pc"], "name": name,
                    "ranges": r["ranges"], "depth": r["depth"]})
    lib = [k for k in key if k["name"].startswith(prefixes)]
    # Only the outermost library call of a nest (what a match would name).
    outer = [k for k in lib if not any(
        o is not k and o["into_pc"] == k["into_pc"] and o["name"].startswith(prefixes) and o["depth"] < k["depth"]
        and any(a <= x[0] and x[1] <= b for a, b in o["ranges"] for x in k["ranges"]) for o in lib)]
    nbytes = lambda k: sum(h - l for l, h in k["ranges"])
    def base(n):
        """The family: template arguments and parameters left out
        (`std::basic_string::~basic_string`)."""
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
    big = [k for k in outer if nbytes(k) >= a.min_bytes]
    by_n = collections.Counter(base(k["name"]) for k in big)
    by_b = collections.Counter()
    for k in big:
        by_b[base(k["name"])] += nbytes(k)
    print(f"{a.binary}: {len(key)} inlined entries, {len(lib)} library ({len(outer)} outermost, "
          f"{sum(map(nbytes, outer))} bytes) in {len({k['into_pc'] for k in outer})} functions")
    print(f"at least {a.min_bytes} bytes: {len(big)} copies, {sum(map(nbytes, big))} bytes, in "
          f"{len({k['into_pc'] for k in big})} functions; by family:")
    for n, c in by_n.most_common(a.top):
        print(f"  {c:6} {by_b[n]:8} B  {n}")
    if a.out:
        json.dump({"all": key, "library_outermost": outer}, open(a.out, "w"))


if __name__ == "__main__":
    main()
