"""Bidirectional Ghidra <-> Kire annotation sync (`kire-annotations-v1` JSONL).

Usage inside Ghidra (Script Manager -> Run in Jython or PyGhidra):
  - Prompts to either Import a Kire `.jsonl` file into `currentProgram`, or
    Export user-defined names, comments, function signatures, and bookmarks
    from `currentProgram` to a `kire-annotations-v1` `.jsonl` file that Kire
    can import via `sync_annotations` / `POST /api/annotations/import`.

Programmatic usage (or unit tests with mock Ghidra globals):
  import kire_ghidra
  kire_ghidra.import_jsonl("annotations.jsonl", api=...)
  kire_ghidra.export_jsonl("from_ghidra.jsonl", api=...)
"""

import json


def _parse_addr(val):
    if isinstance(val, int):
        return val
    if isinstance(val, str):
        s = val.strip()
        try:
            return int(s, 16) if s.lower().startswith("0x") else int(s, 10)
        except ValueError:
            return None
    return None


def _current_sha256(program):
    sha = program.getExecutableSHA256()
    return (sha or "").lower()


def import_jsonl(path, program=None, api=None, ignore_sha=False):
    """Apply a `kire-annotations-v1` JSONL file to `currentProgram`."""
    if api is None:
        from ghidra.program.model.symbol import SourceType
        from ghidra.app.util.parser import FunctionSignatureParser
        from ghidra.app.cmd.function import ApplyFunctionSignatureCmd

        api = {
            "program": program if program is not None else currentProgram,  # noqa: F821
            "toAddr": toAddr,  # noqa: F821
            "getFunctionAt": getFunctionAt,  # noqa: F821
            "createLabel": createLabel,  # noqa: F821
            "setPlateComment": setPlateComment,  # noqa: F821
            "setEOLComment": setEOLComment,  # noqa: F821
            "createBookmark": createBookmark,  # noqa: F821
            "SourceType": SourceType,
            "FunctionSignatureParser": FunctionSignatureParser,
            "ApplyFunctionSignatureCmd": ApplyFunctionSignatureCmd,
        }

    prog = api["program"]
    my_sha = _current_sha256(prog)
    source_user = api["SourceType"].USER_DEFINED
    sig_parser = None
    stats = {"names": 0, "comments": 0, "prototypes": 0, "bookmarks": 0, "skipped": 0}

    with open(path, "r") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                stats["skipped"] += 1
                continue
            if "format" in rec and "kind" not in rec:
                continue

            sha = str(rec.get("sha256") or "").lower()
            if not ignore_sha and my_sha and sha and sha != my_sha:
                stats["skipped"] += 1
                continue

            kind = rec.get("kind")
            ea = _parse_addr(rec.get("address"))
            if ea is None:
                stats["skipped"] += 1
                continue
            addr = api["toAddr"](ea)

            if kind == "name":
                name = rec.get("name") or ""
                if name:
                    fn = api["getFunctionAt"](addr)
                    if fn is not None:
                        fn.setName(name, source_user)
                    else:
                        api["createLabel"](addr, name, True, source_user)
                    stats["names"] += 1
            elif kind == "comment":
                text = rec.get("text") or ""
                scope = rec.get("scope") or "line"
                if scope == "function":
                    api["setPlateComment"](addr, text)
                else:
                    api["setEOLComment"](addr, text)
                stats["comments"] += 1
            elif kind == "prototype":
                decl = rec.get("decl") or ""
                if decl and api.get("FunctionSignatureParser") is not None:
                    if sig_parser is None:
                        sig_parser = api["FunctionSignatureParser"](prog.getDataTypeManager(), None)
                    sig = sig_parser.parse(None, decl)
                    api["ApplyFunctionSignatureCmd"](addr, sig, source_user).applyTo(prog)
                    stats["prototypes"] += 1
            elif kind == "bookmark":
                note = rec.get("note") or ""
                api["createBookmark"](addr, "Kire", note)
                stats["bookmarks"] += 1
            else:
                stats["skipped"] += 1

    return stats


def export_jsonl(path, program=None, api=None):
    """Export user-defined names, comments, prototypes, and bookmarks from Ghidra as `kire-annotations-v1` JSONL."""
    if api is None:
        from ghidra.program.model.symbol import SourceType
        from ghidra.program.model.listing import CodeUnit

        api = {
            "program": program if program is not None else currentProgram,  # noqa: F821
            "SourceType": SourceType,
            "CodeUnit": CodeUnit,
        }

    prog = api["program"]
    sha = _current_sha256(prog)
    source_user = api["SourceType"].USER_DEFINED
    records = [{"format": "kire-annotations-v1", "source": "ghidra"}]
    stats = {"names": 0, "comments": 0, "prototypes": 0, "bookmarks": 0}

    # User-defined symbols (functions and labels).
    symtab = prog.getSymbolTable()
    for sym in symtab.getAllSymbols(True):
        if sym.getSource() != source_user:
            continue
        ea = sym.getAddress().getOffset()
        records.append({
            "kind": "name",
            "sha256": sha,
            "address": "0x%x" % ea,
            "name": sym.getName(),
        })
        stats["names"] += 1

    # Function comments and signatures.
    fm = prog.getFunctionManager()
    for fn in fm.getFunctions(True):
        ea = fn.getEntryPoint().getOffset()
        cmt = fn.getComment()
        if cmt:
            records.append({
                "kind": "comment",
                "sha256": sha,
                "address": "0x%x" % ea,
                "scope": "function",
                "text": cmt,
            })
            stats["comments"] += 1
        if fn.getSignatureSource() == source_user:
            records.append({
                "kind": "prototype",
                "sha256": sha,
                "address": "0x%x" % ea,
                "decl": fn.getPrototypeString(False, False),
            })
            stats["prototypes"] += 1

    # EOL comments on instructions/data.
    listing = prog.getListing()
    eol_type = api["CodeUnit"].EOL_COMMENT
    for cu in listing.getCodeUnits(True):
        cmt = cu.getComment(eol_type)
        if cmt:
            records.append({
                "kind": "comment",
                "sha256": sha,
                "address": "0x%x" % cu.getMinAddress().getOffset(),
                "scope": "line",
                "text": cmt,
            })
            stats["comments"] += 1

    # Bookmarks.
    bm_mgr = prog.getBookmarkManager()
    for bm in bm_mgr.getBookmarksIterator():
        records.append({
            "kind": "bookmark",
            "sha256": sha,
            "address": "0x%x" % bm.getAddress().getOffset(),
            "note": bm.getComment() or "",
        })
        stats["bookmarks"] += 1

    with open(path, "w") as f:
        for rec in records:
            f.write(json.dumps(rec, sort_keys=True) + "\n")

    return stats


def _main():
    choice = askChoice("Kire Annotation Sync", "Choose action:", ["Import JSONL", "Export JSONL"], "Import JSONL")  # noqa: F821
    if choice == "Import JSONL":
        f = askFile("Select Kire annotations JSONL", "Import")  # noqa: F821
        st = import_jsonl(f.getAbsolutePath())
        print("[kire_ghidra] imported:", st)
    elif choice == "Export JSONL":
        f = askFile("Save Kire annotations JSONL", "Export")  # noqa: F821
        st = export_jsonl(f.getAbsolutePath())
        print("[kire_ghidra] exported:", st)


if __name__ == "__main__":
    _main()
