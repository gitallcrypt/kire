"""Bidirectional IDA Pro <-> Kire annotation sync (`kire-annotations-v1` JSONL).

Usage inside IDA Pro (File -> Script file...):
  - Prompts to either Import a Kire `.jsonl` file into the current IDB, or
    Export names, comments, prototypes, and bookmarks from the current IDB
    to a `kire-annotations-v1` `.jsonl` file that Kire can import via
    `sync_annotations` / `POST /api/annotations/import`.

Programmatic usage (from IDA Python console or tests):
  import kire_ida
  kire_ida.import_jsonl("annotations.jsonl")
  kire_ida.export_jsonl("from_ida.jsonl")
"""

from __future__ import annotations

import json
from typing import Optional


def _parse_addr(val) -> Optional[int]:
    if isinstance(val, int):
        return val
    if isinstance(val, str):
        s = val.strip()
        try:
            return int(s, 16) if s.lower().startswith("0x") else int(s, 10)
        except ValueError:
            return None
    return None


def _current_sha256() -> str:
    import ida_nalt

    raw = ida_nalt.retrieve_input_file_sha256()
    if isinstance(raw, (bytes, bytearray)):
        return raw.hex().lower()
    return str(raw or "").lower()


def import_jsonl(path: str, ignore_sha: bool = False) -> dict:
    """Apply a `kire-annotations-v1` JSONL file to the open IDA database."""
    import idc

    my_sha = _current_sha256()
    stats = {"names": 0, "comments": 0, "prototypes": 0, "bookmarks": 0, "skipped": 0}

    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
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

            if kind == "name":
                name = rec.get("name") or ""
                if name:
                    idc.set_name(ea, name, idc.SN_FORCE | idc.SN_NOWARN)
                    stats["names"] += 1
            elif kind == "comment":
                text = rec.get("text") or ""
                scope = rec.get("scope") or "line"
                if scope == "function":
                    idc.set_func_cmt(ea, text, 0)
                else:
                    idc.set_cmt(ea, text, 0)
                stats["comments"] += 1
            elif kind == "prototype":
                decl = rec.get("decl") or ""
                if decl:
                    idc.SetType(ea, decl)
                    stats["prototypes"] += 1
            elif kind == "bookmark":
                note = rec.get("note") or ""
                msg = f"[bookmark] {note}" if note else "[bookmark]"
                idc.set_cmt(ea, msg, 0)
                stats["bookmarks"] += 1
            else:
                stats["skipped"] += 1

    return stats


def export_jsonl(path: str) -> dict:
    """Export user names, comments, and prototypes from the open IDA DB as `kire-annotations-v1` JSONL."""
    import ida_funcs
    import ida_name
    import idautils
    import idc

    sha = _current_sha256()
    records = [{"format": "kire-annotations-v1", "source": "ida"}]
    stats = {"names": 0, "comments": 0, "prototypes": 0}

    # Named functions & labels (skip default auto-generated sub_/loc_ names).
    for ea, name in idautils.Names():
        if not name or ida_name.is_dummy_name(ea, name):
            continue
        records.append({
            "kind": "name",
            "sha256": sha,
            "address": f"0x{ea:x}",
            "name": name,
        })
        stats["names"] += 1

    # Function comments and prototypes.
    for ea in idautils.Functions():
        fcmt = idc.get_func_cmt(ea, 0) or idc.get_func_cmt(ea, 1)
        if fcmt:
            records.append({
                "kind": "comment",
                "sha256": sha,
                "address": f"0x{ea:x}",
                "scope": "function",
                "text": fcmt,
            })
            stats["comments"] += 1
        t = idc.get_type(ea)
        if t:
            records.append({
                "kind": "prototype",
                "sha256": sha,
                "address": f"0x{ea:x}",
                "decl": t,
            })
            stats["prototypes"] += 1
        fn = ida_funcs.get_func(ea)
        if fn is not None:
            for head in idautils.Heads(fn.start_ea, fn.end_ea):
                cmt = idc.get_cmt(head, 0)
                if cmt:
                    records.append({
                        "kind": "comment",
                        "sha256": sha,
                        "address": f"0x{head:x}",
                        "scope": "line",
                        "text": cmt,
                    })
                    stats["comments"] += 1

    with open(path, "w", encoding="utf-8", newline="\n") as f:
        for rec in records:
            f.write(json.dumps(rec, sort_keys=True) + "\n")

    return stats


def _main() -> None:
    import ida_kernwin

    choice = ida_kernwin.ask_buttons("Import", "Export", "Cancel", 1, "Kire Annotation Sync (`kire-annotations-v1` JSONL)")
    if choice == 1:
        p = ida_kernwin.ask_file(False, "*.jsonl", "Select Kire annotations JSONL to import")
        if p:
            st = import_jsonl(p)
            print("[kire_ida] imported:", st)
    elif choice == 0:
        p = ida_kernwin.ask_file(True, "*.jsonl", "Save Kire annotations JSONL")
        if p:
            st = export_jsonl(p)
            print("[kire_ida] exported:", st)


if __name__ == "__main__":
    _main()
