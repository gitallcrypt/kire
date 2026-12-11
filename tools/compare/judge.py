#!/usr/bin/env python3
"""Readability by a judge: blind pairwise preference between the tools'
decompiled code for a sample of functions, against the source, as
DecompileBench does (an LLM judge over criteria; Elo ratings from the
pairwise verdicts). Reported beside score.py's measures, never alone.

    python3 judge.py prepare --cmp DIR [--progs a,b] [--copies stripped,normal]
                             [--per-prog 30] [--seed 1]
    python3 judge.py run     --cmp DIR [--model M] [--limit N]
    python3 judge.py elo     --cmp DIR

prepare: for each program and copy, functions every tool decompiled
(score.py's DIR/work must be there: its projects and Kire's dumps)
whose source is 5-150 lines and whose C is at most 300 lines in each
tool; a sample of them, each with its three pairs in a random order and
random sides. Writes DIR/judge/pairs.jsonl (the prompt of each: the
source, then "A" and "B" with the tools' names hidden and their comments
taken out).

run: asks a model through the Anthropic API (ANTHROPIC_API_KEY) for each
pair not judged yet; appends to DIR/judge/verdicts.jsonl. Any other judge
can fill that file instead: one line per pair, {"id": ..., "verdict":
{"overall": "A"|"B"|"tie", <criterion>: ...}}.

elo: Bradley-Terry ratings on the Elo scale (1000 the mean) per copy,
overall and per criterion, with a 95% interval by bootstrap over
functions; and how often each tool wins its pairs. Writes
DIR/judge/elo.json and a table.
"""
import argparse
import glob
import json
import math
import os
import random
import re
import subprocess
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
import score  # noqa: E402  (its layouts: copies_of, load_dump)

TOOLS = ("kire", "ida", "ghidra")
# DecompileBench's sort of criteria: what makes decompiled code readable
# against the source it came from.
CRITERIA = {
    "control_flow": "control flow: loops, conditions and switches shaped as the source's, few gotos",
    "names": "names of variables, parameters and fields that say what they hold",
    "types": "types and signatures: right types, few casts, structs and pointers as such",
    "literals": "constants, strings and characters written as the source would",
    "expressions": "expressions and idioms: natural C, no machine artefacts (flag helpers, register halves)",
    "meaning": "how easily the source's meaning can be recovered from it",
}
PROMPT = """You are judging two decompilers' output for the same machine-code function.
Below is the function's original source, then the two decompiled versions, A and B
(the order is random and says nothing). Judge which one a reverse engineer would
find closer to the source and easier to understand, on each criterion:

{criteria}

Answer with one JSON object and nothing else:
{{{keys}, "overall": "A" | "B" | "tie"}}

Original source:
```c
{source}
```

Decompiled A:
```c
{a}
```

Decompiled B:
```c
{b}
```
"""


def clean(c):
    """The C a tool printed without what names the tool: comments, IDA's
    and Ghidra's banners, blank runs."""
    c = re.sub(r"/\*.*?\*/", "", c or "", flags=re.S)
    c = re.sub(r"//[^\n]*", "", c)
    c = re.sub(r"\n\s*\n(\s*\n)+", "\n\n", c)
    return c.strip("\n")


def sources(rso, db, name):
    """Each function's own source lines from check-decompiler
    (KIRE_CHECK_SOURCE): address -> {name, file, first, source}."""
    r = subprocess.run([rso, "db", db, "check-decompiler", name, "--json"], capture_output=True, text=True,
                       env=dict(os.environ, KIRE_CHECK_SOURCE="1"))
    out = {}
    for line in r.stderr.splitlines():
        if line.startswith("KIRE_SOURCE\t"):
            # (A line another thread's message cut: that function left out.)
            try:
                o = json.loads(line.split("\t", 1)[1])
            except ValueError:
                continue
            out[o["address"]] = o
    return out


def prepare(a):
    bins = os.path.join(a.cmp, "bins")
    work = os.path.join(a.cmp, "work")
    progs = a.progs.split(",") if a.progs else sorted(
        {os.path.basename(p)[:-len(".debug")] for p in glob.glob(os.path.join(bins, "*.debug"))}
        | {os.path.basename(os.path.dirname(os.path.dirname(p))) for p in glob.glob(os.path.join(bins, "*", "debug", "*.exe"))})
    rnd = random.Random(a.seed)
    out_dir = os.path.join(a.cmp, "judge")
    os.makedirs(out_dir, exist_ok=True)
    pairs = []
    for prog in progs:
        cps = score.copies_of(bins, prog)
        dbg = os.path.join(work, "db", f"{cps['debug'][1]}.db")
        if not os.path.exists(dbg):
            print(f"{prog}: no project in {work} (run score.py first)", file=sys.stderr)
            continue
        src = sources(a.rso, dbg, os.path.basename(cps["debug"][0]))
        for s_ in src.values():
            # (From the function's own first line: the lines before it
            # taken to catch the signature can end the one before.)
            ls = s_["source"].split("\n")
            while ls and re.fullmatch(r"\s*\}?\s*", ls[0]):
                ls.pop(0)
            s_["source"] = "\n".join(ls)
        src = {x: s for x, s in src.items() if 5 <= s["source"].count("\n") + 1 <= 150}
        for cv in a.copies.split(","):
            if cv not in cps:
                continue
            stem = cps[cv][1]
            code = {}
            for tool in a.tools.split(","):
                dump = (os.path.join(work, f"{stem}.kire.jsonl") if tool == "kire"
                        else os.path.join(a.cmp, tool, f"{stem}.{tool}.jsonl"))
                if not os.path.exists(dump):
                    print(f"{prog} {cv}: no {tool} dump", file=sys.stderr)
                    code = None
                    break
                meta, funcs, _, _ = score.load_dump(dump)
                base = meta.get("imagebase") or 0
                starts = {f["start"]: f for f in funcs if f.get("c")}
                delta = max((0, base), key=lambda d: sum(1 for x in starts if x - d in src))
                code[tool] = {x - delta: clean(f["c"]) for x, f in starts.items() if x - delta in src}
            if not code:
                continue
            ts_all = a.tools.split(",")
            common = [x for x in sorted(src) if all(x in code[t] and code[t][x].count("\n") < 300 for t in ts_all)]
            pick = rnd.sample(common, min(a.per_prog, len(common)))
            for x in pick:
                ts = list(ts_all)
                for i in range(len(ts)):
                    for j in range(i + 1, len(ts)):
                        p, q = (ts[i], ts[j]) if rnd.random() < 0.5 else (ts[j], ts[i])
                        pid = f"{prog}/{cv}/{x:x}/{p}-{q}"
                        prompt = PROMPT.format(
                            criteria="\n".join(f"- {k}: {v}" for k, v in CRITERIA.items()),
                            keys=", ".join(f'"{k}": "A" | "B" | "tie"' for k in CRITERIA),
                            source=src[x]["source"], a=code[p][x], b=code[q][x])
                        pairs.append({"id": pid, "prog": prog, "copy": cv, "address": x, "function": src[x]["name"],
                                      "a": p, "b": q, "prompt": prompt})
            print(f"{prog} {cv}: {len(pick)} of {len(common)} functions every tool decompiled", file=sys.stderr)
    rnd.shuffle(pairs)
    with open(os.path.join(out_dir, "pairs.jsonl"), "w", encoding="utf-8") as w:
        for p in pairs:
            w.write(json.dumps(p, ensure_ascii=False) + "\n")
    print(f"{len(pairs)} pairs in {out_dir}/pairs.jsonl", file=sys.stderr)


def ask(model, prompt, key):
    body = json.dumps({"model": model, "max_tokens": 300, "temperature": 0,
                       "messages": [{"role": "user", "content": prompt}]}).encode()
    req = urllib.request.Request("https://api.anthropic.com/v1/messages", data=body, headers={
        "x-api-key": key, "anthropic-version": "2023-06-01", "content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=120) as r:
        v = json.load(r)
    text = "".join(b.get("text", "") for b in v.get("content", []))
    m = re.search(r"\{.*\}", text, re.S)
    return json.loads(m.group(0)) if m else None


def run(a):
    key = os.environ.get("ANTHROPIC_API_KEY")
    if not key:
        sys.exit("ANTHROPIC_API_KEY is not set (or fill judge/verdicts.jsonl another way: see the doc)")
    d = os.path.join(a.cmp, "judge")
    vpath = os.path.join(d, "verdicts.jsonl")
    done = set()
    if os.path.exists(vpath):
        done = {json.loads(l)["id"] for l in open(vpath, encoding="utf-8") if l.strip()}
    pairs = [json.loads(l) for l in open(os.path.join(d, "pairs.jsonl"), encoding="utf-8")]
    todo = [p for p in pairs if p["id"] not in done][: a.limit or None]
    with open(vpath, "a", encoding="utf-8") as w:
        for k, p in enumerate(todo):
            for attempt in range(4):
                try:
                    v = ask(a.model, p["prompt"], key)
                    break
                except Exception as e:  # (rate limits, timeouts: again, later)
                    v = None
                    time.sleep(5 * (attempt + 1))
            if v and v.get("overall") in ("A", "B", "tie"):
                w.write(json.dumps({"id": p["id"], "model": a.model, "verdict": v}) + "\n")
                w.flush()
            print(f"{k + 1}/{len(todo)} {p['id']}: {v and v.get('overall')}", file=sys.stderr)


def bradley_terry(games, players):
    """Ratings (Elo scale, mean 1000) from [(winner, loser, weight)], ties
    as half a win each way."""
    w = {p: 1.0 for p in players}
    wins = {p: 0.0 for p in players}
    n = {}
    for x, y, g in games:
        wins[x] += g
        n[(x, y)] = n.get((x, y), 0) + g
        n[(y, x)] = n.get((y, x), 0) + g
    for _ in range(200):
        new = {}
        for p in players:
            den = sum(n.get((p, q), 0) / (w[p] + w[q]) for q in players if q != p)
            new[p] = (wins[p] + 0.1) / den if den else w[p]
        g = math.exp(sum(math.log(v) for v in new.values()) / len(new))
        w = {p: v / g for p, v in new.items()}
    return {p: 1000 + 400 * math.log10(w[p]) for p in players}


def elo(a):
    d = os.path.join(a.cmp, "judge")
    pairs = {json.loads(l)["id"]: json.loads(l) for l in open(os.path.join(d, "pairs.jsonl"), encoding="utf-8")}
    verdicts = [json.loads(l) for l in open(os.path.join(d, "verdicts.jsonl"), encoding="utf-8") if l.strip()]
    report = {}
    by_copy = {}
    for v in verdicts:
        p = pairs.get(v["id"])
        if p:
            by_copy.setdefault(p["copy"], []).append((p, v["verdict"]))
    rnd = random.Random(1)
    for cv, items in sorted(by_copy.items()):
        report[cv] = {"pairs": len(items), "functions": len({(p["prog"], p["address"]) for p, _ in items})}
        for crit in ["overall"] + list(CRITERIA):
            def games(sel):
                out = []
                for p, v in sel:
                    r = v.get(crit)
                    if r == "A":
                        out.append((p["a"], p["b"], 1.0))
                    elif r == "B":
                        out.append((p["b"], p["a"], 1.0))
                    elif r == "tie":
                        out += [(p["a"], p["b"], 0.5), (p["b"], p["a"], 0.5)]
                return out
            g = games(items)
            if not g:
                continue
            players = sorted({t for p, _ in items for t in (p["a"], p["b"])})
            rating = bradley_terry(g, players)
            # (Bootstrap over functions: a function's pairs go together.)
            fns = sorted({(p["prog"], p["address"]) for p, _ in items})
            by_fn = {}
            for it in items:
                by_fn.setdefault((it[0]["prog"], it[0]["address"]), []).append(it)
            boots = {t: [] for t in players}
            for _ in range(200):
                sel = [it for f in (rnd.choice(fns) for _ in fns) for it in by_fn[f]]
                r = bradley_terry(games(sel), players)
                for t in players:
                    boots[t].append(r[t])
            won = {t: sum(x for w_, l_, x in g if w_ == t) / max(1, sum(x for w_, l_, x in g if t in (w_, l_)))
                   for t in players}
            report[cv][crit] = {t: {"elo": round(rating[t]), "low": round(sorted(boots[t])[5]),
                                    "high": round(sorted(boots[t])[194]), "won": round(won[t], 3)} for t in players}
    json.dump(report, open(os.path.join(d, "elo.json"), "w"), indent=1)
    for cv, r in report.items():
        print(f"\n{cv} ({r['functions']} functions, {r['pairs']} pairs)")
        players = sorted(r["overall"]) if "overall" in r else []
        print(f"  {'criterion':<14}" + "".join(f"{t:>22}" for t in players))
        for crit in ["overall"] + list(CRITERIA):
            if crit in r:
                print(f"  {crit:<14}" + "".join(
                    f"{r[crit][t]['elo']:>8} [{r[crit][t]['low']}-{r[crit][t]['high']}] {100 * r[crit][t]['won']:3.0f}%"
                    for t in players))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for c in ("prepare", "run", "elo"):
        s = sub.add_parser(c)
        s.add_argument("--cmp", required=True)
        if c == "prepare":
            s.add_argument("--progs", default="")
            s.add_argument("--copies", default="stripped,normal")
            s.add_argument("--per-prog", type=int, default=30)
            s.add_argument("--seed", type=int, default=1)
            s.add_argument("--rso", default=os.path.join(ROOT, "target", "release", "kire"))
            s.add_argument("--tools", default=",".join(TOOLS))
        if c == "run":
            s.add_argument("--model", default="claude-sonnet-5-5")
            s.add_argument("--limit", type=int, default=0)
    a = ap.parse_args()
    {"prepare": prepare, "run": run, "elo": elo}[a.cmd](a)


if __name__ == "__main__":
    main()
