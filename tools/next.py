#!/usr/bin/env python3
"""
next.py - which functions to write next: the cheapest unwritten functions of a binary, with a source-file hint.

    python tools/next.py                         top 30 over all binaries
    python tools/next.py --binary game --top 50
    python tools/next.py --folder ui             only functions whose closest written neighbours are in Src/ui
    python tools/next.py --max-size 200 --min-size 16 --json out.json

Reads Ghidra's export (decomp.json ghidra_pattern), the map files, Notes/verified_functions.csv (written by the
anti-cheat) and Notes/attempts.csv. A function is "written" when one of our objects defines it (its address resolves);
functions whose attempt budget is spent are left out. Cost = size/16 + 2 per callee not matched yet (an unmatched
callee is usually unknown code you would have to understand first) + 1 when Ghidra has no name for it.

File hint: code in a binary is laid out in the order the linker got the object files, so the written functions just
before and after an address usually come from the same source file - that is where the function probably belongs.
"""
import argparse, bisect, csv, glob, json, os, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dt_config, dt_coff as CO, dt_ghidra as GH


NEAR = 0x4000          # a written function further away than this says little about where a function belongs


def written_and_named(p, binary, pe, res):
    """addresses our objects define (for this binary) -> decorated name"""
    import judge
    out = {}
    for o in glob.glob(os.path.join(p.results, "*.obj")):
        if p.binary_of_folder(judge.folder_of_object(p, o)) != binary:
            continue
        try:
            obj = CO.Obj(o)
        except Exception:
            continue
        for _, _, name in obj.funcs:
            va = res.address(name)
            if va is not None:
                out.setdefault(va, name)
    return out


def verified(p, binary):
    """-> {va: (status, source)} from the last anti-cheat run"""
    out = {}
    try:
        with open(p.notes_file("verified_functions.csv"), newline="", encoding="utf-8") as f:
            for r in csv.DictReader(f):
                if r.get("kind") == binary:
                    va = int(r["va"], 16)
                    if r["status"] == "MATCH" or va not in out:
                        out[va] = (r["status"], r.get("source", ""))
    except (OSError, ValueError, KeyError):
        pass
    return out


def spent(p, res):
    n = {}
    try:
        with open(p.notes_file("attempts.csv"), newline="", encoding="utf-8") as f:
            for r in csv.DictReader(f):
                va = res.address(r.get("function", ""))
                if va is not None:
                    n[va] = n.get(va, 0) + 1
    except OSError:
        pass
    return {va for va, k in n.items() if k >= p.budget}


def targets(p, binary, a):
    pe = CO.PE(p.binary_path(binary))
    res = CO.Resolver(pe, CO.read_map(p.map_path(binary), pe.base) +
                      CO.read_map(p.notes_file(f"{binary}.symbols.map"), pe.base))
    gpath = p.ghidra_path(binary)
    by_va = GH.index(gpath)
    if not by_va:
        print(f"{binary}: no Ghidra export at {os.path.relpath(gpath, p.root)} - run tools/ghidra/export_decompiled.bat",
              file=sys.stderr)
        return []
    done = written_and_named(p, binary, pe, res)
    ver = verified(p, binary)
    matched = {va for va, (st, _) in ver.items() if st == "MATCH"}
    stop = spent(p, res)
    sources = sorted((va, src) for va, (st, src) in ver.items() if src)
    keys = [s[0] for s in sources]
    out = []
    text = None
    for va, (first, last, gname, size) in by_va.items():
        if va in done or va in stop or size < a.min_size or (a.max_size and size > a.max_size):
            continue
        if GH.is_fragment(gname):
            continue
        if text is None:
            with open(gpath, encoding="latin1") as f:
                text = f.read().split("\n")
        body = "\n".join(text[first - 1:last])
        calls = GH.callees(body, by_va, va)
        todo = [c for c in calls if c not in matched]
        cost = size / 16 + 2 * len(todo) + (1 if gname.startswith("FUN_") else 0)
        i = bisect.bisect_left(keys, va)
        near = [sources[j] for j in (i - 1, i) if 0 <= j < len(sources) and abs(sources[j][0] - va) < NEAR]
        hint = ""
        if near:
            files = sorted(set(s for _, s in near))
            hint = files[0] if len(files) == 1 else " / ".join(files)
        if a.folder and not any(f"/{a.folder.lower()}/" in "/" + s.lower() for _, s in near):
            continue
        out.append(dict(key=f"{binary} {va:#x}", binary=binary, va=va, size=size, name=gname, cost=round(cost, 1),
                        callees=len(calls), callees_todo=len(todo), file=hint))
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--binary"); ap.add_argument("--folder")
    ap.add_argument("--top", type=int, default=30)
    ap.add_argument("--min-size", type=int, default=8); ap.add_argument("--max-size", type=int)
    ap.add_argument("--json", metavar="FILE", help="also write the list as JSON (tools/localai/preread.py reads it)")
    p = dt_config.Project()
    a = ap.parse_args()
    if a.folder and not a.binary:
        a.binary = p.binary_of_folder(a.folder)
    bins = [a.binary] if a.binary else p.binaries()
    allt = []
    for b in bins:
        allt += targets(p, b, a)
    allt.sort(key=lambda t: (t["cost"], t["va"]))
    allt = allt[:a.top]
    print(f"{'cost':>6}  {'address':<18} {'size':>5}  {'callees':>8}  name  [file hint]")
    for t in allt:
        print(f"{t['cost']:6.1f}  {t['key']:<18} {t['size']:5}  {t['callees_todo']:>3}/{t['callees']:<4}  {t['name']}"
              + (f"  [{t['file']}]" if t["file"] else ""))
    if not allt:
        print("nothing left with these filters")
    if a.json:
        with open(a.json, "w", encoding="utf-8") as f:
            json.dump(allt, f, indent=1)


if __name__ == "__main__":
    main()
