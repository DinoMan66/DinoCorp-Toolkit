#!/usr/bin/env python3
"""
mapsuggest.py - addresses for references that could not be checked yet, taken from functions that already match.

A matched function can still have "unverified references": a call or a global whose address is in no map, so
judge.py and the anti-cheat cannot check that ours points to the same place as the original. The matched functions
themselves show where the original points. This tool compares every function of a build (the same comparison as
judge.py), takes the original's target for each unknown reference in the functions that MATCH, and proposes map
entries.

    python tools/mapsuggest.py                     report: Notes/map_suggestions.md
    python tools/mapsuggest.py --results DIR       another build folder (default: decomp.json "results")
    python tools/mapsuggest.py --binary game       only this binary
    python tools/mapsuggest.py --write             also add the CONFIRMED entries to Notes/<binary>.symbols.map

Confirmed = at least two different matched functions reference the symbol and all of them point to the same
address. Only then is an entry evidence: from then on every other use of the symbol is checked against it. A single
reference proves nothing (its own check would pass by construction), and a symbol seen at several addresses is a
set of copies (templates, inline statics); both are listed for a look, never written. Because a map entry also
applies to every longer symbol that contains it, a confirmed name that is part of another symbol (a short C name
such as _draw next to _draw_frame) is listed but not written either.

Notes/<binary>.symbols.map holds addresses of things we reference but have not written; judge.py, next.py and the
anti-cheat read it next to Notes/<binary>.map. This tool never writes Src/, Results/ or the anti-cheat's reports.
"""
import argparse, collections, glob, os, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dt_config, dt_coff as CO, dt_compare as C


def collect(p, j, resdir, only_binary=None):
    """-> seen {binary: {symbol: {target: {user va}}}}, number of matched functions, objects read, every symbol name"""
    import judge
    seen = collections.defaultdict(lambda: collections.defaultdict(lambda: collections.defaultdict(set)))
    matched = nobj = 0
    names = set()
    for objpath in sorted(glob.glob(os.path.join(resdir, "*.obj"))):
        base = os.path.basename(objpath)
        folder = judge.folder_of_object(p, objpath)
        if folder.lower() == "zzperm" or base.lower().startswith(("var", "zzperm")) or ".var" in base.lower():
            continue                                   # permuter scratch builds and experiment variants
        binary = p.binary_of_folder(folder)
        if not binary or (only_binary and binary.lower() != only_binary.lower()):
            continue
        pe, res = j.context(binary)
        try:
            obj = CO.Obj(objpath)
        except Exception as ex:
            print(f"  {base}: cannot read ({ex})", file=sys.stderr)
            continue
        nobj += 1
        names.update(n for n, *_ in obj.syms.values())
        for k, (_, _, name) in enumerate(obj.funcs):
            va = res.address(name)
            if va is None:
                continue
            r = C.compare_function(obj, k, pe, va, res)
            if r["status"] != "MATCH":
                continue
            matched += 1
            for sym, target in r["unverified"]:
                if pe.in_image(target):
                    seen[binary][sym][target].add(va)
    return seen, matched, nobj, names


def clashes(sym, names):
    """map entries also match any longer symbol that CONTAINS them (dt_coff.Resolver), so a short C name such as
    _draw would also give _draw_frame its address: such entries are listed, never written"""
    return sorted(n for n in names if n != sym and sym in n)[:3]


def classify(seen, names):
    confirmed, single, several, unsafe = [], [], [], []
    for binary in sorted(seen):
        for sym, targets in sorted(seen[binary].items()):
            if len(targets) > 1:
                several.append((binary, sym, targets))
                continue
            (target, users), = targets.items()
            if len(users) < 2:
                single.append((binary, sym, target, users))
            elif clashes(sym, names):
                unsafe.append((binary, sym, target, users))
            else:
                confirmed.append((binary, sym, target, users))
    return confirmed, single, several, unsafe


def where(users, n=4):
    u = sorted(users)
    return ", ".join(f"{v:#x}" for v in u[:n]) + (" ..." if len(u) > n else "")


def report(p, path, matched, nobj, confirmed, single, several, unsafe, names):
    L = ["# Map suggestions", "",
         f"Made by tools/mapsuggest.py from {matched} matched functions in {nobj} object files. Do not edit; re-run it.",
         "An entry is CONFIRMED when two or more matched functions reference the symbol and all point to the same",
         "address; only those may go into a map (`--write` adds them to Notes/<binary>.symbols.map).", "",
         f"## Confirmed ({len(confirmed)})", ""]
    if confirmed:
        L += ["| Binary | Entry | Name | Referenced by |", "|---|---|---|---|"]
        L += [f"| {b} | `{s} = {t:#x}` | {CO.pretty(s)} | {len(u)}: {where(u)} |" for b, s, t, u in confirmed]
    if unsafe:
        L += ["", f"## Confirmed, but the name is part of a longer symbol ({len(unsafe)}) - not written", "",
              "A map entry also applies to every symbol that contains it. Add these by hand only with a more specific",
              "name (for example the full decorated C++ name), or rename the longer symbol.", "",
              "| Binary | Entry | Also contained in | Referenced by |", "|---|---|---|---|"]
        L += [f"| {b} | `{s} = {t:#x}` | {', '.join(clashes(s, names))} | {len(u)}: {where(u)} |" for b, s, t, u in unsafe]
    L += ["", f"## One reference only ({len(single)}) - not evidence on its own", ""]
    if single:
        L += ["| Binary | Entry | Name | Referenced by |", "|---|---|---|---|"]
        L += [f"| {b} | `{s} = {t:#x}` | {CO.pretty(s)} | {where(u)} |" for b, s, t, u in single[:300]]
        if len(single) > 300:
            L.append(f"\n({len(single) - 300} more not listed)")
    L += ["", f"## Several addresses ({len(several)}) - copies (templates, inline statics), never a map entry", ""]
    for b, s, ts in several[:100]:
        L.append(f"- {b} `{s}`: " + ", ".join(f"{t:#x} ({len(u)})" for t, u in sorted(ts.items())))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(L) + "\n")


def write_confirmed(p, confirmed):
    per = collections.defaultdict(list)
    for b, s, t, u in confirmed:
        per[b].append((s, t))
    for binary, entries in sorted(per.items()):
        path = p.notes_file(f"{binary}.symbols.map")
        pe = CO.PE(p.binary_path(binary))
        known = {k for k, _ in CO.read_map(path, pe.base)} | {k for k, _ in CO.read_map(p.map_path(binary), pe.base)}
        new = [f"{s} = {t:#x}" for s, t in entries if s not in known]
        if not new:
            continue
        existing = ""
        if os.path.exists(path):
            with open(path, encoding="utf-8", errors="replace") as f:
                existing = f.read()
        with open(path, "a", encoding="utf-8", newline="\n") as f:
            if existing and not existing.endswith("\n"):
                f.write("\n")
            f.write("# ---- mapsuggest.py: each confirmed by two or more matched functions\n" + "\n".join(new) + "\n")
        print(f"  {len(new)} entries added to {os.path.relpath(path, p.root)}")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    ap.add_argument("--results", help="build folder with the .obj files (default: decomp.json results)")
    ap.add_argument("--binary", help="only this binary")
    ap.add_argument("--write", action="store_true", help="add the confirmed entries to Notes/<binary>.symbols.map")
    p = dt_config.Project()
    a = ap.parse_args()
    import judge
    j = judge.Judge(p)
    resdir = os.path.abspath(a.results) if a.results else p.results
    seen, matched, nobj, names = collect(p, j, resdir, a.binary)
    confirmed, single, several, unsafe = classify(seen, names)
    out = p.notes_file("map_suggestions.md")
    report(p, out, matched, nobj, confirmed, single, several, unsafe, names)
    print(f"{matched} matched functions in {nobj} objects; {len(confirmed)} confirmed entries"
          + (f" ({len(unsafe)} more held back: part of a longer symbol)" if unsafe else "") + f", {len(single)} single "
          f"references, {len(several)} symbols at several addresses -> {os.path.relpath(out, p.root)}")
    if a.write:
        write_confirmed(p, confirmed)


if __name__ == "__main__":
    main()
