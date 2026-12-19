#!/usr/bin/env python3
"""
judge.py - compare compiled functions with the original binary, and keep count of attempts.

    python tools/judge.py                          every object file in Results
    python tools/judge.py ui/button.cpp            the objects built from one source file (any variants too)
    python tools/judge.py Results/ui.button.obj    one object file
    python tools/judge.py ui/button.cpp --attempt "moved the null test before the loop"
                                                   ...and record one attempt for every function that does not match
    python tools/judge.py --selftest               prove the checker rejects a changed byte and a wrong address

Options: --binary NAME (when a folder belongs to no binary in decomp.json), --report FILE, -v (show unverified
references), --project FOLDER.

Each function with a known address (map file, export, or an address in its placeholder name) gets:
    MATCH      bytes and every reference target identical to the original
    WRONGREF   bytes identical but a call, import or data reference points somewhere else - a real bug
    DIFF       bytes differ: first differing offset, and how many bytes have no counterpart
    (no address)  not judged: add it to the map file (tools/mapsuggest.py suggests entries)

--attempt appends to Notes/attempts.csv (date, binary, function, status, size, differing bytes, note). A function
with attempt_budget attempts (decomp.json, default 2) that still does not match is reported as "budget spent": stop,
note what was tried, and move on (CLAUDE.template.md, "Attempt budget").
"""
import argparse, csv, datetime, glob, os, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dt_config, dt_coff as CO, dt_compare as C


def objects_for(p, target):
    t = target.replace("\\", "/")
    if t.lower().endswith(".obj"):
        return [target if os.path.isabs(target) else p.path(t)]
    folder, stem = dt_config.parse_source_arg(p, t)
    exact = p.object_path(folder, stem)
    found = [exact] if os.path.isfile(exact) else []
    found += sorted(x for x in glob.glob(p.object_path(folder, "Var*_" + stem)) if x not in found)
    if not found:
        sys.exit(f"{target}: no object file ({exact}) - build it first")
    return found


def folder_of_object(p, path):
    """the Src folder an object was built from, read back through object_pattern"""
    base = os.path.basename(path)
    pat = p.cfg["object_pattern"]
    pre = pat.split("{folder}")[0]
    rest = base[len(pre):] if base.startswith(pre) else base
    sep = pat.split("{folder}")[1].split("{stem}")[0] if "{stem}" in pat else "."
    return rest.split(sep, 1)[0] if sep else rest


class Judge:
    def __init__(self, p, binary_override=None):
        self.p, self.override, self.cache = p, binary_override, {}

    def context(self, binary):
        if binary not in self.cache:
            pe = CO.PE(self.p.binary_path(binary))
            entries = CO.read_map(self.p.map_path(binary), pe.base)
            extra = self.p.notes_file(f"{binary}.symbols.map")         # known addresses of code we have not written
            entries += CO.read_map(extra, pe.base)
            self.cache[binary] = (pe, CO.Resolver(pe, entries))
        return self.cache[binary]

    def run(self, objpath):
        folder = folder_of_object(self.p, objpath)
        binary = self.override or self.p.binary_of_folder(folder)
        if not binary:
            return folder, None, [("?", None, dict(status="NOBINARY"))]
        pe, res = self.context(binary)
        obj = CO.Obj(objpath)
        rows = []
        for k, (sec, val, name) in enumerate(obj.funcs):
            va = res.address(name)
            if va is None:
                rows.append((name, None, dict(status="NOADDR")))
                continue
            rows.append((name, va, C.compare_function(obj, k, pe, va, res)))
        return folder, binary, rows


def attempts_file(p):
    return p.notes_file("attempts.csv")


def attempt_counts(p):
    n = {}
    try:
        with open(attempts_file(p), newline="", encoding="utf-8") as f:
            for r in csv.DictReader(f):
                key = (r.get("binary", ""), r.get("function", ""))
                n[key] = n.get(key, 0) + 1
    except OSError:
        pass
    return n


def record_attempts(p, rows, note):
    path = attempts_file(p)
    new = not os.path.isfile(path)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    today = datetime.date.today().isoformat()
    with open(path, "a", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        if new:
            w.writerow(["date", "binary", "function", "status", "size", "ndiff", "note"])
        for binary, name, r in rows:
            w.writerow([today, binary, name, r["status"], r.get("size", ""), r.get("ndiff", ""), note])


def selftest(p, j):
    """one matching function per binary: a flipped byte and a wrong call target must both be rejected"""
    fallback = None
    for objpath in sorted(glob.glob(os.path.join(p.results, "*.obj"))):
        folder, binary, rows = j.run(objpath)
        if not binary:
            continue
        pe, res = j.context(binary)
        obj = CO.Obj(objpath)
        for k, (sec, val, name) in enumerate(obj.funcs):
            va = res.address(name)
            if va is None or C.compare_function(obj, k, pe, va, res)["status"] != "MATCH":
                continue
            calls = [x for x in obj.func_relocs(k) if x[2] == CO.REL32 and not x[1].startswith("__imp_")
                     and res.address(x[1]) is not None]
            if not calls:
                fallback = fallback or (obj, k, pe, va, res, name)
                continue
            flip = C.flip_test(obj, k, pe, va, res)
            sym = calls[0][1]
            bad = CO.Resolver(pe, [(sym, res.address(sym) + 16)] + res.patterns)
            wrong = C.compare_function(obj, k, pe, va, bad)["status"] == "WRONGREF"
            print(f"selftest {CO.pretty(name)} @ {va:#x}: changed byte {'rejected' if flip else 'ACCEPTED'}, "
                  f"wrong call target {'rejected' if wrong else 'ACCEPTED'}")
            return flip and wrong
    if fallback:
        obj, k, pe, va, res, name = fallback
        flip = C.flip_test(obj, k, pe, va, res)
        print(f"selftest {CO.pretty(name)} @ {va:#x}: changed byte {'rejected' if flip else 'ACCEPTED'} "
              f"(no matching function with a known call yet, so the wrong-target test was skipped)")
        return flip
    print("selftest: no matching function found to test with - match one function first")
    return True


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("targets", nargs="*")
    ap.add_argument("--binary")
    ap.add_argument("--attempt", metavar="NOTE")
    ap.add_argument("--report")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("-v", action="store_true")
    p = dt_config.Project()
    a = ap.parse_args()
    j = Judge(p, a.binary)
    if a.selftest:
        sys.exit(0 if selftest(p, j) else 1)
    objs = []
    for t in a.targets or [os.path.join(p.results, "*.obj")]:
        objs += sorted(glob.glob(t)) if "*" in t else objects_for(p, t)
    counts = attempt_counts(p)
    lines, tally, failing = [], {}, []
    for o in objs:
        folder, binary, rows = j.run(o)
        lines.append(f"== {os.path.basename(o)}  ({binary or 'no binary: set folders in decomp.json or --binary'})")
        for name, va, r in rows:
            st = r["status"]
            tally[st] = tally.get(st, 0) + 1
            if st == "NOADDR":
                if a.v: lines.append(f"   (no address)  {CO.pretty(name)}")
                continue
            if st == "NOBINARY":
                continue
            info = ""
            if st == "DIFF":
                info = f"first difference at +{r['first']:#x}, {r['ndiff']} of {r['size']} bytes differ"
            elif st == "WRONGREF":
                info = "; ".join(r["bad"][:3])
            if r.get("unverified"):
                info += f"  [{len(r['unverified'])} unverified reference(s)]"
                if a.v:
                    info += " " + ", ".join(f"{CO.pretty(s)}->{t:#x}" for s, t in r["unverified"][:6])
            if st != "MATCH":
                failing.append((binary, name, r))
                n = counts.get((binary, name), 0) + (1 if a.attempt else 0)
                if n >= p.budget:
                    info += f"  ** budget spent ({n} attempts): file it and move on"
            lines.append(f"   {st:8} {va:#010x} {r['size']:5}  {CO.pretty(name)}  {info}".rstrip())
    judged = sum(v for k, v in tally.items() if k not in ("NOADDR", "NOBINARY"))
    lines.append(f"\njudged {judged}: " + ", ".join(f"{k} {v}" for k, v in sorted(tally.items()) if k != "NOADDR")
                 + f"  (no address: {tally.get('NOADDR', 0)})")
    text = "\n".join(lines)
    print(text)
    if a.report:
        with open(a.report, "w", encoding="utf-8") as f:
            f.write(text + "\n")
    if a.attempt and failing:
        record_attempts(p, failing, a.attempt)
        print(f"recorded {len(failing)} attempt(s) in {attempts_file(p)}")


if __name__ == "__main__":
    main()
