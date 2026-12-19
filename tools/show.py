#!/usr/bin/env python3
"""
show.py - look at one function of the original, or compare ours with it instruction by instruction.

    python tools/show.py game 0x401a20             Ghidra's C and the original's disassembly
    python tools/show.py game Class::method        the same, found by Ghidra's name (up to 4 matches are shown)
    python tools/show.py --c-only game 0x401a20    only Ghidra's C
    python tools/show.py --diff ui/button.cpp UIButton::create
                                                   our object's function next to the original's, '!' on lines
                                                   that differ (relocated fields are shown as ????????)

The binary is a name from decomp.json "binaries". Ghidra's C is a guess about the original, not evidence: names,
types and layouts come from the binary.
"""
import argparse, os, re, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dt_config, dt_coff as CO, dt_compare as C, dt_ghidra as GH, dt_dis as D


def find(by_va, what):
    try:
        return [int(what, 16)] if re.match(r"^(0x)?[0-9a-fA-F]{5,16}$", what) else []
    except ValueError:
        return []


def by_name(by_va, what):
    w = what.lower()
    exact = [va for va, v in by_va.items() if v[2].lower() == w or v[2].lower().endswith("::" + w)]
    return exact or [va for va, v in by_va.items() if w in v[2].lower()]


def show_original(p, binary, what, c_only, n_dis):
    pe = CO.PE(p.binary_path(binary))
    gpath = p.ghidra_path(binary)
    by_va = GH.index(gpath)
    vas = find(by_va, what) or by_name(by_va, what)
    if not vas:
        res = CO.Resolver(pe, CO.read_map(p.map_path(binary), pe.base))
        va = res.address(what)
        if va is None:
            near = sorted({v[2] for v in by_va.values() if what.split("::")[-1].lower()[:6] in v[2].lower()})[:10]
            sys.exit(f"{what}: not found in {binary}" + (f" - similar names: {', '.join(near)}" if near else ""))
        vas = [va]
    if len(vas) > 4:
        print(f"{len(vas)} matches, showing 4: " + ", ".join(f"{v:#x} {by_va[v][2]}" for v in vas[:12]))
    for va in vas[:4]:
        g = by_va.get(va)
        print(f"===== {binary} {va:#x}  {g[2] if g else '(not in the Ghidra export)'}" + (f"  ({g[3]} bytes)" if g else ""))
        if g:
            print("\n".join(GH.lines(gpath, g[0], g[1])).rstrip())
        if not c_only:
            size = g[3] if g else n_dis
            print(f"----- disassembly ({D.which() or 'none'})")
            for a, b, t in D.disasm(pe.read(va, size), va):
                print(f"  {a:08x}  {b.hex(' '):<24} {t}")
        print()


def show_diff(p, src, func):
    import judge
    objs = judge.objects_for(p, src)
    obj = CO.Obj(objs[0])
    w = func.lower()
    ks = [k for k, (_, _, n) in enumerate(obj.funcs) if CO.pretty(n).lower() == w or n.lower() == w]
    ks = ks or [k for k, (_, _, n) in enumerate(obj.funcs) if w in CO.pretty(n).lower()]
    if not ks:
        sys.exit(f"{func}: not in {os.path.basename(objs[0])} (has: " + ", ".join(CO.pretty(n) for _, _, n in obj.funcs[:20]) + ")")
    k = ks[0]
    name = obj.funcs[k][2]
    folder = judge.folder_of_object(p, objs[0])
    binary = p.binary_of_folder(folder)
    pe, res = judge.Judge(p).context(binary)
    va = res.address(name)
    if va is None:
        sys.exit(f"{CO.pretty(name)}: no address yet - add `{name} = 0x...` to {os.path.relpath(p.map_path(binary), p.root)}")
    sec, s, e = obj.func_range(k)
    ours = C.trim_padding(obj.sections[sec]["raw"][s:e])
    masked = set()
    for off, *_ in obj.func_relocs(k):
        masked.update(range(off, off + 4))
    r = C.compare_function(obj, k, pe, va, res)
    print(f"{CO.pretty(name)}  {binary} {va:#x}  -> {r['status']}"
          + (f" (first difference at +{r['first']:#x}, {r['ndiff']} of {r['size']} bytes)" if r["status"] == "DIFF" else "")
          + ("; " + "; ".join(r["bad"][:3]) if r["bad"] else ""))
    mine = D.disasm(bytes(0 if i in masked else x for i, x in enumerate(ours)), 0)
    theirs = D.disasm(pe.read(va, len(ours) + 32), 0)
    width = 44
    print(f"  {'ours':<{width + 8}}original")
    for i in range(max(len(mine), len(theirs))):
        a = mine[i] if i < len(mine) else None
        b = theirs[i] if i < len(theirs) else None
        if a is None and b and b[0] >= len(ours):
            break
        ta = ""
        if a:
            t = a[2]
            if any(x in masked for x in range(a[0], a[0] + len(a[1]))):
                t = re.sub(r"0x0\b|\b0\b", "????????", t) if re.search(r"0x0\b|\b0\b", t) else t + "  ; reloc"
            ta = f"{a[0]:4x}  {t}"
        tb = f"{b[0]:4x}  {b[2]}" if b else ""
        same = a and b and a[0] == b[0] and all(x in masked or (a[0] + j < len(ours) and ours[a[0] + j] == b[1][j])
                                                 for j, x in enumerate(range(a[0], a[0] + len(a[1]))) if j < len(b[1])) \
            and len(a[1]) == len(b[1])
        print(f"{' ' if same else '!'} {ta:<{width + 6}}{tb}")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("args", nargs="+")
    ap.add_argument("--diff", action="store_true")
    ap.add_argument("--c-only", action="store_true")
    ap.add_argument("--bytes", type=int, default=256, help="how much to disassemble when Ghidra has no size")
    p = dt_config.Project()
    a = ap.parse_args()
    if a.diff:
        if len(a.args) != 2: sys.exit("usage: show.py --diff <folder>/<file>.cpp <function>")
        show_diff(p, *a.args)
    else:
        if len(a.args) == 1 and len(p.binaries()) == 1:
            a.args = [p.binaries()[0]] + a.args
        if len(a.args) != 2: sys.exit("usage: show.py <binary> <address or name>")
        show_original(p, a.args[0], a.args[1], a.c_only, a.bytes)


if __name__ == "__main__":
    main()
