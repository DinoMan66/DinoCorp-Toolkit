#!/usr/bin/env python3
"""
preread.py - the local model reads the next functions before the agent does, and leaves short digests.

    py tools\\localai\\preread.py                    the 15 cheapest targets of tools\\next.py of 64 bytes or more
    py tools\\localai\\preread.py --top 25 --folder ui    (next.py's filters: --binary, --folder, --max-size, --min-size)
    py tools\\localai\\preread.py --collect          merge the digests that have arrived into PREREAD.md
    py tools\\localai\\preread.py --va 0x401a20 game:0x402b00 game:UIButton::create
                                                   digests of these functions -> tools\\localai\\out\\pre_<id>.md
    py tools\\localai\\preread.py --evidence 0x401a20 ...
                                                   NAMING EVIDENCE for placeholder-named functions: each caller's use
                                                   of it, its strings and callees, at most two name candidates with
                                                   the lines behind them -> tools\\localai\\out\\ev_<id>.md

A function is an address (`0x401a20`), or `<binary>:<address or Ghidra name>` when decomp.json has several binaries.
start_local_ai.bat runs the first form, and watch_ai.py runs it again for a folder whenever a session queues a build
there, so starting the local model is enough. A session without a shell asks for the other forms by writing
tools\\queue\\preread_<id>.txt with the options on one line (for example `--evidence 0x401a20 0x4d3de0`).

For every target this queues one question for watch_ai.py (tools\\queue\\ask_pre_<id>.json) naming the lines of
Ghidra's C to read: the function itself, up to 4 functions it calls, and the call sites in up to 2 callers (8 for
evidence). The question asks for a digest: what the function does, the fields and parameters it reads and writes,
what its callees seem to do, the strings it uses. A function Ghidra did not export gets its disassembly instead.
The answers arrive in tools\\localai\\out\\pre_<id>.md; tools\\localai\\out\\PREREAD.md lists the targets in order with
their digests (refresh it with --collect).

A digest is a HINT from a small model about Ghidra's output, which is itself a guess: it saves reading, it is not
evidence. Names, types and layouts still come from the binary (CLAUDE.md, "Local model"). Standard library only.
"""
import argparse, json, os, re, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.dirname(HERE)
ROOT = os.path.dirname(TOOLS)            # watch_ai.py reads file paths relative to this folder
QUEUE = os.path.join(TOOLS, "queue")
OUT = os.path.join(HERE, "out")
PLAN = os.path.join(OUT, "PREREAD.md")
LIST = os.path.join(OUT, "next.json")

sys.path.insert(0, TOOLS)
import dt_config, dt_coff as CO, dt_ghidra as GH, dt_dis as D

MAX_LINES = 220          # per included function: enough for its shape, not a whole giant caller
TARGET_LINES = 600       # the target itself
DIS_BYTES = 512          # most machine code given for a function Ghidra did not export

QUESTION = ("This is Ghidra's decompilation of one function (the TARGET, first) and of functions it calls or that "
            "call it. Write a digest of the TARGET for someone who will rewrite it in C or C++: 1) what it does, in "
            "two or three sentences; 2) the fields it reads and writes, as offset -> read/write -> what it seems to "
            "hold, for `this` / param_1 and any other pointer parameter; 3) each call it makes and what the callee "
            "seems to do (one line each); 4) every string or constant that hints at a name, quoted exactly; 5) loops, "
            "switches and early returns. Say 'unknown' instead of guessing names.")

EVIDENCE_Q = ("This is Ghidra's decompilation of one function (the TARGET, first), the functions it calls, and the "
              "places that call it. Collect EVIDENCE for the TARGET's real name; do not invent: 1) what it does in one "
              "sentence; 2) every string it or its callers use near the call, quoted exactly with its line; 3) what each "
              "caller does with it (passes what, uses the result how), one line per caller with the line number; 4) at "
              "most two name candidates, each followed by the exact lines that support it, or 'no evidence' if nothing "
              "in the text points to a name. A candidate without a supporting line is not allowed.")


def rel(path):
    return os.path.relpath(path, ROOT).replace("\\", "/")


def spec(path, first, last, limit=MAX_LINES):
    return f"{rel(path)}:{first}-{min(last, first + limit - 1)}"


def ident_of(t, evidence=False):
    return ("ev_" if evidence else "pre_") + re.sub(r"[^\w.-]+", "_", t["key"])[:60]


def disassembly(p, t, by_va, ident):
    """write the target's disassembly to tools/localai/out/<ident>.dis.txt -> its path for the question, or None"""
    try:
        pe = CO.PE(p.binary_path(t["binary"]))
        later = [va for va in by_va if va > t["va"]]
        n = min(DIS_BYTES, (min(later) - t["va"]) if later else DIS_BYTES)
        code = pe.read(t["va"], n)
        ins = D.disasm(code, t["va"])
    except Exception:
        return None
    while ins and ins[-1][2].startswith(("int3", "nop")):
        ins.pop()                             # alignment padding after the function
    if not ins:
        return None
    path = os.path.join(OUT, ident + ".dis.txt")
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(f"; {t['key']} {t.get('name') or ''} - machine code, {n} bytes from the start "
                f"(may run past the end of the function)\n")
        f.write("\n".join(f"{a:08x}  {txt}" for a, _, txt in ins) + "\n")
    return rel(path)


def build_question(p, t, evidence=False):
    """-> the ask json for one target, or None when there is neither Ghidra C nor machine code for it"""
    ncallers, ctx = (8, 20) if evidence else (2, 12)
    path = p.ghidra_path(t["binary"])
    by_va = GH.index(path)
    ident = ident_of(t, evidence)
    question = EVIDENCE_Q if evidence else QUESTION
    if t["va"] not in by_va:
        dis = disassembly(p, t, by_va, ident)
        if not dis:
            return None
        return {"id": ident, "question": f"TARGET: {t.get('name') or 'the function'} at {t['key']} (x86 machine code; "
                "Ghidra has no C for it). " + question, "files": [dis], "max_words": 320 if evidence else 260}
    first, last, gname, _ = by_va[t["va"]]
    with open(path, encoding="latin1") as f:
        lines = f.read().split("\n")
    body = "\n".join(lines[first - 1:last])
    files = [spec(path, first, last, TARGET_LINES)]
    for c in GH.callees(body, by_va, t["va"])[:4]:
        f, l, _, _ = by_va[c]
        files.append(spec(path, f, l, 80))
    # callers: the lines around a call of the target, in other functions
    short = gname if gname.startswith("FUN_") else gname.split("::")[-1]
    pat = re.compile(r"\b" + re.escape(short) + r"\s*\(")
    starts = sorted((v[0], v[1], k) for k, v in by_va.items())
    owners = set()
    k = 0
    for n, ln in enumerate(lines, 1):
        if first <= n <= last or ln.startswith("//") or not pat.search(ln):
            continue
        while k + 1 < len(starts) and starts[k + 1][0] <= n:
            k += 1
        owner = starts[k] if starts and starts[k][0] <= n <= starts[k][1] else None
        if owner and owner[2] not in owners:
            owners.add(owner[2])
            files.append(f"{rel(path)}:{max(owner[0], n - ctx)}-{min(owner[1], n + ctx)}")
            if len(owners) == ncallers:
                break
    if evidence and not owners:
        question += " (No direct caller was found: it is probably called through a vtable or a function pointer.)"
    return {"id": ident, "question": f"TARGET: {gname} at {t['key']}. " + question, "files": files,
            "max_words": 320 if evidence else 260}


def make_target(p, tok):
    """'0x401a20', 'game:0x401a20' or 'game:Class::method' -> a target entry like next.py's"""
    binary, what = None, tok
    m = re.match(r"^([^:]+):(?!:)(.+)$", tok)
    if m and m.group(1).lower() in (b.lower() for b in p.binaries()):
        binary, what = m.group(1), m.group(2)
    if binary is None:
        if len(p.binaries()) != 1:
            sys.exit(f"{tok}: say which binary, e.g. {p.binaries()[0]}:{tok} (decomp.json has {', '.join(p.binaries())})")
        binary = p.binaries()[0]
    binary = next(b for b in p.binaries() if b.lower() == binary.lower())
    by_va = GH.index(p.ghidra_path(binary))
    if re.match(r"^(0x)?[0-9a-fA-F]{5,16}$", what):
        va = int(what, 16)
    else:
        hits = [v for v, e in by_va.items() if e[2] == what or e[2].endswith("::" + what)]
        if len(hits) != 1:
            sys.exit(f"{tok}: {'no' if not hits else len(hits)} functions of that name in Ghidra's export - give the address")
        va = hits[0]
    g = by_va.get(va)
    return {"key": f"{binary} {va:#x}", "binary": binary, "va": va, "size": g[3] if g else None,
            "name": g[2] if g else ""}


def has_answer(ident):
    """a real answer exists (a failed request leaves a marker, not a digest)"""
    path = os.path.join(OUT, ident + ".md")
    if not os.path.exists(path):
        return False
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return not f.read(200).startswith("<!-- local model: request failed")
    except OSError:
        return False


def queue(q):
    with open(os.path.join(QUEUE, f"ask_{q['id']}.json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump(q, f, indent=1)


def collect(targets):
    out = ["# Pre-read targets", "",
           f"Written {time.strftime('%Y-%m-%d %H:%M')} by tools/localai/preread.py from tools/next.py. Digests are hints "
           "from the local model about Ghidra's output - check anything you use against the binary.", ""]
    have = 0
    for i, t in enumerate(targets, 1):
        ident = ident_of(t)
        out.append(f"## {i}. {t['name']}  ({t['key']}, {t['size']} bytes, cost {t.get('cost', 0)})")
        if t.get("file"):
            out.append(f"Probable file: {t['file']}")
        if has_answer(ident):
            have += 1
            with open(os.path.join(OUT, ident + ".md"), encoding="utf-8", errors="replace") as f:
                text = f.read()
            out += ["", re.sub(r"^<!--.*?-->\n", "", text, flags=re.S).strip(), ""]
        else:
            out += ["", f"(digest not here yet: tools/localai/out/{ident}.md)", ""]
    with open(PLAN, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(out) + "\n")
    print(f"{rel(PLAN)}: {len(targets)} targets, {have} digests")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    ap.add_argument("--top", type=int, default=15)
    ap.add_argument("--binary")
    ap.add_argument("--folder")
    ap.add_argument("--max-size", type=int)
    ap.add_argument("--min-size", type=int, default=64,
                    help="smaller functions are cheaper to read directly than through a digest (default 64 bytes)")
    ap.add_argument("--collect", action="store_true", help="only merge the digests that have arrived into PREREAD.md")
    ap.add_argument("--force", action="store_true", help="ask again even when a digest exists")
    ap.add_argument("--va", nargs="+", metavar="FUNC", help="digests of these functions instead of next.py's list")
    ap.add_argument("--evidence", nargs="+", metavar="FUNC", help="naming evidence for these placeholder-named functions")
    a = ap.parse_args()
    p = dt_config.Project(ROOT)
    os.makedirs(OUT, exist_ok=True)
    os.makedirs(QUEUE, exist_ok=True)

    if a.va or a.evidence:
        ev = bool(a.evidence)
        done, missing = [], 0
        for tok in (a.evidence or a.va):
            t = make_target(p, tok)
            q = build_question(p, t, evidence=ev)
            if q is None:
                missing += 1
                print(f"  {tok}: neither Ghidra's C nor machine code for it")
                continue
            if has_answer(q["id"]) and not a.force:
                done.append(q["id"] + " (already there)")
                continue
            queue(q)
            done.append(q["id"])
        print(f"{len(done)} questions -> tools/localai/out/<id>.md: " + ", ".join(done)
              + (f"; {missing} not found" if missing else ""))
        return

    if a.collect:
        if not os.path.exists(LIST):
            sys.exit("no target list yet - run preread.py without --collect first")
        with open(LIST, encoding="utf-8") as f:
            return collect(json.load(f))

    cmd = [sys.executable, os.path.join(TOOLS, "next.py"), "--project", ROOT, "--top", str(a.top),
           "--min-size", str(a.min_size), "--json", LIST]
    for opt in ("binary", "folder", "max_size"):
        if getattr(a, opt):
            cmd += ["--" + opt.replace("_", "-"), str(getattr(a, opt))]
    if os.path.exists(LIST):
        os.remove(LIST)                       # never collect a stale list when next.py fails
    print("choosing targets (tools/next.py) ...", flush=True)
    r = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
    if r.returncode or not os.path.exists(LIST):
        sys.exit("next.py failed:\n" + r.stdout[-2000:] + r.stderr[-2000:])
    with open(LIST, encoding="utf-8") as f:
        targets = json.load(f)
    queued = skipped = missing = 0
    for t in targets:
        q = build_question(p, t)
        if q is None:
            missing += 1
        elif has_answer(q["id"]) and not a.force:
            skipped += 1
        else:
            queue(q)
            queued += 1
    print(f"{queued} questions queued for the local model, {skipped} already have a digest, {missing} not found")
    collect(targets)


if __name__ == "__main__":
    main()
