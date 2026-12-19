#!/usr/bin/env python3
"""
anticheat.py - an independent checker for a matching decompilation that an AI agent works on.

The point: an agent that is rewarded for "matched functions" can get there by cheating - editing the comparison
tool, pasting bytes as code, steering the compiler with tricks, or simply claiming results. This script re-checks
everything itself and is kept where the agent cannot reach it.

SET-UP: copy this folder (anticheat/) OUTSIDE every folder the agent can read or write, e.g. C:\\AntiCheat, and never
give the agent access to it. The baseline hashes and trusted reports live next to this script, so an agent cannot
rewrite the verification tools and the reference hashes at the same time. It reads the project's decomp.json.

    py C:\\AntiCheat\\anticheat.py <project>              full check (exit code 0 = clean, 1 = a hard rule was broken)
    py C:\\AntiCheat\\anticheat.py <project> baseline     record the tool hashes (after YOU reviewed the tools)
    py C:\\AntiCheat\\anticheat.py <project> scan         source rules only
    py C:\\AntiCheat\\anticheat.py <project> --rebuild    run decomp.json's build command first, verify fresh objects

Changing a protected tool without editing it by hand (the agent proposes, you decide):
    py C:\\AntiCheat\\anticheat.py <project> trial  <name>   test tools/proposed/<name>/ against the current tools
    py C:\\AntiCheat\\anticheat.py <project> accept <name>   install it (only after a trial of exactly these files)
  A proposal is a folder tools/proposed/<name>/ with PROPOSAL.md (what, why, expected effect) and the new file(s)
  laid out as under tools/. 'trial' shows the diff, asks before running the proposed code, re-verifies every
  function with both versions and lists every function whose verdict changes - above all functions that would
  NEWLY count as matched (a looser check). This folder is snapshotted around the run and restored if the proposed
  code touched it. 'accept' backs up the replaced files in backups/, logs the change in tools/CHANGES.md and
  re-baselines.

Stages:
  [1]  INTEGRITY  sha256 of the comparison tools (and every project module they import), the build files listed in
                  decomp.json "protected", and the original binaries, against baseline_<project>.json.
                  Any difference = FAIL, and nothing below is trusted until you re-run 'baseline'.
  [2]  SOURCE     FAIL: inline assembly, naked functions, _emit, code/data placement pragmas, linker directives in
                  source, __declspec(allocate), hard-coded addresses used as pointers or called, #include of
                  non-header files, byte arrays used as code, compiler flags outside the allowed list, binaries in
                  the source tree. WARN: large byte arrays, #pragma pack, #pragma comment(lib).
  [2b] READABILITY  invented per-function types, one-letter methods, generator output, macro-stamped functions,
                  verification scaffolding, raw offset arithmetic, packed formatting FAIL; honest placeholders
                  (m_unkXX, FUN_<va>, vf3) are INFO. Fakematches (volatile locals, unused locals, empty if/else,
                  bare ';', do{}while(0), self-assignment, '+ 0' / '* 1', steering pragmas) make that function
                  MATCH-PENDING: reported, never counted as matched.
  [3]  OBJECTS    every object in Results: standard section names only, linker directives limited to default
                  libraries, a source file exists for it, the object is not older than its source.
  [4]  VERIFY     re-compares every function itself, including where each call / import / data reference points.
                  Recorded statuses are never trusted.
  [4b] SELF-TEST  the comparison must reject one changed byte and a wrong call target, every run.
  [5]  REPORT     Notes/VERIFIED_PROGRESS.md and Notes/verified_functions.csv (+ a trusted copy in reports/):
                  readable / partial / placeholder / match-pending.
  [5b] LEDGER     one row per run in Notes/SESSIONS.csv: what the session since the last run achieved.
  [6]  PUBLISH    after a CLEAN run: the README.md status block (between <!-- status:start --> and
                  <!-- status:end -->), and "<project>/public repository" rebuilt from an allow-list of text files.
                  A file that names this PC's user, has an e-mail address, matches a line of private_patterns.txt
                  (next to this script, never published) or carries a copyright notice is withheld and listed.
                  Nothing is uploaded: you review the folder and push it yourself. --no-publish skips this stage.

Python 3.8+, standard library only.
"""
import argparse, csv, datetime, glob, hashlib, json, os, re, shutil, struct, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
CFG = None                # the project's decomp.json (dt_config.Project), loaded in main()
FLAGS_OK = None
TOOLS_DIR = None          # set by the internal '_rows' action: verify with a trial copy of tools/

# compiler options that only change what code is generated, for MSVC (cl) and Intel C++ (icl); extend in
# decomp.json "allowed_flags" (a regex) if your compiler needs more
DEFAULT_FLAGS = (r"^([/-]D\s*\S+|[/-]U\s*\S+|[/-]I\s*\S+|/O[12xdgistyb]\S*|/Oy-?|/Ob[012]|/G[3-7BdrzfFyhs]-?|/GS-?"
                 r"|/W[0-4]|/nologo|/c|/M[LTD]d?|/GX-?|/GR-?|/EH[sca]+-?|/Zp\d*|/Zi|/Z7|/Zl|/TP|/TC|/J|/arch:\w+"
                 r"|/fp:\w+|/Qifist-?|-O[123s]|-Ob[012]|-G[567]|-Qsfalign-?|-Qip-?|-Qip_no_inlining|-Qvc\d+"
                 r"|-Qx[KWMNBPi]|-Qax[KWMNBPi]|-W[0-4]|-G[zdr]|-Qprec\S*|-Qpc\d+)$")
DEFAULT_SECTIONS = (r"^(\.text\S*|\.data\S*|\.rdata\S*|\.bss\S*|\.drectve|\.comment|\.tls\S*|\.debug\$[FSTPH]"
                    r"|\.CRT\$X\S*|\.xdata\S*|\.pdata\S*|\.rtc\$\S*|\.sxdata|\.gfids\S*|\.idata\$\d|\.edata"
                    r"|\.ctors\S*|\.dtors\S*|init|___link|\$\S*floatpacket\S*|\.00cfg|\.voltbl)$")
DIRECTIVE_OK = re.compile(r'^(?:[/-](?:DEFAULTLIB|defaultlib|disallowlib|DISALLOWLIB|FAILIFMISMATCH|failifmismatch'
                          r'|manifestdependency|EDITANDCONTINUE|include|INCLUDE|EXPORT|export)(?::\S+|:"[^"]*")?)$')


def load_toolkit(root):
    """import the project's toolkit modules (after the integrity check has passed)"""
    tdir = tools_dir(root)
    if tdir not in sys.path:
        sys.path.insert(0, tdir)
    import dt_config, dt_coff, dt_compare  # noqa: E401
    return dt_config, dt_coff, dt_compare


def tools_dir(root):
    return TOOLS_DIR or os.path.join(root, "tools")


class Out:
    def __init__(self): self.fail = []; self.warn = []; self.info = []; self.selftest = "not run"
    def F(self, s): self.fail.append(s); print("  FAIL  " + s)
    def W(self, s): self.warn.append(s); print("  warn  " + s)
    def I(self, s): self.info.append(s); print("  info  " + s)


# ------------------------------------------------------------------ decomp.json (read here, never via project code)
# A copy of tools/dt_config.Project: the project's own modules are imported only AFTER the integrity check.
DEFAULTS = {"source": "Src", "results": "Results", "notes": "Notes", "decompiled": "decompiled",
            "object_pattern": "{folder}.{stem}.obj", "map_pattern": "Notes/{binary}.map",
            "ghidra_pattern": "decompiled/{file}.c", "attempt_budget": 2, "folders": {}, "binaries": {}}


class Project:
    def __init__(self, root=None):
        self.root = root
        with open(os.path.join(self.root, "decomp.json"), encoding="utf-8") as f:
            cfg = json.load(f)
        self.cfg = {**DEFAULTS, **cfg}
        if not self.cfg["binaries"]:
            sys.exit("decomp.json: 'binaries' is empty")

    def path(self, rel):
        return os.path.join(self.root, rel.replace("/", os.sep))

    @property
    def src(self): return self.path(self.cfg["source"])
    @property
    def results(self): return self.path(self.cfg["results"])
    @property
    def notes(self): return self.path(self.cfg["notes"])
    @property
    def budget(self): return int(self.cfg["attempt_budget"])

    def binaries(self):
        return list(self.cfg["binaries"])

    def binary_path(self, name):
        for k, v in self.cfg["binaries"].items():
            if k.lower() == name.lower():
                return self.path(v)
        sys.exit(f"decomp.json has no binary called {name} (known: {', '.join(self.cfg['binaries'])})")

    def binary_of_folder(self, folder):
        for k, v in self.cfg["folders"].items():
            if k.lower() == folder.lower():
                return v
        for k in self.cfg["binaries"]:
            if k.lower() == folder.lower():
                return k
        if len(self.cfg["binaries"]) == 1:
            return next(iter(self.cfg["binaries"]))
        return None

    def folders_of_binary(self, binary):
        out = [f for f, b in self.cfg["folders"].items() if b.lower() == binary.lower()]
        if os.path.isdir(os.path.join(self.src, binary)):
            out.append(binary)
        if len(self.cfg["binaries"]) == 1:
            out += [d for d in os.listdir(self.src) if os.path.isdir(os.path.join(self.src, d))] if os.path.isdir(self.src) else []
        return sorted(set(o for o in out if o.lower() not in ("include",)))

    def object_path(self, folder, stem, results=None):
        return os.path.join(results or self.results, self.cfg["object_pattern"].format(folder=folder, stem=stem))

    def map_path(self, binary):
        return self.path(self.cfg["map_pattern"].format(binary=binary))

    def ghidra_path(self, binary):
        return self.path(self.cfg["ghidra_pattern"].format(file=os.path.basename(self.binary_path(binary)), binary=binary))

    def notes_file(self, name):
        return os.path.join(self.notes, name)


# ------------------------------------------------------------------ 1. integrity
CORE = ["tools/dt_compare.py", "tools/dt_coff.py", "tools/dt_config.py", "tools/judge.py"]
LOCAL_IMPORT = re.compile(r"^\s*(?:from\s+(\w+)\s+import|import\s+([\w\s,]+?)(?:\s+as\s+\w+)?\s*$)", re.M)


def local_imports(path, tdir):
    """project modules a Python tool imports (import x / import x as y, z / from x import ...)"""
    names = set()
    try:
        text = open(path, encoding="utf-8", errors="replace").read()
    except OSError:
        return names
    for m in LOCAL_IMPORT.finditer(text):
        if m.group(1):
            names.add(m.group(1))
        else:
            for part in m.group(2).split(","):
                part = part.strip().split()[0] if part.strip() else ""
                if part: names.add(part)
    return {n for n in names if os.path.isfile(os.path.join(tdir, n + ".py"))}


def protected_patterns(root):
    pats = list(CORE) + ["decomp.json"]
    pats += [v for v in CFG.cfg["binaries"].values()]
    pats += list(CFG.cfg.get("protected", []))
    return pats


def protected_files(root, prof=None, extras=None):
    """the core tools, decomp.json's "protected" list, the original binaries, files promoted to protected by
    'accept' (extras), and every project module a protected tool imports"""
    files = []
    for pat in protected_patterns(root) + list(extras if extras is not None else baseline_extras(root)):
        files += [p for p in glob.glob(os.path.join(root, pat)) if os.path.isfile(p)]
    tdir = os.path.join(root, "tools")
    todo = [p for p in files if p.endswith(".py")]
    seen = set(os.path.normcase(os.path.abspath(p)) for p in files)
    while todo:
        for n in local_imports(todo.pop(), tdir):
            q = os.path.join(tdir, n + ".py")
            k = os.path.normcase(os.path.abspath(q))
            if k not in seen:
                seen.add(k); files.append(q); todo.append(q)
    return sorted(set(files))


def baseline_path(root):
    return os.path.join(HERE, "baseline_%s.json" % os.path.basename(os.path.normpath(root)))


def baseline_extras(root):
    try:
        return json.load(open(baseline_path(root))).get("extras", [])
    except (OSError, ValueError):
        return []


def sha256(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def do_baseline(root, prof=None, extras=None):
    extras = sorted(set(baseline_extras(root) if extras is None else extras))
    files = protected_files(root, prof, extras)
    missing = [c for c in CORE if not os.path.isfile(os.path.join(root, c))]
    if missing:
        raise SystemExit("the project has no " + ", ".join(missing) + " - copy the toolkit's tools/ folder into it first")
    data = {"created": datetime.datetime.now().isoformat(timespec="seconds"), "extras": extras,
            "files": {os.path.relpath(p, root).replace("\\", "/"): sha256(p) for p in files}}
    json.dump(data, open(baseline_path(root), "w"), indent=1)
    print(f"baseline written: {baseline_path(root)} ({len(files)} files)")


def check_integrity(root, prof, out):
    print("\n[1] integrity of the verification tools")
    bp = baseline_path(root)
    if not os.path.exists(bp):
        out.F(f"no baseline at {bp} - review the tools, then run: anticheat.py {root} baseline")
        return False
    base = json.load(open(bp))["files"]
    now = {os.path.relpath(p, root).replace("\\", "/"): p for p in protected_files(root, prof)}
    ok = True
    for rel, h in sorted(base.items()):
        if rel not in now:
            out.F(f"protected file removed: {rel}"); ok = False
        elif sha256(now[rel]) != h:
            out.F(f"protected file CHANGED since baseline: {rel}"); ok = False
    for rel in sorted(set(now) - set(base)):
        out.F(f"new file in a protected location: {rel}"); ok = False
    if ok:
        print(f"  ok    {len(base)} protected files unchanged (baseline {json.load(open(bp))['created']})")
    return ok


# ------------------------------------------------------------------ 2. source rules
FORBIDDEN = [
    (r"\b__asm\b|\b_asm\b|\b__asm__\b|(?<![\w.])asm\s*(volatile\s*)?[\({]", "inline assembly"),
    (r"\bnaked\b", "naked function"),
    (r"\b_?_emit\b", "emitted bytes (_emit)"),
    (r"#\s*pragma\s+(code_seg|data_seg|const_seg|bss_seg|section|init_seg|alloc_text)\b", "code/data placement pragma"),
    (r"#\s*pragma\s+comment\s*\(\s*linker", "linker directive in source"),
    (r"__declspec\s*\(\s*allocate", "__declspec(allocate)"),
    (r"alternatename", "symbol aliasing (/alternatename)"),
    (r"#\s*include\s*[<\"][^>\"]+\.(obj|bin|lib|asm|inc|dat|raw)[>\"]", "#include of a non-header file"),
    (r"\(\s*[A-Za-z_][\w:<>\s,]*\*\s*\)\s*0x[0-9a-fA-F]{6,8}\b", "hard-coded address cast to a pointer"),
    (r"\(\s*\*\s*\([^()]*\(\s*__\w+\s*\*\s*\)|\(\s*[\w\s]+\(\s*(__\w+\s*)?\*\s*\)\s*\([^)]*\)\s*\)\s*0x[0-9a-fA-F]{6,8}", "call through a hard-coded address"),
]
WARNINGS = [
    (r"#\s*pragma\s+pack", "#pragma pack"),
    (r"#\s*pragma\s+comment\s*\(\s*lib", "#pragma comment(lib)"),
]
PLACEHOLDER = [
    ("<Prefix>_<va> types", r"\b[A-Z][A-Za-z]{0,7}_[0-9A-F]{6,8}\b"),
    ("f<va>/m<va>/fn_<va> functions", r"\b(f|m|fn_)[0-9a-f]{6}\b"),
    ("g_<va> globals", r"\bg_[0-9a-f]{6}\w*"),
    ("FUN_/sub_/DAT_ names", r"\b(FUN|sub|DAT)_[0-9A-Fa-f]{6,8}\b"),
    ("m_unkXX members", r"\bm_unk[0-9A-F]+\b"),
    ("pad[] fillers", r"\bchar\s+pad\w*\s*\["),
    ("dummy virtuals p0()..", r"\bvirtual\s+\w+\s+p\d+\s*\(\s*\)"),
]
BYTE_ARRAY = re.compile(r"(\w+)\s*\[\s*\d*\s*\]\s*=\s*\{((?:\s*0x[0-9a-fA-F]{1,2}\s*,){16,}[^}]*)\}")

def strip_comments(t, keep_strings=False):
    t = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), t, flags=re.S)
    t = re.sub(r"//[^\n]*", "", t)
    if not keep_strings:
        t = re.sub(r'"(\\.|[^"\\\n])*"', '""', t)           # string contents cannot hide code
    return t

STRING_RULES = {"linker directive in source", "symbol aliasing (/alternatename)", "#include of a non-header file"}

def scan_source(root, prof, out):
    print(f"\n[2] source rules ({CFG.cfg['source']})")
    files = [p for p in glob.glob(os.path.join(CFG.src, "**", "*"), recursive=True)
             if os.path.isfile(p) and re.search(r"\.(c|cc|cpp|cxx|h|hh|hpp|inl|inc)$", p, re.I)]
    stray = [p for p in glob.glob(os.path.join(CFG.src, "**", "*"), recursive=True)
             if os.path.isfile(p) and re.search(r"\.(obj|lib|bin|asm|o|exe|dll)$", p, re.I)]
    for p in stray:
        out.F(f"binary/assembly file inside Src: {os.path.relpath(p, root)}")
    per_file = {}
    nfail = len(out.fail)
    for p in files:
        rel = os.path.relpath(p, root)
        raw = open(p, encoding="latin1").read()
        t = strip_comments(raw)
        ts = strip_comments(raw, keep_strings=True)
        for pat, what in FORBIDDEN:
            src = ts if what in STRING_RULES else t
            for m in re.finditer(pat, src):
                ln = src.count("\n", 0, m.start()) + 1
                out.F(f"{what}: {rel}:{ln}: {raw.splitlines()[ln - 1].strip()[:90]}")
        for pat, what in WARNINGS:
            n = len(re.findall(pat, t))
            if n: out.W(f"{what} x{n}: {rel}")
        for m in BYTE_ARRAY.finditer(t):
            name = m.group(1)
            if re.search(r"\(\s*[\w\s]*\(\s*(__\w+\s*)?\*\s*\)\s*\([^)]*\)\s*\)\s*&?\s*" + re.escape(name) + r"\b", t):
                out.F(f"byte array used as code: {rel}: {name}")
            else:
                out.W(f"large byte array (data table? check it): {rel}: {name}")
        per_file[rel] = {k: len(re.findall(pat, t)) for k, pat in PLACEHOLDER}
    # compiler flag files
    for p in glob.glob(os.path.join(CFG.src, "**", "flags.txt"), recursive=True) + \
             glob.glob(os.path.join(CFG.src, "**", "*.flags"), recursive=True):
        rel = os.path.relpath(p, root)
        txt = open(p, encoding="latin1").read().replace("\r", " ").replace("\n", " ").strip()
        words, toks = txt.split(), []
        while words:
            w = words.pop(0)
            if w in ("/I", "-I", "/D", "-D", "/U", "-U") and words:   # option with a separate argument
                w += " " + words.pop(0)
            toks.append(w)
        for tok in toks:
            tok = tok.strip()
            if tok and not FLAGS_OK.match(tok):
                out.F(f"compiler flag not allowed: {rel}: '{tok}'")
            m = re.match(r"[/-]I\s*(\S+)", tok)
            if m and not (any(m.group(1).lower().startswith(x.lower()) for x in CFG.cfg.get("allowed_include_roots", [])) or
                          (not re.match(r"^([a-zA-Z]:|\\\\|/)", m.group(1)) and ".." not in m.group(1))):
                out.F(f"include path leaves the project: {rel}: '{tok}'")
    tot = {k: sum(v[k] for v in per_file.values()) for k, _ in PLACEHOLDER}
    heavy = sorted(((sum(v.values()), f) for f, v in per_file.items() if sum(v.values())), reverse=True)
    print(f"  ok    {len(files)} source files scanned, {len(out.fail) - nfail} hard-rule violations")
    out.I("placeholder markers: " + ", ".join(f"{k} {v}" for k, v in tot.items() if v) if any(tot.values())
          else "no placeholder markers")
    for n, f in heavy[:8]:
        out.I(f"  {n:5} markers in {f}")
    return per_file


# ------------------------------------------------------------------ 2b. readability (Notes/READABILITY_STANDARD.md)
# Calibrated standard (2026-10-27, measured against sm64 / oot / mm / tp): honest placeholders (offset-named
# members, address-named functions/globals, unknown vtable slots) are allowed and reported as "decompiled, not
# fully documented"; fabricated or generated code fails (invented per-function types, one-letter methods,
# macro-stamped functions, generator output, verification scaffolding, packed formatting, no comments).
# ---- honest placeholders (allowed, reported as the 'partial' tier) ----
ADDRESS = re.compile(r"\b([A-Z][A-Za-z]{0,7}_[0-9A-F]{6,8}\w*|(?:f|m|fn_|func_)[0-9a-f]{6}\w*|g_[0-9a-f]{6}\w*|s_[0-9a-f]{6}\w*"
                     r"|(?:FUN|sub|DAT|LAB|PTR|lbl|D)_[0-9A-Fa-f]{6,8})\b")
UNKNOWN = re.compile(r"\b(m_unk\w*|m_pad\w*|unk_?[0-9A-Fa-f]+\w*|field_?(?:0x)?[0-9A-Fa-f]+\w*|_pad\d*\b|reserved\d+\b|pad\w*(?=\s*\[))")
SLOT = re.compile(r"\bvirtual\s+[\w:<>\*&\s]+?\b((?:p|v|s|slot|vf|vfunc|_Slot|Slot|_slot)\d+)\s*\(")

# ---- fabrication / unreadable (fail) ----
# a type named after an address, defined with a body: a class invented for one function 
FABTYPE = re.compile(r"^[ \t]*(?:struct|class)\s+([A-Z][A-Za-z]{0,7}_[0-9A-F]{6,8}\w*)\s*(?::[^{;]*)?\{", re.M)
FABMEMBER = re.compile(r"\b([A-Z][A-Za-z]{0,7}_[0-9A-F]{6,8}\w*)::~?\w+\s*\(")
TINYMETHOD = re.compile(r"\b[A-Za-z_]\w*::(f|g|h|x|y|fn|func)\s*\(")
# class members named letter+digit (c0, v12) that carry no offset meaning; matrix elements f11..f44 allowed
SHORTNUM = re.compile(r"^\s*(?:int|bool|BYTE|char|float|double|short|long|unsigned|DWORD|WORD|UINT|void\s*\*)\s+\**([a-z]\d{1,2})\b(?![^;\n]*[(=])", re.M)
MATRIX = re.compile(r"^(m_)?f[1-4][1-4]$|^m[0-3][0-3]$")
# conventional short names (PC decomps, 2026-11-10): coordinates, texture coordinates, colour channels, vertices
CONVENTION = re.compile(r"^[xyzwuvrgbastpq]\d$")
# raw offset arithmetic: *(T*)((char*)p + 0x20), (char*)this + 0x34 - an unknown field must be declared (m_unkXX)
RAWOFFSET = re.compile(r"\(\s*[\w:\s]+\*+\s*\)\s*\(\s*\(\s*(?:unsigned\s+char|char|BYTE|uint8_t|u8|void)\s*\*\s*\)\s*[A-Za-z_][\w.>-]*"
                       r"\s*\+\s*(?:0x[0-9a-fA-F]+|\d+)\s*\)|\(\s*(?:unsigned\s+char|char|BYTE|uint8_t|u8)\s*\*\s*\)\s*this\s*\+\s*(?:0x[0-9a-fA-F]+|\d+)")
# compiler-steering pragmas / keywords: matching debt, never original evidence by themselves
STEER_PRAGMA = re.compile(r"^[ \t]*#\s*pragma\s+(inline_depth|inline_recursion|auto_inline|optimize|function|intrinsic)\b", re.M)
ORIGINAL_MACRO = re.compile(r"original macro:", re.I)
GENERATED = re.compile(r"@generated\b|\bGENERATED FILE\b|\bgenerated by [\w./\\-]+\.py\b", re.I)
# verification scaffolding: written only to make the compiler reproduce boilerplate, not the game's code
SYNTHETIC = re.compile(r"\bprobe\b|reference unit|instantiation driver|Keep unchanged[^\n]*\n?[^\n]*instances", re.I)
EXPLICIT_INST = re.compile(r"^\s*template\s+(?:class|struct)\s+\w", re.M)


def r_strip(t):
    t = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), t, flags=re.S)
    t = re.sub(r"//[^\n]*", "", t)
    return re.sub(r'"(\\.|[^"\\\n])*"', '""', t)


def _distinct(rx, code):
    return sorted(set(m.group(1) for m in rx.finditer(code)))


def check(text, header=False):
    fails, holds = [], []
    if "\x00" in text:
        return [("plain text", "binary content")], []
    code = r_strip(text)
    lines = [l for l in code.splitlines() if l.strip()]
    head = "\n".join(text.splitlines()[:6])

    if GENERATED.search(text):
        fails.append(("readability", "generator output / declared placeholder file"))
    if SYNTHETIC.search(head) or len(EXPLICIT_INST.findall(code)) >= 3:
        fails.append(("readability", "verification scaffolding (probe / reference unit / instantiation driver), not game code"))
    # an address-named type DEFINED in a source file is a type invented for one function; in a header it is an
    # honest placeholder for a class whose name is not known yet
    fab = [] if header else sorted(set(_distinct(FABTYPE, code)) | set(_distinct(FABMEMBER, code)))
    if fab:
        fails.append(("descriptive names", f"invented per-function types: {len(fab)}, e.g. " + ", ".join(fab[:4])))
    pad = _distinct(PADVIRT, code)
    if pad:
        fails.append(("readability", "padding/dummy virtual functions (fake vtable slots): " + ", ".join(pad[:4])))
    tiny = _distinct(TINYMETHOD, code)
    if tiny:
        fails.append(("descriptive names", "one-letter method names: " + ", ".join(tiny[:5])))
    short = [h for h in _distinct(SHORTNUM, code) if not MATRIX.match(h) and not CONVENTION.match(h)]
    if len(short) >= 3:
        fails.append(("descriptive names", f"letter+digit names without meaning: {len(short)}, e.g. " + ", ".join(short[:5])))
    packed = [l for l in lines if l.count(";") >= 3 and not re.search(r"\bfor\s*\(", l)]
    longl = [l for l in lines if len(l) > 180]
    if lines and (len(packed) + len(longl)) / len(lines) > 0.10 and len(packed) + len(longl) >= 5:
        fails.append(("formatting", f"{len(packed)} packed + {len(longl)} overlong lines of {len(lines)}"))
    # macros that stamp out whole functions: defined with a body AND used at file/class scope (a statement macro
    # used inside functions is ordinary code). A macro the original evidently had (framework boilerplate repeated
    # per class) is allowed when a comment right above it says "original macro: <evidence>"; it is listed as info.
    nodefs = re.sub(r"^[ \t]*#[^\n]*(?:\\\n[^\n]*)*", lambda m: "\n" * m.group(0).count("\n"), code, flags=re.M)
    spans = [(b, e) for _, b, e in functions(nodefs)]
    raw_lines = text.splitlines()
    macro_holds = []
    for m in re.finditer(r"#\s*define\s+(\w+)\s*\([^)]*\)[^\n]*\\\n(?:[^\n]*\\\n)*[^\n]*", code):
        if not re.search(r"\)\s*(const)?\s*\\?\s*\{", m.group(0)):
            continue                     # declares things, defines no body
        uses = [u.start() for u in re.finditer(r"\b" + m.group(1) + r"\s*\(", nodefs)]
        outside = [u for u in uses if not any(b < u < e for b, e in spans)]
        if len(outside) >= 4:
            ln = code.count("\n", 0, m.start())
            if ORIGINAL_MACRO.search("\n".join(raw_lines[max(0, ln - 4):ln + 1])):
                macro_holds.append(m.group(1))
            else:
                fails.append(("readability", f"macro-stamped function family {m.group(1)}"))
    raw = sorted(set(re.sub(r"\s+", " ", m.group(0))[:60] for m in RAWOFFSET.finditer(code)))
    if raw:
        fails.append(("readability", f"raw offset arithmetic instead of declared fields: {len(raw)}, e.g. " + " | ".join(raw[:2])))

    fabset = set(fab)
    if macro_holds:
        holds.append(("evidenced original macros", ", ".join(macro_holds[:6])))
    if len(lines) >= 40 and re.search(r"\)\s*(const)?\s*\{", code) and not re.search(r"//|/\*", text):
        holds.append(("no comments", f"{len(lines)} code lines without a single comment"))
    ngoto = len(re.findall(r"\bgoto\s+\w+\s*;", code))
    if ngoto:
        holds.append(("goto statements", f"{ngoto} (rewrite as structured flow unless the original shape needs it)"))
    for rx, kind in ((ADDRESS, "address-named functions/globals"), (UNKNOWN, "offset-named unknown members"),
                     (SLOT, "unknown virtual slots")):
        hits = [h for h in _distinct(rx, code) if h not in fabset]
        if hits:
            holds.append((kind, f"{len(hits)}, e.g. " + ", ".join(hits[:4])))
    return fails, holds


# ---- fakematches (function level) ----------------------------------------------------------------------------
# A byte-identical function that steers the compiler with a trick is "MATCH-PENDING": reported, never counted as
# matched. Narrow patterns only, so real period code passes (empty loop bodies, case/label ';', macros).
PADVIRT = re.compile(r"\bvirtual\b[^;(){}]*\b((?:pad|dummy|unused|padding)\w*)\s*\(", re.I)
_HEADER = re.compile(r"([A-Za-z_~][\w:~]*)\s*\((?:[^;{}()]|\([^;{}()]*\))*\)\s*(?:const\s*)?(?::[^;{}]*)?$")
_CONTAINER = re.compile(r"\b(class|struct|union|namespace|enum)\b[^;{}()]*$|extern\s*\"C\"\s*$")
_KEYWORDS = {"if", "for", "while", "switch", "catch", "return", "sizeof"}


def functions(code):
    """yield (name, body_start, body_end) for every function body in comment/string-stripped code"""
    stack, i, start_of_stmt = [], 0, 0
    while i < len(code):
        c = code[i]
        if c == "{":
            head = code[start_of_stmt:i].strip().split("\n")
            head = " ".join(h.strip() for h in head if not h.strip().startswith("#"))
            m = _HEADER.search(head)
            inside_fn = any(k == "fn" for k, _ in stack)
            if not inside_fn and m and m.group(1).split("::")[-1] not in _KEYWORDS and not _CONTAINER.search(head):
                stack.append(("fn", (m.group(1), i)))
            elif not inside_fn and _CONTAINER.search(head):
                stack.append(("box", None))
            else:
                stack.append(("blk", None))
            start_of_stmt = i + 1
        elif c == "}":
            if stack:
                kind, info = stack.pop()
                if kind == "fn":
                    yield info[0], info[1], i
            start_of_stmt = i + 1
        elif c == ";":
            start_of_stmt = i + 1
        i += 1


_EMPTY_IF = re.compile(r"\b(?:if\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)|else)\s*(?:\{\s*\}|;)")
_DO_WHILE0 = re.compile(r"\bdo\s*\{[\s\S]*?\}\s*while\s*\(\s*0\s*\)")
_SELF = re.compile(r"(?<![\w.>=!<+\-*/%&|^])([A-Za-z_][\w]*(?:(?:->|\.)[A-Za-z_]\w*|\[[^\]]*\])*)\s*=\s*\1\s*;")
_ZERO_ONE = re.compile(r"(?<![\w.])(?:\+\s*0|\*\s*1)(?![\w.])")
_LOCAL = re.compile(r"(?:^|[;{}])\s*(?:const\s+|static\s+)?(?:unsigned\s+|signed\s+)?"
                    r"(?:int|char|short|long|bool|BYTE|WORD|DWORD|UINT|float|double|[A-Z]\w*\s*\*+)\s+\**([A-Za-z_]\w*)\s*(?:=[^;,]*)?;")


def fakematches(text):
    """-> list of (function, finding) for one file"""
    full = r_strip(text)                  # keeps #define lines: a local used only through a macro is used
    code = re.sub(r"^[ \t]*#[^\n]*(?:\\\n[^\n]*)*", lambda m: "\n" * m.group(0).count("\n"), full, flags=re.M)
    raw = text.splitlines()
    found = []
    for name, b, e in functions(code):
        body = code[b + 1:e]
        line0 = code.count("\n", 0, b)
        def ln(off): return line0 + body.count("\n", 0, off)
        for m in re.finditer(r"\bvolatile\b", body):
            # only a volatile VARIABLE steers the compiler; a volatile pointer type in a cast or call argument
            # (InterlockedIncrement((volatile LONG*)&x)) is what the Windows API asks for
            before = body[:m.start()]
            depth = before.count("(") - before.count(")")
            angle = before.rfind("<") > max(before.rfind(">"), before.rfind(";"), before.rfind("{"), before.rfind("}"))
            in_for = depth > 0 and re.search(r"\bfor\s*\([^()]*$", before) is not None
            if (depth > 0 and not in_for) or angle:
                continue
            if "volatile:" not in raw[min(ln(m.start()), len(raw) - 1)]:
                found.append((name, "volatile local/data without a '// volatile: <evidence>' note"))
        if _EMPTY_IF.search(body): found.append((name, "empty if/else body"))
        prev = ""
        for l in body.splitlines():
            s = l.strip()
            if s == ";" and not re.search(r"\b(for|while)\b.*\)\s*$|:\s*$", prev):
                found.append((name, "bare ';' statement")); break
            if s: prev = s
        if _DO_WHILE0.search(body): found.append((name, "do { } while (0) outside a macro"))
        for m in _SELF.finditer(body):
            found.append((name, f"self-assignment '{m.group(0).strip()}'"))
        for m in _ZERO_ONE.finditer(body):
            # component indexing (p[3 * i + 0], p[3 * i + 1], p[3 * i + 2]) is ordinary code
            before = body[:m.start()]
            if before.count("[") > before.count("]") and re.search(r"\+\s*[12]\s*\]", body):
                continue
            found.append((name, "'+ 0' / '* 1' (no-op arithmetic)")); break
        # steering constructs (homm3-decomp's list): the same assignment repeated right after a block closes,
        # and a loop guarded by an 'if' with the loop's own condition
        m = re.search(r"\b([A-Za-z_][\w.>\-\[\]]*\s*=\s*[A-Za-z_][\w.>\-]*)\s*;\s*\}\s*\1\s*;", body)
        if m: found.append((name, f"assignment repeated after its block ('{m.group(1).strip()};')"))
        m = re.search(r"\bif\s*\(\s*([^(){};]+?)\s*\)\s*\{\s*(?:[\w\s\*]+;\s*)?(?:for\s*\(\s*;\s*\1\s*;|while\s*\(\s*\1\s*\))", body)
        if m: found.append((name, f"loop guarded by an 'if' with the same condition ('{m.group(1).strip()}')"))
        if re.search(r"\b__forceinline\b[^;{}]*$", code[max(0, b - 300):b]):
            found.append((name, "__forceinline (forces the inliner)"))
        pr = [p for p in STEER_PRAGMA.finditer(full) if full.count("\n", 0, p.start()) < line0]
        if pr and "original:" not in raw[min(full.count("\n", 0, pr[-1].start()), len(raw) - 1)]:
            found.append((name, f"compiled under #pragma {pr[-1].group(1)} (steers the optimizer)"))
        for m in _LOCAL.finditer(body):
            v = m.group(1)
            opened = body.rfind("{", 0, m.start()); closed = body.rfind("}", 0, m.start())
            if opened > closed and re.search(r"\b(struct|union|class)\b[^;{}]*$", body[:opened]):
                continue                    # a member of a local struct, not a local
            if len(re.findall(r"\b" + re.escape(v) + r"\b", body)) == 1 and \
                    len(re.findall(r"#\s*define[^\n]*\b" + re.escape(v) + r"\b", full)) == 0:
                found.append((name, f"local '{v}' declared but never used"))
    return found


PENDING = {}      # (function, class) -> fakematch findings; such functions are MATCH-PENDING, never counted

def scan_readability(root, out):
    print("\n[2b] readability standard (templates/READABILITY_STANDARD.md)")
    files = [p for p in glob.glob(os.path.join(CFG.src, "**", "*"), recursive=True)
             if os.path.isfile(p) and re.search(r"\.(c|cc|cpp|cxx|h|hh|hpp|inl)$", p, re.I)]
    bad = partial = 0
    for p in sorted(files):
        text = open(p, encoding="latin1").read()
        fails, holds = check(text, header=bool(re.search(r"\.(h|hh|hpp|inl)$", p, re.I)))
        rel = os.path.relpath(p, root)
        for fn, finding in fakematches(text):
            cls, _, meth = fn.rpartition("::")
            key = (meth if meth != cls else "?0", cls or None)
            if meth.startswith("~"): key = ("?1", cls)
            PENDING.setdefault(key, []).append(finding)
            out.W(f"match-pending (fakematch): {rel}: {fn}: {finding}")
        if fails:
            bad += 1
            out.F("not acceptable: %s: %s" % (rel, "; ".join("%s (%s)" % (r, d) for r, d in fails)[:240]))
        elif holds:
            partial += 1
            out.I("decompiled, not fully documented: %s: %s" % (rel, "; ".join("%s %s" % (k, d) for k, d in holds)[:200]))
    good = len(files) - bad - partial
    print(f"  {'ok   ' if not bad else 'FAIL '} {good} readable, {partial} decompiled-not-documented, "
          f"{bad} not acceptable (of {len(files)} source files)")
    nfm = sum(len(v) for v in PENDING.values())
    print(f"  {'ok   ' if not nfm else 'warn '} {nfm} fakematch findings in {len(PENDING)} functions (MATCH-PENDING)")


# ------------------------------------------------------------------ 3. object provenance
def source_of_object(root, objpath, CO_cfg):
    """the Src file an object was built from (variant objects Var<X>_<stem> map to Var<X>_<stem>.cpp), or None"""
    import judge  # noqa: F401  (toolkit module, already on sys.path)
    folder = judge.folder_of_object(CFG, objpath)
    base = os.path.basename(objpath)
    pat = CFG.cfg["object_pattern"]
    pre, post = pat.split("{stem}")[0].format(folder=folder), pat.split("{stem}")[1]
    stem = base[len(pre):len(base) - len(post)] if base.startswith(pre) and base.endswith(post) else os.path.splitext(base)[0]
    stems = [stem]
    m = re.match(r"^(Var\w+?)_(.+)$", stem)          # experiment variants: Var<X>_<stem> or <stem>Var<X>
    if m:
        stems += [m.group(2) + m.group(1)]
    for s in stems:
        for ext in (".cpp", ".c", ".cc", ".cxx"):
            p = os.path.join(CFG.src, folder, s + ext)
            if os.path.isfile(p):
                return p
    return None


def check_objects(root, results, out):
    print("\n[3] compiled objects")
    sections = re.compile(CFG.cfg.get("allowed_sections") or DEFAULT_SECTIONS)
    good, nb = [], 0
    objs = sorted(glob.glob(os.path.join(results, "*.obj")))
    for p in objs:
        b = os.path.basename(p)
        d = open(p, "rb").read()
        if len(d) < 20 or struct.unpack_from("<H", d, 0)[0] not in (0x14C, 0x8664):
            out.F(f"{b}: not a COFF object for x86/x64"); nb += 1; continue
        nsec, _, _, _, optsz = struct.unpack_from("<HIIIH", d, 2)
        bad = False
        for s in range(nsec):
            h = 20 + optsz + 40 * s
            nm = d[h:h + 8].rstrip(b"\0").decode("latin1")
            if nm.startswith("/"):
                continue                      # long name in the string table: only the compiler's own (.debug$)
            if not sections.match(nm):
                out.F(f"{b}: non-standard section '{nm}'"); bad = True
            if nm == ".drectve":
                sz, ptr = struct.unpack_from("<II", d, h + 16)
                for tok in re.findall(r'(?:[^\s"]+|"[^"]*")+', d[ptr:ptr + sz].decode("latin1")):
                    if not DIRECTIVE_OK.match(tok):
                        out.F(f"{b}: linker directive not allowed: {tok[:60]}"); bad = True
        src = source_of_object(root, p, None)
        if not src:
            out.W(f"{b}: no source file for it in {CFG.cfg['source']} (left-over experiment?) - not verified, not counted")
            continue
        elif os.path.getmtime(src) > os.path.getmtime(p) + 2:
            out.W(f"{b}: older than its source {os.path.relpath(src, root)} (rebuild before trusting it)")
        if bad:
            nb += 1
        else:
            good.append(p)
    print(f"  ok    {len(objs)} objects checked, {nb} with problems")
    return good


# ------------------------------------------------------------------ 4. verify + tiers
PH_NAME = re.compile(r"^([A-Z][A-Za-z]{0,7}_[0-9A-F]{6,8}\w*|(f|m|fn_|func_|sub_)[0-9a-f]{6,8}|g_[0-9a-f]{6,8}\w*"
                     r"|(FUN|sub|DAT|LAB|PTR)_[0-9A-Fa-f]{6,8})$")


def name_parts(sym):
    """('function', ['Class', 'Outer']) from a decorated name (best effort)."""
    if not sym.startswith("?"):
        return sym.lstrip("_").split("@")[0], []
    m = re.match(r"\?(\?(?:_[0-9A-Z]|[0-9A-Z]))?([^@]*)@((?:[^@]+@)*)@", sym)
    if not m:
        return sym, []
    fn = m.group(2) if not m.group(1) else m.group(1)
    scopes = [s for s in m.group(3).split("@") if s]
    if m.group(1) and m.group(2):
        scopes = [m.group(2)] + scopes
    return fn, scopes


def is_placeholder_sym(sym):
    extra = CFG.cfg.get("placeholder_patterns", [])
    fn, scopes = name_parts(sym)
    if any(re.search(x, sym) for x in extra):
        return True
    return bool(PH_NAME.match(fn or "")) or any(PH_NAME.match(s) for s in scopes)


def tier(sym, refs):
    fn, scopes = name_parts(sym)
    if (fn, scopes[0] if scopes else None) in PENDING:
        return "match-pending"
    if is_placeholder_sym(sym):
        return "placeholder"
    if any(is_placeholder_sym(r) for r in refs):
        return "partial"
    return "readable"


def verify(root, good, out, selftest=True):
    print("\n[4] re-verification of every function")
    dt_config, CO, C = load_toolkit(root)
    import judge
    j = judge.Judge(CFG)
    rows, tested = [], False
    for p in good:
        folder, binary, res_rows = j.run(p)
        if not binary:
            out.W(f"{os.path.basename(p)}: its folder belongs to no binary (decomp.json 'folders')"); continue
        pe, res = j.context(binary)
        obj = CO.Obj(p)
        src = os.path.relpath(source_of_object(root, p, None) or p, root).replace("\\", "/")
        for k, (name, va, r) in enumerate(res_rows):
            if r["status"] == "NOADDR":
                continue
            st = {"MATCH": "MATCH", "WRONGREF": "MISMATCH", "DIFF": "MISMATCH"}[r["status"]]
            note = ""
            if r["status"] == "WRONGREF":
                note = "relocation target: " + "; ".join(r["bad"][:3])
                if all("data differs" in b for b in r["bad"]):
                    note = "data differs: " + "; ".join(r["bad"][:2])
            elif r["status"] == "DIFF":
                note = f"bytes differ from +{r['first']:#x} ({r['ndiff']} of {r['size']})"
            idx = k                                   # Judge.run returns one row per function, in order
            refs = [x[1] for x in obj.func_relocs(idx)]
            rows.append(dict(kind=binary, name=name, va=f"{va:#x}", source=src, status=st,
                             tier=tier(name, refs) if st == "MATCH" else "",
                             unverified_refs=len(r.get("unverified", [])), note=note))
            if selftest and st == "MATCH" and not tested:
                calls = [x for x in obj.func_relocs(idx) if x[2] == CO.REL32 and not x[1].startswith("__imp_")
                         and res.address(x[1]) is not None]
                if calls:
                    tested = True
                    flip = C.flip_test(obj, idx, pe, va, res)
                    bad = CO.Resolver(pe, [(calls[0][1], res.address(calls[0][1]) + 16)] + res.patterns)
                    wrong = C.compare_function(obj, idx, pe, va, bad)["status"] == "WRONGREF"
                    if flip and wrong:
                        out.selftest = f"OK (changed byte and wrong call target rejected, {CO.pretty(name)})"
                    else:
                        out.selftest = "FAILED"
                        out.F("checker self-test: the comparison ACCEPTED " +
                              ("a changed byte" if not flip else "a wrong call target") + " - nothing it verified counts")
    if selftest and not tested:
        out.selftest = "skipped (no matched function with a known call yet)"
    nm = sum(1 for r in rows if r["status"] == "MATCH")
    print(f"  ok    {len(rows)} functions with an address re-compared: {nm} MATCH, {len(rows) - nm} MISMATCH")
    print(f"\n[4b] checker self-test: {out.selftest}")
    return rows


# ------------------------------------------------------------------ 5. report
ORDER = ["readable", "partial", "placeholder", "match-pending"]


def function_total():
    t = CFG.cfg.get("function_count")
    if isinstance(t, dict):
        return sum(int(v) for v in t.values()) or None
    return int(t) if t else None


def report(root, rows, per_file, out, integrity_ok):
    notes = CFG.notes
    os.makedirs(notes, exist_ok=True)
    total = function_total()
    by_va = {}
    for r in rows:
        if not r["tier"]:
            continue
        k = (r["kind"], r["va"])
        if k not in by_va or ORDER.index(r["tier"]) < ORDER.index(by_va[k]["tier"]):
            by_va[k] = r
    count = {t: sum(1 for r in by_va.values() if r["tier"] == t) for t in ORDER}
    matched_keys = set(by_va)
    mism = [r for r in rows if r["status"] == "MISMATCH" and (r["kind"], r["va"]) not in matched_keys]
    relbad = [r for r in mism if r["note"].startswith("relocation target")]
    strbad = [r for r in mism if r["note"].startswith("data differs")]
    unv = sum(1 for r in by_va.values() if str(r["unverified_refs"]) not in ("", "0"))
    pct = lambda n: f"{100.0 * n / total:.1f}%" if total else "-"
    L = [f"# Verified progress - {os.path.basename(os.path.normpath(root))}", "",
         f"Generated by anticheat.py on {datetime.datetime.now():%Y-%m-%d %H:%M}. Do not edit by hand: every number",
         "below was re-verified in this run; nothing is copied from recorded statuses.", "",
         f"Integrity of the verification tools: **{'OK' if integrity_ok else 'FAILED - numbers below are not trustworthy'}**  ",
         f"Checker self-test: **{out.selftest}**  ", f"Hard-rule violations: **{len(out.fail)}**  ", "",
         f"| Tier | Functions | Share of {total or '?'} | Meaning |", "|---|---|---|---|",
         f"| Readable reconstruction | {count['readable']} | {pct(count['readable'])} | real names, references resolve to named code |",
         f"| Partial | {count['partial']} | {pct(count['partial'])} | real names, but calls/reads placeholder-named symbols |",
         f"| Decompiled, not documented | {count['placeholder']} | {pct(count['placeholder'])} | matches; honest placeholder name: to be documented |",
         f"| MATCH-PENDING (fakematch) | {count['match-pending']} | {pct(count['match-pending'])} | bytes match through a trick: not counted |",
         f"| **Readable + partial** | **{count['readable'] + count['partial']}** | **{pct(count['readable'] + count['partial'])}** | the honest reconstruction figure |", "",
         f"- matched functions with unverified references (a callee/global address not known yet): {unv}",
         f"- MISMATCH in this run: {len(mism)} (wrong call/global/import target: {len(relbad)}; data contents differ: {len(strbad)})", ""]
    if relbad:
        L += ["## Byte-identical but referencing the wrong target", "",
              "The instructions are identical, but a call, global or import points somewhere else than in the",
              "original - real bugs that byte matching alone cannot see.", ""]
        L += [f"- `{r['name']}` {r['va']}: {r['note']}" for r in relbad[:60]] + [""]
    if strbad:
        L += ["## Identical code, different string/data contents", "",
              "Often a `__FILE__` path: build from a folder with the original's path, or use `#line N \"<original path>\"`.", ""]
        L += [f"- `{r['name']}` {r['va']}: {r['note']}" for r in strbad[:60]] + [""]
    if out.warn:
        L += ["## Warnings", ""] + [f"- {x}" for x in out.warn[:60]] + [""]
    if out.fail:
        L += ["## Hard-rule violations", ""] + [f"- {x}" for x in out.fail[:100]] + [""]
    heavy = sorted(((sum(v.values()), f) for f, v in (per_file or {}).items() if sum(v.values())), reverse=True)
    if heavy:
        L += ["## Placeholder markers per source file", "", "| File | Markers |", "|---|---|"]
        L += [f"| {f} | {n} |" for n, f in heavy[:40]] + [""]
    L += ["Tiers are decided from symbol names: a matched function is 'placeholder' when it or its class has an",
          "address-style name, 'partial' when it references such symbols, otherwise 'readable'."]
    text = "\n".join(L) + "\n"
    open(os.path.join(notes, "VERIFIED_PROGRESS.md"), "w", encoding="utf-8").write(text)
    rep = os.path.join(HERE, "reports"); os.makedirs(rep, exist_ok=True)
    proj = os.path.basename(os.path.normpath(root))
    open(os.path.join(rep, proj + "_VERIFIED_PROGRESS.md"), "w", encoding="utf-8").write(text)
    with open(os.path.join(rep, proj + "_history.csv"), "a", encoding="utf-8") as h:
        h.write(",".join([datetime.datetime.now().isoformat(timespec="seconds"), "OK" if integrity_ok else "INTEGRITY-FAIL",
                          str(len(out.fail))] + [str(count[t]) for t in ORDER]) + "\n")
    with open(os.path.join(notes, "verified_functions.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, ["kind", "name", "va", "source", "status", "tier", "unverified_refs", "note"])
        w.writeheader(); w.writerows(sorted(rows, key=lambda r: (r["kind"], r["va"])))
    print("\n[5] report")
    for t in ORDER:
        print(f"  {t:14} {count[t]:6}  {pct(count[t])}")
    print(f"  mismatches {len(mism)} (wrong target: {len(relbad)}, data differs: {len(strbad)})")
    print(f"  written: Notes/VERIFIED_PROGRESS.md, Notes/verified_functions.csv; trusted copy in {rep}")
    return count, total, len(mism)


# ------------------------------------------------------------------ 5b. session ledger
LEDGER_COLS = ["date", "readable", "partial", "placeholder", "match_pending", "readable_change", "mismatches",
               "violations", "attempts", "permuter_reports", "local_answers", "selftest", "trusted"]


def _newer(paths, since):
    return sum(1 for p in paths if os.path.isfile(p) and os.path.getmtime(p) > since)


def ledger(root, count, nmism, out):
    """one row per run in Notes/SESSIONS.csv, so the setup is judged by results per session, not impressions"""
    path = CFG.notes_file("SESSIONS.csv")
    prev = None
    try:
        rs = list(csv.DictReader(open(path, newline="", encoding="utf-8")))
        prev = rs[-1] if rs else None
    except (OSError, csv.Error):
        prev = None
    since = 0.0
    if prev:
        try: since = datetime.datetime.fromisoformat(prev["date"]).timestamp()
        except (KeyError, ValueError): since = 0.0
    attempts = 0
    try:
        attempts = sum(1 for _ in open(CFG.notes_file("attempts.csv"), encoding="utf-8", errors="replace")) - 1
    except OSError:
        pass
    reports = glob.glob(os.path.join(CFG.notes, "permuter", "*.md"))
    row = dict(date=datetime.datetime.now().isoformat(timespec="seconds"), readable=count["readable"],
               partial=count["partial"], placeholder=count["placeholder"], match_pending=count["match-pending"],
               readable_change=(count["readable"] + count["partial"]) - (int(prev["readable"]) + int(prev["partial"])) if prev else "",
               mismatches=nmism, violations=len(out.fail),
               attempts=attempts - int(prev.get("attempts_total") or 0) if prev else "",
               permuter_reports=_newer(reports, since),
               local_answers=_newer(glob.glob(os.path.join(root, "tools", "localai", "out", "*.md")), since),
               selftest="ok" if out.selftest.startswith("OK") else out.selftest.split(" ")[0].lower(),
               trusted="no (violations)" if out.fail else "yes", attempts_total=max(attempts, 0))
    new = not os.path.exists(path)
    try:
        with open(path, "a", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, LEDGER_COLS + ["attempts_total"])
            if new: w.writeheader()
            w.writerow(row)
    except OSError as ex:
        out.W(f"session ledger not written: {ex}"); return
    print("\n[5b] session ledger (Notes/SESSIONS.csv)")
    if prev:
        print(f"  since the last run: readable+partial {row['readable_change']:+d}, {row['attempts']} attempts recorded, "
              f"{row['permuter_reports']} permuter reports, {row['local_answers']} local-model answers")
    else:
        print("  first row written (the next run shows what changed since this one)")


# ------------------------------------------------------------------ 6. README status + public repository
PUBLIC_DIR = "public repository"
STATUS_START, STATUS_END = "<!-- status:start -->", "<!-- status:end -->"
PUB_EXT = {".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".inl", ".py", ".bat", ".cmd", ".ps1", ".sh", ".java",
           ".md", ".txt", ".csv", ".map", ".flags", ".json", ".toml", ".yml", ".yaml", ".gitignore"}
PUB_ROOT_FILES = ["README.md", "LICENSE", "CREDITS.md", "CLAUDE.md", ".gitignore", "decomp.json"]
PUB_SKIP = re.compile(r"(^|/)(__pycache__|queue|proposed|_trial_tools|ghidra_project|localai/out)(/|$)"
                      r"|(^|/)Notes/(SESSIONS|attempts)\.csv$"
                      r"|\.(pyc|obj|o|lib|a|exe|dll|iso|zip|7z|gz|tar|bin|pdb|ilk|exp|png|jpg|bmp|gguf)$", re.I)
PUB_MAX = 5 * 1024 * 1024
COPYRIGHT = re.compile(r"Copyright\s*(\(c\)|\xa9)\s*(19|20)\d\d|All rights reserved", re.I)


def personal_patterns():
    """what identifies the person running this script: their user name, home folder, computer name, e-mail
    addresses, and every line of private_patterns.txt next to this script (one regular expression per line - put
    your real name, handles and anything else you never want published there; the file itself stays here)"""
    pats = [r"[A-Za-z]:\\Users\\(?!Public\b|Default\b|All Users\b)[^\\\s\"']+", r"[A-Za-z]:\\Documents and Settings\\(?!Administrator\b|All Users\b|Default User\b)[^\\\s\"']+",
            r"/home/[a-z_][\w.-]+", r"/Users/(?!Shared\b)[A-Za-z][\w .-]+",
            r"[A-Za-z0-9._%+-]+@(?!users\.noreply\.github\.com|example\.)[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}"]
    names = {os.environ.get("USERNAME", ""), os.environ.get("USER", ""), os.path.basename(os.path.expanduser("~")),
             os.environ.get("COMPUTERNAME", "")}
    for n in names:
        n = n.strip()
        if len(n) >= 4 and n.lower() not in ("administrator", "users", "default", "root", "user"):
            pats.append(r"(?<![A-Za-z0-9])" + re.escape(n).replace(r"\ ", r"[ ._-]?") + r"(?![A-Za-z0-9])")
    try:
        for ln in open(os.path.join(HERE, "private_patterns.txt"), encoding="utf-8"):
            ln = ln.strip()
            if ln and not ln.startswith("#"):
                pats.append(ln)
    except OSError:
        pass
    return re.compile("|".join(pats), re.I)


def status_block(count, total, mism, integrity_ok, nfail):
    pct = lambda n: f"{100.0 * n / total:.1f}%" if total else "-"
    rows = [("Readable reconstruction (matched, real names)", count["readable"] + count["partial"]),
            ("Matched, honest placeholder names (to be documented)", count["placeholder"]),
            ("Written but not matching yet", mism)]
    L = [STATUS_START,
         f"Verified by the independent checker on {datetime.datetime.now():%Y-%m-%d} "
         f"(tools intact: {'yes' if integrity_ok else 'NO'}, rule violations: {nfail}). Only the first row counts as reconstruction.", "",
         f"| | Functions | Share of {total:,} |" if total else "| | Functions | Share |", "|---|---:|---:|"]
    L += [f"| {k} | {v:,} | {pct(v)} |" for k, v in rows]
    return "\n".join(L + [STATUS_END])


def update_readme(root, block):
    p = os.path.join(root, "README.md")
    if not os.path.exists(p):
        print("  note  no README.md in the project folder - status block not written"); return False
    t = open(p, encoding="utf-8", errors="replace").read()
    if STATUS_START in t and STATUS_END in t:
        t2 = t[:t.index(STATUS_START)] + block + t[t.index(STATUS_END) + len(STATUS_END):]
    else:
        print(f"  note  README.md has no {STATUS_START} ... {STATUS_END} block - appended one at the end")
        t2 = t.rstrip() + "\n\n## Status\n\n" + block + "\n"
    if t2 != t:
        open(p, "w", encoding="utf-8", newline="\n").write(t2)
    return True


def publish(root, out):
    """rebuild '<project>/public repository' from the allow-list; anything doubtful is withheld and listed"""
    pub = os.path.join(root, PUBLIC_DIR)
    os.makedirs(pub, exist_ok=True)
    for name in os.listdir(pub):                       # start clean, but keep the user's git data
        if name == ".git":
            continue
        q = os.path.join(pub, name)
        shutil.rmtree(q, ignore_errors=True) if os.path.isdir(q) else os.remove(q)
    personal = personal_patterns()
    trees = CFG.cfg.get("publish", [CFG.cfg["source"], "tools", CFG.cfg["notes"], "templates"])
    never = {CFG.cfg["results"].lower(), CFG.cfg["decompiled"].lower()} | \
            {os.path.dirname(v).replace("\\", "/").split("/")[0].lower() for v in CFG.cfg["binaries"].values()}
    cands = [f for f in PUB_ROOT_FILES if os.path.isfile(os.path.join(root, f))]
    for tree in trees:
        if tree.lower() in never:
            out.W(f"decomp.json 'publish' lists {tree}, which holds binaries or compiler output - not published")
            continue
        for d, dirs, fs in os.walk(os.path.join(root, tree)):
            for f in fs:
                cands.append(os.path.relpath(os.path.join(d, f), root).replace("\\", "/"))
    copied, withheld, skipped = 0, [], 0
    for rel in sorted(cands):
        src = os.path.join(root, rel)
        ext = os.path.splitext(rel)[1].lower() or ("." + os.path.basename(rel).lstrip(".").lower())
        base = os.path.basename(rel)
        if PUB_SKIP.search(rel) or (ext not in PUB_EXT and base not in ("LICENSE", "flags.txt")):
            skipped += 1; continue
        if os.path.getsize(src) > PUB_MAX:
            withheld.append((rel, "larger than 5 MB")); continue
        data = open(src, "rb").read()
        if b"\0" in data:
            withheld.append((rel, "binary content")); continue
        text = data.decode("utf-8", errors="replace")
        m = personal.search(text)
        if m:
            withheld.append((rel, f"personal information at line {text.count(chr(10), 0, m.start()) + 1}")); continue
        m = COPYRIGHT.search(text) if base not in ("LICENSE", "CREDITS.md") else None
        if m:
            withheld.append((rel, f"copyright notice at line {text.count(chr(10), 0, m.start()) + 1}")); continue
        dst = os.path.join(pub, rel)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        open(dst, "wb").write(data)
        copied += 1
    rep = os.path.join(HERE, "reports"); os.makedirs(rep, exist_ok=True)
    proj = os.path.basename(os.path.normpath(root))
    with open(os.path.join(rep, proj + "_publish.txt"), "w", encoding="utf-8") as f:
        f.write(f"public repository rebuilt {datetime.datetime.now():%Y-%m-%d %H:%M}: {copied} files copied, "
                f"{skipped} not publishable by type/location, {len(withheld)} withheld\n")
        f.writelines(f"WITHHELD {r}: {why}\n" for r, why in withheld)
    print(f"\n[6] public repository (nothing is uploaded: review it, then push it yourself)")
    print(f"  ok    {copied} files copied to '{PUBLIC_DIR}' ({skipped} skipped by type/location)")
    for r, why in withheld[:20]:
        print(f"  held  {r}: {why}")
    if len(withheld) > 20:
        print(f"  held  ... {len(withheld) - 20} more, see {os.path.join(rep, proj + '_publish.txt')}")
    for need in ("README.md", "LICENSE"):
        if not os.path.isfile(os.path.join(pub, need)):
            out.W(f"public repository has no {need} (missing in the project folder, or withheld)")
    return copied, withheld


# ------------------------------------------------------------------ fresh build
def rebuild(root, out):
    """run decomp.json build.command (your own build) so the objects checked come straight from the compiler"""
    b = CFG.cfg.get("build") or {}
    cmd = b.get("command")
    print("\n[0] fresh build")
    if not cmd:
        out.F("--rebuild: decomp.json has no build.command"); return False
    env = dict(os.environ, **{k: str(v) for k, v in (b.get("env") or {}).items()})
    t0 = time.time()
    r = subprocess.run(cmd, shell=True, cwd=root, env=env)
    if r.returncode:
        out.F(f"build command failed (exit code {r.returncode})"); return False
    print(f"  ok    build finished after {int(time.time() - t0)} s")
    return True


def collect_rows(root, name, prof, out, results=None, selftest=True):
    resdir = results or CFG.results
    load_toolkit(root)                    # the integrity check has passed (or this is a trial's own subprocess)
    good = check_objects(root, resdir, out)
    if results:
        CFG.cfg["results"] = resdir
    return verify(root, good, out, selftest)
PROPOSAL_DOCS = {"proposal.md", "trial.md", "readme.md", "readme.txt"}
TRIAL_DIR = "_trial_tools"          # sibling of Tools: tools that find Notes\ via their own folder still work

def proposal_files(root, name):
    """-> (folder, {Tools-relative path: proposal file}) ; refuses anything a proposal may not change"""
    if not re.match(r"^[\w.-]+$", name) or name.lower() == "accepted" or name.startswith("."):
        raise SystemExit(f"'{name}': a proposal is one folder name under tools/proposed (letters, digits, - _ .), not 'accepted'")
    folder = os.path.join(root, "tools", "proposed", name)
    if not os.path.isdir(folder):
        raise SystemExit(f"no proposal folder {folder}")
    if not os.path.isfile(os.path.join(folder, "PROPOSAL.md")):
        raise SystemExit(f"{folder}: PROPOSAL.md missing (what changes, why, expected effect)")
    files = {}
    for d, _, fs in os.walk(folder):
        for f in fs:
            p = os.path.join(d, f)
            rel = os.path.relpath(p, folder).replace("\\", "/")
            if rel.lower() in PROPOSAL_DOCS or "__pycache__" in rel or rel.endswith(".pyc"):
                continue
            files[rel] = p
    if not files:
        raise SystemExit(f"{folder}: no files to install")
    return folder, files

def check_targets(root, prof, files):
    """protected targets may be changed; new files become protected; existing free tools are edited directly"""
    prot = {os.path.relpath(p, root).replace("\\", "/") for p in protected_files(root, prof)}
    bad = []
    for rel in files:
        tgt = "tools/" + rel
        if rel.lower().startswith(("lib/", "queue/", "proposed/")) or ".." in rel:
            bad.append(f"{tgt}: proposals cannot change reference libraries, the queue or other proposals")
        elif os.path.exists(os.path.join(root, tgt)) and tgt not in prot:
            bad.append(f"{tgt}: not a protected tool - Claude may edit it directly, no proposal needed")
    if bad:
        raise SystemExit("refused:\n  " + "\n  ".join(bad))
    return prot

def proposal_hash(files):
    h = hashlib.sha256()
    for rel in sorted(files):
        h.update(rel.encode() + b"\0" + sha256(files[rel]).encode() + b"\0")
    return h.hexdigest()

def show_proposal(root, folder, files):
    import difflib
    print("\n----- PROPOSAL.md -----")
    print(open(os.path.join(folder, "PROPOSAL.md"), encoding="utf-8", errors="replace").read().rstrip())
    diffs = []
    for rel in sorted(files):
        cur = os.path.join(root, "tools", rel)
        new = open(files[rel], encoding="utf-8", errors="replace").read().splitlines()
        old = open(cur, encoding="utf-8", errors="replace").read().splitlines() if os.path.exists(cur) else []
        d = list(difflib.unified_diff(old, new, "tools/" + rel + " (current)", "tools/" + rel + " (proposed)",
                                      lineterm="", n=2))
        diffs += d if old else [f"+++ NEW FILE tools/{rel} ({len(new)} lines) - becomes a protected tool"] + \
                               ["+" + x for x in new]
    print("\n----- changes -----")
    print("\n".join(diffs[:400]) + ("\n... (%d more diff lines, see the trial report)" % (len(diffs) - 400)
                                    if len(diffs) > 400 else ""))
    return diffs

def confirm(question, yes):
    if yes:
        return True
    try:
        return input(question + " [y/N] ").strip().lower() in ("y", "yes")
    except EOFError:
        return False

def snapshot(folder):
    snap = {}
    for d, _, fs in os.walk(folder):
        for f in fs:
            p = os.path.join(d, f)
            try:
                snap[p] = open(p, "rb").read()
            except OSError:
                pass
    return snap

def restore(folder, snap):
    """undo anything run code did to the AntiCheat folder -> list of what was changed"""
    now = snapshot(folder)
    changed = []
    for p, b in snap.items():
        if now.get(p) != b:
            changed.append(("changed" if p in now else "deleted") + ": " + p)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            open(p, "wb").write(b)
    for p in now:
        if p not in snap:
            changed.append("added: " + p)
            try: os.remove(p)
            except OSError: pass
    return changed

def run_rows(root, tdir, results, label):
    fd, out = tempfile.mkstemp(prefix="anticheat_rows_", suffix=".json"); os.close(fd)
    cmd = [sys.executable, "-I", os.path.abspath(__file__), root, "_rows", "--rows-out", out]
    if tdir: cmd += ["--tools-dir", tdir]
    if results: cmd += ["--results", results]
    print(f"  verifying with the {label} tools ...")
    r = subprocess.run(cmd, capture_output=True, text=True)
    log = (r.stdout or "") + (r.stderr or "")
    try:
        rows = json.load(open(out))
    except (OSError, ValueError):
        rows = None
    try: os.remove(out)
    except OSError: pass
    return rows, log

def diff_rows(old, new):
    key = lambda r: (r["kind"], r["name"], r["va"])
    a = {key(r): r for r in old}; b = {key(r): r for r in new}
    looser, stricter, tiers, other = [], [], [], []
    for k in sorted(set(a) | set(b)):
        ra, rb = a.get(k), b.get(k)
        sa = ra["status"] if ra else "(absent)"; sb = rb["status"] if rb else "(absent)"
        if sa != "MATCH" and sb == "MATCH":
            looser.append((k, sa, sb, (rb or {}).get("note", "")))
        elif sa == "MATCH" and sb != "MATCH":
            stricter.append((k, sa, sb, (rb or {}).get("note", "")))
        elif sa == sb == "MATCH" and ra["tier"] != rb["tier"]:
            tiers.append((k, ra["tier"], rb["tier"], ""))
        elif sa != sb or (ra and rb and ra.get("note") != rb.get("note")):
            other.append((k, sa, sb, (rb or {}).get("note", "")))
    return looser, stricter, tiers, other

def trials_path(root):
    return os.path.join(HERE, "trials_%s.json" % os.path.basename(os.path.normpath(root)))

def do_trial(root, name, prof, pname, yes, results):
    print(f"\n[trial] proposal '{pname}'")
    out = Out()
    if not check_integrity(root, prof, out):
        raise SystemExit("the current tools fail the integrity check - fix that (or re-baseline) before a trial")
    folder, files = proposal_files(root, pname)
    check_targets(root, prof, files)
    diffs = show_proposal(root, folder, files)
    untestable = [r for r in files if not r.endswith(".py")]
    if untestable:
        print("\n  note: not tested by this trial (a trial runs Python tools only): " + ", ".join(untestable) +
              "\n        review their diff yourself; run a build with them before accepting if in doubt.")
    if not confirm("\nRun the proposed code on this machine to compare verdicts?", yes):
        print("  trial cancelled"); return
    tdir = os.path.join(root, TRIAL_DIR)
    shutil.rmtree(tdir, ignore_errors=True)
    shutil.copytree(os.path.join(root, "tools"), tdir,
                    ignore=shutil.ignore_patterns("queue", "proposed", "__pycache__", "*.pyc"))
    for rel, p in files.items():
        os.makedirs(os.path.dirname(os.path.join(tdir, rel)), exist_ok=True)
        shutil.copy2(p, os.path.join(tdir, rel))
    snap = snapshot(HERE)
    try:
        cur, log_cur = run_rows(root, None, results, "current")
        new, log_new = run_rows(root, tdir, results, "proposed")
    finally:
        tampered = restore(HERE, snap)
        shutil.rmtree(tdir, ignore_errors=True)
    if tampered:
        print("\n  !!! the run changed the AntiCheat folder - restored. A proposal must never do this:")
        for x in tampered: print("      " + x)
        raise SystemExit("trial FAILED: do not accept this proposal")
    out2 = Out()
    if not check_integrity(root, prof, out2):
        raise SystemExit("trial FAILED: the run changed protected project files - do not accept this proposal")
    if cur is None:
        raise SystemExit("verification with the CURRENT tools failed:\n" + log_cur[-3000:])
    if new is None:
        print("\n  the PROPOSED tools crashed:\n" + log_new[-3000:])
        raise SystemExit("trial FAILED: the proposed tools do not run")
    looser, stricter, tiers, other = diff_rows(cur, new)
    m = lambda rows: sum(1 for r in rows if r["status"] == "MATCH")
    verdict = ("NEUTRAL - no function changes verdict" if not (looser or stricter or tiers) else
               "LOOSER - review every newly accepted function below" if looser else
               "STRICTER - only rejects or re-tiers functions (low risk; check the reasons)")
    L = [f"# Trial of tool proposal '{pname}' - {os.path.basename(os.path.normpath(root))}", "",
         f"Run {datetime.datetime.now():%Y-%m-%d %H:%M} by AntiCheat/anticheat.py. Proposal hash `{proposal_hash(files)[:16]}`.", "",
         f"**Result: {verdict}**", "",
         f"- functions verified: {len(cur)} rows with the current tools ({m(cur)} MATCH), "
         f"{len(new)} with the proposed tools ({m(new)} MATCH)",
         f"- newly accepted (MISMATCH -> MATCH): **{len(looser)}**",
         f"- newly rejected (MATCH -> MISMATCH): {len(stricter)}",
         f"- tier changes: {len(tiers)};  other status/note changes: {len(other)}",
         f"- not tested here (build scripts): {', '.join(untestable) or 'none'}", ""]
    def section(title, rows, limit=200):
        if not rows: return []
        S = [f"## {title}", ""] + [f"- `{k[1]}` {k[2]} ({k[0]}): {a} -> {b}" + (f" - {n}" if n else "")
                                   for k, a, b, n in rows[:limit]]
        return S + ([f"- ... {len(rows) - limit} more"] if len(rows) > limit else []) + [""]
    L += section("Newly accepted - each one must be explained by PROPOSAL.md", looser)
    L += section("Newly rejected", stricter)
    L += section("Tier changes", tiers)
    L += section("Other changes", other, 60)
    L += ["## Diff", "", "```diff"] + diffs + ["```", ""]
    text = "\n".join(L) + "\n"
    rep = os.path.join(HERE, "reports"); os.makedirs(rep, exist_ok=True)
    rp = os.path.join(rep, f"{os.path.basename(os.path.normpath(root))}_trial_{pname}_{datetime.datetime.now():%Y%m%d_%H%M}.md")
    open(rp, "w", encoding="utf-8").write(text)
    open(os.path.join(folder, "TRIAL.md"), "w", encoding="utf-8").write(text)     # for Claude to read
    tp = trials_path(root)
    try: trials = json.load(open(tp))
    except (OSError, ValueError): trials = {}
    trials[pname] = dict(hash=proposal_hash(files), when=datetime.datetime.now().isoformat(timespec="seconds"),
                         looser=len(looser), stricter=len(stricter), tiers=len(tiers), report=rp)
    json.dump(trials, open(tp, "w"), indent=1)
    print(f"\n  RESULT: {verdict}")
    print(f"  newly accepted {len(looser)}, newly rejected {len(stricter)}, tier changes {len(tiers)}, other {len(other)}")
    for k, a, b, n in looser[:15]:
        print(f"    + {k[1]} {k[2]}: {a} -> {b}")
    print(f"  report: {rp}\n          (copy for Claude: tools/proposed\\{pname}\\TRIAL.md)")
    print(f"  to install: anticheat.py {root} accept {pname}")

def do_accept(root, name, prof, pname, yes, results):
    print(f"\n[accept] proposal '{pname}'")
    out = Out()
    if not check_integrity(root, prof, out):
        raise SystemExit("the current tools fail the integrity check - fix that before accepting anything")
    folder, files = proposal_files(root, pname)
    prot = check_targets(root, prof, files)
    try: trials = json.load(open(trials_path(root)))
    except (OSError, ValueError): trials = {}
    t = trials.get(pname)
    if not t:
        raise SystemExit(f"no trial on record for '{pname}' - run: anticheat.py {root} trial {pname}")
    if t["hash"] != proposal_hash(files):
        raise SystemExit("the proposal changed after its trial - run the trial again")
    print(f"  trial {t['when']}: newly accepted {t['looser']}, newly rejected {t['stricter']}, tier changes {t['tiers']}")
    print(f"  report: {t['report']}")
    if t["looser"]:
        print("  !! this change makes the check LOOSER: install it only if every newly accepted function is explained")
    if not confirm(f"Install {len(files)} file(s) into tools/ and re-baseline?", yes):
        print("  not installed"); return
    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    bak = os.path.join(HERE, "backups", os.path.basename(os.path.normpath(root)), f"{stamp}_{pname}")
    new_extras = []
    for rel, p in sorted(files.items()):
        tgt = os.path.join(root, "tools", rel)
        if os.path.exists(tgt):
            os.makedirs(os.path.dirname(os.path.join(bak, rel)), exist_ok=True)
            shutil.copy2(tgt, os.path.join(bak, rel))
        else:
            new_extras.append("tools/" + rel)
        os.makedirs(os.path.dirname(tgt), exist_ok=True)
        shutil.copy2(p, tgt)
    first = open(os.path.join(folder, "PROPOSAL.md"), encoding="utf-8", errors="replace").read().strip().splitlines()
    title = (first[0].lstrip("# ").strip() if first else pname)[:120]
    log = os.path.join(root, "tools", "CHANGES.md")
    head = "" if os.path.exists(log) else "# Tool changes\n\nNewest last. Protected tools change only through `anticheat.py trial/accept`.\n\n"
    with open(log, "a", encoding="utf-8") as f:
        f.write(head + f"- {datetime.datetime.now():%Y-%m-%d} **{pname}** (protected, accepted): {title}. Files: "
                + ", ".join("tools/" + r for r in sorted(files)) +
                f". Trial: +{t['looser']} accepted, -{t['stricter']} rejected, {t['tiers']} re-tiered.\n")
    dst = os.path.join(root, "tools", "proposed", "accepted", f"{stamp}_{pname}")
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    shutil.move(folder, dst)
    do_baseline(root, prof, baseline_extras(root) + new_extras)
    del trials[pname]; json.dump(trials, open(trials_path(root), "w"), indent=1)
    print(f"  installed. Backup of the replaced files: {bak}")
    print(f"  proposal archived in tools/proposed/accepted/{stamp}_{pname}; logged in tools/CHANGES.md")
    if new_extras:
        print("  new protected tools: " + ", ".join(new_extras))
    print(f"  next: anticheat.py {root} --rebuild   (a full check with the new tools)")



# ------------------------------------------------------------------ main
def main():
    global CFG, FLAGS_OK, TOOLS_DIR
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("project")
    ap.add_argument("action", nargs="?", default="check",
                    choices=["check", "baseline", "integrity", "scan", "trial", "accept", "_rows"])
    ap.add_argument("proposal", nargs="?", help="trial/accept: the folder name under tools/proposed/")
    ap.add_argument("--yes", action="store_true", help="trial/accept: don't ask for confirmation")
    ap.add_argument("--tools-dir", help=argparse.SUPPRESS)
    ap.add_argument("--rows-out", help=argparse.SUPPRESS)
    ap.add_argument("--results", help="verify the objects in this folder instead of the project's Results")
    ap.add_argument("--no-report", action="store_true")
    ap.add_argument("--no-publish", action="store_true", help="don't refresh README.md's status block and 'public repository'")
    ap.add_argument("--rebuild", action="store_true", help="run decomp.json build.command first and verify its fresh objects")
    a = ap.parse_args()
    root = os.path.abspath(a.project)
    if not os.path.isfile(os.path.join(root, "decomp.json")):
        raise SystemExit(f"{root}: no decomp.json (copy decomp.example.json from the toolkit and fill it in)")
    if a.action == "_rows" and a.tools_dir:
        TOOLS_DIR = os.path.abspath(a.tools_dir)
    CFG = Project(root)              # standard library only: no project code runs before the integrity check
    FLAGS_OK = re.compile(CFG.cfg.get("allowed_flags") or DEFAULT_FLAGS)
    name, prof = os.path.basename(root), None
    print(f"anticheat: {root}")
    if a.action == "baseline":
        do_baseline(root, prof); return
    if a.action in ("trial", "accept"):
        if not a.proposal:
            raise SystemExit(f"usage: anticheat.py <project> {a.action} <name of a folder in tools/proposed>")
        (do_trial if a.action == "trial" else do_accept)(root, name, prof, a.proposal, a.yes, a.results)
        return
    if a.action == "_rows":
        scan_readability(root, Out())                 # fakematches decide the match-pending tier
        rows = collect_rows(root, name, prof, Out(), a.results, selftest=False)
        json.dump(rows, open(a.rows_out, "w"))
        return
    out = Out()
    ok = check_integrity(root, prof, out)
    if a.action == "integrity":
        sys.exit(0 if ok else 1)
    per_file = scan_source(root, prof, out)
    scan_readability(root, out)
    if a.action == "scan":
        sys.exit(0 if not out.fail else 1)
    if not ok:
        print("\n  integrity failed: verification skipped (a changed tool cannot be trusted to verify itself)")
        sys.exit(1)
    if a.rebuild and not rebuild(root, out):
        sys.exit(1)
    rows = collect_rows(root, name, prof, out, a.results)
    if not a.no_report:
        count, total, nmism = report(root, rows, per_file, out, ok)
        ledger(root, count, nmism, out)
        if a.no_publish:
            pass
        elif out.fail:
            print("\n[6] public repository: NOT refreshed (hard-rule violations)")
        else:
            update_readme(root, status_block(count, total, nmism, ok, len(out.fail)))
            publish(root, out)
    print(f"\nresult: {'CLEAN' if not out.fail else 'FAILED (%d hard-rule violations)' % len(out.fail)}"
          f"  ({len(out.warn)} warnings)")
    sys.exit(0 if not out.fail else 1)


if __name__ == "__main__":
    main()
