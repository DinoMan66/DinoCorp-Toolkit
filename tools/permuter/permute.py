#!/usr/bin/env python3
"""
permute.py - background permuter: tries mechanical rewrites of ONE function until the compiler's output is the
original's. No AI and no usage: it runs on your PC, compiles with tools/hostbuild, and scores with the same
comparison as judge.py.

    python tools/permuter/permute.py ui/button.cpp UIButton::create
    python tools/permuter/permute.py ui/button.cpp UIButton::create --rounds 60 --batch 24 --seed 1
    python tools/permuter/permute.py --list [N]          near misses in the last normal build, closest first
    python tools/permuter/permute.py --auto 10           overnight: the 10 closest near misses one after another

  <file>      the source file, relative to Src/
  <function>  Class::method (or a plain function name) as written in that file; --sym TEXT picks the compiled
              symbol when the name is ambiguous (overloads): any part of the decorated name
  --rounds N  build rounds (default 30)      --batch N  variants per round (default 20)
  --seed N    repeatable run                 --types    also try int / unsigned / long for locals
  --near N    what counts as a near miss: at most N bytes without a counterpart (default 24)
  --auto N    work through N functions unattended: first Notes/PERMUTER_TARGETS.txt (written by an agent session:
              "<folder/file.cpp> <Class::method> [sym]" per line, sym = part of the decorated name for overloads),
              then the closest near misses of --list. A function that turns out not to be a near miss is dropped
              after its first build; functions that already have a report are skipped unless --again.
              Summary: Notes/permuter/AUTO_<date>.md. Ctrl+C stops cleanly. Targets not reached stay queued.

Each round makes N copies of the function with small rewrites, compiles them (in parallel, in temporary folders,
under the real file's name with its flags), scores every copy against the original and keeps the closest as the
next starting point. It stops at an exact result or after --rounds. Score = bytes without a counterpart in the
original when the two are aligned (relocated fields masked); 0 = the bytes and every reference target match.

Rewrites (meaning-preserving spellings a programmer could have written, never added code): swap two neighbouring
statements, reorder local declarations, split or join a declaration and its first assignment, swap the operands
of + * & | ^ == !=, turn a < b into b > a, x++ / ++x / x += 1, x = x + e / x += e, if (x) / if (x != 0),
if (!x) / if (x == 0). It never adds casts, temporaries, pragmas or dead code (READABILITY_STANDARD.md). Swapping
statements can change what a function does: review every candidate.

Result: Notes/permuter/<file>__<function>.md - the score per round and the best rewrites as diffs. An exact
result is a CANDIDATE: put the change into the real file yourself and let a normal build and the anti-cheat verify
it. The permuter never writes into Src/ or Results/: its builds go to Results_host/zzperm/.

Needs: tools/hostbuild set up (hostbuild.json) and --check'ed for the folder. Standard library only.
tools/queue/permuter.lock exists while it runs.
Ideas from decomp-permuter (simonlindholm) and decompdecomp's simple rewrites.
"""
import argparse, concurrent.futures, datetime, difflib, glob, hashlib, json, os, random, re, shutil, subprocess, sys, \
    tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.dirname(HERE)
sys.path.insert(0, TOOLS)
sys.path.insert(0, os.path.join(TOOLS, "hostbuild"))
import dt_config, dt_coff as CO, dt_compare as C

SCRATCH = "zzperm"
NEAR = 24
FAR = 10 ** 6            # "unknown distance" in --list

# ---------------------------------------------------------------------------------------------- the source side
_KEYWORDS = {"if", "for", "while", "switch", "catch", "return", "sizeof", "do", "else"}


def strip_code(t):
    """comments and string contents blanked, same length and line breaks"""
    def blank(m):
        return re.sub(r"[^\n]", " ", m.group(0))
    t = re.sub(r"/\*.*?\*/", blank, t, flags=re.S)
    t = re.sub(r"//[^\n]*", blank, t)
    return re.sub(r'"(\\.|[^"\\\n])*"', lambda m: '"' + " " * (len(m.group(0)) - 2) + '"', t)


def _inside_body(code, pos):
    """True when pos is inside braces other than namespace / extern "C" blocks"""
    stack = []
    for m in re.finditer(r"[{}]", code[:pos]):
        if m.group(0) == "{":
            head = code[max(0, m.start() - 120):m.start()]
            stack.append(bool(re.search(r"(\bnamespace\s+\w*|extern\s*\"\s*C?\s*\")\s*$", head)))
        elif stack:
            stack.pop()
    return any(not ns for ns in stack)


def find_function(text, name):
    """-> (index of '{', index of matching '}') of the definition of `name` (Class::method or plain)"""
    code = strip_code(text)
    pat = re.compile(r"(?<![\w:])" + re.escape(name).replace(r"\:\:", r"\s*::\s*") + r"\s*\(")
    for m in pat.finditer(code):
        i, depth = m.end() - 1, 0
        while i < len(code):                        # closing parenthesis of the parameter list
            if code[i] == "(": depth += 1
            elif code[i] == ")":
                depth -= 1
                if depth == 0: break
            i += 1
        j = i + 1
        while j < len(code) and code[j] not in "{;":      # const, initialiser list ...
            j += 1
        if j >= len(code) or code[j] != "{":
            continue                                # a declaration or a call
        if _inside_body(code, m.start()):
            continue                                # inside another function or class body: a call
        depth, k = 0, j
        while k < len(code):
            if code[k] == "{": depth += 1
            elif code[k] == "}":
                depth -= 1
                if depth == 0:
                    return j, k
            k += 1
    return None


_TYPE = r"(?:const\s+)?(?:unsigned\s+|signed\s+)?[A-Za-z_]\w*(?:\s*::\s*\w+)*(?:\s*<[^;<>]*>)?"
_DECL = re.compile(r"^(\s+)(" + _TYPE + r")(\s*[\*&]*\s+[\*&]*\s*|\s*[\*&]+\s*)([A-Za-z_]\w*)(\s*=\s*([^;]+))?;\s*$")
_STMT = re.compile(r"^\s+[^\s{}#/][^{}]*;\s*$")
_CONTROL = re.compile(r"\b(return|break|continue|goto|case|default|delete|throw)\b|^\s*(else|for|while|do|switch|if)\b")
_NOT_TYPE = {"return", "delete", "goto", "else", "case", "throw", "new", "break", "continue", "typedef", "using"}
_OPND = r"[A-Za-z_][\w]*(?:(?:->|\.)\w+|\[[^\[\]]*\])*|\d+|0x[0-9a-fA-F]+"


def indent(l): return l[:len(l) - len(l.lstrip())]
def is_decl(l):
    m = _DECL.match(l)
    return m if m and m.group(2).split()[-1] not in _NOT_TYPE and m.group(2) not in _NOT_TYPE else None
def code_part(l): return l.split("//")[0].rstrip()
def tail(l): return l[len(code_part(l)):]


def m_swap_statements(L, rng, opt):
    c = [i for i in range(len(L) - 1) if _STMT.match(code_part(L[i])) and _STMT.match(code_part(L[i + 1]))
         and not _CONTROL.search(code_part(L[i])) and not _CONTROL.search(code_part(L[i + 1]))
         and not is_decl(code_part(L[i])) and not is_decl(code_part(L[i + 1])) and indent(L[i]) == indent(L[i + 1])]
    if not c: return None
    i = rng.choice(c); L[i], L[i + 1] = L[i + 1], L[i]; return "swap statements"


def m_move_declaration(L, rng, opt):
    c = [i for i in range(len(L) - 1) if is_decl(code_part(L[i])) and is_decl(code_part(L[i + 1]))
         and indent(L[i]) == indent(L[i + 1])]
    if not c: return None
    i = rng.choice(c); L[i], L[i + 1] = L[i + 1], L[i]; return "reorder declarations"


def m_split_or_join(L, rng, opt):
    split = [i for i in range(len(L)) if (lambda m: m and m.group(5) and "&" not in m.group(3)
                                           and not m.group(2).startswith("const"))(is_decl(code_part(L[i])))]
    join = []
    for i in range(len(L) - 1):
        m = is_decl(code_part(L[i]))
        if m and not m.group(5):
            a = re.match(r"^\s+" + re.escape(m.group(4)) + r"\s*=\s*([^;=][^;]*);\s*$", code_part(L[i + 1]))
            if a: join.append((i, m, a))
    pick = rng.choice(["split"] * len(split) + ["join"] * len(join)) if split or join else None
    if pick == "split":
        i = rng.choice(split); m = is_decl(code_part(L[i]))
        L[i:i + 1] = [f"{m.group(1)}{m.group(2)}{m.group(3)}{m.group(4)};{tail(L[i])}",
                      f"{m.group(1)}{m.group(4)} = {m.group(6).strip()};"]
        return "split declaration and assignment"
    if pick == "join":
        i, m, a = rng.choice(join)
        L[i:i + 2] = [f"{m.group(1)}{m.group(2)}{m.group(3)}{m.group(4)} = {a.group(1).strip()};{tail(L[i])}"]
        return "join declaration and assignment"
    return None


_BEFORE_OK = re.compile(r"(?:^|[(=,;?:\[{]|&&|\|\||[<>!=]=|[<>]|\breturn)\s*$")
_AFTER_OK = re.compile(r"^\s*(?:$|[),;?:\]]|&&|\|\||[<>!=]=|[<>](?![<>]))")
def _whole_operands(line, m):
    """the match is a complete sub-expression: nothing binds tighter on either side (a - b + c is not b + c)"""
    return bool(_BEFORE_OK.search(line[:m.start()]) and _AFTER_OK.match(line[m.end():]))


def _rewrite_line(L, rng, rx, repl, what, whole=False):
    c = [(i, m) for i in range(len(L)) for m in rx.finditer(code_part(L[i]))
         if not whole or _whole_operands(code_part(L[i]), m)]
    if not c: return None
    i, m = rng.choice(c)
    body = code_part(L[i])
    new = repl(m)
    if new is None: return None
    L[i] = body[:m.start()] + new + body[m.end():] + tail(L[i])
    return what


_COMMUTE = re.compile(r"(?<![\w.>\]])(" + _OPND + r") (\+|\*|&|\||\^|==|!=) (" + _OPND + r")(?![\w\[(.]|->)")
def m_commute(L, rng, opt):
    return _rewrite_line(L, rng, _COMMUTE, lambda m: f"{m.group(3)} {m.group(2)} {m.group(1)}", "swap operands", whole=True)


_COMPARE = re.compile(r"(?<![\w.>\]])(" + _OPND + r") (<=|>=|<|>) (" + _OPND + r")(?![\w\[(.]|->)")
_FLIP = {"<": ">", ">": "<", "<=": ">=", ">=": "<="}
def m_flip_compare(L, rng, opt):
    return _rewrite_line(L, rng, _COMPARE, lambda m: f"{m.group(3)} {_FLIP[m.group(2)]} {m.group(1)}", "turn a comparison round", whole=True)


_INC = re.compile(r"^(\s+)(?:(" + _OPND + r")(\+\+|--)|(\+\+|--)(" + _OPND + r")|(" + _OPND + r") (\+|-)= 1);\s*$")
def m_incdec(L, rng, opt):
    c = [i for i in range(len(L)) if _INC.match(code_part(L[i]))]
    if not c: return None
    i = rng.choice(c); m = _INC.match(code_part(L[i]))
    var = m.group(2) or m.group(5) or m.group(6)
    op = m.group(3) or m.group(4) or (m.group(7) * 2)
    forms = [f"{var}{op};", f"{op}{var};", f"{var} {op[0]}= 1;"]
    cur = code_part(L[i]).strip()
    L[i] = m.group(1) + rng.choice([f for f in forms if f != cur]) + tail(L[i])
    return "increment spelling"


_COMPOUND = re.compile(r"^(\s+)(" + _OPND + r") = \2 (\+|-|\*|&|\||\^) ([^;]+);\s*$")
_COMPOUND2 = re.compile(r"^(\s+)(" + _OPND + r") (\+|-|\*|&|\||\^)= ([^;]+);\s*$")
def m_compound(L, rng, opt):
    c = [i for i in range(len(L)) if _COMPOUND.match(code_part(L[i])) or _COMPOUND2.match(code_part(L[i]))]
    if not c: return None
    i = rng.choice(c); body = code_part(L[i])
    m = _COMPOUND.match(body)
    if m:
        L[i] = f"{m.group(1)}{m.group(2)} {m.group(3)}= {m.group(4).strip()};{tail(L[i])}"
    else:
        m = _COMPOUND2.match(body)
        rhs = m.group(4).strip()
        if re.search(r"[-+*/%&|^<>?:=]", rhs): rhs = f"({rhs})"
        L[i] = f"{m.group(1)}{m.group(2)} = {m.group(2)} {m.group(3)} {rhs};{tail(L[i])}"
    return "x = x op e  <->  x op= e"


_TRUTH = re.compile(r"\b(if|while) \((!?)(" + _OPND + r")( [!=]= 0)?\)")
def m_truth(L, rng, opt):
    def repl(m):
        kw, neg, x, cmp0 = m.groups()
        if cmp0 and neg: return None
        if cmp0:   return f"{kw} ({'!' if cmp0.strip() == '== 0' else ''}{x})"
        return f"{kw} ({x} {'==' if neg else '!='} 0)"
    return _rewrite_line(L, rng, _TRUTH, repl, "if (x)  <->  if (x != 0)")


_INTS = ["int", "unsigned int", "long", "unsigned long"]
def m_retype(L, rng, opt):
    if not opt.types: return None
    c = [i for i in range(len(L)) if (lambda m: m and m.group(2) in _INTS)(is_decl(code_part(L[i])))]
    if not c: return None
    i = rng.choice(c); m = is_decl(code_part(L[i]))
    new = rng.choice([t for t in _INTS if t != m.group(2)])
    body = code_part(L[i])
    L[i] = body[:m.start(2)] + new + body[m.end(2):] + tail(L[i])
    return f"local type {m.group(2)} -> {new} (review: is it plausible?)"


MUTATIONS = [(m_swap_statements, 5), (m_move_declaration, 5), (m_split_or_join, 3), (m_commute, 5),
             (m_flip_compare, 3), (m_incdec, 2), (m_compound, 3), (m_truth, 2), (m_retype, 2)]


def mutate(body, rng, opt):
    """-> (new body, [what was done]) or None"""
    L = body.split("\n")
    done = []
    for _ in range(rng.choice([1, 1, 1, 2, 2, 3])):
        for _try in range(8):
            f = rng.choices([m for m, _ in MUTATIONS], weights=[w for _, w in MUTATIONS])[0]
            what = f(L, rng, opt)
            if what:
                done.append(what); break
    new = "\n".join(L)
    return (new, done) if done and new != body else None


# ---------------------------------------------------------------------------------------------- the scoring side
def find_symbol(obj, function, sym):
    """-> index of the compiled function `function` in obj (sym: any part of the decorated name)"""
    names = [n for _, _, n in obj.funcs]
    if sym:
        ks = [k for k, n in enumerate(names) if sym in n]
    else:
        f = function.replace(" ", "")
        ks = [k for k, n in enumerate(names) if CO.pretty(n) == f or n in (f, "_" + f) or n.split("@")[0] in (f, "_" + f)]
        if not ks and "::" in f:
            cls, meth = f.rsplit("::", 1)
            cls = cls.split("::")[-1]
            pat = f"??0{cls}@" if meth == cls else f"??1{cls}@" if meth == "~" + cls else f"?{meth}@{cls}@"
            ks = [k for k, n in enumerate(names) if n.startswith(pat)]
    if not ks:
        raise SystemExit(f"no compiled function is '{function}' - use --sym (functions: " + ", ".join(names[:12]) + " ...)")
    if len({names[k] for k in ks}) > 1:
        raise SystemExit("several functions fit: use --sym with more of the decorated name: "
                         + ", ".join(sorted({names[k] for k in ks})))
    return ks[0]


class Scorer:
    """scores an object file's version of one function against the original, with judge.py's comparison"""
    def __init__(self, p, binary, function, sym):
        import judge
        self.pe, self.res = judge.Judge(p).context(binary)
        self.function, self.sym = function, sym
        self.va = None

    def score(self, objpath):
        """-> (score, status) ; score 0 = MATCH ; None when there is no object (did not compile)"""
        if not os.path.exists(objpath):
            return None
        obj = CO.Obj(objpath)
        k = find_symbol(obj, self.function, self.sym)
        name = obj.funcs[k][2]
        va = self.res.address(name)
        if va is None:
            raise SystemExit(f"{name}: no address - add it to the binary's map file (Notes/<binary>.map)")
        self.va = va
        r = C.compare_function(obj, k, self.pe, va, self.res)
        if r["status"] == "MATCH":
            return 0, "MATCH"
        if r["status"] == "WRONGREF":
            return 0.5, "WRONGREF"         # the bytes are right: rewrites cannot fix a wrong target
        return max(r["ndiff"], 1), "DIFF"


# ---------------------------------------------------------------------------------------------- the build side
def hostbuild_module():
    import hostbuild as HB
    return HB


def compile_variants(p, HB, cfg, real, folder, variants, outdir):
    """variants {stem: path of the variant file} -> {stem: object path}, compiled in parallel as `real`"""
    env = HB.environment(cfg)
    os.makedirs(outdir, exist_ok=True)
    out = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, int(cfg.get("jobs", 4)))) as ex:
        jobs = {ex.submit(HB.compile_one, p, cfg, env, path, os.path.join(outdir, stem + ".obj"), folder, real): stem
                for stem, path in variants.items()}
        for j in concurrent.futures.as_completed(jobs):
            out[jobs[j]] = os.path.join(outdir, jobs[j] + ".obj")
    return out


# ---------------------------------------------------------------------------------------------- near misses
def source_of_object(p, objpath):
    """-> (folder, path of the Src file) an object of the normal build came from, or (folder, None)"""
    import judge
    folder = judge.folder_of_object(p, objpath)
    base = os.path.basename(objpath)
    pat = p.cfg["object_pattern"]
    pre, post = pat.split("{stem}")[0].format(folder=folder), pat.split("{stem}")[1].format(folder=folder)
    stem = base[len(pre):len(base) - len(post)] if base.startswith(pre) and base.endswith(post) else None
    if not stem:
        return folder, None
    for ext in (".cpp", ".c", ".cc", ".cxx"):
        f = os.path.join(p.src, folder, stem + ext)
        if os.path.isfile(f):
            return folder, f
    return folder, None


def near_misses(p, resdir):
    """-> [(bytes that differ, size, function, Src-relative file, decorated name)] closest first, from the normal build"""
    import judge
    j = judge.Judge(p)
    best, matched = {}, set()
    for objpath in sorted(glob.glob(os.path.join(resdir, "*.obj"))):
        base = os.path.basename(objpath).lower()
        if base.startswith(("var", SCRATCH)) or ".var" in base:
            continue
        folder, src = source_of_object(p, objpath)
        _, binary, rows = j.run(objpath)
        if not binary:
            continue
        for name, va, r in rows:
            if r["status"] == "MATCH":
                matched.add((binary, va))
            elif r["status"] == "DIFF" and src:
                key = (binary, va)
                rel = os.path.relpath(src, p.src).replace("\\", "/")
                if key not in best or r["ndiff"] < best[key][0]:
                    best[key] = (r["ndiff"], r["size"], CO.pretty(name), rel, name)
    near = [v for k, v in best.items() if k not in matched]      # a copy that matches in another file counts
    near.sort()
    return near


def list_candidates(p, limit, near_limit):
    near = near_misses(p, p.results)
    print("written but not matching, closest first (bytes without a counterpart in the original):")
    for n, size, func, rel, _ in near[:limit]:
        print(f"  {n:>5}  of {size:>5}  {func[:58]:58}  {rel}" + ("" if n <= near_limit else "   (not a near miss)"))
    print(f"{len(near)} functions differ, {sum(1 for x in near if x[0] <= near_limit)} of them by {near_limit} bytes or "
          "less. The permuter suits those (a register or an order), not structural differences of dozens of bytes.")


# ---------------------------------------------------------------------------------------------- one function
def tag_of(rel, function, sym=None):
    return re.sub(r"[^\w.-]+", "_", f"{rel}__{function}" + (f"__{sym}" if sym else ""))


def permute(p, a):
    HB = hostbuild_module()
    cfg = HB.load_config(p)
    rel = a.file.replace("\\", "/")
    if rel.lower().startswith(p.cfg["source"].lower() + "/"):
        rel = rel[len(p.cfg["source"]) + 1:]
    src = os.path.join(p.src, rel.replace("/", os.sep))
    if not os.path.isfile(src):
        sys.exit(f"no such file: {src}")
    folder = rel.split("/")[0]
    binary = p.binary_of_folder(folder)
    if not binary:
        sys.exit(f"decomp.json: Src/{folder} belongs to no binary (add it to \"folders\")")
    checked = HB.load_checked(p).get(folder)
    if not checked or not checked.get("ok"):
        print(f"warning: host builds of Src/{folder} are not confirmed - run "
              f"`python tools/hostbuild/hostbuild.py --check {folder}` first; an exact result here may not be one there")
    with open(src, encoding="latin1", newline="") as f:
        text = f.read()
    span = find_function(text, a.function)
    if not span:
        sys.exit(f"no definition of {a.function} in {rel}")
    b, e = span
    base_body = text[b + 1:e].replace("\r\n", "\n")
    nl = "\r\n" if "\r\n" in text else "\n"
    rng = random.Random(a.seed)
    scorer = Scorer(p, binary, a.function, a.sym)

    lock = os.path.join(TOOLS, "queue", "permuter.lock")
    if os.path.exists(lock):
        sys.exit("tools/queue/permuter.lock exists: another permuter is running (delete it if not)")
    os.makedirs(os.path.dirname(lock), exist_ok=True)
    with open(lock, "w") as f:
        f.write(f"{rel} {a.function} {datetime.datetime.now()}\n")
    notes = p.notes_file("permuter")
    os.makedirs(notes, exist_ok=True)
    tag = tag_of(rel, a.function)
    outdir = os.path.join(HB.out_dir(p), SCRATCH)
    work = tempfile.mkdtemp(prefix="permute_")
    log = [f"# Permuter: {a.function} in {p.cfg['source']}/{rel}", "",
           f"Started {datetime.datetime.now():%Y-%m-%d %H:%M}, seed {a.seed}, {a.rounds} rounds x {a.batch} variants, "
           "host builds. Score: bytes without a counterpart in the original (0 = exact). "
           "An exact result is a candidate until a normal build and the anti-cheat verify it.", ""]
    seen = {hashlib.sha1(base_body.encode()).hexdigest()}
    best = (None, base_body, ["(the file as it is)"])
    results = []
    tried = failed = 0
    start_score, far_stop, status = None, False, None
    try:
        for rnd in range(a.rounds + 1):
            shutil.rmtree(outdir, ignore_errors=True)
            variants = {}
            if rnd == 0:
                variants["p000_00"] = (base_body, ["(the file as it is)"])
            else:
                guard = 0
                while len(variants) < a.batch and guard < a.batch * 30:
                    guard += 1
                    start_body, hist = (best[1], best[2]) if rng.random() < 0.6 else (base_body, [])
                    r = mutate(start_body, rng, a)
                    if not r:
                        continue
                    body, what = r
                    h = hashlib.sha1(body.encode()).hexdigest()
                    if h in seen:
                        continue
                    seen.add(h)
                    variants[f"p{rnd:03d}_{len(variants):02d}"] = (body, [x for x in hist if not x.startswith("(")] + what)
                if not variants:
                    log.append(f"Round {rnd}: no new rewrites left - stopped.")
                    break
            paths = {}
            for stem, (body, _) in variants.items():
                path = os.path.join(work, stem + os.path.splitext(src)[1])
                with open(path, "w", encoding="latin1", newline="") as f:
                    f.write(text[:b + 1] + body.replace("\n", nl) + text[e:])
                paths[stem] = path
            objs = compile_variants(p, HB, cfg, src, folder, paths, outdir)
            round_best = None
            for stem, (body, hist) in variants.items():
                s = scorer.score(objs[stem])
                tried += 1
                if s is None:
                    failed += 1
                    continue
                results.append((s[0], body, hist))
                if round_best is None or (s[0], len(hist)) < (round_best[0], len(round_best[2])):
                    round_best = (s[0], body, hist)          # on a tie, the smaller change
                    if rnd == 0:
                        status = s[1]
            if rnd == 0:
                if round_best is None:
                    raise SystemExit("the unchanged file did not compile here - see "
                                     f"{os.path.relpath(os.path.join(outdir, 'p000_00.compile.txt'), p.root)}")
                best = round_best
                start_score = best[0]
                print(f"start: score {best[0]:.4g} ({status})")
                log.append(f"Start (unchanged file): score {best[0]:.4g} ({status})")
                if status == "MATCH":
                    print("the function already matches - nothing to do")
                    break
                if status == "WRONGREF":
                    print("the bytes already match but a call or data target is wrong - fix the name or declaration; "
                          "rewrites cannot")
                    log.append("Stopped: the bytes match, a reference target is wrong (judge.py -v shows which).")
                    break
                if best[0] > a.near:
                    print(f"  note: {best[0]:.4g} bytes is not a near miss - mechanical rewrites rarely close a gap this "
                          "large (it is usually a missing piece of source or a different structure)")
                    log.append("Note: not a near miss at the start; rewrites rarely close a gap this large.")
                    if a.skip_far:
                        far_stop = True
                        log.append("Dropped (overnight run): not a near miss.")
                        break
                continue
            if round_best and round_best[0] < best[0]:
                best = round_best
            line = (f"round {rnd:3d}: {len(variants)} variants, best of round "
                    f"{'-' if round_best is None else '%.4g' % round_best[0]}, best so far {best[0]:.4g}")
            print(line, flush=True)
            log.append("- " + line)
            if best[0] == 0:
                print("EXACT: " + "; ".join(best[2]))
                break
    finally:
        shutil.rmtree(work, ignore_errors=True)
        try:
            os.remove(lock)
        except OSError:
            pass
        results.sort(key=lambda r: (r[0], len(r[2])))
        if start_score is not None:
            shutil.rmtree(outdir, ignore_errors=True)       # keep the scratch build only when the start failed
        top, bodies = [], set()
        for s, body, hist in results:
            if body not in bodies and body != base_body:
                bodies.add(body)
                top.append((s, body, hist))
            if len(top) == 5:
                break
        log += ["", f"Tried {tried} variants ({failed} did not compile). Best score "
                    f"{'-' if best[0] is None else '%.4g' % best[0]}.", ""]
        if best[0] == 0 and best[1] != base_body:
            log += ["## EXACT candidate", "", "Apply this change to the real file, then build and verify normally. "
                    "Check that it reads like something a programmer would write and does the same thing.", ""]
        for s, body, hist in top:
            log += [f"### score {s:.4g}: " + "; ".join(hist), "", "```diff"]
            log += list(difflib.unified_diff(base_body.split("\n"), body.split("\n"), "current", "variant", lineterm="", n=2))
            log += ["```", ""]
        with open(os.path.join(notes, tag + ".md"), "w", encoding="utf-8", newline="\n") as f:
            f.write("\n".join(log) + "\n")
        print(f"report: {os.path.relpath(os.path.join(notes, tag + '.md'), p.root)}")
        print("RESULT " + json.dumps({"start": start_score, "best": best[0], "far": far_stop, "status": status,
                                      "changed": best[1] != base_body, "report": tag + ".md"}), flush=True)


# ---------------------------------------------------------------------------------------------- overnight
def read_targets(p, tfile):
    """Notes/PERMUTER_TARGETS.txt -> [(rel, function, sym, original line)]"""
    out = []
    if not os.path.exists(tfile):
        return out
    with open(tfile, encoding="utf-8", errors="replace") as f:
        for ln in f:
            ln = ln.split("#", 1)[0].strip()
            if not ln:
                continue
            parts = ln.split()
            if len(parts) not in (2, 3):
                print(f"  PERMUTER_TARGETS.txt: skipped '{ln}' (want: <folder/file.cpp> <Class::method> [sym])")
                continue
            rel = parts[0].replace("\\", "/")
            if rel.lower().startswith(p.cfg["source"].lower() + "/"):
                rel = rel[len(p.cfg["source"]) + 1:]
            if not os.path.isfile(os.path.join(p.src, rel)):
                print(f"  PERMUTER_TARGETS.txt: no such file {p.cfg['source']}/{rel}")
                continue
            out.append((rel, parts[1], parts[2] if len(parts) == 3 else None, ln))
    return out


def auto(p, a):
    notes = p.notes_file("permuter")
    os.makedirs(notes, exist_ok=True)
    near = near_misses(p, p.results)
    dist = {(rel, func): n for n, size, func, rel, _ in near}
    tfile = p.notes_file("PERMUTER_TARGETS.txt")
    picked, far, left = [], [], []
    queued = []
    for rel, func, sym, ln in read_targets(p, tfile):
        n = dist.get((rel, func), FAR)
        if n != FAR and n > a.near:
            far.append((func, rel, n))
            continue
        queued.append(((n, func, rel, tag_of(rel, func, sym), sym), ln))
    queued.sort(key=lambda q: q[0][0])
    left = [ln for _, ln in queued[a.auto:]]
    picked = [e for e, _ in queued[:a.auto]]
    if queued or far:
        print(f"{len(picked)} targets from Notes/PERMUTER_TARGETS.txt" + (f", {len(left)} left for the next run" if left else "")
              + (f", {len(far)} skipped (more than {a.near} bytes differ: not near misses)" if far else ""))
    for n, size, func, rel, _ in near:
        if len(picked) >= a.auto or n > a.near:
            break
        if "operator" in func or "`" in func or ("::" not in func and not re.match(r"^\w+$", func)):
            continue                                       # spellings find_function cannot locate
        tag = tag_of(rel, func)
        if (os.path.exists(os.path.join(notes, tag + ".md")) and not a.again) or any(x[3] == tag for x in picked):
            continue
        picked.append((n, func, rel, tag, None))
    if not picked:
        for f, r, n in far:
            print(f"  skipped {f} ({r}): {n} bytes differ - not a near miss")
        print("nothing to do: no near misses without a report (use --again to redo them)")
        return
    stamp = f"{datetime.datetime.now():%Y-%m-%d_%H%M}"
    summary = os.path.join(notes, f"AUTO_{stamp}.md")
    lines = [f"# Permuter overnight run {stamp}", "",
             f"{len(picked)} functions, {a.rounds} rounds x {a.batch} variants each, host builds. "
             "EXACT = a candidate: apply its diff from the function's report, then build and verify normally.", "",
             "| Function | File | Start | Best | Result | Report |", "|---|---|---|---|---|---|"]
    if far:
        lines += ["", f"Skipped from PERMUTER_TARGETS.txt without a build - more than {a.near} bytes differ, so mechanical "
                  "rewrites will not close them (a source change by hand is needed):"]
        lines += [f"- {f} ({r}): {n} bytes" for f, r, n in far]

    def write():
        with open(summary, "w", encoding="utf-8", newline="\n") as f:
            f.write("\n".join(lines) + "\n")
    write()
    print(f"{len(picked)} functions queued; summary: {os.path.relpath(summary, p.root)}")
    try:
        for i, (n, func, rel, tag, sym) in enumerate(picked):
            print(f"\n=== {i + 1}/{len(picked)}  {func}  ({rel}{'' if n == FAR else f', {n} bytes differ'})", flush=True)
            cmd = [sys.executable, os.path.abspath(__file__), rel, func, "--project", p.root, "--rounds", str(a.rounds),
                   "--batch", str(a.batch), "--near", str(a.near), "--skip-far"] + (["--types"] if a.types else []) + \
                  (["--seed", str(a.seed)] if a.seed is not None else []) + (["--sym", sym] if sym else [])
            res = {}
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
            for ln in proc.stdout:
                if ln.startswith("RESULT "):
                    try:
                        res = json.loads(ln[7:])
                    except ValueError:
                        pass
                else:
                    print("   " + ln.rstrip(), flush=True)
            proc.wait()
            fmt = lambda v: "-" if v is None else f"{v:.4g}"
            if not res:
                lines.append(f"| {func} | {rel} | - | - | failed (exit {proc.returncode}) | - |")
            else:
                result = "**EXACT**" if res.get("best") == 0 and res.get("changed") else \
                    "already matches" if res.get("status") == "MATCH" else \
                    "wrong reference target (fix by hand)" if res.get("status") == "WRONGREF" else \
                    "dropped: not a near miss" if res.get("far") else \
                    "improved" if res.get("best") is not None and res.get("start") is not None and res["best"] < res["start"] \
                    else "no gain"
                lines.append(f"| {func} | {rel} | {fmt(res.get('start'))} | {fmt(res.get('best'))} | {result} | {tag}.md |")
            write()
    except KeyboardInterrupt:
        lines.append("\nStopped by Ctrl+C.")
        write()
        print("\nstopped")
    finally:
        if os.path.exists(tfile):                     # keep a copy with the summary; targets not run stay queued
            try:
                shutil.copy2(tfile, os.path.join(notes, f"PERMUTER_TARGETS_{stamp}.done.txt"))
                if left:
                    with open(tfile, "w", encoding="utf-8", newline="\n") as f:
                        f.write("# targets not run yet (tools/permuter/permute.py --auto)\n" + "\n".join(left) + "\n")
                else:
                    os.remove(tfile)
            except OSError:
                pass
        print(f"summary: {os.path.relpath(summary, p.root)}")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    ap.add_argument("file", nargs="?")
    ap.add_argument("function", nargs="?")
    ap.add_argument("--sym")
    ap.add_argument("--rounds", type=int, default=30)
    ap.add_argument("--batch", type=int, default=20)
    ap.add_argument("--seed", type=int)
    ap.add_argument("--types", action="store_true")
    ap.add_argument("--near", type=int, default=NEAR)
    ap.add_argument("--list", nargs="?", const=40, type=int, metavar="N")
    ap.add_argument("--auto", type=int, metavar="N")
    ap.add_argument("--again", action="store_true", help="--auto: also redo functions that already have a report")
    ap.add_argument("--skip-far", action="store_true", help=argparse.SUPPRESS)
    p = dt_config.Project()
    a = ap.parse_args()
    if a.auto:
        return auto(p, a)
    if a.list:
        return list_candidates(p, a.list, a.near)
    if not a.file or not a.function:
        sys.exit("give <file> <function>, or --list / --auto (see --help)")
    permute(p, a)


if __name__ == "__main__":
    main()
