#!/usr/bin/env python3
"""
hostbuild.py - compile on this PC itself, for fast and repeated builds (the permuter above all).

Old compilers often run on a current PC, so builds that are repeated many times need not go through a virtual
machine or a slow build script. Your normal build stays the TRUSTED one: host builds go to Results_host/, which
judge.py and the anti-cheat never read by default, and nothing counts until a normal build verifies it.

    python tools/hostbuild/hostbuild.py --setup          write hostbuild.json (in the project folder) to edit
    python tools/hostbuild/hostbuild.py --check ui       build Src/ui here and compare with the normal build's objects
                                                         in Results/ - run it once per folder before trusting it
    python tools/hostbuild/hostbuild.py --check all      the same for every folder of Src, with a summary
    python tools/hostbuild/hostbuild.py ui               build one folder into Results_host/ (same object names)
    python tools/hostbuild/hostbuild.py ui/button.cpp    build one file
    python tools/hostbuild/hostbuild.py --watch          serve tools/queue/hostreq_<id>.txt ("<id> <time> <folder>"),
                                                         so an agent can ask for a host build; Results_host/DONE.txt

hostbuild.json (machine-specific: it names folders on this PC, so it is never published):
    command         the compile command for ONE file, as a list. Placeholders:
                      {compiler} the "compiler" value     {source} the file name (compiled in its own work folder)
                      {object} the object file to write   {folder} {stem} the Src folder and the file's stem
                      {flags} (a whole item) expands to the file's flags: Src/<folder>/flags.txt, then <file>.flags
                      {includes} (a whole item) expands to one "include_format" item per include folder
    compiler        path of the compiler executable
    include_format  how one include folder is passed (default "/I{dir}"; GCC style: "-I{dir}")
    includes        extra include folders (the source's own folder and Src/include always come first)
    path            folders put in front of PATH (the compiler's DLLs)
    env             extra environment variables, e.g. {"INCLUDE": "...", "LIB": "..."}
    path_map        {"C:\\\\stlport": "D:\\\\tools\\\\stlport"} when a path in a flags file lives elsewhere here
                    (a relative include folder in a flags file is taken from the project folder)
    extensions      source extensions to build (default [".cpp", ".c", ".cc", ".cxx"])
    jobs            compiles to run at once (default 4)

Each file is compiled in a temporary work folder of its own, under its own file name (compilers write .pdb/.idb
files next to themselves, and a file name can reach the object through __FILE__), so parallel builds never collide.
--check records the folders this PC reproduces in Results_host/CHECKED.json; the permuter warns about others.
Standard library only. Idea from decompdecomp, which runs period compilers natively.
"""
import argparse, concurrent.futures, datetime, glob, json, os, re, shutil, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.dirname(HERE)
sys.path.insert(0, TOOLS)
import dt_config, dt_coff as CO

EXAMPLE = {
    "compiler": "C:\\VC6\\Bin\\cl.exe",
    "command": ["{compiler}", "/nologo", "/c", "/O2", "/W3", "/D", "WIN32", "/D", "NDEBUG", "{flags}", "{includes}",
                "{source}", "/Fo{object}"],
    "include_format": "/I{dir}",
    "includes": [],
    "path": ["C:\\VC6\\Bin", "C:\\VC6\\Common\\MSDev98\\Bin"],
    "env": {"INCLUDE": "C:\\VC6\\Include", "LIB": "C:\\VC6\\Lib"},
    "path_map": {},
    "jobs": 4,
}
EXTENSIONS = [".cpp", ".c", ".cc", ".cxx"]


def config_path(p):
    return os.path.join(p.root, "hostbuild.json")


def out_dir(p):
    return os.path.join(p.root, "Results_host")


def load_config(p):
    path = config_path(p)
    if not os.path.exists(path):
        sys.exit(f"no {path} - run: python tools/hostbuild/hostbuild.py --setup")
    with open(path, encoding="utf-8") as f:
        cfg = json.load(f)
    if not isinstance(cfg.get("command"), list) or "{source}" not in cfg["command"] or \
            not any("{object}" in x for x in cfg["command"]):
        sys.exit("hostbuild.json: 'command' must be a list holding {source} and {object}")
    comp = cfg.get("compiler", "")
    if "{compiler}" in cfg["command"] and not (os.path.isfile(comp) or shutil.which(comp)):
        sys.exit(f"hostbuild.json: compiler not found: {comp!r}")
    return cfg


def environment(cfg):
    env = dict(os.environ)
    env["PATH"] = os.pathsep.join(list(cfg.get("path", [])) + [env.get("PATH", "")])
    env.update({k: str(v) for k, v in cfg.get("env", {}).items()})
    return env


def read_flags(path, cfg, root):
    """a flags file split into items, as the anti-cheat reads it; path_map applied, and a relative include folder
    made absolute from the project folder (each file is compiled in a work folder of its own)"""
    if not os.path.isfile(path):
        return []
    with open(path, encoding="latin1") as f:
        text = f.read().replace("\r", " ").replace("\n", " ")
    for a, b in cfg.get("path_map", {}).items():
        text = re.sub(re.escape(a), lambda m: b, text, flags=re.I)
    words, out = text.split(), []
    while words:
        w = words.pop(0)
        if w in ("/I", "-I") and words:
            d = words.pop(0)
            out += [w, d if os.path.isabs(d) else os.path.join(root, d)]
            continue
        m = re.match(r"^([/-]I)(.+)$", w)
        if m and not os.path.isabs(m.group(2)):
            w = m.group(1) + os.path.join(root, m.group(2))
        out.append(w)
    return out


def flag_files(source):
    """the flags files of a real source file: its folder's flags.txt, then <file>.flags"""
    return [os.path.join(os.path.dirname(source), "flags.txt"), source + ".flags"]


def command(cfg, p, source_name, obj, folder, stem, flags, includes):
    fmt = cfg.get("include_format", "/I{dir}")
    vals = dict(compiler=cfg.get("compiler", ""), source=source_name, object=obj, folder=folder, stem=stem)
    out = []
    for item in cfg["command"]:
        if item == "{flags}":
            out += flags
        elif item == "{includes}":
            out += [fmt.format(dir=d) for d in includes]
        else:
            out.append(item.format(**vals))
    return out


def compile_one(p, cfg, env, source, out_obj, folder=None, real=None):
    """compile `source` into out_obj -> (ok, log). `real` is the Src file it stands for (a permuter variant):
    the variant is compiled under the real file's name, with the real file's flags and include folders"""
    real = real or source
    folder = folder or os.path.basename(os.path.dirname(real))
    name = os.path.basename(real)
    stem = os.path.splitext(name)[0]
    work = tempfile.mkdtemp(prefix="hostbuild_")
    try:
        shutil.copy2(source, os.path.join(work, name))
        flags = []
        for ff in flag_files(real):
            flags += read_flags(ff, cfg, p.root)
        includes = [os.path.dirname(os.path.abspath(real)), os.path.join(p.src, "include")] + list(cfg.get("includes", []))
        obj = os.path.join(work, stem + ".obj")
        cmd = command(cfg, p, name, obj, folder, stem, flags, includes)
        try:
            r = subprocess.run(cmd, cwd=work, env=env, capture_output=True, text=True, errors="replace", timeout=600)
            log = (r.stdout or "") + (r.stderr or "")
        except (OSError, subprocess.TimeoutExpired) as ex:
            log = f"could not run the compiler: {ex}"
        log = "$ " + " ".join(cmd) + "\n" + log
        os.makedirs(os.path.dirname(out_obj), exist_ok=True)
        with open(os.path.splitext(out_obj)[0] + ".compile.txt", "w", encoding="utf-8", errors="replace") as f:
            f.write(log)
        if not os.path.isfile(obj):
            return False, log
        shutil.copy2(obj, out_obj)
        return True, log
    finally:
        shutil.rmtree(work, ignore_errors=True)


def sources_of(p, cfg, folder):
    exts = tuple(x.lower() for x in cfg.get("extensions", EXTENSIONS))
    d = os.path.join(p.src, folder)
    return sorted(f for f in glob.glob(os.path.join(d, "*")) if f.lower().endswith(exts) and os.path.isfile(f))


def build(p, cfg, folder, files=None, outdir=None, quiet=False):
    """build Src/<folder> (or the given files of it) -> {object name: ok}; objects named like the normal build"""
    env = environment(cfg)
    outdir = outdir or out_dir(p)
    files = files or sources_of(p, cfg, folder)
    os.makedirs(outdir, exist_ok=True)
    res = {}
    t0 = time.time()
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, int(cfg.get("jobs", 4)))) as ex:
        jobs = {}
        for f in files:
            obj = p.object_path(folder, os.path.splitext(os.path.basename(f))[0], outdir)
            jobs[ex.submit(compile_one, p, cfg, env, f, obj, folder)] = os.path.basename(obj)
        for j in concurrent.futures.as_completed(jobs):
            ok, log = j.result()
            res[jobs[j]] = ok
            if not ok and not quiet:
                last = [l for l in log.splitlines()[1:] if l.strip()][:3]
                print(f"  FAILED {jobs[j]}: " + " | ".join(last))
    if not quiet:
        print(f"{folder}: {sum(res.values())} of {len(res)} files compiled in {time.time() - t0:.1f} s"
              f" -> {os.path.relpath(outdir, p.root)}")
    return res


# ------------------------------------------------------------------------------------------- --check
def code_signature(path):
    """what the compiler produced: every code section's bytes and relocations (by symbol name), plus every data
    section's bytes - not timestamps, debug info or the compiler-version record"""
    obj = CO.Obj(path)
    out = []
    for s in obj.sections:
        if s["name"].lower().startswith((".debug", ".drectve")):
            continue
        rels = sorted((a, obj.syms.get(si, ("?",))[0], t) for a, (si, t) in s["rels"].items())
        out.append((s["name"], s["raw"], rels if s["ch"] & 0x20 else []))
    return out


def checked_file(p):
    return os.path.join(out_dir(p), "CHECKED.json")


def load_checked(p):
    try:
        with open(checked_file(p), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def check(p, cfg, folder):
    tmp = tempfile.mkdtemp(prefix="hostcheck_")
    try:
        res = build(p, cfg, folder, outdir=tmp)
        same = diff = missing = 0
        for name, ok in sorted(res.items()):
            if not ok:
                continue
            normal = os.path.join(p.results, name)
            if not os.path.isfile(normal):
                missing += 1
                continue
            if code_signature(os.path.join(tmp, name)) == code_signature(normal):
                same += 1
            else:
                diff += 1
                print(f"  DIFFERENT from the normal build: {name}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    failed = sum(1 for v in res.values() if not v)
    print(f"{folder}: {same} files identical to the normal build, {diff} different, {missing} not in "
          f"{os.path.relpath(p.results, p.root)} (build the folder normally first), {failed} failed to compile here")
    ok = bool(same) and not diff and not failed
    print("OK: this PC reproduces the normal build for this folder." if ok else
          "NOT trusted: host builds of this folder do not reproduce the normal build. Fix hostbuild.json "
          "(flags, compiler version, include folders) or keep using the normal build for it.")
    state = load_checked(p)
    state[folder] = {"ok": ok, "date": datetime.datetime.now().isoformat(timespec="seconds"),
                     "same": same, "different": diff, "failed": failed}
    os.makedirs(out_dir(p), exist_ok=True)
    with open(checked_file(p), "w", encoding="utf-8", newline="\n") as f:
        json.dump(state, f, indent=1)
    return ok


def setup(p):
    path = config_path(p)
    if os.path.exists(path):
        print(f"{path} exists - edit it by hand")
    else:
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            json.dump(EXAMPLE, f, indent=2)
        print(f"wrote {path} - an example for Visual C++ 6; edit it for your compiler")
    print("\nMake 'command' the same compile command your normal build uses for one file (the same base flags),")
    print("with {flags}, {includes}, {source} and {object} where those go. Keep the compiler outside the project")
    print("folder and never publish it. Then build a folder normally and run:")
    print("    python tools/hostbuild/hostbuild.py --check <that folder>")


def folders(p):
    out = []
    for d in sorted(glob.glob(os.path.join(p.src, "*"))):
        n = os.path.basename(d)
        if os.path.isdir(d) and n.lower() not in ("include", "zzperm"):
            out.append(n)
    return out


def watch(p, cfg):
    q = os.path.join(TOOLS, "queue")
    os.makedirs(q, exist_ok=True)
    os.makedirs(out_dir(p), exist_ok=True)
    print(f"host build watcher: {q}{os.sep}hostreq_*.txt  (Ctrl+C stops)")
    while True:
        for path in sorted(glob.glob(os.path.join(q, "hostreq_*.txt"))):
            time.sleep(1.0)
            try:
                with open(path, errors="replace") as f:
                    req = f.read().strip()
                os.remove(path)
            except OSError:
                continue
            w = req.split()
            print(f"request: {req}")
            state = "ERROR no such Src folder"
            if len(w) >= 3 and re.match(r"^[\w.-]+$", w[2]) and w[2] in folders(p):
                res = build(p, cfg, w[2])
                state = "OK" if res and all(res.values()) else \
                    "FAILED " + ",".join(n for n, ok in res.items() if not ok)[:200]
            with open(os.path.join(out_dir(p), "DONE.txt"), "w") as f:
                f.write(f"{req} {state}\n")
        time.sleep(2)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    ap.add_argument("target", nargs="?", help="a Src folder, or <folder>/<file>")
    ap.add_argument("--setup", action="store_true")
    ap.add_argument("--check", metavar="FOLDER")
    ap.add_argument("--watch", action="store_true")
    p = dt_config.Project()
    a = ap.parse_args()
    if a.setup:
        return setup(p)
    cfg = load_config(p)
    if a.check:
        todo = folders(p) if a.check.lower() == "all" else [a.check]
        todo = [f for f in todo if sources_of(p, cfg, f)]
        if not todo:
            sys.exit(f"nothing to check: no sources in {a.check}")
        ok = {}
        for f in todo:
            if len(todo) > 1:
                print(f"\n=== {f}")
            ok[f] = check(p, cfg, f)
        if len(todo) > 1:
            print("\nSummary: trusted for host builds: " + (", ".join(f for f in todo if ok[f]) or "none"))
            bad = [f for f in todo if not ok[f]]
            if bad:
                print("NOT trusted (use the normal build for these): " + ", ".join(bad))
        sys.exit(0 if all(ok.values()) else 1)
    if a.watch:
        return watch(p, cfg)
    if not a.target:
        sys.exit("give a Src folder or file (see --help)")
    t = a.target.replace("\\", "/").strip("/")
    if "/" in t:
        folder, stem = dt_config.parse_source_arg(p, t)
        files = [f for f in sources_of(p, cfg, folder) if os.path.splitext(os.path.basename(f))[0] == stem]
        if not files:
            sys.exit(f"{a.target}: no such source file")
        res = build(p, cfg, folder, files)
    else:
        if t not in folders(p):
            sys.exit(f"{t}: no such folder in {os.path.relpath(p.src, p.root)}")
        res = build(p, cfg, t)
    sys.exit(0 if res and all(res.values()) else 1)


if __name__ == "__main__":
    main()
