#!/usr/bin/env python3
"""
dt_config.py - the project description every tool reads: decomp.json in the project folder.

A project folder looks like this (all names can be changed in decomp.json):

    MyGame/
      decomp.json         this file's input (copy decomp.example.json from the toolkit)
      Original/           the binaries you own and are matching (never published)
      Src/<folder>/       your reconstructed source, one folder per binary or per module
      Results/            compiler output: <folder>.<file>.obj per source file
      Notes/              maps, attempts, reports, notes
      decompiled/         Ghidra's C export (tools/ghidra/ExportDecompiled.java)
      tools/              this toolkit (or anywhere else: set DECOMP_PROJECT or use --project)

decomp.json keys (see decomp.example.json):
    binaries         {"name": "Original/file.exe"}   the binaries; "name" is how tools refer to them
    folders          {"<Src folder>": "<binary name>"}  which binary a Src folder belongs to
                     (a folder whose name equals a binary name needs no entry)
    source, results, notes, decompiled               folder names (defaults: Src, Results, Notes, decompiled)
    object_pattern   default "{folder}.{stem}.obj"
    map_pattern      default "Notes/{binary}.map"    lines `part-of-decorated-name = 0xADDRESS`
    ghidra_pattern   default "decompiled/{file}.c"   {file} = the binary's file name
    attempt_budget   real attempts per function before it is filed as limited (default 2)
    build            optional, for hostbuild.py / permuter: {"command": "...", "env": {...}}
"""
import json, os, sys

DEFAULTS = {"source": "Src", "results": "Results", "notes": "Notes", "decompiled": "decompiled",
            "object_pattern": "{folder}.{stem}.obj", "map_pattern": "Notes/{binary}.map",
            "ghidra_pattern": "decompiled/{file}.c", "attempt_budget": 2, "folders": {}, "binaries": {}}


def find_root(start=None):
    """the project folder: --project, DECOMP_PROJECT, or the first folder upwards with a decomp.json"""
    if "--project" in sys.argv:
        i = sys.argv.index("--project")
        if i + 1 < len(sys.argv):
            root = sys.argv[i + 1]; del sys.argv[i:i + 2]
            return os.path.abspath(root)
    if os.environ.get("DECOMP_PROJECT"):
        return os.path.abspath(os.environ["DECOMP_PROJECT"])
    d = os.path.abspath(start or os.getcwd())
    while True:
        if os.path.isfile(os.path.join(d, "decomp.json")):
            return d
        up = os.path.dirname(d)
        if up == d:
            sys.exit("no decomp.json found here or above - run from the project folder, or pass --project <folder>")
        d = up


class Project:
    def __init__(self, root=None):
        self.root = root or find_root()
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


def parse_source_arg(p, arg):
    """'folder/file.cpp' or 'Src/folder/file.cpp' -> (folder, stem)"""
    parts = [x for x in arg.replace("\\", "/").split("/") if x]
    if parts and parts[0].lower() == p.cfg["source"].lower():
        parts = parts[1:]
    if len(parts) != 2:
        sys.exit(f"{arg}: give <folder>/<file>.cpp, relative to {p.cfg['source']}")
    return parts[0], os.path.splitext(parts[1])[0]
