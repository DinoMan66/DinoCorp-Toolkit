#!/usr/bin/env python3
"""
dt_ghidra.py - read the C export written by tools/ghidra/ExportDecompiled.java.

Each function in the export starts with a marker line:
    // ==== 00401a20  Class::method  (size 123 bytes)
index(path) -> {va: (first line, last line, Ghidra's name, size)}   (1-based lines, marker excluded)
"""
import os, re

MARK = re.compile(r"^// ==== ([0-9a-fA-F]{6,16})  (.+?)  \(size (\d+) bytes\)")
_cache = {}


def index(path):
    key = (path, os.path.getmtime(path) if os.path.exists(path) else 0)
    if key in _cache:
        return _cache[key]
    out, cur = {}, None
    if os.path.exists(path):
        with open(path, encoding="latin1") as f:
            n = 0
            for n, ln in enumerate(f, 1):
                m = MARK.match(ln)
                if m:
                    if cur:
                        out[cur[0]] = (cur[1], n - 1, cur[2], cur[3])
                    cur = (int(m.group(1), 16), n + 1, m.group(2), int(m.group(3)))
            if cur:
                out[cur[0]] = (cur[1], n, cur[2], cur[3])
    _cache[key] = out
    return out


def lines(path, first, last):
    with open(path, encoding="latin1") as f:
        return f.read().split("\n")[first - 1:last]


_names = {}


def names(by_va):
    """Ghidra name (and every shorter namespace suffix of it) -> address"""
    if id(by_va) not in _names:
        by_name = {}
        for k, v in by_va.items():
            parts = v[2].split("::")
            for i in range(len(parts)):
                by_name.setdefault("::".join(parts[i:]), k)
        _names[id(by_va)] = by_name
    return _names[id(by_va)]


def is_fragment(gname):
    """Ghidra entries that are not functions you write: switch-case pieces, import thunks, unwind funclets"""
    return ("switchD_" in gname or "::caseD_" in gname or ".DLL::" in gname.upper() or
            gname.startswith(("thunk_", "Unwind@", "Catch@", "_guard", "__security", "__CxxFrameHandler")))


def callees(body, by_va, self_va):
    """addresses of the functions a Ghidra C body calls (FUN_<va> or a Ghidra name that is unique in the export)"""
    by_name = names(by_va)
    out = []
    for m in re.finditer(r"((?:[A-Za-z_]\w*::)*~?[A-Za-z_]\w*)\s*\(", body):
        nm = m.group(1)
        addr = int(nm[4:], 16) if re.match(r"^FUN_[0-9a-fA-F]{6,16}$", nm) else by_name.get(nm)
        if addr and addr != self_va and addr in by_va and addr not in out:
            out.append(addr)
    return out
