#!/usr/bin/env python3
"""
dt_compare.py - the comparison: does a function in our object file produce the original's bytes?

compare_function(obj, k, pe, va, resolver) checks function k of a COFF object against the original at address va:

  1. every byte must be identical, except the 4-byte fields the linker fills in (the object's relocations);
     alignment padding after the last instruction is ignored;
  2. every relocated field must point to the SAME target as in the original:
       calls / jumps (REL32) and absolute references (DIR32) to a known symbol -> its address in the original
       (exports, the map file, addresses written into placeholder names);
       imports (__imp_X) -> the original's import slot for X;
       our own data (strings, constants) -> the same bytes at the original's target;
       labels in the same function (jump tables) -> the same place in the original function.
     A symbol whose address is not known yet is "unverified": reported, never counted as wrong.

Status: MATCH (bytes and targets right), WRONGREF (bytes right, a target wrong - a real bug byte matching alone
cannot see), DIFF (bytes differ: first offset and how many bytes have no counterpart). This module decides what
counts; keep it protected (the anti-cheat hashes it).
"""
import difflib, struct
import dt_coff as CO

PADDING = (b"\x8d\xbc\x27\x00\x00\x00\x00", b"\x8d\xb4\x26\x00\x00\x00\x00", b"\x8d\xb6\x00\x00\x00\x00",
           b"\x8d\xbf\x00\x00\x00\x00", b"\x8d\x74\x26\x00", b"\x8d\x76\x00", b"\x8d\x7f\x00", b"\x8d\x40\x00",
           b"\x89\xf6", b"\x8b\xc0", b"\x8b\xff", b"\x66\x90", b"\x90", b"\xcc")


def trim_padding(b, keep=1):
    """drop alignment filler after the last real instruction"""
    changed = True
    while changed and len(b) > keep:
        changed = False
        for p in PADDING:
            if b.endswith(p) and len(b) - len(p) >= keep:
                b = b[:-len(p)]; changed = True; break
    return b


def aligned_diff(a, b):
    sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
    return max(len(a), len(b)) - sum(x.size for x in sm.get_matching_blocks())


def _signed(v):
    return v - (1 << 32) if v & 0x80000000 else v


def _import_matches(sym, got):
    want = sym[6:]                                   # __imp_?Name@@... / __imp__Name@8 / __imp__name
    plain = want.lstrip("_").split("@")[0]
    return got in (want, want.lstrip("_"), plain)


def _our_data(obj, si, addend):
    """bytes our object defines at symbol si + addend (strings up to their NUL, other data up to 16 bytes without
    relocations of their own) - or None when the symbol is not data defined in this object"""
    name, value, secnum, scl = obj.syms.get(si, (None, 0, 0, 0))
    if not name or secnum <= 0:
        return None
    S = obj.sections[secnum - 1]
    if S["ch"] & 0x20:                              # code section: compared by address, not content
        return None
    raw, start = S["raw"], value + addend
    if name.startswith("??_C@") or name.startswith("$SG"):
        end = raw.find(b"\0", start)
        return raw[start:end + 1] if end >= 0 else raw[start:start + 64]
    n = 0
    while n < 16 and start + n < len(raw) and (start + n) not in S["rels"]:
        n += 1
    return raw[start:start + n] if n >= 4 else b""


def compare_function(obj, k, pe, va, res):
    sec, s, e = obj.func_range(k)
    S = obj.sections[sec]
    ours = trim_padding(S["raw"][s:e])
    theirs = pe.read(va, len(ours))
    relocs = [r for r in obj.func_relocs(k) if r[0] < len(ours)]
    masked = set()
    for off, sym, typ, add, si in relocs:
        if typ in (CO.REL32, CO.DIR32):
            masked.update(range(off, off + 4))
    out = dict(status="MATCH", size=len(ours), first=None, ndiff=0, bad=[], unverified=[], ok=0)
    diffs = [i for i in range(len(ours)) if (i >= len(theirs) or ours[i] != theirs[i]) and i not in masked]
    if diffs:
        a = bytes(0 if i in masked else x for i, x in enumerate(ours))
        b = bytes(0 if i in masked else x for i, x in enumerate(theirs))
        out.update(status="DIFF", first=diffs[0], ndiff=aligned_diff(a, b))
        return out
    for off, sym, typ, add, si in relocs:
        if typ not in (CO.REL32, CO.DIR32):
            continue
        field = struct.unpack_from("<I", theirs, off)[0]
        if typ == CO.REL32:
            target = (va + off + 4 + field) & 0xFFFFFFFF
        else:
            target = field
        name, value, secnum, scl = obj.syms.get(si, (sym, 0, 0, 0))
        if sym.startswith("__imp_"):
            got = pe.imports.get(field if typ == CO.DIR32 else target)
            if got and _import_matches(sym, got[1]):
                out["ok"] += 1
            else:
                out["bad"].append(f"{sym}: the original uses {got[0] + '!' + got[1] if got else hex(target)}")
            continue
        if secnum == sec + 1 and typ == CO.DIR32:    # a label in our own code section (jump table, static label)
            expected = va - s + value + add
            if expected == target: out["ok"] += 1
            else: out["bad"].append(f"{sym}+{add:#x}: label at {expected:#x}, the original {target:#x}")
            continue
        data = _our_data(obj, si, add if typ == CO.DIR32 else 0)
        if data is not None:
            if not data:
                out["unverified"].append((sym, target)); continue
            got = pe.read(target, len(data))
            if got == data: out["ok"] += 1
            else: out["bad"].append(f"{sym}: data differs ({data[:20]!r} vs {got[:20]!r})")
            continue
        addr = res.address(name or sym)
        if addr is None:
            out["unverified"].append((sym, target)); continue
        expected = (addr + (add if typ == CO.DIR32 else _signed(add))) & 0xFFFFFFFF
        if expected == target or (typ == CO.REL32 and addr == target):
            out["ok"] += 1
        else:
            out["bad"].append(f"{CO.pretty(sym)}: expected {expected:#x}, the original references {target:#x}")
    if out["bad"]:
        out["status"] = "WRONGREF"
    return out


def flip_test(obj, k, pe, va, res):
    """self-test: the same function with one original byte changed must NOT match (the checker must reject it)"""
    sec, s, e = obj.func_range(k)
    n = len(trim_padding(obj.sections[sec]["raw"][s:e]))
    masked = set()
    for off, *_ in obj.func_relocs(k):
        masked.update(range(off, off + 4))
    i = next((j for j in range(n) if j not in masked), None)
    if i is None:
        return True
    o = pe.r2o(va + i - pe.base)
    real = pe.d
    pe.d = real[:o] + bytes([real[o] ^ 0x01]) + real[o + 1:]
    try:
        return compare_function(obj, k, pe, va, res)["status"] != "MATCH"
    finally:
        pe.d = real
