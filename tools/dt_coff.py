#!/usr/bin/env python3
"""
dt_coff.py - readers for the two file formats of an x86 Windows matching decompilation:

    PE    the original executable or DLL: sections, exports, imports (IAT slot -> dll!name), reads by address
    Obj   a COFF object file from the compiler (MSVC, Intel C++ and compatible): sections, symbols,
          relocations, and the functions it defines
    read_map / Resolver   symbol -> address in the original, from the binary's exports and a map file
                          (`part-of-decorated-name = 0xADDRESS`, VA or RVA)

Python standard library only.
"""
import re, struct

REL32, DIR32, DIR32NB, SECTION, SECREL = 0x14, 0x06, 0x07, 0x0A, 0x0B


class PE:
    def __init__(self, path):
        self.path = path
        d = self.d = open(path, "rb").read()
        pe = struct.unpack_from("<I", d, 0x3c)[0]
        nsec = struct.unpack_from("<H", d, pe + 6)[0]
        optsz = struct.unpack_from("<H", d, pe + 20)[0]
        self.base = struct.unpack_from("<I", d, pe + 24 + 28)[0]
        self.size = struct.unpack_from("<I", d, pe + 24 + 56)[0]
        so = pe + 24 + optsz
        self.secs = []                                  # (name, rva, vsize, rawsize, rawptr, characteristics)
        for i in range(nsec):
            name, vs, va, rs, rp = struct.unpack_from("<8sIIII", d, so + 40 * i)
            ch = struct.unpack_from("<I", d, so + 40 * i + 36)[0]
            self.secs.append((name.rstrip(b"\0").decode("latin1"), va, vs, rs, rp, ch))
        dd = pe + 24 + 96
        self.exports, self.imports = {}, {}
        erva = struct.unpack_from("<I", d, dd)[0]
        if erva and self.r2o(erva) is not None:
            eo = self.r2o(erva)
            nn, af, an, ao = struct.unpack_from("<IIII", d, eo + 24)
            for i in range(nn):
                n = struct.unpack_from("<I", d, self.r2o(an) + 4 * i)[0]
                s = d[self.r2o(n):self.r2o(n) + 1024].split(b"\0")[0].decode("latin1")
                od = struct.unpack_from("<H", d, self.r2o(ao) + 2 * i)[0]
                self.exports[s] = self.base + struct.unpack_from("<I", d, self.r2o(af) + 4 * od)[0]
        irva = struct.unpack_from("<I", d, dd + 8)[0]
        o = self.r2o(irva) if irva else None
        while o is not None:
            ilt, _, _, name_rva, iat = struct.unpack_from("<IIIII", d, o)
            if not (ilt or iat):
                break
            dll = d[self.r2o(name_rva):self.r2o(name_rva) + 260].split(b"\0")[0].decode("latin1")
            lo, k = self.r2o(ilt or iat), 0
            while lo is not None:
                e = struct.unpack_from("<I", d, lo + 4 * k)[0]
                if not e:
                    break
                if e & 0x80000000:
                    nm = f"#{e & 0xFFFF}"
                else:
                    no = self.r2o(e)
                    nm = d[no + 2:no + 600].split(b"\0")[0].decode("latin1") if no is not None else "?"
                self.imports[self.base + iat + 4 * k] = (dll, nm)
                k += 1
            o += 20

    def r2o(self, rva):
        for _, va, vs, rs, rp, _ in self.secs:
            if va <= rva < va + max(vs, rs):
                return rva - va + rp if rva - va < rs else None
        return None

    def read(self, va, n):
        o = self.r2o(va - self.base)
        return self.d[o:o + n] if o is not None else b""

    def u32(self, va):
        b = self.read(va, 4)
        return struct.unpack("<I", b)[0] if len(b) == 4 else None

    def in_image(self, v):
        return self.base <= v < self.base + self.size

    def code_ranges(self):
        return [(self.base + va, self.base + va + max(vs, rs)) for _, va, vs, rs, rp, ch in self.secs if ch & 0x20000000]


class Obj:
    """COFF object: sections (raw bytes, relocations {offset: (symbol index, type)}), symbols, defined functions"""
    def __init__(self, path):
        self.path = path
        d = self.d = open(path, "rb").read()
        nsect, _, symptr, nsyms, optsz = struct.unpack_from("<HIIIH", d, 2)
        strtab = symptr + nsyms * 18
        def sname(raw):
            if raw[:4] == b"\0\0\0\0":
                o = strtab + struct.unpack_from("<I", raw, 4)[0]
                return d[o:d.index(b"\0", o)].decode("latin1")
            return raw.rstrip(b"\0").decode("latin1")
        self.sections = []
        for s in range(nsect):
            h = 20 + optsz + 40 * s
            name = d[h:h + 8].rstrip(b"\0").decode("latin1")
            rs, rp, relp = struct.unpack_from("<III", d, h + 16)
            nrel = struct.unpack_from("<H", d, h + 32)[0]
            ch = struct.unpack_from("<I", d, h + 36)[0]
            raw = d[rp:rp + rs] if rp else b"\0" * rs
            rels = {}
            for k in range(nrel):
                va, si, typ = struct.unpack_from("<IIH", d, relp + 10 * k)
                rels[va] = (si, typ)
            self.sections.append(dict(name=name, raw=raw, rels=rels, ch=ch))
        self.syms, self.funcs = {}, []
        i = 0
        while i < nsyms:
            o = symptr + 18 * i
            name = sname(d[o:o + 8])
            value, secnum, typ, scl, naux = struct.unpack_from("<IhHBB", d, o + 8)
            self.syms[i] = (name, value, secnum, scl)
            if secnum > 0 and (typ >> 4) == 2 and scl in (2, 3):          # function, external or static
                self.funcs.append((secnum - 1, value, name))
            i += 1 + naux
        self.funcs.sort()

    def func_range(self, k):
        """-> (section index, start, end) of function k (it ends where the next function of its section starts)"""
        sec, val, name = self.funcs[k]
        end = len(self.sections[sec]["raw"])
        for s2, v2, _ in self.funcs[k + 1:]:
            if s2 == sec and v2 > val:
                end = v2; break
        return sec, val, end

    def func_relocs(self, k):
        """-> [(offset in function, symbol name, type, addend from the raw field, symbol index)]"""
        sec, s, e = self.func_range(k)
        S = self.sections[sec]
        out = []
        for a, (si, t) in sorted(S["rels"].items()):
            if s <= a < e:
                addend = struct.unpack_from("<I", S["raw"], a)[0] if a + 4 <= len(S["raw"]) else 0
                out.append((a - s, self.syms.get(si, ("?",))[0], t, addend, si))
        return out


def read_map(path, base):
    """`text = 0xADDRESS` lines -> [(text, va)]; an address below the image base is an RVA"""
    out = []
    try:
        lines = open(path, encoding="utf-8", errors="replace").read().splitlines()
    except OSError:
        return out
    for ln in lines:
        ln = ln.split("#", 1)[0].strip()
        if "=" in ln:
            k, v = ln.rsplit("=", 1)
            try:
                v = int(v.strip(), 0)
            except ValueError:
                continue
            out.append((k.strip(), v if v >= base else v + base))
    return out


EMBED = re.compile(r"^(?:f|m|fn_|g_|FUN_|sub_|DAT_|s_)0*([0-9a-fA-F]{6,8})(?:$|[^0-9a-fA-F])")


class Resolver:
    """decorated symbol -> address in the original: exact map entry, export, map entry contained in the symbol, or
    an address written into a placeholder name (f4012a0, FUN_004012a0, g_63b950)"""
    def __init__(self, pe, map_entries=()):
        self.pe = pe
        self.patterns = list(map_entries)
        self.exact = dict(self.patterns)

    def address(self, sym):
        if sym in self.exact:
            return self.exact[sym]
        if sym in self.pe.exports:
            return self.pe.exports[sym]
        for k, v in self.patterns:
            if k and k in sym:
                return v
        ident = re.sub(r"^[?_@]+", "", sym).split("@")[0]
        m = EMBED.match(ident)
        if m:
            v = int(m.group(1), 16)
            if self.pe.in_image(v):
                return v
        return None


def pretty(sym):
    """decorated name -> Class::method (ctors, dtors and operator= included), best effort"""
    m = re.match(r"\?\?([0-9]|_[0-9A-Z])([^@]+)@", sym)
    if m:
        code, cls = m.groups()
        return {"0": f"{cls}::{cls}", "1": f"{cls}::~{cls}", "4": f"{cls}::operator="}.get(code, sym)
    m = re.match(r"\?([^@?]+)@@", sym)
    if m:
        return m.group(1)
    m = re.match(r"\?([^@?]+)@([^@]+)@", sym)
    return f"{m.group(2)}::{m.group(1)}" if m else sym.lstrip("_")
