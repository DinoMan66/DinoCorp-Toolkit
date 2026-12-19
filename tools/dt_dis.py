#!/usr/bin/env python3
"""
dt_dis.py - x86 disassembly for the tools: capstone (pip install capstone) if installed, else GNU objdump, else none.

    disasm(code, va) -> [(address, bytes, "mnemonic operands")] in Intel syntax
    which()          -> "capstone" | "objdump" | None

This module must not be called dis.py: that name would hide Python's own 'dis' module, which capstone needs.
"""
import os, re, shutil, subprocess, sys, tempfile

for _mod in ("inspect", "dis"):            # load the standard modules before anything on the tools path can shadow them
    try:
        __import__(_mod)
    except Exception:
        pass
try:
    import capstone
    _CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
except Exception:
    _CS = None


def which():
    return "capstone" if _CS else ("objdump" if shutil.which("objdump") else None)


def disasm(code, va):
    if _CS:
        return [(i.address, bytes(i.bytes), f"{i.mnemonic} {i.op_str}".strip()) for i in _CS.disasm(code, va)]
    if shutil.which("objdump"):
        fd, path = tempfile.mkstemp(suffix=".bin"); os.close(fd)
        try:
            with open(path, "wb") as f:
                f.write(code)
            r = subprocess.run(["objdump", "-D", "-b", "binary", "-mi386", "-Mintel", f"--adjust-vma={va:#x}", path],
                               capture_output=True, text=True)
        finally:
            os.remove(path)
        out = []
        for ln in r.stdout.splitlines():
            m = re.match(r"^\s*([0-9a-f]+):\t([0-9a-f ]+?)\s*\t(.*)$", ln)
            if m:
                out.append((int(m.group(1), 16), bytes.fromhex(m.group(2).replace(" ", "")), re.sub(r"\s+", " ", m.group(3))))
            else:
                m = re.match(r"^\s*([0-9a-f]+):\t([0-9a-f ]+?)\s*$", ln)        # continuation of a long instruction
                if m and out:
                    a, b, t = out[-1]
                    out[-1] = (a, b + bytes.fromhex(m.group(2).replace(" ", "")), t)
        return out
    return [(va + i, code[i:i + 16], "(no disassembler: pip install capstone)") for i in range(0, len(code), 16)]


if __name__ == "__main__":
    print(which() or "no disassembler: run  py -m pip install capstone", file=sys.stderr)
