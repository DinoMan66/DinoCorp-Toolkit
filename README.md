# General Purpose Decompilation Tools

Tools for **matching decompilation** of 32-bit Windows programs built with Microsoft Visual C++ or Intel C++
(COFF object files): you rewrite a function in C/C++, compile it with the original compiler, and the tools
check that it produces exactly the original's machine code. They were built while working with AI coding
agents, so they also include an independent **anti-cheat** checker and a **local model** helper.

The tools contain no game code, data or addresses. Everything project-specific lives in your own
`decomp.json`. You need your own copy of the program you are matching.

**Status: early release (stage 1).** Already here: the comparison, judging, `next.py`, `show.py`, the
anti-cheat, the local-model watcher and the Ghidra export. Still to come: `preread.py`, `mapsuggest.py`,
`notes_index.py`, the permuter and the agent rulebook templates.

| Tool | What it does |
|---|---|
| `tools/judge.py` | Compares compiled functions with the original: bytes **and** the target of every call, import and data reference. Records attempts and enforces an attempt budget. `--selftest` proves it rejects a changed byte. |
| `tools/next.py` | Lists the cheapest unwritten functions, with a hint for the source file each one probably belongs to. |
| `tools/show.py` | Shows Ghidra's C and the disassembly for a function; `--diff` puts our function next to the original's. |
| `anticheat/anticheat.py` | Independent checker, kept outside the agent's reach: hashes the tools, scans the source for forbidden tricks and fakematches, re-verifies everything, writes honest progress tiers, and builds a publishable copy with personal information withheld. |
| `tools/localai/` | Lets a local llama.cpp model read large files for the agent, and run allow-listed tools for sessions that have no shell. |
| `tools/ghidra/` | Exports Ghidra's decompiled C of every function, in headless mode. |

See [HOWTO.md](HOWTO.md) to get started. Python 3.8+ with the standard library only; `capstone` is optional
(`py -m pip install capstone`) and gives better disassembly.

Licence: MIT. See [LICENSE](LICENSE).
