# General Purpose Decompilation Tools

Tools for **matching decompilation** of 32-bit Windows programs built with Microsoft Visual C++ or Intel C++
(COFF object files): you rewrite a function in C/C++, compile it with the original compiler, and the tools
check that it produces exactly the original's machine code. They were built while working with AI coding
agents, so they also include an independent **anti-cheat** checker and a **local model** helper.

Hello everyone. Since I'm working on my decompilation of Jurassic Park Operation Genesis, I thought it would be good to make a general purpose toolkit with the tools I built for it. I hope that this toolkit will help you and others with their own AI-assisted decompilation projects.

The tools contain no game code, data or addresses. Everything project-specific lives in your own
`decomp.json`. You need your own copy of the program you are matching.

**Status: early release (stage 2 done).** Here: the comparison, judging, `next.py`, `show.py`, `mapsuggest.py`,
`notes_index.py`, host builds, the permuter, the anti-cheat, the local model (watcher and pre-reads), the Ghidra
export and the agent rulebook templates. Still to come: more analysis tools (neighbours, mismatch groups, class fields, inline checks), a build queue for any compiler, library
identification, and comparison for binaries reordered after linking.

| Tool | What it does |
|---|---|
| `tools/judge.py` | Compares compiled functions with the original: bytes **and** the target of every call, import and data reference. Records attempts and enforces an attempt budget. `--selftest` proves it rejects a changed byte. |
| `tools/next.py` | Lists the cheapest unwritten functions, with a hint for the source file each one probably belongs to. |
| `tools/show.py` | Shows Ghidra's C and the disassembly for a function; `--diff` puts our function next to the original's. |
| `tools/mapsuggest.py` | Proposes map entries for references that cannot be checked yet, from what the functions that already match point to; writes only entries that two or more functions agree on. |
| `tools/hostbuild/` | Compiles on your own PC with a compile command you describe once (`hostbuild.json`), into `Results_host/`; `--check` confirms it reproduces your normal build first. |
| `tools/permuter/` | Tries mechanical rewrites of one nearly matching function (statement order, operand order, declaration spelling...) until it matches, unattended; `--auto` works through a list overnight. Never writes into your source. |
| `tools/notes_index.py` | Writes a short index of a long notes file, then prints single entries (`--show`) or searches them (`--find`), so an agent never loads the whole file. |
| `anticheat/anticheat.py` | Independent checker, kept outside the agent's reach: hashes the tools, scans the source for forbidden tricks and fakematches, re-verifies everything, writes honest progress tiers, and builds a publishable copy with personal information withheld. |
| `tools/localai/` | Lets a local llama.cpp model read large files for the agent, pre-read the next functions into short digests (`preread.py`), and run allow-listed tools for sessions that have no shell. |
| `tools/ghidra/` | Exports Ghidra's decompiled C of every function, in headless mode. |
| `templates/` | Starting rulebook for an AI agent: `CLAUDE.md` (anti-cheat rules, attempt budget, the cheap workflow), the readability standard and the workflow reference. |

Every tool, and whether it is protected or free to change, is listed in [tools/TOOLS.md](tools/TOOLS.md).

See [HOWTO.md](HOWTO.md) to get started. Python 3.8+ with the standard library only; `capstone` is optional
(`py -m pip install capstone`) and gives better disassembly.

Licence: MIT. See [LICENSE](LICENSE).
