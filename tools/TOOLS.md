# Tools

Every tool in `tools/`, and whether it is **protected** (decides what counts; changes only through
`tools/proposed/<name>/` and the anti-cheat's `trial` / `accept`) or **free** (improve it directly). When you add a
tool, add a line here; log every change in `tools/CHANGES.md`. Run them with `python tools/<tool>.py ...`
(`py tools\<tool>.py ...` on Windows) from the project folder, or pass `--project <folder>`.

## Protected - decide what counts

| Tool | What it does |
|---|---|
| `judge.py` | Compares compiled functions with the original: bytes and the target of every call, import and data reference (MATCH / WRONGREF / DIFF). `--attempt` records attempts and enforces the budget; `--selftest` proves it rejects a changed byte |
| `dt_compare.py` | The comparison itself, used by judge.py and the anti-cheat |
| `dt_coff.py` | Reads COFF object files: sections, symbols, relocations |
| `dt_config.py` | Reads `decomp.json`, the project description every tool uses |

The anti-cheat also protects `decomp.json`, the original binaries and everything in decomp.json's `"protected"` list.

## Free - help with the work

| Tool | What it does |
|---|---|
| `next.py` | The cheapest unwritten functions, ranked by size and unknown callees, with the source file each probably belongs to (`--top`, `--folder`, `--max-size`, `--json`) |
| `show.py` | One function: Ghidra's C and the original's disassembly; `--diff <file> <Class::method>` puts ours next to it |
| `mapsuggest.py` | Map entries for references that cannot be checked yet: compares a build, takes the original's target of each unknown reference in functions that MATCH, reports to `Notes/map_suggestions.md`; `--write` adds entries two or more functions agree on to `Notes/<binary>.symbols.map` |
| `hostbuild/hostbuild.py` | Compile on this PC (`hostbuild.json`: the compile command for one file): `--setup`, `--check <folder>` / `--check all` against the normal build, `<folder>` or `<folder>/<file>`, `--watch` for `queue/hostreq_<id>.txt`; results in `Results_host/`, never counted |
| `permuter/permute.py` | Mechanical rewrites of one function until it matches, built with hostbuild (no AI usage): `--list` near misses of the last build, `--auto N` overnight from `Notes/PERMUTER_TARGETS.txt` then the closest; reports in `Notes/permuter/`; never writes Src/ or Results/ |
| `notes_index.py` | A short index of a long notes file (`Notes/NOTES_INDEX.md`); `--show <id>` prints one entry, `--find words` searches - read notes through this, not whole |
| `dt_dis.py` | x86 disassembly for the other tools: capstone when installed, otherwise GNU objdump |
| `dt_ghidra.py` | Reads Ghidra's C export: functions by address and by name |
| `ghidra/export_decompiled.bat` + `ExportDecompiled.java` | Headless Ghidra export of every function's C |
| `localai/preread.py` | The local model's digests: of next.py's top targets (`localai/out/PREREAD.md`, run by `start_local_ai.bat` and after every build request), of chosen functions (`--va`), and naming evidence for placeholders (`--evidence`, `out/ev_*.md`); a session asks via `queue/preread_<id>.txt` |
| `localai/watch_ai.py` + `start_local_ai.bat` | A local model reads files for the agent (`queue/ask_<id>.json`) and runs allow-listed tools for sessions without a shell (`queue/run_<id>.txt`); answers are hints, not evidence |

## Agent rulebook

`templates/` (next to `tools/` in this repository) holds the starting CLAUDE.md, readability standard and workflow
reference for a project; `templates/README.md` says how to fill them in.
