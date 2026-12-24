# Workflow reference

<!-- Template from General Purpose Decompilation Tools. Copy it to Notes/WORKFLOW_REFERENCE.md. CLAUDE.md keeps
     the short rules; this file holds the full text, and it is just as binding. -->

## Mismatch sessions (walls)
A session devoted to functions that are written but do not match. Rules, in this order:
1. **Work by group.** Run `python tools/judge.py` over the whole build once and sort the `DIFF` lines by their first
   difference. Functions that differ in the same way usually share one cause: fix one, apply the same change to the
   others, and judge them all in one build.
2. **Classify the wall first** (CLAUDE.md, "When a function won't match"). Most "compiler" differences are source or
   build inputs.
3. **Budget.** `attempt_budget` real attempts per function (decomp.json; judge.py counts them with `--attempt`).
   When the budget is spent, write the state in `Notes/OPEN_WALLS.md` - what differs, what was tried, the best lead -
   and take the next function. Only the user extends a budget, per function.
4. **Never commit a steering construct** (READABILITY_STANDARD.md, fakematches). An experiment may use one to learn
   something; Src/ keeps the plain form.
5. **Read what is already known first**: `notes_index.py Notes/MATCHING_NOTES.md --find <words>`, OPEN_WALLS.md.

## Background permuter (no usage)
`tools/permuter/permute.py` runs on the user's PC: it rewrites one function mechanically (statement and declaration
order, operand order, comparison and increment spellings), compiles the copies with tools/hostbuild and scores them.
Use it for functions one or two instructions away INSTEAD of spending attempts on them:
- **Choose its targets yourself:** whenever you park a near miss (at most 24 bytes differ - judge.py's DIFF line shows
  how many), add a line `<folder/file.cpp> <Class::method>` to `Notes/PERMUTER_TARGETS.txt` (a third word, part of the
  decorated name, picks one of several overloads). Functions further off need a source change, not permutations.
- **Overnight:** the user runs `python tools/permuter/permute.py --auto 10`. It takes PERMUTER_TARGETS.txt first, then
  the closest near misses of the last build, and writes `Notes/permuter/AUTO_<date>.md`. Read the summary first; open a
  function's report (`Notes/permuter/<file>__<function>.md`) only for EXACT.
- An EXACT result is a candidate: apply the diff to the real file yourself, check that it reads like something a
  programmer would write and still does the same thing (a statement swap can change behaviour), then build and judge.
- While `tools/queue/permuter.lock` exists, another permuter run is going on.

## Host builds
When the user has set up `tools/hostbuild` (hostbuild.json) and `--check`ed a folder, an agent may ask for a quick
build: write `tools/queue/hostreq_<id>.txt` holding `<id> <unix time> <folder>` and read `Results_host/` once
`Results_host/DONE.txt` names the request (the user runs `hostbuild.py --watch`). Host builds are for quick
iteration only: nothing counts until a normal build and the anti-cheat verify it, and progress is never reported
from `Results_host/`.

## Unverified references (map entries)
When matched functions have unverified references (judge.py `-v` lists them), run `python tools/mapsuggest.py`: it
lists the original's target for each reference whose address is unknown (`Notes/map_suggestions.md`). Only CONFIRMED
entries (two or more matched functions, all pointing to the same address) go into a map (`--write` adds them); a
single reference is not evidence. This raises how much is checked, not the match count.

## Local model (reads for you)
When `tools/localai/watch_ai.py` runs on the user's PC (`tools/localai/start_local_ai.bat`), a local model reads
project files there and writes short answers, so the text never enters your context.
- **Check before you read.** Before reading any input over about 8 KB yourself (a Ghidra function, notes, a log),
  ask the model instead and work on something else until the answer arrives. Read the input yourself only when the
  answer is not enough, and then only the lines it cites.
- **A question:** write `tools/queue/ask_<id>.json`:
  `{"id": "<id>", "question": "...", "files": ["decompiled/game.exe.c:100-400", "Notes/OPEN_WALLS.md"], "grep": "regex", "around": 12, "max_words": 250}`.
  The answer appears in `tools/localai/out/<id>.md`, usually within a minute or two.
- **Pre-reads (automatic):** `start_local_ai.bat` pre-reads next.py's top targets, and every build request
  (`tools/queue/request*.txt`, `round-NNN <time> <folder>`) makes the watcher pre-read that folder's next unwritten
  functions. Read `tools/localai/out/PREREAD.md` after every judged round and take the next batch from it.
- **Digests of the batch you chose:** write `tools/queue/preread_<id>.txt` holding `--va 0x401a20 0x402b00` (or
  `--folder <x> --top 20`; `<binary>:<address>` when there are several binaries) -> `tools/localai/out/pre_*.md`.
- **Naming evidence (documentation rounds):** `tools/queue/preread_<id>.txt` holding `--evidence 0x401a20 0x4d3de0`.
  For each function it collects every caller's use, the strings and callees, and at most two name candidates with
  the lines behind them -> `tools/localai/out/ev_*.md`. Open the cited lines before you rename anything.
- **Never wait for it.** Queue the questions for the next batch at the start of a round, then build.
- Answers are hints from a small model: never evidence for a name, a rule or a match, and never pasted into Src/ or
  the notes. Open the lines they cite and use what those lines show.
- If nothing appears within a few minutes, the watcher is not running: carry on without it.

## Sessions without a shell
Some sessions can read and write files but cannot run commands. Then the watcher runs the project's own tools:
write `tools/queue/run_<id>.txt` with one command per line (up to 40, for example `next.py --top 30`,
`show.py game 0x401a20`, `judge.py ui/button.cpp`, `notes_index.py Notes/MATCHING_NOTES.md --show 12`) and read
`tools/localai/out/run_<id>.txt`. Only allow-listed tools run (decomp.json `run_tools` adds your own), from the
project folder, with paths inside the project. Batch the commands: one write and one read instead of forty.

## Improving the setup (the tools are meant to grow)
When the same manual step comes up a third time, a check misses a kind of problem, or a tool's output wastes
reading, improve the tool or write a new one. That is real progress, not a detour. Two kinds of tools:
- **Free tools** (everything not protected): edit them directly. Add a line to `tools/TOOLS.md` for a new tool and
  one to `tools/CHANGES.md` for every change. A free tool never writes into Src/, Results/,
  `Notes/VERIFIED_PROGRESS.md` or `Notes/verified_functions.csv`.
- **Protected tools** (CLAUDE.md rule 3): write the new version to `tools/proposed/<name>/`, laid out as under
  tools/, with a PROPOSAL.md (what, why, the expected effect). The user runs `anticheat.py <project> trial <name>`,
  which shows every function whose verdict would change, and then `accept <name>`.
- Never loosen a check to get a function through.
