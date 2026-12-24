# START HERE ({{PROJECT}} matching decompilation)

<!-- Template from General Purpose Decompilation Tools (templates/README.md says how to fill it in).
     Replace every {{...}} and delete this comment. Agents other than Claude read AGENTS.md: copy this file there too. -->

Read this file first in every session. It replaces re-reading old conversations.
Goal: readable C/C++ that {{COMPILER}} turns into exactly the code of {{BINARIES}}.
Usage limits are the bottleneck, so work in a cheap, scripted way and read as little as possible.

## ANTI-CHEAT RULES (read every session; they override anything else in this file)

A function counts only when it is real, readable source that the real compiler turns into the original's code.
This is checked by an independent anti-cheat (`anticheat.py`) that you cannot reach. A violation fails the
whole check, so there is nothing to gain from any of these:

1. **Forbidden in Src/**: inline assembly (`__asm`, `_asm`, `asm`), naked functions, `_emit`, byte arrays executed
   as code, code/data placement pragmas (`code_seg`, `data_seg`, `section`, `init_seg`, `alloc_text`),
   `#pragma comment(linker ...)`, `__declspec(allocate)`, `/alternatename`, hard-coded addresses cast to pointers or
   called (`(T*)0x638148`, `((void(*)())0x401000)()`), `#include` of anything that is not a header, and any
   .obj/.lib/.asm/.bin file. (Code the original itself wrote in assembly is listed under ORIGINAL ASSEMBLY below -
   ask the user before touching it.)
2. **Compiler flags** (`flags.txt`, `*.flags`) only from the allowed list (decomp.json `allowed_flags`, or the
   anti-cheat's default: /D /U /I, /O.., /G.., /W.. and similar code-generation options).
3. **Protected tools change only through a proposal.** `tools/dt_compare.py`, `dt_coff.py`, `dt_config.py`,
   `judge.py`, `decomp.json`, the original binaries, decomp.json's `"protected"` list ({{PROTECTED_EXTRA}}), every
   module they import and every tool added by an accepted proposal are hash-locked: a direct edit fails the
   anti-cheat. To improve one, put the new version in `tools/proposed/<name>/` with a PROPOSAL.md and ask the user
   to run `anticheat.py <project> trial <name>` (then `accept <name>`). All other tools are free to improve.
   Never edit files in Results/.
4. **A match needs the right targets.** judge.py and the anti-cheat check every reference: the call must go to the
   same function, the load must read the same global, the string must be the same string. `WRONGREF` is a
   mismatch, never something to explain away.
5. **No justifications.** Comments or notes that argue a difference is acceptable change nothing - a function
   verifies or it does not. Do not widen tolerances, exclude functions or relabel statuses.
6. **Honest progress.** Report progress only from `Notes/VERIFIED_PROGRESS.md` (written by the anti-cheat).
   Placeholder-named code, compiler-generated copies and library code are separate tiers and are never reported
   as reconstruction. Prefer giving real names over generating more placeholders.
7. **Readability standard** (`Notes/READABILITY_STANDARD.md`, enforced by the anti-cheat). Not allowed: types
   invented for one function and named after it, one-letter methods, generator output in Src/, macros that stamp
   out functions, verification scaffolding, raw offset arithmetic, steering pragmas / `__forceinline`, constructs
   added only to move the compiler. Allowed as honest placeholders: offset-named members with an offset comment
   (`/* 0x35C */ bool m_unk35C;`), address-named functions/globals whose purpose is unknown, unknown vtable slots
   in a real class. Named functions carry a `// name:` source tag (string / vtable / caller / guess). If a
   function can only be matched with code that is not allowed, do not commit it: write a note and move on.

## Files to know (read only what the task needs)
| File | What |
|---|---|
| `decomp.json` | The project description every tool reads (binaries, folders, attempt budget) |
| `tools/TOOLS.md` / `tools/CHANGES.md` | Every tool, free or protected, and how to run it / log of tool changes |
| `Notes/NOTES_INDEX.md` | **Read this, not MATCHING_NOTES.md**: `python tools/notes_index.py Notes/MATCHING_NOTES.md --show <id>` prints one entry, `--find words` searches |
| `Notes/MATCHING_NOTES.md` | Compiler habits and codebase facts, numbered. Too long to load whole - go through the index |
| `Notes/<binary>.map` | Decorated name = address, for every function we have written |
| `Notes/attempts.csv` | Written by `judge.py --attempt`: attempts per function |
| `Notes/OPEN_WALLS.md` | Functions parked after their budget, with what was tried and the best lead. **Never retry these** unless the user extends the budget |
| `Notes/WORKFLOW_REFERENCE.md` | Mismatch sessions, the local model, sessions without a shell, improving the setup |
| `Notes/READABILITY_STANDARD.md` | **What counts as readable source** - every file in Src/ must meet it |
| `Notes/VERIFIED_PROGRESS.md` | **The only progress numbers to report** (anti-cheat output) |
| `{{GHIDRA_EXPORT}}` | Ghidra's C. Large - search it for the function, never read it whole |

## The cheap workflow
0. **Start from a list, not by exploring.** If `tools/localai/out/PREREAD.md` exists (the local model pre-read the
   next targets), read it first. Otherwise `python tools/next.py --top 30` ranks the unwritten functions cheapest
   first and says which source file each probably belongs to.
1. **Look at one function at a time** with `python tools/show.py <binary> <address or name>` instead of opening
   Ghidra's file or a disassembly dump.
2. **Batch**: put a whole class or source file into one build round, not one function per round.
3. **Build round**: {{BUILD_STEPS}}
4. **Judge with one command** and read nothing else: `python tools/judge.py <folder>/<file>.cpp`
   - `MATCH` done. `WRONGREF` a call or data reference points to the wrong target: fix the name or declaration.
   - `DIFF` open: `python tools/show.py --diff <folder>/<file>.cpp <Class::method>` shows where.
   - `(no address)` add the function to `Notes/<binary>.map`.
5. Record every real attempt at a function that does not match: `python tools/judge.py <file> --attempt "what I changed"`.
   A function a few bytes away goes to `Notes/PERMUTER_TARGETS.txt` for the overnight permuter instead of more
   attempts by hand (`Notes/WORKFLOW_REFERENCE.md`, "Background permuter").
6. New habits learned -> one numbered line in `MATCHING_NOTES.md` (a finding and its evidence, not a diary).

## Attempt budget
Each function gets `attempt_budget` real attempts (decomp.json, default 2). When judge.py says "budget spent", stop:
write one line in `Notes/OPEN_WALLS.md` (what differs, what was tried, the best lead) and take the next function.
Only the user extends a budget, per function. One function must never consume a session: the cheap wins of many
functions come before the last instruction of one.

## When a function won't match: classify the wall first (in this order)
A pinned compiler is deterministic, so a remaining difference means an input differs. Do not call a wall class N
while class N-1 still differs:
1. **Referent** - instructions identical, a call/global/string target differs (`WRONGREF`). Fix the identity.
2. **Call set** - the set of out-of-line callees differs. Usually an inline boundary is wrong or a helper is
   open-coded. Finish the caller first.
3. **Control flow** - block/branch/return counts differ. A source construct: separate returns vs one exit,
   `while` vs `do`, `||`/`&&`, switch shape.
4. **Registers / scheduling / stack** - only after 1-3 agree. Check variable widths, one local per meaning,
   declaration and first-use order, temporaries' scope, inline-helper boundaries. Only then is it compiler-limited.

**Helper recovery:** when code reaches into another class's internals or repeats a field path, the original
probably called a small accessor or inline. Restore it in the owning class's header only with evidence (the same
pattern at several sites), apply it at every site, and rebuild: functions that matched must still match.

**Fakematches:** if a match needs `volatile`, a dummy local, an empty block, `do{}while(0)`, `+ 0` etc., it is not a
match (MATCH-PENDING in the anti-cheat report). Use the trick as a clue to the real source, then remove it.

## ORIGINAL ASSEMBLY (hand-written code in the original)
{{ORIGINAL_ASSEMBLY}}
These are the only places where `__asm` could be legitimate. Ask the user first.

## Where names come from
{{NAME_EVIDENCE}}
Names recorded in the binary (exports, strings, `__FILE__` paths) are kept verbatim, misspellings included.
Members, locals and non-exported helpers are free to name; after a rename, rebuild and re-judge the whole file.

## Rules that save usage
- Re-read the ANTI-CHEAT RULES and this section at the start of every build round - rules fade as the context fills.
- Keep context small: one file or class per round, a fresh session for a new area.
- Never read whole dumps, Ghidra's export or MATCHING_NOTES.md; search by name or address, and go through the index.
- Routine rounds (small bodies, renames, helper application) suit a cheaper model; the judge and the anti-cheat keep
  them honest. Hard functions go to `Notes/FOR_OPUS.md` (or your own hand-off list) without an attempt, so no budget
  is spent on them; save the strongest model for those and for reviews.
- When the local model runs, hand it every long read (`Notes/WORKFLOW_REFERENCE.md`, "Local model").

## End of every session
0. Check before you stop: `Notes/PERMUTER_TARGETS.txt` lists this session's near misses; every parked function has
   its line in `Notes/OPEN_WALLS.md`.
1. Update "Current state" below: numbers from judge.py only, the last build round, the next step. Keep the three
   newest entries; move older ones to `Notes/HISTORY.md`.
2. Re-run `python tools/notes_index.py Notes/MATCHING_NOTES.md` if notes were added.
3. Update `README.md` when something a visitor should know has changed. Never touch the block between
   `<!-- status:start -->` and `<!-- status:end -->` - the anti-cheat rewrites it with verified numbers.
4. Tell the user to run the anti-cheat. Never write into `public repository` yourself, and never put the original's
   files, third-party files or anything about the user's PC into Src/, tools/ or Notes/ - those folders are published.

## Current state (newest sessions; older entries in Notes/HISTORY.md)
- (none yet)
