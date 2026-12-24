# How to use the toolkit

## 1. Set up a project folder

    MyGame/
      decomp.json      copy decomp.example.json and edit it
      Original/        the binaries you own (never publish these)
      Src/<folder>/    your reconstructed source
      Results/         compiler output: <folder>.<file>.obj
      Notes/           <binary>.map, attempts, reports
      decompiled/      Ghidra's export
      tools/           copy this repository's tools/ folder here
      CLAUDE.md        from templates/ (only when an AI agent works on the project, step 4)

In `decomp.json`, `binaries` names each binary and `folders` says which binary each Src folder belongs to.
To learn about the other keys, read the docstring of `tools/dt_config.py`.

## 2. Export Ghidra's C

1. Put the path of your Ghidra folder in `tools/ghidra/ghidra_path.txt`.
2. Run `tools\ghidra\export_decompiled.bat Original\game.exe`.

## 3. Build, then judge

Compile each source file with the original compiler (same version and flags) into
`Results/<folder>.<file>.obj`. Then tell the tools where the function lives in the original by adding a
line like this to `Notes/<binary>.map`:

    ?create@UIButton@@SAPAVUIElement@@XZ = 0x50F8B0

Then run:

    py tools\judge.py ui/button.cpp
    py tools\judge.py ui/button.cpp --attempt "what I changed"
    py tools\show.py --diff ui/button.cpp UIButton::create
    py tools\next.py --top 30

The judge reports one of three results for each function:
- `MATCH`: the bytes and every reference target are the same as in the original.
- `WRONGREF`: the bytes are the same, but a call or data reference points somewhere else. This is a real bug.
- `DIFF`: the bytes differ.

When a matched function reports unverified references (a call or global whose address is in no map yet), run
`py tools\mapsuggest.py`: it proposes the addresses from the functions that already match
(`Notes\map_suggestions.md`), and `--write` adds the ones confirmed by two or more functions to
`Notes\<binary>.symbols.map`.

### Host builds and the permuter (optional)

If the original compiler runs on your PC, describe its compile command once:

    py tools\hostbuild\hostbuild.py --setup          writes hostbuild.json - edit it for your compiler
    py tools\hostbuild\hostbuild.py --check ui       must reproduce your normal build of Src\ui exactly

`hostbuild.json` holds the command for one file as a list, with `{source}`, `{object}`, `{flags}` (the
folder's `flags.txt` and the file's `.flags`) and `{includes}` where they go; `--setup` writes an example and
the tool's help lists every key. Host builds go to `Results_host\` and never count.

Once a folder passes `--check`, the permuter can work on functions that are a few bytes away:

    py tools\permuter\permute.py --list                         near misses, closest first
    py tools\permuter\permute.py ui/button.cpp UIButton::create  rewrite one function until it matches
    py tools\permuter\permute.py --auto 10                       overnight: Notes\PERMUTER_TARGETS.txt, then the closest

It reports to `Notes\permuter\`. An exact result is a candidate: apply the change yourself, check that it reads
naturally and does the same thing, then build and judge normally.

Not supported yet: binaries that were post-processed after linking (for example with BBT basic-block
reordering) need a layout-aware comparison.

## 4. When an AI agent works on the project

### The rulebook

Copy the files in `templates/` into the project as `templates/README.md` describes (`CLAUDE.md`,
`Notes/READABILITY_STANDARD.md`, `Notes/WORKFLOW_REFERENCE.md`) and fill in the `{{...}}` placeholders. The agent
reads CLAUDE.md first in every session; it holds the anti-cheat rules, the attempt budget and the cheap workflow.

When the notes grow long, have the agent read them through the index instead of whole:

    py tools\notes_index.py Notes\MATCHING_NOTES.md              writes Notes\NOTES_INDEX.md
    py tools\notes_index.py Notes\MATCHING_NOTES.md --show 12    prints note 12
    py tools\notes_index.py Notes\MATCHING_NOTES.md --find inline budget

### The anti-cheat

1. Copy `anticheat/` to a folder the agent can never reach, such as `C:\AntiCheat`.
2. Review the tools, then run `py C:\AntiCheat\anticheat.py <project> baseline`.
3. After every session, run `py C:\AntiCheat\anticheat.py <project>`.

Only the numbers this script verifies count. It refreshes the README status block and builds
`<project>\public repository` for you to review and push yourself. To make sure your real name and handles
are never published, put them as patterns in `C:\AntiCheat\private_patterns.txt` (one regular expression
per line).

To change a protected tool, the agent writes `tools/proposed/<name>/` with a PROPOSAL.md. You then run
`trial <name>` and, if you agree, `accept <name>`.

## 5. Local model (optional)

1. Install llama.cpp's `llama-server`.
2. Edit the settings at the top of `tools\localai\start_local_ai.bat`.
3. Double-click it and leave the windows open.

The batch file first queues digests of the next functions (`tools\localai\preread.py`); they collect in
`tools\localai\out\PREREAD.md`, so a session starts from short summaries instead of Ghidra's output. Each build
request an agent queues pre-reads that folder's next functions too. Agents can also drop questions in
`tools/queue/ask_<id>.json`, or ask for digests and naming evidence of chosen functions with
`tools/queue/preread_<id>.txt`, so they read short answers instead of whole files. A shell-less session can write `tools/queue/run_<id>.txt`, one allow-listed command per line.
The model's answers are hints, never evidence.
