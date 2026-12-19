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

Not supported yet: binaries that were post-processed after linking (for example with BBT basic-block
reordering) need a layout-aware comparison.

## 4. The anti-cheat (when an AI agent works on the project)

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

Agents can then drop questions in `tools/queue/ask_<id>.json`, so they read short answers instead of whole
files. A shell-less session can write `tools/queue/run_<id>.txt`, one allow-listed command per line.
The model's answers are hints, never evidence.
