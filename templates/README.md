# Agent rulebook templates

Starting files for a project that an AI coding agent works on. They hold the rules that keep the agent's work
honest and cheap: the anti-cheat rules, the readability standard, the attempt budget, and how to use the tools
without reading large files.

| Template | Copy it to | What it is |
|---|---|---|
| `CLAUDE.template.md` | `CLAUDE.md` in the project folder (and `AGENTS.md` for other agents) | The file the agent reads first in every session |
| `READABILITY_STANDARD.md` | `Notes/READABILITY_STANDARD.md` | What counts as readable source; the anti-cheat enforces the machine-checkable parts |
| `WORKFLOW_REFERENCE.md` | `Notes/WORKFLOW_REFERENCE.md` | The longer rules: mismatch sessions, the local model, sessions without a shell, improving the tools |

## Filling them in

Replace every `{{...}}`:

| Placeholder | Example |
|---|---|
| `{{PROJECT}}` | `My Game` |
| `{{COMPILER}}` | `Visual C++ 6.0 SP3` |
| `{{BINARIES}}` | `Original/game.exe` |
| `{{PROTECTED_EXTRA}}` | `build.bat` - your build scripts, as listed in decomp.json "protected" |
| `{{GHIDRA_EXPORT}}` | `decompiled/game.exe.c` |
| `{{BUILD_STEPS}}` | how the agent gets a build, e.g. "run `build.bat ui`; objects appear in `Results/`" or the queue file your build machine watches |
| `{{ORIGINAL_ASSEMBLY}}` | addresses where the original itself has hand-written assembly, or "none known" |
| `{{NAME_EVIDENCE}}` | where real names come from in this binary: exports, `Class::method` strings, `__FILE__` paths, vtables |
| `{{PROJECT_RECORDED_NAMES}}` | names this binary records that must stay verbatim, or delete the line |

Then also create the empty notes files the rules refer to: `Notes/MATCHING_NOTES.md`, `Notes/OPEN_WALLS.md` and
`Notes/HISTORY.md`, and run `python tools/notes_index.py Notes/MATCHING_NOTES.md` once notes exist.

Keep CLAUDE.md short: the agent reads it in every session, so every line costs usage every time. Move long sections
to WORKFLOW_REFERENCE.md and leave a one-line summary behind.
