#!/usr/bin/env python3
"""
notes_index.py - read long notes without loading them whole: a short index, then single entries.

Long notes files (compiler habits, open walls, findings) grow too big to read in every agent session. This tool
writes a short index of a Markdown file, so a session reads the index (a few KB) and then prints only the entries
it needs. It needs no decomp.json and works on any Markdown file.

    python tools/notes_index.py Notes/MATCHING_NOTES.md                    write Notes/NOTES_INDEX.md and print it
    python tools/notes_index.py Notes/OPEN_WALLS.md --out Notes/WALLS_INDEX.md   index another file
    python tools/notes_index.py Notes/OPEN_WALLS.md --print                print the index, write nothing
    python tools/notes_index.py Notes/MATCHING_NOTES.md --show 66 71       print entries 66 and 71
    python tools/notes_index.py Notes/MATCHING_NOTES.md --show "inline"    print the section(s) whose heading matches
    python tools/notes_index.py Notes/MATCHING_NOTES.md --find inline budget    entries containing all the words

An entry is a numbered note ("66. ...") or a "##"/"###"/"####" heading. The index lists each entry's id, line range,
size and first sentence (or its bold lead-in, "**like this**"). A heading section printed with --show includes the
numbered notes and subsections under it, up to the next heading of the same or a higher level.

Where the index goes: --out FILE; otherwise NOTES_INDEX.md next to the input when the input is MATCHING_NOTES.md;
otherwise the index is only printed. Re-run it whenever notes are added; never edit the index by hand.
"""
import argparse, os, re, sys

NUMBERED = re.compile(r"^(\d+)\.\s+(.*)")
HEADING = re.compile(r"^(#{2,4})\s+(.*)")


def entries(lines):
    """-> list of dict(id, title, head, start, end, size); start/end are 1-based, end inclusive"""
    marks = []
    in_code = False
    for i, line in enumerate(lines):
        if line.lstrip().startswith("```"):
            in_code = not in_code        # numbered lines inside code blocks are not notes
            continue
        if in_code:
            continue
        m = NUMBERED.match(line)
        h = HEADING.match(line)
        if m:
            marks.append((i, m.group(1), m.group(2), 0))
        elif h:
            marks.append((i, "#", h.group(2), len(h.group(1))))
    out = []
    for k, (i, ident, first, level) in enumerate(marks):
        end = marks[k + 1][0] if k + 1 < len(marks) else len(lines)
        text = " ".join(x.strip() for x in lines[i:min(end, i + 4)])
        text = re.sub(r"^(\d+\.|#+)\s+", "", text)
        bold = re.match(r"\*\*(.+?)\*\*", text)
        title = bold.group(1) if bold else re.split(r"(?<=[.:;])\s", text, maxsplit=1)[0]
        out.append(dict(id=ident, title=title.strip(" .*")[:118], head=first, level=level, start=i + 1, end=end,
                        size=sum(len(x) + 1 for x in lines[i:end])))
    return out


def section_end(ents, e, nlines):
    """a heading section runs to the next heading of the same or a higher level, past its notes and subsections"""
    for x in ents:
        if x["id"] == "#" and x["start"] > e["start"] and x["level"] <= e["level"]:
            return x["start"] - 1
    return nlines


def show(path, lines, ents, wants):
    for want in wants:
        if want.isdigit():
            hits = [e for e in ents if e["id"] == want]
        else:
            hits = [e for e in ents if e["id"] == "#" and want.lower() in e["head"].lower()]
        if not hits:
            print(f"(no entry '{want}' in {os.path.basename(path)})")
        for e in hits:
            end = section_end(ents, e, len(lines)) if e["id"] == "#" else e["end"]
            print(f"--- {os.path.basename(path)} lines {e['start']}-{end}")
            print("\n".join(lines[e["start"] - 1:end]))


def find(lines, ents, words):
    words = [w.lower() for w in words]
    n = 0
    for e in ents:
        body = " ".join(lines[e["start"] - 1:e["end"]]).lower()
        if all(w in body for w in words):
            print(f"{e['id'] if e['id'] != '#' else 'section':>7}  L{e['start']}-{e['end']}  {e['title']}")
            n += 1
    if not n:
        print("(no entry contains all of: " + " ".join(words) + ")")


def index_text(path, lines, ents, rel):
    total = sum(len(x) + 1 for x in lines)
    out = [f"# Index of {os.path.basename(path)} ({total // 1024} KB, {len(ents)} entries)", "",
           "Made by tools/notes_index.py - do not edit; re-run it after adding notes. Read an entry with",
           f"`python tools/notes_index.py {rel} --show <number or heading words>`.", "",
           "| Entry | Lines | Size | First sentence |", "|---|---|---:|---|"]
    for e in ents:
        ident = e["id"] if e["id"] != "#" else "section"
        out.append(f"| {ident} | {e['start']}-{e['end']} | {e['size'] / 1024:.1f} KB | {e['title'].replace('|', '/')} |")
    return "\n".join(out) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description="Index a Markdown notes file and print single entries.",
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    ap.add_argument("notes", help="the Markdown file")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--show", nargs="+", metavar="ID", help="entry numbers or heading words to print")
    g.add_argument("--find", nargs="+", metavar="WORD", help="list the entries that contain all these words")
    g.add_argument("--print", action="store_true", help="print the index without writing it")
    ap.add_argument("--out", help="where to write the index (default: NOTES_INDEX.md for MATCHING_NOTES.md)")
    a = ap.parse_args(argv)

    if not os.path.isfile(a.notes):
        sys.exit(f"{a.notes}: no such file")
    with open(a.notes, encoding="utf-8", errors="replace") as f:
        lines = f.read().splitlines()
    ents = entries(lines)
    if a.show:
        return show(a.notes, lines, ents, a.show)
    if a.find:
        return find(lines, ents, a.find)

    text = index_text(a.notes, lines, ents, a.notes.replace("\\", "/"))
    out = a.out
    if not out and not a.print and os.path.basename(a.notes).upper() == "MATCHING_NOTES.MD":
        out = os.path.join(os.path.dirname(a.notes) or ".", "NOTES_INDEX.md")
    if out and not a.print:
        with open(out, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        print(f"(index written to {out})")
    print(text)


if __name__ == "__main__":
    main()
