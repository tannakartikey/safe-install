"""Build single-file/SKILL.md: the whole skill in one file, for sites that take a single SKILL.md.

Run from anywhere: python3 -I tools/single_file.py [--check]
It reads skills/safe-install and writes single-file/SKILL.md (or checks that it matches with --check). The text is
unchanged: the guides follow the main instructions, each under a heading with its file name, so every reference in the
text still finds its target.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SKILL = ROOT / "skills" / "safe-install"
OUT = ROOT / "single-file" / "SKILL.md"
GUIDES = [
    "searches", "code-from-outside", "how-to-review", "hide-keys", "lockfiles", "if-you-find-something", "checkup",
    "sweep", "good-practice", "active-threats",
]

NOTE = """> **Single-file edition.** This one file holds the whole skill: the main instructions first, then the ten guides
> they point to, each under a heading with its file name, such as `references/checkup.md`. There is no `references`
> folder: when the text says to read or follow a guide, go to its heading below. A guide's `SKILL.md` means the main
> instructions above it. The same skill as separate files, with its tests: https://github.com/tannakartikey/safe-install
"""


def main():
    main_text = (SKILL / "SKILL.md").read_text(encoding="utf-8")
    m = re.match(r"(---\n.*?\n---\n)(.*)", main_text, re.S)
    if not m:
        sys.exit("SKILL.md has no front matter")
    front, body = m.group(1), m.group(2)
    lines = body.split("\n")
    title = next(i for i, line in enumerate(lines) if line.startswith("# "))
    lines[title + 1:title + 1] = ["", NOTE.rstrip("\n")]
    parts = [front + "\n".join(lines).rstrip("\n") + "\n"]
    for name in GUIDES:
        text = (SKILL / "references" / f"{name}.md").read_text(encoding="utf-8")
        first, rest = text.split("\n", 1)
        if not first.startswith("# "):
            sys.exit(f"{name}.md doesn't start with a title")
        parts.append(f"\n---\n\n# `references/{name}.md`: {first[2:]}\n{rest.rstrip(chr(10))}\n")
    on_disk = sorted(p.stem for p in (SKILL / "references").glob("*.md"))
    if on_disk != sorted(GUIDES):
        sys.exit(f"guides on disk {on_disk} differ from the list {sorted(GUIDES)}")
    license_text = (SKILL / "LICENSE").read_text(encoding="utf-8").rstrip("\n")
    parts.append(f"\n---\n\n# License\n\n{license_text}\n")
    expected = "".join(parts)
    if "--check" in sys.argv[1:]:
        if not OUT.exists() or OUT.read_text(encoding="utf-8") != expected:
            sys.exit(f"{OUT.relative_to(ROOT)} is out of sync: run python3 -I tools/single_file.py")
        print(f"ok: {OUT.relative_to(ROOT)} is in sync ({len(expected)} bytes)")
        return
    OUT.parent.mkdir(exist_ok=True)
    OUT.write_text(expected, encoding="utf-8")
    print(f"wrote {OUT.relative_to(ROOT)}: {OUT.stat().st_size} bytes")


if __name__ == "__main__":
    main()
