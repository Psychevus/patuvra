#!/usr/bin/env python3
"""The notes of a GitHub release, from CHANGELOG.md (U-01 of the review of 0.27.0).

  tools/release/notes.py --version 0.28.0 [--since 0.27.0] [--tag v0.28.0] [ROOT]

Everything since the release before it that people could have: 0.26.0 was finished and never released by itself, so 0.27.0
came with both, and its notes on GitHub had only one of them, with five sentences that sent the reader to a section
"below" that was not there. --since: the last released version (publish.sh takes it from the public tags); without it the
newest one before this with release evidence. A path of this repository becomes a link to that file at the tag, because
on a release's page `docs/upgrade.md` leads nowhere. GitHub takes 125,000 characters: when it is more, the older sections
keep what they say before their first list of changes and "Before you upgrade", with a link to the rest.

Exit 1, and no notes, when something in them points at what is not there."""
from __future__ import annotations

import argparse
import re
import runpy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LIMIT = 120_000                                                # GitHub: 125,000 characters; some room for a hand's edit
HEADING = re.compile(r"^## (\d+\.\d+\.\d+)(?: \([^)]*\))?$")
KEPT = ("before you upgrade",)                                 # what a shortened section keeps
PATH = re.compile(r"(?<![\w/.\-\[`])(?<!\]\()(`?)((?:docs|release|tools|tests|templates|examples|host|poc|edge|pctl|console|deploy)/[\w./-]*\w|"
                  r"(?:README|SECURITY|CONTRIBUTING|CHANGELOG|THIRD_PARTY_NOTICES|CLA|NOTICE)\.md)\1(?![\w/(\]`])")
POINTER = re.compile(r"\b(?:below|above)\b", re.I)


def number(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in v.split("."))


def sections(text: str) -> dict[str, str]:
    """{version: what stands under its heading}, newest first as in the file."""
    out: dict[str, list[str]] = {}
    now = None
    for line in text.splitlines():
        if line.startswith("## "):
            m = HEADING.match(line)
            now = m[1] if m else None
            if now in out:
                raise ValueError(f"CHANGELOG.md has two sections for {now}")
            if now:
                out[now] = []
        elif now:
            out[now].append(line)
    return {v: "\n".join(lines).strip() for v, lines in out.items()}


def last_released(root: Path, before: str) -> str | None:
    """The newest version before this one whose release evidence is in the tree: only a released one has any."""
    known = [f.stem for f in (root / "release" / "evidence").glob("*.json") if re.fullmatch(r"\d+\.\d+\.\d+", f.stem)]
    return max((v for v in known if number(v) < number(before)), key=number, default=None)


def shortened(body: str, url: str) -> str:
    """The section's own words and what has to be known before an upgrade; the rest is one link away."""
    parts = re.split(r"(?m)^(?=### )", body)
    keep = [parts[0]] + [p for p in parts[1:] if p.splitlines()[0][4:].strip().lower().startswith(KEPT)]
    return "\n".join(p.strip() + "\n" for p in keep if p.strip()) + f"\nEverything else it changed: [CHANGELOG.md]({url})"


def linked(body: str, root: Path, base: str) -> str:
    """Paths of files and directories of the tree as links; not inside code blocks, inline code or links."""
    def link(m: re.Match) -> str:
        path = m[2]
        if not (root / path).exists():
            return m[0]
        kind = "tree" if (root / path).is_dir() else "blob"
        return f"[{m[1]}{path}{m[1]}]({base}/{kind}/{{tag}}/{path})"
    out, fence, code = [], False, False                       # code: the line before began an inline code and did not end it
    for line in body.splitlines():
        if line.lstrip().startswith("```"):
            fence, code = not fence, False
        elif not fence:
            begun = code and bool(line.strip())
            code = begun ^ bool(line.count("`") % 2)
            if not line.startswith("    ") or line.lstrip().startswith(("*", "-")):
                line = PATH.sub(lambda m: m[0] if begun ^ bool(m.string.count("`", 0, m.start()) % 2) else link(m), line)
        out.append(line)
    return "\n".join(out)


def sentences(body: str) -> list[str]:
    """One for each sentence, a list's item on its own; a version's dots end none."""
    flat = re.sub(r"\n(?!\s*(?:[*-]|#|\n|\d+\.\s))[ \t]*", " ", body)
    return [s for line in flat.splitlines() for s in re.split(r"(?<=[.:;!?])\s+(?=[A-Z`*\"(])", line) if s.strip()]


def problems(body: str, versions: list[str], root: Path, has: set[str]) -> list[str]:
    """What the notes send the reader to and is not there: a version "below", a document of this repository."""
    out = []
    for s in sentences(body):
        for p in POINTER.finditer(s):                           # the version named last before the word is the one it means
            named = re.findall(r"(?<![\w.])\d+\.\d+\.\d+(?![\w.]*\w)", s[:p.start()])[-1:]
            out += [f"{v} is not in these notes: {s.strip()[:120]}" for v in named if v in has and v not in versions]
    for m in PATH.finditer(body):
        if m[2].endswith(".md") and not (root / m[2]).exists():
            out.append(f"{m[2]} is no document of this release")
    return sorted(set(out))


def build(root: Path, version: str, since: str | None, tag: str, repository: str) -> tuple[str, list[str], list[str]]:
    """(the notes, the versions in them, what is wrong with them)."""
    have = sections((root / "CHANGELOG.md").read_text(encoding="utf-8"))
    if not have.get(version):
        raise ValueError(f"CHANGELOG.md has no section for {version}")
    if since is None:
        raise ValueError(f"which release came before {version} is not known: --since")
    if number(since) >= number(version):
        raise ValueError(f"{since} is not older than {version}")
    versions = sorted((v for v in have if number(v) <= number(version) and number(v) > number(since)),
                      key=number, reverse=True)
    change = f"{repository}/blob/{{tag}}/CHANGELOG.md"

    def text(short: set[str]) -> str:
        out = []
        for v in versions:
            body = shortened(have[v], change) if v in short else have[v]
            out.append((f"## {v}\n\n" if v != version else "") + linked(body, root, repository))
        return "\n\n".join(out).replace("{tag}", tag) + "\n"
    short: set[str] = set()
    for v in [*sorted(versions[1:], key=number), version]:       # the oldest first
        if len(text(short)) <= LIMIT:
            break
        short.add(v)
    notes = text(short)
    bad = [x for v in versions for x in problems(have[v], versions, root, set(have))]
    if len(notes) > LIMIT:
        bad.append(f"{len(notes)} characters, and GitHub takes 125,000")
    return notes, versions, bad


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("root", nargs="?", type=Path, default=ROOT)
    ap.add_argument("--version", required=True)
    ap.add_argument("--since")
    ap.add_argument("--tag")
    a = ap.parse_args(argv)
    for v in filter(None, (a.version, a.since)):
        if not re.fullmatch(r"\d+\.\d+\.\d+", v):
            ap.error(f"{v} is no version")
    product = runpy.run_path(str(a.root / "pctl" / "product.py"))
    try:
        notes, versions, bad = build(a.root, a.version, a.since or last_released(a.root, a.version), a.tag or f"v{a.version}",
                                     product["PRODUCT"]["repository"] or "")
    except (OSError, ValueError) as e:
        print(f"notes: {e}", file=sys.stderr)
        return 1
    if bad:
        print("\n".join(f"notes: {b}" for b in bad), file=sys.stderr)
        return 1
    sys.stdout.write(notes)
    print(f"notes of {', '.join(versions)}: {len(notes)} characters", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
