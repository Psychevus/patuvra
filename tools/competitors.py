#!/usr/bin/env python3
"""How this platform compares with others, from their own sources: the record is release/competitors.json, the page docs/comparison.md.

  tools/competitors.py tags               asks every project for its newest release tag and names what was released since
  tools/competitors.py fetch DIR          the source of every recorded tag, into DIR/NAME (git clone --depth 1)
  tools/competitors.py verify DIR         every cell against that source: what it says is there has to be there, and what it
                                          says is missing may be named nowhere but in the files it sets apart, each with its reason
  tools/competitors.py check [--within N] the record is whole, the page is made from it, and (N) it was read N days ago at most
  tools/competitors.py render             writes the page

A cell says how a project does something and where that stands: a file of its tagged source and words that are in it. "No" is a
claim too: it holds the words that were searched for. What was tried by hand carries the date and what was seen (docs/comparison.md
says how). Nothing here runs anything of the projects it reads."""
from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RECORD = ROOT / "release" / "competitors.json"
PAGE = ROOT / "docs" / "comparison.md"
HAS = {"yes": "yes", "part": "in part", "paid": "paid", "no": "no", "n/a": "does not apply"}
SOURCE = {".php", ".ts", ".tsx", ".rb", ".go", ".md", ".sh", ".yml", ".yaml", ".json", ".toml", ""}
# what is not the project's own word about itself: what it installs, its words in other languages, its tests, settings of its tools
APART = re.compile(r"(^|/)(\.[^/]+|node_modules|vendor|lang|locales|public|fonts|svgs?)/"
                   r"|(^|/)(pnpm-lock\.yaml|package-lock\.json|composer\.lock|yarn\.lock|go\.sum|HISTORY\.md|CHANGELOG\.md)$"
                   r"|(^|/)tests?/|\.test\.tsx?$|_test\.(go|rb)$|service-templates[^/]*\.json$")
TAG = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)$")


def newest(tags: list[str]) -> str:
    """The newest release tag; what carries a suffix (a candidate, a nightly) is none."""
    known = [(tuple(map(int, m.groups())), t) for t in tags if (m := TAG.match(t))]
    return max(known)[1] if known else ""


def remote_tags(repo: str) -> list[str]:
    out = subprocess.run(["git", "ls-remote", "--tags", "--refs", "--", repo], capture_output=True, text=True, timeout=120, check=True).stdout
    return [line.rsplit("refs/tags/", 1)[1] for line in out.splitlines() if "refs/tags/" in line]


def outdated(record: dict, tags=remote_tags) -> list[str]:
    said = []
    for p in record["projects"]:
        now = newest(tags(p["repo"]))
        if now != p["tag"]:
            said.append(f"{p['name']}: {now or 'no release tag'} is there, {p['tag']} was read")
    return said


def problems(record: dict) -> list[str]:
    """What is missing or contradicts itself in the record."""
    out, ids = [], [p["id"] for p in record["projects"]]
    for p in record["projects"]:
        out += [f"{p['id']}: {k} is missing" for k in ("name", "repo", "tag", "commit", "released", "licence", "is") if not p.get(k)]
    seen = set()
    for r in record["rows"]:
        if r["id"] in seen:
            out.append(f"{r['id']}: twice")
        seen.add(r["id"])
        own = r.get("here") or {}
        if own.get("has") not in HAS or not own.get("how"):
            out.append(f"{r['id']}: nothing is said of this platform")
        if own.get("has") in ("no", "part") and not own.get("why"):
            out.append(f"{r['id']}: a gap of ours without a reason or a plan (why)")
        out += [f"{r['id']}: {w} is not in the tree" for w in own.get("where", []) if not (ROOT / w).is_file()]
        if own.get("has") in ("yes", "part") and not own.get("where"):
            out.append(f"{r['id']}: nothing shows what is said of this platform")
        for i in ids:
            c = (r.get("cells") or {}).get(i)
            if not c or c.get("has") not in HAS:
                out.append(f"{r['id']}: no word about {i}")
            elif c["has"] == "no" and not (c.get("searched") or c.get("where")):
                out.append(f"{r['id']}, {i}: a no that names nothing it was searched by")
            elif c["has"] in ("yes", "part", "paid") and not (c.get("where") and c.get("says") and c.get("how")):
                out.append(f"{r['id']}, {i}: a claim without its place, its words or how")
            elif c["has"] == "n/a" and not c.get("how"):
                out.append(f"{r['id']}, {i}: does not apply, and does not say why")
        out += [f"{r['id']}: {i} is no project of the record" for i in r.get("cells", {}) if i not in ids]
    return out


def sources(tree: Path):
    for f in sorted(tree.rglob("*")):
        name = f.relative_to(tree).as_posix()
        if f.suffix in SOURCE and not APART.search(name) and not f.is_symlink() and f.is_file():
            yield name, f


def verify(record: dict, trees: Path) -> list[str]:
    """Each cell against the source it names. The files are read, never run."""
    out = []
    for p in record["projects"]:
        tree, asked = trees / p["id"], []
        if not tree.is_dir():
            out.append(f"{p['id']}: no source at {tree} (fetch)")
            continue
        for r in record["rows"]:
            c = r["cells"][p["id"]]
            if c.get("where"):
                f = tree / c["where"]
                if not f.is_file():
                    out.append(f"{r['id']}, {p['id']}: {c['where']} is not in {p['tag']}")
                elif not re.search(c["says"], f.read_text(encoding="utf-8", errors="replace"), re.I):
                    out.append(f"{r['id']}, {p['id']}: {c['where']} does not say {c['says']!r}")
            if c.get("searched"):
                asked.append((r["id"], re.compile(c["searched"], re.I), set(c.get("apart", {}))))
        for name, f in sources(tree) if asked else ():
            text = f.read_text(encoding="utf-8", errors="replace")
            out += [f"{rid}, {p['id']}: said to be missing, and {name} names it: {m.group(0)!r}"
                    for rid, rx, apart in asked if name not in apart and (m := rx.search(text))]
    return out


def cell(c: dict) -> str:
    how = c.get("how", "")
    return HAS[c["has"]] + (f": {how}" if how else "") + (f" [tried {c['tried']}]" if c.get("tried") else "")


def render(record: dict) -> str:
    ps = record["projects"]
    out = [record["intro"].strip(), "",
           "| Project | Read at | Released | Licence | What it is |", "|---|---|---|---|---|",
           *(f"| [{p['name']}]({p['repo']}) | {p['tag']} (`{p['commit'][:12]}`) | {p['released']} | {p['licence']} | {p['is']} |" for p in ps), ""]
    for title in dict.fromkeys(r["part"] for r in record["rows"]):
        out += [f"## {title}", "", "| | This platform | " + " | ".join(p["name"] for p in ps) + " |", "|---|---" + "|---" * len(ps) + "|"]
        for r in (r for r in record["rows"] if r["part"] == title):
            own = r["here"]
            docs = ", ".join(f"[{Path(w).stem}]({w.removeprefix('docs/')})" for w in own.get("where", []) if w.startswith("docs/"))
            out.append(f"| **{r['what']}** | {HAS[own['has']]}: {own['how']}" + (f" ({docs})" if docs else "") + " | "
                       + " | ".join(cell(r["cells"][p["id"]]) for p in ps) + " |")
        out.append("")
    gaps = [r for r in record["rows"] if r["here"]["has"] in ("no", "part")]
    out += ["## What this platform lacks, and what is meant to happen", "", "| Gap | Disposition |", "|---|---|",
            *(f"| {r['what']} | {r['here']['why']} |" for r in gaps), "", record["outro"].strip(), ""]
    return "\n".join(out)


def check(record: dict, within: int | None, today: dt.date) -> list[str]:
    out = problems(record)
    if not out and (not PAGE.is_file() or PAGE.read_text(encoding="utf-8") != render(record)):
        out.append("docs/comparison.md is not what the record says: tools/competitors.py render")
    read = dt.date.fromisoformat(record["read"])
    if within is not None and not 0 <= (today - read).days <= within:
        out.append(f"the comparison was read on {read}, {(today - read).days} days ago: tools/competitors.py tags, fetch, verify, then set \"read\"")
    return out


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="do", required=True)
    sub.add_parser("tags")
    sub.add_parser("render")
    for name in ("fetch", "verify"):
        sub.add_parser(name).add_argument("dir", type=Path)
    sub.add_parser("check").add_argument("--within", type=int, metavar="DAYS")
    a = ap.parse_args(argv)
    record = json.loads(RECORD.read_text(encoding="utf-8"))
    if a.do == "render":
        PAGE.write_text(render(record), encoding="utf-8")
        return 0
    if a.do == "fetch":
        for p in record["projects"]:
            subprocess.run(["git", "-c", "advice.detachedHead=false", "clone", "-q", "--depth", "1", "--branch", p["tag"], "--", p["repo"], str(a.dir / p["id"])], check=True)
        said = [f"{p['id']}: the tag {p['tag']} is {c[:12]} now, {p['commit'][:12]} was read" for p in record["projects"]
                if (c := subprocess.run(["git", "-C", str(a.dir / p["id"]), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()) != p["commit"]]
    else:
        said = {"tags": lambda: outdated(record), "verify": lambda: verify(record, a.dir),
                "check": lambda: check(record, a.within, dt.date.today())}[a.do]()
    print("\n".join(said) or "good", file=sys.stderr if said else sys.stdout)
    return 1 if said else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
