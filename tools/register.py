#!/usr/bin/env python3
"""The engineering register: every item of the programme toward 1.0, with its status and evidence
(release/register.json, rendered as docs/register.md).

    python3 tools/register.py check [--previous REF]   refuse a register that breaks the rules below
    python3 tools/register.py render                   write docs/register.md from the register
    python3 tools/register.py summary                  counts by status, and what blocks the next releases
    python3 tools/register.py plan                     the unfinished items in the order their dependencies allow

Rules (`check`):
* every item has an id (unique), area, priority (P0, P1, P2), title and a status from the register's own list;
* "verified" needs evidence, and every evidence path must exist in this tree: a status is not evidence;
* "partial" needs a residual saying what is missing; "blocked-external" and "awaiting-independent" say what they need;
* every item that is not verified or excluded has an acceptance criterion: what, measured, makes it verified;
* "depends" names items of this register only, and the dependencies have no cycle (the plan is their order);
* no item disappears: every id in the register of REF (a git ref, default HEAD) is still here. An item that no
  longer applies is marked "excluded" with its reason, never removed;
* docs/register.md is the rendering of this register (run render after editing).
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REGISTER = ROOT / "release" / "register.json"
RENDERED = ROOT / "docs" / "register.md"
PRIORITIES = ("P0", "P1", "P2")
ID_RE = re.compile(r"^[A-Z][A-Z0-9]*(?:-[A-Z0-9.]+)+$")


def load(text: str | None = None) -> dict:
    return json.loads(text if text is not None else REGISTER.read_text())


class NoPrevious(Exception):
    pass


def previous(ref: str, root: Path = ROOT) -> dict | None:
    """The register at REF, or None when REF has none (before the register existed) or this is not a git checkout
    (an exported tree has no history to compare with). A REF that cannot be resolved raises NoPrevious: 0.23 read
    that as "no previous register" and skipped the "no item disappears" rule, which is exactly what a shallow clone
    or a mistyped --previous produces (release-assurance review, 0.24)."""
    if not (root / ".git").exists():
        return None
    v = subprocess.run(["git", "-C", str(root), "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"],
                       capture_output=True, text=True)
    if v.returncode != 0:
        raise NoPrevious(f"{ref} cannot be resolved in this checkout (a shallow clone, or a ref that was not "
                         f"fetched): fetch it, e.g. git fetch --depth=50 origin {ref.split('/')[-1]}")
    p = subprocess.run(["git", "-C", str(root), "show", f"{ref}:release/register.json"], capture_output=True, text=True)
    return load(p.stdout) if p.returncode == 0 else None


def problems(reg: dict, prev: dict | None = None, root: Path = ROOT) -> list[str]:
    out: list[str] = []
    statuses = reg.get("statuses") or {}
    seen: set[str] = set()
    for n, it in enumerate(reg.get("items") or []):
        iid = it.get("id") or f"#{n}"
        if not ID_RE.match(str(it.get("id") or "")):
            out.append(f"{iid}: invalid id")
        if iid in seen:
            out.append(f"{iid}: listed twice")
        seen.add(iid)
        for k in ("area", "title"):
            if not it.get(k):
                out.append(f"{iid}: no {k}")
        if it.get("priority") not in PRIORITIES:
            out.append(f"{iid}: priority must be one of {', '.join(PRIORITIES)}")
        st = it.get("status")
        if st not in statuses:
            out.append(f"{iid}: unknown status {st!r}")
        ev = it.get("evidence") or []
        if st == "verified" and not ev:
            out.append(f"{iid}: verified without evidence")
        for e in ev:
            if not (root / e).exists():
                out.append(f"{iid}: evidence {e} is not in this tree")
        if st in ("partial", "excluded") and not it.get("residual"):
            out.append(f"{iid}: {st} needs a residual (what is missing, or why it is excluded)")
        if st in ("blocked-external", "awaiting-independent") and not (it.get("needs") or it.get("blocking")):
            out.append(f"{iid}: {st} needs to say what it waits for")
        if st == "open" and not it.get("disposition"):
            out.append(f"{iid}: open needs a disposition (next, later, or not planned, and why)")
        if st not in ("verified", "excluded") and not it.get("acceptance"):
            out.append(f"{iid}: {st} needs an acceptance criterion (what, measured, makes it verified)")
        deps = it.get("depends") or []
        if not isinstance(deps, list):
            out.append(f"{iid}: depends must be a list of ids")
    ids = {it.get("id") for it in reg.get("items") or []}
    for it in reg.get("items") or []:
        for d in it.get("depends") or []:
            if d not in ids:
                out.append(f"{it.get('id')}: depends on {d}, which is not in the register")
            if d == it.get("id"):
                out.append(f"{d}: depends on itself")
    try:
        waves(reg)
    except ValueError as e:
        out.append(str(e))
    if prev:
        gone = [i.get("id") for i in prev.get("items") or [] if i.get("id") not in seen]
        for g in gone:
            out.append(f"{g}: was in the previous register and is gone (mark it excluded with a reason instead)")
    return out


def waves(reg: dict) -> list[list[dict]]:
    """The unfinished items in waves: an item comes after every unfinished item it depends on (Kahn's order;
    within a wave by priority, then id). Raises ValueError on a cycle."""
    items = {it["id"]: it for it in reg.get("items") or [] if it.get("status") not in ("verified", "excluded")}
    left = {i: {d for d in (it.get("depends") or []) if d in items} for i, it in items.items()}
    out = []
    while left:
        ready = sorted((i for i, d in left.items() if not d), key=lambda i: (items[i].get("priority", "P9"), i))
        if not ready:
            raise ValueError("depends has a cycle among: " + ", ".join(sorted(left)))
        out.append([items[i] for i in ready])
        for i in ready:
            del left[i]
        for d in left.values():
            d.difference_update(ready)
    return out


def render(reg: dict) -> str:
    items = reg["items"]
    counts: dict[str, int] = {}
    for it in items:
        counts[it["status"]] = counts.get(it["status"], 0) + 1
    lines = ["# Engineering register", "",
             "Generated from `release/register.json` by `tools/register.py render`; edit the JSON, not this file. "
             "`tools/register.py check` (run by the unit suite and the release gate) refuses a register that drops "
             "an item or calls one verified without evidence in the tree.", "",
             f"Product version {reg.get('product_version')}, updated {reg.get('updated')}. "
             + ", ".join(f"{k}: {v}" for k, v in sorted(counts.items())) + ".", "",
             "| Status | Meaning |", "|---|---|"]
    lines += [f"| {k} | {v} |" for k, v in reg["statuses"].items()]
    lines += ["", "## Plan", "",
              "The unfinished items in the order their dependencies allow (`tools/register.py plan`): an item is in a "
              "wave after every unfinished item it depends on. Within a wave, by priority. Each says what, measured, "
              "makes it verified.", "", "| Wave | ID | Pri | Status | Acceptance | Depends on |", "|---|---|---|---|---|---|"]
    for n, wave in enumerate(waves(reg), 1):
        for it in wave:
            lines.append(f"| {n} | {it['id']} | {it['priority']} | {it['status']} | {it.get('acceptance') or '-'} | "
                         f"{', '.join(it.get('depends') or []) or '-'} |")
    for area in dict.fromkeys(it["area"] for it in items):
        lines += ["", f"## {area}", "", "| ID | Pri | Item | Status | Evidence | Residual / needs | Blocks |",
                  "|---|---|---|---|---|---|---|"]
        for it in (i for i in items if i["area"] == area):
            ev = "<br>".join(f"`{e}`" for e in it.get("evidence") or []) or "-"
            rest = "; ".join(x for x in (it.get("residual"), it.get("needs"),
                                         f"disposition: {it['disposition']}" if it.get("disposition") else "") if x) or "-"
            sev = f" ({it['severity']})" if it.get("severity") else ""
            lines.append(f"| {it['id']} | {it['priority']} | {it['title']}{sev} | {it['status']} | {ev} | {rest} | "
                         f"{it.get('blocking') or '-'} |")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check")
    c.add_argument("--previous", default="HEAD", help="git ref whose register must still be covered (default HEAD)")
    sub.add_parser("render")
    sub.add_parser("summary")
    sub.add_parser("plan")
    a = ap.parse_args(argv)
    reg = load()
    if a.cmd == "render":
        RENDERED.write_text(render(reg))
        print(f"wrote {RENDERED.relative_to(ROOT)}")
        return 0
    if a.cmd == "plan":
        for n, wave in enumerate(waves(reg), 1):
            for it in wave:
                deps = ", ".join(it.get("depends") or [])
                print(f"{n:>2}  {it['priority']}  {it['id']:<18} {it['status']:<21} {it['title'][:70]}"
                      + (f"  (after {deps})" if deps else ""))
        return 0
    if a.cmd == "summary":
        for it in reg["items"]:
            if it.get("blocking") and it["status"] != "verified":
                print(f"{it['blocking']:>7}  {it['id']:<18} {it['status']:<21} {it['title']}")
        return 0
    try:
        prev = previous(a.previous)
    except NoPrevious as e:
        print(f"register: {e}", file=sys.stderr)
        return 2
    found = problems(reg, prev)
    if not RENDERED.exists() or RENDERED.read_text() != render(reg):
        found.append("docs/register.md is not the rendering of release/register.json: run tools/register.py render")
    for f in found:
        print(f"register: {f}", file=sys.stderr)
    print(f"register: {len(reg['items'])} items, {len(found)} problems")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
