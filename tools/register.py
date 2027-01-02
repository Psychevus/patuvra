#!/usr/bin/env python3
"""The engineering register: every item of the programme toward 1.0, with its status and evidence
(release/register.json, rendered as docs/register.md).

    python3 tools/register.py check [--previous REF]   refuse a register that breaks the rules below
    python3 tools/register.py render                   write docs/register.md from the register
    python3 tools/register.py summary                  counts by status, and what blocks the next releases
    python3 tools/register.py status [--evidence FILE] [--out FILE]   after the gate: what its evidence settles, for this commit
    python3 tools/register.py plan                     the unfinished items in the order their dependencies allow

Rules (`check`):
* every item has an id (unique), area, priority (P0, P1, P2), title and a status from the register's own list;
* "verified" needs evidence, and every evidence path must exist in this tree: a status is not evidence;
* "partial" needs a residual saying what is missing; "blocked-external" and "awaiting-independent" say what they need;
* every item that is not verified or excluded has an acceptance criterion: what, measured, makes it verified;
* "depends" names items of this register only, and the dependencies have no cycle (the plan is their order);
* no item disappears: every id in the register of REF (a git ref, default HEAD) is still here. An item that no
  longer applies is marked "excluded" with its reason, never removed;
* docs/register.md is the rendering of this register (run render after editing), and the generated blocks of
  docs/assessment.md (the counts) and docs/benchmarks.md (the gate's timings) are up to date: no document states
  them by hand;
* a verified item depends only on verified items (a contradiction otherwise);
* an unverified item's acceptance criterion that changed since REF says why (`acceptance_changed`).
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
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


def previous_tree(path: str) -> dict | None:
    """The register of a previous release's tree: a directory, or a .tgz/.tar.gz as `git archive` makes it (what the
    release gate is given as --previous). None when that tree has no register (before 0.21); a path that is not
    there raises NoPrevious. The gate compares with this, never with HEAD: in the gate's exported tree HEAD is not
    there, and in a checkout HEAD's register is the very one being checked (independent review of 0.24.0, R11-65)."""
    import tarfile
    p = Path(path)
    if p.is_dir():
        f = p / "release" / "register.json"
        return load(f.read_text()) if f.is_file() else None
    if p.is_file():
        try:
            with tarfile.open(p, "r:*") as t:
                for name in ("release/register.json", "./release/register.json"):
                    try:
                        m = t.getmember(name)
                    except KeyError:
                        continue
                    data = t.extractfile(m)
                    return load(data.read().decode()) if data else None
        except (tarfile.TarError, OSError) as e:
            raise NoPrevious(f"{path} cannot be read as a tree or an archive: {e}") from e
        return None
    raise NoPrevious(f"{path} is not there")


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
    status_of = {it.get("id"): it.get("status") for it in reg.get("items") or []}
    for it in reg.get("items") or []:
        for d in it.get("depends") or []:
            if d not in ids:
                out.append(f"{it.get('id')}: depends on {d}, which is not in the register")
            elif it.get("status") == "verified" and status_of.get(d) != "verified":
                out.append(f"{it.get('id')}: verified, but it depends on {d}, which is {status_of.get(d)}: "
                           "a contradiction (verify the dependency, or depend on what actually verified it)")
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
        now = {it.get("id"): it for it in reg.get("items") or []}
        for old in prev.get("items") or []:
            cur = now.get(old.get("id"))
            if cur is None or old.get("status") != "verified" or cur.get("status") in ("verified", "excluded"):
                continue
            if not cur.get("reopened"):
                out.append(f"{old.get('id')}: was verified in the previous register and is {cur.get('status')} now: "
                           "say why in `reopened` (a regression is recorded, never quietly downgraded)")
        for old in prev.get("items") or []:
            cur = now.get(old.get("id"))
            if (cur is not None and old.get("acceptance") and cur.get("acceptance") != old.get("acceptance")
                    and cur.get("status") != "verified" and not cur.get("acceptance_changed")):
                out.append(f"{old.get('id')}: its acceptance criterion changed since the previous register: say why in "
                           "`acceptance_changed` (a criterion is never quietly moved)")
    out += generated_problems(reg, root)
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


GENERATED = {"docs/assessment.md": "register-counts", "docs/benchmarks.md": "gate-measurements"}


def _version_key(name: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", name))


def latest_evidence(root: Path = ROOT, before: str | None = None) -> tuple[str, dict] | None:
    """The newest sealed release evidence in this tree (release/evidence/X.Y.Z.json) older than `before` (the
    register's product version): the release's own evidence is committed after its gate sealed the tree, and a
    document that changed with it would no longer be the tree the gate sealed."""
    files = sorted((f for f in (root / "release" / "evidence").glob("*.json") if re.fullmatch(r"\d+\.\d+\.\d+\.json", f.name)
                    and (before is None or _version_key(f.name) < _version_key(before))),
                   key=lambda f: _version_key(f.name))
    if not files:
        return None
    return files[-1].stem, json.loads(files[-1].read_text())


def block(reg: dict, name: str, root: Path = ROOT) -> str:
    """The text of a generated block: what other documents must not state by hand (§11: one source of truth)."""
    items = reg["items"]
    if name == "register-counts":
        by: dict[str, list[str]] = {}
        for it in items:
            by.setdefault(it["status"], []).append(it["id"])
        lines = [f"Generated from `release/register.json` (product version {reg.get('product_version')}, updated "
                 f"{reg.get('updated')}) by `tools/register.py render`: {len(items)} items.", "",
                 "| Register status | Items | Which |", "|---|---|---|"]
        for st in reg["statuses"]:
            ids = by.get(st, [])
            lines.append(f"| `{st}` | {len(ids)} | {', '.join(ids) or '-'} |")
        blocking: dict[str, list[str]] = {}
        for it in items:
            if it.get("blocking") and it["status"] not in ("verified", "excluded"):
                blocking.setdefault(str(it["blocking"]), []).append(it["id"])
        lines.append("| release-blocking (not verified) | " + str(sum(len(v) for v in blocking.values())) + " | "
                     + ("; ".join(f"{k}: {', '.join(v)}" for k, v in sorted(blocking.items())) or "-") + " |")
        return "\n".join(lines)
    if name == "gate-measurements":
        ev = latest_evidence(root, before=str(reg.get("product_version") or "") or None)
        if not ev:
            return "No sealed release evidence in this tree."
        ver, data = ev
        rows = [m for m in data.get("measurements") or [] if "median_s" in m]
        lines = [f"Generated from `release/evidence/{ver}.json` (the newest sealed VM release gate before "
                 f"{reg.get('product_version')}) by "
                 "`tools/register.py render`.", "", "| Measured | Where | Runs | Median | Slowest |", "|---|---|---|---|---|"]
        for m in rows:
            lines.append(f"| {m.get('what')} | {m.get('where')} | {m.get('completed')} of {m.get('of')} | "
                         f"{m.get('median_s')} s | {m.get('slowest_s')} s |")
        if not rows:
            lines.append("| nothing timed in this gate | - | - | - | - |")
        return "\n".join(lines)
    raise KeyError(name)


def _markers(name: str) -> tuple[str, str]:
    return f"<!-- generated:{name} -->", f"<!-- /generated:{name} -->"


def fill(text: str, name: str, body: str) -> str | None:
    start, end = _markers(name)
    i, j = text.find(start), text.find(end)
    if i < 0 or j < i:
        return None
    return text[:i + len(start)] + "\n" + body + "\n" + text[j:]


def generated_problems(reg: dict, root: Path = ROOT) -> list[str]:
    out = []
    for rel, name in GENERATED.items():
        f = root / rel
        if not f.is_file():
            continue
        text = f.read_text()
        filled = fill(text, name, block(reg, name, root))
        if filled is None:
            out.append(f"{rel}: has no generated block {name} (its figures must come from the register or the evidence)")
        elif filled != text:
            out.append(f"{rel}: the generated block {name} is out of date: run tools/register.py render")
    return out


def gate_problems(reg: dict, root: Path = ROOT) -> list[str]:
    """The gate of 0.27.0 had passed and its evidence was in the tree, and its row still said "open" a week later (R15-41). The register is
    part of what a gate seals, so it cannot know its own gate's end (state() says that); of every older one it can."""
    out, version = [], str(reg.get("product_version") or "0")
    for it in reg["items"]:
        v = it.get("gate")
        if v and _version_key(v) < _version_key(version) and it["status"] not in ("verified", "excluded") and (root / f"release/evidence/{v}.json").is_file():
            out.append(f"{it['id']}: release/evidence/{v}.json is in the tree, and the row still says {it['status']}")
    return out


def _tool(name: str):
    import importlib.util
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / "release" / f"{name}.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def commit_of(root: Path = ROOT) -> tuple[str | None, str | None]:
    """The commit this tree is, or why it is none: what a status is bound to. Evidence comes after the seal and does not count as a change."""
    def git(*a):
        return subprocess.run(["git", "-C", str(root), *a], capture_output=True, text=True)
    head, dirty = git("rev-parse", "HEAD"), git("status", "--porcelain", "--untracked-files=all", "--", ".", ":(exclude)release/evidence")
    if head.returncode or dirty.returncode:
        return None, "this tree is no Git checkout"
    if dirty.stdout.strip():
        return None, f"{len(dirty.stdout.strip().splitlines())} file(s) here are not as {head.stdout.strip()[:12]} has them"
    return head.stdout.strip(), None


def state(reg: dict, ev: dict | None, version: str, digest: str, commit: str, day: str, bad: list[str]) -> str:
    """What holds of a release once its gate has ended: the register as it was frozen, and what the evidence settles of it. Said outside the sealed tree
    (release/evidence/X.Y.Z/status.md), because a register that says it would be another tree than the one the gate ran on."""
    suites = {k: v for k, v in ((ev or {}).get("suites") or {}).items() if isinstance(v, dict)}
    said = "the gate passed on this very tree" if not bad else f"NOT proven: {len(bad)} reason(s) below"
    out = [f"# State of {version}", "", f"Made by `tools/register.py status` on {day}, after the gate and outside the tree it sealed.", "",
           "| | |", "|---|---|", f"| Commit | `{commit}` |", f"| Digest of the tree | `{digest}` |",
           f"| Evidence | sealed {(ev or {}).get('sealed', '-')}, digest `{(ev or {}).get('digest', '-')}` |", f"| Verdict | {said} |",
           f"| Register | as frozen, of {reg.get('updated')}: {len(reg['items'])} items |", ""]
    out += [*(f"- {b}" for b in bad), ""] if bad else []
    out += ["## The gate's suites", "", "| Suite | Passed | Failed | Skipped |", "|---|---|---|---|",
            *(f"| {n} | {s.get('passed')} | {s.get('failed')} | {s.get('skipped')} |" for n, s in sorted(suites.items())), ""]
    settled = [it for it in reg["items"] if it.get("gate") == version]
    out += ["## What it settles", "", *(f"- {it['id']}: `{it['status']}` in the frozen register, " + ("**verified** by this evidence" if not bad else "and it stays so")
                                        for it in settled), *([] if settled else [f"- no row of the register waits for the gate of {version}"]), ""]
    left = [it for it in reg["items"] if it["status"] not in ("verified", "implemented", "excluded") and (bad or it not in settled)]
    out += ["## What it does not settle", "", *(f"- {it['id']} ({it['priority']}, {it['status']}): {it['title']}" for it in left), "",
            "What the repository's host enforces is not known from here: `tools/release/rulesets.py check OWNER/REPO` reads it.", ""]
    return "\n".join(out)


def status(reg: dict, evidence: Path | None, out: Path | None, root: Path = ROOT) -> int:
    m, version = _tool("evidence"), str(reg.get("product_version"))
    commit, why = commit_of(root)
    if commit is None:
        print(f"register: {why}: a status names one commit", file=sys.stderr)
        return 2
    file = evidence or root / "release" / "evidence" / f"{version}.json"
    digest = m.digest(root)
    try:
        ev = json.loads(file.read_text())
        ev = ev if isinstance(ev, dict) else {}
    except (OSError, ValueError) as e:
        print(f"register: {file}: no evidence to read ({type(e).__name__})", file=sys.stderr)
        return 2
    bad = m.problems(ev, version, root, digest)
    text = state(reg, ev, version, digest, commit, time.strftime("%Y-%m-%d", time.gmtime()), bad)
    if out:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text)
        print(f"wrote {out}: {'NOT proven' if bad else 'the gate passed on this very tree'}")
    else:
        print(text)
    return 1 if bad else 0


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
    c.add_argument("--previous-tree", help="a previous release's tree (directory or .tgz) to compare with instead of a "
                                           "git ref: what the release gate uses")
    sub.add_parser("render")
    sub.add_parser("summary")
    sub.add_parser("plan")
    s = sub.add_parser("status", help="after the gate: what its evidence settles of the register, for the commit checked out here")
    s.add_argument("--evidence", type=Path, help="the sealed evidence (default release/evidence/VERSION.json)")
    s.add_argument("--out", type=Path, help="write it there (release/evidence/VERSION/status.md) instead of printing it")
    a = ap.parse_args(argv)
    reg = load()
    if a.cmd == "render":
        RENDERED.write_text(render(reg))
        print(f"wrote {RENDERED.relative_to(ROOT)}")
        for rel, name in GENERATED.items():
            f = ROOT / rel
            filled = fill(f.read_text(), name, block(reg, name)) if f.is_file() else None
            if filled is not None:
                f.write_text(filled)
                print(f"wrote {rel} ({name})")
        return 0
    if a.cmd == "status":
        return status(reg, a.evidence, a.out)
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
        prev = previous_tree(a.previous_tree) if a.previous_tree else previous(a.previous)
        if a.previous_tree and prev is None:
            print(f"register: {a.previous_tree} has no register (a release before 0.21): nothing to compare with")
    except NoPrevious as e:
        print(f"register: {e}", file=sys.stderr)
        return 2
    found = problems(reg, prev) + gate_problems(reg)
    if not RENDERED.exists() or RENDERED.read_text() != render(reg):
        found.append("docs/register.md is not the rendering of release/register.json: run tools/register.py render")
    for f in found:
        print(f"register: {f}", file=sys.stderr)
    print(f"register: {len(reg['items'])} items, {len(found)} problems")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
