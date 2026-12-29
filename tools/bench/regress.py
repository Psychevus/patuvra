#!/usr/bin/env python3
"""Is this release slower or larger than the last one? (10.4 of the reassessment of 0.25.0)

    regress.py --evidence release/evidence --version 0.27.0 [--percent 15] MEASURED.json...
    regress.py --before MEASURED.json... --now MEASURED.json... [--percent 15]

A figure that grew by more than --percent, and by more than the measurement scatters (LEAST), fails. A budget (release/*-budget.json) is the promise;
this finds the release that used up what was left of it.

What a release takes in memory does not depend on the hour: the first form, for the install test, compares it with the last release's evidence of the
same system. A time does. The machine of the gate was a quarter slower one evening than it had been six days before, and the gate said that of the
release (R14-359). So times are compared only between two releases that one machine ran within the hour: the start of a command in the install test,
which has the last release's files as well (`startup.py --tree LAST --tree THIS`), and what needs the last release installed, a deploy and the timers at
rest, in the upgrade test, before and after the upgrade (the second form). The first form shows for those what they were at that time, and judges nothing.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

LEAST = {"s": 0.3, "cpu_s": 0.01, "mb": 3, "pct": 0.3}        # below this it is noise, whatever the share
SIZE = "mb"                                                     # the unit that says nothing about how fast the machine is today


def version(text: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", text))


def previous(folder: Path, now: str) -> Path | None:
    """The evidence of the newest release before this one."""
    known = {version(f.stem): f for f in folder.glob("*.json") if re.fullmatch(r"\d+\.\d+\.\d+", f.stem)}
    older = [v for v in known if v < version(now)]
    return known[max(older)] if older else None


def figures(docs: list[dict], tree: int = -1) -> dict[str, tuple[float, str]]:
    """What was measured, by a name that says where: (figure, unit). `tree`: which of the trees that startup.py was given, the last one by default."""
    out: dict[str, tuple[float, str]] = {}
    for d in docs:
        where = d.get("where") or d.get("label") or ""
        if d.get("median_s") is not None and "completed" in d:
            # up to 0.26 the tool looked for the new version only when the command was over, and called that median_s
            out[f"deploy, median ({where})"] = d.get("done_median_s") or d["median_s"], "s"
            if d.get("done_median_s"):
                out[f"deploy, median until the new release answers ({where})"] = d["median_s"], "s"
        if isinstance(d.get("core_pct"), (int, float)):
            out[f"timers at rest ({where})"] = d["core_pct"], "pct"
        if d.get("trees"):
            v = d["trees"][tree]["pctl"]["version"]
            out[f"start of a command, CPU ({where})"] = v["cpu_s"], "cpu_s"
            out[f"start of a command, memory ({where})"] = v["peak_rss_mb"], "mb"
        if (d.get("platform_total") or {}).get("median_mb") is not None:
            out[f"platform with engine, memory ({where})"] = d["platform_total"]["median_mb"], "mb"
    return out


def compare(before: dict, now: dict, percent: float) -> list[dict]:
    out = []
    for name in sorted(now):
        new, unit = now[name]
        old = before.get(name, (None, unit))[0]
        grew = old is not None and new - old > LEAST[unit] and new > old * (1 + percent / 100)
        out.append({"figure": name, "unit": unit, "before": old, "now": new, "ok": not grew})
    return out


def load(files: list[Path]) -> list[dict]:
    return [json.loads(f.read_text()) for f in files]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--evidence", type=Path)
    ap.add_argument("--version")
    ap.add_argument("--before", nargs="+", type=Path, default=[])
    ap.add_argument("--now", nargs="+", type=Path, default=[])
    ap.add_argument("--percent", type=float, default=15)
    ap.add_argument("measured", nargs="*", type=Path)
    a = ap.parse_args(argv)
    if bool(a.before) != bool(a.now) or bool(a.before) == bool(a.evidence and a.version and a.measured):
        ap.error("either --evidence and --version with what was measured, or --before and --now")
    docs = load(a.now or a.measured)
    now, then = figures(docs), {}
    if a.before:
        source, before = "what was measured before", figures(load(a.before))
    else:
        last = previous(a.evidence, a.version)
        if not last:
            print(f"nothing to compare: no evidence of a release before {a.version}")
            return 1
        source, then = last.name, figures(load([last])[0]["measurements"])
        before = {n: f for n, f in then.items() if f[1] == SIZE} | figures([d for d in docs if len(d.get("trees") or ()) > 1], tree=0)
    if not now:
        print("nothing to compare: no figure was measured")
        return 1
    rows = compare(before, now, a.percent)
    for r in rows:
        if r["before"] is not None:
            said = f"{r['before']} before" + ("" if r["ok"] else f", MORE THAN {a.percent:g} % UP")
        elif r["figure"] in then:
            said = f"{then[r['figure']][0]} in {source}, at another time: not judged here"
        else:
            said = "not measured before"
        print(f"{r['figure']}: {r['now']} {r['unit']}, {said}")
    lost = sorted(set(before) - set(now)) if a.before else []
    for name in lost:
        print(f"{name}: {before[name][0]} {before[name][1]} before, NOT MEASURED NOW")
    seen = [r for r in rows if r["before"] is not None]
    if not seen:
        print(f"none of these figures is in {source}: were the labels changed?")
    return int(not seen or bool(lost) or any(not r["ok"] for r in rows))


if __name__ == "__main__":
    sys.exit(main())
