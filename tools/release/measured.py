#!/usr/bin/env python3
"""The release gate's measurements, judged again from what was measured (review of 0.27.0, E-01 and E-02).

  measured.py FILE.json KIND        what is wrong with one measurement (KIND: a name of KINDS), by this tree's budgets

Up to 0.27 the evidence kept each measurement with the verdict its tool had written ("budget": {"ok": true}) and nobody
read either again: evidence without any measurement, or with a verdict of false, was accepted. release/gate-suites.json
now names what every machine has to measure, and here each figure is worked out again from the lines it was made of and
held against the budget files of the tree. The tools under tools/bench/ have their own calculation (`judge`), and none
of them is imported here: two that know nothing of each other have to come to the same verdict, and where they do not,
that is a problem of its own.
"""
from __future__ import annotations

import json
import math
import re
import statistics
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FOOTPRINT_BUDGET, ROUTINE_BUDGET = "release/footprint-budget.json", "release/routine-budget.json"
GUARD_CALLS = ("api_ping", "api_inspect", "api_list")           # each API call the Docker guard is measured with
CLOSE = 0.011                                                   # what rounding may put between two calculations


class Wrong(ValueError):
    """A field that is not there or not what it has to be: the text says which."""


def at(doc, path: str):
    """The value at a dotted path; Wrong names the first part that is not there."""
    here, said = doc, []
    for part in path.split("."):
        said.append(part)
        if not isinstance(here, dict) or part not in here:
            raise Wrong(f"{'.'.join(said)} is missing")
        here = here[part]
    return here


def number(doc, path: str, least: float = 0.0) -> float:
    v = at(doc, path)
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or v < least:
        raise Wrong(f"{path} is not a measured number ({type(v).__name__} {str(v)[:20]})")
    return v


def whole(doc, path: str, least: int = 0) -> int:
    v = number(doc, path, least)
    if not isinstance(v, int):
        raise Wrong(f"{path} is not a whole number ({str(v)[:20]})")
    return v


def rows(doc, path: str) -> list[dict]:
    v = at(doc, path)
    if not isinstance(v, list) or not v or not all(isinstance(x, dict) for x in v):
        raise Wrong(f"{path} is not a list of measured lines")
    return v


def table(doc, path: str) -> dict[str, dict]:
    v = at(doc, path)
    if not isinstance(v, dict) or not all(isinstance(x, dict) for x in v.values()):
        raise Wrong(f"{path} is not a table")
    return v


def once(names: list, what: str) -> None:
    """Each line is of its own run: one that is there twice, or does not say of which it is, stands in for one that is not there (A6 of the review
    of 0.28.0: five copies of the run in the middle were five runs)."""
    if bad := [n for n in names if not (isinstance(n, str) and n.strip())]:
        raise Wrong(f"{what} does not say which one it is ({str(bad[0])[:20]!r})")
    if twice := sorted({n for n in names if names.count(n) > 1}):
        raise Wrong(f"{what} {twice[0][:60]} is there {names.count(twice[0])} times")


def same(a, b) -> bool:
    n = lambda x: isinstance(x, (int, float)) and not isinstance(x, bool)
    return abs(a - b) <= CLOSE if n(a) and n(b) else a is None and b is None


# ---------------------------------------------------------------------------------------------- one function per kind
# Each returns what the figures come to: {figure: (measured or None, limit)}, and what its tool wrote down as the verdict:
# (ok, {figure: (measured, limit)}). A kind without a budget returns None for both. What cannot be read raises Wrong.
def _checks(doc: dict, suffix: str) -> tuple[object, dict]:
    said = {}
    for c in rows(doc, "budget.checks"):
        said[str(c.get("figure"))] = c.get("measured" + suffix), c.get("limit" + suffix)
    return at(doc, "budget.ok"), said


def _footprint_figure(doc: dict, name: str):
    what, _, one = name.partition(":")
    if what == "platform":
        return number(doc, "components.platform.median_mb")
    if what == "without_engine":
        return number(doc, "without_engine.median_mb")
    if what == "bridge":
        units = at(doc, "units")
        return round(sum(number(units, u) for u in ("paas-console", "paas-console-broker", "paas-hostctl") if u in units), 1)
    if what == "unit":
        return number(doc, "units." + one)
    if what == "timer":
        return number(at(doc, "timers_peak_mb." + one), "last_mb") if at(doc, "timers_peak_mb").get(one) else None
    raise Wrong(f"{FOOTPRINT_BUDGET} names a figure nobody knows ({name})")


def footprint(doc: dict, want: dict, budgets: dict) -> tuple:
    if at(doc, "state") != want.get("state"):
        raise Wrong(f"was taken in the state {str(doc['state'])[:20]}, not {want.get('state')}")
    if whole(doc, "samples") < 3:
        raise Wrong(f"samples is {doc['samples']}: fewer than 3 say nothing")
    b = budgets[FOOTPRINT_BUDGET]
    of_state = b["states"][want["state"]]
    limits = {**b["any"], **of_state}
    got = {f: (_footprint_figure(doc, f), limit) for f, limit in limits.items()}
    if none := sorted(f for f in of_state if not got[f][0]):
        raise Wrong(f"{none[0]} is 0: nothing of it runs, and that is what this state is about")
    return got, _checks(doc, "_mb")


def routine(doc: dict, want: dict, budgets: dict) -> tuple:
    b, units, got, share = budgets[ROUTINE_BUDGET], table(doc, "units"), {}, 0.0
    for name, u in units.items():
        costs = rows(u, "costs")
        if bad := next((c for c in costs if c.get("failed")), None):
            raise Wrong(f"units.{name}: {str(bad.get('command'))[:60]} failed ({str(bad['failed'])[:80]})")
        cpu = number(u, "cpu_s")
        if not same(cpu, sum(number(c, "cpu_s") for c in costs)):
            raise Wrong(f"units.{name}.cpu_s is not what its commands took")
        share += 100 * cpu / number(u, "every_s", 1)
        if name not in b["units"]:
            raise Wrong(f"units.{name} is a timer without a budget")
    if not same(number(doc, "core_pct"), round(share, 2)):
        raise Wrong(f"core_pct is {doc['core_pct']}, and the timers come to {share:.2f}")
    got["core_pct"] = (round(share, 2) if units else None), b["core_pct"]
    got["start cpu_s"] = number(doc, "start.cpu_s"), b["start_cpu_s"]
    got["start peak_mb"] = number(doc, "start.peak_mb"), b["start_mb"]
    for name, limits in b["units"].items():
        for figure, limit in limits.items():
            got[f"{name} {figure}"] = (number(units[name], figure) if name in units else None), limit
    return got, _checks(doc, "")


def deploy_latency(doc: dict, want: dict, budgets: dict) -> tuple:
    runs, limit = rows(doc, "runs"), budgets[ROUTINE_BUDGET]["deploy_median_s"]
    if len(runs) < 3 or whole(doc, "of") != len(runs) or whole(doc, "completed") != len(runs):
        raise Wrong(f"completed={doc['completed']} of={doc.get('of')} with {len(runs)} run(s): every deploy has to be there")
    if want.get("runs", len(runs)) != len(runs):
        raise Wrong(f"{len(runs)} deploys were timed, and {want['runs']} have to be")
    once([r.get("version") for r in runs], "the deploy")
    for r in runs:                                              # its four times are of one clock: none is before what it follows
        push, deploy, served_s, done = (number(r, k) for k in ("push_s", "deploy_s", "served_s", "done_s"))
        if served_s < push - CLOSE or abs(done - max(served_s, push + deploy)) > 2 * CLOSE:
            raise Wrong(f"the deploy {r['version'][:40]}: pushed after {push} s, reconciled in {deploy} s, served after {served_s} s and done after {done} s: that is no run")
    served = [r["served_s"] for r in runs]
    if bad := next((r for r in runs if r.get("reconcile_rc") != 0 or isinstance(r.get("reconcile_rc"), bool)), None):
        raise Wrong(f"the deploy {str(bad.get('version'))[:40]} ended with {str(bad.get('reconcile_rc'))[:20]}")
    mid = round(statistics.median(served), 2)
    if not same(number(doc, "median_s"), mid):
        raise Wrong(f"median_s is {doc['median_s']}, and the runs come to {mid}")
    for figure, of in (("slowest_s", max(served)), ("done_median_s", statistics.median(r["done_s"] for r in runs))):
        if not same(number(doc, figure), round(of, 2)):
            raise Wrong(f"{figure} is {doc[figure]}, and the runs come to {of:.2f}")
    return {"median_s": (mid, limit)}, (at(doc, "budget.ok"), {"median_s": (doc["median_s"], at(doc, "budget.limit_s"))})


def _budget_line(doc: dict) -> dict:
    return next((x["budget"] for x in rows(doc, "lines") if isinstance(x.get("budget"), dict)), {})


def guard(doc: dict, want: dict, budgets: dict) -> tuple:
    limit, got = budgets[ROUTINE_BUDGET]["guard_request_ms"], {}
    lines = {x["measure"]: x for x in rows(doc, "lines") if isinstance(x.get("measure"), str)}
    once([x["measure"] for x in rows(doc, "lines") if "measure" in x], "the call")
    for call in GUARD_CALLS:
        if call not in lines:
            raise Wrong(f"{call} was not measured")
        x = lines[call]
        whole(x, "n", 1)
        more = number(x, "guard_median") - number(x, "direct_median")
        if not same(number(x, "overhead_median", -1e9), more):
            raise Wrong(f"{call}: overhead_median is {x['overhead_median']}, and the two medians differ by {more:.3f}")
        got[call] = round(more, 3), limit
    said = _budget_line(doc)
    over = sorted(f for f, (v, most) in got.items() if v > most)
    if said and said.get("over") != over:
        raise Wrong(f"budget.over says {str(said.get('over'))[:60]}, and it is {over}")
    return got, (at(said, "ok"), {f: (v, at(said, "limit_ms")) for f, (v, _) in got.items()})


def pitr(doc: dict, want: dict, budgets: dict) -> tuple:
    lines = [x for x in rows(doc, "lines") if "case" in x]
    have = {(x.get("case"), x.get("mib")) for x in lines}
    once([f"{x['case']} of {whole(x, 'mib', 1)} MiB" if isinstance(x["case"], str) else None for x in lines], "the restore")
    for size in want.get("sizes") or []:
        for case in ("replay", "base"):
            if (case, size) not in have:
                raise Wrong(f"no restore of {size} MiB from {'WAL' if case == 'replay' else 'a base'}")
    if bad := next((x for x in lines if x.get("rows_ok") is not True), None):
        raise Wrong(f"{bad.get('case')} {bad.get('mib')} MiB: not every row came back")
    slowest, said = max((number(x, "seconds") for x in lines), default=None), _budget_line(doc)
    return ({"slowest_s": (slowest, budgets[ROUTINE_BUDGET]["pitr_restore_s"])},
            (at(said, "ok"), {"slowest_s": (at(said, "slowest_s"), at(said, "limit_s"))}))


def startup(doc: dict, want: dict, budgets: dict) -> tuple:
    once([t.get("tree") for t in rows(doc, "trees")], "the tree")
    for t in rows(doc, "trees"):
        name = str(t.get("tree"))[:40]
        if at(t, "pctl.version.rc") != [0]:
            raise Wrong(f"{name}: pctl version ended with {str(t['pctl']['version']['rc'])[:40]}")
        number(t, "pctl.version.cpu_s"), number(t, "pctl.version.peak_rss_mb", 1)
    return None, None


def unit_memory(doc: dict, want: dict, budgets: dict) -> tuple:
    units = table(doc, "units")
    for name in units:
        whole(units[name], "runs", 1), number(units[name], "peak_mb")
    if not units and not (isinstance(doc.get("why"), str) and doc["why"].strip()):
        raise Wrong("no unit was measured, and why is not said")
    return None, None


KINDS = {"footprint": footprint, "routine": routine, "deploy-latency": deploy_latency, "guard": guard, "pitr": pitr,
         "startup": startup, "unit-memory": unit_memory}


# ---------------------------------------------------------------------------------------------- where it was measured
def ran_on(doc: dict) -> dict[str, str]:
    """What the measurement says of its machine, by the names of poc/guest-versions.py. Not every tool says all of it."""
    lines = doc.get("lines") if isinstance(doc.get("lines"), list) else []
    host = next((x["machine"] for x in lines if isinstance(x, dict) and isinstance(x.get("machine"), dict)),
                doc.get("host") if isinstance(doc.get("host"), dict) else doc)
    out = {k: str(host[k]) for k in ("kernel", "python", "docker") if isinstance(host.get(k), str)}
    return out | ({"systemd": str(doc["systemd"])} if doc.get("systemd") is not None else {})


def machine_problems(doc: dict, guest: dict, label: str) -> list[str]:
    out = []
    for k, v in ran_on(doc).items():
        have = str(guest.get(k) or "")
        if k == "systemd":                                      # "systemd 252 (252.39-1~deb12u2)"
            have = (re.search(r"\d+", have) or [""])[0]
        if v != have:
            out.append(f"was taken on {k} {v[:40]}, and its machine ran {have[:40] or 'nobody knows what'}")
    said = doc.get("where") if "where" in doc else doc.get("label")
    if said is not None and label and not str(said).endswith(label):
        out.append(f"says it is from {str(said)[:60]!r}, not from {label}")
    return out


def verdict_problems(got: dict, said: tuple) -> list[str]:
    """The figures against their limits, and the verdict written down against that."""
    ok, stated = said
    none = [f"{f} was not measured (its limit is {limit})" for f, (v, limit) in sorted(got.items()) if v is None]
    over = [f"{f} is {v}, over its limit of {limit}" for f, (v, limit) in sorted(got.items()) if v is not None and v > limit]
    out = none + over
    if not isinstance(ok, bool):
        out.append(f"budget.ok is not a verdict ({type(ok).__name__} {str(ok)[:20]})")
    elif ok != (not over) and not none:
        out.append(f"budget.ok says {str(ok).lower()}, and the figures say {str(not over).lower()}")
    if set(stated) != set(got):
        out.append(f"its verdict speaks of other figures than the budget does ({', '.join(sorted(set(stated) ^ set(got)))[:160]})")
    for f in sorted(set(stated) & set(got)):
        if not same(stated[f][0], got[f][0]):
            out.append(f"{f}: its verdict was over {str(stated[f][0])[:20]}, and {got[f][0]} was measured")
        if not same(stated[f][1], got[f][1]):
            out.append(f"{f}: its verdict was by a limit of {str(stated[f][1])[:20]}, and this tree's is {got[f][1]}")
    return out


def budgets(root: Path = ROOT) -> dict[str, dict]:
    return {f: json.loads((root / f).read_text()) for f in (FOOTPRINT_BUDGET, ROUTINE_BUDGET)}


def problems(want: dict, doc, limits: dict, guest: dict | None = None, label: str = "") -> list[str]:
    """Why this measurement does not say that this tree is within its budgets (empty: it does). want: its line in
    release/gate-suites.json; guest: what the machine it is of ran on."""
    if not isinstance(doc, dict):
        return ["is not an object"]
    if "unreadable" in doc:
        return ["what was brought back of it cannot be read"]
    if want.get("kind") not in KINDS:
        return [f"is of a kind nobody knows ({str(want.get('kind'))[:40]})"]
    out = machine_problems(doc, guest, label) if isinstance(guest, dict) else []
    try:
        got, said = KINDS[want["kind"]](doc, want, limits)
        return out + (verdict_problems(got, said) if got is not None else [])
    except Wrong as e:
        return out + [str(e)]
    except (KeyError, TypeError, AttributeError) as e:          # a budget file that lost a key, a field of another shape
        return out + [f"cannot be judged ({type(e).__name__}: {str(e)[:80]})"]


def main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[1] not in KINDS:
        print(f"measured.py FILE.json {'|'.join(KINDS)}", file=sys.stderr)
        return 2
    doc = json.loads(Path(argv[0]).read_text())
    want = {"kind": argv[1], "state": doc.get("state") if isinstance(doc, dict) else None}
    bad = problems(want, doc, budgets())
    print("\n".join(bad) if bad else "within its budget, worked out again from what was measured")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
