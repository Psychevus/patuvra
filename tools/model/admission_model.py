#!/usr/bin/env python3
"""Exhaustive check of the admission rule for code and data (docs/rollback.md, "Migration declarations"; section 5
and 12 of the directive that came with the independent review of 0.24.0), driving the tree's own functions:
datastate.retreat_decision, datastate.strongest and pctl.assess_risk.

    python3 tools/model/admission_model.py [--tree DIR] [--length N] [--json]

The domain is finite, so it is enumerated, not sampled:

  retreat   the database as compared (same, none, changed, unknown, nothing recorded) x whether what changed is
            consistent with an expansion x who decides (the watchdog, a person) x accepted (--schema-changed-ok) x the
            environment's recovery (integrity, availability) x the releases being left: every sequence of up to N
            declarations (none, expand, forward, destructive, irreversible, unknown, and a release whose spec is gone)
  deploy    the declaration of the release x a running release or a first deploy x canary or not x the risk limit
            (0 .. 12, the range serversettings allows)

Invariants:

  D1  the watchdog never puts older code on a changed database, except on an expansion every release being left
      declared, that the measurement does not contradict, in an environment that chose availability first
  D2  a release being left that declared a destructive or irreversible migration is never left without a person's
      acceptance, whatever the database comparison says
  D3  a declaration never makes an automatic step go where the same step without any declaration holds, except D1's
      exception
  D4  the watchdog never goes on a database it could not compare, unless the environment chose availability first
  D5  a person's acceptance is always enough to go back (nothing locks a person out)
  D6  strongest() is independent of the order of the releases being left, and a hard kind among them always wins
  D7  a destructive or irreversible release that replaces a running one always waits for a person (whatever the risk
      limit), and is never started as a canary

Exit 1 when an invariant is violated; the first counterexample of each is printed.
"""
from __future__ import annotations

import argparse
import itertools
import json
import sys
from pathlib import Path
from unittest import mock

ap = argparse.ArgumentParser()
ap.add_argument("--tree", default=str(Path(__file__).resolve().parents[2]))
ap.add_argument("--length", type=int, default=3, help="releases being left, at most (default 3)")
ap.add_argument("--json", action="store_true")
ARGS = ap.parse_args()
sys.path.insert(0, str(Path(ARGS.tree) / "pctl"))
import datastate  # noqa: E402

STATES = ("same", "none", "changed", "unknown", None)
KINDS = ("none", "expand", "forward", "destructive", "irreversible", "unknown", "spec-gone")
HARD = ("destructive", "irreversible")


def declared(k: str) -> str:
    """What the code reads for a release: a spec that is gone reads as undeclared (datastate.declared(None))."""
    spec = None if k == "spec-gone" else {"meta": {"migration": {"kind": k}}}
    return datastate.declared(spec) if hasattr(datastate, "declared") else "unknown"


def decide(state, expand_ok, automatic, accepted, recovery, kind):
    check = {"state": state, "expand_ok": expand_ok} if state else {}
    try:
        return datastate.retreat_decision(check, automatic=automatic, accepted=accepted, recovery=recovery,
                                          kind=kind)["go"]
    except TypeError:                         # a tree before declarations: the rule cannot be told a kind
        return datastate.retreat_decision(check, automatic=automatic, accepted=accepted, recovery=recovery)["go"]


def main() -> int:
    violations: dict[str, dict] = {}
    checked = 0

    def bad(name, case):
        violations.setdefault(name, case)

    strongest = getattr(datastate, "strongest", None)
    for n in range(1, ARGS.length + 1):
        for seq in itertools.product(KINDS, repeat=n):
            kinds = [declared(k) for k in seq]
            kind = strongest(kinds) if strongest else "unknown"
            if strongest:
                for perm in set(itertools.permutations(kinds)):
                    if strongest(list(perm)) != kind:
                        bad("D6", {"releases": list(seq), "order": list(perm)})
            hard = any(k in HARD for k in seq)
            if hard and kind not in HARD:
                bad("D6", {"releases": list(seq), "strongest": kind})
            all_expand = all(k in ("expand", "none") for k in seq) and "expand" in seq
            for state, eo, auto, acc, rec in itertools.product(STATES, (True, False), (True, False), (True, False),
                                                               ("integrity", "availability")):
                checked += 1
                go = decide(state, eo, auto, acc, rec, kind)
                case = {"releases": list(seq), "database": state, "expand_consistent": eo,
                        "by": "watchdog" if auto else "person", "accepted": acc, "recovery": rec, "went": go}
                exception = all_expand and eo and rec == "availability"
                if auto and not acc and state == "changed" and go and not exception:
                    bad("D1", case)
                if hard and not acc and go:
                    bad("D2", case)
                if auto and not acc and go and not decide(state, eo, auto, acc, rec, "unknown") and not exception:
                    bad("D3", case)
                if auto and not acc and state in ("unknown", None) and rec == "integrity" and go:
                    bad("D4", case)
                if acc and not go:
                    bad("D5", case)

    deploys = 0
    try:
        import pctl
        import canary as _canary
    except Exception as e:  # noqa: BLE001
        pctl = None
        violations.setdefault("D7", {"error": f"pctl could not be loaded: {e}"})
    if pctl is not None:
        def spec(kind, is_canary):
            envc = {"memory": "256m", "cpus": "0.5", "strategy": "canary" if is_canary else "rolling", "hosts": []}
            if is_canary:
                envc.update(canary_steps=[10, 50], canary_step_seconds=300, canary_min_requests=50)
            meta = {"route_service": "web", **({"migration": {"kind": kind}} if kind not in ("spec-gone",) else {})}
            return {"app": "a", "env": "staging", "violations": [], "env_config": envc, "secrets_sha256": None,
                    "compose": {"services": {"web": {"image": "x"}}}, "meta": meta}
        with mock.patch.object(pctl, "capacity_check", return_value={"ok": True, "headroom_pct": 50}):
            for kind, running, is_canary, limit in itertools.product(KINDS, (True, False), (True, False), range(13)):
                deploys += 1
                s = spec(kind, is_canary)
                if is_canary and _canary.settings(s["env_config"]) is None:
                    violations.setdefault("D7", {"error": "the model's canary settings are not a canary to this tree"})
                    continue
                risk = pctl.assess_risk(None, s, spec("unknown", False) if running else None)
                waits = risk["level"] == "blocked" or risk["score"] > limit or bool(risk.get("approval_required"))
                case = {"declared": kind, "replaces_a_running_release": running, "canary": is_canary,
                        "auto_apply_max_risk": limit, "risk": risk.get("level"), "reasons": risk.get("reasons")}
                if kind in HARD and running and not waits:
                    bad("D7", case)
                if kind in HARD and running and is_canary and risk["level"] != "blocked":
                    bad("D7", case)

    out = {"model": "admission", "retreats_checked": checked, "deploys_checked": deploys,
           "max_releases_left": ARGS.length, "violations": violations}
    if ARGS.json:
        print(json.dumps(out, indent=1, sort_keys=True))
    else:
        print(f"admission model: {checked} retreats (up to {ARGS.length} releases left), {deploys} deploy admissions")
        for name, case in sorted(violations.items()):
            print(f"VIOLATION {name}: {json.dumps(case, sort_keys=True)}")
        if not violations:
            print("no violation of D1..D7")
    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main())
