#!/usr/bin/env python3
"""Exhaustive check of the admission rule for code and data (docs/rollback.md, "Migration declarations"; section 5
and 12 of the directive that came with the independent review of 0.24.0), driving the tree's own functions:
datastate.retreat_decision, datastate.strongest and pctl.assess_risk.

    python3 tools/model/admission_model.py [--tree DIR] [--length N] [--json]

The domain is finite, so it is enumerated, not sampled:

  retreat   the database as compared (same, none, changed, unknown, nothing recorded, unseen: data the platform cannot
            look at, unreadable: the older release's own database cannot be read now) x whether what changed is
            consistent with an expansion x who decides (the watchdog, a person) x accepted (--schema-changed-ok) x the
            environment's recovery (integrity, availability) x the releases being left: every sequence of up to N
            declarations (none, expand, forward, destructive, irreversible, unknown, and a release whose spec is gone)
  shapes    where an app keeps data: a volume (none, read-only, writable), a host directory (the same), a release
            command or not, a database binding (none, Valkey, PostgreSQL), each on the older and on the newer release
  epochs    what the target reads (nothing said, 1, 2, 1..2) x what one or two releases being left write (nothing said, no
            change, 1, 2) x where the mark is (none, 1, 2, unreadable) x the database's comparison x who decides x recovery (0.26)
  deploy    the declaration of the release x a running release or a first deploy x canary or not x the risk limit
            (0 .. 12, the range serversettings allows)

Invariants:

  D1  the watchdog never puts older code on a changed database, except on an expansion every release being left
      declared, that the measurement does not contradict, in an environment that chose availability first
  D2  a release being left that declared a destructive or irreversible migration is never left without a person's
      acceptance, whatever the database comparison says
  D3  a declaration never makes an automatic step go where the same step without any declaration holds, except D1's
      exception and D4's
  D4  the watchdog never goes on data it could not compare, unless the environment chose availability first or, for
      data the platform cannot look at, every release being left declared that it changes none (0.26)
  D5  a person's acceptance is always enough to go back (nothing locks a person out)
  D6  strongest() is independent of the order of the releases being left, and a hard kind among them always wins
  D7  a destructive or irreversible release that replaces a running one always waits for a person (whatever the risk
      limit), and is never started as a canary
  D8  an app is "none" (no data) only when neither release has a writable volume or host directory, a PostgreSQL
      binding or, for the release being left, a release command (0.26: SQLite in a volume was "none")
  D9  a person is asked for the explicit yes when the older release's own database cannot be read now (0.26)
  D10 with every release declaring its data's epoch, nobody goes back without a person's explicit yes to a release that does
      not read the mark, whatever the comparison, the recovery mode and the declared migration say; and one that reads it is
      never held for data the platform cannot see (0.26). A mark above what it reads is enough by itself: a release in
      between that declared nothing cannot have brought it down (0.27)
  D11 a declaration of epochs never makes going back easier than the database's own comparison allows: a changed, unknown
      or unreadable database stays what it is (0.26)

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

STATES = ("same", "none", "changed", "unknown", None, "unseen", "unreadable")
KINDS = ("none", "expand", "forward", "destructive", "irreversible", "unknown", "spec-gone")
HARD = ("destructive", "irreversible")


def declared(k: str) -> str:
    """What the code reads for a release: a spec that is gone reads as undeclared (datastate.declared(None))."""
    spec = None if k == "spec-gone" else {"meta": {"migration": {"kind": k}}}
    return datastate.declared(spec) if hasattr(datastate, "declared") else "unknown"


def decide(state, expand_ok, automatic, accepted, recovery, kind):
    check = {"state": state, "expand_ok": expand_ok} if state else {}
    if state in ("unseen", "unreadable"):
        check = {"state": "unknown", state: True, "changes": ["x"]}
    try:
        return datastate.retreat_decision(check, automatic=automatic, accepted=accepted, recovery=recovery,
                                          kind=kind)["go"]
    except TypeError:                         # a tree before declarations: the rule cannot be told a kind
        return datastate.retreat_decision(check, automatic=automatic, accepted=accepted, recovery=recovery)["go"]


def shape(volume: str | None, host_dir: str | None, step: bool, binding: str | None) -> dict:
    mount = {"type": "volume", "source": "data", "target": "/data", **({"read_only": True} if volume == "ro" else {})}
    return {"release": "r", "compose": {"services": {"web": {"volumes": [mount] if volume else []}}},
            "meta": {**({"host_dirs": [{"type": "bind", "source": "/srv/x", "read_only": host_dir == "ro"}]} if host_dir else {}),
                     **({"release_step": {"command": ["x"]}} if step else {}),
                     **({"bindings": {"db": {"service": "s"}}} if binding else {})}}


def shapes(bad) -> int:
    """D8 over every pair of an older and a newer release."""
    every = list(itertools.product((None, "ro", "rw"), (None, "ro", "rw"), (False, True), (None, "valkey", "postgres")))
    measured = {None: None, "valkey": {"db": {"service": "s", "kind": "valkey", "schemaless": True}},
                "postgres": {"db": {"service": "s", "database": "d", "schema": "1", "sections": {}, "ledgers": {}}}}
    with_unseen = getattr(datastate, "with_unseen", lambda check, *a, **k: check)         # a tree before 0.26
    for old, new in itertools.product(every, repeat=2):
        check = with_unseen(datastate.compare(measured[old[3]], measured[old[3]]), shape(*old), [shape(*new)])
        data = "rw" in (old[0], old[1], new[0], new[1]) or new[2] or old[3] == "postgres"
        if (check["state"] == "none") == data:
            bad("D8", {"older": old, "newer": new, "said": check["state"]})
    return len(every) ** 2


def epochs_(bad) -> int:
    """D10, D11 over epochs.compare and epochs.completed, then the one rule."""
    try:
        import epochs
    except ImportError:                       # a tree before 0.26 does not have them
        return 0
    n = 0

    def rel(name, writes, reads=(1, 1)):
        meta = {"migration": {"kind": "none"}} if writes == "none" else {"data": {"writes": writes, "reads": list(reads)}} if writes else {}
        return {"release": name, "meta": meta}
    targets = {None: rel("t", None), "1": rel("t", 1, (1, 1)), "2": rel("t", 2, (2, 2)), "1..2": rel("t", 1, (1, 2))}
    writes = (None, "none", 1, 2)
    lefts = [(a,) for a in writes] + list(itertools.product(writes, repeat=2))
    for (reads, target), left, mark, state, auto, rec, kind in itertools.product(
            targets.items(), lefts, (None, 1, 2, "unreadable"), STATES, (True, False), ("integrity", "availability"), ("unknown", "none", "expand")):
        n += 1
        record = {"unreadable": "x"} if mark == "unreadable" else {"epoch": mark, "by": "l0"} if mark else {}
        check = {"state": "unknown", state: True, "changes": ["x"]} if state in ("unseen", "unreadable") else {"state": state or "unknown", "changes": []}
        got = epochs.compare(record, target, [rel(f"l{i}", w, (1, w if isinstance(w, int) else 1)) for i, w in enumerate(left)])
        go = datastate.retreat_decision(epochs.completed(check, got), automatic=auto, recovery=rec, kind=kind)["go"]
        before = datastate.retreat_decision(check, automatic=auto, recovery=rec, kind=kind)["go"]
        everybody = reads and None not in left and mark != "unreadable"
        newer = reads and mark not in (None, "unreadable") and mark > target["meta"]["data"]["reads"][1]      # known, whoever said nothing since
        data = mark or max([w for w in left if isinstance(w, int)], default=target["meta"].get("data", {}).get("writes"))
        read = {None: (), "1": (1,), "2": (2,), "1..2": (1, 2)}[reads]
        case = {"target_reads": reads, "left_write": list(left), "mark": mark, "database": state, "by": "watchdog" if auto else "person",
                "recovery": rec, "declared": kind, "went": go}
        if (everybody and data not in read or newer) and go or everybody and data in read and state == "unseen" and not go:
            bad("D10", case)
        if go and not before and not (everybody and state == "unseen") or not everybody and not newer and go != before:
            bad("D11", case)
    return n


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
            all_none = all(k == "none" for k in seq)
            all_expand = all(k in ("expand", "none") for k in seq) and "expand" in seq
            for state, eo, auto, acc, rec in itertools.product(STATES, (True, False), (True, False), (True, False),
                                                               ("integrity", "availability")):
                checked += 1
                go = decide(state, eo, auto, acc, rec, kind)
                case = {"releases": list(seq), "database": state, "expand_consistent": eo,
                        "by": "watchdog" if auto else "person", "accepted": acc, "recovery": rec, "went": go}
                exception = all_expand and eo and rec == "availability"
                trusted = state == "unseen" and all_none
                if auto and not acc and state == "changed" and go and not exception:
                    bad("D1", case)
                if hard and not acc and go:
                    bad("D2", case)
                if auto and not acc and go and not decide(state, eo, auto, acc, rec, "unknown") and not exception and not trusted:
                    bad("D3", case)
                if auto and not acc and state in ("unknown", None, "unseen", "unreadable") and rec == "integrity" and go \
                        and not trusted:
                    bad("D4", case)
                if not auto and not acc and state == "unreadable" and go:
                    bad("D9", case)
                if acc and not go:
                    bad("D5", case)

    pairs = shapes(bad)
    marks = epochs_(bad)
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

    out = {"model": "admission", "retreats_checked": checked, "deploys_checked": deploys, "shapes_checked": pairs, "epochs_checked": marks,
           "max_releases_left": ARGS.length, "violations": violations}
    if ARGS.json:
        print(json.dumps(out, indent=1, sort_keys=True))
    else:
        print(f"admission model: {checked} retreats (up to {ARGS.length} releases left), {pairs} pairs of releases, {marks} decisions on data epochs, {deploys} deploy admissions")
        for name, case in sorted(violations.items()):
            print(f"VIOLATION {name}: {json.dumps(case, sort_keys=True)}")
        if not violations:
            print("no violation of D1..D11")
    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main())
