#!/usr/bin/env python3
"""Model checking of a canary's replacement and retreat (canary.abort, pctl.supersede_canary through pctl.deploy),
driving the tree's own code on the unit suite's doubles (tests/unit/test_canary.py's Life: Docker and the proxy are
recorded calls, the state and history are real files). Section 12 of the directive that came with the independent
review of 0.24.0 ("canary replacement"; R11-61 was found by hand).

    python3 tools/model/canary_model.py [--tree DIR] [--depth N] [--json]

A canary of release NEW runs at 10% beside OLD on one bound PostgreSQL database. Every sequence of up to N events:

  watchdog     the watchdog retreats it (a regression)
  person       a person retreats it (pctl canary abort), without --schema-changed-ok
  person-ok    a person retreats it with --schema-changed-ok
  awaiting     a newer release arrives and waits for approval
  blocked      a newer release arrives and is blocked by policy
  admitted     a newer release arrives, admitted (approved or under the risk limit)
  migrate      the database changes (an expansion: a column added; or, with --drop, a column dropped)

from every start: NEW declared unknown / expand / destructive, the database as OLD saw it or already changed.

The model's own oracle (docs/rollback.md, docs/canary.md), not the code's, says when OLD may get every request back:
a person with --schema-changed-ok always; otherwise never across a destructive declaration; on a database that is
the same, always; on a changed one, a person only when NEW declared expand and nothing OLD ran with is gone.

  C1  the canary is removed only by an event the oracle allows
  C2  an event that does not remove the canary leaves it serving: no route back to OLD alone, no teardown of NEW
  C3  a newer release that is not admitted (awaiting, blocked) changes nothing of the canary, held or not

Exit 1 on a violation; the first sequence reaching each is printed.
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
ap.add_argument("--depth", type=int, default=3)
ap.add_argument("--drop", action="store_true", help="the 'migrate' event drops a column instead of adding one")
ap.add_argument("--json", action="store_true")
ARGS = ap.parse_args()
TREE = Path(ARGS.tree)
sys.path.insert(0, str(TREE / "tests" / "unit"))
sys.path.insert(1, str(TREE / "pctl"))
import test_canary as tc  # noqa: E402

pctl, canary = tc.pctl, tc.canary
EVENTS = ("watchdog", "person", "person-ok", "awaiting", "blocked", "admitted", "migrate")
NEWER = "c" * 64


class Stop(Exception):
    pass


def db_state(cols):
    return {"db": {"service": "pg", "database": "shop_prod", "schema": f"s{len(cols)}{''.join(cols)}",
                   "sections": {"columns": [len(cols), "".join(cols)]}, "items": {"columns": list(cols)},
                   "ledgers": {}}}


class World:
    def __init__(self, kind: str, changed: bool):
        self.life = tc.Life("state")
        self.life.setUp()
        self.ctx, self.p = self.life.ctx, self.life.p
        self.ctx.policy = {"auto_apply_max_risk": 30}
        self.kind = kind
        self.then = ["a"]
        pctl.record(self.ctx, self.life.spec(tc.OLD), "active", source="git", data=db_state(self.then))
        self.cols = ["a", "b"] if changed else ["a"]
        self.life.with_database(db_state(self.cols))
        self.measure_now()
        if kind != "unknown":
            sp = json.loads((self.ctx.release_dir("shop", "prod", tc.NEW) / "spec.json").read_text())
            sp["meta"]["migration"] = {"kind": kind}
            (self.ctx.release_dir("shop", "prod", tc.NEW) / "spec.json").write_text(json.dumps(sp))
        self.life.start()
        self.life.calls.clear()

    def measure_now(self):
        import datastate
        datastate.measure = lambda p, ctx, spec: db_state(self.cols)

    def close(self):
        self.life.doCleanups()
        self.life.tearDown()

    def present(self):
        return canary.load(self.p, self.ctx, "shop", "prod") is not None

    def allowed(self, ev) -> bool:
        if ev == "person-ok":
            return True
        if ev in ("awaiting", "blocked", "migrate"):
            return False
        if self.kind == "destructive":
            return False
        if self.cols == self.then:
            return True
        consistent = set(self.then) <= set(self.cols)
        return ev == "person" and self.kind == "expand" and consistent

    def do(self, ev):
        if ev == "migrate":
            self.cols = [c for c in self.cols if c != "a"] + ["x"] if ARGS.drop else self.cols + ["m"]
            self.measure_now()
            return
        if ev in ("watchdog", "person", "person-ok"):
            try:
                canary.abort(self.p, self.ctx, "shop", "prod", "model", by="watchdog" if ev == "watchdog" else "ops",
                             schema_changed_ok=ev == "person-ok")
            except self.p.RollbackHeld:
                pass
            except canary.CanaryError:
                pass
            return
        risk = {"awaiting": {"level": "high", "score": 50, "reasons": ["model"]},
                "blocked": {"level": "blocked", "score": 99, "reasons": ["model"]},
                "admitted": {"level": "low", "score": 0, "reasons": []}}[ev]
        keep = {k: getattr(self.p, k) for k in ("apply_routes", "routes_from_state", "teardown", "stored_spec",
                                                "load_release")}
        with mock.patch.multiple(pctl, **keep, fenced_now=lambda ctx: None, assess_risk=lambda *a: dict(risk),
                                 once_per=lambda *a, **k: True, step=lambda *a, **k: None,
                                 journal=mock.Mock(side_effect=Stop), record=lambda *a, **k: None):
            try:
                pctl.deploy(self.ctx, self.life.spec(NEWER), source="git")
            except (Stop, pctl.PctlError):
                pass


def main() -> int:
    violations: dict[str, dict] = {}
    runs = 0
    for kind, changed in itertools.product(("unknown", "expand", "destructive"), (False, True)):
        for n in range(1, ARGS.depth + 1):
            for seq in itertools.product(EVENTS, repeat=n):
                w = World(kind, changed)
                runs += 1
                try:
                    for i, ev in enumerate(seq):
                        if not w.present():
                            break
                        may = w.allowed(ev)
                        w.life.calls.clear()
                        w.do(ev)
                        case = {"declared": kind, "database_changed_at_start": changed, "events": list(seq[:i + 1])}
                        if not w.present():
                            if not may:
                                violations.setdefault("C1", case)
                        else:
                            touched = [c for c in w.life.calls if c[0] == "teardown" and c[1] == tc.NEW or
                                       c[0] == "routes" and "canary" not in c[1]]
                            if touched:
                                violations.setdefault("C2", {**case, "calls": [c[0] for c in touched]})
                            if ev in ("awaiting", "blocked") and w.life.calls:
                                violations.setdefault("C3", {**case, "calls": [c[0] for c in w.life.calls]})
                finally:
                    w.close()
    out = {"model": "canary", "runs": runs, "depth": ARGS.depth, "drop": ARGS.drop, "violations": violations}
    if ARGS.json:
        print(json.dumps(out, indent=1, sort_keys=True))
    else:
        print(f"canary model: {runs} sequences up to depth {ARGS.depth}" + (" (migrate drops a column)" if ARGS.drop else ""))
        for name, case in sorted(violations.items()):
            print(f"VIOLATION {name}: {json.dumps(case, sort_keys=True)}")
        if not violations:
            print("no violation of C1..C3")
    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main())
