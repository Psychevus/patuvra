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

A second search (--records N) is about what is written down of a canary (canarystate.py; C-01 to C-04 of the review of 0.27.0): the
two files and what the front door was told. Every sequence of up to N of

  good, bad    the watchdog's pass, at the end of a step with good evidence, or on a regression
  promote, person-ok   a person ends it
  lose1 lose2, tear1 tear2, old1 old2   the environment's file, or root's copy, is gone, is torn, or is what it was before the
               last decision; tear-door: what the front door was told is torn
  full1 full2  the watchdog's pass on a regression, with no room for the environment's file, or for root's copy, and none to tell
               the front door (A2 of the review of 0.28.0). At most two of these and of the line above in one sequence.

on a database that is the same, or that the canary changed. The oracle keeps only what was announced (the share, held or not, ended or not):

  C4  a canary that nobody ended is served at the share it had, after any fault and after the pass that follows
  C5  one that was held is held until a person ends it
  C6  one that ended does not come back, and its files are gone after the next pass

--only EV,EV,... takes sequences of those events alone.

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
ap.add_argument("--records", type=int, default=0, metavar="N", help="search the records instead, to this depth")
ap.add_argument("--only", default="", metavar="EV,EV", help="with --records: sequences of these events alone, for a search that has to be quick")
ap.add_argument("--json", action="store_true")
ARGS = ap.parse_args()
TREE = Path(ARGS.tree)
sys.path.insert(0, str(TREE / "tests" / "unit"))
sys.path.insert(1, str(TREE / "pctl"))
import test_canary as tc  # noqa: E402

pctl, canary = tc.pctl, tc.canary
FAULTS = ("lose1", "lose2", "tear1", "tear2", "old1", "old2", "tear-door")
ACTS = ("good", "bad", "promote", "person-ok")
FULL = ("full1", "full2")
ONLY = tuple(filter(None, ARGS.only.split(",")))
if unknown := set(ONLY) - {*ACTS, *FULL, *FAULTS}:
    ap.error(f"--only: no such event: {', '.join(sorted(unknown))}")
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


class Records(World):
    """The files are real ones, and what the front door was told is written down as routing.apply_routes does."""
    def __init__(self, changed: bool):
        super().__init__("unknown", changed)
        p, self.told = self.p, self.ctx.state / "routes.json"
        self.first, self.copy = canary.path(self.ctx, "shop", "prod"), canary._copy(self.ctx, "shop", "prod")
        self.was = {self.first: self.first.read_text(), self.copy: self.copy.read_text()}
        self.ctx.history = lambda app, env, strict=False: [json.loads(x) for x in (self.ctx.env_dir(app, env) / "history.jsonl").read_text().splitlines()]
        self.full, write = None, p.write_atomic
        p.write_atomic = lambda f, *a, **kw: self.room(f) or write(f, *a, **kw)
        p.apply_routes = lambda ctx, routes: (self.life.calls.append(("routes", json.dumps(routes))), self.room(self.full), self.told.write_text(json.dumps(routes)))
        self.evidence = [mock.patch.object(canary, "evidence", lambda *a: {"verdict": self.verdict, "reason": "model"}),
                         mock.patch("hostclaims.goes_live", self.goes_live), mock.patch("hostclaims.settled", lambda *a: ([], [], None))]
        for m in self.evidence:
            m.start()
        p.apply_routes(self.ctx, p.routes_from_state(self.ctx))

    def goes_live(self, p, ctx, spec, *a):
        (ctx.env_dir("shop", "prod") / "active.json").write_text(json.dumps({"release": spec["release"], "project": spec["project"]}))

    def close(self):
        for m in self.evidence:
            m.stop()
        super().close()

    def room(self, f) -> None:
        if self.full and Path(f) == self.full:
            raise OSError(28, "No space left on device")

    def share(self) -> int:
        """What a route change made now gives the canary."""
        return (self.p.routes_from_state(self.ctx)["shop/prod"].get("canary") or {}).get("weight", 0)

    def held(self) -> bool:
        return bool((canary.load(self.p, self.ctx, "shop", "prod") or {}).get("held"))

    def fault(self, ev):
        f = {"1": self.first, "2": self.copy, "r": self.told}[ev[-1]]
        if ev.startswith("lose"):
            f.unlink(missing_ok=True)
        elif ev.startswith("tear"):
            f.write_text('{"rel')
        else:
            f.write_text(self.was[f])

    def act(self, ev):
        for f in self.was:
            if f.exists():
                self.was[f] = f.read_text()
        if ev in ("good", "bad", *FULL):
            self.verdict = "ok" if ev == "good" else "regression"
            self.life.t += 301 if ev == "good" else 30
            self.full = {"full1": self.first, "full2": self.copy}.get(ev)
            canary.tick(self.p, self.ctx)
            self.full = None
        elif ev == "promote":
            canary.promote(self.p, self.ctx, "shop", "prod", canary.load(self.p, self.ctx, "shop", "prod"), by="ada")
        else:
            canary.abort(self.p, self.ctx, "shop", "prod", "model", by="ada", schema_changed_ok=True)


def records() -> int:
    violations: dict[str, dict] = {}
    runs = 0
    for changed in (False, True):
        for n in range(1, ARGS.records + 1):
            for seq in itertools.product(ONLY or ACTS + FULL + FAULTS, repeat=n):
                if sum(e in FAULTS + FULL for e in seq) > 2 or seq[-1] in FAULTS and n < ARGS.records:
                    continue
                runs += 1
                w, share, held, over = Records(changed), 10, False, False
                try:
                    for i, ev in enumerate(seq):
                        case = {"database_changed": changed, "events": list(seq[:i + 1]), "was": [share, held, over]}
                        try:
                            if ev in FAULTS:
                                w.fault(ev)
                            elif over and ev not in ("good", "bad", *FULL):
                                continue
                            else:
                                w.act(ev)
                        except Exception as e:  # noqa: BLE001 - a record that stops the platform is what is searched for
                            violations.setdefault("C4", {**case, "raised": f"{type(e).__name__}: {e}"})
                            break
                        if ev in ("promote", "person-ok"):
                            share, held, over = 0, False, True
                        elif not over and not held and not w.held():
                            if ev == "good":                    # a step; the last one promotes
                                share = {10: 50, 50: 0}[share]
                                over = share == 0
                            elif ev == "bad" or ev in FULL and not w.share():       # a retreat that could not be written down comes with the next pass
                                share, over = 0, True
                        if not over and w.held():               # announced now, or before
                            held = True
                        try:
                            now = w.share()
                        except Exception as e:  # noqa: BLE001 - no route of any app can be rendered
                            violations.setdefault("C4", {**case, "raised": f"{type(e).__name__}: {e}"})
                            break
                        if over and now or over and ev in ("good", "bad") and (w.first.exists() or w.copy.exists()):
                            violations.setdefault("C6", {**case, "share": now})
                        elif not over and now != share:
                            violations.setdefault("C4", {**case, "share": now})
                        elif held and not w.held():
                            violations.setdefault("C5", case)
                        else:
                            continue
                        break
                finally:
                    w.close()
    out = {"model": "canary-records", "runs": runs, "depth": ARGS.records, "violations": violations}
    print(json.dumps(out, indent=1, sort_keys=True) if ARGS.json else f"canary records: {runs} sequences up to depth {ARGS.records}; " +
          ("; ".join(f"VIOLATION {k}: {json.dumps(v)}" for k, v in sorted(violations.items())) or "no violation of C4..C6"))
    return 1 if violations else 0


def main() -> int:
    if ARGS.records:
        return records()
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
