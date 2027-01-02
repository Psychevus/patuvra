"""One admission rule for code and data (section 5 of the directive that came with the independent review of 0.24.0).

What a release's authors declare about its migration (paas.toml [migration] kind) and what the platform measures
decide together whether older code may go back on a database, and whether a release may be applied without a
person: a rollback by hand or by the watchdog, a canary's retreat, a deploy (and a canary) of a destructive
migration, a release command that exits 0 or fails, and a deploy that recovery undoes after its migration ran.
A declaration is a claim the platform cannot prove; it can contradict one, and it never makes an automatic step less
careful than an undeclared release, except "expand" where the environment chose recovery = "availability".
"""
from __future__ import annotations

import json
import unittest
from unittest import mock

import test_datastate as td
import test_canary as tc

pctl, datastate = td.pctl, td.datastate


class Declarations(unittest.TestCase):
    def test_kinds_and_mistakes(self):
        self.assertEqual(datastate.check_declaration({}), (None, []))
        for k in datastate.KINDS:
            self.assertEqual(datastate.check_declaration({"migration": {"kind": k}}), ({"kind": k}, []))
        got, bad = datastate.check_declaration({"migration": {"kind": "expand", "note": "adds orders.ref"}})
        self.assertEqual((got, bad), ({"kind": "expand", "note": "adds orders.ref"}, []))
        for raw in ({"kind": "safe"}, {"kind": "expand", "extra": 1}, "expand", {"kind": "none", "note": "x" * 201},
                    {"kind": "none", "note": "two\nlines"}, {}):
            with self.subTest(raw=raw):
                got, bad = datastate.check_declaration({"migration": raw})
                self.assertIsNone(got)
                self.assertTrue(bad and bad[0].startswith("migration:"))

    def test_strongest(self):
        s = datastate.strongest
        self.assertEqual(s([]), "unknown")
        self.assertEqual(s(["none"]), "none")
        self.assertEqual(s(["none", "expand"]), "expand")
        self.assertEqual(s(["expand", "forward"]), "forward")
        self.assertEqual(s(["expand", "unknown", "forward"]), "unknown")
        self.assertEqual(s(["none", "destructive", "expand"]), "destructive")
        self.assertEqual(s(["destructive", "irreversible"]), "irreversible")


def db(cols=3, cons=1, ledger=("1_init",), schema="s1", renamed=False, items=True):
    columns = [f"col{i}" for i in range(cols)]
    if renamed:
        columns[0] = "col0-renamed"
    return {"db": {"service": "pg", "database": "shop", "schema": schema,
                   "sections": {"columns": [cols, f"c{cols}"], "constraints": [cons, f"k{cons}"]},
                   **({"items": {"columns": columns, "constraints": [f"k{i}" for i in range(cons)]}} if items else {}),
                   "ledgers": {"Prisma": {"count": len(ledger), "digest": "|".join(ledger), "tail": list(ledger)}}}}


class ExpandCheck(unittest.TestCase):
    def test_an_addition_is_consistent_with_expand(self):
        cmp = datastate.compare(db(), db(cols=4, ledger=("1_init", "2_add_ref"), schema="s2"))
        self.assertEqual((cmp["state"], cmp["expand_ok"]), ("changed", True))

    def test_a_removal_or_a_rewritten_ledger_is_not(self):
        for now, word in ((db(cols=2, ledger=("1_init", "2_drop"), schema="s2"), "tables and columns the older"),
                          (db(cols=3, cons=0, schema="s2"), "constraints the older"),
                          (db(ledger=("1_init_v2",), schema="s2"), "were rewritten"),
                          (db(ledger=("0_back",) * 0, schema="s2"), "went back"),
                          ({"db": {**db()["db"], "schema": "s2", "ledgers": {}}}, "ledger is gone")):
            with self.subTest(word=word):
                cmp = datastate.compare(db(), now)
                self.assertFalse(cmp["expand_ok"])
                self.assertIn(word, " ".join(cmp["not_expand"]))

    def test_nothing_recorded_is_not_consistent(self):                                                                # DS24
        for then in (None, {}, {"cache": {"service": "vk", "kind": "valkey", "schemaless": True}}):
            ok, why = datastate.expand_consistent(then, db())
            self.assertFalse(ok)
            self.assertIn("nothing was recorded", why[0])

    def test_FIX_a_rename_beside_an_addition_is_seen(self):
        """Counts alone (the first cut of this check) let an added column hide a dropped or renamed one."""
        ok, why = datastate.expand_consistent(db(), db(cols=4, renamed=True, schema="s2"))
        self.assertFalse(ok)
        self.assertIn("1 of the tables and columns", why[0])
        ok, why = datastate.expand_consistent(db(), db(cols=3, renamed=True, schema="s2"))
        self.assertFalse(ok)

    def test_no_items_recorded_is_not_known_never_consistent(self):
        ok, why = datastate.expand_consistent(db(items=False), db(cols=4, ledger=("1_init", "2"), schema="s2"))
        self.assertFalse(ok)
        self.assertIn("not recorded", why[0])
        doc = " ".join((datastate.expand_consistent.__doc__ or "").split())   # 3.13 strips a docstring's indent, 3.11/3.12 do not
        self.assertIn("never proves the declaration", doc)

    def test_more_migrations_than_the_tail_cannot_be_compared(self):
        many = tuple(f"{i:03}" for i in range(1, datastate.TAIL + 5))
        ok, why = datastate.expand_consistent(db(), db(ledger=("1_init",) + many, schema="s2"))
        self.assertFalse(ok)
        self.assertIn("more migrations since", why[0])


class Decision(unittest.TestCase):
    def d(self, state, kind, auto=False, ok=False, rec="integrity", expand_ok=True):
        return datastate.retreat_decision({"state": state, "expand_ok": expand_ok}, automatic=auto, accepted=ok,
                                          recovery=rec, kind=kind)

    def test_the_table(self):
        rows = [  # state, kind, automatic, accepted, recovery, expand_ok -> go
            ("same", "destructive", False, False, "integrity", True, False),     # a fingerprint proves no reversibility
            ("same", "irreversible", True, False, "availability", True, False),
            ("none", "destructive", False, False, "integrity", True, False),
            ("same", "destructive", False, True, "integrity", True, True),       # a person accepted it
            ("changed", "none", False, False, "integrity", True, False),         # contradicted
            ("changed", "expand", False, False, "integrity", True, True),        # a person, declared and consistent
            ("changed", "expand", True, False, "integrity", True, False),        # the watchdog: not on a claim
            ("changed", "expand", True, False, "availability", True, True),
            ("changed", "expand", False, False, "integrity", False, False),      # declared, disproved
            ("changed", "forward", False, False, "integrity", True, False),
            ("changed", "unknown", False, False, "integrity", True, False),
            ("same", "unknown", True, False, "integrity", True, True),
            ("unknown", "expand", True, False, "integrity", True, False),
            ("unknown", "none", False, False, "integrity", True, True)]
        for state, kind, auto, ok, rec, eo, go in rows:
            with self.subTest(state=state, kind=kind, automatic=auto, accepted=ok, recovery=rec, expand_ok=eo):
                self.assertEqual(self.d(state, kind, auto, ok, rec, eo)["go"], go)

    def test_an_accepted_irreversible_retreat_still_says_so(self):
        self.assertIn("restore", self.d("same", "irreversible", ok=True)["note"])


class Rollback(unittest.TestCase):
    """pctl.rollback with what the releases being left declared (RollbackDecisions' fixture)."""

    def setUp(self):
        self.f = td.RollbackDecisions("test_same_schema_goes_ahead")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)            # what its setUp registered (relfix.trust patches)
        self.addCleanup(self.f.tearDown)
        self.ctx = self.f.ctx

    def declare(self, kind, recovery="integrity"):
        new = self.f.new

        def stored(ctx, app, env, rid):
            return {"meta": {"migration": {"kind": kind}}, "env_config": {"recovery": recovery}} if rid == new else None
        p = mock.patch.object(pctl, "stored_spec", stored)
        p.start()
        self.addCleanup(p.stop)

    def roll(self, **kw):
        with mock.patch.object(pctl, "step"):
            return pctl.rollback(self.ctx, "shop", "production", **kw)

    def test_FIX_a_destructive_release_is_not_left_on_an_unchanged_fingerprint(self):
        self.declare("destructive")
        self.f.now_is(self.f.then)                            # schema and ledger as the older release saw them
        for reason in ("manual", "watchdog"):
            with self.subTest(reason=reason), self.assertRaises(pctl.RollbackHeld) as e:
                self.roll(reason=reason)
            self.assertIn("destructive migration", str(e.exception))
        self.assertEqual(self.f.deployed, [])
        self.assertEqual(self.roll(schema_changed_ok=True), "deployed")

    def test_FIX_declared_none_but_changed_names_the_contradiction(self):
        self.declare("none")
        self.f.now_is(self.f.changed())
        with self.assertRaises(pctl.RollbackHeld) as e:
            self.roll()
        self.assertIn("declared no schema change", str(e.exception))

    def expanded(self):
        then = {"db": {**self.f.then["db"], "items": {"columns": ["a"]}}}
        hist = self.ctx.env_dir("shop", "production") / "history.jsonl"
        hist.write_text(json.dumps({"release": self.f.old, "result": "active", "data": then}) + "\n" +
                        json.dumps({"release": self.f.new, "result": "active"}) + "\n")
        return {"db": {**then["db"], "schema": "s2", "sections": {"columns": [2, "y"]}, "items": {"columns": ["a", "b"]},
                       "ledgers": {"Prisma": {"count": 2, "digest": "d2", "tail": ["1_init", "2_add_ref"]}}}}

    def test_FIX_a_consistent_expansion_lets_a_person_go_back_without_the_flag(self):
        self.declare("expand")
        self.f.now_is(self.expanded())
        self.assertEqual(self.roll(), "deployed")
        with self.assertRaises(pctl.RollbackHeld):
            self.roll(reason="watchdog")                      # integrity first: not on a claim

    def test_availability_lets_the_watchdog_go_back_on_a_consistent_expansion(self):
        self.declare("expand", recovery="availability")
        self.f.now_is(self.expanded())
        self.assertEqual(self.roll(reason="watchdog"), "deployed")

    def test_an_expansion_that_dropped_something_is_held(self):
        self.declare("expand", recovery="availability")
        bad = self.expanded()
        bad["db"]["items"] = {"columns": ["b", "c"]}         # "a" is gone; the count grew
        self.f.now_is(bad)
        with self.assertRaises(pctl.RollbackHeld):
            self.roll()

    def test_kinds_left_reads_every_release_since_the_target(self):
        hist = self.ctx.env_dir("shop", "production") / "history.jsonl"
        mid = "c" * 64
        with open(hist, "a") as f:
            f.write(json.dumps({"release": mid, "result": "active"}) + "\n")
        specs = {self.f.new: {"meta": {"migration": {"kind": "expand"}}}, mid: {"meta": {"migration": {"kind": "irreversible"}}}}
        with mock.patch.object(pctl, "stored_spec", lambda ctx, a, e, rid: specs.get(rid)):
            self.assertEqual(sorted(pctl.kinds_left(self.ctx, "shop", "production", self.f.old)), ["expand", "irreversible"])
            self.assertEqual(pctl.kinds_left(self.ctx, "shop", "production", mid), ["expand"])


class Risk(unittest.TestCase):
    def spec(self, kind=None, canary=False):
        envc = {"memory": "256m", "cpus": "0.5", "strategy": "canary" if canary else "rolling", "hosts": []}
        if canary:
            envc.update(canary_steps=[10, 50], canary_step_seconds=300, canary_min_requests=50)
        return {"app": "shop", "env": "staging", "violations": [], "env_config": envc,
                "compose": {"services": {"web": {"image": "x"}}}, "secrets_sha256": None,
                "meta": {"route_service": "web", **({"migration": {"kind": kind}} if kind else {})}}

    def risk(self, spec, active=True):
        with mock.patch.object(pctl, "capacity_check", return_value={"ok": True, "headroom_pct": 50}):
            return pctl.assess_risk(None, spec, self.spec() if active else None)

    def test_FIX_a_destructive_or_irreversible_migration_needs_a_person(self):
        for kind in datastate.HARD:
            with self.subTest(kind=kind):
                r = self.risk(self.spec(kind))
                self.assertTrue(r.get("approval_required"))
                self.assertIn("declares " + {"irreversible": "an "}.get(kind, "a ") + kind + " migration", " ".join(r["reasons"]))
        self.assertIn("backup", " ".join(self.risk(self.spec("irreversible"))["reasons"]))

    def test_FIX_not_under_a_canary(self):
        r = self.risk(self.spec("destructive", canary=True))
        self.assertEqual(r["level"], "blocked")

    def test_undeclared_expand_and_first_deploys_are_as_before(self):
        base = self.risk(self.spec())
        for kind in ("expand", "none", "forward", "unknown"):
            self.assertEqual(self.risk(self.spec(kind))["score"], base["score"])
        self.assertNotIn("approval_required", self.risk(self.spec("destructive"), active=False))


class CanaryRetreat(unittest.TestCase):
    def setUp(self):
        self.life = tc.Life("state")
        self.life.setUp()
        self.addCleanup(self.life.doCleanups)            # what its setUp registered (relfix.trust patches)
        self.addCleanup(self.life.tearDown)

    def test_FIX_a_destructive_canary_is_held_not_retreated(self):
        life = self.life
        self.assertEqual(life.start(), "canary")
        spec = life.spec(tc.NEW)
        spec["meta"]["migration"] = {"kind": "destructive"}
        (life.ctx.release_dir("shop", "prod", tc.NEW) / "spec.json").write_text(json.dumps(spec))
        life.calls.clear()
        with self.assertRaises(life.p.RollbackHeld) as e:
            tc.canary.abort(life.p, life.ctx, "shop", "prod", "regression", by="watchdog")
        self.assertIn("destructive migration", str(e.exception))
        self.assertTrue(life.state()["held"])
        self.assertEqual(life.calls, [])
        tc.canary.abort(life.p, life.ctx, "shop", "prod", "a person looked", by="ops", schema_changed_ok=True)
        self.assertIsNone(life.state())


if __name__ == "__main__":
    unittest.main()


import test_release_step as trs  # noqa: E402
import jobs  # noqa: E402
import services  # noqa: E402

import asroot

rpctl = trs.pctl


class ReleaseCommand(unittest.TestCase):
    """deploy(): exit 0 is no proof that a migration did what it declared, a failed exit no proof that it did nothing."""

    def setUp(self):
        self.d = trs.Deploy("run_cmd")
        self.d.setUp()
        self.addCleanup(self.d.doCleanups)            # what its setUp registered (relfix.trust patches)
        self.addCleanup(self.d.tearDown)
        self.d.spec["meta"]["bindings"] = {"db": {"service": "pg", "database": "shop"}}
        p = mock.patch.object(services, "ensure_binding", lambda *a, **k: None)
        p.start()
        self.addCleanup(p.stop)

    def measured(self, *states):
        seq = list(states)
        return mock.patch.object(datastate, "measure", lambda p, ctx, spec: seq.pop(0) if len(seq) > 1 else seq[0])

    def test_FIX_declared_none_but_the_command_changed_the_schema(self):
        self.d.spec["meta"]["migration"] = {"kind": "none"}
        with self.measured(db(), db(cols=4, ledger=("1_init", "2_add"), schema="s2")):
            self.assertEqual(self.d.deploy({"ok": True, "exit": 0, "seconds": 0.2, "output": ""}), "deployed")
        kinds = [k for k, _ in self.d.events]
        self.assertIn("deploy.migration_contradicted", kinds)
        rec = json.loads((self.ctx_dir() / "history.jsonl").read_text().splitlines()[-1])
        self.assertEqual(rec["contradicted"]["declared"], "none")

    def test_FIX_declared_expand_but_it_dropped_a_column(self):
        self.d.spec["meta"]["migration"] = {"kind": "expand"}
        with self.measured(db(), db(cols=2, ledger=("1_init", "2_drop"), schema="s2")):
            self.d.deploy({"ok": True, "exit": 0, "seconds": 0.2, "output": ""})
        ev = dict(self.d.events)["deploy.migration_contradicted"]
        self.assertIn("tables and columns the older release ran with are gone", " ".join(ev["not_expand"]))

    def test_a_consistent_expansion_is_quiet(self):
        self.d.spec["meta"]["migration"] = {"kind": "expand"}
        with self.measured(db(), db(cols=4, ledger=("1_init", "2_add"), schema="s2")):
            self.d.deploy({"ok": True, "exit": 0, "seconds": 0.2, "output": ""})
        self.assertNotIn("deploy.migration_contradicted", [k for k, _ in self.d.events])

    def test_FIX_a_failed_command_on_a_database_that_cannot_be_measured_says_so(self):
        gone = {"db": {"service": "pg", "database": "shop", "unknown": "connection refused"}}
        with self.measured(db(), gone), self.assertRaises(rpctl.PctlError):
            self.d.deploy({"ok": False, "exit": 1, "seconds": 0.2, "output": "boom"})
        rec = json.loads((self.ctx_dir() / "history.jsonl").read_text().splitlines()[-1])
        self.assertIn("connection refused", " ".join(rec["schema_unknown"]))

    def ctx_dir(self):
        return self.d.ctx.env_dir("shop", "production")


class Recovery(unittest.TestCase):
    """recover() undoes a deploy cut off after its release command: the previous release serves on what it changed."""

    def setUp(self):
        self.d = trs.Deploy("run_cmd")
        self.d.setUp()
        self.addCleanup(self.d.doCleanups)            # what its setUp registered (relfix.trust patches)
        self.addCleanup(self.d.tearDown)
        self.ctx, self.spec = self.d.ctx, self.d.spec
        self.prev = "a" * 64
        edir = self.ctx.env_dir("shop", "production")
        edir.mkdir(parents=True, exist_ok=True)
        (edir / "active.json").write_text(json.dumps({"release": self.prev, "project": "p"}))
        (edir / "history.jsonl").write_text(json.dumps({"release": self.prev, "result": "active", "data": db()}) + "\n")
        (edir / rpctl.JOURNAL).write_text(json.dumps({"release": self.spec["release"], "phase": "starting",
                                                      "previous": self.prev}))
        self.specs = {self.spec["release"]: self.spec,
                      self.prev: {"meta": {"bindings": {"db": {"service": "pg", "database": "shop"}}}}}

    def recover(self, phase, now):
        with mock.patch.multiple(rpctl, stored_spec=lambda ctx, a, e, rid: self.specs.get(rid),
                                 teardown=lambda *a, **k: None, apply_routes=lambda *a, **k: None,
                                 routes_from_state=lambda *a, **k: {}, expected_containers=lambda s: 1), \
                mock.patch.object(jobs, "step_state", lambda *a: {"phase": phase} if phase else None), \
                mock.patch.object(datastate, "measure", lambda p, ctx, spec: now):
            return rpctl.recover(self.ctx)

    def test_FIX_undone_after_its_migration_is_said(self):
        out = self.recover("done", db(cols=4, ledger=("1_init", "2_add"), schema="s2"))
        self.assertIn("its release command had done: database changed", out[0])
        ev = dict(self.d.events)["deploy.recovered_on_migration"]
        self.assertEqual((ev["serving"], ev["state"]), (self.prev, "changed"))

    def test_nothing_ran_or_nothing_changed_is_quiet(self):
        for phase, now in ((None, db(cols=9, schema="s9")), ("done", db())):
            with self.subTest(phase=phase):
                (self.ctx.env_dir("shop", "production") / rpctl.JOURNAL).write_text(json.dumps(
                    {"release": self.spec["release"], "phase": "starting", "previous": self.prev}))
                self.d.events.clear()
                self.recover(phase, now)
                self.assertNotIn("deploy.recovered_on_migration", [k for k, _ in self.d.events])

    def test_a_destructive_declaration_is_said_even_on_an_unchanged_fingerprint(self):
        self.spec["meta"]["migration"] = {"kind": "destructive"}
        self.recover("started", db())
        self.assertIn("deploy.recovered_on_migration", [k for k, _ in self.d.events])


class Restore(unittest.TestCase):
    """pitr restore --replace puts older data under the running code: admitted by the same rule (a person's step)."""

    def setUp(self):
        import types
        import pitr
        self.pitr = pitr
        self.f = td.RollbackDecisions("test_same_schema_goes_ahead")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)            # what its setUp registered (relfix.trust patches)
        self.addCleanup(self.f.tearDown)
        self.ctx = self.f.ctx
        hist = self.ctx.env_dir("shop", "production") / "history.jsonl"
        hist.write_text(json.dumps({"release": self.f.new, "result": "active", "data": db()}) + "\n")
        spec = {"meta": {"bindings": {"db": {"service": "pg", "database": "shop"}}}}
        self.p = types.SimpleNamespace(all_active=lambda ctx: [("shop", "production")],
                                       stored_spec=lambda ctx, a, e, rid: spec if rid == self.f.new else None)
        self.svcmod = types.SimpleNamespace(_exec=lambda *a, **k: "", FP_SCHEMA="x")

    def admit(self, recovered):
        with mock.patch.object(datastate, "measure_pg", lambda p, svc, db: recovered["db"]):
            return self.pitr.restore_admission(self.svcmod, self.p, self.ctx, {"name": "pg"}, {}, "shop")

    def test_FIX_a_recovered_schema_older_than_the_running_code_is_held(self):
        out = self.admit(db(cols=2, ledger=("1_init",), schema="s0"))
        self.assertEqual([(x["app"], x["state"], x["go"]) for x in out], [("shop", "changed", False)])

    def test_the_schema_the_running_code_ran_on_goes(self):
        self.assertEqual([x["go"] for x in self.admit(db())], [True])

    def test_another_database_is_not_concerned(self):
        with mock.patch.object(datastate, "measure_pg", lambda p, svc, db: db()["db"]):
            out = self.pitr.restore_admission(self.svcmod, self.p, self.ctx, {"name": "pg"}, {}, "other")
        self.assertEqual(out, [])

    def test_the_cli_and_the_refusal_name_the_flag(self):
        src = (td.ROOT / "pctl" / "pitr.py").read_text()
        self.assertIn("if held and not schema_changed_ok", src)
        self.assertIn("--schema-changed-ok", (td.ROOT / "pctl" / "cli.py").read_text())


@asroot.needed("root's own copy of the record")
class BrokerWrittenHistory(unittest.TestCase):
    """The history is in the state tree, which the broker writes: root keeps its own copy of what each release ran on
    (section 8 of the directive, "broker-writable status representations"), and a history that disagrees with it is
    "could not compare", never "same"."""

    def setUp(self):
        self.f = td.RollbackDecisions("test_same_schema_goes_ahead")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)            # what its setUp registered (relfix.trust patches)
        self.addCleanup(self.f.tearDown)
        self.ctx = self.f.ctx
        self.hist = self.ctx.env_dir("shop", "production") / "history.jsonl"
        self.hist.write_text("")
        with mock.patch("imagegc.note_active"):
            for rid, data in ((self.f.old, self.f.then), (self.f.new, None)):
                pctl.record(self.ctx, {"app": "shop", "env": "production", "release": rid, "project": "p"}, "active",
                            **({"data": data} if data else {}))

    def test_root_keeps_its_own_copy(self):
        import jobs
        path = jobs.mirror_dir(self.ctx) / "shop" / "production.data.json"
        self.assertEqual(oct(path.stat().st_mode & 0o777), "0o600")
        runs = json.loads(path.read_text())["runs"]
        self.assertEqual([(r["release"], r["data"]) for r in runs], [(self.f.old, self.f.then)])

    def test_FIX_a_forged_history_does_not_let_the_watchdog_go_back(self):
        now = self.f.changed()
        lines = [json.loads(x) for x in self.hist.read_text().splitlines()]
        lines[0]["data"] = now                                # the broker makes the old release look like today
        self.hist.write_text("".join(json.dumps(x) + "\n" for x in lines))
        self.f.now_is(now)
        with self.assertRaises(pctl.RollbackHeld) as e:
            with mock.patch.object(pctl, "step"):
                pctl.rollback(self.ctx, "shop", "production", reason="watchdog")
        self.assertIn("differs from root's own copy", str(e.exception))
        self.assertEqual(self.f.deployed, [])

    def test_a_history_whose_names_were_taken_out_says_the_same(self):
        """Up to 0.27 a sealed DB_NAME was taken out of the history, which then "someone had changed": every return to that release was refused."""
        lines = [json.loads(x) for x in self.hist.read_text().splitlines()]
        name = next(iter(lines[0]["data"]))
        whole = lines[0]["data"][name]["database"]
        for said, same in (("[REDACTED]", True), (whole[:2] + "[REDACTED]", True), ("other[REDACTED]", False), (whole + "x", False)):
            lines[0]["data"][name]["database"] = said
            self.hist.write_text("".join(json.dumps(x) + "\n" for x in lines))
            got = datastate.recorded_for(pctl, self.ctx, "shop", "production", self.f.old)
            self.assertEqual(datastate.MISMATCH not in got, same, said)
            if same:
                self.assertEqual(got, self.f.then, "root's own copy is what counts")
        lines[0]["data"][name].update(database="[REDACTED]", schema="0" * 16)
        self.hist.write_text("".join(json.dumps(x) + "\n" for x in lines))
        self.assertIn(datastate.MISMATCH, datastate.recorded_for(pctl, self.ctx, "shop", "production", self.f.old))

    def test_a_copy_that_cannot_be_read_is_no_reason_to_believe_the_history(self):
        """R14-63: it counted as "root has none", and one of the wrong shape ended every rollback in a traceback."""
        import jobs
        path = jobs.mirror_dir(self.ctx) / "shop" / "production.data.json"
        self.f.now_is(self.f.then)
        for torn in ("", "[]", '{"runs": 7}', '{"runs": [{"rel'):
            with self.subTest(torn=torn):
                path.write_text(torn)
                with self.assertRaises(pctl.RollbackHeld) as e, mock.patch.object(pctl, "step"):
                    pctl.rollback(self.ctx, "shop", "production", reason="watchdog")
                self.assertIn("root's own record", str(e.exception))
                self.assertEqual(self.f.deployed, [])
                datastate.note(pctl, self.ctx, "shop", "production", self.f.old, self.f.then)      # the next deploy
                self.assertEqual(len(json.loads(path.read_text())["runs"]), 1)

    def test_an_honest_history_is_used_as_before(self):
        self.f.now_is(self.f.then)
        with mock.patch.object(pctl, "step"):
            self.assertEqual(pctl.rollback(self.ctx, "shop", "production", reason="watchdog"), "deployed")
