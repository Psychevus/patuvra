"""What a server does over several operations in a row, on the simulated server of lifecycle.py: a person's rollback
that holds (OPX-1), an automatic one that says how it ended (OPX-3), a deploy cut off anywhere (TST-02), a full disk
in the middle of a switch (TST-03), a canary environment that is rolled back.

Found by the reassessment of 0.25.0: the unit tests looked at one operation at a time, and no unit test called
reconcile() at all; each of these needs two operations that follow one another."""
import contextlib
import json
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lifecycle import APP, ENV, V1, V2, V3, V4, Sim, dm, full_disk  # noqa: E402

import holds  # noqa: E402


class PersonsRollback(Sim):
    """OPX-1, LEAD-4, LEAD-5: what a person rolled back from comes back only when a person says so."""

    def setUp(self):
        super().setUp()
        for rid in (V1, V2):
            self.reconcile(rid)
        self.ctx.actor = "dana"
        self.assertSettled(V2)

    def test_it_holds_through_reconcile_and_the_watchdog(self):
        self.assertEqual(self.rollback(), "deployed")
        for _ in range(3):
            summary = self.reconcile()
            self.watch()
            self.assertServes(V1)
            self.assertEqual(summary["deployed"] + summary["failed"], [])
            self.assertIn("rolled back by dana from the command line", summary["waiting"][0])

    def test_the_next_change_in_git_deploys_as_usual(self):
        self.rollback()
        self.reconcile()
        self.assertEqual(self.reconcile(V3)["deployed"], [f"{APP}/{ENV}"])
        self.assertSettled(V3)

    def test_git_asking_for_the_same_release_again_is_not_a_new_decision(self):
        self.rollback()
        self.reconcile(V3)
        self.reconcile(V2)                          # the fix was reverted: Git is back on what a person left
        self.assertServes(V3)

    def test_a_person_brings_it_back(self):
        ways = {"resume": lambda: holds.resume(self.pctl, self.ctx, APP, ENV),
                "rollback --to": lambda: self.rollback(to=V2),
                "approve": lambda: (self.pctl.write_atomic(self.edir / "pending.json", json.dumps({"release": V2})),
                                    self.pctl.approve(self.ctx, APP, ENV, V2))}
        for name, way in ways.items():
            with self.subTest(name):
                self.rollback(to=V1)
                self.reconcile()
                self.assertServes(V1)
                way()
                self.reconcile()
                self.assertSettled(V2)
                self.assertEqual(holds.left(self.pctl, self.ctx, APP, ENV).keys() - {V1}, set())

    def test_a_second_rollback_goes_further_back(self):
        self.reconcile(V3)
        self.rollback()
        self.assertServes(V2)
        self.rollback()
        self.assertServes(V1)                       # it went to V3, the release just left
        self.assertEqual(set(holds.left(self.pctl, self.ctx, APP, ENV)), {V2, V3})
        with self.assertRaisesRegex(self.pctl.PctlError, "rolled back from by a person"):
            self.rollback()

    def test_the_watchdog_does_not_go_back_to_it(self):
        self.rollback()
        self.forget()
        self.crash_loop(V1)
        self.watch(2)
        self.assertServes(V1)
        self.assertEqual(self.said("rollback.auto"), [])
        self.assertEqual(len(self.said("rollback.held")), 1)
        self.assertIn("rolled back from by a person", self.said("rollback.held")[0]["error"])

    def test_a_rollback_that_fails_leaves_no_hold(self):
        self.w.quality[V1] = "unhealthy"
        with self.assertRaises(self.pctl.PctlError):
            self.rollback()
        self.assertServes(V2)
        self.assertEqual(holds.left(self.pctl, self.ctx, APP, ENV), {})

    def test_a_rollback_cut_off_part_way_is_still_a_persons_decision(self):
        from lifecycle import dm
        cut = 0
        for k in range(1, 40):
            self._again()
            self.w.effects, self.w.crash_at = 0, k
            try:
                self.rollback()
            except dm.Crash:
                cut += 1
            else:
                break
            finally:
                self.w.crash_at = None
            self.reconcile()                        # recovery first, then what Git asks for: V2
            self.reconcile()
            with self.subTest(cut_off_before=k):
                self.assertEqual(self.w.served()[0], 200)
                if self.history()[-1] == V1:        # the switch was completed: then it holds
                    self.assertServes(V1)
        self.assertGreater(cut, 8)

    def _again(self):
        holds.resume(self.pctl, self.ctx, APP, ENV)
        if self.active() != V2:
            self.reconcile(V2)
        self.assertServes(V2)

    def test_a_new_rendering_of_the_same_files_is_still_held(self):
        """An upgrade can give the same files in Git a new release id: what they ask for was still rolled back from."""
        self.rollback()
        self.git[(APP, ENV)] = V2
        with mock.patch.object(self, "spec_of", lambda rid, real=self.spec_of: real(V4 if rid == V2 else rid)):
            summary = self.reconcile()
        self.assertServes(V1)
        self.assertIn("held", summary["waiting"][0])

    def test_status_plan_drift_and_the_doctor_say_the_same(self):
        import intel
        self.rollback()
        self.reconcile()
        with mock.patch.object(self.pctl, "automation", lambda ctx: {}):
            st = self.pctl.status(self.ctx)
        self.assertEqual(st["apps"][0]["waiting"]["next"], f"pctl resume {APP} {ENV}")
        item = self.pctl.cmd_plan_data(self.ctx, None, None)["items"][0]
        self.assertEqual((item["action"], item["release"], item["serving"]), ("none", V2, V1))
        self.assertIn("held: rolled back by dana", item["skipped"])
        self.assertEqual(self.pctl.cmd_plan_data(self.ctx, APP, ENV, by_hand=True)["items"][0]["action"], "deploy")
        dr = self.pctl.drift(self.ctx)
        self.assertTrue(dr["ok"], dr["issues"])
        found = intel.doctor({"proxy": True, "apps": st["apps"]}, {}, dr, {}, {}, [], 1.0)
        mine = [f for f in found if f.get("subject") == f"{APP}/{ENV}"]
        self.assertEqual([f["title"] for f in mine], [f"{APP}/{ENV} stays rolled back"])
        self.assertNotIn("pctl reconcile", [a["command"] for f in mine for a in f["actions"]])

    def test_an_unreadable_record_holds_and_says_so(self):
        (self.edir / holds.FILE).write_text("{torn")
        summary = self.reconcile(V3)
        self.assertServes(V2)
        self.assertIn("cannot be read", summary["waiting"][0])
        holds.resume(self.pctl, self.ctx, APP, ENV)
        self.reconcile()
        self.assertServes(V3)

    def test_destroying_an_environment_ends_its_holds(self):
        self.rollback()
        self.pctl.destroy(self.ctx, APP, ENV)
        self.assertEqual(self.reconcile()["deployed"], [f"{APP}/{ENV}"])


class AutomaticRollback(Sim):
    """OPX-3: one message about how it ended, sent once it has ended."""

    def setUp(self):
        super().setUp()
        for rid in (V1, V2):
            self.reconcile(rid)
        self.crash_loop(V2)
        self.forget()

    def outcomes(self):
        return [k for k, _ in self.events if k.startswith("rollback.") and k != "rollback.schema"]

    def test_done_is_said_when_it_is_done(self):
        order = []
        self.ctx.event = lambda kind, **kv: order.append((kind, self.active(), kv))
        self.watch()
        self.assertServes(V1)
        (_, serving, said), = [e for e in order if e[0] == "rollback.auto"]
        self.assertEqual((serving, said["release"], said["to"]), (V1, V2, V1))
        self.reconcile()
        self.assertServes(V1)

    def test_one_that_fails_is_never_called_done(self):
        self.w.quality[V1] = "unhealthy"
        for _ in range(4):
            self.watch()
            self.crash_loop(V2)
        self.assertServes(V2)
        self.assertEqual(self.outcomes(), ["rollback.started", "rollback.failed"])

    def test_one_that_is_held_is_never_called_done(self):
        with mock.patch.object(self.pctl, "schema_check", lambda *a: {"state": "changed", "changes": ["orders: gone"]}):
            for _ in range(4):
                self.watch()
                self.crash_loop(V2)
        self.assertServes(V2)
        self.assertEqual(self.outcomes(), ["rollback.started", "rollback.held"])

    def test_the_doctor_names_it_and_the_situation_is_not_normal(self):
        import attention
        import situation
        self.w.quality[V1] = "unhealthy"
        self.watch()
        found = attention.findings(self.pctl, self.ctx)
        self.assertEqual([f["severity"] for f in found], ["high"])
        self.assertIn("the automatic rollback failed", found[0]["title"])
        sit = situation.build({"apps": [{"app": APP, "env": ENV, "release": V2, "healthy": True}], "findings": found,
                               "events": [{"ts": self.pctl.iso(), "event": k, **kv} for k, kv in self.events]})
        self.assertNotIn("serving normally", sit["headline"].lower())
        self.reconcile(V3)                          # another release serves: over
        self.assertEqual(attention.findings(self.pctl, self.ctx), [])

    def test_the_stories_do_not_say_recovered(self):
        import intel
        self.w.quality[V1] = "unhealthy"
        self.watch()
        titles = [s["title"] for s in intel.stories([{"ts": self.pctl.iso(), "event": k, **kv} for k, kv in self.events])]
        self.assertIn(f"{APP}/{ENV} keeps crashing: the automatic rollback failed", titles)
        self.assertFalse([t for t in titles if "recovered" in t], titles)


class CanaryEnvironment(Sim):
    """A rollback brings every request back at once, also where new releases start with a share of the traffic."""

    def test_a_rollback_is_no_canary(self):
        for rid in (V1, V2):
            self.release(rid, strategy="canary", canary_steps=[10])
        self.deploy(V1)
        self.pctl.probe_canary = lambda *a: (200, V2)
        self.assertEqual(self.deploy(V2), "canary")
        running = self.canary.load(self.pctl, self.ctx, APP, ENV)
        self.canary.promote(self.pctl, self.ctx, APP, ENV, running, by="test")
        self.assertServes(V2)
        self.assertEqual(self.rollback(), "deployed")
        self.assertSettled(V1)
        self.assertIsNone(self.canary.load(self.pctl, self.ctx, APP, ENV))


class CutOffCanary(Sim):
    """R15-124: a retreat that was killed between its decision and its end left the canary's record there, and its history without an end, until the
    watchdog's next minute: the next run had taken the containers and said nothing (found by a check on GitHub, killed 0.08 s into it)."""

    def sweep(self, end, serves: str) -> None:
        for rid in (V1, V2):
            self.release(rid, strategy="canary", canary_steps=[50])
        self.pctl.probe_canary = lambda *a: (200, V2)
        with mock.patch.object(self.canary, "_keeps_copy", lambda: True):                 # as root does, whoever runs the tests
            self.reconcile(V1)
            self.reconcile(V2)
            record, copy = self.canary.path(self.ctx, APP, ENV), self.canary._copy(self.ctx, APP, ENV)
            self.assertTrue(record.exists() and copy.exists())
            base, cut, undecided = self.w.save(), 0, 0
            for k in range(1, 60):
                self.w.restore(base)
                self.forget()
                self.w.effects, self.w.crash_at = 0, k
                try:
                    end(self.canary.load(self.pctl, self.ctx, APP, ENV))
                    break
                except dm.Crash as c:
                    effect = str(c)
                finally:
                    self.w.crash_at = None
                cut += 1
                self.reconcile()
                with self.subTest(cut_off_before=f"{k} {effect}"):
                    if still := self.canary.load(self.pctl, self.ctx, APP, ENV):           # nothing had been decided: it runs as before
                        undecided += 1
                        self.assertEqual((self.active(), self.left_over(V1)), (V1, [V2]))
                        end(still)
                    self.assertEqual([f.name for f in (record, copy) if f.exists()], [])
                    self.assertServes(serves)
                    self.assertEqual(self.left_over(serves), [])
                    self.assertEqual(self.history("failed" if serves == V1 else "active")[-1:], [V2])
            self.assertGreater(cut, 3)
            self.assertLess(undecided, cut, "nothing was cut off after its decision")

    def test_FIX_the_next_run_ends_a_retreat_that_was_cut_off(self):
        self.sweep(lambda st: self.canary.abort(self.pctl, self.ctx, APP, ENV, "stopped", by="ada"), V1)

    def test_the_next_run_ends_a_promotion_that_was_cut_off(self):
        self.sweep(lambda st: self.canary.promote(self.pctl, self.ctx, APP, ENV, st, by="ada"), V2)

    def cut(self, **how) -> None:
        """A canary of V2 whose retreat is cut off after its last record, before the front door is told."""
        for rid in (V1, V2):
            self.release(rid, strategy="canary", canary_steps=[50])
        self.pctl.probe_canary = lambda *a: (200, V2)
        self.deploy(V1)
        self.deploy(V2)
        with mock.patch.object(self.pctl, "apply_routes", side_effect=dm.Crash("the door")), self.assertRaises(dm.Crash):
            self.canary.abort(self.pctl, self.ctx, APP, ENV, "a newer release", by="ada", **how)

    def told(self, **how) -> int:
        self.cut(**how)
        self.events.clear()
        self.canary.settle(self.pctl, self.ctx)
        self.assertServes(V1)
        self.assertEqual(self.left_over(V1), [])
        last = [r for r in self.ctx.history(APP, ENV) if r["result"] == "failed"][-1]
        self.assertEqual([last[k] for k in ("release", "stage", "error", "weight")], [V2, "canary", "a newer release", 50])
        self.canary.settle(self.pctl, self.ctx)
        self.assertEqual([(e["by"], e["reason"]) for e in self.said("deploy.canary_aborted")], [("ada", "a newer release")])       # once
        return len(self.said("deploy.failed"))

    def test_who_ended_it_and_what_for_is_told_as_if_nothing_had_happened(self):
        with mock.patch.object(self.canary, "_keeps_copy", lambda: True):
            self.assertEqual(self.told(), 1)

    def test_so_it_is_when_there_is_one_record_alone(self):
        with mock.patch.object(self.canary, "_keeps_copy", lambda: False):
            self.assertEqual(self.told(), 1)

    def test_one_that_makes_room_for_a_newer_release_did_not_fail(self):
        self.assertEqual(self.told(mark_failed=False, superseded=True), 0)

    def test_a_release_that_serves_by_now_is_not_taken_away_with_it(self):
        self.cut(mark_failed=False)
        active = self.edir / "active.json"
        active.write_text(json.dumps({**json.loads(active.read_text()), "release": V2}))
        self.canary.settle(self.pctl, self.ctx)
        self.assertIn(V2, self.left_over(V1))
        self.assertFalse(self.canary.path(self.ctx, APP, ENV).exists())


class Admission(Sim):
    """Two rules the source text was searched for up to 0.26: now they are asked of the deploy itself."""

    def test_what_needs_a_person_waits_whatever_the_risk_limit(self):
        self.deploy(V1)
        self.pctl.assess_risk = lambda ctx, spec, active: {"level": "low", "score": 0, "reasons": ["a destructive migration"],
                                                           **({"approval_required": True} if spec["release"] == V2 else {})}
        self.ctx.policy = {**self.ctx.policy, "auto_apply_max_risk": 100}
        self.assertEqual(self.deploy(V2), "awaiting-approval")
        self.assertServes(V1)
        self.assertEqual(json.loads((self.edir / "pending.json").read_text())["release"], V2)
        self.assertEqual([e["risk"]["reasons"] for e in self.said("deploy.awaiting_approval")], [["a destructive migration"]])
        self.assertEqual(self.deploy(V2), "awaiting-approval")
        self.assertEqual(len(self.said("deploy.awaiting_approval")), 1)      # said once
        self.assertEqual(self.deploy(V2, approve=True), "deployed")
        self.assertServes(V2)

    def test_the_check_through_the_edge_of_a_private_environment_carries_its_pass(self):
        """The first real preview failed at proxy-verify with 401: the deploy's check through the edge had no pass."""
        asked, probe = [], self.pctl.probe

        def watched(ctx, host, path, timeout=5, gate=None, cookie=None):
            asked.append((path, gate))
            return probe(ctx, host, path)
        self.pctl.probe = watched
        self.release(V1, private=True, meta={"health_path": "/health"})
        self.assertEqual(self.deploy(V1), "deployed")
        self.assertEqual(asked, [("/health", (self.edir / "preview-pass").read_text())])
        asked.clear()
        self.release(V2, meta={"health_path": "/health"})
        self.assertEqual(self.deploy(V2), "deployed")
        self.assertEqual(asked, [("/health", None)])


class CutOffAnywhere(Sim):
    """A deploy cut off before each of its effects; then one recovery has to leave a settled state."""

    def sweep(self, strategy: str, check) -> None:
        self.release(V1, strategy)
        self.release(V2, strategy)
        self.deploy(V1)
        base, n = self.w.save(), 0
        for k in range(1, 60):
            self.w.restore(base)
            self.forget()
            effect = self.cut_off(k, V2)
            if effect is None:
                break
            n += 1
            mark = len(self.seen)
            self.watch()
            with self.subTest(strategy=strategy, cut_off_before=f"{k} {effect}"):
                self.assertSettled(self.active())           # its history included (TST-02)
                check(mark)
        self.assertGreater(n, 10)

    def cut_off_after_the_switch(self) -> None:
        """Deploy V2 and die at the first moment at which active.json names it."""
        base, k = self.w.save(), 1
        while self.active() != V2:
            self.w.restore(base)
            self.assertIsNotNone(self.cut_off(k, V2))
            k += 1
        self.assertNotIn(V2, self.history())

    def test_rolling(self):
        self.sweep("rolling", self.assertNoGap)

    def test_recreate(self):
        self.sweep("recreate", lambda mark: None)

    def test_the_way_back_is_right_after_a_cut_off_in_the_last_seconds(self):
        """V2 was cut off after active.json named it and before the history did: `rollback` from V3 went back two
        releases, to V1, and `--to V2` was "not a previously active release"."""
        self.deploy(V1)
        self.cut_off_after_the_switch()
        self.watch()
        self.deploy(V3)
        self.rollback()
        self.assertSettled(V2)

    def test_what_a_cut_off_release_declared_still_counts(self):
        self.deploy(V1)
        self.release(V2, meta={"migration": {"kind": "destructive"}})
        self.cut_off_after_the_switch()
        self.watch()
        self.deploy(V3)
        self.crash_loop(V3)
        self.w.quality[V2] = "unhealthy"
        (self.edir / "failed").mkdir(exist_ok=True)
        (self.edir / "failed" / V2).write_text("x")          # V2 is no way back: the next is V1, across V2's migration
        self.forget()
        self.watch()
        self.assertServes(V3)
        self.assertIn("destructive", self.said("rollback.held")[0]["error"])


class FullDisk(Sim):
    def test_in_the_middle_of_a_switch_costs_no_request(self):
        """TST-03: the edge could not be put back (no space), and the release it pointed at was removed: 502."""
        hits = 0
        for strategy in ("rolling", "recreate"):
            self.release(V1, strategy)
            self.release(V2, strategy)
            self.deploy(V1)
            base = self.w.save()
            for after in range(1, 25):
                with self.subTest(strategy=strategy, full_from=after):
                    self.w.restore(base)
                    self.forget()
                    with full_disk(self, after) as disk:
                        with contextlib.suppress(self.pctl.PctlError, OSError):
                            self.deploy(V2)
                        if not disk["hit"]:
                            break
                        hits += 1
                        for full in (True, True, False, False):
                            disk["full"] = full
                            with contextlib.suppress(OSError, self.pctl.PctlError):
                                self.watch()
                    if strategy == "rolling":
                        self.assertNoGap()
                    self.assertSettled(self.active())
                    self.assertFalse((self.edir / "failed" / V2).exists(), "a full disk is not the release's fault")
        self.assertGreater(hits, 15)


if __name__ == "__main__":
    unittest.main()
