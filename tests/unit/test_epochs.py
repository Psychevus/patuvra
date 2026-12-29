"""Data epochs (pctl/epochs.py, design 2 of the reassessment): a release says which version of its data it writes and reads, the
mark is raised before it starts, and no older code goes back on data it does not read. On the lifecycle simulator: the
real deploy, rollback, watchdog, recovery and doctor."""
import json
import shutil
import unittest
from types import SimpleNamespace
from unittest import mock

from lifecycle import APP, ENV, V1, V2, V3, V4, Sim

import attention
import cmd_apps
import datastate
import epochs
import pctl as _pctl
import services

ASSESS = _pctl.assess_risk                  # the real one: the simulator answers "low" for every release

VOLUME = {"services": {"web": {"image": "x", "volumes": [{"type": "volume", "source": "data", "target": "/data"}]}}, "volumes": {"data": {}}}


def data(writes, lo=None, hi=None):
    return {"data": {"writes": writes, "reads": [lo or writes, hi or writes]}}


class Declaration(unittest.TestCase):
    def test_what_is_accepted(self):
        self.assertEqual(epochs.check_declaration({}), (None, []))
        self.assertEqual(epochs.check_declaration({"data": {"writes": 2, "reads": "1..2"}}), ({"writes": 2, "reads": [1, 2]}, []))
        self.assertEqual(epochs.check_declaration({"data": {"writes": 2, "reads": "2"}}), ({"writes": 2, "reads": [2, 2]}, []))

    def test_what_is_not(self):
        for raw, why in ((3, "table"), ({"writes": 2}, "table"), ({"writes": 2, "reads": "1..2", "x": 1}, "table"),
                         ({"writes": "2", "reads": "2"}, "whole number"), ({"writes": True, "reads": "1"}, "whole number"),
                         ({"writes": 0, "reads": "0..1"}, "whole number"), ({"writes": 2, "reads": "2..1"}, "range"),
                         ({"writes": 2, "reads": 2}, "range"), ({"writes": 2, "reads": "0..2"}, "range"),
                         ({"writes": 3, "reads": "1..2"}, "must read what it writes")):
            with self.subTest(str(raw)):
                got, bad = epochs.check_declaration({"data": raw})
                self.assertIsNone(got)
                self.assertIn(why, bad[0])


class Epochs(Sim):
    def app(self, rid, meta=None, **kw):
        """A release that keeps its data in a volume, which the platform does not read."""
        s = self.release(rid, meta=meta, **{"memory": "256m", "cpus": 0.5, **kw})
        s["compose"] = json.loads(json.dumps(VOLUME))
        return s

    def judged(self):
        """With the real assess_risk, on a server that has room."""
        self.pctl.capacity_check = lambda *a: {"ok": True, "headroom_pct": 50}
        self.pctl.assess_risk = ASSESS

    def mark(self):
        return epochs.load(self.pctl, self.ctx, APP, ENV)

    def crash_back(self, rid):
        self.crash_loop(rid)
        self.watch(2)

    # ------------------------------------------------------------------------------------ what it was before
    def test_nothing_declared_is_not_known_and_the_watchdog_waits(self):
        for r in (V1, V2):
            self.app(r)
            self.deploy(r)
        self.crash_back(V2)
        self.assertServes(V2)
        self.assertIn("cannot compare", self.said("rollback.held")[0]["error"])
        self.assertEqual([r["writes"] for r in self.mark()["runs"]], [None, None])

    # ------------------------------------------------------------------------------------ the end of the data
    def test_the_mark_goes_with_the_volumes_it_spoke_of_and_only_then(self):
        self.app(V1, data(2))
        self.deploy(V1)
        self.pctl.destroy(self.ctx, APP, ENV)
        self.assertEqual(self.mark()["epoch"], 2, "the volumes are kept, and so is what is known of them")
        self.deploy(V1)
        self.on("volume", "ls", code=0, out="paas.shop.production.data\n")
        self.on("volume", "rm", err="volume is in use")
        with self.assertRaises(self.pctl.PctlError) as e:
            self.pctl.destroy(self.ctx, APP, ENV, purge_volumes=True)
        self.assertIn("paas.shop.production.data (volume is in use)", str(e.exception))
        self.assertEqual(self.mark()["epoch"], 2)
        self.assertEqual(len(self.said("destroyed")[-1]["left"]), 1)
        self.faults.clear()                                                  # the same command again finishes it
        self.pctl.destroy(self.ctx, APP, ENV, purge_volumes=True)
        self.assertEqual(self.mark(), {})

    def test_the_mark_of_a_database_that_stays_stays(self):
        self.app(V1, data(2))
        self.deploy(V1)
        stored = self.pctl.stored_spec
        self.pctl.stored_spec = lambda *a: (lambda s: {**s, "meta": {**s["meta"], "bindings": {"DATABASE_URL": {"database": "shop"}}}})(stored(*a))
        self.addCleanup(setattr, self.pctl, "stored_spec", stored)
        self.pctl.destroy(self.ctx, APP, ENV, purge_volumes=True)
        self.assertEqual(self.mark()["epoch"], 2)

    # ------------------------------------------------------------------------------------ the decision
    def test_the_watchdog_goes_back_to_a_release_that_reads_the_data(self):
        self.app(V1, data(1, 1, 2))
        self.app(V2, data(2, 1, 2))
        self.deploy(V1)
        self.deploy(V2)
        self.assertEqual((self.mark()["epoch"], self.mark()["by"]), (2, V2))
        self.crash_back(V2)
        self.assertSettled(V1)
        self.assertEqual(self.mark()["epoch"], 2, "the data stayed as it was")

    def test_and_waits_when_it_does_not(self):
        self.app(V1, data(1))
        self.app(V2, data(2, 1, 2))
        self.deploy(V1)
        self.deploy(V2, approve=True)
        self.crash_back(V2)
        self.assertServes(V2)
        said = f"the data is at epoch 2 (written by {V2[:12]}); release {V1[:12]} reads 1"
        self.assertIn(said, self.said("rollback.held")[0]["error"])
        with self.assertRaises(self.pctl.RollbackHeld) as e:                    # a person is asked for the explicit yes
            self.rollback()
        self.assertIn(said, str(e.exception))
        self.assertIn("--schema-changed-ok", e.exception.hint)
        self.assertIn(said, datastate.said(e.exception.check))
        self.rollback(schema_changed_ok=True)
        self.assertSettled(V1)

    def test_availability_first_does_not_put_code_on_data_it_does_not_read(self):
        self.app(V1, data(1), recovery="availability")
        self.app(V2, data(2, 1, 2), recovery="availability")
        self.deploy(V1)
        self.deploy(V2, approve=True)
        self.crash_back(V2)
        self.assertServes(V2)

    def test_a_release_between_that_said_nothing_leaves_it_not_known(self):
        self.app(V1, data(1, 1, 9))
        self.app(V2)
        self.app(V3, data(1, 1, 9))
        for r in (V1, V2, V3):
            self.deploy(r)
        self.crash_back(V3)                      # to V2, which does not say what it reads
        self.assertServes(V3)
        self.rollback(to=V1)                     # a person sees that it was not compared, and may
        self.assertServes(V1)

    def test_a_release_between_that_said_nothing_does_not_bring_the_data_back_to_what_an_older_one_reads(self):
        for recovery in ("integrity", "availability"):
            with self.subTest(recovery=recovery):
                self.setUp()
                self.app(V1, data(1), recovery=recovery)
                self.app(V2, data(2, 1, 2), recovery=recovery)
                self.app(V3, recovery=recovery)
                self.deploy(V1)
                self.w.quality[V2] = "unhealthy"
                with self.assertRaises(self.pctl.DeployFailed):
                    self.deploy(V2, approve=True)               # its data stays, and V1 serves on it: a finding calls a person
                self.deploy(V3)
                self.crash_back(V3)
                self.assertServes(V3)
                said = f"the data is at epoch 2 (written by {V2[:12]}); release {V1[:12]} reads 1"
                self.assertIn(said, self.said("rollback.held")[0]["error"])
                with self.assertRaises(self.pctl.RollbackHeld) as e:
                    self.rollback()
                self.assertIn(said, str(e.exception))

    def test_a_release_that_failed_and_said_nothing_counts_too(self):
        self.app(V1, data(1, 1, 9))
        self.app(V2, data(1, 1, 9))
        self.app(V3)
        self.deploy(V1)
        self.deploy(V2)
        self.w.quality[V3] = "unhealthy"
        with self.assertRaises(self.pctl.DeployFailed):
            self.deploy(V3)                      # it had the volume, and did not say what it writes
        self.crash_back(V2)
        self.assertServes(V2)

    # ------------------------------------------------------------------------------------ what ran and never went live
    NONE = {"migration": {"kind": "none"}}

    def fails(self, rid, meta=None):
        """It starts on the data, is never healthy and is taken away; an hour later nothing of it is here any more."""
        self.app(rid, meta)
        self.w.quality[rid] = "unhealthy"
        with self.assertRaises(self.pctl.DeployFailed):
            self.deploy(rid, approve=True)
        shutil.rmtree(self.ctx.release_dir(APP, ENV, rid))

    def dry_run(self) -> tuple[dict, str]:
        """What `pctl rollback APP ENV --dry-run` answers: (its JSON, its text)."""
        said, args = [], SimpleNamespace(app=APP, env=ENV, to=None, dry_run=True)
        with mock.patch.object(cmd_apps, "pctl", self.pctl, create=True):
            self.assertEqual(cmd_apps.cmd_rollback(self.ctx, args, lambda d, text=None: said.append((d, text)), "admin", "root"), 0)
        return said.pop()

    def test_a_release_that_failed_after_it_rewrote_the_data_is_gone_back_across_as_well(self):
        for kind in datastate.HARD:
            with self.subTest(kind):
                self.setUp()
                for r in (V1, V2):
                    self.app(r, self.NONE)
                    self.deploy(r)
                self.fails(V3, {"migration": {"kind": kind}})
                self.crash_back(V2)
                self.assertServes(V2)
                self.assertIn(f"{kind} migration", self.said("rollback.held")[0]["error"])
                d, text = self.dry_run()
                self.assertEqual((d["to"], d["schema"]["kind"]), (V1, kind))
                self.assertRegex(text, rf"\ndata: a release that ran since then declared an? {kind} migration: .* .a rollback needs --schema-changed-ok.")
                with self.assertRaises(self.pctl.RollbackHeld) as e:
                    self.rollback()
                self.assertIn("--schema-changed-ok", e.exception.hint)
                self.assertEqual((e.exception.check["kind"], e.exception.check["why"].split(":")[0]),
                                 (kind, f"a release that ran since then declared {'an' if kind[0] == 'i' else 'a'} {kind} migration"))
                self.rollback(schema_changed_ok=True)
                self.assertSettled(V1)

    def test_one_that_failed_and_said_nothing_is_no_promise_that_nothing_changed(self):
        for r in (V1, V2):
            self.app(r, self.NONE)
            self.deploy(r)
        self.fails(V3)
        self.crash_back(V2)
        self.assertServes(V2)
        self.assertIn("cannot compare", self.said("rollback.held")[0]["error"])
        self.rollback()                                      # a person sees that it was not compared, and may
        self.assertServes(V1)

    def test_one_that_failed_beside_the_release_to_go_back_to_does_not_count(self):
        """V1 served on what V3 left, before V2 came: going back is no step into the unknown."""
        self.app(V1, self.NONE)
        self.deploy(V1)
        self.fails(V3, {"migration": {"kind": "destructive"}})
        self.app(V2, self.NONE)
        self.deploy(V2)
        self.crash_back(V2)
        self.assertSettled(V1)

    def test_an_app_on_a_database_of_a_service_leaves_a_record_of_what_ran_too(self):
        bound = {"bindings": {"db": {"service": "pg", "database": "shop"}}}
        same = {"db": {"service": "pg", "database": "shop", "schema": "s", "sections": {}, "ledgers": {}}}
        with mock.patch.object(datastate, "measure", lambda *a: same), mock.patch.object(services, "ensure_binding"):
            for r in (V1, V2):
                self.release(r, meta=bound)
                self.deploy(r)
            self.release(V3, meta={**bound, "migration": {"kind": "destructive"}, "release_step": None})
            self.w.quality[V3] = "unhealthy"
            with self.assertRaises(self.pctl.DeployFailed):
                self.deploy(V3, approve=True)
            self.assertEqual([(r["release"], r["kind"], r["writes"], r["volumes"], r["step"]) for r in self.mark()["runs"]],
                             [(V3, "destructive", None, False, False), (V2, "unknown", None, False, False), (V1, "unknown", None, False, False)])
            self.assertIn("did not say what it writes (destructive migration)", epochs.human(epochs.show(self.pctl, self.ctx, APP, ENV)))
            (found,) = attention.data_left_ahead(self.pctl, self.ctx)
            self.assertEqual((found["severity"], found["observations"]), ("medium", [
                f"release {V3[:12]} declared a destructive migration and ran before it failed, beside {V2[:12]}, which serves; what it "
                "changed is not known"]))
            self.crash_back(V2)
            self.assertServes(V2)
            self.assertIn("destructive migration", self.said("rollback.held")[0]["error"])

    def test_a_release_that_changes_no_data_needs_no_epoch(self):
        self.app(V1, data(1))
        self.app(V2, {"migration": {"kind": "none"}})
        self.deploy(V1)
        self.deploy(V2)
        self.crash_back(V2)
        self.assertSettled(V1)

    def test_a_schema_that_changed_stays_changed(self):
        changed = {"state": "changed", "changes": ["db: schema changed"], "expand_ok": True}
        ok, no = ({"ok": o, "said": "s", "epoch": 2, "reads": "1..2", "by": ""} for o in (True, False))
        self.assertEqual(epochs.completed(changed, ok)["state"], "changed")
        self.assertEqual(epochs.completed(dict(changed, state="same"), ok)["state"], "same")
        got = epochs.completed(changed, no)
        self.assertEqual((got["state"], got["changes"], got["expand_ok"]), ("changed", ["s", "db: schema changed"], False))
        for automatic in (True, False):
            d = datastate.retreat_decision(got, automatic=automatic, recovery="availability", kind="expand")
            self.assertEqual((d["go"], d["why"]), (False, "the older release does not read the data as it is now"))
        self.assertEqual(epochs.completed(changed, None), changed)

    def test_a_changed_database_is_not_answered_with_the_remedy_for_an_epoch(self):
        for r in (V1, V2):
            self.app(r, data(1))
            self.deploy(r)
        for ok, remedy in ((True, "older code on a newer schema"), (False, "pctl data shop production --set N")):
            check = {"state": "changed", "changes": ["db: schema changed"], "expand_ok": False, "epoch": {"epoch": 1, "by": V2, "reads": "1", "ok": ok, "said": "s"}}
            with self.subTest(ok), mock.patch.object(self.pctl, "schema_check", lambda *a, c=check: c), self.assertRaises(self.pctl.RollbackHeld) as e:
                self.rollback()
            self.assertIn(remedy, e.exception.hint)
            self.assertIn("--schema-changed-ok", e.exception.hint)

    # ------------------------------------------------------------------------------------ the mark
    def test_it_is_raised_before_anything_of_the_release_starts(self):
        self.app(V1, data(1, 1, 2))
        self.deploy(V1)
        self.app(V2, data(2, 1, 2))
        seen, run = [], self.pctl.run

        def look(cmd, *a, **kw):
            if "up" in cmd and V2[:12] in " ".join(map(str, cmd)):
                seen.append(self.mark()["epoch"])
            return run(cmd, *a, **kw)
        self.pctl.run = look
        self.deploy(V2)
        self.assertEqual(seen[:1], [2])

    def test_a_mark_that_cannot_be_written_stops_the_release_before_it_starts(self):
        self.app(V1, data(1, 1, 2))
        self.deploy(V1)
        self.app(V2, data(2, 1, 2))
        import jobs
        jobs._own_dir = lambda d: (_ for _ in ()).throw(OSError(28, "No space left on device"))
        with self.assertRaisesRegex(self.pctl.PctlError, "epoch of its data could not be recorded .No space left on device"):
            self.deploy(V2)
        self.assertSettled(V1)
        self.assertEqual(self.mark()["epoch"], 1)

    def test_a_mark_that_cannot_be_read_is_not_known(self):
        self.app(V1, data(1, 1, 2))
        self.app(V2, data(2, 1, 2))
        self.deploy(V1)
        self.deploy(V2)
        epochs.path(self.ctx, APP, ENV).write_text("{")
        self.crash_back(V2)
        self.assertServes(V2)

    def test_a_mark_that_was_lost_falls_back_on_what_the_releases_say(self):
        self.app(V1, data(1))
        self.app(V2, data(2, 1, 2))
        self.deploy(V1)
        self.deploy(V2, approve=True)
        epochs.path(self.ctx, APP, ENV).unlink()
        self.crash_back(V2)
        self.assertServes(V2)
        self.assertIn("the data is at epoch 2", self.said("rollback.held")[0]["error"])

    def test_a_person_sets_it_after_a_restore(self):
        self.app(V1, data(1))
        self.app(V2, data(2, 1, 2))
        self.deploy(V1)
        self.deploy(V2, approve=True)
        with self.assertRaises(self.pctl.PctlError):
            epochs.put(self.pctl, self.ctx, APP, ENV, 0)
        self.assertIn("epoch 1, set by a person", epochs.human(epochs.put(self.pctl, self.ctx, APP, ENV, 1)))
        self.rollback()
        self.assertSettled(V1)

    # ------------------------------------------------------------------------------------ going forward
    def test_a_release_that_does_not_read_what_is_there_waits_for_a_person(self):
        self.app(V1, data(1))
        self.app(V2, data(2, 1, 2))
        self.app(V3, data(1))                    # the old code again: a revert in Git
        self.app(V4, data(4, 4, 4))
        self.deploy(V1)
        self.judged()
        self.assertEqual(self.deploy(V2), "awaiting-approval", "V1 does not read what V2 writes")
        self.assertIn("which the running release does not read (1)", " ".join(self.said("deploy.awaiting_approval")[0]["risk"]["reasons"]))
        self.assertEqual(self.deploy(V2, approve=True), "deployed")
        for r in (V3, V4):
            self.assertEqual(self.deploy(r), "awaiting-approval")
            self.assertIn("the data is at epoch 2, and this release reads", " ".join(self.said("deploy.awaiting_approval")[-1]["risk"]["reasons"]))
        self.assertServes(V2)

    def test_a_new_start_on_data_that_stayed_waits_as_well(self):
        """Destroyed without --purge-volumes and put into Git again with older code: nothing served, so nobody was asked."""
        self.judged()
        self.app(V2, data(2))
        self.deploy(V2)
        self.pctl.destroy(self.ctx, APP, ENV)
        self.app(V1, data(1))
        self.assertEqual(self.deploy(V1), "awaiting-approval")
        self.assertIn("the data is at epoch 2, and this release reads 1: it may misread what is there", self.said("deploy.awaiting_approval")[-1]["risk"]["reasons"])
        self.on("volume", "ls", code=0, out="paas.shop.production.data\n")
        self.pctl.destroy(self.ctx, APP, ENV, purge_volumes=True)
        self.faults.clear()
        self.assertEqual(self.deploy(V1), "deployed")

    def test_not_as_a_canary_when_the_other_release_cannot_read_it(self):
        self.app(V1, data(1))
        self.app(V2, data(2, 1, 2), strategy="canary", canary_steps=[10], canary_step_seconds=60, canary_min_requests=10)
        self.deploy(V1)
        self.judged()
        with self.assertRaisesRegex(self.pctl.PctlError, "epoch 2 under a canary"):
            self.deploy(V2, approve=True)
        self.assertServes(V1)

    def test_not_as_a_canary_either_when_it_does_not_read_what_is_there(self):
        """Two reasons at once: a person was asked about the first, "it may misread what is there", and with a yes to it the release
        ran beside the one that cannot read what it writes."""
        self.app(V1, data(2))
        self.app(V2, data(3), strategy="canary", canary_steps=[10], canary_step_seconds=60, canary_min_requests=10)
        self.deploy(V1)
        self.judged()
        for word in (False, True):
            with self.assertRaisesRegex(self.pctl.PctlError, "epoch 3 under a canary"):
                self.deploy(V2, approve=word)
        self.assertEqual(self.said("deploy.awaiting_approval"), [], "nobody is asked for what is refused in any case")
        self.assertServes(V1)

    def test_a_person_hears_every_reason(self):
        self.app(V1, data(2))
        self.app(V2, data(3))
        self.deploy(V1)
        self.judged()
        self.assertEqual(self.deploy(V2), "awaiting-approval")
        why = " ".join(self.said("deploy.awaiting_approval")[-1]["risk"]["reasons"])
        self.assertIn("the data is at epoch 2, and this release reads 3", why)
        self.assertIn("writes data of epoch 3, which the running release does not read (2)", why)

    # ------------------------------------------------------------------------------------ a release that failed
    def test_a_failed_release_that_may_have_written_what_the_live_one_misreads(self):
        self.app(V1, data(1))
        self.app(V2, data(2, 1, 2))
        self.deploy(V1)
        self.w.quality[V2] = "unhealthy"
        with self.assertRaisesRegex(self.pctl.DeployFailed, "may have written data of epoch 2 before it failed"):
            self.deploy(V2, approve=True)
        self.assertServes(V1)
        ev = self.said("data.serving_release_may_not_read_it")
        self.assertEqual([(e["release"], e["serving"], e["epoch"], e["reads"]) for e in ev], [(V2, V1, 2, "1")])
        got = attention.data_left_ahead(self.pctl, self.ctx)
        self.assertEqual([(f["severity"], f["subject"]) for f in got], [("high", f"{APP}/{ENV}")])
        self.app(V3, data(2, 1, 2))
        self.deploy(V3, approve=True)            # another release serves, and reads it
        self.assertEqual(attention.data_left_ahead(self.pctl, self.ctx), [])

    def test_a_failed_release_that_said_nothing_and_had_the_volume(self):
        self.app(V1)
        self.app(V2)
        self.deploy(V1)
        self.w.quality[V2] = "unhealthy"
        with self.assertRaisesRegex(self.pctl.DeployFailed, "could write to this app's volumes before it failed"):
            self.deploy(V2)
        self.assertEqual(self.said("data.serving_release_may_not_read_it"), [], "it is not known, so nobody is called")
        self.assertEqual([f["severity"] for f in attention.data_left_ahead(self.pctl, self.ctx)], ["medium"])

    def test_a_release_an_older_version_of_the_platform_started(self):
        """The server went back to a version that keeps no such record, deployed, and was upgraded again: the release in
        the record had served until then, and was reported as one that failed."""
        clock, stopped = iter(f"2026-12-23T12:{m:02}:00Z" for m in range(60)), []
        with mock.patch.object(self.pctl, "iso", lambda *a: stopped[0] if stopped else next(clock)):
            for r in (V1, V2, V3):
                self.app(r)
            self.deploy(V1)
            with mock.patch.object(epochs, "starts", lambda *a: {}):
                self.deploy(V2)
            self.assertEqual([r["release"] for r in self.mark()["runs"]], [V1])
            self.assertEqual(attention.data_left_ahead(self.pctl, self.ctx), [])
            stopped += [self.ctx.history(APP, ENV)[-1]["ts"]]              # it fails within the same second: told all the same
            self.w.quality[V3] = "unhealthy"
            with self.assertRaisesRegex(self.pctl.DeployFailed, f"{V3[:12]} could write to this app's volumes before it failed"):
                self.deploy(V3)
            self.assertEqual([f["severity"] for f in attention.data_left_ahead(self.pctl, self.ctx)], ["medium"])

    def test_a_failed_release_the_live_one_reads(self):
        self.app(V1, data(1, 1, 2))
        self.app(V2, data(2, 1, 2))
        self.deploy(V1)
        self.w.quality[V2] = "unhealthy"
        with self.assertRaises(self.pctl.DeployFailed):
            self.deploy(V2)
        self.assertEqual(attention.data_left_ahead(self.pctl, self.ctx), [])

    def test_a_deploy_that_lost_power_says_it_too(self):
        self.app(V1, data(1))
        self.app(V2, data(2, 1, 2))
        self.deploy(V1)
        self.w.quality[V2] = "unhealthy"
        n = 0
        while True:                              # up to where its container runs and nothing was switched
            n += 1
            self.w.effects, self.w.crash_at = 0, n
            try:
                self.deploy(V2, approve=True)
            except self.w_crash() as e:
                if any(c["Config"]["Labels"].get("paas.release") == V2 for c in self.w.containers.values()):
                    break
                self.w.crash_at = None
                self.pctl.recover(self.ctx)
                self.forget()
                self.assertIsNotNone(e)
                continue
            except self.pctl.DeployFailed:
                self.fail("it was never cut off with its container running")
        self.w.crash_at = None
        self.forget()
        self.assertIn("may have written data of epoch 2", "\n".join(self.pctl.recover(self.ctx)))
        self.assertEqual(len(self.said("data.serving_release_may_not_read_it")), 1)
        self.assertServes(V1)

    @staticmethod
    def w_crash():
        import lifecycle
        return lifecycle.dm.Crash

    # ------------------------------------------------------------------------------------ what a person sees
    def test_the_command(self):
        self.app(V1, data(1, 1, 2))
        self.deploy(V1)
        said = epochs.human(epochs.show(self.pctl, self.ctx, APP, ENV))
        self.assertIn(f"{APP}/{ENV}: the data is at epoch 1, written by {V1[:12]}; {V1[:12]} serves and reads 1..2", said)
        self.assertRegex(said, rf"\n  \S+  {V1[:12]}  writes 1")

    def test_what_the_command_says_of_each_run(self):
        for meta, said in ((None, "did not say what it writes"), ({"migration": {"kind": "none"}}, "changes no data"), (data(3), "writes 3"),
                           ({"migration": {"kind": "expand"}}, "did not say what it writes (expand migration)")):
            with self.subTest(said):
                self.setUp()
                self.app(V1, meta)
                self.deploy(V1)
                self.assertTrue(epochs.human(epochs.show(self.pctl, self.ctx, APP, ENV)).endswith(f"  {V1[:12]}  {said}"))

    def test_an_app_without_data_leaves_no_record(self):
        self.deploy(V1)
        self.assertEqual(self.mark(), {})
        self.assertIn("no epoch is recorded", epochs.human(epochs.show(self.pctl, self.ctx, APP, ENV)))

    def test_the_mark_is_root_s_and_not_in_a_tree_the_broker_writes(self):
        self.app(V1, data(1))
        self.deploy(V1)
        f = epochs.path(self.ctx, APP, ENV)
        self.assertNotIn(self.ctx.state, f.parents)
        self.assertEqual(f.stat().st_mode & 0o777, 0o600)
        self.pctl.in_broker = lambda: True
        self.assertEqual(epochs.starts(self.pctl, self.ctx, self.spec_of(V1)), {})


if __name__ == "__main__":
    unittest.main()
