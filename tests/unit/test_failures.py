"""A release that failed (pctl/failures.py): when it is tried again by itself, when never, and that every surface says the
same sentence about it (OPX-4). The whole lifecycle is real; Docker and the edge are tables (tests/unit/lifecycle.py)."""
import json
import subprocess
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
sys.path.insert(0, str(ROOT / "tests" / "unit"))

import failures  # noqa: E402
import holds  # noqa: E402
from lifecycle import APP, ENV, V1, V2, V3, Sim  # noqa: E402

KEY = f"{APP}/{ENV}"
VOLUME = [{"type": "volume", "source": "data", "target": "/data"}]


class Failed(Sim):
    def setUp(self):
        super().setUp()
        self.clock = self.pctl.now()
        self.pctl.now = lambda: self.clock
        self.reconcile(V1)
        self.forget()

    def marker(self, rid: str = V2) -> dict | None:
        return failures.marker(self.pctl, self.ctx, APP, ENV, rid)

    def later(self, seconds: float) -> None:
        self.clock += seconds

    def tried(self, rid: str = V2) -> int:
        """How often a container of `rid` was started since the logs were cleared."""
        return sum(1 for c in self.commands if "up" in c and any(rid[:12] in w for w in c))


class TriedAgain(Failed):
    def test_a_dependency_that_was_down_for_a_minute(self):
        self.w.quality[V2] = "unhealthy"
        s = self.reconcile(V2)
        self.assertIn("failed at health", s["failed"][0])
        self.assertIn("it is tried again by itself at", s["failed"][0])
        self.assertServes(V1)
        self.assertEqual((self.marker()["tries"], self.marker()["next"]), (1, self.clock + failures.AFTER[0]))
        self.w.quality[V2] = "good"                       # the database is back; nobody does anything
        self.later(60)
        self.assertEqual(self.reconcile()["deployed"], [])
        self.later(failures.AFTER[0])
        self.assertEqual(self.reconcile()["deployed"], [KEY])
        self.assertSettled(V2)
        self.assertIsNone(self.marker())                  # a rollback may go to it again

    def test_it_ends_after_three_tries(self):
        self.w.quality[V2] = "unhealthy"
        self.reconcile(V2)
        for _ in range(60):
            self.later(120)
            self.reconcile()
        self.assertEqual(self.tried(), 1 + len(failures.AFTER))
        self.assertEqual(self.marker()["final"], "it failed 3 times")
        self.assertServes(V1)
        self.assertEqual(len(self.said("deploy.failed")), 1 + len(failures.AFTER))
        self.assertIn("it is not tried again by itself (it failed 3 times)", self.said("deploy.failed")[-1]["then"])

    def test_a_firewall_that_lets_nothing_through_does_not_use_the_tries_up(self):
        """R14-251: that is this server's doing, and only a try shows that somebody has put it right."""
        import reach
        for how in ("silent", "nowhere"):
            self.w.quality[V2] = "good"
            with self.subTest(how), mock.patch.object(self.pctl, "probe", lambda *a, **k: (0, "")), \
                    mock.patch.object(reach, "why_not", lambda *a: f"{reach.SAID[how]} (port 8080)"):
                self.reconcile(V2)
                for n in range(2, 7):
                    self.later(failures.AFTER[-1] + 1)
                    self.reconcile()
                    self.assertEqual((self.marker()["tries"], self.marker().get("final"), self.marker()["next"]), (n, None, self.clock + failures.AFTER[-1]))
                self.assertIn("(tried 6 times); now: pctl deploy", self.said("deploy.failed")[-1]["then"])
                self.assertServes(V1)
            self.later(failures.AFTER[-1] + 1)
            self.assertEqual(self.reconcile()["deployed"], [KEY])
            self.assertServes(V2)
            self.reconcile(V1)
            self.assertServes(V1)

    def test_the_passes_between_two_tries_do_not_fail(self):
        """OPX-18: one release that was rejected kept the reconcile job "failed" for as long as it stayed in Git."""
        self.w.quality[V2] = "unhealthy"
        self.assertEqual(len(self.reconcile(V2)["failed"]), 1)
        s = self.reconcile()
        self.assertEqual((s["failed"], s["standing"]), ([], []))
        self.assertIn("failed at health: it is tried again by itself", s["waiting"][0])

    def test_another_release_in_git_is_not_held_up_by_it(self):
        self.w.quality[V2] = "unhealthy"
        self.reconcile(V2)
        self.assertEqual(self.reconcile(V3)["deployed"], [KEY])

    def test_retry_failed_and_a_person_do_not_wait(self):
        self.w.quality[V2] = "unhealthy"
        self.reconcile(V2)
        self.w.quality[V2] = "good"
        self.assertEqual(self.reconcile(retry_failed=True)["deployed"], [KEY])

    def test_an_environment_that_was_destroyed_starts_anew(self):
        """Found on a real engine: an app destroyed with its data and put back into Git with the same files stayed out,
        "it crashed again and again while it served", because of what its former life had left."""
        self.w.quality[V2] = "unhealthy"
        self.reconcile(V2)
        self.pctl.destroy(self.ctx, APP, ENV, purge_volumes=True)
        self.assertIsNone(self.marker())
        self.w.quality[V2] = "good"
        self.assertEqual(self.reconcile()["deployed"], [KEY])
        self.assertServes(V2)

    def test_a_marker_of_an_older_version_stays_final(self):
        (self.edir / "failed").mkdir(exist_ok=True)
        (self.edir / "failed" / V2).write_text("2026-12-01T00:00:00Z")
        self.later(1e6)
        self.assertEqual(self.reconcile(V2)["deployed"], [])
        self.assertServes(V1)
        for text in ("", "[1]", '{"next": "soon", "tries": "x"', "\udcff"):
            with self.subTest(text):
                (self.edir / "failed" / V2).write_text(text, errors="surrogateescape")
                self.assertTrue(self.marker()["final"])


FULL = "Error response from daemon: write /var/lib/docker/overlay2/x/.tmp-lower1: no space left on device"


class ADiskWithoutRoom(Failed):
    """R14-81: three failures within half an hour of a full disk kept a good release out for good."""
    def setUp(self):
        super().setUp()
        self.disk = {"f_bavail": 10, "f_frsize": 4096, "f_blocks": 1 << 25, "f_files": 1 << 20, "f_favail": 1 << 19}
        p = mock.patch.object(failures.os, "statvfs", side_effect=lambda path: SimpleNamespace(**self.disk))
        p.start()
        self.addCleanup(p.stop)
        self.faults.append((lambda c: "up" in c and any(V2[:12] in w for w in c),
                            lambda c: None if self.room() else subprocess.CompletedProcess(c, 1, "", FULL)))

    def room(self) -> bool:
        return self.disk["f_bavail"] > 1 << 20 and self.disk["f_favail"] > 1 << 18

    def test_the_release_waits_for_room_and_no_try_is_counted(self):
        s = self.reconcile(V2)
        self.assertIn("the server's disk is full: it is tried again by itself once there is room", s["failed"][0])
        for _ in range(60):
            self.later(120)
            s = self.reconcile()
            self.assertIn("disk is full", s["waiting"][0])         # said on every run, and nothing is started for it
        self.assertEqual((self.tried(), self.marker()["tries"]), (1, 0))
        self.assertServes(V1)
        self.disk["f_bavail"] = 1 << 22
        self.assertEqual(self.reconcile()["deployed"], [KEY])      # at once, not when a clock says so
        self.assertSettled(V2)

    def test_a_disk_with_no_room_for_more_files_too(self):
        self.disk.update(f_bavail=1 << 22, f_favail=12)
        self.assertIn("disk is full", self.reconcile(V2)["failed"][0])
        self.disk["f_favail"] = 1 << 19
        self.assertEqual(self.reconcile()["deployed"], [KEY])

    def test_no_space_on_a_disk_with_room_is_the_releases_own(self):
        """A small tmpfs of the app, a limit of inotify: the kernel uses the same words."""
        self.disk["f_bavail"] = 1 << 22
        self.faults[-1] = (self.faults[-1][0], lambda c: subprocess.CompletedProcess(c, 1, "", FULL))
        self.assertIn("it is tried again by itself at", self.reconcile(V2)["failed"][0])
        self.assertEqual(self.marker()["tries"], 1)

    def test_a_small_disk_and_one_that_cannot_be_asked(self):
        self.disk.update(f_bavail=200 << 8, f_blocks=2 << 18)      # 200 MB of 2 GB: enough for its size
        self.assertFalse(failures.short(self.ctx))
        self.disk["f_bavail"] = 20 << 8
        self.assertTrue(failures.short(self.ctx))
        with mock.patch.object(failures.os, "statvfs", side_effect=FileNotFoundError):
            self.assertFalse(failures.short(self.ctx))
        self.disk.update(f_bavail=1 << 22, f_files=0, f_favail=0)  # btrfs counts no files
        self.assertFalse(failures.short(self.ctx))

    def test_dockers_data_on_another_disk(self):
        """`data-root` in /etc/docker/daemon.json: that disk is full, and the one of /var/lib/docker is not."""
        self.disk["f_bavail"] = 1 << 22
        full = {**self.disk, "f_bavail": 10}
        with mock.patch.object(failures.dockerdown, "settings", lambda: {"data-root": "/mnt/big"}), \
                mock.patch.object(failures.os, "statvfs", side_effect=lambda path: SimpleNamespace(**(full if path == "/mnt/big" else self.disk))):
            self.assertTrue(failures.short(self.ctx))


class NeverTriedAgain(Failed):
    """Where a try costs something, a person decides."""

    def goes_wrong(self, rid=V2, **kw):
        self.w.quality[rid] = "unhealthy"
        return self.reconcile(rid, **kw)

    def test_recreate_stops_what_serves(self):
        self.release(V2, "recreate")
        self.goes_wrong()
        self.assertIn("every try stops the release that serves", self.marker()["final"])

    def test_a_volume_both_releases_write(self):
        s = self.release(V2)
        s["compose"].setdefault("services", {}).setdefault("web", {})["volumes"] = VOLUME
        got = self.goes_wrong()
        self.assertIn("it writes to a volume", self.marker()["final"])
        self.assertIn("could write to this app's volumes before it failed", got["failed"][0])
        self.assertEqual(self.ctx.history(APP, ENV)[-1]["shared_volume"], True)

    def test_a_crash_loop_that_was_rolled_back(self):
        self.reconcile(V2)
        self.crash_loop(V2)
        self.watch(3)
        self.assertServes(V1)
        self.assertIn("crashed again and again", self.marker()["final"])
        self.later(1e5)
        self.reconcile()
        self.assertServes(V1)

    def test_what_changed_data(self):
        spec = self.spec_of(V2)
        self.assertEqual(failures.why_final(spec, changed=True, active=True, recreate=False), "it changed the database")
        self.assertEqual(failures.why_final(spec, changed=False, active=False, recreate=True), "")   # nothing serves

    def test_volumes_as_compose_writes_them(self):
        def spec(v):
            return {"compose": {"services": {"web": {"volumes": [v]}}}}
        for v, wants in ((VOLUME[0], True), ({**VOLUME[0], "read_only": True}, False), ("data:/data", True), ("data:/data:ro", False),
                         ("/srv/x:/x", False), ({"type": "tmpfs", "target": "/tmp"}, False)):
            with self.subTest(v):
                self.assertEqual(failures.writes_volume(spec(v)), wants)
        self.assertFalse(failures.writes_volume({}))


class AWayBack(Failed):
    def refused(self, **kw) -> str:
        with self.assertRaises(self.pctl.PctlError) as e:
            self.rollback(**kw)
        return str(e.exception)

    def test_one_that_failed_through_no_fault_of_its_own_can_be_tried_again(self):
        """The first Docker request of a rollback was lost: it said "it is tried again by itself", which nothing does (Git
        does not ask for that release), and the second try went past it to the release before."""
        self.reconcile(V2)
        self.reconcile(V3)
        self.w.quality[V2] = "unhealthy"
        said = self.refused()
        self.assertServes(V3)
        self.assertIn(f"to try it again: pctl rollback {APP} {ENV} --to {V2[:12]}", said)
        self.assertNotIn("by itself", said)
        self.assertEqual(holds.target(self.pctl, self.ctx, APP, ENV), V2)
        self.assertEqual(holds.target(self.pctl, self.ctx, APP, ENV, automatic=True), V1)     # the watchdog has one try
        self.w.quality[V2] = "good"
        self.rollback()
        self.assertServes(V2)
        self.assertIsNone(self.marker(V2))

    def test_one_that_keeps_failing_makes_room_for_the_one_before(self):
        self.reconcile(V2)
        self.reconcile(V3)
        self.w.quality[V2] = "unhealthy"
        for _ in range(1 + len(failures.AFTER)):
            self.refused(to=V2)
        self.assertEqual(holds.target(self.pctl, self.ctx, APP, ENV), V1)


class OneSentence(Failed):
    def test_status_explain_plan_and_the_doctor_say_it(self):
        import intel
        self.w.quality[V2] = "unhealthy"
        self.reconcile(V2)
        said = failures.said(self.pctl, self.marker(), APP, ENV)
        self.pctl.automation = lambda ctx: {}
        st = self.pctl.status(self.ctx)
        self.assertIn(said, st["apps"][0]["waiting"]["why"])
        self.assertIn(said, self.pctl.explain(self.ctx, APP, ENV)["message"])
        self.assertIn(said, self.pctl.cmd_plan_data(self.ctx, None, None)["items"][0]["skipped"])
        out = intel.doctor(st, {}, self.pctl.drift(self.ctx), {}, {KEY: self.ctx.history(APP, ENV)}, [], None,
                           {KEY: self.ctx.active(APP, ENV)["since"]}, {}, {}, {})
        self.assertTrue([f for f in out if said in json.dumps(f)], out)

    def test_holds_decision_kinds(self):
        spec = self.spec_of(V2)
        self.w.quality[V2] = "unhealthy"
        self.reconcile(V2)
        self.assertEqual(holds.decision(self.pctl, self.ctx, APP, ENV, spec)["action"], "wait")
        self.later(failures.AFTER[0])
        self.assertEqual(holds.decision(self.pctl, self.ctx, APP, ENV, spec)["kind"], "deploy")
        failures.mark(self.pctl, self.ctx, APP, ENV, V2, "release", final="its release command failed")
        d = holds.decision(self.pctl, self.ctx, APP, ENV, spec)
        self.assertEqual((d["action"], d["kind"]), ("skip", "failed"))


if __name__ == "__main__":
    unittest.main()
