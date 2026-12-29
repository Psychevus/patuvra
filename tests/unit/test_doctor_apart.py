"""The doctor's checks stand on their own (pctl/doctor.py): with Docker down, or any check broken, the rest is still
answered and what could not be looked at is said (OPX-15); a daemon that stays down is told to the owner."""
import json
import os
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
sys.path.insert(0, str(ROOT / "tests" / "unit"))

import doctor  # noqa: E402
import intel  # noqa: E402
import lostdata  # noqa: E402
from lifecycle import APP, ENV, V1, Sim  # noqa: E402

DOWN = "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?"


class Apart(Sim):
    def setUp(self):
        super().setUp()
        self.reconcile(V1)
        p = self.pctl
        p.automation = lambda ctx: {}
        for name, answer in {"cached": lambda c, k, t, fn: fn(), "backup_status": lambda c: {"configured": False},
                             "gitops_status": lambda c: {}, "drift_cached": lambda c, t: p.drift(c),
                             "audit_cached": lambda c, t: {"findings": []}}.items():
            setattr(p, name, answer)
        for unit in ("paas-edge.socket", "paas-routes.service"):          # asked for only where the platform is installed: they run
            self.on("is-active", unit, code=0, out="active\n")

    def docker_down(self):
        self.on("docker", code=1, err=DOWN)

    def visit(self) -> list[dict]:
        return self.pctl.doctor_findings(self.ctx)

    def test_docker_down_is_the_first_finding_and_not_the_only_one(self):
        self.docker_down()
        (self.ctx.state / "host-drift.json").write_text(json.dumps({"findings": [
            {"severity": "medium", "title": "The disk is slower than measured", "detail": "x", "next": "y"}]}))
        out = self.visit()
        self.assertEqual((out[0]["severity"], out[0]["title"]), ("critical", "Docker does not answer"))
        self.assertIn(DOWN, out[0]["observations"][0])
        self.assertIn("systemctl status docker", json.dumps(out[0]["actions"]))
        titles = [f["title"] for f in out]
        self.assertIn("The disk is slower than measured", titles)
        self.assertNotIn("Edge proxy is down", titles)                    # nobody knows

    def away(self, **more) -> None:
        """Docker's directory has nothing of this server's data, as the watchdog wrote down (lostdata.py)."""
        (self.ctx.state / lostdata.STATE).write_text(json.dumps({"id": "two", "away": {"since": "2026-12-25T12:14:00Z", "volumes": 3, "disks": [], "mounted": False, **more}}))

    def test_docker_waits_for_the_disk_that_its_data_is_on(self):
        self.docker_down()
        self.away()                                                       # of an earlier start, when it ran in the empty directory
        with mock.patch.object(lostdata, "unmounted", lambda home: ["/srv/disk"]):
            f, *others = self.visit()
            st = self.pctl.status(self.ctx)
        self.assertEqual((f["title"], [x for x in others if x["subject"] == "docker-data"]), ("Docker does not answer", []))
        self.assertIn("/etc/fstab names a disk for /srv/disk, and it is not mounted", f["observations"][1])
        self.assertEqual([a["command"] for a in f["actions"]][1:], ["reboot"], "a restart of the daemon does not help")
        self.assertIn("/etc/fstab names a disk for /srv/disk", st["away"])
        self.assertNotIn("away", self.pctl.status(self.ctx))

    def test_while_its_data_is_away_one_finding_says_so(self):
        """Not one for every app, service and job that cannot run without it. A backup that is not whole is told all the same."""
        p = self.pctl
        self.w.containers.clear()
        p.drift = lambda c: {"issues": [f"{APP}/{ENV}: 0/1 containers running"]}
        p.backup_status = lambda c: {"configured": True, "last_run": {"ok": False, "status": "partial", "ts": "2026-12-25T12:14:52Z",
                                                                      "failed": [{"part": "volumes", "error": "3 not on this server"}]}}
        (self.ctx.state / "watchdog.json").write_text(json.dumps({"_down": {f"{APP}/{ENV}": {"release": V1, "since": "x", "expected": 1, "kind": "failed", "why": "y"}}}))
        before = [f["title"] for f in self.visit()]
        self.assertIn(f"{APP}/{ENV} is down and cannot be started", before)
        self.assertIn("Drift between Git and running state", before)
        self.away()
        out = self.visit()
        self.assertEqual((out[0]["title"], out[0]["subject"]), ("Docker's data is not on this server", "docker-data"))
        said = [f["title"] for f in out[1:]]
        self.assertEqual([t for t in said if APP in t or "Drift" in t], [])
        self.assertIn("The last backup is incomplete", said)
        self.assertIn("another one than before", p.status(self.ctx)["away"])

    def mounted(self, *lines: str):
        """/proc/self/mountinfo with these beside the root's."""
        import safefs
        real = safefs.read_text
        text = "\n".join(["22 1 252:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw,errors=remount-ro", *lines])
        return mock.patch.object(safefs, "read_text", lambda f, *a, **kw: text if str(f) == "/proc/self/mountinfo" else real(f, *a, **kw))

    def test_a_disk_that_went_read_only_is_said_first(self):
        for own in ("rw", "ro"), ("ro", "ro"), ("rw", "rw,emergency_ro"):
            with self.subTest(own), self.mounted(f"40 22 252:16 / {self.ctx.state.resolve()} {own[0]},relatime shared:9 - ext4 /dev/vdb {own[1]},errors=remount-ro"):
                got = [(f["severity"], f["title"]) for f in self.visit()]
            # beside what this machine's own front door may add: the criticals come first, and it is one of them, once
            self.assertIn(("critical", f"The disk of {self.ctx.state} is read-only"), got[:3])
            self.assertEqual(sum("read-only" in t for _, t in got), 1)

    def test_a_disk_a_unit_may_not_write_to_is_not_a_broken_one(self):
        """Bridge's broker runs with ProtectSystem=strict: it saw /var/log, Docker's disk and the repositories' read-only, and Bridge
        called all three critical on every healthy server (0.26 and 0.27 before their release)."""
        view = [f"{41 + i} 22 252:1 {p} {p} ro,nosuid,relatime shared:1 - ext4 /dev/vda1 rw,errors=remount-ro"
                for i, p in enumerate((self.ctx.state.resolve(), "/var/log", "/var/lib/docker"))]
        with self.mounted(*view):
            self.assertFalse([f["title"] for f in self.visit() if "read-only" in f["title"]])

    def test_a_disk_with_space_and_no_room_for_files(self):
        """R14-79: ext4 has a number of files it can hold; many small ones end it with half of the disk free."""
        real = os.statvfs
        def finds(files, left):
            fake = types.SimpleNamespace(f_flag=0, f_files=files, f_favail=left)
            with mock.patch.object(os, "statvfs", lambda f: fake if f == Path("/") else real(f)):
                return [f for f in self.visit() if "room for more files" in f["title"]]
        self.assertEqual([(f["severity"], f["title"]) for f in finds(1000, 20)], [("critical", "The disk of / has almost no room for more files")])
        self.assertEqual([f["severity"] for f in finds(1000, 90)], ["high"])
        self.assertEqual((finds(1000, 100), finds(0, 0)), ([], []))        # btrfs has no such number
        self.assertIn("20 of 1,000 files", finds(1000, 20)[0]["observations"][0])

    def test_a_service_that_is_back_is_not_reported_down(self):
        """The hourly run told the owner of three services that had run for a minute: it read what somebody's look had left."""
        import readmodels
        import services
        self.pctl.cached = lambda c, k, t, fn: readmodels.cached(self.pctl, c, k, t, fn)
        down = {"findings": [{"severity": "high", "title": "db1 is missing/None", "observations": [], "why": "w", "action": "a"}]}
        answers, asked = [down, {"findings": []}], []
        run = types.SimpleNamespace(p=self.pctl, ctx=self.ctx)
        with mock.patch.object(services, "health", lambda p, c, n: asked.append(n) or answers.pop(0)):
            self.assertEqual(doctor._health(run, "db1", "svc_health_db1"), {"findings": []})
            self.assertEqual(doctor._health(run, "db1", "svc_health_db1"), {"findings": []})
            self.assertEqual(len(asked), 2, "one that is well is not asked again")
            answers[:] = [down, down]
            os.utime(readmodels.cache_file(self.ctx, "svc_health_db1"), (1, 1))
            self.assertEqual(doctor._health(run, "db1", "svc_health_db1"), down)

    def test_what_the_release_before_had_found_is_not_repeated_as_this_ones(self):
        """The first doctor after an upgrade said what 0.25 had judged a minute before it, in its words: a server whose only copy
        of its data is its own disk was "medium" there. Bridge said the same of the audit and the situation for ten minutes."""
        import readmodels
        import situation
        from datasafety import judge
        ctx, cache = self.ctx, self.ctx.run / "cache"
        cache.mkdir(parents=True, exist_ok=True)
        for name in ("backup_status", "audit", "situation"):
            for by in ("", "-0.25.0-0123456789ab"):                          # up to 0.25 without a name, and of any other release
                (cache / f"{name}{by}.json").write_text('{"old": true, "configured": true}')
        p, facts = self.pctl, {"configured": False, "safety": judge({"configured": False}, {"databases": 1})}
        self.assertIs(readmodels.cached_only(p, ctx, "audit", 7200), None)
        self.assertIn("pending", situation.cached(p, ctx))
        self.assertEqual(readmodels.cached(p, ctx, "backup_status", 60, lambda: facts), facts)
        self.assertEqual(readmodels.cached(p, ctx, "backup_status", 60, lambda: self.fail("asked twice")), facts)       # its own
        self.assertEqual(readmodels.cached_only(p, ctx, "backup_status", 60), facts)

    def test_status_says_what_it_does_not_know(self):
        self.docker_down()
        st = self.pctl.status(self.ctx)
        self.assertIs(st["docker"], False)
        self.assertEqual([a["release"] for a in st["apps"]], [V1])
        self.assertEqual([(a["containers"], a["unknown"]) for a in st["apps"]], [([], "Docker does not answer")])

    def test_each_check_that_breaks_is_named_and_costs_no_other(self):
        names = [w for w, _ in doctor.CHECKS]
        self.assertEqual(len(set(names)), len(names))
        whole = len(self.visit())
        for what, check in doctor.CHECKS:
            with self.subTest(what):
                broken = [(w, (mock.Mock(side_effect=OSError(5, "Input/output error")) if w == what else c)) for w, c in doctor.CHECKS]
                with mock.patch.object(doctor, "CHECKS", broken):
                    out = self.visit()
                said = [f for f in out if "could not be made" in f["title"]]
                self.assertEqual(len(said), 1, out)
                self.assertTrue([o for o in said[0]["observations"] if o.startswith(f"{what}: OSError")], said)
                self.assertGreaterEqual(len(out), whole - 3)

    def test_a_secret_in_an_error_is_not_shown(self):
        with mock.patch.object(doctor, "CHECKS", [("x", mock.Mock(side_effect=OSError("postgres://app:hunter2@db/app")))]):
            self.assertNotIn("hunter2", json.dumps(self.visit()))

    def test_the_worst_comes_first(self):
        def some(r, st, bk):
            for s in ("low", "critical", "info", "high", "medium"):
                r.say(s, s, ["x"])
        with mock.patch.object(doctor, "CHECKS", [("x", some)]):
            got = [intel.SEVERITIES[f["severity"]] for f in self.visit()]
        self.assertEqual(got, sorted(got))

    def test_a_severity_nobody_sorts_is_refused(self):
        with self.assertRaises(ValueError):
            intel.finding("urgent", "x", ["y"])
        for f in (ROOT / "pctl").glob("*.py"):
            self.assertNotIn('"severity": "urgent"', f.read_text(), f)


class Watch(Sim):
    def setUp(self):
        super().setUp()
        self.answer = (True, "")
        self.pctl.docker_answers = lambda: self.answer

    def passes(self, n: int) -> list:
        return [doctor.docker_watch(self.pctl, self.ctx) for _ in range(n)]

    def test_a_restart_of_the_daemon_tells_nobody(self):
        self.answer = (False, DOWN)
        self.assertEqual(self.passes(2), [DOWN, DOWN])
        self.answer = (True, "")
        self.assertEqual(self.passes(1), [None])
        self.assertEqual(self.events, [])

    def test_a_daemon_that_stays_down_is_told_once_and_so_is_its_return(self):
        self.answer = (False, DOWN)
        self.passes(30)
        self.assertEqual([k for k, _ in self.events], ["host.docker_down"])
        self.assertEqual(self.events[0][1]["error"], DOWN)
        self.answer = (True, "")
        self.passes(5)
        self.assertEqual([k for k, _ in self.events], ["host.docker_down", "host.docker_up"])
        self.assertFalse((self.ctx.state / "docker-down.json").exists())

    def test_the_owner_is_told(self):
        import notify
        src = (ROOT / "pctl" / "notify.py").read_text()
        for kind in ("host.disk_unwritable", "host.docker_down", "host.docker_up", "deploy.release_step_interrupted", "repo.moved"):
            self.assertIn(f'"{kind}"', src)
        self.assertTrue(notify)


if __name__ == "__main__":
    unittest.main()
