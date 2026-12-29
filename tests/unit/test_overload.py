"""A server that is short of time: no health check ends then, and no app is started again for it (R14-341).

Seen on a lab server that ran for 3 % of the time, as when the provider gives its processors to other machines: every app had answered everybody within a
second, and then the watchdog started all of them again, one after the other; each was down for 20 to 50 seconds."""
import json
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
sys.path.insert(0, str(ROOT / "tests" / "unit"))
import dockerask  # noqa: E402
import intel  # noqa: E402
import notify  # noqa: E402
import overload  # noqa: E402
import pctl  # noqa: E402
from lifecycle import APP, ENV, V1, V2, Sim  # noqa: E402

KEY = f"{APP}/{ENV}"
SICK = {"Status": "unhealthy"}


class Clock:
    """`time` of overload.py: each look at it takes `step` seconds, and every `each`th stands still for `gap`."""

    def __init__(self, step=1e-5, each=0, gap=0.0):
        self.t, self.n, self.step, self.each, self.gap = 100.0, 0, step, each, gap

    def monotonic(self):
        self.n += 1
        self.t += self.gap if self.each and self.n % self.each == 0 else self.step
        return self.t


class Measured(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.clock, self.used, self.ticks, self.disk, self.events = Clock(), {"a": 1.0, "b": 1.0}, [(0, 0), (0, 100)], 0.0, []
        self.ctx = types.SimpleNamespace(state=Path(t.name), event=lambda kind, **kv: self.events.append((kind, kv)))
        self.boxes = [{"Id": i, "Name": f"/box-{i}", "Config": {"Labels": {}}, "State": {"Running": True}} for i in ("a", "b")]
        self.takes = {"a": 0.0, "b": 0.0}               # of all processors, while the server is measured
        for m in (mock.patch.object(overload, "time", self.clock), mock.patch.object(overload.os, "cpu_count", lambda: 1),
                  mock.patch.object(overload.comeup, "cpu_seconds", self.cpu), mock.patch.object(overload, "_ticks", lambda: self.ticks.pop(0)),
                  mock.patch.object(pctl, "containers", lambda filters: self.boxes if filters == ["paas.managed=true"] else []),
                  mock.patch.object(pctl, "write_atomic", self.write)):
            m.start()
            self.addCleanup(m.stop)

    def cpu(self, c):
        """It has had its share of all that has gone by."""
        return self.takes[c["Id"]] * self.clock.t

    def write(self, path, data):
        self.clock.t += self.disk
        Path(path).write_text(data)

    def measure(self):
        return overload.Look(pctl, self.ctx)._measure()

    def test_a_program_that_is_never_held_up_does_not_wait(self):
        self.assertAlmostEqual(overload._waits(), 1.0, places=2)

    def test_what_stands_still_has_waited_whoever_took_the_time(self):
        """One that runs for 10 ms of every 330: the kernel's own word for the time it has had is not asked."""
        with mock.patch.object(overload, "time", Clock(each=1000, gap=0.32)):
            self.assertAlmostEqual(overload._waits(), 33, delta=3)

    def test_it_ends_on_a_server_that_gives_it_nothing(self):
        slow = Clock(step=0.4)
        with mock.patch.object(overload, "time", slow):
            self.assertGreater(overload._waits(), 1000)
        self.assertLess(slow.t, 105)

    def test_a_well_server_is_short_of_nothing(self):
        self.takes["a"] = 0.9
        found = self.measure()
        self.assertEqual((found["of"], found["waits"], found["write"]), ("", 1, 0.0))

    def test_processors_and_who_takes_them(self):
        self.clock.each, self.clock.gap, self.takes = 1000, 0.32, {"a": 0.2, "b": 0.7}
        found = self.measure()
        self.assertEqual((found["of"], found["most"]), ("processor time", ["b", "box-b", 0.7]))
        self.assertIn("box-b takes 70% of all processors", overload._why(found))

    def test_nobody_here_is_named_while_the_provider_takes_most(self):
        """Its machine's own clock counts some of that as theirs."""
        self.clock.each, self.clock.gap, self.takes, self.ticks = 1000, 0.32, {"a": 0.0, "b": 0.9}, [(50, 1000), (147, 1100)]
        found = self.measure()
        self.assertEqual((found["of"], found["most"], found["stolen"]), ("processor time", None, 0.97))
        self.assertIn("the provider gave 97% of them to other machines", overload._why(found))
        self.assertIn("ask them", overload._next(found)[1])

    def test_a_disk_that_answers_after_seconds(self):
        self.disk = 1.2
        found = self.measure()
        self.assertEqual((found["of"], found["write"]), ("its disk", 1.2))
        self.assertIn("a small write takes 1.2 s to reach the disk", overload._why(found))
        self.assertIn("waits for the disk", overload._next(found)[1])

    def test_a_disk_that_takes_no_write_is_another_matter(self):
        with mock.patch.object(pctl, "write_atomic", side_effect=OSError(28, "No space left on device")):
            self.assertEqual(self.measure()["of"], "")

    def test_the_kernels_count(self):
        with mock.patch.object(overload.safefs, "read_text", lambda p: "cpu  10 1 5 100 3 0 1 40 7 0\ncpu0 1 1 1 1 1 1 1 1 1 1\n"):
            self.assertEqual(REAL_TICKS(), (40, 160))
        with mock.patch.object(overload.safefs, "read_text", side_effect=OSError):
            self.assertEqual(REAL_TICKS(), (0, 0))

    def test_a_damaged_record_counts_as_none(self):
        f = self.ctx.state / overload.RECORD
        for text in ("", "[]", "7", '{"since": "x"}', '{"told": [1]}', '{"last": {}}'):
            f.write_text(text)
            self.assertFalse(overload._record(pctl, self.ctx).get("left"), text)
            self.assertEqual(overload.findings(pctl, self.ctx), [], text)
        f.write_text('{"since": 5, "left": {"a": 7, "b": "x", "c": null}}')
        self.assertEqual(overload._record(pctl, self.ctx)["left"], {"a": 7})
        f.write_text('{"since": 5, "left": [1]}')
        self.assertEqual(overload._record(pctl, self.ctx)["left"], {})


REAL_TICKS = overload._ticks


class Checked(unittest.TestCase):
    """Its own check, once more."""

    def setUp(self):
        self.ran, self.code = [], 0
        self.p = types.SimpleNamespace(read_json=lambda path, default=None: default, run=self.run_)
        self.look = overload.Look(self.p, types.SimpleNamespace(state=Path("/nowhere")))

    def run_(self, cmd, **kw):
        self.ran.append((cmd, kw))
        if self.code is None:
            raise dockerask.NoAnswer(cmd, kw["timeout"])
        return subprocess.CompletedProcess(cmd, self.code, "", "")

    def passes(self, test, shell=None, **check):
        self.ran.clear()
        return self.look.passes({"Id": "c1", "Config": {"Healthcheck": {"Test": test, **check}, "Shell": shell}})

    def test_as_docker_runs_it_and_for_as_long(self):
        self.assertTrue(self.passes(["CMD", "wget", "-q", "x"], Timeout=3_000_000_000))
        self.assertEqual(self.ran, [(["docker", "exec", "c1", "wget", "-q", "x"], {"check": False, "timeout": 3.0})])
        self.assertTrue(self.passes(["CMD-SHELL", "wget x || exit 1"]))
        self.assertEqual(self.ran, [(["docker", "exec", "c1", "/bin/sh", "-c", "wget x || exit 1"], {"check": False, "timeout": 30.0})])
        self.assertTrue(self.passes(["CMD-SHELL", "ok"], shell=["/bin/bash", "-ec"]))
        self.assertEqual(self.ran[0][0], ["docker", "exec", "c1", "/bin/bash", "-ec", "ok"])

    def test_no_is_no_and_so_is_no_answer(self):
        for code in (1, 137, None):
            self.code = code
            self.assertFalse(self.passes(["CMD", "x"]), code)

    def test_one_without_a_check_has_none_to_pass(self):
        for test in (["NONE"], [], None):
            self.assertFalse(self.passes(test), test)
        self.assertFalse(self.look.passes({"Id": "c1", "Config": {}}))
        self.assertEqual(self.ran, [])


class Watched(Sim):
    """The watchdog's pass. `short`: what the server is short of; `hog`: which container takes it; `answers`: what an app's own check says when it is asked once more."""

    def setUp(self):
        super().setUp()
        self.t = self.pctl.now()
        self.pctl.now = lambda: self.t
        for rid in (V1, V2):
            self.reconcile(rid)
        self.watch(2)
        self.forget()
        self.short, self.hog, self.answers, self.measured = "processor time", "", False, 0
        m = mock.patch.object(overload.Look, "_measure", lambda look: self.measure())
        m.start()
        self.addCleanup(m.stop)
        self.box = self.container(V2)
        self.box["Config"]["Healthcheck"] = {"Test": ["CMD", "check"], "Timeout": 3e9}
        self.faults.append((lambda c: c[:2] == ["docker", "exec"] and c[-1] == "check", lambda c: subprocess.CompletedProcess(c, 0 if self.answers else 1, "", "")))

    def measure(self):
        self.measured += 1
        return {"of": self.short, "waits": 33, "write": 0.1, "stolen": 0.0, "most": [self.hog, "it", 0.9] if self.hog else None}

    def health(self, says):
        self.box["State"]["Health"] = {"Status": says}

    def restarts(self) -> int:
        return sum(c[:2] == ["docker", "restart"] for c in self.commands)

    def later(self, seconds: float) -> list[str]:
        self.t += seconds
        return self.watch()

    def record(self) -> dict:
        return json.loads((self.ctx.state / overload.RECORD).read_text())

    def test_no_app_is_started_again_for_a_check_that_no_app_can_pass(self):
        self.health("unhealthy")
        for n in range(10):
            self.assertEqual(self.later(60), [f"{KEY}: not started again: this server is short of processor time"], n)
        self.assertEqual((self.restarts(), self.said("rollback.auto"), self.measured), (0, [], 10), "measured once in a pass")
        said, = self.said("host.overloaded")
        self.assertEqual((said["of"], said["apps"]), ("processor time", [KEY]))
        self.assertIn("33 times as long as it works", said["error"])
        self.assertServes(V2)

    def test_it_is_over_when_nothing_was_left_for_five_minutes(self):
        self.health("unhealthy")
        self.later(0)
        self.later(120)
        self.health("healthy")
        self.assertEqual((self.later(60), self.later(200), self.said("host.overload_over")), ([], [], []))
        self.health("unhealthy")
        self.later(10)                                      # not over: it comes and goes
        self.health("healthy")
        self.later(60)
        self.later(300)
        self.assertEqual([k for k, _ in self.events], ["host.overloaded", "host.overload_over"])
        self.assertEqual(self.said("host.overload_over"), [{"seconds": 390, "detail": "it was short of processor time for 6 min"}])
        self.forget()
        self.later(600)
        self.assertEqual(self.events, [], "once")

    def test_one_message_in_an_hour_and_the_end_of_what_was_told_only(self):
        for wait, told in ((0, 1), (1000, 1), (3000, 2)):
            self.health("unhealthy")
            self.later(wait)
            self.health("healthy")
            self.later(30)
            self.later(400)
            self.assertEqual((len(self.said("host.overloaded")), len(self.said("host.overload_over"))), (told, told), wait)

    def test_the_one_that_takes_the_processors_is_started_again_at_once(self):
        self.health("unhealthy")
        self.hog = self.box["Id"]
        self.assertRegex(self.watch()[0], "restarted \\(unhealthy\\)")
        self.assertEqual((self.restarts(), self.events), (1, []))

    def test_one_that_hangs_on_a_well_server_is_started_again_at_once(self):
        self.short = ""
        self.health("unhealthy")
        self.assertRegex(self.watch()[0], "restarted \\(unhealthy\\)")
        self.assertEqual((self.restarts(), self.events), (1, []))

    def test_one_that_passes_its_check_when_it_is_asked_once_more_is_left(self):
        """The server is well again, and Docker's word is from the minute before."""
        self.short, self.answers = "", True
        self.health("unhealthy")
        self.assertEqual((self.watch(3), self.restarts(), self.events), ([], 0, []))

    def test_the_check_is_not_asked_on_a_server_without_time(self):
        self.health("unhealthy")
        self.watch()
        self.assertFalse([c for c in self.commands if c[:2] == ["docker", "exec"]])

    def test_no_server_goes_without_the_watchdog_for_ever(self):
        self.health("unhealthy")
        for _ in range(30):
            self.later(60)
        self.assertEqual(self.restarts(), 0)
        self.later(61)
        self.assertEqual(self.restarts(), 1, "half an hour after it was left first")
        for _ in range(30):
            self.later(60)
        self.assertEqual(self.restarts(), 1, "and it has as long once more")
        self.later(61)
        self.assertEqual((self.restarts(), self.said("watchdog.giveup"), self.said("rollback.auto")), (2, [], []))

    def test_one_that_does_not_run_is_started_whatever_the_server_is_short_of(self):
        for often in (0, 5):
            self.forget()
            self.box["State"].update(Running=False, Status="exited", Health=None)
            self.box["RestartCount"] = self.box.get("RestartCount", 0) + often
            self.watch()
            self.assertEqual((self.restarts(), self.box["State"]["Running"]), (1, True), often)
        self.assertServes(V2)

    def test_a_release_is_taken_back_for_its_own_faults_only(self):
        self.crash_loop(V2)
        self.watch(3)
        self.assertServes(V2)
        self.short = ""
        self.crash_loop(V2)
        self.watch()
        self.assertServes(V1)
        self.assertEqual(len(self.said("rollback.auto")), 1)

    def test_an_old_release_that_keeps_crashing_is_told_as_before(self):
        self.t += 4000
        self.crash_loop(V2)
        self.watch()
        self.assertEqual((len(self.said("watchdog.giveup")), self.measured), (1, 0))

    def test_what_is_well_costs_nothing(self):
        self.watch(3)
        self.assertEqual(self.measured, 0)
        self.assertFalse((self.ctx.state / overload.RECORD).exists())

    def test_the_doctor_says_it_for_as_long_as_it_lasts(self):
        self.health("unhealthy")
        self.later(0)
        self.later(100)
        found, = overload.findings(self.pctl, self.ctx)
        self.assertEqual((found["severity"], found["subject"]), ("high", "host:overload"))
        self.assertIn(KEY, " ".join(found["observations"]))
        self.assertIn("docker stats", found["actions"][0]["command"])
        self.t += overload.FRESH + 1
        self.assertEqual(overload.findings(self.pctl, self.ctx), [])

    def test_a_record_that_cannot_be_written_stops_nothing(self):
        self.health("unhealthy")
        write = self.pctl.write_atomic

        def refuse(path, *a, **kw):
            if Path(path).name == overload.RECORD:
                raise OSError(30, "Read-only file system")
            return write(path, *a, **kw)
        self.pctl.write_atomic = refuse
        self.assertEqual(self.watch(), [f"{KEY}: not started again: this server is short of processor time"])

    def test_a_canary_is_left_when_all_of_it_runs(self):
        """canary.judge asks for all of its containers at once."""
        look = overload.Look(self.pctl, self.ctx)
        well, sick = {"Id": "w", "State": {"Running": True, "Health": {"Status": "healthy"}}}, {**self.box, "State": {"Running": True, "Health": SICK}}
        bare, off = {"Id": "b", "State": {"Running": True}}, {**self.box, "State": {"Running": False, "Health": SICK}}
        for cs, n, left in (([well], 1, True), ([bare], 1, True), ([well], 2, False), ([], 1, False)):
            self.assertEqual((look.leaves_all(cs, n), self.measured), (left, 0), (cs, n))
        for cs, n, left in (([well, sick], 2, True), ([sick, {**sick, "Id": "s2"}], 2, True), ([sick, off], 2, False), ([sick], 2, False)):
            self.assertEqual(look.leaves_all(cs, n), left, (cs, n))
        self.assertEqual(self.measured, 1, "once in a pass, for however many")
        self.short = ""
        self.assertFalse(overload.Look(self.pctl, self.ctx).leaves_all([well, sick], 2))


class Told(unittest.TestCase):
    def test_the_message_says_what_and_who_and_where_to_look(self):
        kv = {"of": "processor time", "apps": ["shop/production"], "error": "a program takes 33 times as long as it works", "next": "docker stats --no-stream (who)"}
        title, level = notify.EVENTS["host.overloaded"]
        self.assertEqual(level, "high")
        self.assertIn("short of time", title)
        story, = intel.stories([{"ts": "2026-12-25T10:00:00Z", "event": "host.overloaded", **kv}])
        self.assertEqual((story["tone"], story["title"]), ("bad", "This server is short of processor time"))
        self.assertIn("shop/production", story["text"])
        story, = intel.stories([{"ts": "2026-12-25T10:09:00Z", "event": "host.overload_over", "seconds": 540}])
        self.assertEqual((story["tone"], story["title"]), ("ok", "This server has its time again"))


if __name__ == "__main__":
    unittest.main()
