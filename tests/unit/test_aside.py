"""Work that rides on another command's run (pctl/aside.py): a part that breaks ends alone, and is not forgotten.
Fails on 0.26: the errors were swallowed, and the doctor went on with what the part had found before."""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import aside  # noqa: E402
import cmd_platform  # noqa: E402
import pctl  # noqa: E402
import situation  # noqa: E402

NOW = 1_798_000_000.0


class Parts(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        t = self.tmp.name
        conf = Path(t) / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{t}/state"\nrun_dir = "{t}/run"\nrepo_dir = "{t}/repo"\nmemory_budget = "1g"\n')
        self.ctx = pctl.Ctx(conf)
        self.ctx.state.mkdir()
        self.now, self.docker, self.said = NOW, True, io.StringIO()
        for what in (mock.patch.object(pctl, "now", lambda: self.now), mock.patch.object(pctl, "docker_answers", lambda: (self.docker, "")),
                     mock.patch.object(pctl, "iso", lambda at=None: pctl.dt.datetime.fromtimestamp(self.now if at is None else at, pctl.dt.timezone.utc)
                                       .strftime("%Y-%m-%dT%H:%M:%SZ")),
                     mock.patch.object(os, "geteuid", lambda: 0), contextlib.redirect_stderr(self.said)):
            what.__enter__()
            self.addCleanup(what.__exit__, None, None, None)

    def run_it(self, error=None, name="the look from outside", after=60.0):
        self.now += after
        with aside.part(pctl, self.ctx, name):
            if error:
                raise error

    def titles(self):
        return [f["title"] for f in aside.findings(pctl, self.ctx)]

    def test_the_doctor_says_it_after_three_runs_and_ten_minutes_until_it_works(self):
        broken = FileNotFoundError(2, "No such file or directory", "/usr/bin/dig")
        for _ in range(5):
            self.run_it(broken)
            self.assertEqual(self.titles(), [], "not after a moment")
        self.run_it(broken, after=600)
        self.assertEqual(self.titles(), ["A part of the platform's own checks keeps failing: the look from outside"])
        f = aside.findings(pctl, self.ctx)[0]
        self.assertEqual(f["severity"], "medium")
        self.assertIn("6 runs since", f["observations"][0])
        self.assertIn("/usr/bin/dig", f["observations"][0])
        self.run_it()
        self.assertEqual((self.titles(), list((self.ctx.state / "asides").iterdir())), ([], []))

    def test_two_failures_far_apart_are_not_a_part_that_keeps_failing(self):
        self.run_it(ValueError("x"))
        self.run_it(ValueError("x"), after=3600)
        self.assertEqual(self.titles(), [])

    def test_each_part_ends_alone_and_the_journal_has_the_place(self):
        with aside.part(pctl, self.ctx, "one"):
            raise KeyError("secret-looking-text")
        with aside.part(pctl, self.ctx, "two"):
            done = True
        self.assertTrue(done)
        rec = json.loads(self.said.getvalue().splitlines()[-1])
        self.assertEqual((rec["msg"].split(":")[0], rec["error"]), ("one", "KeyError"))
        self.assertIn("test_aside.py:", rec["at"])
        self.assertNotIn("secret-looking-text", self.said.getvalue() + (self.ctx.state / "asides" / "one.json").read_text())

    def test_silent_docker_and_parts_nothing_runs_any_more_are_not_said(self):
        for _ in range(4):
            self.run_it(OSError(5, "Input/output error", "/x"), after=400)
        self.assertEqual(len(self.titles()), 1)
        self.docker = False
        self.assertEqual(self.titles(), [], "that Docker is silent is said by itself, and is why")
        self.docker, self.now = True, self.now + 4 * 3600
        self.assertEqual(self.titles(), [], "an app that was removed, or a timer that is off: said elsewhere")

    def test_ctrl_c_is_not_swallowed(self):
        with self.assertRaises(KeyboardInterrupt), aside.part(pctl, self.ctx, "one"):
            raise KeyboardInterrupt

    def test_bridge_writes_no_record(self):
        with mock.patch.dict(os.environ, {"PAAS_SANDBOXED": "1"}):
            for _ in range(4):
                self.run_it(ValueError("x"), after=400)
        self.assertFalse((self.ctx.state / "asides").exists())

    def test_the_minutely_run_goes_on_past_every_part_and_the_doctor_hears_of_each(self):
        def broken(*a, **k):
            raise RuntimeError("a new kernel says it differently")
        ran = []
        for name, by in {"external_watch": broken, "network_intel": broken, "audit_cached": broken}.items():
            p = mock.patch.object(pctl, name, by)
            p.start()
            self.addCleanup(p.stop)
        import openmetrics
        import samples
        for what in (mock.patch.object(cmd_platform, "pctl", pctl), mock.patch.object(samples, "collect", lambda p, c: 7), mock.patch.object(openmetrics, "write", broken),
                     mock.patch.object(pctl, "situation_brief", lambda *a, **k: ran.append("briefing"))):
            what.start()
            self.addCleanup(what.stop)
        for _ in range(4):
            self.now += 300
            out = []
            cmd_platform.cmd_metrics(self.ctx, mock.Mock(action="collect"), out.append, "admin", "root")
            self.assertEqual(out, [{"rows": 7}])
        self.assertEqual(len(ran), 4)
        self.assertEqual(sorted(t.rsplit(": ", 1)[1] for t in self.titles()),
                         ["the look from outside", "the metrics for Prometheus", "the network check", "the security audit"])
        import doctor
        with mock.patch.object(doctor, "CHECKS", [c for c in doctor.CHECKS if c[1] is doctor._asides]):
            r = doctor.Run(pctl, self.ctx, True)
            for _name, check in doctor.CHECKS:
                check(r, {}, {})
        self.assertEqual(len(r.out), 4)

    def test_the_briefing_names_what_it_could_not_find_out(self):
        """The databases, the routes and the disk were left out of it without a word."""
        def broken(*a, **k):
            raise PermissionError(13, "Permission denied", "/x")
        with mock.patch.object(pctl, "routes_table", broken), mock.patch.object(pctl, "status", lambda c: {"apps": [], "proxy": True}):
            f = situation.collect(pctl, self.ctx)
        self.assertIn("the routes", f["unread"])
        self.assertNotIn("app state", f["unread"])


if __name__ == "__main__":
    unittest.main()
