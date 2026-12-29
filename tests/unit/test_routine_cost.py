"""tools/bench/routine.py: which commands the timers run and how often, and what the budget says about their cost."""
import copy
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
_s = importlib.util.spec_from_file_location("routine_bench", ROOT / "tools" / "bench" / "routine.py")
rt = importlib.util.module_from_spec(_s)
_s.loader.exec_module(rt)
BUDGET = json.loads((ROOT / "release" / "routine-budget.json").read_text())


def cost(cpu, **kw):
    return {"command": "pctl x", "cpu_s": cpu, "wall_s": cpu, "processes": 3, **kw}


class FromTheUnits(unittest.TestCase):
    def test_every(self):
        for text, s in (("OnUnitActiveSec=60s", 60), ("OnUnitActiveSec=30s", 30), ("OnUnitActiveSec=1h", 3600), ("OnUnitActiveSec=5min", 300),
                        ("OnCalendar=minutely", 60), ("OnUnitActiveSec=2h", None), ("OnCalendar=*-*-* 03:15:00", None),
                        ("OnUnitActiveSec=1 fortnight", None), ("OnBootSec=1min", None)):
            with self.subTest(text):
                self.assertEqual(rt.every(f"[Timer]\nOnBootSec=2min\n{text}\nAccuracySec=5s\n"), s)

    def test_the_budget_names_every_timer_of_a_server_without_a_standby(self):
        with mock.patch.object(rt, "UNITS", (ROOT / "host" / "systemd",)), mock.patch.object(rt.Path, "exists", lambda p: False):
            found = rt.routine()
        self.assertEqual(set(found), set(BUDGET["units"]))
        self.assertEqual([c[-2:] for c in found["paas-metrics"]["commands"]], [["metrics", "collect"], ["/usr/local/sbin/pctl", "dashboard"]])

    def test_a_timer_whose_condition_is_not_met_costs_nothing(self):
        with tempfile.TemporaryDirectory() as t:
            here = Path(t) / "there"
            here.touch()
            for c, idle in ((f"{here}", False), (f"{t}/gone", True), (f"!{here}", True), (f"!{t}/gone", False)):
                with self.subTest(c):
                    self.assertEqual(rt.idle(f"[Unit]\nConditionPathExists={c}\n[Service]\n"), idle)
        self.assertFalse(rt.idle("[Unit]\n"))


class Measured(unittest.TestCase):
    def test_a_command_is_measured_with_its_children(self):
        c = rt.cost([sys.executable, "-c", "import subprocess, sys; subprocess.run([sys.executable, '-c', 'sum(range(3000000))'])"], 2)
        self.assertGreater(c["cpu_s"], 0.02)
        self.assertGreaterEqual(c["processes"], 2)
        self.assertNotIn("failed", c)

    def test_one_that_fails_is_said(self):
        self.assertRegex(rt.cost([sys.executable, "-c", "print('no'); raise SystemExit(3)"], 1)["failed"], "^exit 3: no")

    def test_the_share_of_a_core(self):
        r = rt.summarize({"a": {"every_s": 60.0, "costs": [cost(0.2), cost(0.1)]}, "b": {"every_s": 30.0, "costs": [cost(0.3)]}}, cost(0.1), 1, "t")
        self.assertEqual(r["core_pct"], 1.5)
        self.assertEqual((r["units"]["a"]["cpu_s"], r["units"]["a"]["processes"]), (0.3, 6))


class Judged(unittest.TestCase):
    def setUp(self):
        self.parts = {n: {"every_s": 60.0, "costs": [cost(limit["cpu_s"] / 2)]} for n, limit in BUDGET["units"].items()}

    def judge(self, parts=None, start=0.06, peak=25.0):
        return rt.judge(rt.summarize(self.parts if parts is None else parts, {**cost(start), "peak_mb": peak}, 1, "t"), BUDGET)

    def test_within(self):
        self.assertEqual((self.judge()["ok"], self.judge()["over"]), (True, []))

    def test_over(self):
        self.parts["paas-watchdog"]["costs"] = [cost(BUDGET["units"]["paas-watchdog"]["cpu_s"] + 0.001)]
        self.assertEqual(self.judge()["over"], ["paas-watchdog cpu_s"])
        self.assertEqual(self.judge(start=0.5)["over"], ["start cpu_s", "paas-watchdog cpu_s"])
        self.assertEqual(self.judge(peak=40.0)["over"], ["start peak_mb", "paas-watchdog cpu_s"])

    def test_all_together(self):
        for u in self.parts.values():
            u["every_s"] = 10.0
        self.assertEqual(self.judge()["over"], ["core_pct"])

    def test_what_was_not_measured_or_failed_or_has_no_limit_is_not_within_it(self):
        self.assertFalse(self.judge({})["ok"])
        less = {k: v for k, v in self.parts.items() if k != "paas-jobs"}
        self.assertEqual(self.judge(less)["over"], ["paas-jobs cpu_s"])
        self.assertEqual(self.judge({**self.parts, "paas-new": {"every_s": 60.0, "costs": [cost(0.01)]}})["over"], ["paas-new"])
        bad = copy.deepcopy(self.parts)
        bad["paas-jobs"]["costs"][0]["failed"] = "exit 1: x"
        self.assertEqual((self.judge(bad)["ok"], self.judge(bad)["failed"]), (False, ["pctl x: exit 1: x"]))


if __name__ == "__main__":
    unittest.main()
