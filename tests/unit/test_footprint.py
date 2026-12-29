"""tools/bench/footprint.py counts every resident service of the platform, names each one, and judges a measured
state against release/footprint-budget.json (P-MEM-1, docs/footprint.md).

Up to 0.22.0 the platform part was a fixed list of units: the Docker guard (kept running by every timer's docker
call), hostctl and the metrics export were never counted, and one measurement was taken in whatever state the
steps before had left Bridge in."""
from __future__ import annotations

import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("footprint_under_test", ROOT / "tools" / "bench" / "footprint.py")
fp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fp)

PSS = {11: 14 * 1024, 12: 3 * 1024, 21: 20 * 1024, 31: 12 * 1024, 32: 18 * 1024, 33: 14 * 1024, 41: 40 * 1024,
       51: 9 * 1024, 61: 150 * 1024, 71: 52 * 1024, 81: 27 * 1024}


class Fake:
    """A host: cgroups under a temporary directory, PSS per pid, Docker's containers."""

    def __init__(self, test, units: dict[str, list[int]], ctrs: dict[str, int]):
        self.d = tempfile.TemporaryDirectory()
        test.addCleanup(self.d.cleanup)
        for u, pids in units.items():
            g = Path(self.d.name) / f"{u}.service"
            g.mkdir()
            (g / "cgroup.procs").write_text("".join(f"{p}\n" for p in pids))
        for name, attr, value in (("CGROUP", None, self.d.name), ("pss_kb", None, lambda pid: PSS.get(pid, 0)),
                                  ("tree", None, lambda pid: [pid]), ("timer_peaks", None, lambda *a: {}),
                                  ("pids_named", None, lambda *n: [61] if "dockerd" in n else []),
                                  ("containers", None, lambda: {n: {"pid": p, "shim": 0, "managed": True}
                                                                for n, p in ctrs.items()})):
            saved = getattr(fp, name)
            setattr(fp, name, value)
            test.addCleanup(setattr, fp, name, saved)
        saved = fp.resident_units.__defaults__
        fp.resident_units.__defaults__ = (self.d.name,)
        test.addCleanup(setattr, fp.resident_units, "__defaults__", saved)


HOST = {"paas-routes": [11], "paas-edge-relay": [12], "paas-docker-guard": [21], "paas-console": [31],
        "paas-console-broker": [32], "paas-hostctl": [33], "paas-reconcile": [41], "paas-bridge-rollback-x": [51],
        "paas-intake": []}
CTRS = {"paas-edge-caddy": 71, "paas-registry": 81, "hello-production-web": 99}


class Counting(unittest.TestCase):
    def test_every_resident_unit_is_counted_and_named(self):
        Fake(self, HOST, CTRS)
        s = fp.sample()
        self.assertEqual(sorted(s["units_kb"]), ["paas-console", "paas-console-broker", "paas-docker-guard",
                                                 "paas-edge-relay", "paas-hostctl", "paas-routes"])
        # a timer's run and a transient unit are not the platform; a unit with no process counts nothing
        self.assertNotIn("paas-reconcile", s["units_kb"])
        self.assertNotIn("paas-bridge-rollback-x", s["units_kb"])
        self.assertEqual(s["kb"]["platform"], (14 + 3 + 20 + 12 + 18 + 14 + 27) * 1024)
        self.assertEqual(s["kb"]["proxy"], 52 * 1024)
        self.assertEqual(s["containers_kb"], {"paas-registry": 27 * 1024})

    def test_the_docker_guard_is_part_of_the_platform(self):
        """The regression test of P-MEM-1's count: 0.22.0's fixed list left the guard out."""
        Fake(self, {"paas-docker-guard": [21]}, {})
        self.assertEqual(fp.sample()["kb"]["platform"], 20 * 1024)

    def test_the_legacy_figure_is_the_old_list(self):
        Fake(self, HOST, CTRS)
        s = fp.sample()
        self.assertEqual(s["legacy_kb"], (14 + 3 + 12 + 18 + 27) * 1024)      # no guard, no hostctl

    def test_summary_breaks_down_and_names_bridge(self):
        Fake(self, HOST, CTRS)
        rows = [fp.sample() for _ in range(3)]
        r = fp.summarize(rows, "t", "bridge-open", 0)
        self.assertEqual(r["state"], "bridge-open")
        self.assertEqual(r["units"]["paas-docker-guard"], 20.0)
        self.assertEqual(r["bridge_mb"], 12 + 18 + 14)
        self.assertEqual(r["legacy_platform"]["median_mb"], 74.0)
        self.assertEqual(r["components"]["platform"]["median_mb"], 108.0)


class Budget(unittest.TestCase):
    RES = {"state": "at-rest", "components": {"platform": {"median_mb": 90.0}}, "without_engine": {"median_mb": 150.0},
           "bridge_mb": 0.0, "units": {"paas-docker-guard": 31.0},
           "timers_peak_mb": {"paas-reconcile": {"last_mb": 40.0}, "paas-jobs": None}}

    def test_within_and_over(self):
        b = {"states": {"at-rest": {"platform": 100, "unit:paas-docker-guard": 30}}, "any": {"timer:paas-reconcile": 64}}
        j = fp.judge(self.RES, b)
        self.assertFalse(j["ok"])
        self.assertEqual(j["over"], ["unit:paas-docker-guard"])
        self.assertEqual({c["figure"]: c["ok"] for c in j["checks"]},
                         {"platform": True, "unit:paas-docker-guard": False, "timer:paas-reconcile": True})

    def test_a_figure_not_measured_is_never_within_budget(self):
        j = fp.judge(self.RES, {"any": {"timer:paas-jobs": 64}})
        self.assertEqual(j["checks"][0]["ok"], None)
        self.assertEqual(j["unmeasured"], ["timer:paas-jobs"])
        self.assertNotIn("timer:paas-jobs", j["over"])

    def test_a_platform_that_does_not_run_is_not_within_its_budget(self):
        """The 0.26 lab: the installer had failed, nothing was there, and "at rest, within its budget" passed."""
        nothing = {"state": "at-rest", "components": {"platform": {"median_mb": 0.0}}, "units": {}}
        j = fp.judge(nothing, {"states": {"at-rest": {"platform": 100, "unit:paas-docker-guard": 30}}, "any": {"timer:paas-jobs": 64}})
        self.assertFalse(j["ok"])
        self.assertEqual(j["over"], ["platform", "unit:paas-docker-guard"])
        self.assertEqual(j["unmeasured"], ["timer:paas-jobs"])

    def test_an_unknown_figure_fails(self):
        j = fp.judge(self.RES, {"any": {"platfrom": 100}})
        self.assertFalse(j["ok"])

    def test_a_state_the_budget_does_not_name_is_not_passed(self):
        j = fp.judge(dict(self.RES, state="now"), {"states": {"at-rest": {"platform": 100}}})
        self.assertFalse(j["ok"], "no check at all is not a pass")

    def test_the_release_budget_names_known_figures_only(self):
        b = json.loads((ROOT / "release" / "footprint-budget.json").read_text())
        res = {"state": "at-rest", "components": {"platform": {"median_mb": 0}}, "without_engine": {"median_mb": 0},
               "bridge_mb": 0, "units": {}, "timers_peak_mb": {}}
        for state in ("at-rest", "bridge-open"):
            for c in fp.judge(dict(res, state=state), b)["checks"]:
                self.assertNotEqual(c.get("why"), "the budget names a figure this tool does not know", c)
        self.assertEqual(set(b["states"]), {"at-rest", "bridge-open"})

    def test_the_gate_judges_both_states(self):
        text = (ROOT / "poc" / "install-test-guest.sh").read_text()
        for state in ("at-rest", "bridge-open"):
            self.assertIn(f'--state {state}', text)
        self.assertEqual(text.count('--budget "$P/release/footprint-budget.json"'), 2)
        gate = (ROOT / "poc" / "release-gate.sh").read_text()
        self.assertIn("for f in footprint footprint-bridge routine startup", gate)


if __name__ == "__main__":
    unittest.main()
