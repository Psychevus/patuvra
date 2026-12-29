"""V-SOAK's harness (tools/soak/soak.py): its judge on made-up runs, its bounds against the code, its deploy step.

The 72-hour run itself happens on a disposable VM (docs/soak.md); these tests check that the harness would see a
leak, a record past its bound, a file nobody bounds, failed requests over the budget, a failed deploy and a run too
short to count, and that the bounds it holds the records to are the code's own.
"""
from __future__ import annotations

import calendar
import contextlib
import importlib.util
import inspect
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import pctl  # noqa: E402
import brokeraccess  # noqa: E402
import routing  # noqa: E402
import samples  # noqa: E402
import jobs  # noqa: E402
import services  # noqa: E402

spec = importlib.util.spec_from_file_location("soak", ROOT / "tools" / "soak" / "soak.py")
soak = importlib.util.module_from_spec(spec)
spec.loader.exec_module(soak)

MiB = 1 << 20
T0 = calendar.timegm((2026, 12, 20, 0, 0, 0))


def ts(t: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


class Run:
    """A made-up run: a sample every 5 minutes, a minute of traffic per minute, a deploy an hour."""

    def __init__(self, hours=73.0, every=300):
        self.d = Path(tempfile.mkdtemp())
        self.hours, self.every = hours, every

    def write(self, unit=lambda h: 20000, platform=lambda h: 90000, records=lambda h: {}, bad=lambda h: 0,
              deploys_ok=lambda n: True, console=lambda h: True):
        with open(self.d / "samples.jsonl", "w") as f:
            n = int(self.hours * 3600 / self.every) + 1
            for i in range(n):
                t = T0 + i * self.every
                h = (t - T0) / 3600
                units = {"paas-routes": unit(h), "paas-intake": 15000}
                if console(h):
                    units["paas-console"] = 30000
                f.write(json.dumps({"t": t - T0, "ts": ts(t), "kb": {"platform": platform(h)}, "units_kb": units,
                                    "records": {"/var/lib/paas/events.jsonl": 100000, **records(h)}}) + "\n")
        with open(self.d / "traffic.jsonl", "w") as f:
            for m in range(int(self.hours * 60)):
                h = m / 60
                f.write(json.dumps({"minute": T0 + m * 60, "ok": 120 - bad(h), "5xx": bad(h), "none": 0}) + "\n")
        with open(self.d / "deploys.jsonl", "w") as f:
            for n in range(1, int(self.hours)):
                f.write(json.dumps({"n": n, "active": deploys_ok(n), "seconds": 70}) + "\n")
        return soak.judge(self.d)


class Judge(unittest.TestCase):
    def test_a_steady_run_passes(self):
        r = Run().write()
        self.assertTrue(r["ok"], json.dumps(r["criteria"], indent=1))
        self.assertIn("unit:paas-routes", r["criteria"]["memory"]["units"])

    def test_a_unit_that_grows_fails_and_is_named(self):
        r = Run().write(unit=lambda h: 20000 * (1 + 0.002 * h))         # +14 % over 72 h
        m = r["criteria"]["memory"]
        self.assertFalse(r["ok"])
        self.assertFalse(m["units"]["unit:paas-routes"]["ok"])
        self.assertTrue(m["units"]["unit:paas-intake"]["ok"])

    def test_growth_within_the_drift_passes(self):
        self.assertTrue(Run().write(unit=lambda h: 20000 * (1 + 0.0005 * h))["criteria"]["memory"]["ok"])   # +3.6 %

    def test_the_platform_total_is_judged_too(self):
        r = Run().write(platform=lambda h: 90000 + 200 * h)
        self.assertFalse(r["criteria"]["memory"]["units"]["platform"]["ok"])

    def test_a_unit_present_part_of_the_time_is_listed_not_judged(self):
        r = Run().write(console=lambda h: int(h) % 2 == 0)
        self.assertIn("unit:paas-console", r["criteria"]["memory"]["intermittent"])
        self.assertNotIn("unit:paas-console", r["criteria"]["memory"]["units"])

    def test_a_record_past_its_bound_fails(self):
        r = Run().write(records=lambda h: {"/var/lib/paas/apps/web/production/history.jsonl": 1_200_000 if h > 50 else 900_000})
        self.assertFalse(r["criteria"]["records"]["ok"])
        self.assertEqual(r["criteria"]["records"]["over"][0]["bound"], 1_000_000)

    def test_a_record_at_its_bound_plus_a_line_passes(self):
        r = Run().write(records=lambda h: {"/var/lib/paas/events.jsonl.1": 5 * MiB + 1000})
        self.assertTrue(r["criteria"]["records"]["ok"])

    def test_a_growing_file_nobody_bounds_fails(self):
        r = Run().write(records=lambda h: {"/var/lib/paas/footprint/whatever.json": int(300_000 + 40_000 * h)})
        self.assertEqual([u["path"] for u in r["criteria"]["records"]["unbounded"]], ["/var/lib/paas/footprint/whatever.json"])
        self.assertFalse(r["ok"])

    def test_the_metrics_database_is_judged_by_its_35_days(self):
        slow = Run().write(records=lambda h: {"/var/lib/paas-metrics/metrics.db": int(2 * MiB + 100_000 * h)})
        self.assertTrue(slow["criteria"]["records"]["ok"], slow["criteria"]["records"])
        fast = Run().write(records=lambda h: {"/var/lib/paas-metrics/metrics.db": int(2 * MiB + 2 * MiB * h)})
        ret = fast["criteria"]["records"]["retained"][0]
        self.assertFalse(ret["ok"])
        self.assertGreater(ret["projected"], 1 << 30)

    def test_failed_requests_over_the_budget_in_one_hour_fail(self):
        r = Run().write(bad=lambda h: 6 if 30 <= h < 31 else 0)          # 5 % in that hour, 0.07 % overall
        q = r["criteria"]["requests"]
        self.assertLess(q["failed_share"], 0.01)
        self.assertGreater(q["worst_hour_share"], 0.01)
        self.assertFalse(q["ok"])

    def test_a_failed_deploy_fails(self):
        r = Run().write(deploys_ok=lambda n: n != 40)
        self.assertEqual(r["criteria"]["deploys"]["failed"], [40])
        self.assertFalse(r["ok"])

    def test_a_short_run_is_never_counted(self):
        r = Run(hours=24).write()
        self.assertFalse(r["criteria"]["duration"]["ok"])
        self.assertFalse(r["ok"])

    def test_a_run_without_traffic_or_deploys_fails(self):
        d = Path(tempfile.mkdtemp())
        (d / "samples.jsonl").write_text(json.dumps({"ts": ts(T0), "kb": {"platform": 1}, "units_kb": {}}) + "\n")
        r = soak.judge(d, hours=0)
        self.assertFalse(r["criteria"]["requests"]["ok"])
        self.assertFalse(r["criteria"]["deploys"]["ok"])


class Bounds(unittest.TestCase):
    """RECORDS and RETAINED are the code's own limits: a change there without one here fails."""

    def bound(self, path):
        b = soak.bound_of(path)
        self.assertIsNotNone(b, path)
        return b

    def test_release_history(self):
        with tempfile.TemporaryDirectory() as t:                 # the defaults make /run/paas on the machine that runs this
            conf = Path(t, "platform.toml")
            conf.write_text(f'[platform]\nstate_dir = "{t}/state"\nrun_dir = "{t}/run"\n')
            ctx = pctl.Ctx(conf)
        path = str(Path("/var/lib/paas") / ctx.env_dir("web", "production").relative_to(ctx.state) / "history.jsonl")
        self.assertEqual(self.bound(path), inspect.signature(pctl.rotate_history).parameters["max_bytes"].default)

    def test_events(self):
        self.assertIn('"events.jsonl"', inspect.getsource(pctl.Ctx.event))
        self.assertIn('"brokeraccess").turn(ev', inspect.getsource(pctl.Ctx.event))
        self.assertEqual(self.bound("/var/lib/paas/events.jsonl"), brokeraccess.EVENTS_MAX)

    def test_release_command_ledger_and_its_mirror(self):
        self.assertEqual(jobs.LEDGER, "release-steps.jsonl")
        self.assertEqual(self.bound("/var/lib/paas/apps/web/production/release-steps.jsonl"), jobs.LEDGER_COMPACT_BYTES)
        self.assertEqual(self.bound("/var/lib/paas-ledger/web/production.jsonl"), jobs.MIRROR_MAX)

    def test_job_runs(self):
        self.assertIn("max_bytes=512_000", inspect.getsource(jobs._record))
        self.assertIn('/ "jobs"', inspect.getsource(jobs._jdir))
        self.assertEqual(self.bound("/var/lib/paas/apps/web/production/jobs/nightly.jsonl"), 512_000)

    def test_service_records(self):
        src = inspect.getsource(services)
        for name in ("backups.jsonl", "drills.jsonl"):
            self.assertIn(f'"{name}", max_bytes=4 * 1024 * 1024', src)
            self.assertEqual(self.bound(f"/var/lib/paas/services/db/{name}"), 4 * MiB)
        self.assertEqual(self.bound("/var/lib/paas/services/db/imports.jsonl"), 4 * MiB)

    def test_proxy_access_log(self):
        self.assertIn('"roll_size_mb": 16', inspect.getsource(routing))
        self.assertEqual(self.bound(str(pctl.EDGE_ACCESS_LOG)), 16 * MiB)

    def test_metrics_retention(self):
        self.assertIn("ts - 35 * 86400", inspect.getsource(samples._store))
        (g, days, _), = soak.RETAINED
        self.assertEqual((g.rsplit("/", 1)[1], days), (samples.DB, 35))


class Traffic(unittest.TestCase):
    def test_a_minute_is_counted_and_written(self):
        out = Path(tempfile.mkdtemp()) / "traffic.jsonl"
        tr = soak.Traffic("http://127.0.0.1:8080", [("a/production", "a.test")], out)
        for code in (200, 200, 503, 0, 404):
            tr.count("a.test", code, 12.0)
        tr.flush()
        row = json.loads(out.read_text())
        self.assertEqual((row["ok"], row["5xx"], row["none"]), (3, 1, 1))
        self.assertEqual(row["by"]["a.test"]["5xx"], 1)
        self.assertEqual(row["p95_ms"], 12.0)


class Deploy(unittest.TestCase):
    """The hourly change: the deployed app's memory limit, alternating, committed and pushed."""

    def git(self, *a, cwd):
        env = {**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"}
        return subprocess.run(["git", *a], cwd=cwd, env=env, capture_output=True, text=True, check=True)

    def test_alternates_and_pushes(self):
        t = Path(tempfile.mkdtemp())
        self.git("init", "-q", "--bare", "-b", "main", str(t / "bare.git"), cwd=t)
        self.git("clone", "-q", str(t / "bare.git"), str(t / "w"), cwd=t)
        w = t / "w"
        for k, v in (("user.name", "t"), ("user.email", "t@t"), ("commit.gpgsign", "false")):
            self.git("config", k, v, cwd=w)
        (w / "apps" / "other").mkdir(parents=True)
        (w / "apps" / "other" / "paas.toml").write_text('name = "other"\n\n[defaults]\ncpus = 0.25\n')
        self.git("add", "-A", cwd=w)
        self.git("commit", "-qm", "seed", cwd=w)
        self.git("push", "-q", "origin", "main", cwd=w)
        old = dict(os.environ)
        os.environ.update({"GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"})
        try:
            soak.commit_change(w, "other", 1)
            first = (w / "apps" / "other" / "paas.toml").read_text()
            soak.commit_change(w, "other", 2)
            second = (w / "apps" / "other" / "paas.toml").read_text()
        finally:
            os.environ.clear()
            os.environ.update(old)
        self.assertIn('[defaults]\nmemory = "136m"', first)
        self.assertIn('memory = "144m"', second)
        self.assertEqual(second.count("memory ="), 1)
        log = self.git("--git-dir", str(t / "bare.git"), "log", "--oneline", cwd=t).stdout
        self.assertEqual(len(log.splitlines()), 3)


if __name__ == "__main__":
    unittest.main()
