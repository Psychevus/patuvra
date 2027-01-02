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
import shutil
import subprocess
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest import mock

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


def chained(path: Path, recs) -> None:
    """The lines as soak.Log writes them, without a sync for each."""
    prev, out = "", []
    for r in recs:
        out.append(json.dumps({"prev": prev, **r}, separators=(",", ":")).encode())
        prev = soak.digest(out[-1])
    path.write_bytes(b"".join(x + b"\n" for x in out))


class Run:
    """A made-up run: a sample every 5 minutes, a minute of traffic per minute, a deploy an hour."""

    def __init__(self, hours=73.0, every=300):
        self.d = Path(tempfile.mkdtemp())
        self.hours, self.every = hours, every

    def write(self, unit=lambda h: 20000, platform=lambda h: 90000, records=lambda h: {}, bad=lambda h: 0,
              deploys_ok=lambda n: True, console=lambda h: True, more=lambda h: {}, runs=({},), sent=120, deploys=None):
        meta = {"rate": 2, "deploy_every": 3600, "sample_every": self.every, "tree": "c" * 64, "commit": "c" * 40, "strange": [], "virt": "kvm"}
        chained(self.d / "runs.jsonl", [{**meta, **r} for r in runs])
        rows = []
        for i in range(int(self.hours * 3600 / self.every) + 1):
            t = i * self.every
            h = t / 3600
            units = {"paas-routes": unit(h), "paas-intake": 15000, **({"paas-console": 30000} if console(h) else {})}
            row = {"t": t, "ts": ts(T0 + t), "up": 500.0 + t, "boot": "b1", "release": "0.28.0-abc", "failed": [], "restarts": {}, "memory_kills": 3,
                   "fds": {"paas-routes": 9}, "kb": {"platform": platform(h)}, "units_kb": units,
                   "records": {"/var/lib/paas/events.jsonl": 100000, **records(h)}, **({"doctor": ["known"]} if t % 3600 == 0 else {})}
            m = more(h)
            rows += [{**row, **m}] if m is not None else []
        chained(self.d / "samples.jsonl", rows)
        chained(self.d / "traffic.jsonl", ({"minute": T0 + m * 60, "ok": sent - bad(m / 60), "5xx": bad(m / 60), "none": 0} for m in range(int(self.hours * 60))))
        chained(self.d / "deploys.jsonl", ({"n": n, "active": deploys_ok(n), "seconds": 70} for n in range(1, int(self.hours) if deploys is None else deploys + 1)))
        return soak.judge(self.d)

    def fails(self, *criteria, **kw):
        """Judges the run and gives those criteria back; no other one may fail."""
        r = self.write(**kw)
        bad = [k for k, v in r["criteria"].items() if not v["ok"]]
        assert bad == list(criteria) and not r["ok"], json.dumps({k: r["criteria"][k] for k in bad}, indent=1)[:2000]
        return r["criteria"][criteria[0]]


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
        chained(d / "samples.jsonl", [{"ts": ts(T0), "kb": {"platform": 1}, "units_kb": {}}])
        chained(d / "runs.jsonl", [{"rate": 2}])
        r = soak.judge(d, hours=0)
        self.assertFalse(r["criteria"]["requests"]["ok"])
        self.assertFalse(r["criteria"]["deploys"]["ok"])


class Counted(unittest.TestCase):
    """What a long run is worth: whose, how long without a hole, and whether all of it is there."""

    def test_a_hole_is_not_part_of_the_hours(self):
        """Up to 0.27 the hours from the first sample to the last were counted: two samples 72 hours apart were a run."""
        c = Run().fails("duration", more=lambda h: None if 30 < h < 34 else {})
        self.assertEqual((c["stretches"], c["hours"]), (2, 39.0))
        self.assertEqual(c["holes"], [{"after": ts(T0 + 30 * 3600), "until": ts(T0 + 34 * 3600), "machine_restarted": False}])
        self.assertTrue(Run().write(more=lambda h: None if 30 < h < 30.2 else {})["ok"], "two samples: the tool was started again")

    def test_a_restart_of_the_machine_begins_anew(self):
        c = Run().fails("duration", more=lambda h: {"boot": "b2", "up": (h - 40) * 3600 + 60} if h > 40 else {})
        self.assertTrue(c["holes"][0]["machine_restarted"])
        self.assertEqual(c["hours"], 40.0)
        c = Run().fails("duration", more=lambda h: {"boot": "b2"} if h > 40 else {})
        self.assertEqual(c["stretches"], 2, "it had been up as long as before when the tool went on")

    def test_a_clock_that_was_set_forward_adds_nothing(self):
        r = Run(hours=30)
        c = r.fails("duration", more=lambda h: {"ts": ts(T0 + h * 3600 + (50 * 3600 if h > 20 else 0))})
        self.assertEqual(c["hours"], 30.0)
        with open("/proc/uptime") as f:
            self.assertAlmostEqual(soak.up(), float(f.read().split()[0]), delta=5)

    def test_a_fault_in_the_stretch_that_does_not_count_counts(self):
        """Nobody picks the better part of a run."""
        r = Run(hours=80).write(more=lambda h: None if 5 < h < 7 else {"failed": ["paas-watchdog.service"]} if h == 3 else {}, bad=lambda h: 60 if h < 1 else 0)
        self.assertTrue(r["criteria"]["duration"]["ok"])
        self.assertEqual((r["criteria"]["health"]["ok"], r["criteria"]["requests"]["ok"]), (False, False))

    def test_a_container_is_no_server(self):
        for virt in ("docker", "container-other", "unknown", None):
            self.assertIn("virt", Run().fails("host", runs=({"virt": virt},)))
        self.assertTrue(Run().write(runs=({"virt": "none"},))["ok"], "a machine without a hypervisor")

    def test_one_release_from_one_commit(self):
        self.assertEqual(Run().fails("candidate", more=lambda h: {"release": "0.28.1-def"} if h > 60 else {})["releases"], ["0.28.0-abc", "0.28.1-def"])
        Run().fails("candidate", runs=({}, {"tree": "d" * 64}))
        self.assertEqual(Run().fails("candidate", runs=({}, {"strange": ["./pctl/pctl.py"]}))["files_of_another_tree"], ["./pctl/pctl.py"])
        Run().fails("candidate", more=lambda h: {"release": ""})

    def test_the_installed_files_are_those_of_the_tree(self):
        """A server that got its release from elsewhere: the digest of the tree beside the tool would be that of something else. The lab found that a copy
        without .git had no name at all, and could never have passed."""
        t = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, t)
        (t / "root/pctl").mkdir(parents=True)
        (t / "lib/x/current").mkdir(parents=True)
        (t / "root/pctl/a.py").write_text("a\n")
        manifest = lambda *names: (t / "lib/x/current/MANIFEST").write_text("".join(f"{soak.hashlib.sha256(b'a' + bytes([10])).hexdigest()}  {n}\n" for n in names))
        real = soak.Path
        with mock.patch.object(soak, "ROOT", t / "root"), mock.patch.object(soak, "Path", lambda p: t / "lib" if p == "/usr/local/lib" else real(p)):
            manifest("./pctl/a.py")
            self.assertEqual(soak.strange(), [])
            manifest("./pctl/a.py", "./pctl/b.py")
            self.assertEqual(soak.strange(), ["./pctl/b.py"])
            (t / "root/pctl/a.py").write_text("b\n")
            self.assertEqual(soak.strange(), ["./pctl/a.py", "./pctl/b.py"])
        self.assertRegex(soak.tree_digest(), "^[0-9a-f]{64}$")
        self.assertNotEqual(soak.tree_digest(), "", "with or without .git")

    def test_every_line_is_there_as_it_was_written(self):
        for what, change in (("taken out", lambda ls: ls[:40] + ls[41:]), ("changed", lambda ls: [x.replace(b"120", b"119") if n == 7 else x for n, x in enumerate(ls)]),
                             ("torn", lambda ls: [*ls[:50], ls[50][:9], *ls[51:]])):
            with self.subTest(what=what):
                r = Run()
                r.write()
                f = r.d / "traffic.jsonl"
                f.write_bytes(b"".join(x + b"\n" for x in change(f.read_bytes().splitlines())))
                got = soak.judge(r.d)
                self.assertFalse(got["criteria"]["log"]["ok"])
                self.assertEqual(list(got["criteria"]["log"]["faults"]), ["traffic.jsonl"])
        r = Run()
        r.write()
        f = r.d / "samples.jsonl"
        f.write_bytes(f.read_bytes()[:-1])
        self.assertEqual(soak.judge(r.d)["criteria"]["log"]["faults"], {"samples.jsonl": "the last line is torn"})

    def test_requests_that_were_never_sent(self):
        self.assertEqual(Run().fails("requests", sent=60)["due"], 73 * 7200)

    def test_deploys_that_were_never_made(self):
        self.assertEqual(Run().fails("deploys", deploys=30)["at_least"], 65)

    def test_the_verdict_is_kept_with_the_hash_of_each_log(self):
        import hashlib
        r = Run(hours=2)
        r.write()
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(soak.main(["judge", str(r.d), "--write"]), 1)
        kept = json.loads((r.d / "verdict.json").read_text())
        self.assertEqual(kept["files"]["samples.jsonl"], hashlib.sha256((r.d / "samples.jsonl").read_bytes()).hexdigest())
        self.assertEqual(sorted(kept["files"]), sorted(soak.LOGS))

    def test_the_status_says_how_far_and_what_fails_already(self):
        r = Run(hours=20)
        r.write(more=lambda h: {"memory_kills": 4} if h > 10 else {})
        said = io.StringIO()
        with contextlib.redirect_stdout(said):
            self.assertEqual(soak.main(["status", str(r.d)]), 0)
        self.assertIn("20.0 of 72 hours without a hole", said.getvalue())
        self.assertIn('health: {"memory_kills": 1', said.getvalue())


class Health(unittest.TestCase):
    """What the median of the memory cannot show: a unit that is killed when it is full begins small each time."""

    def test_a_unit_that_failed(self):
        self.assertEqual(Run().fails("health", more=lambda h: {"failed": ["paas-metrics.service"]} if h == 5 else {})["failed_units"], ["paas-metrics.service"])

    def test_a_unit_systemd_started_again(self):
        c = Run().fails("health", more=lambda h: {"restarts": {"paas-routes.service": 1 if h < 30 else 4}})
        self.assertEqual(c["started_again"], {"paas-routes.service": 3})
        c = Run().fails("health", more=lambda h: {"restarts": {"paas-routes.service": 2}} if h > 30 else {})
        self.assertEqual(c["started_again"], {"paas-routes.service": 2}, "from none")
        self.assertTrue(Run().write(more=lambda h: {"restarts": {"paas-routes.service": 2}})["ok"], "before the run")

    def test_what_the_kernel_killed(self):
        self.assertEqual(Run().fails("health", more=lambda h: {"memory_kills": 3 + int(h > 50)})["memory_kills"], 1)

    def test_open_files_that_grow(self):
        c = Run().fails("health", more=lambda h: {"fds": {"paas-routes": 9 + int(h)}})
        self.assertEqual(list(c["open_files"]), ["paas-routes"])
        self.assertTrue(Run().write(more=lambda h: {"fds": {"paas-routes": 9 + int(h) // 10}})["ok"])

    def test_what_the_doctor_found_meanwhile(self):
        c = Run().fails("health", more=lambda h: {"doctor": ["known", "Disk is nearly full"]} if h >= 60 and h == int(h) else {})
        self.assertEqual(c["doctor_new"], ["Disk is nearly full"])
        Run().fails("health", more=lambda h: {"doctor": None})

    def test_samples_that_failed(self):
        def one(h):
            return {"error": "x"}
        self.assertEqual(Run().fails("health", more=lambda h: one(h) if h > 65 else {})["samples_failed"], 96)
        self.assertTrue(Run().write(more=lambda h: one(h) if 65 < h < 66 else {})["ok"])


class Lasting(unittest.TestCase):
    def setUp(self):
        self.now = 1000.0
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = Path(t.name)

    def test_the_log_goes_on_after_a_torn_line(self):
        log = soak.Log(self.d / "x.jsonl")
        log.write({"a": 1})
        log.write({"a": 2})
        with open(self.d / "x.jsonl", "ab") as f:
            f.write(b'{"prev":"')                                   # the power went
        self.assertEqual(soak.broken(self.d / "x.jsonl"), "line 3 is torn")
        soak.Log(self.d / "x.jsonl").write({"a": 3})
        self.assertIsNone(soak.broken(self.d / "x.jsonl"))
        self.assertEqual([r["a"] for r in soak.read_jsonl(self.d / "x.jsonl")], [1, 2, 3])

    def test_each_line_is_on_the_disk_before_the_next_thing(self):
        with mock.patch.object(soak.os, "fsync") as sync:
            soak.Log(self.d / "x.jsonl").write({"a": 1})
        self.assertEqual(sync.call_count, 1)

    def go(self, hours, **kw):
        """A run on a clock of its own, which moves when the run waits; how long it took by it. What a busy machine needs beside that is not the run's."""
        a = soak.argparse.Namespace(out=str(self.d), hours=hours, rate=kw.get("rate", 0), target=[], deploy="", deploy_every=0, deploy_wait=1, sample_every=.2, state_repo="",
                                    front="http://127.0.0.1:1", commit="")
        with mock.patch.object(soak, "sample", kw.get("sample", lambda t0: {"ts": soak.utc(), "up": soak.up(), "boot": soak.Path("/proc/sys/kernel/random/boot_id").read_text().strip()})), \
                mock.patch.object(soak, "doctor_says", lambda: []), mock.patch.object(soak, "machine", lambda: {"virt": "kvm"}), \
                mock.patch.object(soak, "up", lambda: round(self.now, 1)), \
                mock.patch.object(soak, "time", types.SimpleNamespace(**{**vars(time), "sleep": self.wait})), \
                mock.patch.object(soak, "tree_digest", lambda: "c" * 64), mock.patch.object(soak, "strange", lambda: []):
            t = self.now
            self.assertEqual(soak.run(a), 0)
            return self.now - t

    def wait(self, seconds):
        self.now += seconds

    def test_started_again_it_goes_on_for_the_rest(self):
        self.go(.6 / 3600)
        took = self.go(1.2 / 3600)
        self.assertLess(took, .75, "the first six tenths count")
        runs = soak.read_jsonl(self.d / "runs.jsonl")
        self.assertEqual([r["goes_on"] for r in runs], [False, True])
        self.wait(.9)                                               # more than three samples, by a clock that shows tenths (up())
        self.assertGreater(self.go(.6 / 3600), .5, "after a hole the hours begin anew")
        self.assertFalse(soak.read_jsonl(self.d / "runs.jsonl")[-1]["goes_on"])
        self.assertIsNone(soak.broken(self.d / "samples.jsonl"))

    def test_a_sample_that_fails_is_on_record_and_the_run_goes_on(self):
        self.go(.5 / 3600, sample=mock.Mock(side_effect=RuntimeError("Docker is being started again")))
        rows = soak.read_jsonl(self.d / "samples.jsonl")
        self.assertGreaterEqual(len(rows), 3)
        self.assertTrue(all("Docker is being started again" in r["error"] and r["up"] for r in rows))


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
        tr = soak.Traffic("http://127.0.0.1:8080", [("a/production", "a.test")], soak.Log(out))
        for code in (200, 200, 503, 0, 404):
            tr.count("a.test", code, 12.0)
        tr.flush()
        row = json.loads(out.read_text())
        self.assertEqual((row["ok"], row["5xx"], row["none"]), (3, 1, 1))
        self.assertEqual(row["by"]["a.test"]["5xx"], 1)
        self.assertEqual(row["p95_ms"], 12.0)

    def test_one_that_hangs_keeps_no_other_waiting(self):
        """Up to 0.27 each request waited for the one before it, and for each sample: a server that hung was asked less, and failed less."""
        import socket
        with socket.create_server(("127.0.0.1", 0)) as s:             # takes the connection, never answers
            tr = soak.Traffic(f"http://127.0.0.1:{s.getsockname()[1]}", [("a/production", "a.test")], soak.Log(Path(tempfile.mkdtemp()) / "t.jsonl"), rate=20)
            asked = []
            tr.count = lambda host, code, ms: asked.append(code)
            tr.start()
            time.sleep(1)
            sent = tr.i
            tr.end.set()
        self.assertGreater(sent, 5, "twenty a second were asked for; one after another it is one")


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
