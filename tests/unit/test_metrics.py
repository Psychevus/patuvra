"""Resource history: minutely samples become series that a restart or a new release cannot bend."""
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import metrics  # noqa: E402

T0 = 1_800_000_000 - (1_800_000_000 % 3600)


def db_with(rows):
    d = tempfile.mkdtemp()
    p = Path(d) / "metrics.db"
    con = sqlite3.connect(p)
    con.execute("CREATE TABLE samples (ts INTEGER, scope TEXT, key TEXT, value REAL)")
    con.executemany("INSERT INTO samples VALUES (?,?,?,?)", rows)
    con.commit()
    con.close()
    return p


class Series(unittest.TestCase):
    def test_host_cpu_is_busy_share_between_samples(self):
        rows = []
        busy = total = 0
        for i in range(61):                         # an hour of minutely samples, 25 % busy, 4 cores at 100 Hz
            rows += [(T0 + 60 * i, "host", "cpu_busy", busy), (T0 + 60 * i, "host", "cpu_total", total),
                     (T0 + 60 * i, "host", "mem_used", (1 << 30) + i * (1 << 20))]
            busy += 6000
            total += 24000
        s = metrics.series(db_with(rows), "host", "1h", now=T0 + 3600)
        cpu = s["series"]["cpu_pct"]
        self.assertGreaterEqual(len(cpu), 58)
        self.assertTrue(all(abs(v - 25.0) < 0.01 for _, v, _ in cpu))
        mem = s["series"]["mem_used"]
        self.assertEqual(s["step"], 60)
        self.assertLess(mem[0][1], mem[-1][1])
        self.assertEqual([p[0] for p in mem], sorted(p[0] for p in mem))

    def test_a_counter_that_restarts_is_not_a_negative_spike(self):
        rows = [(T0 + 60 * i, "web/production", "cpu_usec", v) for i, v in
                enumerate([0, 30e6, 60e6, 1e6, 31e6, 61e6])]           # restarted after the third sample
        s = metrics.series(db_with(rows), "web/production", "1h", now=T0 + 3600)
        cores = [v for _, v, _ in s["series"]["cpu_cores"]]
        self.assertEqual(len(cores), 4)
        self.assertTrue(all(abs(c - 0.5) < 1e-6 for c in cores))       # 30 s of CPU per 60 s = half a core

    def test_long_ranges_average_with_the_peak_beside(self):
        rows = [(T0 + 60 * i, "host", "load1", 1.0 if i % 10 else 9.0) for i in range(24 * 60)]
        s = metrics.series(db_with(rows), "host", "24h", now=T0 + 86400)
        self.assertEqual(s["step"], 900)
        b = s["series"]["load1"][1]
        self.assertEqual(b[2], 9.0)
        self.assertAlmostEqual(b[1], (14 * 1.0 + 9.0) / 15, places=2)          # minutes 15..29: one peak (20)
        self.assertLessEqual(len(s["series"]["load1"]), 97)

    def test_no_database_yet_and_bad_ranges(self):
        s = metrics.series(Path("/nonexistent/metrics.db"), "host", "6h")
        self.assertEqual((s["series"], s["samples"], s["collecting_since"]), ({}, 0, None))
        with self.assertRaises(ValueError):
            metrics.series(Path("/nonexistent/metrics.db"), "host", "1y")

    def test_host_cpu_reads_proc_stat(self):
        c = metrics.host_cpu()
        if c is not None:
            self.assertLessEqual(c[0], c[1])


class BridgeRoute(unittest.TestCase):
    """GET /api/metrics: the series plus what each chart is measured against."""

    def api(self, state, spec=None):
        import console
        import json

        class Err(Exception):
            pass

        class Ctx:
            p = {"memory_budget": "3g"}

            def __init__(self):
                self.state = state
                self.metrics_dir = state              # samples.db_path: root's directory (R11-23)

            def active(self, app, env):
                return {"release": "r1"} if spec else None

            def release_dir(self, app, env, rid):
                return state / "releases" / rid

        if spec:
            (state / "releases" / "r1").mkdir(parents=True)
            (state / "releases" / "r1" / "spec.json").write_text(json.dumps(spec))
        checked = []
        p = type("P", (), {"PctlError": Err, "Ctx": lambda s: Ctx(), "parse_size": lambda s, v: 3 << 30,
                           "validate_target": lambda s, a, e: checked.append((a, e)),
                           "read_json": lambda s, f, d=None: json.loads(f.read_text()) if f.exists() else d,
                           "replicas": lambda s, env: 1, "services_memory": lambda s, compose, env, n: n * 256 << 20})()
        return console.Api(p, None), Err, checked

    def test_host_limits_and_app_limits(self):
        with tempfile.TemporaryDirectory() as t:
            state = Path(t)
            con = sqlite3.connect(state / "metrics.db")
            con.execute("CREATE TABLE samples (ts INTEGER, scope TEXT, key TEXT, value REAL)")
            con.commit()
            con.close()
            api, err, checked = self.api(state, {"compose": {"services": {"web": {}, "worker": {}}}, "env_config": {"cpus": 0.5}})
            host = api.metrics({"scope": "host", "range": "6h"})
            self.assertEqual((host["range"], host["step"], host["limits"]["memory_budget"]), ("6h", 300, 3 << 30))
            self.assertGreater(host["limits"]["disk_total"], 0)
            app = api.metrics({"scope": "shop/production"})
            self.assertEqual(checked, [("shop", "production")])
            self.assertEqual((app["range"], app["limits"]), ("24h", {"memory": 256 << 20, "cpus": 1.0}))   # 0.5 per service, two
            with self.assertRaises(err):
                api.metrics({"scope": "host", "range": "2h"})

    def test_an_app_without_a_live_release_has_no_limits(self):
        with tempfile.TemporaryDirectory() as t:
            api, _, _ = self.api(Path(t))
            self.assertEqual(api.metrics({"scope": "shop/production", "range": "1h"})["limits"], {})


if __name__ == "__main__":
    unittest.main()
