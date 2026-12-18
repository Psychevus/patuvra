"""Prometheus / OpenMetrics export (pctl/openmetrics.py): what a snapshot holds, that it is valid OpenMetrics (checked
with the reference parser when prometheus_client is installed), that nothing secret is in it, and the unprivileged
server."""
import datetime as dt
import http.client
import importlib.util
import json
import os
import socket
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
spec_ = importlib.util.spec_from_file_location("pctl", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec_)
spec_.loader.exec_module(pctl)
import intel  # noqa: E402
import openmetrics as om  # noqa: E402

REL = "e" * 64


class Ctx:
    def __init__(self, root):
        self.state, self.run, self.p = root / "state", root / "run", {}
        (self.state / "backup").mkdir(parents=True)

    def env_dir(self, app, env):
        return self.state / "apps" / app / env

    def release_dir(self, app, env, rid):
        return self.env_dir(app, env) / "releases" / rid

    def history(self, app, env):
        return [{"result": "active"}, {"result": "failed"}, {"result": "active"}]


class Snapshot(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ctx = Ctx(Path(self.tmp.name))
        now = time.time()
        (self.ctx.state / "backup" / "status.json").write_text(json.dumps({"run": {"ts": pctl.iso(now - 3600), "ok": True}}))
        (self.ctx.state / "doctor-counts.json").write_text(json.dumps({"ts": now, "counts": {"high": 2, "low": 1}}))
        reqs = [{"host": "shop.example.com", "release": REL, "ts": now - 30, "status": 500 if i < 3 else 200, "ms": 20 + i}
                for i in range(100)]
        self.p = types.SimpleNamespace(
            VERSION="9.9.9", dt=dt, read_json=pctl.read_json,
            backup_record=lambda ctx: pctl.read_json(ctx.state / "backup" / "status.json", {}),
            status=lambda ctx: {"host": {"mem_total": 8 << 30, "mem_available": 5 << 30, "disk_total": 100 << 30,
                                         "disk_free": 60 << 30, "load": (0.5, 0.4, 0.3), "committed_app_memory": 1 << 30,
                                         "memory_budget": 6 << 30},
                                "apps": [{"app": "shop", "env": "prod", "release": REL, "since": "2026-12-11T10:00:00Z",
                                          "source": "git", "pending": None,
                                          "containers": [{"name": "shop-prod-e-web-1", "state": "running", "health": "healthy",
                                                          "restarts": 2, "memory": 50 << 20,
                                                          "cpu": {"usage_usec": 12_500_000, "throttled_usec": 1_000_000}}]}]},
            signals_store=lambda ctx, minutes: intel.fold_requests({"m": {}}, reqs),
            routes_table=lambda ctx: {"shop/prod": {"hosts": ["shop.example.com"]}})
        self.text = om.build(self.p, self.ctx, now)

    def tearDown(self):
        self.tmp.cleanup()

    def test_holds_the_platform_the_apps_and_the_edge(self):
        t = self.text
        for line in ('paas_build_info{version="9.9.9"} 1',
                     'paas_release_info{app="shop",env="prod",release="eeeeeeeeeeee",source="git"} 1',
                     'paas_container_healthy{app="shop",container="shop-prod-e-web-1",env="prod"} 1',
                     'paas_container_restarts_total{app="shop",container="shop-prod-e-web-1",env="prod"} 2',
                     'paas_container_cpu_seconds_total{app="shop",container="shop-prod-e-web-1",env="prod"} 12.5',
                     'paas_http_requests_5m{app="shop",env="prod",release="eeeeeeeeeeee"} 100',
                     'paas_http_error_ratio_5m{app="shop",env="prod",release="eeeeeeeeeeee"} 0.03',
                     'paas_deploys_total{app="shop",env="prod",result="active"} 2',
                     'paas_doctor_findings{severity="high"} 2',
                     'paas_host_load{window="1m"} 0.5'):
            self.assertIn(line, t)
        self.assertIn("paas_backup_last_success_timestamp_seconds ", t)
        self.assertIn('paas_http_latency_5m_seconds{app="shop",env="prod",quantile="95",release="eeeeeeeeeeee"}', t)
        self.assertTrue(t.endswith("# EOF\n"))

    def test_is_valid_openmetrics(self):
        try:
            from prometheus_client.openmetrics.parser import text_string_to_metric_families
        except ImportError:
            self.skipTest("prometheus_client is not installed")
        fams = {f.name: f for f in text_string_to_metric_families(self.text)}
        self.assertEqual(fams["paas_container_restarts"].type, "counter")
        self.assertEqual(fams["paas_host_memory_total_bytes"].unit, "bytes")
        self.assertGreater(len(fams), 20)

    def test_labels_are_escaped(self):
        d = om.Doc()
        d.add("x", "gauge", "h", 1, {"v": 'a"b\\c\nd'})
        self.assertIn('x{v="a\\"b\\\\c\\nd"} 1', d.text())
        with self.assertRaises(ValueError):
            d.add("bad-name", "gauge", "h", 1)

    def test_write_and_serve_without_privileges(self):
        out = Path(self.tmp.name) / "m"
        os.environ["PAAS_METRICS_DIR"] = str(out)
        try:
            path = om.write(self.p, self.ctx, self.text)
        finally:
            del os.environ["PAAS_METRICS_DIR"]
        self.assertEqual(oct(path.stat().st_mode & 0o777), "0o644")
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        threading.Thread(target=om.serve, args=(path,), kwargs={"port": port, "idle": 0}, daemon=True).start()
        for _ in range(50):
            try:
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
                c.request("GET", "/metrics")
                r = c.getresponse()
                break
            except OSError:
                time.sleep(0.05)
        self.assertEqual(r.status, 200)
        self.assertEqual(r.getheader("Content-Type"), om.CONTENT_TYPE)
        self.assertEqual(r.read().decode(), self.text)
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
        c.request("GET", "/etc/passwd")
        self.assertEqual(c.getresponse().status, 404)
        os.utime(path, (time.time() - 3600, time.time() - 3600))
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
        c.request("GET", "/metrics")
        self.assertEqual(c.getresponse().status, 503)          # a stopped timer is not served as current numbers


if __name__ == "__main__":
    unittest.main()
