"""Prometheus / OpenMetrics export (pctl/openmetrics.py): what a snapshot holds, that it is valid OpenMetrics (checked
with the reference parser when prometheus_client is installed), that nothing secret is in it, and the unprivileged
server."""
import datetime as dt
import http.client
import importlib.util
import json
import os
import re
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
spec_ = importlib.util.spec_from_file_location("pctl", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec_)
spec_.loader.exec_module(pctl)
import intel  # noqa: E402
import loopport  # noqa: E402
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


class Stub(types.SimpleNamespace):
    """What the snapshot is made from; the rest is the platform's own. A part of it that breaks breaks the test: while the
    errors were swallowed, the jobs' metrics had never been made here (0.27)."""

    def __getattr__(self, name):
        return getattr(pctl, name)

    def log(self, level, msg, /, **kw):
        raise AssertionError(f"{msg} {kw}")


class Snapshot(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ctx = Ctx(Path(self.tmp.name))
        now = time.time()
        (self.ctx.state / "backup" / "status.json").write_text(json.dumps({"run": {"ts": pctl.iso(now - 3600), "ok": True}}))
        (self.ctx.state / "doctor-counts.json").write_text(json.dumps({"ts": now, "counts": {"high": 2, "low": 1}}))
        reqs = [{"host": "shop.example.com", "release": REL, "ts": now - 30, "status": 500 if i < 3 else 200, "ms": 20 + i}
                for i in range(100)]
        self.p = Stub(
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

    # --------------------------------------------------------------------------------- what is not there at all
    def up(self, services=(), ps="", rc=0, spec=None, **status):
        """The `_up` families of a snapshot: {sample: value}."""
        st = {**self.p.status(self.ctx), "docker": True, "proxy": True, **status}
        d, asked = om.Doc(), []

        def run(argv, **kw):
            asked.append(argv)
            return types.SimpleNamespace(returncode=rc, stdout=ps, stderr="")
        self.p.run, self.p.stored_spec = run, lambda ctx, a, e, r: spec
        import services as S
        with mock.patch.object(S, "all_services", return_value=[{"name": n, "kind": "postgres", "container": f"paas-svc-{n}", **more} for n, more in services]):
            om._up(self.p, self.ctx, d, st)
        self.asked = asked
        return dict(line.rsplit(" ", 1) for line in d.text().splitlines() if not line.startswith("#"))

    def test_an_app_that_has_lost_its_containers_is_down(self):
        """It had no container that was unhealthy, so no alert on this page ever fired for it."""
        app = 'paas_app_up{app="shop",env="prod"}'
        self.assertEqual(self.up(), {"paas_docker_up": "1", "paas_edge_up": "1", app: "1"})
        self.assertEqual(self.asked, [], "no data service: Docker is not asked again")
        one = self.p.status(self.ctx)["apps"][0]
        self.assertEqual(self.up(apps=[{**one, "containers": []}])[app], "0")
        for bad in ({"state": "exited"}, {"health": "unhealthy"}, {"health": "starting"}):
            self.assertEqual(self.up(apps=[{**one, "containers": [{**one["containers"][0], **bad}]}])[app], "0", bad)
        two = {"compose": {"services": {"web": {"image": "a"}, "worker": {"image": "a"}}}, "env_config": {}}
        self.assertEqual(self.up(spec=two)[app], "0", "one of two runs")
        self.assertEqual(self.up(spec=two, apps=[{**one, "containers": one["containers"] * 2}])[app], "1")

    def test_how_many_copies_run_where_the_load_says_it(self):
        spec = {"app": "shop", "env": "prod", "compose": {"services": {"web": {"image": "a"}}}, "env_config": {"replicas_max": 3}}
        self.assertEqual(self.up(spec=spec)['paas_app_copies{app="shop",env="prod"}'], "1")
        self.assertNotIn('paas_app_copies{app="shop",env="prod"}', self.up(spec={**spec, "env_config": {"replicas": 3}}))

    def test_what_docker_cannot_say_is_left_out(self):
        self.assertEqual(self.up(services=[("db", {})], docker=False, proxy=False), {"paas_docker_up": "0"})
        self.assertNotIn("_up", self.text, "a status that says nothing about Docker")
        self.assertEqual(self.up(services=[("db", {})], rc=1, apps=[], proxy=False), {"paas_docker_up": "1", "paas_edge_up": "0"})

    def test_a_data_service_that_should_run(self):
        svcs = [("a", {}), ("b", {}), ("c", {}), ("gone", {}), ("rest", {"stopped": {"ts": "x"}}), ("purged", {"purging": True})]
        got = self.up(services=svcs, apps=[], ps="paas-svc-a Up 2 hours (healthy)\npaas-svc-b Up 2 hours (unhealthy)\n"
                                                  "paas-svc-c Up 3 seconds (health: starting)\npaas-svc-rest Up 1 hour\n")
        self.assertEqual({k.split('service="')[1][:-2]: v for k, v in got.items() if "service" in k}, {"a": "1", "b": "0", "c": "0", "gone": "0"})

    def test_every_rule_of_the_page_names_a_family_there_is(self):
        text = (ROOT / "docs" / "metrics-export.md").read_text()
        named = set(re.findall(r"paas_[a-z0-9_]+", text.split("```yaml")[1].split("```")[0]))
        code = (ROOT / "pctl" / "openmetrics.py").read_text()
        self.assertEqual({n for n in named if f'"{n.removesuffix("_total")}"' not in code}, set())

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

    def test_a_link_in_the_collectors_directory_is_not_written_through(self):
        """node_exporter's account often owns its textfile directory, and root wrote a name there that is always the same: a link that waited at it had root
        write, and open to all, the file it pointed at (R15-131)."""
        here, victim = Path(self.tmp.name) / "textfile", Path(self.tmp.name) / "host.conf"
        here.mkdir()
        victim.write_text("closed\n")
        os.chmod(victim, 0o600)
        for name in ("paas.prom.tmp", "paas.prom"):
            os.symlink(victim, here / name)
        self.ctx.p["metrics_textfile_dir"] = str(here)
        self.addCleanup(self.ctx.p.pop, "metrics_textfile_dir")
        with mock.patch.dict(os.environ, {"PAAS_METRICS_DIR": str(Path(self.tmp.name) / "m2")}):
            om.write(self.p, self.ctx, self.text)
        self.assertEqual((victim.read_text(), victim.stat().st_mode & 0o777), ("closed\n", 0o600))
        got = here / "paas.prom"
        self.assertEqual((got.is_symlink(), got.read_text(), got.stat().st_mode & 0o777), (False, self.text, 0o644))

    def test_write_and_serve_without_privileges(self):
        out = Path(self.tmp.name) / "m"
        os.environ["PAAS_METRICS_DIR"] = str(out)
        try:
            path = om.write(self.p, self.ctx, self.text)
        finally:
            del os.environ["PAAS_METRICS_DIR"]
        self.assertEqual(oct(path.stat().st_mode & 0o777), "0o644")
        port = loopport.kept(self.addCleanup)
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
