"""Edge data path independent of dockerd (0.6): listeners, addresses instead of DNS, access-log folding.
Run: python3 -m unittest discover -s tests/unit -v"""
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import relfix  # noqa: E402
spec = importlib.util.spec_from_file_location("pctl", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pctl)
import routing  # noqa: E402
import intel  # noqa: E402


class Ctx(unittest.TestCase):
    def setUp(self):
        relfix.trust(self, pctl)
        self.tmp = tempfile.TemporaryDirectory()
        conf = Path(self.tmp.name) / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{self.tmp.name}/state"\nrun_dir = "{self.tmp.name}/run"\n'
                        'memory_budget = "1g"\ndomain = "poc.test"\n')
        os.environ["PAAS_DOCKER_DAEMON_JSON"] = str(Path(self.tmp.name) / "nodaemon.json")
        self.ctx = pctl.Ctx(conf)
        self.real_run = pctl.run

    def tearDown(self):
        pctl.run = self.real_run
        self.tmp.cleanup()

    def fake_docker(self, nets_by_name: dict, rc=0, stderr=""):
        def run(cmd, check=True, timeout=None, **kw):
            if cmd[:2] == ["docker", "ps"]:                      # nobody stands in for one that is gone (test_replicas.LostCopies)
                return subprocess.CompletedProcess(cmd, 0, "", "")
            assert cmd[:2] == ["docker", "inspect"], cmd
            out = "".join(f"/{n} {json.dumps(v)}\n" for n, v in nets_by_name.items() if n in cmd)
            return subprocess.CompletedProcess(cmd, rc, out, stderr)
        pctl.run = run


class TestListeners(Ctx):
    def test_proxy_listens_on_no_network_interface(self):
        cfg = pctl.render_caddy(self.ctx, {"a/production": {"hosts": ["a.poc.test"], "upstream": "203.0.113.4:80",
                                                             "release": "r"}}, live=True)
        servers = cfg["apps"]["http"]["servers"]
        listens = [a for srv in servers.values() for a in srv["listen"]]
        self.assertEqual(listens, ["unix//run/edge/http.sock|0220", "127.0.0.1:8080"])
        self.assertTrue(servers["edge"]["trusted_proxies_unix"])
        self.assertNotIn("trusted_proxies", servers["edge"])
        # the loopback server inside the container answers the health check and nothing else
        local = servers["local"]["routes"]
        self.assertEqual(local[0]["match"], [{"path": ["/__paas/health"]}])
        self.assertEqual(len(local), 2)

    def test_what_the_proxy_answers_itself_names_the_release_it_could_not_reach(self):
        """R14-245: without a label its 502 were in no number."""
        routes = {"a/production": {"hosts": ["a.poc.test"], "upstream": "203.0.113.4:80", "release": "r1"},
                  "b/production": {"hosts": ["b.poc.test", "www.poc.test"], "upstream": "203.0.113.5:80", "release": "r2",
                                   "canary": {"upstream": "203.0.113.6:80", "release": "r3", "weight": 10, "secret": "s"}}}
        for live in (True, False):
            edge = pctl.render_caddy(self.ctx, routes, live=live)["apps"]["http"]["servers"]["edge"]
            over, split, others = edge["errors"]["routes"]
            self.assertEqual(over, routing.handed_over([split, others]), "asked first: who was cut off gets no 502 (test_edge_handover)")
            self.assertEqual((split["match"], split["handle"][0]["headers"]), ([{"host": ["b.poc.test", "www.poc.test"]}], {"X-Paas-Unreached": ["{paas_served}"]}))
            self.assertEqual((others["handle"][0]["headers"], others["handle"][0]["status_code"]), ({"X-Paas-Unreached": ["{http.vars.paas_rel}"]}, "{http.error.status_code}"))
            self.assertEqual(others["match"], [{"vars_regexp": {"{http.vars.paas_rel}": {"pattern": "."}}}], "an answer that is about no release goes out as it was")
            mine = next(r for r in edge["routes"] if r.get("match") == [{"host": ["a.poc.test"]}])
            self.assertEqual(mine["handle"][0]["paas_rel"], "{file./srv/live/a.production.rel}" if live else "r1")
        self.assertEqual(len(pctl.render_caddy(self.ctx, {})["apps"]["http"]["servers"]["edge"]["errors"]["routes"]), 2)

    def test_an_answer_that_was_waited_for_names_the_release_that_gave_it(self):
        """A request that began before a rollback, or before a deploy that stops the old one first, may be answered by the other release."""
        routes = {"a/production": {"hosts": ["a.poc.test"], "upstream": "203.0.113.4:80", "release": "r1"}}
        names = lambda part: part["headers"]["response"]["set"]["X-Paas-Release"]  # noqa: E731
        for live, begun, now in ((True, "{http.vars.paas_rel}", "{file./srv/live/a.production.rel}"), (False, "r1", "r1")):
            edge = pctl.render_caddy(self.ctx, routes, live=live)["apps"]["http"]["servers"]["edge"]
            way = next(r for r in edge["routes"] if r.get("match") == [{"host": ["a.poc.test"]}])["handle"][-1]
            self.assertEqual((names(way["routes"][0]["handle"][0]), names(way["errors"]["routes"][0]["handle"][0])), ([begun], [now]))

    def test_forwarded_for_is_the_visitor_cloudflare_names(self):
        routes = pctl.render_caddy(self.ctx, {"a/production": {"hosts": ["a.poc.test"], "upstream": "203.0.113.4:80",
                                                                "release": "r"}})["apps"]["http"]["servers"]["edge"]["routes"]
        rule = routes[1]
        # before every app route, and non-terminal so the app route still serves the request
        self.assertIs(rule, routing.CLIENT_IP_ROUTE)
        self.assertNotIn("terminal", rule)
        self.assertEqual(rule["match"], [{"header": {"Cf-Connecting-Ip": ["*"]}}])
        hdrs = rule["handle"][0]
        self.assertEqual(hdrs["handler"], "headers")
        # set (replace), never add: the visitor's own X-Forwarded-For entries must not survive
        self.assertEqual(hdrs["request"], {"set": {"X-Forwarded-For": ["{http.request.header.Cf-Connecting-Ip}"],
                                                   "X-Real-Ip": ["{http.request.header.Cf-Connecting-Ip}"]}})
        app = [i for i, r in enumerate(routes) if r.get("match") == [{"host": ["a.poc.test"]}]]
        self.assertTrue(app and app[0] > 1)

    def test_access_log_bypasses_stdout(self):
        logs = pctl.render_caddy(self.ctx, {})["logging"]["logs"]
        self.assertEqual(logs["access"]["include"], ["http.log.access"])
        self.assertEqual(logs["access"]["writer"]["output"], "file")
        self.assertIn("http.log.access", logs["default"]["exclude"])
        self.assertEqual(logs["access"]["encoder"], {"format": "json"})          # nothing dropped unless configured

    def test_access_log_drops_configured_headers(self):
        self.ctx.p["edge_log_drop_headers"] = ["x-shop-edge-auth", "X-API-KEY", "X-Shop-Edge-Auth"]
        enc = pctl.render_caddy(self.ctx, {})["logging"]["logs"]["access"]["encoder"]
        self.assertEqual(enc["format"], "filter")
        self.assertEqual(enc["wrap"], {"format": "json"})
        self.assertEqual(enc["fields"], {"request>headers>X-Api-Key": {"filter": "delete"},          # Go canonical form,
                                         "request>headers>X-Shop-Edge-Auth": {"filter": "delete"}})  # as Caddy logs it

    def test_access_log_refuses_a_name_that_is_not_a_header(self):
        for bad in ("x shop", "x:auth", "", "-x", "a" * 65, 7):
            self.ctx.p["edge_log_drop_headers"] = [bad]
            with self.subTest(bad=bad), self.assertRaisesRegex(pctl.PctlError, "edge_log_drop_headers"):
                pctl.render_caddy(self.ctx, {})


class TestAddresses(Ctx):
    routes = {"hello/production": {"hosts": ["h"], "upstream": "hello-production-abc-web-1:8080", "release": "r1"}}

    def test_dial_by_address_on_the_app_network(self):
        self.fake_docker({"hello-production-abc-web-1": {
            "hello-production-abc_default": {"IPAddress": "172.30.9.2"},
            "paas.hello.production": {"IPAddress": "172.30.1.7"}}})
        r = pctl.with_addresses(self.ctx, self.routes)["hello/production"]
        self.assertEqual(r["upstream"], "172.30.1.7:8080")          # the network the proxy shares, not the first
        self.assertEqual(r["name"], "hello-production-abc-web-1:8080")

    def test_missing_or_stopped_container_keeps_its_name(self):
        self.fake_docker({"hello-production-abc-web-1": {"paas.hello.production": {"IPAddress": ""}}})
        self.assertEqual(pctl.with_addresses(self.ctx, self.routes)["hello/production"]["upstream"],
                         "hello-production-abc-web-1:8080")
        self.fake_docker({}, rc=1, stderr="Error: No such object: hello-production-abc-web-1")
        self.assertEqual(pctl.with_addresses(self.ctx, self.routes)["hello/production"]["upstream"],
                         "hello-production-abc-web-1:8080")

    def test_daemon_down_keeps_the_known_address_of_the_same_release_only(self):
        routing.write_live(pctl, self.ctx, {"hello/production": {"upstream": "172.30.1.7:8080", "release": "r1"}})
        self.fake_docker({}, rc=1, stderr="Cannot connect to the Docker daemon at unix:///var/run/docker.sock")
        self.assertEqual(pctl.with_addresses(self.ctx, self.routes)["hello/production"]["upstream"], "172.30.1.7:8080")
        other = {"hello/production": dict(self.routes["hello/production"], release="r2")}
        self.assertEqual(pctl.with_addresses(self.ctx, other)["hello/production"]["upstream"],
                         "hello-production-abc-web-1:8080")

    def test_public_address_is_never_used(self):
        self.fake_docker({"hello-production-abc-web-1": {"paas.hello.production": {"IPAddress": "8.8.8.8"}}})
        self.assertEqual(pctl.with_addresses(self.ctx, self.routes)["hello/production"]["upstream"],
                         "hello-production-abc-web-1:8080")

    def test_refresh_follows_the_served_release_only(self):
        d = self.ctx.state / "caddy" / "live"
        r1, r2 = "1" * 64, "2" * 64
        for rid in (r1, r2):
            rd = self.ctx.release_dir("hello", "production", rid)
            rd.mkdir(parents=True)
            (rd / "spec.json").write_text(json.dumps({"project": f"hello-production-{rid[:12]}",
                                                       "meta": {"route_service": "web", "port": 8080}}))
        routing.write_live(pctl, self.ctx, {"hello/production": {"upstream": "172.30.1.7:8080", "release": r1}})
        n1, n2 = f"hello-production-{r1[:12]}-web-1", f"hello-production-{r2[:12]}-web-1"
        real_live = pctl.live_routing
        pctl.live_routing = lambda ctx: True
        try:
            # Docker restarted the served container on a new address: follow it
            self.fake_docker({n1: {"paas.hello.production": {"IPAddress": "172.30.1.9"}},
                              n2: {"paas.hello.production": {"IPAddress": "172.30.1.5"}}})
            self.assertEqual(pctl.refresh_live(self.ctx), ["hello/production: upstream 172.30.1.7:8080 -> 172.30.1.9:8080"])
            self.assertEqual((d / "hello.production.up").read_text(), "172.30.1.9:8080")
            self.assertEqual((d / "hello.production.rel").read_text(), r1)      # never switches the release
            self.assertEqual(pctl.refresh_live(self.ctx), [])                    # idempotent
            # the served container lost its address (stopped): its old one must not stay routable
            self.fake_docker({n1: {"paas.hello.production": {"IPAddress": ""}}})
            self.assertEqual(len(pctl.refresh_live(self.ctx)), 1)
            self.assertEqual((d / "hello.production.up").read_text(), f"{n1}:8080")
            # a deploy switched the route while Docker was asked: the answer is the old release's, and is dropped
            self.fake_docker({n1: {"paas.hello.production": {"IPAddress": "172.30.1.9"}}})
            asked = pctl.with_addresses

            def then_switched(ctx, live):
                got = asked(ctx, live)
                routing.write_live(pctl, ctx, {"hello/production": {"upstream": "172.30.1.5:8080", "release": r2}})
                return got
            with mock.patch.object(pctl, "with_addresses", then_switched):
                self.assertEqual(pctl.refresh_live(self.ctx), [])
            self.assertEqual([(d / f"hello.production.{x}").read_text() for x in ("up", "rel")], ["172.30.1.5:8080", r2])
        finally:
            pctl.live_routing = real_live


class TestAccessLogFiles(unittest.TestCase):
    def line(self, ts, host="a.poc.test", rel="r1", status=200):
        return json.dumps({"level": "info", "ts": ts, "logger": "http.log.access.log0", "status": status,
                           "duration": 0.01, "request": {"host": host},
                           "resp_headers": {"X-Paas-Release": [rel]}}) + "\n"

    def test_incremental_rotation_and_partial_lines(self):
        with tempfile.TemporaryDirectory() as d:
            log = Path(d) / "access.log"
            log.write_text(self.line(1000) + self.line(1001) + '{"partial')
            store = {"m": {}}
            cur = intel.fold_files(store, str(log), None, 0)
            n = lambda: sum(v[0] for row in store["m"].values() for v in row.values())
            self.assertEqual(n(), 2)
            self.assertEqual(cur["off"], len(self.line(1000)) * 2)        # the partial line waits
            with open(log, "a") as f:
                f.write('": 1}\n' + self.line(1002))
            cur = intel.fold_files(store, str(log), cur, 0)
            self.assertEqual(n(), 3)
            # rotation: the old file is renamed, a new one starts; nothing lost, nothing counted twice
            with open(log, "a") as f:
                f.write(self.line(1003))
            os.rename(log, Path(d) / "access-2026-12-02T10-00-00.000.log")
            log.write_text(self.line(1004))
            cur = intel.fold_files(store, str(log), cur, 0)
            self.assertEqual(n(), 5)
            self.assertEqual(intel.fold_files(store, str(log), cur, 0), cur)
            self.assertEqual(n(), 5)

    def test_first_read_respects_the_window(self):
        with tempfile.TemporaryDirectory() as d:
            log = Path(d) / "access.log"
            log.write_text(self.line(100) + self.line(5000))
            store = {"m": {}}
            intel.fold_files(store, str(log), None, since_ts=4000)
            self.assertEqual(sum(v[0] for row in store["m"].values() for v in row.values()), 1)


if __name__ == "__main__":
    unittest.main()
