"""Direct HTTPS (pctl/ingress.py, docs/network.md): the TLS ingress, its permission routes on the front door,
the settings and the plan. The last class runs the real proxy when its binary is available
(PAAS_TEST_CADDY=/path/to/caddy, or `caddy` on PATH) and is skipped otherwise.
Run: python3 -m unittest discover -s tests/unit -v"""
import http.server
import importlib.util
import json
import os
import shutil
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import asroot  # noqa: E402
import loopport  # noqa: E402
spec = importlib.util.spec_from_file_location("pctl", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pctl)
import routing  # noqa: E402
import hostboot  # noqa: E402
import exposure  # noqa: E402
import ingress  # noqa: E402

CADDY = os.environ.get("PAAS_TEST_CADDY") or shutil.which("caddy")
ROUTE = {"hosts": ["a.example.com"], "upstream": "203.0.113.4:80", "release": "r1"}


class Ctx(unittest.TestCase):
    extra = ""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.conf = Path(self.tmp.name) / "platform.toml"
        self.conf.write_text(f'[platform]\nstate_dir = "{self.tmp.name}/state"\nrun_dir = "{self.tmp.name}/run"\n'
                             f'memory_budget = "1g"\ndomain = "example.com"\n{self.extra}')
        os.environ["PAAS_DOCKER_DAEMON_JSON"] = str(Path(self.tmp.name) / "nodaemon.json")
        self.ctx = pctl.Ctx(self.conf)
        self.real_run = pctl.run

    def tearDown(self):
        pctl.run = self.real_run
        self.tmp.cleanup()


class TestNames(unittest.TestCase):
    def test_only_exact_dns_names_may_get_a_certificate(self):
        got = ingress.cert_hosts(["B.example.com", "a.example.com", "*.example.com", "localhost", "10.0.0.1",
                                  "bad host.example.com", "a.example.com", None, "x.example.com/evil"])
        self.assertEqual(got, ["a.example.com", "b.example.com"])

    def test_permission_routes_answer_yes_for_listed_names_only(self):
        yes, no = ingress.ask_routes(["a.example.com", "*.example.com"])
        self.assertEqual(yes["match"], [{"path": [ingress.ASK_PATH], "query": {"domain": ["a.example.com"]}}])
        self.assertEqual((yes["handle"][0]["status_code"], no["handle"][0]["status_code"]), (200, 403))
        self.assertTrue(yes["terminal"] and no["terminal"])

    def test_no_names_means_every_question_is_refused(self):
        routes = ingress.ask_routes(["*.example.com"])      # an empty value list would match nothing or everything
        self.assertEqual([r["handle"][0]["status_code"] for r in routes], [403])


class TestRender(unittest.TestCase):
    def test_the_configuration_is_static_and_names_no_host(self):
        cfg = ingress.render()
        self.assertEqual(cfg, ingress.render())
        self.assertNotIn("example", json.dumps(cfg))
        self.assertEqual(cfg["admin"], {"disabled": True})
        auto = cfg["apps"]["tls"]["automation"]
        self.assertEqual(auto["on_demand"]["permission"], {"module": "http", "endpoint": "http://127.0.0.1:8080/__paas/tls-ask"})
        self.assertEqual(auto["policies"], [{"on_demand": True, "issuers": [{"module": "acme"}]}])

    def test_nothing_the_visitor_sends_is_trusted(self):
        https = ingress.render()["apps"]["http"]["servers"]["https"]
        self.assertNotIn("trusted_proxies", https)
        blocked, forward = https["routes"]
        self.assertEqual((blocked["match"], blocked["handle"][0]["status_code"]), ([{"path": [ingress.ASK_PATH]}], 404))
        headers, proxy = forward["handle"]
        self.assertTrue({"Cf-*", "True-Client-Ip", "Forwarded"} <= set(headers["request"]["delete"]))
        self.assertEqual(headers["request"]["set"], {"X-Real-Ip": ["{http.request.remote.host}"]})
        self.assertEqual(proxy["upstreams"], [{"dial": "127.0.0.1:8080"}])
        self.assertEqual(https["protocols"], ["h1", "h2"])           # no HTTP/3: only TCP ports are opened

    def test_plain_http_only_redirects(self):
        http = ingress.render()["apps"]["http"]["servers"]["http"]
        self.assertEqual(http["listen"], [":80"])
        h = http["routes"][0]["handle"][0]
        self.assertEqual((h["status_code"], h["headers"]["Location"]), (308, ["https://{http.request.host}{http.request.uri}"]))

    def test_issuer_settings(self):
        pol = lambda **kw: ingress.render(**kw)["apps"]["tls"]["automation"]["policies"][0]["issuers"]   # noqa: E731
        self.assertEqual(pol(email="ops@example.com"), [{"module": "acme", "email": "ops@example.com"}])
        self.assertEqual(pol(ca="https://acme-staging-v02.api.letsencrypt.org/directory"),
                         [{"module": "acme", "ca": "https://acme-staging-v02.api.letsencrypt.org/directory"}])
        self.assertEqual(pol(ca="internal"), [{"module": "internal"}])
        self.assertFalse(ingress.render(ca="internal")["apps"]["pki"]["certificate_authorities"]["local"]["install_trust"])
        for bad in ({"email": "not an address"}, {"email": 'a"b@example.com'}, {"ca": "http://plain.example/dir"}, {"ca": "file:///etc"}):
            with self.assertRaises(ingress.IngressError, msg=bad):
                ingress.render(**bad)

    def test_bind_addresses(self):
        srv = ingress.render(bind=["203.0.113.5", "2001:db8::1"])["apps"]["http"]["servers"]
        self.assertEqual(srv["https"]["listen"], ["203.0.113.5:443", "[2001:db8::1]:443"])
        self.assertEqual(srv["http"]["listen"], ["203.0.113.5:80", "[2001:db8::1]:80"])
        with self.assertRaises(ingress.IngressError):
            ingress.render(bind=["example.com"])

    def test_publishing_the_console_adds_one_name_and_one_route(self):
        cfg = ingress.render("ops@example.com", console_host="bridge.example.com")
        first, rest = cfg["apps"]["tls"]["automation"]["policies"]
        self.assertEqual(first, {"subjects": ["bridge.example.com"], "issuers": [{"module": "acme", "email": "ops@example.com"}]})
        self.assertTrue(rest["on_demand"])
        blocked, console, forward = cfg["apps"]["http"]["servers"]["https"]["routes"]
        self.assertEqual((console["match"], console["terminal"]), ([{"host": ["bridge.example.com"]}], True))
        strip, client, proxy = console["handle"]                    # remove what the visitor sent, then set, then pass on
        self.assertEqual(strip["request"], {"delete": list(ingress.STRIP)})
        self.assertEqual(client["request"], {"set": {"Cf-Connecting-Ip": ["{http.request.remote.host}"]}})
        self.assertEqual(proxy["upstreams"], [{"dial": "unix//run/paas-console-public/http.sock"}])
        self.assertEqual(forward, ingress.render()["apps"]["http"]["servers"]["https"]["routes"][1])
        for bad in ("*.example.com", "bridge", "Bridge.example.com/x"):
            with self.assertRaises(ingress.IngressError):
                ingress.render(console_host=bad)

    def test_publishing_the_intake_adds_one_path_of_one_name(self):
        cfg = ingress.render(intake_host="deploy.example.com")
        first, _ = cfg["apps"]["tls"]["automation"]["policies"]
        self.assertEqual(first["subjects"], ["deploy.example.com"])
        blocked, intake, forward = cfg["apps"]["http"]["servers"]["https"]["routes"]
        self.assertEqual((intake["match"], intake["terminal"]), ([{"host": ["deploy.example.com"], "path": ["/_paas/*"]}], True))
        strip, client, proxy = intake["handle"]
        self.assertEqual(strip["request"], {"delete": list(ingress.STRIP)})
        self.assertEqual(client["request"], {"set": {"Cf-Connecting-Ip": ["{http.request.remote.host}"]}})
        self.assertEqual(proxy["upstreams"], [{"dial": "unix//run/paas-intake/http.sock"}])
        self.assertEqual(forward, ingress.render()["apps"]["http"]["servers"]["https"]["routes"][1])   # the rest of that name: apps
        both = ingress.render(console_host="bridge.example.com", intake_host="bridge.example.com")
        self.assertEqual(both["apps"]["tls"]["automation"]["policies"][0]["subjects"], ["bridge.example.com"])
        routes = both["apps"]["http"]["servers"]["https"]["routes"]
        self.assertEqual([r.get("match") for r in routes[1:3]],                 # the path first, then the console
                         [[{"host": ["bridge.example.com"], "path": ["/_paas/*"]}], [{"host": ["bridge.example.com"]}]])
        with self.assertRaises(ingress.IngressError):
            ingress.render(intake_host="*.example.com")

    def test_the_intake_name_is_read_back_without_root(self):
        with tempfile.TemporaryDirectory() as d:
            conf = Path(d, "caddy.json")
            conf.write_text(json.dumps(ingress.render(console_host="bridge.example.com", intake_host="deploy.example.com")))
            self.assertEqual(ingress.intake_host({"direct_https_intake": True, "intake_audience": "https://ci.example.com"}, conf),
                             "ci.example.com")
            self.assertIsNone(ingress.intake_host({"intake_audience": "https://ci.example.com"}, conf))
            if os.geteuid() != 0:
                self.assertEqual(ingress.intake_host({"direct_https_intake": True}, conf), "deploy.example.com")

    def test_the_real_proxy_accepts_the_configuration(self):
        if not CADDY:
            self.skipTest("no caddy binary")
        with tempfile.TemporaryDirectory() as d:
            for name, cfg in (("acme", ingress.render("ops@example.com", store=d)), ("internal", ingress.render(ca="internal", store=d)),
                              ("console", ingress.render(console_host="bridge.example.com", store=d)),
                              ("intake", ingress.render(console_host="bridge.example.com", intake_host="deploy.example.com", store=d)),
                              ("bind", ingress.render(bind=["127.0.0.1", "::1"], store=d))):
                Path(d, "c.json").write_text(json.dumps(cfg))
                r = subprocess.run([CADDY, "validate", "--config", f"{d}/c.json"], capture_output=True, text=True,
                                   env={**os.environ, "HOME": d, "XDG_DATA_HOME": d, "XDG_CONFIG_HOME": d})
                self.assertEqual(r.returncode, 0, f"{name}: {r.stderr[-400:]}")


class TestSettings(unittest.TestCase):
    TEXT = '# my server\n[platform]\ndomain = "example.com"   # zone\nallowed_public_ports = [22]\n\n[policy]\nmax_memory = "2g"\n'

    def test_switching_on_adds_one_line_and_keeps_everything_else(self):
        out, changed = ingress.edit_conf(self.TEXT, True)
        self.assertEqual(changed, ["direct_https"])
        self.assertEqual(out.replace("direct_https = true\n", ""), self.TEXT)
        self.assertTrue(tomllib.loads(out)["platform"]["direct_https"])
        self.assertLess(out.index("direct_https"), out.index("[policy]"))
        self.assertEqual(ingress.edit_conf(out, True), (out, []))

    def test_email_and_ca_are_written_as_strings(self):
        out, changed = ingress.edit_conf(self.TEXT, True, "ops@example.com", "internal")
        plat = tomllib.loads(out)["platform"]
        self.assertEqual((changed, plat["acme_email"], plat["acme_ca"]), (["direct_https", "acme_email", "acme_ca"], "ops@example.com", "internal"))
        again, changed = ingress.edit_conf(out, True, "new@example.com")
        self.assertEqual((changed, tomllib.loads(again)["platform"]["acme_email"]), (["acme_email"], "new@example.com"))

    def test_switching_off_keeps_the_acme_settings(self):
        on, _ = ingress.edit_conf(self.TEXT, True, "ops@example.com")
        off, changed = ingress.edit_conf(on, False)
        plat = tomllib.loads(off)["platform"]
        self.assertEqual((changed, plat["direct_https"], plat["acme_email"]), (["direct_https"], False, "ops@example.com"))

    def test_the_intake_switch_and_its_address(self):
        out, changed = ingress.edit_conf(self.TEXT, True, intake=True, audience="https://deploy.example.com")
        plat = tomllib.loads(out)["platform"]
        self.assertEqual(changed, ["direct_https", "direct_https_intake", "intake_audience"])
        self.assertEqual((plat["direct_https_intake"], plat["intake_audience"]), (True, "https://deploy.example.com"))

    def test_the_console_switch_is_its_own_key(self):
        out, changed = ingress.edit_conf(self.TEXT, True, console=True)
        self.assertEqual((changed, tomllib.loads(out)["platform"]["direct_https_console"]), (["direct_https", "direct_https_console"], True))
        self.assertEqual(ingress.edit_conf(out, True), (out, []))                      # not named: left as it is
        back, changed = ingress.edit_conf(out, True, console=False)
        self.assertEqual((changed, tomllib.loads(back)["platform"]["direct_https_console"]), (["direct_https_console"], False))

    def test_what_cannot_be_edited_safely_is_refused(self):
        for text, kw in ((self.TEXT, {"email": "nope"}), ("[policy]\nmax_memory = \"2g\"\n", {}), ("[platform\n", {}),
                         ('[platform]\ndomain = "x.example.com"\n[platform.extra]\ndirect_https = false\n', {"email": 'x"y@example.com'})):
            with self.assertRaises(ingress.IngressError, msg=text):
                ingress.edit_conf(text, True, **kw)


class TestFrontDoor(Ctx):
    extra = "direct_https = true\n"

    def test_permission_routes_come_before_every_host_route(self):
        routes = pctl.render_caddy(self.ctx, {"a/production": ROUTE, "w/production": {**ROUTE, "hosts": ["*.wild.example.com"]}})
        edge = routes["apps"]["http"]["servers"]["edge"]["routes"]
        self.assertEqual(edge[0]["match"], [{"path": ["/__paas/health"]}])
        self.assertEqual(edge[1]["match"], [{"path": [ingress.ASK_PATH], "query": {"domain": ["a.example.com"]}}])
        self.assertEqual(edge[2]["match"], [{"path": [ingress.ASK_PATH]}])
        self.assertEqual(edge[3], routing.CLIENT_IP_ROUTE)          # the tunnel's header still works beside the ingress

    def test_the_status_page_gets_a_certificate_only_when_it_exists(self):
        names = lambda: pctl.render_caddy(self.ctx, {})["apps"]["http"]["servers"]["edge"]["routes"][1]["match"][0].get("query")   # noqa: E731
        self.assertIsNone(names())
        www = self.ctx.state / "www"
        www.mkdir(parents=True)
        (www / "index.html").write_text("ok")
        self.assertEqual(names(), {"domain": ["ops.example.com"]})

    def test_the_audit_knows_both_ports_are_open_on_purpose(self):
        self.assertTrue({("tcp", 80), ("tcp", 443)} <= pctl.managed_public(self.ctx))
        find = lambda port: exposure.socket_finding("tcp", f"0.0.0.0:{port}", allowed={22}, managed=pctl.managed_public(self.ctx),   # noqa: E731
                                                private=set(), firewalled=False, fw_known=True)
        self.assertIsNone(find(443))
        self.assertEqual(find(8443)["severity"], "high")


class TestTunnelOnly(Ctx):
    def test_without_direct_https_nothing_changes(self):
        edge = pctl.render_caddy(self.ctx, {"a/production": ROUTE})["apps"]["http"]["servers"]["edge"]["routes"]
        self.assertNotIn(ingress.ASK_PATH, json.dumps(edge))
        self.assertEqual(pctl.managed_public(self.ctx) & {("tcp", 80), ("tcp", 443)}, set())
        self.assertEqual(exposure.socket_finding("tcp", "0.0.0.0:443", allowed={22}, managed=pctl.managed_public(self.ctx), private=set(),
                                             firewalled=False, fw_known=True)["severity"], "high")


class TestPlan(Ctx):
    SS_FREE = 'LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))\nLISTEN 0 128 127.0.0.1:443 0.0.0.0:* users:(("x",pid=2,fd=3))\n'
    SS_NGINX = SS_FREE + 'LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:(("nginx",pid=9,fd=6))\n'
    SS_OURS = SS_FREE + ('LISTEN 0 4096 *:443 *:* users:(("caddy",pid=7,fd=8))\n'
                         'LISTEN 0 4096 *:80 *:* users:(("caddy",pid=7,fd=9))\n')
    UFW = "Status: active\n\nTo Action From\n-- ------ ----\n22/tcp ALLOW Anywhere\n"

    def fake(self, ss, ufw=UFW, units=None):
        units = units or {}

        def run(cmd, check=True, timeout=None, **kw):
            out = {"ss": ss, "ufw": ufw}.get(cmd[0], "")
            if cmd[:2] == ["systemctl", "is-active"]:
                out = units.get(cmd[2], "inactive") + "\n"
            return subprocess.CompletedProcess(cmd, 0, out, "")
        pctl.run = run

    def steps(self):
        p = ingress.plan(pctl, self.ctx, Path(self.tmp.name) / "ingress.json")
        return p, {s["id"]: s["done"] for s in p["steps"]}

    def test_a_fresh_server_shows_what_is_missing(self):
        self.fake(self.SS_FREE)
        p, done = self.steps()
        self.assertEqual(done, {"ports": True, "conf": False, "firewall": False, "service": False})
        self.assertFalse(p["ready"] or p["blocked"])
        self.assertIn("sudo pctl ingress --apply", ingress.human(p))
        self.assertIn("no CDN", ingress.human(p))

    def test_a_firewall_this_process_cannot_read_is_unknown_then_taken_from_a_root_run(self):
        # the sandboxed console broker: `ufw status` prints nothing without CAP_NET_ADMIN
        self.ctx.p["direct_https"] = True
        cfg = Path(self.tmp.name) / "ingress.json"
        cfg.write_text(ingress.render_for(pctl, self.ctx.p))
        self.fake(self.SS_OURS, "", {ingress.UNIT: "active"})
        p, done = self.steps()
        self.assertIsNone(done["firewall"])                       # never "no firewall"
        self.assertFalse(p["ready"])
        self.assertIn("[?] The firewall", ingress.human(p))
        self.fake(self.SS_OURS, self.UFW + "80/tcp ALLOW Anywhere\n443/tcp ALLOW Anywhere\n", {ingress.UNIT: "active"})
        self.assertTrue(self.steps()[0]["ready"])                 # a root run records what it saw
        self.fake(self.SS_OURS, "", {ingress.UNIT: "active"})
        p, done = self.steps()
        self.assertTrue(done["firewall"] and p["ready"])
        self.assertIn("recorded", p["facts"]["ufw"])
        cache = self.ctx.state / ingress.UFW_CACHE
        old = json.loads(cache.read_text()); old["ts"] -= ingress.UFW_CACHE_AGE + 1; cache.write_text(json.dumps(old))
        self.assertIsNone(self.steps()[1]["firewall"])            # an old record is not a fact any more

    def test_another_web_server_on_the_ports_blocks(self):
        self.fake(self.SS_NGINX)
        p, done = self.steps()
        self.assertTrue(p["blocked"] and not done["ports"])
        self.assertIn("443 is held by nginx", p["steps"][0]["detail"])
        with self.assertRaises(ingress.IngressError) as e:
            ingress.apply(pctl, self.ctx, self.conf, "test")
        self.assertIn("443 is held by nginx", str(e.exception))
        self.assertNotIn("direct_https", self.conf.read_text())     # refused before anything was changed

    def test_everything_in_place(self):
        self.ctx.p["direct_https"] = True
        cfg = Path(self.tmp.name) / "ingress.json"
        cfg.write_text(ingress.render_for(pctl, self.ctx.p))
        self.fake(self.SS_OURS, self.UFW + "80/tcp ALLOW Anywhere\n443/tcp ALLOW Anywhere\n", {ingress.UNIT: "active"})
        p, done = self.steps()
        self.assertTrue(p["ready"], p["steps"])
        self.assertIn("pctl ingress --check", ingress.human(p))
        cfg.write_text("{}")                                          # a setting changed since the service started
        self.assertFalse(self.steps()[1]["service"])

    def test_without_ufw_the_provider_firewall_is_named(self):
        self.fake(self.SS_FREE, ufw="Status: inactive\n")
        p, done = self.steps()
        self.assertTrue(done["firewall"])
        self.assertIn("provider's firewall", p["steps"][2]["detail"])


class TestApply(Ctx):
    """Switching on and off against a recorded host: what is run, in which order, and that a second run does nothing."""

    def setUp(self):
        super().setUp()
        self.cfg = Path(self.tmp.name) / "ingress" / "caddy.json"
        self.host = {"ufw": {22}, "unit": "inactive", "enabled": False}
        self.ran, self.pushed = [], []
        self.saved = (pctl.apply_routes, pctl.ingress_binary)
        self.answers = mock.patch.object(ingress, "answers", return_value=True).start()
        self.addCleanup(mock.patch.stopall)
        pctl.apply_routes = lambda ctx, routes: self.pushed.append(bool(ctx.p.get("direct_https")))
        pctl.ingress_binary = lambda ctx: {"binary": "/proxy"}

        def run(cmd, check=True, timeout=None, **kw):
            out = ""
            if cmd[0] == "ss":
                out = TestPlan.SS_OURS if self.host["unit"] == "active" else TestPlan.SS_FREE
            elif cmd[:2] == ["ufw", "status"]:
                out = "Status: active\n" + "".join(f"{p}/tcp ALLOW Anywhere\n" for p in sorted(self.host["ufw"]))
            elif cmd[:2] == ["systemctl", "is-active"]:
                out = self.host["unit"] if cmd[2] == ingress.UNIT else "inactive"
            elif cmd[:2] == ["systemctl", "is-enabled"]:
                out = "enabled" if self.host["enabled"] else "disabled"
            else:
                self.ran.append(" ".join(cmd))
                if cmd[:2] == ["ufw", "allow"]:
                    self.host["ufw"].add(int(cmd[2].split("/")[0]))
                elif cmd[:3] == ["ufw", "delete", "allow"]:
                    self.host["ufw"].discard(int(cmd[3].split("/")[0]))
                elif cmd[:2] == ["systemctl", "restart"]:
                    self.host["unit"] = "active"
                elif cmd[:2] == ["systemctl", "enable"]:
                    self.host["enabled"] = True
                elif cmd[:2] == ["systemctl", "disable"]:
                    self.host.update(unit="inactive", enabled=False)
            return subprocess.CompletedProcess(cmd, 0, out, "")
        pctl.run = run

    def tearDown(self):
        pctl.apply_routes, pctl.ingress_binary = self.saved
        super().tearDown()

    def test_on_then_again_then_off(self):
        r = ingress.apply(pctl, self.ctx, self.conf, "tester", "ops@example.com", conf_path=self.cfg)
        self.assertTrue(r["ready"], r["steps"])
        self.assertEqual(r["applied"], ["conf", "config", "ufw 80/tcp", "ufw 443/tcp", "service"])
        plat = tomllib.loads(self.conf.read_text())["platform"]
        self.assertEqual((plat["direct_https"], plat["acme_email"], plat["domain"]), (True, "ops@example.com", "example.com"))
        self.assertEqual(json.loads(self.cfg.read_text()), ingress.render("ops@example.com"))
        self.assertEqual(self.pushed, [True])                        # the front door learned the question first
        self.assertEqual(self.ran, [f"/proxy validate --config {self.cfg}", f"ufw allow 80/tcp comment {ingress.UFW_COMMENT}",
                                    f"ufw allow 443/tcp comment {ingress.UFW_COMMENT}", f"systemctl enable {ingress.UNIT}",
                                    f"systemctl restart {ingress.UNIT}"])
        self.ran.clear()
        again = ingress.apply(pctl, self.ctx, self.conf, "tester", conf_path=self.cfg)
        self.assertEqual((again["applied"], [c for c in self.ran if "restart" in c or "ufw" in c]), ([], []))
        self.ran.clear()
        gone = ingress.off(pctl, self.ctx, self.conf, "tester")
        self.assertEqual(gone["applied"], ["service", "ufw 80/tcp", "ufw 443/tcp", "conf"])
        self.assertEqual(self.host, {"ufw": {22}, "unit": "inactive", "enabled": False})
        self.assertFalse(tomllib.loads(self.conf.read_text())["platform"]["direct_https"])
        self.assertEqual(self.pushed[-1], False)                     # and forgot it again
        events = [e for e in pctl.read_events(self.ctx, 50) if e.get("event") == "ingress.direct"]
        self.assertEqual([(e["state"], e["by"]) for e in events], [("on", "tester"), ("on", "tester"), ("off", "tester")])

    def test_a_proxy_that_ended_at_once_is_not_called_on(self):
        """Found on a bare server in the 0.26 lab: systemd said "active" for the moment the process lived, all four lines had
        their mark, and nothing listened."""
        self.answers.return_value = False
        with self.assertRaises(ingress.IngressError) as e:
            ingress.apply(pctl, self.ctx, self.conf, "tester", conf_path=self.cfg)
        self.assertIn("does not take connections on port 443", str(e.exception))
        self.assertEqual([x for x in pctl.read_events(self.ctx, 50) if x.get("event") == "ingress.direct"], [])

    def test_answers_waits_for_the_listener(self):
        mock.patch.stopall()
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
            self.assertFalse(ingress.answers(None, 0.3, port))
            threading.Timer(0.3, s.listen).start()
            self.assertTrue(ingress.answers(["127.0.0.1"], 5, port))

    def test_a_changed_setting_restarts_the_service(self):
        ingress.apply(pctl, self.ctx, self.conf, "tester", conf_path=self.cfg)
        self.ran.clear()
        r = ingress.apply(pctl, self.ctx, self.conf, "tester", ca="internal", conf_path=self.cfg)
        self.assertEqual(r["applied"], ["conf", "config", "service"])
        self.assertIn(f"systemctl restart {ingress.UNIT}", self.ran)

    @asroot.needed("the web sign-in settings are root's")
    def test_bridge_is_published_only_with_web_sign_in_ready(self):
        import weblogin
        state, dropin = Path(self.tmp.name) / "weblogin.json", Path(self.tmp.name) / "unit.d" / "console.conf"
        saved, weblogin.STATE = weblogin.STATE, state
        import users
        self.addCleanup(setattr, users, "STATE", users.STATE)
        users.STATE = Path(self.tmp.name) / "users.json"
        try:
            with self.assertRaises(ingress.IngressError) as e:
                ingress.apply(pctl, self.ctx, self.conf, "tester", console=True, conf_path=self.cfg, dropin=dropin)
            self.assertIn("pctl access web setup", str(e.exception))
            self.assertNotIn("direct_https", self.conf.read_text())
            state.write_text(json.dumps({"host": "bridge.example.com", "enabled": True, "password": {"scrypt": "fixture"}, "totp": {"secret": "JBSWY3DPEHPK3PXP"}}))
            r = ingress.apply(pctl, self.ctx, self.conf, "tester", console=True, conf_path=self.cfg, dropin=dropin)
            self.assertEqual(r["facts"]["console"], "bridge.example.com")
            self.assertIn("console access", r["applied"])
            self.assertIn("SupplementaryGroups=paas-tunnel", dropin.read_text())
            self.assertIn("systemctl daemon-reload", self.ran)
            self.assertIn('"subjects":["bridge.example.com"]', self.cfg.read_text().replace(" ", ""))
            self.assertIn("https://bridge.example.com", ingress.human(r))
            self.ran.clear()
            same = ingress.apply(pctl, self.ctx, self.conf, "tester", conf_path=self.cfg, dropin=dropin)
            self.assertEqual((same["applied"], same["facts"]["console"]), ([], "bridge.example.com"))
            off = ingress.apply(pctl, self.ctx, self.conf, "tester", console=False, conf_path=self.cfg, dropin=dropin)
            self.assertEqual(off["applied"], ["conf", "console access", "config", "service"])
            self.assertFalse(dropin.exists())
            self.assertNotIn("bridge.example.com", self.cfg.read_text())
            # the owner switched web sign-in off while Bridge was published: it is no longer served here either
            ingress.apply(pctl, self.ctx, self.conf, "tester", console=True, conf_path=self.cfg, dropin=dropin)
            state.write_text(json.dumps({"host": "bridge.example.com", "enabled": False, "password": {"scrypt": "fixture"}, "totp": {"secret": "JBSWY3DPEHPK3PXP"}}))
            gone = ingress.apply(pctl, self.ctx, self.conf, "tester", conf_path=self.cfg, dropin=dropin)
            self.assertEqual((gone["facts"]["console"], dropin.exists()), (None, False))
        finally:
            weblogin.STATE = saved

    def test_ci_delivery_is_published_on_request_with_its_own_name(self):
        dropin = Path(self.tmp.name) / "unit.d" / "console.conf"
        with self.assertRaises(ingress.IngressError) as e:                     # no name to deliver to yet
            ingress.apply(pctl, self.ctx, self.conf, "tester", intake=True, conf_path=self.cfg, dropin=dropin)
        self.assertIn("--intake-host", str(e.exception))
        with self.assertRaises(ingress.IngressError):
            ingress.apply(pctl, self.ctx, self.conf, "tester", intake=True, intake_name="not a name", conf_path=self.cfg, dropin=dropin)
        self.assertNotIn("direct_https", self.conf.read_text())
        r = ingress.apply(pctl, self.ctx, self.conf, "tester", intake=True, intake_name="Deploy.Example.com",
                          conf_path=self.cfg, dropin=dropin)
        self.assertEqual((r["facts"]["intake"], r["facts"]["console"]), ("deploy.example.com", None))
        self.assertEqual(tomllib.loads(self.conf.read_text())["platform"]["intake_audience"], "https://deploy.example.com")
        self.assertIn("SupplementaryGroups=paas-tunnel", dropin.read_text())
        self.assertIn("https://deploy.example.com/_paas/v1", ingress.human(r))
        self.ran.clear()
        same = ingress.apply(pctl, self.ctx, self.conf, "tester", intake=True, conf_path=self.cfg, dropin=dropin)
        self.assertEqual(same["applied"], [])                                   # the address it has is kept
        off = ingress.apply(pctl, self.ctx, self.conf, "tester", intake=False, conf_path=self.cfg, dropin=dropin)
        self.assertEqual(off["applied"], ["conf", "console access", "config", "service"])
        self.assertEqual((off["facts"]["intake"], dropin.exists()), (None, False))
        self.assertNotIn("/_paas/", self.cfg.read_text())

    def test_a_bad_address_changes_nothing(self):
        before = self.conf.read_text()
        with self.assertRaises(ingress.IngressError):
            ingress.apply(pctl, self.ctx, self.conf, "tester", "not-an-address", conf_path=self.cfg)
        self.assertEqual((self.conf.read_text(), self.cfg.exists(), self.ran), (before, False, []))


class TestHostFiles(unittest.TestCase):
    def test_the_binary_comes_from_the_pinned_proxy_image(self):
        image = hostboot.proxy_image(pctl, (ROOT / "edge" / "compose.yaml").read_text())
        self.assertRegex(image, r"^docker\.io/library/caddy:\S+@sha256:[0-9a-f]{64}$")
        with self.assertRaises(pctl.PctlError):
            hostboot.proxy_image(pctl, "services:\n  caddy:\n    image: caddy:latest\n")

    def test_the_service_has_one_privilege(self):
        unit = (ROOT / "host" / "systemd" / "paas-ingress.service").read_text()
        for line in ("DynamicUser=yes", "CapabilityBoundingSet=CAP_NET_BIND_SERVICE", "AmbientCapabilities=CAP_NET_BIND_SERVICE",
                     "NoNewPrivileges=yes", "ProtectSystem=strict", "StateDirectory=paas-ingress",
                     f"LoadCredential=config:{ingress.CONF}", f"ConditionPathExists={ingress.CONF}",
                     f"ExecStart={ingress.BIN} run --config %d/config", "ExecStartPre=+/usr/local/sbin/pctl edge ingress-binary"):
            self.assertIn(line + "\n", unit, line)
        self.assertNotIn("docker", unit.split("[Service]")[1].lower().replace("dockerd", ""))
        self.assertEqual(ingress.STORE, "/var/lib/paas-ingress")

    def test_listeners_and_firewall_parsing(self):
        self.assertEqual(ingress.listeners(TestPlan.SS_OURS), [{"port": 443, "addr": "*", "proc": "caddy"}, {"port": 80, "addr": "*", "proc": "caddy"}])
        wg = ingress.listeners('LISTEN 0 5 10.8.0.1%wg-paas:443 0.0.0.0:* users:(("python3",pid=3,fd=4))\n')
        self.assertEqual(wg, [{"port": 443, "addr": "10.8.0.1", "proc": "python3"}])
        # Bridge's WireGuard listener is in the way of "every address", not of the public address alone
        self.assertEqual(ingress.in_the_way(wg, [], "inactive"), wg)
        self.assertEqual(ingress.in_the_way(wg, ["203.0.113.5"], "inactive"), [])
        self.assertEqual(ingress.in_the_way(wg, ["10.8.0.1"], "inactive"), wg)
        ours = ingress.listeners(TestPlan.SS_OURS)
        self.assertEqual((ingress.in_the_way(ours, [], "active"), len(ingress.in_the_way(ours, ["203.0.113.5"], "inactive"))), ([], 2))
        self.assertEqual(ingress.ufw_facts("Status: active\n443/tcp ALLOW Anywhere\n80 ALLOW Anywhere\n8443/tcp ALLOW Anywhere\n"),
                         {"active": True, "open": [80, 443]})
        self.assertEqual(ingress.local_addresses('[{"addr_info":[{"local":"127.0.0.1","scope":"host"},{"local":"203.0.113.5","scope":"global"}]}]'),
                         {"203.0.113.5"})
        self.assertEqual(ingress.local_addresses("not json"), set())


class _Echo(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps(dict(self.headers.items())).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class _UnixEcho(http.server.BaseHTTPRequestHandler):
    via = "console"

    def do_GET(self):
        body = json.dumps({**dict(self.headers.items()), "via": self.via, "path": self.path}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def address_string(self):
        return "unix"

    def log_message(self, *a):
        pass


@unittest.skipUnless(CADDY, "needs the proxy binary: PAAS_TEST_CADDY=/path/to/caddy")
class TestRealProxies(Ctx):
    """visitor -> ingress (TLS, real render()) -> front door (the routes render_caddy produces) -> an app."""
    extra = "direct_https = true\n"

    def setUp(self):
        super().setUp()
        d = self.tmp.name
        self.app = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Echo)
        threading.Thread(target=self.app.serve_forever, daemon=True).start()
        up = f"127.0.0.1:{self.app.server_address[1]}"
        edge = pctl.render_caddy(self.ctx, {"a/production": {**ROUTE, "upstream": up},
                                            "w/production": {**ROUTE, "hosts": ["*.wild.example.com"], "upstream": up}})
        self.http, self.https = loopport.kept(self.addCleanup), loopport.kept(self.addCleanup)
        # the front door as on a server: the proxy's unix socket, with the rendered server settings, behind a
        # byte relay on a loopback port (systemd-socket-proxyd there, _relay here)
        self.sock = f"{d}/http.sock"
        srv = {**edge["apps"]["http"]["servers"]["edge"], "listen": [f"unix/{self.sock}|0220"]}
        srv.pop("logs")
        inner = {"admin": {"disabled": True}, "apps": {"http": {"servers": {"edge": srv}}}}
        self.relay = socket.socket()
        self.relay.bind(("127.0.0.1", 0))
        self.relay.listen(64)
        self.front = self.relay.getsockname()[1]
        threading.Thread(target=self._relay, daemon=True).start()
        self.console_sock = f"{d}/console.sock"          # stands in for the console's internet-facing listener
        self.console = socketserver.ThreadingUnixStreamServer(self.console_sock, _UnixEcho)
        threading.Thread(target=self.console.serve_forever, daemon=True).start()
        self.intake_sock = f"{d}/intake.sock"            # stands in for the image intake's socket
        self.intake = socketserver.ThreadingUnixStreamServer(self.intake_sock, type("_Intake", (_UnixEcho,), {"via": "intake"}))
        threading.Thread(target=self.intake.serve_forever, daemon=True).start()
        outer = ingress.render(ca="internal", bind=["127.0.0.1"], console_host="bridge.example.com",
                               intake_host="deploy.example.com", intake_sock=self.intake_sock,
                               front=f"127.0.0.1:{self.front}", http_port=self.http, https_port=self.https,
                               store=f"{d}/store", console_sock=self.console_sock)
        env = {**{k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy")}, "HOME": d, "XDG_DATA_HOME": f"{d}/xdg", "XDG_CONFIG_HOME": f"{d}/xdg"}
        self.procs = []
        for name, cfg in (("inner", inner), ("outer", outer)):
            Path(d, f"{name}.json").write_text(json.dumps(cfg))
            with open(f"{d}/{name}.log", "wb") as log:
                self.procs.append(subprocess.Popen([CADDY, "run", "--config", f"{d}/{name}.json"], env=env, stdout=log, stderr=log))
        end = time.monotonic() + 60
        for ready in (lambda: os.path.exists(self.sock), lambda: self._open(self.http), lambda: self._open(self.https)):
            while not ready():
                if time.monotonic() > end or any(p.poll() is not None for p in self.procs):
                    said = {n: Path(d, f"{n}.log").read_text(errors="replace")[-600:] for n in ("inner", "outer")}
                    self.fail(f"a proxy did not start: {said}")
                time.sleep(0.05)

    @staticmethod
    def _open(port: int) -> bool:
        with socket.socket() as s:
            return s.connect_ex(("127.0.0.1", port)) == 0

    def _relay(self):
        def pump(a, b):
            try:
                while chunk := a.recv(65536):
                    b.sendall(chunk)
            except OSError:
                pass
            finally:
                for s in (a, b):
                    try:
                        s.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                    s.close()
        while True:
            try:
                client, _ = self.relay.accept()
            except OSError:
                return
            unix = socket.socket(socket.AF_UNIX)
            try:
                unix.connect(self.sock)
            except OSError:
                client.close()
                continue
            threading.Thread(target=pump, args=(client, unix), daemon=True).start()
            threading.Thread(target=pump, args=(unix, client), daemon=True).start()

    def tearDown(self):
        for p in self.procs:
            p.terminate()
        for p in self.procs:
            p.wait(10)
        self.relay.close()
        for srv in (self.console, self.intake):
            srv.shutdown()
            srv.server_close()
        self.app.shutdown()
        self.app.server_close()
        super().tearDown()

    def get(self, host, path="/", headers=None, port=None, tls=True):
        raw = socket.create_connection(("127.0.0.1", port or (self.https if tls else self.http)), timeout=20)
        if tls:
            c = ssl.create_default_context()
            c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
            raw = c.wrap_socket(raw, server_hostname=host)
        with raw:
            raw.sendall((f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n" +
                         "".join(f"{k}: {v}\r\n" for k, v in (headers or {}).items()) + "\r\n").encode())
            data = b""
            while chunk := raw.recv(65536):
                data += chunk
        head, _, body = data.decode(errors="replace").partition("\r\n\r\n")
        return int(head.split()[1]), head, body

    def test_a_routed_name_is_served_and_the_app_sees_the_real_visitor(self):
        status, _, body = self.get("a.example.com", headers={
            "Cf-Connecting-Ip": "198.51.100.66", "X-Forwarded-For": "198.51.100.77", "X-Real-Ip": "198.51.100.88",
            "True-Client-Ip": "198.51.100.99", "Forwarded": "for=198.51.100.11", "Cf-Ray": "abc", "X-Forwarded-Proto": "http"})
        self.assertEqual(status, 200)
        seen = {k.lower(): v for k, v in json.loads(body).items()}
        self.assertEqual((seen["x-forwarded-for"], seen["x-real-ip"], seen["x-forwarded-proto"]), ("127.0.0.1", "127.0.0.1", "https"))
        self.assertEqual([h for h in ("cf-connecting-ip", "cf-ray", "true-client-ip", "forwarded") if h in seen], [])
        self.assertNotIn("198.51.100", body)

    def test_bridge_gets_its_certificate_and_the_real_visitor_address(self):
        ask = self.get("127.0.0.1", f"{ingress.ASK_PATH}?domain=bridge.example.com", port=self.front, tls=False)[0]
        self.assertEqual(ask, 403)                                  # not an app route: the ingress knows this name itself
        for _ in range(100):                                        # its certificate is ordered at start, not at the first visit
            try:
                status, _, body = self.get("bridge.example.com", "/api/session", headers={
                    "Cf-Connecting-Ip": "198.51.100.66", "Cf-Access-Jwt-Assertion": "forged", "X-Forwarded-For": "198.51.100.77"})
                break
            except (ssl.SSLError, OSError):
                time.sleep(0.1)
        else:
            self.fail("no certificate for the console host")
        seen = {k.lower(): v for k, v in json.loads(body).items()}
        self.assertEqual((status, seen["via"], seen["cf-connecting-ip"]), (200, "console", "127.0.0.1"))
        self.assertNotIn("cf-access-jwt-assertion", seen)
        self.assertNotIn("198.51.100.66", body)
        app = json.loads(self.get("a.example.com")[2])              # apps are still served by the front door
        self.assertNotIn("via", app)

    def test_ci_reaches_the_intake_and_only_under_its_path(self):
        for _ in range(100):                                        # its certificate is ordered at start as well
            try:
                status, _, body = self.get("deploy.example.com", "/_paas/v1/health", headers={"Cf-Connecting-Ip": "198.51.100.66"})
                break
            except (ssl.SSLError, OSError):
                time.sleep(0.1)
        else:
            self.fail("no certificate for the intake host")
        seen = {k.lower(): v for k, v in json.loads(body).items()}
        self.assertEqual((status, seen["via"], seen["path"], seen["cf-connecting-ip"]), (200, "intake", "/_paas/v1/health", "127.0.0.1"))
        status, _, body = self.get("deploy.example.com", "/")       # anything else under that name is the front door's
        self.assertNotIn('"via"', body)
        self.assertNotIn('"intake"', self.get("bridge.example.com", "/_paas/v1/health")[2])   # the path is not on other names

    def test_names_that_are_not_routed_exactly_get_no_certificate(self):
        for host in ("evil.example.net", "x.wild.example.com"):
            with self.assertRaises((ssl.SSLError, OSError), msg=host):
                self.get(host)

    def test_the_permission_endpoint_is_closed_from_outside_and_open_inside(self):
        self.assertEqual(self.get("a.example.com", f"{ingress.ASK_PATH}?domain=a.example.com")[0], 404)
        ask = lambda name: self.get("127.0.0.1", f"{ingress.ASK_PATH}?domain={name}", port=self.front, tls=False)[0]   # noqa: E731
        self.assertEqual((ask("a.example.com"), ask("evil.example.net"), ask("x.wild.example.com")), (200, 403, 403))

    def test_plain_http_redirects_to_https(self):
        status, head, _ = self.get("a.example.com", "/p?q=1", tls=False)
        self.assertEqual(status, 308)
        self.assertIn("Location: https://a.example.com/p?q=1", head)

    def test_check_orders_and_verifies_the_certificate(self):
        self.get("a.example.com")                                   # the first handshake creates the proxy's CA
        root = Path(self.tmp.name, "store", "pki", "authorities", "local", "root.crt")
        trust = ssl.create_default_context(cafile=str(root))
        ok = ingress.check_host("a.example.com", {"127.0.0.1"}, port=self.https, timeout=20, context=trust)
        self.assertTrue(ok["tls"], ok)
        bad = ingress.check_host("evil.example.net", set(), port=self.https, timeout=1, context=trust)
        self.assertFalse(bad["tls"])
        self.assertIn("no valid certificate", bad["detail"])

    def test_the_proxys_own_ca_is_trusted_where_it_is_the_one_configured(self):
        """`pctl ingress --check` on a private network said "NO" about every name after a minute and a half each."""
        self.get("a.example.com")
        real = ingress.check_host
        facts = {"service": "active", "hosts": ["a.example.com"], "skipped": [], "ca": "internal"}
        with mock.patch.object(ingress, "STORE", str(Path(self.tmp.name, "store"))), \
                mock.patch.object(ingress, "facts", lambda p, ctx: facts), \
                mock.patch.object(pctl, "run", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, "[]", "")), \
                mock.patch.object(ingress, "check_host", lambda h, mine, **kw: real(h, mine, port=self.https, **kw)):
            r = ingress.check(pctl, self.ctx, timeout=5)
            self.assertTrue(r["ok"], r)
            facts["ca"] = "Let's Encrypt"
            self.assertFalse(ingress.check(pctl, self.ctx, timeout=0.1)["ok"])


if __name__ == "__main__":
    unittest.main()
