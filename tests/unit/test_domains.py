"""Domain provisioning against a mock Cloudflare API (no network): plan, collisions, apply, idempotency."""
import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import domains  # noqa: E402
import publicname  # noqa: E402

DB = {}


def reset(status="active", records=None):
    DB.clear()
    DB.update(zone={"id": "z1", "name": "example.org", "status": status, "name_servers": ["ana.ns.cloudflare.com", "bob.ns.cloudflare.com"]},
              tunnels=[], records=list(records or []), policies=[], apps=[], config=None, writes=[])


class CF(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, result, code=200):
        b = json.dumps({"success": code < 400, "result": result, "errors": [] if code < 400 else [{"message": "denied"}]}).encode()
        self.send_response(code); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)

    def body(self):
        return json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")

    def handle_any(self, m):
        p = urlsplit(self.path).path
        if self.headers.get("Authorization") != "Bearer cf-token":
            return self.reply(None, 403)
        if m != "GET":
            DB["writes"].append(f"{m} {p}")
        if p == "/zones/z1":
            return self.reply(DB["zone"])
        if p.endswith("/cfd_tunnel") and m == "GET":
            return self.reply(DB["tunnels"])
        if p.endswith("/cfd_tunnel") and m == "POST":
            t = {"id": "tun-1", **self.body()}; DB["tunnels"].append(t); return self.reply(t)
        if p.endswith("/token"):
            return self.reply("eyJ-tunnel-secret")
        if p.endswith("/configurations") and m == "GET":
            return self.reply({"config": DB["config"]})
        if p.endswith("/configurations"):
            DB["config"] = self.body()["config"]; return self.reply({})
        if p.endswith("/dns_records") and m == "GET":
            return self.reply(DB["records"])
        if p.endswith("/dns_records") and m == "POST":
            r = {"id": f"r{len(DB['records'])}", **self.body()}; DB["records"].append(r); return self.reply(r)
        if "/dns_records/" in p and m == "PUT":
            rid = p.rsplit("/", 1)[1]; r = next(x for x in DB["records"] if x["id"] == rid); r.update(self.body()); return self.reply(r)
        if p.endswith("/access/policies") and m == "GET":
            return self.reply(DB["policies"])
        if p.endswith("/access/policies") and m == "POST":
            pol = {"id": "pol-1", **self.body()}; DB["policies"].append(pol); return self.reply(pol)
        if "/access/policies/" in p and m == "PUT":
            DB["policies"][0].update(self.body()); return self.reply(DB["policies"][0])
        if p.endswith("/access/apps") and m == "GET":
            return self.reply(DB["apps"])
        if p.endswith("/access/apps") and m == "POST":
            a = {"id": f"app{len(DB['apps'])}", "aud": f"{len(DB['apps']):064x}", **self.body()}; DB["apps"].append(a); return self.reply(a)
        return self.reply(None, 404)

    def do_GET(self): self.handle_any("GET")
    def do_POST(self): self.handle_any("POST")
    def do_PUT(self): self.handle_any("PUT")


class TestDomains(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), CF)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        os.environ["PAAS_INTEGRATION_BASE_CLOUDFLARE"] = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        cls.cfg = {"account_id": "acct", "api_token": "cf-token", "zone_id": "z1"}

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown(); cls.srv.server_close(); os.environ.pop("PAAS_INTEGRATION_BASE_CLOUDFLARE", None)

    def test_layout_never_routes_admin_through_the_wildcard(self):
        lay = domains.layout("example.org")
        wild = next(h for h in lay["hosts"] if h["name"] == "*.example.org")
        self.assertNotIn("7070", wild["service"])
        self.assertTrue(all(h["access"] for h in lay["hosts"] if h["role"] in ("console", "status", "docs", "site")))
        with self.assertRaises(domains.DomainError):
            domains.layout("not a domain")

    def test_refuses_another_zone_and_inactive_zone(self):
        reset(); DB["zone"]["name"] = "unrelated.com"
        with self.assertRaises(domains.DomainError) as cm:
            domains.plan(self.cfg, "example.org", ["o@example.com"], "vps")
        self.assertIn("refusing", str(cm.exception))
        reset(status="pending")
        pl = domains.plan(self.cfg, "example.org", ["o@example.com"], "vps")
        with self.assertRaises(domains.DomainError) as cm:
            domains.apply(self.cfg, pl, "acme.cloudflareaccess.com", Path(tempfile.mkdtemp()) / "t")
        self.assertIn("nameservers", str(cm.exception))
        self.assertEqual(DB["writes"], [])                                   # nothing written

    def test_collision_is_never_overwritten(self):
        reset(records=[{"id": "x", "name": "example.org", "type": "A", "content": "203.0.113.9", "comment": ""}])
        pl = domains.plan(self.cfg, "example.org", ["o@example.com"], "vps")
        self.assertEqual([c["name"] for c in pl["collisions"]], ["example.org"])
        with self.assertRaises(domains.DomainError):
            domains.apply(self.cfg, pl, "acme.cloudflareaccess.com", Path(tempfile.mkdtemp()) / "t")
        self.assertEqual(DB["writes"], [])

    def test_apply_is_complete_protected_and_idempotent(self):
        reset()
        tok = Path(tempfile.mkdtemp()) / "keys" / "tunnel.token"
        pl = domains.plan(self.cfg, "example.org", ["Owner@Example.com"], "vps")
        res = domains.apply(self.cfg, pl, "acme.cloudflareaccess.com", tok)
        self.assertEqual(oct(tok.stat().st_mode & 0o777), "0o400")
        self.assertNotIn("eyJ-tunnel-secret", json.dumps(res))              # token never returned
        ing = {r.get("hostname"): r for r in DB["config"]["ingress"]}
        self.assertTrue(ing["bridge.example.org"]["originRequest"]["access"]["required"])
        self.assertNotIn("originRequest", ing["*.example.org"])
        self.assertEqual(DB["config"]["ingress"][-1], {"service": "http_status:404"})
        self.assertEqual({r["name"] for r in DB["records"]}, {"bridge.example.org", "status.example.org", "docs.example.org", "ops.example.org", "example.org", "*.example.org"})
        self.assertTrue(all(r["proxied"] and r["comment"] == "managed by paas instance vps" for r in DB["records"]))   # instance-scoped, brand-free
        self.assertEqual(DB["policies"][0]["include"], [{"email": {"email": "owner@example.com"}}])
        self.assertEqual(len(DB["apps"]), 5)
        self.assertTrue(res["bridge_aud"])
        n = len(DB["writes"])
        pl2 = domains.plan(self.cfg, "example.org", ["owner@example.com"], "vps")
        self.assertTrue(all(d["action"] == "keep" for d in pl2["dns"]) and pl2["tunnel"]["action"] == "keep")
        domains.apply(self.cfg, pl2, "acme.cloudflareaccess.com", tok)
        self.assertEqual(DB["writes"][n:], [])

    TEAM = "acme.cloudflareaccess.com"

    def applied(self, emails=("owner@example.com",), name="", former="", domain="example.org", tok=None):
        pl = domains.plan(self.cfg, domain, list(emails), "vps", name, former=former)
        return pl, domains.apply(self.cfg, pl, self.TEAM, tok or Path(tempfile.mkdtemp()) / "t")

    def hosts(self):
        return [r.get("hostname") for r in DB["config"]["ingress"]]

    def test_what_others_added_to_the_tunnel_stays(self):
        # `pctl domain apply` for one more login e-mail wrote the whole rule list anew: the remote MCP address and what the
        # owner had added in the dashboard were gone, while `pctl mcp remote status` said "on"
        reset()
        self.applied()
        ours = self.hosts()[:-1]
        domains.route_host(self.cfg, "tun-1", "mcp.example.org", domains.CONSOLE_PUBLIC)
        DB["config"]["ingress"][:0] = [{"hostname": "bridge.example.org", "path": "^/_paas/", "service": "unix:/run/i.sock"},
                                       {"hostname": "*.org", "service": "http://127.0.0.1:9999"}, {"hostname": "nas.example.net", "service": "http://127.0.0.1:81"}]
        DB["config"]["warp-routing"] = {"enabled": True}
        pl, res = self.applied(emails=("owner@example.com", "second@example.com"))
        self.assertEqual([(r["hostname"], r.get("path")) for r in pl["kept"]], [
            ("bridge.example.org", "^/_paas/"), ("*.org", None), ("nas.example.net", None), ("mcp.example.org", None)])
        self.assertEqual(self.hosts(), ["bridge.example.org", "nas.example.net", "mcp.example.org", *ours, "*.org", None])    # a broad one takes none of ours
        self.assertEqual((DB["config"]["warp-routing"], DB["config"]["ingress"][0]["path"]), ({"enabled": True}, "^/_paas/"))
        self.assertIn("tunnel ingress: 6 hostnames, and 4 that were there: bridge.example.org, *.org, nas.example.net, mcp.example.org", res["done"])
        self.assertIn("Access policy for owner@example.com, second@example.com", res["done"])
        n = len(DB["writes"])
        self.assertEqual(self.applied(emails=("owner@example.com", "second@example.com"))[1]["done"], [])
        self.assertEqual(DB["writes"][n:], [])

    def test_another_domain_takes_the_names_of_the_former_one_away(self):
        reset()
        self.applied()
        domains.route_host(self.cfg, "tun-1", "mcp.example.org", domains.CONSOLE_PUBLIC)
        DB["zone"]["name"] = "example.net"
        pl, _ = self.applied(domain="example.net", former="example.org")
        self.assertEqual((pl["former"], [r["hostname"] for r in pl["kept"]]), ("example.org", ["mcp.example.org"]))
        self.assertEqual(self.hosts()[0], "mcp.example.org")
        self.assertFalse([h for h in self.hosts() if h in ("bridge.example.org", "*.example.org", "example.org")])
        self.assertEqual(self.applied(domain="example.net", former="example.net")[0]["former"], "")

    def test_the_address_of_private_access_is_not_the_tunnels(self):
        # its record carries the platform's tag too: the tunnel took bridge.D from the devices that reach it privately
        reset(records=[{"id": "p", "name": "bridge.example.org", "type": "A", "content": "10.77.0.1", "proxied": False,
                        "comment": "managed by paas: private access"}])
        pl = domains.plan(self.cfg, "example.org", ["o@example.com"], "vps")
        self.assertEqual([(c["name"], "pctl access dns" in c["why"]) for c in pl["collisions"]], [("bridge.example.org", True)])
        with self.assertRaisesRegex(domains.DomainError, "bridge.example.org"):
            domains.apply(self.cfg, pl, self.TEAM, Path(tempfile.mkdtemp()) / "t")
        self.assertEqual((DB["writes"], domains.PRIVATE), ([], publicname.ACCESS_TAG))

    def test_a_renamed_instance_keeps_the_policy_its_access_apps_hold(self):
        reset()
        self.applied(name="Old name")
        self.applied(name="New name", emails=("owner@example.com", "second@example.com"))
        self.assertEqual([(p["id"], p["name"], len(p["include"])) for p in DB["policies"]], [("pol-1", "New name owners (example.org)", 2)])

    def test_only_a_new_token_is_a_new_token(self):
        reset()
        tok = Path(tempfile.mkdtemp()) / "t"
        self.assertTrue(self.applied(tok=tok)[1]["new_token"])
        self.assertFalse(self.applied(tok=tok)[1]["new_token"])

    def test_verify_from_outside(self):
        def resolve(name): return ["104.16.1.1"]
        def get(url):
            if "bridge." in url or url.startswith("https://example.org") or "status." in url or "docs." in url or "ops." in url:
                return 302, "https://acme.cloudflareaccess.com/cdn-cgi/access/login/x", ""
            return 404, "", ""
        r = domains.verify("example.org", resolve, get)
        self.assertTrue(r["ok"], r)
        def leaky(url): return (200, "", "") if "bridge." in url else (404, "", "")
        r = domains.verify("example.org", resolve, lambda u: (200, "", "") if "bridge." in u else get(u))
        self.assertFalse(r["ok"])                                            # bridge without Access = fail
        self.assertFalse(domains.verify("example.org", lambda n: ["203.0.113.5"], get)["ok"])   # not behind Cloudflare

    def server(self, record=None, **settings):
        """A platform with this record of its domain; what domains.verify was asked goes to self.asked."""
        import pctl
        t = tempfile.TemporaryDirectory(); self.addCleanup(t.cleanup)
        state, self.asked, self.told = Path(t.name), [], []
        (state / "integrations").mkdir()
        if record is not None:
            (state / pctl.EDGE_STATE).write_text(json.dumps(record))
        for mod, name, new in ((domains, "verify", lambda d: self.asked.append(d) or {"domain": domains.layout(d)["domain"], "ok": True, "checks": []}),):
            p = mock.patch.object(mod, name, new); p.start(); self.addCleanup(p.stop)
        ctx = SimpleNamespace(state=state, p=settings, event=lambda kind, **kw: self.told.append((kind, kw)))
        return pctl, ctx, lambda: pctl.edge_state(ctx).get("domain")

    def test_a_look_at_a_name_does_not_make_it_this_servers_domain(self):
        ours = {"domain": "example.org", "applied": "2026-12-01T00:00:00Z", "emails": ["o@example.com"], "tunnel_id": "t1"}
        pctl, ctx, recorded = self.server(ours)
        got = publicname.domain_action(pctl, ctx, "verify", "exmaple.org", [], "o")
        self.assertEqual((self.asked, got["ok"], recorded(), self.told), (["exmaple.org"], True, "example.org", []))
        self.assertIn("not this server's domain (example.org)", got["note"])
        got = publicname.domain_action(pctl, ctx, "verify", None, [], "o")                      # its own is recorded, as before
        self.assertEqual((self.asked[-1], pctl.edge_state(ctx)["verify"]["ok"], self.told[0][0]), ("example.org", True, "domain.verified"))
        self.assertNotIn("note", got)
        self.assertEqual(pctl.edge_state(ctx)["tunnel_id"], "t1")

    def test_a_server_without_a_domain_says_what_it_takes(self):
        pctl, ctx, recorded = self.server()
        for action in ("verify", "plan", "apply"):
            with self.assertRaisesRegex(pctl.PctlError, "no domain at Cloudflare yet") as e:       # up to 0.26 a traceback: DomainError
                publicname.domain_action(pctl, ctx, action, None, [], "o")
            self.assertIn("pctl domain plan DOMAIN --email", e.exception.hint)
        with self.assertRaisesRegex(pctl.PctlError, "invalid domain 'not a name'"):
            publicname.domain_action(pctl, ctx, "verify", "not a name", [], "o")
        self.assertIn("it has none", publicname.domain_action(pctl, ctx, "verify", "example.org", [], "o")["note"])
        self.assertIsNone(recorded())
        self.assertFalse((ctx.state / pctl.EDGE_STATE).exists())

    def test_what_a_look_left_behind_in_an_earlier_release_is_not_a_domain(self):
        look = {"domain": "example.org", "verify": {"ok": False}}
        pctl, ctx, recorded = self.server(look)
        self.assertIsNone(recorded())                                                            # the situation said "Cloudflare Tunnel is down"
        pctl, ctx, recorded = self.server(look, edge_domain="example.org")                       # set by hand in platform.toml: it is
        self.assertEqual(recorded(), "example.org")
        pctl, ctx, recorded = self.server({**look, "console": {"console_hosts": ["bridge.example.org"]}})
        self.assertEqual(recorded(), "example.org")

    def test_verify_access_redirect_is_judged_by_its_host(self):
        # A protected host that redirects anywhere whose URL merely contains ".cloudflareaccess.com" (a path, a
        # query, a look-alike host) is not behind Access; only an https redirect to a host under it counts.
        def resolve(name): return ["104.16.1.1"]
        for loc in ("https://evil.example/.cloudflareaccess.com/login", "https://evil.example/?next=x.cloudflareaccess.com",
                    "https://acme.cloudflareaccess.com.evil.example/login", "http://acme.cloudflareaccess.com/login",
                    "https://cloudflareaccess.com.evil.example/"):
            def get(url, loc=loc):
                if "bridge." in url or url.startswith("https://example.org") or "status." in url or "docs." in url or "ops." in url:
                    return 302, loc, ""
                return 404, "", ""
            self.assertFalse(domains.verify("example.org", resolve, get)["ok"], loc)
        self.assertTrue(domains.access_login("https://acme.cloudflareaccess.com/cdn-cgi/access/login/x"))
        self.assertTrue(domains.access_login("https://ACME.CloudflareAccess.com./cdn-cgi/access/login/x"))

    def test_tunnel_of_token_keeps_no_secret(self):
        import base64
        tok = base64.b64encode(json.dumps({"a": "acct", "t": "tun-9", "s": "c2VjcmV0"}).encode()).decode().rstrip("=")
        self.assertEqual(domains.tunnel_of_token(tok + "\n"), ("acct", "tun-9"))
        for bad in ("", "not-base64!", base64.b64encode(b'{"a": "acct"}').decode()):
            with self.assertRaises(domains.DomainError):
                domains.tunnel_of_token(bad)

    def test_route_host_goes_before_the_wildcard_and_keeps_the_rest(self):
        reset(records=[{"id": "w", "name": "*.example.org", "type": "CNAME", "content": "tun-1.cfargotunnel.com"}])
        DB["zone"]["name"] = "example.org"
        DB["config"] = {"ingress": [{"hostname": "panel.example.org", "service": "unix:/run/x.sock"},
                                    {"hostname": "*.example.org", "service": "http://127.0.0.1:8080"},
                                    {"service": "http_status:404"}], "warp-routing": {"enabled": False}}
        sock = "unix:/run/paas-console-public/http.sock"
        res = domains.route_host(self.cfg, "tun-1", "mcp.example.org", sock)
        hosts = [r.get("hostname") for r in DB["config"]["ingress"]]
        self.assertEqual(hosts, ["panel.example.org", "mcp.example.org", "*.example.org", None])
        self.assertEqual(DB["config"]["warp-routing"], {"enabled": False})              # other settings kept
        self.assertIn("DNS mcp.example.org covered by *.example.org", res["done"])
        self.assertFalse(any("dns_records" in w for w in DB["writes"]))                 # the wildcard is enough
        n = len(DB["writes"])
        domains.route_host(self.cfg, "tun-1", "mcp.example.org", sock)                  # idempotent: no write
        self.assertEqual(len(DB["writes"]), n)
        with self.assertRaises(domains.DomainError):                                    # routed elsewhere: refused
            domains.route_host(self.cfg, "tun-1", "panel.example.org", sock)
        domains.route_host(self.cfg, "tun-1", "mcp.example.org", sock, remove=True)
        self.assertEqual([r.get("hostname") for r in DB["config"]["ingress"]], ["panel.example.org", "*.example.org", None])
        self.assertEqual(domains.route_host(self.cfg, "tun-1", "panel.example.org", sock, remove=True), {"done": []})
        self.assertIn("panel.example.org", [r.get("hostname") for r in DB["config"]["ingress"]])      # it serves something else

    def test_route_host_dns_without_wildcard_and_foreign_records(self):
        reset(records=[{"id": "o", "name": "ai.example.org", "type": "A", "content": "203.0.113.4"}])
        DB["config"] = {"ingress": [{"service": "http_status:404"}]}
        sock = "unix:/run/paas-console-public/http.sock"
        res = domains.route_host(self.cfg, "tun-1", "mcp.example.org", sock)
        rec = next(r for r in DB["records"] if r["name"] == "mcp.example.org")
        self.assertEqual((rec["content"], rec["proxied"]), ("tun-1.cfargotunnel.com", True))
        self.assertIn("DNS mcp.example.org -> tunnel", res["done"])
        n = len(DB["writes"])
        with self.assertRaises(domains.DomainError) as cm:                              # someone else's record
            domains.route_host(self.cfg, "tun-1", "ai.example.org", sock)
        self.assertIn("points elsewhere", str(cm.exception))
        self.assertEqual(len(DB["writes"]), n)                                          # checked before any write
        out = domains.route_host(self.cfg, "tun-1", "mcp.other.net", sock)
        self.assertIn("outside the connected zone", out["dns"])
        DB["config"] = {"ingress": [{"hostname": "a.example.org", "service": "http://x"}]}  # no catch-all: untouched
        n = len(DB["writes"])
        with self.assertRaises(domains.DomainError):
            domains.route_host(self.cfg, "tun-1", "mcp.example.org", sock)
        self.assertEqual(len(DB["writes"]), n)


if __name__ == "__main__":
    unittest.main()
