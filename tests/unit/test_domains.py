"""Domain provisioning against a mock Cloudflare API (no network): plan, collisions, apply, idempotency."""
import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import domains  # noqa: E402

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
        new = DB["writes"][n:]
        self.assertFalse(any("dns_records" in w or w.endswith("/cfd_tunnel") or w.endswith("/access/apps") for w in new), new)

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
