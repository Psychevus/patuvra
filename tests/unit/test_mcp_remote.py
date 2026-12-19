"""Remote MCP (docs/mcp.md): OAuth 2.1 with sign-in through Bridge, and the MCP endpoint on its own host name."""
import base64
import hashlib
import importlib.util
import json
import os
import secrets
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
spec = importlib.util.spec_from_file_location("pctl", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pctl)
import console  # noqa: E402
import mcpremote as mr  # noqa: E402

MCP = "mcp.example.org"
BRIDGE = "bridge.example.org"
CB = "http://127.0.0.1:33418/callback"


def pkce():
    ver = secrets.token_urlsafe(48)
    ch = base64.urlsafe_b64encode(hashlib.sha256(ver.encode()).digest()).rstrip(b"=").decode()
    return ver, ch


class Remote(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = self.tmp.name
        conf = Path(t) / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{t}/state"\nrun_dir = "{t}/run"\nmemory_budget = "1g"\ndomain = "poc.test"\n')
        os.environ["PAAS_CONFIG"] = str(conf)
        os.environ["PAAS_DOCKER_DAEMON_JSON"] = str(Path(t) / "nodaemon.json")
        (Path(t) / "state").mkdir()
        (Path(t) / "state" / pctl.EDGE_STATE).write_text(json.dumps({"console": {
            "console_hosts": [BRIDGE], "access_team": "team.cloudflareaccess.com", "access_aud": "a" * 64}}))
        self.real_ctx = pctl.Ctx
        pctl.Ctx = lambda path=None: self.real_ctx(conf)
        mr.configure(pctl, pctl.Ctx(), enabled=True, host_name=MCP, bridge=f"https://{BRIDGE}", role="deploy", who="test")
        self.b = console.Broker(pctl, None, set())
        self.fetched = {}
        self.b.mcp.fetch = lambda url: self.fetched[url]

    def tearDown(self):
        pctl.Ctx = self.real_ctx
        os.environ.pop("PAAS_CONFIG", None)
        self.tmp.cleanup()

    # ------------------------------------------------------------------ helpers
    def call(self, path, method="GET", body="", host=MCP, via="tunnel", query=None, **hdr):
        h = {"Host": host, "Cf-Connecting-Ip": "203.0.113.9", **hdr}
        out = self.b.handle({"method": method, "path": path, "query": query or {}, "headers": h, "body": body, "via": via})
        code, raw = out[0], out[1]
        meta = out[2] if len(out) > 2 else {}
        return code, (json.loads(raw) if raw and meta.get("type", "application/json") == "application/json" else raw.decode()), meta

    def register(self, uris=(CB,), name="Test client"):
        code, out, _ = self.call("/oauth/register", "POST", json.dumps({"client_name": name, "redirect_uris": list(uris)}),
                                 **{"Content-Type": "application/json"})
        self.assertEqual(code, 201, out)
        return out["client_id"]

    def bridge(self, path, method="GET", body=None, role="deploy", query=None):
        tok = console.mint_token(self.b.run_dir, role, 600)
        out = self.b.handle({"method": method, "path": path, "query": query or {}, "body": json.dumps(body or {}),
                             "headers": {"Host": "127.0.0.1:7070", "Authorization": f"Bearer {tok}", "Content-Type": "application/json"},
                             "via": "loopback"})
        return out[0], json.loads(out[1])

    def sign_in(self, cid=None, scope="read propose", role="deploy", session="deploy"):
        cid = cid or self.register()
        ver, ch = pkce()
        code, _, meta = self.call("/oauth/authorize", query={"client_id": cid, "redirect_uri": CB, "response_type": "code",
                                                            "code_challenge": ch, "code_challenge_method": "S256", "state": "xyz",
                                                            "scope": scope, "resource": f"https://{MCP}/mcp"})
        self.assertEqual(code, 302)
        loc = meta["headers"]["Location"]
        self.assertTrue(loc.startswith(f"https://{BRIDGE}/#/authorize/"), loc)
        pid = loc.rsplit("/", 1)[1]
        c, req = self.bridge("/api/mcp/request", query={"id": pid}, role=session)
        self.assertEqual(c, 200, req)
        c, res = self.bridge("/api/mcp/decide", "POST", {"id": pid, "allow": True, "role": role}, role=session)
        self.assertEqual(c, 200, res)
        q = parse_qs(urlsplit(res["redirect"]).query)
        self.assertEqual((q["state"][0], q["iss"][0]), ("xyz", f"https://{MCP}"))
        code, tok, meta = self.call("/oauth/token", "POST", urlencode({
            "grant_type": "authorization_code", "code": q["code"][0], "redirect_uri": CB, "client_id": cid,
            "code_verifier": ver, "resource": f"https://{MCP}/mcp"}), **{"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(code, 200, tok)
        self.assertEqual(meta["headers"]["Cache-Control"], "no-store")
        return cid, tok, q["code"][0], ver

    def rpc(self, tok, method, params=None, modern=False, rid=1, **hdr):
        msg = {"jsonrpc": "2.0", "id": rid, "method": method, "params": dict(params or {})}
        h = {"Content-Type": "application/json", "Authorization": f"Bearer {tok}", "Accept": "application/json, text/event-stream"}
        if modern:
            msg["params"]["_meta"] = {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
                                      "io.modelcontextprotocol/clientInfo": {"name": "t", "version": "1"},
                                      "io.modelcontextprotocol/clientCapabilities": {}}
            h.update({"Mcp-Protocol-Version": "2026-07-28", "Mcp-Method": method})
            if method == "tools/call":
                h["Mcp-Name"] = msg["params"]["name"]
        h.update(hdr)
        return self.call("/mcp", "POST", json.dumps(msg), **h)

    # ------------------------------------------------------------------ discovery
    def test_unauthenticated_request_points_to_the_metadata(self):
        code, out, meta = self.call("/mcp", "POST", "{}", **{"Content-Type": "application/json"})
        self.assertEqual(code, 401)
        www = meta["headers"]["WWW-Authenticate"]
        self.assertIn(f'resource_metadata="https://{MCP}/.well-known/oauth-protected-resource/mcp"', www)
        code, prm, _ = self.call("/.well-known/oauth-protected-resource/mcp")
        self.assertEqual((code, prm["resource"], prm["authorization_servers"]), (200, f"https://{MCP}/mcp", [f"https://{MCP}"]))
        code, asm, _ = self.call("/.well-known/oauth-authorization-server")
        self.assertEqual(asm["issuer"], f"https://{MCP}")
        self.assertEqual(asm["code_challenge_methods_supported"], ["S256"])
        self.assertTrue(asm["client_id_metadata_document_supported"])
        self.assertTrue(asm["authorization_response_iss_parameter_supported"])

    def test_the_mcp_name_serves_nothing_else_and_bridge_names_serve_no_mcp(self):
        self.assertEqual(self.call("/api/overview")[0], 404)
        self.assertEqual(self.call("/api/session")[0], 404)
        code, _, _ = self.call("/mcp", host=BRIDGE)          # Bridge's name: Cloudflare Access first, never MCP
        self.assertEqual(code, 403)
        self.assertEqual(self.call("/mcp", via="wg")[0], 421)
        self.assertIn(MCP, self.b.front_config()["mcp_hosts"])

    def test_browsers_are_refused(self):
        code, _, _ = self.call("/.well-known/oauth-authorization-server", Origin="https://evil.example")
        self.assertEqual(code, 403)

    # ------------------------------------------------------------------ the flow
    def test_full_sign_in_then_tools(self):
        _cid, tok, _code, _ver = self.sign_in()
        self.assertTrue(tok["access_token"].startswith("pva_"))
        self.assertEqual(tok["scope"], "read propose")
        code, out, _ = self.rpc(tok["access_token"], "initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                                                                   "clientInfo": {"name": "x", "version": "1"}})
        self.assertEqual((code, out["result"]["protocolVersion"]), (200, "2025-11-25"))
        code, out, _ = self.rpc(tok["access_token"], "tools/list")
        names = {t["name"] for t in out["result"]["tools"]}
        self.assertIn("platform_context", names)
        self.assertIn("rollback", names)                       # propose scope
        ro = {t["name"]: t["annotations"]["readOnlyHint"] for t in out["result"]["tools"]}
        self.assertFalse(ro["rollback"])
        self.assertTrue(ro["doctor"])
        # notifications get 202 and no body
        code, out, _ = self.call("/mcp", "POST", json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
                                 **{"Content-Type": "application/json", "Authorization": f"Bearer {tok['access_token']}"})
        self.assertEqual(code, 202)
        events = [e["event"] for e in pctl.read_events(pctl.Ctx())]
        self.assertIn("mcp.granted", events)
        # tokens are stored only as hashes
        raw = (pctl.Ctx().state / "mcp" / "oauth.json").read_text()
        self.assertNotIn(tok["access_token"], raw)
        self.assertNotIn(tok["refresh_token"], raw)

    def test_read_only_grant_has_no_rollback_and_never_above_the_session(self):
        # a read-only session cannot approve at all
        cid = self.register()
        ver, ch = pkce()
        _, _, meta = self.call("/oauth/authorize", query={"client_id": cid, "redirect_uri": CB, "response_type": "code",
                                                          "code_challenge": ch, "code_challenge_method": "S256"})
        pid = meta["headers"]["Location"].rsplit("/", 1)[1]
        c, req = self.bridge("/api/mcp/request", query={"id": pid}, role="read")
        self.assertEqual((c, req["may"], req["needs"]), (200, ["read"], "a deploy or admin session"))
        c, res = self.bridge("/api/mcp/decide", "POST", {"id": pid, "allow": True, "role": "read"}, role="read")
        self.assertEqual(c, 400)                                # refused before the request is spent
        self.assertIn("deploy or admin", res["error"])
        # a deploy session choosing read: the grant is read and has no rollback tool
        _cid, tok, _c, _v = self.sign_in(role="read")
        self.assertEqual(tok["scope"], "read")
        _code, out, _ = self.rpc(tok["access_token"], "tools/list")
        self.assertNotIn("rollback", {t["name"] for t in out["result"]["tools"]})
        # an admin session never makes an admin grant
        _cid, tok, _c, _v = self.sign_in(role="admin", session="admin")
        self.assertEqual(tok["scope"], "read propose")

    def test_codes_are_single_use_and_bound_to_pkce_and_client(self):
        cid, tok, code, ver = self.sign_in()
        again = urlencode({"grant_type": "authorization_code", "code": code, "redirect_uri": CB, "client_id": cid, "code_verifier": ver})
        c, out, _ = self.call("/oauth/token", "POST", again, **{"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual((c, out["error"]), (400, "invalid_grant"))
        # the second use ended what the first produced
        self.assertEqual(self.rpc(tok["access_token"], "tools/list")[0], 401)
        # a wrong verifier
        cid2 = self.register()
        ver2, ch2 = pkce()
        _, _, meta = self.call("/oauth/authorize", query={"client_id": cid2, "redirect_uri": CB, "response_type": "code",
                                                          "code_challenge": ch2, "code_challenge_method": "S256"})
        pid = meta["headers"]["Location"].rsplit("/", 1)[1]
        _, res = self.bridge("/api/mcp/decide", "POST", {"id": pid, "allow": True})
        code2 = parse_qs(urlsplit(res["redirect"]).query)["code"][0]
        c, out, _ = self.call("/oauth/token", "POST", urlencode({"grant_type": "authorization_code", "code": code2,
                              "redirect_uri": CB, "client_id": cid2, "code_verifier": pkce()[0]}),
                              **{"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual((c, out["error"]), (400, "invalid_grant"))

    def test_refresh_rotates_and_reuse_ends_the_grant(self):
        cid, tok, _c, _v = self.sign_in()
        form = lambda r: urlencode({"grant_type": "refresh_token", "refresh_token": r, "client_id": cid})
        c, new, _ = self.call("/oauth/token", "POST", form(tok["refresh_token"]), **{"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(c, 200, new)
        self.assertNotEqual(new["refresh_token"], tok["refresh_token"])
        self.assertEqual(self.rpc(new["access_token"], "tools/list")[0], 200)
        # the old refresh token again: assume theft, end the grant
        c, out, _ = self.call("/oauth/token", "POST", form(tok["refresh_token"]), **{"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(c, 400)
        self.assertEqual(self.rpc(new["access_token"], "tools/list")[0], 401)
        self.assertIn("mcp.refresh_reuse", [e["event"] for e in pctl.read_events(pctl.Ctx())])

    def test_revoking_in_bridge_ends_access_at_once(self):
        _cid, tok, _c, _v = self.sign_in()
        c, st = self.bridge("/api/mcp")
        self.assertEqual((c, len(st["grants"])), (200, 1))
        self.assertNotIn(tok["access_token"], json.dumps(st))
        c, _ = self.bridge("/api/mcp/revoke", "POST", {"id": st["grants"][0]["id"]})
        self.assertEqual(c, 200)
        self.assertEqual(self.rpc(tok["access_token"], "tools/list")[0], 401)

    def test_declining_sends_access_denied(self):
        cid = self.register()
        _, ch = pkce()
        _, _, meta = self.call("/oauth/authorize", query={"client_id": cid, "redirect_uri": CB, "response_type": "code",
                                                          "code_challenge": ch, "code_challenge_method": "S256", "state": "s1"})
        pid = meta["headers"]["Location"].rsplit("/", 1)[1]
        c, res = self.bridge("/api/mcp/decide", "POST", {"id": pid, "allow": False}, role="read")
        q = parse_qs(urlsplit(res["redirect"]).query)
        self.assertEqual((c, q["error"][0], q["state"][0]), (200, "access_denied", "s1"))

    # ------------------------------------------------------------------ refusals
    def test_authorize_refusals(self):
        cid = self.register()
        _, ch = pkce()
        base = {"client_id": cid, "redirect_uri": CB, "response_type": "code", "code_challenge": ch, "code_challenge_method": "S256"}
        # an unregistered redirect is never followed
        c, out, meta = self.call("/oauth/authorize", query={**base, "redirect_uri": "https://evil.example/cb"})
        self.assertEqual(c, 400)
        self.assertNotIn("Location", meta["headers"])
        # a loopback redirect may change its port (native apps)
        c, _, _ = self.call("/oauth/authorize", query={**base, "redirect_uri": "http://127.0.0.1:5555/callback"})
        self.assertEqual(c, 302)
        for bad, err in (({"code_challenge_method": "plain"}, "invalid_request"), ({"response_type": "token"}, "unsupported_response_type"),
                         ({"resource": "https://other.example/mcp"}, "invalid_target"), ({"scope": "admin"}, "invalid_scope")):
            c, _, meta = self.call("/oauth/authorize", query={**base, **bad})
            self.assertEqual(c, 302)
            self.assertEqual(parse_qs(urlsplit(meta["headers"]["Location"]).query)["error"][0], err)
        c, _, _ = self.call("/oauth/authorize", query={**base, "client_id": "pvc_unknown"})
        self.assertEqual(c, 400)

    def test_registration_refuses_unsafe_redirects(self):
        for uri in ("javascript:alert(1)", "http://evil.example/cb", "https://x.example/cb#frag", "data:text/html,x"):
            c, out, _ = self.call("/oauth/register", "POST", json.dumps({"redirect_uris": [uri]}), **{"Content-Type": "application/json"})
            self.assertEqual(c, 400, uri)
        for uri in ("https://claude.ai/api/mcp/auth_callback", "cursor://anysphere.cursor-retrieval/oauth/callback", CB):
            c, _, _ = self.call("/oauth/register", "POST", json.dumps({"redirect_uris": [uri]}), **{"Content-Type": "application/json"})
            self.assertEqual(c, 201, uri)

    def test_client_id_metadata_documents(self):
        url = "https://app.example.com/oauth/client.json"
        self.fetched[url] = {"client_id": url, "client_name": "Example App", "redirect_uris": [CB]}
        _, tok, _, _ = self.sign_in(cid=url)
        self.assertTrue(tok["access_token"])
        st = self.b.mcp.grants()
        self.assertEqual(st[0]["client"], "Example App")
        # a document that names another client is refused
        bad = "https://app.example.com/other.json"
        self.fetched[bad] = {"client_id": url, "redirect_uris": [CB]}
        c, _, _ = self.call("/oauth/authorize", query={"client_id": bad, "redirect_uri": CB, "response_type": "code",
                                                       "code_challenge": pkce()[1], "code_challenge_method": "S256"})
        self.assertEqual(c, 400)

    def test_metadata_fetch_refuses_private_addresses(self):
        with self.assertRaises(mr.McpError):
            mr._public_addresses("localhost")
        with self.assertRaises(mr.McpError):
            mr.fetch_metadata("http://app.example.com/c.json")
        with self.assertRaises(mr.McpError):
            mr.fetch_metadata("https://app.example.com/c.json", resolve=lambda n: (_ for _ in ()).throw(mr.McpError("private")))

    def test_modern_protocol_headers_must_match_the_body(self):
        _cid, tok, _c, _v = self.sign_in()
        code, out, _ = self.rpc(tok["access_token"], "server/discover", modern=True)
        self.assertEqual((code, out["result"]["resultType"]), (200, "complete"))
        self.assertIn("2026-07-28", out["result"]["supportedVersions"])
        code, out, _ = self.rpc(tok["access_token"], "tools/call", {"name": "doctor", "arguments": {}}, modern=True,
                                **{"Mcp-Name": "readiness"})
        self.assertEqual((code, out["error"]["code"]), (400, -32020))
        code, out, _ = self.rpc(tok["access_token"], "tools/list", modern=True, **{"Mcp-Protocol-Version": "2025-11-25"})
        self.assertEqual((code, out["error"]["code"]), (400, -32020))
        code, out, _ = self.rpc(tok["access_token"], "nope", modern=True)
        self.assertEqual((code, out["error"]["code"]), (404, -32601))

    def test_a_tool_that_fails_is_written_to_the_journal_it_names(self):
        # up to 0.23.0 the answer said "see the server journal" and nothing was written there: the live server's
        # doctor failed over the remote endpoint with no trace of why (R11-47). Fails on 7a618f8.
        _cid, tok, _c, _v = self.sign_in()
        logged = []
        with mock.patch.object(pctl, "doctor_findings", side_effect=RuntimeError("boom in a probe")), \
                mock.patch.object(pctl, "log", lambda level, msg, **kv: logged.append((level, msg, kv))):
            code, out, _ = self.rpc(tok["access_token"], "tools/call", {"name": "doctor", "arguments": {}})
        self.assertEqual(code, 200, out)
        self.assertTrue(out["result"]["isError"])
        self.assertEqual(out["result"]["content"][0]["text"], "internal error (see the server journal)")
        rec = [kv for level, msg, kv in logged if msg == "mcp.tool_failed"]
        self.assertEqual(len(rec), 1, logged)
        self.assertEqual(rec[0]["tool"], "doctor")
        self.assertIn("RuntimeError: boom in a probe", rec[0]["error"])
        self.assertIn("doctor_findings", rec[0]["trace"])

    def test_connection_keys(self):
        c, k = self.bridge("/api/mcp/key", "POST", {"name": "Laptop", "role": "read", "days": 30})
        self.assertEqual(c, 403)                                # admin only
        c, k = self.bridge("/api/mcp/key", "POST", {"name": "Laptop", "role": "read", "days": 30}, role="admin")
        self.assertEqual(c, 200, k)
        self.assertTrue(k["key"].startswith("pvk_"))
        self.assertEqual(self.rpc(k["key"], "tools/list")[0], 200)
        self.assertNotIn(k["key"], (pctl.Ctx().state / "mcp" / "oauth.json").read_text())

    def test_turning_it_off_ends_every_grant(self):
        _cid, tok, _c, _v = self.sign_in()
        mr.configure(pctl, pctl.Ctx(), enabled=False, host_name=None, bridge=None, role=None, who="test")
        b = console.Broker(pctl, None, set())
        self.assertNotIn(MCP, b.allowed_hosts)
        self.assertEqual(b.mcp.grants(), [])

    def test_bridge_turns_it_off_and_on(self):
        _cid, tok, _c, _v = self.sign_in()
        body = {"enabled": False}
        self.assertEqual(self.bridge("/api/mcp/remote", "POST", body)[0], 403)           # admin only
        c, out = self.bridge("/api/mcp/remote", "POST", body, role="admin")
        self.assertEqual(c, 200, out)
        self.assertFalse(out["enabled"])
        self.assertNotIn(MCP, self.b.allowed_hosts)                                       # at once, no restart
        self.assertNotEqual(self.rpc(tok, "tools/list")[0], 200)                         # the old name answers no more
        on = {"enabled": True, "host": "agents.example.org", "role": "read", "bridge": "http://127.0.0.1:7070"}
        c, out = self.bridge("/api/mcp/remote", "POST", on, role="admin")
        self.assertEqual(c, 200, out)
        self.assertEqual((out["host"], out["role"]), ("agents.example.org", "read"))
        self.assertIn("agents.example.org", self.b.allowed_hosts)
        self.assertIn("no Access application", out["manual"])                             # no Cloudflare here: by hand
        c, out = self.bridge("/api/mcp/remote", "POST", {**on, "bridge": "https://evil.example.net"}, role="admin")
        self.assertEqual(c, 400)                                                           # only an address of this console
        self.assertIn("console answers on", out["error"])

    def test_configure_checks(self):
        ctx = pctl.Ctx()
        for kw in ({"host_name": "not a host"}, {"host_name": MCP, "bridge": "http://bridge.example.org"},
                   {"host_name": BRIDGE, "bridge": f"https://{BRIDGE}"}):
            with self.assertRaises(mr.McpError):
                mr.configure(pctl, ctx, enabled=True, role=None, who="t", **{"bridge": f"https://{BRIDGE}", **kw})



class Front(unittest.TestCase):
    """The unprivileged front passes only listed headers and serves no page on the MCP name."""

    def test_headers_and_pages(self):
        import http.client
        import threading
        from http.server import ThreadingHTTPServer
        seen = []

        def call(req, conn=None):
            seen.append(req["path"])
            return 401, b"{}", {"type": "application/json", "headers": {"WWW-Authenticate": "Bearer x", "X-Evil": "1",
                                                                         "Location": "a\r\nSet-Cookie: x=1"}}
        cfg = lambda: {"allowed_hosts": [MCP, "127.0.0.1"], "mcp_hosts": [MCP]}
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "index.html").write_text("<html></html>")
            srv = ThreadingHTTPServer(("127.0.0.1", 0), console._http_handler(call, cfg, Path(d), lambda: None, lambda *a: None))
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            try:
                c = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=5)
                self.addCleanup(c.close)
                c.request("POST", "/mcp", body="{}", headers={"Host": MCP, "Content-Type": "application/json"})
                r = c.getresponse(); r.read()
                self.assertEqual((r.status, r.getheader("WWW-Authenticate")), (401, "Bearer x"))
                self.assertIsNone(r.getheader("X-Evil"))
                self.assertIsNone(r.getheader("Location"))           # a header value with a line break is dropped
                self.assertEqual(r.getheader("Cache-Control"), "no-store")
                c.request("GET", "/", headers={"Host": MCP})
                r = c.getresponse(); r.read()
                self.assertEqual(r.status, 401)                       # forwarded to the broker, not the page
                self.assertEqual(seen, ["/mcp", "/"])
                c.request("GET", "/", headers={"Host": "127.0.0.1"})
                r = c.getresponse()
                self.assertEqual((r.status, r.read()), (200, b"<html></html>"))
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
