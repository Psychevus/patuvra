"""Console broker decisions (review BR-07): listener provenance and typed request bodies."""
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
spec = importlib.util.spec_from_file_location("pctl", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pctl)
import console  # noqa: E402


class Broker(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = self.tmp.name
        conf = Path(t) / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{t}/state"\nrun_dir = "{t}/run"\nrepo_dir = "{t}/repo"\nmemory_budget = "1g"\ndomain = "poc.test"\n')
        os.environ["PAAS_CONF"] = str(conf)
        os.environ["PAAS_DOCKER_DAEMON_JSON"] = str(Path(t) / "nodaemon.json")
        (Path(t) / "state" / pctl.EDGE_STATE).parent.mkdir(parents=True)
        (Path(t) / "state" / pctl.EDGE_STATE).write_text(json.dumps({"console": {
            "console_hosts": ["bridge.example.org"], "access_team": "team.cloudflareaccess.com", "access_aud": "a" * 64}}))
        self.real_ctx = pctl.Ctx
        pctl.Ctx = lambda path=None: self.real_ctx(conf)
        self.b = console.Broker(pctl, None, set())
        self.tok = console.mint_token(self.b.run_dir, "deploy", 600)

    def tearDown(self):
        pctl.Ctx = self.real_ctx
        os.environ.pop("PAAS_CONF", None)
        self.tmp.cleanup()

    def req(self, path, host="127.0.0.1:7070", via="loopback", method="GET", body="", **hdr):
        h = {"Host": host, "Authorization": f"Bearer {self.tok}", "Content-Type": "application/json", **hdr}
        code, out = self.b.handle({"method": method, "path": path, "query": {}, "headers": h, "body": body, "via": via})
        return code, json.loads(out)

    def test_loopback_session_works(self):
        code, out = self.req("/api/session")
        self.assertEqual((code, out["role"], out["via"]), (200, "deploy", "ssh"))
        # the console shows when the session ends and which one it is, never the token itself
        self.assertRegex(out["id"], r"^[0-9a-f]{8}$")
        self.assertGreater(out["expires"], 0)
        self.assertNotIn(self.tok, json.dumps(out))

    def test_an_account_limited_to_one_app_gets_no_other_apps_records_by_any_name(self):
        """Up to 0.26 `/api/jobs?app=shop&env=../other/production&job=tidy` answered with what the job of another app had printed."""
        import appscope
        state = Path(self.tmp.name) / "state"
        mark = json.dumps({"ts": "2026-12-23T00:00:00Z", "event": "x", "result": "ok", "release": "b" * 64, "output": "THE-OTHER-APPS"}) + "\n"
        for rel in ("events.jsonl", "apps/other/production/history.jsonl", "apps/other/production/jobs/tidy.jsonl", "apps/shop/other.jsonl"):
            (state / rel).parent.mkdir(parents=True, exist_ok=True)
            (state / rel).write_text(mark)
        (state / "apps/shop/production/jobs").mkdir(parents=True)
        limited = {"role": "deploy", "id": "1" * 8, "exp": 4e9, "apps": {"shop": "deploy"}}
        good = {"app": "shop", "env": "production", "job": "tidy", "from": "a" * 64, "to": "b" * 64, "service": "web", "sha": "a" * 12,
                "commit": "a" * 40, "unit": "paas-launch-shop", "since": "2026", "scope": "shop/production"}
        tricks = ("../other/production", "../../other/production/jobs/tidy", "../../other/production/history", "../../../../events", "../../other",
                  "../other", "production/../../other/production", "..", ".", "/etc", "shop/../other/production", "*", "production\n")
        asked = 0
        with mock.patch.object(self.b, "_auth", return_value=limited), mock.patch.object(pctl, "log"), \
             mock.patch.object(pctl, "run", return_value=subprocess.CompletedProcess([], 1, "", "")):
            for path in sorted(appscope.SCOPED_GET):
                for key in good:
                    for word in tricks:
                        code, out = self.b.handle({"method": "GET", "path": path, "query": {**good, key: word}, "body": "", "via": "loopback",
                                                   "headers": {"Host": "127.0.0.1:7070"}})
                        self.assertNotIn(b"THE-OTHER-APPS", out if isinstance(out, bytes) else out.encode(), (path, key, word))
                        asked += code in (200, 400, 403)
        self.assertGreater(asked, 500)

    def test_a_name_is_one_directory_whoever_asks(self):
        for app, env in (("shop", "../other/production"), ("..", "x"), ("shop", ""), ("a/b", "production")):
            with self.assertRaises(pctl.PctlError):
                pctl.Ctx().env_dir(app, env)

    def admin(self):
        self.tok = console.mint_token(self.b.run_dir, "admin", 600)
        return self.tok

    def test_sessions_are_listed_for_admins_only_and_never_with_their_tokens(self):
        self.assertEqual(self.req("/api/sessions")[0], 403)                  # a deploy session may not look
        other = console.mint_token(self.b.run_dir, "read", 600)
        mine = self.admin()
        code, out = self.req("/api/sessions")
        self.assertEqual(code, 200)
        self.assertEqual(len(out["sessions"]), 3)
        self.assertTrue(out["sessions"][0]["current"])                       # the session asking comes first
        self.assertEqual(sum(s["current"] for s in out["sessions"]), 1)
        self.assertEqual({s["via"] for s in out["sessions"]}, {"ssh"})
        self.assertTrue(all(s["created"] for s in out["sessions"]))
        text = json.dumps(out)
        for tok in (other, mine):
            self.assertNotIn(tok, text)
        self.assertIn("on", out["web"])                                     # web sign-in, when it is set up

    def test_ending_the_other_sessions_keeps_mine(self):
        other = console.mint_token(self.b.run_dir, "read", 600)
        self.admin()
        code, out = self.req("/api/sessions/revoke", method="POST", body=json.dumps({"id": "others"}))
        self.assertEqual((code, out["ended"]), (200, 2))                     # the deploy and the read session
        self.assertEqual(self.req("/api/session")[0], 200)
        self.assertIsNone(console.check_token(self.b.run_dir, other))
        events = pctl.read_events(pctl.Ctx())
        self.assertEqual(events[-1]["event"], "console.revoked")
        self.assertEqual(events[-1]["sessions"], 2)

    def test_ending_one_session_by_its_id(self):
        other = console.mint_token(self.b.run_dir, "read", 600)
        oid = console.check_token(self.b.run_dir, other)["id"]
        self.admin()
        self.assertEqual(self.req("/api/sessions/revoke", method="POST", body=json.dumps({"id": oid}))[1]["ended"], 1)
        self.assertIsNone(console.check_token(self.b.run_dir, other))
        self.assertEqual(self.req("/api/sessions/revoke", method="POST", body=json.dumps({"id": "../x"}))[0], 400)
        # a deploy session cannot end sessions
        self.tok = console.mint_token(self.b.run_dir, "deploy", 600)
        self.assertEqual(self.req("/api/sessions/revoke", method="POST", body=json.dumps({"id": "others"}))[0], 403)

    def test_retry_needs_a_deploy_session_and_a_connected_app(self):
        self.tok = console.mint_token(self.b.run_dir, "read", 600)
        self.assertEqual(self.req("/api/autodeploy/retry", method="POST", body=json.dumps({"app": "web"}))[0], 403)
        self.tok = console.mint_token(self.b.run_dir, "deploy", 600)
        code, out = self.req("/api/autodeploy/retry", method="POST", body=json.dumps({"app": "web"}))
        self.assertEqual(code, 400)
        self.assertIn("not connected", out["error"])

    def test_tunnel_listener_needs_a_console_host_and_access(self):
        self.assertEqual(self.req("/api/session", via="tunnel")[0], 421)          # loopback Host on the tunnel
        code, out = self.req("/api/session", host="bridge.example.org", via="tunnel")
        self.assertEqual(code, 403)
        self.assertIn("Cloudflare Access required", out["error"])
        # the same request on loopback but with a Cloudflare header is also refused (defence in depth)
        self.assertEqual(self.b.handle({"method": "GET", "path": "/api/session", "headers": {"Host": "127.0.0.1:7070",
                         "Authorization": f"Bearer {self.tok}"}, "cf": True, "via": "loopback"})[0], 403)

    def test_the_guide_is_readable_by_every_role(self):
        self.tok = console.mint_token(self.b.run_dir, "read", 600)
        code, out = self.req("/api/guide")
        self.assertEqual((code, out["schema"]), (200, "paas.guide/v1"))
        self.assertEqual([s["id"] for s in out["steps"]], ["state", "visitors", "automation", "app", "signin", "backups", "notify"])
        self.assertIn(out["next"], {s["id"] for s in out["steps"]} | {None})

    def test_what_somebody_is_told_of_has_the_same_words_in_the_activity(self):
        log = Path(self.tmp.name) / "state" / "events.jsonl"
        log.write_text("".join(json.dumps({"ts": "2026-12-23T00:00:00Z", **e}) + "\n" for e in (
            {"event": "container.out_of_memory", "app": "shop"}, {"event": "standby.paired"}, {"event": ["x"]}, {"msg": "no event"})))
        code, out = self.req("/api/events")
        self.assertEqual((code, [e.get("said") for e in out["events"]]), (200, ["Out of memory", None, None, None]))

    def test_bodies_are_typed(self):
        code, out = self.req("/api/rollback", method="POST", body=json.dumps({"app": "a", "env": "production", "x": 1}))
        self.assertEqual((code, out["error"]), (400, "bad request: unexpected field 'x'"))
        code, out = self.req("/api/rollback", method="POST", body=json.dumps({"app": ["a"], "env": "production"}))
        self.assertEqual((code, out["error"]), (400, "bad request: field 'app' must be str"))
        code, out = self.req("/api/rollback", method="POST", body="[1]")
        self.assertEqual(code, 400)
        self.assertEqual(console.check_body("/api/backup", {"action": "run"}), None)
        self.assertEqual(console.check_body("/api/nope", {}), "no schema for this route")

    def test_every_post_route_has_a_schema(self):
        self.assertEqual(sorted(set(self.b.POST) - set(console.BODY_SCHEMA)), [])


class Assets(unittest.TestCase):
    """index.html names each asset by its content, so a CDN that rewrites Cache-Control never pins an old app.js."""

    def test_assets_are_named_by_content(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t)
            (d / "app.js").write_text("one")
            (d / "app.css").write_text("css")
            html = b'<link href="/app.css"><script src="/app.js"></script><script src="/flows.js"></script>'
            first = console.versioned(html, d)
            self.assertIn(f'"/app.js?v={console.asset_version(d, "app.js")}"'.encode(), first)
            self.assertIn(b'"/app.css?v=', first)
            self.assertIn(b'"/flows.js"', first)          # missing on disk: left as it was
            (d / "app.js").write_text("two")
            self.assertNotEqual(console.versioned(html, d), first)

    def test_sign_in_screen_knows_the_product(self):
        """The screens before a session cannot call the API, so the page itself carries the product's name."""
        import product
        real = (ROOT / "console" / "index.html").read_bytes()
        self.assertIn(b'<meta name="application-name" content="Console">', real)
        out = console.branded(real)
        want = f'{product.PRODUCT["name"]} {product.PRODUCT["console"]}'.encode()
        self.assertIn(b'<meta name="application-name" content="' + want + b'">', out)
        self.assertIn(b"<title>" + want + b"</title>", out)
        self.assertEqual(console.branded(b"<p>no title</p>"), b"<p>no title</p>")

    def test_every_asset_is_named_by_content_the_lazy_one_too(self):
        """machine.js loads on first use from a meta tag: it must get the same ?v= name as the scripts, or a CDN in
        front could keep serving an old copy."""
        out = console.versioned((ROOT / "console" / "index.html").read_bytes(), ROOT / "console")
        for path in (b"/app.js", b"/flows.js", b"/app.css", b"/machine.js", b"/pages.js", b"/ask.js"):
            self.assertRegex(out, rb'"' + path + rb'\?v=[0-9a-f]+"')
        self.assertIn(b'<meta name="paas-lazy" content="/machine.js?v=', out)
        self.assertNotIn(b'<script src="/machine.js', out)
        self.assertIn(b'<meta name="paas-lazy" content="/pages.js?v=', out)
        self.assertNotIn(b'<script src="/pages.js', out)
        self.assertIn(b'<meta name="paas-lazy" content="/ask.js?v=', out)
        self.assertNotIn(b'<script src="/ask.js', out)


if __name__ == "__main__":
    unittest.main()
