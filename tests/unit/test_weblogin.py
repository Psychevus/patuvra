"""Web sign-in for Bridge (pctl/weblogin.py, docs/access.md "Web sign-in"): TOTP, password, limits, and the
broker's separation of web sessions from every other way in."""
import base64
import http.client
import json
import os
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock
from http.server import ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "pctl"))
import brokeraccess as ba  # noqa: E402
import console  # noqa: E402
import pctl  # noqa: E402
import safefs  # noqa: E402
import weblogin as wl  # noqa: E402

NOBODY = 65534
RFC_SECRET = base64.b32encode(b"12345678901234567890").decode()   # the RFC 6238 SHA-1 test seed


def brief(r):
    """A /api/session reply without the parts that change on every run (its id and end time)."""
    return r[0], {k: v for k, v in r[1].items() if k not in ("id", "expires")}


class Totp(unittest.TestCase):
    def test_rfc6238_sha1_vectors(self):
        for t, want in ((59, "94287082"), (1111111109, "07081804"), (1111111111, "14050471"),
                        (1234567890, "89005924"), (2000000000, "69279037"), (20000000000, "65353130")):
            self.assertEqual(wl.code_at(RFC_SECRET, t // 30, digits=8), want, t)

    def test_one_step_of_skew_and_never_twice(self):
        s, now = wl.new_secret(), 1_800_000_000.0
        cur = int(now // 30)
        for d in (-1, 0, 1):
            self.assertEqual(wl.match_step(s, wl.code_at(s, cur + d), now), cur + d)
        for d in (-2, 2):
            self.assertIsNone(wl.match_step(s, wl.code_at(s, cur + d), now))
        self.assertIsNone(wl.match_step(s, wl.code_at(s, cur), now, last_step=cur))      # replay
        self.assertIsNone(wl.match_step(s, wl.code_at(s, cur - 1), now, last_step=cur))  # older than the last one
        for bad in ("", "12345", "1234567", "abcdef", None):
            self.assertIsNone(wl.match_step(s, bad, now))

    def test_secret_is_160_bits_and_uri_carries_parameters(self):
        s = wl.new_secret()
        self.assertEqual(len(wl._key(s)), 20)
        uri = wl.otpauth_uri(s, "panel.example.org", "My Console")
        self.assertTrue(uri.startswith("otpauth://totp/My%20Console:panel.example.org?secret="))
        self.assertIn("digits=6", uri)
        self.assertIn("period=30", uri)


class Password(unittest.TestCase):
    def test_scrypt_record_and_checks(self):
        rec = wl.hash_password("correct horse battery")
        self.assertEqual((rec["alg"], rec["n"], rec["r"], rec["p"]), ("scrypt", 2 ** 15, 8, 1))
        self.assertTrue(wl.verify_password(rec, "correct horse battery"))
        self.assertFalse(wl.verify_password(rec, "correct horse batterY"))
        self.assertFalse(wl.verify_password(rec, "x" * 2000))
        self.assertFalse(wl.verify_password({}, "anything"))
        self.assertNotEqual(wl.hash_password("correct horse battery")["salt"], rec["salt"])

    def test_strength(self):
        self.assertIsNotNone(wl.too_weak("short"))
        self.assertIsNotNone(wl.too_weak("aaaaaaaaaaaaaaaa"))
        self.assertIsNone(wl.too_weak("a good long phrase"))
        for pw in ("s3cretword", "zzzzyyyyzzzzyyyy", "Q" * 2000):
            self.assertFalse([w for w in wl.too_weak(pw).split() if w in pw or pw in w], "the reason is printed: it holds nothing of the password")

    def test_host_and_role_are_validated(self):
        with self.assertRaises(wl.WebLoginError):
            wl.configure({}, "not a host")
        with self.assertRaises(wl.WebLoginError):
            wl.configure({}, None)
        st = wl.configure({}, "Panel.Example.org")
        self.assertEqual((st["host"], st["role"], st["enabled"]), ("panel.example.org", "admin", True))
        self.assertFalse(wl.ready(st))


def fast_state(host="panel.example.org", role="admin"):
    old = wl.SCRYPT
    wl.SCRYPT = {"n": 2 ** 10, "r": 8, "p": 1}          # tests only: the record carries its own parameters
    try:
        pw = wl.hash_password("a good long phrase")
    finally:
        wl.SCRYPT = old
    return {"host": host, "role": role, "enabled": True, "password": pw,
            "totp": {"secret": wl.new_secret(), "alg": "SHA1", "digits": 6, "period": 30}}


class Attempts(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.run = Path(self.tmp.name)
        self.st = fast_state()
        self.now = 1_800_000_000.0

    def tearDown(self):
        self.tmp.cleanup()

    def code(self, now=None):
        return wl.code_at(self.st["totp"]["secret"], int((now or self.now) // 30))

    def test_both_factors_and_a_code_only_once(self):
        self.assertTrue(wl.attempt(self.run, self.st, "a", "a good long phrase", self.code(), self.now)["ok"])
        self.assertFalse(wl.attempt(self.run, self.st, "a", "a good long phrase", self.code(), self.now + 1)["ok"])
        self.assertFalse(wl.attempt(self.run, self.st, "a", "wrong phrase here", self.code(self.now + 30), self.now + 30)["ok"])
        self.assertFalse(wl.attempt(self.run, self.st, "a", "a good long phrase", "000000", self.now + 30)["ok"])
        self.assertEqual(wl.attempt(self.run, self.st, "a", "x", "1", self.now + 31)["error"], "wrong password or code")

    def test_one_address_is_blocked_after_five_failures_and_others_are_not(self):
        for i in range(5):
            wl.attempt(self.run, self.st, "bad", "nope nope nope", "000000", self.now + i)
        r = wl.attempt(self.run, self.st, "bad", "a good long phrase", self.code(self.now + 60), self.now + 60)
        self.assertFalse(r["ok"])
        self.assertGreater(r["retry_after"], 3000)
        self.assertTrue(wl.attempt(self.run, self.st, "good", "a good long phrase", self.code(self.now + 60), self.now + 60)["ok"])
        self.assertEqual(wl.limits(self.run, self.now + 61)["blocked_addresses"], 1)

    def test_twenty_failures_from_anywhere_close_it_and_unlock_reopens(self):
        for i in range(20):
            wl.attempt(self.run, self.st, f"c{i}", "nope nope nope", "000000", self.now + i)
        r = wl.attempt(self.run, self.st, "owner", "a good long phrase", self.code(self.now + 60), self.now + 60)
        self.assertTrue(r.get("closed"))
        self.assertGreater(wl.limits(self.run, self.now + 60)["closed_for_seconds"], 3000)
        wl.unlock(self.run)
        self.assertTrue(wl.attempt(self.run, self.st, "owner", "a good long phrase", self.code(self.now + 90), self.now + 90)["ok"])

    def shut(self, n=20):
        """What anybody on the internet can do: wrong passwords from a few addresses."""
        for i in range(n):
            wl.attempt(self.run, self.st, f"203.0.113.{i // 4}", "nope nope nope", "000000", self.now + i)

    def right(self, client, at):
        return wl.attempt(self.run, self.st, client, "a good long phrase", self.code(self.now + at), self.now + at)

    def test_what_nobody_can_guess_is_not_closed_and_does_not_close(self):
        """Twenty wrong passwords an hour kept the owner out for as long as somebody went on, with the passkey too."""
        self.shut()
        self.assertTrue(self.right("198.51.100.9", 60)["closed"])
        self.assertIsNone(wl.limited(self.run, "198.51.100.9", self.now + 60, guess=False))
        self.assertTrue(wl.guarded(self.run, "198.51.100.9", lambda rt: {"ok": True}, self.now + 61, guess=False)["ok"])
        wl.unlock(self.run)
        with unittest.mock.patch.object(wl, "KEPT", 25):
            self.shut(19)
            for i in range(60):                        # worthless passkeys close nothing, and hide no wrong password either
                r = wl.guarded(self.run, f"192.0.2.{i}", lambda rt: {"ok": False, "error": "no"}, self.now + 30, guess=False)
                self.assertNotIn("closes", r)
            self.assertFalse(wl.limits(self.run, self.now + 60)["closed_for_seconds"])
            self.assertTrue(wl.attempt(self.run, self.st, "192.0.2.200", "nope nope nope", "1", self.now + 40)["closes"])
        wl.unlock(self.run)
        for i in range(30):
            wl.guarded(self.run, f"192.0.2.{i}", lambda rt: {"ok": False, "error": "no"}, self.now + 50, guess=False)
        self.assertNotIn("closes", wl.attempt(self.run, self.st, "192.0.2.200", "nope nope nope", "1", self.now + 51), "one wrong password")

    def test_an_address_somebody_signed_in_from_may_still_use_a_password(self):
        self.assertTrue(self.right("198.51.100.9", -90)["ok"])
        self.shut()
        self.assertTrue(self.right("198.51.100.10", 60)["closed"], "an address nobody has signed in from")
        self.assertTrue(self.right("198.51.100.9", 60)["ok"])
        for i in range(5):                             # and there it is guarded as every address is
            r = wl.attempt(self.run, self.st, "198.51.100.9", "nope nope nope", "1", self.now + 70 + i)
            self.assertNotIn("closes", r, "it is closed already: said once")
        self.assertIn("this address", self.right("198.51.100.9", 120)["error"])
        self.assertIn("198.51.100.9", wl._rt_load(self.run, self.now + 29 * 86400)["known"])
        self.assertEqual(wl._rt_load(self.run, self.now + 31 * 86400)["known"], {})

    def test_an_unlock_forgets_no_address(self):
        self.right("198.51.100.9", 0)
        with unittest.mock.patch.object(wl.time, "time", return_value=self.now + 1):
            wl.unlock(self.run)
        self.shut()
        self.assertTrue(self.right("198.51.100.9", 60)["ok"])

    def test_one_line_of_the_internet_is_one_address(self):
        for i in range(5):
            wl.attempt(self.run, self.st, f"2001:db8:1:2:{i}::{i + 1}", "nope nope nope", "1", self.now + i)
        self.assertIn("this address", self.right("2001:db8:1:2:ffff::9", 60)["error"])
        self.assertTrue(self.right("2001:db8:1:3::9", 60)["ok"])
        self.assertEqual([wl.address(a) for a in ("203.0.113.7", "::ffff:203.0.113.7", "2001:db8::1", "loopback", "", None)],
                         ["203.0.113.7", "203.0.113.7", "2001:db8::/64", "loopback", "unknown", "unknown"])
        for i in range(3):                             # no address at all: nobody's, so never a known one
            self.assertNotIn("unknown", wl._rt_load(self.run, self.now + 90)["known"])
            self.right("", 90 + 30 * i)

    def test_the_lists_stay_short(self):
        with unittest.mock.patch.object(wl, "KEPT", 10):
            for i in range(30):
                wl.guarded(self.run, f"192.0.2.{i}", lambda rt: {"ok": True}, self.now + i, guess=False)
                for _ in range(5):
                    wl.guarded(self.run, f"203.0.113.{i}", lambda rt: {"ok": False}, self.now + i, guess=False)
            rt = wl._rt_load(self.run, self.now + 30)
        self.assertEqual((len(rt["known"]), len(rt["fails"]), len(rt["blocked"])), (10, 10, 10))
        self.assertIn("192.0.2.29", rt["known"])
        self.assertIn("203.0.113.29", rt["blocked"], "the newest are kept")

    def test_after_roots_unlock_bridges_user_still_reads_the_used_codes(self):
        """`pctl access web unlock` left the file closed to Bridge's own user: the doctor said that Bridge could not reach a file
        it needs, and a code typed just before was good once more."""
        d = self.run / "console"
        d.mkdir()
        try:
            os.setxattr(d, ba.ACCESS, ba.access_acl(0o700, NOBODY, 7))
            os.setxattr(d, ba.DEFAULT, ba.default_acl(NOBODY))
        except OSError:
            self.skipTest("no ACLs on this file system")
        with unittest.mock.patch.object(safefs, "SHARED", {self.run}):
            self.assertTrue(wl.attempt(self.run, self.st, "a", "a good long phrase", self.code(), self.now)["ok"])
            with unittest.mock.patch.object(wl.time, "time", return_value=self.now):
                wl.unlock(self.run)
        self.assertEqual(ba.group_perm(wl._rt_path(self.run), NOBODY), 6)
        self.assertFalse(wl.attempt(self.run, self.st, "a", "a good long phrase", self.code(), self.now + 1)["ok"])

    def test_limits_expire(self):
        for i in range(5):
            wl.attempt(self.run, self.st, "bad", "nope nope nope", "000000", self.now + i)
        later = self.now + 3700
        self.assertTrue(wl.attempt(self.run, self.st, "bad", "a good long phrase", self.code(later), later)["ok"])

    def test_state_file_is_root_only(self):
        p = self.run / "weblogin.json"
        wl.save(self.st, p)
        self.assertEqual(p.stat().st_mode & 0o777, 0o600)
        self.assertEqual(wl.load(p)["host"], "panel.example.org")


class BrokerWebSignIn(unittest.TestCase):
    HOST = "panel.example.org"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = self.tmp.name
        conf = Path(t) / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{t}/state"\nrun_dir = "{t}/run"\nmemory_budget = "1g"\ndomain = "poc.test"\n')
        os.environ["PAAS_CONF"] = str(conf)
        os.environ["PAAS_DOCKER_DAEMON_JSON"] = str(Path(t) / "nodaemon.json")
        (Path(t) / "state").mkdir()
        self.real_ctx = pctl.Ctx
        pctl.Ctx = lambda path=None: self.real_ctx(conf)
        self.st = fast_state(self.HOST)
        import users
        self.users, self.saved_users = users, users.STATE
        users.STATE = Path(t) / "users" / "users.json"
        self.b = console.Broker(pctl, None, {"127.0.0.1:7070"}, wg_state=lambda: {}, web_state=lambda: self.st)

    def tearDown(self):
        pctl.Ctx = self.real_ctx
        self.users.STATE = self.saved_users
        os.environ.pop("PAAS_CONF", None)
        self.tmp.cleanup()

    def req(self, path, method="GET", tok=None, host=HOST, via="tunnel", body=None, origin=None):
        h = {"Host": host, "Content-Type": "application/json", "Cf-Connecting-Ip": "198.51.100.7",
             **({"Authorization": f"Bearer {tok}"} if tok else {}), **({"Origin": origin} if origin else {})}
        code, out = self.b.handle({"method": method, "path": path, "query": {}, "headers": h,
                                   "body": json.dumps(body or {}) if method == "POST" else "", "via": via})
        return code, json.loads(out)

    def login(self, password="a good long phrase", code=None, step_offset=0):
        code = code or wl.code_at(self.st["totp"]["secret"], int(time.time() // 30) + step_offset)
        return self.req("/api/session/login", "POST", body={"password": password, "code": code})

    def test_page_asks_for_sign_in_and_a_good_sign_in_gives_a_web_session(self):
        self.assertEqual(self.req("/api/session/access", "POST"),
                         (401, {"error": "sign in first", "login": True,
                                "methods": {"password": True, "passkey": False, "sso": None, "owner": True}}))
        code, out = self.login()
        self.assertEqual(code, 200, out)
        self.assertEqual((out["role"], out["expires_in"]), ("admin", 3600))
        self.assertEqual(brief(self.req("/api/session", tok=out["token"])), (200, {"role": "admin", "via": "web", "web": True}))
        self.assertTrue(console.list_tokens(self.b.run_dir)[0]["web"])

    def test_wrong_factors_and_replays_are_refused(self):
        self.assertEqual(self.login(password="not the phrase!")[0], 401)
        self.assertEqual(self.login(code="000000")[0], 401)
        self.assertEqual(self.login(step_offset=-1)[0], 200)
        self.assertEqual(self.login(step_offset=-1)[0], 401)            # the same code twice

    def test_half_a_character_is_bad_json(self):
        """An invitation of "\\ud800" was an internal error: the text can be neither stored nor sent."""
        self.assertEqual(self.req("/api/session/invite", "POST", body={"token": "\ud800"}), (400, {"error": "bad request: invalid JSON"}))
        self.assertNotEqual(self.req("/api/session/invite", "POST", body={"token": "\U0001f600"})[1], {"error": "bad request: invalid JSON"})

    def test_a_page_that_asks_for_no_number(self):
        for said, n in ((None, 200), ("5", 5), ("0", 1), ("-3", 1), ("999999", 1000)):
            self.assertEqual(console.count({} if said is None else {"n": said}, "n", 200, 1000), n)
        tok = console.mint_token(self.b.run_dir, "read", 600)
        for bad in ("x", "", "1e999", "9" * 40, "\u0665"):
            out = self.b.handle({"method": "GET", "path": "/api/events", "query": {"limit": bad}, "body": "", "via": "loopback",
                                 "headers": {"Host": "127.0.0.1:7070", "Authorization": f"Bearer {tok}"}})
            self.assertEqual(out[0], 400, (bad, out[1]))

    def test_not_set_up_yet(self):
        del self.st["password"]
        self.assertEqual(self.login()[0], 503)

    def test_web_tokens_stay_on_the_web_host_and_other_tokens_stay_off_it(self):
        web = self.login()[1]["token"]
        cli = console.mint_token(self.b.run_dir, "admin", 600)
        dev = console.mint_token(self.b.run_dir, "admin", 600, device="laptop")
        self.assertEqual(self.req("/api/session", tok=cli)[0], 401)
        self.assertEqual(self.req("/api/session", tok=dev)[0], 401)
        loop = dict(host="127.0.0.1:7070", via="loopback")
        self.assertEqual(self.req("/api/session", tok=web, **loop)[0], 401)
        self.assertEqual(self.req("/api/session", tok=dev, **loop)[0], 401)       # device tokens are not for SSH either
        self.assertEqual(brief(self.req("/api/session", tok=cli, **loop)), (200, {"role": "admin", "via": "ssh"}))

    def test_role_and_off_apply_at_once(self):
        tok = self.login()[1]["token"]
        self.st["role"] = "read"
        self.assertEqual(brief(self.req("/api/session", tok=tok)), (200, {"role": "read", "via": "web", "web": True}))
        self.assertEqual(self.req("/api/backup", "POST", tok=tok, body={"action": "run"})[0], 403)
        self.st["enabled"] = False
        self.assertEqual(self.req("/api/session", tok=tok)[0], 403)
        self.assertEqual(self.login()[0], 403)

    def test_sign_out_ends_the_session(self):
        tok = self.login()[1]["token"]
        self.assertEqual(self.req("/api/session/logout", "POST", tok=tok), (200, {"ok": True}))
        self.assertEqual(self.req("/api/session", tok=tok)[0], 401)

    def test_cross_origin_and_other_hosts_on_the_tunnel_are_refused(self):
        self.assertEqual(self.req("/api/session/login", "POST", origin="https://evil.example",
                                  body={"password": "a", "code": "1"})[0], 403)
        self.assertEqual(self.req("/api/session", host="other.example.org")[0], 421)
        self.assertEqual(self.req("/api/session/login", "POST", host="127.0.0.1:7070", via="loopback",
                                  body={"password": "a", "code": "1"})[0], 404)
        self.assertEqual(self.req("/api/session/login", "POST", body={"password": "a", "code": "1", "x": 1})[0], 400)

    def test_failures_from_one_address_block_it(self):
        for _ in range(5):
            self.login(code="000000")
        code, out = self.login()
        self.assertEqual(code, 429)
        self.assertIn("retry_after", out)


class FrontOverTheTunnel(unittest.TestCase):
    """The front answers plain-HTTP visitors with a redirect (GET) or a refusal, and marks every tunnel
    response HTTPS-only and not for indexing."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        (Path(self.tmp.name) / "index.html").write_text("<!doctype html><title>t</title>")
        handler = console._http_handler(lambda req, conn=None: (200, b'{"ok": true}'), lambda: {"allowed_hosts": ["panel.example.org"]},
                                        Path(self.tmp.name), lambda: None, lambda p, s: None, via="tunnel")
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.tmp.cleanup()

    def fetch(self, method, path, scheme):
        c = http.client.HTTPConnection("127.0.0.1", self.srv.server_address[1], timeout=5)
        c.request(method, path, body="{}" if method == "POST" else None,
                  headers={"Host": "panel.example.org", "Cf-Visitor": json.dumps({"scheme": scheme}),
                           "Content-Type": "application/json"})
        r = c.getresponse()
        r.read()
        c.close()
        return r

    def test_plain_http_is_redirected_or_refused(self):
        r = self.fetch("GET", "/?k=x", "http")
        self.assertEqual((r.status, r.getheader("Location")), (308, "https://panel.example.org/"))
        self.assertEqual(self.fetch("POST", "/api/session/login", "http").status, 403)

    def test_https_responses_carry_hsts_and_noindex(self):
        r = self.fetch("GET", "/", "https")
        self.assertEqual(r.status, 200)
        self.assertEqual(r.getheader("Strict-Transport-Security"), "max-age=31536000")
        self.assertEqual(r.getheader("X-Robots-Tag"), "noindex, nofollow")


if __name__ == "__main__":
    unittest.main()
