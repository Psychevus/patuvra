"""Outside-in watch (pctl/watch.py): explanations without network access."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "pctl"))
import watch  # noqa: E402


class Watch(unittest.TestCase):
    def test_unresolvable_host_is_explained(self):
        r = watch.check("nothing-here.invalid", timeout=2)
        self.assertFalse(r["ok"])
        self.assertIn("does not resolve", r["problems"][0])

    def test_provider_signatures_are_explained(self):
        signs = dict(watch.PROVIDER_SIGNS)
        self.assertIn("disabled this deployment", signs["DEPLOYMENT_DISABLED"])
        self.assertIn("tunnel", signs["Error 1033"])

    def test_one_family_broken_is_a_problem(self):
        p = watch.family_problems("x.example", {"4": {"status": 200}, "6": {"error": "TimeoutError"}})
        self.assertEqual(len(p), 1)
        self.assertIn("works over IPv4 but not over IPv6", p[0])
        self.assertEqual(watch.family_problems("x.example", {"4": {"status": 200}, "6": {"status": 301}}), [])
        self.assertEqual(watch.family_problems("x.example", {"4": {"status": 200}, "6": {"untested": "no route"}}), [])
        both_down = {"4": {"error": "TimeoutError"}, "6": {"error": "TimeoutError"}}
        self.assertEqual(watch.family_problems("x.example", both_down), [])     # reported once, by the main check

    def test_test_domains_are_never_probed(self):
        self.assertEqual(watch.check_all([]), [])

    def test_a_file_host_is_checked_at_its_watch_path(self):
        seen, orig = {}, watch.check
        try:
            watch.check = lambda h, t=6.0, p="/": seen.setdefault(h, p)
            watch.check_all(["media.example.org", "www.example.org"], paths={"media.example.org": "/branding/logo.svg"})
        finally:
            watch.check = orig
        self.assertEqual(seen, {"media.example.org": "/branding/logo.svg", "www.example.org": "/"})


class FakeHTTPS:
    """http.client.HTTPSConnection stand-in: path -> (status, headers)."""
    answers: dict = {}

    def __init__(self, host, port=443, timeout=None, context=None):
        self.sock = None

    def request(self, method, path, headers=None):
        self.path = path

    def getresponse(self):
        status, headers = FakeHTTPS.answers[self.path]

        class R:
            def read(self, n=-1):
                return b""

            def getheader(self, k, default=None):
                return {h.lower(): v for h, v in headers.items()}.get(k.lower(), default)
        r = R()
        r.status, r.headers = status, headers
        return r

    def close(self):
        pass


class Answers(unittest.TestCase):
    def setUp(self):
        self.orig = (watch.http.client.HTTPSConnection, watch.socket.getaddrinfo)
        watch.http.client.HTTPSConnection = FakeHTTPS
        watch.socket.getaddrinfo = lambda h, p, type=None: [(2, 1, 6, "", ("192.0.2.1", 443))]

    def tearDown(self):
        watch.http.client.HTTPSConnection, watch.socket.getaddrinfo = self.orig

    def test_a_site_behind_a_login_is_up(self):
        FakeHTTPS.answers = {"/": (401, {"WWW-Authenticate": 'Basic realm="demo"'})}
        r = watch.check("demo.example.org")
        self.assertTrue(r["ok"])
        self.assertEqual(r["login"], "Basic")
        FakeHTTPS.answers = {"/": (401, {})}            # no challenge: a refusal, not a login
        self.assertFalse(watch.check("demo.example.org")["ok"])

    def test_login_gate_needs_the_page_and_a_refusing_api(self):
        FakeHTTPS.answers = {"/": (200, {}), "/api/overview": (401, {})}
        self.assertTrue(watch.login_gate("panel.example.org")["ok"])
        FakeHTTPS.answers = {"/": (200, {}), "/api/overview": (200, {})}      # an open console
        g = watch.login_gate("panel.example.org")
        self.assertFalse(g["ok"])
        self.assertIn("answers HTTP 200 without a session", g["problems"][0])


if __name__ == "__main__":
    unittest.main()
