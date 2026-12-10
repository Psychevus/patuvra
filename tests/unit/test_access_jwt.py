"""Cloudflare Access verification at the origin: real RS256 tokens signed with a throwaway key."""
import base64
import json
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import access  # noqa: E402

TEAM, AUD = "acme.cloudflareaccess.com", "a" * 64


def b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


@unittest.skipUnless(shutil.which("openssl"), "openssl required")
class TestAccessJwt(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        t = Path(cls.tmp.name)
        for name in ("good", "evil"):
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(t / f"{name}.key"),
                            "-out", str(t / f"{name}.crt"), "-days", "2", "-subj", "/CN=test"], capture_output=True, check=True)
        cls.t = t
        cls.fetch = staticmethod(lambda team: {"k1": access._pubkey_from_cert((t / "good.crt").read_text())})

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def setUp(self):
        access._certs.clear()

    def tok(self, key="good", kid="k1", alg="RS256", **claims):
        now = int(time.time())
        c = {"aud": [AUD], "iss": f"https://{TEAM}", "email": "Owner@Example.com", "exp": now + 600, "iat": now, "nbf": now - 5, **claims}
        head = b64(json.dumps({"alg": alg, "kid": kid}).encode()) + "." + b64(json.dumps(c).encode())
        sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", str(self.t / f"{key}.key")], input=head.encode(),
                             capture_output=True, check=True).stdout
        return head + "." + b64(sig)

    def ok(self, t):
        return access.verify(t, TEAM, AUD, fetch=self.fetch)

    def bad(self, t, why):
        with self.assertRaises(access.AccessError) as cm:
            self.ok(t)
        self.assertIn(why, str(cm.exception))

    def test_valid_token(self):
        self.assertEqual(self.ok(self.tok())["email"], "owner@example.com")

    def test_rejections(self):
        self.bad(self.tok(key="evil"), "signature")                       # signed by someone else
        self.bad(self.tok(aud=["b" * 64]), "another application")
        self.bad(self.tok(iss="https://evil.cloudflareaccess.com"), "another team")
        self.bad(self.tok(exp=int(time.time()) - 120), "expired")
        self.bad(self.tok(nbf=int(time.time()) + 600), "not yet valid")
        self.bad(self.tok(kid="k9"), "unknown key")
        self.bad(self.tok(alg="none"), "algorithm")
        self.bad(self.tok(email=""), "email")
        good = self.tok().split(".")
        forged = b64(json.dumps({"aud": [AUD], "iss": f"https://{TEAM}", "email": "attacker@evil.example", "exp": 9999999999}).encode())
        self.bad(".".join([good[0], forged, good[2]]), "signature")      # payload swapped, signature kept
        self.bad("", "malformed")
        with self.assertRaises(access.AccessError):
            access.verify(self.tok(), "evil.example.com", AUD, fetch=self.fetch)   # team not *.cloudflareaccess.com

    def test_fail_closed_when_certs_unavailable(self):
        def down(team):
            raise OSError("network down")
        with self.assertRaises(access.AccessError):
            access.verify(self.tok(), TEAM, AUD, fetch=down)

    def test_origin_allow_list(self):
        conf = {"access_admin": ["owner@example.com"], "access_read": ["friend@example.com"]}
        self.assertEqual(access.role_for("OWNER@example.com", conf), "admin")
        self.assertEqual(access.role_for("friend@example.com", conf), "read")
        self.assertIsNone(access.role_for("stranger@example.com", conf))


if __name__ == "__main__":
    unittest.main()
