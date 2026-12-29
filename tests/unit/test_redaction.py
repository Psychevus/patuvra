"""What is taken for a key and what is not (R14-96): a name with "task-" in it, a random value of the platform's own."""
import base64
import json
import re
import secrets
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import oidc  # noqa: E402
import redaction  # noqa: E402
import weblogin  # noqa: E402
import webauthn  # noqa: E402
import test_session_credentials as sc  # noqa: E402
import test_team as tt  # noqa: E402

SK = "s" + "k-"
LETTERS = "abcdefghijklmnopqrstuvwxyz"
MIXED = LETTERS + LETTERS.upper() + "0123456789"


def letters(n: int, of: str = MIXED) -> str:
    return "".join(secrets.choice(of) for _ in range(n))


def b64(n: int) -> str:
    return base64.urlsafe_b64encode(secrets.token_bytes(n)).rstrip(b"=").decode()


class Names(unittest.TestCase):
    def test_an_app_keeps_its_name_everywhere(self):
        rid = "7509c37a0782"
        for name in ("task-management-dashboard", "disk-usage-reports-weekly", "risk-assessment-2026-frontend", "desk-customer-k8s-portal-api",
                     "task-reports-20261223-archive-old", SK + "shop-frontend-production"):
            for text in (name, f"{name}.example.com", f"{name}-production-{rid}-web-1", f"paas/{name}/production/web", f"/apps/{name}/paas.toml",
                         f"registry.example.com/{name}:latest", json.dumps({"app": name, "log": f"first\n{name}\tlast"})):
                self.assertEqual(redaction.redact(text), text)

    def test_keys_are_hidden_wherever_they_stand(self):
        u = "123e4567-e89b-12d3-a456-426614174000"
        keys = [SK + letters(48), SK + "proj-" + b64(90), SK + "ant-api03-" + b64(70), SK + "or-v1-" + secrets.token_hex(32),
                SK + secrets.token_hex(16), SK + "lf-" + u, SK + u, SK + letters(20, LETTERS), SK + "a1b2c3d-e4f5g6h-i7j8k9l", "gh" + "p_" + letters(36), "AK" + "IA" + "Z" * 16]
        line = json.dumps("a line\n")[1:-1]
        for key in keys:
            for before in ("", "API_KEY=", '"', "Bearer ", "MY_", line, json.dumps(line)[1:-1], "?key=%22", "\x1b[32m", json.dumps("\x1b[1;31m")[1:-1],
                           json.dumps("\x07")[1:-1]):
                said = redaction.redact(before + key + " after")
                self.assertEqual(said, f"{before}[REDACTED] after")
        for key in keys[:6]:
            self.assertNotIn(key[-12:], redaction.redact("key" + key), key)          # stuck to a word as well

    def test_one_kind_of_key_inside_another(self):
        """A token has `sk-` in it by chance, one in 300 of them. What was taken out of it first left the rest of it, and so with a private key."""
        token = "eyJ" + b64(27) + ".eyJ" + b64(30) + SK + letters(30) + ".sig" + b64(30)
        self.assertEqual(redaction.redact(f"token {token}, then"), "token [REDACTED], then")
        begin, end = ("-----" + x + " EC PRIVATE" + " KEY-----" for x in ("BEGIN", "END"))
        self.assertEqual(redaction.redact(f"{SK}{'0' * 20}{begin}\n{letters(60)}\n{end} then"), "[REDACTED][REDACTED] then")

    def test_what_only_begins_like_one_is_left_alone(self):
        for text in ("eyJhbGciOiJIUzI1NiJ9", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.short", "eyJabc.eyJabcdefghij.eyJabcdefghij.no",
                     "expected -----BEGIN PRIVATE" + " KEY-----, got nothing", "postgres://app@db/shop, postgres://db:5432/shop and mail to a@b", "AGE-PLUGIN-YUBIKEY-"):
            self.assertEqual(redaction.redact(text), text)
            self.assertFalse(redaction.looks_like_a_key(text), text)
        self.assertEqual(redaction.redact("POSTGRES://app:pw@db postgresql://a:b:c@d"), "POSTGRES://app:[REDACTED]@db postgresql://a:[REDACTED]@d")

    def test_what_an_app_prints_cannot_make_it_slow(self):
        for text in (SK * 60000, "x" + SK * 60000 + "_", "xs" + "k-" + "ab-" * 60000 + "_", SK + "abcdefabcdef-" * 15000 + "_",
                     ("x" + SK + "abcdefabcdef-" * 11) * 1500, "eyJ" * 300000, "eyJabcdefghij." * 60000, ("-----BEGIN PRIVATE" + " KEY-----") * 30000,
                     "postgres://" * 80000, "postgres://a:b" * 60000, "postgres://a:b@" * 60000, "AGE-PLUGIN-" * 80000, "AGE-PLUGIN-A-1" * 60000):
            t = time.process_time()
            redaction.redact(text)
            self.assertLess(time.process_time() - t, 2)


class Made(unittest.TestCase):
    """A value the platform makes is never one that its own answers would change."""

    def test_another_one_is_made(self):
        bad, good = "Upsk-" + "k5i49FPEG9Sd7KNxZpPSmTqoPF", "x" * 43
        with mock.patch.object(secrets, "token_urlsafe", side_effect=[bad, bad, good]):
            self.assertEqual(redaction.token(), good)
        raw = [b"AKIA" + b"A" * 28, b"\0" * 20]
        codes = [base64.b32decode("AAAAAK" + "IA" + "B" * 24), b"\1" * 20]
        with mock.patch.object(secrets, "token_bytes", side_effect=codes):
            self.assertEqual(weblogin.new_secret(), base64.b32encode(b"\1" * 20).decode())
        with mock.patch.object(secrets, "token_bytes", side_effect=raw), \
                mock.patch.object(redaction, "looks_like_a_key", side_effect=[False, True, False, False]):      # its hash has the shape
            self.assertEqual(oidc.pkce()[0], webauthn.b64u(raw[1]))

    def test_nothing_that_leaves_is_made_without_it(self):
        """token_urlsafe in a module of accounts, sessions and clients: only for what stays inside, or is too short for a shape."""
        for name in ("console", "mcpremote", "teamapi", "webauthn", "users", "oidc", "weblogin"):
            code = (ROOT / "pctl" / f"{name}.py").read_text()
            for m in re.finditer(r"secrets\.token_urlsafe\((\d*)\)", code):
                self.assertLessEqual(int(m[1] or 32), 16, f"{name}.py: {code[:m.start()].count(chr(10)) + 1}")


class Passkeys(sc._Base):
    def test_a_passkey_whose_id_has_the_shape_works_as_any_other(self):
        key = tt.Authenticator()
        key.cred_id = webauthn.unb64u("AAAA" + "sk" + "-" + "Ab1" * 12)
        shown = webauthn.b64u(key.cred_id)
        self.assertIn(SK, shown)
        _, admin = self.join_with_passkey(self.admin_token, key)
        code, me = self.req("/api/account", tok=admin)
        self.assertEqual((code, [k["id"] for k in me["user"]["passkeys"]]), (200, [shown]))
        code, beg = self.req("/api/account/passkey/begin", "POST", tok=admin)
        self.assertEqual((code, [c["id"] for c in beg["options"]["excludeCredentials"]]), (200, [shown]))
        self.assertEqual(webauthn.request_options("x.test", "c", [shown])["allowCredentials"][0]["id"], shown)
        self.assertNotIn("Ab1Ab1", redaction.redact(f"{SK}{'Ab1' * 12}Z"))             # that id, not everything like it


if __name__ == "__main__":
    unittest.main()
