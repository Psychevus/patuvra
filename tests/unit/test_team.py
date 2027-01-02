"""Accounts on the web sign-in address (docs/team.md): signatures, QR codes, passkeys, invitations, roles, single
sign-on, and the broker's routes for them. Passkeys are made by a small software authenticator here (ES256 in plain
Python; Ed25519 and RSA with OpenSSL when it is installed); single sign-on talks to a provider played by the test."""
import base64
import contextlib
import hashlib
import io
import json
import os
import secrets
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import console  # noqa: E402
import oidc  # noqa: E402
import pctl  # noqa: E402
import qr  # noqa: E402
import signatures as sg  # noqa: E402
import teamapi  # noqa: E402
import users as us  # noqa: E402
import webauthn as wa  # noqa: E402
import weblogin as wl  # noqa: E402

HOST = "panel.example.org"
ORIGIN = f"https://{HOST}"
OPENSSL = shutil.which("openssl")


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def cbor(v) -> bytes:
    """Enough CBOR to play an authenticator."""
    def head(major, n):
        if n < 24:
            return bytes([major << 5 | n])
        for info, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
            if n < 1 << (8 * size):
                return bytes([major << 5 | info]) + n.to_bytes(size, "big")
    if isinstance(v, bool):
        return b"\xf5" if v else b"\xf4"
    if isinstance(v, int):
        return head(0, v) if v >= 0 else head(1, -1 - v)
    if isinstance(v, bytes):
        return head(2, len(v)) + v
    if isinstance(v, str):
        return head(3, len(v.encode())) + v.encode()
    if isinstance(v, list):
        return head(4, len(v)) + b"".join(cbor(x) for x in v)
    if isinstance(v, dict):
        return head(5, len(v)) + b"".join(cbor(k) + cbor(x) for k, x in v.items())
    raise TypeError(v)


def es256_sign(d: int, msg: bytes) -> bytes:
    e = int.from_bytes(hashlib.sha256(msg).digest(), "big")
    while True:
        k = secrets.randbelow(sg.N - 1) + 1
        r = sg._affine_x(sg._jmul(k, sg.G)) % sg.N
        s = pow(k, -1, sg.N) * (e + r * d) % sg.N
        if r and s:
            break

    def der_int(x):
        b = x.to_bytes(33, "big").lstrip(b"\0")
        b = b"\0" + b if b[0] & 0x80 else b
        return b"\x02" + bytes([len(b)]) + b
    body = der_int(r) + der_int(s)
    return b"\x30" + bytes([len(body)]) + body


class Authenticator:
    """A passkey provider: one ES256 credential, user verification always done."""

    def __init__(self, rp_id=HOST):
        self.rp_id, self.d = rp_id, secrets.randbelow(sg.N - 1) + 1
        x, y, z = sg._jmul(self.d, sg.G)
        zi = pow(z, -1, sg.P)
        self.x, self.y = (x * zi * zi % sg.P).to_bytes(32, "big"), (y * zi * zi * zi % sg.P).to_bytes(32, "big")
        self.cred_id, self.count, self.handle = secrets.token_bytes(32), 0, None

    def _ad(self, flags, attested=False):
        out = hashlib.sha256(self.rp_id.encode()).digest() + bytes([flags]) + struct.pack(">I", self.count)
        if attested:
            key = {1: 2, 3: -7, -1: 1, -2: self.x, -3: self.y}
            out += b"\0" * 16 + struct.pack(">H", len(self.cred_id)) + self.cred_id + cbor(key)
        return out

    def create(self, options, origin=ORIGIN, flags=0x45):
        self.handle = options["user"]["id"]
        cd = json.dumps({"type": "webauthn.create", "challenge": options["challenge"], "origin": origin}).encode()
        att = cbor({"fmt": "none", "attStmt": {}, "authData": self._ad(flags, attested=True)})
        return {"id": b64u(self.cred_id), "type": "public-key",
                "response": {"clientDataJSON": b64u(cd), "attestationObject": b64u(att), "transports": ["internal"]}}

    def get(self, options, origin=ORIGIN, flags=0x05, bump=1):
        self.count += bump
        cd = json.dumps({"type": "webauthn.get", "challenge": options["challenge"], "origin": origin}).encode()
        ad = self._ad(flags)
        sig = es256_sign(self.d, ad + hashlib.sha256(cd).digest())
        return {"id": b64u(self.cred_id), "type": "public-key",
                "response": {"clientDataJSON": b64u(cd), "authenticatorData": b64u(ad), "signature": b64u(sig),
                             "userHandle": self.handle}}


class Signatures(unittest.TestCase):
    def test_es256_round_trip_and_tampering(self):
        a = Authenticator()
        msg = b"bridge"
        sig = es256_sign(a.d, msg)
        self.assertTrue(sg.es256_verify(a.x, a.y, msg, sig))
        self.assertFalse(sg.es256_verify(a.x, a.y, msg + b"!", sig))
        self.assertFalse(sg.es256_verify(a.y, a.x, msg, sig))                 # not a point on the curve
        self.assertFalse(sg.es256_verify(a.x, a.y, msg, sig + b"\0"))         # not strict DER
        r, s = sg.der_to_rs(sig)
        self.assertTrue(sg.es256_verify(a.x, a.y, msg, r.to_bytes(32, "big") + s.to_bytes(32, "big"), der=False))

    @unittest.skipUnless(OPENSSL, "openssl not installed")
    def test_matches_openssl_for_all_three_algorithms(self):
        with tempfile.TemporaryDirectory() as t:
            run = lambda c: subprocess.run(c, shell=True, check=True, capture_output=True, cwd=t).stdout  # noqa: E731
            Path(t, "m").write_bytes(b"signed by openssl")
            run("openssl ecparam -name prime256v1 -genkey -noout -out ec.pem")
            pub = run("openssl ec -in ec.pem -pubout -outform DER")[-64:]
            self.assertTrue(sg.es256_verify(pub[:32], pub[32:], b"signed by openssl", run("openssl dgst -sha256 -sign ec.pem m")))
            run("openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa.pem")
            n = int(run("openssl rsa -in rsa.pem -noout -modulus").decode().split("=")[1], 16)
            self.assertTrue(sg.rs256_verify(n, 65537, b"signed by openssl", run("openssl dgst -sha256 -sign rsa.pem m")))
            self.assertFalse(sg.rs256_verify(n, 65537, b"signed by someone", run("openssl dgst -sha256 -sign rsa.pem m")))
            run("openssl genpkey -algorithm ed25519 -out ed.pem")
            edpub = run("openssl pkey -in ed.pem -pubout -outform DER")[-32:]
            self.assertTrue(sg.ed25519_verify(edpub, b"signed by openssl", run("openssl pkeyutl -sign -rawin -inkey ed.pem -in m")))


class QrCodes(unittest.TestCase):
    # matrices checked module by module against a reference encoder (python-qrcode 8, level M, same mask) and decoded
    # by OpenCV when this encoder was written; these digests keep them from drifting
    GOLDEN = {("hello", 0): "99ccedcf0d"}

    def bits(self, m):
        return hashlib.sha256("".join("1" if v else "0" for row in m for v in row).encode()).hexdigest()

    def test_structure(self):
        m = qr.matrix("otpauth://totp/Bridge:dana%40example.com?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Bridge")
        n = len(m)
        self.assertEqual((n - 17) % 4, 0)
        for x0, y0 in ((0, 0), (n - 7, 0), (0, n - 7)):                    # the three finder patterns
            ring = [m[y0][x0 + i] for i in range(7)] + [m[y0 + 6][x0 + i] for i in range(7)]
            self.assertTrue(all(ring))
            self.assertTrue(all(m[y0 + 2 + j][x0 + 2 + i] for i in range(3) for j in range(3)))
        self.assertTrue(m[n - 8][8])                                       # the dark module
        self.assertEqual([m[6][i] for i in range(8, n - 8)], [i % 2 == 0 for i in range(8, n - 8)])   # timing
        svg = qr.svg("x")
        self.assertTrue(svg.startswith("<svg") and "script" not in svg)
        self.assertTrue(qr.data_uri("x").startswith("data:image/svg+xml;base64,"))

    def test_known_matrices(self):
        self.assertEqual(self.bits(qr.matrix("hello", 0))[:10], self.GOLDEN[("hello", 0)])
        with self.assertRaises(qr.QrError):
            qr.matrix("x" * 2000)


class Passkeys(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.run_dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def register(self, a, **kw):
        cid, ch = wa.new_challenge(self.run_dir, "invite")
        opts = wa.creation_options(HOST, "Bridge", b"handle-1", "dana@example.com", "Dana", ch, [])
        rec = wa.take_challenge(self.run_dir, cid, "invite")
        return wa.verify_registration(a.create(opts, **kw), rp_id=HOST, origin=ORIGIN, challenge=rec["challenge"])

    def assertion(self, a, stored, **kw):
        cid, ch = wa.new_challenge(self.run_dir, "signin")
        opts = wa.request_options(HOST, ch)
        rec = wa.take_challenge(self.run_dir, cid, "signin")
        return wa.verify_assertion(a.get(opts, **{k: v for k, v in kw.items() if k in ("origin", "flags", "bump")}),
                                   stored, rp_id=kw.get("rp_id", HOST), origin=ORIGIN, challenge=rec["challenge"])

    def test_register_then_sign_in(self):
        a = Authenticator()
        cred = self.register(a)
        self.assertEqual((cred["alg"], cred["id"]), ("ES256", b64u(a.cred_id)))
        self.assertEqual(self.assertion(a, cred)["sign_count"], 1)

    def test_refusals(self):
        a = Authenticator()
        with self.assertRaisesRegex(wa.WebAuthnError, "another site"):
            self.register(a, origin="https://evil.example")
        with self.assertRaisesRegex(wa.WebAuthnError, "verify the person"):
            self.register(a, flags=0x41)                                   # present, not verified
        cred = self.register(a)
        with self.assertRaisesRegex(wa.WebAuthnError, "another site"):
            self.assertion(a, cred, rp_id="other.example.org")
        cred["sign_count"] = 5
        with self.assertRaisesRegex(wa.WebAuthnError, "backwards"):
            self.assertion(a, cred)
        cred["sign_count"] = 0
        other = Authenticator()
        other.cred_id = a.cred_id
        with self.assertRaisesRegex(wa.WebAuthnError, "signature"):
            self.assertion(other, cred)

    def test_challenges_work_once_and_for_their_purpose(self):
        cid, _ = wa.new_challenge(self.run_dir, "signin")
        with self.assertRaises(wa.WebAuthnError):
            wa.take_challenge(self.run_dir, cid, "invite")
        cid, _ = wa.new_challenge(self.run_dir, "signin")
        wa.take_challenge(self.run_dir, cid, "signin")
        with self.assertRaises(wa.WebAuthnError):
            wa.take_challenge(self.run_dir, cid, "signin")
        cid, _ = wa.new_challenge(self.run_dir, "signin", now=time.time() - 600)
        with self.assertRaises(wa.WebAuthnError):
            wa.take_challenge(self.run_dir, cid, "signin")

    def test_one_address_cannot_push_out_the_others(self):
        """A few hundred begun and never finished took everybody else's passkey request away while they looked for their finger."""
        mine, _ = wa.new_challenge(self.run_dir, "signin", client="198.51.100.9")
        page, _ = wa.new_challenge(self.run_dir, "invite")                                   # not everybody can begin one of these
        for _ in range(600):
            last, _ = wa.new_challenge(self.run_dir, "signin", client="203.0.113.7")
        for cid, purpose in ((mine, "signin"), (page, "invite"), (last, "signin")):
            self.assertTrue(wa.take_challenge(self.run_dir, cid, purpose))

    def test_cbor_limits(self):
        with self.assertRaises(wa.WebAuthnError):
            wa.cbor_one(b"\x9f\x01\xff")                                     # indefinite length
        with self.assertRaises(wa.WebAuthnError):
            wa.cbor_one(cbor({1: 2}) + b"\0")
        self.assertEqual(wa.cbor_one(cbor({"a": [1, -2, b"x", True]})), {"a": [1, -2, b"x", True]})


class Accounts(unittest.TestCase):
    def test_invite_accept_roles_and_the_last_admin(self):
        db = us.load(Path("/nonexistent/users.json"))
        token, inv = us.invite(db, "Dana@Example.COM", "admin", "test")
        self.assertEqual(inv["email"], "Dana@example.com")
        with self.assertRaises(us.UserError):
            us.accept_password(db, "not a link", "", "", "")
        secret = us.enrol_totp(db, token)
        self.assertEqual(us.enrol_totp(db, token), secret)                # stable until used
        with self.assertRaisesRegex(us.UserError, "code"):
            us.accept_password(db, token, "Dana", "a long enough phrase", "000000")
        u = us.accept_password(db, token, "Dana", "a long enough phrase", wl.code_at(secret, int(time.time() // 30)))
        self.assertEqual((u["role"], us.ways(u)), ("admin", ["password"]))
        with self.assertRaises(us.UserError):
            us.invitation(db, token)                                       # once
        with self.assertRaisesRegex(us.UserError, "already has an account"):
            us.invite(db, "dana@example.com", "read", "test")
        with self.assertRaisesRegex(us.UserError, "last active admin"):
            us.set_role(db, "dana@example.com", "read")
        with self.assertRaisesRegex(us.UserError, "last active admin"):
            us.set_active(db, u["id"], False)
        self.assertEqual(us.role_now(db, u["id"], "deploy"), "deploy")      # capped by the host's role
        self.assertNotIn("scrypt", json.dumps(us.public(u)))
        self.assertNotIn(secret, json.dumps(us.public(u)))

    def test_owner_from_before_accounts(self):
        legacy = {"password": wl.hash_password("owner phrase 123"), "totp": {"secret": wl.new_secret()}}
        db = us.load(Path("/nonexistent/users.json"), legacy=legacy)
        self.assertEqual(list(db["users"]), ["owner"])
        r = us.check_password(db, "", "owner phrase 123", wl.code_at(legacy["totp"]["secret"], int(time.time() // 30)),
                              time.time(), {})
        self.assertEqual(r[0]["id"], "owner")
        self.assertIsNone(us.check_password(db, "", "wrong phrase", "000000", time.time(), {}))

    def test_reset_clears_every_way_in(self):
        db = us.load(Path("/nonexistent/users.json"))
        token, _ = us.invite(db, "lee@example.com", "deploy", "t")
        u = us.accept_password(db, token, "", "a long enough phrase", wl.code_at(us.enrol_totp(db, token), int(time.time() // 30)))
        token2, rec, _ = us.reset(db, u["id"], "t")
        self.assertEqual((us.ways(u), rec["user"]), ([], u["id"]))
        self.assertIsNone(us.role_now(db, u["id"], "admin"))              # nothing signs in until the link is used
        us.accept_password(db, token2, "", "another long phrase", wl.code_at(us.enrol_totp(db, token2), int(time.time() // 30)))
        self.assertEqual(us.role_now(db, u["id"], "admin"), "deploy")
        self.assertEqual(len(db["users"]), 1)


# ------------------------------------------------------------------------------------------- the broker
class Identities(unittest.TestCase):
    def test_which_addresses_count_as_verified(self):
        conf = {"allow_unverified_email": False}
        g = {"iss": "https://accounts.google.com", "sub": "1", "email": "a@example.com"}
        self.assertTrue(oidc.identity(conf, {**g, "email_verified": True})["email_verified"])
        self.assertFalse(oidc.identity(conf, {**g, "email_verified": False})["email_verified"])
        self.assertFalse(oidc.identity(conf, g)["email_verified"])
        self.assertTrue(oidc.identity({"allow_unverified_email": True}, g)["email_verified"])
        self.assertFalse(oidc.identity({"allow_unverified_email": True}, {**g, "email_verified": False})["email_verified"])
        e = {"iss": "https://login.microsoftonline.com/0b1e0b1e-0000-4000-8000-000000000000/v2.0", "sub": "2",
             "email": "b@example.com"}
        self.assertFalse(oidc.identity(conf, e)["email_verified"])
        self.assertTrue(oidc.identity(conf, {**e, "xms_edov": True})["email_verified"])
        self.assertFalse(oidc.identity(conf, {**e, "xms_edov": False})["email_verified"])
        self.assertFalse(oidc.identity(conf, {**g, "xms_edov": True})["email_verified"])   # only Entra's own claim
        self.assertIsNone(oidc.identity(conf, {**g, "email": "nobody"})["email"])

    def test_the_organisation_vouches_only_for_its_own_domains(self):
        conf = {"domains": ["example.com"], "join_role": "read"}
        g = {"iss": "https://accounts.google.com", "sub": "g1", "email": "kim@example.com", "email_verified": True}
        self.assertFalse(oidc.domain_allowed(conf, oidc.identity(conf, g)))                  # a personal Google account
        self.assertTrue(oidc.domain_allowed(conf, oidc.identity(conf, {**g, "hd": "example.com"})))
        self.assertFalse(oidc.domain_allowed(conf, oidc.identity(conf, {**g, "hd": "other.example"})))
        k = {"iss": "https://id.example.com/realms/staff", "sub": "k1", "email": "kim@example.com", "email_verified": True}
        self.assertTrue(oidc.domain_allowed(conf, oidc.identity(conf, k)))
        self.assertFalse(oidc.domain_allowed(conf, oidc.identity(conf, {**k, "email_verified": False})))
        self.assertFalse(oidc.domain_allowed(conf, oidc.identity(conf, {**k, "email": "kim@example.org"})))

    def test_an_address_alone_does_not_take_over_an_account(self):
        db = {"users": {}, "invites": {}, "sso": {}}
        u = us._new_user(db, {"email": "ada@partner.example", "role": "admin", "by": "test"}, "Ada")
        conf = {"domains": ["example.com"], "join_role": "read"}
        who = {"iss": "https://id.example.com", "sub": "x", "email": "ada@partner.example", "email_verified": True, "hd": None}
        with self.assertRaises(us.UserError) as e:
            us.sso_user(db, conf, who)
        self.assertIn("resets its sign-in", str(e.exception))
        self.assertIsNone(u.get("sso"))
        u2 = us._new_user(db, {"email": "lee@example.com", "role": "deploy", "by": "test"}, "Lee")
        got, how = us.sso_user(db, conf, {**who, "sub": "y", "email": "lee@example.com"})
        self.assertEqual((got["id"], how), (u2["id"], "linked"))


    def test_an_unverified_address_opens_its_invitation_but_takes_over_nothing(self):
        """--allow-unverified-email (a directory the owner runs): an address the provider does not vouch for may open
        the invitation sent to it, never link an existing account (the owner's, an admin's) or join by domain."""
        conf = {"domains": ["example.com"], "join_role": "deploy", "allow_unverified_email": True}
        claims = {"iss": "https://id.example.com/realms/staff", "sub": "k9", "email": "owner@example.com"}
        who = oidc.identity(conf, claims)
        self.assertEqual((who["email_verified"], who["email_vouched"]), (True, False))
        self.assertFalse(oidc.domain_allowed(conf, who))
        db = {"users": {}, "invites": {}, "sso": {}}
        admin = us._new_user(db, {"email": "owner@example.com", "role": "admin", "by": "test"}, "Owner")
        with self.assertRaises(us.UserError):
            us.sso_user(db, conf, who)                                 # no takeover of the admin account
        self.assertIsNone(admin.get("sso"))
        with self.assertRaises(us.UserError):
            us.sso_user(db, conf, {**who, "sub": "k10", "email": "new@example.com"})   # no join by domain
        token, _ = us.invite(db, "guest@example.com", "read", "test")
        got, how = us.sso_user(db, conf, {**who, "sub": "k11", "email": "guest@example.com"}, us._hash(token))
        self.assertEqual((got["email"], how), ("guest@example.com", "invited"))
        vouched = oidc.identity(conf, {**claims, "email_verified": True})
        self.assertTrue(oidc.domain_allowed(conf, vouched))


class Provider:
    """An OpenID provider: discovery, keys and a token endpoint, signing ID tokens with ES256."""
    ISS = "https://login.example.net"

    def __init__(self):
        self.a = Authenticator()
        self.codes, self.seen = {}, []

    def jwk(self):
        return {"kty": "EC", "crv": "P-256", "kid": "k1", "use": "sig", "alg": "ES256", "x": b64u(self.a.x), "y": b64u(self.a.y)}

    def id_token(self, **claims):
        head = b64u(json.dumps({"alg": "ES256", "kid": "k1", "typ": "JWT"}).encode())
        body = b64u(json.dumps(claims).encode())
        r, s = sg.der_to_rs(es256_sign(self.a.d, f"{head}.{body}".encode()))
        return f"{head}.{body}.{b64u(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"

    def fetch(self, url, data=None, headers=None, timeout=10):
        self.seen.append((url, data, headers))
        if url.endswith("/.well-known/openid-configuration"):
            return {"issuer": self.ISS, "authorization_endpoint": self.ISS + "/authorize", "token_endpoint": self.ISS + "/token",
                    "jwks_uri": self.ISS + "/keys", "id_token_signing_alg_values_supported": ["ES256"],
                    "response_types_supported": ["code"], "code_challenge_methods_supported": ["S256"],
                    "token_endpoint_auth_methods_supported": ["client_secret_basic"]}
        if url.endswith("/keys"):
            return {"keys": [self.jwk()]}
        if url.endswith("/token"):
            form = dict(x.split("=", 1) for x in data.decode().split("&"))
            claims = self.codes.pop(form["code"])
            want = b64u(hashlib.sha256(form["code_verifier"].encode()).digest())
            assert claims.pop("_challenge") == want, "PKCE"
            return {"id_token": self.id_token(**claims), "token_type": "Bearer"}
        raise AssertionError(url)


class Broker(unittest.TestCase):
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
        self.saved = (us.STATE, oidc._get_json)
        us.STATE = Path(t) / "users" / "users.json"
        self.st = {"host": HOST, "enabled": True, "role": "admin"}
        self.b = console.Broker(pctl, None, {"127.0.0.1:7070"}, wg_state=lambda: {}, web_state=lambda: self.st)
        # the first admin, invited over SSH
        with us.edit() as db:
            self.admin_token, _ = us.invite(db, "ada@example.com", "admin", "test")

    def tearDown(self):
        pctl.Ctx = self.real_ctx
        us.STATE, oidc._get_json = self.saved
        oidc._jwks.clear()
        os.environ.pop("PAAS_CONF", None)
        self.tmp.cleanup()

    def req(self, path, method="GET", tok=None, body=None, host=HOST, via="tunnel", ip="198.51.100.7", query=None):
        h = {"Host": host, "Content-Type": "application/json", "Cf-Connecting-Ip": ip, **({"Authorization": f"Bearer {tok}"} if tok else {})}
        code, out = self.b.handle({"method": method, "path": path, "query": query or {}, "headers": h,
                                   "body": json.dumps(body or {}) if method == "POST" else "", "via": via})
        out = json.loads(out)
        me = getattr(self, "people", {}).get(tok)           # what the page does with "is it you?": test_stepup.py looks at it
        if me and out.get("again") and "again" not in (body or {}):
            return self.req(path, method, tok, {**(body or {}), "again": self.answer(out["again"], me)}, host, via, ip, query)
        return code, out

    def answer(self, asked, me):
        return {"id": asked["key"]["id"], "credential": me.get(asked["key"]["options"])}

    def join_with_passkey(self, token, a=None):
        a = a or Authenticator()
        code, inv = self.req("/api/session/invite", "POST", body={"token": token})
        self.assertEqual(code, 200, inv)
        cred = a.create(inv["passkey"]["options"])
        code, out = self.req("/api/session/invite/accept", "POST", body={"token": token, "method": "passkey",
                                                                         "id": inv["passkey"]["id"], "credential": cred, "name": "Ada"})
        self.assertEqual(code, 200, out)
        self.people = {**getattr(self, "people", {}), out["token"]: a}
        return a, out["token"]

    def sign_in(self, a, ip="198.51.100.7"):
        code, beg = self.req("/api/session/passkey/begin", "POST", ip=ip)
        self.assertEqual(code, 200, beg)
        return self.req("/api/session/passkey/finish", "POST", ip=ip, body={"id": beg["id"], "credential": a.get(beg["options"])})

    def test_an_invited_admin_joins_with_a_passkey_and_signs_in_again(self):
        a, tok = self.join_with_passkey(self.admin_token)
        self.assertEqual(self.req("/api/session", tok=tok)[1]["role"], "admin")
        code, out = self.sign_in(a)
        self.assertEqual(code, 200, out)
        me = self.req("/api/account", tok=out["token"])[1]["user"]
        self.assertEqual((me["email"], me["ways"], me["passkeys"][0]["name"]), ("ada@example.com", ["passkey"], "Passkey"))
        self.assertEqual(self.req("/api/session/invite", "POST", body={"token": self.admin_token})[0], 401)   # used

    def test_the_code_that_joined_is_used_and_only_that_one(self):
        """R14-92: joining marked the next code as used too, so whoever signed out and in again typed right codes that
        were refused for up to a minute, and five of those close the address for an hour."""
        inv = self.req("/api/session/invite", "POST", body={"token": self.admin_token})[1]
        code = lambda ahead: wl.code_at(inv["totp"]["secret"], int(now // 30) + ahead)  # noqa: E731
        login = lambda c: self.req("/api/session/login", "POST", body={"email": "ada@example.com", "password": "a long enough phrase", "code": c})[0]  # noqa: E731
        now = time.time() // 30 * 30 + 5
        with unittest.mock.patch("time.time", return_value=now):
            self.assertEqual(self.req("/api/session/invite/accept", "POST", body={
                "token": self.admin_token, "method": "password", "password": "a long enough phrase", "name": "Ada", "code": code(0)})[0], 200)
            self.assertEqual((login(code(0)), login(code(1)), login(code(1))), (401, 200, 401))

    def test_people_invite_roles_and_sessions(self):
        _, admin = self.join_with_passkey(self.admin_token)
        code, out = self.req("/api/people/invite", "POST", tok=admin, body={"email": "lee@example.com", "role": "deploy"})
        self.assertEqual(code, 200, out)
        self.assertTrue(out["link"].startswith(f"https://{HOST}/#/invite/"))
        token = out["link"].rsplit("/", 1)[1]
        code, inv = self.req("/api/session/invite", "POST", body={"token": token})
        self.assertTrue(inv["totp"]["qr"].startswith("data:image/svg+xml"))
        code, joined = self.req("/api/session/invite/accept", "POST", body={
            "token": token, "method": "password", "password": "lee's long phrase", "name": "Lee",
            "code": wl.code_at(inv["totp"]["secret"], int(time.time() // 30))})
        self.assertEqual(code, 200, joined)
        lee = joined["token"]
        self.assertEqual(self.req("/api/session", tok=lee)[1]["role"], "deploy")
        self.assertEqual(self.req("/api/people", tok=lee)[0], 403)
        people = self.req("/api/people", tok=admin)[1]
        lee_id = next(u["id"] for u in people["users"] if u["email"] == "lee@example.com")
        self.assertNotIn("totp", json.dumps(people))
        # a lower role applies at the next request, disabling ends the session
        self.assertEqual(self.req("/api/people/update", "POST", tok=admin, body={"id": lee_id, "role": "read"})[0], 200)
        self.assertEqual(self.req("/api/session", tok=lee)[1]["role"], "read")
        # a session never becomes more than it was when it began: Bridge says what to do
        self.assertEqual(self.req("/api/people/update", "POST", tok=admin, body={"id": lee_id, "role": "admin"})[0], 200)
        self.assertEqual(self.req("/api/session", tok=lee)[1]["role"], "deploy")
        code, out = self.req("/api/people/remove", "POST", tok=lee, body={"id": "x"})
        self.assertEqual((code, out["error"]), (403, "your role was raised to admin after you signed in: sign out and in again to use it"))
        self.assertEqual(self.req("/api/people/update", "POST", tok=admin, body={"id": lee_id, "role": "deploy"})[0], 200)
        self.assertEqual(self.req("/api/people/remove", "POST", tok=lee, body={"id": "x"}), (403, {"error": "this needs an admin session: sudo pctl console --role admin"}))
        self.assertEqual(self.req("/api/people/update", "POST", tok=admin, body={"id": lee_id, "active": False})[1]["sessions_ended"], 1)
        self.assertEqual(self.req("/api/session", tok=lee)[0], 401)
        # the same code cannot sign in again, and a disabled account cannot sign in at all
        self.assertEqual(self.req("/api/session/login", "POST", body={"email": "lee@example.com", "password": "lee's long phrase",
                                                                       "code": wl.code_at(inv["totp"]["secret"], int(time.time() // 30))})[0], 401)
        me = next(u["id"] for u in people["users"] if u["email"] == "ada@example.com")
        self.assertIn("own account", self.req("/api/people/remove", "POST", tok=admin, body={"id": me})[1]["error"])

    def test_a_damaged_list_is_said_and_not_shown_as_nobody(self):
        """R14-63: the page said "nobody yet", and what changed the list ended Bridge's connection without an answer."""
        tok = console.mint_token(self.b.run_dir, "admin", 600)
        here = {"host": "127.0.0.1:7070", "via": "loopback", "tok": tok}
        self.assertEqual(self.req("/api/people", **here)[0], 200)
        us.STATE.write_text('{"users": {"ow')
        for code, out in (self.req("/api/people", **here),
                          self.req("/api/people/invite", "POST", body={"email": "lee@example.com", "role": "read"}, **here)):
            self.assertEqual(code, 400, out)
            self.assertIn("users.json", out["error"])
            self.assertIn("A record cannot be read", out["error"])
        self.assertEqual(us.STATE.read_text(), '{"users": {"ow')

    def test_signing_in_says_that_the_list_cannot_be_read_not_that_it_was_never_set_up(self):
        """The page had no way in and no reason, and the server's answer was to set it up again, over every account."""
        said = io.StringIO()
        us.STATE.write_text('{"users": {"ow')
        code, out = self.req("/api/session/access", "POST")
        self.assertEqual((code, out["methods"]["unreadable"], out["methods"]["password"]), (401, True, False))
        with contextlib.redirect_stderr(said):
            code, out = self.req("/api/session/login", "POST", body={"email": "ada@example.com", "password": "x" * 14, "code": "123456"})
        self.assertEqual(code, 503)
        self.assertIn("cannot be read", out["error"])
        self.assertNotIn("setup", out["error"])
        self.assertNotIn(str(us.STATE), out["error"])                  # nobody has signed in yet
        self.assertIn(str(us.STATE), said.getvalue())
        us.STATE.unlink()
        self.assertNotIn("unreadable", self.req("/api/session/access", "POST")[1]["methods"])

    def test_an_account_limited_to_some_apps(self):
        _, admin = self.join_with_passkey(self.admin_token)
        code, out = self.req("/api/people/invite", "POST", tok=admin, body={"email": "kim@example.com", "role": "deploy"})
        token = out["link"].rsplit("/", 1)[1]
        kim_key, kim = self.join_with_passkey(token, Authenticator())
        kim_id = next(u["id"] for u in self.req("/api/people", tok=admin)[1]["users"] if u["email"] == "kim@example.com")
        # an admin cannot be limited; a bad role is refused; a change ends the person's sessions
        ada_id = next(u["id"] for u in self.req("/api/people", tok=admin)[1]["users"] if u["email"] == "ada@example.com")
        self.assertEqual(self.req("/api/people/update", "POST", tok=admin, body={"id": ada_id, "apps": {"shop": "read"}})[0], 400)
        self.assertEqual(self.req("/api/people/update", "POST", tok=admin, body={"id": kim_id, "apps": {"shop": "admin"}})[0], 400)
        code, out = self.req("/api/people/update", "POST", tok=admin, body={"id": kim_id, "apps": {"shop": "deploy", "blog": "read"}})
        self.assertEqual((code, out["sessions_ended"], out["user"]["apps"]), (200, 1, {"blog": "read", "shop": "deploy"}))
        self.assertEqual(self.req("/api/session", tok=kim)[0], 401)
        # signed in again: whole-server pages and other apps are closed, its own apps follow the role per app
        code, out = self.sign_in(kim_key)
        self.assertEqual(code, 200, out)
        kim = out["token"]
        self.assertEqual(self.req("/api/session", tok=kim)[1]["role"], "deploy")
        for path in ("/api/doctor", "/api/events", "/api/people"):
            code, out = self.req(path, tok=kim, query={"app": "shop"})
            self.assertEqual(code, 403, path)
        code, out = self.req("/api/app", tok=kim, query={"app": "other"})
        self.assertEqual((code, out["error"]), (403, "this account has no access to that app"))
        code, out = self.req("/api/rollback", "POST", tok=kim, body={"app": "blog", "env": "production", "confirm": "blog"})
        self.assertEqual((code, out["error"]), (403, "this needs the deploy role on blog"))
        self.assertNotEqual(self.req("/api/app", tok=kim, query={"app": "shop"})[0], 403)
        # lifting the limit
        self.assertEqual(self.req("/api/people/update", "POST", tok=admin, body={"id": kim_id, "apps": {}})[1]["user"]["apps"], {})

    def test_wrong_logins_look_the_same_and_count_towards_the_limit(self):
        self.join_with_passkey(self.admin_token)
        a = self.req("/api/session/login", "POST", body={"email": "nobody@example.com", "password": "x" * 12, "code": "123456"})
        b = self.req("/api/session/login", "POST", body={"email": "ada@example.com", "password": "x" * 12, "code": "123456"})
        self.assertEqual(a, b)
        for _ in range(4):
            self.req("/api/session/invite", "POST", body={"token": "guess"})
        self.assertEqual(self.req("/api/session/invite", "POST", body={"token": "guess"})[0], 429)

    def test_a_stranger_cannot_close_the_sign_in_for_the_people_here(self):
        key, _ = self.join_with_passkey(self.admin_token)
        wrong = {"email": "ada@example.com", "password": "x" * 12, "code": "123456"}
        for i in range(20):
            self.req("/api/session/login", "POST", body=wrong, ip=f"203.0.113.{i // 4}")
        code, out = self.req("/api/session/login", "POST", body=wrong, ip="198.51.100.80")
        self.assertEqual(code, 429)
        self.assertIn("A passkey, single sign-on", out["error"])
        self.assertEqual(self.sign_in(key, ip="198.51.100.80")[0], 200, "from an address nobody has signed in from")
        with us.edit() as db:
            token, _ = us.invite(db, "kim@example.com", "read", "test")
        self.assertEqual(self.req("/api/session/invite", "POST", body={"token": token}, ip="198.51.100.81")[0], 200)
        # worthless passkeys and invitations count for their address, and for nobody else
        wl.unlock(self.b.run_dir)
        for i in range(28):
            what = ("invite", {"token": "guess"}) if i % 2 else ("passkey/finish", {"id": "x", "credential": {}})
            self.assertEqual(self.req("/api/session/" + what[0], "POST", body=what[1], ip=f"203.0.113.{40 + i // 4}")[0], 401)
        self.assertEqual(self.req("/api/session/login", "POST", body=wrong, ip="198.51.100.82")[0], 401)

    def test_single_sign_on(self):
        _, admin = self.join_with_passkey(self.admin_token)
        prov = Provider()
        oidc._get_json = prov.fetch
        code, out = self.req("/api/people/sso", "POST", tok=admin, body={
            "issuer": Provider.ISS, "client_id": "bridge", "client_secret": "s3cret", "domains": ["example.com"], "join_role": "read"})
        self.assertEqual(code, 200, out)
        self.assertNotIn("s3cret", json.dumps(self.req("/api/people", tok=admin)[1]))

        def sso(email, verified=True, sub="sub-1", invite=None):
            code, beg = self.req("/api/session/sso/begin", "POST", body={"invite": invite} if invite else {})
            self.assertEqual(code, 200, beg)
            q = dict(x.split("=", 1) for x in beg["url"].split("?", 1)[1].split("&"))
            self.assertEqual((q["code_challenge_method"], q["redirect_uri"]), ("S256", "https%3A%2F%2Fpanel.example.org%2Fsso%2Fcallback"))
            nonce = q["nonce"]
            prov.codes["c-" + sub] = {"iss": Provider.ISS, "aud": "bridge", "sub": sub, "email": email, "email_verified": verified,
                                      "nonce": nonce, "exp": int(time.time()) + 300, "iat": int(time.time()), "_challenge": q["code_challenge"]}
            return self.req("/api/session/sso/finish", "POST", body={"code": "c-" + sub, "state": q["state"]})
        code, out = sso("kim@example.com")                                  # joins by domain, as read
        self.assertEqual((code, out.get("role")), (200, "read"), out)
        self.assertEqual(prov.seen[-2][2]["Authorization"], "Basic " + base64.b64encode(b"bridge:s3cret").decode())
        code, out = sso("kim@other.example", sub="sub-2")                   # nobody invited them
        self.assertEqual(code, 401)
        self.assertIn("ask an admin", out["error"])
        code, out = sso("ada@example.com", verified=False, sub="sub-3")     # an unverified address links nothing
        self.assertEqual(code, 401)
        code, out = self.req("/api/people/invite", "POST", tok=admin, body={"email": "sam@partner.example", "role": "deploy"})
        token = out["link"].rsplit("/", 1)[1]
        code, out = sso("sam@partner.example", sub="sub-4", invite=token)
        self.assertEqual((code, out.get("role")), (200, "deploy"), out)

    def _with_sso(self):
        key, admin = self.join_with_passkey(self.admin_token)
        prov = Provider()
        oidc._get_json = prov.fetch
        code, out = self.req("/api/people/sso", "POST", tok=admin, body={
            "issuer": Provider.ISS, "client_id": "bridge", "client_secret": "s3cret", "domains": ["example.com"], "join_role": "read"})
        self.assertEqual(code, 200, out)
        return key, prov

    def _state(self, prov, code="c-1", **claims):
        """A sign-in started here, which the provider would answer with this code."""
        beg = self.req("/api/session/sso/begin", "POST", body={})[1]
        q = dict(x.split("=", 1) for x in beg["url"].split("?", 1)[1].split("&"))
        prov.codes[code] = {"iss": Provider.ISS, "aud": "bridge", "sub": "sub-" + code, "email": f"{code}@example.com", "email_verified": True,
                            "nonce": q["nonce"], "exp": int(time.time()) + 300, "iat": int(time.time()), "_challenge": q["code_challenge"], **claims}
        return q["state"]

    def _finish(self, state, code="c-1"):
        return self.req("/api/session/sso/finish", "POST", body={"code": code, "state": state})

    def test_a_provider_that_hangs_holds_up_no_other_sign_in(self):
        """It was asked under the lock every sign-in takes: while it hung, passkeys and passwords waited too."""
        key, prov = self._with_sso()
        asked, go, got = threading.Event(), threading.Event(), {}
        most, real = teamapi._ASKING._initial_value, prov.fetch
        state, late = self._state(prov), self._state(prov, "c-2")

        def slow(url, **kw):
            if url.endswith("/token"):
                asked.set()
                self.assertTrue(go.wait(20))
            return real(url, **kw)
        oidc._get_json = slow
        t = threading.Thread(target=lambda: got.update(sso=self._finish(state)))
        t.start()
        try:
            self.assertTrue(asked.wait(10))
            begun = time.monotonic()
            self.assertEqual(self.sign_in(key)[0], 200)
            self.assertLess(time.monotonic() - begun, 5)
            # and it holds only so many of Bridge's own requests
            for _ in range(most - 1):
                self.assertTrue(teamapi._ASKING.acquire(blocking=False))
            code, out = self._finish(late, "c-2")
            self.assertEqual(code, 503, out)
            self.assertIn("has not answered the sign-ins before", out["error"])
        finally:
            go.set()
            t.join(20)
            for _ in range(most - 1):
                teamapi._ASKING.release()
        self.assertEqual(got["sso"][0], 200, got)

    def test_a_provider_that_is_away_is_nobodys_failed_sign_in(self):
        """Twenty of those closed the web sign-in for an hour, for the passkeys and passwords that still worked too."""
        key, prov = self._with_sso()

        def away(url, **kw):
            raise oidc.ProviderAway("cannot reach the provider: timed out")
        for _ in range(wl.OVERALL[0] + 2):
            state = self._state(prov)
            oidc._get_json = away
            code, out = self._finish(state)
            self.assertEqual(code, 503, out)
            oidc._get_json = prov.fetch
        self.assertIn("sign in with a passkey or a password", out["error"])
        self.assertEqual(wl.limits(self.b.run_dir)["failures_last_hour"], 0)
        self.assertEqual(self.sign_in(key)[0], 200)
        self.assertEqual(self._finish(self._state(prov))[0], 200)

    def test_what_the_provider_says_is_judged_and_counted(self):
        key, prov = self._with_sso()
        state = self._state(prov)
        self.assertEqual(self._finish(state)[0], 200)
        prov.codes["c-1"] = {}
        code, out = self._finish(state)                                       # the answer's address opened again
        self.assertEqual(code, 401)
        self.assertIn("its answer was used before: start it again", out["error"])
        for wrong, why in (({"nonce": "another"}, "answers another sign-in"), ({"aud": "someone-else"}, "another application"),
                           ({"exp": int(time.time()) - 120}, "has expired")):
            code, out = self._finish(self._state(prov, **wrong))
            self.assertEqual(code, 401)
            self.assertIn(why, out["error"])
        self.assertEqual(wl.limits(self.b.run_dir)["failures_last_hour"], 4)
        self._finish(self._state(prov, nonce="another"))
        # five from this address: the next is refused before the provider is asked at all
        state, asked = self._state(prov), len(prov.seen)
        code, out = self._finish(state)
        self.assertEqual((code, len(prov.seen)), (429, asked), out)

    def test_what_is_the_providers_fault_and_what_is_the_answers(self):
        """An answer with a client error is about this sign-in; none at all, or a server's own error, is not."""
        import http.client
        import urllib.error
        for raised, away in ((urllib.error.HTTPError("https://x.test", 400, "bad", {}, io.BytesIO(b'{"error":"invalid_grant"}')), False),
                             (urllib.error.HTTPError("https://x.test", 502, "bad", {}, io.BytesIO(b"")), True),
                             (urllib.error.URLError("no route"), True), (TimeoutError("timed out"), True),
                             (http.client.IncompleteRead(b"{"), True)):
            with unittest.mock.patch.object(oidc, "_open", side_effect=raised), self.assertRaises(oidc.OidcError) as e:
                self.saved[1]("https://x.test/token")
            self.assertEqual(isinstance(e.exception, oidc.ProviderAway), away, raised)


if __name__ == "__main__":
    unittest.main()
