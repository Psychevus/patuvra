"""What a session may do to the account's ways in, and what a change to them does to sessions (R11-38, R11-39).

Re-review of passkeys, sessions and revocation (C-AUTH). Up to 0.24 a web session alone could register a passkey on
its account, however old the session was: whoever held a session token (an unlocked browser, a token read out of a
page) for its 1 to 12 hours added a passkey of their own and signed in as that person afterwards, for good, after
the session had ended (R11-39). And removing a passkey or changing the password ended no session: the session that
passkey or password had opened went on until it expired, and an account below admin had no way to end its other
sessions at all (R11-38). The same held for every other way in a session could make for later: an admin's session
invited an account or reset one and was handed the link, pointed single sign-on at a provider of its choosing that
let its own people join as admin, gave an account more access, or made an MCP connection key (deploy, up to a year),
and a deploy session let an MCP client in (a refresh token that each use renews) (R11-40). From 0.24 to 0.26 each of
these asked for a sign-in less than ten minutes old; since 0.27 it asks the person (pctl/stepup.py, test_stepup.py), so
that the sessions here can be a minute old: `self.people` holds who answers for which session, and a thief has no entry.
"""
import base64
import hashlib
import json
import secrets
import time
import unittest
from urllib.parse import parse_qs, urlsplit
from pathlib import Path
from unittest import mock

import test_team as tt

us, wl, console, pctl, oidc = tt.us, tt.wl, tt.console, tt.pctl, tt.oidc
MCP = "mcp.example.org"
CB = "http://127.0.0.1:33418/callback"


class _Base(unittest.TestCase):
    setUp, tearDown, req, join_with_passkey, sign_in = (tt.Broker.setUp, tt.Broker.tearDown, tt.Broker.req,
                                                        tt.Broker.join_with_passkey, tt.Broker.sign_in)
    answer = tt.Broker.answer

    def age(self, tok, seconds):
        """Make a session look `seconds` old, the way it is after that long (its expiry stays)."""
        path = Path(self.tmp.name) / "run" / "console" / "tokens.json"
        data = json.loads(path.read_text())
        data[tok]["created"] = int(time.time() - seconds)
        path.write_text(json.dumps(data))

    def add_passkey(self, tok, a):
        code, beg = self.req("/api/account/passkey/begin", "POST", tok=tok)
        if code != 200:
            return code, beg
        return self.req("/api/account/passkey/finish", "POST", tok=tok,
                        body={"id": beg["id"], "credential": a.create(beg["options"]), "name": "second"})

    def invite_deploy(self, admin, email="lee@example.com"):
        code, out = self.req("/api/people/invite", "POST", tok=admin, body={"email": email, "role": "deploy"})
        token = out["link"].rsplit("/", 1)[1]
        code, inv = self.req("/api/session/invite", "POST", body={"token": token})
        secret = inv["totp"]["secret"]
        code, joined = self.req("/api/session/invite/accept", "POST", body={
            "token": token, "method": "password", "password": "lee's long phrase", "name": "Lee",
            "code": (spent := wl.code_at(secret, int(time.time() // 30)))})
        self.assertEqual(code, 200, joined)
        self.spent = spent
        return joined["token"], secret

    def password_sign_in(self, secret):
        """Signing in again a minute and a half later: the code used to join is spent for its whole window."""
        later = time.time() + 90
        with mock.patch("time.time", return_value=later):
            return self.req("/api/session/login", "POST", body={"email": "lee@example.com", "password": "lee's long phrase",
                                                               "code": wl.code_at(secret, int(later // 30))})


class AddingAPasskey(_Base):
    def test_a_fresh_session_adds_one(self):
        _, admin = self.join_with_passkey(self.admin_token)
        code, out = self.add_passkey(admin, tt.Authenticator())
        self.assertEqual(code, 200, out)

    def test_a_stolen_session_adds_none(self):
        _, admin = self.join_with_passkey(self.admin_token)
        self.people.clear()
        thief = tt.Authenticator()
        code, out = self.add_passkey(admin, thief)
        self.assertEqual((code, out["again"]["what"]), (400, "adding a passkey"), out)
        out["again"]["key"]["options"]["user"] = {"id": "x"}
        self.assertEqual(self.req("/api/account/passkey/finish", "POST", tok=admin, body={      # nor with the question's own id
            "id": out["again"]["key"]["id"], "credential": thief.create(out["again"]["key"]["options"])})[0], 400)
        code, out = self.sign_in(thief)                         # nothing of the thief's was registered
        self.assertNotEqual(code, 200, out)
        me = self.req("/api/account", tok=admin)[1]["user"]
        self.assertEqual(len(me["passkeys"]), 1)

    def test_a_ceremony_has_five_minutes(self):
        _, admin = self.join_with_passkey(self.admin_token)
        code, beg = self.req("/api/account/passkey/begin", "POST", tok=admin)
        self.assertEqual(code, 200, beg)
        with mock.patch.object(tt.wa, "CHALLENGE_TTL", 0), mock.patch.object(tt.wa.time, "time", lambda: time.monotonic() + 9e9):
            code, out = self.req("/api/account/passkey/finish", "POST", tok=admin,
                                 body={"id": beg["id"], "credential": tt.Authenticator().create(beg["options"])})
        self.assertNotEqual(code, 200, out)


class EndingSessions(_Base):
    def test_removing_a_passkey_ends_the_other_sessions(self):
        mine, admin = self.join_with_passkey(self.admin_token)
        other = tt.Authenticator()
        self.assertEqual(self.add_passkey(admin, other)[0], 200)
        code, out = self.sign_in(other)                         # the session the other passkey opened
        self.assertEqual(code, 200, out)
        theirs = out["token"]
        key_id = next(k["id"] for k in self.req("/api/account", tok=admin)[1]["user"]["passkeys"] if k["name"] == "second")
        code, out = self.req("/api/account/passkey/remove", "POST", tok=admin, body={"id": key_id})
        self.assertEqual(code, 200, out)
        self.assertEqual(out.get("sessions_ended"), 1)
        self.assertEqual(self.req("/api/session", tok=theirs)[0], 401)
        self.assertEqual(self.req("/api/session", tok=admin)[0], 200)          # the one asking keeps working

    def test_changing_the_password_ends_the_other_sessions(self):
        _, admin = self.join_with_passkey(self.admin_token)
        lee, secret = self.invite_deploy(admin)
        code, out = self.password_sign_in(secret)
        self.assertEqual(code, 200, out)
        elsewhere = out["token"]
        code, out = self.req("/api/account/password", "POST", tok=lee,
                             body={"current": "lee's long phrase", "password": "an entirely new phrase"})
        self.assertEqual(code, 200, out)
        self.assertEqual(out.get("sessions_ended"), 1)
        self.assertEqual(self.req("/api/session", tok=elsewhere)[0], 401)
        self.assertEqual(self.req("/api/session", tok=lee)[0], 200)
        self.assertEqual(self.req("/api/session", tok=admin)[0], 200)          # another account's are untouched

    def test_any_account_ends_its_own_other_sessions(self):
        _, admin = self.join_with_passkey(self.admin_token)
        lee, secret = self.invite_deploy(admin)
        code, out = self.password_sign_in(secret)
        elsewhere = out["token"]
        code, out = self.req("/api/account/sessions/end-others", "POST", tok=lee)
        self.assertEqual((code, out.get("ended")), (200, 1), out)
        self.assertEqual(self.req("/api/session", tok=elsewhere)[0], 401)
        self.assertEqual(self.req("/api/session", tok=lee)[0], 200)
        self.assertEqual(self.req("/api/session", tok=admin)[0], 200)


class LastingWaysIn(_Base):
    """A stolen session, an admin's or a deploy one, makes nothing that outlives it; lowering never waits (R11-40)."""

    def setUp(self):
        super().setUp()
        _, self.admin = self.join_with_passkey(self.admin_token)
        self.lee, _ = self.invite_deploy(self.admin)
        self.lee_id = next(u["id"] for u in self.req("/api/people", tok=self.admin)[1]["users"]
                           if u["email"] == "lee@example.com")
        self.people.clear()

    def refused(self, out):
        self.assertIn("again", out, out)

    def test_inviting_and_resetting_need_the_person(self):
        code, out = self.req("/api/people/invite", "POST", tok=self.admin, body={"email": "eve@attacker.example", "role": "admin"})
        self.assertEqual(code, 400, out)
        self.refused(out)
        self.assertEqual(self.req("/api/people", tok=self.admin)[1]["invites"], [])
        code, out = self.req("/api/people/reset", "POST", tok=self.admin, body={"id": self.lee_id})
        self.assertEqual(code, 400, out)
        self.assertEqual(self.req("/api/session", tok=self.lee)[0], 200)          # nothing was reset
        _, fresh = self.join_with_passkey(self._fresh_invite())                    # who has the passkey may
        self.assertEqual(self.req("/api/people/invite", "POST", tok=fresh, body={"email": "kai@example.com"})[0], 200)

    def _fresh_invite(self):
        with us.edit() as db:
            token, _ = us.invite(db, "max@example.com", "admin", "test")
        return token

    def test_single_sign_on_needs_the_person(self):
        oidc._get_json = tt.Provider().fetch
        code, out = self.req("/api/people/sso", "POST", tok=self.admin, body={
            "issuer": tt.Provider.ISS, "client_id": "bridge", "client_secret": "x", "domains": ["attacker.example"],
            "join_role": "admin"})
        self.assertEqual(code, 400, out)
        self.refused(out)
        self.assertFalse(self.req("/api/people", tok=self.admin)[1]["sso"].get("enabled"))
        self.assertEqual(self.req("/api/people/sso-off", "POST", tok=self.admin)[0], 200)     # turning it off may

    def test_more_access_waits_less_does_not(self):
        for body in ({"role": "admin"}, {"apps": {}}):
            code, out = self.req("/api/people/update", "POST", tok=self.admin, body={"id": self.lee_id, **body})
            if "apps" in body:                                   # Lee has every app already: {} is no more
                self.assertEqual(code, 200, out)
                continue
            self.assertEqual(code, 400, out)
            self.refused(out)
        code, out = self.req("/api/people/update", "POST", tok=self.admin, body={"id": self.lee_id, "apps": {"shop": "read"}})
        self.assertEqual(code, 200, out)                         # fewer apps
        code, out = self.req("/api/people/update", "POST", tok=self.admin, body={"id": self.lee_id, "apps": {"shop": "deploy"}})
        self.assertEqual(code, 400, out)                         # more on one
        code, out = self.req("/api/people/update", "POST", tok=self.admin, body={"id": self.lee_id, "apps": {}})
        self.assertEqual(code, 400, out)                         # every app again
        self.assertEqual(self.req("/api/people/update", "POST", tok=self.admin, body={"id": self.lee_id, "active": False})[0], 200)
        code, out = self.req("/api/people/update", "POST", tok=self.admin, body={"id": self.lee_id, "active": True})
        self.assertEqual(code, 400, out)
        self.assertEqual(self.req("/api/people/remove", "POST", tok=self.admin, body={"id": self.lee_id})[0], 200)

    def test_mcp_keys_and_clients_need_the_person(self):
        import mcpremote as mr
        (pctl.Ctx().state / pctl.EDGE_STATE).parent.mkdir(exist_ok=True)
        (pctl.Ctx().state / pctl.EDGE_STATE).write_text(json.dumps({"console": {"console_hosts": [tt.HOST]}}))
        mr.configure(pctl, pctl.Ctx(), enabled=True, host_name=MCP, bridge=f"https://{tt.HOST}", role="deploy", who="test")
        self.b = console.Broker(pctl, None, {"127.0.0.1:7070"}, wg_state=lambda: {}, web_state=lambda: self.st)
        code, out = self.req("/api/mcp/key", "POST", tok=self.admin, body={"name": "laptop", "role": "deploy", "days": 365})
        self.assertEqual(code, 400, out)
        self.refused(out)

        def mcp(path, method="GET", body="", query=None, **hdr):
            out = self.b.handle({"method": method, "path": path, "query": query or {}, "body": body, "via": "tunnel",
                                 "headers": {"Host": MCP, "Cf-Connecting-Ip": "203.0.113.9", **hdr}})
            return out[0], json.loads(out[1]) if out[1] else None, out[2] if len(out) > 2 else {}
        cid = mcp("/oauth/register", "POST", json.dumps({"client_name": "c", "redirect_uris": [CB]}),
                  **{"Content-Type": "application/json"})[1]["client_id"]
        ch = base64.urlsafe_b64encode(hashlib.sha256(secrets.token_urlsafe(32).encode()).digest()).rstrip(b"=").decode()
        _, _, meta = mcp("/oauth/authorize", query={"client_id": cid, "redirect_uri": CB, "response_type": "code",
                                                    "code_challenge": ch, "code_challenge_method": "S256", "state": "s",
                                                    "scope": "read propose", "resource": f"https://{MCP}/mcp"})
        pid = meta["headers"]["Location"].rsplit("/", 1)[1]
        code, out = self.req("/api/mcp/decide", "POST", tok=self.lee, body={"id": pid, "allow": True, "role": "deploy"})
        self.assertEqual(code, 400, out)
        self.refused(out)
        code, out = self.req("/api/mcp/decide", "POST", tok=self.lee, body={"id": pid, "allow": False})
        self.assertEqual(code, 200, out)                         # declining never waits
        self.assertNotIn("code", parse_qs(urlsplit(out["redirect"]).query))

    def test_widens(self):
        import stepup
        u = {"role": "deploy", "status": "active", "apps": {"shop": "read"}}
        cases = [({"role": "admin"}, True), ({"role": "read"}, False), ({"role": "deploy"}, False),
                 ({"active": True}, False), ({"active": False}, False), ({"apps": {}}, True),
                 ({"apps": {"shop": "deploy"}}, True), ({"apps": {"blog": "read"}}, True),
                 ({"apps": {"shop": "read"}}, False)]
        for body, want in cases:
            self.assertEqual(stepup.widens(u, body), want, body)
        self.assertTrue(stepup.widens({**u, "status": "disabled"}, {"active": True}))
        self.assertFalse(stepup.widens({"role": "read"}, {"apps": {"shop": "read"}}))          # every app -> one


if __name__ == "__main__":
    unittest.main()
