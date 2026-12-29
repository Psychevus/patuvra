"""The person again, before what outlives their session (pctl/stepup.py). What a session alone may still do, and what it was
able to do up to 0.26, is in test_session_credentials.py."""
import time
import unittest
from unittest import mock

import test_session_credentials as sc
import test_team as tt
import stepup

us, wl, console = tt.us, tt.wl, tt.console
INVITE = "/api/people/invite"


class _Base(sc._Base):
    def setUp(self):
        super().setUp()
        self.key, self.admin = self.join_with_passkey(self.admin_token)
        self.people.clear()                                     # every question is looked at here
        self.said = []
        p = mock.patch.object(type(self.b.team), "_event", lambda _t, name, **kw: self.said.append((name, kw)))
        p.start()
        self.addCleanup(p.stop)

    def ask(self, path=INVITE, body=None, tok=None):
        code, out = self.req(path, "POST", tok=tok or self.admin, body=body or {"email": "lee@example.com"})
        self.assertEqual(code, 400, out)
        return out["again"]

    def give(self, asked, key=None, path=INVITE, body=None, tok=None, **kw):
        return self.req(path, "POST", tok=tok or self.admin, body={
            **(body or {"email": "lee@example.com"}),
            "again": {"id": asked["key"]["id"], "credential": (key or self.key).get(asked["key"]["options"], **kw)}})

    def invited(self) -> list:
        return [i["email"] for i in us.load(legacy=self.st)["invites"].values()]


class ByPasskey(_Base):
    def test_the_passkey_signs_this_request(self):
        asked = self.ask()
        self.assertEqual((asked["what"], asked["code"]), ("inviting someone", False))
        self.assertEqual([c["id"] for c in asked["key"]["options"]["allowCredentials"]], [tt.b64u(self.key.cred_id)])
        code, out = self.give(asked)
        self.assertEqual(code, 200, out)
        self.assertEqual(self.invited(), ["lee@example.com"])
        self.assertIn(("console.confirmed", {"user": us.find(us.load(), "ada@example.com")["id"], "what": "inviting someone",
                                             "how": "passkey"}), self.said)

    def test_and_no_other_one(self):
        """A page that shows one thing and sends another, or an answer used twice, gets nothing."""
        other = {"email": "eve@attacker.example", "role": "admin"}
        for why, do in {"another body": lambda a: self.give(a, body=other),
                        "another path": lambda a: self.give(a, path="/api/people/reset", body={"id": "x"}),
                        "another site": lambda a: self.give(a, origin="https://evil.example"),
                        "without a touch": lambda a: self.give(a, flags=0x04),
                        "nobody's key": lambda a: self.give(a, key=tt.Authenticator()),
                        "a sign-in's question": lambda a: self.give({"key": self.req("/api/session/passkey/begin", "POST")[1]})}.items():
            with self.subTest(why):
                code, out = do(self.ask())
                self.assertEqual((code, bool(out["again"]["said"])), (400, True), out)     # asked again, and told why
                with wl._locked(self.b.run_dir):                                           # not this test's question
                    wl._rt_save(self.b.run_dir, {**wl._rt_load(self.b.run_dir, time.time()), "fails": [], "blocked": {}})
        asked = self.ask()
        self.assertEqual(self.give(asked)[0], 200)
        self.assertEqual(self.give(asked)[0], 400)
        self.assertEqual(self.invited(), ["lee@example.com"])

    def test_a_passkey_answers_while_passwords_are_closed(self):
        """Anybody can close them: that must not take the owner's power to act, only the guessing of codes."""
        for i in range(20):
            wl.guarded(self.b.run_dir, f"203.0.113.{i}", lambda rt: {"ok": False, "error": "wrong"})
        with wl._locked(self.b.run_dir):                                                   # an address nobody has signed in from
            wl._rt_save(self.b.run_dir, {**wl._rt_load(self.b.run_dir, time.time()), "known": {}})
        self.assertEqual(self.give(self.ask())[0], 200)

    def test_not_with_another_accounts_passkey(self):
        with us.edit() as db:
            token, _ = us.invite(db, "max@example.com", "admin", "test")
        max_, _ = self.join_with_passkey(token)
        self.people.clear()
        code, out = self.give(self.ask(), key=max_)
        self.assertEqual((code, out["again"]["said"]), (400, "this passkey is not one of your account's"), out)

    def test_every_time(self):
        self.assertEqual(self.give(self.ask())[0], 200)
        self.assertTrue(self.ask(body={"email": "kai@example.com"}))

    def test_an_answer_of_the_wrong_shape(self):
        for bad in ({}, {"credential": 1}, {"credential": {"id": 7}}, {"id": [], "credential": {"id": tt.b64u(self.key.cred_id)}},
                    {"id": self.ask()["key"]["id"], "credential": "x"}, {"id": self.ask()["key"]["id"], "credential": {"id": {}}},
                    {"code": "123456"}):
            with self.subTest(bad):
                code, out = self.req(INVITE, "POST", tok=self.admin, body={"email": "lee@example.com", "again": bad})
                self.assertIn(code, (400,), out)
        code, out = self.req(INVITE, "POST", tok=self.admin, body={"email": "lee@example.com", "again": "yes"})
        self.assertIn("again", out)
        code, out = self.req("/api/people/remove", "POST", tok=self.admin, body={"id": "x", "again": {}})
        self.assertIn("unexpected field", out["error"])                                    # where nobody is asked
        self.assertEqual(self.invited(), [])


class ByCode(_Base):
    def setUp(self):
        super().setUp()
        self.people[self.admin] = self.key
        _, self.secret = self.invite_deploy(self.admin)
        with us.edit() as db:
            lee = us.set_role(db, us.find(db, "lee@example.com")["id"], "admin")["id"]
        self.lee = console.mint_token(self.b.run_dir, "admin", 600, web=True, user=lee)
        self.people.clear()

    def code(self, given):
        return self.req(INVITE, "POST", tok=self.lee, body={"email": "kai@example.com", "again": {"code": given}})

    def test_the_apps_next_code_once(self):
        asked = self.ask(tok=self.lee)
        self.assertEqual((asked["code"], asked["key"]), (True, None))
        code, out = self.code(self.spent)                                      # the one that opened the account, not the one of this moment
        self.assertEqual((code, "used already" in out["again"]["said"]), (400, True), out)
        later = time.time() + 90
        with mock.patch("time.time", return_value=later):
            fresh = wl.code_at(self.secret, int(later // 30))
            self.assertEqual(self.code(fresh)[0], 200)
            self.assertEqual(self.code(fresh)[0], 400)
        self.assertIn("kai@example.com", self.invited())

    def test_guessing_ends_like_guessing_at_the_sign_in(self):
        got = [self.code(f"{n:06d}") for n in range(wl.PER_CLIENT[0] + 1)]
        self.assertTrue(all(c == 400 for c, _ in got))
        self.assertNotIn("again", got[-1][1])
        self.assertIn("too many failures", got[-1][1]["error"])
        later = time.time() + 90                                              # the right one does not help now
        with mock.patch("time.time", return_value=later):
            self.assertEqual(self.code(wl.code_at(self.secret, int(later // 30)))[0], 400)
        self.assertNotIn("kai@example.com", self.invited())
        self.assertIn("console.confirm_failed", [n for n, _ in self.said])


class Without(_Base):
    """An account that signs in with single sign-on alone has nothing to confirm with: its sign-in has to be recent."""

    def setUp(self):
        super().setUp()
        with us.edit() as db:
            u = us.find(db, "ada@example.com")
            u["passkeys"], u["sso"] = [], {"iss": "https://id.example", "sub": "1"}

    def test_a_recent_sign_in(self):
        self.assertEqual(self.req(INVITE, "POST", tok=self.admin, body={"email": "lee@example.com"})[0], 200)
        self.age(self.admin, stepup.RECENT_SIGN_IN + 60)
        code, out = self.req(INVITE, "POST", tok=self.admin, body={"email": "kai@example.com"})
        self.assertEqual((code, out.get("sign_in_again")), (400, True), out)
        self.assertEqual(self.invited(), ["lee@example.com"])

    def test_the_servers_settings_do_not_wait_for_it(self):
        self.age(self.admin, stepup.RECENT_SIGN_IN + 60)
        with mock.patch.dict(self.b.POST, {"/api/integrations/disconnect": lambda b, who: {"done": b}}):
            self.assertEqual(self.req("/api/integrations/disconnect", "POST", tok=self.admin, body={"provider": "r2"})[0], 200)


class WhoIsAsked(_Base):
    def test_what_the_server_is_connected_to(self):
        done = []
        table = {p: (lambda b, who, p=p: done.append((p, b)) or {"ok": True}) for p in stepup.SERVER}
        bodies = {"/api/integrations/connect": {"provider": "r2", "fields": {}}, "/api/integrations/disconnect": {"provider": "r2", "confirm": "r2"},
                  "/api/platform/settings/apply": {"changes": {}}}
        with mock.patch.dict(self.b.POST, table):
            for path, body in bodies.items():
                asked = self.ask(path, body)
                self.assertEqual((asked["what"], done), (stepup.SERVER[path], []))
                self.assertEqual(self.give(asked, path=path, body=body)[0], 200)
                self.assertEqual(done.pop(), (path, body))                    # and the handler never sees the answer

    def test_sessions_that_prove_themselves_are_not(self):
        for kw in ({}, {"device": "laptop"}, {"email": "ada@example.com"}):
            meta = {"role": "admin", "created": 1, "id": "x", **kw}
            self.assertIsNone(stepup.prove(self.b.team, INVITE, {}, None, meta, tt.HOST, "loopback"))
        tok = console.mint_token(self.b.run_dir, "admin", 600)
        code, out = self.req(INVITE, "POST", tok=tok, body={"email": "lee@example.com"}, host="127.0.0.1:7070", via="loopback")
        self.assertEqual(code, 200, out)

    def test_every_path_is_one_of_bridges_and_says_what_it_does(self):
        for path, what in stepup.PATHS.items():
            self.assertIn(path, self.b.POST)
            self.assertNotIn("again", console.BODY_SCHEMA[path])
            self.assertTrue(what[0].islower() and what.split()[0].endswith("ing"), what)
        # nothing that makes an account, a key or a client is missing from the list
        makes = {p for p in self.b.POST if p.startswith(("/api/people/", "/api/account/", "/api/mcp/"))} - set(stepup.PATHS)
        self.assertEqual(makes, {"/api/people/remove", "/api/people/revoke-invite", "/api/people/sso-off", "/api/account/passkey/finish",
                                 "/api/account/passkey/remove", "/api/account/password", "/api/account/sessions/end-others",
                                 "/api/mcp/revoke", "/api/mcp/remote"})


if __name__ == "__main__":
    unittest.main()
