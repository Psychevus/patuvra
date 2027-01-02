"""Signing in from a laptop (docs/laptop.md): the code that a person types in Bridge, what the laptop may from then on, a log as it is written, and the program
that runs on the laptop. The broker is the real one, the program asks it over real HTTP, and a small program stands in for journalctl."""
import contextlib
import http.server
import importlib.util
import io
import json
import os
import re
import socket
import stat
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
sys.path.insert(0, str(ROOT / "tests" / "unit"))
import test_team as tt  # noqa: E402

import apiv1  # noqa: E402
import brokeraccess  # noqa: E402
import cmd_platform  # noqa: E402
import console  # noqa: E402
import hostctl  # noqa: E402
import laptop  # noqa: E402
import logfollow  # noqa: E402
import loglost  # noqa: E402
import logsearch  # noqa: E402
import notify  # noqa: E402
import pctl  # noqa: E402
import redaction  # noqa: E402
import stepup  # noqa: E402
import users as us  # noqa: E402
import weblogin as wl  # noqa: E402

spec = importlib.util.spec_from_file_location("laptop_program", ROOT / "console" / "pctl.py")
program = importlib.util.module_from_spec(spec)
spec.loader.exec_module(program)

HOME = "198.51.100.7"                                   # where the person's browser is, and mostly the laptop


class Base(unittest.TestCase):
    """The broker with one admin, ada, who joined with a passkey."""

    req, answer, join_with_passkey, sign_in = (vars(tt.Broker)[n] for n in ("req", "answer", "join_with_passkey", "sign_in"))

    def setUp(self):
        tt.Broker.setUp(self)
        self.addCleanup(tt.Broker.tearDown, self)
        self.ctx = pctl.Ctx()
        self.enterContext(mock.patch.object(pctl, "log"))
        _, self.ada = self.join_with_passkey(self.admin_token)
        self.late = 0.0                                 # what the clock is ahead
        real = time.time
        self.enterContext(mock.patch.object(laptop.time, "time", lambda: real() + self.late))

    def account(self, email, role, apps=None):
        with us.edit() as db:
            token, _ = us.invite(db, email, role, "ada")
        _, tok = self.join_with_passkey(token)
        with us.edit() as db:
            if apps:
                us.set_apps(db, email, apps)
        return tok

    def v1(self, path, key=None, body=None, ip=HOME, **query):
        return self.req("/api/v1" + path, "POST" if body is not None else "GET", key, body, ip=ip, query={k: str(v) for k, v in query.items()})

    def code(self, role="deploy", ip=HOME, name="thinkpad (Linux)"):
        code, got = self.v1("/login", body={"name": name, "role": role}, ip=ip)
        self.assertEqual(code, 200, got)
        return got

    def let_in(self, tok=None, role="deploy", days=30, name="thinkpad (Linux)"):
        a = self.code(name=name)
        code, got = self.req("/api/laptop/decide", "POST", tok or self.ada, {"code": a["user_code"], "allow": True, "role": role, "days": days})
        self.assertEqual((code, got.get("allowed")), (200, True), got)
        code, got = self.v1("/login/token", body={"device_code": a["device_code"]})
        self.assertEqual(code, 200, got)
        return got

    def events(self, kind):
        f = self.ctx.state / "events.jsonl"
        return [e for e in map(json.loads, f.read_text().splitlines()) if e["event"] == kind] if f.exists() else []


class Code(Base):
    def test_a_person_types_the_code_and_the_laptop_has_a_key(self):
        a = self.code()
        self.assertRegex(a["user_code"], "^[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}$")
        self.assertEqual((a["verification_uri"], a["expires_in"], a["interval"]), (f"https://{tt.HOST}/#/laptop", 600, 5))
        self.assertEqual(self.v1("/login/token", body={"device_code": a["device_code"]})[1]["error"], "authorization_pending")
        self.assertEqual(self.v1("/login/token", body={"device_code": a["device_code"]})[1]["error"], "slow_down")
        code, seen = self.req("/api/laptop/request", tok=self.ada, query={"code": a["user_code"].lower().replace("-", " ")})
        self.assertEqual((code, seen["name"], seen["role"], seen["may"], seen["from"], seen["same_place"]), (200, "thinkpad (Linux)", "deploy", ["read", "deploy"], HOME, True))
        self.assertEqual(self.req("/api/laptop/decide", "POST", self.ada, {"code": a["user_code"], "allow": True, "role": "deploy", "days": 7})[0], 200)
        self.assertEqual(self.req("/api/laptop/request", tok=self.ada, query={"code": a["user_code"]})[0], 400, "it has its answer: nobody is asked again")
        self.late = 6
        code, got = self.v1("/login/token", body={"device_code": a["device_code"]})
        self.assertEqual((code, got["token_type"], got["role"], got["by"], got["expires_in"]), (200, "Bearer", "deploy", "ada@example.com", 7 * 86400))
        self.assertTrue(got["access_token"].startswith("pvl_"))
        for path in ("/login", "/login/token"):
            self.assertEqual(apiv1.ROUTES[path][1], "none")
        self.assertIsNone(apiv1.wrong(apiv1.ROUTES["/login"][4], a))
        self.assertIsNone(apiv1.wrong(apiv1.ROUTES["/login/token"][4], got))
        kept = (self.ctx.state / "laptops" / "logins.json").read_text()
        for secret in (got["access_token"], got["access_token"][4:], a["device_code"]):
            self.assertNotIn(secret, kept)
        self.assertEqual(self.v1("/login/token", body={"device_code": a["device_code"]})[1]["error"], "expired_token", "once")
        self.assertEqual(self.req("/api/laptop/request", tok=self.ada, query={"code": a["user_code"]})[0], 400)
        me = self.v1("/me", got["access_token"])
        self.assertEqual((me[0], me[1]["role"], me[1]["name"], me[1]["by"]), (200, "deploy", "thinkpad (Linux)", "ada@example.com"))
        said = self.events("laptop.signed_in")
        self.assertEqual([(e["name"], e["by"], e["from"]) for e in said], [("thinkpad (Linux)", "ada@example.com", HOME)])
        self.assertIn("laptop.signed_in", notify.EVENTS)
        self.assertNotIn(got["access_token"], (self.ctx.state / "events.jsonl").read_text())

    def test_it_is_declined_or_nobody_comes(self):
        a = self.code()
        self.assertEqual(self.req("/api/laptop/decide", "POST", self.ada, {"code": a["user_code"], "allow": False})[1]["allowed"], False)
        self.assertEqual(self.req("/api/laptop/decide", "POST", self.ada, {"code": a["user_code"], "allow": True, "role": "read", "days": 1})[0], 400, "decided is decided")
        self.assertEqual(self.v1("/login/token", body={"device_code": a["device_code"]})[1]["error"], "access_denied")
        self.assertEqual(self.v1("/login/token", body={"device_code": a["device_code"]})[1]["error"], "expired_token")
        self.assertEqual(len(self.events("laptop.declined")), 1)
        b = self.code()
        self.late = 601
        self.assertEqual(self.v1("/login/token", body={"device_code": b["device_code"]})[1]["error"], "expired_token")
        self.assertEqual(self.req("/api/laptop/decide", "POST", self.ada, {"code": b["user_code"], "allow": True, "role": "read", "days": 1})[0], 400)
        c = self.code()                                                      # allowed in time, and fetched too late
        self.assertEqual(self.req("/api/laptop/decide", "POST", self.ada, {"code": c["user_code"], "allow": True, "role": "read", "days": 1})[0], 200)
        self.late = 1202
        self.assertEqual(self.v1("/login/token", body={"device_code": c["device_code"]})[1]["error"], "expired_token")
        self.assertEqual(self.b.laptops.listed(), [])

    def test_letting_one_in_asks_whether_it_is_really_you(self):
        """Whoever has a stolen session for a minute would otherwise have a way in for 90 days."""
        a = self.code()
        self.people = {}                                                     # nobody answers the question
        code, got = self.req("/api/laptop/decide", "POST", self.ada, {"code": a["user_code"], "allow": True, "role": "read", "days": 90})
        self.assertIn("again", got, code)
        self.assertEqual(self.v1("/login/token", body={"device_code": a["device_code"]})[1]["error"], "authorization_pending")
        self.assertFalse(stepup.asks({}, "/api/laptop/decide", {"allow": False}), "declining never waits")
        self.assertEqual(self.req("/api/laptop/decide", "POST", self.ada, {"code": a["user_code"], "allow": False})[0], 200)

    def test_what_is_wrong(self):
        a = self.code()
        for bad in ({"role": "admin", "days": 1}, {"role": "read", "days": 91}, {"role": "read", "days": -1}, {"days": 1}):
            self.assertEqual(self.req("/api/laptop/decide", "POST", self.ada, {"code": a["user_code"], "allow": True, **bad})[0], 400, bad)
        for bad in ({"name": "x"}, {"name": "x", "role": "admin"}, {"name": "x", "role": "read", "more": 1}, {"name": 3, "role": "read"}):
            self.assertEqual(self.v1("/login", body=bad)[0], 400, bad)
        self.assertEqual(self.v1("/login")[0], 405)
        for said in ("", "BCDF", "AAAA-AAAA", "../../x"):
            self.assertEqual(self.req("/api/laptop/request", tok=self.ada, query={"code": said})[0], 400, said)
        self.assertEqual(self.req("/api/laptop/request", query={"code": a["user_code"]})[0], 401, "who asks for a code learns nothing of it here")
        b = self.code(name="  evil\x1b[31m\nname " + "x" * 200)
        self.assertRegex(self.req("/api/laptop/request", tok=self.ada, query={"code": b["user_code"]})[1]["name"], r"^evil \[31m name x+$")
        self.assertLessEqual(len(self.req("/api/laptop/request", tok=self.ada, query={"code": b["user_code"]})[1]["name"]), 60)

    def test_a_server_that_cannot_keep_the_list_tells_a_stranger_nothing_of_itself(self):
        """The first try on an installed server: Bridge's user may make no folder in the state directory, and said so, with its path, to whoever asked."""
        self.assertIn(laptop._file(self.ctx).parent.name, brokeraccess.WRITES)
        for e in (PermissionError(13, "Permission denied", "/var/lib/paas/laptops"), pctl.PctlError("/var/lib/paas/laptops: is a link")):
            with mock.patch.object(laptop, "_store", side_effect=e):
                for path, body in (("/login", {"name": "x", "role": "read"}), ("/login/token", {"device_code": "x"})):
                    code, got = self.v1(path, body=body)
                    self.assertEqual(code, 500)
                    self.assertNotIn("/var/lib", json.dumps(got))

    def test_where_it_asks_from(self):
        for from_, browser, same in ((HOME, HOME, True), ("203.0.113.9", HOME, False), ("2001:db8:1:2::9", HOME, None)):
            a = self.code(ip=from_)
            seen = self.req("/api/laptop/request", tok=self.ada, ip=browser, query={"code": a["user_code"]})[1]
            self.assertEqual(seen["same_place"], same, from_)
        self.assertEqual(laptop.place({}, "wg"), "the WireGuard network")

    def test_who_asks_without_end_takes_from_nobody_else(self):
        for _ in range(10):
            self.code()
        code, got = self.v1("/login", body={"name": "x", "role": "read"})
        self.assertEqual((code, got["error"]), (400, "slow_down"))
        self.code(ip="203.0.113.1")                                          # somebody else is still let ask
        self.late = 601
        self.code()
        self.late = 0
        with mock.patch.object(laptop, "FROM_ONE", 10 ** 6):
            mine = self.code(ip="203.0.113.2")
            for _ in range(laptop.WAITING + 20):
                self.b.laptops.start("x", "read", "203.0.113.66")
        kept = json.loads((self.ctx.state / "laptops" / "logins.json").read_text())["asked"]
        self.assertLessEqual(len(kept), laptop.WAITING)
        self.assertIn(laptop.code(mine["user_code"]), kept)
        for i in range(300):
            self.assertEqual(self.v1("/login/token", body={"device_code": f"made up {i}"})[1]["error"], "expired_token")
        self.assertLess(len(self.b.laptops.polled), 5)

    def test_at_most_so_many(self):
        with mock.patch.object(laptop, "MOST", 3), mock.patch.object(laptop, "FROM_ONE", 100):
            keys = []
            for i in range(4):
                self.late = i * 10
                keys.append(self.let_in(name=f"n{i}")["access_token"])
                if i == 0:
                    self.v1("/me", keys[0])
            self.assertEqual([self.v1("/me", k)[0] for k in keys], [401, 200, 200, 200])


class May(Base):
    def test_never_more_than_the_person_and_never_admin(self):
        key = self.let_in()["access_token"]
        self.assertEqual(self.v1("/me", key)[1]["role"], "deploy", "an admin's laptop is no admin")
        for path, (method, role, _, _, _) in apiv1.ROUTES.items():
            if role == "admin":
                with mock.patch.object(apiv1, "wrong", return_value=None):
                    self.assertEqual(self.v1(path, key, body={} if method == "POST" else None)[0], 403, path)
        with mock.patch.object(console, "check_body", return_value=None):
            for path in self.b.POST:
                self.assertEqual(self.req(path, "POST", key, {})[0], 401, path)
        for path in self.b.GET:
            self.assertEqual(self.req(path, tok=key)[0], 401, path)          # of Bridge itself nothing
        eve = self.account("eve@example.com", "read")
        a = self.code()
        seen = self.req("/api/laptop/request", tok=eve, query={"code": a["user_code"]})[1]
        self.assertEqual((seen["may"], seen["role"]), (["read"], "read"))
        code, got = self.req("/api/laptop/decide", "POST", eve, {"code": a["user_code"], "allow": True, "role": "deploy", "days": 1})
        self.assertEqual(code, 400, got)
        self.assertIn("deploy role yourself", got["error"])

    def test_what_happens_to_the_account_happens_to_the_laptop(self):
        bob = self.account("bob@example.com", "deploy")
        key = self.let_in(bob)["access_token"]
        self.assertEqual(self.v1("/me", key)[1]["role"], "deploy")

        def change(fn, *a):
            with us.edit() as db:
                fn(db, "bob@example.com", *a)
            return self.v1("/me", key)
        self.assertEqual(change(us.set_role, "read")[1]["role"], "read")
        self.assertEqual(self.v1("/rollback", key, body={"app": "shop", "env": "production", "confirm": "shop/production"})[0], 403)
        self.assertEqual(change(us.set_role, "admin")[1]["role"], "deploy", "no more than it was given")
        change(us.set_role, "deploy")
        self.assertIs(self.v1("/me", key)[1]["limited"], False)
        with us.edit() as db:                            # what leaving an organization leaves: every other program would read {} as "all of them"
            us.find(db, "bob@example.com")["apps"] = {"": "none"}
        me = self.v1("/me", key)[1]
        self.assertEqual((me["limited"], me["apps"], program.on(me)), (True, {}, ", with no app of this server yet"))
        self.assertEqual(change(us.set_apps, {"shop": "read"})[1]["apps"], {"shop": "read"})
        self.assertEqual(program.on(self.v1("/me", key)[1]), " on shop")
        self.assertEqual(self.v1("/releases", key, app="blog", env="production")[0], 403)
        self.assertEqual(self.v1("/logs/follow", key, app="blog", env="production")[0], 403)
        self.assertEqual(self.v1("/doctor", key)[0], 403, "about the whole server")
        self.assertEqual(self.v1("/releases", key, app="shop", env="production")[0], 200)
        self.assertEqual(change(us.set_active, False)[0], 401)
        self.assertTrue(self.b.laptops.listed()[0]["stopped"])
        self.assertEqual(change(us.set_active, True)[0], 200)
        with us.edit() as db:
            us.remove(db, "bob@example.com")
        self.assertEqual(self.v1("/me", key)[0], 401)

    def test_the_web_sign_in_is_turned_off(self):
        key = self.let_in()["access_token"]
        self.st["enabled"] = False
        self.assertIsNone(self.b.laptops.session(key))

    def test_a_device_an_access_address_and_a_session_of_ssh(self):
        wg = {"devices": {"mac": {"role": "deploy", "pubkey": "A"}}}
        conf = {"access_admin": ["root@example.com"], "access_deploy": ["dev@example.com"]}
        now = lambda who: laptop.may(who, web={}, wg=wg, conf=conf)  # noqa: E731
        mac = laptop.person({"device": "mac", "role": "deploy"}, wg)
        self.assertEqual(now(mac), {"role": "deploy", "apps": {}})
        wg["devices"]["mac"]["pubkey"] = "B"
        self.assertIsNone(now(mac), "another device has the name now")
        del wg["devices"]["mac"]
        self.assertIsNone(now(mac))
        dev = laptop.person({"email": "dev@example.com", "role": "deploy"}, wg)
        self.assertEqual(now(dev)["role"], "deploy")
        conf["access_deploy"] = []
        self.assertNotEqual((now(dev) or {}).get("role"), "deploy")
        self.assertEqual(now(laptop.person({"role": "read"}, wg)), {"role": "read", "apps": {}})
        self.assertIsNone(now({"ssh": "nonsense"}))
        self.assertIsNone(laptop.may({"user": us.OWNER}, web={}, wg=wg, conf=conf))

    def test_a_listener_that_allows_less_and_a_person_of_cloudflare_access(self):
        key = self.let_in()["access_token"]
        self.assertEqual(self.b.laptops.session(key, "read")["role"], "read")
        self.assertEqual(self.b.laptops.session(key, "admin")["role"], "deploy")
        got = lambda claims: self.b._v1("GET", "/api/v1/me", {}, {"Authorization": f"Bearer {key}"}, claims, tt.HOST, "tunnel")[0]  # noqa: E731
        self.assertEqual((got(None), got({"role": "read"}), got({"email": "x@example.com", "role": "admin"})), (200, 200, 401))

    def test_a_list_nobody_can_read_lets_nobody_in(self):
        key = self.let_in()["access_token"]
        f = self.ctx.state / "laptops" / "logins.json"
        for bad in ("{", "[]", '{"in": []}', '{"in": {"a": 1}}', '{"in": null}'):
            f.write_text(bad)
            self.assertEqual(self.v1("/me", key)[0], 401, bad)

    def test_it_ends_by_its_day(self):
        key = self.let_in(days=1)["access_token"]
        self.late = 86000
        self.assertEqual(self.v1("/me", key)[0], 200)
        self.late = 86410
        self.assertEqual(self.v1("/me", key)[0], 401)
        self.assertEqual(self.b.laptops.listed(), [])


class Ended(Base):
    def test_one_sees_and_ends_ones_own_and_an_admin_everybodys(self):
        bob = self.account("bob@example.com", "deploy")
        eve = self.account("eve@example.com", "read", {"shop": "read"})
        a, b = self.let_in(name="ada's"), self.let_in(bob, name="bob's")
        ls = lambda tok: {x["name"] for x in self.req("/api/laptops", tok=tok)[1]["laptops"]}  # noqa: E731
        self.assertEqual((ls(self.ada), ls(bob), ls(eve)), ({"ada's", "bob's"}, {"bob's"}, set()))
        self.assertNotIn("hash", json.dumps(self.req("/api/laptops", tok=self.ada)[1]))
        end = lambda tok, i: self.req("/api/laptop/end", "POST", tok, {"id": i})[1]["ended"]  # noqa: E731
        self.assertEqual((end(bob, a["id"]), end(eve, b["id"]), end(eve, "all")), (0, 0, 0))
        self.assertEqual([self.v1("/me", k["access_token"])[0] for k in (a, b)], [200, 200])
        self.assertEqual(end(bob, "all"), 1)
        self.assertEqual([self.v1("/me", k["access_token"])[0] for k in (a, b)], [200, 401])
        c = self.let_in(bob, name="bob's second")
        self.assertEqual(end(self.ada, c["id"]), 1)
        self.assertEqual(self.v1("/me", c["access_token"])[0], 401)
        self.assertEqual([e["by"] for e in self.events("laptop.ended")], ["bob@example.com", "ada@example.com"])

    def test_the_laptop_ends_itself_and_only_itself(self):
        a, b = self.let_in(), self.let_in()
        self.assertEqual(self.v1("/logout", a["access_token"], body={}), (200, {"ended": True}))
        self.assertEqual([self.v1("/me", k["access_token"])[0] for k in (a, b)], [401, 200])
        self.assertEqual(self.v1("/logout", self.ada, body={})[0], 400, "a session of Bridge")

    def test_from_the_server(self):
        self.let_in(name="old one")
        said = {}
        args = lambda **k: types.SimpleNamespace(**{"action": "list", "name": None, **k})  # noqa: E731
        emit = lambda d, text: said.update(d=d, text=text)  # noqa: E731
        with mock.patch.object(wl, "load", lambda *a, **k: self.st), mock.patch.object(cmd_platform, "pctl", pctl):
            cmd_platform.cmd_api_key(self.ctx, args(), emit, "admin", "root")
            self.assertEqual([(x["name"], x["stopped"]) for x in said["d"]["laptops"]], [("old one", False)])
            self.assertRegex(said["text"], r"old one +deploy +until 20\d\d-\d\d-\d\d  last used never  let in by ada@example.com")
            cmd_platform.cmd_api_key(self.ctx, args(action="revoke", name=said["d"]["laptops"][0]["id"]), emit, "admin", "root")
            self.assertEqual(said["d"], {"revoked": 1})
            self.let_in()
            cmd_platform.cmd_api_key(self.ctx, args(action="revoke", name="all"), emit, "admin", "root")
            cmd_platform.cmd_api_key(self.ctx, args(), emit, "admin", "root")
            self.assertEqual(said["d"], {"keys": [], "laptops": []})
            self.assertIn("no keys", said["text"])
            with self.assertRaises(pctl.PctlError):
                cmd_platform.cmd_api_key(self.ctx, args(action="revoke", name="all"), emit, "admin", "root")

    def test_a_server_where_nobody_ever_did_makes_no_folder_for_it(self):
        self.assertEqual(self.b.laptops.listed(), [])
        self.assertEqual(self.b.laptops.end("all", "root"), 0)
        self.assertFalse((self.ctx.state / "laptops").exists(), "made by whoever comes first, it would be root's")


JOURNAL = '''#!{python}
import json, sys, time
from pathlib import Path
here, argv = Path(__file__).parent, sys.argv[1:]
with open(here / "asked.jsonl", "a") as f:
    f.write(json.dumps(argv) + "\\n")
if (here / "broken").exists():
    sys.exit("Failed to open the journal")
tag, opt = argv[-1], dict(a.partition("=")[::2] for a in argv if a.startswith("--"))
def rows():
    f = here / "log.jsonl"
    return [e for e in map(json.loads, f.read_text().splitlines() if f.exists() else []) if tag == "CONTAINER_TAG=paas/shop/production/" + e["s"]]
def put(e):
    print(json.dumps({{"__CURSOR": e["c"], "__REALTIME_TIMESTAMP": str(e["t"]), "MESSAGE": e["m"], "_HOSTNAME": "host", "SYSLOG_IDENTIFIER": "paas/shop/production/" + e["s"], "_PID": "7"}}), flush=True)
def n(c):
    return int(c.split("i=")[1].split(";")[0], 16)
us = lambda o: int(opt[o].lstrip("@").replace(".", "")) if o in opt else None
if "-r" in argv:
    for e in [e for e in reversed(rows()) if ("--cursor" not in opt or n(e["c"]) <= n(opt["--cursor"])) and (us("--until") is None or e["t"] <= us("--until"))][:int(argv[argv.index("-n") + 1])]:
        put(e)
elif "-f" in argv:
    seen = 0
    while True:
        for e in rows():
            if n(e["c"]) > seen and ("--after-cursor" not in opt or n(e["c"]) > n(opt["--after-cursor"])) and (us("--since") is None or e["t"] >= us("--since")):
                put(e)
                seen = n(e["c"])
        time.sleep(0.02)
else:
    for e in rows()[-int(argv[argv.index("-n") + 1]):]:
        put(e)
'''


class Journal:
    """What a stand-in for journalctl reads, written to while it runs."""

    def __init__(self, test, where: Path):
        self.t, self.n = where, 0
        f = where / "journalctl"
        f.write_text(JOURNAL.format(python=sys.executable))
        f.chmod(f.stat().st_mode | stat.S_IXUSR)
        test.enterContext(mock.patch.dict(os.environ, {"PATH": f"{where}:{os.environ['PATH']}"}))

    def write(self, *lines, service="web"):
        with open(self.t / "log.jsonl", "a") as f:
            for m in lines:
                self.n += 1
                us_ = int(time.time() * 1e6)
                c = f"s={'0' * 32};i={self.n:x};b={'1' * 32};m={self.n:x};t={us_:x};x={self.n:x}"
                f.write(json.dumps({"c": c, "t": us_, "m": m, "s": service}) + "\n")


class Follow(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.t = Path(t.name)
        self.j = Journal(self, self.t)
        self.enterContext(mock.patch.object(redaction, "KNOWN", {"correct-horse-battery"}))

    def ask(self, after=None, n=50, wait=0.0, service="web"):
        got = logfollow.follow(pctl.redact, "shop", "production", service, after, n, wait)
        got["said"] = [logsearch.message(x) for x in got["lines"]]
        return got

    def test_the_last_lines_then_each_new_one_once(self):
        self.j.write(*(f"old {i}" for i in range(100)))
        got = self.ask(n=3)
        self.assertEqual(got["said"], ["old 97", "old 98", "old 99"])
        self.assertRegex(got["lines"][0], r"^20\d\d-\d\d-\d\dT\d\d:\d\d:\d\d[+-]\d\d:\d\d host paas/shop/production/web\[7\]: old 97$")
        self.j.write("a", "b\nc")
        got = self.ask(got["after"])
        self.assertEqual((got["said"][0], len(got["lines"])), ("a", 3))
        self.assertTrue(all(re.match("20..-", x) for x in got["lines"]), "a message of two lines is two lines")
        began = time.monotonic()
        again = self.ask(got["after"], wait=0.6)
        self.assertEqual((again["lines"], again["after"]), ([], got["after"]))
        self.assertGreater(time.monotonic() - began, 0.5)

    def test_it_waits_and_answers_at_once_when_something_comes(self):
        at = self.ask()["after"]
        self.assertRegex(at, r"^@\d+\.\d{6}$", "nothing was ever written there")
        threading.Timer(0.5, self.j.write, ["here"]).start()
        began = time.monotonic()
        got = self.ask(at, wait=20)
        self.assertEqual(got["said"], ["here"])
        self.assertLess(time.monotonic() - began, 8)
        self.assertEqual(self.ask(got["after"], wait=0.5)["lines"], [])

    def test_nothing_is_lost_between_two_questions(self):
        at, seen, stop = self.ask()["after"], [], threading.Event()

        def writer():
            for i in range(400):
                self.j.write(f"line {i}")
                time.sleep(0.002)
            stop.set()
        w = threading.Thread(target=writer)
        w.start()
        while not stop.is_set() or len(seen) < 400:
            got = self.ask(at, wait=2)
            seen, at = seen + got["said"], got["after"]
            if stop.is_set() and not got["said"]:
                break
        w.join()
        self.assertEqual(seen, [f"line {i}" for i in range(400)])

    def test_a_long_answer_is_cut_and_goes_on(self):
        at = self.ask()["after"]
        self.j.write(*(f"l{i}" for i in range(5000)))
        with mock.patch.object(logfollow, "MOST", 2000):
            first = self.ask(at, wait=5)
            rest, at = [], first["after"]
            while more := self.ask(at, wait=1):
                rest, at = rest + more["said"], more["after"]
                if not more["said"]:
                    break
        self.assertLess(len(first["said"]), 5000)
        self.assertEqual(first["said"] + rest, [f"l{i}" for i in range(5000)])

    def test_no_secret_and_no_part_of_a_key(self):
        """A key that is written while somebody watches comes in many answers: none of them begins with BEGIN."""
        self.j.write("password is correct-horse-battery")
        got = self.ask()
        self.assertNotIn("correct-horse", got["lines"][0])
        whole = ["-----BEGIN OPENSSH PRIVATE " + "KEY-----", *(f"b3BlbnNzaC1rZXktdjEAAAAAB{i}5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW" for i in range(6)), "-----END OPENSSH PRIVATE " + "KEY-----"]
        at, out = got["after"], []
        for part in (whole[:2], whole[2:4], whole[4:], ["after it"]):
            self.j.write(*part)
            got = self.ask(at, wait=2)
            out, at = out + got["said"], got["after"]
        for line in whole[1:-1]:
            self.assertNotIn(line, "\n".join(out))
        self.assertEqual(out[-1], "after it")
        self.assertFalse([x for x in self.ask(n=3)["said"] if x in whole[1:-1]], "the last three lines begin inside it")

    def test_a_key_between_other_lines_and_the_last_lines_from_within_one(self):
        whole = ["-----BEGIN OPENSSH PRIVATE " + "KEY-----", *(f"b3BlbnNzaC1rZXktdjEAAAAAB{i:02}vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW" for i in range(40))]
        at, out = self.ask()["after"], []
        for i, line in enumerate(whole):
            self.j.write(line, f"tick {i}")
            if i % 5 == 4:
                got = self.ask(at, wait=1)
                out, at = out + got["said"], got["after"]
        self.assertFalse([x for x in out if x in whole[1:]])
        self.assertEqual([x for x in out if x.startswith("tick")], [f"tick {i}" for i in range(40)])
        got = self.ask(n=6)["said"]                                           # neither its beginning nor its end is among them
        self.assertEqual(got, ["[REDACTED]", "tick 38", "[REDACTED]", "tick 39", "[REDACTED]", "tick 40"])
        with mock.patch.object(logfollow, "_before") as before:
            self.j.write("GET / 200", "ok then")
            self.ask(self.ask(n=2)["after"], wait=0.5)
            self.assertEqual(self.ask(n=2)["said"], ["GET / 200", "ok then"])
        before.assert_not_called()                                           # it costs nothing where nothing looks like a key

    def test_the_newest_are_given_when_all_is_too_much(self):
        self.j.write(*("\"" * 400 + str(i) for i in range(1500)))
        with mock.patch.object(logfollow, "SIZE", 200_000):
            got = self.ask(n=1500)
        self.assertTrue(got["said"][-1].endswith("1499"))
        self.assertLess(len(json.dumps(got["lines"])), 230_000, "host control carries it as a text in another one")
        self.assertGreater(len(got["said"]), 100)

    def test_a_part_of_an_app_and_a_wrong_place(self):
        self.j.write("w")
        self.j.write("d", service="db")
        self.assertEqual(self.ask(service="db")["said"], ["d"])
        for bad in ("x", "@1", "s=1;i=1", "--file=/etc/shadow", "@1798632000.000000\n", 7):
            with self.assertRaises(logsearch.Wrong):
                logfollow.place(bad)
        self.assertIsNone(logfollow.place(""))
        self.assertEqual(logfollow.when("@1798632000.500000"), 1798632000.5)
        self.assertEqual(logfollow.when("s=0;i=1;b=2;m=3;t=" + format(1798632000500000, "x") + ";x=1"), 1798632000.5)

    def test_who_comes_when_all_places_are_taken_is_told(self):
        at = self.ask()["after"]
        with mock.patch.object(logfollow, "waiting", threading.BoundedSemaphore(1)):
            t = threading.Thread(target=self.ask, args=(at,), kwargs={"wait": 3})
            t.start()
            time.sleep(0.4)
            began = time.monotonic()
            got = self.ask(at, wait=20)
            self.assertLess(time.monotonic() - began, 10, "and not after the twenty seconds it would have waited")
            self.assertEqual((got["busy"], got["lines"], got["after"]), (True, [], at))
            t.join()
            self.j.write("x")
            self.assertEqual(self.ask(at, wait=1)["busy"], False)

    def test_a_journal_that_cannot_be_read_is_said(self):
        (self.t / "broken").write_text("")
        with self.assertRaisesRegex(OSError, "Failed to open the journal"):
            self.ask()
        run = logfollow.follower(pctl, None)
        with mock.patch.object(pctl, "load_redactions"), self.assertRaisesRegex(pctl.PctlError, "journal could not be read"):
            run("shop", "production", "web", None, 5, 0)

    def test_host_control_ends_while_somebody_waits(self):
        """An upgrade restarts it. Seen in the lab: the laptop was told of an internal error, and stopped."""
        ctx, at = types.SimpleNamespace(state=self.t), "@1798632000.500000"
        with mock.patch.object(pctl, "in_broker", lambda: True), mock.patch.dict(os.environ, {"PAAS_HOSTCTL": "/x"}), mock.patch.object(loglost, "between", return_value=0):
            for e in (EOFError(), ConnectionRefusedError(), TimeoutError()):
                with mock.patch.object(hostctl, "call", side_effect=e):
                    got = logfollow.ask(pctl, ctx, "shop", "production", "web", at, 5, 20)
                    self.assertEqual((got["lines"], got["after"], got["busy"]), ([], at, True))
                    with self.assertRaisesRegex(pctl.PctlError, "does not answer now"):
                        logfollow.ask(pctl, ctx, "shop", "production", "web", None, 5, 0)

    def test_what_the_api_answers(self):
        self.j.write("one")
        ctx = types.SimpleNamespace(state=self.t)
        with mock.patch.object(pctl, "load_redactions"), mock.patch.object(loglost, "between", return_value=3) as lost:
            got = logfollow.ask(pctl, ctx, "shop", "production", "web")
            self.assertEqual((got["service"], got["lost"], got["busy"]), ("web", 0, False))
            self.assertIsNone(apiv1.wrong(apiv1.ROUTES["/logs/follow"][4], got))
            self.j.write("two")
            got = logfollow.ask(pctl, ctx, "shop", "production", "web", got["after"])
            self.assertEqual((len(got["lines"]), got["lost"]), (1, 3))
            self.assertLess(lost.call_args[0][2], lost.call_args[0][3])
            for bad in ({"after": "x"}, {"service": "../x"}, {"env": "../x"}):
                with self.assertRaises(pctl.PctlError):
                    logfollow.ask(pctl, ctx, **{"app": "shop", "env": "production", "service": "web", **bad})


class ByHostControl(unittest.TestCase):
    """The broker may not read the journal: root's helper follows it, and redacts."""

    def test_what_may_be_asked(self):
        good = ["log-follow", "shop", "production", "web", "-", "50", "25"]
        self.assertEqual(hostctl.check_follow(good), ("shop", "production", "web", None, 50, 25))
        cursor = f"s={'a' * 32};i=1f;b={'b' * 32};m=2;t=3;x=4"
        self.assertEqual(hostctl.check_follow([*good[:4], cursor, "0", "0"])[3], cursor)
        for i, bad in ((1, "../x"), (3, "w b"), (3, ""), (4, "--file=/etc/shadow"), (4, ""), (4, "x"), (5, "2001"), (5, "-1"), (6, "26"), (6, "1.5"), (6, "99999")):
            with self.assertRaises(hostctl.Refused, msg=bad):
                hostctl.check_follow([bad if k == i else x for k, x in enumerate(good)])
        for bad in (good[:-1], [*good, "x"]):
            with self.assertRaises(hostctl.Refused):
                hostctl.check_follow(bad)

    def ask(self, argv, follow):
        a, b = socket.socketpair()
        a.settimeout(20)                                                     # an answer, or the test fails
        with a, b:
            t = threading.Thread(target=hostctl.handle, args=(b, lambda *x, **k: None), kwargs={"allowed": frozenset({os.geteuid()}), "follow": follow})
            t.start()
            hostctl._send(a, {"argv": argv})
            got = hostctl._recv(a)
            t.join()
        return got

    def test_over_its_socket(self):
        argv = ["log-follow", "shop", "production", "web", "-", "50", "3"]
        got = self.ask(argv, lambda *a: {"lines": list(map(str, a))})
        self.assertEqual((got["rc"], json.loads(got["stdout"])["lines"]), (0, ["shop", "production", "web", "None", "50", "3"]))
        got = self.ask(argv, mock.Mock(side_effect=OSError("secret path")))
        self.assertEqual((got["rc"], got["stdout"]), (1, ""))
        self.assertNotIn("secret path", json.dumps(got))
        self.assertIn("no redaction", json.dumps(self.ask(argv, None)))
        self.assertNotEqual(self.ask(["log-follow", "shop"], lambda *a: {})["rc"], 0)


class Program(Base):
    """console/pctl.py against the broker, over HTTP on loopback, as through an SSH tunnel."""

    def setUp(self):
        super().setUp()
        test = self
        self.away, self.asked = 0, []

        class Front(http.server.BaseHTTPRequestHandler):
            def one(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
                path, _, q = self.path.partition("?")
                test.asked.append((self.command, self.path, self.headers.get("Authorization")))
                if test.away:
                    test.away -= 1
                    code, out = 502, b"<html>bad gateway"
                elif path == "/api/v1/redirects":
                    self.send_response(302)
                    self.send_header("Location", "/api/v1/me")
                    self.end_headers()
                    return
                else:
                    code, out = test.b.handle({"method": self.command, "path": path, "query": dict(__import__("urllib.parse").parse.parse_qsl(q)), "headers": {**dict(self.headers.items()), "Host": test.host},
                                               "body": body, "via": "loopback"})
                self.send_response(code)
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)
            do_GET = do_POST = one

            def log_message(self, *a):
                pass
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Front)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.host = "127.0.0.1:7070"
        self.url = f"http://127.0.0.1:{srv.server_port}"
        self.kept = Path(self.tmp.name) / "laptop" / "logins.json"
        self.enterContext(mock.patch.dict(os.environ, {"PCTL_CONFIG": str(self.kept)}))
        for k in ("PCTL_SERVER", "PCTL_KEY", "http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"):
            os.environ.pop(k, None)

    def run_(self, *argv, typed=""):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), mock.patch.object(sys, "stdin", io.StringIO(typed)):
            code = program.main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def login(self, *more, decide=None):
        """The person does `decide` while the program waits."""
        did = []

        def sleep(sec):
            self.late += sec
            if not did:
                did.append(1)
                self.assertGreaterEqual(sec, 5)
                st = json.loads((self.ctx.state / "laptops" / "logins.json").read_text())
                self.req("/api/laptop/decide", "POST", self.ada, {"code": next(iter(st["asked"])), "allow": True, "role": "deploy", "days": 30, **(decide or {})})
        with mock.patch.object(program.time, "sleep", sleep):
            return self.run_("login", self.url, *more)

    def test_in_and_out(self):
        code, out, err = self.login()
        self.assertEqual(code, 0, err)
        self.assertIn(f"Signed in to {self.url}: deploy, until 20", out)
        self.assertRegex(err, r"\n    [A-Z]{4}-[A-Z]{4}\n")
        self.assertIn("/#/laptop where you are signed in to Bridge", err)
        self.assertEqual((self.kept.stat().st_mode & 0o777, self.kept.parent.stat().st_mode & 0o777), (0o600, 0o700))
        key = json.loads(self.kept.read_text())["servers"][self.url]["key"]
        self.assertNotIn(key, out + err)
        code, out, err = self.run_("whoami")
        self.assertEqual((code, out.split(", until")[0]), (0, f"{self.url}: deploy"))
        self.assertIn("Let in by ada@example.com", out)
        self.assertEqual(json.loads(self.run_("--json", "whoami")[1])["role"], "deploy")
        self.assertIn(f"* {self.url}  deploy", self.run_("servers")[1])
        self.assertEqual(self.run_("apps")[:2], (0, "no app serves here\n"))
        code, out, err = self.run_("logout")
        self.assertEqual((code, out), (0, f"Signed out of {self.url}.\n"))
        self.assertIsNone(self.b.laptops.session(key))
        self.assertEqual(json.loads(self.kept.read_text()), {"servers": {}, "last": None})
        code, out, err = self.run_("apps")
        self.assertEqual((code, out), (1, ""))
        self.assertIn("pctl login https://", err)

    def test_one_that_is_told_to_slow_down_does(self):
        slept, said = [], iter([program.Failed("too soon", "slow_down"), program.Failed("not yet", "authorization_pending"), program.Failed("no", "access_denied")])
        real = program.Server.ask

        def ask(s, path, *a, **k):
            if path == "/login/token":
                raise next(said)
            return real(s, path, *a, **k)
        with mock.patch.object(program.time, "sleep", slept.append), mock.patch.object(program.Server, "ask", ask):
            self.assertEqual(self.run_("login", self.url)[0], 1)
        self.assertEqual(slept, [5, 10, 10])

    def test_declined_or_ended(self):
        code, out, err = self.login(decide={"allow": False})
        self.assertEqual((code, out), (1, ""))
        self.assertIn("declined in Bridge", err)
        self.assertFalse(self.kept.exists())
        self.assertEqual(self.login()[0], 0)
        self.b.laptops.end("all", "root")
        code, _, err = self.run_("apps")
        self.assertEqual(code, 1)
        self.assertIn(f"pctl login {self.url}", err)
        self.assertEqual(self.run_("logout")[0], 0, "it is forgotten here also when the server knows it no more")

    def test_a_server_that_is_away(self):
        self.assertEqual(self.login()[0], 0)
        self.away = 1
        code, _, err = self.run_("logout")
        self.assertEqual(code, 1)
        self.assertIn("stays valid until somebody ends it", err)
        self.assertIn(self.url, json.loads(self.kept.read_text())["servers"])
        self.away = 1
        self.assertEqual(self.run_("logout", "--here")[0], 0)
        self.assertEqual(json.loads(self.kept.read_text())["servers"], {})
        self.assertEqual(self.run_("--server", "http://127.0.0.1:1", "apps")[0], 1)

    def test_where_a_key_is_never_sent(self):
        for bad in ("http://bridge.example.org", "ftp://x", "https://", "https://user@x.example", "x y"):
            with self.assertRaises(program.Failed, msg=bad):
                program.address(bad)
        for good, is_ in (("bridge.example.org", "https://bridge.example.org"), ("https://Bridge.Example.org/#/laptop", "https://bridge.example.org"), ("http://localhost:7070", "http://localhost:7070")):
            self.assertEqual(program.address(good), is_)
        self.assertEqual(self.login()[0], 0)
        key = json.loads(self.kept.read_text())["servers"][self.url]["key"]
        self.asked.clear()
        with self.assertRaises(program.Failed):
            program.Server(self.url, key).ask("/redirects")
        self.assertEqual([p for _, p, _ in self.asked], ["/api/v1/redirects"])
        self.assertTrue(all("pvl_" not in p for _, p, _ in self.asked))

    def test_a_program_with_a_key_of_the_environment(self):
        import apikeys
        k = apikeys.add(pctl, self.ctx, "ci", "read", [], 1, "root")
        with mock.patch.dict(os.environ, {"PCTL_SERVER": self.url, "PCTL_KEY": k["key"]}):
            self.assertEqual(self.run_("apps")[0], 0)
            self.assertIn("read", self.run_("whoami")[1])
            code, out, err = self.run_("logout")
            self.assertEqual(code, 0, err)
            self.assertIn("did not end the key", out)
        self.assertEqual(self.run_("login", "--key", self.url, typed=k["key"] + "\n")[0], 0)
        self.assertEqual(self.run_("apps")[0], 0)
        self.assertEqual(self.run_("login", "--key", self.url, typed="pva_wrong\n")[0], 1)
        self.assertEqual(self.run_("apps")[0], 0, "a login that fails takes nothing away")

    def test_what_is_shown(self):
        self.assertEqual(self.login()[0], 0)
        rows = {"environments": [{"app": "shop", "env": "production", "health": "healthy", "release": "a" * 64, "since": "2026-12-30T10:00:00Z", "hosts": ["shop.example"]},
                                 {"app": "blog", "env": "production", "health": "unhealthy", "release": "b" * 64, "since": None, "hosts": []}]}
        with mock.patch.object(apiv1.Calls, "environments", return_value=rows):
            code, out, _ = self.run_("apps")
            self.assertEqual(code, 1, "one is not well")
            self.assertEqual(out.splitlines()[1].split(), ["shop", "production", "healthy", "a" * 12, "2026-12-30", "10:00", "shop.example"])
            self.assertEqual(json.loads(self.run_("--json", "apps")[1]), rows["environments"])
        hist = {"active": "b" * 64, "history": [{"ts": "2026-12-30T09:00:00Z", "release": "b" * 64, "result": "healthy", "source": "pctl"}, {"ts": "2026-12-30T10:00:00Z", "release": "a" * 64, "result": "failed", "reason": "no answer"},
                                                {"ts": "2026-12-30T10:01:00Z", "release": "b" * 64, "result": "rolled back"}]}
        with mock.patch.object(apiv1.Calls, "releases", return_value=hist):
            out = self.run_("releases", "shop")[1].splitlines()
            self.assertEqual([("live" in x) for x in out[1:]], [False, False, True])
        with mock.patch.object(apiv1.Calls, "doctor", return_value={"findings": [{"severity": "high", "title": "T", "next": "do", "detail": "", "id": "x"}]}):
            code, out, _ = self.run_("doctor")
            self.assertEqual((code, out), (1, "high     T\n         next: do\n"))
        with mock.patch.object(apiv1.Calls, "events", return_value={"events": [{"ts": "2026-12-30T10:00:00Z", "event": "deploy", "app": "shop", "env": "production"}]}):
            self.assertEqual(self.run_("events")[1].split(), ["2026-12-30", "10:00:00", "deploy", "shop/production"])

    def test_a_rollback_is_typed_or_said(self):
        self.assertEqual(self.login()[0], 0)
        with mock.patch.object(apiv1.Calls, "rollback", return_value={"ok": True}) as back:
            code, _, err = self.run_("rollback", "shop", typed="")
            self.assertEqual((code, back.called), (1, False))
            self.assertIn("--yes", err)
            tty = io.StringIO("shop\n")
            tty.isatty = lambda: True
            with mock.patch.object(sys, "stdin", tty), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(program.main(["rollback", "shop"]), 1)
            self.assertFalse(back.called)
            self.assertEqual(self.run_("rollback", "shop", "--yes", "--to", "a" * 64)[0], 0)
            self.assertEqual(back.call_args[0][0], {"app": "shop", "env": "production", "confirm": "shop/production", "to": "a" * 64})

    def test_a_log_is_followed_over_a_restart_of_the_server(self):
        self.assertEqual(self.login()[0], 0)
        given = [{"lines": ["1 h w: a"], "after": "p1", "busy": False}, {"lines": [], "after": "p2", "busy": True}, "away", "away", {"lines": ["2 h w: \x1b]0;owned\x07b"], "after": "p3", "busy": False, "lost": 4}, KeyboardInterrupt]
        asked = []

        def ask(srv, path, timeout=0, **q):
            asked.append(q.get("after"))
            x = given.pop(0)
            if x is KeyboardInterrupt:
                raise x
            if x == "away":
                raise program.Failed("gone", "away")
            return x
        slept = []
        with mock.patch.object(program.Server, "ask", ask), mock.patch.object(program.time, "sleep", slept.append):
            code, out, err = self.run_("logs", "shop", "-f")
        self.assertEqual((code, asked, slept), (130, [None, "p1", "p2", "p2", "p2", "p3"], [2, 2, 2]))
        self.assertEqual(out, "1 h w: a\n2 h w: \x1b]0;owned\x07b\n", "a file gets what was written")
        self.assertEqual([x for x in err.splitlines()], ["-- the server does not answer; trying again", "-- it answers again", "-- the server's journal dropped 4 lines of all containers together"])
        screen = io.StringIO()
        screen.isatty = lambda: True
        program.say("\x1b[31mred\x1b[0m \x1b]0;owned\x07 \x1b[2J \x9b2J ok\tx", screen)
        self.assertEqual(screen.getvalue(), "\x1b[31mred\x1b[0m \ufffd]0;owned\ufffd \ufffd[2J \ufffd2J ok\tx\n")
        real = time.time
        ahead = [0.0]

        def sleep(sec):
            ahead[0] += sec
        with mock.patch.object(program.Server, "ask", mock.Mock(side_effect=[{"lines": [], "after": "p", "busy": False}] + [program.Failed("gone", "away")] * 500)), \
                mock.patch.object(program, "time", types.SimpleNamespace(time=lambda: real() + ahead[0], sleep=sleep)):
            self.assertEqual(self.run_("logs", "shop", "-f")[0], 1, "not for ever")
        self.assertAlmostEqual(ahead[0], program.PATIENCE, delta=6)

    def test_a_log_as_it_is_written_through_the_broker(self):
        self.assertEqual(self.login()[0], 0)
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        j = Journal(self, Path(t.name))
        j.write("before", "it began")
        out = io.StringIO()

        def client():
            s = program.Server(self.url, json.loads(self.kept.read_text())["servers"][self.url]["key"])
            for line in self.lines(s):
                out.write(line + "\n")
        with mock.patch.object(pctl, "load_redactions"), mock.patch.object(loglost, "between", return_value=0), mock.patch("envstate.front", return_value="web"):
            th = threading.Thread(target=client)
            th.start()
            time.sleep(0.6)
            j.write("while I watch")
            th.join(20)
        self.assertEqual([logsearch.message(x) for x in out.getvalue().splitlines()], ["before", "it began", "while I watch"])

    def lines(self, s):
        first = s.ask("/logs/follow", app="shop", env="production", n=5, wait=0)
        yield from first["lines"]
        yield from s.ask("/logs/follow", app="shop", env="production", n=5, wait=10, after=first["after"])["lines"]

    def test_the_file_is_given_by_the_server_and_runs_on_an_old_python(self):
        code, kind = console.STATIC["/pctl.py"]
        self.assertEqual((code, kind.split(";")[0]), ("pctl.py", "text/x-python"))
        import ast
        ast.parse((ROOT / "console" / "pctl.py").read_text(), feature_version=(3, 8))


if __name__ == "__main__":
    unittest.main()
