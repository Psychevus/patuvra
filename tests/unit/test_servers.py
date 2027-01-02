"""Several servers in one Bridge (servers.py, serverlink.py): both ends as two processes with a pipe between them, where ssh would be."""
import contextlib
import io
import json
import os
import stat
import subprocess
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

import attention  # noqa: E402
import pctl  # noqa: E402
import rootcall  # noqa: E402
import safefs  # noqa: E402
import serverlink  # noqa: E402
import servers  # noqa: E402
import sshpair  # noqa: E402

KEY = "ssh-ed25519 " + "A" * 68
OTHER_KEY = "ssh-ed25519 " + "B" * 68
R1, R2, R3 = ("1" * 64, "2" * 64, "3" * 64)

# What stands where ssh does: the other server, whose commands do what the test says.
OTHER = '''\
#!%(python)s
import json, os, sys, time, types
sys.path.insert(0, %(code)r)
from pathlib import Path
import contextlib, pctl, rootcall, serverlink
top = Path(%(top)r)
(top / "argv").write_text(json.dumps(sys.argv))
does = json.loads((top / "does").read_text())
if does.get("dead"):
    sys.stderr.write("ssh: connect to host other.example port 22: Connection refused\\n")
    raise SystemExit(255)
if does.get("raw") is not None:
    sys.stdin.readline(); sys.stdout.write(does["raw"]); raise SystemExit(0)
if does.get("hangs"):
    time.sleep(60)
ctx = types.SimpleNamespace(state=top / "state", run=top / "run", p={}, actor=None, event=lambda kind, **k: open(top / "events", "a").write(json.dumps([kind, k]) + "\\n"))
serverlink.WAIT = 3
def summary(p, c, role):
    print("a line of this server's own log", file=sys.stderr, flush=True)
    return {**does.get("said", {}), "role": role}
serverlink.summary = summary
rootcall.record = lambda c, rec: open(top / "record", "a").write(json.dumps(rec) + "\\n")
@contextlib.contextmanager
def locked(c, name="pctl", blocking=True):
    does["busy"] = does.get("busy", 0) - 1
    if does["busy"] >= 0:
        raise BlockingIOError()
    yield
pctl.locked = locked
def command(kind):
    def run(c, args, emit):
        print("a line of the deploy", flush=True)
        os.system("echo a line of a program")
        (top / "did").write_text(json.dumps([kind, c.actor, args.app, args.env, args.release, args.to, args.schema_changed_ok]))
        for _ in range(int(does.get("lines", 0))):
            time.sleep(0.02); print("x" * 200, file=sys.stderr, flush=True)
        if does.get("fails"):
            raise pctl.PctlError(does["fails"], hint="look there")
        if does.get("held") and not args.schema_changed_ok:
            raise pctl.RollbackHeld("the database changed", {"state": "changed", "changes": ["users: a new column"]}, hint="think")
        (top / "finished").write_text("x")
        emit({"result": "active", "detail": "it is live"})
    return run
raise SystemExit(serverlink.serve(pctl, ctx, "home", %(role)r, {k: command(k) for k in ("deploy", "approve", "rollback", "restart")}))
'''
SAID = {"name": "Second", "version": "0.28.0", "ts": "2026-12-31T02:00:00Z", "bridge": "bridge.example.org", "host": {"mem_total": 8 << 30, "mem_available": 4 << 30, "disk_total": 1 << 40, "disk_free": 1 << 39},
        "apps": [{"app": "shop", "env": "production", "release": R1, "since": "2026-12-30T10:00:00Z", "source": "git:abc", "hosts": ["shop.example.org"], "private": False, "healthy": 1, "of": 1,
                  "restarts": 0, "waits": {"release": R2, "reasons": ["it changes the database"]}, "back": R3, "note": ""}],
        "not_serving": [{"app": "blog", "env": "production", "said": "is not live", "next": "pctl plan"}],
        "findings": [{"severity": "high", "title": "The disk is nearly full"}], "findings_total": 4}


def in_dir(top: Path) -> types.SimpleNamespace:
    (top / "state").mkdir(parents=True)
    events = []
    return types.SimpleNamespace(state=top / "state", run=top / "run", p={"age_identity": str(top / "etc/keys/host.agekey"), "domain": "example.org"}, actor=None,
                                 events=events, event=lambda kind, **k: events.append((kind, k)))


class Two(unittest.TestCase):
    """This server in self.ctx; the one it asks below self.other."""
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.top, self.other = Path(t.name), Path(t.name) / "other"
        self.other.mkdir()
        self.ctx = in_dir(self.top / "here")
        (self.top / "bin").mkdir()
        self.lets("deploy")
        self.does(said=SAID)
        p = mock.patch.dict(os.environ, {"PATH": f"{self.top / 'bin'}:{os.environ['PATH']}"})
        p.start()
        self.addCleanup(p.stop)
        servers._keep(pctl, self.ctx, {"second": {"host": "other.example", "port": 2222, "fingerprint": "SHA256:x", "added": "2026-12-31T00:00:00Z"}})

    def lets(self, role):
        f = self.top / "bin/ssh"
        f.write_text(OTHER % {"python": sys.executable, "code": str(ROOT / "pctl"), "top": str(self.other), "role": role})
        f.chmod(0o755)

    def does(self, **what):
        (self.other / "does").write_text(json.dumps(what))

    def read(self, name):
        return json.loads((self.other / name).read_text())

    def act(self, do, **kw):
        lines = []
        try:
            return servers.act(pctl, self.ctx, "second", do, "shop", "production", "user:kim", tell=lines.append, **kw), lines
        finally:
            self.lines = lines


class TestAsking(Two):
    def test_how_it_is_comes_back_and_is_kept_for_bridge(self):
        r, = servers.look(pctl, self.ctx)
        self.assertEqual((r["said"]["version"], r["said"]["role"], r["said"]["apps"][0]["app"], r["said"]["apps"][0]["back"]), ("0.28.0", "deploy", "shop", R3))
        self.assertNotIn("failed", r)
        k, = servers.known(pctl, self.ctx)
        self.assertEqual((k["name"], k["host"], k["said"]), ("second", "other.example", r["said"]))
        self.assertNotIn("fingerprint", k)
        self.assertEqual(stat.S_IMODE(servers.record_path(self.ctx, "second").stat().st_mode) & 0o022, 0)

    def test_what_it_says_is_checked_before_it_is_kept(self):
        self.does(said={**SAID, "apps": [{**SAID["apps"][0], "app": "../../etc"}], "name": "a\x1b[2Jb", "own": "field"})
        r, = servers.look(pctl, self.ctx)
        self.assertEqual((r["said"]["apps"], r["said"]["name"]), ([], "a[2Jb"))
        self.assertNotIn("own", servers.known(pctl, self.ctx)[0]["said"])

    def test_it_goes_with_a_key_of_its_own_to_the_one_host_key_that_was_pinned(self):
        servers.look(pctl, self.ctx)
        a = self.read("argv")
        self.assertEqual(a[-1], "root@other.example")
        self.assertEqual(a[a.index("-i") + 1], str(servers.key_dir(self.ctx) / "id_ed25519"))
        for o in ("StrictHostKeyChecking=yes", f"UserKnownHostsFile={servers.key_dir(self.ctx) / 'second.known'}", "GlobalKnownHostsFile=/dev/null", "BatchMode=yes"):
            self.assertIn(o, a)

    def test_one_that_is_silent_keeps_what_was_known_with_its_time_and_is_said_to_be_silent(self):
        first, = servers.look(pctl, self.ctx)
        self.does(dead=True)
        with mock.patch.object(pctl, "iso", lambda *a: "2027-01-01T00:00:00Z"):
            r, = servers.look(pctl, self.ctx)
        self.assertIn("Connection refused", r["failed"])
        self.assertEqual((r["said"], r["at"], r["since"], r["asked"]), (first["said"], first["at"], "2027-01-01T00:00:00Z", "2027-01-01T00:00:00Z"))
        with mock.patch.object(pctl, "iso", lambda *a: "2027-01-01T00:05:00Z"):
            r, = servers.look(pctl, self.ctx)
        self.assertEqual(r["since"], "2027-01-01T00:00:00Z", "since when, not since the last look")
        self.does(said=SAID)
        r, = servers.look(pctl, self.ctx)
        self.assertNotIn("failed", r)
        self.assertNotIn("since", r)

    def test_a_slow_one_is_given_up_and_nobody_waits_for_it(self):
        self.does(hangs=True)
        t = time.monotonic()
        with mock.patch.object(servers, "LOOK_S", 0.5):
            r, = servers.look(pctl, self.ctx)
        self.assertLess(time.monotonic() - t, 10)
        self.assertIn("did not answer within 0.5 seconds", r["failed"])

    def test_an_answer_that_is_none_is_not_taken(self):
        for raw, why in (("hello\n", "something else"), ("[1]\n", "something else"), ("{\"ok\": true, \"result\": " + "[" * 100000 + "\n", "something else")):
            self.does(raw=raw)
            r, = servers.look(pctl, self.ctx)
            self.assertIn(why, r["failed"])
        for raw in ("x" * 400_000, json.dumps({"ok": True, "result": SAID}).ljust(400_000)):          # more than a pipe holds; cut, the second would be an answer
            self.does(raw=raw)
            with mock.patch.object(servers, "SAID_MAX", 5000), mock.patch.object(servers, "LOOK_S", 5):
                r, = servers.look(pctl, self.ctx)
            self.assertIn("something else", r["failed"])

    def test_the_timer_asks_when_the_last_answer_is_old_and_not_before(self):
        asked = []
        with mock.patch.object(servers, "_look", lambda p, ctx, n, c: asked.append(n)):
            servers.look_when_due(pctl, self.ctx)
            self.assertEqual(asked, ["second"])
            f = servers.record_path(self.ctx, "second")
            f.parent.mkdir(exist_ok=True)
            f.write_text(json.dumps({"asked": pctl.iso()}))
            servers.look_when_due(pctl, self.ctx)
            self.assertEqual(asked, ["second"])
            f.write_text(json.dumps({"asked": pctl.iso(time.time() - servers.EVERY - 1)}))
            servers.look_when_due(pctl, self.ctx)
            self.assertEqual(asked, ["second"] * 2)

    def test_a_list_that_cannot_be_read_is_not_an_empty_one(self):
        servers.conf_path(self.ctx).write_text("{\"servers\": ")
        with self.assertRaisesRegex(pctl.PctlError, "cannot be read"):
            servers.known(pctl, self.ctx)
        servers.conf_path(self.ctx).unlink()
        self.assertEqual(servers.known(pctl, self.ctx), [])

    def test_the_record_of_a_server_that_is_no_more_goes(self):
        servers.look(pctl, self.ctx)
        servers._keep(pctl, self.ctx, {"third": {"host": "other.example", "port": 22, "fingerprint": "SHA256:y"}})
        servers.look(pctl, self.ctx)
        self.assertEqual([f.name for f in (self.ctx.state / "servers").iterdir()], ["third.json"])


class TestWhatItSaysIsNotTrusted(unittest.TestCase):
    def shaped(self, **over):
        return servers.shaped(pctl, {**SAID, **over})

    def test_names_releases_and_hosts_are_what_they_must_be_or_are_left_out(self):
        a = SAID["apps"][0]
        d = self.shaped(apps=[a, {**a, "app": "../etc"}, {**a, "env": "<b>"}, {**a, "app": 5}, "x", {**a, "app": "two", "release": "rm -rf", "back": ["x"], "hosts": ["javascript:alert(1)", "ok.example.org", 3],
                                                                                                "waits": {"release": "x"}, "healthy": "many", "restarts": True}])
        self.assertEqual([x["app"] for x in d["apps"]], ["shop", "two"])
        two = d["apps"][1]
        self.assertEqual((two["release"], two["back"], two["hosts"], two["waits"], two["healthy"], two["restarts"]), (None, None, ["ok.example.org"], None, 0, 0))

    def test_its_text_has_no_control_characters_and_an_end(self):
        d = self.shaped(name="Se\x1b[31mcond\n", version="9" * 5000, bridge="evil.example/path", findings=[{"severity": "fatal", "title": "x"}, {"severity": "high", "title": "a\x00b"}, {"title": 3}])
        self.assertEqual((d["name"], len(d["version"]), d["bridge"]), ("Se[31mcond", 400, None))
        self.assertEqual(d["findings"], [{"severity": "high", "title": "ab"}])

    def test_whatever_it_sends_an_answer_has_every_part(self):
        want = set(servers.shaped(pctl, SAID))
        for said in (None, [], "x", {}, {"apps": 5, "host": [], "findings": {"a": 1}, "not_serving": "x", "role": "admin"}, {"apps": [None] * 5000}):
            d = servers.shaped(pctl, said)
            self.assertEqual(set(d), want)
            self.assertEqual((d["apps"], d["role"], d["host"]["mem_total"]), ([], "read", None))

    def test_what_is_nested_without_end_or_very_long_is_cut(self):
        deep = {}
        for _ in range(100):
            deep = {"a": deep}
        self.assertIn("None", str(servers.clean(deep)))
        self.assertEqual(len(servers.clean(["x"] * 5000)), 600)
        self.assertIsNone(servers.clean(1e300))


class TestAChange(Two):
    def test_the_other_server_does_it_under_who_asked_and_this_one_writes_it_down(self):
        r, lines = self.act("deploy")
        self.assertEqual(r, {"server": "second", "result": {"result": "active", "detail": "it is live"}})
        self.assertEqual(self.read("did"), ["deploy", "server:home/kim", "shop", "production", None, None, False])
        self.assertEqual(lines, ["a line of the deploy", "a line of a program"], "what it prints comes here, and is not taken for its answer")
        self.assertIn(("server.asked", {"server": "second", "action": "deploy", "app": "shop", "env": "production", "by": "user:kim", "ok": True}), self.ctx.events)
        self.assertEqual(servers.known(pctl, self.ctx)[0]["said"]["version"], "0.28.0", "how it is after that is asked at once")
        asked, answered = map(json.loads, (self.other / "record").read_text().splitlines())
        self.assertEqual((asked["phase"], asked["asserted_by"], answered["phase"], answered["ok"]), ("asked", "server:home/kim", "answered", True))

    def test_a_release_is_approved_or_gone_back_to_by_its_name(self):
        self.act("approve", release=R2)
        self.assertEqual(self.read("did")[:5], ["approve", "server:home/kim", "shop", "production", R2])
        self.act("rollback", release=R3, schema_changed_ok=True)
        self.assertEqual(self.read("did")[-2:], [R3, True])

    def test_one_that_may_only_look_is_refused_there(self):
        self.lets("read")
        with self.assertRaisesRegex(pctl.PctlError, "second: home may only look at this server"):
            self.act("deploy")
        self.assertFalse((self.other / "did").exists())
        self.assertEqual(self.lines, [])
        r, = servers.look(pctl, self.ctx)
        self.assertEqual(r["said"]["role"], "read")

    def test_only_one_that_may_change_something_reads_what_is_printed_there(self):
        c = servers.one(pctl, self.ctx, "second")
        for role, want in (("deploy", ["a line of this server's own log"]), ("read", [])):
            self.lets(role)
            lines = []
            self.assertTrue(servers.ask(self.ctx, "second", c, {"do": "look"}, 40, tell=lines.append)["ok"])
            self.assertEqual(lines, want)

    def test_a_refusal_comes_with_its_reason_and_what_to_do(self):
        self.does(said=SAID, fails="the image is not there")
        with self.assertRaisesRegex(pctl.PctlError, "second: the image is not there") as c:
            self.act("deploy")
        self.assertEqual(c.exception.hint, "look there")
        self.assertEqual([k for k, d in self.ctx.events if k == "server.asked" and not d["ok"]], ["server.asked"])

    def test_a_changed_database_is_the_same_question_as_on_one_server(self):
        self.does(said=SAID, held=True)
        with self.assertRaises(pctl.RollbackHeld) as c:
            self.act("rollback")
        self.assertEqual(c.exception.check["changes"], ["users: a new column"])
        self.assertEqual(self.act("rollback", schema_changed_ok=True)[0]["result"]["result"], "active")

    def test_what_takes_the_other_server_a_moment_is_waited_for_and_what_takes_long_is_said(self):
        self.does(said=SAID, busy=3)
        self.act("restart")
        self.assertTrue((self.other / "finished").exists())
        self.does(said=SAID, busy=10 ** 6)
        with self.assertRaisesRegex(BlockingIOError, "second: another operation is in progress"):
            self.act("restart")

    def test_without_an_answer_nobody_claims_that_it_was_done_or_not(self):
        self.does(dead=True)
        with self.assertRaisesRegex(pctl.PctlError, "Whether second did it is not known here"):
            self.act("deploy")
        self.assertIn("server.lost", [k for k, _ in self.ctx.events])

    def test_a_deploy_goes_on_to_its_end_when_the_other_side_is_gone(self):
        self.does(said=SAID, lines=100)
        proc = subprocess.Popen(sshpair.argv(self.top, "x", "other.example", 22), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        proc.stdin.write(json.dumps({"v": 1, "do": "deploy", "app": "shop", "env": "production"}).encode() + b"\n")
        proc.stdin.flush()
        self.assertTrue(proc.stderr.readline())
        for f in (proc.stdin, proc.stdout, proc.stderr):                # the link is cut: every pipe of the forced command has no other end
            f.close()
        proc.wait(30)
        self.assertTrue((self.other / "finished").exists())
        self.assertEqual(json.loads((self.other / "record").read_text().splitlines()[-1])["ok"], True)

    def test_only_what_is_on_the_list_can_be_asked_and_only_for_names(self):
        with self.assertRaisesRegex(pctl.PctlError, "none of deploy, approve, rollback, restart"):
            self.act("destroy")
        with self.assertRaises(pctl.PctlError):
            servers.act(pctl, self.ctx, "second", "deploy", "../x", "production", "user:kim")
        with self.assertRaisesRegex(pctl.PctlError, "knows no server"):
            servers.act(pctl, self.ctx, "third", "deploy", "shop", "production", "user:kim")
        self.assertFalse((self.other / "argv").exists())


class TestTheEndThatAnswers(unittest.TestCase):
    """What a server that asks can say, which is not trusted either."""
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.ctx, self.did, self.recorded = in_dir(Path(t.name)), [], []
        for p in (mock.patch.object(rootcall, "record", lambda c, r: self.recorded.append(r)), mock.patch.object(pctl, "locked", lambda *a, **k: contextlib.nullcontext()),
                  mock.patch.object(serverlink, "summary", lambda p, c, role: {"role": role})):
            p.start()
            self.addCleanup(p.stop)

    def ask(self, q, role="deploy"):
        raw = q if isinstance(q, bytes) else json.dumps(q).encode()
        return serverlink._answer(pctl, self.ctx, "home", role, raw, {k: lambda c, a, e, k=k: (self.did.append((k, a)), e({"result": k})) for k in servers.ACTS})

    def test_a_question_is_checked_field_by_field(self):
        good = {"v": 1, "do": "deploy", "app": "shop", "env": "production", "by": "kim"}
        for bad, why in ((b"", "starts nothing else"), (b"ls -la", "starts nothing else"), ([], "does not know"), ({**good, "v": 2}, "does not know"), ({**good, "do": "destroy"}, "nothing another server can ask"),
                         ({**good, "do": ["deploy"]}, "nothing another server can ask"), ({**good, "app": "../x"}, "invalid app"), ({**good, "app": None}, "needed"), ({**good, "env": "a b"}, "invalid environment"),
                         ({**good, "do": "rollback", "release": "--help"}, "no release"), ({**good, "do": "approve"}, "release that is approved")):
            got = self.ask(bad)
            self.assertFalse(got["ok"], bad)
            self.assertIn(why, got["error"])
        self.assertEqual((self.did, self.recorded), ([], []))
        self.assertTrue(self.ask(good)["ok"])

    def test_the_name_of_who_asked_is_one_or_it_is_unknown(self):
        for by, want in (("kim@example.com", "server:home/kim@example.com"), ("a\nb", "server:home/unknown"), (None, "server:home/unknown"), ("x" * 200, "server:home/unknown"), ("root/../x", "server:home/unknown")):
            self.ask({"v": 1, "do": "restart", "app": "shop", "env": "production", "by": by})
            self.assertEqual(self.ctx.actor, want)

    def test_what_cannot_be_written_down_is_not_done(self):
        with mock.patch.object(rootcall, "record", side_effect=OSError(28, "No space left on device")):
            got = self.ask({"v": 1, "do": "deploy", "app": "shop", "env": "production"})
        self.assertFalse(got["ok"])
        self.assertEqual(self.did, [])

    def test_a_fault_of_this_server_is_said_without_its_insides(self):
        with mock.patch.object(serverlink, "summary", side_effect=KeyError("secret inside")), contextlib.redirect_stderr(io.StringIO()):
            got = self.ask({"v": 1, "do": "look"})
        self.assertFalse(got["ok"])
        self.assertNotIn("secret inside", json.dumps(got))

    def test_a_question_that_never_ends_or_never_comes_is_given_up(self):
        r, w = os.pipe()
        self.addCleanup(os.close, r)
        threading.Thread(target=lambda: (contextlib.suppress(OSError), os.write(w, b"x" * 9000)), daemon=True).start()
        self.assertEqual(len(serverlink._line(r)), serverlink.LINE_MAX)
        os.close(w)
        r2, w2 = os.pipe()
        with mock.patch.object(serverlink, "SILENCE", 0.1):
            self.assertEqual(serverlink._line(r2), b"")
        os.close(r2)
        os.close(w2)


class TestMadeKnown(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.top = Path(t.name)
        self.ctx, self.auth = in_dir(self.top), self.top / "root/.ssh/authorized_keys"

    def test_the_other_side_gives_a_name_and_a_role_and_nothing_else_of_it(self):
        self.auth.parent.mkdir(parents=True)
        self.auth.write_text("ssh-ed25519 CCCC me@laptop\n")
        r = serverlink.accept(pctl, self.ctx, "home", KEY + " paas-servers", "10.0.0.5", "read", self.auth)
        self.assertEqual((r["name"], r["role"]), ("home", "read"))
        lines = self.auth.read_text().splitlines()
        self.assertEqual(lines, ["ssh-ed25519 CCCC me@laptop", f'restrict,from="10.0.0.5",command="/usr/local/sbin/pctl servers serve home read" {KEY} paas-servers'])
        self.assertEqual(serverlink.accepted(self.auth), [{"name": "home", "from": "10.0.0.5", "role": "read"}])

    def test_a_new_role_or_a_new_key_takes_the_place_of_the_old_line(self):
        serverlink.accept(pctl, self.ctx, "home", KEY, "10.0.0.5", "read", self.auth)
        serverlink.accept(pctl, self.ctx, "homework", OTHER_KEY, "10.0.0.6", "read", self.auth)
        serverlink.accept(pctl, self.ctx, "home", KEY, "10.0.0.5", "deploy", self.auth)
        self.assertEqual({(x["name"], x["role"]) for x in serverlink.accepted(self.auth)}, {("home", "deploy"), ("homework", "read")})
        third = "ssh-ed25519 " + "D" * 68
        serverlink.accept(pctl, self.ctx, "home", third, "10.0.0.5", "read", self.auth)
        self.assertEqual(self.auth.read_text().count("servers serve home "), 1)
        self.assertNotIn(KEY, self.auth.read_text())

    def test_one_is_shut_out_or_all_and_nobody_else(self):
        self.auth.parent.mkdir(parents=True)
        self.auth.write_text("ssh-ed25519 CCCC me@laptop\n" + f'restrict,command="/usr/local/sbin/pctl build serve ab" {OTHER_KEY} paas-build-for\n')
        serverlink.accept(pctl, self.ctx, "home", KEY, "10.0.0.5", "read", self.auth)
        self.assertEqual(serverlink.refuse(pctl, self.ctx, "hom", self.auth), {"removed": 0})
        self.assertEqual(serverlink.refuse(pctl, self.ctx, "home", self.auth), {"removed": 1})
        serverlink.accept(pctl, self.ctx, "home", KEY, "10.0.0.5", "read", self.auth)
        self.assertEqual(serverlink.refuse(pctl, self.ctx, None, self.auth), {"removed": 1})
        self.assertEqual(len(self.auth.read_text().splitlines()), 2)

    def test_what_is_no_key_name_role_or_address_is_refused(self):
        for name, key, src, role in (("Home!", KEY, "10.0.0.5", "read"), ("home", KEY + '\nssh-ed25519 X', "10.0.0.5", "read"), ("home", KEY, '10.0.0.5",command="sh', "read"), ("home", KEY, "10.0.0.5", "admin"), ("home", KEY, "10.0.0.5", "")):
            with self.assertRaises(pctl.PctlError):
                serverlink.accept(pctl, self.ctx, name, key, src, role, self.auth)
        self.assertFalse(self.auth.exists())

    def test_a_server_is_added_when_its_host_key_is_the_one_it_said_and_it_answers(self):
        scanned, answer = ("other.example ssh-ed25519 KKKK", "SHA256:right"), {"ok": True, "result": SAID}
        with mock.patch.object(sshpair, "scanned", lambda p, h, n: scanned), mock.patch.object(sshpair, "own_key", lambda p, kd, c: kd.mkdir(parents=True, exist_ok=True) or f"{KEY} {c}"), \
                mock.patch.object(servers, "ask", lambda *a, **k: answer):
            r = servers.add(pctl, self.ctx, "second", "Other.Example", 2222)
            self.assertEqual(r["state"], "not added yet")
            self.assertIn(f"servers accept patuvra --key '{KEY} paas-servers' --from ", r["on_the_other"])
            self.assertEqual(r["then"], "pctl servers add second other.example --port 2222 --fingerprint SHA256:... with what that command prints")
            self.assertEqual(servers.conf(pctl, self.ctx), {})
            with self.assertRaisesRegex(pctl.PctlError, "another machine, or somebody stands in between"):
                servers.add(pctl, self.ctx, "second", "other.example", 2222, "SHA256:wrong")
            answer = {"ok": False, "error": "no"}
            with self.assertRaisesRegex(pctl.PctlError, "It was not added"):
                servers.add(pctl, self.ctx, "second", "other.example", 2222, "SHA256:right")
            self.assertEqual(sorted(f.name for f in servers.key_dir(self.ctx).iterdir()), [])
            self.assertEqual(servers.conf(pctl, self.ctx), {})
            answer = {"ok": True, "result": SAID}
            r = servers.add(pctl, self.ctx, "second", "other.example", 2222, "SHA256:right")
            self.assertEqual((r["state"], servers.conf(pctl, self.ctx)["second"]["port"]), ("added", 2222))
            self.assertEqual(safefs.read_text(servers.key_dir(self.ctx) / "second.known"), scanned[0] + "\n")
            with self.assertRaisesRegex(pctl.PctlError, "is the server second already"):
                servers.add(pctl, self.ctx, "again", "other.example", 2222, "SHA256:right")
            servers.remove(pctl, self.ctx, "second")
            self.assertEqual((servers.conf(pctl, self.ctx), sorted(servers.key_dir(self.ctx).iterdir()), servers.kept(self.ctx, "second")), ({}, [], {}))

    def test_there_is_an_end_to_how_many(self):
        servers._keep(pctl, self.ctx, {f"s{i}": {"host": "h.example", "port": 22, "fingerprint": f"SHA256:{i}"} for i in range(servers.MOST)})
        with self.assertRaisesRegex(pctl.PctlError, f"{servers.MOST} other servers at most"):
            servers.add(pctl, self.ctx, "more", "other.example")


class TestToldToPeople(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.ctx = in_dir(Path(t.name))
        servers._keep(pctl, self.ctx, {"second": {"host": "h.example", "port": 22, "fingerprint": "SHA256:x"}})
        servers.record_path(self.ctx, "second").parent.mkdir()

    def rec(self, **kw):
        servers.record_path(self.ctx, "second").write_text(json.dumps(kw))
        return attention.servers_away(pctl, self.ctx)

    def test_the_doctor_says_it_when_one_has_been_silent_for_a_while(self):
        self.assertEqual(self.rec(at=pctl.iso(), asked=pctl.iso(), said={}), [])
        self.assertEqual(self.rec(asked=pctl.iso(), failed="refused", since=pctl.iso(time.time() - 60)), [])
        f, = self.rec(asked=pctl.iso(), failed="refused", since=pctl.iso(time.time() - servers.AWAY - 5))
        self.assertEqual((f["severity"], f["title"]), ("high", "The server second does not answer"))
        self.assertIn("refused", f["observations"][0])
        self.assertTrue(self.rec(asked=pctl.iso(), failed="refused", since=None), "no time that can be read is no reason to say nothing")

    def test_bridge_asks_root_and_only_for_these(self):
        self.assertEqual(rootcall.argv("server-deploy", ["second", "shop", "production"], "console:ab")[2:], ["server-deploy", "second", "shop", "production", "--by", "console:ab"])
        self.assertEqual(rootcall.argv("server-rollback", ["second", "shop", "production"], "console:ab", to=R3, schema_changed_ok=True)[-3:], ["--to", R3, "--schema-changed-ok"])
        for a, w in (("server-deploy", ["-oProxyCommand=x", "shop", "production"]), ("server-approve", ["second", "shop", "production"]), ("server-serve", ["a", "b"]), ("server-", []), ("server-look", ["second", "shop", "production"])):
            with self.assertRaises(rootcall.Refused):
                rootcall.argv(a, w, "console:ab")
        self.assertEqual(rootcall.argv("server-restart", ["second", "shop", "production"], "console:ab", to=R3, schema_changed_ok=True)[2:], ["server-restart", "second", "shop", "production", "--by", "console:ab"])
        self.assertIsNone(rootcall.lock_name("server-deploy", ["second", "shop", "production"]))
        got = []
        with mock.patch.object(servers, "act", lambda p, c, *a, **k: got.append((a, k)) or {}), mock.patch.object(servers, "look", lambda p, c: [1, 2]):
            rootcall._do(pctl, self.ctx, "server-approve", ["second", "shop", "production", R2], "console:ab", {})
            rootcall._do(pctl, self.ctx, "server-rollback", ["second", "shop", "production"], "console:ab", {"to": R3})
            self.assertEqual(rootcall._do(pctl, self.ctx, "server-look", [], "console:ab", {}), {"servers": 2})
        self.assertEqual(got, [(("second", "approve", "shop", "production", "console:ab"), {"release": R2, "schema_changed_ok": False}),
                               (("second", "rollback", "shop", "production", "console:ab"), {"release": R3, "schema_changed_ok": False})])


if __name__ == "__main__":
    unittest.main()
