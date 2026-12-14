"""Warm standby: the parts that decide what is shipped, who may write, and when a takeover is refused. The whole path
runs between two Docker daemons and a real SSH hop in tests/realistic/standby_e2e.py."""
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import pctl  # noqa: E402
import standby as sb  # noqa: E402

KEY = "ssh-ed25519 " + "A" * 68 + " paas-standby"


class Shipping(unittest.TestCase):
    def test_rsync_line(self):
        s = {"name": "wal/main", "src": "/var/lib/docker/volumes/x/_data", "delete": True, "exclude": ["/keys/standby/"]}
        a = sb.rsync_argv(s, "root@standby.example.org:", ["ssh", "-p", "22"])
        self.assertEqual(a[-2:], ["/var/lib/docker/volumes/x/_data/", "root@standby.example.org:wal/main/"])
        for flag in ("-a", "--numeric-ids", "--partial", "--delay-updates", "--mkpath", "--delete-after",
                     "--exclude=/keys/standby/"):
            self.assertIn(flag, a)
        self.assertEqual(a[a.index("-e") + 1], "ssh -p 22")
        local = sb.rsync_argv({"name": "etc", "src": "/etc/paas/"}, "/tmp/in", None)
        self.assertEqual(local[-2:], ["/etc/paas/", "/tmp/in/etc/"])
        self.assertNotIn("--delete-after", local)
        self.assertEqual(sb._dest({"host": "2001:db8::1"}), "root@[2001:db8::1]:")

    def test_late_or_failed_streams_are_findings(self):
        rows = {"wal/main": {"ok": True, "age": 30}, "etc": {"ok": True, "age": 600},
                "heartbeat": {"ok": False, "age": 900, "error": "Connection refused"},
                "volumes/x": {"ok": True, "age": 5000}, "state": {"ok": True, "age": None}}
        f = {x["title"]: x["severity"] for x in sb.ship_findings(rows)}
        self.assertEqual(f, {"The standby is behind on heartbeat": "high", "The standby is behind on volumes/x": "medium",
                             "The standby is behind on state": "medium"})


class Accept(unittest.TestCase):
    def setUp(self):
        if not shutil.which("rrsync"):
            self.skipTest("needs rrsync (rsync 3.2.4+)")
        self.t = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.t, True)

    def test_the_key_may_only_write_into_the_incoming_folder_from_the_primary(self):
        auth = self.t / "authorized_keys"
        auth.write_text("ssh-ed25519 BBBB owner@laptop\nrestrict,command=\"x\" ssh-ed25519 CCCC paas-standby\n")
        r = sb.accept(pctl, KEY, "203.0.113.10", incoming=self.t / "in", authorized=auth)
        lines = auth.read_text().splitlines()
        self.assertEqual(lines[0], "ssh-ed25519 BBBB owner@laptop")              # other keys stay
        self.assertEqual(len(lines), 2)                                          # an older pairing is replaced
        self.assertTrue(lines[1].startswith('restrict,from="203.0.113.10",command="'))
        self.assertIn(f' -wo {self.t / "in"}" ssh-ed25519 ', lines[1])
        self.assertEqual(oct(os.stat(self.t / "in").st_mode & 0o777), "0o700")
        self.assertEqual(oct(os.stat(auth).st_mode & 0o777), "0o600")
        self.assertEqual(r["from"], "203.0.113.10")
        for bad_key in ("ssh-rsa AAAA", "ssh-ed25519 short", KEY + '"\ncommand="sh"'):
            with self.assertRaises(sb.StandbyError):
                sb.accept(pctl, bad_key, "203.0.113.10", incoming=self.t / "in", authorized=auth)
        for bad_from in ('198.51.100.4",command="sh', "", "a b"):
            with self.assertRaises(sb.StandbyError):
                sb.accept(pctl, KEY, bad_from, incoming=self.t / "in", authorized=auth)


class Promote(unittest.TestCase):
    def setUp(self):
        self.t = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.t, True)
        self.inc = self.t / "in"
        (self.inc / "heartbeat").mkdir(parents=True)
        (self.inc / "state").mkdir()

    def beat(self, age):
        (self.inc / "heartbeat" / "heartbeat.json").write_text(json.dumps({"epoch": time.time() - age, "primary_time": "x"}))

    def test_refused_while_the_primary_is_heard_from(self):
        self.beat(20)
        plan = sb.plan_promote(None, pctl, None, incoming=self.inc)
        self.assertTrue(any("heard from" in b for b in plan["blockers"]))
        self.assertFalse(sb.plan_promote(None, pctl, None, incoming=self.inc, force=True)["blockers"])
        self.beat(sb.STALE_HEARTBEAT + 5)
        (self.t / "observed.json").unlink()          # a standby that first hears of the primary now
        self.assertFalse(sb.plan_promote(None, pctl, None, incoming=self.inc)["blockers"])
        with self.assertRaisesRegex(sb.StandbyError, "type PROMOTE"):
            sb.promote(None, pctl, None, "promote", incoming=self.inc)
        shutil.rmtree(self.inc / "heartbeat")
        with self.assertRaisesRegex(sb.StandbyError, "nothing has been received"):
            sb.plan_promote(None, pctl, None, incoming=self.inc)

    def test_a_primary_whose_clock_runs_behind_is_still_heard(self):
        """0.19 audit: the 3-minute rule read the primary's own clock; ten minutes slow, it looked long gone."""
        self.beat(600)
        sb.observe(self.inc)                         # the warm timer: first sight, taken at its word
        self.assertFalse(sb.plan_promote(None, pctl, None, incoming=self.inc, probe=False)["blockers"])
        self.beat(601)                               # it ships again a minute later: the content changed just now
        plan = sb.plan_promote(None, pctl, None, incoming=self.inc, probe=False)
        self.assertTrue(any("heard from" in b for b in plan["blockers"]), plan)

    def test_a_primary_that_still_serves_its_names_blocks_promote(self):
        (self.inc / "heartbeat" / "heartbeat.json").write_text(json.dumps(
            {"epoch": time.time() - 900, "primary_time": "x", "hosts": [{"host": "shop.example.com", "path": "/health"},
                                                                       {"host": "bad host", "path": "/"}]}))
        asked = []
        plan = sb.plan_promote(None, pctl, None, incoming=self.inc,
                               probe=lambda h, path: asked.append((h, path)) or "f" * 64)
        self.assertEqual(asked, [("shop.example.com", "/health")])     # a malformed name is never dialled
        self.assertTrue(any("still served" in b for b in plan["blockers"]))
        self.assertFalse(sb.plan_promote(None, pctl, None, incoming=self.inc, probe=lambda h, path: None)["blockers"])

    def test_promote_revokes_the_primarys_key_first(self):
        ak = self.t / "authorized_keys"
        ak.write_text("ssh-ed25519 AAAA mine\nrestrict,command=\"rrsync -wo /x\" ssh-ed25519 BBBB paas-standby\n")
        self.assertTrue(sb.revoke_primary(pctl, ak))
        self.assertEqual(ak.read_text(), "ssh-ed25519 AAAA mine\n")
        self.assertFalse(sb.revoke_primary(pctl, ak))

    def test_the_old_primary_is_told_when_its_key_is_refused(self):
        f = sb.ship_findings({"heartbeat": {"ok": False, "age": 400, "error": "root@sb: Permission denied (publickey)."}})
        self.assertEqual(f[0]["severity"], "critical")
        self.assertIn("fence", f[0]["action"])

    def test_links_are_put_back_as_the_primary_had_them(self):
        d = self.t / "vol"
        (d / "a").mkdir(parents=True)
        os.symlink("/rsyncd-munged/../img/logo.svg", d / "a" / "cur")
        os.symlink("plain", d / "keep")
        self.assertEqual(sb.unmunge_links(str(d)), 1)
        self.assertEqual(os.readlink(d / "a" / "cur"), "../img/logo.svg")
        self.assertEqual(os.readlink(d / "keep"), "plain")


class FakeP:
    """pctl as promote uses it, with docker, rsync and systemctl recorded instead of run."""
    def __init__(self, fail_on=None):
        self.calls, self.fail_on, self.containers = [], fail_on, set()
        self.write_atomic, self.read_json, self.iso = pctl.write_atomic, pctl.read_json, pctl.iso

    def run(self, argv, check=True, timeout=None):
        self.calls.append(argv)
        if self.fail_on and self.fail_on(argv):
            self.fail_on = None
            raise pctl.PctlError("rsync: connection unexpectedly closed")
        rc, out = 0, ""
        if argv[:2] == ["docker", "rm"]:
            self.containers.discard(argv[-1])
        if argv[:2] == ["docker", "inspect"]:
            rc = 0 if argv[-1] in self.containers else 1
            out = "true" if rc == 0 and "-f" in argv else ""
        if argv[:3] == ["docker", "ps", "-a"]:
            vol = next((a.split("=", 1)[1] for a in argv if a.startswith("volume=")), "")
            out = "\n".join(self.volume_users.get(vol, []))
        if argv[:3] == ["docker", "run", "-d"] and not self.start_fails:
            self.containers.add(argv[argv.index("--name") + 1])
        return type("R", (), {"returncode": rc, "stdout": out, "stderr": ""})()

    volume_users: dict = {}
    start_fails = False

    @staticmethod
    def parse_size(v):
        return pctl.parse_size(v)


class FakeSvc:
    def __init__(self, p, names):
        self.p, self.recovering = p, {n: True for n in names}
        p.containers |= {sb.warm_name(n) for n in names}

    def _exec(self, p, eng, sql, timeout=None):
        name = eng["container"][len("paas-standby-"):]
        if eng["container"] not in p.containers:
            raise pctl.PctlError("no such container")
        if "pg_promote" in sql:
            self.recovering[name] = False
            return "t"
        return ("t" if self.recovering[name] else "f") + "\t2026-12-12T20:00:00Z"

    def all_services(self, ctx):
        return []

    @staticmethod
    def pg_settings(mb, planner=None):
        return {"shared_buffers": f"{mb // 4}MB"}

    @staticmethod
    def mb(p, v):
        return pctl.parse_size(v) // 2**20


class Ctx:
    def __init__(self, state):
        self.state, self.events = state, []

    def event(self, kind, **kw):
        self.events.append((kind, kw))


class ResumablePromote(unittest.TestCase):
    """0.20 (R7-7): a promotion that stopped half way could not be finished: run again, it asked for the recovering
    engines it had removed, bumped the generation a second time and kept the shipped /etc/paas as this server's own."""

    def setUp(self):
        self.t = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.t, True)
        self.inc = self.t / "in"
        (self.inc / "heartbeat").mkdir(parents=True)
        (self.inc / "heartbeat" / "heartbeat.json").write_text(json.dumps({"epoch": time.time() - 900, "primary_time": "x"}))
        for name in ("main", "shop"):
            d = self.inc / "state" / "services" / name
            d.mkdir(parents=True)
            (d / "service.json").write_text(json.dumps({"name": name, "kind": "postgres", "pitr": {"on": True},
                                                        "memory": "256m", "image": "postgres@sha256:" + "1" * 64}))
        (self.inc / "etc").mkdir()
        self.ak = self.t / "authorized_keys"
        self.ak.write_text("ssh-ed25519 AAAA mine\nrestrict ssh-ed25519 BBBB paas-standby\n")
        self.ctx = Ctx(self.t / "state")

    def go(self, p, svc, start_override=False, **kw):
        return sb.promote(svc, p, self.ctx, "PROMOTE", incoming=self.inc, etc=self.t / "etc", start=start_override,
                          probe=False, authorized=self.ak, **kw)

    def test_an_interrupted_promotion_resumes_where_it_stopped(self):
        p = FakeP(fail_on=lambda a: a[0] == "rsync" and str(self.inc / "state") in " ".join(a))
        svc = FakeSvc(p, ["main", "shop"])
        with self.assertRaisesRegex(sb.StandbyError, "stopped at state.*again to resume"):
            self.go(p, svc)
        j = sb.promotion(self.inc)
        self.assertEqual(j["status"], "running")
        self.assertEqual(j["failed"]["step"], "state")
        self.assertIn("db:main", j["done"])
        self.assertEqual(j["generation"], 1)
        keep = j["keep"]
        self.assertEqual(sb.warm(svc, p, self.ctx, incoming=self.inc)["_promotion"]["state"], "refused")
        p.calls.clear()
        r = self.go(p, svc)                                   # the engines are gone: resumed, not refused
        self.assertTrue(r["resumed"])
        self.assertEqual(r["generation"], 1)
        self.assertEqual(json.loads((self.t / "promoted.json").read_text())["generation"], 1)
        self.assertFalse([c for c in p.calls if "pg_promote" in " ".join(c)])
        self.assertFalse([c for c in p.calls if c[0] == "rsync" and f"{self.t / 'etc'}/" == c[-2]])   # own copy kept once
        self.assertEqual(sb.promotion(self.inc)["keep"], keep)
        self.assertEqual(sb.promotion(self.inc)["status"], "data-promoted")     # start=False: nothing was booted (R8-8)
        p.boot = lambda ctx: {"started": ["shop/production"], "failed": [], "recovered": []}
        r = self.go(p, svc, start_override=True)
        self.assertEqual((r["promoted"], sb.promotion(self.inc)["status"]), ("complete", "done"))
        with self.assertRaisesRegex(sb.StandbyError, "was promoted at"):
            self.go(p, svc)

    def test_a_database_counts_as_promoted_only_when_it_says_so(self):
        p = FakeP()
        svc = FakeSvc(p, ["main", "shop"])
        svc._exec_real = svc._exec

        def stuck(p_, eng, sql, timeout=None):                # pg_promote returns, the engine stays in recovery
            if "pg_promote" in sql:
                return "f"
            return svc._exec_real(p_, eng, sql, timeout)
        svc._exec = stuck
        with self.assertRaisesRegex(sb.StandbyError, "stopped at db:main.*still says it is in recovery"):
            self.go(p, svc)
        self.assertIn(sb.warm_name("main"), p.containers)     # never removed while unconfirmed
        self.assertNotIn("db:main", sb.promotion(self.inc)["done"])

    def test_an_engine_that_vanished_before_confirmation_is_not_taken_as_promoted(self):
        p = FakeP()
        svc = FakeSvc(p, ["main", "shop"])
        j = {"status": "running", "generation": 3, "started": "x", "services": ["main", "shop"], "done": ["revoke"],
             "keep": None}
        sb.journal_path(self.inc).write_text(json.dumps(j))
        p.containers.discard(sb.warm_name("main"))
        p.start_fails = True                                  # it cannot be brought back either
        with mock.patch.object(sb, "ENGINE_WAIT", 0):
            with self.assertRaisesRegex(sb.StandbyError, "never confirmed.*run promote again"):
                self.go(p, svc)
        self.assertNotIn("db:main", sb.promotion(self.inc)["done"])

    # ---- 0.21 (Review #8)
    def test_a_vanished_engine_is_started_again_by_promote_not_by_warm(self):
        """R8-7: 0.20 told the operator to run `pctl standby warm`, which refuses once a promotion exists."""
        p = FakeP()
        svc = FakeSvc(p, ["main", "shop"])
        sb.journal_path(self.inc).write_text(json.dumps({"status": "running", "generation": 1, "started": "x",
                                                          "services": ["main", "shop"], "done": ["revoke"], "keep": None}))
        p.containers.discard(sb.warm_name("main"))
        self.assertEqual(sb.warm(svc, p, self.ctx, incoming=self.inc)["_promotion"]["state"], "refused")
        r = self.go(p, svc)
        self.assertIn("db:main", r["done"])
        started = [c for c in p.calls if c[:3] == ["docker", "run", "-d"] and sb.warm_name("main") in c]
        self.assertEqual(len(started), 1)
        checked = [c for c in p.calls if c[:3] == ["docker", "ps", "-a"] and "volume=paas-svc-main-data" in c]
        self.assertTrue(checked)                              # exclusivity was checked before it started (R8-9)

    def test_no_second_engine_on_a_data_volume(self):
        """R8-9: before any engine starts on a standby, nothing else may mount its data volume."""
        p = FakeP()
        p.volume_users = {"paas-svc-main-data": ["paas-svc-main"]}          # e.g. the service started by hand
        svc = FakeSvc(p, ["main"])
        with self.assertRaisesRegex(sb.StandbyError, "mounted by paas-svc-main"):
            sb.start_recovering_engine(svc, p, {"name": "main", "memory": "256m", "image": "postgres@sha256:" + "1" * 64})
        self.assertFalse([c for c in p.calls if c[:3] == ["docker", "run", "-d"]])

    def test_a_promotion_with_failing_apps_is_not_complete(self):
        """R8-8: 0.20 returned promoted: True and wrote done while every app failed to boot."""
        p = FakeP()
        svc = FakeSvc(p, ["main", "shop"])
        p.boot = lambda ctx: {"started": [], "failed": ["shop/production: image missing"], "recovered": []}
        r = self.go(p, svc, start_override=True)
        self.assertEqual((r["promoted"], r["complete"]), ("data", False))
        self.assertEqual(r["ready"]["data"], True)
        self.assertFalse(r["ready"]["applications"])
        self.assertTrue(r["ready"]["external"].startswith("unverified"))
        self.assertEqual(sb.promotion(self.inc)["status"], "data-promoted")
        self.assertIn("standby.promotion_incomplete", [k for k, _ in self.ctx.events])
        p.boot = lambda ctx: {"started": ["shop/production"], "failed": [], "recovered": []}
        r = self.go(p, svc, start_override=True)                         # resumes at the boot, moves no data again
        self.assertEqual(r["promoted"], "complete")
        self.assertTrue(r["resumed"])

    def test_a_fence_command_runs_before_anything_moves_and_a_failure_stops_it(self):
        """R8-10: with a fence command stored, promote stops the old primary through it first."""
        etc = self.t / "etc"
        etc.mkdir(exist_ok=True)
        flag = self.t / "fenced"
        script = self.t / "fence.sh"
        script.write_text(f"#!/bin/sh\ntest -e {self.t}/allow || exit 7\ntouch {flag}\n")
        script.chmod(0o755)
        (etc / "standby-fence.json").write_text(json.dumps({"command": [str(script)]}))
        p = FakeP()
        svc = FakeSvc(p, ["main", "shop"])
        with self.assertRaisesRegex(sb.StandbyError, "exited 7.*nothing was moved"):
            self.go(p, svc)
        self.assertEqual(sb.promotion(self.inc)["done"], [])                  # not even the key revoked
        self.assertIn("paas-standby", self.ak.read_text())
        (self.t / "allow").write_text("")
        r = self.go(p, svc)
        self.assertTrue(flag.exists())
        self.assertEqual(r["done"][0], "fence")
        self.assertEqual(r["fencing"], "stonith")

    def test_an_unreadable_journal_stops_everything(self):
        sb.journal_path(self.inc).write_text("{")
        p = FakeP()
        with self.assertRaisesRegex(sb.StandbyError, "cannot be read"):
            self.go(p, FakeSvc(p, ["main"]))
        self.assertEqual(sb.warm(None, p, self.ctx, incoming=self.inc)["_promotion"]["state"], "refused")

    def test_the_warm_timer_is_turned_off_before_anything_moves(self):
        p = FakeP()
        self.go(p, FakeSvc(p, ["main", "shop"]))
        first = [c for c in p.calls if c[0] in ("systemctl", "docker", "rsync")][0]
        self.assertEqual(first, ["systemctl", "disable", "--now", "paas-standby-warm.timer"])


if __name__ == "__main__":
    unittest.main()
