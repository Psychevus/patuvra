"""Warm standby: the parts that decide what is shipped, who may write, and when a takeover is refused. The whole path
runs between two Docker daemons and a real SSH hop in tests/realistic/standby_e2e.py."""
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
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
        self.assertFalse(sb.plan_promote(None, pctl, None, incoming=self.inc)["blockers"])
        with self.assertRaisesRegex(sb.StandbyError, "type PROMOTE"):
            sb.promote(None, pctl, None, "promote", incoming=self.inc)
        shutil.rmtree(self.inc / "heartbeat")
        with self.assertRaisesRegex(sb.StandbyError, "nothing has been received"):
            sb.plan_promote(None, pctl, None, incoming=self.inc)

    def test_links_are_put_back_as_the_primary_had_them(self):
        d = self.t / "vol"
        (d / "a").mkdir(parents=True)
        os.symlink("/rsyncd-munged/../img/logo.svg", d / "a" / "cur")
        os.symlink("plain", d / "keep")
        self.assertEqual(sb.unmunge_links(str(d)), 1)
        self.assertEqual(os.readlink(d / "a" / "cur"), "../img/logo.svg")
        self.assertEqual(os.readlink(d / "keep"), "plain")


if __name__ == "__main__":
    unittest.main()
