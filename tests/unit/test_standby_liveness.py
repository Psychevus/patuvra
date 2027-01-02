"""Losing the standby does not stop the server that serves, and a standby that took over says so (DR-07).

Up to 0.25 the heartbeat that renews the lease left after every copy, one after another: one large base backup on a slow
link let the lease run out while the standby received all the time, and this server killed its own apps. A standby gone
for good left it fenced with no way out: `lease off` changed nothing, `unfence` needed the dead standby's answer."""
import json
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import types
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parents[1] / "pctl"), str(HERE)]
import fencing  # noqa: E402
import pctl  # noqa: E402
import standby as sb  # noqa: E402
import svcfence  # noqa: E402
from test_fencing import P  # noqa: E402

KEY = "ssh-ed25519 " + "A" * 68
TOOK_OVER = "PAAS-STANDBY-TOOK-OVER\nrsync: connection unexpectedly closed (0 bytes received so far) [sender]\n"


class Pctl(P):
    """The parts of pctl a shipment uses; `answers` is what the standby says to a heartbeat."""
    VERSION = "0"
    PctlError = Exception

    def __init__(self):
        super().__init__()
        self.answers, self.beats, self.stream = (0, ""), 0, None

    @staticmethod
    def in_broker():
        return False

    def read_json(self, path, default=None):
        try:
            return json.loads(Path(path).read_text())
        except (OSError, ValueError):
            return default

    def routes_from_state(self, ctx):
        return {}

    def run(self, cmd, **kw):
        if cmd[0] != "rsync":
            return super().run(cmd, **kw)
        if any("standby/heartbeat" in str(a) for a in cmd):
            self.beats += 1
            return subprocess.CompletedProcess(cmd, self.answers[0], "", self.answers[1])
        self.calls.append(cmd)
        if self.stream:
            self.stream()
        return subprocess.CompletedProcess(cmd, 0, "", "")


class Base(unittest.TestCase):
    def setUp(self):
        self.t = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.t, True)
        (self.t / "etc" / "keys").mkdir(parents=True)
        self.ctx = types.SimpleNamespace(p={"age_identity": str(self.t / "etc" / "keys" / "host.agekey")}, remap=0,
                                         state=self.t / "state", conf={}, events=[])
        self.ctx.event = lambda kind, **kv: self.ctx.events.append((kind, kv))
        self.conf = self.t / "etc" / "standby.json"
        self.conf.write_text(json.dumps({"host": "203.0.113.9", "port": 22}))
        self.p, self.clock, self.boot = Pctl(), [1000.0], ["b1"]
        for obj, name, fn in ((fencing, "_boottime", lambda: self.clock[0]), (fencing, "_boot_id", lambda: self.boot[0]),
                              (sb.succession, "remap", lambda ctx: 0),
                              (sb, "streams", lambda p, ctx: [{"name": "wal/main", "src": "/x", "dst": "wal/main", "every": 60}]),
                              (sb, "rsync_argv", lambda s, dest, ssh: ["rsync", s["src"], dest])):
            m = mock.patch.object(obj, name, fn)
            m.start()
            self.addCleanup(m.stop)

    def lease(self, seconds=300):
        fencing.set_lease(self.p, self.ctx, seconds)

    def silent(self):
        self.p.answers = (255, "ssh: connect to host 203.0.113.9 port 22: No route to host")


class TheStandbyIsOnlyOff(Base):
    def test_a_day_without_the_standby_changes_nothing_here(self):
        self.silent()
        for _ in range(24):
            self.clock[0] += 3600
            r = sb.ship(self.p, self.ctx)
            self.assertFalse(r["heartbeat"])
            self.assertIsNone(fencing.check(self.p, self.ctx))
        self.assertEqual(self.p.running(), ["aaa", "bbb", "ccc"])

    def test_a_server_without_rsync_says_so_and_its_lease_counts(self):
        """Each run ended with a Python traceback before it had written a row: the doctor said nothing, and nothing asked about the lease (R14-328)."""
        self.lease(300)
        self.assertTrue(sb.ship(self.p, self.ctx)["heartbeat"])
        run = self.p.run

        def gone(cmd, **kw):
            if cmd[0] == "rsync":
                raise FileNotFoundError(2, "No such file or directory", "rsync")
            return run(cmd, **kw)
        with mock.patch.object(self.p, "run", gone):
            r = sb.ship(self.p, self.ctx, force=True)
            self.assertEqual((r["heartbeat"], r["shipped"], r["failed"]), (False, [], ["wal/main"]))
            found = sb.primary_status(self.p, self.ctx)["findings"]
            self.assertEqual({(f["observations"][-1], f["action"]) for f in found}, {(sb.NO_RSYNC, "apt install rsync")})
            self.clock[0] += 301
            self.assertIn("fenced", sb.ship(self.p, self.ctx))

    def test_a_pair_that_never_sent_anything_is_a_finding(self):
        paired = {"host": "203.0.113.9", "port": 22, "paired": "2027-01-15T08:00:00Z"}
        self.conf.write_text(json.dumps(paired))
        at = sb.when(paired["paired"])
        self.assertEqual(sb.primary_status(self.p, self.ctx, at + 200)["findings"], [], "its first minutes")
        f, = sb.primary_status(self.p, self.ctx, at + 400)["findings"]
        self.assertEqual((f["severity"], f["title"]), ("high", "The standby has nothing of this server"))
        self.p.answers = (0, "")
        sb.ship(self.p, self.ctx)
        self.assertNotIn(f["title"], [x["title"] for x in sb.primary_status(self.p, self.ctx, at + 400)["findings"]])
        self.conf.write_text(json.dumps({"host": "203.0.113.9", "port": 22}))        # paired by a release that did not write the time down
        (self.ctx.state / "standby" / "ship.json").unlink()
        self.assertEqual(sb.primary_status(self.p, self.ctx, at + 400)["findings"], [])

    def test_no_pair_without_rsync(self):
        with mock.patch.object(sb.shutil, "which", lambda name: None), self.assertRaisesRegex(sb.StandbyError, "rsync is missing on this server: apt install rsync"):
            sb.pair(self.p, self.ctx, "203.0.113.9")
        self.assertEqual(json.loads(self.conf.read_text()), {"host": "203.0.113.9", "port": 22}, "what was there before is as it was")

    def test_a_refused_key_is_not_an_answer(self):
        """A changed key, a rebuilt standby: an alarm, and no reason to stop the apps."""
        self.p.answers = (255, "root@203.0.113.9: Permission denied (publickey).")
        self.assertNotIn("took_over", sb.ship(self.p, self.ctx))
        self.assertIsNone(fencing.fenced(self.ctx))
        self.assertEqual(sb.primary_status(self.p, self.ctx)["findings"][0]["severity"], "critical")


class ALongCopyIsNotSilence(Base):
    def test_the_lease_is_renewed_while_a_copy_runs(self):
        self.lease(300)
        seen = threading.Event()

        def two_hours():
            before = self.p.beats
            self.assertGreaterEqual(before, 1)                     # the first left before any copy
            for _ in range(120):
                self.clock[0] += 60
                n = self.p.beats
                for _ in range(400):
                    if self.p.beats > n + 1:                       # one that left after the clock moved has ended
                        break
                    seen.wait(0.005)
                self.assertIsNone(fencing.check(self.p, self.ctx))  # the watchdog's minute
        self.p.stream = two_hours
        with mock.patch.object(sb, "BEAT_EVERY", 0.001):
            r = sb.ship(self.p, self.ctx, force=True)
        self.assertEqual(r["shipped"], ["wal/main"])
        self.assertIsNone(fencing.fenced(self.ctx))
        self.assertEqual(self.p.running(), ["aaa", "bbb", "ccc"])
        self.assertTrue(json.loads((self.ctx.state / "standby" / "ship.json").read_text())["heartbeat"]["ok"])

    def copies(self, *streams, big=None):
        """These (name, seconds between two copies) are the streams; `big` is called while a volume is copied."""
        run, seen = self.p.run, []

        def rsync(cmd, **kw):
            if cmd[0] == "rsync" and not any("heartbeat" in str(a) for a in cmd):
                seen.append(cmd[1])
                if big and cmd[1].startswith("/volumes"):
                    big(seen)
            return run(cmd, **kw)
        for obj, name, fn in ((self.p, "run", rsync), (sb, "BEAT_EVERY", 0.001),
                              (sb, "streams", lambda p, ctx: [{"name": n, "src": f"/{n}", "every": e} for n, e in streams])):
            m = mock.patch.object(obj, name, fn)
            m.start()
            self.addCleanup(m.stop)
        return seen

    def test_the_databases_go_on_beside_a_large_volume(self):
        """Up to 0.26 the first copy of a large volume, or a dump in it that had changed, kept every write of the databases here
        until it had arrived: hours, where the documentation says two minutes."""
        def hours(seen):
            for _ in range(2000):
                if seen.count("/wal/main") >= 4:
                    return
                threading.Event().wait(0.005)
            self.fail(f"nothing of the database was copied meanwhile: {seen}")
        seen = self.copies(("volumes/big", 900), ("wal/main", sb.SLACK), big=hours)              # a copy is due at once again
        r = sb.ship(self.p, self.ctx)
        self.assertEqual(seen[0], "/wal/main")                                                   # and it goes first
        self.assertEqual((sorted(r["shipped"]), r["failed"]), (["volumes/big", "wal/main"], []))

    def test_what_is_not_due_is_not_copied_beside_it(self):
        meanwhile = []

        def big(seen):
            before = len(seen)
            threading.Event().wait(0.1)
            meanwhile.append(seen[before:])
        seen = self.copies(("volumes/big", 900), ("wal/main", 60), big=big)
        sb.ship(self.p, self.ctx, force=True)
        self.assertEqual((seen[0], seen[-1], meanwhile), ("/wal/main", "/volumes/big", [[]]))     # one copy of it at a time, by the same clock

    def test_a_copy_that_takes_too_long_costs_the_others_nothing(self):
        def never(seen):
            raise subprocess.TimeoutExpired("rsync", 10800)
        self.copies(("volumes/big", 900), ("wal/main", 60), ("etc", 900), big=never)
        self.p.PctlError = pctl.PctlError                                                        # what is not one is caught by its own name
        r = sb.ship(self.p, self.ctx)
        self.assertEqual((sorted(r["shipped"]), r["failed"]), (["etc", "wal/main"], ["volumes/big"]))
        self.assertIn("TimeoutExpired", sb.primary_status(self.p, self.ctx)["findings"][0]["observations"][-1])

    def test_a_standby_that_is_away_is_one_event(self):
        self.silent()
        for _ in range(3):
            sb.ship(self.p, self.ctx)
        self.assertEqual([k for k, _ in self.ctx.events], ["standby.ship_failed"])                # up to 0.26 one a minute
        self.p.answers = (0, "")
        sb.ship(self.p, self.ctx)
        self.silent()
        sb.ship(self.p, self.ctx)
        self.assertEqual([k for k, _ in self.ctx.events], ["standby.ship_failed"] * 2)

    def test_nothing_to_copy_is_one_heartbeat(self):
        sb.ship(self.p, self.ctx, force=True, now=1000.0)
        n = self.p.beats
        sb.ship(self.p, self.ctx, now=1001.0)
        self.assertEqual(self.p.beats, n + 1)


class ItTookOver(Base):
    def setUp(self):
        super().setUp()
        self.p.answers = (12, TOOK_OVER)

    def test_a_primary_that_hears_it_stops_without_a_lease(self):
        r = sb.ship(self.p, self.ctx, force=True)
        self.assertTrue(r["took_over"])
        self.assertEqual(r["shipped"] + r["failed"], [])                             # nothing is copied to it any more
        self.assertEqual(self.p.running(), [])
        self.assertEqual(fencing.fenced(self.ctx)["cause"], "took-over")
        f = sb.primary_status(self.p, self.ctx)["findings"]
        self.assertEqual([(x["severity"], x["title"]) for x in f],
                         [("critical", "The standby took over: this server is fenced")])

    def test_asked_before_anything_starts_at_boot(self):
        """The old primary comes back from the dead: up to 0.25 it served its old data until a person noticed."""
        started = []
        self.p.fenced_now, self.p.edge_up = pctl.fenced_now, lambda ctx, server: started.append("edge")
        self.p.fence_registry = self.p.recover = self.p.all_active = lambda ctx: started.append("more") or []
        with mock.patch.object(pctl, "_SELF", self.p), mock.patch.object(svcfence, "keep", lambda p, ctx, again: started.append("apart")):
            r = pctl.boot(self.ctx)
        self.assertIn("took over", r["fenced"]["why"])
        self.assertEqual((r["started"], started), ([], ["more", "apart", "edge"]))     # the registry's fence, the one between apps, the proxy: no data in them

    def test_a_standby_that_does_not_answer_holds_no_boot_up(self):
        self.silent()
        self.assertIsNone(pctl.fenced_now(self.ctx, lambda: sb.beat(self.p, self.ctx, timeout=1)))

    def test_no_word_lifts_that_fence_while_it_says_so(self):
        sb.ship(self.p, self.ctx)
        for gone, word in ((False, "UNFENCE"), (True, "STANDBY-IS-GONE")):
            with self.assertRaisesRegex(fencing.FenceError, "it took over"):
                fencing.unfence(self.p, self.ctx, word, gone=gone)
        self.assertIn("still fenced", fencing.set_lease(self.p, self.ctx, None)["note"])
        self.assertTrue(fencing.fenced(self.ctx))

    def test_a_fence_of_the_lease_becomes_the_known_one(self):
        self.lease()
        self.silent()
        self.clock[0] += 1000
        self.assertEqual(sb.beat(self.p, self.ctx)["fenced"]["cause"], "lease")
        self.p.answers = (12, TOOK_OVER)
        self.assertEqual(sb.beat(self.p, self.ctx)["fenced"]["cause"], "took-over")

    def test_the_standby_keeps_one_answer_for_that_key(self):
        ak = self.t / "authorized_keys"
        with mock.patch.object(sb.shutil, "which", lambda n: "/usr/bin/rrsync"), \
                mock.patch.object(self.p, "run", lambda c, **k: subprocess.CompletedProcess(c, 0, "", "")):
            ak.write_text("ssh-ed25519 " + "B" * 68 + " mine\n")
            sb.accept(self.p, KEY, "203.0.113.10", incoming=self.t / "in", authorized=ak)
            self.assertTrue(sb.revoke_primary(self.p, ak))
            mine, told = ak.read_text().splitlines()
            self.assertTrue(mine.endswith(" mine"))
            self.assertNotIn("rrsync", told)
            cmd = re.fullmatch(r'restrict,from="203\.0\.113\.10",command="([^"]+)" ssh-ed25519 A+ paas-standby-told', told)[1]
            r = subprocess.run(["sh", "-c", cmd], capture_output=True, text=True)      # what sshd runs for it
            self.assertEqual((r.stdout, r.stderr, r.returncode), ("", fencing.TOOK_OVER + "\n", 97))
            self.assertFalse(sb.revoke_primary(self.p, ak))
            sb.accept(self.p, KEY, "203.0.113.10", incoming=self.t / "in", authorized=ak)      # paired anew: one line again
            self.assertEqual(sum("paas-standby" in ln for ln in ak.read_text().splitlines()), 1)


class TheWayOut(Base):
    def setUp(self):
        super().setUp()
        self.lease()
        self.silent()
        self.clock[0] += 1000
        self.assertTrue(fencing.check(self.p, self.ctx))

    def test_lease_off_says_what_is_left_to_do_and_the_typed_word_does_it(self):
        note = fencing.set_lease(self.p, self.ctx, None)["note"]
        self.assertIn("unfence --standby-is-gone --confirm STANDBY-IS-GONE", note)
        self.assertTrue(fencing.fenced(self.ctx))
        with self.assertRaisesRegex(fencing.FenceError, "type STANDBY-IS-GONE"):
            fencing.unfence(self.p, self.ctx, "UNFENCE", gone=True)
        r = fencing.unfence(self.p, self.ctx, "STANDBY-IS-GONE", gone=True)
        self.assertFalse(r["fenced"])
        for _ in range(3):                                                           # and it does not come back
            self.clock[0] += 3600
            self.assertIsNone(fencing.check(self.p, self.ctx))
            self.assertNotIn("fenced", sb.ship(self.p, self.ctx))

    def test_the_typed_word_alone_turns_the_lease_off(self):
        fencing.unfence(self.p, self.ctx, "STANDBY-IS-GONE", gone=True)
        self.assertNotIn("lease_seconds", json.loads(self.conf.read_text()))
        self.assertIn(("standby.unfenced", {"standby": "gone"}), self.ctx.events)

    def test_lease_off_lifts_it_when_the_standby_answers(self):
        self.p.answers = (0, "")
        self.assertIn("the fence is lifted", fencing.set_lease(self.p, self.ctx, None)["note"])
        self.assertIsNone(fencing.fenced(self.ctx))

    def test_a_standby_that_answers_after_all_keeps_the_lease(self):
        self.p.answers = (0, "")
        fencing.unfence(self.p, self.ctx, "STANDBY-IS-GONE", gone=True)
        self.assertEqual(json.loads(self.conf.read_text())["lease_seconds"], 300)
        self.assertIsNone(fencing.check(self.p, self.ctx))


if __name__ == "__main__":
    unittest.main()
