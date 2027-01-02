"""Who waits for the platform's lock has it between two apps of a long pass (pctl/turns.py, R14-83): real locks between
threads and processes, and whole reconcile passes in which somebody else has a turn."""
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
sys.path.insert(0, str(ROOT / "tests" / "unit"))
import asroot  # noqa: E402

import pctl  # noqa: E402
import turns  # noqa: E402
from test_holds import DELIVERY, MANIFEST, NEW, OLD, THIRD, Server  # noqa: E402


class Lock(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.f = Path(t.name) / "pctl.lock"
        self.did, self.logged = [], []

    def hold(self, blocking=True):
        return turns.hold(self.f, 0o600, blocking, lambda level, msg, **k: self.logged.append((msg, k)))

    def waiter(self, name: str, keep: float = 0) -> threading.Thread:
        def run():
            with self.hold():
                self.did.append(name)
                time.sleep(keep)
        t = threading.Thread(target=run)
        n = len(self.logged)
        t.start()
        self.addCleanup(t.join)
        end = time.monotonic() + 10
        while len(self.logged) == n and time.monotonic() < end:
            time.sleep(0.005)
        time.sleep(0.05)                                   # from the word to the lock on the second file
        return t

    def test_everybody_who_waits_has_a_turn_and_then_it_goes_on(self):
        with self.hold() as turn:
            for name in ("a person", "the watchdog"):
                self.waiter(name, keep=0.1)
            self.did.append("first app")
            self.assertTrue(turn.give_way(after=0))
            self.did.append("second app")
            self.assertRaises(BlockingIOError, self.hold(blocking=False).__enter__)
        self.assertEqual((self.did[0], sorted(self.did[1:3]), self.did[3]), ("first app", ["a person", "the watchdog"], "second app"))

    def test_nobody_waits_or_it_was_not_long(self):
        with self.hold() as turn:
            self.assertFalse(turn.give_way(after=0))
            self.waiter("a person")
            self.assertFalse(turn.give_way())              # five seconds have not gone by
            self.assertEqual(self.did, [])
            turn.since -= turns.LONG
            self.assertTrue(turn.give_way())
            self.assertEqual(self.did, ["a person"])
            self.assertFalse(turn.give_way(after=0))

    def test_one_that_was_killed_while_it_waited_holds_nobody_up(self):
        with self.hold() as turn:
            p = subprocess.Popen([sys.executable, "-c", f"import sys; sys.path.insert(0, {str(ROOT / 'pctl')!r}); import turns, pathlib\n"
                                  f"with turns.hold(pathlib.Path({str(self.f)!r}), 0o600, True, lambda *a, **k: print('waits', flush=True)): pass"],
                                 stdout=subprocess.PIPE, text=True)
            self.addCleanup(p.stdout.close)
            self.assertEqual(p.stdout.readline(), "waits\n")
            time.sleep(0.1)
            p.kill()
            p.wait()
            self.assertFalse(turn.give_way(after=0))

    def test_new_ones_who_always_come_do_not_keep_it_for_ever(self):
        with self.hold() as turn, mock.patch.object(turns, "PATIENCE", 0.3), mock.patch.object(turns, "_free", return_value=False):
            t = time.monotonic()
            self.assertTrue(turn.give_way(after=0))
            self.assertLess(time.monotonic() - t, 5)

    def test_who_waits_is_told_for_whom(self):
        with mock.patch.object(sys, "argv", ["pctl", "reconcile", "--retry-failed", "x"]), self.hold():
            t = self.waiter("a person")
        t.join()
        msg, k = self.logged[0]
        self.assertEqual((msg, k["lock"], k["held_by"]), ("waiting for lock", "pctl", f"pctl reconcile --retry-failed (process {os.getpid()})"))
        self.assertLess(k["for_seconds"], 5)
        for text in (b"", b"[1]", b'{"pid": 1}', b'{"command": "x", "pid": 1, "since": 1e999}', b"[" * 5000, b"\xff"):
            self.f.write_bytes(text)
            fd = os.open(self.f, os.O_RDWR)
            with self.subTest(text[:20]):
                self.assertEqual(turns.holder(fd), {})
            os.close(fd)

    def test_a_disk_without_room_does_not_stop_a_command(self):
        with mock.patch.object(turns.os, "pwrite", side_effect=OSError(28, "No space left on device")), self.hold():
            self.did.append("done")
        self.assertEqual(self.did, ["done"])


class Settings(unittest.TestCase):
    """platform.toml is read when a command begins. What counts is what it says once the command has the lock (R14-214)."""
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = Path(t.name)
        self.say("before.example")
        self.ctx = pctl.Ctx(self.d / "platform.toml")
        self.addCleanup(mock.patch.stopall)
        self.waits = threading.Event()
        mock.patch.object(pctl, "log", lambda *a, **k: self.waits.set()).start()

    def say(self, domain: str, more: str = "") -> None:
        (self.d / "new.toml").write_text(f'[platform]\nstate_dir = "{self.d}/state"\nrun_dir = "{self.d}/run"\n'
                                         f'build_dir = "{self.d}/build"\nage_identity = "{self.d}/etc/keys/host.agekey"\ndomain = "{domain}"\n{more}')
        os.replace(self.d / "new.toml", self.d / "platform.toml")

    def lock(self, **k):
        return turns.hold(self.ctx.run / "pctl.lock", 0o600, True, lambda *a, **k: None, **k)

    def test_who_waited_goes_by_what_they_say_now(self):
        """A standby took over while a pass waited: the other server's settings are in place by the time it has its turn."""
        self.ctx.actor, self.ctx.looked, got = "a person", "the head of the state repository of before", []

        def waiter():
            with pctl.locked(self.ctx):
                got.append((self.ctx.p["domain"], self.ctx.conf["host_dirs"]["media"]["path"], self.ctx.actor, hasattr(self.ctx, "looked")))
        t = threading.Thread(target=waiter)
        self.ctx.run.mkdir(exist_ok=True)               # as root on an installed server Ctx made it already
        with self.lock():
            t.start()
            self.assertTrue(self.waits.wait(10))
            self.say("after.example", '[host_dirs.media]\npath = "/srv/media"\n')
        t.join()
        self.assertEqual(got, [("after.example", "/srv/media", "a person", False)])

    def test_and_who_let_others_have_it(self):
        def other():
            with self.lock(then=lambda: self.say("after.example")):
                pass
        t = threading.Thread(target=other)
        with pctl.locked(self.ctx) as turn:
            t.start()
            self.addCleanup(t.join)
            end = time.monotonic() + 10
            while not turn.give_way(after=0) and time.monotonic() < end:
                time.sleep(0.01)
            self.assertEqual(self.ctx.p["domain"], "after.example")

    def test_when_nobody_changed_them_nothing_is_read_again(self):
        self.ctx.p["domain"] = "of this command"
        with mock.patch("desired.settings", side_effect=AssertionError("read again")), pctl.locked(self.ctx):
            self.assertEqual(self.ctx.p["domain"], "of this command")

    def test_a_restore_puts_them_there_itself(self):
        """Until the end it goes by the recovery kit, whatever lies in /etc/paas at the moment."""
        self.ctx.restoring = True
        self.say("after.example")
        with pctl.locked(self.ctx):
            self.assertEqual(self.ctx.p["domain"], "before.example")

    def test_with_settings_nobody_can_read_nothing_is_done_and_the_lock_is_free(self):
        self.say("after.example", "[host_dirs\n")
        with self.assertRaisesRegex(pctl.PctlError, "platform.toml"), pctl.locked(self.ctx):
            self.fail("it went on")
        with turns.hold(self.ctx.run / "pctl.lock", 0o600, False, None):
            pass

    def test_a_file_that_was_replaced_or_written_is_another_one(self):
        f = self.d / "platform.toml"
        was = turns.version(f)
        self.assertEqual(turns.version(f), was)
        self.say("before.example")                          # word for word the same, in another file
        now = turns.version(f)
        self.assertNotEqual(now, was)
        f.write_text(f.read_text() + "#")
        self.assertNotEqual(turns.version(f), now)
        f.unlink()
        self.assertIsNone(turns.version(f))


class Between:
    """The lock of a pass; `then(n)` is what others do in the n-th turn it gives."""
    def __init__(self, then):
        self.then, self.asked, self.given = then, 0, 0

    def give_way(self) -> bool:
        self.asked += 1
        got = self.then(self.asked)
        self.given += bool(got)
        return bool(got)


@asroot.asks
class Passes(Server):
    MAN = MANIFEST + DELIVERY.replace('envs = ["staging", "production"]', 'envs = ["staging"]')

    def setUp(self):
        super().setUp()
        self.git(OLD, self.MAN)
        pctl.reconcile(self.ctx)
        self.order.clear()

    def test_what_changed_in_between_counts(self):
        """The pass had read Git before; the app that comes after the turn is deployed from what is there now."""
        self.git(NEW, self.MAN)
        turn = Between(lambda n: n == 1 and not self.git(THIRD, self.MAN))
        s = pctl.reconcile(self.ctx, turn=turn)
        self.assertEqual(self.order, ["staging", "production"])
        self.assertEqual((self.serves("staging"), self.serves("production")), (NEW, THIRD))
        self.assertEqual(sorted(s["deployed"]), ["shop/production", "shop/staging"])        # both are said, once
        self.assertEqual((s["unchanged"], s["failed"]), ([], []))

    def test_what_came_to_git_in_between_belongs_to_this_pass(self):
        """The list of environments was read before the turn: one that came during it is deployed, not left to the next."""
        self.git(NEW, self.MAN)
        with mock.patch.object(pctl, "preview_expired", lambda pv: False):
            pctl.reconcile(self.ctx, turn=Between(lambda n: n == 1 and (self.app / "previews" / "pr-7.toml").write_text("") == 0))
        self.assertEqual(self.serves("pr-7"), NEW)

    def test_what_failed_is_not_tried_again_in_the_same_command(self):
        self.bad.add(NEW)
        self.git(NEW, self.MAN)
        s = pctl.reconcile(self.ctx, retry_failed=True, turn=Between(lambda n: n < 9))
        self.assertEqual(self.order, ["staging", "production"])
        self.assertEqual(len(s["failed"]), 2)
        said = json.loads((self.ctx.state / "last_reconcile.json").read_text())
        self.assertEqual((said["failed"], sorted(said["decisions"])), (s["failed"], ["shop/production", "shop/staging"]))
        self.assertEqual(pctl.reconcile(self.ctx, retry_failed=True, turn=Between(lambda n: n < 9))["failed"], [])     # told before

    def test_nothing_is_removed_on_half_a_pass(self):
        for n in (5, 6):
            (self.app / "previews" / f"pr-{n}.toml").write_text("")
        with mock.patch.object(pctl, "preview_expired", lambda pv: False):
            pctl.reconcile(self.ctx)
            self.order.clear()
            self.git(NEW, self.MAN)
            (self.app / "previews" / "pr-6.toml").unlink()
            with mock.patch.object(pctl, "recover", side_effect=[["shop/production"], [], [], [], [], []]):
                s = pctl.reconcile(self.ctx, turn=Between(lambda n: n < 9))
        self.assertEqual(s["removed"], ["shop/pr-6"])
        self.assertEqual(s["recovered"], ["shop/production"])                                 # by the first of the passes
        self.assertIsNotNone(self.ctx.active("shop", "pr-5"))
        self.assertEqual(sorted(self.order), ["pr-5", "production", "staging"])

    def test_the_command_hands_its_lock_over(self):
        with mock.patch.object(pctl, "Ctx", lambda *a: self.ctx), mock.patch.object(pctl, "reconcile", return_value={"failed": []}) as r, \
                mock.patch("attention.tell_bridge"), mock.patch("desired.look"), mock.patch("builtins.print"):
            pctl.main(["reconcile"])
        self.assertIsInstance(r.call_args.kwargs["turn"], turns.Turn)


if __name__ == "__main__":
    unittest.main()
