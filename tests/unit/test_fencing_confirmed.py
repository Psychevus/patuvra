"""Independent review of 0.24.0 (2026-12-18), fencing findings: R11-62, R11-63.

R11-62  enforce() ran `docker update --restart no`, ignored that it failed, killed the containers and recorded the
        fence "confirmed"; a dockerd restart then started them again. The policy is now read back: a fence is
        confirmed only when nothing runs AND every container's restart policy is "no". Also fenced_now(): a
        failure to tell whether a standby is paired (other than no platform at all) let the server write.
R11-63  A promotion forced past a failed fence command recorded stonith-failed and still said "the old primary was
        fenced by the stored fence command". What the step says now comes from the outcome it recorded.
"""
from __future__ import annotations

import types
import unittest
from unittest import mock

import test_fencing as tf  # noqa: I001 - first: it puts pctl/ on the path
import test_standby as ts
import fencing
import pctl
import standby as sb

setUpModule = ts.setUpModule


class RestartPolicy(unittest.TestCase):
    setUp, expire = tf.Lease.setUp, tf.FenceStates.expire       # the fixture of test_fencing, not its tests

    def failing_update(self, only=None):
        real = self.p.run

        def run(argv, **kw):
            if argv[:2] == ["docker", "update"]:
                if only is None:
                    self.p.calls.append(argv)
                    return types.SimpleNamespace(returncode=1, stdout="", stderr="update failed")
                real([*argv[:4], *[i for i in argv[4:] if i not in only]], **kw)
                return types.SimpleNamespace(returncode=1, stdout="", stderr=f"update failed for {only}")
            return real(argv, **kw)
        self.p.run = run

    def test_FIX_a_failed_update_is_not_a_confirmed_fence(self):
        """The independent review's probe (observed.txt item 2)."""
        self.failing_update()
        self.expire()
        rec = fencing.check(self.p, self.ctx)
        self.assertEqual(self.p.running(), [], "the kill still happens")
        self.assertEqual(rec["state"], "attempted")
        self.assertIn("restart policy", rec["error"])
        self.assertEqual(rec["restart_policy_left"], ["aaa", "bbb", "ccc"])
        self.assertNotIn("standby.fenced", [k for k, _ in self.ctx.events])
        self.assertIn("standby.fence_unconfirmed", [k for k, _ in self.ctx.events])

    def test_FIX_a_partial_update_is_not_a_confirmed_fence(self):
        self.failing_update(only={"bbb"})
        self.expire()
        rec = fencing.check(self.p, self.ctx)
        self.assertEqual((rec["state"], rec["restart_policy_left"]), ("attempted", ["bbb"]))

    def test_a_restart_of_dockerd_meanwhile_is_caught_by_the_next_check(self):
        self.failing_update()
        self.expire()
        fencing.check(self.p, self.ctx)
        self.p.dockerd_restart()
        self.assertEqual(self.p.running(), ["aaa", "bbb", "ccc"])
        self.p.run = tf.P.run.__get__(self.p)                              # the update works again
        rec = fencing.check(self.p, self.ctx)
        self.assertEqual((rec["state"], self.p.running()), ("confirmed", []))
        self.p.dockerd_restart()
        self.assertEqual(self.p.running(), [], "confirmed means dockerd does not bring them back")

    def test_an_unreadable_policy_is_not_known_to_be_off(self):
        real = self.p.run
        self.p.run = lambda argv, **kw: types.SimpleNamespace(returncode=1, stdout="", stderr="daemon gone") \
            if argv[:2] == ["docker", "inspect"] else real(argv, **kw)
        self.expire()
        self.assertEqual(fencing.check(self.p, self.ctx)["state"], "attempted")


class PairingUnknown(unittest.TestCase):
    def test_FIX_a_pairing_that_cannot_be_read_does_not_let_the_server_write(self):
        ctx = types.SimpleNamespace()
        with mock.patch.object(sb, "conf_path", side_effect=PermissionError(13, "Permission denied")):
            got = pctl.fenced_now(ctx)
        self.assertIsNotNone(got)
        self.assertEqual(got["state"], "unknown")

    def test_no_platform_at_all_is_still_nothing_to_enforce(self):
        with mock.patch.object(sb, "conf_path", side_effect=AttributeError("no etc")):
            self.assertIsNone(pctl.fenced_now(types.SimpleNamespace()))


class ForcedPromotionSays(unittest.TestCase):
    setUp, go, fence_script = ts.ResumablePromote.setUp, ts.ResumablePromote.go, ts.ResumablePromote.fence_script

    def test_FIX_a_forced_promotion_never_says_the_old_primary_was_fenced(self):
        """The independent review's probe (observed.txt item 4)."""
        self.fence_script(5)
        p = ts.FakeP()
        r = self.go(p, ts.FakeSvc(p, ["main", "shop"]), force=True)
        self.assertEqual(r["fencing"], "stonith-failed")
        said = r["steps"][0]
        self.assertNotIn("was fenced", said)
        self.assertIn("FAILED", said)

    def test_an_unconfirmed_fence_says_so(self):
        """Since 0.28 only a person who takes the risk gets here (test_takeover_proof.py)."""
        self.fence_script(0)
        p = ts.FakeP()
        r = self.go(p, ts.FakeSvc(p, ["main", "shop"]), force=True)
        self.assertEqual(r["fencing"], "stonith-unconfirmed")
        self.assertIn("NOT confirmed", r["steps"][0])

    def test_a_confirmed_fence_says_so(self):
        self.fence_script(0, 0)
        p = ts.FakeP()
        r = self.go(p, ts.FakeSvc(p, ["main", "shop"]))
        self.assertEqual(r["fencing"], "stonith")
        self.assertIn("confirmed it", r["steps"][0])


if __name__ == "__main__":
    unittest.main()
