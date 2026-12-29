"""Independent review of 0.24.0 (2026-12-18): a held canary replaced by a newer release (R11-61).

0.24's deploy() aborted a running canary first thing, with `superseded=True`, which skipped the retreat rule: a canary
held because its release changed the schema was removed and every request sent to the previous release, and only
then did the newer release find that it waits for approval. The older code served a schema it never ran on, with
nothing newer coming. These tests drive the whole pctl.deploy orchestration, not canary.abort alone.

Now: the newer release replaces a canary only once it is admitted (not blocked, approved or under the automatic
limit), and the canary retreats under the rule of every retreat; a held canary stays held for a person.
"""
from __future__ import annotations

import json
import unittest
from unittest import mock

import test_canary as tc

pctl, canary = tc.pctl, tc.canary
NEWER = "c" * 64


class Stop(Exception):
    """deploy() got past the canary and began the release: enough for these tests."""


class Replace(unittest.TestCase):
    def setUp(self):
        self.life = tc.Life("state")
        self.life.setUp()
        self.addCleanup(self.life.doCleanups)
        self.addCleanup(self.life.tearDown)
        self.ctx, self.p = self.life.ctx, self.life.p
        self.ctx.policy = {"auto_apply_max_risk": 30}
        self.risk = {"level": "low", "score": 0, "reasons": []}

    def deploy(self, **kw):
        keep = {k: getattr(self.p, k) for k in ("apply_routes", "routes_from_state", "teardown", "stored_spec",
                                                "load_release")}
        with mock.patch.multiple(pctl, **keep, fenced_now=lambda ctx: None,
                                 assess_risk=lambda *a: dict(self.risk), once_per=lambda *a, **k: True,
                                 step=lambda *a, **k: None, journal=mock.Mock(side_effect=Stop)):
            try:
                return pctl.deploy(self.ctx, self.life.spec(NEWER), source="git", **kw)
            except Stop:
                return "began"

    def held_canary(self):
        self.life.changed_database()
        with self.assertRaises(pctl.RollbackHeld):
            canary.abort(self.p, self.ctx, "shop", "prod", "regression", by="watchdog")
        self.assertTrue(self.life.state()["held"])
        self.life.calls.clear()

    def untouched(self):
        st = self.life.state()
        self.assertIsNotNone(st, "the canary is still there")
        self.assertEqual(st["release"], tc.NEW)
        self.assertEqual(self.life.calls, [], "no route change, no teardown")
        self.assertFalse((self.ctx.env_dir("shop", "prod") / "failed" / tc.NEW).exists())

    def test_FIX_a_held_canary_survives_a_release_waiting_for_approval(self):
        """The independent review's probe (observed.txt item 1)."""
        self.held_canary()
        self.risk = {"level": "high", "score": 50, "reasons": ["big change"]}
        self.assertEqual(self.deploy(), "awaiting-approval")
        self.untouched()

    def test_FIX_a_held_canary_survives_an_admitted_release(self):
        self.held_canary()
        self.assertEqual(self.deploy(approve=True), "canary-held")
        self.untouched()
        self.assertIn("deploy.waits_for_canary", [k for k, _ in self.ctx.events])

    def test_FIX_a_blocked_release_touches_nothing(self):
        self.held_canary()
        self.risk = {"level": "blocked", "score": 100, "reasons": ["privileged"]}
        with mock.patch.object(pctl, "record"):
            with self.assertRaisesRegex(pctl.PctlError, "blocked"):
                self.deploy()
        self.untouched()

    def test_FIX_a_canary_on_a_changed_schema_is_held_not_replaced(self):
        """Not held yet (the watchdog has not judged it), but the database changed: the same rule as any retreat."""
        self.life.changed_database()
        self.assertEqual(self.deploy(), "canary-held")
        self.untouched()
        self.assertEqual(self.life.state()["held"]["state"], "changed")

    def test_FIX_a_missing_previous_spec_is_not_taken_for_no_database(self):
        """C9: the previous release's stored spec missing (or refused) made the comparison "none" (no database), and
        the retreat went ahead unchecked."""
        self.life.start()
        self.life.calls.clear()
        self.p.stored_spec = lambda ctx, app, env, rid: None if rid == tc.OLD else \
            pctl.read_json(ctx.release_dir(app, env, rid) / "spec.json")
        cmp = canary.schema_vs_previous(self.p, self.ctx, "shop", "prod", self.life.state())
        self.assertEqual(cmp["state"], "unknown")
        self.assertEqual(self.deploy(), "canary-held")
        self.untouched()

    def test_a_canary_on_the_same_database_makes_room_for_an_admitted_release(self):
        self.life.start()
        self.life.calls.clear()
        self.assertEqual(self.deploy(), "began")
        self.assertIsNone(self.life.state())
        self.assertEqual([c[0] for c in self.life.calls], ["routes", "teardown"])
        route = json.loads(self.life.calls[0][1])["shop/prod"]
        self.assertNotIn("canary", route)

    def test_a_pending_release_leaves_a_healthy_canary_running(self):
        """C3 for a canary that is not held: approval pending touches nothing either (0.24 removed it)."""
        self.life.start()
        self.life.calls.clear()
        self.risk = {"level": "high", "score": 50, "reasons": ["big change"]}
        self.assertEqual(self.deploy(), "awaiting-approval")
        self.untouched()


if __name__ == "__main__":
    unittest.main()
