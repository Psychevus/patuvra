"""§9 of the 0.24 review: explicit backup protection levels, each met only on root's record of what happened.

Up to 0.24 the backups' status was a list of separate facts (configured, last run, offsite copy, lock check, kit,
drill) and the readiness items read from them; nothing said, in one place, what is independently protected. Levels:
local, remote, retention verified (root's delete of this month's probe refused), independently immutable (never met
by assumption: its second check is not built), and beside them whether a restore was proven recently.
"""
import datetime as dt
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))

import backuplevels as bl  # noqa: E402
import integrations as ig  # noqa: E402
import backupstate  # noqa: E402
import pctl  # noqa: E402

NOW = dt.datetime(2026, 12, 18, 20, 0, tzinfo=dt.timezone.utc)
R2 = pctl.backup_target("s3:https://abc123.r2.cloudflarestorage.com/bk/epoch-2026-12", monthly=True)
LOCAL = pctl.backup_target("/var/backups/restic")


def ago(hours: float) -> str:
    return (NOW - dt.timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")


def status(target, run_h=2.0, ok=True, offsite=None, restore_d=None, drill_d=None):
    return {"target": target, "last_run": {"ts": ago(run_h), "ok": ok} if run_h is not None else None,
            "offsite_copy": offsite,
            "last_restore_test": {"ts": ago(restore_d * 24), "ok": True} if restore_d is not None else None,
            "last_drill": {"ts": ago(drill_d * 24), "ok": True} if drill_d is not None else None}


GRANTED = {"state": "granted", "epoch": "epoch-2026-12", "endpoint": "abc123.r2.cloudflarestorage.com", "bucket": "bk",
           "detail": "delete in epoch-2026-12/ refused (409)", "ts": "2026-12-18T19:00:00Z"}


def level(st, nightly=None, unlockable=None):
    prot = ig.backup_protection(st.get("target"), nightly)
    return bl.assess(st, prot, unlockable, now=NOW)


class Ladder(unittest.TestCase):
    def test_no_run_is_no_level(self):
        self.assertIsNone(level(status(LOCAL, run_h=None))["level"])

    def test_a_failed_or_stale_last_run_is_no_level(self):
        self.assertIsNone(level(status(LOCAL, ok=False))["level"])
        r = level(status(R2, run_h=40))
        self.assertIsNone(r["level"])
        self.assertIn("older than 36 h", r["levels"][0]["evidence"])

    def test_a_run_that_left_a_part_out_is_no_level_and_says_which_part(self):
        st = status(R2, ok=False)
        st["last_run"].update(status="partial", failed=[{"part": "service:main", "error": "x"}])
        r = level(st, nightly=GRANTED)
        self.assertEqual((r["level"], r["label"]), (None, "Last backup incomplete"))
        self.assertIn("not stored: service:main", r["levels"][0]["evidence"])

    def test_a_local_repository_is_local(self):
        self.assertEqual(level(status(LOCAL))["level"], "local")

    def test_a_bucket_whose_lock_was_not_proven_is_remote_only(self):
        r = level(status(R2))                         # a lock rule may be configured: no refused delete, no level 3
        self.assertEqual(r["level"], "remote")
        self.assertFalse(r["levels"][2]["met"])
        self.assertIn("not verified", r["levels"][2]["evidence"])

    def test_a_proof_for_another_month_does_not_count(self):
        r = level(status(R2), nightly={**GRANTED, "epoch": "epoch-2026-11"})
        self.assertEqual(r["level"], "remote")

    def test_a_refused_delete_this_month_is_verified_retention_never_independent_by_assumption(self):
        for unlockable in (None, False):
            r = level(status(R2), nightly=GRANTED, unlockable=unlockable)
            self.assertEqual(r["level"], "retention-verified")
            self.assertIsNone(r["levels"][3]["met"], "level 4 is unknown, not met")
        r = level(status(R2), nightly=GRANTED, unlockable=True)
        self.assertEqual(r["level"], "remote")      # a token on this host could lift the lock

    def test_an_offsite_copy_is_remote_but_not_verified_retention(self):
        off = {"where": "Telegram", "at": ago(3), "bytes": 1, "package": "x"}
        r = level(status(LOCAL, offsite=off), nightly=GRANTED)
        self.assertEqual(r["level"], "remote")
        self.assertIn("only a bucket", r["levels"][2]["evidence"])


class Restore(unittest.TestCase):
    def test_a_recent_restore_test_or_drill_is_shown_beside_the_ladder(self):
        self.assertTrue(level(status(LOCAL, restore_d=3))["restore"]["verified"])
        self.assertTrue(level(status(LOCAL, drill_d=10))["restore"]["verified"])
        r = level(status(R2, restore_d=40), nightly=GRANTED)
        self.assertFalse(r["restore"]["verified"])
        self.assertEqual(r["level"], "retention-verified")      # independent of each other

    def test_a_timestamp_without_zone_or_from_the_future_proves_nothing(self):
        st = status(LOCAL)
        st["last_run"]["ts"] = "2026-12-18T19:00:00"
        self.assertIsNone(bl.assess(st, {}, None, now=NOW)["level"])
        st["last_run"]["ts"] = "2026-12-19T19:00:00Z"
        self.assertIsNone(bl.assess(st, {}, None, now=NOW)["level"])


class Status(unittest.TestCase):
    def test_backup_status_carries_the_levels(self):
        t = Path(tempfile.mkdtemp())
        self.addCleanup(__import__("shutil").rmtree, t, True)
        conf = t / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{t}/state"\nrun_dir = "{t}/run"\n')
        ctx = pctl.Ctx(conf)
        # the clock is the test's: judged by the real one, this test failed 36 hours after NOW, on every tree (LEAD-3)
        res = backupstate.backup_protection_levels(ctx, status(R2), now=NOW)
        self.assertEqual(res["level"], "remote")
        self.assertEqual([r["id"] for r in res["levels"]], list(bl.LEVELS))


if __name__ == "__main__":
    unittest.main()
