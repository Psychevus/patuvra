"""A server whose clock was wrong for a while (pctl/clock.py, R14-72): nothing is deleted for its age by a time nobody has
confirmed, and what was written meanwhile is not taken for fresh, or for the newest, once the clock is right again."""
import json
import re
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import clock  # noqa: E402
import imagegc  # noqa: E402
import jobs  # noqa: E402
import pctl  # noqa: E402
import pitr  # noqa: E402
import recovery  # noqa: E402
import retention  # noqa: E402
import weblogin  # noqa: E402
from test_jobs import Ctx  # noqa: E402

NOW, DAY = 1_800_000_000, 86400
YEAR = 365 * DAY


class Base(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.t = Path(t.name)
        self.ctx = Ctx(self.t)
        self.ctx.policy = {}
        self.synced, self.now, self.up = False, NOW, 5000
        for what in (mock.patch.object(clock, "synchronized", lambda p: self.synced), mock.patch.object(pctl, "now", lambda: self.now),
                     mock.patch.object(clock, "boot", lambda: {"boot": "a", "up": self.up})):
            what.start()
            self.addCleanup(what.stop)

    def minute(self, seconds=60, jump=0) -> dict:
        """Some time passes, the clock is set, the timer comes."""
        self.now, self.up = self.now + seconds + jump, self.up + seconds
        jobs.tick(pctl, self.ctx, launch=lambda *a: None)
        return json.loads((self.ctx.state / "jobs" / "tick.json").read_text())

    def found(self) -> list[str]:
        return [f["title"] for f in jobs.findings(pctl, self.ctx)]


class Times(unittest.TestCase):
    def test_what_lies_ahead_is_neither_fresh_nor_the_newest(self):
        for then, fresh in ((NOW - 10, True), (NOW + 200, True), (NOW - 3600, False), (NOW + 400, False), (NOW + YEAR, False), (None, False),
                            ("?", False), (True, False), (pctl.iso(NOW - 10), True), (pctl.iso(NOW + YEAR), False)):
            self.assertEqual(clock.within(then, 3600, NOW), fresh, then)
        got = clock.newest_first([{"ts": pctl.iso(NOW + d * DAY)} for d in (-2, 365, -1, 0)], lambda x: x["ts"], NOW)
        self.assertEqual([x["ts"] for x in got], [pctl.iso(NOW + d * DAY) for d in (0, -1, -2, 365)])

    def test_a_time_with_another_offset_is_the_time_it_is(self):
        """restic writes a snapshot's time as its server's clock shows it. Cut to its first 19 letters and called UTC, a backup of
        a server in Tehran was made three and a half hours from now, and sorted as text it was newer than one made after it."""
        self.assertEqual(clock.utc("2026-12-24T15:59:04.349465482+03:30"), "2026-12-24T12:29:04Z")
        self.assertEqual([clock.utc(x) for x in ("2026-12-24T12:29:04Z", 0, None, "?")], ["2026-12-24T12:29:04Z", "1970-01-01T00:00:00Z", "None", "?"])
        first, then, last = "2026-12-24T15:59:04.1+03:30", "2026-12-24T13:00:00Z", "2026-12-24T08:30:00.5-05:00"
        self.assertEqual(clock.newest_first([then, first, "?", last], str, clock.epoch(last)), [last, then, first, "?"])


class AStepForward(Base):
    def test_it_is_seen_and_believed_when_a_time_server_says_so(self):
        self.assertNotIn("ahead", self.minute())
        self.assertNotIn("ahead", self.minute(3 * DAY), "the timer was off for three days: that time has passed")
        self.assertEqual(clock.doubt(pctl, self.ctx), "")
        self.assertEqual(self.minute(jump=400 * DAY)["ahead"]["days"], 400)
        self.assertEqual(self.found(), [], "a server that was off has its time confirmed within minutes")
        self.assertIn("ahead", self.minute(900))
        self.assertIn("nothing is deleted for its age", clock.doubt(pctl, self.ctx))
        self.assertEqual(self.found(), ["The server's clock went forward by 400 days and nothing confirms it"])
        self.synced = True
        self.assertEqual(clock.doubt(pctl, self.ctx), "")
        self.assertNotIn("ahead", self.minute())

    def test_put_back_or_not_confirmed_for_three_days_ends_it(self):
        self.minute()
        self.minute(jump=400 * DAY)
        got = self.minute(jump=-400 * DAY)
        self.assertNotIn("ahead", got)
        self.assertGreater(got["clock"]["minutes"], 399 * 1440)
        self.minute(jump=400 * DAY)
        self.assertIn("ahead", self.minute(2 * DAY))
        self.assertNotIn("ahead", self.minute(2 * DAY), "a network without NTP: its owner was told for three days")
        self.assertNotIn("ahead", self.minute(jump=3600), "nothing looks old for an hour's sake")

    def test_after_a_restart_the_first_to_ask_is_told_before_the_first_tick(self):
        self.minute()
        self.now += 400 * DAY
        with mock.patch.object(clock, "boot", lambda: {"boot": "b", "up": 20}):
            self.assertIn("400 days", clock.doubt(pctl, self.ctx))
            self.synced = True
            self.assertEqual(clock.doubt(pctl, self.ctx), "", "it was off for that long")

    def test_a_server_without_a_record_yet_is_not_doubted(self):
        self.assertEqual(clock.doubt(pctl, self.ctx), "")

    def test_the_time_server_is_asked_for_and_silence_is_no_yes(self):
        mock.patch.stopall()
        for said, yes in (("yes\n", True), ("no\n", False), ("", False), (None, False)):
            p = types.SimpleNamespace(run=lambda *a, **k: types.SimpleNamespace(stdout=said))
            with mock.patch.object(clock, "synchronized", REAL):
                self.assertEqual(clock.synchronized(p), yes)
        with mock.patch.object(clock, "synchronized", REAL):
            self.assertFalse(clock.synchronized(types.SimpleNamespace(run=mock.Mock(side_effect=OSError("no systemd")))))


REAL = clock.synchronized


class NothingGoes(Base):
    """The night's run with the clock 400 days ahead."""

    def setUp(self):
        super().setUp()
        self.minute()
        self.minute(jump=400 * DAY)

    def test_no_backup(self):
        got = retention.after_run(pctl, self.ctx, {})
        self.assertIn("400 days", got["retention"]["skipped"])

    def test_no_image(self):
        with mock.patch.dict("os.environ", {"PAAS_SANDBOXED": ""}):
            self.assertIn("400 days", imagegc.collect(pctl, self.ctx, apply=True)["skipped"])

    def test_no_base_backup_and_no_archive(self):
        svc = types.SimpleNamespace(load=lambda ctx, name: {"name": name, "kind": "postgres", "pitr": {"on": True, "keep_days": 7}})
        with mock.patch.object(pitr, "_mount", return_value=str(self.t)), mock.patch.object(pitr, "base_backup", return_value={"id": "new"}), \
                mock.patch.object(pitr, "prune", side_effect=AssertionError("pruned")):
            got = pitr.maintain(svc, pctl, self.ctx, "main")
        self.assertEqual(got["base"], {"id": "new"})
        self.assertIn("400 days", got["kept_all"])


class AfterTheCorrection(Base):
    def test_a_backup_from_the_future_is_of_no_known_age(self):
        rec = {"run": {"ok": True, "ts": pctl.iso(NOW - 50 * 3600)}, "snapshots": {"newest": pctl.iso(NOW + YEAR)}}
        with mock.patch.object(pctl, "in_broker", return_value=False), mock.patch.object(pctl, "backup_record", return_value=rec):
            self.assertEqual(round(pctl.backup_age_h(self.ctx)), 50)
            rec["run"]["ts"] = rec["snapshots"]["newest"]
            self.assertIsNone(pctl.backup_age_h(self.ctx))
        self.assertIsNone(clock.age_h(pctl.iso(NOW + YEAR), NOW))
        self.assertEqual(clock.age_h(pctl.iso(NOW - 3600), NOW), 1)

    def test_the_newest_recovery_point_is_the_newest(self):
        f = recovery._file(self.ctx)
        f.parent.mkdir(parents=True)
        pts = [{"id": f"rp-{i}", "ts": pctl.iso(time.time() + d * DAY)} for i, d in enumerate((-3, 365, -1))]
        f.write_text("".join(json.dumps(x) + "\n" for x in pts))
        with mock.patch.object(recovery, "ID_RE", re.compile(r"rp-\d")):
            self.assertEqual([x["id"] for x in recovery.points(pctl, self.ctx)], ["rp-2", "rp-0", "rp-1"])

    def test_nobody_is_kept_out_of_the_web_sign_in(self):
        run = self.t / "run"
        (run / "console").mkdir(parents=True)
        weblogin._rt_save(run, {"fails": [[NOW + YEAR, "x"]], "blocked": {"x": NOW + YEAR + 3600, "y": NOW + 60}, "closed_until": NOW + YEAR + 3600,
                                "steps": {"owner": (NOW + YEAR) // 30, "ada": NOW // 30 + 1}})
        got = weblogin._rt_load(run, NOW)
        self.assertEqual((got["fails"], got["blocked"], got["closed_until"], got["steps"]), ([], {"y": NOW + 60}, 0, {"ada": NOW // 30 + 1}))
        weblogin._rt_save(run, {**got, "closed_until": NOW + 3000})
        self.assertEqual(weblogin._rt_load(run, NOW)["closed_until"], NOW + 3000, "a lock of this hour holds")

    def test_an_alert_is_said_again(self):
        self.ctx.env_dir("shop", "production").mkdir(parents=True)
        self.now = NOW + YEAR
        self.assertTrue(pctl.once_per(self.ctx, "shop", "production", "k"))
        self.now = NOW
        self.assertTrue(pctl.once_per(self.ctx, "shop", "production", "k"))
        self.assertFalse(pctl.once_per(self.ctx, "shop", "production", "k"))


class BaseBackups(unittest.TestCase):
    def test_one_from_the_future_goes_when_a_later_one_is_there(self):
        from test_pitr import Archive
        a = Archive()
        a.setUp()
        self.addCleanup(a.doCleanups)
        a.base("20261201T010000Z", "000000010000000000000002", 3)
        a.base("20271202T010000Z", "000000010000000000000004", -365)
        for i in range(1, 8):
            a.seg(f"0000000100000000000000{i:02d}")
        self.assertEqual(len(pitr.spans(a.root)), 1)
        self.assertLess(pitr.window(a.root)["to"][:4], "2100")
        self.assertEqual(pitr.prune(a.root, keep_days=7), {"bases_removed": [], "segments_removed": 1}, "it is the last one: it stays")
        a.base("20261203T010000Z", "000000010000000000000006", 0)
        self.assertEqual(pitr.prune(a.root, keep_days=7)["bases_removed"], ["20271202T010000Z"])
        self.assertEqual([b["id"] for b in pitr.bases(a.root)], ["20261201T010000Z", "20261203T010000Z"])
        self.assertTrue((Path(a.root) / "archive" / "000000010000000000000002").exists())


if __name__ == "__main__":
    unittest.main()
