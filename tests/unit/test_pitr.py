"""Point-in-time recovery: the pure parts (times, the archive on disk, pruning, findings). The engine itself is proven
in tests/realistic/pitr_e2e.py against real PostgreSQL."""
import datetime as dt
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
import pitr  # noqa: E402
import services  # noqa: E402


class Times(unittest.TestCase):
    def test_a_time_needs_its_zone(self):
        self.assertEqual(pitr.iso(pitr.parse_time("2026-12-11T23:45:00+03:30")), "2026-12-11T20:15:00Z")
        self.assertEqual(pitr.iso(pitr.parse_time("2026-12-11T20:15:00Z")), "2026-12-11T20:15:00Z")
        for bad in ("2026-12-11T20:15:00", "yesterday", "", None):
            with self.assertRaises(pitr.PitrError):
                pitr.parse_time(bad)

    def test_the_newest_base_finished_before_the_target(self):
        bs = [{"id": "a", "done": "2026-12-10T01:00:00Z"}, {"id": "b", "done": "2026-12-11T01:00:00Z"}]
        self.assertEqual(pitr._pick_base(bs, pitr.parse_time("2026-12-11T05:00:00Z"))["id"], "b")
        self.assertEqual(pitr._pick_base(bs, pitr.parse_time("2026-12-10T05:00:00Z"))["id"], "a")
        with self.assertRaisesRegex(pitr.PitrError, "earliest point is 2026-12-10T01:00:00Z"):
            pitr._pick_base(bs, pitr.parse_time("2026-12-09T05:00:00Z"))


class Engine(unittest.TestCase):
    def test_archiving_only_when_on(self):
        svc = {"name": "main", "kind": "postgres"}
        self.assertEqual(pitr.run_extra(svc), ([], {}))
        svc["pitr"] = {"on": True}
        mount, settings = pitr.run_extra(svc)
        self.assertEqual(mount, ["-v", "paas-svc-main-wal:/wal"])
        self.assertEqual(settings["archive_mode"], "on")
        self.assertEqual(settings["archive_timeout"], "60")
        self.assertIn("cmp -s %p /wal/archive/%f", settings["archive_command"])     # same bytes again: success
        self.assertIn("sync /wal/archive/.%f.tmp && mv", settings["archive_command"])  # complete before visible
        self.assertEqual(pitr.run_extra({**svc, "kind": "supabase"}), ([], {}))

    def test_replication_over_the_local_socket_for_the_superuser_only(self):
        lines = [ln.split() for ln in services.PG_HBA.splitlines() if ln and not ln.startswith("#")]
        repl = [ln for ln in lines if ln[1] == "replication"]
        self.assertEqual(repl, [["local", "replication", "postgres", "trust"]])
        self.assertLess(lines.index(repl[0]), lines.index(["local", "all", "all", "trust"]))


class Archive(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, True)
        os.makedirs(os.path.join(self.root, "archive"))
        os.makedirs(os.path.join(self.root, "base"))

    def base(self, sid, start_wal, age_days):
        d = os.path.join(self.root, "base", sid)
        os.makedirs(d)
        done = time.time() - age_days * 86400
        Path(d, "base.tar.gz").write_bytes(b"x" * 10)
        Path(d, "backup.json").write_text(json.dumps({"start_wal": start_wal, "done_epoch": done, "bytes": 10,
                                                      "done": dt.datetime.fromtimestamp(done, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}))

    def seg(self, name):
        Path(self.root, "archive", name).write_bytes(b"w" * 16)

    def test_cleanup_compares_log_and_segment_not_timeline(self):
        names = ["000000010000000000000001", "000000010000000000000002", "000000020000000000000003",
                 "000000010000000000000002.00000028.backup", "00000002.history", ".000000010000000000000004.tmp",
                 "000000010000000000000004"]
        self.assertEqual(pitr.cleanup_names(names, "000000020000000000000003"),
                         ["000000010000000000000001", "000000010000000000000002", "000000010000000000000002.00000028.backup"])
        self.assertEqual(pitr.cleanup_names(names, "not-a-wal"), [])

    def test_prune_keeps_the_newest_base_and_what_it_needs(self):
        self.base("20261201T010000Z", "000000010000000000000002", 10)
        self.base("20261210T010000Z", "000000010000000000000005", 1)
        Path(self.root, "base", "20261211T010000Z").mkdir()          # unfinished: no record, ignored
        for i in range(1, 8):
            self.seg(f"0000000100000000000000{i:02d}")
        self.seg("00000002.history")
        r = pitr.prune(self.root, keep_days=7)
        self.assertEqual(r["bases_removed"], ["20261201T010000Z"])
        self.assertEqual(r["segments_removed"], 4)
        left = sorted(os.listdir(os.path.join(self.root, "archive")))
        self.assertEqual(left, ["000000010000000000000005", "000000010000000000000006", "000000010000000000000007",
                                "00000002.history"])
        self.assertEqual([b["id"] for b in pitr.bases(self.root)], ["20261210T010000Z"])
        # a single old base is never removed: it is the only way back
        r = pitr.prune(self.root, keep_days=0)
        self.assertEqual(r["bases_removed"], [])

    def test_window_from_the_oldest_base_to_the_newest_segment(self):
        self.assertEqual(pitr.window(self.root)["from"], None)
        self.base("20261210T010000Z", "000000010000000000000001", 1)
        self.seg("000000010000000000000001")
        w = pitr.window(self.root)
        self.assertEqual((w["bases"], w["segments"]), (1, 1))
        self.assertTrue(w["from"] and w["to"])


class Findings(unittest.TestCase):
    def test_failing_archiver_and_old_or_missing_bases(self):
        now = dt.datetime.now(dt.timezone.utc)
        fresh = [{"done": now.strftime("%Y-%m-%dT%H:%M:%SZ")}]
        ok = {"service": "main", "on": True, "bases": fresh,
              "archiver": {"last_archived_time": "2026-12-11T20:00:00Z", "last_failed_time": None}}
        self.assertEqual(pitr.findings(ok), [])
        failing = {**ok, "archiver": {"last_archived_time": "2026-12-11T20:00:00Z", "last_failed_time": "2026-12-11T20:01:00Z",
                                      "last_failed": "000000010000000000000009"}}
        self.assertEqual(pitr.findings(failing)[0]["severity"], "high")
        old = {**ok, "bases": [{"done": (now - dt.timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%SZ")}]}
        self.assertIn("older than two days", pitr.findings(old)[0]["title"])
        self.assertIn("No base backup", pitr.findings({**ok, "bases": []})[0]["title"])
        self.assertEqual(pitr.findings({"on": False}), [])


if __name__ == "__main__":
    unittest.main()
