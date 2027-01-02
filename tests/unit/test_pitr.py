"""Point-in-time recovery: the pure parts (times, the archive on disk, pruning, findings). The engine itself is proven
in tests/realistic/pitr_e2e.py against real PostgreSQL."""
import datetime as dt
import gzip
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import cmd_service  # noqa: E402
import moments  # noqa: E402
import pctl  # noqa: E402
import pitr  # noqa: E402
import services  # noqa: E402


class Times(unittest.TestCase):
    def test_a_time_needs_its_zone(self):
        self.assertEqual(pitr.iso(pitr.parse_time("2026-12-11T23:45:00+03:30")), "2026-12-11T20:15:00Z")
        self.assertEqual(pitr.iso(pitr.parse_time("2026-12-11T20:15:00Z")), "2026-12-11T20:15:00Z")
        for bad in ("2026-12-11T20:15:00", "yesterday", "", None):
            with self.assertRaises(pitr.PitrError):
                pitr.parse_time(bad)


class Engine(unittest.TestCase):
    def test_archiving_only_when_on(self):
        svc = {"name": "main", "kind": "postgres"}
        self.assertEqual(pitr.run_extra(svc), ([], {}))
        svc["pitr"] = {"on": True}
        mount, settings = pitr.run_extra(svc)
        self.assertEqual(mount, ["-v", "paas-svc-main-wal:/wal"])
        self.assertEqual(settings["archive_mode"], "on")
        self.assertEqual(settings["archive_timeout"], "60")
        self.assertIn("gzip -dc /wal/archive/%f.gz | cmp -s - %p", settings["archive_command"])   # same bytes again: success
        self.assertIn("cmp -s %p /wal/archive/%f;", settings["archive_command"])                  # also one 0.25 stored
        self.assertIn("sync /wal/archive/.%f.tmp && mv", settings["archive_command"])  # complete before visible
        self.assertEqual(pitr.run_extra({**svc, "kind": "supabase"}), ([], {}))

    def test_replication_over_the_local_socket_for_the_superuser_only(self):
        lines = [ln.split() for ln in services.PG_HBA.splitlines() if ln and not ln.startswith("#")]
        repl = [ln for ln in lines if ln[1] == "replication"]
        self.assertEqual(repl, [["local", "replication", "postgres", "trust"]])
        self.assertLess(lines.index(repl[0]), lines.index(["local", "all", "all", "trust"]))


class ArchiveCommand(unittest.TestCase):
    """The two shell commands themselves, on real files (the paths are the test's own)."""

    def setUp(self):
        self.t = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.t, True)
        (self.t / "archive").mkdir()
        self.seg = self.t / "000000010000000000000001"
        self.seg.write_bytes(b"WAL" * 1000 + bytes(1 << 20))

    def sh(self, cmd, f, p):
        cmd = cmd.replace("/wal/archive", str(self.t / "archive")).replace("%f", f).replace("%p", str(p))
        return subprocess.run(["sh", "-c", cmd], capture_output=True).returncode

    def test_a_segment_is_stored_small_once_and_never_overwritten(self):
        f = self.seg.name
        self.assertEqual(self.sh(pitr.ARCHIVE_COMMAND, f, self.seg), 0)
        stored = self.t / "archive" / f"{f}.gz"
        self.assertLess(stored.stat().st_size, 10_000)
        self.assertEqual(os.listdir(self.t / "archive"), [stored.name])
        self.assertEqual(self.sh(pitr.ARCHIVE_COMMAND, f, self.seg), 0)       # the same again: archived already
        self.seg.write_bytes(b"other")
        self.assertNotEqual(self.sh(pitr.ARCHIVE_COMMAND, f, self.seg), 0)    # another cluster's segment
        plain = self.t / "archive" / "000000010000000000000002"
        plain.write_bytes(b"other")
        self.assertEqual(self.sh(pitr.ARCHIVE_COMMAND, plain.name, self.seg), 0)
        self.assertFalse(plain.with_name(plain.name + ".gz").exists())

    def test_a_segment_keeps_its_own_time(self):
        """When it was written last, and not when it was copied: an archive that is behind said that it reached until now."""
        os.utime(self.seg, (1_800_000_000, 1_800_000_000))
        self.assertEqual(self.sh(pitr.ARCHIVE_COMMAND, self.seg.name, self.seg), 0)
        self.assertEqual((self.t / "archive" / f"{self.seg.name}.gz").stat().st_mtime, 1_800_000_000)
        with mock.patch.dict(os.environ, {"PATH": str(self.t / "bin")}):            # what cannot set a time still archives
            (self.t / "bin").mkdir()
            for tool in ("gzip", "sync", "mv", "cmp"):
                (self.t / "bin" / tool).symlink_to(shutil.which(tool, path=os.defpath))
            sh = shutil.which("sh", path=os.defpath)
            cmd = pitr.ARCHIVE_COMMAND.replace("/wal/archive", str(self.t / "archive")).replace("%f", "0" * 23 + "2").replace("%p", str(self.seg))
            self.assertEqual(subprocess.run([sh, "-c", cmd], capture_output=True).returncode, 0)
        self.assertTrue((self.t / "archive" / f"{'0' * 23}2.gz").exists())

    def test_a_recovering_engine_reads_both_forms_and_a_missing_one_fails(self):
        whole = self.seg.read_bytes()
        self.sh(pitr.ARCHIVE_COMMAND, self.seg.name, self.seg)
        (self.t / "archive" / "000000010000000000000002").write_bytes(b"plain")
        cmd, out = pitr.restore_command("/wal/archive"), self.t / "out"
        self.assertEqual(self.sh(cmd, self.seg.name, out), 0)
        self.assertEqual(out.read_bytes(), whole)
        self.assertEqual(self.sh(cmd, "000000010000000000000002", out), 0)
        self.assertEqual(out.read_bytes(), b"plain")
        self.assertNotEqual(self.sh(cmd, "000000010000000000000003", out), 0)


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
        self.base("20261203T010000Z", "000000010000000000000005", 8)
        self.base("20261210T010000Z", "000000010000000000000006", 1)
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
        self.assertEqual([b["id"] for b in pitr.bases(self.root)], ["20261203T010000Z", "20261210T010000Z"], "seven days ago is reached from the one of eight days ago")
        # a single old base is never removed: it is the only way back
        self.assertEqual(pitr.prune(self.root, keep_days=0)["bases_removed"], ["20261203T010000Z"])
        r = pitr.prune(self.root, keep_days=0)
        self.assertEqual(r["bases_removed"], [])

    def test_a_segment_lost_after_the_newest_base_is_told(self):
        """Only a hole with a base backup behind it was: the one that no longer matters. Until the next night nothing written could be brought back."""
        self.base("20261210T010000Z", "000000010000000000000002", 0.1)
        for i in (2, 3, 5):
            self.seg(f"0000000100000000000000{i:02d}")
        w = pitr.window(self.root)
        self.assertIn("beyond", w)
        found = pitr.findings({"on": True, "service": "main", "window": w, "keep_days": 7, "bases": [], "archiver": {}})
        self.assertEqual([(f["severity"], f["action"][:27]) for f in found if "brought back" in f["title"]], [("high", "pctl service pitr main base")])
        self.assertTrue(moments.due(self.root, pitr.spans, 20))
        self.seg("000000010000000000000004")
        self.assertNotIn("beyond", pitr.window(self.root))
        self.assertFalse(moments.due(self.root, pitr.spans, 20))

    def test_every_base_that_is_kept_keeps_its_wal(self):
        self.base("20261209T010000Z", "000000010000000000000002", 2)              # inside the 7 days: a restore may start there
        self.base("20261210T010000Z", "000000010000000000000005", 1)
        for i in range(1, 7):
            self.seg(f"0000000100000000000000{i:02d}")
        r = pitr.prune(self.root, keep_days=7)
        self.assertEqual((r["bases_removed"], r["segments_removed"]), ([], 1))
        self.assertIn("000000010000000000000002", os.listdir(os.path.join(self.root, "archive")))

    def at(self, name, minutes_ago):
        self.seg(name)
        t = time.time() - minutes_ago * 60
        os.utime(Path(self.root, "archive", name), (t, t))

    def test_a_lost_segment_splits_the_window(self):
        self.base("20261209T010000Z", "0000000100000000000000FE", 2)
        for i, n in enumerate(("0000000100000000000000FE.gz", "0000000100000000000000FF.gz", "000000010000000100000000.gz",
                               "000000010000000100000002.gz")):                   # ...00000001 is missing
            self.at(n, 2 * 1440 - 10 - i)
        w = pitr.window(self.root)
        self.assertNotIn("spans", w)                                    # one span: up to the last segment before the hole
        self.assertAlmostEqual(pitr.spans(self.root)[0]["to_epoch"], time.time() - (2 * 1440 - 12) * 60, delta=5)
        with self.assertRaisesRegex(pitr.PitrError, "the archive ends at"):
            pitr.reachable(self.root, dt.datetime.now(dt.timezone.utc))
        self.base("20261210T010000Z", "000000010000000100000003", 1)
        self.at("000000010000000100000003.gz", 60)
        w = pitr.window(self.root)
        self.assertEqual([s["bases"] for s in w["spans"]], [1, 1])
        self.assertEqual(w["from"], w["spans"][1]["from"])               # what a restore reaches without a doubt
        with self.assertRaisesRegex(pitr.PitrError, "the archive has a hole at"):
            pitr.reachable(self.root, dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=30))
        hole = [f for f in pitr.findings({"on": True, "service": "main", "window": w, "keep_days": 7,
                                          "bases": [{"done": w["to"]}]}) if "hole" in f["title"]]
        self.assertEqual([f["severity"] for f in hole], ["high"])

    def test_a_second_in_which_a_part_is_missing_is_not_brought_back(self):
        """It was, as the state before the missing part, with a success and no word: `--to` has whole seconds, and one of them was given for the rounding."""
        t0 = 1_700_000_000
        at = lambda s: dt.datetime.fromtimestamp(t0 + s, dt.timezone.utc)  # noqa: E731
        one = {"from_epoch": t0 + 0.9, "to_epoch": t0 + 50.4, "from": "a", "to": "b"}
        two = {"from_epoch": t0 + 51.2, "to_epoch": t0 + 90.4, "from": "c", "to": "d"}
        self.assertIs(moments.reachable([one], at(0)), one)
        self.assertIs(moments.reachable([one], at(51)), one)                                 # nothing was written after its last part
        for sp in ([{**one, "beyond": "x"}], [one, {**two, "from_epoch": t0 + 60.2}]):
            self.assertEqual(moments.reachable(sp, at(50)), sp[0])
            with self.assertRaisesRegex(moments.PitrError, "is missing|has a hole"):
                moments.reachable(sp, at(51))
        self.assertIs(moments.reachable([one, two], at(50)), one, "the base after the hole was not finished then")
        self.assertIs(moments.reachable([one, two], at(51)), two)

    def test_bases_on_one_unbroken_run_are_one_span(self):
        for i in range(1, 7):
            self.at(f"0000000100000000000000{i:02d}.gz", 5000 - i * 700)
        self.base("20261208T010000Z", "000000010000000000000001", 3)
        self.base("20261209T010000Z", "000000010000000000000004", 2)
        self.base("20261210T010000Z", "000000010000000000000007", 1)     # its first segment is not archived yet
        sp = pitr.spans(self.root)
        self.assertEqual([s["bases"] for s in sp], [3])
        self.assertAlmostEqual(sp[0]["to_epoch"], time.time() - 800 * 60, delta=5)

    def test_the_bases_a_moment_can_be_reached_from(self):
        """The nearest first: when it cannot be read, the one before it gives the same after a longer replay."""
        for i in range(1, 7):
            self.at(f"0000000100000000000000{i:02d}.gz", 5000 - i * 700)
        self.base("20261208T010000Z", "000000010000000000000001", 3)
        self.base("20261209T010000Z", "000000010000000000000004", 2)
        self.base("20261210T010000Z", "00000001000000000000000C", 1)     # after a hole: no way leads across it
        old, new = pitr.spans(self.root)
        self.assertEqual([b["id"] for b in pitr.starts(self.root, new)], ["20261210T010000Z"])
        ago = lambda days: dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days)  # noqa: E731
        self.assertEqual([b["id"] for b in pitr.starts(self.root, old, ago(1.9))], ["20261209T010000Z", "20261208T010000Z"])
        self.assertEqual([b["id"] for b in pitr.starts(self.root, old, ago(2.5))], ["20261208T010000Z"])
        with self.assertRaisesRegex(pitr.PitrError, "the earliest point is"):
            pitr.reachable(self.root, ago(4))

    def wal(self, folder, name, system, zipped=True):
        """A segment whose first page names the cluster it is of."""
        d = Path(self.root, folder, "archive")
        d.mkdir(parents=True, exist_ok=True)
        page = b"\x16\xd1" + bytes(22) + struct.pack("<Q", system) + bytes(8160)
        (d / name).write_bytes(gzip.compress(page) if zipped else page)

    def test_whose_archive_it_is(self):
        self.assertIsNone(pitr.system_of(self.root))
        self.wal("", "000000010000000000000001.gz", 7722606377596047371)
        self.assertEqual(pitr.system_of(self.root), "7722606377596047371")
        self.wal("", "000000010000000000000002", 7722599666542833675, zipped=False)          # the newest one says it
        self.assertEqual(pitr.system_of(self.root), "7722599666542833675")
        Path(self.root, "archive", "000000010000000000000003.gz").write_bytes(b"\x1f\x8b torn")
        self.assertIsNone(pitr.system_of(self.root))
        Path(self.root, "archive", "000000010000000000000003.gz").unlink()
        os.symlink(os.path.join(self.root, "archive", "000000010000000000000002"), os.path.join(self.root, "archive", "000000010000000000000004"))
        self.assertEqual(pitr.system_of(self.root), "7722599666542833675")                   # a link is nobody's segment
        self.base("20261210T010000Z", "000000010000000000000001", 1)
        self.assertEqual(pitr.system_of(self.root), "7722599666542833675")                   # a base of 0.26 does not say
        rec = Path(self.root, "base", "20261210T010000Z", "backup.json")
        rec.write_text(json.dumps({**json.loads(rec.read_text()), "system": "42"}))
        self.assertEqual(pitr.system_of(self.root), "42")

    def before(self, days_ago):
        """An archive that a restore of the service put aside that long ago, with a base and two segments of its time."""
        at = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days_ago)
        name = f"before-restore-{at.strftime('%Y%m%dT%H%M%SZ')}"
        here, self.root = self.root, os.path.join(self.root, name)
        self.base("20261201T010000Z", "000000010000000000000001", days_ago + 2)
        os.makedirs(os.path.join(self.root, "archive"))
        self.at("000000010000000000000001.gz", (days_ago + 1) * 1440)
        self.at("000000010000000000000002.gz", days_ago * 1440 + 30)
        self.root = here
        return name

    def test_the_days_before_a_restore_stay_in_reach(self):
        """Up to 0.26 the archive that a restore put aside stayed for ever, and no command could read it."""
        old, older = self.before(2), self.before(5)
        Path(self.root, "before-restore-yesterday").mkdir()                                   # nobody's
        self.base("20261210T010000Z", "000000010000000000000001", 1)
        self.at("000000010000000000000001.gz", 60)
        ago = lambda days: dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days)  # noqa: E731
        self.assertEqual([pitr.archive_at(self.root, ago(d)) for d in (6, 3, 0.5)], [older, old, ""])
        w = pitr.window(self.root)
        self.assertEqual(([x["from"] for x in w["before"]], w["bases"], w["segments"]), ([pitr.iso(ago(7)), pitr.iso(ago(4))], 1, 1))
        self.assertEqual(w["bytes"], 5 * 16 + 3 * 10)
        r = pitr.prune(self.root, keep_days=4)
        self.assertEqual((r["bases_removed"], [n for n, _ in pitr.formers(self.root)]), ([], [old]), "it goes with the age of everything else here")
        self.assertTrue(os.path.isdir(os.path.join(self.root, "before-restore-yesterday")))

    def test_the_command_tells_of_both(self):
        st = {"service": "main", "on": True, "keep_days": 7, "findings": [], "window": {"from": "C", "to": "D", "bases": 1, "segments": 2, "bytes": 0,
                                                                                        "before": [{"from": "A", "to": "B", "bases": 1}]}}
        said, args = [], types.SimpleNamespace()
        with mock.patch.object(cmd_service, "pctl", pctl, create=True), mock.patch.object(pitr, "status", lambda *a: st):
            S = mock.Mock(load=lambda ctx, name: {"name": "main", "kind": "postgres"}, archive_of=services.archive_of)
            cmd_service.do_pitr(types.SimpleNamespace(actor=None), args, lambda d, words: said.append(words), S, None, ["main"], lambda i: "main")
        self.assertIn("restore reaches C .. D", said[0])
        self.assertIn("\nand A .. B, from before a restore of the service", said[0])

    def test_an_archive_that_outgrows_the_disk_is_a_finding(self):
        st = {"on": True, "service": "main", "keep_days": 7, "bases": [{"done": pitr.iso(dt.datetime.now(dt.timezone.utc))}],
              "disk": {"total": 80 << 30, "free": 30 << 30}, "compressing": False,
              "window": {"from": "a", "to": "b", "bases": 1, "bytes": 22 << 30, "bytes_a_day": 22 << 30, "plain": 1400}}
        got = {f["title"]: f for f in pitr.findings(st)}
        self.assertEqual(got["The point-in-time archive will take much of the disk"]["severity"], "high")
        self.assertIn("on --keep-days 7", got["The engine still archives without compression"]["action"])
        st.update(compressing=True, window={**st["window"], "bytes": 100 << 20, "bytes_a_day": 60 << 20, "plain": 0})
        self.assertEqual(pitr.findings(st), [])

    def test_window_from_the_oldest_base_to_the_newest_segment(self):
        self.assertEqual(pitr.window(self.root)["from"], None)
        self.base("20261210T010000Z", "000000010000000000000001", 1)
        self.seg("000000010000000000000001")
        w = pitr.window(self.root)
        self.assertEqual((w["bases"], w["segments"]), (1, 1))
        self.assertTrue(w["from"] and w["to"])


class SwitchedOn(unittest.TestCase):
    """`pctl service pitr NAME on` makes the engine's container anew. It was cut off in between, and given again: Docker's "is not running" was
    the answer until the watchdog had come by, and for good once its three tries of an hour were used up (R14-316)."""
    def on(self, state: str) -> list:
        svc, did = {"name": "db", "kind": "postgres", "image": "i", "container": "paas-svc-db", "network": "n", "pitr": {"on": True, "keep_days": 7}}, []
        P = types.SimpleNamespace(run=lambda cmd, **kw: types.SimpleNamespace(stdout=state, returncode=0 if state else 1), iso=lambda: "now")
        S = types.SimpleNamespace(load=lambda ctx, name: svc, save=lambda *a: None, start=lambda p, ctx, name, wait: did.append(f"start {name}"))

        def hba(*a):
            did.append("asked")
        with mock.patch.multiple(pitr, init_volume=lambda *a: "v", _hba=hba, _mount=lambda *a: "", bases=lambda m: [], _archives_as_now=lambda *a: True,
                                 base_backup=lambda *a: {"id": "b"}, _recreate=lambda *a: did.append("anew")):
            out = pitr.enable(S, P, types.SimpleNamespace(event=lambda *a, **kw: None), "db")
        self.assertEqual((out["on"], out["restarted"]), (True, False))
        return did

    def test_the_same_command_again_starts_what_it_had_stopped(self):
        self.assertEqual(self.on("false\n"), ["start db", "asked"])
        self.assertEqual(self.on(""), ["start db", "asked"])                   # it was gone already

    def test_one_that_runs_is_left_alone(self):
        self.assertEqual(self.on("true\n"), ["asked"])


class TheArchiveIsBehind(unittest.TestCase):
    """`restore --to TIME` took the newest file's time for the end of what the archive holds. An engine of 0.27 stamps a segment when it copies it, so with
    ten segments waiting it was past TIME with the first of them: the copy lacked what was written in the others, and the answer was "nothing was committed"."""
    NOW = 1_790_000_000.0                               # 2026-09-21T14:13:20Z

    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, True)
        for d in ("archive", "base/20260921T131300Z"):
            (self.root / d).mkdir(parents=True)
        (self.root / "base" / "20260921T131300Z" / "backup.json").write_text(json.dumps(
            {"start_wal": "000000010000000000000001", "done": "2026-09-21T13:13:20Z", "done_epoch": self.NOW - 3600, "version": "17"}))
        self.seg(1, self.NOW - 60)
        self.seg(2, self.NOW + 1)                       # written an hour ago, copied just now
        self.runs, self.archiving, self.asked, self.clock = True, True, [], [self.NOW]
        self.command = "archive_command=gzip -1 -c %p"  # as 0.27 started it

    def seg(self, n, at):
        f = self.root / "archive" / f"00000001000000000000000{n}.gz"
        f.write_bytes(b"x")
        os.utime(f, (at, at))

    def sleep(self, s):
        self.clock[0] += s
        self.assertLess(self.clock[0], self.NOW + 100, "it waits for ever")
        if self.archiving and self.clock[0] > self.NOW + 5:
            self.seg(3, self.clock[0]), self.seg(4, self.clock[0])

    def sql(self, _p, _svc, sql, *a, **kw):
        self.asked.append(sql)
        self.assertIn("pg_walfile_name(pg_switch_wal())", sql)
        return "0/3000060\n000000010000000000000004\n"

    def up_to(self, at):
        svcmod, p = types.SimpleNamespace(_exec=self.sql), types.SimpleNamespace(PctlError=pctl.PctlError, container_running=lambda c: self.runs)
        own = types.SimpleNamespace(**{**vars(time), "time": lambda: self.clock[0], "sleep": self.sleep})
        with mock.patch.object(pitr, "time", own), mock.patch.object(pitr.moments, "started_with", lambda p, svc: [self.command]):
            return pitr._archive_up_to(svcmod, p, {"name": "main", "container": "c"}, str(self.root), moments.at(at))

    def test_the_engines_last_segment_is_waited_for(self):
        self.assertIs(self.up_to(self.NOW), True)
        self.assertEqual(len(pitr.segments(str(self.root))), 4)
        self.assertLess(self.clock[0], self.NOW + 7)

    def test_it_says_when_that_one_does_not_come(self):
        self.archiving = False
        self.assertIs(self.up_to(self.NOW), False)
        self.assertEqual(round(self.clock[0] - self.NOW), 30)

    def test_an_engine_that_does_not_run_or_does_not_answer_is_not_known(self):
        self.runs = False
        self.assertIsNone(self.up_to(self.NOW))
        self.assertEqual(self.asked, [])
        self.runs = True
        with mock.patch.object(self, "sql", side_effect=pctl.PctlError("not accepting connections")):
            self.assertIsNone(self.up_to(self.NOW))

    def test_an_engine_of_this_version_is_not_asked_for_what_is_there(self):
        """Its segments have their own time: what ends after TIME holds it."""
        self.command = f"archive_command={pitr.ARCHIVE_COMMAND}"
        self.assertIs(self.up_to(self.NOW), True)
        self.assertEqual(self.asked, [])
        self.assertIs(self.up_to(self.NOW + 2), True)   # later than the newest: it is
        self.assertEqual(len(self.asked), 1)

    def test_an_engine_of_0_27_is_not_said_to_archive_without_compression(self):
        """Its command is another one than this version's, and it compresses all the same: each such service would have had a finding after the upgrade."""
        svcmod = types.SimpleNamespace(load=lambda ctx, name: {"name": "main", "kind": "postgres", "container": "c", "pitr": {"on": True, "keep_days": 7}}, _exec=lambda *a: "{}")
        p = types.SimpleNamespace(in_broker=lambda: False)
        for command, compresses in ((self.command, True), (f"archive_command={pitr.ARCHIVE_COMMAND}", True), ("archive_command=cp %p /wal/archive/%f", False), ("archive_mode=on", False)):
            with mock.patch.object(pitr.moments, "started_with", lambda p, svc, c=command: ["postgres", c]), mock.patch.object(pitr.moments, "reading", lambda *a: {"window": {}}):
                st = pitr.status(svcmod, p, None, "main")
            self.assertEqual((st["compressing"], any("without compression" in f["title"] for f in st["findings"])), (compresses, not compresses), command)

    def test_recovery_half_switched_off_by_0_27_can_be_ended(self):
        """Its record says off and its engine archives on, with the command of that version: "is not on" was the answer after the upgrade."""
        made = []
        svcmod = types.SimpleNamespace(load=lambda ctx, name: {"name": "main", "container": "c", "pitr": {"on": False, "keep_days": 7}}, save=lambda *a: None)
        p, ctx = types.SimpleNamespace(iso=lambda: "now"), types.SimpleNamespace(event=lambda *a, **k: None)
        with mock.patch.object(pitr, "_recreate", lambda *a: made.append(1)):
            with mock.patch.object(pitr.moments, "started_with", lambda p, svc: ["postgres", self.command]):
                self.assertFalse(pitr.disable(svcmod, p, ctx, "main")["on"])
            with mock.patch.object(pitr.moments, "started_with", lambda p, svc: ["postgres"]), self.assertRaisesRegex(pitr.PitrError, "is not on"):
                pitr.disable(svcmod, p, ctx, "main")
        self.assertEqual(made, [1])

    def restore(self, whole):
        got = {"base": "20260921T131300Z", "base_done": "2026-09-21T13:13:20Z", "replayed_until": "2026-09-21T13:10:00Z", "past_the_target": True, "span": {}}
        svcmod = types.SimpleNamespace(load=lambda ctx, name: {"name": "main", "memory": "512m", "image": "i", "databases": {"app": {}}}, ServiceError=services.ServiceError,
                                       CATALOG=services.CATALOG, _undo=lambda *a: None, table_counts=lambda *a: {"t": 3})
        p = types.SimpleNamespace(PctlError=pctl.PctlError, parse_size=pctl.parse_size, run=lambda *a, **kw: None)
        ctx, making = types.SimpleNamespace(event=lambda *a, **kw: None), types.SimpleNamespace(begin=lambda *a, **kw: None, done=lambda *a: None)
        with mock.patch.multiple(pitr, resume=lambda *a: [], on=lambda svc: True, _mount=lambda p, svc: str(self.root), _archive_up_to=lambda *a: whole,
                                 recover=lambda *a: dict(got)), mock.patch.object(pitr.moments, "room"), mock.patch.dict(sys.modules, making=making):
            return pitr.restore(svcmod, p, ctx, "main", "2026-09-21T14:13:20Z")

    def test_a_copy_that_may_lack_something_is_not_given_as_that_moment(self):
        with self.assertRaisesRegex(pitr.PitrError, "holds nothing after 2026-09-21T13:10:00Z yet: main wrote more, and its archive is behind"):
            self.restore(False)
        self.assertRegex(self.restore(None)["note"], "nothing after 2026-09-21T13:10:00Z, and main does not run: whether .* is not known")
        r = self.restore(True)
        self.assertRegex(r["note"], "^nothing was committed between 2026-09-21T14:13:20Z and the end of the archive")
        self.assertEqual(r["databases"], {"app": {"tables": 1, "rows": 3}})


class TwoInOneSecond(unittest.TestCase):
    """A base backup is named after the second it began in. pg_basebackup refuses a directory that is there, and what a failed one
    left is removed: the second of two took the first one away, which may be the only one."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, True)
        (self.root / "base").mkdir()
        self.rc = 0

    def run_(self, argv, input=None, **kw):
        at = Path(next(a for a in argv if "/wal/base/" in a).split("> ")[-1].split()[0].replace("/wal", str(self.root), 1))
        if "pg_basebackup" in argv:
            if at.exists():
                return types.SimpleNamespace(returncode=1, stderr=f'directory "{at}" exists but is not empty')
            at.mkdir()
            (at / "base.tar.gz").write_bytes(b"x" * 10)
        elif "rm" in argv:
            shutil.rmtree(at)
        else:
            at.with_name("backup.json").write_text(input)
        return types.SimpleNamespace(returncode=self.rc, stderr="disk full")

    def base(self):
        svc = {"name": "main", "kind": "postgres", "container": "c", "pitr": {"on": True}}
        svcmod = types.SimpleNamespace(load=lambda ctx, name: svc, save=lambda *a: None, _exec=lambda *a: "000000010000000000000003\t77\n")
        ctx = types.SimpleNamespace(event=lambda *a, **k: None)
        with mock.patch.object(pitr, "_mount", return_value=str(self.root)), mock.patch.object(pitr.dt, "datetime", Still):
            return pitr.base_backup(svcmod, types.SimpleNamespace(run=self.run_), ctx, "main")

    def test_both_are_there_and_a_failed_third_takes_neither(self):
        self.assertEqual([self.base()["id"], self.base()["id"]], ["20261224T000000Z", "20261224T000001Z"])
        self.rc = 1
        with self.assertRaisesRegex(pitr.PitrError, "disk full"):
            self.base()
        self.assertEqual([(b["id"], b["bytes"]) for b in pitr.bases(str(self.root))], [("20261224T000000Z", 10), ("20261224T000001Z", 10)])


class ACheckpointAtTheWrongMoment(TwoInOneSecond):
    """PostgreSQL names the segment that a base backup starts in, and only then pg_basebackup makes the slot that holds it. A checkpoint between
    the two took it away: "requested WAL segment 000000010000000000000013 has already been removed". Here the slot is there before anything begins."""

    def setUp(self):
        super().setUp()
        self.slots, self.did, self.stays, self.log = {"paas_base_20261223t110000z": False, "paas_base_20261223t230000z": False, "theirs": False}, [], False, []

    def sql(self, _p, _svc, sql, *a, **kw):
        """What PostgreSQL does with the three questions, and nothing it does not know."""
        if "pg_walfile_name" in sql:
            return "000000010000000000000003\t77\n"
        if sql == "SELECT pg_switch_wal();":
            return ""
        if m := re.fullmatch(r"SELECT pg_create_physical_replication_slot\('([a-z0-9_]+)', true\);", sql):
            self.slots[m[1]] = False
        elif m := re.search(r"WHERE NOT active AND left\(slot_name, 10\) = 'paas_base_' AND slot_name < '([a-z0-9_]+)'", sql):
            self.slots = {k: v for k, v in self.slots.items() if v or not ("paas_base_" <= k < m[1])}
        elif m := re.search(r"PERFORM pg_drop_replication_slot\('([a-z0-9_]+)'\)", sql):
            if self.stays:
                raise pctl.PctlError(f'replication slot "{m[1]}" is active for PID 7')
            del self.slots[m[1]]
        else:
            self.fail(sql)
        self.did.append(re.search(r"pg_(?:create|drop)\w+_slot", sql)[0])
        return ""

    def run_(self, argv, input=None, **kw):
        if "pg_basebackup" in argv:
            self.did.append("pg_basebackup")
            self.assertIn(argv[argv.index("--slot") + 1], self.slots)
            self.assertNotIn("--create-slot", argv)
        return super().run_(argv, input, **kw)

    def base(self):
        svc = {"name": "main", "kind": "postgres", "container": "c", "pitr": {"on": True}}
        svcmod = types.SimpleNamespace(load=lambda ctx, name: svc, save=lambda *a: None, _exec=self.sql)
        ctx = types.SimpleNamespace(event=lambda *a, **k: None)
        p = types.SimpleNamespace(run=self.run_, PctlError=pctl.PctlError, log=lambda *a, **kw: self.log.append((a, kw)))
        with mock.patch.object(pitr, "_mount", return_value=str(self.root)), mock.patch.object(pitr.dt, "datetime", Still):
            return pitr.base_backup(svcmod, p, ctx, "main")

    def test_the_slot_is_there_first_and_gone_afterwards(self):
        self.base()
        self.assertEqual(self.did[-3:], ["pg_create_physical_replication_slot", "pg_basebackup", "pg_drop_replication_slot"])
        # what a command that was killed yesterday left is gone too; one of an hour ago may be at work, and the others are not ours
        self.assertEqual(sorted(self.slots), ["paas_base_20261223t230000z", "theirs"])

    def test_it_goes_when_the_backup_fails_or_is_cut_off(self):
        self.rc = 1
        with self.assertRaisesRegex(pitr.PitrError, "disk full"):
            self.base()
        self.assertEqual(sorted(self.slots), ["paas_base_20261223t230000z", "theirs"])
        with mock.patch.object(self, "run_", side_effect=subprocess.TimeoutExpired("pg_basebackup", 6 * 3600)), self.assertRaises(subprocess.TimeoutExpired):
            self.base()
        self.assertEqual(sorted(self.slots), ["paas_base_20261223t230000z", "theirs"])

    def test_one_that_cannot_be_taken_away_costs_no_backup(self):
        self.stays = True
        self.assertEqual(self.base()["bytes"], 10)
        self.assertEqual([a[0] for a, _ in self.log], ["warn"])
        self.assertIn("is active", self.log[0][1]["error"])


class Still(dt.datetime):
    @classmethod
    def now(cls, tz=None):
        return cls(2026, 12, 24, tzinfo=tz)


class WhatBridgeSees(unittest.TestCase):
    """The archive is in a Docker volume that Bridge's own user cannot open. Up to 0.26 the failure was swallowed: Bridge, and the
    doctor it shows, said of every database with an archive "No base backup" and "off: nightly backups only"."""

    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, True)
        state = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, state, True)
        self.ctx = types.SimpleNamespace(state=state, event=lambda *a, **k: None, actor=None)
        self.svc = {"name": "main", "kind": "postgres", "version": "17", "container": "paas-svc-main", "memory": "256m",
                    "pitr": {"on": True, "keep_days": 7}}
        (services.state_dir(self.ctx) / "main").mkdir(parents=True)
        done = time.time() - 3600
        b = Path(self.root, "base", pitr.stamp(pitr._at(done)))
        b.mkdir(parents=True)
        (b / "backup.json").write_text(json.dumps({"start_wal": "000000010000000000000001", "done": pitr.iso(pitr._at(done)),
                                                   "done_epoch": done, "bytes": 10}))
        Path(self.root, "archive").mkdir()
        Path(self.root, "archive", "000000010000000000000001.gz").write_text("x")
        for engine in (mock.patch.object(pitr, "_compresses", lambda p, svc: True), mock.patch.object(moments, "mount", self.mount)):
            engine.start()
            self.addCleanup(engine.stop)
        self.opened = 0
        fake = mock.patch.multiple(services, load=lambda ctx, name: self.svc, all_services=lambda ctx: [self.svc],
                                   _exec=lambda p, svc, sql, **kw: json.dumps({"last_archived_time": "2026-12-11T20:00:00Z"}))
        fake.start()
        self.addCleanup(fake.stop)

    def mount(self, p, svc):
        if pctl.in_broker():
            raise PermissionError(13, "Permission denied")
        self.opened += 1
        return self.root

    def seen(self, broker=True):
        with mock.patch.dict(os.environ, {"PAAS_SANDBOXED": "1" if broker else "0"}):
            return pitr.status(services, pctl, self.ctx, "main")

    def test_bridge_shows_what_root_read(self):
        self.assertEqual(pitr.record(services, pctl, self.ctx), 1)
        st = self.seen()
        self.assertEqual(st["window"], self.seen(broker=False)["window"])
        self.assertEqual((st["window"]["bases"], st["findings"], "unread" in st), (1, [], False))

    def test_the_data_page_knows_that_there_is_an_archive_whatever_the_engine_does(self):
        """A database that is stopped or unwell has no reading; the page took that for "off"."""
        import console
        d = services.state_dir(self.ctx) / "main" / "drills.jsonl"
        d.write_text('{"ts": "2026-12-11T04:00:00Z", "ok": true}\n{"ts": "2026-12-12T0')          # a full disk cut it off
        api = console.Api(pctl, None)
        self.ctx.p, self.ctx.run = {"memory_budget": "1g"}, self.ctx.state
        with mock.patch.object(api, "ctx", lambda: self.ctx), mock.patch.object(pctl, "cached", lambda ctx, key, ttl, fn, **kw: {}), \
                mock.patch.object(pctl, "committed_memory", return_value=0), \
                mock.patch.object(services, "last_backup_manifest", return_value=None):
            row = api.services({})["services"][0]
            self.assertEqual((row["archives"], row["drill"]["ts"]), (True, "2026-12-11T04:00:00Z"))
            self.svc["pitr"]["on"] = False
            self.assertIs(api.services({})["services"][0]["archives"], False)

    def test_without_a_fresh_reading_it_is_not_known_and_not_off(self):
        f = services.state_dir(self.ctx) / "main" / pitr.READING
        pitr.record(services, pctl, self.ctx)
        for old in ({**json.loads(f.read_text()), "t": time.time() - pitr.READ_FRESH - 1}, {}, [], None):
            f.write_text(json.dumps(old)) if old is not None else f.unlink()
            with self.subTest(old):
                got = self.seen()["findings"]
                self.assertEqual([x["title"] for x in got], ["Whether it can be restored to a moment is not known"])
                self.assertIn("paas-metrics.timer", got[0]["observations"][0])

    def test_root_reads_it_every_ten_minutes(self):
        self.assertEqual([pitr.record(services, pctl, self.ctx) for _ in range(3)], [1, 0, 0])
        with mock.patch.object(pctl, "now", return_value=time.time() - pitr.READ_EVERY):
            (services.state_dir(self.ctx) / "main" / pitr.READING).unlink()
            pitr.record(services, pctl, self.ctx)
        self.assertEqual(pitr.record(services, pctl, self.ctx), 1)
        for off in ({"stopped": {"ts": "x"}}, {"pitr": {"on": False}}, {"kind": "supabase"}):
            (services.state_dir(self.ctx) / "main" / pitr.READING).unlink(missing_ok=True)
            with self.subTest(off), mock.patch.object(services, "all_services", lambda ctx: [{**self.svc, **off}]):
                self.assertEqual(pitr.record(services, pctl, self.ctx), 0)

    def test_one_archive_that_cannot_be_read_does_not_keep_the_others_from_it(self):
        (services.state_dir(self.ctx) / "side").mkdir()
        both = [{**self.svc, "name": "side"}, self.svc]
        with mock.patch.object(services, "all_services", lambda ctx: both), \
                mock.patch.object(moments, "mount", lambda p, svc: self.root if svc["name"] == "main" else self.fail("gone")):
            self.assertEqual(pitr.record(services, pctl, self.ctx), 1)

    def test_what_root_cannot_read_is_not_known_either(self):
        with mock.patch.object(moments, "mount", side_effect=pitr.PitrError("no such volume")), \
                mock.patch.object(services, "_exec", side_effect=services.ServiceError("the engine does not answer")):
            st = self.seen(broker=False)
        self.assertEqual([f["title"] for f in st["findings"]], ["Whether it can be restored to a moment is not known"])
        self.assertEqual(st["findings"][0]["observations"], ["the archive: no such volume", "the engine: the engine does not answer"])
        said = []
        args = types.SimpleNamespace(discard_journal=False)
        with mock.patch.object(pitr, "status", return_value=st):
            cmd_service.do_pitr(self.ctx, args, lambda data, words: said.append(words), services, pctl, ["main"], lambda i: "main")
        self.assertIn("what a restore reaches is not known\n[medium] Whether it can be restored", said[0])
        self.assertNotIn("None", said[0])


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


class Databases(unittest.TestCase):
    """PostgreSQL as a table of databases, for what a `restore --replace` does to them."""

    def setUp(self):
        import types
        self.tmp = tempfile.TemporaryDirectory()
        t = Path(self.tmp.name)
        self.ctx = types.SimpleNamespace(state=t / "state", run=t / "run", events=[])
        self.ctx.event = lambda kind, **kv: self.ctx.events.append((kind, kv))
        self.dbs = {"shop": {"conn": True, "owner": "shop"}}
        self.rec = {"name": "main", "kind": "postgres", "databases": {"shop": {"role": "shop"}}, "pitr": {"on": True}}
        me = self

        class Svc:
            ServiceError = Exception

            @staticmethod
            def load(ctx, name):
                return me.rec if name == "main" else None

            @staticmethod
            def save(p, ctx, rec):
                me.rec = rec

            @staticmethod
            def _q(x):
                return f'"{x}"'

            @staticmethod
            def _exec(p, svc, sql, db="postgres", timeout=60):
                if me.down:
                    raise Exception("engine down")
                out = []
                for st in filter(None, (x.strip() for x in sql.split(";"))):
                    w = st.replace('"', "").split()
                    if st.startswith("SELECT datname"):
                        out.append("\n".join(f"{n}\t{'t' if d['conn'] else 'f'}\t{d['owner']}" for n, d in sorted(me.dbs.items())))
                    elif w[:2] == ["DROP", "DATABASE"]:
                        me.dbs.pop(w[-3] if "WITH" in w else w[-1], None)
                    elif w[:2] == ["ALTER", "DATABASE"] and w[3] == "RENAME":
                        me.dbs[w[5]] = me.dbs.pop(w[2])
                    elif w[:2] == ["ALTER", "DATABASE"] and "ALLOW_CONNECTIONS" in w:
                        me.dbs[w[2]]["conn"] = w[-1] == "true"
                    elif w[:2] == ["ALTER", "DATABASE"] and w[3] == "OWNER":
                        me.dbs[w[2]]["owner"] = w[5]
                return "\n".join(out)
        self.svc, self.down = Svc, False
        self.p = types.SimpleNamespace(PctlError=pctl.PctlError, write_atomic=lambda path, data, **k: (path.parent.mkdir(parents=True, exist_ok=True),
                                                                           path.write_text(data)),
                                       iso=lambda: "2026-12-12T14:00:00Z", locked=pitr_locked)

    def tearDown(self):
        self.tmp.cleanup()

    def journal(self, phase):
        self.p.write_atomic(pitr.journal_path(self.ctx, "main"), json.dumps(
            {"service": "main", "db": "shop", "old": "shop_before_20261212t1400", "role": "shop", "phase": phase}))


class Resume(Databases):
    """0.19 audit: a `restore --replace` cut off between its steps left the app's database renamed or empty, with no
    record. The journal plus the catalog decide: undone until the copy was whole, finished after."""

    def test_cut_off_after_the_rename_is_undone(self):
        self.journal("started")
        self.dbs = {"shop_before_20261212t1400": {"conn": False, "owner": "shop"},
                    "shop": {"conn": True, "owner": "postgres"}}           # a partial copy, owned by the superuser
        out = pitr.resume(self.svc, self.p, self.ctx)
        self.assertEqual(out[0]["result"], "undone")
        self.assertEqual(self.dbs, {"shop": {"conn": True, "owner": "shop"}})
        self.assertFalse(pitr.journal_path(self.ctx, "main").exists())

    def test_cut_off_before_the_rename_gives_connections_back(self):
        self.journal("started")
        self.dbs = {"shop": {"conn": False, "owner": "shop"}}
        self.assertEqual(pitr.resume(self.svc, self.p, self.ctx)[0]["result"], "undone")
        self.assertTrue(self.dbs["shop"]["conn"])

    def test_cut_off_after_the_copy_was_whole_is_finished(self):
        self.journal("restored")
        self.dbs = {"shop_before_20261212t1400": {"conn": False, "owner": "shop"},
                    "shop": {"conn": True, "owner": "postgres"}}
        out = pitr.resume(self.svc, self.p, self.ctx)
        self.assertEqual((out[0]["result"], out[0]["kept_as"]), ("finished", "shop_before_20261212t1400"))
        self.assertEqual(self.dbs["shop"]["owner"], "shop")
        self.assertIn("shop_before_20261212t1400", {c["database"] for c in self.rec["pitr"]["copies"]})

    def test_an_engine_that_is_down_keeps_the_journal_and_is_a_finding(self):
        self.journal("started")
        self.down = True
        self.assertEqual(pitr.resume(self.svc, self.p, self.ctx)[0]["result"], "pending")
        self.assertTrue(pitr.journal_path(self.ctx, "main").exists())
        self.assertEqual(pitr.pending_findings(self.ctx)[0]["severity"], "high")

    # ---- 0.20 (Review #7, R7-4): the outcome is what the catalog shows afterwards
    def test_no_database_and_no_original_is_never_reported_as_undone(self):
        self.journal("started")
        self.dbs = {}                                   # both gone (dropped by hand, a broken disk)
        out = pitr.resume(self.svc, self.p, self.ctx)
        self.assertEqual(out[0]["result"], "unsettled")  # 0.19: "undone", and the journal deleted
        self.assertTrue(pitr.journal_path(self.ctx, "main").exists())
        f = pitr.pending_findings(self.ctx)[0]
        self.assertEqual((f["severity"], f["kind"]), ("critical", "pitr_replace_unsettled"))
        self.assertEqual(pitr.resume(self.svc, self.p, self.ctx)[0]["result"], "unsettled")   # stays so, quietly
        self.assertEqual([k for k, _ in self.ctx.events].count("service.pitr_unsettled"), 1)

    def test_a_finished_copy_without_its_original_is_unsettled(self):
        self.journal("restored")
        self.dbs = {"shop": {"conn": True, "owner": "postgres"}}   # the kept original is missing
        self.assertEqual(pitr.resume(self.svc, self.p, self.ctx)[0]["result"], "unsettled")
        self.assertEqual(self.dbs["shop"]["owner"], "postgres")     # nothing changed automatically

    def test_a_forged_journal_drops_nothing(self):
        self.rec["databases"]["blog"] = {"role": "blog"}
        self.dbs = {"shop": {"conn": True, "owner": "shop"}, "blog": {"conn": True, "owner": "blog"}}
        for forged in ({"db": "shop", "old": "blog", "role": "shop"},                  # old is another app's database
                       {"db": "shop", "old": "shop_before_20261212t1400", "role": "blog"},   # not shop's role
                       {"db": "other", "old": "other_before_20261212t1400", "role": "x"}):  # not a database of main
            with self.subTest(forged):
                self.p.write_atomic(pitr.journal_path(self.ctx, "main"),
                                    json.dumps({"service": "main", "phase": "started", **forged}))
                self.assertEqual(pitr.resume(self.svc, self.p, self.ctx)[0]["result"], "unsettled")
                self.assertEqual(set(self.dbs), {"shop", "blog"})

    def test_a_person_can_retire_an_unsettled_journal_and_its_record_is_kept(self):
        self.journal("started")
        self.dbs = {}
        pitr.resume(self.svc, self.p, self.ctx)
        self.assertEqual(pitr.resume(self.svc, self.p, self.ctx, discard=True)[0]["result"], "discarded")
        self.assertFalse(pitr.journal_path(self.ctx, "main").exists())
        kept = list((self.ctx.state / "pitr").glob("main.replace.*.settled.json"))
        self.assertEqual(len(kept), 1)
        self.assertTrue(json.loads(kept[0].read_text())["outcome"]["discarded_by_person"])

    def test_settled_journals_are_kept_as_history(self):
        self.journal("started")
        self.dbs = {"shop": {"conn": False, "owner": "shop"}}
        pitr.resume(self.svc, self.p, self.ctx)
        kept = list((self.ctx.state / "pitr").glob("main.replace.*.settled.json"))
        self.assertEqual(json.loads(kept[0].read_text())["outcome"]["result"], "undone")
        self.assertEqual(pitr.pending_findings(self.ctx), [])

    def test_the_watchdog_leaves_a_running_restore_alone(self):
        self.journal("started")
        self.dbs = {"shop_before_20261212t1400": {"conn": False, "owner": "shop"}}
        self.p.locked = lambda ctx, name, blocking=True: busy()
        self.assertEqual(pitr.watchdog_resume(self.svc, self.p, self.ctx), [])
        self.assertTrue(pitr.journal_path(self.ctx, "main").exists())
        self.p.locked = pitr_locked
        self.assertIn("undone", pitr.watchdog_resume(self.svc, self.p, self.ctx)[0])

    def test_what_the_catalog_does_not_show_is_not_claimed(self):
        """The commands were sent and answered, and the database still belongs to somebody else."""
        self.journal("restored")
        self.dbs = {"shop_before_20261212t1400": {"conn": False, "owner": "shop"}, "shop": {"conn": True, "owner": "postgres"}}
        inner = self.svc._exec
        self.svc._exec = staticmethod(lambda p, svc, sql, **k: "" if "OWNER" in sql else inner(p, svc, sql, **k))
        out = pitr.resume(self.svc, self.p, self.ctx)
        self.assertEqual(out[0]["result"], "unsettled")
        self.assertIn("postgres", out[0]["why"])
        self.assertTrue(pitr.journal_path(self.ctx, "main").exists())

    def test_a_time_that_has_not_come_is_refused(self):
        soon = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
        with mock.patch.object(pitr, "_mount", side_effect=AssertionError("it went on")), \
                self.assertRaisesRegex(pitr.PitrError, "is in the future"):
            pitr.restore(self.svc, self.p, self.ctx, "main", soon)

    # ---- 0.21 (Review #8, R8-6): no copy-back while a journal is unsettled, no journal over another
    def test_a_copy_back_is_refused_while_a_journal_is_unsettled(self):
        self.journal("started")
        self.dbs = {}                                       # unsettled: neither the database nor its original
        self.rec["memory"] = "256m"
        with self.assertRaisesRegex(pitr.PitrError, "unsettled"):
            pitr.restore(self.svc, self.p, self.ctx, "main", "2026-12-12T13:00:00Z", "shop", True, "shop")
        rec = json.loads(pitr.journal_path(self.ctx, "main").read_text())
        self.assertEqual(rec["old"], "shop_before_20261212t1400")      # the record of the first replace is intact

    def test_a_new_journal_never_replaces_one(self):
        self.journal("started")
        with self.assertRaisesRegex(pitr.PitrError, "not settled"):
            pitr._create_journal(self.p, pitr.journal_path(self.ctx, "main"), {"phase": "started"})
        self.assertEqual(json.loads(pitr.journal_path(self.ctx, "main").read_text())["phase"], "started")


class Replacing(Databases):
    """`restore --replace` against a table of databases: what an app finds, whatever stops the copy and wherever."""

    def setUp(self):
        super().setUp()
        self.copy_ends, self.until = "whole", None
        self.live()
        inner, me = self.svc._exec, self

        def execute(p, svc, sql, db="postgres", timeout=60):
            out = []
            for st in filter(None, (x.strip() for x in sql.split(";"))):
                me.step()
                w = st.replace('"', "").split()
                if st.startswith("SELECT 1 FROM pg_database"):
                    out.append("1" if w[-1].strip("'") in me.dbs else "")
                elif st.startswith("SELECT pg_get_userbyid"):
                    out.append(me.dbs.get(w[-1].strip("'"), {}).get("owner", ""))
                elif w[:2] == ["CREATE", "DATABASE"]:
                    me.dbs[w[2]] = {"conn": True, "owner": "postgres", "data": "none"}
                else:
                    out.append(inner(p, svc, st, db=db, timeout=timeout))
            return "\n".join(x for x in out if x)

        def archive(S, p, svc, db, src, **kw):
            me.step()
            if me.copy_ends != "whole":
                raise me.svc.ServiceError(me.copy_ends)
            me.dbs[db]["data"] = "recovered"
            return "sum", 1000
        self.svc._exec = staticmethod(execute)
        for name, new in (("archive", archive), ("settings", lambda *a: me.step() or "")):
            m = mock.patch.object(pitr.pgload, name, new)
            m.start()
            self.addCleanup(m.stop)
        journal, write = pitr._create_journal, self.p.write_atomic
        p = mock.patch.object(pitr, "_create_journal", lambda *a: me.step() or journal(*a))        # killed at the files too
        p.start()
        self.addCleanup(p.stop)
        self.p.write_atomic = lambda *a, **k: me.step() or write(*a, **k)
        self.svc.database_owner = staticmethod(lambda p, svc, db: execute(p, svc, f"SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = '{db}'") or None)

    def live(self):
        self.dbs = {"shop": {"conn": True, "owner": "shop", "data": "live"}}

    def step(self):
        if self.until is not None:
            self.until -= 1
            if self.until < 0:
                raise SystemExit("killed")

    def replace(self):
        return pitr._copy_back(self.svc, self.p, self.ctx, {"name": "main", "container": "c", **self.rec}, {"container": "e"}, "shop",
                               True, "20261212T140000Z")

    def test_the_recovered_copy_takes_the_place_and_the_old_one_is_kept(self):
        r = self.replace()
        self.assertEqual(self.dbs, {"shop": {"conn": True, "owner": "shop", "data": "recovered"},
                                    r["kept_as"]: {"conn": False, "owner": "shop", "data": "live"}})
        self.assertFalse(pitr.journal_path(self.ctx, "main").exists())

    def test_a_copy_that_fails_gives_the_app_its_database_back(self):
        self.copy_ends = "pg_restore: error: no space left on device"
        with self.assertRaisesRegex(pitr.PitrError, "no space left"):
            self.replace()
        self.assertEqual(self.dbs, {"shop": {"conn": True, "owner": "shop", "data": "live"}})
        self.assertFalse(pitr.journal_path(self.ctx, "main").exists())

    def test_killed_anywhere_the_app_has_one_whole_database_afterwards(self):
        got, n = [], 0
        while True:
            self.live()
            self.rec["pitr"] = {"on": True}
            self.until = n
            try:
                self.replace()
                cut = False
            except SystemExit:
                cut = True
            self.until = None
            out = pitr.resume(self.svc, self.p, self.ctx)
            self.assertNotIn("unsettled", [r["result"] for r in out], n)
            shop = self.dbs.pop("shop")
            self.assertEqual((shop["conn"], shop["owner"]), (True, "shop"), f"killed at step {n}")
            if shop["data"] == "live":
                self.assertEqual(self.dbs, {}, f"killed at step {n}: something of the copy stayed")
            else:
                self.assertEqual([(d["data"], d["conn"]) for d in self.dbs.values()], [("live", False)], n)
            got.append(shop["data"])
            if not cut:
                break
            n += 1
        # undone until the copy was whole, finished from then on: never a wrong turn back
        self.assertEqual(got, sorted(got))
        self.assertGreater(got.count("recovered"), 1, "a kill after the copy was whole threw it away")


import contextlib  # noqa: E402


@contextlib.contextmanager
def pitr_locked(ctx, name, blocking=True):
    yield


@contextlib.contextmanager
def busy():
    raise BlockingIOError()
    yield
