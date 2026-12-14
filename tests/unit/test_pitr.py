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


class Resume(unittest.TestCase):
    """0.19 audit: a `restore --replace` cut off between its steps left the app's database renamed or empty, with no
    record. The journal plus the catalog decide: undone until the copy was whole, finished after."""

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
        self.p = types.SimpleNamespace(write_atomic=lambda path, data, **k: (path.parent.mkdir(parents=True, exist_ok=True),
                                                                           path.write_text(data)),
                                       iso=lambda: "2026-12-12T14:00:00Z", locked=pitr_locked)

    def tearDown(self):
        self.tmp.cleanup()

    def journal(self, phase):
        self.p.write_atomic(pitr.journal_path(self.ctx, "main"), json.dumps(
            {"service": "main", "db": "shop", "old": "shop_before_20261212t1400", "role": "shop", "phase": phase}))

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


import contextlib  # noqa: E402


@contextlib.contextmanager
def pitr_locked(ctx, name, blocking=True):
    yield


@contextlib.contextmanager
def busy():
    raise BlockingIOError()
    yield
