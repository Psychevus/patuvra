"""One backup run (pctl/backuprun.py) and what every surface says about it.

Up to 0.25 the databases were dumped after the files as best effort: a dump that failed left one event, and the run
ended "succeeded", with the protection level, the doctor, the metrics and the unit green for ever (DR-01). One database
that accepts no connections (what a point-in-time replace keeps) ended the backup of its whole service (DR-02). A
Valkey dataset was first written into the engine's own memory limit (DR-04). A temporary file that went away during the
run failed the files, and then no database was dumped (DR-11). `[backup] volumes` counted only for a volume that did
not exist yet (DR-13). Half a dump was stored under the tags of a whole one when pg_dump failed (DR-06)."""
import contextlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import asroot  # noqa: E402
sys.path.insert(0, str(Path(__file__).resolve().parent))
import backuplevels  # noqa: E402
import backuprun  # noqa: E402
import export  # noqa: E402
import openmetrics  # noqa: E402
import services  # noqa: E402
import livecopy  # noqa: E402
import sqlitecopy  # noqa: E402
import written  # noqa: E402
from svcrec import full  # noqa: E402

spec = importlib.util.spec_from_file_location("pctl", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pctl)
import backupstate  # noqa: E402

SNAP = "5" * 64
R2 = "s3:https://abc123.r2.cloudflarestorage.com/bk/epoch"


def done(out="", rc=0, err=""):
    return SimpleNamespace(returncode=rc, stdout=out, stderr=err)


class Server(unittest.TestCase):
    """A server with a PostgreSQL and a Valkey service; restic, Docker and the engines are stand-ins."""

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.t = Path(t.name)
        (self.t / "state").mkdir()
        (self.t / "backup.env").write_text(f"RESTIC_REPOSITORY={R2}\nRESTIC_PASSWORD_FILE=/x\n")
        conf = self.t / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{t.name}/state"\nrun_dir = "{t.name}/run"\nrepo_dir = "{t.name}/repo"\n'
                        f'memory_budget = "1g"\ndomain = "x.test"\nbackup_env = "{t.name}/backup.env"\n'
                        f'ledger_dir = "{t.name}/ledger"\n'
                        f'age_identity = "{t.name}/etc/keys/host.agekey"\n')
        env = mock.patch.dict(os.environ, {k: v for k, v in os.environ.items() if not k.startswith("SUDO_")}
                              | {"PAAS_SANDBOXED": ""}, clear=True)
        env.start()
        self.addCleanup(env.stop)
        self.ctx = pctl.Ctx(conf)
        self.did: list[str] = []                     # what was stored, in order
        self.bad: dict[str, str] = {}                # part -> error
        self.databases, self.own_db_used = {"shop": True, "blog": True}, False
        self.vols = {"paas.shop.production.data": "true"}
        self.restic_backup = lambda: done(json.dumps({"message_type": "summary", "snapshot_id": SNAP, "total_files_processed": 3}))
        for name, new in {"run": self.run_, "backup_env": lambda ctx: {}, "record_backup_facts": lambda ctx: {},
                          "backup_lock_check": lambda ctx: None, "log": lambda *a, **k: None,
                          "host_dir_paths": lambda ctx: []}.items():
            self.patch(pctl, name, new)
        self.patch(services, "_exec", self.sql)
        self.patch(services, "_backup_pg_db", self.dump)
        self.patch(services, "_restic", lambda p, ctx, a, **k: done('{"message_type":"summary","snapshot_id":"r0"}'))
        self.patch(services, "_open", lambda *a: "pw")
        self.patch(services, "_vk", lambda *a: "7")
        self.patch(services, "_pipe", self.pipe)
        self.service({"name": "main", "kind": "postgres", "databases": {"shop": {"role": "shop"}}})
        self.service({"name": "cache", "kind": "valkey", "ip": "172.30.251.10"})

    def patch(self, obj, name, new):
        m = mock.patch.object(obj, name, new)
        m.start()
        self.addCleanup(m.stop)

    def service(self, rec):
        services.save(pctl, self.ctx, full({"created": pctl.iso(pctl.now() - 90 * 3600), **rec}))

    def run_(self, cmd, **kw):
        if cmd[:3] == ["restic", "backup", "--stdin"]:       # the recovery point's record (test_recovery_points.py)
            return done('{"message_type": "summary", "snapshot_id": "point"}')
        if cmd[:2] == ["restic", "backup"]:
            self.did.append("files")
            return self.restic_backup()
        if cmd[:3] == ["docker", "volume", "ls"]:
            flt = next((x for x in cmd if x.startswith("label=")), None)
            return done("\n".join(v for v, lab in self.vols.items() if not flt or lab == "true"))
        if cmd[:3] == ["docker", "volume", "inspect"]:
            return done(json.dumps([{"Mountpoint": f"/var/lib/docker/volumes/{cmd[3]}/_data"}]))
        if cmd[:3] == ["restic", "check", "--read-data-subset=10%"]:
            self.did.append("verify")
        if "bundle" in cmd:
            next(Path(x) for x in cmd if x.endswith("state.bundle")).write_bytes(b"x")
        return done()

    def sql(self, p, svc, sql, db="postgres", timeout=0):
        if "datallowconn" in sql:
            return "\n".join(f"{int(on)} {d}" for d, on in self.databases.items())
        if sql == services.OWN_DB_USED:
            return str(int(self.own_db_used))
        return '{"roles": 1}'

    def dump(self, p, ctx, svc, name, db, env):
        if db in self.bad:
            raise services.ServiceError(self.bad[db])
        self.did.append(f"dump {db}")
        return {"database": db, "bytes": 10, "snapshot": f"s-{db}"}

    def pipe(self, src, dst, **kw):
        if "cache" in self.bad:
            raise services.ServiceError(self.bad["cache"])
        self.did.append("dump cache")
        self.valkey = src
        return "d", 5, b'{"message_type":"summary","snapshot_id":"v0"}'

    def backup(self):
        return pctl.backup_run(self.ctx)

    def fails(self) -> pctl.PctlError:
        with self.assertRaises(pctl.PctlError) as c:
            self.backup()
        return c.exception

    def record(self) -> dict:
        return json.loads(backupstate.backup_ledger(self.ctx).read_text())["run"]

    def events(self, kind) -> list[dict]:
        return [e for e in pctl.read_events(self.ctx) if e["event"] == kind]

    def said(self, bk=None) -> dict[str, dict]:
        return {f["title"]: f for f in backuprun.findings(pctl, self.ctx, bk or pctl.backup_status(self.ctx))}


class Run(Server):
    def test_a_good_run_dumps_every_database_and_then_takes_the_files(self):
        r = self.backup()
        self.assertEqual(self.did, ["dump cache", "dump shop", "dump blog", "files"])     # the dumps' manifests ride along
        self.assertEqual((r["status"], r["snapshot"], r["services"]["main"]), ("ok", SNAP, {"ok": True, "databases": 2}))
        self.assertEqual((self.record()["ok"], self.record()["last_ok"]["snapshot"]), (True, SNAP))
        self.assertEqual(len(self.events("backup.succeeded")), 1)
        self.assertEqual(self.said(), {})

    def test_the_engines_own_database_is_dumped_once_something_is_in_it(self):
        """The one a client opens first. Up to 0.25 it was in no backup, and nothing said so."""
        self.own_db_used = True
        self.assertEqual(self.backup()["services"]["main"]["databases"], 3)
        self.assertEqual(self.did[1:], ["dump postgres", "dump shop", "dump blog", "files"])

    def test_a_database_that_was_not_dumped_makes_the_run_incomplete(self):
        self.backup()
        self.bad["blog"] = "pg_dump: error: permission denied for table secrets"
        e = self.fails()
        self.assertIn("incomplete", str(e))
        self.assertIn("service:main", str(e))
        self.assertIn("pctl service backup main", e.hint)
        rec = self.record()
        self.assertEqual((rec["ok"], rec["status"], [f["part"] for f in rec["failed"]]), (False, "partial", ["service:main"]))
        self.assertEqual(rec["snapshot"], SNAP)                                          # the files are stored
        self.assertEqual(rec["last_ok"]["snapshot"], SNAP)
        self.assertEqual(self.did[-2:], ["dump shop", "files"])                          # and so is the other database
        self.assertEqual([len(self.events(k)) for k in ("backup.succeeded", "backup.incomplete")], [1, 1])

    def test_a_database_whose_record_is_damaged_is_backed_up_or_the_run_fails(self):
        """R14-66: the service was simply not there for the backup, which ended well without its data."""
        rec = self.ctx.state / "services" / "main" / "service.json"
        copy = self.t / "ledger" / "services" / "main.json"
        copy.parent.mkdir(parents=True, exist_ok=True)
        copy.write_bytes(rec.read_bytes())                          # root's own copy (this test may run as somebody else)
        rec.write_bytes(b"")
        self.assertEqual(self.backup()["services"]["main"], {"ok": True, "databases": 2})
        rec.write_bytes(b"")
        copy.write_bytes(b"[")
        self.did.clear()
        self.assertIn("service:main", str(self.fails()))
        self.assertEqual(self.did, ["dump cache", "files"])
        self.assertIn("service.json cannot be read", self.record()["failed"][0]["error"])

    def test_no_surface_is_green_after_an_incomplete_run(self):
        self.bad["blog"] = "permission denied"
        self.fails()
        bk = pctl.backup_status(self.ctx)
        self.assertEqual((bk["last_complete"], bk["protection"]["level"], bk["protection"]["label"]),
                         (None, None, "Last backup incomplete"))
        self.assertIsNone(pctl.backup_age_h(self.ctx))
        self.assertEqual(self.said(bk)["The last backup is incomplete"]["severity"], "high")
        self.assertIn("service:main", " ".join(self.said(bk)["The last backup is incomplete"]["observations"]))
        text = openmetrics.build(SimpleNamespace(**{**vars(pctl), "status": lambda c: {}, "signals_store": lambda c, m: {},
                                                    "routes_table": lambda c: {}}), self.ctx)
        self.assertIn("paas_backup_last_run_complete 0", text)
        self.assertNotIn("paas_backup_last_success_timestamp_seconds ", text)
        self.assertIn('paas_service_backup_last_success_timestamp_seconds{service="cache"}', text)
        self.assertNotIn('timestamp_seconds{service="main"}', text)

    def test_a_new_snapshot_of_the_files_does_not_make_an_incomplete_backup_new(self):
        pctl.backup_note(self.ctx, "run", ok=True, snapshot="old")
        led = backupstate.backup_ledger(self.ctx)
        d = json.loads(led.read_text())
        d["run"]["ts"] = pctl.iso(pctl.now() - 50 * 3600)
        led.write_text(json.dumps(d))
        self.bad["cache"] = "x"
        self.fails()
        d = json.loads(led.read_text())
        d["snapshots"] = {"newest": pctl.iso()}
        led.write_text(json.dumps(d))
        self.assertGreater(pctl.backup_age_h(self.ctx), 49)

    def test_the_databases_are_dumped_when_the_files_cannot_be_stored(self):
        self.restic_backup = lambda: done(rc=1, err="Fatal: unable to save snapshot")
        e = self.fails()
        self.assertEqual(self.did, ["dump cache", "dump shop", "dump blog", "files"])
        self.assertIn("files: restic exit 1", str(e))
        self.assertEqual(self.record()["status"], "partial")

    def test_a_file_that_went_away_is_counted_and_one_that_cannot_be_read_is_a_failure(self):
        there = self.t / "db.sqlite"
        there.write_text("x")
        summary = json.dumps({"message_type": "summary", "snapshot_id": SNAP})
        gone = json.dumps({"message_type": "error", "error": {"message": "no such file"}, "item": str(self.t / "tmp-1")})
        self.restic_backup = lambda: done(summary, 3, gone + "\nWarning: at least one source file could not be read\n")
        self.assertEqual((self.backup()["vanished"], self.record()["ok"]), (1, True))
        self.restic_backup = lambda: done(summary, 3, gone + "\n" + gone.replace("tmp-1", "db.sqlite"))
        self.assertIn(f"1 file(s) could not be read: {there}", str(self.fails()))
        self.assertEqual(self.record()["snapshot"], SNAP)                # restic stored the rest
        self.restic_backup = lambda: done(summary, 3, "something else")
        self.assertIn("restic could not read some files", str(self.fails()))

    def test_a_file_that_is_made_anew_at_every_write_is_no_failure(self):
        """SQLite removes `x.db-journal` with every transaction and makes it again: gone when restic opened it, there when we looked, and a whole backup was
        called half (round 9 of the gate, once in four rounds). So is every `data.json.tmp` that is renamed over `data.json` (R14-367)."""
        self.patch(livecopy, "copy_all", lambda p, dirs, stage: {"copies": [{"path": str(self.t / "a.db"), "copy": "", "bytes": 1}], "failed": []})
        summary = json.dumps({"message_type": "summary", "snapshot_id": SNAP})
        for n in ("a.db-journal", "a.db-wal", "b.db-journal", "stays", "data.json.tmp"):
            (self.t / n).write_text("x")
        looks = []

        def sleep(_s):
            looks.append(1)
            if len(looks) == 7:
                (self.t / "data.json.tmp").unlink()
        self.patch(backuprun.time, "sleep", sleep)
        absent, denied = "open {}: no such file or directory", "read {}: input/output error"
        for names, missed, n in (({"a.db-journal": [absent], "a.db-wal": [absent]}, [], 0), ({"data.json.tmp": [absent]}, [], 7),
                                 ({"stays": [absent], "a.db-journal": [absent]}, ["stays"], 20), ({"b.db-journal": [absent]}, ["b.db-journal"], 20),
                                 ({"a.db-journal": [denied]}, ["a.db-journal"], 0), ({"data.json.tmp": [denied, absent]}, ["data.json.tmp"], 0)):
            with self.subTest(names):
                looks.clear()
                said = [json.dumps({"message_type": "error", "error": {"message": e.format(f"{self.t}/{x}")}, "during": "archival", "item": f"{self.t}/{x}"})
                        for x, errors in names.items() for e in errors]
                self.restic_backup = lambda said=said: done(summary, 3, "\n".join(said))
                if missed:
                    self.assertIn(f"{len(missed)} file(s) could not be read: {self.t}/{missed[0]}", str(self.fails()))
                else:
                    self.assertEqual((self.backup()["vanished"], self.record()["ok"]), (len(names), True))
                self.assertEqual(len(looks), n)
                (self.t / "data.json.tmp").write_text("x")

    def test_a_directory_given_to_an_app_has_whole_databases_too(self):
        """Its files were in every backup, and a SQLite file among them as it was read while the app wrote it."""
        media, seen = self.t / "media", []
        self.patch(pctl, "host_dir_paths", lambda ctx: [str(media)])
        self.patch(livecopy, "copy_all", lambda p, dirs, stage: (seen.append((dirs, stage)), {"copies": [], "failed": []})[1])
        self.backup()
        self.assertEqual(seen, [(["/var/lib/docker/volumes/paas.shop.production.data/_data", str(media)], backuprun.sqlite_stage(self.ctx))])

    def test_a_database_without_a_whole_copy_is_a_failure_when_it_was_written_meanwhile(self):
        """In a directory whose files are in no list of ours, too, and by its write-ahead log."""
        media = self.t / "media"
        media.mkdir()
        for n in ("still.db", "busy.db", "busy.db-wal"):
            (media / n).write_bytes(b"x" * 600)
        self.patch(pctl, "host_dir_paths", lambda ctx: [str(media)])
        self.patch(livecopy, "copy_all", lambda p, dirs, stage: {"copies": [], "failed": [
            {"path": str(media / n), "error": "no room"} for n in ("still.db", "busy.db")]})
        self.assertTrue(self.backup())
        stored = self.restic_backup

        def write():
            (media / "busy.db-wal").write_bytes(b"y" * 700)
            return stored()
        self.restic_backup = write
        self.assertIn(f"sqlite:{media}/busy.db: written during the backup, and a consistent copy failed: no room", str(self.fails()))
        self.assertNotIn("still.db", str(self.record()["failed"]))

    def test_the_list_of_files_names_every_one_or_says_how_many_it_does_not(self):
        """It is what the restore test compares with. It ended at 200,000 files without a word, left out whatever an app had
        called metrics.db, and knew nothing of a directory given to an app."""
        media, vol, points = self.t / "media", self.t / "volumes" / "shop" / "_data", []
        for f in (vol / "a", vol / "metrics.db", media / "b", media / "sub" / "c"):
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_bytes(f.name.encode())
        self.patch(pctl, "host_dir_paths", lambda ctx: [str(media), str(media / "sub"), f"{media}2"])     # one inside the other
        self.patch(backuprun, "paths", lambda p, ctx: ["/etc/paas", str(vol), str(media), str(media / "sub"), f"{media}2"])
        import recovery
        self.patch(recovery, "make_point", lambda p, ctx, env, res, extra, *a: (points.append(extra), {"id": "rp"})[1])

        def listed():
            got = self.backup()
            return sorted(Path(x).name for x in json.loads((self.ctx.state / "backup" / "manifest.json").read_text())), got.get("not_compared")
        self.assertEqual(backuprun.app_files(pctl, self.ctx, backuprun.paths(pctl, self.ctx)), [str(vol), str(media), f"{media}2"])
        self.assertEqual(listed(), (["a", "b", "c", "metrics.db"], None))
        self.assertNotIn("_over", points[-1])
        self.patch(backuprun, "LISTED", 3)
        self.assertEqual((listed()[1], points[-1]["_over"]), (1, {str(media): 1}))
        self.patch(backuprun, "LISTED", 200)
        self.patch(backuprun, "LISTED_BYTES", 1)
        names, left = listed()
        self.assertEqual((len(names), left), (1, 3))

    def test_what_travels_to_the_standby_is_not_in_the_backup(self):
        argv = []
        real = self.run_
        self.patch(pctl, "run", lambda cmd, **kw: (argv.append(cmd), real(cmd, **kw))[1])
        self.backup()
        files = next(a for a in argv if a[:2] == ["restic", "backup"] and "--stdin" not in a)
        left = [files[i + 1] for i, x in enumerate(files) if x == "--exclude"]
        self.assertIn(str(self.t / "ledger" / sqlitecopy.SHIPPING), left)
        self.assertNotIn(str(backuprun.sqlite_stage(self.ctx)), left)

    def test_a_repository_that_cannot_be_reached_is_said_once(self):
        def run(cmd, **kw):
            return done(rc=1, err="Fatal: connection refused") if cmd[0] == "restic" else done()
        with mock.patch.object(pctl, "run", run):
            e = self.fails()
        self.assertEqual((self.did, self.record()["status"]), ([], "failed"))
        self.assertIn("backup failed: repository", str(e))
        self.assertEqual(len(self.events("backup.failed")), 1)

    def target(self, answers):
        """The backup target answers a question as `answers(command, how often it was asked before)` says: an exit code, or
        None for one that takes the connection and never answers (R14-80)."""
        self.asked: list[str] = []

        def run(cmd, **kw):
            if cmd[0] != "restic" or cmd[1] not in ("cat", "init", "unlock", "check"):
                return self.run_(cmd, **kw)
            self.asked.append(cmd[1])
            code = answers(cmd[1], self.asked.count(cmd[1]) - 1)
            if code is None:
                self.assertIsNotNone(kw.get("timeout"), f"{cmd[:3]} waits for ever")
                raise subprocess.TimeoutExpired(cmd, kw["timeout"])
            return done(rc=code, err="Fatal: said by restic" if code else "")
        self.patch(pctl, "run", run)

    def test_a_target_that_takes_the_connection_and_never_answers_is_a_failed_run_on_record(self):
        self.target(lambda what, n: None)
        e = self.fails()
        self.assertEqual((self.did, self.record()["status"], self.asked), ([], "failed", ["cat"]))
        self.assertIn("did not answer for 20 minutes", str(e))
        self.assertIn("check the target", e.hint)
        self.assertEqual(len(self.events("backup.failed")), 1)

    def test_a_repository_is_made_where_there_is_none_and_only_there(self):
        self.target(lambda what, n: 10 if what == "cat" and not n else 0)
        self.backup()
        self.assertEqual(self.asked[:2], ["cat", "init"])
        for code in (1, 12):                            # away; another password
            with self.subTest(code):
                self.target(lambda what, n: code)
                self.assertIn("said by restic", str(self.fails()))
                self.assertEqual(self.asked, ["cat"])

    def test_a_target_that_stops_answering_during_the_run_is_not_waited_for_again_and_again(self):
        self.target(lambda what, n: 0 if n == 0 else None)
        e = self.fails()
        rec = self.record()
        self.assertEqual((self.did, rec["status"]), ([], "failed"), "the first service waited; after that nothing was tried")
        self.assertEqual({f["part"]: f["error"] == backuprun.AWAY for f in rec["failed"]},
                         {"service:cache": False, "service:main": True, "files": True, "images": True})
        self.assertIn("check the target", e.hint)
        self.assertEqual(len(self.events("backup.failed")), 1)

    def test_the_images_are_not_tried_when_the_target_went_with_the_files(self):
        self.target(lambda what, n: 1 if "files" in self.did else 0)
        self.restic_backup = lambda: done(rc=1, err="connection refused")
        self.fails()
        rec = self.record()
        self.assertEqual((rec["status"], [f["part"] for f in rec["failed"]]), ("partial", ["files", "images"]))

    def test_locks_that_take_long_to_clear_do_not_end_the_run(self):
        self.target(lambda what, n: None if what == "unlock" else 0)
        self.assertEqual(self.backup()["status"], "ok")

    def test_a_night_the_target_was_away_is_tried_again_by_itself_and_not_for_ever(self):
        self.target(lambda what, n: 1)
        asked, on, now = [], {"active": "active"}, [pctl.now()]

        def run(cmd, **kw):
            if cmd[0] == "systemctl":
                asked.append(cmd[1])
                return done(on["active"] if cmd[1] == "is-active" else "")
            return done(rc=1, err="Fatal: said by restic") if cmd[0] == "restic" else self.run_(cmd, **kw)
        self.patch(pctl, "run", run)
        self.patch(pctl, "now", lambda: now[0])
        self.patch(pctl, "iso", lambda ts=None: datetime.fromtimestamp(now[0] if ts is None else ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
        seen: dict = {}

        def after(hours):
            now[0] += hours * 3600
            asked.clear()
            said = [backuprun.again(pctl, self.ctx, seen) for _ in range(2)]
            self.assertEqual(said[1], [], "once for each run that failed")
            self.assertEqual(asked.count("start"), len(said[0]))
            return bool(said[0])
        self.assertFalse(after(0), "nothing ran yet")
        self.fails()
        self.assertIn("tried again by itself 1 h", json.dumps(self.said()["The last backup failed"]))
        self.assertEqual([after(0.9), after(0.2)], [False, True])
        self.fails()
        self.assertEqual([after(1.1), after(1)], [False, True])
        self.fails()
        on["active"] = "inactive"
        self.assertFalse(after(4.1), "a server whose timer is off")
        on["active"] = "active"
        self.assertTrue(after(0))
        self.fails()
        self.assertNotIn("by itself", json.dumps(self.said()["The last backup failed"]))
        self.assertEqual([after(5), after(6), after(24)], [False] * 3, "the next night's turn")
        self.fails()
        self.assertEqual(self.record()["away"], 1, "and that night starts at one")

    def test_only_a_target_that_was_away_is_a_reason_to_try_again(self):
        self.bad["shop"] = "permission denied"
        self.fails()
        self.assertNotIn("away", self.record())
        self.target(lambda what, n: 12)
        self.fails()
        self.assertNotIn("away", self.record(), "another password")
        self.target(lambda what, n: 0 if n == 0 else 1)
        self.fails()
        self.assertEqual(self.record()["away"], 1, "it went during the run")
        self.bad.clear()
        self.target(lambda what, n: 0)
        self.backup()
        self.assertNotIn("away", self.record())

    def test_a_check_without_an_answer_is_a_check_that_failed(self):
        for code, said in ((None, "did not answer"), (1, "said by restic"), (0, None)):
            with self.subTest(code):
                self.target(lambda what, n: code)
                res = pctl.backup_verify(self.ctx)
                self.assertEqual((res["ok"], said is None or said in res["error"]), (code == 0, True))
                self.assertEqual(pctl.backup_record(self.ctx)["verify"]["ok"], code == 0)

    def test_a_stopped_service_is_not_asked(self):
        self.service({"name": "main", "kind": "postgres", "stopped": {"ts": "x"}})
        self.vols["paas-svc-main-data"] = "true"
        self.assertEqual(list(self.backup()["services"]), ["cache"])

    @asroot.needed("runs pctl itself, which answers 77 to a caller without a role")
    def test_the_nightly_command_checks_the_repository_and_ends_with_the_error(self):
        def cli():
            out = io.StringIO()
            with mock.patch.object(pctl, "Ctx", lambda *a, **k: self.ctx), redirect_stdout(out), redirect_stderr(io.StringIO()):
                return pctl.main(["--json", "backup", "run", "--verify", "--if-configured"]), out.getvalue()
        rc, out = cli()
        self.assertEqual((rc, json.loads(out)["verify"], self.did[-1]), (0, {"ok": True}, "verify"))
        self.bad["shop"] = "permission denied"
        self.did.clear()
        self.assertEqual((cli()[0], self.did[-1]), (1, "verify"))


class Databases(Server):
    def test_a_kept_copy_that_accepts_no_connections_is_named_and_the_rest_is_dumped(self):
        self.databases["shop_before_20261211t2015z"] = False
        r = services.backup(pctl, self.ctx, "main")
        self.assertEqual((r["ok"], r["skipped"], [i["database"] for i in r["items"]]),
                         (True, ["shop_before_20261211t2015z"], ["shop", "blog"]))

    def test_the_live_database_that_accepts_no_connections_is_a_failure(self):
        self.databases["shop"] = False
        with self.assertRaisesRegex(services.ServiceError, "shop: it accepts no connections"):
            services.backup(pctl, self.ctx, "main")

    def test_the_last_complete_backup_stays_what_a_drill_restores(self):
        services.backup(pctl, self.ctx, "main")
        good = services.last_backup_manifest(self.ctx, "main")
        self.bad["blog"] = "permission denied"
        with self.assertRaisesRegex(services.ServiceError, "1 of 2 databases not dumped: blog: permission denied"):
            services.backup(pctl, self.ctx, "main")
        svc = services.load(self.ctx, "main")
        self.assertEqual((svc["last_backup"]["ts"], svc["last_backup"]["ok"]), (good["ts"], True))
        self.assertIn("permission denied", svc["backup_failed"]["error"])
        self.assertEqual(services.last_backup_manifest(self.ctx, "main"), good)
        del self.bad["blog"]
        services.backup(pctl, self.ctx, "main")
        self.assertNotIn("backup_failed", services.load(self.ctx, "main"))

    def test_a_purge_waits_for_a_copy_that_no_backup_holds(self):
        self.databases["shop_before_20261211t2015z"] = False
        services.backup(pctl, self.ctx, "main")
        with mock.patch.object(services, "bound_apps", lambda *a: []), \
                self.assertRaisesRegex(services.ServiceError, "shop_before_20261211t2015z .* is in no backup"):
            services.delete(pctl, self.ctx, "main", "main", purge=True)

    def test_a_service_without_a_dump_for_a_night_is_a_finding(self):
        self.backup()
        svc = services.load(self.ctx, "main")
        svc["last_backup"]["ts"] = pctl.iso(pctl.now() - 80 * 3600)
        services.save(pctl, self.ctx, svc)
        f = self.said()["Service main: the last dump is 80 h old"]
        self.assertEqual((f["severity"], f["subject"]), ("high", "svc:main"))
        self.service({"name": "main", "kind": "postgres"})                               # never dumped
        self.assertIn("Service main: no dump yet, 90 h after it was made", self.said())
        self.service({"name": "main", "kind": "postgres", "created": pctl.iso()})        # tonight is its first night
        self.assertEqual(self.said(), {})

    def test_a_dump_that_failed_is_said_once(self):
        self.backup()
        self.bad["blog"] = "could not open file"
        self.fails()
        self.assertEqual([t for t in self.said() if "volumes" not in t], ["The last backup is incomplete"])
        del self.bad["blog"]
        self.backup()
        self.bad["blog"] = "could not open file"                                         # and one run by hand
        with self.assertRaises(services.ServiceError):
            services.backup(pctl, self.ctx, "main")
        f = self.said()["Service main: the last dump did not complete"]
        self.assertIn("could not open file", " ".join(f["observations"]))

    def test_the_doctor_sees_a_run_at_once(self):
        """Its answer is kept for a minute: after a repaired run it went on saying that the last one was incomplete."""
        self.bad["blog"] = "could not open file"
        self.fails()
        self.assertFalse(pctl.cached(self.ctx, "backup_status", 60, lambda: pctl.backup_status(self.ctx))["last_run"]["ok"])
        del self.bad["blog"]
        self.backup()
        self.assertTrue(pctl.cached(self.ctx, "backup_status", 60, lambda: pctl.backup_status(self.ctx))["last_run"]["ok"])

    def test_valkey_streams_its_dataset_and_writes_nothing_beside_the_engine(self):
        services.backup(pctl, self.ctx, "cache")
        self.assertEqual(self.valkey[-2:], ["--rdb", "-"])
        self.assertNotIn("/tmp", " ".join(self.valkey))
        self.assertNotIn("pw", self.valkey)                                              # the password: the environment

    def test_an_export_takes_the_same_databases_and_the_same_stream(self):
        self.databases["shop_before_20261211t2015z"] = False
        self.patch(export, "_files", lambda *a: ([], {}, []))
        self.patch(export, "estimate", lambda *a: 0)
        self.patch(services, "_databases_sql", lambda p, svc, dbs: " ".join(dbs))
        key = Path(self.ctx.p["age_identity"])
        key.parent.mkdir(parents=True)
        for f in (key, key.with_suffix(".recipient")):
            f.write_text("age1x")
        out = export.export(pctl, self.ctx, str(self.t / "out"))
        self.assertIn("shop_before_20261211t2015z", " ".join(out["skipped"]))
        self.assertEqual([x for x in self.did if x.startswith("dump")], ["dump cache", "dump shop", "dump blog"])
        self.assertEqual(self.valkey, services.rdb_stream("paas-svc-cache"))
        self.assertEqual(services.backup_manifests(self.ctx, "main"), [], "the next drill would look for it in the backups")


class Volumes(Server):
    def live(self, volumes, backup, app="shop", env="production", read_only=False):
        """A live release that mounts `volumes` and names `backup` in [backup]."""
        rid = "a" * 64
        (self.ctx.env_dir(app, env)).mkdir(parents=True, exist_ok=True)
        (self.ctx.env_dir(app, env) / "active.json").write_text(json.dumps({"release": rid}))
        s = {"meta": {"backup_volumes": backup}, "compose": {"volumes": {v: {} for v in volumes}, "services": {"web": {
            "volumes": [{"type": "volume", "source": v, "target": f"/{v}", "read_only": read_only} for v in volumes]}}}}
        self.patch(pctl, "stored_spec", lambda ctx, a, e, r: s if (a, e, r) == (app, env, rid) else None)

    def test_a_volume_added_to_backup_after_its_first_deploy_is_taken(self):
        self.vols = {"paas.shop.production.data": "true", "paas.shop.production.media": "false"}
        self.live(["data", "media"], ["data", "media"])
        self.assertEqual(backuprun.volumes(pctl, self.ctx), ["paas.shop.production.data", "paas.shop.production.media"])
        self.assertIn("/var/lib/docker/volumes/paas.shop.production.media/_data", backuprun.paths(pctl, self.ctx))
        self.assertEqual(pctl.backup_status(self.ctx)["protected_volumes"], 2)

    def test_a_volume_that_does_not_exist_yet_is_left_out(self):
        self.live(["data", "media"], ["data", "media"])
        self.assertEqual(backuprun.volumes(pctl, self.ctx), ["paas.shop.production.data"])

    def test_one_that_a_live_release_wants_kept_and_that_is_gone_makes_the_run_incomplete(self):
        """It was left out without a word, and the run was called whole: the last backup with its data fell out of the retention (R14-308)."""
        self.live(["data", "media"], ["data", "media", "a-name-no-part-of-it-has"])
        self.assertIn("volumes: 1 not on this server, and so not in this backup: paas.shop.production.media (shop/production)", str(self.fails()))
        rec = self.record()
        self.assertEqual((rec["status"], [f["part"] for f in rec["failed"]], rec["snapshot"]), ("partial", ["volumes"], SNAP))
        self.assertEqual(self.did, ["dump cache", "dump shop", "dump blog", "files"], "what is here is stored all the same")
        self.assertEqual(backuprun.not_backed_up(pctl, self.ctx), {}, "it is on the list")
        self.vols["paas.shop.production.media"] = "true"
        self.backup()
        self.assertTrue(self.record()["ok"])

    def test_the_data_of_a_stopped_service_is_missed_too(self):
        """Nothing else asks for it: a service that should run cannot be dumped without its data, and says so itself."""
        self.service({"name": "main", "kind": "postgres", "stopped": {"ts": "x"}})
        self.vols["paas-svc-main-data"] = "true"
        self.backup()
        del self.vols["paas-svc-main-data"]
        self.assertIn("paas-svc-main-data (a stopped service)", str(self.fails()))

    def test_a_volume_taken_off_the_list_stays_in_the_backups(self):
        self.live(["data"], [])
        self.assertEqual(backuprun.volumes(pctl, self.ctx), ["paas.shop.production.data"])

    def test_the_doctor_names_what_an_app_writes_and_no_backup_takes(self):
        self.vols = {"paas.shop.production.data": "false"}
        self.live(["data"], [])
        self.backup()
        f = self.said()["1 environment(s) write to volumes that no backup takes"]
        self.assertEqual((f["severity"], f["observations"][0]), ("low", "shop/production: data"))
        self.live(["data"], [], read_only=True)
        self.assertEqual(self.said(), {})


class Moving(unittest.TestCase):
    """What was written while the backup ran is known by name (DR-10)."""
    def through_a_map(self, sign=None):
        import mmap
        def kind(d) -> str:
            return subprocess.run(["stat", "-f", "-c", "%T", str(d)], capture_output=True, text=True).stdout.strip()
        # a disk, as volumes are on: tmpfs keeps no page clean, and an overlay shows a mapped write late
        disk = next((d for d in (Path.home(), ROOT) if kind(d) not in ("tmpfs", "overlayfs", "")), None)
        if disk is None:
            self.skipTest("needs a directory on a disk")
        with tempfile.TemporaryDirectory(dir=disk) as t, mock.patch.object(written, "sign", sign or written.sign):
            f = Path(t) / "queue.shm"
            f.write_bytes(b"0" * 32768)
            (Path(t) / "still").write_bytes(b"x")
            with open(f, "r+b") as h, mmap.mmap(h.fileno(), 0) as m:
                m[0:1] = b"1"                                              # the page is dirty before the backup starts
                signs = {}
                man = backuprun.file_manifest([t], signs=signs)
                self.assertEqual((len(man), backuprun.changed(signs)), (2, []))
                m[1:2] = b"2"
                self.assertEqual(backuprun.changed(signs), [str(f)])

    def test_a_file_written_through_a_memory_map_does_not_pass_for_unchanged(self):
        self.through_a_map()

    def test_nor_on_a_kernel_that_notes_times_by_its_tick(self):
        """Debian 12's (6.1), seen in the gate: two writes within one tick have one time. Newer kernels tell them apart, so
        the tick is put on here."""
        real, tick = written.sign, 10_000_000
        self.through_a_map(lambda st: (*real(st)[:2], st.st_mtime_ns // tick, st.st_ctime_ns // tick))

    def test_a_moment_that_files_are_on_one_side_of(self):
        clock = lambda: time.clock_gettime_ns(written.OF_FILES)            # what an older kernel gives a file as its time  # noqa: E731
        for _ in range(20):
            before, at, after = clock(), written.from_now(), clock()
            self.assertTrue(before < at <= after, (before, at, after))
        with mock.patch.object(written.time, "clock_gettime_ns", side_effect=[9_000, 9_000, 5_000]), mock.patch.object(written.time, "sleep") as slept:
            self.assertEqual((written.from_now(), slept.call_count), (5_000, 1), "the clock was set back meanwhile: it waits for no time that is far away")

    def test_only_a_file_written_just_now_is_waited_for(self):
        with tempfile.TemporaryDirectory() as t, mock.patch.object(written.time, "sleep") as slept:
            f = Path(t) / "f"
            f.write_bytes(b"x")
            st = f.stat()
            for age, waits in ((5_000_000, 1), (50_000_000, 0), (-3_600_000_000_000, 0)):        # the last: a clock that was set back
                slept.reset_mock()
                with mock.patch.object(written.time, "time_ns", lambda: max(st.st_mtime_ns, st.st_ctime_ns) + age):
                    backuprun.file_manifest([t], signs={})
                self.assertEqual(slept.call_count, waits, age)


class Pipe(unittest.TestCase):
    def test_a_source_that_failed_leaves_no_complete_copy(self):
        with tempfile.TemporaryDirectory() as t:
            stored = Path(t) / "stored"
            dst = ["sh", "-c", f'cat > {t}/part; touch {stored}']               # restic: a snapshot once its input ends
            with mock.patch.dict(sys.modules, {"pctl": pctl}):
                with self.assertRaisesRegex(services.ServiceError, "rc=3"):
                    services._pipe(["sh", "-c", "head -c 3000000 /dev/zero; echo broken >&2; exit 3"], dst)
                self.assertFalse(stored.exists())
                self.assertEqual(services._pipe(["sh", "-c", "printf abc"], dst)[1], 3)
            self.assertTrue(stored.exists())

    def test_one_that_ends_only_with_its_input_is_not_waited_for(self):
        """Restic, told to stop, still waits for its input to end: with that open, every dump that failed was reported a
        minute later as a restic that took too long, and why it failed was said nowhere."""
        dst = ["sh", "-c", "trap 'exit 130' TERM; cat >/dev/null; exit 0"]
        t0 = time.monotonic()
        with mock.patch.dict(sys.modules, {"pctl": pctl}), self.assertRaisesRegex(services.ServiceError, "rc=3: the table is damaged"):
            services._pipe(["sh", "-c", "head -c 3000000 /dev/zero; echo the table is damaged >&2; exit 3"], dst)
        self.assertLess(time.monotonic() - t0, 20)

    def test_a_source_that_gave_nothing_is_no_copy(self):
        """An exec whose output ended before it began: no bytes, and no error either."""
        with tempfile.TemporaryDirectory() as t, mock.patch.dict(sys.modules, {"pctl": pctl}):
            with self.assertRaisesRegex(services.ServiceError, "true ended without an error and gave nothing"):
                services._pipe(["true"], ["sh", "-c", f"trap 'exit 130' TERM; cat >/dev/null; touch {t}/stored"])
            self.assertEqual(os.listdir(t), [])

    def test_a_destination_that_died_says_why(self):
        with mock.patch.dict(sys.modules, {"pctl": pctl}), self.assertRaisesRegex(services.ServiceError, "no space"):
            services._pipe(["sh", "-c", "head -c 9000000 /dev/zero"], ["sh", "-c", "echo no space >&2; exit 1"])

    def test_the_cause_is_named_not_what_was_printed_after_it(self):
        """Seen on a real engine with a damaged table: the message ended in the query's details and in restic saying
        that it was stopped; which file could not be read was cut off."""
        say = "pg_dump: error: query failed: ERROR:  could not open file \"base/5/16437\": No such file or directory"
        src = ["sh", "-c", f"echo '{say}' >&2; for i in $(seq 40); do echo 'pg_dump: detail: Query was: LOCK' >&2; done; exit 1"]
        with mock.patch.dict(sys.modules, {"pctl": pctl}), self.assertRaises(services.ServiceError) as cm:
            services._pipe(src, ["sh", "-c", "cat >/dev/null; sleep 5"])
        self.assertIn('could not open file "base/5/16437"', str(cm.exception))
        self.assertNotIn("Query was", str(cm.exception))
        self.assertEqual(services._cause(b"one\ntwo\r\nthree\nfour\n"), "two | three | four")


class Proof(unittest.TestCase):
    """The proof (the content fingerprint) holds the snapshot that pg_dump reads. When the proof failed quickly, its
    transaction ended before pg_dump had taken the snapshot over, and the database was not dumped at all."""

    def back(self, pipe):
        class Reader:
            def at_once(self, settings): return "00000004-00000008-1"

            def q(self, sql, **kw):
                raise services.ServiceError("ERROR:  invalid byte sequence")
        with mock.patch.object(services.pgrights, "reading", lambda *a: contextlib.nullcontext(Reader())), mock.patch.object(services, "_pipe", pipe), \
                mock.patch.object(services, "table_counts", lambda *a: {"public.t": 3}):
            return services._backup_pg_db(pctl, None, {"container": "c"}, "main", "shop", {})

    def test_a_proof_that_failed_does_not_cost_the_dump(self):
        ran = []

        def pipe(src, dst, dst_env=None):
            ran.append(src)
            if any(a.startswith("--snapshot=") for a in src):
                raise services.ServiceError("the source process with PID 57 is not running anymore")
            return "d" * 64, 12, json.dumps({"message_type": "summary", "snapshot_id": SNAP}).encode()
        got = self.back(pipe)
        self.assertEqual((len(ran), got["snapshot"], got["consistent"], got["tables"]), (2, SNAP, False, {"public.t": 3}))
        self.assertIn("invalid byte sequence", got["fingerprint_error"])

    def test_a_database_that_cannot_be_read_says_why(self):
        def pipe(src, dst, dst_env=None):
            raise services.ServiceError("not running anymore" if any(a.startswith("--snapshot=") for a in src)
                                        else "could not open file")
        with self.assertRaisesRegex(services.ServiceError, "could not open file"):
            self.back(pipe)


class Levels(unittest.TestCase):
    def test_a_failed_run_before_026_still_reads_as_failed(self):
        r = backuplevels.assess({"last_run": {"ts": "2026-12-18T19:00:00Z", "ok": False}}, {}, None)
        self.assertEqual(r["label"], "No usable backup")


if __name__ == "__main__":
    unittest.main()
