"""The files of an app that goes on writing: copied for a seed or a rehearsal (pctl/livecopy.py), into an export
(pctl/export.py) and to a warm standby (pctl/standby.py, pctl/standbysqlite.py).

Up to 0.26 only the nightly backup asked SQLite for a copy of its files, and only in volumes. Everywhere else they were copied
like a photo: of fifteen copies rsync made for the standby of a database written fifty times a second fourteen were
damaged. Valkey's list of its files has the same trouble: one copy in twenty, taken while they were rewritten, named a
file that was not in it, and Valkey did not start on it."""
import io
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import pctl  # noqa: E402
import export  # noqa: E402
import livecopy  # noqa: E402
import openrepo  # noqa: E402
import sqlitecopy  # noqa: E402
import standby as sb  # noqa: E402
import standbysqlite  # noqa: E402
import succession  # noqa: E402
from test_sqlitecopy import may_jail  # noqa: E402

DATA = "volumes/paas.shop.production.data"


def done(out="", rc=0, err=""):
    return types.SimpleNamespace(returncode=rc, stdout=out, stderr=err)


def rows(f: Path) -> int | str:
    """How many are in it; or what is wrong with it."""
    con = sqlite3.connect(f)
    try:
        ok = con.execute("PRAGMA integrity_check").fetchone()[0]
        return con.execute("SELECT count(*) FROM t").fetchone()[0] if ok == "ok" else ok
    except sqlite3.DatabaseError as e:
        return str(e)
    finally:
        con.close()


@unittest.skipUnless(may_jail(), "root that may not make namespaces (a container without CAP_SYS_ADMIN)")
class Live(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.t = Path(t.name)
        self.vol = self.t / "vol"
        (self.vol / "up").mkdir(parents=True)
        (self.t / "cwd").mkdir()
        (self.vol / "up/photo").write_bytes(b"photo")
        self.db("app.db", 400)
        self.db("up/still.db", 3)
        full = mock.patch.object(sqlitecopy, "KEEP", 0)              # how full the disk is that the tests run on
        full.start()
        self.addCleanup(full.stop)
        self.p = types.SimpleNamespace(**{n: getattr(pctl, n) for n in (
            "PctlError", "redact", "tail_text", "fmt_bytes", "write_atomic", "read_json", "iso", "log")}, run=self.run_, VERSION="0")
        self.meanwhile, self.ran = (lambda dst: None), []

    def db(self, name: str, n: int) -> Path:
        f = self.vol / name
        con = sqlite3.connect(f)
        con.execute("CREATE TABLE IF NOT EXISTS t(id INTEGER PRIMARY KEY, pad TEXT)")
        con.executemany("INSERT INTO t(pad) VALUES(?)", [("x" * 300,)] * n)
        con.commit()
        con.close()
        return f

    def run_(self, argv, check=True, timeout=None, env=None):
        self.ran.append(argv)
        r = subprocess.run(argv, capture_output=True, text=True, env=env, cwd=self.t / "cwd")     # an empty one: what copies also deletes
        self.assertEqual(os.listdir(self.t / "cwd"), [], argv)
        if argv[0] in ("cp", "rsync") and argv[-2] in (f"{self.vol}/", f"{self.vol}/."):
            self.meanwhile(Path(argv[-1]))
        if check and r.returncode:
            raise pctl.PctlError(r.stderr)
        return r

    def writes(self, name="app.db"):
        """The app writes while the files are copied: what arrived is neither the database before nor the one after."""
        def write(dst: Path):
            torn = dst / name
            b, was = torn.read_bytes(), torn.stat()
            torn.write_bytes(b[:4096] + os.urandom(4096 * 3) + b[4096 * 4:])
            os.utime(torn, ns=(was.st_atime_ns, was.st_mtime_ns))             # what copied it gave it that time: with one of now it may have the source's own
            Path(f"{torn}-journal").write_bytes(b"half a journal")
            self.db(name, 1)
        self.meanwhile = write


class OnThisServer(Live):
    def setUp(self):
        super().setUp()
        self.dst = self.t / "dst"
        self.dst.mkdir()

    def test_a_database_that_is_written_meanwhile_arrives_whole(self):
        self.writes()
        livecopy.tree(self.p, str(self.vol), str(self.dst))
        self.assertEqual(sorted(str(x.relative_to(self.dst)) for x in self.dst.rglob("*")), ["app.db", "up", "up/photo", "up/still.db"])
        self.assertEqual((rows(self.dst / "app.db"), rows(self.dst / "up/still.db")), (401, 3))

    def test_one_that_cannot_be_copied_ends_it_only_when_it_was_written(self):
        """A file that is damaged at its source, and lies still, is no reason to refuse a new environment for ever."""
        with mock.patch.object(sqlitecopy, "_child", side_effect=ValueError("database is locked")):
            livecopy.tree(self.p, str(self.vol), str(self.dst))
            self.writes()
            with self.assertRaisesRegex(pctl.PctlError, "app.db was written while it was copied, and SQLite could not copy it: database is locked"):
                livecopy.tree(self.p, str(self.vol), str(self.dst))
        self.assertEqual([x.name for x in self.dst.iterdir() if x.name.startswith(".paas")], [])

    def test_a_file_the_app_removed_meanwhile_is_no_failure(self):
        gone = "cp: cannot stat '/v/./tmp-1': No such file or directory\ncp: cannot open '/v/tmp 2' for reading: No such file or directory\n"
        again = "cp: skipping file '/v/settings.json', as it was replaced while being copied\n"
        for answers, tries in (([gone], 1), ([again + gone, ""], 2), ([again, again, gone], 3)):
            asked = iter(answers)
            self.p.run = lambda argv, **kw: (self.ran.append(argv), done(rc=1 if (e := next(asked)) else 0, err=e))[1]
            self.ran.clear()
            livecopy.tree(self.p, str(self.vol), str(self.dst))
            self.assertEqual(len(self.ran), tries, answers)

    def test_anything_else_is_one(self):
        for err, tries in (("cp: error writing '/d/x': No space left on device\n", 1), ("", 1),
                           ("cp: cannot create regular file '/d/x': No such file or directory\n", 1),
                           ("cp: skipping file '/v/x', as it was replaced while being copied\n", 3)):
            self.ran.clear()
            self.p.run = lambda argv, err=err, **kw: (self.ran.append(argv), done(rc=1, err=err))[1]
            with self.assertRaisesRegex(pctl.PctlError, "could not be copied: ."):
                livecopy.tree(self.p, str(self.vol), str(self.dst))
            self.assertEqual(len(self.ran), tries, err)


class IntoATar(Live):
    def tar(self) -> dict[str, tarfile.TarInfo]:
        self.odd = export._live_tar(self.p, str(self.vol), self.t / "v.tar")
        (self.t / "x").mkdir(exist_ok=True)
        with tarfile.open(self.t / "v.tar") as t:
            t.extractall(self.t / "x", **({"filter": "fully_trusted"} if hasattr(tarfile, "fully_trusted_filter") else {}))   # Debian 12 has 3.11.2
            return {m.name: m for m in t.getmembers()}

    def test_everything_as_it_was_and_a_database_as_sqlite_copies_it(self):
        os.symlink("/etc/passwd", self.vol / "link")
        os.link(self.vol / "up/photo", self.vol / "up/same")
        os.mkfifo(self.vol / "pipe", 0o640)
        os.chmod(self.vol / "up", 0o2750)
        os.utime(self.vol / "up/photo", (1_700_000_000.5, 1_700_000_000.5))
        con = sqlite3.connect(self.vol / "wal.db")
        self.addCleanup(con.close)
        con.execute("PRAGMA journal_mode=WAL")
        con.execute("PRAGMA wal_autocheckpoint=0")
        with con:
            con.execute("CREATE TABLE t(id INTEGER PRIMARY KEY)")
            con.execute("INSERT INTO t VALUES(7)")
        got = self.tar()
        self.assertEqual(self.odd, [])
        self.assertEqual(sorted(got), [".", "./app.db", "./link", "./pipe", "./up", "./up/photo", "./up/same", "./up/still.db", "./wal.db"])
        self.assertEqual((got["./link"].linkname, got["./link"].issym(), got["./pipe"].isfifo()), ("/etc/passwd", True, True))
        self.assertEqual((oct(got["./up"].mode), got["./up/photo"].mtime), ("0o2750", 1_700_000_000.5))
        self.assertEqual({got["./up/photo"].islnk(), got["./up/same"].islnk()}, {True, False}, "two names of one file")
        self.assertEqual((self.t / "x/up/same").read_bytes(), b"photo")
        self.assertEqual((rows(self.t / "x/wal.db"), rows(self.t / "x/app.db")), (1, 400))
        self.assertFalse((self.t / ".sqlite").exists())

    def test_what_the_app_does_meanwhile_breaks_no_tar(self):
        """A file that is removed, one that becomes shorter and one that becomes a link while the volume is read. The first ended the
        whole export with an error; the last was read through, as root, wherever it led."""
        (self.vol / "log").write_bytes(b"l" * 200_000)
        (self.vol / "secret").write_bytes(b"mine")
        (self.vol / "tmp").write_bytes(b"t")
        outside = self.t / "shadow"
        outside.write_text("root only")
        real = openrepo._member

        def member(tar, at, n, *a):
            if n == "app.db":                                      # the first of them, once the names are read
                (self.vol / "tmp").unlink()
            if n == "log":
                size = openrepo._entry

                def shorter(*x):
                    ti = size(*x)
                    os.truncate(self.vol / "log", 100_000)
                    return ti
                with mock.patch.object(openrepo, "_entry", shorter):
                    return real(tar, at, n, *a)
            if n == "secret":
                look = os.stat

                def swapped(path, **kw):
                    st = look(path, **kw)
                    if path == "secret":
                        (self.vol / "secret").unlink()
                        (self.vol / "secret").symlink_to(outside)
                    return st
                with mock.patch.object(openrepo.os, "stat", swapped):
                    return real(tar, at, n, *a)
            return real(tar, at, n, *a)
        with mock.patch.object(openrepo, "_member", member):
            got = self.tar()
        self.assertEqual(sorted(got), [".", "./app.db", "./log", "./up", "./up/photo", "./up/still.db"])
        self.assertEqual((self.t / "x/log").read_bytes(), b"l" * 100_000 + bytes(100_000))
        self.assertEqual([x.split(":")[0] for x in self.odd], ["log", "secret"])
        self.assertIn("became shorter", self.odd[0])

    def test_a_database_without_a_whole_copy_is_named_when_it_was_written(self):
        real = openrepo._member

        def member(tar, at, n, *a):
            if n == "app.db":
                self.db("app.db", 1)
            return real(tar, at, n, *a)
        with mock.patch.object(sqlitecopy, "_child", side_effect=ValueError("database is locked")), mock.patch.object(openrepo, "_member", member):
            self.tar()
        self.assertEqual(self.odd, ["app.db: written while it was read, and SQLite could not copy it: database is locked"])

    def test_more_bytes_than_its_entry_says_are_not_written(self):
        f = openrepo.Sized(io.BytesIO(b"abcdef"), 4)
        self.assertEqual((f.read(3), f.read(3), f.read(3), f.short), (b"abc", b"d", b"", False))


@unittest.skipUnless(shutil.which("rsync"), "needs rsync")
class ToTheStandby(Live):
    def setUp(self):
        super().setUp()
        self.ctx = types.SimpleNamespace(state=self.t / "state", p={"ledger_dir": str(self.t / "ledger")}, event=lambda *a, **k: None)
        self.ctx.state.mkdir()
        self.inc, self.now = self.t / "in", 1000.0
        self.streams = [{"name": DATA, "src": str(self.vol), "every": 900, "delete": True, "app": True}]
        for obj, name, new in ((sb, "load_conf", lambda c: {"local_dir": str(self.inc)}), (sb, "streams", lambda p, c: self.streams),
                               (succession, "remap", lambda c: None)):
            m = mock.patch.object(obj, name, new)
            m.start()
            self.addCleanup(m.stop)

    def ship(self) -> dict:
        self.now += 900
        st: dict = {}
        with mock.patch.object(sb, "beat", lambda p, ctx, s, *a, **k: (st.update(s), {"heartbeat": True})[1]):
            self.got = sb.ship(self.p, self.ctx, now=self.now)
        (self.ctx.state / "standby").mkdir(exist_ok=True)
        (self.ctx.state / "standby/ship.json").write_text(json.dumps(st))
        return st[DATA]

    def takeover(self) -> tuple[dict, Path]:
        dst = self.t / "taken"
        shutil.rmtree(dst, ignore_errors=True)
        shutil.copytree(self.inc / DATA, dst, symlinks=True)
        return standbysqlite.into(self.inc, DATA, str(dst)), dst

    def test_a_database_that_is_written_while_it_is_copied_is_whole_after_a_takeover(self):
        self.writes()
        st = self.ship()
        self.assertEqual((st["ok"], list(st["sqlite"].values())), (True, ["app.db"]))
        self.assertNotEqual(rows(self.inc / DATA / "app.db"), 401, "what rsync brought is not that database")
        got, dst = self.takeover()
        self.assertEqual((got, rows(dst / "app.db"), rows(dst / "up/still.db")), ({"taken": 1, "as_read": {}}, 401, 3))
        self.assertFalse((dst / "app.db-journal").exists())
        self.assertFalse((self.t / "ledger" / sqlitecopy.SHIPPING).exists(), "no copy of an app's data stays behind")

    def test_a_copy_older_than_the_files_does_not_take_their_place(self):
        self.writes()
        self.ship()
        self.meanwhile = lambda dst: None
        st = self.ship()
        self.assertNotIn("sqlite", st)
        self.assertEqual([x.name for x in (self.inc / "sqlite" / DATA).iterdir()], ["files.json"])
        got, dst = self.takeover()
        self.assertEqual((got["taken"], rows(dst / "app.db")), (0, 401))
        self.ran.clear()
        self.ship()
        self.assertEqual(len([a for a in self.ran if a[0] == "rsync"]), 1, "nothing to say about databases: no second connection")

    def test_the_older_whole_one_stays_when_there_is_no_new_one(self):
        self.writes()
        self.ship()
        with mock.patch.object(sqlitecopy, "_child", side_effect=ValueError("database is locked")):
            st = self.ship()
        self.assertEqual((self.got["failed"], list(st["sqlite"].values())), ([DATA], ["app.db"]))
        self.assertIn("app.db was written while it was copied, and SQLite could not copy it: database is locked", st["error"])
        got, dst = self.takeover()
        self.assertEqual((got["taken"], rows(dst / "app.db")), (1, 401), "a quarter of an hour old, and whole")
        self.assertEqual(self.ship()["ok"], True)
        self.assertEqual(rows(self.takeover()[1] / "app.db"), 403)

    def test_a_takeover_puts_each_whole_copy_in_its_place(self):
        """In a volume and in a directory an app was given, before the owners move: a copy takes the plain file's."""
        given = self.t / "srv-media"
        name = sb.standbycare.dir_stream(str(given))
        self.streams.append({"name": name, "src": str(self.vol), "every": 900, "delete": True, "app": True})
        mp, moved = self.t / "docker/_data", []
        mp.mkdir(parents=True)
        t = sb._Promotion.__new__(sb._Promotion)
        t.p, t.incoming, t.j, t.there = self.p, self.inc, {}, {}
        self.writes()
        self.ship()
        real = self.p.run
        self.p.run = lambda argv, **kw: done(json.dumps([{"Mountpoint": str(mp)}])) if argv[0] == "docker" else real(argv, **kw)

        def put():
            with mock.patch.object(sb, "unmunge_links"), mock.patch.object(succession, "renumber", lambda root, *a: moved.append((root, rows(Path(root) / "app.db")))):
                t.restore_volume(self.inc / DATA, (1, 2))
                t.restore_dir(self.inc / name, str(given), (1, 2))
        put()
        self.assertEqual(moved, [(str(mp), 401), (str(given), 402)], "each copy had the app write once more")
        self.assertEqual((t.j["sqlite"], t.as_read()), ({DATA: {"taken": 1, "as_read": {}}, name: {"taken": 1, "as_read": {}}}, []))
        for f in (self.inc / "sqlite").rglob("db"):
            f.unlink()
        put()
        self.assertEqual([x for x, _why in t.as_read()], [f"{name}/app.db", f"{DATA}/app.db"])

    def test_what_did_not_arrive_is_said(self):
        self.writes()
        self.ship()
        folder = next(x for x in (self.inc / "sqlite" / DATA).iterdir() if x.is_dir())
        (folder / "db").unlink()
        got, _ = self.takeover()
        self.assertEqual(got, {"taken": 0, "as_read": {"app.db": "the consistent copy of app.db is missing"}})
        (self.inc / "sqlite" / DATA / "files.json").write_text("[")
        self.assertIn("cannot be read", self.takeover()[0]["as_read"]["*"])
        shutil.rmtree(self.inc / "sqlite")
        self.assertEqual(self.takeover()[0], {"taken": 0, "as_read": {}}, "a primary before 0.27")

    def test_the_list_leads_nowhere_else(self):
        """Whoever holds the primary's key writes it: no name in it reaches out of the volume or of its own folder."""
        self.writes()
        self.ship()
        f = self.inc / "sqlite" / DATA / "files.json"
        (folder, _), = json.loads(f.read_text()).items()
        victim = self.t / "victim"
        victim.write_text("mine")
        f.write_text(json.dumps({folder: "../victim", "../../state": "x", folder[::-1]: 7}))
        got, _ = self.takeover()
        self.assertEqual((got["taken"], list(got["as_read"]), victim.read_text()), (0, ["../victim"], "mine"))

    def test_a_volume_that_did_not_arrive_keeps_what_belongs_to_the_one_before(self):
        self.writes()
        self.ship()
        real, self.p.run = self.p.run, lambda argv, **kw: done(rc=12, err="connection reset")
        st = self.ship()
        self.assertEqual((st["ok"], list(st["sqlite"].values())), (False, ["app.db"]))
        self.p.run = real
        self.assertEqual(rows(self.takeover()[1] / "app.db"), 401)

    def valkey(self) -> Path:
        """A store as Valkey 8 keeps it, and what the end of a rewrite does to its files."""
        self.log = self.vol / "appendonlydir"
        self.log.mkdir()
        (self.vol / "users.acl").write_text("user default off")
        (self.vol / "app.db").unlink()
        (self.vol / "temp-71.rdb").write_text("half")
        self.streams = [{"name": DATA, "src": str(self.vol), "every": 900, "delete": True, "store": True}]
        self.n = 0
        self.rewritten()
        return self.inc / DATA / "appendonlydir"

    def rewritten(self, dst=None):
        """The new files, then the list by a rename with the old ones as history, then the old ones go."""
        was, self.n = self.n, self.n + 1
        for kind in ("base.rdb", "incr.aof"):
            (self.log / f"appendonly.aof.{self.n}.{kind}").write_text(f"{kind} {self.n}")
        new = self.log / "temp-appendonly.aof.manifest"
        new.write_text("".join(f"file appendonly.aof.{n}.{kind} seq {n} type {t}\n" for n, kind, t in (
            (self.n, "base.rdb", "b"), (was, "base.rdb", "h"), (was, "incr.aof", "h"), (self.n, "incr.aof", "i")) if n))
        new.rename(self.log / "appendonly.aof.manifest")
        for kind in ("base.rdb", "incr.aof"):
            (self.log / f"appendonly.aof.{was}.{kind}").unlink(missing_ok=True)

    def counted(self, there: Path) -> list[str]:
        """The files the list of a copy says that Valkey starts with; each has to be there."""
        rows = [ln.split() for ln in (there / "appendonly.aof.manifest").read_text().splitlines()]
        self.assertEqual([r[1] for r in rows if r[5] != "h" and not (there / r[1]).is_file()], [])
        return [r[1] for r in rows if r[5] != "h"]

    def test_a_store_that_is_rewritten_while_it_is_copied_starts_after_a_takeover(self):
        there, real = self.valkey(), self.p.run
        os.chmod(self.log, 0o750)

        def run(argv, **kw):
            self.rewritten()                             # rsync has begun, and has read nothing yet
            return real(argv, **kw)
        self.p.run = run
        for n in (1, 2, 3):
            self.assertTrue(self.ship()["ok"])
            self.assertEqual(self.counted(there), [f"appendonly.aof.{n}.base.rdb", f"appendonly.aof.{n}.incr.aof"], "as it was when the copy began")
            self.assertEqual((there / f"appendonly.aof.{n}.base.rdb").read_text(), f"base.rdb {n}")
        self.assertEqual(len([a for a in self.ran if a[0] == "rsync"]), 3, "once is enough")
        self.assertEqual(sorted(x.name for x in there.parent.iterdir()), ["appendonlydir", "users.acl"])
        self.assertEqual((there.stat().st_mode & 0o7777, there.parent.stat().st_mode), (0o750, self.vol.stat().st_mode))
        self.assertEqual([x.name for x in self.t.iterdir() if x.name.startswith(".")], [], "the second names are gone")
        self.assertEqual((self.log / "appendonly.aof.4.base.rdb").stat().st_nlink, 1)

    def test_a_rewrite_that_ends_while_the_files_get_their_second_name(self):
        there, real, left = self.valkey(), os.link, [3]

        def link(name, *a, **kw):
            if left[0] and name.endswith("manifest"):
                left[0] -= 1
                self.rewritten()
            return real(name, *a, **kw)
        with mock.patch.object(os, "link", link):
            self.assertTrue(self.ship()["ok"])
            self.assertEqual(self.counted(there), ["appendonly.aof.4.base.rdb", "appendonly.aof.4.incr.aof"])
            left[0] = 99
            self.assertEqual(self.ship()["error"], "OSError: Valkey rewrote its log each time its files were looked at")
        self.assertEqual(self.counted(there), ["appendonly.aof.4.base.rdb", "appendonly.aof.4.incr.aof"], "the last whole one stays")

    def test_what_is_left_of_a_copy_that_was_cut_off_does_not_count(self):
        there = self.valkey()
        old = self.t / livecopy.BESIDE / "store/appendonlydir"
        old.mkdir(parents=True)
        (old / "appendonly.aof.0.base.rdb").write_text("old")
        self.assertTrue(self.ship()["ok"])
        self.assertFalse((there / "appendonly.aof.0.base.rdb").exists() or (self.t / livecopy.BESIDE).exists())

    def test_a_store_without_a_log_and_one_whose_log_is_a_link(self):
        """Valkey's own user can put a link there: what it points at does not travel."""
        there = self.valkey()
        shutil.rmtree(self.log)
        self.assertTrue(self.ship()["ok"])
        self.assertEqual([x.name for x in there.parent.iterdir()], ["users.acl"])
        (self.t / "root-only").mkdir()
        (self.t / "root-only/key").write_text("secret")
        self.log.symlink_to(self.t / "root-only")
        self.assertIn("NotADirectoryError", self.ship()["error"])
        (self.vol / "dump.rdb").symlink_to(self.t / "root-only/key")
        self.log.unlink()
        self.assertTrue(self.ship()["ok"])
        self.assertEqual([x.name for x in there.parent.iterdir()], ["users.acl"])

    def test_a_file_that_is_swapped_for_a_link_just_before_it_gets_its_second_name(self):
        there, real = self.valkey(), os.link
        (self.t / "root-only").write_text("secret")

        def link(name, *a, **kw):
            if name == "users.acl":
                (self.vol / name).unlink()
                (self.vol / name).symlink_to(self.t / "root-only")
            return real(name, *a, **kw)
        with mock.patch.object(os, "link", link):
            self.assertTrue(self.ship()["ok"])
        self.assertEqual([x.name for x in there.parent.iterdir()], ["appendonlydir"])

    def test_a_folder_on_this_machine_is_the_one_that_was_named(self):
        """rsync 3.2.8 of Ubuntu 24.04, given an option for "the other end" of a copy that stays here, wrote to a folder of
        another name, or into the one it was started in, and emptied that first."""
        s = {"name": "x", "src": "/a", "delete": True}
        self.assertFalse([a for a in sb.rsync_argv(s, "/in", None) if a.startswith(("-M", "--remote-option"))])
        self.assertIn("-M--modify-window=-1", sb.rsync_argv(s, "root@h:", ["ssh"]))


class WhatIsAnApps(unittest.TestCase):
    def test_which_streams_are_copied_with_care(self):
        import backuprun
        import services
        import standalone
        p = types.SimpleNamespace(run=lambda argv, **kw: done(json.dumps([{"Mountpoint": "/m", "Labels": {}}])), all_active=lambda c: [],
                                  host_dir_paths=lambda c: ["/srv/media"])
        with tempfile.TemporaryDirectory() as t, mock.patch.object(standalone, "registry_name", lambda p: standalone.REGISTRY_NAMES[0]), \
                mock.patch.object(standalone, "STATE_REPO", Path(t) / "no"), mock.patch.object(backuprun, "volumes", lambda p, c: ["paas.shop.production.data"]), \
                mock.patch.object(services, "all_services", lambda c: [{"name": "cache", "kind": "valkey", "volume": "paas-svc-cache"}]):
            got = {x["name"]: x for x in sb.streams(p, types.SimpleNamespace(state=Path(t), p={"ledger_dir": t, "age_identity": f"{t}/etc/keys/k"}))}
        self.assertEqual({n for n, x in got.items() if x.get("app")}, {DATA, "hostdirs/%2Fsrv%2Fmedia"})
        self.assertEqual({n for n, x in got.items() if x.get("store")}, {"volumes/paas-svc-cache"})


if __name__ == "__main__":
    unittest.main()
