"""Consistent copies of SQLite files in a backup (pctl/sqlitecopy.py).

Until 0.25 a backup read an app's SQLite file while the app wrote it: the database, its write-ahead log and its index
were taken at three different moments, and the copy was damaged or missed committed rows (DR-10)."""
import contextlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import asroot  # noqa: E402
import pctl  # noqa: E402
import livecopy  # noqa: E402
import sqlitecopy  # noqa: E402

KEPT = sqlitecopy.KEEP

# in every commit a + b is nothing, in every row; a copy taken between two of its pages would show another sum
WRITER = """
import sqlite3, sys
con = sqlite3.connect(sys.argv[1], timeout=30)
n = 0
while True:
    with con:
        con.execute("INSERT INTO t(a, b, pad) VALUES(?, ?, ?)", (n, -n, "y" * 300))
        con.execute("UPDATE t SET a = a + 1 WHERE id = ?", (n % 50 + 1,))
        con.execute("UPDATE t SET b = b - 1 WHERE id = ?", (n % 50 + 1,))
    n += 1
    if n == 20:
        print("writing", flush=True)
"""


def may_jail() -> bool:
    """Root of a container without CAP_SYS_ADMIN cannot make the namespaces the SQLite library is put into."""
    return os.geteuid() != 0 or subprocess.run(["unshare", "--mount", "--net", "--ipc", "true"], capture_output=True).returncode == 0


@unittest.skipUnless(may_jail(), "root that may not make namespaces (a container without CAP_SYS_ADMIN)")
class Copies(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.vol, self.stage = Path(t.name) / "vol", Path(t.name) / "stage"
        self.vol.mkdir()
        full = mock.patch.object(sqlitecopy, "KEEP", 0)              # how full the disk is that the tests run on
        full.start()
        self.addCleanup(full.stop)

    def db(self, name="app.db", mode="WAL", rows=50) -> Path:
        f = self.vol / name
        f.parent.mkdir(parents=True, exist_ok=True)
        con = sqlite3.connect(f)
        con.execute(f"PRAGMA journal_mode={mode}")
        con.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, a INT, b INT, pad TEXT)")
        con.executemany("INSERT INTO t(a, b, pad) VALUES(?, ?, ?)", [(i, -i, "x" * 200) for i in range(rows)])
        con.commit()
        con.close()
        return f

    def copy(self) -> dict:
        return livecopy.copy_all(pctl, [str(self.vol)], self.stage)

    def test_a_file_that_is_written_all_the_time_is_copied_whole(self):
        for mode in ("WAL", "DELETE"):
            f = self.db(f"{mode}.db", mode)
            # a process of its own, as an app is: POSIX locks go when any descriptor of the same process is closed
            w = subprocess.Popen([sys.executable, "-c", WRITER, str(f)], stdout=subprocess.PIPE, text=True)
            try:
                self.assertEqual(w.stdout.readline(), "writing\n")
                got = self.copy()
                self.assertIsNone(w.poll(), "the app that writes is not disturbed")
            finally:
                w.kill()
                w.communicate()
            self.assertEqual([x for x in got["failed"] if x["path"] == str(f)], [])
            mine = next(c for c in got["copies"] if c["path"] == str(f))
            self.assertEqual(sqlitecopy.check(Path(mine["copy"])), [], mode)
            con = sqlite3.connect(mine["copy"])
            self.addCleanup(con.close)
            self.assertEqual(con.execute("SELECT count(*) FROM t WHERE a + b != 0").fetchone(), (0,), mode)
            self.assertGreaterEqual(con.execute("SELECT count(*) FROM t").fetchone()[0], 50)

    def test_committed_rows_that_are_only_in_the_write_ahead_log_are_in_the_copy(self):
        f = self.db()
        con = sqlite3.connect(f)
        self.addCleanup(con.close)
        con.execute("PRAGMA wal_autocheckpoint=0")
        with con:
            con.execute("INSERT INTO t(a, b) VALUES(7777, -7777)")
        self.assertTrue(Path(f"{f}-wal").stat().st_size)
        got = self.copy()["copies"][0]
        c2 = sqlite3.connect(got["copy"])
        self.addCleanup(c2.close)
        self.assertEqual(c2.execute("SELECT count(*) FROM t WHERE a = 7777").fetchone(), (1,))

    def test_one_that_was_in_the_middle_of_a_transaction_is_brought_to_its_end(self):
        """The files of one moment (standstill.py): a journal beside a half-written database, as after a power cut. Who only reads cannot roll it back."""
        app = self.vol / "app"
        app.mkdir()
        con = sqlite3.connect(app / "a.db", isolation_level=None)
        self.addCleanup(con.close)
        con.execute("PRAGMA cache_size=1")
        con.execute("CREATE TABLE t(x)")
        con.executemany("INSERT INTO t VALUES(?)", [("was" * 500,)] * 50)
        con.execute("BEGIN IMMEDIATE")
        con.execute("UPDATE t SET x = 'half'")                              # more pages than the cache holds: some are in the file already
        still = self.vol / "still"
        shutil.copytree(app, still)
        con.execute("ROLLBACK")
        self.assertGreater((still / "a.db-journal").stat().st_size, 512)
        for p in (still, *still.iterdir()):
            if not os.geteuid():
                os.chown(p, 12345, 12345)
        res = livecopy.copy_all(pctl, [str(still)], self.stage)
        self.assertEqual((res["copies"], len(res["failed"])), ([], 1))
        res = livecopy.copy_all(pctl, [str(still)], self.stage, still=True)
        self.assertEqual(res["failed"], [])
        with contextlib.closing(sqlite3.connect(res["copies"][0]["copy"])) as got:
            self.assertEqual(got.execute("SELECT count(*), min(x), max(x) FROM t").fetchone(), (50, "was" * 500, "was" * 500))

    def test_found_by_what_they_are_and_never_through_a_link(self):
        self.db("a/deep.bin")
        (self.vol / "notes.db").write_text("no database, whatever its name says" * 40)
        outside = self.vol.parent / "outside.db"
        os.rename(self.db("moved.db"), outside)
        (self.vol / "link.db").symlink_to(outside)
        os.mkfifo(self.vol / "pipe.db")                         # opening it must not wait for a writer
        self.assertEqual([r for _b, r, _s in livecopy.find([str(self.vol)])], ["a/deep.bin"])

    def test_a_damaged_file_is_said_and_the_others_are_copied(self):
        self.db("good.db")
        bad = self.db("bad.db", mode="DELETE", rows=400)
        raw = bytearray(bad.read_bytes())
        raw[4096:4096 * 6] = os.urandom(4096 * 5)
        bad.write_bytes(raw)
        got = self.copy()
        copies = {Path(c["path"]).name: c for c in got["copies"]}
        self.assertIn("good.db", copies)
        self.assertTrue([1 for f in got["failed"] if f["path"] == str(bad)] or sqlitecopy.check(Path(copies["bad.db"]["copy"])))

    def test_no_copy_when_it_would_fill_the_disk(self):
        self.db()
        full = mock.Mock(f_bavail=10, f_frsize=4096, f_blocks=10_000_000)
        with mock.patch.object(sqlitecopy.os, "statvfs", return_value=full), mock.patch.object(sqlitecopy, "KEEP", KEPT):
            got = self.copy()
        self.assertEqual(got["copies"], [])
        self.assertIn("no room", got["failed"][0]["error"])

    def test_a_large_disk_that_is_nearly_full_has_room_for_a_small_copy(self):
        """A twentieth of any disk had to stay free: on 1 TB a backup failed with 45 GB free, for a file of 60 MB (R14-297)."""
        self.db()
        gb = 1 << 18                                                 # blocks of 4 KB
        for free, total, there in ((45 * gb, 1000 * gb, 1), (gb, 1000 * gb, 0), (gb // 2, 8 * gb, 1), (gb // 4, 8 * gb, 0)):
            fs = mock.Mock(f_bavail=free, f_frsize=4096, f_blocks=total)
            with self.subTest(free=free, total=total), mock.patch.object(sqlitecopy.os, "statvfs", return_value=fs), \
                    mock.patch.object(sqlitecopy, "KEEP", KEPT):
                self.assertEqual(len(self.copy()["copies"]), there)

    def test_the_copy_goes_back_with_the_files_own_owner_and_mode(self):
        f = self.db()
        f.chmod(0o640)
        if os.geteuid() == 0:
            os.chown(f, 12345, 23456)
            os.chown(self.vol, 12345, 23456)
        want = os.lstat(f)
        copy = Path(self.copy()["copies"][0]["copy"])
        f.write_bytes(b"torn" * 1000)
        for x in ("-wal", "-shm"):
            Path(f"{f}{x}").write_bytes(b"of the torn file")
        sqlitecopy.put_back(copy, self.vol, "app.db")
        st = os.lstat(f)
        self.assertEqual((st.st_uid, st.st_gid, st.st_mode), (want.st_uid, want.st_gid, want.st_mode))
        self.assertEqual(sorted(x.name for x in self.vol.iterdir()), ["app.db"])
        con = sqlite3.connect(f)
        self.addCleanup(con.close)
        self.assertEqual(con.execute("SELECT count(*) FROM t").fetchone(), (50,))

    def test_it_is_not_put_through_a_link(self):
        f = self.db()
        copy = Path(self.copy()["copies"][0]["copy"])
        f.unlink()
        victim = self.vol.parent / "victim"
        victim.write_text("mine")
        f.symlink_to(victim)
        with self.assertRaises(OSError):
            sqlitecopy.put_back(copy, self.vol, "app.db")
        self.assertEqual(victim.read_text(), "mine")

    def test_nor_through_a_directory_that_became_one(self):
        """The copy is made at one moment and the files are read at another. An app that swapped a directory for a link in
        between had root write its database out of the volume, wherever the link led."""
        self.db("a/b/keys")
        copy = Path(self.copy()["copies"][0]["copy"])
        out = self.vol.parent / "root-ssh"
        out.mkdir()
        (out / "keys").write_text("mine")
        shutil.rmtree(self.vol / "a/b")
        (self.vol / "a/b").symlink_to(out)
        for rel in ("a/b/keys", "../root-ssh/keys", str(out / "keys")):
            with self.assertRaises(OSError) as e:
                sqlitecopy.put_back(copy, self.vol, rel)
            self.assertNotIsInstance(e.exception, FileNotFoundError, rel)
        self.assertEqual((sorted(x.name for x in out.iterdir()), (out / "keys").read_text()), (["keys"], "mine"))

    def test_nothing_to_replace_is_not_a_copy_that_is_missing(self):
        self.db("gone/app.db")
        copy = Path(self.copy()["copies"][0]["copy"])
        with self.assertRaises(FileNotFoundError):
            sqlitecopy.put_back(copy, self.vol, "never/app.db")
        copy.unlink()
        with self.assertRaisesRegex(OSError, "the consistent copy of gone/app.db is missing") as e:
            sqlitecopy.put_back(copy, self.vol, "gone/app.db")
        self.assertNotIsInstance(e.exception, FileNotFoundError)
        with contextlib.closing(sqlite3.connect(self.vol / "gone/app.db")) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM t").fetchone(), (50,))

    def old(self, name: str, days: int) -> Path:
        f = self.db(name, rows=1)
        os.utime(f, (at := f.stat().st_mtime - days * 86400, at))
        return f

    def test_an_app_with_thousands_takes_nobody_elses_place(self):
        """Up to here the first 500 found on the whole server had a copy, and no word was said of the others."""
        other = self.vol.parent / "other"
        other.mkdir()
        for n, days in (("a.db", 9), ("b.db", 1), ("c.db", 5)):
            self.old(n, days)
        os.rename(self.old("d.db", 7), other / "d.db")
        with mock.patch.object(sqlitecopy, "MAX_FILES", 2):
            got = livecopy.copy_all(pctl, [str(self.vol), str(other)], self.stage)
        self.assertEqual([Path(c["path"]).name for c in got["copies"]], ["b.db", "c.db", "d.db"], "those written last, of each")
        self.assertEqual([(Path(f["path"]).name, f["error"][:19]) for f in got["failed"]], [("a.db", "more than 2 databas")])

    def test_what_is_only_in_the_write_ahead_log_makes_a_database_young(self):
        self.old("quiet.db", 3)
        f = self.old("busy.db", 5)
        con = sqlite3.connect(f)
        self.addCleanup(con.close)
        con.execute("PRAGMA wal_autocheckpoint=0")
        was, at = livecopy.state(str(f)), f.stat().st_mtime - 5 * 86400
        with con:
            con.execute("INSERT INTO t(a, b) VALUES(1, -1)")
        os.utime(f, (at, at))
        self.assertNotEqual(livecopy.state(str(f))[1], was[1])
        self.assertEqual([r for _b, r, _s in livecopy.find([str(self.vol)])], ["busy.db", "quiet.db"])

    def test_the_same_file_has_the_same_folder_every_time(self):
        """The standby is told which folder is which file, and a transfer can end between the two."""
        self.db("a.db")
        first = self.copy()["copies"][0]["copy"]
        self.db("b.db")
        again = {c["path"]: c["copy"] for c in self.copy()["copies"]}
        self.assertEqual(again[str(self.vol / "a.db")], first)
        self.assertEqual(len({Path(c).parent for c in again.values()}), 2)

    def test_only_what_was_written_meanwhile_is_copied_after_the_files(self):
        still, busy = self.old("still.db", 3), self.db("busy.db")
        self.db("gone.db")
        seen = livecopy.Meanwhile(str(self.vol))
        self.assertEqual(seen.copy(pctl, self.stage), {"copies": [], "failed": []}, "nothing was written: nothing is copied")
        con = sqlite3.connect(busy)
        self.addCleanup(con.close)
        with con:                                               # it stays in the log: the file itself does not change
            con.execute("INSERT INTO t(a, b) VALUES(1, -1)")
        self.db("new/new.db")
        (self.vol / "gone.db").unlink()
        got = seen.copy(pctl, self.stage)
        self.assertEqual((sorted(os.path.relpath(c["path"], self.vol) for c in got["copies"]), got["failed"]), (["busy.db", "new/new.db"], []))
        self.assertTrue(still.exists())

    def test_one_that_is_written_and_cannot_be_copied_is_named(self):
        f = self.db(mode="DELETE")
        seen = livecopy.Meanwhile(str(self.vol))
        f.write_bytes(f.read_bytes() + bytes(4096))
        with mock.patch.object(sqlitecopy, "_child", side_effect=ValueError("OperationalError: database is locked")):
            got = seen.copy(pctl, self.stage)
        self.assertEqual(got, {"copies": [], "failed": [{"path": str(f), "error": "OperationalError: database is locked"}]})
        self.assertEqual(list(self.stage.iterdir()), [], "no half copy stays")

    @asroot.needed("a jail of its own")
    def test_the_library_reads_an_apps_file_without_any_power(self):
        """A crafted file that took over the SQLite library would be the app's user, in a directory of its own."""
        self.db()
        probe = self.vol.parent / "probe.py"
        code = Path(sqlitecopy.__file__).read_text().split('if __name__ == "__main__":')[0]
        probe.write_text(code + (
            "import socket\n"
            "a, b = _jail(sys.argv[1], sys.argv[2], 34567, 34567)\n"
            "out = {'uid': os.geteuid(), 'gid': os.getegid(), 'groups': os.getgroups(), 'root': sorted(os.listdir('/')),\n"
            "       'net': [n for _i, n in socket.if_nameindex()]}\n"
            "try:\n    os.setuid(0); out['root_again'] = True\nexcept OSError: out['root_again'] = False\n"
            "print(json.dumps(out))\n"))
        self.stage.mkdir()
        r = subprocess.run([sys.executable, "-I", str(probe), str(self.vol), str(self.stage)], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        got = json.loads(r.stdout)
        self.assertEqual((got["uid"], got["gid"], got["groups"], got["root_again"]), (34567, 34567, [], False))
        self.assertEqual(got["root"], ["out", "src"])
        self.assertEqual(got["net"], ["lo"])


if __name__ == "__main__":
    unittest.main()
