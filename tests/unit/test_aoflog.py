"""Valkey's archive (pctl/aoflog.py): what is copied from its append-only files, when Valkey may remove its own, what a restore gives an engine, and
what is refused.

The engine is a stand-in that writes files as Valkey 8.1.12 does; REAL is a piece of that engine's own. The same runs against real ones in
tests/realistic/valkey_pitr_e2e.py."""
import contextlib
import datetime as dt
import gzip
import hashlib
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import aoflog as A  # noqa: E402
import moments  # noqa: E402
import pctl  # noqa: E402
import services  # noqa: E402

T0 = 1_780_000_000
# a change at T0; at +2 a transaction, and a value with a line that looks like a time; at +3 a second database, an expiry and a script's two changes; DEL at +4
REAL = (b"#TS:1780000000\r\n*2\r\n$6\r\nSELECT\r\n$1\r\n0\r\n*3\r\n$3\r\nSET\r\n$1\r\na\r\n$1\r\n1\r\n#TS:1780000002\r\n*1\r\n$5\r\nMULTI\r\n*3\r\n$3\r\nSET\r\n$1\r\nb\r\n$1\r\n2\r\n"
        b"*2\r\n$4\r\nINCR\r\n$1\r\na\r\n*1\r\n$4\r\nEXEC\r\n*3\r\n$3\r\nSET\r\n$3\r\nbin\r\n$19\r\nx\r\n#TS:9999999999\r\n\r\n#TS:1780000003\r\n*2\r\n$6\r\nSELECT\r\n$1\r\n2\r\n"
        b"*5\r\n$3\r\nSET\r\n$1\r\nc\r\n$1\r\n3\r\n$4\r\nPXAT\r\n$13\r\n1780099452537\r\n*1\r\n$5\r\nMULTI\r\n*3\r\n$3\r\nSET\r\n$1\r\nd\r\n$1\r\n4\r\n*2\r\n$4\r\nINCR\r\n$1\r\nn\r\n"
        b"*1\r\n$4\r\nEXEC\r\n#TS:1780000004\r\n*2\r\n$6\r\nSELECT\r\n$1\r\n0\r\n*2\r\n$3\r\nDEL\r\n$1\r\na\r\n")


def says(*words: str) -> bytes:
    return b"*%d\r\n" % len(words) + b"".join(b"$%d\r\n%s\r\n" % (len(w), w.encode()) for w in words)


def sets(when: int, *names: str) -> bytes:
    return b"#TS:%d\r\n" % when + b"".join(says("SET", n, n * 20) for n in names)


class Valkey:
    """Its files, and what it answers to the platform."""

    def __init__(self, folder: str, first: int = 1):
        self.at, self.seq, self.old, self.asked, self.fails, self.gc = Path(folder) / A.LIVE, first, [], [], False, "yes"
        self.at.mkdir(parents=True)
        (self.at / f"appendonly.aof.{first}.base.rdb").write_bytes(b"REDIS first")
        self.base = first
        self.logs = [first]
        self.write(b"")

    def file(self, n: int, kind: str = "incr.aof") -> Path:
        return self.at / f"appendonly.aof.{n}.{kind}"

    def write(self, data: bytes, when: float | None = None) -> None:
        with open(self.file(self.logs[-1]), "ab") as f:
            f.write(data)
        if when:
            os.utime(self.file(self.logs[-1]), (when, when))
        self.listed()

    def listed(self) -> None:
        lines = [f"file appendonly.aof.{self.base}.base.rdb seq {self.base} type b", *(f"file {f} seq {n} type h" for f, n in self.old),
                 *(f"file appendonly.aof.{n}.incr.aof seq {n} type i" for n in self.logs)]
        (self.at / "appendonly.aof.manifest").write_text("\n".join(lines) + "\n")

    def begins(self) -> None:
        self.seq += 1
        self.logs.append(self.seq)
        self.write(b"")

    def ends(self, when: float | None = None) -> None:
        self.old += [(self.file(self.base, "base.rdb").name, self.base), *((self.file(n).name, n) for n in self.logs[:-1])]
        self.base, self.logs = self.seq, self.logs[-1:]
        self.file(self.base, "base.rdb").write_bytes(b"REDIS %d" % self.base)
        if when:
            os.utime(self.file(self.base, "base.rdb"), (when, when))
        self.listed()

    def rewrites(self, when: float | None = None) -> None:
        self.begins()
        self.ends(when)

    def _vk(self, p, ctx, svc, *args, timeout: int = 60) -> str:
        self.asked.append(" ".join(args))
        if args[:2] == ("CONFIG", "SET"):
            self.gc = args[3]
            if self.gc == "no":
                for name, _ in self.old:
                    (self.at / name).unlink()
                self.old = []
                self.listed()
        elif args[-1] == "BGREWRITEAOF":
            self.begins()
            if not self.fails:
                self.ends()
        return f"# Persistence\r\naof_rewrite_in_progress:0\r\naof_rewrite_scheduled:0\r\naof_last_bgrewrite_status:{'err' if self.fails else 'ok'}\r\n"


class Stage(unittest.TestCase):
    def setUp(self):
        self.addCleanup(mock.patch.stopall)
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root, self.data, self.new = (f"{d.name}/{x}" for x in ("wal", "data", "new"))
        for x in (A.ARCHIVE_DIR, A.BASE_DIR):
            os.makedirs(f"{self.root}/{x}")
        os.makedirs(self.new)
        self.v = Valkey(self.data)
        self.events, self.ran = [], []
        self.svc = {"name": "cache", "kind": "valkey", "container": "paas-svc-cache", "volume": "paas-svc-cache-data", "image": "valkey@sha256:1", "memory": "128m", "version": "8.1.12",
                    "pitr": {"on": True, "keep_days": 7, "since": "2026-01-01T00:00:00Z"}}
        self.p = SimpleNamespace(PctlError=pctl.PctlError, run=self.run_, container_running=lambda c: True, in_broker=lambda: False, iso=lambda: "2026-01-02T00:00:00Z",
                                 parse_size=pctl.parse_size, log=lambda *a, **k: None)
        self.S = SimpleNamespace(load=lambda ctx, n: self.svc, save=lambda p, ctx, s: setattr(self, "svc", s), _vk=self.v._vk, all_services=lambda ctx: [self.svc], ServiceError=services.ServiceError)
        self.ctx = SimpleNamespace(event=lambda kind, **k: self.events.append((kind, k)), p={"memory_budget": "8g"}, state=Path(self.new))
        mock.patch.object(moments, "base_by_itself", lambda p, n: self.ran.append(("base", n)) or "paas-base-cache").start()

    def run_(self, cmd, **kw):
        self.ran.append(cmd)
        out = ""
        if cmd[:3] == ["docker", "volume", "inspect"]:
            where = {"paas-svc-cache-wal": self.root, "paas-svc-cache-data": self.data}.get(cmd[3], self.new)
            out = json.dumps([{"Mountpoint": where, "Labels": {"paas.service-name": "cache"}}])
        elif cmd[:2] == ["docker", "run"] and any("mv archive base" in x for x in cmd):
            aside = f"{self.root}/{moments.ASIDE}20260102T000000Z"
            os.makedirs(aside)
            for x in (A.ARCHIVE_DIR, A.BASE_DIR):
                os.rename(f"{self.root}/{x}", f"{aside}/{x}")
                os.makedirs(f"{self.root}/{x}")
            out = "moved"
        elif cmd[-1] == "DBSIZE":
            out = "3\n"
        elif cmd[-1] == "keyspace":
            out = "# Keyspace\r\ndb0:keys=3,expires=0,avg_ttl=0\r\ndb2:keys=4,expires=1,avg_ttl=0\r\n"
        return SimpleNamespace(returncode=0, stdout=out, stderr="")

    def base(self, part: int, done: float, sid: str = "", data: bytes = b"REDIS base") -> dict:
        sid = sid or moments.stamp(moments.at(done))
        os.makedirs(f"{self.root}/base/{sid}")
        Path(f"{self.root}/base/{sid}/base.rdb").write_bytes(data)
        rec = {"file": "base.rdb", "start_part": part, "done": moments.iso(moments.at(done)), "done_epoch": done, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        Path(f"{self.root}/base/{sid}/backup.json").write_text(json.dumps(rec))
        return {"id": sid, **rec}

    def has(self) -> list[str]:
        return [n for n, _, _ in A.segments(self.root)]

    def held(self, n: int) -> bytes:
        plain = Path(f"{self.root}/archive/log.{n:010d}")
        return plain.read_bytes() if plain.exists() else gzip.decompress(Path(f"{plain}.gz").read_bytes())

    def care(self) -> dict:
        return A.care(self.S, self.p, self.ctx, self.svc)


class WhereItEnds(unittest.TestCase):
    """read(): the place to cut, in what the real engine wrote."""

    def cut(self, data: bytes, until: float | None = None) -> dict:
        with tempfile.NamedTemporaryFile() as f:
            f.write(data)
            f.flush()
            return A.read(f.name, until)

    def test_each_second_ends_where_the_next_change_begins(self):
        at = {t: REAL.index(b"#TS:%d" % (T0 + t)) for t in (0, 2, 3, 4)}
        for until, end, last in ((-1, at[0], None), (0, at[2], 0), (1, at[2], 0), (1.9, at[2], 0), (2, at[3], 2), (3, at[4], 3)):
            with self.subTest(until=until):
                self.assertEqual(self.cut(REAL, T0 + until), {"end": end, "last": None if last is None else T0 + last, "cut": True})
        for until in (T0 + 4, T0 + 900, None):
            self.assertEqual(self.cut(REAL, until), {"end": len(REAL), "last": T0 + 4, "cut": False})

    def test_what_is_not_whole_at_the_end_is_left_out_wherever_it_was_cut(self):
        whole = {0, len(REAL)}                                         # after each line of time and each change that stands alone or ends a transaction
        at, inside = 0, False
        for part in REAL.replace(b"x\r\n#TS:9999999999\r\n\r\n", b"x" * 21).split(b"\r\n*"):
            at += len(part) + (3 if at else 2)
            inside = (inside or b"MULTI" in part) and b"EXEC" not in part
            if not inside:
                whole.add(min(at, len(REAL)))
        for n in range(len(REAL)):
            got = self.cut(REAL[:n])["end"]
            self.assertLessEqual(got, n)
            again = self.cut(REAL[:got])
            self.assertEqual((again["end"], again["cut"]), (got, False), n)      # what is left is whole
            self.assertGreaterEqual(got, max(x for x in whole if x <= n) if REAL[:n].count(b"MULTI") == REAL[:n].count(b"EXEC") else 0, n)

    def test_a_transaction_is_never_cut_in_two(self):
        data = sets(T0, "a") + says("MULTI") + says("SET", "b", "1") + b"#TS:%d\r\n" % (T0 + 5) + says("SET", "c", "1") + says("EXEC")
        self.assertEqual(self.cut(data, T0 + 1)["end"], data.index(says("MULTI")))
        self.assertEqual(self.cut(data[:-3])["end"], data.index(says("MULTI")))
        self.assertEqual(self.cut(data, T0 + 5)["end"], len(data))

    def test_a_changed_byte_is_not_passed_over(self):
        for old, new in ((b"*3\r\n$3\r\nSET\r\n$1\r\nb", b"x3\r\n$3\r\nSET\r\n$1\r\nb"), (b"$4\r\nINCR", b"$x\r\nINCR"), (b"#TS:1780000003", b"#TS:178000000x"), (b"*1\r\n$4\r\nEXEC", b"*-\r\n$4\r\nEXEC")):
            with self.subTest(new), self.assertRaisesRegex(A.PitrError, "damaged at byte"):
                self.cut(REAL.replace(old, new, 1))
        with self.assertRaisesRegex(A.PitrError, "damaged"):
            self.cut(b"*1\r\n" + b"$" + b"1" * 4000)
        with self.assertRaisesRegex(A.PitrError, "damaged"):
            self.cut(b"#" + b"1" * 4000)

    def test_an_empty_one(self):
        self.assertEqual(self.cut(b""), {"end": 0, "last": None, "cut": False})


class Copied(Stage):
    def copy(self, only_more: bool = False) -> dict:
        return A.copy_log(self.root, self.data, only_more)

    def test_only_what_is_new_is_added_and_the_time_moves_on(self):
        self.v.write(sets(T0, "a"))
        self.copy()
        self.v.write(sets(T0 + 1, "b"))
        self.copy()
        first = A._pieces(self.root, 1)
        self.assertEqual([(a, n) for _, a, n, _ in first], [(0, len(sets(T0, "a"))), (len(sets(T0, "a")), len(sets(T0 + 1, "b")))])
        os.utime(f"{self.root}/archive/log.0000000001", (T0, T0))
        self.copy()
        self.assertEqual((self.held(1), A._pieces(self.root, 1)), (self.v.file(1).read_bytes(), first))
        self.assertAlmostEqual(A.segments(self.root)[0][1], time.time() - A.LAG, delta=2)              # nothing was written, and that is known now

    def test_a_large_one_goes_in_pieces(self):
        with mock.patch.object(A, "PIECE", 10):
            self.v.write(b"x" * 25)
            self.copy()
            self.assertEqual([n for _, _, n, _ in A._pieces(self.root, 1)], [10, 10, 5])

    def test_the_half_change_that_the_engine_took_away_goes_here_too(self):
        self.v.write(sets(T0, "a"))
        self.copy()
        self.v.write(says("SET", "half", "h" * 50)[:-9])
        self.copy()
        f = self.v.file(1)
        os.truncate(f, len(sets(T0, "a")))
        self.v.write(sets(T0 + 9, "after"))
        self.copy()
        self.assertEqual(self.held(1), f.read_bytes())
        self.assertEqual(sum(n for _, _, n, _ in A._pieces(self.root, 1)), f.stat().st_size)

    def test_the_only_piece_too_when_it_begins_the_same(self):
        self.v.write(sets(T0, "a") + says("SET", "b", "b" * 90)[:-20])
        self.copy()
        os.truncate(self.v.file(1), len(sets(T0, "a")))
        self.v.write(sets(T0 + 9, "after"))
        self.copy()
        self.assertEqual(self.held(1), self.v.file(1).read_bytes())

    def test_files_that_lost_more_are_not_followed(self):
        for x in "abcd":
            self.v.write(sets(T0, x))
            self.copy()
        was = self.held(1)
        os.truncate(self.v.file(1), len(sets(T0, "a")))
        with self.assertRaises(A.Another):
            self.copy()
        self.assertEqual(self.held(1), was)

    def test_another_engine(self):
        self.v.write(sets(T0, "a"))
        self.copy()
        self.v.file(1).write_bytes(sets(T0 + 50, "z"))
        with self.assertRaisesRegex(A.Another, "part 1"):
            self.copy()
        self.v.file(1).write_bytes(sets(T0, "a"))
        self.base(4, T0)
        with self.assertRaisesRegex(A.Another, "at part 1 of its log, the archive at 4"):
            self.copy()

    def test_what_a_damaged_engine_left_only_adds(self):
        self.v.write(sets(T0, "a"))
        self.copy()
        self.v.write(sets(T0 + 1, "b"))
        self.copy(only_more=True)
        self.assertEqual(self.held(1), sets(T0, "a") + sets(T0 + 1, "b"))
        for end in (len(sets(T0, "a")) + 30, 12):                  # its last change alone, and nearly all of it
            os.truncate(self.v.file(1), end)
            with self.assertRaises(A.Another):
                self.copy(only_more=True)
            self.assertEqual(self.held(1), sets(T0, "a") + sets(T0 + 1, "b"))

    def test_a_piece_is_on_the_disk_before_the_list_names_it(self):
        self.v.write(sets(T0, "a"))
        seen, real = [], os.fsync

        def fsync(fd):
            name = os.path.basename(os.readlink(f"/proc/self/fd/{fd}"))
            seen.append((name, Path(f"{self.root}/archive/log.0000000001").stat().st_size, len(A._pieces(self.root, 1))))
            real(fd)
        with mock.patch.object(A.os, "fsync", fsync):
            self.copy()
        self.assertEqual(seen, [("log.0000000001", len(sets(T0, "a")), 0), ("log.0000000001.sums", len(sets(T0, "a")), 1)])

    def test_a_finished_part_is_compressed_with_the_time_of_its_last_change(self):
        self.base(1, T0)
        self.v.write(sets(T0, "a"), when=T0 + 3)
        self.v.rewrites()
        self.v.write(sets(T0 + 9, "b"))
        self.copy()
        self.assertEqual(self.has(), ["log.0000000001.gz", "log.0000000002"])
        self.assertEqual((self.held(1), A.segments(self.root)[0][1]), (sets(T0, "a"), T0 + 3))

    def test_nothing_before_a_base_is_copied(self):
        self.v.write(sets(T0, "a"))
        self.v.rewrites()
        self.copy()
        self.assertEqual(self.has(), ["log.0000000002"])

    def test_a_piece_the_disk_has_changed_is_taken_once_more(self):
        self.base(1, T0)
        self.v.write(sets(T0, "a"))
        self.copy()
        plain = f"{self.root}/archive/log.0000000001"
        with open(plain, "r+b") as f:
            f.seek(20)
            f.write(b"!")
        self.v.write(sets(T0 + 1, "b"))
        self.v.rewrites()
        self.copy()
        self.assertEqual(self.held(1), sets(T0, "a") + sets(T0 + 1, "b"))

    def test_and_one_that_is_wrong_in_both_places_is_said(self):
        self.base(1, T0)
        self.v.write(sets(T0, "a"))
        self.copy()
        self.v.write(sets(T0 + 1, "b"))
        self.copy()
        for f in (f"{self.root}/archive/log.0000000001", self.v.file(1)):
            with open(f, "r+b") as f:
                f.seek(20)
                f.write(b"!")
        self.v.rewrites()
        with self.assertRaisesRegex(A.PitrError, "part 1 of the log is damaged at byte 0, in the archive and in the engine"):
            self.copy()
        self.assertEqual(self.has()[0], "log.0000000001")

    def test_a_list_that_a_crash_cut_off(self):
        self.v.write(sets(T0, "a"))
        self.copy()
        with open(f"{self.root}/archive/log.0000000001", "ab") as f:
            f.write(b"written, and not in the list")
        with open(f"{self.root}/archive/log.0000000001.sums", "a") as f:
            f.write("1780000001 " + str(len(sets(T0, "a"))))
        self.v.write(sets(T0 + 1, "b"))
        self.copy()
        self.assertEqual((self.held(1), len(A._pieces(self.root, 1))), (self.v.file(1).read_bytes(), 2))

    def test_an_archive_that_lost_its_end_in_a_power_cut(self):
        self.v.write(sets(T0, "a"))
        self.copy()
        self.v.write(sets(T0 + 1, "b"))
        self.copy()
        os.truncate(f"{self.root}/archive/log.0000000001", len(sets(T0, "a")) + 5)
        self.copy()
        self.assertEqual(self.held(1), self.v.file(1).read_bytes())

    def test_a_link_among_the_engines_files_is_not_followed(self):
        secret = Path(self.new) / "secret"
        secret.write_text("of the server")
        self.v.file(1).unlink()
        self.v.file(1).symlink_to(secret)
        with self.assertRaises(OSError):
            self.copy()
        self.assertEqual(self.has(), [])

    def test_a_list_that_is_not_understood(self):
        m = self.v.at / "appendonly.aof.manifest"
        for text, said in ((m.read_text() + "file ../../etc/shadow seq 9 type i\n", "is not understood"), ("file appendonly.aof.1.base.rdb seq 1 type b\n", "none that it writes to")):
            m.write_text(text)
            with self.assertRaisesRegex(A.PitrError, said):
                self.copy()
        m.unlink()
        with self.assertRaisesRegex(A.PitrError, "no append-only file"):
            self.copy()


class Reach(Stage):
    def part(self, n: int, until: float, whole: bool = True) -> None:
        f = Path(f"{self.root}/archive/log.{n:010d}{'.gz' if whole else ''}")
        f.write_bytes(b"")
        os.utime(f, (until, until))

    def test_from_the_base_to_the_last_minute(self):
        self.base(2, T0)
        self.part(2, T0 + 100)
        self.part(3, T0 + 160, whole=False)
        self.assertEqual([(s["from_epoch"], s["to_epoch"], "beyond" in s) for s in A.spans(self.root)], [(T0, T0 + 160, False)])

    def test_nothing_follows_a_part_whose_end_is_not_there(self):
        self.base(2, T0)
        self.part(2, T0 + 100, whole=False)
        self.part(3, T0 + 160, whole=False)
        s = A.spans(self.root)[-1]
        self.assertEqual((s["to_epoch"], s["beyond"]), (T0 + 100, moments.iso(moments.at(T0 + 160))))
        with self.assertRaisesRegex(A.PitrError, "a part of the log after that is missing"):
            A.reachable(self.root, moments.at(T0 + 150))

    def test_a_part_in_both_forms_counts_once(self):
        self.part(2, T0, whole=False)
        self.part(2, T0 + 1)
        self.assertEqual(self.has(), ["log.0000000002.gz"])


class EveryMinute(Stage):
    def setUp(self):
        super().setUp()
        self.base(1, time.time() - 100)

    def test_valkey_removes_its_own_only_after_the_archive_has_it(self):
        self.v.write(sets(T0, "a"))
        self.v.rewrites()
        real = A._finish
        with mock.patch.object(A, "_finish", side_effect=lambda *a: self.assertEqual(self.v.asked, []) or real(*a)) as done:
            self.assertEqual(self.care(), {"rewrite": False})
        self.assertEqual(done.call_count, 1)
        self.assertEqual(self.v.asked, ["CONFIG SET aof-disable-auto-gc no", "CONFIG SET aof-disable-auto-gc yes"])
        self.assertFalse(self.v.file(1).exists())
        self.assertEqual(self.held(1), sets(T0, "a"))

    def test_one_that_could_not_be_copied_stays(self):
        self.v.write(sets(T0, "a"))
        self.v.rewrites()
        with mock.patch.object(A, "_finish", side_effect=OSError(28, "No space left on device")), self.assertRaises(OSError):
            self.care()
        self.assertEqual((self.v.asked, self.v.file(1).exists()), ([], True))

    def test_it_is_rewritten_when_it_has_grown_past_the_dataset(self):
        self.v.write(b"x" * 200)
        with mock.patch.object(A, "GROWN", 100):
            self.v.file(1, "base.rdb").write_bytes(b"y" * 300)
            self.assertEqual((self.care()["rewrite"], self.v.asked), (False, []))
            self.v.write(b"x" * 200)
            self.assertEqual((self.care()["rewrite"], self.v.asked), (True, ["INFO persistence", "-e BGREWRITEAOF"]))

    def test_one_that_fails_is_not_tried_every_minute(self):
        self.v.fails = True
        with mock.patch.object(A, "GROWN", 10):
            for _ in range(8):
                self.v.write(b"x" * 20)
                self.care()
        self.assertEqual(sum("BGREWRITEAOF" in x for x in self.v.asked), 3)

    def test_one_at_a_time(self):
        with A._alone(self.root) as mine:
            self.assertTrue(mine)
            self.assertEqual(self.care(), {"busy": True})
        self.assertNotIn("busy", self.care())

    def test_the_files_of_another_engine_begin_an_archive_of_their_own(self):
        self.v.write(sets(T0, "a"))
        self.care()
        self.v.file(1).write_bytes(sets(T0 + 70, "z"))
        got = self.care()
        self.assertEqual(got, {"rewrite": False, "base": "paas-base-cache"})
        self.assertEqual((self.held(1), os.listdir(f"{self.root}/base")), (sets(T0 + 70, "z"), []))
        old = f"{self.root}/{moments.ASIDE}20260102T000000Z"
        self.assertEqual(Path(f"{old}/archive/log.0000000001").read_bytes(), sets(T0, "a"))
        self.assertEqual([(k, x["stage"]) for k, x in self.events], [("service.pitr_failed", "log")])

    def test_a_lost_part_brings_a_new_base_when_the_last_is_an_hour_old(self):
        self.v.write(sets(T0, "a"))
        self.v.rewrites()
        self.v.write(sets(T0 + 1, "b"))
        self.care()
        os.unlink(f"{self.root}/archive/log.0000000001.gz")
        self.assertEqual(self.care(), {"rewrite": False})
        for x in Path(f"{self.root}/base").glob("*/backup.json"):
            x.write_text(json.dumps(json.loads(x.read_text()) | {"done_epoch": time.time() - 4000}))
        self.assertEqual(self.care(), {"rewrite": False, "base": "paas-base-cache"})
        with mock.patch.object(A, "_underway", return_value=True):
            self.assertEqual(self.care(), {"rewrite": False})

    def test_one_that_was_just_turned_on_waits_for_its_own_base(self):
        for x in Path(f"{self.root}/base").glob("*/backup.json"):
            x.unlink()
        self.svc["pitr"]["since"] = moments.iso(moments.at(time.time() - 60))
        self.assertEqual(self.care(), {"rewrite": False})
        self.svc["pitr"]["since"] = moments.iso(moments.at(time.time() - 4000))
        self.assertEqual(self.care(), {"rewrite": False, "base": "paas-base-cache"})

    def test_all_of_them_and_one_that_fails_does_not_stop_the_others(self):
        ones = [{**self.svc, "name": n, **x} for n, x in (("a", {}), ("b", {}), ("c", {"stopped": {"ts": 1}}), ("d", {"pitr": {"on": False}}), ("e", {"kind": "postgres"}))]
        self.S.all_services = lambda ctx: ones
        seen = []

        def care(S, p, ctx, svc):
            seen.append(svc["name"])
            if svc["name"] == "a":
                raise OSError("no")
        with mock.patch.object(A, "care", care), mock.patch("aside._failed"):
            self.assertEqual(A.care_all(self.S, self.p, self.ctx), 1)
        self.assertEqual(seen, ["a", "b"])


class Bases(Stage):
    def make(self) -> dict:
        with mock.patch("time.sleep"):
            return A.base_backup(self.S, self.p, self.ctx, "cache")

    def test_the_base_of_a_rewrite_and_the_part_that_began_with_it(self):
        self.v.write(sets(T0, "a"))
        os.makedirs(f"{self.root}/base/20260101T000000Z")                # one that was cut off
        got = self.make()
        self.assertEqual((got["start_part"], got["bytes"], got["sha256"]), (2, 7, hashlib.sha256(b"REDIS 2").hexdigest()))
        self.assertGreaterEqual(got["done_epoch"], self.v.file(2, "base.rdb").stat().st_mtime)
        self.assertLess(got["done_epoch"] - self.v.file(2, "base.rdb").stat().st_mtime, 1)
        self.assertEqual([b["id"] for b in moments.bases(self.root)], [got["id"]])
        self.assertEqual(os.listdir(f"{self.root}/base"), [got["id"]])
        self.assertEqual((self.has(), self.svc["pitr"]["last_base"]["id"]), (["log.0000000002"], got["id"]))

    def test_one_that_is_under_way_is_taken(self):
        self.v.begins()
        calls = iter(["1", "1", "0"])

        def ask(p, ctx, svc, *args, **kw):
            self.assertEqual(args, ("INFO", "persistence"))
            if (now := next(calls)) == "0":
                self.v.ends()
            return f"aof_rewrite_in_progress:{now}\r\naof_rewrite_scheduled:0\r\naof_last_bgrewrite_status:ok\r\n"
        self.S._vk = ask
        self.assertEqual(self.make()["start_part"], 2)

    def test_one_that_fails_leaves_nothing(self):
        self.v.fails = True
        with self.assertRaisesRegex(A.PitrError, "could not write its dataset .*status: err.*disk or its memory full"):
            self.make()
        self.assertEqual((os.listdir(f"{self.root}/base"), self.events[-1][1]["stage"]), ([], "base"))

    def test_one_that_could_not_be_read_to_its_end(self):
        with mock.patch.object(A, "_all", return_value=b""), self.assertRaisesRegex(A.PitrError, "base file has 7 bytes, 0 were read"):
            self.make()
        self.assertEqual(os.listdir(f"{self.root}/base"), [])

    def test_nightly_a_new_one_and_what_is_too_old_goes(self):
        now = time.time()
        for part, days in ((1, 9.5), (2, 8.5), (3, 7.5), (5, 0.5)):
            self.base(part, now - days * 86400)
        self.v = Valkey(self.new, first=6)
        for n in (1, 2, 3, 4, 5):
            for x in (".gz", ".sums"):
                Path(f"{self.root}/archive/log.{n:010d}{x}").write_bytes(b"")
        with mock.patch.object(A.clock, "doubt", return_value=None), mock.patch.object(A, "base_backup") as made:
            r = A.maintain(self.S, self.p, self.ctx, "cache")
        self.assertEqual((made.call_count, len(r["bases_removed"]), r["segments_removed"], self.has()[0]), (0, 2, 2, "log.0000000003.gz"))
        self.assertFalse(os.path.exists(f"{self.root}/archive/log.0000000002.sums"))
        with mock.patch.object(A.clock, "doubt", return_value="it went back"), mock.patch.object(A, "base_backup", return_value={"id": "x"}) as made:
            os.unlink(f"{self.root}/archive/log.0000000005.gz")
            Path(f"{self.root}/archive/log.0000000006").write_bytes(b"")
            self.assertEqual(A.maintain(self.S, self.p, self.ctx, "cache"), {"base": {"id": "x"}, "kept_all": "it went back"})
        self.svc["stopped"] = {"ts": 1}
        self.assertEqual(A.maintain(self.S, self.p, self.ctx, "cache"), {"skipped": True})


class LaidOut(Stage):
    """What an engine finds: the files of three parts, written by the stand-in and copied by the platform."""

    def setUp(self):
        super().setUp()
        self.b = self.base(1, T0)
        self.v.write(sets(T0 + 1, "a"), when=T0 + 1.5)
        self.v.rewrites()
        self.v.write(sets(T0 + 10, "b") + sets(T0 + 20, "c"), when=T0 + 20.5)
        self.v.rewrites()
        self.v.write(sets(T0 + 30, "d") + sets(T0 + 40, "e") + b"*3\r\n$3\r\nSE")
        A.copy_log(self.root, self.data)

    def lay(self, until: float | None = None) -> tuple[dict, bytes]:
        for f in Path(self.new).glob(f"{A.LIVE}/*"):
            f.unlink()
        got = A.lay_out(self.root, self.b, None if until is None else T0 + until, self.new)
        here = Path(self.new) / A.LIVE
        names = [f"appendonly.aof.{k}.incr.aof" for k in range(1, got["parts"] + 1)]
        self.assertEqual((here / "appendonly.aof.manifest").read_text().splitlines(),
                         ["file appendonly.aof.1.base.rdb seq 1 type b", *(f"file {n} seq {k} type i" for k, n in enumerate(names, 1))])
        self.assertEqual(sorted(x.name for x in here.iterdir()), sorted(["appendonly.aof.manifest", "appendonly.aof.1.base.rdb", *names]))
        self.assertEqual((here / "appendonly.aof.1.base.rdb").read_bytes(), b"REDIS base")
        return got, b"".join((here / n).read_bytes() for n in names)

    def test_each_moment(self):
        whole = [sets(T0 + 1, "a"), sets(T0 + 10, "b"), sets(T0 + 20, "c"), sets(T0 + 30, "d"), sets(T0 + 40, "e")]
        for until, n, last in ((0, 0, None), (1, 1, 1), (5, 1, 1.5), (10, 2, 10), (19, 2, 10), (20, 3, 20), (25, 3, 20.5), (30, 4, 30), (39.5, 4, 30), (40, 5, 40), (None, 5, 40)):
            with self.subTest(until=until):
                got, data = self.lay(until)
                self.assertEqual(data, b"".join(whole[:n]))
                self.assertEqual(got["last"], None if last is None else T0 + last)

    def test_a_damaged_piece_a_torn_file_and_a_missing_one(self):
        gz, first = Path(f"{self.root}/archive/log.0000000002.gz"), Path(f"{self.root}/archive/log.0000000001.gz")
        good = gz.read_bytes()
        gz.write_bytes(gzip.compress(sets(T0 + 10, "x") + sets(T0 + 20, "c")))
        os.utime(gz, (T0 + 20.5, T0 + 20.5))
        with self.assertRaisesRegex(A.PitrError, "part 2 of the log is damaged at byte 0"):
            self.lay()
        gz.write_bytes(good[:-12])
        with self.assertRaisesRegex(A.PitrError, "part 2 of the log (cannot be read|is damaged)"):
            self.lay()
        first.unlink()
        with self.assertRaisesRegex(A.PitrError, "is not in the archive"):
            self.lay()

    def test_a_part_with_no_end_is_the_last(self):
        plain = Path(f"{self.root}/archive/log.0000000002")
        plain.write_bytes(self.held(2))
        Path(f"{plain}.gz").unlink()
        self.assertEqual(self.lay()[1], sets(T0 + 1, "a") + sets(T0 + 10, "b") + sets(T0 + 20, "c"))

    def test_a_base_that_changed(self):
        f = Path(f"{self.root}/base/{self.b['id']}/base.rdb")
        f.write_bytes(b"REDIS bass")
        with self.assertRaisesRegex(A.PitrError, "is not what it was"):
            self.lay()
        self.b["file"] = "../../../etc/shadow"
        with self.assertRaisesRegex(A.PitrError, "names no file of its own"):
            self.lay()

    def test_they_belong_to_whom_the_volume_belongs(self):
        """A server maps the numbers of its containers' users: 10079 in there is another one out here."""
        seen = {}
        with mock.patch.object(A.safefs, "prepare_file", lambda path, trees, mode, uid, gid: seen.update({os.path.basename(path): (mode, uid, gid)})), \
                mock.patch.object(A.os, "stat", lambda path, **k: SimpleNamespace(st_uid=110079, st_gid=110079)), mock.patch.object(A.safefs, "prepare_dir") as folder:
            os.makedirs(f"{self.new}/{A.LIVE}")
            A.lay_out(self.root, self.b, T0 + 5, self.new)
        self.assertEqual(set(seen.values()), {(0o600, 110079, 110079)})
        self.assertEqual(len(seen), 4)                                         # the base, two parts, the list
        self.assertEqual(folder.call_args.args[2:], (0o700, 110079, 110079))

    def recover(self, target: float | None, **kw) -> dict:
        run = ["docker", "run", "-d", "--name", "tag"]
        return A.recover(self.S, self.p, self.svc, "", None if target is None else moments.at(T0 + target), "newvol", ["--label", "x=y"], run, 60, **kw)

    def test_an_engine_on_it(self):
        got = self.recover(20)
        self.assertEqual((got["base"], got["replayed_until"], got["keys"]), (self.b["id"], moments.iso(moments.at(T0 + 20)), 7))
        engine = next(c for c in self.ran if c[:5] == ["docker", "run", "-d", "--name", "tag"])
        self.assertEqual(engine[5:9], ["-v", "newvol:/data", "valkey@sha256:1", "valkey-server"])
        self.assertIn("--aof-load-truncated no", " ".join(engine))
        self.assertNotIn("paas-svc-cache-data", " ".join(engine))

    def test_the_base_before_when_one_is_damaged(self):
        later = self.base(3, T0 + 25, data=b"REDIS other")
        Path(f"{self.root}/base/{later['id']}/base.rdb").write_bytes(b"rot")
        with mock.patch.object(A.making, "remove", side_effect=lambda p, c, v: [f.unlink() for f in Path(self.new).glob(f"{A.LIVE}/*")]):
            got = self.recover(None)
        self.assertEqual(got["base"], self.b["id"])
        self.assertIn(later["id"], got["unusable"][0])

    def test_latest_takes_what_the_damaged_engine_still_has(self):
        self.v.write(b"T\r\n$1\r\nf\r\n$1\r\n1\r\n" + sets(T0 + 60, "g"))
        self.assertEqual(self.recover(None, tail="paas-svc-cache-data")["replayed_until"], moments.iso(moments.at(T0 + 60)))
        with mock.patch.object(A, "copy_log", side_effect=A.Another("gone")):
            self.assertEqual(self.recover(None, tail="paas-svc-cache-data")["base"], self.b["id"])

    def test_one_that_does_not_start_says_why(self):
        def run(cmd, **kw):
            if cmd[-1] == "DBSIZE":
                return SimpleNamespace(returncode=1, stdout="", stderr="")
            if cmd[:2] == ["docker", "logs"]:
                return SimpleNamespace(returncode=0, stdout="Bad file format reading the append only file", stderr="")
            return self.run_(cmd, **kw)
        self.p.run = run
        with mock.patch.object(A.making, "remove"), self.assertRaisesRegex(A.PitrError, "did not start on it: Bad file format"):
            self.recover(20)


class OnAndOff(Stage):
    def test_the_engine_gets_what_an_archive_needs(self):
        self.assertEqual(A.run_extra(self.svc), ([], A.SETTINGS))
        args = [f"--{k}" for k in A.SETTINGS]
        self.p.run = lambda cmd, **k: SimpleNamespace(returncode=0, stdout=json.dumps(["valkey-server", *(x for k, v in A.SETTINGS.items() for x in (f"--{k}", v))]), stderr="")
        self.assertTrue(A._as_now(self.p, self.svc))
        self.p.run = lambda cmd, **k: SimpleNamespace(returncode=0, stdout=json.dumps(["valkey-server", *(x for a in args for x in (a, "0"))]), stderr="")
        self.assertFalse(A._as_now(self.p, self.svc))
        self.svc["pitr"]["on"] = False
        self.assertEqual(A.run_extra(self.svc), ([], {}))

    def enable(self, **kw) -> dict:
        self.S.start = mock.Mock()
        with mock.patch.object(moments, "recreate") as self.again, mock.patch.object(A, "base_backup", return_value={"id": "first"}) as self.first, \
                mock.patch.object(moments, "init_volume", return_value="paas-svc-cache-wal") as self.vol:
            return A.enable(self.S, self.p, self.ctx, "cache", **kw)

    def test_turning_it_on(self):
        self.svc["pitr"] = {"on": False}
        self.base(1, T0)
        r = self.enable(keep_days=3)
        self.assertEqual((r["restarted"], r["base"], self.svc["pitr"]["keep_days"], self.again.call_count), (True, {"id": "first"}, 3, 1))
        self.assertEqual(self.vol.call_args.args[-1], 0)                       # root's own: the engine has no part in it
        self.assertEqual(os.listdir(f"{self.root}/base"), [])                  # what was there is another past
        with mock.patch.object(A, "_as_now", return_value=True):
            self.base(1, time.time() - 60)
            r = self.enable(keep_days=9)
        self.assertEqual((r["restarted"], self.first.call_count, self.svc["pitr"]["keep_days"]), (False, 0, 9))

    def test_who_has_none(self):
        for more, said in (({"mode": "cache"}, "is a cache"), ({"stopped": {"ts": 1}}, "is stopped")):
            self.svc = {**self.svc, "mode": "store", "stopped": None, **more}
            with self.assertRaisesRegex(A.PitrError, said):
                self.enable()

    def test_turning_it_off(self):
        with mock.patch.object(moments, "recreate") as again:
            self.assertIs(A.disable(self.S, self.p, self.ctx, "cache")["on"], False)
            self.assertEqual((again.call_count, self.svc["pitr"]["on"]), (1, False))
            with self.assertRaisesRegex(A.PitrError, "is not on"):
                A.disable(self.S, self.p, self.ctx, "cache")


class Told(Stage):
    def st(self, **kw) -> list[str]:
        st = {"service": "cache", "on": True, "keep_days": 7, "writing": True, "bases": [{"done": moments.iso(moments.at(time.time() - 60))}],
              "window": {"to": moments.iso(moments.at(time.time() - 100)), "bytes": 1}, **kw}
        return [f["title"] for f in A.findings(st)]

    def test_what_the_doctor_says(self):
        self.assertEqual(self.st(), [])
        self.assertEqual(self.st(writing=False), ["The engine's log cannot be kept"])
        old = moments.iso(moments.at(time.time() - A.STANDS - 60))
        self.assertEqual(self.st(window={"to": old}), ["The archive for point-in-time recovery stands still"])
        self.assertEqual(self.st(window={"to": old, "beyond": old}), ["What is written now cannot be brought back to a moment"])
        self.assertEqual(self.st(window={"to": old}, writing=None), [])            # stopped on purpose
        self.assertEqual(self.st(on=False), [])

    def test_a_status(self):
        self.base(1, time.time() - 100)
        A.copy_log(self.root, self.data)
        with mock.patch.object(A, "_as_now", return_value=True):
            st = A.status(self.S, self.p, self.ctx, "cache")
        self.assertEqual((st["findings"], st["writing"], st["window"]["bases"]), ([], True, 1))
        self.p.run = mock.Mock(side_effect=pctl.PctlError("no such volume"))
        with mock.patch.object(A, "_as_now", return_value=True):
            self.assertIn("no such volume", A.status(self.S, self.p, self.ctx, "cache")["unread"])

    def test_one_that_cannot_rewrite_its_file(self):
        fine = {"used_memory": 1, "maxmemory": 100, "rdb_last_bgsave_status": "ok", "aof_last_write_status": "ok", "aof_last_bgrewrite_status": "ok"}
        self.assertEqual(services.valkey_findings(fine), [])
        self.assertEqual([f["title"] for f in services.valkey_findings({**fine, "aof_last_bgrewrite_status": "err"})], ["Persistence is failing"])
        self.assertEqual(services.valkey_findings({**fine, "aof_last_bgrewrite_status": None}), [])


class Back(Stage):
    def restore(self, at: float, **kw) -> dict:
        self.S._undo = mock.Mock()
        with mock.patch.object(moments, "room"), mock.patch.object(A.making, "begin"), mock.patch.object(A.making, "done") as self.kept:
            return A.restore(self.S, self.p, self.ctx, "cache", moments.iso(moments.at(at)), **kw)

    def setUp(self):
        super().setUp()
        self.base(1, T0)
        self.v.write(sets(T0 + 1, "a"))
        A.copy_log(self.root, self.data)

    def test_it_says_how_many_keys(self):
        r = self.restore(T0 + 5)
        self.assertEqual((r["ok"], r["databases"], r["replayed_until"]), (True, {"dataset": {"keys": 7}}, moments.iso(moments.at(T0 + 1))))
        self.assertEqual((self.S._undo.call_count, self.kept.call_count), (2, 0))
        r = self.restore(T0 + 5, keep=True)
        self.assertEqual((r["kept"]["container"], self.S._undo.call_count, self.kept.call_count), ("paas-svc-cache-pitr", 1, 1))

    def test_what_has_no_meaning_here(self):
        for kw in ({"database": "0"}, {"replace": True}):
            with self.assertRaisesRegex(A.PitrError, "holds one dataset. All of it goes back with: pctl service restore cache --to"):
                self.restore(T0 + 5, **kw)
        with self.assertRaisesRegex(A.PitrError, "in the future"):
            self.restore(time.time() + 900)
        with self.assertRaisesRegex(A.PitrError, "holds one dataset"):
            A.drop(self.S, self.p, self.ctx, "cache", "x", "x")

    def test_a_moment_that_is_not_copied_yet_is_copied_first(self):
        os.utime(f"{self.root}/archive/log.0000000001", (T0 + 9, T0 + 9))
        self.v.write(sets(int(time.time()) - 8, "b"))
        self.assertEqual(self.restore(time.time() - 6)["ok"], True)
        self.assertEqual(self.held(1), self.v.file(1).read_bytes())
        with contextlib.suppress(FileNotFoundError):
            os.unlink(self.v.at / "appendonly.aof.manifest")
        os.utime(f"{self.root}/archive/log.0000000001", (T0 + 9, T0 + 9))
        with self.assertRaisesRegex(A.PitrError, "the archive ends at"):
            self.restore(time.time() - 6)

    def test_a_time_with_no_zone(self):
        with self.assertRaisesRegex(A.PitrError, "time zone"):
            A.restore(self.S, self.p, self.ctx, "cache", dt.datetime(2026, 5, 1).isoformat())


if __name__ == "__main__":
    unittest.main()
