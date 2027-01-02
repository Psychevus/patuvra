"""MariaDB's archive (pctl/binlog.py): what its log files say without being replayed, which of them a restore gives the engine, and what is refused.

MariaDB's own reader passes over a missing file without a word and stops at a torn one with success, so all of that is judged here. The three files are
the real engine's (12.3.4, made with fixed times); the same runs against a real one in tests/realistic/mariadb_e2e.py."""
import base64
import contextlib
import datetime as dt
import json
import os
import struct
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import binlog as B  # noqa: E402
import mariadb  # noqa: E402
import moments  # noqa: E402
import pctl  # noqa: E402
import services  # noqa: E402

T0 = 1_780_000_000
# bin.000001: CREATE DATABASE at T0, CREATE TABLE +1, one transaction of two statements (+10, +20). bin.000002: a MyISAM table +30 and rows for it +31, an XA
# transaction +40, UPDATE +50, a statement in words +60. bin.000003, never closed: one row in another domain +70
REAL = {f"bin.{i:06d}": base64.b64decode(x) for i, x in enumerate((
    (
        "/mJpbivLNWsPAQAAAP0AAAABAQAAAAAEADEyLjMuNC1NYXJpYURCLXVidTI0MDQtbG9nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAK8s1axM4DQAIABIABAQEBBIAAOUABBoIAAAACAgIAgAAAAoKHg"
        "AAAAAAAAoKCgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        "AAAAAAAAAAAAAAAAAAAABBMEAA0ICAgKCgoJAXANdpwryzVrowEAAAAdAAAAHgEAAAAAAAAAAAAAEpjriyvLNWuhAQAAACUAAABDAQAAAAAKAAAAYmluLjAwMDAwMTvke5kApRhqogEAAAAqAAAAbQ"
        "EAAAgAAQAAAAAAAAAAAAAAKRAHAAAAANU9F+wApRhqAgEAAABXAAAAxAEAAAgABwAAAC0mHQEEAAAaAAAAAAABAQAAIFQAAAAABgNzdGQEAAkACQAJc2hvcABDUkVBVEUgREFUQUJBU0Ugc2hvcNlh"
        "yZEBpRhqogEAAAAqAAAA7gEAAAgAAgAAAAAAAAAAAAAAKRAHAAAAAH7BDloBpRhqAgEAAAB3AAAAZQIAAAAABwAAACwmHQEAAAAjAAAAAAABAQAAIFQAAAAABgNzdGQEAAkACQAJgQcAAAAAAAAAAE"
        "NSRUFURSBUQUJMRSBzaG9wLnQgKGEgSU5UIFBSSU1BUlkgS0VZLCBiIFRFWFQprPWGBBSlGGqiAQAAACoAAACPAgAACAADAAAAAAAAAAAAAAAMEAcAAAAA2kh1hQqlGGqgAQAAADsAAAAAAAAAAABJ"
        "TlNFUlQgSU5UTyBzaG9wLnQgVkFMVUVTICgxLCAnb25lJymhyDlrCqUYahMBAAAALgAAAAAAAAAAABIAAAAAAAEABHNob3AAAXQAAgP8AQIC/ASvTwqlGGoXAQAAACsAAAAAAAAAAAASAAAAAAABAA"
        "ID/AEAAAADAG9uZRTWDzIUpRhqoAEAAABGAAAAAAAAAAAASU5TRVJUIElOVE8gc2hvcC50IFZBTFVFUyAoMiwgUkVQRUFUKCd4JywgMzAwKSmP6LXQFKUYahMBAAAALgAAAAAAAAAAABIAAAAAAAEA"
        "BHNob3AAAXQAAgP8AQICw091JRSlGGqmAQAAADcAAAAAAAAAAAASAAAAAAABAAIDggEzeJz7w8TAwKDDWDEKiAYAF9yNzNB6EHgUpRhqEAEAAAAfAAAA7QMAAAAACgAAAAAAAACR4C7ILcs1awQBAA"
        "AAKQAAABYEAAAAAAQAAAAAAAAAYmluLjAwMDAwMoiyM4c="),
    (
        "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"
        "YQ6w=="),
    (
        "/mJpbi3LNWsPAQAAAP0AAAABAQAAAQAEADEyLjMuNC1NYXJpYURCLXVidTI0MDQtbG9nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABM4DQAIABIABAQEBBIAAOUABBoIAAAACAgIAgAAAAoKHg"
        "AAAAAAAAoKCgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        "AAAAAAAAAAAAAAAAAAAABBMEAA0ICAgKCgoJAX+s1sktyzVrowEAAAArAAAALAEAAAAAAQAAAAAAAAABAAAACQAAAAAAAAC+Ob/ALcs1a6EBAAAAJQAAAFEBAAAAAAoAAABiaW4uMDAwMDAyAgpVnC"
        "3LNWuhAQAAACUAAAB2AQAAAAAKAAAAYmluLjAwMDAwMwzM6hBGpRhqogEAAAAqAAAAoAEAAAgAAQAAAAAAAAAFAAAADBALAAAAABxOh4FGpRhqoAEAAAA8AAAAAAAAAAAASU5TRVJUIElOVE8gc2hv"
        "cC50IFZBTFVFUyAoNSwgJ2ZpdmUnKf53nVVGpRhqEwEAAAAuAAAAAAAAAAAAEgAAAAAAAQAEc2hvcAABdAACA/wBAgKIjJjjRqUYahcBAAAALAAAAAAAAAAAABIAAAAAAAEAAgP8BQAAAAQAZml2Zc"
        "NyTx9GpRhqEAEAAAAfAAAAVQIAAAAAJQAAAAAAAABMyt0P")), 1)}


def events(data: bytes) -> list[tuple[int, int, int, int]]:
    """(where, when, kind, length)"""
    out, at = [], 4
    while at < len(data):
        when, kind, _, length = struct.unpack_from("<IBII", data, at)
        out.append((at, when, kind, length))
        at += length
    return out


class Archive(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root = t.name
        for d in ("archive", "base"):
            os.mkdir(f"{self.root}/{d}")
        for name, data in REAL.items():
            self.put(name, data)

    def put(self, name: str, data: bytes, mtime: float | None = None) -> str:
        path = f"{self.root}/archive/{name}"
        Path(path).write_bytes(data)
        os.utime(path, (mtime or T0 + 100, mtime or T0 + 100))
        return path

    def base(self, sid: str = "20260528T202640Z", file: str = "bin.000001", pos: int = 4, done: float = T0 - 60) -> dict:
        os.makedirs(f"{self.root}/base/{sid}", exist_ok=True)
        rec = {"start_file": file, "start_pos": pos, "done": moments.iso(moments.at(done)), "done_epoch": done, "bytes": 10}
        Path(self.root, "base", sid, "backup.json").write_text(json.dumps(rec))
        return {"id": sid, **rec}


class ReadsAFile(Archive):
    def said(self, name: str, until: float | None = None) -> dict:
        return B.read(f"{self.root}/archive/{name}", until)

    def test_what_each_of_them_holds(self):
        one, two, three = (self.said(n) for n in sorted(REAL))
        self.assertEqual((one["had"], one["has"], one["last"], one["torn"], one["cut"]), ({}, {0: 3}, T0 + 20, False, False))
        self.assertEqual((two["had"], two["has"], two["last"]), ({0: 3}, {0: 9}, T0 + 60))
        self.assertEqual((three["had"], three["has"], three["last"], three["end"]), ({0: 9}, {0: 9, 5: 1}, T0 + 70, len(REAL["bin.000003"])))
        rotate = next(at for at, _, kind, _ in events(REAL["bin.000001"]) if kind == 4)
        self.assertEqual(one["end"], rotate, "the last transaction ends where the file's own last words begin")

    def test_a_transaction_that_began_before_and_went_on_after_is_not_taken(self):
        whole = self.said("bin.000001")
        for until, has, last in ((T0 + 21, {0: 3}, T0 + 20), (T0 + 20, {0: 2}, T0 + 1), (T0 + 10, {0: 2}, T0 + 1), (T0 + 1, {0: 1}, T0), (T0, {}, None)):
            with self.subTest(until=until - T0):
                got = self.said("bin.000001", until)
                self.assertEqual((got["has"], got["last"], got["cut"]), (has, last, until <= T0 + 20))
                self.assertLessEqual(got["end"], whole["end"])
        self.assertEqual([self.said("bin.000002", T0 + s)["has"] for s in (40, 41)], [{0: 5}, {0: 7}], "MyISAM's transactions end with COMMIT in words")
        data = REAL["bin.000002"]
        end = next(at + length for at, _, kind, length in events(data) if kind == 38)
        self.put("bin.000002", data[:end])
        self.assertEqual((self.said("bin.000002")["has"], self.said("bin.000002")["torn"]), ({0: 6}, False), "and a prepared one with an event of its own")

    def test_nothing_is_taken_that_was_committed_after_the_moment_whatever_time_it_says(self):
        """SET timestamp, or a clock that was put back: what follows the first late one was committed later."""
        data, seen = bytearray(REAL["bin.000002"]), 0
        for at, when, _, _ in events(data):
            if when == T0 + 60:
                struct.pack_into("<I", data, at, T0 + 5)
                seen += 1
        self.assertGreater(seen, 2)
        self.put("bin.000002", bytes(data))
        self.assertEqual(self.said("bin.000002", T0 + 50)["has"], {0: 7})
        self.assertEqual(self.said("bin.000002", T0 + 51)["has"], {0: 9})

    def test_a_file_that_was_cut_off_ends_with_its_last_whole_transaction(self):
        data = REAL["bin.000001"]
        ends = {0: {}}
        for i, (at, _, kind, length) in enumerate(events(data)):
            if kind in (2, 16):
                ends[at + length] = {0: len(ends)}
        for size in range(4, len(data)):
            self.put("bin.000001", data[:size])
            got = self.said("bin.000001")
            want = max(e for e in ends if e <= size)
            self.assertEqual((got["has"], got["end"]), (ends[want], want or 4), size)
            clean = any(size == at for at, *_ in events(data)) or size == 4
            began = [at for at, _, kind, _ in events(data) if kind == 162 and at < size]
            self.assertEqual(got["torn"], not clean or bool(began) and want <= began[-1], size)

    def test_what_is_no_log(self):
        for data in (b"", b"\xfeb", b"hello world, this is no log", b"\0" * 400):
            self.put("bin.000009", data)
            self.assertEqual((self.said("bin.000009")["torn"], self.said("bin.000009")["has"]), (True, {}), data[:10])
        self.put("bin.000009", b"\xfebin" + struct.pack("<IBIIIH", 1, 2, 1, 5, 5, 0) + b"x" * 40)          # an event shorter than its own head
        self.assertTrue(self.said("bin.000009")["torn"])
        os.unlink(f"{self.root}/archive/bin.000009")
        os.symlink("/etc/passwd", f"{self.root}/archive/bin.000009")
        self.assertRaises(OSError, self.said, "bin.000009")
        self.assertNotIn("bin.000009", [n for n, _, _ in B.segments(self.root)])


class Plan(Archive):
    def plan(self, base: dict, until: float | None = None) -> dict:
        return B.replay_plan(self.root, base, until)

    def test_every_file_from_the_base_on(self):
        ends = {n: B.read(f"{self.root}/archive/{n}")["end"] for n in REAL}
        self.assertEqual(self.plan(self.base()), {"legs": [(sorted(REAL), 4, ends["bin.000003"])], "hand": [], "last": T0 + 70, "at": {0: 9, 5: 1}, "torn": False})
        self.assertEqual(self.plan(self.base(file="bin.000002", pos=379))["legs"], [(["bin.000002", "bin.000003"], 379, ends["bin.000003"])])
        self.assertEqual(self.plan(self.base(), T0 + 21)["legs"], [(["bin.000001"], 4, ends["bin.000001"])], "what the next file has is all later")
        at_its_end = self.plan(self.base(file="bin.000003", pos=ends["bin.000003"]))
        self.assertEqual((at_its_end["legs"], at_its_end["last"]), ([], None), "nothing was written since the base")

    def test_a_file_that_is_gone_or_was_cut_off_in_the_middle_is_a_hole(self):
        base = self.base()
        os.rename(f"{self.root}/archive/bin.000002", f"{self.root}/away")
        self.assertEqual(self.plan(base)["legs"][0][0], ["bin.000001"], "never past it")
        os.rename(f"{self.root}/away", f"{self.root}/archive/bin.000002")
        self.put("bin.000002", REAL["bin.000002"][:900])
        with self.assertRaisesRegex(moments.PitrError, "does not go on from bin.000002 to bin.000003: transactions are missing"):
            self.plan(base)
        self.assertEqual(self.plan(base, T0 + 31)["last"], T0 + 30, "before that it can be had")

    def test_a_crash_in_the_middle_of_a_write_is_no_hole(self):
        """The engine died while it wrote a transaction that nobody was told of. The next file goes on from the last whole one."""
        self.put("bin.000001", REAL["bin.000001"] + REAL["bin.000003"][-150:-60])
        self.assertTrue(B.read(f"{self.root}/archive/bin.000001")["torn"])
        got = self.plan(self.base())
        self.assertEqual([files for files, _, _ in got["legs"]], [["bin.000001"], ["bin.000002", "bin.000003"]], "a thread that reads on into it stops with an error")
        self.assertEqual(got["at"], {0: 9, 5: 1})

    def test_the_spans_of_the_archive(self):
        self.base(done=T0 - 60)
        self.assertEqual([(s["from"], s["to_epoch"]) for s in B.spans(self.root)], [(moments.iso(moments.at(T0 - 60)), T0 + 100)])
        os.unlink(f"{self.root}/archive/bin.000002")
        self.assertRaisesRegex(moments.PitrError, "", B.reachable, self.root, moments.at(T0 + 200))


class Stage(Archive):
    """An engine that only remembers what it was told."""

    def setUp(self):
        super().setUp()
        self.svc = {"name": "main", "kind": "mariadb", "container": "paas-svc-main", "volume": "paas-svc-main-data", "image": "db@sha256:1", "memory": "256m", "version": "12.3.4", "databases": {}}
        self.ran, self.said, self.events, self.args, self.asked = [], [], [], ["mariadbd"], {}
        self.S = mock.Mock(ServiceError=services.ServiceError, mb=lambda p, m: 256, secret_dir=lambda ctx: Path("/k"), _open=lambda p, ctx, f: "secret\n",
                           load=lambda ctx, name: json.loads(json.dumps(self.svc)) if name == "main" else None, save=lambda p, ctx, svc: self.svc.update(json.loads(json.dumps(svc))) or
                           [self.svc.pop(k) for k in set(self.svc) - set(svc)])
        self.p = SimpleNamespace(PctlError=pctl.PctlError, run=self.run_, iso=lambda: "2026-05-28T20:26:40Z", container_running=lambda c: True, in_broker=lambda: False, now=time.time)
        self.ctx = SimpleNamespace(event=lambda kind, **kw: self.events.append((kind, kw)), state=Path(self.root))
        for obj, name, new in ((moments, "mount", lambda p, svc: self.root), (B, "_mount", lambda p, svc: self.root), (moments, "started_with", lambda p, svc: self.args),
                               (B, "_recreate", self.again), (moments, "init_volume", lambda p, name, kind, image, uid: f"paas-svc-{name}-wal"), (moments, "set_aside", self.aside),
                               (mariadb, "sql", self.sql), (mariadb, "rows", self.rows), (B.clock, "doubt", lambda p, ctx: None)):
            m = mock.patch.object(obj, name, new)
            m.start()
            self.addCleanup(m.stop)
        self.order = []

    def run_(self, cmd, **kw):
        self.ran.append((cmd, kw))
        if "--entrypoint" in cmd and cmd[-3] == "base":                      # what the container leaves behind
            d = Path(self.root, "base", cmd[-2].rsplit("/", 1)[1])
            d.mkdir()
            (d / "base.mb.gz").write_bytes(b"x" * 50)
            (d / "mariadb_backup_info").write_text("uuid = 1\nbinlog_pos = filename 'bin.000003', position '379', GTID of the last change '0-1-9'\n")
            self.order.append("base")
        if cmd[:3] == ["docker", "exec", "-i"] and "backup.json" in cmd[-1]:
            Path(self.root, "base", cmd[-1].split("/base/")[1].split("/")[0], "backup.json").write_text(kw["input"])
        if cmd[:2] == ["docker", "exec"] and "rm" in cmd and "/base/" in cmd[-1]:
            import shutil
            shutil.rmtree(Path(self.root, "base", cmd[-1].rsplit("/", 1)[1]))
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    def again(self, S, p, ctx, svc):
        self.order.append("engine")
        _, more = B.run_extra(svc)
        self.args = ["mariadbd", *(f"--{k.replace('_', '-')}={v}" for k, v in more.items())]

    def aside(self, p, name, image, uid):
        self.order.append("aside")
        return "before"

    def sql(self, p, c, text, db="", timeout=60, raw=False):
        self.said.append(text)
        return ""

    def rows(self, p, c, text, db="", timeout=60):
        return self.asked["rows"]


class Service(Stage):
    """On, off, the nightly care, the status."""

    def test_on_and_what_a_change_of_the_days_does_not_restart(self):
        got = B.enable(self.S, self.p, self.ctx, "main", 3)
        self.assertEqual((self.order, got["restarted"], got["keep_days"], self.svc["pitr"]["on"]), (["aside", "engine", "base"], True, 3, True))
        self.assertIn("--log-bin=/wal/archive/bin", self.args)
        self.assertEqual({"--sync-binlog=1", "--binlog-format=ROW", "--binlog-gtid-index=OFF"} - set(self.args), set())
        cmd, kw = next((c, k) for c, k in self.ran if c[-3] == "base")
        self.assertEqual((cmd[cmd.index("--network") + 1], cmd[cmd.index("--memory") + 1], "paas-svc-main-data:/data:ro" in cmd), ("container:paas-svc-main", "256m", True))
        self.assertTrue("secret" in kw["input"] and not any("secret" in x for x in cmd), "the password goes over the input")
        self.assertEqual({k: self.svc["pitr"]["last_base"][k] for k in ("start_file", "start_pos", "version")}, {"start_file": "bin.000003", "start_pos": 379, "version": "12.3.4"})
        self.order.clear()
        got = B.enable(self.S, self.p, self.ctx, "main", 14)
        self.assertEqual((self.order, got["restarted"], self.svc["pitr"]["keep_days"], got["base"]["kept"]), ([], False, 14, True))

    def test_what_was_written_while_it_was_off_is_in_no_log(self):
        B.enable(self.S, self.p, self.ctx, "main")
        off = B.disable(self.S, self.p, self.ctx, "main")
        self.assertEqual((off["on"], self.args, off["volume_kept"]), (False, ["mariadbd"], "paas-svc-main-wal"))
        self.order.clear()
        B.enable(self.S, self.p, self.ctx, "main")
        self.assertEqual(self.order, ["aside", "engine", "base"], "the numbers of the files alone would say that nothing is missing")
        with self.assertRaisesRegex(moments.PitrError, "is not on"):
            self.svc["pitr"] = {"on": False}
            self.args = ["mariadbd"]
            B.disable(self.S, self.p, self.ctx, "main")

    def test_a_base_that_failed_leaves_nothing_and_says_so(self):
        self.svc["pitr"] = {"on": True}
        os.mkdir(f"{self.root}/base/20260501T000000Z")                    # of a run that was cut off: no record
        self.base()
        self.p.run = lambda cmd, **kw: SimpleNamespace(returncode=1, stdout="", stderr="[ERROR] no space left") if "--entrypoint" in cmd else self.run_(cmd, **kw)
        with self.assertRaisesRegex(moments.PitrError, "main: base backup failed: .*no space left"):
            B.base_backup(self.S, self.p, self.ctx, "main")
        self.assertEqual((os.listdir(f"{self.root}/base"), self.events[-1][0]), (["20260528T202640Z"], "service.pitr_failed"))

    def test_the_nightly_care_keeps_what_the_oldest_kept_base_needs(self):
        now, self.svc["pitr"] = time.time(), {"on": True, "keep_days": 3}
        self.base("20260505T000000Z", "bin.000001", done=now - 10 * 86400)
        self.base("20260510T000000Z", "bin.000002", done=now - 4 * 86400)
        self.base("20260514T000000Z", "bin.000003", done=now - 3600)
        got = B.maintain(self.S, self.p, self.ctx, "main")
        self.assertEqual((got["base"], got["bases_removed"]), (None, ["20260505T000000Z"]), "the one of four days ago reaches the moment three days ago")
        self.assertEqual(self.said, ["PURGE BINARY LOGS TO 'bin.000002';"], "the engine takes them away: it has a list of them")
        self.said.clear()
        with mock.patch.object(B.clock, "doubt", lambda p, ctx: "the clock went back"):
            self.assertIn("kept_all", B.maintain(self.S, self.p, self.ctx, "main"))
        self.assertEqual(self.said, [])
        self.svc["stopped"] = {"ts": "x"}
        self.assertEqual(B.maintain(self.S, self.p, self.ctx, "main"), {"skipped": True})

    def test_the_status_asks_the_engine_and_the_archive(self):
        self.svc["pitr"] = {"on": True, "keep_days": 3}
        self.base(done=time.time() - 60)
        for name in REAL:
            os.utime(f"{self.root}/archive/{name}")
        self.asked["rows"] = [["1", "/wal/archive/bin", "1"], ["bin.000003", "597", "", ""]]
        st = B.status(self.S, self.p, self.ctx, "main")
        self.assertEqual((st["writing"], st["now_in"], st["findings"], st["window"]["segments"]), (True, "bin.000003", [], 3))
        for settings in (["0", "", "0"], ["1", "/data/db/bin", "1"], ["1", "/wal/archive/bin", "0"]):
            self.asked["rows"] = [settings]
            self.assertEqual([(f["severity"], f["title"]) for f in B.status(self.S, self.p, self.ctx, "main")["findings"]], [("high", "The engine writes no log")], settings)
        os.unlink(f"{self.root}/archive/bin.000002")
        self.asked["rows"] = [["1", "/wal/archive/bin", "1"]]
        for name in ("bin.000001", "bin.000003"):
            os.utime(f"{self.root}/archive/{name}", (time.time() - 45,) * 2 if name == "bin.000001" else None)
        self.base(sid="20260601T000000Z", file="bin.000003", done=time.time() - 30)
        self.assertTrue(any("missing" in json.dumps(f) for f in B.status(self.S, self.p, self.ctx, "main")["findings"]))

    def test_a_file_that_was_finished_while_the_folder_was_read(self):
        """The listing had the next one and not this one yet: looked at once more before anybody is woken."""
        self.base(done=time.time() - 600)
        whole, seen = B.segments(self.root), []

        def parts(root):
            seen.append(1)
            return [x for x in whole if len(seen) > 2 or x[0] != "bin.000002"]
        spans = lambda root: moments.spans({B.number(n): at for n, at, _ in parts(root)}, moments.bases(root), B._start)  # noqa: E731
        got = moments.window(self.root, parts, spans)
        self.assertEqual(("beyond" in got, got["segments"]), (False, 3))

    def test_a_lost_part_after_the_newest_base_is_told_and_ends_with_a_new_one(self):
        """Nothing said it: until the next night everything written after it was beyond every restore."""
        self.svc["pitr"] = {"on": True, "keep_days": 3}
        now = time.time()
        self.base(done=now - 600)
        for i, name in enumerate(sorted(REAL)):
            os.utime(f"{self.root}/archive/{name}", (now - 300 + 60 * i,) * 2)
        self.asked["rows"] = [["1", "/wal/archive/bin", "1"]]
        self.assertNotIn("beyond", B.window(self.root))
        self.assertIsNone(B.maintain(self.S, self.p, self.ctx, "main")["base"])
        os.unlink(f"{self.root}/archive/bin.000002")
        said = B.status(self.S, self.p, self.ctx, "main")["findings"]
        self.assertEqual([(f["severity"], f["title"], f["action"][:27]) for f in said], [("high", "What is written now cannot be brought back to a moment", "pctl service pitr main base")])
        with self.assertRaisesRegex(moments.PitrError, "the archive ends at .*: a part of the log after that is missing"):
            B.reachable(self.root, moments.at(now - 100))
        self.assertIsNotNone(B.maintain(self.S, self.p, self.ctx, "main")["base"])
        self.assertEqual([f["title"] for f in B.status(self.S, self.p, self.ctx, "main")["findings"]], ["The point-in-time window has a hole"], "an older one no longer matters as much")

    def test_no_copy_takes_the_place_of_a_live_database(self):
        self.svc.update(pitr={"on": True}, databases={"shop": {"role": "shop_production"}})
        with self.assertRaisesRegex(moments.PitrError, "cannot give a database another name.*pctl service restore main --to 2026-01-01T00:00:00Z --replace --confirm main"):
            B.restore(self.S, self.p, self.ctx, "main", "2026-01-01T00:00:00Z", database="shop", replace=True, confirm="shop")
        for bad, said in ((dict(to="2099-01-01T00:00:00Z"), "in the future"), (dict(to="2026-01-01T00:00:00Z", database="other"), "has no database 'other'"),
                          (dict(to="yesterday"), "")):
            with self.assertRaisesRegex(moments.PitrError, said):
                B.restore(self.S, self.p, self.ctx, "main", **bad)


class Replays(Stage):
    """What the engine that recovers is told, and what it has to say in the end."""

    RUN = ["docker", "run", "-d", "--name", "tmp", "--network", "none"]

    def setUp(self):
        super().setUp()
        self.svc["pitr"] = {"on": True}
        self.states = []
        self.p.redact = lambda text: text
        self.gtid, self.free, self.logs = "0-1-9,5-1-1", "900", ""
        for name, new in (("ready", lambda p, c, wait=0: None), ("upgraded", lambda p, c: False)):
            m = mock.patch.object(mariadb, name, new)
            m.start()
            self.addCleanup(m.stop)
        m = mock.patch.object(B.making, "remove", lambda p, containers, volumes: self.order.append("removed"))
        m.start()
        self.addCleanup(m.stop)

    def rows(self, p, c, text, db="", timeout=60):
        if "gtid_slave_pos" in text:
            return [[self.gtid]]
        if "ENGINE = 'MEMORY'" in text:
            return [["shop", "fast"]]
        return [self.states.pop(0)]

    def run_(self, cmd, **kw):
        r = super().run_(cmd, **kw)
        if "df" in cmd:
            r.stdout = f"Filesystem 1048576-blocks Used Available Capacity Mounted on\n/dev/vda1 1000 100 {self.free} 10% /data\n"
        if cmd[:2] == ["docker", "logs"]:
            r.stderr = self.logs
        return r

    def recover(self, target=None):
        return B.recover(self.S, self.p, self.svc, "", target, "vol", [], self.RUN, 600)

    def test_the_engines_own_thread_reads_the_files(self):
        self.base()
        end = len(REAL["bin.000003"])
        self.states = [["Yes", "0", "", "bin.000002", "900"], ["Yes", "0", "", "bin.000003", str(end)], ["No", "0", "", "bin.000003", str(end)]]
        with mock.patch.object(B.time, "sleep", lambda s: None):
            got = self.recover()
        self.assertEqual((got["base"], got["replayed_until"], "unusable" in got), ("20260528T202640Z", moments.iso(moments.at(T0 + 70)), False))
        self.assertEqual(self.said[0].split("\n"), ["CHANGE MASTER TO MASTER_HOST='none', MASTER_USE_GTID=no, RELAY_LOG_FILE='bin.000001', RELAY_LOG_POS=4;",
                                                    f"START SLAVE SQL_THREAD UNTIL RELAY_LOG_FILE='bin.000003', RELAY_LOG_POS={end};"])
        self.assertEqual(self.said[1:], ["STOP SLAVE SQL_THREAD;", "RESET SLAVE ALL; SET GLOBAL gtid_slave_pos = ''; UPDATE mysql.event SET status = 'ENABLED' WHERE status = "
                                         "'SLAVESIDE_DISABLED';"], "with nothing after the end it waits for more")
        engine = next(c for c, _ in self.ran if "--server-id=2" in c)
        self.assertTrue({"--skip-networking=ON", "--event-scheduler=OFF", "--skip-slave-start", "paas-svc-main-wal:/wal:ro"} <= set(engine))
        unpack = next(c for c, _ in self.ran if "unpack" in c)
        self.assertEqual(unpack[-4:], ["/wal/archive", *sorted(REAL)])

    WIDE = "Error 'Can't create table `shop`.`wide` (errno: 185 \"Too many columns\")' on query. Default database: 'shop'. Query: 'CREATE TABLE wide"

    def test_what_one_app_wrote_and_no_replica_takes_does_not_stop_the_others(self):
        """R15-104: `SET default_storage_engine = MyISAM` and a table of 1,100 columns, and no database of the service came back to any later moment."""
        self.base()
        end = str(len(REAL["bin.000003"]))
        self.states = [["No", "1005", self.WIDE, "bin.000002", "900"], ["No", "0", "", "bin.000003", end]]
        got = self.recover()
        self.assertEqual(got["left_out"], [f"{self.WIDE} (bin.000002, 900)"], "by name")
        self.assertEqual(self.said[1], f"SET GLOBAL sql_slave_skip_counter = 1; START SLAVE SQL_THREAD UNTIL RELAY_LOG_FILE='bin.000003', RELAY_LOG_POS={end};")
        self.assertEqual(self.said[2][:16], "RESET SLAVE ALL;", "once")
        for why, prepare in (("the disk is full", lambda: setattr(self, "free", "63")), ("it refuses everything", lambda: self.states.extend([self.states[0]] * B.REFUSED))):
            self.states, self.free = [["No", "1005", self.WIDE, "bin.000002", "900"]], "64"
            prepare()
            with self.subTest(why), self.assertRaisesRegex(moments.PitrError, "applied up to bin.000002, 900: Error 'Can't create table"):
                self.recover()
            self.assertEqual(self.states, [], "it is asked until then")

    def test_rows_that_were_not_there_are_named(self):
        """A table in memory is empty in every base: the first change of a row in it ended the replay for the whole service (R15-104)."""
        self.base()
        said = "2026-12-31  9:57:37 46 [Warning] Slave SQL: Could not execute {}_rows_v1 event on table {}; Can't find record in 'x', Error_code: 1032; handler error HA_ERR_KEY_NOT_FOUND;"
        done = [["No", "0", "", "bin.000003", str(len(REAL["bin.000003"]))]]
        for tables, want in (((), None), (("shop.fast",), None), (("shop.fast", "shop.t", "shop.t", "blog.a; b"), ["blog.a: 1 time the log", "shop.t: 2 times the log"])):
            self.logs, self.states = "\n".join(["2026-12-31 [Note] ready", *(said.format("Delete", t) for t in tables)]), list(done)
            got = self.recover().get("left_out")
            self.assertEqual(got and [x[:len(w)] for x, w in zip(got, want or [""] * 9)], want, got)
        engine = next(c for c, _ in self.ran if "--server-id=2" in c)
        self.assertTrue({"--slave-exec-mode=IDEMPOTENT", "--log-warnings=2"} <= set(engine))
        self.logs, self.states = "\n".join([said.format("Update", "shop.t")] * B.SAID), list(done)
        self.assertEqual([x[:28] for x in self.recover()["left_out"]], ["shop.t: 20000 times the log ", "the engine said more than wa"])

    def test_an_engine_that_stops_early_or_stands_elsewhere_is_no_success(self):
        self.base()
        end = len(REAL["bin.000003"])
        self.free = "10"
        self.states = [["No", "1032", "Could not execute Update_rows", "bin.000002", "900"]]
        with self.assertRaisesRegex(moments.PitrError, "applied up to bin.000002, 900: Could not execute Update_rows"):
            self.recover()
        self.states = [["No", "0", "", "bin.000002", "900"]]
        with self.assertRaisesRegex(moments.PitrError, f"not to bin.000003, {end}"):
            self.recover()
        self.states, self.gtid = [["No", "0", "", "bin.000003", str(end)]], "0-1-8,5-1-1"
        with self.assertRaisesRegex(moments.PitrError, "the engine stands at"):
            self.recover()

    def test_a_base_that_cannot_be_read_is_not_the_end(self):
        self.base("20260528T192640Z", "bin.000001", 4, T0 - 100)
        self.base("20260528T202639Z", "bin.000002", 379, T0 + 25)
        end = len(REAL["bin.000003"])
        self.states = [["No", "0", "", "bin.000003", str(end)]]
        real = self.p.run

        def run(cmd, **kw):
            if any("20260528T202639Z" in x for x in cmd) and "unpack" in cmd:
                raise pctl.PctlError("gzip: invalid compressed data")
            return real(cmd, **kw)
        self.p.run = run
        got = self.recover()
        self.assertEqual((got["base"], self.order), ("20260528T192640Z", ["removed"]))
        self.assertIn("20260528T202639Z: gzip: invalid", got["unusable"][0])

    def test_nothing_to_start_from(self):
        with self.assertRaisesRegex(moments.PitrError, "no finished base backup"):
            self.recover()


if __name__ == "__main__":
    unittest.main()
