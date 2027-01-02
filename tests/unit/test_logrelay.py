"""Each container has a share of the journal of its own (pctl/logshare.py, pctl/logrelay.py; docs/adr/0010): R15-35.

Up to 0.27 all containers wrote through Docker's journald driver, one sender for journald: beside one that wrote 200,000 lines at once another
kept 132 of its 400 on a lab server (tests/realistic/log_share_e2e.py). Here the relay runs against a stand-in for the engine, which answers as
the real one was seen to (framed, a time before each piece, `since` counted in), and a socket in the place of the journal's."""
import contextlib
import http.server
import io
import json
import queue
import random
import re
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
import urllib.parse
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import jobs  # noqa: E402
import logrelay  # noqa: E402
import logshare  # noqa: E402
import pctl  # noqa: E402
import services  # noqa: E402
import supabase  # noqa: E402

TAG = "paas/shop/production/web"


def at(n: int) -> str:
    """The engine's time of the n-th line."""
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(1798224000 + n // 1000)) + f".{n % 1000:03d}000001Z"


def frame(text: str | bytes, ts: str = "", err: bool = False) -> bytes:
    data = (f"{ts} ".encode() if ts else b"") + (text if isinstance(text, bytes) else text.encode())
    return struct.pack(">BxxxI", 2 if err else 1, len(data)) + data


class Engine:
    """Of Docker's API what the relay asks: containers by id, their lines, and who starts."""

    def __init__(self, test: unittest.TestCase) -> None:
        self.box, self.asked, self.events = {}, [], []
        self.end, self.more = threading.Event(), threading.Condition()
        t = tempfile.TemporaryDirectory()
        test.addCleanup(t.cleanup)
        self.path, self.journal, engine = f"{t.name}/docker.sock", f"{t.name}/journal", self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a) -> None:
                pass

            def address_string(self) -> str:
                return ""

            def do_GET(self) -> None:
                u = urllib.parse.urlsplit(self.path)
                engine.answer(self, u.path, dict(urllib.parse.parse_qsl(u.query)))

        class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
            daemon_threads = True

            def handle_error(self, *a) -> None:
                pass                                                 # whoever asked has gone

        self.server = Server(self.path, Handler)
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": .02}, daemon=True).start()
        self.heard = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.heard.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
        self.heard.bind(self.journal)
        self.got: queue.Queue[bytes] = queue.Queue()
        threading.Thread(target=self.reads, daemon=True).start()
        test.addCleanup(self.server.server_close)
        test.addCleanup(self.server.shutdown)
        test.addCleanup(self.end.set)
        test.addCleanup(self.hangs_up)

    def add(self, cid: str, *frames: bytes, tag: str = TAG, driver: str = "local", stay: bool = False, tty: bool = False, **labels) -> str:
        cid = (cid * 64)[:64]
        self.box[cid] = {"frames": list(frames), "stay": stay, "spec": {
            "Id": cid, "Name": f"/box-{cid[0]}", "Config": {"Image": "app:1", "Tty": tty, "Labels": {logshare.LABEL: tag, "paas.app": "shop", **labels}},
            "HostConfig": {"LogConfig": {"Type": driver}}}}
        return cid

    def says(self, cid: str, *frames: bytes) -> None:
        with self.more:
            self.box[cid]["frames"] += frames
            self.more.notify_all()

    def starts(self, cid: str, action: str = "start") -> None:
        with self.more:
            self.events.append({"Type": "container", "Action": action, "Actor": {"ID": cid}})
            self.more.notify_all()

    def answer(self, h, path: str, query: dict) -> None:
        self.asked.append((path, query))
        kind = path.rpartition("/")[2]
        cid = [*path.split("/"), ""][2]
        if kind not in ("events", "json") and cid not in self.box or kind == "json" and cid not in ("json", *self.box):
            h.send_error(404, "No such container")
            return
        h.send_response(200)
        h.end_headers()
        if path == "/events":
            self.stream(h, lambda: [json.dumps(e).encode() + b"\n" for e in self.events], lambda: True)
        elif path == "/containers/json":
            h.wfile.write(json.dumps([{"Id": c} for c in self.box]).encode())
        elif kind == "json":
            h.wfile.write(json.dumps(self.box[cid]["spec"]).encode())
        else:
            begun = [False]

            def due() -> list[bytes]:                                # as the engine: after the first that is not before `since` the times count no more
                out = []
                for f in self.box[cid]["frames"]:
                    ts = f[8:38].decode(errors="replace") if not self.box[cid]["spec"]["Config"]["Tty"] else f[:30].decode()
                    sec, _, nano = query["since"].partition(".")
                    begun[0] = begun[0] or ts >= time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(int(sec))) + f".{nano or '0':0<9}Z"
                    out.append(f if begun[0] else b"")
                return out
            self.stream(h, due, lambda: self.box[cid]["stay"])

    def stream(self, h, what, goes_on) -> None:
        sent = 0
        while True:
            with self.more:
                begun, new = sent, what()
                sent = len(new)
                if len(new) == begun:
                    if not goes_on() or self.end.is_set():
                        return
                    self.more.wait(.05)
                    continue
            h.wfile.write(b"".join(new[begun:]))
            h.wfile.flush()

    def reads(self) -> None:
        with self.heard:
            while data := self.heard.recv(1 << 20):
                self.got.put(data)

    def hangs_up(self) -> None:
        with contextlib.suppress(OSError), socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.sendto(b"", self.journal)

    def hear(self, n: int) -> list[dict]:
        """The next n records, as journald reads its native protocol."""
        out = []
        for _ in range(n):
            data, rec = self.got.get(timeout=5), {}
            while data:
                line, _, rest = data.partition(b"\n")
                k, eq, v = line.partition(b"=")
                if not eq:
                    size = struct.unpack("<Q", rest[:8])[0]
                    v, rest = rest[8:8 + size], rest[8 + size + 1:]
                assert k.decode() not in rec, k
                rec[k.decode()], data = v.decode(errors="replace"), rest
            out.append(rec)
        return out

    def silent(self) -> bool:
        try:
            self.got.get(timeout=.15)
            return False
        except queue.Empty:
            return True


class Relayed(unittest.TestCase):
    def setUp(self):
        self.engine, self.said, self.last = Engine(self), [], {}
        self.relay = self.make()

    def make(self, **kw):
        r = logrelay.Relay(self.engine.path, self.engine.journal, lambda *a, **k: self.said.append((a, k)),
                           lambda cid: self.last.get(cid, b"1970-01-01T00:00:00.000000000Z"), **kw)
        self.addCleanup(r.out.close)
        return r

    def serve(self, relay=None):
        with mock.patch.object(logrelay.subprocess, "run"):          # journalctl --sync
            threading.Thread(target=(relay or self.relay).serve, daemon=True).start()
            time.sleep(.05)


class Lines(Relayed):
    def test_a_line_arrives_with_what_dockers_driver_said_of_it(self):
        cid = self.engine.add("a", frame("hello\n", at(1)), frame("oh no\n", at(2), err=True), **{"paas.env": "production", "paas.release": "r1"})
        self.relay.one_pass(cid)
        out, err = self.engine.hear(2)
        self.assertEqual(out, {"PRIORITY": "6", "CONTAINER_ID": cid[:12], "CONTAINER_ID_FULL": cid, "CONTAINER_NAME": "box-a", "CONTAINER_TAG": TAG,
                               "SYSLOG_IDENTIFIER": TAG, "IMAGE_NAME": "app:1", "PAAS_APP": "shop", "PAAS_ENV": "production", "PAAS_RELEASE": "r1",
                               "SYSLOG_TIMESTAMP": at(1), "MESSAGE": "hello"})
        self.assertEqual((err["PRIORITY"], err["MESSAGE"]), ("3", "oh no"))

    def test_a_long_line_is_one_again(self):
        """Docker cuts it into pieces of 16 KB, each with the time; of two streams they come mixed."""
        cid = self.engine.add("a", frame("x" * 16384, at(1)), frame("err\n", at(2), err=True), frame("y" * 16384, at(3)), frame("z\n", at(4)), frame("next\n", at(5)))
        self.relay.one_pass(cid)
        err, long, after = self.engine.hear(3)
        self.assertEqual((err["MESSAGE"], after["MESSAGE"]), ("err", "next"))
        self.assertEqual((long["MESSAGE"], long["SYSLOG_TIMESTAMP"]), ("x" * 16384 + "y" * 16384 + "z", at(1)))

    def test_a_line_larger_than_a_record_goes_in_parts(self):
        cid = self.engine.add("a", *(frame("x" * 16384, at(i)) for i in range(6)), frame("\n", at(6)))
        self.relay.one_pass(cid)
        parts = [r["MESSAGE"] for r in self.engine.hear(2)] + ([] if self.engine.silent() else self.fail("a third part"))
        self.assertEqual("".join(parts), "x" * 6 * 16384)
        self.assertEqual(len(parts[0]), logrelay.PIECE)

    def test_a_line_without_end_does_not_fill_the_memory(self):
        cid = self.engine.add("a", *(frame("x" * 16384, at(i)) for i in range(40)), frame("end\n", at(41)), frame("next\n", at(42)))
        self.relay.one_pass(cid)
        got = self.engine.hear(logrelay.LINE // logrelay.PIECE + 2)
        self.assertEqual(got[-1]["MESSAGE"], "next")
        self.assertEqual(sum(len(r["MESSAGE"]) for r in got[:-1]), logrelay.LINE)

    def test_the_last_words_without_a_newline(self):
        cid = self.engine.add("a", frame("cut off", at(1)))
        self.relay.one_pass(cid)
        self.assertEqual(self.engine.hear(1)[0]["MESSAGE"], "cut off")

    def test_an_app_with_a_terminal(self):
        cid = self.engine.add("a", f"{at(1)} one\r\n".encode(), f"{at(2)} two\r\n".encode(), tty=True)
        self.relay.one_pass(cid)
        self.assertEqual([r["MESSAGE"] for r in self.engine.hear(2)], ["one", "two"])

    def test_what_an_app_writes_is_text(self):
        """It cannot name another app, another priority or the words of the platform."""
        evil = "x\rCONTAINER_TAG=paas/bank/production/web\0MESSAGE_ID=" + logshare.MARK
        cid = self.engine.add("a", frame(evil + "\n", at(1)), frame(b"\xff\xfe\n", at(2)), frame(f"y\nMESSAGE_ID={logshare.MARK}\n", at(3)), **{"paas.env": "production\nPRIORITY=0"})
        self.relay.one_pass(cid)
        one, two, three = self.engine.hear(3)
        self.assertEqual((one["MESSAGE"], one["CONTAINER_TAG"], one["PRIORITY"]), (evil, TAG, "6"))
        self.assertNotIn("MESSAGE_ID", one)
        self.assertNotIn("PAAS_ENV", one, "a label with a line of its own")
        self.assertEqual(two["MESSAGE"], "\ufffd\ufffd")
        self.assertEqual((three["MESSAGE"], three.get("MESSAGE_ID")), (f"y\nMESSAGE_ID={logshare.MARK}", None), "the engine cuts at each end of a line; if one came through, it is text too")

    def test_only_what_the_platform_gave_a_file(self):
        """A run writes to the journal itself: twice there otherwise. And a tag that is not the platform's names nobody."""
        for kw in ({"driver": "journald"}, {"driver": "json-file"}, {"tag": "sshd"}, {"tag": "paas/../x\n"}, {"tag": ""}):
            self.relay.one_pass(self.engine.add("b", frame("no\n", at(1)), **kw))
        self.assertFalse([p for p, _ in self.engine.asked if p.endswith("/logs")])


class Where(Relayed):
    def test_it_goes_on_after_the_last_line_the_journal_has(self):
        cid = self.engine.add("a", *(frame(f"{i}\n", at(i)) for i in range(1, 5)))
        self.last[cid] = at(2).encode()
        self.relay.one_pass(cid)
        self.assertEqual([r["MESSAGE"] for r in self.engine.hear(2)], ["3", "4"], "the engine counts the moment itself in")

    def test_lines_of_one_moment(self):
        cid = self.engine.add("a", *(frame(f"{i}\n", at(1)) for i in range(3)))
        self.relay.one_pass(cid)
        self.assertEqual([r["MESSAGE"] for r in self.engine.hear(3)], ["0", "1", "2"])

    def test_a_clock_that_was_set_back(self):
        """The times of the next lines are before the last one's: a server that starts with a wrong clock."""
        cid = self.engine.add("a", frame("before\n", at(9000)), frame("one\n", at(5)), frame("two\n", at(6)))
        self.last[cid] = at(9000).encode()
        self.relay.one_pass(cid)
        self.assertEqual([r["MESSAGE"] for r in self.engine.hear(2)], ["one", "two"])

    def test_started_again_it_goes_on_and_repeats_nothing(self):
        cid = self.engine.add("a", frame("one\n", at(1)))
        self.relay.one_pass(cid)
        self.engine.says(cid, frame("two\n", at(2)))
        with mock.patch.object(self.relay, "last", side_effect=AssertionError("the journal may not have it yet")):
            self.relay.one_pass(cid)
        self.assertEqual([r["MESSAGE"] for r in self.engine.hear(2)], ["one", "two"])

    def test_FIX_a_second_line_of_the_same_moment_is_not_the_one_it_has(self):
        """A8 of the review of 0.28.0: with the first of three lines of one moment in the journal, a relay that started again took all three for it."""
        cid = self.engine.add("a", *(frame(f"{t}\n", at(1), err=e) for t, e in (("one", False), ("two", True), ("three", False))), frame("later\n", at(2)))
        for last, want in (((at(1).encode(), 1), ["two", "three", "later"]), (at(1).encode(), ["two", "three", "later"]), ((at(1).encode(), 2), ["three", "later"]),
                           ((at(1).encode(), 3), ["later"]), ((at(1).encode(), 9), ["later"]), ((at(1).encode(), 0), ["one", "two", "three", "later"])):
            with self.subTest(last=last):
                relay = self.make()
                self.last[cid] = last
                relay.one_pass(cid)
                got = self.engine.hear(len(want))
                self.assertEqual([r["MESSAGE"] for r in got], want)
                self.assertEqual([r.get("PAAS_SEQ", "1") for r in got], [{"one": "1", "two": "2", "three": "3", "later": "1"}[x] for x in want])
                self.assertTrue(self.engine.silent())
        self.assertNotIn("PAAS_SEQ", got[0], "the first of its moment, which nearly all are, says nothing of it")

    def killed(self, frames: list[bytes], rng: random.Random | None = None, after: tuple[int, ...] = ()) -> tuple[list[bytes], int]:
        """Everything the journal got, in its order, of a container whose relay was killed at any record and started again each time; and how often it was."""
        cid, kept, times, left = "a" * 64, [], 0, list(after)
        meta = {"Id": cid, "Name": "/x", "Config": {"Labels": {logshare.LABEL: TAG}}, "HostConfig": {"LogConfig": {"Type": "local"}}}

        def ask(_docker, path, since="", **_):
            if path.endswith("/json"):
                return io.BytesIO(json.dumps(meta).encode())
            first = next((i for i, f in enumerate(frames) if logrelay._since(f[8:38]) >= since), len(frames))      # (as Engine.answer)
            return io.BytesIO(b"".join(frames[first:]))

        def first(*asked):
            if "-r" not in asked:
                return {}
            return {k: v for k, _, v in (x.partition("=") for x in kept[-1].partition(b"MESSAGE\n")[0].decode().splitlines())} if kept else {}
        while True:
            relay = logrelay.Relay(log=None)
            relay.out.close()
            n = left.pop(0) if left else rng.randint(0, 9) if rng and times < 50 else 10 ** 9

            def say(data, room=[n]):                                  # noqa: B006 - one for each relay
                if not room[0]:
                    raise KeyboardInterrupt
                room[0] -= 1
                kept.append(data)
            relay.say = say
            with mock.patch.object(logrelay, "_ask", ask), mock.patch.object(logrelay, "_first", first):
                try:
                    relay.one_pass(cid)
                    return [r.partition(b"MESSAGE\n")[2][8:-1] for r in kept], times
                except KeyboardInterrupt:
                    times += 1

    def test_killed_at_any_line_it_loses_none_and_repeats_none(self):
        """Any row of moments, many of them with several lines: whenever the relay is killed, each line is in the journal once, and in its place."""
        rng, killed = random.Random(8), 0
        for _ in range(150):
            t, frames = 1, []
            for i in range(rng.randint(1, 40)):
                t += rng.choice((0, 0, 1, 2000))
                frames.append(frame(f"{i}\n", at(t), err=rng.random() < .3))
            got, n = self.killed(frames, rng)
            killed += n
            self.assertEqual(got, [str(i).encode() for i in range(len(frames))])
        self.assertGreater(killed, 300)

    def test_a_clock_that_goes_back_repeats_lines_and_loses_none(self):
        rng = random.Random(9)
        for _ in range(150):
            t, frames = 5000, []
            for i in range(rng.randint(1, 30)):
                t += rng.choice((0, 1, 1, 1, 1, -700))
                frames.append(frame(f"{i}\n", at(t)))
            got = self.killed(frames, rng)[0]
            self.assertEqual(list(dict.fromkeys(got)), [str(i).encode() for i in range(len(frames))])

    def test_FIX_killed_between_two_parts_of_a_line(self):
        """A line of 120 KB is three records. With the first of them in the journal the line counted as through, and its rest was lost."""
        long = [frame("a" * 16384, at(1)) for _ in range(7)] + [frame("b\n", at(1))]
        for before in ([], [frame("x\n", at(1))]):
            whole = self.killed([*before, *long, frame("next\n", at(1))])[0]
            self.assertEqual([len(x) for x in whole[len(before):]], [logrelay.PIECE, logrelay.PIECE, 7 * 16384 + 1 - 2 * logrelay.PIECE, 4])
            for k in range(len(whole)):
                got, n = self.killed([*before, *long, frame("next\n", at(1))], after=(k,))
                self.assertEqual(n, 1)
                inside = k - len(before)
                self.assertEqual(got, whole[:k] + whole[len(before) if 0 < inside < 3 else k:], "the line that was begun from its beginning, and nothing else twice")

    def test_what_could_not_be_said_is_not_dealt_with(self):
        cid = self.engine.add("a", frame("one\n", at(1)), frame("two\n", at(2)))
        with mock.patch.object(self.relay, "say", side_effect=[None, OSError("no memory")]), self.assertRaises(OSError):
            self.relay.one_pass(cid)
        self.relay.one_pass(cid)
        self.assertEqual(self.engine.hear(1)[0]["MESSAGE"], "two")
        self.assertTrue(self.engine.silent())

    def ask(self, *answers: str) -> tuple[bytes, int]:
        asked = []

        def popen(cmd, **kw):
            asked.append(cmd)
            p = mock.MagicMock()
            p.__enter__.return_value.stdout.readline.return_value = answers[len(asked) - 1].encode()
            return p
        with mock.patch.object(logrelay.subprocess, "Popen", popen):
            got = logrelay.newest("c" * 64)
        self.assertIn("CONTAINER_ID_FULL=" + "c" * 64, asked[0])
        self.assertIn("-r", asked[0], "the newest")
        self.assertIn("--output-fields=SYSLOG_TIMESTAMP,PAAS_SEQ", asked[0])
        return got

    def test_the_journal_says_how_far_it_came(self):
        self.assertEqual(self.ask(json.dumps({"SYSLOG_TIMESTAMP": at(7)}) + "\n"), (at(7).encode(), 1))
        for said, n in (("3", 3), ("0", 0), ("-1", 1), ("x", 1), ("\u0663", 1), ("9" * 10, 1), (["2", "3"], 1), (None, 1)):
            self.assertEqual(self.ask(json.dumps({"SYSLOG_TIMESTAMP": at(7), "PAAS_SEQ": said}) + "\n"), (at(7).encode(), n), said)

    def test_of_a_container_it_has_nothing_of_only_what_is_newer_than_the_journal(self):
        """A quiet one's lines went with the oldest file: they were there once, and would come again as news."""
        self.assertEqual(self.ask("", json.dumps({"__REALTIME_TIMESTAMP": "1798224000123456"}) + "\n"), (b"2026-12-25T18:40:00.000000000Z", 0))
        self.assertEqual(self.ask(json.dumps({"SYSLOG_TIMESTAMP": ["x"]}) + "\n", ""), (b"1970-01-01T00:00:00.000000000Z", 0), "an empty journal")


class Shares(Relayed):
    def share(self):
        return logrelay.Share(burst=5, window=.4)

    def test_the_one_that_floods_loses_its_own_lines_only(self):
        self.relay = self.make(share=self.share)
        loud = self.engine.add("a", *(frame(f"loud {i}\n", at(i)) for i in range(50)))
        quiet = self.engine.add("b", *(frame(f"quiet {i}\n", at(i)) for i in range(5)), tag="paas/blog/production/web")
        self.serve()
        got = self.engine.hear(11)
        self.assertEqual([r["MESSAGE"] for r in got if r["CONTAINER_ID_FULL"] == quiet], [f"quiet {i}" for i in range(5)])
        mine = [r for r in got if r["CONTAINER_ID_FULL"] == loud]
        self.assertEqual([r["MESSAGE"] for r in mine[:5]], [f"loud {i}" for i in range(5)])
        note = mine[5]
        self.assertEqual((note["MESSAGE_ID"], note["PAAS_DROPPED"], note["CONTAINER_TAG"], note["PRIORITY"]), (logshare.MARK, "45", TAG, "4"))
        self.assertIn("docker logs box-a", note["MESSAGE"])
        self.assertFalse(note["MESSAGE"].startswith("-- "), "pctl logs takes those for journalctl's own")
        self.assertEqual((note["SYSLOG_TIMESTAMP"], note.get("PAAS_SEQ")), (at(49), None), "a relay that starts again goes on after the last line counted")
        self.assertTrue(self.engine.silent(), "once")

    def test_lines_of_one_moment_that_were_counted_do_not_come_again(self):
        self.relay = self.make(share=self.share)
        cid = self.engine.add("a", *(frame(f"{i}\n", at(1)) for i in range(9)))
        self.serve()
        note = self.engine.hear(6)[5]
        self.assertEqual((note["PAAS_DROPPED"], note["SYSLOG_TIMESTAMP"], note["PAAS_SEQ"]), ("4", at(1), "9"))
        self.last[cid] = (note["SYSLOG_TIMESTAMP"].encode(), int(note["PAAS_SEQ"]))
        self.engine.says(cid, frame("after\n", at(1)))
        self.make(share=self.share).one_pass(cid)
        self.assertEqual(self.engine.hear(1)[0]["MESSAGE"], "after")

    def test_each_stream_has_its_own(self):
        self.relay = self.make(share=self.share)
        cid = self.engine.add("a", *(frame(f"{i}\n", at(i)) for i in range(9)), frame("error\n", at(10), err=True))
        self.relay.one_pass(cid)
        self.assertEqual([r["MESSAGE"] for r in self.engine.hear(6)], ["0", "1", "2", "3", "4", "error"])

    def test_the_number_stands_before_the_first_line_after_them(self):
        self.relay = self.make(share=self.share)
        cid = self.engine.add("a", *(frame(f"{i}\n", at(i)) for i in range(9)))
        self.relay.one_pass(cid)
        time.sleep(.45)
        self.engine.says(cid, frame("after\n", at(20)))
        self.relay.one_pass(cid)
        got = self.engine.hear(7)
        self.assertEqual((got[5].get("PAAS_DROPPED"), got[6]["MESSAGE"]), ("4", "after"))

    def test_counted_exactly_by_two(self):
        """The follower and the one that waits for a flood's end ask in the same moment; what is missing is said once."""
        class Slow(logrelay.Share):
            @property
            def over(self):
                n = self._over
                time.sleep(.05)
                return n

            @over.setter
            def over(self, n):
                self._over = n
        s = Slow(burst=5, window=1)
        s.over, said = 7, []
        both = [threading.Thread(target=lambda: said.append(s.take(100.0, 0)[1])) for _ in range(2)]
        for t in both:
            t.start()
        for t in both:
            t.join()
        self.assertEqual(sum(said), 7)

    def test_a_flood_is_not_read_to_the_end(self):
        """To count millions of lines would cost a processor; the note says "at least" then."""
        self.relay = self.make(share=self.share)
        cid = self.engine.add("a", *(frame(f"{i}\n", at(i)) for i in range(5000)))
        with mock.patch.object(logrelay, "ENOUGH", 100):
            t0 = time.monotonic()
            self.relay.one_pass(cid)
            self.assertGreater(time.monotonic() - t0, .3, "until its next half minute")
            self.assertIn(cid, self.relay.anew, "and then it is followed again")
            self.assertGreater(self.relay.came[cid], (at(5000).encode(), 0))
            self.assertEqual(self.relay.came[cid][1], 0, "a time of our own: no line has it yet")
            self.relay.flood.set()
            threading.Thread(target=self.relay.floods, daemon=True).start()
            note = self.engine.hear(6)[-1]
        self.assertEqual(note["PAAS_DROPPED"], "100")
        self.assertIn("at least 100 lines", note["MESSAGE"])

    def test_nobody_wakes_while_nobody_floods(self):
        with mock.patch.object(logrelay.time, "sleep", side_effect=AssertionError("woke")):
            threading.Thread(target=self.relay.floods, daemon=True).start()
            self.assertFalse(self.relay.flood.is_set())
            self.relay.one_pass(self.engine.add("a", frame("one\n", at(1))))
            self.assertFalse(self.relay.flood.is_set())


class Followed(Relayed):
    def test_who_runs_and_who_starts_later(self):
        a = self.engine.add("a", frame("one\n", at(1)), stay=True)
        self.serve()
        self.assertEqual(self.engine.hear(1)[0]["MESSAGE"], "one")
        b = self.engine.add("b", frame("late\n", at(2)))
        self.engine.starts(b)
        self.assertEqual(self.engine.hear(1)[0]["MESSAGE"], "late")
        self.engine.says(a, frame("two\n", at(3)))
        self.assertEqual(self.engine.hear(1)[0]["MESSAGE"], "two", "while it runs")
        ev, ls = (next(q for p, q in self.engine.asked if p == path) for path in ("/events", "/containers/json"))
        self.assertEqual(json.loads(ev["filters"]), {"type": ["container"], "event": ["create", "start", "destroy"], "label": [logshare.LABEL]})
        self.assertEqual(json.loads(ls["filters"]), {"label": [logshare.LABEL]})
        paths = [p for p, _ in self.engine.asked]
        self.assertLess(paths.index("/events"), paths.index("/containers/json"), "who starts between the two is heard")

    def test_one_that_was_just_made_is_read_without_a_question(self):
        """It lives a moment and is removed: what the journal is asked for that long is its last words."""
        asked = []
        self.relay = logrelay.Relay(self.engine.path, self.engine.journal, lambda *a, **k: self.said.append((a, k)), lambda cid: asked.append(cid) or at(0).encode())
        self.addCleanup(self.relay.out.close)
        old = self.engine.add("a", frame("one\n", at(1)))
        self.serve()
        self.assertEqual(self.engine.hear(1)[0]["MESSAGE"], "one")
        new = self.engine.add("b", frame("last words\n", at(2)))
        self.engine.starts(new, "create")
        self.engine.starts(new)
        self.assertEqual(self.engine.hear(1)[0]["MESSAGE"], "last words")
        self.assertEqual(asked, [old], "of the one that was there before only the journal knows")

    def test_started_again_while_its_last_lines_come(self):
        cid = self.engine.add("a", frame("one\n", at(1)), stay=True)
        self.serve()
        self.engine.hear(1)
        self.engine.starts(cid)
        time.sleep(.15)
        self.assertEqual(len([p for p, _ in self.engine.asked if p.endswith("/logs")]), 1, "one reader for each")
        self.engine.box[cid]["stay"] = False
        end = time.monotonic() + 5
        while len([p for p, _ in self.engine.asked if p.endswith("/logs")]) < 2 and time.monotonic() < end:
            time.sleep(.01)
        self.assertEqual(len([p for p, _ in self.engine.asked if p.endswith("/logs")]), 2, "and once more when that one ends")
        self.engine.says(cid, frame("two\n", at(2)))
        self.engine.starts(cid)
        self.assertEqual(self.engine.hear(1)[0]["MESSAGE"], "two")
        self.assertTrue(self.engine.silent(), "nothing twice")

    def test_an_error_ends_no_log(self):
        cid = self.engine.add("a", frame("one\n", at(1)))
        spec = self.engine.box[cid]["spec"]
        self.engine.box[cid]["spec"] = {"Id": 7}                     # whatever this is
        naps, before = [], {t.ident for t in threading.enumerate()}

        def nap(s):
            if threading.get_ident() in before:                       # a relay of an earlier test, asleep in a thread of its own
                return time.sleep(s)
            naps.append(s)
            if len(naps) == 4:
                self.engine.box[cid]["spec"] = spec
        with mock.patch.object(logrelay, "time", types.SimpleNamespace(**{**vars(time), "sleep": nap})), mock.patch.object(logrelay, "fields", side_effect=[TypeError("x")] * 3 + [{"CONTAINER_NAME": "x"}]):
            self.engine.box[cid]["spec"] = spec
            self.relay.follow(cid)
            self.assertEqual(self.engine.hear(1)[0]["MESSAGE"], "one")
        self.assertEqual(naps[:3], [.5, 1, 2])
        self.assertEqual(len(self.said), 1, "said once")
        self.assertIn("TypeError", self.said[0][1]["error"])

    def test_one_that_is_gone_is_forgotten(self):
        cid = self.engine.add("a", frame("one\n", at(1)))
        self.serve()
        self.engine.hear(1)
        del self.engine.box[cid]
        self.engine.starts(cid, "destroy")
        end = time.monotonic() + 5
        while (cid in self.relay.came or self.relay.shares or self.relay.on) and time.monotonic() < end:
            time.sleep(.01)
        self.assertEqual((self.relay.came, self.relay.shares, self.relay.on, self.said), ({}, {}, set(), []))

    def test_removed_before_its_last_lines_were_through(self):
        cid = self.engine.add("a", frame("one\n", at(1)), stay=True)
        self.serve()
        self.engine.hear(1)
        self.relay.forget(cid)
        self.assertIn(cid, self.relay.came, "it is still read")
        del self.engine.box[cid]
        end = time.monotonic() + 5
        while (cid in self.relay.came or self.relay.on) and time.monotonic() < end:
            time.sleep(.01)
        self.assertEqual((self.relay.came, self.relay.on, self.said), ({}, set(), []))

    def test_an_engine_that_goes_away_and_comes_back(self):
        cid = self.engine.add("a", frame("one\n", at(1)))
        path, self.relay.docker = self.relay.docker, self.engine.path + ".gone"
        self.serve()
        time.sleep(.1)
        self.assertEqual(len(self.said), 1)
        self.relay.docker = path
        self.assertEqual(self.engine.hear(1)[0]["CONTAINER_ID_FULL"], cid)

    def test_a_journal_that_starts_again(self):
        """Its socket is another file then. The line waits; none is lost."""
        cid = self.engine.add("a", frame("one\n", at(1)))
        Path(self.engine.journal).unlink()
        t = threading.Thread(target=self.relay.one_pass, args=(cid,), daemon=True)
        t.start()
        time.sleep(.1)
        self.assertTrue(t.is_alive())
        new = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.addCleanup(new.close)
        new.bind(self.engine.journal)
        new.settimeout(5)
        self.assertIn(b"one", new.recv(1 << 20))


class Given(unittest.TestCase):
    """Who gets a file of its own, and who writes to the journal itself."""

    def test_an_app_and_its_one_off_parts(self):
        ctx = types.SimpleNamespace(p={"domain": "x.test"}, run=Path("/run/x"), state=Path("/var/x"))
        comp = {"services": {"web": {"image": "a", "depends_on": {"migrate": {"condition": "service_completed_successfully"}}}, "migrate": {"image": "a"}}}
        spec = {"app": "shop", "env": "production", "release": "0" * 64, "project": "shop-production-0", "compose": comp, "meta": {"route_service": "web", "port": 80},
                "env_config": {"memory": "128m", "cpus": 1, "pids": 64, "read_only": True, "secrets_for": []}}
        with mock.patch.object(pctl, "app_environment", lambda *a: {}):
            got = pctl.render_override(ctx, spec)["services"]
        self.assertEqual((got["web"]["logging"], got["web"]["labels"][logshare.LABEL]), (logshare.FILE, TAG))
        self.assertEqual(got["migrate"]["logging"]["driver"], "journald", "it ends before anyone could follow it")
        self.assertEqual(got["migrate"]["logging"]["options"]["tag"], "paas/shop/production/migrate")

    def test_a_job_writes_to_the_journal_itself(self):
        got = jobs._job_override({"app": "shop", "env": "production"}, "nightly", {"service": "web"}, "r")["services"]["web"]
        self.assertEqual((got["logging"]["driver"], got["logging"]["options"]["tag"]), ("journald", TAG))

    def test_the_file_is_bounded_and_the_guard_lets_it_through(self):
        import dockerguard
        self.assertEqual(logshare.FILE, {"driver": "local", "options": {"max-size": "10m", "max-file": "3"}})
        self.assertIn(logshare.FILE["driver"], dockerguard.SAFE_LOG_DRIVERS)
        args = logshare.flags("paas/svc/orders")
        self.assertEqual(args, ["--log-driver", "local", "--log-opt", "max-size=10m", "--log-opt", "max-file=3", "--label", "paas.log-tag=paas/svc/orders"])

    def test_no_container_that_stays_shares_the_journals_limit(self):
        for f in (services, supabase):
            self.assertNotRegex(Path(f.__file__).read_text(), r'"journald"', f.__name__)

    def test_every_tag_the_platform_makes_is_one_the_relay_takes(self):
        for tag in (TAG, "paas/svc/orders", "paas/svc/my-plane/db", "paas/a/b/web_2", "paas/" + "a" * 63 + "/" + "b" * 63 + "/" + "c" * 31):
            self.assertTrue(logrelay.TAG_RE.match(tag), tag)

    def test_the_unit(self):
        text = (ROOT / "host/systemd/paas-logs.service").read_text()
        for line in ("ExecStart=/usr/bin/python3 -I /usr/local/sbin/paas-logrelay", "LogRateLimitIntervalSec=0", "Restart=always", "PrivateNetwork=yes",
                     "CapabilityBoundingSet=", "ProtectSystem=strict", "RestrictAddressFamilies=AF_UNIX"):
            self.assertRegex(text, rf"(?m)^{re.escape(line)}$")
        boot = (ROOT / "host/bootstrap.sh").read_text()
        self.assertRegex(boot, r"for u in paas-routes\.service paas-logs\.service; do\n  systemctl is-enabled")
        self.assertRegex(boot, r"try-restart [^\n]*paas-logs\.service")

    def test_it_starts_with_the_standard_library_alone(self):
        r = subprocess.run([sys.executable, "-I", "-c", f"import sys; sys.path.insert(0, {str(ROOT / 'pctl')!r}); import entry; entry.load('logrelay', {str(ROOT / 'pctl')!r});"
                            "print(sorted(m for m in sys.modules if m in ('pctl', 'issues', 'logshare')))"], capture_output=True, text=True, check=True)
        self.assertEqual(r.stdout.strip(), "['logshare']")


if __name__ == "__main__":
    unittest.main()
