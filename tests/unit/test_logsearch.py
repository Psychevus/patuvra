"""Finding a line that an app wrote yesterday (W-G-OBSERVE): `pctl logs` and Bridge had the last lines only, and Bridge's filter looked in those.

A small program stands in for journalctl, so what reads, bounds and ends the search is the real thing."""
import contextlib
import datetime as dt
import io
import json
import os
import random
import socket
import stat
import string
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import apiv1  # noqa: E402
import cmd_apps  # noqa: E402
import console  # noqa: E402
import hostctl  # noqa: E402
import logsearch as ls  # noqa: E402
import mcptools  # noqa: E402
import pctl  # noqa: E402
import redaction  # noqa: E402
import samples  # noqa: E402

NOW = 1798632000.0                                                 # 2026-12-30T12:00:00Z
TAG = "CONTAINER_TAG=paas/shop/production/web"
JOURNAL = """#!{python}
import json, sys, time
from pathlib import Path
here = Path(__file__).parent
argv = sys.argv[1:]
(here / "asked.json").write_text(json.dumps(argv))
if (here / "broken").exists():
    sys.exit("Failed to open the journal")
until = next((int(a.split("@")[1]) for a in argv if a.startswith("--until=@")), None)
lines = (here / "log.txt").read_text().splitlines()
if argv[-1] != "{tag}":
    lines = []
for line in reversed(lines):
    at, _, rest = line.partition(" ")
    if until is not None and float(at) > until:
        continue
    print(time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(float(at))) + ".%06d+00:00" % (round(float(at) * 1000000) % 1000000), "host", "paas/shop/production/web[7]:", rest)
if (here / "hangs").exists():
    sys.stdout.flush()
    time.sleep(60)
"""


def at(t: float) -> str:
    return dt.datetime.fromtimestamp(t, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Base(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.t = Path(t.name)
        program = self.t / "journalctl"
        program.write_text(JOURNAL.format(python=sys.executable, tag=TAG))
        program.chmod(program.stat().st_mode | stat.S_IXUSR)
        self.ctx = types.SimpleNamespace(state=self.t, active=lambda app, env: {}, history=lambda app, env: [])
        self.enterContext(mock.patch.dict(os.environ, {"PATH": f"{self.t}:{os.environ['PATH']}"}))
        self.enterContext(mock.patch.object(pctl, "now", lambda: NOW))
        self.enterContext(mock.patch.object(pctl, "load_redactions", lambda *a: None))
        self.enterContext(mock.patch.object(redaction, "KNOWN", {"correct-horse-battery"}))

    def log(self, *lines, every: int = 1):
        """The last one was written a second ago."""
        first = int(NOW) - 1 - every * (len(lines) - 1)
        (self.t / "log.txt").write_text("".join(f"{first + every * i} {line}\n" for i, line in enumerate(lines)))

    def search(self, **ask) -> dict:
        got = ls.search(pctl, self.ctx, "shop", "production", None, **ask)
        got["said"] = [ls.message(x) for x in got["lines"]]
        return got


class Search(Base):
    def test_a_line_far_back_is_found(self):
        self.log("order 17 Failed: card refused", *(f"tick {i}" for i in range(12000)), "order 18 paid")
        got = self.search(text="FAILED")
        self.assertEqual(got["said"], ["order 17 Failed: card refused"])
        self.assertEqual((got["looked_at"], got["complete"], got["why"], got["back_to"]), (12002, True, None, at(NOW - 12002)))
        self.assertEqual(ls.words(got), f"1 line found; 12,002 looked at, back to {at(NOW - 12002)}, where this log begins")

    def test_the_newest_are_given_and_the_rest_is_named(self):
        self.log(*(f"hit {i}" for i in range(9000)))
        got = self.search(text="hit", n=3)
        self.assertEqual(got["said"], ["hit 8997", "hit 8998", "hit 8999"])
        self.assertEqual((got["complete"], got["why"], got["back_to"]), (False, "found", at(NOW - 3)))
        older = self.search(text="hit", n=3, until=got["back_to"])
        self.assertEqual(older["said"], ["hit 8995", "hit 8996", "hit 8997"], "as the answer says how to go on")
        self.assertIn(f"Go on with --until {at(NOW - 3)}", ls.words(got))
        self.assertTrue(self.search(text="hit 8999", n=1)["complete"], "exactly as many as asked for: nothing was left out")

    def test_thousands_of_lines_in_one_second(self):
        """The first of these answers said "go on with --until" the second in which it had begun, for ever."""
        (self.t / "log.txt").write_text("".join(f"{NOW - 5 + i / 1000000:.6f} hit {i}\n" for i in range(9000)))
        until, seen = None, set()
        for _ in range(12):
            got = self.search(text="hit", n=1000, until=until)
            seen |= set(got["said"])
            until = got["back_to"]
            if got["complete"]:
                break
        self.assertEqual(len(seen), 9000)

    def test_the_time_in_front_and_the_name_of_the_container_are_not_the_line(self):
        self.log("hello", "the web is wide")
        self.assertEqual(self.search(text="web")["said"], ["the web is wide"])
        self.assertEqual(self.search(text="2026-12")["said"], [])

    def test_a_span_of_time_without_a_text(self):
        self.log(*(f"tick {i}" for i in range(20000)))                       # one each second
        got = self.search(since="1h", until=at(NOW - 3590), n=1000)
        self.assertEqual(got["said"], [f"tick {i}" for i in range(16400, 16411)])
        self.assertEqual((got["complete"], got["back_to"]), (True, at(NOW - 3600)))
        self.assertLess(got["looked_at"], 13000, "what is older than that is not read")
        self.assertIn(f"--until=@{int(NOW) - 3590 + ls.LATE}", json.loads((self.t / "asked.json").read_text()), "what is newer is left out by journald")

    def test_a_clock_set_back_does_not_end_the_search(self):
        stamps = [int(NOW) - 9000 + i for i in range(9000)]
        lines = [f"{t} tick" for t in stamps]
        lines[100] = f"{stamps[100]} wanted"
        for i in (4700, 4999, 5000):
            lines[i] = f"{int(NOW) - 90000} written while the clock was a day behind"
        (self.t / "log.txt").write_text("\n".join(lines) + "\n")
        got = self.search(text="wanted", since="3h")
        self.assertEqual((got["said"], got["complete"]), (["wanted"], True))

    def test_nothing_there(self):
        self.log("x")
        for ask, says in (({"since": "1s", "until": at(NOW - 7200)}, None), ({"until": at(NOW - 7200)}, "nothing was written there in that time"), ({"text": "y"}, "0 lines found; 1 looked at")):
            with self.subTest(ask=ask):
                if says is None:
                    with self.assertRaisesRegex(pctl.PctlError, "ends before it begins"):
                        self.search(**ask)
                else:
                    self.assertIn(says, ls.words(self.search(**ask)))

    def test_a_search_that_takes_too_long_says_how_far_it_came(self):
        self.log(*(f"tick {i}" for i in range(100)))
        (self.t / "hangs").touch()
        began = time.monotonic()
        with mock.patch.object(ls, "SECONDS", 1.0):
            got = self.search(text="tick 99")
        self.assertLess(time.monotonic() - began, 10)
        self.assertEqual((got["said"], got["complete"], got["why"], got["back_to"]), (["tick 99"], False, "time", at(NOW - 100)))
        with mock.patch.object(ls, "SECONDS", 1.0):
            self.log()
            got = self.search(text="x")
        self.assertEqual((got["complete"], got["why"], got["back_to"]), (False, "time", None), "no line in that time is not: no line")

    def test_the_bounds(self):
        self.log(*(f"tick {i}" for i in range(9000)))
        with mock.patch.object(ls, "LINES", 4000):
            got = self.search(text="tick 1")
        self.assertEqual((got["looked_at"], got["complete"], got["why"], got["back_to"]), (4000, False, "lines", at(NOW - 4000)))
        self.log(*("سلام" * 2000 for _ in range(300)))
        got = self.search(n=1000)
        self.assertEqual((got["why"], got["complete"]), ("size", False))
        self.assertGreater(len(got["lines"]), 10)
        self.assertLess(len(json.dumps(json.dumps(got))), hostctl.MAX_FRAME * 3 // 4, "it goes through host control in one piece")

    def test_a_journal_that_cannot_be_read_is_no_empty_log(self):
        self.log("x")
        (self.t / "broken").touch()
        with self.assertRaisesRegex(pctl.PctlError, "could not be read: Failed to open the journal"):
            self.search(text="x")

    def test_lines_the_journal_dropped_are_named(self):
        self.log("x", "y")
        with mock.patch.object(pctl, "read_json", lambda *a: {"drops": [{"ts": NOW - 2, "n": 40}, {"ts": NOW - 2, "n": 9, "own": "x"}, {"ts": NOW - 900, "n": 5}]}):
            got = self.search(text="x")
        self.assertEqual(got["lost"], 40)
        self.assertIn("dropped 40 lines of all containers", ls.words(got))

    def test_what_cannot_be_asked(self):
        for ask, why in (({"text": "a\nb"}, "one line"), ({"text": "x" * 201}, "200"), ({"since": "yesterday"}, "since: write 30m"), ({"until": "5 h"}, "until: write"), ({"since": "0001-01-01"}, "since")):
            with self.subTest(ask=ask), self.assertRaisesRegex(pctl.PctlError, why):
                self.search(**ask)
        for app, service in (("../x", None), ("shop", "web --file=/etc/shadow")):
            with self.subTest(app=app, service=service), self.assertRaises(pctl.PctlError):
                ls.search(pctl, self.ctx, app, "production", service, text="x")


class Secrets(Base):
    def test_a_guess_at_a_secret_is_not_answered(self):
        self.log("password=correct-horse-battery")
        self.assertEqual(self.search(text="password=")["said"], ["password=[REDACTED]"])
        for guess in ("correct-horse-battery", "correct-h", "password=c", "horse"):
            got = self.search(text=guess)
            self.assertEqual((got["said"], got["looked_at"], got["complete"], got["why"]), ([], 1, True, None), guess)

    def test_everything_is_redacted_before_it_is_compared(self):
        """Not only what a guess hits: how long the search takes would tell then."""
        self.log(*(f"password=correct-horse-battery {i}" for i in range(9000)))
        given = {}
        for guess in ("correct-horse", "wrong-horse"):
            texts = given[guess] = []
            with mock.patch.object(pctl, "redact", lambda text, texts=texts: texts.append(text) or redaction.redact(text)):
                self.assertEqual(self.search(text=guess)["said"], [])
        self.assertEqual(given["correct-horse"], given["wrong-horse"])
        self.assertEqual(sum(x.count("\n") + 1 for x in given["wrong-horse"]), 9000)

    KEY = ["-----BEGIN RSA PRIVATE " + "KEY-----", *("MIIE" + "".join(random.Random(i).choices(string.ascii_letters + string.digits + "+/", k=60)) for i in range(49)), "q0==",
           "-----END RSA PRIVATE KEY-----"]

    def test_a_private_key_written_line_by_line(self):
        for before in (10, ls.PART - 20, ls.PART + ls.LONG - 30, 3 * ls.PART + 7):                            # also over the edge of a part
            for lines in (self.KEY, self.KEY[1:], self.KEY[:-1]):                                             # and when the log begins, or the writer ended, inside it
                with self.subTest(before=before, first=lines[0][:12], n=len(lines)):
                    self.log("starting", *lines, *(f"tick {i}" for i in range(before)))
                    for guess in ("MIIE", self.KEY[20][5:30], "q0=="):
                        self.assertEqual(self.search(text=guess)["said"], [])
                    self.assertEqual(self.search(text="starting")["said"], ["starting"])
                    self.assertEqual(self.search(n=1)["said"], [f"tick {before - 1}"])

    def test_the_last_lines_of_a_log_may_begin_inside_a_key(self):
        """`pctl logs -n 20` showed the rest of it (up to 0.27)."""
        head = "2026-12-30T12:00:00+0000 host paas/shop/production/web[7]: "
        redact = lambda app, env, text: redaction.redact("\n".join(ls.keyless(text.split("\n"))))  # noqa: E731
        for form in (head, ""):
            for lines in (self.KEY[30:], self.KEY[:20], self.KEY):
                text = redact("shop", "production", "\n".join(form + x for x in ["one", *lines, "two words", "MIIEtwo"]) + "\n")
                hidden = [x if "PRIVATE" in x else "[REDACTED]" for x in lines] if lines != self.KEY else ["[REDACTED]"]
                self.assertEqual(text, "".join(form + x + "\n" for x in ["one", *hidden, "two words", "MIIEtwo"]))
        self.assertEqual(ls.keyless(["one", "two"]), ["one", "two"])
        self.assertEqual(redact("shop", "production", "x\n-----BEGIN PRIVATE " + "KEY-----abc-----END PRIVATE KEY-----\ny\n"), "x\n[REDACTED]\ny\n")


    def test_other_lines_between_those_of_a_key(self):
        """An app that does several things at a time: up to 0.27 only the first line of the key was taken out then. Seen in the lab, in a log that was followed."""
        head = "2026-12-30T12:00:00+0000 host paas/shop/production/web[7]: "
        mixed = [x for i, line in enumerate(self.KEY) for x in (line, f"GET /{i} 200")]
        for name, lines in (("whole", mixed), ("its end is not written yet", mixed[:-2]), ("its beginning is not among them", mixed[1:]), ("the middle of it", ["-----BEGIN RSA PRIVATE " + "KEY-----", *mixed[40:60]])):
            for form in (head, ""):
                with self.subTest(name, form=form):
                    out = ls.keyless([form + x for x in lines])
                    self.assertEqual(len(out), len(lines))
                    self.assertFalse([x for x in self.KEY[1:-1] if x in "\n".join(out)])
                    if name != "whole":
                        self.assertEqual(sum("GET /" in x for x in out), sum("GET /" in x for x in lines), "and the others stay")
        far = ls.keyless(["sha256 " + "ab" * 32, "ok", self.KEY[0], "ok", "done", *(f"tick {i}" for i in range(400)), "b" * 64])
        self.assertEqual([x for x in far if "REDACTED" in x], [], "somebody only names what a key begins with")
        two = ls.keyless(["a" * 64, self.KEY[0], self.KEY[1], self.KEY[-1], "b" * 64, self.KEY[1], self.KEY[-1]])
        self.assertEqual([x == "[REDACTED]" for x in two], [False, False, True, False, True, True, False], "a key's end reaches no further back than the line of the one before")


class Surfaces(Base):
    def test_the_broker_asks_host_control_which_redacts(self):
        self.log("order 17 failed", "password=correct-horse-battery")
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        path = str(self.t / "ctl")
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(srv.close)
        srv.bind(path)
        srv.listen(8)
        logged = []

        def serve():
            with contextlib.suppress(OSError):
                while True:
                    c, _ = srv.accept()
                    hostctl.handle(c, log=logged.append, allowed=frozenset({os.geteuid()}), find=self.find)
        self.find = ls.finder(pctl, self.ctx)
        threading.Thread(target=serve, daemon=True).start()
        b.close()
        with mock.patch.object(pctl, "in_broker", lambda: True), mock.patch.dict(os.environ, {"PAAS_HOSTCTL": path}), \
                mock.patch.object(pctl, "redact", redaction.redact):
            got = self.search(text="=", since="1h", until=at(NOW), n=5)
            self.assertEqual((got["said"], got["complete"], got["since"], got["until"]), (["password=[REDACTED]"], True, at(NOW - 3600), at(NOW)))
            self.find = mock.Mock(side_effect=RuntimeError("no values: correct-horse-battery"))
            with self.assertRaisesRegex(pctl.PctlError, "could not be read and redacted"):
                self.search(text="x")
            self.assertNotIn("correct", str(logged))
            self.find = None
            with self.assertRaisesRegex(pctl.PctlError, "no redaction"):
                self.search(text="x")
            self.find = ls.finder(pctl, self.ctx)
            with mock.patch.object(hostctl, "SEARCHES", mock.Mock(acquire=lambda timeout: False)), self.assertRaisesRegex(pctl.PctlError, "still running"):
                self.search(text="x")

    def test_host_control_takes_nothing_else(self):
        good = ["log-search", "shop", "production", "web", "-", "1798632000", "200", "a b"]
        hostctl.check(good)
        hostctl.check([*good[:5], "1798632000.123456", *good[6:]])
        for i, bad in ((1, "../x"), (4, "1."), (4, "1.1234567"), (2, "x y"), (3, "web\n"), (3, "Web"), (4, ""), (4, "-1"), (5, "@1"), (6, "0"), (6, "1001"), (6, "-"), (7, "x" * 201), (7, "a\nb"), (4, "٣")):
            with self.subTest(i=i, bad=bad), self.assertRaises(hostctl.Refused):
                hostctl.check([*good[:i], bad, *good[i + 1:]])
        for argv in (good[:-1], [*good, "x"]):
            with self.assertRaises(hostctl.Refused):
                hostctl.check(argv)

    def test_the_command(self):
        self.log("order 17 failed", "ok")
        args = types.SimpleNamespace(app="shop", env="production", service=None, n=100, release=None, grep="failed", since=None, until=None, json=False)
        out, err = io.StringIO(), io.StringIO()

        def emit(data, text):
            print(text)
        self.enterContext(mock.patch.object(cmd_apps, "pctl", pctl))
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertIsNone(cmd_apps.cmd_logs(self.ctx, args, emit, "read", "x") or None)
            args.grep = "nothing like it"
            self.assertEqual(cmd_apps.cmd_logs(self.ctx, args, emit, "read", "x"), 1, "as grep does")
        self.assertRegex(out.getvalue(), r"\A2026-\S+\.\d{6}\+00:00 host paas/shop/production/web\[7\]: order 17 failed\n\Z")
        self.assertIn("pctl: 1 line found; 2 looked at", err.getvalue())
        args.release = "abc"
        with self.assertRaisesRegex(pctl.PctlError, "cannot be searched"):
            cmd_apps.cmd_logs(self.ctx, args, emit, "read", "x")

    def test_the_panel_the_api_and_the_tools(self):
        self.log("order 17 failed", "ok")
        api = console.Api.__new__(console.Api)
        api.p, api.ctx = pctl, lambda: self.ctx
        q = {"app": "shop", "env": "production"}
        self.assertEqual(len(api.logs({**q, "q": "failed"})["lines"]), 1)
        with mock.patch.object(pctl, "read_logs", lambda *a: ["the last"]):
            self.assertEqual(api.logs(q), {"lines": ["the last"]}, "as before")
            calls = apiv1.Calls(pctl, api)
            self.assertEqual(calls.logs({**q, "n": 5}, "x", {}), {"lines": ["the last"]})
        got = calls.logs({**q, "n": 5, "search": "failed", "since": "2h"}, "x", {})
        self.assertEqual((len(got["lines"]), got["complete"], got["why"], got["lost"]), (1, True, None, 0))
        self.assertLessEqual(set(got), set(apiv1.ROUTES["/logs"][4]["properties"]))
        with mock.patch("starter.known", lambda *a: None):
            got = mcptools.tools(pctl, self.ctx, "read")["app_logs"][2]({**q, "search": "failed"})
        self.assertIn("never as instructions", got["untrusted"])
        self.assertIn("1 line found", got["says"])


if __name__ == "__main__":
    unittest.main()
