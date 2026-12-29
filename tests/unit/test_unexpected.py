"""An error nobody expected (pctl/unexpected.py): the journal gets the file and the place, the person what they can act on.
With one state file unreadable for Bridge's user, whole pages were "internal error (see journal)", and the journal's line
had only the word PermissionError."""
import contextlib
import io
import json
import sqlite3
import sys
import unittest
import unittest.mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
sys.path.insert(0, str(ROOT / "tests" / "unit"))
import console  # noqa: E402
import pctl  # noqa: E402
import test_console_broker  # noqa: E402
import unexpected  # noqa: E402

DENIED = PermissionError(13, "Permission denied", "/var/lib/paas/events.jsonl")


def raising(e):
    def f(*a, **k):
        raise e
    return f


class ThePerson(unittest.TestCase):
    """Through Bridge's own broker, with one address of it failing."""

    def setUp(self):
        self.h = test_console_broker.Broker("test_loopback_session_works")
        self.h.setUp()
        self.addCleanup(self.h.tearDown)
        self.addCleanup(self.h.doCleanups)

    def ask(self, path, method="GET", body="", host="127.0.0.1:7070"):
        said = io.StringIO()
        with contextlib.redirect_stderr(said):
            code, out = self.h.req(path, method=method, body=body, host=host)
        lines = [json.loads(x) for x in said.getvalue().splitlines() if x.startswith("{")]
        return code, out, [x for x in lines if x["level"] == "error"]

    def test_a_file_bridge_may_not_read_is_named_with_the_way_back(self):
        self.h.b.GET["/api/events"] = raising(DENIED)
        code, out, journal = self.ask("/api/events")
        self.assertEqual(code, 500)
        self.assertIn("/var/lib/paas/events.jsonl: Permission denied", out["error"])
        self.assertIn("sudo pctl broker-access apply", out["hint"])
        self.assertEqual((journal[0]["path"], journal[0]["error"], journal[0]["about"]),
                         ("/api/events", "PermissionError", "/var/lib/paas/events.jsonl: Permission denied"))
        self.assertIn("test_unexpected.py", journal[0]["trace"])

    def test_the_pages_that_were_outside_of_it(self):
        """People, one's account and the AI clients' page: the connection ended without an answer."""
        self.h.admin()
        self.h.b.mcp.status = self.h.b.team.people = raising(DENIED)
        for path in ("/api/mcp", "/api/people"):
            code, out, journal = self.ask(path)
            self.assertEqual((code, len(journal)), (500, 1), path)
            self.assertIn("events.jsonl", out["error"])

    def test_a_change_that_failed(self):
        self.h.admin()
        self.h.b.POST["/api/app/rollback"] = raising(OSError(28, "No space left on device", "/var/lib/paas/x"))
        with unittest.mock.patch.object(console, "check_body", lambda *a: None):
            code, out, _ = self.ask("/api/app/rollback", "POST", json.dumps({}))
        self.assertEqual(code, 500)
        self.assertIn("No space left on device", out["error"])

    def test_before_anybody_is_known_no_file_is_named(self):
        self.h.b._claims = raising(DENIED)
        code, out, journal = self.ask("/api/overview")
        self.assertEqual((code, out), (500, {"error": "internal error (see journal)"}))
        self.assertIn("events.jsonl", journal[0]["about"])


class TheWords(unittest.TestCase):
    def said(self, e):
        out = io.StringIO()
        with contextlib.redirect_stderr(out):
            a = unexpected.answer(pctl, "it failed", e)
        return a, out.getvalue()

    def test_an_error_that_is_not_about_a_file_is_not_quoted(self):
        """Its text may hold what was sent."""
        a, journal = self.said(RuntimeError("the password was hunter2hunter2"))
        self.assertIn("journalctl -u paas-console-broker", a["hint"])
        self.assertNotIn("hunter2", json.dumps(a) + journal)
        self.assertIn('"error": "RuntimeError"', journal)

    def test_a_database_says_what_is_wrong_with_it(self):
        a, _ = self.said(sqlite3.OperationalError("unable to open database file"))
        self.assertIn("unable to open database file", a["error"])

    def test_the_place_is_the_innermost_one(self):
        def deep(n):
            if n:
                return deep(n - 1)
            raise KeyError("x")
        try:
            deep(40)
        except KeyError as e:
            _, journal = self.said(e)
        rec = json.loads(journal)
        self.assertIn("raise KeyError", rec["trace"])
        self.assertLessEqual(len(rec["trace"]), 3000)


if __name__ == "__main__":
    unittest.main()
