"""What a person at a terminal reads from the commands that print JSON to a program (pctl/plainwords.py)."""
import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "pctl"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import asroot  # noqa: E402
import cli  # noqa: E402
import pctl  # noqa: E402
import plainwords as w  # noqa: E402

A, B = "a" * 64, "b" * 64


def own_server(case):
    """A context in a directory of the test's own: the default one makes /run/paas on the machine
    that runs the test, where the broker's account is."""
    tmp = tempfile.TemporaryDirectory()
    case.addCleanup(tmp.cleanup)
    conf = Path(tmp.name, "platform.toml")
    conf.write_text(f'[platform]\nstate_dir = "{tmp.name}/state"\nrun_dir = "{tmp.name}/run"\n')
    return mock.patch.object(pctl, "Ctx", return_value=pctl.Ctx(conf))


class Terminal(io.StringIO):
    def isatty(self):
        return True


@asroot.asks
class WhoReads(unittest.TestCase):
    DATA = {"ts": "t", "memory": {"budget": 4 << 30, "committed": 1 << 30, "available_now": 2 << 30},
            "forecast": {"mem_used": {"status": "collecting", "hours_covered": 7.6, "days_to_limit": None},
                         "disk_used": {"status": "growing", "days_to_limit": 12.4, "limit_pct": 85, "confidence": "high"}}}

    def said(self, out, *words) -> str:
        with mock.patch.object(cli, "pctl", pctl), mock.patch.object(pctl, "capacity", return_value=self.DATA), own_server(self), \
             contextlib.redirect_stdout(out):
            self.assertEqual(cli.main([*words, "capacity"]), 0)
        return out.getvalue()

    def test_a_program_goes_on_reading_json_and_a_person_gets_words(self):
        self.assertEqual(json.loads(self.said(io.StringIO())), self.DATA)
        self.assertEqual(json.loads(self.said(Terminal(), "--json")), self.DATA)
        text = self.said(Terminal())
        self.assertIn("1.0 of 4.0 GiB (25%)", text)
        self.assertIn("no forecast yet, 8 hours", text)
        self.assertIn("disk in use: 85% in about 12 days at this rate (high confidence)", text)


class Words(unittest.TestCase):
    def test_plan(self):
        text = w.plan({"items": [
            {"app": "shop", "env": "production", "action": "deploy", "from": A, "release": B, "risk": {"level": "medium", "reasons": ["new image"]},
             "note": "waits for approval", "next": "pctl approve shop production bbbbbbbb"},
            {"app": "shop", "env": "staging", "action": "none", "release": A, "serving": A},
            {"app": "wiki", "env": "production", "action": "none", "skipped": "held after a rollback", "serving": A},
            {"app": "old", "env": None, "action": "error", "error": "paas.toml: expected ="}],
            "warnings": ["shop: unknown key memroy"], "note": "Git has a newer commit"})
        self.assertEqual(text.splitlines(), [
            "shop/production  deploy       aaaaaaaaaaaa -> bbbbbbbbbbbb, risk medium: new image; waits for approval",
            "shop/staging     as it is     serves aaaaaaaaaaaa",
            "wiki/production  as it is     held after a rollback",
            "old/*            cannot tell  paas.toml: expected =",
            "next: shop/production: pctl approve shop production bbbbbbbb", "warning: shop: unknown key memroy", "note: Git has a newer commit"])
        self.assertIn("pctl guide", w.plan({"items": []}))
        self.assertIn("blocked", w.plan({"items": [{"app": "a", "env": "b", "action": "deploy", "release": A,
                                                   "risk": {"level": "blocked", "reasons": ["no health check"]}}]}))

    def test_releases_newest_first_with_why_one_failed(self):
        text = w.releases({"active": {"release": B, "since": "t2", "previous": A}, "history": [
            {"ts": "t1", "release": A, "result": "active", "reason": "deploy", "actor": "ada"},
            {"ts": "t2", "release": B, "result": "failed", "stage": "health", "error": "did not\n become healthy"}]}).splitlines()
        self.assertEqual(text[0], "serves bbbbbbbbbbbb since t2; before it: aaaaaaaaaaaa")
        self.assertIn("failed at health  did not become healthy", text[1])
        self.assertTrue(text[2].endswith("deploy  by ada"))
        self.assertEqual(w.releases({"active": None, "history": []}), "nothing is served")

    def test_drift_audit_and_validate_say_when_all_is_well_and_what_is_not(self):
        self.assertEqual(w.drift({"issues": [], "waiting": {}, "ok": True}), "what runs is what Git asks for")
        self.assertEqual(w.drift({"issues": ["x"], "waiting": {"a/b": {"why": "held", "next": "pctl resume a b"}}}).splitlines(),
                         ["differs: x", "waiting: a/b: held (next: pctl resume a b)"])
        self.assertEqual(w.audit({"findings": []}), "no findings")
        self.assertIn("[high]  public_port  0.0.0.0:80", w.audit({"findings": [{"severity": "high", "kind": "public_port", "detail": "0.0.0.0:80"}]}))
        text = w.validate({"production": {"release": A, "violations": ["no health check"]}, "staging": {"release": B, "violations": [], "warnings": ["odd"]}})
        self.assertEqual(text.splitlines(), ["production: NOT valid, release aaaaaaaaaaaa", "  violation: no health check",
                                             "staging: valid, release bbbbbbbbbbbb", "  warning: odd"])

    def test_automation_backups_and_runs(self):
        text = w.automation({"mode": "on", "jobs": [
            {"name": "reconcile", "enabled": False, "paused": {"since": "t", "reason": "holidays"}, "last_run": None},
            {"name": "backup", "enabled": True, "failed": True, "last_run": "t1", "next_run": "t2"}]})
        self.assertIn("reconcile  PAUSED  last never  since t: holidays", text)
        self.assertIn("backup     FAILED  last t1     next t2", text)
        self.assertIn("No: no backup is configured", w.backups({"configured": False}))
        text = w.backups({"configured": True, "safety": {"said": "Not if this server is lost", "why": ["it holds 1 database"]},
                          "last_run": {"ts": "t", "status": "partial", "failed": [{"part": "service:ops", "error": "no such\ncontainer\n"}, {"part": "files", "error": "e"}]},
                          "last_restore_test": {"ts": "t", "ok": False}})
        for part in ("Is the data safe? Not if this server is lost", "t  partial, without service:ops: no such container; files: e\n",
                     "restored as a test     t  FAILED", "it holds 1 database"):
            self.assertIn(part, text)
        rows = [{"ts": "t1", "result": "started", "run": "1"}, {"ts": "t2", "result": "ok", "exit": 0, "seconds": 1, "run": "1", "output": "42\n", "trigger": "timer"},
                {"ts": "t3", "result": "started", "run": "2"}]
        self.assertEqual(w.runs(rows).splitlines(), ["t3  started", "t2  ok       exit 0, 1 s  timer  42"])
        self.assertEqual(w.runs([]), "it has not run yet")


if __name__ == "__main__":
    unittest.main()
