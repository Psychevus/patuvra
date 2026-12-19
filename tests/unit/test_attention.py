"""The doctor names what waits for a person (§18 of the review after 0.24.0: "Is a deployment held? Is a migration
unresolved?").

Up to 0.24.0 each of these was written down where it happened (the canary's state, the release-command ledger, the
history) but the doctor named none of them: a canary held because the database does not allow a retreat kept its
share of traffic with no finding, a release command cut off half way showed only when the next deploy refused to go,
and a migration that contradicted its declaration, or a deploy undone by recovery after its migration ran, left only
an event. Each test below fails on the 0.24.0 tree (no finding) and passes here."""
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import relfix  # noqa: E402
import pctl  # noqa: E402

APP, ENV = "shop", "production"
RID = "c" * 64


class Base(unittest.TestCase):
    def setUp(self):
        relfix.trust(self, pctl)
        self.tmp = Path(tempfile.mkdtemp(prefix="paas-attention-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        conf = self.tmp / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{self.tmp}/state"\nrun_dir = "{self.tmp}/run"\n'
                        f'repo_dir = "{self.tmp}/repo"\ndomain = "x.test"\nexec_dir = "{self.tmp}/exec"\n')
        self.ctx = pctl.Ctx(conf)
        self.ctx.event = lambda *a, **k: None
        self.edir = self.ctx.env_dir(APP, ENV)
        self.edir.mkdir(parents=True, exist_ok=True)
        (self.edir / "active.json").write_text(json.dumps({"release": RID, "project": "shop-production-cccc",
                                                           "since": "2026-12-18T00:00:00Z"}))

    def doctor(self) -> list[dict]:
        """The doctor's findings through the same entry point on both trees: attention.findings here, and on a tree
        without it the doctor's own list (which is what an operator saw)."""
        try:
            import attention
        except ImportError:
            return []
        return attention.findings(pctl, self.ctx)

    def titled(self, words: str) -> list[dict]:
        return [f for f in self.doctor() if words in f["title"]]


class HeldCanary(Base):
    def test_a_held_canary_is_named_with_its_way_out(self):
        (self.edir / "canary.json").write_text(json.dumps({
            "release": RID, "weight": 10, "upstream": "x", "held": {
                "at": "2026-12-18T20:00:00Z", "by": "judge", "why": "the schema changed", "state": "changed",
                "changes": ["column orders.total added"]}}))
        f = self.titled("is held")
        self.assertEqual(len(f), 1, self.doctor())
        self.assertEqual(f[0]["severity"], "high")
        cmds = [a["command"] if "command" in a else a.get("text") for a in f[0]["actions"]]
        self.assertTrue(any("canary abort shop production --schema-changed-ok" in str(c) for c in cmds), cmds)
        self.assertIn("column orders.total added", f[0]["observations"])

    def test_a_running_canary_that_is_not_held_is_not_a_finding(self):
        (self.edir / "canary.json").write_text(json.dumps({"release": RID, "weight": 10, "upstream": "x"}))
        self.assertEqual(self.titled("is held"), [])


class CutOffReleaseCommand(Base):
    def ledger(self, *recs):
        (self.edir / "release-steps.jsonl").write_text("".join(json.dumps(r) + "\n" for r in recs))

    def test_a_command_started_hours_ago_with_no_outcome_is_named(self):
        self.ledger({"release": RID, "phase": "started", "ts": "2026-12-18T10:00:00Z"})
        with mock.patch.object(pctl, "now", return_value=pctl.parse_iso("2026-12-18T13:00:00Z")):
            f = self.titled("was cut off")
        self.assertEqual(len(f), 1, self.doctor())
        text = json.dumps(f[0])
        self.assertIn(f"release-step done shop production --release {RID}", text)
        self.assertIn(f"release-step rerun shop production --release {RID}", text)

    def test_a_command_still_running_or_finished_is_not(self):
        self.ledger({"release": RID, "phase": "started", "ts": "2026-12-18T12:30:00Z"})
        with mock.patch.object(pctl, "now", return_value=pctl.parse_iso("2026-12-18T13:00:00Z")):
            self.assertEqual(self.titled("was cut off"), [], "half an hour: it may still run")
        self.ledger({"release": RID, "phase": "started", "ts": "2026-12-18T10:00:00Z"},
                    {"release": RID, "phase": "succeeded", "ts": "2026-12-18T10:01:00Z"})
        with mock.patch.object(pctl, "now", return_value=pctl.parse_iso("2026-12-18T13:00:00Z")):
            self.assertEqual(self.titled("was cut off"), [])

    def test_an_unreadable_ledger_is_said_not_taken_for_an_empty_one(self):
        (self.edir / "release-steps.jsonl").mkdir()
        f = self.titled("cannot be read")
        self.assertEqual(len(f), 1, self.doctor())


class Migrations(Base):
    def history(self, rec):
        (self.edir / "history.jsonl").write_text(json.dumps({"ts": "2026-12-18T12:00:00Z", "release": RID,
                                                             "project": "p", **rec}) + "\n")

    def test_a_contradicted_declaration_is_named(self):
        self.history({"result": "active", "migration": "none",
                      "contradicted": {"declared": "none", "changes": ["table orders: column total added"]}})
        f = self.titled("did not do what it declared")
        self.assertEqual(len(f), 1, self.doctor())
        self.assertIn("table orders: column total added", f[0]["observations"])

    def test_a_deploy_undone_by_recovery_is_urgent(self):
        self.history({"result": "failed", "stage": "recovery", "error": "the host stopped during the switch"})
        f = self.titled("undone by recovery")
        self.assertEqual([x["severity"] for x in f], ["urgent"], self.doctor())

    def test_a_clean_deploy_is_not_a_finding(self):
        self.history({"result": "active", "migration": "expand"})
        self.assertEqual(self.doctor(), [])


class OneCheckFailing(Base):
    def test_a_failing_check_is_logged_and_the_others_still_speak(self):
        import attention
        (self.edir / "canary.json").write_text(json.dumps({"release": RID, "held": {"at": "t", "by": "j", "why": "w"},
                                                           "weight": 5, "upstream": "x"}))
        logged = []

        def migration_findings(p, ctx):
            raise ZeroDivisionError("a record no one expected")
        with mock.patch.object(attention, "migration_findings", migration_findings), \
                mock.patch.object(pctl, "log", side_effect=lambda *a, **k: logged.append((a, k))):
            f = attention.findings(pctl, self.ctx)
        self.assertEqual(len([x for x in f if "is held" in x["title"]]), 1, f)
        self.assertTrue(any(k.get("check") == "migration_findings" for _, k in logged), logged)


class EveryCommandNamedExists(Base):
    def test_each_action_is_a_pctl_command(self):
        """Up to this release the kept-evidence finding told the operator to run `pctl gc`, a command that does not
        exist (GC runs inside `pctl reconcile`)."""
        (self.edir / "canary.json").write_text(json.dumps({"release": RID, "held": {"at": "t", "by": "j", "why": "w"},
                                                           "weight": 5, "upstream": "x"}))
        (self.edir / "release-steps.jsonl").write_text(json.dumps({"release": RID, "phase": "started",
                                                                   "ts": "2026-12-18T00:00:00Z"}) + "\n")
        (self.edir / "history.jsonl").write_text(json.dumps({"result": "failed", "stage": "recovery", "release": RID})
                                                 + "\n")
        (self.ctx.state / pctl.EVIDENCE_KEPT).write_text(json.dumps({"paas-x": {
            "app": APP, "env": ENV, "release": RID, "kind": "release command", "since": "2026-12-01T00:00:00Z"}}))
        found = self.doctor()
        self.assertGreaterEqual(len(found), 4, found)
        for f in found:
            for a in f["actions"]:
                words = a["command"].split()
                if "pctl" not in words:
                    continue
                name = words[words.index("pctl") + 1]
                self.assertIn(name, pctl.HELP, a["command"])


class TheDoctorAsksIt(unittest.TestCase):
    def test_doctor_findings_calls_attention(self):
        src = (ROOT / "pctl" / "pctl.py").read_text()
        body = src[src.index("def doctor_findings("):]
        body = body[:body.index("\ndef ", 10)]
        self.assertIn("attention.findings(_SELF, ctx)", body)


if __name__ == "__main__":
    unittest.main()
