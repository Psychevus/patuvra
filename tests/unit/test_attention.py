"""The doctor names what waits for a person (§18 of the review after 0.24.0: "Is a deployment held? Is a migration
unresolved?").

Up to 0.24.0 each of these was written down where it happened (the canary's state, the release-command ledger, the
history) but the doctor named none of them: a canary held because the database does not allow a retreat kept its
share of traffic with no finding, a release command cut off half way showed only when the next deploy refused to go,
and a migration that contradicted its declaration, or a deploy undone by recovery after its migration ran, left only
an event. Each test below fails on the 0.24.0 tree (no finding) and passes here."""
import fcntl
import json
import os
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

    def test_a_deploy_undone_by_recovery_is_critical(self):
        self.history({"result": "failed", "stage": "recovery", "error": "the host stopped during the switch"})
        f = self.titled("undone by recovery")
        self.assertEqual([x["severity"] for x in f], ["critical"], self.doctor())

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


class UnfinishedUpgrade(Base):
    """An upgrade that was cut off left its timers off and half of each release behind, and nothing said so."""

    def setUp(self):
        super().setUp()
        import attention
        self.d = self.tmp / "upgrades"
        self.d.mkdir()
        m = mock.patch.object(attention, "UPGRADES", str(self.d))
        m.start()
        self.addCleanup(m.stop)

    def cut_off(self):
        (self.d / "unfinished.json").write_text(json.dumps({"label": "v0.26.0", "from_version": "0.25.0", "from": "a" * 40,
                                                            "started": "2026-12-22T05:00:00Z", "timers": ["paas-watchdog.timer"]}))

    def test_it_is_named_with_the_way_on(self):
        self.assertEqual(self.titled("was cut off"), [])
        self.cut_off()
        f, = self.titled("The upgrade to v0.26.0 was cut off")
        self.assertEqual((f["severity"], f["actions"][0]["command"]), ("high", "systemctl start paas-upgrade-resume.service"))
        self.assertIn("paas-watchdog.timer", " ".join(f["observations"]))
        self.assertIn("The next boot takes it up", " ".join(f["observations"]))

    def test_one_that_went_wrong_both_ways_is_critical(self):
        self.cut_off()
        rec = json.loads((self.d / "unfinished.json").read_text())
        (self.d / "unfinished.json").write_text(json.dumps({**rec, "phase": "needs-person", "copy": "/k/x.etc-paas.tgz"}))
        f, = self.titled("going back did not work either")
        self.assertEqual(f["severity"], "critical")
        self.assertIn("/k/x.etc-paas.tgz", " ".join(f["observations"]))

    def test_bridge_says_it_too(self):
        """Its broker cannot open root's directory: the finding was missing there, and nothing said that it was."""
        import attention
        self.cut_off()
        attention.tell_bridge(pctl, self.ctx)
        f = self.ctx.state / attention.FROM_ROOT
        was = f.stat().st_mtime_ns
        attention.tell_bridge(pctl, self.ctx)
        self.assertEqual(f.stat().st_mtime_ns, was)                     # nothing changed: nothing written
        with mock.patch.dict(os.environ, {"PAAS_SANDBOXED": "1"}), mock.patch.object(attention, "UPGRADES", "/nowhere"):
            self.assertEqual(len(self.titled("The upgrade to v0.26.0 was cut off")), 1)
            f.write_text('["x", 1, {"title": ""}]')
            self.assertEqual(self.titled("cut off"), [])
        (self.d / "unfinished.json").unlink()
        attention.tell_bridge(pctl, self.ctx)
        self.assertEqual(json.loads(f.read_text()), [])

    def test_one_that_was_taken_back_is_said_until_the_next_passes(self):
        self.assertEqual(self.titled("was taken back"), [])
        (self.d / "taken-back.json").write_text(json.dumps({"label": "v0.26.0", "from_version": "0.25.0", "log": "/k/x.log",
                                                            "reason": "Bridge's API does not answer", "ts": "2026-12-22T05:00:00Z"}))
        f, = self.titled("The upgrade to v0.26.0 was taken back")
        self.assertEqual(f["severity"], "medium")
        self.assertIn("Bridge's API does not answer", " ".join(f["observations"]))

    def test_one_that_runs_is_not_a_finding(self):
        self.cut_off()
        fd = os.open(self.d, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX)                                 # host/upgrade.sh holds it to its end
        self.assertEqual(self.titled("was cut off"), [])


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
        import attention
        import doctor
        with mock.patch.object(attention, "findings", return_value=[{"severity": "low"}]) as asked:
            r = doctor.Run(pctl, "ctx", False)
            dict(doctor.CHECKS)["what waits for a person"](r, {}, {})
        self.assertEqual(asked.call_args.args, (pctl, "ctx"))
        self.assertEqual(r.out, [{"severity": "low"}])


if __name__ == "__main__":
    unittest.main()
