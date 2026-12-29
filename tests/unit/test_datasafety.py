"""Is my data safe? Every surface gives the same answer (pctl/datasafety.py, OPX-13), and readiness shows no green it did
not check (OPX-14)."""
import json
import re
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))

import datasafety  # noqa: E402
import intel  # noqa: E402
import pctl  # noqa: E402
import recovery  # noqa: E402
import situation  # noqa: E402

NOW = 1_800_000_000.0
HERE, AWAY = {"where": "this host", "provider": "a directory", "endpoint": "/b"}, {"where": "off-server", "provider": "S3", "endpoint": "x"}
DONE = {"last_complete": {"ts": "2027-01-14T03:00:00Z"}, "last_run": {"ts": "2027-01-14T03:00:00Z", "ok": True}}
PROOF = {"proof": {"ts": "2027-01-12T03:00:00Z", "ok": True, "proved": ["files"]}}
CASES = {
    "none": {"configured": False},
    "never": {"configured": True, "target": AWAY},
    "local": {"configured": True, "target": HERE, **DONE, **PROOF, "keys_escrowed": True},
    "keys": {"configured": True, "target": AWAY, **DONE, **PROOF},
    "unproven": {"configured": True, "target": AWAY, **DONE, "keys_escrowed": True},
    "proven": {"configured": True, "target": AWAY, **DONE, **PROOF, "keys_escrowed": True},
}


class Judge(unittest.TestCase):
    def test_every_level(self):
        for want, bk in CASES.items():
            with self.subTest(want):
                got = datasafety.judge(bk, now=NOW)
                self.assertEqual(got["level"], want)
                self.assertEqual(got["safe"], want in ("unproven", "proven"))
                self.assertTrue(got["said"].startswith("Yes" if got["safe"] else "No"), got["said"])

    def test_no_backup_is_serious_once_there_is_something_to_lose(self):
        self.assertEqual(datasafety.judge(CASES["none"], {})["severity"], "medium")
        got = datasafety.judge(CASES["none"], {"databases": 1, "volumes": 2})
        self.assertEqual(got["severity"], "high")
        self.assertEqual(got["why"], ["this server holds 1 database and 2 volumes of apps, and nowhere else is a copy"])

    def test_what_could_not_be_counted_is_not_nothing(self):
        def fail(*a):
            raise OSError("no permission")
        said = []
        p = types.SimpleNamespace(log=lambda level, msg, **kw: said.append(msg))
        with mock.patch.dict(sys.modules, {"services": types.SimpleNamespace(all_services=fail),
                                           "backuprun": types.SimpleNamespace(volumes=lambda p, c: [], not_backed_up=lambda p, c: {})}):
            d = datasafety.data(p, None)
        self.assertEqual(d, {"databases": 0, "volumes": 0, "unread": ["databases"]})
        self.assertEqual(said, ["the databases of this server could not be counted"])
        got = datasafety.judge({"configured": False}, d)
        self.assertEqual((got["severity"], got["why"]), ("high", ["the databases of this server could not be read"]))

    def test_a_proof_that_failed_proves_nothing(self):
        bad = {**CASES["proven"], "proof": {"ts": "2027-01-12T03:00:00Z", "ok": False, "failed": ["x"]}}
        self.assertEqual(datasafety.judge(bad)["level"], "unproven")
        self.assertEqual(datasafety.judge(CASES["proven"], now=NOW)["proven_days"], 3)

    def test_a_proof_that_skipped_everything_or_found_nothing_due_proves_nothing(self):
        for rec in ({"skipped": {"files": "the restored files need 90 GiB, 10 GiB are free"}}, {"skipped": {}}):
            with self.subTest(rec):
                run = {**CASES["proven"], "proof": {"ts": "2027-01-15T03:00:00Z", "ok": True, "proved": [], "failed": [], **rec}}
                self.assertEqual(datasafety.judge(run)["level"], "unproven")
                run["last_restore_test"] = {"ts": "2027-01-10T03:00:00Z", "ok": True}
                self.assertEqual(datasafety.judge(run)["proven"], "2027-01-10T03:00:00Z")      # not the day it looked

    def test_the_daily_copy_counts_as_away_and_brings_its_keys(self):
        bk = {"configured": True, "target": HERE, **DONE, "offsite_copy": {"where": "x", "at": "2027-01-14T03:00:00Z"}}
        self.assertEqual(datasafety.judge(bk)["level"], "unproven")

    def test_records_of_any_shape(self):
        for bk in ({}, {"configured": None, "target": None, "proof": [], "last_drill": "x"}, {**CASES["proven"], "proof": {"ts": "not a time", "ok": True}}):
            self.assertIn(datasafety.judge(bk)["level"], datasafety.LEVELS)


class Server(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        d = Path(t.name)
        (d / "platform.toml").write_text(f'[platform]\nstate_dir = "{d}/state"\nrun_dir = "{d}/run"\nbackup_env = "{d}/backup.env"\n')
        (d / "state").mkdir()
        self.ctx = pctl.Ctx(d / "platform.toml")
        self.ctx.p["require_signed_commits"] = True
        self.go = {"signer_check": {"source": "facts"}, "signers": [], "repo": {"kind": "remote"}, "reconcile_paused": False}
        self.jobs = [{"name": "reconcile", "active": True, "failed": False}]
        for name, new in {"gitops_status": lambda c: self.go, "automation": lambda c: {"jobs": self.jobs},
                          "audit_cached": lambda c, ttl: {}, "_snapshots": lambda c: [], "backup_status": lambda c: self.bk,
                          "cached": lambda c, k, t, fn: fn(), "run": lambda *a, **k: mock.Mock(returncode=1, stdout="", stderr="")}.items():
            p = mock.patch.object(pctl, name, new)
            p.start()
            self.addCleanup(p.stop)


class OneAnswer(Server):
    """The doctor, Recovery, Situation and readiness about a server that never had a backup, and about each other case."""

    def answers(self, bk: dict) -> dict:
        self.bk = {**bk, "safety": datasafety.judge(bk, {"databases": 1}, NOW), "keys_escrowed": bk.get("keys_escrowed", False)}
        doc = intel.doctor({"proxy": True, "apps": []}, {}, {"issues": []}, {}, {}, [], 5.0 if bk.get("last_complete") else None, None, None, self.bk)
        ready = {i["id"]: i for i in pctl.readiness(self.ctx)["items"]}
        rec = recovery.overview(pctl, self.ctx)
        facts = {"now": NOW, "apps": [], "services": [], "backup": {
            "off_server": (bk.get("target") or {}).get("where") == "off-server", "keys_escrowed": self.bk["keys_escrowed"], "verdict": rec["verdict"],
            **{k: self.bk["safety"].get(k) for k in ("level", "severity", "said", "why")}}}
        return {"doctor": json.dumps(doc), "readiness": json.dumps(ready["offsite"]), "recovery": rec["verdict"] + json.dumps(rec["levels"][2]),
                "situation": json.dumps(situation.build(facts))}, doc

    def test_nobody_speaks_of_a_backup_that_does_not_exist(self):
        for case in ("none", "never"):
            told, doc = self.answers(CASES[case])
            for who, text in told.items():
                with self.subTest(case=case, who=who):
                    self.assertNotIn("ackups exist only on this server", text)
                    self.assertNotIn("this host only", text)
        told, doc = self.answers(CASES["none"])
        self.assertEqual([f["severity"] for f in doc if f["title"] == "Backups are not configured"], ["high"])     # it is pushed
        for who in ("readiness", "recovery"):
            self.assertIn("no backup is configured", told[who])

    def test_the_levels_name_no_backup_that_does_not_exist(self):
        """Bridge's Recovery page said "From: local repository, included in the backups" of a server without any."""
        self.go["repo"] = {"kind": "local"}
        self.answers(CASES["none"])
        by = {x["id"]: x["from"] for x in recovery.overview(pctl, self.ctx)["levels"]}
        self.assertEqual((by["config"], by["repository"], by["data"]), (None, "local repository, on this server only", None))
        self.answers(CASES["local"])
        by = {x["id"]: x["from"] for x in recovery.overview(pctl, self.ctx)["levels"]}
        self.assertEqual(by["repository"], "local repository, included in the backups")
        self.assertIn("restic snapshots", by["config"])

    def test_the_other_answers(self):
        told, _ = self.answers(CASES["local"])
        self.assertIn("exist only on this server", told["recovery"])
        told, _ = self.answers(CASES["proven"])
        self.assertIn("last restored as a test", told["recovery"])

    def test_backup_status_carries_it(self):
        mock.patch.stopall()
        self.assertEqual(pctl.backup_status(self.ctx)["safety"]["level"], "none")


class Readiness(Server):
    def item(self, which: str) -> dict:
        self.bk = {**CASES["proven"], "safety": datasafety.judge(CASES["proven"]), "keys_escrowed": True}
        return {i["id"]: i for i in pctl.readiness(self.ctx)["items"]}[which]

    def test_a_timer_that_is_off_is_not_running(self):
        self.assertTrue(self.item("reconcile")["ok"])
        self.jobs = [{"name": "reconcile", "active": False}]
        self.assertEqual((self.item("reconcile")["ok"], self.item("reconcile")["detail"]), (False, "its timer is off"))
        self.jobs = []
        self.assertIn("not known", self.item("reconcile")["detail"])
        self.jobs, self.go["reconcile_paused"] = [{"name": "reconcile", "active": True}], True
        self.assertFalse(self.item("reconcile")["ok"])

    def test_signing_needs_a_signer_and_a_server_that_asks_for_one(self):
        self.assertFalse(self.item("signing")["ok"])                            # no signer at all
        self.go["signers"] = [{"principal": "me"}]
        self.assertTrue(self.item("signing")["ok"])
        self.ctx.p["require_signed_commits"] = False
        got = self.item("signing")
        self.assertFalse(got["ok"])
        self.assertIn("not required", got["detail"])
        self.ctx.p["require_signed_commits"], self.go["signers"] = True, [{"principal": "me", "private_key_on_host": "/k"}]
        self.assertFalse(self.item("signing")["ok"])

    def test_no_item_names_a_file_that_is_not_there(self):
        self.bk = {"configured": False, "keys_escrowed": False}
        self.go["repo"] = {"kind": "local"}
        for i in pctl.readiness(self.ctx)["items"]:
            for f in re.findall(r"(?:docs|host|poc)/[\w./-]+\.\w+", str(i["action"])):
                self.assertTrue((ROOT / f).is_file(), f"{i['id']}: {f}")


if __name__ == "__main__":
    unittest.main()
