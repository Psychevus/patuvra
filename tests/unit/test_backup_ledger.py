"""Root judges the backups from its own record, not from files the console broker writes (R11-36).

Up to 0.24 root's doctor took the age of the last backup from the event log and the recovery kit's key digests, the
last restore test and the last check from backup/status.json, both in the state tree the broker writes. A broker
taken over could keep the doctor from saying "Restore keys changed since the last recovery kit" (high: if this host
is lost, the backups cannot be opened) by planting a kit record with the current digests, which root's own record of
the backups (backup/facts.json) shows it; and from saying "Last backup is N h old" (high) by appending a
backup.succeeded event; and it set the backup metric the same way. Root's ledger directory is root's (0700). A
failing backup still notifies when it fails (root's unit sends it) and its failed unit still shows: what was lost
was the standing finding.
"""
import importlib.util
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
spec = importlib.util.spec_from_file_location("pctl", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pctl)
import backupstate  # noqa: E402
import intel  # noqa: E402


class Ledger(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = self.t = Path(self.tmp.name)
        (t / "state").mkdir()
        (t / "keys").mkdir()
        for n in ("restic.pass", "host.agekey"):
            (t / "keys" / n).write_text("old " + n)
        (t / "backup.env").write_text("RESTIC_REPOSITORY=s3:https://example.r2.cloudflarestorage.com/b\n")
        conf = t / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{t}/state"\nrun_dir = "{t}/run"\nrepo_dir = "{t}/repo"\n'
                        f'memory_budget = "1g"\ndomain = "poc.test"\nbackup_env = "{t}/backup.env"\n'
                        f'age_identity = "{t}/keys/host.agekey"\nledger_dir = "{t}/ledger"\n')
        self.ctx = pctl.Ctx(conf)
        self.quiet = mock.patch.object(pctl, "record_backup_facts", lambda ctx: {})
        self.quiet.start()
        self.addCleanup(self.quiet.stop)
        self.env = mock.patch.dict(os.environ, {"PAAS_SANDBOXED": ""})
        self.env.start()
        self.addCleanup(self.env.stop)

    def tearDown(self):
        self.tmp.cleanup()

    def plant(self, data: dict):
        """What a broker taken over writes: the state tree's copy, and an event."""
        f = self.ctx.state / backupstate.BACKUP_STATUS
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(json.dumps(data))

    def findings(self, bk, age):
        st = {"proxy": True, "apps": []}
        return {f["title"]: f["severity"] for f in intel.doctor(st, {"findings": []}, {"issues": []}, {}, {}, [], age,
                                                                None, None, bk)}

    def test_a_planted_kit_record_does_not_hide_keys_that_changed_since_the_kit(self):
        pctl.backup_note(self.ctx, "kit", digests=pctl.recovery_key_digests(self.ctx), encrypted_to="passphrase")
        (self.t / "keys" / "restic.pass").write_text("rotated")              # the owner rotates; no new kit yet
        self.plant({"kit": {"ts": pctl.iso(), "digests": pctl.recovery_key_digests(self.ctx)}})
        with mock.patch.object(pctl, "run", side_effect=OSError("no docker here")):
            bk = pctl.backup_status(self.ctx)
        self.assertTrue(bk["keys_changed_since_kit"], bk)
        self.assertEqual(self.findings(bk, 1.0).get("Restore keys changed since the last recovery kit"), "high")

    def test_a_planted_success_event_does_not_make_an_old_backup_new(self):
        pctl.backup_note(self.ctx, "run", ok=True, snapshot="abc")
        led = json.loads(backupstate.backup_ledger(self.ctx).read_text())
        led["run"]["ts"] = pctl.iso(time.time() - 50 * 3600)                 # the last real backup, 50 h ago
        backupstate.backup_ledger(self.ctx).write_text(json.dumps(led))
        self.ctx.event("backup.succeeded", snapshot="planted")              # the broker's line in events.jsonl
        self.plant({"run": {"ts": pctl.iso(), "ok": True}})
        age = pctl.backup_age_h(self.ctx)
        self.assertGreater(age, 49)
        self.assertIn("Last backup is 50 h old", self.findings({"configured": True, "keys_escrowed": True}, age))

    def test_the_newest_snapshot_restic_lists_counts_too(self):
        self.quiet.stop()                                                   # the real record, restic's list faked
        snaps = [{"id": "a1", "time": pctl.iso(time.time() - 7200), "paths": 3}]
        with mock.patch.object(pctl, "_snapshots", lambda ctx: snaps), mock.patch.object(pctl, "offsite_status", lambda c: None):
            pctl.record_backup_facts(self.ctx)
        self.quiet.start()
        age = pctl.backup_age_h(self.ctx)
        self.assertAlmostEqual(age, 2.0, delta=0.1)
        self.assertEqual(json.loads(backupstate.backup_ledger(self.ctx).read_text())["snapshots"]["listed"], 1)

    def test_bridge_does_not_take_a_backup_of_the_old_server_for_one_of_this(self):
        """After a takeover the event log still names the old primary's backups. Bridge took the newest of them, and did not say
        that this server has no complete backup yet; the command line did."""
        self.ctx.event("backup.succeeded", snapshot="of the old primary")
        with mock.patch.object(pctl, "in_broker", return_value=True):
            self.assertIsNone(pctl.backup_age_h(self.ctx))
            self.plant({"run": {"ts": pctl.iso(time.time() - 7200), "ok": True}})          # root's copy for Bridge
            self.assertAlmostEqual(pctl.backup_age_h(self.ctx), 2.0, delta=0.1)

    def test_the_ledger_is_roots_own_and_bridge_still_sees_the_same(self):
        pctl.backup_note(self.ctx, "verify", ok=True)
        led = backupstate.backup_ledger(self.ctx)
        self.assertEqual(oct(led.stat().st_mode & 0o777), "0o600")
        self.assertEqual(oct(led.parent.stat().st_mode & 0o777), "0o700")
        view = json.loads((self.ctx.state / backupstate.BACKUP_STATUS).read_text())
        self.assertEqual(view, json.loads(led.read_text()))
        with mock.patch.dict(os.environ, {"PAAS_SANDBOXED": "1"}):         # the broker reads the copy it is given
            self.assertEqual(pctl.backup_record(self.ctx)["verify"]["ok"], True)
            with self.assertRaisesRegex(pctl.PctlError, "written by root"):
                pctl.backup_note(self.ctx, "kit", digests={})

    def test_an_upgrade_takes_over_the_kit_and_restore_test_once_and_nothing_else(self):
        self.plant({"kit": {"ts": "2026-12-01T00:00:00Z", "digests": {"restic.pass": "x"}},
                    "restore_test": {"ts": "2026-12-02T00:00:00Z", "ok": True},
                    "run": {"ts": pctl.iso(), "ok": True}})
        self.assertEqual(pctl.backup_record(self.ctx), {})                  # read before the first write: empty
        pctl.backup_note(self.ctx, "verify", ok=True)
        led = json.loads(backupstate.backup_ledger(self.ctx).read_text())
        self.assertEqual(sorted(led), ["imported", "kit", "restore_test", "verify"])
        self.assertEqual(led["imported"]["kinds"], ["kit", "restore_test"])
        self.plant({"kit": {"ts": pctl.iso(), "digests": {"restic.pass": "planted"}}})
        pctl.backup_note(self.ctx, "verify", ok=True)
        self.assertEqual(json.loads(backupstate.backup_ledger(self.ctx).read_text())["kit"]["digests"], {"restic.pass": "x"})

    def test_the_backup_metric_comes_from_roots_ledger(self):
        import datetime as dt
        import types
        import openmetrics
        then = time.time() - 50 * 3600
        pctl.backup_note(self.ctx, "run", ok=True, snapshot="abc")
        led = json.loads(backupstate.backup_ledger(self.ctx).read_text())
        led["run"]["ts"] = pctl.iso(then)
        backupstate.backup_ledger(self.ctx).write_text(json.dumps(led))
        self.plant({"run": {"ts": pctl.iso(), "ok": True}})
        p = types.SimpleNamespace(**{**vars(pctl), "VERSION": "9.9.9", "dt": dt, "status": lambda ctx: {},
                                     "signals_store": lambda ctx, m: {}, "routes_table": lambda ctx: {}})
        line = next(x for x in openmetrics.build(p, self.ctx).splitlines()
                    if x.startswith("paas_backup_last_success_timestamp_seconds "))
        self.assertAlmostEqual(float(line.split()[1]), then, delta=2)

if __name__ == "__main__":
    unittest.main()
