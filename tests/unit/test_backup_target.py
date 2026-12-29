"""Where the backups go, and whether they are the ones deletion protection was proven for (R11-37).

backup-restore.md documents the off-server layout as RESTIC_REPOSITORY_BASE + RESTIC_EPOCH=monthly (a repository per
month, each locked by its own rules). Up to 0.24 only `pctl backup run` knew it: root's record of the backups, Bridge's
readiness and recovery views, the doctor and the recovery kit read RESTIC_REPOSITORY alone, so that setup was "a local
directory on this host" there, and the kit a person opens after losing the host named that as the backup target.
And "Backups cannot be deleted from this host" was shown as verified whenever the R2 connection of Bridge had seen a
delete refused in lockprobe/ of its bucket: with the backups in a local directory, in another bucket, nowhere at all,
or in a month whose rules had run out. Measured with /home/user/work/r1137/probe.py (evidence
release/evidence/apex3/backup_target-r11-37.txt).
"""
import datetime as dt
import importlib.util
import io
import json
import sys
import tarfile
import tempfile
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
import recoverykit  # noqa: E402

ACCT = "0123456789abcdef0123456789abcdef"
BASE = f"s3:https://{ACCT}.r2.cloudflarestorage.com"
MONTHLY = f"RESTIC_REPOSITORY_BASE={BASE}/patuvra-backups\nRESTIC_EPOCH=monthly\nRESTIC_PASSWORD_FILE=/k/restic.pass\n"


class _Host(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = Path(self.tmp.name)
        keys = t / "keys"; keys.mkdir()
        (keys / "host.agekey").write_text("AGE-SECRET-KEY-1X\n"); (keys / "restic.pass").write_text("pw\n")
        self.env_file = t / "backup.env"
        conf = t / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{t}/state"\nrun_dir = "{t}/run"\nage_identity = "{keys}/host.agekey"\n'
                        f'backup_env = "{self.env_file}"\nledger_dir = "{t}/ledger"\n')
        self.ctx = pctl.Ctx(conf)
        self.ig = t / "state" / "integrations"; self.ig.mkdir(parents=True)
        self.epoch = backupstate.backup_epoch()

    def tearDown(self):
        self.tmp.cleanup()

    def root_saw(self, state="granted", epoch=None, bucket="patuvra-backups"):
        """Root's own probe of the month's lock with backup.env's key, as pctl.backup_lock_check records it."""
        led = Path(self.tmp.name) / "ledger"
        led.mkdir(mode=0o700, exist_ok=True)
        (led / "backup-status.json").write_text(json.dumps({"lock": {
            "ts": "t", "epoch": epoch or self.epoch, "endpoint": f"{ACCT}.r2.cloudflarestorage.com", "bucket": bucket,
            "state": state, "detail": "delete refused (409)" if state == "granted" else "deleted (204)"}}))

    def old_connection(self, bucket="patuvra-backups"):
        """Bridge's R2 connection as 0.23 left it: a key in the store and a lock it called verified."""
        (self.ig / "r2.json").write_text(json.dumps({"public": {"account_id": ACCT, "bucket": bucket}, "connected_at": "x"}))
        (self.ig / "r2.status.json").write_text(json.dumps({"caps": {"read": {"state": "granted"}, "write": {"state": "granted"},
                                                                    "lock": {"state": "granted", "epoch": self.epoch,
                                                                             "detail": "delete refused (409)"}}}))

    def readiness(self):
        class R:
            returncode, stdout, stderr = 1, "", ""
        with mock.patch.object(pctl, "run", lambda *a, **k: R()), \
                mock.patch.object(pctl, "audit_cached", lambda c, ttl: {}), \
                mock.patch.object(pctl, "gitops_status", lambda c: {"signer_check": {"source": "unknown"}, "signers": [],
                                                                    "repo": {"kind": "none"}, "reconcile_paused": True}):
            return {i["id"]: i for i in pctl.readiness(self.ctx)["items"]}


class Sftp(_Host):
    def test_the_backups_own_key_goes_with_the_settings(self):
        keys = Path(self.tmp.name) / "keys"
        self.env_file.write_text("RESTIC_REPOSITORY=sftp:me@203.0.113.9:/srv/p\nRESTIC_PASSWORD_FILE=/k/restic.pass\n")
        self.assertEqual(pctl.backup_env(self.ctx)[backupstate.resticcmd.SSH_ARGS], "")
        (keys / "backup_key").write_text("k")
        self.assertIn(f"-i {keys}/backup_key", pctl.backup_env(self.ctx)[backupstate.resticcmd.SSH_ARGS])
        self.env_file.write_text("RESTIC_REPOSITORY_BASE=sftp:me@203.0.113.9:/srv/p\nRESTIC_EPOCH=monthly\n")
        self.assertIn("backup_key", pctl.backup_env(self.ctx)[backupstate.resticcmd.SSH_ARGS])                # a repository a month
        self.env_file.write_text(MONTHLY)
        self.assertNotIn(backupstate.resticcmd.SSH_ARGS, pctl.backup_env(self.ctx))                           # nothing to do with S3

    def test_a_lost_server_is_put_back_with_the_key_of_its_kit(self):
        kit = Path(self.tmp.name) / "kit" / "keys"
        kit.mkdir(parents=True)
        (kit / "backup_key").write_text("k")
        self.env_file.write_text("RESTIC_REPOSITORY=sftp:me@203.0.113.9:/srv/p\n")
        self.ctx.restic_password = str(kit / "restic.pass")
        self.assertIn(f"-i {kit}/backup_key", pctl.backup_env(self.ctx)[backupstate.resticcmd.SSH_ARGS])

    def test_none_is_configured_says_where_to_read_how(self):
        with self.assertRaises(pctl.PctlError) as e:
            pctl.backup_env(self.ctx)
        self.assertIn("backup-restore.md", e.exception.hint)


class Target(_Host):
    def test_the_documented_r2_layout_is_where_the_backups_go(self):
        self.env_file.write_text(MONTHLY)
        t = pctl.backup_facts(self.ctx)["target"]
        self.assertEqual((t["provider"], t["where"], t["endpoint"]), ("Cloudflare R2", "off-server", f"{ACCT}.r2.cloudflarestorage.com"))
        self.assertEqual((t.get("bucket"), t.get("prefix"), t.get("epoch")), ("patuvra-backups", "", self.epoch))
        self.assertEqual(pctl.backup_env(self.ctx)["RESTIC_REPOSITORY"], f"{BASE}/patuvra-backups/{self.epoch}")
        jan = dt.datetime(2027, 1, 31, tzinfo=dt.timezone.utc)
        self.assertEqual(pctl.backup_repository(pctl.parse_dotenv(MONTHLY.encode()), jan), f"{BASE}/patuvra-backups/epoch-2027-01")

    def test_a_base_without_monthly_epochs_names_no_repository(self):
        self.env_file.write_text(f"RESTIC_REPOSITORY_BASE={BASE}/b\n")        # restic refuses to run: not "this host"
        self.assertEqual(pctl.backup_facts(self.ctx)["target"]["where"], "nowhere")

    def test_s3_without_a_scheme_and_no_secrets_kept(self):
        t = pctl.backup_target(f"s3:{ACCT}.r2.cloudflarestorage.com/bkt/sub/dir")
        self.assertEqual((t["provider"], t["endpoint"], t["bucket"], t["prefix"]), ("Cloudflare R2", f"{ACCT}.r2.cloudflarestorage.com", "bkt", "sub/dir"))
        t = pctl.backup_target("rest:https://user:hunter2secret@backup.example.org:8000/repo")
        self.assertNotIn("hunter2secret", json.dumps(t))
        self.assertEqual(t["endpoint"], "backup.example.org")

    def test_only_a_host_under_r2_is_named_cloudflare_r2(self):
        # CodeQL (0.25.0 scan): the provider was judged by the host's text ending, so a host that only ends in the
        # same letters (no dot before r2) was named Cloudflare R2 and taken for R2's lock checks.
        for host in (f"evil{ACCT}r2.cloudflarestorage.com", "evilr2.cloudflarestorage.com.example.org", "xr2.cloudflarestorage.com"):
            self.assertNotEqual(pctl.backup_target(f"s3:https://{host}/bkt/epoch-2026-12")["provider"], "Cloudflare R2", host)
        self.assertEqual(pctl.backup_target(f"s3:https://{ACCT}.R2.cloudflarestorage.com./bkt")["provider"], "Cloudflare R2")

    def test_offsite_readiness_and_the_doctor_see_the_r2_layout(self):
        self.env_file.write_text(MONTHLY)
        self.assertTrue(self.readiness()["offsite"]["ok"])
        bk = {"configured": True, "target": pctl.backup_facts(self.ctx)["target"], "keys_escrowed": True}
        titles = [f["title"] for f in intel.doctor({"proxy": True, "apps": []}, {"findings": []}, {"issues": []}, {}, {}, [],
                                                    None, None, None, bk)]
        self.assertNotIn("Backups never leave this host", titles)


class DeletionProtection(_Host):
    def immutable(self):
        i = self.readiness()["immutable"]
        return i["ok"], i["detail"]

    def test_proven_for_this_months_repository_in_the_backups_bucket(self):
        self.env_file.write_text(MONTHLY); self.root_saw()
        ok, why = self.immutable()
        self.assertTrue(ok, why)

    def test_not_claimed_for_backups_elsewhere(self):
        self.root_saw()
        for body, why in (("RESTIC_REPOSITORY=/srv/restic\n", "local directory"),
                          (f"RESTIC_REPOSITORY_BASE={BASE}/other-bucket\nRESTIC_EPOCH=monthly\n", "not for this month's repository other-bucket"),
                          (f"RESTIC_REPOSITORY={BASE}/patuvra-backups\n", "one repository for every month"),
                          (f"RESTIC_REPOSITORY_BASE={BASE}/patuvra-backups/paas\nRESTIC_EPOCH=monthly\n", "below paas/"),
                          (None, "not configured")):
            if body is None:
                self.env_file.unlink(missing_ok=True)
            else:
                self.env_file.write_text(body)
            ok, detail = self.immutable()
            self.assertFalse(ok, body)
            self.assertIn(why, detail)

    def test_a_month_whose_lock_was_not_proven_is_not_protected(self):
        self.env_file.write_text(MONTHLY)
        self.assertFalse(self.immutable()[0])                  # root has not checked
        self.root_saw(epoch="epoch-2000-01")                    # another month
        self.assertFalse(self.immutable()[0])
        self.root_saw()
        (self.ig / "r2.unlock.json").write_text(json.dumps({"unlockable": True}))   # Bridge's token could undo the rules
        ok, detail = self.immutable()
        self.assertFalse(ok)
        self.assertIn("can change the bucket's lock rules", detail)

    def test_only_roots_own_check_counts(self):
        """Since 0.24 Bridge keeps no key to the bucket (B-BACKUP): a connection it kept before claims nothing."""
        self.env_file.write_text(MONTHLY)
        self.old_connection()                                  # 0.23's "verified", no word from root
        self.assertFalse(self.immutable()[0])
        self.root_saw("missing")                               # root saw the delete go through
        self.assertFalse(self.immutable()[0])
        self.root_saw("granted")
        self.assertTrue(self.immutable()[0])

    def test_the_integration_features_say_what_the_backups_do(self):
        import integrations as ig
        self.root_saw()
        self.env_file.write_text("RESTIC_REPOSITORY=/srv/restic\n")
        f = {x["id"]: x for x in ig.overview(self.ctx, pctl.backups_judged(self.ctx))["features"]}
        self.assertFalse(f["ransomware"]["ready"]); self.assertFalse(f["offsite_backup"]["ready"])
        self.assertTrue(f["ransomware"]["missing"])
        self.env_file.write_text(MONTHLY)
        ov = ig.overview(self.ctx, pctl.backups_judged(self.ctx))
        f = {x["id"]: x for x in ov["features"]}
        self.assertTrue(f["ransomware"]["ready"]); self.assertTrue(f["offsite_backup"]["ready"])
        r2 = next(p for p in ov["providers"] if p["id"] == "r2")             # the card is root's record
        self.assertEqual((r2["connected"], r2["meta"]["bucket"], r2["status"]["caps"]["lock"]["state"], r2["legacy_key"]),
                         (True, "patuvra-backups", "granted", False))


class Kit(_Host):
    def readme(self):
        blob, _ = pctl.kit_bytes(self.ctx)
        with tarfile.open(fileobj=io.BytesIO(blob)) as tar:
            return tar.extractfile("RECOVERY.md").read().decode()

    def test_the_kit_names_the_monthly_repositories(self):
        self.env_file.write_text(MONTHLY.replace("/k/", f"{self.tmp.name}/keys/"))
        r = self.readme()
        self.assertIn(f"backup target: Cloudflare R2 at {ACCT}.r2.cloudflarestorage.com, bucket patuvra-backups (off-server)", r)
        self.assertIn("export RESTIC_REPOSITORY=$RESTIC_REPOSITORY_BASE/" + self.epoch, r)
        self.assertIn("Each month is its own repository, epoch-YYYY-MM", r)
        self.assertIn("restic check --read-data", r)
        self.assertIn("services/<service>/dump.rdb > dump.rdb      (Valkey)", r)        # every kind of database by hand
        self.assertNotIn("sftp.args", r)                                               # an S3 target needs no key file

    def test_an_sftp_kit_reads_the_backups_with_its_own_key(self):
        """The backups over SFTP are an ordinary restic repository too, but only the key that wrote them opens them, and the
        kit carries it: every by-hand command names it, or a lost server could not be read at all."""
        keys = Path(self.tmp.name) / "keys"
        (keys / "backup_key").write_text("PRIVATE")
        (keys / "backup_known_hosts").write_text("[203.0.113.9]:22 ssh-ed25519 AAAA")
        self.env_file.write_text("RESTIC_REPOSITORY_BASE=sftp:keeper@203.0.113.9:/srv/keep\nRESTIC_EPOCH=monthly\n"
                                 f"RESTIC_PASSWORD_FILE={keys}/restic.pass\n")
        r = self.readme()
        self.assertIn("backup target: SFTP", r)
        self.assertIn("- keys/backup_key\n", r)                                         # it travels in the kit
        self.assertIn(recoverykit.SFTP + " check --read-data", r)
        self.assertIn(recoverykit.SFTP + " dump --tag svc:<service> latest services/<service>/dump.rdb", r)
        self.assertNotIn("PRIVATE", r)                                                  # the key's bytes are never in the text

    def test_a_kit_without_backups_says_so(self):
        self.assertIn("backup target: not configured", self.readme())


class LockRules(unittest.TestCase):
    def test_each_month_locks_its_own_probe(self):
        r = pctl.lock_rules(dt.date(2026, 12, 2), 3, 45)
        prefixes = [x["prefix"] for x in r["lock"]["rules"]]
        for ep in ("epoch-2026-12", "epoch-2027-01", "epoch-2027-02"):
            self.assertIn(f"{ep}/lockprobe", prefixes)
        self.assertNotIn("epoch-2027-03/lockprobe", prefixes)
        self.assertLessEqual(len(pctl.lock_rules(dt.date(2026, 12, 2), 120, 45)["lock"]["rules"]), 1000)   # R2's limit


class DoctorActions(unittest.TestCase):
    def test_both_backup_findings_send_the_owner_to_backup_env(self):
        st = {"proxy": True, "apps": []}
        for bk in ({"configured": False}, {"configured": True, "target": pctl.backup_target("/srv/restic"), "keys_escrowed": True}):
            fs = [f for f in intel.doctor(st, {"findings": []}, {"issues": []}, {}, {}, [], None, None, None, bk)
                  if f["title"] in ("Backups are not configured", "Backups never leave this host")]
            self.assertTrue(fs, bk)
            for f in fs:      # connecting R2 in Bridge checks a bucket; it never decides where the backups go
                self.assertTrue(all("backup.env" in a["command"] for a in f["actions"]), f["actions"])


if __name__ == "__main__":
    unittest.main()
