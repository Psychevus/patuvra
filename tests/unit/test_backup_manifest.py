"""The restore test trusts only the manifest root wrote for a snapshot (R9-2, B-BACKUP). The real-restic half is
tests/realistic/backup_manifest_e2e.py.
Run: python3 -m unittest discover -s tests/unit -v"""
import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
spec = importlib.util.spec_from_file_location("pctl_manifest", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pctl)
import backuprun  # noqa: E402
import jobs  # noqa: E402
import recovery  # noqa: E402
import retention  # noqa: E402

VOL = "/var/lib/docker/volumes/appdata/_data"
BARE = {"store_images": lambda *a: {}, "make_point": lambda *a: {"id": "rp"}}        # test_recovery_points.py has them
STUBS = {"services": SimpleNamespace(all_services=lambda c: []), "pitr": SimpleNamespace(on=lambda s: False)}


def done(stdout=""):
    return SimpleNamespace(returncode=0, stdout=stdout, stderr="")


class Case(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = Path(tmp.name) / "state"
        (self.state / "backup").mkdir(parents=True)
        self.events = []
        self.ctx = SimpleNamespace(state=self.state, event=lambda k, **kw: self.events.append((k, kw)), conf={},
                                   p={"repo_url": ""})

    def snapshot(self, manifest_bytes: bytes, files: dict, tags=None, paths=(VOL,)):
        """A fake restic whose newest snapshot restores these files and this manifest."""
        tags = tags if tags is not None else ["paas", pctl.MANIFEST_TAG + hashlib.sha256(manifest_bytes).hexdigest()]
        mrel = str(self.state / "backup" / "manifest.json")

        def run(cmd, **kw):
            if cmd[:2] == ["docker", "info"]:                     # Docker's data directory (foreign paths, R10-5)
                return done("/var/lib/docker\n")
            if cmd[1] == "snapshots":
                return done(json.dumps([{"id": "f" * 64, "short_id": "ffffffff", "time": "2026-12-14T03:00:00Z",
                                         "tags": tags, "paths": [str(self.state), *paths]},
                                        {"id": "e" * 64, "time": "2026-12-14T05:00:00+03:30", "paths": []}]))      # another server's, older
            if cmd[1] == "restore":
                self.assertEqual(cmd[2], "f" * 64)            # the snapshot that was listed, not "latest" again
                target = cmd[cmd.index("--target") + 1]
                for rel, data in {mrel: manifest_bytes, **files}.items():
                    p = Path(target + rel)
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_bytes(data)
                return done()
            raise AssertionError(cmd)
        return run

    def restore_test(self, run):
        with mock.patch.object(pctl, "backup_env", return_value={}), mock.patch.object(pctl, "run", side_effect=run), \
             mock.patch.object(pctl, "backup_note"):
            return pctl.backup_restore_test(self.ctx)


class Backup(Case):
    def test_the_snapshot_carries_the_digest_of_the_manifest_root_wrote(self):
        seen = []

        def run(cmd, **kw):
            seen.append(cmd)
            out = json.dumps({"message_type": "summary", "snapshot_id": "abc"}) if cmd[1] == "backup" else ""
            return done(out)
        man = {f"{VOL}/orders.csv": "a" * 64}
        with mock.patch.object(pctl, "backup_env", return_value={}), \
             mock.patch.object(backuprun, "paths", return_value=[str(self.state), VOL]), \
             mock.patch.object(backuprun, "file_manifest", return_value=man), \
             mock.patch.object(pctl, "run", side_effect=run), mock.patch.object(pctl, "backup_note"), \
             mock.patch.object(pctl, "backup_record", return_value={}), mock.patch.dict(sys.modules, STUBS), \
             mock.patch.multiple(recovery, **BARE), mock.patch.object(retention, "after_run", return_value={}):
            pctl.backup_run(self.ctx)
        written = (self.state / "backup" / "manifest.json").read_bytes()
        backup = next(c for c in seen if c[1] == "backup")
        self.assertIn(pctl.MANIFEST_TAG + hashlib.sha256(written).hexdigest(), backup)


class RestoreTest(Case):
    def test_the_live_manifest_is_not_used(self):
        data = b"rows\n"
        man = json.dumps({f"{VOL}/orders.csv": hashlib.sha256(data).hexdigest()}).encode()
        (self.state / "backup" / "manifest.json").write_text("{}")            # what a broker leaves behind
        r = self.restore_test(self.snapshot(man, {f"{VOL}/orders.csv": data}))
        self.assertEqual((r["ok"], r["checked"], r["manifest_verified"]), (True, 1, True), r)

    def test_a_snapshot_holding_paths_the_backup_never_takes_is_not_proof(self):
        # R10-5: whoever has the repository's password can write one (fails on 0.22.0, which proves it)
        data = b"rows\n"
        man = json.dumps({f"{VOL}/orders.csv": hashlib.sha256(data).hexdigest()}).encode()
        r = self.restore_test(self.snapshot(man, {f"{VOL}/orders.csv": data, "/etc/cron.d/planted": b"* * * * * root id\n"},
                                            paths=(VOL, "/etc/cron.d")))
        self.assertEqual((r["ok"], r["manifest_verified"], r.get("foreign_paths")), (False, False, ["/etc/cron.d"]), r)

    def test_a_backup_of_the_server_before_this_one_is_proven_too(self):
        """Its volumes lay in another directory of Docker's, and a directory was granted that nobody grants here."""
        there, data = "/data/docker/700000.700000/volumes/appdata/_data", b"rows\n"
        man = json.dumps({f"{there}/orders.csv": hashlib.sha256(data).hexdigest()}).encode()
        run = self.snapshot(man, {f"{there}/orders.csv": data}, paths=(there, "/srv/media"))
        with mock.patch.object(recovery, "points", lambda p, ctx: [{"id": "rp", "files": {"snapshot": "f" * 64, "paths": [there, "/srv/media"]}}]):
            r = self.restore_test(run)
        self.assertEqual((r["ok"], r["checked"], r["point"], r.get("foreign_paths")), (True, 1, "rp", None), r)
        self.assertEqual(self.restore_test(run)["foreign_paths"], [there, "/srv/media"])          # nobody wrote that down

    def test_a_restored_file_that_differs_fails(self):
        man = json.dumps({f"{VOL}/orders.csv": hashlib.sha256(b"rows\n").hexdigest()}).encode()
        r = self.restore_test(self.snapshot(man, {f"{VOL}/orders.csv": b"other\n"}))
        self.assertEqual((r["ok"], r["mismatched"]), (False, 1), r)
        self.assertNotIn("not_compared", r)

    def test_what_an_app_keeps_in_a_directory_it_was_given_is_compared_too(self):
        """It was in every backup, and in no restore test: the answer named the volumes' files as if they were all."""
        man = json.dumps({"/srv/media/a.jpg": hashlib.sha256(b"a").hexdigest(), f"{VOL}/x": hashlib.sha256(b"x").hexdigest()}).encode()
        left = {"files": {"snapshot": "f" * 64, "paths": [VOL, "/srv/media"], "not_compared": {"/srv/media": 7, VOL: 1}}, "id": "rp"}
        for have, ok in ((b"a", True), (b"b", False)):
            run = self.snapshot(man, {"/srv/media/a.jpg": have, f"{VOL}/x": b"x"}, paths=(VOL, "/srv/media"))
            with mock.patch.object(recovery, "points", lambda p, ctx: [left]):
                r = self.restore_test(run)
            self.assertEqual((r["ok"], r["checked"], r["not_compared"], r["manifest_verified"]), (ok, 2, 8, True), r)

    def test_a_manifest_changed_during_the_backup_is_not_proof(self):
        man = json.dumps({f"{VOL}/orders.csv": hashlib.sha256(b"x").hexdigest()}).encode()
        r = self.restore_test(self.snapshot(man, {f"{VOL}/orders.csv": b"x"},
                                            tags=["paas", pctl.MANIFEST_TAG + "0" * 64]))
        self.assertFalse(r["ok"])
        self.assertFalse(r["manifest_verified"])
        self.assertIn("not the one root wrote", r["why"])

    def test_a_snapshot_without_the_digest_is_not_proof(self):
        man = json.dumps({f"{VOL}/orders.csv": hashlib.sha256(b"x").hexdigest()}).encode()
        r = self.restore_test(self.snapshot(man, {f"{VOL}/orders.csv": b"x"}, tags=["paas"]))
        self.assertEqual((r["ok"], r["checked"]), (False, 0), r)
        self.assertIn("no manifest digest", r["why"])

    def test_entries_outside_the_snapshots_volumes_are_not_checked(self):
        ledger = str(jobs.mirror_dir(self.ctx))
        for path in ("/etc/hostname", f"{VOL}/../../../../etc/hostname", "relative/file", f"{VOL}x/file", f"{self.state}/x", "/etc/paas/x",
                     f"{ledger}/x"):
            man = json.dumps({path: "0" * 64}).encode()
            r = self.restore_test(self.snapshot(man, {}, paths=(VOL, "/etc/paas", ledger)))
            self.assertEqual((r["ok"], r["checked"], r["manifest_verified"]), (False, 0, False), path)

    def test_an_empty_manifest_of_a_snapshot_without_volumes_is_honest(self):
        r = self.restore_test(self.snapshot(b"{}", {}, paths=()))
        self.assertEqual((r["ok"], r["checked"]), (True, 0), r)


if __name__ == "__main__":
    unittest.main()
