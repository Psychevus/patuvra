"""The console broker cannot read the backups' password or credentials, and Bridge still shows them (R10-5).

Up to 0.22.0 the broker read /etc/paas/backup.env and /etc/paas/keys/restic.pass: with them anyone can write a
snapshot of any path, and the recovery kit restored the newest one onto / of a new machine as root
(tests/realistic/backup_plant_e2e.py, release/evidence/review10/backup_plant_e2e-0.22.0.jsonl). Its unit now hides
them, Bridge shows root's record of the backups, the restore test refuses a snapshot with paths the backup never
takes, and the kit restores only the platform's paths. Every test here fails on 0.22.0
(release/evidence/review10/backup_facts-0.22.0.txt).
"""
import importlib.util
import json
import os
import subprocess
import sys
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
import recovery  # noqa: E402

UNIT = ROOT / "host" / "systemd" / "paas-console-broker.service"


def hidden(unit: Path) -> set[str]:
    out = set()
    for line in unit.read_text().splitlines():
        if line.startswith("InaccessiblePaths="):
            out |= {w.lstrip("-") for w in line.split("=", 1)[1].split()}
    return out


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = Path(self.tmp.name)
        (t / "keys").mkdir()
        (t / "state").mkdir()
        self.env_file, self.pw = t / "backup.env", t / "keys" / "restic.pass"
        self.env_file.write_text(f"RESTIC_REPOSITORY=s3:https://acc.r2.cloudflarestorage.com/backups\n"
                                 f"RESTIC_PASSWORD_FILE={self.pw}\nAWS_SECRET_ACCESS_KEY=not-a-real-secret-0123\n")
        self.pw.write_text("not-a-real-password\n")
        (t / "keys" / "host.agekey").write_text("AGE-SECRET-KEY-NOT-REAL\n")
        conf = t / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{t}/state"\nrun_dir = "{t}/run"\nrepo_dir = "{t}/repo"\n'
                        f'memory_budget = "1g"\ndomain = "poc.test"\nbackup_env = "{self.env_file}"\n'
                        f'age_identity = "{t}/keys/host.agekey"\n')
        self.ctx = pctl.Ctx(conf)
        self.secret_files = {str(self.env_file), str(self.pw)}

    def tearDown(self):
        self.tmp.cleanup()

    def no_secret_reads(self):
        """What the broker's unit does to these files: reading them is an error here (a test failure)."""
        real_rb, real_open = Path.read_bytes, open
        files = self.secret_files

        def read_bytes(p):
            if str(p) in files:
                raise AssertionError(f"the broker read {p}")
            return real_rb(p)

        def open_(f, *a, **k):
            if str(f) in files:
                raise AssertionError(f"the broker opened {f}")
            return real_open(f, *a, **k)
        return [mock.patch.object(Path, "read_bytes", read_bytes), mock.patch("builtins.open", open_),
                mock.patch.dict(os.environ, {"PAAS_SANDBOXED": "1"}),
                mock.patch.object(pctl, "run", side_effect=AssertionError("the broker ran a command"))]

    def inside(self, fn, *a):
        ps = self.no_secret_reads()
        for p in ps:
            p.start()
        try:
            return fn(*a)
        finally:
            for p in reversed(ps):
                p.stop()


class TheBrokerCannotReadThem(Base):
    def test_its_unit_hides_the_password_the_credentials_and_roots_copies(self):
        self.assertLessEqual({"/etc/paas/backup.env", "/etc/paas/keys/restic.pass", "/var/lib/paas-upgrades",
                              "/var/lib/systemd/coredump"}, hidden(UNIT))

    def test_bridge_shows_roots_record_instead(self):
        rec = {"ts": "2026-12-15T03:00:00Z", "configured": True, "key_digests": {"restic.pass": "ab" * 32},
               "target": {"provider": "Cloudflare R2", "where": "off-server", "endpoint": "acc.r2"},
               "snapshots": [{"id": "1a2b3c4d", "time": "2026-12-15T03:15:00Z", "paths": 3}]}
        (self.ctx.state / "backup").mkdir()
        (self.ctx.state / "backup" / "facts.json").write_text(json.dumps(rec))
        st = self.inside(pctl.backup_status, self.ctx)
        self.assertEqual((st["configured"], st["target"]["where"], st["recorded_at"]),
                         (True, "off-server", "2026-12-15T03:00:00Z"))
        self.assertEqual(self.inside(pctl._snapshots, self.ctx), rec["snapshots"])

    def test_without_a_record_it_says_nothing_it_cannot_know(self):
        st = self.inside(pctl.backup_status, self.ctx)
        self.assertEqual((st["configured"], st["target"], st["recorded_at"]), (False, None, None))
        self.assertIsNone(self.inside(pctl._snapshots, self.ctx))              # an empty list would say that there are none

    def test_a_target_that_does_not_answer_is_not_an_empty_one(self):
        """The list root had stays in the record, and `pctl recovery` says null, not []."""
        facts = self.ctx.state / "backup" / "facts.json"
        facts.parent.mkdir()
        facts.write_text(json.dumps({"snapshots": [{"id": "1a2b3c4d", "time": "2026-12-15T03:15:00Z", "paths": 3}]}))
        Path(self.ctx.p["backup_env"]).touch()
        for answer in (subprocess.CompletedProcess([], 1, "", "Fatal: unable to open config file: dial tcp: i/o timeout"),
                       subprocess.TimeoutExpired("restic", 60)):
            with mock.patch.object(pctl, "run", side_effect=answer if isinstance(answer, Exception) else lambda *a, **k: answer), \
                    mock.patch.object(pctl, "in_broker", lambda: False), mock.patch.object(pctl, "backup_env", lambda c: {}):
                self.assertIsNone(pctl._snapshots(self.ctx))
                self.assertEqual(pctl.record_backup_facts(self.ctx)["snapshots"][0]["id"], "1a2b3c4d")

    def test_a_server_without_backups_asks_nobody(self):
        """Each briefing of a server that is not set up yet warned that its snapshots could not be listed."""
        self.ctx.p["backup_env"] = str(self.ctx.state / "no-backup.env")
        with mock.patch.object(pctl, "in_broker", lambda: False), mock.patch.object(pctl, "log") as said, \
                mock.patch.object(pctl, "run", side_effect=AssertionError("restic")):
            self.assertEqual(pctl._snapshots(self.ctx), [])
            self.assertEqual(pctl.record_backup_facts(self.ctx)["snapshots"], [])
        said.assert_not_called()

    def test_the_broker_writes_no_record(self):
        with self.assertRaises(pctl.PctlError):
            self.inside(pctl.record_backup_facts, self.ctx)


class RootWritesTheRecord(Base):
    def test_after_a_note_with_no_credential_in_it(self):
        snaps = [{"short_id": "1a2b3c4d", "time": "2026-12-15T03:15:00.123Z", "paths": ["/var/lib/paas"]}]
        with mock.patch.dict(os.environ, {"PAAS_SANDBOXED": "0"}), \
                mock.patch.object(pctl, "run", lambda cmd, **k: subprocess.CompletedProcess(cmd, 0, json.dumps(snaps), "")):
            pctl.backup_note(self.ctx, "verify", ok=True)
        rec = json.loads((self.ctx.state / "backup" / "facts.json").read_text())
        self.assertEqual((rec["configured"], rec["target"]["where"], rec["snapshots"][0]["id"]),
                         (True, "off-server", "1a2b3c4d"))
        self.assertEqual(rec["key_digests"]["restic.pass"],
                         __import__("hashlib").sha256(self.pw.read_bytes()).hexdigest())
        text = json.dumps(rec)
        for secret in ("not-a-real-password", "not-a-real-secret-0123"):
            self.assertNotIn(secret, text)


    def test_the_newest_snapshots_by_the_time_they_were_made(self):
        """On a server whose clock shows another zone restic's times carry its offset (R14-212)."""
        def snap(i, t):
            return {"short_id": i, "time": t, "paths": []}
        snaps = [snap("last", "2026-12-15T01:15:00.123Z"), snap("before", "2026-12-15T04:15:00.5+03:30"),
                 *(snap(f"n{i}", f"2026-12-{i:02}T03:15:00+03:30") for i in range(1, 13))]
        with mock.patch.object(pctl, "run", lambda cmd, **k: subprocess.CompletedProcess(cmd, 0, json.dumps(snaps), "")):
            got = pctl._snapshots(self.ctx)
        self.assertEqual([s["id"] for s in got], [*(f"n{i}" for i in range(3, 13)), "before", "last"])
        self.assertEqual([s["time"] for s in got[-2:]], ["2026-12-15T00:45:00Z", "2026-12-15T01:15:00Z"])


class ARestoreOfOnlyThePlatformsPaths(Base):
    def test_a_snapshot_with_other_paths_is_foreign(self):
        with mock.patch.object(pctl, "run", lambda cmd, **k: subprocess.CompletedProcess(cmd, 0, "/var/lib/docker\n", "")):
            f = backupstate.foreign_backup_paths(pctl, self.ctx, [str(self.ctx.state), "/etc/paas", "/var/lib/docker/volumes/a_b/_data",
                                                     "/etc/cron.d/planted", "/etc/volumes/x/_data", "/root/.ssh",
                                                     "/var/lib/docker/volumes/../../../etc", "/var/lib/docker/volumes/a/_data/x"])
        self.assertEqual(f, ["/etc/cron.d/planted", "/etc/volumes/x/_data", "/root/.ssh",
                             "/var/lib/docker/volumes/../../../etc", "/var/lib/docker/volumes/a/_data/x"])

    def foreign(self, paths, root="/var/lib/docker/165536.165536", **point):
        with mock.patch.object(pctl, "run", lambda cmd, **k: subprocess.CompletedProcess(cmd, 0, root + "\n", "")):
            return recovery.foreign_paths(pctl, self.ctx, paths, {"v": 1, **point} if point else None)

    def test_a_volume_of_a_server_with_other_user_ids_is_a_volume(self):
        """Docker keeps its volumes below the first id of the range it was given, which is another one on each server: on a
        second machine the platform's own backup was "not made by this platform's backup; do not restore it"."""
        there = ["/var/lib/docker/700000.700000/volumes/paas.shop.production.data/_data", "/var/lib/docker/volumes/a/_data"]
        for root in ("/var/lib/docker/165536.165536", "/var/lib/docker"):
            self.assertEqual(self.foreign(there, root), [], root)
        other = ["/data/docker/1.1/volumes/a/_data", "/var/lib/docker/x.y/volumes/a/_data", "/var/lib/docker/1.1/2.2/volumes/a/_data",
                 "/var/lib/docker/1.1/volumes/.hidden/_data"]
        self.assertEqual(self.foreign(other), other)

    def test_what_root_wrote_down_about_that_backup_is_so(self):
        """A directory whose grant ended this morning, a state repository that lies elsewhere since, a Docker directory that moved."""
        had = ["/srv/media", "/srv/git/state.git", "/data/docker/1.1/volumes/a/_data"]
        self.assertEqual(self.foreign(had), had)
        self.assertEqual(self.foreign([*had, "/etc/cron.d"], files={"paths": had}), ["/etc/cron.d"])

    def test_a_point_out_of_the_repository_is_not_believed_about_the_systems_directories(self):
        """Whoever holds the repository's password could have written it."""
        had = ["/srv/media", "/srv/git/state.git", "/data/docker/1.1/volumes/a/_data"]
        bad = ["/etc/cron.d", "/root/.ssh", "/usr/local/bin", "/", "/srv/../etc", "/etc/volumes/a/_data/x"]
        self.assertEqual(self.foreign([*had, *bad], adopted=True, files={"paths": [*had, *bad, None], "host_dirs": bad}), bad)
        self.assertEqual(self.foreign([*had, *bad], adopted=True, files={}), [*had, *bad])
        # no point at all: the snapshot's own list, which says nothing for itself except where its volumes were
        self.assertEqual(self.foreign([*had, *bad], v=0, adopted=True, files={"paths": [*had, *bad]}), [*had[:2], *bad])

    def test_the_kit_never_restores_a_whole_snapshot_onto_the_root(self):
        with mock.patch.dict(os.environ, {"PAAS_SANDBOXED": "0"}), \
                mock.patch.object(pctl, "run", lambda cmd, **k: subprocess.CompletedProcess(cmd, 0, "[]", "")):
            data, _ = pctl.kit_bytes(self.ctx)
        import io
        import tarfile
        readme = tarfile.open(fileobj=io.BytesIO(data)).extractfile("RECOVERY.md").read().decode()
        # A by-hand restic restore goes into an empty directory, never onto the live root.
        self.assertNotIn("restore latest --tag paas --target /", readme)
        self.assertNotIn("--target /\n", readme)
        self.assertIn("--target ./restored", readme)
        self.assertIn("never onto /", readme)


class Bootstrap(unittest.TestCase):
    """The copies of /etc/paas that 0.21.0 and older left in the broker's tree move to root's own directory."""

    def test_moves_them_and_nothing_else(self):
        src = (ROOT / "host" / "bootstrap.sh").read_text()
        i = src.index("if [[ -d /var/lib/paas/upgrades")
        block = src[i:src.index("\nfi\n", i) + 4]
        with tempfile.TemporaryDirectory() as t:
            old, keep = Path(t) / "var-lib-paas" / "upgrades", Path(t) / "paas-upgrades"
            old.mkdir(parents=True)
            (old / "20261212T223349Z-bd28810c358e.etc-paas.tgz").write_bytes(b"copy")
            (old / "a b\nc.etc-paas.tgz").write_bytes(b"odd name")
            (old / "x.etc-paas.tgz.tmp").write_bytes(b"not a copy")
            os.symlink("/etc/shadow", old / "link.etc-paas.tgz")
            keep.mkdir()
            (keep / "legacy").mkdir()
            (keep / "legacy" / "20261212T223349Z-bd28810c358e.etc-paas.tgz").write_bytes(b"already here")
            script = "bump() { echo \"$*\"; }\n" + block.replace("/var/lib/paas-upgrades", str(keep)) \
                .replace("/var/lib/paas/upgrades", str(old))
            r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual((keep / "legacy" / "a b\nc.etc-paas.tgz").read_bytes(), b"odd name")
            self.assertEqual((keep / "legacy" / "20261212T223349Z-bd28810c358e.etc-paas.tgz").read_bytes(),
                             b"already here")                          # never overwritten
            self.assertTrue((old / "20261212T223349Z-bd28810c358e.etc-paas.tgz").exists())   # left, not deleted
            self.assertTrue((old / "link.etc-paas.tgz").is_symlink())   # a link is not followed or moved
            self.assertTrue((old / "x.etc-paas.tgz.tmp").exists())


if __name__ == "__main__":
    unittest.main()
