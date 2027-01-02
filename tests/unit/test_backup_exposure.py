"""A local backup repository the console broker can remove (B-BACKUP).

The broker runs as its own user and writes the state and run trees and the /etc/paas directories Bridge manages. A
restic repository set in backup.env below one of them (or below any directory whose entries that user can change) is
deleted with one rename by whoever takes the broker over, every snapshot with it; restic's password keeps it from
reading or forging them, not from removing them. Up to 0.24 the backups were described as "a local directory on this
host", with disk loss and root as the only risks, and nothing named the broker. Measured with the sandbox's real
paas-broker user (release/evidence/apex3/backup_exposure.txt).
"""
import importlib.util
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import asroot  # noqa: E402
spec = importlib.util.spec_from_file_location("pctl", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pctl)
import brokeraccess  # noqa: E402
import intel  # noqa: E402

TITLE = "Backups are kept where Bridge's console broker can delete them"


class _Host(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.t = t = Path(self.tmp.name)
        os.chmod(t, 0o700)
        keys = t / "keys"; keys.mkdir()
        (keys / "host.agekey").write_text("AGE-SECRET-KEY-1X\n"); (keys / "restic.pass").write_text("pw\n")
        self.env_file = t / "backup.env"
        conf = t / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{t}/state"\nrun_dir = "{t}/run"\nage_identity = "{keys}/host.agekey"\n'
                        f'backup_env = "{self.env_file}"\nledger_dir = "{t}/ledger"\n')
        self.ctx = pctl.Ctx(conf)
        (t / "state").mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def target(self, repo):
        self.env_file.write_text(f"RESTIC_REPOSITORY={repo}\nRESTIC_PASSWORD_FILE={self.t}/keys/restic.pass\n")
        return pctl.backup_facts(self.ctx)["target"]

    def titles(self, target):
        bk = {"configured": True, "target": target, "keys_escrowed": True}
        return {f["title"]: f for f in intel.doctor({"proxy": True, "apps": []}, {"findings": []}, {"issues": []}, {},
                                                    {}, [], 2.0, None, None, bk)}


class Exposure(_Host):
    def test_a_repository_in_a_tree_the_broker_writes_is_named(self):
        repo = self.t / "state" / "integrations" / "restic"
        t = self.target(repo)
        self.assertIn(str(self.t / "state" / "integrations"), t.get("exposed", ""))
        self.assertTrue(t["does_not_protect_against"][0].startswith("Bridge's console broker taken over"))
        f = self.titles(t)[TITLE]
        self.assertEqual(f["severity"], "high")
        self.assertTrue(all("backup.env" in a["command"] for a in f["actions"]), f["actions"])

    def test_through_a_link_too(self):
        (self.t / "state" / "vault" / "inner").mkdir(parents=True)
        os.symlink(self.t / "state" / "vault" / "inner", self.t / "repo-link")
        self.assertIn("console broker", self.target(self.t / "repo-link" / "restic").get("exposed", ""))

    def test_a_directory_root_alone_writes_is_not_named(self):
        d = self.t / "backups"; d.mkdir(mode=0o700)
        t = self.target(d / "restic")
        self.assertNotIn("exposed", t)
        self.assertNotIn(TITLE, self.titles(t))

    def test_anyone_may_write_without_the_sticky_bit(self):
        d = self.t / "open"; d.mkdir(); os.chmod(d, 0o777)
        self.assertIn(str(d), self.target(d / "restic").get("exposed", ""))
        os.chmod(d, 0o1777)                      # /tmp's mode: others cannot remove root's entries
        self.assertNotIn("exposed", self.target(d / "restic"))

    @asroot.needed("gives a file to another account")
    def test_the_brokers_own_user_or_group(self):
        d = self.t / "theirs"; d.mkdir(mode=0o755)
        self.assertIsNone(brokeraccess.changeable_by_broker(d / "restic", g=-1, u=-1))
        os.chown(d, 4242, -1)
        self.assertEqual(brokeraccess.changeable_by_broker(d / "restic", g=-1, u=4242), d)
        os.chown(d, 0, 4343); os.chmod(d, 0o775)
        self.assertEqual(brokeraccess.changeable_by_broker(d / "restic", g=4343, u=-1), d)

    def test_a_named_group_entry_with_write(self):
        d = self.t / "acl"; d.mkdir(mode=0o700)
        try:
            os.setxattr(d, brokeraccess.ACCESS, brokeraccess.access_acl(stat.S_IMODE(os.stat(d).st_mode), 4444, 7))
        except OSError as e:
            self.skipTest(f"no POSIX ACLs here: {e}")
        self.assertEqual(brokeraccess.changeable_by_broker(d / "restic", g=4444, u=-1), d)
        self.assertIsNone(brokeraccess.changeable_by_broker(d / "restic", g=4445, u=-1))

    def test_remote_repositories_are_not_judged_here(self):
        self.assertNotIn("exposed", self.target("s3:https://example.r2.cloudflarestorage.com/b"))
        self.assertNotIn("exposed", self.target("rest:http://127.0.0.1:8000/"))


if __name__ == "__main__":
    unittest.main()
