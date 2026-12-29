"""restic locks: a command that meets another process's lock waits for it, and a lock left by a process
that died no longer blocks the nightly backup."""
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
spec = importlib.util.spec_from_file_location("pctl_locks", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pctl)
import backuprun  # noqa: E402
import recovery  # noqa: E402
import resticcmd  # noqa: E402
import retention  # noqa: E402


class LockWait(unittest.TestCase):
    def test_commands_that_lock_wait_for_a_held_lock(self):
        for sub in (["backup", "--json", "/x"], ["check", "--read-data-subset=10%"], ["restore", "latest"],
                    ["dump", "latest", "/f"], ["forget", "latest"], ["cat", "config"]):
            self.assertEqual(resticcmd.argv(["restic", *sub]), ["restic", "--retry-lock", resticcmd.LOCK_WAIT, *sub])

    def test_commands_without_a_lock_are_left_alone(self):
        for cmd in (["restic", "snapshots", "--json", "--no-lock"], ["restic", "version"], ["restic", "init"],
                    ["restic", "unlock"], ["restic", "--retry-lock", "1m", "check"], ["docker", "ps"], ["restic"], []):
            self.assertEqual(resticcmd.argv(cmd), cmd)

    def test_run_passes_the_wait_to_restic(self):
        with mock.patch.object(pctl.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout="", stderr="")) as r:
            pctl.run(["restic", "check"], env={})
        self.assertEqual(r.call_args.args[0][:3], ["restic", "--retry-lock", resticcmd.LOCK_WAIT])

    def test_the_wait_is_shorter_than_every_restic_timeout_that_takes_a_lock(self):
        # a wait longer than the caller's timeout would turn "locked" into a kill, which leaves a lock behind
        self.assertLess(int(resticcmd.LOCK_WAIT.rstrip("m")) * 60, 900)


class OverSftp(unittest.TestCase):
    """An SFTP target: by hand it worked with root's own SSH key, and every night it failed ("Host key verification failed"):
    the timers' units do not see root's home, where ssh looks whatever HOME says."""
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.keys = Path(t.name)

    def test_ssh_goes_with_the_backups_own_key_and_the_host_key_kept_with_it(self):
        self.assertEqual(resticcmd.ssh_args(self.keys), "")                       # none was made: ssh does what it did
        (self.keys / "backup_key").write_text("k")
        said = resticcmd.ssh_args(self.keys)
        for part in (f"-i {self.keys}/backup_key", f"UserKnownHostsFile={self.keys}/backup_known_hosts", "StrictHostKeyChecking=yes",
                     "IdentitiesOnly=yes", "BatchMode=yes"):
            self.assertIn(part, said)

    def test_every_restic_command_gets_it_and_nothing_else_does(self):
        env = {resticcmd.SSH_ARGS: "-i K"}
        for sub in (["init"], ["unlock"], ["snapshots", "--no-lock"]):
            self.assertEqual(resticcmd.argv(["restic", *sub], env), ["restic", "-o", "sftp.args=-i K", *sub])
        self.assertEqual(resticcmd.argv(["restic", "backup", "/x"], env),
                         ["restic", "--retry-lock", resticcmd.LOCK_WAIT, "-o", "sftp.args=-i K", "backup", "/x"])
        self.assertEqual(resticcmd.argv(["docker", "ps"], env), ["docker", "ps"])
        with mock.patch.object(pctl.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout="", stderr="")) as r:
            pctl.run(["restic", "init"], env=env)
        self.assertIn("sftp.args=-i K", r.call_args.args[0])

    def test_the_streams_of_a_dump_get_it_too(self):
        import services
        started = []

        def popen(cmd, **kw):
            started.append(cmd)
            raise OSError("enough")
        with mock.patch("subprocess.Popen", popen), self.assertRaises(OSError):
            services._pipe(["restic", "dump", "S", "f"], ["cat"], src_env={resticcmd.SSH_ARGS: "-i K"})
        self.assertIn("sftp.args=-i K", started[0])

    def test_a_refused_key_or_an_unknown_host_says_what_to_do(self):
        for why in ("Host key verification failed.", "me@h: Permission denied (publickey).", "No ED25519 host key is known for h and you have",
                    "WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!"):
            self.assertIn("backup_known_hosts", resticcmd.next_step(why), why)
        for why in ("dial tcp: i/o timeout", "Fatal: wrong password or no key found", ""):
            self.assertEqual(resticcmd.next_step(why), resticcmd.TARGET, why)


class StaleLocks(unittest.TestCase):
    def test_backup_run_clears_stale_locks_before_it_takes_its_own(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        state = Path(tmp.name)
        (state / "backup").mkdir()
        ctx = SimpleNamespace(state=state, conf={}, event=lambda *a, **k: None)
        seen = []

        def fake_run(cmd, **kw):
            seen.append(cmd[:2])
            out = json.dumps({"message_type": "summary", "snapshot_id": "abc"}) if cmd[1] == "backup" else ""
            return SimpleNamespace(returncode=0, stdout=out, stderr="")
        with mock.patch.object(pctl, "backup_env", return_value={}), \
             mock.patch.object(backuprun, "paths", return_value=[]), \
             mock.patch.object(pctl, "run", side_effect=fake_run), \
             mock.patch.object(pctl, "backup_note"), mock.patch.object(pctl, "backup_record", return_value={}), \
             mock.patch.multiple(recovery, store_images=lambda *a: {}, make_point=lambda *a: {"id": "rp"}), \
             mock.patch.object(retention, "after_run", return_value={}), \
             mock.patch.dict(sys.modules, {"services": SimpleNamespace(all_services=lambda c: [])}):
            self.assertEqual(pctl.backup_run(ctx)["snapshot"], "abc")
        self.assertLess(seen.index(["restic", "unlock"]), seen.index(["restic", "backup"]))


if __name__ == "__main__":
    unittest.main()
