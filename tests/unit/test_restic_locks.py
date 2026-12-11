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


class LockWait(unittest.TestCase):
    def test_commands_that_lock_wait_for_a_held_lock(self):
        for sub in (["backup", "--json", "/x"], ["check", "--read-data-subset=10%"], ["restore", "latest"],
                    ["dump", "latest", "/f"], ["forget", "latest"], ["cat", "config"]):
            self.assertEqual(pctl.restic_argv(["restic", *sub]), ["restic", "--retry-lock", pctl.RESTIC_LOCK_WAIT, *sub])

    def test_commands_without_a_lock_are_left_alone(self):
        for cmd in (["restic", "snapshots", "--json", "--no-lock"], ["restic", "version"], ["restic", "init"],
                    ["restic", "unlock"], ["restic", "--retry-lock", "1m", "check"], ["docker", "ps"], ["restic"], []):
            self.assertEqual(pctl.restic_argv(cmd), cmd)

    def test_run_passes_the_wait_to_restic(self):
        with mock.patch.object(pctl.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout="", stderr="")) as r:
            pctl.run(["restic", "check"], env={})
        self.assertEqual(r.call_args.args[0][:3], ["restic", "--retry-lock", pctl.RESTIC_LOCK_WAIT])

    def test_the_wait_is_shorter_than_every_restic_timeout_that_takes_a_lock(self):
        # a wait longer than the caller's timeout would turn "locked" into a kill, which leaves a lock behind
        self.assertLess(int(pctl.RESTIC_LOCK_WAIT.rstrip("m")) * 60, 900)


class StaleLocks(unittest.TestCase):
    def test_backup_run_clears_stale_locks_before_it_takes_its_own(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        state = Path(tmp.name)
        (state / "backup").mkdir()
        ctx = SimpleNamespace(state=state, event=lambda *a, **k: None)
        seen = []

        def fake_run(cmd, **kw):
            seen.append(cmd[:2])
            out = json.dumps({"message_type": "summary", "snapshot_id": "abc"}) if cmd[1] == "backup" else ""
            return SimpleNamespace(returncode=0, stdout=out, stderr="")
        with mock.patch.object(pctl, "backup_env", return_value={}), \
             mock.patch.object(pctl, "backup_paths", return_value=[]), \
             mock.patch.object(pctl, "run", side_effect=fake_run), \
             mock.patch.object(pctl, "backup_note"), \
             mock.patch.dict(sys.modules, {"services": SimpleNamespace(all_services=lambda c: [])}):
            self.assertEqual(pctl.backup_run(ctx)["snapshot"], "abc")
        self.assertLess(seen.index(["restic", "unlock"]), seen.index(["restic", "backup"]))


if __name__ == "__main__":
    unittest.main()
