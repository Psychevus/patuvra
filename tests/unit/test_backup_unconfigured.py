"""A new install has no backup target until its owner sets one (backup_env, /etc/paas/backup.env by default).

Up to 0.23.0's third gate round the nightly unit ran `pctl backup run` anyway: it failed every night with "backup not
configured", the doctor called it a failed job (high, "Background job 'backup' failed") and the owner's alert said so.
The install test on Debian 12 met it when the timer (03:15 + up to 20 min) fired during the run; on Ubuntu it ran
before that window. The unit now passes --if-configured: nothing is done and the job succeeds while there is no target,
and the doctor says "Backups are not configured" (medium), the state a new install is documented to be in.
"""
import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
spec = importlib.util.spec_from_file_location("pctl", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pctl)
import intel  # noqa: E402

UNIT = ROOT / "host" / "systemd" / "paas-backup.service"


# the role comes from SUDO_UID when root runs through sudo (GitHub's runner does: sudo python3 -m unittest); these
# tests run pctl.main as root itself, the way the installed host and the release gate run them
@unittest.skipUnless(os.geteuid() == 0, "runs pctl as root (as a caller without a role it answers 77)")
class Unconfigured(unittest.TestCase):
    def setUp(self):
        env = mock.patch.dict(os.environ, {k: v for k, v in os.environ.items() if not k.startswith("SUDO_")}, clear=True)
        env.start()
        self.addCleanup(env.stop)
        self.tmp = tempfile.TemporaryDirectory()
        t = Path(self.tmp.name)
        (t / "state").mkdir()
        self.env_file = t / "backup.env"                        # not written: no target yet
        conf = t / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{t}/state"\nrun_dir = "{t}/run"\nrepo_dir = "{t}/repo"\n'
                        f'memory_budget = "1g"\ndomain = "poc.test"\nbackup_env = "{self.env_file}"\n')
        self.ctx = pctl.Ctx(conf)

    def tearDown(self):
        self.tmp.cleanup()

    def cli(self, *argv, backup_run=None):
        out = io.StringIO()
        with mock.patch.object(pctl, "Ctx", lambda *a, **k: self.ctx), \
                mock.patch.object(pctl, "run", side_effect=AssertionError("restic was run")), \
                mock.patch.object(pctl, "backup_run", backup_run or mock.Mock(side_effect=AssertionError("backup ran"))), \
                redirect_stdout(out), redirect_stderr(io.StringIO()):
            rc = pctl.main(["--json", *argv])
        return rc, out.getvalue()

    def test_the_nightly_run_and_its_check_succeed_and_touch_nothing(self):
        for action in ("run", "verify"):
            rc, out = self.cli("backup", action, "--if-configured")
            self.assertEqual(rc, 0, action)
            self.assertEqual(json.loads(out)["skipped"], "backups are not configured")
        self.assertFalse((self.ctx.state / "events.jsonl").exists())     # no backup.failed, no backup.verify

    def test_by_hand_it_still_says_it_is_not_configured(self):
        with mock.patch.object(pctl, "Ctx", lambda *a, **k: self.ctx), redirect_stdout(io.StringIO()), \
                redirect_stderr(io.StringIO()):
            self.assertEqual(pctl.main(["--json", "backup", "run"]), 1)

    def test_once_a_target_exists_the_nightly_run_backs_up(self):
        self.env_file.write_text("RESTIC_REPOSITORY=/srv/backups\n")
        ran = mock.Mock(return_value={"snapshot": "abc"})
        rc, out = self.cli("backup", "run", "--if-configured", backup_run=ran)
        self.assertEqual((rc, json.loads(out)), (0, {"snapshot": "abc"}))
        ran.assert_called_once()

    def test_the_unit_passes_the_flag_to_both_commands(self):
        lines = [x.split("=", 1)[1] for x in UNIT.read_text().splitlines() if x.startswith(("ExecStart=", "ExecStartPost="))]
        self.assertEqual(lines, ["/usr/local/sbin/pctl backup run --if-configured",
                                 "/usr/local/sbin/pctl backup verify --if-configured"])

    def test_the_doctor_says_not_configured_not_failed(self):
        st = {"proxy": True, "apps": []}
        doc = lambda bk: [(f["severity"], f["title"]) for f in            # noqa: E731
                          intel.doctor(st, {"findings": []}, {"issues": []}, {}, {}, [], None, None, None, bk)]
        self.assertEqual(doc({"configured": False}), [("medium", "Backups are not configured")])
        self.assertIn(("medium", "No successful backup recorded"), doc({"configured": True}))
        self.assertEqual(doc(None), [("medium", "No successful backup recorded")])


if __name__ == "__main__":
    unittest.main()
