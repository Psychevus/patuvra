"""A timer run records its unit's memory peak from cgroup v2 (review R4-5): systemd forgets a oneshot unit's accounting
when it stops, so the footprint evidence reads what pctl kept."""
import importlib.util
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import pctl  # noqa: E402

spec = importlib.util.spec_from_file_location("footprint", ROOT / "tools" / "bench" / "footprint.py")
footprint = importlib.util.module_from_spec(spec)
spec.loader.exec_module(footprint)


class Peaks(unittest.TestCase):
    def setUp(self):
        self.t = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.t, True)
        conf = self.t / "p.toml"
        conf.write_text(f'[platform]\nstate_dir = "{self.t}/state"\nrun_dir = "{self.t}/run"\n')
        self.ctx = pctl.Ctx(conf)
        self.cg = self.t / "cg"
        (self.cg / "system.slice" / "paas-backup.service").mkdir(parents=True)

    def test_only_the_platforms_own_units(self):
        self.assertEqual(pctl.own_unit_cgroup("0::/system.slice/paas-backup.service\n"),
                         ("paas-backup", "/system.slice/paas-backup.service"))
        for other in ("0::/user.slice/user-1000.slice/session-3.scope", "0::/system.slice/ssh.service",
                      "0::/system.slice/paas-job-shop-production-x.scope", "12:memory:/x", ""):
            self.assertIsNone(pctl.own_unit_cgroup(other))

    def test_last_and_largest_are_kept_and_footprint_reports_them(self):
        f = self.cg / "system.slice" / "paas-backup.service" / "memory.peak"
        f.write_text(str(300 * 1048576) + "\n")
        r = pctl.record_unit_peak(self.ctx, "0::/system.slice/paas-backup.service", root=str(self.cg))
        self.assertEqual((r["last_mb"], r["max_mb"]), (300.0, 300.0))
        f.write_text(str(120 * 1048576) + "\n")
        r = pctl.record_unit_peak(self.ctx, "0::/system.slice/paas-backup.service", root=str(self.cg))
        self.assertEqual((r["last_mb"], r["max_mb"]), (120.0, 300.0))
        self.assertIsNone(pctl.record_unit_peak(self.ctx, "0::/system.slice/ssh.service", root=str(self.cg)))
        saved = footprint.sh
        footprint.sh = lambda *a: ""                       # systemd has nothing for the others
        self.addCleanup(setattr, footprint, "sh", saved)
        got = footprint.timer_peaks(str(self.ctx.state))
        self.assertEqual(got["paas-backup"]["last_mb"], 120.0)
        self.assertEqual(got["paas-backup"]["source"], "cgroup memory.peak")
        self.assertIsNone(got["paas-reconcile"])
        self.assertEqual(json.loads((self.ctx.state / "footprint" / "unit-peaks.json").read_text())["paas-backup"]["max_mb"], 300.0)


if __name__ == "__main__":
    unittest.main()
