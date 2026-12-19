"""tools/model/fencing_model.py on this tree: the lease rule never lets the standby promote while the primary's apps
still run (F1). At depth 5 it reaches both faults R11-57 found in 0.24 (the first heartbeat taken at its word with
the primary's clock behind; the standby's wall clock stepped forward); the evidence runs go deeper
(release/evidence/apex3/fencing_model-*.txt)."""
import subprocess as sp
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class FencingModel(unittest.TestCase):
    def test_no_split_brain_at_depth_5(self):
        r = sp.run([sys.executable, str(ROOT / "tools" / "model" / "fencing_model.py"), "--depth", "5"],
                   capture_output=True, text=True, timeout=900)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("no violation of F1", r.stdout)


if __name__ == "__main__":
    unittest.main()
