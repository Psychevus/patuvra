"""The release-command ledger's invariants, model-checked on the real code (tools/model/ledger_model.py, R10-2/R10-3).

Every sequence of deploy outcomes, crashes, container exits, garbage collection, a person's decisions, tampering with
the broker's tree and journal rotation, up to 5 events, from an empty ledger: a command whose effect happened is never
run again by an automatic decision (I1), and one cut off part way is never run again before a person decided (I2).
Depth 7 (72 539 states) is in release/evidence/review10/ledger_model-fixed-d7.txt."""
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class Model(unittest.TestCase):
    def test_invariants_hold_to_depth_5(self):
        r = subprocess.run([sys.executable, str(ROOT / "tools" / "model" / "ledger_model.py"), "--depth", "5"],
                           capture_output=True, text=True, timeout=600)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("I1, I2 and I3 hold in every explored state", r.stdout)


if __name__ == "__main__":
    unittest.main()
