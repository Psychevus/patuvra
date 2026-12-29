"""The release-command ledger's invariants, model-checked on the real code (tools/model/ledger_model.py, R10-2/R10-3).

Every sequence of deploy outcomes, crashes, container exits, garbage collection, a person's decisions, tampering with
the broker's tree and journal rotation, up to 4 events, and up to 5 without the last two, from an empty ledger: a command
whose effect happened is never run again by an automatic decision (I1), one cut off part way is never run again before a
person decided (I2), one that never finished is not skipped (I3), and none is ended by the platform while it is at work (I4).
Depth 7 (72 539 states) of 0.22 is in release/evidence/review10/ledger_model-fixed-d7.txt."""
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class Model(unittest.TestCase):
    def test_invariants_hold(self):
        runs = [subprocess.Popen([sys.executable, str(ROOT / "tools" / "model" / "ledger_model.py"), "--depth", *how],
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True) for how in (["4"], ["5", "--no-attacker"])]
        for r in runs:
            out, _ = r.communicate(timeout=600)
            self.assertEqual(r.returncode, 0, out)
            self.assertIn("I1 to I4 hold in every explored state", out)


if __name__ == "__main__":
    unittest.main()
