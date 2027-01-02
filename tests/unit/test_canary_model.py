"""tools/model/canary_model.py: a canary is replaced or retreats only as the rule allows (C1..C3), and no loss of its records ends or releases it (C4..C6). The model found
R11-61 again on the 0.24.0 tree (a canary removed for a newer release that only waited for approval:
release/evidence/apex3/models-0.25.txt); here it must pass on this tree and fail on a tree with the rule removed."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def run(tree: Path, *args: str) -> dict:
    p = subprocess.run([sys.executable, "-I", str(ROOT / "tools" / "model" / "canary_model.py"), "--tree", str(tree),
                        "--json", *args], capture_output=True, text=True, timeout=600)
    out = json.loads(p.stdout[p.stdout.index('{\n "depth"'):])
    out["rc"] = p.returncode
    return out


class CanaryModel(unittest.TestCase):
    def test_the_tree_holds(self):
        out = run(ROOT, "--depth", "2")
        self.assertEqual((out["rc"], out["violations"]), (0, {}))
        self.assertEqual(out["runs"], 336)

    def test_records_that_are_lost_or_damaged(self):
        """C4..C6: on the 0.27.0 tree each of them is found within two events."""
        out = run(ROOT, "--records", "2")
        self.assertEqual((out["rc"], out["violations"]), (0, {}))
        self.assertEqual(out["runs"], 350)

    def test_a_record_that_counts_although_another_may_have_said_more_is_caught(self):
        """One that is alone is believed again, whatever the note beside the lost one says (A2 of the review of 0.28.0); and so is one that says
        less than the door was told."""
        for old, how in (("return beside != note(st) and not (seq(st) == 1 and door == {})", ["2"]),
                         ('if told.get("held") or seq(told) > seq(st):', ["3", "--only", "bad,old1,old2"])):     # all events at that depth took a slow machine more than ten minutes
            with self.subTest(old=old), tempfile.TemporaryDirectory() as t:
                for d in ("pctl", "tests"):
                    shutil.copytree(ROOT / d, Path(t) / d)
                f = Path(t) / "pctl" / "canarystate.py"
                src = f.read_text()
                self.assertIn(old, src)
                f.write_text(src.replace(old, "return False" if old.startswith("return") else "if False:", 1))
                out = run(Path(t), "--records", *how)
                self.assertEqual(out["rc"], 1)
                self.assertIn("C5", out["violations"])
        self.assertEqual({k: v for k, v in run(ROOT, "--records", *how).items() if k in ("rc", "runs", "violations")}, {"rc": 0, "runs": 46, "violations": {}})

    def test_a_retreat_that_skips_the_rule_is_caught(self):
        with tempfile.TemporaryDirectory() as t:
            for d in ("pctl", "tests"):
                shutil.copytree(ROOT / d, Path(t) / d)
            f = Path(t) / "pctl" / "canary.py"
            src = f.read_text()
            old = '    if not decision["go"]:              # superseded too'
            self.assertIn(old, src)
            f.write_text(src.replace(old, '    if False:              # superseded too', 1))
            out = run(Path(t), "--depth", "1")
        self.assertEqual(out["rc"], 1)
        self.assertIn("C1", out["violations"])


if __name__ == "__main__":
    unittest.main()
