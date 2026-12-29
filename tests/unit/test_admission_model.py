"""tools/model/admission_model.py: the admission rule for code and data, enumerated (D1..D11), and a model that can
fail: each mutation of the rule below is a violation it must report."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MODEL = ROOT / "tools" / "model" / "admission_model.py"


def run(tree: Path, length: int = 2) -> dict:
    p = subprocess.run([sys.executable, "-I", str(MODEL), "--tree", str(tree), "--length", str(length), "--json"],
                       capture_output=True, text=True, timeout=120)
    out = json.loads(p.stdout[p.stdout.index("{\n"):])
    out["rc"] = p.returncode
    return out


class AdmissionModel(unittest.TestCase):
    def test_the_tree_holds_every_invariant(self):
        out = run(ROOT, 3)
        self.assertEqual((out["rc"], out["violations"]), (0, {}))
        self.assertGreater(out["retreats_checked"], 30000)

    def mutated(self, path: str, old: str, new: str) -> dict:
        with tempfile.TemporaryDirectory() as t:
            shutil.copytree(ROOT / "pctl", Path(t) / "pctl")
            f = Path(t) / "pctl" / path
            src = f.read_text()
            self.assertIn(old, src)
            f.write_text(src.replace(old, new, 1))
            return run(Path(t))

    def test_mutations_are_caught(self):
        cases = [
            ("datastate.py", 'if not automatic or recovery == "availability":', "if True:", "D1"),
            ("datastate.py", "    if kind in HARD:\n        return {**out, \"go\": False",
             "    if kind in HARD and automatic:\n        return {**out, \"go\": False", "D2"),
            ("datastate.py", 'for k in ("irreversible", "destructive"):', 'for k in ("irreversible",):', "D6"),
            ("pctl.py", '        need_approval = True\n', '        need_approval = False\n', "D7"),
            ("datastate.py", '    if automatic and recovery == "integrity":\n        return {**out, "go": False',
             '    if False:\n        return {**out, "go": False', "D4"),
            ("datastate.py", "    if unseen and kind == \"none\":", "    if unseen:", "D4"),
            ("datastate.py", "and not m.get(\"read_only\") and m.get(\"source\"):", "and False:", "D8"),
            ("datastate.py", '    if not automatic and (check or {}).get("unreadable"):', "    if False:", "D9"),
            ("epochs.py", "    ok = lo <= epoch <= hi\n", "    ok = epoch <= hi + 1\n", "D10"),
            ("epochs.py", "    if check.get(\"unseen\"):\n", "    if check.get(\"unseen\") and False:\n", "D10"),
            ("epochs.py", "    if check.get(\"unseen\"):\n", "    if True:\n", "D11"),
            ("epochs.py", 'not left or rec.get("unreadable")', 'not left', "D11"),
            ("epochs.py", "    if epoch <= hi and (None in", "    if (None in", "D10"),
        ]
        for path, old, new, inv in cases:
            with self.subTest(invariant=inv):
                out = self.mutated(path, old, new)
                self.assertEqual(out["rc"], 1)
                self.assertIn(inv, out["violations"])


if __name__ == "__main__":
    unittest.main()
