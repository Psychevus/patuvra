"""The form of a finding (pctl/issues.py): what the doctor, Bridge and the notifications print without looking twice.

Two findings called the text of their hypothesis "cause": `pctl doctor` ended in a stack trace whenever one of them was there."""
import ast
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))

import cmd_apps  # noqa: E402
import issues  # noqa: E402

FORM = {"text", "confidence"}


def calls():
    """Every call of finding() in the sources: (where, its hypotheses, its actions)."""
    for f in sorted((ROOT / "pctl").glob("*.py")):
        for n in ast.walk(ast.parse(f.read_text())):
            name = getattr(n.func, "attr", None) or getattr(n.func, "id", None) if isinstance(n, ast.Call) else None
            if name in ("finding", "say"):              # say: doctor.Run hands its words on to finding()
                kw = {k.arg: k.value for k in n.keywords}
                at = dict(zip(("severity", "title", "observations", "hypotheses", "actions", "subject"), n.args))
                yield f"{f.name}:{n.lineno}", kw.get("hypotheses", at.get("hypotheses")), kw.get("actions", at.get("actions"))


class Form(unittest.TestCase):
    def test_a_finding_of_another_form_is_not_made(self):
        good = issues.finding("low", "t", ["o"], [{"text": "why", "confidence": "low"}], [issues.act("do it")])
        self.assertIn("    likely:   why (low confidence)\n    next:     do it  [safe]", cmd_apps._human("doctor", [good]))
        for bad in ({"cause": "why", "confidence": "low"}, {"text": "why"}, {"text": "why", "confidence": "low", "x": 1}):
            with self.subTest(str(bad)), self.assertRaisesRegex(ValueError, "a hypothesis is a text and a confidence"):
                issues.finding("low", "t", ["o"], [bad])
        with self.assertRaisesRegex(ValueError, "no such severity"):
            issues.finding("bad", "t", [])

    def test_every_finding_in_the_sources_has_it(self):
        found, seen = list(calls()), 0
        self.assertGreater(len(found), 80)
        for where, why, todo in found:
            for d in (x for x in ast.walk(why) if isinstance(x, ast.Dict)) if why is not None else ():
                seen += 1
                with self.subTest(where):
                    self.assertEqual({getattr(k, "value", None) for k in d.keys}, FORM)
            for d in (x for x in ast.walk(todo) if isinstance(x, ast.Dict)) if todo is not None else ():
                with self.subTest(where):
                    self.assertEqual({getattr(k, "value", None) for k in d.keys}, {"command", "risk", "why"}, "issues.act makes them")
        self.assertGreater(seen, 40)


if __name__ == "__main__":
    unittest.main()
