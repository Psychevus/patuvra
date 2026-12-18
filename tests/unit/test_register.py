"""The engineering register (tools/register.py): the repository's own register passes its rules, and the rules
catch a dropped item, a verified item without evidence and a stale rendering."""
from __future__ import annotations

import copy
import importlib.util
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("register", ROOT / "tools" / "register.py")
register = importlib.util.module_from_spec(spec)
spec.loader.exec_module(register)


class Register(unittest.TestCase):
    def setUp(self):
        self.reg = register.load()

    def test_the_register_of_this_tree_passes(self):
        self.assertEqual(register.problems(self.reg), [])
        self.assertEqual(register.RENDERED.read_text(), register.render(self.reg))

    def test_a_dropped_item_is_refused(self):
        now = copy.deepcopy(self.reg)
        now["items"] = now["items"][1:]
        self.assertTrue(any("is gone" in p for p in register.problems(now, self.reg)))

    def test_verified_needs_evidence_that_exists(self):
        now = copy.deepcopy(self.reg)
        now["items"][0]["evidence"] = []
        self.assertTrue(any("without evidence" in p for p in register.problems(now)))
        now["items"][0]["evidence"] = ["tests/unit/no_such_test.py"]
        self.assertTrue(any("not in this tree" in p for p in register.problems(now)))

    def test_partial_says_what_is_missing(self):
        now = copy.deepcopy(self.reg)
        it = next(i for i in now["items"] if i["status"] == "partial")
        it.pop("residual")
        self.assertTrue(any("needs a residual" in p for p in register.problems(now)))

    def test_an_open_item_has_a_disposition(self):
        now = copy.deepcopy(self.reg)
        it = next(i for i in now["items"] if i["status"] == "open")
        it.pop("disposition", None)
        self.assertTrue(any("needs a disposition" in p for p in register.problems(now)))

    def test_an_unfinished_item_says_what_makes_it_verified(self):
        now = copy.deepcopy(self.reg)
        it = next(i for i in now["items"] if i["status"] not in ("verified", "excluded"))
        it.pop("acceptance", None)
        self.assertTrue(any("acceptance criterion" in p for p in register.problems(now)))

    def test_dependencies_exist_and_have_no_cycle(self):
        now = copy.deepcopy(self.reg)
        a, b = [i for i in now["items"] if i["status"] not in ("verified", "excluded")][:2]
        a["depends"] = ["NO-SUCH-ITEM"]
        self.assertTrue(any("not in the register" in p for p in register.problems(now)))
        a["depends"], b["depends"] = [b["id"]], [a["id"]]
        self.assertTrue(any("cycle" in p for p in register.problems(now)))

    def test_the_plan_puts_an_item_after_what_it_depends_on(self):
        order = {it["id"]: n for n, wave in enumerate(register.waves(self.reg)) for it in wave}
        for it in self.reg["items"]:
            for d in it.get("depends") or []:
                if it["id"] in order and d in order:
                    self.assertLess(order[d], order[it["id"]], f"{it['id']} before {d}")
        self.assertEqual(set(order), {i["id"] for i in self.reg["items"] if i["status"] not in ("verified", "excluded")})

    def test_every_review_8_finding_is_listed(self):
        ids = {i["id"] for i in self.reg["items"]}
        self.assertTrue({f"R8-{n}" for n in range(1, 16)} <= ids)

    def test_nothing_blocking_1_0_is_called_done(self):
        """1.0 cannot be claimed while anything that blocks it is not verified."""
        blockers = [i for i in self.reg["items"] if i.get("blocking") == "1.0" and i["status"] != "verified"]
        self.assertTrue(blockers)
        self.assertNotEqual(self.reg["product_version"].split(".")[0], "1")

class Previous(unittest.TestCase):
    """0.24: a --previous ref that cannot be resolved is an error, not "no previous register" (which silently
    skipped the rule that no item disappears, e.g. in a shallow clone)."""

    def test_an_unresolvable_ref_is_refused(self):
        if not (ROOT / ".git").exists():
            self.skipTest("an exported tree has no history to resolve against")
        with self.assertRaises(register.NoPrevious):
            register.previous("refs/heads/no-such-branch-here")
        self.assertEqual(register.main(["check", "--previous", "refs/heads/no-such-branch-here"]), 2)

    def test_head_is_read(self):
        if not (ROOT / ".git").exists():
            self.skipTest("an exported tree has no history")
        self.assertIsInstance(register.previous("HEAD"), dict)

    def test_an_export_has_no_previous(self):
        with tempfile.TemporaryDirectory() as t:
            self.assertIsNone(register.previous("HEAD", Path(t)))


if __name__ == "__main__":
    unittest.main()
