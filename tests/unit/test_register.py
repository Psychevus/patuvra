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

class OneSource(unittest.TestCase):
    """§11 of the review after 0.24.0: the assessment's counts differed from the register's, the benchmarks page called
    deploy latency unmeasured while the release evidence had it, and three verified items depended on an open one.
    Now those figures are generated blocks the check compares, and contradictions are refused."""

    def setUp(self):
        self.reg = register.load()

    def test_FIX_hand_written_counts_are_refused(self):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(__import__("shutil").rmtree, root, True)
        (root / "docs").mkdir()
        (root / "release" / "evidence").mkdir(parents=True)
        (root / "docs" / "assessment.md").write_text("143 items, of which 103 verified\n")
        (root / "docs" / "benchmarks.md").write_text("<!-- generated:gate-measurements -->\nold\n"
                                                     "<!-- /generated:gate-measurements -->\n")
        got = register.generated_problems(self.reg, root)
        self.assertTrue(any("has no generated block register-counts" in x for x in got), got)
        self.assertTrue(any("gate-measurements is out of date" in x for x in got), got)

    def test_FIX_the_benchmarks_show_the_gate_s_timings(self):
        text = (ROOT / "docs" / "benchmarks.md").read_text()
        self.assertNotIn("**not measured yet**", text.split("## Measured in the VM release gate")[0])
        self.assertRegex(text, r"\| fresh install, one app, ubuntu 24\.04 \| 5 of 5 \| [0-9.]+ s")

    def test_FIX_a_verified_item_that_depends_on_an_unverified_one_is_a_contradiction(self):
        now = copy.deepcopy(self.reg)
        v = next(i for i in now["items"] if i["status"] == "verified")
        o = next(i for i in now["items"] if i["status"] == "open")
        v["depends"] = [o["id"]]
        self.assertTrue(any(f"{v['id']}: verified, but it depends on {o['id']}" in x for x in register.problems(now)))

    def test_a_moved_acceptance_criterion_says_why(self):
        prev = copy.deepcopy(self.reg)
        cur = copy.deepcopy(self.reg)
        it = next(i for i in cur["items"] if i["status"] == "partial")
        it["acceptance"] = "something easier"
        self.assertTrue(any(f"{it['id']}: its acceptance criterion changed" in x for x in register.problems(cur, prev)))
        it["acceptance_changed"] = "the old one named a VM the project no longer has"
        self.assertFalse(any("acceptance criterion changed" in x for x in register.problems(cur, prev)))

    def test_a_release_s_own_evidence_does_not_change_its_documents(self):
        ev = register.latest_evidence(ROOT, before=self.reg["product_version"])
        self.assertLess(register._version_key(ev[0]), register._version_key(self.reg["product_version"]))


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


class PreviousRelease(unittest.TestCase):
    """R11-65 (independent review of 0.24.0): the release gate ran `register.py check` with --previous HEAD. In the
    gate's exported tree there is no HEAD (nothing was compared at all), and in a checkout HEAD's register is the
    very one being checked. The gate now compares with the previous release's own tree (--previous-tree)."""

    def setUp(self):
        self.reg = register.load()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def tree(self, reg, archive=False):
        import json
        import tarfile
        t = Path(self.tmp.name) / ("a" if archive else "t")
        (t / "release").mkdir(parents=True)
        (t / "release" / "register.json").write_text(json.dumps(reg))
        if not archive:
            return t
        tgz = Path(self.tmp.name) / "prev.tgz"
        with tarfile.open(tgz, "w:gz") as tf:
            tf.add(t / "release" / "register.json", arcname="release/register.json")
        return tgz

    def test_FIX_the_gate_compares_with_the_previous_release_tree(self):
        gate = (ROOT / "poc" / "release-gate.sh").read_text()
        self.assertIn('--previous-tree "$PREV"', gate)

    def test_a_directory_and_an_archive_are_read(self):
        for archive in (False, True):
            with self.subTest(archive=archive):
                got = register.previous_tree(str(self.tree(self.reg, archive)))
                self.assertEqual(len(got["items"]), len(self.reg["items"]))

    def test_an_item_dropped_since_the_previous_release_is_refused(self):
        prev = copy.deepcopy(self.reg)
        prev["items"].append({"id": "X-GONE", "status": "verified"})
        got = register.problems(self.reg, register.previous_tree(str(self.tree(prev, True))))
        self.assertTrue(any("X-GONE: was in the previous register and is gone" in x for x in got))

    def test_FIX_a_verified_item_quietly_downgraded_is_refused(self):
        prev = copy.deepcopy(self.reg)
        cur = copy.deepcopy(self.reg)
        it = next(i for i in cur["items"] if i["status"] == "verified")
        it.update(status="partial", residual="something", acceptance="something")
        got = register.problems(cur, prev)
        self.assertTrue(any(f"{it['id']}: was verified in the previous register" in x for x in got), got)
        it["reopened"] = "the gate found it broken on Debian"
        self.assertFalse(any(it["id"] in x and "was verified" in x for x in register.problems(cur, prev)))

    def test_a_previous_tree_that_is_not_there_is_refused(self):
        with self.assertRaises(register.NoPrevious):
            register.previous_tree(str(Path(self.tmp.name) / "nope"))

    def test_a_tree_before_the_register_has_none(self):
        t = Path(self.tmp.name) / "old"
        t.mkdir()
        self.assertIsNone(register.previous_tree(str(t)))
