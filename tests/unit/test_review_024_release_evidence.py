"""Independent review of 0.24.0 (2026-12-18): release evidence judged by its fields, all of them (R11-64).

0.24's suite_problems accepted a record that said skipped=1 with no skip named, and an installation suite reduced to
one passing step (the acceptance suites had a required list; no other suite had one). Now every suite's required
steps come from release/gate-suites.json, the counts must agree with the names, counts are integers (a bool is not),
a step that passed twice counts once, and a suite the gate does not run is named.
"""
from __future__ import annotations

import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "release"))
import evidence  # noqa: E402

E024 = json.loads((ROOT / "release" / "evidence" / "0.24.0.json").read_text())


class Semantics(unittest.TestCase):
    def suite(self, name="install-ubuntu", **change):
        return evidence.suite_problems(name, {**E024["suites"][name], **change})

    def test_the_sealed_0_24_0_evidence_still_passes(self):
        for name, s in E024["suites"].items():
            self.assertEqual(evidence.suite_problems(name, s), [], name)

    def test_FIX_a_skip_count_with_no_skip_named(self):
        """The review's first mutation (observed.txt item 3)."""
        self.assertTrue(any("skipped=1 but 0" in x for x in self.suite(skipped=1, skips=[])))

    def test_FIX_an_installation_cut_to_one_step(self):
        """The review's second mutation."""
        v = E024["suites"]["install-ubuntu"]
        got = self.suite(passed=1, steps=v["steps"][:1])
        self.assertTrue(any("88 of 89 tests did not pass" in x for x in got), got)

    def test_FIX_every_required_suite_has_a_list(self):
        m = evidence.suites_manifest(ROOT)
        for name in evidence.REQUIRED:
            self.assertTrue(m["suites"].get(name, {}).get("steps"), name)
            for name_ in ("faults-ubuntu", "upgrade", "reboot-ubuntu", "realistic-ubuntu"):
                v = E024["suites"][name_]
                self.assertTrue(self.suite(name_, passed=len(v["steps"]) - 1, steps=v["steps"][1:]), name_)

    def test_FIX_a_bool_is_not_a_count(self):
        self.assertTrue(any("exit is not a count" in x for x in self.suite(exit=False)))
        self.assertTrue(any("failed is not a count" in x for x in self.suite(failed=False)))
        self.assertTrue(any("passed is not a count" in x for x in self.suite(passed=True)))
        self.assertTrue(any("skipped is not a count" in x for x in self.suite(skipped=-1)))

    def test_FIX_a_duplicate_step_does_not_count_twice(self):
        v = E024["suites"]["faults-ubuntu"]
        steps = v["steps"][:-1] + [v["steps"][0]]
        got = self.suite("faults-ubuntu", steps=steps)
        self.assertTrue(any("more than once" in x for x in got), got)
        self.assertTrue(any("1 of 12 tests did not pass" in x for x in got), got)

    def test_FIX_a_failure_count_with_no_failure_named(self):
        self.assertTrue(any("failed=0 but 1" in x for x in self.suite(failures=["T05"])))

    def test_FIX_a_record_for_another_suite(self):
        self.assertTrue(any("names another suite" in x for x in self.suite(suite="install-debian")))

    def test_FIX_an_unexpected_suite_is_named(self):
        ev = {**E024, "suites": {**E024["suites"], "made-up": E024["suites"]["reboot-ubuntu"]}}
        self.assertTrue(any("made-up: a suite the gate does not run" in x
                            for x in evidence.problems(ev, ev["version"], ROOT)))

    def test_FIX_an_unreadable_manifest_is_not_no_requirement(self):
        with tempfile.TemporaryDirectory() as t:
            (Path(t) / "release").mkdir()
            (Path(t) / evidence.SUITES_FILE).write_text("{not json")
            got = evidence.suite_problems("install-ubuntu", E024["suites"]["install-ubuntu"], Path(t))
            self.assertTrue(any("cannot be read" in x for x in got), got)

    def test_the_acceptance_list_is_the_runners_own(self):
        """gate-suites.json and tests/acceptance/run.sh cannot drift apart unnoticed."""
        run = (ROOT / evidence.ACCEPTANCE_RUNNER).read_text()
        runner = re.search(r"^for t in ((?:T\d+\s*)+); do run", run, re.M).group(1).split()
        m = evidence.suites_manifest(ROOT)
        for name in evidence.ACCEPTANCE_SUITES:
            self.assertEqual(m["suites"][name]["steps"], runner)

    def test_a_record_with_more_skips_than_it_keeps_names(self):
        """record() keeps 50 names; more than 50 skips is still judged (and refused as skips)."""
        got = self.suite(skipped=60, skips=[f"T{i}" for i in range(50)])
        self.assertFalse(any("but 50 skip" in x for x in got))
        self.assertTrue(any("skipped (a skip is not a pass" in x for x in got))


if __name__ == "__main__":
    unittest.main()
