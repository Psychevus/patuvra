"""Release evidence (tools/release/evidence.py): the VM gate's outcome, bound to the exact tree it ran on.
Run: python3 -m unittest discover -s tests/unit -v"""
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("evidence", ROOT / "tools" / "release" / "evidence.py")
ev = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ev)
sys.path.insert(0, str(ROOT / "tests" / "reliability"))
import matrix  # noqa: E402

INSTALL_LOG = """host: 8700 MB memory available
ok     1  ssh on a second port (47022) (2s)
ok     2  installer --check changes nothing (1s)
FAIL   3  installer on a clean server (40s)
        | expected to find: This host is ready
ok     4  installer again (idempotent) (9s)

install test: 3 of 4 steps passed; logs in /var/lib/paas-test/install
"""
ACCEPTANCE_LOG = """--- T01
PASS T01 - isolation: other app BLOCKED
--- T02
FAIL T02 - secrets: leaked
=== 1 FAILED ===
"""
MATRIX_LOG = """ok    baseline                 lossless  errors {'edge': 0, 'app': 0, 'app_ka': 0} serving after 0.0 s
FAIL  dockerd-restart          lossless  errors {'edge': 0, 'app': 3, 'app_ka': 0} serving after 0.0 s  <- failed requests
fault matrix: 1 of 2 as promised
"""


def tree(d: Path):
    (d / "pctl").mkdir(parents=True)
    (d / "pctl" / "pctl.py").write_text('VERSION = "1.0.0"\n')
    (d / "README.md").write_text("hello\n")


class Record(unittest.TestCase):
    def test_install_steps_are_counted_and_failures_named(self):
        r = ev.record("install-ubuntu", 0, INSTALL_LOG)
        self.assertEqual((r["passed"], r["failed"], r["failures"]), (3, 1, ["installer on a clean server"]))
        self.assertFalse(r["ok"])                       # a failed step fails the suite even with exit 0

    def test_acceptance_and_matrix_lines(self):
        a = ev.record("acceptance-ubuntu", 1, ACCEPTANCE_LOG)
        self.assertEqual((a["passed"], a["failed"]), (1, 1))
        self.assertEqual(a["failures"], ["T02 - secrets: leaked"])
        m = ev.record("faults-ubuntu", 1, MATRIX_LOG)
        self.assertEqual((m["passed"], m["failed"]), (1, 1))

    def test_nothing_measured_is_not_a_pass(self):
        self.assertFalse(ev.record("reboot-ubuntu", 0, "")["ok"])
        self.assertFalse(ev.record("reboot-ubuntu", 1, "PASS reboot: secrets restored")["ok"])
        self.assertTrue(ev.record("reboot-ubuntu", 0, "PASS reboot: secrets restored")["ok"])


class Binding(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        tree(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def sealed(self):
        recs = [ev.record(s, 0, "PASS step-a\nPASS step-b\n") for s in ev.REQUIRED]
        return ev.seal("1.0.0", recs, self.root)

    def test_the_digest_ignores_the_evidence_and_caches_but_nothing_else(self):
        d = ev.digest(self.root)
        (self.root / "release" / "evidence").mkdir(parents=True)
        (self.root / "release" / "evidence" / "1.0.0.json").write_text("{}")
        (self.root / "pctl" / "__pycache__").mkdir()
        (self.root / "pctl" / "__pycache__" / "pctl.cpython-312.pyc").write_bytes(b"x")
        self.assertEqual(ev.digest(self.root), d)
        (self.root / "README.md").write_text("hello!\n")
        self.assertNotEqual(ev.digest(self.root), d)

    def test_a_git_checkout_and_its_export_have_the_same_digest(self):
        if not shutil.which("git"):
            self.skipTest("needs git")
        env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
        g = lambda *a: subprocess.run(["git", "-C", str(self.root), *a], check=True, capture_output=True, env=env)
        g("init", "-q"); g("add", "-A"); g("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "t")
        (self.root / "scratch.txt").write_text("untracked")        # not part of any release
        exported = Path(self.tmp.name + "-export")
        subprocess.run(f"git -C {self.root} archive HEAD | tar -x -C {exported}", shell=True, check=True,
                       env=env, executable="/bin/bash", preexec_fn=lambda: exported.mkdir())
        try:
            self.assertEqual(ev.digest(self.root), ev.digest(exported))
        finally:
            shutil.rmtree(exported)

    def test_evidence_proves_only_the_tree_and_version_it_was_made_on(self):
        good = self.sealed()
        self.assertEqual(ev.problems(good, "1.0.0", self.root), [])
        self.assertIn("evidence is for 1.0.0", ev.problems(good, "1.0.1", self.root)[0])
        (self.root / "README.md").write_text("changed after the gate ran\n")
        self.assertIn("another tree", " ".join(ev.problems(good, "1.0.0", self.root)))

    def test_every_required_suite_must_have_run_and_passed(self):
        e = self.sealed()
        del e["suites"]["upgrade"]
        e["suites"]["faults-ubuntu"] = ev.record("faults-ubuntu", 1, MATRIX_LOG)
        bad = " ".join(ev.problems(e, "1.0.0", self.root))
        self.assertIn("upgrade: did not run", bad)
        self.assertIn("faults-ubuntu: failed", bad)
        self.assertIn("no evidence", ev.problems(None, "1.0.0", self.root)[0])

    def test_the_evidence_names_no_host(self):
        self.assertEqual(set(self.sealed()["host"]), {"kernel", "machine", "cpus", "memory_mb", "kvm"})


class Semantic(Binding):
    """0.24 (release-assurance review): a suite's record is judged again from its fields, never from its "ok"; a skip
    is not a pass; the acceptance suite must name every test of the tree's own list."""

    def test_a_pass_line_that_says_skipped_is_a_skip(self):
        """What 0.19.0 to 0.23.0 sealed: the gate's acceptance VM has no console, and three broker tests printed
        PASS ... (skipped). They counted as passed."""
        r = ev.record("acceptance-ubuntu", 0, "PASS T01 - isolation\nPASS T35 - console not enabled on this host (skipped)\n"
                                              "SKIP T37 - console not enabled on this host\n")
        self.assertEqual((r["passed"], r["skipped"], r["ok"]), (1, 2, False))
        self.assertEqual(r["steps"], ["T01 - isolation"])

    def test_a_skip_fails_the_evidence(self):
        e = self.sealed()
        e["suites"]["reboot-ubuntu"] = ev.record("reboot-ubuntu", 0, "PASS reboot\nSKIP tunnel - no token\n")
        self.assertTrue(any("skipped (a skip is not a pass" in b for b in ev.problems(e, "1.0.0", self.root)))

    def test_an_ok_flag_does_not_stand_in_for_the_counts(self):
        for change in ({"failed": 2, "failures": ["x"]}, {"passed": 0, "steps": []}, {"exit": 1}, {"passed": 9},
                       {"log_sha256": None}):
            with self.subTest(change):
                e = self.sealed()
                e["suites"]["install-ubuntu"].update(change)      # "ok" stays True: it is not believed
                self.assertTrue(any(b.startswith("install-ubuntu:") for b in ev.problems(e, "1.0.0", self.root)))

    def test_old_records_are_not_enough(self):
        e = self.sealed()
        e["suites"]["upgrade"] = {"suite": "upgrade", "ok": True, "passed": 9, "failed": 0, "failures": []}
        self.assertTrue(any("older than format" in b for b in ev.problems(e, "1.0.0", self.root)))

    def test_every_acceptance_test_of_the_tree_must_have_passed(self):
        (self.root / "tests" / "acceptance").mkdir(parents=True)
        (self.root / "tests" / "acceptance" / "run.sh").write_text('for t in T01 T02 T03; do run "$t"; done\n')
        recs = [ev.record(s, 0, "PASS T01 - a\nPASS T02 - b\nPASS T03 - c\n" if s.startswith("acceptance") else "PASS x\n")
                for s in ev.REQUIRED]
        good = ev.seal("1.0.0", recs, self.root)
        self.assertEqual(ev.problems(good, "1.0.0", self.root), [])
        good["suites"]["acceptance-debian"] = ev.record("acceptance-debian", 0, "PASS T01 - a\nPASS T03 - c\n")
        self.assertIn("acceptance-debian: 1 of 3 tests did not pass: T02", ev.problems(good, "1.0.0", self.root))

    def test_this_trees_acceptance_list_is_read(self):
        want = ev.expected_steps("acceptance-ubuntu", ROOT)
        self.assertEqual(want[0], "T01")
        self.assertGreaterEqual(len(want), 43)
        run = (ROOT / "tests" / "acceptance" / "run.sh").read_text()
        self.assertNotRegex(run, r'pass T\d+ "[^"]*\(skipped\)"')       # a skip says SKIP
        self.assertIn("export E2E_CONSOLE=1", (ROOT / "poc" / "release-gate.sh").read_text())


class FaultMatrix(unittest.TestCase):
    def res(self, app=0, recovered=0.5, **probes):
        p = {k: {"requests": 100, "errors": 0} for k in ("edge", "app", "app_ka", "direct", "dns")}
        p["app"]["errors"] = app
        for k, v in probes.items():
            p[k]["errors"] = v
        return {"probes": p, "serving_after_window_s": recovered, "fault": {}}

    def test_lossless_scenarios_tolerate_no_failed_request_through_the_proxy(self):
        self.assertTrue(matrix.judge("dockerd-restart", self.res(direct=7, dns=40))["ok"])   # off the request path
        v = matrix.judge("dockerd-restart", self.res(app=1))
        self.assertFalse(v["ok"]); self.assertIn("app 1", v["why"][0])

    def test_recovering_scenarios_may_lose_requests_but_must_serve_again(self):
        self.assertTrue(matrix.judge("app-crash", self.res(app=30))["ok"])
        # a stopped daemon: the proxy loses nothing, an app that logs may pause (Docker's 64 KB log pipe)
        self.assertTrue(matrix.judge("dockerd-stop-20s", self.res(app=12, app_ka=12, direct=3))["ok"])
        self.assertFalse(matrix.judge("dockerd-stop-20s", self.res(edge=1))["ok"])
        self.assertFalse(matrix.judge("dockerd-stop-20s", self.res(app=12, recovered=None))["ok"])
        self.assertFalse(matrix.judge("app-crash", self.res(app=30, recovered=None))["ok"])

    def test_a_window_that_measured_nothing_fails(self):
        r = self.res(); r["probes"]["app_ka"]["requests"] = 0
        self.assertFalse(matrix.judge("baseline", r)["ok"])

    def test_a_scenario_that_could_not_inject_its_fault_fails(self):
        r = self.res(); r["fault"] = {"switch_err": "rollback refused"}
        self.assertFalse(matrix.judge("switch", r)["ok"])


if __name__ == "__main__":
    unittest.main()
