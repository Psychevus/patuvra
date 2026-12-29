"""Release evidence (tools/release/evidence.py): the VM gate's outcome, bound to the exact tree it ran on.
Run: python3 -m unittest discover -s tests/unit -v"""
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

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

    def sealed(self, logs=None):
        """Sealed as the gate does it: each suite's log beside the evidence, what each machine ran on in it."""
        logs = logs or {s: "PASS step-a\nPASS step-b\n" for s in ev.REQUIRED}
        with tempfile.TemporaryDirectory() as d:
            for s, text in logs.items():
                (Path(d) / f"{s}.log").write_text(text)
            recs = [ev.record(s, 0, text) for s, text in logs.items()]
            ev.keep_logs("1.0.0", recs, Path(d), self.root)
        return ev.seal("1.0.0", recs, self.root, guests={g: {k: "x" for k in ev.GUEST_KEYS} for g in ev.GUESTS})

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

    def test_the_executable_bit_is_part_of_the_tree(self):
        """TST-07: `chmod -x host/bootstrap.sh` left the evidence valid."""
        d = ev.digest(self.root)
        (self.root / "README.md").chmod(0o755)
        x = ev.digest(self.root)
        self.assertNotEqual(x, d)
        (self.root / "README.md").chmod(0o700)              # only that bit: a stricter umask is the same tree
        self.assertEqual(ev.digest(self.root), x)

    @unittest.skipUnless(shutil.which("git"), "needs git")
    def test_a_checkout_that_cannot_show_modes_takes_the_indexs(self):
        """Git for Windows, or a Windows drive in WSL: core.fileMode is off and the files' own bits say nothing."""
        env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
        g = lambda *a: subprocess.run(["git", "-C", str(self.root), *a], check=True, capture_output=True, env=env)
        (self.root / "README.md").chmod(0o755)
        g("init", "-q"); g("add", "-A")
        d = ev.digest(self.root)
        g("config", "core.fileMode", "false")
        (self.root / "README.md").chmod(0o644)
        (self.root / "pctl" / "pctl.py").chmod(0o777)
        self.assertEqual(ev.digest(self.root), d)
        g("config", "core.fileMode", "true")
        self.assertNotEqual(ev.digest(self.root), d)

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

    def test_what_each_machine_ran_on_must_be_known(self):
        """TST-07: Docker is installed unpinned, so the same tree may be proved on software nobody can name later."""
        e = self.sealed()
        del e["guests"]["upgrade"]
        e["guests"]["install-debian"]["docker"] = ""
        bad = ev.problems(e, "1.0.0", self.root)
        self.assertEqual(bad, ["install-debian: not known of its machine: docker", "upgrade: what it ran on was not recorded"])
        e["guests"] = None
        self.assertIn("does not say what the suites ran on", " ".join(ev.problems(e, "1.0.0", self.root)))

    def test_the_logs_are_published_and_counted_again(self):
        """TST-07: a digest of a log nobody can see proves nothing, and the names of the steps are public."""
        e = self.sealed()
        log = self.root / ev.EVIDENCE_DIR / "1.0.0" / "upgrade.log"
        whole = log.read_text()
        log.write_text(whole + "FAIL step-c\n")
        self.assertIn("upgrade: upgrade.log is not the log the record was made from", ev.problems(e, "1.0.0", self.root))
        e["suites"]["upgrade"]["log_sha256"] = hashlib.sha256(log.read_bytes()).hexdigest()
        self.assertIn("upgrade: the record does not say what its log says (failed, failures)", ev.problems(e, "1.0.0", self.root))
        log.unlink()
        self.assertIn("upgrade: its log is not beside the evidence", " ".join(ev.problems(e, "1.0.0", self.root)))

    def test_evidence_of_an_older_format_is_not_enough(self):
        e = self.sealed()
        del e["format"]
        self.assertIn("older than format 3", " ".join(ev.problems(e, "1.0.0", self.root)))

    def test_seal_takes_the_logs_and_the_machines_from_the_gates_directory(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            for s in ev.REQUIRED:
                (d / f"{s}.log").write_bytes(b"PASS step-a\r\nnot utf-8: \xff\n")
                (d / f"{s}.json").write_text(json.dumps(ev.record(s, 0, (d / f"{s}.log").read_text(errors="replace"))))
            (d / "guests").mkdir()
            for g in ev.GUESTS:
                (d / "guests" / f"{g}.json").write_text(json.dumps({k: "x" for k in ev.GUEST_KEYS}))
            out = self.root / ev.EVIDENCE_DIR / "1.0.0.json"
            out.parent.mkdir(parents=True)
            args = ["seal", "--root", str(self.root), "--out", str(out), "--logs", str(d)]
            for g in ev.GUESTS:
                args += ["--guest", str(d / "guests" / f"{g}.json")]
            with contextlib.redirect_stdout(io.StringIO()) as said:
                rc = ev.main([*args, *(str(d / f"{s}.json") for s in ev.REQUIRED)])
                again = ev.main(["check", str(self.root)])
            self.assertEqual((rc, again), (0, 0), said.getvalue())

    def test_what_the_suite_ran_on_is_known_after_its_last_steps_took_docker_away(self):
        """Round 7 of the 0.27.0 gate: all steps green, and nobody could say with which Docker."""
        spec = importlib.util.spec_from_file_location("guest_versions", ROOT / "poc" / "guest-versions.py")
        gv = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gv)
        here = {"docker version --format {{json .Server}}": json.dumps({"Version": "29.1", "Components": [
                    {"Name": "containerd", "Version": "2.4"}, {"Name": "runc", "Version": "1.5"}]}),
                "docker compose version --short": "5.8", "systemctl --version": "systemd 255 (255.4)\n+PAM"}
        with tempfile.TemporaryDirectory() as d, mock.patch.object(gv, "system", return_value="Ubuntu 24.04.3 LTS"):
            noted = Path(d) / "ran-on.json"
            with mock.patch.object(gv, "says", side_effect=lambda *c: here.get(" ".join(c), "")):
                noted.write_text(json.dumps(gv.machine("", "")))
            with mock.patch.object(gv, "says", return_value=""):
                got = gv.machine("noble.img", "ab" * 32, str(noted))
                bare = gv.machine("noble.img", "ab" * 32, str(noted) + ".gone")
        self.assertEqual([got[k] for k in ("docker", "containerd", "runc", "compose", "systemd", "image", "image_sha256")],
                         ["29.1", "2.4", "1.5", "5.8", "systemd 255 (255.4)", "noble.img", "ab" * 32])
        self.assertEqual(ev.guest_problems({"guests": {g: got for g in ev.GUESTS}}), [])
        self.assertIn(f"{ev.GUESTS[0]}: not known of its machine: docker, containerd, runc, compose",
                      " ".join(ev.guest_problems({"guests": {g: bare for g in ev.GUESTS}})))
        inside, outside = ((ROOT / "poc" / f).read_text() for f in ("install-test-guest.sh", "install-test.sh"))
        out = re.search(r"^OUT=(\S+?);", inside, re.M)[1]
        self.assertLess(inside.index('guest-versions.py" >"$OUT/ran-on.json"'), inside.index('step "uninstall"'))
        self.assertIn(f"guest_versions install {out}/ran-on.json", outside)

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
        good = self.sealed({s: "PASS T01 - a\nPASS T02 - b\nPASS T03 - c\n" if s.startswith("acceptance") else "PASS x\n"
                            for s in ev.REQUIRED})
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
