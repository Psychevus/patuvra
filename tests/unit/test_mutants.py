"""The checks of the checks: the list of deliberate errors still fits the code (tools/mutation), and the suite's runner
notices a leak, a skip nobody announced and a test that runs nothing (tools/unittest_clean.py, tools/testrun.py)."""
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "tools" / "mutation"), str(ROOT / "tools"), str(ROOT / "pctl")]
import asroot  # noqa: E402
import run  # noqa: E402
import testrun  # noqa: E402
import unittest_clean  # noqa: E402

sys.path.remove(str(ROOT / "tools" / "mutation"))


class Mutants(unittest.TestCase):
    def test_every_one_still_fits_the_code_it_breaks(self):
        self.assertEqual(run.check(), [])
        self.assertGreater(len(run.M), 250)

    def test_one_that_no_longer_fits_is_said(self):
        for change, said in (({"old": "no such text"}, "stands 0 times"), ({"func": "gone"}, "no function gone"),
                             ({"new": "if ("}, "does not compile"), ({"file": "pctl/gone.py"}, "no file")):
            with self.subTest(said), mock.patch.object(run, "M", [{**run.M[0], **change}]):
                self.assertIn(said, run.check()[0])

    def test_what_a_test_leaves_behind_does_not_end_the_run(self):
        """A run of 1,107 ended at the 654th: an error had stopped a test before it removed its thousand directories in each other."""
        with tempfile.TemporaryDirectory() as d:
            (t := Path(d) / "tree" / "tests" / "unit").mkdir(parents=True)
            (t / "test_deep.py").write_text("import os, tempfile, unittest\n\n\nclass T(unittest.TestCase):\n    def test_it(self):\n        os.chdir(tempfile.mkdtemp())\n"
                                            "        for _ in range(1500):\n            os.mkdir('d')\n            os.chdir('d')\n        self.fail('here')\n", encoding="utf-8")
            self.assertEqual(run.tests(Path(d) / "tree", "test_deep")["bad"], ["test_it (test_deep.T.test_it)"])
            self.assertEqual(os.listdir(d), ["tree"])

    def test_only_roots_run_opens_its_directories(self):
        """Root's tests start programs as other accounts, which have to get in; an ordinary user's do not, and /tmp is everybody's."""
        for me, want in ((1000, 0o700), (0, 0o1777)):
            with tempfile.TemporaryDirectory() as d, mock.patch.object(run.os, "geteuid", lambda me=me: me):
                one = Path(tempfile.mkdtemp(dir=d))
                self.assertEqual((run.opened(one, 0o1777), stat.S_IMODE(one.stat().st_mode)), (one, want))

    def test_every_area_is_tested_by_modules_that_exist(self):
        """A module, or a class or single tests of a slow one (module.Class, module.Class.test_x): a name that is gone would run nothing."""
        def there(name: str) -> bool:
            module, _, test = name.partition(".")
            f = ROOT / "tests" / "unit" / f"{module}.py"
            return f.exists() and (not test or f"    def {test.rpartition('.')[2]}(self" in f.read_text() or f"\nclass {test}(" in f.read_text())
        self.assertTrue(there("test_mutants.Mutants.test_every_area_is_tested_by_modules_that_exist"))
        self.assertTrue(there("test_mutants.Mutants"))
        self.assertFalse(there("test_mutants.Mutants.test_no_such_test") or there("test_mutants.NoSuchClass") or there("test_no_such_module"))
        for area in {m["area"] for m in run.M}:
            self.assertEqual([m for m in run.TESTS.get(area, run.CORE) if not there(m)], [], area)


SAMPLE = '''import unittest
from pathlib import Path
import sys
sys.path.insert(0, {pctl!r})

class T(unittest.TestCase):
    def test_runs_the_code(self):
        import words
        self.assertIsInstance(words.stage_text("health"), str)
    def test_reads_only(self):
        self.assertTrue(Path(__file__).read_text())
    @unittest.skip("no such machine")
    def test_not_here(self): pass
'''


class Runner(unittest.TestCase):
    def setUp(self):
        self.t = Path(tempfile.mkdtemp())
        self.addCleanup(__import__("shutil").rmtree, self.t, True)

    def test_what_each_test_was(self):
        mod = self.t / "sample_of_a_suite.py"
        mod.write_text(SAMPLE.format(pctl=str(ROOT / "pctl")))
        (self.t / "only").write_text(json.dumps(["sample_of_a_suite"]))
        r = subprocess.run([sys.executable, str(ROOT / "tools" / "testrun.py"), str(self.t / "rec"), "--only", str(self.t / "only")],
                           env={"PYTHONPATH": str(self.t), "PATH": "/usr/bin:/bin"}, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr[-800:])
        got = json.loads((self.t / "rec").read_text())
        self.assertEqual((got["ran"], got["skipped"]), (3, [["sample_of_a_suite.T.test_not_here", "no such machine"]]))
        self.assertEqual(got["nothing"], ["sample_of_a_suite.T.test_reads_only"] if hasattr(sys, "monitoring") else None)

    def test_what_a_test_did_to_the_server_it_ran_on(self):
        """R14-200: a stand-in server without a settings directory of its own removed the pairing of the real one."""
        (self.t / "sample_touch.py").write_text(
            "import contextlib, os, tempfile, unittest\nfrom pathlib import Path\nclass T(unittest.TestCase):\n"
            "    def test_its_own(self):\n        with tempfile.TemporaryDirectory() as t:\n            (Path(t) / 'x').write_text('')\n"
            "            os.symlink('/etc/hostname', t + '/l'); self.assertTrue(Path('/etc/hostname').read_text() or True)\n"
            "    def test_the_servers(self):\n        with contextlib.suppress(OSError):\n            os.unlink('/etc/paas-of-no-server/standby.json')\n")
        (self.t / "only").write_text(json.dumps(["sample_touch"]))
        r = subprocess.run([sys.executable, str(ROOT / "tools" / "testrun.py"), str(self.t / "rec"), "--only", str(self.t / "only")],
                           env={"PYTHONPATH": str(self.t), "PATH": "/usr/bin:/bin"}, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr[-800:])
        self.assertEqual(json.loads((self.t / "rec").read_text())["touched"],
                         [["sample_touch.T.test_the_servers", "os.remove /etc/paas-of-no-server/standby.json"]])
        etc = os.open("/etc", os.O_RDONLY)
        self.addCleanup(os.close, etc)
        own = os.open(self.t, os.O_RDONLY)
        self.addCleanup(os.close, own)
        fake = self.t / "bin"
        fake.mkdir()
        (fake / "systemctl").write_text("#!/bin/sh\n")
        (fake / "systemctl").chmod(0o755)
        real = self.t / "none"                                      # stands for the system's own programs, wherever this runs
        read, write, start = os.O_RDONLY, os.O_WRONLY | os.O_CREAT, ["systemctl", "enable", "--now", "x.timer"]
        with mock.patch.object(testrun.shutil, "which", lambda n, path=None: f"{path}/{n}" if path == str(fake) else f"/usr/bin/{n}"):
            for event, args, said in (("open", ("/etc/paas/platform.toml", "r", read), None), ("open", ("/etc/paas/platform.toml", None, write), "wrote /etc/paas/platform.toml"),
                                      ("open", (str(self.t / "x"), "w", write), None), ("open", (7, "w", write), None),
                                      ("open", (str(ROOT / "x"), "w", write), None), ("open", ("/run/paas-parse/kept/x", "w", write), None),
                                      ("os.rename", (str(self.t / "x"), "/etc/paas/x", -1, -1), "os.rename /etc/paas/x"),
                                      ("os.symlink", ("/etc/hostname", str(self.t / "l"), -1), None),
                                      ("os.chown", ("", 0, 0, own), None), ("os.remove", ("x", etc), "os.remove /etc/x"),
                                      ("os.rename", ("x", "y", -1, etc), "os.rename /etc/y"), ("os.truncate", ("/etc/x", 0), "os.truncate /etc/x"),
                                      ("subprocess.Popen", ("systemctl", start, None, {"PATH": str(real)}), "systemctl enable --now x.timer"),
                                      ("subprocess.Popen", ("systemctl", start, None, {"PATH": str(fake)}), None),
                                      ("subprocess.Popen", ("systemctl", ["systemctl", "is-active", "x"], None, None), None),
                                      ("subprocess.Popen", ("nft", ["nft", "-f", "-"], None, None), "nft -f -"), ("subprocess.Popen", ("nft", ["nft", "-j", "list", "ruleset"], None, None), None),
                                      ("subprocess.Popen", ("docker", ["docker", "rm", "--force", "paas-build"], None, None), "docker rm --force paas-build")):
                with self.subTest(event=event, args=args[:2]):
                    self.assertEqual(testrun.changed(event, args), said)

    @asroot.needed("runs git in somebody else's checkout")
    def test_who_ran_sudo_is_nothing_to_a_test(self):
        """`pctl` has the role of the account behind sudo: under GitHub's `sudo python3 tools/unittest_clean.py` 57 tests saw none. Git needs that account
        too, to read a checkout that is not root's, and is told of the checkout instead (R14-366)."""
        repo = self.t / "checkout"
        subprocess.run(["git", "init", "-q", str(repo)], check=True)
        (repo / "a").write_text("x")
        git = ["git", "-C", str(repo), "-c", "user.name=x", "-c", "user.email=x@x.test", "-c", "commit.gpgsign=false"]
        for cmd in (["add", "a"], ["commit", "-qm", "x"]):
            subprocess.run([*git, *cmd], check=True, env={**os.environ, "GIT_CONFIG_GLOBAL": os.devnull})
        for uid in (0, 65534):
            for f in (repo, repo / ".git"):
                os.chown(f, uid, uid)
            sudo = {"SUDO_UID": "65534", "SUDO_GID": "65534", "SUDO_USER": "nobody", "SUDO_COMMAND": "x", "GIT_CONFIG_GLOBAL": os.devnull}
            with self.subTest(uid=uid), mock.patch.dict(os.environ, sudo), mock.patch.object(unittest_clean, "ROOT", repo):
                env = unittest_clean.environ(self.t)
                self.assertEqual([k for k in env if k.startswith("SUDO_")], [])
                self.assertEqual(env["GIT_CONFIG_GLOBAL"], str(self.t / "gitconfig") if uid else os.devnull)
                for cmd in (["-C", str(repo), "ls-files"], ["clone", "-q", "--no-hardlinks", str(repo), str(self.t / f"clone-{uid}")]):
                    r = subprocess.run(["git", *cmd], capture_output=True, text=True, env=env)
                    self.assertEqual(r.returncode, 0, r.stderr)

    def test_the_run_keeps_the_servers_fixed_names_in_its_own_room(self):
        env = unittest_clean.environ(self.t)
        self.assertEqual({k: env[k] for k in ("TMPDIR", *unittest_clean.MOVED)},
                         {"TMPDIR": str(self.t), **{k: str(self.t / v) for k, v in unittest_clean.MOVED.items()}})
        import intake
        src = (ROOT / "pctl" / "intake.py").read_text()
        self.assertEqual([k for k in unittest_clean.MOVED if f'os.environ.get("{k}"' not in src], [], "nothing reads it any more")
        self.assertTrue(intake.ROOT_LOCK)

    def test_the_parts_of_a_module_are_the_module(self):
        """A slow module runs in several processes: together they run each of its tests once."""
        (self.t / "sample_parts.py").write_text(
            "import unittest\nclass A(unittest.TestCase):\n" + "".join(f"    def test_{i}(self): print('did A', {i})\n" for i in range(4))
            + "class B(A):\n    def test_9(self): print('did B', 9)\n")
        (self.t / "only").write_text(json.dumps(["sample_parts"]))
        did, ran = [], 0
        for k in (1, 2, 3):
            r = subprocess.run([sys.executable, str(ROOT / "tools" / "testrun.py"), str(self.t / "rec"), "--only", str(self.t / "only"), "--part", f"{k}/3"],
                               env={"PYTHONPATH": str(self.t), "PATH": "/usr/bin:/bin"}, capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 0, r.stderr[-800:])
            did += re.findall(r"did (. \d)", r.stdout)
            ran += json.loads((self.t / "rec").read_text())["ran"]
        self.assertEqual(sorted(did), sorted(["A 0", "A 1", "A 2", "A 3"] * 2 + ["B 9"]), "B inherits A's four tests")
        self.assertEqual(ran, 9)

    def judge(self, got, rc=0, out="", expected=(), text=(), env=True):
        (self.t / "skips.json").write_text(json.dumps({"environments": {"here": list(expected)}}))
        (self.t / "text.json").write_text(json.dumps({"tests": list(text)}))
        with mock.patch.multiple(unittest_clean, suite=lambda *a: (rc, out, got), SKIPS=self.t / "skips.json", TEXT=self.t / "text.json"), \
                mock.patch("sys.stderr"):
            return unittest_clean.main(["x", *(["--env", "here"] if env else [])])

    def test_the_policies(self):
        skip = {"reason": "no restic", "most": 1, "covered": "the gate"}
        fine = {"ran": 3, "skipped": [["a", "no restic"]], "nothing": ["t"], "touched": []}
        self.assertEqual(self.judge(fine, expected=[skip], text=["t"]), 0)
        for what, kw in {"a failure": {"rc": 1}, "a leak": {"out": "x.py:3: ResourceWarning: unclosed file"},
                         "a skip that was not announced": {"expected": []}, "a new test that reads only": {"text": []}}.items():
            with self.subTest(what):
                self.assertEqual(self.judge(fine, **{"expected": [skip], "text": ["t"], **kw}), 1)
        self.assertEqual(self.judge({**fine, "skipped": [["a", "no restic"], ["b", "no restic"]]}, expected=[skip], text=["t"]), 1)
        self.assertEqual(self.judge({**fine, "did": ["t2"]}, expected=[skip], text=["t", "t2"]), 1, "a listed one that runs something now")
        self.assertEqual(self.judge({**fine, "did": ["t3"]}, expected=[skip], text=["t", "t2"]), 0)
        named = {"reason": "no restic", "tests": ["a"], "covered": "the gate"}
        self.assertEqual(self.judge(fine, expected=[named], text=["t"]), 0)
        for name, rc in (("a.test_one", 0), ("ab", 1), ("b", 1)):
            self.assertEqual(self.judge({**fine, "skipped": [[name, "no restic"]]}, expected=[named], text=["t"]), rc, name)
        for bad in ({**named, "most": 1}, {**named, "tests": []}, {**skip, "most": None}):
            with self.assertRaises(SystemExit):
                self.judge(fine, expected=[bad], text=["t"])
        changed = {**fine, "touched": [["t", "os.remove /etc/paas/standby.json"]]}
        self.assertEqual((self.judge(changed, expected=[skip], text=["t"]), self.judge(changed, env=False)), (1, 0), "a test that changed its server")
        self.assertEqual(self.judge(None, expected=[skip]), 1, "a suite that did not end by itself")
        self.assertEqual(self.judge(fine, env=False), 0, "without a named machine it is only said")

    def test_what_a_text_test_stands_for_is_run_somewhere(self):
        """140 tests read the platform's text, and some of them stood for what it does (T-03 of the review of 0.27.0): each of those names the step of the
        gate that does it, and that step is one the evidence has to show."""
        d = json.loads((ROOT / "release" / "text-tests.json").read_text())
        suites = json.loads((ROOT / "release" / "gate-suites.json").read_text())["suites"]
        self.assertGreater(len(d["run_elsewhere"]), 25)
        for test, where in d["run_elsewhere"].items():
            self.assertTrue(where, test)
            for suite, _, step in (w.partition(": ") for w in where):
                self.assertIn(step, suites[suite]["steps"], f"{test}: {suite}")
        self.assertEqual(sorted(set(d["tests"]) & set(d["run_elsewhere"])), [])

    def test_what_needs_root_is_named_and_run_as_root(self):
        """82 failures of an ordinary user's run said nothing of what they were (T-02 of the review of 0.27.0). Now each such test says it is root's, the
        list for an ordinary user names it, and the machines that run the suite as root have no such line: there it is run."""
        envs = json.loads((ROOT / "release" / "expected-skips.json").read_text())["environments"]
        self.assertEqual({e["reason"]: e.get("tests") for e in envs["user"] if e["reason"].startswith("needs root: ")}, asroot.named())
        self.assertEqual([(k, e["reason"]) for k in ("ci", "guest") for e in envs[k] if "root" in e["reason"]], [])
        jobs = (ROOT / ".github" / "workflows" / "tests.yml").read_text()
        self.assertRegex(jobs, r"run: sudo env [^\n]*unittest_clean\.py --env ci ")
        self.assertRegex(jobs, r"run: env [^\n]*unittest_clean\.py --env user ")

    def test_the_gate_finds_the_line_that_says_the_suite_came_to_its_end(self):
        """Debian 12 has Python 3.11, which cannot tell a test that only reads: the line was missing there, and the gate's step
        failed with every test green."""
        import io
        import re
        guest = (ROOT / "poc" / "install-test-guest.sh").read_text()
        wanted = re.search(r"grep -qE '([^']+)' <<<\"\$out\"\n\}", guest[guest.index("unit_tests() {"):])[1]
        for got, end in ({"ran": 3, "skipped": [["a", "b"]], "nothing": ["t"], "touched": []}, True), ({"ran": 3, "skipped": [], "nothing": None, "touched": []}, True), (None, False):
            with self.subTest(got), mock.patch.object(unittest_clean, "suite", lambda *a, got=got: (0, "OK\n", got)), \
                    mock.patch("sys.stderr", io.StringIO()) as said:
                self.assertEqual(unittest_clean.main(["x"]), 0 if end else 1)
                self.assertEqual(bool(re.search(wanted, said.getvalue(), re.M)), end, said.getvalue())

    def test_what_failed_is_named_last(self):
        """A gate log keeps the last lines of a step that failed: the names have to be in them."""
        import io
        out = "".join(f"---- m{i}\nERROR: test_{i} (m.T.test_{i})\nERROR: not a test\n" for i in (1, 2, 1)) + "OK\n" * 90
        for rc, last in ((1, ["2 failed:", "ERROR: test_1 (m.T.test_1)", "ERROR: test_2 (m.T.test_2)"]), (0, [])):
            with self.subTest(rc), mock.patch.object(unittest_clean, "suite", lambda *a: (rc, out, {"ran": 2, "skipped": [], "nothing": [], "touched": []})), \
                    mock.patch("sys.stderr", io.StringIO()) as said:
                self.assertEqual(unittest_clean.main(["x"]), rc)
                lines = [ln.strip() for ln in said.getvalue().splitlines()]
                self.assertEqual(lines[-3:] if rc else [ln for ln in lines if "failed" in ln], last)

    def test_an_exception_without_what_covers_it_is_refused(self):
        for bad in ({"reason": "x", "most": 1}, {"reason": "x", "covered": "y"}, {"most": 1, "covered": "y"}):
            with self.subTest(bad), self.assertRaises(SystemExit):
                self.judge({}, expected=[bad])

    def test_modules_side_by_side_are_one_suite(self):
        def one(cmd, quiet=False, room=None):
            rec, name = Path(cmd[4]), json.loads(Path(cmd[6]).read_text())[0]
            if name != "test_b":
                rec.write_text(json.dumps({"ran": 2, "skipped": [[name, "why"]], "nothing": [], "touched": []}))
            return int(name == "test_b"), name
        unit = self.t / "unit"
        unit.mkdir()
        for n in "ac":
            (unit / f"test_{n}.py").touch()
        with mock.patch.multiple(unittest_clean, one=one, UNIT=unit), mock.patch("sys.stdout"):
            rc, out, got = unittest_clean.suite(self.t, 2, None, [])
            self.assertEqual((rc, got["ran"], len(got["skipped"])), (0, 4, 2))
            (unit / "test_b.py").touch()
            rc, out, got = unittest_clean.suite(self.t, 2, None, [])
        self.assertEqual((rc, got), (1, None))
        self.assertIn("test_b", out)

    def test_a_slow_module_is_several_runs(self):
        asked = []

        def one(cmd, quiet=False, room=None):
            asked.append(cmd[8] if "--part" in cmd else "")
            Path(cmd[4]).write_text(json.dumps({"ran": 2, "skipped": [], "nothing": [], "touched": []}))
            return 0, ""
        for n in "ac":
            (self.t / f"test_{n}.py").touch()
        with mock.patch.multiple(unittest_clean, one=one, UNIT=self.t, SLOW={"test_a": 3, "test_c": 1}), mock.patch("sys.stdout"):
            rc, _, got = unittest_clean.suite(self.t, 2, None, [])
        self.assertEqual((sorted(asked), rc, got["ran"]), (["", "1/3", "2/3", "3/3"], 0, 8))

    def test_the_fast_run_leaves_out_what_is_slow_and_says_so(self):
        import io
        asked = []

        def one(cmd, quiet=False, room=None):
            asked.append(json.loads(Path(cmd[6]).read_text())[0])
            Path(cmd[4]).write_text(json.dumps({"ran": 2, "skipped": [], "nothing": [], "touched": []}))
            return 0, ""
        for n in ("a", "b", "c"):
            (self.t / f"test_{n}.py").touch()
        with mock.patch.multiple(unittest_clean, one=one, UNIT=self.t, LONG={"test_b": "host/upgrade.sh"}), \
                mock.patch("sys.stdout"), mock.patch("sys.stderr", io.StringIO()) as said:
            self.assertEqual(unittest_clean.main(["x", "--fast"]), 0)
            self.assertEqual(sorted(asked), ["test_a", "test_c"])
            self.assertRegex(said.getvalue(), r"not run .*\n +test_b +host/upgrade\.sh")
            asked.clear()
            self.assertEqual(unittest_clean.main(["x", "--jobs", "2"]), 0)
        self.assertEqual(sorted(asked), ["test_a", "test_b", "test_c"])


class TheLists(unittest.TestCase):
    def test_what_the_fast_run_leaves_out_exists_and_is_no_text_test(self):
        for m, what in unittest_clean.LONG.items():
            self.assertTrue((ROOT / "tests" / "unit" / f"{m}.py").is_file(), m)
            for path in re.findall(r"[\w./-]+\.(?:py|sh|md)\b|\b(?:tools|host)/[\w/]*", what):
                self.assertTrue((ROOT / path).exists() or (ROOT / "pctl" / path).exists(), (m, path))

    def test_every_environment_says_what_covers_what_it_skips(self):
        for env in json.loads(unittest_clean.SKIPS.read_text())["environments"]:
            unittest_clean.environment(env)

    def test_no_helper_takes_the_place_of_what_unittest_fails_with(self):
        """Found by mutants.py's L02: a helper named `fail` in a test class, and every assertEqual of two texts in it was
        content with anything (unittest calls self.fail to fail). Two of them had been wrong since they were written."""
        import ast
        own, bad = {n for n in dir(unittest.TestCase) if n.startswith("assert") or n in ("fail", "failureException", "subTest", "skipTest")}, []
        for f in sorted((ROOT / "tests").rglob("*.py")):
            for c in ast.walk(ast.parse(f.read_text())):
                if isinstance(c, ast.ClassDef):
                    names = [n.name if isinstance(n, ast.FunctionDef) else t.id for n in c.body
                             for t in (getattr(n, "targets", None) or [n]) if isinstance(n, ast.FunctionDef) or isinstance(t, ast.Name)]
                    bad += [f"{f.relative_to(ROOT)}: {c.name}.{x}" for x in names if x in own]
        self.assertEqual(bad, [])

    def test_no_name_in_the_list_of_text_tests_is_gone(self):
        names = unittest_clean.text_tests()
        self.assertEqual(sorted(names), sorted(set(names)))
        for n in names:
            module, cls, fn = n.split(".")
            text = (ROOT / "tests" / "unit" / f"{module}.py").read_text()
            self.assertIn(f"def {fn}(", text, n)


if __name__ == "__main__":
    unittest.main()
