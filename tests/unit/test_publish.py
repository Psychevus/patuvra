"""Publishing a release (tools/release/publish.sh, rulesets.py; REL-PROTECTED, TST-07): it refuses without the gate's proof,
without GitHub's rulesets read back, from another commit than the public main, and never moves a tag."""
import hashlib
import http.server
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "unit"))
import evfix  # noqa: E402

TOOLS = all(shutil.which(t) for t in ("git", "ssh-keygen", "sha256sum", "tar"))


def load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ev = load("evidence_p", "tools/release/evidence.py")
rs = load("rulesets", "tools/release/rulesets.py")
upgrades = load("upgrades_p", "tools/release/upgrades.py")


COMMIT = "ab" * 20


class Api:
    """GitHub's answers about rulesets and about a commit's checks, on loopback."""

    def __init__(self, sets: list[dict], runs: list[dict] = ()):
        self.sets, self.runs = sets, list(runs)
        api = self

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                path = self.path.split("?")[0]
                if path == "/repos/Acme/app/rulesets" or path == "/repos/Psychevus/patuvra/rulesets":
                    body = [{"id": i, "name": s["name"], "target": s["target"], "enforcement": s["enforcement"]}
                            for i, s in enumerate(api.sets, 1)]
                elif path == f"/repos/Acme/app/commits/{COMMIT}/check-runs":
                    page = int(self.path.rsplit("page=", 1)[1])
                    body = {"total_count": len(api.runs), "check_runs": api.runs[(page - 1) * 100:page * 100]}
                elif path.rsplit("/", 1)[0].endswith("/rulesets"):
                    body = {"id": 1, **api.sets[int(path.rsplit("/", 1)[1]) - 1]}
                else:
                    self.send_error(404)
                    return
                data = json.dumps(body).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *a):
                pass

        self.s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.s.server_port}"
        self.t = threading.Thread(target=self.s.serve_forever, daemon=True)
        self.t.start()

    def close(self):
        self.s.shutdown()
        self.s.server_close()
        self.t.join(10)


def wanted() -> list[dict]:
    return json.loads(json.dumps(rs.wanted()))


class Rulesets(unittest.TestCase):
    def check(self, sets):
        api = Api(sets)
        self.addCleanup(api.close)
        return rs.check(api.url, "Acme/app", rs.wanted())

    def test_what_the_file_asks_for_passes(self):
        self.assertEqual(self.check(wanted()), ([], []))

    def test_each_way_of_being_less_is_named(self):
        cases = {"enforcement is disabled": lambda s: s[0].update(enforcement="disabled"),
                 "it lacks non_fast_forward": lambda s: s[0]["rules"].pop(1),
                 "it lacks required_status_checks": lambda s: s[0]["rules"].pop(2),
                 "it does not require the check unit tests": lambda s: s[0]["rules"][2]["parameters"]["required_status_checks"].pop(0),
                 "it takes the check unit tests from anyone": lambda s: s[0]["rules"][2]["parameters"]["required_status_checks"][0]
                 .pop("integration_id"),
                 "1 may bypass it": lambda s: s[0].update(bypass_actors=[{"actor_id": 5, "actor_type": "RepositoryRole"}]),
                 "it does not cover ~DEFAULT_BRANCH": lambda s: s[0]["conditions"]["ref_name"].update(include=["refs/heads/dev"]),
                 "it leaves out refs/heads/main": lambda s: s[0]["conditions"]["ref_name"].update(exclude=["refs/heads/main"]),
                 "no ruleset for a tag": lambda s: s.pop(1)}
        for said, change in cases.items():
            with self.subTest(said):
                sets = wanted()
                change(sets)
                bad, _ = self.check(sets)
                self.assertEqual(len(bad), 1, bad)
                self.assertIn(said, bad[0])

    def test_all_branches_covers_the_default_one_and_more_rules_are_fine(self):
        sets = wanted()
        sets[0]["conditions"]["ref_name"]["include"] = ["~ALL"]
        sets[0]["rules"].append({"type": "required_signatures"})
        self.assertEqual(self.check(sets), ([], []))

    def test_the_stricter_profile_names_what_is_not_in_place(self):
        """R-05 of the review of 0.27.0: optional, and what publish.sh asks for stays what it was."""
        strict = json.loads(json.dumps(rs.wanted(profile="strict")))
        self.assertEqual([w["name"] for w in strict], [w["name"] for w in rs.wanted()])
        self.assertEqual(rs.required_checks(strict[0]), rs.required_checks(rs.wanted()[0]))

        def ask(sets):
            api = Api(sets)
            self.addCleanup(api.close)
            return rs.check(api.url, "Acme/app", rs.wanted(profile="strict"))
        self.assertEqual(ask(strict), ([], []))
        (bad,), _ = ask(wanted())
        for said in ("it lacks pull_request, required_linear_history, required_signatures", "strict_required_status_checks_policy is false, and true is asked for"):
            self.assertIn(said, bad)
        rule = next(r for r in strict[0]["rules"] if r["type"] == "pull_request")["parameters"]
        for k, v, said in (("required_approving_review_count", 0, "required_approving_review_count is 0, and 1 is asked for"),
                           ("require_last_push_approval", False, "require_last_push_approval is false, and true is asked for")):
            with self.subTest(k):
                was, rule[k] = rule[k], v
                self.assertIn(said, ask(strict)[0][0])
                rule[k] = was
        rule["required_approving_review_count"] = 2
        self.assertEqual(ask(strict), ([], []), "more than is asked for is fine")
        self.assertEqual(self.check(strict), ([], []), "and it covers what publish.sh asks for")

    def test_one_ruleset_is_printed_as_githubs_api_takes_it(self):
        tool = [sys.executable, "-I", str(ROOT / "tools/release/rulesets.py"), "show"]
        r = subprocess.run([*tool, "main", "--profile", "strict"], capture_output=True, text=True)
        self.assertEqual(json.loads(r.stdout), rs.wanted(profile="strict")[0])
        self.assertLessEqual({"name", "target", "enforcement", "conditions", "rules"}, set(json.loads(r.stdout)))
        self.assertEqual(json.loads(subprocess.run([*tool, "tags"], capture_output=True, text=True).stdout), rs.wanted()[1])
        self.assertEqual(subprocess.run([*tool, "Acme/app"], capture_output=True).returncode, 2)

    def test_who_may_bypass_is_said_to_be_unknown_when_github_does_not_show_it(self):
        sets = wanted()
        for s in sets:
            del s["bypass_actors"]
        bad, unseen = self.check(sets)
        self.assertEqual((bad, len(unseen)), ([], 2))

    def test_an_answer_that_cannot_be_read_is_not_a_yes(self):
        r = subprocess.run([sys.executable, "-I", str(ROOT / "tools/release/rulesets.py"), "check", "Acme/app", "--api",
                            "http://127.0.0.1:9"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 1)
        self.assertIn("could not be read", r.stderr)


class RequiredChecks(unittest.TestCase):
    """Main takes only a commit whose checks passed: a release goes to candidate/VERSION first (docs/governance.md)."""

    def runs(self, **change):
        app = {"id": 15368}
        return [{"name": n, "app": app, "status": "completed", "conclusion": "success", **change.get(n.replace(" ", "_"), {})}
                for w in rs.wanted() for n in rs.required_checks(w)]

    def ask(self, runs):
        api = Api(wanted(), runs)
        self.addCleanup(api.close)
        return rs.passed(api.url, "Acme/app", COMMIT, rs.wanted())

    def test_every_check_passed(self):
        self.assertEqual(self.ask(self.runs(shell_scripts={"conclusion": "skipped"})), [])

    def test_one_that_failed_still_runs_or_never_ran_is_named(self):
        self.assertEqual(self.ask(self.runs(unit_tests={"conclusion": "failure"})), ["unit tests: failure"])
        self.assertEqual(self.ask(self.runs(unit_tests={"conclusion": None, "status": "in_progress"})), ["unit tests: in_progress"])
        self.assertEqual(self.ask([r for r in self.runs() if r["name"] != "unit tests"]), ["unit tests: did not run"])

    def test_another_app_that_reports_the_same_name_does_not_count(self):
        self.assertEqual(self.ask(self.runs(unit_tests={"app": {"id": 7}})), ["unit tests: did not run"])

    def test_a_commit_with_more_checks_than_one_answer_holds(self):
        many = [{"name": f"other {i}", "app": {"id": 1}, "conclusion": "success"} for i in range(150)]
        self.assertEqual(self.ask(many + self.runs()), [])

    def test_the_command(self):
        api = Api(wanted(), self.runs(unit_tests={"conclusion": "failure"}))
        self.addCleanup(api.close)
        tool = [sys.executable, "-I", str(ROOT / "tools/release/rulesets.py"), "passed", "Acme/app"]
        r = subprocess.run([*tool, COMMIT, "--api", api.url], capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stdout), (1, ""))
        self.assertIn("unit tests: failure\nAcme/app: 1 required check(s) did not pass", r.stderr)
        api.runs = self.runs()
        r = subprocess.run([*tool, COMMIT, "--api", api.url], capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stderr), (0, ""))
        self.assertIn("every required check passed", r.stdout)
        self.assertEqual(subprocess.run([*tool, "main", "--api", api.url], capture_output=True).returncode, 2)

    def test_the_names_are_the_workflows_own(self):
        """A name nothing reports would keep main shut for good; a job nobody requires would not hold it."""
        jobs = set()
        for f in ("tests.yml", "codeql.yml"):
            text = (ROOT / ".github" / "workflows" / f).read_text()
            self.assertIn('branches: [main, "candidate/**"]', text)
            names = re.findall(r"^    name: (.+)$", text, re.M)
            matrix = re.search(r"language: \[(.+)\]", text)
            for n in names:
                jobs |= {n.replace("${{ matrix.language }}", x) for x in (matrix[1].split(", ") if matrix else [""])}
        self.assertEqual(jobs, {n for w in rs.wanted() for n in rs.required_checks(w)})


@unittest.skipUnless(TOOLS, "needs ssh-keygen")
class Keys(unittest.TestCase):
    """tools/release/keys.py: a second key is listed, one retired, one removed (R-04 of the review of 0.27.0). The keys here
    are made for the test; the tool itself makes none but the rehearsal's."""
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.t, self.root = Path(t.name), Path(t.name) / "tree"
        self.root.mkdir()
        for f in ("release-signers", "get.sh"):
            shutil.copy2(ROOT / f, self.root / f)
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "somebody@home", "-f", str(self.t / "second")], check=True)
        self.first = self.ask("show")[1].split()[0]
        self.second = subprocess.run(["ssh-keygen", "-l", "-f", str(self.t / "second.pub")], capture_output=True, text=True, check=True).stdout.split()[1]

    def ask(self, *a):
        r = subprocess.run([sys.executable, "-I", str(ROOT / "tools/release/keys.py"), "--root", str(self.root), *map(str, a)], capture_output=True, text=True)
        return r.returncode, r.stdout + r.stderr

    def lines(self):
        keys = [x for x in (self.root / "release-signers").read_text().splitlines() if not x.startswith("#")]
        block = (self.root / "get.sh").read_text().split("<<'KEYS'\n", 1)[1].split("KEYS\n", 1)[0].splitlines()
        self.assertEqual(keys, block, "a new installation trusts what an upgraded one does")
        return keys

    def test_one_key_is_said_to_be_one(self):
        rc, out = self.ask("show")
        self.assertEqual(rc, 0)
        self.assertIn("one key: when it is lost, no installation can take another release", out)

    def test_a_second_key_and_then_the_end_of_the_first(self):
        signers = (self.root / "release-signers").read_text()
        self.assertEqual(self.ask("add", self.t / "second.pub")[0], 0)
        self.assertEqual(len(self.lines()), 2)
        self.assertTrue((self.root / "release-signers").read_text().startswith(signers), "comments and the first key as they were")
        self.assertNotIn("somebody@home", (self.root / "release-signers").read_text() + (self.root / "get.sh").read_text())
        self.assertNotIn("one key", self.ask("show")[1])
        self.assertIn("is listed already", self.ask("add", self.t / "second.pub")[1])
        self.assertEqual(self.ask("retire", self.first, "20300101")[0], 0)
        self.assertRegex(self.lines()[0], r'^patuvra-release valid-before="20300101" ssh-ed25519 \S+$')
        self.assertEqual(self.ask("retire", self.first, "20290101")[0], 0)
        self.assertEqual(self.lines()[0].count("valid-before"), 1)
        self.assertIn("is no day", self.ask("retire", self.first, "20291301")[1])
        self.assertEqual(self.ask("remove", self.first)[0], 0)
        self.assertEqual([x.split()[-1] for x in self.lines()], [(self.t / "second.pub").read_text().split()[1]])
        self.assertEqual(oct((self.root / "get.sh").stat().st_mode), oct((ROOT / "get.sh").stat().st_mode))

    def test_the_only_key_is_not_taken_away(self):
        before = (self.root / "release-signers").read_text()
        for a in (("remove", self.first), ("retire", self.first, "20300101")):
            self.assertIn("is the only key that can sign a release", self.ask(*a)[1])
        self.ask("add", self.t / "second.pub")
        self.ask("retire", self.first, "20200101")
        self.assertIn("is the only key", self.ask("remove", self.second)[1])
        self.assertIn("is not listed", self.ask("remove", "SHA256:none")[1])
        self.assertNotEqual((self.root / "release-signers").read_text(), before)

    def test_a_private_key_or_anything_else_is_refused_and_not_shown(self):
        before = (self.root / "release-signers").read_text()
        body = (self.t / "second").read_text()
        rc, out = self.ask("add", self.t / "second")
        self.assertEqual((rc, "PRIVATE key" in out, any(x in out for x in body.splitlines()[1:-1])), (1, True, False))
        for text in ("", "ssh-rsa AAAA", "ssh-ed25519 !!!", (self.t / "second.pub").read_text() * 2, "sk-ssh-ed25519@openssh.com " + (self.t / "second.pub").read_text().split()[1]):
            (self.t / "x.pub").write_text(text)
            self.assertEqual(self.ask("add", self.t / "x.pub")[0], 1, text)
        self.assertEqual((self.root / "release-signers").read_text(), before)
        (self.root / "get.sh").write_text((self.root / "get.sh").read_text().replace("AAAAC3", "AAAAC4"))
        self.assertIn("get.sh has another list", self.ask("show")[1])
        self.assertIn("settle that by hand first", self.ask("add", self.t / "second.pub")[1])

    def test_the_rehearsal_goes_through_on_this_machine(self):
        rc, out = self.ask("rehearse") if (self.root / "tools").exists() else (lambda r: (r.returncode, r.stdout + r.stderr))(
            subprocess.run([sys.executable, "-I", str(ROOT / "tools/release/keys.py"), "rehearse"], capture_output=True, text=True))
        self.assertEqual(rc, 0, out)
        self.assertEqual((out.count("ok    "), out.count("FAIL")), (7, 0))


class Assets(unittest.TestCase):
    """tools/release/assets.py: the files of a release, all of them and nothing else (R-02 and R-03)."""
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.made, self.have = Path(t.name) / "made", Path(t.name) / "have"
        self.made.mkdir()
        data = {"app-1.0.0.tar.gz": b"tar", "app-1.0.0.sbom.cdx.json": b"{}"}
        for n, b in data.items():
            (self.made / n).write_bytes(b)
        (self.made / "SHA256SUMS").write_text("".join(f"{hashlib.sha256(b).hexdigest()}  {n}\n" for n, b in sorted(data.items())))
        shutil.copytree(self.made, self.have)
        (self.have / "SHA256SUMS.sig").write_text("sig")

    def ask(self, *a):
        r = subprocess.run([sys.executable, "-I", str(ROOT / "tools/release/assets.py"), *map(str, a or ("compare", self.made, self.have))],
                           capture_output=True, text=True)
        return r.returncode, r.stdout + r.stderr

    def test_the_same_files(self):
        self.assertEqual(self.ask(), (0, "the same 4 files the tag makes\n"))
        self.assertEqual(self.ask("list", self.made), (0, "app-1.0.0.sbom.cdx.json\napp-1.0.0.tar.gz\nSHA256SUMS\nSHA256SUMS.sig\n"))

    def test_each_file_that_is_missing_other_or_too_much_is_named(self):
        for change, rc, said in ((lambda d: (d / "app-1.0.0.tar.gz").unlink(), 3, "missing:   app-1.0.0.tar.gz"),
                                 (lambda d: (d / "SHA256SUMS.sig").unlink(), 3, "missing:   SHA256SUMS.sig"),
                                 (lambda d: (d / "SHA256SUMS").write_text("x"), 1, "different: SHA256SUMS is "),
                                 (lambda d: (d / "SHA256SUMS.sig").write_text(""), 1, "different: SHA256SUMS.sig is empty"),
                                 (lambda d: (d / "app-1.0.0.tar.gz").write_bytes(b"tar "), 1, "different: app-1.0.0.tar.gz is "),
                                 (lambda d: ((d / "app-1.0.0.tar.gz").unlink(), (d / "app-1.0.0.tar.gz").mkdir()), 1, "is not a file"),
                                 (lambda d: (d / "app-1.0.0.deb").write_bytes(b"x"), 1, "extra:     app-1.0.0.deb is no file of this release")):
            with self.subTest(said):
                shutil.rmtree(self.have)
                shutil.copytree(self.made, self.have)
                (self.have / "SHA256SUMS.sig").write_text("sig")
                change(self.have)
                got = self.ask()
                self.assertEqual(got[0], rc, got)
                self.assertIn(said, got[1])
                self.assertEqual(len(got[1].splitlines()), 1)
        shutil.rmtree(self.have)
        self.assertEqual((self.ask()[0], len(self.ask()[1].splitlines())), (3, 4), "nothing is there yet")

    def test_what_was_made_has_to_be_whole_itself(self):
        for change, said in ((lambda: (self.made / "app-1.0.0.tar.gz").write_bytes(b"other"), "make the release files again"),
                             (lambda: (self.made / "SHA256SUMS").write_text("ab  ../../etc/passwd\n"), "names no file of a release"),
                             (lambda: (self.made / "SHA256SUMS").write_text(""), "names no file"),
                             (lambda: (self.made / "SHA256SUMS").unlink(), "No such file")):
            with self.subTest(said):
                change()
                rc, out = self.ask()
                self.assertEqual(rc, 1)
                self.assertIn(said, out)


class Notes(unittest.TestCase):
    """tools/release/notes.py (U-01)."""
    LOG = """# Changelog

## Unreleased

## 1.2.0

New. What 1.1.0 changed is below. It reads `docs/jobs.md` and docs/jobs.md, "How a job runs"; not `x docs/jobs.md y`, [this](docs/jobs.md) or src/docs/jobs.md.

```
cat docs/jobs.md
```

### Before you upgrade

- **From 1.0.0 or older:** "Before you upgrade" of 1.1.0 below.

## 1.1.0 (2026-01-02)

Old words. See docs/.

### New

* LONG

### Before you upgrade

- Do this.

## 1.0.0

First.
"""

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root = Path(t.name)
        for d in ("docs", "pctl", "release/evidence"):
            (self.root / d).mkdir(parents=True)
        (self.root / "docs/jobs.md").write_text("a")
        (self.root / "pctl/product.py").write_text('PRODUCT = {"repository": "https://example.test/o/r"}\n')
        self.write(self.LOG)

    def write(self, text):
        (self.root / "CHANGELOG.md").write_text(text)

    def ask(self, *a):
        r = subprocess.run([sys.executable, "-I", str(ROOT / "tools/release/notes.py"), str(self.root), *a], capture_output=True, text=True)
        return r.returncode, r.stdout, r.stderr

    def test_FIX_everything_since_the_last_release_people_could_have(self):
        rc, out, err = self.ask("--version", "1.2.0", "--since", "1.0.0")
        self.assertEqual(rc, 0, err)
        self.assertTrue(out.startswith("New. What 1.1.0"), out)
        self.assertIn("\n## 1.1.0\n\nOld words.", out)
        self.assertNotIn("First.", out)
        rc, out, err = self.ask("--version", "1.2.0", "--since", "1.1.0")
        self.assertEqual((rc, out), (1, ""), "two sentences send the reader to 1.1.0 below")
        self.assertEqual(err.count("1.1.0 is not in these notes"), 2, err)

    def test_the_release_before_is_the_newest_with_evidence_or_has_to_be_said(self):
        rc, _, err = self.ask("--version", "1.2.0")
        self.assertEqual(rc, 1)
        self.assertIn("which release came before 1.2.0 is not known", err)
        for v in ("0.9.0", "1.0.0", "1.2.0"):
            (self.root / f"release/evidence/{v}.json").write_text("{}")
        self.assertEqual(self.ask("--version", "1.2.0")[1], self.ask("--version", "1.2.0", "--since", "1.0.0")[1])

    def test_FIX_a_path_of_the_repository_is_a_link_at_the_tag(self):
        out = self.ask("--version", "1.2.0", "--since", "1.0.0")[1]
        self.assertIn('It reads [`docs/jobs.md`](https://example.test/o/r/blob/v1.2.0/docs/jobs.md) and '
                      '[docs/jobs.md](https://example.test/o/r/blob/v1.2.0/docs/jobs.md), "How a job runs";', out)
        self.assertIn("```\ncat docs/jobs.md\n```", out)
        self.assertIn("[this](docs/jobs.md) or src/docs/jobs.md", out)
        self.assertIn("not `x docs/jobs.md y`, ", out)
        self.write(self.LOG.replace("Old words.", "Old words, docs/" + "gone.md."))
        self.assertIn("gone.md is no document of this release", self.ask("--version", "1.2.0", "--since", "1.0.0")[2])

    def test_FIX_a_command_stays_one_that_can_be_copied(self):
        """R15-122: the notes of 0.28.0 had the command that closes its critical hole with a link in the middle of it."""
        self.write(self.LOG.replace("Old words.", "Do `install docs/jobs.md\n  /srv docs/jobs.md`, see `docs/jobs.md`.\n\nOne ` alone.\n\ndocs/jobs.md, `a\n    b`\ndocs/jobs.md"))
        out = self.ask("--version", "1.2.0", "--since", "1.0.0")[1]
        at = "(https://example.test/o/r/blob/v1.2.0/docs/jobs.md)"
        self.assertIn(f"Do `install docs/jobs.md\n  /srv docs/jobs.md`, see [`docs/jobs.md`]{at}.", out)
        self.assertIn(f"One ` alone.\n\n[docs/jobs.md]{at}, `a\n    b`\n[docs/jobs.md]{at}", out)

    def test_more_than_github_takes_is_shortened_from_the_oldest(self):
        self.write(self.LOG.replace("LONG", "word " * 30_000))
        rc, out, err = self.ask("--version", "1.2.0", "--since", "1.0.0")
        self.assertEqual(rc, 0, err)
        self.assertLess(len(out), 3000)
        self.assertIn("## 1.1.0\n\nOld words.", out)
        self.assertIn("### Before you upgrade\n\n- Do this.", out)
        self.assertIn("Everything else it changed: [CHANGELOG.md](https://example.test/o/r/blob/v1.2.0/CHANGELOG.md)", out)

    def test_this_trees_changelog(self):
        """What a release of this tree would say, and what comes next."""
        notes = load("notes_here", "tools/release/notes.py")
        v = ev.tree_version(ROOT)
        since = notes.last_released(ROOT, v)
        said = notes.build(ROOT, v, since, f"v{v}", "https://example.test/o/r")
        self.assertEqual(said[2], [])
        self.assertEqual([c for c in re.findall(r"`[^`]*`", re.sub(r"(?ms)^\s*```.*?^\s*```", "", said[0])) if "](http" in c], [], "a link inside of a command")
        text = (ROOT / "CHANGELOG.md").read_text()
        coming = text.partition("## Unreleased\n")[2].split("\n## ", 1)[0]               # the commit that is released has no such part
        self.assertEqual(notes.problems(coming, [], ROOT, set(notes.sections(text))), [])


def proved(repo: Path) -> None:
    """The evidence of a gate that passed on the tree in repo: every step, check and machine its own lists ask for."""
    version = ev.tree_version(repo)
    with tempfile.TemporaryDirectory() as d:
        recs, ways = [], json.loads((repo / "release/upgrades.json").read_text())
        frm = next(v for v, way in ways["from"].items() if way["how"] == "gate")
        for s in ev.REQUIRED:
            log = "".join(f"PASS {step} - done\n" if s.startswith("acceptance") else f"PASS {step}\n" for step in ev.expected_steps(s, repo))
            log = log.replace("previous release and this one ,", f"previous release ({frm}) and this one ({ways['to']}),")
            (Path(d) / f"{s}.log").write_text(log)
            recs.append(ev.record(s, 0, log))
        ev.keep_logs(version, recs, Path(d), repo)
    tests = json.loads((repo / "tests/realistic/manifest.json").read_text())["tests"]
    real = {run: [{"test": t["name"], "ok": True, "rc": 0, "lines": 99, "checks": t.get("checks", 0), "failed": [], "skipped": []}
                  for t in tests if t["where"] == place] for place, runs in ev.REALISTIC_RUNS.items() for run in runs}
    for v, way in ways["from"].items():
        for name, where in (("", way.get("evidence")), *way.get("also", {}).items()):            # each older way that the page calls tried
            if where:
                (repo / where).parent.mkdir(parents=True, exist_ok=True)
                (repo / where).write_text(json.dumps({
                    "suite": "upgrade", "from": v, "to": ways["to"], "digest": ev.digest(repo), "ok": True, **ways["systems"][name],
                    "total": len(upgrades.STEPS), "passed": len(upgrades.STEPS), "steps": [{"id": i, "name": n, "ok": True} for i, n in upgrades.STEPS.items()]}))
    e = ev.seal(version, recs, repo, evfix.measurements(), real, evfix.guests())
    (repo / ev.EVIDENCE_DIR / f"{version}.json").write_text(json.dumps(e, indent=1) + "\n")


GH = '''#!{python} -I
"""GitHub's releases in a directory, for the few commands of gh that publish.sh gives. A file `cut` beside them: the next
command that sends files stops after that many, as a line that breaks would leave it."""
import json, shutil, sys
from pathlib import Path
home, a = Path({home!r}), sys.argv[1:]
with open(home / "log", "a") as f:
    f.write(" ".join(a) + "\\n")
what, tag, rest = a[1], a[2], a[3:]
rel, state = home / "releases" / tag, home / "releases" / (tag + ".json")
opt = lambda n: rest[rest.index(n) + 1]
if (home / "down").exists():
    sys.exit("error connecting to api.github.com")
def send(files):
    left = int((home / "cut").read_text()) if (home / "cut").exists() else len(files)
    (home / "cut").unlink(missing_ok=True)
    for f in files[:left]:
        if (rel / Path(f).name).exists():
            sys.exit("asset under the same name already exists: " + Path(f).name)
        shutil.copy(f, rel)
    if left < len(files):
        sys.exit("write: broken pipe")
if what != "create" and not state.exists():
    sys.exit("release not found")
if what == "view":
    print("\\n".join([json.dumps(json.loads(state.read_text())["draft"]), *sorted(p.name for p in rel.iterdir())]))
elif what == "download":
    for p in rel.iterdir():
        shutil.copy(p, opt("--dir"))
elif what == "create":
    rel.mkdir(parents=True)
    notes = Path(opt("--notes-file")).read_text()
    state.write_text(json.dumps({{"draft": True, "title": opt("--title"), "notes": notes}}))
    send(rest[rest.index("--notes-file") + 2:])
    state.write_text(json.dumps({{"draft": False, "title": opt("--title"), "notes": notes}}))
elif what == "upload":
    send(rest[2:])
elif what == "edit":
    state.write_text(json.dumps({{**json.loads(state.read_text()), "draft": "--draft=false" not in rest}}))
else:
    sys.exit("unknown command " + what)
'''


@unittest.skipUnless(TOOLS, "needs git, ssh-keygen, sha256sum and tar")
class Publish(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.t = Path(t.name)
        self.repo, self.pub = self.t / "repo", self.t / "public.git"
        self.repo.mkdir()
        for rel in ev.files(ROOT):
            (self.repo / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / rel, self.repo / rel, follow_symlinks=False)
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "k", "-f", str(self.t / "key")], check=True)
        key = " ".join((self.t / "key.pub").read_text().split()[:2])
        (self.repo / "release-signers").write_text(f"patuvra-release {key}\n")
        get = self.repo / "get.sh"
        head, rest = get.read_text().split("<<'KEYS'\n", 1)
        get.write_text(head + f"<<'KEYS'\npatuvra-release {key}\nKEYS\n" + rest.split("\nKEYS\n", 1)[1])
        self.bin = self.t / "bin"
        self.bin.mkdir()
        self.gh = self.t / "gh"
        self.gh.mkdir()
        (self.bin / "gh").write_text(GH.format(python=sys.executable, home=str(self.gh)))
        (self.bin / "gh").chmod(0o755)
        self.api = Api(wanted())
        self.addCleanup(self.api.close)
        self.env = {**{k: v for k, v in os.environ.items() if not k.startswith("GIT_")}, "GIT_CONFIG_GLOBAL": os.devnull,
                    "GIT_CONFIG_NOSYSTEM": "1", "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
                    "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid", "PAAS_PUBLISH_TEST": "1",
                    "PAAS_PUBLISH_API": self.api.url, "PAAS_PUBLISH_OUT": str(self.t / "out"),
                    "PATH": f"{self.bin}:{os.environ['PATH']}"}
        self.git("init", "-q", "-b", "main")
        self.git("init", "-q", "--bare", "-b", "main", str(self.pub))
        self.git("remote", "add", "origin", str(self.pub))
        self.version = ev.tree_version(self.repo)

    def git(self, *a):
        return subprocess.run(["git", "-C", str(self.repo), *a], check=True, capture_output=True, text=True, env=self.env).stdout.strip()

    def commit(self, push=True):
        self.git("add", "-A")
        self.git("commit", "-qm", "r")
        if not self.git("tag", "-l", "v0.25.0"):
            self.git("tag", "v0.25.0")
            self.git("push", "-q", "origin", "v0.25.0")                              # the last release people could have
        if push:
            self.git("push", "-q", "origin", "main")

    def publish(self, *a):
        return subprocess.run(["bash", str(self.repo / "tools/release/publish.sh"), *a], capture_output=True, text=True, env=self.env)

    def tags(self):
        got = subprocess.run(["git", "-C", str(self.pub), "tag"], capture_output=True, text=True, check=True).stdout.split()
        return [t for t in got if t != "v0.25.0"]

    def test_a_proved_release_is_signed_and_published_once(self):
        others = self.repo / "release/competitors.json"
        others.write_text(json.dumps(json.loads(others.read_text()) | {"read": "2020-01-01"}))
        self.commit()
        proved(self.repo)
        self.commit()
        r = self.publish("--check")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("\nnote  the comparison was read on 2020-01-01", r.stdout, "an old page about others is said, and holds no fix back")
        self.assertEqual((self.tags(), (self.gh / "log").exists()), ([], False), "--check changes nothing")
        r = self.go()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.tags(), [f"v{self.version}"])
        said = next(x for x in (self.gh / "log").read_text().splitlines() if x.startswith("release create"))
        self.assertTrue(said.startswith(f"release create v{self.version} --repo Psychevus/patuvra --verify-tag"), said)
        self.assertEqual(self.there(), self.names())
        self.assertEqual((self.state()["draft"], self.state()["title"]), (False, f"Patuvra {self.version}"))
        self.assertIn(f"(https://github.com/Psychevus/patuvra/blob/v{self.version}/docs/", self.state()["notes"])
        self.assertIn("\n## 0.26.0\n", self.state()["notes"], "never released by itself: it comes with this one (U-01)")
        sums = hashlib.sha256((self.t / "out" / "SHA256SUMS").read_bytes()).hexdigest()
        again = self.go()                                                           # cut off after the push, say
        self.assertEqual(again.returncode, 0, again.stdout + again.stderr)
        self.assertEqual(hashlib.sha256((self.t / "out" / "SHA256SUMS").read_bytes()).hexdigest(), sums)
        self.assertEqual(sum(" create " in x or " upload " in x for x in (self.gh / "log").read_text().splitlines()), 1)

    def go(self):
        return self.publish("--publish", "--key", str(self.t / "key"))

    def names(self):
        return sorted([*(f"patuvra-{self.version}.{f}" for f in ("tar.gz", "sbom.cdx.json", "evidence.json", "provenance.json", "intoto.jsonl")),
                       "SHA256SUMS", "SHA256SUMS.sig"])

    def there(self):
        return sorted(p.name for p in (self.gh / "releases" / f"v{self.version}").iterdir())

    def state(self):
        return json.loads((self.gh / "releases" / f"v{self.version}.json").read_text())

    def test_FIX_what_is_there_already_is_compared_and_not_believed(self):
        """R-03 of the review of 0.27.0: "the release exists on GitHub already", exit 0, with two of its six files there; and
        R-01 and N-08, on the same signed release."""
        self.commit()
        proved(self.repo)
        self.commit()
        self.env["GIT_COMMITTER_EMAIL"] = "private@example.invalid"                 # this machine's own identity
        (self.gh / "cut").write_text("2")
        r = self.go()
        self.assertEqual((r.returncode != 0, len(self.there()), self.state()["draft"]), (True, 2, True), r.stdout + r.stderr)
        who = self.git("for-each-ref", "--format=%(taggername) %(taggeremail)", f"refs/tags/v{self.version}")
        self.assertEqual(who, "t <t@example.invalid>", "the tag names the commit's author, as main does already")
        r = self.go()
        self.assertEqual((r.returncode, self.there(), self.state()["draft"]), (0, self.names(), False), r.stdout + r.stderr)
        self.assertIn("is not whole", r.stdout)

        rel, out, sbom = self.gh / "releases" / f"v{self.version}", self.t / "out", f"patuvra-{self.version}.sbom.cdx.json"
        made = {n: (out / n).read_bytes() for n in self.names()}
        for place, where, name, said in ((rel, "on GitHub", sbom, f"different: {sbom}"), (out, str(out), f"patuvra-{self.version}.zip", "extra:     patuvra")):
            with self.subTest(place=where):
                (place / name).write_bytes(b"{}")
                r = self.go()
                self.assertEqual(r.returncode, 1, r.stdout)
                self.assertIn(said, r.stderr)
                self.assertIn(where, r.stderr)
                self.assertEqual((place / name).read_bytes(), b"{}", "nothing of what is there is touched")
                (place / name).unlink() if name not in made else (place / name).write_bytes(made[name])
        (out / "SHA256SUMS").unlink()                                               # cut off before the list was written
        (out / sbom).unlink()
        (rel / "SHA256SUMS.sig").unlink()
        r = self.go()
        self.assertEqual((r.returncode, self.there()), (0, self.names()), r.stdout + r.stderr)
        self.assertEqual({n: (out / n).read_bytes() for n in self.names()}, made)
        (rel / "SHA256SUMS.sig").write_text("-----BEGIN SSH SIGNATURE-----\nnone\n-----END SSH SIGNATURE-----\n")
        self.assertIn("is not signed by a key in release-signers", self.go().stderr)
        (rel / "SHA256SUMS.sig").write_bytes(made["SHA256SUMS.sig"])
        (self.gh / "down").touch()                                                  # no answer is not "there is none"
        r = self.go()
        self.assertEqual(r.returncode, 1)
        self.assertIn("did not say whether the release", r.stderr)
        (self.gh / "down").unlink()

        bill, prov = json.loads(made[sbom]), json.loads(made[f"patuvra-{self.version}.provenance.json"])
        self.assertEqual(bill["metadata"]["component"]["hashes"][0]["content"],
                         prov["predicate"]["buildDefinition"]["internalParameters"]["source_tree_digest"])
        self.workflow(rel, sbom, made)
        self.git("tag", "-d", f"v{self.version}")                                    # another machine: the pushed tag is taken, none is made
        r = self.go()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.git("rev-parse", f"refs/tags/v{self.version}"),
                         subprocess.run(["git", "-C", str(self.pub), "rev-parse", f"refs/tags/v{self.version}"], capture_output=True, text=True).stdout.strip())

    def workflow(self, rel, sbom, made):
        """R-02: the steps of .github/workflows/release.yml's job `assets`, as GitHub would run them, on this release."""
        job = (ROOT / ".github/workflows/release.yml").read_text().split("\n  assets:\n", 1)[1].split("\n  proof:\n", 1)[0]
        steps = [textwrap.dedent(x) for x in re.findall(r"^        run: \|\n((?:          .*\n?)+)", job, re.M)]
        self.assertEqual(len(steps), 2)
        for change, ok, said in ((lambda: None, True, "the same 7 files"), (lambda: (rel / sbom).unlink(), False, f"missing:   {sbom}"),
                                 (lambda: (rel / sbom).write_bytes(b"{}"), False, f"different: {sbom}"), (lambda: (rel / "more").write_bytes(b""), False, "extra:     more")):
            with self.subTest(said), tempfile.TemporaryDirectory() as t:
                change()
                if said.startswith("the same"):
                    self.runner = tempfile.mkdtemp(dir=self.t)                      # made once: the files are the same each time
                    todo = steps
                else:
                    shutil.rmtree(Path(self.runner) / "published")
                    todo = steps[1:]
                env = {**self.env, "TAG": f"v{self.version}", "RUNNER_TEMP": self.runner, "GITHUB_REPOSITORY": "Psychevus/patuvra"}
                r = subprocess.run(["bash", "-eo", "pipefail", "-c", "\n".join(todo)], cwd=self.repo, env=env, capture_output=True, text=True)
                self.assertEqual(r.returncode == 0, ok, r.stdout + r.stderr)
                self.assertIn(said, r.stdout)
                (rel / "more").unlink(missing_ok=True)
                (rel / sbom).write_bytes(made[sbom])

    def test_it_refuses_and_changes_nothing(self):
        self.commit()
        r = self.publish("--publish", "--key", str(self.t / "key"))
        self.assertIn("the release gate has not proved this tree", r.stderr)
        proved(self.repo)
        self.commit(push=False)
        self.assertIn("origin's main is", self.publish("--check").stderr)
        self.git("push", "-q", "origin", "main")
        self.api.sets = self.api.sets[:1]
        r = self.publish("--publish", "--key", str(self.t / "key"))
        self.assertIn("GitHub does not enforce the rulesets", r.stderr)
        self.api.sets = wanted()
        (self.repo / "README.md").write_text("changed\n")
        self.assertIn("uncommitted changes", self.publish("--check").stderr)
        self.git("checkout", "-q", "README.md")
        self.git("tag", "-am", "x", f"v{self.version}", "HEAD~1")
        self.git("push", "-q", "origin", f"v{self.version}")
        self.assertIn("a release tag is never moved", self.publish("--check").stderr)
        self.assertFalse((self.gh / "log").exists())


if __name__ == "__main__":
    unittest.main()
