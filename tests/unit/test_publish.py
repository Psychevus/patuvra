"""Publishing a release (tools/release/publish.sh, rulesets.py; REL-PROTECTED, TST-07): it refuses without the gate's proof,
without GitHub's rulesets read back, from another commit than the public main, and never moves a tag."""
import hashlib
import http.server
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOLS = all(shutil.which(t) for t in ("git", "ssh-keygen", "sha256sum", "tar"))


def load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ev = load("evidence_p", "tools/release/evidence.py")
rs = load("rulesets", "tools/release/rulesets.py")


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
        import re
        jobs = set()
        for f in ("tests.yml", "codeql.yml"):
            text = (ROOT / ".github" / "workflows" / f).read_text()
            self.assertIn('branches: [main, "candidate/**"]', text)
            names = re.findall(r"^    name: (.+)$", text, re.M)
            matrix = re.search(r"language: \[(.+)\]", text)
            for n in names:
                jobs |= {n.replace("${{ matrix.language }}", x) for x in (matrix[1].split(", ") if matrix else [""])}
        self.assertEqual(jobs, {n for w in rs.wanted() for n in rs.required_checks(w)})


def proved(repo: Path) -> None:
    """The evidence of a gate that passed on the tree in repo: every step, check and machine its own lists ask for."""
    version = ev.tree_version(repo)
    with tempfile.TemporaryDirectory() as d:
        recs = []
        for s in ev.REQUIRED:
            log = "".join(f"PASS {step} - done\n" if s.startswith("acceptance") else f"PASS {step}\n" for step in ev.expected_steps(s, repo))
            (Path(d) / f"{s}.log").write_text(log)
            recs.append(ev.record(s, 0, log))
        ev.keep_logs(version, recs, Path(d), repo)
    tests = json.loads((repo / "tests/realistic/manifest.json").read_text())["tests"]
    real = {run: [{"test": t["name"], "ok": True, "rc": 0, "lines": 99, "checks": t.get("checks", 0), "failed": [], "skipped": []}
                  for t in tests if t["where"] == place] for place, runs in ev.REALISTIC_RUNS.items() for run in runs}
    e = ev.seal(version, recs, repo, realistic=real, guests={g: {k: "x" for k in ev.GUEST_KEYS} for g in ev.GUESTS})
    (repo / ev.EVIDENCE_DIR / f"{version}.json").write_text(json.dumps(e, indent=1) + "\n")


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
        (self.bin / "gh").write_text(f'#!/bin/sh\necho "$@" >> {self.t}/gh.log\n[ "$2" != view ]\n')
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
        if push:
            self.git("push", "-q", "origin", "main")

    def publish(self, *a):
        return subprocess.run(["bash", str(self.repo / "tools/release/publish.sh"), *a], capture_output=True, text=True, env=self.env)

    def tags(self):
        return subprocess.run(["git", "-C", str(self.pub), "tag"], capture_output=True, text=True, check=True).stdout.split()

    def test_a_proved_release_is_signed_and_published_once(self):
        self.commit()
        proved(self.repo)
        self.commit()
        r = self.publish("--check")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual((self.tags(), (self.t / "gh.log").exists()), ([], False), "--check changes nothing")
        r = self.publish("--publish", "--key", str(self.t / "key"))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.tags(), [f"v{self.version}"])
        said = (self.t / "gh.log").read_text().splitlines()[-1]
        self.assertTrue(said.startswith(f"release create v{self.version} --repo Psychevus/patuvra --verify-tag"), said)
        for f in ("tar.gz", "sbom.cdx.json", "evidence.json", "provenance.json"):
            self.assertIn(f"patuvra-{self.version}.{f}", said)
        self.assertIn("SHA256SUMS.sig", said)
        sums = hashlib.sha256((self.t / "out" / "SHA256SUMS").read_bytes()).hexdigest()
        again = self.publish("--publish", "--key", str(self.t / "key"))              # cut off after the push, say
        self.assertEqual(again.returncode, 0, again.stdout + again.stderr)
        self.assertEqual(hashlib.sha256((self.t / "out" / "SHA256SUMS").read_bytes()).hexdigest(), sums)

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
        self.assertFalse((self.t / "gh.log").exists())


if __name__ == "__main__":
    unittest.main()
