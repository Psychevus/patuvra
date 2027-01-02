"""From the state repository to one reconcile pass (pctl/desired.py), with real git and real files: the address that is
fetched (OPX-6), a checkout that is cut off half way (TST-05), a commit that is refused (OPX-9), what makes the job fail
(OPX-18) and requests for approval that Git no longer asks for (OPX-17)."""
import contextlib
import io
import json
import os
import re
import resource
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))

import desired  # noqa: E402
import gittrust  # noqa: E402
import asroot  # noqa: E402
import pctl  # noqa: E402
import standalone  # noqa: E402

MANIFEST = """name = "shop"
route_service = "web"
port = 8080
health_path = "/"
[env.production]
hosts = ["shop.example.com"]
"""
BIG = 4 << 20


class Repo(unittest.TestCase):
    def setUp(self):
        self.t = Path(tempfile.mkdtemp(prefix="desired-"))
        self.addCleanup(shutil.rmtree, self.t, True)
        self.env = {**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1",
                    "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com", "GIT_COMMITTER_NAME": "t",
                    "GIT_COMMITTER_EMAIL": "t@example.com"}
        self.first = self.upstream("first")
        self.conf()
        self.events: list[tuple] = []
        quiet = mock.patch.object(pctl, "log")
        quiet.start()
        self.addCleanup(quiet.stop)

    def conf(self, **kw):
        p = {"repo_url": str(self.t / "first"), "repo_branch": "main", "state_dir": str(self.t / "state"), "run_dir": str(self.t / "run"),
             "git_dir": str(self.t / "git"), "build_dir": str(self.t / "build"), "require_signed_commits": False, **kw}
        (self.t / "platform.toml").write_text("[platform]\n" + "".join(f"{k} = {json.dumps(v)}\n" for k, v in p.items()))
        self.ctx = pctl.Ctx(self.t / "platform.toml")
        self.ctx.state.mkdir(exist_ok=True)
        self.ctx.event = lambda kind, **k: self.events.append((kind, k))

    def g(self, where: Path, *a) -> str:
        return subprocess.run(["git", "-C", str(where), *a], check=True, env=self.env, capture_output=True, text=True).stdout.strip()

    def upstream(self, name: str) -> Path:
        d = self.t / name
        subprocess.run(["git", "init", "-q", "-b", "main", str(d)], check=True, env=self.env)
        self.push(d, {"apps/shop/paas.toml": MANIFEST, "apps/shop/compose.yaml": "services: {}\n"})
        return d

    def push(self, d: Path, files: dict, *how) -> str:
        for name, body in files.items():
            (d / name).parent.mkdir(parents=True, exist_ok=True)
            (d / name).write_text(body)
        self.g(d, "add", "-A")
        self.g(d, "commit", "-q", "--allow-empty", "-m", "x", *how)
        return self.g(d, "rev-parse", "HEAD")

    def said(self, kind):
        return [k for n, k in self.events if n == kind]

    @contextlib.contextmanager
    def no_room(self, at: int = 1 << 20):
        """A file that grows past `at` bytes is cut there and git with it, as on a disk that fills up."""
        soft, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
        resource.setrlimit(resource.RLIMIT_FSIZE, (at, hard))
        try:
            yield
        finally:
            resource.setrlimit(resource.RLIMIT_FSIZE, (soft, hard))


class Address(Repo):
    def test_a_new_repo_url_is_followed_from_the_next_pass(self):
        desired.sync_repo(pctl, self.ctx)
        second = self.t / "second"
        subprocess.run(["git", "clone", "-q", str(self.first), str(second)], check=True, env=self.env)
        new = self.push(second, {"apps/shop/compose.yaml": "services: {web: {}}\n"})
        self.conf(repo_url=str(second))
        self.assertEqual(desired.sync_repo(pctl, self.ctx), new)
        self.assertEqual((self.ctx.repo / "apps/shop/compose.yaml").read_text(), "services: {web: {}}\n")
        self.assertEqual([e["now"] for e in self.said("repo.moved")], [str(second)])
        desired.sync_repo(pctl, self.ctx)
        self.assertEqual(len(self.said("repo.moved")), 1)

    def test_a_repository_without_this_servers_history_is_refused(self):
        was = desired.sync_repo(pctl, self.ctx)
        subprocess.run(["git", "init", "-q", "-b", "main", str(self.t / "other")], check=True, env=self.env)
        self.push(self.t / "other", {"apps/shop/paas.toml": MANIFEST, "README": "not the same\n"})
        self.conf(repo_url=str(self.t / "other"))
        with self.assertRaisesRegex(pctl.PctlError, "does not descend"):
            desired.sync_repo(pctl, self.ctx)
        self.assertEqual(self.g(self.ctx.repo, "rev-parse", "HEAD"), was)
        self.assertIn("push this server's history", json.dumps(desired.findings(pctl, self.ctx)))

    def test_a_server_that_takes_anothers_place_follows_its_repository(self):
        """Its own first setup had made a repository at the same address, and applied it: no commit of the other one
        descends from that."""
        own = desired.sync_repo(pctl, self.ctx)
        self.first.rename(self.t / "set up here")
        subprocess.run(["git", "init", "-q", "-b", "main", str(self.first)], check=True, env=self.env)
        self.push(self.first, {"apps/shop/paas.toml": MANIFEST, "apps/shop/compose.yaml": "services: {web: {}}\n"})
        theirs = self.push(self.first, {"README": "the other server's\n"})
        (self.ctx.state / "last_commit").write_text(theirs + "\n")
        with self.assertRaisesRegex(pctl.PctlError, "does not descend"):
            desired.sync_repo(pctl, self.ctx)
        said = self.t / "said"
        for was in (theirs + "\n", None, "not a commit"):
            with self.subTest(was=was):
                said.unlink(missing_ok=True)
                if was:
                    said.write_text(was)
                pctl.applied_floor(self.ctx).write_text(own + "\n")
                (self.ctx.state / "last_commit").write_text(theirs + "\n")
                gittrust.take_history(pctl, self.ctx, said)
                self.assertFalse(self.ctx.repo.exists() or (self.ctx.git_home / desired.REFUSED).exists())
                self.assertEqual(desired.sync_repo(pctl, self.ctx), theirs)
                self.assertEqual((self.ctx.repo / "README").read_text(), "the other server's\n")
        before = self.g(self.first, "rev-parse", "HEAD~1")
        self.g(self.first, "reset", "-q", "--hard", before)
        said.write_text(theirs)
        gittrust.take_history(pctl, self.ctx, said)
        with self.assertRaisesRegex(pctl.PctlError, "does not descend"):
            desired.sync_repo(pctl, self.ctx)                    # what the other server had applied counts here too

    def test_a_password_in_the_address_is_not_told(self):
        desired.sync_repo(pctl, self.ctx)
        with contextlib.suppress(pctl.PctlError):
            self.conf(repo_url="https://me:secret@git.invalid/state.git")
            with mock.patch.object(pctl, "git", side_effect=[mock.Mock(stdout="a" * 40), mock.Mock(stdout="https://old:hidden@git.invalid/a.git\n"),
                                                             mock.Mock(), mock.Mock(stdout=""), pctl.PctlError("no route")]):
                desired.sync_repo(pctl, self.ctx)
        self.assertEqual(len(self.said("repo.moved")), 1)
        self.assertNotIn("secret", json.dumps(self.events))
        self.assertNotIn("hidden", json.dumps(self.events))


class NotSetUpYet(Repo):
    """A server that was installed and nothing more: platform.toml still has the shipped file's example. `pctl reconcile` asked GitHub for a
    repository of somebody called OWNER and ended with ssh's words."""
    def setUp(self):
        super().setUp()
        with (ROOT / "host/files/platform.production.toml").open("rb") as f:
            self.shipped = tomllib.load(f)["platform"]["repo_url"]
        self.conf(repo_url=self.shipped)
        self.asked = []
        m = mock.patch.object(pctl, "git", lambda ctx, *a, **kw: self.asked.append(a))
        m.start()
        self.addCleanup(m.stop)

    def test_the_example_is_no_address(self):
        self.assertIn("OWNER", self.shipped)
        self.assertEqual(self.ctx.p["repo_url"], "")
        self.conf(repo_url="git@git.example.com:team/platform-state.git")
        self.assertEqual(self.ctx.p["repo_url"], "git@git.example.com:team/platform-state.git")

    def test_a_pass_says_so_and_asks_nobody(self):
        desired.look(pctl, self.ctx)
        with mock.patch.object(pctl, "containers", lambda *a, **k: []):          # not the Docker of whoever runs the tests
            got = desired.reconcile(pctl, self.ctx)
        self.assertEqual(got["skipped"], "no state repository yet (platform.repo_url is not set)")
        self.assertEqual((self.asked, got["failed"]), ([], []))
        self.assertEqual(json.loads((self.ctx.state / "last_reconcile.json").read_text())["skipped"], got["skipped"])

    def test_and_so_does_what_a_person_asks(self):
        self.assertEqual(desired.plan(pctl, self.ctx, None, None)["note"], "there is no state repository yet (pctl guide)")
        self.assertIn("there is no state repository yet (pctl guide)", str(desired.absent(pctl, self.ctx, "no app 'shop'")))
        with self.assertRaises(pctl.PctlError) as e:
            desired.sync_repo(pctl, self.ctx)
        self.assertEqual((str(e.exception), e.exception.hint), ("no state repository yet (platform.repo_url is not set)", "pctl guide"))
        self.assertEqual(self.asked, [])


@asroot.asks
class ByHand(Repo):
    """`pctl deploy` a moment after a push deployed the release before it and said it had done what Git asks for."""
    MORE = MANIFEST.replace("8080", "9090")
    on, image = True, "127.0.0.1:5000/shop@sha256:" + "1" * 64

    def cli(self, *argv) -> dict:
        import cli
        out = io.StringIO()
        with mock.patch.multiple(cli, pctl=pctl), mock.patch.object(pctl, "Ctx", lambda *a: self.ctx), contextlib.redirect_stdout(out):
            cli.main(["--json", *argv])
        return json.loads(out.getvalue())

    def deploy(self, *more) -> tuple[dict, int]:
        """(what the command said, the port of the manifest it deployed from)."""
        used = []

        def build(ctx, app, env, **k):
            used.append(int((ctx.repo / f"apps/{app}/paas.toml").read_text().split("port = ")[1].split()[0]))
            return {"release": "r1", "app": app, "env": env, "env_config": {"enabled": self.on},
                    "compose": {"services": {"web": {"image": self.image}}}}
        with mock.patch.multiple(pctl, recover=lambda c: [], build_spec=build, deploy=lambda ctx, spec, **k: "deployed"):
            return self.cli("deploy", "shop", "production", *more), used[0]

    def test_a_persons_deploy_reads_git_first(self):
        desired.sync_repo(pctl, self.ctx)
        self.push(self.first, {"apps/shop/paas.toml": self.MORE})
        said, port = self.deploy()
        self.assertEqual((said, port), ({"result": "deployed", "release": "r1"}, 9090))

    def test_an_environment_that_git_switched_off_is_not_deployed(self):
        """`--dry-run` said "switched off", the command itself started it again."""
        self.on = False
        with mock.patch.object(pctl, "log") as log, mock.patch.object(pctl, "deploy") as deploy, self.assertRaises(ValueError):
            self.deploy()                                                                  # ValueError: no JSON came
        deploy.assert_not_called()
        self.assertIn("is switched off in Git", log.call_args.args[1])

    def test_an_app_whose_first_image_is_not_built_yet_is_not_a_failed_release(self):
        """The placeholder was pulled, the release recorded as failed, and the owner alerted to "re-run the CI build"."""
        self.image = f"127.0.0.1:5000/shop@{pctl.UNBUILT}"
        with mock.patch.object(pctl, "log") as log, mock.patch.object(pctl, "deploy") as deploy, self.assertRaises(ValueError):
            self.deploy()
        deploy.assert_not_called()
        self.assertIn("no image yet: it is built on the next push or autodeploy run. Nothing was deployed", log.call_args.args[1])
        self.assertIn("pctl autodeploy run shop", log.call_args.kwargs["hint"])

    def test_it_says_what_it_went_by_when_git_could_not_be_read(self):
        was = desired.sync_repo(pctl, self.ctx)
        (self.first / ".git/HEAD").rename(self.t / "HEAD")
        said, port = self.deploy()
        self.assertEqual((said["result"], port), ("deployed", 8080))
        self.assertRegex(said["note"], f"^Git's newest commit was not taken .*; this goes by {was[:12]}$")

    def test_a_commit_that_is_refused_is_not_deployed_by_hand_either(self):
        was = desired.sync_repo(pctl, self.ctx)
        self.g(self.first, "commit", "-q", "--amend", "--allow-empty", "-m", "another past")
        said, port = self.deploy()
        self.assertEqual(port, 8080)
        self.assertRegex(said["note"], f"does not descend from .*this goes by {was[:12]}$")

    def test_a_plan_names_a_commit_that_was_not_read(self):
        was = desired.sync_repo(pctl, self.ctx)
        with mock.patch.object(pctl, "cmd_plan_data", lambda ctx, app, env, by_hand=False: {"items": [by_hand]}):
            self.assertEqual(self.cli("plan"), {"items": [False]})                       # nothing newer: nothing is said
            new = self.push(self.first, {"apps/shop/paas.toml": self.MORE})
            self.assertRegex(self.cli("plan")["note"], f"^this is commit {was[:12]}; Git has {new[:12]}, which this server has not read")
            self.assertEqual(self.cli("deploy", "shop", "production", "--dry-run")["items"], [True])
            with mock.patch.object(pctl, "log") as log, mock.patch.object(pctl, "build_spec", lambda *a, **k: {"release": "r1", "violations": []}):
                self.assertEqual(list(self.cli("validate", "shop")), ["production"])
            self.assertIn(f"Git has {new[:12]}", log.call_args.args[1])
            self.assertEqual(self.g(self.ctx.repo, "rev-parse", "HEAD"), was)             # it only looked
            (self.first / ".git/HEAD").rename(self.t / "HEAD")
            self.assertIn("did not say whether it has a newer one", self.cli("plan")["note"])

    def test_an_app_whose_commit_is_refused_is_not_called_unknown(self):
        """The first push of a new app without a signature: "unknown app", "no [autodeploy] table in Git", and a plan that
        promised that the next reconcile reads it."""
        was = desired.sync_repo(pctl, self.ctx)
        (self.first / "apps/fresh").mkdir()
        new = self.push(self.first, {"apps/fresh/paas.toml": self.MORE})
        with mock.patch.object(pctl, "cmd_plan_data", lambda *a, **k: {"items": []}), mock.patch.object(pctl, "log") as log:
            def said(*argv):
                with self.assertRaises(ValueError):                                         # no JSON came: it ended in an error
                    self.cli(*argv)
                return log.call_args.args[1]
            for argv in (["repo", "check", "fresh"], ["build", "run", "fresh"], ["plan", "fresh"]):
                with self.subTest(argv):                                                    # it was pushed a moment ago
                    self.assertRegex(said(*argv), f"in what this server has read of Git: this is commit {was[:12]}; Git has {new[:12]}")
            self.conf(require_signed_commits=True)
            for argv in (["deploy", "fresh", "production"], ["autodeploy", "run", "fresh"], ["build", "recipe", "fresh"], ["plan", "fresh"], ["validate", "fresh"]):
                with self.subTest(argv):                                                    # the deploy looked, and Git's newest is refused
                    self.assertRegex(said(*argv), f"what this server has read of Git: this is commit {was[:12]}; commit {new[:12]} refused: .*sign.*"
                                                  r"\. Nothing newer is taken until that is put right \(pctl doctor\)$")
            self.assertIn("Nothing newer is taken", self.cli("plan")["note"])
            self.push(self.first, {"README": "again"})
            self.assertIn("has not read yet", self.cli("plan")["note"])                      # another commit: not known to be refused

    def test_a_run_of_autodeploy_reads_git_before_it_calls_an_app_unknown(self):
        """An app that was pushed a moment ago, and every app of a server that was just put back: "no [autodeploy] table in Git"."""
        import autodeploy
        self.push(self.first, {"apps/shop/paas.toml": self.MORE + '\n[autodeploy]\nsource = "https://github.com/x/shop"\nenv = "production"\n'})
        self.assertFalse((self.ctx.repo / "apps").exists())                                   # nothing was read so far
        with mock.patch.object(autodeploy, "run", lambda p, ctx, **k: {"asked": k["only"], "tables": [a for a, _ in autodeploy.configs(p, ctx)]}):
            self.assertEqual(self.cli("autodeploy", "run", "shop", "--retry"), {"asked": "shop", "tables": ["shop"]})
            self.g(self.first, "rm", "-q", "-r", "apps/shop")
            self.g(self.first, "commit", "-q", "-m", "gone")
            self.assertEqual(self.cli("autodeploy", "run", "shop"), {"asked": "shop", "tables": ["shop"]})   # what is known is asked as before
            desired.sync_repo(pctl, self.ctx)
            with mock.patch.object(pctl, "log") as log, self.assertRaises(ValueError):
                self.cli("autodeploy", "run", "shop")
            self.assertEqual(log.call_args.args[1], "shop has no [autodeploy] table in Git")

    def test_the_first_commit_of_all_is_refused(self):
        self.conf(require_signed_commits=True)
        with self.assertRaises(pctl.PctlError):
            desired.sync_repo(pctl, self.ctx)
        self.assertRegex(desired.unread(pctl, self.ctx), "^no commit was taken yet; commit .* refused: ")
        (self.first / ".git/HEAD").rename(self.t / "HEAD")                                  # it does not say its head: what is known is said
        self.assertRegex(desired.unread(pctl, self.ctx), "^no commit was taken yet; commit .* refused: ")

    def test_a_server_that_never_read_anything_says_nothing_of_a_commit(self):
        self.assertEqual(desired.unread(pctl, self.ctx), "")

    def test_a_rehearsal_of_the_next_release_reads_git_first(self):
        import rehearse
        desired.sync_repo(pctl, self.ctx)
        new = self.push(self.first, {"apps/shop/paas.toml": self.MORE})
        heads = []

        def pair(p, ctx, app, env, ref):
            heads.append(self.g(ctx.repo, "rev-parse", "HEAD"))
            return {}, {}
        with mock.patch.multiple(rehearse, pair=pair, run=lambda *a, **k: {"verdict": "safe"}, human=lambda r: "fine"):
            self.cli("rehearse", "shop", "production")
            self.push(self.first, {"apps/shop/paas.toml": MANIFEST})
            self.cli("rehearse", "shop", "production", "0" * 64)                          # a release that is stored: Git is not asked
        self.assertEqual(heads, [new, new])


@asroot.asks
class Elsewhere(Repo):
    """The state repository is on a Git server of its own (R14-70)."""

    def silent(self, **kw) -> int:
        """That server takes the connection and never says a word."""
        s = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(s.close)
        self.conf(repo_url=f"https://me:secret@127.0.0.1:{s.getsockname()[1]}/state.git", **kw)
        m = mock.patch.object(desired, "ASK", 1)
        m.start()
        self.addCleanup(m.stop)
        return s.getsockname()[1]

    def test_a_server_that_never_answers_does_not_end_the_pass(self):
        was = desired.sync_repo(pctl, self.ctx)
        self.silent()
        with mock.patch.multiple(pctl, recover=lambda c: [], gc=lambda c: [], build_spec=mock.Mock(side_effect=pctl.PctlError("built from what is here"))):
            began = time.monotonic()
            out = desired.reconcile(pctl, self.ctx)
        self.assertLess(time.monotonic() - began, 5)
        self.assertEqual(out["failed"][0], "sync: git ls-remote: 127.0.0.1 did not answer within 1 seconds")
        self.assertIn("built from what is here", out["failed"][1])                 # the pass went on with the last commit
        self.assertEqual(self.g(self.ctx.repo, "rev-parse", "HEAD"), was)

    def test_it_is_asked_before_the_lock_is_taken(self):
        """`pctl rollback` waited behind a pass that waited for a Git server."""
        import autodeploy
        import cli
        self.silent()
        real, free = pctl.git, []

        def git(ctx, *args, **k):
            if "ls-remote" in args:
                with contextlib.suppress(BlockingIOError), pctl.locked(ctx, blocking=False):
                    free.append(args[0])
            return real(ctx, *args, **k)
        with mock.patch.object(pctl, "git", git):
            with self.assertRaisesRegex(pctl.PctlError, "did not answer"):
                autodeploy._sync(pctl, self.ctx)
            self.assertEqual(free, ["ls-remote"])
            asked = []
            with mock.patch.multiple(cli, pctl=pctl), mock.patch.object(pctl, "Ctx", lambda *a: self.ctx), \
                    mock.patch.object(pctl, "reconcile", lambda ctx, **k: asked.append(str(ctx.looked)) or {"failed": []}), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(["reconcile"]), 0)
            self.assertRegex(asked[0], "did not answer")
        self.assertEqual(free, ["ls-remote"] * 2)

    def test_an_answer_is_good_for_one_pass(self):
        self.conf(repo_url=f"file://{self.first}")
        real, asked = pctl.git, []
        with mock.patch.object(pctl, "git", lambda ctx, *a, **k: asked.extend(w for w in a if w in ("fetch", "ls-remote", "clone")) or real(ctx, *a, **k)):
            was = desired.sync_repo(pctl, self.ctx)
            self.assertEqual((asked, was), (["ls-remote", "clone"], self.g(self.first, "rev-parse", "HEAD")))
            asked.clear()
            desired.look(pctl, self.ctx)
            self.assertEqual(desired.sync_repo(pctl, self.ctx), was)
            self.assertEqual(asked, ["ls-remote"])                                     # nothing new there: nothing is fetched
            asked.clear()
            new = self.push(self.first, {"apps/shop/compose.yaml": "services: {web: {}}\n"})
            self.assertEqual(desired.sync_repo(pctl, self.ctx), new)
            self.assertEqual(asked, ["ls-remote", "fetch"])

    def test_git_gives_up_by_itself(self):
        """The helper that git leaves behind when it is stopped waited for the server without an end."""
        import gittrust
        port = self.silent()
        with mock.patch.object(gittrust, "PATIENT", ("-c", "http.lowSpeedLimit=1", "-c", "http.lowSpeedTime=1")), \
                self.assertRaisesRegex(pctl.PctlError, "(?s)command failed.*too slow"):
            pctl.git(self.ctx, "ls-remote", "--", f"http://127.0.0.1:{port}/state.git", timeout=20)
        self.assertIn("ConnectTimeout=20", gittrust.ssh_command(mock.Mock(etc_dir=str(self.key()))))
        with mock.patch.dict(os.environ, {"GIT_SSH_COMMAND": "ssh -i /k"}):
            self.assertEqual(gittrust.ssh_command(self.ctx), f"ssh -i /k {gittrust.SSH_PATIENT}")

    def key(self) -> Path:
        (self.t / "etc/keys").mkdir(parents=True)
        (self.t / "etc/keys/deploy_key").write_text("x")
        return self.t / "etc"


class CutOff(Repo):
    def setUp(self):
        super().setUp()
        self.was = desired.sync_repo(pctl, self.ctx)

    def test_a_disk_that_fills_up_leaves_the_last_commit(self):
        new = self.push(self.first, {"apps/shop/compose.yaml": "services: {web: {image: new}}\n", "apps/zz/data": "x" * BIG})
        with self.no_room(), self.assertRaisesRegex(pctl.PctlError, f"commit {new[:12]} could not be written"):
            desired.sync_repo(pctl, self.ctx)
        self.assertIsNone(desired.unfinished(self.ctx.repo))
        self.assertEqual(self.g(self.ctx.repo, "rev-parse", "HEAD"), self.was)
        self.assertEqual((self.ctx.repo / "apps/shop/compose.yaml").read_text(), "services: {}\n")
        self.assertFalse((self.ctx.repo / "apps/zz").exists())
        self.assertEqual(desired.sync_repo(pctl, self.ctx), new)          # there is room again

    def test_a_commit_that_arrives_while_an_app_is_read_is_not_mixed_with_the_one_before(self):
        """`pctl explain` read paas.toml of one commit and, a second later, compose.yaml of the next: a release that nobody asked for."""
        def commit(n: int) -> None:
            self.push(self.first, {"apps/shop/paas.toml": MANIFEST + f"# {n}\n", "apps/shop/compose.yaml": f"services: {{web: {{image: v{n}}}}}\n"})
            desired.sync_repo(pctl, self.ctx)
        commit(1)
        app, arrive, read = self.ctx.repo / "apps/shop", [2], []

        def made() -> list:
            read.append([(app / "paas.toml").read_text().split()[-1]])
            if arrive:
                commit(arrive.pop(0))
            read[-1].append((app / "compose.yaml").read_text().split("image: v")[1][0])
            return read[-1]
        self.assertEqual(desired.of_one_commit(pctl, self.ctx.repo, "shop", made), ["2", "2"])
        self.assertEqual(read, [["1", "2"], ["2", "2"]])
        read.clear()
        arrive[:] = [3, 4, 5, 6]                          # commits without a pause: an answer all the same, after three tries
        self.assertEqual(desired.of_one_commit(pctl, self.ctx.repo, "shop", made), ["4", "5"])
        read.clear()
        arrive[:] = [7]

        def refused(path):
            made()
            raise pctl.PctlError("unknown service")
        with mock.patch.object(pctl, "load_paas", lambda *a: {}), mock.patch.object(pctl, "env_config", lambda *a: {}), \
                mock.patch.object(pctl, "normalize_compose", refused), self.assertRaisesRegex(pctl.PctlError, "unknown service"):
            pctl.build_spec(self.ctx, "shop", "production")
        self.assertEqual(read, [["5", "7"], ["7", "7"]])          # a refusal of files that never stood together is not one

    def test_when_even_that_fails_nothing_is_read_until_it_is_whole(self):
        self.push(self.first, {"apps/aa/data": "a" * BIG})
        desired.sync_repo(pctl, self.ctx)
        new = self.push(self.first, {"apps/aa/data": "b" * BIG, "apps/shop/compose.yaml": "services: {web: {}}\n"})
        asked = []
        with mock.patch.object(pctl, "deploy", lambda *a, **k: asked.append(a)), \
                mock.patch.object(pctl, "recover", lambda c: []), mock.patch.object(pctl, "gc", lambda c: []):
            with self.no_room():
                s = desired.reconcile(pctl, self.ctx)
            self.assertIn("could not be written", s["failed"][0])
            self.assertEqual(asked, [])
        self.assertEqual(desired.unfinished(self.ctx.repo), new)
        for read in (lambda: pctl.load_paas(self.ctx.repo, "shop"), lambda: pctl.list_apps(self.ctx.repo)):
            with self.assertRaisesRegex(pctl.PctlError, "half written"):
                read()
        self.assertEqual([f["title"] for f in desired.findings(pctl, self.ctx)], ["The files of the state repository are half written"])
        self.assertEqual(desired.sync_repo(pctl, self.ctx), new)
        self.assertEqual(pctl.list_apps(self.ctx.repo), ["shop"])
        self.assertEqual(desired.findings(pctl, self.ctx), [])

    def empty(self, repo: Path) -> int:
        """What a power cut leaves of git's objects when nothing waited for the disk: the names, and nothing in them."""
        found = [f for f in (repo / "objects").rglob("*") if f.is_file() and f.parent.name != "info"]
        for f in found:
            f.chmod(0o600)
            f.write_bytes(b"")
        return len(found)

    def test_a_clone_that_a_power_cut_damaged_is_made_again(self):
        new = self.push(self.first, {"apps/shop/compose.yaml": "services: {web: {}}\n"})
        self.assertTrue(self.empty(self.ctx.repo / ".git"))
        self.assertEqual(desired.sync_repo(pctl, self.ctx), new)
        self.assertEqual((self.ctx.repo / "apps/shop/compose.yaml").read_text(), "services: {web: {}}\n")
        said = self.said("repo.recloned")
        self.assertEqual(len(said), 1)
        self.assertTrue(Path(said[0]["kept"]).is_dir())
        self.assertEqual(desired.sync_repo(pctl, self.ctx), new)
        self.assertEqual(len(self.said("repo.recloned")), 1)

    def test_a_damaged_state_repository_on_this_server_is_named_and_not_taken_for_the_clone(self):
        self.push(self.first, {"apps/shop/compose.yaml": "services: {web: {}}\n"})
        self.empty(self.first / ".git")
        self.conf(repo_url=str(self.first / ".git"))
        with self.assertRaisesRegex(pctl.PctlError, "state repository .* is damaged") as e:
            desired.sync_repo(pctl, self.ctx)
        self.assertIn("troubleshooting.md", e.exception.hint)
        self.assertEqual(self.said("repo.recloned"), [])
        self.assertEqual(self.g(self.ctx.repo, "rev-parse", "HEAD"), self.was)

    def test_an_error_that_is_not_damage_changes_nothing(self):
        self.conf(repo_url=str(self.t / "gone"))
        with self.assertRaises(pctl.PctlError):
            desired.sync_repo(pctl, self.ctx)
        self.assertEqual(self.said("repo.recloned"), [])
        self.assertEqual(self.g(self.ctx.repo, "rev-parse", "HEAD"), self.was)

    def test_pushes_and_fetches_wait_for_the_disk(self):
        """NEW-7: git's default leaves the objects of a small push in memory for half a minute under names the branch points to."""
        bare = self.t / "state.git"
        subprocess.run(["git", "clone", "-q", "--bare", str(self.first), str(bare)], check=True, env=self.env)
        self.conf(repo_url=str(bare))
        desired.sync_repo(pctl, self.ctx)
        self.assertEqual(self.g(bare, "config", "--local", "--get", "core.fsync"), "all")
        self.assertFalse(standalone.durable(pctl, self.ctx, bare), "set once")
        self.push(self.first, {"apps/shop/compose.yaml": "services: {web: {}}\n"})
        self.env["GIT_TRACE2_EVENT"] = str(self.t / "trace")              # git counts its own flushes
        self.g(self.first, "push", "-q", str(bare), "HEAD:main")
        said = [e for e in map(json.loads, (self.t / "trace").read_text().splitlines())
                if e.get("category") == "fsync" and "hardware-flush" in str(e.get("name") or e.get("key"))]
        self.assertGreaterEqual(max((int(e.get("count") or e.get("value")) for e in said), default=0), 3, "a blob, trees, a commit")

    def test_the_clone_of_an_older_server_gets_files_of_its_own(self):
        """git clone shares the files of a repository on the same disk: what emptied one emptied the runbook's second copy."""
        bare = self.t / "state.git"
        subprocess.run(["git", "clone", "-q", "--bare", "--no-hardlinks", str(self.first), str(bare)], check=True, env=self.env)
        shutil.rmtree(self.ctx.repo)
        subprocess.run(["git", "clone", "-q", str(bare), str(self.ctx.repo)], check=True, env=self.env)      # as 0.25 did
        shared = [f for f in (self.ctx.repo / ".git/objects").rglob("*") if f.is_file() and f.stat().st_nlink > 1]
        self.assertTrue(shared, "a file system without hard links")
        self.conf(repo_url=str(bare))
        desired.sync_repo(pctl, self.ctx)
        self.assertEqual([f for f in (self.ctx.repo / ".git/objects").rglob("*") if f.is_file() and f.stat().st_nlink > 1], [])
        self.assertTrue(self.empty(bare))
        self.assertIsNone(desired.damaged(pctl, self.ctx, self.ctx.repo))
        self.assertEqual(desired.own_files(self.ctx.repo), 0)

    @asroot.needed("gives another account an entry")
    def test_the_state_repository_of_an_older_server_stays_readable_for_the_panel(self):
        """Seen live after 0.25.0 to 0.27.0: the upgrade gives the entries before the first pass takes the shared files apart, and passes over every file
        with two names. The clone's new files had them from their directory; those of the state repository had none (R15-39)."""
        import brokeraccess
        bare = self.t / "state.git"
        subprocess.run(["git", "clone", "-q", "--bare", "--no-hardlinks", str(self.first), str(bare)], check=True, env=self.env)
        shutil.rmtree(self.ctx.repo)
        subprocess.run(["git", "clone", "-q", str(bare), str(self.ctx.repo)], check=True, env=self.env)
        self.conf(repo_url=str(bare))
        g = 64123
        objects = lambda: [f for r in (bare, self.ctx.repo / ".git") for f in (r / "objects").rglob("*") if f.is_file()]          # noqa: E731
        for d in (bare, self.ctx.repo):
            for f in d.rglob("*"):
                f.chmod(f.stat().st_mode & 0o700)
        with mock.patch.object(brokeraccess, "gid", lambda: g), mock.patch.object(brokeraccess, "STANDALONE_REPO", bare), mock.patch.object(brokeraccess, "etc_plan", lambda *a: ()):
            brokeraccess.apply(self.ctx)
            if brokeraccess.group_perm(bare / "HEAD", g) is None:
                self.skipTest("a file system without access lists")
            self.assertTrue([f for f in objects() if brokeraccess.group_perm(f, g) is None], "each has two names")
            desired.sync_repo(pctl, self.ctx)
            self.assertEqual([str(f) for f in objects() if not (brokeraccess.group_perm(f, g) or 0) & 4], [])

    def test_who_reads_during_a_checkout_waits_for_its_end(self):
        """Git takes a file away and writes the new one: in between an app was not there, its hold was for other files, and a setting was tried on half of it."""
        import appsettings
        import autodeploy
        import envstate
        import holds
        import starter
        d = self.ctx.repo / "apps" / "shop"
        whole = {f: f.read_bytes() for f in d.iterdir() if f.is_file()}
        self.assertTrue(whole)
        scratch = iter(range(99))
        for name, ask in (("inputs", lambda: holds.inputs(pctl, self.ctx, "shop", "production")), ("there", lambda: desired.there(pctl, self.ctx, "shop")),
                          ("copied", lambda: (desired.copied(pctl, self.ctx, "shop", t := self.t / f"scratch{next(scratch)}"), sorted(x.read_bytes() for x in (t / "apps/shop").iterdir()))[1]),
                          ("settings", lambda: appsettings._file(pctl, self.ctx, "shop")[1]), ("known", lambda: starter.known(pctl, self.ctx, "shop") or "yes"),
                          ("begins again", lambda: autodeploy._begins_again(pctl, self.ctx, "shop", {}))):
            with self.subTest(name):
                want, got = ask(), []
                with desired.hold(self.ctx.repo, desired.fcntl.LOCK_EX, 5):
                    for f in whole:
                        f.unlink()
                    t = threading.Thread(target=lambda ask=ask, got=got: got.append(ask()))
                    t.start()
                    time.sleep(.1)
                    self.assertEqual(got, [], "it did not wait")
                    for f, body in whole.items():
                        f.write_bytes(body)
                t.join(10)
                self.assertEqual(got, [want])
        self.assertTrue(envstate)

    def test_every_reader_of_an_apps_files_waits(self):
        """One that is written next is found here: what names a path below the state repository's apps/ reads it inside desired.reading, or says why not."""
        import ast
        reviewed = {("composeimport.py", "default_name"): "a name that is free: at worst it takes the next one", ("composeimport.py", "apply"): "the same, asked again by the commit",
                    ("desired.py", "unread"): "is there a repository at all", ("desired.py", "there"): "says what is there when a checkout stays half done"}
        found = {}
        for f in sorted((ROOT / "pctl").glob("*.py")):
            src = f.read_text()
            for fn in (n for n in ast.walk(ast.parse(src)) if isinstance(n, ast.FunctionDef)):
                body = ast.get_source_segment(src, fn)
                if 'ctx.repo / "apps"' in body and not re.search(r"\b(?:desired\.)?reading\(", body):
                    found[(f.name, fn.name)] = 1
        self.assertEqual(sorted(set(found) - set(reviewed)), [])

    def test_a_server_that_lost_power_during_a_checkout(self):
        """The mark is written before git touches a file; whatever git left behind, the next pass writes it again."""
        (self.ctx.repo / ".git" / desired.UNFINISHED).write_text("f" * 40 + "\n")
        (self.ctx.repo / "apps/shop/compose.yaml").write_text("serv")
        self.assertEqual(desired.sync_repo(pctl, self.ctx), self.was)
        self.assertEqual((self.ctx.repo / "apps/shop/compose.yaml").read_text(), "services: {}\n")
        self.assertIsNone(desired.unfinished(self.ctx.repo))

    def test_what_a_killed_git_left_does_not_stop_every_later_pass(self):
        """Up to 0.25 an index.lock left by a git that lost its power failed every pass until somebody deleted it."""
        top = self.ctx.repo / ".git"
        ref = top / "refs/remotes/origin/main.lock"
        ref.write_text("")
        os.utime(ref, (1, 1))
        for name in ("index.lock", "HEAD.lock"):
            (top / name).write_text("")
        new = self.push(self.first, {"apps/shop/compose.yaml": "services: {web: {}}\n"})
        self.assertEqual(desired.sync_repo(pctl, self.ctx), new)
        self.assertEqual([*top.rglob("*.lock")], [])

    def test_a_fresh_lock_of_gits_housekeeping_stays(self):
        f = self.ctx.repo / ".git" / "packed-refs.lock"
        f.write_text("")
        os.utime(f, (time.time(), time.time()))               # by this process's clock, which a test run may set ahead
        self.assertEqual(desired.clear_locks(pctl, self.ctx.repo), [])
        self.assertTrue(f.exists())

    def test_a_push_that_lost_its_power_does_not_stop_the_later_ones(self):
        """The state repository itself, where it is on this server: up to 0.26 its lock file had every later push refused. What
        is older than this start of the server has no owner; what is younger may be somebody's push at this moment."""
        bare = self.t / "state.git"
        subprocess.run(["git", "clone", "-q", "--bare", str(self.first), str(bare)], check=True, env=self.env)
        self.conf(repo_url=str(bare))
        lock, now = bare / "refs/heads/main.lock", time.time()
        with mock.patch.object(desired.clock, "boot", return_value={"boot": "x", "up": 120}):
            for age, ended in ((130, True), (1000, True), (100, False), (0, False)):
                with self.subTest(age=age):
                    lock.write_text("")
                    os.utime(lock, (now - age, now - age))
                    new = self.push(self.first, {"notes": f"{age}\n"})
                    desired.sync_repo(pctl, self.ctx)
                    self.assertEqual(lock.exists(), not ended)
                    if ended:
                        self.g(self.first, "push", "-q", str(bare), "HEAD:main")
                        self.assertEqual(desired.sync_repo(pctl, self.ctx), new)
                    else:
                        with self.assertRaises(subprocess.CalledProcessError):
                            self.g(self.first, "push", "-q", str(bare), "HEAD:main")
        with mock.patch.object(desired.clock, "boot", return_value={"boot": "x", "up": 90000}):
            for age, ended in ((800, False), (1000, True)):              # a git that was killed while the server ran on
                os.utime(lock, (now - age, now - age))
                desired.state_locks(pctl, self.ctx)
                self.assertEqual(lock.exists(), not ended, age)
            (bare / "HEAD.lock").write_text("")                          # a push takes it too: it goes at once in root's own clone only
            desired.state_locks(pctl, self.ctx)
            self.assertTrue((bare / "HEAD.lock").exists())

    def test_locks_of_a_repository_that_is_not_ours_or_not_here_are_let_be(self):
        bare = self.t / "state.git"
        subprocess.run(["git", "clone", "-q", "--bare", str(self.first), str(bare)], check=True, env=self.env)
        self.conf(repo_url=str(bare))
        lock = bare / "refs/heads/main.lock"
        lock.write_text("")
        os.utime(lock, (1, 1))
        with mock.patch.object(desired.os, "geteuid", return_value=os.geteuid() + 1):
            desired.state_locks(pctl, self.ctx)
        self.assertTrue(lock.exists())
        for url in ("", "https://git.example/state.git", str(self.t / "nowhere")):
            self.ctx.p["repo_url"] = url
            desired.state_locks(pctl, self.ctx)
        self.assertTrue(lock.exists())

    def test_an_index_a_power_loss_cut_short(self):
        for body in (b"", b"DIRC", b"\0" * 4096):
            with self.subTest(body[:4]):
                (self.ctx.repo / ".git" / "index").write_bytes(body)
                self.assertEqual(desired.sync_repo(pctl, self.ctx), self.was)
                self.assertEqual(self.g(self.ctx.repo, "status", "--porcelain"), "")

    def test_a_file_changed_by_hand_is_put_back(self):
        (self.ctx.repo / "apps/shop/compose.yaml").write_text("changed\n")
        (self.ctx.repo / "apps/new").mkdir()
        (self.ctx.repo / "apps/new/paas.toml").write_text("x")
        desired.sync_repo(pctl, self.ctx)
        self.assertEqual((self.ctx.repo / "apps/shop/compose.yaml").read_text(), "services: {}\n")
        self.assertFalse((self.ctx.repo / "apps/new").exists())

    def at_work(self, commit: str, then, until: threading.Event):
        """A checkout of `commit` that stands still half way, in a thread: a lock belongs to an open file, not to a process."""
        began, git = threading.Event(), pctl.git

        def slow(ctx, *a, **kw):
            out = git(ctx, *a, **kw)
            if "checkout" in a:
                (self.ctx.repo / "apps/shop/paas.toml").write_text("name = ")
                began.set()
                until.wait(20)
                (self.ctx.repo / "apps/shop/paas.toml").write_text(then)
            return out
        with mock.patch.object(pctl, "git", slow):
            t = threading.Thread(target=desired._checkout, args=(pctl, self.ctx, self.ctx.repo, commit, commit), daemon=True)
            t.start()
            self.assertTrue(began.wait(20))
        self.addCleanup(t.join, 20)
        self.addCleanup(until.set)
        return t

    def test_whoever_reads_while_a_checkout_is_at_work_waits_for_its_end(self):
        """R14-365: a question in the half second after a push was answered with a full disk."""
        whole, go = (self.ctx.repo / "apps/shop/paas.toml").read_text(), threading.Event()
        self.at_work(self.was, whole, go)
        self.assertEqual(desired._mark(self.ctx.repo), self.was)
        self.assertIsNone(desired.unfinished(self.ctx.repo))
        self.assertEqual(desired.findings(pctl, self.ctx), [])
        got = []
        readers = [threading.Thread(target=lambda f=f: got.append(f()), daemon=True) for f in (
            lambda: pctl.list_apps(self.ctx.repo), lambda: pctl.load_paas(self.ctx.repo, "shop")["name"],
            lambda: pctl.list_previews(self.ctx.repo, "shop"))]
        for r in readers:
            r.start()
        time.sleep(0.3)
        self.assertEqual(got, [])
        go.set()
        for r in readers:
            r.join(20)
        self.assertEqual(sorted(map(str, got)), sorted(map(str, (["shop"], "shop", {}))))

    def test_a_checkout_that_takes_very_long_is_not_called_cut_off(self):
        go = threading.Event()
        self.at_work(self.was, MANIFEST, go)
        with mock.patch.object(desired, "READERS_WAIT", 0.1), self.assertRaisesRegex(pctl.PctlError, "still being written") as said:
            pctl.list_apps(self.ctx.repo)
        self.assertNotIn("disk", str(said.exception) + str(said.exception.hint))

    def test_a_checkout_waits_for_those_who_read_and_not_for_ever(self):
        seen = []
        with mock.patch.object(desired, "_write", lambda *a: seen.append("written")):
            with desired.reading(pctl, self.ctx.repo):
                t = threading.Thread(target=desired._checkout, args=(pctl, self.ctx, self.ctx.repo, self.was, self.was), daemon=True)
                t.start()
                time.sleep(0.3)
                self.assertEqual(seen, [])
            t.join(20)
            self.assertEqual(seen, ["written"])
            with desired.reading(pctl, self.ctx.repo), mock.patch.object(desired, "WRITER_WAITS", 0.1):
                desired._checkout(pctl, self.ctx, self.ctx.repo, self.was, self.was)
        self.assertEqual(seen, ["written"] * 2)

    def test_a_mark_that_cannot_be_read_counts(self):
        (self.ctx.repo / ".git" / desired.UNFINISHED).write_bytes(b"\xff\xfe")
        self.assertEqual(desired.unfinished(self.ctx.repo), "?")
        with self.assertRaises(pctl.PctlError):
            pctl.list_apps(self.ctx.repo)


class Refused(Repo):
    def test_it_is_told_once_and_stays_a_finding_until_it_is_fixed(self):
        desired.sync_repo(pctl, self.ctx)
        self.g(self.first, "commit", "-q", "--amend", "--allow-empty", "-m", "rewritten")
        for _ in range(3):
            with self.assertRaisesRegex(pctl.PctlError, "does not descend"):
                desired.sync_repo(pctl, self.ctx)
        self.assertEqual([e["stage"] for e in self.said("deploy.failed")], ["history"])
        f = desired.findings(pctl, self.ctx)[0]
        self.assertEqual(f["severity"], "high")
        self.assertIn("is refused", f["title"])
        self.conf(allow_non_fast_forward=True)
        desired.sync_repo(pctl, self.ctx)
        self.assertEqual(desired.findings(pctl, self.ctx), [])

    def test_a_link_in_the_repository(self):
        desired.sync_repo(pctl, self.ctx)
        os.symlink("/etc/passwd", self.first / "apps/shop/x")
        self.push(self.first, {})
        with self.assertRaisesRegex(pctl.PctlError, "symlinks"):
            desired.sync_repo(pctl, self.ctx)
        self.assertIn("remove the links", json.dumps(desired.findings(pctl, self.ctx)))


class Pass(Repo):
    """What one pass says and what makes it fail; deploy() is a stand-in."""

    def setUp(self):
        super().setUp()
        self.wants, self.answer, self.asked = "a" * 64, "deployed", []

        def deploy(ctx, spec, **k):
            self.asked.append(spec["release"])
            if isinstance(self.answer, Exception):
                raise self.answer
            return self.answer

        def build(ctx, app, env, **k):
            if isinstance(self.wants, Exception):
                raise self.wants
            return {"app": app, "env": env, "release": self.wants, "env_config": {}, "meta": {}, "violations": [],
                    "compose": {"services": {"web": {"image": "x@sha256:" + "1" * 64}}}}
        for name, new in {"deploy": deploy, "build_spec": build, "recover": lambda c: [], "gc": lambda c: [],
                          "stored_release_problems": lambda *a, **k: []}.items():
            p = mock.patch.object(pctl, name, new)
            p.start()
            self.addCleanup(p.stop)

    def run_pass(self) -> dict:
        return desired.reconcile(pctl, self.ctx)

    def test_the_same_failure_fails_the_job_once(self):
        self.answer = pctl.PctlError("shop/production: a disk is full")
        first, second = self.run_pass(), self.run_pass()
        self.assertEqual((first["failed"], first["standing"]), (["shop/production: shop/production: a disk is full"], []))
        self.assertEqual((second["failed"], second["standing"]), ([], first["failed"]))
        self.assertEqual(len(self.said("deploy.failed")), 1)
        self.answer = pctl.PctlError("shop/production: something else")
        self.assertEqual(len(self.run_pass()["failed"]), 1)
        self.answer = "deployed"
        self.assertEqual(self.run_pass()["deployed"], ["shop/production"])
        self.answer = pctl.PctlError("shop/production: a disk is full")
        self.assertEqual(len(self.run_pass()["failed"]), 1)                # it is new again

    def test_a_failure_its_own_deploy_told_is_not_told_twice(self):
        self.answer = pctl.DeployFailed("failed at health")
        self.run_pass()
        self.assertEqual(self.said("deploy.failed"), [])

    def test_files_that_cannot_be_applied_are_told_once_per_commit(self):
        self.wants = pctl.PctlError("compose.yaml: services.web.image is not a digest")
        s = self.run_pass()
        self.run_pass()
        self.assertEqual([e["stage"] for e in self.said("deploy.failed")], ["desired-state"])
        self.assertEqual(json.loads((self.ctx.state / "last_reconcile.json").read_text())["decisions"]["shop/production"]["kind"], "unreadable")
        self.assertEqual(len(s["failed"]), 1)

    def test_a_blocked_release_says_so_until_git_changes(self):
        self.answer = pctl.Blocked("shop/production: blocked: privileged", hint="pctl validate shop")
        self.run_pass()
        d = json.loads((self.ctx.state / "last_reconcile.json").read_text())["decisions"]["shop/production"]
        self.assertEqual((d["kind"], d["action"], d["next"]), ("blocked", "wait", "pctl validate shop"))

    def test_an_approval_ends_with_the_wish_for_its_release(self):
        self.run_pass()
        e = self.ctx.env_dir("shop", "production")
        (e / "approvals").mkdir(parents=True)
        (e / "pending.json").write_text(json.dumps({"release": "b" * 64}))
        (e / "approvals" / ("b" * 64)).write_text("x")
        self.run_pass()
        self.assertFalse((e / "pending.json").exists())
        self.assertFalse((e / "approvals" / ("b" * 64)).exists())
        self.assertEqual(self.said("deploy.approval_withdrawn")[0]["release"], "b" * 64)
        (e / "pending.json").write_text(json.dumps({"release": self.wants}))
        self.run_pass()
        self.assertTrue((e / "pending.json").exists())

    def test_what_git_no_longer_asks_for_is_named_and_kept(self):
        for env in ("production", "staging"):
            d = self.ctx.env_dir("shop", env)
            d.mkdir(parents=True)
            (d / "active.json").write_text(json.dumps({"release": self.wants}))
        s = self.run_pass()
        self.assertEqual(len(s["orphans"]), 1)
        self.assertIn("shop/staging: still running", s["orphans"][0])
        self.assertIn("pctl destroy shop staging", s["orphans"][0])
        self.assertEqual(s["removed"], [])


if __name__ == "__main__":
    unittest.main()
