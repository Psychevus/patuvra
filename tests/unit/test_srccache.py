"""An app's source cache after a git that was cut off, a file that was lost, two that want it at once, and a repository that
is too slow (pctl/srccache.py), with real git on repositories of this machine."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))

import autodeploy as ad  # noqa: E402
import builder as bd  # noqa: E402
import gittrust  # noqa: E402
import srccache  # noqa: E402

DEAD = "a git that is gone"


class Sources(unittest.TestCase):
    def setUp(self):
        self.t = Path(tempfile.mkdtemp(prefix="srccache-"))
        self.addCleanup(shutil.rmtree, self.t, True)
        self.src = self.t / "shop"
        self.src.mkdir()
        self.g("init", "-q", "-b", "main")
        self.said: list = []
        self.ctx = types.SimpleNamespace(state=self.t / "state", p={"build_dir": str(self.t / "builds")}, event=lambda kind, **k: self.said.append((kind, k)))
        self.cfg = {"repo": str(self.src), "branch": "main", "github": "Acme/shop", "dockerfile": "Dockerfile", "builder": "dockerfile"}
        self.cache = self.t / "state-git" / "src" / "shop.git"
        self.one = self.commit({"Dockerfile": "FROM scratch\n", "web/index.html": "<p>one\n"})

    def g(self, *a) -> str:
        env = {"PATH": "/usr/bin:/bin", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1", "HOME": str(self.t)}
        return subprocess.run(["git", "-C", str(self.src), "-c", "user.name=t", "-c", "user.email=t@example.com", *a], check=True,
                              env=env, capture_output=True, text=True).stdout.strip()

    def commit(self, files: dict) -> str:
        for name, body in files.items():
            (self.src / name).parent.mkdir(parents=True, exist_ok=True)
            (self.src / name).write_text(body)
        self.g("add", "-A")
        self.g("commit", "-q", "-m", "a change")
        return self.g("rev-parse", "HEAD")

    def tree(self, commit: str) -> tuple:
        return ad.tree_of(self.ctx, "shop", self.cfg, commit)

    def tar(self, commit: str) -> int:
        dest = self.t / "s.tar"
        bd.source_tar(self.ctx, "shop", {"commit": commit, "tree": self.g("rev-parse", f"{commit}^{{tree}}"), "cfg": self.cfg}, dest)
        return dest.stat().st_size

    def is_whole(self) -> None:
        self.assertEqual(self.tree(self.one), (self.g("rev-parse", "HEAD^{tree}"), "a change"))

    def object(self, name: str) -> Path:
        sha = self.g("rev-parse", name)
        return self.cache / "objects" / sha[:2] / sha[2:]


class CutOff(Sources):
    def test_what_a_git_that_is_gone_left_does_not_stop_the_next(self):
        self.is_whole()
        left = [self.cache / f for f in ("shallow.lock", "packed-refs.lock", "refs/autodeploy/main.lock", "objects/maintenance.lock",
                                         "objects/pack/tmp_pack_x1y2z3", "objects/pack/.tmp-812-pack-0a.pack", "gc.pid")]
        for f in left:
            f.write_text(DEAD)
        self.one = self.commit({"web/index.html": "<p>two\n"})
        self.is_whole()
        self.assertEqual([f for f in left if f.exists()], [])

    def test_one_that_was_cut_off_while_it_was_made(self):
        for made in ({}, {"config.lock": DEAD}, {"HEAD": "ref: refs/heads/main\n"}, {"HEAD": "", "HEAD.lock": DEAD}):
            with self.subTest(made):
                shutil.rmtree(self.cache, True)
                self.cache.mkdir(parents=True)
                for name, body in made.items():
                    (self.cache / name).write_text(body)
                self.is_whole()

    def test_a_fetch_that_hangs_is_ended_and_the_next_one_works(self):
        """For real: git waits for a file of the repository, runs into the limit and is killed. Its lock file stays."""
        blob = self.g("rev-parse", "HEAD:web/index.html")
        f = self.src / ".git" / "objects" / blob[:2] / blob[2:]
        body = f.read_bytes()
        f.unlink()
        os.mkfifo(f)
        with mock.patch.multiple(srccache, LIMIT=1, LONG=1, REST={1: 1800}):
            with self.assertRaisesRegex(ad.AutodeployError, r"did not come within .* The next try has .*: at \d\d:\d\d UTC, or now: "
                                                            r"pctl autodeploy run shop --retry"):
                self.tree(self.one)
            self.assertTrue((self.cache / "shallow.lock").exists(), "git did not take the lock this is about")
            with mock.patch.object(ad, "_git", side_effect=AssertionError("asked for again at once")), \
                    self.assertRaisesRegex(ad.AutodeployError, "did not come within"):
                self.tree(self.one)
        f.unlink()
        f.write_bytes(body)
        ad.cache_of(self.ctx, "shop").at_once()                              # a person says so
        self.is_whole()                                                     # once what the killed one had started is gone too
        self.assertFalse((self.cache / "shallow.lock").exists())
        self.assertFalse(self.cache.with_suffix(".slow").exists(), "it came: the next one has the usual time")

    def test_what_a_killed_git_had_started_keeps_the_turn(self):
        cache, helper, real = ad.cache_of(self.ctx, "shop"), [], ad._git

        def git(ctx, *a, keep=None, **kw):
            if "fetch" not in a:
                return real(ctx, *a, keep=keep, **kw)
            helper.append(subprocess.Popen(["sleep", "60"], pass_fds=() if keep is None else (keep,)))
            raise ad.AutodeployError("git was killed")
        self.addCleanup(lambda: [(h.kill(), h.wait()) for h in helper])
        with mock.patch.object(ad, "_git", git), self.assertRaisesRegex(ad.AutodeployError, "was killed"):
            cache.fetch("x", "a:b")
        with mock.patch.object(srccache, "WAIT", 0.3), self.assertRaisesRegex(ad.AutodeployError, "another fetch of shop's"):
            self.tree(self.one)
        helper[0].kill()
        helper[0].wait()
        self.is_whole()

    def test_a_repository_that_never_comes_is_asked_for_less_and_less(self):
        cache = ad.cache_of(self.ctx, "shop")
        limits, now = [], [time.time()]

        def slow(ctx, *a, timeout=0, **kw):
            if "fetch" in a:
                limits.append(timeout)
                raise ad.AutodeployError("git fetch did not end") from subprocess.TimeoutExpired("git", timeout)
            return ""
        with mock.patch.object(ad, "_git", slow), mock.patch.object(srccache.clock.time, "time", lambda: now[0]):
            for minute in range(24 * 60):
                now[0] += 60
                with self.assertRaises(ad.AutodeployError):
                    cache.fetch("x", "a:b")
                if (mark := cache.slow).stat().st_mtime > now[0] or limits and len(limits) > getattr(self, "seen", 0):
                    self.seen = len(limits)
                    os.utime(mark, (now[0], now[0]))                        # written now, by the clock of this test
        self.assertEqual(limits, [300, 900, 900, 900, 900])                 # in a day
        cache.at_once()
        with mock.patch.object(ad, "_git", slow), self.assertRaises(ad.AutodeployError):
            cache.fetch("x", "a:b")
        self.assertEqual(len(limits), 6)

    def test_two_at_once_take_turns(self):
        self.is_whole()
        cache, seen = ad.cache_of(self.ctx, "shop"), []
        with cache._turn():
            t = threading.Thread(target=lambda: seen.append(self.tree(self.one)))
            t.start()
            time.sleep(0.4)
            self.assertEqual(seen, [])
        t.join(20)
        self.assertEqual(len(seen), 1)


class Damaged(Sources):
    def lose(self, f: Path) -> None:
        """What a power cut leaves of a file nothing waited for: the name."""
        f.chmod(0o600)
        f.write_bytes(b"")

    def test_a_cache_that_lost_a_file_is_fetched_anew(self):
        """Without its directory a Dockerfile is not missing: up to 0.26 that was the answer, and the build was over."""
        self.cfg["dockerfile"] = "web/Dockerfile"
        self.one = self.commit({"web/Dockerfile": "FROM scratch\n# web\n"})
        for name in ("HEAD", "HEAD^{tree}", "HEAD:web", "HEAD:web/index.html", "HEAD:web/Dockerfile"):
            for later in (False, True):                 # the commit it has, and one that comes after
                with self.subTest(name, later=later):
                    self.said.clear()
                    self.is_whole()
                    self.lose(self.object(name))
                    if later:
                        self.one = self.commit({"notes.txt": f"{name}\n{time.time()}\n"})
                    self.assertGreater(self.tar(self.one), 1000)
                    self.is_whole()
                    self.assertEqual({k for k, _ in self.said} | {"autodeploy.cache_remade"}, {"autodeploy.cache_remade"})

    def test_a_lost_file_of_the_app_is_said(self):
        self.is_whole()
        self.lose(self.object("HEAD:web/index.html"))
        self.tar(self.one)
        self.assertEqual([(k, v["app"]) for k, v in self.said], [("autodeploy.cache_remade", "shop")])
        self.assertIn("is empty", self.said[0][1]["why"])

    def test_a_branch_where_another_one_had_its_name(self):
        """`fix` is gone from the repository, `fix/login` is new: in the cache the first is still in the way."""
        self.g("branch", "fix")
        ad.head_of(self.ctx, "shop", self.cfg, "refs/heads/fix", "refs/build/fix", self.one, "fix")
        self.g("branch", "-D", "fix")
        self.g("branch", "fix/login")
        ad.head_of(self.ctx, "shop", self.cfg, "refs/heads/fix/login", "refs/build/fix/login", self.one, "fix/login")
        self.assertTrue(gittrust.DAMAGE.search("git fetch failed: error: some local refs could not be updated; try running"), "all that git 2.56 says of it")

    def test_what_is_wrong_elsewhere_leaves_the_cache(self):
        self.is_whole()
        (self.cache / "the-old-one").touch()
        with self.assertRaisesRegex(ad.AutodeployError, "moved while fetching"):
            self.tree("c" * 40)
        with self.assertRaises(ad.AutodeployError):
            ad.tree_of(self.ctx, "shop", {**self.cfg, "repo": str(self.t / "gone")}, self.one)
        self.cfg["dockerfile"] = "other/Dockerfile"
        with self.assertRaisesRegex(bd.BuildError, "there is no other/Dockerfile"):
            self.tar(self.one)
        self.assertTrue((self.cache / "the-old-one").exists())
        self.assertEqual(self.said, [])

    def test_a_repository_that_is_damaged_itself_is_said(self):
        self.lose(self.src / ".git" / "objects" / self.one[:2] / self.one[2:])
        with self.assertRaisesRegex(ad.AutodeployError, "git fetch failed"):
            self.tree(self.one)


class Housekeeping(Sources):
    def test_git_tidies_in_the_turn(self):
        """What a fetch starts for it in the background ends with the unit: the cache only ever grew."""
        self.is_whole()
        for i in range(30):                                     # git counts one directory: above 27 files there it tidies
            (self.cache / "objects" / "17").mkdir(exist_ok=True)
            (self.cache / "objects" / "17" / f"{i:038x}").write_bytes(b"x")
        seen = []
        with mock.patch.object(ad, "_git", side_effect=lambda ctx, *a, _real=ad._git, **kw: (seen.append(a), _real(ctx, *a, **kw))[1]):
            self.is_whole()
        self.assertIn("gc", [w for a in seen for w in a])
        self.assertTrue(all("--no-auto-gc" in a for a in seen if "fetch" in a))

    def test_one_that_cannot_be_tidied_is_fetched_anew(self):
        self.is_whole()
        (self.cache / "the-old-one").touch()
        real = ad._git

        def full(ctx, *a, **kw):
            if "gc" in a:
                raise ad.AutodeployError("git gc did not end within 120 seconds")
            return real(ctx, *a, **kw)
        with mock.patch.object(ad, "_git", full):
            self.is_whole()
        self.assertFalse((self.cache / "the-old-one").exists())


class Disconnected(Sources):
    def test_the_source_of_an_app_that_is_gone_goes(self):
        """Root's cache, and the one Bridge's view of a recipe made; the broker's tree can hold a link instead of either."""
        ours, brokers = self.cache.parent, Path(self.ctx.state) / "autodeploy" / "src"
        for d in (ours, brokers):
            for app in ("shop", "old"):
                (d / f"{app}.git" / "objects").mkdir(parents=True)
                (d / f"{app}.turn").touch()
        (ours / "old.slow").write_text("300")
        outside = self.t / "outside"
        (outside / "state.git").mkdir(parents=True)
        kept = ["github-deployments.json", "history.jsonl", "last_run.json", "old.previews.json", "shop.json"]
        for name in (*kept, "old.json"):
            (brokers.parent / name).write_text("{}")
        (brokers.parent / "link.json").symlink_to(outside / "record.json")
        (outside / "record.json").write_text("{}")
        records = self.t / "builds" / "records"
        records.mkdir(parents=True)
        builds = [{"id": "2", "state": "failed"}, {"id": "1", "state": "ok"}]
        for app in ("shop", "old"):
            (records / f"{app}.json").write_text(json.dumps(builds))
        (brokers / "linked.git").symlink_to(outside / "state.git")
        with mock.patch.object(ad.safefs, "UNTRUSTED", {Path(self.ctx.state)}):
            for _ in range(2):
                ad.forget(self.ctx, {"shop"})
                self.assertEqual(sorted(f.name for f in ours.iterdir()), ["shop.git", "shop.turn"])
                self.assertEqual(sorted(f.name for f in brokers.iterdir()), ["linked.git", "shop.git", "shop.turn"])
                self.assertEqual(self.said, [("autodeploy.source_removed", {"app": "old"})] * 2)
                self.assertEqual(sorted(f.name for f in brokers.parent.iterdir()), [*kept[:3], "old.previews.json", "shop.json", "src"], "what became of its last push")
                self.assertEqual([bd.records(self.ctx, app) for app in ("shop", "old")], [builds, builds[1:]], "its commit is tried again, and an image that is there is used")
            shutil.rmtree(brokers)
            brokers.symlink_to(outside)
            ad.forget(self.ctx, set())
        self.assertTrue((outside / "state.git").is_dir() and (outside / "record.json").is_file())
        self.assertEqual(list(ours.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
