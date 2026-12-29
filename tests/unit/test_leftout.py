"""What a build on this server gets of a repository, and what is said of the rest (R14-344); and what a look at one downloads (R14-345)."""
import os
import subprocess
import sys
import tarfile
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "pctl"), str(ROOT / "tests" / "unit")]
import builder as bd  # noqa: E402
import leftout  # noqa: E402
import onboarding as ob  # noqa: E402
import pctl  # noqa: E402
from test_builder import ctx_in, job  # noqa: E402

LFS = "version https://git-lfs.github.com/spec/v1\noid sha256:4d7a214614ab2935c943f9e0ff69d22eadbb8f32b1258daaa5e2ca24d17e2393\nsize 12345\n"


class Repo(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.t = Path(t.name)
        self.env = {"PATH": "/usr/bin:/bin", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1", "HOME": str(self.t)}

    def git(self, *a, at="w") -> str:
        return subprocess.run(["git", "-C", str(self.t / at), "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", *a],
                              check=True, capture_output=True, text=True, env=self.env).stdout.strip()

    def commit(self, files: dict, modules=(), at="w") -> str:
        for rel, text in files.items():
            (self.t / at / rel).parent.mkdir(parents=True, exist_ok=True)
            (self.t / at / rel).write_bytes(text if isinstance(text, bytes) else text.encode())
        self.git("init", "-q", "-b", "main", at=at)
        self.git("add", "-A", at=at)
        for path in modules:                     # what `git submodule add` puts in a commit
            self.git("update-index", "--add", "--cacheinfo", f"160000,{'ab' * 20},{path}", at=at)
        self.git("commit", "-qm", "x", at=at)
        return self.git("rev-parse", "HEAD", at=at)

    def left(self, at="w"):
        return leftout.of(["git", "-C", str(self.t / at)], self.env, "HEAD")


class Said(Repo):
    def test_a_commit_that_has_all_of_its_files(self):
        self.commit({"a.txt": "x", ".gitattributes": "*.png -text\n", "notes.md": "how a pointer begins:\n" + LFS})
        self.assertEqual(self.left(), [])

    def test_submodules(self):
        self.commit({"index.html": "x"}, ["themes/ananke"])
        self.assertEqual(self.left(), ["themes/ananke: a Git submodule, whose folder is empty in a build on this server"])
        self.commit({"b": "x"}, [f"lib/{i}" for i in range(5)])
        self.assertEqual(self.left(), ["lib/0, lib/1, lib/2 and 2 more: Git submodules, whose folders are empty in a build on this server"])

    def test_files_in_lfs(self):
        """By what they are, not by the rule alone: a file from before the rule has its contents."""
        self.commit({".gitattributes": "*.txt text\n", "site/.gitattributes": "*.png filter=lfs diff=lfs merge=lfs -text\n", "site/logo.png": LFS, "site/own.png": b"\x89PNG", "site/empty.png": ""})
        self.assertEqual(self.left(), ["site/logo.png: in Git LFS, of which a build on this server has the pointer only, not the contents"])
        self.commit({"site/b.png": LFS, "site/c\n.png": LFS.replace("12345", "1")})          # one pointer in two places
        self.assertEqual(self.left(), ["site/b.png, site/c?.png, site/logo.png: in Git LFS, of which a build on this server has the pointers only, not the contents"])

    def test_both(self):
        self.commit({".gitattributes": "*.png filter=lfs\n", "a.png": LFS}, ["theme"])
        self.assertEqual([x.split(":")[0] for x in self.left()], ["theme", "a.png"])

    def test_a_note_is_no_reason_to_fail(self):
        (self.t / "none").mkdir()
        self.assertEqual(self.left("none"), [])
        with mock.patch.object(leftout.subprocess, "run", side_effect=subprocess.TimeoutExpired("git", 60)):
            self.assertEqual(self.left("none"), [])


class Built(Repo):
    def ctx_job(self, files, modules=()):
        commit = self.commit(files, modules)
        j = job()
        return ctx_in(self.t), {**j, "commit": commit, "tree": self.git("rev-parse", "HEAD^{tree}"), "cfg": {**j["cfg"], "repo": str(self.t / "w"), "git": None}}

    def test_every_file_of_the_commit_is_there(self):
        """`git archive` leaves out what `export-ignore` names: the Dockerfile, and the tests of the check stage."""
        ctx, j = self.ctx_job({"Dockerfile": "FROM scratch\n", "tests/a.py": "x", "notes/a.md": "x", ".gitattributes": "/tests export-ignore\nDockerfile export-ignore\n*.txt export-subst\n", "v.txt": "$Format:%H$"})
        for _ in range(2):
            self.assertIsNone(bd.source_tar(ctx, "shop", j, self.t / "s.tar"))
            with tarfile.open(self.t / "s.tar") as tf:
                self.assertEqual(sorted(m.name for m in tf if m.isfile()), ["src/.gitattributes", "src/Dockerfile", "src/notes/a.md", "src/tests/a.py", "src/v.txt"])
                self.assertEqual(tf.extractfile("src/v.txt").read().decode(), j["commit"], "what a version is read from where there is no .git")

    def build(self, error, files, modules=()):
        ctx, j = self.ctx_job(files, modules)
        with mock.patch.object(bd, "isolation", lambda c: "container"), mock.patch.object(bd, "ctr_stop"), mock.patch.object(bd, "mem_available_mb", lambda: 9 ** 9), \
                mock.patch.object(bd, "_container_build", side_effect=error):
            rec = bd.build(pctl, ctx, j)
        return rec, Path(rec["log"]).read_text()

    def dockerfile_fails(self, ctx, P, job, src, img, log, timeout, step):
        step("container", 0, "the Dockerfile build")
        log.write(b"ERROR: failed to solve: " + b"x" * 400 + b"\n")
        log.flush()
        raise bd.BuildError("exit 1")

    def test_the_log_begins_with_it_and_a_failure_ends_with_it(self):
        rec, log = self.build(self.dockerfile_fails, {"Dockerfile": "FROM scratch\n"}, ["themes/ananke"])
        note = "themes/ananke: a Git submodule, whose folder is empty in a build on this server"
        self.assertEqual(rec["left_out"], [note])
        self.assertIn(f"\nNote: {note} (docs/autodeploy.md)\n", log)
        self.assertTrue(rec["detail"].startswith("the Dockerfile build: ERROR: failed to solve: xxx"), rec["detail"])
        self.assertTrue(rec["detail"].endswith(f"x ({note})"), rec["detail"])
        self.assertEqual(len(rec["detail"]), 300)

    def test_nothing_is_said_where_nothing_is_missing_or_it_is_not_why(self):
        rec, log = self.build(self.dockerfile_fails, {"Dockerfile": "FROM scratch\n"})
        self.assertNotIn("left_out", rec)
        self.assertNotIn("Note:", log)
        rec, log = self.build(bd.BuildError("no BuildKit here"), {"Dockerfile": "FROM scratch\n"}, ["theme"])
        self.assertEqual(rec["detail"], "starting the build container: no BuildKit here")


class LookedAt(Repo):
    """Before an app is added its repository is fetched without the large files (onboarding.py)."""
    def clone(self):
        self.git("config", "uploadpack.allowFilter", "true")
        self.git("config", "uploadpack.allowAnySHA1InWant", "true")
        root = ob._clone(f"file://{self.t}/w", "", self.t, {"GIT_ALLOW_PROTOCOL": "file"}, ["-c", "protocol.file.allow=always"])
        self.addCleanup(ob.cleanup, root)
        return root

    def test_large_files_stay_where_they_are(self):
        """Asked for its size git fetched each one, whole and by itself: a repository of photos took longer than the minute that it had."""
        self.commit({"package.json": '{"name": "x"}', "a/b/c.txt": "deep\n", "empty": "", "photo.jpg": os.urandom(600_000), "run.sh": "#!/bin/sh\n", "two.txt": "deep\n"})
        root = self.clone()
        self.assertEqual({str(p.relative_to(root)): p.read_bytes() for p in root.rglob("*") if p.is_file() and ".git" not in p.parts},
                         {"package.json": b'{"name": "x"}', "a/b/c.txt": b"deep\n", "empty": b"", "run.sh": b"#!/bin/sh\n", "two.txt": b"deep\n"})
        self.assertLess(sum(p.stat().st_size for p in (root / ".git").rglob("*") if p.is_file()), 300_000)

    def test_the_limits(self):
        self.commit({f"f{i}": str(i) * 100 for i in range(9)} | {"node_modules/x.js": "x"})
        root = self.clone()
        self.assertFalse((root / "node_modules").exists())
        for limit, files in (({"max_files": 4}, 4), ({"budget": 350}, 3), ({"max_file": 99}, 0)):
            dst = self.t / f"d{files}"
            subprocess.run(["cp", "-r", str(root / ".git"), str(self.t / "g")], check=True)
            dst.mkdir()
            os.rename(self.t / "g", dst / ".git")
            ob._materialise(["git"], dst, self.env, **limit)
            self.assertEqual(sum(1 for p in dst.iterdir() if p.is_file()), files, limit)

    def test_what_is_near_the_top_comes_first(self):
        """Up to 0.26 in the order of the alphabet: a repository of many files was full before its package.json, and "nothing says how to start it"."""
        self.commit({f"notes/a{i}/b/c.md": "x" * 100 for i in range(9)} | {"package.json": "{}", "src/index.js": "x", "zz/large.txt": "y" * 900})
        root = self.clone()
        for name, limit, there in (("n", {"max_files": 2}, {"package.json", "src/index.js"}), ("b", {"budget": 1010}, {"package.json", "src/index.js", "zz/large.txt", "notes/a0/b/c.md"})):
            dst = self.t / name
            dst.mkdir()
            subprocess.run(["cp", "-r", str(root / ".git"), str(dst / ".git")], check=True)
            ob._materialise(["git"], dst, self.env, **limit)
            self.assertEqual({str(p.relative_to(dst)) for p in dst.rglob("*") if p.is_file() and ".git" not in p.parts}, there)

    def test_a_site_may_be_all_that_is_there(self):
        """The clone left public/ and dist/ out: "no recipe fits" was said of a site whose build went well."""
        for n, (folder, more) in enumerate((("public", {"package.json": '{"scripts": {"build": "echo done"}}'}), ("public", {}), ("site", {}))):
            with self.subTest(folder=folder, more=more):
                self.commit({f"{folder}/index.html": "<h1>here</h1>", f"{folder}/pages/a.html": "a", **more})
                recipe = ob.analyze(self.clone())["recipe"]
                self.git("rm", "-qr", ".")
                self.assertRegex(recipe.get("label") or str(recipe), "served by Caddy")

    def test_finished_pages_come_after_all_sources_and_are_not_taken_for_code(self):
        self.commit({"public/a.js": "process.env.OF_A_BUNDLE", "dist/index.html": "x", "src/a/b/index.js": "process.env.OF_THE_APP", "package.json": "{}", "vendor/x.php": "x"})
        root = self.clone()
        self.assertFalse((root / "vendor").exists())
        self.assertEqual({"OF_THE_APP"}, {e["name"] for e in ob.analyze(root)["env"]})
        dst = self.t / "few"
        dst.mkdir()
        subprocess.run(["cp", "-r", str(root / ".git"), str(dst / ".git")], check=True)
        ob._materialise(["git"], dst, self.env, max_files=3)
        self.assertEqual({str(p.relative_to(dst)) for p in dst.rglob("*") if p.is_file() and ".git" not in p.parts}, {"package.json", "src/a/b/index.js", "dist/index.html"})

    def test_a_large_lockfile_is_fetched_by_itself(self):
        """Without it "no lockfile" was said of most large apps, and a project of pnpm or bun was taken for one of npm."""
        lock = os.urandom(600_000)
        self.commit({"package.json": '{"name": "x"}', "bun.lock": lock, "apps/web/yarn.lock": lock[1:], "a/b/c/yarn.lock": lock[2:], "photo.jpg": lock[3:], "node_modules/x/yarn.lock": lock[4:]})
        root = self.clone()
        self.assertEqual({str(p.relative_to(root)): p.read_bytes() for p in root.rglob("*") if p.is_file() and ".git" not in p.parts},
                         {"package.json": b'{"name": "x"}', "bun.lock": lock, "apps/web/yarn.lock": lock[1:]})
        self.assertTrue(any("bun" in e for e in ob.analyze(root)["recipe"].get("evidence", [])) or "bun" in str(ob.analyze(root)["package_manager"]))

    def test_no_file_is_fetched_without_a_limit(self):
        self.commit({"yarn.lock": os.urandom(600_000), "pnpm-lock.yaml": "x" * 5_000_000})
        with mock.patch.object(ob, "LOCK_MAX", 550_000):
            root = self.clone()
        self.assertEqual([(root / f).read_bytes() for f in ("yarn.lock", "pnpm-lock.yaml")], [b"", b""])        # its name says enough
        self.assertLess(sum(p.stat().st_size for p in (root / ".git").rglob("*") if p.is_file()), 1_200_000)
        with mock.patch.object(ob, "LOCKS", 1):
            self.assertEqual(sorted(p.name for p in self.clone().iterdir()), [".git", "pnpm-lock.yaml"])

    def test_what_cannot_be_read_is_said_and_removed(self):
        self.commit({"a": "x"})
        for error in (subprocess.TimeoutExpired("git", 60), OSError(28, "No space left on device")):
            with mock.patch.object(ob, "_materialise", side_effect=error), self.assertRaisesRegex(ob.SourceError, "could not read what was fetched"):
                self.clone()
        self.assertEqual(list(self.t.glob("paas-import-*")), [])

    def test_the_plan_names_what_a_build_here_will_not_have(self):
        self.commit({"Dockerfile": "FROM scratch\n", ".gitattributes": "*.jpg filter=lfs\n", "a.jpg": LFS, "large.txt": os.urandom(600_000)}, ["theme"])
        root = self.clone()
        a = {"left_out": ob.left_out(root)}
        self.assertEqual([x.split(":")[0] for x in a["left_out"]], ["theme", "a.jpg"])
        self.assertLess(sum(p.stat().st_size for p in (root / ".git").rglob("*") if p.is_file()), 300_000)
        plan = types.SimpleNamespace(src={"branch": "main"}, builds={"ok": True}, analysis=a, opts={}, here=True)
        said = [r for r in ob._Proposal.build_risks(plan) if r["level"] == "medium"]
        self.assertEqual([r["text"] for r in said], [f"{x} (docs/autodeploy.md)" for x in a["left_out"]])
        plan.analysis = {}
        self.assertEqual(len(ob._Proposal.build_risks(plan)), 1)


if __name__ == "__main__":
    unittest.main()
