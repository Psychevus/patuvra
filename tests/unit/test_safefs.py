"""Writes below a tree someone else can write (pctl/safefs.py, Review #8 R8-12): a link anywhere below the tree is
refused at the moment of the open, not at a check before it, and the build worker's writes in the build tree go
through it. The builder tests fail on 0.20.0, where the build tree had no check at all."""
from __future__ import annotations

import itertools
import os
import shutil
import sys
import tempfile
import types
import unittest
import unittest.mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "pctl"))
import builder  # noqa: E402
import pctl  # noqa: E402
import safefs  # noqa: E402


class Base(unittest.TestCase):
    def setUp(self):
        self.t = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.t, True)
        self.tree = self.t / "tree"
        self.outside = self.t / "outside"
        self.tree.mkdir()
        self.outside.mkdir()


class DockersOwn(Base):
    def test_an_empty_directory_that_docker_made_goes_and_nothing_else(self):
        uid = os.getuid() or 100_000                      # root gives it away; anybody else is the root of the containers here
        make = lambda *names: [(self.tree / n).mkdir() or os.chown(self.tree / n, uid, -1) for n in names]          # noqa: E731
        with unittest.mock.patch.object(safefs, "UNTRUSTED", [self.tree]):
            make("empty", "full", "full/inside")
            self.assertTrue(safefs.not_dockers(self.tree / "empty", uid))
            self.assertFalse((self.tree / "empty").exists())
            self.assertFalse(safefs.not_dockers(self.tree / "full", uid), "something is in it")
            self.assertTrue(safefs.not_dockers(self.tree / "full" / "inside", uid) and safefs.not_dockers(self.tree / "full", uid))
            make("mine")
            self.assertFalse(safefs.not_dockers(self.tree / "mine", uid + 1), "another's")
            self.assertFalse(safefs.not_dockers(self.tree / "mine", 0), "without a user namespace it is root's, as it should be")
            (self.tree / "link").symlink_to(self.outside); (self.tree / "file").write_text("x"); (self.outside / "d").mkdir(); os.chown(self.outside / "d", uid, -1)
            for x in ("link", "file", "nothing", "link/d", "nothing/there"):
                self.assertFalse(safefs.not_dockers(self.tree / x, os.lstat(self.tree / "file").st_uid if x == "file" and os.getuid() else uid), x)
            self.assertTrue((self.outside / "d").is_dir() and (self.tree / "mine").is_dir() and (self.tree / "file").exists())


class Links(Base):
    def test_a_link_in_the_middle_is_refused(self):
        (self.tree / "logs").symlink_to(self.outside)
        with self.assertRaises(safefs.LinkRefused):
            safefs.write_atomic(self.tree / "logs" / "a" / "x.log", "x", [self.tree])
        with self.assertRaises(safefs.LinkRefused):
            safefs.fopen(self.tree / "logs" / "x.log", "ab", [self.tree])
        self.assertEqual(list(self.outside.iterdir()), [])

    def test_a_link_as_the_file_is_refused(self):
        (self.tree / "x.json").symlink_to(self.outside / "target")
        with self.assertRaises(safefs.LinkRefused):
            safefs.fopen(self.tree / "x.json", "w", [self.tree])
        self.assertFalse((self.outside / "target").exists())

    def test_an_atomic_replace_replaces_a_link_and_never_writes_through_it(self):
        (self.tree / "x.json").symlink_to(self.outside / "target")
        safefs.write_atomic(self.tree / "x.json", "new", [self.tree])
        self.assertFalse((self.tree / "x.json").is_symlink())
        self.assertEqual((self.tree / "x.json").read_text(), "new")
        self.assertFalse((self.outside / "target").exists())

    def test_a_directory_swapped_for_a_link_after_it_was_opened_is_not_followed(self):
        """The race R7-2's check-then-open lost: the walk holds the directory it opened, not its name."""
        d = self.tree / "apps"
        d.mkdir()
        fd = safefs.open_dir(d, [self.tree])
        try:
            os.rename(d, self.tree / "apps.old")
            d.symlink_to(self.outside)
            nfd = os.open("x", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600, dir_fd=fd)
            os.close(nfd)
        finally:
            os.close(fd)
        self.assertTrue((self.tree / "apps.old" / "x").exists())
        self.assertEqual(list(self.outside.iterdir()), [])

    def test_a_hard_link_is_neither_appended_to_nor_truncated(self):
        victim = self.tree / "victim"          # same filesystem; outside the broker's mounts link() fails (EXDEV)
        victim.write_text("keep\n")
        os.link(victim, self.tree / "events.jsonl")
        for how in ("ab", "wb"):
            with self.assertRaises(safefs.LinkRefused):
                safefs.fopen(self.tree / "events.jsonl", how, [self.tree])
        self.assertEqual(victim.read_text(), "keep\n")

    def test_outside_the_trees_it_is_an_ordinary_write(self):
        safefs.write_atomic(self.outside / "a" / "b.txt", "ok", [self.tree])
        self.assertEqual((self.outside / "a" / "b.txt").read_text(), "ok")

    def test_pctl_writes_refuse_a_link_in_a_registered_tree(self):
        pctl._UNTRUSTED_TREES.add(self.tree)
        self.addCleanup(pctl._UNTRUSTED_TREES.discard, self.tree)
        (self.tree / "apps").symlink_to(self.outside)
        with self.assertRaises(pctl.PctlError):
            pctl.write_atomic(self.tree / "apps" / "x.json", "{}")
        with self.assertRaises(pctl.PctlError):
            pctl.append_jsonl(self.tree / "apps" / "events.jsonl", {"a": 1})
        self.assertEqual(list(self.outside.iterdir()), [])


class WhichTree(unittest.TestCase):
    """tree_of decides whether links are refused on a path: the same answer as the plain definition, for every path."""

    @staticmethod
    def plain(path, trees):
        """The definition: the longest of the trees that is the path or one of its parents."""
        p = Path(os.path.abspath(path))
        held = [Path(t) for t in trees if p == Path(t) or Path(t) in p.parents]
        return max(held, key=lambda t: len(t.parts), default=None)

    def test_the_same_answer_as_the_definition(self):
        names = ["a", "ab", "a b", "b", "..", ".", "a.b"]
        paths = [Path("/")] + [Path("/", *c) for n in (1, 2, 3, 4) for c in itertools.product(names, repeat=n)]
        for trees in ([], ["/"], ["/a"], ["/a", "/a/b"], ["/a/b", "/a"], ["/ab", "/a/ab"], ["/a", "/a/b/a", "/b"]):
            for p in paths:
                self.assertEqual(safefs.tree_of(p, {Path(t) for t in trees}), self.plain(p, trees), (p, trees))

    def test_a_name_that_only_begins_like_the_tree_is_outside(self):
        self.assertIsNone(safefs.tree_of("/srv/paas-old/x", {"/srv/paas"}))
        self.assertEqual(safefs.tree_of("/srv/paas/x", {"/srv/paas/"}), Path("/srv/paas"))

    def test_two_slashes_at_the_front_are_one(self):
        """os.path.abspath keeps them, so the path was in no tree and its links were followed."""
        self.assertEqual(safefs.tree_of("//srv/paas/x", {"/srv/paas"}), Path("/srv/paas"))
        with tempfile.TemporaryDirectory() as t:
            os.symlink("/etc", f"{t}/link")
            with self.assertRaises(safefs.LinkRefused):
                os.close(safefs.open_dir(f"/{t}/link/x", {t}))


class BuildTree(Base):
    """Others write /var/lib/paas-build (the build VM's user; the console broker up to 0.23); the build worker (root)
    writes there all the time."""

    def setUp(self):
        super().setUp()
        self.ctx = types.SimpleNamespace(p={"build_dir": str(self.tree)})
        self.P = builder.Paths(self.ctx)

    def test_the_build_tree_is_registered(self):
        self.assertIn(Path(os.path.abspath(self.tree)), builder._TREES)

    def test_a_record_through_a_planted_link_is_refused(self):
        self.P.records.symlink_to(self.outside)
        with self.assertRaises(OSError):
            builder._write(self.P.records / "shop.json", [{"id": "b1"}])
        self.assertEqual(list(self.outside.iterdir()), [])

    def test_a_build_log_through_a_planted_link_is_refused(self):
        (self.P.logs / "shop").mkdir(parents=True)
        (self.P.logs / "shop" / "b1.log").symlink_to(self.outside / "crontab")
        with self.assertRaises(OSError):
            safefs.fopen(self.P.logs / "shop" / "b1.log", "ab", builder._TREES)
        self.assertFalse((self.outside / "crontab").exists())

    def test_the_worker_lock_is_not_opened_through_a_link(self):
        (self.tree / "worker.lock").symlink_to(self.outside / "lock")
        with self.assertRaises(OSError):
            with builder.worker_lock(self.P, wait=False):
                pass
        self.assertFalse((self.outside / "lock").exists())


if __name__ == "__main__":
    unittest.main()
