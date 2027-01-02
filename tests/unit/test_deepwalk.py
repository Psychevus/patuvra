"""A walk through what an app wrote (pctl/deepwalk.py): as deep as an app likes, with two descriptors, past nothing without a word."""
import os
import random
import resource
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import asroot  # noqa: E402
import backuprun  # noqa: E402
import deepwalk  # noqa: E402
import livecopy  # noqa: E402
import newvolumes  # noqa: E402
import openrepo  # noqa: E402


def dig(top: Path, levels: int, last: bytes = b"") -> None:
    """Directories one in the other, and a file in the last one, as a program makes them: from one to the next."""
    fd = os.open(top, os.O_RDONLY)
    try:
        for _ in range(levels):
            os.mkdir("d", dir_fd=fd)
            below = os.open("d", os.O_RDONLY, dir_fd=fd)
            os.close(fd)
            fd = below
        with os.fdopen(os.open("f", os.O_WRONLY | os.O_CREAT, 0o644, dir_fd=fd), "wb") as f:
            f.write(last)
    finally:
        os.close(fd)


class Walk(unittest.TestCase):
    def setUp(self):
        self.t = Path(tempfile.mkdtemp())
        self.addCleanup(subprocess.run, ["rm", "-rf", "--", str(self.t)], check=False)       # shutil.rmtree calls itself for each level too

    def test_it_finds_what_fwalk_finds(self):
        rnd = random.Random(3)
        for _ in range(150):
            d = self.t.joinpath(*(rnd.choice("abc") for _ in range(rnd.randrange(1, 7))))
            d.mkdir(parents=True, exist_ok=True)
            (d / rnd.choice("xyz")).write_text("1")
        os.symlink(self.t / "a", self.t / "link")

        def seen(it):
            out = {}
            for path, dirs, rest, fd in it:
                self.assertTrue(os.path.samestat(os.fstat(fd), os.stat(path)))
                out[path] = sorted(dirs + rest)
                dirs[:] = sorted(d for d in dirs if d != "c")
            return list(out.items())
        was = seen(os.fwalk(str(self.t)))
        self.assertGreater(len(was), 25)
        self.assertEqual(seen(deepwalk.walk(str(self.t))), was)
        fd = os.open(self.t, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        self.assertEqual(sorted(p for p, *_ in deepwalk.walk(".", dir_fd=fd)), sorted(p for p, *_ in os.fwalk(".", dir_fd=fd)))

    def test_deeper_than_the_interpreter_may_call_itself(self):
        dig(self.t, 1500, b"SQLite format 3\0" + bytes(5000))
        limits = resource.getrlimit(resource.RLIMIT_NOFILE)
        self.addCleanup(resource.setrlimit, resource.RLIMIT_NOFILE, limits)
        resource.setrlimit(resource.RLIMIT_NOFILE, (min(limits[0], 100), limits[1]))
        over = []
        n = sum(len(rest) for _, _, rest, _ in deepwalk.walk(str(self.t), over=over))
        self.assertEqual((n, over), (1, []))
        last = str(self.t / "/".join(["d"] * 1500) / "f")
        self.assertEqual(list(backuprun.file_manifest([str(self.t)])), [last])
        self.assertEqual([rel for _, rel, _ in livecopy.find([str(self.t)])], [os.path.relpath(last, self.t)])
        with open(self.t / "tar", "wb+") as f:
            files, _, odd = openrepo.pack(f, str(self.t / "d"))
        self.assertEqual((files, odd), (1, []))

    @asroot.needed("changes owners")
    def test_a_volume_gets_its_owner_however_deep_it_is(self):
        dig(self.t, 1200)
        self.assertEqual(newvolumes.own(str(self.t), 1234, 1234), 1202)

    def test_what_no_path_can_name_is_named(self):
        dig(self.t, 2500)
        over = []
        n = sum(1 for _ in deepwalk.walk(str(self.t), over=over))
        self.assertGreater(n, 1800)
        self.assertEqual(len(over), 1)
        self.assertTrue(over[0].startswith(str(self.t)))
        with open(self.t / "tar", "wb+") as f:
            odd = openrepo.pack(f, str(self.t / "d"))[2]
        self.assertEqual(len(odd), 1)
        self.assertIn("deeper than a path can name", odd[0])

    def test_a_directory_that_is_moved_while_it_is_read(self):
        """`..` of it is another one then, outside of the tree even: the walk goes on where it was, and never there."""
        outside = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, outside)
        (outside / "secret").mkdir()
        for x in ("a/in/deep", "b", "c"):
            (self.t / x).mkdir(parents=True)
        for moved, to, rest in (("a/in", "gone", ["a", "a/in", "a/in/deep", "b", "c"]), ("a", "gone", ["a", "a/in", "a/in/deep", "b", "c"])):
            with self.subTest(moved=moved):
                seen = []
                for path, dirs, _rest, _fd in deepwalk.walk(str(self.t)):
                    dirs.sort()
                    seen.append(os.path.relpath(path, self.t))
                    if seen[-1] == "a/in/deep":
                        os.rename(self.t / moved, outside / to)
                self.assertEqual(seen, [".", *rest])
                os.rename(outside / to, self.t / moved)

    def test_one_that_another_took_the_place_of(self):
        for x in ("a/in/deep", "a/z", "b"):
            (self.t / x).mkdir(parents=True)
        seen = []
        for path, dirs, _rest, _fd in deepwalk.walk(str(self.t)):
            dirs.sort()
            seen.append(os.path.relpath(path, self.t))
            if seen[-1] == "a/in":
                os.rename(self.t / "a", self.t / "was")
                os.rename(self.t / "was/in", self.t / "in")
                (self.t / "a/z").mkdir(parents=True)
        self.assertEqual(seen, [".", "a", "a/in", "a/in/deep", "b"], "what is left of the first `a` has another name now, and the second one was not listed")

    def test_nothing_stays_open(self):
        (self.t / "a/b").mkdir(parents=True)
        was = len(os.listdir("/proc/self/fd"))
        for _ in deepwalk.walk(str(self.t)):
            break
        with self.assertRaises(FileNotFoundError):
            next(deepwalk.walk(str(self.t / "none")))
        list(deepwalk.walk(str(self.t)))
        self.assertEqual(len(os.listdir("/proc/self/fd")), was)


class Everywhere(unittest.TestCase):
    def test_nobody_walks_an_apps_files_with_fwalk(self):
        """The rest of the platform walks through its own files."""
        found = [f.name for f in sorted((ROOT / "pctl").glob("*.py")) if "os.fwalk(" in f.read_text()]
        self.assertEqual(found, [])


if __name__ == "__main__":
    unittest.main()
