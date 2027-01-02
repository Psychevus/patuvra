"""The files of a running app as they are at one moment (pctl/standstill.py): what a pass copies, what tells of a write, how long containers stand
still, and that they go on whatever happens."""
import contextlib
import json
import mmap
import errno
import os
import random
import shutil
import socket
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
import pctl  # noqa: E402
import standstill  # noqa: E402
import written  # noqa: E402
from test_deepwalk import dig  # noqa: E402
from test_openrepo import all_of, fill  # noqa: E402


class Base(unittest.TestCase):
    def setUp(self):
        self.t = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.t, ignore_errors=True)
        self.src, self.dst = self.t / "src", self.t / "dst"
        self.src.mkdir()
        self.dst.mkdir()

    def same(self):
        a, b = all_of(self.src), all_of(self.dst)
        self.assertEqual({k: v for k, v in a.items() if a[k] != b.get(k)}, {k: b.get(k) for k in a if a[k] != b.get(k)})
        self.assertEqual(set(a), set(b))


class Passes(Base):
    def test_everything_a_volume_holds(self):
        fill(self.src)
        t = standstill.Tree(str(self.src), str(self.dst))
        self.assertGreater(t.again(), 8)
        self.same()
        self.assertEqual((t.again(), t.copied), (0, 0), "nothing was written, so nothing is read again")
        self.assertLess((self.dst / "up/holes").stat().st_blocks * 512, 3 << 20)

    def test_what_was_written_in_between_is_brought_up_to_date_and_nothing_else_is_read(self):
        fill(self.src)
        (self.src / "large").write_bytes(b"L" * 3_000_000)
        t = standstill.Tree(str(self.src), str(self.dst))
        t.again()

        def another_directory():
            os.rename(self.src / "up", self.src / "x")
            (self.src / "other/deep").mkdir(parents=True)
            (self.src / "other/photo").write_text("of the other")
            os.rename(self.src / "other", self.src / "up")

        def same_size_same_time():
            st = (self.src / "null2").stat()
            (self.src / "null2").write_text("two")
            os.utime(self.src / "null2", ns=(st.st_atime_ns, st.st_mtime_ns))
        (self.src / "null2").write_text("0")
        t.again()
        changes = {
            "a file grows": lambda: (self.src / "null2").write_text("one"),
            "one of the same size and time": same_size_same_time,
            "a file goes": lambda: (self.src / "null2").unlink(),
            "a directory goes": lambda: (self.src / "up/deep/empty").rmdir(),
            "a file becomes a directory": lambda: ((self.src / "same").unlink(), (self.src / "same").mkdir()),
            "a directory becomes a file": lambda: ((self.src / "same").rmdir(), (self.src / "same").write_text("f")),
            "a link leads elsewhere": lambda: ((self.src / "link").unlink(), os.symlink("nowhere", self.src / "link")),
            "one gets a second name": lambda: os.link(self.src / "same", self.src / "same2"),
            "both names have other contents": lambda: (self.src / "same").write_text("both"),
            "the second name is a file of its own now": lambda: ((self.src / "same2").unlink(), (self.src / "same2").write_text("mine")),
            "only the mode": lambda: os.chmod(self.src / "same", 0o600),
            "only the directory's mode": lambda: os.chmod(self.src / "up", 0o700),
            "another directory by the same name": another_directory,
        }
        for what, do in changes.items():
            with self.subTest(what):
                do()
                self.assertGreater(t.again(), 0)
                if what != "another directory by the same name":       # the one it was has another name now, with all that is in it
                    self.assertLess(t.copied, 3_000_000, "the large one was not read again")
                self.same()
                self.assertEqual(t.again(), 0)

    def test_a_link_that_becomes_a_file_just_as_it_is_read(self):
        (self.src / "l").symlink_to("nowhere")
        real = os.readlink

        def late(name, **kw):
            (self.src / "l").unlink()
            (self.src / "l").write_text("a file now")
            return real(name, **kw)
        t = standstill.Tree(str(self.src), str(self.dst))
        with mock.patch.object(standstill.os, "readlink", late):
            t.again()
        t.again()
        self.same()

    def test_a_file_that_cannot_be_read_ends_the_copy(self):
        """A bad sector, say: a copy without that file would say nothing about it."""
        (self.src / "bad").write_text("x")
        real = os.open

        def bad(path, flags, *a, **kw):
            if path == "bad" and not flags & os.O_WRONLY:
                raise OSError(errno.EIO, "Input/output error", path)
            return real(path, flags, *a, **kw)
        with mock.patch.object(standstill.os, "open", bad), self.assertRaises(OSError) as why:
            standstill.Tree(str(self.src), str(self.dst)).again()
        self.assertEqual(why.exception.errno, errno.EIO)

    def test_two_names_of_one_file_stay_one_when_the_directory_of_the_first_is_renamed(self):
        for d in "bc":
            (self.src / d).mkdir()
        (self.src / "b/one").write_text("one file")
        os.link(self.src / "b/one", self.src / "c/two")
        t = standstill.Tree(str(self.src), str(self.dst))
        t.again()
        os.rename(self.src / "b", self.src / "a")                          # which does not touch the file itself
        t.again()
        self.same()

    def test_a_file_that_was_written_just_now_is_read_when_the_tick_is_over(self):
        """A second write in the same tick of the clock leaves the size and the times as they are: this way it is in the copy."""
        f = self.src / "f"
        f.write_text("1")
        st = f.stat()
        now = [st.st_mtime_ns + 1_000_000]
        with mock.patch.object(written.time, "time_ns", lambda: now[0]), mock.patch.object(written.time, "sleep") as slept:
            fd = os.open(f, os.O_RDONLY)
            try:
                written.now(fd)
                os.utime(f, ns=(st.st_atime_ns, now[0] + 10**15))             # a time to come: the other one still counts
                now[0] = os.fstat(fd).st_ctime_ns + 1_000_000
                written.now(fd)
            finally:
                os.close(fd)
        self.assertEqual(slept.call_count, 2)

    def deepest(self) -> int:
        return max(path.count("/") for path, *_ in os.walk(self.src)) - str(self.src).count("/")

    def test_a_number_that_is_given_again(self):
        """A file goes, and a directory gets its inode: most file systems give the lowest that is free."""
        (self.src / "a").write_text("a file")
        t = standstill.Tree(str(self.src), str(self.dst))
        t.again()
        (self.src / "a").unlink()
        (self.src / "a").mkdir()
        t.seen["a"] = ((self.src / "a").stat().st_ino, *t.seen["a"][1:])
        self.assertGreater(t.again(), 0)
        self.same()

    def test_too_deep_for_a_copy_in_passes(self):
        dig(self.src, 1200)
        got = standstill.take(None, None, [(str(self.src), str(self.dst))], None, 5)
        self.assertRegex(got["why"], r"^more than 200 directories lie one in the other: d/d/")
        self.assertEqual(len(standstill.look(str(self.src))), 1202)
        subprocess.run(["rm", "-rf", "--", str(self.src / "d")], check=True)

    def test_a_random_walk(self):
        """Any order of the things above, some of them while the pass runs: after a pass with nobody writing, the two are the same. No link in here leads
        to a file, so that nothing is ever written through one."""
        rnd = random.Random(7)
        t = standstill.Tree(str(self.src), str(self.dst))
        names = [f"{d}{n}" for d in ("", "a/", "a/b/", "c/") for n in "xyz"]

        def step():
            """One of them moved into another, again and again, gets deep: that is a test of its own."""
            p, q = (self.src / rnd.choice(names) for _ in range(2))
            with contextlib.suppress(OSError):
                do = rnd.randrange(8)
                if do < 3:
                    p.parent.mkdir(parents=True, exist_ok=True)
                    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644)
                    os.write(fd, bytes([rnd.randrange(256)]) * rnd.choice((0, 5, 5, 70_000)))
                    os.close(fd)
                elif do == 3:
                    p.unlink()
                elif do == 4:
                    if self.deepest() < 30:
                        os.rename(self.src / rnd.choice(("a", "a/b", "c", "x")), q)
                elif do == 5:
                    os.link(p, q, follow_symlinks=False)
                elif do == 6:
                    os.symlink("nowhere", p)
                else:
                    p.mkdir(parents=True)
        for _ in range(60):
            for _ in range(rnd.randrange(1, 12)):
                step()
            if rnd.random() < 0.5:
                stop = threading.Event()

                def go(stop=stop):
                    while not stop.is_set():
                        step()
                w = threading.Thread(target=go)
                w.start()
                try:
                    t.again()
                finally:
                    stop.set()
                    w.join()
            t.again(still=True)
            self.same()
            self.assertEqual(t.again(still=True), 0)

    def test_a_write_through_a_memory_map_shows(self):
        """Such a write changes the times only with the first one to a clean page. A page that was dirty all along changed without a trace."""
        # where a volume of Docker's is: a file in memory has no dirty pages, and one of an overlay does not show them
        disk = next((d for d in (tempfile.gettempdir(), "/var/tmp", "/var/lib/docker") if os.access(d, os.W_OK) and
                     subprocess.run(["stat", "-f", "-c", "%T", d], capture_output=True, text=True).stdout.strip() not in ("tmpfs", "overlayfs")), None)
        self.assertIsNotNone(disk, "this test needs a directory on a disk")
        disk = tempfile.TemporaryDirectory(dir=disk)
        self.addCleanup(disk.cleanup)
        self.src = Path(disk.name)
        f = self.src / "map"
        f.write_bytes(b"a" * 8192)
        with open(f, "r+b") as h, mmap.mmap(h.fileno(), 8192) as m:
            m[0] = 1
            was = standstill.look(str(self.src))
            m[0] = 2
            self.assertNotEqual(standstill.look(str(self.src), settled=True), was)
            t = standstill.Tree(str(self.src), str(self.dst))
            t.again()
            m[0] = 2
            self.assertEqual(t.again(), 1)
            m[0] = 3
            t.again(still=True)
            self.assertEqual((self.dst / "map").read_bytes()[0], 3)

    def test_a_link_in_the_place_of_a_directory_is_not_gone_through(self):
        outside = self.t / "outside"
        outside.mkdir()
        (outside / "key").write_text("root only")
        (self.src / "d").mkdir()
        (self.src / "d/key").write_text("of the app")
        real, done = os.open, []

        def swapped(path, flags, *a, **kw):
            if path == "d" and not done:
                done.append(os.rename(self.src / "d", self.t / "moved"))
                os.symlink(outside, self.src / "d")
            return real(path, flags, *a, **kw)
        with mock.patch.object(standstill.os, "open", swapped):
            standstill.Tree(str(self.src), str(self.dst)).again()
        self.assertEqual((len(done), (self.dst / "d/key").exists()), (1, False))

    def test_a_socket_has_no_copy_and_is_not_asked_for_again(self):
        with socket.socket(socket.AF_UNIX) as s:
            s.bind(str(self.src / "s"))
            t = standstill.Tree(str(self.src), str(self.dst))
            t.again()
            self.assertEqual(t.again(), 0)
        self.assertEqual(list(self.dst.iterdir()), [])

    def test_time_is_up(self):
        for i in range(50):
            (self.src / str(i)).write_text("x")
        with self.assertRaises(standstill.Late):
            standstill.Tree(str(self.src), str(self.dst)).again(time.monotonic() - 1)


class Moment(Base):
    """take(): an app that writes two files in step. At any one moment the second is the first, or one behind."""
    def setUp(self):
        super().setUp()
        self.stands, self.said, self.stop, self.ids = threading.Event(), [], threading.Event(), ["c1", "c2"]
        self.turn = threading.Lock()
        self.p = types.SimpleNamespace(run=self.docker, iso=lambda *a: pctl.iso(), fmt_bytes=pctl.fmt_bytes, redact=str, PctlError=pctl.PctlError,
                                       locked=lambda ctx, **kw: contextlib.nullcontext())
        self.fails = ""

    def docker(self, argv, **kw):
        self.said.append(argv[1:])
        if argv[1] == self.fails:
            raise pctl.PctlError("no such container")
        with self.turn:                                    # a write that has begun ends first: this stand-in stops between two of them
            (self.stands.set if argv[1] == "pause" else self.stands.clear)()
        return types.SimpleNamespace(returncode=0, stdout="")

    def app(self, files: int = 300):
        def write(name: str, n: int) -> None:
            while True:
                with self.turn:
                    if not self.stands.is_set():
                        (self.src / name).write_text(str(n))
                        return
                if self.stop.wait(0.001):
                    return

        def goes():
            n = 0
            while not self.stop.is_set():
                n += 1
                write(f"a{n % files}", n)
                write("z", n)
        w = threading.Thread(target=goes)
        w.start()
        self.addCleanup(w.join)
        self.addCleanup(self.stop.set)
        time.sleep(0.2)

    def take(self, limit=5.0, users=None):
        return standstill.take(self.p, None, [(str(self.src), str(self.dst))], users or (lambda: list(self.ids)), limit)

    def last(self) -> int:
        return max(int(f.read_text() or 0) for f in self.dst.glob("a*"))

    def test_an_app_that_writes_stands_still_for_a_moment(self):
        self.app()
        got = self.take()
        self.assertEqual(set(got), {"at", "paused_s"})
        self.assertLess(got["paused_s"], 2)
        self.assertEqual(self.said, [["pause", "c1", "c2"], ["unpause", "c1", "c2"]])
        self.assertIn(self.last() - int((self.dst / "z").read_text()), (0, 1))

    def test_one_that_does_not_write_is_not_stopped(self):
        fill(self.src)
        self.assertEqual(self.take()["paused_s"], 0)
        self.assertEqual(self.said, [])
        self.same()

    def test_how_long_it_takes_is_without_what_only_a_look_at_a_running_app_waits_for(self):
        """Each file that was written this very moment is waited for, 20 ms: three hundred of them are six seconds, and none of them while it stands still."""
        self.app()
        with mock.patch.object(written, "now", lambda fd, real=written.now: (time.sleep(0.005), real(fd))[1]):
            got = self.take(limit=1)
        self.assertEqual(set(got), {"at", "paused_s"}, got)
        self.assertLess(got["paused_s"], 1)

    def test_what_would_take_too_long_is_not_begun(self):
        self.app()
        with mock.patch.object(standstill.Tree, "_dir", autospec=True, side_effect=lambda t, *a, real=standstill.Tree._dir: (time.sleep(0.4), real(t, *a))[1]):
            got = self.take(limit=0.2)
        self.assertRegex(got["why"], r"\d+ of its files were written meanwhile \(.+\): its containers would have to stand still for about \d+ s, more than the 0.2 s that are allowed \(--pause \d+\)")
        self.assertEqual(self.said, [])

    def test_it_is_ended_in_time_and_the_app_goes_on(self):
        self.app()
        real = standstill.Tree._dir

        def slow(t, *a):
            if t.still:
                time.sleep(1.1)                                              # a disk that is busy now
            return real(t, *a)

        def again(t, *a, look=standstill.Tree.again, **k):
            n = look(t, *a, **k)
            t.spent = 0                                                      # it was quick a moment ago, however busy the machine is that tries this
            return n
        with mock.patch.object(standstill.Tree, "_dir", slow), mock.patch.object(standstill.Tree, "again", again):
            got = self.take(limit=1)
        self.assertIn("could not be read within 1 s, and its containers were let go on", got["why"])
        self.assertEqual([x[0] for x in self.said], ["pause", "unpause"])

    def test_never_and_by_nobody(self):
        self.app()
        self.assertIn("nothing was to stand still", self.take(limit=0)["why"])
        self.assertIn("by a program of this server that is no container", self.take(users=lambda: [])["why"])
        self.assertEqual(self.said, [])

    def test_a_container_that_does_not_stand_still(self):
        self.app()
        self.fails = "pause"
        got = self.take()
        self.assertIn("could not be made to stand still: no such container", got["why"])
        self.assertEqual([x[0] for x in self.said], ["pause", "unpause"], "one of the two may have")

    def test_a_deploy_ends_before_they_are_counted(self):
        """Under the platform's lock: the containers of the release before are gone by then, and the new ones write."""
        self.app()
        held = []

        @contextlib.contextmanager
        def locked(ctx, **kw):
            self.ids = ["c3"]
            held.append("on")
            yield
            held.append("off")
        self.p.locked = locked
        self.assertIn("at", self.take())
        self.assertEqual((self.said[0], held), (["pause", "c3"], ["on", "off"]))


class GoOn(unittest.TestCase):
    """The second process, with a docker of its own that writes down what it is told."""
    def setUp(self):
        self.t = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.t, ignore_errors=True)
        (self.t / "docker").write_text(f'#!/bin/sh\necho "$@" >> {self.t}/said\n')
        (self.t / "docker").chmod(0o755)
        self.env = {**os.environ, "PATH": f"{self.t}:{os.environ['PATH']}"}

    def said(self) -> list[str]:
        f = self.t / "said"
        return f.read_text().splitlines() if f.exists() else []

    def first(self, body: str) -> subprocess.Popen:
        p = subprocess.Popen([sys.executable, "-c", f"import sys, time, os, signal; sys.path.insert(0, {str(ROOT / 'pctl')!r}); import pctl, standstill\n{body}"],
                             env=self.env, stdout=subprocess.PIPE, text=True)
        self.addCleanup(p.stdout.close)
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)
        return p

    def until(self, n: int) -> list[str]:
        end = time.time() + 20
        while time.time() < end and len(self.said()) < n:
            time.sleep(0.05)
        return self.said()

    def test_the_first_one_is_killed(self):
        p = self.first("with standstill.paused(pctl, ['a', 'b'], 60):\n  print('still', flush=True); time.sleep(60)")
        self.assertEqual(p.stdout.readline(), "still\n")
        self.assertEqual(self.said(), ["pause a b"])
        p.kill()
        self.assertEqual(self.until(3), ["pause a b", "unpause a", "unpause b"])

    def test_the_first_one_hangs(self):
        p = self.first("standstill.SLACK_S = 1\nwith standstill.paused(pctl, ['a'], 1):\n  print('still', flush=True); os.kill(os.getpid(), signal.SIGSTOP)")
        self.assertEqual(p.stdout.readline(), "still\n")
        self.assertEqual(self.until(2), ["pause a", "unpause a"])

    def test_all_is_well(self):
        p = self.first("with standstill.paused(pctl, ['a'], 60):\n  pass")
        p.wait(timeout=30)
        time.sleep(0.3)
        self.assertEqual(self.said(), ["pause a", "unpause a"])


class Whose(unittest.TestCase):
    def test_containers_that_write_to_the_same_directories_belong_together(self):
        mounts = {"web": [("/v/media/_data", True), ("/v/data/_data", True)], "worker": [("/v/data/_data", True), ("/srv/in/today", True)], "reader": [("/v/other/_data", False)],
                  "blog": [("/v/blog/_data", True)], "db": []}

        def run(argv, **kw):
            if argv[1] == "ps":
                self.assertIn("status=running", argv)
                return types.SimpleNamespace(stdout="\n".join(mounts))
            return types.SimpleNamespace(stdout="\n".join(f"{json.dumps(c)} {json.dumps([{'Source': s, 'RW': w} for s, w in m] or None)}" for c, m in mounts.items()))
        p = types.SimpleNamespace(run=run)
        trees = ["/v/media/_data", "/v/data/_data", "/v/other/_data", "/v/blog/_data", "/srv/in", "/v/dat"]
        self.assertEqual(sorted(sorted(g) for g in standstill.groups(p, trees)), [["/srv/in", "/v/data/_data", "/v/media/_data"], ["/v/blog/_data"], ["/v/dat"], ["/v/other/_data"]])
        self.assertEqual(standstill.writers(p, ["/srv/in"]), ["worker"])
        self.assertEqual(standstill.writers(p, ["/v/other/_data"]), [])
        self.assertEqual(standstill.writers(p, ["/v/data/_data", "/v/blog/_data"]), ["blog", "web", "worker"])


if __name__ == "__main__":
    unittest.main()
