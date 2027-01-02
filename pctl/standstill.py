"""The files of a running app as they are at one moment (docs/export.md, "One moment").

    take(p, ctx, trees, users, limit_s)     a copy of each directory; {"at", "paused_s"} when all of it is of one moment, {"why"} when it is not

A tree is read twice while its apps go on. When nothing in it was different the second time, the copy is what was there between the two looks, and
nobody noticed anything. What was different is read a third time while the containers that have the files stand still (`docker pause`): only
that much, and no longer than `limit_s`. Where the second look says that it would take longer, they are not stopped at all.

They go on whatever becomes of this program: a second process waits for the end of its input and lets them go on then, also when this one was killed.

Whether a file was written is told by its inode, size and times once its dirty pages are out (written.py), kept for each name. Root reads here what
an app may change under its hands, so each directory is opened below the one before it and no link is followed."""
from __future__ import annotations

import contextlib
import errno
import fcntl
import json
import os
import select
import shutil
import stat
import subprocess
import sys
import time

FICLONE = 0x40049409
CHUNK = 1 << 20
META = 6                          # what is kept of a directory; of anything else it is four
DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
DEEP = 200                        # directories one in the other: two descriptors and three calls for each while it is copied
SLACK_S = 5                       # after `limit_s`, the second process does not wait for the first one any more
GONE = (errno.ENOENT, errno.ENOTDIR, errno.ELOOP, errno.ESTALE)


class Late(Exception):
    pass


class Deep(Exception):
    pass


class Tree:
    """`dst`, a directory of root's own, becomes what `src` is, in passes."""
    def __init__(self, src: str, dst: str):
        self.src, self.dst = src, dst
        self.seen: dict[str, tuple] = {}
        self.links: dict[int, str] = {}
        self.copied = self.spent = self.waited = 0
        self.deadline: float | None = None
        self.still = False                        # nobody writes now: nothing has to settle before it is read
        self.odd: dict[str, str] = {}

    def again(self, deadline: float | None = None, still: bool = False) -> int:
        """One pass: how many things were not as the pass before left them. `copied`: the bytes that took. `spent`: the time, without the waits for what
        was written this very moment (written.py): nobody waits for that while it stands still."""
        self.links, self.copied, self.waited, self.deadline, self.still, began = {}, 0, 0, deadline, still, time.monotonic()
        s, d = os.open(self.src, DIRECTORY), os.open(self.dst, DIRECTORY)
        try:
            self.dev = os.fstat(s).st_dev
            n = self._dir(s, d, "")
            return n + self._meta(s, d, "")
        finally:
            os.close(s)
            os.close(d)
            self.spent = time.monotonic() - began - self.waited

    def _late(self) -> None:
        if self.deadline is not None and time.monotonic() > self.deadline:
            raise Late

    def _dir(self, s: int, d: int, rel: str) -> int:
        if rel.count("/") > DEEP:
            raise Deep(f"more than {DEEP} directories lie one in the other: {rel[:80]}...")
        n, have, there = 0, set(os.listdir(d)), set()
        for name in sorted(os.listdir(s)):
            self._late()
            path = rel + name
            try:
                got = self._one(s, d, name, path, name in have)
            except OSError as e:
                if e.errno not in GONE:
                    raise
                n += name in have                                 # it went, or became another thing, just now
                continue
            there.add(name)
            n += got
        for name in have - there:
            _remove(d, name)
            n += 1
        return n

    def _one(self, s: int, d: int, name: str, path: str, have: bool) -> int:
        st = os.stat(name, dir_fd=s, follow_symlinks=False)
        if stat.S_ISDIR(st.st_mode):
            return self._below(s, d, name, path, have)
        if stat.S_ISREG(st.st_mode):
            return self._file(s, d, name, path, have, st)
        now = _sign(st)
        if have and self.seen.get(path) == now:
            return 0
        if have:
            _remove(d, name)
        if stat.S_ISLNK(st.st_mode):
            os.symlink(_leads(s, name), name, dir_fd=d)
        elif stat.S_ISSOCK(st.st_mode):
            return int(have)                                                 # nothing without its program
        else:
            os.mknod(name, stat.S_IFMT(st.st_mode) | 0o600, st.st_rdev, dir_fd=d)
        if os.geteuid() == 0:
            os.chown(name, st.st_uid, st.st_gid, dir_fd=d, follow_symlinks=False)
        if not stat.S_ISLNK(st.st_mode):
            os.chmod(name, stat.S_IMODE(st.st_mode), dir_fd=d)
        os.utime(name, ns=(st.st_atime_ns, st.st_mtime_ns), dir_fd=d, follow_symlinks=False)
        self.seen[path] = now
        return 1

    def _below(self, s: int, d: int, name: str, path: str, have: bool) -> int:
        sub, n = os.open(name, DIRECTORY, dir_fd=s), 0
        try:
            st = os.fstat(sub)
            if have and (len(was := self.seen.get(path, ())) != META or was[0] != st.st_ino):    # another directory now, or no file any more: a number
                _remove(d, name)                                             # that is free is given again
                have = False
            if not have:
                os.mkdir(name, 0o700, dir_fd=d)
                n = 1
            to = os.open(name, DIRECTORY, dir_fd=d)
            try:
                if st.st_dev == self.dev:                                    # as `cp -x`: another file system is not this one's
                    n += self._dir(sub, to, path + "/")
                return n + self._meta(sub, to, path)
            finally:
                os.close(to)
        finally:
            os.close(sub)

    def _meta(self, s: int, d: int, path: str) -> int:
        st = os.fstat(s)
        now = (st.st_ino, st.st_mode, st.st_uid, st.st_gid, st.st_mtime_ns, st.st_ctime_ns)
        was, self.seen[path or "."] = self.seen.get(path or "."), now
        _as(s, d, st)                                                        # each time: putting files into it changed its own times
        return int(was is not None and was != now)

    def _file(self, s: int, d: int, name: str, path: str, have: bool, st: os.stat_result) -> int:
        first = self.links.setdefault(st.st_ino, path) if st.st_nlink > 1 else path
        if have and self.seen.get(path) == _sign(st) and (first == path or self._one_file(d, name, first)):
            return 0
        if have:
            _remove(d, name)
        if first != path:                                                    # a second name of a file that is there already
            os.link(os.path.join(self.dst, first), name, dst_dir_fd=d, follow_symlinks=False)
            self.seen[path] = self.seen[first]
            return 1
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=s)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise OSError(errno.ELOOP, "it is another thing now", name)
            import written
            began = time.monotonic()
            self.seen[path] = _sign(st) if self.still else written.now(fd)
            self.waited += time.monotonic() - began
            to = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=d)
            try:
                self._bytes(fd, to, os.fstat(fd).st_size)
                _as(fd, to, st)
            finally:
                os.close(to)
        finally:
            os.close(fd)
        return 1

    def _one_file(self, d: int, name: str, first: str) -> bool:
        """The two names are one file in the copy too. The first may have come with a directory that has another name now: then it was copied anew."""
        return os.stat(name, dir_fd=d, follow_symlinks=False).st_ino == os.stat(os.path.join(self.dst, first), follow_symlinks=False).st_ino

    def _bytes(self, fd: int, to: int, size: int) -> None:
        with contextlib.suppress(OSError):
            fcntl.ioctl(to, FICLONE, fd)                                     # a file system that can lets both have the same blocks
            return
        at = 0
        while at < size:
            try:
                at = os.lseek(fd, at, os.SEEK_DATA)
                end = min(size, os.lseek(fd, at, os.SEEK_HOLE))
            except OSError as e:
                if e.errno != errno.ENXIO:
                    raise
                break                                                        # nothing but a hole from here on
            os.lseek(fd, at, os.SEEK_SET)
            os.lseek(to, at, os.SEEK_SET)
            while at < end:
                self._late()
                b = os.read(fd, min(CHUNK, end - at))
                if not b:
                    break
                view = memoryview(b)
                while view:
                    view = view[os.write(to, view):]
                at += len(b)
                self.copied += len(b)
            else:
                continue
            break                                                            # it became shorter
        os.ftruncate(to, size)


def _leads(s: int, name: str) -> str:
    try:
        return os.readlink(name, dir_fd=s)
    except OSError as e:
        if e.errno == errno.EINVAL:
            raise OSError(errno.ELOOP, "it is another thing now", name) from e
        raise


def _sign(st: os.stat_result) -> tuple:
    return st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def _as(s: int, d: int, st: os.stat_result) -> None:
    if os.geteuid() == 0:
        os.fchown(d, st.st_uid, st.st_gid)
    os.fchmod(d, stat.S_IMODE(st.st_mode))
    with contextlib.suppress(OSError):                                       # a file system without them
        for k in os.listxattr(s):
            if k != "security.selinux":
                os.setxattr(d, k, os.getxattr(s, k))
    os.utime(d, ns=(st.st_atime_ns, st.st_mtime_ns))


def _remove(d: int, name: str) -> None:
    """Out of the copy; it may be out already, when what was to take its place went before it could be read."""
    with contextlib.suppress(FileNotFoundError):
        if stat.S_ISDIR(os.stat(name, dir_fd=d, follow_symlinks=False).st_mode):
            shutil.rmtree(name, dir_fd=d)
        else:
            os.unlink(name, dir_fd=d)


def look(src: str, settled: bool = False) -> dict[str, tuple]:
    """What tells of each thing below `src` whether it was written since. settled: their dirty pages went out at the look before, so that a write shows."""
    import deepwalk
    import written
    out = {}
    for root, _dirs, names, at in deepwalk.walk(src):
        rel = os.path.relpath(root, src)
        st = os.fstat(at)
        out[rel] = (st.st_ino, st.st_mtime_ns, st.st_ctime_ns)
        for n in names:
            with contextlib.suppress(FileNotFoundError):
                st = os.stat(n, dir_fd=at, follow_symlinks=False)
                now = _sign(st)
                if stat.S_ISREG(st.st_mode) and not settled:
                    with contextlib.suppress(OSError):
                        fd = os.open(n, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=at)
                        try:
                            now = written.now(fd)
                        finally:
                            os.close(fd)
                out[f"{rel}/{n}"] = now
    return out


# ------------------------------------------------------------------------------------------------------------ who writes there
def _mounts(p) -> list[tuple[str, list[str]]]:
    """(container, the directories of this server it may write to) of each one that runs and does not stand still already."""
    ids = p.run(["docker", "ps", "-q", "--no-trunc", "--filter", "status=running"]).stdout.split()
    out = []
    for line in p.run(["docker", "inspect", "-f", "{{json .Id}} {{json .Mounts}}", *ids], check=False).stdout.splitlines() if ids else []:
        ident, _, mounts = line.partition(" ")
        out.append((json.loads(ident), [str(m.get("Source")) for m in json.loads(mounts) or [] if m.get("RW") and m.get("Source")]))
    return out


def _within(a: str, b: str) -> bool:
    return a == b or a.startswith(b + "/") or b.startswith(a + "/")


def writers(p, trees: list[str]) -> list[str]:
    return sorted(c for c, mounts in _mounts(p) if any(_within(m, t) for m in mounts for t in trees))


def groups(p, trees: list[str]) -> list[list[str]]:
    """The directories that belong together, because one container writes to them all: they are copied at one moment."""
    out = [[t] for t in trees]
    for _, mounts in _mounts(p):
        its = [g for g in out if any(_within(m, t) for m in mounts for t in g)]
        if len(its) > 1:
            out = [g for g in out if g not in its] + [[t for g in its for t in g]]
    return out


# ------------------------------------------------------------------------------------------------------------ one moment
def take(p, ctx, trees: list[tuple[str, str]], users, limit_s: float) -> dict:
    """`trees`: (directory, an empty one of root's own); `users()`: the ids of the running containers that can write there. With {"why"} the copies are of
    no use."""
    try:
        return _take(p, ctx, trees, users, limit_s)
    except Deep as e:
        return {"why": str(e)}


def _take(p, ctx, trees: list[tuple[str, str]], users, limit_s: float) -> dict:
    all_of = [Tree(s, d) for s, d in trees]
    for t in all_of:
        t.again()
    speed = max(sum(t.copied for t in all_of) / max(sum(t.spent for t in all_of), 0.001), 20e6)
    between = p.iso()
    changed = sum(t.again() for t in all_of)
    if not changed:
        return {"at": between, "paused_s": 0}
    ids = users()
    if not ids:
        return {"why": f"{changed} of its files were written meanwhile, by a program of this server that is no container"}
    if not limit_s:
        return {"why": f"{changed} of its files were written meanwhile, and nothing was to stand still (--no-pause)"}
    needs = sum(t.spent for t in all_of) + sum(t.copied for t in all_of) / speed
    if needs > limit_s:
        return {"why": f"{changed} of its files were written meanwhile ({p.fmt_bytes(sum(t.copied for t in all_of))}): its containers would have to stand still "
                       f"for about {needs:.0f} s, more than the {limit_s:g} s that are allowed (--pause {2 * needs + 1:.0f})"}
    try:
        with p.locked(ctx, blocking=True):                                   # no deploy starts or ends one of them meanwhile
            if set(users()) != set(ids):
                ids = users()
            began = time.monotonic()
            with paused(p, ids, limit_s):
                at = p.iso()
                for t in all_of:
                    t.again(began + limit_s, still=True)
            return {"at": at, "paused_s": round(time.monotonic() - began, 2)}
    except Late:
        why = f"its files could not be read within {limit_s:g} s, and its containers were let go on (--pause gives them more)"
    except (p.PctlError, OSError, subprocess.TimeoutExpired) as e:
        why = f"its containers could not be made to stand still: {p.redact(str(e))[:200]}"
    return {"why": why}


@contextlib.contextmanager
def paused(p, ids: list[str], limit_s: float):
    guard = subprocess.Popen([sys.executable, "-I", os.path.abspath(__file__), str(limit_s + SLACK_S), *ids], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                             start_new_session=True)
    try:
        try:
            p.run(["docker", "pause", *ids], timeout=limit_s + SLACK_S)
            yield
        finally:
            r = p.run(["docker", "unpause", *ids], check=False)
            if r.returncode == 0:
                with contextlib.suppress(OSError):
                    guard.stdin.write(b"k")
    finally:
        with contextlib.suppress(OSError):
            guard.stdin.close()
        guard.wait()


def main(argv: list[str]) -> int:
    """The second process: a byte, and all is well; the end of the input or of the time without one, and the containers go on now."""
    ready, _, _ = select.select([sys.stdin.buffer.raw], [], [], float(argv[0]))
    if ready and os.read(0, 1) == b"k":
        return 0
    for c in argv[1:]:                                                       # each by itself: one that is gone does not keep the others
        subprocess.run(["docker", "unpause", c], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
