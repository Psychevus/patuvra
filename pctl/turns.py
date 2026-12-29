"""The platform's lock, and letting others have it in between.

One lock for everything that changes the server is what makes a deploy, a rollback and the watchdog see one state. But a
reconcile kept it for its whole pass: with 24 releases that did not become healthy, one after the other, a person's
rollback of another app waited until the last of them had been given up, half an hour later, and nothing was healed
meanwhile. So who waits says so (a shared lock on a second file, gone with the process), and a long pass asks between
two apps whether somebody does (`give_way`), and begins anew with what is true after them."""
from __future__ import annotations

import contextlib
import errno
import fcntl
import json
import os
import sys
import time
from pathlib import Path

import safefs
import terminal
import unittime

LONG = 5.0                                   # seconds the lock is kept before anybody is let in between
PATIENCE = 60.0                              # seconds for those who wait to have had their turn; new ones may always come
HELD = 7200.0                                # and that one deploy may have it: a release command of an hour, after another that was left at work


def _open(path: Path, mode: int) -> int:
    return os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, mode)


class Turn:
    """The lock while it is held."""
    def __init__(self, path: Path, mode: int, fd: int, then):
        self.path, self.mode, self.fd, self.since, self.then = path, mode, fd, 0.0, then

    def taken(self) -> None:
        self.since = time.monotonic()
        with contextlib.suppress(OSError):               # who has it, for the one who waits; not on a full disk
            os.ftruncate(self.fd, 0)
            os.pwrite(self.fd, json.dumps({"pid": os.getpid(), "command": " ".join(sys.argv[1:3])[:80],
                                           "since": round(time.time())}).encode(), 0)
        self.then()

    def wait(self) -> None:
        w = _open(self.path.with_suffix(".wait"), self.mode)
        unittime.allow(HELD)                     # a unit that waits does nothing wrong: it was ended after its half hour, and called failed
        try:
            fcntl.flock(w, fcntl.LOCK_SH)
            fcntl.flock(self.fd, fcntl.LOCK_EX)
        finally:
            os.close(w)
        unittime.allow()                         # what it came for has not begun yet

    @contextlib.contextmanager
    def aside(self):
        """Without the lock for a while. Everything that was read before has to be read again."""
        fcntl.flock(self.fd, fcntl.LOCK_UN)
        try:
            yield
        finally:
            self.wait()
            self.taken()

    def give_way(self, after: float = LONG) -> bool:
        """Let those have the lock who wait for it, when it was held for a while. True: somebody had it, and everything
        that was read before has to be read again."""
        if time.monotonic() - self.since < after:
            return False
        w = _open(self.path.with_suffix(".wait"), self.mode)
        try:
            if _free(w):
                return False
            fcntl.flock(self.fd, fcntl.LOCK_UN)
            end = time.monotonic() + PATIENCE
            while not _free(w) and time.monotonic() < end:           # whoever waited drops it once the lock is theirs
                time.sleep(0.05)
        finally:
            os.close(w)
        self.wait()
        self.taken()
        return True


def _free(fd: int) -> bool:
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except OSError as e:
        if e.errno not in (errno.EAGAIN, errno.EACCES):
            raise
        return False


def version(path: Path) -> tuple | None:
    """Of a file: another one later when somebody wrote it in between or put a new one in its place. None: it is not there."""
    try:
        st = os.stat(path)
    except OSError:
        return None
    return st.st_ino, st.st_size, st.st_mtime_ns


def fresh(ctx) -> None:
    """The server's settings as they are now, for one who has the lock. They were read when the command began, and whoever had
    the lock until now may have changed them. A pass that waited while a standby took over went on with the settings this
    server had before: the apps were refused what they are granted, and the owner heard of a failed reconcile."""
    if version(ctx.conf_path) == ctx.conf_was or getattr(ctx, "restoring", False):      # a restore puts them there itself
        return
    new = type(ctx)(ctx.conf_path)
    new.actor, new.progress = ctx.actor, ctx.progress
    ctx.__dict__ = vars(new)                                     # what was learned with the old ones goes with them


def holder(fd: int) -> dict:
    """Who has the lock and since when, as they wrote it down; {} when that cannot be read."""
    with contextlib.suppress(OSError, ValueError, TypeError, KeyError, OverflowError):
        d = safefs.loads(os.pread(fd, 4096, 0))
        return {"held_by": f"pctl {str(d['command'])[:80]} (process {int(d['pid'])})", "for_seconds": max(0, round(time.time() - d["since"]))}
    return {}


@contextlib.contextmanager
def hold(path: Path, mode: int, blocking: bool, log, then=lambda: None):
    """then: what to do each time the lock was taken, before anything else."""
    fd = _open(path, mode)
    try:
        turn = Turn(path, mode, fd, then)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            if not blocking:
                raise
            log("info", "waiting for lock", lock=path.stem, **holder(fd))
            turn.wait()
        turn.taken()
        with terminal.may_go():                          # what has begun ends, whether or not anybody still watches
            yield turn
    finally:
        os.close(fd)
