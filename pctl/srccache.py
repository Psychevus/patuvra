"""An app's source cache: a bare repository into which the commits to read, to build and to deploy are fetched.

One turn at a time (`_turn`). Its lock is a descriptor that every git started in it inherits, and whatever that git starts:
it is free once the last of them is gone, also when the one that was waited for was killed. So a lock file of git's own, or
half a pack, that a turn finds has no owner. Up to 0.26 git was left to take it for a git at work: after a power cut, or a
fetch this platform itself had ended at its time limit, every later one said "Unable to create '.../shallow.lock': File
exists", and the app was not deployed from Git again until a person deleted the file (R14-205).

The cache is a copy. One that git cannot tidy is thrown away and fetched anew, and so is a damaged one (autodeploy.whole)."""
from __future__ import annotations

import contextlib
import datetime as dt
import fcntl
import os
import shutil
import subprocess
import time
from pathlib import Path

import clock
import gittrust
import safefs

LIMIT, LONG = 300, 900                  # seconds for a fetch, and for one of a repository that did not come in the first
REST = {LIMIT: 1800, LONG: 6 * 3600}    # and until it is asked for by itself again: a fetch that was ended begins from nothing
TIDY = 120                              # git's own housekeeping
WAIT = LONG + TIDY + 60                 # the turn before this one ends within that


class Cache:
    """`git(*args, timeout=, remote=, keep=)` runs one that inherits the descriptor `keep`, and raises `error` when it fails."""

    def __init__(self, path: Path, git, error: type[Exception]):
        self.path, self.git, self.error = path, git, error
        self.slow = path.with_suffix(".slow")           # there after a fetch that ran into its limit, which it names

    def fetch(self, url: str, refspec: str, remote: dict | None = None) -> Path:
        """The cache, with `refspec` of the repository at `url` in it."""
        self._limit()                                   # nobody waits for a turn that would be refused
        with self._turn() as fd:
            limit = self._limit()
            self._tidied(fd)
            if not (self.path / "HEAD").exists():
                self.path.mkdir(parents=True, exist_ok=True)
                self.git("init", "--quiet", "--bare", str(self.path), keep=fd)
            try:
                self.git("-C", str(self.path), "fetch", "--quiet", "--depth=1", "--no-tags", "--no-auto-gc", "--", url, refspec,
                         timeout=limit, remote=remote, keep=fd)
            except self.error as e:
                if isinstance(e.__cause__, subprocess.TimeoutExpired):
                    safefs.write_atomic(self.slow, str(limit), safefs.UNTRUSTED)
                    self._limit()
                raise
            self.slow.unlink(missing_ok=True)
        return self.path

    def _limit(self) -> int:
        """Seconds for this fetch. Raises while a repository that was too slow is let be: each try fetches all of it again, and
        every other app's push waits for it meanwhile."""
        try:
            last, at = int(safefs.read_text(self.slow)), self.slow.stat().st_mtime
        except (OSError, ValueError):
            return LIMIT
        rest = REST.get(last, REST[LONG])
        if clock.within(at, rest):
            again = dt.datetime.fromtimestamp(at + rest, dt.timezone.utc)
            raise self.error(f"the repository did not come within {last // 60} minutes. The next try has {LONG // 60}: at "
                             f"{again:%H:%M} UTC, or now: pctl autodeploy run {self.path.stem} --retry")
        return LONG

    def at_once(self) -> None:
        """A person asks: no rest."""
        with contextlib.suppress(OSError):
            os.utime(self.slow, (0, 0))

    def drop(self) -> None:
        with self._turn():
            shutil.rmtree(self.path, ignore_errors=True)

    def _tidied(self, fd: int) -> None:
        """What a git that is gone left here goes: its lock files, and the pack it was receiving, as large as what had arrived.
        Then git's own housekeeping, in the foreground: what a fetch starts for it in the background ends with the unit that
        fetched, and is never done."""
        pack = self.path / "objects" / "pack"
        for f in [*gittrust.lock_files(self.path), self.path / "gc.pid", *pack.glob("tmp_*"), *pack.glob(".tmp-*")]:
            f.unlink(missing_ok=True)
        if (self.path / "HEAD").exists():
            try:
                self.git("-C", str(self.path), "-c", "gc.autoDetach=false", "gc", "--auto", "--quiet", timeout=TIDY, keep=fd)
            except self.error:
                shutil.rmtree(self.path, ignore_errors=True)

    @contextlib.contextmanager
    def _turn(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd = safefs.open_file(self.path.with_suffix(".turn"), os.O_RDWR | os.O_CREAT, 0o600, safefs.UNTRUSTED)
        try:
            end = time.monotonic() + WAIT
            while not _taken(fd):
                if time.monotonic() > end:
                    raise self.error(f"another fetch of {self.path.stem}'s repository did not end within {WAIT // 60} minutes")
                time.sleep(0.1)
            yield fd
        finally:
            os.close(fd)                                # never unlocked: a git that lives on has it too


def _taken(fd: int) -> bool:
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except BlockingIOError:
        return False
