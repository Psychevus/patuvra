"""The files of an app that goes on running, copied by something that does not know SQLite.

    tree(p, src, dst)     everything below `src` into `dst`, a new directory nobody uses yet: a seed's, a rehearsal's
    Meanwhile(base)       its copy(p, stage) afterwards: SQLite's own copies of the databases that were written meanwhile
    store(src)            the folder of a running Valkey as it is at one moment, for a copy that takes its time
    state(path)           another one later: the database was written in between

A file the app removes meanwhile is no failure, as in a backup. A SQLite file it writes meanwhile is not that database in
a plain copy: it is taken once more, by SQLite (sqlitecopy.py).
"""
from __future__ import annotations

import contextlib
import os
import re
import secrets
import shutil
import stat
import time
from pathlib import Path

import safefs
import sqlitecopy
import written

GONE = re.compile(r"cp: cannot (?:stat|open|access|read)\b.*: No such file or directory")
REPLACED = "as it was replaced while being copied"
TRIES = 3
BESIDE = ".paas-copy"             # beside a volume's _data, where only root comes: the store's files under a second name
LOG, LIST = "appendonlydir", "appendonly.aof.manifest"            # Valkey's append-only files, and its list of the ones that count


def state(path: str) -> tuple:
    return tuple(written.of(path + x) for x in ("", "-wal", "-journal"))


class Meanwhile:
    """The SQLite files below `base` while a plain copy of everything there is made. In the ones that nothing writes in the
    meantime the plain copy is whole, so a large one that lies still costs nothing."""

    def __init__(self, base: str):
        self.base, self.since = base, time.time_ns() - written.TICK
        self.was = {rel: state(os.path.join(base, rel)) for _b, rel, _s in sqlitecopy.find([base])}

    def copy(self, p, stage: Path) -> dict:
        """{"copies", "failed"}, as sqlitecopy.copy_all answers."""
        new = [x for x in sqlitecopy.find([self.base], self.since) if x[1] not in self.was]
        old = []
        for rel, was in self.was.items():
            path = os.path.join(self.base, rel)
            if state(path) != was:
                with contextlib.suppress(FileNotFoundError):       # it is gone, like any file an app removes meanwhile
                    old.append((self.base, rel, os.lstat(path).st_size))
        return sqlitecopy.copy_these(p, [*old, *new], stage)


def tree(p, src: str, dst: str) -> None:
    seen = Meanwhile(src)
    _files(p, src, dst)
    stage = Path(dst) / f".paas-{secrets.token_hex(8)}"         # on the disk that has room for it, and gone with the directory
    try:
        got = seen.copy(p, stage)
        if got["failed"]:
            x = got["failed"][0]
            raise p.PctlError(f"{os.path.relpath(x['path'], src)} was written while it was copied, and SQLite could not copy it: {x['error']}")
        for c in got["copies"]:
            rel = os.path.relpath(c["path"], src)
            try:
                with contextlib.suppress(FileNotFoundError):         # its directory is younger than the plain copy
                    sqlitecopy.put_back(Path(c["copy"]), dst, rel)
            except OSError as e:
                raise p.PctlError(f"{rel} could not be copied: {e}") from e
    finally:
        sqlitecopy.discard(stage)


def _files(p, src: str, dst: str) -> None:
    """cp leaves out a file that is replaced under its hands (an app's way to write one safely): all of it once more, then."""
    env = {**os.environ, "LC_ALL": "C"}
    for left in reversed(range(TRIES)):
        r = p.run(["cp", "-a", "-x", "--reflink=auto", "--", f"{src}/.", f"{dst}/"], check=False, timeout=3600, env=env)
        said = [x for x in (r.stderr or "").splitlines() if x.strip()]
        if r.returncode == 0 or said and all(GONE.fullmatch(x) for x in said):
            return
        if not left or not said or not all(GONE.fullmatch(x) or REPLACED in x for x in said):
            raise p.PctlError(f"the files could not be copied: {p.tail_text(p.redact(r.stderr or ''), 300) or f'cp ended with {r.returncode}'}")


@contextlib.contextmanager
def store(src: str):
    """Valkey rewrites its log into new files, names those in a list and deletes the old ones; it does not start without a file
    its list names. One of twenty copies made during such a rewrite was like that. So every file gets a second name first,
    beside the volume, which takes no room and no time: what is deleted meanwhile is still there until the copy has ended."""
    beside = Path(src).parent / BESIDE
    shutil.rmtree(beside, ignore_errors=True)                    # of a copy that was cut off
    try:
        for _ in range(20):
            beside.mkdir(mode=0o700)
            if _named(src, beside / "store"):
                break
            shutil.rmtree(beside)
        else:
            raise OSError("Valkey rewrote its log each time its files were looked at")
        yield str(beside / "store")
    finally:
        shutil.rmtree(beside, ignore_errors=True)


def _named(src: str, to: Path) -> bool:
    """False: the list names a file that is not there, a rewrite ended while this went on."""
    for sub in ("", LOG):
        try:
            d = os.open(os.path.join(src, sub), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)         # Valkey's user could put a link there
        except FileNotFoundError:
            continue                                             # nothing was ever written
        try:
            st, out = os.fstat(d), to / sub
            out.mkdir(mode=0o700)
            for name in os.listdir(d):
                with contextlib.suppress(FileNotFoundError):
                    if not name.startswith("temp-") and stat.S_ISREG(os.stat(name, dir_fd=d, follow_symlinks=False).st_mode):
                        os.link(name, out / name, src_dir_fd=d, follow_symlinks=False)
                        if not stat.S_ISREG(os.lstat(out / name).st_mode):       # swapped just now; under this name it stays what it is
                            os.unlink(out / name)
            os.chown(out, st.st_uid, st.st_gid)
            os.chmod(out, stat.S_IMODE(st.st_mode))
        finally:
            os.close(d)
    try:
        words = [ln.split() for ln in safefs.read_text(to / LOG / LIST, "replace", 1 << 20).splitlines()]
    except FileNotFoundError:
        return True
    files = [dict(zip(w[::2], w[1::2])) for w in words if w[:1] == ["file"]]
    return all(x.get("type") == "h" or (to / LOG / x["file"]).is_file() for x in files)             # h: history, about to be deleted
