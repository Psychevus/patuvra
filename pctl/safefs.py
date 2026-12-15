"""Writing below a tree someone else can write, without following their links (Review #8, R8-12).

0.20 (R7-2) made root check, before a write below the state or run tree, that no part of the path is a symbolic link,
then open the path by name. Between the check and the open the broker can swap a directory for a link (it wins such
races: tests/realistic/apex_boundary_e2e.py --race), and the build tree (/var/lib/paas-build), which the broker may
also write, had no check at all: the build worker appended build logs, wrote records, images and known_hosts by name.

Here every step below the tree is opened relative to the one before with O_NOFOLLOW (openat), so a link is refused
whenever it appears; the file itself is created with O_NOFOLLOW too, and an atomic replace renames within the
directory it opened. Outside the given trees these are ordinary opens.
"""
from __future__ import annotations

import contextlib
import errno
import os
import stat
from pathlib import Path

DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


class LinkRefused(OSError):
    pass


def tree_of(path, trees) -> Path | None:
    """The innermost of `trees` that holds `path`."""
    p = Path(os.path.abspath(path))
    best = None
    for t in trees:
        t = Path(os.path.abspath(t))
        if (p == t or t in p.parents) and (best is None or len(t.parts) > len(best.parts)):
            best = t
    return best


def open_dir(path, trees, create: bool = True, mode: int = 0o777) -> int:
    """A file descriptor of directory `path`, reached without following a link below its tree."""
    p = Path(os.path.abspath(path))
    tree = tree_of(p, trees)
    if tree is None:
        if create:
            p.mkdir(parents=True, exist_ok=True)
        return os.open(p, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    if create and not os.path.lexists(tree):
        tree.mkdir(parents=True, exist_ok=True)       # the tree's own parents are not the other writer's
    try:
        fd = os.open(tree, DIR_FLAGS)
    except OSError as e:
        if e.errno in (errno.ELOOP, errno.ENOTDIR):
            raise LinkRefused(e.errno, f"refusing to write through a symbolic link: {tree}") from e
        raise
    try:
        cur = tree
        for part in p.relative_to(tree).parts:
            cur = cur / part
            try:
                nfd = os.open(part, DIR_FLAGS, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise
                with contextlib.suppress(FileExistsError):
                    os.mkdir(part, mode, dir_fd=fd)
                nfd = os.open(part, DIR_FLAGS, dir_fd=fd)
            except OSError as e:
                if e.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise LinkRefused(e.errno, f"refusing to write through a symbolic link: {cur}") from e
                raise
            os.close(fd)
            fd = nfd
        return fd
    except BaseException:
        os.close(fd)
        raise


def open_file(path, flags: int, mode: int, trees) -> int:
    """os.open(path, flags | O_NOFOLLOW), its directory reached by open_dir. Below a tree, a file opened for writing
    must be a regular file with one link: appending to, or truncating, a hard link would change the file it shares
    an inode with (truncation is done only after that check). Below a tree the open does not block: a FIFO planted
    where root appends its events (or takes a lock) made the open wait for a reader for ever up to 0.21.0, stopping
    the watchdog, reconcile and every deploy (R9-5); it is refused instead."""
    p = Path(path)
    inside = tree_of(p, trees) is not None
    writing = flags & (os.O_WRONLY | os.O_RDWR)
    trunc = flags & os.O_TRUNC
    dfd = open_dir(p.parent, trees)
    try:
        try:
            fd = os.open(p.name, (flags & ~os.O_TRUNC | os.O_NONBLOCK if inside else flags) | os.O_NOFOLLOW
                         | os.O_CLOEXEC, mode, dir_fd=dfd)
        except OSError as e:
            if e.errno == errno.ELOOP:
                raise LinkRefused(e.errno, f"refusing to write through a symbolic link: {p}") from e
            if inside and e.errno == errno.ENXIO:          # a FIFO nobody reads (O_WRONLY | O_NONBLOCK)
                raise LinkRefused(e.errno, f"refusing a file that is not a regular file: {p}") from e
            raise
        if inside:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):         # a FIFO or a device: neither written nor read
                os.close(fd)
                raise LinkRefused(errno.EINVAL, f"refusing a file that is not a regular file: {p}")
            if writing and st.st_nlink != 1:
                os.close(fd)
                raise LinkRefused(errno.EMLINK, f"refusing to write a file with another hard link: {p}")
            if trunc:
                os.ftruncate(fd, 0)
            if not flags & os.O_NONBLOCK:
                os.set_blocking(fd, True)
        return fd
    finally:
        os.close(dfd)


def replace_in_dir(path, data: str | bytes, mode: int = 0o600) -> None:
    """write_atomic with the file's own directory as the tree: a fresh temporary name (O_EXCL | O_NOFOLLOW) renamed
    over the file, in that directory opened without following a link. For modules that wrote "<name>.tmp" by name in
    a directory the broker can write (R9-5)."""
    write_atomic(path, data, {Path(path).parent}, mode=mode)


@contextlib.contextmanager
def dir_lock(path):
    """flock(LOCK_EX) on a lock file in its own directory, opened as open_file opens files below a tree: no link,
    no FIFO, no hard link (R9-5). Yields the descriptor."""
    import fcntl
    fd = open_file(path, os.O_RDWR | os.O_CREAT, 0o600, {Path(path).parent})
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield fd
    finally:
        os.close(fd)


def fopen(path, how: str, trees, mode: int = 0o600):
    """A Python file object for "w", "wb", "a", "ab" (created 0600 unless `mode`), opened as open_file does."""
    flags = {"w": os.O_WRONLY | os.O_CREAT | os.O_TRUNC, "a": os.O_WRONLY | os.O_CREAT | os.O_APPEND}[how[0]]
    return os.fdopen(open_file(path, flags, mode, trees), how)


def write_atomic(path, data: str | bytes, trees, mode: int = 0o600, uid: int | None = None) -> None:
    """Crash-safe replace in a directory reached without links: temp file (O_EXCL, O_NOFOLLOW) + fsync + rename
    within that directory + directory fsync."""
    p = Path(path)
    dfd = open_dir(p.parent, trees)
    try:
        tmp = f".{p.name}.{os.urandom(6).hex()}"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dfd)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data.encode() if isinstance(data, str) else data)
                f.flush()
                os.fchmod(f.fileno(), mode)
                if uid is not None:
                    os.fchown(f.fileno(), uid, uid)
                os.fsync(f.fileno())
            os.replace(tmp, p.name, src_dir_fd=dfd, dst_dir_fd=dfd)
        except BaseException:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(tmp, dir_fd=dfd)
            raise
        os.fsync(dfd)
    finally:
        os.close(dfd)


READ_MAX = 64 * 1024 * 1024


class Unreadable(OSError):
    pass


def read_bounded(path, limit: int = READ_MAX) -> bytes:
    """A regular file's bytes, at most `limit`. Opened without blocking and checked with fstat before reading, so a
    FIFO (which blocks an open or a read forever), a device (/dev/zero never ends) or a file larger than the limit
    planted where root expects its state is refused instead of hanging or exhausting root (Review #8, B-EXHAUST).
    FileNotFoundError passes through."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise Unreadable(errno.EINVAL, f"not a regular file: {path}")
        if st.st_size > limit:
            raise Unreadable(errno.EFBIG, f"larger than {limit} bytes: {path}")
        os.set_blocking(fd, True)
        chunks, total = [], 0
        while total <= limit:
            b = os.read(fd, min(1 << 20, limit + 1 - total))
            if not b:
                break
            chunks.append(b)
            total += len(b)
        if total > limit:
            raise Unreadable(errno.EFBIG, f"larger than {limit} bytes: {path}")
        return b"".join(chunks)
    finally:
        os.close(fd)


def read_tail(path, limit: int, trees) -> bytes:
    """The last `limit` bytes of a regular file, cut back to whole lines; opened as open_file opens it (no link,
    no FIFO, no device, never blocking). For files root only ever needs the end of (its jsonl records): their
    growth can no longer make root read, or fail to read, the whole file (B-EXHAUST). FileNotFoundError passes."""
    fd = open_file(path, os.O_RDONLY, 0, trees)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):                 # outside a tree open_file does not check
            raise Unreadable(errno.EINVAL, f"not a regular file: {path}")
        os.set_blocking(fd, True)
        start = max(0, st.st_size - limit)
        os.lseek(fd, start, os.SEEK_SET)
        chunks, total = [], 0
        while total < limit:
            b = os.read(fd, min(1 << 20, limit - total))
            if not b:
                break
            chunks.append(b)
            total += len(b)
        data = b"".join(chunks)
        if start:                                        # the first line was cut part way: drop it
            cut = data.find(b"\n")
            data = data[cut + 1:] if cut >= 0 else b""
        return data
    finally:
        os.close(fd)
