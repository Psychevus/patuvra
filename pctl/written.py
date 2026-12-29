"""Whether a file was written while something else read it: what it was before, compared with what it is afterwards.

    sign(st)     inode, size and times, of an os.stat_result
    now(fd)      the same of an open file, taken so that every later write shows
    of(path)     the same by name; None: no regular file is there

A backup, a copy for the standby and a seed read the files of apps that go on writing.
"""
from __future__ import annotations

import ctypes
import os
import stat
import time

# Kernels before 6.13 note the time of a change by their timer's tick (4 ms, 10 at the most). A file written just before it
# was looked at and once more within that tick keeps the time it had: so such a file is read when the tick is over.
TICK = 20_000_000


def sign(st: os.stat_result) -> tuple:
    return st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def _settle(fd: int) -> None:
    """Write the file's dirty pages out. A program that writes through a memory map (SQLite's -shm, LMDB, many queues)
    changes the modification time only with its first write to a page that is clean, so a page that was dirty all the
    time changed under the backup without a trace. After this every later write leaves one. No flush of the disk, and
    nothing to do for a file nobody writes."""
    libc = ctypes.CDLL(None)
    libc.sync_file_range(fd, ctypes.c_int64(0), ctypes.c_int64(0), 7)      # wait before, write, wait after


def now(fd: int) -> tuple:
    st = os.fstat(fd)
    if 0 <= time.time_ns() - max(st.st_mtime_ns, st.st_ctime_ns) < TICK:
        time.sleep(TICK / 1e9)
    _settle(fd)
    return sign(st)


def of(path) -> tuple | None:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        return now(fd) if stat.S_ISREG(os.fstat(fd).st_mode) else None
    finally:
        os.close(fd)
