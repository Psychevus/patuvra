"""os.fwalk for directories that an app writes.

os.fwalk has a descriptor open for each level it is down, and up to Python 3.12 it calls itself for each: a thousand directories one in the other, which
any program may make, ended it with RecursionError, and with it the backup of every app of the server. On 3.13 it leaves out without a word what is
below the last descriptor. Here two are open at a time. What is deeper than a path can name (PATH_MAX, where restic ends too) is named, not read."""
from __future__ import annotations

import os
from collections.abc import Iterator

DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
LONGEST = 4096 - 256                      # a path with a name of any length after it


def walk(top: str, dir_fd: int | None = None, over: list[str] | None = None) -> Iterator[tuple[str, list[str], list[str], int]]:
    """(path, the directories in it, everything else, its descriptor), each directory before what is in it; one taken out of the second is not gone
    into. No link is followed: one that leads to a directory is among everything else. `over` gets the directories that are too deep."""
    first = os.open(top, DIRECTORY, dir_fd=dir_fd)
    fd = os.dup(first)
    way: list[tuple[str, tuple[int, int], Iterator[str]]] = []               # from `top` to where `fd` is: path, what it was, what is left in it
    path = top
    try:
        while True:
            dirs, rest = _parts(fd)
            yield path, dirs, rest, fd
            way.append((path, _is(fd), iter(dirs)))
            while (below := _next(fd, way[-1], over)) is None:
                way.pop()
                if not way:
                    return
                fd = _up(fd, first, way)
            os.close(fd)
            path, fd = below
    finally:
        os.close(fd)
        os.close(first)


def _parts(fd: int) -> tuple[list[str], list[str]]:
    dirs, rest = [], []
    with os.scandir(fd) as found:
        for x in found:
            (dirs if x.is_dir(follow_symlinks=False) else rest).append(x.name)
    return dirs, rest


def _is(fd: int) -> tuple[int, int]:
    st = os.fstat(fd)
    return st.st_dev, st.st_ino


def _next(fd: int, here: tuple, over: list[str] | None) -> tuple[str, int] | None:
    for name in here[2]:
        path = os.path.join(here[0], name)
        if len(os.fsencode(path)) > LONGEST:
            if over is not None:
                over.append(path)
            continue
        try:
            return path, os.open(name, DIRECTORY, dir_fd=fd)
        except OSError:                                                      # it went, or it is another thing by now
            continue
    return None


def _up(fd: int, first: int, way: list) -> int:
    """The descriptor of the last one of `way`, instead of that of a directory in it. One that was moved meanwhile has another `..`: then the way is
    gone from the top again, as far as it is still the same."""
    up = os.open("..", DIRECTORY, dir_fd=fd)
    os.close(fd)
    if _is(up) == way[-1][1]:
        return up
    os.close(up)
    at = os.dup(first)
    for i, (path, was, _) in enumerate(way[1:], 1):
        try:
            below = os.open(os.path.basename(path), DIRECTORY, dir_fd=at)
        except OSError:
            below = None
        if below is None or _is(below) != was:
            if below is not None:
                os.close(below)
            del way[i:]
            break
        os.close(at)
        at = below
    return at
