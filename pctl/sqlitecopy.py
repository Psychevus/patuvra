"""SQLite files in the volumes a backup takes: a consistent copy of each one beside the plain copy.

A file copy of a database that is being written is not that database: with a busy writer every one of four restored
copies was malformed, and the backup said "ok". SQLite's own backup function reads one state of it, while the app goes
on writing (four of four intact, 0.2 s for 115 MB). So before the files' snapshot each SQLite file (by its first 16
bytes, whatever its name) is copied that way into a directory of root's, which rides the same snapshot:

    find(dirs)                      [(directory, relative path, size)], in each directory the one written last first
    copy_all(p, dirs, stage)        {"copies": [{"path", "copy", "bytes"}], "failed": [{"path", "error"}]}
    copy_these(p, found, stage)     the same for what find() returned
    check(copy)                     [] or what PRAGMA quick_check says is wrong with a restored copy
    put_back(copy, base, rel)       the copy in place of the plain file, without that file's -wal, -shm and -journal

Where the plain files are copied first (a seed, a rehearsal, the standby), only a database that was written meanwhile
needs its own copy: livecopy.Meanwhile.

The files are an app's, so the app decides what is in them. They are not opened as root: the work is done by a child
process that sees nothing but the two directories (a mount namespace of its own and a chroot), has no network, no
capabilities, and the file owner's user id. A writer waits while the copy is read only in SQLite's rollback-journal mode
(about two seconds for each gigabyte); in WAL mode it does not notice.
"""
from __future__ import annotations

import collections
import contextlib
import ctypes
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

MAGIC = b"SQLite format 3\0"
MAX_FILES = 500                     # of each directory: one app's thousands take neither the others' place nor the night
KEEP = 1 << 30                      # bytes that stay free on the file system the copies are written to (room)
TIMEOUT = 3600
COPY = "db"                         # the name of a copy in its own directory
SHIPPING = "sqlite-standby"         # in root's ledger: copies on their way to the standby, for minutes. In no backup
_FLAGS = {"newns": 0x00020000, "newnet": 0x40000000, "newipc": 0x08000000, "bind": 4096, "rec": 16384, "private": 1 << 18}


def find(dirs: list[str], since: int = 0) -> list[tuple[str, str, int]]:
    """(directory, relative path, size) of every SQLite file below `dirs`; in each directory the one written last is first.
    since: only those made, replaced or written after that moment (ns)."""
    out: list[tuple[str, str, int]] = []
    for base in dirs:
        if not os.path.isdir(base) or os.path.islink(base):
            continue
        here = []
        for root, _dirs, files, dfd in os.fwalk(base, follow_symlinks=False):
            for name in files:
                if (seen := _database(name, dfd, since)):
                    here.append((*seen, os.path.relpath(os.path.join(root, name), base)))
        out += [(base, rel, size) for _at, size, rel in sorted(here, reverse=True)]
    return out


def _database(name: str, dfd: int, since: int) -> tuple[int, int] | None:
    """(when it was written last, its size), None: no SQLite file."""
    try:
        if since:
            st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
            if max(st.st_mtime_ns, st.st_ctime_ns) < since:
                return None
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size < 512 or os.read(fd, 16) != MAGIC:
            return None
    finally:
        os.close(fd)
    at = st.st_mtime_ns
    with contextlib.suppress(OSError):                 # with a write-ahead log, that is what is written
        at = max(at, os.stat(f"{name}-wal", dir_fd=dfd, follow_symlinks=False).st_mtime_ns)
    return at, st.st_size


def discard(stage: Path) -> None:
    shutil.rmtree(stage, ignore_errors=True)


def copy_all(p, dirs: list[str], stage: Path) -> dict:
    """A consistent copy of every SQLite file below `dirs`, each in its own directory of `stage` (made anew)."""
    return copy_these(p, find(dirs), stage)


def room(fs: os.statvfs_result) -> int:
    """What a copy may take of this file system: all but KEEP, and of a small one all but a twentieth. (A twentieth of every one was 50 GB
    of a disk of 1 TB: with less free, a backup failed for want of the room for 60 MB.)"""
    return fs.f_bavail * fs.f_frsize - min(KEEP, fs.f_blocks * fs.f_frsize // 20)


def copy_these(p, files: list[tuple[str, str, int]], stage: Path) -> dict:
    discard(stage)
    stage.mkdir(mode=0o700, parents=True)
    copies, failed, of = [], [], collections.Counter()
    for base, rel, size in files:
        path = os.path.join(base, rel)
        of[base] += 1
        if of[base] > MAX_FILES:
            failed.append({"path": path, "error": f"more than {MAX_FILES} databases in {base}: those written last have a copy"})
            continue
        if size > room(os.statvfs(stage)):
            failed.append({"path": path, "error": f"no room for a consistent copy ({p.fmt_bytes(size)})"})
            continue
        d = stage / hashlib.sha256(os.fsencode(path)).hexdigest()[:32]      # the same file, the same name, every time
        d.mkdir(mode=0o700)
        try:
            _child("copy", base, rel, d)
            copies.append({"path": path, "copy": str(d / COPY), "bytes": (d / COPY).stat().st_size})
        except (OSError, ValueError, subprocess.SubprocessError) as e:
            shutil.rmtree(d, ignore_errors=True)
            failed.append({"path": path, "error": p.redact(str(e))[-200:]})
    return {"copies": copies, "failed": failed}


def check(copy: Path) -> list[str]:
    try:
        return _child("check", str(copy.parent), copy.name, None)
    except (OSError, ValueError, subprocess.SubprocessError) as e:
        return [str(e)[-200:]]


def put_back(copy: Path, base: str | Path, rel: str) -> None:
    """The consistent copy takes the place of the plain file `rel` below `base`, with its owner and mode; the journal files
    beside it belong to the file that is replaced. FileNotFoundError: its directory is not there, so there is nothing to replace.

    What lies below `base` is an app's doing, and it was read at another moment than the copy: a directory the app had
    swapped for a link in between led root out of the volume, to /root/.ssh say. Each part of the way is opened by
    itself, and a link is an error."""
    *way, name = Path(rel).parts
    if ".." in way or os.path.isabs(rel):
        raise OSError(f"{rel} is not a place below {base}")
    try:
        source = os.open(copy, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        raise OSError(f"the consistent copy of {rel} is missing") from None
    at = -1
    with os.fdopen(source, "rb") as src:
        try:
            at = os.open(base, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            for d in way:
                below = os.open(d, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=at)
                os.close(at)
                at = below
            try:
                st = os.stat(name, dir_fd=at, follow_symlinks=False)
            except FileNotFoundError:
                st = os.fstat(at)
            if stat.S_ISLNK(st.st_mode):
                raise OSError(f"{rel} is a link")
            tmp = f".{name}.restoring"
            for x in (tmp, f"{name}-wal", f"{name}-shm", f"{name}-journal"):
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(x, dir_fd=at)
            with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=at), "wb") as dst:
                shutil.copyfileobj(src, dst, 1 << 20)
                os.fchown(dst.fileno(), st.st_uid, st.st_gid)
                os.fchmod(dst.fileno(), stat.S_IMODE(st.st_mode) if stat.S_ISREG(st.st_mode) else 0o600)
                os.fsync(dst.fileno())
            os.replace(tmp, name, src_dir_fd=at, dst_dir_fd=at)
        finally:
            if at >= 0:
                os.close(at)


# ------------------------------------------------------------------------------------------------- the child process
def _child(what: str, base: str, rel: str, out: Path | None) -> list[str]:
    st = os.stat(os.path.join(base, rel), follow_symlinks=False)
    if out is not None and os.geteuid() == 0:
        os.chown(out, st.st_uid, st.st_gid)
    r = subprocess.run([sys.executable, "-I", os.path.abspath(__file__), what, base, rel, str(out or ""), str(st.st_uid), str(st.st_gid)],
                       capture_output=True, text=True, timeout=TIMEOUT, env={"PATH": "/usr/bin:/bin"})
    if r.returncode != 0:
        raise ValueError((r.stderr.strip().splitlines() or [f"exit {r.returncode}"])[-1])
    return json.loads(r.stdout or "[]")


def _sys(libc, name: str, *args) -> None:
    if getattr(libc, name)(*args) != 0:
        e = ctypes.get_errno()
        raise OSError(e, f"{name}: {os.strerror(e)}")


def _jail(base: str, out: str, uid: int, gid: int) -> tuple[str, str]:
    """Only the two directories, no network, no capabilities, the owner's id. Returns their names inside."""
    libc = ctypes.CDLL(None, use_errno=True)
    libc.mount.argtypes = (ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_char_p)
    f = _FLAGS
    _sys(libc, "unshare", f["newns"] | f["newnet"] | f["newipc"])
    _sys(libc, "mount", b"none", b"/", None, f["rec"] | f["private"], None)
    root, here = "/tmp", [(n, os.open(d, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW)) for n, d in (("src", base), ("out", out)) if d]
    _sys(libc, "mount", b"tmpfs", root.encode(), b"tmpfs", 0, b"size=64k,mode=0755")
    for name, fd in here:                              # by descriptor: a directory below /tmp is hidden by now
        os.mkdir(f"{root}/{name}")
        _sys(libc, "mount", f"/proc/self/fd/{fd}".encode(), f"{root}/{name}".encode(), None, f["bind"], None)
        os.close(fd)
    os.chroot(root)
    os.chdir("/")
    for cap in range(64):                              # PR_CAPBSET_DROP: gone for good, also for user id 0
        libc.prctl(24, cap, 0, 0, 0)
    os.setgroups([])
    os.setresgid(gid, gid, gid)
    os.setresuid(uid, uid, uid)
    if uid == 0:                                       # no userns-remap and a root app: an id without its powers
        hdr, data = (ctypes.c_uint32 * 2)(0x20080522, 0), (ctypes.c_uint32 * 6)()
        _sys(libc, "capset", hdr, data)
    _sys(libc, "prctl", 38, 1, 0, 0, 0)                # PR_SET_NO_NEW_PRIVS
    return "/src", "/out"


def _open(sqlite3, quote, base: str, rel: str):
    con = sqlite3.connect(f"file:{quote(os.path.join(base, rel))}?mode=ro", uri=True, timeout=60)
    con.execute("PRAGMA trusted_schema=OFF")
    return con


def main(argv: list[str]) -> int:
    import sqlite3                                     # everything is loaded before the chroot hides Python's own files
    from urllib.parse import quote
    what, base, rel, out, uid, gid = argv
    if os.geteuid() == 0:
        base, out = _jail(base, out, int(uid), int(gid))
    con = _open(sqlite3, quote, base, rel)
    if what == "copy":
        dst = sqlite3.connect(os.path.join(out, COPY))
        dst.execute("PRAGMA journal_mode=OFF")
        con.backup(dst, pages=-1)                      # in one step: a step at a time starts anew after every write
        dst.close()
        print("[]")
    else:
        rows = [r[0] for r in con.execute("PRAGMA quick_check(5)")]
        print(json.dumps([] if rows == ["ok"] else rows))
    con.close()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except Exception as e:  # noqa: BLE001 - one line for the parent, which reports it by the file's name
        print(f"{type(e).__name__}: {e}", file=sys.stderr)
        sys.exit(1)
