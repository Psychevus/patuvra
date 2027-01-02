"""Writing below a tree someone else can write, without following their links.

0.20 made root check, before a write below the state or run tree, that no part of the path is a symbolic link,
then open the path by name. Between the check and the open the broker can swap a directory for a link (it wins such
races: tests/realistic/apex_boundary_e2e.py --race), and the build tree (/var/lib/paas-build), which the broker could
also write (up to 0.23; the build VM's user still writes part of it), had no check at all: the build worker appended
build logs, wrote records, images and known_hosts by name.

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


# Trees whose files the console broker, as its own user, shares with root (brokeraccess.py):
# there a file's group permissions (the ACL mask that gives the broker its access) are its owner's, but execute, so
# a mode written here (0600, 0400) does not shut the broker out. Empty unless pctl registers them.
SHARED: set[Path] = set()
# Every tree another writer (the console broker) can change, registered by pctl's Ctx outside the broker: what root
# makes, writes, locks or chmods below one is reached without following a link (pctl._UNTRUSTED_TREES is this set).
UNTRUSTED: set[Path] = set()
READABLE: set[Path] = set()      # trees it only reads (the build records): the group gets read, and traverse
EXCLUDED: set[Path] = set()      # below a shared tree, what it is not given (the proxy's keys, the apps' secrets)


ACL_ACCESS, ACL_DEFAULT = "system.posix_acl_access", "system.posix_acl_default"


def widened(path, mode: int, is_dir: bool = False) -> int:
    """`mode` with the group bits a shared tree gives: in a shared tree the group gets what the owner has (execute
    too for a directory), in a readable one read (and traverse), elsewhere `mode` as given. The other bits stay."""
    owner = (mode >> 6) & 7
    if EXCLUDED and tree_of(path, EXCLUDED) is not None:
        return mode
    tree = tree_of(path, SHARED | READABLE)        # the innermost: a readable tree inside a shared one is readable
    if tree is None:
        return mode
    if tree in READABLE and tree not in SHARED:
        return mode | ((owner & 5 if is_dir else owner & 4) << 3)
    return mode | ((owner if is_dir else owner & 6) << 3)


def has_acl(target, default: bool = False) -> bool:
    """Whether `target` (a path, not followed, or a descriptor) carries an ACL: its access ACL, or with `default`
    the default ACL a directory hands to what is made in it."""
    name = ACL_DEFAULT if default else ACL_ACCESS
    try:
        if isinstance(target, int):
            os.getxattr(target, name)
        else:
            os.getxattr(target, name, follow_symlinks=False)
        return True
    except OSError:
        return False


def shared_mode(path, mode: int, is_dir: bool = False, acl_of=None, default: bool = False) -> int:
    """`mode` for a new entry at `path` (or a chmod of one), widened as `widened` says only where an ACL is there to
    hold the group bits (with an ACL they are its mask, so its named group gets them and the owning group only its
    own entry): `acl_of` (default `path`) has its access ACL, or with `default` the directory a new entry is made
    in has a default ACL. Without one the bits would go to the owning group: `mode` as given."""
    w = widened(path, mode, is_dir)
    if w == mode or not has_acl(path if acl_of is None else acl_of, default):
        return mode
    return w


# os.path.abspath keeps two slashes at the front (POSIX lets a system read those as it likes; Linux reads one), so that
# `//srv/x` was in no tree. tree_of is asked for every file read and written (1,450 times in one `metrics collect` with 24
# environments), so it works on the paths' text: over pathlib's parents it was half of that command's time.
def _plain(path) -> str:
    a = os.path.abspath(path)
    return a[1:] if a.startswith("//") else a


def tree_of(path, trees) -> Path | None:
    """The innermost of `trees` that holds `path`."""
    p = _plain(path)
    held = [t for t in map(_plain, trees) if p == t or p.startswith(t if t == "/" else t + "/")]
    return Path(max(held, key=len)) if held else None


def open_dir(path, trees, create: bool = True, mode: int = 0o777) -> int:
    """A file descriptor of directory `path`, reached without following a link below its tree."""
    p = Path(_plain(path))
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
                    os.mkdir(part, shared_mode(cur, mode, True, acl_of=fd, default=True), dir_fd=fd)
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
    the watchdog, reconcile and every deploy; it is refused instead."""
    p = Path(path)
    inside = tree_of(p, trees) is not None
    writing = flags & (os.O_WRONLY | os.O_RDWR)
    trunc = flags & os.O_TRUNC
    dfd = open_dir(p.parent, trees)
    try:
        try:
            fd = os.open(p.name, (flags & ~os.O_TRUNC | os.O_NONBLOCK if inside else flags) | os.O_NOFOLLOW
                         | os.O_CLOEXEC, shared_mode(p, mode, acl_of=dfd, default=True), dir_fd=dfd)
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


def _drop_acls(fd: int) -> None:
    for name in (ACL_DEFAULT, ACL_ACCESS):
        try:
            os.removexattr(fd, name)
        except OSError as e:
            if e.errno not in (errno.ENODATA, getattr(errno, "ENOATTR", errno.ENODATA), errno.EOPNOTSUPP,
                               errno.ENOTSUP, errno.EACCES, errno.EPERM):
                raise


def _meta(fd: int, path, mode: int, is_dir: bool, uid, gid, private: bool, expect_uid) -> os.stat_result:
    st = os.fstat(fd)
    if expect_uid is not None and st.st_uid != expect_uid:
        raise LinkRefused(errno.EPERM, f"{path} belongs to uid {st.st_uid}, not {expect_uid}: refusing")
    me = os.geteuid()
    if me != 0 and st.st_uid != me:
        return st                         # not ours (the broker on a directory root made): its owner set its mode
    if private:
        _drop_acls(fd)                    # first: with an ACL, the mode's group bits would be its mask
    if uid is not None:
        os.fchown(fd, uid, uid if gid is None else gid)
    os.fchmod(fd, mode if private else shared_mode(path, mode, is_dir, acl_of=fd))
    return st


def prepare_dir(path, trees, mode: int, uid: int | None = None, gid: int | None = None, private: bool = False,
                expect_uid: int | None = None, create: bool = True) -> os.stat_result:
    """mkdir -p, then chown and chmod, of a directory below a tree another writer shares: every step on a
    descriptor reached without following a link below the tree (open_dir), never by name, so a link left at the name
    (or above it) is refused instead of handing its target to root's chown and chmod. private: drop the ACLs
    a shared tree's default ACL gave it first (what the broker is not given). expect_uid: refuse a directory someone
    else made. In a shared tree the mode's group bits widen where an ACL holds them (shared_mode). Another user than
    root leaves a directory it does not own as it is."""
    if tree_of(path, trees) is None:
        raise ValueError(f"prepare_dir: {path} is not below any of {sorted(map(str, trees))}")
    fd = open_dir(path, trees, create=create, mode=0o700)
    try:
        return _meta(fd, path, mode, True, uid, gid, private, expect_uid)
    finally:
        os.close(fd)


def prepare_file(path, trees, mode: int, uid: int | None = None, gid: int | None = None) -> os.stat_result:
    """chown and chmod of an existing regular file below a tree another writer shares, on a descriptor (its directory
    reached by open_dir, the file opened O_NOFOLLOW and without blocking): a link, a FIFO or a device there is refused, and so is a file with more than one name (a hard link: the change would reach the file it shares an
    inode with)."""
    p = Path(path)
    if tree_of(p, trees) is None:
        raise ValueError(f"prepare_file: {p} is not below any of {sorted(map(str, trees))}")
    dfd = open_dir(p.parent, trees, create=False)
    try:
        try:
            fd = os.open(p.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dfd)
        except OSError as e:
            if e.errno == errno.ELOOP:
                raise LinkRefused(e.errno, f"refusing to change a symbolic link's target: {p}") from e
            raise
    finally:
        os.close(dfd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise Unreadable(errno.EINVAL, f"not a regular file: {p}")
        if st.st_nlink != 1:
            raise LinkRefused(errno.EMLINK, f"refusing to change a file with {st.st_nlink} names: {p}")
        return _meta(fd, p, mode, False, uid, gid, False, None)
    finally:
        os.close(fd)


def ensure_dir(path, mode: int, uid: int | None = None, gid: int | None = None, private: bool = False,
               expect_uid: int | None = None) -> os.stat_result:
    """prepare_dir below the registered trees (UNTRUSTED); elsewhere, where no other writer reaches, mkdir -p by
    name and the rest on a descriptor of the directory itself (its last component not followed). For root's
    `mkdir; os.chmod(d, ...)` pairs, which followed a link the broker left at d."""
    if tree_of(path, UNTRUSTED) is not None:
        return prepare_dir(path, UNTRUSTED, mode, uid, gid, private, expect_uid)
    p = Path(path)
    p.mkdir(parents=True, exist_ok=True)
    try:
        fd = os.open(p, DIR_FLAGS)
    except OSError as e:
        if e.errno in (errno.ELOOP, errno.ENOTDIR):
            raise LinkRefused(e.errno, f"refusing to change a symbolic link's target: {p}") from e
        raise
    try:
        return _meta(fd, p, mode, True, uid, gid, private, expect_uid)
    finally:
        os.close(fd)


def not_dockers(path, uid: int) -> bool:
    """Docker makes the directory that a mount names and that is not there, as the root of its containers (UID, as this host counts it), and nobody can
    use that one. An empty one of theirs goes, and True is the answer; anything else stays."""
    p = Path(path)
    try:
        fd = open_dir(p.parent, UNTRUSTED, create=False)
    except OSError:
        return False
    try:
        st = os.stat(p.name, dir_fd=fd, follow_symlinks=False)
        if not uid or st.st_uid != uid or not stat.S_ISDIR(st.st_mode):
            return False
        os.rmdir(p.name, dir_fd=fd)
        return True
    except OSError:
        return False                                  # not there, or not empty: whoever needs it says what is wrong with it
    finally:
        os.close(fd)


def set_file(path, mode: int, uid: int | None = None, gid: int | None = None) -> os.stat_result:
    """prepare_file below the registered trees; elsewhere the file opened without following its last component."""
    if tree_of(path, UNTRUSTED) is not None:
        return prepare_file(path, UNTRUSTED, mode, uid, gid)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as e:
        if e.errno == errno.ELOOP:
            raise LinkRefused(e.errno, f"refusing to change a symbolic link's target: {path}") from e
        raise
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise Unreadable(errno.EINVAL, f"not a regular file: {path}")
        return _meta(fd, path, mode, False, uid, gid, False, None)
    finally:
        os.close(fd)


def replace_in_dir(path, data: str | bytes, mode: int = 0o600) -> None:
    """write_atomic with the file's own directory as the tree: a fresh temporary name (O_EXCL | O_NOFOLLOW) renamed
    over the file, in that directory opened without following a link. For modules that wrote "<name>.tmp" by name in
    a directory the broker can write."""
    write_atomic(path, data, {Path(path).parent}, mode=mode)


@contextlib.contextmanager
def dir_lock(path):
    """flock(LOCK_EX) on a lock file in its own directory, opened as open_file opens files below a tree: no link,
    no FIFO, no hard link. In a directory shared with the broker whoever comes first makes it for both; one that root
    made for itself alone (0.23 to 0.25) is opened to it. Yields the descriptor."""
    import fcntl
    fd = open_file(path, os.O_RDWR | os.O_CREAT, 0o600, {Path(path).parent})
    try:
        st = os.fstat(fd)
        if st.st_uid == os.geteuid() and (want := shared_mode(path, 0o600, acl_of=fd)) & ~st.st_mode:
            os.fchmod(fd, want)
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield fd
    finally:
        os.close(fd)


def fopen(path, how: str, trees, mode: int = 0o600):
    """A Python file object for "w", "wb", "a", "ab" (created 0600 unless `mode`), opened as open_file does."""
    flags = {"w": os.O_WRONLY | os.O_CREAT | os.O_TRUNC, "a": os.O_WRONLY | os.O_CREAT | os.O_APPEND}[how[0]]
    return os.fdopen(open_file(path, flags, mode, trees), how)


def append_whole(fd: int, line: bytes) -> None:
    """One record at the end of a record file: all of it and on the disk, or an error. Up to 0.27 a write that a full disk cut short passed for
    a whole one: the record was lost, and the next one with it, written into the same line. The rest is not written
    after it (another process may have written meanwhile): the caller hears of it, and the next append begins a line of its own."""
    if size := os.fstat(fd).st_size:
        with contextlib.suppress(OSError):               # opened for writing only: nothing is known of its end
            if os.pread(fd, 1, size - 1) != b"\n":
                line = b"\n" + line
    n = os.write(fd, line)
    if n != len(line):
        raise OSError(errno.ENOSPC, f"only {n} of a record's {len(line)} bytes were written: is the disk full?")
    os.fsync(fd)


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
                os.fchmod(f.fileno(), shared_mode(p, mode, acl_of=f.fileno()))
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


def open_read(path, trees=None) -> int:
    """A regular file's descriptor, for reading. Below a registered tree (UNTRUSTED unless `trees`) its directory is
    reached without following a link and the file opened O_NOFOLLOW: up to 0.23 root read the broker's trees by name,
    so a link the broker left at a state file had root read a file the broker cannot (the registry credentials in
    /etc/paas/docker, hidden from its unit) and write what it read back into the state tree, where the broker reads
    it; such a link is Unreadable now. Never blocking: a FIFO or a device is Unreadable too.
    FileNotFoundError passes through."""
    p = Path(path)
    trees = UNTRUSTED if trees is None else trees
    if tree_of(p, trees) is not None:
        try:
            dfd = open_dir(p.parent, trees, create=False)
        except LinkRefused as e:
            raise Unreadable(errno.ELOOP, f"refusing to read through a symbolic link: {p}") from e
        try:
            fd = os.open(p.name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dfd)
        except OSError as e:
            if e.errno == errno.ELOOP:
                raise Unreadable(errno.ELOOP, f"refusing to read through a symbolic link: {p}") from e
            raise
        finally:
            os.close(dfd)
    else:
        fd = os.open(p, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise Unreadable(errno.EINVAL, f"not a regular file: {p}")
        os.set_blocking(fd, True)
    except BaseException:
        os.close(fd)
        raise
    return fd


def read_bounded(path, limit: int = READ_MAX, trees=None) -> bytes:
    """A regular file's bytes, at most `limit`, opened by open_read (no link below a registered tree, never
    blocking): a FIFO (which blocks an open or a read forever), a device (/dev/zero never ends), a link or a file
    larger than the limit planted where root expects its state is refused instead of hanging, exhausting or
    misleading root. FileNotFoundError passes through. trees: as open_read takes them."""
    fd = open_read(path, trees)
    try:
        st = os.fstat(fd)
        if st.st_size > limit:
            raise Unreadable(errno.EFBIG, f"larger than {limit} bytes: {path}")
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


def read_bytes(path, limit: int = READ_MAX) -> bytes:
    """Path.read_bytes() as read_bounded reads (no link below a registered tree, no FIFO, at most `limit`)."""
    return read_bounded(path, limit)


def read_text(path, errors: str = "strict", limit: int = READ_MAX) -> str:
    """Path.read_text() (UTF-8) as read_bounded reads."""
    return read_bounded(path, limit).decode("utf-8", errors)


def ropen(path, mode: str = "r", **kw):
    """open(path, "r" or "rb") on open_read's descriptor: for files read in a stream (hashed, parsed line by line)."""
    if any(c in mode for c in "wax+"):
        raise ValueError(f"ropen reads only, not {mode!r}")
    return os.fdopen(open_read(path), mode, **kw)


def last_lines(data: bytes, n: int) -> list[bytes]:
    """The last `n` lines of `data` (without their newlines), found from its end: what it costs is the lines it
    returns, never the lines `data` holds. A record file of twenty million empty lines planted where root reads its
    newest records cost root 2.7 GB and 26 s through splitlines() and a parse of every line."""
    out: list[bytes] = []
    end = len(data)
    if end and data[end - 1:end] == b"\n":
        end -= 1
    while end > 0 and len(out) < n:
        i = data.rfind(b"\n", 0, end)
        out.append(data[i + 1:end])
        if i < 0:
            break
        end = i
    out.reverse()
    return out


# What json.loads makes of a file is up to 22 times its size in objects: 60 MiB of "{}," cost root 1.4 GB.
# Before parsing a file over a mebibyte, its brackets and commas (an upper bound on the values the parse makes) are
# counted, at C speed and without allocating.
JSON_VALUES_MAX = 2_000_000
JSON_SCAN_FROM = 1 << 20


def json_values_over(data: bytes, budget: int = JSON_VALUES_MAX) -> bool:
    """True when parsing `data` could make more than `budget` values (each costs root at least ~30 bytes)."""
    if len(data) <= JSON_SCAN_FROM:
        return False
    return data.count(b",") + data.count(b"[") + data.count(b"{") + 1 > budget


class TooCostly(ValueError):
    """A JSON file whose parse could make more values than its reader's budget: read as a corrupt one."""


class Damaged(ValueError):
    """A record that is no JSON: torn, or changed by hand. It carries the file's name, which json's own error has not."""


def load_json(path, limit: int = READ_MAX, values: int = JSON_VALUES_MAX, trees=None):
    """json.loads of a file read as read_bounded reads it, refused (TooCostly, a ValueError) when its parse could
    make more than `values` values. Every JSON file root parses goes through this or pctl.read_json
    (tests/unit/test_record_parse_cost.py lists the rest)."""
    data = read_bounded(path, limit, trees)
    if json_values_over(data, values):
        raise TooCostly(f"{path}: its parse could make more than {values} values")
    return loads(data, path)


def record(path) -> dict | None:
    """A JSON file that holds an object; None: there is no such file. One that is there and cannot be used is Damaged, for
    those who would otherwise write a new, empty one over it."""
    try:
        d = load_json(path)
    except FileNotFoundError:
        return None
    except ValueError as e:
        raise e if isinstance(e, Damaged) else Damaged(f"{path} cannot be read: {e}") from e
    if not isinstance(d, dict):
        raise Damaged(f"{path} cannot be read: it holds no record")
    return d


def loads(data, what="a value"):
    """json.loads where JSON nested deeper than the interpreter's stack is refused as TooCostly (a ValueError, as any
    bad JSON is) instead of a RecursionError readers do not expect: for a record or a line root parses from a file or
    a journal field others write (ten kilobytes of "[" are enough)."""
    import json
    try:
        return json.loads(data)
    except RecursionError as e:
        raise TooCostly(f"{what}: nested deeper than a parse may go") from e
    except ValueError as e:
        raise Damaged(f"{what} cannot be read: {e}") from e


def read_tail(path, limit: int, trees) -> bytes:
    """The last `limit` bytes of a regular file, cut back to whole lines; opened as open_file opens it (no link,
    no FIFO, no device, never blocking). For files root only ever needs the end of (its jsonl records): their
    growth can no longer make root read, or fail to read, the whole file. FileNotFoundError passes."""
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
