"""The console broker's own user, and what it may reach of root's files.

Up to 0.23 the broker ran as root (sandboxed, with five capabilities, CAP_DAC_READ_SEARCH and CAP_DAC_OVERRIDE among
them): it read and wrote every file its mount namespace showed, whatever the file's mode, and root's state files are
0600 because pctl's umask is 0077. As the user paas-broker with no capabilities it needs those files to
say so. They do, through POSIX ACLs on the trees it shares with root:

* the trees it writes (the state and run trees, and the /etc/paas directories Bridge manages) carry a default ACL
  that gives the group paas-broker what their owner has: every directory created below them, by root or by the broker,
  inherits it, whatever the creating process's umask (a default ACL replaces the umask), so pctl's own umask and its
  many mkdir calls stay as they are. The other entry of the default ACL is empty, as umask 0077 makes it.
* a file's group permissions are the ACL's mask, which a create mode or a chmod sets: safefs widens the mode of what
  it writes in these trees (owner bits copied to the group), and the directories pctl chmods there get 0770, not
  0700 (a 0700 there would shut the broker out again: `check` finds those).
* the files it only reads (platform.toml, the signers, the integration store's identity, the web sign-in's settings,
  the build records and logs, the state repository root applies and a standalone server's own one it clones from,
  root's minutely samples) get a named-group read entry, and /etc/paas, root's git home and /srv/git a traverse-only
  one.

The ACLs are stored as the kernel's extended attributes (system.posix_acl_access, system.posix_acl_default),
written here with os.setxattr: no acl package is needed. ext4, xfs, btrfs and the tmpfs of /run (Ubuntu's and
Debian's kernels) keep them. `pctl broker-access apply` (bootstrap, every upgrade) puts them on the trees and below,
without following links; `check` lists what the broker could not reach; the run tree, which is empty after a boot,
gets its ACL from the first pctl run as root (ensure_root).

What this takes away is the rest of the host: a broker that is not root reads nothing outside these entries but what any
user may read. Since 0.26 it also takes away most of the state tree (OPX-20 of the reassessment of 0.25.0): root decides by
the records there (what serves, what a person left or approved, which releases failed, what Git asked for), and until
then the broker could write every one of them, so root had to distrust its own files. Now the broker reads the tree and
writes only the directories in WRITES and the event log; an approval is a root action like a rollback (rootcall.py). Root
still opens everything there as written by someone else (safefs): a server that ran 0.25 has files it was.
"""
from __future__ import annotations

import contextlib
import errno
import grp
import json
import os
import stat
import struct
import time
from pathlib import Path

USER = "paas-broker"
ACCESS, DEFAULT = "system.posix_acl_access", "system.posix_acl_default"
USER_OBJ, NAMED_USER, GROUP_OBJ, NAMED_GROUP, MASK, OTHER = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20
UNDEFINED = 0xFFFFFFFF
VERSION = 2

# what the broker gets, relative to the platform's paths: (path, how, below)
#   rw   read and write, inherited by everything created below (directories)
#   r    read (and traverse, for a directory), on what is there now and below it
#   x    traverse only (a directory on the way)
ETC = Path("/etc/paas")
# the proxy's access log (pctl.EDGE_ACCESS_LOG's directory): Bridge's traffic and release signals fold it. The proxy
# writes it as its own uid; up to 0.23 the broker read it as root with CAP_DAC_READ_SEARCH, its own user reads it
# through this entry and the proxy's file mode 0640 (render_caddy), never writes it
EDGE_LOGS = Path("/var/log/paas-edge")


def etc_plan(etc: Path = ETC) -> tuple:
    return (
        (etc, "x", False),
        (etc / "platform.toml", "r", False),
        (etc / "allowed_signers", "r", False),
        (etc / "vault.json", "r", False),
        (etc / "access", "r", True),
        (etc / "ingress", "r", True),        # which names direct HTTPS serves: the setup guide says whether visitors get in
        (etc / "integrations", "rw", True),
        (etc / "services", "rw", True),
        (etc / "keys", "x", False),          # the broker's unit shows it a tmpfs here; without that unit, traverse only
        *((etc / "keys" / d, "rw", True) for d in ("tunnel", "deploy", "users")),
        (etc / "keys" / "integrations.agekey", "r", False),
        (etc / "keys" / "weblogin.json", "r", False),
    )


def gid() -> int | None:
    """The broker's group, or None where it does not exist (a development machine, the unit tests)."""
    try:
        return grp.getgrnam(USER).gr_gid
    except KeyError:
        return None


# ------------------------------------------------------------------------------------------------- the ACL format
def encode(entries) -> bytes:
    """The kernel's xattr form of an ACL: a version, then (tag, perm, id) sorted by tag and id."""
    es = sorted(entries, key=lambda e: (e[0], e[2] if e[0] in (NAMED_USER, NAMED_GROUP) else 0))
    return struct.pack("<I", VERSION) + b"".join(struct.pack("<HHI", t, p, i) for t, p, i in es)


def decode(blob: bytes) -> list[tuple[int, int, int]]:
    if len(blob) < 4 or (len(blob) - 4) % 8 or struct.unpack("<I", blob[:4])[0] != VERSION:
        raise ValueError("not a POSIX ACL")
    return [struct.unpack("<HHI", blob[4 + 8 * i:12 + 8 * i]) for i in range((len(blob) - 4) // 8)]


def _get(target, name: str) -> list[tuple[int, int, int]]:
    """An ACL of `target`: a descriptor, or a path whose last component is not followed."""
    try:
        blob = os.getxattr(target, name) if isinstance(target, int) else os.getxattr(target, name, follow_symlinks=False)
        return decode(blob)
    except OSError as e:
        if e.errno in (errno.ENODATA, getattr(errno, "ENOATTR", errno.ENODATA)):
            return []
        raise


def group_perm(target, g: int) -> int | None:
    """What the named group `g` may do with `target` (a descriptor or a path; its entry limited by the mask), or None
    without an entry."""
    es = _get(target, ACCESS)
    named = [p for t, p, i in es if t == NAMED_GROUP and i == g]
    if not named:
        return None
    mask = [p for t, p, i in es if t == MASK]
    return named[0] & (mask[0] if mask else 7)


def access_acl(mode: int, g: int, perm: int, current: list | None = None) -> bytes:
    """An access ACL that keeps the owner's, the owning group's and others' permissions and gives `g` `perm`. With an
    ACL already there its own entries are kept (the mode's group bits are its mask then, not the owning group's)."""
    cur = {t: p for t, p, i in (current or []) if t in (USER_OBJ, GROUP_OBJ, OTHER)}
    uobj = cur.get(USER_OBJ, (mode >> 6) & 7)
    gobj = cur.get(GROUP_OBJ, (mode >> 3) & 7)
    oth = cur.get(OTHER, mode & 7)
    keep = [(t, p, i) for t, p, i in (current or []) if t == NAMED_USER or (t == NAMED_GROUP and i != g)]
    mask = perm | gobj
    for _t, p, _i in keep:
        mask |= p
    return encode([(USER_OBJ, uobj, UNDEFINED), (GROUP_OBJ, gobj, UNDEFINED), (NAMED_GROUP, perm, g),
                   (MASK, mask, UNDEFINED), (OTHER, oth, UNDEFINED), *keep])


def default_acl(g: int, perm: int = 7) -> bytes:
    """What a directory hands down: its owner's rwx, `g` `perm` (limited by each new entry's mode), nothing else, as
    umask 0077 would."""
    return encode([(USER_OBJ, 7, UNDEFINED), (GROUP_OBJ, 0, UNDEFINED), (NAMED_GROUP, perm, g), (MASK, perm, UNDEFINED),
                   (OTHER, 0, UNDEFINED)])


# ------------------------------------------------------------------------------------------------- the plan
# below the state tree, what Bridge writes itself: requests a person confirms or a timer takes, the catalog's and an
# import's progress, what an integration last said, when an API key was used last, the laptops that signed in, the remote MCP's clients, what its owner is to hear (unsent.py), the vault's proof of deletion
WRITES = ("actions", "api-used", "autodeploy/retry", "catalog", "imports", "integrations", "laptops", "mcp", "notices", "vault")
EVENTS = "events.jsonl"          # appended by both; the journal keeps a copy the broker cannot change (docs/audit.md)
EVENTS_MAX = 5 << 20


def build_plan(build: Path) -> tuple:
    """What Bridge reads of the builds: what is queued, what was built and the logs."""
    return ((build, "x", False), (build / "records", "r", True), (build / "logs", "r", True), (build / "queue", "r", True))


def plan(ctx) -> list[tuple[Path, str, bool]]:
    """Every path the broker gets something on, with what and whether below it too. A path below another's tree is
    its own entry: the outer walk leaves it to it."""
    build, state = Path(ctx.build_root), Path(ctx.state)
    out = [(state, "r", True), (Path(ctx.run), "rw", True), (state / EVENTS, "rw", False),
           *((state / w, "rw", True) for w in WRITES),
           (state / "caddy" / "live", "r", True), (state / "www", "r", True),
           *build_plan(build), (EDGE_LOGS, "r", True)]
    md = getattr(ctx, "metrics_dir", None)          # root's samples: Bridge's charts read them
    return out + ([(Path(os.path.abspath(md)), "r", True)] if md else []) + repo_plan(ctx) \
        + list(etc_plan(Path(getattr(ctx, "etc_dir", None) or ETC)))


# a standalone server's own state repository (= standalone.STATE_REPO, `pctl setup`): root's, 0700, below /srv/git
STANDALONE_REPO = Path("/srv/git/state.git")


def repo_plan(ctx) -> list[tuple[Path, str, bool]]:
    """The state repository root applies, read (Bridge lists its apps, their settings, what autodeploy follows; up to
    0.23 the broker read it as root), and traverse on root's git home above it. Nothing else there: the apps' source
    caches and root's applied-commit floor stay root's alone, and the broker never writes any of it. Release
    gate 0.23.0 r1: without these entries every page that reads the repository answered 500 on an installed server."""
    repo = getattr(ctx, "repo", None)
    if not repo:
        return []
    repo, home = Path(os.path.abspath(repo)), getattr(ctx, "git_home", None)
    out = [(repo, "r", True)]
    if home and Path(os.path.abspath(home)) in repo.parents:
        out.insert(0, (Path(os.path.abspath(home)), "x", False))
    # and a standalone server's own state repository, which the setup guide and Bridge's first steps read (the one
    # root's clone above follows, so nothing the broker does not already read): up to 0.23's release gate the
    # broker's own user could not open it and the guide said steps were missing that were done (gate r2)
    sa = Path(os.path.abspath(STANDALONE_REPO))
    if sa != repo and sa.parent not in (p for p, _h, _b in out):
        out += [(sa.parent, "x", False), (sa, "r", True)]
    return out


def shared_trees(ctx) -> set[Path]:
    """The trees whose new files safefs makes readable (and writable, as their owner has them) to the broker."""
    return {p for p, how, below in plan(ctx) if how == "rw"}


def readable_trees(ctx) -> set[Path]:
    """The trees whose new files safefs makes readable to the broker."""
    return {p for p, how, below in plan(ctx) if how == "r" and below}


def uid() -> int | None:
    """The broker's own user id, or None where it does not exist."""
    import pwd
    try:
        return pwd.getpwnam(USER).pw_uid
    except KeyError:
        return None


def changeable_by_broker(path, g: int | None = None, u: int | None = None) -> Path | None:
    """The first directory on the way to `path` (itself included, links resolved) whose entries the broker's own user
    can change: it owns it, its owning group or its named-group entry has write, or anyone may write it without the
    sticky bit. Whoever holds the broker can then rename or remove whatever is below it (a local backup repository
    there). None when no directory on the way lets it."""
    g = gid() if g is None else g
    u = uid() if u is None else u
    p = Path(os.path.realpath(path))
    for d in [p, *p.parents]:
        try:
            st = os.stat(d)
        except OSError:
            continue                                   # not made yet: whoever may change its parent decides
        if not stat.S_ISDIR(st.st_mode):
            continue
        if u is not None and st.st_uid == u:
            return d
        if st.st_mode & stat.S_IWOTH and not st.st_mode & stat.S_ISVTX:
            return d
        if g is not None:
            if st.st_gid == g and st.st_mode & stat.S_IWGRP:
                return d
            with contextlib.suppress(OSError, ValueError):
                if (group_perm(str(d), g) or 0) & 2:
                    return d
    return None


def excluded(ctx) -> dict[Path, str]:
    """Below the shared trees, what the broker is not given, and why. Neither apply nor check goes below these."""
    r = Path(ctx.run)
    return {
        r / "caddy-admin": "the proxy's admin API: whoever reaches it reconfigures the front door",
        r / "secrets": "the values each app runs with (owned by the containers' users; Bridge's logs are redacted by "
                       "root, through host control)",
        r / "svc": "a service's runtime files with its passwords (its containers read them; Bridge reads root's records)",
    }


def _perm_for(how: str, is_dir: bool, mode: int) -> int:
    if how == "x":
        return 1
    if how == "r":
        return 5 if is_dir else 4
    owner = (mode >> 6) & 7
    return 7 if is_dir else owner & 6


def _set(fd: int, st: os.stat_result, g: int, how: str, inherit: bool) -> bool:
    """Put the entry on one file or directory, through its descriptor; True when something changed."""
    is_dir = stat.S_ISDIR(st.st_mode)
    perm = _perm_for(how, is_dir, st.st_mode)
    changed = False
    if group_perm(fd, g) != perm:
        os.setxattr(fd, ACCESS, access_acl(stat.S_IMODE(st.st_mode), g, perm, _get(fd, ACCESS)))
        changed = True
    if is_dir and inherit:
        want = default_acl(g, 7 if how == "rw" else 5)
        if _get(fd, DEFAULT) != decode(want):
            os.setxattr(fd, DEFAULT, want)
            changed = True
    return changed


MAX_DEPTH = 48          # deeper than any tree pctl makes; a deeper one is reported, not walked (no recursion limit)
ENTRY_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


def _open_at(dfd: int | None, name) -> int | None:
    """A directory or regular file, opened without following a link (from `dfd`, or by name for a walk's root) and
    without blocking; None for a link, a socket, a FIFO or a device (left alone), or what is gone."""
    try:
        fd = os.open(name, ENTRY_FLAGS, dir_fd=dfd) if dfd is not None else os.open(name, ENTRY_FLAGS)
    except OSError as e:
        if e.errno in (errno.ELOOP, errno.ENXIO, errno.ENOENT, errno.ENOTDIR, errno.EOPNOTSUPP, errno.ENOTSUP):
            return None
        raise
    if not (stat.S_ISDIR(os.fstat(fd).st_mode) or stat.S_ISREG(os.fstat(fd).st_mode)):
        os.close(fd)
        return None
    return fd


def _open_root(root: Path, trees) -> int | None:
    """A plan entry's own descriptor: below one of the broker's trees its directories are reached without following a
    link (safefs.open_dir), so a link the broker leaves above it is refused; elsewhere (/etc/paas, root's) by name,
    the last component not followed."""
    import safefs
    root = Path(os.path.abspath(root))
    inside = [t for t in trees if t != root and Path(t) in root.parents]
    if not inside:
        return _open_at(None, root)
    try:
        dfd = safefs.open_dir(root.parent, set(inside), create=False)
    except (FileNotFoundError, NotADirectoryError):
        return None
    except safefs.LinkRefused:
        return None
    try:
        return _open_at(dfd, root.name)
    finally:
        os.close(dfd)


def _walk(root: Path, skip: frozenset = frozenset(), trees=frozenset(), report: list | None = None,
          below: bool = True):
    """(path, descriptor, stat) for `root` and (with `below`) every directory and regular file below it: each entry
    opened from its parent's descriptor without following a link (a name swapped for a link between the listing and
    the open is refused, never followed), without leaving the filesystem and without going into `skip`. The
    descriptor is valid until the next item. Left alone and reported in `report`: a regular file with more than one
    name (a hard link the broker made to a file elsewhere), what is deeper than MAX_DEPTH."""
    fd = _open_root(root, trees)
    if fd is None:
        return
    try:
        st = os.fstat(fd)
        yield from _walk_fd(Path(root), fd, st, skip, st.st_dev, 0, report, below)
    finally:
        os.close(fd)


def _walk_fd(path: Path, fd: int, st, skip, dev: int, depth: int, report, below: bool = True):
    if stat.S_ISREG(st.st_mode) and st.st_nlink > 1:
        if report is not None:
            report.append(f"{path} (more than one name)")
        return                                 # a hard link to a file elsewhere would get the broker's entry
    yield path, fd, st
    if not below or not stat.S_ISDIR(st.st_mode):
        return
    if depth >= MAX_DEPTH:
        if report is not None:
            report.append(str(path))
        return
    try:
        names = sorted(os.listdir(fd))
    except OSError:
        return
    for name in names:
        child = path / name
        if child in skip:
            continue
        cfd = _open_at(fd, name)
        if cfd is None:
            continue
        try:
            cst = os.fstat(cfd)
            if cst.st_dev != dev:
                continue                       # another filesystem: left alone
            yield from _walk_fd(child, cfd, cst, skip, dev, depth + 1, report, below)
        finally:
            os.close(cfd)


def _strip(root: Path, g: int, trees) -> int:
    """Below an excluded directory: no entry for the broker, no default ACL. Returns how many entries changed."""
    import safefs
    n = 0
    for _path, fd, st in _walk(root, trees=trees):
        try:
            had = group_perm(fd, g) is not None or (stat.S_ISDIR(st.st_mode) and _get(fd, DEFAULT))
        except OSError:
            continue
        if had:
            safefs._drop_acls(fd)
            n += 1
    return n


def _roots(ctx) -> frozenset:
    """Where links the broker left may lie: what it writes, and the state tree, all of which it wrote until 0.25."""
    return frozenset(Path(os.path.abspath(p)) for p, how, below in plan(ctx) if how == "rw" and below) | {Path(os.path.abspath(ctx.state))}


def _own(ctx) -> None:
    """Root: what Bridge writes is there before Bridge is (it can make nothing beside it)."""
    import safefs
    for w in WRITES:
        with contextlib.suppress(OSError):
            os.close(safefs.open_dir(Path(ctx.state) / w, _roots(ctx), mode=0o700))
    turn(Path(ctx.state) / EVENTS)


def turn(path: Path, root: bool = True, limit: int = EVENTS_MAX) -> None:
    """Before an event is written: the log is there, with the broker's entry, and below its limit (one generation before it
    is kept). Only root makes and turns it; everybody else waits the moment it takes."""
    path, new = Path(path), Path(f"{path}.new")
    for _ in range(100):
        try:
            if os.stat(path).st_size <= limit or not root:
                return
            there = True
        except FileNotFoundError:
            there = False
        if root:
            try:
                fd = os.open(new, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            except FileExistsError:                # another process is at it, or one was killed at it
                with contextlib.suppress(OSError):
                    if time.time() - os.lstat(new).st_mtime > 60:
                        os.unlink(new)
            else:
                try:
                    if (g := gid()) is not None and os.geteuid() == 0:
                        with contextlib.suppress(OSError):         # a file system without ACLs: `check` says so
                            _set(fd, os.fstat(fd), g, "rw", inherit=False)
                    if there and os.stat(path).st_size > limit:
                        os.replace(path, f"{path}.1")
                    if not os.path.lexists(path):
                        os.replace(new, path)
                    return
                finally:
                    os.close(fd)
                    with contextlib.suppress(FileNotFoundError):
                        os.unlink(new)
        time.sleep(0.01)


def _inner(root: Path, entries) -> frozenset:
    """The plan's other entries below `root`: the walk of `root` leaves them to their own."""
    return frozenset(p for p, _h, _b in entries if p != root and root in p.parents)


def apply(ctx, g: int | None = None) -> dict:
    """Root (bootstrap, upgrades): put the broker's entries on the plan's paths and, where it says so, below them;
    take them off what is excluded. Every change is made on a descriptor (no link followed below a tree)."""
    g = gid() if g is None else g
    if g is None:
        return {"applied": False, "why": f"no group {USER} on this host", "changed": 0, "unsupported": []}
    changed, unsupported, deep = 0, [], []
    excl = frozenset(excluded(ctx))
    trees = _roots(ctx)
    entries = plan(ctx)
    state, u = Path(os.path.abspath(ctx.state)), uid()
    if os.path.isdir(state):
        _own(ctx)
    for root in excl:
        changed += _strip(root, g, trees)
    for root, how, below in entries:
        skip = excl | _inner(root, entries)
        for _path, fd, st in _walk(root, skip, trees, deep, below):
            try:
                if how == "r" and u is not None and st.st_uid == u and os.geteuid() == 0:
                    os.fchown(fd, 0, 0)            # its owner could change it, whatever the entry says (until 0.25)
                    changed += 1
                changed += _set(fd, st, g, how, inherit=below and how in ("rw", "r"))
            except OSError as e:
                if e.errno in (errno.EOPNOTSUPP, errno.ENOTSUP):
                    unsupported.append(str(root))
                    break
                raise
    for sock in (*SOCKETS, GUARD_SOCKET):
        changed += open_socket_dir(sock)
    return {"applied": True, "changed": changed, "unsupported": sorted(set(unsupported)), "left_alone": deep[:20]}


def repositories(ctx, g: int | None = None) -> int:
    """The entries on the state repository and root's clone of it, once more: how many were given. While both had the same files (desired.own_files)
    each file had two names, which every other pass leaves alone; made each one's own, those of the state repository had no entry, and Bridge
    could not read an app's history until somebody ran `pctl broker-access apply` (R15-39, seen after an upgrade from 0.25)."""
    g = gid() if g is None else g
    if g is None:
        return 0
    n, excl, trees, entries = 0, frozenset(excluded(ctx)), _roots(ctx), repo_plan(ctx)
    for root, how, below in entries:
        for _path, fd, st in _walk(root, excl | _inner(root, entries), trees, None, below):
            n += _set(fd, st, g, how, inherit=below)
    return n


def forget(ctx, g: int) -> int:
    """Take the entries of a group number off the plan's paths: files restored from another server carry the number its
    broker's group had, and here it may be somebody else's."""
    trees, n = _roots(ctx), 0
    for root, _how, _below in plan(ctx):
        n += _strip(root, g, trees)
    return n


def _wrong(path: Path, fd: int, st: os.stat_result, how: str, g: int, u: int | None) -> dict | None:
    """What the broker lacks on this one entry, or has and should not. A file it owns is reached as its owner, whatever
    its ACL says of the group: up to 0.25 the files it writes itself with mode 0600 were named after every upgrade."""
    want = _perm_for(how, stat.S_ISDIR(st.st_mode), st.st_mode)
    own = u is not None and st.st_uid == u
    if own and how != "r" and (st.st_mode >> 6) & want == want:
        return None
    try:
        got = group_perm(fd, g)
    except OSError as e:
        got, why = None, e.strerror
    else:
        why = "no entry for the broker" if got is None else f"{got:o} where {want:o} is needed"
    if how == "r" and (own or (got or 0) & 2):
        return {"path": str(path), "needs": "none", "why": "the broker can write what root decides by"}
    if got is None or got & want != want:
        return {"path": str(path), "needs": how, "why": why}
    return None


def _again(path: Path, how: str, trees, g: int, u: int | None) -> dict | None:
    """The same path, opened and looked at once more: None when it is gone, or right by now."""
    fd = _open_root(path, trees)
    if fd is None:
        return None
    try:
        return _wrong(path, fd, os.fstat(fd), how, g, u)
    finally:
        os.close(fd)


AGAIN = 0.5                                    # s until what was found is looked at once more


def check(ctx, g: int | None = None, limit: int = 50, u: int | None = None) -> list[dict]:
    """What the broker cannot reach that the plan gives it: one entry per path, at most `limit`. Said is only what is
    still so half a second later (0.27, R14-215): a file that is being written has another name and mode 0600 until it
    is whole, and one look at that moment stood in the doctor's record for an hour."""
    g = gid() if g is None else g
    u = uid() if u is None else u
    if g is None:
        return []
    out = [{"path": str(sock), "needs": "connect", "why": why} for sock in SOCKETS
           for why in [connect_problem(sock, g)] if why]
    excl = frozenset(excluded(ctx))
    trees = _roots(ctx)
    entries = plan(ctx)
    for root in excl:
        for path, fd, st in _walk(root, trees=trees):
            if group_perm(fd, g):
                out.append({"path": str(path), "needs": "none", "why": "excluded, but the broker has an entry"})
    seen = [(path, how) for root, how, below in entries
            for path, fd, st in _walk(root, excl | _inner(root, entries), trees, below=below) if _wrong(path, fd, st, how, g, u)]
    if seen:
        time.sleep(AGAIN)
    for path, how in seen:
        if len(out) >= limit:
            break
        if still := _again(path, how, trees, g, u):
            out.append(still)
    return out


# The sockets the broker opens by their path (its unit binds the Docker guard's onto /run/docker.sock, so it never walks
# /run/paas-guard): every directory on the way must let its group through, and the socket must be its group's to write.
# systemd makes the directory once per boot with the socket unit's DirectoryMode and leaves one that is there alone, so
# an upgrade from 0.22 (DirectoryMode=0700, the broker was root) kept /run/paas-hostctl 0700 until the next boot: every
# systemctl, systemd-run and log read of Bridge failed with "permission denied".
SOCKETS = (Path("/run/paas-hostctl/ctl.sock"),)
# the Docker guard's directory was kept 0700 from 0.22 in the same way (seen on the live server); the broker reaches that
# socket through its unit's bind, so it is only given its unit's mode again, not checked
GUARD_SOCKET = Path("/run/paas-guard/docker.sock")


def _may(path: Path, g: int, need: int) -> tuple[bool, os.stat_result]:
    st = os.stat(path, follow_symlinks=False)
    try:
        got = group_perm(str(path), g)
    except OSError:
        got = None
    if got is None:
        got = (st.st_mode >> 3) & 7 if st.st_gid == g else st.st_mode & 7
    return got & need == need, st


def connect_problem(sock: Path, g: int) -> str | None:
    """Why the broker's group cannot connect to `sock` by its path; None when it can, or when nothing is there yet
    (a socket unit not started: nothing to judge)."""
    if not os.path.lexists(sock):
        return None
    for path, need, what in [*((d, 1, "pass through") for d in reversed(sock.parents)), (sock, 2, "connect to")]:
        try:
            ok, st = _may(path, g, need)
        except OSError as e:
            return f"{path}: {e.strerror}"
        if stat.S_ISLNK(st.st_mode):
            return f"{path} is a symbolic link"
        if not ok:
            return (f"{path} is {stat.S_IMODE(st.st_mode):04o} (uid {st.st_uid}, gid {st.st_gid}): "
                    f"the broker's group may not {what} it")
    return None


def open_socket_dir(sock: Path) -> int:
    """Root: give the directory of `sock` the socket unit's DirectoryMode (0711) when it is root's and shut to the
    others (an upgrade from 0.22); never through a link, never anyone else's directory. 1 when it changed."""
    if os.geteuid() != 0:
        return 0
    try:
        fd = os.open(sock.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return 0
    try:
        st = os.fstat(fd)
        if st.st_uid != 0 or st.st_mode & 0o001:
            return 0
        os.fchmod(fd, 0o711)
        return 1
    finally:
        os.close(fd)


RECORD = "broker-access.json"     # in the state tree: what root's last check found, for the doctor in Bridge
RECORD_EVERY = 3600
RECORD_FRESH = 3 * 3600


def record(ctx, write_atomic, now: float, every: float = RECORD_EVERY) -> bool:
    """Root (metrics collect, at most hourly): what `check` finds, kept for the doctor. The broker's own user cannot
    walk root's trees to see what it lacks, and a doctor run should not walk them each time. Paths only, at most 20."""
    import clock
    import safefs
    path = Path(ctx.state) / RECORD
    with contextlib.suppress(OSError, ValueError, AttributeError, TypeError):
        if clock.within(safefs.load_json(path, 1 << 16).get("t", 0), every, now):
            return False
    g = gid()
    probs = check(ctx, g, limit=20) if g is not None else []
    write_atomic(path, json.dumps({"t": now, "group": g is not None, "problems": probs}))
    return True


def findings(ctx, now: float) -> list[dict]:
    """The doctor's findings from root's last record: what the broker reaches though it is kept from it (high), what
    it needs and cannot reach (medium: a page of Bridge fails), no group for it. Nothing when the record is older than
    three hours or missing (the metrics timer writes it; no record is no evidence either way, so nothing is claimed)."""
    import clock
    import safefs
    try:
        rec = safefs.load_json(Path(ctx.state) / RECORD, 1 << 16)
        if not clock.within(rec.get("t", 0), RECORD_FRESH, now):
            return []
    except (OSError, ValueError, AttributeError, TypeError):
        return []
    fix = "pctl broker-access apply"
    if not rec.get("group"):
        return [{"severity": "high", "title": "The console broker's own user is missing",
                 "observations": [f"no group {USER}: the broker's unit runs as {USER} (A-BROKER-UID) and cannot start"],
                 "action": "sudo ./install.sh --repair in the checkout (it makes the user), then " + fix}]
    probs = [p for p in rec.get("problems") or [] if isinstance(p, dict)]
    leaks = [p for p in probs if p.get("needs") == "none"]
    conns = [p for p in probs if p.get("needs") == "connect"]
    lacks = [p for p in probs if p.get("needs") not in ("none", "connect")]
    out = []
    if conns:
        out.append({"severity": "high", "title": "Bridge cannot reach host control",
                    "observations": [str(p.get("why"))[:200] for p in conns[:2]] +
                                    ["every systemctl, systemd-run and log read of Bridge's fails: its doctor, "
                                     "readiness and drift (the remote MCP answers \"internal error\"), the apps' "
                                     "logs, and what root's units do for it (a rollback, a backup run, a reconcile)"],
                    "action": fix + " (it opens the directory, 0711, as systemd makes it at boot)"})
    if leaks:
        out.append({"severity": "high", "title": "The console broker can reach files kept from it",
                    "observations": [f"{len(leaks)} path(s) {USER} can read or write and should not: "
                                     + ", ".join(str(p.get("path"))[:120] for p in leaks[:5])],
                    "action": fix + " (it takes that away)"})
    if lacks:
        out.append({"severity": "medium", "title": "Bridge cannot reach files it needs",
                    "observations": [f"{len(lacks)} path(s) without the entry the broker needs"
                                     + ("" if len(lacks) < 20 else " (the first 20)") + ": "
                                     + ", ".join(f"{str(p.get('path'))[:120]} ({p.get('needs')})" for p in lacks[:5]),
                                     "pages or actions that read them fail in Bridge"],
                    "action": fix})
    return out


def ensure_root(path: Path, g: int | None = None, how: str = "rw", make: bool = False) -> bool:
    """The run tree is a tmpfs, empty after every boot: its first creation by root gives it the broker's entries, so
    what is created below inherits them. Cheap when they are there (two getxattr calls). how="r": a directory root
    is about to fill for the broker to read (the state repository, before root clones into it). make: it is made when it is
    not there. Whoever opens a lock below it would make it as well, and the lock itself had no entry then (R14-292)."""
    g = gid() if g is None else g
    if g is None or os.geteuid() != 0:
        return False
    fd = _open_at(None, Path(path))
    if fd is None and make:
        with contextlib.suppress(OSError):
            os.mkdir(path, 0o700)
        fd = _open_at(None, Path(path))
    if fd is None:
        return False
    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            return False
        return _set(fd, st, g, how, inherit=True)
    except OSError:
        return False                           # a filesystem without ACLs: `pctl broker-access check` says so
    finally:
        os.close(fd)


def share_build(build: Path, made, g: int | None = None) -> bool:
    """Root, after making the directories `made` of the build tree: the plan's entries on them, which what is written
    below them inherits. `pctl build setup` and the first queued build come after bootstrap has set the entries, on
    every server that turns builds on later: until 0.26 Bridge then showed no build and no log of one."""
    g = gid() if g is None else g
    if g is None or os.geteuid() != 0:
        return False
    changed = False
    for path, how, below in build_plan(Path(build)):
        fd = _open_at(None, path) if path in made else None
        if fd is None:
            continue
        try:
            changed |= _set(fd, os.fstat(fd), g, how, inherit=below)
        except OSError:
            return changed                     # a filesystem without ACLs: `pctl broker-access check` says so
        finally:
            os.close(fd)
    return changed


def share(path, g: int | None = None, etc: Path | None = None) -> bool:
    """Root, after writing a file below /etc/paas: the broker's entries the plan gives `path`, and the plan's
    directory it lies in (with what it hands down) when that directory was made after bootstrap. A file root replaces
    is a new inode without the old one's entries, and a directory made later has none to hand down: up to 0.23.0's
    third gate round `pctl notify --set` (or `pctl ingress --apply`) left the broker unable to read platform.toml, so
    Bridge stopped starting, and `pctl access enable` and `pctl access web` wrote files it could not read: private
    access over WireGuard and web sign-in never worked on a 0.23 install. Nothing outside the plan; two
    getxattr calls a level where the entries are there already; a level that is a link is left alone."""
    g = gid() if g is None else g
    if g is None or os.geteuid() != 0:
        return False
    p, etc = Path(os.path.abspath(path)), Path(os.path.abspath(ETC if etc is None else etc))
    if etc not in p.parents:
        return False
    changed = False
    for root, how, below in etc_plan(etc):
        if p != root and not (below and root in p.parents):
            continue
        chain = [root] + [q for q in reversed(p.parents) if root in q.parents] + ([p] if p != root else [])
        for q in chain:
            fd = _open_at(None, q)
            if fd is None:
                break
            try:
                changed |= _set(fd, os.fstat(fd), g, how, inherit=below and how in ("rw", "r"))
            finally:
                os.close(fd)
    return changed


def widen(mode: int) -> int:
    """A file's mode in a shared tree: the group (the ACL's mask) gets what the owner has, but execute."""
    return mode | (((mode >> 6) & 6) << 3)
