"""An export as a repository of backups (docs/export.md): the part of restic's command line the platform speaks, on a directory of plain files.

What dumps a database and takes its fingerprint, what puts a volume back into place and what compares the two is one code, for a backup and for an
export. Only where a backup goes to restic this program stands, for a repository called `export:DIR` (resticcmd.argv):

    backup --stdin --stdin-filename NAME      the stream as DIR/NAME, whole or not there
    backup PATH ...                           each directory as DIR/volumes/VOLUME.tar
    backup --files-from-verbatim -            files of this server's image registry as an OCI image layout, DIR/images
    snapshots, dump, restore, ls, cat         what restic answers to them

DIR/restore/index.jsonl names each "snapshot": its id, tags, paths, and which file of the export each path is. A tar has the owners as numbers, the
modes, links as links, holes as zeros, and extended attributes the way GNU tar writes them (SCHILY.xattr.*).

It reads what apps wrote and writes as root, so no link is followed on either side: each directory is opened below the one before it.
It is started by itself (`python3 -I`), and imports nothing of the platform."""
from __future__ import annotations

import contextlib
import datetime as dt
import hashlib
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tarfile
from pathlib import Path

INDEX = "restore/index.jsonl"
CHUNK = 1 << 20
MANIFEST_MAX = 4 << 20                   # an image's manifest: a registry takes none that is larger
ZEROS = bytes(CHUNK)
XATTR = "SCHILY.xattr."
OF_VOLUME = re.compile(r"/volumes/([A-Za-z0-9][A-Za-z0-9_.-]*)/_data\Z")
OF_REGISTRY = re.compile(r"blobs/sha256/[0-9a-f]{2}/(?P<blob>[0-9a-f]{64})/data|"
                         r"repositories/(?P<repo>.+)/_(?:manifests/revisions|layers)/sha256/(?P<link>[0-9a-f]{64})/link")
SEALED = "sealed"                        # a tag: this one is encrypted in the export, to the key of the server (age), and nobody who asks for it notices
RECIPIENT, IDENTITY = "EXPORT_RECIPIENT", "EXPORT_IDENTITY"      # in the environment: for whom, and the file that opens it
NO_REPOSITORY = 10                       # restic's own exit code for it
DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


class Refused(Exception):
    pass


# --------------------------------------------------------------------------------------------------------- the files of an export
def parts_of(rel: str) -> list[str]:
    out = [x for x in str(rel).split("/") if x not in ("", ".")]
    if ".." in out or any("\0" in x for x in out):
        raise Refused(f"{str(rel)[:120]!r} is no place below the export")
    return out


def create(top: Path, rel: str):
    """A new file below the export, for root alone; never over another one and never through a link."""
    *way, name = parts_of(rel)
    at = os.open(top, DIRECTORY)
    try:
        for d in way:
            with contextlib.suppress(FileExistsError):
                os.mkdir(d, 0o700, dir_fd=at)
            below = os.open(d, DIRECTORY, dir_fd=at)
            os.close(at)
            at = below
        return os.fdopen(os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=at), "wb")
    finally:
        os.close(at)


def opened(top: Path, rel: str):
    *way, name = parts_of(rel)
    at = os.open(top, DIRECTORY)
    try:
        for d in way:
            below = os.open(d, DIRECTORY, dir_fd=at)
            os.close(at)
            at = below
        return os.fdopen(os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=at), "rb")
    finally:
        os.close(at)


@contextlib.contextmanager
def sealing(f, recipient: str | None):
    """What is written to it is in the open file `f` encrypted; without a recipient, as it is."""
    if not recipient:
        yield f
        return
    p = subprocess.Popen(["age", "-r", recipient], stdin=subprocess.PIPE, stdout=f, stderr=subprocess.PIPE)
    try:
        yield p.stdin
        p.stdin.close()
        said = p.stderr.read()
    except BaseException:
        p.kill()
        raise
    finally:
        with contextlib.suppress(OSError):
            p.stdin.close()
        p.stderr.close()
        p.wait()
    if p.returncode:
        raise Refused(f"age could not encrypt it: {said.decode('utf-8', 'replace').strip()[:200]}")


@contextlib.contextmanager
def reading(top: Path, part: dict, what: str):
    """The file of a part, opened. A sealed one is read to its end, whoever stops earlier: only there age knows that nothing was cut off."""
    with opened(top, part[what]) as f:
        if not part.get(SEALED):
            yield f
            return
        ident = os.environ.get(IDENTITY)
        if not ident:
            raise Refused(f"{part[what]} is encrypted, and no key is named that opens it")
        p = subprocess.Popen(["age", "-d", "-i", ident], stdin=f, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            yield p.stdout
            while p.stdout.read(CHUNK):
                pass
            said = p.stderr.read()
        except BaseException:
            p.kill()
            raise
        finally:
            p.stdout.close()
            p.stderr.close()
            p.wait()
        if p.returncode:
            raise Refused(f"{part[what]} cannot be opened with the key of this recovery kit: {said.decode('utf-8', 'replace').strip()[:200]}")


def index(top: Path) -> list[dict]:
    with opened(top, INDEX) as f:
        return [json.loads(x) for x in f if x.strip()]


def note(top: Path, tags: list[str], parts: list[dict], files: int, size: int, now: dt.datetime | None = None) -> dict:
    """The entry of what was just stored, and what restic says at the end of a backup."""
    at = (now or dt.datetime.now(dt.timezone.utc)).isoformat(timespec="microseconds").replace("+00:00", "Z")
    rec = {"id": secrets.token_hex(32), "time": at, "tags": tags, "paths": [x["path"] for x in parts], "parts": parts}
    line = (json.dumps(rec) + "\n").encode()
    f = top / INDEX
    fd = os.open(f, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.write(fd, line)
    finally:
        os.close(fd)
    return {"message_type": "summary", "snapshot_id": rec["id"], "total_files_processed": files, "total_bytes_processed": size}


def begin(top: Path) -> None:
    create(top, INDEX).close()


def snapshot(top: Path, ident: str) -> dict:
    found = [x for x in index(top) if x["id"].startswith(ident)] if len(ident) >= 8 else []
    if len(found) != 1:
        raise Refused(f"no snapshot {ident[:64]!r} in this export")
    return found[0]


# ---------------------------------------------------------------------------------------------------------------------- a tar
class Sized:
    """A file that may be written while it is read: as many bytes as its entry in the tar says, zeros for what it lost."""
    def __init__(self, f, size: int):
        self.f, self.left, self.short = f, size, False

    def read(self, n: int = -1) -> bytes:
        n = self.left if n < 0 else min(n, self.left)
        b = self.f.read(n)
        if len(b) < n:
            self.short, b = True, b + bytes(n - len(b))
        self.left -= n
        return b


def xattrs(fd: int) -> dict[str, str]:
    out = {}
    with contextlib.suppress(OSError):               # a file system without them
        for k in os.listxattr(fd):
            if k != "security.selinux":              # the label is this machine's own affair
                with contextlib.suppress(OSError):
                    out[XATTR + k] = os.getxattr(fd, k).decode("utf-8", "surrogateescape")
    return out


def pack(f, real: str, instead: dict[str, str] | None = None, without: set[str] | None = None) -> tuple[int, int, list[str]]:
    """What is below the directory `real` as a tar into the open file `f`: (files, bytes, what is not whole in it). `instead`: {path below it: the
    file whose contents are taken in its place}; `without`: paths below it that are left out, with what is in them."""
    import deepwalk
    instead, without, odd, deep, files, size = instead or {}, without or set(), [], [], 0, 0
    top = os.open(real, DIRECTORY)
    try:
        with tarfile.open(fileobj=f, mode="w" if f.seekable() else "w|", format=tarfile.PAX_FORMAT) as tar:
            for root, dirs, names, at in deepwalk.walk(".", dir_fd=top, over=deep):
                rel = os.path.relpath(root, ".")                          # each directory before what is in it, and all of that before the next one: tar gives
                tar.addfile(_entry(tar, at, ".", "." if rel == "." else f"./{rel}", at))         # a directory its time when it is through with it
                dirs[:] = sorted(d for d in dirs if os.path.normpath(f"{rel}/{d}") not in without)
                for n in sorted(names):
                    tar.members = []                                      # one header at a time: a volume may have a million
                    path = os.path.normpath(f"{rel}/{n}")
                    if path in without:
                        continue
                    try:
                        got = _member(tar, at, n, f"./{path}", instead.get(path))
                    except FileNotFoundError:                    # gone by now: a temporary one
                        continue
                    except OSError as e:
                        odd.append(f"{path}: could not be read: {e.strerror or e}")
                        continue
                    if isinstance(got, str):
                        odd.append(f"{path}: {got}")
                    else:
                        files, size = files + 1, size + got
    finally:
        os.close(top)
    return files, size, odd + [f"{x[2:200]}...: deeper than a path can name" for x in deep]


def _entry(tar, at: int, name: str, arc: str, fd: int | None):
    """The header of one thing, from its descriptor where it has one: a name may be another thing by now."""
    st = os.fstat(fd) if fd is not None else os.stat(name, dir_fd=at, follow_symlinks=False)
    ti = tar.tarinfo(arc)
    ti.mode, ti.uid, ti.gid, ti.mtime = stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid, st.st_mtime_ns / 1e9
    if stat.S_ISREG(st.st_mode):
        first = tar.inodes.get((st.st_ino, st.st_dev)) if st.st_nlink > 1 else None
        if first and first != arc:
            ti.type, ti.linkname = tarfile.LNKTYPE, first                 # a second name of a file that is in it already
            return ti
        if st.st_nlink > 1:
            tar.inodes[(st.st_ino, st.st_dev)] = arc
        ti.type, ti.size = tarfile.REGTYPE, st.st_size
    elif stat.S_ISDIR(st.st_mode):
        ti.type = tarfile.DIRTYPE
    elif stat.S_ISLNK(st.st_mode):
        ti.type, ti.linkname = tarfile.SYMTYPE, os.readlink(name, dir_fd=at)
    elif stat.S_ISFIFO(st.st_mode):
        ti.type = tarfile.FIFOTYPE
    elif stat.S_ISCHR(st.st_mode) or stat.S_ISBLK(st.st_mode):
        ti.type = tarfile.CHRTYPE if stat.S_ISCHR(st.st_mode) else tarfile.BLKTYPE
        ti.devmajor, ti.devminor = os.major(st.st_rdev), os.minor(st.st_rdev)
    else:
        return None                                                       # a socket: nothing a tar can hold, and nothing without its program
    if fd is not None:
        ti.pax_headers = xattrs(fd)
    return ti


def _member(tar, at: int, name: str, arc: str, instead: str | None) -> int | str:
    """One thing in the directory `at` that is no directory: the bytes it holds, or what is wrong with it."""
    if not stat.S_ISREG(os.stat(name, dir_fd=at, follow_symlinks=False).st_mode):
        if (ti := _entry(tar, at, name, arc, None)) is not None:
            tar.addfile(ti)
        return 0
    with os.fdopen(os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=at), "rb") as f:
        ti = _entry(tar, at, name, arc, f.fileno())
        if ti is None or not ti.isreg():
            if ti is not None:
                tar.addfile(ti)
            return 0
        if instead:
            with open(os.open(instead, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC), "rb") as other:
                ti.size = os.fstat(other.fileno()).st_size
                tar.addfile(ti, other)
            return ti.size
        body = Sized(f, ti.size)
        tar.addfile(ti, body)
        return "it became shorter while it was read" if body.short else ti.size


class Into:
    """A directory that a tar is put into. Each name is opened below its directory, never through a link; a file that is there is replaced."""
    def __init__(self, target: str):
        self.top, self.way, self.at, self.dirs = os.open(target, DIRECTORY), [], None, {}

    def close(self) -> None:
        for fd in {self.top, self.at} - {None}:
            os.close(fd)

    def _parent(self, way: list[str]) -> int:
        if self.at is None or way != self.way:
            at = os.dup(self.top)
            try:
                for d in way:
                    with contextlib.suppress(FileExistsError):
                        os.mkdir(d, 0o700, dir_fd=at)
                    below = os.open(d, DIRECTORY, dir_fd=at)
                    os.close(at)
                    at = below
            except BaseException:
                os.close(at)
                raise
            if self.at is not None:
                os.close(self.at)
            self.way, self.at = way, at
        return self.at

    def add(self, tar, ti, rel: list[str], of) -> None:
        """`of`: the parts of another member's name below the same root, for a second name of a file."""
        if not rel:
            self.dirs[()] = ti
            return
        *way, name = rel
        at = self._parent(way)
        there = None
        with contextlib.suppress(FileNotFoundError):
            there = os.stat(name, dir_fd=at, follow_symlinks=False).st_mode
        if ti.isdir():
            if there is not None and not stat.S_ISDIR(there):
                os.unlink(name, dir_fd=at)
                there = None
            if there is None:
                os.mkdir(name, 0o700, dir_fd=at)
            self.dirs[tuple(rel)] = ti                                    # its owner and mode once everything is in it
            return
        if there is not None:
            if stat.S_ISDIR(there):
                shutil.rmtree(name, dir_fd=at)
            else:
                os.unlink(name, dir_fd=at)
        if ti.islnk():
            *first, source = of(ti.linkname)
            src = os.dup(self.top)
            try:
                for d in first:
                    below = os.open(d, DIRECTORY, dir_fd=src)
                    os.close(src)
                    src = below
                os.link(source, name, src_dir_fd=src, dst_dir_fd=at, follow_symlinks=False)
            finally:
                os.close(src)
            return
        if ti.issym():
            os.symlink(ti.linkname, name, dir_fd=at)
            _own(name, ti, at)
            os.utime(name, ns=(int(ti.mtime * 1e9),) * 2, dir_fd=at, follow_symlinks=False)
            return
        if ti.isfifo() or ti.ischr() or ti.isblk():
            kind = stat.S_IFIFO if ti.isfifo() else stat.S_IFCHR if ti.ischr() else stat.S_IFBLK
            os.mknod(name, kind | 0o600, os.makedev(ti.devmajor, ti.devminor), dir_fd=at)
            _own(name, ti, at)
            os.chmod(name, stat.S_IMODE(ti.mode), dir_fd=at)                            # nobody else is in here yet to put a link in its place
            os.utime(name, ns=(int(ti.mtime * 1e9),) * 2, dir_fd=at)
            return
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=at)
        try:
            write(fd, tar.extractfile(ti), ti.size)
            meta(fd, ti)
        finally:
            os.close(fd)

    def end(self) -> None:
        for rel, ti in sorted(self.dirs.items(), reverse=True):           # the innermost first: a time changes with what is put in
            fd = os.open(rel[-1] if rel else ".", DIRECTORY, dir_fd=self._parent(list(rel[:-1])) if rel else self.top)
            try:
                meta(fd, ti)
            finally:
                os.close(fd)


def _own(name: str, ti, at: int) -> None:
    if os.geteuid() == 0:
        os.chown(name, ti.uid, ti.gid, dir_fd=at, follow_symlinks=False)


def write(fd: int, src, size: int) -> None:
    """What is nothing but zeros takes no room on the disk, as in the file it was."""
    left = size
    while left:
        b = src.read(min(CHUNK, left))
        if not b:
            raise Refused("the file ends before what it should hold")
        if b == ZEROS[:len(b)]:
            os.lseek(fd, len(b), os.SEEK_CUR)
        else:
            view = memoryview(b)
            while view:
                view = view[os.write(fd, view):]
        left -= len(b)
    os.ftruncate(fd, size)


def meta(fd: int, ti) -> None:
    if os.geteuid() == 0:
        os.fchown(fd, ti.uid, ti.gid)
    os.fchmod(fd, ti.mode)
    for k, v in (ti.pax_headers or {}).items():
        if k.startswith(XATTR):
            os.setxattr(fd, k[len(XATTR):], v.encode("utf-8", "surrogateescape"))
    os.utime(fd, ns=(int(ti.mtime * 1e9),) * 2)


def _way(f) -> str:
    return "r:" if f.seekable() else "r|"


def unpack(f, target: str, below: str = "") -> int:
    """The tar `f` into the directory `target`; `below`: only what is under that path in it."""
    want, n, into = parts_of(below), 0, Into(target)

    def of(name: str) -> list[str]:
        got = parts_of(name)
        if got[:len(want)] != want:
            raise Refused(f"{name!r} is a second name of a file that is not restored")
        return got[len(want):]
    try:
        with tarfile.open(fileobj=f, mode=_way(f)) as tar:
            for ti in tar:
                rel = parts_of(ti.name)
                if rel[:len(want)] == want:
                    into.add(tar, ti, rel[len(want):], of)
                    n += 1
                tar.members = []
        into.end()
    finally:
        into.close()
    if want and not n:
        raise Refused(f"{below!r} is not in it")
    return n


# ------------------------------------------------------------------------------------------- images: the registry's files as an OCI layout
def _manifest(top: Path, d: str) -> dict:
    with opened(top, f"images/blobs/sha256/{d}") as f:
        said = f.read(MANIFEST_MAX + 1)
    try:
        man = json.loads(said) if len(said) <= MANIFEST_MAX else None
    except (ValueError, RecursionError):
        man = None
    if not isinstance(man, dict) or not isinstance(man.get("manifests") or [], list) or not all(isinstance(c, dict) for c in man.get("manifests") or []):
        raise Refused(f"the registry's manifest {d[:12]} is none")
    return man


def store_images(top: Path, listed: list[str], tags: list[str]) -> dict:
    """The registry keeps a layer as blobs/sha256/ab/abcd…/data and says in small files (`link`) which repository has it. An OCI image layout keeps the
    same bytes as blobs/sha256/abcd…, and names the images in index.json. What a blob is called is its digest, and it is compared here."""
    root, files, size, tops = None, [], 0, {}
    owner = None
    for x in listed:
        at = x.find("/repositories/") if x.endswith("/link") else x.rfind("/blobs/")
        m = OF_REGISTRY.fullmatch(x, at + 1)
        if at < 1 or not m or root not in (None, x[:at]):
            raise Refused(f"{x[:200]!r} is no file of the registry")
        root = x[:at]
        with open(os.open(x, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC), "rb") as f:
            st = os.fstat(f.fileno())
            owner = owner or (st.st_uid, st.st_gid)
            files.append([m[0], st.st_size])
            if m["blob"]:
                h = hashlib.sha256()
                with create(top, f"images/blobs/sha256/{m['blob']}") as out:
                    while b := f.read(CHUNK):
                        h.update(b)
                        out.write(b)
                        size += len(b)
                if h.hexdigest() != m["blob"]:
                    raise Refused(f"the registry's blob {m['blob'][:12]} is damaged: its contents are not what it is called after")
            elif f.read(200).decode("ascii", "replace").strip() != f"sha256:{m['link']}":
                raise Refused(f"{x[:200]!r} does not say what it is called after")
            elif "/_manifests/" in m[0]:
                tops.setdefault(m["repo"], set()).add(m["link"])
    named = []
    for repo, digests in sorted(tops.items()):
        known = {d: _manifest(top, d) for d in sorted(digests)}
        inner = {str(c.get("digest"))[7:] for man in known.values() for c in man.get("manifests") or []}
        for d, man in known.items():
            if d not in inner:                                            # a platform's own manifest is found through the image it belongs to
                kind = man.get("mediaType") or f"application/vnd.oci.image.{'index' if man.get('manifests') else 'manifest'}.v1+json"
                named.append({"mediaType": kind, "digest": f"sha256:{d}", "size": (top / "images/blobs/sha256" / d).lstat().st_size,
                              "annotations": {"org.opencontainers.image.ref.name": f"{repo.replace('/', '-')}-{d[:12]}",
                                              "io.containerd.image.name": f"localhost/{repo}:{d[:12]}"}})
    for name, body in (("oci-layout", {"imageLayoutVersion": "1.0.0"}),
                       ("index.json", {"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json", "manifests": named})):
        with create(top, f"images/{name}") as f:
            f.write((json.dumps(body, indent=1) + "\n").encode())
    return note(top, tags, [{"path": root, "registry": {"owner": owner, "files": files}}], len(files), size)


def _registry_back(top: Path, part: dict, target: str) -> None:
    uid, gid = part["registry"]["owner"]
    into = Into(target)
    try:
        for rel, size in part["registry"]["files"]:
            m = OF_REGISTRY.fullmatch(rel)
            if not m:
                raise Refused(f"{rel!r} is no file of a registry")
            ti = tarfile.TarInfo(rel)
            ti.mode, ti.uid, ti.gid = 0o644, uid, gid
            *way, name = parts_of(rel)
            for i in range(len(way)):                                     # the registry makes more beside them, as its own user
                if tuple(way[:i + 1]) not in into.dirs:
                    d = tarfile.TarInfo("/".join(way[:i + 1]))
                    d.type, d.mode, d.uid, d.gid = tarfile.DIRTYPE, 0o755, uid, gid
                    into.add(None, d, way[:i + 1], None)
            with opened(top, f"images/blobs/sha256/{m['blob']}") if m["blob"] else contextlib.nullcontext() as f:
                into.add(_Lent(f, m["link"]), _sized(ti, size), [*way, name], None)
        into.end()
    finally:
        into.close()


def _sized(ti, size: int):
    ti.size = size
    return ti


class _Lent:
    """In the place of a tar: the one file that is put back."""
    def __init__(self, f, link: str | None):
        self.f, self.link = f, link

    def extractfile(self, _ti):
        import io
        return self.f or io.BytesIO(f"sha256:{self.link}".encode())


# -------------------------------------------------------------------------------------------------------------------- the commands
def _options(argv: list[str], valued: set[str], flags: set[str]) -> tuple[list[str], dict[str, list[str]]]:
    words, opts, it = [], {}, iter(argv)
    for a in it:
        if a in valued:
            opts.setdefault(a, []).append(next(it, ""))
        elif a in flags:
            opts.setdefault(a, [])
        elif a.startswith("-") and a != "-":
            raise Refused(f"{a} is not for an export")
        else:
            words.append(a)
    return words, opts


def backup(top: Path, argv: list[str], stdin, now=None) -> dict:
    words, o = _options(argv, {"--stdin-filename", "--tag", "--files-from-verbatim", "--exclude"}, {"--stdin", "--json"})
    tags = o.get("--tag") or []
    if "--stdin" in o:
        name = "/".join(parts_of(o["--stdin-filename"][0]))
        rel, size, sealed = name if "/" in name else f"restore/{name}", 0, SEALED in tags
        if sealed:
            rel += ".age"
            if not os.environ.get(RECIPIENT):
                raise Refused(f"{name} may be in an export only encrypted, and there is no key for it")
        half = f"{rel}.part-{secrets.token_hex(4)}"
        with create(top, half) as whole, sealing(whole, os.environ[RECIPIENT] if sealed else None) as f:
            while b := stdin.read(CHUNK):
                f.write(b)
                size += len(b)
        os.link(top / half, top / rel, follow_symlinks=False)             # not over one that is there: rename would be
        os.unlink(top / half)
        return note(top, tags, [{"path": f"/{name}", "file": rel, **({SEALED: True} if sealed else {})}], 1, size, now)
    if "--files-from-verbatim" in o:
        return store_images(top, [x for x in stdin.read().decode("utf-8", "surrogateescape").split("\n") if x], tags)
    parts, files, size = [], 0, 0
    for x in words:
        m = OF_VOLUME.search(x)
        if not m:
            raise Refused(f"{x[:200]!r} is no volume")
        rel = f"volumes/{m[1]}.tar"
        with create(top, rel) as f:
            n, b, odd = pack(f, x, without={os.path.relpath(e, x) for e in o.get("--exclude") or []})
        for line in odd:
            print(json.dumps({"message_type": "error", "item": f"{x}/{line.partition(': ')[0]}", "error": line}), file=sys.stderr)
        parts.append({"path": x, "tar": rel})
        files, size = files + n, size + b
    return note(top, tags, parts, files, size, now)


def restore(top: Path, argv: list[str]) -> None:
    words, o = _options(argv, {"--target"}, {"--json", "--no-lock", "--sparse"})
    (what,), target = words, o["--target"][0]
    ident, _, src = what.partition(":")
    snap, src = snapshot(top, ident), src.rstrip("/")
    for part in snap["parts"]:
        path = part["path"]
        if src and src != path and not src.startswith(path + "/"):
            continue
        to = target if src else os.path.join(target, *parts_of(path))     # the whole snapshot: every path below the target, as it was called
        os.makedirs(to, mode=0o700, exist_ok=True)
        if "tar" in part:
            with reading(top, part, "tar") as f:
                unpack(f, to, src[len(path):] if src else "")
        elif "registry" in part and src in ("", path):
            _registry_back(top, part, to)
        else:
            raise Refused(f"{path} is one file: dump, not restore")
        if src:
            return
    if src:
        raise Refused(f"{src[:200]!r} is not in snapshot {ident[:8]}")


def dump(top: Path, argv: list[str], out) -> None:
    (ident, path), _ = _options(argv, set(), {"--no-lock"})
    part = next((x for x in snapshot(top, ident)["parts"] if x["path"] == path and "file" in x), None)
    if not part:
        raise Refused(f"{path[:200]!r} is not in snapshot {ident[:8]}")
    with reading(top, part, "file") as f:
        shutil.copyfileobj(f, out, CHUNK)


def snapshots(top: Path, argv: list[str]) -> list[dict]:
    words, o = _options(argv, {"--tag", "--latest"}, {"--json", "--no-lock"})
    snaps = [snapshot(top, x) for x in words] if words else index(top)
    return [{k: x[k] for k in ("id", "time", "tags", "paths")} for x in snaps if set(o.get("--tag") or []) <= set(x["tags"])]


def nodes(top: Path, argv: list[str]):
    """`ls`: every file of a snapshot; of a directory that is named, itself."""
    words, _ = _options(argv, set(), {"--json", "--no-lock"})
    snap, src = snapshot(top, words[0]), (words[1:] or [""])[0]
    for part in snap["parts"]:
        path = part["path"]
        if src and src != path:
            continue
        if "registry" in part:
            if src:
                yield {"struct_type": "node", "type": "dir", "path": path, "uid": part["registry"]["owner"][0], "gid": part["registry"]["owner"][1], "mode": 1 << 31 | 0o755}
                continue
            for rel, size in part["registry"]["files"]:
                yield {"struct_type": "node", "type": "file", "path": f"{path}/{rel}", "size": size}
        elif "tar" in part:
            with reading(top, part, "tar") as f, tarfile.open(fileobj=f, mode=_way(f)) as tar:
                for ti in tar:
                    kind = "dir" if ti.isdir() else "file" if ti.isreg() or ti.islnk() else "symlink" if ti.issym() else "other"
                    mode = (ti.mode & 0o777) | (1 << 31 if ti.isdir() else 0) | (1 << 23 if ti.mode & 0o4000 else 0) \
                        | (1 << 22 if ti.mode & 0o2000 else 0) | (1 << 20 if ti.mode & 0o1000 else 0)      # as Go writes them
                    yield {"struct_type": "node", "type": kind, "path": "/".join([path, *parts_of(ti.name)]), "uid": ti.uid, "gid": ti.gid, "mode": mode, "size": ti.size}
                    tar.members = []
                    if src:
                        break
        else:
            yield {"struct_type": "node", "type": "file", "path": path, "size": (top / part["file"]).lstat().st_size}


def main(argv: list[str]) -> int:
    top, cmd, rest = Path(argv[0]), argv[1], argv[2:]
    try:
        if cmd == "cat" and rest[:1] == ["config"]:
            index(top)
            print(json.dumps({"export": str(top)}))
        elif cmd == "backup":
            print(json.dumps(backup(top, rest, sys.stdin.buffer)))
        elif cmd == "snapshots":
            print(json.dumps(snapshots(top, rest)))
        elif cmd == "dump":
            dump(top, rest, sys.stdout.buffer)
        elif cmd == "restore":
            restore(top, rest)
        elif cmd == "ls":
            for n in nodes(top, rest):
                print(json.dumps(n))
        else:
            raise Refused(f"{cmd} is not for an export")
    except FileNotFoundError as e:
        if str(e.filename or "").endswith(("restore", "index.jsonl", str(top))) and cmd != "backup":
            print(f"{top} is no export of this platform, or an older one that cannot be restored by itself", file=sys.stderr)
            return NO_REPOSITORY
        print(f"{e.filename}: {e.strerror}", file=sys.stderr)
        return 1
    except (Refused, OSError, ValueError, tarfile.TarError) as e:
        print(f"{type(e).__name__}: {e}" if not isinstance(e, Refused) else str(e), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))           # -I leaves it out
    sys.exit(main(sys.argv[1:]))
