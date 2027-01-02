"""An export as a repository (pctl/openrepo.py): what the backups' code stores through it is plain files, and comes back as it was. Where restic is
installed, both are asked the same."""
import contextlib
import hashlib
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import openrepo  # noqa: E402
import pctl  # noqa: E402
import resticcmd  # noqa: E402

TREE = "/x/volumes/paas.shop.production.media/_data"


AGE = """#!/bin/sh
# stands in for age: what it "encrypts" begins with the recipient, and only the identity of that name opens it
if [ "$1" = -r ]; then printf 'FOR %s\\n' "$2"; exec tr a-zA-Z n-za-mN-ZA-M; fi
read -r _ who; [ "$who" = "$(cat "$3")" ] || { echo "age: error: no identity matched any of the recipients" >&2; exit 1; }
exec tr a-zA-Z n-za-mN-ZA-M
"""


def stand_in_age(case: unittest.TestCase, d: Path) -> None:
    (d / "bin").mkdir()
    (d / "bin/age").write_text(AGE)
    (d / "bin/age").chmod(0o755)
    env = mock.patch.dict(os.environ, {"PATH": f"{d / 'bin'}:{os.environ['PATH']}"})
    env.start()
    case.addCleanup(env.stop)


class Time(int):
    """A time in nanoseconds. An archive's header keeps it as a float, some 300 ns beside it at most; rounded to a grid, one such time in 400 fell on
    the next line, and a test was red with nothing wrong (R15-147)."""
    def __eq__(self, other):
        return abs(int(self) - int(other)) < 1000

    def __ne__(self, other):
        return not self == other

    __hash__ = None


def all_of(top: Path) -> dict:
    """Everything below a directory, as far as a restore has to bring it back."""
    out, names = {}, {}
    for root, dirs, files in os.walk(os.fsencode(top)):
        for n in [b".", *dirs, *files] if root == os.fsencode(top) else [*dirs, *files]:
            p = os.path.join(root, n)
            st = os.lstat(p)
            rel = os.path.relpath(p, os.fsencode(top))
            body = os.readlink(p) if stat.S_ISLNK(st.st_mode) else hashlib.sha256(Path(os.fsdecode(p)).read_bytes()).hexdigest() if stat.S_ISREG(st.st_mode) else None
            attrs = {k: os.getxattr(p, k) for k in os.listxattr(p) if not k.startswith("security.sel")} if stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode) else {}
            out[rel] = (oct(st.st_mode), st.st_uid, st.st_gid, None if stat.S_ISDIR(st.st_mode) else st.st_size, Time(st.st_mtime_ns), body, attrs)
            if st.st_nlink > 1 and stat.S_ISREG(st.st_mode):              # of two names of one symbolic link each is a link of its own afterwards
                names.setdefault(st.st_ino, set()).add(rel)
    out["names"] = sorted(sorted(x) for x in names.values())
    return out


def fill(top: Path) -> None:
    """The things a volume can hold."""
    (top / "up/deep/empty").mkdir(parents=True)
    (top / "up/photo").write_bytes(b"photo" * 1000)
    os.link(top / "up/photo", top / "same")
    (top / "null").write_bytes(b"")
    os.symlink("/etc/passwd", top / "link")
    os.symlink("nowhere\n", top / "odd\nname")
    os.mkfifo(top / "pipe", 0o640)
    Path(os.fsdecode(os.fsencode(top) + b"/\xff\xfe")).write_bytes(b"no text")
    with open(top / "up/holes", "wb") as f:
        f.write(b"a" * 4096)
        f.seek(40 << 20)
        f.write(b"z")
    with contextlib.suppress(OSError):
        os.setxattr(top / "up/photo", "user.tag", b"\x00\xffodd\n")
        os.setxattr(top / "up", "user.dir", b"d")
    for f, mode in (("up", 0o2750), ("up/photo", 0o4711), ("up/deep", 0o1777), ("null", 0o400)):
        os.chmod(top / f, mode)
    if os.geteuid() == 0:
        os.lchown(top / "link", 1001, 1002)
        os.chown(top / "up/deep", 1003, 70_000)
        os.chown(top / "null", 100_082, 100_082)
    for f in ("up/photo", "null", "up/deep", "up", ""):
        os.utime(top / f, (1_700_000_000.25, 1_700_000_000.25))


class Export(unittest.TestCase):
    def setUp(self):
        self.t = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.t, ignore_errors=True)
        self.top, self.vol = self.t / "out", self.t / "volumes/paas.shop.production.media/_data"
        self.top.mkdir(mode=0o700)
        self.vol.mkdir(parents=True)
        openrepo.begin(self.top)
        self.env = {**os.environ, "RESTIC_REPOSITORY": f"export:{self.top}"}

    def restic(self, *cmd, **kw):
        return pctl.run(["restic", *cmd], env=self.env, **kw)

    def store(self, *cmd, **kw) -> str:
        return next(json.loads(x)["snapshot_id"] for x in self.restic("backup", "--json", *cmd, **kw).stdout.splitlines() if '"summary"' in x)


class Files(Export):
    maxDiff = None

    def test_what_a_volume_holds_comes_back_as_it_was(self):
        fill(self.vol)
        was = all_of(self.vol)
        snap = self.store("--tag", "svc:plane", str(self.vol))
        to = self.t / "back"
        to.mkdir()
        resticcmd.put_tree(pctl, self.env, snap, str(self.vol), str(to), "--sparse")
        self.assertEqual(all_of(to), was)
        self.assertLess((to / "up/holes").stat().st_blocks * 512, 3 << 20, "a hole is one again")
        self.assertEqual(all_of(self.vol), was, "and the volume itself is as it was")
        whole = self.t / "whole"
        self.restic("restore", snap, "--target", str(whole))
        self.assertEqual(all_of(Path(str(whole) + str(self.vol))), was)
        part = self.t / "part"
        self.restic("restore", f"{snap}:{self.vol}/up/deep", "--target", str(part))
        self.assertEqual([str(x.relative_to(part)) for x in part.rglob("*")], ["empty"])

    @unittest.skipUnless(shutil.which("tar"), "needs tar")
    def test_tar_alone_reads_it(self):
        fill(self.vol)
        for x in ("link", "odd\nname"):                 # some machines have a tar that puts no link that leads out
            (self.vol / x).unlink()
        os.symlink("up/photo", self.vol / "in")
        os.utime(self.vol / "up/holes", ns=(1_798_840_881_000_754_999,) * 2)          # its float stands 119 ns on, on the next ten microseconds
        self.store(str(self.vol))
        to = self.t / "tar"
        to.mkdir()
        r = subprocess.run(["tar", "--xattrs", "--xattrs-include=user.*", "--warning=no-unknown-keyword", "-xpf", str(self.top / "volumes/paas.shop.production.media.tar"), "-C", str(to)], capture_output=True, text=True, check=False)
        self.assertEqual((r.returncode, r.stderr), (0, ""))
        self.assertEqual(all_of(to), all_of(self.vol))

    def test_a_file_that_is_there_is_replaced_and_no_link_is_followed(self):
        (self.vol / "etc").mkdir()
        (self.vol / "etc/passwd").write_text("of the volume")
        (self.vol / "conf").write_text("new")
        os.symlink("/etc", self.vol / "way")
        snap = self.store(str(self.vol))
        to, outside = self.t / "to", self.t / "outside"
        to.mkdir()
        outside.mkdir()
        (outside / "passwd").write_text("root only")
        os.symlink(outside, to / "etc")
        os.symlink(outside / "passwd", to / "conf")
        (to / "way").mkdir()
        (to / "way/old").write_text("x")
        self.restic("restore", f"{snap}:{self.vol}", "--target", str(to))
        self.assertEqual((outside / "passwd").read_text(), "root only")
        self.assertEqual(((to / "etc/passwd").read_text(), (to / "conf").read_text(), os.readlink(to / "way")), ("of the volume", "new", "/etc"))
        self.assertFalse((to / "etc").is_symlink())

    def test_a_tar_that_wants_out_does_not_get_there(self):
        outside = self.t / "outside"
        outside.mkdir()

        def tar(*members) -> Path:
            f = self.t / "bad.tar"
            with tarfile.open(f, "w") as t:
                for name, kind, body in members:
                    ti = tarfile.TarInfo(name)
                    ti.type, ti.linkname = kind, body if kind != tarfile.REGTYPE else ""
                    ti.size = len(body) if kind == tarfile.REGTYPE else 0
                    ti.uid, ti.gid = os.getuid(), os.getgid()
                    t.addfile(ti, io.BytesIO(body.encode()) if ti.size else None)
            return f
        for members in ([("../x", tarfile.REGTYPE, "x")], [("a/../../x", tarfile.REGTYPE, "x")], [("a", tarfile.SYMTYPE, str(outside)), ("a/x", tarfile.REGTYPE, "x")],
                        [("a", tarfile.SYMTYPE, str(outside)), ("a/b", tarfile.DIRTYPE, "")], [("h", tarfile.LNKTYPE, "../secret")], [("a", tarfile.SYMTYPE, str(self.t)), ("h", tarfile.LNKTYPE, "a/secret")]):
            (self.t / "secret").write_text("s")
            to = self.t / "to"
            shutil.rmtree(to, ignore_errors=True)
            to.mkdir()
            with self.subTest(members), self.assertRaises((openrepo.Refused, OSError)), open(tar(*members), "rb") as f:
                openrepo.unpack(f, str(to))
            self.assertEqual((list(outside.iterdir()), (self.t / "x").exists(), (to / "h").exists()), ([], False, False))
        with open(tar(("/abs/x", tarfile.REGTYPE, "x")), "rb") as f:         # as tar does: below the target
            openrepo.unpack(f, str(to))
        self.assertTrue((to / "abs/x").is_file())

    def test_what_is_replaced_and_left_out(self):
        for n in ("a.db", "a.db-wal", "keys/k", "keep/k"):
            (self.vol / n).parent.mkdir(exist_ok=True)
            (self.vol / n).write_text("was")
        (self.t / "copy").write_text("the copy of it")
        with openrepo.create(self.top, "volumes/v.tar") as f:
            files, size, odd = openrepo.pack(f, str(self.vol), {"a.db": str(self.t / "copy")}, {"a.db-wal", "keys"})
        with tarfile.open(self.top / "volumes/v.tar") as t:
            self.assertEqual(sorted(t.getnames()), [".", "./a.db", "./keep", "./keep/k"])
            self.assertEqual(t.extractfile("./a.db").read(), b"the copy of it")
        self.assertEqual((files, size, odd), (2, 17, []))


    def test_a_part_that_restic_would_leave_out_is_left_out(self):
        for n in ("buckets/a/k", "buckets/a/.work/half", "buckets/shop-pr-7/k", "locks/k"):
            (self.vol / n).parent.mkdir(parents=True, exist_ok=True)
            (self.vol / n).write_text(n)
        snap = self.store("--exclude", f"{self.vol}/buckets/a/.work", "--exclude", f"{self.vol}/buckets/shop-pr-7", "--exclude", f"{self.vol}/locks", str(self.vol))
        to = self.t / "back"
        to.mkdir()
        resticcmd.put_tree(pctl, self.env, snap, str(self.vol), str(to))
        self.assertEqual([str(x.relative_to(to)) for x in sorted(to.rglob("*"))], ["buckets", "buckets/a", "buckets/a/k"])


class Streams(Export):
    def test_a_stream_is_a_file_and_comes_back(self):
        snap = self.store("--stdin", "--stdin-filename", "services/db/shop.sql", "--tag", "svc:db", "--tag", "db:shop", input="SELECT 1;\n")
        point = self.store("--stdin", "--stdin-filename", "recovery-point.json", "--tag", "point", input="{}")
        self.assertEqual((self.top / "services/db/shop.sql").read_text(), "SELECT 1;\n")
        self.assertEqual((self.top / "restore/recovery-point.json").read_text(), "{}")
        self.assertEqual(oct((self.top / "services/db/shop.sql").stat().st_mode & 0o777), "0o600")
        self.assertEqual(self.restic("dump", snap, "/services/db/shop.sql").stdout, "SELECT 1;\n")
        self.assertEqual(self.restic("dump", "--no-lock", point, "/recovery-point.json").stdout, "{}")
        said = json.loads(self.restic("snapshots", "--json", "--tag", "svc:db", "--no-lock").stdout)
        self.assertEqual([(s["id"], s["tags"], s["paths"]) for s in said], [(snap, ["svc:db", "db:shop"], ["/services/db/shop.sql"])])
        self.assertEqual([s["id"] for s in json.loads(self.restic("snapshots", point[:8], "--json").stdout)], [point])
        self.assertEqual([self.restic("cat", "config", *x).returncode for x in ((), ("--no-lock",))], [0, 0])

    def test_one_that_was_cut_off_is_not_there(self):
        class Torn(io.BytesIO):
            def read(self, n=-1):
                if self.tell():
                    raise KeyboardInterrupt
                return super().read(3)
        with self.assertRaises(KeyboardInterrupt):
            openrepo.backup(self.top, ["--stdin", "--stdin-filename", "services/db/shop.sql"], Torn(b"half a dump"))
        self.assertFalse((self.top / "services/db/shop.sql").exists())
        self.assertEqual(openrepo.index(self.top), [])

    def test_nothing_is_written_over_and_nothing_outside(self):
        self.store("--stdin", "--stdin-filename", "services/db/shop.sql", input="1")
        for name in ("services/db/shop.sql", "../x", "services/../../x"):
            with self.subTest(name), self.assertRaises(pctl.PctlError):
                self.store("--stdin", "--stdin-filename", name, input="2")
        self.assertEqual((self.top / "services/db/shop.sql").read_text(), "1")
        self.assertFalse((self.t / "x").exists())
        os.symlink(self.t, self.top / "services/way")
        with self.assertRaises(pctl.PctlError):
            self.store("--stdin", "--stdin-filename", "services/way/x", input="2")
        self.assertFalse((self.t / "x").exists())

    def test_what_it_does_not_know_it_says(self):
        snap = self.store("--stdin", "--stdin-filename", "a/b", input="1")
        for cmd, why in ((("forget", snap), "forget is not for an export"), (("restore", snap, "--target", "/tmp/x", "--include", "/a"), "--include is not for an export"),
                         (("dump", "0" * 64, "/a/b"), "no snapshot"), (("dump", snap, "/a/c"), "is not in snapshot"), (("dump", snap[:4], "/a/b"), "no snapshot"),
                         (("backup", "/etc"), "is no volume"), (("restore", f"{snap}:/other", "--target", str(self.t / "y")), "is not in snapshot")):
            with self.subTest(cmd), self.assertRaisesRegex(pctl.PctlError, why):
                self.restic(*cmd)

    def test_a_directory_that_is_no_export_is_no_repository(self):
        env = {**self.env, "RESTIC_REPOSITORY": f"export:{self.t}"}
        self.assertEqual(pctl.run(["restic", "cat", "config"], env=env, check=False).returncode, openrepo.NO_REPOSITORY)
        self.assertEqual(resticcmd.repository(pctl, env)[0], 1)
        self.assertEqual([x.name for x in self.t.iterdir() if x.name == "restore"], [], "and none is made there")

    def test_only_a_repository_of_this_kind_goes_here(self):
        for repo in ("/srv/backup", "s3:https://x/y", "sftp:export:/x", ""):
            self.assertEqual(resticcmd.argv(["restic", "version"], {"RESTIC_REPOSITORY": repo}), ["restic", "version"])
        self.assertEqual(resticcmd.argv(["ls", "x"], self.env), ["ls", "x"])
        self.assertEqual(resticcmd.argv(["restic", "ls", "x"], self.env)[-3:], [str(self.top), "ls", "x"])


class Sealed(Export):
    """What only the platform may open again: its settings, which hold the keys of the backups, and the secrets of a stack's Vault."""
    def setUp(self):
        super().setUp()
        stand_in_age(self, self.t)
        self.key = self.t / "key"
        self.key.write_text("server-1")
        self.env = {**os.environ, "RESTIC_REPOSITORY": f"export:{self.top}", openrepo.RECIPIENT: "server-1", openrepo.IDENTITY: str(self.key)}

    def test_a_stream_is_encrypted_and_who_asks_for_it_gets_it_as_it_was(self):
        snap = self.store("--stdin", "--stdin-filename", "services/plane/vault.sql", "--tag", "sealed", input="SELECT 'hush';")
        f = self.top / "services/plane/vault.sql.age"
        self.assertNotIn(b"hush", f.read_bytes())
        self.assertFalse((self.top / "services/plane/vault.sql").exists())
        self.assertEqual(self.restic("dump", snap, "/services/plane/vault.sql").stdout, "SELECT 'hush';")

    def test_a_directory_is_and_comes_back_whole(self):
        fill(self.vol)
        with open(self.top / "server.tar.age", "wb") as whole, openrepo.sealing(whole, "server-1") as f:
            files, _, odd = openrepo.pack(f, str(self.vol))
        self.assertEqual(odd, [])
        self.assertTrue((self.top / "server.tar.age").read_bytes().startswith(b"FOR server-1\n"))
        snap = openrepo.note(self.top, ["paas"], [{"path": str(self.vol), "tar": "server.tar.age", "sealed": True}], files, 0)["snapshot_id"]
        to = self.t / "back"
        to.mkdir()
        self.restic("restore", f"{snap}:{self.vol}", "--target", str(to))
        self.assertEqual(all_of(to), all_of(self.vol))
        one = json.loads(self.restic("ls", snap, str(self.vol), "--json").stdout)
        self.assertEqual((one["type"], one["path"]), ("dir", str(self.vol)))

    def test_another_key_none_and_a_file_that_was_cut_off(self):
        snap = self.store("--stdin", "--stdin-filename", "services/plane/vault.sql", "--tag", "sealed", input="SELECT 1;")
        self.key.write_text("server-2")
        with self.assertRaisesRegex(pctl.PctlError, "vault.sql.age cannot be opened with the key of this recovery kit: .*no identity matched"):
            self.restic("dump", snap, "/services/plane/vault.sql")
        del self.env[openrepo.IDENTITY]
        with self.assertRaisesRegex(pctl.PctlError, "no key is named that opens it"):
            self.restic("dump", snap, "/services/plane/vault.sql")
        del self.env[openrepo.RECIPIENT]
        with self.assertRaisesRegex(pctl.PctlError, "may be in an export only encrypted"):
            self.store("--stdin", "--stdin-filename", "services/other/vault.sql", "--tag", "sealed", input="SELECT 1;")
        self.assertEqual([x.name for x in (self.top / "services").iterdir()], ["plane"])

    @unittest.skipUnless(shutil.which("age-keygen"), "needs age")
    def test_with_age_itself(self):
        with mock.patch.dict(os.environ, {"PATH": os.environ["PATH"].partition(":")[2]}):
            subprocess.run(["age-keygen", "-o", str(self.t / "real")], capture_output=True, check=True)
            to = subprocess.run(["age-keygen", "-y", str(self.t / "real")], capture_output=True, text=True, check=True).stdout.strip()
            self.env |= {"PATH": os.environ["PATH"], openrepo.RECIPIENT: to, openrepo.IDENTITY: str(self.t / "real")}
            body = "SELECT 1;\n" * 40_000
            snap = self.store("--stdin", "--stdin-filename", "services/plane/vault.sql", "--tag", "sealed", input=body)
            self.assertEqual(self.restic("dump", snap, "/services/plane/vault.sql").stdout, body)
            f = self.top / "services/plane/vault.sql.age"
            f.write_bytes(f.read_bytes()[:200_000])
            with self.assertRaisesRegex(pctl.PctlError, "cannot be opened"):
                self.restic("dump", snap, "/services/plane/vault.sql")


class Images(Export):
    def registry(self, layers=(b"layer one", b"layer two")) -> tuple[Path, list[Path], dict]:
        """The files of a registry with two images of one repository, one of them an index of a manifest, sharing a layer."""
        root = self.t / "volumes/reg/_data/docker/registry/v2"
        made: list[Path] = []

        def put(rel: str, body: bytes) -> None:
            f = root / rel
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_bytes(body)
            made.append(f)

        def blob(body: bytes) -> str:
            h = hashlib.sha256(body).hexdigest()
            if not (root / f"blobs/sha256/{h[:2]}/{h}/data").exists():
                put(f"blobs/sha256/{h[:2]}/{h}/data", body)
            return h

        def manifest(repo: str, body: dict) -> str:
            h = blob(json.dumps(body).encode())
            put(f"repositories/{repo}/_manifests/revisions/sha256/{h}/link", f"sha256:{h}".encode())
            return h
        ld = [blob(x) for x in layers]
        for h in ld:
            put(f"repositories/acme/shop/_layers/sha256/{h}/link", f"sha256:{h}".encode())
        one = manifest("acme/shop", {"schemaVersion": 2, "layers": [{"digest": f"sha256:{h}"} for h in ld]})
        idx = manifest("acme/shop", {"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json", "manifests": [{"digest": f"sha256:{one}"}]})
        two = manifest("blog", {"schemaVersion": 2, "mediaType": "application/vnd.docker.distribution.manifest.v2+json", "layers": [{"digest": f"sha256:{ld[0]}"}]})
        put(f"repositories/blog/_layers/sha256/{ld[0]}/link", f"sha256:{ld[0]}".encode())
        return root, made, {"one": one, "idx": idx, "two": two, "layers": ld}

    def test_the_registrys_files_are_a_layout_any_tool_reads_and_come_back(self):
        root, files, ids = self.registry()
        snap = self.store("--tag", "images", "--files-from-verbatim", "-", input="".join(f"{f}\n" for f in files))
        layout = self.top / "images"
        self.assertEqual(json.loads((layout / "oci-layout").read_text()), {"imageLayoutVersion": "1.0.0"})
        named = json.loads((layout / "index.json").read_text())["manifests"]
        self.assertEqual({(m["digest"][7:], m["mediaType"], m["annotations"]["io.containerd.image.name"]) for m in named},
                         {(ids["idx"], "application/vnd.oci.image.index.v1+json", f"localhost/acme/shop:{ids['idx'][:12]}"),
                          (ids["two"], "application/vnd.docker.distribution.manifest.v2+json", f"localhost/blog:{ids['two'][:12]}")}, "not the manifest inside the index")
        for m in named:
            body = (layout / "blobs/sha256" / m["digest"][7:]).read_bytes()
            self.assertEqual((len(body), hashlib.sha256(body).hexdigest()), (m["size"], m["digest"][7:]))
        said = [json.loads(x) for x in self.restic("ls", "--json", "--no-lock", snap).stdout.splitlines()]
        self.assertEqual({(n["type"], n["path"], n["size"]) for n in said}, {("file", str(f), f.stat().st_size) for f in files})
        to = self.t / "back"
        resticcmd.put_tree(pctl, self.env, snap, str(root), str(to))
        self.assertEqual({str(f.relative_to(to)): f.read_bytes() for f in to.rglob("*") if f.is_file()}, {str(f.relative_to(root)): f.read_bytes() for f in files})
        self.assertEqual({oct(f.stat().st_mode & 0o777) for f in to.rglob("*") if f.is_dir()}, {"0o755"})

    def test_a_damaged_layer_and_anything_that_is_no_registrys_is_refused(self):
        root, files, ids = self.registry()
        other = self.t / "volumes/reg/_data/shadow"
        other.write_text("x")
        with self.assertRaisesRegex(pctl.PctlError, "no file of the registry"):
            self.store("--files-from-verbatim", "-", input=f"{other}\n")
        bad = root / f"blobs/sha256/{ids['layers'][1][:2]}/{ids['layers'][1]}/data"
        bad.write_bytes(b"other")
        with self.assertRaisesRegex(pctl.PctlError, f"blob {ids['layers'][1][:12]} is damaged"):
            self.store("--files-from-verbatim", "-", input="".join(f"{f}\n" for f in files))
        self.assertEqual(openrepo.index(self.top), [])


@unittest.skipUnless(shutil.which("restic"), "needs restic")
class AsRestic(Export):
    """The same commands, to restic with a repository and to an export."""
    def setUp(self):
        super().setUp()
        self.real = {**os.environ, "RESTIC_REPOSITORY": str(self.t / "repo"), "RESTIC_PASSWORD": "x", "RESTIC_CACHE_DIR": str(self.t / "cache")}
        pctl.run(["restic", "init"], env=self.real)

    def both(self, *cmd, **kw) -> list:
        return [pctl.run(["restic", *cmd], env=env, check=False, **kw) for env in (self.real, self.env)]

    def test_they_answer_the_same(self):
        import services
        fill(self.vol)
        ids = [services._snapshot_id(r.stdout) for r in self.both("backup", "--json", "--tag", "a", "--tag", "b", str(self.vol))]
        dumps = [services._snapshot_id(r.stdout) for r in self.both("backup", "--stdin", "--stdin-filename", "services/x/y.sql", "--tag", "a", "--json", input="SELECT 1")]
        for tag in ("a", "b", "c"):
            said = [[(s["tags"], s["paths"]) for s in json.loads(r.stdout)] for r in self.both("snapshots", "--json", "--no-lock", "--tag", tag)]
            self.assertEqual(said[0], said[1], tag)
        self.assertEqual([pctl.run(["restic", "dump", d, "/services/x/y.sql"], env=e).stdout for d, e in zip(dumps, (self.real, self.env))], ["SELECT 1"] * 2)
        trees = []
        for snap, env, to in zip(ids, (self.real, self.env), (self.t / "r1", self.t / "r2")):
            to.mkdir()
            resticcmd.put_tree(pctl, env, snap, str(self.vol), str(to))
            trees.append(all_of(to))
        root = b"."                                    # its time: restic leaves the directory it restores into as it was
        self.assertEqual({k: v for k, v in trees[0].items() if k != root}, {k: v for k, v in trees[1].items() if k != root})
        self.assertEqual(trees[0][root][:3], trees[1][root][:3])
        gone = self.both("dump", "f" * 64, "/x")
        self.assertTrue(all(r.returncode for r in gone))


class Sizes(unittest.TestCase):
    def test_a_file_that_became_shorter(self):
        f = openrepo.Sized(io.BytesIO(b"abcdef"), 9)
        self.assertEqual((f.read(4), f.read(100), f.read(1), f.short), (b"abcd", b"ef\0\0\0", b"", True))

    def test_the_program_says_why_in_one_line(self):
        out = io.StringIO()
        with mock.patch.object(sys, "stderr", out):
            self.assertEqual(openrepo.main(["/nonexistent", "restore", "12345678:/y", "--target", "/z"]), openrepo.NO_REPOSITORY)
        self.assertEqual(out.getvalue().count("\n"), 1)


if __name__ == "__main__":
    unittest.main()
