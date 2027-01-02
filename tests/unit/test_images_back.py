"""`pctl recovery images` (pctl/imagesback.py): what the releases here need of this server's own registry, and is gone from it, out of the
backups (R14-308).

Until 0.27 the copies in the backups were for a whole new server only. On one whose Docker had lost its data the doctor said "push it to
this server's registry again" of an image that the last night's backup had. restic is a stand-in here that copies files; the real one is
asked in poc/lost-server-guest.sh."""
import contextlib
import io
import json
import os
import shutil
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import asroot  # noqa: E402
from test_backuprun import Server, done, pctl  # noqa: E402

import bringback  # noqa: E402
import imagegc  # noqa: E402
import imagesback  # noqa: E402
import lostdata  # noqa: E402
import making  # noqa: E402
import recovery  # noqa: E402
import standalone  # noqa: E402
import succession  # noqa: E402

THERE = "/var/lib/docker/100000.100000/volumes/paas-registry/_data/docker/registry/v2"
NEW, OLD = "rp-20261225T031502Z-bbbbbbbb", "rp-20261224T031502Z-aaaaaaaa"


def d(letter: str) -> str:
    return "sha256:" + letter * 64


SHOP, BEFORE, BLOG = f"shop@{d('a')}", f"shop@{d('b')}", f"import/blog/web@{d('c')}"
LAYERS = {SHOP: "1", BEFORE: "2", BLOG: "3"}              # and "0", which they share


class Killed(BaseException):
    """The run ends here, without a word."""


class Case(Server):
    def setUp(self):
        super().setUp()
        self.did, self.volumes, self.repo, self.moved = [], {}, self.t / "repository", []
        self.needed = {tuple(ref.split("@")): [who] for ref, who in ((SHOP, "shop/production 111111111111"), (BEFORE, "shop/production 000000000000"),
                                                                     (BLOG, "blog/production 222222222222"))}
        self.points = [self.night(NEW, "2026-12-25T03:15:02Z", "b" * 64, SHOP), self.night(OLD, "2026-12-24T03:15:02Z", "a" * 64, SHOP, BEFORE, BLOG)]
        self.patch(pctl, "run", self.docker)
        self.patch(recovery, "points", lambda p, ctx: self.points)
        self.patch(recovery, "needed_images", lambda p, ctx: self.needed)
        self.patch(succession, "renumber", lambda root, users, groups, shift, **kw: self.moved.append((root, shift)))
        self.patch(succession, "remap", lambda ctx: 700000)
        self.patch(standalone, "registry_name", lambda p, conf=None: "paas-registry")
        self.patch(standalone, "_start_registry", lambda p, name, limit=None: self.did.append("start"))
        self.patch(imagegc, "_registry_quiet", self.quiet)
        self.patch(imagegc, "wait_ready", lambda reg, seconds=60: True)
        self.patch(imagegc, "manifest", lambda reg, repo, digest: self.has(f"{repo}@{digest}") or None)

    @contextlib.contextmanager
    def quiet(self, p, ctx):
        self.did.append("quiet")
        yield
        self.did.append("on")

    def tree(self, root: Path, *refs: str, body: str = "") -> None:
        for ref in refs:
            repo, _, digest = ref.partition("@")
            layers = [d("0"), d(LAYERS[ref])]
            blobs = {digest: json.dumps({"config": {"digest": d("f")}, "layers": [{"digest": x} for x in layers]}), d("f"): "{}",
                     **{x: f"layer {x}{body}" for x in layers}}
            for x, text in blobs.items():
                kind = "_manifests/revisions" if x == digest else "_layers"
                for f, said in ((recovery._blob(root, x), text), (root / "repositories" / repo / kind / "sha256" / x[7:] / "link", x)):
                    f.parent.mkdir(parents=True, exist_ok=True)
                    f.write_text(said)

    def night(self, pid: str, ts: str, snap: str, *refs: str) -> dict:
        self.tree(self.repo / snap / THERE[1:], *refs)
        return {"id": pid, "ts": ts, "remap_base": 100000, "images": {"images": list(refs), "snapshot": snap, "root": THERE}}

    def volume(self) -> Path:
        at = self.volumes.setdefault("paas-registry", self.t / "docker" / "volumes" / "paas-registry" / "_data")
        at.mkdir(parents=True, exist_ok=True)
        return at

    def root(self) -> Path:
        return self.volume() / "docker" / "registry" / "v2"

    def has(self, ref: str) -> bool:
        return imagesback._whole(self.root(), *ref.split("@"))

    def docker(self, cmd, **kw):
        if cmd[:3] == ["docker", "volume", "create"]:
            self.did.append("volume")
            self.volume()
        elif cmd[:3] == ["docker", "volume", "inspect"]:
            return done(json.dumps([{"Mountpoint": str(self.volumes[cmd[-1]])}])) if cmd[-1] in self.volumes else done(rc=1)
        elif cmd[:2] == ["docker", "stop"]:
            self.did.append("stop")
        elif cmd[:2] == ["restic", "ls"]:
            at = self.repo / cmd[-1]
            nodes = [{"message_type": "snapshot"}, *({"path": "/" + str(f.relative_to(at)), "type": "symlink" if f.is_symlink() else "dir" if f.is_dir() else "file",
                                                      "size": f.lstat().st_size} for f in sorted(at.rglob("*")))]
            return done("\n".join(map(json.dumps, nodes)))
        elif cmd[:2] == ["restic", "restore"]:
            self.did.append("restic")
            snap, _, src = cmd[2].partition(":")
            to = Path(cmd[cmd.index("--target") + 1])
            self.assertEqual((cmd[-2:], to.stat().st_mode & 0o777), (["--include-file", "/dev/stdin"], 0o700))
            for x in kw["input"].splitlines():
                (to / x[1:]).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(self.repo / snap / src[1:] / x[1:], to / x[1:])
        elif cmd[:3] == ["systemctl", "is-active", "--quiet"]:
            return done(rc=0 if self.watched else 3)
        elif cmd[:2] == ["systemctl", "start"]:
            self.did.append(cmd[-1])
        return done()

    watched = True

    def bring(self, since=None) -> dict:
        return imagesback.bring(pctl, self.ctx, since, "root")

    def refused(self, since=None) -> str:
        with self.assertRaises(pctl.PctlError) as c:
            self.bring(since)
        return f"{c.exception} | {c.exception.hint}"

    def beside(self) -> list[str]:
        """What lies beside the volume's own directory."""
        return [x.name for x in self.volume().parent.iterdir() if x.name != "_data"]


class Bring(Case):
    def test_each_from_the_newest_that_has_it(self):
        got = self.bring()
        self.assertEqual(got["images"], {SHOP: NEW, BEFORE: OLD, BLOG: OLD})
        self.assertEqual((got["nowhere"], [ref for ref in LAYERS if not self.has(ref)]), ({}, []))
        self.assertEqual(self.did, ["volume", *["restic", "quiet", "stop", "start", "on"] * 2, "paas-watchdog.service"])
        self.assertEqual((self.beside(), making.unfinished(self.ctx, imagesback.FILLING, "paas-registry")), ([], None))
        said = imagesback.said(got)
        self.assertIn("3 images back in this server's registry:\n", said)
        self.assertIn(f"  shop@sha256:{'a' * 12}  (shop/production 111111111111)  of {NEW}\n", said)
        self.assertIn("the watchdog starts what waited for them with it now", said)
        e = json.loads((self.ctx.state / "events.jsonl").read_text().splitlines()[-1])
        self.assertEqual((e["event"], e["images"], e["points"], e["by"]), ("recovery.images_back", 3, [OLD, NEW], "root"))
        self.assertEqual(self.bring()["images"], {})
        self.assertEqual(imagesback.said(self.bring()), "this server's registry has every image that the releases here need")

    def test_only_what_is_missing_is_fetched_and_what_is_there_stays(self):
        self.tree(self.root(), SHOP, BEFORE, body=" as it was here")
        got = self.bring()
        self.assertEqual(got["images"], {BLOG: OLD})
        self.assertEqual(recovery._blob(self.root(), d("0")).read_text(), f"layer {d('0')} as it was here", "a layer that others have too")
        self.assertFalse(list((self.root() / "repositories" / "import" / "blog" / "web" / "_layers" / "sha256").glob("2*")))
        files = {x: 1 for x in (f"blobs/sha256/aa/{'a' * 64}/data", f"blobs/sha256/bb/{'b' * 64}/data", f"repositories/a/_layers/sha256/{'a' * 64}/link",
                                f"repositories/a/b/_layers/sha256/{'b' * 64}/link")}
        self.assertEqual(imagesback._of(files, {"a"}), [f"blobs/sha256/aa/{'a' * 64}/data", f"repositories/a/_layers/sha256/{'a' * 64}/link"])

    def test_a_layer_that_is_gone_is_an_image_that_is_gone(self):
        self.tree(self.root(), *LAYERS)
        self.assertEqual(imagesback.lacking(pctl, self.ctx), {})
        for gone in (recovery._blob(self.root(), d("1")), self.root() / "repositories" / "shop" / "_manifests" / "revisions" / "sha256" / ("a" * 64) / "link"):
            gone.unlink()
            self.assertEqual(imagesback.lacking(pctl, self.ctx), {SHOP: ["shop/production 111111111111"]})
            self.assertEqual((self.bring()["images"], self.has(SHOP)), ({SHOP: NEW}, True))

    def test_the_server_before_had_other_ids(self):
        self.bring()
        self.assertEqual({shift for _root, shift in self.moved}, {(100000, 700000)})
        self.assertTrue(all(Path(root).parent == self.volume().parent for root, _shift in self.moved))

    def test_what_is_made_belongs_to_whom_the_rest_does(self):
        asked = []
        self.patch(imagesback.resticcmd, "set_dir", lambda *a: asked.append(a))
        self.needed = {tuple(SHOP.split("@")): ["shop/production 1"]}
        self.bring()
        root = self.root()
        self.assertEqual(asked[0], (str(self.volume() / "docker"), 0o755, os.getuid(), os.getgid()))
        self.assertIn(str(root / "repositories" / "shop"), [a[0] for a in asked])
        self.assertNotIn(str(self.volume()), [a[0] for a in asked], "its own directory is Docker's")

    def test_as_of_an_older_night(self):
        self.assertEqual(self.bring("2026-12-24")["images"], {SHOP: OLD, BEFORE: OLD, BLOG: OLD})
        self.assertIn("no recovery point '2025'", self.refused("2025"))

    def test_in_no_backup(self):
        self.points = self.points[:1]
        self.patch(succession, "made_again", lambda p, ctx, app, img: (f"pctl autodeploy run {app} --retry", "builds it again") if app == "shop" else ("", f"import {app} again"))
        got = self.bring()
        self.assertEqual((got["images"], list(got["nowhere"])), ({SHOP: NEW}, [BLOG, BEFORE]))
        said = imagesback.said(got)
        self.assertIn(f"In no backup:\n  import/blog/web@sha256:{'c' * 12}  (blog/production 222222222222): import blog again\n", said)
        self.assertIn("(shop/production 000000000000): pctl autodeploy run shop --retry   (builds it again)", said)

    def test_nights_without_images_are_passed_over(self):
        self.points = [{"id": NEW, "ts": "2026-12-25T03:15:02Z", "images": {"images": [], "absent": [SHOP]}}, {"id": NEW, "ts": "2026-12-25T01:15:02Z"},
                       {**self.points[1], "images": {**self.points[1]["images"]}}]
        self.assertEqual(set(self.bring()["images"].values()), {OLD})
        self.points = [{"id": NEW, "ts": "2026-12-25T03:15:02Z", "images": {"images": [SHOP]}}]             # no snapshot: only a list
        self.assertIsNone(recovery.with_image(pctl, self.ctx, SHOP))

    def test_the_watchdog_is_off(self):
        self.watched = False
        self.assertIn("pctl watchdog", self.bring()["next"][0])
        self.assertNotIn("paas-watchdog.service", self.did)


class Refused(Case):
    def test_a_snapshot_with_anything_else_in_it(self):
        for name, make in (("etc/cron.d/x", lambda f: f.write_text("* * * * * root x")), (f"{THERE[1:]}/blobs/sha256/link", lambda f: f.symlink_to("/etc"))):
            f = self.repo / ("b" * 64) / name
            f.parent.mkdir(parents=True, exist_ok=True)
            make(f)
            self.assertIn("which no registry has: nothing of it is restored", self.refused())
            f.unlink()
        self.assertNotIn("restic", self.did)

    def test_no_room(self):
        self.patch(imagesback.sqlitecopy, "room", lambda fs: 20)
        self.assertIn("has room for 20 B", self.refused())
        self.assertNotIn("restic", self.did)

    def test_the_owners_own_registry(self):
        self.patch(standalone, "registry_name", lambda p, conf=None: "their-registry")
        self.assertIn("names their-registry as the registry", self.refused())

    def test_dockers_disk_is_away(self):
        self.patch(lostdata, "known", lambda p, ctx: {"disks": ["/var/lib/docker"]})
        self.patch(lostdata, "unmounted", lambda home: ["/var/lib/docker"])
        self.assertIn("an image would be put on the wrong one", self.refused())
        self.assertEqual(self.did, [])

    def test_a_link_in_the_registrys_own_place(self):
        out = self.t / "elsewhere"
        out.mkdir()
        (self.volume() / "docker").symlink_to(out)
        self.assertIn("is a link: no registry makes one", self.refused())
        self.assertEqual((list(out.iterdir()), self.did[-2:], self.beside()), ([], ["stop", "start"], []))

    def test_a_push_goes_on_for_too_long(self):
        def busy(p, ctx):
            raise TimeoutError("the registry is busy (root lock held)")
        self.patch(imagegc, "_registry_quiet", busy)
        self.assertIn("the registry is busy (root lock held): nothing was changed", self.refused())
        self.assertEqual((self.did, self.beside()), (["volume", "restic"], []))

    def test_the_backup_does_not_have_all_of_it(self):
        recovery._blob(self.repo / ("b" * 64) / THERE[1:], d("1")).unlink()
        self.assertIn("the backup does not have all of it: layer sha256:", self.refused())
        self.assertEqual((self.did[-2:], self.has(SHOP)), (["stop", "start"], False))

    def test_the_registry_says_nothing_or_no(self):
        self.patch(imagegc, "manifest", lambda *a: None)
        self.assertIn(f"does not know {SHOP}", self.refused())
        self.patch(imagegc, "wait_ready", lambda reg, seconds=60: False)
        self.needed = {tuple(BLOG.split("@")): ["blog/production 2"]}
        self.assertIn("paas-registry does not answer", self.refused())

    def test_a_run_that_was_killed(self):
        real = self.docker

        def dies(cmd, **kw):
            r = real(cmd, **kw)
            if cmd[:2] == ["restic", "restore"]:
                raise Killed
            return r
        with mock.patch.object(pctl, "run", dies), mock.patch.object(making, "undo", lambda *a: []), self.assertRaises(Killed):
            self.bring()
        self.assertEqual(len(self.beside()), 1)
        self.assertEqual((self.bring()["images"][SHOP], self.beside()), (NEW, []), "the next run takes away what it left")

    def test_a_run_that_is_cut_off_after_each_file(self):
        """The registry answers with what is there: an image that it knows the name of has to have every part."""
        real, runs = os.rename, 0

        def one_file():
            moved = []

            def rename(a, b):
                if moved:
                    raise Killed
                moved.append(b)
                real(a, b)
            return rename
        while True:
            with mock.patch.object(os, "rename", one_file()):
                try:
                    self.bring()
                    break
                except Killed:
                    runs += 1
            for ref in (SHOP, BEFORE, BLOG):
                repo, _, digest = ref.partition("@")
                if (self.root() / "repositories" / repo / "_manifests" / "revisions" / "sha256" / digest[7:] / "link").exists():
                    self.assertTrue(self.has(ref), (runs, ref))
        self.assertGreater(runs, 9)
        self.assertEqual([self.has(ref) for ref in (SHOP, BEFORE, BLOG)], [True] * 3)


@asroot.asks
class Told(Case):
    def test_the_doctor_names_it_when_a_backup_has_it(self):
        self.patch(succession, "made_again", lambda p, ctx, app, img: ("", f"push {img} again"))
        said = f"Error response from daemon: No such image: 127.0.0.1:5000/{SHOP}"
        cause, ways = bringback._missing(pctl, self.ctx, "shop", said)
        self.assertEqual((cause, [w["command"] for w in ways]), ("Its image is gone from this server and from its registry", ["pctl recovery images"]))
        self.assertIn(NEW, ways[0]["why"])
        self.assertIn(OLD, bringback._missing(pctl, self.ctx, "shop", said.replace(SHOP, BEFORE))[1][0]["why"], "the newest that has it, not the newest")
        self.points = []
        self.assertEqual(bringback._missing(pctl, self.ctx, "shop", said),
                         (f"Its image is gone from this server and from its registry, and in no backup: push 127.0.0.1:5000/{SHOP} again", []))

    def cli(self, *argv) -> tuple[int, str]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out), mock.patch.object(pctl, "Ctx", lambda *a, **k: self.ctx):
            rc = pctl.main(["recovery", "images", *argv])
        return rc, out.getvalue()

    def test_the_command(self):
        self.assertEqual(self.cli("shop")[0], 1)
        rc, out = self.cli()
        self.assertEqual((rc, "3 images back" in out), (0, True), out)
        self.needed[("own", d("9"))] = ["own/production 9"]
        rc, out = self.cli()
        self.assertEqual((rc, "In no backup:" in out), (1, True), out)


if __name__ == "__main__":
    unittest.main()
