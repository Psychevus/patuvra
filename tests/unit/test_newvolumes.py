"""A new volume belongs to the user its app runs as (pctl/newvolumes.py): before, Docker's answer stood, and an app whose image
keeps the folder for root, or for another user, could never write to it."""
import json
import os
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "pctl"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import making  # noqa: E402
import newvolumes  # noqa: E402
import pctl as P  # noqa: E402
import seeding  # noqa: E402
from test_making import Engine  # noqa: E402

DATA = "paas.shop.production.data"


def spec(*services, vols=("data",)):
    return {"app": "shop", "env": "production", "meta": {"backup_volumes": []}, "compose": {"volumes": {v: {} for v in vols}, "services": {
        f"s{i}": {"image": f"img{i}", "user": user, "volumes": [{"type": "volume", "source": v, "target": "/data", **more}]}
        for i, (user, v, more) in enumerate(services)}}}


class Host(Engine):
    PctlError, now = P.PctlError, staticmethod(P.now)
    vol_name, _check_owner = staticmethod(P.vol_name), staticmethod(P._check_owner)

    def __init__(self, base: Path):
        super().__init__()
        self.base, self.whose, self.did = base, {}, []
        self.has: dict[tuple, dict] = {}           # what an image has in a folder: {(image, folder): {file: text}}; not there at all: Docker does nothing

    def run(self, cmd, check=True, **kw):
        self.did.append(cmd[1:])
        if cmd[1] == "create":
            name = cmd[cmd.index("--name") + 1]
            vol, folder, *how = cmd[cmd.index("-v") + 1].split(":")
            self.containers[name] = [vol]
            if how != ["nocopy"]:
                self.copy_up(vol, cmd[-1], folder)
            return subprocess.CompletedProcess(cmd, 0, "id", "")
        got = super().run([c for c in cmd if c not in ("-f", "-v")] if cmd[1] == "rm" else cmd, check, **kw)
        if cmd[1:3] == ["volume", "inspect"] and got.returncode == 0:
            got.stdout = json.dumps([{"Mountpoint": str(self.base / cmd[3]), "Labels": self.whose[cmd[3]]}])
        return got

    def copy_up(self, vol, image, folder):
        """As Docker does it with each new container (measured, Engine 29.10): into an empty volume, and the folder's owner with it."""
        at = self.base / vol
        if (image, folder) in self.has and not os.listdir(at):
            for name, text in self.has[image, folder].items():
                (at / name).write_text(text)
            os.chown(at, 0, 0)

    def empty(self, name, labels, uid=0):
        self.volumes.add(name)
        self.whose[name] = labels
        (self.base / name).mkdir(parents=True)
        os.chown(self.base / name, uid, uid)

    def ensure_volume(self, name, labels):
        self.volumes.add(name)
        self.whose[name] = labels
        (self.base / name / "sub").mkdir(parents=True, exist_ok=True)
        (self.base / name / "sub" / "file").write_text("x")
        return True

    def created(self):
        return [c for c in self.did if c[0] == "create"]


@unittest.skipUnless(os.geteuid() == 0, "owners are changed by root, as on a server")
class HandOver(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.dir = Path(d.name)
        self.active, self.past = None, []

        def history(app, env, strict=False):
            if isinstance(self.past, Exception):
                raise self.past
            return self.past
        self.ctx = types.SimpleNamespace(state=self.dir / "paas", p={"ledger_dir": str(self.dir / "ledger")}, host_uid=lambda u: 100000 + u,
                                         active=lambda app, env: self.active, history=history)
        self.p = Host(self.dir / "volumes")
        (self.dir / "volumes").mkdir()

    def make(self, sp):
        for v in sp["compose"]["volumes"]:
            seeding.volume(self.p, self.ctx, sp, v)
        return newvolumes.hand_over(self.p, self.ctx, sp)

    def owners(self, name=DATA):
        top = self.dir / "volumes" / name
        return {f"{x.lstat().st_uid}:{x.lstat().st_gid}" for x in (top, *top.rglob("*"))}

    def test_a_new_volume_and_all_in_it_belong_to_the_app(self):
        self.assertEqual(self.make(spec(("999:998", "data", {}))), [("data", "999:998", 3)])
        self.assertEqual(self.owners(), {"100999:100998"})
        self.assertEqual(self.p.containers, {})                                   # the helper is gone
        create = self.p.created()[0]
        self.assertEqual((create[-1], create[create.index("-v") + 1], create[create.index("--network") + 1]),
                         ("img0", f"{DATA}:/data", "none"))
        self.assertIsNone(making.unfinished(self.ctx, "owner", DATA))

    def test_one_that_is_right_already_is_left_alone(self):
        """The image made the folder for this user: what is in it may well belong to others."""
        sp = spec(("999:999", "data", {}))
        seeding.volume(self.p, self.ctx, sp, "data")
        os.chown(self.dir / "volumes" / DATA, 100999, 100999)
        self.assertEqual(newvolumes.hand_over(self.p, self.ctx, sp), [])
        self.assertEqual(self.owners(), {"100999:100999", "0:0"})

    def test_an_app_that_has_served_keeps_its_volumes_as_they_are(self):
        sp = spec(("999:999", "data", {}))
        self.p.ensure_volume(DATA, {"paas.app": "shop", "paas.env": "production"})
        for active, past in (("r1", []), (None, [{"result": "failed"}, {"result": "active"}]), (None, OSError("damaged"))):
            self.active, self.past = active, past
            with self.subTest(active=active, past=past):
                self.assertEqual(self.make(sp), [])
                self.assertEqual((self.owners(), self.p.created()), ({"0:0"}, []))

    def test_a_volume_added_to_an_app_that_serves_is_new_all_the_same(self):
        self.p.ensure_volume(DATA, {"paas.app": "shop", "paas.env": "production"})
        self.active = "r1"
        got = self.make(spec(("999:999", "data", {}), ("999:999", "more", {}), vols=("data", "more")))
        self.assertEqual([g[0] for g in got], ["more"])
        self.assertEqual((self.owners(), self.owners("paas.shop.production.more")), ({"0:0"}, {"100999:100999"}))

    def test_a_volume_made_by_a_run_that_was_killed_is_made_good(self):
        """Killed between the volume and its owner, while another release serves."""
        self.active = "r1"
        sp = spec(("999:999", "data", {}))
        seeding.volume(self.p, self.ctx, sp, "data")
        seeding.volume(self.p, self.ctx, sp, "data")                                # the next run finds it there
        self.assertEqual(newvolumes.hand_over(self.p, self.ctx, sp), [("data", "999:999", 3)])

    def test_cut_off_while_changing_owners(self):
        sp = spec(("999:999", "data", {}))
        real, n = os.chown, []

        def chown(*a, **k):
            n.append(1)
            if len(n) == 2:
                raise KeyboardInterrupt
            return real(*a, **k)
        self.active = "r1"
        with mock.patch.object(newvolumes.os, "chown", chown), self.assertRaises(KeyboardInterrupt):
            self.make(sp)
        self.assertEqual((self.dir / "volumes" / DATA).lstat().st_uid, 0)          # the top is last: it does not look done
        self.make(sp)
        self.assertEqual(self.owners(), {"100999:100999"})

    def test_two_users_that_write_or_nobody(self):
        for sp in (spec(("999:999", "data", {}), ("33:33", "data", {})), spec(("999:999", "data", {"read_only": True})),
                   spec(("999:999", "other", {}))):
            self.assertEqual((self.make(sp), self.owners()), ([], {"0:0"}))
        self.assertEqual(self.make(spec(("999:999", "data", {}), ("33:33", "data", {"read_only": True}))), [("data", "999:999", 3)])

    def test_a_link_in_the_image_leads_nowhere(self):
        outside = self.dir / "outside"
        outside.write_text("root's own")
        sp = spec(("999:999", "data", {}))
        seeding.volume(self.p, self.ctx, sp, "data")
        (self.dir / "volumes" / DATA / "link").symlink_to(outside)
        (self.dir / "volumes" / DATA / "dir").symlink_to(self.dir)
        newvolumes.hand_over(self.p, self.ctx, sp)
        self.assertEqual((outside.stat().st_uid, self.dir.stat().st_uid, self.owners()), (0, 0, {"100999:100999"}))

    def test_a_folder_that_is_empty_in_the_image(self):
        """R14-274: Docker gave the volume the image's owner again with the app's own container, and the app could not write (DocuSeal)."""
        sp = spec(("999:999", "data", {}))
        self.p.has["img0", "/data"] = {}
        self.p.empty(DATA, {"paas.app": "shop", "paas.env": "production"})
        self.assertEqual(newvolumes.hand_over(self.p, self.ctx, sp), [("data", "999:999", 1)])
        [m] = newvolumes.mounts(sp, "s0")
        self.assertEqual(m, {"type": "volume", "source": "data", "target": "/data", "volume": {"nocopy": True}})
        for said, owner in ((["nocopy"], "100999:100999"), ([], "0:0")):            # with and without the word: what the test's Docker does is what the real one did
            self.p.run(["docker", "create", "--name", "web", "-v", ":".join([DATA, m["target"], *said]), "img0"])
            self.assertEqual(self.owners(), {owner})

    def test_one_that_is_still_empty_is_seen_to_at_each_deploy(self):
        """An app that stores its first upload weeks after its first release, or whose image brings something into the folder only now."""
        sp, self.active = spec(("999:999", "data", {})), "r1"
        self.p.empty(DATA, {"paas.app": "shop", "paas.env": "production"})
        self.assertEqual(newvolumes.hand_over(self.p, self.ctx, sp), [("data", "999:999", 1)])
        self.p.has["img0", "/data"] = {"seed.json": "{}"}
        self.assertEqual(newvolumes.hand_over(self.p, self.ctx, sp), [("data", "999:999", 2)])
        self.assertEqual((self.owners(), os.listdir(self.dir / "volumes" / DATA)), ({"100999:100999"}, ["seed.json"]))
        os.chown(self.dir / "volumes" / DATA / "seed.json", 5, 5)
        self.p.did.clear()
        self.assertEqual(newvolumes.hand_over(self.p, self.ctx, sp), [], "it has something now: it is the app's")
        self.assertEqual((self.owners(), self.p.created()), ({"100999:100999", "5:5"}, []))

    def test_the_first_image_that_has_something_there_fills_it(self):
        """Two services on one volume: Docker's container that came first with something decided, and `nocopy` keeps all of them out."""
        sp = spec(("999:999", "data", {}), ("33:33", "data", {"read_only": True}), ("999:999", "data", {}), ("999:999", "data", {}))
        self.p.has.update({("img0", "/data"): {}, ("img1", "/data"): {"static": "s"}, ("img3", "/data"): {"page": "p"}})
        self.p.empty(DATA, {"paas.app": "shop", "paas.env": "production"})
        self.assertEqual(newvolumes.hand_over(self.p, self.ctx, sp), [("data", "999:999", 2)])
        self.assertEqual(([c[-1] for c in self.p.created()], os.listdir(self.dir / "volumes" / DATA), self.p.containers), (["img0", "img2", "img3"], ["page"], {}))
        self.assertEqual([[m["volume"], m.get("read_only")] for i in range(4) for m in newvolumes.mounts(sp, f"s{i}")],
                         [[{"nocopy": True}, None], [{"nocopy": True}, True], [{"nocopy": True}, None], [{"nocopy": True}, None]])

    def test_what_is_left_to_docker(self):
        for sp in (spec(("999:999", "data", {}), ("33:33", "data", {})), spec(("999:999", "data", {"read_only": True})), spec(("", "data", {})), spec(("app", "data", {}))):
            self.assertEqual([m for s in sp["compose"]["services"] for m in newvolumes.mounts(sp, s)], [])
        sp = spec(("999:999", "data", {"volume": {"subpath": "web"}}))
        self.assertEqual(newvolumes.mounts(sp, "s0")[0]["volume"], {"subpath": "web", "nocopy": True})
        self.assertEqual(sp["compose"]["services"]["s0"]["volumes"][0]["volume"], {"subpath": "web"}, "the app's own words stay as they are")
        sp["compose"]["services"]["s0"].pop("volumes")
        self.assertEqual(newvolumes.mounts(sp, "s0"), [])

    def test_a_rehearsal_does_it_with_volumes_of_its_own(self):
        sp = spec(("999:999", "data", {}), ("999:999", "more", {}), vols=("data", "more"))
        self.p.has["img0", "/data"] = self.p.has["img1", "/data"] = {}
        self.p.empty("paas-try-1_data", {"try": "1"})
        self.p.ensure_volume("paas-try-1_more", {"try": "1"})
        newvolumes.fill(self.p, self.ctx, sp, {"data": "paas-try-1_data", "more": "paas-try-1_more"}, {"try": "1"})
        self.assertEqual((self.owners("paas-try-1_data"), self.owners("paas-try-1_more")), ({"100999:100999"}, {"0:0"}), "a copy keeps the owners it came with")
        with self.assertRaises(P.PctlError):
            newvolumes.fill(self.p, self.ctx, sp, {"data": "paas-try-1_data"}, {"try": "2"})

    def test_the_helper_goes_also_when_something_fails(self):
        self.p.empty(DATA, {"paas.app": "shop", "paas.env": "production"})
        with mock.patch.object(newvolumes, "own", side_effect=OSError("disk")), self.assertRaises(OSError):
            newvolumes.hand_over(self.p, self.ctx, spec(("999:999", "data", {})))
        self.assertEqual(self.p.containers, {})

    def test_a_volume_of_another_app_is_not_touched(self):
        self.p.ensure_volume(DATA, {"paas.app": "other", "paas.env": "production"})
        with self.assertRaisesRegex(P.PctlError, "belongs to other"):
            newvolumes.hand_over(self.p, self.ctx, spec(("999:999", "data", {})))
        self.assertEqual(self.owners(), {"0:0"})


if __name__ == "__main__":
    unittest.main()
