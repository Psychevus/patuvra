"""`seed`: a new environment starts on a whole copy of another one's data, or not at all (pctl/seeding.py, R14-52)."""
import json
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "pctl"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import making  # noqa: E402
import pctl as P  # noqa: E402
import seeding  # noqa: E402
from test_making import Engine  # noqa: E402

SRC, NEW = "paas.shop.production.data", "paas.shop.qa.data"


class Killed(BaseException):
    pass


class Host(Engine):
    PctlError, fmt_bytes, tree_bytes, now = P.PctlError, staticmethod(P.fmt_bytes), staticmethod(P.tree_bytes), staticmethod(P.now)
    vol_name, _check_owner = staticmethod(P.vol_name), staticmethod(P._check_owner)

    def __init__(self, base: Path):
        super().__init__()
        self.base, self.whose, self.kill = base, {}, None

    def run(self, cmd, check=True, **kw):
        if cmd[0] == "cp":
            src, dst = Path(cmd[-2]), Path(cmd[-1])
            for i, f in enumerate(sorted(src.iterdir())):
                if self.kill == i:
                    raise Killed
                (dst / f.name).write_text(f.read_text())
            return super().run(["docker", "true"])
        got = super().run(cmd, check, **kw)
        if cmd[1:3] == ["volume", "inspect"] and got.returncode == 0:
            got.stdout = json.dumps([{"Mountpoint": str(self.base / cmd[3]), "Labels": self.whose[cmd[3]]}])
        if cmd[1:3] == ["volume", "rm"] and got.returncode == 0:
            for f in (self.base / cmd[3]).iterdir():
                f.unlink()
        return got

    def ensure_volume(self, name, labels):
        if name in self.volumes:
            return False
        self.volumes.add(name)
        self.whose[name] = labels
        (self.base / name).mkdir(exist_ok=True)
        if self.kill == "made":
            raise Killed
        return True


class Volume(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.dir = Path(d.name)
        self.ctx = types.SimpleNamespace(state=self.dir / "paas", p={"ledger_dir": str(self.dir / "ledger")})
        self.p = Host(self.dir / "volumes")
        (self.dir / "volumes").mkdir()
        self.p.ensure_volume(SRC, {"paas.app": "shop", "paas.env": "production"})
        for i in range(4):
            (self.dir / "volumes" / SRC / str(i)).write_text(f"photo {i}")

    def deploy(self, seed="production", kill=None):
        self.p.kill = kill
        return seeding.volume(self.p, self.ctx, {"app": "shop", "env": "qa", "meta": {"backup_volumes": [], **({"seed": seed} if seed else {})}}, "data")

    def files(self):
        return sorted(f.name for f in (self.dir / "volumes" / NEW).iterdir())

    def cut_off(self, at):
        with mock.patch.object(making, "undo", side_effect=making.undo) as undo, self.assertRaises(Killed):
            undo.side_effect = lambda p, ctx, what, name: [] if self.p.kill == "gone" else making_undo(p, ctx, what, name)
            fill = self.p.run

            def run(cmd, check=True, **kw):
                try:
                    return fill(cmd, check, **kw)
                except Killed:
                    self.p.kill = "gone"                          # nothing cleans up after a kill
                    raise
            with mock.patch.object(self.p, "run", run):
                self.deploy(kill=at)

    def test_a_new_volume_holds_the_copy(self):
        self.assertEqual(self.deploy()["from"], "production")
        self.assertEqual(self.files(), ["0", "1", "2", "3"])
        self.assertIsNone(making.unfinished(self.ctx, "seed", NEW))

    def test_the_copy_is_on_the_disk_before_it_counts_as_whole(self):
        """`cp` does not wait for the disk: with the power gone a moment later, each of 3,000 files was there and empty."""
        seen = []
        with mock.patch.object(making, "settle", lambda p: seen.append((self.files(), making.unfinished(self.ctx, "seed", NEW)["volumes"]))):
            self.deploy()
        self.assertEqual(seen, [(["0", "1", "2", "3"], [NEW])])

    def test_half_a_copy_is_made_again_from_the_start(self):
        """Up to 0.26 the volume was there, so the next deploy took two of four files for the environment's own data."""
        self.cut_off(2)
        self.assertEqual(self.files(), ["0", "1"])
        self.assertEqual(self.deploy()["from"], "production")
        self.assertEqual(self.files(), ["0", "1", "2", "3"])

    def test_cut_off_before_the_first_file(self):
        with self.assertRaises(Killed):
            self.deploy(kill="made")
        self.assertEqual((self.files(), NEW in self.p.volumes), ([], True))
        self.assertIsNotNone(self.deploy())
        self.assertEqual(self.files(), ["0", "1", "2", "3"])

    def test_the_environments_own_data_is_never_touched(self):
        self.deploy()
        (self.dir / "volumes" / NEW / "own").write_text("written by the app")
        self.assertIsNone(self.deploy())
        self.assertEqual(self.files(), ["0", "1", "2", "3", "own"])

    def test_half_a_copy_is_not_what_an_environment_without_a_seed_starts_on(self):
        self.cut_off(2)
        self.assertIsNone(self.deploy(seed=None))
        self.assertEqual(self.files(), [])

    def test_a_volume_that_holds_files_is_never_removed(self):
        """The engine did not answer for a moment, so the volume looked new."""
        self.p.ensure_volume(NEW, {"paas.app": "shop", "paas.env": "qa"})
        (self.dir / "volumes" / NEW / "own").write_text("written by the app")
        asked = self.p.run
        away = iter([True])

        def run(cmd, check=True, **kw):
            r = asked(cmd, check, **kw)
            if cmd[1:3] == ["volume", "inspect"] and cmd[3] == NEW and next(away, False):
                r.returncode = 1
            return r
        with mock.patch.object(self.p, "run", run), self.assertRaisesRegex(P.PctlError, "is not empty"):
            self.deploy()
        self.assertEqual((self.files(), making.unfinished(self.ctx, "seed", NEW)), (["own"], None))

    def test_no_room_leaves_no_empty_volume_behind(self):
        with mock.patch.object(seeding.shutil, "disk_usage", return_value=types.SimpleNamespace(free=1)), self.assertRaisesRegex(P.PctlError, "only 1"):
            self.deploy()
        self.assertNotIn(NEW, self.p.volumes)
        self.assertIsNotNone(self.deploy())


making_undo = making.undo


if __name__ == "__main__":
    unittest.main()
