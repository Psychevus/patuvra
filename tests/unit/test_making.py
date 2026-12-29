"""What is being made and is not whole yet (pctl/making.py, R14-51): written down first, taken away by the next run."""
import contextlib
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
import making  # noqa: E402


class Engine:
    """Containers, volumes and networks, as far as `docker` is asked about them here."""

    def __init__(self):
        self.containers, self.volumes, self.networks, self.labels, self.held = {}, set(), set(), {}, set()
        self.busy = 0                                  # how often a volume is still in use after its containers went
        self.disk = Path("/nowhere")                   # where the volumes' files are

    def run(self, cmd, check=True, **_kw):
        rc, out, a = 0, "", cmd[1:]
        if cmd[0] != "docker":
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if a[0] in ("container", "volume", "network") and a[1] == "inspect":
            rc = 0 if a[-1] in {"container": self.containers, "volume": self.volumes, "network": self.networks}[a[0]] else 1
            out = str(self.disk / a[-1])
        elif a[0] == "ps":
            f = a[a.index("--filter") + 1]
            out = "\n".join(c for c, vols in self.containers.items() if (f.removeprefix("volume=") in vols if f.startswith("volume=")
                                                                        else self.labels.get(c) == f.removeprefix("label=")))
        elif a[:2] == ["volume", "ls"]:
            out = "\n".join(v for v in sorted(self.volumes) if self.labels.get(v) == a[a.index("--filter") + 1].removeprefix("label="))
        elif a[0] == "rm":
            for c in a[1:]:
                self.containers.pop(c, None)
        elif a[:2] == ["volume", "rm"]:
            if any(a[2] in v for v in self.containers.values()) or self.busy:
                self.busy = max(0, self.busy - 1)
                rc = 1
            else:
                self.volumes.discard(a[2])
        elif a[:2] == ["network", "rm"]:
            self.networks.discard(a[2])
        return subprocess.CompletedProcess(cmd, rc, out, "volume is in use" if rc else "")

    def iso(self):
        return "2026-12-22T16:00:00Z"

    def write_atomic(self, path, text, mode=0o644):
        Path(path).write_text(text)

    @contextlib.contextmanager
    def locked(self, ctx, name="pctl", blocking=True):
        if name in self.held:
            raise BlockingIOError
        yield


class Base(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.dir = Path(d.name)
        self.ctx = types.SimpleNamespace(state=self.dir / "paas", p={"ledger_dir": str(self.dir / "ledger")})
        self.p = Engine()
        self.p.disk = self.dir
        self.addCleanup(setattr, making.time, "sleep", making.time.sleep)
        making.time.sleep = lambda s: None

    def begin(self, **parts):
        making.begin(self.p, self.ctx, "drill", "db", "service-db", **parts)


class OnTheDisk(Base):
    def test_everything_the_kernel_still_holds_is_written(self):
        asked = []
        with mock.patch.object(self.p, "run", lambda cmd, **kw: asked.append(cmd)):
            making.settle(self.p)
        self.assertEqual(asked, [["sync"]])


class Started(Base):
    """`docker start` of one whose network is not there any more (seen: `docker stop $(docker ps -q)`, then `docker network prune`)."""

    def start(self, err=""):
        self.p.containers = {"db": ["data"], "other": []}
        self.p.volumes = {"data"}
        real = self.p.run

        def run(cmd, check=True, **kw):
            if cmd != ["docker", "start", "db"]:
                return real(cmd, check=check, **kw)
            if err:
                self.assertTrue(check)
                raise self.p.PctlError(f"docker start failed: Error response from daemon: {err}")
            return subprocess.CompletedProcess(cmd, 0, "db", "")
        with mock.patch.object(self.p, "run", run), mock.patch.object(self.p, "PctlError", ValueError, create=True):
            return making.started(self.p, "db")

    def test_one_that_starts_is_kept(self):
        self.assertIs(self.start(), True)
        self.assertIn("db", self.p.containers)

    def test_one_whose_network_is_gone_is_removed_and_its_data_is_not(self):
        for err in ("network 2424c1592d1f9a not found", "failed to set up container networking: network 2424c1592d1f9a not found"):
            self.assertIs(self.start(err), False, err)
            self.assertEqual((self.p.containers, self.p.volumes), ({"other": []}, {"data"}))

    def test_what_else_docker_says_is_not_hidden(self):
        for err in ("driver failed programming external connectivity: address already in use", "error while mounting volume: not found"):
            with self.assertRaisesRegex(ValueError, "docker start failed.*" + err[:20]):
                self.start(err)
            self.assertIn("db", self.p.containers)


class CutOff(Base):
    def test_the_next_run_takes_away_what_was_written_down(self):
        self.begin(containers=["c"], volumes=["v"], networks=["n"], dirs=[str(self.dir / "files-*")])
        self.p.containers, self.p.volumes, self.p.networks = {"c": ["v"]}, {"v", "other"}, {"n", "host"}
        (self.dir / "files-1").mkdir()
        (self.dir / "files-1/x").write_text("customer")
        self.assertEqual(making.undo(self.p, self.ctx, "drill", "db"), ["c", "v", "n", str(self.dir / "files-1")])
        self.assertEqual((self.p.containers, self.p.volumes, self.p.networks), ({}, {"other"}, {"host"}))
        self.assertFalse((self.dir / "files-1").exists())
        self.assertIsNone(making.unfinished(self.ctx, "drill", "db"))

    def test_a_step_that_goes_on_after_the_kill_does_not_keep_the_volume(self):
        """`docker run --rm` of an initdb: nobody named it, and Docker refuses to remove a volume in use."""
        self.begin(volumes=["v"])
        self.p.containers, self.p.volumes, self.p.busy = {"gifted_northcutt": ["v"], "live": ["w"]}, {"v", "w"}, 1
        making.undo(self.p, self.ctx, "drill", "db")
        self.assertEqual((self.p.containers, self.p.volumes), ({"live": ["w"]}, {"w"}))

    def test_what_cannot_be_removed_stays_written_down(self):
        self.begin(volumes=["v"])
        self.p.volumes, self.p.busy = {"v"}, 99
        with self.assertRaisesRegex(making.Stays, "volume v cannot be removed: volume is in use"):
            making.undo(self.p, self.ctx, "drill", "db")
        self.assertEqual(making.unfinished(self.ctx, "drill", "db")["volumes"], ["v"])

    def test_beginning_again_starts_from_nothing(self):
        self.begin(volumes=["v1"])
        self.p.volumes = {"v1"}
        self.begin(volumes=["v2"])
        self.assertEqual((self.p.volumes, making.unfinished(self.ctx, "drill", "db")["volumes"]), (set(), ["v2"]))

    def test_a_link_in_a_shared_directory_is_not_followed(self):
        (self.dir / "home").mkdir()
        os.symlink(self.dir / "home", self.dir / "files-1")
        self.begin(dirs=[str(self.dir / "files-*")])
        making.undo(self.p, self.ctx, "drill", "db")
        self.assertTrue((self.dir / "home").is_dir())


class Sweep(Base):
    def test_every_reconcile_takes_away_what_was_cut_off(self):
        self.begin(volumes=["v"])
        self.p.volumes = {"v"}
        self.assertEqual(making.sweep(self.p, self.ctx), ["v"])
        self.assertEqual(making.sweep(self.p, self.ctx), [])

    def test_one_that_is_still_at_work_keeps_what_is_its_own(self):
        self.begin(volumes=["v"])
        self.p.volumes, self.p.held = {"v"}, {"service-db"}
        self.assertEqual(making.sweep(self.p, self.ctx), [])
        self.assertEqual(self.p.volumes, {"v"})

    def test_what_became_somebodys_is_no_sweeps(self):
        """A service whose record is written has an owner: its creation is ended, never taken back, by whoever began it."""
        rec = self.dir / "service.json"
        making.begin(self.p, self.ctx, "create", "db", "services", unless=str(rec), volumes=["v"])
        self.p.volumes = {"v"}
        rec.write_text("{}")
        self.assertEqual(making.sweep(self.p, self.ctx), [])
        rec.unlink()
        self.assertEqual(making.sweep(self.p, self.ctx), ["v"])

    def test_one_that_somebody_writes_to_since_is_only_forgotten(self):
        """A volume put back from a backup: whole from one moment to the next, and its app starts on it. The run that put it there was killed
        before it struck its note off."""
        for files, left in ((["orders"], {"v"}), ([], set())):
            self.begin(while_empty=["v", "never-made"])
            self.p.volumes, self.p.containers = {"v"}, {"app": ["v"]}
            for x in files:
                (self.dir / "v").mkdir()
                (self.dir / "v" / x).write_text("1")
            self.assertEqual(making.sweep(self.p, self.ctx), sorted({"v"} - left), files)
            self.assertEqual((self.p.volumes, making.unfinished(self.ctx, "drill", "db")), (left, None), files)
            (self.dir / "v" / "orders").unlink(missing_ok=True)

    def test_a_note_that_cannot_be_read_removes_nothing(self):
        self.begin(volumes=["v"])
        self.p.volumes = {"v"}
        for text in ("{", "[]", '{"what": "drill", "name": "other", "lock": "x", "volumes": ["v"]}'):
            making.note(self.ctx, "drill", "db").write_text(text)
            self.assertEqual(making.sweep(self.p, self.ctx), [], text)
        self.assertEqual(self.p.volumes, {"v"})

    def test_a_drill_of_an_older_release_goes_too(self):
        """0.25 wrote nothing down: a drill that was killed left its engine running on a copy of the data."""
        a, b = "paas-drill-shop-db-1a2b3c", "paas-drill-shop-db-1a2b3c-restore"
        self.p.containers = {a: [a], "paas-drill-mine": ["paas-drill-mine"], "gone": [a]}
        self.p.volumes = {a, b, "paas-drill-mine"}
        self.p.labels = dict.fromkeys([a, b, "paas-drill-mine"], "paas.drill=true")
        self.p.held = {"service-shop-db"}
        self.assertEqual(making.sweep(self.p, self.ctx), [])
        self.p.held = set()
        self.assertEqual(sorted(making.sweep(self.p, self.ctx)), [a, a, b])
        self.assertEqual((set(self.p.containers), self.p.volumes), ({"paas-drill-mine"}, {"paas-drill-mine"}))

    def test_nothing_was_ever_begun(self):
        self.assertEqual(making.sweep(self.p, self.ctx), [])
        self.assertFalse((self.dir / "ledger").exists())

    def test_the_note_says_what_and_whose_lock(self):
        self.begin(volumes=["v"])
        self.assertEqual(json.loads(making.note(self.ctx, "drill", "db").read_text()),
                         {"ts": "2026-12-22T16:00:00Z", "what": "drill", "name": "db", "lock": "service-db", "unless": "", "volumes": ["v"]})


if __name__ == "__main__":
    unittest.main()
