"""What is being made and is not whole yet (pctl/making.py, R14-51): written down first, taken away by the next run."""
import ast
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


class Taken(unittest.TestCase):
    """R15-123: a restore was killed while Docker made its engine, and the same command said "already in use" of a container that nobody was shown (a
    check on GitHub, killed 7.12 s into it; on Docker 29 the name was taken and not to be seen for 18 ms, and for longer on a busy disk)."""
    ID = "e07765a3861a8e6daf75eecf761740d01fd8e3bcfdf2af68de0db817c891e64d"
    DOCKER = """#!/bin/bash
    cd "$(dirname "$0")"; echo "$*" >> asked; n=$(grep -c '^inspect' asked)
    case $1 in
      run|create) if [[ -e taken ]]; then echo "docker: Error response from daemon: Conflict. The container name \\"/$(cat taken)\\" is already in use by container \\"%s\\"." >&2; exit 125; fi
           cat > given; echo made;;
      inspect) if [[ -e gives-up-after ]] && ((n > $(cat gives-up-after))); then rm taken; echo "No such object" >&2; exit 1; fi
           if ((n <= $(cat hidden))); then echo "No such object" >&2; exit 1; fi; cat state;;
      rm) rm taken;;
    esac
    """.replace("\n    ", "\n") % ID

    def ask(self, state="created", hidden=2, taken="db", cmd=("run", "-d", "--name", "db", "-v", "x:/y", "img"), **files):
        import pctl
        with tempfile.TemporaryDirectory() as d:
            for name, text in {"docker": self.DOCKER, "taken": taken, "state": state, "hidden": hidden, **files}.items():
                (Path(d) / name.replace("_", "-")).write_text(str(text))
            (Path(d) / "docker").chmod(0o755)
            with mock.patch.dict(os.environ, {"PATH": f"{d}:/usr/bin:/bin"}), mock.patch.object(making, "STILL", 3):
                try:
                    out = making.named(pctl, ["docker", *cmd], input="data").stdout.strip()
                except pctl.PctlError as e:
                    out = str(e)
            return out, (Path(d) / "asked").read_text().splitlines(), (Path(d) / "given").read_text() if (Path(d) / "given").exists() else None

    def test_FIX_what_a_killed_run_had_asked_for_is_waited_for_and_taken_away(self):
        out, asked, given = self.ask()
        self.assertEqual((out, given), ("made", "data"))
        self.assertEqual([x.split()[0] for x in asked], ["run", "inspect", "run", "inspect", "run", "inspect", "rm", "run"])
        self.assertEqual(asked[-2], f"rm -v {self.ID}", "that one, not whoever has the name by then")

    def test_docker_gave_it_up_and_the_name_is_free(self):
        self.assertEqual(self.ask(hidden=99, gives_up_after=3)[0], "made")

    def test_one_that_is_only_made_too(self):
        """A new volume gets what the image has for it so (newvolumes.py), and that may take long."""
        self.assertEqual(self.ask(cmd=("create", "--name", "db", "img"))[0], "made")

    def test_one_that_runs_or_ever_did_is_somebodys(self):
        for state in ("running", "exited", "restarting", "paused"):
            out, asked, _ = self.ask(state=state, hidden=0)
            self.assertIn("is already in use", out)
            self.assertEqual([x.split()[0] for x in asked], ["run", "inspect"], state)

    def test_what_never_comes_is_an_error_in_the_end(self):
        self.assertIn("is already in use", self.ask(hidden=999)[0])

    def test_another_name_than_the_one_asked_for_is_not_touched(self):
        self.assertEqual(len(self.ask(taken="other")[1]), 1)

    def test_one_who_only_wants_to_know_gets_the_same(self):
        said = 'The container name "/db" is already in use by container "' + "ab" * 32 + '".'
        p = types.SimpleNamespace(run=lambda cmd, check=True, **_kw: subprocess.CompletedProcess(cmd, 125 if cmd[1] == "run" else 0, "running", said))
        self.assertEqual(making.named(p, ["docker", "run", "--name", "db", "img"], check=False).stderr, said)

    def test_every_container_with_a_name_is_made_this_way(self):
        """No `p.run` of a command that has a --name: one that is written there, comes out of a function that writes one, or is handed in as `run` or `base`."""
        trees = {f.name: ast.parse(f.read_text()) for f in sorted((Path(making.__file__).parent).glob("*.py"))}

        def writes(node) -> bool:
            return any(isinstance(x, ast.List) and {"docker", "--name"} <= (words := {e.value for e in x.elts if isinstance(e, ast.Constant)}) and words & {"run", "create"}
                       for x in ast.walk(node))
        functions = [(name, f) for name, tree in trees.items() for f in ast.walk(tree) if isinstance(f, ast.FunctionDef)]
        makers = {f.name for _, f in functions if any(isinstance(x, ast.Return) and x.value and writes(x.value) for x in ast.walk(f))} | {"run_args", "component_args"}
        found, asked = [], 0
        for name, f in functions:
            lists = {a.arg for a in f.args.args if a.arg in ("run", "base") and a.annotation and ast.unparse(a.annotation) == "list[str]"}
            lists |= {t.id for x in ast.walk(f) if isinstance(x, ast.Assign) and writes(x.value) for t in x.targets if isinstance(t, ast.Name)}
            for c in (x for x in ast.walk(f) if isinstance(x, ast.Call) and x.args and isinstance(x.func, ast.Attribute)):
                arg = c.args[1] if (ours := c.func.attr == "named") and len(c.args) > 1 else c.args[0]
                first = arg.left if isinstance(arg, ast.BinOp) else arg
                first = first.elts[0] if isinstance(first, ast.List) and first.elts else first
                first = first.value if isinstance(first, ast.Starred) else first
                called = first.func.attr if isinstance(first, ast.Call) and isinstance(first.func, ast.Attribute) else first.func.id if isinstance(
                    first, ast.Call) and isinstance(first.func, ast.Name) else ""
                if writes(arg) or isinstance(first, ast.Name) and first.id in lists or called in makers | {"isolated"}:
                    asked += ours
                    if c.func.attr == "run" and name != "builder.py":           # the builder waits by itself: its output goes into the log
                        found.append(f"{name}:{c.lineno} {ast.unparse(c)[:90]}")
        self.assertEqual(found, [])
        self.assertGreater(asked, 18)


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
