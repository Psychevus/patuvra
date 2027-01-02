"""`pctl service create`, killed after each of its steps (R14-51): the same command ends it, or a reconcile takes it away.

Up to 0.26's own tests nothing did: the volume was there, so create refused; or the record was there and nothing ran, and
PUBLIC could still connect to the engine's own databases. Each kill here is a process that is gone (fork and _exit), with
Docker's answers kept in a file as Docker keeps them outside of it."""
import json
import os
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
import services as S  # noqa: E402
from test_making import Engine  # noqa: E402


class Kept(Engine):
    """Docker, whose state outlives the process that asks it; `last`: the step after which this process is gone."""
    PctlError, parse_size, fmt_bytes, now = P.PctlError, staticmethod(P.parse_size), staticmethod(P.fmt_bytes), staticmethod(P.now)
    read_json, flocked = staticmethod(P.read_json), staticmethod(P.flocked)
    in_broker = staticmethod(lambda: False)                  # a normal host, not the broker and not a waiting standby

    def __init__(self, file: Path, last: int | None = None):
        super().__init__()
        self.file, self.last, self.steps, self.did = file, last, 0, []
        if file.exists():
            c, v, n, self.did = json.loads(file.read_text())
            self.containers, self.volumes, self.networks = c, set(v), set(n)

    def step(self, what: str) -> None:
        self.did.append(what)
        self.file.write_text(json.dumps([self.containers, sorted(self.volumes), sorted(self.networks), self.did]))
        self.steps += 1
        if self.steps == self.last:
            os._exit(9)

    def run(self, cmd, check=True, **kw):
        if cmd[0] != "docker":
            return super().run(["docker", "true"])
        a = cmd[1:]
        if a[:2] == ["volume", "create"]:
            self.volumes.add(a[-1])
        elif a[:2] == ["network", "create"]:
            self.networks.add(a[-1])
        elif a[0] == "run":                                  # a step of its own goes on when the one who started it is gone
            vols = [a[i + 1].split(":")[0] for i, x in enumerate(a) if x == "-v"]
            self.containers["a-step"] = vols
            self.step("run")
            self.containers.pop("a-step")
        got = super().run(cmd, check, **kw)
        self.step(" ".join(a[:2]))
        return got

    def write_atomic(self, path, text, mode=0o644):
        super().write_atomic(path, text)
        self.step(f"write {Path(path).name}")

    def committed_memory(self, ctx):
        return 0

    def host_pg_hints(self, ctx):
        return {}

    def ensure_dir(self, d, mode=0o755):
        Path(d).mkdir(parents=True, exist_ok=True)


def start(p, ctx, name, wait=90):
    svc = S.load(ctx, name)
    p.containers[svc["container"]] = [svc["volume"]]
    p.step("start")
    return svc


class Create(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.dir = Path(d.name)
        (self.dir / "paas").mkdir()
        self.fresh()
        for name, fake in (("start", start), ("used_subnets", lambda p: set()), ("secret_dir", lambda ctx: self.dir / "keys"),
                           ("_seal", lambda p, ctx, path, value: (path.parent.mkdir(parents=True, exist_ok=True), path.write_text("sealed"))),
                           ("close_own_databases", lambda p, svc: p.step("closed"))):
            m = mock.patch.object(S, name, fake)
            m.start()
            self.addCleanup(m.stop)

    def fresh(self):
        self.ctx = types.SimpleNamespace(state=self.dir / "paas", run=self.dir / "run", event=lambda *a, **k: None,
                                         p={"ledger_dir": str(self.dir / "ledger"), "memory_budget": "8g", "allowed_domains": ["x.test"]})

    def docker(self, last=None):
        return Kept(self.dir / "docker.json", last)

    def create(self, p):
        return S.create(p, self.ctx, "postgres", "db", "256m")

    def killed(self, last: int) -> bool:
        """False: it had ended before that step."""
        pid = os.fork()
        if not pid:
            with open(os.devnull, "w") as quiet:
                os.dup2(quiet.fileno(), 1), os.dup2(quiet.fileno(), 2)
            try:
                self.create(self.docker(last))
            except BaseException:
                os._exit(3)
            os._exit(0)
        code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
        self.assertIn(code, (0, 9))
        return code == 9

    def clear(self):
        import shutil
        for d in ("paas", "keys", "ledger", "run"):
            shutil.rmtree(self.dir / d, ignore_errors=True)
        (self.dir / "paas").mkdir()
        (self.dir / "docker.json").unlink(missing_ok=True)

    def test_the_credentials_of_a_deleted_one_of_this_name_stay(self):
        """Its backups are put back with them. The new one wrote over them, and took them along when it was cut off."""
        n, cut = 0, True
        while cut:
            n += 1
            self.clear()
            old = self.dir / "keys" / "db"
            (old / "roles").mkdir(parents=True)
            (old / "roles" / "shop_production.age").write_text("of the deleted one")
            gone = S.state_dir(self.ctx) / ".retired-db-1798158978"
            gone.mkdir(parents=True)
            cut = self.killed(n)
            making.undo(self.docker(), self.ctx, "create", "db")                 # as the next pass of reconcile does it
            with self.subTest(step=n):
                self.assertEqual([f.read_text() for d in (old, old.parent / gone.name) for f in d.glob("roles/*.age")], ["of the deleted one"])
        self.assertGreater(n, 5)
        self.assertEqual([x.name for x in old.iterdir()], ["admin.age"])

    def test_killed_after_any_step_the_same_command_ends_it(self):
        n = 0
        while self.killed(n + 1):
            n += 1
            p = self.docker()
            svc = self.create(p)
            with self.subTest(step=n):
                self.assertEqual((p.containers, p.volumes, p.networks), ({"paas-svc-db": ["paas-svc-db-data"]}, {"paas-svc-db-data"}, {"paas-svc-db"}))
                self.assertEqual(svc["name"], "db")
                self.assertEqual(p.did.count("closed") >= 1, True, "PUBLIC may connect to the engine's own databases")
                self.assertIsNone(making.unfinished(self.ctx, "create", "db"))
            self.clear()
        self.assertGreater(n, 12, "no step was cut off")

    def test_killed_after_any_step_a_reconcile_takes_it_away_or_leaves_it_to_its_owner(self):
        n = 0
        while self.killed(n + 1):
            n += 1
            p = self.docker()
            with self.subTest(step=n):
                making.sweep(p, self.ctx)
                if S.load(self.ctx, "db"):
                    self.assertIn("paas-svc-db-data", p.volumes)
                else:
                    self.assertEqual((p.containers, p.volumes, (self.dir / "keys/db").exists()), ({}, set(), False))
                    if "write making-create-db.json" in p.did:
                        self.assertEqual(p.networks, set())
            self.clear()

    def test_a_volume_that_is_there_is_never_taken(self):
        p = self.docker()
        p.volumes.add("paas-svc-db-data")
        with self.assertRaisesRegex(S.ServiceError, "already exists, and nothing here writes over data. If nobody needs it: docker volume rm"):
            self.create(p)
        (self.dir / "paas/services/.retired-db-1797950000").mkdir(parents=True)
        with self.assertRaisesRegex(S.ServiceError, "pctl service restore db --kept"):
            self.create(p)
        self.assertEqual(p.volumes, {"paas-svc-db-data"})

    def test_a_plane_whose_second_volume_is_somebodys_takes_none(self):
        p = self.docker()
        p.volumes.add("paas-svc-db-storage")
        with self.assertRaisesRegex(S.ServiceError, "volume paas-svc-db-storage already exists"):
            S.create(p, self.ctx, "supabase", "db", "2g", components=["rest", "gw", "tls", "storage"])
        self.assertEqual((p.volumes, p.networks), ({"paas-svc-db-storage"}, set()))

    def test_a_create_that_failed_leaves_nothing(self):
        p = self.docker()
        with mock.patch.object(S, "start", side_effect=S.ServiceError("not healthy after 90 s")), self.assertRaisesRegex(S.ServiceError, "not healthy"):
            self.create(p)
        self.assertEqual((p.containers, p.volumes, p.networks), ({}, set(), set()))
        self.assertIsNone(S.load(self.ctx, "db"))
        self.assertFalse((self.dir / "keys/db").exists())

    def test_one_that_ended_is_not_made_twice(self):
        p = self.docker()
        self.create(p)
        with self.assertRaisesRegex(S.ServiceError, "already exists"):
            self.create(p)
        self.assertEqual(p.volumes, {"paas-svc-db-data"})


if __name__ == "__main__":
    unittest.main()
