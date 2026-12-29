"""One simulated server for tests of the whole lifecycle: deploy, roll back, reconcile, the watchdog, recovery.

It stands on tools/model/deploy_model.py's World: the real pctl.deploy, rollback, reconcile, watchdog and recover on
real files in a scratch directory, with Docker and the edge proxy as tables (containers with labels, health and
addresses; the proxy's loaded configuration). Added here: what a browser gets after *every* effect, not only at the end;
every command; every event; faults on any command; more than two releases; and "Git" (what the state repository asks
for) as a value a test sets.

Everything the World replaces in pctl, canary, services and jobs is put back when a test ends.
"""
from __future__ import annotations

import contextlib
import importlib
import json
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for _d in (ROOT / "tools" / "model", ROOT / "pctl"):
    if str(_d) not in sys.path:
        sys.path.insert(0, str(_d))


def _model():
    """The model module; it reads its command line when it is imported."""
    argv, sys.argv = sys.argv, ["deploy_model.py", "--no-nested"]
    try:
        return importlib.import_module("deploy_model")
    finally:
        sys.argv = argv


dm = _model()
APP, ENV, HOST = dm.APP, dm.ENV, dm.HOST
V1, V2, V3, V4 = "a" * 64, "b" * 64, "c" * 64, "d" * 64
COMMIT = "0" * 39 + "1"


class Sim(unittest.TestCase):
    def setUp(self):
        import jobs
        import overload
        import safefs
        self.pctl, self.canary = dm.pctl, dm.canary
        saved = [(m, dict(vars(m))) for m in (dm.pctl, dm.canary, dm.services, dm.forwarding, jobs, overload)]
        sleep = dm.pctl.time.sleep
        self.addCleanup(self._put_back, saved, sleep)
        for trees in (safefs.UNTRUSTED, safefs.SHARED, safefs.READABLE, safefs.EXCLUDED):
            self.addCleanup(self._trees_back, trees, set(trees))
            trees.clear()                   # what other tests registered: every write looks at each of them
        w = self.w = dm.World()
        self.addCleanup(shutil.rmtree, w.tmp, True)
        self.addCleanup(w.socket_down)
        self.ctx, p = w.ctx, self.pctl
        self.commands: list[list[str]] = []
        self.faults: list = []                # (match(cmd), answer(cmd) -> CompletedProcess | None)
        self.seen: list[tuple] = []           # (effect, what a browser gets just before it)
        self.events: list[tuple] = []
        self.sleeps: list[float] = []
        self.git: dict[tuple[str, str], str] = {}
        self.ctx.event = lambda kind, **kv: self.events.append((kind, kv))
        p.time.sleep = self.sleeps.append
        w.quality = {r: "good" for r in (V1, V2, V3, V4)}
        w.socket_up()
        docker, effect = p.run, w.effect

        def watched(what):
            self.seen.append((what, w.served()))
            return effect(what)

        def run(cmd, check=True, **kw):
            self.commands.append(list(cmd))
            for match, answer in self.faults:
                r = answer(cmd) if match(cmd) else None
                if r is not None:
                    if check and r.returncode:
                        raise p.PctlError(f"{' '.join(cmd[:4])} failed: {r.stderr}")
                    return r
            return docker(cmd, check=check, **kw)
        w.effect, p.run = watched, run
        p.edge_up(self.ctx)

    @staticmethod
    def _trees_back(trees: set, was: set) -> None:
        trees.clear()
        trees.update(was)

    @staticmethod
    def _put_back(saved, sleep):
        for module, names in saved:
            for n in set(vars(module)) - set(names):
                delattr(module, n)
            for n, v in names.items():
                if vars(module).get(n) is not v:
                    setattr(module, n, v)
        dm.pctl.time.sleep = sleep

    # ------------------------------------------------------------------------------------------ doing things
    def release(self, rid: str, strategy: str = "rolling", meta: dict | None = None, **env_config) -> dict:
        """The spec of a release, as build_spec would give it; kept, so that a later deploy of `rid` uses it."""
        s = self.w.spec(rid, strategy)
        s["env_config"].update(env_config)
        s["meta"].update(meta or {})
        return s

    def spec_of(self, rid: str) -> dict:
        s = self.w.specs.get(f"{APP}-{ENV}-{rid[:12]}") or self.release(rid)
        return json.loads(json.dumps(s))

    def deploy(self, rid: str, **kw) -> str:
        return self.pctl.deploy(self.ctx, self.spec_of(rid), source="git:test", **kw)

    def rollback(self, **kw) -> str:
        return self.pctl.rollback(self.ctx, APP, ENV, **kw)

    def reconcile(self, wants: str | None = None, **kw) -> dict:
        """The real reconcile, with Git asking for release `wants` (what it asked for last time, when None)."""
        p = self.pctl
        if wants:
            self.git[(APP, ENV)] = wants
        apps = self.ctx.repo / "apps" / APP
        apps.mkdir(parents=True, exist_ok=True)
        (self.ctx.repo / ".git").mkdir(exist_ok=True)
        (apps / "compose.yaml").write_text(f"# release {self.git[(APP, ENV)]}\n")
        (apps / "paas.toml").write_text(f'name = "{APP}"\nroute_service = "web"\nport = 8080\nhealth_path = "/"\n'
                                        f'[env.{ENV}]\nhosts = ["{HOST}"]\n')
        p.build_spec = lambda ctx, app, env, **k: self.spec_of(self.git[(app, env)])
        p.sync_repo = lambda ctx: COMMIT
        return p.reconcile(self.ctx, **kw)

    def watch(self, passes: int = 1) -> list[str]:
        out: list[str] = []
        for _ in range(passes):
            out += self.pctl.watchdog(self.ctx)["actions"]
        return out

    def crash_loop(self, rid: str) -> None:
        """The release answers between two crashes; Docker restarts it each time: only its restart count shows it."""
        self.watch()                                         # the watchdog has seen the count it had
        self.container(rid)["RestartCount"] += 5

    def cut_off(self, before: int, rid: str) -> str | None:
        """Deploy `rid` and die just before its effect number `before`: which effect that was, None when it ended."""
        self.w.effects, self.w.crash_at = 0, before
        try:
            self.deploy(rid)
        except dm.Crash as c:
            return str(c)
        finally:
            self.w.crash_at = None
        return None

    def on(self, *words: str, code: int = 1, out: str = "", err: str = "injected") -> None:
        """Every command that has these words answers this instead."""
        self.faults.append((lambda cmd: all(w in cmd for w in words),
                            lambda cmd: subprocess.CompletedProcess(cmd, code, out, err)))

    def forget(self) -> None:
        for log in (self.commands, self.seen, self.events, self.sleeps):
            log.clear()

    # ------------------------------------------------------------------------------------------ what is true
    @property
    def edir(self) -> Path:
        return self.ctx.env_dir(APP, ENV)

    def active(self) -> str | None:
        return (self.ctx.active(APP, ENV) or {}).get("release")

    def history(self, result: str = "active") -> list[str]:
        return [r["release"] for r in self.ctx.history(APP, ENV) if r.get("result") == result]

    def container(self, rid: str) -> dict:
        return next(c for c in self.w.containers.values() if c["Config"]["Labels"].get("paas.release") == rid)

    def left_over(self, rid: str) -> list[str]:
        """Releases other than `rid` that still have containers."""
        return sorted({c["Config"]["Labels"]["paas.release"] for c in self.w.containers.values()} - {rid})

    def said(self, kind: str) -> list[dict]:
        return [kv for k, kv in self.events if k == kind]

    def assertServes(self, rid: str) -> None:
        self.assertEqual(self.w.served(), (200, rid, rid))
        self.assertEqual(self.active(), rid)

    def assertSettled(self, rid: str) -> None:
        """The state every finished, failed or recovered deploy has to end in."""
        self.assertServes(rid)
        self.assertFalse((self.edir / self.pctl.JOURNAL).exists(), "a deploy journal is left")
        self.assertEqual(self.left_over(rid), [], "containers of another release are left")
        self.assertEqual(self.history()[-1:], [rid], "the release that serves is not the history's last active one")

    def assertNoGap(self, since: int = 0) -> None:
        self.assertEqual([(e, s) for e, s in self.seen[since:] if s[0] != 200], [], "requests failed meanwhile")


@contextlib.contextmanager
def full_disk(sim: Sim, after: int):
    """Every durable write fails from the `after`th on, until the yielded dict's "full" is False."""
    st, inner = {"full": True, "n": 0, "hit": None}, sim.w.effect

    def effect(what):
        if st["full"] and what.startswith(("write", "append")):
            st["n"] += 1
            if st["n"] >= after:
                st["hit"] = st["hit"] or what
                raise OSError(28, "No space left on device")
        return inner(what)
    sim.w.effect = effect
    try:
        yield st
    finally:
        sim.w.effect = inner
