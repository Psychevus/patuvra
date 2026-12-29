"""An interrupted deploy is finished only on the deploy's own evidence, and its route follows active.json whatever the
proxy's state (Review #10 R10-6, found by tools/model/deploy_model.py).

Up to 0.22.0 recover() committed a switch cut off part way when the new release's containers were healthy to Docker: a
release with no health check of its own is healthy whatever it answers, so one that answered 500 (the deploy's check
through the edge would have failed it) became active. And recover() applied the routes only when the proxy was running:
a recovery while it was down left the route on a release it had just torn down, and nothing put it back."""
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import relfix  # noqa: E402
import pctl  # noqa: E402

APP, ENV, HOST = "shop", "production", "shop.x.test"
O, N = "a" * 64, "b" * 64


def spec(rid: str) -> dict:
    return {"app": APP, "env": ENV, "release": rid, "project": f"{APP}-{ENV}-{rid[:12]}",
            "compose": {"services": {"web": {"image": "registry.x.test/shop@sha256:" + rid}}},
            "env_config": {"hosts": [HOST], "strategy": "rolling", "wait_timeout": 60, "drain_seconds": 0},
            "meta": {"route_service": "web", "port": 8080, "health_path": "/up"}}


class Base(unittest.TestCase):
    def setUp(self):
        relfix.trust(self, pctl)
        self.tmp = Path(tempfile.mkdtemp(prefix="paas-recover-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        conf = self.tmp / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{self.tmp}/state"\nrun_dir = "{self.tmp}/run"\n'
                        f'repo_dir = "{self.tmp}/repo"\ndomain = "x.test"\nexec_dir = "{self.tmp}/exec"\n')
        self.ctx = pctl.Ctx(conf)
        self.ctx.event = lambda *a, **k: None
        self.edir = self.ctx.env_dir(APP, ENV)
        for rid in (O, N):
            rdir = self.ctx.release_dir(APP, ENV, rid)
            rdir.mkdir(parents=True)
            (rdir / "spec.json").write_text(json.dumps(spec(rid)))
        (self.edir / "active.json").write_text(json.dumps({"release": O, "project": spec(O)["project"],
                                                           "since": "2026-12-15T00:00:00Z"}))
        (self.edir / pctl.JOURNAL).write_text(json.dumps({"release": N, "project": spec(N)["project"],
                                                          "previous": O, "phase": "switching"}))
        self.calls: list[tuple] = []
        self.proxy_up, self.answer = True, (200, N)

        def apply_routes(ctx, routes):
            self.calls.append(("routes", {k: r["release"] for k, r in routes.items()}))

        def probe(ctx, host, path, timeout=5, gate=None, cookie=None):
            self.calls.append(("probe", host, path))
            return self.answer
        for name, fake in {
            "apply_routes": apply_routes, "probe": probe,
            "teardown": lambda ctx, app, env, rid, project=None: self.calls.append(("teardown", rid)),
            "stop_release": lambda ctx, app, env, rid: self.calls.append(("stop", rid)),
            "release_healthy": lambda app, env, rid, expected: True,
            "container_running": lambda name: self.proxy_up,
            "record": lambda *a, **k: None,
            "run": lambda cmd, check=True, **k: subprocess.CompletedProcess(cmd, 1, "", "Error: No such object"),
            "log": lambda *a, **k: None,
        }.items():
            p = mock.patch.object(pctl, name, fake)
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch.object(pctl.time, "sleep", lambda s: None)
        p.start()
        self.addCleanup(p.stop)

    def active(self) -> str:
        return json.loads((self.edir / "active.json").read_text())["release"]

    def routes(self) -> list[dict]:
        return [c[1] for c in self.calls if c[0] == "routes"]


class AnInterruptedSwitch(Base):
    def test_is_committed_when_the_edge_answers_200_from_the_new_release(self):
        pctl.recover(self.ctx)
        self.assertEqual(self.active(), N)
        self.assertIn(("probe", HOST, "/up"), self.calls)
        self.assertIn(("stop", O), self.calls)
        self.assertNotIn(("teardown", N), self.calls)
        self.assertEqual(self.routes()[-1], {f"{APP}/{ENV}": N})
        self.assertFalse((self.edir / pctl.JOURNAL).exists())

    def test_whose_release_answers_500_is_undone_though_docker_calls_it_healthy(self):
        self.answer = (500, N)
        pctl.recover(self.ctx)
        self.assertEqual(self.active(), O, "a release that fails the deploy's own check became active")
        self.assertIn(("teardown", N), self.calls)
        self.assertNotIn(("stop", O), self.calls)
        self.assertEqual(self.routes()[-1], {f"{APP}/{ENV}": O})

    def test_answered_by_another_release_is_no_evidence(self):
        self.answer = (200, O)
        pctl.recover(self.ctx)
        self.assertEqual(self.active(), O)
        self.assertIn(("teardown", N), self.calls)

    def test_with_the_proxy_down_is_undone_and_the_route_is_written_for_when_it_starts(self):
        self.proxy_up = False
        pctl.recover(self.ctx)
        self.assertEqual(self.active(), O, "committed with no answer from the edge")
        self.assertIn(("teardown", N), self.calls)
        self.assertTrue(self.routes(), "no route written while the proxy was down: it starts on the torn-down release")
        self.assertEqual(self.routes()[-1], {f"{APP}/{ENV}": O})

    def test_goes_back_to_the_active_release_before_the_new_one_is_torn_down(self):
        self.answer = (502, "")
        pctl.recover(self.ctx)
        back = next(i for i, c in enumerate(self.calls) if c == ("routes", {f"{APP}/{ENV}": O}))
        self.assertLess(back, self.calls.index(("teardown", N)))

    def test_a_route_the_proxy_refuses_is_no_evidence_either(self):
        def refuse(ctx, routes):
            self.calls.append(("routes", {k: r["release"] for k, r in routes.items()}))
            if any(r["release"] == N for r in routes.values()):
                raise pctl.PctlError("proxy rejected config (400)")
        with mock.patch.object(pctl, "apply_routes", refuse):
            pctl.recover(self.ctx)
        self.assertEqual(self.active(), O)
        self.assertIn(("teardown", N), self.calls)
        self.assertFalse((self.edir / pctl.JOURNAL).exists(), "the journal stays and the next pass tries again")


class AStartingDeploy(Base):
    def test_is_torn_down_and_the_routes_are_written_with_the_proxy_down(self):
        (self.edir / pctl.JOURNAL).write_text(json.dumps({"release": N, "project": spec(N)["project"],
                                                          "previous": O, "phase": "starting"}))
        self.proxy_up = False
        pctl.recover(self.ctx)
        self.assertEqual(self.active(), O)
        self.assertIn(("teardown", N), self.calls)
        self.assertEqual(self.routes()[-1], {f"{APP}/{ENV}": O})
        self.assertNotIn(("probe", HOST, "/up"), self.calls)


class TheWatchdogsRoutes(Base):
    def setUp(self):
        super().setUp()
        (self.edir / pctl.JOURNAL).unlink()
        self.live = self.ctx.state / "caddy" / "live"
        self.live.mkdir(parents=True)
        p = mock.patch.object(pctl, "live_routing", lambda ctx: True)
        p.start()
        self.addCleanup(p.stop)

    def put(self, rel: str, up: str | None = "10.9.0.4:8080"):
        name = pctl.live_name(f"{APP}/{ENV}")
        (self.live / f"{name}.rel").write_text(rel)
        if up is not None:
            (self.live / f"{name}.up").write_text(up)

    def test_a_route_left_on_a_torn_down_release_goes_back_to_active_json(self):
        self.put(N)
        changed = pctl.converge_routes(self.ctx)
        self.assertEqual(self.routes(), [{f"{APP}/{ENV}": O}])
        self.assertEqual(len(changed), 1)
        self.assertIn(O[:12], changed[0])

    def test_a_route_with_no_upstream_file_is_written_again(self):
        self.put(O, up=None)
        pctl.converge_routes(self.ctx)
        self.assertEqual(self.routes(), [{f"{APP}/{ENV}": O}])

    def test_a_route_of_an_environment_that_is_gone_is_removed(self):
        self.put(O)
        (self.live / "old.production.rel").write_text(N)
        (self.live / "old.production.up").write_text("10.9.0.9:8080")
        pctl.converge_routes(self.ctx)
        self.assertEqual(self.routes(), [{f"{APP}/{ENV}": O}])

    def test_routes_that_agree_are_left_alone(self):
        self.put(O)
        self.assertEqual(pctl.converge_routes(self.ctx), [])
        self.assertEqual(self.routes(), [])

    def test_a_proxy_without_live_files_is_left_to_its_configuration(self):
        with mock.patch.object(pctl, "live_routing", lambda ctx: False):
            self.put(N)
            self.assertEqual(pctl.converge_routes(self.ctx), [])
        self.assertEqual(self.routes(), [])

    # R11-46: an upgrade replaces render_caddy, and up to 0.23.0 nothing applied what the new one renders until a
    # deploy changed a route (0.23.0's access log mode 0640 stayed unapplied on the live server). Each fails on 0.23.0.
    def on_disk(self, live: bool = True, older: bool = False):
        routes = pctl.routes_from_state(self.ctx)
        conf = json.loads(pctl.canonical(pctl.render_caddy(self.ctx, routes, live=live)))
        if older:                       # what 0.22.0 rendered: the access log without its mode
            del conf["logging"]["logs"]["access"]["writer"]["mode"]
        path = self.ctx.state / "caddy" / "caddy.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(pctl.canonical(conf))

    def test_a_configuration_this_version_renders_otherwise_is_applied_again(self):
        self.put(O)
        self.on_disk(older=True)
        changed = pctl.converge_routes(self.ctx)
        self.assertEqual(self.routes(), [{f"{APP}/{ENV}": O}])
        self.assertEqual(len(changed), 1)
        self.assertIn("proxy configuration", changed[0])

    def test_a_configuration_as_this_version_renders_it_is_left_alone(self):
        self.put(O)
        self.on_disk()
        self.assertEqual(pctl.converge_routes(self.ctx), [])
        self.assertEqual(self.routes(), [])

    def test_a_proxy_without_live_files_gets_this_versions_configuration_too(self):
        with mock.patch.object(pctl, "live_routing", lambda ctx: False):
            self.on_disk(live=False, older=True)
            self.assertEqual(len(pctl.converge_routes(self.ctx)), 1)
        self.assertEqual(self.routes(), [{f"{APP}/{ENV}": O}])


class Model(unittest.TestCase):
    """The whole protocol on the real code (tools/model/deploy_model.py); the nested run is in
    release/evidence/review10/deploy_model-fixed.txt."""

    def test_invariants_hold_without_nested_cut_offs(self):
        r = subprocess.run([sys.executable, str(ROOT / "tools" / "model" / "deploy_model.py"), "--no-nested"],
                           capture_output=True, text=True, timeout=900)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("I1, I2, I3 and I4 hold in every explored run", r.stdout)


if __name__ == "__main__":
    unittest.main()
