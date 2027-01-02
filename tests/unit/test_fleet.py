"""A pass over every environment asks Docker once, not twice for each, and acts on nothing it saw only then.

Measured with 24 environments on one server: a watchdog pass, every 30 seconds, started 92 processes and took 3.7
seconds of CPU. Run: python3 -m unittest tests/unit/test_fleet.py
"""
from __future__ import annotations

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

for d in ("../../pctl", "."):
    sys.path.insert(0, str(Path(__file__).resolve().parent / d))

import fleet  # noqa: E402
import pctl  # noqa: E402
from lifecycle import APP, ENV, HOST, V1, V2, Sim  # noqa: E402


def one(app: str, cid: str | None = None, running=True, health="healthy", restarts=0, restarting=False) -> dict:
    return {"Id": cid or f"id-{app}", "Name": f"/{app}-web-1", "RestartCount": restarts,
            "State": {"Running": running, "Restarting": restarting, "Status": "running" if running else "exited",
                      "Health": {"Status": health}},
            "Config": {"Labels": {"paas.managed": "true", "paas.app": app, "paas.env": "production", "paas.release": V1}}}


class OneLook(unittest.TestCase):
    def setUp(self):
        self.asked: list[tuple] = []
        self.now = {f"app{i}": [one(f"app{i}")] for i in range(20)}

    def containers(self, filters):
        self.asked.append(tuple(filters))
        if filters == ["paas.managed=true"]:
            return [c for cs in self.now.values() for c in cs]
        return list(self.now.get(filters[0].split("=")[1], []))

    def test_twenty_quiet_environments_are_one_question(self):
        f = fleet.Fleet(self.containers)
        for app in self.now:
            self.assertEqual(f.of(app, "production", V1, 1, {}), self.now[app])
        self.assertEqual(self.asked, [("paas.managed=true",)])

    def test_whatever_calls_for_an_action_is_read_again_first(self):
        """The picture is minutes old where an environment before this one was brought back to life."""
        wrong = {"gone": [], "stopped": [one("stopped", running=False)], "ill": [one("ill", health="unhealthy")],
                 "coming": [one("coming", restarting=True)], "restarted": [one("restarted", restarts=4)]}
        for app, cs in wrong.items():
            with self.subTest(app):
                self.asked, self.now = [], {"other": [one("other")], app: cs}
                f = fleet.Fleet(self.containers)
                f.of("other", "production", V1, 1, {})
                self.now[app] = [one(app, restarts=4)]          # well again, by the time its turn comes
                self.assertEqual(f.of(app, "production", V1, 1, {"id-restarted": 3}), self.now[app])
                self.assertEqual(self.asked[1:], [(f"paas.app={app}", "paas.env=production", f"paas.release={V1}")])

    def test_fewer_than_there_should_be_and_another_release_are_not_quiet(self):
        self.assertFalse(fleet.quiet([one("a")], 2, {}))
        self.assertFalse(fleet.quiet([], 0, {}))
        f = fleet.Fleet(self.containers)
        f.of("app1", "production", V2, 1, {})
        f.of("app1", "staging", V1, 1, {})
        self.assertEqual(len(self.asked), 3)


class ManyOnOneServer(Sim):
    """What the routine commands ask of Docker, systemd and Git does not grow with the number of environments. The
    assessment of 0.25.0 measured 60 ms and one process more for each in every reconcile; the watchdog had three."""

    def setUp(self):
        super().setUp()
        self.deploy(V1)
        self.watch(2)
        self.n = 1

    def grow(self, to: int) -> None:
        """More apps like the first: their files, their containers, their place at the edge."""
        state, live = self.ctx.state, self.ctx.state / "caddy" / "live"
        first = self.container(V1)
        for i in range(self.n, to):
            app = f"app{i}"
            for d in (state / "apps", self.ctx.p["exec_dir"] and Path(self.ctx.p["exec_dir"])):
                if (Path(d) / APP).is_dir():
                    shutil.copytree(Path(d) / APP, Path(d) / app)
            for f in (state / "apps" / app).rglob("*.json"):
                f.write_text(f.read_text().replace(f'"{APP}', f'"{app}').replace(HOST, f"{app}.x.test"))
            for f in live.glob(f"{APP}.{ENV}.*"):
                (live / f.name.replace(APP, app, 1)).write_text(f.read_text().replace(APP, app))
            c = json.loads(json.dumps(first).replace(APP, app))
            c["Id"] = f"{1000 + i:064x}"
            for net in c["NetworkSettings"]["Networks"].values():
                net["IPAddress"] = f"172.30.{i}.2"
            self.w.containers[c["Id"]] = c
            (live / f"{app}.{ENV}.up").write_text(f"172.30.{i}.2:8080")
        self.n = to
        self.watch(2)                                      # settled: what the copy got wrong is put right
        self.assertEqual(len(self.pctl.all_active(self.ctx)), to)

    def asked(self, what) -> list[str]:
        self.commands.clear()
        what()
        return [" ".join(c[:3]) for c in self.commands]

    def test_the_routine_commands_ask_the_same_of_docker(self):
        p, ctx = self.pctl, self.ctx
        routine = {"watchdog": lambda: self.assertEqual(p.watchdog(ctx)["actions"], []), "status": lambda: p.status(ctx),
                   "recover": lambda: p.recover(ctx), "gc": lambda: p.gc(ctx), "routes": lambda: p.refresh_live(ctx)}
        self.grow(3)
        few = {k: self.asked(f) for k, f in routine.items()}
        self.grow(20)
        for k, f in routine.items():
            with self.subTest(k):
                self.assertEqual(self.asked(f), few[k])
        self.assertEqual(sum(x == "docker inspect" or x.startswith("docker ps") for x in few["recover"]), 0)


class Routes(unittest.TestCase):
    """refresh_live asked Docker for the address of each release by itself, in the same pass."""

    def test_every_live_route_is_asked_for_at_once(self):
        with tempfile.TemporaryDirectory() as t:
            ctx = mock.Mock(state=Path(t), run=Path(t), p={"ledger_dir": t})
            live = ctx.state / "caddy" / "live"
            live.mkdir(parents=True)
            for i in range(5):
                (live / f"app{i}.production.rel").write_text(V1)
                (live / f"app{i}.production.up").write_text(f"10.0.0.{i}:8080")
            asked = []

            def addresses(_ctx, routes):
                asked.append(sorted(routes))
                return {k: {**r, "upstream": "10.0.0.9:8080" if k == "app3/production" else f"10.0.0.{k[3]}:8080"}
                        for k, r in routes.items()}
            with mock.patch.object(pctl, "live_routing", return_value=True), \
                 mock.patch.object(pctl, "stored_spec", return_value={"x": 1}), \
                 mock.patch.object(pctl, "upstream_for", return_value="web:8080"), \
                 mock.patch.object(pctl, "with_addresses", addresses):
                changed = pctl.refresh_live(ctx)
            self.assertEqual(asked, [[f"app{i}/production" for i in range(5)]])
            self.assertEqual(changed, ["app3/production: upstream 10.0.0.3:8080 -> 10.0.0.9:8080"])
            self.assertEqual((live / "app3.production.up").read_text(), "10.0.0.9:8080")

    def test_the_fence_between_the_apps_of_a_data_service_is_kept_with_them(self):
        """Also on a server whose routes are not live: it goes by the addresses that come and go."""
        import svcfence
        ctx = mock.Mock(p={"ledger_dir": "/nonexistent"}, run=Path("/nonexistent/paas"), state=Path("/nonexistent/state"))
        with mock.patch.object(pctl, "live_routing", return_value=False), mock.patch.object(svcfence, "keep") as kept:
            self.assertEqual(pctl.refresh_live(ctx), [])
        self.assertEqual([(c.args[1], c.kwargs) for c in kept.call_args_list], [(ctx, {})])


if __name__ == "__main__":
    unittest.main()
