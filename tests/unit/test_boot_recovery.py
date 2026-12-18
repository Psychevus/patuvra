"""A host start whose edge proxy does not start still brings the apps back, and the watchdog can start a release whose
secret files went with the host's memory (Review #10 R10-7, low, found by tools/model/deploy_model.py).

After a power loss the secret files on tmpfs are gone, and Docker cannot start a container that bind-mounts one again
(measured on Docker 29.9.3: "bind source path does not exist"). docker.service's `pctl secrets-restore` writes them
again before dockerd starts the containers, but its failure is ignored (it must never keep Docker down); then only
`pctl boot` brought such an app back. Up to 0.22.0 boot started the edge first and stopped at its first error, before
any app, and paas-boot.service ran once; the watchdog's `docker restart` failed every minute. Two failures together
(the restore, then the edge at boot) left the app down until someone ran `pctl boot`."""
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
import canary  # noqa: E402
import services  # noqa: E402

APP, ENV, O = "shop", "production", "a" * 64
PROJECT = f"{APP}-{ENV}-{O[:12]}"


def spec() -> dict:
    return {"app": APP, "env": ENV, "release": O, "project": PROJECT,
            "compose": {"services": {"web": {"image": "registry.x.test/shop@sha256:" + O}}},
            "env_config": {"hosts": ["shop.x.test"], "strategy": "rolling", "wait_timeout": 60},
            "meta": {"route_service": "web", "port": 8080, "health_path": "/"}, "violations": [], "_secrets_ct": None}


class Base(unittest.TestCase):
    def setUp(self):
        relfix.trust(self, pctl)
        self.tmp = Path(tempfile.mkdtemp(prefix="paas-boot-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        conf = self.tmp / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{self.tmp}/state"\nrun_dir = "{self.tmp}/run"\n'
                        f'repo_dir = "{self.tmp}/repo"\ndomain = "x.test"\nexec_dir = "{self.tmp}/exec"\n')
        self.ctx = pctl.Ctx(conf)
        self.events: list[tuple] = []
        self.ctx.event = lambda kind, **kw: self.events.append((kind, kw))
        edir = self.ctx.env_dir(APP, ENV)
        rdir = self.ctx.release_dir(APP, ENV, O)
        rdir.mkdir(parents=True)
        (rdir / "spec.json").write_text(json.dumps(spec()))
        (edir / "active.json").write_text(json.dumps({"release": O, "project": PROJECT, "since": "2026-12-15T00:00:00Z"}))
        self.cmds: list[list[str]] = []
        self.secret = self.ctx.run / "secrets" / PROJECT / "API_KEY"

        def run(cmd, check=True, **kw):
            self.cmds.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, "", "")

        def materialize(ctx, s):
            self.secret.parent.mkdir(parents=True, exist_ok=True)
            self.secret.write_text("s3cret\n")
            return ["API_KEY"]
        self.patch(pctl, run=run, materialize_secrets=materialize, render_override=lambda ctx, s: {},
                   stage_release=lambda ctx, s, o=None: self.tmp / "exec" / PROJECT,
                   compose_cmd=lambda project, rdir, *a, **k: ["docker", "compose", "-p", project, *a],
                   load_release=lambda ctx, app, env, rid: spec(), fenced_now=lambda ctx, renew=None: None,
                   fence_registry=lambda ctx: None, recover=lambda ctx: [], gc=lambda ctx: [],
                   boot_convergence=lambda ctx, wait=90: {"apps": 1}, log=lambda *a, **k: None)
        self.patch(services, all_services=lambda ctx: [])

    def patch(self, obj, **fakes):
        for name, fake in fakes.items():
            p = mock.patch.object(obj, name, fake)
            p.start()
            self.addCleanup(p.stop)

    def compose_ups(self) -> list[list[str]]:
        return [c for c in self.cmds if c[:2] == ["docker", "compose"] and "up" in c and PROJECT in c]


class ABootWhoseEdgeFails(Base):
    def setUp(self):
        super().setUp()
        self.routes: list[dict] = []

        def edge_up(ctx):
            raise pctl.PctlError("docker compose up failed (exit 1): paas-edge-caddy-1 is unhealthy")
        self.patch(pctl, edge_up=edge_up, apply_routes=lambda ctx, routes: self.routes.append(routes))

    def test_starts_the_apps_anyway_and_fails_so_that_systemd_runs_it_again(self):
        with self.assertRaises(pctl.PctlError) as cm:
            pctl.boot(self.ctx)
        self.assertEqual(len(self.compose_ups()), 1, "no app was started: everything waited for the edge")
        self.assertTrue(self.secret.exists())
        self.assertIn("edge proxy did not start", str(cm.exception))
        self.assertTrue(self.routes, "the routes were not written for when the proxy starts")
        self.assertIn("boot.edge_failed", [k for k, _ in self.events])

    def test_a_route_write_the_dead_proxy_refuses_does_not_hide_the_edge_failure(self):
        def refuse(ctx, routes):
            raise ConnectionRefusedError(111, "Connection refused")
        self.patch(pctl, apply_routes=refuse)
        with self.assertRaises(pctl.PctlError) as cm:
            pctl.boot(self.ctx)
        self.assertIn("edge proxy did not start", str(cm.exception))
        self.assertEqual(len(self.compose_ups()), 1)

    def test_paas_boot_runs_again_a_bounded_number_of_times(self):
        unit = (ROOT / "host" / "systemd" / "paas-boot.service").read_text()
        service = unit.split("[Service]", 1)[1]
        self.assertIn("Restart=on-failure", service)
        self.assertIn("RestartSec=60", service)
        self.assertRegex(unit.split("[Service]", 1)[0], r"StartLimitBurst=\d+")


class ABootWhoseEdgeStarts(Base):
    def test_returns_its_convergence(self):
        self.patch(pctl, edge_up=lambda ctx: None, apply_routes=lambda ctx, routes: None)
        res = pctl.boot(self.ctx)
        self.assertEqual(res["started"], [f"{APP}/{ENV}"])
        self.assertEqual(res["convergence"], {"apps": 1})
        self.assertNotIn("boot.edge_failed", [k for k, _ in self.events])


class TheWatchdog(Base):
    def setUp(self):
        super().setUp()
        self.patch(pctl, container_running=lambda name: True, refresh_live=lambda ctx: [],
                   **({"converge_routes": lambda ctx: []} if hasattr(pctl, "converge_routes") else {}))
        self.patch(canary, tick=lambda p, ctx: [])
        self.container = {"Id": "c" * 64, "Name": f"/{PROJECT}-web-1", "RestartCount": 0,
                          "Config": {"Labels": {"paas.app": APP, "paas.env": ENV, "paas.release": O}},
                          "HostConfig": {"Mounts": [{"Type": "bind", "Source": str(self.secret),
                                                     "Target": "/run/secrets/API_KEY"}]},
                          "State": {"Running": False, "Status": "exited"}}
        self.patch(pctl, containers=lambda filters, all_=True, jobs=False: [json.loads(json.dumps(self.container))])

    def test_starts_a_release_whose_secret_files_went_with_the_hosts_memory(self):
        pctl.watchdog(self.ctx)
        self.assertEqual(len(self.compose_ups()), 1, "restarted with docker restart, which cannot work")
        self.assertTrue(self.secret.exists())
        self.assertFalse([c for c in self.cmds if c[:2] == ["docker", "restart"]])
        revived = [kw for k, kw in self.events if k == "watchdog.revived"]
        self.assertEqual(revived[0].get("tmpfs_lost"), 1)

    def test_restarts_a_stopped_container_whose_files_are_there(self):
        self.secret.parent.mkdir(parents=True)
        self.secret.write_text("s3cret\n")
        pctl.watchdog(self.ctx)
        self.assertEqual(self.compose_ups(), [])
        self.assertTrue([c for c in self.cmds if c[:2] == ["docker", "restart"]])


class TmpfsLost(Base):
    def mounts(self, *sources):
        return {"HostConfig": {"Mounts": [{"Type": "bind", "Source": s} for s in sources]}}

    def test_a_missing_file_below_the_run_tree(self):
        self.assertTrue(pctl.tmpfs_lost(self.ctx, self.mounts(str(self.secret))))

    def test_a_file_that_is_there(self):
        self.secret.parent.mkdir(parents=True)
        self.secret.write_text("x")
        self.assertFalse(pctl.tmpfs_lost(self.ctx, self.mounts(str(self.secret))))

    def test_a_missing_path_elsewhere_is_not_the_run_trees(self):
        self.assertFalse(pctl.tmpfs_lost(self.ctx, self.mounts("/srv/data/missing", str(self.ctx.run) + "-exec/x")))

    def test_volumes_and_no_mounts(self):
        self.assertFalse(pctl.tmpfs_lost(self.ctx, {"HostConfig": {"Mounts": [{"Type": "volume", "Source": ""}]}}))
        self.assertFalse(pctl.tmpfs_lost(self.ctx, {}))


if __name__ == "__main__":
    unittest.main()
