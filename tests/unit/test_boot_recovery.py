"""A host start whose edge proxy does not start still brings the apps back, and the watchdog can start a release whose
secret files went with the host's memory (Review #10 R10-7, low, found by tools/model/deploy_model.py).

After a power loss the secret files on tmpfs are gone, and Docker cannot start a container that bind-mounts one again
(measured on Docker 29.9.3: "bind source path does not exist"). docker.service's `pctl secrets-restore` writes them
again before dockerd starts the containers, but its failure is ignored (it must never keep Docker down); then only
`pctl boot` brought such an app back. Up to 0.22.0 boot started the edge first and stopped at its first error, before
any app, and paas-boot.service ran once; the watchdog's `docker restart` failed every minute. Two failures together
(the restore, then the edge at boot) left the app down until someone ran `pctl boot`."""
import json
import os
import re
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
import bringback  # noqa: E402
import canary  # noqa: E402
import dockerdown  # noqa: E402
import envstate  # noqa: E402
import fetching  # noqa: E402
import fwrules  # noqa: E402
import hostboot  # noqa: E402
import intel  # noqa: E402
import notify  # noqa: E402
import overload  # noqa: E402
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
        self.real_convergence = pctl.boot_convergence
        self.patch(pctl, run=run, materialize_secrets=materialize, render_override=lambda ctx, s: {},
                   stage_release=lambda ctx, s, o=None: self.tmp / "exec" / PROJECT,
                   compose_cmd=lambda project, rdir, *a, **k: ["docker", "compose", "-p", project, *a],
                   load_release=lambda ctx, app, env, rid: spec(), fenced_now=lambda ctx, renew=None: None,
                   fence_registry=lambda ctx: None, recover=lambda ctx: [], gc=lambda ctx: [],
                   boot_convergence=lambda ctx, wait=90, down=(): {"apps": 1}, log=lambda *a, **k: None)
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

        def edge_up(ctx, server):
            raise pctl.PctlError("docker compose up failed (exit 1): paas-edge-caddy-1 is unhealthy")
        self.nets: list[tuple] = []
        self.patch(pctl, edge_up=edge_up, apply_routes=lambda ctx, routes: self.routes.append(routes),
                   ensure_network=lambda ctx, name, labels, internal=False, link=None: self.nets.append((name, len(self.compose_ups()))))

    def test_starts_the_apps_anyway_and_fails_so_that_systemd_runs_it_again(self):
        with self.assertRaises(pctl.PctlError) as cm:
            pctl.boot(self.ctx)
        self.assertEqual(len(self.compose_ups()), 1, "no app was started: everything waited for the edge")
        self.assertTrue(self.secret.exists())
        self.assertIn("edge proxy did not start", str(cm.exception))
        self.assertTrue(self.routes, "the routes were not written for when the proxy starts")
        self.assertIn("boot.edge_failed", [k for k, _ in self.events])

    def test_the_networks_the_edge_would_have_made_are_there_before_the_apps_start(self):
        """A machine the platform was just restored on has none of them: compose refuses an external network that is missing."""
        with self.assertRaises(pctl.PctlError):
            pctl.boot(self.ctx)
        self.assertEqual(self.nets, [(pctl.net_name(APP, ENV), 0)])

    def test_the_fences_are_loaded_before_anything_starts(self):
        """The one between the apps of a data service among them, also when it is the same as the last one: a new kernel has none (R14-256)."""
        import svcfence
        did = []
        self.patch(pctl, fence_registry=lambda ctx: did.append("registry"))
        self.patch(svcfence, keep=lambda p, ctx, again: did.append(("services", again, len(self.compose_ups()))))
        with self.assertRaises(pctl.PctlError):
            pctl.boot(self.ctx)
        self.assertEqual(did, ["registry", ("services", True, 0)])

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
        limit = dict(re.findall(r"^StartLimit(\w+)=(\w+)$", unit.split("[Service]", 1)[0], re.M))
        self.assertEqual(limit["IntervalSec"], "2h")
        # it requires docker.service, so a restart of Docker is a start of it: those that the platform itself may do, and as many of the owner's
        own = 2 * 3600 // fwrules.WINDOW * fwrules.TRIES + 2 * 3600 // dockerdown.AGAIN
        self.assertIn("Requires=docker.service", unit)
        self.assertGreaterEqual(int(limit["Burst"]), 2 * own, "systemd refused the sixth start within two hours, and called the unit failed (R14-311)")


class AStartWithoutTime(Base):
    """After a restart of the provider's machine all of its servers start at once. Each app answered, and the owner got "Deploy failed" for each (R14-342)."""

    def setUp(self):
        super().setUp()
        self.short, self.passes, self.state, self.asked = "processor time", 1, {"Running": True, "Health": {"Status": "unhealthy"}}, []
        self.patch(pctl, run=self.docker, edge_up=lambda *_: None, apply_routes=lambda ctx, routes: None, containers=lambda labels, **k: self.boxes(labels),
                   inspect=lambda ids: self.asked.append(ids) or self.boxes(ids))
        self.patch(fetching, brought=lambda *a: False)
        self.patch(overload, times=lambda save: {"of": self.short, "waits": 40, "write": 0.0})

    def boxes(self, what):
        if what[0] in ("paas.managed=true", "paas.platform=true") or not self.state:
            return []
        return [{"Id": "c1", "Name": "/" + what[0], "State": self.state,
                 "Config": {"Healthcheck": {"Test": ["CMD", "ask"]}, "Labels": {"paas.app": APP, "paas.env": ENV} if "=" in what[0] else {}}}]

    def docker(self, cmd, check=True, **kw):
        self.cmds.append(list(cmd))
        rc = self.passes if cmd[:2] == ["docker", "exec"] else int("up" in cmd)
        return subprocess.CompletedProcess(cmd, rc, "", f"container {PROJECT}-web-1 is unhealthy" if rc else "")

    def boot(self, anew=True):
        self.events.clear()
        if anew:
            (self.ctx.state / hostboot.TOLD).unlink(missing_ok=True)
        res = pctl.boot(self.ctx)
        return res.get("late"), len(res["failed"]), [k for k, _ in self.events if k != "boot.completed"], ((pctl.read_json(self.ctx.state / "watchdog.json") or {}).get("_down") or {}).keys()

    def test_what_runs_has_come_up(self):
        self.assertEqual(self.boot(), ([f"{APP}/{ENV}"], 0, ["host.overloaded"], set()))
        self.assertEqual({k: v for k, v in self.events[-1][1].items() if k in ("started", "failed", "late")}, {"started": 0, "failed": 0, "late": 1})
        self.assertEqual(self.boot()[2], [], "told once in an hour")

    def test_a_server_that_has_its_time_asks_once_more(self):
        self.short, self.passes = "", 0
        self.assertEqual(self.boot(), ([f"{APP}/{ENV}"], 0, [], set()))

    def test_one_that_did_not_come_up_is_told_as_that(self):
        well = {"Running": True, "Health": {"Status": "healthy"}}           # it runs as Docker started it, and what Compose could not do is not its check
        for short, state in (("", self.state), ("processor time", {**self.state, "Running": False}), ("processor time", None), ("processor time", well)):
            with self.subTest(short=short, state=state):
                self.short, self.state = short, state
                self.assertEqual(self.boot(), (None, 1, ["boot.app_failed"], {f"{APP}/{ENV}"}))
                self.assertEqual(self.events[0], ("boot.app_failed", {"app": APP, "env": ENV, "release": O, "error": f"container {PROJECT}-web-1 is unhealthy"}))

    def test_it_is_told_once_an_hour_however_often_the_start_is_tried(self):
        """Where the proxy does not start, systemd begins anew every minute: twenty urgent messages for each app and each database."""
        self.short, now = "", pctl.now()
        for later, there, said in ((0, None, True), (3500, None, False), (3700, None, True), (3760, "another", True), (3820, None, True), (3880, '["damaged"]', True), (3940, '{"boot": null, "told": 7}', True)):
            with self.subTest(later=later, there=there), mock.patch.object(pctl, "now", lambda: now + later), mock.patch.object(hostboot.clock, "boot", lambda: {"boot": there or "this"}):
                if there and there[0] in "[{":
                    (self.ctx.state / hostboot.TOLD).write_text(there)
                self.assertEqual(self.boot(anew=False)[2], ["boot.app_failed"] if said else [])
        self.events.clear()
        for data in ({"service": "db"}, {"service": "kv"}, {"service": "db"}, {"app": APP, "env": "staging"}, {"app": "other", "env": "staging"}):
            hostboot._tell(pctl, self.ctx, "x.failed", **data)
        self.assertEqual([d for _, d in self.events], [{"service": "db"}, {"service": "kv"}, {"app": APP, "env": "staging"}, {"app": "other", "env": "staging"}])

    def test_a_release_that_is_refused_has_not_come_up_though_docker_started_it(self):
        self.patch(pctl, load_release=lambda ctx, app, env, rid: {**spec(), "violations": ["privileged container"]})
        self.assertEqual(self.boot(), (None, 1, ["boot.app_failed"], {f"{APP}/{ENV}"}))

    def test_a_database(self):
        db = {"name": "db", "kind": "postgres", "container": "paas-svc-db"}
        self.patch(services, all_services=lambda ctx: [db], start=mock.Mock(side_effect=services.ServiceError("db: not healthy after 90 s")),
                   docker_away=lambda p, ctx: None)
        self.patch(pctl, all_active=lambda ctx: [])
        self.assertEqual(self.boot()[2], ["host.overloaded"])
        self.assertEqual((self.asked, self.events[0][1]["apps"]), ([["paas-svc-db"]], ["paas-svc-db"]))
        self.short = ""
        self.assertEqual(self.boot()[2], ["service.failed"])
        self.assertEqual(self.events[0][1], {"service": "db", "stage": "boot", "error": "db: not healthy after 90 s"})
        self.assertEqual(notify.message({"event": "service.failed", **self.events[0][1]})[::2], ("A data service did not start with this server", "urgent"))
        self.short, self.state = "processor time", {"Running": True, "Health": {"Status": "healthy"}}
        self.assertEqual(self.boot()[2], ["service.failed"], "of a restore that was cut off, for one")
        self.state, self.asked[:] = {"Running": True, "Health": {"Status": "unhealthy"}}, []
        db.update(kind="supabase", ip="172.30.9.2", subnet="172.30.9.0/24", components=["auth", "rest"])
        self.assertEqual(self.boot()[2], ["service.failed"], "of a plane that has lost a part")
        self.patch(pctl, inspect=lambda ids: [c for i in ids for c in self.boxes([i])])
        self.assertEqual(self.boot()[2], [], "one with all three of its parts, and its owner was told of the server a minute ago")
        self.patch(pctl, inspect=mock.Mock(side_effect=pctl.PctlError("Docker does not answer")))
        self.assertEqual(self.boot()[2], ["service.failed"], "and the start goes on")

    def test_the_timeline_does_not_say_that_nobody_noticed(self):
        """Of an app that was down since the server's start it said: rejected a release, the previous one kept serving, nothing reached users."""
        ts = {"ts": "2026-12-25T18:24:17Z", "app": APP, "env": ENV, "error": f"container {PROJECT}-web-1 is unhealthy"}
        for e in ({**ts, "event": "boot.app_failed", "release": O}, {**ts, "event": "deploy.failed", "stage": "boot"}):
            s = intel.stories([e])[0]
            self.assertEqual((s["title"], s["text"]), (f"{APP}/{ENV} did not start with the server", f"container {PROJECT}-web-1 is unhealthy. The watchdog tries to bring it back."))
        s = intel.stories([{"ts": ts["ts"], "event": "service.failed", "service": "db", "stage": "boot", "error": "db: not healthy after 90 s"}])[0]
        self.assertEqual((s["title"], s["text"]), ("db did not start with the server", "db: not healthy after 90 s. The watchdog tries to bring it back."))


class ABootWithoutDockersDisk(Base):
    def test_starts_nothing_and_says_it_once(self):
        """Each app and each database had a message of its own, "external volume ... not found", and the data lay unharmed on the disk (R14-308)."""
        away = {"since": "2026-12-25T09:00:00Z", "volumes": 2, "disks": ["/var/lib/docker"], "mounted": False}
        edge = mock.Mock(side_effect=[None, pctl.PctlError("its image is not here")])
        self.patch(pctl, edge_up=edge, recover=mock.Mock(side_effect=AssertionError("a deploy that was cut off is undone for it")))
        self.patch(services, docker_away=lambda p, ctx: away, all_services=lambda ctx: [{"name": "main"}], start=mock.Mock(side_effect=AssertionError("a database")))
        for proxy in ([], ["proxy: its image is not here"]):
            res = pctl.boot(self.ctx)
            self.assertRegex(res["failed"].pop(0), "names a disk for /var/lib/docker, and it is not mounted")
            self.assertEqual((res["started"], res["failed"], res["away"]), ([], proxy, away))
        self.assertEqual((self.compose_ups(), [k for k, _ in self.events]), ([], ["boot.edge_failed"]))

    def test_what_cannot_be_asked_keeps_nobody_down(self):
        self.patch(pctl, edge_up=lambda *_: None, apply_routes=lambda ctx, routes: None)
        self.patch(services, docker_away=mock.Mock(side_effect=pctl.PctlError("no answer")))
        self.assertEqual(pctl.boot(self.ctx)["started"], [f"{APP}/{ENV}"])


class ABootWhoseEdgeStarts(Base):
    def test_a_push_that_lost_its_power_does_not_stop_the_first_one_after(self):
        repo = self.tmp / "state.git"
        lock = repo / "refs" / "heads" / "main.lock"
        lock.parent.mkdir(parents=True)
        (repo / "HEAD").write_text("ref: refs/heads/main\n")
        lock.touch()
        os.utime(lock, (1, 1))
        self.ctx.p["repo_url"] = str(repo)
        self.patch(pctl, edge_up=lambda *_: None, apply_routes=lambda ctx, routes: None)
        pctl.boot(self.ctx)
        self.assertFalse(lock.exists())

    def test_an_app_whose_image_is_not_here_is_started_once_it_is(self):
        """A server put back from backups that hold no images, or after somebody's `docker system prune -a`: the restore names this command."""
        here, answers = set(), {"rc": 0}

        def run(cmd, check=True, **kw):
            self.cmds.append(list(cmd))
            rc = 0
            if cmd[:3] == ["docker", "image", "inspect"]:
                rc = 0 if cmd[3] in here else 1
            elif cmd[:2] == ["docker", "pull"]:
                rc = answers["rc"]
                here.update([cmd[-1]] if rc == 0 else [])
            elif "up" in cmd and PROJECT in cmd:
                rc = 0 if here else 1
            return subprocess.CompletedProcess(cmd, rc, "", "No such image" if rc else "")
        down = []
        self.patch(pctl, run=run, edge_up=lambda *_: None, apply_routes=lambda ctx, routes: None,
                   boot_convergence=lambda ctx, wait=90, down=(): self.downs.append(down) or {})
        self.downs = down
        answers["rc"] = 1                                                             # nobody has it: this is the app's error
        self.assertEqual((pctl.boot(self.ctx)["started"], len(self.compose_ups()), down), ([], 1, [(f"{APP}/{ENV}",)]))
        answers["rc"] = 0
        self.assertEqual((pctl.boot(self.ctx)["started"], len(self.compose_ups()), down[1:]), ([f"{APP}/{ENV}"], 3, [()]))

    def test_what_did_not_start_is_told_before_the_watchdogs_first_pass(self):
        """That comes three minutes after a start: until then the doctor did not speak of it, and `pctl explain` called it what serves."""
        gone, up = "Error response from daemon: No such image: x.test/a@sha256:1", [1]

        def run(cmd, check=True, **kw):
            bad = "up" in cmd and up[0]
            return subprocess.CompletedProcess(cmd, int(bool(bad)), "", f" Container {PROJECT}-web-1 Creating \n Container {PROJECT}-web-1  {gone}\n{gone}\n" if bad else "")
        self.patch(pctl, run=run, edge_up=lambda *_: None, apply_routes=lambda ctx, routes: None)
        self.patch(fetching, brought=lambda *a: False)
        read = lambda: json.loads((self.ctx.state / "watchdog.json").read_text())
        (self.ctx.state / "watchdog.json").write_text(json.dumps({"_mem": {"x": 1}}))
        pctl.boot(self.ctx)
        rec = read()["_down"][f"{APP}/{ENV}"]
        self.assertEqual((rec["release"], rec["kind"], rec["expected"], rec["passes"], rec["why"].count("No such image"), read()["_mem"]), (O, "failed", 1, 0, 1, {"x": 1}))
        now = [{"app": APP, "env": ENV, "release": O, "containers": []}]
        self.assertEqual([f["title"] for f in bringback.findings(pctl, self.ctx, now)], [f"{APP}/{ENV} is down and cannot be started"])
        self.assertRegex(envstate.now(pctl, self.ctx, APP, ENV)["said"], "^is down since .* and cannot be started: ")
        rec.update(since="2026-12-15T00:00:00Z", passes=4, pulled=5.0)
        (self.ctx.state / "watchdog.json").write_text(json.dumps({"_down": {f"{APP}/{ENV}": rec}}))
        self.patch(pctl, load_release=lambda ctx, app, env, rid: {**spec(), "violations": ["privileged container"]})
        pctl.boot(self.ctx)
        again = read()["_down"][f"{APP}/{ENV}"]
        self.assertEqual((again["since"], again["passes"], again["pulled"], again["kind"]), (rec["since"], 4, 5.0, "refused"), "the same outage goes on")
        bringback.at_start(pctl, self.ctx, APP, ENV, "e" * 64, None, "its files cannot be read")
        other = read()["_down"][f"{APP}/{ENV}"]
        self.assertEqual((other["passes"], other["expected"], other["pulled"], other["since"] > rec["since"]), (0, 1, None, True), "of another release it is a new one")

    def test_what_did_not_start_is_not_waited_for(self):
        """Every other command waits for the lock meanwhile: it was a minute and a half for each server with one broken app."""
        asked = []
        self.patch(pctl, boot_convergence=self.real_convergence, routes_table=lambda ctx: {
            k: {"hosts": [f"{k[:4]}.x.test"], "release": O} for k in ("good/production", "dead/production")},
            probe=lambda ctx, host, *a, **k: asked.append(host) or ((200, O) if host.startswith("good") else (502, "")))
        with mock.patch.object(hostboot.time, "sleep", lambda s: self.fail("it waited")):
            res = pctl.boot_convergence(self.ctx, down=("dead/production",))
        self.assertEqual((res["serving"], res["not_serving"], sorted(asked)), (1, ["dead/production"], ["dead.x.test", "good.x.test"]))

    def test_each_service_and_each_app_has_its_own_time(self):
        """The unit has a quarter of an hour. Ten apps that did not become healthy used it up, and those after them were not started (R14-338)."""
        self.patch(pctl, edge_up=lambda *_: None, apply_routes=lambda ctx, routes: None, all_active=lambda ctx: [(APP, ENV)] * 2)
        self.patch(services, all_services=lambda ctx: [{"name": "db"}, {"name": "old", "stopped": True}, {"name": "kv"}],
                   docker_away=lambda p, ctx: None, start=lambda p, ctx, name: self.cmds.append(["start", name]))
        with mock.patch.object(hostboot.unittime, "allow", lambda: self.cmds.append(["time"])):
            pctl.boot(self.ctx)
        self.assertEqual(["up" if "up" in c else c[-1] for c in self.cmds if c[0] in ("time", "start") or "up" in c],
                         ["time", "db", "time", "kv", "time", "up", "time", "up"])

    def test_returns_its_convergence(self):
        self.patch(pctl, edge_up=lambda *_: None, apply_routes=lambda ctx, routes: None)
        res = pctl.boot(self.ctx)
        self.assertEqual(res["started"], [f"{APP}/{ENV}"])
        self.assertEqual(res["convergence"], {"apps": 1})
        self.assertNotIn("boot.edge_failed", [k for k, _ in self.events])


class TheWatchdog(Base):
    def setUp(self):
        super().setUp()
        self.patch(pctl, container_running=lambda name: True, refresh_live=lambda ctx: [],
                   **({"converge_routes": lambda ctx: []} if hasattr(pctl, "converge_routes") else {}))
        self.patch(canary, tick=lambda *_: [])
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
