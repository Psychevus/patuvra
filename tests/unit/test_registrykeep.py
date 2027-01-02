"""This server's own image registry is kept by the watchdog: it runs and answers, or somebody is told (R14-217).

Docker is a small server here: a registry with a state and a volume. Seen first on a lab server after an hour of random work on it:
the registry had been stopped once, came back neither by itself nor with the next start of the server, and nothing said so."""
import json
import socket
import subprocess
import sys
import tempfile
import threading
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import intel  # noqa: E402
import loopport  # noqa: E402
import notify  # noqa: E402
import pctl  # noqa: E402
import registrykeep as rk  # noqa: E402
import standalone  # noqa: E402


class Kept(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.t, self.events, self.cmds, self.seen = 1_800_000_000.0, [], [], {}
        self.name, self.label, self.volumes = "paas-registry", "true", {"paas-registry"}
        self.box, self.helps, self.refuses, self.server = "running", True, "", None
        self.nets = {"bridge": {}}
        self.ctx = types.SimpleNamespace(state=Path(t.name), p={}, policy={"allowed_registries": ["127.0.0.1:5000/"]},
                                         event=lambda kind, **kw: self.events.append((kind, kw)))
        for where, name, fake in ((pctl, "run", self.docker), (pctl, "now", lambda: self.t), (rk, "answers", lambda: self.box == "running" and bool(self.nets)),
                                  (__import__("regfence"), "apply", lambda *a, **k: None)):
            m = mock.patch.object(where, name, fake)
            m.start()
            self.addCleanup(m.stop)

    def docker(self, cmd, check=True, timeout=None, **kw):
        self.cmds.append(cmd)
        code, out, err, name = 0, "", "", cmd[-1]
        if cmd[:2] == ["docker", "inspect"]:
            if name == self.name and self.box:
                state = {"Running": self.box != "exited", "Paused": self.box == "paused"}
                out = json.dumps([{"Id": "r", "Name": "/" + name, "State": state, "Config": {"Labels": {"paas.platform": self.label}, "Env": [*standalone.REGISTRY_ENV, standalone.REGISTRY_LOG]},
                                   "NetworkSettings": {"Networks": self.nets},
                                   "Mounts": [{"Type": "volume", "Name": name, "Destination": "/var/lib/registry"}]}])
            elif name in self.volumes and "--type" not in cmd:
                out = json.dumps([{"Name": name, "Mountpoint": f"/var/lib/docker/volumes/{name}/_data"}])
            else:
                code, out, err = 1, "[]", f"Error: No such object: {name}"
        elif cmd[1] in ("start", "restart", "run"):
            self.assertLessEqual(timeout or 9999, 120, "it holds the platform's lock")
            if cmd[1] == "run":
                self.assertIsNone(self.box, "the name is taken")
                self.nets = {"bridge": {}}
            if self.refuses:
                code, err = 1, self.refuses
                if "port" in self.refuses:                 # Docker 29.1, seen on a server: it stays, and its network does not
                    self.box, self.nets = "exited", {}
            elif self.helps:
                self.box = "running"
        elif cmd[1:3] == ["rm", "-f"]:
            self.box = None
        else:
            self.fail(cmd)
        if code and check:
            raise pctl.PctlError(f"command failed ({code}): {err}")
        return subprocess.CompletedProcess(cmd, code, out, err)

    def keep(self, minutes=1):
        self.t += 60 * minutes
        self.events.clear()
        self.cmds.clear()
        return rk.keep(pctl, self.ctx, self.seen, self.server)

    def said(self):
        return [kind for kind, _ in self.events]

    def did(self):
        return [c[1] for c in self.cmds if c[1] != "inspect"]

    def test_one_that_runs_and_answers_is_left_alone(self):
        for _ in range(3):
            self.assertEqual((self.keep(), self.events, [c[:3] for c in self.cmds]), ([], [], [["docker", "inspect", "paas-registry"]]))

    def test_one_that_was_stopped_is_started_in_the_same_minute(self):
        self.box = "exited"
        self.assertEqual(self.keep(), ["registry: started paas-registry: it did not run"])
        self.assertEqual((self.did(), self.said()), (["start"], ["registry.started"]))
        self.assertEqual((self.keep(), self.said()), ([], []), "nobody was told that it was away, so nobody is told that it is back")

    def test_one_that_was_removed_is_made_again_on_its_volume(self):
        self.box = None
        self.assertEqual(self.keep(), ["registry: started paas-registry: its container was gone"])
        [run] = [c for c in self.cmds if c[1] == "run"]
        self.assertEqual(run, standalone.registry_argv("paas-registry"))
        for _ in range(5):
            self.box = None
            self.assertEqual((self.keep(), self.keep())[1], [], "made again as often as somebody removes it")
        self.box, self.refuses = None, "toomanyrequests: You have reached your pull rate limit"
        did = [(self.keep(), self.did())[1] for _ in range(20)]
        self.assertEqual(sum(map(len, did)), 3, "but one whose image does not arrive is not waited for every minute")
        self.box, self.volumes = None, set()
        self.assertEqual((self.keep(), self.did(), rk.look(pctl, self.ctx)), ([], [], None), "without its volume there is no registry of this server's")

    def test_a_silent_one_is_left_on_a_server_without_time(self):
        self.box, self.server = "silent", types.SimpleNamespace(spares=lambda c: c["Name"] == "/paas-registry")
        for _ in range(4):
            self.assertEqual((self.keep(), self.did(), self.said()), ([], [], []))
        self.server.spares = lambda c: False
        self.assertEqual((self.keep(), self.did()), (["registry: started paas-registry: it runs and does not answer"], ["restart"]))
        self.box, self.server.spares = "exited", lambda c: True
        self.assertEqual((self.keep(), self.did()), (["registry: started paas-registry: it did not run"], ["start"]), "one that is off costs nothing to start")

    def test_a_silent_one_is_started_again_in_the_second_pass_and_three_times_an_hour(self):
        for how in ("paused", "hangs"):
            self.box, self.helps, self.seen = how, True, {}
            self.assertEqual((self.keep(), self.did()), ([], []), "a server under load is slow for a moment, too")
            self.assertEqual(self.keep(), ["registry: started paas-registry: it runs and does not answer"])
            self.assertEqual((self.did(), self.keep()), (["restart"], []))
        self.box, self.helps, self.seen = "hangs", False, {}
        did = [(self.keep(), self.did())[1] for _ in range(20)]
        self.assertEqual(sum(map(len, did)), 3)
        self.assertEqual([(self.keep(), self.did())[1] for _ in range(60)].count(["restart"]), 3, "and goes on in the next hour")

    def test_a_person_is_told_once_in_six_hours_and_when_it_is_back(self):
        self.box, self.refuses = "exited", "Bind for 127.0.0.1:5000 failed: port is already allocated"
        passes = [(self.keep(), self.said())[1] for _ in range(120)]
        self.assertEqual(passes[:3], [[], [], ["registry.down"]])
        self.assertEqual(sum(p.count("registry.down") for p in passes), 1)
        self.t += 6 * 3600
        self.keep()
        [(kind, kw)] = self.events
        self.assertEqual((kind, kw["container"]), ("registry.down", "paas-registry"))
        self.assertIn("another program listens there", kw["error"])
        self.assertIn("docker start paas-registry", kw["next"])
        self.refuses = ""
        self.assertEqual((self.keep(), self.said()), (["registry: started paas-registry: Docker had forgotten its network"], ["registry.started"]))
        self.assertEqual((self.keep(), self.said()), ([], ["registry.up"]))

    def test_one_whose_network_docker_forgot_is_made_again(self):
        """Another program had the port for a moment while the server started. Every start afterwards went well, and nothing listened: until 0.27 the
        watchdog restarted it three times an hour, and nothing new could be deployed until somebody removed the container by hand (R15-117)."""
        self.box, self.refuses = "exited", "failed to bind host port 127.0.0.1:5000/tcp: address already in use"
        self.keep()
        self.assertEqual((self.did(), self.nets), (["start"], {}))
        self.assertEqual((self.keep(), self.did())[1], ["rm", "run"], "and the one that takes its place is refused the port as well")
        self.refuses = ""
        self.assertEqual((self.keep(), self.did()), (["registry: started paas-registry: Docker had forgotten its network"], ["rm", "run"]))
        self.assertEqual([c for c in self.cmds if c[1] == "run"], [standalone.registry_argv("paas-registry")])
        self.assertEqual((self.keep(), self.did()), ([], []))
        self.box, self.nets = "running", {}                    # as an older version left it, which had restarted it three times in this hour
        self.seen["tries"] = [self.t] * 3
        self.server = types.SimpleNamespace(spares=lambda c: True)
        self.assertEqual((self.keep(), self.did()), (["registry: started paas-registry: Docker had forgotten its network"], ["rm", "run"]))
        self.assertEqual((self.keep(), self.did()), ([], []))

    def test_what_is_not_the_platforms_is_left_alone(self):
        self.box, self.label = "exited", ""
        self.assertEqual((self.keep(), self.did()), ([], []), "somebody's own of that name")
        self.label, self.ctx.p = "true", {"registry_container": "my-registry"}
        self.assertEqual((self.keep(), self.did()), ([], []), "the settings name another")
        self.volumes.add("my-registry")
        self.assertEqual((self.keep(), self.did()), ([], []))
        self.ctx.p, self.ctx.policy = {}, {"allowed_registries": ["ghcr.io/acme/"]}
        self.assertEqual((self.keep(), self.cmds), ([], []), "nothing here comes from it, so nothing is asked")

    def test_the_first_servers_registry_has_another_name(self):
        self.name, self.volumes = "poc-registry", {"poc-registry"}
        self.keep()
        self.keep()
        self.assertEqual([c[-1] for c in self.cmds], ["poc-registry"], "asked by the name it was found under: a name that is not there costs a process")
        self.box = "exited"
        self.assertEqual(self.keep(), ["registry: started poc-registry: it did not run"])

    def test_the_watchdog_keeps_what_it_read(self):
        """Through the watchdog's own pass: forgotten between two, the second pass would always be the first."""
        self.box = "hangs"
        ctx = types.SimpleNamespace(state=self.ctx.state, run=self.ctx.state, p={}, policy=self.ctx.policy, event=self.ctx.event)
        with mock.patch.multiple(pctl, fenced_now=lambda c: None, recover=lambda c: [], gc=lambda c: [], all_active=lambda c: [], containers=lambda *a, **k: [],
                                 converge_routes=lambda c: [], refresh_live=lambda c: []), mock.patch("canary.tick", lambda *a: []), \
                mock.patch("overload.times", lambda save: {"of": ""}), \
                mock.patch("svcrevive.revive", lambda *a: ["service main: started again"]), mock.patch("outofmemory.watch", lambda *a: []), \
                mock.patch("backuprun.again", lambda *a: []), mock.patch("edgekeep.keep", lambda *a: []), mock.patch("fwrules.back", lambda *a: []), \
                mock.patch("services.docker_away", lambda *a: None):
            self.assertEqual(pctl.watchdog(ctx)["actions"], ["service main: started again"])
            self.assertEqual(pctl.watchdog(ctx)["actions"], ["registry: started paas-registry: it runs and does not answer", "service main: started again"])
            with mock.patch.object(rk, "look", side_effect=pctl.PctlError("docker inspect failed (1): context deadline exceeded")):
                got = pctl.watchdog(ctx)["actions"]
            self.assertRegex(got[0], "registry: watchdog error PctlError: docker inspect failed")
            self.assertEqual(got[1:], ["service main: started again"], "its other duties do not wait for the registry")


class Said(unittest.TestCase):
    def test_the_events_reach_a_person(self):
        self.assertTrue(notify.wanted("registry.down") and notify.wanted("registry.up"))
        title, text, prio = notify.message({"event": "registry.down", "error": "nothing new can be deployed: it did not run", "next": "docker start x"}, "srv")
        self.assertEqual(prio, "high")
        self.assertIn("it did not run", title + text)
        for ev in ({"event": "registry.down", "error": "nothing new can be deployed: x"}, {"event": "registry.started", "why": "it did not run"}):
            with self.subTest(ev["event"]):
                [s] = intel.stories([{"ts": "2026-12-24T15:00:00Z", **ev}])
                self.assertIn("image registry", s["title"])

    def test_the_doctor_says_what_the_watchdog_could_not_put_right(self):
        with tempfile.TemporaryDirectory() as t:
            ctx = types.SimpleNamespace(state=Path(t))
            rec = Path(t) / "watchdog.json"
            self.assertIsNone(rk.finding(pctl, ctx))
            rec.write_text(json.dumps({"_registry": {"name": "paas-registry", "down": {"passes": 2, "why": "port 5000 is taken"}}}))
            self.assertIsNone(rk.finding(pctl, ctx), "the watchdog is still at it")
            rec.write_text(json.dumps({"_registry": {"name": "paas-registry", "down": {"passes": 3, "told": 1.0, "why": "port 5000 is taken"}}}))
            f = rk.finding(pctl, ctx)
            self.assertEqual((f["severity"], f["observations"][0]), ("medium", "port 5000 is taken"))
            self.assertIn("docker start paas-registry", f["actions"][0]["command"])

    def test_a_fenced_server_is_not_asked_for_it(self):
        import doctor
        self.assertIn(doctor._registry, doctor.OF_WHAT_RUNS)
        self.assertIn(doctor._registry, [f for _, f in doctor.CHECKS])


class Asked(unittest.TestCase):
    """The question itself, to a real socket."""

    def serve(self, reply: bytes | None):
        s = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(s.close)

        def one():
            c, _ = s.accept()
            with c:
                self.got = c.recv(4096)
                if reply is not None:
                    c.sendall(reply)
                else:
                    self.gone.wait(5)
        self.gone = threading.Event()
        th = threading.Thread(target=one, daemon=True)
        th.start()
        self.addCleanup(th.join, 5)
        self.addCleanup(self.gone.set)
        return f"127.0.0.1:{s.getsockname()[1]}"

    def test_an_answer(self):
        for reply, want in ((b"HTTP/1.0 200 OK\r\n\r\n{}", True), (b"HTTP/1.1 503 Service Unavailable\r\n\r\n", False), (b"", False), (b"SSH-2.0-x\r\n", False)):
            with self.subTest(reply):
                self.assertEqual(rk.answers(self.serve(reply)), want)
        self.assertTrue(self.got.startswith(b"GET /v2/ HTTP/1.0\r\n"))

    def test_none_and_nobody_there(self):
        self.assertFalse(rk.answers(self.serve(None), wait=0.2))
        self.assertFalse(rk.answers(f"127.0.0.1:{loopport.kept(self.addCleanup)}"))


if __name__ == "__main__":
    unittest.main()
