"""The proxy in front of every app is kept by the watchdog: it runs, answers and is in every app's network.

Docker is a small server here: the proxy with its networks (which go when its container is removed, as Docker's do), and
the networks there are. Seen first on a lab server with 0.26's own candidate: a proxy that hung was left alone, and after
one was removed every app stayed unreachable though the watchdog said `edge: started proxy`."""
import json
import os
import socket
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import edgekeep  # noqa: E402
import hostboot  # noqa: E402
import intel  # noqa: E402
import notify  # noqa: E402
import pctl  # noqa: E402

NAME = "paas-edge-caddy-1"


class Kept(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.t, self.events, self.cmds, self.seen, self.planes = 1_800_000_000.0, [], [], {}, []
        self.box, self.starts, self.helps = {"runs": True, "health": "healthy", "nets": {"paas-edge", "paas.shop.production"}}, True, True
        self.nets = {"bridge": "", "paas-edge": "", "paas.shop.production": "production", "shop-production-1_default": ""}
        self.refuses: set[str] = set()
        self.server = None                              # what the pass knows of this server (overload.Look)
        self.ctx = types.SimpleNamespace(state=Path(t.name), p={"proxy_container": NAME, "edge_project": "e", "edge_compose": "c", "edge_network": "paas-edge", "memory_budget": "1g"},
                                         policy={"allowed_registries": []}, event=lambda kind, **kw: self.events.append((kind, kw)))
        for name, fake in {"run": self.docker, "now": lambda: self.t, "edge_up": self.edge_up, "plane_routes": lambda ctx: self.planes}.items():
            m = mock.patch.object(pctl, name, fake)
            m.start()
            self.addCleanup(m.stop)

    def docker(self, cmd, check=True, **kw):
        self.cmds.append(cmd)
        code, out, err = 0, "", ""
        if cmd[:2] == ["docker", "inspect"]:
            if self.box is None:
                code, out, err = 1, "[]", f"Error: No such object: {NAME}"
            else:
                state = {"Running": self.box["runs"], **({"Health": {"Status": self.box["health"]}} if self.box["health"] else {})}
                out = json.dumps([{"Id": "p", "State": state, "NetworkSettings": {"Networks": {n: {} for n in self.box["nets"]}}}])
        elif cmd[:3] == ["docker", "network", "ls"]:
            out = "".join(f"{n}\t{env}\n" for n, env in self.nets.items())
        elif cmd[:3] == ["docker", "network", "connect"]:
            if cmd[3] in self.refuses:
                code, err = 1, "Error response from daemon: no available IPv4 addresses"
            else:
                self.box["nets"].add(cmd[3])
        elif cmd[:2] == ["docker", "restart"]:
            self.box["health"] = "starting" if self.helps else "unhealthy"
        else:
            self.fail(cmd)
        if code and check:
            raise pctl.PctlError(f"command failed ({code}): {err}")
        return subprocess.CompletedProcess(cmd, code, out, err)

    def edge_up(self, ctx):
        if not self.starts:
            raise pctl.PctlError("command failed (1): docker compose -p e...: port is already allocated")
        self.box = {"runs": True, "health": "healthy", "nets": {"paas-edge", *(n for n, env in self.nets.items() if env)}}

    def keep(self, minutes=1):
        self.t += 60 * minutes
        self.events.clear()
        self.cmds.clear()
        return edgekeep.keep(pctl, self.ctx, self.seen, self.server)

    def said(self):
        return [k for k, _ in self.events]


class Runs(Kept):
    def test_one_that_runs_answers_and_is_everywhere_is_left_alone(self):
        for health in ("healthy", "starting", None):
            self.box["health"] = health
            self.assertEqual((self.keep(), self.said()), ([], []), health)
            self.assertEqual({tuple(c[1:3]) for c in self.cmds} - {("inspect", NAME)}, {("network", "ls")})

    def test_a_stopped_one_is_started_at_once_and_its_event_says_so(self):
        self.box["runs"] = False
        self.assertEqual(self.keep(), ["edge: started proxy"])
        self.assertEqual(self.events, [("edge.started", {"why": "it did not run"})])
        self.assertEqual((self.keep(), self.said(), self.seen.get("down")), ([], [], None))

    def test_a_removed_one_comes_back_in_the_networks_of_every_app(self):
        """edge_up and not `docker compose up`: that one gives the container its Compose networks and no other."""
        self.box = None
        self.assertEqual(self.keep(), ["edge: started proxy"])
        self.assertIn("paas.shop.production", self.box["nets"])

    def test_the_watchdog_that_only_started_it_left_every_app_unreachable(self):
        """Also when the start itself was cut off half way: it runs, it is healthy, and no app is behind it."""
        self.box["nets"] = {"paas-edge"}
        self.nets["paas.blog.production.sealed"] = "production"
        self.assertEqual(self.keep(), ["edge: proxy joined paas.blog.production.sealed", "edge: proxy joined paas.shop.production"])
        self.assertEqual(self.events, [("edge.joined", {"networks": ["paas.blog.production.sealed", "paas.shop.production"]})])
        self.assertEqual(self.box["nets"], {"paas-edge", "paas.blog.production.sealed", "paas.shop.production"}, "and none that is not an app's")

    def test_a_published_data_plane_is_joined_too_when_its_network_is_there(self):
        self.planes = [{"network": "paas-svc-db-public"}, {"network": "paas-svc-gone-public"}]
        self.nets["paas-svc-db-public"] = self.nets["paas-svc-db"] = ""
        self.assertEqual(self.keep(), ["edge: proxy joined paas-svc-db-public"])

    def test_a_network_that_refuses_does_not_keep_it_from_the_others(self):
        self.nets.update({"paas.a.production": "production", "paas.b.production": "production"})
        self.refuses.add("paas.a.production")
        got = self.keep()
        self.assertEqual(got[1:], ["edge: proxy joined paas.b.production"])
        self.assertRegex(got[0], "paas.a.production: .*no available IPv4 addresses")


class MadeAnew(Kept):
    """edge_up itself: a server's start, `pctl edge up` and the watchdog. An upgrade leaves the running proxy alone, so its container is of the
    old file until then. Seen in the gate: Docker had brought every app back, and then none answered for seven seconds more."""

    def docker(self, cmd, check=True, **kw):
        if cmd[0] == "systemctl":
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if cmd[:2] != ["docker", "compose"]:
            return super().docker(cmd, check, **kw)
        self.assertEqual(cmd[2:6], ["-p", "e", "-f", "c"])
        if self.changed:                                    # Compose makes it anew, whatever it is asked: in its own network
            self.box, self.changed = {"runs": False, "health": "starting", "nets": {"paas-edge"}}, False
        if cmd[6] == "up" and not self.box["runs"]:
            self.box["runs"], self.at_start = True, set(self.box["nets"])
        rc = int(cmd[6] == "up" and self.late)
        return subprocess.CompletedProcess(cmd, rc, "", "container e-caddy-1 is unhealthy" if rc else "")

    late = False

    def up(self, changed, server=None):
        self.changed, self.at_start = changed, None
        self.ctx.run, self.ctx.host_uid = self.ctx.state / "run", lambda uid: os.getuid()
        self.ctx.run.mkdir(exist_ok=True)
        (self.ctx.state / "caddy").mkdir(exist_ok=True)
        (self.ctx.state / "caddy" / "caddy.json").write_text("{}")
        with mock.patch.object(hostboot, "EDGE_SOCKET", self.ctx.state / "s" / "http.sock"), \
                mock.patch.multiple(pctl, EDGE_ACCESS_LOG=self.ctx.state / "log" / "access.log", ensure_network=lambda *a, **k: None,
                                    all_active=lambda ctx: [], publish_planes=lambda ctx: []), mock.patch.object(hostboot.time, "sleep"):
            hostboot.edge_up(pctl, self.ctx, server)
        return self.at_start

    def test_one_that_is_slow_with_the_whole_server_has_come_up(self):
        """At the start of a server that has no time boot failed for it, told the owner, and began once more after a minute (R14-342)."""
        self.late, self.box["health"] = True, "unhealthy"
        for heard, leaves, server in ((True, True, True), (False, True, True), (True, False, True), (True, True, False)):
            with self.subTest(heard=heard, leaves=leaves, server=server), mock.patch.object(edgekeep, "heard", lambda h=heard: h):
                look = mock.Mock(late=lambda cs, n, ok=leaves: ok and (len(cs), n) == (1, 1)) if server else None
                if heard and leaves and server:
                    self.up(False, look)
                    continue
                with self.assertRaisesRegex(pctl.PctlError, r"^the proxy did not start \(1\): container e-caddy-1 is unhealthy$"):
                    self.up(False, look)

    def test_it_is_in_the_networks_of_every_app_before_it_starts(self):
        self.planes = [{"network": "paas-svc-db-public"}]
        self.nets["paas-svc-db-public"] = ""
        self.assertEqual(self.up(changed=True), {"paas-edge", "paas.shop.production", "paas-svc-db-public"})

    def test_one_that_is_as_its_file_says_is_not_touched(self):
        self.assertIsNone(self.up(changed=False))
        self.assertFalse([c for c in self.cmds if c[:3] == ["docker", "network", "connect"]])

    def test_a_network_that_refuses_does_not_keep_it_from_starting(self):
        self.refuses.add("paas.shop.production")
        self.assertEqual(self.up(changed=True), {"paas-edge"})


class Hangs(Kept):
    def test_started_again_on_the_second_pass_without_an_answer(self):
        self.box["health"] = "unhealthy"
        self.assertEqual((self.keep(), self.said()), ([], []), "a loaded server is slow for a moment")
        self.assertEqual(self.keep(), ["edge: started proxy again: it did not answer"])
        self.assertIn(["docker", "restart", "--time", "10", NAME], self.cmds)
        self.assertEqual(self.said(), ["edge.started"])
        self.assertEqual((self.keep(), self.said()), ([], []))

    def test_a_slow_moment_between_two_good_ones_is_forgotten(self):
        for health in ("unhealthy", "healthy", "unhealthy"):
            self.box["health"] = health
            self.assertEqual(self.keep(), [], health)

    def test_one_that_is_healthy_and_heard_by_nobody_is_started_again(self):
        """Its socket is gone, or nobody listens at it: healthy from inside, "000" at the front door, and up to now "actions: []" for good."""
        door = self.ctx.state / "edge" / "http.sock"
        with mock.patch.object(edgekeep, "DOOR", door):
            self.assertTrue(edgekeep.heard(), "no such directory: another layout, and nothing is known")
            door.parent.mkdir()
            self.assertFalse(edgekeep.heard())
            self.assertEqual(self.keep(), [], "a proxy that is just starting has none yet")
            self.assertEqual(self.keep(), ["edge: started proxy again: it did not answer"])
            with socket.socket(socket.AF_UNIX) as s:
                s.bind(str(door))
                self.assertFalse(edgekeep.heard(), "a file that the one before left")
                s.listen()
                self.assertTrue(edgekeep.heard())
                self.assertEqual((self.keep(), self.said()), ([], []))
            with mock.patch.object(os, "access", return_value=False):
                self.assertTrue(edgekeep.heard(), "Bridge's broker may not look, and calls no healthy proxy down")

    def test_one_that_answers_is_left_on_a_server_without_time(self):
        """R14-341: no health check ends then, and a start of the proxy is a gap for every app."""
        self.box["health"], asked = "unhealthy", []
        self.server = types.SimpleNamespace(leaves=lambda c: asked.append(c["Id"]) or True)
        with mock.patch.object(edgekeep, "heard", lambda: True):
            for _ in range(5):
                self.assertEqual((self.keep(), self.said()), ([], []))
            self.assertEqual(asked, ["p"] * 4, "from the second pass on")
            self.server.leaves = lambda c: False
            self.assertEqual(self.keep(), ["edge: started proxy again: it did not answer"], "it was the proxy: no more passes are waited for")
        self.assertEqual(self.keep(), [])
        self.box["health"], self.server.leaves = "unhealthy", lambda c: True
        with mock.patch.object(edgekeep, "heard", lambda: False):
            self.assertEqual((self.keep(), self.keep()), ([], ["edge: started proxy again: it did not answer"]), "nobody gets through to it: whatever the server is short of")

    def test_three_times_an_hour_and_then_a_person_is_told_once(self):
        self.box["health"], self.helps = "unhealthy", False
        passes = [(self.keep(), self.said()) for _ in range(8)]
        self.assertEqual(sum(bool(out) for out, _ in passes), 3)
        self.assertEqual([said for _, said in passes].count(["edge.down"]), 1)
        self.t += 3600
        self.assertEqual(self.keep(), ["edge: started proxy again: it did not answer"], "the next hour has its own three")
        self.helps = True
        self.t += 3600
        self.keep()
        self.assertEqual((self.keep(), self.said()), ([], ["edge.up"]))


class DoesNotStart(Kept):
    def setUp(self):
        super().setUp()
        self.box["runs"], self.starts = False, False

    def test_told_on_the_second_pass_once_and_when_it_is_over(self):
        self.assertRegex(self.keep()[0], "^edge: proxy did not start: .*port is already allocated")
        self.assertEqual(self.said(), [], "Docker itself may be starting: one pass is not yet news")
        self.keep()
        (kind, what), = self.events
        self.assertEqual(kind, "edge.down")
        self.assertIn("no app of this server can be reached", what["error"])
        self.assertIn("port is already allocated", what["error"])
        self.assertIn("pctl edge up", what["next"])
        for _ in range(30):
            self.assertTrue(self.keep(), "it goes on trying")
            self.assertEqual(self.said(), [])
        self.keep(6 * 60)
        self.assertEqual(self.said(), ["edge.down"], "and says it again after six hours")
        self.starts = True
        self.assertEqual((self.keep(), self.said()), (["edge: started proxy"], ["edge.started"]))
        self.assertEqual((self.keep(), self.said()), ([], ["edge.up"]))

    def test_the_owner_hears_of_it(self):
        self.assertTrue(notify.wanted("edge.down") and notify.wanted("edge.up"))
        title, text, prio = notify.message({"event": "edge.down", "error": "no app of this server can be reached: port is already allocated"})
        self.assertEqual(prio, "urgent")
        self.assertIn("port is already allocated", text)
        for ev in ({"event": "edge.down", "error": "no app of this server can be reached: x"}, {"event": "edge.started", "why": "it did not run"}):
            self.assertTrue(intel.stories([{"ts": "2026-12-23T01:00:00Z", **ev}]), ev)


class Said(Kept):
    def test_a_silent_proxy_is_down_for_status_and_the_doctor(self):
        """`pctl status` said `proxy: true` of one that answered nothing."""
        self.assertTrue(edgekeep.answers(pctl, self.ctx))
        self.box["health"] = "unhealthy"
        self.assertFalse(edgekeep.answers(pctl, self.ctx))
        self.box = None
        self.assertFalse(edgekeep.answers(pctl, self.ctx))
        with mock.patch.multiple(pctl, docker_answers=lambda: (True, ""), live_routing=lambda c: True, automation=lambda c: {}, all_active=lambda c: []):
            self.assertIs(pctl.status(self.ctx)["proxy"], False)
            self.edge_up(self.ctx)
            self.assertIs(pctl.status(self.ctx)["proxy"], True)
            self.box["health"] = "unhealthy"
            self.assertIs(pctl.status(self.ctx)["proxy"], False)

    def test_the_watchdog_keeps_what_it_read(self):
        """Through the watchdog's own pass: forgotten between two, the second pass would always be the first."""
        self.box["health"] = "unhealthy"
        ctx = types.SimpleNamespace(state=self.ctx.state, run=self.ctx.state, p=self.ctx.p, policy=self.ctx.policy, event=self.ctx.event)
        with mock.patch.multiple(pctl, fenced_now=lambda c: None, recover=lambda c: [], gc=lambda c: [], all_active=lambda c: [], containers=lambda *a, **k: [],
                                 converge_routes=lambda c: [], refresh_live=lambda c: []), mock.patch("canary.tick", lambda *a: []), \
                mock.patch("overload.times", lambda save: {"of": ""}), \
                mock.patch("svcrevive.revive", lambda *a: []), mock.patch("outofmemory.watch", lambda *a: []), mock.patch("backuprun.again", lambda *a: []), \
                mock.patch("fwrules.back", lambda *a: []), mock.patch("services.docker_away", lambda *a: None):
            self.assertEqual(pctl.watchdog(ctx)["actions"], [])
            self.assertEqual(pctl.watchdog(ctx)["actions"], ["edge: started proxy again: it did not answer"])
            with mock.patch.object(edgekeep, "look", side_effect=pctl.PctlError("docker inspect failed (1): context deadline exceeded")), \
                    mock.patch("svcrevive.revive", lambda *a: ["service main: started again"]):
                got = pctl.watchdog(ctx)["actions"]
            self.assertRegex(got[0], "edge: watchdog error PctlError: docker inspect failed")
            self.assertEqual(got[1:], ["service main: started again"], "its other duties do not wait for the proxy")


if __name__ == "__main__":
    unittest.main()
