"""A container that reaches its memory limit, or that Docker starts again and again, is told to the owner (R14-76), and the
parts every request goes through hold the connections they let in (R14-74, R14-75).

The kernel's counts are files here, laid out as the kernel lays them out for Docker with systemd."""
import json
import re
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import doctor  # noqa: E402
import ingress  # noqa: E402
import notify  # noqa: E402
import outofmemory as oom  # noqa: E402
import pctl  # noqa: E402

MIB = 1 << 20


class Kernel(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root, self.t, self.events, self.cs, self.seen = Path(t.name), 1_800_000_000.0, [], {}, {}
        self.ctx = types.SimpleNamespace(state=self.root / "state", event=lambda kind, **kw: self.events.append((kind, kw)))
        self.ctx.state.mkdir()
        for m in (mock.patch.object(oom, "CGROUP", self.root / "cgroup"), mock.patch.object(pctl, "now", lambda: self.t),
                  mock.patch.object(pctl, "containers", self.containers)):
            m.start()
            self.addCleanup(m.stop)
        self.above(0)

    def containers(self, labels, **kw):
        key = labels[0].split("=")[0]
        return [c for c in self.cs.values() if key in c["Config"]["Labels"]]

    def write(self, name, text):
        f = self.root / "cgroup" / name
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text)

    def above(self, n):
        self.write("system.slice/memory.events", f"low 0\nhigh 0\nmax 9\noom {n}\noom_kill {n}\noom_group_kill 0\n")

    def kills(self, cid, n):
        self.write(f"system.slice/docker-{cid}.scope/memory.events", f"low 0\noom {n}\noom_kill {n}\n")

    def container(self, cid, name, restarts=0, limit=128 * MIB, **labels):
        labels = {k.replace("_", "."): v for k, v in labels.items()}
        self.cs[cid] = {"Id": cid, "Name": f"/{name}", "RestartCount": restarts, "HostConfig": {"Memory": limit}, "Config": {"Labels": labels}}
        self.kills(cid, 0)

    def app(self, cid="a1", **kw):
        self.container(cid, "shop-production-1-web-1", paas_managed="true", paas_app="shop", paas_env="production",
                       **{"com.docker.compose.service": "web"}, **kw)

    def database(self, cid="d1", **kw):
        self.container(cid, "paas-svc-main", paas_platform="true", **{"paas.service-name": "main"}, **kw)

    def watch(self, minutes=1):
        self.t += 60 * minutes
        self.events.clear()
        return oom.watch(pctl, self.ctx, self.seen)

    def findings(self):
        pctl.write_atomic(self.ctx.state / "watchdog.json", json.dumps({"_mem": self.seen}))
        return oom.findings(pctl, self.ctx)


class Told(Kernel):
    def test_a_worker_killed_inside_a_container_that_goes_on(self):
        self.app()
        self.kills("a1", 4)                                  # from before the platform looked: nobody's news
        self.assertEqual((self.watch(), self.events), ([], []))
        self.kills("a1", 5)
        self.assertEqual(self.watch(), ["shop/production (web): reached its memory limit of 128 MB"])
        kind, said = self.events[0]
        self.assertEqual((kind, said["app"], said["env"], said["part"], said["limit"]), ("container.out_of_memory", "shop", "production", "web", "128 MB"))
        self.assertIn("apps/shop/paas.toml", said["next"])
        self.assertEqual((self.watch(), self.events), ([], []))

    def test_the_main_process_killed_its_own_count_went_with_its_cgroup(self):
        self.app()
        self.database()
        self.watch()
        self.cs["d1"]["RestartCount"] = 1                    # started again: a new cgroup, its count zero
        self.above(1)
        self.assertEqual(self.watch(), ["main (the database): reached its memory limit of 128 MB"])
        self.assertIn("pctl service resize main", self.events[0][1]["next"])
        self.cs["a1"]["RestartCount"] = 1                    # it crashed by itself: nothing was killed for memory
        self.assertEqual((self.watch(), self.events), ([], []))

    def test_a_kill_in_a_container_that_is_no_app_blames_nobody_who_was_started_again(self):
        self.app()
        self.database()
        self.watch()
        self.kills("a1", 1)
        self.above(1)                                        # the one kill is the app's
        self.cs["d1"]["RestartCount"] = 1
        self.assertEqual(self.watch(), ["shop/production (web): reached its memory limit of 128 MB"])

    def test_a_container_that_was_started_again_counts_from_zero(self):
        self.database()
        self.kills("d1", 3)
        self.watch()
        self.cs["d1"]["RestartCount"] = 1
        self.kills("d1", 3)                                  # three new ones, in its new cgroup
        self.watch()
        self.assertEqual(self.findings()[0]["n"], 3)

    def test_a_container_made_since_the_last_pass(self):
        self.watch()
        self.app("a2")
        self.kills("a2", 2)
        self.assertEqual(len(self.watch()), 1)

    def test_the_owner_is_told_once_in_six_hours_and_the_doctor_knows_all_of_a_day(self):
        self.database()
        self.watch()
        told = 0
        for n in range(1, 13):
            self.kills("d1", n)
            self.watch(60)
            told += len(self.events)
        self.assertEqual(told, 2)
        f = self.findings()[0]
        self.assertEqual((f["who"], f["n"], f["severity"], f["limit"]), ("main (the database)", 12, "high", "128 MB"))
        self.watch(23 * 60)
        self.assertEqual(self.findings()[0]["n"], 1)
        self.watch(3 * 60)
        self.assertEqual((self.findings(), self.seen["past"]), ([], {}))

    def test_one_kill_in_an_app_is_medium_and_the_doctor_says_what_to_do(self):
        self.app()
        self.watch()
        self.kills("a1", 1)
        self.watch()
        self.assertEqual([f["severity"] for f in self.findings()], ["medium"])
        run = doctor.Run(pctl, self.ctx, False)
        doctor._memory(run, {}, {})
        self.assertEqual((run.out[0]["title"], run.out[0]["severity"]), ("shop/production (web) ran out of memory", "medium"))
        self.assertIn("apps/shop/paas.toml", json.dumps(run.out[0]))
        self.assertIn(doctor._memory, [c for _, c in doctor.CHECKS])

    def test_counts_that_cannot_be_read_say_nothing(self):
        self.app()
        self.watch()
        (self.root / "cgroup/system.slice/memory.events").unlink()
        (self.root / "cgroup/system.slice/docker-a1.scope/memory.events").unlink()
        self.cs["a1"]["RestartCount"] = 1
        self.assertEqual((self.watch(), self.events), ([], []))

    def test_cgroup_v1(self):
        self.app()
        (self.root / "cgroup/system.slice/docker-a1.scope/memory.events").unlink()
        self.write("memory/docker/a1/memory.oom_control", "oom_kill_disable 0\nunder_oom 0\noom_kill 0\n")
        self.watch()
        self.write("memory/docker/a1/memory.oom_control", "oom_kill_disable 0\nunder_oom 0\noom_kill 1\n")
        self.assertEqual(len(self.watch()), 1)


    def journal(self, *units):
        """What `journalctl -o json --output-fields=UNIT` prints for these."""
        run = mock.Mock(return_value=types.SimpleNamespace(returncode=0, stdout="".join(json.dumps({"UNIT": u, "__CURSOR": "x"}) + "\n" for u in units)))
        m = mock.patch.object(pctl, "run", run)
        m.start()
        self.addCleanup(m.stop)
        return run

    def test_a_part_of_the_platform_that_is_no_container(self):
        run = self.journal("paas-console-broker.service", "docker-a9.scope", "system.slice")        # systemd says it of the slice, too
        self.app()
        self.watch()
        self.kills("a1", 1)
        self.above(1)                                        # the container explains it: the journal is not asked
        self.watch()
        run.assert_not_called()
        self.above(2)
        self.assertEqual(self.watch(), ["paas-console-broker.service: the kernel stopped a process of it for its memory"])
        self.assertIn(f"--since=@{int(self.t - 60)}", run.call_args[0][0])
        kind, said = self.events[0]
        self.assertEqual((kind, said["service"]), ("container.out_of_memory", "paas-console-broker.service"))
        self.assertIn("journalctl -u paas-console-broker.service", said["next"])
        self.assertEqual(self.watch(), [])
        doc = doctor.Run(pctl, self.ctx, False)
        pctl.write_atomic(self.ctx.state / "watchdog.json", json.dumps({"_mem": self.seen}))
        doctor._memory(doc, {}, {})
        f = next(x for x in doc.out if x["title"].startswith("paas-console"))
        self.assertEqual(f["severity"], "high")
        self.assertIn("its limit or the server's memory was reached", json.dumps(f))
        self.assertNotIn("a higher limit", json.dumps(f))


class StartedAgain(Kernel):
    def test_a_database_that_docker_starts_again_and_again(self):
        self.database()
        self.watch()
        for n in (1, 5):                                     # five starts within one restore are one pass
            self.cs["d1"]["RestartCount"] = n
            self.watch()
            self.assertEqual(self.events, [])
        self.cs["d1"]["RestartCount"] = 6
        self.watch(5)
        self.assertEqual([(k, v["service"]) for k, v in self.events], [("container.keeps_restarting", "main")])
        self.assertIn("paas-svc-main", self.events[0][1]["next"])
        self.cs["d1"]["RestartCount"] = 7
        self.watch(5)
        self.assertEqual(self.events, [])                    # told
        self.cs["d1"]["RestartCount"] = 8
        self.watch(120)
        self.assertEqual(self.events, [])                    # one in an hour is no loop

    def test_a_restart_now_and_then_is_no_loop(self):
        self.database()
        self.watch()
        for n in range(1, 6):
            self.cs["d1"]["RestartCount"] = n
            self.watch(50)
            self.assertEqual(self.events, [])

    def test_an_app_has_the_watchdogs_own_rules_and_the_proxy_has_a_name(self):
        self.app()
        self.container("p1", "paas-edge-caddy-1", paas_platform="true")
        self.watch()
        for n in (1, 2, 3):
            self.cs["a1"]["RestartCount"] = self.cs["p1"]["RestartCount"] = n
            self.watch()
        self.assertEqual([v["service"] for _, v in self.events], ["paas-edge-caddy-1"])

    def test_the_owners_phone_says_which_and_why(self):
        title, text, prio = notify.message({"event": "container.out_of_memory", "app": "shop", "env": "production",
                                            "error": "web reached its limit of 128 MB and the kernel stopped a process in it"}, "box")
        self.assertEqual((title, prio), ("box: Out of memory", "high"))
        self.assertIn("shop/production - web reached its limit of 128 MB", text)
        self.assertTrue(notify.wanted("container.keeps_restarting"))


class Watchdog(Kernel):
    def test_the_watchdog_asks_and_keeps_what_was_read(self):
        """Through the watchdog's own pass: what it forgets between two runs would make every kill the first one."""
        f = self.ctx.state / "watchdog.json"
        ctx = types.SimpleNamespace(state=self.ctx.state, run=self.root, p={"proxy_container": "x"}, event=self.ctx.event)
        self.database()
        with mock.patch.object(pctl, "fenced_now", lambda c: None), mock.patch.object(pctl, "recover", lambda c: []), \
                mock.patch.object(pctl, "gc", lambda c: []), mock.patch("canary.tick", lambda *a: []), mock.patch("edgekeep.keep", lambda *a: []), mock.patch.object(pctl, "all_active", lambda c: []), \
                mock.patch.object(pctl, "converge_routes", lambda c: []), mock.patch.object(pctl, "refresh_live", lambda c: []), \
                mock.patch("svcrevive.revive", lambda *a: []), mock.patch("doctor.docker_watch", lambda *a: None):
            pctl.watchdog(ctx)
            self.assertIn("_mem", pctl.read_json(f, {}))
            self.assertIn("_backup", pctl.read_json(f, {}), "or a backup is started again every minute (R14-80)")
            self.kills("d1", 1)
            self.assertIn("main (the database): reached its memory limit of 128 MB", pctl.watchdog(ctx)["actions"])


class Ceilings(unittest.TestCase):
    """Measured on a lab host: an open connection costs the proxy up to 140 KB, one whose client reads slowly 400 KB more."""

    def number(self, path, pattern):
        return int(re.search(pattern, (ROOT / path).read_text(), re.M).group(1))

    def test_the_proxy_holds_what_its_relay_lets_in(self):
        clients = self.number("host/systemd/paas-edge-relay.service", r"--connections-max=(\d+)")
        limit = self.number("edge/compose.yaml", r"mem_limit: (\d+)m")
        self.assertLessEqual(clients * 600, limit * 1024)
        self.assertGreaterEqual(clients, 2000)
        self.assertLessEqual(clients * 6, self.number("host/systemd/paas-edge-relay.service", r"^LimitNOFILE=(\d+)"))   # two sockets, two pipes
        self.assertEqual(self.number("edge/compose.yaml", r"memswap_limit: (\d+)m"), limit)
        self.assertRegex((ROOT / "host/systemd/paas-edge.socket").read_text(), r"(?m)^SendBuffer=64K$")

    def test_the_relay_and_the_proxy_have_room_for_what_waits_in_their_sockets(self):
        """R14-93: on a server (cgroup v2) the kernel counts it as theirs, and takes twice the number that is asked for."""
        clients = self.number("host/systemd/paas-edge-relay.service", r"--connections-max=(\d+)")
        waits = sum(2 * self.number("host/systemd/paas-edge.socket", rf"^{x}Buffer=(\d+)K$") for x in ("Send", "Receive"))
        self.assertLessEqual(clients * (waits + 40), self.number("host/systemd/paas-edge-relay.service", r"^MemoryMax=(\d+)M") * 1024)
        # measured with 2,000 clients that do not read: 822 MB beside what its connections to the apps hold, and that is one buffer each
        most = [self.number("edge/compose.yaml", rf'net\.ipv4\.{x}: "\d+ \d+ (\d+)"$') >> 10 for x in ("tcp_rmem", "tcp_wmem")]
        self.assertLessEqual(822 * 1024 + clients * max(most), self.number("edge/compose.yaml", r"mem_limit: (\d+)m") * 1024)

    def test_a_proxy_that_runs_gets_the_bounds_as_it_is(self):
        """What bootstrap.sh reads out of the file is what the file says."""
        said = (ROOT / "host/bootstrap.sh").read_text()
        for x in ("tcp_rmem", "tcp_wmem"):
            pattern = re.search(r'want=\$\(sed -n "(s/.*/p)" /etc/paas/edge/compose\.yaml\)', said)[1].replace("\\\"", '"').replace("$k", x)
            got = subprocess.run(["sed", "-n", pattern, ROOT / "edge/compose.yaml"], capture_output=True, text=True, check=True).stdout.strip()
            self.assertRegex(got, r"^4096 \d+ 131072$")

    def test_the_ingress_and_the_tunnel(self):
        self.assertLessEqual(self.number("host/systemd/paas-ingress.service", r"^LimitNOFILE=(\d+)") * 140, 1024 * 1024)
        self.assertRegex((ROOT / "host/systemd/paas-ingress.service").read_text(), r"(?m)^MemoryMax=1G$")
        self.assertRegex((ROOT / "host/systemd/paas-tunnel.service").read_text(), r"(?m)^Environment=GOMEMLIMIT=440MiB\nMemoryMax=768M$")
        self.assertLessEqual(440 * 1024 + 2000 * 160, 768 * 1024)         # Go's own and what waits in its connections (R14-93)

    def test_the_ingress_bounds_what_waits_for_a_slow_client_unless_the_owner_did(self):
        with tempfile.TemporaryDirectory() as t:
            f = Path(t) / "tcp_notsent_lowat"
            with mock.patch.object(ingress, "NOTSENT", f):
                self.assertFalse(ingress.bound_queues())                 # no such file: a container
                for was, does in (("4294967295\n", True), ("-1\n", True), ("131072\n", False), ("16384\n", False)):
                    f.write_text(was)
                    self.assertIs(ingress.bound_queues(), does)
                    self.assertEqual(f.read_text(), "65536" if does else was)
        self.assertRegex((ROOT / "pctl/cmd_platform.py").read_text(), r"ingress\.bound_queues\(\)\n +emit\(pctl\.ingress_binary\(ctx\)\)")


if __name__ == "__main__":
    unittest.main()
