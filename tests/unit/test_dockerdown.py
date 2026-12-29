"""A Docker daemon that does not answer (pctl/dockerdown.py, R14-71): room for what containers print meanwhile, with real
pipes, and the restart of one that hangs, with a stand-in for systemctl."""
import fcntl
import json
import os
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))

import doctor  # noqa: E402
import overload  # noqa: E402
import dockerdown  # noqa: E402
import notify  # noqa: E402

CID = "ab" * 32


class Pipes(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.t = Path(t.name)
        m = mock.patch.object(dockerdown, "ROOM", 1 << 20)                   # what a user without privileges may ask for
        m.start()
        self.addCleanup(m.stop)

    def pipe(self, name: str) -> int:
        f = self.t / "run" / name
        f.parent.mkdir(parents=True, exist_ok=True)
        os.mkfifo(f)
        fd = os.open(f, os.O_RDWR | os.O_NONBLOCK)
        self.addCleanup(os.close, fd)
        return fd

    def test_a_container_prints_on_while_nobody_reads(self):
        plain = self.pipe(f"docker/containerd/{CID}/init-stdout")
        mapped = self.pipe(f"docker.100000.100000/containerd.100000.100000/{CID}.100000.100000/{CID}-stderr")
        other = self.pipe("somebody/else-stdout")

        def lines(fd):
            n = 0
            try:
                while n < 9000:
                    n += os.write(fd, b"x" * 110) and 1
            except BlockingIOError:
                pass
            return n
        self.assertLess(lines(other), 700)                                    # 64 KiB: where a program stood still
        self.assertEqual(dockerdown.widen(str(self.t)), 2)
        self.assertGreater(lines(plain), 8000)
        self.assertGreater(lines(mapped), 8000)
        self.assertEqual(fcntl.fcntl(other, fcntl.F_GETPIPE_SZ), 65536)
        self.assertEqual(dockerdown.widen(str(self.t)), 0)

    def test_root_without_the_capability_gives_what_anybody_may_have(self):
        """Seen in a system container: 8 MiB was refused, nothing said so, and the pipes stayed at 64 KiB."""
        fd, real, asked = self.pipe(f"docker/containerd/{CID}/init-stdout"), fcntl.fcntl, []

        def without(fd_, cmd, arg=0):
            if cmd == fcntl.F_SETPIPE_SZ:
                asked.append(arg)
                if arg > 1 << 20:
                    raise PermissionError(1, "Operation not permitted")
            return real(fd_, cmd, arg)
        with mock.patch.object(dockerdown, "ROOM", 8 << 20), mock.patch.object(dockerdown.fcntl, "fcntl", without):
            self.assertEqual(dockerdown.widen(str(self.t)), 1)
        self.assertEqual((asked, real(fd, fcntl.F_GETPIPE_SZ)), ([8 << 20, 1 << 20], 1 << 20))

    def test_a_look_at_a_new_pipe_is_not_its_first_writer_nor_its_reader(self):
        """The daemon waits for the program's side to open, and the program for its input. A look in between that opened the
        pipe for writing ended the output before it began: Docker gave up on one start or exec in two hundred."""
        d = self.t / "run/docker/containerd" / CID
        d.mkdir(parents=True)
        got = {}
        for name in ("a-stdout", "a-stderr", "a-stdin"):
            os.mkfifo(d / name)

        def daemon_reads(name):
            with open(d / name, "rb") as f:
                got[name] = f.read()

        def daemon_writes():
            with open(d / "a-stdin", "wb") as f:
                got["there was a reader"] = True
                f.write(b"what the program is given")
        waits = [threading.Thread(target=daemon_reads, args=(n,), daemon=True) for n in ("a-stdout", "a-stderr")]
        waits.append(threading.Thread(target=daemon_writes, daemon=True))
        for t in waits:
            t.start()
        for _ in range(20):
            time.sleep(0.01)
            dockerdown.widen(str(self.t))
        self.assertEqual(got, {}, "each side still waits for the program")
        for name in ("a-stdout", "a-stderr"):
            fd = os.open(d / name, os.O_WRONLY | os.O_NONBLOCK)                # ENXIO when its reader has gone
            os.write(fd, name.encode())
            os.close(fd)
        with open(d / "a-stdin", "rb") as f:
            self.assertEqual(f.read(), b"what the program is given")
        for t in waits:
            t.join(timeout=10)
        self.assertEqual((got["a-stdout"], got["a-stderr"]), (b"a-stdout", b"a-stderr"))

    def test_only_pipes_are_touched_and_no_link_is_followed(self):
        """Under userns-remap the directory is not root's own."""
        fd = self.pipe("somewhere-else")
        d = self.t / "run/docker/containerd" / CID
        d.mkdir(parents=True)
        (d / "init-stdout").symlink_to(self.t / "run/somewhere-else")
        (d / "init-stderr").write_text("a file")
        (d / "gone-stdout").symlink_to("/nonexistent")
        self.assertEqual(dockerdown.widen(str(self.t)), 0)
        self.assertEqual(fcntl.fcntl(fd, fcntl.F_GETPIPE_SZ), 65536)
        self.assertEqual((d / "init-stderr").read_text(), "a file")


class Daemon(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.t = Path(t.name)
        self.clock, self.state, self.comes_back, self.up = 1000.0, "active", True, False
        self.ran, self.events, self.starts, self.short, self.measured = [], [], [], "", 0
        (self.t / "daemon.json").write_text('{"live-restore": true}')
        self.ctx = types.SimpleNamespace(state=self.t, p={}, event=lambda kind, **k: self.events.append((kind, k)))
        for what, name, new in ((dockerdown, "DAEMON", self.t / "daemon.json"), (dockerdown, "widen", lambda: self.ran.append("widen")),
                                (overload, "times", self.times)):
            m = mock.patch.object(what, name, new)
            m.start()
            self.addCleanup(m.stop)
        self.p = types.SimpleNamespace(
            now=lambda: self.clock, iso=lambda: f"at {self.clock:.0f}", redact=str, run=self.run_,
            docker_answers=lambda: (self.up, "" if self.up else "no answer within 60 s"),
            read_json=lambda f, d: json.loads(f.read_text()) if f.exists() else d, write_atomic=lambda f, s: f.write_text(s))

    def times(self, save):
        save()
        self.measured += 1
        return {"of": self.short}

    def run_(self, cmd, **k):
        if cmd[:3] == ["docker", "network", "ls"]:
            return types.SimpleNamespace(returncode=0, stdout="none\t\n", stderr="")
        if cmd[1] == "show":
            return types.SimpleNamespace(returncode=0, stdout=self.state + "\n", stderr="")
        self.ran.append(" ".join(cmd))
        self.up = self.may_start(cmd) and self.comes_back
        return types.SimpleNamespace(returncode=0 if self.up else 1, stdout="", stderr="Job failed")

    def may_start(self, cmd) -> bool:
        """As systemd counts: Docker's own unit starts three times within a minute; the fourth start stops it and is refused."""
        if cmd[1] == "reset-failed":
            self.starts = []
        else:
            self.starts = [*(t for t in self.starts if self.clock - t < 60), self.clock]
        return len(self.starts) <= 3

    def minutes(self, n: int) -> list:
        out = []
        for _ in range(n):
            out.append(doctor.docker_watch(self.p, self.ctx))
            self.clock += 60
        return out

    def restarts(self) -> int:
        return self.ran.count("systemctl restart docker.service")


class Restart(Daemon):
    def test_a_daemon_that_hangs_is_started_again_after_five_minutes(self):
        self.assertTrue(all(self.minutes(5)))
        self.assertEqual(self.restarts(), 0)
        self.assertEqual(self.minutes(1), [None])                              # and the pass goes on with its work
        self.assertEqual((self.restarts(), [k for k, _ in self.events]),
                         (1, ["host.docker_down", "host.docker_restarted", "host.docker_up"]))
        self.assertFalse((self.t / "docker-down.json").exists())
        self.assertEqual(self.ran.count("widen"), 6)                           # with an answer or without

    def test_one_that_stays_silent_is_tried_once_an_hour(self):
        self.comes_back = False
        self.assertTrue(all(self.minutes(64)))
        self.assertEqual(self.restarts(), 1)
        self.minutes(4)
        self.assertEqual(self.restarts(), 2)
        told = [k for n, k in self.events if n == "host.docker_restarted"]
        self.assertEqual([(k["ok"], k["error"], k["was"]) for k in told], [(False, "Job failed", "active")] * 2)

    def test_when_it_is_not_for_the_watchdog_to_do(self):
        for why, change in {"somebody stopped it": {"state": "inactive"}, "it is starting": {"state": "activating"},
                            "its containers would stop": {"daemon": "{}"}, "nobody can tell": {"daemon": "{"},
                            "the owner said no": {"after": 0}, "a setting that is no number": {"after": "5"}}.items():
            with self.subTest(why):
                self.state = change.get("state", "active")
                (self.t / "daemon.json").write_text(change.get("daemon", '{"live-restore": true}'))
                self.ctx.p = {"docker_restart_after": change["after"]} if "after" in change else {}
                self.assertTrue(all(self.minutes(30)))
                self.assertEqual((self.restarts(), self.measured), (0, 0))
                (self.t / "docker-down.json").unlink()

    def test_one_that_is_as_slow_as_all_else_is_left_for_half_an_hour(self):
        """R14-341: its disk answers after seconds, or the provider gives this server's processors to others: a start takes more of it."""
        self.short = "its disk"
        self.assertTrue(all(self.minutes(29)))
        self.assertEqual(self.restarts(), 0)
        self.assertEqual(self.minutes(2)[-1], None)
        self.assertEqual(self.restarts(), 1)

    def test_somebody_tried_three_times_in_this_minute(self):
        self.minutes(5)
        self.state, self.starts = "failed", [self.clock - 40, self.clock - 25, self.clock - 5]
        self.assertEqual(self.minutes(1), [None])
        self.assertEqual([k["ok"] for n, k in self.events if n == "host.docker_restarted"], [True], "tried once an hour only: not now, and refused")

    def test_systemd_had_given_up_on_it(self):
        self.state = "failed"
        self.minutes(7)
        self.assertEqual(self.restarts(), 1)


class NoNetworks(Daemon):
    """The daemon was started without its own list of networks while containers ran (R14-222). On a real one: poc/install-test-guest.sh."""

    def setUp(self):
        super().setUp()
        self.up, self.nets, self.boxes = True, [], [("c1", "shop-1", "com.docker.compose.project=shop,paas.managed=true"), ("c2", "paas-svc-main", "paas.platform=true,paas.stateful=postgres")]
        links = self.t / "net"
        links.mkdir()
        for n in ("lo", "eth0", "docker0", "br-0123456789ab", "br-ba9876543210", "br-lan", "virbr0"):
            (links / n).touch()
        self.gone, self.rules = [], {"raw": ["-P PREROUTING ACCEPT", "-A PREROUTING -d 172.30.3.3/32 ! -i br-0123456789ab -j DROP", "-A PREROUTING -d 172.30.4.3/32 ! -i br-ba9876543210 -j DROP"],
                                     "nat": ["-A POSTROUTING -s 172.30.3.0/24 ! -o br-0123456789ab -j MASQUERADE", '-A POSTROUTING -o eth0 -m comment --comment "their own" -j MASQUERADE'],
                                     "filter": ["-A FORWARD -j DOCKER-USER"]}
        self.killed, self.busy = "", False
        for m in (mock.patch.object(dockerdown, "LINKS", str(links)), mock.patch.object(dockerdown.shutil, "which", lambda c: c)):
            m.start()
            self.addCleanup(m.stop)

    def run_(self, cmd, **k):
        out = ""
        if cmd[:3] == ["docker", "network", "ls"]:
            out = "".join(f"{n}\t\n" if "--format" in cmd else i + "f" * 52 + "\n" for n, i in self.nets)
        elif cmd[:2] == ["docker", "ps"]:
            out = "".join("\t".join(b) + "\n" for b in self.boxes)
        elif cmd[:2] == ["docker", "stop"]:
            self.ran.append(" ".join(cmd))
            self.boxes = [b for b in self.boxes if b[0] not in cmd]
        elif cmd[0] == "iptables" and cmd[3] == "-S":
            out = "\n".join(self.rules[cmd[2]])
        elif cmd[0] == "iptables":
            self.rules[cmd[2]].remove("-A " + " ".join(cmd[4:]))
        elif cmd[0] == "ip6tables":
            pass
        elif cmd[:3] == ["ip", "link", "delete"]:
            self.gone.append(cmd[3])
        elif cmd[0] == "systemctl":
            self.ran.append(" ".join(cmd))
            if not self.may_start(cmd):
                return types.SimpleNamespace(returncode=1, stdout="", stderr="Start request repeated too quickly.")
            if cmd[1] == "restart" and self.comes_back and not self.boxes:       # with one that runs it makes none
                self.nets = [("bridge", "0" * 12), ("host", "1" * 12), ("none", "2" * 12), ("somebody", "ba9876543210")]
        if self.killed and " ".join(cmd).startswith(self.killed):
            self.killed = ""
            raise KeyboardInterrupt
        return types.SimpleNamespace(returncode=1 if self.busy else 0, stdout="" if self.busy else out, stderr="")

    def test_everything_is_stopped_and_the_daemon_starts_again(self):
        self.assertRegex(self.minutes(1)[0], "^Docker has lost its networks")
        self.assertEqual((self.restarts(), self.events), (0, []), "one look is not enough to stop every container")
        self.assertEqual(self.minutes(1), [None])                              # and the pass goes on, and makes them anew
        self.assertEqual([r for r in self.ran if r != "widen"], ["docker stop c1 c2", "systemctl reset-failed docker.service", "systemctl restart docker.service"])
        (kind, said), = self.events
        self.assertEqual(notify.message({"event": kind, **said})[:2], ("Docker lost its networks: no app could be reached", "Docker and all 2 containers are started again"))
        self.assertEqual(self.gone, ["br-0123456789ab"], "only what Docker made and knows nothing of")
        self.assertEqual({t: [r.split(" ")[-1] for r in rules] for t, rules in self.rules.items()},
                         {"raw": ["ACCEPT", "DROP"], "nat": ["MASQUERADE"], "filter": ["DOCKER-USER"]})
        self.assertIn("br-ba9876543210", self.rules["raw"][1])
        self.assertEqual(self.minutes(3), [None] * 3)
        self.assertFalse((self.t / "docker-networks.json").exists())
        self.assertEqual(self.restarts(), 1)

    def test_somebody_started_it_three_times_in_this_minute(self):
        self.minutes(1)
        self.starts = [self.clock - 40, self.clock - 25, self.clock - 5]
        self.assertEqual(self.minutes(1), [None])
        self.assertEqual([k["ok"] for _, k in self.events], [True], "every container is stopped by then: not now a daemon that stays down")

    def test_what_was_stopped_here_is_no_service_that_does_not_stay_up(self):
        """On a lab server the databases had been started three times in that hour already: they stayed down, and their apps with them."""
        f = self.t / "watchdog.json"
        f.write_text(json.dumps({"_svc": {"orders": [1.0, 2.0, 3.0]}, "_edge": {"first": 1}, "abc": [4.0]}))
        self.minutes(1)
        self.assertEqual(len(json.loads(f.read_text())), 3)
        self.minutes(1)
        self.assertEqual(json.loads(f.read_text()), {"_edge": {"first": 1}, "abc": [4.0]})

    def test_somebody_elses_container_is_not_stopped(self):
        self.boxes.append(("c3", "their-db", "maintainer=paas.example,com.docker.compose.project=x"))
        self.assertTrue(all(self.minutes(30)))
        self.assertEqual((self.restarts(), len(self.boxes)), (0, 3))
        (kind, said), = self.events
        self.assertEqual((kind, said["ok"], said["others"], said["next"]), ("host.docker_networks_lost", False, ["their-db"], "reboot"))
        self.assertRegex(notify.message({"event": kind, **said})[1], "Nothing was stopped.* - `reboot` on the server puts it right$")
        del self.boxes[2]
        self.assertEqual((self.minutes(1), self.restarts(), self.events[1][1]["ok"]), ([None], 1, True), "its owner stopped it: nothing is in the way any more")

    def test_what_the_platform_started_for_a_while_is_its_own(self):
        self.boxes.append(("c3", "paas-drill-orders-1", "paas.drill=true"))
        self.minutes(2)
        self.assertEqual((self.restarts(), self.events[0][1]["ok"]), (1, True))

    def test_a_run_that_was_killed_on_the_way_is_ended_by_the_next(self):
        """What is stopped stays down until the daemon has its networks, and is out of reach until the old rules are gone."""
        for step in ("docker stop", "systemctl restart"):
            self.setUp()
            self.minutes(1)
            self.killed = step
            with self.subTest(step), self.assertRaises(KeyboardInterrupt):
                self.minutes(1)
            self.assertEqual((self.boxes, self.gone), ([], []))
            self.assertEqual(self.minutes(1), [None])
            self.assertEqual((self.restarts(), self.gone, len(self.rules["raw"])), (1, ["br-0123456789ab"], 2))
            self.assertFalse((self.t / "docker-networks.json").exists())

    def test_when_that_does_not_help_it_is_tried_three_times_an_hour(self):
        self.comes_back = False
        self.assertTrue(all(self.minutes(64)))
        self.assertEqual((self.restarts(), self.gone), (6, []))
        self.assertEqual({k["ok"] for _, k in self.events}, {False})
        self.assertEqual(self.events[0][1]["next"], "reboot")

    def test_a_docker_that_cannot_say_has_not_lost_them(self):
        self.busy = True
        self.assertEqual(self.minutes(5), [None] * 5)
        self.assertEqual((self.restarts(), self.events, len(self.boxes)), (0, [], 2))

    def test_networks_that_are_there_are_no_reason(self):
        self.nets = [("none", "2" * 12)]
        self.assertEqual(self.minutes(5), [None] * 5)
        self.assertEqual((self.restarts(), self.events, list(self.t.glob("docker-networks*"))), (0, [], []))


if __name__ == "__main__":
    unittest.main()
