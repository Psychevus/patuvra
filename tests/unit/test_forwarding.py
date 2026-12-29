"""The apps' way out, switched off by a setting for servers without containers (pctl/forwarding.py, R14-325). On a real one, where the kernel's own
switches are: poc/install-test-guest.sh."""
import json
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))

import dockerdown  # noqa: E402
import forwarding  # noqa: E402
import intel  # noqa: E402
import lifecycle  # noqa: E402
import notify  # noqa: E402

NET = "br-0123456789ab"


class Pass(lifecycle.Sim):
    def test_the_watchdog_looks_at_each_pass_and_an_error_in_it_costs_the_apps_nothing(self):
        self.deploy(lifecycle.V1)
        with mock.patch.object(forwarding, "back", return_value=["network: on again"]) as asked:
            self.assertEqual((self.watch(2), asked.call_count), (["network: on again"] * 2, 2))
        self.w.containers = {}
        with mock.patch.object(forwarding, "back", side_effect=OSError("Read-only file system")):
            self.assertRegex("; ".join(self.watch()), "^network: watchdog error OSError: Read-only file system; .*revived 1 missing")

    def test_a_start_of_the_server_looks_before_it_starts_anything(self):
        self.deploy(lifecycle.V1)
        self.w.containers = {}
        there = []
        with mock.patch.object(forwarding, "back", side_effect=lambda p, ctx: there.append(len(self.w.containers))):
            self.pctl.boot(self.ctx)
        self.assertEqual(there, [0])
        with mock.patch.object(forwarding, "back", side_effect=OSError("Read-only file system")):
            self.assertEqual(self.pctl.boot(self.ctx)["failed"], [])


class Units(unittest.TestCase):
    def test_those_that_turn_them_may(self):
        """ProtectKernelTunables: the first form answered "Read-only file system" at each pass, and only on an installed server."""
        for unit in ("paas-watchdog.service", "paas-boot.service"):
            self.assertIn(f"ReadWritePaths={forwarding.IPV4}", (ROOT / "host" / "systemd" / unit).read_text().splitlines(), unit)


class Switches(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.t = Path(t.name)
        self.conf, self.now, self.events = {"live-restore": True}, 1_800_000_000.0, []
        self.p = types.SimpleNamespace(now=lambda: self.now, iso=lambda: "2027-01-15T08:00:00Z", write_atomic=lambda f, s: Path(f).write_text(s),
                                       read_json=lambda f, default=None: json.loads(f.read_text()) if f.exists() else default)
        self.ctx = types.SimpleNamespace(state=self.t / "state", event=lambda kind, **k: self.events.append((kind, k)))
        self.ctx.state.mkdir()
        for name in ("ip_forward", *(f"conf/{n}/forwarding" for n in ("all", "default", "docker0", "eth0", "virbr0", NET))):
            self.write(f"kernel/{name}", "1\n")
        for m in (mock.patch.object(dockerdown, "settings", lambda: self.conf), mock.patch.object(forwarding, "IPV4", self.t / "kernel"),
                  mock.patch.object(forwarding, "USERS", Path(self.write("users", "15000\n"))),
                  mock.patch.object(forwarding, "FOLDERS", tuple(str(self.t / d) for d in ("etc.d", "run.d", "usr.d"))),
                  mock.patch.object(forwarding, "LAST", str(self.t / "sysctl.conf")), mock.patch.object(forwarding, "UFWS", str(self.t / "ufw.conf"))):
            m.start()
            self.addCleanup(m.stop)

    def write(self, name: str, text: str) -> str:
        f = self.t / name
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text)
        return str(f)

    def on(self) -> dict:
        return {str(f.relative_to(self.t / "kernel")): f.read_text().strip() for f in sorted((self.t / "kernel").rglob("*")) if f.is_file()}

    def found(self) -> list:
        return forwarding.findings(self.p, self.ctx)

    def test_a_server_that_lets_no_container_start(self):
        self.write("users", "0\n")
        for self.conf in ({"live-restore": True, "ip-forward": False}, {}):
            f, = self.found()
            self.assertEqual((f["severity"], f["title"], f["actions"][1]["command"]),
                             ("critical", "This server lets no container start", "sysctl -w user.max_user_namespaces=15000"))
        (self.t / "users").unlink()                              # a kernel without them
        self.assertEqual(self.found(), [])

    def test_nothing_is_written_while_all_is_well(self):
        with mock.patch.object(Path, "write_text", side_effect=AssertionError("nothing to write")):
            self.assertEqual(forwarding.back(self.p, self.ctx), [])
        self.assertEqual((self.events, list(self.ctx.state.iterdir()), self.found()), ([], [], []))

    def test_the_servers_switch_is_put_back_at_once_and_told_once_an_hour(self):
        f = self.write("etc.d/99-hardening.conf", "# CIS 3.3.1\nnet.ipv4.ip_forward = 0\nnet.ipv6.conf.all.forwarding = 0\n")
        first, = self.found()
        self.assertEqual((first["severity"], len(first["observations"])), ("low", 1), "said before it happens")
        self.assertIn(f"{f} switches net.ipv4.ip_forward off", first["observations"][0])
        self.assertEqual(first["actions"][0]["command"], f"grep -n forward {f}")
        self.write("kernel/ip_forward", "0\n")
        self.assertRegex(forwarding.back(self.p, self.ctx)[0], r"^network: net\.ipv4\.ip_forward was 0, .*; switched on again$")
        self.assertEqual(set(self.on().values()), {"1"})
        (kind, said), = self.events
        self.assertEqual((kind, said["switches"], said["files"]), ("host.forwarding_off", ["net.ipv4.ip_forward"], [f]))
        self.assertEqual(notify.message({"event": kind, **said})[::2], ("The apps had no way out of this server", "high"))
        story, = intel.stories([{"ts": "2027-01-15T08:00:00Z", "event": kind, **said}])
        self.assertEqual((story["tone"], story["subject"]), ("warn", "platform"))
        self.assertIn(f"{f} says so for each `sysctl --system`.", story["text"])
        for _ in range(3):                                       # a job that does it every ten minutes
            self.now += 600
            self.write("kernel/ip_forward", "0\n")
            self.assertEqual(len(forwarding.back(self.p, self.ctx)), 1, "put back each time")
        self.assertEqual(len(self.events), 1)
        self.now += 1801
        self.write("kernel/ip_forward", "0\n")
        forwarding.back(self.p, self.ctx)
        self.assertEqual((len(self.events), self.found()[0]["severity"]), (2, "medium"))
        self.now += 86401
        self.assertEqual(self.found()[0]["severity"], "low")

    def test_what_the_next_networks_get_and_those_that_got_it_meanwhile(self):
        """The newer guides: with the first switch on all along, Docker's networks made since then hand nothing on."""
        for name in ("default", NET, "eth0", "virbr0"):
            self.write(f"kernel/conf/{name}/forwarding", "0\n")
        self.assertIn("network: net.ipv4.conf.default.forwarding and that of 1 of Docker's networks was 0, ", forwarding.back(self.p, self.ctx)[0])
        self.assertEqual(self.events[0][1]["switches"], ["net.ipv4.conf.default.forwarding", f"net.ipv4.conf.{NET}.forwarding"])
        self.assertEqual({n for n, v in self.on().items() if v == "0"}, {"conf/eth0/forwarding", "conf/virbr0/forwarding"}, "an owner's own interfaces")
        self.assertRegex(self.found()[0]["observations"][0], "^net.ipv4.conf.default.forwarding and that of 1 of .* was 0 at 2027-01-15T08:00:00Z; ")

    def test_a_network_that_goes_at_this_moment(self):
        real = forwarding.safefs.read_text

        def read(f, *a):
            if NET in str(f):
                raise FileNotFoundError(str(f))
            return real(f, *a)
        self.write("kernel/ip_forward", "0\n")
        with mock.patch.object(forwarding.safefs, "read_text", read):
            self.assertEqual(len(forwarding.back(self.p, self.ctx)), 1)

    def test_an_owner_who_told_docker_to_leave_it_and_a_machine_without_the_platform(self):
        self.write("etc.d/99-hardening.conf", "net.ipv4.ip_forward=0\n")
        self.write("kernel/ip_forward", "0\n")
        for self.conf in ({"live-restore": True, "ip-forward": False}, {}):
            with self.subTest(conf=self.conf):
                self.assertEqual((forwarding.back(self.p, self.ctx), self.found(), self.on()["ip_forward"]), ([], [], "0"))

    def test_somebody_did_it_by_hand(self):
        self.write("kernel/ip_forward", "0\n")
        forwarding.back(self.p, self.ctx)
        self.assertEqual((self.events[0][1]["files"], self.found()[0]["actions"][0]["command"]), ([], "grep -n forward -r /etc"))
        self.assertNotIn("sysctl", intel.stories([{"ts": "2027-01-15T08:00:00Z", "event": self.events[0][0], **self.events[0][1]}])[0]["text"])

    def test_the_last_word_counts(self):
        a, b = "net.ipv4.ip_forward", "net.ipv4.conf.default.forwarding"
        for name, files, want in (
                ("nobody says a word", {"etc.d/10.conf": "# net.ipv4.ip_forward = 0\n;net.ipv4.ip_forward=0\nnet.ipv4.ip_forward_use_pmtu = 0\n"}, {}),
                ("another spelling", {"etc.d/10.conf": "-net/ipv4/ip_forward=0\n"}, {a: "etc.d/10.conf"}),
                ("its other name", {"etc.d/10.conf": "net.ipv4.conf.all.forwarding = 0\nnet.ipv4.conf.default.forwarding = 0\n"},
                 {a: "etc.d/10.conf", b: "etc.d/10.conf"}),
                ("a later file takes it back", {"usr.d/10.conf": "net.ipv4.ip_forward=0\n", "etc.d/20.conf": "net.ipv4.ip_forward=1\n"}, {}),
                ("a later file says it", {"etc.d/10.conf": "net.ipv4.ip_forward=1\n", "usr.d/20.conf": "net.ipv4.ip_forward=0\n"}, {a: "usr.d/20.conf"}),
                ("of two with one name the owner's", {"etc.d/10.conf": "net.ipv4.ip_forward=1\n", "usr.d/10.conf": "net.ipv4.ip_forward=0\n"}, {}),
                ("sysctl.conf comes last", {"etc.d/99.conf": "net.ipv4.ip_forward=0\n", "sysctl.conf": "net.ipv4.ip_forward=1\n"}, {}),
                ("ufw's own file, whatever the others say", {"sysctl.conf": "net.ipv4.ip_forward=1\n", "ufw.conf": "net/ipv4/ip_forward=0\n"}, {a: "ufw.conf"}),
                ("and it takes nothing back", {"sysctl.conf": "net.ipv4.ip_forward=0\n", "ufw.conf": "net/ipv4/ip_forward=1\n"}, {a: "sysctl.conf"}),
                ("a file nobody can read", {"etc.d/10.conf": "net.ipv4.ip_forward=0\n", "etc.d/20.conf": None}, {a: "etc.d/10.conf"})):
            with self.subTest(name):
                made = [Path(self.write(f, text)) if text is not None else (self.t / f) for f, text in files.items()]
                for f in made:
                    if not f.exists():
                        f.symlink_to(self.t / "nowhere")
                self.assertEqual(forwarding.says_off(), {k: str(self.t / f) for k, f in want.items()})
                for f in made:
                    f.unlink()


if __name__ == "__main__":
    unittest.main()
