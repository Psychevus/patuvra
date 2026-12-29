"""Docker's own rules, taken out of the firewall by another program (pctl/fwrules.py, R14-244): with a stand-in for iptables and systemctl
that answers as they do. On a real one: poc/install-test-guest.sh."""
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
import fwrules  # noqa: E402
import intel  # noqa: E402
import lifecycle  # noqa: E402
import notify  # noqa: E402
import svcfence  # noqa: E402
import wgaccess  # noqa: E402

FORWARD = ["-P FORWARD DROP", "-A FORWARD -j DOCKER-USER", "-A FORWARD -j DOCKER-FORWARD", "-A FORWARD -j ufw-before-forward"]
NAT = ["-P PREROUTING ACCEPT", "-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER"]


class Killed(BaseException):
    pass


class Pass(lifecycle.Sim):
    def test_the_watchdog_looks_at_each_pass_and_an_error_in_it_costs_the_apps_nothing(self):
        self.deploy(lifecycle.V1)
        with mock.patch.object(fwrules, "back", return_value=["firewall: gone"]) as asked:
            self.assertEqual((self.watch(2), asked.call_count), (["firewall: gone"] * 2, 2))
        self.w.containers = {}
        with mock.patch.object(fwrules, "back", side_effect=OSError("no iptables")):
            self.assertRegex("; ".join(self.watch()), "^firewall: watchdog error OSError: no iptables; .*revived 1 missing")


class Rules(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.t = Path(t.name)
        self.conf, self.now, self.events, self.ran = {"live-restore": True}, 1_800_000_000.0, [], []
        self.rules = {"filter": list(FORWARD), "nat": list(NAT)}
        self.comes_back, self.nft, self.at_restart, self.starts = True, (0, ""), None, []
        self.p = types.SimpleNamespace(run=self.run_, now=lambda: self.now, iso=lambda: "2027-01-15T08:00:00Z", redact=lambda s: s,
                                       read_json=self.read, write_atomic=lambda f, s: Path(f).write_text(s), fence_registry=lambda ctx: self.ran.append("registry fence"))
        self.ctx = types.SimpleNamespace(state=self.t, event=lambda kind, **k: self.events.append((kind, k)))
        for m in (mock.patch.object(dockerdown, "settings", lambda: self.conf), mock.patch.object(fwrules.shutil, "which", lambda c: c),
                  mock.patch.object(svcfence, "keep", lambda p, ctx, again: self.ran.append(f"the services' fence, again: {again}")),
                  mock.patch.object(wgaccess, "fence_again", lambda p: self.ran.append("the way in's table"))):
            m.start()
            self.addCleanup(m.stop)

    @staticmethod
    def read(f, default=None):
        return json.loads(f.read_text()) if f.exists() else default

    def run_(self, cmd, check=True, **k):
        out, err, code = "", "", 0
        if cmd[0] == "iptables":
            self.assertEqual((cmd[1], cmd[3]), ("-t", "-S"))
            out = "\n".join(self.rules[cmd[2]])
        elif cmd[:2] == ["nft", "list"]:
            code, err = self.nft
        elif cmd == ["systemctl", "reset-failed", "docker.service"]:
            self.starts = []
        elif cmd == ["systemctl", "restart", "docker.service"]:
            self.ran.append("docker")
            self.starts = [*(t for t in self.starts if self.now - t < 60), self.now]
            if self.at_restart:
                self.at_restart()
            if len(self.starts) > 3:       # as Docker's own unit has it: the fourth start within a minute stops the daemon and is refused
                self.rules, code, err = {"filter": ["-P FORWARD DROP"], "nat": ["-P PREROUTING ACCEPT"]}, 1, "Start request repeated too quickly."
            elif self.comes_back:
                self.rules = {"filter": list(FORWARD), "nat": list(NAT)}
        else:
            raise AssertionError(cmd)
        return types.SimpleNamespace(returncode=code, stdout=out, stderr=err)

    def flush(self):                       # iptables -F: the policy stays, and so do the chains
        self.rules = {"filter": ["-P FORWARD DROP"], "nat": list(NAT)}

    def passes(self, n: int, seconds: int = 30) -> list:
        out = []
        for _ in range(n):
            out.append(fwrules.back(self.p, self.ctx))
            self.now += seconds
        return out

    def test_the_daemon_is_started_again_after_two_looks(self):
        self.assertEqual(self.passes(3), [[]] * 3)
        self.assertEqual(list(self.t.iterdir()), [], "nothing is written while nothing is wrong")
        self.flush()
        self.assertEqual(self.passes(1), [["firewall: Docker's own rules are gone from this server's firewall (filter)"]])
        self.assertEqual((self.ran, self.events), ([], []), "a program may take them out and put them back")
        self.assertRegex(self.passes(1)[0][0], "Docker was started again and wrote them$")
        self.assertEqual(self.ran, ["docker", "registry fence", "the services' fence, again: True", "the way in's table"])
        (kind, said), = self.events
        self.assertEqual((kind, said["ok"], said["tables"]), ("host.docker_rules_lost", True, ["filter"]))
        self.assertEqual(notify.message({"event": kind, **said}), ("Docker's own rules were gone from this server's firewall",
                                                                   "Docker was started again and wrote them; the containers went on", "urgent"))
        story, = intel.stories([{"ts": "2027-01-15T08:00:00Z", "event": kind, **said}])
        self.assertEqual((story["tone"], story["subject"]), ("warn", "platform"))
        self.assertEqual((self.passes(5), len(self.events), fwrules.findings(self.p, self.ctx)), ([[]] * 5, 1, []))
        self.now += 3600
        self.passes(1)
        self.assertEqual(list(self.t.iterdir()), [])

    def test_somebody_started_docker_three_times_in_this_minute(self):
        self.flush()
        self.passes(1)
        self.starts = [self.now - 40, self.now - 25, self.now - 5]
        self.assertRegex(self.passes(1)[0][0], "Docker was started again and wrote them$")
        self.assertEqual(([k["ok"] for _, k in self.events], fwrules.findings(self.p, self.ctx)), ([True], []))

    def test_everything_gone_and_forwarding_open(self):
        """nft flush ruleset: the apps answer, and are not kept apart nor let out."""
        self.rules = {"filter": ["-P FORWARD ACCEPT"], "nat": ["-P PREROUTING ACCEPT"]}
        self.assertEqual(fwrules.gone(self.p), ["filter", "nat"])
        self.passes(2)
        self.assertEqual(fwrules.gone(self.p), [])

    def test_when_they_are_not_gone_or_nobody_can_say(self):
        for name, rules in (("a table Docker did not write into yet has no such chain", {"filter": [], "nat": []}),
                            ("its rules are there, others too", {"filter": ["-P FORWARD ACCEPT", "-A FORWARD -s 10.0.0.0/8 -j ACCEPT", *FORWARD[1:]], "nat": list(NAT)})):
            with self.subTest(name):
                self.rules = rules
                self.assertEqual(fwrules.gone(self.p), [])
        self.flush()
        for conf in ({"iptables": False}, {"firewall-backend": "nftables"}):
            with self.subTest(conf=conf):
                self.conf = conf
                self.assertEqual(fwrules.gone(self.p), [])
        self.nft = (1, "Error: No such file or directory\nlist table ip docker-bridges\n")
        self.assertEqual(fwrules.gone(self.p), ["docker-bridges"], "Docker's own nftables tables")
        self.conf = {}
        with mock.patch.object(fwrules.shutil, "which", lambda c: None):
            self.assertEqual(fwrules.gone(self.p), [])

    def test_one_that_takes_them_out_again_and_again_is_left_to_the_owner(self):
        for _ in range(8):
            self.flush()
            self.passes(4, 60)
        self.assertEqual(self.ran.count("docker"), 3)
        self.assertEqual([k["ok"] for _, k in self.events], [True] * 3 + [False], "told once that nothing is done about it any more")
        self.assertRegex(self.events[-1][1]["error"], "started again 3 times within the hour")
        f, = fwrules.findings(self.p, self.ctx)
        self.assertEqual((f["severity"], f["actions"][0]["risk"]), ("critical", "safe"))
        self.now += 3600
        self.passes(2)
        self.assertEqual((self.ran.count("docker"), self.events[-1][1]["ok"], fwrules.findings(self.p, self.ctx)), (4, True, []), "an hour later it is tried again")

    def test_where_the_containers_would_stop_with_the_daemon_only_the_owner_is_told(self):
        self.conf = {}
        self.assertEqual(fwrules.coming_back(self.p, self.ctx), [])
        self.flush()
        self.passes(1)
        self.assertEqual(fwrules.coming_back(self.p, self.ctx), ["filter"], "a deploy waits for the watchdog")
        self.passes(5)
        self.assertEqual(fwrules.coming_back(self.p, self.ctx), [], "and not for a person")
        self.assertEqual((self.ran, len(self.events), self.events[0][1]["ok"], self.events[0][1]["next"]), ([], 1, False, "systemctl restart docker"))
        self.assertIn("live-restore is off", fwrules.findings(self.p, self.ctx)[0]["observations"][1])
        self.rules["filter"] = list(FORWARD)                     # the owner did it
        self.passes(1)
        self.assertEqual((fwrules.findings(self.p, self.ctx), list(self.t.iterdir())), ([], []))

    def test_a_daemon_that_does_not_bring_them_back(self):
        self.comes_back = False
        self.flush()
        self.passes(30)
        self.assertEqual((self.ran.count("docker"), {k["ok"] for _, k in self.events}), (3, {False}))
        self.assertIn("they are not there", self.events[0][1]["error"])

    def test_a_run_that_is_killed_in_the_restart_has_noted_it(self):
        self.flush()
        self.passes(1)

        def dies():
            raise Killed
        self.at_restart = dies
        for _ in range(3):
            with self.assertRaises(Killed):
                self.passes(1)
            self.now += 30
        self.assertEqual(len(self.passes(3)), 3)
        self.assertEqual(self.ran.count("docker"), 3, "no more than three an hour, however they end")


if __name__ == "__main__":
    unittest.main()
