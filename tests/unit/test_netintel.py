"""Network intelligence (pctl/netintel.py): dual-stack parsing and findings, no network access."""
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "pctl"))
import hostfacts  # noqa: E402
import netintel as n  # noqa: E402
import situation  # noqa: E402
import ufwrules  # noqa: E402

UFW = """Status: active

To                         Action      From
--                         ------      ----
Anywhere                   DENY        172.30.0.0/16              # containers -> host
22/tcp                     ALLOW       Anywhere                   # SSH
8443/tcp                   ALLOW       Anywhere
22/tcp (v6)                ALLOW       Anywhere (v6)              # SSH
"""

SS_TCP = """LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))
LISTEN 0 4096 [::]:22 [::]:* users:(("sshd",pid=1,fd=4))
LISTEN 0 4096 127.0.0.1:8080 0.0.0.0:* users:(("systemd",pid=1,fd=50))
LISTEN 0 511 *:8443 *:* users:(("node",pid=9,fd=20))
LISTEN 0 128 [::1]:5432 [::]:* users:(("postgres",pid=7,fd=5))
LISTEN 0 128 [fe80::1%eth0]:9000 [::]:* users:(("x",pid=7,fd=5))
"""

PROBE = n.probe


def snap(fams_up=("4", "6"), ipv6_filtered=True, exposure=None, docker_v6=(), gw_state="REACHABLE", default6=True):
    def fam(f):
        up = f in fams_up
        return {"addresses": [{"addr": "2001:db8::1" if f == "6" else "198.51.100.7", "prefixlen": 128 if f == "6" else 32, "dev": "ens3"}] if up or (f == "6" and not default6) else [],
                "uplink": "ens3", "default_route": {"via": "gw", "dev": "ens3", "onlink": True} if up and (f == "4" or default6) else None,
                "gateway": {"addr": "gw", "state": gw_state, "host_route": True} if up else None, "up": up and (f == "4" or default6)}
    ufw = ufwrules.read(UFW)
    return {"families": {"4": fam("4"), "6": fam("6")}, "stack": "x",
            "firewall": {"ufw_active": True, "ipv6_filtered": ipv6_filtered, "rules": ufw["rules"], "parity_gaps": n.firewall_parity(ufw)},
            "exposure": exposure or [], "docker": {"ipv6_networks": list(docker_v6)}, "resolvers": []}


class Parsing(unittest.TestCase):
    def test_ufw_rules_are_split_by_family(self):
        u = ufwrules.read(UFW)
        self.assertTrue(u["active"])
        fam = [(r["family"], r["to"], r["from"]) for r in u["rules"]]
        self.assertIn(("4", "22/tcp", "Anywhere"), fam)
        self.assertIn(("6", "22/tcp", "Anywhere"), fam)
        self.assertIn(("4", "Anywhere", "172.30.0.0/16"), fam)
        self.assertEqual(u["rules"][1]["comment"], "SSH")

    def test_parity_gap_only_for_family_neutral_rules(self):
        gaps = n.firewall_parity(ufwrules.read(UFW))
        self.assertEqual([(g["rule"], g["only"]) for g in gaps], [("ALLOW IN 8443/tcp", "4")])   # 172.30/16 deny is v4 by nature

    def test_listeners_families_and_loopback(self):
        rows = n.parse_listeners(SS_TCP, "tcp")
        by = {(r["addr"], r["port"]): r for r in rows}
        self.assertEqual(by[("0.0.0.0", 22)]["families"], ["4"])
        self.assertEqual(by[("::", 22)]["families"], ["6"])
        self.assertEqual(by[("*", 8443)]["families"], ["4", "6"])             # dual-stack socket
        self.assertEqual(by[("*", 8443)]["process"], "node")
        self.assertNotIn(("127.0.0.1", 8080), by)
        self.assertNotIn(("::1", 5432), by)
        self.assertFalse(any(r["port"] == 9000 for r in rows))                 # link-local

    def test_exposure_is_bound_x_firewall_x_family(self):
        u = ufwrules.read(UFW)
        rows = n.parse_listeners(SS_TCP, "tcp")
        exp = {r["port"]: r["reachable"] for r in n.exposure(rows, u, True, {"4", "6"}) if r["addr"] == "*"}
        self.assertEqual(exp[8443], ["4"])                                     # allowed for IPv4 only
        exp = {(r["addr"], r["port"]): r["reachable"] for r in n.exposure(rows, u, False, {"4", "6"})}
        self.assertEqual(exp[("*", 8443)], ["4", "6"])                         # IPV6=no: nothing filters v6
        exp = {(r["addr"], r["port"]): r["reachable"] for r in n.exposure(rows, u, True, {"4"})}
        self.assertEqual(exp[("::", 22)], [])                                  # no global IPv6: not reachable

    def test_global_addresses(self):
        self.assertTrue(n.is_global("2606:4700:4700::1111"))
        self.assertFalse(n.is_global("fe80::1"))
        self.assertFalse(n.is_global("172.30.255.2"))
        self.assertFalse(n.is_global("fd00::1"))
        self.assertFalse(n.is_global("not an address"))


class OsMirror(unittest.TestCase):
    def test_os_updates_come_from_the_system_s_own_mirror(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            f = Path(d, "os-release")
            f.write_text('PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nID=debian\nVERSION_ID="12"\n')
            self.assertEqual(n.os_mirror(str(f)), "deb.debian.org")
            f.write_text('ID=ubuntu\nVERSION_ID="24.04"\n')
            self.assertEqual(n.os_mirror(str(f)), "archive.ubuntu.com")
            self.assertEqual(n.os_mirror(str(Path(d, "missing"))), "archive.ubuntu.com")
        self.assertEqual(sum(why == "OS updates" for why in n.DEPENDENCIES.values()), 1)


class Findings(unittest.TestCase):
    def kinds(self, s, probe=None, allowed=None):
        return [f["kind"] for f in n.findings(s, probe, allowed if allowed is not None else {22})]

    def test_healthy_dual_stack_parity_gap_reported(self):
        self.assertEqual(self.kinds(snap()), ["firewall_parity"])

    def test_ipv4_only_is_quiet(self):
        s = snap(fams_up=("4",))
        self.assertEqual([k for k in self.kinds(s) if k != "firewall_parity"], [])
        self.assertNotIn("firewall_parity", self.kinds(s))                     # the missing family is not up

    def test_unfiltered_ipv6_is_critical(self):
        f = n.findings(snap(ipv6_filtered=False), None, {22})
        self.assertEqual(f[0]["kind"], "ipv6_unfiltered")
        self.assertEqual(f[0]["severity"], "critical")

    def test_exposed_listener_outside_allowed_ports(self):
        s = snap(exposure=[{"proto": "tcp", "addr": "*", "port": 5432, "process": "postgres", "reachable": ["6"]}])
        f = [x for x in n.findings(s, None, {22}) if x["kind"] == "exposed_listener"][0]
        self.assertIn("IPv6", f["title"])
        self.assertEqual(f["severity"], "high")

    def test_platform_managed_endpoint_is_exempt_only_for_its_protocol(self):
        wg = {"proto": "udp", "addr": "*", "port": 51820, "process": "", "reachable": ["4", "6"]}
        tcp = {"proto": "tcp", "addr": "*", "port": 51820, "process": "x", "reachable": ["4"]}
        kinds = [x["title"] for x in n.findings(snap(exposure=[wg, tcp]), None, {22}, {("udp", 51820)}) if x["kind"] == "exposed_listener"]
        self.assertEqual(len(kinds), 1)
        self.assertIn("51820/tcp", kinds[0])
        self.assertEqual(len([x for x in n.findings(snap(exposure=[wg]), None, {22}) if x["kind"] == "exposed_listener"]), 1)

    def test_address_without_route_and_dead_gateway(self):
        self.assertIn("no_default_route", self.kinds(snap(default6=False)))
        self.assertIn("gateway_unreachable", self.kinds(snap(gw_state="FAILED")))

    def no_route(self, managed=None, **more):
        s = snap(default6=False)
        s["families"]["6"].update(more)
        return next(f for f in n.findings(s, None, {22}, managed) if f["kind"] == "no_default_route")

    def test_an_address_without_a_route_is_told_as_what_it_is(self):
        """The owner had a mail a day that said programs wait for timeouts: they are refused in 2 ms and use IPv4."""
        f = self.no_route()
        self.assertEqual(f["severity"], "medium")
        self.assertNotIn("timeout", f["detail"])
        self.assertIn("use IPv4: nothing of the platform waits for it", f["detail"])
        self.assertNotIn("command", f)                                  # no gateway is known: none is made up
        self.assertIn("take the IPv6 gateway from the provider's panel", f["next"])
        f = self.no_route(managed={("tcp", 80), ("tcp", 443)})           # visitors come to this server's own address
        self.assertEqual(f["severity"], "high")
        self.assertIn("AAAA", f["detail"])
        s = snap()
        s["families"]["4"].update(default_route=None, up=False)
        f = next(f for f in n.findings(s, None, {22}) if f["kind"] == "no_default_route")
        self.assertEqual((f["severity"], "remove the address" in f["next"]), ("high", False))

    def test_the_way_back_is_named_with_the_gateway_that_is_known(self):
        put = "sudo ip -6 route replace default via 2001:db8:c:2ff:ff:ff:ff:ff dev ens3 onlink"
        file = "/run/systemd/network/10-netplan-ens3.network"
        f = self.no_route(planned={"file": file, "via": "2001:db8:c:2ff:ff:ff:ff:ff"})
        self.assertEqual(f["command"], put)
        self.assertIn(f"{file} asks for one by 2001:db8:c:2ff:ff:ff:ff:ff", f["detail"])
        self.assertIn("after the next start too", f["next"])
        f = self.no_route(planned={"file": file, "via": None}, was={"via": "2001:db8:c:2ff:ff:ff:ff:ff", "until": "2026-12-22T11:45:04Z"})
        self.assertEqual(f["command"], put)
        self.assertIn(f"{file} asks for none; until 2026-12-22T11:45:04Z it was by 2001:db8:c:2ff:ff:ff:ff:ff", f["detail"])
        self.assertIn("lasts until the next start", f["next"])
        self.assertNotIn("command", self.no_route(was={"via": "$(reboot)", "until": "x"}))

    def test_a_gateway_that_was_set_up_and_never_used(self):
        """R15-89: what the live server had: the address, a route to the gateway by itself, and no route through it. The finding said "take the gateway from
        the provider's panel" while it stood in the routing table."""
        own, gw = "2001:db8:c:218::75cd:173e", "2001:db8:c:2ff:ff:ff:ff:ff"
        routes = [{"dst": own, "dev": "eth0", "protocol": "kernel"}, {"dst": gw, "dev": "eth0", "protocol": "static"}, {"dst": "fe80::/64", "dev": "eth0", "protocol": "kernel"},
                  {"dst": "2001:db8:9::1", "dev": "wg0", "protocol": "static"}]
        self.assertEqual(n.lone_neighbour(routes, "eth0", {own}), gw)
        self.assertEqual(n.lone_neighbour([{"dst": f"{gw}/128", "dev": "eth0"}], "eth0", {own}), gw)
        for more in ({"dst": "2001:db8:c::2", "dev": "eth0", "protocol": "static"},):
            self.assertIsNone(n.lone_neighbour([*routes, more], "eth0", {own}), "two: which it is cannot be told")
        for r in ({"dst": "2001:db8:5::/64", "dev": "eth0"}, {"dst": gw, "dev": "eth0", "gateway": "fe80::1"}, {"dst": own, "dev": "eth0"}, {"dst": "fe80::1", "dev": "eth0"}, {}):
            self.assertIsNone(n.lone_neighbour([r], "eth0", {own}), r)
        f = self.no_route(near=gw)
        self.assertEqual(f["command"], f"sudo ip -6 route replace default via {gw} dev ens3 onlink")
        self.assertIn(f"compare {gw} with the IPv6 gateway in the provider's panel", f["next"])
        self.assertIn(f"has a route to one other address by itself, {gw}", f["detail"])
        self.assertIn("lasts until the next start", f["next"])
        self.assertIn("by 2001:db8:1::1", (g := self.no_route(near=gw, was={"via": "2001:db8:1::1", "until": "x"}))["detail"])
        self.assertTrue("2001:db8:1::1" in g["command"] and gw not in g["detail"], "one that is known goes first")
        self.assertNotIn("command", self.no_route(near="$(reboot)"))

    def test_what_the_interface_was_set_up_with_is_read_from_networkd(self):
        unit = ("[Match]\nName=ens3\n\n[Network]\nAddress=2001:db8:c:218::173e/128\n{}\n[Route]\nDestination=203.0.113.0/24\nGateway=198.51.100.1\n\n"
                "[Route]\nDestination=2001:db8:c:2ff:ff:ff:ff:ff/128\nScope=link\n{}")
        link = 'ADMIN_STATE=configured\nNETWORK_FILE=/run/n/ens3.network\nNETWORK_FILE_DROPINS="{}"\nDNS=\n'
        more = "\n[Route]\nDestination=::/0\nGateway=2001:db8:c:2ff:ff:ff:ff:ff\nGatewayOnLink=true\n"
        gw = {"file": "/run/n/ens3.network", "via": "2001:db8:c:2ff:ff:ff:ff:ff"}
        for files, fam, want in (
                ({"f": unit.format("", more)}, "6", gw), ({"f": unit.format("", more)}, "4", {**gw, "via": None}),
                ({"f": unit.format("", "")}, "6", {**gw, "via": None}),
                ({"f": unit.format("Gateway=2001:db8:c:2ff:ff:ff:ff:ff", "")}, "6", gw),
                ({"f": unit.format("", ""), "d": more}, "6", gw), ({}, "6", None)):
            there = {"/sys/class/net/ens3/ifindex": "2\n", f"{n.LINKS}/2": link.format("/etc/n/a.conf" if "d" in files else "") if files else "",
                     "/run/n/ens3.network": files.get("f", ""), "/etc/n/a.conf": files.get("d", "")}
            with self.subTest(files=files, fam=fam), mock.patch.object(n, "_read", lambda f: there.get(f, "")):
                self.assertEqual(n.planned_route(fam, "ens3"), want)

    def test_docker_ipv6_networks(self):
        self.assertIn("docker_ipv6", self.kinds(snap(docker_v6=["appnet"])))

    def test_probe_findings(self):
        pr = {"families": {"4": {"https": {"ok": True}, "dns": [{"server": "a", "ok": True}], "full_size_packets": {"ok": True},
                                 "source_address": "198.51.100.7", "source_is_global": True},
                           "6": {"https": {"ok": False, "error": "timeout"}, "dns": [{"server": "b", "ok": False}],
                                 "full_size_packets": {"ok": False}, "source_address": "fe80::1", "source_is_global": False}}}
        k = self.kinds(snap(), pr)
        self.assertIn("egress_broken", k)
        self.assertIn("dns_unreachable", k)
        self.assertIn("source_address", k)
        self.assertNotIn("pmtu", k)                                            # PMTU only judged when HTTPS works
        sev = {f["kind"]: f["severity"] for f in n.findings(snap(), pr, {22})}
        self.assertEqual(sev["egress_broken"], "high")                         # IPv4 still works: degraded, not down

    def test_the_only_address_is_never_advised_away(self):
        def advice(error, **other):
            pr = {"families": {"4": {"https": {"ok": False, "error": error}}, **other}}
            return next(f["next"] for f in n.findings(snap(), pr, {22}) if f["kind"] == "egress_broken")
        self.assertNotIn("remove the address", advice("timeout"))
        self.assertIn("remove the address", advice("timeout", **{"6": {"https": {"ok": True}, "full_size_packets": {"ok": True}}}))
        self.assertIn("nameservers", advice("gaierror: [Errno -2] Name or service not known"))



class OneAfterTheOther(unittest.TestCase):
    """hostfacts.network_intel: what the timer and `pctl net` make of the looks, and what they tell."""
    OK = {"https": {"ok": True}, "dns": [{"server": "a", "ok": True}], "full_size_packets": {"ok": True}, "source_is_global": True}
    BAD = {**OK, "https": {"ok": False, "error": "timeout"}}

    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.t, self.events, self.probes, self.snap = 1_800_000_000.0, [], [], snap(fams_up=("4",))
        self.answers = {"4": self.OK}
        self.ctx = SimpleNamespace(state=Path(d.name), p={"allowed_public_ports": [22]},
                                   event=lambda name, **k: self.events.append((name, k.get("title"))))
        self.p = SimpleNamespace(now=lambda: self.t, iso=lambda: str(self.t), managed_public=lambda ctx: set(),
                                 write_atomic=lambda f, text: Path(f).write_text(text),
                                 read_json=lambda f, default: json.loads(Path(f).read_text()) if Path(f).exists() else default)
        for name, value in (("snapshot", lambda: self.snap),
                            ("probe", lambda s: self.probes.append(self.t) or {"families": dict(self.answers)})):
            patch = mock.patch.object(n, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def look(self, after=600, **kw):
        self.t += after
        return hostfacts.network_intel(self.p, self.ctx, **kw)

    def test_a_look_without_a_probe_does_not_end_an_outage(self):
        self.answers = {"4": self.BAD}
        self.look()
        r = self.look(5, force=True, probe=False)                 # `pctl net`
        self.assertIn("egress_broken", [x["kind"] for x in r["findings"]])
        self.assertEqual(self.events, [("network.degraded", "Outbound HTTPS over IPv4 fails")])

    def test_an_outage_is_looked_at_again_soon_and_a_healthy_network_once_an_hour(self):
        for _ in range(12):
            self.look()
        self.assertEqual(len(self.probes), 2)
        self.answers = {"4": self.BAD}
        self.look(3600)
        self.answers = {"4": self.OK}
        self.look()
        self.assertEqual([e for e, _ in self.events], ["network.degraded", "network.recovered"])

    def test_the_end_of_one_trouble_is_told_while_another_stays(self):
        self.answers = {"4": self.BAD}
        self.snap = {**self.snap, "exposure": [{"proto": "tcp", "addr": "*", "port": 5432, "process": "postgres", "reachable": ["4"]}]}
        self.look()
        self.answers = {"4": self.OK}
        self.look()
        self.assertEqual([e for e in self.events if e[0] == "network.recovered"], [("network.recovered", "Outbound HTTPS over IPv4 fails")])
        evs = [{"ts": f"2026-12-23T0{i}:00:00Z", "event": e, "title": t} for i, (e, t) in enumerate(self.events)]
        self.assertNotIn("net:v4", situation.onsets(evs))
        self.assertIn("net:v6", situation.onsets([{"ts": "2026-12-23T00:00:00Z", "event": "network.degraded", "title": "Outbound HTTPS over IPv6 fails"}, *evs]))

    def test_the_gateway_that_is_lost_is_kept_for_the_one_who_puts_it_back(self):
        whole = self.snap = snap()
        whole["families"]["6"]["default_route"]["via"] = "2001:db8:c:2ff:ff:ff:ff:ff"
        seen = self.look()["ts"]
        self.snap = snap(default6=False)
        first = self.look()
        self.snap = snap(default6=False)
        for r in (first, self.look()):
            self.assertEqual(r["snapshot"]["families"]["6"]["was"], {"via": "2001:db8:c:2ff:ff:ff:ff:ff", "until": seen})
            self.assertIn("via 2001:db8:c:2ff:ff:ff:ff:ff dev ens3 onlink", next(f for f in r["findings"] if f["kind"] == "no_default_route")["command"])
        self.snap = whole
        self.assertNotIn("was", self.look()["snapshot"]["families"]["6"])

    def test_what_is_only_less_serious_now_has_not_recovered(self):
        self.look()
        f = Path(self.ctx.state, "network.json")
        r = json.loads(f.read_text())
        r["findings"].append({"severity": "high", "kind": "no_default_route", "title": "IPv6 address without a default route"})
        f.write_text(json.dumps(r))
        self.snap = snap(default6=False)
        self.look()
        self.assertNotIn("network.recovered", [e for e, _ in self.events])

    def test_a_new_address_is_probed_by_the_timer_even_after_a_look_by_hand(self):
        self.look()
        self.snap = json.loads(json.dumps(self.snap).replace("198.51.100.7", "198.51.100.8"))
        self.look(5, force=True, probe=False)
        self.look()
        self.assertEqual(len(self.probes), 2)
        self.assertIn("network.changed", [e for e, _ in self.events])

    def test_one_lost_packet_is_no_outage(self):
        with mock.patch.object(n, "_https", side_effect=[{"ok": False, "error": "timeout"}, {"ok": True}]), \
             mock.patch.object(n, "_run", return_value=SimpleNamespace(stdout="", stderr="", returncode=1)), \
             mock.patch.object(n, "_ipj", return_value=[]), mock.patch.object(n.time, "sleep"), \
             mock.patch.object(n, "dependency_families", return_value=[]):
            self.assertTrue(PROBE({**self.snap})["families"]["4"]["https"]["ok"])


class AddressScopes(unittest.TestCase):
    def test_site_local_and_private_are_not_global_but_usable(self):
        import netintel as n
        self.assertFalse(n.is_global("fec0::5054:ff:fe12:3456"))        # QEMU user networking, deprecated site-local
        self.assertTrue(n.is_usable("fec0::5054:ff:fe12:3456"))
        self.assertFalse(n.is_global("10.0.2.15"))
        self.assertTrue(n.is_usable("10.0.2.15"))                       # behind NAT: still how the host reaches the world
        for a in ("127.0.0.1", "::1", "fe80::1", "169.254.1.1", "ff02::1", "::"):
            self.assertFalse(n.is_usable(a), a)
        self.assertTrue(n.is_global("2606:4700:4700::1111") and n.is_usable("2606:4700:4700::1111"))

class GatewayState(unittest.TestCase):
    """A cached FAILED neighbour entry is re-checked with one ping before it is reported."""

    def fake(self, states):
        seq, pings = list(states), []

        def ipj(*args):
            st = seq.pop(0) if len(seq) > 1 else seq[0]
            return [{"dst": "2001:db8::1", "lladdr": "00:05:73:a0:00:01", "state": [st]}, {"dst": "fe80::1", "state": ["FAILED"]}]

        def run(cmd, timeout=10):
            pings.append(cmd)
        return ipj, run, pings

    def test_transient_failure_is_not_reported(self):
        import netintel as n
        ipj, run, pings = self.fake(["FAILED", "REACHABLE"])
        g = n.gateway_state("6", "eth0", "2001:db8::1", ipj, run)
        self.assertEqual((g["state"], g["cached_state"], len(pings)), ("REACHABLE", "FAILED", 1))

    def test_real_failure_stays_failed(self):
        import netintel as n
        ipj, run, pings = self.fake(["FAILED", "FAILED"])
        self.assertEqual(n.gateway_state("6", "eth0", "2001:db8::1", ipj, run)["state"], "FAILED")

    def test_healthy_gateway_is_not_pinged(self):
        import netintel as n
        ipj, run, pings = self.fake(["STALE"])
        g = n.gateway_state("4", "eth0", "2001:db8::1", ipj, run)
        self.assertEqual((g["state"], "cached_state" in g, pings), ("STALE", False, []))


if __name__ == "__main__":
    unittest.main()
