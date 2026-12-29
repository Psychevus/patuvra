"""The networks of the data services (pctl/svcfence.py, pctl/composefile.py, pctl/making.py): the apps in one of them do not reach each
other (R14-256), each finds its own parts first (R14-257), none keeps the address of the service (R14-258), and none is asked there for a
name from the outside (R14-260). On a real Docker:
tests/realistic/services_apart_e2e.py.
Run: python3 -m unittest discover -s tests/unit -v"""
from __future__ import annotations

import contextlib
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
import composefile  # noqa: E402
import cutoff  # noqa: E402
import making  # noqa: E402
import services  # noqa: E402
import svcfence  # noqa: E402

# `nft -j list table bridge paas_services` of nftables 1.0.9 for LOADED below
LISTING = json.loads('{"nftables": [{"metainfo": {"version": "1.0.9", "release_name": "Old Doc Yak #3", "json_schema_version": 1}}, {"table": {"family": "bridge", "name": "paas_services", "handle": 2}}, {"set": {"family": "bridge", "name": "networks", "table": "paas_services", "type": "ipv4_addr", "handle": 2, "flags": ["interval"], "elem": [{"prefix": {"addr": "172.30.254.0", "len": 24}}, {"prefix": {"addr": "172.30.255.0", "len": 24}}]}}, {"set": {"family": "bridge", "name": "service", "table": "paas_services", "type": "ipv4_addr", "handle": 3, "elem": ["172.30.254.10", "172.30.254.12", "172.30.255.10"]}}, {"set": {"family": "bridge", "name": "same_app", "table": "paas_services", "type": ["ipv4_addr", "ipv4_addr"], "handle": 4, "elem": [{"concat": ["172.30.255.4", "172.30.255.2"]}, {"concat": ["172.30.255.2", "172.30.255.4"]}]}}, {"chain": {"family": "bridge", "table": "paas_services", "name": "forward", "handle": 1, "type": "filter", "hook": "forward", "prio": -200, "policy": "accept"}}, {"rule": {"family": "bridge", "table": "paas_services", "chain": "forward", "handle": 5, "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": "@service"}}, {"accept": null}]}}, {"rule": {"family": "bridge", "table": "paas_services", "chain": "forward", "handle": 6, "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": "@service"}}, {"accept": null}]}}, {"rule": {"family": "bridge", "table": "paas_services", "chain": "forward", "handle": 7, "expr": [{"match": {"op": "==", "left": {"concat": [{"payload": {"protocol": "ip", "field": "saddr"}}, {"payload": {"protocol": "ip", "field": "daddr"}}]}, "right": "@same_app"}}, {"accept": null}]}}, {"rule": {"family": "bridge", "table": "paas_services", "chain": "forward", "handle": 8, "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": "@networks"}}, {"counter": {"packets": 0, "bytes": 0}}, {"drop": null}]}}, {"rule": {"family": "bridge", "table": "paas_services", "chain": "forward", "handle": 9, "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": "@networks"}}, {"counter": {"packets": 0, "bytes": 0}}, {"drop": null}]}}]}')
LOADED = svcfence._Rules((["172.30.254.0/24", "172.30.255.0/24"], ["172.30.254.10", "172.30.254.12", "172.30.255.10"],
                          ["172.30.255.2 . 172.30.255.4", "172.30.255.4 . 172.30.255.2"]))
DB = {"name": "db", "kind": "postgres", "container": "paas-svc-db", "network": "paas-svc-db", "subnet": "172.30.255.0/24", "ip": "172.30.255.10"}
PLANE = {"name": "p", "kind": "supabase", "container": "paas-svc-p", "network": "paas-svc-p", "subnet": "172.30.254.0/24", "ip": "172.30.254.10", "components": ["rest"]}


def container(app: str, env: str, part: str = "web", running: bool = True, **networks) -> dict:
    """`networks`: {its name with _ for -: its address, or (address, gateway, *names)}"""
    nets = {}
    for net, at in networks.items():
        ip, gateway, *names = (at, "") if isinstance(at, str) else at
        nets[net.replace("_", "-") if net.startswith("paas") else net] = {"IPAddress": ip, "Gateway": gateway, "DNSNames": names or [part]}
    return {"Name": f"/{app}-{env}-{part}-1", "State": {"Running": running}, "NetworkSettings": {"Networks": nets},
            "Config": {"Labels": {"paas.managed": "true", "paas.app": app, "paas.env": env, "paas.service": part}}}


class Down(Exception):
    """pctl.PctlError"""


class Net(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.svcs, self.there, self.scripts, self.events, self.logs, self.asked = [DB], [], [], [], [], 0
        self.nft, self.lists = (0, ""), LISTING
        self.ctx = types.SimpleNamespace(run=Path(t.name), event=lambda kind, **k: self.events.append((kind, k)))
        self.p = types.SimpleNamespace(run=self.run_, containers=self.containers, PctlError=Down, redact=lambda s: s, flocked=lambda f: contextlib.nullcontext(),
                                       read_json=lambda f, d=None: json.loads(f.read_text()) if f.exists() else d,
                                       write_atomic=lambda f, s: Path(f).write_text(s), log=lambda *a, **k: self.logs.append((a, k)))
        m = mock.patch.object(services, "all_services", lambda ctx: self.svcs)
        m.start()
        self.addCleanup(m.stop)

    def containers(self, labels, jobs=False):
        self.assertEqual((labels, jobs), (["paas.managed=true"], True), "a job is in the network as well")
        self.asked += 1
        if isinstance(self.there, Exception):
            raise self.there
        return self.there

    def run_(self, cmd, check=True, input=None, timeout=None):
        if cmd == ["nft", "-f", "-"]:
            self.scripts.append(input)
            return subprocess.CompletedProcess(cmd, self.nft[0], "", self.nft[1])
        self.assertEqual(cmd, ["nft", "-j", "list", "table", "bridge", "paas_services"])
        return subprocess.CompletedProcess(cmd, 0 if self.lists else 1, json.dumps(self.lists or ""), "")


class Rules(Net):
    def test_what_the_kernel_is_told(self):
        self.assertEqual(svcfence.script(LOADED), """table bridge paas_services
delete table bridge paas_services
table bridge paas_services {
  set networks { type ipv4_addr; flags interval; elements = { 172.30.254.0/24, 172.30.255.0/24 }; }
  set service { type ipv4_addr; elements = { 172.30.254.10, 172.30.254.12, 172.30.255.10 }; }
  set same_app { type ipv4_addr . ipv4_addr; elements = { 172.30.255.2 . 172.30.255.4, 172.30.255.4 . 172.30.255.2 }; }
  chain forward {
    type filter hook forward priority filter; policy accept;
    ip saddr @service accept
    ip daddr @service accept
    ip saddr . ip daddr @same_app accept
    ip saddr @networks counter drop
    ip daddr @networks counter drop
  }
}
""")
        self.assertIn("  set same_app { type ipv4_addr . ipv4_addr; }\n", svcfence.script(svcfence._Rules((["172.30.255.0/24"], ["172.30.255.10"], []))))

    def test_without_a_data_service_there_is_none(self):
        self.svcs = []
        self.assertEqual(svcfence.wanted(self.p, self.ctx), ([], [], []))
        self.assertEqual((svcfence.script(svcfence.wanted(self.p, self.ctx)), self.asked),
                         ("table bridge paas_services\ndelete table bridge paas_services\n", 0))

    def test_who_may_meet_whom(self):
        """Copies and parts of one environment, and everybody and the service. Not staging and production, nor two apps."""
        self.svcs = [DB, PLANE]
        self.there = [container("shop", "production", paas_svc_db="172.30.255.2", paas_svc_p="172.30.254.2", shop_default="172.18.0.2"),
                      container("shop", "production", "worker", paas_svc_db="172.30.255.4"),
                      container("shop", "staging", paas_svc_db="172.30.255.5"), container("blog", "production", paas_svc_db="172.30.255.6", paas_svc_p="172.30.254.3"),
                      container("shop", "production", "nightly", paas_svc_db=""), container("none", "production", none_default="172.18.0.3")]
        self.assertEqual(svcfence.wanted(self.p, self.ctx),
                         (["172.30.254.0/24", "172.30.255.0/24"], ["172.30.254.10", "172.30.254.12", "172.30.255.10"],
                          ["172.30.255.2 . 172.30.255.4", "172.30.255.4 . 172.30.255.2"]))

    def test_an_app_that_has_the_address_of_the_service_is_not_the_service(self):
        """Docker gives it away while the engine is stopped."""
        self.there = [container("shop", "production", paas_svc_db="172.30.255.10")]
        self.assertEqual(svcfence.wanted(self.p, self.ctx)[1:], ([], []))

    def test_docker_is_not_asked_before_it_runs(self):
        self.there = Down("no answer")
        self.assertEqual((svcfence.wanted(self.p, self.ctx, docker=False), self.asked), ((["172.30.255.0/24"], ["172.30.255.10"], []), 0))


class Keep(Net):
    def test_it_is_loaded_when_something_changed(self):
        keep = lambda **k: (svcfence.keep(self.p, self.ctx, **k), len(self.scripts))  # noqa: E731
        self.assertEqual([keep(), keep()], [(True, 1), (True, 1)])
        self.there = [container("shop", "production", paas_svc_db="172.30.255.2"), container("shop", "production", "worker", paas_svc_db="172.30.255.3")]
        self.assertEqual([keep(), keep()], [(True, 2), (True, 2)])
        self.assertIn("172.30.255.2 . 172.30.255.3", self.scripts[-1])
        self.assertEqual(keep(again=True), (True, 3), "the kernel may have lost it")
        self.svcs = []
        self.assertEqual([keep(), keep()], [(True, 4), (True, 4)])
        self.assertNotIn("chain", self.scripts[3], "with the last service it goes")
        self.assertEqual(self.events, [])

    def test_a_server_without_a_data_service_is_left_alone(self):
        self.svcs = []
        self.assertEqual((svcfence.keep(self.p, self.ctx), self.scripts, [f for f in self.ctx.run.iterdir()]), (True, [], []))

    def test_one_that_cannot_be_loaded_is_said_once_and_tried_again(self):
        self.nft = (1, "Error: Could not process rule: Operation not supported\n")
        self.assertEqual([svcfence.keep(self.p, self.ctx) for _ in range(3)], [False] * 3)
        self.assertEqual(len(self.scripts), 3)
        self.assertEqual(self.events, [("service.fence_failed", {"error": "Error: Could not process rule: Operation not supported", "next": "pctl audit"})])
        self.nft = (1, "")
        self.assertFalse(svcfence.keep(self.p, self.ctx))
        self.assertEqual(self.events[1:], [("service.fence_failed", {"error": "nft does not say why", "next": "pctl audit"})])
        self.nft = (0, "")
        self.assertEqual([svcfence.keep(self.p, self.ctx) for _ in range(2)], [True] * 2)
        self.assertEqual((len(self.scripts), len(self.events)), (5, 2))

    def test_what_was_loaded_before_the_failure_is_still_known(self):
        svcfence.keep(self.p, self.ctx)
        was = json.loads((self.ctx.run / svcfence.LOADED).read_text())
        self.there, self.nft = [container("a", "x", paas_svc_db="172.30.255.2"), container("a", "x", "w", paas_svc_db="172.30.255.3")], (1, "no")
        svcfence.keep(self.p, self.ctx)
        self.assertEqual(json.loads((self.ctx.run / svcfence.LOADED).read_text()), {"rules": was["rules"], "error": "no"})

    def test_one_that_was_taken_out_and_did_not_come_back_is_tried_again(self):
        """The same rules as the last ones, and the kernel has none of them (fwrules)."""
        svcfence.keep(self.p, self.ctx)
        self.nft = (1, "Resource busy")
        self.assertFalse(svcfence.keep(self.p, self.ctx, again=True))
        self.nft = (0, "")
        self.assertEqual([(svcfence.keep(self.p, self.ctx), len(self.scripts)) for _ in range(2)], [(True, 3), (True, 3)])

    def test_a_docker_that_does_not_answer_keeps_no_app_from_running(self):
        self.there = Down("no answer")
        self.assertEqual((svcfence.keep(self.p, self.ctx), self.scripts, len(self.logs)), (False, [], 1))


class Audit(Net):
    def setUp(self):
        super().setUp()
        self.svcs = [DB, PLANE]

    def test_what_is_in_the_kernel_is_read_back(self):
        self.assertEqual(svcfence._in_kernel(self.p), LOADED)
        self.assertIsNone(svcfence.finding(self.p, self.ctx), "the pairs come and go in this very second")

    def test_none_and_another_one_and_half_of_one(self):
        half = json.loads(json.dumps(LISTING))
        rules = [i for i, x in enumerate(half["nftables"]) if "rule" in x]
        cases = {"none": (None, [DB, PLANE]), "half": ({"nftables": [x for i, x in enumerate(half["nftables"]) if i != rules[-1]]}, [DB, PLANE]),
                 "another": (LISTING, [DB]), "not nft's": ({"x": 1}, [DB, PLANE])}
        for name, (self.lists, self.svcs) in cases.items():
            with self.subTest(name):
                f = svcfence.finding(self.p, self.ctx)
                self.assertEqual((f["severity"], f["kind"]), ("high", "services_open"))
                self.assertRegex(f["detail"], "is not loaded: containers of different apps reach each other .* Fix: pctl registry-fence apply")
        (self.ctx.run / svcfence.LOADED).write_text('{"rules": null, "error": "no such family"}')
        self.assertIn("is not loaded (no such family): ", svcfence.finding(self.p, self.ctx)["detail"])

    def test_a_server_without_a_data_service(self):
        self.svcs, self.lists = [], None
        self.assertIsNone(svcfence.finding(self.p, self.ctx))


class Names(unittest.TestCase):
    """Docker looks for a name in the networks of a container one after the other: closed ones after open ones, and by their names (R14-257)."""

    def test_what_the_closed_networks_of_an_app_are_called(self):
        for project, closed, want in (("shop-staging-0123456789ab", True, "0.shop-staging-0123456789ab_default"), ("shop-staging-0123456789ab", False, "shop-staging-0123456789ab_default"),
                                      ("blog-staging-0123456789ab", True, "blog-staging-0123456789ab_default"), ("paas-1-0123456789ab", True, "paas-1-0123456789ab_default")):
            name = composefile.network(project, "default", closed)
            self.assertEqual(name, want)
            self.assertRegex(name, "^[a-zA-Z0-9][a-zA-Z0-9_.-]+$", "Docker takes it")
            self.assertTrue(not closed or name < "paas-svc-a", "asked before that of any data service")

    def test_the_networks_a_container_belongs_in(self):
        """One of a release from before 0.27 is in a network of the plain name: it is where it belongs."""
        def called(there: dict, egress: str = "none", internal: bool = False, bindings=True, net: str = "default") -> str:
            spec = {"project": "shop-staging-0123456789ab", "env_config": {"egress": egress}, "compose": {"networks": {net: {"internal": internal}}},
                    "meta": {"bindings": {"DATABASE_URL": {}} if bindings else {}}}
            return cutoff._called(spec, net, there)
        plain = "shop-staging-0123456789ab_default"
        self.assertEqual([called({}), called({plain: {}}), called({f"0.{plain}": {}})], [f"0.{plain}", plain, f"0.{plain}"])
        self.assertEqual([called({}, egress="open"), called({}, bindings=False), called({}, egress="open", internal=True)], [plain, plain, f"0.{plain}"])

    def test_who_asks_another_app_first(self):
        sealed = lambda *a, **k: container(*a, **{n: (ip, "") if isinstance(ip, str) else ip for n, ip in k.items()})  # noqa: E731
        shop = [sealed("shop", "staging", p, paas_svc_db=(f"172.30.255.{i}", "", p, f"shop-{p}"), **{"shop-staging-1_default": f"172.19.0.{i}", "paas.shop.staging.sealed": f"172.20.0.{i}"})
                for i, p in ((2, "web"), (3, "queue"))]
        other = container("live", "production", paas_svc_db=("172.30.255.4", "", "web", "live-web"), **{"live-production-1_default": ("172.21.0.2", "172.21.0.1")})
        self.assertEqual(svcfence.mixed_up([*shop, other]), {"shop/staging": ("db", ["web"])}, "`queue` is found nowhere else")
        self.assertEqual(svcfence.mixed_up(shop), {}, "nobody else in that network")
        self.assertEqual(svcfence.mixed_up([*shop, {**other, "State": {"Running": False}}]), {})
        for change in ({"0.shop-staging-1_default": "172.19.0.2"}, {"shop-staging-1_default": ("172.19.0.2", "172.19.0.1")}, {"blog-staging-1_default": "172.19.0.2"}, {}):
            mine = [sealed("shop", "staging", p, paas_svc_db=f"172.30.255.{i}", **change) for i, p in ((2, "web"), (3, "queue"))]
            self.assertEqual(svcfence.mixed_up([*mine, other]), {}, change)


class Hostname(unittest.TestCase):
    """Docker answers for a container's `hostname` in each of its networks, and in that of a data service the other apps ask too."""

    def test_the_first_label_is_the_hostname_and_the_rest_the_domain(self):
        for said, host, domain in (("pay.example.org", "pay", "example.org"), ("a.b", "a", "b"), ("pay.example.org.", "pay", "example.org")):
            self.assertEqual(composefile.called({"hostname": said}), {"hostname": host, "domainname": domain})
        for one in ("pay", "", None, "pay."):
            self.assertEqual(composefile.called({"hostname": one}), {}, "as it was")
        self.assertEqual(composefile.called({}), {})

    def test_the_whole_name_is_found_in_the_app_s_own_networks_alone(self):
        web = {"hostname": "pay.example.org", "networks": {"default": {"aliases": ["my-web", "pay.example.org"]}, "inner": None}}
        self.assertEqual([composefile.names(web, n) for n in ("default", "inner")], [["my-web", "pay.example.org"], ["pay.example.org"]])
        self.assertEqual(composefile.names({"hostname": "pay.example.org"}, "default"), ["pay.example.org"])
        self.assertEqual([composefile.names(s, "default") for s in ({}, {"hostname": "pay"}, {"networks": {"default": None}})], [[], [], []])
        import pctl
        import releasespec
        with tempfile.TemporaryDirectory() as t:
            ctx = types.SimpleNamespace(p={}, run=Path(t))
            spec = {"app": "shop", "env": "production", "release": "1" * 64, "project": "shop-production-1", "compose": {"services": {"web": web, "job": {}}, "networks": {"inner": {}}},
                    "env_config": {**pctl.ENV_DEFAULTS, "secrets_for": [], "_env": "production"}, "meta": {"route_service": "web", "bindings": {"DATABASE_URL": {"service": "orders"}}}}
            with mock.patch.object(releasespec, "bound_plane_hosts", lambda ctx, meta: []):
                said = releasespec.render_override(pctl, ctx, spec)["services"]
        self.assertEqual((said["web"]["hostname"], said["web"]["domainname"]), ("pay", "example.org"))
        self.assertEqual(said["web"]["networks"], {"default": {"aliases": ["my-web", "pay.example.org"]}, "inner": {"aliases": ["pay.example.org"]}, "paas_app": {}, "paas_svc_orders": {}})
        self.assertFalse({"hostname", "domainname"} & set(said["job"]))
        self.assertEqual(said["job"]["networks"], {"default": {}, "paas_svc_orders": {}})


class Address(unittest.TestCase):
    """The fixed addresses of a service (R14-258)."""

    def setUp(self):
        self.nets = {"paas-svc-db": {"shop-web-1": ("172.30.255.10", ["shop-web-1", "web"]), "shop-web-2": ("172.30.255.2", ["web"])}}
        self.did = []

    def run_(self, cmd, check=True):
        a, out, rc = cmd[1:], "", 0
        if a[:2] == ["network", "inspect"]:
            rc = int(a[2] not in self.nets)
            out = json.dumps([] if rc else [{"Containers": {n: {"Name": n, "IPv4Address": f"{ip}/24"} for n, (ip, _) in self.nets[a[2]].items()}}])
        elif a[0] == "inspect":
            out = json.dumps([{"NetworkSettings": {"Networks": {net: {"IPAddress": at[a[1]][0], "Aliases": at[a[1]][1]} for net, at in self.nets.items() if a[1] in at}}}])
        else:
            self.did.append(" ".join(a))
        return subprocess.CompletedProcess(cmd, rc, out, "")

    def test_whoever_has_it_makes_way_and_comes_back(self):
        p = types.SimpleNamespace(run=self.run_)
        with making.way(p, "paas-svc-db", {"paas-svc-db": "172.30.255.10", "paas-svc-db-pub": None}):
            self.assertEqual(self.did, ["network disconnect paas-svc-db shop-web-1"])
            self.did.append("start")
        self.assertEqual(self.did[1:], ["start", "network connect --alias shop-web-1 --alias web paas-svc-db shop-web-1"])

    def test_it_comes_back_from_a_start_that_failed(self):
        with self.assertRaises(ValueError), making.way(types.SimpleNamespace(run=self.run_), "paas-svc-db", {"paas-svc-db": "172.30.255.10"}):
            raise ValueError
        self.assertEqual(len(self.did), 2)

    def test_nobody_is_moved_for_nothing(self):
        for name, addresses in (("shop-web-1", {"paas-svc-db": "172.30.255.10"}), ("paas-svc-db", {"paas-svc-db": "172.30.255.11"}), ("paas-svc-db", {"gone": "172.30.255.10"})):
            with making.way(types.SimpleNamespace(run=self.run_), name, addresses):
                pass
        self.assertEqual(self.did, [])

    def test_a_new_network_gives_none_of_them_away(self):
        words = making.subnet("172.30.255.0/24")
        self.assertEqual(words, ["--subnet", "172.30.255.0/24", "--gateway", "172.30.255.1", "--ip-range", "172.30.255.128/25"])
        import ipaddress

        import supabase
        given = ipaddress.ip_network(words[-1])
        svc = {**PLANE, "subnet": "172.30.255.0/24", "ip": "172.30.255.10", "components": list(supabase.COMPONENTS), "public": {"subnet": "172.30.255.0/24", "host": "x"}}
        fixed = [svc["ip"], supabase.public_gw_ip(svc), *(supabase.component_ip(svc, c) for c in supabase.COMPONENTS)]
        self.assertEqual([a for a in fixed if a and ipaddress.ip_address(a) in given], [])

    def test_every_network_of_a_service_is_made_so(self):
        for name in ("services.py", "supabase.py"):
            made = re.findall(r'"network", "create", "--internal".{0,40}', (ROOT / "pctl" / name).read_text())
            self.assertTrue(made)
            self.assertEqual([m for m in made if "*making.subnet(" not in m], [], name)


if __name__ == "__main__":
    unittest.main()
