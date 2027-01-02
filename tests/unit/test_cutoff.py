"""An app's container that runs outside of the networks it was made for (pctl/cutoff.py, R14-222); a service's: test_service_revive.
The same on a real Docker: out_of_its_network in poc/install-test-guest.sh."""
import subprocess
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "pctl"))
import cutoff  # noqa: E402
import pctl  # noqa: E402
import services  # noqa: E402

FRONT, OWN = "paas.shop.production", "shop-production-1_default"


class App(unittest.TestCase):
    def setUp(self):
        self.ran, self.made, self.events, self.stopped, self.no_net = [], [], [], set(), ()
        self.ctx = types.SimpleNamespace(event=lambda kind, **kw: self.events.append((kind, kw)))
        for obj, name, new in ((pctl, "run", self.run_), (pctl, "ensure_network", self.make),
                               (services, "load", lambda ctx, name: {"network": f"paas-svc-{name}", "stopped": name in self.stopped, "purging": name == "leaving"} if name != "gone" else None)):
            m = mock.patch.object(obj, name, new)
            m.start()
            self.addCleanup(m.stop)

    def run_(self, cmd, **kw):
        self.ran.append(cmd)
        gone = cmd[:3] == ["docker", "network", "connect"] and cmd[-2] in self.no_net
        return subprocess.CompletedProcess(cmd, int(gone), "", f"Error response from daemon: network {cmd[-2]} not found\n" if gone else "")

    def make(self, ctx, net, labels, internal=False, link=None):
        self.made.append((net, labels, internal))

    def app(self, there, part="web", egress="open", binds=("orders",), parts=None, **state):
        self.ran.clear()
        spec = {"app": "shop", "env": "production", "project": "shop-production-1", "env_config": {"egress": egress},
                "compose": {"services": parts or {"web": {"networks": {"default": None}}}},
                "meta": {"route_service": "web", "bindings": {f"U{n}": {"service": b} for n, b in enumerate(binds)}}}
        c = {"Name": "/shop-1", "Config": {"Labels": {"paas.service": part}},
             "NetworkSettings": {"Networks": {n: {} for n in there}}, "State": {"Running": True, **state}}
        self.said, left = cutoff.app(pctl, self.ctx, spec, [c])
        self.assertEqual(left, [] if ["docker", "rm", "-f", "shop-1"] in self.ran else [c])
        joined = [r for r in self.ran if r[:3] == ["docker", "network", "connect"]]
        self.assertEqual({tuple(r[3:5]) + (r[-1],) for r in joined}, {("--alias", part, "shop-1")} if joined else set())
        return [r[-2] for r in joined]

    def test_what_it_was_made_for(self):
        every = [OWN, "paas-svc-orders", FRONT]
        self.assertEqual(self.app(every), [])
        for net in every:
            self.assertEqual(self.app([n for n in every if n != net]), [net])
        self.assertEqual(self.app([]), sorted(every))
        self.assertEqual(self.app([], part="worker"), sorted(every[:2]), "the proxy sends nobody there")
        self.assertEqual(self.app([OWN], egress="none", binds=()), [FRONT + ".sealed"] if pctl.net_name("shop", "production", "none").endswith(".sealed")
                         else [pctl.net_name("shop", "production", "none")])

    def test_networks_the_app_names_itself(self):
        """Compose names them after the project; only a part that asks for the default one is in it."""
        two = {"web": {"networks": {"default": None, "inner": None}}, "worker": {"networks": {"inner": None}}, "old": {}}
        inner = "shop-production-1_inner"
        self.assertEqual(self.app([FRONT], binds=(), parts=two), [OWN, inner])
        self.assertEqual(self.app([], part="worker", binds=(), parts=two), [inner])
        self.assertEqual(self.app([], part="old", binds=(), parts=two), [OWN])

    def test_the_names_it_had_there(self):
        """Compose gives a part its name in every network, and what the file calls it besides in those of the app alone."""
        web = {"web": {"hostname": "pay.example.org", "networks": {"default": {"aliases": ["my-web"]}}}}
        c = {"Name": "/shop-1", "Config": {"Labels": {"paas.service": "web"}}, "NetworkSettings": {"Networks": {}}, "State": {"Running": True}}
        spec = {"app": "shop", "env": "production", "project": "shop-production-1", "env_config": {}, "compose": {"services": web},
                "meta": {"route_service": "web", "bindings": {"U": {"service": "orders"}}}}
        cutoff.app(pctl, self.ctx, spec, [c])
        self.assertEqual({r[-2]: [w for w in r[3:-2] if w != "--alias"] for r in self.ran},
                         {OWN: ["web", "my-web", "pay.example.org"], "paas-svc-orders": ["web"], FRONT: ["web"]})

    def test_a_network_of_the_release_that_is_gone(self):
        """`docker network prune` after the disconnect. Compose would call one that is made by hand somebody else's."""
        two = {"web": {}, "worker": {}}
        self.no_net = (OWN,)
        self.app([FRONT], binds=(), parts=two)
        self.assertEqual((self.ran[-1], self.said, self.events), (["docker", "rm", "-f", "shop-1"], [f"shop-1: its network {OWN} is gone; both are made anew"], []))
        self.assertEqual((self.app([FRONT], binds=()), self.said), ([OWN], []), "one that is alone is not stopped for it")
        self.assertEqual(self.ran[1:], [])
        self.no_net = ("paas-svc-orders",)
        self.app([FRONT, OWN], parts=two)
        self.assertEqual((len(self.ran), self.said), (1, []), "a data service's own business: svcrevive")

    def test_what_is_not_there_to_go_back_to(self):
        self.stopped.add("orders")
        self.assertEqual(self.app([OWN, FRONT]), [], "a service that is stopped on purpose")
        self.assertEqual(self.app([OWN, FRONT], binds=("gone", "leaving")), [], "one that was deleted, and one that is being deleted")
        for state in ({"Running": False}, {"Restarting": True}):
            self.assertEqual(self.app([], **state), [], "Docker connects it itself when it starts")

    def test_its_network_is_made_when_that_went_too(self):
        self.app([OWN, "paas-svc-orders"], egress="none")
        self.assertEqual(self.made, [(pctl.net_name("shop", "production", "none"), {"paas.app": "shop", "paas.env": "production"}, True)])


if __name__ == "__main__":
    unittest.main()
