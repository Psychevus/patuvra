"""Replicas (paas.toml `replicas = N`, docs/replicas.md): the policy, the rendered override, the upstream list, the
edge's routes (direct and through the live files), a canary split over copies, and the memory they reserve."""
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import canary  # noqa: E402
import lifecycle  # noqa: E402
import manifest  # noqa: E402
import pctl  # noqa: E402
import relfix  # noqa: E402
import routing  # noqa: E402
import transitions  # noqa: E402

OLD, NEW = "a" * 64, "b" * 64


def spec(n=None, **envc):
    e = {**pctl.ENV_DEFAULTS, "secrets_for": [], "_env": "production", **envc}
    if n is not None:
        e["replicas"] = n
    return {"app": "shop", "env": "production", "release": OLD, "project": "shop-production-aaaaaaaaaaaa",
            "env_config": e, "meta": {"route_service": "web", "port": 3000, "health_path": "/"},
            "compose": {"services": {"web": {"image": "x"}, "worker": {"image": "x"}}}}


class Replicas(unittest.TestCase):
    def test_count_and_policy(self):
        self.assertEqual(pctl.replicas({}), 1)
        self.assertEqual(pctl.replicas({"replicas": 3}), 3)
        self.assertNotIn("replicas", pctl.ENV_DEFAULTS)          # apps without it keep their release ids
        for bad in (0, 9, "3", True, 2.5):
            with self.subTest(bad=bad):
                self.assertTrue(manifest.replicas_violations({"replicas": bad}))
        self.assertEqual(manifest.replicas_violations({"replicas": 4}), [])
        self.assertEqual(manifest.replicas_violations({}), [])
        self.assertIn("preview", manifest.replicas_violations({"replicas": 2, "preview": True})[0])
        self.assertIn("recreate", manifest.replicas_violations({"replicas": 2, "strategy": "recreate"})[0])
        compose = {"services": {"web": {"volumes": ["data:/data"]}}}
        self.assertIn("volume", manifest.replicas_violations({"replicas": 2}, compose, {"route_service": "web"})[0])
        self.assertEqual(manifest.replicas_violations({"replicas": 1}, compose, {"route_service": "web"}), [])

    def test_upstreams_and_memory(self):
        self.assertEqual(pctl.upstream_for(spec()), "shop-production-aaaaaaaaaaaa-web-1:3000")
        self.assertEqual(pctl.upstreams(pctl.upstream_for(spec(3))),
                         [f"shop-production-aaaaaaaaaaaa-web-{i}:3000" for i in (1, 2, 3)])
        one = pctl.services_memory(spec()["compose"], spec()["env_config"])
        self.assertEqual(pctl.services_memory(spec(3)["compose"], spec(3)["env_config"]), one * 2)   # 2 services -> 4

    def test_override_scales_only_the_routed_service(self):
        with tempfile.TemporaryDirectory() as t:
            conf = Path(t) / "platform.toml"
            conf.write_text(f'[platform]\nstate_dir = "{t}/s"\nrun_dir = "{t}/r"\ndomain = "example.com"\n')
            ctx = pctl.Ctx(conf)
            ov = pctl.render_override(ctx, spec(3))
            self.assertEqual(ov["services"]["web"]["scale"], 3)
            self.assertNotIn("scale", ov["services"]["worker"])
            self.assertNotIn("scale", pctl.render_override(ctx, spec())["services"]["web"])

    def test_live_files(self):
        self.assertEqual(pctl.live_values({"release": OLD, "upstream": "10.0.0.2:3000"}), [("rel", OLD), ("up1", "10.0.0.2:3000"), ("up", "10.0.0.2:3000")])
        self.assertEqual(pctl.live_values({"release": OLD, "upstream": "10.0.0.2:3000,10.0.0.3:3000"}),
                         [("rel", OLD), ("up1", "10.0.0.2:3000"), ("up2", "10.0.0.3:3000"), ("up", "10.0.0.2:3000,10.0.0.3:3000")])

    def test_the_files_serve_the_configuration_from_before_too(self):
        """They change first, and a refresh of the addresses may come between a new number of copies and its configuration: for a second and a half the
        one copy's file held two addresses in a load test, which nothing can dial, and nobody reached the app."""
        with tempfile.TemporaryDirectory() as t, mock.patch.object(routing, "LIVE_MOUNT", f"{t}/s/caddy/live"):
            conf = Path(t) / "platform.toml"
            conf.write_text(f'[platform]\nstate_dir = "{t}/s"\nrun_dir = "{t}/r"\ndomain = "example.com"\n')
            ctx = pctl.Ctx(conf)
            (ctx.state / "caddy" / "live").mkdir(parents=True, exist_ok=True)
            for was, now in ((1, 2), (2, 1), (1, 4), (4, 2)):
                a, b = ({"shop/production": {"hosts": ["shop.example.com"], "release": OLD, "upstream": ",".join(f"10.0.0.{i}:3000" for i in range(2, 2 + n))}} for n in (was, now))
                routing.write_live(pctl, ctx, a)
                loaded = json.dumps(pctl.render_caddy(ctx, a, live=True))
                routing.write_live(pctl, ctx, b)
                read = [Path(f).read_text() for f in re.findall(r'"dial": "\{file\.([^}]+)\}"', loaded)]
                self.assertEqual(read, [f"10.0.0.{i}:3000" for i in range(2, 2 + was)] * 2, f"{was} to {now}: each of its files is one address, for both parts of the way")

    def test_edge_routes(self):
        with tempfile.TemporaryDirectory() as t:
            conf = Path(t) / "platform.toml"
            conf.write_text(f'[platform]\nstate_dir = "{t}/s"\nrun_dir = "{t}/r"\ndomain = "example.com"\n')
            ctx = pctl.Ctx(conf)
            routes = {"shop/production": {"hosts": ["shop.example.com"], "release": OLD,
                                          "upstream": "10.0.0.2:3000,10.0.0.3:3000,10.0.0.4:3000"},
                      "blog/production": {"hosts": ["blog.example.com"], "release": NEW, "upstream": "10.0.0.9:8080"}}
            for live in (False, True):
                cfg = pctl.render_caddy(ctx, routes, live=live)
                rs = [r for srv in cfg["apps"]["http"]["servers"].values() for r in srv.get("routes", [])]
                text = json.dumps(rs)

                def proxy_for(host):
                    r = next(r for r in rs if r.get("match") and r["match"][0].get("host") == [host])
                    return relfix.ways(r["handle"][-1])
                for shop, blog in zip(proxy_for("shop.example.com"), proxy_for("blog.example.com")):
                    self.assertEqual(shop["load_balancing"]["selection_policy"], {"policy": "least_conn"})
                    self.assertIn("passive", shop["health_checks"])
                    self.assertEqual(blog["upstreams"], [{"dial": "{file./srv/live/blog.production.up1}" if live else "10.0.0.9:8080"}])
                    self.assertNotIn("health_checks", blog)
                    self.assertEqual([u["dial"] for u in shop["upstreams"]],
                                     [f"{{file./srv/live/shop.production.up{i}}}" for i in (1, 2, 3)] if live else
                                     ["10.0.0.2:3000", "10.0.0.3:3000", "10.0.0.4:3000"])
                self.assertEqual("10.0.0.3" in text, not live)

    def test_no_two_apps_share_what_the_proxy_remembers_of_a_copy(self):
        """It remembers a copy that failed, and counts the requests of each, by the text of `dial`. That was the same for every app up to
        0.26: one with two copies that were down took every other app with two copies out (R14-246)."""
        with tempfile.TemporaryDirectory() as t:
            conf = Path(t) / "platform.toml"
            conf.write_text(f'[platform]\nstate_dir = "{t}/s"\nrun_dir = "{t}/r"\ndomain = "example.com"\n')
            keys = ("a-b/c", "a/bc", "shop/production", "shop/staging")
            two = {k: {"hosts": [f"h{i}.example.com"], "release": OLD, "upstream": f"10.0.{i}.2:3000,10.0.{i}.3:3000"} for i, k in enumerate(keys)}
            for live in (True, False):
                srv = pctl.render_caddy(pctl.Ctx(conf), two, live=live)["apps"]["http"]["servers"].values()
                ways = [h for s in srv for r in s["routes"] for h in r["handle"] if h["handler"] == "subroute"]
                for part in (0, 1):
                    dials = [u["dial"] for h in ways for u in relfix.ways(h)[part]["upstreams"]]
                    self.assertEqual((len(dials), len(set(dials))), (8, 8), live)
                self.assertEqual([[p["upstreams"] for p in relfix.ways(h)] for h in ways], [[relfix.ways(h)[0]["upstreams"]] * 2 for h in ways],
                                 "the two parts of one way know the same copies: the first goes by what the second says of them")

    def test_how_a_request_gets_to_its_app(self):
        """One try, then a second part that waits for the app, only for what found nobody there. Up to 0.26 it was one part that sent each GET
        again for five seconds: a request that ends the process ended it six times (R14-247); an app's own end of a connection that
        was kept for two minutes made 502 of a POST (R14-249). On a real proxy: tests/realistic/replicas_e2e.py."""
        with tempfile.TemporaryDirectory() as t:
            conf = Path(t) / "platform.toml"
            conf.write_text(f'[platform]\nstate_dir = "{t}/s"\nrun_dir = "{t}/r"\ndomain = "example.com"\n')
            routes = {"shop/production": {"hosts": ["shop.example.com"], "release": OLD, "upstream": "10.0.0.2:3000,10.0.0.3:3000"},
                      "blog/production": {"hosts": ["blog.example.com"], "release": NEW, "upstream": "10.0.0.9:8080"},
                      "wiki/production": {"hosts": ["wiki.example.com"], "release": OLD, "upstream": "10.0.0.7:8080", "canary": {
                          "upstream": "10.0.0.8:8080", "release": NEW, "weight": 10, "secret": "s"}}}
            cfg = pctl.render_caddy(pctl.Ctx(conf), routes, live=True)
        ways = [h for r in cfg["apps"]["http"]["servers"]["edge"]["routes"] for h in r["handle"] if h["handler"] == "subroute"]
        self.assertEqual((len(ways), json.dumps(cfg).count('"reverse_proxy"')), (4, 8 + 1), "no way to an app but this one, and the one to a new configuration")
        seconds = lambda v: float(v.removesuffix("ms")) / 1000 if v.endswith("ms") else float(v.removesuffix("s"))      # noqa: E731
        for h in ways:
            first, waits = relfix.ways(h)
            self.assertEqual({"try_duration", "retries"} & set(first["load_balancing"]), set(), "the first try is one try")
            self.assertLess(seconds(first["transport"]["keep_alive"]["idle_timeout"]), 2, "gunicorn ends an open connection after two seconds")
            self.assertEqual(waits["transport"]["keep_alive"], {"enabled": False}, "a new connection each time: nothing is sent again unasked")
            self.assertEqual(waits["load_balancing"]["retry_match"], [{"not": [{"path": ["*"]}]}], "matches nothing: what was sent is not sent again")
            self.assertGreaterEqual(seconds(waits["load_balancing"]["try_duration"]), 5)
            for part in (first, waits):                             # the kernel asks a second time after one second
                self.assertGreater(seconds(part["transport"]["dial_timeout"]), 1)
            if "health_checks" in waits:                            # only the part that waits says that a copy takes no connection
                self.assertEqual(first["health_checks"], {"passive": {"max_fails": 1}})
                self.assertLess(seconds(waits["health_checks"]["passive"]["fail_duration"]) + 1, 5)
            failed, rest = h["errors"]["routes"]
            nobody = failed["match"][0]["vars_regexp"]["{http.error.message}"]["pattern"]
            for text, waited in (("dial tcp 172.30.2.4:8080: connect: connection refused", True), ("dial tcp 172.30.2.4:8080: i/o timeout", True),
                                 ("no upstreams available", True), ("EOF", False), ("read tcp 172.30.2.2:4711->172.30.2.4:8080: read: connection reset by peer", False),
                                 ("http: request body too large", False)):
                self.assertEqual(bool(re.search(nobody, text)), waited, text)
            self.assertEqual(rest, {"handle": [{"handler": "error", "error": "{http.error.message}", "status_code": "{http.error.status_code}"}]},
                             "any other failure stays one: without this it would be an empty answer with 200")

    def test_a_canary_with_a_copy_that_stands_in_for_another(self):
        """The proxy refuses a table that has the same address twice; the share of the new release stays what it was."""
        r = {"hosts": ["shop.example.com"], "upstream": "10.0.0.2:3000,10.0.0.2:3000,10.0.0.4:3000", "release": OLD,
             "canary": {"upstream": "10.0.0.5:3000,10.0.0.6:3000,10.0.0.5:3000", "release": NEW, "weight": 10, "secret": "s"}}
        _, split = canary.caddy_routes(r, ["shop.example.com"], {"response": {"set": {"X-Paas-Release": [OLD]}}})
        m, way = split["handle"]
        proxy, _ = relfix.ways(way)
        self.assertEqual([(x["input"].split(":")[0][-1], x["outputs"]) for x in m["mappings"]], [("2", [OLD]), ("4", [OLD]), ("5", [NEW]), ("6", [NEW])])
        w = proxy["load_balancing"]["selection_policy"]["fallback"]["weights"]
        self.assertEqual((len(w), len(proxy["upstreams"])), (4, 4))
        self.assertAlmostEqual(sum(w[2:]) / sum(w), 0.10)

    def test_canary_split_over_copies_keeps_the_share(self):
        r = {"hosts": ["shop.example.com"], "upstream": "10.0.0.2:3000,10.0.0.3:3000,10.0.0.4:3000", "release": OLD,
             "canary": {"upstream": "10.0.0.5:3000,10.0.0.6:3000,10.0.0.7:3000", "release": NEW, "weight": 10, "secret": "s"}}
        forced, split = canary.caddy_routes(r, ["shop.example.com"], {"response": {"set": {"X-Paas-Release": [OLD]}}})
        self.assertEqual([len(part["upstreams"]) for part in relfix.ways(forced["handle"][-1])], [3, 3])
        m, way = split["handle"]
        proxy, _ = relfix.ways(way)
        self.assertEqual(len(m["mappings"]), 6)
        w = proxy["load_balancing"]["selection_policy"]["fallback"]["weights"]
        self.assertEqual(len(w), 6)
        self.assertAlmostEqual(sum(w[3:]) / sum(w), 0.10)


class LostCopies(lifecycle.Sim):
    """Compose makes a container for a missing one under the next number, not the free one. The route went on naming the first ones: a
    copy that came back got no request, and with each of them lost once everybody got 502 from an app that all of it called healthy
    (R14-243)."""

    def setUp(self):
        super().setUp()
        self.release(lifecycle.V1, replicas=2)
        self.deploy(lifecycle.V1)

    def names(self) -> list[str]:
        return sorted(c["Name"].rsplit("-", 2)[1] + "-" + c["Name"].rsplit("-", 1)[1] for c in self.w.containers.values())

    def addresses(self) -> set[str]:
        net = self.pctl.net_name(lifecycle.APP, lifecycle.ENV)
        return {c["NetworkSettings"]["Networks"][net]["IPAddress"] + ":8080" for c in self.w.containers.values() if c["State"]["Running"]}

    def dialed(self, *files: str) -> list[str]:
        live = self.ctx.state / "caddy" / "live" / self.pctl.live_name(f"{lifecycle.APP}/{lifecycle.ENV}")
        return [x for f in files for x in Path(f"{live}.{f}").read_text().strip().split(",")]

    def lose(self, name: str) -> None:
        self.w.containers = {k: c for k, c in self.w.containers.items() if not c["Name"].endswith(name)}

    def test_each_copy_that_came_back_is_reached(self):
        self.assertEqual((self.names(), set(self.dialed("up"))), (["web-1", "web-2"], self.addresses()))
        for gone, then in (("web-1", ["web-2", "web-3"]), ("web-2", ["web-3", "web-4"]), ("web-3", ["web-4", "web-5"])):
            self.lose(gone)
            self.assertIn("revived 1 missing container(s)", " ".join(self.watch()))
            self.assertEqual(self.names(), then)
            for files in (("up",), ("up1", "up2")):                  # what the edge dials, and what this server compares
                self.assertEqual(sorted(self.dialed(*files)), sorted(self.addresses()), f"{gone} was lost, {files}")
            self.assertEqual(self.w.served()[0], 200)
            self.assertEqual(self.watch(), [], "nothing is left to do, and the order of the two stays as it is")

    def test_all_of_them_at_once_come_back_under_their_own_names(self):
        self.w.containers = {}
        self.watch()
        self.assertEqual((self.names(), set(self.dialed("up"))), (["web-1", "web-2"], self.addresses()))

    def test_what_runs_is_left_alone_when_one_is_made_again(self):
        """R14-254. Compose makes a container anew that was made from other settings than the file has now, and after an upgrade of the platform
        that is each of them: the first copy that was lost took the others down with it, once."""
        stay = next(k for k, c in self.w.containers.items() if c["Name"].endswith("web-2"))
        self.w.settings += 1
        self.lose("web-1")
        self.assertIn("revived 1 missing container(s)", " ".join(self.watch()))
        self.assertEqual((self.names(), stay in self.w.containers), (["web-2", "web-3"], True))
        self.w.containers[stay]["State"]["Running"] = False                      # one that does not run is started, as it is
        self.lose("web-3")
        self.watch()
        self.assertEqual((self.names(), self.w.containers[stay]["State"]["Running"]), (["web-2", "web-3"], True))

    def ask(self, *others: tuple) -> str:
        """What the route dials for web-1 and web-2 when web-2 and `others` (number, service, runs) are there."""
        project = self.w.specs[f"shop-production-{lifecycle.V1[:12]}"]["project"]
        self.lose("web-1")
        for n, part, runs in others:
            self.w.make(project, part, lifecycle.V1, n)
            next(reversed(self.w.containers.values()))["State"]["Running"] = runs
        route = {"upstream": f"{project}-web-1:8080,{project}-web-2:8080", "release": lifecycle.V1}
        dialed = self.pctl.with_addresses(self.ctx, {f"{lifecycle.APP}/{lifecycle.ENV}": route})[f"{lifecycle.APP}/{lifecycle.ENV}"]["upstream"]
        by = {c["NetworkSettings"]["Networks"][self.pctl.net_name(lifecycle.APP, lifecycle.ENV)]["IPAddress"]: c["Name"].split("-", 3)[3]
              for c in self.w.containers.values()}
        return ",".join(by.get(u.split(":")[0], "nobody") for u in dialed.split(","))

    def test_one_that_runs_stands_in_before_one_that_does_not(self):
        self.assertEqual(self.ask((3, "web", False), (4, "web", True)), "web-4,web-2")

    def test_the_one_that_came_back_is_asked_while_none_answers_yet(self):
        project = self.w.specs[f"shop-production-{lifecycle.V1[:12]}"]["project"]
        self.w.make(project, "web", lifecycle.V1, 3)
        for c in self.w.containers.values():
            c["State"]["Health"] = {"Status": "starting"}
        self.assertEqual(self.ask(), "web-3,web-2", "the name of the one that is gone leads nowhere")

    def test_an_app_with_one_container_that_came_back_under_another_number(self):
        project = self.w.specs[f"shop-production-{lifecycle.V1[:12]}"]["project"]
        self.lose("web-1")                                           # web-2 is the only one
        key, route = f"{lifecycle.APP}/{lifecycle.ENV}", {"upstream": f"{project}-web-1:8080", "release": lifecycle.V1}
        self.assertEqual({self.pctl.with_addresses(self.ctx, {key: route})[key]["upstream"]}, self.addresses())

    def test_another_service_is_never_taken_for_a_copy(self):
        self.assertEqual(self.ask((1, "web-9", True), (7, "worker", True)), "web-2,web-2", "the copy that is there takes all of them meanwhile")

    def test_docker_that_goes_away_in_between_leaves_the_name(self):
        with mock.patch.object(self.pctl, "containers", side_effect=self.pctl.PctlError("Cannot connect to the Docker daemon")):
            self.assertEqual(self.ask((3, "web", True)), "nobody,web-2")


class WhoAnswers(lifecycle.Sim):
    """A copy that hangs, is stopped or has only just been started went on getting its share of the requests, for good once the watchdog
    had given it up, while the guide promised that new requests go to the others (R14-248)."""

    def setUp(self):
        super().setUp()
        self.release(lifecycle.V1, replicas=3)
        self.deploy(lifecycle.V1)
        self.key = f"{lifecycle.APP}/{lifecycle.ENV}"
        self.up = pctl.upstream_for(self.spec_of(lifecycle.V1))

    def copy(self, n: int) -> dict:
        return next(c for c in self.w.containers.values() if c["Name"].endswith(f"-web-{n}"))

    def asked(self) -> str:
        """The number of the copy that each of the route's three shares goes to; - for a name nobody has."""
        got = self.pctl.with_addresses(self.ctx, {self.key: {"upstream": self.up, "release": lifecycle.V1}})[self.key]["upstream"]
        net = self.pctl.net_name(lifecycle.APP, lifecycle.ENV)
        by = {c["NetworkSettings"]["Networks"].get(net, {}).get("IPAddress"): c["Name"][-1] for c in self.w.containers.values()}
        return "".join(by.get(u.split(":")[0], "-") for u in got.split(","))

    def test_only_those_that_answer(self):
        self.assertEqual(self.asked(), "123")
        ok = self.copy(2)["State"]
        for state in ({**ok, "Health": {"Status": "unhealthy"}}, {**ok, "Health": {"Status": "starting"}}, {**ok, "Restarting": True}, {**ok, "Paused": True},
                      {"Running": False, "Status": "exited"}):
            self.copy(2)["State"] = state
            self.assertEqual(self.asked(), "113", state)
        self.copy(2)["State"] = {**ok, "Health": {"Status": "none"}}                      # its image has no check
        self.assertEqual(self.asked(), "123")
        self.copy(2)["State"] = {k: v for k, v in ok.items() if k != "Health"}
        self.assertEqual(self.asked(), "123")
        self.copy(2)["NetworkSettings"]["Networks"].pop(self.pctl.net_name(lifecycle.APP, lifecycle.ENV))
        self.assertEqual(self.asked(), "113", "healthy, and nobody reaches it")

    def test_the_others_share_what_it_had(self):
        for n in (1, 2):
            self.copy(n)["State"]["Health"] = {"Status": "unhealthy"}
        self.assertEqual(self.asked(), "333")
        self.copy(1)["State"]["Health"] = {"Status": "healthy"}
        self.assertEqual(self.asked(), "113")

    def test_not_one_of_them_has_all_that_the_others_leave(self):
        self.release(lifecycle.V2, replicas=5)
        self.deploy(lifecycle.V2)
        self.up = pctl.upstream_for(self.spec_of(lifecycle.V2))
        self.w.containers = {k: c for k, c in self.w.containers.items() if c["Config"]["Labels"]["paas.release"] == lifecycle.V2}
        for n in (1, 2, 3):
            self.copy(n)["State"]["Running"] = False
        got = self.pctl.with_addresses(self.ctx, {self.key: {"upstream": self.up, "release": lifecycle.V2}})[self.key]["upstream"].split(",")
        self.assertEqual(sorted(map(got.count, set(got))), [2, 3])

    def test_when_none_answers_each_keeps_its_own(self):
        for n in (1, 2, 3):
            self.copy(n)["State"]["Health"] = {"Status": "starting"}
        self.assertEqual(self.asked(), "123", "the proxy tries them until one does")

    def test_one_that_is_about_to_be_stopped(self):
        name = self.copy(1)["Name"].lstrip("/")
        transitions.leave(self.pctl, self.ctx, name)
        self.assertEqual(self.asked(), "223")
        self.t = self.pctl.now()
        with mock.patch.object(self.pctl, "now", lambda: self.t + transitions.LEAVING_S + 1):
            self.assertEqual(self.asked(), "123", "whoever said so was killed")
        transitions.leave(self.pctl, self.ctx, None)
        self.assertEqual(self.asked(), "123")
        (self.ctx.run / transitions.LEAVING).write_text("[1]")
        self.assertEqual(self.asked(), "123")

    def test_an_app_with_one_copy_keeps_its_address_whatever_it_says_of_itself(self):
        self.release(lifecycle.V2)
        self.deploy(lifecycle.V2)
        self.up = pctl.upstream_for(self.spec_of(lifecycle.V2))
        self.container(lifecycle.V2)["State"]["Health"] = {"Status": "unhealthy"}
        got = self.pctl.with_addresses(self.ctx, {self.key: {"upstream": self.up, "release": lifecycle.V2}})[self.key]["upstream"]
        self.assertRegex(got, r"^10\.9\.0\.\d+:8080$")


if __name__ == "__main__":
    unittest.main()
