"""Replicas (paas.toml `replicas = N`, docs/replicas.md): the policy, the rendered override, the upstream list, the
edge's routes (direct and through the live files), a canary split over copies, and the memory they reserve."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import canary  # noqa: E402
import pctl  # noqa: E402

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
                self.assertTrue(pctl.replicas_violations({"replicas": bad}))
        self.assertEqual(pctl.replicas_violations({"replicas": 4}), [])
        self.assertEqual(pctl.replicas_violations({}), [])
        self.assertIn("preview", pctl.replicas_violations({"replicas": 2, "preview": True})[0])
        self.assertIn("recreate", pctl.replicas_violations({"replicas": 2, "strategy": "recreate"})[0])
        compose = {"services": {"web": {"volumes": ["data:/data"]}}}
        self.assertIn("volume", pctl.replicas_violations({"replicas": 2}, compose, {"route_service": "web"})[0])
        self.assertEqual(pctl.replicas_violations({"replicas": 1}, compose, {"route_service": "web"}), [])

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
        self.assertEqual(pctl.live_values({"release": OLD, "upstream": "10.0.0.2:3000"}), [("rel", OLD), ("up", "10.0.0.2:3000")])
        self.assertEqual(pctl.live_values({"release": OLD, "upstream": "10.0.0.2:3000,10.0.0.3:3000"}),
                         [("rel", OLD), ("up1", "10.0.0.2:3000"), ("up2", "10.0.0.3:3000"), ("up", "10.0.0.2:3000,10.0.0.3:3000")])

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
                    return r["handle"][-1], r["handle"][0]
                shop, pre = proxy_for("shop.example.com")
                blog, _ = proxy_for("blog.example.com")
                self.assertEqual(len(shop["upstreams"]), 3, live)
                self.assertEqual(shop["load_balancing"]["selection_policy"], {"policy": "least_conn"})
                self.assertIn("passive", shop["health_checks"])
                self.assertEqual(len(blog["upstreams"]), 1)
                self.assertNotIn("health_checks", blog)
                if live:
                    self.assertEqual([u["dial"] for u in shop["upstreams"]], ["{http.vars.paas_up1}", "{http.vars.paas_up2}", "{http.vars.paas_up3}"])
                    self.assertTrue(pre["paas_up3"].endswith("shop.production.up3}"))
                    self.assertNotIn("10.0.0.3", text)
                else:
                    self.assertEqual([u["dial"] for u in shop["upstreams"]], ["10.0.0.2:3000", "10.0.0.3:3000", "10.0.0.4:3000"])

    def test_canary_split_over_copies_keeps_the_share(self):
        r = {"hosts": ["shop.example.com"], "upstream": "10.0.0.2:3000,10.0.0.3:3000,10.0.0.4:3000", "release": OLD,
             "canary": {"upstream": "10.0.0.5:3000,10.0.0.6:3000,10.0.0.7:3000", "release": NEW, "weight": 10, "secret": "s"}}
        forced, split = canary.caddy_routes(r, ["shop.example.com"], {"response": {"set": {"X-Paas-Release": [OLD]}}})
        self.assertEqual(len(forced["handle"][0]["upstreams"]), 3)
        m, proxy = split["handle"]
        self.assertEqual(len(m["mappings"]), 6)
        w = proxy["load_balancing"]["selection_policy"]["fallback"]["weights"]
        self.assertEqual(len(w), 6)
        self.assertAlmostEqual(sum(w[3:]) / sum(w), 0.10)


if __name__ == "__main__":
    unittest.main()
