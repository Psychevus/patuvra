"""One public name, one owner: every review says so before the deploy does (docs/domains.md)."""
import contextlib
import io
import json
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import asroot  # noqa: E402

import appsettings  # noqa: E402
import cli  # noqa: E402
import composeimport  # noqa: E402
import diagnose  # noqa: E402
import envclone  # noqa: E402
import hostclaims  # noqa: E402
import mcpremote  # noqa: E402
import onboarding  # noqa: E402
import pctl  # noqa: E402
import publicname  # noqa: E402
import services  # noqa: E402
import weblogin  # noqa: E402

PAAS = 'name = "{0}"\nroute_service = "web"\nport = 8080\nhealth_path = "/"\n'
COMPOSE = "services:\n  web:\n    image: 127.0.0.1:5000/shop@sha256:" + "a" * 64 + "\n"


@asroot.asks
class OneOwner(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.d = Path(tmp.name)
        (self.d / "p.toml").write_text(f'[platform]\nstate_dir = "{self.d}/state"\nrun_dir = "{self.d}/run"\nrepo_dir = "{self.d}/repo"\ndomain = "example.net"\n'
                                       '[policy]\nallowed_registries = ["127.0.0.1:5000/"]\n')
        self.ctx = pctl.Ctx(self.d / "p.toml")
        self.app("shop", production=["shop.example.net"], staging=["shop-staging.example.net"])
        self.app("blog", production=["Blog.example.net"], old=(["old.example.net"], "enabled = false\n"), preview=[])
        self.app("broken", text="name = [")
        (self.d / "state/mcp").mkdir(parents=True)
        (self.d / "state/mcp/remote.json").write_text(json.dumps({"enabled": True, "host": "mcp.example.net"}))
        self.web = {"enabled": True, "host": "panel.example.net"}
        for p in (mock.patch.object(weblogin, "load", side_effect=lambda: dict(self.web)),
                  mock.patch.object(pctl, "normalize_compose", side_effect=lambda d: {"services": {"web": {
                      "image": "127.0.0.1:5000/shop@sha256:" + "a" * 64, "user": "10001:10001", "healthcheck": {"test": ["CMD", "true"]}}}}),
                  mock.patch.object(pctl, "plane_routes", return_value=[{"service": "data", "host": "api-data.example.net"}])):
            p.start(); self.addCleanup(p.stop)

    def app(self, name, text=None, **envs):
        d = self.d / "repo/apps" / name; d.mkdir(parents=True, exist_ok=True)
        for e, h in envs.items():
            hosts, more = h if isinstance(h, tuple) else (h, "")
            text = (text or PAAS.format(name)) + f"[env.{e}]\n" + (f"hosts = {json.dumps(hosts)}\n" if e != "preview" else "") + more
        (d / "paas.toml").write_text(text); (d / "compose.yaml").write_text(COMPOSE)

    def test_each_name_and_whose_it_is(self):
        for host, who in (("shop.example.net", "shop/production"), ("blog.example.net", "blog/production"), ("BLOG.example.net", "blog/production"),
                          ("mcp.example.net", "the remote MCP address"), ("panel.example.net", "Bridge's web sign-in"),
                          ("api-data.example.net", "the service data"), ("old.example.net", None), ("new.example.net", None)):
            with self.subTest(host):
                self.assertEqual(hostclaims.owner(pctl, self.ctx, host), who)
                said = hostclaims.refusals(pctl, self.ctx, "shop", "qa", [host])
                self.assertEqual(said, [f"host {host!r} already belongs to {who}: a name has one owner"] if who else [])
        self.assertIsNone(hostclaims.owner(pctl, self.ctx, "panel.example.net", but="Bridge's web sign-in"))
        self.assertEqual(hostclaims.refusals(pctl, self.ctx, "shop", "production", ["shop.example.net"]), [], "its own")
        self.web = {"enabled": False, "host": "panel.example.net"}
        self.assertIsNone(hostclaims.owner(pctl, self.ctx, "panel.example.net"), "switched off")

    def test_a_clone_and_a_setting_are_told_before_they_are_committed(self):
        pr = envclone.propose(pctl, self.ctx, "shop", "staging", "qa", hosts=["blog.example.net"])
        self.assertFalse(pr["validation"]["ok"])
        self.assertIn("belongs to blog/production", pr["validation"]["errors"][0])
        self.assertTrue(envclone.propose(pctl, self.ctx, "shop", "staging", "qa")["validation"]["ok"])
        pr = appsettings.propose(pctl, self.ctx, "shop", "staging", {"hosts": ["shop.example.net"]})
        self.assertIn("belongs to shop/production", " ".join(pr["validation"]["errors"]))
        self.assertTrue(appsettings.propose(pctl, self.ctx, "shop", "staging", {"memory": "300m"})["validation"]["ok"])

    def test_a_launch_and_an_import(self):
        files = {"apps/new/paas.toml": PAAS.format("new") + '[env.production]\nhosts = ["blog.example.net"]\n[env.staging]\nhosts = ["blog.example.net"]\n',
                 "apps/new/compose.yaml": COMPOSE}
        got = composeimport.validate(pctl, self.ctx, {"files": files, "name": "new", "environments": ["production"]})
        self.assertIn("production: host 'blog.example.net' already belongs to", " ".join(got["errors"]))
        one = types.SimpleNamespace(pctl=pctl, ctx=self.ctx, name="new", envs=["production", "staging"],
                                    hosts={"production": ["a.example.net"], "staging": ["blog.example.net"]})
        got = next(c for c in vars(onboarding).values() if isinstance(c, type) and hasattr(c, "validation")).validation(one, files)
        self.assertEqual([e for e in got["errors"] if "blog.example.net" in e and e.startswith("staging")], got["errors"])
        self.assertFalse(got["ok"])

    def test_validate_says_what_the_deploy_will_refuse(self):
        self.app("shop", production=["shop.example.net"], staging=["shop-staging.example.net"], qa=["shop-staging.example.net"])
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(cli, "pctl", pctl), mock.patch.object(pctl, "Ctx", return_value=self.ctx), \
             contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main(["validate", "shop"])
        res = json.loads(out.getvalue())
        self.assertEqual((rc, res["production"]["violations"]), (1, []))
        self.assertIn("belongs to shop/staging", res["qa"]["violations"][0])
        self.assertIn("belongs to shop/qa", res["staging"]["violations"][0])
        # a checkout is judged by itself
        self.assertEqual(hostclaims.refusals(pctl, self.ctx, "x", "production", ["blog.example.net"], repo=self.d / "nothing", alone=True), [])

    def test_a_service_and_bridges_own_names_do_not_take_an_apps(self):
        with self.assertRaisesRegex(services.ServiceError, "already belongs to blog/production"):
            services._own_name(pctl, self.ctx, "data", {"public": {"host": "blog.example.net"}})
        services._own_name(pctl, self.ctx, "data", {"public": {"host": "api-data.example.net"}})
        services._own_name(pctl, self.ctx, "data", {})
        with self.assertRaisesRegex(mcpremote.McpError, "already belongs to blog/production"):
            mcpremote.configure(pctl, self.ctx, enabled=True, host_name="blog.example.net", bridge="https://bridge.example.net", role=None, who="t")
        self.assertEqual(json.loads((self.d / "state/mcp/remote.json").read_text())["host"], "mcp.example.net")
        with mock.patch.object(weblogin, "save") as kept, self.assertRaisesRegex(pctl.PctlError, "already belongs to shop/production"):
            publicname.access_web(pctl, self.ctx, types.SimpleNamespace(name="host", host="shop.example.net", role=None), "t")
        kept.assert_not_called()

    def test_the_explanation_reads_as_a_sentence(self):
        got = diagnose.of_record({"result": "blocked", "reasons": ["host(s) ['x.example.net'] already owned by shop/qa", "no digest"], "release": "a" * 64}, "shop", "qa2")
        self.assertEqual(got["class"], "policy")
        self.assertIn("already owned by shop/qa; no digest", str(got["evidence"]))


if __name__ == "__main__":
    unittest.main()
