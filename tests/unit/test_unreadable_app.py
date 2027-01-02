"""One app whose paas.toml is of no use: the others go on, and it is said for as long as it is so (R14-62). Found by the
release gate: a table written twice took Bridge's Deployments page down for every app, and `pctl explain` ended in a traceback."""
import copy
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "pctl"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import autodeploy  # noqa: E402
import doctor  # noqa: E402
import envstate  # noqa: E402
import knownkeys  # noqa: E402
import pctl  # noqa: E402
import test_holds as base  # noqa: E402

GOOD = base.MANIFEST + base.DELIVERY
TWICE = GOOD + '\n[migration]\nkind = "none"\n[migration]\nkind = "irreversible"\n'
USELESS = {"a table twice": TWICE.encode(), "not UTF-8": GOOD.encode() + b'x = "\xff"\n', "nested": GOOD.encode() + b"x = " + b"[" * 4000 + b"]" * 4000,
           "cut off": GOOD.encode()[:-9], "env is a number": b'env = 1\n' + GOOD.split("[env.production]")[0].encode(),
           "a host that is no list": GOOD.replace('["shop.example.com"]', '"shop.example.com"').encode()}


class OneBadApp(base.Server):
    def setUp(self):
        super().setUp()
        self.ctx.p["build_dir"] = str(self.ctx.state.parent / "builds")
        other = self.ctx.repo / "apps" / "blog"
        other.mkdir()
        (other / "paas.toml").write_text(GOOD.replace('"shop"', '"blog"'))
        (other / "compose.yaml").write_text(f"services:\n  web:\n    image: {base.OLD}\n")
        pctl.reconcile(self.ctx)
        self.assertTrue(self.ctx.active("shop", "production") and self.ctx.active("blog", "production"))
        for app in ("shop", "blog"):
            autodeploy.save_record(pctl, self.ctx, app, {"state": "live"})

    def spoil(self, raw: bytes = TWICE.encode()):
        (self.app / "paas.toml").write_bytes(raw)

    def found(self):
        r = types.SimpleNamespace(p=pctl, ctx=self.ctx, out=[])
        r.say = lambda sev, title, obs, *a, **k: r.out.append({"severity": sev, "title": title, "observations": obs})
        doctor._unreadable(r, None, None)
        return r.out

    def test_whoever_reads_it_gets_the_error_that_names_app_and_place(self):
        for what, raw in USELESS.items():
            with self.subTest(what):
                self.spoil(raw)
                with self.assertRaisesRegex(pctl.PctlError, "^shop: paas.toml"):
                    pctl.load_paas(self.ctx.repo, "shop")
        self.spoil()
        with self.assertRaisesRegex(pctl.PctlError, r"not valid TOML: .*line \d+"):
            pctl.load_paas(self.ctx.repo, "shop")

    def test_the_deployments_page_shows_the_other_apps_and_this_one(self):
        for what, raw in USELESS.items():
            with self.subTest(what):
                self.spoil(raw)
                rows = {r["app"]: r for r in autodeploy.status(pctl, self.ctx)["apps"]}
                self.assertEqual((rows["shop"]["state"], rows["blog"]["state"]), ("config-error", "live"))
                self.assertIn("paas.toml", rows["shop"]["detail"])

    def test_push_to_deploy_goes_on_for_the_other_apps(self):
        """The whole run ended in the traceback, every minute, for every app of the server."""
        for what, raw in USELESS.items():
            with self.subTest(what):
                self.spoil(raw)
                asked = []
                with mock.patch.object(autodeploy, "check_app", lambda p, c, app, cfg, **k: asked.append(app) or {"app": app, "state": "live"}), \
                        mock.patch.object(autodeploy, "_sync", lambda *a: "0" * 40):
                    out = autodeploy.run(pctl, self.ctx)
                self.assertEqual(asked, ["blog"])
                (bad,) = [t for t in out["targets"] if t["app"] == "shop"]
                self.assertEqual(bad["state"], "config-error")
                self.assertIn("paas.toml", bad["detail"])

    def test_explain_answers(self):
        self.spoil()
        with mock.patch.object(pctl, "build_spec", lambda ctx, app, env: pctl.load_paas(ctx.repo, app)):
            got = envstate.now(pctl, self.ctx, "shop", "production")
        self.assertIn("not valid TOML", str(got))
        self.assertIn("pctl validate shop", str(got))

    def test_it_is_said_on_every_pass_and_gone_when_it_is_right_again(self):
        serving = self.ctx.active("shop", "production")["release"]
        self.spoil()
        for n in range(3):                                                       # said once, and then nothing said it any more
            res = pctl.reconcile(self.ctx)
            self.assertEqual([len(res["failed"]), len(res["standing"])], [1, 0] if n == 0 else [0, 1])
            dec = pctl.read_json(self.ctx.state / "last_reconcile.json")["decisions"]
            self.assertEqual({k for k, d in dec.items() if d["kind"] == "unreadable"}, {"shop/production", "shop/staging"})
            self.assertEqual(dec["shop/production"]["serving"], serving)
            self.assertEqual({f["title"] for f in self.found()}, {f"shop/{e}: the desired state in Git cannot be applied" for e in ("production", "staging")})
            self.assertFalse(res["orphans"])
        self.assertEqual((res["failed"] + res["standing"])[0].count("shop: "), 1)
        self.assertEqual(len([e for e in self.events if e[0] == "deploy.failed"]), 2)   # one event for each environment, not one a pass
        self.assertEqual(self.ctx.active("shop", "production")["release"], serving)
        self.spoil(GOOD.encode())
        self.assertFalse(pctl.reconcile(self.ctx)["failed"])
        self.assertFalse(self.found())

    def test_an_environment_taken_out_with_the_repair_leaves_no_old_finding(self):
        self.spoil()
        pctl.reconcile(self.ctx)
        self.spoil(GOOD.replace('[env.staging]\nhosts = ["staging.example.com"]\n', "").replace('"staging", ', "").encode())
        res = pctl.reconcile(self.ctx)
        self.assertIn("shop/staging: still running", " ".join(res["orphans"]))
        self.assertFalse(self.found())

    def test_one_that_serves_nothing_is_said_too(self):
        d = self.ctx.repo / "apps" / "new"
        d.mkdir()
        (d / "paas.toml").write_text("name = \n")
        (f,) = self.found()
        self.assertEqual(f["title"], "new: its files in Git cannot be applied")
        self.assertIn("line 1", f["observations"][0])


class Shapes(unittest.TestCase):
    def test_a_slip_in_platform_toml_is_named_with_its_line(self):
        """Every command ended in a traceback."""
        import subprocess
        import tempfile
        with tempfile.TemporaryDirectory() as t:
            f = Path(t) / "platform.toml"
            f.write_text('[platform]\ndomain = "example.com\n')
            code = ("import sys; from pathlib import Path; sys.path.insert(0, sys.argv[1]); import pctl; "
                    "pctl.caller = lambda: ('admin', 'root'); pctl.Ctx.__init__.__defaults__ = (Path(sys.argv[2]),); sys.exit(pctl.main(['status']))")
            r = subprocess.run([sys.executable, "-B", "-c", code, str(Path(pctl.__file__).parent), str(f)], capture_output=True, text=True)
        self.assertEqual(r.returncode, 1, r.stderr[-300:])
        self.assertNotIn("Traceback", r.stderr)
        self.assertRegex(r.stderr, r"platform\.toml is not valid TOML: .*line 2")

    def test_every_setting_of_the_wrong_kind_is_a_named_error_or_a_violation(self):
        """Over the real build_spec: none of the readers may be the first to notice."""
        import json
        import tempfile

        def text(v):
            if isinstance(v, dict):
                return "{" + ", ".join(f"{k} = {text(x)}" for k, x in v.items()) + "}"
            return "[" + ", ".join(map(text, v)) + "]" if isinstance(v, list) else json.dumps(v)
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        conf = Path(t.name) / "platform.toml"                    # the defaults make /run/paas on the machine that runs this
        conf.write_text(f'[platform]\nrun_dir = "{t.name}/run"\n')
        ctx = pctl.Ctx(conf)
        ctx.repo, ctx.state, ctx.run = (Path(t.name) / x for x in ("repo", "state", "run"))
        app = ctx.repo / "apps" / "shop"
        app.mkdir(parents=True)
        comp = {"services": {"web": {"image": base.OLD}}}
        good = {"name": "shop", "route_service": "web", "port": 8080, "health_path": "/", "env": {"production": {"hosts": ["a.example.com"]}}}
        kinds = [1, 1.5, "x", True, [], [1], ["x"], [{"a": 1}], {}, {"a": 1}, {"a": {"b": 1}}]
        tries = [({**good, k: v}, k) for k in sorted(knownkeys.APP) for v in kinds]
        tries += [({**good, "env": {"production": v}}, "env.production") for v in kinds] + [({**good, "backup": {"volumes": v}}, "backup.volumes") for v in kinds]
        for k in sorted(knownkeys.ENV):
            tries += [(m, k) for v in kinds for m in ({**good, "env": {"production": {**good["env"]["production"], k: v}}}, {**good, "defaults": {k: v}})]
        built = 0
        with mock.patch.object(pctl, "normalize_compose", lambda *a, **k: copy.deepcopy(comp)):
            for doc, where in tries:
                (app / "paas.toml").write_text("".join(f"{k} = {text(v)}\n" for k, v in doc.items()))
                try:
                    pctl.build_spec(ctx, "shop", "production")
                    built += 1
                except pctl.PctlError:
                    pass
                except Exception as e:  # noqa: BLE001 - what the test is about
                    self.fail(f"{where} = {doc.get(where)!r}: {type(e).__name__}: {e}")
        self.assertGreater(built, 100)                                           # the check does not simply refuse everything

    def test_what_worked_before_works(self):
        ok = {"route_service": "web", "env": {"production": {"secrets_for": "web", "hosts": ["a.example.com"]}}, "defaults": {"secrets_for": ["web"]}}
        self.assertIsNone(knownkeys.misshapen(ok))
        self.assertEqual(knownkeys.misshapen({"env": {"production": 1}}), "env.production must be a table")
        self.assertEqual(knownkeys.misshapen({"defaults": {"hosts": "a"}}), "defaults.hosts must be a list")

    def test_a_broken_preview_file_does_not_stop_production(self):
        calls = []
        with mock.patch.object(pctl, "load_paas", lambda *a: {"env": {}}), mock.patch.object(pctl, "list_previews", lambda *a: calls.append(a) or {}), \
                mock.patch.object(pctl, "env_config", side_effect=pctl.PctlError("far enough")):
            for env, asks in (("production", 0), ("pr-7", 1)):
                with self.subTest(env), self.assertRaises(pctl.PctlError):
                    calls.clear()
                    pctl.build_spec(types.SimpleNamespace(repo=Path("/nowhere")), "shop", env)
                self.assertEqual(len(calls), asks)


if __name__ == "__main__":
    unittest.main()
