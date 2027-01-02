"""A setting this release does not know does nothing, and is said (pctl/knownkeys.py, LEAD-2 of the reassessment). The tables
are held against the sources: a key some module asks for is in them, and every TOML block of the documentation passes."""
import json
import re
import shutil
import sys
import tempfile
import tomllib
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import asroot  # noqa: E402

import builder  # noqa: E402
import canary  # noqa: E402
import cli  # noqa: E402
import doctor  # noqa: E402
import knownkeys as K  # noqa: E402
import pctl  # noqa: E402

GOOD = {"name": "shop", "route_service": "web", "port": 8080, "health_path": "/", "env": {"production": {"hosts": ["shop.example.com"]}}}
SOURCES = {f.name: f.read_text() for f in sorted((ROOT / "pctl").glob("*.py"))}


class Names(unittest.TestCase):
    def test_the_four_of_the_reassessment_are_named_with_what_was_meant(self):
        for typo, meant in {"stratgey": "strategy", "drain_second": "drain_seconds", "secrets_form": "secrets_for", "recvery": "recovery"}.items():
            for where, paas in (("env.production", {**GOOD, "env": {"production": {typo: "x"}}}), ("defaults", {**GOOD, "defaults": {typo: "x"}})):
                with self.subTest(typo, where=where):
                    self.assertEqual(K.app(paas), [f"[{where}] {typo} is not a setting this release knows, so it does nothing; did you mean {meant}?"])

    def test_a_table_with_another_name_and_a_key_in_the_wrong_table(self):
        got = K.app({**GOOD, "environments": {"production": {"recovery": "availability"}}, "strategy": "recreate", "zzz": 1,
                     "backup": {"volume": ["data"]}})
        self.assertEqual(got, [
            "[environments] is not a setting this release knows, so it does nothing; did you mean [env]?",
            "strategy is not a setting this release knows, so it does nothing; it belongs in [env.<environment>]",
            "zzz is not a setting this release knows, so it does nothing",
            "[backup] volume is not a setting this release knows, so it does nothing; did you mean volumes?"])

    def test_a_good_file_and_odd_ones(self):
        self.assertEqual(K.app(GOOD), [])
        for odd in ({}, {"env": 3}, {"env": {"production": 3}}, {"env": [], "defaults": "x", "backup": 7}):
            with self.subTest(str(odd)):
                self.assertEqual(K.app(odd), [])
                self.assertEqual(K.of_env(odd, "production"), [])

    def test_the_server(self):
        self.assertEqual(K.server({"platform": {"repo_url": "x", "keep_release": 3, "max_memory": "4g"}, "policy": {"max_cpu": 2},
                                   "host_dirs": {"photos": {"path": "/srv", "grant": []}}}), [
            "[platform] keep_release is not a setting this release knows, so it does nothing; did you mean keep_releases?",
            "[platform] max_memory is not a setting this release knows, so it does nothing; it belongs in [policy]",
            "[policy] max_cpu is not a setting this release knows, so it does nothing; did you mean max_cpus?",
            "[host_dirs.photos] grant is not a setting this release knows, so it does nothing; did you mean grants?"])

    def test_a_setting_above_every_table_is_said_in_words(self):
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "platform.toml"
            f.write_text('state_dir = "/x"\n[platform]\n')
            with self.assertRaisesRegex(pctl.PctlError, "state_dir stands above every table: settings go under"):
                pctl.Ctx(f)


class AgainstTheSources(unittest.TestCase):
    def asked(self, pattern: str) -> dict[str, str]:
        return {m[1]: name for name, body in SOURCES.items() for m in re.finditer(pattern, body)}

    def test_every_setting_of_the_server_that_is_read_is_known(self):
        asked = {**self.asked(r'\b(?:ctx|self|c)\.p(?:\.get\(|\[|\.setdefault\(|\.pop\()"(\w+)"'),
                 **dict.fromkeys(pctl.DEFAULT_CONF["platform"], "DEFAULT_CONF"), **dict.fromkeys(builder.DEFAULTS, "builder.DEFAULTS"),
                 **self.asked(r'\bconf\.get\("(instance_\w+|organization|domain)"'), **self.asked(r'\("(backup_keep_\w+)", \d+\)')}
        self.assertGreater(len(asked), 70)
        self.assertEqual({k: v for k, v in asked.items() if k not in K.PLATFORM}, {}, "add it to knownkeys.PLATFORM")
        named = "\n".join(v for k, v in SOURCES.items() if k != "knownkeys.py")
        self.assertEqual([k for k in sorted(K.PLATFORM) if f'"{k}"' not in named], [], "no module asks for it any more")

    def test_every_table_of_the_server_that_is_read_is_known(self):
        """[docker_guard] with its bind_roots was read by the guard's service alone, and the doctor told an owner who had set it that it does nothing."""
        guard = re.findall(r'\bconf\.get\("(\w+)"', SOURCES["dockerguard.py"])
        asked = {**self.asked(r'\bctx\.conf(?:\.get\(|\[)"(\w+)"'), **dict.fromkeys(guard, "dockerguard.py"), **dict.fromkeys(pctl.DEFAULT_CONF, "DEFAULT_CONF")}
        self.assertGreater(len(asked), 3)
        self.assertEqual({k: v for k, v in asked.items() if k not in K.SERVER}, {}, "add it to knownkeys.SERVER")
        keys = {m for m in re.findall(r'"docker_guard", \{\}\) or \{\}\)\.get\("(\w+)"', SOURCES["dockerguard.py"])}
        self.assertEqual(keys, K.DOCKER_GUARD)
        self.assertEqual(K.server({"docker_guard": {"bind_roots": ["/srv/photos"]}}), [])
        self.assertEqual(K.server({"docker_guard": {"bind_root": ["/srv/photos"]}}), [
            "[docker_guard] bind_root is not a setting this release knows, so it does nothing; did you mean bind_roots?"])

    def test_every_setting_of_an_environment_that_is_read_is_known(self):
        asked = {**self.asked(r'\benvc(?:\.get\(|\[|\.pop\()"(\w+)"'), **self.asked(r'env_config"\]?\)?(?: or \{\}\))?(?:\.get\(|\[)"(\w+)"'),
                 **dict.fromkeys(pctl.ENV_DEFAULTS, "ENV_DEFAULTS"), **dict.fromkeys(canary.DEFAULTS, "canary.DEFAULTS")}
        self.assertGreater(len(asked), 20)
        self.assertEqual({k: v for k, v in asked.items() if k not in K.ENV | {"_env", "preview"}}, {}, "add it to knownkeys.ENV")

    def test_every_table_of_an_app_and_every_limit_that_is_read_is_known(self):
        asked = self.asked(r'\bpaas(?:\.get\(|\[|\.setdefault\()"(\w+)"')
        self.assertEqual({k: v for k, v in asked.items() if k not in K.APP}, {}, "add it to knownkeys.APP")
        asked = {**self.asked(r'\b(?:policy|pol)(?:\.get\(|\[)"(\w+)"'), **dict.fromkeys(pctl.DEFAULT_CONF["policy"], "DEFAULT_CONF")}
        self.assertEqual({k: v for k, v in asked.items() if k not in K.POLICY | {"id", "subjects"}}, {}, "add it to knownkeys.POLICY")

    def test_every_toml_block_of_the_documentation_and_every_file_we_ship(self):
        seen, bad = 0, []
        blocks = [(f, m[1]) for f in [ROOT / "README.md", *sorted((ROOT / "docs").rglob("*.md"))]
                  for m in re.finditer(r"^```toml\n(.*?)^```", f.read_text(), re.M | re.S)]
        blocks += [(f, f.read_text()) for d in ("host", "examples", "poc") for f in sorted((ROOT / d).rglob("*.toml"))
                   if f.name == "paas.toml" or f.name.startswith("platform.")]
        for f, body in blocks:
            with self.subTest(f"{f.relative_to(ROOT)}: {body[:40]!r}"):
                d = tomllib.loads(body)
                seen += 1
                if set(d) & K.SERVER or set(d) & (K.PLATFORM - K.ENV - K.APP):
                    d = d if set(d) & K.SERVER else {"platform": d}
                    bad += [(str(f), w) for w in K.server(d)]
                elif "previews/" not in body:
                    bad += [(str(f), w) for w in K.app(d if set(d) & K.APP else {"env": {"production": d}})]
        self.assertGreater(seen, 20)
        self.assertEqual(bad, [])


@asroot.asks
class WhereItIsSaid(unittest.TestCase):
    def setUp(self):
        self.t = Path(tempfile.mkdtemp(prefix="keys-"))
        self.addCleanup(shutil.rmtree, self.t, True)
        app = self.t / "git/repo/apps/shop"
        app.mkdir(parents=True)
        (app / "paas.toml").write_text('name = "shop"\nroute_service = "web"\nport = 8080\nhealth_path = "/"\n[env.production]\n'
                                       'hosts = ["shop.example.com"]\nrecvery = "availability"\n[env.staging]\nhosts = ["s.example.com"]\n')
        conf = self.t / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{self.t}/state"\nrun_dir = "{self.t}/run"\ngit_dir = "{self.t}/git"\nbuild_dir = "{self.t}/build"\nkeep_release = 9\n')
        self.ctx = pctl.Ctx(conf)
        for m in (mock.patch.object(pctl, "build_spec", lambda ctx, app, env, repo=None: {"release": "ab" * 32, "violations": []}),
                  mock.patch("holds.decision", return_value={"action": "wait", "kind": "unchanged", "serving": None, "why": "", "next": None})):
            m.start()
            self.addCleanup(m.stop)

    SAID = "[env.production] recvery is not a setting this release knows, so it does nothing; did you mean recovery?"

    def test_validate_names_it_for_the_environment_it_concerns_and_still_passes(self):
        out = []
        with mock.patch.object(cli, "pctl", pctl), mock.patch.object(pctl, "Ctx", return_value=self.ctx), \
             mock.patch("builtins.print", side_effect=lambda *a, **k: out.append(a[0])):
            self.assertEqual(cli.main(["validate", "shop"]), 0)
        got = json.loads("\n".join(out))
        self.assertEqual(got["production"]["warnings"], [self.SAID])
        self.assertNotIn("warnings", got["staging"])

    def test_plan_and_the_doctor(self):
        self.assertEqual(pctl.cmd_plan_data(self.ctx, "shop", "production")["warnings"], [f"shop: {self.SAID}"])
        self.assertNotIn("warnings", pctl.cmd_plan_data(self.ctx, "shop", "staging"))
        got = {f["subject"]: f for f in K.findings(pctl, self.ctx)}
        self.assertEqual(got["shop"]["title"], "A setting of shop does nothing")
        self.assertEqual(got["shop"]["observations"], [self.SAID])
        self.assertIn("keep_releases", got["platform"]["observations"][0])
        self.assertIn("the names of the settings", [w for w, _ in doctor.CHECKS])
        (self.t / "git/repo/apps/shop/paas.toml").write_text("not = = toml")
        self.assertEqual([f["subject"] for f in K.findings(pctl, self.ctx)], ["platform"], "reconcile says that one")


if __name__ == "__main__":
    unittest.main()
