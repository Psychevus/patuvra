"""Server settings from Bridge: a short allow-list of platform.toml keys, typed, bounded, written line by line."""
import importlib.util
import io
import json
import sys
import tempfile
import tomllib
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
spec = importlib.util.spec_from_file_location("pctl", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec)
sys.modules.setdefault("pctl", pctl)
spec.loader.exec_module(pctl)
import serversettings as ss  # noqa: E402

CONF = """[platform]
domain = "example.com"                      # the zone
repo_url = "/srv/state.git"
require_signed_commits = true
memory_budget = "7g"                        # admission control
keep_releases = 5
notify_url = "https://ntfy.sh/private-topic"

[policy]
allowed_registries = ["127.0.0.1:5000/"]
max_memory = "1g"
max_cpus = 2.0
auto_apply_max_risk = 4
"""


class Edit(unittest.TestCase):
    def setUp(self):
        self.orig = ss._mem_total, ss._cpus
        ss._mem_total, ss._cpus = (lambda: 16 << 30), (lambda: 8)

    def tearDown(self):
        ss._mem_total, ss._cpus = self.orig

    def test_only_the_named_keys_change_comments_stay(self):
        pl = ss.plan(pctl, None, CONF, {"memory_budget": "10g", "max_cpus": "4", "keep_releases": 8,
                                        "build_isolation": "container", "instance_name": "Acme hosting"})
        d = tomllib.loads(pl["text"])
        self.assertEqual(d["platform"]["memory_budget"], "10g")
        self.assertEqual(d["policy"]["max_cpus"], 4.0)
        self.assertEqual(d["platform"]["keep_releases"], 8)
        self.assertEqual(d["platform"]["build_isolation"], "container")
        self.assertEqual(d["platform"]["instance_name"], "Acme hosting")
        self.assertEqual(d["platform"]["notify_url"], "https://ntfy.sh/private-topic")
        self.assertIn("# admission control", pl["text"])
        self.assertIn('domain = "example.com"                      # the zone', pl["text"])
        self.assertTrue(any("weaker isolation" in n for n in pl["notes"]))
        self.assertEqual({r["key"] for r in pl["changes"]}, {"memory_budget", "max_cpus", "keep_releases",
                                                             "build_isolation", "instance_name"})

    def test_trust_settings_are_not_reachable(self):
        for key in ("require_signed_commits", "repo_url", "allowed_signers", "allowed_public_ports", "domain",
                    "direct_https", "acme_ca", "allowed_registries", "notify_url", "onboarding_local_commit"):
            with self.assertRaisesRegex(ss.ConfigError, "not changeable here", msg=key):
                ss.plan(pctl, None, CONF, {key: "x"})

    def test_values_are_bounded(self):
        for bad in ({"memory_budget": "100m"}, {"memory_budget": "64g"}, {"memory_budget": "lots"},
                    {"max_memory": "8g"}, {"max_cpus": "16"}, {"max_cpus": True}, {"keep_releases": 1},
                    {"auto_rollback_window": "-1"}, {"auto_apply_max_risk": 13}, {"build_isolation": "docker"},
                    {"instance_name": 'a"b'}, {"instance_name": "x" * 81}, {"build_timeout_min": "1.5"},
                    {"memory_budget": "2g", "max_memory": "3g"}):
            with self.assertRaises(ss.ConfigError, msg=bad):
                ss.plan(pctl, None, CONF, bad)

    def test_nothing_new_is_nothing(self):
        pl = ss.plan(pctl, None, CONF, {"memory_budget": "7g", "keep_releases": "5"})
        self.assertTrue(pl["nothing"])
        self.assertEqual(pl["text"], CONF)

    def test_show_says_where_each_value_comes_from(self):
        r = ss.show(pctl, None, CONF)
        by = {x["key"]: x for x in r["settings"]}
        self.assertTrue(by["memory_budget"]["set_in_file"])
        self.assertFalse(by["build_isolation"]["set_in_file"])
        self.assertEqual(by["build_isolation"]["value"], "vm")
        self.assertEqual(by["build_isolation"]["choices"], ["vm", "container"])
        self.assertEqual(by["max_cpus"]["max"], 8.0)
        self.assertNotIn("notify_url", by)

    def test_cli_writes_the_file_and_records_the_change(self):
        with tempfile.TemporaryDirectory() as t:
            conf = Path(t) / "platform.toml"
            conf.write_text(CONF.replace('[platform]\n', f'[platform]\nstate_dir = "{t}/state"\nrun_dir = "{t}/run"\n'))
            conf.chmod(0o640)
            orig = pctl.CONF_PATH, pctl.caller, pctl.run, pctl.Ctx.__init__.__defaults__
            calls = []
            pctl.CONF_PATH = conf
            pctl.Ctx.__init__.__defaults__ = (conf,)
            pctl.caller = lambda: ("admin", "test")
            pctl.run = lambda args, **k: calls.append(args)
            try:
                out = io.StringIO()
                with redirect_stdout(out):
                    rc = pctl.main(["--json", "config", "set", "keep_releases=9", "build_isolation=container"])
                self.assertIn(rc, (0, None))
                r = json.loads(out.getvalue())
                self.assertEqual({x["key"] for x in r["changed"]}, {"keep_releases", "build_isolation"})
                self.assertEqual(tomllib.loads(conf.read_text())["platform"]["keep_releases"], 9)
                self.assertEqual(conf.stat().st_mode & 0o777, 0o640)
                self.assertTrue(r["setup_unit"].startswith("paas-build-setup-"))
                self.assertEqual(calls[-1][-2:], ["build", "setup"])
                ev = [json.loads(x) for x in (Path(t) / "state" / "events.jsonl").read_text().splitlines()]
                self.assertEqual(ev[-1]["event"], "platform.settings_changed")
                self.assertIn("keep_releases: 5 -> 9", ev[-1]["settings"])
            finally:
                pctl.CONF_PATH, pctl.caller, pctl.run, pctl.Ctx.__init__.__defaults__ = orig


if __name__ == "__main__":
    unittest.main()
