"""Settings changed from Bridge: a new paas.toml, validated like a deploy, committed and signed only on a standalone
server (otherwise handed over as a file and diff)."""
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
spec = importlib.util.spec_from_file_location("pctl", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pctl)
import appsettings as s  # noqa: E402

PAAS = """name = "shop"          # the shop
route_service = "web"
port = 8080
health_path = "/healthz"

[defaults]
memory = "128m"
cpus = 0.5

[env.production]
hosts = ["shop.example.net"]   # the public name
memory = "256m"

[env.staging]
hosts = ["staging-shop.example.net"]
private = true

[env.staging.variables]
APP_ENV = "staging"
"""
COMPOSE = """services:
  web:
    image: 127.0.0.1:5000/shop@sha256:{d}
    user: "1000:1000"
    read_only: true
    healthcheck:
      test: ["CMD", "true"]
      interval: 15s
""".format(d="a" * 64)


def git(*a, cwd=None):
    return subprocess.run(["git", *a], cwd=cwd, check=True, capture_output=True, text=True,
                          env={**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"}).stdout


class EditText(unittest.TestCase):
    def test_a_change_touches_only_its_lines_and_keeps_comments(self):
        new = s.edit_text(PAAS, "production", {"memory": "512m", "cpus": 1.5, "hosts": ["shop.example.net", "www.example.net"]})
        d = tomllib.loads(new)
        self.assertEqual(d["env"]["production"], {"hosts": ["shop.example.net", "www.example.net"], "memory": "512m", "cpus": 1.5})
        self.assertEqual(d["env"]["staging"], tomllib.loads(PAAS)["env"]["staging"])
        self.assertIn('name = "shop"          # the shop', new)
        self.assertEqual(len(new.splitlines()), len(PAAS.splitlines()) + 1)          # cpus added, nothing else moved

    def test_variables_in_a_table_inline_or_new(self):
        new = s.edit_text(PAAS, "staging", {"variables": {"APP_ENV": "staging", "LOG_LEVEL": "debug"}})
        self.assertEqual(tomllib.loads(new)["env"]["staging"]["variables"], {"APP_ENV": "staging", "LOG_LEVEL": "debug"})
        gone = s.edit_text(PAAS, "staging", {"variables": {}})
        self.assertNotIn("variables", tomllib.loads(gone)["env"]["staging"])
        self.assertNotIn("[env.staging.variables]", gone)
        added = s.edit_text(PAAS, "production", {"variables": {"A_B": 'say "hi" ü'}})
        self.assertEqual(tomllib.loads(added)["env"]["production"]["variables"], {"A_B": 'say "hi" ü'})
        inline = PAAS.replace('memory = "256m"\n', 'memory = "256m"\nvariables = { X = "1" }\n')
        self.assertEqual(tomllib.loads(s.edit_text(inline, "production", {"variables": {"X": "2"}}))["env"]["production"]["variables"],
                         {"X": "2"})

    def test_the_last_variable_of_an_environment_whose_defaults_have_some(self):
        """A table without a line in it is none. Where [defaults] has one, the environment would get those: `{}` says that it has none."""
        given = {"secrets_env": {}}
        self.assertNotIn("secrets_env", tomllib.loads(s.edit_text(PAAS.replace('memory = "256m"\n', 'memory = "256m"\nsecrets_env = { A = "B" }\n'), "production", given))["env"]["production"])
        text = PAAS.replace("[defaults]\n", '[defaults]\nsecrets_env = { A = "B" }\n')
        for own in ("", 'secrets_env = { A = "B" }\n'):
            new = s.edit_text(text.replace('memory = "256m"\n', f'memory = "256m"\n{own}'), "production", given)
            self.assertEqual(tomllib.loads(new)["env"]["production"]["secrets_env"], {}, own)
        new = s.edit_text(text, "production", {"secrets_env": {"web.A": "B", "C": "D"}})
        self.assertEqual(tomllib.loads(new)["env"]["production"]["secrets_env"], {"web.A": "B", "C": "D"}, "a dot is a table to TOML, but in quotes")

    def test_private_and_unknown_environments(self):
        new = s.edit_text(PAAS, "staging", {"private": False})
        self.assertIs(tomllib.loads(new)["env"]["staging"]["private"], False)
        with self.assertRaises(s.SettingsError):
            s.edit_text(PAAS, "qa", {"memory": "1g"})

    def test_a_layout_it_cannot_edit_safely_is_refused_not_guessed(self):
        multi = PAAS.replace('hosts = ["shop.example.net"]   # the public name', 'hosts = [\n  "shop.example.net",\n]')
        with self.assertRaisesRegex(s.SettingsError, "several lines"):
            s.edit_text(multi, "production", {"hosts": ["a.example.net"]})
        dotted = PAAS.replace('[env.staging]\n', '[env.staging]\nvariables.X = "1"\n').replace(
            '\n[env.staging.variables]\nAPP_ENV = "staging"\n', "\n")
        with self.assertRaises(s.SettingsError):
            s.edit_text(dotted, "staging", {"variables": {"Y": "2"}})

    def test_input_is_typed_before_anything_is_written(self):
        c = s.clean(pctl, {"memory": " 1G ", "cpus": "0.25", "hosts": ["A.example.net.", "a.example.net", " "],
                           "private": True, "variables": {"LOG_LEVEL": "info"}})
        self.assertEqual(c, {"memory": "1g", "cpus": 0.25, "hosts": ["a.example.net"], "private": True,
                             "variables": {"LOG_LEVEL": "info"}})
        for bad in ({"image": "x"}, {"memory": "lots"}, {"memory": "1t"}, {"cpus": True}, {"cpus": "nan"}, {"cpus": -1},
                    {"hosts": "a.example.net"}, {"private": "yes"}, {"variables": {"PAAS_APP": "x"}},
                    {"variables": {"A": "line\nbreak"}}, {"variables": {"9TH": "x"}}, {"variables": {"A-B": "x"}}, {"variables": {"a.b": "x"}}, {"strategy": "recreate"}):
            with self.assertRaises(s.SettingsError, msg=bad):
                s.clean(pctl, bad)
        ghost = {"url": "https://blog.example.net", "database__client": "mysql"}                       # refused up to 0.26: capitals alone
        self.assertEqual(s.clean(pctl, {"variables": ghost})["variables"], ghost)


class ProposeAndApply(unittest.TestCase):
    """The whole path on a standalone layout: a bare state repository, its clone as the applied tree, a host signer."""

    def setUp(self):
        if not shutil.which("ssh-keygen"):
            self.skipTest("needs ssh-keygen")
        self.t = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.t, True)
        t = self.t
        origin = t / "state.git"
        git("init", "-q", "--bare", "-b", "main", str(origin))
        seed = t / "seed"
        git("clone", "-q", str(origin), str(seed))
        (seed / "apps" / "shop").mkdir(parents=True)
        (seed / "apps" / "shop" / "paas.toml").write_text(PAAS)
        (seed / "apps" / "shop" / "compose.yaml").write_text(COMPOSE)
        git("add", ".", cwd=seed)
        git("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "seed", cwd=seed)
        git("push", "-q", "origin", "HEAD:main", cwd=seed)
        self.key = t / "signer"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "host", "-f", str(self.key)], check=True)
        conf = t / "p.toml"
        conf.write_text(f'[platform]\nstate_dir = "{t}/state"\nrun_dir = "{t}/run"\ndomain = "example.net"\n'
                        f'repo_url = "{origin}"\nrepo_dir = "{t}/repo"\nrepo_branch = "main"\nmemory_budget = "2g"\nonboarding_local_commit = true\n'
                        '[policy]\nallowed_registries = ["127.0.0.1:5000/"]\n')
        self.ctx = pctl.Ctx(conf)
        self.ctx.run.mkdir(parents=True, exist_ok=True)
        git("clone", "-q", str(origin), str(self.ctx.repo))
        self.origin, self.runs, self.events = origin, [], []
        saved = {k: getattr(pctl, k) for k in ("gitops_status", "build_spec", "status", "run")}
        self.addCleanup(lambda: [setattr(pctl, k, v) for k, v in saved.items()])
        signers = [{"principal": "host@test", "private_key_on_host": str(self.key), "signing_key": str(self.key)}]
        pctl.gitops_status = lambda ctx: {"repo": {"kind": "local path"}, "signers": signers, "reconcile_paused": False}
        pctl.status = lambda ctx: {"host": {"memory_budget": 2 << 30, "committed_app_memory": 512 << 20}, "apps": []}
        real_run = saved["run"]
        pctl.run = lambda args, **k: self.runs.append(args) if args[0] == "systemd-run" else real_run(args, **k)
        self.ctx.event = lambda name, **kw: self.events.append((name, kw))

        def fake_spec(ctx, app, env, repo=None):        # the real one renders compose.yaml with docker: not here
            paas = pctl.load_paas(repo, app)
            envc = pctl.env_config(ctx, paas, env)
            envc["_env"] = env
            compose = {"services": {"web": {"image": "127.0.0.1:5000/shop@sha256:" + "a" * 64, "user": "1000:1000",
                                            "read_only": True, "healthcheck": {"test": ["CMD", "true"], "interval": "15s"}}}}
            v = pctl.check_policy(ctx, app, paas, envc, compose)
            return {"release": pctl.sha256_hex(pctl.canonical({"e": envc})), "compose": compose, "env_config": envc,
                    "violations": v}
        pctl.build_spec = fake_spec

    def test_propose_shows_the_diff_and_checks_with_the_validator(self):
        pr = s.propose(pctl, self.ctx, "shop", "production", {"memory": "512m", "hosts": ["shop.example.net"]})
        self.assertEqual(pr["changes"], {"memory": "512m"})            # unchanged values are not changes
        self.assertTrue(pr["validation"]["ok"], pr["validation"])
        self.assertTrue(pr["redeploys"])
        self.assertIn('-memory = "256m"\n+memory = "512m"', pr["diff"])
        self.assertEqual(pr["mode"], "local-commit")
        self.assertEqual(pr["capacity"]["after"], 512 << 20)
        self.assertTrue(pr["capacity"]["fits"])
        bad = s.propose(pctl, self.ctx, "shop", "production", {"hosts": ["shop.elsewhere.org", "bridge.example.net"]})
        self.assertFalse(bad["validation"]["ok"])
        self.assertTrue(any("outside the allowed domains" in e for e in bad["validation"]["errors"]))
        self.assertTrue(any("reserved" in e for e in bad["validation"]["errors"]))
        self.assertTrue(any("will no longer reach" in r["text"] for r in bad["risks"]))
        self.assertTrue(s.propose(pctl, self.ctx, "shop", "production", {})["nothing"])

    def test_apply_commits_signed_and_starts_reconcile(self):
        cur = s.current(pctl, self.ctx, "shop", "staging")
        self.assertEqual(cur["settings"]["variables"], {"APP_ENV": "staging"})
        self.assertTrue(cur["settings"]["private"])
        r = s.apply(pctl, self.ctx, "shop", "staging", {"private": False, "variables": {"APP_ENV": "qa"}}, cur["base"], "admin")
        check = self.t / "check"
        git("clone", "-q", str(self.origin), str(check))
        d = tomllib.loads((check / "apps" / "shop" / "paas.toml").read_text())
        self.assertEqual(d["env"]["staging"]["variables"], {"APP_ENV": "qa"})
        self.assertIs(d["env"]["staging"]["private"], False)
        self.assertEqual(git("rev-parse", "HEAD", cwd=check).strip(), r["commit"])
        allowed = self.t / "allowed"
        allowed.write_text("host@test " + " ".join(self.key.with_suffix(".pub").read_text().split()[:2]) + "\n")
        v = subprocess.run(["git", "-c", "gpg.format=ssh", "-c", f"gpg.ssh.allowedSignersFile={allowed}", "verify-commit",
                            r["commit"]], cwd=check, capture_output=True, text=True,
                           env={**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"})
        self.assertEqual(v.returncode, 0, v.stderr)
        self.assertIn("shop/staging: private, variables via Bridge by admin", git("log", "-1", "--format=%s", cwd=check))
        self.assertTrue(self.runs and self.runs[-1][0] == "systemd-run" and self.runs[-1][-1] == "reconcile")
        self.assertEqual(self.events[-1][0], "app.settings_changed")
        # the page was opened before this change: the same request again is refused, nothing is committed twice
        with self.assertRaisesRegex(s.SettingsError, "changed since|newer"):
            s.apply(pctl, self.ctx, "shop", "staging", {"memory": "512m"}, cur["base"], "admin")

    def test_only_a_standalone_server_commits_itself(self):
        pctl.gitops_status = lambda ctx: {"repo": {"kind": "remote"}, "signers": [], "reconcile_paused": False}
        pr = s.propose(pctl, self.ctx, "shop", "production", {"memory": "512m"})
        self.assertEqual(pr["mode"], "pull-request")
        self.assertIn('+memory = "512m"', pr["diff"])
        with self.assertRaisesRegex(s.SettingsError, "does not sign"):
            s.apply(pctl, self.ctx, "shop", "production", {"memory": "512m"}, pr["base"], "admin")
        self.assertEqual(self.runs, [])

    def test_more_memory_than_the_server_has_is_refused(self):
        pr = s.propose(pctl, self.ctx, "shop", "production", {"memory": "2g"})
        self.assertFalse(pr["capacity"]["fits"])
        self.assertTrue(any(r["level"] == "high" for r in pr["risks"]))
        with self.assertRaisesRegex(s.SettingsError, "not enough memory"):
            s.apply(pctl, self.ctx, "shop", "production", {"memory": "2g"}, pr["base"], "admin")


if __name__ == "__main__":
    unittest.main()
