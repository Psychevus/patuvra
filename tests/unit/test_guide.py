"""Getting started (pctl/guide.py): the order of the steps and the one next action, from recorded facts.
Run: python3 -m unittest discover -s tests/unit -v"""
import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
spec = importlib.util.spec_from_file_location("pctl", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pctl)
import guide  # noqa: E402
import ingress  # noqa: E402
import standalone  # noqa: E402
import weblogin  # noqa: E402


class TestGuide(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.conf = Path(self.tmp.name) / "platform.toml"
        self.conf.write_text(f'[platform]\nstate_dir = "{self.tmp.name}/state"\nrun_dir = "{self.tmp.name}/run"\n'
                             'memory_budget = "1g"\ndomain = "example.com"\n')
        os.environ["PAAS_DOCKER_DAEMON_JSON"] = str(Path(self.tmp.name) / "nodaemon.json")
        self.ctx = pctl.Ctx(self.conf)
        self.saved = (pctl.run, standalone.plan, ingress.plan, pctl.backup_status, weblogin.STATE)
        self.host = {"units": {}, "enabled": set(), "standalone": {"applicable": True, "steps": [{}] * 4, "todo": 4},
                     "ingress": {"ready": False, "facts": {"console": None}}, "backup": {"configured": False}}
        weblogin.STATE = Path(self.tmp.name) / "weblogin.json"
        import users
        self.addCleanup(setattr, users, "STATE", users.STATE)
        users.STATE = Path(self.tmp.name) / "users.json"

        def run(cmd, check=True, timeout=None, **kw):
            out = ""
            if cmd[:2] == ["systemctl", "is-active"]:
                out = self.host["units"].get(cmd[2], "inactive")
            elif cmd[:2] == ["systemctl", "is-enabled"]:
                out = "enabled" if cmd[2] in self.host["enabled"] else "disabled"
            return subprocess.CompletedProcess(cmd, 0, out + "\n", "")
        pctl.run = run
        standalone.plan = lambda *a, **k: self.host["standalone"]
        ingress.plan = lambda *a, **k: self.host["ingress"]
        pctl.backup_status = lambda ctx: self.host["backup"]
        self.addCleanup(setattr, guide, "INSTALL_RECORD", guide.INSTALL_RECORD)
        guide.INSTALL_RECORD = Path(self.tmp.name) / "install.json"

    def tearDown(self):
        pctl.run, standalone.plan, ingress.plan, pctl.backup_status, weblogin.STATE = self.saved
        self.tmp.cleanup()

    def guide(self):
        g = guide.steps(pctl, self.ctx, self.conf)
        return g, {s["id"]: s for s in g["steps"]}, guide.human(g, "Product")

    def test_a_fresh_install_starts_with_the_state_repository(self):
        g, s, text = self.guide()
        self.assertEqual((g["next"], g["done"], g["ready"]), ("state", 0, False))
        self.assertEqual([x["id"] for x in g["steps"]], ["state", "visitors", "automation", "app", "signin", "backups", "notify"])
        self.assertTrue(s["automation"]["waiting"] and s["app"]["waiting"])     # both need the state repository first
        self.assertIn("Next: Desired state has a home and a signing key", text)
        self.assertIn("sudo pctl setup --apply", text)
        self.assertIn("or: keep the repository and your signing key off the server", text)
        self.assertNotIn("install.sh --finish", text.split("Next:")[1].split("Whenever")[0])

    def test_each_finished_step_moves_the_next_one(self):
        self.host["standalone"] = {"applicable": True, "steps": [{}] * 4, "todo": 0}
        self.assertEqual(self.guide()[0]["next"], "visitors")
        self.assertIn("sudo pctl ingress --apply", self.guide()[2])
        self.host["ingress"] = {"ready": True, "facts": {"console": None}}
        g, s, _ = self.guide()
        self.assertEqual((g["next"], s["visitors"]["detail"]), ("automation", "direct HTTPS on ports 80 and 443 of this server"))
        self.host["enabled"].add("paas-reconcile.timer")
        self.assertEqual(self.guide()[0]["next"], "app")
        (self.ctx.state / "apps" / "shop" / "production").mkdir(parents=True)
        (self.ctx.state / "apps" / "shop" / "production" / "active.json").write_text("{}")
        g, s, _ = self.guide()
        self.assertEqual((g["next"], s["app"]["detail"]), ("backups", "1 app environment active"))
        self.host["backup"] = {"configured": True, "last_run": {"ts": "2026-12-09T03:00:00Z"}}
        g, s, text = self.guide()
        self.assertEqual((g["next"], g["ready"], g["done"]), (None, True, 5))
        self.assertIn("2026-12-09T03:00:00Z", s["backups"]["detail"])
        self.assertIn("Everything a new installation needs is in place", text)
        self.assertIn("Optional:", text)                              # browser sign-in never blocks

    def test_a_remote_repository_and_a_tunnel_count_too(self):
        self.host["standalone"] = {"applicable": False, "reason": "this host follows a remote state repository (git@forge:me/state.git)",
                                   "steps": [], "todo": 0}
        self.host["units"]["paas-tunnel.service"] = "active"
        g, s, _ = self.guide()
        self.assertTrue(s["state"]["done"] and s["visitors"]["done"])
        self.assertIn("remote state repository", s["state"]["detail"])
        self.assertEqual(s["visitors"]["detail"], "through the Cloudflare Tunnel")

    def test_browser_sign_in_is_done_only_when_published(self):
        weblogin.STATE.write_text('{"host": "bridge.example.com", "enabled": true, "password": {"scrypt": "fixture"}, "totp": {"secret": "JBSWY3DPEHPK3PXP"}}')
        self.assertFalse(self.guide()[1]["signin"]["done"])            # set up, but no public path carries it
        self.host["ingress"] = {"ready": True, "facts": {"console": "bridge.example.com"}}
        g, s, text = self.guide()
        self.assertTrue(s["signin"]["done"])
        self.assertIn("https://bridge.example.com", s["signin"]["detail"])
        self.assertIn("[x] 5.", text)

    def test_a_fact_that_cannot_be_read_is_not_an_error(self):
        def boom(*a, **k):
            raise PermissionError("platform.toml: permission denied")
        standalone.plan = ingress.plan = boom
        g, s, _ = self.guide()
        self.assertEqual((s["state"]["done"], s["visitors"]["done"], g["next"]), (False, False, "state"))
        self.assertEqual(s["visitors"]["detail"], "not known: platform.toml: permission denied")

    def test_what_cannot_be_read_is_not_said_to_be_missing(self):
        """With its record unreadable for Bridge's user, a backup that ran an hour ago was "not configured"."""
        def boom(*a, **k):
            raise PermissionError(13, "Permission denied", "/var/lib/paas/backup/status.json")
        pctl.backup_status = self.ctx.notify_conf = boom
        g, s, text = self.guide()
        for step in ("backups", "notify"):
            self.assertIn("not known: [Errno 13] Permission denied", s[step]["detail"])
            self.assertEqual((s[step]["unknown"], s[step]["done"]), (True, False))
            self.assertIn("sudo pctl broker-access apply", " ".join(s[step]["next"]))
        self.assertNotIn("not configured", text)
        # what another source shows to be in place stays in place
        self.host["units"]["paas-tunnel.service"] = "active"
        ingress.plan = boom
        self.assertEqual((self.guide()[1]["visitors"]["done"], "unknown" in self.guide()[1]["visitors"]), (True, False))

    def test_switching_automation_on_names_the_directory_installed_from(self):
        _, s, _ = self.guide()
        self.assertIn("in the directory you installed from", s["automation"]["next"][0])
        guide.INSTALL_RECORD.write_text('{"checkout": "/opt/patuvra stable", "commit": "abc"}')
        _, s, text = self.guide()
        self.assertEqual(s["automation"]["next"], ["cd '/opt/patuvra stable' && sudo ./install.sh --finish"])
        guide.INSTALL_RECORD.write_text('{"checkout": "relative/path"}')
        self.assertIn("installed from", self.guide()[1]["automation"]["next"][0])
        guide.INSTALL_RECORD.write_text("not json")
        self.assertIn("installed from", self.guide()[1]["automation"]["next"][0])

    def test_the_command_is_registered_and_read_only(self):
        self.assertEqual(pctl.CMD_ROLE["guide"], "read")
        self.assertIn("guide", pctl.HELP)


if __name__ == "__main__":
    unittest.main()
