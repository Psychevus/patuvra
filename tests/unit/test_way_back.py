"""What an older release does not know of what this server uses, told before it goes back to it (R15-86).

Apps go on running after going back, which hides what does not: a database of a kind the older release never heard of is not backed up there, and an
app that was held to a few places is held to none after the next start. It was a line in a changelog, for whoever remembered to read it backwards."""
import json
import shutil
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import apikeys  # noqa: E402
import cmd_platform  # noqa: E402
import knownkeys  # noqa: E402
import orgs  # noqa: E402
import pctl  # noqa: E402
import services  # noqa: E402
import upgradelist  # noqa: E402
import upgradepoints as up  # noqa: E402
import users  # noqa: E402
import wayback  # noqa: E402


class TheTable(unittest.TestCase):
    def test_every_setting_that_came_since_says_what_an_older_release_makes_of_it(self):
        """A setting that is added later and left out here is the next thing nobody is told."""
        was = json.loads((ROOT / "tests" / "fixtures" / "known-keys-0.27.0.json").read_text())
        for name, keys in was.items():
            new = getattr(knownkeys, name) - set(keys)
            told = {k for x in up.unknown_to("0.27.0") for k in x[2]}
            self.assertEqual(new - told, set(), f"{name}: add it to a point of upgradepoints.BACK")

    def test_only_what_the_older_one_does_not_know(self):
        self.assertEqual(up.unknown_to("0.28.0"), [])
        self.assertEqual([x[0] for x in up.unknown_to("0.27.0")], [x[0] for x in up.BACK if x[1] == "0.28.0"])
        self.assertEqual(up.unknown_to("0.9.0"), list(up.BACK))
        self.assertEqual(up.unknown_to("a branch"), list(up.BACK), "one nobody can place is told everything")

    def test_each_point_can_be_looked_at(self):
        self.assertEqual(len({x[0] for x in up.BACK}), len(up.BACK))
        self.assertLessEqual(set(wayback.LOOKS), {x[0] for x in up.BACK})
        for point, since, keys, there, before in up.BACK:
            self.assertTrue(up.number(since) and there and before, point)
            self.assertTrue(point in wayback.LOOKS or keys, f"{point} has nothing to look at")
            self.assertLessEqual(set(keys), knownkeys.ENV | knownkeys.PLATFORM | knownkeys.POLICY, point)


class OnThisServer(unittest.TestCase):
    def setUp(self):
        self.t = Path(tempfile.mkdtemp(prefix="paas-back-")); self.addCleanup(shutil.rmtree, self.t, True)
        self.conf = self.t / "etc" / "platform.toml"; self.conf.parent.mkdir()
        self.server("")
        self.envs, self.stores = {}, []
        for where, name, value in ((upgradelist, "running", lambda p, ctx: [(k, {"env_config": c}) for k, c in self.envs.items()]),
                                   (services, "all_services", lambda ctx: self.stores), (users, "STATE", self.t / "users.json")):
            m = mock.patch.object(where, name, value); m.start(); self.addCleanup(m.stop)

    def server(self, platform: str, policy: str = "") -> None:
        self.conf.write_text(f'[platform]\nstate_dir = "{self.t}/state"\nrun_dir = "{self.t}/run"\nrepo_dir = "{self.t}/repo"\ndomain = "x.test"\n{platform}\n[policy]\n{policy}\n')
        self.ctx = pctl.Ctx(self.conf); self.ctx.state.mkdir(exist_ok=True)

    def rows(self, older="0.27.0"):
        return {(r["point"], r["subject"]): r["detail"] for r in wayback.look(pctl, self.ctx, older)["rows"]}

    def test_a_server_that_uses_nothing_new_is_told_nothing(self):
        self.envs = {"shop/production": {"replicas": 2, "egress": "none", "canary_steps": [10], "ports": {}}, "old/production": {"egress": "open"}}
        self.stores = [{"name": "db", "kind": "postgres", "pitr": {"on": True}}, {"name": "cache", "kind": "valkey", "pitr": {"on": False}}]
        self.assertEqual(self.rows(), {})
        self.assertIn("0.27.0 knows everything that this server uses", wayback.words(wayback.look(pctl, self.ctx, "0.27.0")))

    def test_what_it_uses_is_named_one_by_one(self):
        self.envs = {"shop/production": {"egress": ["api.stripe.com:443", "a.example:443", "b.example:443", "c.example:443"], "replicas_max": 4, "scale_cpu": 60},
                     "shut/production": {"egress": []}, "mqtt/production": {"ports": {"mqtt": {"port": 1883}}, "slo_p95_ms": 300, "canary_segment": "cookie: beta"}}
        self.stores = [{"name": "maria", "kind": "mariadb", "pitr": {"on": True}}, {"name": "files", "kind": "s3"}, {"name": "keys", "kind": "valkey", "pitr": {"on": True}}]
        self.server('usage = true\notlp_url = "https://o.example"', 'app_ports = [1883]\n[policy.image_signatures]\ndefault = "refuse"')
        db = {"users": {"mia": {"id": "mia", "email": "mia@example.com", "role": "deploy", "status": "active"}}, "invites": {}}
        orgs.make(db, "acme", "Acme GmbH", ""); orgs.set_apps(db, "acme", ["shop", "mqtt"]); orgs.put(db, "acme", "mia", "deploy", admin=True)
        users.save(db)
        apikeys.add(pctl, self.ctx, "ci", "deploy", [], 30, "ada")
        self.assertEqual(self.rows(), {
            ("stores", "maria"): "mariadb", ("stores", "files"): "s3", ("history", "maria"): "mariadb", ("history", "keys"): "valkey",
            ("places", "shop/production"): "api.stripe.com:443, a.example:443, b.example:443, …", ("places", "shut/production"): "nowhere",
            ("signatures", "this server"): "image_signatures", ("organizations", "Acme GmbH"): "people: 1, apps: 2",
            ("ports", "mqtt/production"): "ports", ("ports", "this server"): "app_ports", ("copies", "shop/production"): "replicas_max, scale_cpu",
            ("canaries", "mqtt/production"): "canary_segment", ("promises", "mqtt/production"): "slo_p95_ms", ("programs", "key ci"): "deploy",
            ("sent", "this server"): "otlp_url, usage"})
        self.assertEqual(self.rows("0.28.0"), {})
        text = wayback.words(wayback.look(pctl, self.ctx, "0.27.0"))
        self.assertIn("places  (0.28.0)  shop/production: api.stripe.com:443", text)
        self.assertIn("NOTHING limits where it may go", text)
        self.assertIn("pctl service pitr NAME off", text)
        self.assertNotIn("builds", text)

    def test_what_cannot_be_looked_at_is_said_and_the_rest_is_looked_at(self):
        self.envs = {"shop/production": {"replicas_max": 4}}
        self.stores = None
        got = self.rows()
        self.assertIn("could not be looked at: TypeError", got["stores", "this server"])
        self.assertEqual(got["copies", "shop/production"], "replicas_max")

    def test_the_command_ends_with_one_when_there_is_something(self):
        m = mock.patch.object(cmd_platform, "pctl", pctl); m.start(); self.addCleanup(m.stop)
        args = types.SimpleNamespace(back_to="0.27.0", done=None, where=None, from_=None, look=False)
        said = []
        emit = lambda d, w=None: said.append(w(d) if callable(w) else w)         # noqa: E731
        self.assertEqual(cmd_platform.cmd_upgrade_list(self.ctx, args, emit, "read", "x"), 0)
        self.stores = [{"name": "files", "kind": "s3"}]
        self.assertEqual(cmd_platform.cmd_upgrade_list(self.ctx, args, emit, "read", "x"), 1)
        self.assertIn("stores  (0.28.0)  files: s3", said[1])
        self.assertFalse((self.ctx.state / upgradelist.FILE).exists(), "it writes nothing down")
        args.look, plain = True, []
        cmd_platform.cmd_upgrade_list(self.ctx, args, lambda d, w=None: plain.append(w), "read", "x")
        self.assertEqual(plain, [said[1]], "for the installer it is words, also where nobody sits at a terminal: a function of them is JSON there")


if __name__ == "__main__":
    unittest.main()
