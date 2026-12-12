"""Accounts limited to some apps (pctl/appscope.py, docs/team.md "Limited to some apps")."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import appscope as sc  # noqa: E402
import users as us  # noqa: E402

LIM = {"role": "deploy", "apps": {"shop": "deploy", "blog": "read"}}


class Limits(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(sc.normalize({"shop": "deploy", "blog": "read"}, "deploy"), {"blog": "read", "shop": "deploy"})
        self.assertEqual(sc.normalize({}, "admin"), {})
        self.assertEqual(sc.normalize(None, "read"), {})
        for bad in ({"Shop": "read"}, {"shop": "admin"}, {"../x": "read"}, {"shop": None}, ["shop"],
                    {f"a{i}": "read" for i in range(sc.MAX_APPS + 1)}):
            with self.assertRaises(sc.ScopeError, msg=bad):
                sc.normalize(bad, "deploy")
        with self.assertRaisesRegex(sc.ScopeError, "admin"):
            sc.normalize({"shop": "read"}, "admin")

    def test_parse_pairs(self):
        self.assertEqual(sc.parse_pairs(["shop=deploy", " blog = read"]), {"shop": "deploy", "blog": "read"})
        with self.assertRaises(sc.ScopeError):
            sc.parse_pairs(["shop"])

    def test_role_on_never_above_the_account_role(self):
        self.assertEqual(sc.role_on(LIM, "shop"), "deploy")
        self.assertEqual(sc.role_on(LIM, "blog"), "read")
        self.assertEqual(sc.role_on(LIM, "other"), "none")
        self.assertEqual(sc.role_on(LIM, None), "none")
        self.assertEqual(sc.role_on({**LIM, "role": "read"}, "shop"), "read")      # account lowered later
        self.assertEqual(sc.role_on({"role": "deploy"}, "anything"), "deploy")      # not limited

    def test_reads(self):
        self.assertIsNone(sc.check_get({"role": "read"}, "/api/doctor", {}))       # not limited: roles.py decides
        self.assertIsNone(sc.check_get(LIM, "/api/app", {"app": "blog"}))
        self.assertIsNone(sc.check_get(LIM, "/api/metrics", {"scope": "shop/production"}))
        self.assertIsNone(sc.check_get(LIM, "/api/overview", {}))
        self.assertIn("no access", sc.check_get(LIM, "/api/app", {"app": "other"}))
        self.assertIn("no access", sc.check_get(LIM, "/api/logs", {}))
        self.assertIn("no access", sc.check_get(LIM, "/api/metrics", {"scope": "host"}))
        for path in ("/api/doctor", "/api/events", "/api/people", "/api/data", "/api/something-new"):
            self.assertIn("whole server", sc.check_get(LIM, path, {"app": "shop"}), path)

    def test_actions(self):
        self.assertIsNone(sc.check_post(LIM, "/api/rollback", {"app": "shop"}))
        self.assertIn("deploy role on blog", sc.check_post(LIM, "/api/rollback", {"app": "blog"}))
        self.assertIn("no access", sc.check_post(LIM, "/api/jobs/run", {"app": "other"}))
        self.assertIsNone(sc.check_post(LIM, "/api/account/passkey/remove", {}))
        self.assertIsNone(sc.check_post(LIM, "/api/sessions/revoke", {}))
        for path in ("/api/deploy-all", "/api/people/invite", "/api/backup/run", "/api/new-thing"):
            self.assertIn("whole server", sc.check_post(LIM, path, {"app": "shop"}), path)

    def test_overview_keeps_only_the_listed_apps(self):
        ov = {"apps": [{"name": "shop"}, {"name": "secret-crm"}, {"name": "blog"}], "ts": 1,
              "host": {"mem": 1}, "findings": [{"x": 1}], "events": [{"app": "shop"}, {"app": "secret-crm"}, {}],
              "platform": {"version": "0.18.0", "product": "x", "instance": "i", "config_repo": "/etc/paas"}}
        out = sc.filter_overview(LIM, ov)
        self.assertEqual([a["name"] for a in out["apps"]], ["shop", "blog"])
        self.assertEqual(out["events"], [{"app": "shop"}])
        self.assertEqual((out["host"], out["findings"]), ({}, []))
        self.assertNotIn("secret-crm", repr(out))
        self.assertNotIn("config_repo", out["platform"])
        self.assertIs(sc.filter_overview({"role": "read"}, ov), ov)

    def test_traffic_keeps_only_the_listed_apps(self):
        tr = {"apps": [{"app": "shop"}, {"app": "secret-crm"}], "minutes": 30, "until": 9, "total": {"requests": 99}}
        out = sc.filter_traffic(LIM, tr)
        self.assertEqual((out["apps"], out["total"]), ([{"app": "shop"}], None))
        self.assertIsNone(sc.check_get(LIM, "/api/traffic", {}))
        self.assertIs(sc.FILTERS["/api/traffic"], sc.filter_traffic)


class Accounts(unittest.TestCase):
    def test_set_apps_and_admins(self):
        db = us.load(Path("/nonexistent/users.json"))
        db["users"]["u1"] = {"id": "u1", "email": "lee@example.com", "role": "deploy", "status": "active"}
        u = us.set_apps(db, "u1", {"shop": "deploy"})
        self.assertEqual((us.apps_now(db, "u1"), us.public(u)["apps"]), ({"shop": "deploy"}, {"shop": "deploy"}))
        us.set_apps(db, "u1", {})
        self.assertEqual(us.apps_now(db, "u1"), {})
        self.assertNotIn("apps", db["users"]["u1"])
        with self.assertRaises(us.UserError):
            us.set_apps(db, "u1", {"shop": "admin"})
        with self.assertRaises(us.UserError):
            us.set_apps(db, "nobody@example.com", {"shop": "read"})
        db["users"]["u2"] = {"id": "u2", "email": "ada@example.com", "role": "admin", "status": "active"}
        with self.assertRaisesRegex(us.UserError, "admin"):
            us.set_apps(db, "u2", {"shop": "read"})
        db["users"]["u2"]["apps"] = {"shop": "read"}                       # written by hand: still not limited
        self.assertEqual(us.apps_now(db, "u2"), {})


if __name__ == "__main__":
    unittest.main()
