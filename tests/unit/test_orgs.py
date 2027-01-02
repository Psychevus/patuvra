"""Organizations (W-K-ORG, docs/organizations.md): what somebody in one sees, what its manager may do and what not, through the broker's real routes."""
import contextlib
import io
import itertools
import json
import random
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
sys.path.insert(0, str(ROOT / "tests" / "unit"))
import test_team as tt  # noqa: E402

import appscope  # noqa: E402
import cmd_people  # noqa: E402
import console  # noqa: E402
import orgapi  # noqa: E402
import orgs  # noqa: E402
import pctl  # noqa: E402
import stepup  # noqa: E402
import users as us  # noqa: E402


def db_with(**accounts) -> dict:
    """NAME=role: an account of that id and role."""
    return {"users": {n: {"id": n, "email": f"{n}@example.com", "role": r, "status": "active"} for n, r in accounts.items()}, "invites": {}}


class Rules(unittest.TestCase):
    def setUp(self):
        self.db = db_with(ada="admin", mia="deploy", rob="read", eve="deploy")
        orgs.make(self.db, "acme", "Acme GmbH", "cus_1")
        orgs.set_apps(self.db, "acme", ["shop", "blog"])

    def sees(self, uid):
        return orgs.access(self.db, self.db["users"][uid])

    def test_who_joins_sees_the_organization_and_nothing_else(self):
        self.assertEqual(self.sees("mia"), {}, "every app, before")
        orgs.put(self.db, "acme", "mia@example.com", "deploy", {"blog": "read"}, admin=True)
        self.assertEqual(self.sees("mia"), {"shop": "deploy", "blog": "read"})
        self.assertEqual(self.db["users"]["mia"]["apps"], orgs.NOTHING, "an older release, after going back to it, knows no organizations: there the account sees nothing, and not everything")
        orgs.put(self.db, "acme", "mia", "read", {"blog": "none", "shop": "deploy"}, admin=True)
        self.assertEqual(self.sees("mia"), {"shop": "deploy"})
        orgs.set_apps(self.db, "acme", ["shop", "blog", "new"])
        self.assertEqual(self.sees("mia"), {"shop": "deploy", "new": "read"}, "an app that comes later has the role on the organization")
        orgs.set_apps(self.db, "acme", ["blog", "new"])
        orgs.set_apps(self.db, "acme", ["shop", "blog", "new"])
        self.assertEqual(self.sees("mia"), {"shop": "read", "new": "read"}, "and so has one that was taken out and comes again")

    def test_an_older_release_finds_no_invitation_to_an_organization(self):
        """0.27 makes an account of its `role` for every app of the server, and does not look at `org` (R15-86)."""
        with tempfile.TemporaryDirectory() as t:
            f = Path(t) / "users.json"
            us.save(self.db, f)
            with us.edit(f) as db:
                token, _ = orgs.invited(db, "acme", "new@example.com", "deploy", "ada", admin=True)
                plain, _ = us.invite(db, "other@example.com", "read", "ada")
            older = json.loads(f.read_text())
            self.assertEqual([i["email"] for i in older["invites"].values()], ["other@example.com"], "what an older release looks a link up in")
            self.assertEqual({us.invitation(us.load(f), x)[1]["email"] for x in (token, plain)}, {"new@example.com", "other@example.com"})
            f.write_text(json.dumps(older))                    # the older one wrote the file in between: what it does not know it keeps
            with us.edit(f) as db:
                self.assertEqual([i["org"]["id"] for i in db["invites"].values() if i.get("org")], ["acme"])
                us.revoke_invite(db, next(i["id"] for i in db["invites"].values() if i.get("org")))
            self.assertNotIn("new@example.com", f.read_text())
            with self.assertRaises(us.UserError):
                us.invitation(us.load(f), token)

    def test_what_somebody_was_given_by_name_stays(self):
        us.set_apps(self.db, "mia", {"other": "read"})
        orgs.put(self.db, "acme", "mia", "read", admin=True)
        self.assertEqual(self.sees("mia"), {"other": "read", "shop": "read", "blog": "read"})
        orgs.leave(self.db, "acme", "mia")
        self.assertEqual(self.sees("mia"), {"other": "read"})
        us.set_apps(self.db, "mia", {"shop": "deploy"})
        orgs.put(self.db, "acme", "mia", "read", admin=True)
        self.assertEqual(self.sees("mia"), {"shop": "deploy", "blog": "read"}, "the organization takes nothing away")

    def test_who_leaves_or_is_left_sees_nothing_and_not_everything(self):
        for end in (lambda: orgs.leave(self.db, "acme", "mia"), lambda: orgs.set_apps(self.db, "acme", []), lambda: orgs.remove(self.db, "acme"),
                    lambda: us.set_apps(self.db, "mia", {}) and orgs.leave(self.db, "acme", "mia"), lambda: orgs.put(self.db, "acme", "mia", "read", {"shop": "none", "blog": "none"}, admin=True)):
            self.setUp()
            orgs.put(self.db, "acme", "mia", "deploy", admin=True)
            self.db["users"]["mia"].pop("apps")                         # lifted by an older release, which knows no organizations
            end()
            self.assertEqual(self.sees("mia"), orgs.NOTHING)
            for app in ("shop", "blog", "secret", ""):
                self.assertEqual(appscope.role_on({"role": "deploy", "apps": self.sees("mia")}, app), "none", app)

    def test_two_organizations_do_not_see_each_other(self):
        orgs.make(self.db, "zeta", "Zeta")
        with self.assertRaisesRegex(us.UserError, "shop belongs to Acme GmbH"):
            orgs.set_apps(self.db, "zeta", ["shop", "bank"])
        self.assertEqual(orgs.of(self.db)["zeta"]["apps"], [])
        orgs.set_apps(self.db, "zeta", ["bank"])
        orgs.put(self.db, "acme", "mia", "manager", admin=True)
        orgs.put(self.db, "zeta", "eve", "manager", admin=True)
        self.assertEqual((sorted(self.sees("mia")), sorted(self.sees("eve"))), (["blog", "shop"], ["bank"]))
        orgs.put(self.db, "zeta", "mia", "read", admin=True)
        self.assertEqual(self.sees("mia"), {"blog": "deploy", "shop": "deploy", "bank": "read"})
        self.assertEqual((orgs.managed(self.db, "mia"), orgs.managed(self.db, "eve"), orgs.managed(self.db, "ada")), (["acme"], ["zeta"], []))
        self.db["users"]["mia"]["status"] = "disabled"
        self.assertEqual(orgs.managed(self.db, "mia"), [])

    def test_an_account_that_only_reads_is_raised_by_an_admin_and_only_there(self):
        orgs.make(self.db, "zeta", "Zeta")
        orgs.set_apps(self.db, "zeta", ["bank"])
        self.db["users"]["rob"]["apps"] = {"x": "deploy"}               # held down to reading by the account's role until now
        orgs.put(self.db, "zeta", "rob", "read", admin=True)
        orgs.of(self.db)["zeta"]["people"]["rob"] = {"role": "deploy", "apps": {"bank": "deploy"}}        # they might deploy there once, until the account was lowered
        orgs.put(self.db, "acme", "rob", "deploy", admin=True)
        self.assertEqual((self.db["users"]["rob"]["role"], self.sees("rob")), ("deploy", {"x": "read", "bank": "read", "shop": "deploy", "blog": "deploy"}))

    def test_a_manager_does_not_raise_or_take_in_accounts(self):
        with self.assertRaisesRegex(us.UserError, "ask an admin"):
            orgs.put(self.db, "acme", "eve", "read", admin=False)
        orgs.put(self.db, "acme", "rob", "read", admin=True)
        for role, apps in (("deploy", None), ("manager", None), ("read", {"shop": "deploy"})):
            with self.assertRaisesRegex(us.UserError, "may only read"):
                orgs.put(self.db, "acme", "rob", role, apps, admin=False)
        with self.assertRaisesRegex(us.UserError, "ask an admin"):
            orgs.invited(self.db, "acme", "eve@example.com", "read", "mia", admin=False)

    def test_an_admin_of_the_server_is_in_none(self):
        with self.assertRaisesRegex(us.UserError, "admin of the server"):
            orgs.put(self.db, "acme", "ada", "read", admin=True)
        orgs.put(self.db, "acme", "mia", "manager", admin=True)
        us.set_role(self.db, "mia", "admin")
        self.assertEqual((orgs.of(self.db)["acme"]["people"], self.sees("mia")), ({}, {}))

    def test_an_account_that_is_removed_is_gone_there_too(self):
        orgs.put(self.db, "acme", "mia", "deploy", admin=True)
        us.remove(self.db, "mia")
        self.assertEqual(orgs.of(self.db)["acme"]["people"], {})

    def test_an_invitation_makes_an_account_of_the_organization(self):
        token, rec = orgs.invited(self.db, "acme", "new@example.com", "read", "mia", apps={"shop": "deploy"}, admin=False)
        self.assertEqual((rec["role"], rec["org"]), ("deploy", {"id": "acme", "role": "read", "apps": {"shop": "deploy"}}))
        self.assertGreater(len(token), 20)
        u = self.db["users"]["new"] = {"id": "new", "role": rec["role"], "status": "active", "email": rec["email"]}
        orgs.joined(self.db, u, rec["org"])
        self.assertEqual(self.sees("new"), {"shop": "deploy", "blog": "read"})

    def test_an_invitation_to_an_organization_that_is_gone(self):
        _, rec = orgs.invited(self.db, "acme", "new@example.com", "manager", "ada", admin=True)
        orgs.remove(self.db, "acme")
        self.assertEqual(self.db["invites"], {}, "ends with it")
        u = self.db["users"]["new"] = {"id": "new", "role": "deploy", "status": "active", "email": "new@example.com"}
        orgs.joined(self.db, u, rec["org"])                              # accepted in the same moment
        self.assertEqual(self.sees("new"), orgs.NOTHING)

    def test_a_manager_does_not_replace_somebody_elses_invitation(self):
        us.invite(self.db, "new@example.com", "admin", "ada")
        with self.assertRaisesRegex(us.UserError, "somebody else has invited"):
            orgs.invited(self.db, "acme", "NEW@example.com", "read", "mia", admin=False)
        orgs.invited(self.db, "acme", "new@example.com", "read", "ada", admin=True)
        orgs.invited(self.db, "acme", "new@example.com", "deploy", "mia", admin=False)
        self.assertEqual([i["org"]["role"] for i in self.db["invites"].values()], ["deploy"], "their own again: the last one counts")

    def test_words(self):
        for bad in ("", "Acme", "a b", "-x", "x" * 32, "../x"):
            with self.assertRaises(us.UserError, msg=bad):
                orgs.make(self.db, bad, "X")
        for args in (("acme", "again"), ("new", ""), ("new", "X", "a\nb"), ("new", "X", "c" * 101)):
            with self.assertRaises(us.UserError, msg=args):
                orgs.make(self.db, *args)
        for role, apps in (("admin", None), ("", None), ("read", {"bank": "read"}), ("read", {"shop": "admin"}), ("manager", {"shop": "read"}), ("read", ["shop"])):
            with self.assertRaises(us.UserError, msg=(role, apps)):
                orgs.put(self.db, "acme", "mia", role, apps, admin=True)
        self.assertEqual(orgs.of(self.db)["acme"]["people"], {})
        self.assertEqual(orgs.pairs(["shop=read", "x=none"]), {"shop": "read", "x": "none"})
        for bad in ("shop", "shop=admin", "shop=", "=read x"):
            with self.assertRaises(us.UserError, msg=bad):
                orgs.pairs([bad])

    def test_any_order_of_changes_keeps_the_promises(self):
        """Random walks: nobody who was ever limited sees every app again unless an admin said so, an app has one organization at most, and a manager of one
        changes nothing for anybody outside it."""
        for seed in range(300):
            r = random.Random(seed)
            db = db_with(ada="admin", a="deploy", b="deploy", c="read")
            for o in ("o1", "o2"):
                orgs.make(db, o, o)
            limited = set()
            for _ in range(30):
                was = {u: orgs.access(db, db["users"][u]) for u in "abc"}
                o, u, admin = r.choice(["o1", "o2"]), r.choice("abc"), r.random() < 0.5
                members = set(orgs.of(db)[o]["people"])
                what = r.choice(["put", "leave", "apps", "limit"])
                with contextlib.suppress(us.UserError):
                    if what == "put":
                        orgs.put(db, o, u, r.choice(orgs.ROLES), {}, admin=admin)
                        limited.add(u)
                    elif what == "leave":
                        orgs.leave(db, o, u)
                    elif what == "apps":
                        orgs.set_apps(db, o, r.sample(["p", "q", "s"], r.randint(0, 3)))
                    else:
                        lim = r.choice([{}, {"z": "read"}])
                        us.set_apps(db, u, lim)
                        if lim:
                            limited.add(u)
                        elif not any(u in x["people"] for x in orgs.of(db).values()):
                            limited.discard(u)                          # an admin lifted the limit of somebody in no organization
                for a, b in itertools.combinations(orgs.of(db).values(), 2):
                    self.assertFalse(set(a["apps"]) & set(b["apps"]), seed)
                for x in "abc":
                    now = orgs.access(db, db["users"][x])
                    if x in limited:
                        self.assertNotEqual(now, {}, (seed, x, what))
                    if what == "put" and not admin and x not in members:
                        self.assertEqual(now, was[x], (seed, x))


class Broker(unittest.TestCase):
    """Ada is the server's admin. Mia manages Acme (shop, blog); Eve manages Zeta (bank)."""
    req, answer, join_with_passkey = (vars(tt.Broker)[n] for n in ("req", "answer", "join_with_passkey"))

    def setUp(self):
        tt.Broker.setUp(self)
        self.addCleanup(tt.Broker.tearDown, self)
        self.enterContext(mock.patch.object(pctl, "log"))
        _, self.ada = self.join_with_passkey(self.admin_token)
        for o, name, apps in (("acme", "Acme GmbH", ["shop", "blog"]), ("zeta", "Zeta", ["bank"])):
            self.ok("/api/org/make", self.ada, org=o, name=name, apps=apps, customer=f"cus_{o}")
        self.mia, self.eve = self.invited("acme", "mia"), self.invited("zeta", "eve")

    def ok(self, path, tok, **body):
        code, out = self.req(path, "POST", tok=tok, body=body)
        self.assertEqual(code, 200, out)
        return out

    def no(self, path, tok, code=(400, 403), **body):
        got, out = self.req(path, "POST", tok=tok, body=body)
        self.assertIn(got, code, (path, body, out))
        return out["error"]

    def invited(self, org, name, role="manager", by=None, **kw) -> str:
        link = self.ok("/api/org/invite", by or self.ada, org=org, email=f"{name}@example.com", role=role, **kw)["link"]
        return self.join_with_passkey(link.rsplit("/", 1)[1])[1]

    def id_of(self, name):
        with us.edit() as db:
            return us.find(db, f"{name}@example.com")["id"]

    def apps(self, tok):
        return self.req("/api/v1/me", tok=tok)[1]["apps"]

    def test_a_manager_looks_after_their_own_people(self):
        lee = self.invited("acme", "lee", "read", by=self.mia, apps={"blog": "deploy"})
        self.assertEqual(self.apps(lee), {"shop": "read", "blog": "deploy"})
        me = self.req("/api/orgs", tok=self.mia)[1]
        self.assertEqual([(o["id"], [(x["email"], x["role"]) for x in o["people"]]) for o in me["orgs"]], [("acme", [("mia@example.com", "manager"), ("lee@example.com", "read")])])
        self.assertFalse(me["admin"])
        self.assertNotIn("customer", json.dumps(me), "what the billing calls them is between the server's owner and the billing")
        self.ok("/api/org/person", self.mia, org="acme", id=self.id_of("lee"), role="deploy", apps={"blog": "none"})
        self.assertEqual(self.apps(lee), {"shop": "deploy"}, "at the next request")
        self.ok("/api/org/leave", self.mia, org="acme", id=self.id_of("lee"))
        self.assertEqual(self.req("/api/app", tok=lee, query={"app": "shop", "env": "production"})[0], 403)
        self.assertEqual(self.req("/api/overview", tok=lee)[1]["apps"], [])

    def test_a_member_sees_who_they_are_with_and_not_the_others(self):
        lee = self.invited("acme", "lee", "deploy")
        out = self.req("/api/orgs", tok=lee)[1]
        self.assertEqual(out["orgs"], [{"id": "acme", "name": "Acme GmbH", "apps": ["blog", "shop"], "size": 2}])
        for path, body in (("/api/org/invite", {"email": "x@example.com", "role": "read"}), ("/api/org/person", {"id": self.id_of("lee"), "role": "manager"}), ("/api/org/leave", {"id": self.id_of("mia")}),
                           ("/api/org/withdraw", {"id": "x"})):
            self.assertIn("manager", self.no(path, lee, org="acme", **body))

    def test_a_manager_reaches_no_other_organization_and_no_admins_work(self):
        eve = self.id_of("eve")
        for path, body in (("/api/org/invite", {"email": "x@example.com", "role": "read"}), ("/api/org/person", {"id": eve, "role": "read"}), ("/api/org/leave", {"id": eve}), ("/api/org/withdraw", {"id": "x"})):
            self.assertIn("manager of the organization", self.no(path, self.mia, org="zeta", **body))
        for path, body in (("/api/org/change", {"apps": ["shop", "blog", "bank"]}), ("/api/org/change", {"name": "Mine"}), ("/api/org/remove", {}), ("/api/org/make", {"name": "Mine"}),
                           ("/api/people/invite", {"email": "x@example.com", "role": "read"}), ("/api/people/update", {"id": self.id_of("mia"), "role": "admin"}), ("/api/people/update", {"id": self.id_of("mia"), "apps": {}})):
            self.no(path, self.mia, org="acme", **body)
        self.assertIn("no app of", self.no("/api/org/invite", self.mia, org="acme", email="x@example.com", role="read", apps={"bank": "read"}))
        for path in orgapi.ADMINS:                                      # closed to them twice: by the role that the address needs, and here
            with self.assertRaisesRegex(us.UserError, "admin of the server"):
                orgapi.allowed(self.b.team, path, {"org": "acme"}, {"role": "deploy", "web": True, "user": self.id_of("mia"), "apps": {"shop": "deploy"}})
        self.assertIn("ask an admin", self.no("/api/org/person", self.mia, org="acme", id=eve, role="read"))
        self.assertIn("yourself out", self.no("/api/org/leave", self.mia, org="acme", id=self.id_of("mia")))
        self.assertEqual(self.req("/api/people", tok=self.mia)[0], 403)
        self.assertNotIn("zeta", json.dumps(self.req("/api/orgs", tok=self.mia)[1]))
        self.assertEqual(sorted(self.apps(self.eve)), ["bank"])

    def test_every_address_that_is_about_an_app_refuses_the_other_organizations(self):
        """The limit is the one that every limited account has; here each address is asked for an app of the other organization."""
        about = {"app": "bank", "env": "production", "ref": "bank/production", "name": "bank", "service": "bank"}
        gets = sorted(set(self.b.GET) - appscope.SCOPED_FREE_GET)
        self.assertGreater(len(gets), 20)
        for path in gets:
            code, out = self.req(path, tok=self.mia, query=about)
            self.assertEqual(code, 403, (path, out))
        for path in sorted(p for p in self.b.POST if p not in appscope.SCOPED_FREE_POST and not p.startswith(appscope.SCOPED_FREE_POST_PREFIX)):
            code, out = self.req(path, "POST", tok=self.mia, body={k: v for k, v in {**about, "confirm": "bank/production"}.items() if k in (console.BODY_SCHEMA.get(path) or {})})
            self.assertEqual(code, 403, (path, out))

    def test_more_access_asks_who_is_there(self):
        """The person's own key once more, before somebody has more than before; not when it becomes less."""
        lee = self.id_of("lee") if self.invited("acme", "lee", "read") else ""
        for path, body, asks in (("/api/org/invite", {"email": "x@example.com", "role": "read"}, True), ("/api/org/person", {"id": lee, "role": "deploy"}, True), ("/api/org/person", {"id": lee, "role": "read", "apps": {"shop": "deploy"}}, True),
                                 ("/api/org/person", {"id": lee, "role": "read", "apps": {"shop": "none"}}, False), ("/api/org/person", {"id": "nobody", "role": "read"}, True), ("/api/org/leave", {"id": lee}, False),
                                 ("/api/org/change", {"apps": ["shop", "blog", "more"]}, True), ("/api/org/change", {"apps": ["shop"]}, False), ("/api/org/change", {"name": "Acme"}, False), ("/api/org/remove", {}, False)):
            with us.edit() as db:
                self.assertEqual(orgapi.widens(db, path, {"org": "acme", **body}), asks, (path, body))
        with us.edit() as db:
            orgs.put(db, "acme", lee, "deploy", admin=True)
            self.assertEqual([orgapi.widens(db, "/api/org/person", {"org": "acme", "id": lee, "role": r}) for r in ("read", "deploy", "manager")], [False, False, True])
        tok, self.people = self.mia, {}                                 # nobody answers for the page now
        code, out = self.req("/api/org/invite", "POST", tok=tok, body={"org": "acme", "email": "x@example.com", "role": "read"})
        self.assertIn("again", out, (code, out))
        self.assertEqual({p for p in stepup.PATHS if p.startswith("/api/org/")}, {"/api/org/invite", "/api/org/person", "/api/org/change"})

    def test_invitations_are_withdrawn_by_who_may(self):
        self.ok("/api/org/invite", self.mia, org="acme", email="x@example.com", role="read")
        inv, = self.req("/api/orgs", tok=self.mia)[1]["orgs"][0]["invites"]
        self.assertIn("manager", self.no("/api/org/withdraw", self.eve, org="acme", id=inv["id"]))
        self.assertIn("no such invitation", self.no("/api/org/withdraw", self.eve, org="zeta", id=inv["id"]))
        self.ok("/api/org/withdraw", self.mia, org="acme", id=inv["id"])
        self.assertEqual(self.req("/api/orgs", tok=self.mia)[1]["orgs"][0]["invites"], [])

    def test_the_admins_list_and_end(self):
        out = self.req("/api/orgs", tok=self.ada)[1]
        self.assertEqual([(o["id"], o["customer"], len(o["people"])) for o in out["orgs"]], [("acme", "cus_acme", 1), ("zeta", "cus_zeta", 1)])
        people = self.req("/api/people", tok=self.ada)[1]["users"]
        self.assertEqual(next(u["orgs"] for u in people if u["email"] == "mia@example.com"), [{"id": "acme", "name": "Acme GmbH", "role": "manager"}])
        self.assertEqual(next((u["apps"], u["limited"]) for u in people if u["email"] == "mia@example.com"), ({}, True))
        self.assertEqual(self.ok("/api/org/remove", self.ada, org="acme"), {"removed": "acme", "people": 1})
        self.assertEqual(self.req("/api/overview", tok=self.mia)[1]["apps"], [])
        self.assertIn("no organization", self.no("/api/org/change", self.ada, org="acme", name="x"))

    def test_what_happened_is_written_down(self):
        self.ok("/api/org/change", self.ada, org="acme", apps=["shop"])
        ev = [json.loads(x) for x in (pctl.Ctx().state / "events.jsonl").read_text().splitlines()]
        mine = [(e["event"], e.get("org")) for e in ev if e.get("org")]
        self.assertEqual(mine, [("org.made", "acme"), ("org.made", "zeta"), ("user.invited", "acme"), ("user.invited", "zeta"), ("org.changed", "acme")])
        self.assertTrue(all(e["by"] for e in ev if e.get("org")))

    def test_usage_is_of_the_apps_one_sees(self):
        d = pctl.Ctx().state / "usage"
        d.mkdir()
        month = time.strftime("%Y-%m", time.gmtime())
        row = lambda app, org: {"app": app, "env": "production", "org": org, "customer": f"cus_{org}", "minutes": 60, "cpu_seconds": 1, "memory_gib_hours": 1, "storage_gib_hours": None, "requests": 1, "response_bytes": 1}  # noqa: E731
        (d / f"{month}.jsonl").write_text(json.dumps({"hour": f"{month}-01T00:00:00Z", "rows": [row("bank", "zeta"), row("shop", "acme")]}) + "\n")
        self.assertEqual([r["app"] for r in self.req("/api/usage", tok=self.ada)[1]["rows"]], ["shop", "bank"])
        mia = self.req("/api/usage", tok=self.mia)[1]
        self.assertEqual([r["app"] for r in mia["rows"]], ["shop"])
        self.assertNotIn("cus_", json.dumps(mia))
        self.assertEqual([r["app"] for r in self.req("/api/v1/usage", tok=self.eve)[1]["rows"]], ["bank"])
        self.assertEqual(self.req("/api/usage", tok=self.ada, query={"month": ["soon"]})[0], 400)
        self.assertEqual(self.req("/api/v1/usage", tok=self.ada, query={"month": ["soon"]})[0], 400)
        self.assertEqual(self.req("/api/v1/usage", tok=self.ada, query={"by": ["week"]})[0], 400)


class Words(unittest.TestCase):
    """`pctl org`, on the same list of accounts."""

    def setUp(self):
        tt.Broker.setUp(self)
        self.addCleanup(tt.Broker.tearDown, self)
        self.enterContext(mock.patch.object(cmd_people, "pctl", pctl, create=True))
        self.enterContext(mock.patch("weblogin.load", lambda *a: self.st))
        self.enterContext(mock.patch.object(pctl, "log"))
        repo = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (repo / "apps/shop").mkdir(parents=True)
        (repo / "apps/shop/paas.toml").write_text('app = "shop"\n')
        self.ctx = pctl.Ctx()
        self.ctx.repo = repo
        with us.edit() as db:
            db["users"].update(db_with(mia="deploy", rob="read")["users"])

    def org(self, *words, **kw):
        out = []
        args = types.SimpleNamespace(action=words[0], words=list(words[1:]), **{"customer": None, "days": None, "name": None, **kw})
        with contextlib.redirect_stdout(io.StringIO()):
            cmd_people.cmd_org(self.ctx, args, lambda d, h=None: out.append((d, h)), "admin", "root")
        return out[0]

    def test_from_the_first_word_to_the_last(self):
        self.assertIn("no organizations: sudo pctl org make", self.org("list")[1])
        self.org("make", "acme", "Acme", "GmbH", customer="cus_1")
        self.assertIn("this server has no such app yet", self.org("apps", "acme", "shop", "new")[1])
        self.org("person", "acme", "mia@example.com", "deploy", "new=none")
        d, words = self.org("invite", "acme", "lee@example.com", "read", "shop=deploy")
        self.assertIn(f"https://{tt.HOST}/#/invite/", d["link"])
        self.assertIn("read in Acme GmbH", words)
        words = self.org("list")[1]
        self.assertRegex(words, r"(?s)acme  Acme GmbH  \(billed as cus_1\)\n  apps: new, shop\n  mia@example\.com +deploy  new=none\n  invited: lee@example\.com as read")
        self.assertIn("mia@example.com sees nothing now", self.org("leave", "acme", "mia@example.com")[1])
        self.org("change", "acme", customer="")
        self.assertIsNone(self.org("list", "acme")[0]["orgs"][0]["customer"])
        self.assertIn("Acme GmbH is gone. Its apps go on (new, shop), and 0 accounts stay", self.org("remove", "acme")[1])

    def test_mistakes(self):
        self.org("make", "acme")
        for words, said in ((("list", "zeta"), "no organization 'zeta'"), (("person", "acme", "mia"), "pctl org person ID WHO"), (("make",), "pctl org make ID"), (("person", "acme", "x@y.z", "read"), "invite them"),
                            (("person", "acme", "mia", "admin"), "read, deploy or manager"), (("leave", "acme", "rob"), "not in acme"), (("invite", "acme", "mia@example.com"), "has an account on this server already")):
            with self.assertRaisesRegex(pctl.PctlError, said, msg=words):
                self.org(*words)


if __name__ == "__main__":
    unittest.main()
