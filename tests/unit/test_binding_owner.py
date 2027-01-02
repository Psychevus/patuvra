"""R11-19: an app's own paas.toml could reach another app's database on a shared PostgreSQL service.

A binding's database is `<database>_<env>`, and `database` is whatever the app's paas.toml says. Nothing tied that
name to the app: root granted the binding's role CONNECT and TEMPORARY on an existing database of that name whoever
owned it, recorded the database as the new role's, and seeded a new database from `<database>_<seed env>` whoever
owned that one. So anyone who could change one app's paas.toml (its repository, or a person whose access is
limited to that app) could have its preview, or a new environment, start as a copy of another app's production
database, and connect its role to another app's databases (docs/services.md promises a preview "a database of its
own", and a seed "its own app's database"). No broker takeover needed.

The service record's role for a database was overwritten too, and a point-in-time copy back (`pctl service pitr
... --replace`) gives the restored database to the role the record names: shop's data to blog's role.

The bindings here are rendered by the real parser from paas.toml tables, and root's SQL goes to a PostgreSQL
catalogue kept in the test (tests/realistic/binding_owner_e2e.py does the same against a real engine). The tests
marked VULN fail on 004c876 (0.23.0); the controls pass on both.
"""
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import pctl as P_  # noqa: E402
import seeding  # noqa: E402
import services as S  # noqa: E402
from svcrec import full  # noqa: E402


class Catalogue:
    """What root asks PostgreSQL, answered from a list of databases and their owners."""

    def __init__(self, dbs: dict):
        self.dbs, self.roles, self.sql, self.seeds, self.cut = dict(dbs), set(dbs.values()), [], [], None

    def exec(self, p, svc, sql, db="postgres", timeout=60):
        self.sql.append(sql)
        m = re.search(r"SELECT 1 FROM pg_database WHERE datname = '([^']+)'", sql)
        if m:
            return "1\n" if m.group(1) in self.dbs else ""
        m = re.search(r"pg_get_userbyid\(datdba\) FROM pg_database WHERE datname = '([^']+)'", sql)
        if m:
            return (self.dbs.get(m.group(1)) or "") + "\n"
        m = re.search(r'CREATE DATABASE "([^"]+)" OWNER "([^"]+)"', sql)
        if m:
            self.dbs[m.group(1)] = m.group(2)
        m = re.search(r'CREATE DATABASE "([^"]+)" TEMPLATE template0; ALTER DATABASE "\1" OWNER TO "([^"]+)"', sql)
        if m:
            self.dbs[m.group(1)] = m.group(2)
        m = re.search(r'ALTER DATABASE "([^"]+)" RENAME TO "([^"]+)"', sql)
        if m:
            self.dbs[m.group(2)] = self.dbs.pop(m.group(1))
        m = re.search(r'DROP DATABASE IF EXISTS "([^"]+)"', sql)
        if m:
            self.dbs.pop(m.group(1), None)
        m = re.search(r'CREATE ROLE "([^"]+)"', sql)
        if m:
            self.roles.add(m.group(1))
        return ""

    def seed(self, p, svc, src, dst, role, timeout=1800, fresh=False):
        self.seeds.append((src, dst, role))
        if self.cut:
            raise self.cut
        return {"from": src, "bytes": 1, "seconds": 0}

    def granted(self, db, role):
        return any(f'ON DATABASE "{db}" TO "{role}"' in q and "GRANT" in q for q in self.sql)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        t = Path(self.tmp.name)

        class Ctx:
            state = t / "state"
            p = {"age_identity": str(t / "etc" / "keys" / "host.agekey")}
        self.ctx = Ctx
        (t / "state").mkdir()
        S.save(P_, Ctx, full({"name": "pg", "kind": "postgres", "databases": {
            "shop_production": {"role": "shop_production"}, "shop_pr_7": {"role": "shop_pr_7"}}}))
        # shop's production database and its own preview; blog is another app on the same service
        self.cat = Catalogue({"shop_production": "shop_production", "shop_pr_7": "shop_pr_7",
                              "blog_production": "blog_production"})
        for name, fake in (("_exec", self.cat.exec), ("seed_copy", self.cat.seed),
                           ("_seal", lambda p, ctx, path, value: None), ("_open", lambda p, ctx, path: "pw")):
            patch = mock.patch.object(S, name, fake)
            patch.start()
            self.addCleanup(patch.stop)

    def binding(self, app, env, table, preview=False, env_seed=None):
        out, bad = S.parse_bindings({"DATABASE_URL": table}, app, env, preview, env_seed)
        self.assertEqual(bad, [], "paas.toml as an app's owner may write it")
        return out["DATABASE_URL"]

    def bind(self, b, app=None, env=None):
        kw = {"app": app, "env": env} if "app" in S.ensure_binding.__code__.co_varnames else {}
        return S.ensure_binding(P_, self.ctx, b, **kw)


class AnotherAppsDatabase(Base):
    def test_control_an_app_binds_its_own_database(self):
        b = self.binding("shop", "production", {"service": "pg"})
        self.assertEqual(self.bind(b, "shop", "production")["database"], "shop_production")
        self.assertTrue(self.cat.granted("shop_production", "shop_production"))

    def test_control_a_new_app_gets_a_new_database_of_its_own(self):
        b = self.binding("blog", "staging", {"service": "pg"})
        self.bind(b, "blog", "staging")
        self.assertEqual(self.cat.dbs["blog_staging"], "blog_staging")
        since = S.databases_since(self.ctx, {"A": b})["A"]
        self.assertRegex(str(since), r"^20\d\d-", "what a release command did before is not in it (R14-364)")
        with mock.patch.object(P_, "iso", lambda *a: "2099-01-01T00:00:00Z"):
            self.bind(b, "blog", "staging")
            self.bind(self.binding("shop", "production", {"service": "pg"}), "shop", "production")
        self.assertEqual(S.databases_since(self.ctx, {"A": b, "B": {"service": "pg", "database": "shop_production"}}), {"A": since, "B": None}, "one that was there is not new")

    def test_control_a_preview_starts_as_a_copy_of_its_own_apps_production(self):
        b = self.binding("shop", "pr-8", {"service": "pg", "kind": "postgres", "seed": "production"}, preview=True)
        self.bind(b, "shop", "pr-8")
        self.assertEqual(self.cat.seeds, [("shop_production", seeding.filling("shop_pr_8"), "shop_pr_8")])
        self.assertEqual((self.cat.dbs["shop_pr_8"], seeding.filling("shop_pr_8") in self.cat.dbs), ("shop_pr_8", False))
        self.assertTrue(self.cat.granted("shop_pr_8", "shop_pr_8"))

    def test_control_a_new_environment_seeded_from_its_own_apps_production(self):
        b = self.binding("shop", "staging", {"service": "pg", "kind": "postgres"}, env_seed="production")
        self.bind(b, "shop", "staging")
        self.assertEqual(self.cat.seeds, [("shop_production", seeding.filling("shop_staging"), "shop_staging")])

    def test_half_a_copy_never_has_the_databases_name(self):
        """R14-52: a kill in the middle left the database there, and the next deploy took it for the environment's own."""
        b = self.binding("shop", "staging", {"service": "pg", "kind": "postgres"}, env_seed="production")

        class Killed(BaseException):
            pass
        self.cat.cut = Killed()
        with mock.patch.object(S, "_exec", side_effect=lambda p, svc, sql, **k: self.cat.exec(p, svc, sql) if not self.cat.seeds else None), \
                self.assertRaises(Killed):
            self.bind(b, "shop", "staging")
        self.assertIn(seeding.filling("shop_staging"), self.cat.dbs)
        self.assertNotIn("shop_staging", self.cat.dbs)
        self.cat.cut = None
        self.bind(b, "shop", "staging")
        self.assertEqual(len(self.cat.seeds), 2, "the next deploy starts the copy again")
        self.assertEqual([d for d in self.cat.dbs if "staging" in d or "seeding" in d], ["shop_staging"])

    def test_a_copy_that_failed_is_dropped_at_once(self):
        b = self.binding("shop", "staging", {"service": "pg", "kind": "postgres"}, env_seed="production")
        self.cat.cut = S.ServiceError("seed: copying failed")
        with self.assertRaises(S.ServiceError):
            self.bind(b, "shop", "staging")
        self.assertFalse([d for d in self.cat.dbs if "staging" in d or "seeding" in d])

    def test_VULN_naming_another_apps_database_does_not_connect_to_it(self):
        b = self.binding("blog", "production", {"service": "pg", "database": "shop"})
        with self.assertRaises(S.ServiceError) as cm:
            self.bind(b, "blog", "production")
            self.fail("blog's role was granted shop's production database")
        self.assertIn("belongs to", str(cm.exception))
        self.assertFalse(self.cat.granted("shop_production", "blog_production"))
        self.assertEqual(S.load(self.ctx, "pg")["databases"]["shop_production"]["role"], "shop_production")

    def test_VULN_a_preview_cannot_start_as_a_copy_of_another_apps_production(self):
        b = self.binding("blog", "pr-9", {"service": "pg", "kind": "postgres", "database": "shop", "seed": "production"},
                         preview=True)
        with self.assertRaises(S.ServiceError) as cm:
            self.bind(b, "blog", "pr-9")
            self.fail(f"seeded {self.cat.seeds}")
        self.assertIn("another app", str(cm.exception))
        self.assertEqual(self.cat.seeds, [])
        self.assertNotIn("shop_pr_9", self.cat.dbs)          # nothing left half made

    def test_VULN_a_new_environment_cannot_be_seeded_from_another_apps_database(self):
        b = self.binding("blog", "staging", {"service": "pg", "kind": "postgres", "database": "shop"}, env_seed="production")
        with self.assertRaises(S.ServiceError):
            self.bind(b, "blog", "staging")
        self.assertEqual(self.cat.seeds, [])

    def test_VULN_a_preview_does_not_land_in_another_apps_preview_database(self):
        b = self.binding("blog", "pr-7", {"service": "pg", "kind": "postgres", "database": "shop"}, preview=True)
        with self.assertRaises(S.ServiceError):
            self.bind(b, "blog", "pr-7")
        self.assertFalse(self.cat.granted("shop_pr_7", "blog_pr_7"))
        self.assertEqual(S.load(self.ctx, "pg")["databases"]["shop_pr_7"]["role"], "shop_pr_7")


class RestoreGoesToTheOwner(Base):
    """A point-in-time copy back is given to the database's role: the one PostgreSQL says owns it, not the one the
    service record names (a record a binding of another app rewrote on 0.23, or the broker wrote)."""

    def copy_back(self, recorded, archive=lambda *a, **k: ("d", 1)):
        import pitr
        rec = full({"name": "pg", "kind": "postgres", "databases": {"shop_production": {"role": recorded}}})
        with mock.patch.object(pitr.pgload, "archive", archive), mock.patch.object(pitr.pgload, "settings", lambda *a: ""):
            try:
                pitr._copy_back(S, P_, self.ctx, rec, {"container": "x"}, "shop_production", False, "20261211T2015Z")
            except pitr.PitrError as e:
                return str(e)
            except Exception as e:  # noqa: BLE001  (what an older tree does after the SQL ran is not what is tested)
                return f"other: {e}"
        return None

    def test_control_a_copy_goes_to_the_owner(self):
        self.assertIsNone(self.copy_back("shop_production"))
        self.assertTrue(any('OWNER TO "shop_production"' in q for q in self.cat.sql))

    def test_a_copy_has_its_name_when_it_is_whole(self):
        """R15-98: until then nobody takes it for a database: no backup of the service holds it, and the next copy begins with taking it away."""
        half = seeding.filling("shop_production at a moment")

        def killed(*a, **k):
            self.assertIn(half, self.cat.dbs)
            self.assertFalse([d for d in self.cat.dbs if "_at_" in d])
            raise KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            self.copy_back("shop_production", killed)
        self.assertIsNone(self.copy_back("shop_production"))
        self.assertEqual([d for d in self.cat.dbs if "_at_" in d or d.startswith("seeding_")], ["shop_production_at_20261211t2015"])
        with mock.patch.object(S, "_exec", side_effect=["1 shop_production\n1 " + half + "\n0 old\n", "0"]):
            self.assertEqual(S.databases_of(P_, {"kind": "postgres"}), (["shop_production"], ["old"]))

    def test_VULN_a_copy_is_not_given_to_a_role_the_record_names_instead(self):
        err = self.copy_back("blog_production")
        self.assertFalse([q for q in self.cat.sql if 'OWNER TO "blog_production"' in q], "shop's data given to blog")
        self.assertIn("PostgreSQL says", err or "")


if __name__ == "__main__":
    unittest.main()
