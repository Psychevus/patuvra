"""Rollbacks know what the database looked like when the target release ran (pctl/datastate.py).

The measurement runs against a real PostgreSQL when its binaries are installed (Ubuntu: postgresql-16), so the
schema queries and the ledger detection are tested as they run in production; the rollback decisions are tested
with recorded states.
"""
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import relfix  # noqa: E402
import datastate  # noqa: E402
import services  # noqa: E402

PG_BIN = next((p for p in sorted(Path("/usr/lib/postgresql").glob("*/bin"), reverse=True) if (p / "initdb").exists()), None) \
    if Path("/usr/lib/postgresql").is_dir() else None


class Postgres:
    """A throwaway cluster on a unix socket; as root, it runs as nobody (initdb refuses root)."""

    def __init__(self):
        self.dir = tempfile.mkdtemp(prefix="pg-")
        os.chmod(self.dir, 0o777)
        self.port = 5400 + os.getpid() % 500
        self.pre = ["setpriv", "--reuid", "65534", "--regid", "65534", "--clear-groups"] if os.geteuid() == 0 else []
        data = f"{self.dir}/data"
        self.run([str(PG_BIN / "initdb"), "-D", data, "-U", "postgres", "--auth=trust", "-E", "UTF8", "--no-instructions"])
        self.run([str(PG_BIN / "pg_ctl"), "-D", data, "-o", f"-k {self.dir} -p {self.port} -c listen_addresses=''",
                  "-l", f"{self.dir}/log", "-w", "start"])

    def run(self, cmd):
        subprocess.run(self.pre + cmd, check=True, capture_output=True, env={**os.environ, "LC_ALL": "C"})

    def q(self, sql, db="postgres"):
        p = subprocess.run(["psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-h", self.dir, "-p", str(self.port), "-U", "postgres",
                            "-d", db, "-At", "-F", "\t"], input=sql, text=True, capture_output=True)
        if p.returncode:
            raise RuntimeError(p.stderr)
        return p.stdout.strip()

    def stop(self):
        with_ok = subprocess.run(self.pre + [str(PG_BIN / "pg_ctl"), "-D", f"{self.dir}/data", "-m", "immediate", "stop"],
                                 capture_output=True)
        shutil.rmtree(self.dir, ignore_errors=True)
        return with_ok


@unittest.skipUnless(PG_BIN and shutil.which("psql"), "needs PostgreSQL's server binaries (postgresql-16)")
class RealDatabase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pg = Postgres()

    @classmethod
    def tearDownClass(cls):
        cls.pg.stop()

    def setUp(self):
        self.db = f"t{time.time_ns() % 10**9}"
        self.pg.q(f"CREATE DATABASE {self.db}")

    def m(self):
        return datastate.measure_db(lambda sql: self.pg.q(sql, self.db), services.FP_SCHEMA)

    def test_expand_is_checked_on_a_real_catalog(self):
        """0.25 (migration declarations): an added column and index are consistent with "expand"; a renamed, dropped
        or retyped column, a dropped constraint or a ledger entry rewritten are not; data rewritten in place is not
        visible (documented limit)."""
        self.pg.q("""CREATE TABLE knex_migrations (id serial PRIMARY KEY, name text);
                     CREATE TABLE orders (id serial PRIMARY KEY, total int CHECK (total >= 0), email text);
                     INSERT INTO knex_migrations (name) VALUES ('001_init');""", self.db)
        then = {"db": {"service": "pg", "database": self.db, **self.m()}}
        self.pg.q("""ALTER TABLE orders ADD COLUMN ref text; CREATE INDEX orders_ref ON orders (ref);
                     INSERT INTO knex_migrations (name) VALUES ('002_add_ref');""", self.db)
        cmp = datastate.compare(then, {"db": {"service": "pg", "database": self.db, **self.m()}})
        self.assertEqual((cmp["state"], cmp["expand_ok"]), ("changed", True))
        self.pg.q("UPDATE orders SET total = total + 1", self.db)
        cmp = datastate.compare(then, {"db": {"service": "pg", "database": self.db, **self.m()}})
        self.assertTrue(cmp["expand_ok"], "data rewritten in place changes no item: not visible, as documented")
        for sql, word in (("ALTER TABLE orders RENAME COLUMN email TO mail", "tables and columns"),
                          ("ALTER TABLE orders DROP COLUMN mail", "tables and columns"),
                          ("ALTER TABLE orders DROP CONSTRAINT orders_total_check", "constraints"),
                          ("ALTER TABLE orders ALTER COLUMN total TYPE bigint", "tables and columns"),
                          ("UPDATE knex_migrations SET name = '001_init_v2' WHERE id = 1", "rewritten")):
            self.pg.q(sql, self.db)
            cmp = datastate.compare(then, {"db": {"service": "pg", "database": self.db, **self.m()}})
            self.assertFalse(cmp["expand_ok"], sql)
            self.assertIn(word, " ".join(cmp["not_expand"]), sql)
        fresh = {"db": {"service": "pg", "database": self.db, **self.m()}}       # the type change alone, from here on
        self.pg.q("ALTER TABLE orders ALTER COLUMN total TYPE numeric", self.db)
        cmp = datastate.compare(fresh, {"db": {"service": "pg", "database": self.db, **self.m()}})
        self.assertIn("1 of the tables and columns", " ".join(cmp["not_expand"]))

    def test_a_prisma_migration_is_seen_and_named(self):
        self.pg.q("""CREATE TABLE _prisma_migrations (id text PRIMARY KEY, migration_name text, finished_at timestamptz,
                     rolled_back_at timestamptz);
                     CREATE TABLE "user" (id serial PRIMARY KEY, email text);
                     INSERT INTO _prisma_migrations VALUES ('a', '20261201_init', now(), NULL);""", self.db)
        a = self.m()
        self.assertEqual(a["ledgers"]["Prisma"]["count"], 1)
        self.assertEqual(datastate.compare({"db": a}, {"db": a})["state"], "same")
        self.pg.q("""ALTER TABLE "user" RENAME COLUMN email TO email_address;
                     INSERT INTO _prisma_migrations VALUES ('b', '20261210_rename_email', now(), NULL);""", self.db)
        b = self.m()
        r = datastate.compare({"db": {**a, "service": "pg", "database": self.db}}, {"db": {**b, "service": "pg", "database": self.db}})
        self.assertEqual(r["state"], "changed")
        self.assertTrue(any("tables and columns" in c for c in r["changes"]), r)
        self.assertTrue(any("20261210_rename_email" in c for c in r["changes"]), r)

    def test_data_alone_is_not_a_schema_change(self):
        self.pg.q("CREATE TABLE note (id serial PRIMARY KEY, body text)", self.db)
        a = self.m()
        self.pg.q("INSERT INTO note (body) SELECT 'x' FROM generate_series(1, 500)", self.db)
        self.assertEqual(datastate.compare({"db": a}, {"db": self.m()})["state"], "same")

    def test_django_and_a_table_that_only_shares_a_ledger_name(self):
        self.pg.q("""CREATE TABLE django_migrations (id serial PRIMARY KEY, app text, name text, applied timestamptz);
                     INSERT INTO django_migrations (app, name, applied) VALUES ('shop', '0001_initial', now());
                     CREATE TABLE migrations (id serial PRIMARY KEY, note text);""", self.db)   # not TypeORM's
        got = self.m()["ledgers"]
        self.assertEqual(got["Django"]["tail"], ["shop.0001_initial"])
        self.assertNotIn("TypeORM", got)

    def test_an_index_counts_as_a_change(self):
        self.pg.q("CREATE TABLE item (id serial PRIMARY KEY, sku text)", self.db)
        a = self.m()
        self.pg.q("CREATE INDEX item_sku ON item (sku)", self.db)
        r = datastate.compare({"db": a}, {"db": self.m()})
        self.assertEqual(r["state"], "changed")
        self.assertIn("indexes", r["changes"][0])


import pctl  # noqa: E402


class LedgerEdges(unittest.TestCase):
    """Ledger changes that keep the same count, and a ledger that disappears, are named as what they are."""
    BASE = {"service": "pg", "database": "shop", "schema": "s1", "sections": {}}

    def led(self, entries):
        return {"count": len(entries), "digest": datastate._digest(entries), "tail": entries[-datastate.TAIL:]}

    def test_rewritten_ledger_with_the_same_count(self):
        then = {"db": {**self.BASE, "ledgers": {"Prisma": self.led(["001_init", "002_users"])}}}
        now = {"db": {**self.BASE, "ledgers": {"Prisma": self.led(["001_init", "002_users_v2"])}}}
        r = datastate.compare(then, now)
        self.assertEqual(r["state"], "changed")
        self.assertIn("Prisma migrations rewritten since (002_users_v2)", r["changes"][0])
        self.assertNotIn("applied since: 0", " ".join(r["changes"]))

    def test_a_ledger_that_is_gone(self):
        then = {"db": {**self.BASE, "ledgers": {"Knex": self.led(["a", "b", "c"])}}}
        now = {"db": {**self.BASE, "ledgers": {}}}
        r = datastate.compare(then, now)
        self.assertEqual(r["state"], "changed")
        self.assertIn("the Knex migration ledger is gone (it had 3 entries)", r["changes"][0])


class RollbackDecisions(unittest.TestCase):
    """rollback(): same schema goes ahead, a changed one needs a person, the watchdog holds."""

    def setUp(self):
        relfix.trust(self, pctl)
        self.tmp = tempfile.TemporaryDirectory()
        t = self.tmp.name
        conf = Path(t) / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{t}/state"\nrun_dir = "{t}/run"\nrepo_dir = "{t}/repo"\n'
                        'memory_budget = "1g"\ndomain = "poc.test"\n')
        self.ctx = pctl.Ctx(conf)
        self.old, self.new = "a" * 64, "b" * 64
        edir = self.ctx.env_dir("shop", "production")
        edir.mkdir(parents=True)
        (edir / "active.json").write_text(f'{{"release": "{self.new}", "previous": "{self.old}"}}')
        then = {"db": {"service": "pg", "database": "shop_production", "schema": "s1", "sections": {"columns": [1, "x"]},
                       "ledgers": {"Prisma": {"count": 1, "digest": "d1", "tail": ["1_init"]}}}}
        with open(edir / "history.jsonl", "w") as f:
            f.write(pctl.json.dumps({"release": self.old, "result": "active", "data": then}) + "\n")
            f.write(pctl.json.dumps({"release": self.new, "result": "active"}) + "\n")
        self.then = then
        self.saved = (pctl.load_release, pctl.deploy, datastate.measure)
        pctl.load_release = lambda ctx, app, env, rid: {"release": rid, "violations": [], "meta": {"bindings": {"db": {}}}}
        self.deployed = []
        pctl.deploy = lambda ctx, spec, **kw: self.deployed.append(spec["release"]) or "deployed"

    def tearDown(self):
        pctl.load_release, pctl.deploy, datastate.measure = self.saved
        self.tmp.cleanup()

    def now_is(self, state):
        datastate.measure = lambda p, ctx, spec: state

    def changed(self):
        return {"db": {**self.then["db"], "schema": "s2", "sections": {"columns": [2, "y"]},
                       "ledgers": {"Prisma": {"count": 2, "digest": "d2", "tail": ["1_init", "2_drop_email"]}}}}

    def test_same_schema_goes_ahead(self):
        self.now_is(self.then)
        self.assertEqual(pctl.rollback(self.ctx, "shop", "production"), "deployed")
        self.assertEqual(self.deployed, [self.old])

    def test_a_changed_schema_needs_a_person(self):
        self.now_is(self.changed())
        with self.assertRaises(pctl.RollbackHeld) as e:
            pctl.rollback(self.ctx, "shop", "production")
        self.assertIn("2_drop_email", str(e.exception))
        self.assertIn("--schema-changed-ok", e.exception.hint)
        self.assertEqual(self.deployed, [])
        self.assertEqual(pctl.rollback(self.ctx, "shop", "production", schema_changed_ok=True), "deployed")

    def test_the_watchdog_holds_instead_of_guessing(self):
        self.now_is(self.changed())
        with self.assertRaises(pctl.RollbackHeld) as e:
            pctl.rollback(self.ctx, "shop", "production", reason="watchdog")
        self.assertIn("not rolled back", str(e.exception))
        self.assertEqual(self.deployed, [])

    def test_no_database_goes_ahead(self):
        hist = self.ctx.env_dir("shop", "production") / "history.jsonl"
        hist.write_text(pctl.json.dumps({"release": self.old, "result": "active"}) + "\n")
        self.now_is(None)                                    # no PostgreSQL binding, then or now
        self.assertEqual(pctl.rollback(self.ctx, "shop", "production", reason="watchdog"), "deployed")

    def test_a_database_that_vanished_is_not_no_database(self):
        """R8-5: 0.20 measured nothing for a binding whose service was gone and called that "no database"."""
        self.now_is(None)                                    # the release ran on db; nothing can be measured now
        with self.assertRaises(pctl.RollbackHeld) as e:
            pctl.rollback(self.ctx, "shop", "production", reason="watchdog")
        self.assertIn("could not be compared", str(e.exception))
        self.assertEqual(self.deployed, [])
        self.now_is({"db": {"service": "pg", "database": "shop_production",
                            "unknown": "service 'pg' is not on this server"}})
        with self.assertRaises(pctl.RollbackHeld):
            pctl.rollback(self.ctx, "shop", "production", reason="watchdog")

    def test_a_missing_service_is_measured_as_unknown(self):
        import services
        with mock.patch.object(services, "load", lambda ctx, name: None):
            got = datastate.measure(pctl, self.ctx, {"meta": {"bindings": {"db": {"service": "pg", "database": "d"}}}})
        self.assertIn("not on this server", got["db"]["unknown"])
        with mock.patch.object(services, "load", lambda ctx, name: {"name": "cache", "kind": "valkey"}):
            got = datastate.measure(pctl, self.ctx, {"meta": {"bindings": {"c": {"service": "cache"}}}})
        self.assertTrue(got["c"]["schemaless"])
        self.assertEqual(datastate.compare(None, got)["state"], "none")

    def unknown(self, recovery=None):
        hist = self.ctx.env_dir("shop", "production") / "history.jsonl"
        hist.write_text(pctl.json.dumps({"release": self.old, "result": "active"}) + "\n" +
                        pctl.json.dumps({"release": self.new, "result": "active"}) + "\n")
        if recovery:
            rdir = self.ctx.release_dir("shop", "production", self.new)
            rdir.mkdir(parents=True)
            (rdir / "spec.json").write_text(pctl.json.dumps({"env_config": {"recovery": recovery}}))
        self.now_is(self.changed())                          # recorded before 0.17: nothing to compare with

    def test_the_watchdog_holds_when_it_cannot_compare(self):
        """0.19: integrity first. Up to 0.18 an automatic rollback went ahead on a database it could not compare."""
        self.unknown()
        with self.assertRaises(pctl.RollbackHeld) as e:
            pctl.rollback(self.ctx, "shop", "production", reason="watchdog")
        self.assertIn("could not be compared", str(e.exception))
        self.assertIn('recovery = "availability"', e.exception.hint)
        self.assertEqual(self.deployed, [])

    def test_availability_first_and_a_person_go_ahead_when_it_cannot_compare(self):
        self.unknown("availability")
        self.assertEqual(pctl.rollback(self.ctx, "shop", "production", reason="watchdog"), "deployed")
        self.assertEqual(pctl.rollback(self.ctx, "shop", "production"), "deployed")      # a person, told it was unknown

    def test_a_person_goes_ahead_when_it_cannot_compare(self):
        self.unknown()
        self.assertEqual(pctl.rollback(self.ctx, "shop", "production"), "deployed")

    def test_availability_first_still_holds_on_a_known_change(self):
        self.unknown("availability")
        hist = self.ctx.env_dir("shop", "production") / "history.jsonl"
        hist.write_text(pctl.json.dumps({"release": self.old, "result": "active", "data": self.then}) + "\n")
        with self.assertRaises(pctl.RollbackHeld):
            pctl.rollback(self.ctx, "shop", "production", reason="watchdog")

if __name__ == "__main__":
    unittest.main()


class RetreatDecision(unittest.TestCase):
    """datastate.retreat_decision: the one rule every path that puts older code back on a database asks (0.24)."""

    def test_the_table(self):
        import datastate as ds
        rows = [  # state, automatic, accepted, recovery -> go
            ("same", True, False, "integrity", True), ("none", True, False, "integrity", True),
            ("changed", True, False, "availability", False), ("changed", False, False, "integrity", False),
            ("changed", False, True, "integrity", True), ("changed", True, True, "integrity", True),
            ("unknown", True, False, "integrity", False), ("unknown", True, False, "availability", True),
            ("unknown", False, False, "integrity", True), (None, True, False, "integrity", False)]
        for state, auto, ok, rec, go in rows:
            with self.subTest(state=state, automatic=auto, accepted=ok, recovery=rec):
                d = ds.retreat_decision({"state": state} if state else {}, automatic=auto, accepted=ok, recovery=rec)
                self.assertEqual(d["go"], go)
