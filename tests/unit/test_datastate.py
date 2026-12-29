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
from types import SimpleNamespace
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


class Recorded(unittest.TestCase):
    def test_the_last_time_it_was_active_counts(self):                                                                # DS20
        run = lambda n, **kw: {"release": "a", "result": "active", "data": {"db": {"schema": n}}, **kw}  # noqa: E731
        hist = [run("first"), run("last"), run("never served", result="failed"), {"release": "a", "result": "active"},
                run("another", release="b")]
        self.assertEqual(datastate.recorded(hist, "a"), {"db": {"schema": "last"}})

    def test_a_database_that_does_not_answer_is_unknown_not_absent(self):                                             # DS22
        spec = {"meta": {"bindings": {"db": {"service": "pg", "database": "shop_production"}}}}
        with mock.patch.object(services, "load", return_value={"name": "pg", "kind": "postgres"}), \
                mock.patch.object(services, "_exec", side_effect=services.ServiceError("the engine does not answer")):
            got = datastate.measure(None, None, spec)
        self.assertEqual(got, {"db": {"service": "pg", "database": "shop_production", "unknown": "the engine does not answer"}})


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

    def shape(self, *, old: dict | None = None, new: dict | None = None, **env_config):
        """Neither release has a PostgreSQL binding; `old` and `new` are what else their specs say."""
        (self.ctx.env_dir("shop", "production") / "history.jsonl").write_text("".join(
            pctl.json.dumps({"release": r, "result": "active"}) + "\n" for r in (self.old, self.new)))
        self.now_is(None)
        rdir = self.ctx.release_dir("shop", "production", self.new)
        rdir.mkdir(parents=True, exist_ok=True)
        (rdir / "spec.json").write_text(pctl.json.dumps({"release": self.new, "meta": {}, "env_config": env_config, **(new or {})}))
        pctl.load_release = lambda ctx, app, env, rid: {"release": rid, "violations": [], "meta": {}, **(old or {})}

    def by_watchdog(self):
        return pctl.rollback(self.ctx, "shop", "production", reason="watchdog")

    SQLITE = {"compose": {"services": {"web": {"volumes": [{"type": "volume", "source": "data", "target": "/data"}]}}}}

    def test_an_app_without_data_goes_ahead(self):
        self.shape()
        self.assertEqual(self.by_watchdog(), "deployed")

    def test_data_the_platform_cannot_see_waits_for_a_person(self):
        """LEAD-1: SQLite in a volume, media in a host directory, a database outside this server that the release
        command migrated. Each was "no database", and the watchdog put the older code back on it."""
        ro = {"compose": {"services": {"web": {"volumes": [{**self.SQLITE["compose"]["services"]["web"]["volumes"][0],
                                                            "read_only": True}]}}}}
        held = {"a volume": ({"new": self.SQLITE}, "volume data"),
                "a volume only the older one had": ({"old": self.SQLITE}, "volume data"),
                "a host directory": ({"new": {"meta": {"host_dirs": [{"source": "/srv/media", "read_only": False}]}}},
                                     "host directory /srv/media"),
                "a release command": ({"new": {"meta": {"release_step": {"command": ["migrate"]}}}}, "ran a release command")}
        for name, (kw, said) in held.items():
            with self.subTest(name):
                self.shape(**kw)
                self.deployed.clear()
                with self.assertRaises(pctl.RollbackHeld) as e:
                    self.by_watchdog()
                self.assertIn(said, str(e.exception))
                self.assertIn('recovery = "availability" in [env.production]', e.exception.hint)
                self.assertEqual(self.deployed, [])
                self.assertEqual(pctl.rollback(self.ctx, "shop", "production"), "deployed")     # a person decides
        for name, kw in {"a read-only volume": {"new": ro},
                         "a release command of the older one": {"old": {"meta": {"release_step": {"command": ["x"]}}}}}.items():
            with self.subTest(name):
                self.shape(**kw)
                self.assertEqual(self.by_watchdog(), "deployed")

    def test_the_owner_can_let_the_watchdog_go_back(self):
        for name, kw in {"availability": {"new": self.SQLITE, "recovery": "availability"},
                         "declared": {"new": {**self.SQLITE, "meta": {"migration": {"kind": "none"}}}}}.items():
            with self.subTest(name):
                self.shape(**kw)
                self.assertEqual(self.by_watchdog(), "deployed")
        self.shape(new={**self.SQLITE, "meta": {"migration": {"kind": "expand"}}})      # data did change, and unseen
        with self.assertRaises(pctl.RollbackHeld):
            self.by_watchdog()

    def test_a_release_in_between_whose_specification_is_gone(self):
        self.shape()
        (self.ctx.release_dir("shop", "production", self.new) / "spec.json").unlink()
        with self.assertRaisesRegex(pctl.RollbackHeld, "missing or refused"):
            self.by_watchdog()

    def test_a_measured_database_decides_for_an_app_with_a_volume(self):
        self.shape(new=self.SQLITE)
        (self.ctx.env_dir("shop", "production") / "history.jsonl").write_text(
            pctl.json.dumps({"release": self.old, "result": "active", "data": self.then}) + "\n")
        self.now_is(self.then)
        self.assertEqual(self.by_watchdog(), "deployed")

    def test_a_database_that_cannot_be_read_now_needs_the_explicit_yes(self):
        """CMP-6: docs/rollback.md promised this refusal; the code let a person through without a word."""
        self.now_is({"db": {"service": "pg", "database": "shop_production", "unknown": "connection refused"}})
        with self.assertRaises(pctl.RollbackHeld) as e:
            pctl.rollback(self.ctx, "shop", "production")
        self.assertIn("cannot be read now", str(e.exception))
        self.assertIn("--schema-changed-ok", e.exception.hint)
        self.assertEqual(pctl.rollback(self.ctx, "shop", "production", schema_changed_ok=True), "deployed")

    def test_the_dry_run_says_the_same(self):
        for check, said in (({"state": "same"}, "unchanged"), ({"state": "changed"}, "--schema-changed-ok"),
                            ({"state": "none"}, ""), ({"state": "unknown", "unseen": True}, "the watchdog does not go back"),
                            ({"state": "unknown", "unreadable": True}, "--schema-changed-ok"),
                            ({"state": "unknown"}, "not recorded when that release ran")):
            with self.subTest(check):
                self.assertIn(said, datastate.said(check))

    def test_the_dry_run_asks_for_the_word_exactly_when_the_rollback_does(self):
        """R14-236: it looked at the database alone. Past a destructive release that left the schema as it was it said "unchanged", and
        past an expansion, which a person may leave without a word, it asked for one."""
        epoch = {"epoch": 2, "by": "b" * 64, "reads": "1", "said": "the data is at epoch 2"}
        checks = {"same": {"state": "same", "changes": []}, "none": {"state": "none", "changes": []},
                  "changed": {"state": "changed", "changes": ["x"], "expand_ok": False},
                  "an expansion": {"state": "changed", "changes": ["x"], "expand_ok": True},
                  "rehearsed": {"state": "changed", "changes": ["x"], "rehearsed": True, "expand_ok": False},
                  "above what it reads": {"state": "changed", "changes": ["x"], "expand_ok": False, "epoch": {**epoch, "ok": False}},
                  "an epoch it reads": {"state": "none", "changes": [], "epoch": {**epoch, "ok": True}},
                  "an epoch it reads, and an expansion": {"state": "changed", "changes": ["x"], "expand_ok": True, "epoch": {**epoch, "ok": True}},
                  "not recorded": {"state": "unknown", "changes": ["x"]}, "unseen": {"state": "unknown", "changes": ["x"], "unseen": True},
                  "unreadable": {"state": "unknown", "changes": ["x"], "unreadable": True}}
        asked = {}
        for name, check in checks.items():
            for kind in datastate.KINDS:
                p = SimpleNamespace(schema_check=lambda *a, c=check: dict(c), kinds_left=lambda *a, k=kind: [k], RollbackHeld=pctl.RollbackHeld,
                                    active_spec_env=lambda *a: {}, step=lambda *a: None)
                ctx, spec = SimpleNamespace(event=lambda *a, **kw: None), {"release": self.old}
                found, _ = datastate.foreseen(p, ctx, "shop", "production", spec)
                with self.subTest(name, kind=kind):
                    try:
                        datastate.admit_rollback(p, ctx, "shop", "production", spec, automatic=False)
                        held = None
                    except pctl.RollbackHeld as e:
                        held = e
                    self.assertEqual("--schema-changed-ok" in datastate.said(found), held is not None, datastate.said(found))
                    self.assertEqual(found["why"] is not None, held is not None)
                    if held:
                        self.assertIn(found["why"].split(":")[0], held.check["why"])
                        asked.setdefault(name, set()).add(kind)
        hard = set(datastate.HARD)
        self.assertEqual(asked, {**dict.fromkeys(checks, hard), **dict.fromkeys(("changed", "rehearsed", "above what it reads", "unreadable"), set(datastate.KINDS)),
                                 "an expansion": set(datastate.KINDS) - {"expand"}, "an epoch it reads, and an expansion": set(datastate.KINDS) - {"expand"}})

    def test_what_the_dry_run_says_of_a_declared_migration(self):
        for kind, state, said in (("destructive", "same", "data: a release that ran since then declared a destructive migration"),
                                  ("irreversible", "none", "data: a release that ran since then declared an irreversible migration"),
                                  ("expand", "changed", "every item it ran with is still there"), ("none", "same", "unchanged since")):
            with self.subTest(kind):
                p = SimpleNamespace(schema_check=lambda *a, s=state: {"state": s, "changes": [], "expand_ok": True}, kinds_left=lambda *a, k=kind: ["none", k],
                                    active_spec_env=lambda *a: {})
                self.assertIn(said, datastate.said(datastate.foreseen(p, None, "shop", "production", {"release": self.old})[0]))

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
