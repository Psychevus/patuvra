"""The schema of a restored copy, compared with the backup's (pctl/schemaproof.py, R14-57), and what a project added to
Supabase's own schemas (pctl/supabase_own.py, R14-56). On a real PostgreSQL when its binaries are installed."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "pctl"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import datastate  # noqa: E402
import schemaproof as SP  # noqa: E402
import services as S  # noqa: E402
import supabase as SB  # noqa: E402
import supabase_own as OWN  # noqa: E402
from test_datastate import PG_BIN, Postgres  # noqa: E402

REAL = unittest.skipUnless(PG_BIN and (PG_BIN / "pg_dump").exists(), "needs PostgreSQL's server binaries (postgresql-16)")
SHOP = """
CREATE TABLE t (id serial PRIMARY KEY, a int, b int, st varchar(20) NOT NULL DEFAULT 'new' CHECK (st IN ('new', 'paid')), c text,
  CHECK (a BETWEEN 1 AND 5 AND b > 0), g bool GENERATED ALWAYS AS (a BETWEEN 1 AND 5 AND st IN ('x', 'y')) STORED);
ALTER TABLE t ENABLE ROW LEVEL SECURITY;
CREATE POLICY p ON t USING (st IN ('new', 'paid') AND (a BETWEEN 1 AND 5 OR c = 'x'));
CREATE VIEW v AS SELECT id, st FROM t WHERE a BETWEEN 1 AND 5 AND b = 1 AND st IN ('new', 'paid');
CREATE INDEX i ON t (lower(st)) WHERE st IN ('new', 'paid') AND a BETWEEN 1 AND 5;
CREATE FUNCTION f() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN new; END';
CREATE TRIGGER tr BEFORE UPDATE ON t FOR EACH ROW WHEN (new.st IN ('new', 'paid') AND new.a BETWEEN 1 AND 5 AND new.b = 1) EXECUTE FUNCTION f();
"""


def carry(src: Postgres, a: str, dst: Postgres, b: str) -> None:
    d = subprocess.run([str(PG_BIN / "pg_dump"), "-h", src.dir, "-p", str(src.port), "-U", "postgres", a], capture_output=True, text=True, check=True)
    dst.q("\n".join(x for x in d.stdout.splitlines() if not x.startswith(("\\restrict", "\\unrestrict"))), b)


@REAL
class RealDatabase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pg = Postgres()

    @classmethod
    def tearDownClass(cls):
        cls.pg.stop()

    def fp(self, db, sections=None):
        return S.fingerprint(lambda q: self.pg.q(q, db), sections)

    def two(self, change: str = ""):
        a, b = "a" + self._testMethodName[-20:], "b" + self._testMethodName[-20:]
        self.pg.q(f"CREATE DATABASE {a}")
        self.pg.q(f"CREATE DATABASE {b}")
        self.pg.q(SHOP, a)
        carry(self.pg, a, self.pg, b)
        if change:
            self.pg.q(change, b)
        return a, b

    def test_the_same_schema_is_the_same_after_a_dump_and_a_restore(self):
        a, b = self.two()
        old = S.compare_fingerprints(self.fp(a, S.PG_SCHEMA_SECTIONS), self.fp(b, S.PG_SCHEMA_SECTIONS))
        self.assertEqual(old["different_schema_sections"], ["columns", "constraints", "indexes", "policies", "triggers", "views"])     # up to 0.25
        now = S.compare_fingerprints(self.fp(a), self.fp(b))
        self.assertEqual((now["different_schema_sections"], now["schema_identical"], now["content_identical"]), ([], True, True))

    def test_a_real_difference_is_one(self):
        for n, (change, where) in enumerate({
                "ALTER TABLE t DROP CONSTRAINT t_st_check; ALTER TABLE t ADD CONSTRAINT t_st_check CHECK (st IN ('new', 'sent'))": ["constraints"],
                "DROP POLICY p ON t; CREATE POLICY p ON t USING (st IN ('new', 'paid') AND (a BETWEEN 1 AND 6 OR c = 'x'))": ["policies"],
                "CREATE OR REPLACE VIEW v AS SELECT id, st FROM t WHERE a BETWEEN 1 AND 5 AND b = 1": ["views"],
                "DROP INDEX i": ["indexes"], "DROP TRIGGER tr ON t": ["triggers"],
                "ALTER TABLE t ALTER c TYPE varchar(5)": ["columns"], "ALTER TABLE t ALTER b SET DEFAULT 3": ["columns"]}.items()):
            a, b = f"d{n}", f"e{n}"
            self.pg.q(f"CREATE DATABASE {a}")
            self.pg.q(f"CREATE DATABASE {b}")
            self.pg.q(SHOP if "ALTER c" not in change else SHOP.replace(" OR c = 'x'", ""), a)
            carry(self.pg, a, self.pg, b)
            self.pg.q(change, b)
            self.assertEqual(S.compare_fingerprints(self.fp(a), self.fp(b))["different_schema_sections"], where, change)

    def test_a_backup_of_an_older_release_is_measured_its_way(self):
        a, b = self.two()
        used = SP.as_measured(S.pg_fp_definition(S.PG_SCHEMA_SECTIONS), S.PG_PROOF_SECTIONS, S.PG_SCHEMA_SECTIONS)
        self.assertEqual(used, S.PG_SCHEMA_SECTIONS)
        cmp = SP.judge(S.apply_comparability(S.compare_fingerprints(self.fp(a, S.PG_SCHEMA_SECTIONS), self.fp(b, used)),
                                             S.comparable(S.pg_fp_definition(S.PG_SCHEMA_SECTIONS), S.pg_fp_definition(used))), used, S.PG_PROOF_SECTIONS)
        self.assertEqual(cmp["different_schema_sections"], [])
        self.assertEqual(cmp["not_comparable_sections"], ["columns", "constraints", "indexes", "policies", "triggers", "views"])
        chk = SP.verdict(dict(cmp), True)
        self.assertEqual((chk["ok"], chk["unproven"]), (False, True))              # a restore keeps it, a drill does not call it proven


@REAL
class PutBack(unittest.TestCase):
    """R14-240: the database of a release was put back from a backup, and PostgreSQL writes some expressions in another way in the copy. A
    release compares its database with what it was when it went live last: it called that another schema, and no rollback went ahead."""

    @classmethod
    def setUpClass(cls):
        cls.pg = Postgres()

    @classmethod
    def tearDownClass(cls):
        cls.pg.stop()

    def measured(self, db: str) -> dict:
        return {"DATABASE_URL": {"service": "main", "database": "shop", **datastate.measure_db(lambda q: self.pg.q(q, db), S.FP_SCHEMA)}}

    def put_back(self, change: str = "", before: str = "") -> tuple[dict, dict]:
        """(what a release saw, what is there after the restore and `change`)."""
        name = self._testMethodName[-24:]
        self.pg.q(f"CREATE DATABASE a{name}")
        self.pg.q(SHOP + "CREATE TABLE plain (id int PRIMARY KEY, note text);", f"a{name}")
        then = self.measured(f"a{name}")
        if before:
            self.pg.q(before, f"a{name}")
        self.pg.q(f"CREATE DATABASE b{name}")
        carry(self.pg, f"a{name}", self.pg, f"b{name}")
        if change:
            self.pg.q(change, f"b{name}")
        self.addCleanup(lambda: [self.pg.q(f"DROP DATABASE {x}{name}") for x in "ab"])
        return then, self.measured(f"b{name}")

    def test_the_same_schema_in_its_copy(self):
        then, now = self.put_back()
        one, two = then["DATABASE_URL"], now["DATABASE_URL"]
        self.assertNotEqual(one["schema"], two["schema"], "PostgreSQL does write it in another way: else this proves nothing")
        self.assertTrue(datastate.is_copy(one, two))
        self.assertEqual(sorted(one["alike"]), ["columns", "constraints", "indexes", "policies", "triggers", "views"])
        self.assertEqual(datastate.compare(then, now), {"state": "same", "changes": []})
        self.assertEqual(datastate.expand_consistent(then, now), (True, []))

    def test_as_measured_by_an_older_platform(self):
        then, now = self.put_back()
        for k in ("id", "alike"):
            del then["DATABASE_URL"][k]
        self.assertEqual(datastate.compare(then, now)["state"], "changed", "a record without them is compared by its text, as up to 0.26")

    def test_what_did_change_is_said(self):
        for n, (change, says, expand) in enumerate((
                ("ALTER TABLE plain ADD COLUMN extra text", "columns", False),       # in a copy, not told from a removal in the columns
                ("CREATE TABLE more (id int)", "tables", False),
                ("CREATE FUNCTION g() RETURNS int LANGUAGE sql AS 'SELECT 1'", "functions", True),
                ("ALTER TABLE t DROP CONSTRAINT t_st_check", "constraints", False),
                ("DROP POLICY p ON t; CREATE POLICY p ON t USING (st IN ('new', 'paid') AND (a BETWEEN 1 AND 6 OR c = 'x'))", "policies", False))):
            with self.subTest(change):
                self._testMethodName = f"test_change_{n}"
                then, now = self.put_back(change)
                cmp = datastate.compare(then, now)
                self.assertEqual((cmp["state"], cmp["expand_ok"]), ("changed", expand), cmp)
                self.assertRegex(cmp["changes"][0], rf"schema changed \(.*{says}")
                if not expand:
                    self.assertRegex(cmp["not_expand"][0], "put back from a backup since" if says != "functions" else ".")

    def test_a_migration_that_the_backup_holds_already(self):
        then, now = self.put_back(before="ALTER TABLE plain DROP COLUMN note")
        cmp = datastate.compare(then, now)
        self.assertEqual((cmp["state"], cmp["expand_ok"]), ("changed", False))
        self.assertIn("DATABASE_URL (main/shop): schema changed (tables and columns)", cmp["changes"][0])

    def test_in_one_and_the_same_database_the_text_counts(self):
        """Nothing rewrites it there, so another text is a change that somebody made."""
        self.pg.q("CREATE DATABASE stays")
        self.addCleanup(lambda: self.pg.q("DROP DATABASE stays"))
        self.pg.q(SHOP, "stays")
        then = self.measured("stays")
        self.assertEqual(datastate.compare(then, self.measured("stays")), {"state": "same", "changes": []})
        self.pg.q("ALTER TABLE t DROP CONSTRAINT t_st_check; ALTER TABLE t ADD CONSTRAINT t_st_check CHECK (((st)::text = ANY (ARRAY['new'::text, 'paid'::text])))", "stays")
        cmp = datastate.compare(then, self.measured("stays"))
        self.assertEqual((cmp["state"], cmp["changes"]), ("changed", ["DATABASE_URL (main/shop): schema changed (constraints)"]))


class Judgement(unittest.TestCase):
    now = {"columns": "new c", "types": "t"}
    former = {"columns": "old c", "types": "t"}

    def test_only_what_the_record_names_is_asked_the_old_way(self):
        rec = lambda **k: {"schema": {x: SP.digest(v) for x, v in k.items()}}  # noqa: E731
        self.assertEqual(SP.as_measured(rec(columns="old c", types="t"), self.now, self.former), self.former)
        self.assertEqual(SP.as_measured(rec(columns="new c", types="t"), self.now, self.former), self.now)
        self.assertEqual(SP.as_measured(rec(columns="older still", types="t"), self.now, self.former), self.now)
        self.assertEqual(SP.as_measured(None, self.now, self.former), self.former)       # older than the record

    def test_a_difference_in_a_section_measured_now_stays_one(self):
        cmp = {"schema_identical": False, "different_schema_sections": ["columns", "types"]}
        SP.judge(cmp, self.former, self.now)
        self.assertEqual((cmp["different_schema_sections"], cmp["not_comparable_sections"]), (["types"], ["columns"]))
        self.assertNotIn("unproven", SP.verdict(cmp, True))

    def test_the_verdict(self):
        self.assertEqual(SP.verdict({"schema_identical": True}, True), {"schema_identical": True, "ok": True})
        self.assertFalse(SP.verdict({"schema_identical": True}, False)["ok"])
        lost = SP.verdict({"schema_identical": False, "not_comparable_sections": ["views"]}, False)       # rows differ: that is what counts
        self.assertEqual((lost["ok"], lost.get("unproven")), (False, None))

    def test_an_app_s_releases_are_still_compared_by_the_text_as_it_is(self):
        """datastate compares one database with itself: records made before the upgrade stay comparable."""
        self.assertEqual(S.FP_SCHEMA, S.fp_schema(S.PG_SCHEMA_SECTIONS))
        self.assertNotIn("regexp_replace", S.FP_SCHEMA + S.FP_ITEMS)
        self.assertEqual(S.pg_fp_definition(S.PG_SCHEMA_SECTIONS)["schema"]["constraints"], "78ff45d70909")


ENGINE = """
CREATE ROLE supabase_admin SUPERUSER LOGIN; CREATE ROLE supabase_auth_admin; CREATE ROLE supabase_storage_admin;
CREATE ROLE anon; CREATE ROLE authenticated; CREATE ROLE authenticator LOGIN; CREATE ROLE service_role;
ALTER ROLE anon SET statement_timeout TO '3s'; ALTER ROLE authenticator SET session_preload_libraries TO 'auto_explain';
SET ROLE supabase_admin; CREATE SCHEMA auth; CREATE SCHEMA storage; GRANT ALL ON SCHEMA auth TO supabase_auth_admin; GRANT ALL ON SCHEMA storage TO supabase_storage_admin;
GRANT USAGE ON SCHEMA storage TO anon;
SET ROLE supabase_auth_admin; CREATE TABLE auth.users (id int PRIMARY KEY, email text); CREATE FUNCTION auth.uid() RETURNS int LANGUAGE sql AS 'SELECT 1';
SET ROLE supabase_storage_admin; CREATE TABLE storage.objects (id int, bucket_id text, name text, owner int); ALTER TABLE storage.objects ENABLE ROW LEVEL SECURITY;
CREATE FUNCTION storage.touch() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN new; END';
CREATE TRIGGER touched BEFORE UPDATE ON storage.objects FOR EACH ROW EXECUTE FUNCTION storage.touch(); RESET ROLE;
CREATE FUNCTION public.ddl() RETURNS event_trigger LANGUAGE plpgsql AS 'BEGIN END'; CREATE FUNCTION public.new_person() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN new; END';
"""
PROJECT = """
CREATE FUNCTION auth.tenant(x text DEFAULT 'a') RETURNS text LANGUAGE sql STABLE AS $f$ SELECT 'it''s \\ `one` $1' $f$; REVOKE ALL ON FUNCTION auth.tenant FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth.tenant TO authenticated;
CREATE POLICY "own files" ON storage.objects TO authenticated, anon USING (bucket_id = 'pics' AND owner = auth.uid()) WITH CHECK (owner BETWEEN 1 AND 5 AND name <> 'x');
CREATE POLICY nobody ON storage.objects AS RESTRICTIVE FOR DELETE USING (false);
CREATE TRIGGER on_auth_user_created AFTER INSERT ON auth.users FOR EACH ROW EXECUTE FUNCTION public.new_person();
CREATE TRIGGER off AFTER UPDATE OF email ON auth.users FOR EACH ROW WHEN (new.email <> '') EXECUTE FUNCTION public.new_person(); ALTER TABLE auth.users DISABLE TRIGGER off;
CREATE ROLE reporting; GRANT USAGE ON SCHEMA storage TO reporting; GRANT SELECT ON storage.objects TO reporting WITH GRANT OPTION; GRANT SELECT (id) ON auth.users TO reporting;
ALTER ROLE anon RESET statement_timeout; ALTER ROLE authenticated SET search_path TO public, "Odd one"; ALTER ROLE service_role SET pgrst.db_max_rows TO '500';
DO $x$ BEGIN EXECUTE format('ALTER DATABASE %I SET app.region TO %L', current_database(), 'a, "b" = c'); END $x$;
CREATE EVENT TRIGGER watch ON ddl_command_end WHEN TAG IN ('CREATE TABLE', 'DROP TABLE') EXECUTE FUNCTION public.ddl();
"""


@REAL
class WhatAProjectAdded(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.src, cls.dst = Postgres(), Postgres()
        cls.src.q(ENGINE)
        cls.src.q(PROJECT)

    @classmethod
    def tearDownClass(cls):
        cls.src.stop()
        cls.dst.stop()

    @staticmethod
    def added(pg, storage=True):
        return pg.q("SET search_path = pg_catalog; " + OWN.section_sql(storage) + " ORDER BY 1")

    @staticmethod
    def alike(pg):
        return pg.q("SET search_path = pg_catalog; " + SP.loosened({OWN.SECTION: OWN.section_sql(True)})[OWN.SECTION] + " ORDER BY 1")

    def script(self, kind, storage=True, **env):
        r = subprocess.run(["sh", "-c", OWN.dump_script(kind, storage)], capture_output=True, text=True, env={
            "PATH": "/usr/bin:/bin", "PGHOST": self.src.dir, "PGPORT": str(self.src.port), "PGUSER": "postgres", "PGDATABASE": "postgres", **env})
        self.assertEqual((r.returncode, r.stderr), (0, ""))
        return r.stdout

    def test_all_of_it_comes_back(self):
        self.dst.q(ENGINE + "CREATE ROLE reporting;")
        want = self.added(self.src)
        for what in ("CREATE POLICY \"own files\"", "AS RESTRICTIVE FOR DELETE TO PUBLIC", "on_auth_user_created", "DISABLE TRIGGER off", "WITH GRANT OPTION",
                     "GRANT SELECT (id) ON TABLE auth.users TO reporting", "SET \"pgrst.db_max_rows\" TO '500'", "SET search_path TO public, \"Odd one\"",
                     "SET \"app.region\" TO 'a, \"b\" = c'", "CREATE EVENT TRIGGER watch ON ddl_command_end WHEN TAG IN ('CREATE TABLE', 'DROP TABLE')",
                     "FUNCTION auth.tenant(", "GRANT EXECUTE ON FUNCTION auth.tenant(text) TO authenticated"):
            self.assertIn(what, want)
        for not_ours in ("touched", "auth.uid() RETURNS", "preload_libraries", "ON SCHEMA storage TO anon"):       # the engine's own
            self.assertNotIn(not_ours, want)
        self.assertNotEqual(self.alike(self.dst), self.alike(self.src))
        self.dst.q(self.script("own_functions"))
        self.dst.q(self.script("own"))
        self.assertEqual(self.alike(self.dst), self.alike(self.src))
        self.assertEqual(self.dst.q("SELECT count(*) FROM pg_db_role_setting WHERE setrole = 'anon'::regrole"), "0")       # taken away there too

    def test_one_that_cannot_be_made_is_named_and_the_rest_is_there(self):
        self.addCleanup(self.src.q, "ALTER FUNCTION public.renamed() RENAME TO new_person")
        self.src.q("ALTER FUNCTION public.new_person() RENAME TO renamed")
        pg = Postgres()
        self.addCleanup(pg.stop)
        pg.q(ENGINE + "CREATE ROLE reporting;")
        r = subprocess.run(["psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "--single-transaction", "-h", pg.dir, "-p", str(pg.port), "-U", "postgres"],
                           input=self.script("own_functions") + self.script("own"), text=True, capture_output=True)
        bad = OWN.failed(r.stderr)
        self.assertEqual((r.returncode, len(bad)), (0, 2))
        self.assertTrue(all("function public.renamed() does not exist" in x for x in bad), bad)
        self.assertIn("CREATE POLICY nobody", self.added(pg))

    def test_a_plane_without_storage_carries_what_is_on_auth(self):
        self.assertNotIn("storage.objects", self.added(self.src, storage=False))
        self.assertIn("on_auth_user_created", self.added(self.src, storage=False))
        self.assertNotIn("storage.objects", self.script("own", storage=False))

    def test_the_fingerprint_has_it(self):
        def fp(pg):
            return json.loads(pg.q("SET search_path = pg_catalog; " + SB.schema_fp_sql(storage=True)).splitlines()[-1])[OWN.SECTION]
        want = fp(self.src)
        self.src.q("ALTER TABLE auth.users ENABLE TRIGGER off")
        self.addCleanup(self.src.q, "ALTER TABLE auth.users DISABLE TRIGGER off")
        self.assertNotEqual(fp(self.src), want)


class WhereItStands(unittest.TestCase):
    def test_functions_before_the_schema_and_the_rest_last(self):
        self.assertEqual(SB.RESTORE_ORDER, ("roles", "own_functions", "schema", "data", "cron", "vault", "own"))
        self.assertEqual({k for k, _ in SB.DUMPS}, set(SB.RESTORE_ORDER))
        self.assertIn("FROM pg_policy", SB._dump_cmd("own", ["docker", "exec", "c1"], "0000-1", True)[-1])
        self.assertIn("SNAPSHOT=0000-1", SB._dump_cmd("own", ["docker", "exec", "c1"], "0000-1"))


if __name__ == "__main__":
    unittest.main()
