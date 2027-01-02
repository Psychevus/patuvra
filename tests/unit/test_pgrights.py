"""With whose rights the platform works in an app's PostgreSQL database (pctl/pgrights.py, pctl/pgload.py, R15-96, R15-98, R15-100).

What these rules are for is tried on a real engine by tests/realistic/pg_rights_e2e.py; here is who is asked to do what, and what stays when something fails."""
import contextlib
import json
import re
import sys
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import pctl  # noqa: E402
import pgload  # noqa: E402
import pgrights  # noqa: E402
import services  # noqa: E402

SVC = {"name": "pg", "kind": "postgres", "container": "c"}
# written by pg_restore 17.12
LISTED = """;
; Selected TOC Entries:
;
3649; 1262 24831 DATABASE - toc toc_app
3650; 0 0 COMMENT - DATABASE toc toc_app
3651; 0 0 ACL - DATABASE toc toc_app
3652; 0 0 DATABASE PROPERTIES - toc toc_app
8; 2615 25011 SCHEMA - app toc_app
3653; 0 0 COMMENT - SCHEMA app toc_app
3; 3079 24869 EXTENSION - hstore 
942; 1247 25013 DOMAIN app pos toc_app
3461; 2605 25052 CAST - CAST (app.mood AS integer) 
271; 1255 25009 FUNCTION public evt() postgres
225; 1259 25022 TABLE app t toc_app
3657; 0 0 ACL app TABLE t toc_app
229; 1259 25053 MATERIALIZED VIEW app mv toc_app
227; 1259 25035 TABLE app part1 toc_app
232; 1259 25073 TABLE app x postgres toc_app
222; 1259 24997 TABLE public byhand postgres
223; 1259 25004 VIEW public byhandv postgres
3463; 0 0 TABLE ATTACH app part1 toc_app
3635; 0 25022 TABLE DATA app t toc_app
3633; 0 24997 TABLE DATA public byhand postgres
3661; 0 0 SEQUENCE SET app t_id_seq toc_app
3642; 2613 25069 BLOB METADATA - 25069 toc_app
3643; 0 0 BLOBS - 25069 toc_app
3470; 2606 25031 CONSTRAINT app t t_pkey toc_app
3468; 2606 25003 CONSTRAINT public byhand byhand_pkey postgres
3471; 1259 25038 INDEX app part_k_idx toc_app
3477; 2620 25050 TRIGGER app t tr toc_app
3476; 2606 25043 FK CONSTRAINT app c c_tid_fkey toc_app
3630; 6104 25008 PUBLICATION - allt postgres
3631; 6104 25065 PUBLICATION - mine toc_app
2193; 826 25067 DEFAULT ACL app DEFAULT PRIVILEGES FOR TABLES toc_app
3462; 3466 25010 EVENT TRIGGER - et postgres
3638; 0 25053 MATERIALIZED VIEW DATA app mv toc_app
"""
ROLES = {"postgres": True, "toc_app": False, "app": False, "pg_read_all_data": False}


class Engine:
    """Who is told what: `asked` holds (superuser or role, database, text). `answers`: {a word of the question: the answer, or an exception}."""
    ServiceError, PctlError, Session = services.ServiceError, pctl.PctlError, services.Session

    def __init__(self, **answers):
        self.asked, self.answers = [], answers

    def _exec(self, p, svc, sql, db="postgres", timeout=60):
        self.asked.append(("superuser", db, sql))
        for word, got in self.answers.items():
            if word in sql:
                if isinstance(got, Exception):
                    raise got
                return got
        return "{}" if "json_object_agg(r.rolname" in sql else '["postgres", "shop"]' if "json_agg(datname)" in sql else "0\n"

    @staticmethod
    def _with(**kw):
        return kw

    def text(self, who="superuser"):
        return "\n".join(t for w, _, t in self.asked if w == who)


class ForAMoment(unittest.TestCase):
    def test_it_is_no_superuser_and_gone_afterwards_whatever_happens(self):
        for boom in (None, RuntimeError("the work failed")):
            s = Engine()
            with contextlib.suppress(RuntimeError), pgrights.role(s, s, SVC, "shop", pgrights.READ) as (me, word, let_in):
                self.assertRegex(me, "^paas-read-[0-9a-f]{20}$")
                made = s.asked[-1][2]
                self.assertIn(f'CREATE ROLE "{me}" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION INHERIT BYPASSRLS PASSWORD \'{word}\'', made)
                self.assertIn(f'GRANT pg_read_all_data TO "{me}"', made)
                self.assertNotIn("pg_write_all_data", made)
                self.assertFalse(let_in)
                if boom:
                    raise boom
            self.assertEqual([t.split()[0] for _, _, t in s.asked[-5:]], ["SELECT", "SELECT", "SET", "SET", "DROP"])
            self.assertEqual([d for _, d, t in s.asked if "DROP OWNED BY" in t], ["shop", "postgres"], "the rights to a database itself are taken back in any")
            self.assertEqual(s.asked[-1][2], f'DROP ROLE IF EXISTS "{me}";')

    def test_one_that_a_killed_run_left_goes_first_and_does_not_stop_the_work(self):
        s = Engine(json_object_agg=json.dumps({"paas-load-00000001aaaaaaaaaaaa": ["shop", "gone"]}), **{'paas-load-00000001aaaaaaaaaaaa" CASCADE': pctl.PctlError("locked")})
        with pgrights.role(s, s, SVC, "shop", pgrights.LOAD) as (me, _, _):
            self.assertIn("pg_write_all_data", s.asked[-1][2] if "CREATE ROLE" in s.asked[-1][2] else "")
            self.assertNotEqual(me, "paas-load-00000001aaaaaaaaaaaa")
        self.assertIn('DROP OWNED BY "paas-load-00000001aaaaaaaaaaaa" CASCADE', s.text())
        self.assertIn(f"- {pgrights.LEFT_S}", pgrights.LEFT)
        self.assertGreaterEqual(pgrights.LEFT_S, 6 * 3600, "a load may take that long and has moments without a session")

    def test_a_leftover_is_told_by_its_name(self):
        self.assertFalse(pgrights.left(pgrights.name(pgrights.READ)))
        self.assertTrue(pgrights.left(f"paas-read-{int(time.time()) - pgrights.LEFT_S - 60:08x}{'a' * 12}"))
        for other in ("shop", "paas-read-", "paas-read-00000001aaaaaaaaaaaa2", "xpaas-read-00000001aaaaaaaaaaaa"):
            self.assertFalse(pgrights.left(other), other)

    def test_no_backup_holds_one(self):
        me = "paas-load-6b361ac947f0b3288d79"
        keep = 'CREATE ROLE shop;\nALTER ROLE shop WITH NOSUPERUSER LOGIN PASSWORD \'SCRAM-SHA-256$x\';\nGRANT shop TO boss WITH INHERIT TRUE GRANTED BY postgres;\n-- paas-load is no role\n'
        gone = f'CREATE ROLE "{me}";\nALTER ROLE "{me}" WITH NOSUPERUSER LOGIN;\nALTER ROLE "{me}" SET lo_compat_privileges TO \'on\';\nGRANT shop TO "{me}" WITH INHERIT TRUE GRANTED BY postgres;\n'
        self.assertEqual(pgrights.without(keep + gone), keep)
        self.assertIn(pgrights.NAMES, services.FP_ROLES)

    def test_the_superuser_s_own_session_is_not_the_database_s_to_arrange(self):
        asked = []
        p = SimpleNamespace(run=lambda cmd, **kw: asked.append(cmd) or SimpleNamespace(stdout=""))
        services._exec(p, SVC, "SELECT 1", db="shop")
        self.assertIn("PGOPTIONS=-c search_path=pg_catalog,pg_temp -c pg_stat_statements.track=none", asked[0])


class Reading(unittest.TestCase):
    def reading(self, answers=None, sessions=("ok",)):
        s, self.cmds, self.said, tries = Engine(**(answers or {})), [], [], iter(sessions)

        class Sess:
            def __init__(me, cmd, env):
                self.cmds.append((cmd, env))
                me.how = next(tries)

            def q(me, sql, many=False, timeout=0):
                if me.how != "ok":
                    raise services.ServiceError(me.how)
                self.said.append(sql)
                return "row"

            def close(me):
                self.said.append("closed")
        s.Session = Sess
        return s

    def test_an_app_s_rows_are_asked_by_a_role_in_a_transaction_that_changes_nothing(self):
        s = self.reading()
        with pgrights.reading(s, s, SVC, "shop") as r:
            r.q("SELECT count(*) FROM t;")
            r.at_once("SET x = 1")
            r.q("SELECT 2")
        cmd, env = self.cmds[0]
        self.assertRegex(cmd[cmd.index("-U") + 1], "^paas-read-")
        self.assertNotIn(env["PGPASSWORD"], " ".join(cmd))
        self.assertEqual(self.said, ["SELECT 1", "BEGIN READ ONLY;\nSELECT count(*) FROM t;\nCOMMIT", "SET x = 1", "BEGIN ISOLATION LEVEL REPEATABLE READ, READ ONLY",
                                     "SELECT pg_export_snapshot()", "SELECT 2", "closed"])

    def test_the_right_to_come_in_is_taken_back_as_soon_as_it_is_in(self):
        """A dump that is written meanwhile would hold it, and the engine it is loaded into has no such role."""
        s = self.reading({"CREATE ROLE": "1\n"})
        with pgrights.reading(s, s, SVC, 'od"d') as r:
            self.assertRegex(s.asked[-1][2], '^REVOKE CONNECT ON DATABASE "od""d" FROM "paas-read-')
            self.assertEqual(r.q("SELECT 3"), "row")
        s = self.reading()
        with pgrights.reading(s, s, SVC, "shop"):
            self.assertNotIn("REVOKE CONNECT", s.text())

    def test_a_full_engine_is_asked_again_and_another_error_is_not(self):
        with mock.patch.object(pgrights.time, "sleep"):
            s = self.reading(sessions=("FATAL:  sorry, too many clients already", "ok"))
            with pgrights.reading(s, s, SVC, "shop"):
                self.assertEqual(len(self.cmds), 2)
            s = self.reading(sessions=("FATAL:  no such database", "ok"))
            with self.assertRaises(services.ServiceError), pgrights.reading(s, s, SVC, "shop"):
                pass
        self.assertEqual(len(self.cmds), 1)
        self.assertIn("DROP ROLE", s.asked[-1][2])


class WhoMakesWhat(unittest.TestCase):
    def test_owners_are_read_from_the_end_of_the_line(self):
        got = {e[0]: e for e in pgload.entries(LISTED, ROLES)}
        self.assertEqual(got["232"], ("232", "", 1259, "toc_app", "TABLE app x postgres toc_app"), "a table called \"x postgres\" belongs to its owner")
        self.assertEqual((got["3"][1:4], got["222"][3]), (("EXTENSION", 3079, ""), "postgres"))
        self.assertIsNone(pgload.entries("5; 1259 9 TABLE app t nobody_here\n", ROLES)[0][3])
        # a table in a schema that is called DATA, and one that is called like a kind that runs nothing
        self.assertEqual(pgload.entries("5; 1259 9 TABLE DATA t toc_app\n6; 0 9 TABLE DATA app t toc_app\n", ROLES), [("5", "", 1259, "toc_app", "TABLE DATA t toc_app"),
                                                                                                                          ("6", "TABLE DATA", 0, "toc_app", "TABLE DATA app t toc_app")])

    def test_nothing_that_runs_what_an_app_wrote_is_the_superuser_s(self):
        got = pgload.plan(pgload.entries(LISTED, ROLES), ROLES)
        self.assertEqual(got["itself"], ["3649", "3650", "3651", "3652"])
        self.assertEqual(got["first"], [(True, ["8"]), (False, ["3653"]), (True, ["3"]), (False, ["942"]), (True, ["3461", "271"]), (False, ["225", "229", "227", "232"]),
                                        (True, ["222", "223"]), (False, ["3463"])], "a partition's bound is written down by the role (3463)")
        self.assertEqual(got["rows"], ["3635", "3633", "3661", "3642", "3643", "3470", "3468", "3471", "3477", "3476", "3631"], "also the rows and keys of a person's table (3633, 3468)")
        self.assertEqual((got["rest"], got["views"], got["events"]), (["3657", "3630", "2193"], ["3638"], ["3462"]))
        by_superuser = {n for su, ns in got["first"] if su for n in ns} | {*got["itself"], *got["rest"], *got["events"]}
        for num, kind, _, _, text in pgload.entries(LISTED, ROLES):
            if kind in pgload.RUNS or kind == "MATERIALIZED VIEW DATA":
                self.assertNotIn(num, by_superuser, text)
        everything = [n for _, ns in got["first"] for n in ns] + [n for k in ("itself", "rows", "rest", "views", "events") for n in got[k]]
        self.assertEqual(sorted(everything), sorted(e[0] for e in pgload.entries(LISTED, ROLES)), "each once")

    def test_a_name_does_not_make_an_app_s_thing_the_superuser_s(self):
        for text in ("7; 1259 9 TABLE SCHEMA x toc_app", "7; 1255 9 FUNCTION EXTENSION f() toc_app", "7; 1259 9 TABLE ACL t toc_app", "7; 1247 9 DOMAIN CAST pos toc_app",
                     "7; 1255 9 FUNCTION app f() postgres toc_app"):
            got = pgload.plan(pgload.entries(text + "\n", ROLES), ROLES)
            self.assertEqual(got["first"], [(False, ["7"])], text)

    def test_a_load_gives_the_engine_s_own_tables_back_even_if_it_fails(self):
        lent = json.dumps({"tables": [[24997, "postgres"]], "rights": [["CREATE ON SCHEMA public", '"toc_app"']]})
        s = Engine(json_build_object=lent)
        load = pgload.Load(s, s, SVC, "toc", ("paas-load-x", "pw", False))
        load.owners = ["toc_app"]
        with self.assertRaises(ValueError), load.lent():
            self.assertIn('GRANT "toc_app" TO "paas-load-x"', s.asked[0][2])
            self.assertIn('GRANT CREATE ON SCHEMA public TO "toc_app";', s.asked[-1][2])
            self.assertIn("c.oid = 24997", s.asked[-1][2])
            raise ValueError
        self.assertRegex(s.asked[-1][2], r"(?s)relowner|OWNER TO %I', n.nspname, c.relname, 'postgres'\).*c.oid = 24997.*REVOKE CREATE ON SCHEMA public FROM \"toc_app\";")

    def test_the_rows_of_an_archive_are_written_by_the_role(self):
        s, ran, piped = Engine(**{"json_object_agg(rolname, rolsuper)": json.dumps(ROLES), "json_build_object": json.dumps({"tables": [], "rights": []})}), [], []

        class Out:
            data = [b"head", b""]

            def read(self, n):
                return self.data.pop(0) if self.data else b""

        def run(cmd, input=None, **kw):
            ran.append((cmd[cmd.index("-U") + 1] if "-U" in cmd else None, cmd, input))
            return SimpleNamespace(returncode=0, stdout=LISTED.encode(), stderr=b"")

        def pipe(a, dst, **kw):
            piped.append((dst[dst.index("-U") + 1], b"".join(kw["through"](Out()))))
            return "sum", 7, None
        s.run, s._pipe, s._start = run, pipe, lambda *a: SimpleNamespace(stdout=Out(), poll=lambda: 0)
        self.assertEqual(pgload.archive(s, s, SVC, "toc", ["pg_dump"], create=True, then="SELECT 'then'"), ("sum", 7))
        self.assertEqual(len(piped), 1)
        self.assertRegex(piped[0][0], "^paas-load-")
        lists = [i.replace(";\n", " ").split() for _, c, i in ran if isinstance(i, str) and "cat >" in c[-1]]
        by = [who for who, c, _ in ran if who and "pg_restore" in " ".join(c)]
        self.assertEqual(len(by), len(lists) - 1, "one of the lists is the pipe's")
        rows = lists.index(["3635", "3633", "3661", "3642", "3643", "3470", "3468", "3471", "3477", "3476", "3631"])
        by.insert(rows, piped[0][0])
        for numbers, who in zip(lists, by):
            if set(numbers) & {"3635", "3633", "3470", "3471", "3476", "3463", "3638", "942"}:
                self.assertRegex(who, "^paas-load-", numbers)
        self.assertRegex(ran[-2][0], "^paas-load-", "what the platform adds at the end touches the app's tables")
        self.assertEqual(ran[-2][2], "SELECT 'then'")


class Settings(unittest.TestCase):
    """R15-100: a database that was put back in the live one's place had lost what a person had set for it."""

    def said(self, conf, rights=(), comment=None, there=("shop", "reader")):
        s = Engine(**{"SELECT json_agg(rolname) FROM pg_roles": json.dumps(list(there)), "shobj_description": json.dumps([comment, list(rights)]), "pg_db_role_setting": json.dumps(conf)})
        return pgload.settings(s, s, {"container": "eng"}, "shop", "shop_new", SVC).splitlines()

    def test_settings_comment_and_rights_go_along(self):
        self.assertEqual(self.said([[None, ["statement_timeout=20min", 'search_path=app, "od;d", public']], ["shop", ["work_mem=8MB"]]],
                                   [["reader", "CONNECT", True], ["gone", "CONNECT", False], ["paas-load-6b361ac947f0b3288d79", "CONNECT", False]], "it's"),
                         ['COMMENT ON DATABASE "shop_new" IS \'it\'\'s\';', 'GRANT CONNECT ON DATABASE "shop_new" TO "reader" WITH GRANT OPTION;',
                          'ALTER DATABASE "shop_new" SET "statement_timeout" TO \'20min\';', 'ALTER DATABASE "shop_new" SET "search_path" TO \'app\', \'od;d\', \'public\';',
                          'ALTER ROLE "shop" IN DATABASE "shop_new" SET "work_mem" TO \'8MB\';'])

    def test_a_role_that_is_not_there_any_more_does_not_stop_it(self):
        self.assertEqual(self.said([["gone", ["work_mem=8MB"]]]), [])

    def test_a_setting_is_one_statement_whatever_the_app_wrote_into_it(self):
        for evil in ("search_path=public; ALTER ROLE shop SUPERUSER", "app.x=' ; ALTER ROLE shop SUPERUSER; --", 'search_path="a""; ALTER ROLE shop SUPERUSER; --"'):
            (line,) = self.said([[None, [evil]]])
            self.assertEqual(re.sub(r"'(?:[^']|'')*'|\"(?:[^\"]|\"\")*\"", "", line).count(";"), 1, line)
        self.assertEqual(self.said([[None, ["app.x y=1", "a;b=1"]]]), [], "no name PostgreSQL would take")


if __name__ == "__main__":
    unittest.main()
