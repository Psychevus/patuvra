"""The scheduled SQL jobs of a database (host/db-jobs/paas-db-jobs): when one is due, and with whose rights it and the platform's own words run."""
import datetime as dt
import importlib.machinery
import importlib.util
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
loader = importlib.machinery.SourceFileLoader("dbjobs", str(ROOT / "host/db-jobs/paas-db-jobs"))
m = importlib.util.module_from_spec(importlib.util.spec_from_loader("dbjobs", loader))
loader.exec_module(m)


def at(*a):
    return dt.datetime(*a, tzinfo=dt.timezone.utc)


class Schedule(unittest.TestCase):
    def test_a_preview_s_copies_are_not_run(self):
        self.assertEqual(m.wanted(["psychevus_production", "psychevus_production_pr_12", "", "app_pr_x", "a_pr_1234567"]),
                         ["psychevus_production", "app_pr_x", "a_pr_1234567"])

    def test_minute_steps(self):
        s = m.parse("*/15 * * * *")
        self.assertEqual([t.minute for t in m.upcoming("*/15 * * * *", at(2026, 12, 8, 10, 1), 4)], [15, 30, 45, 0])
        self.assertTrue(m.matches(s, at(2026, 12, 8, 10, 0)))
        self.assertFalse(m.matches(s, at(2026, 12, 8, 10, 7)))

    def test_daily(self):
        self.assertEqual(m.upcoming("17 3 * * *", at(2026, 12, 8, 3, 17), 2), [at(2026, 12, 9, 3, 17), at(2026, 12, 10, 3, 17)])
        self.assertEqual(m.upcoming("@hourly", at(2026, 12, 8, 3, 17), 1), [at(2026, 12, 8, 4, 0)])

    def test_day_of_the_month_or_of_the_week(self):
        s = m.parse("0 0 1 * mon")                                  # the 1st, or any Monday
        self.assertTrue(m.matches(s, at(2026, 12, 1, 0, 0)))        # Tuesday the 1st
        self.assertTrue(m.matches(s, at(2026, 12, 7, 0, 0)))        # Monday
        self.assertFalse(m.matches(s, at(2026, 12, 8, 0, 0)))       # Tuesday the 8th
        self.assertFalse(m.matches(m.parse("0 0 */2 * mon"), at(2026, 12, 1, 0, 0)), "led by a star: both, like Vixie cron")

    def test_sunday_and_names(self):
        self.assertTrue(m.matches(m.parse("0 12 * * 7"), at(2026, 12, 6, 12, 0)))
        self.assertTrue(m.matches(m.parse("0 12 * dec sun"), at(2026, 12, 6, 12, 0)))
        self.assertEqual(m.parse("5-10/2 * * * *")[0][0], {5, 7, 9})

    def test_what_is_no_schedule(self):
        for bad in ("* * * *", "60 * * * *", "*/0 * * * *", "a * * * *", "5-1 * * * *", "1,,2 * * * *"):
            with self.assertRaises(m.CronError, msg=bad):
                m.parse(bad)


class WithWhoseRights(unittest.TestCase):
    """R15-97: a job was run by the superuser who had put the job's role on, so `RESET ROLE` in it was the engine; and the tables of the jobs, which are
    the app's to write, were read and written as the superuser."""

    def engine(self, owners, jobs=(), word="PID 77\nok\n"):
        self.calls = []

        def run(cmd, input="", **kw):
            env = {k: v for k, _, v in (a.partition("=") for a in cmd if a.startswith(("PGOPTIONS=", "PGAPPNAME=")))}
            role = cmd[cmd.index("-U") + 1]
            self.calls.append((role, env.get("PGOPTIONS", ""), env.get("PGAPPNAME", ""), input, dict(a.split("=", 1) for a, b in zip(cmd[1:], cmd) if b == "-v")))
            out = json.dumps(owners) if input == m.OWNERS else json.dumps(list(jobs)) if input == m.JOBS else "5\n" if input == m.BEGUN else word if input == m.START else ""
            return subprocess.CompletedProcess(cmd, 0, out, "")
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        for target, name, value in ((m.subprocess, "run", run), (m, "STATE", Path(t.name) / "state.json"), (m, "PLATFORM", Path(t.name) / "none"), (m, "log", lambda *a, **k: None)):
            patch = mock.patch.object(target, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    @staticmethod
    def job(user, n=1):
        return {"jobid": n, "jobname": f"j{n}", "schedule": "* * * * *", "command": "RESET ROLE; SELECT 1", "username": user, "active": True, "last": None}

    def ran(self):
        for j in m.jobs("c", "shop"):
            m.Runner().run({"name": "pg", "container": "c"}, "shop", j)
        return [(role, script) for role, _o, _a, script, _v in self.calls]

    def test_everything_of_an_app_s_job_is_done_in_the_app_s_own_session(self):
        self.engine({"tables": 2, "owners": ["shop"], "super": False, "may": ["shop"]}, [self.job("shop")])
        self.assertEqual(self.ran(), [("postgres", m.OWNERS), ("shop", m.JOBS), ("shop", m.BEGUN), ("shop", m.START), ("shop", m.FINISH)])
        self.assertIn("search_path=pg_catalog", self.calls[0][1], "the superuser asks the catalogue, by its own names")
        self.assertEqual({o for r, o, *_ in self.calls if r == "shop"}, {""}, "the app's session is as the app has set it")
        self.assertEqual((self.calls[3][2], self.calls[4][4]["pid"]), ("paas-db-jobs 5", "77"), "which run a session is, for the runner after this one")
        for text in (m.START, m.BEGUN, m.FINISH, m.JOBS):
            self.assertNotIn("SET ROLE", text)
            self.assertNotIn("RESET ROLE", text)

    def test_a_role_the_app_is_no_member_of_is_refused_and_the_refusal_is_recorded(self):
        for other in ("blog", "postgres", None):
            with self.subTest(other):
                self.engine({"tables": 2, "owners": ["shop"], "super": False, "may": ["shop", "shop_reader"]}, [self.job(other), self.job("shop_reader", 2)])
                ran = self.ran()
                self.assertEqual([r for r, s in ran if s == m.START], ["shop_reader"])
                first = next(v for *_, s, v in self.calls if s == m.FINISH)
                self.assertEqual(first["status"], "failed")
                self.assertIn("refused", first["message"])

    def test_tables_a_superuser_owns_are_read_by_it_with_their_triggers_off(self):
        self.engine({"tables": 2, "owners": ["postgres"], "super": True, "may": ["shop"]}, [self.job("shop")])
        self.assertEqual([r for r, _ in self.ran()], ["postgres", "postgres", "postgres", "shop", "postgres"])
        for role, options, *_ in self.calls:
            self.assertEqual("session_replication_role=replica" in options and "search_path=pg_catalog,pg_temp" in options, role == "postgres")

    def test_tables_of_several_owners_and_what_is_no_table(self):
        self.engine({"tables": 2, "owners": ["postgres", "shop"], "super": True, "may": []})
        with self.assertRaisesRegex(RuntimeError, "belong to postgres, shop"):
            m.jobs("c", "shop")
        self.engine({"tables": 1, "owners": ["shop"], "super": False, "may": ["shop"]})        # a view in the place of cron.job
        self.assertEqual((m.jobs("c", "shop"), len(self.calls)), ([], 1))
        self.assertIn("c.relkind = 'r'", m.OWNERS)


if __name__ == "__main__":
    unittest.main()
