import datetime as dt, importlib.machinery, importlib.util, unittest
loader = importlib.machinery.SourceFileLoader("dbjobs", "paas-db-jobs")
spec = importlib.util.spec_from_loader("dbjobs", loader); m = importlib.util.module_from_spec(spec); loader.exec_module(m)
U = dt.timezone.utc
def at(*a): return dt.datetime(*a, tzinfo=U)
class T(unittest.TestCase):
    def test_preview_copies_skipped(self):
        self.assertEqual(m.wanted(["psychevus_production", "psychevus_production_pr_12", "", "app_pr_x", "a_pr_1234567"]),
                         ["psychevus_production", "app_pr_x", "a_pr_1234567"])
    def test_minute_steps(self):
        s = m.parse("*/15 * * * *")
        self.assertEqual([t.minute for t in m.upcoming("*/15 * * * *", at(2026,12,8,10,1), 4)], [15,30,45,0])
        self.assertTrue(m.matches(s, at(2026,12,8,10,0))); self.assertFalse(m.matches(s, at(2026,12,8,10,7)))
    def test_daily(self):
        self.assertEqual(m.upcoming("17 3 * * *", at(2026,12,8,3,17), 2), [at(2026,12,9,3,17), at(2026,12,10,3,17)])
        self.assertEqual(m.upcoming("@hourly", at(2026,12,8,3,17), 1), [at(2026,12,8,4,0)])
    def test_dom_dow_or(self):
        s = m.parse("0 0 1 * mon")   # the 1st, or any Monday
        self.assertTrue(m.matches(s, at(2026,12,1,0,0)))    # Tuesday the 1st
        self.assertTrue(m.matches(s, at(2026,12,7,0,0)))    # Monday
        self.assertFalse(m.matches(s, at(2026,12,8,0,0)))   # Tuesday the 8th
        s = m.parse("0 0 */2 * mon")  # '*'-led: AND, like Vixie cron
        self.assertFalse(m.matches(s, at(2026,12,1,0,0)))
    def test_sunday_and_names(self):
        self.assertTrue(m.matches(m.parse("0 12 * * 7"), at(2026,12,6,12,0)))
        self.assertTrue(m.matches(m.parse("0 12 * dec sun"), at(2026,12,6,12,0)))
        self.assertEqual(m.parse("5-10/2 * * * *")[0][0], {5,7,9})
    def test_bad(self):
        for bad in ("* * * *", "60 * * * *", "*/0 * * * *", "a * * * *", "5-1 * * * *", "1,,2 * * * *"):
            with self.assertRaises(m.CronError, msg=bad): m.parse(bad)
unittest.main(verbosity=1)
