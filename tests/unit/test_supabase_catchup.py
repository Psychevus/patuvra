"""Catch-up after an import (pctl/supabase_catchup.py): the three-way row decision and the SQL it writes."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import supabase_catchup as CU  # noqa: E402

K = [f"{i:032x}" for i in range(10)]
H = [f"{i + 100:032x}" for i in range(10)]


class ThreeWay(unittest.TestCase):
    def test_source_insert_is_applied_only_where_the_plane_has_no_such_row(self):
        r = CU.three_way({}, {K[1]: H[1], K[2]: H[2]}, {K[2]: H[3]})
        self.assertEqual(r["apply_insert"], [K[1]])
        self.assertEqual(r["insert_conflicts"], [K[2]])

    def test_source_update_is_applied_only_onto_an_untouched_plane_row(self):
        base = {K[1]: H[1], K[2]: H[2]}
        r = CU.three_way(base, {K[1]: H[5], K[2]: H[6]}, {K[1]: H[1], K[2]: H[7]})
        self.assertEqual(r["apply_update"], [K[1]])
        self.assertEqual(r["update_conflicts"], [K[2]])

    def test_a_row_already_equal_on_both_sides_needs_nothing(self):
        # applied before, or the same change made on both sides: neither an update nor a conflict
        r = CU.three_way({K[1]: H[1]}, {K[1]: H[5], K[2]: H[2]}, {K[1]: H[5], K[2]: H[2]})
        self.assertFalse(any(r[k] for k in r))

    def test_plane_only_changes_are_left_alone(self):
        base = {K[1]: H[1], K[2]: H[2]}
        r = CU.three_way(base, dict(base), {K[1]: H[9], K[3]: H[3]})   # plane updated 1, deleted 2, inserted 3
        self.assertEqual([r[k] for k in r if k != "plane_changes"], [[]] * 6)
        self.assertEqual(r["plane_changes"], 3)

    def test_source_delete_only_onto_an_untouched_plane_row(self):
        base = {K[1]: H[1], K[2]: H[2], K[3]: H[3]}
        r = CU.three_way(base, {}, {K[1]: H[1], K[2]: H[9]})            # 3 deleted on the plane too
        self.assertEqual(r["apply_delete"], [K[1]])
        self.assertEqual(r["delete_conflicts"], [K[2]])


class Sql(unittest.TestCase):
    T = {"t": '"public"."items"', "cols": ['"id"', '"name"', '"weird ""col"""'], "pk": ['"id"']}

    def test_rows_are_hashed_by_key_and_by_every_stored_column(self):
        sql = CU.hash_sql(3, self.T)
        self.assertIn('md5(ROW(r."id")::text)', sql)
        self.assertIn('md5(ROW(r."id", r."name", r."weird ""col""")::text)', sql)
        self.assertTrue(sql.startswith("COPY (SELECT 3, "))

    def test_a_table_without_primary_key_is_one_fingerprint(self):
        sql = CU.hash_sql(0, {**self.T, "pk": None})
        self.assertIn("count(*)", sql)
        self.assertNotIn("md5(ROW(r.\"id\")::text)", sql.split("count(*)")[0])

    def test_collect_maps_lines_to_tables(self):
        tables = [{"t": "a"}, {"t": "b"}]
        self.assertEqual(CU.collect([f"1\t{K[1]}\t{H[1]}", f"0\t\t3:99"], tables), {"a": {"": "3:99"}, "b": {K[1]: H[1]}})

    def test_only_hex_digests_reach_sql(self):
        with self.assertRaises(AssertionError):
            CU._in_list(["x') OR true --"])
        self.assertEqual(CU._in_list([K[1]]), f"'{K[1]}'")

    def test_run_history_is_not_carried(self):
        self.assertIn("cron.job_run_details", CU.CATCHUP_SKIP)
        self.assertIn("storage.objects", CU.REPORT_ONLY)


if __name__ == "__main__":
    unittest.main()
