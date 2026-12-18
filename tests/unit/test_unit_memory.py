"""tools/bench/unit_memory.py: the platform units' memory peaks as systemd logged them (R11-13's residual)."""
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("unit_memory", ROOT / "tools" / "bench" / "unit_memory.py")
um = importlib.util.module_from_spec(spec)
spec.loader.exec_module(um)


def line(unit, peak, msg="Consumed 1.2s CPU time, 45.6M memory peak."):
    rec = {"UNIT": unit, "MESSAGE": msg}
    if peak is not None:
        rec["MEMORY_PEAK"] = str(peak)
    return json.dumps(rec)


class UnitMemory(unittest.TestCase):
    def test_each_units_runs_are_counted_and_their_peak_kept(self):
        lines = [line("paas-audit.service", 40 * um.MB), line("paas-audit.service", 60 * um.MB),
                 line("paas-audit.service", 50 * um.MB), line("paas-jobs.service", 20 * um.MB)]
        doc = um.summary(um.parse(lines), 255)
        self.assertEqual(doc["units"]["paas-audit.service"], {"runs": 3, "peak_mb": 60.0, "median_mb": 50.0})
        self.assertEqual(doc["largest"][0], "paas-audit.service 60.0 MB")
        self.assertTrue(doc["logged_peaks"])

    def test_other_units_and_lines_without_a_peak_are_left_out(self):
        lines = [line("ssh.service", 9 * um.MB), line("paas-audit.timer", 1), line("paas-doctor.service", None),
                 line("paas-x.service", "12M"), "not json", "[1, 2]", json.dumps({"UNIT": 3, "MEMORY_PEAK": "5"})]
        self.assertEqual(um.parse(lines), {})

    def test_an_older_systemd_is_said_to_log_no_peak(self):
        doc = um.summary({}, 252)
        self.assertFalse(doc["logged_peaks"])
        self.assertIn("from 255", doc["why"])
        self.assertIn("no platform unit", um.summary({}, 256)["why"])
