"""tools/bench/deploy_latency.py: what a deploy of the reference app costs, push to the new release answering."""
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("deploy_latency", ROOT / "tools" / "bench" / "deploy_latency.py")
dl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dl)


class DeployLatency(unittest.TestCase):
    def test_the_reference_apps_image_is_replaced_and_nothing_else(self):
        compose = (ROOT / "examples" / "state" / "apps" / "other" / "compose.yaml").read_text()
        out = dl.set_image(compose, "reg.test/testapp@sha256:" + "a" * 64)
        self.assertIn("    image: reg.test/testapp@sha256:" + "a" * 64 + "\n", out)
        self.assertEqual(out.replace("reg.test/testapp@sha256:" + "a" * 64, "__IMAGE__"), compose)

    def test_a_file_without_an_image_is_refused(self):
        with self.assertRaises(ValueError):
            dl.set_image("services:\n  web:\n    build: .\n", "x")

    def test_a_run_that_was_never_served_counts_as_not_completed(self):
        runs = [{"served_s": 4.0}, {"served_s": 6.0}, {"served_s": None}]
        doc = dl.summary(runs, "here")
        self.assertEqual((doc["completed"], doc["of"], doc["median_s"], doc["slowest_s"]), (2, 3, 5.0, 6.0))
        self.assertIsNone(dl.summary([{"served_s": None}], "here")["median_s"])
