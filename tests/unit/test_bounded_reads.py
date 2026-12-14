"""Root's readers of broker-writable state neither hang nor exhaust (Review #8, B-EXHAUST): a FIFO, a link to a
device, a file larger than the limit or JSON nested too deep, planted where root reads its state, is "unreadable"
(logged, default returned) instead of blocking the watchdog forever or crashing it. On 0.20.0 the FIFO blocks
(the test fails by time-out) and deep nesting raises RecursionError out of read_json."""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "pctl"))
import pctl  # noqa: E402


def within(seconds: float, fn, *a):
    out: dict = {}

    def go():
        try:
            out["value"] = fn(*a)
        except BaseException as e:  # noqa: BLE001 - reported to the test
            out["error"] = e
    t = threading.Thread(target=go, daemon=True)
    t.start()
    t.join(seconds)
    if t.is_alive():
        raise AssertionError(f"{getattr(fn, '__name__', fn)} still blocked after {seconds} s")
    if "error" in out:
        raise out["error"]
    return out.get("value")


class Bounded(unittest.TestCase):
    def setUp(self):
        self.t = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.t, True)

    def test_a_fifo_does_not_block(self):
        f = self.t / "active.json"
        os.mkfifo(f)
        self.assertEqual(within(3, pctl.read_json, f, {"none": True}), {"none": True})
        self.assertIsNone(within(3, pctl.read_text, f))

    def test_a_link_to_a_device_is_not_read(self):
        f = self.t / "active.json"
        f.symlink_to("/dev/zero")
        self.assertIsNone(within(3, pctl.read_json, f))

    def test_a_file_over_the_limit_is_not_read(self):
        f = self.t / "history.jsonl"
        with f.open("wb") as h:
            h.truncate(65 * 1024 * 1024)          # sparse: costs no disk
        self.assertIsNone(pctl.read_json(f))

    def test_json_nested_too_deep_is_unreadable_not_a_crash(self):
        f = self.t / "spec.json"
        f.write_text("[" * 200000 + "]" * 200000)
        self.assertEqual(pctl.read_json(f, "default"), "default")

    def test_an_ordinary_file_still_reads(self):
        f = self.t / "a.json"
        f.write_text('{"a": 1}')
        self.assertEqual(pctl.read_json(f), {"a": 1})
        self.assertEqual(pctl.read_text(f), '{"a": 1}')


if __name__ == "__main__":
    unittest.main()
