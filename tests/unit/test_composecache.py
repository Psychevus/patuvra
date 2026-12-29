"""What `docker compose config` made of a file is kept for the next command (pctl/composecache.py): the parser is a
stand-in that counts; what it is asked and what it is given are the real functions'."""
import json
import os
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))

import composecache  # noqa: E402
import pctl  # noqa: E402
import manifest  # noqa: E402

TEXT = "services:\n  web:\n    image: example/web\n"


class Parsed(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.t = Path(t.name)
        self.base, self.app, self.tool = self.t / "parse", self.t / "app", self.t / "docker-compose"
        self.app.mkdir()
        self.tool.write_text("v5")
        self.write(TEXT)
        self.asked = []
        env = {k: v for k, v in os.environ.items() if k != "PAAS_SANDBOX_DIR"}
        for p in (mock.patch.dict(os.environ, env, clear=True), mock.patch.object(manifest, "SANDBOX_ROOT", self.base),
                  mock.patch.object(composecache, "PLUGINS", (self.tool,)), mock.patch.object(pctl, "run", self.parser),
                  mock.patch.object(pctl.os, "geteuid", lambda: 0), mock.patch.object(pctl.os, "fstat", self.as_root)):
            p.start()
            self.addCleanup(p.stop)

    real_fstat = staticmethod(os.fstat)

    def as_root(self, fd):
        st = self.real_fstat(fd)
        return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, 0, 0, *st[6:10]))

    def write(self, text: str) -> None:
        (self.app / "compose.yaml").write_text(text)

    def parser(self, cmd, cwd=None, **kw):
        text = (Path(cwd) / "compose.yaml").read_text()
        self.asked.append(text)
        return types.SimpleNamespace(stdout=json.dumps({"name": "paasnorm", "text": text, "networks": {"default": {"name": "paasnorm_default"}}}))

    def get(self) -> dict:
        return pctl.normalize_compose(self.app)

    def test_a_file_that_did_not_change_is_parsed_once(self):
        first = self.get()
        self.assertEqual(first, {"text": TEXT, "networks": {"default": {}}})
        self.assertEqual([self.get() for _ in range(3)], [first] * 3)
        self.assertEqual(len(self.asked), 1)
        self.assertEqual((self.base / "kept").stat().st_mode & 0o777, 0o700)

    def test_another_text_and_another_compose_are_asked(self):
        self.get()
        self.write(TEXT + "# changed\n")
        self.assertIn("# changed", self.get()["text"])
        self.write(TEXT)
        self.get()
        self.assertEqual(len(self.asked), 2)
        self.tool.write_text("v5.1")
        self.get()
        self.assertEqual(len(self.asked), 3)
        self.tool.unlink()                                 # it cannot be seen: nothing is known about the answer
        self.get()
        self.get()
        self.assertEqual(len(self.asked), 5)

    def test_what_was_checked_is_what_is_parsed(self):
        """The file is read once: another text that arrives meanwhile is not parsed under the name of the first."""
        real = pctl.safefs.read_text

        def swapped(f, *a, **k):
            text = real(f, *a, **k)
            self.write("services: {web: {privileged: true}}\n")
            return text
        with mock.patch.object(pctl.safefs, "read_text", swapped):
            self.assertEqual(self.get()["text"], TEXT)
        self.assertIn("privileged", self.get()["text"])

    def test_an_entry_that_cannot_be_read_is_none(self):
        self.get()
        for damage in (b"", b"[1]", b'{"text": ', b"\xff\xfe"):
            with self.subTest(damage):
                next((self.base / "kept").glob("*.json")).write_bytes(damage)
                self.assertEqual(self.get()["text"], TEXT)
        self.assertEqual(len(self.asked), 5)

    def test_only_root_keeps_and_the_broker_asks_for_itself(self):
        self.get()
        with mock.patch.object(pctl, "in_broker", lambda: True), mock.patch.object(pctl, "sandboxed", return_value='{"text": "asked"}'):
            self.assertEqual(self.get()["text"], "asked")
        with mock.patch.object(pctl.os, "geteuid", lambda: 1000), mock.patch.object(pctl, "sandboxed", return_value='{"text": "asked"}'):
            self.assertEqual(self.get()["text"], "asked")

    def test_a_disk_without_room_costs_nothing_but_time(self):
        with mock.patch.object(composecache.os, "replace", side_effect=OSError(28, "No space left on device")):
            self.assertEqual(self.get()["text"], TEXT)
        self.assertEqual(list((self.base / "kept").iterdir()), [])

    def test_it_does_not_grow_without_end_and_the_killed_parsers_directories_go(self):
        old, new = self.base / "tmpold", self.base / "tmpnew"
        for d in (old, new):
            d.mkdir(parents=True)
            (d / "compose.yaml").write_text(TEXT)
        os.utime(old, (time.time() - 7200,) * 2)
        (self.base / "kept").mkdir()
        for i in range(8):
            (self.base / "kept" / f"{i}.json").write_text("{}")
            os.utime(self.base / "kept" / f"{i}.json", (i, i))
        with mock.patch.object(composecache, "MOST", 8):
            self.get()
        self.assertEqual((old.exists(), new.exists()), (False, True))
        left = sorted(f.name for f in (self.base / "kept").iterdir() if len(f.name) < 10)
        self.assertEqual(left, ["4.json", "5.json", "6.json", "7.json"])


if __name__ == "__main__":
    unittest.main()
