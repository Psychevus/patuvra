"""Root's session writes in the run tree follow no link the broker can leave (R11-9).

`pctl console` (root, over SSH) mints a Bridge session in /run/paas/console, the broker's to write. Up to 0.23's
A-BROKER-UID step 3 it ran `chmod 0700` by name on that directory before anything else: a broker taken over that left
a link there made root's next `pctl console` chmod any directory it pointed at (/etc, /usr/lib) to 0700, which stops
every service that is not root. Now the directory is reached without following a link, and the tokens are written by
safefs. On 0.22.0 and bbf064c the victim's mode changes (release/evidence/apex3/session_links-*.txt).
"""
import importlib.util
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
spec = importlib.util.spec_from_file_location("console", ROOT / "pctl" / "console.py")
console = importlib.util.module_from_spec(spec)
spec.loader.exec_module(console)


class ALinkInTheRunTree(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.run = base / "run"
        self.run.mkdir()
        self.victim = base / "victim"
        self.victim.mkdir()
        os.chmod(self.victim, 0o755)
        (self.victim / "keep").write_text("x")
        os.symlink(self.victim, self.run / "console")            # what a broker taken over leaves

    def tearDown(self):
        self.tmp.cleanup()

    def mode(self) -> int:
        return stat.S_IMODE(os.stat(self.victim).st_mode)

    def test_minting_a_session_does_not_chmod_what_the_link_points_at(self):
        with self.assertRaises(OSError):
            console.mint_token(self.run, "read")
        self.assertEqual(self.mode(), 0o755, "root changed the mode of the link's target")
        self.assertFalse((self.victim / "tokens.json").exists(), "root wrote through the link")

    def test_revoking_does_not_write_through_it(self):
        (self.victim / "tokens.json").write_text('{"t": {"id": "a", "role": "read", "exp": 9999999999}}')
        before = (self.victim / "tokens.json").read_text()
        with self.assertRaises(OSError):
            console.revoke_tokens(self.run, "all")
        self.assertEqual((self.victim / "tokens.json").read_text(), before)
        self.assertEqual(self.mode(), 0o755)

    def test_without_a_link_sessions_work_as_before(self):
        os.unlink(self.run / "console")
        tok = console.mint_token(self.run, "deploy")
        self.assertEqual(console.check_token(self.run, tok)["role"], "deploy")
        self.assertEqual([t["role"] for t in console.list_tokens(self.run)], ["deploy"])
        self.assertEqual(console.revoke_tokens(self.run, "all"), 1)
        self.assertEqual(console.list_tokens(self.run), [])


if __name__ == "__main__":
    unittest.main()
