"""Phase 1b access tooling: public-key validation (host/ssh-access.sh check-key) and the agent guard hook.
Run as root on a host with ssh-keygen and setpriv: python3 -m unittest tests/unit/test_access.py"""
import json, os, shutil, subprocess, tempfile, unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "host/ssh-access.sh"


def keygen(d: Path, name: str, *args: str) -> Path:
    subprocess.run(["ssh-keygen", "-q", "-N", "", "-C", "test key", "-f", str(d / name), *args], check=True)
    return d / name


@unittest.skipUnless(shutil.which("ssh-keygen"), "needs ssh-keygen")
class CheckKey(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp()); self.addCleanup(shutil.rmtree, self.d)

    def check(self, path: Path) -> subprocess.CompletedProcess:
        return subprocess.run([str(SCRIPT), "check-key", str(path)], capture_output=True, text=True)

    def test_ed25519_ok(self):
        k = keygen(self.d, "a", "-t", "ed25519")
        r = self.check(k.with_suffix(".pub"))
        self.assertEqual(r.returncode, 0, r.stderr); self.assertIn("ED25519", r.stdout)

    def test_private_key_refused_without_echoing_it(self):
        k = keygen(self.d, "a", "-t", "ed25519")
        r = self.check(k)
        self.assertNotEqual(r.returncode, 0); self.assertIn("PRIVATE", r.stderr)
        self.assertNotIn(k.read_text().splitlines()[1], r.stderr + r.stdout)

    def test_short_rsa_refused(self):
        k = keygen(self.d, "r", "-t", "rsa", "-b", "2048")
        self.assertNotEqual(self.check(k.with_suffix(".pub")).returncode, 0)

    def test_options_and_multiple_lines_refused(self):
        k = keygen(self.d, "a", "-t", "ed25519").with_suffix(".pub").read_text()
        (self.d / "opts.pub").write_text('command="/bin/sh" ' + k)
        (self.d / "two.pub").write_text(k + k)
        (self.d / "junk.pub").write_text("ssh-ed25519 AAAAnot-base64!!\n")
        for f in ("opts.pub", "two.pub", "junk.pub"):
            self.assertNotEqual(self.check(self.d / f).returncode, 0, f)

    def test_crlf_and_comments_tolerated(self):
        k = keygen(self.d, "a", "-t", "ed25519").with_suffix(".pub").read_text().strip()
        (self.d / "win.pub").write_text("# my laptop\r\n" + k + "\r\n")
        self.assertEqual(self.check(self.d / "win.pub").returncode, 0)


if __name__ == "__main__":
    unittest.main()
