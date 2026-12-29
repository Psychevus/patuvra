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


@unittest.skipUnless(os.geteuid() == 0, "the script wants root")
class Confirm(unittest.TestCase):
    def confirm(self, first: str) -> subprocess.CompletedProcess:
        """`confirm` on a server whose journal has thousands of lines after the login, as one on the internet has."""
        with tempfile.TemporaryDirectory() as d:
            mark = Path(d, "mark")
            mark.write_text("1700000000")
            Path(d, "systemctl").write_text("#!/bin/sh\nexit 0\n")
            Path(d, "journalctl").write_text(f"#!/bin/sh\necho '{first}'\nexec seq 200000\n")
            for f in ("systemctl", "journalctl"):
                Path(d, f).chmod(0o755)
            r = subprocess.run(["bash", str(SCRIPT), "confirm"], capture_output=True, text=True,
                               env={**os.environ, "PATH": f"{d}:{os.environ['PATH']}", "SSH_STAGEB_MARK": str(mark)})
            self.assertEqual(mark.exists(), r.returncode != 0)
            return r

    def test_a_key_login_is_seen_however_much_was_logged_after_it(self):
        """It was looked for with `journalctl | grep -q`, which is false when it hits and more follows (R14-141)."""
        r = self.confirm("Accepted publickey for root from 203.0.113.5 port 50000 ssh2")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("permanent", r.stdout)

    def test_no_key_login_keeps_the_way_back(self):
        r = self.confirm("Accepted password for root from 203.0.113.5 port 50000 ssh2")
        self.assertEqual(r.returncode, 1)
        self.assertIn("no key login as root", r.stderr)


if __name__ == "__main__":
    unittest.main()
