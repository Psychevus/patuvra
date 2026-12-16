"""Root's shell scripts writing into /var/lib/paas, which the console broker can write too (R9-4): the weekly
maintenance record, the installer's record of where an installation came from, bootstrap's traverse-only mode, the
JSON files these scripts read from there, and the copy net-safe-apply's rollback puts back.
Each test runs the script's own code (cut out of the script) on a scratch tree; each one fails on 0.21.0.
Run: python3 -m unittest discover -s tests/unit -v"""
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def maintenance_record() -> str:
    s = (ROOT / "host" / "maintenance.sh").read_text()
    return re.search(r"""record\(\) \{ python3 -I - "\$OUT" "\$@" <<'PY'\n(.*?)\nPY\n""", s, re.S).group(1)


def install_record() -> str:
    s = (ROOT / "install.sh").read_text()
    return re.search(r"""commit=\$\(git -C "\$HERE" rev-parse HEAD\)\n\s*python3 -I -c '(.*?)' \\\n""", s, re.S).group(1)


def bootstrap_modes() -> str:
    """bootstrap's loop over the proxy's traverse-only directories, with the dir_mode function it calls (R11-21)."""
    s = (ROOT / "host" / "bootstrap.sh").read_text()
    fn = re.search(r"\ndir_mode\(\) \{\n.*?\n\}\n", s, re.S)
    loop = re.search(r"\nfor d in /var/lib/paas /var/lib/paas/caddy; do.*?\ndone\n", s, re.S).group(0)
    return (fn.group(0) if fn else "") + loop


def snippet(script: str, var: str) -> str:
    """the Python of `VAR=$(python3 -I -c '...'` in a script"""
    return re.search(var + r"""=\$\(python3 -I -c '(.*?)'""", (ROOT / script).read_text(), re.S).group(1)


class MaintenanceRecord(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.t = Path(self.tmp.name)
        self.out = self.t / "maintenance.json"

    def tearDown(self):
        self.tmp.cleanup()

    def record(self, *a):
        return subprocess.run(["python3", "-I", "-", str(self.out), *a], input=maintenance_record(), text=True,
                              capture_output=True, timeout=20)

    def test_it_keeps_the_other_results(self):
        self.out.write_text(json.dumps({"reboot": {"ok": True}}))
        self.assertEqual(self.record("docker", "true", "up to date").returncode, 0)
        d = json.loads(self.out.read_text())
        self.assertEqual((d["reboot"], d["docker"]["ok"], d["docker"]["detail"]), ({"ok": True}, True, "up to date"))
        self.assertEqual(self.out.stat().st_mode & 0o777, 0o644)
        self.assertEqual(sorted(p.name for p in self.t.iterdir()), ["maintenance.json"])

    def test_a_link_at_the_temporary_name_is_not_written_through(self):
        victim = self.t / "victim"; victim.write_text("untouched")
        Path(str(self.out) + ".tmp").symlink_to(victim)                 # 0.21.0 wrote <path>.tmp, then renamed it
        self.assertEqual(self.record("docker", "false", "x").returncode, 0)
        self.assertEqual(victim.read_text(), "untouched")
        self.assertFalse(self.out.is_symlink())

    def test_a_link_or_a_fifo_in_place_of_the_record_is_not_read(self):
        secret = self.t / "secret.json"; secret.write_text(json.dumps({"leaked": "s3cret"}))
        self.out.symlink_to(secret)
        self.assertEqual(self.record("docker", "true", "x").returncode, 0)
        self.assertNotIn("leaked", json.loads(self.out.read_text()))   # not copied into a file anyone can read
        self.assertEqual(secret.read_text(), json.dumps({"leaked": "s3cret"}))
        self.out.unlink(); os.mkfifo(self.out)
        self.assertEqual(self.record("docker", "true", "x").returncode, 0)   # 0.21.0 waited for a writer for ever
        self.assertTrue(stat.S_ISREG(self.out.lstat().st_mode))


class InstallRecord(unittest.TestCase):
    def test_a_link_at_the_record_is_replaced_not_followed(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            victim = t / "victim"; victim.write_text("untouched")
            rec = t / "install.json"; rec.symlink_to(victim)             # 0.21.0 opened this name for writing
            r = subprocess.run(["python3", "-I", "-c", install_record(), "/root/patuvra", "c0ffee", "v9.9.9", "9.9.9",
                                str(rec)], capture_output=True, text=True, timeout=20)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(victim.read_text(), "untouched")
            self.assertFalse(rec.is_symlink())
            self.assertEqual(json.loads(rec.read_text())["release"], "v9.9.9")
            self.assertEqual(sorted(p.name for p in t.iterdir()), ["install.json", "victim"])


class BootstrapModes(unittest.TestCase):
    def run_loop(self, var: Path):
        loop = bootstrap_modes().replace("/var/lib/paas /var/lib/paas/caddy", f"{var} {var}/caddy", 1)
        return subprocess.run(["bash", "-c", "set -euo pipefail\nbump() { :; }\n" + loop], capture_output=True,
                              text=True, timeout=20)

    def test_traverse_only_mode_is_set_on_the_directories_themselves(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            var = t / "paas"; var.mkdir(mode=0o700)
            victim = t / "keys"; victim.mkdir(mode=0o700)                # e.g. /etc/paas/keys
            (var / "caddy").symlink_to(victim)                           # 0.21.0 ran chmod 0711 through it
            r = self.run_loop(var)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(victim.stat().st_mode & 0o777, 0o700)
            caddy = var / "caddy"
            self.assertFalse(caddy.is_symlink())
            self.assertEqual((var.stat().st_mode & 0o777, caddy.stat().st_mode & 0o777), (0o711, 0o711))
            self.assertEqual(self.run_loop(var).returncode, 0)          # a second run changes nothing


class StateReads(unittest.TestCase):
    """JSON the broker writes, read by root's scripts: a FIFO must not hang them (an upgrade or bootstrap that never
    ends), and a link must not be followed. 0.21.0 used json.load(open(path)) in all three."""
    CASES = (
        ("host/bootstrap.sh", "paused", "/var/lib/paas/automation.json", {"paused": {"autodeploy": {}}}, "autodeploy"),
        ("host/maintenance.sh", "hosts", "/var/lib/paas/routes.json", {"a": {"hosts": ["a.example"]}}, "a.example"),
        ("host/upgrade.sh", "installed", None, {"commit": "c0ffee"}, "c0ffee"),
    )

    def read(self, script, var, fixed, path):
        code = snippet(script, var)
        if fixed:
            code = code.replace(fixed, str(path))                         # 0.21.0 named the file inside the code
        return subprocess.run(["python3", "-I", "-c", code, str(path)], capture_output=True, text=True, timeout=5)

    def test_a_regular_file_is_read(self):
        for script, var, fixed, data, want in self.CASES:
            with self.subTest(script), tempfile.TemporaryDirectory() as tmp:
                f = Path(tmp) / "state.json"; f.write_text(json.dumps(data))
                self.assertEqual(self.read(script, var, fixed, f).stdout.strip(), want)

    def test_a_fifo_or_a_link_is_not_read(self):
        for script, var, fixed, data, want in self.CASES:
            with self.subTest(script), tempfile.TemporaryDirectory() as tmp:
                f = Path(tmp) / "state.json"; os.mkfifo(f)
                try:
                    self.read(script, var, fixed, f)
                except subprocess.TimeoutExpired:
                    self.fail(f"{script}: still waiting on a FIFO after 5 s")
                f.unlink()
                other = Path(tmp) / "other.json"; other.write_text(json.dumps(data)); f.symlink_to(other)
                self.assertEqual(self.read(script, var, fixed, f).stdout.strip(), "")


@unittest.skipUnless(os.geteuid() == 0, "net-safe-apply runs as root")
class NetChanges(unittest.TestCase):
    def run_it(self, keep: Path):
        # netplan is not needed: the script stops at validation, after it made its record directory
        return subprocess.run(["bash", str(ROOT / "host" / "net-safe-apply.sh"), "/nonexistent/new.yaml",
                               "--target", "/etc/netplan/none-such.yaml"], capture_output=True, text=True, timeout=30,
                              env={**os.environ, "PAAS_NET_KEEP": str(keep)})

    def test_the_rollback_copy_lives_where_only_root_writes(self):
        with tempfile.TemporaryDirectory() as tmp:
            keep = Path(tmp) / "paas-net-changes"
            self.run_it(keep)
            self.assertEqual(keep.stat().st_mode & 0o777, 0o700)        # 0.21.0 used /var/lib/paas/net-changes
            stamps = list(keep.iterdir())
            self.assertEqual([p.stat().st_mode & 0o777 for p in stamps], [0o700])
            shutil.rmtree(keep)
            elsewhere = Path(tmp) / "elsewhere"; elsewhere.mkdir(); keep.symlink_to(elsewhere)
            r = self.run_it(keep)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("symbolic link", r.stderr)
            self.assertEqual(list(elsewhere.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
