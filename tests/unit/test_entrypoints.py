"""Root's entry points take nothing from the trees the console broker can write (Review #8, B-ENV): every Python
entry point runs isolated (-I: no user site-packages, which Python would otherwise load from $HOME, and the root
units set HOME=/var/lib/paas), and every unit whose HOME is the state tree points Docker's client at /etc/paas."""
from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
UNITS = sorted((ROOT / "host").rglob("*.service"))
PY_ENTRY = ("pctl/entry.py", "pctl/pctl.py", "pctl/console.py", "pctl/routewatch.py", "pctl/intake.py", "pctl/openmetrics.py", "pctl/logrelay.py")


class EntryPoints(unittest.TestCase):
    def test_python_entry_points_are_isolated(self):
        for rel in PY_ENTRY:
            first = (ROOT / rel).read_text().splitlines()[0]
            if first.startswith("#!"):
                self.assertRegex(first, r"python3 -I\b", rel)
        for unit in UNITS:
            for line in unit.read_text().splitlines():
                if line.startswith("ExecStart") and "python" in line:
                    self.assertIn(" -I ", line, unit.name)

    def test_the_inline_job_launcher_is_isolated(self):
        src = (ROOT / "pctl" / "jobs.py").read_text()
        self.assertIn('cmd = [sys.executable, "-I",', src)

    def test_root_units_with_a_home_set_docker_config(self):
        n = 0
        for unit in UNITS:
            text = unit.read_text()
            if re.search(r"^Environment=.*HOME=/var/lib/paas-home(\s|$)", text, re.M):
                n += 1
                self.assertIn("DOCKER_CONFIG=/etc/paas/docker", text, unit.name)
        self.assertGreaterEqual(n, 13)       # the check must see the units it is about (test_root_home lists them)


if __name__ == "__main__":
    unittest.main()
