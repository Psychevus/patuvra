"""The oldest Python the platform runs on is Debian 12's 3.11 (Ubuntu 24.04 has 3.12). Every module the host runs
must at least compile there; the rest of the suite runs on whatever Python runs it."""
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FLOOR = "python3.11"
COMPILE = """
import sys
bad = []
for f in sys.argv[1:]:
    try:
        compile(open(f, encoding="utf-8").read(), f, "exec")
    except SyntaxError as e:
        bad.append(f"{f}:{e.lineno}: {e.msg}")
print("\\n".join(bad))
sys.exit(1 if bad else 0)
"""


class PythonFloor(unittest.TestCase):
    @unittest.skipUnless(shutil.which(FLOOR), f"{FLOOR} is not installed here")
    def test_every_host_module_compiles_on_python_3_11(self):
        files = sorted(str(p) for d in ("pctl", "host", "edge", "tools") for p in (ROOT / d).rglob("*.py"))
        self.assertGreater(len(files), 20)
        r = subprocess.run([FLOOR, "-I", "-c", COMPILE, *files], capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
