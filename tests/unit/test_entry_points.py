"""The scripts units start directly, as `python3 -I /usr/local/sbin/<link>`, start with the standard library alone.

host/bootstrap.sh links four modules into /usr/local/sbin (the unprivileged console front, the route watcher, the
image intake, the metrics export) and their units run them with `python3 -I`, which leaves the script's own
directory off sys.path (Python 3.11 and later). pctl adds its directory itself; these do not, so a sibling module
imported at their top makes the unit fail at start. 0.22.0's freeze did that to the console front (`import safefs`
for R9-5): Bridge did not answer on 127.0.0.1:7070 on any installation, and only the release gate's upgrade test
noticed (R9-8). The modules are run here the way their units run them, from a link in an empty directory."""
from __future__ import annotations

import ast
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def entry_points() -> list[tuple[str, str]]:
    text = (ROOT / "host" / "bootstrap.sh").read_text()
    m = re.search(r"^for link in ([^;]+); do", text, re.M)
    assert m, "the loop that links the entry points is no longer in host/bootstrap.sh"
    return [tuple(w.split(":", 1)) for w in m.group(1).split()]


def top_level_imports(path: Path) -> set[str]:
    names = set()
    for node in ast.parse(path.read_text()).body:
        if isinstance(node, ast.Import):
            names |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names.add(node.module.split(".")[0])
    return names


class EntryPoints(unittest.TestCase):
    def test_the_list_is_found_and_names_existing_modules(self):
        eps = entry_points()
        self.assertIn(("paas-console-front", "console.py"), eps)
        for link, mod in eps:
            self.assertTrue((ROOT / "pctl" / mod).is_file(), f"{link} -> {mod}: no such module")

    def test_top_level_imports_are_the_standard_library(self):
        for link, mod in entry_points():
            with self.subTest(link=link):
                extra = top_level_imports(ROOT / "pctl" / mod) - set(sys.stdlib_module_names) - {"__future__"}
                self.assertEqual(extra, set(), f"{mod} imports {sorted(extra)} at its top: under python3 -I its "
                                 "directory is not on sys.path; import them where root's side needs them")

    @unittest.skipIf(sys.version_info < (3, 11), "python3 -I leaves the script's directory on sys.path before 3.11")
    def test_each_runs_under_python_isolated_from_a_link(self):
        with tempfile.TemporaryDirectory() as d:
            for link, mod in entry_points():
                with self.subTest(link=link):
                    lnk = Path(d) / link
                    os.symlink(ROOT / "pctl" / mod, lnk)
                    r = subprocess.run([sys.executable, "-I", "-c",
                                        "import runpy, sys; runpy.run_path(sys.argv[1], run_name='entry_point_check')",
                                        str(lnk)], cwd=d, capture_output=True, text=True, timeout=60,
                                       env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")})
                    self.assertEqual(r.returncode, 0, f"{link}: {r.stderr.strip().splitlines()[-1:]}")


if __name__ == "__main__":
    unittest.main()
