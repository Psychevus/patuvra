#!/usr/bin/env python3
"""The unit suite under the warnings policy (§14 of the 0.24 review's directive).

Runs `python3 -m unittest discover -s tests/unit` with every ResourceWarning shown (PYTHONTRACEMALLOC=5 also says
where each was opened, at several times the run time), and
fails when the suite fails or when any ResourceWarning is printed: an unclosed file, socket, database or temporary
directory is a defect to fix where it was opened, not noise. A warning that is legitimate on some platform goes into
release/resource-warnings.json with the reason, where a reviewer sees it; the list is empty.

    tools/unittest_clean.py [extra unittest arguments]
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ALLOWED = ROOT / "release" / "resource-warnings.json"


def allowed() -> list[re.Pattern]:
    try:
        entries = json.loads(ALLOWED.read_text())["allowed"]
    except (OSError, ValueError, KeyError):
        return []
    return [re.compile(e["pattern"]) for e in entries if e.get("pattern") and e.get("reason")]


def offending(output: str, allow: list[re.Pattern]) -> list[str]:
    return [ln for ln in output.splitlines() if "ResourceWarning" in ln and "_warnings.warn(" not in ln
            and "Enable tracemalloc" not in ln and not any(a.search(ln) for a in allow)]


def main(argv: list[str]) -> int:
    # where each resource was opened (tracemalloc) only when asked: it makes the suite several times slower
    cmd = [sys.executable, "-W", "always::ResourceWarning", "-m", "unittest", "discover", "-s", "tests/unit", *argv[1:]]
    seen: list[str] = []
    with subprocess.Popen(cmd, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1) as r:
        assert r.stdout is not None
        for line in r.stdout:                    # passed on as it comes: a run stopped by a timeout keeps its output
            sys.stdout.write(line)
            seen.append(line.rstrip("\n"))
    bad = offending("\n".join(seen), allowed())
    if bad:
        print(f"\nwarnings policy: {len(bad)} ResourceWarning line(s) (PYTHONTRACEMALLOC=5 shows where each resource "
              "was opened; release/resource-warnings.json lists the allowed ones, with reasons):", file=sys.stderr)
        for ln in bad[:40]:
            print("  " + ln[:300], file=sys.stderr)
    return r.returncode or (1 if bad else 0)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
