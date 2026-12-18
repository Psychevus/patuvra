#!/usr/bin/env python3
"""The memory peak of each platform unit's runs, as systemd recorded it when each run ended (R11-13's residual).

    python3 tools/bench/unit_memory.py [--since @EPOCH] [--prefix paas-] [--out FILE]

From systemd 255 (upstream commit 0531bded, November 2023) the manager's "Consumed ... CPU time" message, logged
when a unit stops, says its memory peak too, and carries it as the journal field MEMORY_PEAK (bytes): a oneshot
timer service logs one at the end of every run. The root timers have no MemoryMax: they parse what the broker can
write (bounded in bytes and parse cost since R11-13), and a limit set without a measured peak would either stop a
real run or bound nothing. These figures, from the release gate's installed hosts after every step ran, are what
a limit is set from. Measured, not judged: systemd before 255 (Debian 12 has 252) logs no peak, and the output
says so instead of inventing one.
"""
from __future__ import annotations

import argparse
import json
import statistics
import subprocess
import sys

MB = 2 ** 20


def parse(lines, prefix: str = "paas-") -> dict:
    """journalctl -o json lines of the service manager (_PID=1) -> {unit: [peak bytes, ...]} for units named
    prefix*.service. A line that is not a JSON object, or has no numeric MEMORY_PEAK, is skipped."""
    out: dict[str, list[int]] = {}
    for line in lines:
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if not isinstance(rec, dict):
            continue
        unit, peak = rec.get("UNIT"), rec.get("MEMORY_PEAK")
        if not isinstance(unit, str) or not unit.startswith(prefix) or not unit.endswith(".service"):
            continue
        if not isinstance(peak, str) or not peak.isdigit():
            continue
        out.setdefault(unit, []).append(int(peak))
    return out


def summary(peaks: dict, systemd: int | None) -> dict:
    units = {u: {"runs": len(v), "peak_mb": round(max(v) / MB, 1), "median_mb": round(statistics.median(v) / MB, 1)}
             for u, v in sorted(peaks.items())}
    largest = sorted(units, key=lambda u: -units[u]["peak_mb"])[:5]
    out = {"systemd": systemd, "logged_peaks": bool(units), "units": units,
           "largest": [f"{u} {units[u]['peak_mb']} MB" for u in largest]}
    if not units:
        out["why"] = ("this systemd logs no memory peak (it does from 255)" if systemd and systemd < 255 else
                      "no platform unit stopped with a memory peak in this window")
    return out


def systemd_version() -> int | None:
    try:
        first = subprocess.run(["systemctl", "--version"], capture_output=True, text=True, timeout=10).stdout.split()
        return int(first[1]) if len(first) > 1 and first[1].isdigit() else None
    except (OSError, subprocess.SubprocessError):
        return None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--since", default=None, help="journalctl --since (default: this boot)")
    ap.add_argument("--prefix", default="paas-")
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    cmd = ["journalctl", "--no-pager", "-o", "json", "_PID=1", "--output-fields=UNIT,MEMORY_PEAK,MESSAGE"]
    cmd += ["--since", a.since] if a.since else ["-b"]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    doc = summary(parse(r.stdout.splitlines(), a.prefix), systemd_version())
    text = json.dumps(doc, indent=1)
    if a.out:
        with open(a.out, "w") as f:
            f.write(text + "\n")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
