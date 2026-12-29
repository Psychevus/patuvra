#!/usr/bin/env python3
"""What the platform costs while nothing happens: CPU and processes of every timer's command, and the share of one core
they take together (10.4 of the reassessment of 0.25.0).

    sudo python3 tools/bench/routine.py [--runs 5] [--budget release/routine-budget.json] [--out FILE]

The commands and how often they run are read from the installed units (host/systemd/ of this tree when a unit is not
installed), so a new timer or a shorter interval is in the figure without anybody remembering it. The timers are stopped
while it measures and started again at the end, also when it is interrupted. Each command runs once unmeasured (what it
keeps is warm, as it is on a server), then N times:

  cpu_s       user + system time of the command and every process it waited for; the median. The Docker daemon and the
              guard do their part in processes of their own: not counted
  processes   how many the kernel started meanwhile (/proc/stat), threads included; the fewest of the runs, because
              whatever else happens on the server only adds to it
  core_pct    the sum of cpu_s times runs per minute, as a share of one core

One JSON document. With a budget: exit 1 when a figure is over its limit, a command failed, or nothing was measured.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import re
import resource
import statistics
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
UNITS = (Path("/etc/systemd/system"), ROOT / "host" / "systemd")
OFTEN = 3600                                # seconds: a timer that runs less often than this is not part of being at rest
START = ("pctl", "version")                 # what any command costs before it does anything
SECONDS = {"ms": 0.001, "s": 1, "sec": 1, "min": 60, "m": 60, "h": 3600, "": 1}


def unit(name: str) -> str:
    for d in UNITS:
        if (d / name).is_file():
            return (d / name).read_text()
    raise FileNotFoundError(name)


def every(timer: str) -> float | None:
    """Seconds between two runs, from a timer's text; None: less often than once an hour, or by the calendar."""
    if re.search(r"^OnCalendar=minutely$", timer, re.M):
        return 60.0
    m = re.search(r"^OnUnitActiveSec=([\d.]+)\s*([a-z]*)$", timer, re.M)
    if not m or m.group(2) not in SECONDS:
        return None
    s = float(m.group(1)) * SECONDS[m.group(2)]
    return s if 0 < s <= OFTEN else None


def idle(service: str) -> bool:
    """A condition of the unit is not met here (no standby is paired): the timer starts nothing."""
    return any(Path(p.lstrip("!")).exists() == p.startswith("!") for p in re.findall(r"^ConditionPathExists=(\S+)$", service, re.M))


def routine() -> dict[str, dict]:
    """unit -> what it runs and how often: every timer that runs at least once an hour and has something to do here."""
    out = {}
    for f in sorted((ROOT / "host" / "systemd").glob("paas-*.timer")):
        s, service = every(unit(f.name)), unit(f.stem + ".service")
        if s and not idle(service):
            runs = re.findall(r"^ExecStart(?:Post)?=[-+!@:]*(\S.*)$", service, re.M)
            out[f.stem] = {"every_s": s, "commands": [r.split() for r in runs]}
    return out


def forks() -> int:
    return int(re.search(r"^processes (\d+)$", Path("/proc/stat").read_text(), re.M).group(1))


def once(cmd: list[str]) -> dict:
    r0, n0, t = resource.getrusage(resource.RUSAGE_CHILDREN), forks(), time.monotonic()
    p = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=600)
    r1 = resource.getrusage(resource.RUSAGE_CHILDREN)
    return {"cpu_s": r1.ru_utime + r1.ru_stime - r0.ru_utime - r0.ru_stime, "wall_s": time.monotonic() - t,
            "processes": forks() - n0, "rc": p.returncode, "said": p.stdout[-300:]}


def cost(cmd: list[str], runs: int) -> dict:
    once(cmd)
    got = [once(cmd) for _ in range(runs)]
    bad = next((g for g in got if g["rc"]), None)
    return {"command": " ".join(cmd), "cpu_s": round(statistics.median(g["cpu_s"] for g in got), 3),
            "wall_s": round(statistics.median(g["wall_s"] for g in got), 3), "processes": min(g["processes"] for g in got),
            **({"failed": f"exit {bad['rc']}: {bad['said']}"} if bad else {})}


def summarize(parts: dict[str, dict], start: dict, apps: int, label: str) -> dict:
    """`parts`: unit -> {"every_s", "costs": [cost, ...]}."""
    units = {name: {"every_s": u["every_s"], "cpu_s": round(sum(c["cpu_s"] for c in u["costs"]), 3),
                    "processes": sum(c["processes"] for c in u["costs"]), "costs": u["costs"]} for name, u in parts.items()}
    return {"label": label, "environments": apps, "kernel": platform.release(), "python": platform.python_version(),
            "cores": os.cpu_count(), "start": start, "units": units,
            "core_pct": round(100 * sum(u["cpu_s"] / u["every_s"] for u in units.values()), 2)}


def judge(res: dict, budget: dict) -> dict:
    checks = []

    def check(figure: str, measured, limit) -> None:
        checks.append({"figure": figure, "limit": limit, "measured": measured, "ok": measured is not None and measured <= limit})
    check("core_pct", res["core_pct"] if res["units"] else None, budget["core_pct"])
    check("start cpu_s", res["start"]["cpu_s"], budget["start_cpu_s"])
    check("start peak_mb", res["start"].get("peak_mb"), budget["start_mb"])
    for name, limits in sorted(budget["units"].items()):
        for figure, limit in sorted(limits.items()):
            check(f"{name} {figure}", (res["units"].get(name) or {}).get(figure), limit)
    for name in sorted(set(res["units"]) - set(budget["units"])):
        checks.append({"figure": name, "ok": False, "why": "a timer without a budget"})
    failed = [c["command"] + ": " + c["failed"] for u in res["units"].values() for c in u["costs"] if c.get("failed")]
    over = [c["figure"] for c in checks if not c["ok"]]
    return {"checks": checks, "over": over, "failed": failed, "ok": not over and not failed}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--runs", type=int, default=5)
    ap.add_argument("--label", default="")
    ap.add_argument("--state-dir", default="/var/lib/paas")
    ap.add_argument("--budget")
    ap.add_argument("--out")
    a = ap.parse_args()
    parts = {n: u for n, u in routine().items()              # a timer that is off costs nothing
             if subprocess.run(["systemctl", "is-active", "-q", f"{n}.timer"], timeout=30).returncode == 0}
    timers = [f"{n}.timer" for n in parts]
    try:
        if timers:
            subprocess.run(["systemctl", "stop", *timers], check=True, timeout=60)
        for n in parts:                     # a run that a timer began just before ends first
            for _ in range(120):
                if subprocess.run(["systemctl", "is-active", f"{n}.service"], capture_output=True, text=True,
                                  timeout=30).stdout.strip() not in ("active", "activating"):
                    break
                time.sleep(1)
        start = cost(list(START), a.runs)           # first: the peak of all children is its own then
        start["peak_mb"] = round(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss / 1024, 1)
        for u in parts.values():
            u["costs"] = [cost(c, a.runs) for c in u["commands"]]
    finally:
        if timers:
            subprocess.run(["systemctl", "start", *timers], timeout=60)
    apps = len(list(Path(a.state_dir).glob("apps/*/*/active.json")))
    res = summarize(parts, start, apps, a.label)
    if a.budget:
        res["budget"] = judge(res, json.loads(Path(a.budget).read_text()))
    text = json.dumps(res, indent=1)
    Path(a.out).write_text(text + "\n") if a.out else None
    print(text)
    return 0 if not a.budget or res["budget"]["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
