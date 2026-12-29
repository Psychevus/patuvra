#!/usr/bin/env python3
"""How much memory the platform itself uses on this host, measured the same way every time.

  sudo tools/bench/footprint.py [--state at-rest|bridge-open] [--samples 6] [--every 10] [--label NAME]
                                [--budget release/footprint-budget.json] [--out FILE]

Counted, per component, as PSS (proportional set size: a page shared by N processes counts 1/N to each, so the
parts add up without counting shared libraries twice), read from /proc/<pid>/smaps_rollup:

  engine       dockerd, containerd                              (Docker itself; any Docker host has it)
  proxy        the edge proxy container (Caddy) and its shim
  platform     every resident service of the platform: each paas-*.service cgroup with a live process that is
               not a timer's run or a transient unit (the route watcher, the Docker guard, hostctl, the edge
               relay, the ingress, the tunnel, the intake, the metrics export, the console front and broker while
               they run), cloudflared, the local registry container and its shim
  apps         every app and service container with their shims (reported, never part of the platform total)

Each part is also broken down per unit and per platform container (`units`, `containers`), so that a change in a
total names its cause. Up to 0.22.0 the platform part was a fixed list of units that left out the Docker guard,
hostctl and the metrics export (P-MEM-1); `legacy_platform` still adds up that list, for comparison with the
evidence of those releases.

--state names the condition measured: at-rest (nobody uses Bridge: the console's units stopped, as ten idle
minutes leave them) or bridge-open (a page of Bridge was just served). With --budget, each figure the budget file
names for that state is compared with its limit; the result is in `budget` and the exit code is 1 when one is over.

The timers (reconcile, watchdog, metrics, audit, backup, autodeploy, ...) run for seconds and hold no memory between
runs; their peak is what pctl recorded from their cgroup's memory.peak. The result is the median and the maximum
over the samples, with the host's kernel, memory and the number of app containers, so that a number is never
quoted without the conditions it was measured in. Read-only.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import statistics
import subprocess
import sys
import time

TIMER_UNITS = ("paas-reconcile", "paas-watchdog", "paas-metrics", "paas-audit", "paas-backup", "paas-autodeploy",
               "paas-jobs", "paas-maintenance", "paas-vault", "paas-standby-ship", "paas-standby-warm", "paas-image-gc", "paas-proof")
# up to 0.22.0 the platform part was this list alone (legacy_platform: comparable with those releases' evidence)
LEGACY_PLATFORM_UNITS = ("paas-routes", "paas-intake", "paas-edge-relay", "paas-console", "paas-console-broker",
                         "paas-tunnel", "paas-ingress")
TRANSIENT_PREFIXES = ("paas-bridge-", "paas-job-", "paas-release-gate")   # rootcall units, scheduled jobs, the gate
BRIDGE_UNITS = ("paas-console", "paas-console-broker", "paas-hostctl")     # hostctl serves the broker alone
CGROUP = next((d for d in ("/sys/fs/cgroup/system.slice", "/sys/fs/cgroup/unified/system.slice") if os.path.isdir(d)),
              "/sys/fs/cgroup/system.slice")            # the second: a host still on both cgroup versions
PROXY_PREFIX = "paas-edge-"                     # the edge project: the proxy
PLATFORM_CONTAINERS = ("paas-registry",)          # the local registry (standalone setup)


def pss_kb(pid: int) -> int:
    try:
        with open(f"/proc/{pid}/smaps_rollup") as f:
            for line in f:
                if line.startswith("Pss:"):
                    return int(line.split()[1])
    except (OSError, ValueError, IndexError):
        pass
    return 0


def children(pid: int) -> list[int]:
    out = []
    try:
        for t in os.listdir(f"/proc/{pid}/task"):
            with open(f"/proc/{pid}/task/{t}/children") as f:
                out += [int(x) for x in f.read().split()]
    except OSError:
        pass
    return out


def tree(pid: int) -> list[int]:
    seen, todo = [], [pid]
    while todo:
        p = todo.pop()
        if p and p not in seen:
            seen.append(p)
            todo += children(p)
    return seen


def comm(pid: int) -> str:
    try:
        with open(f"/proc/{pid}/comm") as f:
            return f.read().strip()
    except OSError:
        return ""


def pids_named(*names: str) -> list[int]:
    return [int(p) for p in os.listdir("/proc") if p.isdigit() and comm(int(p)) in names]


def unit_pids(unit: str, cgroup: str = CGROUP) -> list[int]:
    try:
        with open(f"{cgroup}/{unit}.service/cgroup.procs") as f:
            return [int(x) for x in f.read().split()]
    except OSError:
        return []


def resident_units(cgroup: str = CGROUP) -> dict[str, list[int]]:
    """Every paas-*.service with a live process, but the timers' runs and transient units: unit -> pids."""
    out = {}
    try:
        names = sorted(n[:-len(".service")] for n in os.listdir(cgroup) if n.startswith("paas-") and n.endswith(".service"))
    except OSError:
        names = []
    for u in names:
        if u in TIMER_UNITS or u.startswith(TRANSIENT_PREFIXES):
            continue
        pids = unit_pids(u, cgroup)
        if pids:
            out[u] = pids
    return out


def sh(*cmd: str) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=30).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""


def containers() -> dict[str, dict]:
    """name -> {pid, shim, managed}: the container's process tree and the shim that holds it."""
    out = {}
    for line in sh("docker", "ps", "--format", "{{.Names}}\t{{.Label \"paas.managed\"}}").splitlines():
        name, _, managed = line.partition("\t")
        pid = sh("docker", "inspect", "-f", "{{.State.Pid}}", name).strip()
        if not pid.isdigit() or pid == "0":
            continue
        try:
            with open(f"/proc/{pid}/stat") as f:
                shim = int(f.read().rsplit(")", 1)[1].split()[1])       # the parent: containerd-shim-runc-v2
        except (OSError, ValueError, IndexError):
            shim = 0
        out[name] = {"pid": int(pid), "shim": shim if comm(shim).startswith("containerd-shim") else 0,
                     "managed": managed == "true"}
    return out


def kind(name: str) -> str:
    if name.startswith(PROXY_PREFIX):
        return "proxy"
    return "platform" if name in PLATFORM_CONTAINERS else "apps"      # apps: app and service containers


def sample() -> dict:
    cs = containers()
    kb = lambda pids: sum(pss_kb(p) for p in set(pids))
    by = {"proxy": [], "platform": [], "apps": []}
    per_ctr = {}
    for n, c in cs.items():
        t = tree(c["shim"] or c["pid"])
        by[kind(n)] += t
        if kind(n) == "platform":
            per_ctr[n] = kb(t)
    units = resident_units()
    unit_pid_set = {p for ps in units.values() for p in ps}
    loose = [p for p in pids_named("cloudflared") if p not in unit_pid_set]          # a tunnel started by hand
    plat = set(by["platform"]) | unit_pid_set | set(loose)
    legacy = set(by["platform"] + [p for u in LEGACY_PLATFORM_UNITS for p in units.get(u, [])] + pids_named("cloudflared"))
    parts = {"engine": kb(pids_named("dockerd", "containerd")), "proxy": kb(by["proxy"]), "platform": kb(plat - set(by["proxy"]))}
    return {"kb": parts, "apps_kb": kb(by["apps"]), "app_containers": sum(1 for n in cs if kind(n) == "apps"),
            "legacy_kb": kb(legacy - set(by["proxy"])), "units_kb": {u: kb(ps) for u, ps in units.items()},
            "containers_kb": per_ctr, "loose_kb": kb(loose)}


def timer_peaks(state_dir: str = "/var/lib/paas") -> dict:
    """Each timer's peak memory: what pctl recorded from its unit's cgroup at the end of its last run
    (footprint/unit-peaks.json, the whole unit, children included), else systemd's MemoryPeak while the unit still
    runs. systemd drops a oneshot unit's accounting when it stops, which is why reading it afterwards gave null on
    systemd 252 and 255 (review R4-5)."""
    out = {}
    try:
        with open(os.path.join(state_dir, "footprint", "unit-peaks.json")) as f:
            rec = json.load(f)
    except (OSError, ValueError):
        rec = {}
    for u in TIMER_UNITS:
        r = rec.get(u) or {}
        if r.get("last_mb") is not None:
            out[u] = {"last_mb": r["last_mb"], "max_mb": r.get("max_mb"), "ts": r.get("ts"), "source": "cgroup memory.peak"}
            continue
        v = sh("systemctl", "show", "-p", "MemoryPeak", "--value", f"{u}.service").strip()
        out[u] = {"last_mb": round(int(v) / 1048576, 1), "source": "systemd MemoryPeak"} if v.isdigit() else None
    return out


def summarize(rows: list[dict], label: str, state: str, every: float, meminfo: str = "/proc/meminfo") -> dict:
    mb = lambda v: round(v / 1024, 1)
    med = lambda vals: mb(statistics.median(vals))
    comp = {k: {"median_mb": med(r["kb"][k] for r in rows), "max_mb": mb(max(r["kb"][k] for r in rows))}
            for k in ("engine", "proxy", "platform")}
    totals = [sum(r["kb"].values()) for r in rows]
    names = sorted({u for r in rows for u in r.get("units_kb", {})})
    units = {u: med(r.get("units_kb", {}).get(u, 0) for r in rows) for u in names}
    ctrs = sorted({c for r in rows for c in r.get("containers_kb", {})})
    with open(meminfo) as f:
        total_mb = int(next(line for line in f if line.startswith("MemTotal:")).split()[1]) // 1024
    return {"label": label, "state": state, "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "method": "PSS, smaps_rollup; platform = every resident paas-* unit (from 0.23)",
            "samples": len(rows), "every_s": every,
            "host": {"kernel": platform.release(), "memory_mb": total_mb, "cpus": os.cpu_count(),
                     "python": platform.python_version()},
            "components": comp,
            "units": units,
            "bridge_mb": round(sum(units.get(u, 0) for u in BRIDGE_UNITS), 1),
            "containers": {c: med(r.get("containers_kb", {}).get(c, 0) for r in rows) for c in ctrs},
            "legacy_platform": {"median_mb": med(r.get("legacy_kb", 0) for r in rows),
                                "units": list(LEGACY_PLATFORM_UNITS)},
            "platform_total": {"median_mb": med(totals), "max_mb": mb(max(totals))},
            "without_engine": {"median_mb": med(t - r["kb"]["engine"] for t, r in zip(totals, rows))},
            "apps": {"containers": rows[-1]["app_containers"], "median_mb": med(r["apps_kb"] for r in rows)},
            "timers_peak_mb": timer_peaks()}


def figure(res: dict, name: str):
    """A figure a budget may name: platform, without_engine, bridge, unit:<name>, timer:<name>."""
    if name == "platform":
        return res["components"]["platform"]["median_mb"]
    if name == "without_engine":
        return res["without_engine"]["median_mb"]
    if name == "bridge":
        return res["bridge_mb"]
    if name.startswith("unit:"):
        return res["units"].get(name[5:], 0.0)
    if name.startswith("timer:"):
        t = (res.get("timers_peak_mb") or {}).get(name[6:])
        return None if not t else t.get("last_mb")
    raise KeyError(name)


def judge(res: dict, budget: dict, source: str = "") -> dict:
    """Each limit the budget names for this state (and for every state: "any"), against the median measured.
    A figure that was not measured (a timer that has not run yet) is reported as such, never as within budget. What the
    state itself is about has to be there: a platform that does not run at all passed every limit until 0.26."""
    limits = dict(budget.get("any") or {})
    of_state = (budget.get("states") or {}).get(res["state"]) or {}
    limits.update(of_state)
    checks = []
    for name, limit in sorted(limits.items()):
        try:
            v = figure(res, name)
        except KeyError:
            checks.append({"figure": name, "limit_mb": limit, "measured_mb": None, "ok": False,
                           "why": "the budget names a figure this tool does not know"})
            continue
        if not v and name in of_state:
            checks.append({"figure": name, "limit_mb": limit, "measured_mb": v, "ok": False, "why": "nothing of it runs"})
            continue
        if v is None:
            checks.append({"figure": name, "limit_mb": limit, "measured_mb": None, "ok": None, "why": "not measured"})
            continue
        checks.append({"figure": name, "limit_mb": limit, "measured_mb": v, "ok": v <= limit})
    over = [c for c in checks if c["ok"] is False]
    # a figure not measured is listed as such: it is not within budget, and the gate's log shows it
    return {"file": source, "state": res["state"], "checks": checks, "ok": not over and bool(checks),
            "over": [c["figure"] for c in over], "unmeasured": [c["figure"] for c in checks if c["ok"] is None]}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--samples", type=int, default=6)
    ap.add_argument("--every", type=float, default=10.0)
    ap.add_argument("--label", default="now")
    ap.add_argument("--state", default="now", help="at-rest | bridge-open | now (the condition measured)")
    ap.add_argument("--budget", help="a budget file (release/footprint-budget.json): judge this state against it")
    ap.add_argument("--out")
    a = ap.parse_args()
    if os.geteuid() != 0:
        print("run as root (other users' /proc/<pid>/smaps_rollup are not readable)", file=sys.stderr)
        return 2
    rows = []
    for i in range(a.samples):
        rows.append(sample())
        if i < a.samples - 1:
            time.sleep(a.every)
    res = summarize(rows, a.label, a.state, a.every)
    if a.budget:
        res["budget"] = judge(res, json.loads(open(a.budget).read()), a.budget)
    text = json.dumps(res, indent=1)
    if a.out:
        with open(a.out, "w") as f:
            f.write(text + "\n")
    print(text)
    return 0 if res.get("budget", {}).get("ok", True) else 1


if __name__ == "__main__":
    sys.exit(main())
