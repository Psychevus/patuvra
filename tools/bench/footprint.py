#!/usr/bin/env python3
"""How much memory the platform itself uses on this host, measured the same way every time.

  sudo tools/bench/footprint.py [--samples 6] [--every 10] [--label NAME] [--out FILE]

Counted, per component, as PSS (proportional set size: a page shared by N processes counts 1/N to each, so the
parts add up without counting shared libraries twice), read from /proc/<pid>/smaps_rollup:

  engine       dockerd, containerd                              (Docker itself; any Docker host has it)
  proxy        the edge proxy container (Caddy) and its shim
  platform     the platform's resident services: paas-routes, paas-intake, paas-edge-relay, the console front and
               broker while they run, cloudflared, the local registry container and its shim
  apps         every app and service container with their shims (reported, never part of the platform total)

The timers (reconcile, watchdog, metrics, audit, backup, autodeploy) run for seconds and hold no memory between
runs; their peak is reported from systemd's accounting (MemoryPeak of the last run) when the kernel provides it.
The result is the median and the maximum over the samples, with the host's kernel, memory and the number of app
containers, so that a number is never quoted without the conditions it was measured in. Read-only.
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
               "paas-jobs", "paas-maintenance", "paas-vault", "paas-standby-ship", "paas-standby-warm")
PLATFORM_UNITS = ("paas-routes", "paas-intake", "paas-edge-relay", "paas-console", "paas-console-broker", "paas-tunnel",
                  "paas-ingress")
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


def unit_pids(unit: str) -> list[int]:
    try:
        with open(f"/sys/fs/cgroup/system.slice/{unit}.service/cgroup.procs") as f:
            return [int(x) for x in f.read().split()]
    except OSError:
        return []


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
    for n, c in cs.items():
        by[kind(n)] += tree(c["shim"] or c["pid"])
    plat = set(by["platform"] + [p for u in PLATFORM_UNITS for p in unit_pids(u)] + pids_named("cloudflared"))
    parts = {"engine": kb(pids_named("dockerd", "containerd")), "proxy": kb(by["proxy"]), "platform": kb(plat - set(by["proxy"]))}
    return {"kb": parts, "apps_kb": kb(by["apps"]), "app_containers": sum(1 for n in cs if kind(n) == "apps")}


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


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--samples", type=int, default=6)
    ap.add_argument("--every", type=float, default=10.0)
    ap.add_argument("--label", default="now")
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
    mb = lambda v: round(v / 1024, 1)
    comp = {k: {"median_mb": mb(statistics.median(r["kb"][k] for r in rows)), "max_mb": mb(max(r["kb"][k] for r in rows))}
            for k in ("engine", "proxy", "platform")}
    totals = [sum(r["kb"].values()) for r in rows]
    with open("/proc/meminfo") as f:
        total_mb = int(next(l for l in f if l.startswith("MemTotal:")).split()[1]) // 1024
    res = {"label": a.label, "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "method": "PSS, smaps_rollup",
           "samples": len(rows), "every_s": a.every,
           "host": {"kernel": platform.release(), "memory_mb": total_mb, "cpus": os.cpu_count()},
           "components": comp,
           "platform_total": {"median_mb": mb(statistics.median(totals)), "max_mb": mb(max(totals))},
           "without_engine": {"median_mb": mb(statistics.median(t - r["kb"]["engine"] for t, r in zip(totals, rows)))},
           "apps": {"containers": rows[-1]["app_containers"], "median_mb": mb(statistics.median(r["apps_kb"] for r in rows))},
           "timers_peak_mb": timer_peaks()}
    text = json.dumps(res, indent=1)
    if a.out:
        with open(a.out, "w") as f:
            f.write(text + "\n")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
