#!/usr/bin/env python3
"""The fault matrix as a release gate: every scenario of faults.py, each judged against what the platform
promises for it, one JSON verdict at the end.

usage (root, on a test installation with the seeded apps, e.g. after poc/e2e.sh):
  matrix.py [--app hello --env production] [--secs 25] [--out DIR] [--only a,b] [--json]

Promises (docs/architecture.md, docs/release-gate.md):
  lossless   no request fails through the proxy (edge, app, app_ka probes): Docker's daemon, containerd and
             release switches are off the request path
  recovers   requests may fail while the only container of an app is down, but the app serves again within
             --recover seconds and the route points at a running container
  edge       the proxy loses nothing; an app may pause. While dockerd is stopped (not restarted) containers keep
             running (live-restore), but one that writes to stdout blocks once its 64 KB log pipe is full, until the
             daemon is back to read it (Docker documents this: docs.docker.com/engine/daemon/live-restore). The
             direct probe shows the app itself stalls; the app must serve again once the daemon is back
The direct probe (bypasses the proxy) and the DNS probe (Docker's resolver, not on the request path) are
reported, never judged. docker-upgrade needs a pending Docker update and runs only when asked (--only).
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
LOSSLESS = ("baseline", "dockerd-restart", "containerd-restart", "net-reconnect", "switch", "switch-during-restart")
EDGE = ("dockerd-stop-20s",)
RECOVERS = ("proxy-restart", "app-restart", "app-crash", "app-stop", "app-renumber")
JUDGED = ("edge", "app", "app_ka")


def judge(scenario: str, res: dict) -> dict:
    """{'expect', 'ok', 'why'} for one faults.py result."""
    probes = res.get("probes") or {}
    errors = {p: (probes.get(p) or {}).get("errors", 0) for p in JUDGED}
    requests = {p: (probes.get(p) or {}).get("requests", 0) for p in JUDGED}
    expect = "lossless" if scenario in LOSSLESS else "edge" if scenario in EDGE else "recovers"
    why = []
    if min(requests.values(), default=0) == 0:
        why.append("a probe sent no requests: the window measured nothing")
    if res.get("serving_after_window_s") is None:
        why.append("not serving after the window")
    if expect == "lossless" and any(errors.values()):
        why.append("failed requests through the proxy: " + ", ".join(f"{p} {n}" for p, n in errors.items() if n))
    if expect == "edge" and errors.get("edge"):
        why.append(f"the proxy itself failed {errors['edge']} requests")
    for k, v in (res.get("fault") or {}).items():
        if k.endswith("_err") and v:
            why.append(f"{k}: {str(v)[:160]}")
    return {"expect": expect, "ok": not why, "why": why, "errors": errors, "requests": requests,
            "serving_after_window_s": res.get("serving_after_window_s")}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--app", default="hello")
    ap.add_argument("--env", default="production")
    ap.add_argument("--host")
    ap.add_argument("--secs", type=float, default=25)
    ap.add_argument("--recover", type=float, default=90)
    ap.add_argument("--only", help="comma-separated scenarios (default: all but docker-upgrade)")
    ap.add_argument("--out", default="/var/lib/paas-test/faults", help="directory for the per-scenario results")
    ap.add_argument("--json", action="store_true", help="print only the verdict as JSON")
    a = ap.parse_args()
    if os.geteuid() != 0:
        print("run as root on a test installation", file=sys.stderr)
        return 2
    names = a.only.split(",") if a.only else [*LOSSLESS, *EDGE, *RECOVERS]
    unknown = [n for n in names if n not in (*LOSSLESS, *EDGE, *RECOVERS, "docker-upgrade")]
    if unknown:
        print(f"unknown scenario(s): {', '.join(unknown)}", file=sys.stderr)
        return 2
    os.makedirs(a.out, mode=0o700, exist_ok=True)
    verdict = {"suite": "faults", "app": f"{a.app}/{a.env}", "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
               "scenarios": {}}
    t0 = time.time()
    for name in names:
        out = os.path.join(a.out, f"{name}.json")
        cmd = [sys.executable, "-I", os.path.join(HERE, "faults.py"), name, "--app", a.app, "--env", a.env,
               "--secs", str(a.secs), "--recover", str(a.recover), "--out", out]
        if a.host:
            cmd += ["--host", a.host]
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=a.secs + a.recover + 1200)
        try:
            with open(out) as f:
                res = json.load(f)
        except (OSError, ValueError):
            verdict["scenarios"][name] = {"ok": False, "why": [f"faults.py exit {p.returncode}: {(p.stderr or p.stdout)[-300:]}"]}
        else:
            verdict["scenarios"][name] = judge(name, res)
        v = verdict["scenarios"][name]
        if not a.json:
            print(f"{'ok  ' if v['ok'] else 'FAIL'}  {name:24} {v.get('expect', '?'):9} "
                  f"errors {v.get('errors', {})} serving after {v.get('serving_after_window_s')} s"
                  + ("" if v["ok"] else "  <- " + "; ".join(v["why"])), flush=True)
        time.sleep(5)                                   # let the platform settle before the next fault
    verdict["seconds"] = round(time.time() - t0)
    verdict["total"] = len(names)
    verdict["passed"] = sum(1 for v in verdict["scenarios"].values() if v["ok"])
    verdict["ok"] = verdict["passed"] == verdict["total"]
    with open(os.path.join(a.out, "verdict.json"), "w") as f:
        json.dump(verdict, f, indent=1)
    print(json.dumps(verdict) if a.json else f"fault matrix: {verdict['passed']} of {verdict['total']} as promised")
    return 0 if verdict["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
