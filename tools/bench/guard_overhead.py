#!/usr/bin/env python3
"""What the Docker guard costs: the same Docker API calls straight to dockerd and through the guard (P-BENCH).

    sudo python3 tools/bench/guard_overhead.py [--rounds 400] [--runs 25] [--image REF] [--budget FILE] [--out FILE]

The guard runs as its own process (as paas-dockerguard.service runs it), with a policy that allows one scratch
directory, on a socket in a temporary directory. Three measures, each taken direct and through the guard, in
alternation so that drift on the machine hits both alike:

  api_ping        GET /_ping                      the guard's fixed cost per request (parse, policy, forward)
  api_inspect     GET /containers/{id}/json       a read the guard checks and forwards
  api_list        GET /containers/json?all=1      a larger answer streamed back
  cli_run         `docker run --rm IMAGE true`    what a person or a deploy sees: create, attach, start, wait,
                                                  remove, every request through the guard

One JSON line per measure with the median, the 95th percentile and the overhead of the median; then one line about
the machine. Numbers are from the machine it runs on: a sandbox is not the production server, and the evidence
file says where it was taken. With --budget a median overhead of an API call over its guard_request_ms fails
(release/routine-budget.json); the whole container start scatters too much to be judged.
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
import platform
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DOCKER_SOCK = "/var/run/docker.sock"

GUARD = r"""
import sys
sys.path.insert(0, sys.argv[1])
import dockerguard as g
from pathlib import Path
g.serve(path=sys.argv[2], state_dir=Path(sys.argv[3]), log=lambda m: None,
        policy_factory=lambda inspect: g.Policy([sys.argv[4]], inspect))
"""


class UnixHTTP(http.client.HTTPConnection):
    def __init__(self, path: str):
        super().__init__("localhost", timeout=30)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect(self.path)


def call(sock: str, url: str) -> float:
    """One request on a fresh connection (the docker CLI opens one per command), in seconds."""
    t = time.perf_counter()
    c = UnixHTTP(sock)
    c.request("GET", url, headers={"Host": "docker"})
    r = c.getresponse()
    r.read()
    c.close()
    if r.status != 200:
        raise RuntimeError(f"{url}: HTTP {r.status}")
    return time.perf_counter() - t


def summary(name: str, direct: list[float], guarded: list[float], unit: str = "ms") -> dict:
    k = 1000.0
    p95 = lambda xs: sorted(xs)[max(0, int(round(0.95 * len(xs))) - 1)]  # noqa: E731
    d, g = statistics.median(direct) * k, statistics.median(guarded) * k
    return {"measure": name, "n": len(direct), "unit": unit,
            "direct_median": round(d, 3), "guard_median": round(g, 3),
            "direct_p95": round(p95(direct) * k, 3), "guard_p95": round(p95(guarded) * k, 3),
            "overhead_median": round(g - d, 3), "overhead_ratio": round(g / d, 3) if d else None}


def judge(lines: list[dict], budget: dict) -> dict:
    limit, got = budget["guard_request_ms"], {x["measure"]: x["overhead_median"] for x in lines if str(x.get("measure", "")).startswith("api_")}
    return {"limit_ms": limit, "over": sorted(k for k, v in got.items() if v > limit), "ok": bool(got) and max(got.values()) <= limit}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rounds", type=int, default=400)
    ap.add_argument("--runs", type=int, default=25)
    ap.add_argument("--image", default="mirror.gcr.io/library/busybox:1.37")
    ap.add_argument("--budget")
    ap.add_argument("--out")
    a = ap.parse_args()
    tmp = Path(tempfile.mkdtemp(prefix="guard-bench-"))
    allowed = tmp / "allowed"
    allowed.mkdir()
    gsock = str(tmp / "guard.sock")
    proc = subprocess.Popen([sys.executable, "-I", "-c", GUARD, str(ROOT / "pctl"), gsock, str(tmp), str(allowed)])
    lines: list[dict] = []
    try:
        for _ in range(100):
            if os.path.exists(gsock):
                break
            time.sleep(0.05)
        subprocess.run(["docker", "pull", "-q", a.image], capture_output=True, check=True)
        cid = subprocess.run(["docker", "run", "-d", "--label", "paas.bench=guard", a.image, "sleep", "600"],
                             capture_output=True, text=True, check=True).stdout.strip()
        try:
            for name, url in (("api_ping", "/_ping"), ("api_inspect", f"/containers/{cid}/json"),
                              ("api_list", "/containers/json?all=1")):
                call(DOCKER_SOCK, url), call(gsock, url)                      # warm both paths
                direct, guarded = [], []
                for _ in range(a.rounds):
                    direct.append(call(DOCKER_SOCK, url))
                    guarded.append(call(gsock, url))
                lines.append(summary(name, direct, guarded))
            env_d = {**os.environ, "DOCKER_HOST": f"unix://{DOCKER_SOCK}"}
            env_g = {**os.environ, "DOCKER_HOST": f"unix://{gsock}"}
            cmd = ["docker", "run", "--rm", "--label", "paas.bench=guard", "--cap-drop", "ALL",
                   "--security-opt", "no-new-privileges:true", a.image, "true"]

            def timed(env) -> float:
                t = time.perf_counter()
                r = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=120)
                if r.returncode != 0:
                    raise RuntimeError(r.stderr[-300:])
                return time.perf_counter() - t
            timed(env_d), timed(env_g)
            direct, guarded = [], []
            for _ in range(a.runs):
                direct.append(timed(env_d))
                guarded.append(timed(env_g))
            lines.append(summary("cli_run", direct, guarded))
        finally:
            subprocess.run(["docker", "rm", "-f", cid], capture_output=True)
        ver = subprocess.run(["docker", "version", "-f", "{{.Server.Version}}"], capture_output=True, text=True).stdout.strip()
        cpu = next((ln.split(":", 1)[1].strip() for ln in Path("/proc/cpuinfo").read_text().splitlines()
                    if ln.startswith("model name")), platform.processor())
        lines.append({"machine": {"cpus": os.cpu_count(), "cpu": cpu, "kernel": platform.release(), "docker": ver,
                                  "python": platform.python_version(),
                                  "load_1m": round(os.getloadavg()[0], 2)},
                      "when": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})
    finally:
        proc.terminate()
        proc.wait(5)
    if a.budget:
        lines.append({"budget": judge(lines, json.loads(Path(a.budget).read_text()))})
    out = "".join(json.dumps(x) + "\n" for x in lines)
    sys.stdout.write(out)
    if a.out:
        Path(a.out).write_text(json.dumps({"tool": "tools/bench/guard_overhead.py", "lines": lines}, indent=1) + "\n" if a.out.endswith(".json") else out)
    return 0 if not a.budget or lines[-1]["budget"]["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
