#!/usr/bin/env python3
"""How long a deploy takes, from a signed commit pushed to the new release answering (P-BENCH).

    sudo python3 tools/bench/deploy_latency.py --state /root/state --app hello --host HOST --registry REG \\
        --testapp poc/testapp [--runs 5] [--out FILE]

The reference app is poc/testapp (one Python container with a health check, blue/green); each run builds and
pushes a new version of it first (not timed), points the app's compose.yaml at the new digest, commits (signed, as
the state repository's checkout is configured) and then times:

  push_s       git push to the state repository
  deploy_s     `pctl reconcile`, started at once: render, pull, start, health, switch
  served_s     from the push until the edge answers with the new version (polled every 0.2 s)

On a server the reconcile timer starts within 60 s of a push (paas-reconcile.timer, AccuracySec 5 s) unless the
push is delivered through the intake, which starts it at once: served_s is what the engine costs, and a timer's
wait comes on top. Measured, not judged: one JSON document with every run, the median and the slowest, and where
it was taken.
"""
from __future__ import annotations

import argparse
import json
import platform
import re
import statistics
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

IMAGE_LINE = re.compile(r"^(\s*image:\s*)\S+", re.M)


def set_image(compose: str, image: str) -> str:
    """The first service's image replaced (the reference app has one); refuses a file without an image line."""
    out, n = IMAGE_LINE.subn(lambda m: m.group(1) + image, compose, count=1)
    if n != 1:
        raise ValueError("no image line in compose.yaml")
    return out


def summary(runs: list[dict], where: str) -> dict:
    served = [r["served_s"] for r in runs if r.get("served_s") is not None]
    return {"what": "push of a signed commit to the new release answering, pctl reconcile started at once",
            "app": "poc/testapp", "where": where, "runs": runs, "completed": len(served), "of": len(runs),
            "median_s": round(statistics.median(served), 2) if served else None,
            "slowest_s": round(max(served), 2) if served else None,
            "note": "the reconcile timer adds up to 60 s on a server when nothing starts it at once"}


def sh(*a, cwd=None, timeout=600):
    return subprocess.run(list(a), cwd=cwd, capture_output=True, text=True, timeout=timeout, check=True)


def version_served(host: str, version: str, url: str = "http://127.0.0.1:8080/") -> bool:
    req = urllib.request.Request(url, headers={"Host": host})
    try:
        with urllib.request.urlopen(req, timeout=2) as r:
            return f'"version": "{version}"' in r.read(65536).decode(errors="replace")
    except OSError:
        return False


def one(a, i: int) -> dict:
    v = f"bench{i}-{int(time.time())}"
    tag = f"{a.registry}/testapp:{v}"
    sh("docker", "build", "-q", "-t", tag, "--build-arg", f"APP_VERSION={v}", a.testapp)
    sh("docker", "push", "-q", tag)
    image = sh("docker", "inspect", "--format", "{{index .RepoDigests 0}}", tag).stdout.strip()
    f = Path(a.state) / "apps" / a.app / "compose.yaml"
    f.write_text(set_image(f.read_text(), image))
    sh("git", "commit", "-qam", f"{a.app}: {v}", cwd=a.state)
    t0 = time.monotonic()
    sh("git", "push", "-q", "origin", "main", cwd=a.state)
    t1 = time.monotonic()
    rc = subprocess.run(["pctl", "reconcile"], capture_output=True, text=True, timeout=600).returncode
    t2 = time.monotonic()
    served = None
    while time.monotonic() - t0 < a.limit:
        if version_served(a.host, v):
            served = time.monotonic() - t0
            break
        time.sleep(0.2)
    return {"version": v, "push_s": round(t1 - t0, 2), "deploy_s": round(t2 - t1, 2), "reconcile_rc": rc,
            "served_s": round(served, 2) if served is not None else None}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--state", required=True)
    ap.add_argument("--app", required=True)
    ap.add_argument("--host", required=True)
    ap.add_argument("--registry", required=True)
    ap.add_argument("--testapp", required=True)
    ap.add_argument("--runs", type=int, default=5)
    ap.add_argument("--limit", type=float, default=300, help="seconds a run may take before it counts as not served")
    ap.add_argument("--label", default=None)
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    runs = [one(a, i) for i in range(1, a.runs + 1)]
    doc = summary(runs, a.label or f"{platform.node()} {platform.platform()}")
    text = json.dumps(doc, indent=1)
    if a.out:
        Path(a.out).write_text(text + "\n")
    print(text)
    return 0 if doc["completed"] == doc["of"] else 1


if __name__ == "__main__":
    sys.exit(main())
