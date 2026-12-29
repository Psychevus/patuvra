#!/usr/bin/env python3
"""How long a deploy takes, from a signed commit pushed to the new release answering (P-BENCH).

    sudo python3 tools/bench/deploy_latency.py --state /root/state --app hello --host HOST --registry REG \\
        --testapp poc/testapp [--runs 5] [--out FILE]

The reference app is poc/testapp (one Python container with a health check, blue/green); each run builds and
pushes a new version of it first (not timed), points the app's compose.yaml at the new digest, commits (signed, as
the state repository's checkout is configured) and then times:

  push_s       git push to the state repository
  served_s     from the push until the edge answers with the new version (asked every 0.1 s while `pctl reconcile` runs)
  deploy_s     `pctl reconcile`, started at once: render, pull, start, health, switch, and then the old release's end
  done_s       from the push until both were over: this is what the tool called served_s up to 0.26, and what
               tools/bench/regress.py compares with an older release

On a server the reconcile timer starts within 60 s of a push (paas-reconcile.timer, AccuracySec 5 s) unless the
push is delivered through the intake, which starts it at once: served_s is what the engine costs, and a timer's
wait comes on top. One JSON document with every run, the median and the slowest, and where it was taken; with
--budget FILE a median over its deploy_median_s fails (release/routine-budget.json).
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
    done = [r["done_s"] for r in runs if r.get("done_s") is not None]
    return {"what": "push of a signed commit to the new release answering, pctl reconcile started at once",
            "app": "poc/testapp", "where": where, "runs": runs, "completed": len(served), "of": len(runs),
            "median_s": round(statistics.median(served), 2) if served else None,
            "slowest_s": round(max(served), 2) if served else None,
            "done_median_s": round(statistics.median(done), 2) if done else None,
            "note": "the reconcile timer adds up to 60 s on a server when nothing starts it at once"}


def judge(doc: dict, budget: dict) -> dict:
    limit = budget["deploy_median_s"]
    return {"limit_s": limit, "ok": doc["median_s"] is not None and doc["median_s"] <= limit}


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
    with subprocess.Popen(["pctl", "reconcile"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as deploy:
        t2 = served = None
        while (t2 is None or served is None) and time.monotonic() - t0 < a.limit:
            if served is None and version_served(a.host, v):
                served = time.monotonic()
            if t2 is None and deploy.poll() is not None:
                t2 = time.monotonic()
            time.sleep(0.1)
        if t2 is None:
            deploy.terminate()
    rc = deploy.returncode
    return {"version": v, "push_s": round(t1 - t0, 2), "deploy_s": round(t2 - t1, 2) if t2 else None, "reconcile_rc": rc,
            "served_s": round(served - t0, 2) if served else None,
            "done_s": round(max(served, t2) - t0, 2) if served and t2 else None}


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
    ap.add_argument("--budget")
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    runs = [one(a, i) for i in range(1, a.runs + 1)]
    doc = summary(runs, a.label or f"{platform.node()} {platform.platform()}")
    if a.budget:
        doc["budget"] = judge(doc, json.loads(Path(a.budget).read_text()))
    text = json.dumps(doc, indent=1)
    if a.out:
        Path(a.out).write_text(text + "\n")
    print(text)
    return 0 if doc["completed"] == doc["of"] and (not a.budget or doc["budget"]["ok"]) else 1


if __name__ == "__main__":
    sys.exit(main())
