#!/usr/bin/env python3
"""Fill in the live parts of the demo fixtures (tests/browser/fixtures/demo) from the platform's own code.

The demo folder holds Bridge's API answers from a test VM, with the apps renamed to shop, status and blog on
example.com. What a test VM cannot show well, steady visitor traffic and a day of resource history, is made here:
synthetic requests folded by intel.fold_requests/intel.traffic, and synthetic samples read back through
metrics.series, so the answers have exactly the shape the server gives. The clock the screenshots use is written to
`now` (mock_console.js reads it). Deterministic: the same input gives the same files.

    python3 tests/browser/demo_fixtures.py
    node tests/browser/mock_console.js --fixtures tests/browser/fixtures/demo --sizes 1440x900 --pages "#/"
"""
import datetime
import json
import math
import random
import sqlite3
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import ask  # noqa: E402
import intel  # noqa: E402
import metrics  # noqa: E402

DEMO = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "tests/browser/fixtures/demo"
GiB = 1 << 30
ROUTES = {  # app/env: host, requests per second at the mean, median latency in ms
    "shop/production": ("shop.example.com", 7.5, 42),
    "shop/staging": ("shop-staging.example.com", 0.2, 55),
    "status/production": ("status.example.com", 1.6, 18),
    "blog/production": ("blog.example.com", 3.6, 26),
}


def write(key: str, body: dict) -> None:
    name = "".join(c if c.isalnum() else "-" for c in key.lower()).strip("-")
    while "--" in name:
        name = name.replace("--", "-")
    name = name[:120] + ".json"
    (DEMO / name).write_text(json.dumps({"status": 200, "body": body}, indent=1, sort_keys=True) + "\n")
    index[key] = name


def traffic(now: float, rnd: random.Random) -> dict:
    reqs = []
    for m in range(int(now // 60) - 31, int(now // 60)):
        for key, (host, rate, median) in ROUTES.items():
            n = max(0, int(rate * 60 * (1 + 0.35 * math.sin(m / 4.0 + len(key)) + rnd.uniform(-0.12, 0.12))))
            for _ in range(n):
                ms = max(1.0, rnd.lognormvariate(math.log(median), 0.6))
                status = 500 if key == "blog/production" and rnd.random() < 0.002 else 200
                reqs.append({"host": host, "release": "r1", "ts": m * 60 + rnd.uniform(0, 59), "ms": ms, "status": status})
    store: dict = {}
    intel.fold_requests(store, reqs)
    return intel.traffic(store, {k: {h} for k, (h, _, _) in ROUTES.items()}, now, 30)


def history(now: float, rnd: random.Random) -> dict:
    """A month of minutely host samples (CPU counters, memory, disk, load) and app memory/CPU, as paas-metrics keeps."""
    out = {}
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "metrics.db"
        con = sqlite3.connect(db)
        con.execute("CREATE TABLE samples (ts INTEGER, scope TEXT, key TEXT, value REAL)")
        busy = total = 0.0
        cpu_usec = {k: 0.0 for k in ROUTES}
        rows = []
        end = int(now)
        for ts in range(end - 30 * 86400, end + 1, 60):
            day = math.sin((ts % 86400) / 86400 * 2 * math.pi - 1.9)            # busier in the afternoon
            pct = max(2.0, 9 + 7 * day + rnd.uniform(-2.5, 2.5))
            total += 2 * 100 * 60
            busy += 2 * 100 * 60 * pct / 100
            rows += [(ts, "host", "cpu_busy", busy), (ts, "host", "cpu_total", total),
                     (ts, "host", "mem_used", 1.42 * GiB + 0.12 * GiB * day + rnd.uniform(-0.03, 0.03) * GiB),
                     (ts, "host", "disk_used", 6.1 * GiB + (ts - end + 30 * 86400) / (30 * 86400) * 1.2 * GiB),
                     (ts, "host", "load1", max(0.05, 0.35 + 0.3 * day + rnd.uniform(-0.1, 0.1)))]
            for key, (_, rate, _) in ROUTES.items():
                cpu_usec[key] += 60e6 * (0.01 + 0.004 * rate) * (1 + 0.4 * day)
                rows += [(ts, key, "mem", (60 + 9 * rate) * (1 << 20) * (1 + 0.05 * day)), (ts, key, "cpu_usec", cpu_usec[key])]
        con.executemany("INSERT INTO samples VALUES (?, ?, ?, ?)", rows)
        con.commit()
        con.close()
        host_limits = {"mem_total": 4 * GiB, "disk_total": 40 * GiB, "cpus": 2, "memory_budget": 1536 << 20}
        for rng in metrics.RANGES:
            out[f"/api/metrics?scope=host&range={rng}"] = {**metrics.series(db, "host", rng, now), "limits": host_limits}
            for key, (_, rate, _) in ROUTES.items():
                limits = {"memory": 256 << 20, "cpus": 0.5}
                out[f"/api/metrics?scope={key.replace('/', '%2F')}&range={rng}"] = {**metrics.series(db, key, rng, now), "limits": limits}
    return out


index = json.loads((DEMO / "index.json").read_text())
overview = json.loads((DEMO / index["/api/overview"]).read_text())["body"]
# the screenshots are taken two minutes after the overview was recorded
now = datetime.datetime.fromisoformat(overview["ts"].replace("Z", "+00:00")).timestamp() + 120
rnd = random.Random(7)
write("/api/traffic?minutes=30", traffic(now, rnd))
for key, body in history(now, rnd).items():
    write(key, body)
write("/api/ask/status", {"engine": "cloud", "engines": list(ask.ENGINES), "actions": ask.ACTIONS,
                          "cloud": {"connected": True, "provider": "claude", "model": "claude-haiku-4-5",
                                    "endpoint": "https://api.anthropic.com/v1"}})
(DEMO / "index.json").write_text(json.dumps(index, indent=1, sort_keys=True) + "\n")
(DEMO / "now").write_text(datetime.datetime.fromtimestamp(now, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") + "\n")
print(f"{len(index)} answers in {DEMO}")
