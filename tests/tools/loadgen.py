#!/usr/bin/env python3
"""Tiny closed-loop HTTP load generator used to measure errors during deploys.

usage: loadgen.py URL HOST SECONDS CONCURRENCY [OUT_JSON]
Counts every non-2xx/transport error; records which release (X-Paas-Release) served.
"""
import http.client
import json
import os
import sys
import urllib.parse
import threading
import time
import urllib.error
import urllib.request

url, host, secs, conc = sys.argv[1], sys.argv[2], float(sys.argv[3]), int(sys.argv[4])
out = sys.argv[5] if len(sys.argv) > 5 else None
lock = threading.Lock()
stats = {"requests": 0, "ok": 0, "errors": 0, "statuses": {}, "releases": {}, "lat": [], "error_log": [], "resets": 0}
stop = time.time() + secs


KEEPALIVE = os.environ.get("KEEPALIVE") == "1"   # persistent connections, like cloudflared
# RETRY_RESETS=1: retry an idempotent GET once when the connection is reset before any response,
# as Go's http.Transport (cloudflared) does; raw resets are still counted in "resets".
RETRY_RESETS = os.environ.get("RETRY_RESETS") == "1"
RESET_ERRORS = ("RemoteDisconnected", "ConnectionResetError", "BrokenPipeError", "URLError")
u = urllib.parse.urlsplit(url)


def one(conn):
    code, rel = 0, ""
    try:
        if KEEPALIVE:
            if conn is None:
                conn = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=10)
            conn.request("GET", u.path or "/", headers={"Host": host})
            r = conn.getresponse()
            r.read()
            code, rel = r.status, r.headers.get("X-Paas-Release", "")
        else:
            req = urllib.request.Request(url, headers={"Host": host})
            with urllib.request.urlopen(req, timeout=10) as r:
                r.read()
                code, rel = r.status, r.headers.get("X-Paas-Release", "")
    except urllib.error.HTTPError as e:
        code = e.code
    except Exception as e:
        code = type(e).__name__
        if conn is not None:
            conn.close()
            conn = None
    return code, rel, conn


def worker():
    conn = None
    while time.time() < stop:
        t = time.perf_counter()
        code, rel, conn = one(conn)
        if str(code) in RESET_ERRORS:
            with lock:
                stats["resets"] += 1
            if RETRY_RESETS:
                code, rel, conn = one(conn)
        dt = (time.perf_counter() - t) * 1000
        with lock:
            stats["requests"] += 1
            stats["lat"].append(dt)
            stats["statuses"][str(code)] = stats["statuses"].get(str(code), 0) + 1
            if code == 200:
                stats["ok"] += 1
                stats["releases"][rel] = stats["releases"].get(rel, 0) + 1
            else:
                stats["errors"] += 1
                if len(stats["error_log"]) < 20:  # when + what, to correlate with platform events
                    stats["error_log"].append({"ts": round(time.time(), 3), "code": str(code), "ms": round(dt, 1)})


threads = [threading.Thread(target=worker, daemon=True) for _ in range(conc)]
for th in threads:
    th.start()
for th in threads:
    th.join()
lat = sorted(stats.pop("lat")) or [0]
pct = lambda p: round(lat[min(len(lat) - 1, int(len(lat) * p))], 2)
stats.update({"p50_ms": pct(0.50), "p95_ms": pct(0.95), "p99_ms": pct(0.99), "max_ms": round(lat[-1], 2),
              "rps": round(stats["requests"] / secs, 1)})
text = json.dumps(stats)
print(text)
if out:
    with open(out, "w") as f:
        f.write(text)
