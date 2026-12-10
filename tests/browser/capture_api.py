#!/usr/bin/env python3
"""Record what Bridge's API answers on a real install, as fixtures for working on the UI without a server.

Run inside a test VM after the acceptance suite (apps, releases, events and findings exist), as root:

    python3 tests/browser/capture_api.py --out /var/lib/paas-test/api-fixtures

Every GET route of docs/api.md is asked once per app environment where it takes one. The answers pass through the
console's own redaction; the test VM holds only synthetic names (*.poc.test) and throwaway keys. A token is never
written. tests/browser/mock_console.py replays the folder.
"""
import argparse
import json
import re
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("--out", default="/var/lib/paas-test/api-fixtures")
ap.add_argument("--base", default="http://127.0.0.1:7070")
args = ap.parse_args()
OUT = Path(args.out)
OUT.mkdir(parents=True, exist_ok=True)
out = subprocess.run(["pctl", "console", "--role", "admin"], capture_output=True, text=True).stdout
TOKEN = re.search(r"#k=([A-Za-z0-9_-]+)", out).group(1)
index: dict[str, str] = {}


def get(path: str, **q) -> object:
    qs = urllib.parse.urlencode({k: v for k, v in q.items() if v is not None})
    url = f"{args.base}{path}" + (f"?{qs}" if qs else "")
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {TOKEN}", "Host": "127.0.0.1:7070"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            status, body = r.status, r.read()
    except urllib.error.HTTPError as e:
        status, body = e.code, e.read()
    key = path + (f"?{qs}" if qs else "")
    name = re.sub(r"[^a-z0-9]+", "-", key.lower()).strip("-")[:120] + ".json"
    try:
        data = json.loads(body or b"null")
    except ValueError:
        data = {"error": body.decode(errors="replace")[:500]}
    text = json.dumps({"status": status, "body": data}, indent=1, sort_keys=True)
    if TOKEN in text:
        raise SystemExit(f"{key}: the answer carries the session token, refusing to write it")
    (OUT / name).write_text(text)
    index[key] = name
    print(f"{status} {key} -> {name}", flush=True)
    return data


for path in ("/api/session", "/api/sessions", "/api/overview", "/api/deployments", "/api/events", "/api/doctor",
             "/api/readiness", "/api/guide", "/api/situation", "/api/recovery", "/api/machine", "/api/services",
             "/api/integrations", "/api/domain", "/api/catalog", "/api/platform/settings"):
    get(path)
for rng in ("1h", "24h", "7d"):
    get("/api/metrics", scope="host", range=rng)
get("/api/events", limit="200")
ov = get("/api/overview")
for a in (ov or {}).get("apps", []) if isinstance(ov, dict) else []:
    get("/api/build-log", app=a["name"])
    for e in a.get("envs", []):
        env = e.get("env")
        if not env:
            continue
        app = get("/api/app", app=a["name"], env=env)
        get("/api/signals", app=a["name"], env=env, minutes="60")
        get("/api/app/settings", app=a["name"], env=env)
        get("/api/metrics", scope=f"{a['name']}/{env}", range="24h")
        for svc in sorted({c.get("service") for c in (e.get("containers") or []) if c.get("service")})[:3]:
            get("/api/logs", app=a["name"], env=env, service=svc, n="200")
        rel = [r for r in ((app or {}).get("releases") or {})] if isinstance(app, dict) else []
        if len(rel) >= 2:
            get("/api/diff", app=a["name"], env=env, **{"from": rel[-2], "to": rel[-1]})
(OUT / "index.json").write_text(json.dumps(index, indent=1, sort_keys=True))
print(f"{len(index)} answers in {OUT}")
