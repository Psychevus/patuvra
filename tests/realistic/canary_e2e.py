#!/usr/bin/env python3
"""A canary on the real edge proxy: the platform's own render_caddy output (pinned Caddy image from edge/compose.yaml)
in front of two real upstream containers, and the evidence read back from the proxy's own access log.

    sudo python3 tests/realistic/canary_e2e.py [--caddy REF] [--image REF]

One line of JSON per check, exit 1 on any failure:
  split     400 new browsers at 10 %: the canary's share is within 10 +- 5 %
  sticky    a browser keeps the release it was given (the sticky cookie) for 20 requests
  label     every answer's X-Paas-Release names the release that really produced it
  optin     the cookie paas_canary=always reaches the canary every time
  step      re-rendered at 50 %: the share follows (50 +- 10 %)
  healthy   a healthy canary: the access log folded by intel gives verdict "ok"
  regress   a canary answering 5xx: verdict "regression" (the watchdog retreats on this)
"""
from __future__ import annotations

import argparse
import http.client
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
spec_ = importlib.util.spec_from_file_location("pctl", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec_)
spec_.loader.exec_module(pctl)
import intel  # noqa: E402

OLD, NEW, HOST = "0" * 63 + "a", "0" * 63 + "b", "shop.example.com"
NET = "paas-canary-e2e"
failed = 0


def report(check, ok, **kw):
    global failed
    failed += 0 if ok else 1
    print(json.dumps({"check": check, "ok": bool(ok), **kw}), flush=True)


def sh(*a, check=True):
    return subprocess.run(list(a), capture_output=True, text=True, check=check)


def main() -> int:
    ap = argparse.ArgumentParser()
    edge = (ROOT / "edge" / "compose.yaml").read_text()
    pinned = re.search(r"image:\s*(\S+caddy\S+)", edge).group(1).replace("docker.io/", "mirror.gcr.io/")
    ap.add_argument("--caddy", default=pinned)
    ap.add_argument("--image", default="mirror.gcr.io/library/busybox:1.37")
    a = ap.parse_args()
    tmp = Path(tempfile.mkdtemp(prefix="canary-e2e-"))
    os.chmod(tmp, 0o755)
    (tmp / "platform.toml").write_text(f'[platform]\ndomain = "example.com"\nstate_dir = "{tmp}/state"\n'
                                       f'run_dir = "{tmp}/run"\n')
    ctx = pctl.Ctx(tmp / "platform.toml")
    sh("docker", "network", "rm", NET, check=False)
    sh("docker", "network", "create", NET)
    ips = {}
    for name, rid in (("old", OLD), ("new", NEW)):
        d = tmp / name / "cgi-bin"
        d.mkdir(parents=True)
        (tmp / name / "mode").write_text("ok")
        (d / "app").write_text(f"#!/bin/sh\nif [ \"$(cat /w/mode)\" = fail ]; then printf 'Status: 500 Boom\\r\\n"
                               f"Content-Type: text/plain\\r\\n\\r\\nboom {rid}'; else printf 'Content-Type: text/plain"
                               f"\\r\\n\\r\\n{rid}'; fi\n")
        os.chmod(d / "app", 0o755)
        os.chmod(tmp / name, 0o755)
        sh("docker", "rm", "-f", f"canary-e2e-{name}", check=False)
        sh("docker", "run", "-d", "--name", f"canary-e2e-{name}", "--network", NET, "-v", f"{tmp / name}:/w",
           a.image, "httpd", "-f", "-p", "3000", "-h", "/w")
        ips[name] = sh("docker", "inspect", "-f", f"{{{{(index .NetworkSettings.Networks \"{NET}\").IPAddress}}}}",
                       f"canary-e2e-{name}").stdout.strip()
    logdir = tmp / "log"
    logdir.mkdir()
    os.chmod(logdir, 0o777)

    def render(weight):
        routes = {"shop/prod": {"hosts": [HOST], "upstream": f"{ips['old']}:3000", "release": OLD,
                                "canary": {"upstream": f"{ips['new']}:3000", "release": NEW, "weight": weight,
                                           "secret": "e2e"}}}
        cfg = pctl.render_caddy(ctx, routes, live=False)
        srv = cfg["apps"]["http"]["servers"]["edge"]
        srv["listen"] = [":8080"]
        cfg["admin"] = {"listen": "localhost:2019"}
        (tmp / "caddy.json").write_text(json.dumps(cfg))
        os.chmod(tmp / "caddy.json", 0o644)

    render(10)
    sh("docker", "rm", "-f", "canary-e2e-edge", check=False)
    sh("docker", "run", "-d", "--name", "canary-e2e-edge", "--network", NET, "-v", f"{tmp / 'caddy.json'}:/c.json:ro",
       "-v", f"{logdir}:/var/log/edge", a.caddy, "caddy", "run", "--config", "/c.json")
    edge_ip = sh("docker", "inspect", "-f", f"{{{{(index .NetworkSettings.Networks \"{NET}\").IPAddress}}}}",
                 "canary-e2e-edge").stdout.strip()
    time.sleep(2)

    def get(cookie=None):
        c = http.client.HTTPConnection(edge_ip, 8080, timeout=10)
        c.request("GET", "/cgi-bin/app", headers={"Host": HOST, **({"Cookie": cookie} if cookie else {})})
        r = c.getresponse()
        body = r.read().decode()
        set_cookie = r.getheader("Set-Cookie") or ""
        c.close()
        return r.status, r.getheader("X-Paas-Release"), body, set_cookie.split(";")[0]

    def share(n):
        got, mislabelled = {OLD: 0, NEW: 0}, 0
        for _ in range(n):
            st, rel, body, _ = get()
            got[rel] = got.get(rel, 0) + 1
            mislabelled += 0 if body.endswith(rel or "?") else 1
        return got, mislabelled

    try:
        got, bad = share(400)
        pct = 100 * got[NEW] / 400
        report("split", 5 <= pct <= 15, canary_pct=pct, counts=got)
        report("label", bad == 0, mislabelled=bad)
        stick = True
        for _ in range(10):
            _, rel, _, cookie = get()
            stick &= bool(cookie) and all(get(cookie)[1] == rel for _ in range(20))
        report("sticky", stick)
        report("optin", all(get("paas_canary=always")[1] == NEW for _ in range(20)))
        render(50)
        sh("docker", "exec", "canary-e2e-edge", "caddy", "reload", "--config", "/c.json", "--address", "localhost:2019")
        time.sleep(1)
        got, bad = share(400)
        pct = 100 * got[NEW] / 400
        report("step", 40 <= pct <= 60 and bad == 0, canary_pct=pct)

        def verdict():
            time.sleep(1.5)
            store = {"m": {}}
            store["cursor"] = intel.fold_files(store, str(logdir / "access.log"), store.get("cursor"), time.time() - 600)
            rel = intel.window_signals(store, {HOST}, time.time() - 600, hist=True)
            return intel.regression_verdict(rel.get(NEW, {}), rel.get(OLD, {})), rel
        goal = {"error_rate": 0.01, "p95_ms": 1000}
        v, rel = verdict()
        report("healthy", v["verdict"] == "ok", verdict=v, requests={k[-1]: x.get("requests") for k, x in rel.items()})
        o = intel.slo_verdict(rel.get(NEW, {}), goal)
        report("objective_met", o["verdict"] == "ok", verdict=o, objective=goal)
        (tmp / "new" / "mode").write_text("fail")
        for f in logdir.iterdir():
            f.write_text("")
        share(300)
        v, rel = verdict()
        report("regress", v["verdict"] == "regression", verdict=v)
        o = intel.slo_verdict(rel.get(NEW, {}), goal)
        report("objective_broken", o["verdict"] == "regression", verdict=o, objective=goal)
    finally:
        for n in ("edge", "old", "new"):
            sh("docker", "rm", "-f", f"canary-e2e-{n}", check=False)
        sh("docker", "network", "rm", NET, check=False)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
