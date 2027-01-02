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
  small     20 new browsers at 10 %, right after the proxy took its configuration: 2 of them get the canary
  held_*    a canary held because its migration changed the database, and what the platform had written down about it lost or
            damaged in six ways: its share of new browsers stays, and nobody is sent to the release that cannot read the data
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
import canary  # noqa: E402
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
        (d / "app").write_text(f"#!/bin/sh\nif [ \"$(cat /w/mode)\" = fail ] || [ \"$QUERY_STRING\" = fail ]; then printf 'Status: 500 Boom\\r\\n"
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

    def render(weight, routes=None):
        routes = routes or {"shop/prod": {"hosts": [HOST], "upstream": f"{ips['old']}:3000", "release": OLD,
                                          "canary": {"upstream": f"{ips['new']}:3000", "release": NEW, "weight": weight,
                                                     "secret": "e2e"}}}
        cfg = pctl.render_caddy(ctx, routes, live=False)
        srv = cfg["apps"]["http"]["servers"]["edge"]
        srv["listen"] = [":8080"]
        cfg["admin"] = {"listen": "localhost:2019"}
        (tmp / "caddy.json").write_text(json.dumps(cfg))
        os.chmod(tmp / "caddy.json", 0o644)

    def reload():
        sh("docker", "exec", "canary-e2e-edge", "caddy", "reload", "--config", "/c.json", "--address", "localhost:2019")
        time.sleep(1)

    render(10)
    sh("docker", "rm", "-f", "canary-e2e-edge", check=False)
    sh("docker", "run", "-d", "--name", "canary-e2e-edge", "--network", NET, "-v", f"{tmp / 'caddy.json'}:/c.json:ro",
       "-v", f"{logdir}:/var/log/edge", a.caddy, "caddy", "run", "--config", "/c.json")
    edge_ip = sh("docker", "inspect", "-f", f"{{{{(index .NetworkSettings.Networks \"{NET}\").IPAddress}}}}",
                 "canary-e2e-edge").stdout.strip()
    time.sleep(2)

    def get(cookie=None, path="/cgi-bin/app", **headers):
        c = http.client.HTTPConnection(edge_ip, 8080, timeout=10)
        c.request("GET", path, headers={"Host": HOST, **({"Cookie": cookie} if cookie else {}), **headers})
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
        reload()
        got, bad = share(400)
        pct = 100 * got[NEW] / 400
        report("step", 40 <= pct <= 60 and bad == 0, canary_pct=pct)

        render(10)
        reload()
        few, _ = share(20)
        report("small", few[NEW] == 2, counts=few)

        # a canary held because its migration changed the database, and its records damaged: who serves then (C-01 to C-04)?
        env = ctx.env_dir("shop", "prod")
        env.mkdir(parents=True)
        (env / "active.json").write_text(json.dumps({"release": OLD, "project": "shop-prod-a"}))
        base = {"shop/prod": {"hosts": [HOST], "upstream": f"{ips['old']}:3000", "release": OLD}}
        st = {"release": NEW, "project": "shop-prod-b", "upstream": f"{ips['new']}:3000", "previous": OLD, "steps": [50], "step": 0, "weight": 50,
              "step_seconds": 300, "min_requests": 50, "require_traffic": False, "slo": None, "secret": "e2e", "started": time.time(),
              "step_started": time.time(), "source": "git", "reason": "e2e", "risk": "low", "t0": time.time(), "secrets": 0, "evidence": []}
        why = {"at": pctl.iso(), "by": "watchdog", "why": "the database changed", "state": "changed", "changes": ["orders: a column is gone"]}
        mine, copy = canary.path(ctx, "shop", "prod"), canary._copy(ctx, "shop", "prod")
        before: list[str] = []

        def older():                         # the copy from before the hold, and the record itself torn
            copy.write_text(before[0])
            mine.write_text("{")
        for name, harm in (("intact", lambda: None), ("record_gone", mine.unlink), ("record_torn", lambda: mine.write_text('{"rel')),
                           ("record_incomplete", lambda: mine.write_text(json.dumps({"release": NEW}))),
                           ("both_torn", lambda: (mine.write_text("{"), copy.write_text("{"))), ("copy_older", older)):
            canary.save(pctl, ctx, "shop", "prod", dict(st))
            before[:] = [copy.read_text()]
            canary.save(pctl, ctx, "shop", "prod", {**json.loads(mine.read_text()), "held": why})
            told = canary.overlay(pctl, ctx, json.loads(json.dumps(base)))             # what routing.apply_routes writes down
            (ctx.state / "routes.json").write_text(json.dumps(told))
            harm()
            try:
                render(50, canary.overlay(pctl, ctx, json.loads(json.dumps(base))))
                reload()
                got, _ = share(60)
                now = canary.load(pctl, ctx, "shop", "prod") or {}
                report(f"held_{name}", got[NEW] >= 24 and bool(now.get("held")), counts=got, held=(now.get("held") or {}).get("why"))
            except Exception as e:  # noqa: BLE001 - every route of the server is rendered in that one call
                report(f"held_{name}", False, error=f"{type(e).__name__}: {e}", means="no route of any app can be rendered")
        render(50)
        reload()

        # a whole canary, judged by the platform's own watchdog on what this proxy wrote down: a segment first, then two shares with an objective each
        for f in (mine, copy, env / "history.jsonl"):
            f.unlink(missing_ok=True)
        for f in logdir.iterdir():
            f.write_text("")
        gone: list[str] = []

        class Host:                          # the platform; only the containers and the proxy are this test's own
            def __getattr__(self, name):
                return getattr(pctl, name)

            def apply_routes(self, _, routes):
                (ctx.state / "routes.json").write_text(json.dumps(routes))
                render(0, routes)
                reload()

            def routes_from_state(self, _):
                return canary.overlay(self, ctx, json.loads(json.dumps(base)))

            def signals_store(self, _, minutes):
                time.sleep(1.5)
                store = {"m": {}}
                store["cursor"] = intel.fold_files(store, str(logdir / "access.log"), None, time.time() - 600)
                return store

            def stored_spec(self, _, app, env, rid):          # pctl's own refuses one whose id is not made from what it holds
                return json.loads((ctx.release_dir(app, env, rid) / "spec.json").read_text())

            load_release, routes_table = stored_spec, routes_from_state
            with_addresses = staticmethod(lambda _, routes: routes)
            upstream_for = staticmethod(lambda spec: f"{ips['new']}:3000")
            release_healthy = staticmethod(lambda *a: True)
            teardown = staticmethod(lambda _, app, env, rid, project=None: gone.append(rid))
            probe_canary = staticmethod(lambda *a: get("paas_canary=always")[:2])
        host, spec = Host(), {"app": "shop", "env": "prod", "release": NEW, "project": f"shop-prod-{NEW[:12]}", "compose": {"services": {"web": {}}},
                              "meta": {"route_service": "web", "port": 3000, "health_path": "/"}, "env_config": {
                                  "strategy": "canary", "hosts": [HOST], "canary_steps": [0, 40, 60], "canary_step_seconds": 2, "canary_min_requests": 30,
                                  "canary_segment": {"header": "X-Beta", "value": "yes"}, "canary_slo_error_rate": 0.2,
                                  "canary_step_rules": [{}, {"min_requests": 40}, {"slo_error_rate": 0.01, "seconds": 60}]}}
        for rid in (OLD, NEW):
            ctx.release_dir("shop", "prod", rid).mkdir(parents=True, exist_ok=True)
            (ctx.release_dir("shop", "prod", rid) / "spec.json").write_text(json.dumps({**spec, "release": rid, "project": f"shop-prod-{rid[:12]}"}))
        canary.start(host, ctx, spec, {"release": OLD}, source="git", reason="e2e", risk="low", t0=time.time(), secrets_n=0)

        def traffic(n, bad=0, **headers):
            return [get(None, "/cgi-bin/app" + ("?fail" if i < bad else ""), **headers)[1] for i in range(n)]
        others, named = traffic(80), traffic(40, **{"X-Beta": "yes"})
        near = traffic(20, **{"X-Beta": "yes!"}) + traffic(20, **{"X-Beta": "Yes"})
        report("segment", {*others, *near} == {OLD} and {*named} == {NEW}, others=len(others), named=len(named), other_values=len(near))
        time.sleep(1)
        first = canary.tick(host, ctx)
        traffic(300, bad=9)                  # 3 % of both releases' answers: within the 20 % that this step allows
        second = canary.tick(host, ctx)
        report("step_objective_met", "now at 40%" in str(first) and "now at 60%" in str(second), said=[first, second])
        traffic(300, bad=9)                  # early and only slightly worse than allowed: 5 or so of 180 are no proof yet
        early = canary.tick(host, ctx)
        sent = traffic(400, bad=40)          # the last step allows 1 %, and the release before is exactly as bad
        third = canary.tick(host, ctx)
        rows = canary.past(host, ctx, "shop", "prod")
        steps = rows[0]["steps"] if rows else []
        report("step_objective_aborts", "retreated" in str(third or early) and "objective broken" in str(third or early) and gone == [NEW] and {*traffic(40)} == {OLD}
               and {*traffic(10, **{"X-Beta": "yes"})} == {OLD}, said=[early, third], canary_requests=sent.count(NEW))
        report("each_decision_recorded", [s["decision"] for s in steps] == ["on to 40%", "on to 60%", "taken back"] and all(
            s["test"].get("requests") and s["canary"]["requests"] and s["at"] and s["by"] == "watchdog" for s in steps)
            and steps[1]["objective"]["error_rate"] == 0.2 and steps[2]["objective"]["error_rate"] == 0.01
            and steps[2]["test"]["objective_errors"]["p"] < 0.001, why=rows and rows[0]["why"], steps=[[s["weight"], s["decision"], s["test"]] for s in steps])
        print(canary.told(rows), file=sys.stderr)
        for f in logdir.iterdir():
            f.write_text("")
        render(50)
        reload()
        share(300)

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
