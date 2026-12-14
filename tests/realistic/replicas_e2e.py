#!/usr/bin/env python3
"""Replicas on a real Docker daemon and the real edge proxy: a release rendered by pctl itself (render_override with
`replicas = 3`, started by Compose), addressed by pctl.with_addresses and routed by pctl.render_caddy through the live
route files (the pinned Caddy image from edge/compose.yaml).

    sudo python3 tests/realistic/replicas_e2e.py [--caddy REF] [--image REF] [--keep]

One line of JSON per check, exit 1 on any failure:
  scale      Compose runs exactly three copies of the routed service and one of the other service
  address    with_addresses gives three private addresses, one per copy, in order
  spread     90 requests reach all three copies (least connections), each at least 15 times
  label      every answer carries the release label
  failover   with one copy stopped, 60 requests all succeed (passive health skips it)
  readdress  the copy started again (new address) is reached again after the live files are rewritten, with no
             reload of the proxy
  memory     the release reserves memory for every copy (capacity admission)
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import pctl  # noqa: E402

HOST = "shop.example.com"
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
    ap.add_argument("--keep", action="store_true")
    a = ap.parse_args()
    image = sh("docker", "image", "inspect", a.image, "--format", "{{index .RepoDigests 0}}", check=False).stdout.strip()
    if not image:
        sh("docker", "pull", "-q", a.image)
        image = sh("docker", "image", "inspect", a.image, "--format", "{{index .RepoDigests 0}}").stdout.strip()
    tmp = Path(tempfile.mkdtemp(prefix="replicas-e2e-"))
    os.chmod(tmp, 0o755)
    conf = tmp / "platform.toml"
    conf.write_text(f'[platform]\nstate_dir = "{tmp}/state"\nrun_dir = "{tmp}/run"\ndomain = "example.com"\n')
    ctx = pctl.Ctx(conf)
    app, env = "shop", "production"
    script = "mkdir -p /tmp/w && hostname > /tmp/w/index.html && exec httpd -f -p 3000 -h /tmp/w"
    compose = {"services": {
        "web": {"image": image, "user": "10001:10001", "command": ["sh", "-c", script],
                "healthcheck": {"test": ["CMD", "wget", "-q", "-O-", "http://127.0.0.1:3000/"],
                                "interval": "5s", "start_interval": "1s", "start_period": "10s", "retries": 3}},
        "worker": {"image": image, "user": "10001:10001", "command": ["sleep", "3600"]}}}
    envc = {**pctl.ENV_DEFAULTS, "memory": "48m", "secrets_for": [], "preview": False, "_env": env, "replicas": 3,
            "hosts": [HOST]}
    meta = {"route_service": "web", "port": 3000, "health_path": "/", "backup_volumes": []}
    identity = {"render": pctl.RENDER_VERSION, "app": app, "env": env, "compose": compose, "env_config": envc,
                "meta": meta, "secrets_sha256": None}
    rid = pctl.sha256_hex(pctl.canonical(identity))
    spec = {**identity, "release": rid, "project": f"{app}-{env}-{rid[:12]}"}
    rdir = ctx.release_dir(app, env, rid)
    rdir.mkdir(parents=True)
    override = pctl.render_override(ctx, spec)
    for s in override["services"].values():
        s["logging"] = {"driver": "json-file"}
    (rdir / "compose.json").write_text(json.dumps(compose))
    (rdir / "override.json").write_text(json.dumps(override))
    net = pctl.net_name(app, env)
    sh("docker", "network", "create", net, check=False)
    live = ctx.state / "caddy" / "live"
    live.mkdir(parents=True)
    os.chmod(live, 0o755)
    try:
        up = sh("docker", *pctl.compose_cmd(spec["project"], pctl.stage_release(ctx, spec, override), "up", "-d", "--wait",
                                            "--wait-timeout", "90")[1:],
                check=False)
        names = sorted(sh("docker", "ps", "--filter", f"label=com.docker.compose.project={spec['project']}",
                          "--format", "{{.Names}}").stdout.split())
        want = sorted([f"{spec['project']}-web-{i}" for i in (1, 2, 3)] + [f"{spec['project']}-worker-1"])
        report("scale", up.returncode == 0 and names == want, names=names, error=up.stderr[-300:])
        key = f"{app}/{env}"
        routes = pctl.with_addresses(ctx, {key: {"hosts": [HOST], "upstream": pctl.upstream_for(spec), "release": rid}})
        ups = pctl.upstreams(routes[key]["upstream"])
        report("address", len(ups) == 3 and all(pctl.IPV4_DIAL_RE.match(u) for u in ups), upstreams=ups)
        pctl._write_live(ctx, routes)
        for f in live.iterdir():
            os.chmod(f, 0o644)
        cfg = pctl.render_caddy(ctx, routes, live=True)
        srv = cfg["apps"]["http"]["servers"]["edge"]
        srv["listen"] = [":8080"]
        cfg["admin"] = {"listen": "localhost:2019"}
        (tmp / "caddy.json").write_text(json.dumps(cfg))
        os.chmod(tmp / "caddy.json", 0o644)
        sh("docker", "rm", "-f", "replicas-e2e-edge", check=False)
        sh("docker", "run", "-d", "--name", "replicas-e2e-edge", "--network", net, "-v", f"{tmp / 'caddy.json'}:/c.json:ro",
           "-v", f"{live}:{pctl.LIVE_MOUNT}:ro", "--tmpfs", "/var/log/edge", a.caddy, "caddy", "run", "--config", "/c.json")
        edge_ip = sh("docker", "inspect", "-f", f"{{{{(index .NetworkSettings.Networks \"{net}\").IPAddress}}}}",
                     "replicas-e2e-edge").stdout.strip()
        time.sleep(2)

        def get():
            try:
                c = http.client.HTTPConnection(edge_ip, 8080, timeout=10)
                c.request("GET", "/", headers={"Host": HOST})
                r = c.getresponse()
                body = r.read().decode().strip()
                c.close()
                return r.status, r.getheader("X-Paas-Release"), body
            except OSError as e:
                return 0, None, str(e)

        res = [get() for _ in range(90)]
        hits = Counter(b for st, _, b in res if st == 200)
        report("spread", len(hits) == 3 and min(hits.values()) >= 15, hits=dict(hits),
               errors=[r for r in res if r[0] != 200][:3])
        report("label", all(rel == rid for _, rel, _ in res), labels=sorted({str(r[1])[:12] for r in res}))
        stopped = f"{spec['project']}-web-2"
        sh("docker", "stop", "-t", "1", stopped)
        res = [get() for _ in range(60)]
        report("failover", all(st == 200 for st, _, _ in res), statuses=dict(Counter(st for st, _, _ in res)),
               hits=dict(Counter(b for st, _, b in res if st == 200)))
        # another container takes the stopped copy's address first, so the copy comes back on a new one
        sh("docker", "run", "-d", "--name", "replicas-e2e-squatter", "--network", net, image, "sleep", "600")
        sh("docker", "start", stopped)
        for _ in range(30):
            if '"healthy"' in sh("docker", "inspect", "-f", "{{json .State.Health.Status}}", stopped).stdout:
                break
            time.sleep(1)
        before = sh("docker", "inspect", "-f", "{{.State.StartedAt}}", "replicas-e2e-edge").stdout
        routes2 = pctl.with_addresses(ctx, {key: {"hosts": [HOST], "upstream": pctl.upstream_for(spec), "release": rid}})
        pctl._write_live(ctx, routes2)
        time.sleep(11)                       # past the passive-health window of the old address
        res = [get() for _ in range(90)]
        hits = Counter(b for st, _, b in res if st == 200)
        after = sh("docker", "inspect", "-f", "{{.State.StartedAt}}", "replicas-e2e-edge").stdout
        report("readdress", len(hits) == 3 and all(st == 200 for st, _, _ in res) and before == after,
               moved=pctl.upstreams(routes[key]["upstream"]) != pctl.upstreams(routes2[key]["upstream"]),
               hits=dict(hits), upstreams=pctl.upstreams(routes2[key]["upstream"]))
        one = pctl.parse_size("48m")
        report("memory", pctl.services_memory(compose, envc) == one * 4, reserved=pctl.services_memory(compose, envc))
    finally:
        if not a.keep:
            sh("docker", "rm", "-f", "replicas-e2e-edge", "replicas-e2e-squatter", check=False)
            pctl.teardown(ctx, app, env, spec["release"], spec["project"])
            sh("docker", "network", "rm", net, check=False)
    print(json.dumps({"summary": "ok" if not failed else f"{failed} failed"}))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
