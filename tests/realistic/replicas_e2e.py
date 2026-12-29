#!/usr/bin/env python3
"""Replicas on a real Docker daemon and the real edge proxy: a release rendered by pctl itself (render_override with
`replicas = 3`, started by Compose), addressed by pctl.with_addresses and routed by pctl.render_caddy through the live
route files (the pinned Caddy image from edge/compose.yaml).

    sudo python3 tests/realistic/replicas_e2e.py [--caddy REF] [--image REF] [--keep]

One line of JSON per check, exit 1 on any failure:
  scale      Compose runs exactly three copies of the routed service and one of the other service
  ends       a part whose end the web waits for ran first, was not started again, and is not counted among what goes on
  address    with_addresses gives three private addresses, one per copy, in order
  spread     90 requests reach all three copies (least connections), each at least 15 times
  label      every answer carries the release label
  failover   with one copy stopped, 60 requests all succeed (passive health skips it)
  stand-in   the addresses taken anew give the share of the stopped copy to another one, and that of a copy that hangs
  readdress  the copy started again (new address) is reached again after the live files are rewritten, with no
             reload of the proxy
  lost       each copy was removed once, and Compose made up for it under another number (-4, -5, -6): all three are reached
  alone      while both copies of another app are down and asked, nobody waits for this one
  once       a request that its app leaves without an answer is not sent again, and the next ones are answered
  often      one address of the app does so ten times a second: nobody who asks for another one waits or gets an error
  waits      a POST for an app that is not there yet is delivered whole when it is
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
import threading
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import pctl  # noqa: E402
import routing  # noqa: E402

HOST = "shop.example.com"
# An app with two copies (two ports): /boom gets no answer, the connection is closed. Each request leaves a line; the answer is the length of
# its body
ODD = r"""printf '%s\n' '#!/bin/sh' 'read m p v; n=0; while read h && [ ${#h} -gt 1 ]; do case $h in [Cc]ontent-[Ll]ength:*) n=${h#*: }; n=${n%?};; esac; done' \
 'echo $p >> /tmp/n; [ $p = /boom ] && exit; b=$(head -c $n | wc -c)' \
 'printf "HTTP/1.1 200 OK\r\nContent-Length: ${#b}\r\nConnection: close\r\n\r\n$b"' > /tmp/odd; chmod +x /tmp/odd
busybox nc -ll -p 3001 -e /tmp/odd & exec busybox nc -ll -p 3002 -e /tmp/odd"""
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
    if sh("docker", "image", "inspect", a.image, check=False).returncode:
        sh("docker", "pull", "-q", a.image)
    names = json.loads(sh("docker", "image", "inspect", a.image, "--format", "{{json .RepoDigests}}").stdout)
    image = next(n for n in names if n.startswith(re.split("[:@]", a.image)[0] + "@"))       # not the name that an import gave it in the server's own registry
    tmp = Path(tempfile.mkdtemp(prefix="replicas-e2e-"))
    os.chmod(tmp, 0o755)
    conf = tmp / "platform.toml"
    conf.write_text(f'[platform]\nstate_dir = "{tmp}/state"\nrun_dir = "{tmp}/run"\ndomain = "example.com"\n')
    ctx = pctl.Ctx(conf)
    app, env = "shop", "production"
    script = "mkdir -p /tmp/w && hostname > /tmp/w/index.html && exec httpd -f -p 3000 -h /tmp/w"
    compose = {"services": {
        "seed": {"image": image, "user": "10001:10001", "command": ["sh", "-c", "sleep 1; echo seeded"]},
        "web": {"image": image, "user": "10001:10001", "command": ["sh", "-c", script],
                "depends_on": {"seed": {"condition": "service_completed_successfully", "required": True}},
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
        start = pctl.compose_cmd(spec["project"], pctl.stage_release(ctx, spec, override), "up", "-d", "--wait", "--wait-timeout", "90")[1:]
        up = sh("docker", *start, check=False)
        names = sorted(sh("docker", "ps", "--filter", f"label=com.docker.compose.project={spec['project']}",
                          "--format", "{{.Names}}").stdout.split())
        want = sorted([f"{spec['project']}-web-{i}" for i in (1, 2, 3)] + [f"{spec['project']}-worker-1"])
        report("scale", up.returncode == 0 and names == want, names=names, error=up.stderr[-300:])
        mine = [f"paas.app={app}", f"paas.env={env}", f"paas.release={rid}"]
        counted = [c for c in pctl.containers(mine) if c["Name"].lstrip("/").startswith(spec["project"])]
        parts = {c["Name"].rsplit("-", 2)[1]: c for c in pctl.containers(mine, jobs=True) if c["Name"].lstrip("/").startswith(spec["project"])}
        seed, web = parts.get("seed", {}).get("State") or {}, (parts.get("web") or {}).get("State") or {}
        report("ends", seed.get("Status") == "exited" and seed.get("ExitCode") == 0 and str(seed.get("FinishedAt")) < str(web.get("StartedAt"))
               and len(counted) == pctl.expected_containers(spec) == 4, seed=seed.get("Status"), counted=len(counted), expected=pctl.expected_containers(spec))
        key = f"{app}/{env}"
        routes = pctl.with_addresses(ctx, {key: {"hosts": [HOST], "upstream": pctl.upstream_for(spec), "release": rid}})
        ups = pctl.upstreams(routes[key]["upstream"])
        report("address", len(ups) == 3 and all(pctl.IPV4_DIAL_RE.match(u) for u in ups), upstreams=ups)
        sh("docker", "rm", "-f", "replicas-e2e-odd", check=False)
        sh("docker", "run", "-d", "--name", "replicas-e2e-odd", "--network", net, image, "sh", "-c", ODD)
        odd = sh("docker", "inspect", "-f", f"{{{{(index .NetworkSettings.Networks \"{net}\").IPAddress}}}}", "replicas-e2e-odd").stdout.strip()
        routes["odd/production"] = {"hosts": ["odd.example.com"], "upstream": f"{odd}:3001,{odd}:3002", "release": "d" * 64}
        routes["late/production"] = {"hosts": ["late.example.com"], "upstream": f"{odd}:3003", "release": "f" * 64}
        routes["down/production"] = {"hosts": ["down.example.com"], "upstream": f"{odd}:1,{odd}:2,{odd}:3", "release": "e" * 64}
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
           "-v", f"{live}:{routing.LIVE_MOUNT}:ro", "--tmpfs", "/var/log/edge", a.caddy, "caddy", "run", "--config", "/c.json")
        edge_ip = sh("docker", "inspect", "-f", f"{{{{(index .NetworkSettings.Networks \"{net}\").IPAddress}}}}",
                     "replicas-e2e-edge").stdout.strip()
        time.sleep(2)

        def get(host=HOST, path="/", body=None):
            try:
                c = http.client.HTTPConnection(edge_ip, 8080, timeout=10)
                c.request("POST" if body else "GET", path, body, headers={"Host": host})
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
        route = {key: {"hosts": [HOST], "upstream": pctl.upstream_for(spec), "release": rid}}
        gone = pctl.upstreams(pctl.with_addresses(ctx, route)[key]["upstream"])
        hangs = f"{spec['project']}-web-3"
        sh("docker", "pause", hangs)
        hung = pctl.upstreams(pctl.with_addresses(ctx, route)[key]["upstream"])
        sh("docker", "unpause", hangs)
        report("stand-in", len(gone) == len(hung) == 3 and set(gone) == {ups[0], ups[2]} and set(hung) == {ups[0]}, stopped=gone, hangs=hung)
        # another container takes the stopped copy's address first, so the copy comes back on a new one
        sh("docker", "run", "-d", "--name", "replicas-e2e-squatter", "--network", net, image, "sleep", "600")
        sh("docker", "start", stopped)
        copies = [f"{spec['project']}-web-{i}" for i in (1, 2, 3)]
        for _ in range(40):                  # the one that was paused has missed a check too
            if sh("docker", "inspect", "-f", "{{.State.Health.Status}}", *copies).stdout.split() == ["healthy"] * 3:
                break
            time.sleep(1)
        before = sh("docker", "inspect", "-f", "{{.State.StartedAt}}", "replicas-e2e-edge").stdout
        routes2 = pctl.with_addresses(ctx, {key: {"hosts": [HOST], "upstream": pctl.upstream_for(spec), "release": rid}})
        pctl._write_live(ctx, routes2)
        time.sleep(1)                        # past the time for which the old address is left out
        res = [get() for _ in range(90)]
        hits = Counter(b for st, _, b in res if st == 200)
        after = sh("docker", "inspect", "-f", "{{.State.StartedAt}}", "replicas-e2e-edge").stdout
        report("readdress", len(hits) == 3 and all(st == 200 for st, _, _ in res) and before == after,
               moved=pctl.upstreams(routes[key]["upstream"]) != pctl.upstreams(routes2[key]["upstream"]),
               hits=dict(hits), upstreams=pctl.upstreams(routes2[key]["upstream"]))
        for name in copies:                  # one after another, as they are lost in life; the watchdog starts the release with the same command
            sh("docker", "rm", "-f", name)
            again = sh("docker", *start, check=False)
        routes3 = pctl.with_addresses(ctx, route)
        pctl._write_live(ctx, routes3)
        time.sleep(1)
        res = [get() for _ in range(90)]
        hits = Counter(b for st, _, b in res if st == 200)
        names = sorted(sh("docker", "ps", "--filter", f"label=com.docker.compose.project={spec['project']}", "--filter", "name=-web-", "--format", "{{.Names}}").stdout.split())
        report("lost", len(hits) == 3 and all(st == 200 for st, _, _ in res) and not set(names) & set(copies), names=names, hits=dict(hits),
               upstreams=pctl.upstreams(routes3[key]["upstream"]), error=again.stderr[-300:] if again.returncode else "")
        asked: list = []
        crowd = [threading.Thread(target=lambda: asked.append(get("down.example.com"))) for _ in range(6)]
        for t in crowd:
            t.start()
        t0, took, res = time.time(), [], []
        while time.time() - t0 < 4:
            t1 = time.time()
            res.append(get())
            took.append(round(time.time() - t1, 2))
        for t in crowd:
            t.join()
        report("alone", {st for st, _, _ in res} == {200} and max(took) < 1 and {st for st, _, _ in asked} <= {502, 503}, requests=len(res),
               statuses=dict(Counter(st for st, _, _ in res)), slowest=max(took), down=dict(Counter(st for st, _, _ in asked)))
        t0 = time.time()
        boom, secs = get("odd.example.com", "/boom"), round(time.time() - t0, 2)
        after = [get("odd.example.com") for _ in range(20)]
        lines = sh("docker", "exec", "replicas-e2e-odd", "cat", "/tmp/n").stdout.split()
        report("once", boom[0] == 502 and secs < 2 and lines.count("/boom") == 1 and all(r[0] == 200 and r[2] == "0" for r in after),
               status=boom[0], seconds=secs, sent=lines.count("/boom"), after=dict(Counter(r[0] for r in after)))
        end, bad, res = time.time() + 5, [], []

        def keeps_asking(path: str, into: list, pause: float) -> None:
            while time.time() < end:
                t1 = time.time()
                into.append((get("odd.example.com", path)[0], round(time.time() - t1, 2)))
                time.sleep(pause)
        crowd = [threading.Thread(target=keeps_asking, args=x) for x in [("/boom", bad, 0.1), *[("/", res, 0.05)] * 4]]
        for t in crowd:
            t.start()
        for t in crowd:
            t.join()
        took = sorted(s for _, s in res)     # the last ones may have waited for a second: this app's queue holds one connection
        report("often", {st for st, _ in bad} == {502} and len(bad) > 20 and {st for st, _ in res} == {200} and took[len(took) * 95 // 100] < 0.5,
               closed=len(bad), others=dict(Counter(st for st, _ in res)), most=took[len(took) * 95 // 100], slowest=took[-1])
        t0, late = time.time(), []
        t = threading.Thread(target=lambda: late.append(get("late.example.com", "/", b"x" * 50000)))
        t.start()
        time.sleep(1.5)
        sh("docker", "exec", "-d", "replicas-e2e-odd", "nc", "-ll", "-p", "3003", "-e", "/tmp/odd")
        t.join()
        report("waits", late[0] == (200, "f" * 64, "50000") and time.time() - t0 < 5, answer=late[0], seconds=round(time.time() - t0, 2))
        one = pctl.parse_size("48m")
        report("memory", pctl.services_memory(compose, envc) == one * 4, reserved=pctl.services_memory(compose, envc))
    finally:
        if not a.keep:
            sh("docker", "rm", "-f", "replicas-e2e-edge", "replicas-e2e-squatter", "replicas-e2e-odd", check=False)
            pctl.teardown(ctx, app, env, spec["release"], spec["project"])
            sh("docker", "network", "rm", net, check=False)
    print(json.dumps({"summary": "ok" if not failed else f"{failed} failed"}))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
