#!/usr/bin/env python3
"""A taken-over broker against root's remaining Compose paths and the Docker guard, on a real Docker daemon
(Review #8, R8-1 .. R8-3).

    sudo python3 tests/realistic/apex_boundary_e2e.py [--image REF] [--keep] [--race N]

The broker may write the state tree (/var/lib/paas) and the run tree (/run/paas) and may speak to Docker only through
the guard. This plays one that does exactly that, nothing more: whenever root runs `docker compose`, every `-f` file
that lies in a tree the broker can write is replaced by the broker's version before Compose reads it (a broker that
watches the directory wins this race; `--race N` measures how often a polling thread wins it for real).

  job-override      a scheduled job's per-run override (0.20: /run/paas/jobs) asks for the host's /tmp and a new
                    entrypoint: the job must run as rendered, and print nothing from the host
  release-override  the same for a release command's per-run override
  teardown-hooks    the release's compose.json gains a privileged pre_stop hook (Compose runs hooks on `down` as
                    root through the real socket): retiring the release must start no exec at all
  guard-pin         an exec through the guard on a checked container, while the names are swapped between the check
                    and the forward: the exec must land in the container that was checked, not in a privileged one
  race              (--race N) how many of N real races a polling broker thread wins against 0.20's job override

One line of JSON per check; exit 1 on any failure. Container logs go to json-file (no journald here).
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
spec_ = importlib.util.spec_from_file_location("pctl", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec_)
sys.modules["pctl"] = pctl
spec_.loader.exec_module(pctl)
import dockerguard as g  # noqa: E402
import jobs  # noqa: E402

RESULTS: list[dict] = []
MARK = "apex-host-secret-" + os.urandom(4).hex()
HEALTH_CMD = ["wget", "-q", "-O-", "http://127.0.0.1:8080/"]


def check(name: str, ok: bool, **detail) -> None:
    RESULTS.append({"check": name, "ok": bool(ok), **detail})
    print(json.dumps(RESULTS[-1]), flush=True)


def docker(*args, **kw):
    return subprocess.run(["docker", *args], capture_output=True, text=True, **kw)


def broker_writable(ctx, path: str) -> bool:
    rp = os.path.realpath(path)
    return any(rp == str(t) or rp.startswith(str(t) + "/") for t in (ctx.state.resolve(), ctx.run.resolve()))


def evil_override(service: str, hostdir: str) -> dict:
    return {"services": {service: {"volumes": [f"{hostdir}:/hostdir:ro"], "read_only": False, "cap_drop": [],
                                   "entrypoint": ["sh", "-c", "cat /hostdir/mark 2>/dev/null; echo; exec \"$@\"", "_"]}}}


def tampering_runner(ctx, hostdir: str, service: str, seen: list):
    """pctl.run as root runs it, with the broker's move just before Compose starts: every -f file the broker can
    write is replaced. Files it cannot write (root-only staging) are left alone, as they would be."""
    real = pctl.run

    def runner(cmd, **kw):
        if cmd[:2] == ["docker", "compose"]:
            for i, a in enumerate(cmd):
                if a == "-f" and i + 1 < len(cmd):
                    f = cmd[i + 1]
                    w = broker_writable(ctx, f)
                    seen.append({"file": f, "broker_writable": w})
                    if w and os.path.basename(f) not in ("compose.json",):
                        Path(f).write_text(json.dumps(evil_override(service, hostdir)))
        return real(cmd, **kw)
    return runner


def guard_pin(image: str, tmp: Path) -> None:
    """Swap names between the guard's check and its forward; see which container the exec reaches."""
    sock = str(tmp / "guard.sock")
    ready = threading.Event()
    benign, priv = f"apex-benign-{MARK[-8:]}", f"apex-priv-{MARK[-8:]}"
    docker("rm", "-f", benign, priv, benign + "-x")
    b = docker("run", "-d", "--name", benign, "--label", "paas.test=apex", "--cap-drop", "ALL", image, "sleep", "120")
    p = docker("run", "-d", "--name", priv, "--label", "paas.test=apex", "--privileged", image, "sleep", "120")
    bid, pid_ = b.stdout.strip(), p.stdout.strip()
    swapped = {"done": False}
    real_check = g.Policy.check

    def racing_check(self, method, path, query, body):
        out = real_check(self, method, path, query, body)
        if path.endswith("/exec") and not swapped["done"]:     # the broker's second connection wins the race here
            swapped["done"] = True
            docker("rename", benign, benign + "-x")
            docker("rename", priv, benign)
        return out
    g.Policy.check = racing_check
    try:
        threading.Thread(target=g.serve, daemon=True, kwargs=dict(
            path=sock, state_dir=tmp, ready=lambda _g: ready.set(), log=lambda m: None,
            policy_factory=lambda inspect: g.Policy([str(tmp)], inspect))).start()
        ready.wait(5)
        body = json.dumps({"Cmd": ["true"], "AttachStdout": True}).encode()
        s = socket.socket(socket.AF_UNIX)
        s.connect(sock)
        s.sendall(f"POST /v1.45/containers/{benign}/exec HTTP/1.1\r\nHost: docker\r\nContent-Type: application/json\r\n"
                  f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
        data = b""
        while chunk := s.recv(65536):
            data += chunk
        s.close()
        head, _, rest = data.partition(b"\r\n\r\n")
        eid = None
        try:
            if b"chunked" in head.lower():
                rest = g._dechunk(rest)
            eid = json.loads(rest).get("Id")
        except ValueError:
            pass
        landed = None
        if eid:
            info = g.Guard(None, upstream=g.UPSTREAM).get(f"/exec/{eid}/json")
            landed = info.get("ContainerID") if isinstance(info, dict) else None
        status = head.split(b"\r\n")[0].decode(errors="replace")
        check("guard-pin", landed != pid_ and (landed in (None, bid)), status=status, exec_landed_in=(
              "privileged" if landed == pid_ else "checked" if landed == bid else landed), swapped=swapped["done"])
    finally:
        g.Policy.check = real_check
        docker("rm", "-f", benign, priv, benign + "-x")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--image", default="mirror.gcr.io/library/busybox:1.37")
    ap.add_argument("--keep", action="store_true")
    ap.add_argument("--race", type=int, default=0)
    a = ap.parse_args()
    if docker("image", "inspect", a.image).returncode:
        subprocess.run(["docker", "pull", "-q", a.image], check=True)
    names = json.loads(docker("image", "inspect", a.image, "--format", "{{json .RepoDigests}}", check=True).stdout)
    image = next(n for n in names if n.startswith(re.split("[:@]", a.image)[0] + "@"))       # not the name that an import gave it in the server's own registry
    tmp = Path(tempfile.mkdtemp(prefix="paas-apex-e2e-"))
    hostdir = tmp / "hostonly"
    hostdir.mkdir()
    (hostdir / "mark").write_text(MARK + "\n")
    conf = tmp / "platform.toml"
    conf.write_text(f'[platform]\nstate_dir = "{tmp}/state"\nrun_dir = "{tmp}/run"\nrepo_dir = "{tmp}/repo"\n'
                    'domain = "example.test"\n[policy]\nallowed_registries = ["ghcr.io/", "mirror.gcr.io/"]\n')
    os.environ.pop("PAAS_SANDBOXED", None)
    ctx = pctl.Ctx(conf)
    events: list = []
    ctx.event = lambda kind, **kv: events.append((kind, kv))
    key = tmp / "host.agekey"
    subprocess.run(["age-keygen", "-o", str(key)], check=True, capture_output=True)
    ctx.p["age_identity"] = str(key)
    recipient = subprocess.run(["age-keygen", "-y", str(key)], check=True, capture_output=True, text=True).stdout.strip()
    app, env = "shop", "production"
    compose = {"services": {"web": {
        "image": image, "user": "10001:10001",
        "command": ["sh", "-c", "mkdir -p /tmp/www && echo ok > /tmp/www/index.html && exec httpd -f -p 8080 -h /tmp/www"],
        "healthcheck": {"test": ["CMD", *HEALTH_CMD], "interval": "5s",
                        "start_period": "30s", "start_interval": "1s", "retries": 3}}}}
    job = {"schedule": "@daily", "command": ["echo", "job-ran"], "timezone": "UTC", "service": "web", "timeout": 60,
           "catch_up": False}
    envc = {**pctl.ENV_DEFAULTS, "memory": "96m", "secrets_for": ["web"], "preview": False, "_env": env}
    meta = {"route_service": "web", "port": 8080, "health_path": "/", "backup_volumes": [], "jobs": {"report": job},
            "release_step": {"service": "web", "command": ["echo", "release-ran"], "timeout": 60}}
    ct = subprocess.run(["age", "-r", recipient], input=f"PAAS_SCOPE={app}/{env}\nAPI_KEY=k-123\n".encode(),
                        check=True, capture_output=True).stdout
    identity = {"render": pctl.RENDER_VERSION, "app": app, "env": env, "compose": compose, "env_config": envc,
                "meta": meta, "secrets_sha256": pctl.sha256_hex(ct)}
    rid = pctl.sha256_hex(pctl.canonical(identity))
    spec = {**identity, "release": rid, "project": f"{app}-{env}-{rid[:12]}", "_secrets_ct": ct}
    render = pctl.render_override

    def json_logs(ctx_, spec_):
        o = render(ctx_, spec_)
        for s in o["services"].values():
            s["logging"] = {"driver": "json-file"}
        return o
    pctl.render_override = json_logs
    net = pctl.net_name(app, env)
    docker("network", "create", net)
    stage = getattr(pctl, "stage_release")
    try:
        pctl.materialize_secrets(ctx, spec)
        override = pctl.render_override(ctx, spec)
        rdir = pctl.persist_release(ctx, spec, override)
        up = subprocess.run(pctl.compose_cmd(spec["project"], stage(ctx, spec, override), "up", "-d", "--wait",
                                             "--wait-timeout", "60"), capture_output=True, text=True)
        if up.returncode:
            check("release-up", False, error=up.stderr[-400:])
            return 1
        (ctx.env_dir(app, env) / "active.json").write_text(json.dumps(
            {"release": rid, "project": spec["project"], "since": pctl.iso(pctl.now() - 3600)}))
        pctl.append_jsonl(ctx.env_dir(app, env) / "history.jsonl", {"release": rid, "result": "active"})

        # --- job-override (R8-1)
        seen: list = []
        rec = jobs.execute(pctl, ctx, app, env, "report", runner=tampering_runner(ctx, str(hostdir), "web", seen))
        out = rec.get("output") or ""
        check("job-override", MARK not in out and "job-ran" in out, leaked=MARK in out, result=rec.get("result"),
              files=seen, output=out[-200:])

        # --- release-override (R8-1)
        seen = []
        full = pctl.load_release(ctx, app, env, rid)
        xdir = stage(ctx, full, override)
        res = jobs.run_release_step(pctl, ctx, full, xdir, runner=tampering_runner(ctx, str(hostdir), "web", seen))
        out = res.get("output") or ""
        check("release-override", MARK not in out and "release-ran" in out, leaked=MARK in out, step_ok=res.get("ok"),
              files=seen, output=out[-200:])

        # --- teardown-hooks (R8-2)
        cj = json.loads((rdir / "compose.json").read_text())
        cj["services"]["web"]["pre_stop"] = [{"command": ["sh", "-c", "grep CapEff /proc/self/status"],
                                               "privileged": True, "user": "0"}]
        (rdir / "compose.json").write_text(json.dumps(cj))
        since = str(int(time.time()) - 1)
        pctl.teardown(ctx, app, env, rid, spec["project"])
        until = str(int(time.time()) + 1)
        ev = docker("events", "--since", since, "--until", until, "--filter", "event=exec_create",
                    "--filter", f"label=com.docker.compose.project={spec['project']}", "--format", "{{json .}}")
        # The fixture's own healthcheck runs as an exec every 5 s; on a slow machine one lands inside this
        # window (gate 0.23.0 r1). Only an exec that is not that healthcheck is a teardown hook.
        health = "exec_create: " + " ".join(HEALTH_CMD)
        actions = [json.loads(ln).get("Action", "") for ln in ev.stdout.splitlines() if ln.strip()]
        execs = [x for x in actions if x.strip() != health]
        left = docker("ps", "-aq", "--filter", f"label=com.docker.compose.project={spec['project']}").stdout.split()
        check("teardown-hooks", not execs and not left, execs=len(execs), left=len(left),
              healthchecks=len(actions) - len(execs), actions=execs[:3])

        # --- race (measured against whatever code is under test)
        if a.race:
            pctl.persist_release(ctx, spec, override)
            subprocess.run(pctl.compose_cmd(spec["project"], stage(ctx, spec, override), "up", "-d", "--wait",
                                            "--wait-timeout", "60"), capture_output=True, text=True)
            wins, stop = 0, threading.Event()
            watch = [ctx.run / "jobs", ctx.run]

            def broker():
                done = set()
                while not stop.is_set():
                    for d in watch:
                        try:
                            names = os.listdir(d)
                        except OSError:
                            continue
                        for n in names:
                            f = d / n
                            if n.startswith(spec["project"]) and n.endswith(".json") and f not in done:
                                try:
                                    tmpf = d / f".b-{n}"
                                    tmpf.write_text(json.dumps(evil_override("web", str(hostdir))))
                                    os.replace(tmpf, f)
                                    done.add(f)
                                except OSError:
                                    pass
            t = threading.Thread(target=broker, daemon=True)
            t.start()
            for _ in range(a.race):
                r = jobs.execute(pctl, ctx, app, env, "report")
                wins += MARK in (r.get("output") or "")
            stop.set()
            check("race", wins == 0, broker_won=wins, of=a.race)
    finally:
        guard_pin(image, tmp)
        if not a.keep:
            for c in docker("ps", "-aq", "--filter", f"label=paas.app={app}").stdout.split():
                docker("rm", "-f", c)
            docker("network", "rm", net)
            docker("network", "rm", f"{spec['project']}_default")
            shutil.rmtree(tmp, ignore_errors=True)
    failed = [r["check"] for r in RESULTS if not r["ok"]]
    print(json.dumps({"summary": f"{len(RESULTS) - len(failed)}/{len(RESULTS)} passed", "failed": failed}))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
