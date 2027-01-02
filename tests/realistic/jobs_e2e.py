#!/usr/bin/env python3
"""Scheduled jobs against a real Docker daemon: a release rendered by pctl itself (render_override: read-only root,
no capabilities, no-new-privileges, the app network, a secret on tmpfs) is started with Compose, then its jobs run
the way paas-jobs.timer runs them.

    sudo python3 tests/realistic/jobs_e2e.py [--image REF] [--keep]

What it proves, one line of JSON per check and exit 1 on any failure:
  argv       a job's arguments reach the container unchanged: shell syntax in them is text, nothing interprets it
  hardening  the job's container has the service's limits: read-only root, no capabilities, its memory limit,
             the secret file, the app network; and no health check, no restart policy, the paas.job label
  output     exit code, seconds and the end of the output are recorded; the container is removed afterwards
  failure    a non-zero exit is recorded as failed and raises job.failed
  timeout    a run longer than its timeout is stopped and recorded as timeout
  overlap    a second run while the first is going is skipped, not started
  counts     while a job runs, pctl.containers() still counts only the release's services (watchdog, drift)
  retire     tearing the release down stops a job still running on it, and the run is recorded as interrupted
             (R9-3: 0.21.0 recorded it as failed and raised job.failed)
  once       a slot that ran is not run again after 101 later runs, when the clock is put back (J-01)
  remembered a run whose pctl was killed is known for as long as its container works, 201 skipped slots later (J-02)
  unknown    Docker does not say whether the last run still works: no other starts beside it (J-03)
  goes-on    once that is known, the job runs again
  found      a run at work that no record here knows is found by asking Docker, and is waited for (0.28)
  tick       the minute tick starts a due job through the launcher and records nothing twice
  release    a release command runs once with the release's secret and read-only root, argv untouched, and a
             non-zero exit comes back as a failure with its output

Docker logs go to json-file here (the platform uses journald); everything else is the platform's own rendering.
"""
from __future__ import annotations

import argparse
import contextlib
import importlib.util
import json
import os
import re
import shutil
import signal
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
spec_.loader.exec_module(pctl)
import jobs  # noqa: E402

RESULTS: list[dict] = []


def check(name: str, ok: bool, **detail) -> None:
    RESULTS.append({"check": name, "ok": bool(ok), **detail})
    print(json.dumps(RESULTS[-1]), flush=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--image", default="mirror.gcr.io/library/busybox:1.37")
    ap.add_argument("--keep", action="store_true")
    a = ap.parse_args()
    if subprocess.run(["docker", "image", "inspect", a.image], capture_output=True).returncode:
        subprocess.run(["docker", "pull", "-q", a.image], check=True)
    names = json.loads(subprocess.run(["docker", "image", "inspect", a.image, "--format", "{{json .RepoDigests}}"],
                                      capture_output=True, text=True, check=True).stdout)
    image = next(n for n in names if n.startswith(re.split("[:@]", a.image)[0] + "@"))       # not the name that an import gave it in the server's own registry
    tmp = Path(tempfile.mkdtemp(prefix="paas-jobs-e2e-"))
    conf = tmp / "platform.toml"
    conf.write_text(f'[platform]\nstate_dir = "{tmp}/state"\nrun_dir = "{tmp}/run"\nrepo_dir = "{tmp}/repo"\n'
                    'domain = "example.test"\n[policy]\nallowed_registries = ["ghcr.io/", "mirror.gcr.io/"]\n')
    ctx = pctl.Ctx(conf)
    events: list[tuple[str, dict]] = []
    ctx.event = lambda kind, **kv: events.append((kind, kv))
    app, env = "shop", "production"
    compose = {"services": {"web": {
        "image": image, "user": "10001:10001",
        "command": ["sh", "-c", "mkdir -p /tmp/www && echo ok > /tmp/www/index.html && exec httpd -f -p 8080 -h /tmp/www"],
        "healthcheck": {"test": ["CMD", "wget", "-q", "-O-", "http://127.0.0.1:8080/"], "interval": "5s", "start_period": "30s", "start_interval": "1s", "retries": 3}}}}
    table = {
        "argv": {"schedule": "* * * * *", "command": ["sh", "-c", 'printf "%s|" "$@"', "_", "a;b", "$(id -u)", "`x`", "> /tmp/p"],
                 "timezone": "UTC", "service": "web", "timeout": 60, "catch_up": False},
        "inspect": {"schedule": "* * * * *", "command": ["sh", "-c", "cat /run/secrets/API_KEY; echo; touch /x 2>/dev/null && echo rw || echo ro;"
                                                         " grep CapEff /proc/self/status"],
                    "timezone": "UTC", "service": "web", "timeout": 60, "catch_up": False},
        "fail": {"schedule": "@daily", "command": ["sh", "-c", "echo broken >&2; exit 3"], "timezone": "UTC",
                 "service": "web", "timeout": 60, "catch_up": False},
        "slow": {"schedule": "@daily", "command": ["sleep", "30"], "timezone": "UTC", "service": "web", "timeout": 10,
                 "catch_up": False},
        "long": {"schedule": "@daily", "command": ["sleep", "20"], "timezone": "UTC", "service": "web", "timeout": 600,
                 "catch_up": False},
        "nap": {"schedule": "0 0 29 2 *", "command": ["sleep", "21600"], "timezone": "UTC", "service": "web", "timeout": 21600,
                "catch_up": False}}
    envc = {**pctl.ENV_DEFAULTS, "memory": "96m", "secrets_for": ["web"], "preview": False, "_env": env}
    meta = {"route_service": "web", "port": 8080, "health_path": "/", "backup_volumes": [], "jobs": table}
    # a real sealed secrets file: jobs decrypt it and render their files themselves, as root does since 0.20 (R7-1)
    key = tmp / "host.agekey"
    subprocess.run(["age-keygen", "-o", str(key)], check=True, capture_output=True)
    ctx.p["age_identity"] = str(key)
    recipient = subprocess.run(["age-keygen", "-y", str(key)], check=True, capture_output=True, text=True).stdout.strip()
    ct = subprocess.run(["age", "-r", recipient], input=f"PAAS_SCOPE={app}/{env}\nAPI_KEY=k-123\n".encode(),
                        check=True, capture_output=True).stdout
    # the release as build_spec makes it: its id covers the secrets file's digest (root checks both since 0.24)
    identity = {"render": pctl.RENDER_VERSION, "app": app, "env": env, "compose": compose, "env_config": envc,
                "meta": meta, "secrets_sha256": pctl.sha256_hex(ct)}
    rid = pctl.sha256_hex(pctl.canonical(identity))
    spec = {**identity, "release": rid, "project": f"{app}-{env}-{rid[:12]}"}
    rdir = ctx.release_dir(app, env, rid)
    rdir.mkdir(parents=True)
    (rdir / "secrets.env.age").write_bytes(ct)
    spec["_secrets_ct"] = ct
    render = pctl.render_override

    def json_logs(ctx_, spec_):                  # the one difference from the platform: no journald in the sandbox
        o = render(ctx_, spec_)
        for s in o["services"].values():
            s["logging"] = {"driver": "json-file"}
        return o
    pctl.render_override = json_logs
    pctl.materialize_secrets(ctx, spec)
    override = pctl.render_override(ctx, spec)
    (rdir / "compose.json").write_text(json.dumps(compose))
    (rdir / "override.json").write_text(json.dumps(override))
    (rdir / "spec.json").write_text(json.dumps({k: v for k, v in spec.items() if not k.startswith("_")}))
    net = pctl.net_name(app, env)
    subprocess.run(["docker", "network", "create", net], capture_output=True)
    try:
        # root's Compose reads only a private staged copy (R7-1, R8-1); the harness starts the release the same way
        up = subprocess.run(pctl.compose_cmd(spec["project"], pctl.stage_release(ctx, spec, override), "up", "-d",
                                             "--wait", "--wait-timeout", "60"),
                            capture_output=True, text=True)
        if up.returncode != 0:
            check("release-up", False, error=up.stderr[-500:])
            return 1
        (ctx.env_dir(app, env) / "active.json").write_text(json.dumps({"release": rid, "project": spec["project"]}))

        r = jobs.execute(pctl, ctx, app, env, "argv")
        check("argv", r["result"] == "ok" and r["output"].strip() == "a;b|$(id -u)|`x`|> /tmp/p|", output=r["output"])

        r = jobs.execute(pctl, ctx, app, env, "inspect")
        out = r["output"]
        check("secret+readonly+caps", r["result"] == "ok" and "k-123" in out and "ro" in out.split()
              and "CapEff:\t0000000000000000" in out, output=out)

        seen: dict = {}

        def snoop():
            for _ in range(60):
                ids = subprocess.run(["docker", "ps", "-q", "--filter", "label=paas.job=long"], capture_output=True,
                                     text=True).stdout.split()
                if ids:
                    seen["job"] = json.loads(subprocess.run(["docker", "inspect", ids[0]], capture_output=True,
                                                            text=True).stdout)[0]
                    seen["counted"] = len(pctl.containers([f"paas.app={app}", f"paas.env={env}", f"paas.release={rid}"]))
                    seen["all"] = len(pctl.containers([f"paas.app={app}", f"paas.env={env}", f"paas.release={rid}"], jobs=True))
                    seen["overlap"] = jobs.execute(pctl, ctx, app, env, "long")
                    return
                time.sleep(0.25)
        t = threading.Thread(target=snoop)
        t.start()
        r = jobs.execute(pctl, ctx, app, env, "long")
        t.join()
        job = seen.get("job") or {}
        hc, cfg = job.get("Config", {}).get("Healthcheck") or {}, job.get("HostConfig", {})
        check("hardening", bool(job) and hc.get("Test") == ["NONE"] and cfg.get("ReadonlyRootfs") is True
              and cfg.get("CapDrop") == ["ALL"] and "no-new-privileges:true" in (cfg.get("SecurityOpt") or [])
              and cfg.get("Memory") == 96 * 1024 * 1024 and cfg.get("RestartPolicy", {}).get("Name") in ("no", "")
              and net in (job.get("NetworkSettings", {}).get("Networks") or {})
              and job.get("Config", {}).get("Labels", {}).get("paas.job") == "long",
              healthcheck=hc, readonly=cfg.get("ReadonlyRootfs"), capdrop=cfg.get("CapDrop"), memory=cfg.get("Memory"),
              restart=cfg.get("RestartPolicy"), networks=sorted((job.get("NetworkSettings", {}).get("Networks") or {})))
        check("counts", seen.get("counted") == 1 and seen.get("all") == 2, counted=seen.get("counted"), all=seen.get("all"))
        check("overlap", (seen.get("overlap") or {}).get("result") == "skipped", got=seen.get("overlap"))
        left = subprocess.run(["docker", "ps", "-aq", "--filter", "label=paas.job"], capture_output=True, text=True).stdout.split()
        check("output", r["result"] == "ok" and r["exit"] == 0 and r["seconds"] >= 19 and not left,
              seconds=r["seconds"], leftover=left)

        r = jobs.execute(pctl, ctx, app, env, "fail")
        check("failure", r["result"] == "failed" and r["exit"] == 3 and "broken" in r["output"]
              and any(k == "job.failed" for k, _ in events), exit=r["exit"])

        t0 = time.monotonic()
        r = jobs.execute(pctl, ctx, app, env, "slow")
        left = subprocess.run(["docker", "ps", "-aq", "--filter", "label=paas.job=slow"], capture_output=True, text=True).stdout.split()
        check("timeout", r["result"] == "timeout" and time.monotonic() - t0 < 28 and not left,
              seconds=round(time.monotonic() - t0, 1), leftover=left)

        # what the platform remembers of a job's runs, with the containers Docker really started as the witness (J-01 to J-03)
        def starts(job_: str, since: float) -> int:
            r_ = subprocess.run(["docker", "events", "--since", str(int(since)), "--until", str(int(time.time()) + 1), "--filter", "event=start",
                                 "--filter", f"label=paas.job={job_}", "--format", "{{.Actor.Attributes.name}}"], capture_output=True, text=True, timeout=30)
            return len(r_.stdout.split())

        def at_work(job_: str) -> list[str]:
            return subprocess.run(["docker", "ps", "--format", "{{.Names}}", "--filter", f"label=paas.job={job_}"], capture_output=True, text=True).stdout.split()

        def left_alone(job_: str, slot: int) -> str:
            """A run whose pctl is killed while its container works: as with a unit that is killed whole."""
            pid = os.fork()
            if not pid:
                os.setsid()
                with contextlib.suppress(BaseException):
                    jobs.execute(pctl, ctx, app, env, job_, slot=slot, trigger="schedule")
                os._exit(0)
            for _ in range(120):
                if at_work(job_):
                    break
                time.sleep(0.25)
            os.killpg(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
            return (at_work(job_) or [""])[0]

        def tried(slot: int, runner=None) -> dict:
            """What the next minute does; a run that begins (it must not) sleeps for hours, so nobody waits for it."""
            got: dict = {}
            t_ = threading.Thread(target=lambda: got.update(jobs.execute(pctl, ctx, app, env, "nap", slot=slot, trigger="schedule", runner=runner)), daemon=True)
            t_.start()
            t_.join(8)
            return got or {"result": "it began"}

        def end_naps() -> None:
            for c in at_work("nap"):
                subprocess.run(["docker", "rm", "-f", c], capture_output=True)
            time.sleep(1)
            jobs.settle_runs(pctl, ctx, app, env, "nap")
        s0, t0 = int(time.time() // 60) - 1000, time.time()
        jobs.execute(pctl, ctx, app, env, "argv", slot=s0, trigger="schedule")
        for n in range(1, 102):                       # 101 later minutes, each with its two records and the output an app writes
            for result in ("started", "ok"):
                jobs._record(pctl, ctx, app, env, "argv", {"result": result, "run": f"{n:08x}", "slot": pctl.iso((s0 + n) * 60), "output": "x" * 200})
        again = jobs.execute(pctl, ctx, app, env, "argv", slot=s0, trigger="schedule")      # the clock was put back
        check("once", starts("argv", t0) == 1 and again["result"] == "skipped", started=starts("argv", t0), second=again["result"])

        t0 = time.time()
        name = left_alone("nap", s0)
        for n in range(1, 202):                       # what each minute that finds it at work writes; the last ones for real
            if n < 199:
                jobs._record(pctl, ctx, app, env, "nap", {"result": "skipped", "why": "the previous run is still going", "slot": pctl.iso((s0 + n) * 60)})
            else:
                r = tried(s0 + n)
        check("remembered", at_work("nap") == [name] and r["result"] == "skipped", got=r["result"], at_work=at_work("nap"), started=starts("nap", t0))
        end_naps()

        name = left_alone("nap", s0 + 300)
        asked = []

        def silent_once(cmd, **kw):                   # Docker does not answer the question, and is back when the run is started
            if cmd[:2] == ["docker", "inspect"] and name in cmd and len(asked) < 2:
                asked.append(1)
                return subprocess.CompletedProcess(cmd, 1, "", "Cannot connect to the Docker daemon at unix:///var/run/docker.sock")
            return pctl.run(cmd, **kw)
        r = tried(s0 + 301, silent_once)
        check("unknown", at_work("nap") == [name] and r["result"] in ("skipped", "not_started"), at_work=at_work("nap"), got=r["result"], why=r.get("why"))
        end_naps()
        r = jobs.execute(pctl, ctx, app, env, "argv", slot=s0 + 400, trigger="schedule")
        check("goes-on", r["result"] == "ok", got=r["result"])

        name = left_alone("nap", s0 + 500)
        shutil.rmtree(ctx.env_dir(app, env) / "jobs")         # every record is lost with the disk, the container works on
        r = tried(s0 + 501)
        known = [x["run"] for x in jobs.open_runs(pctl, ctx, app, env, "nap")]
        check("found", at_work("nap") == [name] and r["result"] == "skipped" and known == [name[-8:]], got=r["result"], at_work=at_work("nap"), known=known)
        end_naps()

        bg = threading.Thread(target=lambda: seen.update(retired=jobs.execute(pctl, ctx, app, env, "long")))
        bg.start()
        for _ in range(40):
            if subprocess.run(["docker", "ps", "-q", "--filter", "label=paas.job=long"], capture_output=True, text=True).stdout.strip():
                break
            time.sleep(0.25)
        t0 = time.monotonic()
        pctl.teardown(ctx, app, env, rid, spec["project"])
        bg.join(60)
        left = subprocess.run(["docker", "ps", "-aq", "--filter", f"label=paas.release={rid}"], capture_output=True, text=True).stdout.split()
        ev_long = [k for k, kw in events if kw.get("job") == "long"]
        check("retire", not left and (seen.get("retired") or {}).get("result") == "interrupted" and time.monotonic() - t0 < 25
              and "job.failed" not in ev_long and "job.interrupted" in ev_long,
              job=(seen.get("retired") or {}).get("result"), events=ev_long, leftover=left,
              seconds=round(time.monotonic() - t0, 1))

        started = []
        now_min = int(time.time() // 60)
        (ctx.state / "jobs").mkdir(parents=True, exist_ok=True)
        (ctx.state / "jobs" / "tick.json").write_text(json.dumps({"minute": now_min - 1}))
        launch = lambda p, ap_, en, jb, slot, trig, to: started.append(jb) or "unit"   # noqa: E731
        jobs.tick(pctl, ctx, now=now_min * 60 + 1, launch=launch)
        again = jobs.tick(pctl, ctx, now=now_min * 60 + 30, launch=launch)
        check("tick", sorted(started) == ["argv", "inspect"] and again.get("already") is True, started=started)

        # the release step ([release] command): the release's own rendering, secrets and limits; argv untouched
        pctl.materialize_secrets(ctx, spec)                     # "retire" tore the release down with its secrets
        rs_spec = {**spec, "meta": {**meta, "release_step": {"command": ["sh", "-c", 'cat /run/secrets/API_KEY; touch /x 2>/dev/null'
                                                                        ' && echo rw || echo ro; printf "%s|" "$@"', "_", "a;b"],
                                                            "service": "web", "timeout": 60}}}
        out = jobs.run_release_step(pctl, ctx, rs_spec, pctl.stage_release(ctx, rs_spec))
        left = subprocess.run(["docker", "ps", "-aq", "--filter", "label=paas.job=release"], capture_output=True, text=True).stdout.strip()
        check("release-step", out["ok"] and "k-123" in out["output"] and "ro" in out["output"] and "a;b|" in out["output"] and not left,
              output=out["output"][-200:], left=left)
        rs_spec["meta"]["release_step"] = {"command": ["sh", "-c", "echo migration 7 failed >&2; exit 4"], "service": "web", "timeout": 60}
        out = jobs.run_release_step(pctl, ctx, rs_spec, pctl.stage_release(ctx, rs_spec))
        check("release-step-failure", not out["ok"] and out["exit"] == 4 and "migration 7 failed" in out["output"], got=out)
    finally:
        if not a.keep:
            pctl.teardown(ctx, app, env, rid, spec["project"])
            subprocess.run(["docker", "network", "rm", net], capture_output=True)
    failed = [r["check"] for r in RESULTS if not r["ok"]]
    print(json.dumps({"summary": f"{len(RESULTS) - len(failed)}/{len(RESULTS)} passed", "failed": failed}))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
