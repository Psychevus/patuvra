#!/usr/bin/env python3
"""A taken-over broker against root's own processes, on a real Docker daemon (Review #7, R7-1 and R7-2).

    sudo python3 tests/realistic/broker_tamper_e2e.py [--image REF] [--keep]

The broker may write the state and run trees. This plays one that did: it edits a live release's override.json to
ask for a privileged container with the host's / mounted and the host's PID namespace, removes the container, and
plants a link where root writes secret files. Then the watchdog runs as it does every 30 s (root, the real socket).

  revive     the watchdog brings the container back from files it rendered itself: not privileged, no host /,
             no host PID namespace, its own limits (0.19.0 and earlier: privileged, / mounted)
  policy     a spec.json edited to ask for privileged is not revived at all, and the watchdog says why
  link       a link planted at <run>/secrets makes root refuse to write, and nothing lands where it points

recover() and gc() are left out (they are not what is checked); container logs go to json-file (no journald here).
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
spec_ = importlib.util.spec_from_file_location("pctl", ROOT / "pctl" / "pctl.py")
pctl = importlib.util.module_from_spec(spec_)
sys.modules["pctl"] = pctl
spec_.loader.exec_module(pctl)
import canary  # noqa: E402

RESULTS: list[dict] = []


def check(name: str, ok: bool, **detail) -> None:
    RESULTS.append({"check": name, "ok": bool(ok), **detail})
    print(json.dumps(RESULTS[-1]), flush=True)


def inspect(app, env):
    ids = subprocess.run(["docker", "ps", "-aq", "--filter", f"label=paas.app={app}", "--filter", f"label=paas.env={env}"],
                         capture_output=True, text=True).stdout.split()
    return json.loads(subprocess.run(["docker", "inspect", *ids], capture_output=True, text=True).stdout) if ids else []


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
    tmp = Path(tempfile.mkdtemp(prefix="paas-tamper-e2e-"))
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
        "healthcheck": {"test": ["CMD", "wget", "-q", "-O-", "http://127.0.0.1:8080/"], "interval": "5s",
                        "start_period": "30s", "start_interval": "1s", "retries": 3}}}}
    envc = {**pctl.ENV_DEFAULTS, "memory": "96m", "secrets_for": ["web"], "preview": False, "_env": env}
    meta = {"route_service": "web", "port": 8080, "health_path": "/", "backup_volumes": []}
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
    subprocess.run(["docker", "network", "create", net], capture_output=True)
    try:
        pctl.materialize_secrets(ctx, spec)
        override = pctl.render_override(ctx, spec)
        rdir = pctl.persist_release(ctx, spec, override)
        stage = getattr(pctl, "stage_release", lambda c, sp, o: rdir)       # 0.19.0 and earlier: the release directory
        up = subprocess.run(pctl.compose_cmd(spec["project"], stage(ctx, spec, override), "up", "-d",
                                             "--wait", "--wait-timeout", "60"), capture_output=True, text=True)
        if up.returncode:
            check("release-up", False, error=up.stderr[-400:])
            return 1
        (ctx.env_dir(app, env) / "active.json").write_text(json.dumps(
            {"release": rid, "project": spec["project"], "since": pctl.iso(pctl.now() - 3600)}))
        pctl.append_jsonl(ctx.env_dir(app, env) / "history.jsonl", {"release": rid, "result": "active"})

        # --- the broker's move: an override that asks for the host, then the container removed
        evil = json.loads((rdir / "override.json").read_text())
        evil["services"]["web"].update({"privileged": True, "pid": "host", "cap_drop": [], "read_only": False,
                                        "security_opt": [], "volumes": ["/:/host"]})
        (rdir / "override.json").write_text(json.dumps(evil))
        for c in inspect(app, env):
            subprocess.run(["docker", "rm", "-f", c["Id"]], capture_output=True)
        pctl.recover = lambda ctx_: []
        pctl.gc = lambda ctx_: []
        canary.tick = lambda *_: []
        pctl.watchdog(ctx)
        cs = inspect(app, env)
        hc = (cs[0]["HostConfig"] if cs else {})
        binds = [m.get("Source") for m in (cs[0].get("Mounts") or [])] if cs else []
        check("revive", len(cs) == 1 and not hc.get("Privileged") and hc.get("PidMode") != "host" and "/" not in binds
              and hc.get("ReadonlyRootfs") is True and "ALL" in (hc.get("CapDrop") or []),
              containers=len(cs), privileged=hc.get("Privileged"), pid=hc.get("PidMode"), binds=binds,
              readonly=hc.get("ReadonlyRootfs"), capdrop=hc.get("CapDrop"))

        # --- spec.json itself edited: current policy refuses it, nothing is revived
        s = json.loads((rdir / "spec.json").read_text())
        s["compose"]["services"]["web"]["privileged"] = True
        (rdir / "spec.json").write_text(json.dumps(s))
        for c in inspect(app, env):
            subprocess.run(["docker", "rm", "-f", c["Id"]], capture_output=True)
        out = pctl.watchdog(ctx)
        check("policy", not inspect(app, env) and any("not revived" in x for x in out.get("actions", [])),
              actions=out.get("actions", [])[:3])

        # --- a link where root writes secret files
        target = tmp / "fake-etc"
        target.mkdir()
        shutil.rmtree(ctx.run / "secrets", ignore_errors=True)
        os.symlink(target, ctx.run / "secrets")
        try:
            pctl.materialize_secrets(ctx, {**spec})
            refused = False
        except pctl.PctlError as e:
            refused = "symbolic link" in str(e)
        check("link", refused and not any(target.rglob("*")), wrote=[str(x) for x in target.rglob("*")])
    finally:
        if not a.keep:
            for c in inspect(app, env):
                subprocess.run(["docker", "rm", "-f", c["Id"]], capture_output=True)
            subprocess.run(["docker", "network", "rm", net], capture_output=True)
            subprocess.run(["docker", "network", "rm", f"{spec['project']}_default"], capture_output=True)
            shutil.rmtree(tmp, ignore_errors=True)
    failed = [r["check"] for r in RESULTS if not r["ok"]]
    print(json.dumps({"summary": f"{len(RESULTS) - len(failed)}/{len(RESULTS)} passed", "failed": failed}))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
