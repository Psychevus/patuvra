#!/usr/bin/env python3
"""Can the console broker's own user read the proxy's access log? On the pinned proxy image (A-BROKER-UID step 3b).

    sudo python3 tests/realistic/edge_log_mode_probe.py [--image REF]

Bridge's traffic and release signals fold the access log the proxy writes as its own uid in /var/log/paas-edge. Up to
0.23 the broker read it as root (CAP_DAC_READ_SEARCH). Its own user reads it through the directory's ACL that
`pctl broker-access apply` sets, which only works when the file's group bits (the ACL's mask) allow it: Caddy creates
the file 0600 unless its writer says otherwise. This takes the writer from pctl's own render_caddy, runs the pinned
image as the proxy's uid (10100, remapped as dockerd remaps it) over a scratch log directory with the broker's ACL,
sends one request and reads the log as paas-broker.

  mode    the file Caddy made has mode 0640
  read    paas-broker reads it (through its ACL entry, not the mode's other bits)
  write   paas-broker cannot write it
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
IMAGE = "mirror.gcr.io/library/caddy@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0"
RESULTS: list[dict] = []


def check(name: str, ok: bool, **detail) -> None:
    RESULTS.append({"check": name, "ok": bool(ok), **detail})
    print(json.dumps(RESULTS[-1]), flush=True)


def remapped(uid: int) -> int:
    try:
        remap = json.loads(Path("/etc/docker/daemon.json").read_text()).get("userns-remap")
    except (OSError, ValueError):
        remap = None
    if not remap:
        return uid
    user = "dockremap" if remap == "default" else remap.split(":")[0]
    for line in Path("/etc/subuid").read_text().splitlines():
        name, start, _n = line.split(":")
        if name == user:
            return int(start) + uid
    return uid


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--image", default=IMAGE)
    a = ap.parse_args()
    spec = importlib.util.spec_from_file_location("pctl", ROOT / "pctl" / "pctl.py")
    pctl = importlib.util.module_from_spec(spec)
    sys.modules["pctl"] = pctl
    spec.loader.exec_module(pctl)
    import brokeraccess as ba
    import hostboot
    g = ba.gid()
    if g is None:
        print("no user paas-broker here (useradd --system paas-broker)", file=sys.stderr)
        return 2
    tmp = Path(tempfile.mkdtemp(prefix="paas-edgelog-", dir="/var/tmp"))
    os.chmod(tmp, 0o711)
    conf = tmp / "platform.toml"
    conf.write_text(f'[platform]\nstate_dir = "{tmp}/state"\nrun_dir = "{tmp}/run"\ndomain = "example.test"\n')
    os.environ.pop("PAAS_SANDBOXED", None)
    ctx = pctl.Ctx(conf)
    access = pctl.render_caddy(ctx, {})["logging"]["logs"]["access"]
    writer = access["writer"]
    logs = tmp / "logs"
    logs.mkdir()
    proxy = remapped(hostboot.CADDY_UID)
    os.chown(logs, proxy, proxy)
    os.chmod(logs, 0o750)                      # as bootstrap's tmpfiles.d and edge_up make it
    ba.EDGE_LOGS = logs
    applied = ba.apply(SimpleNamespace(state=tmp / "s", run=tmp / "r", build_root=tmp / "b", etc_dir=tmp / "e"), g)
    cfg = {"admin": {"disabled": True},
           "logging": {"logs": {"default": {"exclude": ["http.log.access"]},
                                "access": {"include": ["http.log.access"], "writer": writer,
                                           "encoder": {"format": "json"}}}},
           "apps": {"http": {"servers": {"s": {"listen": [":8080"], "logs": {},
                                              "routes": [{"handle": [{"handler": "static_response", "body": "ok"}]}]}}}}}
    (tmp / "caddy.json").write_text(json.dumps(cfg))
    os.chmod(tmp / "caddy.json", 0o644)
    name = f"paas-edgelog-probe-{os.getpid()}"
    run = subprocess.run(["docker", "run", "-d", "--name", name, "--user", f"{hostboot.CADDY_UID}:{hostboot.CADDY_UID}",
                          "-v", f"{logs}:/var/log/edge", "-v", f"{tmp / 'caddy.json'}:/etc/caddy.json:ro", a.image,
                          "caddy", "run", "--config", "/etc/caddy.json"], capture_output=True, text=True)
    try:
        if run.returncode:
            check("start", False, error=run.stderr[-300:])
            return 1
        for _ in range(40):
            r = subprocess.run(["docker", "exec", name, "wget", "-q", "-O-", "http://127.0.0.1:8080/"],
                               capture_output=True, text=True)
            if r.stdout == "ok":
                break
            time.sleep(0.25)
        f = logs / "access.log"
        for _ in range(20):
            if f.exists() and f.stat().st_size:
                break
            time.sleep(0.25)
        st = os.stat(f)
        version = subprocess.run(["docker", "exec", name, "caddy", "version"], capture_output=True, text=True).stdout
        check("mode", stat.S_IMODE(st.st_mode) == 0o640, mode=oct(stat.S_IMODE(st.st_mode)), owner=st.st_uid,
              writer=writer, caddy=version.split()[0] if version else None, applied=applied)
        as_broker = ["setpriv", "--reuid=paas-broker", "--regid=paas-broker", "--clear-groups"]
        rd = subprocess.run([*as_broker, "head", "-c", "200", str(f)], capture_output=True, text=True)
        check("read", rd.returncode == 0 and "http.log.access" in rd.stdout, acl=ba.group_perm(str(f), g),
              error=rd.stderr.strip()[:200])
        wr = subprocess.run([*as_broker, "sh", "-c", f"echo x >> '{f}'"], capture_output=True, text=True)
        check("write", wr.returncode != 0, error=wr.stderr.strip()[:200])
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)
        subprocess.run(["rm", "-rf", str(tmp)])
    failed = [r["check"] for r in RESULTS if not r["ok"]]
    print(json.dumps({"summary": f"{len(RESULTS) - len(failed)}/{len(RESULTS)} passed", "failed": failed}))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
