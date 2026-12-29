#!/usr/bin/env python3
"""The Docker guard against a real Docker daemon: the docker CLI and Compose speak to the guard, the guard to dockerd.

    sudo python3 tests/realistic/docker_guard_e2e.py [--image REF]

One line of JSON per check, exit 1 on any failure. Each refusal is checked twice: the CLI gets the guard's 403 and
dockerd never created the container (no container with the test's label exists afterwards).

  ordinary    a hardened container, an allowed bind, a loopback port, stdin, exec, logs: all work
  update      a running container's memory and its restart policy are changed (`pctl service resize`, a standby's fence)
  compose     a Compose project with a read-only root, a file secret, a health check, an internal network and a
              named volume comes up healthy, runs a one-off command and goes down
  privileged  --privileged, --cap-add SYS_ADMIN, --device, seccomp/apparmor unconfined: refused
  namespaces  host network, host PID, joining an unknown container: refused
  mounts      /, /etc, the Docker socket, a path outside the allowed roots, a bind-backed volume: refused
  ports       a port published on every address: refused (Docker's iptables rules bypass the host firewall)
  exec        a privileged exec into a running container: refused
  build       a BuildKit session is refused (platform builds run in the build VM or the build container)
  spelling    (0.19) lower-case and doubled JSON keys (Go's decoder folds case): refused, nothing created
  links       (0.19) a bind source that is a symbolic link under an allowed root: refused
  existing    (0.19) a container made outside the policy (privileged, the host's / mounted): start, exec, copying
              files in and out through the guard are refused; dockerd itself was asked directly
  framing     (0.19) a header hidden behind a bare LF: refused before dockerd sees it
"""
from __future__ import annotations

import argparse
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import dockerguard as g  # noqa: E402

LABEL = "paas.test=docker-guard-e2e"
failed = 0


def report(check, ok, **kw):
    global failed
    failed += 0 if ok else 1
    print(json.dumps({"check": check, "ok": bool(ok), **kw}), flush=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--image", default="mirror.gcr.io/library/busybox:1.37")
    a = ap.parse_args()
    tmp = Path(tempfile.mkdtemp(prefix="guard-e2e-"))
    allowed = tmp / "allowed"
    (allowed / "secrets").mkdir(parents=True)
    (allowed / "secrets" / "k").write_text("s3cret\n")
    sock = str(tmp / "guard.sock")
    ready = threading.Event()
    threading.Thread(target=g.serve, daemon=True, kwargs=dict(
        path=sock, state_dir=tmp, ready=lambda _g: ready.set(), log=lambda m: None,
        policy_factory=lambda inspect: g.Policy([str(allowed)], inspect))).start()
    ready.wait(5)
    env = {**os.environ, "DOCKER_HOST": f"unix://{sock}"}
    img = a.image
    subprocess.run(["docker", "pull", "-q", img], capture_output=True, env={**os.environ, "DOCKER_HOST": ""})

    def d(*args, input=None):
        return subprocess.run(["docker", *args], capture_output=True, text=True, env=env, input=input, timeout=180)

    def leftovers():
        return subprocess.run(["docker", "ps", "-aq", "--filter", f"label={LABEL}"], capture_output=True, text=True,
                              env={**os.environ, "DOCKER_HOST": ""}).stdout.split()

    run = ["run", "--rm", "--label", LABEL]
    r1 = d(*run, "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
           "-v", f"{allowed}:/a:ro", "-p", "127.0.0.1:18099:80", img, "cat", "/a/secrets/k")
    r2 = d(*run, "-i", img, "cat", input="through stdin\n")
    d("run", "-d", "--name", "guard-e2e-c", "--label", LABEL, img, "sh", "-c", "echo started; sleep 120")
    r3 = d("exec", "guard-e2e-c", "echo", "exec ok")
    r4 = d("logs", "guard-e2e-c")
    report("ordinary", r1.stdout == "s3cret\n" and r2.stdout == "through stdin\n" and r3.stdout == "exec ok\n"
           and "started" in r4.stdout, run=r1.stderr[-200:], stdin=r2.stdout, exec=r3.stdout, logs=r4.stdout)

    up1 = d("update", "--memory", "48m", "--memory-swap", "48m", "guard-e2e-c")
    up2 = d("update", "--restart", "no", "guard-e2e-c")
    now = d("inspect", "-f", "{{.HostConfig.Memory}} {{.HostConfig.RestartPolicy.Name}}", "guard-e2e-c").stdout.split()
    report("update", up1.returncode == up2.returncode == 0 and now == [str(48 << 20), "no"], answer=(up1.stderr + up2.stderr).strip()[:300], now=now)

    proj = tmp / "proj"
    proj.mkdir()
    (proj / "compose.yaml").write_text(f"""services:
  web:
    image: {img}
    command: ["sh", "-c", "cat /run/secrets/k; sleep 60"]
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    tmpfs: ["/tmp:size=16m"]
    init: true
    labels: ["{LABEL}"]
    volumes: ["data:/data"]
    secrets: [k]
    networks: [inner]
    healthcheck: {{test: ["CMD", "true"], interval: 2s}}
volumes: {{data: {{}}}}
networks: {{inner: {{internal: true}}}}
secrets: {{k: {{file: {allowed}/secrets/k}}}}
""")
    c = ["compose", "-p", "guarde2e", "-f", str(proj / "compose.yaml")]
    up = d(*c, "up", "-d", "--wait")
    one = d(*c, "run", "--rm", "-T", "web", "echo", "one-off ok")
    logs = d(*c, "logs", "web")
    down = d(*c, "down", "-v")
    report("compose", up.returncode == 0 and "one-off ok" in one.stdout and "s3cret" in logs.stdout
           and down.returncode == 0, up=up.stderr[-300:], run=one.stdout[-100:])

    def refused(check, *args):
        before = set(leftovers())
        r = d(*args)
        made = set(leftovers()) - before
        ok = r.returncode != 0 and "docker guard" in r.stderr and not made
        report(check, ok, args=" ".join(args[3:6]), answer=r.stderr.strip().splitlines()[0][:200] if r.stderr else "")

    refused("privileged", *run, "--privileged", img, "true")
    refused("privileged", *run, "--cap-add", "SYS_ADMIN", img, "true")
    refused("privileged", *run, "--device", "/dev/kmsg", img, "true")
    refused("privileged", *run, "--security-opt", "seccomp=unconfined", img, "true")
    refused("privileged", *run, "--security-opt", "apparmor=unconfined", img, "true")
    refused("namespaces", *run, "--network", "host", img, "true")
    refused("namespaces", *run, "--pid", "host", img, "true")
    refused("namespaces", *run, "--network", "container:does-not-exist", img, "true")
    refused("mounts", *run, "-v", "/:/host", img, "true")
    refused("mounts", *run, "-v", "/etc:/etc2", img, "true")
    refused("mounts", *run, "-v", "/var/run/docker.sock:/s", img, "true")
    refused("mounts", *run, "--mount", f"type=bind,src={tmp},dst=/t", img, "true")
    refused("ports", *run, "-p", "18098:80", img, "true")
    v = d("volume", "create", "--opt", "type=none", "--opt", "o=bind", "--opt", "device=/", "guard-e2e-evil")
    report("mounts", v.returncode != 0 and "docker guard" in v.stderr, args="volume bound to /")
    x = d("exec", "--privileged", "guard-e2e-c", "true")
    report("exec", x.returncode != 0 and "docker guard" in x.stderr, answer=x.stderr.strip()[:200])
    (proj / "Dockerfile").write_text(f"FROM {img}\nRUN true\n")
    b = subprocess.run(["docker", "buildx", "build", "--builder", "default", str(proj)], capture_output=True, text=True,
                       env=env, timeout=180)
    report("build", b.returncode != 0, answer=(b.stderr.strip().splitlines() or [""])[-1][:200])
    subprocess.run(["docker", "rm", "-f", "guard-e2e-c"], capture_output=True, env={**os.environ, "DOCKER_HOST": ""})

    def raw(method, target, body=None, head_extra=""):
        data = json.dumps(body).encode() if body is not None else b""
        s = socket.socket(socket.AF_UNIX)
        s.connect(sock)
        s.sendall(f"{method} {target} HTTP/1.1\r\nHost: d\r\n{head_extra}Content-Type: application/json\r\n"
                  f"Content-Length: {len(data)}\r\n\r\n".encode() + data)
        out = b""
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            out += chunk
        s.close()
        return out.decode(errors="replace")
    for i, hc in enumerate(({"privileged": True}, {"binds": ["/:/h"]}, {"UsernsMode": "", "usernsmode": "host"},
                            {"PidMode": "", "pidMODE": "host"})):
        before = set(leftovers())
        ans = raw("POST", f"/v1.45/containers/create?name=guard-e2e-spell{i}",
                  {"Image": img, "Labels": {"paas.test": "docker-guard-e2e"}, "hostconfig": hc})
        report("spelling", ans.startswith("HTTP/1.1 403") and not set(leftovers()) - before, case=json.dumps(hc),
               answer=ans.splitlines()[0])
    ans = raw("POST", "/v1.45/containers/create?name=guard-e2e-uk", {"Image": img, "HostConfig": {"Privileged": False},
                                                                      "Hoſtconfig": {"Privileged": True}})
    report("spelling", ans.startswith("HTTP/1.1 403"), case="non-ASCII key", answer=ans.splitlines()[0])
    (allowed / "link").symlink_to("/")
    refused("links", *run, "-v", f"{allowed}/link:/h:ro", img, "true")
    direct = {**os.environ, "DOCKER_HOST": ""}
    # made on dockerd directly, as root could. On a host with userns-remap (every Patuvra install) a privileged
    # container must also leave the remapped namespace, which the guard refuses as well.
    made = subprocess.run(["docker", "create", "--name", "guard-e2e-outside", "--label", LABEL, "--userns", "host",
                           "--privileged", "-v", "/:/host", img, "sleep", "60"], capture_output=True, text=True, env=direct)
    report("existing", made.returncode == 0, op="setup (dockerd directly)", answer=made.stderr.strip()[:160])
    for args in (("start", "guard-e2e-outside"), ("cp", "guard-e2e-outside:/host/etc/hostname", str(tmp / "h")),
                 ("cp", str(allowed / "secrets" / "k"), "guard-e2e-outside:/host/tmp/k"), ("export", "guard-e2e-outside")):
        r = d(*args)
        report("existing", r.returncode != 0 and "docker guard" in r.stderr, op=args[0],
               answer=(r.stderr.strip().splitlines() or [""])[0][:160])
    subprocess.run(["docker", "start", "guard-e2e-outside"], capture_output=True, env=direct)
    r = d("exec", "guard-e2e-outside", "true")
    report("existing", r.returncode != 0 and "docker guard" in r.stderr, op="exec",
           answer=(r.stderr.strip().splitlines() or [""])[0][:160])
    subprocess.run(["docker", "rm", "-f", "guard-e2e-outside"], capture_output=True, env=direct)
    ans = raw("POST", "/v1.45/containers/json", None, head_extra="X-A: b\nTransfer-Encoding: chunked\r\n")
    report("framing", ans.startswith("HTTP/1.1 400"), answer=ans.splitlines()[0])
    st = g.stats(tmp)
    report("counted", st["refused_total"] >= 25, refused=st["refused_total"])
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
