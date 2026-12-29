#!/usr/bin/env python3
"""Fault injection with layered probes: which layer drops requests when Docker misbehaves?

usage (root, on a host with the platform installed):
  faults.py SCENARIO [--app hello --env production --host hello.poc.test] [--secs 25] [--at 4] [--out F]
  faults.py --list

Every probe runs in its own threads for the whole window and logs each request with a timestamp, so a
failure can be attributed to one layer:
  edge     GET /__paas/health on the proxy, new connection each time  -> port publishing + proxy alive
  app      GET / through the proxy, new connection each time            -> + upstream dial (+ DNS if used)
  app_ka   the same over persistent connections (like cloudflared)      -> + pooled upstream connections
  direct   GET / on the active container's IP, bypassing the proxy      -> container networking
  dns      the upstream name resolved through the proxy's embedded DNS  -> Docker's resolver (127.0.0.11)
The fault starts --at seconds into the window. The report gives, per probe, the error count, error kinds
and the error window relative to the fault, plus the proxy's own upstream errors from its log.
Nothing is changed except by the scenario itself; scenarios that alter state put it back.
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
import random
import socket
import struct
import subprocess
import sys
import threading
import time

PROXY = ("127.0.0.1", 8080)
SCENARIOS = {
    "baseline": "no fault (noise floor)",
    "dockerd-restart": "systemctl restart docker (live-restore keeps containers running)",
    "dockerd-stop-20s": "docker stopped for 20 s, then started",
    "containerd-restart": "systemctl restart containerd",
    "proxy-restart": "docker restart of the proxy container",
    "app-restart": "docker restart of the active app container (same container, maybe a new IP)",
    "app-crash": "SIGKILL the app's main process from the host (a crash/OOM: the restart policy applies)",
    "app-stop": "docker kill of the active app container (a manual stop: the watchdog, run 10 s later, revives it)",
    "app-renumber": "the app container gets a new address behind the platform's back; the watchdog runs 10 s later",
    "net-reconnect": "disconnect the proxy from the app network and reconnect it",
    "switch": "release switch and back (pctl rollback twice)",
    "switch-during-restart": "release switch while dockerd restarts (concurrent operation)",
    "docker-upgrade": "the maintenance window's Docker upgrade (host/maintenance.sh docker); needs a pending update",
}


def sh(*cmd, check=True, timeout=120):
    return subprocess.run(cmd, capture_output=True, text=True, check=check, timeout=timeout)


def active(app, env):
    with open(f"/var/lib/paas/apps/{app}/{env}/active.json") as f:
        return json.load(f)


def container_of(app, env):
    """The active release's routed container (the name in the live route file when it is name-based)."""
    rid = active(app, env)["release"]
    p = sh("docker", "ps", "--format", "{{.Names}}", "--filter", f"label=paas.app={app}",
           "--filter", f"label=paas.env={env}", "--filter", f"label=paas.release={rid}", check=False)
    names = p.stdout.split()
    up = upstream_name(app, env) or ""
    return up if up in names else (names[0] if names else None)


def container_ip(cid, net=None):
    """Address on NET (the app network the proxy dials), else the first network's."""
    p = sh("docker", "inspect", "-f", "{{json .NetworkSettings.Networks}}", cid, check=False)
    try:
        nets = json.loads(p.stdout or "{}") or {}
    except ValueError:
        return None
    if net and net in nets:
        return nets[net].get("IPAddress") or None
    ips = [n.get("IPAddress") for n in nets.values() if n.get("IPAddress")]
    return ips[0] if ips else None


def proxy_pid(name="paas-edge-caddy-1"):
    p = sh("docker", "inspect", "-f", "{{.State.Pid}}", name, check=False)
    return int(p.stdout.strip() or 0)


def upstream_name(app, env):
    try:
        with open(f"/var/lib/paas/caddy/live/{app}.{env}.up") as f:
            return f.read().strip().rsplit(":", 1)[0]
    except OSError:
        return None


class Log:
    def __init__(self):
        self.lock = threading.Lock()
        self.rows = []

    def add(self, probe, t0, t1, ok, kind):
        with self.lock:
            self.rows.append((probe, t0, t1, ok, kind))


def http_probe(log, name, stop, target, host, path, keepalive, pace=0.0):
    conn = None
    while time.time() < stop:
        if pace:
            time.sleep(pace)
        t0 = time.time()
        ok, kind = False, ""
        try:
            if conn is None:
                conn = http.client.HTTPConnection(*target(), timeout=5)
            conn.request("GET", path, headers={"Host": host} if host else {})
            r = conn.getresponse()
            r.read()
            ok, kind = r.status == 200, str(r.status)
            if not keepalive:
                conn.close()
                conn = None
        except Exception as e:  # noqa: BLE001 - every failure is data
            kind = type(e).__name__
            if conn is not None:
                conn.close()
            conn = None
        log.add(name, t0, time.time(), ok, kind)
        if not ok:
            time.sleep(0.02)


def dns_query(name):
    qid = random.randint(0, 65535)
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    q += b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00" + struct.pack(">HH", 1, 1)
    return qid, q


def dns_probe(log, stop, pid, name):
    """Resolve NAME against 127.0.0.11 from inside the proxy's network namespace (setns on a thread is
    not possible in Python, so a helper process in the namespace prints one line per query)."""
    code = (
        "import socket,struct,random,time,sys\n"
        "name=sys.argv[1]; stop=float(sys.argv[2])\n"
        "while time.time()<stop:\n"
        " qid=random.randint(0,65535); q=struct.pack('>HHHHHH',qid,0x0100,1,0,0,0)\n"
        " q+=b''.join(bytes([len(p)])+p.encode() for p in name.split('.'))+b'\\x00'+struct.pack('>HH',1,1)\n"
        " s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(1.0); t0=time.time(); k='ok'\n"
        " try:\n"
        "  s.sendto(q,('127.0.0.11',53)); d=s.recv(512)\n"
        "  rc=d[3]&15; an=struct.unpack('>H',d[6:8])[0]\n"
        "  k='ok' if rc==0 and an>0 else ('rcode%d'%rc if rc else 'noanswer')\n"
        " except Exception as e: k=type(e).__name__\n"
        " s.close(); print(t0,time.time(),k,flush=True); time.sleep(0.1)\n"
    )
    if not pid or not name:
        return
    p = subprocess.Popen(["nsenter", "-t", str(pid), "-n", sys.executable, "-I", "-c", code, name, str(stop)],
                         stdout=subprocess.PIPE, text=True)
    for line in p.stdout:
        t0, t1, k = line.split()
        log.add("dns", float(t0), float(t1), k == "ok", k)
    p.wait()


def fault(scenario, app, env):
    """Run the fault; return a list of (offset_label, wallclock) markers."""
    marks = [("fault_start", time.time())]
    if scenario == "dockerd-restart":
        sh("systemctl", "restart", "docker")
    elif scenario == "dockerd-stop-20s":
        sh("systemctl", "stop", "docker", "docker.socket")
        time.sleep(20)
        sh("systemctl", "start", "docker")
    elif scenario == "containerd-restart":
        sh("systemctl", "restart", "containerd")
    elif scenario == "proxy-restart":
        sh("docker", "restart", "paas-edge-caddy-1")
    elif scenario == "app-restart":
        sh("docker", "restart", container_of(app, env))
    elif scenario == "app-crash":
        pid = sh("docker", "inspect", "-f", "{{.State.Pid}}", container_of(app, env)).stdout.strip()
        os.kill(int(pid), 9)
    elif scenario == "app-stop":
        sh("docker", "kill", container_of(app, env))
        time.sleep(10)
        marks.append(("watchdog", time.time()))
        marks.append(("watchdog_actions", sh("pctl", "watchdog", check=False).stdout.strip()[-300:]))
    elif scenario == "app-renumber":
        c, net = container_of(app, env), f"paas.{app}.{env}"
        sh("docker", "network", "disconnect", net, c)
        image = sh("docker", "inspect", "-f", "{{.Config.Image}}", c).stdout.strip()
        hold = sh("docker", "run", "-d", "--rm", "--network", net, "--entrypoint", "sleep", image, "60").stdout.strip()
        sh("docker", "network", "connect", net, c)        # its old address is taken: it gets a new one
        marks.append(("renumbered", time.time()))
        time.sleep(10)
        marks.append(("watchdog", time.time()))
        marks.append(("watchdog_actions", sh("pctl", "watchdog", check=False).stdout.strip()[-300:]))
        sh("docker", "rm", "-f", hold, check=False)
    elif scenario == "net-reconnect":
        net = f"paas.{app}.{env}"
        sh("docker", "network", "disconnect", net, "paas-edge-caddy-1")
        time.sleep(1)
        sh("docker", "network", "connect", net, "paas-edge-caddy-1")
    elif scenario == "switch":
        was = active(app, env)["release"]
        sh("pctl", "rollback", app, env)
        marks.append(("switched", time.time()))
        time.sleep(3)
        sh("pctl", "rollback", app, env, "--to", was)     # named: a second one does not go forward by itself (0.26)
        sh("pctl", "resume", app, env)
    elif scenario == "docker-upgrade":
        here = os.path.dirname(os.path.abspath(__file__))
        r = sh("bash", os.path.join(here, "..", "..", "host", "maintenance.sh"), "docker", check=False, timeout=900)
        marks.append(("maintenance_rc", r.returncode))
        marks.append(("maintenance", (r.stdout or r.stderr).strip()[-300:]))
    elif scenario == "switch-during-restart":
        was = active(app, env)["release"]
        d = subprocess.Popen(["systemctl", "restart", "docker"])
        time.sleep(0.3)
        r = sh("pctl", "rollback", app, env, check=False)
        marks.append(("switch_rc", r.returncode))
        d.wait()
        if r.returncode != 0:  # the operation failed mid-way: recovery must leave a consistent state
            marks.append(("switch_err", (r.stderr or r.stdout).strip()[-300:]))
        time.sleep(3)
        r2 = sh("pctl", "rollback", app, env, *(["--to", was] if active(app, env)["release"] != was else []), check=False)
        marks.append(("switch_back_rc", r2.returncode))
        sh("pctl", "resume", app, env, check=False)
    marks.append(("fault_end", time.time()))
    return marks


def summarise(log, marks, probes):
    f0 = next(t for k, t in marks if k == "fault_start")
    out = {}
    for name in probes:
        rows = [r for r in log.rows if r[0] == name]
        bad = [r for r in rows if not r[3]]
        kinds = {}
        for r in bad:
            kinds[r[4]] = kinds.get(r[4], 0) + 1
        out[name] = {
            "requests": len(rows), "errors": len(bad), "kinds": kinds,
            "first_err_s": round(min(r[1] for r in bad) - f0, 2) if bad else None,
            "last_err_s": round(max(r[2] for r in bad) - f0, 2) if bad else None,
            "max_ms": round(max(((r[2] - r[1]) * 1000 for r in rows), default=0), 1),
            "slow_over_1s": sum(1 for r in rows if r[2] - r[1] > 1.0),
            "timeline": [[round(r[1] - f0, 2), round(r[2] - r[1], 2), r[4]] for r in bad][:60],
        }
    return out


def proxy_errors(since):
    p = sh("journalctl", "CONTAINER_NAME=paas-edge-caddy-1", "--since", f"@{int(since)}", "-o", "cat",
           "--no-pager", check=False)
    kinds = {}
    for line in p.stdout.splitlines():
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if e.get("level") not in ("error", "warn"):
            continue
        msg = str(e.get("error") or e.get("msg") or "")
        for key in ("lookup", "connection refused", "no route to host", "i/o timeout", "no such host",
                    "connection reset", "EOF"):
            if key in msg:
                kinds[key] = kinds.get(key, 0) + 1
                break
        else:
            kinds[msg[:60]] = kinds.get(msg[:60], 0) + 1
    return kinds


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("scenario", nargs="?")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--app", default="hello")
    ap.add_argument("--env", default="production")
    ap.add_argument("--host", default=None)
    ap.add_argument("--secs", type=float, default=25)
    ap.add_argument("--at", type=float, default=4)
    ap.add_argument("--conc", type=int, default=4)
    ap.add_argument("--recover", type=float, default=90, help="seconds to wait for service after the window")
    ap.add_argument("--out")
    a = ap.parse_args()
    if a.list or a.scenario not in SCENARIOS:
        for k, v in SCENARIOS.items():
            print(f"{k:24} {v}")
        return 0 if a.list else 2
    host = a.host or f"{a.app}.poc.test"
    cid = container_of(a.app, a.env)
    state = {"ip": container_ip(cid) if cid else None}
    ip_before = container_ip(cid, f"paas.{a.app}.{a.env}") if cid else None

    def direct_target():
        return (state["ip"], 8080)

    def refresher():  # the direct probe follows the active container (a restart may change its IP)
        while time.time() < stop:
            c = container_of(a.app, a.env) if os.path.exists("/run/docker.sock") else None
            ip = container_ip(c) if c else None
            if ip:
                state["ip"] = ip
            time.sleep(0.5)

    log = Log()
    start = time.time()
    stop = start + a.secs
    threads = []
    for i in range(a.conc):
        threads += [
            threading.Thread(target=http_probe, args=(log, "edge", stop, lambda: PROXY, None, "/__paas/health", False, 0.01)),
            threading.Thread(target=http_probe, args=(log, "app", stop, lambda: PROXY, host, "/", False)),
            threading.Thread(target=http_probe, args=(log, "app_ka", stop, lambda: PROXY, host, "/", True)),
        ]
    threads.append(threading.Thread(target=http_probe, args=(log, "direct", stop, direct_target, None, "/", False)))
    threads.append(threading.Thread(target=dns_probe, args=(log, stop, proxy_pid(), cid)))   # the name, via Docker DNS
    threads.append(threading.Thread(target=refresher))
    for t in threads:
        t.daemon = True
        t.start()
    time.sleep(a.at)
    marks = fault(a.scenario, a.app, a.env) if a.scenario != "baseline" else [("fault_start", time.time())]
    for t in threads:
        t.join(timeout=a.secs + 60)
    ip_after = None
    c2 = container_of(a.app, a.env)
    recovered = None
    t_rec = time.time()
    while time.time() - t_rec < a.recover:
        try:
            conn = http.client.HTTPConnection(*PROXY, timeout=3)
            conn.request("GET", "/", headers={"Host": host})
            if conn.getresponse().status == 200:
                recovered = round(time.time() - t_rec, 1)
                break
        except Exception:  # noqa: BLE001
            pass
        time.sleep(0.5)
    c2 = container_of(a.app, a.env)
    ip_after = container_ip(c2, f"paas.{a.app}.{a.env}") if c2 else None
    res = {
        "scenario": a.scenario,
        "container_ip": {"before": ip_before, "after": ip_after},     # on the app network (what the proxy dials)
        "route_after": open(f"/var/lib/paas/caddy/live/{a.app}.{a.env}.up").read().strip()
        if os.path.exists(f"/var/lib/paas/caddy/live/{a.app}.{a.env}.up") else None,
        "serving_after_window_s": recovered, "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(start)),
        "fault": {k: (round(v - start, 2) if isinstance(v, float) else v) for k, v in marks},
        "routing": open(f"/var/lib/paas/caddy/live/{a.app}.{a.env}.up").read().strip()
        if os.path.exists(f"/var/lib/paas/caddy/live/{a.app}.{a.env}.up") else None,
        "probes": summarise(log, marks, ["edge", "app", "app_ka", "direct", "dns"]),
        "proxy_log_errors": proxy_errors(start),
    }
    text = json.dumps(res, indent=1)
    if a.out:
        with open(a.out, "w") as f:
            f.write(text + "\n")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
