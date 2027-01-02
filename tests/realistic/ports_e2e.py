#!/usr/bin/env python3
"""TCP ports of the server for apps, on a real Docker with the server's own firewall and relay (docs/ports.md, R15-61).

    sudo python3 tests/realistic/ports_e2e.py

The "visitors" are two addresses in a network namespace of this server, so what they send comes in through the firewall as from another machine. The test puts
its ports into app_ports of platform.toml and takes them out again, with everything else, at the end.

  not_allowed  a port that the server's owner has not named is refused, and nothing is deployed
  shut         named and not opened: the doctor says that the firewall keeps it shut, and with which command it opens
  open         after `pctl ports --apply` the visitor in the list gets an answer from the part of the app that the table names; the audit has nothing to say
  turned_away  the other one is, at once, without a byte from the app, and `pctl ports` names the address
  told         with `proxy_protocol` the app knows who connects
  carries      20 MB there and back unchanged, and 200 connections at a time
  switched     a new release gets the new connections, and the open one stays until the old release is stopped
  not_there    a release that does not listen on the port does not go live, and the old one goes on answering
  restarted    the container is restarted while visitors connect: they wait and are answered
  docker       Docker is restarted: an open connection goes on
  taken        another program has the port: the doctor says so, and it is open again as soon as that one has gone
  moved        one commit gives the port to another app
  closed       without the table nobody answers and the service is gone; `--apply` shuts what the owner names no more

One line of JSON per check; exit 1 on any failure."""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "pctl"), str(Path(__file__).resolve().parent)]
import compose_import_e2e as ci  # noqa: E402
import pctl  # noqa: E402

CHECKS, APP, OTHER = 13, "portse2e", "portsother"
REPO, SOURCE = "127.0.0.1:5000/ports-e2e", f"{ci.MIRROR}/busybox:1.37"
NS, HERE, NET = "ports-e2e", "11.99.89.1", "11.99.89"                       # addresses that nobody announces to this server
PORT, SECOND = 28883, 28884
CONF, UNIT = Path("/etc/paas/platform.toml"), "paas-ports.service"
check, ctl = ci.check, ci.ctl


def sh(*cmd: str, ok: bool = True, **kw) -> str:
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=300, **kw)
    if ok and r.returncode:
        raise RuntimeError(f"{' '.join(cmd[:4])}: {r.stderr.strip()[-300:]}")
    return r.stdout.strip()


VISIT = """
import hashlib, os, socket, sys, threading
how, source, host, port = sys.argv[1:5]
def one(timeout=20):
    s = socket.create_connection((host, int(port)), timeout, source_address=(source, 0))
    s.settimeout(timeout)
    return s
def rest(s):
    out = b""
    while d := s.recv(65536):
        out += d
    return out
try:
    if how == "ask":
        s = one(); s.sendall(b"hello\\n"); s.shutdown(socket.SHUT_WR); print(rest(s).decode(errors="replace").strip().replace("\\r", ""))
    elif how == "carry":
        data, s = os.urandom(20 << 20), one(60)
        threading.Thread(target=lambda: (s.sendall(data), s.shutdown(socket.SHUT_WR)), daemon=True).start()
        got = rest(s)
        head, _, body = got.partition(b"\\n")
        print("same" if hashlib.sha256(body).digest() == hashlib.sha256(data).digest() else f"{len(body)} bytes of {len(data)}")
    elif how == "many":
        held = [one(30) for _ in range(200)]
        for i, s in enumerate(held):
            s.sendall(b"%d\\n" % i)
        print(sum(s.makefile("rb").readlines(1)[:1] != [] for s in held))
    elif how == "stay":
        s = one(120); f = s.makefile("rwb", buffering=0)
        print(f.readline().decode().strip(), flush=True)
        for line in sys.stdin:
            f.write(line.encode())
            print(f.readline().decode().strip() or "ENDED", flush=True)
except OSError as e:
    print(f"{type(e).__name__}")
"""


def visit(how: str, source: int = 2, port: int = PORT) -> str:
    return sh("ip", "netns", "exec", NS, sys.executable, "-I", "-c", VISIT, how, f"{NET}.{source}", HERE, str(port))


class Stays:
    """A visitor who stays connected."""

    def __init__(self, port: int = PORT):
        self.p = subprocess.Popen(["ip", "netns", "exec", NS, sys.executable, "-I", "-u", "-c", VISIT, "stay", f"{NET}.2", HERE, str(port)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.first = self.p.stdout.readline().strip()

    def says(self, word: str) -> str:
        self.p.stdin.write(word + "\n")
        self.p.stdin.flush()
        return self.p.stdout.readline().strip()

    def goes(self) -> None:
        self.p.kill()
        self.p.wait(10)


def visitors() -> None:
    sh("ip", "netns", "add", NS)
    sh("ip", "link", "add", "portse2e0", "type", "veth", "peer", "name", "portse2e1", "netns", NS)
    sh("ip", "address", "add", f"{HERE}/24", "dev", "portse2e0")
    sh("ip", "link", "set", "portse2e0", "up")
    for i in (2, 3):
        sh("ip", "-n", NS, "address", "add", f"{NET}.{i}/24", "dev", "portse2e1")
    sh("ip", "-n", NS, "link", "set", "portse2e1", "up")
    sh("ip", "-n", NS, "route", "add", "default", "via", HERE)


def app_ports(said: str | None) -> None:
    """In [policy] of the server's own settings; None: as it was."""
    text = re.sub(r"(?m)^app_ports = .*# ports_e2e\n", "", CONF.read_text())
    if said is not None:
        text = re.sub(r"(?m)^\[policy\]\n", f"[policy]\napp_ports = {said}  # ports_e2e\n", text, count=1) if re.search(r"(?m)^\[policy\]$", text) else f"{text.rstrip()}\n\n[policy]\napp_ports = {said}  # ports_e2e\n"
    new = CONF.with_name("platform.toml.e2e")
    shutil.copy2(CONF, new)
    new.write_text(text)
    os.replace(new, CONF)


def within(seconds: int, what) -> bool:
    end = time.monotonic() + seconds
    while not (well := what()) and time.monotonic() < end:
        time.sleep(0.5)
    return bool(well)


def table(port: int = PORT, to: int = 1883, name: str = "echo", **more) -> str:
    said = {"port": port, "to": to, "service": "broker", "from": [f"{NET}.2"], **more}
    return f"\n[env.production.ports.{name}]\n" + "".join(f"{k} = {json.dumps(v)}\n" for k, v in said.items())


def deploy(ctx, image: str, version: str, ports: dict[str, str], listens: int = 1883) -> bool:
    """Whether a new release went live. As the timer does it: what a unit may not do shows only there."""
    def part(serves: bool, app: str) -> dict:
        run = ("mkdir /tmp/www && echo here > /tmp/www/index.html && exec httpd -f -p 8080 -h /tmp/www" if serves else
               f"exec tcpsvd -c 400 0.0.0.0 {listens} sh -c 'echo {app} {version}; exec cat'")
        return {"image": image, "user": "10001:10001", "read_only": True, "tmpfs": ["/tmp:size=1m"], "command": ["sh", "-c", run],
                **({"healthcheck": {"test": ["CMD", "wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8080/"], "interval": "15s", "start_interval": "1s",
                                    "start_period": "5s", "timeout": "3s", "retries": 3}} if serves else {})}

    def write(repo: Path) -> None:
        for app, tables in ports.items():
            d = repo / "apps" / app
            d.mkdir(parents=True, exist_ok=True)
            (d / "compose.yaml").write_text(json.dumps({"services": {"web": part(True, app), "broker": part(False, app)}}))
            (d / "paas.toml").write_text(f'name = "{app}"\nroute_service = "web"\nport = 8080\nhealth_path = "/"\n\n[defaults]\nmemory = "64m"\ncpus = 0.5\npids = 1024\ndrain_seconds = 6\n\n'
                                         f'[env.production]\nhosts = ["{app}.{ctx.p["domain"]}"]\n{"egress = " + chr(34) + "none" + chr(34) if app == APP else ""}\n{tables}\n[migration]\nkind = "none"\n')
    ci.commit(ctx, f"{version}: {' and '.join(ports)}", write)
    before = {a: (ctx.active(a, "production") or {}).get("release") for a in ports}
    ci.a_pass()
    return all((ctx.active(a, "production") or {}).get("release") not in (None, before[a]) for a in ports)


def told(app: str = APP) -> list[dict]:
    return [r for r in json.loads(subprocess.run(["pctl", "--json", "ports"], capture_output=True, text=True, timeout=60).stdout) if r["app"] == app]


def says(command: str, words: str) -> list[str]:
    got = json.loads(subprocess.run(["pctl", "--json", command], capture_output=True, text=True, timeout=300).stdout)
    return [json.dumps(f) for f in (got if isinstance(got, list) else got.get("findings") or []) if words in json.dumps(f)]


def firewall() -> list[str]:
    return [x for x in sh("ufw", "status").splitlines() if "paas app port" in x]


def first_steps(ctx, image: str) -> None:
    app_ports("[]")
    went = deploy(ctx, image, "v0", {APP: table()})
    rc, said = ctl("validate", APP)
    check("not_allowed", not went and ctx.active(APP, "production") is None and rc == 1 and "add it to app_ports under [policy]" in said, rc=rc, said=said[-300:])
    app_ports(f"[{PORT}, {SECOND}]")
    if not deploy(ctx, image, "v1", {APP: table() + table(SECOND, 1883, "told", proxy_protocol="v1")}):
        raise RuntimeError("the app does not run: " + sh("journalctl", "-u", "paas-reconcile.service", "-n", "30", "--no-pager", "-o", "cat")[-1500:])
    shut, found = [r["state"] for r in told()], says("doctor", f"port {PORT}")
    check("shut", shut == ["shut", "shut"] and found and "pctl ports --apply" in found[0] and visit("ask") in ("TimeoutError", "ConnectionRefusedError"), state=shut, found=found)
    rc, said = ctl("ports", "--apply")
    got = visit("ask")
    check("open", rc == 0 and len(firewall()) >= 2 and got == f"{APP} v1\nhello" and [r["state"] for r in told()] == ["open", "open"] and not says("audit", str(PORT)) and not says("doctor", f"port {PORT}"),
          said=said, got=got, audit=says("audit", str(PORT)))


def used(ctx, image: str) -> None:
    got = visit("ask", 3)
    within(15, lambda: told()[0]["refused"])
    row = told()[0]
    check("turned_away", got in ("ConnectionResetError", "BrokenPipeError") and [r["address"] for r in row["refused"]] == [f"{NET}.3"], got=got, row=row)
    got = visit("ask", 2, SECOND)
    check("told", re.fullmatch(rf"{APP} v1\nPROXY TCP4 {re.escape(NET)}\.2 {re.escape(HERE)} \d+ {SECOND}\nhello", got) is not None, got=got)
    got, t = (visit("carry"), visit("many")), time.monotonic()
    check("carries", got == ("same", "200"), got=got, seconds=round(time.monotonic() - t, 1))
    stays = Stays()
    try:
        two = table() + table(SECOND, 1883, "told", proxy_protocol="v1")
        went = deploy(ctx, image, "v2", {APP: two})
        seen = visit("ask")
        check("switched", went and stays.first == f"{APP} v1" and seen == f"{APP} v2\nhello" and stays.says("still?") in ("", "ENDED"), first=stays.first, seen=seen)
    finally:
        stays.goes()


def odd_moments(ctx, image: str) -> None:
    two = table() + table(SECOND, 1883, "told", proxy_protocol="v1")
    went = deploy(ctx, image, "v3", {APP: two}, listens=1999)
    rc, said = ctl("explain", APP, "production")
    check("not_there", not went and visit("ask") == f"{APP} v2\nhello" and "nothing in broker takes a connection on port 1883" in said, went=went, said=said[-500:])
    deploy(ctx, image, "v2", {APP: two})
    broker = sh("docker", "ps", "--format", "{{.Names}}", "--filter", f"label=paas.app={APP}", "--filter", "label=paas.service=broker").split()[0]
    sh("docker", "stop", "-t", "1", broker)
    later = subprocess.Popen(["sh", "-c", f"sleep 3; docker start {broker} > /dev/null"])
    t = time.monotonic()
    got = visit("ask")
    later.wait(60)
    check("restarted", got == f"{APP} v2\nhello" and time.monotonic() - t > 2, got=got, seconds=round(time.monotonic() - t, 1))
    stays = Stays()
    try:
        sh("systemctl", "restart", "docker.service")
        check("docker", stays.says("one") == "one" and visit("ask") == f"{APP} v2\nhello", first=stays.first)
    finally:
        stays.goes()
    sh("systemctl", "stop", UNIT)
    with socket.create_server(("0.0.0.0", PORT)):
        sh("systemctl", "start", UNIT)
        found = within(15, lambda: any("another program has this port" in x for x in says("doctor", f"port {PORT}")))
    back = within(10, lambda: visit("ask") == f"{APP} v2\nhello")
    check("taken", found and back, found=found, back=back)


def the_end(ctx, image: str) -> None:
    if not deploy(ctx, image, "w1", {OTHER: "", APP: table()}):
        raise RuntimeError("the second app does not run")
    went = deploy(ctx, image, "w2", {OTHER: table(), APP: ""})
    got = visit("ask")
    check("moved", went and got == f"{OTHER} w2\nhello" and [(r["app"], r["port"]) for a in (APP, OTHER) for r in told(a)] == [(OTHER, PORT)], got=got, told=[told(APP), told(OTHER)])
    deploy(ctx, image, "w3", {OTHER: "", APP: ""})
    gone = within(70, lambda: sh("systemctl", "is-active", UNIT, ok=False) != "active"), visit("ask")
    app_ports("[]")
    rc, said = ctl("ports", "--apply")
    check("closed", gone == (True, "ConnectionRefusedError") and rc == 0 and not firewall() and not told(OTHER), gone=gone, said=said, firewall=firewall())


def away(ctx) -> None:
    if any((ctx.repo / "apps" / a).exists() for a in (APP, OTHER)):
        ci.commit(ctx, "the test's apps go", lambda repo: [shutil.rmtree(repo / "apps" / a, ignore_errors=True) for a in (APP, OTHER)])
        ctl("reconcile")
        for a in (APP, OTHER):
            ctl("destroy", a, "production", "--purge-volumes", "--yes")
    app_ports(None)
    ctl("ports", "--apply")
    sh("ip", "netns", "delete", NS, ok=False)
    sh("ip", "link", "delete", "portse2e0", ok=False)


def main() -> int:
    argparse.ArgumentParser(description=__doc__.splitlines()[0]).parse_args()
    if os.geteuid():
        print("run as root on an installed server", file=sys.stderr)
        return 2
    os.umask(0o022)
    ctx = pctl.Ctx()
    if ctx.policy["app_ports"]:
        print("this server gives ports to apps already: run this on one that does not", file=sys.stderr)
        return 2
    try:
        visitors()
        image = ci.own_copy(REPO, SOURCE)
        first_steps(ctx, image)
        used(ctx, image)
        odd_moments(ctx, image)
        the_end(ctx, image)
    except Exception as e:  # noqa: BLE001 - a check that could not be made is a failed one
        check("completed", False, error=f"{type(e).__name__}: {e}", trace=traceback.format_exc()[-1500:])
    finally:
        away(ctx)
    failed = [r["check"] for r in ci.RESULTS if not r["ok"]]
    print(f"TCP ports for apps: {len(ci.RESULTS) - len(failed)} of {len(ci.RESULTS)} passed" + (f"; failed: {', '.join(failed)}" if failed else ""), file=sys.stderr)
    return 1 if failed or len(ci.RESULTS) < CHECKS else 0


if __name__ == "__main__":
    sys.exit(main())
