#!/usr/bin/env python3
"""How long it takes from a fresh server to a first app that answers, and to a first app of one's own (docs/install.md, "Try it first").

    sudo python3 tools/bench/first_deploy.py --tree /root/patuvra --i-know-it-installs [--compose FILE --app NAME] [--where WORDS] [--out FILE]

It INSTALLS the platform on the server it runs on, as a person does who has no domain yet: `install.sh --trial --yes`. So it wants a server that has
nothing on it that you need, and says so when there is an installation already. What is timed, each from the moment the installer was started:

  steps        when the installer began each thing it says that it does, and how long that took
  installed_s  the installer is over
  answers_s    the first app gave HTTP 200 over HTTPS at its own name, asked every half second, on this server
  own_s        an app of one's own, from a Compose file (`pctl import compose FILE --public --yes`), did so too; `own_took_s` counts from when it was asked for

A person's own time (reading, typing, the DNS of a domain) is not in it. Where the packages and images come from decides much of the rest: say it in --where."""
from __future__ import annotations

import argparse
import json
import os
import platform
import re
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path

CONF = "/etc/paas/platform.toml"
WELCOME = "welcome"


def spans(marks: list[tuple[float, str]], end: float) -> list[dict]:
    """The installer's own words, each with when it began and how long it took."""
    ends = [t for t, _ in marks[1:]] + [end]
    return [{"step": said, "at_s": round(t, 1), "took_s": round(e - t, 1)} for (t, said), e in zip(marks, ends, strict=True)]


def answers(name: str, at: str = "127.0.0.1", port: int = 443) -> int:
    """The status that a visitor of this name gets, 0 for none. The server is asked directly: how fast a public name service answers is not what is measured,
    nor whose certificate it is (a trial without a public address has its own authority)."""
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode, ctx.minimum_version = False, ssl.CERT_NONE, ssl.TLSVersion.TLSv1_2
    try:
        with socket.create_connection((at, port), timeout=5) as s, ctx.wrap_socket(s, server_hostname=name) as t:
            t.sendall(f"GET / HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n".encode())
            said = re.match(rb"HTTP/1\.[01] (\d{3})", t.recv(64))
            return int(said[1]) if said else 0
    except OSError:
        return 0


def until(name: str, start: float, limit: float, ask=answers, now=time.monotonic, sleep=time.sleep) -> float | None:
    while now() - start < limit:
        if ask(name) == 200:
            return round(now() - start, 1)
        sleep(0.5)
    return None


def install(tree: str, start: float) -> list[dict]:
    p = subprocess.Popen(["./install.sh", "--trial", "--yes"], cwd=tree, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    marks, tail = [(0.0, "what the server has")], []
    for line in p.stdout:
        sys.stderr.write(line)
        tail = [*tail[-20:], line]
        if line.startswith("==> "):
            marks.append((time.monotonic() - start, line[4:].strip()))
    if p.wait():
        raise SystemExit("the installer failed:\n" + "".join(tail))
    return spans(marks, time.monotonic() - start)


def facts() -> dict:
    mem = next(int(x.split()[1]) // 1024 for x in Path("/proc/meminfo").read_text().splitlines() if x.startswith("MemTotal"))
    os_name = re.search(r'^PRETTY_NAME="?([^"\n]*)', Path("/etc/os-release").read_text(), re.M)
    return {"cpus": os.cpu_count(), "memory_mib": mem, "os": os_name[1] if os_name else "?", "machine": platform.machine(), "kernel": platform.release()}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tree", required=True, help="the release's files, with install.sh in it")
    ap.add_argument("--i-know-it-installs", action="store_true", required=True)
    ap.add_argument("--compose", help="a Compose file of one's own")
    ap.add_argument("--app", default="mine", help="how that app is called; default: mine")
    ap.add_argument("--where", default="", help="the server, and where packages and images come from")
    ap.add_argument("--limit", type=float, default=3600, help="seconds after which it is given up")
    ap.add_argument("--out")
    a = ap.parse_args()
    if os.path.exists(CONF):
        raise SystemExit(f"{CONF} is there: this server has an installation, and a first deploy cannot be measured on it")
    doc = {"what": "a fresh server to the first app that answers", "taken": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "where": a.where, "server": facts(),
           "docker_before": subprocess.run(["sh", "-c", "command -v docker"], capture_output=True).returncode == 0}
    start = time.monotonic()
    doc["steps"] = install(a.tree, start)
    doc["installed_s"] = round(time.monotonic() - start, 1)
    domain = re.search(r'^domain = "([^"]+)"', Path(CONF).read_text(), re.M)[1]
    doc["answers_s"] = until(f"{WELCOME}.{domain}", start, a.limit)
    if a.compose:
        asked = time.monotonic()
        r = subprocess.run(["pctl", "import", "compose", a.compose, "--name", a.app, "--public", "--yes"], stdin=subprocess.DEVNULL, capture_output=True, text=True)
        sys.stderr.write(r.stdout + r.stderr)
        doc["own_s"] = until(f"{a.app}.{domain}", start, a.limit) if r.returncode == 0 else None
        doc["own_took_s"] = doc["own_s"] and round(doc["own_s"] - (asked - start), 1)
    doc["ok"] = bool(doc["answers_s"]) and (not a.compose or bool(doc["own_s"]))
    text = json.dumps(doc, indent=1)
    if a.out:
        Path(a.out).write_text(text + "\n")
    print(text)
    return 0 if doc["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
