"""Route address watcher (paas-routes.service): re-address live routes as soon as Docker restarts or
reconnects a container, instead of up to a minute later in the watchdog.

The proxy dials containers by address because Docker's embedded DNS stops answering while dockerd
restarts. Docker does not always keep an address when it restarts a container (measured after an OOM
kill), so every container start and network (dis)connect triggers `pctl routes refresh`, debounced. So does a health check that turns:
of an app with copies only those that are well get requests (transitions._in_place_of).
After a lost event stream (dockerd restart) it refreshes once, because events may have been missed.
Stdlib only, talks to the Docker API socket directly; idle cost is one sleeping Python process.
"""
from __future__ import annotations

import http.client
import json
import os
import socket
import subprocess
import sys
import time
import urllib.parse

DOCKER_SOCK = os.environ.get("PAAS_DOCKER_SOCK", "/var/run/docker.sock")
PCTL = os.environ.get("PAAS_PCTL", "/usr/local/sbin/pctl")
FILTERS = {"type": ["container", "network"], "event": ["start", "restart", "connect", "disconnect", "health_status"]}      # the last: ": healthy", ...
DEBOUNCE = 0.3


class _Conn(http.client.HTTPConnection):
    def __init__(self):
        super().__init__("localhost", timeout=None)

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect(DOCKER_SOCK)


def relevant(ev: dict) -> bool:
    """Our containers' starts and any network (dis)connect on an app network or by one of our containers."""
    attrs = (ev.get("Actor") or {}).get("Attributes") or {}
    if ev.get("Type") == "container":
        return attrs.get("paas.managed") == "true"
    return str(attrs.get("name", "")).startswith(("paas.", "paas-svc-"))           # the second: of a data service, whose fence goes by addresses


def refresh(reason: str) -> None:
    p = subprocess.run([PCTL, "routes", "refresh"], capture_output=True, text=True, timeout=120)
    changed = []
    try:
        changed = json.loads(p.stdout or "{}").get("refreshed") or []
    except ValueError:
        pass
    if p.returncode != 0 or changed:
        sys.stderr.write(json.dumps({"msg": "routes refresh", "reason": reason, "rc": p.returncode,
                                     "changed": changed, "err": (p.stderr or "")[-200:]}) + "\n")


def watch_once() -> None:
    """One event-stream session: a reader thread parses events (blocking reads, so the chunked
    response is never interrupted mid-chunk); this thread debounces and refreshes."""
    import queue
    import threading
    c = _Conn()
    c.request("GET", "/events?filters=" + urllib.parse.quote(json.dumps(FILTERS)))
    r = c.getresponse()
    if r.status != 200:
        raise ConnectionError(f"docker events: HTTP {r.status}")
    q: queue.Queue = queue.Queue()

    def reader():
        try:
            for line in r:                               # one JSON event per line
                try:
                    ev = json.loads(line)
                except ValueError:
                    continue
                if relevant(ev):
                    q.put(f"{ev.get('Type')} {ev.get('Action')}")
        except Exception:                                # noqa: BLE001 - any failure ends the session
            pass
        q.put(None)
    threading.Thread(target=reader, daemon=True).start()
    refresh("event stream (re)connected")               # anything missed while the stream was down
    while True:
        item = q.get()
        if item is None:
            raise ConnectionError("event stream closed")
        while True:                                      # quiet for DEBOUNCE seconds: act once per burst
            try:
                nxt = q.get(timeout=DEBOUNCE)
            except queue.Empty:
                break
            if nxt is None:
                refresh(item)
                raise ConnectionError("event stream closed")
        refresh(item)


def main(argv: list[str] | None = None) -> int:
    """paas-routewatch (paas-routes.service, pctl/entry.py): no arguments; it runs until stopped."""
    import argparse
    argparse.ArgumentParser(prog="paas-routewatch", description=__doc__.splitlines()[0]).parse_args(argv)
    backoff = 1.0
    while True:
        started = time.time()
        try:
            watch_once()
        except (OSError, ConnectionError, http.client.HTTPException) as e:
            sys.stderr.write(json.dumps({"msg": "docker event stream lost", "error": type(e).__name__}) + "\n")
        backoff = 1.0 if time.time() - started > 30 else min(backoff * 2, 30.0)
        time.sleep(backoff)


if __name__ == "__main__":
    sys.exit(main())
