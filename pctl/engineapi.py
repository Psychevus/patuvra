"""The platform's questions to Docker, asked over its socket instead of with a process each.

A start of the `docker` command costs 25 ms of CPU, more than everything pctl itself does with the answer, and the timers
ask about 60 of them every minute (one app; measured with tools/bench/routine.py). `pctl.run` asks here first. What is
answered here are the few forms of `docker ps`, `docker inspect`, `docker version` and `docker network ls` below, in the
bytes the command prints, so the callers do not know the difference.

Everything else is None, and None means "ask the command": another form, a `docker` that is not the installed one, a
context that points elsewhere, a container that does not exist (the command also looks for images and networks of that
name, and says what is wrong in its words), an answer that is not the expected one, a daemon that refuses the
connection. So this is never the reason that a question fails. One thing is an answer: silence within the time that the
caller gave (dockerask) is the same TimeoutExpired as the command's.

Only questions. What changes something keeps going through the command."""
from __future__ import annotations

import functools
import http.client
import json
import os
import re
import shutil
import socket
import subprocess
import time
import urllib.parse
from pathlib import Path

import safefs

SOCKET = "/var/run/docker.sock"
COMMAND = ("/usr/bin/docker", "/usr/local/bin/docker")
MOST = 32 << 20                        # bytes of one answer
NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,254}")
LABEL = re.compile(r"label=[^\s=]+(=[^\n]*)?")


class _Conn(http.client.HTTPConnection):
    def __init__(self, path: str) -> None:
        super().__init__("docker")
        self.path = path

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


class _Ask:
    """The questions of one command: one connection, one deadline."""

    def __init__(self, path: str, limit: float) -> None:
        self.end, self.conn = time.monotonic() + limit, _Conn(path)

    def get(self, path: str, **query):
        """The JSON at `path`; None: any answer but 200."""
        left = self.end - time.monotonic()
        if left <= 0:
            raise TimeoutError
        self.conn.timeout = left
        if self.conn.sock:
            self.conn.sock.settimeout(left)
        self.conn.request("GET", path + ("?" + urllib.parse.urlencode(query) if query else ""))
        r = self.conn.getresponse()
        body = r.read(MOST + 1)
        return json.loads(body) if r.status == 200 and len(body) <= MOST else None


def _compact(value) -> str:
    """As Go's `{{json}}` writes it, but for the order of the keys."""
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


# What `docker inspect -f` is asked for by what the timers run; each gives the line, or raises for "ask the command".
FORMATS = {
    None: lambda c: c,
    "{{.State.Running}}": lambda c: str(c["State"]["Running"]).lower(),
    "{{.State.Health.Status}}": lambda c: c["State"]["Health"]["Status"],
    "{{json .State}}": lambda c: _compact(c["State"]),
    "{{range .Mounts}}{{.Destination}} {{end}}": lambda c: "".join(m["Destination"] + " " for m in c["Mounts"]),
    "{{.Name}} {{json .NetworkSettings.Networks}}": lambda c: f"{c['Name']} {_compact(c['NetworkSettings']['Networks'])}",
}


def _ps(ask: _Ask, words: list[str]) -> str | None:
    """`docker ps -q --no-trunc [-a] [--filter label=…]…`, -aq for both."""
    query, labels, it = {}, [], iter(words)
    short = full = False
    for w in it:
        if w in ("-q", "-a", "-aq", "-qa"):
            short, query = short or "q" in w, {**query, **({"all": "1"} if "a" in w else {})}
        elif w == "--no-trunc":
            full = True
        elif w == "--filter" and LABEL.fullmatch(f := next(it, "")):
            labels.append(f[6:])
        else:
            return None
    if not (short and full):
        return None
    if labels:
        query["filters"] = json.dumps({"label": labels})
    got = ask.get("/containers/json", **query)
    return None if got is None else "".join(c["Id"] + "\n" for c in got)


def _inspect(ask: _Ask, words: list[str]) -> str | None:
    if words[:2] == ["--type", "container"]:
        words = words[2:]
    form = None
    if words[:1] in (["-f"], ["--format"]):
        form, words = words[1], words[2:]
    if form not in FORMATS or not words or not all(NAME.fullmatch(w) for w in words):
        return None
    got = []
    for w in words:
        c = ask.get(f"/containers/{w}/json")
        if c is None:
            return None
        got.append(FORMATS[form](c))
    return json.dumps(got, indent=4, ensure_ascii=False) + "\n" if form is None else "".join(g + "\n" for g in got)


def _version(ask: _Ask, words: list[str]) -> str | None:
    v = ask.get("/version") if words == ["--format", "{{.Server.Version}}"] else None
    return v and v["Version"] + "\n"


NETWORKS = ["docker", "network", "ls", "--format", '{{.Name}}\t{{.Label "paas.env"}}']


def _network(ask: _Ask, words: list[str]) -> str | None:
    """NETWORKS, in the order Docker has them."""
    got = ask.get("/networks") if words == NETWORKS[2:] else None
    return None if got is None else "".join(f"{n['Name']}\t{(n.get('Labels') or {}).get('paas.env', '')}\n" for n in got)


ASKS = {"ps": _ps, "inspect": _inspect, "version": _version, "network": _network}


@functools.lru_cache(maxsize=8)
def _socket(host: str, context: str, path: str, home: str) -> str | None:
    """The socket that the installed command would ask, by the command's own rules; None: another program, or no socket."""
    if shutil.which("docker", path=path) not in COMMAND:
        return None
    if host:                                # the timers' units name the Docker guard's (docs/docker-guard.md)
        return host[7:] if host.startswith("unix:///") else None
    if context:                             # "default" is what pctl/entry.py sets: no other context counts then
        return SOCKET if context == "default" else None
    try:
        return SOCKET if (safefs.load_json(Path(home, "config.json")).get("currentContext") or "default") == "default" else None
    except FileNotFoundError:
        return SOCKET
    except (OSError, ValueError, AttributeError):
        return None


def answer(cmd: list, limit: float) -> subprocess.CompletedProcess | None:
    """What `cmd` would print, or None: ask the command."""
    if len(cmd) < 3 or cmd[0] != "docker" or cmd[1] not in ASKS:
        return None
    env = os.environ
    path = _socket(env.get("DOCKER_HOST", ""), env.get("DOCKER_CONTEXT", ""), env.get("PATH", ""),
                   env.get("DOCKER_CONFIG") or os.path.join(os.path.expanduser("~"), ".docker"))
    if path is None:
        return None
    ask = _Ask(path, limit)
    try:
        out = ASKS[cmd[1]](ask, [str(w) for w in cmd[2:]])
    except TimeoutError:
        raise subprocess.TimeoutExpired(cmd, limit) from None
    except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError):
        return None
    finally:
        ask.conn.close()
    return None if out is None else subprocess.CompletedProcess(cmd, 0, out, "")
