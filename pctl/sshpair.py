"""One command on another server, and nothing else of it: a key of its own for that way, the other machine's host key pinned when the two are made
known to each other, and on the far side sshd's forced command, from one address. The two ends of builds on another machine (buildaway.py,
buildserve.py) and of several servers in one Bridge (servers.py, serverlink.py) are made of this."""
from __future__ import annotations

import contextlib
import hashlib
import ipaddress
import re
import socket
from pathlib import Path

import safefs

AUTHORIZED = Path("/root/.ssh/authorized_keys")
HOST_KEY = Path("/etc/ssh/ssh_host_ed25519_key.pub")
PCTL = "/usr/local/sbin/pctl"
HOST_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")
KEY_RE = re.compile(r"^ssh-ed25519 [A-Za-z0-9+/]{68}(={0,2})( [A-Za-z0-9@._-]{1,64})?$")
NAT = "<this server's public address>"


class Wrong(Exception):
    pass


def host(said: str, what: str = "") -> str:
    v = str(said or "").strip()
    with contextlib.suppress(ValueError):
        return str(ipaddress.ip_address(v))
    if not HOST_RE.match(v):
        raise Wrong(f"{what}not a host name or address: {v!r}")
    return v.lower()


def port(n: int) -> int:
    if not 1 <= n <= 65535:
        raise Wrong("--port: 1 to 65535")
    return n


def address_towards(conf: dict) -> str | None:
    """The address of this server on its way to that machine, which takes the key from that address only."""
    with contextlib.suppress(OSError, KeyError, ValueError), \
            socket.socket(socket.AF_INET6 if ":" in conf["host"] else socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect((conf["host"], int(conf.get("port") or 22)))                 # a datagram socket: nothing is sent
        return s.getsockname()[0]
    return None


def seen_as(conf: dict) -> str | None:
    """The same, when that machine sees it too: a private address on the way to a public one is translated somewhere."""
    with contextlib.suppress(ValueError, TypeError, OSError):
        here = address_towards(conf)
        there = socket.getaddrinfo(conf["host"], None)[0][4][0]
        if ipaddress.ip_address(here).is_global or not ipaddress.ip_address(there).is_global:
            return here
    return None


def scanned(p, host: str, port: int) -> tuple[str, str]:
    """(the line for known_hosts, its fingerprint) of the machine that answers there now."""
    got = p.run(["ssh-keyscan", "-T", "10", "-p", str(port), "-t", "ed25519", host], check=False).stdout or ""
    line = next((x for x in got.splitlines() if x and not x.startswith("#")), None)
    if not line:
        raise Wrong(f"{host}:{port} did not answer with an ed25519 host key (is SSH running there, and open to this server?)")
    return line, p.run(["ssh-keygen", "-lf", "-"], input=line + "\n").stdout.split()[1]


def same(host: str, found: str, said: str) -> None:
    if said.strip() != found:
        raise Wrong(f"{host} answers with the host key {found}, not {said.strip()}: this is another machine, or somebody stands in between")


def own_key(p, kd: Path, comment: str) -> str:
    """This server's key for that way, made when there is none yet: its public half."""
    kd.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not (kd / "id_ed25519").exists():
        p.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", comment, "-f", str(kd / "id_ed25519")])
    return safefs.read_text(kd / "id_ed25519.pub").strip()


def argv(kd: Path, known: str, host: str, port: int) -> list[str]:
    """ssh to that machine with this key, if it shows the host key in `known`: whatever root's own SSH settings say. The command is the other side's."""
    opts = {"BatchMode": "yes", "IdentitiesOnly": "yes", "StrictHostKeyChecking": "yes", "UserKnownHostsFile": kd / known, "GlobalKnownHostsFile": "/dev/null",
            "ConnectTimeout": 15, "ServerAliveInterval": 15, "ServerAliveCountMax": 4, "LogLevel": "ERROR"}
    return ["ssh", "-F", "/dev/null", "-T", "-i", str(kd / "id_ed25519"), "-p", str(port), *(x for o, v in opts.items() for x in ("-o", f"{o}={v}")), f"root@{host}"]


# ------------------------------------------------------------------------------------------------------------ the far side
def key(said: str, what: str) -> str:
    k = " ".join(str(said or "").split())
    if not KEY_RE.match(k):
        raise Wrong(f"--key: the ssh-ed25519 public key that `{what}` printed on the other server")
    return k


def who(k: str) -> str:
    """A short name for whoever has this key."""
    return hashlib.sha256(k.split(" ")[1].encode()).hexdigest()[:12]


def lines(authorized: Path) -> list[str]:
    return safefs.read_text(authorized).splitlines() if authorized.exists() else []


def let_in(p, k: str, src: str, command: str, mark: str, authorized: Path, instead_of: str | None = None) -> str | None:
    """That key starts this command of pctl from that address, and nothing else. `instead_of`: the command of a line whose place it takes.
    The fingerprint of this machine's host key, which the other side compares."""
    kind, body = k.split(" ")[:2]
    authorized.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    keep = [x for x in lines(authorized) if body not in x and not (instead_of and ours(x, mark) and f'command="{PCTL} {instead_of}' in x)]
    p.write_atomic(authorized, "\n".join([*keep, f'restrict,from="{src}",command="{PCTL} {command}" {kind} {body} {mark}']) + "\n", mode=0o600)
    fp = p.run(["ssh-keygen", "-lf", str(HOST_KEY)], check=False).stdout.split()
    return fp[1] if len(fp) > 1 else None


def ours(line: str, mark: str) -> bool:
    return line.rstrip().endswith(" " + mark)


def shut_out(p, mark: str, authorized: Path, command: str = "") -> int:
    """How many lines went: all with this mark, or those of them that start this command."""
    had = lines(authorized)
    keep = [x for x in had if not (ours(x, mark) and f'command="{PCTL} {command}' in x)]
    if len(keep) != len(had):
        p.write_atomic(authorized, "".join(x + "\n" for x in keep), mode=0o600)
    return len(had) - len(keep)
