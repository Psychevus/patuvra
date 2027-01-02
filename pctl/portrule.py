"""TCP ports of this server for apps that do not speak HTTP: `[env.<env>.ports.<name>]` in paas.toml (docs/ports.md). What such a table may say, who may
connect, and the line in front of a connection that tells the app who did. It knows nothing of the platform (tests/unit/test_architecture.py)."""
from __future__ import annotations

import ipaddress
import re
import struct

KEYS = {"port", "to", "service", "from", "proxy_protocol"}
ANYONE = "anyone"
PROXY = ("v1", "v2")
NAME = re.compile(r"[a-z][a-z0-9-]{0,30}\Z")
MOST, SOURCES = 20, 200                                 # ports of an environment; entries in one `from`
RANGE = re.compile(r"(\d{1,5})(?:-(\d{1,5}))?\Z")
SIGNATURE = b"\r\n\r\n\x00\r\nQUIT\n"                   # of version 2 (the PROXY protocol's own document, section 2.2)


def _number(x) -> bool:
    return isinstance(x, int) and not isinstance(x, bool) and 1 <= x <= 65535


def ranges(said) -> list[tuple[int, int]]:
    """`app_ports` of the server's own settings: [8883, "25565-25570"]. ValueError: what is wrong with it."""
    if not isinstance(said, list):
        raise ValueError('app_ports is a list of ports and ranges, such as [8883, "25565-25570"]')
    out = []
    for x in said:
        m = RANGE.match(str(x)) if isinstance(x, (int, str)) and not isinstance(x, bool) else None
        low, high = (int(m[1]), int(m[2] or m[1])) if m else (0, 0)
        if not 1 <= low <= high <= 65535:
            raise ValueError(f"app_ports: {str(x)[:40]!r} is neither a port nor a range such as \"25565-25570\"")
        out.append((low, high))
    return sorted(out)


def within(port: int, allowed: list[tuple[int, int]]) -> bool:
    return any(a <= port <= b for a, b in allowed)


def networks(said) -> list | None:
    """Who may connect. None: anyone. ValueError: what is wrong with it."""
    if said == ANYONE:
        return None
    if not isinstance(said, list) or not said:
        raise ValueError(f'from is a list of addresses and networks, such as ["203.0.113.0/24"], or "{ANYONE}"')
    if len(said) > SOURCES:
        raise ValueError(f"from has {len(said)} entries; at most {SOURCES}")
    out = []
    for x in said:
        try:
            net = ipaddress.ip_network(x) if isinstance(x, str) else None
        except ValueError as e:
            raise ValueError(f"from: {x[:60]!r} is neither an address nor a network ({'its address has more bits than the network' if 'host bits' in str(e) else 'such as 203.0.113.0/24'})") from e
        if net is None:
            raise ValueError("from: each entry is a text such as \"203.0.113.0/24\"")
        if net.prefixlen == 0:
            raise ValueError(f'from: {x} is everybody; say so: from = "{ANYONE}"')
        out.append(net)
    return out


def lets(nets: list | None, address: str) -> bool:
    """Whether somebody with this address may connect. A visitor over IPv4 may come in as ::ffff:203.0.113.7."""
    if nets is None:
        return True
    try:
        a = ipaddress.ip_address(address.partition("%")[0])
    except ValueError:
        return False
    a = getattr(a, "ipv4_mapped", None) or a
    return any(a.version == n.version and a in n for n in nets)


def one(name: str, said: dict, route: str) -> dict:
    """An entry with what it leaves out."""
    return {"name": name, "port": said["port"], "to": said.get("to", said["port"]), "service": said.get("service", route), "from": said["from"],
            "proxy_protocol": said.get("proxy_protocol")}


def violations(said, services: dict, once: set[str], route: str, allowed, own: set[int]) -> list[str]:
    """What is wrong with the table `ports` of an environment. `services`: of its compose.yaml, `once` those that end; `allowed`: app_ports of the
    server; `own`: ports the server needs itself."""
    if said is None:
        return []
    if not isinstance(said, dict) or not all(isinstance(x, dict) for x in said.values()):
        return ["ports is written as tables, one for each port: [env.<environment>.ports.<name>] with port = 8883 and from = [\"203.0.113.0/24\"]"]
    out, seen = [], {}
    if len(said) > MOST:
        out.append(f"{len(said)} ports; at most {MOST} for an environment")
    try:
        may = ranges(allowed)
    except ValueError as e:
        return [*out, f"the server's own settings: {e}"]
    for name, x in said.items():
        where = f"ports.{str(name)[:40]}"
        if not NAME.match(str(name)):
            out.append(f"{where}: a name has small letters, digits and '-', and begins with a letter")
        out += [f"{where}: {k!r} is not known here ({', '.join(sorted(KEYS))})" for k in sorted(set(x) - KEYS)]
        port, service = x.get("port"), x.get("service", route)
        if not _number(port):
            out.append(f"{where}: port is the number that others connect to, 1 to 65535")
        elif port in own:
            out.append(f"{where}: port {port} is one that this server needs itself (allowed_public_ports in /etc/paas/platform.toml, or direct HTTPS)")
        elif not within(port, may):
            out.append(f"{where}: port {port} is not one that apps may ask for on this server: add it to app_ports under [policy] in /etc/paas/platform.toml, "
                       "then run `pctl ports --apply`")
        elif port in seen:
            out.append(f"{where}: port {port} is ports.{seen[port]}'s already")
        else:
            seen[port] = name
        if "to" in x and not _number(x["to"]):
            out.append(f"{where}: to is the port that the app listens on, 1 to 65535")
        if service not in services:
            out.append(f"{where}: compose.yaml has no service {str(service)[:60]!r}")
        elif service in once:
            out.append(f"{where}: {service!r} does one thing and ends, so nobody can connect to it")
        if "from" not in x:
            out.append(f'{where}: say who may connect: from = ["203.0.113.0/24"], or from = "{ANYONE}"')
        else:
            try:
                networks(x["from"])
            except ValueError as e:
                out.append(f"{where}: {e}")
        if "proxy_protocol" in x and x["proxy_protocol"] not in PROXY:
            out.append(f'{where}: proxy_protocol is "v1" or "v2", whichever the app reads; without it the app gets the bare connection')
    return out


def changed(old: dict, new: dict) -> tuple[int, str] | None:
    """What a release opens or closes, and how much that counts (assess_risk)."""
    if (old or {}) == (new or {}):
        return None
    was = {x["port"] for x in (old or {}).values() if x.get("from") == ANYONE}
    wide = sorted(x["port"] for x in (new or {}).values() if x.get("from") == ANYONE and x["port"] not in was)
    return (3, f"everybody can connect to port {', '.join(map(str, wide))}") if wide else (2, "TCP ports changed")


def header(version: str | None, client: tuple[str, int], here: tuple[str, int]) -> bytes:
    """What the app is told first, where it asked for that: who connected, and to which address of this server."""
    if version is None:
        return b""
    src, dst = (getattr(a, "ipv4_mapped", None) or a for a in (ipaddress.ip_address(x[0].partition("%")[0]) for x in (client, here)))
    if src.version != dst.version:                       # nothing in the protocol says that; both as IPv6 is true as well
        src, dst = (a if a.version == 6 else ipaddress.ip_address(f"::ffff:{a}") for a in (src, dst))
    if version == "v1":
        return f"PROXY TCP{src.version} {src} {dst} {client[1]} {here[1]}\r\n".encode()
    body = src.packed + dst.packed + struct.pack("!HH", client[1], here[1])
    return SIGNATURE + struct.pack("!BBH", 0x21, 0x11 if src.version == 4 else 0x21, len(body)) + body
