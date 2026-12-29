"""Room for more container networks.

Every environment has a network of its own and every release one more, so three are needed while a release is replaced.
Docker takes them from the pools in daemon.json: 172.30.0.0/16 in pieces of 256 addresses, 256 networks, about 125
environments with their previews. With none left `docker compose up` fails for every app alike, and nothing said that it
was coming. The doctor counts what is left, and a release that found none waits for one (failures.py)."""
from __future__ import annotations

import contextlib
import ipaddress
import re

import dockerdown
import issues
import safefs

DAEMON = "/etc/docker/daemon.json"
NONE_LEFT = re.compile(r"could not find an available, non-overlapping IPv4 address pool|predefined address pools have been fully subnetted", re.I)
FEW, LAST = 24, 6                            # networks: twelve and three more environments, or a release of each being replaced


def pieces(path: str = DAEMON) -> list[ipaddress.IPv4Network]:
    """The networks Docker may still make or has made, one by one; [] when the pools are Docker's own or cannot be read."""
    out = []
    with contextlib.suppress(OSError, ValueError, AttributeError, TypeError, KeyError):
        for pool in safefs.load_json(path).get("default-address-pools") or []:
            base = ipaddress.ip_network(pool["base"], strict=False)
            if base.version == 4 and base.prefixlen <= int(pool["size"]) <= base.prefixlen + 12:
                out += base.subnets(new_prefix=int(pool["size"]))
    return out


def left(p) -> tuple[int, int] | None:
    """(networks that can still be made, all there may be); None: not known."""
    every = pieces()
    ids = p.run(["docker", "network", "ls", "-q", "--no-trunc", "--filter", "driver=bridge"], check=False, timeout=30) if every else None
    if ids is None or ids.returncode != 0 or not ids.stdout.split():
        return None
    r = p.run(["docker", "network", "inspect", "--format", "{{range .IPAM.Config}}{{.Subnet}} {{end}}", *ids.stdout.split()],
              check=False, timeout=30)             # one that went away meanwhile makes the exit code 1; the others are printed
    nets = []
    for w in r.stdout.split():
        with contextlib.suppress(ValueError):
            nets.append(ipaddress.ip_network(w))
    if not nets:
        return None
    return sum(not any(n.version == 4 and n.overlaps(x) for n in nets) for x in every), len(every)


def findings(p, ctx) -> list[dict]:
    if dockerdown.no_networks(p):
        return [issues.finding("critical", "Docker has lost its networks: no app can be reached",
                               ["it knows not one, not even its own `none` and `host`", "containers that run are healthy from the inside, and nothing can be started"],
                               [{"text": "It was started without its own list of them (network/files/local-kv.db) while containers ran", "confidence": "high"}],
                               [issues.act(dockerdown.BY_HAND, "changes-state", "everything is made again after it. Unless somebody else's containers run here, the watchdog does as much by itself")],
                               subject="networks")]
    got = p.cached(ctx, "network_room", 60, lambda: left(p))
    if not got or got[0] >= FEW:
        return []
    n, every = got
    return [issues.finding("critical" if n < 2 else "high" if n < LAST else "medium",
                           "No room for another environment's network" if n < 2 else f"Room for {n} more container networks",
                           [f"{every - n} of {every} are used; an environment takes two, and a third while its release is replaced",
                            "with none left every deploy fails when its containers are to start; what runs goes on"],
                           [{"text": "Very many environments and previews, or networks left by other Compose projects", "confidence": "medium"}],
                           [issues.act("docker network ls", "safe", "networks that belong to no environment"),
                            issues.act("pctl status", "safe", "previews and environments nobody needs any more"),
                            issues.act("docker network prune --filter until=24h", "changes-state", "removes the networks no running container uses; what is stopped gets its own back when it starts")],
                           subject="networks")]
