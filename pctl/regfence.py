"""The image registry answers root and the intake only (R3-3, B-REGISTRY; docs/threat-model.md).

The registry on this server (Distribution, published on 127.0.0.1:5000 from Docker's default bridge) has no
accounts: whoever opens a TCP connection to it can list every app's repositories, pull every image (the source
and build output of every app, and whatever a build baked in) and push blobs until the disk is full. Deploys pin
images by digest, so a push cannot change what runs; a read crosses every app boundary.

Up to 0.21.0 that was every process on the host with an inet socket: the read-only agent account
(<product>-agent, a login shell), the tunnel's cloudflared and the ingress proxy (both parse what the internet
sends), any other login account. They reached it on 127.0.0.1:5000, or on the container's own address on the
bridge, and so did every container attached to the default bridge.

The fence is an nftables table of its own, loaded before Docker starts (paas-registry-fence.service) and again
by `pctl boot` and `pctl setup --apply`:

  output   a new connection to port 5000 on a loopback address, or out through the default bridge, from any user
           but root and the intake's, is refused with a TCP reset. Docker here runs with "userland-proxy": false,
           so 127.0.0.1:5000 is rewritten to the container's address (DNAT) before this hook sees it, and the
           hook still names the loopback interface as the way out: the loopback rules match on the connection's
           original destination (conntrack), the bridge rule on a connection made to the container's address;
  forward  a new connection routed into the default bridge to port 5000 is dropped. Between two containers on
           the default bridge, "icc": false (docker-daemon.json) already drops everything, and Docker loads
           br_netfilter for it, so this hook sees those frames too.

Root keeps the registry: dockerd's pulls, the docker-proxy, the builder's, importers' and catalog's pushes all run
as uid 0. The intake keeps it for its uploads. What stays (docs/threat-model.md): the intake can still read every
app's images, because the registry has no per-repository accounts (it cannot delete them: the registry refuses
deletes, R11-27, standalone.REGISTRY_ENV); and between Docker starting the registry and
the fence unit, nothing is open, because the unit runs before docker.service.
"""
from __future__ import annotations

import json
import pwd
import subprocess
from pathlib import Path
import safefs  # noqa: E402 - pctl's own module: reads below the broker's trees (R11-12)

TABLE = "paas_registry"
PORT = 5000
INTAKE_USER = "paas-intake"
DAEMON_JSON = Path("/etc/docker/daemon.json")


class FenceError(Exception):
    pass


def bridge_name(daemon_json: Path = DAEMON_JSON) -> str:
    """The default bridge's interface: docker0, or the one daemon.json names with "bridge"."""
    try:
        name = str(safefs.load_json(daemon_json).get("bridge") or "")
    except (OSError, ValueError, AttributeError):
        name = ""
    if name and name != "none" and all(c.isalnum() or c in "-_." for c in name) and len(name) <= 15:
        return name
    return "docker0"


def allowed_uids(intake_user: str = INTAKE_USER) -> list[int]:
    uids = [0]
    try:
        uids.append(pwd.getpwnam(intake_user).pw_uid)
    except KeyError:
        pass
    return sorted(set(uids))


def rules(uids: list[int], bridge: str, port: int = PORT) -> str:
    """The nft script: replaces the table in one transaction (a missing table is created first, so `delete`
    always has something to delete)."""
    if not uids or any(not isinstance(u, int) or u < 0 for u in uids):
        raise FenceError(f"bad uid list {uids!r}")
    who = "{ " + ", ".join(str(u) for u in sorted(set(uids))) + " }"
    deny = f"ct state new meta skuid != {who} counter reject with tcp reset"
    return f"""table inet {TABLE}
delete table inet {TABLE}
table inet {TABLE} {{
  chain output {{
    type filter hook output priority filter - 5; policy accept;
    meta l4proto tcp ct original ip daddr 127.0.0.0/8 ct original proto-dst {port} {deny}
    meta l4proto tcp ct original ip6 daddr ::1 ct original proto-dst {port} {deny}
    oifname "{bridge}" tcp dport {port} {deny}
  }}
  chain forward {{
    type filter hook forward priority filter - 5; policy accept;
    oifname "{bridge}" tcp dport {port} ct state new counter drop
  }}
}}
"""


def _nft(*args: str, script: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(["nft", *args], input=script, capture_output=True, text=True, timeout=30)


def apply(uids: list[int] | None = None, bridge: str | None = None) -> dict:
    """Load the fence (idempotent: the same script replaces what is there). Raises FenceError when nft fails."""
    uids = allowed_uids() if uids is None else uids
    bridge = bridge or bridge_name()
    p = _nft("-f", "-", script=rules(uids, bridge))
    if p.returncode != 0:
        raise FenceError(f"nft refused the registry fence: {(p.stderr or p.stdout).strip()[-300:]}")
    return {"table": TABLE, "uids": uids, "bridge": bridge}


def remove() -> list[str]:
    return [f"inet {TABLE}"] if _nft("delete", "table", "inet", TABLE).returncode == 0 else []


def status(uids: list[int] | None = None, bridge: str | None = None) -> dict:
    """Whether the table is loaded and holds this host's rules (the users and bridge as they are now)."""
    uids = allowed_uids() if uids is None else uids
    bridge = bridge or bridge_name()
    out = {"loaded": False, "current": False, "uids": uids, "bridge": bridge}
    p = _nft("-j", "list", "table", "inet", TABLE)
    if p.returncode != 0:
        err = p.stderr.strip()
        out["why"] = "the registry fence is not loaded" if not err or "No such file" in err else err[-200:]
        return out
    out["loaded"] = True
    try:
        got = shape(json.loads(p.stdout))
    except (ValueError, KeyError, TypeError, AttributeError):
        out["why"] = "nft answered something this check cannot read"
        return out
    out["current"] = got == expected_shape(uids, bridge)
    if not out["current"]:
        out["why"] = "the registry fence is loaded but not for this host's users or bridge: pctl registry-fence apply"
    return out


def _value(v):
    if isinstance(v, dict) and "set" in v:
        return tuple(sorted(v["set"]))
    if isinstance(v, dict) and "prefix" in v:
        return f"{v['prefix']['addr']}/{v['prefix']['len']}"
    return v


def shape(listing: dict) -> list[tuple]:
    """The table's rules as (chain, matches, verdict), counters left out: what `status` compares."""
    rules_ = []
    for x in listing["nftables"]:
        r = x.get("rule")
        if not r:
            continue
        matches, verdict = [], None
        for e in r["expr"]:
            if "match" in e:
                m = e["match"]
                left = m["left"]
                if "payload" in left:
                    key = f"{left['payload']['protocol']}.{left['payload']['field']}"
                elif "ct" in left:
                    ct = left["ct"]
                    key = ".".join(str(x) for x in ("ct", ct.get("dir"), ct.get("family"), ct["key"]) if x)
                    key = key.replace(" ", ".")                 # nft 1.0 writes "ip daddr", others name the family
                else:
                    key = left["meta"]["key"]
                val = _value(m["right"])
                if key == "skuid" and isinstance(val, int):
                    val = (val,)
                matches.append((key, m["op"], val))
            elif "reject" in e:
                verdict = "reject"
            elif "drop" in e:
                verdict = "drop"
        rules_.append((r["chain"], tuple(matches), verdict))
    return rules_


def expected_shape(uids: list[int], bridge: str, port: int = PORT) -> list[tuple]:
    who = ("skuid", "!=", tuple(sorted(set(uids))))
    new = ("ct.state", "in", "new")
    dport = ("tcp.dport", "==", port)
    tcp = ("l4proto", "==", "tcp")
    odport = ("ct.original.proto-dst", "==", port)
    return [("output", (tcp, ("ct.original.ip.daddr", "==", "127.0.0.0/8"), odport, new, who), "reject"),
            ("output", (tcp, ("ct.original.ip6.daddr", "==", "::1"), odport, new, who), "reject"),
            ("output", (("oifname", "==", bridge), dport, new, who), "reject"),
            ("forward", (("oifname", "==", bridge), dport, new), "drop")]


def finding(ctx=None, registry_present: bool | None = None) -> dict | None:
    """For `pctl audit`: a registry with no fence is readable by every account on this server."""
    if registry_present is None:
        p = subprocess.run(["docker", "inspect", "--type", "container", "--format", "{{.State.Running}}", "paas-registry"],
                           capture_output=True, text=True, timeout=30)
        registry_present = p.returncode == 0 and p.stdout.strip() == "true"
    if not registry_present:
        return None
    st = status()
    if st["current"]:
        return None
    return {"severity": "high", "kind": "registry_open",
            "detail": f"{st.get('why') or 'the registry fence is not loaded'}: every account and the default "
                      f"bridge's containers can read every app's images and push blobs (R3-3). "
                      f"Fix: systemctl enable --now paas-registry-fence.service"}
