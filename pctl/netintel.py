"""Network intelligence: what this host's network really is, per address family, and whether it is safe.

Questions it answers, deterministically and without any external service:
* Which interface carries traffic for each family (never assumed to be eth0)? Which addresses, which
  default route, is the gateway answering neighbour discovery?
* Does the firewall treat IPv4 and IPv6 the same? A port opened for one family only, or IPv6 left
  unfiltered while the host has a global IPv6 address, is the classic dual-stack hole.
* Which listening sockets can actually be reached from the internet, per family (bound address x firewall)?
* Can Docker hand containers IPv6 (and so bypass the host firewall the way published IPv4 ports do)?
* With probe=True (bounded, a few seconds): per family, gateway reachability, DNS through each resolver,
  an HTTPS handshake, the source address the kernel picks, and whether full-size (1500-byte) packets
  pass with don't-fragment set (path-MTU black holes break TLS and git in ways that look like hangs).

An IPv4-only host is a complete, healthy configuration here: IPv6 checks only apply when the host has a
global IPv6 address. Stdlib plus iproute2, ss, ufw, ping.
"""
from __future__ import annotations

import contextlib
import ipaddress
import json
import random
import re
import socket
import ssl
import struct
import subprocess
import time
from words import plural
import safefs  # noqa: E402 - pctl's own module: reads below the broker's trees
import ufwrules

FAMILIES = {"4": socket.AF_INET, "6": socket.AF_INET6}
PROBE_HOST = "www.cloudflare.com"       # anycast, dual-stack, answers HTTPS everywhere
PROBE_ADDR = {"4": "1.1.1.1", "6": "2606:4700:4700::1111"}
FULL_PAYLOAD = {"4": 1472, "6": 1452}   # 1500-byte packets: MTU - IP header - ICMP header


def _run(cmd: list[str], timeout: float = 10) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as e:
        return subprocess.CompletedProcess(cmd, 127, "", str(e))


def _ipj(*args: str) -> list:
    r = _run(["ip", "-j", *args])
    try:
        return json.loads(r.stdout or "[]")
    except ValueError:
        return []


# --------------------------------------------------------------------------- pure helpers (unit-tested)

def is_global(addr: str) -> bool:
    try:
        a = ipaddress.ip_address(addr.split("%")[0])
    except ValueError:
        return False
    return a.is_global and not (a.version == 6 and a.is_site_local)     # fec0::/10 is deprecated site-local


def is_usable(addr: str) -> bool:
    """An address the host can talk to the world from, directly (global) or through NAT (private):
    not loopback, link-local, multicast or unspecified."""
    try:
        a = ipaddress.ip_address(addr.split("%")[0])
    except ValueError:
        return False
    return not (a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified)


def firewall_parity(ufw: dict) -> list[dict]:
    """Rules that exist for one family only although they are family-neutral ('Anywhere' source).
    Rules with an explicit IPv4 or IPv6 source are family-specific by nature and never a gap."""
    def neutral(r):
        return r["from"] == "Anywhere"
    keys = {f: {(r["to"], r["action"], r["direction"]) for r in ufw["rules"] if r["family"] == f and neutral(r)} for f in ("4", "6")}
    gaps = []
    for f, other in (("4", "6"), ("6", "4")):
        for to, action, direction in sorted(keys[f] - keys[other]):
            gaps.append({"rule": f"{action} {direction} {to}", "only": f, "missing": other})
    return gaps


def parse_listeners(ss_out: str, proto: str) -> list[dict]:
    """`ss -H -ln[t|u]p` lines -> [{"proto", "addr", "port", "families", "process"}]."""
    rows = []
    for line in ss_out.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        local = parts[3]
        addr, _, port = local.rpartition(":")
        if not port.isdigit():
            continue
        addr = addr.strip("[]").split("%")[0]
        proc = (re.search(r'users:\(\("([^"]+)"', line) or [None, None])[1]
        if addr in ("*",):
            fams = ["4", "6"]                          # dual-stack socket
        elif addr in ("0.0.0.0",):
            fams = ["4"]
        elif addr == "::":
            fams = ["6"]
        else:
            try:
                a = ipaddress.ip_address(addr)
            except ValueError:
                continue
            if a.is_loopback or a.is_link_local:
                continue
            fams = ["4" if a.version == 4 else "6"]
        rows.append({"proto": proto, "addr": addr, "port": int(port), "families": fams, "process": proc})
    return rows


def exposure(listeners: list[dict], ufw: dict, ufw_v6_enabled: bool, families_up: set[str]) -> list[dict]:
    """Per listener and family: reachable from the internet = bound for that family AND the host has a
    global address of that family AND (no firewall for that family OR the firewall allows the port)."""
    out = []
    for l in listeners:
        reach = []
        for fam in l["families"]:
            if fam not in families_up:
                continue
            filtered = ufw["active"] and (fam == "4" or ufw_v6_enabled)
            if not filtered or ufwrules.lets_in(ufw, l["proto"], l["port"], fam):
                reach.append(fam)
        out.append({**l, "reachable": reach})
    return out


def dns_query(server: str, name: str, qtype: int = 1, timeout: float = 2.0) -> dict:
    """One UDP DNS query straight to `server` (so each resolver and each family is tested on its own)."""
    qid = random.randint(0, 0xFFFF)
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + b"".join(
        bytes([len(p)]) + p.encode() for p in name.rstrip(".").split(".")) + b"\0" + struct.pack(">HH", qtype, 1)
    fam = socket.AF_INET6 if ":" in server else socket.AF_INET
    t0 = time.monotonic()
    with socket.socket(fam, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        try:
            s.sendto(q, (server, 53))
            data, _ = s.recvfrom(4096)
        except OSError as e:
            return {"server": server, "ok": False, "error": type(e).__name__}
    rid, flags, _qd, an = struct.unpack(">HHHH", data[:8])
    ok = rid == qid and flags & 0x000F == 0 and an > 0
    return {"server": server, "ok": ok, "answers": an, "rcode": flags & 0x000F, "ms": round((time.monotonic() - t0) * 1000, 1)}


# --------------------------------------------------------------------------- snapshot (read-only)

def _routes(fam: str) -> list:
    return _ipj(f"-{fam}", "route", "show", "table", "main")


def gateway_state(fam: str, dev: str, gw: str, ipj=None, run=None) -> dict:
    """The kernel's neighbour state for the gateway, verified before it is believed. A cached FAILED or
    INCOMPLETE entry is often left over from one missed probe and the next packet re-resolves it; so one
    ping (which forces fresh neighbour discovery) is sent and the state read again. Only a gateway that
    still does not answer is reported."""
    ipj, run = ipj or _ipj, run or _run

    def read() -> tuple[str, str | None]:
        n = next((x for x in ipj(f"-{fam}", "neigh", "show", "dev", dev) if x.get("dst") == gw), None)
        return ((n.get("state") or ["UNKNOWN"])[0] if n else "NONE"), (n or {}).get("lladdr")
    state, lladdr = read()
    out = {"state": state, "lladdr": lladdr}
    if state in ("FAILED", "INCOMPLETE"):
        run(["ping", f"-{fam}", "-c", "1", "-W", "1", "-q", gw], timeout=3)
        out["state"], out["lladdr"] = read()
        out["cached_state"] = state                 # what the cache said before the re-check
    return out


LINKS = "/run/systemd/netif/links"           # systemd-networkd's word on which file an interface was set up from


def planned_route(fam: str, dev: str) -> dict | None:
    """The default route that this interface's own configuration asks for, asked when the kernel has none: {"file", "via"}, `via`
    None when it asks for none. None: nobody to ask (another program sets the interface up), so nothing is said of it."""
    link = dict(re.findall(r'^(NETWORK_FILE(?:_DROPINS)?)="?([^"\n]*)"?$', _read(f"{LINKS}/{_read(f'/sys/class/net/{dev}/ifindex').strip()}"), re.M))
    first = link.get("NETWORK_FILE")
    text = "\n".join(_read(f) for f in [first, *(link.get("NETWORK_FILE_DROPINS") or "").split(":")] if f)
    if not first or not text.strip():
        return None
    ways = []
    for section in re.split(r"^(?=\[)", text, flags=re.M):
        s = dict(ln.partition("=")[::2] for ln in section.splitlines() if "=" in ln)
        gw = s.get("Gateway", "").strip()
        if section.startswith(("[Route]", "[Network]")) and (":" in gw) == (fam == "6") and _valid(gw) \
                and (section.startswith("[Network]") or s.get("Destination", "").strip() in ("", "::/0", "0.0.0.0/0")):
            ways.append(gw)
    return {"file": first, "via": next(iter(ways), None)}


def lone_neighbour(routes: list, dev: str, own: set[str]) -> str | None:
    """The one other machine that this interface has a route to by itself. That is how a gateway outside of the address's own prefix is made reachable, so
    where the route through it is missing it is very likely the gateway: what the owner's server had left of its IPv6 configuration (R15-89)."""
    seen = {a for r in routes if r.get("dev") == dev and not r.get("gateway") and r.get("protocol") != "kernel"
            and (a := str(r.get("dst", "")).removesuffix("/128").removesuffix("/32")) not in own and is_usable(a)}
    return seen.pop() if len(seen) == 1 else None


def snapshot() -> dict:
    """Read-only facts about the host network, per family. Cheap (< 100 ms)."""
    links = {l["ifname"]: l for l in _ipj("link", "show")}
    addrs = _ipj("addr", "show")
    fams: dict = {}
    for fam in ("4", "6"):
        routes = _routes(fam)
        default = next((r for r in routes if r.get("dst") == "default"), None)
        dev = default.get("dev") if default else None
        usable = []
        for a in addrs:
            if a.get("ifname") == "lo" or str(a.get("ifname", "")).startswith(("docker", "br-", "veth")):
                continue
            for ai in a.get("addr_info", []):
                if ai.get("family") == ("inet" if fam == "4" else "inet6") and is_usable(ai.get("local", "")):
                    usable.append({"dev": a["ifname"], "addr": ai["local"], "prefixlen": ai.get("prefixlen"),
                                   "global": is_global(ai["local"])})
        uplink_addrs = [g for g in usable if g["dev"] == dev] if dev else [g for g in usable if g["global"]]
        # global first: the address the world sees; private ones mean the provider translates (NAT)
        uplink_addrs.sort(key=lambda g: not g["global"])
        info = {"addresses": uplink_addrs, "uplink": dev, "default_route": None, "gateway": None,
                "nat": bool(uplink_addrs) and not any(g["global"] for g in uplink_addrs)}
        if default:
            gw = default.get("gateway")
            info["default_route"] = {"via": gw, "dev": dev, "onlink": "onlink" in default.get("flags", []),
                                     "proto": default.get("protocol")}
            if gw:
                host_route = any(r.get("dst") in (gw, f"{gw}/{32 if fam == '4' else 128}") and not r.get("gateway") for r in routes)   # IPv6 routes carry no scope
                covered = any(_in_prefix(gw, f"{g['addr']}/{g['prefixlen']}") for g in uplink_addrs)
                info["gateway"] = {"addr": gw, "host_route": host_route, "inside_prefix": covered,
                                   **gateway_state(fam, dev, gw)}
        info["on_link_prefixes"] = sorted({r["dst"] for r in routes if r.get("protocol") == "kernel" and r.get("dev") == dev
                                           and r.get("dst", "").count("/") and not r["dst"].startswith(("fe80", "169.254"))})
        info["mtu"] = links.get(dev, {}).get("mtu") if dev else None
        info["up"] = bool(uplink_addrs and default)
        if uplink_addrs and not default:
            info["planned"] = planned_route(fam, uplink_addrs[0]["dev"])
            info["near"] = lone_neighbour(routes, uplink_addrs[0]["dev"], {g["addr"] for g in usable})
        fams[fam] = info
    up = {f for f, i in fams.items() if i["up"]}
    ufw = ufwrules.read(_run(ufwrules.ASK).stdout)
    v6_enabled = _ufw_ipv6_enabled()
    policy6 = _run(["ip6tables", "-S", "INPUT"]).stdout.splitlines()[:1]
    l4 = parse_listeners(_run(["ss", "-H", "-lntp"]).stdout, "tcp") + parse_listeners(_run(["ss", "-H", "-lnup"]).stdout, "udp")
    exp = exposure(l4, ufw, v6_enabled, up)
    resolvers = [l.split()[1] for l in _read("/etc/resolv.conf").splitlines() if l.startswith("nameserver") and len(l.split()) > 1]
    return {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "families": fams, "stack": _stack_name(up),
            "firewall": {"ufw_active": ufw["active"], "ipv6_filtered": v6_enabled, "ip6tables_input": policy6[0] if policy6 else None,
                         "rules": ufw["rules"], "parity_gaps": firewall_parity(ufw)},
            "exposure": [e for e in exp if e["reachable"]], "listeners_public_bound": len(exp),
            "resolvers": resolvers, "docker": _docker_ipv6()}


def _stack_name(up: set[str]) -> str:
    return {frozenset({"4", "6"}): "dual-stack", frozenset({"4"}): "IPv4-only", frozenset({"6"}): "IPv6-only"}.get(frozenset(up), "offline")


def _valid(addr: str) -> bool:
    try:
        return bool(ipaddress.ip_address(addr))
    except ValueError:
        return False


def _in_prefix(addr: str, cidr: str) -> bool:
    try:
        return ipaddress.ip_address(addr) in ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return False


def _read(path: str) -> str:
    try:
        with safefs.ropen(path) as f:
            return f.read()
    except OSError:
        return ""


def _ufw_ipv6_enabled() -> bool:
    return bool(re.search(r"^IPV6=yes", _read("/etc/default/ufw"), re.M))


def _docker_ipv6() -> dict:
    daemon = {}
    try:
        daemon = json.loads(_read("/etc/docker/daemon.json") or "{}")
    except ValueError:
        pass
    nets = _run(["docker", "network", "ls", "-q"]).stdout.split()
    v6nets = []
    if nets:
        for line in _run(["docker", "network", "inspect", "-f", "{{.Name}} {{.EnableIPv6}}", *nets]).stdout.splitlines():
            name, _, en = line.partition(" ")
            if en.strip() == "true":
                v6nets.append(name)
    return {"daemon_ipv6": bool(daemon.get("ipv6")), "ip6tables": daemon.get("ip6tables"), "ipv6_networks": v6nets}


# --------------------------------------------------------------------------- probes (bounded, active)

def probe(snap: dict | None = None) -> dict:
    """Active checks per family that is up. ~2-6 s total. Never sends anything identifying."""
    snap = snap or snapshot()
    out = {}
    for fam, info in snap["families"].items():
        if not info["up"]:
            continue
        r: dict = {}
        gw = (info.get("gateway") or {}).get("addr")
        if gw:
            p = _run(["ping", f"-{fam}", "-c", "2", "-i", "0.3", "-W", "1", "-q", gw], timeout=5)
            r["gateway_ping"] = _ping_summary(p.stdout)
        route = _ipj(f"-{fam}", "route", "get", PROBE_ADDR[fam])
        r["source_address"] = (route[0].get("prefsrc") if route else None)
        r["source_is_global"] = bool(r["source_address"] and is_global(r["source_address"]))
        r["dns"] = [dns_query(s, PROBE_HOST, 28 if fam == "6" else 1) for s in snap["resolvers"]
                    if (":" in s) == (fam == "6")][:3]
        r["https"] = _https(fam)
        if not r["https"]["ok"]:                 # one lost packet is no outage
            time.sleep(2)
            r["https"] = _https(fam)
        full = _run(["ping", f"-{fam}", "-M", "do", "-s", str(FULL_PAYLOAD[fam]), "-c", "2", "-i", "0.3", "-W", "2", "-q",
                     PROBE_ADDR[fam]], timeout=6)
        r["full_size_packets"] = _ping_summary(full.stdout) | ({"error": full.stderr.strip()[-120:]} if full.returncode and full.stderr else {})
        out[fam] = r
    return {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "families": out, "dependencies": dependency_families()}


DEPENDENCIES = {   # what a typical installation talks to, and why
    "github.com": "GitOps source and deploy keys", "ghcr.io": "container images (GHCR)",
    "registry-1.docker.io": "container images (Docker Hub)", "r2.cloudflarestorage.com": "off-site backups (R2)",
    "api.cloudflare.com": "tunnel, DNS and Access management",
}


def os_mirror(os_release: str = "/etc/os-release") -> str:
    """Where this system's updates come from: Debian's mirror network on Debian, Ubuntu's archive otherwise."""
    with contextlib.suppress(OSError):
        with safefs.ropen(os_release) as f:
            ids = {k: v.strip('"') for k, _, v in (ln.partition("=") for ln in f.read().splitlines())}
        if ids.get("ID") == "debian":
            return "deb.debian.org"
    return "archive.ubuntu.com"


DEPENDENCIES[os_mirror()] = "OS updates"


def dependency_families() -> list[dict]:
    """Which address families each dependency publishes. A dependency without AAAA records is unreachable
    from an IPv6-only host (without NAT64): this is why IPv4 stays the required family."""
    rows = []
    for host, why in DEPENDENCIES.items():
        fams = set()
        for fam, af in FAMILIES.items():
            try:
                if socket.getaddrinfo(host, 443, af, socket.SOCK_STREAM):
                    fams.add(fam)
            except OSError:
                pass
        rows.append({"host": host, "why": why, "families": sorted(fams)})
    return rows


def _ping_summary(text: str) -> dict:
    m = re.search(r"\b(\d+) packets transmitted, (\d+) received", text)
    rtt = re.search(r"= ([\d.]+)/([\d.]+)/([\d.]+)", text)
    res = {"sent": int(m.group(1)), "received": int(m.group(2))} if m else {"sent": 0, "received": 0}
    if rtt:
        res["avg_ms"] = float(rtt.group(2))
    res["ok"] = res["received"] > 0
    return res


def _https(fam: str, timeout: float = 4.0) -> dict:
    try:
        infos = socket.getaddrinfo(PROBE_HOST, 443, FAMILIES[fam], socket.SOCK_STREAM)
        if not infos:
            return {"ok": False, "error": "no address"}
        t0 = time.monotonic()                          # connect and handshake only, name lookup excluded
        with socket.create_connection(infos[0][4][:2], timeout=timeout) as raw:
            tcp = time.monotonic()
            ctx = ssl.create_default_context()
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            with ctx.wrap_socket(raw, server_hostname=PROBE_HOST) as tls:
                return {"ok": True, "peer": infos[0][4][0], "tcp_ms": round((tcp - t0) * 1000, 1),
                        "tls_ms": round((time.monotonic() - t0) * 1000, 1), "tls": tls.version()}
    except (OSError, ssl.SSLError) as e:
        return {"ok": False, "error": f"{type(e).__name__}: {str(e)[:80]}"}


# --------------------------------------------------------------------------- findings (doctor)

def _no_route(fam: str, i: dict, other: bool, visitors: bool) -> dict:
    """An address and no way out of its family. Measured on Ubuntu 24.04 (kernel 6.8): connect() is refused at once (ENETUNREACH, 2 ms)
    and getaddrinfo() puts the other family first, so nothing waits. Until R15-84 this said that programs wait for timeouts, which is what
    a gateway that is silent does to them, and was mailed every day. Without IPv4 it is another matter: GitHub and GHCR have nothing else."""
    a, plan, was = i["addresses"][0], i.get("planned"), i.get("was") or {}
    harmless = fam == "6" and other and not visitors
    said = [f"{a['addr']} is configured and the kernel has no default route for IPv{fam}: this server reaches nothing over IPv{fam}, and who calls it there gets no answer"]
    if fam == "6" and other:
        said.append("programs are told so at once and use IPv4: nothing of the platform waits for it" if harmless
                    else "a site whose AAAA record names this server keeps visitors with IPv6 waiting")
    if plan:
        said.append(f"{plan['file']} asks for {'one by ' + plan['via'] if plan['via'] else 'none'}")
    old = was.get("via") if _valid(str(was.get("via"))) else None
    if old:
        said.append(f"until {was.get('until')} it was by {old}")
    form = "docs/network.md has the form, and how to apply it with a way back"
    gw, near = (plan or {}).get("via") or old, i.get("near") if _valid(str(i.get("near"))) else None
    if near and not gw:
        said.append(f"{a['dev']} has a route to one other address by itself, {near}: a gateway outside of this address's own prefix is set up like that")
    if near and not gw:
        gw, todo = near, f"compare {near} with the IPv{fam} gateway in the provider's panel. The command changes this family only and lasts until the next start: write it into the interface's configuration too ({form})"
    elif not gw:
        todo = f"take the IPv{fam} gateway from the provider's panel and write it into the interface's configuration ({form})"
    elif plan and plan["via"]:
        todo = "it changes this family only, and the configuration has it: it is there after the next start too"
    else:
        todo = f"it changes this family only and lasts until the next start: write it into the interface's configuration too ({form})"
    return {"severity": "medium" if harmless else "high", "kind": "no_default_route", "title": f"IPv{fam} address without a default route",
            "detail": "; ".join(said), "next": todo + ("; or remove the address, when nothing needs IPv6" if fam == "6" else ""),
            **({"command": f"sudo ip -{fam} route replace default via {gw} dev {a['dev']} onlink"} if gw else {})}


def findings(snap: dict, pr: dict | None = None, allowed_ports: set[int] | None = None,
             managed: set[tuple[str, int]] | None = None) -> list[dict]:
    """Observation, why it matters, next step. Empty on a healthy IPv4-only or dual-stack host."""
    out = []
    fams, fw = snap["families"], snap["firewall"]
    v6 = fams.get("6", {})
    if v6.get("addresses") and fw["ufw_active"] and not fw["ipv6_filtered"]:
        out.append({"severity": "critical", "kind": "ipv6_unfiltered",
                    "title": "IPv6 traffic bypasses the firewall",
                    "detail": f"the host has {v6['addresses'][0]['addr']} but ufw has IPV6=no: every IPv6 listener is reachable",
                    "next": "set IPV6=yes in /etc/default/ufw, then `ufw reload` (rules are recreated for both families)"})
    for g in fw["parity_gaps"]:
        if g["missing"] in {f for f, i in fams.items() if i["up"]}:
            out.append({"severity": "medium", "kind": "firewall_parity",
                        "title": f"Firewall differs between IPv4 and IPv6: {g['rule']}",
                        "detail": f"the rule exists for IPv{g['only']} only",
                        "next": "add the same rule for the other family, or remove it if it is not needed"})
    allowed = allowed_ports or set()
    for e in snap["exposure"]:
        if (e["proto"], e["port"]) in (managed or set()):
            continue                         # opened on purpose by the platform (private access endpoint)
        if e["port"] not in allowed and not (e["proto"] == "udp" and e["port"] in (68, 546)):
            out.append({"severity": "high", "kind": "exposed_listener",
                        "title": f"{e['process'] or e['proto']} {e['port']}/{e['proto']} is reachable over IPv{' and IPv'.join(e['reachable'])}",
                        "detail": f"bound to {e['addr'] or '*'}; not in allowed_public_ports",
                        "next": "bind it to loopback or a private address, or allow it explicitly in platform.toml"})
    for fam, i in fams.items():
        if i["addresses"] and not i["default_route"]:
            out.append(_no_route(fam, i, any(o["up"] for f, o in fams.items() if f != fam), ("tcp", 443) in (managed or set())))
        gw = i.get("gateway") or {}
        if i["up"] and gw.get("state") in ("FAILED", "INCOMPLETE"):
            out.append({"severity": "high", "kind": "gateway_unreachable", "title": f"IPv{fam} gateway does not answer neighbour discovery",
                        "detail": f"{gw['addr']} is {gw['state']}: outbound IPv{fam} is broken while the route still says it works",
                        "next": "check the gateway address with the provider; until fixed, remove the default route for this family"})
    d = snap["docker"]
    if d["ipv6_networks"] and v6.get("up"):
        out.append({"severity": "medium", "kind": "docker_ipv6",
                    "title": f"Docker networks with IPv6: {', '.join(d['ipv6_networks'][:3])}",
                    "detail": "containers get IPv6 addresses; published ports and container egress then bypass ufw for IPv6 as they do for IPv4",
                    "next": "keep app networks IPv4-only unless an app needs IPv6 egress; the platform's edge is the Cloudflare Tunnel"})
    for fam, r in ((pr or {}).get("families") or {}).items():
        other = "6" if fam == "4" else "4"
        other_ok = ((pr["families"].get(other) or {}).get("https") or {}).get("ok")
        if not (r.get("https") or {}).get("ok"):
            sev, why = "high" if other_ok else "critical", (r.get("https") or {}).get("error", "")
            out.append({"severity": sev, "kind": "egress_broken", "title": f"Outbound HTTPS over IPv{fam} fails", "detail": why,
                        "next": f"{PROBE_HOST} did not resolve: look at the nameservers (resolvectl status)" if why.startswith("gaierror") else
                                f"programs that try IPv{fam} first (apt, git, docker pulls) stall or fail; fix the route or what filters it"
                                + (", or remove the address" if other_ok else "")})
        if r.get("dns") and not any(x["ok"] for x in r["dns"]):
            out.append({"severity": "medium", "kind": "dns_unreachable", "title": f"No IPv{fam} resolver answers",
                        "detail": ", ".join(x["server"] for x in r["dns"]),
                        "next": "replace the IPv{0} nameservers in the network configuration".format(fam)})
        fs = r.get("full_size_packets") or {}
        if (r.get("https") or {}).get("ok") and not fs.get("ok"):
            out.append({"severity": "medium", "kind": "pmtu", "title": f"Full-size IPv{fam} packets do not pass",
                        "detail": fs.get("error") or "1500-byte packets with don't-fragment set were lost (path-MTU black hole?)",
                        "next": "large transfers (TLS, git, image pulls) may hang: check that ICMP 'packet too big' is not filtered"})
        if r.get("source_address") and not r.get("source_is_global") and not (fams.get(fam) or {}).get("nat"):
            out.append({"severity": "medium", "kind": "source_address", "title": f"IPv{fam} traffic leaves from a non-global address",
                        "detail": r["source_address"], "next": "check address configuration and preferred lifetimes"})
    return out


def summary(snap: dict) -> str:
    lines = [f"network: {snap['stack']}"]
    for fam, i in snap["families"].items():
        if not i["addresses"] and not i["default_route"]:
            lines.append(f"  IPv{fam}: not configured")
            continue
        a = (", ".join(f"{x['addr']}/{x['prefixlen']}" for x in i["addresses"]) or "no address") + (" (private: behind NAT)" if i.get("nat") else "")
        gw = i.get("gateway") or {}
        gtxt = f"via {gw.get('addr')} ({gw.get('state', '?').lower()}{', host route' if gw.get('host_route') else ''}{', on-link' if (i['default_route'] or {}).get('onlink') else ''})" if gw else "no default route"
        lines.append(f"  IPv{fam}: {a} on {i['uplink'] or '?'} {gtxt}")
    fw = snap["firewall"]
    lines.append(f"  firewall: ufw {'active' if fw['ufw_active'] else 'inactive'}, IPv6 {'filtered' if fw['ipv6_filtered'] else 'NOT filtered'}, "
                 + plural(len(fw['parity_gaps']), "parity gap"))
    for e in snap["exposure"]:
        lines.append(f"  reachable: {e['port']}/{e['proto']} ({e['process'] or '?'}) over IPv{' + IPv'.join(e['reachable'])}")
    return "\n".join(lines)


def dependency_summary(deps: list[dict]) -> str:
    v4only = [d["host"] for d in deps if d["families"] == ["4"]]
    gone = [d["host"] for d in deps if not d["families"]]
    out = []
    if v4only:
        out.append("  IPv4-only dependencies (an IPv6-only host could not reach them): " + ", ".join(v4only))
    if gone:
        out.append("  dependencies that do not resolve: " + ", ".join(gone))
    return "\n".join(out)


if __name__ == "__main__":  # manual inspection: python3 netintel.py [--probe]
    import sys
    s = snapshot()
    print(summary(s))
    if "--probe" in sys.argv:
        print(json.dumps(probe(s), indent=2))
    print(json.dumps(findings(s, probe(s) if "--probe" in sys.argv else None, {22}), indent=2))
