"""Where an app may go, when its owner says so (`egress = ["api.stripe.com:443", ...]`, docs/egress.md): what such a list may hold, and the rules
that the kernel gets of it. Pure, and shared by root (egress.py) and by the name server (egressdns.py), which runs with the standard library alone.

An address in the list is a rule. A name is not: its addresses change, and the kernel knows none. So the name server that these apps ask tells the
kernel each address before it tells the app (egressdns.py), and what an app did not ask for by a name in its list it does not reach."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from typing import NamedTuple

TABLE = "paas_egress"
SERVER = "169.254.53.53"                    # the name server's address: link-local, so it is this machine's and nobody's network
PORT = 15353                                # where it listens there: a name server of the owner's may have port 53 on every address of this machine
MOST, PORTS_OF_A_NAME = 100, 10             # entries of a list; ports in one with a name (each is an element of a set)
KEEP = 86400                                # seconds that an address stays open after it was last told to somebody: programs remember names for long
REFUSED_KEEP, REFUSED_MOST = 7 * 86400, 256
NAME = re.compile(r"(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])")
ENTRY = re.compile(r"(\S+?):(\d{1,5})(?:-(\d{1,5}))?(?:/(tcp|udp))?")


class Dest(NamedTuple):
    name: str | None                        # "api.example.com"; of "*.example.com" it is ".example.com"
    net: str | None
    low: int
    high: int
    proto: str


def parse(said) -> Dest:
    """ValueError says what is wrong, in words for the owner."""
    m = ENTRY.fullmatch(said.strip().lower()) if isinstance(said, str) and len(said) < 300 else None
    if not m:
        raise ValueError(f"{said!r}: write NAME:PORT, *.NAME:PORT, ADDRESS:PORT or NETWORK/BITS:PORT (a range as 8000-8010, UDP as 53/udp)")
    to, low, high, proto = m[1], int(m[2]), int(m[3] or m[2]), m[4] or "tcp"
    if not 1 <= low <= high <= 65535:
        raise ValueError(f"{said!r}: ports are 1 to 65535, a range begins with the smaller one")
    if re.fullmatch(r"[\d./]+", to):
        try:
            return Dest(None, str(ipaddress.IPv4Network(to)), low, high, proto)
        except ValueError as e:
            raise ValueError(f"{said!r}: {e}") from None
    if ":" in to or to.startswith("["):
        raise ValueError(f"{said!r}: containers have no IPv6 here, so an IPv6 address cannot be reached anyway")
    wild, name = to.startswith("*."), to.removeprefix("*.").removesuffix(".")
    if len(name) > 253 or not NAME.fullmatch(name):
        raise ValueError(f"{said!r}: {to} is no name with a domain (api.example.com, *.example.com)")
    if high - low >= PORTS_OF_A_NAME:
        raise ValueError(f"{said!r}: a name takes at most {PORTS_OF_A_NAME} ports; more of them with an address or a network")
    return Dest("." + name if wild else name, None, low, high, proto)


def violations(said) -> list[str]:
    """Of `egress` in paas.toml: "open", "none", or a list."""
    if said in ("open", "none"):
        return []
    if not isinstance(said, list):
        return [f'egress must be "open", "none" or a list of destinations, not {said!r}']
    out = [f"egress: at most {MOST} destinations, not {len(said)}"] if len(said) > MOST else []
    if not said:
        out.append('egress = []: write "none" for an app that goes nowhere')
    for x in said[:MOST]:
        try:
            parse(x)
        except ValueError as e:
            out.append(f"egress: {e}")
    return out


def of_name(name: str, dests: list[Dest]) -> list[Dest]:
    """The entries that a name falls under."""
    name = name.lower().rstrip(".")
    if not NAME.fullmatch(name):                 # it is asked by whoever is in the container, and goes into a rule as its comment
        return []
    return [d for d in dests if d.name and (name.endswith(d.name) and name != d.name[1:] if d.name[0] == "." else name == d.name)]


def reachable(address: str, dests: list[Dest]) -> bool:
    """What a name may stand for: an address of the internet. One of this server, of a private network or of the provider's own services counts only
    when the list names it: whoever holds a name in the list could point it there."""
    a = ipaddress.ip_address(address)
    return a.is_global and not a.is_multicast or any(d.net and a in ipaddress.ip_network(d.net) for d in dests)


def link(name: str) -> str:
    """The interface of the network `name`, known before Docker makes it: so the rules are there before the first container. It looks like the ones
    that Docker picks, and whatever goes by those (forwarding.py, ufwrules.py) takes it for one."""
    return "br-" + hashlib.sha256(name.encode()).hexdigest()[:12]


def _id(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()[:12]


def element(address: str, proto: str, port: int, name: str = "", left: int = 0) -> str:
    return f"{address} . {proto} . {port}" + (f" timeout {KEEP}s" + (f" expires {left}s" if left else "") + f' comment "{name[:120]}"' if name else "")


def learn(key: str, elements: list[tuple[str, str, int]], name: str) -> str:
    """For nft: these are open from now on, each for the whole time again (an element that is there already keeps its old time, so it goes first)."""
    of = f"inet {TABLE} named_{_id(key)}"
    plain, timed = (", ".join(element(*e, *x) for e in elements) for x in ((), (name,)))
    return f"add element {of} {{ {plain} }}\ndelete element {of} {{ {plain} }}\nadd element {of} {{ {timed} }}\n"


def script(envs: dict[str, dict], had: dict[str, dict] | None = None) -> str:
    """For nft: the table is replaced in one transaction. `envs`: {app/env: {"links": [interface], "to": [entry], "try": bool}}; `had`: what the table before
    had (`held`): the addresses of names stay open where the list still has the name, and what was refused stays known."""
    out = f"table inet {TABLE}\ndelete table inet {TABLE}\n"                          # a missing one is made first: `delete` needs one
    if not envs:
        return out
    out += f"table inet {TABLE} {{\n"
    ways = ""
    for key, e in sorted(envs.items()):
        i, dests, links = _id(key), [parse(x) for x in e["to"]], ", ".join(f'"{x}"' for x in sorted(e["links"]))
        old = (had or {}).get(i) or {"named": [], "refused": []}
        gone = [f"{a} . {proto} . {port} timeout {REFUSED_KEEP}s expires {max(1, REFUSED_KEEP - ago)}s" for a, proto, port, ago in old["refused"]]
        have = [element(*x) for x in old["named"] if any(d.proto == x[1] and d.low <= x[2] <= d.high for d in of_name(x[3], dests))]
        out += (f"  set named_{i} {{\n    type ipv4_addr . inet_proto . inet_service\n    flags timeout\n    size 16384\n"
                + (f"    elements = {{ {', '.join(have)} }}\n" if have else "") + "  }\n"
                f"  set refused_{i} {{\n    type ipv4_addr . inet_proto . inet_service\n    flags dynamic,timeout\n    size {REFUSED_MOST}\n    timeout {REFUSED_KEEP}s\n"
                + (f"    elements = {{ {', '.join(gone)} }}\n" if gone else "") + "  }\n"
                f"  chain to_{i} {{\n    oifname {{ {links} }} accept\n    ct state established,related accept\n")
        for d in dict.fromkeys(dests):
            if d.net:
                out += f"    ip daddr {d.net} {d.proto} dport {d.low if d.low == d.high else f'{d.low}-{d.high}'} accept\n"
        out += (f"    ip daddr . meta l4proto . th dport @named_{i} accept\n    update @refused_{i} {{ ip daddr . meta l4proto . th dport }}\n"
                + ("    accept\n" if e.get("try") else "    meta l4proto tcp reject with tcp reset\n    reject with icmpx type admin-prohibited\n") + "  }\n")
        ways += f"    iifname {{ {links} }} jump to_{i}\n"
    out += (f"  chain names {{\n    type nat hook prerouting priority dstnat; policy accept;\n"
            f"    ip daddr {SERVER} meta l4proto {{ tcp, udp }} th dport 53 dnat ip to {SERVER}:{PORT}\n  }}\n")
    return out + "  chain forward {\n    type filter hook forward priority filter - 5; policy accept;\n" + ways + "  }\n}\n"


def held(listing: str) -> dict[str, dict]:
    """What the kernel has, from `nft -j list table`: {id: {"named": [(address, proto, port, name, seconds left)], "refused": [(address, proto, port, seconds
    ago)], "links": [...], "whole": bool}}. ValueError: nft said something else."""
    out: dict[str, dict] = {}
    asked = False
    try:
        for x in json.loads(listing)["nftables"]:
            s, r = x.get("set"), x.get("rule")
            if s and s["name"].startswith(("named_", "refused_")):
                kind, i = s["name"].split("_", 1)
                mine = out.setdefault(i, {"named": [], "refused": [], "links": [], "whole": False})
                for e in s.get("elem") or []:
                    e = e["elem"] if isinstance(e, dict) and "elem" in e else {"val": e}
                    addr, proto, port = e["val"]["concat"]
                    mine[kind].append((addr, proto, int(port), e.get("comment") or "", int(e.get("expires") or 0)) if kind == "named" else
                                      (addr, proto, int(port), REFUSED_KEEP - int(e.get("expires") or REFUSED_KEEP)))
            elif r and r["chain"] == "forward":
                links = r["expr"][0]["match"]["right"]
                i = r["expr"][-1]["jump"]["target"].removeprefix("to_")
                out.setdefault(i, {"named": [], "refused": [], "links": [], "whole": False})["links"] = sorted(links["set"] if isinstance(links, dict) else [links])
            elif r and r["chain"] == "names":
                asked = "dnat" in r["expr"][-1]
            elif r and r["chain"].startswith("to_"):                     # the last line of its chain is what refuses, or lets go in a try
                out.setdefault(r["chain"][3:], {"named": [], "refused": [], "links": [], "whole": False})["whole"] = bool({"reject", "accept"} & {k for k in r["expr"][-1]})
    except (KeyError, TypeError, IndexError, AttributeError) as e:
        raise ValueError(f"nft says something that is not understood: {e!r}") from None
    return {i: {**e, "whole": e["whole"] and asked} for i, e in out.items()}


def ident(key: str) -> str:
    return _id(key)
