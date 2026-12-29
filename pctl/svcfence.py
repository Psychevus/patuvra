"""Apps that use one data service stay strangers to each other in its network (docs/threat-model.md).

A data service has a network of its own, and every container of every app that is bound to it is in it: that is how an app gets to its
database. Docker lets the containers of one network talk to each other on every port. Up to 0.26 each of those apps reached all the others
there, past the proxy: one that only its owner may open, the cache without a password that an app keeps for itself, production from its
staging, also from an environment that is sealed (R14-256).

The fence is an nftables table of its own in the `bridge` family, where all that one container of a network sends to another one comes by,
whatever the server's settings for bridges are. In the networks of the data services it lets through
  - what goes to a service or comes from it: its engine, and the parts of a Supabase plane, have fixed addresses there;
  - what the containers of one environment send each other: copies that find one another by the database may have written down this address.
Everything else in them is dropped. An address that is not known yet is a stranger's: the container that has just got it reaches the service
at once, and its own app there within a second (paas-routes.service asks at every start of a container; the watchdog does every 30 seconds).

It is loaded before Docker starts (paas-registry-fence.service), with the networks alone, and again whenever a service, an environment or
an address came or went (transitions.refresh_live)."""
from __future__ import annotations

import ipaddress
import json
import subprocess

import composefile

TABLE = "paas_services"
LOADED = "service-fence.json"             # in /run, as the table is: what was loaded last, and why the last try failed
OPEN = "containers of different apps reach each other through the network of a data service that both use"


class _Rules(tuple):
    """(networks, addresses of the services, pairs that may meet), each a sorted list of words nft reads."""


def _addresses(svc: dict) -> set[str]:
    import services
    import svcrevive
    return {str(ipaddress.ip_address(a)) for a in svcrevive.parts(services, svc).values() if a}


def wanted(p, ctx, docker: bool = True) -> _Rules:
    """`docker` False: Docker is not to be asked, because it starts only after this (it would be waited for)."""
    import services
    svcs = {s["network"]: s for s in services.all_services(ctx)}
    known = {a for s in svcs.values() for a in _addresses(s)}
    there: dict[tuple, set[str]] = {}
    for c in p.containers(["paas.managed=true"], jobs=True) if docker and svcs else ():
        lb = (c.get("Config") or {}).get("Labels") or {}
        for net, at in ((c.get("NetworkSettings") or {}).get("Networks") or {}).items():
            if net in svcs and (at or {}).get("IPAddress"):
                there.setdefault((net, lb.get("paas.app"), lb.get("paas.env")), set()).add(str(ipaddress.ip_address(at["IPAddress"])))
    known -= {a for own in there.values() for a in own}            # an app's container can have one while that part is away (making.way)
    return _Rules((sorted({str(ipaddress.ip_network(s["subnet"])) for s in svcs.values()}), sorted(known),
                   sorted(f"{a} . {b}" for own in there.values() for a in own for b in own if a != b)))


def script(rules: _Rules) -> str:
    """For nft: the table is replaced in one transaction. Without a data service there is none."""
    networks, service, same = rules

    def named(name: str, kind: str, words: list[str]) -> str:
        return f"  set {name} {{ type {kind}; " + (f"elements = {{ {', '.join(words)} }}; " if words else "") + "}\n"
    gone = f"table bridge {TABLE}\ndelete table bridge {TABLE}\n"             # a missing one is made first: `delete` needs one
    return gone if not networks else (
        f"{gone}table bridge {TABLE} {{\n" + named("networks", "ipv4_addr; flags interval", networks) + named("service", "ipv4_addr", service)
        + named("same_app", "ipv4_addr . ipv4_addr", same)
        + "  chain forward {\n    type filter hook forward priority filter; policy accept;\n    ip saddr @service accept\n    ip daddr @service accept\n"
          "    ip saddr . ip daddr @same_app accept\n    ip saddr @networks counter drop\n    ip daddr @networks counter drop\n  }\n}\n")


def keep(p, ctx, docker: bool = True, again: bool = False) -> bool:
    """Loads it when it is to be another than the one that was loaded last. `again`: also when it is the same, because the kernel may have
    lost it. False: it could not be, which is an event, and a finding of the audit; it never keeps an app from running."""
    f = ctx.run / LOADED
    try:
        with p.flocked(ctx.run / f"{LOADED}.lock"):                             # what is asked last is loaded last
            was = p.read_json(f, {}) or {}
            now = wanted(p, ctx, docker)
            if not was and not now[0] or not again and was.get("rules") == list(now) and not was.get("error"):
                return True
            r = p.run(["nft", "-f", "-"], input=script(now), check=False, timeout=30)
            error = p.redact((r.stderr or "nft does not say why").strip()[-200:]) if r.returncode else None
            p.write_atomic(f, json.dumps({"rules": was.get("rules") if error else list(now), "error": error}))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError, p.PctlError) as e:
        p.log("warn", "the fence between the apps of a data service was not looked at", error=type(e).__name__)
        return False
    if error and error != was.get("error"):
        ctx.event("service.fence_failed", error=error, next="pctl audit")
    return not error


def mixed_up(containers: list[dict]) -> dict[str, tuple[str, list[str]]]:
    """{app/env: (service, names)}: environments whose parts ask in the network of that data service for one another before they ask in their own, and
    where part of another app answers to the same name (composefile.network). Containers that were made up to 0.26: new ones ask at home first."""
    def of(c: dict, label: str) -> str:
        return str(c["Config"]["Labels"].get(label))
    seen = [(c, f"{of(c, 'paas.app')}/{of(c, 'paas.env')}", (c.get("NetworkSettings") or {}).get("Networks") or {}) for c in containers if c["State"]["Running"]]
    answer: dict[tuple[str, str], set[str]] = {}                              # (network, name): whose
    parts: dict[str, set[str]] = {}
    for c, whose, nets in seen:
        parts.setdefault(whose, set()).add(of(c, "paas.service"))
        for net, at in nets.items():
            for name in ((at or {}).get("DNSNames") or (at or {}).get("Aliases") or ()) if net.startswith(composefile.OF_SERVICES) else ():
                answer.setdefault((net, name), set()).add(whose)
    out = {}
    for _, whose, nets in seen:
        closed = [n for n, at in nets.items() if not (at or {}).get("Gateway")]
        home = [n for n in closed if not n.startswith((composefile.OF_SERVICES, "paas."))]
        for net in closed:
            if net.startswith(composefile.OF_SERVICES) and any(net < n for n in home) \
                    and (names := sorted(n for n in parts[whose] if answer.get((net, n), set()) - {whose})):
                out[whose] = (net.removeprefix(composefile.OF_SERVICES), names)
    return out


def _in_kernel(p) -> _Rules | None:
    """What the kernel holds, and None unless it is all there, the two lines that drop the rest among it."""
    r = p.run(["nft", "-j", "list", "table", "bridge", TABLE], check=False, timeout=30)
    if r.returncode:
        return None

    def word(e) -> str:
        if isinstance(e, dict) and "prefix" in e:
            return f"{e['prefix']['addr']}/{e['prefix']['len']}"
        return " . ".join(e["concat"]) if isinstance(e, dict) and "concat" in e else str(e)
    try:
        listed = [x for x in json.loads(r.stdout)["nftables"] if isinstance(x, dict)]
        sets = {x["set"]["name"]: sorted(word(e) for e in x["set"].get("elem") or []) for x in listed if "set" in x}
        ends = [next((k for e in x["rule"]["expr"] for k in ("accept", "drop") if k in e), "") for x in listed if "rule" in x]
        return _Rules((sets["networks"], sets["service"], sets["same_app"])) if ends == ["accept"] * 3 + ["drop"] * 2 else None
    except (ValueError, KeyError, TypeError):
        return None


def finding(p, ctx) -> dict | None:
    """For `pctl audit`. A pair that came or went in this very second is no finding: what is new is closed until it is known."""
    now = wanted(p, ctx)
    if not now[0] or (have := _in_kernel(p)) and have[:2] == now[:2]:
        return None
    why = (p.read_json(ctx.run / LOADED, {}) or {}).get("error")
    return {"severity": "high", "kind": "services_open",
            "detail": f"the fence in the networks of the data services is not loaded{f' ({why})' if why else ''}: {OPEN}. "
                      "Fix: pctl registry-fence apply (paas-registry-fence.service does it at each start)"}
