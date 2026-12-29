"""A container that runs and is not in all of the networks it was made for: somebody used `docker network disconnect`.

Its health check asks from the inside, so Docker, `pctl status` and Bridge called it healthy while every visitor got 502, or
the app had lost its database. The watchdog puts it back on its next pass. Nothing is restarted for that."""
from __future__ import annotations

import re

import composefile

_GONE = re.compile(r"network \S+ not found")


def join(p, ctx, name: str, net: str, *options: str, **whose) -> str | None:
    """What was done, in words; None: there is no such network any more."""
    r = p.run(["docker", "network", "connect", *options, net, name], check=False)
    if r.returncode != 0:
        return None if _GONE.search(r.stderr or "") else f"{name}: it is not in its network {net}: {p.redact(p.tail_text(r.stderr or '', 200))}"
    ctx.event("network.rejoined", container=name, network=net, **whose)
    return f"{name}: back in its network {net}"


def _called(spec: dict, net: str, there: dict) -> str:
    """The network `net` of the app's file, as this release's Compose files call it; and as they did up to 0.26, where a container is in that one."""
    closed = spec["env_config"].get("egress", "open") == "none" or bool(((spec["compose"].get("networks") or {}).get(net) or {}).get("internal"))
    plain = f"{spec['project']}_{net}"
    return plain if plain in there or not spec["meta"].get("bindings") else composefile.network(spec["project"], net, closed)


def app(p, ctx, spec: dict, cs: list[dict]) -> tuple[list[str], list[dict]]:
    """Of the release that serves: the environment's network, where the proxy finds the part that visitors go to, that of
    each data service it is bound to (svcrevive has made what was missing of those), and those Compose made for the release.
    What was done, and the containers that are left: Compose makes such a network anew only together with the parts that
    are to find each other in it, so where one of those is gone they are removed for it."""
    import services as S
    meta, env, egress, parts = spec["meta"], {"app": spec["app"], "env": spec["env"]}, spec["env_config"].get("egress", "open"), spec["compose"]["services"]
    front = p.net_name(**env, egress=egress)
    data = {s["network"] for b in (meta.get("bindings") or {}).values() if (s := S.load(ctx, b["service"])) and not (s.get("stopped") or s.get("purging"))}
    out, left = [], []
    for c in cs:
        name, part, there = c["Name"].lstrip("/"), c["Config"]["Labels"].get("paas.service"), (c.get("NetworkSettings") or {}).get("Networks") or {}
        own = {_called(spec, n, there): composefile.names(parts.get(part) or {}, n) for n in (parts.get(part) or {}).get("networks") or ("default",)}
        want = data | set(own) | ({front} if part and part == meta.get("route_service") else set())
        left.append(c)
        if not c["State"]["Running"] or c["State"].get("Restarting"):
            continue
        for net in sorted(want - set(there)):
            try:
                if net == front:
                    p.ensure_network(ctx, net, {f"paas.{k}": v for k, v in env.items()}, internal=egress == "none")
                said = join(p, ctx, name, net, *(w for a in ([part] if part else []) + own.get(net, []) for w in ("--alias", a)), **env)
            except p.PctlError as e:
                said = f"{name}: it is not in its network {net}: {p.redact(str(e))[:200]}"
            if said:
                out.append(said)
            elif net in own and len(parts) > 1:                  # one that is alone has nobody to find there
                p.run(["docker", "rm", "-f", name], check=False)
                out.append(f"{name}: its network {net} is gone; both are made anew")
                left.pop()
                break
    return out, left
