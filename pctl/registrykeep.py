"""The server's own image registry, kept by the watchdog as the proxy is. What a server builds, imports or takes from CI ends in
it, and whatever is deployed for the first time is read from it.

Docker's restart policy brings it back when it crashes, and after a boot if it ran before. One that was stopped or killed
(`docker stop $(docker ps -q)` before some work on the server), or removed after that by `docker container prune`, stayed away
until 0.27: the apps served on, each new release failed with "Registry unreachable", and nothing said that it was this
server's own registry that did not run."""
from __future__ import annotations

import socket

import clock
import issues
import standalone

PASSES = 2                          # of the watchdog in a row, before a silent one is started again or a person is told
TRIES, WINDOW, AGAIN = 3, 3600, 6 * 3600
WAIT, LIMIT = 5, 120                # seconds: for its answer; for Docker to start it (the platform's lock is held)
WHY = {"silent": "it runs and does not answer", "off": "it did not run", "gone": "its container was gone", "cut": "Docker had forgotten its network"}


def answers(at: str = standalone.REGISTRY, wait: float = WAIT) -> bool:
    """The first question of the registry protocol, over a bare socket: it is asked every minute."""
    host, port = at.rsplit(":", 1)
    try:
        with socket.create_connection((host, int(port)), timeout=wait) as s:
            s.sendall(f"GET /v2/ HTTP/1.0\r\nHost: {at}\r\n\r\n".encode())
            return s.recv(64).split(b" ")[1:2] == [b"200"]
    except OSError:
        return False


def look(p, ctx, known: str = "") -> tuple[str, str] | None:
    """(its container's name, "well", "silent", "off", "cut" or "gone"). None: this server's images come from elsewhere, or from a
    registry here that the platform did not start. `known`: what it was called last; a name that is not there costs a process."""
    if not any(str(x).startswith(standalone.REGISTRY) for x in ctx.policy["allowed_registries"]):
        return None
    named, left = ctx.p.get("registry_container"), ""
    for name in [str(named)] if named else sorted(standalone.REGISTRY_NAMES, key=lambda n: n != known):
        x = next(iter(p.inspect([name])), {})
        if "State" in x:
            if not standalone.registry_recreatable(x):
                return None
            state = x["State"]
            if standalone.registry_cut_off(x):
                return name, "cut"
            return name, "off" if not state.get("Running") else "well" if not state.get("Paused") and answers() else "silent"
        if x and name in standalone.REGISTRY_NAMES:       # no container has the name, and Docker answers for the volume that has it
            left = left or name
    return (left, "gone") if left else None


def _start(p, name: str, how: str) -> str:
    """What went wrong, or nothing. Without a network it is made again there (standalone.registry_cut_off)."""
    try:
        if how == "silent":
            p.run(["docker", "restart", "--time", "10", name], timeout=LIMIT)
        else:
            standalone._start_registry(p, name, LIMIT)
    except (p.PctlError, OSError) as e:
        return p.redact(str(e))[:300]
    return ""


def keep(p, ctx, seen: dict, server=None) -> list[str]:
    """`seen` is the caller's to keep between two passes, `server` what the pass knows of this one (overload.Look)."""
    at, now = look(p, ctx, seen.get("name") or ""), p.now()
    seen["name"] = at[0] if at else ""
    if at is None or at[1] == "well":
        if (seen.pop("down", None) or {}).get("told") and at:
            ctx.event("registry.up", container=at[0])
        return []
    name, how = at
    down = seen.setdefault("down", {"passes": 0})
    down["passes"] += 1
    if how == "silent" and (down["passes"] < PASSES or server and server.spares(p.inspect([name])[0])):
        return []                                             # a server under load is slow for a moment, or for longer (overload.py)
    tries = seen["tries"] = [t for t in seen.get("tries") or [] if clock.within(t, WINDOW, now)]
    out = []
    if how in ("off", "cut") or len(tries) < TRIES:           # to start it costs nothing
        failed = _start(p, name, how)
        if how == "silent" or how == "gone" and failed:       # a restart ends what is on its way; an image that does not arrive
            tries.append(now)                                 # is waited for with the platform's lock
        if failed:
            down["failed"] = failed
            out = [f"registry: {name} did not start: {failed}"]
        else:
            ctx.event("registry.started", container=name, why=WHY[how])
            out = [f"registry: started {name}: {WHY[how]}"]
    down["why"] = down.get("failed") or WHY[how]
    if down["passes"] > PASSES and not clock.within(down.get("told"), AGAIN, now):       # it had the pass before to come up
        down["told"] = now
        ctx.event("registry.down", container=name, error=f"nothing new can be deployed: {down['why']}", next=_next(name))
    return out


def _next(name: str) -> str:
    return f"journalctl CONTAINER_NAME={name} -n 50; docker start {name}"


def finding(p, ctx) -> dict | None:
    """What the watchdog could not put right. The doctor of Bridge may not ask the registry itself (regfence.py)."""
    seen = (p.read_json(ctx.state / "watchdog.json", {}) or {}).get("_registry") or {}
    down = seen.get("down") or {}
    if not down.get("told"):
        return None
    return issues.finding("medium", "This server's image registry does not come back",
                          [str(down.get("why") or "it does not run"), "what serves goes on; a build, an import, an upload or a deploy of a "
                           "release whose image is not on this server fails until it runs"],
                          actions=[issues.act(_next(str(seen.get("name"))), "safe", "what it says"),
                                   issues.act("pctl setup --apply", "changes-state", "makes it again on its volume; the images stay")],
                          subject="image-registry")
