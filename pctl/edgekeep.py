"""The proxy in front of every app, kept by the watchdog: it runs, it answers, and it is in the network of every app.

Docker's restart policy brings it back when it crashes, and nothing else. A proxy whose process was there and answered
nothing stayed like that. One that was removed (`docker container prune` after a stop, a run that was killed while it made
the proxy anew) was started again without the apps' networks, which Docker keeps with the container and not with its Compose
file: every app was down until a person ran `pctl edge up`, while `pctl status` said that the proxy runs."""
from __future__ import annotations

import contextlib
import os
import socket
import stat
from pathlib import Path

import clock
import engineapi

PASSES = 2                          # of the watchdog in a row, before a silent proxy is started again or a person is told
TRIES, WINDOW, AGAIN = 3, 3600, 6 * 3600
DOOR = Path("/run/paas-edge/http.sock")                         # on this side of the mount (edge/compose.yaml)


def look(p, ctx) -> tuple[bool, bool, set[str]]:
    """(its container runs, it answers, the networks it is in). Docker calls it unhealthy after three checks in a row without
    an answer (edge/compose.yaml)."""
    c = next(iter(p.inspect([ctx.p["proxy_container"]])), {})
    state = c.get("State") or {}
    runs = bool(state.get("Running"))
    well = runs and (state.get("Health") or {}).get("Status") != "unhealthy" and heard()
    return runs, well, set((c.get("NetworkSettings") or {}).get("Networks") or {})


def heard() -> bool:
    """Somebody listens at the socket by which visitors reach the proxy. It is made when the proxy starts, and a second proxy on the same
    directory takes it away when it ends (Docker had begun with another `data-root` meanwhile, R14-309): the first one goes on,
    healthy from inside, and nobody reaches an app. Not known (no such directory, or one that may not look): yes."""
    with contextlib.suppress(OSError):
        if stat.S_ISDIR(os.stat(DOOR.parent).st_mode) and os.access(DOOR.parent, os.X_OK):
            with socket.socket(socket.AF_UNIX) as s:
                s.settimeout(5)
                try:
                    s.connect(str(DOOR))
                except (FileNotFoundError, ConnectionRefusedError):
                    return False
    return True


def answers(p, ctx) -> bool:
    return look(p, ctx)[1]


def join(p, ctx, there: set[str]) -> list[str]:
    """The networks it was not in and is in now: each app environment's (they carry its name as a label) and each published
    data plane's. One that cannot be joined does not keep it from the others."""
    rows = [x.partition("\t") for x in p.run(engineapi.NETWORKS).stdout.splitlines()]
    planes = {r["network"] for r in p.plane_routes(ctx)}
    out = []
    for name in sorted(n for n, _, env in rows if (env or n in planes) and n not in there):
        r = p.run(["docker", "network", "connect", name, ctx.p["proxy_container"]], check=False)
        out.append(name if r.returncode == 0 else f"{name}: {p.redact(p.tail_text(r.stderr or '', 200))}")
    return out


def _start(p, ctx, runs: bool) -> str:
    """What went wrong, or nothing."""
    if runs:
        r = p.run(["docker", "restart", "--time", "10", ctx.p["proxy_container"]], check=False)
        return "" if r.returncode == 0 else p.redact(p.tail_text(r.stderr or "", 300)) or "docker restart failed"
    try:
        p.edge_up(ctx)                      # its directories, its networks and the routes too, not only its container
    except (p.PctlError, OSError) as e:
        return p.redact(str(e))[:300]
    return ""


def keep(p, ctx, seen: dict, server=None) -> list[str]:
    """`seen` is the caller's to keep between two passes, `server` what the pass knows of this one (overload.Look)."""
    runs, well, there = look(p, ctx)
    now = p.now()
    if well:
        if (seen.pop("down", None) or {}).get("told"):
            ctx.event("edge.up")
        joined = join(p, ctx, there)
        if joined:
            ctx.event("edge.joined", networks=joined[:20])
        return [f"edge: proxy joined {n}" for n in joined]
    down = seen.setdefault("down", {"passes": 0})
    down["passes"] += 1
    if runs and (down["passes"] < PASSES or server and heard() and server.leaves(p.inspect([ctx.p["proxy_container"]])[0])):
        return []                                               # a server under load is slow for a moment, or for longer (overload.py)
    tries = seen["tries"] = [t for t in seen.get("tries") or [] if clock.within(t, WINDOW, now)]
    why = "it runs and does not answer its health check" if runs else "it did not run"
    out = []
    if not runs or len(tries) < TRIES:
        if failed := _start(p, ctx, runs):
            out, why = [f"edge: proxy did not start: {failed}"], failed
        else:
            ctx.event("edge.started", why=why)
            if runs:
                tries.append(now)
                return ["edge: started proxy again: it did not answer"]      # it has until the next pass to do so
            out = ["edge: started proxy"]
    if down["passes"] >= PASSES and not clock.within(down.get("told"), AGAIN, now):
        down["told"] = now
        ctx.event("edge.down", error=f"no app of this server can be reached: {why}",
                  next=f"pctl edge up; journalctl CONTAINER_NAME={ctx.p['proxy_container']} -n 50")
    return out
