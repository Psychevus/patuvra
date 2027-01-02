"""The watchdog's pass: what stopped, hangs or lost its files is brought back, a few times an hour and never for ever."""
from __future__ import annotations

import datetime as dt
import json

import clock
import scaling
from fleet import Fleet


def _front(p, ctx, state: dict, server) -> list[str]:
    """The apps' way out, Docker's rules in the firewall, then the proxy: without them nobody reaches anything."""
    import edgekeep
    import forwarding
    import fwrules
    actions = []
    try:
        actions += forwarding.back(p, ctx)
    except Exception as e:  # noqa: BLE001 - what it could not ask or do must not keep the watchdog from the apps
        actions.append(f"network: watchdog error {type(e).__name__}: {p.redact(str(e))[:120]}")
    try:
        actions += fwrules.back(p, ctx)
    except Exception as e:  # noqa: BLE001 - nor this
        actions.append(f"firewall: watchdog error {type(e).__name__}: {p.redact(str(e))[:120]}")
    try:
        actions += edgekeep.keep(p, ctx, state.setdefault("_edge", {}), server)
    except Exception as e:  # noqa: BLE001 - nor this
        actions.append(f"edge: watchdog error {type(e).__name__}: {p.redact(str(e))[:120]}")
    return actions


def watchdog(p, ctx) -> dict:
    """Policy-driven self-healing with rate limits; never loops forever (review N8 fixes)."""
    fence = p.fenced_now(ctx)
    if fence:                       # nothing is revived on a fenced primary
        return {"actions": [f"fenced: {fence.get('why')}; nothing revived (pctl standby unfence)"], "fenced": fence}
    state_path = ctx.state / "watchdog.json"
    state = p.read_json(state_path, {}) or {}
    rc_seen = state.setdefault("_rc", {})
    import lostdata
    import overload
    import services
    actions, away, server = [], None, overload.Look(p, ctx)
    try:
        away = services.docker_away(p, ctx)
    except Exception as e:  # noqa: BLE001 - what it could not ask or do must not keep the watchdog from the apps
        actions.append(f"Docker's directory: watchdog error {type(e).__name__}: {p.redact(str(e))[:120]}")
    if away:                        # nothing that serves can start: one message says so, not one for each of them, and no canary is given up for it
        actions += [lostdata.said(away), *_front(p, ctx, state, server), *server.end()]
        p.write_atomic(state_path, json.dumps(state))
        return {"actions": actions}
    actions += p.recover(ctx) + [f"gc: {x}" for x in p.gc(ctx)]
    import canary as _canary
    actions += _canary.tick(p, ctx, server)        # promote, step up or retreat running canaries
    if (ctx.state / "pitr").is_dir():           # a point-in-time replace cut off by a crash or a reboot (pitr.py)
        try:
            import pitr as _pitr
            import services as _svcmod
            actions += _pitr.watchdog_resume(_svcmod, p, ctx)
        except Exception as e:  # noqa: BLE001 - the watchdog's other duties come first
            p.log("warn", "pitr resume failed", error=str(e)[:200])
    import backuprun
    import bringback
    import cutoff
    import holds
    import outofmemory
    import registrykeep
    import restarts
    import svcfence
    import svcrevive
    window, max_restarts = 3600, 3
    actions += _front(p, ctx, state, server)
    try:
        actions += registrykeep.keep(p, ctx, state.setdefault("_registry", {}), server)
    except Exception as e:  # noqa: BLE001 - nor this, which only a new release needs
        actions.append(f"registry: watchdog error {type(e).__name__}: {p.redact(str(e))[:120]}")
    actions += svcrevive.revive(p, ctx, state.setdefault("_svc", {})) + outofmemory.watch(p, ctx, state.setdefault("_mem", {}))
    actions += backuprun.again(p, ctx, state.setdefault("_backup", {}))
    fleet = Fleet(p.containers)
    down, late = state.setdefault("_down", {}), restarts.Late(p, ctx, state.setdefault("_again", {}), lambda s: svcrevive.ready(p, ctx, s),
                                                              svcfence.mixed_up(fleet.all()))
    for app, env in p.all_active(ctx):
        try:
            act = ctx.active(app, env)
            if not act:          # removed concurrently (destroy/gc) since all_active() listed it
                continue
            rel = act["release"]
            spec = p.stored_spec(ctx, app, env, rel)
            if spec is None:         # damaged, changed after root wrote it, or not written by root: nothing of it is used
                actions.append(f"{app}/{env}: not revived: its stored release {rel[:12]} is refused (pctl doctor)")
                continue
            spec = spec or {}
            expected = p.expected_containers(spec) if spec.get("compose") else 0
            cs = fleet.of(app, env, rel, expected, rc_seen)
            age = p.now() - dt.datetime.fromisoformat(act["since"].replace("Z", "+00:00")).timestamp()
            # secret files gone with tmpfs (a power loss whose secrets-restore failed, then a boot that did not get to
            # this app): Docker cannot start or restart that container again (measured, Docker 29: "bind source path
            # does not exist"); only materialize + compose up brings it back
            lost = [c for c in cs if not c["State"]["Running"] and p.tmpfs_lost(ctx, c)]
            joined, cs = cutoff.app(p, ctx, spec, cs) if expected else ([], cs)     # before Compose looks: it stops what is not connected
            actions += joined
            if expected and (len(cs) < expected or lost):  # containers vanished (manual rm, failed restore): revive
                actions.append(bringback.bring_back(p, ctx, app, env, rel, len(cs), expected, len(lost), down))
                continue
            down.pop(f"{app}/{env}", None)
            # its database has another address, its plane another certificate, or its parts take another app's for their own
            if (late.notes or f"{app}/{env}" in late.mixed) and (said := late.look(app, env, spec, cs)):
                actions.append(said)
                continue
            if said := scaling.look(p, ctx, app, env, spec, cs, state.setdefault("_scale", {})):
                actions.append(said)
                continue
            for c in cs:
                name = c["Name"].lstrip("/")
                health = (c["State"].get("Health") or {}).get("Status")
                running = c["State"]["Running"] and not c["State"].get("Restarting")
                rc = int(c.get("RestartCount", 0))
                delta = max(0, rc - int(rc_seen.get(c["Id"], rc)))  # restarts since the last pass, not lifetime
                rc_seen[c["Id"]] = rc
                # keyed by container id: a redeploy (even of the same release) starts a clean history
                cid = c["Id"]
                hist = [t for t in state.get(cid, []) if clock.within(t, window, p.now())] + [p.now()] * delta
                state[cid] = hist
                if running and health != "unhealthy" and delta == 0:
                    continue
                often, sick = len(hist) >= max_restarts, running and health == "unhealthy"
                if often and not (act.get("previous") and age < int(ctx.p["auto_rollback_window"])):
                    key = f"giveup:{cid}"
                    if not clock.within((state.get(key) or [0])[0], 6 * 3600, p.now()):  # re-alert every 6 h, not just once
                        ctx.event("watchdog.giveup", app=app, env=env, container=name, restarts=len(hist))
                        state[key] = [p.now()]
                    continue
                slow = (often or sick) and (server.spares(c) or sick and server.passes(c))      # what is wrong here is the server, or was a minute ago
                if slow and running:
                    continue
                if often and not slow:
                    why = f"{name} {health or c['State']['Status']} after {len(hist)} restarts in {window // 60} min"
                    actions.append(f"{app}/{env}: {holds.auto_rollback(p, ctx, app, env, rel, why)}")
                    break
                if not running or sick:
                    done = p.run(["docker", "restart", "--time", "10", name], check=False)
                    state[cid] = hist + [p.now()]
                    if done.returncode != 0 and not running:
                        actions.append(bringback.anew(p, ctx, app, env, rel, cs, expected, down))
                        break
                    actions.append(f"{name}: restarted ({health or c['State']['Status']})" if done.returncode == 0 else
                                   f"{name}: {health}, and Docker did not restart it: {p.redact(done.stderr or '').strip()[-160:]}")
        except Exception as e:
            actions.append(f"{app}/{env}: watchdog error {type(e).__name__}: {str(e)[:120]}")
    try:
        actions += [f"routes: {c}" for c in p.converge_routes(ctx)]        # which release, then its address
        actions += [f"route {c}" for c in p.refresh_live(ctx)]
    except Exception as e:  # never let a route check break the container checks above
        actions.append(f"routes: refresh error {type(e).__name__}: {str(e)[:120]}")
    actions += server.end()
    live = {c["Id"] for c in p.containers(["paas.managed=true"])}
    state["_down"] = {k: v for k, v in down.items() if k in {f"{a}/{e}" for a, e in p.all_active(ctx)}}      # not of one that was removed
    state["_again"] = late.end()
    state["_rc"] = {k: v for k, v in rc_seen.items() if k in live}
    state = {k: v for k, v in state.items() if k.startswith("_") or k.split(":")[-1] in live}      # forget dead containers
    p.write_atomic(state_path, json.dumps(state))
    return {"actions": actions}
