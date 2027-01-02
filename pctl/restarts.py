"""`pctl restart APP ENV`: the release that serves is started once more, in new containers.

What a program reads when it starts stays what it was until it is started again: the address and the password of its database, the
certificate of its Supabase plane, a migration it makes at its start. A deploy of the release that serves already does nothing, so
until 0.27 a new commit was the only way, and two answers named a command that did not exist (R14-242).

An app with copies (`replicas`) is started copy by copy, each of which gets no more requests before it is stopped. An app with one copy
answers nothing while it starts: a new release has no such gap, it starts beside the old one.

The watchdog does the same by itself for the apps of a data service whose address or certificate is another than when they were
started (stale.py, Late): each of them would fail until somebody noticed."""
from __future__ import annotations

import time

import clock
import comeup
import composefile
import copycount
import dockerask
import fetching
import issues
import stale

TRY_EVERY = 600             # seconds between two tries of the watchdog for one environment
NAMES = "names of its parts"  # beside the names of data services, none of which has a space
PASS_S = 120                # seconds into its pass after which the watchdog begins no other one: a deploy waits for the lock meanwhile


def restart(p, ctx, app: str, env: str, by: str = "cli", why: str = "") -> dict:
    """Under the deploy lock. Raises PctlError: nothing serves, this server may not or does not allow it, or it does not come up."""
    import services
    import standbyrole
    import transitions
    if fence := p.fenced_now(ctx):
        raise p.Fenced(f"{app}/{env}: this server is fenced ({fence.get('why')}): it starts nothing", hint="pctl standby status")
    if no := standbyrole.not_here(p, ctx, "apps"):
        raise p.PctlError(f"{app}/{env}: {no}")
    rid = (ctx.active(app, env) or {}).get("release")
    if not rid:
        raise p.PctlError(f"{app}/{env}: nothing serves there, so there is nothing to start again", hint="pctl status")
    t0, spec = time.time(), p.load_release(ctx, app, env, rid)
    if spec["violations"]:
        raise p.PctlError(f"{app}/{env}: this server's rules do not allow its release any more, so it goes on as it is: {'; '.join(spec['violations'][:3])}",
                          hint=f"pctl validate {app}")
    for b in (spec["meta"].get("bindings") or {}).values():      # as a deploy does
        try:
            services.ensure_binding(p, ctx, b)
        except (services.ServiceError, p.PctlError) as e:
            raise p.PctlError(f"{app}/{env}: {b['service']} is not ready for it, so it goes on as it is: {p.redact(str(e))[:300]}",
                              hint=f"pctl service show {b['service']}") from None
    p.materialize_secrets(ctx, spec)
    xdir, parts, wait = p.stage_release(ctx, spec), sorted(spec["compose"]["services"]), int(spec["env_config"]["wait_timeout"])
    front, copies = spec["meta"].get("route_service"), copycount.now(p, spec)

    def up(*how: str, only: list[str] | None = None) -> None:
        r = comeup.up(p, spec["project"], xdir, wait, *how, *(only or []), parts=only)
        if r.returncode != 0 and fetching.brought(p, spec):
            r = comeup.up(p, spec["project"], xdir, wait, *how, *(only or []), parts=only)
        try:
            p.refresh_live(ctx)
        except Exception as e:  # noqa: BLE001 - paas-routes.service does it within a second as well, and the watchdog
            p.log("warn", f"{app}/{env}: its route was not given the new address yet", error=type(e).__name__)
        if r.returncode != 0:
            said = p.tail_text(p.redact(r.stderr or r.stdout or "no word from Docker"), 300)
            ctx.event("app.restart_failed", app=app, env=env, release=rid, by=by, error=said)
            raise p.PctlError(f"{app}/{env}: it was started again and did not come up"
                              + (" (one copy; the others go on as they were)" if "--no-recreate" in how else "") + f": {said}",
                              hint=f"pctl logs {app} {env} -n 100; the release before it: pctl rollback {app} {env}")

    if copies > 1 and front in parts:
        if others := [x for x in parts if x != front and x not in composefile.once(spec["compose"])]:      # those run again before each copy that starts
            up("--force-recreate", "--no-deps", only=others)
        mine = [c for c in p.containers([f"paas.app={app}", f"paas.env={env}", f"paas.release={rid}"]) if c["Config"]["Labels"].get("paas.service") == front]
        for name in [c["Name"].lstrip("/") for c in sorted(mine, key=dockerask.answers)]:       # one that does not answer first: the others do meanwhile
            try:
                transitions.leave(p, ctx, name)
                p.refresh_live(ctx)
                time.sleep(float(spec["env_config"]["drain_seconds"]))      # as a deploy does with the release before
                p.run(["docker", "stop", name], check=False, timeout=620)   # by its own stop_grace_period
                p.run(["docker", "rm", "-f", name], check=False)
            finally:
                transitions.leave(p, ctx, None)
            up("--no-recreate")
    else:
        up("--force-recreate")
    out = {"app": app, "env": env, "release": rid, "copies": copies, "seconds": round(time.time() - t0, 1)}
    ctx.event("app.restarted", **out, by=by, **({"why": why} if why else {}))
    return out


# ------------------------------------------------------------------------------- what a data service's apps read at their start
def uses(spec: dict) -> set[str]:
    return {b["service"] for b in ((spec.get("meta") or {}).get("bindings") or {}).values() if isinstance(b, dict) and b.get("service")}


class Late:
    """One pass of the watchdog over the apps of those services: each is started again once for each note.

    `ready(service)`: True when an app that starts now finds it, False while it is being restored or does not run, None when there is no
    such service any more. `kept`: what was done and what did not work, from pass to pass. `mixed`: environments that are started again
    once for another reason, svcfence.mixed_up: their new containers ask for each other at home first."""

    def __init__(self, p, ctx, kept: dict, ready, mixed: dict | None = None) -> None:
        self.p, self.ctx, self.kept, self.until, self.over = p, ctx, kept, time.monotonic() + PASS_S, set()
        self.notes, self.mixed = stale.asked(ctx), mixed or {}
        self.state = {s: ready(s) for s in self.notes}

    def look(self, app: str, env: str, spec: dict, cs: list[dict]) -> str:
        """What was done about this environment, all of whose containers are there. "": nothing had to be, or nothing can be yet."""
        key, now = f"{app}/{env}", self.p.now()
        rec = self.kept.get(key) or {}
        done = rec.get("done") or {}
        old = [s for s in sorted(uses(spec) & set(self.notes)) if done.get(s) != self.notes[s]["at"]
               and any(not self.notes[s]["at"] <= _made(c) <= now + clock.SKEW for c in cs)]       # one made "tomorrow" says nothing of when
        asks = len(spec["compose"]["services"]) > 1 or any(spec["meta"].get(k) for k in ("jobs", "release_step"))
        mixed = self.mixed.get(key) if asks and done.get(NAMES) != spec["release"] else None
        if not old and not mixed:
            self.over.add(key)
            self.kept[key] = {"done": done}
            return ""
        if not all(self.state[s] for s in old) or time.monotonic() > self.until or clock.within(rec.get("at"), TRY_EVERY, now):
            return ""
        why = " and ".join([f"{self.notes[s].get('why')} of {s} is another now" for s in old] + ([
            f"its parts asked for {', '.join(mixed[1])} in the network of {mixed[0]} first, where another app has that as well"] if mixed else []))
        try:
            took = restart(self.p, self.ctx, app, env, by="watchdog", why=why)["seconds"]
        except Exception as e:  # noqa: BLE001 - it is written down for the doctor (findings); the other apps have their turn
            self.kept[key] = {"done": done, "at": now, "why": why, "error": self.p.redact(str(e))[:300]}
            return f"{key}: {why}, and it could not be started again: {self.kept[key]['error']}"
        self.kept[key] = {"done": {**done, **{s: self.notes[s]["at"] for s in old}, **({NAMES: spec["release"]} if mixed else {})}}
        return f"{key}: started again, {why} ({took} s)"

    def end(self) -> dict:
        """What is kept for the next pass. A note goes when every environment that uses the service was looked at, and has nothing old in it."""
        for s in self.notes if self.notes else ():
            left = [1 for a, e in self.p.all_active(self.ctx) if f"{a}/{e}" not in self.over
                    and s in uses(self.p.stored_spec(self.ctx, a, e, (self.ctx.active(a, e) or {}).get("release")) or {})]
            if self.state[s] is None or not left:
                stale.over(self.ctx, s)
        return self.kept if self.notes else {k: v for k, v in self.kept.items() if k in self.mixed}


def _made(c: dict) -> float:
    return clock.epoch(str(c.get("Created"))[:19] + "+00:00") or 0.0


def findings(p, ctx) -> list[dict]:
    """For the doctor: whom the watchdog could not start again."""
    out = []
    for key, rec in sorted(((p.read_json(ctx.state / "watchdog.json", {}) or {}).get("_again") or {}).items()):
        app, _, env = key.partition("/")
        if rec.get("error") and ctx.active(app, env):
            out.append(issues.finding(
                "high", f"{key} runs with what is no longer true: {rec.get('why')}", [str(rec["error"]), "the watchdog tries again every ten minutes"],
                [{"text": "It read that when it was started, and could not be started again", "confidence": "high"}],
                [issues.act(f"pctl restart {app} {env}", "changes-state", "starts it again, and says what is in the way")], subject=key))
    return out
