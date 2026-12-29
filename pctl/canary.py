"""Evidence-gated canary releases (docs/canary.md).

`strategy = "canary"` in an environment of paas.toml changes what happens after a new release turns healthy. Instead
of switching all traffic at once, the edge sends a share of it to the new release (sticky per browser, so nobody
flips between versions) while the previous release keeps serving the rest:

    [env.prod]
    strategy = "canary"
    canary_steps = [10, 50]        # percent of traffic at each step; 100 is the promotion
    canary_step_seconds = 300      # how long each step is watched
    canary_min_requests = 50       # evidence needed per release and step before a step may pass

Every 30 seconds the watchdog compares the two releases on the same hosts over the current step: 5xx rate and p95
latency from the edge's own access log (intel.regression_verdict, the comparison `pctl signals` shows). A
regression, or a canary container that turns unhealthy, retreats at once: all traffic back to the previous release,
the canary removed and marked failed, `deploy.canary_aborted` sent. A step passes when its time is up and both
releases had enough requests; with too little traffic the step waits up to three times its length and then passes
with the evidence marked thin (`canary_require_traffic = true` holds it instead). After the last step the release
is promoted exactly like a blue/green switch: active.json, drain, the previous release stopped.

The evidence of every step is kept with the release's history, so a promoted release says what it was judged on.
Anyone may opt into the canary with the cookie `paas_canary=always`, to try it before the share reaches them.
"""
from __future__ import annotations

import contextlib
import json
import os
import secrets
import time
from pathlib import Path

import routing
import safefs

STATE = "canary.json"
DEFAULTS = {"canary_steps": [10, 50], "canary_step_seconds": 300, "canary_min_requests": 50,
            "canary_require_traffic": False, "canary_slo_error_rate": None, "canary_slo_p95_ms": None}
FORCE_COOKIE = "paas_canary"
STICKY_COOKIE = "paas_rel"
MAX_WAIT_STEPS = 3


class CanaryError(Exception):
    pass


def settings(envc: dict) -> dict | None:
    if envc.get("strategy") != "canary":
        return None
    return {k: envc.get(k, v) for k, v in DEFAULTS.items()}


def violations(envc: dict) -> list[str]:
    out = []
    keys = [k for k in envc if k.startswith("canary_") and k not in DEFAULTS]
    if keys:
        out.append(f"unknown canary setting(s) {', '.join(sorted(keys))}")
    if envc.get("strategy") != "canary":
        if any(k in envc for k in DEFAULTS):
            out.append("canary_* settings need strategy = \"canary\"")
        return out
    s = settings(envc)
    steps = s["canary_steps"]
    if not isinstance(steps, list) or not 1 <= len(steps) <= 5 or \
            not all(isinstance(x, int) and not isinstance(x, bool) and 1 <= x <= 99 for x in steps) or \
            steps != sorted(set(steps)):
        out.append("canary_steps must be 1 to 5 increasing whole percentages between 1 and 99, e.g. [10, 50]")
    if not isinstance(s["canary_step_seconds"], int) or not 60 <= s["canary_step_seconds"] <= 86400:
        out.append("canary_step_seconds must be a whole number of seconds between 60 and 86400")
    if not isinstance(s["canary_min_requests"], int) or not 10 <= s["canary_min_requests"] <= 1_000_000:
        out.append("canary_min_requests must be between 10 and 1000000")
    if not isinstance(s["canary_require_traffic"], bool):
        out.append("canary_require_traffic must be true or false")
    r = s["canary_slo_error_rate"]
    if r is not None and (isinstance(r, bool) or not isinstance(r, (int, float)) or not 0 < r < 0.5):
        out.append("canary_slo_error_rate is a share of requests, more than 0 and under 0.5 (0.01 = 1 %)")
    ms = s["canary_slo_p95_ms"]
    if ms is not None and (isinstance(ms, bool) or not isinstance(ms, int) or not 10 <= ms <= 120000):
        out.append("canary_slo_p95_ms must be a whole number of milliseconds between 10 and 120000")
    if not envc.get("hosts"):
        out.append("a canary needs a public host: it splits that host's traffic")
    if envc.get("private") is True or envc.get("preview"):
        out.append("a canary splits public traffic: not for private environments or previews")
    return out


def slo_of(s: dict) -> dict | None:
    """The release's own objective from its settings, or None when it has none."""
    slo = {k: v for k, v in (("error_rate", s.get("canary_slo_error_rate")), ("p95_ms", s.get("canary_slo_p95_ms")))
           if v is not None}
    return slo or None


# --------------------------------------------------------------------------- state
def path(ctx, app, env):
    return ctx.env_dir(app, env) / STATE


def _copy(ctx, app, env) -> Path:
    """The record a second time, in root's ledger: damaged, it was "no canary", and one held because its migration changed
    the database went away without a word, back to the release that does not read it."""
    import jobs
    return jobs.mirror_dir(ctx) / app / f"{env}.{STATE}"


def _read(f: Path) -> dict | None:
    with contextlib.suppress(OSError, ValueError):
        st = safefs.load_json(f)
        if isinstance(st, dict) and isinstance(st.get("release"), str):
            return st
    return None


def load(p, ctx, app, env) -> dict | None:
    f = path(ctx, app, env)
    return _read(f) or (_read(_copy(ctx, app, env)) if os.path.lexists(f) else None)


def save(p, ctx, app, env, st: dict) -> None:
    p.write_atomic(path(ctx, app, env), json.dumps(st, indent=1))
    if os.geteuid() == 0 and os.environ.get("PAAS_SANDBOXED") != "1":
        import jobs
        jobs.make_ledger(ctx, app)
        p.write_atomic(_copy(ctx, app, env), json.dumps(st))


def forget(ctx, app, env) -> None:
    for f in (path(ctx, app, env), _copy(ctx, app, env)):          # the record first: alone, the copy counts for nothing
        with contextlib.suppress(OSError):
            f.unlink()


def _records(ctx) -> list[tuple[str, str, Path]]:
    base = ctx.state / "apps"
    return [(f.parent.parent.name, f.parent.name, f) for f in sorted(base.glob(f"*/*/{STATE}"))] if base.is_dir() else []


def all_running(p, ctx) -> list[tuple[str, str, dict]]:
    return [(app, env, st) for app, env, _ in _records(ctx) if (st := load(p, ctx, app, env))]


def settle(p, ctx) -> None:
    """A damaged record is written again from the copy. Without one there is no canary any more: the release that was there
    before serves alone, and the doctor says so."""
    import setaside
    for app, env, f in _records(ctx):
        st = load(p, ctx, app, env)
        if st and (_read(f) is None or not _copy(ctx, app, env).exists()):
            save(p, ctx, app, env, st)
        elif not st:
            setaside.away(p, ctx, f, f"{app}/{env}: neither the record of its canary nor the copy can be read")


def overlay(p, ctx, routes: dict) -> dict:
    """routes_from_state: an environment in a canary serves both releases (render_caddy reads route["canary"])."""
    for app, env, st in all_running(p, ctx):
        key = f"{app}/{env}"
        if key not in routes:
            continue
        up = p.with_addresses(ctx, {key: {"upstream": st["upstream"], "release": st["release"]}})[key]
        routes[key] = {**routes[key], "canary": {"upstream": up["upstream"], "release": st["release"],
                                                 "weight": int(st["weight"]), "secret": st["secret"]}}
    return routes


def p_upstreams(up: str) -> list[str]:
    return [u for u in str(up or "").split(",") if u]


def caddy_routes(r: dict, hosts: list[str], headers: dict) -> list[dict]:
    """Two routes for an environment in a canary: an opt-in (cookie) that always reaches the canary, then the split.
    The split is sticky (a cookie names the upstream; a new browser is placed by weight), and the release label of
    each answer is the release that really served it."""
    c = r["canary"]
    stable, canary = (list(dict.fromkeys(p_upstreams(x["upstream"]))) for x in (r, c))      # one that stands in for another is named twice
    w = max(1, min(99, int(c["weight"])))
    # replicas: the weights spread over each side's copies so the split between the releases stays w %
    weights = [(100 - w) * len(canary)] * len(stable) + [w * len(stable)] * len(canary)

    def proxy(upstreams, label, balance=None):          # no memory of a failed one here: it would hide what the canary is there to show
        h = json.loads(json.dumps(headers))
        h["response"]["set"]["X-Paas-Release"] = [label]
        return routing.to_app(upstreams, h, balance)

    who = {"handler": "map", "source": "{http.reverse_proxy.upstream.hostport}", "destinations": ["{paas_served}"],
           "mappings": [{"input": u, "outputs": [r["release"]]} for u in stable]
                       + [{"input": u, "outputs": [c["release"]]} for u in canary],
           "defaults": [r["release"]]}
    forced = {"match": [{"host": hosts, "header": {"Cookie": [f"*{FORCE_COOKIE}=always*"]}}],
              "handle": [who, proxy(canary, c["release"])], "terminal": True}
    split = {"match": [{"host": hosts}], "handle": [
        who,
        proxy(stable + canary, "{paas_served}", {"policy": "cookie", "name": STICKY_COOKIE, "secret": c["secret"],
                                                 "fallback": {"policy": "weighted_round_robin", "weights": weights}})],
        "terminal": True}
    return [forced, split]


# --------------------------------------------------------------------------- lifecycle
def name_to_split(p, ctx, spec: dict) -> str | None:
    """A name of the new release on which the live one answers everybody now: a canary takes a share of its requests. The names
    that the release adds answer when it is promoted. Up to 0.26 the new release's first name was asked, and one that was new was
    not there yet: a canary environment could not be given another name in front, nor its first one (R14-225). One that was
    private has no visitors to share: the release that opens it goes live at once (until 0.26 it failed three times, R14-232)."""
    now = p.routes_from_state(ctx).get(f"{spec['app']}/{spec['env']}") or {}
    return next((h for h in spec["env_config"].get("hosts") or [] if h in (now.get("hosts") or []) and not now.get("gate")), None)


def start(p, ctx, spec: dict, active: dict, *, source: str, reason: str, risk: str, t0: float,
          secrets_n: int) -> str:
    app, env, rid = spec["app"], spec["env"], spec["release"]
    s = settings(spec["env_config"])
    st = {"release": rid, "project": spec["project"], "upstream": p.upstream_for(spec),
          "previous": active["release"], "steps": s["canary_steps"], "step": 0, "weight": s["canary_steps"][0],
          "step_seconds": s["canary_step_seconds"], "min_requests": s["canary_min_requests"],
          "require_traffic": s["canary_require_traffic"], "slo": slo_of(s), "secret": secrets.token_hex(16),
          "started": p.now(), "step_started": p.now(), "source": source, "reason": reason, "risk": risk,
          "t0": t0, "secrets": secrets_n, "evidence": []}
    save(p, ctx, app, env, st)
    try:
        p.apply_routes(ctx, p.routes_from_state(ctx))
        host = name_to_split(p, ctx, spec)
        if bad := routing.proven(p, ctx, spec, lambda: p.probe_canary(ctx, host, spec["meta"]["health_path"])):
            raise CanaryError(f"the edge does not reach the canary ({bad})")
    except Exception:
        forget(ctx, app, env)
        p.restore_routes(ctx, app, env, "canary start failed")     # reported by itself; the start's error stands
        raise
    p.record(ctx, spec, "canary", source=source, reason=reason, weight=st["weight"], steps=st["steps"])
    ctx.event("deploy.canary_started", app=app, env=env, release=rid, weight=st["weight"], steps=st["steps"],
              previous=active["release"])
    return "canary"


def evidence(p, ctx, app: str, env: str, st: dict) -> dict:
    import intel
    hosts = set(p.routes_table(ctx).get(f"{app}/{env}", {}).get("hosts", []))
    rel = intel.window_signals(p.signals_store(ctx, max(1, int((p.now() - st["step_started"]) // 60) + 1)),
                               hosts, st["step_started"], hist=True)
    new, old = rel.get(st["release"], {"requests": 0}), rel.get(st["previous"], {"requests": 0})
    v = intel.regression_verdict(new, old, int(st["min_requests"]))
    slo = st.get("slo")
    if slo:                 # the release's own objective: a breach retreats as a regression does (docs/canary.md)
        o = intel.slo_verdict(new, slo, int(st["min_requests"]))
        if o["verdict"] == "regression":
            v = {"verdict": "regression",
                 "reason": o["reason"] if v["verdict"] != "regression" else f"{v['reason']}; {o['reason']}"}
        elif o["verdict"] == "insufficient-data" and v["verdict"] == "ok":
            v = o
        v = {**v, "objective": {**slo, "verdict": o["verdict"], "reason": o["reason"]}}
    strip = lambda d: {k: x for k, x in d.items() if k != "hist"}  # noqa: E731 - the buckets stay out of the record
    return {"canary": strip(new), "stable": strip(old), **v}


def tick(p, ctx, server=None) -> list[str]:
    """Watchdog: judge every running canary; retreat, wait, step up or promote. `server`: what the pass knows of this one (overload.Look)."""
    out = []
    settle(p, ctx)
    for app, env, st in all_running(p, ctx):
        try:
            out.append(judge(p, ctx, app, env, st, server))
        except Exception as e:  # noqa: BLE001 - one canary must not stop the others
            p.log("error", "canary check failed", app=app, env=env, error=str(e)[:200])
    return [x for x in out if x]


def judge(p, ctx, app: str, env: str, st: dict, server=None) -> str | None:
    spec = p.stored_spec(ctx, app, env, st["release"]) or {}
    envc = spec.get("env_config") or {}
    copies = envc.get("replicas", 1) if isinstance(envc.get("replicas", 1), int) else 1
    n = (len(spec.get("compose", {}).get("services", {})) or 1) + max(0, copies - 1)
    if st.get("held"):                       # waits for a person: no step, no second retreat (see hold)
        return None
    if not p.release_healthy(app, env, st["release"], n):
        if server and server.leaves_all(p.containers([f"paas.app={app}", f"paas.env={env}", f"paas.release={st['release']}"]), n):
            return None                      # neither a step nor a retreat
        try:
            abort(p, ctx, app, env, "the canary's containers are not healthy", by="watchdog")
        except p.RollbackHeld:
            return f"{app}/{env}: canary {st['release'][:12]} unhealthy, HELD: the database does not allow a retreat"
        return f"{app}/{env}: canary {st['release'][:12]} unhealthy, retreated"
    ev = evidence(p, ctx, app, env, st)
    if ev["verdict"] == "regression":
        try:
            own = ev["reason"].startswith("objective broken")       # the release before may have been as bad: that is not compared
            abort(p, ctx, app, env, ev["reason"] if own else f"regression against the previous release: {ev['reason']}", by="watchdog", ev=ev)
        except p.RollbackHeld:
            return (f"{app}/{env}: canary {st['release'][:12]} regressed ({ev['reason']}), HELD: the database does not "
                    "allow a retreat")
        return f"{app}/{env}: canary {st['release'][:12]} regressed ({ev['reason']}), retreated"
    with contextlib.suppress(Exception):     # container addresses can change: keep the split's upstreams current
        p.apply_routes(ctx, p.routes_from_state(ctx))     # a refresh: the split stays as it was when it fails
    elapsed = p.now() - st["step_started"]
    if elapsed < st["step_seconds"]:
        return None
    thin = ev["verdict"] == "insufficient-data"
    if thin and (st.get("require_traffic") or elapsed < st["step_seconds"] * MAX_WAIT_STEPS):
        return None
    return advance(p, ctx, app, env, st, ev, by="watchdog", thin=thin)


def advance(p, ctx, app, env, st, ev, *, by: str, thin: bool = False, forced: bool = False) -> str:
    st["evidence"].append({"weight": st["weight"], "seconds": round(p.now() - st["step_started"]),
                           "verdict": "promoted by hand" if forced else ev["verdict"], "reason": ev.get("reason"),
                           "canary": ev.get("canary"), "stable": ev.get("stable"), "thin": thin, "by": by,
                           **({"objective": ev["objective"]} if ev.get("objective") else {})})
    if st["step"] + 1 < len(st["steps"]) and not forced:
        st["step"] += 1
        st["weight"] = st["steps"][st["step"]]
        st["step_started"] = p.now()
        save(p, ctx, app, env, st)
        p.apply_routes(ctx, p.routes_from_state(ctx))
        ctx.event("deploy.canary_step", app=app, env=env, release=st["release"], weight=st["weight"],
                  evidence=ev.get("reason"), thin=thin)
        return f"{app}/{env}: canary {st['release'][:12]} now at {st['weight']}%"
    promote(p, ctx, app, env, st, by=by)
    return f"{app}/{env}: canary {st['release'][:12]} promoted"


def promote(p, ctx, app, env, st, *, by: str) -> None:
    spec = p.load_release(ctx, app, env, st["release"])
    import failures
    import hostclaims
    failures.clear(ctx, app, env, st["release"])
    hostclaims.goes_live(p, ctx, spec, st["source"], st["previous"], *hostclaims.settled(p, ctx, f"{app}/{env}", spec["env_config"].get("hosts"))[:2])
    forget(ctx, app, env)
    p.apply_routes(ctx, p.routes_from_state(ctx))
    time.sleep(float(spec["env_config"].get("drain_seconds", 3)))
    p.stop_release(ctx, app, env, st["previous"])
    secs = round(p.now() - float(st.get("t0") or st["started"]), 2)
    data = _measure(p, ctx, spec)    # what this release saw when it went live: a later rollback compares with it
    p.record(ctx, spec, "active", source=st["source"], reason=st["reason"], seconds=secs, risk=st.get("risk"),
             canary=st["evidence"], **({"data": data} if data else {}))
    ctx.event("deploy.canary_promoted", app=app, env=env, release=st["release"], by=by, steps=len(st["evidence"]))
    ctx.event("deploy.succeeded", app=app, env=env, release=st["release"], seconds=secs, reason=st["reason"],
              risk=st.get("risk"), secrets=st.get("secrets", 0), canary=True)
    p.prune_releases(ctx, app, env)


def schema_vs_previous(p, ctx, app: str, env: str, st: dict) -> dict:
    """The database now against what the previous release saw when it went live (datastate.compare). A comparison
    that cannot be made is "unknown", never "same"."""
    import datastate
    try:
        prev = p.stored_spec(ctx, app, env, st["previous"])
        if prev is None:           # missing or refused is not "it used no database" (C9)
            return {"state": "unknown", "changes": [f"the previous release {str(st['previous'])[:12]}'s stored "
                                                    "specification is missing or refused: what it ran on is not known"]}
        cmp = {"state": "none", "changes": []}
        if prev.get("meta", {}).get("bindings"):
            cmp = datastate.compare(datastate.recorded_for(p, ctx, app, env, st["previous"]), _measure(p, ctx, prev))
        # volumes do not count here: the previous release has served on them beside the canary all along, and holding
        # the canary would keep a failing release writing to them. A release command is a step of its own (0.26)
        import epochs
        new = p.stored_spec(ctx, app, env, st["release"]) or {}
        return epochs.completed(datastate.with_unseen(cmp, prev, [new], volumes=False), epochs.compare({}, prev, [new]))
    except Exception as e:  # noqa: BLE001 - not measurable is unknown
        return {"state": "unknown", "changes": [f"the database could not be compared ({type(e).__name__})"]}


def hold(p, ctx, app: str, env: str, st: dict, why: str, cmp: dict, *, by: str) -> dict:
    """The retreat is not safe: the canary keeps its containers and its share of traffic, stops stepping, and waits
    for a person (docs/canary.md, "A retreat the database does not allow")."""
    first = not st.get("held")
    st["held"] = {"at": p.iso(), "by": by, "why": why[:300], "state": cmp["state"], "changes": cmp["changes"][:10]}
    save(p, ctx, app, env, st)
    if first:
        ctx.event("deploy.canary_held", app=app, env=env, release=st["release"], weight=st["weight"], reason=why[:300],
                  state=cmp["state"], changes=cmp["changes"][:10], serving=st["previous"], by=by)
    return st["held"]


def abort(p, ctx, app, env, why: str, *, by: str, ev: dict | None = None, mark_failed: bool = True,
          automatic: bool | None = None, schema_changed_ok: bool = False, superseded: bool = False) -> dict:
    """Retreat a canary: every request back to the previous release, the canary removed (and marked failed).

    The order is the point (0.24, P0 canary review). 0.23 unlinked the canary, routed everything to the previous
    release and removed the canary's containers, and only then compared the database: a canary whose release command
    had migrated the schema left the older code serving a schema it never ran on, with the newer code already gone.
    Now the database is compared first, under the same rule as a rollback (datastate.retreat_decision); a retreat it
    does not allow holds the canary as it is (RollbackHeld for a person, a held canary for the watchdog). Then the
    decision is made durable (the failed marker), then the routes change, then the containers go.

    `superseded`: a newer release replaces the canary (reconcile, pctl.supersede_canary). Until 0.24 that skipped the
    rule ("a step forward, not a rollback"), but the step back to the previous release happens first and the newer
    release may never come (it waits for approval, its build or its health check fails): it obeys the same rule now."""
    st = load(p, ctx, app, env)
    if not st:
        raise CanaryError(f"{app}/{env}: no canary is running")
    automatic = (by == "watchdog") if automatic is None else automatic
    import datastate
    cmp = schema_vs_previous(p, ctx, app, env, st)
    envc = (p.stored_spec(ctx, app, env, st["previous"]) or {}).get("env_config") or {}
    decision = datastate.retreat_decision(cmp, automatic=automatic, accepted=schema_changed_ok,
                                          recovery=envc.get("recovery", "integrity"),
                                          kind=datastate.declared(p.stored_spec(ctx, app, env, st["release"])))
    if not decision["go"]:              # superseded too: a newer release is no reason to skip the rule
        held = hold(p, ctx, app, env, st, why, cmp, by=by)
        hint = (f"the canary keeps serving its {st['weight']}%. Decide: pctl canary promote {app} {env} (forward), "
                f"pctl canary abort {app} {env} --schema-changed-ok (back, if the older code reads this schema), or "
                f"deploy a fix (docs/canary.md)")
        raise p.RollbackHeld(f"{app}/{env}: canary {st['release'][:12]} not retreated: {decision['why']}" +
                             (f" ({'; '.join(held['changes'][:3])})" if held["changes"] else ""), cmp, hint=hint)
    if mark_failed:                         # the decision first: a crash below retreats again, never deploys it again
        import failures
        failures.mark(p, ctx, app, env, st["release"], "canary", final="its canary was taken back")
    forget(ctx, app, env)
    p.apply_routes(ctx, p.routes_from_state(ctx))
    spec = p.stored_spec(ctx, app, env, st["release"]) or \
        {"app": app, "env": env, "release": st["release"], "project": st["project"]}
    p.teardown(ctx, app, env, st["release"], st["project"])
    # The previous release served on the same database all along; what changed since it went live is reported
    changed = None
    if cmp["state"] in ("changed", "unknown"):
        changed = cmp
        ctx.event("deploy.schema_changed", app=app, env=env, release=st["release"], changes=cmp["changes"][:10],
                  serving=st["previous"], state=cmp["state"], during="canary",
                  accepted=bool(schema_changed_ok), superseded=bool(superseded))
    p.record(ctx, spec, "failed", stage="canary", error=why[:400], weight=st["weight"],
             canary=st["evidence"] + ([{"weight": st["weight"], **ev}] if ev else []), retryable=False,
             **({"schema_changed": changed["changes"][:10]} if changed else {}))
    ctx.event("deploy.canary_aborted", app=app, env=env, release=st["release"], weight=st["weight"], reason=why[:300],
              by=by, serving=st["previous"])
    if mark_failed:
        ctx.event("deploy.failed", app=app, env=env, release=st["release"], stage="canary", error=why[:300],
                  restored=st["previous"])
    return {"aborted": st["release"], "serving": st["previous"], "reason": why,
            **({"database": changed} if changed else {})}


def _measure(p, ctx, spec: dict) -> dict | None:
    if not (spec.get("meta") or {}).get("bindings"):
        return None
    import datastate
    try:
        return datastate.measure(p, ctx, spec)
    except Exception:  # noqa: BLE001 - not measurable is recorded as such by measure; never stop a promote over it
        return None


def status(p, ctx, app: str | None = None) -> list[dict]:
    rows = []
    for a, e, st in all_running(p, ctx):
        if app and a != app:
            continue
        ev = None
        with contextlib.suppress(Exception):
            ev = evidence(p, ctx, a, e, st)
        rows.append({"app": a, "env": e, "release": st["release"], "previous": st["previous"], "weight": st["weight"],
                     "steps": st["steps"], "step": st["step"], "step_seconds": st["step_seconds"],
                     "step_left": max(0, round(st["step_seconds"] - (p.now() - st["step_started"]))),
                     "started": p.iso(st["started"]), "now": ev, "evidence": st["evidence"],
                     **({"held": st["held"]} if st.get("held") else {})})
    return rows


def human(rows: list[dict]) -> str:
    if not rows:
        return "no canary is running"
    out = []
    for r in rows:
        now = r.get("now") or {}
        out.append(f"{r['app']}/{r['env']}: {r['release'][:12]} at {r['weight']}% (step {r['step'] + 1}/{len(r['steps'])}, "
                   f"{r['step_left']} s left) vs {r['previous'][:12]}: {now.get('verdict', '?')} - {now.get('reason', '')}")
    return "\n".join(out)
