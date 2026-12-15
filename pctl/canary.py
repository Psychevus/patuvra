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
import secrets
import time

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


def load(p, ctx, app, env) -> dict | None:
    return p.read_json(path(ctx, app, env)) or None


def save(p, ctx, app, env, st: dict) -> None:
    p.write_atomic(path(ctx, app, env), json.dumps(st, indent=1))


def all_running(p, ctx) -> list[tuple[str, str, dict]]:
    base = ctx.state / "apps"
    out = []
    for f in sorted(base.glob(f"*/*/{STATE}")) if base.is_dir() else []:
        st = p.read_json(f) or {}
        if st.get("release"):
            out.append((f.parent.parent.name, f.parent.name, st))
    return out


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
    stable, canary = p_upstreams(r["upstream"]), p_upstreams(c["upstream"])
    w = max(1, min(99, int(c["weight"])))
    # replicas: the weights spread over each side's copies so the split between the releases stays w %
    weights = [(100 - w) * len(canary)] * len(stable) + [w * len(stable)] * len(canary)

    def proxy(upstreams, label, lb):
        h = json.loads(json.dumps(headers))
        h["response"]["set"]["X-Paas-Release"] = [label]
        out = {"handler": "reverse_proxy", "upstreams": [{"dial": u} for u in upstreams],
               "load_balancing": {"try_duration": "5s", "try_interval": "250ms", **lb},
               "stream_close_delay": "5m", "headers": h}
        return out

    forced = {"match": [{"host": hosts, "header": {"Cookie": [f"*{FORCE_COOKIE}=always*"]}}],
              "handle": [proxy(canary, c["release"], {})], "terminal": True}
    split = {"match": [{"host": hosts}], "handle": [
        {"handler": "map", "source": "{http.reverse_proxy.upstream.hostport}", "destinations": ["{paas_served}"],
         "mappings": [{"input": u, "outputs": [r["release"]]} for u in stable]
                     + [{"input": u, "outputs": [c["release"]]} for u in canary],
         "defaults": [r["release"]]},
        proxy(stable + canary, "{paas_served}",
              {"selection_policy": {"policy": "cookie", "name": STICKY_COOKIE, "secret": c["secret"],
                                    "fallback": {"policy": "weighted_round_robin", "weights": weights}}})],
        "terminal": True}
    return [forced, split]


# --------------------------------------------------------------------------- lifecycle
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
        host = spec["env_config"]["hosts"][0]
        ok, status = False, 0
        for _ in range(20):
            status, served = p.probe_canary(ctx, host, spec["meta"]["health_path"])
            if status == 200 and served == rid:
                ok = True
                break
            time.sleep(0.5)
        if not ok:
            raise CanaryError(f"the edge does not reach the canary (status={status})")
    except Exception:
        with contextlib.suppress(FileNotFoundError):
            path(ctx, app, env).unlink()
        with contextlib.suppress(Exception):
            p.apply_routes(ctx, p.routes_from_state(ctx))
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


def tick(p, ctx) -> list[str]:
    """Watchdog: judge every running canary; retreat, wait, step up or promote."""
    out = []
    for app, env, st in all_running(p, ctx):
        try:
            out.append(judge(p, ctx, app, env, st))
        except Exception as e:  # noqa: BLE001 - one canary must not stop the others
            p.log("error", "canary check failed", app=app, env=env, error=str(e)[:200])
    return [x for x in out if x]


def judge(p, ctx, app: str, env: str, st: dict) -> str | None:
    spec = p.read_json(ctx.release_dir(app, env, st["release"]) / "spec.json") or {}
    envc = spec.get("env_config") or {}
    copies = envc.get("replicas", 1) if isinstance(envc.get("replicas", 1), int) else 1
    n = (len(spec.get("compose", {}).get("services", {})) or 1) + max(0, copies - 1)
    if not p.release_healthy(app, env, st["release"], n):
        abort(p, ctx, app, env, "the canary's containers are not healthy", by="watchdog")
        return f"{app}/{env}: canary {st['release'][:12]} unhealthy, retreated"
    ev = evidence(p, ctx, app, env, st)
    if ev["verdict"] == "regression":
        abort(p, ctx, app, env, f"regression against the previous release: {ev['reason']}", by="watchdog", ev=ev)
        return f"{app}/{env}: canary {st['release'][:12]} regressed ({ev['reason']}), retreated"
    with contextlib.suppress(Exception):     # container addresses can change: keep the split's upstreams current
        p.apply_routes(ctx, p.routes_from_state(ctx))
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
    edir = ctx.env_dir(app, env)
    p.write_atomic(edir / "active.json", json.dumps({"release": st["release"], "project": st["project"],
                                                     "since": p.iso(), "source": st["source"],
                                                     "previous": st["previous"]}))
    with contextlib.suppress(FileNotFoundError):
        path(ctx, app, env).unlink()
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


def abort(p, ctx, app, env, why: str, *, by: str, ev: dict | None = None, mark_failed: bool = True) -> dict:
    st = load(p, ctx, app, env)
    if not st:
        raise CanaryError(f"{app}/{env}: no canary is running")
    with contextlib.suppress(FileNotFoundError):
        path(ctx, app, env).unlink()
    p.apply_routes(ctx, p.routes_from_state(ctx))
    spec = p.read_json(ctx.release_dir(app, env, st["release"]) / "spec.json") or \
        {"app": app, "env": env, "release": st["release"], "project": st["project"]}
    p.teardown(ctx, app, env, st["release"], st["project"])
    if mark_failed:
        p.write_atomic(ctx.env_dir(app, env) / "failed" / st["release"], p.iso())
    # The previous release served on the same database all along, but a canary's release command may have migrated it:
    # a retreat is a rollback of code, so it says what changed since the previous release went live (docs/rollback.md)
    changed = None
    with contextlib.suppress(Exception):
        import datastate
        prev = p.read_json(ctx.release_dir(app, env, st["previous"]) / "spec.json") or {}
        if prev.get("meta", {}).get("bindings"):
            cmp = datastate.compare(datastate.recorded(ctx.history(app, env), st["previous"]), _measure(p, ctx, prev))
            if cmp["state"] in ("changed", "unknown"):
                changed = cmp
                ctx.event("deploy.schema_changed", app=app, env=env, release=st["release"], changes=cmp["changes"][:10],
                          serving=st["previous"], state=cmp["state"], during="canary")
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
                     "started": p.iso(st["started"]), "now": ev, "evidence": st["evidence"]})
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
