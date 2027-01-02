"""What is set aside of the server's memory, and whether a release has room (admission; docs/replicas.md for the copies that come and go)."""
from __future__ import annotations


def committed_memory(p, ctx, exclude: tuple[str, str] | None = None, least: bool = False) -> int:
    """`least`: with the copies that an app can give back counted as given back (scaling.py)."""
    import services as _svc
    total = sum(p.parse_size(s["memory"]) for s in _svc.all_services(ctx) if not s.get("stopped"))  # stopped: nothing reserved
    for app, env in p.all_active(ctx):
        if exclude and (app, env) == exclude:
            continue
        act = ctx.active(app, env)
        if not act:          # removed concurrently (destroy/gc) since all_active() listed it
            continue
        spec = p.stored_spec(ctx, app, env, act["release"])
        if spec:
            total += memory_of(p, spec, least)
    import canary as _canary                     # a canary runs beside its previous release
    for app, env, st in (_canary.all_running(p, ctx) if ctx is not None else []):
        if exclude and (app, env) == exclude:
            continue
        spec = p.stored_spec(ctx, app, env, st["release"])
        if spec:
            total += memory_of(p, spec)
    return total


def memory_of(p, spec: dict, least: bool = False) -> int:
    return p.services_memory(spec["compose"], spec["env_config"], None if least else spec.get("_copies"))


def capacity_check(p, ctx, spec: dict, active_spec: dict | None) -> dict:
    """Copies beyond an app's `replicas` never stand in the way of a release: they are given back before it starts (scaling.make_room), and it begins
    with as many of its own as there is room for."""
    budget = p.parse_size(ctx.p["memory_budget"])
    others = p.committed_memory(ctx, exclude=(spec["app"], spec["env"]), least=True)
    new = memory_of(p, spec, True)
    old = memory_of(p, active_spec, True) if active_spec else 0
    transient = others + new + (old if spec["env_config"]["strategy"] in ("blue-green", "canary") else 0)
    steady = others + new
    ok = transient <= budget
    reason = "" if ok else f"memory admission denied: peak {p.fmt_bytes(transient)} > budget {p.fmt_bytes(budget)}"
    if ok and spec["env_config"].get("preview"):  # previews share their own budget: a PR never starves production
        pbudget = p.parse_size(ctx.p.get("preview_budget", "1536m"))
        pused = 0
        for a, e in p.all_active(ctx):
            if p.PREVIEW_RE.match(e) and (a, e) != (spec["app"], spec["env"]):
                act_ = ctx.active(a, e)
                ps = p.stored_spec(ctx, a, e, act_["release"]) if act_ else None
                pused += memory_of(p, ps) if ps else 0
        if pused + new > pbudget:
            ok, reason = False, f"preview budget exhausted: {p.fmt_bytes(pused + new)} > {p.fmt_bytes(pbudget)}"
    return {"ok": ok, "budget": budget, "steady": steady, "transient_peak": transient,
            "headroom_pct": 100 * (budget - steady) / budget, "reason": reason}
