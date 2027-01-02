"""What an app promises its visitors, and whether it keeps it (docs/objectives.md; the rule: burnrule.py).

    slo_error_rate = 0.01     # at most 1 % of the answers may be 5xx
    slo_p95_ms = 800          # 95 % of the answers come within 800 ms

Every minute root counts what the front door answered under the app's names, whichever release it was, and says so once when the promise is broken
(`objective.breached`), once when it gets worse, once a day while it lasts, and when it is over (`objective.met`). An app without these settings is not looked at."""
from __future__ import annotations

import json

import burnrule
import clock
import issues
import safefs
from words import plural

STATE = "objective.json"
AGAIN = 24 * 3600                       # so often it is said again while it lasts
OLD = 600                               # seconds after which what was counted last is no answer to "now"
SPAN = {60: "hour", 360: "six hours", 1440: "day"}
GOALS = {"errors": "slo_error_rate", "speed": "slo_p95_ms"}


def goals(envc: dict) -> dict[str, float]:
    """What of it is declared, as it can be used: the check of a release says what cannot (manifest.py)."""
    rate, ms = envc.get("slo_error_rate"), envc.get("slo_p95_ms")
    out = {"errors": float(rate)} if isinstance(rate, (int, float)) and not isinstance(rate, bool) and 0 < rate < 0.5 else {}
    return {**out, **({"speed": ms} if isinstance(ms, int) and not isinstance(ms, bool) and 10 <= ms <= 120_000 else {})}


def violations(envc: dict) -> list[str]:
    out, ok = [], goals(envc)
    if envc.get("slo_error_rate") is not None and "errors" not in ok:
        out.append("slo_error_rate is a share of requests, more than 0 and under 0.5 (0.01 = 1 %)")
    if envc.get("slo_p95_ms") is not None and "speed" not in ok:
        out.append("slo_p95_ms must be a whole number of milliseconds between 10 and 120000")
    return out


def counts(store: dict, hosts: set[str], now: float, ms: int | None) -> dict[str, dict[int, tuple[int, int]]]:
    """Per goal, for each span of minutes: (bad, all). In whole minutes, the present one with them."""
    import intel          # not above: every pass reads what a manifest may say with this module, and intel loads forty others
    first = {m: int((now - m * 60) // 60) + 1 for m in burnrule.SPANS}
    bad, slow, n = ({m: 0 for m in burnrule.SPANS} for _ in range(3))
    for minute, row in (store.get("m") or {}).items():
        at = int(minute)
        spans = [m for m in burnrule.SPANS if at >= first[m]]
        for key, v in row.items() if spans else ():
            if key.split("|", 1)[0] in hosts:
                late = intel.slow_count(v[3:], ms) if ms else 0
                for m in spans:
                    n[m], bad[m], slow[m] = n[m] + v[0], bad[m] + v[1], slow[m] + late
    return {"errors": {m: (bad[m], n[m]) for m in n}, "speed": {m: (slow[m], n[m]) for m in n}}


def read(ctx, app: str, env: str) -> dict:
    try:
        d = safefs.load_json(ctx.env_dir(app, env) / STATE, limit=65536)
    except (OSError, ValueError):
        return {}
    return d if isinstance(d, dict) and isinstance(d.get("goals"), dict) else {}


def _said(name: str, goal: float, x: dict) -> str:
    what = "requests failed" if name == "errors" else f"requests took longer than {goal:g} ms"
    may = f"{goal:.4g}" if name == "speed" else f"{goal * 100:.4g} %"
    allowed = f"{may} may ({GOALS[name]})" if name == "errors" else "5 % may (slo_p95_ms)"
    return f"{x['bad'] / x['of']:.1%} of {x['of']} {what} in the last {SPAN[x['minutes']]}; {allowed}"


def look(p, ctx) -> list[str]:
    """Every app that promises something. What was said."""
    import intel
    store, table, out = None, None, []
    for app, env in p.all_active(ctx):
        act = ctx.active(app, env)
        spec = p.stored_spec(ctx, app, env, act["release"]) if act else None
        envc = (spec or {}).get("env_config") or {}
        mine = goals(envc) if envc.get("enabled", True) else {}
        if not mine:
            if spec:                                       # it promises nothing any more: nothing of it is left to be read as current
                (ctx.env_dir(app, env) / STATE).unlink(missing_ok=True)
            continue
        store = store or p.signals_store(ctx, intel.SIG_KEEP_MIN)
        table = table if table is not None else p.routes_table(ctx) or {}
        seen = counts(store, set((table.get(f"{app}/{env}") or {}).get("hosts") or []), p.now(), mine.get("speed"))
        was, rec = read(ctx, app, env).get("goals") or {}, {}
        for name, goal in mine.items():
            share = goal if name == "errors" else intel.SLO_TAIL
            had = was.get(name) if isinstance(was.get(name), dict) else {}
            old = had.get("breach") if had.get("goal") == goal and _whole(had.get("breach")) else {}      # another promise begins anew
            new, word = burnrule.step(old, *burnrule.judge(seen[name], share, intel.binomial_tail), p.now())
            if new and not word and new.get("calm") is None and not clock.within(new.get("told") or 0, AGAIN, p.now()):
                word = "still"
            if word == "met":
                ctx.event("objective.met", app=app, env=env, objective=name, minutes=round((p.now() - old["since"]) / 60))
            elif word:
                new["told"] = p.now()
                ctx.event("objective.breached", app=app, env=env, objective=name, why=_said(name, goal, new), minutes=new["minutes"], since=p.iso(new["since"]))
            out += [f"{app}/{env}: objective {name} {word}"] if word else []
            bad, n = seen[name][1440]
            rec[name] = {"goal": goal, "bad": bad, "of": n, "used": round(bad / n / share, 3) if n else 0, "breach": new or None}
        p.write_atomic(ctx.env_dir(app, env) / STATE, json.dumps({"at": p.now(), "goals": rec}, indent=1))
    return out


def _whole(b) -> bool:
    return isinstance(b, dict) and all(isinstance(b.get(k), (int, float)) for k in ("since", "minutes", "bad", "of")) and b["minutes"] in SPAN and b["of"] > 0


# --------------------------------------------------------------------------------------------- what a person sees
def row(p, ctx, spec: dict | None) -> dict | None:
    if not spec or not (mine := goals(spec.get("env_config") or {})):
        return None
    r, out = read(ctx, spec["app"], spec["env"]), {}
    for name, goal in mine.items():
        x = r.get("goals", {}).get(name)
        x = x if isinstance(x, dict) and x.get("goal") == goal else {}
        b = x.get("breach") if _whole(x.get("breach")) else None
        out[name] = {"goal": goal, "bad": x.get("bad"), "of": x.get("of"), "used": x.get("used"), "breached": bool(b),
                     **({"since": p.iso(b["since"]), "why": _said(name, goal, b)} if b else {})}
    return {"app": spec["app"], "env": spec["env"], "at": p.iso(r["at"]) if isinstance(r.get("at"), (int, float)) else None,
            "current": clock.within(r.get("at") or 0, OLD, p.now()), "goals": out}


def status(p, ctx, app: str | None = None) -> list[dict]:
    rows = (row(p, ctx, p.stored_spec(ctx, a, e, (ctx.active(a, e) or {}).get("release") or "")) for a, e in p.all_active(ctx) if not app or a == app)
    return [r for r in rows if r]


def words(name: str, g: dict) -> str:
    goal = f"at most {g['goal'] * 100:.4g} % of the answers are errors" if name == "errors" else f"95 % of the answers come within {g['goal']:g} ms"
    if g["of"] is None:
        return f"{goal}: not looked at yet"
    if not g["of"]:
        return f"{goal}: no requests in the last day"
    used = f"{g['used']:.0%} of" if g["used"] < 2 else f"{g['used']:.0f} times"
    return f"{goal}: {g['bad']} of {plural(g['of'], 'request')} missed it in the last day, {used} what is allowed"


def human(rows: list[dict]) -> str:
    out = []
    for r in rows:
        out.append(f"{r['app']}/{r['env']}" + ("" if r["current"] else f": last looked at {r['at']}, which is too long ago" if r["at"] else ""))
        for name, g in r["goals"].items():
            out += [f"  {words(name, g)}"] + ([f"  BROKEN since {g['since']}: {g['why']}"] if g["breached"] else [])
    return "\n".join(out) or "no app has an objective: slo_error_rate or slo_p95_ms in its paas.toml (docs/objectives.md)"


def findings(p, ctx) -> list[dict]:
    """Medium: whoever is to know it now was told by the event."""
    return [issues.finding("medium", f"{r['app']}/{r['env']} does not keep its objective", [g["why"], f"since {g['since']}"], [], [
        issues.act(f"pctl signals {r['app']} {r['env']}", "safe", "which release it is, against the one before"),
        issues.act(f"pctl logs {r['app']} {r['env']}", "safe", "")], subject=f"{r['app']}/{r['env']}")
        for r in status(p, ctx) for g in r["goals"].values() if g["breached"] and r["current"]]
