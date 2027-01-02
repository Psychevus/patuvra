"""An app runs as many copies as its load asks for, between `replicas` and `replicas_max` (docs/replicas.md, "By itself"; the rule: scalerule.py).

    replicas = 1             # at least
    replicas_max = 4         # at most
    scale_cpu = 70           # percent of its copies' `cpus` that are meant to be in use
    scale_requests = 40      # requests a second that one copy is meant to answer (0: not asked)
    scale_down_after = 600   # seconds of less load before copies go

The watchdog measures with each pass. How many run now is written down beside the release that serves (scale.json) and is no part of it: every start of the release,
the front door and the memory that is set aside read it through copycount.py. The file is in the state tree, which the panel can write: a number outside the two limits
counts as the nearer one, and nothing else of it decides."""
from __future__ import annotations

import contextlib
import json
import time

import clock
import comeup
import copycount
import dockerask
import issues
import safefs
import scalerule
from copycount import STATE, limits, read
from words import plural

YOUNG = 60                    # seconds in which a new container's work is its own start
WINDOW = (20, 300)            # seconds between two looks from which a load can be told
IDLE = 0.05                   # share of the server's processors that must be idle for one more copy to be of use
RESERVE_MB = 256              # of free memory that stays free
RETRY = 600                   # seconds after a copy that did not start
ANSWER = 60                   # seconds, at most, that a new copy is waited for: the pass has other apps to look at
DEFAULTS = {"scale_cpu": 70, "scale_requests": 0, "scale_down_after": 600}


def _write(p, ctx, app: str, env: str, rec: dict) -> None:
    p.write_atomic(ctx.env_dir(app, env) / STATE, json.dumps(rec, indent=1))


# --------------------------------------------------------------------------------------------- what is measured
def measure(p, ctx, spec: dict, cs: list[dict], was: dict) -> tuple[dict, dict, int]:
    """(the measures, what to remember for the next look, copies that were measured). Only copies that answer and are past their start count."""
    envc, now = spec["env_config"], time.monotonic()
    front = [c for c in cs if c["Config"]["Labels"].get("paas.service") == spec["meta"]["route_service"]]
    ready = [c for c in front if dockerask.answers(c) and p.now() - _began(p, c) >= YOUNG]
    used = {c["Id"]: comeup.cpu_seconds(c) for c in ready}
    busy, total = _host()
    keep = {"at": now, "cpu": used, "host": [busy, total]}
    span, out = now - float(was.get("at") or 0), {}
    both = [i for i in used if i in (was.get("cpu") or {}) and used[i] >= was["cpu"][i] > 0]
    if WINDOW[0] <= span <= WINDOW[1] and both and len(both) == len(ready):
        cores = sum(used[i] - was["cpu"][i] for i in both) / span
        out["cpu"] = {"load": round(cores, 3), "each": float(envc["cpus"]) * envc.get("scale_cpu", DEFAULTS["scale_cpu"]) / 100, "unit": "processors"}
    if goal := envc.get("scale_requests", 0):
        with contextlib.suppress(OSError, ValueError, KeyError):
            import intel
            first = int(p.now() // 60) - 1                    # the minute before and what there is of this one
            hosts = set(p.routes_table(ctx).get(f"{spec['app']}/{spec['env']}", {}).get("hosts", []))
            seen = intel.window_signals(p.signals_store(ctx, 2), hosts, first * 60)
            out["requests"] = {"load": round(int((seen.get(spec["release"]) or {}).get("requests", 0)) / max(60.0, p.now() - first * 60), 2), "each": float(goal), "unit": "requests a second"}
    h0 = was.get("host") or [0, 0]
    keep["idle"] = round(1 - (busy - h0[0]) / (total - h0[1]), 3) if total > h0[1] > 0 else None
    return out, keep, len(ready)


def _began(p, c: dict) -> float:
    with contextlib.suppress(ValueError, KeyError, TypeError):
        return p.parse_iso(c["State"]["StartedAt"])
    return p.now()


def _host() -> tuple[int, int]:
    """(busy, all) ticks of this server's processors since it started."""
    with contextlib.suppress(OSError, ValueError, IndexError):
        t = [int(x) for x in safefs.read_text("/proc/stat").splitlines()[0].split()[1:9]]
        return sum(t) - t[3] - t[4], sum(t)
    return 0, 0


# --------------------------------------------------------------------------------------------- one look
def look(p, ctx, app: str, env: str, spec: dict, cs: list[dict], seen: dict) -> str:
    """The watchdog, for an app all of whose containers are there. What it did, or ""."""
    key, envc, lim = f"{app}/{env}", spec["env_config"], limits(spec["env_config"])
    if not lim:
        seen.pop(key, None)
        (ctx.env_dir(app, env) / STATE).unlink(missing_ok=True)
        return ""
    import canary
    if canary.load(p, ctx, app, env):                 # two releases share the load, each has a part of it: what is seen is not what will be
        seen[key] = {}
        return ""
    if said := _over(p, ctx, spec, cs):               # a removal that was cut off, or its limits are lower now
        return said
    n, rec, was = copycount.now(p, spec), read(ctx, app, env), seen.get(key) or {}
    measures, keep, ready = measure(p, ctx, spec, cs, was)
    want, by = scalerule.wanted(n, measures) if measures and ready else (None, "")
    if want is not None and want <= n and len(measures) < 1 + bool(envc.get("scale_requests")):
        want, by = None, ""                           # what is missing might have asked for more: with a part of it copies come, and none go
    to, past = scalerule.decide(n, *lim, want, was.get("past") or [], keep["at"], envc.get("scale_down_after", DEFAULTS["scale_down_after"]))
    seen[key] = {**keep, "past": past}
    rec = {**rec, "copies": n, "wanted": want, "by": by or None, "measures": measures, "at": p.iso()}
    why = _why(by, measures, ready) if want is not None else "its limits are other ones now"
    if to >= n > lim[0] and (beyond := p.committed_memory(ctx) - p.parse_size(ctx.p["memory_budget"])) > 0:      # it is less now, or a new app was given the room
        to, why = max(lim[0], n - -(-beyond // p.parse_size(envc["memory"]))), "more memory is set aside than memory_budget allows"
    limited = rec.get("limited") if want is None or want > n else None          # so it stays until a look says otherwise
    if to > n and clock.within(rec.get("failed") or 0, RETRY, p.now()):
        to = n
    if to > n:
        to, limited = room(p, ctx, spec, n, to, keep["idle"])
    elif n == lim[1] and len(past) >= scalerule.UP_LOOKS and min(w for _, w in past[-scalerule.UP_LOOKS:]) > n:
        limited = f"replicas_max allows {n}"
    rec["limited"] = limited or None
    if limited and p.once_per(ctx, app, env, "scale-limited", 6 * 3600):
        ctx.event("scale.limited", app=app, env=env, copies=to, wanted=want, why=limited)
    if to != n:
        return change(p, ctx, spec, to, rec, why)
    _write(p, ctx, app, env, rec)
    return ""


def _why(by: str, measures: dict, ready: int) -> str:
    m = measures[by]
    return f"{m['load']:g} {m['unit']} in {plural(ready, 'copy', 'copies')}, {m['each']:g} are meant for one"


def room(p, ctx, spec: dict, n: int, to: int, idle: float | None) -> tuple[int, str]:
    """As many of them as the memory that is set aside, and the memory that is free, have room for. (copies, why not all)"""
    import builder
    one = p.parse_size(spec["env_config"]["memory"])
    left = p.parse_size(ctx.p["memory_budget"]) - p.committed_memory(ctx)
    if idle is not None and idle < IDLE:
        return n, f"the processors of this server are all in use ({idle:.0%} idle): one more copy would only take from the others"
    fit = int(max(0, min(left // one, (builder.mem_available_mb() - RESERVE_MB) * (1 << 20) // one)))
    if n + fit >= to:
        return to, ""
    return n + fit, f"a copy needs {p.fmt_bytes(one)}, and there is room for {fit or 'no'} more ({p.fmt_bytes(max(0, left))} of memory_budget are left)"


def change(p, ctx, spec: dict, to: int, rec: dict, why: str) -> str:
    """Written down first: cut off after that, the watchdog brings the copies that are missing, or takes those that are too many."""
    app, env, rid, n = spec["app"], spec["env"], spec["release"], copycount.now(p, spec)
    fresh = p.load_release(ctx, app, env, rid) if to > n else spec
    if to > n and fresh["violations"]:
        _write(p, ctx, app, env, {**rec, "failed": p.now(), "limited": f"this server's rules do not allow its release any more: {fresh['violations'][0]}"})
        return ""
    _write(p, ctx, app, env, {**rec, "copies": to, "changed": p.iso(), "why": why, "from": n, "failed": None})
    fresh["_copies"] = to
    if to > n:
        p.materialize_secrets(ctx, fresh)
        had = {c["Id"] for c in _front(p, spec)}
        r = p.run(p.compose_cmd(fresh["project"], p.stage_release(ctx, fresh), "up", "-d", "--no-recreate", "--no-deps", "--pull", "never",
                                fresh["meta"]["route_service"]), check=False, timeout=600)
        if r.returncode != 0:                          # what did start of it goes with the next look
            _write(p, ctx, app, env, {**rec, "failed": p.now(), "limited": f"a copy did not start: {p.tail_text(p.redact(r.stderr or ''), 200)}"})
            return f"{app}/{env}: {plural(to, 'copy', 'copies')} instead of {n} were wanted ({why}), and one did not start"
        for _ in range(min(ANSWER, int(spec["env_config"]["wait_timeout"]))):
            if all(dockerask.answers(c) for c in _front(p, spec) if c["Id"] not in had):
                break                                  # a copy gets requests from when it answers (transitions._in_place_of): one that takes longer, with the next pass
            time.sleep(1)
        p.apply_routes(ctx, p.routes_from_state(ctx))
    else:
        _over(p, ctx, fresh, p.containers([f"paas.app={app}", f"paas.env={env}", f"paas.release={rid}"]))
    ctx.event("scale.up" if to > n else "scale.down", app=app, env=env, release=rid, copies=to, was=n, why=why)
    return f"{app}/{env}: {plural(to, 'copy', 'copies')} instead of {n}: {why}"


def _front(p, spec: dict) -> list[dict]:
    return [c for c in p.containers([f"paas.app={spec['app']}", f"paas.env={spec['env']}", f"paas.release={spec['release']}"])
            if (c["Config"]["Labels"] or {}).get("paas.service") == spec["meta"].get("route_service")]


def _over(p, ctx, spec: dict, cs: list[dict]) -> str:
    """Copies beyond the number that is meant are taken away: no more requests, time for those they answer, then each one's own stop."""
    import transitions
    front = [c for c in cs if (c["Config"]["Labels"] or {}).get("paas.service") == spec["meta"].get("route_service")]
    if (extra := len(front) - copycount.now(p, spec)) <= 0:
        return ""
    names = [c["Name"].lstrip("/") for c in sorted(front, key=lambda c: (dockerask.answers(c), -_number(c)))[:extra]]     # one that does not answer first, then the last made
    try:
        transitions.leave(p, ctx, *names)
        p.apply_routes(ctx, p.routes_from_state(ctx))
        time.sleep(float(spec["env_config"].get("drain_seconds", 3)))
        p.run(["docker", "stop", *names], check=False, timeout=620)
        p.run(["docker", "rm", "-f", *names], check=False)
    finally:
        transitions.leave(p, ctx, None)
    p.refresh_live(ctx)
    return f"{spec['app']}/{spec['env']}: {plural(extra, 'copy', 'copies')} taken away"


def _number(c: dict) -> int:
    n = str((c["Config"]["Labels"] or {}).get("com.docker.compose.container-number") or "0")
    return int(n) if n.isdigit() else 0


# --------------------------------------------------------------------------------------------- a release needs the room
def make_room(p, ctx, spec: dict, active: dict | None) -> None:
    """Before a new release starts: it begins with as many copies as run now, when they fit beside what runs. When not even its least do, other apps give
    back what they have beyond their own, the largest first. capacity_check has said that this is enough."""
    budget = p.parse_size(ctx.p["memory_budget"])
    beside = spec["env_config"]["strategy"] in ("blue-green", "canary")

    def peak() -> int:
        import capacity
        return p.committed_memory(ctx, exclude=(spec["app"], spec["env"])) + capacity.memory_of(p, spec) + (capacity.memory_of(p, active) if active and beside else 0)
    lim = limits(spec["env_config"])
    while lim and spec["_copies"] > lim[0] and peak() > budget:
        spec["_copies"] -= 1
    more = []
    for app, env in p.all_active(ctx):
        s = p.stored_spec(ctx, app, env, (ctx.active(app, env) or {}).get("release") or "")
        if s and s.get("_copies") and s["_copies"] > limits(s["env_config"])[0]:
            more.append((p.parse_size(s["env_config"]["memory"]), app, env, s))
    for one, app, env, s in sorted(more, key=lambda x: (-x[0], x[1:3])):
        if (over := peak() - budget) <= 0:
            break
        to = max(limits(s["env_config"])[0], s["_copies"] - -(-over // one))
        change(p, ctx, s, to, read(ctx, app, env), f"{spec['app']}/{spec['env']} needs the memory for a new release")
        if (app, env) == (spec["app"], spec["env"]) and active:
            active["_copies"] = to


def settled(p, ctx, spec: dict) -> None:
    """The new release serves: it goes on with the number it was started with."""
    if limits(spec["env_config"]):
        _write(p, ctx, spec["app"], spec["env"], {**read(ctx, spec["app"], spec["env"]), "copies": spec["_copies"]})


# --------------------------------------------------------------------------------------------- what a person sees
def row(ctx, spec: dict | None) -> dict | None:
    if not spec or not (lim := limits(spec.get("env_config") or {})):
        return None
    r = read(ctx, spec["app"], spec["env"])
    return {"app": spec["app"], "env": spec["env"], "copies": copycount.copies(ctx, spec), "least": lim[0], "most": lim[1],
            **{k: r.get(k) for k in ("wanted", "by", "measures", "at", "changed", "from", "why", "limited")}}


def status(p, ctx, app: str | None = None) -> list[dict]:
    rows = (row(ctx, p.stored_spec(ctx, a, e, (ctx.active(a, e) or {}).get("release") or "")) for a, e in p.all_active(ctx) if not app or a == app)
    return [r for r in rows if r]


def human(rows: list[dict]) -> str:
    out = []
    for r in rows:
        out.append(f"{r['app']}/{r['env']}: {plural(r['copies'], 'copy', 'copies')}, between {r['least']} and {r['most']}")
        for name, m in sorted((r.get("measures") or {}).items()):
            out.append(f"  {m['load']:g} {m['unit']}, {m['each']:g} are meant for one copy")
        if r.get("changed"):
            out.append(f"  since {r['changed']}, {r.get('from')} before: {r.get('why')}")
        if r.get("limited"):
            out.append(f"  {r.get('wanted')} would carry the load better: {r['limited']}")
    return "\n".join(out) or "no app has replicas_max: the number of copies is fixed (docs/replicas.md)"


def findings(p, ctx) -> list[dict]:
    return [issues.finding("medium", f"{r['app']}/{r['env']} has more load than its copies are meant to carry", [
        f"{r['copies']} run, {r['wanted']} would carry the load: {r['limited']}"], [], [
            issues.act("pctl capacity", "safe", "what the memory is set aside for"),
            issues.act("a larger memory_budget in platform.toml when the server has the memory, or a larger server", "changes-state", "")],
        subject=f"{r['app']}/{r['env']}") for r in status(p, ctx) if r.get("limited") and (r.get("wanted") or 0) > r["copies"]]
