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

import canarystate
import routing
import safefs

STATE = "canary.json"
LIMIT = 4 << 20
DEFAULTS = {"canary_steps": [10, 50], "canary_step_seconds": 300, "canary_min_requests": 50,
            "canary_require_traffic": False, "canary_slo_error_rate": None, "canary_slo_p95_ms": None,
            "canary_step_rules": None, "canary_segment": None}
RULES = {"slo_error_rate": "canary_slo_error_rate", "slo_p95_ms": "canary_slo_p95_ms", "seconds": "canary_step_seconds", "min_requests": "canary_min_requests",
         "require_traffic": "canary_require_traffic"}         # what one step may say otherwise, and whose place it takes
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
    steps, segment = s["canary_steps"], s["canary_segment"]
    if not isinstance(steps, list) or not 1 <= len(steps) <= 5 or \
            not all(isinstance(x, int) and not isinstance(x, bool) and (0 if segment else 1) <= x <= 99 for x in steps) or \
            steps != sorted(set(steps)):
        out.append("canary_steps must be 1 to 5 increasing whole percentages between 1 and 99, e.g. [10, 50]; the first may be 0 with a canary_segment")
    if segment is not None and (why := canarystate.segment_wrong(segment)):
        out.append(f"canary_segment {why}")
    rules = s["canary_step_rules"]
    if rules is not None and (not isinstance(rules, list) or not isinstance(steps, list) or len(rules) != len(steps) or not all(isinstance(r, dict) for r in rules)):
        out.append("canary_step_rules has one table for each of canary_steps, {} for a step without its own")
    elif rules:
        for i, r in enumerate(rules):
            out += [f"canary_step_rules, step {i + 1}: unknown setting {k}" for k in sorted({*r} - {*RULES})]
            out += [f"canary_step_rules, step {i + 1}: {x}" for x in _numbers({**s, **{RULES[k]: v for k, v in r.items() if k in RULES}}) if x not in _numbers(s)]
    out += _numbers(s)
    if not envc.get("hosts"):
        out.append("a canary needs a public host: it splits that host's traffic")
    if envc.get("private") is True or envc.get("preview"):
        out.append("a canary splits public traffic: not for private environments or previews")
    return out


def _numbers(s: dict) -> list[str]:
    out = []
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
    return out


def slo_of(s: dict) -> dict | None:
    """The release's own objective from its settings, or None when it has none."""
    slo = {k: v for k, v in (("error_rate", s.get("canary_slo_error_rate")), ("p95_ms", s.get("canary_slo_p95_ms")))
           if v is not None}
    return slo or None


def _more(s: dict) -> dict:
    """What a record holds of the settings beyond the release's own: a rule for each step when one has its own, and whom the canary always gets."""
    out = {}
    if s.get("canary_step_rules"):
        out["rules"] = []
        for r in s["canary_step_rules"]:
            t = {**s, **{RULES[k]: v for k, v in r.items()}}
            out["rules"].append({"slo": slo_of(t), "step_seconds": t["canary_step_seconds"], "min_requests": t["canary_min_requests"], "require_traffic": t["canary_require_traffic"]})
    if s.get("canary_segment"):
        out["segment"] = s["canary_segment"]
    return out


# --------------------------------------------------------------------------- state
def path(ctx, app, env):
    return ctx.env_dir(app, env) / STATE


def _copy(ctx, app, env) -> Path:
    """The record a second time, in root's ledger. It is written first (`save`): what is announced is in it."""
    import jobs
    return jobs.mirror_dir(ctx) / app / f"{env}.{STATE}"


def _note(f: Path) -> Path:
    """Beside one of the two: which record both have (canarystate.note)."""
    return f.with_suffix(".both")


def _noted(f: Path) -> dict | None:
    with contextlib.suppress(OSError, ValueError):   # not there, or not to be read: nobody says that both had it
        return safefs.load_json(_note(f), LIMIT)
    return None


def _agree(p, files: list[Path], st: dict) -> None:
    """Both files have this record: that is said beside each of them."""
    for f in files:
        if _noted(f) != canarystate.note(st):
            with contextlib.suppress(OSError):       # without it, one that is lost later makes the other one wait for a person
                p.write_atomic(_note(f), json.dumps(canarystate.note(st)))


def _keeps_copy() -> bool:
    return os.geteuid() == 0 and os.environ.get("PAAS_SANDBOXED") != "1"


def _reading(f: Path) -> tuple:
    """What one of the two files says (canarystate.read). Missing and unreadable are two things: a damaged one was "no canary"."""
    try:
        os.lstat(f)
        return canarystate.read(safefs.load_json(f, LIMIT))
    except (FileNotFoundError, NotADirectoryError):
        return canarystate.ABSENT, None
    except PermissionError:                          # root's ledger, asked for by another account
        return canarystate.HIDDEN, None
    except (OSError, ValueError) as e:
        return canarystate.DAMAGED, str(e)


def _door(ctx) -> dict | None:
    """The routes the front door was given last (routing.apply_routes). None: nobody can say."""
    try:
        table = safefs.load_json(ctx.state / "routes.json")
    except (OSError, ValueError):
        return None
    return table if isinstance(table, dict) else None


def _told(door: dict | None, key: str) -> dict | None:
    """The canary the front door was told last for this environment; {} when it was told of none."""
    if door is None:
        return None
    r = door.get(key)
    if not isinstance(r, dict) or not isinstance(r.get("canary"), dict) or not isinstance(r["canary"].get("release"), str):
        return {}
    return {"previous": r.get("release"), **r["canary"]}


def _over(p, ctx, app: str, env: str):
    """What the environment's other records say about the end of a canary: it serves everybody (cut off in its promotion), it was taken
    back (cut off in its retreat, or a file of before was put there again), or, for one whose own record is gone, another release
    serves now than the one it ran beside."""
    def over(st: dict, own: bool) -> bool:
        act = ctx.active(app, env)
        if act and act.get("release") == st["release"]:
            return True
        if _taken_back(p, ctx, app, env, st):
            return True
        if own:
            return False
        if not act:
            return not (ctx.env_dir(app, env) / "active.json").exists()
        return act.get("release") != st.get("previous")
    return over


def _when(p, ts) -> float:
    with contextlib.suppress(ValueError, TypeError, OverflowError):
        return p.parse_iso(ts)
    return 0.0


def _taken_back(p, ctx, app: str, env: str, st: dict) -> bool:
    """`abort` marks the release as failed before it takes anything away, and writes into the history when all of it is gone."""
    import failures
    m = failures.marker(p, ctx, app, env, st["release"]) or {}
    return m.get("stage") == "canary" and _when(p, m.get("ts")) >= int(st.get("started") or 0) or _retreat_told(p, ctx, app, env, st)


def _retreat_told(p, ctx, app: str, env: str, st: dict) -> bool:
    return any(h.get("result") == "failed" and h.get("stage") == "canary" and h.get("release") == st["release"]
               and _when(p, h.get("ts")) >= int(st.get("started") or 0) for h in ctx.history(app, env))


def _again(p, ctx, app: str, env: str, told: dict | None) -> dict | None:
    """A canary none of whose records can be read, from what the front door was told, the release's own files and the history: at
    the share that was served, and held. None when those do not know of one either."""
    lines = ctx.history(app, env)
    line = next((h for h in reversed(lines) if h.get("result") in ("canary", "active", "failed", "rolled-back")
                 and (not told or h.get("release") == told["release"])), {})
    if not told and line.get("result") != "canary":
        return None
    rid = (told or line).get("release")
    spec = p.stored_spec(ctx, app, env, rid) or {}
    s = {**DEFAULTS, **{k: v for k, v in (spec.get("env_config") or {}).items() if k in DEFAULTS}}
    told, steps, began = told or {}, s["canary_steps"], _when(p, line.get("ts")) or p.now()
    weight = next((w for w in (told.get("weight"), line.get("weight")) if isinstance(w, int)), steps[0])
    if told.get("segment"):                          # who gets it does not change because a file was lost
        s = {**s, "canary_segment": told["segment"]}
    st = {"v": canarystate.FORMAT, "seq": canarystate.seq(told), "release": rid,
          "project": spec.get("project") or f"{app}-{env}-{str(rid)[:12]}",
          "upstream": p.upstream_for(spec) if spec else told.get("name") or told.get("upstream"),
          "previous": told.get("previous") or (ctx.active(app, env) or {}).get("release"),
          "steps": steps, "step": max([i for i, x in enumerate(steps) if x <= weight], default=0), "weight": weight,
          "step_seconds": s["canary_step_seconds"], "min_requests": s["canary_min_requests"],
          "require_traffic": s["canary_require_traffic"], "slo": slo_of(s), "secret": told.get("secret") or secrets.token_hex(16),
          "started": told.get("started") or began, "step_started": began, "source": str(line.get("source") or "recovered"),
          "reason": str(line.get("reason") or "recovered"), "risk": None, "t0": None, "secrets": 0, "evidence": [], **_more(s)}
    if bad := canarystate.wrong(st):
        p.log("error", "a canary's record cannot be made again", app=app, env=env, error=bad)
        return None
    return canarystate.doubt(st, "none of its records can be read: it goes on at the share the front door served")


def _look(p, ctx, app: str, env: str, door) -> tuple:
    """(what counts, the record, what each of the two files says). Reads only."""
    first, told = _reading(path(ctx, app, env)), _told(door, f"{app}/{env}")
    copy = (canarystate.HIDDEN, None) if os.environ.get("PAAS_SANDBOXED") == "1" else _reading(_copy(ctx, app, env))     # the panel does not ask
    if copy[0] == canarystate.ABSENT and first[0] == canarystate.LIVE and not _keeps_copy():
        copy = canarystate.HIDDEN, None              # whoever writes no copy misses none
    beside = None
    if canarystate.LIVE in (first[0], copy[0]) and canarystate.HIDDEN != copy[0] and first[0] != copy[0]:
        beside = _noted((_copy if first[0] == canarystate.LIVE else path)(ctx, app, env))
    what, st = canarystate.resolve(first, copy, told, _over(p, ctx, app, env), beside)
    if what == canarystate.LOST:
        st = _again(p, ctx, app, env, told)
        what = what if st else canarystate.GONE
    return what, st, first, copy


def load(p, ctx, app, env, door=()) -> dict | None:
    """The canary that runs in this environment. A record that was lost or damaged does not end it (canarystate)."""
    what, st, *_ = _look(p, ctx, app, env, _door(ctx) if door == () else door)
    return st if what in (canarystate.LIVE, canarystate.DOUBT, canarystate.LOST) else None


def _write(p, ctx, app: str, env: str, rec: dict, restrains: bool = False) -> None:
    """The copy first. `restrains`: a decision that holds something back counts as soon as one of the two has it. Until both have it nothing says that they do,
    and the one from before it goes, if it can: it must not count when it is alone (canarystate)."""
    failed, done, files = [], 0, [_copy(ctx, app, env), path(ctx, app, env)]
    for f in files if restrains else ():
        with contextlib.suppress(OSError):
            _note(f).unlink()
    for f in files[0 if _keeps_copy() else 1:]:
        try:
            if f != path(ctx, app, env):
                import jobs
                jobs.make_ledger(ctx, app)
            p.write_atomic(f, json.dumps(rec, indent=1))
            done += 1
        except OSError as e:
            if not restrains:
                raise
            failed.append((f, e))
            p.log("error", "one of the two records of a canary could not be written", app=app, env=env, error=str(e)[:200])
    if failed and not done:
        raise failed[0][1]
    for f, _ in failed:
        with contextlib.suppress(OSError):
            f.unlink()
    if done == 2:
        _agree(p, files, rec)


def save(p, ctx, app, env, st: dict, restrains: bool = False) -> None:
    st.update(v=canarystate.FORMAT, seq=canarystate.seq(st) + 1)
    _write(p, ctx, app, env, st, restrains)


def _end(p, ctx, app: str, env: str, st: dict, why: str, back: dict | None = None) -> None:
    """It is over: written down before the front door is told, so a cut-off here is not taken for a record that was lost.
    `forget` follows when the door knows. `back`: it is taken back, and whoever finds a cut-off ends that too (`_settle`)."""
    rec = canarystate.end(st, why, p.iso(), back)
    f = path(ctx, app, env)
    try:
        p.write_atomic(_copy(ctx, app, env) if _keeps_copy() else f, json.dumps(rec))
    except OSError:                                  # no room to write: to remove them needs none
        forget(ctx, app, env)
    if _keeps_copy():
        with contextlib.suppress(FileNotFoundError):
            f.unlink()


def forget(ctx, app, env) -> None:
    for f in (path(ctx, app, env), _copy(ctx, app, env)):
        for x in (_note(f), f):
            with contextlib.suppress(OSError):
                x.unlink()


def _places(ctx, door: dict | None) -> list[tuple[str, str]]:
    """Every environment that one of the three places names a canary for."""
    import jobs
    own, led = ctx.state / "apps", jobs.mirror_dir(ctx)
    found = {(f.parent.parent.name, f.parent.name) for f in own.glob(f"*/*/{STATE}")} if own.is_dir() else set()
    if os.environ.get("PAAS_SANDBOXED") != "1":       # the panel does not ask
        with contextlib.suppress(PermissionError):
            found |= {(f.parent.name, f.name[:-len(STATE) - 1]) for f in led.glob(f"*/*.{STATE}")}
    found |= {tuple(k.split("/", 1)) for k, r in (door or {}).items() if "/" in k and _told(door, k)}
    return sorted(found)


def all_running(p, ctx) -> list[tuple[str, str, dict]]:
    out, door = [], _door(ctx)
    for app, env in _places(ctx, door):
        try:
            st = load(p, ctx, app, env, door)
        except Exception as e:  # noqa: BLE001 - one environment never stops the others
            p.log("error", "a canary's record cannot be told", app=app, env=env, error=str(e)[:200])
            continue
        if st:
            out.append((app, env, st))
    return out


def settle(p, ctx) -> None:
    """Root, under the lock: both files say what counts again, and what was cut off is finished. A canary whose records do not
    say what was decided last is held, and the doctor names it."""
    door = _door(ctx)
    for app, env in _places(ctx, door):
        try:
            _settle(p, ctx, app, env, door)
        except Exception as e:  # noqa: BLE001 - one environment never stops the others; the next pass tries again
            p.log("error", "a canary's record could not be settled", app=app, env=env, error=str(e)[:200])


def _settle(p, ctx, app: str, env: str, door) -> None:
    import setaside
    what, st, first, copy = _look(p, ctx, app, env, door)
    f = path(ctx, app, env)
    if what in (canarystate.LOST, canarystate.GONE) and first[0] == canarystate.DAMAGED:
        setaside.away(p, ctx, f, f"{app}/{env}: neither the record of its canary nor the copy can be read")
    if what == canarystate.LIVE:
        if first != (canarystate.LIVE, st) or _keeps_copy() and copy != (canarystate.LIVE, st):
            _write(p, ctx, app, env, st)
        elif _keeps_copy():
            _agree(p, [_copy(ctx, app, env), f], st)
    elif what in (canarystate.DOUBT, canarystate.LOST):
        st["held"]["at"] = p.iso()
        save(p, ctx, app, env, st, restrains=True)
        ctx.event("deploy.canary_record_lost", app=app, env=env, release=st["release"], weight=st["weight"], serving=st["previous"],
                  reason=st["held"]["why"])
    elif what == canarystate.ENDED:
        p.apply_routes(ctx, p.routes_from_state(ctx))
        back = canarystate.retreat(copy[1]) or canarystate.retreat(first[1]) or \
            st and _taken_back(p, ctx, app, env, st) and {"canary": st, "by": "watchdog", "failed": True, "why": "its retreat was cut off"}
        if back and not _retreat_told(p, ctx, app, env, back["canary"]) and (ctx.active(app, env) or {}).get("release") != back["canary"]["release"]:
            _retreated(p, ctx, app, env, back["canary"], back["why"], by=back["by"], failed=back["failed"])
        forget(ctx, app, env)
    elif what == canarystate.GONE:
        forget(ctx, app, env)


def _split(p, ctx, key: str, st: dict) -> dict:
    """The canary as the front door is told of it, with enough to know it again by (`_told`)."""
    up = p.with_addresses(ctx, {key: {"upstream": st["upstream"], "release": st["release"]}})[key]
    return {"upstream": up["upstream"], "name": st["upstream"], "release": st["release"], "weight": st["weight"], "secret": st["secret"],
            "started": st["started"], "seq": canarystate.seq(st), "held": bool(st.get("held")), **({"segment": st["segment"]} if st.get("segment") else {})}


def overlay(p, ctx, routes: dict) -> dict:
    """routes_from_state: an environment in a canary serves both releases (render_caddy reads route["canary"])."""
    door = _door(ctx)
    for app, env in _places(ctx, door):
        key = f"{app}/{env}"
        if key not in routes:
            continue
        try:
            st = load(p, ctx, app, env, door)
            split = _split(p, ctx, key, st) if st else None
        except Exception as e:  # noqa: BLE001 - what cannot be told of one leaves its split as it is, and every other app's routes alone
            p.log("error", "a canary's share cannot be told: it stays as it was", app=app, env=env, error=str(e)[:200])
            split = {k: v for k, v in (_told(door, key) or {}).items() if k != "previous"}
        if split:
            routes[key] = {**routes[key], "canary": split}
    return routes


def p_upstreams(up: str) -> list[str]:
    return [u for u in str(up or "").split(",") if u]


def caddy_routes(r: dict, hosts: list[str], headers: dict) -> list[dict]:
    """The routes for an environment in a canary: an opt-in (cookie) that always reaches the canary, so does its segment, then the split.
    The split is sticky (a cookie names the upstream; a new browser is placed by weight), and the release label of
    each answer is the release that really served it."""
    c = r["canary"]
    stable, canary = (list(dict.fromkeys(p_upstreams(x["upstream"]))) for x in (r, c))      # one that stands in for another is named twice
    weights = canarystate.shares(len(stable), len(canary), c["weight"])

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
    named = [{**forced, "match": [{"host": hosts, **canarystate.segment_match(c["segment"])}]}] if c.get("segment") else []
    both = stable + canary if c["weight"] else stable       # a step of 0: the segment alone has it
    split = {"match": [{"host": hosts}], "handle": [
        who,
        proxy(both, "{paas_served}", {"policy": "cookie", "name": STICKY_COOKIE, "secret": c["secret"],
                                      "fallback": {"policy": "weighted_round_robin", "weights": weights[:len(both)]}})],
        "terminal": True}
    return [forced, *named, split]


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
          "t0": t0, "secrets": secrets_n, "evidence": [], **_more(s)}
    try:
        save(p, ctx, app, env, st)
        p.apply_routes(ctx, p.routes_from_state(ctx))
        host = name_to_split(p, ctx, spec)
        if bad := routing.proven(p, ctx, spec, lambda: p.probe_canary(ctx, host, spec["meta"]["health_path"])):
            raise CanaryError(f"the edge does not reach the canary ({bad})")
    except Exception:
        _end(p, ctx, app, env, st, "it did not start")
        if not p.restore_routes(ctx, app, env, "canary start failed"):     # reported by itself; the start's error stands
            forget(ctx, app, env)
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
    rule, test = canarystate.rule(st), {}
    v = intel.regression_verdict(new, old, int(rule["min_requests"]), test)
    slo = rule["slo"]
    if slo:                 # the step's objective, or the release's own: a breach retreats as a regression does (docs/canary.md)
        o = intel.slo_verdict(new, slo, int(rule["min_requests"]), test)
        if o["verdict"] == "regression":
            v = {"verdict": "regression",
                 "reason": o["reason"] if v["verdict"] != "regression" else f"{v['reason']}; {o['reason']}"}
        elif o["verdict"] == "insufficient-data" and v["verdict"] == "ok":
            v = o
        v = {**v, "objective": {**slo, "verdict": o["verdict"], "reason": o["reason"]}}
    strip = lambda d: {k: x for k, x in d.items() if k != "hist"}  # noqa: E731 - the buckets stay out of the record
    return {"canary": strip(new), "stable": strip(old), **v, "test": test}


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


def _refresh(p, ctx) -> None:
    with contextlib.suppress(Exception):     # container addresses can change: keep the split's upstreams current
        p.apply_routes(ctx, p.routes_from_state(ctx))     # a refresh: the split stays as it was when it fails


def judge(p, ctx, app: str, env: str, st: dict, server=None) -> str | None:
    spec = p.stored_spec(ctx, app, env, st["release"]) or {}
    envc = spec.get("env_config") or {}
    copies = spec.get("_copies") or (envc.get("replicas", 1) if isinstance(envc.get("replicas", 1), int) else 1)
    n = (len(spec.get("compose", {}).get("services", {})) or 1) + max(0, copies - 1)
    if st.get("held"):                       # waits for a person: no step, no second retreat (see hold)
        _refresh(p, ctx)                     # and the front door knows that it is held
        return None
    if not p.release_healthy(app, env, st["release"], n):
        if server and server.leaves_all(p.containers([f"paas.app={app}", f"paas.env={env}", f"paas.release={st['release']}"]), n):
            return None                      # neither a step nor a retreat
        try:
            abort(p, ctx, app, env, "the canary's containers are not healthy", by="watchdog")
        except p.RollbackHeld:
            _refresh(p, ctx)                 # the front door knows that it is held
            return f"{app}/{env}: canary {st['release'][:12]} unhealthy, HELD: the database does not allow a retreat"
        return f"{app}/{env}: canary {st['release'][:12]} unhealthy, retreated"
    ev = evidence(p, ctx, app, env, st)
    if ev["verdict"] == "regression":
        try:
            own = ev["reason"].startswith("objective broken")       # the release before may have been as bad: that is not compared
            abort(p, ctx, app, env, ev["reason"] if own else f"regression against the previous release: {ev['reason']}", by="watchdog", ev=ev)
        except p.RollbackHeld:
            _refresh(p, ctx)
            return (f"{app}/{env}: canary {st['release'][:12]} regressed ({ev['reason']}), HELD: the database does not "
                    "allow a retreat")
        return f"{app}/{env}: canary {st['release'][:12]} regressed ({ev['reason']}), retreated"
    _refresh(p, ctx)
    elapsed, rule = p.now() - st["step_started"], canarystate.rule(st)
    if elapsed < rule["step_seconds"]:
        return None
    thin = ev["verdict"] == "insufficient-data"
    if thin and (rule["require_traffic"] or elapsed < rule["step_seconds"] * MAX_WAIT_STEPS):
        return None
    return advance(p, ctx, app, env, st, ev, by="watchdog", thin=thin)


def _judged(p, st: dict, ev: dict, decision: str, by: str, **more) -> dict:
    """One line of the evidence: what was seen on both sides, which test it was held to, what was decided, when and by whom."""
    return {"step": st["step"] + 1, "weight": st["weight"], "seconds": round(p.now() - st["step_started"]), "at": p.iso(), "verdict": ev.get("verdict"),
            "reason": ev.get("reason"), "canary": ev.get("canary"), "stable": ev.get("stable"), "test": ev.get("test"), "decision": decision, "by": by,
            **({"objective": ev["objective"]} if ev.get("objective") else {}), **({"segment": st["segment"]} if st.get("segment") else {}), **more}


def advance(p, ctx, app, env, st, ev, *, by: str, thin: bool = False, forced: bool = False) -> str:
    on = st["step"] + 1 < len(st["steps"]) and not forced
    st["evidence"].append(_judged(p, st, {**ev, "verdict": "promoted by hand"} if forced else ev,
                                  f"on to {st['steps'][st['step'] + 1]}%" if on else "promoted", by, thin=thin))
    if on:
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
    import ports
    failures.clear(ctx, app, env, st["release"])
    hostclaims.goes_live(p, ctx, spec, st["source"], st["previous"], *hostclaims.settled(p, ctx, f"{app}/{env}", spec["env_config"].get("hosts"))[:2])
    _end(p, ctx, app, env, st, "promoted")
    ports.keep(p, ctx)                               # these go over at once: a connection has no path and no visitor to divide them by
    p.apply_routes(ctx, p.routes_from_state(ctx))
    forget(ctx, app, env)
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


def hold(p, ctx, app: str, env: str, st: dict, why: str, cmp: dict, *, by: str, ev: dict | None = None) -> dict:
    """The retreat is not safe: the canary keeps its containers and its share of traffic, stops stepping, and waits
    for a person (docs/canary.md, "A retreat the database does not allow")."""
    first = not st.get("held")
    st["held"] = {"at": p.iso(), "by": by, "why": why[:300], "state": cmp["state"], "changes": cmp["changes"][:10]}
    if first and ev:
        st["evidence"].append(_judged(p, st, ev, "held", by))
    save(p, ctx, app, env, st, restrains=True)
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
        held = hold(p, ctx, app, env, st, why, cmp, by=by, ev=ev)
        hint = (f"the canary keeps serving its {st['weight']}%. Decide: pctl canary promote {app} {env} (forward), "
                f"pctl canary abort {app} {env} --schema-changed-ok (back, if the older code reads this schema), or "
                f"deploy a fix (docs/canary.md)")
        raise p.RollbackHeld(f"{app}/{env}: canary {st['release'][:12]} not retreated: {decision['why']}" +
                             (f" ({'; '.join(held['changes'][:3])})" if held["changes"] else ""), cmp, hint=hint)
    if mark_failed:                         # the decision first: a crash below retreats again, never deploys it again
        import failures
        failures.mark(p, ctx, app, env, st["release"], "canary", final="its canary was taken back")
    _end(p, ctx, app, env, st, why, {"by": by, "failed": mark_failed})
    p.apply_routes(ctx, p.routes_from_state(ctx))
    changed = _retreated(p, ctx, app, env, st, why, by=by, ev=ev, cmp=cmp, failed=mark_failed, accepted=schema_changed_ok, superseded=superseded)
    forget(ctx, app, env)
    return {"aborted": st["release"], "serving": st["previous"], "reason": why,
            **({"database": changed} if changed else {})}


def _retreated(p, ctx, app: str, env: str, st: dict, why: str, *, by: str, ev: dict | None = None, cmp: dict | None = None,
               failed: bool = True, accepted: bool = False, superseded: bool = False) -> dict | None:
    """What follows when the front door sends nobody to it any more; also for a retreat that was cut off there."""
    cmp = cmp or {"state": "same", "changes": []}
    spec = p.stored_spec(ctx, app, env, st["release"]) or \
        {"app": app, "env": env, "release": st["release"], "project": st["project"]}
    p.teardown(ctx, app, env, st["release"], st["project"])
    # The previous release served on the same database all along; what changed since it went live is reported
    changed = None
    if cmp["state"] in ("changed", "unknown"):
        changed = cmp
        ctx.event("deploy.schema_changed", app=app, env=env, release=st["release"], changes=cmp["changes"][:10],
                  serving=st["previous"], state=cmp["state"], during="canary",
                  accepted=bool(accepted), superseded=bool(superseded))
    p.record(ctx, spec, "failed", stage="canary", error=why[:400], weight=st["weight"],
             canary=st["evidence"] + ([_judged(p, st, ev, "taken back", by)] if ev else []), retryable=False,
             **({"schema_changed": changed["changes"][:10]} if changed else {}))
    ctx.event("deploy.canary_aborted", app=app, env=env, release=st["release"], weight=st["weight"], reason=why[:300],
              by=by, serving=st["previous"])
    if failed:
        ctx.event("deploy.failed", app=app, env=env, release=st["release"], stage="canary", error=why[:300],
                  restored=st["previous"])
    return changed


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
        rule = canarystate.rule(st)
        rows.append({"app": a, "env": e, "release": st["release"], "previous": st["previous"], "weight": st["weight"],
                     "steps": st["steps"], "step": st["step"], "step_seconds": rule["step_seconds"],
                     "step_left": max(0, round(rule["step_seconds"] - (p.now() - st["step_started"]))), "objective": rule["slo"], "segment": st.get("segment"),
                     "started": p.iso(st["started"]), "now": ev, "evidence": st["evidence"],
                     **({"held": st["held"]} if st.get("held") else {})})
    return rows


def past(p, ctx, app: str, env: str | None = None) -> list[dict]:
    """The canaries that ended, the last first: how, and what each step was judged on."""
    out = []
    for e in [env] if env else sorted(d.name for d in ctx.env_dir(app, "x").parent.glob("*/")):
        for h in ctx.history(app, e):
            if h.get("result") in ("active", "failed") and isinstance(h.get("canary"), list):
                out.append({"app": app, "env": e, "release": h.get("release"), "ts": h.get("ts"), "result": "promoted" if h["result"] == "active" else "taken back",
                            "why": h.get("error"), "steps": h["canary"]})
    return sorted(out, key=lambda r: str(r["ts"]), reverse=True)


def _numbers_of(t: dict) -> list[str]:
    out = []
    for k, what in (("errors", "5xx against the release before"), ("objective_errors", "5xx against the objective"), ("objective_p95_ms", "slower than the objective")):
        if x := t.get(k):
            seen = f"{x['slower']} of {x['of']} over {x['than_ms']} ms" if "slower" in x else f"{x['new']} of {x.get('of', (t.get('requests') or {}).get('new'))}"
            out.append(f"{what}: {seen}, allowed {x['allowed_rate']:.2%}, p = {x['p']:.2g} (fails below {x['fails_below']})")
    if x := t.get("p95_ms"):
        out.append(f"p95 {x['new']} ms, at most {x['at_most']:g} ms")
    return out


def told(rows: list[dict]) -> str:
    out = []
    for r in rows:
        out.append(f"{r['ts']}  {r['app']}/{r['env']}  {str(r['release'])[:12]}  {r['result']}" + (f": {r['why']}" if r.get("why") else ""))
        for s in r["steps"]:
            out.append(f"  step {s.get('step', '?')}, {s.get('weight')}%, {s.get('seconds', '?')} s: {s.get('decision') or s.get('verdict')} by {s.get('by', 'the watchdog')}"
                       f" ({s.get('reason')})" + (", on few requests" if s.get("thin") else ""))
            out += [f"    {x}" for x in _numbers_of(s.get("test") or {})]
    return "\n".join(out) or "no canary has ended here"


def human(rows: list[dict]) -> str:
    if not rows:
        return "no canary is running"
    out = []
    for r in rows:
        now = r.get("now") or {}
        held = f"\n  HELD, waits for you: {r['held'].get('why')}" if r.get("held") else ""
        s, o = r.get("segment"), r.get("objective") or {}
        held += "\n  always the canary: " + (f"the header {s['header']}: {s['value']}" if "header" in s else f"the cookie {s['cookie']}={s['value']}") if s else ""
        held += "\n  this step's objective: " + ", ".join([f"at most {o['error_rate']:.2%} 5xx"] * ("error_rate" in o) + [f"p95 {o['p95_ms']} ms"] * ("p95_ms" in o)) if o else ""
        out.append(f"{r['app']}/{r['env']}: {r['release'][:12]} at {r['weight']}% (step {r['step'] + 1}/{len(r['steps'])}, "
                   f"{r['step_left']} s left) vs {r['previous'][:12]}: {now.get('verdict', '?')} - {now.get('reason', '')}{held}")
    return "\n".join(out)
