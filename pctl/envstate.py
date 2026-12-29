"""One account of an environment, for every surface: what serves, what Git asks for, why they differ, what happens next.

Until 0.25 status, the doctor, `pctl explain`, Situation and Bridge's activity each read the same files and drew their own
conclusion (OPX-19 of the reassessment): an app whose first deploy failed was missing from `status`, had "a previous
release that keeps serving" for the doctor and "no failed deploys" a minute later, and `explain` told an old failure
whatever had happened since. The conclusion is made once now: `holds.decision()` decides what reconcile does,
reconcile writes it down, and `of()` turns it into one record:

    {"app", "env", "state", "said", "next", "serving", "since", "wants", "failure"}

`state` is one word of STATES. `failure` is there when the release Git asks for failed (diagnose.of_record, with the app's
own words first), and gone when it is no longer what stands between Git and the server.
"""
from __future__ import annotations

STATES = {
    "serving": "runs what Git asks for",
    "deploying": "the next reconcile deploys what Git asks for",
    "fetching": "its images are on their way",
    "rehearsing": "it is tried on a copy of the data first",
    "rejected": "the release Git asks for failed and is not tried again by itself",
    "retrying": "the release Git asks for failed and is tried again by itself",
    "held": "a person rolled back, and it stays so",
    "order": "waits for the environment before it",
    "handover": "keeps a name until the one that gets it answers on it",
    "approval": "waits for a person's approval",
    "release-command": "its release command was cut off; a person says what it did",
    "canary": "a canary of the new release is running",
    "blocked": "what Git asks for is against this server's policy",
    "unreadable": "its files in Git cannot be read",
    "first-image": "no image was built yet",
    "off": "switched off in Git",
    "gone": "Git does not ask for it any more",
    "fenced": "this server gave its role to a standby",
    "error": "the deploy stopped for a reason of the platform",
}
_OF = {"failed": "rejected", "backoff": "retrying", "unchanged": "serving", "deploy": "deploying"}
_BAD = ("failed", "blocked")


def _failed(hist: list[dict], wants: str | None, act: dict | None) -> dict | None:
    """The history record of the failure that still counts: of the release Git asks for, or, when that is not known, one newer
    than what serves."""
    for rec in reversed(hist):
        if rec.get("result") == "active" and (act or {}).get("release") == rec.get("release"):
            return None
        if rec.get("result") in _BAD:
            if wants:
                if rec.get("release") == wants:
                    return rec
                continue
            return rec if str(rec.get("ts") or "") > str((act or {}).get("since") or "") else None
    return None


def port_of(p, ctx, app: str, env: str, rid: str | None) -> int | None:
    """The port the app listens on, from the stored release: what tells its own address from a dependency's."""
    spec = p.stored_spec(ctx, app, env, rid) if rid and p.RID_RE.match(rid) else None
    port = ((spec or {}).get("meta") or {}).get("port")
    return port if isinstance(port, int) else None


def front(p, ctx, app: str, env: str) -> str:
    """The service visitors reach: whose log is meant when nobody names one."""
    rid = (ctx.active(app, env) or {}).get("release")
    spec = p.stored_spec(ctx, app, env, rid) if rid and p.RID_RE.match(rid) else None
    return str(((spec or {}).get("meta") or {}).get("route_service") or "web")


def of(p, ctx, app: str, env: str, dec: dict | None, *, act: dict | None = None, hist: list[dict] | None = None,
       known: bool = True) -> dict:
    """The record. `dec`: what reconcile decided (holds.decision, or the copy in last_reconcile.json); None with `known`: it
    found nothing to say, so the environment runs what Git asks for."""
    import diagnose
    import holds
    act = ctx.active(app, env) if act is None else act
    hist = ctx.history(app, env)[-30:] if hist is None else hist
    serving = (act or {}).get("release")
    dec = dec if isinstance(dec, dict) else None
    if dec and serving and dec.get("release") == serving and dec.get("kind") not in ("off", "gone"):
        dec = None                                        # deployed since the decision was written down
    wants = dec.get("release") if dec else serving if known else None
    kind = str((dec or {}).get("kind") or "")
    state = _OF.get(kind, kind) if dec else "serving" if serving else "deploying"
    if kind == "failed" and dec.get("action") == "wait":
        state = "retrying"
    bad = _failed(hist, wants, act) if state not in ("serving", "held", "order", "handover", "gone", "off", "canary") or not serving else None
    why = str((dec or {}).get("why") or "")
    said = {"serving": f"serves {str(serving)[:12]}, what Git asks for", "deploying": "the next reconcile deploys what Git asks for"}.get(state) \
        or why or STATES.get(state, state)
    if state == "approval" and (asks := (holds.pending(p, ctx, app, env) or {}).get("reasons")):
        said = why = f"{said}: {'; '.join(map(str, asks))}"
    failure = None
    if bad:
        rid = str(bad.get("release") or "")
        got = diagnose.of_record(bad, app, env, port_of(p, ctx, app, env, rid))
        got["actions"] = [a for a in got.get("actions") or [] if serving or "pctl rollback" not in a]        # nothing served: nothing to go back to
        failure = {**got, "release": rid, "ts": bad.get("ts"), "stage": bad.get("stage") or "policy", "result": bad.get("result")}
        if not serving:
            said = f"nothing serves: release {rid[:12]} failed at {failure['stage']}: {(got['own'] or got['title'])[:200]}" + (
                f"; {why.split(': ', 1)[-1]}" if kind == "failed" else f"; {why}" if why and kind not in ("blocked", "error") else "")
    elif not serving and state in ("serving", "deploying"):
        said = "nothing serves yet; " + STATES["deploying"]
    return {"app": app, "env": env, "state": state, "said": said, "next": (dec or {}).get("next"),
            "serving": serving, "since": (act or {}).get("since"), "wants": wants, "failure": failure}


def absent(p, ctx, decisions: dict) -> list[tuple[str, str, dict | None]]:
    """Environments Git asks for that nothing serves: what the last reconcile decided about them, and those whose only
    deploy, by hand or by an autodeploy run, failed. And one whose record of what serves cannot be read by any means."""
    import serving
    out = {}
    for key, dec in decisions.items():
        app, _, env = str(key).partition("/")
        if isinstance(dec, dict) and p.NAME_RE.match(app) and (p.ENV_RE.match(env) or p.PREVIEW_RE.match(env)) and \
                dec.get("kind") != "off" and not ctx.active(app, env):
            out[(app, env)] = dec
    for app, env in p.all_active(ctx):
        if serving.unknown(p, ctx, app, env):
            out[(app, env)] = {"kind": "error", "action": "wait", "release": None, "next": "pctl doctor",
                               "why": "what serves cannot be told: active.json is damaged (R14-63)"}
    base = ctx.state / "apps"
    for h in sorted(base.glob("*/*/history.jsonl")) if base.is_dir() else []:
        app, env = h.parent.parent.name, h.parent.name
        if (app, env) in out or not p.NAME_RE.match(app) or ctx.active(app, env) or \
                not (ctx.repo / "apps" / app / "paas.toml").is_file():
            continue
        hist = ctx.history(app, env)[-1:]
        if hist and hist[0].get("result") in _BAD:
            out[(app, env)] = None
    return [(a, e, d) for (a, e), d in sorted(out.items())]


def now(p, ctx, app: str, env: str) -> dict:
    """The record from a fresh decision (`pctl explain`): Git is read, nothing is changed."""
    import fetching
    import holds
    known = True
    try:
        spec = p.build_spec(ctx, app, env)
        dec = {"release": spec["release"], **holds.decision(p, ctx, app, env, spec)}
        if dec["kind"] == "unchanged":
            dec = None
        elif dec["kind"] == "deploy":                 # it would be tried: what stopped the last try is still the answer
            last = ((p.read_json(ctx.state / "last_reconcile.json", {}) or {}).get("decisions") or {}).get(f"{app}/{env}")
            if isinstance(last, dict) and last.get("release") == spec["release"] and last.get("kind") in ("blocked", "error", "fenced", *fetching.WAITS):
                dec = last
    except p.PctlError as e:
        in_git = (ctx.repo / "apps" / app / "paas.toml").is_file()
        if not in_git and not ctx.active(app, env) and not ctx.history(app, env):
            raise
        dec = {"kind": "unreadable" if in_git else "gone", "action": "wait", "release": None,
               "why": f"its files in Git cannot be applied: {str(e)[-300:]}" if in_git else "Git does not ask for it any more",
               "next": f"pctl validate {app}" if in_git else f"pctl destroy {app} {env}"}
        known = False
    out = of(p, ctx, app, env, dec, known=known)
    down = ((p.read_json(ctx.state / "watchdog.json", {}) or {}).get("_down") or {}).get(f"{app}/{env}") or {}
    import lostdata
    if out["serving"] and (away := lostdata.known(p, ctx)):
        out["said"], out["next"] = f"nothing of it runs: {lostdata.said(away)}; {out['said'].replace('serves', 'its release is', 1)}", "pctl doctor"
    elif out["serving"] and down.get("release") == out["serving"] and not int(down.get("had") or 0):       # it said "serves" of an app without a container
        out["said"] = f"is down since {down.get('since')} and cannot be started: {str(down.get('why'))[:300]}; {out['said'].replace('serves', 'its release is', 1)}"
        out["next"] = "pctl doctor"
    return out
