"""Why the platform does, or does not, deploy what Git asks for: one decision, used by everything that acts on it or
talks about it (reconcile, `pctl plan`, drift and the doctor, status, Bridge).

Until 0.25 each of these had its own idea. Reconcile skipped a release only when a `failed/` marker named it, so a
person's rollback, which leaves no marker, lasted until the next pass, at most a minute; it did not know that
the environments of an app are delivered in order, so it put on production the image staging had just rejected, its
release command included; and the doctor's advice for every difference was `pctl reconcile`, also where that
undoes a decision or does nothing.

    decision(p, ctx, app, env, spec) {"action": "deploy" | "none" | "wait" | "skip", "kind", "why", "next"}
    target(p, ctx, app, env, to)     where a rollback goes, for the command, its --dry-run, Bridge and the watchdog
    auto_rollback(p, ctx, ...)       the watchdog's rollback, and one true message about how it ended
    leave / resume                   a person's rollback writes who left which release (hold.json); a person takes it
                                     back

The rule for a release a person rolled back from: **the platform never brings it back by itself.** Not reconcile, not
an autodeploy run that was still under way, not the watchdog when the older release fails too. It comes back
when a person says so (`pctl deploy`, `pctl resume`, `pctl rollback --to`, an approval, a retry of its delivery), and
a new release is not affected: the next change in Git deploys as usual. A commit that reverts to exactly what was left
asks for that same release, and waits.
"""
from __future__ import annotations

import hashlib
import json

import decide

FILE = "hold.json"
KEPT = 20                    # releases a person left, per environment: the newest
UNREADABLE = "*"             # the record is there but cannot be read: everything is held, never nothing


# ------------------------------------------------------------------------------------------- what a person left
def _path(ctx, app: str, env: str):
    return ctx.env_dir(app, env) / FILE


def left(p, ctx, app: str, env: str) -> dict[str, dict]:
    """{release: {"by", "ts", "to", "inputs"}} for the releases a person rolled this environment back from."""
    path = _path(ctx, app, env)
    if not path.exists() and not path.is_symlink():
        return {}
    d = p.read_json(path, None)
    rel = d.get("releases") if isinstance(d, dict) else None
    if not isinstance(rel, dict):
        return {UNREADABLE: {"by": None, "ts": None}}
    return {r: v for r, v in rel.items() if isinstance(v, dict) and p.RID_RE.match(str(r))}


def _save(p, ctx, app: str, env: str, rel: dict) -> None:
    keep = dict(sorted(rel.items(), key=lambda kv: str(kv[1].get("ts") or ""))[-KEPT:])
    if keep:
        p.write_atomic(_path(ctx, app, env), json.dumps({"releases": keep}, sort_keys=True))
    else:
        _path(ctx, app, env).unlink(missing_ok=True)


def inputs(p, ctx, app: str, env: str) -> str | None:
    """A digest of the files in Git an environment is built from. A newer version of the platform can
    give the very same files a new release id (its rendering changed); what a person rolled back from is still what
    these files ask for."""
    import desired
    import safefs
    d = ctx.repo / "apps" / app
    h, seen = hashlib.sha256(), False
    with desired.reading(p, ctx.repo):             # a digest of half a checkout is that of no commit, and would end the hold
        for name in ("paas.toml", "compose.yaml", f"secrets.{env}.env.age", f"previews/{env}.toml"):
            try:
                body = safefs.read_bytes(d / name)
            except OSError:
                continue
            seen = True
            h.update(f"{name}\0{len(body)}\0".encode() + body)
    return h.hexdigest() if seen else None


def leave(p, ctx, app: str, env: str, rid: str, to: str, reason: str):
    """A person rolls back from `rid` to `to`: written before anything moves, so that a rollback cut off half way
    (and finished by recovery) is still the person's decision. Returns what takes it back when the rollback fails."""
    was = left(p, ctx, app, env)
    rel = {r: v for r, v in was.items() if r not in (UNREADABLE, to)}
    entry = {"by": ctx.actor or reason, "ts": p.iso(), "to": to, "reason": reason}
    try:
        if p.build_spec(ctx, app, env)["release"] == rid:      # Git asks for the release that is left: see inputs()
            entry["inputs"] = inputs(p, ctx, app, env)
    except Exception as e:  # noqa: BLE001 - what Git asks for cannot be built now: the hold is on the release id alone
        p.log("warn", "rollback: the files in Git could not be compared", app=app, env=env, error=str(e)[:200])
    _save(p, ctx, app, env, {**rel, rid: entry})
    return lambda: _save(p, ctx, app, env, {r: v for r, v in was.items() if r != UNREADABLE})


def resume(p, ctx, app: str, env: str, rid: str | None = None, *, asked: bool = False) -> list[str]:
    """Take the hold back, for one release or for every one: what a person says. The releases it was for. `asked`:
    `rid` is what Git asks for now, so a hold on the same files under an older id goes too (see inputs())."""
    rel = left(p, ctx, app, env)
    cur = inputs(p, ctx, app, env) if asked and rel else None
    gone = [r for r, v in rel.items() if rid in (None, r) or r == UNREADABLE or cur and v.get("inputs") == cur]
    if gone:
        _save(p, ctx, app, env, {r: v for r, v in rel.items() if r not in gone})
    return gone


def hold_of(p, ctx, app: str, env: str, rid: str) -> dict | None:
    """The hold that stops this release from being deployed by the platform itself, or None."""
    rel = left(p, ctx, app, env)
    if not rel:
        return None
    if rid in rel or UNREADABLE in rel:
        return rel.get(rid) or rel[UNREADABLE]
    cur = inputs(p, ctx, app, env)
    return next((v for v in rel.values() if cur and v.get("inputs") == cur), None)


def hold_text(p, h: dict) -> str:
    from words import actor_text, rollback_how
    if not h.get("ts"):
        return "the record of what a person rolled back from (hold.json) cannot be read"
    how = rollback_how(f"rollback:{h.get('reason') or ''}")
    by = actor_text(h.get("by"))
    who = "" if by in ("", str(h.get("reason") or "")) or by in how or by == "a Bridge session" and "Bridge" in how else f" by {by}"
    return f"rolled back{who} {how}".rstrip() + f" on {h['ts']}, to {str(h.get('to'))[:12]}"


# -------------------------------------------------------------------------------------- environments in their order
def order(paas: dict) -> tuple[list[str], list[str]]:
    """([autodeploy] environments in the order an image goes through them, the services that run that image). Read
    leniently: a mistake elsewhere in [autodeploy] stops deliveries (autodeploy.validate), it does not lift the order."""
    raw = paas.get("autodeploy")
    if not isinstance(raw, dict):
        return [], []
    known = [e for e, v in (paas.get("env") or {}).items()
             if e != "preview" and (v or {}).get("enabled", True) is not False]
    envs = raw.get("envs", known)
    also = raw.get("also")
    svcs = [raw.get("service") or paas.get("route_service"), *(also if isinstance(also, list) else [])]
    return ([e for e in envs if e in known] if isinstance(envs, list) else known), [s for s in svcs if isinstance(s, str)]


def in_order(paas: dict) -> list[str]:
    """An app's environments (without previews) as reconcile visits them: the delivery order first, so that one pass
    brings an image to staging and then to production; the others by name."""
    first = order(paas)[0]
    return first + sorted(e for e in paas["env"] if e != "preview" and e not in first)


def _images(spec: dict | None, services: list[str]) -> dict:
    """{service: image}; every service's when [autodeploy] names none that exists (no route_service, a typo)."""
    svcs = ((spec or {}).get("compose") or {}).get("services") or {}
    return {s: (svcs.get(s) or {}).get("image") for s in [x for x in services if x in svcs] or svcs}


def waits_for(p, ctx, app: str, env: str, spec: dict, paas: dict) -> dict | None:
    """The environment that has to serve this release's image first, or None. Autodeploy delivers an image to
    each environment in turn and stops at the first that rejects it; the image is already in Git for all of them
    then, so whoever deploys from Git has to keep the same order. A change that is not the image (a setting, a
    secret) does not wait, and neither does a person (`pctl deploy`)."""
    envs, services = order(paas)
    if env not in envs or not envs.index(env):
        return None
    want = _images(spec, services)
    mine = ctx.active(app, env)
    if mine and _images(p.stored_spec(ctx, app, env, mine["release"]), services) == want:
        return None
    before = envs[envs.index(env) - 1]
    act = ctx.active(app, before)
    have = _images(p.stored_spec(ctx, app, before, act["release"]), services) if act else {}
    if want and have == want:
        return None
    why = f"{before} does not serve this image yet"
    try:
        rid = p.build_spec(ctx, app, before)["release"]
        if (ctx.env_dir(app, before) / "failed" / rid).exists():
            why = f"{before} rejected this image (release {rid[:12]} failed there)"
        elif rid in left(p, ctx, app, before):
            why = f"{before} was rolled back from this image"
    except Exception as e:  # noqa: BLE001 - why it is not there is a detail; that it is not there is known
        why += f" ({type(e).__name__}: {str(e)[:120]})"
    return {"env": before, "why": why}


# ------------------------------------------------------------------------------------------------- the decision
def decision(p, ctx, app: str, env: str, spec: dict, *, retry_failed: bool = False) -> dict:
    """What reconcile does with the release Git asks for, and why: the facts of this server, judged by decide.decide().
    Approval and risk are deploy()'s to judge: a release that waits for a person's approval, or that a canary is running, is
    "deploy" with that kind."""
    import canary
    import failures
    import hostclaims
    import jobs
    rid, act = spec["release"], ctx.active(app, env)

    def held():
        h = hold_of(p, ctx, app, env, rid)
        return hold_text(p, h) if h else None

    def failed():
        bad = None if retry_failed else failures.marker(p, ctx, app, env, rid)
        if not bad or failures.due(p, ctx, bad):
            return None
        return {"again": bool(bad.get("next")), "said": f"failed at {bad['stage'] if bad.get('stage') else 'an earlier try'}: "
                                                         + failures.said(p, bad, app, env)}

    def approval():
        return (pending(p, ctx, app, env) or {}).get("release") == rid

    return decide.decide({
        "app": app, "env": env, "release": rid, "serving": act["release"] if act else None,
        "enabled": spec["env_config"].get("enabled", True), "first_image": lambda: p.awaits_first_image(spec),
        "canary": lambda: (canary.load(p, ctx, app, env) or {}).get("release") == rid, "held": held, "failed": failed,
        "cut": lambda: jobs.waits_for_person(p, ctx, app, env, rid) if (spec.get("meta") or {}).get("release_step") else None,
        "waits": lambda: waits_for(p, ctx, app, env, spec, p.load_paas(ctx.repo, app)),
        "backoff": lambda: not retry_failed and not p.retry_due(ctx, app, env, rid),
        "approval": approval, "heir": lambda: hostclaims.heir(p, ctx, app, env, spec)})


def pending(p, ctx, app: str, env: str) -> dict | None:
    """The release that waits for a person's yes, and why it does. None once that was given: it deploys on the next pass."""
    edir = ctx.env_dir(app, env)
    rec = p.read_json(edir / "pending.json", None)
    if not isinstance(rec, dict) or not p.RID_RE.match(str(rec.get("release") or "")) or (edir / "approvals" / rec["release"]).exists():
        return None
    return {**rec, "reasons": (rec.get("risk") or {}).get("reasons") or []}


def shown(p, ctx, app: str, env: str, act: dict, last) -> dict | None:
    """What status says about an environment that does not run what Git asks for, from the records (no Git, no
    rendering: the console's broker calls it): what the last reconcile decided (`last`: its record), or a person's rollback
    since then. None: nothing to say."""
    import canary
    key, last = f"{app}/{env}", last if isinstance(last, dict) else {}
    dec = (last.get("decisions") if isinstance(last.get("decisions"), dict) else {}).get(key)
    dec = dec if isinstance(dec, dict) else None
    rel = left(p, ctx, app, env)
    mine = [(r, h) for r, h in rel.items() if h.get("to") == act.get("release")]
    if mine:
        rid, h = max(mine, key=lambda x: str(x[1].get("ts")))
        if str(last.get("ts") or "") > str(h.get("ts") or ""):           # a pass has seen since what Git asks for by now
            if dec and dec.get("kind") == "held":
                rid, h = dec.get("release"), rel.get(dec.get("release")) or h
            elif dec or key in (last.get("unchanged") or ()) or any(str(o).startswith(f"{key}: ") for o in last.get("orphans") or ()):
                h = None                                                 # not that release any more (R14-234)
        if h:
            return {"kind": "held", "release": rid, "why": hold_text(p, h), "next": f"pctl resume {app} {env}"}
    if not dec or dec.get("release") == act.get("release") or dec.get("kind") == "approval":
        return None                                     # approvals are shown from pending.json
    if "serving" in dec and dec["serving"] != act.get("release"):
        return None                                     # decided before what serves now was deployed: the next pass decides again
    runs = bool(dec.get("release")) and (canary.load(p, ctx, app, env) or {}).get("release") == dec["release"]
    if dec.get("kind") == "canary" and not runs or dec.get("kind") == "held" and not rel:
        return None                                     # it ended, or a person took the hold back, since
    if runs:                                            # begun by hand since: up to a minute it still "failed at", "waits for"
        dec = {"release": dec.get("release"), **decide.decide({"app": app, "env": env, "release": dec.get("release"), "canary": True})}
    return {k: dec.get(k) for k in ("kind", "release", "why", "next")}


# ------------------------------------------------------------------------------------------------- going back
ENDED = "destroyed"                  # what the history says where an environment ended (removal.py)


def target(p, ctx, app: str, env: str, to: str | None = None, *, automatic: bool = False) -> str:
    """The release a rollback goes to: the one named, or the newest that was live, is not live now, did not fail and
    was not left by a person. The command, its --dry-run, Bridge and the watchdog ask here. Of an environment that was destroyed
    and is in Git again only what was live since: it is a new start (docs/environments.md). Up to 0.26 the app from before the
    removal was its previous release (R14-238)."""
    act, hist = ctx.active(app, env) or {}, ctx.history(app, env)
    good = list(dict.fromkeys(r["release"] for r in reversed(hist) if r.get("result") == "active"))
    if to:
        rid = p.resolve_rid(ctx, app, env, to)
        if rid not in good:                       # only releases that were once healthy and active
            raise p.PctlError(f"{app}/{env}: {rid[:12]} is not a previously active release")
        return rid
    failed = __import__("failures").out(p, ctx, app, env, automatic)
    gone = left(p, ctx, app, env)
    ended = max((i for i, r in enumerate(hist) if r.get("result") == ENDED), default=-1)
    here = {r["release"] for r in hist[ended + 1:] if r.get("result") == "active"}
    before = [r for r in good if r != act.get("release") and r not in failed]
    cands = [r for r in before if r in here]
    ok = [r for r in cands if r not in gone and UNREADABLE not in gone]
    if ok:
        return ok[0]
    if cands:                                     # only releases a person decided against are left
        msg = f"{app}/{env}: the only earlier healthy release" + ("s were" if len(cands) > 1 else " was") + \
              f" rolled back from by a person ({', '.join(r[:12] for r in cands[:3])})"
        hint = f"name the one to run: pctl rollback {app} {env} --to {cands[0][:12]}, or fix forward"
        if automatic:
            raise p.RollbackHeld(msg, {"state": "left", "changes": []}, hint=hint)
        raise p.PctlError(msg, hint=hint)
    if kept := next((r for r in before if p.stored_spec(ctx, app, env, r)), None):      # a preview keeps none
        raise p.PctlError(f"{app}/{env}: no previous healthy release since it was destroyed and put back",
                          hint=f"one from before that is a person's to name: pctl rollback {app} {env} --to {kept[:12]}")
    raise p.PctlError(f"{app}/{env}: no previous healthy release", hint=f"pctl releases {app} {env}")


def way_back(p, ctx, app: str, env: str) -> dict:
    """Where Bridge's one-step rollback goes: {"release"}, or {"why", "next"} when there is no such release."""
    try:
        return {"release": target(p, ctx, app, env)}
    except p.PctlError as e:
        return {"release": None, "why": str(e), "next": getattr(e, "hint", None)}


STUCK = "rollback-stuck.json"        # the watchdog's last attempt that was held or failed (attention.stuck_rollbacks)


def auto_rollback(p, ctx, app: str, env: str, rel: str, why: str) -> str:
    """The watchdog's rollback, and one true message about it. Until 0.25 "rolled back automatically" went out
    before the rollback was tried, on every pass, also when it then was held or failed: whoever was paged read that
    the incident was over while the app went on crashing. Now `rollback.started` records the attempt, and what
    reaches a person is the outcome, once per release in six hours: `rollback.auto`, `rollback.held` or
    `rollback.failed`."""
    once = lambda k: p.once_per(ctx, app, env, f"{k}:{rel}", 6 * 3600)           # noqa: E731

    def stuck(outcome: str, e: Exception, **kv) -> str:
        err = (str(e) if isinstance(e, p.PctlError) else f"{type(e).__name__}: {e}")[:400]
        hint = getattr(e, "hint", None)
        p.write_atomic(ctx.env_dir(app, env) / STUCK, json.dumps(
            {"release": rel, "outcome": outcome, "ts": p.iso(), "reason": why, "error": err, "hint": hint}))
        if once(f"rollback-{outcome}"):
            ctx.event(f"rollback.{outcome}", app=app, env=env, release=rel, reason=why, error=err, hint=hint, **kv)
        return f"auto-rollback {outcome}: {err}"
    import failures
    failures.mark(p, ctx, app, env, rel, "serving", final="it crashed again and again while it served")
    if once("rollback-started"):
        ctx.event("rollback.started", app=app, env=env, release=rel, reason=why)
    try:
        p.rollback(ctx, app, env, reason="watchdog")
    except p.RollbackHeld as e:
        return stuck("held", e, state=e.check.get("state"), changes=e.check["changes"][:10])
    except Exception as e:  # noqa: BLE001 - whatever stopped it, the release that crashes is still the one serving
        return stuck("failed", e)
    now_ = (ctx.active(app, env) or {}).get("release")
    ctx.event("rollback.auto", app=app, env=env, release=rel, to=now_, reason=why)
    return f"auto-rollback to {str(now_)[:12]}"
