"""What somebody asked for and a person has to confirm."""
from __future__ import annotations

import json
import os
import re


def request_action(p, ctx, kind: str, app: str, env: str, to: str | None, by: str) -> dict:
    p.validate_target(app, env)
    aid = p.sha256_hex(os.urandom(16))[:10]
    p.write_atomic(ctx.state / "actions" / f"{aid}.json",
                 json.dumps({"id": aid, "kind": kind, "app": app, "env": env, "to": to, "by": by, "ts": p.now()}))
    ctx.event("action.requested", app=app, env=env, kind=kind, id=aid, by=by)
    return {"status": "awaiting-human-confirmation", "id": aid,
            "confirm_with": f"sudo pctl confirm {aid}", "expires_in_s": p.ACTION_TTL}


ACTION_KINDS = ("rollback",)


ACTION_SKEW = 60


def pending_action_checked(p, act, aid: str) -> dict:
    """A request an agent prepared, as root reads it back before doing it (0.24, P0 trust boundary).

    The record is written by the broker (MCP, Ask) in the broker's state tree, so a broker taken over writes any
    of it. Root ran it as it was: the app and environment names were never checked again (rollback builds paths
    from them), `to` was any string, a missing key was a KeyError out of the root unit, and the time limit was the
    record's own "ts" (a request dated in the future never expired). Now every field is checked here, as if the
    request were typed on root's command line, and anything else is refused."""
    if not isinstance(act, dict) or act.get("id") != aid:
        raise p.PctlError(f"request {aid}: the record does not name this request")
    kind, app, env, to, by, ts = (act.get(k) for k in ("kind", "app", "env", "to", "by", "ts"))
    if kind not in ACTION_KINDS:
        raise p.PctlError(f"request {aid}: unknown kind {str(kind)[:40]!r}")
    if not isinstance(app, str) or not isinstance(env, str):
        raise p.PctlError(f"request {aid}: the app and environment must be names")
    p.validate_target(app, env)
    if to is not None and not (isinstance(to, str) and re.fullmatch(r"[0-9a-f]{4,64}", to)):
        raise p.PctlError(f"request {aid}: the release it names is not a release id")
    if not isinstance(by, str) or not re.fullmatch(r"[A-Za-z0-9_.@+:-]{1,160}", by):
        raise p.PctlError(f"request {aid}: who asked is not recorded")
    if isinstance(ts, bool) or not isinstance(ts, (int, float)):
        raise p.PctlError(f"request {aid}: it has no time")
    age = p.now() - ts
    if age > p.ACTION_TTL:
        raise p.PctlError(f"action {aid} expired")
    if age < -ACTION_SKEW:
        raise p.PctlError(f"request {aid} is dated in the future; refused")
    return {"id": aid, "kind": kind, "app": app, "env": env, "to": to, "by": by, "ts": ts}


def confirm_action(p, ctx, aid: str) -> dict:
    if not re.fullmatch(r"[0-9a-f]{10}", aid or ""):
        raise p.PctlError("invalid action id")
    path = ctx.state / "actions" / f"{aid}.json"
    act = p.read_json(path)
    if not act:
        raise p.PctlError(f"no pending action {aid}")
    path.unlink()                       # one confirmation per request, whatever follows
    act = pending_action_checked(p, act, aid)
    ctx.event("action.confirmed", app=act["app"], env=act["env"], kind=act["kind"], id=aid, requested_by=act["by"])
    if act["kind"] == "rollback":
        return {"result": p.rollback(ctx, act["app"], act["env"], act.get("to"), reason=f"confirmed:{act['by']}")}
    raise p.PctlError(f"unknown action kind {act['kind']}")


def list_actions(p, ctx) -> list[dict]:
    out = [p.read_json(f) for f in sorted((ctx.state / "actions").glob("*.json"))]
    return [a for a in out if a and p.now() - a["ts"] <= p.ACTION_TTL]
