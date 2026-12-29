"""A release that failed: is it tried again by itself, and when (OPX-4 of the reassessment of 0.25.0).

A release that does not become healthy is not always a bad release: its database was restarting, an address did not
resolve for a minute. Until 0.25 one failed health check was final, and no surface said so: the fix waited in Git,
unapplied, until somebody noticed. Now the marker `failed/<release>` says how often it was tried and when the next try
is due, reconcile makes it, and everything that shows the failure says the same sentence (`said`).

Tried again by itself only where a try costs nothing: the release that serves keeps serving beside it, and nothing says
that the failed one changed data. A release that a crash loop took out, whose release command failed, or that a person
left, stays out. A marker written by 0.25 or earlier (a bare time) is final, as it was.

A disk without room is the server's fault and no try of the release: it waits for room instead of the clock, and
no try is counted. Else three failures within half an hour of a full disk kept a good release out for good. So is a firewall that
lets nothing through to it: only a try shows that somebody has put that right, so they go on, one every half hour.
"""
from __future__ import annotations

import json
import os
import re

import dockerdown
import netroom
import reach
import safefs

AFTER = (300, 1800)                          # the second try after five minutes, the third after half an hour more
STAGES = ("health", "proxy-verify")          # what may be somebody else's fault; everything else has its own rule
NO_ROOM = re.compile(r"no space left on device|disk quota exceeded", re.I)
ROOM, FILES = 1 << 30, 10_000                # with less free, "no space left" is the disk's and not a small mount's of the app


def _path(ctx, app: str, env: str, rid: str):
    return ctx.env_dir(app, env) / "failed" / rid


def marker(p, ctx, app: str, env: str, rid: str) -> dict | None:
    """What is known about a release that failed here, or None. A marker that cannot be read is final."""
    f = _path(ctx, app, env, rid)
    if not f.exists():
        return None
    try:
        d = safefs.load_json(f, limit=1 << 16)
    except (OSError, ValueError):
        d = None
    return d if isinstance(d, dict) else {"final": "it failed before"}


def why_final(spec: dict, *, changed: bool, active: bool, recreate: bool) -> str:
    """Why a release that failed is not tried again by itself; "" when it is."""
    if changed:
        return "it changed the database"
    if active and recreate:
        return "every try stops the release that serves (strategy = \"recreate\")"
    if active and writes_volume(spec):
        return "it writes to a volume the release that serves uses too"
    return ""


def writes_volume(spec: dict) -> bool:
    """Whether a service of this release mounts a named volume it may write: the release before it, still serving,
    mounts the very same one."""
    for s in ((spec.get("compose") or {}).get("services") or {}).values():
        for v in s.get("volumes") or []:
            if isinstance(v, dict):
                if v.get("type", "volume") == "volume" and not v.get("read_only"):
                    return True
            elif isinstance(v, str) and not v.startswith(("/", ".")) and ":" in v and not v.endswith(":ro"):
                return True
    return False


def missing(p, ctx, err: str) -> str:
    """What the server had too little of when the engine said `err`: "disk", "networks", or "" when the release is to blame."""
    if NO_ROOM.search(err) and short(ctx):
        return "disk"
    return "networks" if netroom.NONE_LEFT.search(err) else ""


def still(p, ctx, what) -> bool:
    if what == "networks":
        n = netroom.left(p)
        return n is not None and n[0] < 2
    return short(ctx)


def short(ctx) -> bool:
    """The disk of Docker or of the state has no room to speak of now, for bytes or for more files."""
    for path in (dockerdown.home(), str(ctx.state)):
        try:
            v = os.statvfs(path)
        except OSError:
            continue
        if v.f_bavail * v.f_frsize < min(ROOM, v.f_blocks * v.f_frsize // 20) or v.f_files and v.f_favail < min(FILES, v.f_files // 20):
            return True
    return False


def mark(p, ctx, app: str, env: str, rid: str, stage: str, final: str = "", err: str = "") -> dict:
    """Write down a failure; the marker. `final`: why it is not tried again by itself; `err`: what the engine said."""
    before = int((marker(p, ctx, app, env, rid) or {}).get("tries") or 0)
    tries = before + 1
    rec = {"ts": p.iso(), "stage": stage, "tries": tries, "next": None}
    if final:
        rec["final"] = final
    elif what := missing(p, ctx, err):
        rec.update(tries=before, next=p.now(), room=what)
    elif tries > len(AFTER) and not reach.outside(err):
        rec["final"] = f"it failed {tries} times"
    else:
        rec["next"] = p.now() + AFTER[min(tries, len(AFTER)) - 1]
    p.write_atomic(_path(ctx, app, env, rid), json.dumps(rec))
    return rec


def clear(ctx, app: str, env: str, rid: str) -> None:
    """It serves now: a rollback may go to it again."""
    _path(ctx, app, env, rid).unlink(missing_ok=True)


def forget(ctx, app: str, env: str) -> None:
    """The environment is gone (`pctl destroy`): the same files in Git later are a new start, and what failed on the data
    and beside the releases of the old one says nothing about it."""
    d = ctx.env_dir(app, env) / "failed"
    for f in d.glob("*") if d.is_dir() and not d.is_symlink() else []:
        if not f.is_dir() or f.is_symlink():
            f.unlink(missing_ok=True)


def due(p, ctx, rec: dict) -> bool:
    n = rec.get("next")
    return not rec.get("final") and isinstance(n, (int, float)) and p.now() >= n and not (rec.get("room") and still(p, ctx, rec["room"]))


def out(p, ctx, app: str, env: str, automatic: bool) -> set[str]:
    """The releases a way back does not go to because they failed. One that failed once and may have done so through no fault of
    its own stays a person's to choose: else their second try went, without a word, to a release before it."""
    d = ctx.env_dir(app, env) / "failed"
    names = [f.name for f in d.glob("*")] if d.is_dir() else []
    return {n for n in names if automatic or not (marker(p, ctx, app, env, n) or {}).get("next")}


def said(p, rec: dict | None, app: str, env: str, back: str | None = None) -> str:
    """One sentence for every surface: what happens next without anybody doing anything. `back`: the release a rollback went to;
    Git does not ask for it, so nothing tries it again."""
    if back:
        return f"to try it again: pctl rollback {app} {env} --to {back[:12]}"
    if rec and rec.get("room"):
        full = "no container network is left" if rec["room"] == "networks" else "the server's disk is full"
        return f"{full}: it is tried again by itself once there is room; now: pctl deploy {app} {env}"
    if rec and not rec.get("final") and rec.get("next"):
        n = rec.get("tries", 1)
        return (f"it is tried again by itself at {p.iso(rec['next'])} (tried {n}{f' of {len(AFTER) + 1}' if n <= len(AFTER) else ''} times); "
                f"now: pctl deploy {app} {env}")
    why = f" ({rec['final']})" if rec and rec.get("final") else ""
    return f"it is not tried again by itself{why}; to try it again: pctl deploy {app} {env}"
