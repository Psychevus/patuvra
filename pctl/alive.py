"""The sign of life (`pctl notify --alive URL`): what tells the owner that the whole server is gone.

A server that is off, hangs or has no way out cannot say so. A service elsewhere can, when a call it expects does not come:
healthchecks.io, Better Stack, Uptime Kuma's "push" monitor and others hand out an address for that. The watchdog calls it
every PERIOD_S at the end of a pass that went through: Docker answered and the pass over the apps ended."""
from __future__ import annotations

import contextlib
import json
import time
import urllib.request

import clock
import notify
import safefs

PERIOD_S = 300
STATE = "alive.json"                                  # in the state tree, for `pctl notify`; Bridge reads it too


def last(ctx) -> dict:
    with contextlib.suppress(OSError, ValueError):
        got = safefs.load_json(ctx.state / STATE)
        return got if isinstance(got, dict) else {}
    return {}


def ping(ctx, redact, log, force: bool = False, now: float | None = None) -> dict | None:
    """One GET, when it is due; what came of it. The service elsewhere raises the alarm when it stays away."""
    url, now, was = ctx.p.get("alive_url") or "", time.time() if now is None else now, last(ctx)
    if not url:
        if was:
            (ctx.state / STATE).unlink(missing_ok=True)
        return None
    if not force and clock.within(was.get("t"), PERIOD_S - 15, now):            # a pass is a minute: never the sixth instead of the fifth
        return None
    rec = {"t": now, "ok": False}
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "paas-alive"}), timeout=5) as r:     # noqa: S310 - https checked
            rec.update(ok=True, status=int(getattr(r, "status", 200) or 200))
    except Exception as e:                            # noqa: BLE001 - whatever the address does, the watchdog has done its work
        rec["error"] = redact(str(e))[:200]
        if was.get("ok", True):                       # once: the service there says the rest
            log("warn", "the sign of life did not arrive", error=rec["error"])
    rec["good"] = now if rec["ok"] else was.get("good")
    with contextlib.suppress(OSError):
        safefs.replace_in_dir(ctx.state / STATE, json.dumps(rec))
    return rec


def status(ctx) -> dict:
    url = ctx.p.get("alive_url") or ""
    return {"address": notify.shown(url), "every_s": PERIOD_S, "last": last(ctx) or None} if url else {"address": None}


def human(a: dict) -> str:
    if not a.get("address"):
        return ("Sign of life: off. When this whole server is down, nobody is told. A service elsewhere can tell you:\n"
                "    sudo pctl notify --alive https://hc-ping.com/<your check>      (docs/notifications.md)")
    x = a.get("last") or {}
    came = "not sent yet" if not x else f"HTTP {x.get('status')}" if x.get("ok") else f"NOT ARRIVING: {x.get('error')}"
    return f"Sign of life: every {a['every_s'] // 60} minutes to {a['address']} ({came})"
